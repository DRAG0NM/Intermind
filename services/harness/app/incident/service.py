"""Incident domain service with deterministic fingerprinting and Singleflight dedup."""

from __future__ import annotations

import asyncio
import hashlib
import re
from datetime import datetime, timedelta
from typing import Any, Mapping, Sequence
from uuid import UUID

from app.incident.models import IncidentDTO, PrefetchSnapshotDTO
from app.shared.cloudevents import ensure_utc

_VOLATILE_TOKENS = re.compile(
    r"(\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"
    r"|\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b"
    r"|\b\d{10,13}\b)",
    re.IGNORECASE,
)

_SEVERITY_MAP: dict[str, str] = {
    "critical": "p0",
    "error": "p1",
    "warning": "p2",
    "info": "info",
    "p0": "p0",
    "p1": "p1",
    "p2": "p2",
    "p3": "p3",
}


def _normalize_token(value: str) -> str:
    cleaned = _VOLATILE_TOKENS.sub("", value.strip().lower())
    return re.sub(r"\s+", " ", cleaned).strip()


def normalize_incident_severity(raw_severity: str) -> str:
    """Map CloudEvent telemetry severity values to canonical IncidentDTO severity."""
    return _SEVERITY_MAP.get(raw_severity.strip().lower(), "p2")


class IncidentService:
    """Creates and correlates incident episodes with Singleflight alert deduplication."""

    def __init__(self, *, dedup_window: timedelta = timedelta(minutes=15)) -> None:
        self._dedup_window = dedup_window
        self._lock = asyncio.Lock()
        self._incidents_by_id: dict[str, IncidentDTO] = {}
        self._active_by_fingerprint: dict[str, tuple[str, datetime]] = {}
        self._inflight: dict[str, asyncio.Future[IncidentDTO]] = {}

    def compute_fingerprint(
        self,
        *,
        workspace_id: UUID | str,
        primary_urn: str,
        alert_codes: Sequence[str],
        symptom_key: str = "",
    ) -> str:
        """Return a deterministic SHA-256 fingerprint independent of timestamps/UUIDs.

        Same workspace, normalized entity URN, sorted alert set, and symptom key
        always produce the exact same fingerprint for alert storm deduplication.
        """
        ws = str(workspace_id).strip().lower()
        urn = _normalize_token(primary_urn)
        codes = ",".join(sorted({_normalize_token(c) for c in alert_codes if c.strip()}))
        symptom = _normalize_token(symptom_key)
        canonical = f"v1|{ws}|{urn}|{codes}|{symptom}"
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]

    def open_incident(
        self,
        *,
        incident_id: str,
        workspace_id: UUID,
        primary_urn: str,
        title: str,
        severity: str,
        started_at: datetime,
        alert_codes: Sequence[str] = (),
        symptom_key: str = "",
        prefetch: PrefetchSnapshotDTO | None = None,
    ) -> IncidentDTO:
        """Instantiate a normalized IncidentDTO with a deterministic fingerprint."""
        sorted_codes = tuple(sorted({c.strip() for c in alert_codes if c.strip()}))
        fingerprint = self.compute_fingerprint(
            workspace_id=workspace_id,
            primary_urn=primary_urn,
            alert_codes=sorted_codes,
            symptom_key=symptom_key or title,
        )
        return IncidentDTO(
            incident_id=incident_id,
            workspace_id=workspace_id,
            fingerprint=fingerprint,
            primary_urn=primary_urn,
            title=title,
            severity=severity,
            status="open",
            started_at=ensure_utc(started_at),
            alert_codes=sorted_codes,
            prefetch=prefetch,
        )

    async def ingest_alert(
        self,
        *,
        workspace_id: UUID,
        alert_id: str,
        target_urn: str,
        title: str,
        severity: str,
        starts_at: datetime,
        source_system: str,
        alert_codes: Sequence[str] = (),
        symptom_key: str = "",
        summary: str | None = None,
        labels: Mapping[str, str] | None = None,
        annotations: Mapping[str, str] | None = None,
    ) -> IncidentDTO:
        """Create or correlate an IncidentDTO using deterministic fingerprint + Singleflight.

        Concurrent duplicate alerts sharing the same fingerprint coalesce onto one
        in-flight creation future, and subsequent alerts arriving within
        ``dedup_window`` correlate back to the active IncidentDTO.
        """
        started_utc = ensure_utc(starts_at)
        normalized_severity = normalize_incident_severity(severity)
        sorted_codes = tuple(sorted({c.strip() for c in alert_codes if c.strip()}))
        fingerprint = self.compute_fingerprint(
            workspace_id=workspace_id,
            primary_urn=target_urn,
            alert_codes=sorted_codes,
            symptom_key=symptom_key or title,
        )

        # Acquire lock to check active correlation window or join an in-flight leader.
        async with self._lock:
            active_entry = self._active_by_fingerprint.get(fingerprint)
            if active_entry is not None:
                existing_id, last_seen = active_entry
                existing = self._incidents_by_id.get(existing_id)
                if (
                    existing is not None
                    and existing.status in {"open", "investigating", "mitigated"}
                    and abs(started_utc - last_seen) <= self._dedup_window
                ):
                    if started_utc > last_seen:
                        self._active_by_fingerprint[fingerprint] = (
                            existing_id,
                            started_utc,
                        )
                    return existing

            inflight = self._inflight.get(fingerprint)
            if inflight is None:
                loop = asyncio.get_running_loop()
                leader_future: asyncio.Future[IncidentDTO] = loop.create_future()
                self._inflight[fingerprint] = leader_future
                is_leader = True
            else:
                leader_future = inflight
                is_leader = False

        if not is_leader:
            return await asyncio.shield(leader_future)

        try:
            incident_id = f"inc_{fingerprint[:12]}"
            alert_record: dict[str, Any] = {
                "alert_id": alert_id,
                "source_system": source_system,
                "severity": severity,
                "title": title,
                "starts_at": started_utc.isoformat(),
            }
            if summary:
                alert_record["summary"] = summary
            if labels:
                alert_record["labels"] = dict(labels)
            if annotations:
                alert_record["annotations"] = dict(annotations)

            prefetch = PrefetchSnapshotDTO(
                snapshot_id=f"snap_{incident_id}",
                workspace_id=workspace_id,
                primary_urn=target_urn,
                captured_at=started_utc,
                active_alerts=[alert_record],
                tainted=True,
            )
            incident = self.open_incident(
                incident_id=incident_id,
                workspace_id=workspace_id,
                primary_urn=target_urn,
                title=title,
                severity=normalized_severity,
                started_at=started_utc,
                alert_codes=sorted_codes,
                symptom_key=symptom_key or title,
                prefetch=prefetch,
            )
            async with self._lock:
                self._incidents_by_id[incident.incident_id] = incident
                self._active_by_fingerprint[fingerprint] = (
                    incident.incident_id,
                    started_utc,
                )
            leader_future.set_result(incident)
            return incident
        except BaseException as exc:
            if not leader_future.done():
                leader_future.set_exception(exc)
            raise
        finally:
            async with self._lock:
                if self._inflight.get(fingerprint) is leader_future:
                    del self._inflight[fingerprint]

    def get_incident(self, incident_id: str) -> IncidentDTO | None:
        """Return an ingested incident by ID, if present."""
        return self._incidents_by_id.get(incident_id)

    def list_incidents(
        self,
        *,
        workspace_id: UUID | str | None = None,
        status: str | None = None,
    ) -> list[IncidentDTO]:
        """List correlated incidents ordered newest-first."""
        ws_filter = str(UUID(str(workspace_id).strip())) if workspace_id else None
        results: list[IncidentDTO] = []
        for incident in self._incidents_by_id.values():
            if ws_filter is not None and str(incident.workspace_id) != ws_filter:
                continue
            if status is not None and incident.status != status:
                continue
            results.append(incident)
        results.sort(key=lambda item: item.started_at, reverse=True)
        return results
