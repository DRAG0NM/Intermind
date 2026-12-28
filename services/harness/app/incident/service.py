"""Incident domain service with deterministic fingerprinting and Singleflight dedup."""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from datetime import datetime, timedelta
from typing import Any, Mapping, Sequence
from uuid import UUID

from app.incident.fingerprinter import compute_l1_exact_key
from app.incident.models import IncidentDTO, PrefetchSnapshotDTO
from app.shared.cloudevents import ensure_utc

_SEVERITY_MAP: dict[str, str] = {
    "critical": "p0",
    "high": "p1",
    "error": "p1",
    "medium": "p2",
    "warning": "p2",
    "low": "p3",
    "info": "info",
    "p0": "p0",
    "p1": "p1",
    "p2": "p2",
    "p3": "p3",
}


def normalize_incident_severity(raw_severity: str) -> str:
    """Map CloudEvent telemetry severity values to canonical IncidentDTO severity."""
    return _SEVERITY_MAP.get(raw_severity.strip().lower(), "p2")


DEFAULT_MAX_INCIDENTS = 4096


def _normalize_workspace_key(workspace_id: UUID | str) -> str:
    """Return canonical string key for workspace-scoped incident indexing."""
    raw = str(workspace_id).strip()
    if not raw:
        raise ValueError("IM_AUTH_WORKSPACE_REQUIRED: workspace_id is required")
    try:
        return str(UUID(raw))
    except ValueError:
        return raw


class IncidentService:
    """Creates and correlates incident episodes with Singleflight alert deduplication."""

    def __init__(
        self,
        *,
        dedup_window: timedelta = timedelta(minutes=15),
        pg_repo: Any | None = None,
        max_incidents: int = DEFAULT_MAX_INCIDENTS,
    ) -> None:
        if isinstance(max_incidents, bool) or max_incidents < 1:
            raise ValueError("max_incidents must be >= 1")
        self._dedup_window = dedup_window
        self._pg_repo = pg_repo
        self._max_incidents = max_incidents
        self._lock = asyncio.Lock()
        # H-01/H-02: Scope incident index by (str(workspace_id), incident_id).
        self._incidents_by_id: OrderedDict[tuple[str, str], IncidentDTO] = OrderedDict()
        self._active_by_fingerprint: dict[str, tuple[str, datetime]] = {}
        self._inflight: dict[str, asyncio.Future[IncidentDTO]] = {}

    def _store_incident_locked(
        self,
        incident: IncidentDTO,
        last_seen: datetime,
    ) -> None:
        """Insert or update an incident while enforcing max_incidents FIFO/LRU cap."""
        ws_key = _normalize_workspace_key(incident.workspace_id)
        incident_id = incident.incident_id
        composite_key = (ws_key, incident_id)
        if composite_key in self._incidents_by_id:
            self._incidents_by_id.move_to_end(composite_key)
        else:
            while len(self._incidents_by_id) >= self._max_incidents:
                (_, evicted_id), evicted = self._incidents_by_id.popitem(last=False)
                active = self._active_by_fingerprint.get(evicted.fingerprint)
                if active is not None and active[0] == evicted_id:
                    del self._active_by_fingerprint[evicted.fingerprint]
        self._incidents_by_id[composite_key] = incident
        self._active_by_fingerprint[incident.fingerprint] = (incident_id, last_seen)

    @property
    def pg_repo(self) -> Any | None:
        return self._pg_repo

    def set_pg_repo(self, pg_repo: Any | None) -> None:
        """Attach or detach a PostgreSQL incident repository."""
        self._pg_repo = pg_repo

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
        return compute_l1_exact_key(
            workspace_id=workspace_id,
            primary_urn=primary_urn,
            alert_codes=alert_codes,
            symptom_key=symptom_key,
        )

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
            severity=normalize_incident_severity(severity),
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
        ws_key = _normalize_workspace_key(workspace_id)
        async with self._lock:
            active_entry = self._active_by_fingerprint.get(fingerprint)
            if active_entry is not None:
                existing_id, last_seen = active_entry
                existing = self._incidents_by_id.get((ws_key, existing_id))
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
            if self._pg_repo is not None:
                await self._pg_repo.upsert_incident(incident)
            async with self._lock:
                self._store_incident_locked(incident, started_utc)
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

    def _resolve_incident_key(
        self,
        incident_id: str,
        workspace_id: str | UUID | None = None,
    ) -> tuple[str, str] | None:
        """Resolve an incident key strictly within workspace_id when given, else only if unambiguous."""
        if workspace_id is not None:
            ws_key = _normalize_workspace_key(workspace_id)
            key = (ws_key, incident_id)
            return key if key in self._incidents_by_id else None
        matches = [key for key in self._incidents_by_id if key[1] == incident_id]
        if len(matches) == 1:
            return matches[0]
        return None

    def get_incident(
        self,
        incident_id: str,
        workspace_id: str | UUID | None = None,
    ) -> IncidentDTO | None:
        """Return an ingested incident by ID, strictly scoped to workspace_id when provided."""
        key = self._resolve_incident_key(incident_id, workspace_id=workspace_id)
        if key is None:
            return None
        return self._incidents_by_id.get(key)

    def has_incident_in_other_workspace(
        self,
        incident_id: str,
        workspace_id: str | UUID,
    ) -> bool:
        """Return True if ``incident_id`` exists in any workspace other than ``workspace_id``."""
        ws_key = _normalize_workspace_key(workspace_id)
        return any(
            k_id == incident_id and k_ws != ws_key
            for (k_ws, k_id) in self._incidents_by_id
        )

    def register_incident(self, incident: IncidentDTO) -> IncidentDTO:
        """Store or replace an incident episode in the in-memory index."""
        self._store_incident_locked(incident, incident.started_at)
        return incident

    def update_status(
        self,
        incident_id: str,
        status: str,
        workspace_id: str | UUID | None = None,
    ) -> IncidentDTO | None:
        """Update an existing incident's lifecycle status while validating invariants."""
        key = self._resolve_incident_key(incident_id, workspace_id=workspace_id)
        if key is None:
            return None
        existing = self._incidents_by_id.get(key)
        if existing is None:
            return None
        updated = IncidentDTO.model_validate(
            {**existing.model_dump(), "status": status}
        )
        self._incidents_by_id[key] = updated
        return updated

    def record_simulated_remediation(
        self,
        incident_id: str,
        metadata: Mapping[str, Any],
        workspace_id: str | UUID | None = None,
    ) -> IncidentDTO | None:
        """Attach simulated remediation metadata without mutating incident lifecycle status."""
        key = self._resolve_incident_key(incident_id, workspace_id=workspace_id)
        if key is None:
            return None
        existing = self._incidents_by_id.get(key)
        if existing is None:
            return None
        updated = existing.model_copy(
            update={"last_simulated_remediation": dict(metadata)}
        )
        self._incidents_by_id[key] = updated
        return updated

    def list_incidents(
        self,
        *,
        workspace_id: UUID | str | None = None,
        status: str | None = None,
    ) -> list[IncidentDTO]:
        """List correlated incidents strictly scoped to an explicit workspace_id."""
        if workspace_id is None or not str(workspace_id).strip():
            raise ValueError("IM_AUTH_WORKSPACE_REQUIRED: workspace_id is required")
        ws_filter = str(UUID(str(workspace_id).strip()))
        results: list[IncidentDTO] = []
        for incident in self._incidents_by_id.values():
            if str(incident.workspace_id) != ws_filter:
                continue
            if status is not None and incident.status != status:
                continue
            results.append(incident)
        results.sort(key=lambda item: item.started_at, reverse=True)
        return results
