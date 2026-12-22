"""Incident domain service with deterministic fingerprinting."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime
from typing import Sequence
from uuid import UUID

from app.incident.models import IncidentDTO, PrefetchSnapshotDTO

_VOLATILE_TOKENS = re.compile(
    r"(\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"
    r"|\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b"
    r"|\b\d{10,13}\b)",
    re.IGNORECASE,
)


def _normalize_token(value: str) -> str:
    cleaned = _VOLATILE_TOKENS.sub("", value.strip().lower())
    return re.sub(r"\s+", " ", cleaned).strip()


class IncidentService:
    """Creates incident episodes and deterministic deduplication fingerprints."""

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
            started_at=started_at,
            alert_codes=sorted_codes,
            prefetch=prefetch,
        )
