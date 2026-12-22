"""CloudEvents consumer feeding ``telemetry.alert.observed.v1`` into IncidentService."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from app.incident.models import IncidentDTO
from app.incident.service import IncidentService
from app.shared.cloudevents import TelemetryAlertObservedEvent, parse_cloudevent
from app.shared.db import _validate_workspace_id


class TelemetryAlertConsumer:
    """Validates CloudEvents 1.0 alert envelopes and correlates them into incidents."""

    def __init__(self, incident_service: IncidentService) -> None:
        self._incident_service = incident_service

    async def handle_raw_event(
        self,
        raw_payload: str | bytes | dict[str, Any],
    ) -> IncidentDTO:
        """Validate a raw CloudEvent 1.0 JSON payload and ingest the alert."""
        event = parse_cloudevent(raw_payload, TelemetryAlertObservedEvent)
        return await self.handle_event(event)

    async def handle_event(
        self,
        event: TelemetryAlertObservedEvent,
    ) -> IncidentDTO:
        """Ingest a validated TelemetryAlertObservedEvent via IncidentService."""
        ws_uuid = UUID(_validate_workspace_id(event.workspaceid))
        data = event.data

        alert_codes: list[str] = []
        for label_key in ("alert_code", "alertname", "code"):
            val = data.labels.get(label_key)
            if val and val.strip():
                alert_codes.append(val.strip())
        if not alert_codes:
            alert_codes.append(data.fingerprint)

        return await self._incident_service.ingest_alert(
            workspace_id=ws_uuid,
            alert_id=data.alert_id,
            target_urn=data.target_urn,
            title=data.title,
            severity=data.severity,
            starts_at=data.starts_at,
            source_system=data.source_system,
            alert_codes=alert_codes,
            symptom_key=data.fingerprint,
            summary=data.summary,
            labels=data.labels,
            annotations=data.annotations,
        )
