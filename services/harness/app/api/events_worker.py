"""NATS JetStream CQRS event worker for Intermind v1.5 harness (H-10 & H2-14 hardened).

Consumes CloudEvents 1.0 JSON envelopes from:
- ``intermind.v1.*.topology.entity_upserted`` -> ``TopologyEntityProjector``
- ``intermind.v1.*.telemetry.alert_observed`` -> ``TelemetryAlertConsumer``

Hardening invariants:
- Validates that the NATS subject workspace segment strictly matches ``event.workspaceid``.
- Supports optional NATS auth/TLS (``NATS_TOKEN``, ``NATS_USER``, ``NATS_PASSWORD``,
  ``NATS_TLS_ENABLED``).
- Verifies HMAC-SHA256 ``im_event_sig`` over canonical
  ``(id, workspace_id, source, type, time, data_sha256)``.
- When ``INTERMIND_EVENT_SIGNING_SECRET`` is configured or strict source verification is
  enabled, any CloudEvent claiming ``source="urn:intermind:control-plane:*"`` WITHOUT a
  valid ``im_event_sig`` is downgraded to untrusted (``tainted=True`` / ``QUARANTINED``;
  NEVER written as ``CLEAN`` / ``VERIFIED``).
"""

from __future__ import annotations

import json
import logging
import os
import ssl
from typing import Any, Mapping
from uuid import UUID

from pydantic import ValidationError

from app.incident.public import TelemetryAlertConsumer
from app.memory.public import TopologyEntityProjector
from app.shared.cloudevents import (
    TELEMETRY_ALERT_OBSERVED_TYPE,
    TELEMETRY_SUBJECT_PATTERN,
    TOPOLOGY_ENTITY_UPSERTED_TYPE,
    TOPOLOGY_SUBJECT_PATTERN,
    CloudEventEnvelope,
    TelemetryAlertObservedEvent,
    TopologyEntityUpsertedEvent,
    compute_cloudevent_signature,
    extract_cloudevent_signing_fields as _extract_event_fields,
    normalize_time_utc_us as _normalize_time_utc_us,
    parse_cloudevent,
    parse_event_signing_keyring,
    parse_iso_datetime_truncated as _parse_iso_datetime_truncated,
    strip_unsigned_extensions,
    verify_cloudevent_raw_json,
    verify_cloudevent_signature,
    verify_cloudevent_signature_keyring,
)
from app.shared.types import TaintLevel

logger = logging.getLogger(__name__)

TOPOLOGY_SUBJECT = TOPOLOGY_SUBJECT_PATTERN
TELEMETRY_SUBJECT = TELEMETRY_SUBJECT_PATTERN
DEFAULT_STREAM_NAME = "INTERMIND_EVENTS"
DEFAULT_DURABLE_TOPOLOGY = "harness-topology-projector"
DEFAULT_DURABLE_TELEMETRY = "harness-telemetry-consumer"
CONTROL_PLANE_SOURCE_PREFIX = "urn:intermind:control-plane:"

_TRUTHY = frozenset({"1", "true", "yes"})


def _decode_raw_json_object(payload: str | bytes | bytearray | Mapping[str, Any]) -> dict[str, Any]:
    """Decode raw CloudEvent JSON bytes/str into a dict without mutating nested timestamp strings."""
    if isinstance(payload, Mapping):
        return dict(payload)
    try:
        if isinstance(payload, (bytes, bytearray)):
            decoded = json.loads(bytes(payload).decode("utf-8"))
        elif isinstance(payload, str):
            decoded = json.loads(payload)
        else:
            raise ValueError(f"Unsupported CloudEvent payload type: {type(payload).__name__}")
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid CloudEvent JSON payload: {exc}") from exc
    if not isinstance(decoded, dict):
        raise ValueError("CloudEvent JSON payload must be a JSON object")
    return decoded


def build_nats_connect_kwargs(
    *,
    token: str = "",
    user: str = "",
    password: str = "",
    tls_enabled: bool = False,
) -> dict[str, Any]:
    """Build optional auth/TLS kwargs for ``nats.connect(...)``."""
    kwargs: dict[str, Any] = {}
    if token.strip():
        kwargs["token"] = token.strip()
    if user.strip():
        kwargs["user"] = user.strip()
    if password.strip():
        kwargs["password"] = password.strip()
    if tls_enabled:
        kwargs["tls"] = ssl.create_default_context()
    return kwargs


def _assert_subject_workspace_match(subject_workspace: str, event_workspace_id: str) -> None:
    """Reject envelopes whose NATS subject workspace disagrees with event.workspaceid."""
    try:
        subj_ws = str(UUID(subject_workspace.strip()))
        env_ws = str(UUID(event_workspace_id.strip()))
    except ValueError as exc:
        raise ValueError(f"Invalid workspace UUID in subject/event: {exc}") from exc
    if subj_ws != env_ws:
        raise ValueError(
            f"Subject workspace '{subj_ws}' does not match event.workspaceid '{env_ws}'"
        )


def _derive_subject_from_raw_event(raw_event: Mapping[str, Any]) -> str:
    """Resolve NATS subject from raw CloudEvent JSON envelope."""
    explicit_subject = str(raw_event.get("subject") or "").strip()
    if explicit_subject:
        return explicit_subject
    ws = str(raw_event.get("workspaceid") or raw_event.get("workspace_id") or "").strip()
    event_type = str(raw_event.get("type") or "").strip()
    if ws and event_type == TOPOLOGY_ENTITY_UPSERTED_TYPE:
        return f"intermind.v1.{ws}.topology.entity_upserted"
    if ws and event_type == TELEMETRY_ALERT_OBSERVED_TYPE:
        return f"intermind.v1.{ws}.telemetry.alert_observed"
    raise ValueError(
        f"Cannot derive NATS subject from CloudEvent type='{event_type}' workspaceid='{ws}'"
    )


class HarnessEventsWorker:
    """Subscribes to NATS JetStream subjects and routes CloudEvents 1.0 envelopes."""

    def __init__(
        self,
        *,
        projector: TopologyEntityProjector,
        alert_consumer: TelemetryAlertConsumer,
        nats_url: str = "nats://localhost:4222",
        stream_name: str = DEFAULT_STREAM_NAME,
        nats_token: str | None = None,
        nats_user: str | None = None,
        nats_password: str | None = None,
        nats_tls_enabled: bool | None = None,
        event_signing_secret: str | None = None,
        signing_keyring: Mapping[str, str] | None = None,
        strict_source_verification: bool | None = None,
    ) -> None:
        self._projector = projector
        self._alert_consumer = alert_consumer
        self._nats_url = nats_url
        self._stream_name = stream_name
        self._nats_token = (
            nats_token if nats_token is not None else os.getenv("NATS_TOKEN", "").strip()
        )
        self._nats_user = (
            nats_user if nats_user is not None else os.getenv("NATS_USER", "").strip()
        )
        self._nats_password = (
            nats_password
            if nats_password is not None
            else os.getenv("NATS_PASSWORD", "").strip()
        )
        self._nats_tls_enabled = (
            bool(nats_tls_enabled)
            if nats_tls_enabled is not None
            else os.getenv("NATS_TLS_ENABLED", "").strip().lower() in _TRUTHY
        )
        self._event_signing_secret = (
            event_signing_secret
            if event_signing_secret is not None
            else os.getenv("INTERMIND_EVENT_SIGNING_SECRET", "").strip()
        )
        self._signing_keyring: dict[str, str] = (
            {
                str(k).strip(): str(v).strip()
                for k, v in signing_keyring.items()
                if str(k).strip() and str(v).strip()
            }
            if signing_keyring is not None
            else parse_event_signing_keyring(
                os.getenv("INTERMIND_EVENT_SIGNING_KEYS", "")
            )
        )
        self._strict_source_verification = (
            bool(strict_source_verification)
            if strict_source_verification is not None
            else os.getenv("INTERMIND_EVENT_SIGNING_STRICT", "").strip().lower() in _TRUTHY
        )
        self._nc: Any | None = None
        self._subs: list[Any] = []

    def _evaluate_source_trust(
        self,
        event: CloudEventEnvelope | Mapping[str, Any],
    ) -> bool | None:
        """Verify HMAC-SHA256 ``im_event_sig`` for control-plane sources when verification is active.

        ALWAYS prefer passing the raw JSON-decoded dict BEFORE Pydantic validation
        so nested timestamp strings inside ``data`` are hashed verbatim (C3-01).

        Returns:
            ``True`` if signature verified validly,
            ``False`` if event claims ``urn:intermind:control-plane:*`` without a valid signature
            when signing secret or strict mode is enabled,
            ``None`` if signing verification is not enabled and event is not downgraded.
        """
        if isinstance(event, CloudEventEnvelope):
            source = event.source.strip()
            event_id = event.id
        elif isinstance(event, Mapping):
            source = str(event.get("source") or "").strip()
            event_id = str(event.get("id") or "")
        else:
            raise TypeError("event must be a CloudEventEnvelope or mapping")

        claims_control_plane = source.startswith(CONTROL_PLANE_SOURCE_PREFIX)
        verification_active = (
            bool(self._event_signing_secret)
            or bool(self._signing_keyring)
            or self._strict_source_verification
        )
        if not verification_active:
            return None
        if not claims_control_plane:
            return False
        if self._signing_keyring:
            if verify_cloudevent_signature_keyring(
                event,
                keyring=self._signing_keyring,
                fallback_secret=self._event_signing_secret or None,
            ):
                return True
        elif verify_cloudevent_signature(event, self._event_signing_secret):
            return True
        logger.warning(
            "Downgrading unsigned or invalidly signed control-plane CloudEvent id=%s source=%s to QUARANTINED/TAINTED",
            event_id,
            source,
        )
        return False

    async def handle_raw_message(
        self,
        raw_bytes: str | bytes | bytearray | Mapping[str, Any],
        *,
        subject: str | None = None,
    ) -> dict[str, Any]:
        """Verify raw CloudEvent JSON BEFORE Pydantic validation and dispatch by subject (C3-01)."""
        raw_dict = _decode_raw_json_object(raw_bytes)
        resolved_subject = subject.strip() if subject and subject.strip() else _derive_subject_from_raw_event(raw_dict)
        return await self.dispatch_message(resolved_subject, raw_dict)

    async def dispatch_message(
        self,
        subject: str,
        payload: str | bytes | bytearray | Mapping[str, Any],
    ) -> dict[str, Any]:
        """Route a single NATS message payload by subject with strict workspace binding.

        Runs cryptographic signature verification on the raw JSON dict BEFORE
        Pydantic validates/parses nested timestamp fields (C3-01).
        """
        parts = subject.split(".")
        if (
            len(parts) == 5
            and parts[0] == "intermind"
            and parts[1] == "v1"
            and parts[3] == "topology"
            and parts[4] == "entity_upserted"
        ):
            raw_dict = _decode_raw_json_object(payload)
            source_verified = self._evaluate_source_trust(raw_dict)
            sanitized_dict = strip_unsigned_extensions(raw_dict)
            event = parse_cloudevent(sanitized_dict, TopologyEntityUpsertedEvent)
            _assert_subject_workspace_match(parts[2], event.workspaceid)
            facts = await self._projector.handle_event(
                event,
                source_verified=source_verified,
            )
            return {
                "handler": "topology.entity_upserted",
                "projectedCount": len(facts),
                "factIds": [str(f.id) for f in facts if f.id is not None],
                "sourceVerified": source_verified is not False,
                "tainted": any(f.taint_level != TaintLevel.CLEAN for f in facts),
                "memtxZones": [f.memtx_zone.value for f in facts],
            }

        if (
            len(parts) == 5
            and parts[0] == "intermind"
            and parts[1] == "v1"
            and parts[3] == "telemetry"
            and parts[4] == "alert_observed"
        ):
            raw_dict = _decode_raw_json_object(payload)
            source_verified = self._evaluate_source_trust(raw_dict)
            sanitized_dict = strip_unsigned_extensions(raw_dict)
            event = parse_cloudevent(sanitized_dict, TelemetryAlertObservedEvent)
            _assert_subject_workspace_match(parts[2], event.workspaceid)
            incident = await self._alert_consumer.handle_event(event)
            return {
                "handler": "telemetry.alert_observed",
                "incidentId": incident.incident_id,
                "fingerprint": incident.fingerprint,
                "sourceVerified": source_verified is not False,
                "tainted": True if source_verified is False else bool(
                    incident.prefetch.tainted if incident.prefetch else True
                ),
            }

        raise ValueError(f"Unsupported NATS subject: {subject}")

    async def _handle_nats_msg(self, msg: Any) -> None:
        try:
            await self.dispatch_message(msg.subject, msg.data)
            await msg.ack()
        except (ValidationError, ValueError) as exc:
            logger.warning(
                "Terminating invalid CloudEvent on %s: %s", msg.subject, exc
            )
            await msg.term()
        except Exception:
            logger.exception(
                "Transient error handling CloudEvent on %s; requesting redelivery",
                msg.subject,
            )
            await msg.nak()

    async def start(self) -> None:
        """Connect to NATS JetStream with optional auth/TLS and bind durable CQRS consumers."""
        import nats

        connect_kwargs = build_nats_connect_kwargs(
            token=self._nats_token,
            user=self._nats_user,
            password=self._nats_password,
            tls_enabled=self._nats_tls_enabled,
        )
        self._nc = await nats.connect(self._nats_url, **connect_kwargs)
        js = self._nc.jetstream()
        topo_sub = await js.subscribe(
            TOPOLOGY_SUBJECT,
            durable=DEFAULT_DURABLE_TOPOLOGY,
            stream=self._stream_name,
            cb=self._handle_nats_msg,
            manual_ack=True,
        )
        alert_sub = await js.subscribe(
            TELEMETRY_SUBJECT,
            durable=DEFAULT_DURABLE_TELEMETRY,
            stream=self._stream_name,
            cb=self._handle_nats_msg,
            manual_ack=True,
        )
        self._subs = [topo_sub, alert_sub]

    async def stop(self) -> None:
        """Unsubscribe from JetStream and drain the NATS connection."""
        for sub in self._subs:
            await sub.unsubscribe()
        self._subs = []
        if self._nc is not None:
            await self._nc.drain()
            self._nc = None


__all__ = [
    "CONTROL_PLANE_SOURCE_PREFIX",
    "DEFAULT_DURABLE_TELEMETRY",
    "DEFAULT_DURABLE_TOPOLOGY",
    "DEFAULT_STREAM_NAME",
    "HarnessEventsWorker",
    "TELEMETRY_SUBJECT",
    "TOPOLOGY_SUBJECT",
    "_extract_event_fields",
    "_normalize_time_utc_us",
    "_parse_iso_datetime_truncated",
    "build_nats_connect_kwargs",
    "compute_cloudevent_signature",
    "verify_cloudevent_raw_json",
    "verify_cloudevent_signature",
]
