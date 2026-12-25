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

import hashlib
import hmac
import json
import logging
import os
import re
import ssl
from datetime import datetime, timezone
from typing import Any, Mapping
from uuid import UUID

from pydantic import BaseModel, ValidationError

from app.incident.public import TelemetryAlertConsumer
from app.memory.public import TopologyEntityProjector
from app.shared.cloudevents import (
    TELEMETRY_SUBJECT_PATTERN,
    TOPOLOGY_SUBJECT_PATTERN,
    CloudEventEnvelope,
    TelemetryAlertObservedEvent,
    TopologyEntityUpsertedEvent,
    ensure_utc,
    parse_cloudevent,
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
_FRAC_TRUNC_RE = re.compile(r"(\.\d{6})\d+")


def _parse_iso_datetime_truncated(raw: str) -> datetime:
    """Parse an RFC3339/ISO-8601 timestamp string, truncating sub-microsecond digits."""
    cleaned = _FRAC_TRUNC_RE.sub(r"\1", raw.strip())
    if cleaned.endswith(("Z", "z")):
        cleaned = cleaned[:-1] + "+00:00"
    return ensure_utc(datetime.fromisoformat(cleaned))


def _normalize_time_utc_us(value: Any) -> str:
    """Normalize datetime or RFC3339 string to UTC microsecond format ``YYYY-MM-DDTHH:MM:SS.ffffffZ``."""
    if isinstance(value, datetime):
        return ensure_utc(value).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    if isinstance(value, str):
        raw = value.strip()
        if raw:
            try:
                parsed = _parse_iso_datetime_truncated(raw)
                return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            except ValueError:
                return raw
    return str(value)


def _normalize_iso_timestamp(value: Any) -> str:
    """Normalize datetime or ISO-8601 UTC string to canonical ``...Z`` format."""
    if isinstance(value, datetime):
        return ensure_utc(value).isoformat().replace("+00:00", "Z")
    if isinstance(value, str):
        raw = value.strip()
        if raw:
            try:
                parsed = _parse_iso_datetime_truncated(raw)
                return parsed.isoformat().replace("+00:00", "Z")
            except ValueError:
                return raw
    return str(value)


def _canonicalize_value(value: Any) -> Any:
    """Recursively normalize datetimes/UTC ISO strings for deterministic JSON hashing."""
    if isinstance(value, BaseModel):
        return _canonicalize_value(value.model_dump(mode="json"))
    if isinstance(value, datetime):
        return _normalize_iso_timestamp(value)
    if isinstance(value, Mapping):
        return {str(k): _canonicalize_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_canonicalize_value(item) for item in value]
    if isinstance(value, str) and ("T" in value) and (value.endswith("Z") or "+00:00" in value):
        try:
            parsed = _parse_iso_datetime_truncated(value)
            return parsed.isoformat().replace("+00:00", "Z")
        except ValueError:
            return value
    return value


def _extract_event_fields(
    event: CloudEventEnvelope | Mapping[str, Any],
) -> tuple[str, str, str, str, str, str, str, str, str, str]:
    """Return canonical v2 signing tuple plus provided signature.

    Returns ``(id, workspace_id, source, type, subject, specversion,
    datacontenttype, time_utc_us, data_sha256, sig)``.
    """
    if isinstance(event, CloudEventEnvelope):
        event_id = event.id.strip()
        workspace_id = event.workspaceid.strip()
        source = event.source.strip()
        event_type = event.type.strip()
        subject = (event.subject or "").strip()
        specversion = (event.specversion or "").strip()
        datacontenttype = (event.datacontenttype or "").strip()
        time_utc_us = _normalize_time_utc_us(event.time)
        raw_data = event.data
        raw_sig = event.im_event_sig
        if raw_sig is None and event.model_extra:
            raw_sig = event.model_extra.get("im_event_sig")
    elif isinstance(event, Mapping):
        event_id = str(event.get("id") or "").strip()
        workspace_id = str(
            event.get("workspaceid") or event.get("workspace_id") or ""
        ).strip()
        source = str(event.get("source") or "").strip()
        event_type = str(event.get("type") or "").strip()
        subject = str(event.get("subject") or "").strip()
        specversion = str(event.get("specversion") or "").strip()
        datacontenttype = str(event.get("datacontenttype") or "").strip()
        time_utc_us = _normalize_time_utc_us(event.get("time") or "")
        raw_data = event.get("data")
        raw_sig = event.get("im_event_sig")
    else:
        raise TypeError("event must be a CloudEventEnvelope or mapping")

    canonical_data = _canonicalize_value(raw_data if raw_data is not None else {})
    data_bytes = json.dumps(
        canonical_data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")
    data_sha256 = hashlib.sha256(data_bytes).hexdigest()
    sig_str = str(raw_sig).strip() if isinstance(raw_sig, str) else ""
    return (
        event_id,
        workspace_id,
        source,
        event_type,
        subject,
        specversion,
        datacontenttype,
        time_utc_us,
        data_sha256,
        sig_str,
    )


def compute_cloudevent_signature(
    event: CloudEventEnvelope | Mapping[str, Any],
    secret: str,
) -> str:
    """Compute canonical v2 HMAC-SHA256 ``im_event_sig`` matching Go control-plane (C3-01 / M3-01).

    Signs compact UTF-8 JSON array:
    ``["v2", id, workspace_id, source, type, subject, specversion, datacontenttype, time_utc_us, data_sha256]``.
    """
    clean_secret = (secret or "").strip()
    if not clean_secret:
        raise ValueError("secret must not be empty")
    (
        event_id,
        workspace_id,
        source,
        event_type,
        subject,
        specversion,
        datacontenttype,
        time_utc_us,
        data_sha256,
        _,
    ) = _extract_event_fields(event)
    canonical_tuple = json.dumps(
        [
            "v2",
            event_id,
            workspace_id,
            source,
            event_type,
            subject,
            specversion,
            datacontenttype,
            time_utc_us,
            data_sha256,
        ],
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hmac.new(
        clean_secret.encode("utf-8"),
        canonical_tuple,
        hashlib.sha256,
    ).hexdigest()


def verify_cloudevent_signature(
    event: CloudEventEnvelope | Mapping[str, Any],
    secret: str | None,
) -> bool:
    """Verify canonical v2 HMAC-SHA256 ``im_event_sig`` (C3-01 / M3-01).

    Covers ``subject``, ``specversion``, and ``datacontenttype`` in addition to
    ``id``, ``workspace_id``, ``source``, ``type``, microsecond UTC ``time``, and
    ``data_sha256``. Fails closed if ``secret`` or ``im_event_sig`` is missing/empty.
    """
    clean_secret = (secret or "").strip()
    if not clean_secret:
        return False
    try:
        (
            event_id,
            workspace_id,
            source,
            event_type,
            subject,
            specversion,
            datacontenttype,
            time_utc_us,
            data_sha256,
            provided_sig,
        ) = _extract_event_fields(event)
    except Exception:
        return False
    if (
        not provided_sig
        or not event_id
        or not workspace_id
        or not source
        or not event_type
        or not specversion
        or not datacontenttype
        or not time_utc_us
    ):
        return False

    candidate = provided_sig
    for prefix in ("sha256=", "v2=", "v1="):
        if candidate.lower().startswith(prefix):
            candidate = candidate[len(prefix) :].strip()
            break
    if not candidate:
        return False

    canonical_tuple = json.dumps(
        [
            "v2",
            event_id,
            workspace_id,
            source,
            event_type,
            subject,
            specversion,
            datacontenttype,
            time_utc_us,
            data_sha256,
        ],
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    expected = hmac.new(
        clean_secret.encode("utf-8"),
        canonical_tuple,
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(candidate.lower(), expected.lower())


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
        self._strict_source_verification = (
            bool(strict_source_verification)
            if strict_source_verification is not None
            else os.getenv("INTERMIND_EVENT_SIGNING_STRICT", "").strip().lower() in _TRUTHY
        )
        self._nc: Any | None = None
        self._subs: list[Any] = []

    def _evaluate_source_trust(self, event: CloudEventEnvelope) -> bool | None:
        """Verify HMAC-SHA256 ``im_event_sig`` for control-plane sources when verification is active.

        Returns:
            ``True`` if signature verified validly,
            ``False`` if event claims ``urn:intermind:control-plane:*`` without a valid signature
            when signing secret or strict mode is enabled,
            ``None`` if signing verification is not enabled and event is not downgraded.
        """
        claims_control_plane = event.source.strip().startswith(CONTROL_PLANE_SOURCE_PREFIX)
        verification_active = bool(self._event_signing_secret) or self._strict_source_verification
        if not verification_active:
            return None
        if not claims_control_plane:
            return False
        if verify_cloudevent_signature(event, self._event_signing_secret):
            return True
        logger.warning(
            "Downgrading unsigned or invalidly signed control-plane CloudEvent id=%s source=%s to QUARANTINED/TAINTED",
            event.id,
            event.source,
        )
        return False

    async def dispatch_message(
        self,
        subject: str,
        payload: str | bytes,
    ) -> dict[str, Any]:
        """Route a single NATS message payload by subject with strict workspace binding."""
        parts = subject.split(".")
        if (
            len(parts) == 5
            and parts[0] == "intermind"
            and parts[1] == "v1"
            and parts[3] == "topology"
            and parts[4] == "entity_upserted"
        ):
            event = parse_cloudevent(payload, TopologyEntityUpsertedEvent)
            _assert_subject_workspace_match(parts[2], event.workspaceid)
            source_verified = self._evaluate_source_trust(event)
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
            event = parse_cloudevent(payload, TelemetryAlertObservedEvent)
            _assert_subject_workspace_match(parts[2], event.workspaceid)
            source_verified = self._evaluate_source_trust(event)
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
