"""CloudEvents 1.0 envelope and contract payload models for NATS JetStream CQRS.

Mirrors ``v2/contracts/events/cloudevent.schema.json``,
``topology.entity_upserted.v1.schema.json``, and
``telemetry.alert_observed.v1.schema.json``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field, field_validator

TOPOLOGY_ENTITY_UPSERTED_TYPE = "topology.entity.upserted.v1"
TELEMETRY_ALERT_OBSERVED_TYPE = "telemetry.alert.observed.v1"

TOPOLOGY_SUBJECT_PATTERN = "intermind.v1.*.topology.entity_upserted"
TELEMETRY_SUBJECT_PATTERN = "intermind.v1.*.telemetry.alert_observed"

_EVENT_TYPE_RE = r"^[a-z0-9_]+\.[a-z0-9_]+\.[a-z0-9_]+\.v[0-9]+$"
_SUBJECT_RE = r"^intermind\.v1\.[a-zA-Z0-9_-]+\.[a-z0-9_]+\.[a-z0-9_]+$"
_URN_RE = r"^urn:[a-z0-9-]+:"
_FRAC_TRUNC_RE = re.compile(r"(\.\d{6})\d+")

TEvent = TypeVar("TEvent", bound="CloudEventEnvelope")


def ensure_utc(dt: datetime) -> datetime:
    """Normalize a datetime to timezone-aware UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_iso_datetime_truncated(raw: str) -> datetime:
    """Parse an RFC3339/ISO-8601 timestamp string, truncating sub-microsecond digits."""
    cleaned = _FRAC_TRUNC_RE.sub(r"\1", raw.strip())
    if cleaned.endswith(("Z", "z")):
        cleaned = cleaned[:-1] + "+00:00"
    return ensure_utc(datetime.fromisoformat(cleaned))


def normalize_time_utc_us(value: Any) -> str:
    """Normalize datetime or RFC3339 string to UTC microsecond format ``YYYY-MM-DDTHH:MM:SS.ffffffZ``."""
    if isinstance(value, datetime):
        return ensure_utc(value).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    if isinstance(value, str):
        raw = value.strip()
        if raw:
            try:
                parsed = parse_iso_datetime_truncated(raw)
                return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            except ValueError:
                return raw
    return str(value)


def _coerce_utc_datetime(value: Any) -> Any:
    if isinstance(value, str):
        try:
            return parse_iso_datetime_truncated(value)
        except ValueError:
            return value
    if isinstance(value, datetime):
        return ensure_utc(value)
    return value


class CloudEventEnvelope(BaseModel):
    """CloudEvents 1.0 envelope matching contracts/events/cloudevent.schema.json."""

    model_config = ConfigDict(extra="allow", frozen=True)

    specversion: Literal["1.0"]
    id: str = Field(min_length=1)
    source: str = Field(min_length=1)
    type: str = Field(pattern=_EVENT_TYPE_RE)
    subject: str | None = Field(default=None, pattern=_SUBJECT_RE)
    time: datetime
    datacontenttype: Literal["application/json"]
    workspaceid: str = Field(min_length=1)
    traceparent: str | None = None
    im_event_sig: str | None = None
    extensions: dict[str, Any] | None = None
    data: dict[str, Any]

    @field_validator("time", mode="before")
    @classmethod
    def _normalize_time(cls, value: Any) -> Any:
        return _coerce_utc_datetime(value)


class TopologyRelation(BaseModel):
    """Directed relation in topology.entity_upserted.v1."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    relation_type: str = Field(min_length=1)
    target_urn: str = Field(pattern=_URN_RE)


class TopologyEntityUpsertedData(BaseModel):
    """Payload matching topology.entity_upserted.v1.schema.json."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    entity_urn: str = Field(pattern=_URN_RE)
    entity_kind: str = Field(min_length=1)
    name: str = Field(min_length=1)
    version: int = Field(ge=1)
    observed_at: datetime
    labels: dict[str, str] = Field(default_factory=dict)
    properties: dict[str, Any] = Field(default_factory=dict)
    relations: list[TopologyRelation] = Field(default_factory=list)

    @field_validator("observed_at", mode="before")
    @classmethod
    def _normalize_observed_at(cls, value: Any) -> Any:
        return _coerce_utc_datetime(value)


class TopologyEntityUpsertedEvent(CloudEventEnvelope):
    """Validated CloudEvent 1.0 envelope for cp.topology entity upserts."""

    type: Literal["topology.entity.upserted.v1"]
    subject: str | None = Field(
        default=None,
        pattern=r"^intermind\.v1\.[a-zA-Z0-9_-]+\.topology\.entity_upserted$",
    )
    data: TopologyEntityUpsertedData  # type: ignore[assignment]


class TelemetryAlertObservedData(BaseModel):
    """Payload matching telemetry.alert_observed.v1.schema.json."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    alert_id: str = Field(min_length=1)
    fingerprint: str = Field(min_length=1)
    severity: Literal["info", "warning", "error", "critical"]
    title: str = Field(min_length=1)
    summary: str | None = None
    target_urn: str = Field(pattern=_URN_RE)
    source_system: str = Field(min_length=1)
    starts_at: datetime
    ends_at: datetime | None = None
    labels: dict[str, str] = Field(default_factory=dict)
    annotations: dict[str, str] = Field(default_factory=dict)

    @field_validator("starts_at", mode="before")
    @classmethod
    def _normalize_starts_at(cls, value: Any) -> Any:
        return _coerce_utc_datetime(value)

    @field_validator("ends_at", mode="before")
    @classmethod
    def _normalize_ends_at(cls, value: Any) -> Any:
        return _coerce_utc_datetime(value) if value is not None else None


class TelemetryAlertObservedEvent(CloudEventEnvelope):
    """Validated CloudEvent 1.0 envelope for cp.telemetry alert observations."""

    type: Literal["telemetry.alert.observed.v1"]
    subject: str | None = Field(
        default=None,
        pattern=r"^intermind\.v1\.[a-zA-Z0-9_-]+\.telemetry\.alert_observed$",
    )
    data: TelemetryAlertObservedData  # type: ignore[assignment]


def _canonicalize_data_for_hashing(value: Any) -> Any:
    """Prepare ``data`` for compact sorted-key UTF-8 JSON hashing without mutating strings.

    Preserves raw JSON strings (including nanosecond RFC3339 timestamps such as
    ``observed_at``) verbatim so ``data_sha256`` matches Go's ``canonicalJSONBytes``
    bit-for-bit (C3-01).
    """
    if isinstance(value, BaseModel):
        return _canonicalize_data_for_hashing(value.model_dump(mode="json"))
    if isinstance(value, datetime):
        return ensure_utc(value).isoformat().replace("+00:00", "Z")
    if isinstance(value, Mapping):
        return {str(k): _canonicalize_data_for_hashing(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_canonicalize_data_for_hashing(item) for item in value]
    return value


def _extract_signature_value(event: CloudEventEnvelope | Mapping[str, Any]) -> str:
    """Extract ``im_event_sig`` preferring top-level attribute, falling back to ``extensions``."""
    raw_sig: Any = None
    if isinstance(event, CloudEventEnvelope):
        raw_sig = event.im_event_sig
        if not (isinstance(raw_sig, str) and raw_sig.strip()) and event.model_extra:
            raw_sig = event.model_extra.get("im_event_sig")
        if not (isinstance(raw_sig, str) and raw_sig.strip()):
            ext = event.extensions
            if not isinstance(ext, Mapping) and event.model_extra:
                ext = event.model_extra.get("extensions")
            if isinstance(ext, Mapping):
                raw_sig = ext.get("im_event_sig")
    elif isinstance(event, Mapping):
        raw_sig = event.get("im_event_sig")
        if not (isinstance(raw_sig, str) and raw_sig.strip()):
            ext = event.get("extensions")
            if isinstance(ext, Mapping):
                raw_sig = ext.get("im_event_sig")
    return raw_sig.strip() if isinstance(raw_sig, str) else ""


def extract_cloudevent_signing_fields(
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
        time_utc_us = normalize_time_utc_us(event.time)
        raw_data: Any = event.data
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
        time_utc_us = normalize_time_utc_us(event.get("time") or "")
        raw_data = event.get("data")
    else:
        raise TypeError("event must be a CloudEventEnvelope or mapping")

    canonical_data = _canonicalize_data_for_hashing(raw_data if raw_data is not None else {})
    data_bytes = json.dumps(
        canonical_data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")
    data_sha256 = hashlib.sha256(data_bytes).hexdigest()
    sig_str = _extract_signature_value(event)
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
    ) = extract_cloudevent_signing_fields(event)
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

    Checks top-level ``im_event_sig`` first, falling back to
    ``extensions["im_event_sig"]``. Preserves raw string fields inside ``data``
    (such as Go nanosecond RFC3339 ``observed_at`` timestamps) verbatim when
    computing ``data_sha256``. Fails closed if ``secret`` or signature is missing.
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
        ) = extract_cloudevent_signing_fields(event)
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


def verify_cloudevent_raw_json(
    raw_json: str | bytes | bytearray | Mapping[str, Any],
    secret: str | None,
) -> bool:
    """Verify a raw JSON CloudEvent payload BEFORE Pydantic parses or mutates nested fields (C3-01)."""
    if isinstance(raw_json, Mapping):
        return verify_cloudevent_signature(raw_json, secret)
    try:
        if isinstance(raw_json, (bytes, bytearray)):
            decoded = json.loads(bytes(raw_json).decode("utf-8"))
        elif isinstance(raw_json, str):
            decoded = json.loads(raw_json)
        else:
            return False
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError):
        return False
    if not isinstance(decoded, Mapping):
        return False
    return verify_cloudevent_signature(decoded, secret)


def parse_cloudevent(raw: str | bytes | dict[str, Any], model_cls: type[TEvent]) -> TEvent:
    """Validate a raw JSON string, bytes, or dict as a typed CloudEvent 1.0 envelope."""
    if isinstance(raw, (bytes, bytearray)):
        return model_cls.model_validate_json(raw)
    if isinstance(raw, str):
        return model_cls.model_validate_json(raw)
    return model_cls.model_validate(raw)


def compute_provenance_hash(
    envelope: CloudEventEnvelope,
    fact_key: str,
    fact_value: dict[str, Any],
) -> str:
    """Compute a deterministic SHA-256 provenance hash for a projected fact."""
    canonical = json.dumps(
        {
            "event_id": envelope.id,
            "source": envelope.source,
            "type": envelope.type,
            "workspace_id": envelope.workspaceid,
            "fact_key": fact_key,
            "fact_value": fact_value,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()
