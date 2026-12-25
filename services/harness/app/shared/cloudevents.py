"""CloudEvents 1.0 envelope and contract payload models for NATS JetStream CQRS.

Mirrors ``v2/contracts/events/cloudevent.schema.json``,
``topology.entity_upserted.v1.schema.json``, and
``telemetry.alert_observed.v1.schema.json``.
"""

from __future__ import annotations

import copy
import decimal
import hashlib
import hmac
import json
import math
import re
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any, Literal, Self, TypeVar

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ModelWrapValidatorHandler,
    PrivateAttr,
    field_validator,
    model_validator,
)

TOPOLOGY_ENTITY_UPSERTED_TYPE = "topology.entity.upserted.v1"
TELEMETRY_ALERT_OBSERVED_TYPE = "telemetry.alert.observed.v1"

TOPOLOGY_SUBJECT_PATTERN = "intermind.v1.*.topology.entity_upserted"
TELEMETRY_SUBJECT_PATTERN = "intermind.v1.*.telemetry.alert_observed"

_EVENT_TYPE_RE = r"^[a-z0-9_]+\.[a-z0-9_]+\.[a-z0-9_]+\.v[0-9]+$"
_SUBJECT_RE = r"^intermind\.v1\.[a-zA-Z0-9_-]+\.[a-z0-9_]+\.[a-z0-9_]+$"
_URN_RE = r"^urn:[a-z0-9-]+:"
_FRAC_TRUNC_RE = re.compile(r"(\.\d{6})\d+")

_SAFE_INT_MAX = 9007199254740991
_SAFE_INT_MIN = -9007199254740991
_JCS_DECIMAL_CTX = decimal.Context(prec=50, Emin=-999999, Emax=999999)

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

    _raw_wire_data: Any = PrivateAttr(default=None)
    _raw_wire_time: str | None = PrivateAttr(default=None)

    @field_validator("time", mode="before")
    @classmethod
    def _normalize_time(cls, value: Any) -> Any:
        return _coerce_utc_datetime(value)

    @model_validator(mode="wrap")
    @classmethod
    def _capture_raw_wire_fields(
        cls,
        value: Any,
        handler: ModelWrapValidatorHandler[Self],
    ) -> Self:
        raw_data: Any = None
        raw_time: str | None = None
        if isinstance(value, Mapping):
            if "data" in value and not isinstance(value["data"], BaseModel):
                raw_data = copy.deepcopy(value["data"])
            raw_t = value.get("time")
            if isinstance(raw_t, str) and raw_t.strip():
                raw_time = raw_t.strip()
        elif isinstance(value, CloudEventEnvelope):
            raw_data = copy.deepcopy(value._raw_wire_data)
            raw_time = value._raw_wire_time
        model = handler(value)
        if raw_data is not None:
            object.__setattr__(model, "_raw_wire_data", raw_data)
        if raw_time is not None:
            object.__setattr__(model, "_raw_wire_time", raw_time)
        return model

    @classmethod
    def model_validate_json(
        cls,
        json_data: str | bytes | bytearray,
        *args: Any,
        **kwargs: Any,
    ) -> Self:
        model = super().model_validate_json(json_data, *args, **kwargs)
        try:
            text = (
                bytes(json_data).decode("utf-8")
                if isinstance(json_data, (bytes, bytearray))
                else json_data
            )
            decoded = json.loads(text)
            if isinstance(decoded, Mapping):
                if "data" in decoded:
                    object.__setattr__(model, "_raw_wire_data", decoded["data"])
                raw_t = decoded.get("time")
                if isinstance(raw_t, str) and raw_t.strip():
                    object.__setattr__(model, "_raw_wire_time", raw_t.strip())
        except Exception:
            pass
        return model

    def model_copy(
        self,
        *,
        update: Mapping[str, Any] | None = None,
        deep: bool = False,
    ) -> Self:
        copied = super().model_copy(update=update, deep=deep)
        if update:
            if "data" in update:
                new_data = update["data"]
                object.__setattr__(
                    copied,
                    "_raw_wire_data",
                    copy.deepcopy(new_data) if isinstance(new_data, Mapping) else None,
                )
            if "time" in update:
                new_time = update["time"]
                object.__setattr__(
                    copied,
                    "_raw_wire_time",
                    new_time.strip()
                    if isinstance(new_time, str) and new_time.strip()
                    else None,
                )
        return copied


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


def _canonicalize_json_string(value: str) -> str:
    """Serialize a JSON string per RFC 8785 §3.2.2.2 (raw UTF-8, minimal control escapes).

    NEVER escapes ``<``, ``>``, ``&``, ``U+2028``, or ``U+2029``.
    """
    out: list[str] = ['"']
    for ch in value:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _canonicalize_json_float(value: float) -> str:
    """Serialize an IEEE-754 double per RFC 8785 §3.2.2.3 / ECMAScript Number.toString()."""
    if not math.isfinite(value):
        raise ValueError(f"Non-finite JSON number is forbidden by RFC 8785: {value!r}")
    if value == 0.0:
        return "0"
    if value.is_integer() and _SAFE_INT_MIN <= value <= _SAFE_INT_MAX:
        return str(int(value))

    sign = "-" if value < 0.0 else ""
    abs_f = abs(float(value))
    dec = decimal.Decimal(repr(abs_f)).normalize(_JCS_DECIMAL_CTX)
    digits = "".join(str(d) for d in dec.as_tuple().digits)
    exp = dec.adjusted()
    n = len(digits)
    k = exp + 1

    if -6 <= exp < 21:
        if k >= n:
            return sign + digits + ("0" * (k - n))
        if k > 0:
            return sign + digits[:k] + "." + digits[k:]
        return sign + "0." + ("0" * (-k)) + digits

    significand = digits if n == 1 else f"{digits[0]}.{digits[1:]}"
    exp_str = f"e+{exp}" if exp >= 0 else f"e-{abs(exp)}"
    return sign + significand + exp_str


def _canonicalize_json_number(value: int | float | decimal.Decimal) -> str:
    """Serialize an integer, float, or Decimal per RFC 8785 §3.2.2.3."""
    if isinstance(value, decimal.Decimal):
        if not value.is_finite():
            raise ValueError(f"Non-finite JSON number is forbidden by RFC 8785: {value!r}")
        return _canonicalize_json_float(float(value))
    if isinstance(value, int):
        if _SAFE_INT_MIN <= value <= _SAFE_INT_MAX:
            return str(value)
        try:
            as_float = float(value)
        except OverflowError as exc:
            raise ValueError(f"Integer overflows IEEE-754 double: {value!r}") from exc
        return _canonicalize_json_float(as_float)
    return _canonicalize_json_float(value)


def canonicalize_json_value(value: Any) -> str:
    """Canonicalize an arbitrary JSON value per RFC 8785 (JCS) §3.2.2.3 & §3.2.3 (C3-01 / M4-01).

    Matches Go Track 1 byte-for-byte:
    - Object keys sorted by UTF-16 code-unit order (``encode("utf-16-be")``) with ``:`` and ``,`` separators and no whitespace.
    - Raw UTF-8 strings preserving ``<``, ``>``, ``&``, ``U+2028``, ``U+2029``, CJK, and emoji.
    - ECMAScript ``Number.toString()`` number serialization (rejecting NaN/Inf).
    """
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float, decimal.Decimal)):
        return _canonicalize_json_number(value)
    if isinstance(value, str):
        return _canonicalize_json_string(value)
    if isinstance(value, BaseModel):
        return canonicalize_json_value(value.model_dump(mode="json"))
    if isinstance(value, datetime):
        return _canonicalize_json_string(ensure_utc(value).isoformat().replace("+00:00", "Z"))
    if isinstance(value, Mapping):
        items = sorted(
            ((str(k), v) for k, v in value.items()),
            key=lambda kv: kv[0].encode("utf-16-be"),
        )
        parts = [f"{_canonicalize_json_string(k)}:{canonicalize_json_value(v)}" for k, v in items]
        return "{" + ",".join(parts) + "}"
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonicalize_json_value(item) for item in value) + "]"
    return _canonicalize_json_string(str(value))


def canonicalize_cloudevent_data(data: Any) -> bytes:
    """Serialize CloudEvent ``data`` to canonical RFC 8785 (JCS) UTF-8 bytes (C3-01)."""
    return canonicalize_json_value(data if data is not None else {}).encode("utf-8")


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
        raw_time_source: Any = (
            event._raw_wire_time if event._raw_wire_time is not None else event.time
        )
        time_utc_us = normalize_time_utc_us(raw_time_source)
        raw_data: Any = (
            event._raw_wire_data if event._raw_wire_data is not None else event.data
        )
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

    data_bytes = canonicalize_cloudevent_data(raw_data)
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
    canonical_tuple = canonicalize_json_value(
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
        ]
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

    canonical_tuple = canonicalize_json_value(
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
        ]
    ).encode("utf-8")
    expected = hmac.new(
        clean_secret.encode("utf-8"),
        canonical_tuple,
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(candidate.lower(), expected.lower())


def parse_event_signing_keyring(raw: str | None) -> dict[str, str]:
    """Parse ``"k1:secret1,k2:secret2"`` into a ``{kid: secret}`` keyring mapping (M4-02).

    Ignores empty segments and malformed entries; strips whitespace from keys and secrets.
    """
    if not raw:
        return {}
    keyring: dict[str, str] = {}
    for segment in raw.split(","):
        entry = segment.strip()
        if not entry or ":" not in entry:
            continue
        kid, secret = entry.split(":", 1)
        clean_kid = kid.strip()
        clean_secret = secret.strip()
        if clean_kid and clean_secret:
            keyring[clean_kid] = clean_secret
    return keyring


def _extract_kid_value(event: CloudEventEnvelope | Mapping[str, Any]) -> str:
    """Extract optional signing key id (``im_event_kid`` / ``kid``) from envelope or extensions."""
    raw_kid: Any = None
    if isinstance(event, CloudEventEnvelope):
        if event.model_extra:
            raw_kid = event.model_extra.get("im_event_kid") or event.model_extra.get("kid")
        if not (isinstance(raw_kid, str) and raw_kid.strip()):
            ext = event.extensions
            if not isinstance(ext, Mapping) and event.model_extra:
                ext = event.model_extra.get("extensions")
            if isinstance(ext, Mapping):
                raw_kid = ext.get("im_event_kid") or ext.get("kid")
    elif isinstance(event, Mapping):
        raw_kid = event.get("im_event_kid") or event.get("kid")
        if not (isinstance(raw_kid, str) and raw_kid.strip()):
            ext = event.get("extensions")
            if isinstance(ext, Mapping):
                raw_kid = ext.get("im_event_kid") or ext.get("kid")
    return raw_kid.strip() if isinstance(raw_kid, str) else ""


def verify_cloudevent_signature_keyring(
    raw_payload: str | bytes | bytearray | CloudEventEnvelope | Mapping[str, Any],
    *,
    keyring: Mapping[str, str],
    fallback_secret: str | None = None,
    kid: str | None = None,
) -> bool:
    """Verify canonical v2 HMAC-SHA256 ``im_event_sig`` using a multi-key keyring (M4-02).

    If ``kid`` is provided (or present on the payload) and exists in ``keyring``,
    verifies against ``keyring[kid]`` only. Otherwise verifies against all non-empty
    secrets in ``keyring`` (plus ``fallback_secret`` if non-empty) in constant time.
    """
    if isinstance(raw_payload, (str, bytes, bytearray)):
        try:
            decoded = json.loads(
                bytes(raw_payload).decode("utf-8")
                if isinstance(raw_payload, (bytes, bytearray))
                else raw_payload
            )
        except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError):
            return False
        if not isinstance(decoded, Mapping):
            return False
        event: CloudEventEnvelope | Mapping[str, Any] = decoded
    elif isinstance(raw_payload, (CloudEventEnvelope, Mapping)):
        event = raw_payload
    else:
        return False

    clean_keyring = {
        str(k).strip(): str(v).strip()
        for k, v in keyring.items()
        if str(k).strip() and str(v).strip()
    }
    effective_kid = kid.strip() if isinstance(kid, str) else _extract_kid_value(event)
    if effective_kid and effective_kid in clean_keyring:
        return verify_cloudevent_signature(event, clean_keyring[effective_kid])

    candidates: list[str] = list(clean_keyring.values())
    clean_fallback = (fallback_secret or "").strip()
    if clean_fallback:
        candidates.append(clean_fallback)
    if not candidates:
        return False

    # Evaluate every candidate secret to avoid early-exit timing side channels.
    matched = False
    for secret in candidates:
        if verify_cloudevent_signature(event, secret):
            matched = True
    return matched


def strip_unsigned_extensions(event: Mapping[str, Any]) -> dict[str, Any]:
    """Return a shallow copy of a CloudEvent mapping with unsigned ``extensions`` stripped (M4-02).

    Retains ONLY ``im_event_sig`` inside ``extensions`` if present so attacker-injected
    unsigned extension keys cannot leak into downstream authorization or business logic.
    """
    sanitized = dict(event)
    raw_ext = sanitized.get("extensions")
    if isinstance(raw_ext, Mapping):
        clean_ext: dict[str, Any] = {}
        if "im_event_sig" in raw_ext:
            clean_ext["im_event_sig"] = raw_ext["im_event_sig"]
        if clean_ext:
            sanitized["extensions"] = clean_ext
        else:
            sanitized.pop("extensions", None)
    return sanitized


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
