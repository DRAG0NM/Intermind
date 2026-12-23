"""CloudEvents 1.0 envelope and contract payload models for NATS JetStream CQRS.

Mirrors ``v2/contracts/events/cloudevent.schema.json``,
``topology.entity_upserted.v1.schema.json``, and
``telemetry.alert_observed.v1.schema.json``.
"""

from __future__ import annotations

import hashlib
import json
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

TEvent = TypeVar("TEvent", bound="CloudEventEnvelope")


def ensure_utc(dt: datetime) -> datetime:
    """Normalize a datetime to timezone-aware UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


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
    data: dict[str, Any]

    @field_validator("time")
    @classmethod
    def _normalize_time(cls, value: datetime) -> datetime:
        return ensure_utc(value)


class TopologyRelation(BaseModel):
    """Directed relation in topology.entity.upserted.v1."""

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

    @field_validator("observed_at")
    @classmethod
    def _normalize_observed_at(cls, value: datetime) -> datetime:
        return ensure_utc(value)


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

    @field_validator("starts_at")
    @classmethod
    def _normalize_starts_at(cls, value: datetime) -> datetime:
        return ensure_utc(value)

    @field_validator("ends_at")
    @classmethod
    def _normalize_ends_at(cls, value: datetime | None) -> datetime | None:
        return ensure_utc(value) if value is not None else None


class TelemetryAlertObservedEvent(CloudEventEnvelope):
    """Validated CloudEvent 1.0 envelope for cp.telemetry alert observations."""

    type: Literal["telemetry.alert.observed.v1"]
    subject: str | None = Field(
        default=None,
        pattern=r"^intermind\.v1\.[a-zA-Z0-9_-]+\.telemetry\.alert_observed$",
    )
    data: TelemetryAlertObservedData  # type: ignore[assignment]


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
