"""DTOs for harness.incident_episodes."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class PrefetchSnapshotDTO(BaseModel):
    """Deterministic zero-LLM diagnostic prefetch bundle captured at incident open."""

    model_config = ConfigDict(frozen=True)

    snapshot_id: str = Field(min_length=1)
    workspace_id: UUID
    primary_urn: str = Field(min_length=1)
    captured_at: datetime
    active_alerts: list[dict[str, Any]] = Field(default_factory=list)
    metrics_summary: dict[str, Any] = Field(default_factory=dict)
    recent_deploys: list[dict[str, Any]] = Field(default_factory=list)
    topology_neighbors: list[str] = Field(default_factory=list)
    config_changes_15m: list[dict[str, Any]] = Field(default_factory=list)
    top_error_signals: list[dict[str, Any]] = Field(default_factory=list)
    prefetch_latency_ms: float = 0.0
    tainted: bool = True


class IncidentDTO(BaseModel):
    """Immutable incident episode record."""

    model_config = ConfigDict(frozen=True)

    incident_id: str = Field(min_length=1)
    workspace_id: UUID
    fingerprint: str = Field(min_length=1)
    primary_urn: str = Field(min_length=1)
    title: str = Field(min_length=1)
    severity: str = Field(pattern="^(p0|p1|p2|p3|info)$")
    status: str = Field(
        default="open",
        pattern="^(open|investigating|mitigated|resolved|false_positive)$",
    )
    started_at: datetime
    alert_codes: tuple[str, ...] = ()
    prefetch: PrefetchSnapshotDTO | None = None
    last_simulated_remediation: dict[str, Any] | None = None
