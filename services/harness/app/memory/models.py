"""DTOs for harness.bi_temporal_facts."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.shared.types import MemTXZone, TaintLevel


class BiTemporalFactDTO(BaseModel):
    """Immutable snapshot of a bi-temporal semantic memory record (L3)."""

    model_config = ConfigDict(frozen=True)

    id: UUID | None = None
    workspace_id: UUID
    entity_urn: str = Field(min_length=1)
    fact_key: str = Field(min_length=1)
    fact_value: dict[str, Any]
    summary_text: str = Field(min_length=1)
    valid_from: datetime
    valid_to: datetime | None = None
    recorded_at: datetime | None = None
    invalidated_at: datetime | None = None
    memtx_zone: MemTXZone = MemTXZone.VOLATILE
    taint_level: TaintLevel = TaintLevel.CLEAN
    source_type: str = Field(min_length=1)
    author_actor: str = Field(min_length=1)
    provenance_hash: str = Field(min_length=1)
    evidence_refs: list[str] = Field(default_factory=list)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
