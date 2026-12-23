"""Shared domain primitives aligned with Intermind v2.2 contracts."""

from __future__ import annotations

from enum import StrEnum
from typing import Generic, TypeVar

from pydantic import BaseModel, ConfigDict, Field

T = TypeVar("T")


class MemTXZone(StrEnum):
    """Memory trust zones stored in harness.bi_temporal_facts.memtx_zone."""

    VOLATILE = "volatile"
    QUARANTINED = "quarantined"
    VERIFIED = "verified"


class TaintLevel(StrEnum):
    """OWASP ASI06 / CaMeL taint levels."""

    CLEAN = "clean"
    TAINTED = "tainted"
    BLOCKED = "blocked"


class ErrorCode(StrEnum):
    """Canonical error codes from v2/contracts/i18n/error_codes.json."""

    COMMON_INTERNAL = "IM_COMMON_INTERNAL"
    COMMON_INVALID_ARGUMENT = "IM_COMMON_INVALID_ARGUMENT"
    AUTH_WORKSPACE_REQUIRED = "IM_AUTH_WORKSPACE_REQUIRED"
    AUTH_BISCUIT_INVALID = "IM_AUTH_BISCUIT_INVALID"
    TNR_CONTRACT_VIOLATION = "IM_TNR_CONTRACT_VIOLATION"
    TNR_COMPENSATION_FAILED = "IM_TNR_COMPENSATION_FAILED"
    TNR_SELF_APPROVAL_FORBIDDEN = "IM_TNR_SELF_APPROVAL_FORBIDDEN"
    MEMORY_MEMTX_BLOCKED = "IM_MEMORY_MEMTX_BLOCKED"
    HARNESS_TAINTED_WRITE = "IM_HARNESS_TAINTED_WRITE"
    HARNESS_BUDGET_EXCEEDED = "IM_HARNESS_BUDGET_EXCEEDED"


class TaintedValue(BaseModel, Generic[T]):
    """CaMeL taint-tagged wrapper for untrusted data leaving sandboxes or telemetry."""

    model_config = ConfigDict(frozen=True)

    value: T
    tainted: bool = True
    source: str = Field(min_length=1)
    provenance_hash: str | None = None


class EvidenceRef(BaseModel):
    """Immutable reference to an observed piece of diagnostic evidence."""

    model_config = ConfigDict(frozen=True, populate_by_name=True)

    evidence_id: str = Field(alias="evidenceId", min_length=1)
    source: str = Field(min_length=1)
    entity_urn: str = Field(alias="entityUrn", min_length=1)
    summary: str = Field(min_length=1)
    tainted: bool = True
    provenance_hash: str | None = Field(default=None, alias="provenanceHash")


class CausalEdge(BaseModel):
    """A single causal link matching intermind_events.schema.json#/$defs/causalEdge."""

    model_config = ConfigDict(frozen=True, populate_by_name=True)

    from_urn: str = Field(alias="fromUrn", min_length=1)
    to_urn: str = Field(alias="toUrn", min_length=1)
    relation: str = Field(min_length=1)
    evidence_id: str = Field(alias="evidenceId", min_length=1)
    verified: bool = False
    tainted: bool = True
    provenance: str = "observed"
