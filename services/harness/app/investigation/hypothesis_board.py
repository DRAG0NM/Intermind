"""Bounded Top 2-3 Hypothesis Board with shared static KV-Cache prefix locking.

Enforces:
- Maximum 3 active hypotheses (default cap = 3, never unbounded context bloat).
- Shared static KV-Cache prefix hash across every hypothesis evaluation on the board.
- Cumulative token budget cap across hypotheses.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class HypothesisStatus(StrEnum):
    """Supported falsification states for an investigation hypothesis."""

    SUPPORTED = "supported"
    REFUTED = "refuted"
    INCONCLUSIVE = "inconclusive"


class HypothesisEntry(BaseModel):
    """Immutable hypothesis tracked on the bounded Hypothesis Board."""

    model_config = ConfigDict(frozen=True)

    id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    status: HypothesisStatus = HypothesisStatus.INCONCLUSIVE
    confidence: float = Field(ge=0.0, le=1.0)
    evidence_ids: tuple[str, ...] = ()
    sop_refs: tuple[str, ...] = ()
    rationale: str = ""
    estimated_tokens: int = Field(default=256, ge=0)
    prefix_hash: str | None = None
    provenance: str = "observed"


class HypothesisBoard:
    """Bounded Top 2-3 hypothesis ledger enforcing KV-Cache prefix & token budget caps."""

    def __init__(
        self,
        *,
        static_prefix_hash: str,
        max_hypotheses: int = 3,
        token_budget_cap: int = 2048,
    ) -> None:
        if max_hypotheses < 1 or max_hypotheses > 3:
            raise ValueError("HypothesisBoard max_hypotheses must be between 1 and 3")
        if not static_prefix_hash.strip():
            raise ValueError("HypothesisBoard requires a non-empty static_prefix_hash")
        self._static_prefix_hash = static_prefix_hash.strip()
        self._max_hypotheses = max_hypotheses
        self._token_budget_cap = token_budget_cap
        self._entries: dict[str, HypothesisEntry] = {}

    @property
    def static_prefix_hash(self) -> str:
        return self._static_prefix_hash

    @property
    def max_hypotheses(self) -> int:
        return self._max_hypotheses

    @property
    def token_budget_cap(self) -> int:
        return self._token_budget_cap

    @property
    def tokens_used(self) -> int:
        return sum(e.estimated_tokens for e in self._entries.values())

    @property
    def entries(self) -> list[HypothesisEntry]:
        return sorted(
            self._entries.values(),
            key=lambda e: (-e.confidence, e.id),
        )

    def add_or_update(
        self,
        entry: HypothesisEntry,
        *,
        allow_evict: bool = False,
    ) -> HypothesisEntry:
        """Insert or update a hypothesis while enforcing prefix hash, Top-3 cap, and token cap."""
        if entry.prefix_hash is not None and entry.prefix_hash != self._static_prefix_hash:
            raise ValueError(
                f"Hypothesis '{entry.id}' prefix_hash '{entry.prefix_hash}' does not match "
                f"board shared static_prefix_hash '{self._static_prefix_hash}'"
            )

        normalized = entry.model_copy(
            update={"prefix_hash": self._static_prefix_hash}
        )

        # Enforce Top-3 bound.
        if normalized.id not in self._entries and len(self._entries) >= self._max_hypotheses:
            if not allow_evict:
                raise ValueError(
                    f"HypothesisBoard capacity exceeded (max_hypotheses={self._max_hypotheses})"
                )
            lowest = min(self._entries.values(), key=lambda e: (e.confidence, e.id))
            del self._entries[lowest.id]

        # Enforce token budget cap.
        existing_tokens = (
            self._entries[normalized.id].estimated_tokens
            if normalized.id in self._entries
            else 0
        )
        projected = self.tokens_used - existing_tokens + normalized.estimated_tokens
        if projected > self._token_budget_cap:
            raise ValueError(
                f"HypothesisBoard token budget exceeded ({projected} > {self._token_budget_cap})"
            )

        self._entries[normalized.id] = normalized
        return normalized

    def get(self, hypothesis_id: str) -> HypothesisEntry | None:
        return self._entries.get(hypothesis_id)

    def supported(self) -> list[HypothesisEntry]:
        return [e for e in self.entries if e.status == HypothesisStatus.SUPPORTED]

    def refuted(self) -> list[HypothesisEntry]:
        return [e for e in self.entries if e.status == HypothesisStatus.REFUTED]

    def to_ag_ui_list(self) -> list[dict[str, Any]]:
        """Serialize entries into camelCase dicts suitable for AG-UI STATE_DELTA."""
        return [
            {
                "id": e.id,
                "title": e.title,
                "status": e.status.value,
                "confidence": e.confidence,
                "evidenceIds": list(e.evidence_ids),
                "sopRefs": list(e.sop_refs),
                "rationale": e.rationale,
                "provenance": e.provenance,
            }
            for e in self.entries
        ]
