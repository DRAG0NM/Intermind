"""OWASP ASI06 Temporal Rollback service for harness.bi_temporal_facts.

Invalidates only poisoned records written at or after ``recorded_after`` (T0)
matching specific ``provenance_hashes``, leaving unrelated historical knowledge intact.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Protocol, Sequence

from app.memory.models import BiTemporalFactDTO
from app.shared.db import SQLStatement, _validate_workspace_id, build_rls_transaction_statements
from app.shared.types import MemTXZone, TaintLevel

MAX_ROLLBACK_HASHES = 500


def _normalize_provenance_hashes(provenance_hashes: Sequence[str]) -> tuple[str, ...]:
    """Strip, deduplicate, and bound rollback provenance hashes."""
    hashes = tuple(dict.fromkeys(h.strip() for h in provenance_hashes if h.strip()))
    if not hashes:
        raise ValueError("provenance_hashes must contain at least one hash")
    if len(hashes) > MAX_ROLLBACK_HASHES:
        raise ValueError(
            f"provenance_hashes exceeds maximum of {MAX_ROLLBACK_HASHES} hashes"
        )
    return hashes


@dataclass(frozen=True, slots=True)
class RollbackPlan:
    """Exact transactional SQL sequence implementing implementation_spec.md §2.4-B."""

    workspace_id: str
    recorded_after: datetime
    provenance_hashes: tuple[str, ...]
    statements: tuple[SQLStatement, ...]


class FactStoreExecutor(Protocol):
    """Minimal async executor interface for executing rollback SQL."""

    async def execute_rollback(self, plan: RollbackPlan) -> int: ...


class TemporalRollbackService:
    """Builds and executes surgical bi-temporal invalidation rollbacks."""

    def build_rollback_plan(
        self,
        workspace_id: str,
        recorded_after: datetime,
        provenance_hashes: Sequence[str],
    ) -> RollbackPlan:
        """Build the RLS-scoped ``recorded_at >= T0 AND provenance_hash = ANY(...)`` SQL."""
        hashes = _normalize_provenance_hashes(provenance_hashes)
        canonical_ws = _validate_workspace_id(workspace_id)

        if recorded_after.tzinfo is None:
            recorded_after = recorded_after.replace(tzinfo=timezone.utc)

        stmts = build_rls_transaction_statements(canonical_ws, enable_vector_scan=False)
        stmts.append(
            SQLStatement(
                sql=(
                    "UPDATE harness.bi_temporal_facts "
                    "SET invalidated_at = now(), "
                    "    memtx_zone = 'quarantined', "
                    "    taint_level = 'blocked' "
                    "WHERE recorded_at >= %s "
                    "  AND provenance_hash = ANY(%s::text[]) "
                    "  AND invalidated_at IS NULL"
                ),
                params=(recorded_after, list(hashes)),
            )
        )
        stmts.append(SQLStatement(sql="COMMIT"))
        return RollbackPlan(
            workspace_id=canonical_ws,
            recorded_after=recorded_after,
            provenance_hashes=hashes,
            statements=tuple(stmts),
        )

    async def execute_rollback(
        self,
        executor: FactStoreExecutor,
        workspace_id: str,
        recorded_after: datetime,
        provenance_hashes: Sequence[str],
    ) -> int:
        """Build and execute a temporal rollback plan against the configured store."""
        plan = self.build_rollback_plan(workspace_id, recorded_after, provenance_hashes)
        return await executor.execute_rollback(plan)

    @staticmethod
    def apply_in_memory(
        facts: Sequence[BiTemporalFactDTO],
        *,
        workspace_id: str,
        recorded_after: datetime,
        provenance_hashes: Sequence[str],
        invalidated_at: datetime | None = None,
    ) -> tuple[list[BiTemporalFactDTO], int]:
        """Pure functional equivalent for deterministic unit tests and dry-runs."""
        canonical_ws = _validate_workspace_id(workspace_id).lower()
        target_hashes = set(_normalize_provenance_hashes(provenance_hashes))
        cutoff = (
            recorded_after
            if recorded_after.tzinfo is not None
            else recorded_after.replace(tzinfo=timezone.utc)
        )
        now = invalidated_at or datetime.now(tz=timezone.utc)

        updated: list[BiTemporalFactDTO] = []
        affected = 0
        for fact in facts:
            fact_recorded = fact.recorded_at
            if fact_recorded is not None and fact_recorded.tzinfo is None:
                fact_recorded = fact_recorded.replace(tzinfo=timezone.utc)

            should_invalidate = (
                str(fact.workspace_id).strip().lower() == canonical_ws
                and fact.invalidated_at is None
                and fact_recorded is not None
                and fact_recorded >= cutoff
                and fact.provenance_hash.strip() in target_hashes
            )
            if should_invalidate:
                updated.append(
                    fact.model_copy(
                        update={
                            "invalidated_at": now,
                            "memtx_zone": MemTXZone.QUARANTINED,
                            "taint_level": TaintLevel.BLOCKED,
                        }
                    )
                )
                affected += 1
            else:
                updated.append(fact)
        return updated, affected
