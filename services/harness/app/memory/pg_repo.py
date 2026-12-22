"""PostgreSQL & In-Memory bi-temporal repositories for ``harness.bi_temporal_facts``.

Enforces all Intermind v2.2 storage invariants:
- Non-destructive append-only facts: updates close ``valid_to = new.valid_from`` and
  insert a brand-new active row; existing ``fact_value`` payloads are NEVER mutated.
- Every PostgreSQL operation runs in an explicit transaction prefixed with
  ``SET LOCAL app.current_workspace_id`` (PgBouncer Transaction Pooling safe).
- Vector similarity searches additionally execute
  ``SET LOCAL hnsw.iterative_scan = relaxed_order`` and
  ``SET LOCAL hnsw.max_scan_tuples = 20000`` (pgvector 0.8+ RLS recall safety).
"""

from __future__ import annotations

import json
import math
from datetime import datetime, timezone
from typing import Any, Protocol, Sequence, runtime_checkable
from uuid import UUID, uuid4

from app.memory.models import BiTemporalFactDTO
from app.memory.rollback import RollbackPlan
from app.shared.cloudevents import ensure_utc
from app.shared.db import DEFAULT_HNSW_MAX_SCAN_TUPLES, _validate_workspace_id
from app.shared.types import MemTXZone, TaintLevel


def _format_vector_literal(embedding: Sequence[float]) -> str:
    return "[" + ",".join(f"{float(v):.8f}" for v in embedding) + "]"


def _cosine_distance(a: Sequence[float], b: Sequence[float]) -> float:
    if len(a) != len(b) or not a:
        raise ValueError("embedding dimensions must match and be non-empty")
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    norm_a = math.sqrt(sum(x * x for x in a))
    norm_b = math.sqrt(sum(y * y for y in b))
    if norm_a == 0.0 or norm_b == 0.0:
        return 1.0
    return 1.0 - (dot / (norm_a * norm_b))


def _row_to_fact_dto(row: Sequence[Any]) -> BiTemporalFactDTO:
    """Convert a SELECT/RETURNING row from harness.bi_temporal_facts into a DTO."""
    fact_value = row[4]
    if isinstance(fact_value, str):
        fact_value = json.loads(fact_value)
    evidence_refs = row[14]
    if isinstance(evidence_refs, str):
        evidence_refs = json.loads(evidence_refs)
    return BiTemporalFactDTO(
        id=row[0] if isinstance(row[0], UUID) else UUID(str(row[0])),
        workspace_id=row[1] if isinstance(row[1], UUID) else UUID(str(row[1])),
        entity_urn=row[2],
        fact_key=row[3],
        fact_value=dict(fact_value),
        summary_text=row[5],
        valid_from=ensure_utc(row[6]),
        valid_to=ensure_utc(row[7]) if row[7] is not None else None,
        recorded_at=ensure_utc(row[8]) if row[8] is not None else None,
        invalidated_at=ensure_utc(row[9]) if row[9] is not None else None,
        memtx_zone=MemTXZone(row[10]),
        taint_level=TaintLevel(row[11]),
        source_type=row[12],
        author_actor=row[13],
        evidence_refs=list(evidence_refs) if evidence_refs is not None else [],
        provenance_hash=row[15],
        confidence=float(row[16]),
    )


_FACT_COLUMNS = (
    "id, workspace_id, entity_urn, fact_key, fact_value, summary_text, "
    "valid_from, valid_to, recorded_at, invalidated_at, "
    "memtx_zone, taint_level, source_type, author_actor, "
    "evidence_refs, provenance_hash, confidence"
)


@runtime_checkable
class BiTemporalStorePort(Protocol):
    """Unified read/write port implemented by PG and In-Memory bi-temporal stores."""

    async def project_topology_entity_upserted(
        self,
        workspace_id: str,
        entity_urn: str,
        fact_key: str,
        fact_value: dict[str, Any],
        summary_text: str,
        valid_from: datetime,
        provenance_hash: str,
        evidence_refs: Sequence[str],
        embedding: Sequence[float] | None = None,
        *,
        source_type: str = "cp_topology_event",
        author_actor: str = "cp.topology",
        memtx_zone: MemTXZone = MemTXZone.VERIFIED,
        taint_level: TaintLevel = TaintLevel.CLEAN,
        confidence: float = 1.0,
        recorded_at: datetime | None = None,
    ) -> BiTemporalFactDTO: ...

    async def query_as_of(
        self,
        workspace_id: str,
        entity_urn: str,
        as_of_valid_time: datetime,
        as_of_system_time: datetime | None = None,
        *,
        fact_key: str | None = None,
    ) -> list[BiTemporalFactDTO]: ...

    async def get_timeline(
        self,
        workspace_id: str,
        entity_urn: str,
        *,
        include_invalidated: bool = True,
    ) -> list[BiTemporalFactDTO]: ...

    async def get_active_facts(
        self,
        workspace_id: str,
        entity_urn: str,
    ) -> list[BiTemporalFactDTO]: ...

    async def search_similar(
        self,
        workspace_id: str,
        query_embedding: Sequence[float],
        limit: int = 10,
    ) -> list[BiTemporalFactDTO]: ...

    async def recall_verified_similar(
        self,
        workspace_id: str,
        embedding: list[float],
        *,
        limit: int = 10,
    ) -> list[BiTemporalFactDTO]: ...

    async def execute_temporal_rollback(
        self,
        workspace_id: str,
        since_recorded_at: datetime,
        provenance_hashes: Sequence[str],
        *,
        dry_run: bool = False,
    ) -> list[UUID]: ...


class PgBiTemporalRepository:
    """Real PostgreSQL ``psycopg`` async repository for ``harness.bi_temporal_facts``."""

    def __init__(
        self,
        pool: Any | None = None,
        *,
        database_url: str | None = None,
        max_scan_tuples: int = DEFAULT_HNSW_MAX_SCAN_TUPLES,
        min_size: int = 1,
        max_size: int = 10,
    ) -> None:
        if max_scan_tuples <= 0:
            raise ValueError("max_scan_tuples must be positive")
        self._pool = pool
        self._database_url = database_url
        self._max_scan_tuples = int(max_scan_tuples)
        self._min_size = min_size
        self._max_size = max_size
        self._owns_pool = False

    async def open(self) -> None:
        """Open the psycopg AsyncConnectionPool if initialized with database_url."""
        if self._pool is not None:
            return
        if not self._database_url:
            raise RuntimeError("Either pool or database_url must be provided")
        from psycopg_pool import AsyncConnectionPool

        self._pool = AsyncConnectionPool(
            conninfo=self._database_url,
            min_size=self._min_size,
            max_size=self._max_size,
            open=False,
        )
        await self._pool.open()
        self._owns_pool = True

    async def close(self) -> None:
        """Close the pool if this repository created it."""
        if self._pool is not None and self._owns_pool:
            await self._pool.close()
            self._pool = None
            self._owns_pool = False

    def _require_pool(self) -> Any:
        if self._pool is None:
            raise RuntimeError("PgBiTemporalRepository pool is not open")
        return self._pool

    async def _set_local_workspace(
        self,
        cur: Any,
        workspace_id: str,
        *,
        enable_vector_scan: bool = False,
    ) -> str:
        canonical_ws = _validate_workspace_id(workspace_id)
        await cur.execute(f"SET LOCAL app.current_workspace_id = '{canonical_ws}'")
        if enable_vector_scan:
            await cur.execute("SET LOCAL hnsw.iterative_scan = relaxed_order")
            await cur.execute(
                f"SET LOCAL hnsw.max_scan_tuples = {self._max_scan_tuples}"
            )
        return canonical_ws

    async def project_topology_entity_upserted(
        self,
        workspace_id: str,
        entity_urn: str,
        fact_key: str,
        fact_value: dict[str, Any],
        summary_text: str,
        valid_from: datetime,
        provenance_hash: str,
        evidence_refs: Sequence[str],
        embedding: Sequence[float] | None = None,
        *,
        source_type: str = "cp_topology_event",
        author_actor: str = "cp.topology",
        memtx_zone: MemTXZone = MemTXZone.VERIFIED,
        taint_level: TaintLevel = TaintLevel.CLEAN,
        confidence: float = 1.0,
        recorded_at: datetime | None = None,
    ) -> BiTemporalFactDTO:
        """Close any active fact version and insert a brand-new immutable row."""
        valid_from_utc = ensure_utc(valid_from)
        recorded_at_utc = ensure_utc(recorded_at) if recorded_at is not None else None
        vector_literal = (
            _format_vector_literal(embedding) if embedding is not None else None
        )

        pool = self._require_pool()
        async with pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    canonical_ws = await self._set_local_workspace(cur, workspace_id)

                    # 1. Close prior active fact without mutating fact_value.
                    await cur.execute(
                        "UPDATE harness.bi_temporal_facts "
                        "SET valid_to = %s "
                        "WHERE workspace_id = %s "
                        "  AND entity_urn = %s "
                        "  AND fact_key = %s "
                        "  AND valid_to IS NULL "
                        "  AND invalidated_at IS NULL",
                        (valid_from_utc, canonical_ws, entity_urn, fact_key),
                    )

                    # 2. Insert new active fact version.
                    await cur.execute(
                        f"INSERT INTO harness.bi_temporal_facts ("
                        f"  workspace_id, entity_urn, fact_key, fact_value, summary_text, "
                        f"  embedding, valid_from, valid_to, recorded_at, "
                        f"  memtx_zone, taint_level, source_type, author_actor, "
                        f"  provenance_hash, evidence_refs, confidence"
                        f") VALUES ("
                        f"  %s, %s, %s, %s::jsonb, %s, "
                        f"  %s::vector, %s, NULL, COALESCE(%s, now()), "
                        f"  %s, %s, %s, %s, "
                        f"  %s, %s::jsonb, %s"
                        f") RETURNING {_FACT_COLUMNS}",
                        (
                            canonical_ws,
                            entity_urn,
                            fact_key,
                            json.dumps(fact_value),
                            summary_text,
                            vector_literal,
                            valid_from_utc,
                            recorded_at_utc,
                            memtx_zone.value,
                            taint_level.value,
                            source_type,
                            author_actor,
                            provenance_hash,
                            json.dumps(list(evidence_refs)),
                            confidence,
                        ),
                    )
                    row = await cur.fetchone()
                    if row is None:
                        raise RuntimeError("INSERT into harness.bi_temporal_facts returned no row")
                    return _row_to_fact_dto(row)

    async def query_as_of(
        self,
        workspace_id: str,
        entity_urn: str,
        as_of_valid_time: datetime,
        as_of_system_time: datetime | None = None,
        *,
        fact_key: str | None = None,
    ) -> list[BiTemporalFactDTO]:
        """Execute an exact bi-temporal point-in-time query under RLS."""
        as_of_valid_utc = ensure_utc(as_of_valid_time)
        pool = self._require_pool()
        async with pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    canonical_ws = await self._set_local_workspace(cur, workspace_id)

                    clauses = [
                        "workspace_id = %s",
                        "entity_urn = %s",
                        "valid_from <= %s",
                        "(valid_to IS NULL OR valid_to > %s)",
                    ]
                    params: list[Any] = [
                        canonical_ws,
                        entity_urn,
                        as_of_valid_utc,
                        as_of_valid_utc,
                    ]
                    if as_of_system_time is not None:
                        as_of_sys_utc = ensure_utc(as_of_system_time)
                        clauses.append("recorded_at <= %s")
                        clauses.append("(invalidated_at IS NULL OR invalidated_at > %s)")
                        params.extend([as_of_sys_utc, as_of_sys_utc])
                    else:
                        clauses.append("invalidated_at IS NULL")

                    if fact_key is not None:
                        clauses.append("fact_key = %s")
                        params.append(fact_key)

                    where_sql = " AND ".join(clauses)
                    await cur.execute(
                        f"SELECT {_FACT_COLUMNS} "
                        f"FROM harness.bi_temporal_facts "
                        f"WHERE {where_sql} "
                        f"ORDER BY fact_key ASC, valid_from DESC, recorded_at DESC",
                        tuple(params),
                    )
                    rows = await cur.fetchall()
                    return [_row_to_fact_dto(row) for row in rows]

    async def get_timeline(
        self,
        workspace_id: str,
        entity_urn: str,
        *,
        include_invalidated: bool = True,
    ) -> list[BiTemporalFactDTO]:
        """Return full bi-temporal history for an entity ordered chronologically."""
        pool = self._require_pool()
        async with pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    canonical_ws = await self._set_local_workspace(cur, workspace_id)
                    invalidation_clause = "" if include_invalidated else "AND invalidated_at IS NULL "
                    await cur.execute(
                        f"SELECT {_FACT_COLUMNS} "
                        f"FROM harness.bi_temporal_facts "
                        f"WHERE workspace_id = %s AND entity_urn = %s "
                        f"{invalidation_clause}"
                        f"ORDER BY valid_from ASC, recorded_at ASC",
                        (canonical_ws, entity_urn),
                    )
                    rows = await cur.fetchall()
                    return [_row_to_fact_dto(row) for row in rows]

    async def get_active_facts(
        self,
        workspace_id: str,
        entity_urn: str,
    ) -> list[BiTemporalFactDTO]:
        """Return currently valid, non-invalidated facts for an entity URN."""
        pool = self._require_pool()
        async with pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    canonical_ws = await self._set_local_workspace(cur, workspace_id)
                    await cur.execute(
                        f"SELECT {_FACT_COLUMNS} "
                        f"FROM harness.bi_temporal_facts "
                        f"WHERE workspace_id = %s "
                        f"  AND entity_urn = %s "
                        f"  AND valid_to IS NULL "
                        f"  AND invalidated_at IS NULL "
                        f"ORDER BY fact_key ASC",
                        (canonical_ws, entity_urn),
                    )
                    rows = await cur.fetchall()
                    return [_row_to_fact_dto(row) for row in rows]

    async def search_similar(
        self,
        workspace_id: str,
        query_embedding: Sequence[float],
        limit: int = 10,
    ) -> list[BiTemporalFactDTO]:
        """Recall active verified facts using pgvector 0.8 iterative_scan under RLS."""
        if limit <= 0 or limit > 100:
            raise ValueError("limit must be between 1 and 100")
        vector_literal = _format_vector_literal(query_embedding)
        pool = self._require_pool()
        async with pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    await self._set_local_workspace(
                        cur, workspace_id, enable_vector_scan=True
                    )
                    await cur.execute(
                        f"SELECT {_FACT_COLUMNS} "
                        f"FROM harness.bi_temporal_facts "
                        f"WHERE invalidated_at IS NULL "
                        f"  AND valid_to IS NULL "
                        f"  AND memtx_zone = 'verified' "
                        f"ORDER BY embedding <=> %s::vector "
                        f"LIMIT %s",
                        (vector_literal, limit),
                    )
                    rows = await cur.fetchall()
                    return [_row_to_fact_dto(row) for row in rows]

    async def recall_verified_similar(
        self,
        workspace_id: str,
        embedding: list[float],
        *,
        limit: int = 10,
    ) -> list[BiTemporalFactDTO]:
        """MemoryRetrieverPort method delegating to ``search_similar``."""
        return await self.search_similar(workspace_id, embedding, limit=limit)

    async def execute_temporal_rollback(
        self,
        workspace_id: str,
        since_recorded_at: datetime,
        provenance_hashes: Sequence[str],
        *,
        dry_run: bool = False,
    ) -> list[UUID]:
        """Execute OWASP ASI06 temporal rollback and return affected row IDs."""
        hashes = list(dict.fromkeys(h.strip() for h in provenance_hashes if h.strip()))
        if not hashes:
            raise ValueError("provenance_hashes must contain at least one hash")
        cutoff = ensure_utc(since_recorded_at)

        pool = self._require_pool()
        async with pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    canonical_ws = await self._set_local_workspace(cur, workspace_id)
                    if dry_run:
                        await cur.execute(
                            "SELECT id FROM harness.bi_temporal_facts "
                            "WHERE workspace_id = %s "
                            "  AND recorded_at >= %s "
                            "  AND provenance_hash = ANY(%s::text[]) "
                            "  AND invalidated_at IS NULL "
                            "ORDER BY recorded_at ASC",
                            (canonical_ws, cutoff, hashes),
                        )
                    else:
                        await cur.execute(
                            "UPDATE harness.bi_temporal_facts "
                            "SET invalidated_at = now(), "
                            "    memtx_zone = 'quarantined', "
                            "    taint_level = 'blocked' "
                            "WHERE workspace_id = %s "
                            "  AND recorded_at >= %s "
                            "  AND provenance_hash = ANY(%s::text[]) "
                            "  AND invalidated_at IS NULL "
                            "RETURNING id",
                            (canonical_ws, cutoff, hashes),
                        )
                    rows = await cur.fetchall()
                    return [
                        r[0] if isinstance(r[0], UUID) else UUID(str(r[0]))
                        for r in rows
                    ]

    async def execute_rollback(self, plan: RollbackPlan) -> int:
        """FactStoreExecutor conformance for TemporalRollbackService."""
        affected = await self.execute_temporal_rollback(
            workspace_id=plan.workspace_id,
            since_recorded_at=plan.recorded_after,
            provenance_hashes=plan.provenance_hashes,
            dry_run=False,
        )
        return len(affected)


class InMemoryBiTemporalStore:
    """Offline in-memory bi-temporal store with exact PostgreSQL semantics."""

    def __init__(self) -> None:
        self._facts: list[BiTemporalFactDTO] = []
        self._embeddings: dict[UUID, tuple[float, ...]] = {}

    async def project_topology_entity_upserted(
        self,
        workspace_id: str,
        entity_urn: str,
        fact_key: str,
        fact_value: dict[str, Any],
        summary_text: str,
        valid_from: datetime,
        provenance_hash: str,
        evidence_refs: Sequence[str],
        embedding: Sequence[float] | None = None,
        *,
        source_type: str = "cp_topology_event",
        author_actor: str = "cp.topology",
        memtx_zone: MemTXZone = MemTXZone.VERIFIED,
        taint_level: TaintLevel = TaintLevel.CLEAN,
        confidence: float = 1.0,
        recorded_at: datetime | None = None,
    ) -> BiTemporalFactDTO:
        canonical_ws = _validate_workspace_id(workspace_id)
        ws_uuid = UUID(canonical_ws)
        valid_from_utc = ensure_utc(valid_from)
        recorded_at_utc = (
            ensure_utc(recorded_at)
            if recorded_at is not None
            else datetime.now(tz=timezone.utc)
        )

        # 1. Close active prior fact(s) without mutating fact_value.
        closed_facts: list[BiTemporalFactDTO] = []
        for existing in self._facts:
            if (
                existing.workspace_id == ws_uuid
                and existing.entity_urn == entity_urn
                and existing.fact_key == fact_key
                and existing.valid_to is None
                and existing.invalidated_at is None
            ):
                closed_facts.append(
                    existing.model_copy(update={"valid_to": valid_from_utc})
                )
            else:
                closed_facts.append(existing)
        self._facts = closed_facts

        # 2. Append brand-new active fact version.
        fact_id = uuid4()
        new_fact = BiTemporalFactDTO(
            id=fact_id,
            workspace_id=ws_uuid,
            entity_urn=entity_urn,
            fact_key=fact_key,
            fact_value=dict(fact_value),
            summary_text=summary_text,
            valid_from=valid_from_utc,
            valid_to=None,
            recorded_at=recorded_at_utc,
            invalidated_at=None,
            memtx_zone=memtx_zone,
            taint_level=taint_level,
            source_type=source_type,
            author_actor=author_actor,
            provenance_hash=provenance_hash,
            evidence_refs=list(evidence_refs),
            confidence=confidence,
        )
        self._facts.append(new_fact)
        if embedding is not None:
            self._embeddings[fact_id] = tuple(float(v) for v in embedding)
        return new_fact

    async def query_as_of(
        self,
        workspace_id: str,
        entity_urn: str,
        as_of_valid_time: datetime,
        as_of_system_time: datetime | None = None,
        *,
        fact_key: str | None = None,
    ) -> list[BiTemporalFactDTO]:
        ws_uuid = UUID(_validate_workspace_id(workspace_id))
        as_of_valid_utc = ensure_utc(as_of_valid_time)
        as_of_sys_utc = (
            ensure_utc(as_of_system_time) if as_of_system_time is not None else None
        )

        results: list[BiTemporalFactDTO] = []
        for fact in self._facts:
            if fact.workspace_id != ws_uuid or fact.entity_urn != entity_urn:
                continue
            if fact_key is not None and fact.fact_key != fact_key:
                continue
            if not (
                fact.valid_from <= as_of_valid_utc
                and (fact.valid_to is None or fact.valid_to > as_of_valid_utc)
            ):
                continue
            if as_of_sys_utc is not None:
                if fact.recorded_at is None or fact.recorded_at > as_of_sys_utc:
                    continue
                if fact.invalidated_at is not None and fact.invalidated_at <= as_of_sys_utc:
                    continue
            else:
                if fact.invalidated_at is not None:
                    continue
            results.append(fact)

        results.sort(
            key=lambda f: (
                f.fact_key,
                -f.valid_from.timestamp(),
                -(f.recorded_at.timestamp() if f.recorded_at else 0.0),
            )
        )
        return results

    async def get_timeline(
        self,
        workspace_id: str,
        entity_urn: str,
        *,
        include_invalidated: bool = True,
    ) -> list[BiTemporalFactDTO]:
        ws_uuid = UUID(_validate_workspace_id(workspace_id))
        rows = [
            f
            for f in self._facts
            if f.workspace_id == ws_uuid
            and f.entity_urn == entity_urn
            and (include_invalidated or f.invalidated_at is None)
        ]
        rows.sort(
            key=lambda f: (
                f.valid_from,
                f.recorded_at or datetime.min.replace(tzinfo=timezone.utc),
            )
        )
        return rows

    async def get_active_facts(
        self,
        workspace_id: str,
        entity_urn: str,
    ) -> list[BiTemporalFactDTO]:
        ws_uuid = UUID(_validate_workspace_id(workspace_id))
        rows = [
            f
            for f in self._facts
            if f.workspace_id == ws_uuid
            and f.entity_urn == entity_urn
            and f.valid_to is None
            and f.invalidated_at is None
        ]
        rows.sort(key=lambda f: f.fact_key)
        return rows

    async def search_similar(
        self,
        workspace_id: str,
        query_embedding: Sequence[float],
        limit: int = 10,
    ) -> list[BiTemporalFactDTO]:
        if limit <= 0 or limit > 100:
            raise ValueError("limit must be between 1 and 100")
        ws_uuid = UUID(_validate_workspace_id(workspace_id))
        scored: list[tuple[float, BiTemporalFactDTO]] = []
        for fact in self._facts:
            if (
                fact.workspace_id != ws_uuid
                or fact.invalidated_at is not None
                or fact.valid_to is not None
                or fact.memtx_zone != MemTXZone.VERIFIED
                or fact.id is None
            ):
                continue
            emb = self._embeddings.get(fact.id)
            if emb is None:
                continue
            scored.append((_cosine_distance(query_embedding, emb), fact))
        scored.sort(key=lambda item: item[0])
        return [fact for _, fact in scored[:limit]]

    async def recall_verified_similar(
        self,
        workspace_id: str,
        embedding: list[float],
        *,
        limit: int = 10,
    ) -> list[BiTemporalFactDTO]:
        return await self.search_similar(workspace_id, embedding, limit=limit)

    async def execute_temporal_rollback(
        self,
        workspace_id: str,
        since_recorded_at: datetime,
        provenance_hashes: Sequence[str],
        *,
        dry_run: bool = False,
    ) -> list[UUID]:
        ws_uuid = UUID(_validate_workspace_id(workspace_id))
        hashes = set(h.strip() for h in provenance_hashes if h.strip())
        if not hashes:
            raise ValueError("provenance_hashes must contain at least one hash")
        cutoff = ensure_utc(since_recorded_at)
        now = datetime.now(tz=timezone.utc)

        affected_ids: list[UUID] = []
        updated: list[BiTemporalFactDTO] = []
        for fact in self._facts:
            fact_recorded = ensure_utc(fact.recorded_at) if fact.recorded_at else None
            matches = (
                fact.workspace_id == ws_uuid
                and fact.invalidated_at is None
                and fact_recorded is not None
                and fact_recorded >= cutoff
                and fact.provenance_hash in hashes
            )
            if matches:
                if fact.id is not None:
                    affected_ids.append(fact.id)
                if not dry_run:
                    updated.append(
                        fact.model_copy(
                            update={
                                "invalidated_at": now,
                                "memtx_zone": MemTXZone.QUARANTINED,
                                "taint_level": TaintLevel.BLOCKED,
                            }
                        )
                    )
                    continue
            updated.append(fact)

        if not dry_run:
            self._facts = updated
        return affected_ids

    async def execute_rollback(self, plan: RollbackPlan) -> int:
        affected = await self.execute_temporal_rollback(
            workspace_id=plan.workspace_id,
            since_recorded_at=plan.recorded_after,
            provenance_hashes=plan.provenance_hashes,
            dry_run=False,
        )
        return len(affected)
