"""PostgreSQL & In-Memory bi-temporal repositories for ``harness.bi_temporal_facts``.

v1.1 hardening invariants (H-06, M-06, H-16):
- Out-of-order / stale writes where ``new.valid_from < existing_active.valid_from``
  are strictly rejected so negative intervals (``valid_to < valid_from``) or silent
  state regressions can never occur.
- True append-only system-time versioning in ``InMemoryBiTemporalStore``:
  updates and rollbacks NEVER mutate historical ``_VersionEntry`` records in place,
  so ``query_as_of(..., as_of_system_time=T_before)`` returns the exact original
  ``valid_to``, ``memtx_zone``, ``taint_level``, and ``invalidated_at`` values.
- O(1) indexed ``InMemoryBiTemporalStore`` keyed by ``(workspace_id, entity_urn, fact_key)``
  plus workspace revision counter for retriever graph-cache invalidation.
- Atomic ``project_batch`` commits all facts of a single CloudEvent together.
"""

from __future__ import annotations

import json
import math
import time
from collections import OrderedDict, defaultdict
from dataclasses import dataclass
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

    async def list_workspace_facts(
        self,
        workspace_id: str,
        *,
        as_of_valid_time: datetime | None = None,
        as_of_system_time: datetime | None = None,
        verified_only: bool = True,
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


MAX_CACHED_WORKSPACES = 4096


def _lru_set(
    mapping: OrderedDict[str, Any],
    key: str,
    value: Any,
    limit: int,
) -> None:
    """Insert or update a key in an OrderedDict, evicting the oldest entry if full."""
    if key in mapping:
        mapping.move_to_end(key)
    else:
        while len(mapping) >= limit:
            mapping.popitem(last=False)
    mapping[key] = value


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
        revision_ttl_sec: float = 1.0,
        max_cached_workspaces: int = MAX_CACHED_WORKSPACES,
    ) -> None:
        if max_scan_tuples <= 0:
            raise ValueError("max_scan_tuples must be positive")
        self._pool = pool
        self._database_url = database_url
        self._max_scan_tuples = int(max_scan_tuples)
        self._min_size = min_size
        self._max_size = max_size
        self._owns_pool = False
        self._max_cached_workspaces = max(1, int(max_cached_workspaces))
        self._ws_revisions: OrderedDict[str, int] = OrderedDict()
        self._revision_ttl_sec = max(0.0, float(revision_ttl_sec))
        self._db_revision_cache: OrderedDict[
            str, tuple[float, tuple[int, float, float]]
        ] = OrderedDict()

    def revision(self, workspace_id: str | UUID) -> int:
        """Return local monotonic write revision for a workspace."""
        canonical_ws = _validate_workspace_id(str(workspace_id))
        return self._ws_revisions.get(canonical_ws, 0)

    async def fetch_db_revision(
        self,
        workspace_id: str | UUID,
        *,
        bypass_ttl: bool = False,
    ) -> tuple[int, float, float]:
        """Query PostgreSQL for cross-worker workspace revision with a lightweight 1s local TTL (M3-12).

        Uses ``SELECT COUNT(*), COALESCE(EXTRACT(EPOCH FROM MAX(recorded_at)), 0),
        COALESCE(EXTRACT(EPOCH FROM MAX(invalidated_at)), 0) FROM harness.bi_temporal_facts``
        under ``SET LOCAL app.current_workspace_id`` so multi-worker ``HippoRAGRetriever``
        instances observe writes and rollbacks committed by other workers cleanly.
        """
        canonical_ws = _validate_workspace_id(str(workspace_id))
        if self._pool is None:
            return (self._ws_revisions.get(canonical_ws, 0), 0.0, 0.0)

        now = time.monotonic()
        if not bypass_ttl and self._revision_ttl_sec > 0.0:
            cached = self._db_revision_cache.get(canonical_ws)
            if cached is not None and (now - cached[0]) < self._revision_ttl_sec:
                self._db_revision_cache.move_to_end(canonical_ws)
                return cached[1]

        pool = self._require_pool()
        async with pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    await self._set_local_workspace(cur, canonical_ws)
                    await cur.execute(
                        "SELECT COUNT(*), "
                        "       COALESCE(EXTRACT(EPOCH FROM MAX(recorded_at)), 0), "
                        "       COALESCE(EXTRACT(EPOCH FROM MAX(invalidated_at)), 0) "
                        "FROM harness.bi_temporal_facts "
                        "WHERE workspace_id = %s",
                        (canonical_ws,),
                    )
                    row = await cur.fetchone()
                    if row is None:
                        token = (0, 0.0, 0.0)
                    else:
                        token = (int(row[0]), float(row[1]), float(row[2]))

        _lru_set(
            self._db_revision_cache,
            canonical_ws,
            (time.monotonic(), token),
            self._max_cached_workspaces,
        )
        return token

    def _bump_revision(self, canonical_ws: str) -> None:
        next_rev = self._ws_revisions.get(canonical_ws, 0) + 1
        _lru_set(self._ws_revisions, canonical_ws, next_rev, self._max_cached_workspaces)
        self._db_revision_cache.pop(canonical_ws, None)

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

    async def _upsert_in_cursor(
        self,
        cur: Any,
        canonical_ws: str,
        *,
        entity_urn: str,
        fact_key: str,
        fact_value: dict[str, Any],
        summary_text: str,
        valid_from_utc: datetime,
        provenance_hash: str,
        evidence_refs: Sequence[str],
        vector_literal: str | None,
        source_type: str,
        author_actor: str,
        memtx_zone: MemTXZone,
        taint_level: TaintLevel,
        confidence: float,
        recorded_at_utc: datetime | None,
    ) -> BiTemporalFactDTO:
        # 1. Serialize concurrent upserts per (workspace_id, entity_urn, fact_key) (H2-12).
        await cur.execute(
            "SELECT pg_advisory_xact_lock(hashtext(%s || '|' || %s || '|' || %s))",
            (canonical_ws, entity_urn, fact_key),
        )

        # 2. Establish one consistent transaction system timestamp so invalidated_at,
        #    closed historical copy recorded_at, and new active row recorded_at align.
        if recorded_at_utc is not None:
            tx_recorded_at = recorded_at_utc
        else:
            await cur.execute("SELECT now()")
            tx_recorded_at = ensure_utc((await cur.fetchone())[0])

        # 3. Inspect current active row (if any) without mutating historical valid_to in-place.
        await cur.execute(
            "SELECT id, fact_value, summary_text, embedding::text, "
            "       valid_from, memtx_zone, taint_level, source_type, "
            "       author_actor, provenance_hash, evidence_refs, confidence "
            "FROM harness.bi_temporal_facts "
            "WHERE workspace_id = %s "
            "  AND entity_urn = %s "
            "  AND fact_key = %s "
            "  AND valid_to IS NULL "
            "  AND invalidated_at IS NULL "
            "LIMIT 1",
            (canonical_ws, entity_urn, fact_key),
        )
        prior_row = await cur.fetchone()
        if prior_row is not None:
            prior_id = prior_row[0]
            prior_valid_from = ensure_utc(prior_row[4])
            if valid_from_utc < prior_valid_from:
                raise ValueError(
                    f"Out-of-order stale write rejected for {entity_urn}/{fact_key}: "
                    f"new valid_from {valid_from_utc.isoformat()} < active valid_from "
                    f"{prior_valid_from.isoformat()}"
                )

            # True Bi-Temporal Append-Only (H2-12):
            # (a) Mark prior active row invalidated_at = tx_recorded_at, preserving valid_to = NULL
            #     so historical system-time queries (as_of_system < tx_recorded_at) see the original
            #     unbounded active fact unchanged.
            await cur.execute(
                "UPDATE harness.bi_temporal_facts "
                "SET invalidated_at = %s "
                "WHERE id = %s AND workspace_id = %s",
                (tx_recorded_at, prior_id, canonical_ws),
            )

            # (b) Insert closed historical copy covering [prior_valid_from, valid_from_utc)
            #     as of tx_recorded_at so current system time knows when prior fact ended.
            if valid_from_utc > prior_valid_from:
                prior_fact_val = prior_row[1]
                prior_fact_val_json = (
                    prior_fact_val
                    if isinstance(prior_fact_val, str)
                    else json.dumps(prior_fact_val)
                )
                prior_ev_refs = prior_row[10]
                prior_ev_refs_json = (
                    prior_ev_refs
                    if isinstance(prior_ev_refs, str)
                    else json.dumps(list(prior_ev_refs) if prior_ev_refs is not None else [])
                )
                await cur.execute(
                    "INSERT INTO harness.bi_temporal_facts ("
                    "  workspace_id, entity_urn, fact_key, fact_value, summary_text, "
                    "  embedding, valid_from, valid_to, recorded_at, invalidated_at, "
                    "  memtx_zone, taint_level, source_type, author_actor, "
                    "  provenance_hash, evidence_refs, confidence"
                    ") VALUES ("
                    "  %s, %s, %s, %s::jsonb, %s, "
                    "  %s::vector, %s, %s, %s, NULL, "
                    "  %s, %s, %s, %s, "
                    "  %s, %s::jsonb, %s"
                    ")",
                    (
                        canonical_ws,
                        entity_urn,
                        fact_key,
                        prior_fact_val_json,
                        prior_row[2],
                        prior_row[3],
                        prior_valid_from,
                        valid_from_utc,
                        tx_recorded_at,
                        prior_row[5],
                        prior_row[6],
                        prior_row[7],
                        prior_row[8],
                        prior_row[9],
                        prior_ev_refs_json,
                        prior_row[11],
                    ),
                )

        # 4. Insert the brand-new active fact row (valid_to IS NULL, invalidated_at IS NULL).
        await cur.execute(
            f"INSERT INTO harness.bi_temporal_facts ("
            f"  workspace_id, entity_urn, fact_key, fact_value, summary_text, "
            f"  embedding, valid_from, valid_to, recorded_at, invalidated_at, "
            f"  memtx_zone, taint_level, source_type, author_actor, "
            f"  provenance_hash, evidence_refs, confidence"
            f") VALUES ("
            f"  %s, %s, %s, %s::jsonb, %s, "
            f"  %s::vector, %s, NULL, %s, NULL, "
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
                tx_recorded_at,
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
            raise RuntimeError(
                f"Failed to insert active bi-temporal fact for {entity_urn}/{fact_key}"
            )
        return _row_to_fact_dto(row)

    async def upsert_fact(
        self,
        workspace_id: str,
        entity_urn: str,
        fact_key: str,
        fact_value: dict[str, Any],
        summary_text: str,
        valid_from: datetime,
        provenance_hash: str,
        evidence_refs: Sequence[str] = (),
        embedding: Sequence[float] | None = None,
        *,
        source_type: str = "cp_topology_event",
        author_actor: str = "cp.topology",
        memtx_zone: MemTXZone = MemTXZone.VERIFIED,
        taint_level: TaintLevel = TaintLevel.CLEAN,
        confidence: float = 1.0,
        recorded_at: datetime | None = None,
    ) -> BiTemporalFactDTO:
        """Upsert a bi-temporal fact, closing the prior active version atomically."""
        return await self.project_topology_entity_upserted(
            workspace_id=workspace_id,
            entity_urn=entity_urn,
            fact_key=fact_key,
            fact_value=fact_value,
            summary_text=summary_text,
            valid_from=valid_from,
            provenance_hash=provenance_hash,
            evidence_refs=evidence_refs,
            embedding=embedding,
            source_type=source_type,
            author_actor=author_actor,
            memtx_zone=memtx_zone,
            taint_level=taint_level,
            confidence=confidence,
            recorded_at=recorded_at,
        )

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
                    result = await self._upsert_in_cursor(
                        cur,
                        canonical_ws,
                        entity_urn=entity_urn,
                        fact_key=fact_key,
                        fact_value=fact_value,
                        summary_text=summary_text,
                        valid_from_utc=valid_from_utc,
                        provenance_hash=provenance_hash,
                        evidence_refs=evidence_refs,
                        vector_literal=vector_literal,
                        source_type=source_type,
                        author_actor=author_actor,
                        memtx_zone=memtx_zone,
                        taint_level=taint_level,
                        confidence=confidence,
                        recorded_at_utc=recorded_at_utc,
                    )
        self._bump_revision(canonical_ws)
        return result

    async def project_batch(
        self,
        workspace_id: str,
        facts: Sequence[BiTemporalFactDTO],
        *,
        recorded_at: datetime | None = None,
    ) -> list[BiTemporalFactDTO]:
        """Atomically persist all facts for one CloudEvent inside a single DB transaction."""
        if not facts:
            return []
        recorded_at_utc = ensure_utc(recorded_at) if recorded_at is not None else None
        pool = self._require_pool()
        async with pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    canonical_ws = await self._set_local_workspace(cur, workspace_id)
                    projected: list[BiTemporalFactDTO] = []
                    for dto in facts:
                        projected.append(
                            await self._upsert_in_cursor(
                                cur,
                                canonical_ws,
                                entity_urn=dto.entity_urn,
                                fact_key=dto.fact_key,
                                fact_value=dto.fact_value,
                                summary_text=dto.summary_text,
                                valid_from_utc=ensure_utc(dto.valid_from),
                                provenance_hash=dto.provenance_hash,
                                evidence_refs=dto.evidence_refs,
                                vector_literal=None,
                                source_type=dto.source_type,
                                author_actor=dto.author_actor,
                                memtx_zone=dto.memtx_zone,
                                taint_level=dto.taint_level,
                                confidence=dto.confidence,
                                recorded_at_utc=recorded_at_utc or dto.recorded_at,
                            )
                        )
        self._bump_revision(canonical_ws)
        return projected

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
                    dtos = [_row_to_fact_dto(row) for row in rows]
                    if as_of_system_time is not None:
                        as_of_sys_utc = ensure_utc(as_of_system_time)
                        dtos = [
                            dto.model_copy(update={"invalidated_at": None})
                            if dto.invalidated_at is not None and dto.invalidated_at > as_of_sys_utc
                            else dto
                            for dto in dtos
                        ]
                    return dtos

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

    async def list_workspace_facts(
        self,
        workspace_id: str,
        *,
        as_of_valid_time: datetime | None = None,
        as_of_system_time: datetime | None = None,
        verified_only: bool = True,
    ) -> list[BiTemporalFactDTO]:
        """Return bi-temporal facts scoped to a workspace for graph/tag retrieval."""
        pool = self._require_pool()
        async with pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    canonical_ws = await self._set_local_workspace(cur, workspace_id)
                    clauses = ["workspace_id = %s"]
                    params: list[Any] = [canonical_ws]

                    if as_of_valid_time is not None:
                        as_of_valid_utc = ensure_utc(as_of_valid_time)
                        clauses.append("valid_from <= %s")
                        clauses.append("(valid_to IS NULL OR valid_to > %s)")
                        params.extend([as_of_valid_utc, as_of_valid_utc])
                    else:
                        clauses.append("valid_to IS NULL")

                    if as_of_system_time is not None:
                        as_of_sys_utc = ensure_utc(as_of_system_time)
                        clauses.append("recorded_at <= %s")
                        clauses.append("(invalidated_at IS NULL OR invalidated_at > %s)")
                        params.extend([as_of_sys_utc, as_of_sys_utc])
                    else:
                        clauses.append("invalidated_at IS NULL")

                    if verified_only:
                        clauses.append("memtx_zone = 'verified'")
                        clauses.append("taint_level != 'blocked'")

                    where_sql = " AND ".join(clauses)
                    await cur.execute(
                        f"SELECT {_FACT_COLUMNS} "
                        f"FROM harness.bi_temporal_facts "
                        f"WHERE {where_sql} "
                        f"ORDER BY entity_urn ASC, fact_key ASC, valid_from DESC",
                        tuple(params),
                    )
                    rows = await cur.fetchall()
                    dtos = [_row_to_fact_dto(row) for row in rows]
                    if as_of_system_time is not None:
                        as_of_sys_utc = ensure_utc(as_of_system_time)
                        dtos = [
                            dto.model_copy(update={"invalidated_at": None})
                            if dto.invalidated_at is not None and dto.invalidated_at > as_of_sys_utc
                            else dto
                            for dto in dtos
                        ]
                    return dtos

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
                    affected = [
                        r[0] if isinstance(r[0], UUID) else UUID(str(r[0]))
                        for r in rows
                    ]
        if not dry_run and affected:
            self._bump_revision(canonical_ws)
        return affected

    async def execute_rollback(self, plan: RollbackPlan) -> int:
        """FactStoreExecutor conformance for TemporalRollbackService."""
        affected = await self.execute_temporal_rollback(
            workspace_id=plan.workspace_id,
            since_recorded_at=plan.recorded_after,
            provenance_hashes=plan.provenance_hashes,
            dry_run=False,
        )
        return len(affected)

    async def record_sleep_run(
        self,
        report: Any,
        *,
        status: str | None = None,
        error_message: str | None = None,
    ) -> UUID:
        """Persist a completed sleep consolidation run row into ``harness.sleep_consolidation_runs`` (M2-05)."""
        effective_status = status or ("dry_run" if getattr(report, "dry_run", False) else "completed")
        if hasattr(report, "model_dump"):
            report_payload = report.model_dump(mode="json")
        elif isinstance(report, dict):
            report_payload = dict(report)
        else:
            report_payload = {"run_id": str(getattr(report, "run_id", ""))}

        pool = self._require_pool()
        async with pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    canonical_ws = await self._set_local_workspace(
                        cur, str(getattr(report, "workspace_id"))
                    )
                    await cur.execute(
                        "INSERT INTO harness.sleep_consolidation_runs ("
                        "  workspace_id, run_id, db_role, status, "
                        "  episodes_processed, facts_promoted, facts_redacted, "
                        "  facts_quarantined, facts_blocked, skills_promoted, "
                        "  negative_lessons_recorded, report_payload, "
                        "  started_at, completed_at, error_message"
                        ") VALUES ("
                        "  %s, %s, %s, %s, "
                        "  %s, %s, %s, "
                        "  %s, %s, %s, "
                        "  %s, %s::jsonb, "
                        "  %s, %s, %s"
                        ") ON CONFLICT (run_id) DO UPDATE SET "
                        "  status = EXCLUDED.status, "
                        "  episodes_processed = EXCLUDED.episodes_processed, "
                        "  facts_promoted = EXCLUDED.facts_promoted, "
                        "  facts_redacted = EXCLUDED.facts_redacted, "
                        "  facts_quarantined = EXCLUDED.facts_quarantined, "
                        "  facts_blocked = EXCLUDED.facts_blocked, "
                        "  skills_promoted = EXCLUDED.skills_promoted, "
                        "  negative_lessons_recorded = EXCLUDED.negative_lessons_recorded, "
                        "  report_payload = EXCLUDED.report_payload, "
                        "  completed_at = EXCLUDED.completed_at, "
                        "  error_message = EXCLUDED.error_message "
                        "RETURNING id",
                        (
                            canonical_ws,
                            str(getattr(report, "run_id")),
                            str(getattr(report, "db_role", "sleep_worker_role")),
                            effective_status,
                            int(getattr(report, "episodes_processed", 0)),
                            int(getattr(report, "facts_promoted", 0)),
                            int(getattr(report, "facts_redacted", 0)),
                            int(getattr(report, "facts_quarantined", 0)),
                            int(getattr(report, "facts_blocked", 0)),
                            int(getattr(report, "skills_promoted", 0)),
                            int(getattr(report, "negative_lessons_recorded", 0)),
                            json.dumps(report_payload),
                            ensure_utc(getattr(report, "started_at")),
                            ensure_utc(getattr(report, "completed_at")),
                            error_message,
                        ),
                    )
                    row = await cur.fetchone()
                    if row is None:
                        raise RuntimeError(
                            f"Failed to persist sleep consolidation run '{getattr(report, 'run_id', '')}'"
                        )
                    return row[0] if isinstance(row[0], UUID) else UUID(str(row[0]))


@dataclass
class _SystemVersion:
    """Immutable append-only system-time snapshot of a single logical fact row."""

    fact: BiTemporalFactDTO
    sys_from: datetime
    sys_to: datetime | None = None


class InMemoryBiTemporalStore:
    """O(1)-indexed, append-only true bi-temporal store (H-06, M-06, H-16)."""

    def __init__(self) -> None:
        # Logical fact_id -> chronological list of immutable system-time snapshots.
        self._versions_by_id: dict[UUID, list[_SystemVersion]] = {}
        # Active fact_id index: (workspace_id, entity_urn, fact_key) -> fact_id.
        self._active_by_key: dict[tuple[UUID, str, str], UUID] = {}
        # Secondary indexes for fast entity/workspace queries (no full-table copy on upsert).
        self._fact_ids_by_entity: dict[tuple[UUID, str], list[UUID]] = defaultdict(list)
        self._fact_ids_by_ws: dict[UUID, list[UUID]] = defaultdict(list)
        self._active_ids_by_ws: dict[UUID, set[UUID]] = defaultdict(set)
        self._embeddings: dict[UUID, tuple[float, ...]] = {}
        self._ws_revisions: dict[UUID, int] = defaultdict(int)

    def revision(self, workspace_id: str | UUID) -> int:
        """Return monotonic mutation counter for a workspace (used for retriever graph caching)."""
        ws_uuid = UUID(_validate_workspace_id(str(workspace_id)))
        return self._ws_revisions.get(ws_uuid, 0)

    def _bump_revision(self, ws_uuid: UUID) -> None:
        self._ws_revisions[ws_uuid] += 1

    def _latest_fact(self, fact_id: UUID) -> BiTemporalFactDTO:
        return self._versions_by_id[fact_id][-1].fact

    def _fact_as_of_system_time(
        self,
        fact_id: UUID,
        as_of_sys_utc: datetime,
    ) -> BiTemporalFactDTO | None:
        versions = self._versions_by_id[fact_id]
        for ver in reversed(versions):
            if ver.sys_from <= as_of_sys_utc and (ver.sys_to is None or ver.sys_to > as_of_sys_utc):
                return ver.fact
        return None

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

        # O(1) lookup for active version on (workspace_id, entity_urn, fact_key).
        composite_key = (ws_uuid, entity_urn, fact_key)
        prior_id = self._active_by_key.get(composite_key)
        if prior_id is not None:
            prior_latest = self._latest_fact(prior_id)
            if valid_from_utc < prior_latest.valid_from:
                raise ValueError(
                    f"Out-of-order stale write rejected for {entity_urn}/{fact_key}: "
                    f"new valid_from {valid_from_utc.isoformat()} < active valid_from "
                    f"{prior_latest.valid_from.isoformat()}"
                )

            # Append-only system-time close: preserve prior version untouched for historical AS OF queries.
            prior_ver = self._versions_by_id[prior_id][-1]
            prior_ver.sys_to = recorded_at_utc
            closed_dto = prior_latest.model_copy(update={"valid_to": valid_from_utc})
            self._versions_by_id[prior_id].append(
                _SystemVersion(fact=closed_dto, sys_from=recorded_at_utc, sys_to=None)
            )
            self._active_ids_by_ws[ws_uuid].discard(prior_id)

        # Append brand-new active fact version in O(1).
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
        self._versions_by_id[fact_id] = [
            _SystemVersion(fact=new_fact, sys_from=recorded_at_utc, sys_to=None)
        ]
        self._active_by_key[composite_key] = fact_id
        self._fact_ids_by_entity[(ws_uuid, entity_urn)].append(fact_id)
        self._fact_ids_by_ws[ws_uuid].append(fact_id)
        self._active_ids_by_ws[ws_uuid].add(fact_id)
        if embedding is not None:
            self._embeddings[fact_id] = tuple(float(v) for v in embedding)
        self._bump_revision(ws_uuid)
        return new_fact

    async def upsert_fact(
        self,
        workspace_id: str,
        entity_urn: str,
        fact_key: str,
        fact_value: dict[str, Any],
        summary_text: str,
        valid_from: datetime,
        provenance_hash: str,
        evidence_refs: Sequence[str] = (),
        embedding: Sequence[float] | None = None,
        *,
        source_type: str = "cp_topology_event",
        author_actor: str = "cp.topology",
        memtx_zone: MemTXZone = MemTXZone.VERIFIED,
        taint_level: TaintLevel = TaintLevel.CLEAN,
        confidence: float = 1.0,
        recorded_at: datetime | None = None,
    ) -> BiTemporalFactDTO:
        """Upsert a bi-temporal fact, closing the prior active version atomically."""
        return await self.project_topology_entity_upserted(
            workspace_id=workspace_id,
            entity_urn=entity_urn,
            fact_key=fact_key,
            fact_value=fact_value,
            summary_text=summary_text,
            valid_from=valid_from,
            provenance_hash=provenance_hash,
            evidence_refs=evidence_refs,
            embedding=embedding,
            source_type=source_type,
            author_actor=author_actor,
            memtx_zone=memtx_zone,
            taint_level=taint_level,
            confidence=confidence,
            recorded_at=recorded_at,
        )

    async def project_batch(
        self,
        workspace_id: str,
        facts: Sequence[BiTemporalFactDTO],
        *,
        recorded_at: datetime | None = None,
    ) -> list[BiTemporalFactDTO]:
        """Atomically validate and commit all facts of one event (all-or-nothing)."""
        if not facts:
            return []
        canonical_ws = _validate_workspace_id(workspace_id)
        ws_uuid = UUID(canonical_ws)

        # Pre-validate all out-of-order constraints before mutating any state.
        seen_latest_vf: dict[tuple[UUID, str, str], datetime] = {}
        for dto in facts:
            vf = ensure_utc(dto.valid_from)
            key = (ws_uuid, dto.entity_urn, dto.fact_key)
            prior_id = self._active_by_key.get(key)
            if prior_id is not None:
                prior_vf = self._latest_fact(prior_id).valid_from
                if vf < prior_vf:
                    raise ValueError(
                        f"Out-of-order stale write rejected for {dto.entity_urn}/{dto.fact_key}: "
                        f"new valid_from {vf.isoformat()} < active valid_from {prior_vf.isoformat()}"
                    )
            if key in seen_latest_vf and vf < seen_latest_vf[key]:
                raise ValueError(
                    f"Out-of-order stale write within batch for {dto.entity_urn}/{dto.fact_key}"
                )
            seen_latest_vf[key] = vf

        committed: list[BiTemporalFactDTO] = []
        for dto in facts:
            stored = await self.project_topology_entity_upserted(
                workspace_id=canonical_ws,
                entity_urn=dto.entity_urn,
                fact_key=dto.fact_key,
                fact_value=dto.fact_value,
                summary_text=dto.summary_text,
                valid_from=dto.valid_from,
                provenance_hash=dto.provenance_hash,
                evidence_refs=dto.evidence_refs,
                source_type=dto.source_type,
                author_actor=dto.author_actor,
                memtx_zone=dto.memtx_zone,
                taint_level=dto.taint_level,
                confidence=dto.confidence,
                recorded_at=recorded_at or dto.recorded_at,
            )
            committed.append(stored)
        return committed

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

        fact_ids = self._fact_ids_by_entity.get((ws_uuid, entity_urn), ())
        results: list[BiTemporalFactDTO] = []
        for fid in fact_ids:
            fact = (
                self._fact_as_of_system_time(fid, as_of_sys_utc)
                if as_of_sys_utc is not None
                else self._latest_fact(fid)
            )
            if fact is None:
                continue
            if fact_key is not None and fact.fact_key != fact_key:
                continue
            if not (
                fact.valid_from <= as_of_valid_utc
                and (fact.valid_to is None or fact.valid_to > as_of_valid_utc)
            ):
                continue
            if as_of_sys_utc is None and fact.invalidated_at is not None:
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
        fact_ids = self._fact_ids_by_entity.get((ws_uuid, entity_urn), ())
        rows: list[BiTemporalFactDTO] = []
        for fid in fact_ids:
            fact = self._latest_fact(fid)
            if not include_invalidated and fact.invalidated_at is not None:
                continue
            rows.append(fact)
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
        fact_ids = self._fact_ids_by_entity.get((ws_uuid, entity_urn), ())
        rows: list[BiTemporalFactDTO] = []
        for fid in fact_ids:
            fact = self._latest_fact(fid)
            if fact.valid_to is None and fact.invalidated_at is None:
                rows.append(fact)
        rows.sort(key=lambda f: f.fact_key)
        return rows

    async def list_workspace_facts(
        self,
        workspace_id: str,
        *,
        as_of_valid_time: datetime | None = None,
        as_of_system_time: datetime | None = None,
        verified_only: bool = True,
    ) -> list[BiTemporalFactDTO]:
        ws_uuid = UUID(_validate_workspace_id(workspace_id))
        as_of_valid_utc = (
            ensure_utc(as_of_valid_time) if as_of_valid_time is not None else None
        )
        as_of_sys_utc = (
            ensure_utc(as_of_system_time) if as_of_system_time is not None else None
        )

        # Fast path: current active facts use O(active) set directly.
        if as_of_valid_utc is None and as_of_sys_utc is None:
            candidate_ids = list(self._active_ids_by_ws.get(ws_uuid, ()))
        else:
            candidate_ids = self._fact_ids_by_ws.get(ws_uuid, [])

        rows: list[BiTemporalFactDTO] = []
        for fid in candidate_ids:
            fact = (
                self._fact_as_of_system_time(fid, as_of_sys_utc)
                if as_of_sys_utc is not None
                else self._latest_fact(fid)
            )
            if fact is None:
                continue
            if as_of_valid_utc is not None:
                if not (
                    fact.valid_from <= as_of_valid_utc
                    and (fact.valid_to is None or fact.valid_to > as_of_valid_utc)
                ):
                    continue
            else:
                if fact.valid_to is not None:
                    continue
            if as_of_sys_utc is None and fact.invalidated_at is not None:
                continue
            if verified_only and (
                fact.memtx_zone != MemTXZone.VERIFIED
                or fact.taint_level == TaintLevel.BLOCKED
            ):
                continue
            rows.append(fact)

        rows.sort(
            key=lambda f: (
                f.entity_urn,
                f.fact_key,
                -f.valid_from.timestamp(),
            )
        )
        return rows

    def get_fact_embedding(self, fact_id: UUID) -> tuple[float, ...] | None:
        """Return stored embedding vector for an in-memory fact ID, if present."""
        return self._embeddings.get(fact_id)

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
        for fid in self._active_ids_by_ws.get(ws_uuid, ()):
            fact = self._latest_fact(fid)
            if (
                fact.invalidated_at is not None
                or fact.valid_to is not None
                or fact.memtx_zone != MemTXZone.VERIFIED
            ):
                continue
            emb = self._embeddings.get(fid)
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
        rollback_at: datetime | None = None,
    ) -> list[UUID]:
        """Append-only invalidation rollback preserving historical system-time versions (H-06)."""
        ws_uuid = UUID(_validate_workspace_id(workspace_id))
        hashes = set(h.strip() for h in provenance_hashes if h.strip())
        if not hashes:
            raise ValueError("provenance_hashes must contain at least one hash")
        cutoff = ensure_utc(since_recorded_at)
        now = ensure_utc(rollback_at) if rollback_at is not None else datetime.now(tz=timezone.utc)

        affected_ids: list[UUID] = []
        for fid in list(self._fact_ids_by_ws.get(ws_uuid, ())):
            latest = self._latest_fact(fid)
            fact_recorded = ensure_utc(latest.recorded_at) if latest.recorded_at else None
            matches = (
                latest.invalidated_at is None
                and fact_recorded is not None
                and fact_recorded >= cutoff
                and latest.provenance_hash in hashes
            )
            if not matches:
                continue
            affected_ids.append(fid)
            if not dry_run:
                # Preserve original historical record untouched by closing its system-time window
                # and appending a brand-new invalidation version.
                prev_ver = self._versions_by_id[fid][-1]
                prev_ver.sys_to = now
                invalidated_dto = latest.model_copy(
                    update={
                        "invalidated_at": now,
                        "memtx_zone": MemTXZone.QUARANTINED,
                        "taint_level": TaintLevel.BLOCKED,
                    }
                )
                self._versions_by_id[fid].append(
                    _SystemVersion(fact=invalidated_dto, sys_from=now, sys_to=None)
                )
                self._active_ids_by_ws[ws_uuid].discard(fid)
                key = (ws_uuid, latest.entity_urn, latest.fact_key)
                if self._active_by_key.get(key) == fid:
                    del self._active_by_key[key]

        if not dry_run and affected_ids:
            self._bump_revision(ws_uuid)
        return affected_ids

    async def execute_rollback(self, plan: RollbackPlan) -> int:
        affected = await self.execute_temporal_rollback(
            workspace_id=plan.workspace_id,
            since_recorded_at=plan.recorded_after,
            provenance_hashes=plan.provenance_hashes,
            dry_run=False,
        )
        return len(affected)
