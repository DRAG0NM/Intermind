"""Re-audit Wave 3 hardening tests for Intermind v1.22.0:

- M4-11: HippoRAGRetriever N=8000 tail latency optimizations (16384 cache cap,
  pre-normalized unit vectors, heapq.nlargest/nsmallest top-k, lazy ScoredMemoryFact
  materialization) with exact score & tie-breaking parity.
- M4-11: AsyncMonty pool shutdown hardening (atexit cleanup guarded by
  sys.is_finalizing()/loop.is_closed(), resilient idempotent close(), unconditional
  lifespan shutdown).
- Version bump consistency to 1.22.0.
"""

from __future__ import annotations

import asyncio
import hashlib
import math
import time
import tomllib
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock
from uuid import UUID, uuid4

import httpx
import pytest

import app.investigation.monty_sandbox as monty_sandbox
import app.memory.retrievers as retrievers_mod
from app.api.auth import mint_auth_token
from app.api.main import create_app
from app.memory.models import BiTemporalFactDTO
from app.memory.public import HippoRAGRetriever, InMemoryBiTemporalStore
from app.memory.retrievers import ScoredMemoryFact, _cosine_similarity, _normalize_vector
from app.shared.types import MemTXZone, TaintLevel
from evals.harness_card import PLATFORM_VERSION, build_harness_card

HARNESS_ROOT = Path(__file__).resolve().parent.parent
WS_A = "01944000-0000-7000-8000-000000000001"
WS_A_UUID = UUID(WS_A)
AUTH_SECRET = "v122-reaudit-auth-secret-material-9876543210"
BASE_TIME = datetime(2026, 12, 25, 18, 0, 0, tzinfo=timezone.utc)


def _auth_headers(actor_id: str, *, roles: tuple[str, ...]) -> dict[str, str]:
    tok = mint_auth_token(
        secret=AUTH_SECRET,
        workspace_id=WS_A,
        actor_id=actor_id,
        roles=roles,
    )
    return {"Authorization": f"Bearer {tok}"}


def _prov(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _make_fact(
    idx: int,
    *,
    entity_urn: str,
    fact_key: str,
    summary_text: str,
    fact_value: dict | None = None,
    confidence: float = 0.9,
) -> BiTemporalFactDTO:
    return BiTemporalFactDTO(
        id=uuid4(),
        workspace_id=WS_A_UUID,
        entity_urn=entity_urn,
        fact_key=fact_key,
        fact_value=fact_value or {"idx": idx},
        summary_text=summary_text,
        valid_from=BASE_TIME + timedelta(seconds=idx % 1000),
        recorded_at=BASE_TIME + timedelta(seconds=idx % 1000),
        provenance_hash=_prov(f"v122-fact-{idx}"),
        evidence_refs=[f"ev-{idx}"],
        source_type="topology_event",
        author_actor="test-suite",
        confidence=confidence,
        memtx_zone=MemTXZone.VERIFIED,
        taint_level=TaintLevel.CLEAN,
    )


class _StaticFactStore:
    """Minimal read-only store without embeddings to exercise deterministic cache path."""

    def __init__(self, facts: list[BiTemporalFactDTO], rev: int = 1) -> None:
        self._facts = facts
        self._rev = rev

    def revision(self, _workspace_id: str) -> int:
        return self._rev

    async def get_active_facts(self, _workspace_id: str, entity_urn: str) -> list[BiTemporalFactDTO]:
        return [f for f in self._facts if f.entity_urn == entity_urn]

    async def list_workspace_facts(
        self,
        _workspace_id: str,
        *,
        as_of_valid_time: datetime | None = None,
        as_of_system_time: datetime | None = None,
        verified_only: bool = True,
    ) -> list[BiTemporalFactDTO]:
        return list(self._facts)


@pytest.mark.asyncio
async def test_hipporag_exact_score_and_tiebreak_parity() -> None:
    """Optimized HippoRAGRetriever matches reference full-sort scoring and tie-breaking."""
    facts = [
        _make_fact(
            0,
            entity_urn="urn:nginx:prod:checkout/edge/gw-01",
            fact_key="edge.b",
            summary_text="nginx gateway routing checkout 502",
            fact_value={"target_urn": "urn:k8s:prod:checkout/deployment/api-01"},
        ),
        # Deliberate tie in entity/score via identical summary/graph connectivity
        _make_fact(
            1,
            entity_urn="urn:nginx:prod:checkout/edge/gw-01",
            fact_key="edge.a",
            summary_text="nginx gateway routing checkout 502",
            fact_value={"target_urn": "urn:k8s:prod:checkout/deployment/api-01"},
        ),
        _make_fact(
            2,
            entity_urn="urn:k8s:prod:checkout/deployment/api-01",
            fact_key="k8s.rollout",
            summary_text="checkout api rollout pool cut orders-primary",
            fact_value={"target_urn": "urn:pg:prod:checkout/cluster/orders-primary"},
        ),
        _make_fact(
            3,
            entity_urn="urn:pg:prod:checkout/cluster/orders-primary",
            fact_key="pg.pool",
            summary_text="orders-primary postgres pool exhausted",
            fact_value={"relation": "saturated"},
        ),
        _make_fact(
            4,
            entity_urn="urn:svc:prod:billing/service/b-svc",
            fact_key="billing.note",
            summary_text="billing unrelated service note",
        ),
        _make_fact(
            5,
            entity_urn="urn:svc:prod:billing/service/a-svc",
            fact_key="billing.note",
            summary_text="billing unrelated service note",
        ),
    ]
    store = _StaticFactStore(facts)
    hippo = HippoRAGRetriever(store)  # type: ignore[arg-type]
    query_vec = list(retrievers_mod._deterministic_text_embedding("nginx checkout 502 pool", dims=32))
    seed_entities = ("urn:nginx:prod:checkout/edge/gw-01",)

    actual = await hippo.retrieve(
        workspace_id=WS_A,
        query_embedding=query_vec,
        seed_entities=seed_entities,
        limit=6,
    )

    # Reference computation matching pre-v1.22.0 exact semantics.
    adjacency = hippo._build_graph(facts)
    vec_scores = [
        max(
            0.0,
            _cosine_similarity(
                query_vec,
                retrievers_mod._deterministic_text_embedding(
                    f"{f.entity_urn} {f.fact_key} {f.summary_text}", dims=32
                ),
            ),
        )
        for f in facts
    ]
    top_idx = sorted(range(len(facts)), key=lambda i: vec_scores[i], reverse=True)[:2]
    seeds = set(seed_entities) | {facts[i].entity_urn for i in top_idx if vec_scores[i] > 0.0}
    sub = hippo._extract_candidate_subgraph(adjacency, seeds)
    pers: dict[str, float] = {s: 1.0 for s in seed_entities if s in sub}
    for i in top_idx:
        if vec_scores[i] > 0.0 and facts[i].entity_urn in sub:
            pers[facts[i].entity_urn] = pers.get(facts[i].entity_urn, 0.0) + 0.4 * vec_scores[i]
    ppr = hippo._compute_ppr(sub, pers)
    max_ppr = max(ppr.values(), default=0.0) or 1.0
    hops = hippo._compute_hop_distances(sub, set(seed_entities))
    ref: list[ScoredMemoryFact] = []
    for f, v_sim in zip(facts, vec_scores, strict=True):
        raw_ppr = ppr.get(f.entity_urn, 0.0)
        norm_ppr = raw_ppr / max_ppr
        hop = hops.get(f.entity_urn)
        hop_bonus = 0.0 if hop is None else (1.0 if hop == 0 else 1.0 / (1.0 + 0.35 * hop))
        total = 0.65 * norm_ppr + 0.25 * v_sim + 0.10 * hop_bonus
        reason = f"ppr={raw_ppr:.4f}, hop={hop}" if hop is not None else f"vector-only (ppr={raw_ppr:.4f})"
        ref.append(
            ScoredMemoryFact(
                fact=f,
                score=round(total, 6),
                vector_score=round(v_sim, 6),
                graph_score=round(norm_ppr, 6),
                tag_score=0.0,
                hop_distance=hop,
                strategy=hippo.strategy_name,
                reason=reason,
            )
        )
    ref.sort(key=lambda item: (-item.score, item.fact.entity_urn, item.fact.fact_key))

    assert [(r.fact.entity_urn, r.fact.fact_key) for r in actual] == [
        (r.fact.entity_urn, r.fact.fact_key) for r in ref
    ]
    for a, e in zip(actual, ref, strict=True):
        assert a.score == e.score
        assert a.vector_score == e.vector_score
        assert a.graph_score == e.graph_score
        assert a.hop_distance == e.hop_distance
        assert a.reason == e.reason

    # With empty query vector (pure PPR+hop), edge.a and edge.b tie identically on
    # entity_urn and score, so tie-break places edge.a before edge.b.
    tie_res = await hippo.retrieve(
        workspace_id=WS_A,
        query_embedding=[],
        seed_entities=seed_entities,
        limit=6,
    )
    edge_positions = [r.fact.fact_key for r in tie_res if r.fact.fact_key in ("edge.a", "edge.b")]
    assert edge_positions == ["edge.a", "edge.b"]
    # Similarly a-svc precedes b-svc when both tie with score 0.0.
    svc_positions = [
        r.fact.entity_urn
        for r in tie_res
        if r.fact.entity_urn.endswith(("a-svc", "b-svc"))
    ]
    assert svc_positions == [
        "urn:svc:prod:billing/service/a-svc",
        "urn:svc:prod:billing/service/b-svc",
    ]

    # Non-finite and zero-norm vectors fail safely to 0.0 vector scores.
    assert _normalize_vector([]) == ()
    assert _normalize_vector([0.0, 0.0, 0.0]) == ()
    assert _normalize_vector([1.0, float("nan"), 0.0]) == ()
    assert _normalize_vector([1.0, float("inf"), 0.0]) == ()
    nan_res = await hippo.retrieve(
        workspace_id=WS_A,
        query_embedding=[float("nan")] * 32,
        seed_entities=seed_entities,
        limit=3,
    )
    assert all(item.vector_score == 0.0 for item in nan_res)


@pytest.mark.asyncio
async def test_hipporag_n8000_warm_cache_zero_thrashing(monkeypatch: pytest.MonkeyPatch) -> None:
    """N=8000 warm query hits all 8000 cached unit vectors with 0 extra embedding computations."""
    n = 8000
    facts = [
        _make_fact(
            i,
            entity_urn=f"urn:k8s:prod:svc-{i % 400}/deployment/pod-{i}",
            fact_key=f"svc.status.{i}",
            summary_text=f"service svc-{i % 400} pod-{i} latency timeout pool",
            fact_value=(
                {"target_urn": f"urn:k8s:prod:svc-{(i + 1) % 400}/deployment/pod-{i + 1}"}
                if i < n - 1
                else {"idx": i}
            ),
        )
        for i in range(n)
    ]
    store = _StaticFactStore(facts)
    hippo = HippoRAGRetriever(store)  # type: ignore[arg-type]
    assert hippo._max_embedding_cache_entries == 16384

    orig_embed = retrievers_mod._deterministic_text_embedding
    embed_calls = 0

    def _counting_embed(text: str, dims: int = 32) -> tuple[float, ...]:
        nonlocal embed_calls
        embed_calls += 1
        return orig_embed(text, dims=dims)

    monkeypatch.setattr(retrievers_mod, "_deterministic_text_embedding", _counting_embed)
    query_vec = list(orig_embed("service svc-42 latency timeout pool", dims=32))

    # Cold query populates the graph and 8000-entry unit-normalized embedding cache.
    t0 = time.perf_counter()
    cold_res = await hippo.retrieve(
        workspace_id=WS_A,
        query_embedding=query_vec,
        seed_entities=("urn:k8s:prod:svc-42/deployment/pod-42",),
        limit=5,
    )
    cold_ms = (time.perf_counter() - t0) * 1000.0
    assert len(cold_res) == 5
    assert embed_calls == n
    assert len(hippo._embedding_cache) == n

    # Cached vectors are pre-normalized to unit length.
    sample_vec = next(iter(hippo._embedding_cache.values()))
    assert math.isclose(sum(v * v for v in sample_vec), 1.0, abs_tol=1e-9)

    # Warm query MUST perform 0 extra _deterministic_text_embedding calls.
    embed_calls = 0
    t1 = time.perf_counter()
    warm_res = await hippo.retrieve(
        workspace_id=WS_A,
        query_embedding=query_vec,
        seed_entities=("urn:k8s:prod:svc-42/deployment/pod-42",),
        limit=5,
    )
    warm_ms = (time.perf_counter() - t1) * 1000.0
    print(
        f"[BENCH] hipporag_n8000_cold_ms={cold_ms:.2f} "
        f"hipporag_n8000_warm_ms={warm_ms:.2f} cache_size={len(hippo._embedding_cache)}"
    )
    assert embed_calls == 0
    assert len(hippo._embedding_cache) == n
    assert [(r.fact.fact_key, r.score) for r in warm_res] == [
        (r.fact.fact_key, r.score) for r in cold_res
    ]
    assert warm_ms < cold_ms


@pytest.mark.asyncio
async def test_hipporag_embedding_cache_bounded_eviction() -> None:
    """Small max_embedding_cache_entries strictly caps _embedding_cache via LRU eviction."""
    facts = [
        _make_fact(
            i,
            entity_urn=f"urn:k8s:prod:evict/deployment/svc-{i}",
            fact_key=f"evict.{i}",
            summary_text=f"eviction test fact number {i}",
        )
        for i in range(120)
    ]
    store = _StaticFactStore(facts)
    hippo = HippoRAGRetriever(store, max_embedding_cache_entries=64)  # type: ignore[arg-type]
    query_vec = [0.25] * 32
    await hippo.retrieve(workspace_id=WS_A, query_embedding=query_vec, limit=5)
    assert len(hippo._embedding_cache) <= 64
    assert len(hippo._embedding_cache) == 64


@pytest.mark.asyncio
async def test_monty_pool_shutdown_idempotent_and_resilient(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """shutdown_codemode_pool() and _WarmMontyPool.close() are idempotent and clean up tracking."""
    loop = asyncio.get_running_loop()

    # Shutdown when nothing is started is a clean no-op.
    await monty_sandbox.shutdown_codemode_pool()

    exit_calls = 0

    class _FakeAsyncMonty:
        async def __aenter__(self) -> _FakeAsyncMonty:
            return self

        async def __aexit__(self, *_args: object) -> None:
            nonlocal exit_calls
            exit_calls += 1

    monkeypatch.setattr(monty_sandbox, "AsyncMonty", _FakeAsyncMonty)

    await monty_sandbox.warm_codemode_pool()
    assert loop in monty_sandbox._POOLS_BY_LOOP
    warm_pool = monty_sandbox._POOLS_BY_LOOP[loop]
    assert warm_pool in monty_sandbox._ACTIVE_POOLS
    assert monty_sandbox._ATEXIT_REGISTERED is True

    # First shutdown closes and clears tracking.
    await monty_sandbox.shutdown_codemode_pool()
    assert exit_calls == 1
    assert loop not in monty_sandbox._POOLS_BY_LOOP
    assert warm_pool not in monty_sandbox._ACTIVE_POOLS
    assert warm_pool._pool is None
    assert warm_pool._closed is True

    # Double-close on both module helper and pool instance is idempotent.
    await monty_sandbox.shutdown_codemode_pool()
    await warm_pool.close()
    assert exit_calls == 1

    # Pool close clears state in finally even if __aexit__ raises a closed-loop RuntimeError.
    failing_pool = monty_sandbox._WarmMontyPool()

    class _ClosingLoopFakeMonty:
        async def __aexit__(self, *_args: object) -> None:
            raise RuntimeError("Event loop is closed")

    failing_pool._pool = _ClosingLoopFakeMonty()  # type: ignore[assignment]
    failing_pool._loop = loop
    failing_pool._closed = False
    await failing_pool.close()
    assert failing_pool._pool is None
    assert failing_pool._closed is True
    assert failing_pool._loop is None

    # Closed loop skips __aexit__ completely and clears fields.
    dead_loop = MagicMock()
    dead_loop.is_closed.return_value = True
    called_after_dead = False

    class _ShouldNotRunExit:
        async def __aexit__(self, *_args: object) -> None:
            nonlocal called_after_dead
            called_after_dead = True

    dead_pool = monty_sandbox._WarmMontyPool()
    dead_pool._pool = _ShouldNotRunExit()  # type: ignore[assignment]
    dead_pool._loop = dead_loop
    dead_pool._closed = False
    await dead_pool.close()
    assert called_after_dead is False
    assert dead_pool._pool is None
    assert dead_pool._closed is True

    # atexit hook respects sys.is_finalizing() guard.
    await monty_sandbox.warm_codemode_pool()
    active_before = len(monty_sandbox._ACTIVE_POOLS)
    assert active_before >= 1
    monkeypatch.setattr(monty_sandbox.sys, "is_finalizing", lambda: True)
    monty_sandbox._atexit_cleanup_pools()
    assert len(monty_sandbox._ACTIVE_POOLS) == active_before
    monkeypatch.setattr(monty_sandbox.sys, "is_finalizing", lambda: False)
    await monty_sandbox.shutdown_codemode_pool()
    assert loop not in monty_sandbox._POOLS_BY_LOOP


@pytest.mark.asyncio
async def test_lifespan_calls_shutdown_even_when_warmup_disabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """App lifespan shutdown calls shutdown_codemode_pool() even for lazily started pools."""
    import app.api.main as api_main

    shutdown_called = 0

    async def _fake_shutdown() -> None:
        nonlocal shutdown_called
        shutdown_called += 1

    monkeypatch.setattr(api_main, "shutdown_codemode_pool", _fake_shutdown)
    monkeypatch.setenv("INTERMIND_DISABLE_MONTY_WARMUP", "1")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("NATS_URL", raising=False)

    app = create_app(auth_secret=AUTH_SECRET)
    async with app.router.lifespan_context(app):
        assert app.state.monty_pool_warm is False

    assert shutdown_called == 1


@pytest.mark.asyncio
async def test_v122_version_consistency() -> None:
    pyproject = tomllib.loads((HARNESS_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == "1.35.0"
    assert PLATFORM_VERSION == "1.35.0"

    card = build_harness_card(
        [],
        tool_manifest_hash="sha256:v122",
        signing_secret="test-card-secret-0123456789abcdef",
    )
    assert card.platform_version == "1.35.0"

    test_app = create_app(auth_secret=AUTH_SECRET, offline_vcr_demo=True)
    assert test_app.version == "1.35.0"
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=test_app), base_url="http://test"
    ) as client:
        hz = await client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["version"] == "1.35.0"

        tnr_status = await client.get(
            "/api/v1/remediation/tnr/status",
            headers=_auth_headers("viewer-1", roles=("viewer",)),
        )
        assert tnr_status.status_code == 200
        assert tnr_status.json()["version"] == "1.35.0"
