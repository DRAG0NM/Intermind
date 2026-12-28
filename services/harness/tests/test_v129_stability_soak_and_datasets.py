"""Intermind v1.29.0 Track 2: Stability Soak & Expanded Dataset Benchmark Suite.

Validates:
1. TNR Saga Concurrency Soak: 20 concurrent ``TNRSagaRunner.run(...)`` calls
   sharing one ``idempotency_key`` plus 10 distinct keys -> strictly 1 live
   mutation for the shared key, 19 clean replays, 10 distinct executions, and
   zero state corruption.
2. Retriever & Memory Concurrency Soak: concurrent fact writes (including
   tainted facts aimed at ``VERIFIED``) interleaved with 30 concurrent
   ``HippoRAGRetriever.retrieve()`` and ``AMemRetriever.retrieve()`` queries ->
   bounded cache sizes, zero exceptions, verified-only results.
3. FinOps CostCircuitBreaker Concurrency Soak: 200 interleaved ``record_usage``
   and ``evaluate`` calls across tripped and untripped workspaces -> tripped
   scopes NEVER un-trip under load.
4. Expanded Dataset Suite: 14,000 Loghub-2k lines across 7 systems, 8 RCAEval
   cases covering all 6 RE2 fault types + RE3 code faults across 3 systems,
   6 OpenRCA cases across Bank/Market/Telecom (with single-dir backward compat),
   zero ground-truth leakage, and ``1.29.0`` version consistency.
"""

from __future__ import annotations

import asyncio
import math
import tomllib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
import pytest

from app.api.auth import mint_auth_token
from app.api.main import create_app
from app.incident.circuit_breaker import CircuitBreakerPolicy, CostCircuitBreaker
from app.investigation.tnr_saga import (
    InvariantCheck,
    TNRContract,
    TNRSagaRunner,
    TNRState,
)
from app.memory.public import (
    AMemRetriever,
    HippoRAGRetriever,
    InMemoryBiTemporalStore,
)
from app.shared.types import MemTXZone, TaintLevel
from evals.dataset_benchmark import (
    DEFAULT_LOGHUB_DIR,
    DEFAULT_OPENRCA_DIR,
    DEFAULT_RCAEVAL_DIR,
    run_dataset_benchmark,
)
from evals.datasets import (
    load_loghub_corpus,
    load_loghub_templates,
    load_openrca_cases,
    load_rcaeval_suite,
)
from evals.harness_card import PLATFORM_VERSION, build_harness_card
from evals.live_llm_eval import _ALLOWED_OBSERVATION_FIELDS, _FORBIDDEN_GROUND_TRUTH_KEYS

HARNESS_ROOT = Path(__file__).resolve().parents[1]
WS_A = UUID("01944000-0000-7000-8000-000000000001")
AUTH_SECRET = "synthetic-v129-auth-secret-key-0123456789abcdef"
STRONG_CARD_SECRET = "synthetic-v129-card-secret-key-0123456789abcdef"
BASE_TS = datetime(2026, 3, 5, 12, 0, 0, tzinfo=timezone.utc)


def _norm_vec(values: list[float]) -> tuple[float, ...]:
    mag = math.sqrt(sum(v * v for v in values))
    return tuple(round(v / mag, 6) for v in values) if mag > 0 else tuple(values)


def _make_contract() -> TNRContract:
    return TNRContract(
        capability="k8s.rollout_rollback",
        risk_level="write",
        requires_hitl=False,
        pre_snapshot_tool="k8s.snapshot_deployment",
        rollback_tool="k8s.restore_snapshot",
        observation_window_sec=0,
        rollback_timeout_sec=5.0,
        observe_timeout_sec=5.0,
        invariant_checks=[
            InvariantCheck(metric="p99_latency_ms", op="<", threshold=500.0),
            InvariantCheck(metric="error_rate_5xx", op="<", threshold=0.02),
        ],
    )


def _assert_no_forbidden_keys(value: Any, path: str = "root") -> None:
    if isinstance(value, dict):
        for k, v in value.items():
            assert (
                not isinstance(k, str)
                or k.strip().lower() not in _FORBIDDEN_GROUND_TRUTH_KEYS
            ), f"Forbidden ground-truth key leaked at {path}.{k}"
            _assert_no_forbidden_keys(v, f"{path}.{k}")
    elif isinstance(value, list):
        for i, item in enumerate(value):
            _assert_no_forbidden_keys(item, f"{path}[{i}]")


@pytest.mark.asyncio
async def test_tnr_saga_concurrency_soak_singleflight_idempotency() -> None:
    runner = TNRSagaRunner()
    contract = _make_contract()
    execution_counts: dict[str, int] = {}
    state_lock = asyncio.Lock()

    def make_callbacks(bucket: str) -> dict[str, Any]:
        async def dry_run_fn(target_version: str) -> dict[str, Any]:
            await asyncio.sleep(0.002)
            return {"ok": True, "target_version": target_version}

        async def snapshot_fn(target_version: str) -> str:
            await asyncio.sleep(0.002)
            return f"snap-{bucket}-{target_version}"

        async def execute_fn(target_version: str, snap_id: str) -> dict[str, Any]:
            await asyncio.sleep(0.008)
            async with state_lock:
                execution_counts[bucket] = execution_counts.get(bucket, 0) + 1
            return {"applied": target_version, "snapshot": snap_id, "bucket": bucket}

        async def observe_fn() -> dict[str, float]:
            await asyncio.sleep(0.002)
            return {"p99_latency_ms": 110.0, "error_rate_5xx": 0.001}

        async def rollback_fn(snap_id: str) -> dict[str, Any]:
            return {"rolled_back_to": snap_id}

        return {
            "dry_run_fn": dry_run_fn,
            "snapshot_fn": snapshot_fn,
            "execute_fn": execute_fn,
            "observe_fn": observe_fn,
            "rollback_fn": rollback_fn,
        }

    shared_key = "soak-shared-key-v129"
    shared_tasks = [
        runner.run(
            txn_id=f"txn-shared-{i}",
            workspace_id=str(WS_A),
            contract=contract,
            idempotency_key=shared_key,
            target_version="v2.1.0",
            args_hash="sha256:shared-args",
            **make_callbacks(shared_key),
        )
        for i in range(20)
    ]
    distinct_tasks = [
        runner.run(
            txn_id=f"txn-distinct-{j}",
            workspace_id=str(WS_A),
            contract=contract,
            idempotency_key=f"soak-distinct-key-{j}",
            target_version=f"v2.2.{j}",
            args_hash=f"sha256:distinct-args-{j}",
            **make_callbacks(f"soak-distinct-key-{j}"),
        )
        for j in range(10)
    ]

    all_results = await asyncio.gather(*shared_tasks, *distinct_tasks)
    shared_results = all_results[:20]
    distinct_results = all_results[20:]

    # Strictly 1 live mutation for the shared key, 19 clean replays.
    assert execution_counts[shared_key] == 1
    assert sum(1 for r in shared_results if not r.idempotent_replay) == 1
    assert sum(1 for r in shared_results if r.idempotent_replay) == 19
    assert all(r.state == TNRState.SUCCEEDED for r in shared_results)

    # Strictly 1 live mutation per distinct key, zero replays.
    for j, res in enumerate(distinct_results):
        key = f"soak-distinct-key-{j}"
        assert execution_counts[key] == 1
        assert res.state == TNRState.SUCCEEDED
        assert res.idempotent_replay is False

    assert sum(execution_counts.values()) == 11


@pytest.mark.asyncio
async def test_retriever_and_memory_concurrency_soak_bounded_and_verified() -> None:
    store = InMemoryBiTemporalStore()
    hippo = HippoRAGRetriever(
        store,
        max_graph_cache_entries=4,
        max_embedding_cache_entries=64,
    )
    amem = AMemRetriever(
        store,
        max_notes=24,
        max_cached_workspaces=4,
        max_embedding_cache_entries=64,
    )

    # Seed initial topology across 2 workspaces.
    ws_ids = [str(WS_A), "01944000-0000-7000-8000-000000000002"]
    for ws in ws_ids:
        for i in range(6):
            urn = f"urn:svc:soak:service/svc-{i}"
            target = f"urn:svc:soak:service/svc-{(i + 1) % 6}"
            await store.upsert_fact(
                workspace_id=ws,
                entity_urn=urn,
                fact_key=f"seed::{i}",
                fact_value={"target_urn": target, "tags": ["latency", "checkout"]},
                summary_text=f"verified service dependency svc-{i} to svc-{(i + 1) % 6}",
                valid_from=BASE_TS,
                provenance_hash=f"sha256:seed:{ws}:{i}",
                embedding=_norm_vec([1.0, 0.1 * i, 0.2, 0.05]),
                memtx_zone=MemTXZone.VERIFIED,
                taint_level=TaintLevel.CLEAN,
            )

    async def writer_loop() -> None:
        for idx in range(40):
            ws = ws_ids[idx % len(ws_ids)]
            is_tainted = (idx % 4) == 0
            urn = f"urn:svc:soak:service/dyn-{idx}"
            await store.upsert_fact(
                workspace_id=ws,
                entity_urn=urn,
                fact_key=f"dyn::{idx}",
                fact_value={"tags": ["latency", "soak", f"k{idx % 5}"]},
                summary_text=f"dynamic fact {idx} checkout latency",
                valid_from=BASE_TS,
                provenance_hash=f"sha256:dyn:{idx}",
                embedding=_norm_vec([0.9, 0.15, 0.05 * (idx % 5), 0.1]),
                memtx_zone=MemTXZone.QUARANTINED if is_tainted else MemTXZone.VERIFIED,
                taint_level=TaintLevel.TAINTED if is_tainted else TaintLevel.CLEAN,
            )
            await asyncio.sleep(0)

    async def query_task(q_idx: int) -> None:
        ws = ws_ids[q_idx % len(ws_ids)]
        q_emb = _norm_vec([0.95, 0.1 + 0.01 * (q_idx % 7), 0.15, 0.05])
        seed = ["urn:svc:soak:service/svc-0"]
        h_hits = await hippo.retrieve(
            workspace_id=ws,
            query_embedding=q_emb,
            seed_entities=seed,
            query_text="checkout latency dependency",
            limit=5,
        )
        a_hits = await amem.retrieve(
            workspace_id=ws,
            query_embedding=q_emb,
            seed_entities=seed,
            query_text="checkout latency dependency",
            limit=5,
        )
        for hit in (*h_hits, *a_hits):
            assert hit.fact.memtx_zone == MemTXZone.VERIFIED
            assert hit.fact.taint_level == TaintLevel.CLEAN

    await asyncio.gather(
        writer_loop(),
        *(query_task(i) for i in range(30)),
    )

    # All internal caches must respect configured bounds.
    assert len(hippo._graph_cache) <= 4
    assert len(hippo._embedding_cache) <= 64
    assert len(amem._notes_by_id) <= 24
    assert len(amem._facts_cache) <= 4
    assert len(amem._embedding_cache) <= 64


@pytest.mark.asyncio
async def test_finops_circuit_breaker_concurrency_soak_never_untrips() -> None:
    policy = CircuitBreakerPolicy(
        workspace_budget_usd=10.0,
        env_budget_usd=1000.0,
        workflow_budget_usd=500.0,
        daily_budget_usd=2000.0,
        workspace_token_cap=10_000,
    )
    breaker = CostCircuitBreaker(policy=policy, max_tracked_scopes=6)

    tripped_ws = "ws-tripped-01"
    breaker.record_usage(
        workspace_id=tripped_ws,
        env="prod",
        workflow="auto_rca",
        cost_usd=12.5,
        tokens=12_000,
        day_key="2026-03-05",
    )
    initial = breaker.evaluate(workspace_id=tripped_ws, env="prod", day_key="2026-03-05")
    assert initial.mode == "zero_llm"

    untripped_workspaces = [f"ws-open-{i}" for i in range(12)]
    tripped_checks: list[str] = []

    async def worker(op_idx: int) -> None:
        if op_idx % 2 == 0:
            ws = untripped_workspaces[op_idx % len(untripped_workspaces)]
            breaker.record_usage(
                workspace_id=ws,
                env="prod",
                workflow="auto_rca",
                cost_usd=0.05,
                tokens=20,
                day_key="2026-03-05",
            )
        else:
            decision = breaker.evaluate(
                workspace_id=tripped_ws,
                env="prod",
                day_key="2026-03-05",
            )
            tripped_checks.append(decision.mode)
        await asyncio.sleep(0)

    await asyncio.gather(*(worker(i) for i in range(200)))

    assert len(tripped_checks) == 100
    assert all(mode == "zero_llm" for mode in tripped_checks)
    final_decision = breaker.evaluate(workspace_id=tripped_ws, env="prod", day_key="2026-03-05")
    assert final_decision.mode == "zero_llm"


@pytest.mark.asyncio
async def test_v129_expanded_datasets_zero_leakage_and_benchmark() -> None:
    # 1. Loghub-2k: 12 systems, 24,000 lines
    corpus = load_loghub_corpus(DEFAULT_LOGHUB_DIR)
    assert set(corpus.keys()) == {
        "apache",
        "bgl",
        "hadoop",
        "hdfs",
        "hpc",
        "linux",
        "openssh",
        "openstack",
        "proxifier",
        "spark",
        "thunderbird",
        "zookeeper",
    }
    assert sum(len(lines) for lines in corpus.values()) == 24000
    templates = load_loghub_templates(DEFAULT_LOGHUB_DIR)
    assert {"apache", "linux", "openssh", "zookeeper"} <= set(templates.keys())

    # 2. RCAEval: 10 cases (8 RE2/RE3 + 2 RE1 metric-only) across 3 systems
    rcaeval_suite = load_rcaeval_suite(DEFAULT_RCAEVAL_DIR)
    assert len(rcaeval_suite) == 10
    faults = {gt["fault_type"] for _, gt in rcaeval_suite}
    systems = {gt["system_name"] for _, gt in rcaeval_suite}
    assert faults == {"code", "cpu", "delay", "disk", "loss", "mem", "socket"}
    assert systems == {"online-boutique", "sock-shop", "train-ticket"}
    for obs, _ in rcaeval_suite:
        assert set(obs.keys()) <= set(_ALLOWED_OBSERVATION_FIELDS)
        _assert_no_forbidden_keys(obs)

    # 3. OpenRCA: 8 cases across Bank, Market, Telecom + backward compat on Bank/
    openrca_cases = load_openrca_cases(DEFAULT_OPENRCA_DIR)
    assert len(openrca_cases) == 8
    assert {gt["source_dataset"] for _, gt in openrca_cases} == {"Bank", "Market", "Telecom"}
    assert len(load_openrca_cases(DEFAULT_OPENRCA_DIR / "Bank")) == 4
    for obs, _ in openrca_cases:
        assert set(obs.keys()) <= set(_ALLOWED_OBSERVATION_FIELDS)
        _assert_no_forbidden_keys(obs)

    # 4. Full benchmark run with strict quality/security invariants
    report = await run_dataset_benchmark(dataset="all")
    assert report["benchmark_version"] == "1.29.0"
    assert report["all_invariants_passed"] is True, report["invariant_failures"]
    assert report["loghub"]["total_lines"] == 24000
    assert report["loghub"]["guard_redaction"]["canary_recall"] == 1.0
    assert report["loghub"]["memtx_asi06"]["memtx_poison_blocked"] == 1.0
    assert report["rcaeval"]["case_count"] == 10
    assert report["rcaeval"]["avg_pave_score"] >= 0.90
    assert report["rcaeval"]["citation_integrity"] == 1.0
    assert report["openrca"]["case_count"] == 8
    assert report["openrca"]["avg_pave_score"] >= 0.90
    assert report["openrca"]["citation_integrity"] == 1.0


@pytest.mark.asyncio
async def test_v129_version_consistency() -> None:
    pyproject = tomllib.loads((HARNESS_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == "1.35.0"
    assert PLATFORM_VERSION == "1.35.0"

    card = build_harness_card(
        [],
        tool_manifest_hash="sha256:v129",
        signing_secret=STRONG_CARD_SECRET,
    )
    assert card.platform_version == "1.35.0"

    test_app = create_app(auth_secret=AUTH_SECRET, offline_vcr_demo=True)
    assert test_app.version == "1.35.0"
    tok = mint_auth_token(
        secret=AUTH_SECRET,
        workspace_id=WS_A,
        actor_id="viewer-v129",
        roles=("viewer",),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=test_app), base_url="http://test"
    ) as client:
        hz = await client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["version"] == "1.35.0"

        tnr_status = await client.get(
            "/api/v1/remediation/tnr/status",
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert tnr_status.status_code == 200
        assert tnr_status.json()["version"] == "1.35.0"
