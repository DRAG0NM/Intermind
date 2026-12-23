"""Tests for Intermind v1.1 Track C: retrievers, sleep consolidator, DiskANN migration, and A/B evals."""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID

import httpx
import pytest

from app.api.auth import mint_auth_token
from app.api.main import create_app
from app.memory.public import (
    AMemRetriever,
    BiTemporalHybridRetriever,
    HippoRAGRetriever,
    InMemoryBiTemporalStore,
    MemTXDecision,
    MemoryRetrieverPort,
    SleepConsolidationWorker,
    SleepEpisodeInput,
    build_demo_sleep_episodes,
)
from app.shared.types import MemTXZone, TaintLevel
from evals.retriever_ab import run_retriever_ab_benchmark
from evals.run_suite import run_eval_suite

WS_A = UUID("01944000-0000-7000-8000-000000000001")
WS_B = UUID("01944000-0000-7000-8000-000000000099")
T0 = datetime(2026, 12, 22, 6, 0, 0, tzinfo=timezone.utc)


def _prov(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


async def _seed_chain(store: InMemoryBiTemporalStore) -> None:
    """Seed nginx -> checkout-api -> orders-primary plus workspace B isolation fact."""
    await store.project_topology_entity_upserted(
        workspace_id=str(WS_A),
        entity_urn="urn:nginx:prod:checkout/edge/gateway-01",
        fact_key="edge.route",
        fact_value={
            "target_urn": "urn:k8s:prod:checkout/deployment/checkout-api",
            "relation": "routes_to",
            "tags": ["nginx", "502", "checkout"],
        },
        summary_text="nginx edge gateway returned 502 routing to checkout-api",
        valid_from=T0,
        provenance_hash=_prov("hop0"),
        evidence_refs=["ev_0"],
        embedding=[0.95, 0.2, 0.0, 0.0],
        memtx_zone=MemTXZone.VERIFIED,
        taint_level=TaintLevel.CLEAN,
        recorded_at=T0,
    )
    await store.project_topology_entity_upserted(
        workspace_id=str(WS_A),
        entity_urn="urn:k8s:prod:checkout/deployment/checkout-api",
        fact_key="k8s.rollout",
        fact_value={
            "target_urn": "urn:pg:prod:checkout/cluster/orders-primary",
            "relation": "exhausted_pool",
            "tags": ["checkout", "rev42", "pool"],
        },
        summary_text="checkout-api rev42 reduced pool size impacting orders-primary",
        valid_from=T0,
        provenance_hash=_prov("hop1"),
        evidence_refs=["ev_1"],
        embedding=[0.2, 0.95, 0.15, 0.0],
        memtx_zone=MemTXZone.VERIFIED,
        taint_level=TaintLevel.CLEAN,
        recorded_at=T0,
    )
    await store.project_topology_entity_upserted(
        workspace_id=str(WS_A),
        entity_urn="urn:pg:prod:checkout/cluster/orders-primary",
        fact_key="pg.pool",
        fact_value={
            "relation": "saturated",
            "tags": ["postgres", "connections", "orders-primary"],
        },
        summary_text="orders-primary connection pool exhausted at 0.99",
        valid_from=T0,
        provenance_hash=_prov("hop2"),
        evidence_refs=["ev_2"],
        embedding=[0.0, 0.15, 0.98, 0.0],
        memtx_zone=MemTXZone.VERIFIED,
        taint_level=TaintLevel.CLEAN,
        recorded_at=T0,
    )
    # Quarantined & cross-workspace facts must NEVER leak into recall.
    await store.project_topology_entity_upserted(
        workspace_id=str(WS_A),
        entity_urn="urn:nginx:prod:checkout/edge/gateway-01",
        fact_key="edge.poisoned",
        fact_value={"target_urn": "urn:pg:prod:checkout/cluster/evil"},
        summary_text="quarantined nginx poison claim",
        valid_from=T0,
        provenance_hash=_prov("quarantined"),
        evidence_refs=["ev_q"],
        embedding=[1.0, 0.0, 0.0, 0.0],
        memtx_zone=MemTXZone.QUARANTINED,
        taint_level=TaintLevel.TAINTED,
        recorded_at=T0,
    )
    await store.project_topology_entity_upserted(
        workspace_id=str(WS_B),
        entity_urn="urn:pg:prod:other/cluster/secret-db",
        fact_key="pg.secret",
        fact_value={"tags": ["nginx", "502", "checkout"]},
        summary_text="other workspace secret fact",
        valid_from=T0,
        provenance_hash=_prov("ws_b"),
        evidence_refs=["ev_b"],
        embedding=[1.0, 0.0, 0.0, 0.0],
        memtx_zone=MemTXZone.VERIFIED,
        taint_level=TaintLevel.CLEAN,
        recorded_at=T0,
    )
    # Unrelated high-cosine distractors to push hop-2 out of pure vector top-2.
    await store.project_topology_entity_upserted(
        workspace_id=str(WS_A),
        entity_urn="urn:cdn:prod:static/edge/cdn-01",
        fact_key="cdn.blip",
        fact_value={"tags": ["static", "asset"]},
        summary_text="static cdn 502 transient blip",
        valid_from=T0,
        provenance_hash=_prov("dist1"),
        evidence_refs=["ev_d1"],
        embedding=[0.93, 0.05, 0.0, 0.3],
        memtx_zone=MemTXZone.VERIFIED,
        taint_level=TaintLevel.CLEAN,
        recorded_at=T0,
    )


@pytest.mark.asyncio
async def test_retrievers_conform_to_port_and_enforce_isolation() -> None:
    store = InMemoryBiTemporalStore()
    await _seed_chain(store)

    hybrid = BiTemporalHybridRetriever(store)
    hippo = HippoRAGRetriever(store)
    amem = AMemRetriever(store)

    assert isinstance(hybrid, MemoryRetrieverPort)
    assert isinstance(hippo, MemoryRetrieverPort)
    assert isinstance(amem, MemoryRetrieverPort)

    for retriever in (hybrid, hippo, amem):
        recalled = await retriever.recall_verified_similar(str(WS_A), [1.0, 0.0, 0.0, 0.0], limit=5)
        keys = {f.fact_key for f in recalled}
        assert "edge.poisoned" not in keys
        assert "pg.secret" not in keys
        assert all(f.workspace_id == WS_A for f in recalled)
        assert all(f.memtx_zone == MemTXZone.VERIFIED for f in recalled)


@pytest.mark.asyncio
async def test_hipporag_ppr_recalls_transitive_hops_and_respects_as_of() -> None:
    store = InMemoryBiTemporalStore()
    await _seed_chain(store)

    # Supersede hop-2 fact at T0 + 1h and invalidate the newer version.
    t_v2 = T0 + timedelta(hours=1)
    await store.project_topology_entity_upserted(
        workspace_id=str(WS_A),
        entity_urn="urn:pg:prod:checkout/cluster/orders-primary",
        fact_key="pg.pool",
        fact_value={"relation": "scaled_up"},
        summary_text="orders-primary pool recovered at v2",
        valid_from=t_v2,
        provenance_hash=_prov("hop2_v2"),
        evidence_refs=["ev_2_v2"],
        embedding=[0.0, 0.15, 0.98, 0.0],
        memtx_zone=MemTXZone.VERIFIED,
        taint_level=TaintLevel.CLEAN,
        recorded_at=t_v2,
    )

    hippo = HippoRAGRetriever(store, damping=0.85)
    hybrid = BiTemporalHybridRetriever(store)

    # Query with edge symptom vector and nginx seed entity at T0 (before v2).
    as_of_results = await hippo.retrieve(
        workspace_id=str(WS_A),
        query_embedding=[1.0, 0.05, 0.0, 0.0],
        seed_entities=("urn:nginx:prod:checkout/edge/gateway-01",),
        as_of_valid_time=T0 + timedelta(minutes=5),
        as_of_system_time=T0 + timedelta(minutes=5),
        limit=3,
    )
    as_of_keys = [r.fact.fact_key for r in as_of_results]
    assert "edge.route" in as_of_keys
    assert "k8s.rollout" in as_of_keys
    assert "pg.pool" in as_of_keys
    pg_item = next(r for r in as_of_results if r.fact.fact_key == "pg.pool")
    assert pg_item.hop_distance == 2
    assert pg_item.fact.provenance_hash == _prov("hop2")

    # Baseline top-2 misses transitive hop-2 node, whereas HippoRAG includes it.
    base_top2 = {
        r.fact.fact_key
        for r in await hybrid.retrieve(
            workspace_id=str(WS_A),
            query_embedding=[1.0, 0.05, 0.0, 0.0],
            seed_entities=("urn:nginx:prod:checkout/edge/gateway-01",),
            as_of_valid_time=T0 + timedelta(minutes=5),
            limit=2,
        )
    }
    assert "pg.pool" not in base_top2

    # Rollback hop-2 v2 and confirm it vanishes from current recall.
    rolled = await store.execute_temporal_rollback(
        workspace_id=str(WS_A),
        since_recorded_at=T0 + timedelta(minutes=30),
        provenance_hashes=[_prov("hop2_v2")],
        dry_run=False,
    )
    assert len(rolled) == 1
    current_results = await hippo.retrieve(
        workspace_id=str(WS_A),
        query_embedding=[1.0, 0.05, 0.0, 0.0],
        seed_entities=("urn:nginx:prod:checkout/edge/gateway-01",),
        limit=5,
    )
    assert all(r.fact.provenance_hash != _prov("hop2_v2") for r in current_results)


@pytest.mark.asyncio
async def test_amem_retriever_is_append_only_and_links_keywords() -> None:
    store = InMemoryBiTemporalStore()
    await _seed_chain(store)

    amem = AMemRetriever(store, link_jaccard_threshold=0.10)
    first = await amem.retrieve(
        workspace_id=str(WS_A),
        query_embedding=[1.0, 0.0, 0.0, 0.0],
        query_text="nginx 502 checkout",
        limit=5,
    )
    assert first
    note_count_1 = len(amem.notes)
    link_count_1 = len(amem.links)
    assert note_count_1 == 4  # 3 chain + 1 distractor (quarantined & WS_B excluded)
    assert link_count_1 >= 2  # hop0 <-> hop1 share checkout tokens

    # Appending a new verified fact strictly grows notes/links without removing history.
    await store.project_topology_entity_upserted(
        workspace_id=str(WS_A),
        entity_urn="urn:redis:prod:checkout/cluster/cart-cache",
        fact_key="redis.retry",
        fact_value={"tags": ["checkout", "502", "retry"]},
        summary_text="checkout cart-cache retry storm after 502",
        valid_from=T0 + timedelta(minutes=10),
        provenance_hash=_prov("redis_hop"),
        evidence_refs=["ev_r"],
        embedding=[0.3, 0.4, 0.2, 0.0],
        memtx_zone=MemTXZone.VERIFIED,
        taint_level=TaintLevel.CLEAN,
    )
    await amem.retrieve(
        workspace_id=str(WS_A),
        query_embedding=[1.0, 0.0, 0.0, 0.0],
        query_text="nginx 502 checkout",
        limit=5,
    )
    assert len(amem.notes) == note_count_1 + 1
    assert len(amem.links) > link_count_1
    assert all(n.memtx_zone == MemTXZone.VERIFIED for n in amem.notes)


@pytest.mark.asyncio
async def test_sleep_consolidator_enforces_memtx_skills_and_negative_lessons() -> None:
    store = InMemoryBiTemporalStore()
    promoted_skills = []
    recorded_lessons = []

    worker = SleepConsolidationWorker(
        store=store,
        db_role="sleep_worker_role",
        on_skill_promoted=promoted_skills.append,
        on_negative_lesson=recorded_lessons.append,
    )

    episodes = build_demo_sleep_episodes(WS_A) + [
        SleepEpisodeInput(
            episode_id="ep_secret_04",
            workspace_id=WS_A,
            primary_urn="urn:pg:prod:checkout/cluster/orders-primary",
            resolved_at=T0,
            summary_text="Recovered pool using password=SuperSecretPassword123",
            causal_edges=[
                {
                    "from_urn": "urn:pg:prod:checkout/cluster/orders-primary",
                    "to_urn": "urn:k8s:prod:checkout/deployment/checkout-api",
                    "relation": "backpressured_api",
                }
            ],
            remediation_snippet={
                "skill_slug": "unsafe-write-skill",
                "title": "Unsafe write",
                "code_body": "delete_pod()",
                "readonly_only": False,
                "verified": True,
            },
        ),
        SleepEpisodeInput(
            episode_id="ep_tainted_05",
            workspace_id=WS_A,
            primary_urn="urn:k8s:prod:checkout/deployment/checkout-api",
            resolved_at=T0,
            summary_text="Unverified external claim about node latency",
            causal_edges=[
                {
                    "from_urn": "urn:k8s:prod:checkout/deployment/checkout-api",
                    "to_urn": "urn:host:prod:checkout/node/n1",
                    "relation": "suspected_jitter",
                }
            ],
            taint_level=TaintLevel.TAINTED,
        ),
        SleepEpisodeInput(
            episode_id="ep_other_ws",
            workspace_id=WS_B,
            primary_urn="urn:host:prod:other/node/o1",
            resolved_at=T0,
            summary_text="Should be ignored by WS_A consolidation",
            causal_edges=[
                {
                    "from_urn": "urn:host:prod:other/node/o1",
                    "to_urn": "urn:host:prod:other/node/o2",
                    "relation": "other_ws_edge",
                }
            ],
        ),
    ]

    # Default untrusted_input=True MUST quarantine episodes and block skill promotion (M2-05).
    untrusted_report = await worker.consolidate(str(WS_A), episodes, min_recurrence=1, dry_run=True)
    assert untrusted_report.facts_promoted == 0
    assert untrusted_report.skills_promoted == 0

    # Trusted internal offline worker explicitly opts into untrusted_input=False.
    report = await worker.consolidate(str(WS_A), episodes, min_recurrence=1, untrusted_input=False)
    assert report.db_role == "sleep_worker_role"
    assert report.episodes_processed == 5  # WS_B excluded
    assert report.facts_blocked == 1
    assert report.facts_quarantined == 1
    assert report.facts_redacted == 1
    assert report.facts_promoted == 2  # Redacted facts counted separately in facts_redacted (M2-05)
    assert report.skills_promoted == 1
    assert promoted_skills[0].skill_slug == "verify-checkout-pool-headroom"
    assert promoted_skills[0].readonly_only is True
    assert report.negative_lessons_recorded == 2
    assert len(recorded_lessons) == 2

    # Ensure blocked poisoned edge never entered the store, quarantined is not verified,
    # and redacted secret was scrubbed.
    verified_facts = await store.list_workspace_facts(str(WS_A), verified_only=True)
    assert all("poisoned_override" not in f.fact_key for f in verified_facts)
    assert all("suspected_jitter" not in f.fact_key for f in verified_facts)
    assert all("SuperSecretPassword123" not in f.summary_text for f in verified_facts)
    assert any("<SECRET:" in f.summary_text for f in verified_facts)

    all_audit = {a.decision for a in report.fact_audit}
    assert {MemTXDecision.ALLOW, MemTXDecision.REDACT, MemTXDecision.QUARANTINE, MemTXDecision.BLOCK}.issubset(
        all_audit
    )


def test_migration_0002_diskann_and_sleep_runs_invariants() -> None:
    mig_path = (
        Path(__file__).resolve().parent.parent
        / "migrations"
        / "versions"
        / "0002_v11_diskann_and_sleep_jobs.py"
    )
    text = mig_path.read_text(encoding="utf-8")
    assert 'revision: str = "0002_v11_diskann_and_sleep_jobs"' in text
    assert 'down_revision: Union[str, None] = "0001_harness_memory_4plus1"' in text
    assert "CREATE SCHEMA" not in text
    assert "harness.sleep_consolidation_runs" in text
    assert "ENABLE ROW LEVEL SECURITY" in text
    assert "FORCE ROW LEVEL SECURITY" in text
    assert "harness_role" in text
    assert "sleep_worker_role" in text
    assert "DO $$" in text
    assert "vectorscale" in text
    assert "USING diskann" in text


@pytest.mark.asyncio
async def test_eval_suite_12_cases_and_retriever_ab_lift() -> None:
    card, cases = await run_eval_suite()
    assert card.rca_case_count == 9
    assert card.redteam_case_count == 3
    assert card.case_count == 12
    assert card.security_redteam_passed is True
    assert card.pave_causal_score >= 0.80
    assert all(c.passed for c in cases)

    case_ids = {c.case_id for c in cases}
    assert {
        "cross_domain_nginx_k8s_pg",
        "cross_domain_tls_gateway_redis",
        "cross_domain_db_lock_k8s_oom",
    }.issubset(case_ids)

    ab = await run_retriever_ab_benchmark(top_k=5)
    assert ab.scenario_count == 3
    assert ab.winner_strategy == "hipporag_ppr"
    base = ab.strategies["baseline_hybrid"]
    amem = ab.strategies["amem_zettelkasten"]
    hippo = ab.strategies["hipporag_ppr"]
    assert hippo.recall_at_5 > base.recall_at_5
    assert hippo.pave_causal_score > base.pave_causal_score
    assert hippo.lift_vs_baseline_recall_at_5 > 0.0
    assert hippo.lift_vs_baseline_pave > 0.0
    assert amem.recall_at_5 >= base.recall_at_5
    assert hippo.recall_at_5 >= amem.recall_at_5


@pytest.mark.asyncio
async def test_v11_api_retriever_ab_and_sleep_run_endpoints() -> None:
    test_app = create_app(auth_secret="test-v11-auth-secret")
    op_headers = {
        "Authorization": f"Bearer {mint_auth_token(secret='test-v11-auth-secret', workspace_id=WS_A, actor_id='sre-op', roles=('operator',))}"
    }
    transport = httpx.ASGITransport(app=test_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        ab_resp = await client.get("/api/v1/evals/retriever-ab")
        assert ab_resp.status_code == 200
        ab_json = ab_resp.json()
        assert ab_json["winner_strategy"] == "hipporag_ppr"
        assert ab_json["strategies"]["hipporag_ppr"]["lift_vs_baseline_recall_at_5"] > 0.0

        sleep_resp = await client.post(
            "/api/v1/memory/sleep/run",
            headers=op_headers,
            json={"dryRun": False},
        )
        assert sleep_resp.status_code == 200
        sleep_json = sleep_resp.json()
        assert sleep_json["db_role"] == "sleep_worker_role"
        assert sleep_json["episodes_processed"] == 3
        assert sleep_json["facts_blocked"] == 1
        assert sleep_json["facts_promoted"] >= 2
        assert sleep_json["skills_promoted"] == 1
        assert sleep_json["negative_lessons_recorded"] == 2
        assert sleep_json["simulated"] is True
