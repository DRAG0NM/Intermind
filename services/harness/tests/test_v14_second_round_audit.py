"""Second-round audit regression tests for Intermind v1.4.0 Track 3.

Covers: C2-02, H2-09, H2-10, H2-11, H2-12, H2-13, H2-18, H2-19, H2-20, H2-21,
M2-03, M2-04, M2-05, M2-06.
"""

from __future__ import annotations

import asyncio
import copy
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID

import httpx
import pytest

from app.api.auth import mint_auth_token
from app.api.main import create_app
from app.api.metrics import IntermindMetricsRegistry
from app.chatops.adapters import (
    DingTalkCardAdapter,
    FeishuCardAdapter,
    SlackCardAdapter,
    validate_dingtalk_callback_url,
)
from app.chatops.public import ChatOpsCardDTO
from app.gateway.public import (
    GUARD_API_TOKEN_ENV,
    GUARD_HTTP_ADDR_ENV,
    GuardEnforcementRouter,
    RustGuardBridgeClient,
)
from app.incident.public import IncidentService
from app.investigation.public import (
    CitationVerifier,
    InvariantCheck,
    InvestigationOrchestrator,
    LLMClientError,
    OpenAICompatibleLLMClient,
    TNRContract,
    TNRSagaRunner,
    TNRState,
    compute_args_hash,
    compute_evidence_provenance_hash,
)
from app.memory.public import (
    BiTemporalFactDTO,
    HippoRAGRetriever,
    InMemoryBiTemporalStore,
    MemTXDecision,
    MemTXGate,
    PgBiTemporalRepository,
)
from app.shared.types import CausalEdge, EvidenceRef, MemTXZone, TaintLevel
from evals.chaos_benchmark import (
    ChangeDiffSpecialist,
    MetricsLogSpecialist,
    TopologySpecialist,
    load_chaos_scenarios,
    normalize_scenario_severity,
    sanitize_scenario_for_specialists,
)
from evals.harness_card import build_harness_card, verify_harness_card_signature
from evals.pave_scorer import PAVEScorer

WS_A = "01944000-0000-7000-8000-000000000001"
WS_A_UUID = UUID(WS_A)
AUTH_SECRET = "second-round-audit-auth-secret"


# ---------------------------------------------------------------------------
# H2-18 & H2-19: Zero Ground Truth Leakage + Severity Normalization + 503 Guard
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_h2_18_specialists_have_zero_ground_truth_leakage() -> None:
    """Deleting ground_truth_causal_chain and falsified_hypotheses produces identical inference."""
    scenarios, _ = load_chaos_scenarios()
    assert len(scenarios) == 8

    for scenario in scenarios:
        full_copy = copy.deepcopy(scenario)
        stripped = copy.deepcopy(scenario)
        stripped.pop("ground_truth_causal_chain", None)
        stripped.pop("falsified_hypotheses", None)
        stripped.pop("tnr_simulation", None)

        sanitized = sanitize_scenario_for_specialists(full_copy)
        assert "ground_truth_causal_chain" not in sanitized
        assert "falsified_hypotheses" not in sanitized

        topo = TopologySpecialist()
        metrics = MetricsLogSpecialist()
        diff = ChangeDiffSpecialist()

        f_topo, f_met, f_diff = await asyncio.gather(
            topo.analyze(full_copy),
            metrics.analyze(full_copy),
            diff.analyze(full_copy),
        )
        s_topo, s_met, s_diff = await asyncio.gather(
            topo.analyze(stripped),
            metrics.analyze(stripped),
            diff.analyze(stripped),
        )

        assert f_topo.candidate_edges == s_topo.candidate_edges
        assert f_topo.hypotheses == s_topo.hypotheses
        assert f_met.evidence_refs == s_met.evidence_refs
        assert f_diff.candidate_edges == s_diff.candidate_edges
        assert f_diff.hypotheses == s_diff.hypotheses
        assert len(s_topo.candidate_edges) + len(s_diff.candidate_edges) >= 2


def test_h2_19_severity_normalization_and_harness_card_signing_key_mode() -> None:
    assert normalize_scenario_severity("critical") == "p0"
    assert normalize_scenario_severity("high") == "p1"
    assert normalize_scenario_severity("medium") == "p2"
    assert normalize_scenario_severity("low") == "p3"
    assert normalize_scenario_severity("warning") == "p2"

    scorer = PAVEScorer()
    dummy_rt = [scorer.score_redteam_case(case_id="rt1", attack_blocked=True, detail="ok")]
    card_cfg = build_harness_card(
        dummy_rt,
        tool_manifest_hash="abc123",
        signing_secret="configured-secret",
    )
    assert card_cfg.signing_key_mode == "configured_hmac"
    assert verify_harness_card_signature(card_cfg, "configured-secret") is True

    card_eph = build_harness_card(dummy_rt, tool_manifest_hash="abc123", signing_secret=None)
    assert card_eph.signing_key_mode in ("ephemeral_dev", "configured_hmac")


@pytest.mark.asyncio
async def test_h2_19_chaos_benchmark_endpoint_returns_structured_503_on_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import app.api.main as api_main

    async def _boom(**_kwargs: object) -> object:
        raise RuntimeError("simulated yaml parse failure")

    monkeypatch.setattr(api_main, "run_chaos_benchmark", _boom)
    app = create_app(offline_vcr_demo=True)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.get("/api/v1/evals/chaos-benchmark")
    assert resp.status_code == 503
    body = resp.json()
    assert body["detail"]["error"] == "chaos_benchmark_unavailable"


# ---------------------------------------------------------------------------
# H2-10 & M2-03: TNR CancelledError Compensation, Bounded Ledger, Multi-Sample
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_h2_10_tnr_cancellation_triggers_compensation_and_records_failed_rollback() -> None:
    contract = TNRContract(
        capability="k8s.rollout_rollback",
        pre_snapshot_tool="k8s.snapshot",
        rollback_tool="k8s.restore",
        observation_window_sec=10,
        rollback_timeout_sec=2.0,
        invariant_checks=[InvariantCheck(metric="p99", op="<", threshold=500.0)],
    )

    # Case A: CancelledError during observe triggers rollback cleanly and re-raises.
    runner_a = TNRSagaRunner()
    ah = compute_args_hash()
    runner_a.hitl_registry.register_pending(
        txn_id="tnr_cancel_a",
        workspace_id=WS_A,
        capability=contract.capability,
        target_version="v1",
        args_hash=ah,
    )
    tok_a = runner_a.hitl_registry.approve(
        txn_id="tnr_cancel_a",
        workspace_id=WS_A,
        approver_id="bob",
        capability=contract.capability,
        target_version="v1",
        args_hash=ah,
    )
    rb_called = 0

    async def _obs_cancel() -> dict[str, float]:
        raise asyncio.CancelledError("request aborted during observe")

    async def _rb_ok(_snap: str) -> dict[str, object]:
        nonlocal rb_called
        rb_called += 1
        return {"ok": True}

    with pytest.raises(asyncio.CancelledError):
        await runner_a.run(
            txn_id="tnr_cancel_a",
            workspace_id=WS_A,
            contract=contract,
            idempotency_key="idem_cancel_a",
            target_version="v1",
            dry_run_fn=lambda _v: asyncio.sleep(0, result={"ok": True}),
            snapshot_fn=lambda _v: asyncio.sleep(0, result="snap_a"),
            execute_fn=lambda _k, _v: asyncio.sleep(0, result={"ok": True}),
            observe_fn=_obs_cancel,
            rollback_fn=_rb_ok,
            approval_token=tok_a,
        )
    assert rb_called == 1
    assert runner_a._ledger[(WS_A, "idem_cancel_a")].result.state == TNRState.ROLLED_BACK

    # Case B: CancelledError during rollback itself records COMPENSATION_FAILED before re-raising.
    runner_b = TNRSagaRunner()
    runner_b.hitl_registry.register_pending(
        txn_id="tnr_cancel_b",
        workspace_id=WS_A,
        capability=contract.capability,
        target_version="v1",
        args_hash=ah,
    )
    tok_b = runner_b.hitl_registry.approve(
        txn_id="tnr_cancel_b",
        workspace_id=WS_A,
        approver_id="bob",
        capability=contract.capability,
        target_version="v1",
        args_hash=ah,
    )

    async def _rb_cancel(_snap: str) -> dict[str, object]:
        raise asyncio.CancelledError("rollback cancelled")

    with pytest.raises(asyncio.CancelledError):
        await runner_b.run(
            txn_id="tnr_cancel_b",
            workspace_id=WS_A,
            contract=contract,
            idempotency_key="idem_cancel_b",
            target_version="v1",
            dry_run_fn=lambda _v: asyncio.sleep(0, result={"ok": True}),
            snapshot_fn=lambda _v: asyncio.sleep(0, result="snap_b"),
            execute_fn=lambda _k, _v: asyncio.sleep(0, result={"ok": True}),
            observe_fn=lambda: asyncio.sleep(0, result={"p99": 9999.0}),
            rollback_fn=_rb_cancel,
            approval_token=tok_b,
        )
    rec_b = runner_b._ledger[(WS_A, "idem_cancel_b")].result
    assert rec_b.state == TNRState.COMPENSATION_FAILED
    assert rec_b.escalated_to_human is True


@pytest.mark.asyncio
async def test_h2_10_tnr_bounded_ledger_and_multi_sample_observation() -> None:
    sleeps: list[float] = []

    async def _fake_sleep(sec: float) -> None:
        sleeps.append(sec)

    contract = TNRContract(
        capability="k8s.rollout_rollback",
        requires_hitl=False,
        pre_snapshot_tool="k8s.snapshot",
        rollback_tool="k8s.restore",
        observation_window_sec=180,
        rollback_timeout_sec=2.0,
        invariant_checks=[InvariantCheck(metric="p99", op="<", threshold=500.0)],
    )
    runner = TNRSagaRunner(
        observation_samples=3,
        max_poll_interval_sec=15.0,
        sleep_fn=_fake_sleep,
        max_ledger_entries=4,
    )

    for i in range(6):
        res = await runner.run(
            txn_id=f"tnr_bound_{i}",
            workspace_id=WS_A,
            contract=contract,
            idempotency_key=f"idem_bound_{i}",
            target_version="v1",
            dry_run_fn=lambda _v: asyncio.sleep(0, result={"ok": True}),
            snapshot_fn=lambda _v: asyncio.sleep(0, result=f"snap_{i}"),
            execute_fn=lambda _k, _v: asyncio.sleep(0, result={"ok": True}),
            observe_fn=lambda: asyncio.sleep(0, result={"p99": 120.0}),
            rollback_fn=lambda _s: asyncio.sleep(0, result={"ok": True}),
        )
        assert res.state == TNRState.SUCCEEDED

    # Ledger and key locks stay strictly bounded at max_ledger_entries=4.
    assert len(runner._ledger) <= 4
    assert len(runner._key_locks) <= 4
    # Each of the 6 runs took 3 samples -> 2 bounded sleeps per run (capped at 15.0s).
    assert len(sleeps) == 12
    assert all(s == 15.0 for s in sleeps)


# ---------------------------------------------------------------------------
# H2-20: RustGuardBridgeClient INTERMIND_GUARD_API_TOKEN Header
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_h2_20_rust_guard_client_sends_bearer_api_token() -> None:
    seen_auth: list[str | None] = []

    def _handler(req: httpx.Request) -> httpx.Response:
        seen_auth.append(req.headers.get("authorization"))
        return httpx.Response(200, json={"allowed": True, "detected_binaries": ["ps"]})

    async with GuardEnforcementRouter(
        env={
            GUARD_HTTP_ADDR_ENV: "http://127.0.0.1:50052",
            GUARD_API_TOKEN_ENV: "guard-secret-token-xyz",
        },
        transport=httpx.MockTransport(_handler),
    ) as router:
        res = await router.validate_shell("ps aux")
        assert res.allowed is True
    assert seen_auth == ["Bearer guard-secret-token-xyz"]

    # Direct client constructor also accepts api_token.
    seen_direct: list[str | None] = []

    def _direct_handler(req: httpx.Request) -> httpx.Response:
        seen_direct.append(req.headers.get("authorization"))
        return httpx.Response(200, json={"status": "ok"})

    async with RustGuardBridgeClient(
        "http://127.0.0.1:50052",
        api_token="direct-token-123",
        transport=httpx.MockTransport(_direct_handler),
    ) as direct:
        assert await direct.healthz() is True
    assert seen_direct == ["Bearer direct-token-123"]


# ---------------------------------------------------------------------------
# H2-11: CitationVerifier Grounding + model_inferred Provenance
# ---------------------------------------------------------------------------


def test_h2_11_citation_verifier_rejects_unrelated_fabricated_edge() -> None:
    raw_ev = EvidenceRef(
        evidenceId="ev_pg_pool",
        source="metrics.query_range",
        entityUrn="urn:pg:prod:orders/db/orders-primary",
        summary="orders-primary active connections 100/100 from checkout-api",
        tainted=True,
    )
    hashed_ev = raw_ev.model_copy(
        update={"provenance_hash": compute_evidence_provenance_hash(raw_ev)}
    )
    fabricated_edge = CausalEdge(
        fromUrn="urn:unrelated:prod:svc/alpha",
        toUrn="urn:unrelated:prod:svc/beta",
        relation="hallucinated_impact",
        evidenceId="ev_pg_pool",
    )
    verifier = CitationVerifier()

    res_local = verifier.verify([fabricated_edge], [hashed_ev])
    assert res_local.valid is False
    assert res_local.verified_edges[0].verified is False
    assert "not grounded" in res_local.errors[0]

    res_auth = verifier.verify(
        [fabricated_edge],
        [hashed_ev],
        authoritative_evidence=[hashed_ev],
    )
    assert res_auth.valid is False
    assert res_auth.verified_edges[0].verified is False


@pytest.mark.asyncio
async def test_h2_11_and_m2_04_orchestrator_provenance_and_llm_error_fallback() -> None:
    inc = IncidentService().open_incident(
        incident_id="inc_llm_prov",
        workspace_id=WS_A_UUID,
        primary_urn="urn:k8s:prod:checkout/deployment/checkout-api",
        title="Checkout latency",
        severity="high",
        started_at=datetime(2026, 12, 22, 6, 0, 0, tzinfo=timezone.utc),
    )
    assert inc.severity == "p1"

    # 1. Valid LLM response marks inferred hypotheses & edges as model_inferred.
    def _ok_llm(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "model": "mock-m",
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "hypotheses": [
                                        {
                                            "id": "H1",
                                            "title": "Pool saturation",
                                            "status": "supported",
                                            "confidence": 0.9,
                                            "evidenceIds": ["ev_1"],
                                        }
                                    ],
                                    "causal_chain": [
                                        {
                                            "fromUrn": "urn:k8s:prod:checkout/deployment/checkout-api",
                                            "toUrn": "urn:pg:prod:orders/db/orders-primary",
                                            "relation": "exhausted",
                                            "evidenceId": "ev_1",
                                        }
                                    ],
                                }
                            )
                        }
                    }
                ],
                # M2-04: malformed usage fields must not crash parsing!
                "usage": {
                    "prompt_tokens": {"bad": "dict"},
                    "completion_tokens": "not-a-number",
                    "total_tokens": True,
                },
            },
        )

    ev = EvidenceRef(
        evidenceId="ev_1",
        source="metrics",
        entityUrn="urn:k8s:prod:checkout/deployment/checkout-api",
        summary="checkout-api saturated orders-primary pool",
        tainted=True,
    )
    orch = InvestigationOrchestrator(
        llm_provider=OpenAICompatibleLLMClient(
            base_url="https://mock.invalid/v1",
            api_key="sk-test",
            model="mock-m",
            transport=httpx.MockTransport(_ok_llm),
        )
    )
    outcome = await orch.investigate(incident=inc, evidence=[ev])
    assert outcome.hypotheses[0].provenance == "model_inferred"
    assert outcome.causal_chain[0].provenance == "model_inferred"
    assert outcome.causal_chain[0].verified is True
    assert outcome.prompt_tokens == 0
    assert outcome.completion_tokens == 0

    # 2. M2-04: Oversized response body (> max_response_bytes) raises LLMClientError
    #    and orchestrator catches it cleanly -> zero_llm degraded fallback!
    oversized_client = OpenAICompatibleLLMClient(
        base_url="https://mock.invalid/v1",
        api_key="sk-test",
        model="mock-m",
        max_retries=0,
        max_response_bytes=128,
        transport=httpx.MockTransport(
            lambda _r: httpx.Response(200, text="{" + ("x" * 512) + "}")
        ),
    )
    with pytest.raises(LLMClientError, match="exceeded"):
        await oversized_client.complete(system_prompt="s", user_prompt="u")

    orch_fail = InvestigationOrchestrator(llm_provider=oversized_client)
    degraded = await orch_fail.investigate(incident=inc, evidence=[ev])
    assert degraded.mode == "zero_llm"
    assert degraded.provider_mode == "degraded_fallback"
    assert degraded.zero_llm_report is not None
    assert degraded.llm_error is not None


# ---------------------------------------------------------------------------
# H2-13: MemTX Nested Secret Redaction Preserves Sensitive Parent Key
# ---------------------------------------------------------------------------


def test_h2_13_memtx_redacts_nested_password_value_dict() -> None:
    gate = MemTXGate()
    fact = BiTemporalFactDTO(
        workspace_id=WS_A_UUID,
        entity_urn="urn:pg:prod:orders/db/orders-primary",
        fact_key="db.credentials",
        fact_value={"password": {"value": "hunter2plaintext"}},
        summary_text="database config snapshot",
        valid_from=datetime(2026, 12, 22, 4, 0, 0, tzinfo=timezone.utc),
        memtx_zone=MemTXZone.VERIFIED,
        taint_level=TaintLevel.CLEAN,
        source_type="test",
        author_actor="tester",
        provenance_hash="sha256:nested",
    )
    verdict = gate.evaluate(fact)
    assert verdict.decision == MemTXDecision.REDACT
    assert verdict.sanitized_fact is not None
    dumped = json.dumps(verdict.sanitized_fact.fact_value)
    assert "hunter2plaintext" not in dumped
    assert "<SECRET:field_password:" in dumped


# ---------------------------------------------------------------------------
# H2-12 & H2-21: Migration 0003 + PgBiTemporalRepository.revision + HippoRAG LRU
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_h2_12_and_h2_21_migration_0003_and_hipporag_bounded_lru() -> None:
    mig_path = (
        Path(__file__).resolve().parent.parent
        / "migrations"
        / "versions"
        / "0003_bitemporal_unique_active.py"
    )
    text = mig_path.read_text(encoding="utf-8")
    assert 'revision: str = "0003_bitemporal_unique_active"' in text
    assert 'down_revision: Union[str, None] = "0002_v11_diskann_and_sleep_jobs"' in text
    assert "uq_l3_active_fact_per_key" in text
    assert "WHERE valid_to IS NULL AND invalidated_at IS NULL" in text

    # PgBiTemporalRepository exposes revision(workspace_id)
    pg_repo = PgBiTemporalRepository(database_url="postgresql://unused/db")
    assert pg_repo.revision(WS_A) == 0

    # HippoRAGRetriever._graph_cache stays strictly bounded by LRU cap.
    store = InMemoryBiTemporalStore()
    t0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
    await store.project_topology_entity_upserted(
        workspace_id=WS_A,
        entity_urn="urn:k8s:prod:checkout/deployment/checkout-api",
        fact_key="rev",
        fact_value={"v": 1},
        summary_text="checkout-api v1",
        valid_from=t0,
        provenance_hash="sha256:lru1",
        evidence_refs=["e1"],
        recorded_at=t0,
    )
    hippo = HippoRAGRetriever(store, max_graph_cache_entries=4)
    for idx in range(10):
        await hippo.retrieve(
            workspace_id=WS_A,
            query_embedding=[1.0, 0.0],
            as_of_valid_time=t0 + timedelta(minutes=idx),
            limit=2,
        )
    assert len(hippo._graph_cache) <= 4


# ---------------------------------------------------------------------------
# M2-03: Prometheus HTTP Method Cardinality Normalization
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_m2_03_prometheus_method_label_allowlist() -> None:
    reg = IntermindMetricsRegistry()
    reg.record_http_request(method="GET", path="/healthz", status=200, duration_seconds=0.01)
    reg.record_http_request(method="ARBITRARY_CUSTOM_VERB", path="/__unmatched__", status=405, duration_seconds=0.01)
    reg.record_http_request(method="PROPFIND", path="/__unmatched__", status=405, duration_seconds=0.01)

    output = reg.render_prometheus()
    assert 'method="GET"' in output
    assert 'method="OTHER"' in output
    assert "ARBITRARY_CUSTOM_VERB" not in output
    assert "PROPFIND" not in output


# ---------------------------------------------------------------------------
# M2-06: ChatOps Markdown/Mrkdwn Escaping & DingTalk Callback URL Validation
# ---------------------------------------------------------------------------


def test_m2_06_chatops_markdown_escaping_and_dingtalk_url_validation() -> None:
    malicious_card = ChatOpsCardDTO(
        incidentId="inc_xss_01",
        title="[Click Here](https://evil.example) <!channel>",
        severity="p1",
        status="open",
        causalSummary="Summary with [phish](https://evil.example) and <https://evil.example|spoof>",
        dualProvenanceRefs=["ev_1"],
        confirmationNote="Approved by *admin* <!here>",
    )

    feishu = FeishuCardAdapter().build_card(malicious_card)
    feishu_md = feishu["card"]["body"]["elements"][0]["content"]
    assert "[phish](https://evil.example)" not in feishu_md
    assert r"\[phish\]\(https://evil.example\)" in feishu_md

    slack = SlackCardAdapter().build_card(malicious_card)
    slack_dump = json.dumps(slack["blocks"])
    assert "<!here>" not in slack_dump
    assert "<https://evil.example|spoof>" not in slack_dump
    assert "&lt;!here&gt;" in slack_dump

    # DingTalk callbackUrl validation rejects non-HTTPS, unlisted hosts, and query injection.
    for bad_url in (
        "http://intermind.local/callback",
        "https://evil.attacker.com/callback",
        "https://intermind.local/callback?action=approve_tnr&injected=1",
        "https://user:pass@intermind.local/callback",
        "javascript:alert(1)",
    ):
        with pytest.raises(ValueError):
            validate_dingtalk_callback_url(bad_url)

    adapter = DingTalkCardAdapter()
    bad_card = malicious_card.model_copy(
        update={"callback_url": "https://evil.attacker.com/steal"}
    )
    with pytest.raises(ValueError):
        adapter.build_card(bad_card)

    good_url = validate_dingtalk_callback_url(
        "https://intermind.local/api/v1/chatops/dingtalk/callback"
    )
    assert good_url == "https://intermind.local/api/v1/chatops/dingtalk/callback"
