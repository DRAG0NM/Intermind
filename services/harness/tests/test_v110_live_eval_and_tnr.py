"""Unit & ASGI tests for Intermind v1.10.0 Track 2 (H3-11 & H3-06).

Covers:
1. ``evals.live_llm_eval``:
   - Fails closed with ``LiveLLMEvalConfigError`` (and CLI exit code 2) when
     ``INTERMIND_LLM_API_KEY`` or ``INTERMIND_LLM_MODEL`` is unset.
   - Strictly isolates ``evals/cases/*.json`` from ``evals/ground_truth/*.json``
     (zero ground-truth labels leaked into LLM HTTP requests).
   - Records real ``prompt_tokens``, ``completion_tokens``, ``total_tokens``,
     ``avg_latency_ms``, ``avg_pave_score``, ``min_pave_score``, and
     ``root_cause_accuracy`` against a MockTransport OpenAI-compatible server.
   - Fails closed on malformed JSON (recorded in ``failed_cases``, score 0.0,
     zero canned fallback, tokens still accounted).
2. ``HarnessCard`` transparent ``evaluation_provenance`` (H3-11):
   - Offline VCR suite sets ``deterministic_vcr_only=True``,
     ``llm_tokens_used=0``, ``independent_blind_cases=0``.
   - Live LLM eval sets ``deterministic_vcr_only=False``,
     ``llm_tokens_used=total_tokens``, ``independent_blind_cases=5``.
   - HMAC signature covers ``evaluation_provenance`` and detects tampering.
3. Live ``ControlPlaneTNRExecutor`` compatibility check (H3-06):
   - ``nginx.reload_config`` end-to-end ``snapshot -> execute -> observe -> rollback``
     propagating ``applied: false`` as ``simulated: true`` and restoring pre-snapshot config.
   - ``k8s.scale_deployment`` end-to-end ``snapshot -> execute -> observe -> rollback``
     including ``TNR_SNAPSHOT_INVALID`` compensation retry restoring exact pre-snapshot replicas.
4. Version bump to ``1.10.0`` across ``pyproject.toml``, ``/healthz``, and
   ``GET /api/v1/remediation/tnr/status``.
"""

from __future__ import annotations

import json
import tomllib
from pathlib import Path
from typing import Any

import httpx
import pytest

from app.api.auth import mint_auth_token
from app.api.main import create_app
from app.investigation.live_tnr_executor import (
    ControlPlaneTNRExecutor,
    TNRExecutionContext,
)
from evals.harness_card import (
    PLATFORM_VERSION,
    EvaluationProvenance,
    verify_harness_card_signature,
)
from evals.live_llm_eval import (
    DEFAULT_CASES_DIR,
    DEFAULT_GROUND_TRUTH_DIR,
    LiveLLMEvalConfigError,
    build_blind_case_prompt,
    main as live_llm_eval_main,
    run_live_llm_eval,
)
from evals.run_suite import run_eval_suite

AUTH_SECRET = "test-v110-auth-secret-32-bytes-ok!"
EVAL_SECRET = "test-v110-eval-secret-32-bytes-ok!"
WS_A = "01944000-0000-7000-8000-000000000001"
CP_URL = "http://control-plane.local"
PROM_URL = "http://prometheus.local"


def _load_ground_truth_by_case() -> dict[str, dict[str, Any]]:
    data: dict[str, dict[str, Any]] = {}
    for p in sorted(DEFAULT_GROUND_TRUTH_DIR.glob("*.json")):
        obj = json.loads(p.read_text(encoding="utf-8"))
        data[str(obj["case_id"])] = obj
    return data


def _prom_vector(value: str) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "status": "success",
            "data": {"resultType": "vector", "result": [{"metric": {}, "value": [1735000000, value]}]},
        },
    )


# ---------------------------------------------------------------------------
# 1. live_llm_eval fail-closed config tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_llm_eval_fails_closed_when_config_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("INTERMIND_LLM_API_KEY", raising=False)
    monkeypatch.delenv("INTERMIND_LLM_MODEL", raising=False)

    with pytest.raises(LiveLLMEvalConfigError, match="INTERMIND_LLM_API_KEY"):
        await run_live_llm_eval(model="gpt-4o-mini", env={})

    with pytest.raises(LiveLLMEvalConfigError, match="INTERMIND_LLM_MODEL"):
        await run_live_llm_eval(api_key="sk-test", env={})


def test_live_llm_eval_cli_fails_closed_when_config_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("INTERMIND_LLM_API_KEY", raising=False)
    monkeypatch.delenv("INTERMIND_LLM_MODEL", raising=False)

    # CLI returns non-zero exit code (2) on missing env config.
    exit_code = live_llm_eval_main([])
    assert exit_code == 2


# ---------------------------------------------------------------------------
# 2. Prompt isolation, real token accounting & PAVE scoring against MockTransport
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_llm_eval_isolation_tokens_and_scoring() -> None:
    gt_by_case = _load_ground_truth_by_case()
    captured_requests: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("authorization") == "Bearer sk-real-eval-key"
        assert str(request.url) == "https://llm.example.test/v1/chat/completions"
        req_body = json.loads(request.content.decode("utf-8"))
        captured_requests.append(req_body)

        sys_prompt = req_body["messages"][0]["content"]
        user_prompt = req_body["messages"][1]["content"]
        obs = json.loads(user_prompt)
        case_id = obs["case_id"]
        gt = gt_by_case[case_id]

        # Prove strict isolation: NO ground-truth-only keys or summary strings in prompt.
        for forbidden_key in (
            "expected_edges",
            "expected_refuted_ids",
            "root_cause_urn",
            "root_cause_summary",
            "ground_truth",
        ):
            assert forbidden_key not in obs
        assert gt["root_cause_summary"] not in user_prompt
        assert gt["root_cause_summary"] not in sys_prompt
        for edge in gt["expected_edges"]:
            assert edge["relation"] not in user_prompt

        # Build a valid structured response using the first evidence item matching each source URN.
        ev_by_urn: dict[str, str] = {}
        for ev in obs["evidence_items"]:
            ev_by_urn.setdefault(ev["entityUrn"], ev["evidenceId"])
        fallback_ev = obs["evidence_items"][0]["evidenceId"]
        causal_chain = [
            {
                "fromUrn": e["from_urn"],
                "toUrn": e["to_urn"],
                "relation": e["relation"],
                "evidenceId": ev_by_urn.get(e["from_urn"], fallback_ev),
            }
            for e in gt["expected_edges"]
        ]
        response_obj = {
            "root_cause_urn": gt["root_cause_urn"],
            "summary": "mocked independent model output",
            "hypotheses": [
                {
                    "id": "H1",
                    "title": "Primary root cause",
                    "status": "supported",
                    "confidence": 0.92,
                    "evidenceIds": [causal_chain[0]["evidenceId"]],
                },
                {
                    "id": "H2",
                    "title": "Unrelated decoy",
                    "status": "refuted",
                    "confidence": 0.05,
                    "evidenceIds": [fallback_ev],
                },
            ],
            "causal_chain": causal_chain,
        }
        return httpx.Response(
            200,
            json={
                "model": "eval-test-model-v1",
                "choices": [{"message": {"content": json.dumps(response_obj)}}],
                "usage": {
                    "prompt_tokens": 120,
                    "completion_tokens": 45,
                    "total_tokens": 165,
                },
            },
        )

    report = await run_live_llm_eval(
        base_url="https://llm.example.test/v1",
        api_key="sk-real-eval-key",
        model="eval-test-model-v1",
        cases_dir=DEFAULT_CASES_DIR,
        ground_truth_dir=DEFAULT_GROUND_TRUTH_DIR,
        tnr_execution_mode="live_control_plane",
        signing_secret=EVAL_SECRET,
        transport=httpx.MockTransport(handler),
    )

    assert len(captured_requests) == 5
    assert report.evaluation_mode == "live_llm_blind_eval"
    assert report.independent_llm is True
    assert report.model == "eval-test-model-v1"
    assert report.base_url == "https://llm.example.test/v1"
    assert report.cases_evaluated == 5
    assert report.avg_pave_score == 1.0
    assert report.min_pave_score == 1.0
    assert report.root_cause_accuracy == 1.0
    assert report.prompt_tokens == 600
    assert report.completion_tokens == 225
    assert report.total_tokens == 825
    assert report.avg_latency_ms >= 0.0
    assert report.failed_cases == []

    # Verify HarnessCard provenance and HMAC tamper detection.
    card = report.harness_card
    assert card.platform_version == "1.18.0"
    assert card.evaluation_mode == "live_llm_blind_eval"
    assert card.evaluation_provenance == EvaluationProvenance(
        deterministic_vcr_only=False,
        llm_tokens_used=825,
        independent_blind_cases=5,
        tnr_execution_mode="live_control_plane",
    )
    assert verify_harness_card_signature(card, EVAL_SECRET) is True
    tampered = card.model_copy(
        update={
            "evaluation_provenance": card.evaluation_provenance.model_copy(
                update={"llm_tokens_used": 99999}
            )
        }
    )
    assert verify_harness_card_signature(tampered, EVAL_SECRET) is False


def test_build_blind_case_prompt_strips_injected_ground_truth_keys() -> None:
    dirty = {
        "case_id": "synthetic",
        "title": "Test incident",
        "primary_urn": "urn:k8s:prod:x/deployment/a",
        "telemetry": {},
        "evidence_items": [],
        "expected_edges": [{"from_urn": "a", "to_urn": "b", "relation": "secret_rel"}],
        "root_cause_urn": "urn:secret",
        "root_cause_summary": "SECRET_SUMMARY",
        "expected_refuted_ids": ["H2"],
        "ground_truth": {"answer": 42},
    }
    _sys, user_prompt = build_blind_case_prompt(dirty)
    assert "SECRET_SUMMARY" not in user_prompt
    assert "secret_rel" not in user_prompt
    assert "ground_truth" not in user_prompt
    assert "expected_edges" not in user_prompt


# ---------------------------------------------------------------------------
# 3. Malformed JSON fail-closed handling
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_llm_eval_malformed_json_fails_closed_and_accounts_tokens() -> None:
    call_idx = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal call_idx
        call_idx += 1
        bad_outputs = [
            "Sorry, I cannot output JSON.",
            '{"summary": "missing causal_chain and hypotheses"}',
            '{"causal_chain": "not-a-list", "hypotheses": []}',
            '{"causal_chain": [{"fromUrn": "urn:a"}], "hypotheses": []}',
            '{"causal_chain": [], "hypotheses": "not-a-list"}',
        ]
        content = bad_outputs[(call_idx - 1) % len(bad_outputs)]
        return httpx.Response(
            200,
            json={
                "model": "bad-json-model",
                "choices": [{"message": {"content": content}}],
                "usage": {"prompt_tokens": 30, "completion_tokens": 10, "total_tokens": 40},
            },
        )

    report = await run_live_llm_eval(
        base_url="https://llm.example.test/v1",
        api_key="sk-real-eval-key",
        model="bad-json-model",
        max_retries=0,
        transport=httpx.MockTransport(handler),
    )

    assert report.cases_evaluated == 5
    assert len(report.failed_cases) == 5
    assert report.avg_pave_score == 0.0
    assert report.min_pave_score == 0.0
    assert report.root_cause_accuracy == 0.0
    # Real token usage is STILL accounted for failed parses.
    assert report.prompt_tokens == 150
    assert report.completion_tokens == 50
    assert report.total_tokens == 200
    assert all(c.passed is False and c.error for c in report.cases)
    assert report.harness_card.evaluation_provenance.llm_tokens_used == 200
    assert report.harness_card.evaluation_provenance.deterministic_vcr_only is False


# ---------------------------------------------------------------------------
# 4. Offline VCR HarnessCard provenance
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_offline_vcr_harness_card_provenance() -> None:
    card, _cases = await run_eval_suite(
        signing_secret=EVAL_SECRET,
        tnr_execution_mode="simulated_local",
    )
    assert card.harness_version == "1.0.0"
    assert card.platform_version == PLATFORM_VERSION == "1.18.0"
    assert card.evaluation_provenance.deterministic_vcr_only is True
    assert card.evaluation_provenance.llm_tokens_used == 0
    assert card.evaluation_provenance.independent_blind_cases == 0
    assert card.evaluation_provenance.tnr_execution_mode == "simulated_local"
    assert verify_harness_card_signature(card, EVAL_SECRET) is True


# ---------------------------------------------------------------------------
# 5. Live TNR Executor compatibility (nginx.reload_config & k8s.scale_deployment)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_tnr_nginx_reload_and_k8s_scale_full_lifecycle() -> None:
    nginx_urn = "urn:nginx:prod:checkout/edge/gateway-01"
    k8s_urn = "urn:k8s:prod:checkout/deployment/checkout-api"
    recorded_nginx_reloads: list[dict[str, Any]] = []
    recorded_k8s_scales: list[dict[str, Any]] = []
    k8s_state = {"version": 4, "replicas": 3}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "prometheus.local" and request.url.path == "/api/v1/query":
            q = request.url.params.get("query", "")
            if "http_request_duration_seconds_bucket" in q:
                return _prom_vector("180.0")
            return _prom_vector("0.002")

        body = json.loads(request.content.decode("utf-8")) if request.content else {}

        # Nginx endpoints
        if request.url.path == "/api/v1/nginx/config/snapshot":
            return httpx.Response(
                200,
                json={
                    "snapshot_id": "snap-nginx-1",
                    "upstream_urn": nginx_urn,
                    "version": 2,
                    "config_snippet": "keepalive 32;",
                },
            )
        if request.url.path == "/api/v1/nginx/config/reload":
            recorded_nginx_reloads.append(body)
            return httpx.Response(
                200,
                json={
                    "status": "ok",
                    "simulated": False,
                    "applied": False,  # No live nginx binary attached -> MUST surface simulated=True
                    "upstream": {"urn": nginx_urn, "version": 3, "version_tag": "v3"},
                },
            )

        # K8s scale endpoints (simulates TNR_SNAPSHOT_INVALID after version bump on rollback)
        if request.url.path == "/api/v1/k8s/deployments/snapshot":
            snap_id = f"snap-k8s-v{k8s_state['version']}"
            return httpx.Response(
                200,
                json={
                    "snapshot_id": snap_id,
                    "deployment_urn": k8s_urn,
                    "namespace": "checkout",
                    "name": "checkout-api",
                    "version": k8s_state["version"],
                    "replicas": k8s_state["replicas"],
                },
            )
        if request.url.path == "/api/v1/k8s/deployments/scale":
            recorded_k8s_scales.append(body)
            if body["idempotency_key"].startswith("rollback:") and body["pre_snapshot_id"] == "snap-k8s-v4":
                return httpx.Response(
                    400,
                    json={"error_code": "TNR_SNAPSHOT_INVALID", "message": "snapshot version stale"},
                )
            k8s_state["replicas"] = body["target_replicas"]
            k8s_state["version"] += 1
            return httpx.Response(
                200,
                json={
                    "status": "ok",
                    "simulated": False,
                    "deployment": {
                        "urn": k8s_urn,
                        "namespace": "checkout",
                        "name": "checkout-api",
                        "version": k8s_state["version"],
                        "version_tag": f"v{k8s_state['version']}",
                        "replicas": k8s_state["replicas"],
                    },
                },
            )
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        executor = ControlPlaneTNRExecutor(
            control_plane_url=CP_URL,
            control_plane_token="cp-token",
            prometheus_url=PROM_URL,
            client=client,
        )

        # A. nginx.reload_config
        nginx_ctx = TNRExecutionContext(
            txn_id="txn_nginx_1",
            incident_id="inc_nginx_1",
            workspace_id=WS_A,
            capability="nginx.reload_config",
            target_version="v2",
            idempotency_key="idem-nginx-1",
            target_urn=nginx_urn,
            args={"config_snippet": "keepalive 64;"},
        )
        snap_id = await executor.snapshot(nginx_ctx)
        assert snap_id == "snap-nginx-1"
        exec_res = await executor.execute(nginx_ctx)
        assert exec_res["simulated"] is True  # applied=False honored honestly!
        obs_res = await executor.observe(nginx_ctx)
        assert obs_res["p99_latency_ms"] == 180.0
        rb_res = await executor.rollback(nginx_ctx, snap_id)
        assert rb_res["ok"] is True
        assert rb_res["simulated"] is True
        assert recorded_nginx_reloads[1]["config_snippet"] == "keepalive 32;"
        assert recorded_nginx_reloads[1]["target_version"] == "v3"

        # B. k8s.scale_deployment
        k8s_ctx = TNRExecutionContext(
            txn_id="txn_k8s_1",
            incident_id="inc_k8s_1",
            workspace_id=WS_A,
            capability="k8s.scale_deployment",
            target_version="v4",
            idempotency_key="idem-k8s-1",
            target_urn=k8s_urn,
            args={"target_replicas": 6},
        )
        k8s_snap = await executor.snapshot(k8s_ctx)
        assert k8s_snap == "snap-k8s-v4"
        k8s_exec = await executor.execute(k8s_ctx)
        assert k8s_exec["simulated"] is False
        assert k8s_state["replicas"] == 6
        k8s_obs = await executor.observe(k8s_ctx)
        assert k8s_obs["error_rate_5xx"] == 0.002
        k8s_rb = await executor.rollback(k8s_ctx, k8s_snap)
        assert k8s_rb["ok"] is True
        assert k8s_rb["simulated"] is False
        # Exact pre-snapshot replica count restored after TNR_SNAPSHOT_INVALID retry!
        assert k8s_state["replicas"] == 3
        assert recorded_k8s_scales[-1]["target_replicas"] == 3
        assert recorded_k8s_scales[-1]["pre_snapshot_id"] == "snap-k8s-v5"


# ---------------------------------------------------------------------------
# 6. Version 1.10.0 across pyproject.toml, /healthz, and /api/v1/remediation/tnr/status
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_v110_healthz_and_tnr_status_endpoints() -> None:
    pyproject = tomllib.loads(
        (Path(__file__).resolve().parent.parent / "pyproject.toml").read_text(encoding="utf-8")
    )
    assert pyproject["project"]["version"] == "1.18.0"

    app = create_app(auth_secret=AUTH_SECRET)
    token = mint_auth_token(
        secret=AUTH_SECRET,
        workspace_id=WS_A,
        actor_id="viewer-1",
        roles=("viewer",),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        hz = await client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["version"] == "1.18.0"

        tnr_status = await client.get(
            "/api/v1/remediation/tnr/status",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert tnr_status.status_code == 200
        payload = tnr_status.json()
        assert payload["version"] == "1.18.0"
        assert payload["tnr_executor_mode"] == "simulated_local"
        assert payload["tnrExecutorMode"] == "simulated_local"
        assert isinstance(payload["control_plane_configured"], bool)
        assert isinstance(payload["prometheus_configured"], bool)
