"""Hardening tests for Intermind v1.27.0 Track 2:
- Recursive ground-truth isolation & bounded depth guard in evals.live_llm_eval
- timeout_sec fail-closed validation (bool, NaN, Inf, <= 0, > 300.0)
- Secret redaction in LiveEvalCaseResult.error and serialized JSON reports
- Version bump consistency to 1.27.0
"""

from __future__ import annotations

import copy
import json
import math
import tomllib
from pathlib import Path
from typing import Any

import httpx
import pytest

from app.api.auth import mint_auth_token
from app.api.main import create_app
from app.investigation.llm_client import LLMClientError
from evals.harness_card import PLATFORM_VERSION, build_harness_card
from evals.live_llm_eval import (
    DEFAULT_CASES_DIR,
    DEFAULT_GROUND_TRUTH_DIR,
    LiveLLMEvalConfigError,
    LiveLLMEvalResponseError,
    _redact_secret_text,
    _sanitize_observation,
    _validate_timeout_sec,
    build_blind_case_prompt,
    run_live_llm_eval,
)

HARNESS_ROOT = Path(__file__).resolve().parent.parent
AUTH_SECRET = "test-v127-auth-secret-0123456789abcdef"
WS_A = "01944000-0000-7000-8000-0000000000a7"
STRONG_CARD_SECRET = "v127-harness-card-secret-0123456789abcdef"


def _sample_observation_with_nested_leaks() -> dict[str, Any]:
    return {
        "case_id": "case_nested_leak",
        "incident_id": "inc_nested_01",
        "title": "Checkout latency spike",
        "severity": "p1",
        "started_at": "2026-12-28T00:00:00Z",
        "primary_urn": "urn:k8s:prod:checkout/deployment/api",
        "alert_codes": ["HTTP_5XX"],
        # Top-level forbidden fields
        "ground_truth": {"secret": "LEAK_TOP_GT"},
        "expected_edges": [{"from_urn": "a", "to_urn": "b", "relation": "LEAK_TOP_EDGE"}],
        "expected_refuted_ids": ["LEAK_TOP_REFUTED"],
        "root_cause_urn": "urn:leak:top:root",
        "root_cause_summary": "LEAK_TOP_SUMMARY",
        "expected_answer": "LEAK_TOP_ANSWER",
        "telemetry": {
            "metrics_summary": {
                "error_rate": 0.42,
                "root_cause_urn": "urn:leak:nested:metrics",
                "nested": {
                    "deep_list": [
                        {
                            "ok_metric": 123,
                            "expected_edges": ["LEAK_DEEP_LIST_EDGE"],
                            "Root_Cause_Urn": "urn:leak:case_variant",
                            " ground_truth ": "LEAK_WHITESPACE_VARIANT",
                        }
                    ],
                    "expected_answer": "LEAK_DEEP_DICT_ANSWER",
                },
            },
            "recent_deploys": [
                {
                    "rev": "rev42",
                    "root_cause_summary": "LEAK_DEPLOY_SUMMARY",
                    "meta": {"expected_refuted_ids": ["LEAK_DEPLOY_REFUTED"]},
                }
            ],
        },
        "evidence_items": [
            {
                "evidenceId": "ev_obs_1",
                "source": "metrics.query_range",
                "entityUrn": "urn:k8s:prod:checkout/deployment/api",
                "summary": "HTTP 5xx rate spiked to 0.42",
                "tainted": True,
                "ground_truth": "LEAK_EV_GT",
                "nested_meta": {
                    "expected_answer": "LEAK_EV_NESTED_ANSWER",
                    "items": [{"root_cause_urn": "urn:leak:ev:list"}],
                },
            }
        ],
    }


def test_sanitize_observation_strips_top_level_and_nested_ground_truth() -> None:
    raw = _sample_observation_with_nested_leaks()
    original_snapshot = copy.deepcopy(raw)

    sanitized = _sanitize_observation(raw)
    _, user_prompt = build_blind_case_prompt(raw)

    # Caller dict must not be mutated.
    assert raw == original_snapshot

    # Legitimate fields remain intact.
    assert sanitized["case_id"] == "case_nested_leak"
    assert sanitized["telemetry"]["metrics_summary"]["error_rate"] == 0.42
    assert sanitized["telemetry"]["metrics_summary"]["nested"]["deep_list"][0]["ok_metric"] == 123
    assert sanitized["telemetry"]["recent_deploys"][0]["rev"] == "rev42"
    assert sanitized["evidence_items"][0]["evidenceId"] == "ev_obs_1"
    assert sanitized["evidence_items"][0]["summary"] == "HTTP 5xx rate spiked to 0.42"

    # Zero forbidden keys or leaked values appear anywhere in sanitized dict or serialized prompt.
    forbidden_markers = [
        "LEAK_TOP_GT",
        "LEAK_TOP_EDGE",
        "LEAK_TOP_REFUTED",
        "urn:leak:top:root",
        "LEAK_TOP_SUMMARY",
        "LEAK_TOP_ANSWER",
        "urn:leak:nested:metrics",
        "LEAK_DEEP_LIST_EDGE",
        "urn:leak:case_variant",
        "LEAK_WHITESPACE_VARIANT",
        "LEAK_DEEP_DICT_ANSWER",
        "LEAK_DEPLOY_SUMMARY",
        "LEAK_DEPLOY_REFUTED",
        "LEAK_EV_GT",
        "LEAK_EV_NESTED_ANSWER",
        "urn:leak:ev:list",
        "ground_truth",
        "expected_edges",
        "expected_refuted_ids",
        "root_cause_urn",
        "root_cause_summary",
        "expected_answer",
    ]
    serialized = json.dumps(sanitized, ensure_ascii=False)
    for marker in forbidden_markers:
        assert marker not in serialized, f"leaked marker in sanitized output: {marker}"
        assert marker not in user_prompt, f"leaked marker in blind user prompt: {marker}"


def test_sanitize_observation_enforces_max_depth_guard() -> None:
    node: dict[str, Any] = {"root_cause_urn": "urn:leak:ultra:deep", "leaf": "SHOULD_DROP"}
    for i in range(20):
        node = {f"level_{i}": node}

    raw = {
        "case_id": "case_deep",
        "telemetry": node,
        "evidence_items": [],
    }
    sanitized = _sanitize_observation(raw)
    serialized = json.dumps(sanitized, ensure_ascii=False)
    assert "urn:leak:ultra:deep" not in serialized
    assert "SHOULD_DROP" not in serialized

    _, user_prompt = build_blind_case_prompt(raw)
    assert "urn:leak:ultra:deep" not in user_prompt
    assert "SHOULD_DROP" not in user_prompt

    # Also test deep list nesting past max_depth.
    deep_list: Any = [{"expected_answer": "LEAK_DEEP_LIST"}]
    for _ in range(20):
        deep_list = [deep_list]
    sanitized_list = _sanitize_observation({"case_id": "case_deep_list", "telemetry": {"arr": deep_list}})
    assert "LEAK_DEEP_LIST" not in json.dumps(sanitized_list)


@pytest.mark.parametrize(
    "bad_timeout",
    [
        float("nan"),
        float("inf"),
        float("-inf"),
        0,
        0.0,
        -0.5,
        -10,
        300.001,
        999.0,
        True,
        False,
    ],
)
@pytest.mark.asyncio
async def test_run_live_llm_eval_rejects_invalid_timeout_sec(bad_timeout: Any) -> None:
    with pytest.raises(LiveLLMEvalConfigError, match="timeout_sec"):
        await run_live_llm_eval(
            api_key="sk-valid-test-key-1234567890",
            model="gpt-4o-mini",
            timeout_sec=bad_timeout,
            env={},
        )


def test_validate_timeout_sec_accepts_bounds() -> None:
    assert _validate_timeout_sec(0.5) == 0.5
    assert _validate_timeout_sec(30) == 30.0
    assert _validate_timeout_sec(300.0) == 300.0


def test_redact_secret_text_redacts_api_key_bearer_and_sk_tokens() -> None:
    custom_key = "im-custom-provider-secret-987654"
    raw = (
        f"upstream error echoing key={custom_key}, "
        "auth='Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig', "
        "alt=sk-proj-AbCdEfGhIjKlMnOp123456, "
        "anthropic=sk-ant-api03-ZxYvWuTs987654321, "
        "short=sk-12345678"
    )
    redacted = _redact_secret_text(raw, custom_key)
    for leak in (
        custom_key,
        "eyJhbGciOiJIUzI1NiJ9.secret.sig",
        "sk-proj-AbCdEfGhIjKlMnOp123456",
        "sk-ant-api03-ZxYvWuTs987654321",
        "sk-12345678",
    ):
        assert leak not in redacted, f"secret leaked: {leak}"
    assert "[REDACTED]" in redacted
    assert "Bearer [REDACTED]" in redacted

    # Ordinary hyphenated text must not be mangled.
    benign = "disk-write timeout on task-42"
    assert _redact_secret_text(benign, custom_key) == benign


@pytest.mark.asyncio
async def test_run_live_llm_eval_redacts_provider_error_secrets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    api_key = "custom-eval-api-key-SUPERSECRET-2026"
    bearer_secret = "tok_bearer_leak_ABCDEF123456"
    sk_secret = "sk-proj-LeakedProviderKeyXYZ987654321"

    async def _failing_complete(self: Any, **kwargs: Any) -> Any:
        raise LLMClientError(
            f"Provider 401 rejected api_key={api_key} "
            f"header='Authorization: Bearer {bearer_secret}' "
            f"hint={sk_secret}",
            status_code=401,
            retryable=False,
        )

    monkeypatch.setattr(
        "app.investigation.llm_client.OpenAICompatibleLLMClient.complete",
        _failing_complete,
    )

    report = await run_live_llm_eval(
        base_url="http://llm.local/v1",
        api_key=api_key,
        model="test-model",
        cases_dir=DEFAULT_CASES_DIR,
        ground_truth_dir=DEFAULT_GROUND_TRUTH_DIR,
        signing_secret=STRONG_CARD_SECRET,
        env={},
    )

    assert report.cases_evaluated > 0
    assert len(report.failed_cases) == report.cases_evaluated
    report_json = json.dumps(report.model_dump(mode="json"), ensure_ascii=False)

    for secret in (api_key, bearer_secret, sk_secret):
        assert secret not in report_json, f"secret leaked into JSON report: {secret}"

    for case_res in report.cases:
        assert case_res.passed is False
        assert "[REDACTED]" in case_res.error
        assert "Bearer [REDACTED]" in case_res.error
        assert case_res.eval_case is not None
        for secret in (api_key, bearer_secret, sk_secret):
            assert secret not in case_res.error
            assert secret not in case_res.eval_case.detail


@pytest.mark.asyncio
async def test_run_live_llm_eval_redacts_response_parse_error_secrets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    api_key = "sk-eval-response-leak-secret-99999"

    def _mock_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "model": "test-model",
                "choices": [{"message": {"content": "not valid json"}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
            },
        )

    def _raising_parse(_raw: str) -> Any:
        raise LiveLLMEvalResponseError(
            f"Malformed payload echoed {api_key} and Bearer hiddenBearer999"
        )

    monkeypatch.setattr("evals.live_llm_eval.parse_live_llm_output", _raising_parse)

    report = await run_live_llm_eval(
        base_url="http://llm.local/v1",
        api_key=api_key,
        model="test-model",
        cases_dir=DEFAULT_CASES_DIR,
        ground_truth_dir=DEFAULT_GROUND_TRUTH_DIR,
        signing_secret=STRONG_CARD_SECRET,
        transport=httpx.MockTransport(_mock_handler),
        env={},
    )

    assert report.cases_evaluated > 0
    report_json = json.dumps(report.model_dump(mode="json"), ensure_ascii=False)
    assert api_key not in report_json
    assert "hiddenBearer999" not in report_json
    for case_res in report.cases:
        assert "[REDACTED]" in case_res.error
        assert case_res.total_tokens == 15


@pytest.mark.asyncio
async def test_v127_version_consistency() -> None:
    pyproject = tomllib.loads((HARNESS_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == "1.36.0"
    assert PLATFORM_VERSION == "1.36.0"

    card = build_harness_card(
        [],
        tool_manifest_hash="sha256:v127",
        signing_secret=STRONG_CARD_SECRET,
    )
    assert card.platform_version == "1.36.0"

    test_app = create_app(auth_secret=AUTH_SECRET, offline_vcr_demo=True)
    assert test_app.version == "1.36.0"
    tok = mint_auth_token(
        secret=AUTH_SECRET,
        workspace_id=WS_A,
        actor_id="viewer-v127",
        roles=("viewer",),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=test_app), base_url="http://test"
    ) as client:
        hz = await client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["version"] == "1.36.0"

        tnr_status = await client.get(
            "/api/v1/remediation/tnr/status",
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert tnr_status.status_code == 200
        assert tnr_status.json()["version"] == "1.36.0"
