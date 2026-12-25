"""Hardening tests for v1.18.0:

- SpeculativePrefetcher: invalid timeout rejection, timeout clamping, and bounded
  context slices for neighbors (>128), config changes (>64), and active alerts (>100)
  with explicit truncation warnings.
- Fingerprinter (compute_l1_exact_key): Unicode NFKC normalization, whitespace
  collapsing, and MAX_FINGERPRINT_ALERT_CODES (128) bounded determinism.
- InvestigationOrchestrator: graceful degradation into llm_error on unexpected LLM
  provider exceptions without leaking secrets or stack traces.
- Version bump to 1.18.0 across pyproject.toml, PLATFORM_VERSION, /healthz, and
  /api/v1/remediation/tnr/status.
"""

from __future__ import annotations

import tomllib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
import pytest

from app.api.auth import mint_auth_token
from app.api.main import create_app
from app.incident.fingerprinter import (
    MAX_FINGERPRINT_ALERT_CODES,
    compute_l1_exact_key,
)
from app.incident.prefetch import (
    MAX_PREFETCH_ACTIVE_ALERTS,
    MAX_PREFETCH_CONFIG_CHANGES,
    MAX_PREFETCH_NEIGHBORS,
    MAX_PREFETCH_TIMEOUT_SEC,
    MIN_PREFETCH_TIMEOUT_SEC,
    SpeculativePrefetcher,
)
from app.incident.service import IncidentService
from app.investigation.llm_client import LLMClientError, LLMCompletionResult
from app.investigation.orchestrator import InvestigationOrchestrator
from evals.harness_card import PLATFORM_VERSION, build_harness_card

WS_A = UUID("11111111-1111-1111-1111-111111111111")
AUTH_SECRET = "test-auth-secret-v118-0123456789abcdef"


# ---------------------------------------------------------------------------
# 1. SpeculativePrefetcher timeout validation & bounded context slices
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_timeout",
    [float("nan"), float("inf"), float("-inf"), 0, 0.0, -1, -0.5, True, False],
)
def test_prefetcher_rejects_invalid_timeouts(bad_timeout: Any) -> None:
    with pytest.raises(ValueError, match="per_call_timeout_sec"):
        SpeculativePrefetcher(per_call_timeout_sec=bad_timeout)


def test_prefetcher_clamps_valid_timeouts() -> None:
    low = SpeculativePrefetcher(per_call_timeout_sec=0.001)
    assert low._timeout == MIN_PREFETCH_TIMEOUT_SEC

    high = SpeculativePrefetcher(per_call_timeout_sec=999.0)
    assert high._timeout == MAX_PREFETCH_TIMEOUT_SEC

    mid = SpeculativePrefetcher(per_call_timeout_sec=2.5)
    assert mid._timeout == 2.5


@pytest.mark.asyncio
async def test_prefetcher_truncates_slices_and_emits_warnings() -> None:
    async def _topo(_ws: UUID, _urn: str) -> list[str]:
        return [f"urn:svc:prod:n-{i}" for i in range(MAX_PREFETCH_NEIGHBORS + 25)]

    async def _cfg(_ws: UUID, _urn: str, _window: int) -> list[dict[str, Any]]:
        return [{"rev": f"r{i}"} for i in range(MAX_PREFETCH_CONFIG_CHANGES + 12)]

    async def _errs(_ws: UUID, _urn: str, limit: int) -> list[dict[str, Any]]:
        return [{"code": f"E{i}"} for i in range(limit)]

    alerts = [{"id": f"a{i}"} for i in range(MAX_PREFETCH_ACTIVE_ALERTS + 17)]
    prefetcher = SpeculativePrefetcher(
        topology_fetcher=_topo,
        config_change_fetcher=_cfg,
        error_signal_fetcher=_errs,
    )
    res = await prefetcher.prefetch(
        snapshot_id="snap_bounded",
        workspace_id=WS_A,
        primary_urn="urn:k8s:prod:checkout/deployment/checkout-api",
        active_alerts=alerts,
    )

    assert len(res.snapshot.topology_neighbors) == MAX_PREFETCH_NEIGHBORS
    assert len(res.snapshot.config_changes_15m) == MAX_PREFETCH_CONFIG_CHANGES
    assert len(res.snapshot.recent_deploys) == MAX_PREFETCH_CONFIG_CHANGES
    assert len(res.snapshot.active_alerts) == MAX_PREFETCH_ACTIVE_ALERTS
    assert len(res.warnings) == 3
    assert any("topology_1hop truncated" in w for w in res.warnings)
    assert any("config_changes_15m truncated" in w for w in res.warnings)
    assert any("active_alerts truncated" in w for w in res.warnings)
    assert res.snapshot.metrics_summary["prefetch_warnings"] == res.warnings


# ---------------------------------------------------------------------------
# 2. Fingerprinter Unicode NFKC normalization & alert-code cap
# ---------------------------------------------------------------------------


def test_l1_exact_key_nfkc_and_whitespace_equivalence() -> None:
    ascii_key = compute_l1_exact_key(
        workspace_id=WS_A,
        primary_urn="urn:k8s:prod:checkout/deployment/api",
        alert_codes=["ABC", "HTTP_5XX"],
        symptom_key="pool exhausted timeout",
    )
    nfkc_key = compute_l1_exact_key(
        workspace_id=WS_A,
        primary_urn="ｕｒｎ:ｋ８ｓ:ｐｒｏｄ:ｃｈｅｃｋｏｕｔ/ｄｅｐｌｏｙｍｅｎｔ/ａｐｉ",
        alert_codes=["ＡＢＣ", "  ＨＴＴＰ＿５ＸＸ\u00a0"],
        symptom_key="ｐｏｏｌ\u3000 exhausted   timeout",
    )
    assert nfkc_key == ascii_key


def test_l1_exact_key_caps_alert_codes_deterministically() -> None:
    assert MAX_FINGERPRINT_ALERT_CODES == 128

    base_codes = [f"CODE_{i:04d}" for i in range(MAX_FINGERPRINT_ALERT_CODES)]
    extra_codes = [f"CODE_{i:04d}" for i in range(MAX_FINGERPRINT_ALERT_CODES, 400)]

    key_128 = compute_l1_exact_key(
        workspace_id=WS_A,
        primary_urn="urn:k8s:prod:checkout/deployment/api",
        alert_codes=base_codes,
        symptom_key="storm",
    )
    key_400 = compute_l1_exact_key(
        workspace_id=WS_A,
        primary_urn="urn:k8s:prod:checkout/deployment/api",
        alert_codes=list(reversed(base_codes + extra_codes)),
        symptom_key="storm",
    )
    key_dup_400 = compute_l1_exact_key(
        workspace_id=WS_A,
        primary_urn="urn:k8s:prod:checkout/deployment/api",
        alert_codes=(base_codes + extra_codes) * 2,
        symptom_key="storm",
    )
    assert key_400 == key_128
    assert key_dup_400 == key_128


# ---------------------------------------------------------------------------
# 3. InvestigationOrchestrator resilient LLM error degradation
# ---------------------------------------------------------------------------


class _FailingLLMProvider:
    model = "mock-failing-model"
    provider_mode = "openai_compatible"

    def __init__(self, exc: Exception) -> None:
        self._exc = exc

    async def complete(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        temperature: float = 0.0,
        response_format_json: bool = False,
    ) -> LLMCompletionResult:
        raise self._exc


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "exc",
    [
        ValueError("Traceback (most recent call last):\n  sk-supersecretkey1234567890"),
        RuntimeError("boom Bearer eyJhbGciOiJIUzI1NiJ9.secret"),
        TimeoutError("socket timed out api_key=topsecret"),
        LLMClientError("provider returned 502 with Bearer supersecrettoken"),
        httpx.ConnectError("connection refused sk-1234567890abcdef123456"),
    ],
)
async def test_orchestrator_degrades_gracefully_on_provider_errors(exc: Exception) -> None:
    inc = IncidentService().open_incident(
        incident_id="inc_v118_llm_err",
        workspace_id=WS_A,
        primary_urn="urn:k8s:prod:checkout/deployment/checkout-api",
        title="Checkout latency spike",
        severity="high",
        started_at=datetime(2026, 12, 25, 16, 0, 0, tzinfo=timezone.utc),
    )
    orch = InvestigationOrchestrator(llm_provider=_FailingLLMProvider(exc))
    outcome = await orch.investigate(incident=inc)

    assert outcome.mode == "zero_llm"
    assert outcome.provider_mode == "degraded_fallback"
    assert outcome.zero_llm_report is not None
    assert outcome.llm_error is not None
    assert outcome.llm_model == "mock-failing-model"
    assert outcome.tokens_used == 0
    assert "Traceback" not in outcome.llm_error
    assert "sk-supersecretkey1234567890" not in outcome.llm_error
    assert "eyJhbGciOiJIUzI1NiJ9" not in outcome.llm_error
    assert "topsecret" not in outcome.llm_error
    assert "supersecrettoken" not in outcome.llm_error
    assert "sk-1234567890abcdef123456" not in outcome.llm_error


# ---------------------------------------------------------------------------
# 4. Version bump verification -> 1.18.0
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_v118_version_reported_consistently() -> None:
    pyproject = tomllib.loads(
        (Path(__file__).resolve().parent.parent / "pyproject.toml").read_text(
            encoding="utf-8"
        )
    )
    assert pyproject["project"]["version"] == "1.22.0"
    assert PLATFORM_VERSION == "1.22.0"

    card = build_harness_card([], tool_manifest_hash="sha256:test")
    assert card.platform_version == "1.22.0"

    app = create_app(auth_secret=AUTH_SECRET)
    assert app.version == "1.22.0"
    token = mint_auth_token(
        secret=AUTH_SECRET,
        workspace_id=WS_A,
        actor_id="viewer-v118",
        roles=("viewer",),
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        hz = await client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["version"] == "1.22.0"

        tnr_status = await client.get(
            "/api/v1/remediation/tnr/status",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert tnr_status.status_code == 200
        assert tnr_status.json()["version"] == "1.22.0"
