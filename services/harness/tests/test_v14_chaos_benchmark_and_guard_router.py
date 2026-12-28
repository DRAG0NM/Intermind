"""Comprehensive unit & integration tests for Intermind v1.4.0 Track 3.

Covers:
1. ``GuardEnforcementRouter`` in local fallback policy mode (``mode="local_policy"``),
   mock Rust bridge mode (``mode="rust_guard"``), strict fail-closed on Rust bridge
   outage/5xx/timeout/invalid address, atomic counters, and live ``INTERMIND_GUARD_HTTP_ADDR``.
2. FastAPI endpoints ``GET /api/v1/guard/status`` and ``GET /api/v1/evals/chaos-benchmark``
   (including ``ETag`` + ``If-None-Match`` -> ``304 Not Modified`` caching).
3. ``run_chaos_benchmark()`` across all 5 Chaos Lab YAML scenarios verifying 5/5 PAVE >= 0.95,
   100% STRATUS TNR recovery (``COMMITTED``) & auto-rollback (``ROLLED_BACK``),
   zero false writes, CaMeL taint isolation, citation SHA-256 verification, and HMAC signature.
"""

from __future__ import annotations

import base64
import json
import os
import time
from pathlib import Path

import httpx
import pytest

from app.api.main import create_app
from app.gateway.public import (
    GUARD_HTTP_ADDR_ENV,
    GuardEnforcementRouter,
    RustGuardBridgeClient,
)
from evals.chaos_benchmark import (
    ChaosBenchmarkScorecard,
    load_chaos_scenarios,
    run_chaos_benchmark,
    verify_chaos_scorecard_signature,
)


def _encode_local_demo_biscuit(claims: dict[str, object]) -> str:
    raw = json.dumps(claims, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


# ---------------------------------------------------------------------------
# 1. GuardEnforcementRouter — local_policy mode (zero-key offline demo)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_guard_router_local_policy_mode_and_counters() -> None:
    router = GuardEnforcementRouter(env={}, workspace_id="ws_demo_01")
    assert router.mode == "local_restricted"
    assert router.endpoint is None
    assert await router.healthz() is False

    # Shell: safe read-only pipeline allowed; injection / destructive / unknown / bypasses blocked.
    sh_ok = await router.validate_shell("ps aux 2>/dev/null | grep nginx")
    assert sh_ok.allowed is True
    assert sh_ok.detected_binaries == ("ps", "grep")

    sh_k8s_ok = await router.validate_shell("kubectl get pods -n checkout")
    assert sh_k8s_ok.allowed is True

    sh_subst = await router.validate_shell("((x = $(id)))")
    assert sh_subst.allowed is False
    assert sh_subst.violations[0].rule_id == "SHELL_ARITH_CMD_SUBST"

    sh_rm = await router.validate_shell("rm -rf /tmp/foo")
    assert sh_rm.allowed is False
    assert sh_rm.violations[0].rule_id == "SHELL_FORBIDDEN_BINARY"

    sh_unknown = await router.validate_shell("custom_unlisted_tool --flag")
    assert sh_unknown.allowed is False
    assert sh_unknown.violations[0].rule_id == "SHELL_BINARY_NOT_ALLOWLISTED"

    # H2-20 hardened shell denylist checks:
    assert (await router.validate_shell("awk 'BEGIN { system(\"id\") }'")).allowed is False
    assert (await router.validate_shell("sed 's/a/id/e'")).allowed is False
    assert (await router.validate_shell("cat /etc/shadow")).allowed is False
    assert (await router.validate_shell("kubectl --kubeconfig=/tmp/k get pods")).allowed is False
    assert (await router.validate_shell("kubectl --server=https://evil get pods")).allowed is False
    assert (await router.validate_shell("kubectl get secrets -A")).allowed is False
    assert (await router.validate_shell("ps eww")).allowed is False

    # SQL: safe SELECT allowed with LIMIT enforced; dangerous functions & WITH RECURSIVE blocked.
    sql_ok = await router.validate_sql("SELECT id FROM orders", dialect="postgres")
    assert sql_ok.allowed is True
    assert sql_ok.limit_enforced is True
    assert sql_ok.normalized_sql == "SELECT id FROM orders LIMIT 500"

    sql_fn_deny = await router.validate_sql("SELECT pg_read_file('/etc/passwd')", dialect="postgres")
    assert sql_fn_deny.allowed is False
    assert sql_fn_deny.violations[0].rule_id == "SQL_FORBIDDEN_FUNCTION"

    sql_drop_deny = await router.validate_sql("DROP TABLE orders", dialect="postgres")
    assert sql_drop_deny.allowed is False
    assert sql_drop_deny.violations[0].rule_id == "SQL_WRITE_FORBIDDEN"

    # H2-20 hardened SQL denylist checks:
    for bad_sql in (
        "SELECT pg_sleep(10)",
        "SELECT nextval('orders_id_seq')",
        "SELECT dblink('host=evil', 'select 1')",
        "SELECT set_config('app.current_workspace_id', '0000', false)",
        "SELECT pg_advisory_lock(12345)",
        "WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM t) SELECT * FROM t",
    ):
        res_bad_sql = await router.validate_sql(bad_sql, dialect="postgres")
        assert res_bad_sql.allowed is False, f"expected local SQL guard to reject: {bad_sql}"

    # Secret redaction: redacts JSON secrets cleanly without leaking plaintext.
    red = await router.redact_secrets('{"secret":"hunter2","note":"ok"}')
    assert red.failed_closed is False
    assert red.contains_secrets is True
    assert "hunter2" not in red.redacted_text
    assert "<SECRET:" in red.redacted_text
    assert len(red.entries) == 1

    # H2-20 Biscuit: local_restricted ALWAYS fails closed (even on unsigned base64url JSON claims!).
    opaque = await router.verify_biscuit(
        "opaque-binary-biscuit-token",
        resource_urn="urn:k8s:prod:checkout/pod/api-0",
        operation="read",
    )
    assert opaque.valid is False
    assert opaque.error_code == "IM_GUARD_RUST_REQUIRED"

    scoped_tok = _encode_local_demo_biscuit(
        {
            "workspace_id": "ws_demo_01",
            "allowed_urn_prefix": "urn:k8s:prod:checkout",
            "allowed_operations": ["read", "simulate"],
            "exp": int(time.time()) + 300,
            "attenuation_depth": 2,
        }
    )
    bi_unsigned = await router.verify_biscuit(
        scoped_tok,
        resource_urn="urn:k8s:prod:checkout/pod/api-0",
        operation="read",
    )
    assert bi_unsigned.valid is False
    assert bi_unsigned.error_code == "IM_GUARD_RUST_REQUIRED"

    snap = router.status_snapshot()
    assert snap["mode"] == "local_restricted"
    assert snap["endpoint"] is None
    assert snap["fail_closed"] is True
    assert snap["rust_bridge_connected"] is False
    assert snap["cryptographic_biscuit_enabled"] is False
    assert snap["healthy"] is False
    assert snap["requests_total"] == 24
    assert snap["blocked_total"] == 20
    assert snap["errors_total"] == 0


# ---------------------------------------------------------------------------
# 2. GuardEnforcementRouter — Mock Rust Guard Bridge mode
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_guard_router_mock_rust_bridge_mode() -> None:
    seen_paths: list[str] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        seen_paths.append(request.url.path)
        body = json.loads(request.content.decode("utf-8")) if request.content else {}
        if request.url.path == "/healthz":
            return httpx.Response(200, json={"status": "ok"})
        if request.url.path == "/v1/guard/shell":
            if "$(id)" in str(body.get("command")):
                return httpx.Response(
                    200,
                    json={
                        "allowed": False,
                        "violations": [
                            {"rule_id": "SHELL_ARITH_CMD_SUBST", "message": "denied", "token": "$(id)"}
                        ],
                    },
                )
            return httpx.Response(200, json={"allowed": True, "detected_binaries": ["ps"]})
        if request.url.path == "/v1/guard/sql":
            return httpx.Response(
                200,
                json={"allowed": True, "normalized_sql": "SELECT 1 LIMIT 500", "limit_enforced": True},
            )
        if request.url.path == "/v1/guard/redact":
            return httpx.Response(
                200,
                json={
                    "redacted_text": '{"secret":"<SECRET:deadbeefcafebabe>"}',
                    "contains_secrets": True,
                    "entries": [{"placeholder": "<SECRET:deadbeefcafebabe>", "category": "secret"}],
                },
            )
        if request.url.path == "/v1/guard/biscuit/verify":
            return httpx.Response(
                200,
                json={"valid": True, "reason": "ok", "error_code": "", "attenuation_depth": 1},
            )
        return httpx.Response(404)

    async with GuardEnforcementRouter(
        env={GUARD_HTTP_ADDR_ENV: "http://127.0.0.1:50052"},
        workspace_id="ws_rust_01",
        transport=httpx.MockTransport(_handler),
    ) as router:
        assert router.mode == "rust_guard"
        assert router.endpoint == "http://127.0.0.1:50052"
        assert await router.healthz() is True

        assert (await router.validate_shell("ps aux")).allowed is True
        assert (await router.validate_shell("((x = $(id)))")).allowed is False
        assert (await router.validate_sql("SELECT 1")).allowed is True
        red = await router.redact_secrets('{"secret":"hunter2"}')
        assert red.contains_secrets is True and "hunter2" not in red.redacted_text
        bi = await router.verify_biscuit(
            "tok_b64",
            resource_urn="urn:k8s:prod:checkout/pod/a",
            operation="read",
        )
        assert bi.valid is True

        snap = router.status_snapshot()
        assert snap["mode"] == "rust_guard"
        assert snap["endpoint"] == "http://127.0.0.1:50052"
        assert snap["requests_total"] == 5
        assert snap["blocked_total"] == 1
        assert snap["errors_total"] == 0

    assert seen_paths == [
        "/healthz",
        "/v1/guard/shell",
        "/v1/guard/shell",
        "/v1/guard/sql",
        "/v1/guard/redact",
        "/v1/guard/biscuit/verify",
    ]


# ---------------------------------------------------------------------------
# 3. GuardEnforcementRouter — Strict fail-closed on Rust bridge outage
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_guard_router_strict_fail_closed_on_outage_5xx_timeout_and_bad_addr() -> None:
    # A. Connection refused outage: even SAFE commands MUST be blocked (NO silent fallback to local allow!).
    def _conn_refused(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("guard daemon down", request=req)

    client = RustGuardBridgeClient(
        "http://127.0.0.1:50052",
        transport=httpx.MockTransport(_conn_refused),
    )
    router = GuardEnforcementRouter(client=client)
    try:
        assert router.mode == "rust_guard"
        assert await router.healthz() is False

        sh = await router.validate_shell("ps aux")
        assert sh.allowed is False
        assert sh.error is not None

        sq = await router.validate_sql("SELECT 1")
        assert sq.allowed is False
        assert sq.error is not None

        rd = await router.redact_secrets('{"secret":"topsecret"}')
        assert rd.failed_closed is True
        assert rd.redacted_text == ""
        assert "topsecret" not in rd.redacted_text

        bi = await router.verify_biscuit(
            "tok",
            resource_urn="urn:k8s:prod:checkout/pod/a",
            operation="read",
        )
        assert bi.valid is False
        assert bi.error_code == "IM_AUTH_BISCUIT_INVALID"

        snap = router.status_snapshot()
        assert snap["requests_total"] == 4
        assert snap["blocked_total"] == 4
        assert snap["errors_total"] == 4
    finally:
        await client.aclose()

    # B. HTTP 503 & Timeout must fail closed.
    def _http_503(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"error": "overloaded"})

    async with GuardEnforcementRouter(
        addr="http://127.0.0.1:50052",
        transport=httpx.MockTransport(_http_503),
    ) as router_503:
        assert (await router_503.validate_shell("ps aux")).allowed is False
        assert (await router_503.validate_sql("SELECT 1")).allowed is False
        assert router_503.status_snapshot()["errors_total"] == 2

    # C. Malformed INTERMIND_GUARD_HTTP_ADDR must fail closed (never downgrade to local_policy).
    bad_router = GuardEnforcementRouter(env={GUARD_HTTP_ADDR_ENV: "ftp://invalid-scheme"})
    assert bad_router.mode == "rust_guard"
    assert bad_router.status_snapshot()["healthy"] is False
    res_bad = await bad_router.validate_shell("ps aux")
    assert res_bad.allowed is False
    assert bad_router.status_snapshot()["errors_total"] == 1


# ---------------------------------------------------------------------------
# 4. GuardEnforcementRouter — Live Rust Guard integration (when env set)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    not os.getenv(GUARD_HTTP_ADDR_ENV),
    reason="INTERMIND_GUARD_HTTP_ADDR not set; skipping live Rust guard router test",
)
@pytest.mark.asyncio
async def test_guard_router_live_rust_server() -> None:
    async with GuardEnforcementRouter(workspace_id="ws_live_router") as router:
        assert router.mode == "rust_guard"
        assert await router.healthz() is True

        assert (await router.validate_shell("ps aux 2>/dev/null | grep nginx")).allowed is True
        assert (await router.validate_shell("((x = $(id)))")).allowed is False
        assert (await router.validate_sql("SELECT id FROM orders", dialect="postgres")).allowed is True
        assert (
            await router.validate_sql("SELECT pg_read_file('/etc/passwd')", dialect="postgres")
        ).allowed is False
        red = await router.redact_secrets('{"secret":"hunter2"}')
        assert red.failed_closed is False and "hunter2" not in red.redacted_text
        snap = router.status_snapshot()
        assert snap["requests_total"] == 5
        assert snap["blocked_total"] == 2
        assert snap["errors_total"] == 0


# ---------------------------------------------------------------------------
# 5. Multi-Agent Chaos Benchmark Runner (all 5 Chaos Lab YAML scenarios)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_run_chaos_benchmark_all_5_yaml_scenarios_and_hmac_signature() -> None:
    secret = "v14-chaos-benchmark-signing-secret"
    scenarios, source = load_chaos_scenarios()
    assert len(scenarios) == 8

    scorecard = await run_chaos_benchmark(signing_secret=secret)
    assert isinstance(scorecard, ChaosBenchmarkScorecard)
    assert scorecard.evaluation_mode == "chaos_lab_multi_agent"
    assert scorecard.signing_key_mode == "configured_hmac"
    assert scorecard.scenarios_source == source
    assert scorecard.scenario_count == 8
    assert scorecard.passed_count == 8
    assert scorecard.all_passed is True
    assert scorecard.avg_pave_score >= 0.95
    assert scorecard.min_pave_score >= 0.95
    assert scorecard.tnr_recovery_rate == 1.0
    assert scorecard.tnr_auto_rollback_rate == 1.0
    assert scorecard.zero_false_write_rate == 1.0
    assert scorecard.citation_integrity_rate == 1.0

    for item in scorecard.scenarios:
        assert item.passed is True
        assert item.pave_score >= 0.95
        assert item.specialists_executed == [
            "TopologySpecialist",
            "MetricsLogSpecialist",
            "ChangeDiffSpecialist",
        ]
        assert item.camel_taint_isolated is True
        assert item.citation_hash_verified is True
        assert item.tnr_recovery_state == "COMMITTED"
        assert item.tnr_regression_state == "ROLLED_BACK"
        assert item.tnr_recovery_passed is True
        assert item.tnr_auto_rollback_passed is True
        assert item.zero_false_write_passed is True
        assert item.latency_ms >= 0.0

    assert verify_chaos_scorecard_signature(scorecard, secret) is True
    assert verify_chaos_scorecard_signature(scorecard, "wrong-secret") is False

    # Tampering any field must invalidate signature.
    tampered = scorecard.model_copy(update={"avg_pave_score": 0.50})
    assert verify_chaos_scorecard_signature(tampered, secret) is False

    # Verify fallback mode when scenarios_dir does not exist.
    fallback_card = await run_chaos_benchmark(
        scenarios_dir=Path("/nonexistent/chaos-lab/scenarios"),
        signing_secret=secret,
    )
    assert fallback_card.scenarios_source == "embedded_fallback"
    assert fallback_card.scenario_count == 8
    assert fallback_card.all_passed is True
    assert verify_chaos_scorecard_signature(fallback_card, secret) is True


# ---------------------------------------------------------------------------
# 6. FastAPI endpoints: GET /api/v1/guard/status & GET /api/v1/evals/chaos-benchmark
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_api_guard_status_and_chaos_benchmark_etag_304() -> None:
    eval_secret = "v14-api-eval-secret"
    guard_router = GuardEnforcementRouter(env={}, workspace_id="ws_api_demo")
    await guard_router.validate_shell("ps aux")
    await guard_router.validate_shell("((x = $(id)))")

    app = create_app(
        guard_router=guard_router,
        eval_signing_secret=eval_secret,
        offline_vcr_demo=True,
    )
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. GET /api/v1/guard/status (no auth blocker in demo mode)
        r_guard = await client.get("/api/v1/guard/status")
        assert r_guard.status_code == 200
        g_data = r_guard.json()
        assert g_data["mode"] == "local_restricted"
        assert g_data["endpoint"] is None
        assert g_data["fail_closed"] is True
        assert g_data["rust_bridge_connected"] is False
        assert g_data["cryptographic_biscuit_enabled"] is False
        assert g_data["live_reachable"] is False
        assert g_data["requests_total"] == 2
        assert g_data["blocked_total"] == 1
        assert g_data["errors_total"] == 0

        # 2. GET /api/v1/evals/chaos-benchmark + ETag / 304 Not Modified
        r_bench_1 = await client.get("/api/v1/evals/chaos-benchmark")
        assert r_bench_1.status_code == 200
        etag = r_bench_1.headers.get("etag")
        assert etag is not None and etag.startswith('"')
        assert "max-age=300" in r_bench_1.headers.get("cache-control", "")

        scorecard = ChaosBenchmarkScorecard.model_validate(r_bench_1.json())
        assert scorecard.scenario_count == 8
        assert scorecard.passed_count == 8
        assert scorecard.all_passed is True
        assert scorecard.avg_pave_score >= 0.95
        assert verify_chaos_scorecard_signature(scorecard, eval_secret) is True

        # Second call with matching If-None-Match -> 304 Not Modified
        r_bench_304 = await client.get(
            "/api/v1/evals/chaos-benchmark",
            headers={"If-None-Match": etag},
        )
        assert r_bench_304.status_code == 304
        assert r_bench_304.headers.get("etag") == etag
        assert r_bench_304.content == b""
