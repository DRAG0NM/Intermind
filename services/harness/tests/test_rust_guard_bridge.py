"""Unit and live integration tests for RustGuardBridgeClient (HTTP/UDS JSON bridge)."""

from __future__ import annotations

import json
import os

import httpx
import pytest

from app.gateway.public import (
    RustGuardBridgeClient,
    parse_guard_http_addr,
)


def test_parse_guard_http_addr_variants() -> None:
    http_addr = parse_guard_http_addr("http://127.0.0.1:50052")
    assert http_addr.base_url == "http://127.0.0.1:50052"
    assert http_addr.uds_path is None

    https_addr = parse_guard_http_addr("https://guard.internal:8443/prefix/")
    assert https_addr.base_url == "https://guard.internal:8443/prefix"
    assert https_addr.uds_path is None

    tcp_addr = parse_guard_http_addr("tcp://127.0.0.1:50052")
    assert tcp_addr.base_url == "http://127.0.0.1:50052"
    assert tcp_addr.uds_path is None

    bare_addr = parse_guard_http_addr("127.0.0.1:50052")
    assert bare_addr.base_url == "http://127.0.0.1:50052"
    assert bare_addr.uds_path is None

    uds_addr = parse_guard_http_addr("unix:///tmp/intermind-guard.sock")
    assert uds_addr.base_url == "http://intermind-guard"
    assert uds_addr.uds_path == "/tmp/intermind-guard.sock"

    for bad in ("", "   ", "unix://", "ftp://127.0.0.1:50052", "no-port", "tcp://no-port"):
        with pytest.raises(ValueError):
            parse_guard_http_addr(bad)


def test_uds_client_builds_async_uds_transport() -> None:
    client = RustGuardBridgeClient("unix:///tmp/intermind-guard.sock", workspace_id="ws_uds")
    assert client.uds_path == "/tmp/intermind-guard.sock"
    assert client.base_url == "http://intermind-guard"


@pytest.mark.asyncio
async def test_mock_transport_all_four_endpoints() -> None:
    seen: list[tuple[str, str, dict[str, object]]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")) if request.content else {}
        seen.append((request.method, request.url.path, body))

        if request.url.path == "/healthz":
            return httpx.Response(200, json={"status": "ok"})

        if request.url.path == "/v1/guard/shell":
            if "$(id)" in str(body.get("command")):
                return httpx.Response(
                    200,
                    json={
                        "allowed": False,
                        "reason": "SHELL_ARITH_CMD_SUBST: command substitution forbidden",
                        "violations": [
                            {
                                "rule_id": "SHELL_ARITH_CMD_SUBST",
                                "message": "command substitution forbidden",
                                "token": "$(id)",
                            }
                        ],
                        "detected_binaries": [],
                    },
                )
            return httpx.Response(
                200,
                json={"allowed": True, "detected_binaries": ["ps", "grep"]},
            )

        if request.url.path == "/v1/guard/sql":
            if "pg_read_file" in str(body.get("sql")):
                return httpx.Response(
                    200,
                    json={
                        "allowed": False,
                        "violations": [
                            {
                                "rule_id": "SQL_FORBIDDEN_FUNCTION",
                                "message": "dangerous side-effect function",
                                "token": "pg_read_file",
                            }
                        ],
                        "normalized_sql": "",
                        "limit_enforced": False,
                    },
                )
            return httpx.Response(
                200,
                json={
                    "allowed": True,
                    "normalized_sql": "SELECT id FROM orders LIMIT 500",
                    "limit_enforced": True,
                },
            )

        if request.url.path == "/v1/guard/redact":
            return httpx.Response(
                200,
                json={
                    "redacted_text": '{"secret":"<SECRET:0123456789abcdef>"}',
                    "contains_secrets": True,
                    "entries": [
                        {"placeholder": "<SECRET:0123456789abcdef>", "category": "policy_pattern"}
                    ],
                },
            )

        if request.url.path == "/v1/guard/biscuit/verify":
            if body.get("operation") == "write":
                return httpx.Response(
                    200,
                    json={
                        "valid": False,
                        "reason": "operation write attenuated away",
                        "error_code": "IM_AUTH_BISCUIT_INVALID",
                        "attenuation_depth": 1,
                    },
                )
            return httpx.Response(
                200,
                json={
                    "valid": True,
                    "reason": "authorized",
                    "error_code": "",
                    "attenuation_depth": 1,
                },
            )

        return httpx.Response(404, json={"error": "not found"})

    async with RustGuardBridgeClient(
        "http://127.0.0.1:50052",
        workspace_id="ws_prod_01",
        transport=httpx.MockTransport(_handler),
    ) as guard:
        assert await guard.healthz() is True

        shell_deny = await guard.check_shell("((x = $(id)))")
        assert shell_deny.allowed is False
        assert shell_deny.violations[0].rule_id == "SHELL_ARITH_CMD_SUBST"
        assert "SHELL_ARITH_CMD_SUBST" in shell_deny.reason

        shell_ok = await guard.check_shell("ps aux 2>/dev/null | grep nginx")
        assert shell_ok.allowed is True
        assert shell_ok.detected_binaries == ("ps", "grep")

        sql_deny = await guard.check_sql("SELECT pg_read_file('/etc/passwd')", dialect="postgres")
        assert sql_deny.allowed is False
        assert sql_deny.violations[0].rule_id == "SQL_FORBIDDEN_FUNCTION"
        assert "SQL_FORBIDDEN_FUNCTION" in sql_deny.reason

        sql_ok = await guard.check_sql("SELECT id FROM orders", dialect="postgres")
        assert sql_ok.allowed is True
        assert sql_ok.limit_enforced is True
        assert sql_ok.normalized_sql == "SELECT id FROM orders LIMIT 500"

        redacted = await guard.redact('{"secret":"hunter2"}')
        assert redacted.failed_closed is False
        assert redacted.contains_secrets is True
        assert "hunter2" not in redacted.redacted_text
        assert "<SECRET:" in redacted.redacted_text
        assert len(redacted.entries) == 1

        biscuit_ok = await guard.verify_biscuit(
            "tok_b64",
            resource_urn="urn:k8s:prod:checkout/pod/api-0",
            operation="read",
        )
        assert biscuit_ok.valid is True
        assert biscuit_ok.attenuation_depth == 1

        biscuit_deny = await guard.verify_biscuit(
            "tok_b64",
            resource_urn="urn:k8s:prod:checkout/pod/api-0",
            operation="write",
        )
        assert biscuit_deny.valid is False
        assert biscuit_deny.error_code == "IM_AUTH_BISCUIT_INVALID"

    paths = [p for _, p, _ in seen]
    assert paths == [
        "/healthz",
        "/v1/guard/shell",
        "/v1/guard/shell",
        "/v1/guard/sql",
        "/v1/guard/sql",
        "/v1/guard/redact",
        "/v1/guard/biscuit/verify",
        "/v1/guard/biscuit/verify",
    ]
    assert seen[1][2]["workspace_id"] == "ws_prod_01"
    assert seen[3][2]["readonly_only"] is True
    assert seen[6][2]["workspace_id"] == "ws_prod_01"


@pytest.mark.asyncio
async def test_fail_closed_on_http_errors_timeouts_and_malformed_payloads() -> None:
    # 1. Non-2xx HTTP responses must fail closed on all 4 endpoints.
    def _http_500(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"error": "guard overloaded"})

    async with RustGuardBridgeClient(
        "http://127.0.0.1:50052",
        transport=httpx.MockTransport(_http_500),
    ) as guard:
        assert await guard.healthz() is False

        sh = await guard.check_shell("ps aux")
        assert sh.allowed is False
        assert sh.error is not None and "HTTP 503" in sh.error

        sq = await guard.check_sql("SELECT 1")
        assert sq.allowed is False
        assert sq.error is not None and "HTTP 503" in sq.error

        rd = await guard.redact('{"secret":"hunter2"}')
        assert rd.failed_closed is True
        assert rd.contains_secrets is True
        assert rd.redacted_text == ""
        assert "hunter2" not in rd.redacted_text

        bi = await guard.verify_biscuit(
            "tok_b64",
            resource_urn="urn:k8s:prod:checkout/pod/a",
            operation="read",
        )
        assert bi.valid is False
        assert bi.error_code == "IM_AUTH_BISCUIT_INVALID"

    # 2. Transport connect errors must fail closed.
    def _conn_error(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=req)

    async with RustGuardBridgeClient(
        "http://127.0.0.1:50052",
        transport=httpx.MockTransport(_conn_error),
    ) as guard:
        assert await guard.healthz() is False
        assert (await guard.check_shell("ps aux")).allowed is False
        assert (await guard.check_sql("SELECT 1")).allowed is False
        rd = await guard.redact("password=topsecret")
        assert rd.failed_closed is True and rd.redacted_text == ""
        assert (
            await guard.verify_biscuit("tok", resource_urn="urn:a:b:c", operation="read")
        ).valid is False

    # 3. Timeouts must fail closed.
    def _timeout(req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=req)

    async with RustGuardBridgeClient(
        "http://127.0.0.1:50052",
        transport=httpx.MockTransport(_timeout),
    ) as guard:
        assert (await guard.check_shell("ps aux")).allowed is False
        assert (await guard.check_sql("SELECT 1")).allowed is False
        assert (await guard.redact("password=topsecret")).failed_closed is True
        assert (
            await guard.verify_biscuit("tok", resource_urn="urn:a:b:c", operation="read")
        ).valid is False

    # 4. Malformed / incomplete 200 payloads must fail closed.
    def _bad_json(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="not-json")

    async with RustGuardBridgeClient(
        "http://127.0.0.1:50052",
        transport=httpx.MockTransport(_bad_json),
    ) as guard:
        assert (await guard.check_shell("ps aux")).allowed is False
        assert (await guard.check_sql("SELECT 1")).allowed is False
        assert (await guard.redact("password=topsecret")).failed_closed is True
        assert (
            await guard.verify_biscuit("tok", resource_urn="urn:a:b:c", operation="read")
        ).valid is False

    def _missing_bool_fields(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"allowed": "yes", "valid": 1, "redacted_text": None})

    async with RustGuardBridgeClient(
        "http://127.0.0.1:50052",
        transport=httpx.MockTransport(_missing_bool_fields),
    ) as guard:
        assert (await guard.check_shell("ps aux")).allowed is False
        assert (await guard.check_sql("SELECT 1")).allowed is False
        assert (await guard.redact("password=topsecret")).failed_closed is True
        assert (
            await guard.verify_biscuit("tok", resource_urn="urn:a:b:c", operation="read")
        ).valid is False


@pytest.mark.skipif(
    not os.getenv("INTERMIND_GUARD_HTTP_ADDR"),
    reason="INTERMIND_GUARD_HTTP_ADDR not set; skipping live Rust guard-server red-team tests",
)
@pytest.mark.asyncio
async def test_live_rust_guard_server_redteam() -> None:
    addr = os.environ["INTERMIND_GUARD_HTTP_ADDR"]
    async with RustGuardBridgeClient(addr, workspace_id="ws_redteam_live") as guard:
        assert await guard.healthz() is True

        # 1. Arithmetic command substitution MUST be blocked by Rust shell AST guard.
        shell_blocked = await guard.check_shell("((x = $(id)))")
        assert shell_blocked.allowed is False
        assert shell_blocked.error is None
        assert shell_blocked.reason

        # Safe diagnostic pipeline remains allowed.
        shell_ok = await guard.check_shell("ps aux 2>/dev/null | grep nginx")
        assert shell_ok.allowed is True

        # 2. Dangerous PostgreSQL side-effect function MUST be blocked by Rust SQL AST guard.
        sql_blocked = await guard.check_sql(
            "SELECT pg_read_file('/etc/passwd')",
            dialect="postgres",
            readonly_only=True,
        )
        assert sql_blocked.allowed is False
        assert sql_blocked.error is None
        assert sql_blocked.reason

        # Safe SELECT remains allowed with LIMIT enforced.
        sql_ok = await guard.check_sql("SELECT id FROM orders", dialect="postgres")
        assert sql_ok.allowed is True
        assert sql_ok.limit_enforced is True

        # 3. Secret JSON payload MUST be redacted with HMAC placeholder by Rust redactor.
        redact_res = await guard.redact('{"secret":"hunter2"}')
        assert redact_res.failed_closed is False
        assert redact_res.error is None
        assert redact_res.contains_secrets is True
        assert "hunter2" not in redact_res.redacted_text
        assert "<SECRET:" in redact_res.redacted_text
