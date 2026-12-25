"""Stdlib-only unit and HTTP roundtrip tests for the L2 FinOps Billing MCP plugin stub."""

from __future__ import annotations

import http.client
import json
import socket
import sys
import threading
import unittest
from pathlib import Path
from typing import Any

_PLUGIN_DIR = str(Path(__file__).resolve().parent)
if _PLUGIN_DIR not in sys.path:
    sys.path.insert(0, _PLUGIN_DIR)

import server  # noqa: E402


TEST_SECRET = "s" * 40


class ResolveAuthSecretTests(unittest.TestCase):
    def test_fails_closed_when_unset_and_not_ephemeral(self) -> None:
        with self.assertRaises(RuntimeError) as ctx:
            server.resolve_auth_secret(None, False)
        self.assertIn(server.AUTH_SECRET_ENV, str(ctx.exception))

        with self.assertRaises(RuntimeError):
            server.resolve_auth_secret("   ", False)

    def test_rejects_short_secret(self) -> None:
        with self.assertRaises(RuntimeError) as ctx:
            server.resolve_auth_secret("x" * (server.MIN_AUTH_SECRET_LENGTH - 1), False)
        self.assertIn(str(server.MIN_AUTH_SECRET_LENGTH), str(ctx.exception))

        with self.assertRaises(RuntimeError):
            server.resolve_auth_secret("short", True)

    def test_accepts_min_length_secret(self) -> None:
        exact = "a" * server.MIN_AUTH_SECRET_LENGTH
        secret, ephemeral = server.resolve_auth_secret(f"  {exact}  ", False)
        self.assertEqual(secret, exact)
        self.assertFalse(ephemeral)

    def test_generates_64_char_ephemeral_secret(self) -> None:
        secret, ephemeral = server.resolve_auth_secret(None, True)
        self.assertTrue(ephemeral)
        self.assertEqual(len(secret), 64)
        int(secret, 16)


class VerifyBearerHeaderTests(unittest.TestCase):
    def test_valid_token(self) -> None:
        self.assertTrue(server.verify_bearer_header(f"Bearer {TEST_SECRET}", TEST_SECRET))

    def test_case_insensitive_scheme(self) -> None:
        self.assertTrue(server.verify_bearer_header(f"bEaReR   {TEST_SECRET}", TEST_SECRET))

    def test_wrong_token(self) -> None:
        self.assertFalse(server.verify_bearer_header(f"Bearer {'w' * 40}", TEST_SECRET))

    def test_missing_or_malformed_scheme(self) -> None:
        self.assertFalse(server.verify_bearer_header(None, TEST_SECRET))
        self.assertFalse(server.verify_bearer_header("", TEST_SECRET))
        self.assertFalse(server.verify_bearer_header(TEST_SECRET, TEST_SECRET))
        self.assertFalse(server.verify_bearer_header(f"Basic {TEST_SECRET}", TEST_SECRET))
        self.assertFalse(server.verify_bearer_header("Bearer   ", TEST_SECRET))

    def test_empty_expected_secret(self) -> None:
        self.assertFalse(server.verify_bearer_header(f"Bearer {TEST_SECRET}", ""))


class HandleRpcTests(unittest.TestCase):
    def test_initialize(self) -> None:
        resp = server.handle_rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(resp["id"], 1)
        result = resp["result"]
        self.assertEqual(result["protocolVersion"], "2025-03-26")
        self.assertEqual(result["serverInfo"]["name"], server.PLUGIN_ID)
        self.assertEqual(result["serverInfo"]["version"], "1.25.0")
        self.assertTrue(result["simulated"])

    def test_tools_list(self) -> None:
        resp = server.handle_rpc({"jsonrpc": "2.0", "id": "list-1", "method": "tools/list"})
        self.assertEqual(resp["id"], "list-1")
        tools = resp["result"]["tools"]
        self.assertEqual(len(tools), 1)
        self.assertEqual(tools[0]["name"], server.TOOL_NAME)
        self.assertTrue(tools[0]["annotations"]["readOnlyHint"])

    def test_tools_call_usd_eur_cny_and_custom_scope(self) -> None:
        for currency, rate in (("USD", 1.0), ("EUR", 0.92), ("CNY", 7.20)):
            resp = server.handle_rpc(
                {
                    "jsonrpc": "2.0",
                    "id": f"call-{currency}",
                    "method": "tools/call",
                    "params": {
                        "name": server.TOOL_NAME,
                        "arguments": {
                            "period": "2026-08",
                            "workspace_id": "ws-prod_01",
                            "currency": currency.lower(),
                        },
                    },
                }
            )
            self.assertNotIn("error", resp)
            summary = resp["result"]["structuredContent"]
            self.assertEqual(summary["plugin_id"], server.PLUGIN_ID)
            self.assertEqual(summary["workspace_id"], "ws-prod_01")
            self.assertEqual(summary["period"], "2026-08")
            self.assertEqual(summary["currency"], currency)
            self.assertTrue(summary["read_only"])
            self.assertTrue(summary["simulated"])

            expected_items = [round(item["amount"] * rate, 2) for item in server._BASE_COSTS_USD]
            actual_items = [item["amount"] for item in summary["line_items"]]
            self.assertEqual(actual_items, expected_items)
            self.assertEqual(summary["total_cost"], round(sum(expected_items), 2))
            self.assertEqual(json.loads(resp["result"]["content"][0]["text"]), summary)

    def test_unknown_tool(self) -> None:
        resp = server.handle_rpc(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "finops.nonexistent"},
            }
        )
        self.assertEqual(resp["error"]["code"], -32601)

    def test_unknown_method(self) -> None:
        resp = server.handle_rpc({"jsonrpc": "2.0", "id": 3, "method": "resources/list"})
        self.assertEqual(resp["error"]["code"], -32601)

    def test_invalid_jsonrpc_version(self) -> None:
        resp = server.handle_rpc({"jsonrpc": "1.0", "id": 4, "method": "tools/list"})
        self.assertEqual(resp["error"]["code"], -32600)

    def test_bool_request_id_rejected(self) -> None:
        for bad_id in (True, False, [1], {"a": 1}, 1.5):
            resp = server.handle_rpc({"jsonrpc": "2.0", "id": bad_id, "method": "tools/list"})
            self.assertIsNone(resp["id"])
            self.assertEqual(resp["error"]["code"], -32600)

    def test_non_dict_params_and_arguments_rejected(self) -> None:
        resp = server.handle_rpc(
            {"jsonrpc": "2.0", "id": 5, "method": "tools/list", "params": ["bad"]}
        )
        self.assertEqual(resp["error"]["code"], -32602)

        resp = server.handle_rpc(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": server.TOOL_NAME, "arguments": "bad"},
            }
        )
        self.assertEqual(resp["error"]["code"], -32602)

    def test_invalid_arguments_rejected(self) -> None:
        bad_args_cases = [
            {"period": "2026-13"},
            {"period": "2026-00"},
            {"period": 202612},
            {"workspace_id": "bad/id"},
            {"workspace_id": "a" * 65},
            {"workspace_id": 123},
            {"currency": "GBP"},
            {"currency": 42},
            {"unexpected": "value"},
        ]
        for bad_args in bad_args_cases:
            with self.subTest(bad_args=bad_args):
                resp = server.handle_rpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 7,
                        "method": "tools/call",
                        "params": {"name": server.TOOL_NAME, "arguments": bad_args},
                    }
                )
                self.assertEqual(resp["error"]["code"], -32602)


class LiveServerHTTPTests(unittest.TestCase):
    def setUp(self) -> None:
        self.httpd = server.create_server("127.0.0.1", 0, TEST_SECRET)
        self.host, self.port = self.httpd.server_address
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)

    def _raw_http_request(self, raw_request: bytes) -> tuple[int, dict[str, str], dict[str, Any]]:
        with socket.create_connection((self.host, self.port), timeout=5) as sock:
            sock.sendall(raw_request)
            sock.shutdown(socket.SHUT_WR)
            chunks: list[bytes] = []
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
        raw_response = b"".join(chunks)
        head, body = raw_response.split(b"\r\n\r\n", 1)
        lines = head.decode("iso-8859-1").split("\r\n")
        status = int(lines[0].split(" ", 2)[1])
        headers: dict[str, str] = {}
        for line in lines[1:]:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
        return status, headers, json.loads(body.decode("utf-8"))

    def _post_json(
        self,
        path: str,
        payload: dict[str, Any],
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, http.client.HTTPMessage, dict[str, Any]]:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=5)
        try:
            headers = {
                "Content-Type": "application/json",
                "Authorization": f"Bearer {TEST_SECRET}",
            }
            if extra_headers:
                headers.update(extra_headers)
            conn.request("POST", path, body=json.dumps(payload).encode("utf-8"), headers=headers)
            resp = conn.getresponse()
            body = json.loads(resp.read().decode("utf-8"))
            return resp.status, resp.headers, body
        finally:
            conn.close()

    def test_healthz_headers_and_version(self) -> None:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=5)
        try:
            conn.request("GET", "/healthz")
            resp = conn.getresponse()
            body = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(resp.status, 200)
            self.assertEqual(body["version"], "1.25.0")
            self.assertEqual(body["status"], "ok")
            self.assertEqual(body["plugin"], server.PLUGIN_ID)
            self.assertEqual(resp.getheader("Cache-Control"), "no-store")
            self.assertEqual(resp.getheader("X-Content-Type-Options"), "nosniff")
        finally:
            conn.close()

    def test_unknown_routes_return_404(self) -> None:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=5)
        try:
            conn.request("GET", "/unknown")
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 404)
        finally:
            conn.close()

        status, _, _ = self._post_json("/unknown", {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(status, 404)

    def test_auth_required_and_wrong_token_rejected(self) -> None:
        req = (
            f"POST /mcp HTTP/1.1\r\n"
            f"Host: {self.host}:{self.port}\r\n"
            f"Content-Length: 2\r\n"
            f"\r\n"
            f"{{}}"
        ).encode("utf-8")
        status, _, body = self._raw_http_request(req)
        self.assertEqual(status, 401)
        self.assertEqual(body["error"]["code"], -32001)

        status, _, body = self._post_json(
            "/mcp",
            {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
            extra_headers={"Authorization": f"Bearer {'z' * 40}"},
        )
        self.assertEqual(status, 401)
        self.assertEqual(body["error"]["code"], -32001)

    def test_cross_origin_forbidden(self) -> None:
        status, _, body = self._post_json(
            "/mcp",
            {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
            extra_headers={"Origin": "https://evil.example"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(body["error"]["code"], -32003)

    def test_content_length_validation(self) -> None:
        missing_cl = (
            f"POST /mcp HTTP/1.1\r\n"
            f"Host: {self.host}:{self.port}\r\n"
            f"Authorization: Bearer {TEST_SECRET}\r\n"
            f"\r\n"
        ).encode("utf-8")
        status, _, body = self._raw_http_request(missing_cl)
        self.assertEqual(status, 400)
        self.assertEqual(body["error"]["code"], -32600)

        for bad_cl in ("abc", "-5"):
            raw = (
                f"POST /mcp HTTP/1.1\r\n"
                f"Host: {self.host}:{self.port}\r\n"
                f"Authorization: Bearer {TEST_SECRET}\r\n"
                f"Content-Length: {bad_cl}\r\n"
                f"\r\n"
            ).encode("utf-8")
            with self.subTest(bad_cl=bad_cl):
                status, _, body = self._raw_http_request(raw)
                self.assertEqual(status, 400)
                self.assertEqual(body["error"]["code"], -32600)

        too_large = (
            f"POST /mcp HTTP/1.1\r\n"
            f"Host: {self.host}:{self.port}\r\n"
            f"Authorization: Bearer {TEST_SECRET}\r\n"
            f"Content-Length: {server.MAX_BODY_BYTES + 1}\r\n"
            f"\r\n"
        ).encode("utf-8")
        status, _, body = self._raw_http_request(too_large)
        self.assertEqual(status, 413)
        self.assertEqual(body["error"]["code"], -32600)

        truncated = (
            f"POST /mcp HTTP/1.1\r\n"
            f"Host: {self.host}:{self.port}\r\n"
            f"Authorization: Bearer {TEST_SECRET}\r\n"
            f"Content-Length: 100\r\n"
            f"\r\n"
            f"12345"
        ).encode("utf-8")
        status, _, body = self._raw_http_request(truncated)
        self.assertEqual(status, 400)
        self.assertEqual(body["error"]["code"], -32600)

    def test_valid_mcp_roundtrips(self) -> None:
        status, headers, init_body = self._post_json(
            "/mcp",
            {"jsonrpc": "2.0", "id": 10, "method": "initialize"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(init_body["result"]["serverInfo"]["version"], "1.25.0")

        status, _, list_body = self._post_json(
            "/mcp",
            {"jsonrpc": "2.0", "id": 11, "method": "tools/list"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(list_body["result"]["tools"][0]["name"], server.TOOL_NAME)

        status, _, call_body = self._post_json(
            "/mcp",
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": server.TOOL_NAME,
                    "arguments": {
                        "period": "2026-12",
                        "workspace_id": "acme-ops",
                        "currency": "USD",
                    },
                },
            },
        )
        self.assertEqual(status, 200)
        summary = call_body["result"]["structuredContent"]
        self.assertEqual(summary["workspace_id"], "acme-ops")
        self.assertEqual(summary["period"], "2026-12")
        self.assertEqual(summary["currency"], "USD")
        self.assertEqual(summary["total_cost"], 27016.5)
        self.assertEqual(len(summary["line_items"]), 4)
        self.assertTrue(summary["read_only"])
        self.assertTrue(summary["simulated"])


if __name__ == "__main__":
    unittest.main()
