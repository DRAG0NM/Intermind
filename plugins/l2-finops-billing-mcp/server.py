#!/usr/bin/env python3
"""Stdlib-only HTTP/JSON-RPC 2.0 MCP development stub server for the L2 FinOps billing plugin.

Security notes:
- Requires Authorization: Bearer <token> verified against INTERMIND_PLUGIN_AUTH_SECRET
  (or --dev-ephemeral-secret for local development). Fails closed if unset.
- In production, terminate mTLS / SPIFFE authentication at a reverse proxy in front of this server.
- All cost numbers returned by this stub are simulated.
"""

from __future__ import annotations

import argparse
import hmac
import json
import os
import re
import secrets
import sys
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

PLUGIN_ID = "l2-finops-billing-mcp"
PLUGIN_VERSION = "1.25.0"
TOOL_NAME = "finops.cloud_cost_summary"
AUTH_SECRET_ENV = "INTERMIND_PLUGIN_AUTH_SECRET"
MIN_AUTH_SECRET_LENGTH = 32
MAX_BODY_BYTES = 64 * 1024  # 64 KiB
SOCKET_TIMEOUT_SECONDS = 10

_PERIOD_RE = re.compile(r"^\d{4}-(0[1-9]|1[0-2])$")
_WORKSPACE_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
_ALLOWED_ARG_KEYS = frozenset({"period", "workspace_id", "currency"})

TOOL_DEFINITION = {
    "name": TOOL_NAME,
    "description": "Returns a simulated read-only cloud cost summary grouped by service and region.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "period": {
                "type": "string",
                "pattern": r"^\d{4}-(0[1-9]|1[0-2])$",
                "description": "Billing period in YYYY-MM format.",
                "default": "2026-12",
            },
            "workspace_id": {
                "type": "string",
                "pattern": r"^[a-zA-Z0-9_-]{1,64}$",
                "description": "Optional workspace identifier for scoping the summary.",
            },
            "currency": {
                "type": "string",
                "enum": ["USD", "EUR", "CNY"],
                "default": "USD",
            },
        },
        "additionalProperties": False,
    },
    "annotations": {
        "readOnlyHint": True,
        "destructiveHint": False,
    },
}

_CURRENCY_RATES = {
    "USD": 1.0,
    "EUR": 0.92,
    "CNY": 7.20,
}

_BASE_COSTS_USD = [
    {"service": "kubernetes-compute", "region": "us-east-1", "amount": 18420.50},
    {"service": "managed-postgres", "region": "us-east-1", "amount": 6190.00},
    {"service": "object-storage", "region": "eu-west-1", "amount": 1485.25},
    {"service": "network-egress", "region": "us-east-1", "amount": 920.75},
]


def resolve_auth_secret(env_secret: str | None, dev_ephemeral: bool) -> tuple[str, bool]:
    secret = (env_secret or "").strip()
    if secret:
        if len(secret) < MIN_AUTH_SECRET_LENGTH:
            raise RuntimeError(
                f"{AUTH_SECRET_ENV} must be at least {MIN_AUTH_SECRET_LENGTH} characters"
            )
        return secret, False
    if dev_ephemeral:
        return secrets.token_hex(32), True
    raise RuntimeError(
        f"{AUTH_SECRET_ENV} is required unless --dev-ephemeral-secret is explicitly passed"
    )


def verify_bearer_header(header_value: str | None, expected_secret: str) -> bool:
    if not header_value or not expected_secret:
        return False
    parts = header_value.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return False
    token = parts[1].strip()
    if not token:
        return False
    return hmac.compare_digest(token.encode("utf-8"), expected_secret.encode("utf-8"))


def build_cost_summary(args: dict[str, Any]) -> dict[str, Any]:
    unknown_keys = set(args.keys()) - _ALLOWED_ARG_KEYS
    if unknown_keys:
        raise ValueError(f"unknown argument(s): {', '.join(sorted(unknown_keys))}")

    raw_period = args.get("period", "2026-12")
    if not isinstance(raw_period, str) or not _PERIOD_RE.fullmatch(raw_period):
        raise ValueError("period must match YYYY-MM (01-12)")
    period = raw_period

    raw_workspace = args.get("workspace_id", "default")
    if not isinstance(raw_workspace, str) or not _WORKSPACE_ID_RE.fullmatch(raw_workspace):
        raise ValueError("workspace_id must match ^[a-zA-Z0-9_-]{1,64}$")
    workspace_id = raw_workspace

    raw_currency = args.get("currency", "USD")
    if not isinstance(raw_currency, str):
        raise ValueError("currency must be a string")
    currency = raw_currency.upper()
    rate = _CURRENCY_RATES.get(currency)
    if rate is None:
        raise ValueError(f"unsupported currency: {currency}")

    line_items = [
        {
            "service": item["service"],
            "region": item["region"],
            "amount": round(item["amount"] * rate, 2),
        }
        for item in _BASE_COSTS_USD
    ]
    total = round(sum(item["amount"] for item in line_items), 2)
    return {
        "plugin_id": PLUGIN_ID,
        "workspace_id": workspace_id,
        "period": period,
        "currency": currency,
        "total_cost": total,
        "line_items": line_items,
        "read_only": True,
        "simulated": True,
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


def _rpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": code, "message": message},
    }


def handle_rpc(payload: dict[str, Any]) -> dict[str, Any]:
    req_id = payload.get("id")
    if req_id is not None and (isinstance(req_id, bool) or not isinstance(req_id, (str, int))):
        return _rpc_error(None, -32600, "Invalid JSON-RPC request id")

    method = payload.get("method")
    if payload.get("jsonrpc") != "2.0" or not isinstance(method, str):
        return _rpc_error(req_id, -32600, "Invalid JSON-RPC 2.0 request")

    raw_params = payload.get("params")
    if raw_params is None:
        params: dict[str, Any] = {}
    elif isinstance(raw_params, dict):
        params = raw_params
    else:
        return _rpc_error(req_id, -32602, "params must be a JSON object")

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2025-03-26",
                "serverInfo": {"name": PLUGIN_ID, "version": PLUGIN_VERSION},
                "capabilities": {"tools": {"listChanged": False}},
                "simulated": True,
            },
        }

    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"tools": [TOOL_DEFINITION]},
        }

    if method == "tools/call":
        name = params.get("name")
        if name != TOOL_NAME:
            return _rpc_error(req_id, -32601, f"Unknown tool: {name}")
        raw_args = params.get("arguments")
        if raw_args is None:
            arguments: dict[str, Any] = {}
        elif isinstance(raw_args, dict):
            arguments = raw_args
        else:
            return _rpc_error(req_id, -32602, "Tool arguments must be a JSON object")
        try:
            summary = build_cost_summary(arguments)
        except ValueError as exc:
            return _rpc_error(req_id, -32602, str(exc))
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(summary)}],
                "structuredContent": summary,
                "isError": False,
                "simulated": True,
            },
        }

    return _rpc_error(req_id, -32601, f"Method not found: {method}")


class MCPHandler(BaseHTTPRequestHandler):
    timeout = SOCKET_TIMEOUT_SECONDS
    auth_secret: str = ""

    def _send_json(self, status: int, body: dict[str, Any]) -> None:
        raw = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/healthz":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "plugin": PLUGIN_ID,
                    "version": PLUGIN_VERSION,
                    "tier": "l2_oci_mcp",
                    "mode": "dev_http_stub",
                    "simulated": True,
                },
            )
            return
        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        try:
            if self.path != "/mcp":
                self._send_json(404, {"error": "not found"})
                return

            if not verify_bearer_header(self.headers.get("Authorization"), self.auth_secret):
                self._send_json(
                    401,
                    _rpc_error(None, -32001, "Unauthorized: valid Bearer token required"),
                )
                return

            if self.headers.get("Origin"):
                self._send_json(
                    403,
                    _rpc_error(None, -32003, "Cross-origin browser requests are forbidden"),
                )
                return

            raw_length = self.headers.get("Content-Length")
            if raw_length is None:
                self._send_json(
                    400,
                    _rpc_error(None, -32600, "Missing Content-Length header"),
                )
                return
            try:
                length = int(raw_length.strip())
            except ValueError:
                self._send_json(
                    400,
                    _rpc_error(None, -32600, "Invalid Content-Length header"),
                )
                return
            if length < 0:
                self._send_json(
                    400,
                    _rpc_error(None, -32600, "Content-Length must be non-negative"),
                )
                return
            if length > MAX_BODY_BYTES:
                self._send_json(
                    413,
                    _rpc_error(None, -32600, f"Request body exceeds {MAX_BODY_BYTES} bytes limit"),
                )
                return

            raw = self.rfile.read(length) if length > 0 else b"{}"
            if length > 0 and len(raw) != length:
                self._send_json(
                    400,
                    _rpc_error(None, -32600, "Incomplete request body"),
                )
                return
            try:
                payload = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._send_json(
                    400,
                    _rpc_error(None, -32700, f"Parse error: {exc}"),
                )
                return
            if not isinstance(payload, dict):
                self._send_json(
                    400,
                    _rpc_error(None, -32600, "Request body must be a JSON object"),
                )
                return
            resp = handle_rpc(payload)
            self._send_json(200, resp)
        except Exception:
            self._send_json(
                500,
                _rpc_error(None, -32603, "Internal server error"),
            )

    def log_message(self, fmt: str, *args: Any) -> None:
        return


def create_server(host: str, port: int, auth_secret: str) -> ThreadingHTTPServer:
    class ReusableThreadingHTTPServer(ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True

    class ConfiguredHandler(MCPHandler):
        pass

    ConfiguredHandler.auth_secret = auth_secret
    return ReusableThreadingHTTPServer((host, port), ConfiguredHandler)


def main() -> None:
    parser = argparse.ArgumentParser(description="L2 FinOps Billing MCP dev HTTP stub server")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8091, help="Bind port (default: 8091)")
    parser.add_argument(
        "--dev-ephemeral-secret",
        action="store_true",
        help=f"Generate a random ephemeral bearer secret when {AUTH_SECRET_ENV} is unset",
    )
    args = parser.parse_args()

    try:
        secret, ephemeral = resolve_auth_secret(
            os.environ.get(AUTH_SECRET_ENV),
            args.dev_ephemeral_secret,
        )
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc

    if ephemeral:
        print(
            f"WARNING: {AUTH_SECRET_ENV} unset; generated ephemeral dev bearer token: {secret}",
            file=sys.stderr,
        )

    server = create_server(args.host, args.port, secret)
    print(f"{PLUGIN_ID} v{PLUGIN_VERSION} (dev HTTP stub) listening on http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
