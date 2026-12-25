#!/usr/bin/env python3
"""Full-stack live container E2E smoke verifier for Intermind.

Pure Python stdlib checker validating the running web console and harness API
end-to-end (plus optional live Go control-plane and Rust guard-server checks
when `--control-plane-url` / `--guard-url` are supplied for `--profile full`):
  1. Web `/` returns HTTP 200 HTML with required security headers.
  2. Web `/manifest.webmanifest` returns HTTP 200 with `application/manifest+json`.
  3. Web `/healthz` proxies same-origin Nginx -> Harness health check.
  4. Web `/metrics` proxies same-origin Nginx -> Harness Prometheus metrics (`intermind_http_requests_total`).
  5. Harness `/healthz` returns HTTP 200 JSON with `status: "ok"`.
  6. Harness `/metrics` returns HTTP 200 Prometheus text containing `intermind_http_requests_total`.
  7. Harness `/api/v1/evals/harness-card` returns HTTP 200 JSON with `ETag`, and
     conditional `If-None-Match` returns HTTP 304 (with Bearer token when `--auth-token` is set).
  8. Harness `/api/v1/evals/chaos-benchmark` returns HTTP 200 JSON with `ETag` + HTTP 304.
  9. Harness `/api/v1/guard/status` returns HTTP 200 JSON with guard mode.
 10. Harness `/api/v1/memory/timeline?entity=urn:k8s:prod:checkout/deployment/checkout-api`
     returns HTTP 200 JSON.
 11. Harness `POST /api/v1/investigations/INC-2041/stream` streams valid
     `text/event-stream` AG-UI frames including `RUN_STARTED` and `RUN_FINISHED`.
 12. Unauthenticated TNR write fails closed with HTTP 401.
 13. (Optional `--auth-token`) Registers `INC-2041` via authenticated live SSE stream
     (safe on a 100% fresh PG 17 DB), creates a TNR proposal via
     `POST /api/v1/incidents/INC-2041/tnr/proposals` (HTTP 200/201 with `proposalId`),
     AND verifies self-approval via `/tnr/approvals` fails closed with HTTP 403 (M3-15).
 14. (Optional `--guard-url`) Live `guard-server /healthz` returns HTTP 200 `status: "ok"`
     and Harness `/api/v1/guard/status` reports `rust_bridge_connected == True`.
 15. (Optional `--control-plane-url`) Live `control-plane /livez` returns HTTP 200 `status: "ok"`,
     `/healthz` with Bearer token returns HTTP 200 (`status` in `("ok", "healthy")`),
     and unauthenticated `GET /api/v1/topology/regions/leases` fails closed with HTTP 401.
"""

from __future__ import annotations

import argparse
import json
import secrets
import sys
import urllib.error
import urllib.request
from typing import Callable

DEFAULT_WEB_URL = "http://127.0.0.1:5173"
DEFAULT_HARNESS_URL = "http://127.0.0.1:8000"
DEFAULT_TIMEOUT_SEC = 10.0

TARGET_ENTITY_URN = "urn:k8s:prod:checkout/deployment/checkout-api"
REQUIRED_SECURITY_HEADERS = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "deny",
}


def _auth_headers(headers: dict[str, str], auth_token: str | None) -> dict[str, str]:
    merged = dict(headers)
    if auth_token:
        merged["Authorization"] = f"Bearer {auth_token}"
    return merged


def _http_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    data: bytes | None = None,
    timeout: float = DEFAULT_TIMEOUT_SEC,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw_headers = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), raw_headers, resp.read()
    except urllib.error.HTTPError as exc:
        raw_headers = {k.lower(): v for k, v in exc.headers.items()}
        body = exc.read() if exc.fp is not None else b""
        return int(exc.code), raw_headers, body


def _parse_sse_event_types(text: str) -> list[str]:
    event_types: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line.startswith("data:"):
            continue
        payload_str = line.split(":", 1)[1].strip()
        if not payload_str:
            continue
        payload = json.loads(payload_str)
        if isinstance(payload, dict) and isinstance(payload.get("type"), str):
            event_types.append(payload["type"])
    return event_types


def _check_web_root(web_url: str, timeout: float) -> str:
    url = f"{web_url}/"
    status, headers, body = _http_request(url, timeout=timeout)
    if status != 200:
        raise AssertionError(f"GET {url} expected HTTP 200, got {status}")
    content_type = headers.get("content-type", "")
    if "text/html" not in content_type.lower():
        raise AssertionError(f"GET {url} expected text/html content-type, got {content_type!r}")
    decoded = body.decode("utf-8", errors="replace").lower()
    if "<html" not in decoded and "<!doctype html" not in decoded:
        raise AssertionError(f"GET {url} body does not look like HTML")

    for header_name, expected_val in REQUIRED_SECURITY_HEADERS.items():
        actual = headers.get(header_name, "").strip()
        if actual.lower() != expected_val:
            raise AssertionError(
                f"GET {url} header {header_name!r} expected {expected_val!r}, got {actual!r}"
            )
    csp = headers.get("content-security-policy", "").strip()
    if not csp:
        raise AssertionError(f"GET {url} missing Content-Security-Policy header")
    return "HTTP 200 HTML + security headers verified"


def _check_web_manifest(web_url: str, timeout: float) -> str:
    url = f"{web_url}/manifest.webmanifest"
    status, headers, body = _http_request(url, timeout=timeout)
    if status != 200:
        raise AssertionError(f"GET {url} expected HTTP 200, got {status}")
    content_type = headers.get("content-type", "")
    if "application/manifest+json" not in content_type.lower():
        raise AssertionError(
            f"GET {url} expected application/manifest+json content-type, got {content_type!r}"
        )
    parsed = json.loads(body.decode("utf-8"))
    if not isinstance(parsed, dict) or not parsed.get("name"):
        raise AssertionError(f"GET {url} returned invalid manifest JSON")
    return f"HTTP 200 application/manifest+json (name={parsed['name']!r})"


def _check_harness_healthz(harness_url: str, timeout: float) -> str:
    url = f"{harness_url}/healthz"
    status, _, body = _http_request(
        url,
        headers={"Accept": "application/json"},
        timeout=timeout,
    )
    if status != 200:
        raise AssertionError(f"GET {url} expected HTTP 200, got {status}")
    parsed = json.loads(body.decode("utf-8"))
    if not isinstance(parsed, dict) or parsed.get("status") != "ok":
        raise AssertionError(f"GET {url} expected status='ok', got {parsed!r}")
    return f"HTTP 200 status=ok service={parsed.get('service')!r}"


def _check_harness_metrics(harness_url: str, timeout: float) -> str:
    url = f"{harness_url}/metrics"
    status, _, body = _http_request(
        url,
        headers={"Accept": "text/plain"},
        timeout=timeout,
    )
    if status != 200:
        raise AssertionError(f"GET {url} expected HTTP 200, got {status}")
    text = body.decode("utf-8", errors="replace")
    if "intermind_http_requests_total" not in text:
        raise AssertionError(f"GET {url} missing metric 'intermind_http_requests_total'")
    return "HTTP 200 Prometheus exposition contains intermind_http_requests_total"


def _check_harness_card_etag(
    harness_url: str,
    timeout: float,
    auth_token: str | None = None,
) -> str:
    url = f"{harness_url}/api/v1/evals/harness-card"
    status, headers, body = _http_request(
        url,
        headers=_auth_headers({"Accept": "application/json"}, auth_token),
        timeout=timeout,
    )
    if status != 200:
        raise AssertionError(f"GET {url} expected HTTP 200, got {status}")
    parsed = json.loads(body.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise AssertionError(f"GET {url} expected JSON object")
    etag = headers.get("etag", "").strip()
    if not etag:
        raise AssertionError(f"GET {url} missing ETag response header")

    status_304, _, _ = _http_request(
        url,
        headers=_auth_headers({"Accept": "application/json", "If-None-Match": etag}, auth_token),
        timeout=timeout,
    )
    if status_304 != 304:
        raise AssertionError(
            f"Conditional GET {url} with If-None-Match={etag!r} expected HTTP 304, got {status_304}"
        )
    return f"HTTP 200 JSON (ETag={etag}) + conditional If-None-Match HTTP 304"


def _check_memory_timeline(
    harness_url: str,
    timeout: float,
    auth_token: str | None = None,
) -> str:
    url = f"{harness_url}/api/v1/memory/timeline?entity={urllib.request.quote(TARGET_ENTITY_URN, safe='')}"
    status, _, body = _http_request(
        url,
        headers=_auth_headers({"Accept": "application/json"}, auth_token),
        timeout=timeout,
    )
    if status != 200:
        raise AssertionError(f"GET {url} expected HTTP 200, got {status}")
    parsed = json.loads(body.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise AssertionError(f"GET {url} expected JSON object")
    return f"HTTP 200 JSON (keys={sorted(parsed.keys())})"


def _check_ag_ui_stream(
    harness_url: str,
    timeout: float,
    auth_token: str | None = None,
) -> str:
    url = f"{harness_url}/api/v1/investigations/INC-2041/stream"
    payload = json.dumps(
        {
            "threadId": "smoke_thread_inc_2041",
            "runId": "smoke_run_inc_2041",
            "messages": [
                {
                    "id": "smoke_m1",
                    "role": "user",
                    "content": "Smoke test investigation for INC-2041",
                }
            ],
        }
    ).encode("utf-8")
    status, headers, body = _http_request(
        url,
        method="POST",
        headers=_auth_headers(
            {
                "Accept": "text/event-stream",
                "Content-Type": "application/json",
            },
            auth_token,
        ),
        data=payload,
        timeout=timeout,
    )
    if status != 200:
        raise AssertionError(f"POST {url} expected HTTP 200, got {status}")
    content_type = headers.get("content-type", "")
    if "text/event-stream" not in content_type.lower():
        raise AssertionError(
            f"POST {url} expected text/event-stream content-type, got {content_type!r}"
        )
    text = body.decode("utf-8")
    event_types = _parse_sse_event_types(text)
    if "RUN_STARTED" not in event_types:
        raise AssertionError(f"POST {url} SSE frames missing RUN_STARTED (got {event_types})")
    if "RUN_FINISHED" not in event_types:
        raise AssertionError(f"POST {url} SSE frames missing RUN_FINISHED (got {event_types})")
    return f"HTTP 200 text/event-stream ({len(event_types)} AG-UI frames: {event_types[0]} .. {event_types[-1]})"


def _check_web_proxy_healthz(web_url: str, timeout: float) -> str:
    url = f"{web_url}/healthz"
    status, _, body = _http_request(url, headers={"Accept": "application/json"}, timeout=timeout)
    if status != 200:
        raise AssertionError(f"GET {url} expected HTTP 200 via Nginx proxy, got {status}")
    parsed = json.loads(body.decode("utf-8"))
    if parsed.get("status") != "ok":
        raise AssertionError(f"GET {url} expected proxied status='ok', got {parsed!r}")
    return f"HTTP 200 same-origin Nginx -> Harness proxy verified (service={parsed.get('service')!r})"


def _check_web_proxy_metrics(web_url: str, timeout: float) -> str:
    url = f"{web_url}/metrics"
    status, _, body = _http_request(url, headers={"Accept": "text/plain"}, timeout=timeout)
    if status != 200:
        raise AssertionError(f"GET {url} expected HTTP 200 via Nginx proxy, got {status}")
    text = body.decode("utf-8", errors="replace")
    if "intermind_http_requests_total" not in text:
        raise AssertionError(f"GET {url} missing metric 'intermind_http_requests_total'")
    return "HTTP 200 same-origin Nginx -> Harness /metrics verified (contains intermind_http_requests_total)"


def _check_chaos_benchmark_etag(
    harness_url: str,
    timeout: float,
    auth_token: str | None = None,
) -> str:
    url = f"{harness_url}/api/v1/evals/chaos-benchmark"
    status, headers, body = _http_request(
        url,
        headers=_auth_headers({"Accept": "application/json"}, auth_token),
        timeout=timeout,
    )
    if status != 200:
        raise AssertionError(f"GET {url} expected HTTP 200, got {status}")
    parsed = json.loads(body.decode("utf-8"))
    if not isinstance(parsed, dict) or parsed.get("scenario_count", parsed.get("scenarioCount", 0)) < 5:
        raise AssertionError(f"GET {url} expected >= 5 chaos scenarios, got {parsed!r}")
    etag = headers.get("etag", "").strip()
    if not etag:
        raise AssertionError(f"GET {url} missing ETag response header")
    status_304, _, _ = _http_request(
        url,
        headers=_auth_headers({"Accept": "application/json", "If-None-Match": etag}, auth_token),
        timeout=timeout,
    )
    if status_304 != 304:
        raise AssertionError(f"Conditional GET {url} expected HTTP 304, got {status_304}")
    return f"HTTP 200 JSON (5 scenarios, ETag={etag}) + conditional HTTP 304"


def _check_guard_status(
    harness_url: str,
    timeout: float,
    auth_token: str | None = None,
) -> str:
    url = f"{harness_url}/api/v1/guard/status"
    status, _, body = _http_request(
        url,
        headers=_auth_headers({"Accept": "application/json"}, auth_token),
        timeout=timeout,
    )
    if status != 200:
        raise AssertionError(f"GET {url} expected HTTP 200, got {status}")
    parsed = json.loads(body.decode("utf-8"))
    if not isinstance(parsed, dict) or "mode" not in parsed:
        raise AssertionError(f"GET {url} expected guard status JSON with mode, got {parsed!r}")
    return f"HTTP 200 JSON (mode={parsed.get('mode')!r}, rust_bridge_connected={parsed.get('rust_bridge_connected')!r})"


def _check_write_auth_negative_401(harness_url: str, timeout: float) -> str:
    url = f"{harness_url}/api/v1/incidents/INC-2041/tnr/proposals"
    payload = json.dumps(
        {
            "capability": "k8s.rollout_rollback",
            "target_urn": TARGET_ENTITY_URN,
            "target_version": "rev42",
            "args": {"revision": "rev41"},
        }
    ).encode("utf-8")
    status, _, _ = _http_request(
        url,
        method="POST",
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        data=payload,
        timeout=timeout,
    )
    if status != 401:
        raise AssertionError(
            f"Unauthenticated write POST {url} MUST fail closed with HTTP 401, got {status}"
        )
    return "HTTP 401 verified (unauthenticated TNR write rejected fail-closed)"


def _check_authenticated_tnr_proposal_and_self_approval_403(
    harness_url: str,
    timeout: float,
    auth_token: str,
) -> str:
    # Ensure INC-2041 is registered via authenticated live SSE stream first so
    # this flow succeeds cleanly even against a 100% fresh PostgreSQL 17 database.
    _check_ag_ui_stream(harness_url, timeout, auth_token=auth_token)

    txn_id = f"smoke_tnr_{secrets.token_hex(6)}"
    proposal_url = f"{harness_url}/api/v1/incidents/INC-2041/tnr/proposals"
    proposal_payload = json.dumps(
        {
            "txnId": txn_id,
            "capability": "k8s.rollout_rollback",
            "targetUrn": TARGET_ENTITY_URN,
            "targetVersion": "checkout-api:rev41",
            "args": {"revision": "rev41"},
        }
    ).encode("utf-8")
    headers = {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "Authorization": f"Bearer {auth_token}",
    }
    status, _, body = _http_request(
        proposal_url,
        method="POST",
        headers=headers,
        data=proposal_payload,
        timeout=timeout,
    )
    if status not in (200, 201):
        raise AssertionError(
            f"Authenticated POST {proposal_url} expected HTTP 200/201, got {status}: "
            f"{body.decode('utf-8', errors='replace')}"
        )
    parsed = json.loads(body.decode("utf-8"))
    proposal_id = parsed.get("proposalId") or parsed.get("proposal_id")
    if not isinstance(proposal_id, str) or not proposal_id.strip():
        raise AssertionError(f"POST {proposal_url} missing proposalId in response: {parsed!r}")

    approval_url = f"{harness_url}/api/v1/incidents/INC-2041/tnr/approvals"
    approval_payload = json.dumps(
        {
            "proposalId": proposal_id,
            "txnId": txn_id,
            "capability": "k8s.rollout_rollback",
            "targetVersion": "checkout-api:rev41",
        }
    ).encode("utf-8")
    app_status, _, app_body = _http_request(
        approval_url,
        method="POST",
        headers=headers,
        data=approval_payload,
        timeout=timeout,
    )
    if app_status != 403:
        raise AssertionError(
            f"Self-approval POST {approval_url} MUST fail closed with HTTP 403, got {app_status}: "
            f"{app_body.decode('utf-8', errors='replace')}"
        )
    return (
        f"HTTP {status} TNR proposal created (proposalId={proposal_id!r}) + "
        "self-approval rejected fail-closed with HTTP 403"
    )


def _check_guard_server_healthz(guard_url: str, timeout: float) -> str:
    url = f"{guard_url}/healthz"
    status, _, body = _http_request(
        url,
        headers={"Accept": "application/json"},
        timeout=timeout,
    )
    if status != 200:
        raise AssertionError(f"GET {url} expected HTTP 200, got {status}")
    parsed = json.loads(body.decode("utf-8"))
    if not isinstance(parsed, dict) or parsed.get("status") != "ok":
        raise AssertionError(f"GET {url} expected status='ok', got {parsed!r}")
    return "HTTP 200 live Rust guard-server status=ok"


def _check_harness_rust_bridge_connected(
    harness_url: str,
    timeout: float,
    auth_token: str | None = None,
) -> str:
    url = f"{harness_url}/api/v1/guard/status"
    status, _, body = _http_request(
        url,
        headers=_auth_headers({"Accept": "application/json"}, auth_token),
        timeout=timeout,
    )
    if status != 200:
        raise AssertionError(f"GET {url} expected HTTP 200, got {status}")
    parsed = json.loads(body.decode("utf-8"))
    if not isinstance(parsed, dict) or parsed.get("rust_bridge_connected") is not True:
        raise AssertionError(
            f"GET {url} expected rust_bridge_connected=True in full stack, got {parsed!r}"
        )
    if "live_reachable" in parsed and parsed.get("live_reachable") is not True:
        raise AssertionError(
            f"GET {url} expected live_reachable=True in full stack, got {parsed!r}"
        )
    return (
        f"HTTP 200 JSON (rust_bridge_connected=True, live_reachable={parsed.get('live_reachable')!r}, "
        f"mode={parsed.get('mode')!r})"
    )


def _check_control_plane_livez(control_plane_url: str, timeout: float) -> str:
    url = f"{control_plane_url}/livez"
    status, _, body = _http_request(
        url,
        headers={"Accept": "application/json"},
        timeout=timeout,
    )
    if status != 200:
        raise AssertionError(f"GET {url} expected HTTP 200, got {status}")
    parsed = json.loads(body.decode("utf-8")) if body else {}
    if not isinstance(parsed, dict) or parsed.get("status") != "ok":
        raise AssertionError(f"GET {url} expected status='ok', got {parsed!r}")
    return f"HTTP 200 live Go control-plane /livez status=ok service={parsed.get('service')!r}"


def _check_control_plane_healthz(
    control_plane_url: str,
    timeout: float,
    auth_token: str | None = None,
) -> str:
    url = f"{control_plane_url}/healthz"
    headers = _auth_headers({"Accept": "application/json"}, auth_token)
    status, _, body = _http_request(url, headers=headers, timeout=timeout)
    parsed = json.loads(body.decode("utf-8")) if body else {}
    if status == 200:
        if not isinstance(parsed, dict) or parsed.get("status") not in ("ok", "healthy"):
            raise AssertionError(
                f"GET {url} expected status in ('ok', 'healthy'), got {parsed!r}"
            )
        return (
            f"HTTP 200 live Go control-plane status={parsed.get('status')!r} "
            f"component={parsed.get('component')!r}"
        )
    if (
        status == 401
        and not auth_token
        and isinstance(parsed, dict)
        and parsed.get("error_code") == "UNAUTHORIZED"
    ):
        return "HTTP 401 live Go control-plane /healthz responded fail-closed (auth middleware active)"
    raise AssertionError(
        f"GET {url} expected HTTP 200 (or fail-closed 401 when unauthenticated), got {status}: {parsed!r}"
    )


def _check_control_plane_auth_negative_401(control_plane_url: str, timeout: float) -> str:
    url = f"{control_plane_url}/api/v1/topology/regions/leases"
    status, _, _ = _http_request(
        url,
        headers={"Accept": "application/json"},
        timeout=timeout,
    )
    if status != 401:
        raise AssertionError(
            f"Unauthenticated GET {url} MUST fail closed with HTTP 401, got {status}"
        )
    return "HTTP 401 verified (unauthenticated control-plane topology leases rejected fail-closed)"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Verify running Intermind web, harness, control-plane, and guard containers end-to-end."
    )
    parser.add_argument(
        "--web-url",
        default=DEFAULT_WEB_URL,
        help=f"Base URL for the web console (default: {DEFAULT_WEB_URL})",
    )
    parser.add_argument(
        "--harness-url",
        default=DEFAULT_HARNESS_URL,
        help=f"Base URL for the Python harness API (default: {DEFAULT_HARNESS_URL})",
    )
    parser.add_argument(
        "--control-plane-url",
        default=None,
        help="Optional base URL for the Go control-plane API (enables --profile full control-plane checks)",
    )
    parser.add_argument(
        "--guard-url",
        default=None,
        help="Optional base URL for the Rust guard-server HTTP bridge (enables --profile full guard checks)",
    )
    parser.add_argument(
        "--auth-token",
        default=None,
        help="Optional HMAC bearer token for authenticated control-plane /healthz and harness TNR proposal/self-approval checks",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SEC,
        help=f"Per-request timeout in seconds (default: {DEFAULT_TIMEOUT_SEC})",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    web_url = args.web_url.rstrip("/")
    harness_url = args.harness_url.rstrip("/")
    control_plane_url = args.control_plane_url.rstrip("/") if args.control_plane_url else None
    guard_url = args.guard_url.rstrip("/") if args.guard_url else None
    auth_token = args.auth_token.strip() if args.auth_token else None
    timeout = args.timeout

    checks: list[tuple[str, Callable[[], str]]] = [
        ("web.root_html_and_security_headers", lambda: _check_web_root(web_url, timeout)),
        ("web.manifest_webmanifest", lambda: _check_web_manifest(web_url, timeout)),
        ("web.same_origin_proxy_healthz", lambda: _check_web_proxy_healthz(web_url, timeout)),
        ("web.same_origin_proxy_metrics", lambda: _check_web_proxy_metrics(web_url, timeout)),
        ("harness.healthz", lambda: _check_harness_healthz(harness_url, timeout)),
        ("harness.metrics", lambda: _check_harness_metrics(harness_url, timeout)),
        (
            "harness.card_etag_304",
            lambda: _check_harness_card_etag(harness_url, timeout, auth_token=auth_token),
        ),
        (
            "harness.chaos_benchmark_etag_304",
            lambda: _check_chaos_benchmark_etag(harness_url, timeout, auth_token=auth_token),
        ),
        (
            "harness.guard_status",
            lambda: _check_guard_status(harness_url, timeout, auth_token=auth_token),
        ),
        (
            "harness.memory_timeline",
            lambda: _check_memory_timeline(harness_url, timeout, auth_token=auth_token),
        ),
        (
            "harness.ag_ui_stream",
            lambda: _check_ag_ui_stream(harness_url, timeout, auth_token=auth_token),
        ),
        ("harness.write_auth_negative_401", lambda: _check_write_auth_negative_401(harness_url, timeout)),
    ]

    if auth_token:
        checks.append(
            (
                "harness.tnr_proposal_and_self_approval_403",
                lambda: _check_authenticated_tnr_proposal_and_self_approval_403(
                    harness_url, timeout, auth_token
                ),
            )
        )

    if guard_url:
        checks.append(("guard.healthz", lambda: _check_guard_server_healthz(guard_url, timeout)))
        checks.append(
            (
                "harness.rust_bridge_connected",
                lambda: _check_harness_rust_bridge_connected(
                    harness_url, timeout, auth_token=auth_token
                ),
            )
        )

    if control_plane_url:
        checks.append(
            (
                "control_plane.livez",
                lambda: _check_control_plane_livez(control_plane_url, timeout),
            )
        )
        checks.append(
            (
                "control_plane.healthz",
                lambda: _check_control_plane_healthz(control_plane_url, timeout, auth_token=auth_token),
            )
        )
        checks.append(
            (
                "control_plane.auth_negative_401",
                lambda: _check_control_plane_auth_negative_401(control_plane_url, timeout),
            )
        )

    failures = 0
    for name, fn in checks:
        try:
            detail = fn()
            print(f"[PASS] {name}: {detail}")
        except Exception as exc:
            failures += 1
            print(f"[FAIL] {name}: {exc}", file=sys.stderr)

    total = len(checks)
    if failures:
        print(f"\nE2E smoke check failed: {failures}/{total} check(s) failed.", file=sys.stderr)
        return 1
    print(f"\nE2E smoke check passed: {total}/{total} checks succeeded.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
