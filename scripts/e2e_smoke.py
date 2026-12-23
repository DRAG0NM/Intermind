#!/usr/bin/env python3
"""Full-stack live container E2E smoke verifier for Intermind.

Pure Python stdlib checker validating the running web console and harness API
end-to-end:
  1. Web `/` returns HTTP 200 HTML with required security headers.
  2. Web `/manifest.webmanifest` returns HTTP 200 with `application/manifest+json`.
  3. Harness `/healthz` returns HTTP 200 JSON with `status: "ok"`.
  4. Harness `/metrics` returns HTTP 200 Prometheus text containing `intermind_http_requests_total`.
  5. Harness `/api/v1/evals/harness-card` returns HTTP 200 JSON with `ETag`, and
     conditional `If-None-Match` returns HTTP 304.
  6. Harness `/api/v1/memory/timeline?entity=urn:k8s:prod:checkout/deployment/checkout-api`
     returns HTTP 200 JSON.
  7. Harness `POST /api/v1/investigations/INC-2041/stream` streams valid
     `text/event-stream` AG-UI frames including `RUN_STARTED` and `RUN_FINISHED`.
"""

from __future__ import annotations

import argparse
import json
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


def _check_harness_card_etag(harness_url: str, timeout: float) -> str:
    url = f"{harness_url}/api/v1/evals/harness-card"
    status, headers, body = _http_request(
        url,
        headers={"Accept": "application/json"},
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
        headers={"Accept": "application/json", "If-None-Match": etag},
        timeout=timeout,
    )
    if status_304 != 304:
        raise AssertionError(
            f"Conditional GET {url} with If-None-Match={etag!r} expected HTTP 304, got {status_304}"
        )
    return f"HTTP 200 JSON (ETag={etag}) + conditional If-None-Match HTTP 304"


def _check_memory_timeline(harness_url: str, timeout: float) -> str:
    url = f"{harness_url}/api/v1/memory/timeline?entity={urllib.request.quote(TARGET_ENTITY_URN, safe='')}"
    status, _, body = _http_request(
        url,
        headers={"Accept": "application/json"},
        timeout=timeout,
    )
    if status != 200:
        raise AssertionError(f"GET {url} expected HTTP 200, got {status}")
    parsed = json.loads(body.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise AssertionError(f"GET {url} expected JSON object")
    return f"HTTP 200 JSON (keys={sorted(parsed.keys())})"


def _check_ag_ui_stream(harness_url: str, timeout: float) -> str:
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
        headers={
            "Accept": "text/event-stream",
            "Content-Type": "application/json",
        },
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


def _check_chaos_benchmark_etag(harness_url: str, timeout: float) -> str:
    url = f"{harness_url}/api/v1/evals/chaos-benchmark"
    status, headers, body = _http_request(url, headers={"Accept": "application/json"}, timeout=timeout)
    if status != 200:
        raise AssertionError(f"GET {url} expected HTTP 200, got {status}")
    parsed = json.loads(body.decode("utf-8"))
    if not isinstance(parsed, dict) or parsed.get("scenario_count", parsed.get("scenarioCount", 0)) < 5:
        raise AssertionError(f"GET {url} expected >= 5 chaos scenarios, got {parsed!r}")
    etag = headers.get("etag", "").strip()
    if not etag:
        raise AssertionError(f"GET {url} missing ETag response header")
    status_304, _, _ = _http_request(
        url, headers={"Accept": "application/json", "If-None-Match": etag}, timeout=timeout
    )
    if status_304 != 304:
        raise AssertionError(f"Conditional GET {url} expected HTTP 304, got {status_304}")
    return f"HTTP 200 JSON (5 scenarios, ETag={etag}) + conditional HTTP 304"


def _check_guard_status(harness_url: str, timeout: float) -> str:
    url = f"{harness_url}/api/v1/guard/status"
    status, _, body = _http_request(url, headers={"Accept": "application/json"}, timeout=timeout)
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


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Verify running Intermind web and harness containers end-to-end."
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
    timeout = args.timeout

    checks: list[tuple[str, Callable[[], str]]] = [
        ("web.root_html_and_security_headers", lambda: _check_web_root(web_url, timeout)),
        ("web.manifest_webmanifest", lambda: _check_web_manifest(web_url, timeout)),
        ("web.same_origin_proxy_healthz", lambda: _check_web_proxy_healthz(web_url, timeout)),
        ("harness.healthz", lambda: _check_harness_healthz(harness_url, timeout)),
        ("harness.metrics", lambda: _check_harness_metrics(harness_url, timeout)),
        ("harness.card_etag_304", lambda: _check_harness_card_etag(harness_url, timeout)),
        ("harness.chaos_benchmark_etag_304", lambda: _check_chaos_benchmark_etag(harness_url, timeout)),
        ("harness.guard_status", lambda: _check_guard_status(harness_url, timeout)),
        ("harness.memory_timeline", lambda: _check_memory_timeline(harness_url, timeout)),
        ("harness.ag_ui_stream", lambda: _check_ag_ui_stream(harness_url, timeout)),
        ("harness.write_auth_negative_401", lambda: _check_write_auth_negative_401(harness_url, timeout)),
    ]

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
