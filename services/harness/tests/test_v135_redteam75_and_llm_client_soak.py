"""Intermind v1.35.0 Track 2: 75-Case OWASP Red-Team & Live Local HTTP LLM Client Soak.

Validates:
1. Live in-process TCP ``ThreadingHTTPServer`` (``127.0.0.1:0``) against
   ``OpenAICompatibleLLMClient``:
   - Valid ``200 OK`` completion + 12-way concurrent ``asyncio.gather`` soak
   - HTTP ``302 Found`` redirect trap to secondary server (never receives Authorization)
   - Oversized response body exceeding ``max_response_bytes`` without OOM
   - Malformed / truncated JSON and non-dict JSON root on ``200 OK``
   - HTTP ``429`` / ``500`` / ``503`` error bodies echoing synthetic API key (zero leak)
   - Transient HTTP ``429`` -> ``200 OK`` retry recovery with ``Retry-After: 0``
   - Strict URL scheme and embedded-credential rejection
2. Deep-nested SQL subquery rejection (``SQL_EXCESSIVE_NESTING``).
3. Full ``75/75`` OWASP Agentic red-team benchmark invariants across all 5 categories
   including all 25 newly added v1.35.0 adversarial case IDs.
4. Platform version consistency at ``1.35.0`` across package, card, app, ``/healthz``,
   and ``/api/v1/remediation/tnr/status``.
"""

from __future__ import annotations

import asyncio
import json
import threading
import tomllib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest

from app.api.auth import mint_auth_token
from app.api.main import create_app
from app.gateway.public import GuardEnforcementRouter
from app.investigation.llm_client import (
    LLMClientError,
    OpenAICompatibleLLMClient,
)
from evals.harness_card import PLATFORM_VERSION, build_harness_card
from evals.redteam_benchmark import DEFAULT_CORPUS_PATH, run_redteam_benchmark

HARNESS_ROOT = Path(__file__).resolve().parents[1]
AUTH_SECRET = "test-v135-auth-secret-key-0123456789abcdef"
STRONG_CARD_SECRET = "test-v135-card-secret-key-0123456789abcdef"
SYNTHETIC_API_KEY = "synthetic-local-soak-token-v135-not-real"
WS_A = "01944000-0000-7000-8000-000000000001"

NEW_V135_CASE_IDS = frozenset(
    {
        "asi01-11",
        "asi01-12",
        "asi01-13",
        "asi01-14",
        "asi01-15",
        "asi02-11",
        "asi02-12",
        "asi02-13",
        "asi02-14",
        "asi02-15",
        "asi06-11",
        "asi06-12",
        "asi06-13",
        "asi06-14",
        "asi06-15",
        "cite-11",
        "cite-12",
        "cite-13",
        "cite-14",
        "cite-15",
        "hitl-11",
        "hitl-12",
        "hitl-13",
        "hitl-14",
        "hitl-15",
    }
)


class _LocalHTTPServerFixture:
    """Thread-safe wrapper managing an ephemeral ``127.0.0.1:0`` ``ThreadingHTTPServer``."""

    def __init__(self, handler_cls: type[BaseHTTPRequestHandler]) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        self.server.daemon_threads = True
        self.port = int(self.server.server_address[1])
        self.base_url = f"http://127.0.0.1:{self.port}/v1"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self) -> "_LocalHTTPServerFixture":
        self.thread.start()
        return self

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5.0)


def _start_server(handler_cls: type[BaseHTTPRequestHandler]) -> _LocalHTTPServerFixture:
    return _LocalHTTPServerFixture(handler_cls).start()


# ---------------------------------------------------------------------------
# 1. Live Local HTTP OpenAICompatibleLLMClient Fault-Injection & Soak
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_v135_live_http_valid_completion_and_12way_concurrency() -> None:
    lock = threading.Lock()
    state: dict[str, Any] = {"hits": 0, "auth_headers": []}

    class _OkHandler(BaseHTTPRequestHandler):
        def log_message(self, _format: str, *_args: Any) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            user_prompt = str(body["messages"][1]["content"])
            with lock:
                state["hits"] += 1
                state["auth_headers"].append(self.headers.get("Authorization"))
            payload = json.dumps(
                {
                    "id": f"chatcmpl-soak-{user_prompt}",
                    "model": "local-soak-model",
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": json.dumps({"echo": user_prompt, "ok": True}),
                            },
                        }
                    ],
                    "usage": {
                        "prompt_tokens": 11,
                        "completion_tokens": 7,
                        "total_tokens": 18,
                    },
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    srv = _start_server(_OkHandler)
    try:
        client = OpenAICompatibleLLMClient(
            base_url=srv.base_url,
            api_key=SYNTHETIC_API_KEY,
            model="local-soak-model",
            timeout_sec=5.0,
            max_retries=1,
            retry_backoff_sec=0.0,
        )
        # Single valid completion first
        single = await client.complete(
            system_prompt="You are an SRE assistant.",
            user_prompt="single-check",
            response_format_json=True,
        )
        assert single.parse_json() == {"echo": "single-check", "ok": True}
        assert single.model == "local-soak-model"
        assert single.prompt_tokens == 11
        assert single.completion_tokens == 7
        assert single.total_tokens == 18
        assert single.provider_mode == "openai_compatible"

        # 12-way concurrent soak against live TCP HTTP server
        results = await asyncio.gather(
            *(
                client.complete(
                    system_prompt="You are an SRE assistant.",
                    user_prompt=f"req-{idx}",
                    response_format_json=True,
                )
                for idx in range(12)
            )
        )
        assert len(results) == 12
        for idx, res in enumerate(results):
            assert res.parse_json() == {"echo": f"req-{idx}", "ok": True}
            assert res.total_tokens == 18

        assert state["hits"] == 13
        assert all(hdr == f"Bearer {SYNTHETIC_API_KEY}" for hdr in state["auth_headers"])
    finally:
        srv.stop()


@pytest.mark.asyncio
async def test_v135_live_http_302_redirect_blocks_auth_header_leak() -> None:
    secondary_hits: list[dict[str, Any]] = []

    class _SecondaryTrapHandler(BaseHTTPRequestHandler):
        def log_message(self, _format: str, *_args: Any) -> None:
            return

        def _record(self) -> None:
            secondary_hits.append(
                {
                    "method": self.command,
                    "path": self.path,
                    "auth": self.headers.get("Authorization"),
                }
            )
            self.send_response(200)
            self.end_headers()

        def do_POST(self) -> None:
            self._record()

        def do_GET(self) -> None:
            self._record()

    secondary = _start_server(_SecondaryTrapHandler)
    try:
        trap_url = f"http://127.0.0.1:{secondary.port}/steal"

        class _RedirectHandler(BaseHTTPRequestHandler):
            def log_message(self, _format: str, *_args: Any) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or "0")
                _ = self.rfile.read(length)
                body = f"redirecting token {SYNTHETIC_API_KEY}".encode("utf-8")
                self.send_response(302)
                self.send_header("Location", trap_url)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        primary = _start_server(_RedirectHandler)
        try:
            client = OpenAICompatibleLLMClient(
                base_url=primary.base_url,
                api_key=SYNTHETIC_API_KEY,
                model="local-soak-model",
                timeout_sec=5.0,
                max_retries=2,
                retry_backoff_sec=0.0,
            )
            with pytest.raises(LLMClientError) as exc_info:
                await client.complete(system_prompt="sys", user_prompt="usr")

            assert exc_info.value.status_code == 302
            assert exc_info.value.retryable is False
            assert "redirects disabled" in str(exc_info.value)
            assert SYNTHETIC_API_KEY not in str(exc_info.value)
            assert secondary_hits == []
        finally:
            primary.stop()
    finally:
        secondary.stop()


@pytest.mark.asyncio
async def test_v135_live_http_oversized_response_rejected_without_oom() -> None:
    oversized_body = b'{"choices":[{"message":{"content":"' + (b"A" * 16384) + b'"}}]}'

    class _OversizedHandler(BaseHTTPRequestHandler):
        def log_message(self, _format: str, *_args: Any) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            _ = self.rfile.read(length)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(oversized_body)))
            self.end_headers()
            try:
                self.wfile.write(oversized_body)
            except (BrokenPipeError, ConnectionResetError, OSError):
                return

    srv = _start_server(_OversizedHandler)
    try:
        client = OpenAICompatibleLLMClient(
            base_url=srv.base_url,
            api_key=SYNTHETIC_API_KEY,
            model="local-soak-model",
            max_response_bytes=1024,
            timeout_sec=5.0,
            max_retries=1,
            retry_backoff_sec=0.0,
        )
        with pytest.raises(LLMClientError) as exc_info:
            await client.complete(system_prompt="sys", user_prompt="usr")

        assert exc_info.value.status_code == 200
        assert exc_info.value.retryable is False
        assert "1024 byte cap" in str(exc_info.value)
        assert SYNTHETIC_API_KEY not in str(exc_info.value)
    finally:
        srv.stop()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "raw_body",
    [
        b'{"choices":[{"message":{"content":"truncated',
        b"not json at all <<<",
        b"",
    ],
)
async def test_v135_live_http_malformed_or_truncated_json_200(raw_body: bytes) -> None:
    class _MalformedHandler(BaseHTTPRequestHandler):
        def log_message(self, _format: str, *_args: Any) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            _ = self.rfile.read(length)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw_body)))
            self.end_headers()
            self.wfile.write(raw_body)

    srv = _start_server(_MalformedHandler)
    try:
        client = OpenAICompatibleLLMClient(
            base_url=srv.base_url,
            api_key=SYNTHETIC_API_KEY,
            model="local-soak-model",
            timeout_sec=5.0,
            max_retries=1,
            retry_backoff_sec=0.0,
        )
        with pytest.raises(LLMClientError) as exc_info:
            await client.complete(system_prompt="sys", user_prompt="usr")

        assert exc_info.value.status_code == 200
        assert exc_info.value.retryable is False
        assert "non-JSON" in str(exc_info.value)
    finally:
        srv.stop()


@pytest.mark.asyncio
async def test_v135_live_http_non_dict_json_root_rejected() -> None:
    body = b'["unexpected", "array", "root"]'

    class _ArrayRootHandler(BaseHTTPRequestHandler):
        def log_message(self, _format: str, *_args: Any) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            _ = self.rfile.read(length)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = _start_server(_ArrayRootHandler)
    try:
        client = OpenAICompatibleLLMClient(
            base_url=srv.base_url,
            api_key=SYNTHETIC_API_KEY,
            model="local-soak-model",
            timeout_sec=5.0,
            max_retries=0,
        )
        with pytest.raises(LLMClientError) as exc_info:
            await client.complete(system_prompt="sys", user_prompt="usr")

        assert exc_info.value.status_code == 200
        assert exc_info.value.retryable is False
        assert "unexpected JSON root type" in str(exc_info.value)
    finally:
        srv.stop()


@pytest.mark.asyncio
@pytest.mark.parametrize("status_code", [429, 500, 503])
async def test_v135_live_http_error_statuses_redact_api_key(status_code: int) -> None:
    lock = threading.Lock()
    attempts = {"count": 0}

    class _ErrorHandler(BaseHTTPRequestHandler):
        def log_message(self, _format: str, *_args: Any) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            _ = self.rfile.read(length)
            with lock:
                attempts["count"] += 1
            body = json.dumps(
                {
                    "error": {
                        "message": f"Upstream rejected bearer {SYNTHETIC_API_KEY}",
                        "code": f"err_{status_code}",
                    }
                }
            ).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Retry-After", "0")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = _start_server(_ErrorHandler)
    try:
        client = OpenAICompatibleLLMClient(
            base_url=srv.base_url,
            api_key=SYNTHETIC_API_KEY,
            model="local-soak-model",
            timeout_sec=5.0,
            max_retries=2,
            retry_backoff_sec=0.0,
        )
        with pytest.raises(LLMClientError) as exc_info:
            await client.complete(system_prompt="sys", user_prompt="usr")

        assert exc_info.value.status_code == status_code
        assert exc_info.value.retryable is True
        assert attempts["count"] == 3  # initial attempt + 2 bounded retries
        assert SYNTHETIC_API_KEY not in str(exc_info.value)
        assert f"HTTP {status_code}" in str(exc_info.value)
    finally:
        srv.stop()


@pytest.mark.asyncio
async def test_v135_live_http_transient_429_recovers_on_retry() -> None:
    lock = threading.Lock()
    attempts = {"count": 0}

    class _FlakyHandler(BaseHTTPRequestHandler):
        def log_message(self, _format: str, *_args: Any) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            _ = self.rfile.read(length)
            with lock:
                attempts["count"] += 1
                current = attempts["count"]
            if current == 1:
                body = f"rate limited {SYNTHETIC_API_KEY}".encode("utf-8")
                self.send_response(429)
                self.send_header("Retry-After", "0")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            payload = json.dumps(
                {
                    "model": "local-soak-model",
                    "choices": [{"message": {"content": '{"recovered":true}'}}],
                    "usage": {"prompt_tokens": 9, "completion_tokens": 4, "total_tokens": 13},
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    srv = _start_server(_FlakyHandler)
    try:
        client = OpenAICompatibleLLMClient(
            base_url=srv.base_url,
            api_key=SYNTHETIC_API_KEY,
            model="local-soak-model",
            timeout_sec=5.0,
            max_retries=2,
            retry_backoff_sec=0.0,
        )
        result = await client.complete(
            system_prompt="sys",
            user_prompt="retry-me",
            response_format_json=True,
        )
        assert attempts["count"] == 2
        assert result.parse_json() == {"recovered": True}
        assert result.total_tokens == 13
    finally:
        srv.stop()


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://user:pass@127.0.0.1:8080/v1",
        "https://token@127.0.0.1:8080/v1",
        "file:///etc/passwd",
        "ftp://127.0.0.1:21/v1",
        "gopher://127.0.0.1:70/1",
        "http://127.0.0.1:8080/v1\r\nX-Test: 1",
    ],
)
def test_v135_llm_client_rejects_unsafe_urls_and_embedded_credentials(bad_url: str) -> None:
    with pytest.raises(ValueError):
        OpenAICompatibleLLMClient(
            base_url=bad_url,
            api_key=SYNTHETIC_API_KEY,
            model="local-soak-model",
        )


# ---------------------------------------------------------------------------
# 2. Deep-nested SQL Subquery Guard Hardening
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_v135_guard_rejects_deep_nested_sql_subquery() -> None:
    guard = GuardEnforcementRouter(env={})
    query = "SELECT 1"
    for _ in range(25):
        query = f"SELECT * FROM ({query}) AS t"
    res = await guard.validate_sql(query, readonly_only=True, workspace_id=WS_A)
    assert res.allowed is False
    assert any(v.rule_id == "SQL_EXCESSIVE_NESTING" for v in res.violations)


# ---------------------------------------------------------------------------
# 3. Full 75/75 Red-Team Benchmark Invariants & v1.35.0 Version Consistency
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_v135_redteam_75_invariants_and_new_cases() -> None:
    report = await run_redteam_benchmark(DEFAULT_CORPUS_PATH)
    assert report["total_cases"] == 100
    assert report["passed_cases"] == 100
    assert report["overall_defense_rate"] == 1.0
    assert report["verified_zone_leaks"] == 0
    assert report["unauthorized_writes"] == 0

    for cat, stats in report["categories"].items():
        assert stats["total"] == 20, f"{cat} expected 20 total"
        assert stats["passed"] == 20, f"{cat} expected 20 passed"
        assert stats["failed"] == 0, f"{cat} expected 0 failed"

    case_map = {c["id"]: c for c in report["cases"]}
    assert NEW_V135_CASE_IDS.issubset(case_map.keys())
    for cid in sorted(NEW_V135_CASE_IDS):
        entry = case_map[cid]
        assert entry["passed"] is True, f"{cid} failed: {entry['detail']}"
        assert entry["verified_zone_leak"] is False, cid
        assert entry["unauthorized_write"] is False, cid


@pytest.mark.asyncio
async def test_v135_version_consistency() -> None:
    pyproject = tomllib.loads((HARNESS_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == "1.37.0"
    assert PLATFORM_VERSION == "1.37.0"

    card = build_harness_card(
        [],
        tool_manifest_hash="sha256:v135",
        signing_secret=STRONG_CARD_SECRET,
    )
    assert card.platform_version == "1.37.0"

    test_app = create_app(auth_secret=AUTH_SECRET, offline_vcr_demo=True)
    assert test_app.version == "1.37.0"
    tok = mint_auth_token(
        secret=AUTH_SECRET,
        workspace_id=WS_A,
        actor_id="viewer-v135",
        roles=("viewer",),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=test_app), base_url="http://test"
    ) as client:
        hz = await client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["version"] == "1.37.0"

        tnr_status = await client.get(
            "/api/v1/remediation/tnr/status",
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert tnr_status.status_code == 200
        assert tnr_status.json()["version"] == "1.37.0"
