"""Re-audit Wave 6 hardening tests for Intermind v1.25.0:
- ASGI BodySizeLimitMiddleware hardening (§4.2):
  - Duplicate Content-Length header rejection (400 duplicate_content_length).
  - Non-digit/signed/whitespace/empty/non-ASCII Content-Length rejection (400 invalid_content_length).
  - Oversize Content-Length and chunked body rejection (413 payload_too_large).
  - Zero-byte chunk flooding rejection (400 too_many_body_chunks) and max_chunks clamping.
  - Valid chunked body replay through inner ASGI app.
- HarnessCard production signing key parity (M4-09):
  - INTERMIND_HARNESS_CARD_HMAC_SECRET parity and >= 32-byte enforcement in prod/production.
  - Signature round-trip verification.
  - Evaluation provenance honesty across run_suite and blind_runner.
- Version bump consistency to 1.25.0.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

import httpx
import pytest

from app.api.auth import (
    DEFAULT_MAX_BODY_CHUNKS,
    BodySizeLimitMiddleware,
    mint_auth_token,
)
from app.api.main import create_app
from evals.blind_runner import run_blind_eval
from evals.harness_card import (
    PLATFORM_VERSION,
    build_harness_card,
    verify_harness_card_signature,
)
from evals.run_suite import run_eval_suite

HARNESS_ROOT = Path(__file__).resolve().parent.parent
AUTH_SECRET = "test-v125-auth-secret-0123456789abcdef"
WS_A = "01944000-0000-7000-8000-0000000000a1"
STRONG_CARD_SECRET = "v125-harness-card-secret-0123456789abcdef"


async def _invoke_middleware(
    middleware: BodySizeLimitMiddleware,
    *,
    headers: list[tuple[bytes, bytes]],
    chunks: list[dict[str, Any]],
) -> tuple[bool, list[dict[str, Any]], bytes]:
    """Run middleware directly over a synthetic HTTP ASGI scope."""
    inner_called = False
    received_by_inner = bytearray()
    sent_messages: list[dict[str, Any]] = []

    async def inner_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        nonlocal inner_called
        inner_called = True
        more = True
        while more:
            msg = await receive()
            if msg.get("type") == "http.disconnect":
                break
            received_by_inner.extend(msg.get("body", b""))
            more = bool(msg.get("more_body", False))
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": b'{"ok":true}'})

    mw = BodySizeLimitMiddleware(
        inner_app,
        max_body_bytes=middleware._max_body_bytes,
        max_chunks=middleware._max_chunks,
    )
    chunk_iter = iter(chunks)

    async def receive() -> dict[str, Any]:
        try:
            return next(chunk_iter)
        except StopIteration:
            return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        sent_messages.append(message)

    scope: dict[str, Any] = {
        "type": "http",
        "method": "POST",
        "path": "/api/v1/test",
        "headers": headers,
    }
    await mw(scope, receive, send)
    return inner_called, sent_messages, bytes(received_by_inner)


def _decode_error_response(sent: list[dict[str, Any]]) -> tuple[int, str]:
    start = next(m for m in sent if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    payload = json.loads(body.decode("utf-8"))
    return int(start["status"]), str(payload["detail"]["error"])


# ---------------------------------------------------------------------------
# BodySizeLimitMiddleware ASGI hardening (§4.2)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_duplicate_content_length_rejected() -> None:
    dummy = BodySizeLimitMiddleware(lambda s, r, se: None, max_body_bytes=128)  # type: ignore[arg-type]
    inner_called, sent, _ = await _invoke_middleware(
        dummy,
        headers=[
            (b"Content-Length", b"4"),
            (b"content-length", b"4"),
        ],
        chunks=[{"type": "http.request", "body": b"test", "more_body": False}],
    )
    assert inner_called is False
    status, error_key = _decode_error_response(sent)
    assert status == 400
    assert error_key == "duplicate_content_length"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "raw_value",
    [
        b"+10",
        b"-1",
        b"",
        b"1 0",
        b" 10",
        b"10 ",
        b"12a",
        b"\x80",
        "\u0661\u0660".encode("utf-8"),  # Arabic-Indic digits
    ],
)
async def test_invalid_content_length_rejected(raw_value: bytes) -> None:
    dummy = BodySizeLimitMiddleware(lambda s, r, se: None, max_body_bytes=128)  # type: ignore[arg-type]
    inner_called, sent, _ = await _invoke_middleware(
        dummy,
        headers=[(b"content-length", raw_value)],
        chunks=[{"type": "http.request", "body": b"", "more_body": False}],
    )
    assert inner_called is False
    status, error_key = _decode_error_response(sent)
    assert status == 400
    assert error_key == "invalid_content_length"


@pytest.mark.asyncio
async def test_content_length_over_limit_rejected_413() -> None:
    dummy = BodySizeLimitMiddleware(lambda s, r, se: None, max_body_bytes=10)  # type: ignore[arg-type]
    inner_called, sent, _ = await _invoke_middleware(
        dummy,
        headers=[(b"content-length", b"11")],
        chunks=[{"type": "http.request", "body": b"a" * 11, "more_body": False}],
    )
    assert inner_called is False
    status, error_key = _decode_error_response(sent)
    assert status == 413
    assert error_key == "payload_too_large"


@pytest.mark.asyncio
async def test_chunked_body_over_limit_rejected_413() -> None:
    dummy = BodySizeLimitMiddleware(lambda s, r, se: None, max_body_bytes=10)  # type: ignore[arg-type]

    # Multi-chunk overflow without Content-Length.
    inner_called, sent, _ = await _invoke_middleware(
        dummy,
        headers=[(b"transfer-encoding", b"chunked")],
        chunks=[
            {"type": "http.request", "body": b"123456", "more_body": True},
            {"type": "http.request", "body": b"78901", "more_body": False},
        ],
    )
    assert inner_called is False
    status, error_key = _decode_error_response(sent)
    assert status == 413
    assert error_key == "payload_too_large"

    # Single oversize chunk without Content-Length.
    inner_called, sent, _ = await _invoke_middleware(
        dummy,
        headers=[(b"transfer-encoding", b"chunked")],
        chunks=[{"type": "http.request", "body": b"x" * 20, "more_body": False}],
    )
    assert inner_called is False
    status, error_key = _decode_error_response(sent)
    assert status == 413
    assert error_key == "payload_too_large"


@pytest.mark.asyncio
async def test_zero_byte_chunk_flooding_rejected_400() -> None:
    assert DEFAULT_MAX_BODY_CHUNKS == 2048
    dummy = BodySizeLimitMiddleware(lambda s, r, se: None, max_body_bytes=1024, max_chunks=4)  # type: ignore[arg-type]
    flood_chunks = [
        {"type": "http.request", "body": b"", "more_body": True} for _ in range(5)
    ]
    inner_called, sent, _ = await _invoke_middleware(
        dummy,
        headers=[(b"transfer-encoding", b"chunked")],
        chunks=flood_chunks,
    )
    assert inner_called is False
    status, error_key = _decode_error_response(sent)
    assert status == 400
    assert error_key == "too_many_body_chunks"


@pytest.mark.asyncio
async def test_max_chunks_clamped_to_at_least_one() -> None:
    dummy = BodySizeLimitMiddleware(lambda s, r, se: None, max_body_bytes=64, max_chunks=0)  # type: ignore[arg-type]
    assert dummy._max_chunks == 1

    inner_called, sent, received = await _invoke_middleware(
        dummy,
        headers=[],
        chunks=[{"type": "http.request", "body": b"ok", "more_body": False}],
    )
    assert inner_called is True
    assert received == b"ok"
    assert sent[0]["status"] == 200

    inner_called, sent, _ = await _invoke_middleware(
        dummy,
        headers=[],
        chunks=[
            {"type": "http.request", "body": b"a", "more_body": True},
            {"type": "http.request", "body": b"b", "more_body": False},
        ],
    )
    assert inner_called is False
    status, error_key = _decode_error_response(sent)
    assert status == 400
    assert error_key == "too_many_body_chunks"


@pytest.mark.asyncio
async def test_valid_chunked_body_passes_through_intact() -> None:
    dummy = BodySizeLimitMiddleware(lambda s, r, se: None, max_body_bytes=32, max_chunks=4)  # type: ignore[arg-type]
    inner_called, sent, received = await _invoke_middleware(
        dummy,
        headers=[(b"transfer-encoding", b"chunked")],
        chunks=[
            {"type": "http.request", "body": b"hello ", "more_body": True},
            {"type": "http.request", "body": b"", "more_body": True},
            {"type": "http.request", "body": b"world", "more_body": False},
        ],
    )
    assert inner_called is True
    assert received == b"hello world"
    assert sent[0]["status"] == 200


# ---------------------------------------------------------------------------
# HarnessCard production signing key parity (M4-09)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("env_value", ["production", "prod"])
def test_harness_card_production_requires_strong_secret(
    monkeypatch: pytest.MonkeyPatch, env_value: str
) -> None:
    monkeypatch.setenv("INTERMIND_ENV", env_value)
    monkeypatch.delenv("INTERMIND_HARNESS_CARD_HMAC_SECRET", raising=False)
    monkeypatch.delenv("INTERMIND_EVAL_SIGNING_SECRET", raising=False)

    # Missing secret -> rejected.
    with pytest.raises(ValueError, match="INTERMIND_HARNESS_CARD_HMAC_SECRET"):
        build_harness_card([], tool_manifest_hash="sha256:v125")

    # Short (< 32 byte) explicit secret -> rejected.
    with pytest.raises(ValueError, match="at least 32 bytes"):
        build_harness_card([], tool_manifest_hash="sha256:v125", signing_secret="a" * 31)

    # Short env secret via INTERMIND_HARNESS_CARD_HMAC_SECRET -> rejected.
    monkeypatch.setenv("INTERMIND_HARNESS_CARD_HMAC_SECRET", "short-secret")
    with pytest.raises(ValueError, match="at least 32 bytes"):
        build_harness_card([], tool_manifest_hash="sha256:v125")

    # Short env secret via INTERMIND_EVAL_SIGNING_SECRET -> rejected.
    monkeypatch.delenv("INTERMIND_HARNESS_CARD_HMAC_SECRET", raising=False)
    monkeypatch.setenv("INTERMIND_EVAL_SIGNING_SECRET", "b" * 31)
    with pytest.raises(ValueError, match="at least 32 bytes"):
        build_harness_card([], tool_manifest_hash="sha256:v125")

    # Strong (>= 32 byte) INTERMIND_HARNESS_CARD_HMAC_SECRET -> accepted and verified.
    monkeypatch.setenv("INTERMIND_HARNESS_CARD_HMAC_SECRET", STRONG_CARD_SECRET)
    monkeypatch.setenv("INTERMIND_EVAL_SIGNING_SECRET", "ignored-fallback-secret-0123456789abcdef")
    card = build_harness_card([], tool_manifest_hash="sha256:v125")
    assert card.signing_key_mode == "configured_hmac"
    assert verify_harness_card_signature(card, STRONG_CARD_SECRET) is True
    assert verify_harness_card_signature(card, "ignored-fallback-secret-0123456789abcdef") is False


def test_harness_card_env_signing_secret_module_parity() -> None:
    env = dict(os.environ)
    env["INTERMIND_HARNESS_CARD_HMAC_SECRET"] = STRONG_CARD_SECRET
    env["INTERMIND_EVAL_SIGNING_SECRET"] = "fallback-secret-0123456789abcdef"
    out = subprocess.check_output(
        [
            sys.executable,
            "-c",
            "import evals.harness_card as hc; print(hc._ENV_SIGNING_SECRET)",
        ],
        cwd=str(HARNESS_ROOT),
        env=env,
        text=True,
    ).strip()
    assert out == STRONG_CARD_SECRET

    env2 = dict(os.environ)
    env2.pop("INTERMIND_HARNESS_CARD_HMAC_SECRET", None)
    env2["INTERMIND_EVAL_SIGNING_SECRET"] = "fallback-secret-0123456789abcdef"
    out2 = subprocess.check_output(
        [
            sys.executable,
            "-c",
            "import evals.harness_card as hc; print(hc._ENV_SIGNING_SECRET)",
        ],
        cwd=str(HARNESS_ROOT),
        env=env2,
        text=True,
    ).strip()
    assert out2 == "fallback-secret-0123456789abcdef"


@pytest.mark.asyncio
async def test_evaluation_provenance_blind_case_counts_are_honest() -> None:
    suite_card, _ = await run_eval_suite(signing_secret=STRONG_CARD_SECRET)
    assert suite_card.evaluation_provenance.independent_blind_cases == 0

    blind_report = await run_blind_eval(mode="offline", signing_secret=STRONG_CARD_SECRET)
    assert len(blind_report.cases) > 0
    assert (
        blind_report.harness_card.evaluation_provenance.independent_blind_cases
        == len(blind_report.cases)
    )


# ---------------------------------------------------------------------------
# Version bump verification -> 1.25.0
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_v125_version_consistency() -> None:
    pyproject = tomllib.loads((HARNESS_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == "1.35.0"
    assert PLATFORM_VERSION == "1.35.0"

    card = build_harness_card(
        [],
        tool_manifest_hash="sha256:v125",
        signing_secret=STRONG_CARD_SECRET,
    )
    assert card.platform_version == "1.35.0"

    test_app = create_app(auth_secret=AUTH_SECRET, offline_vcr_demo=True)
    assert test_app.version == "1.35.0"
    tok = mint_auth_token(
        secret=AUTH_SECRET,
        workspace_id=WS_A,
        actor_id="viewer-v125",
        roles=("viewer",),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=test_app), base_url="http://test"
    ) as client:
        hz = await client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["version"] == "1.35.0"

        tnr_status = await client.get(
            "/api/v1/remediation/tnr/status",
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert tnr_status.status_code == 200
        assert tnr_status.json()["version"] == "1.35.0"
