"""Security and observability tests for v1.12.0:
- Strict canonical unpadded base64url verification (Go RawURLEncoding.Strict parity).
- X-Request-ID sanitization, correlation state, and response echoing.
- Bounded Prometheus /metrics path templates and series cardinality cap.
- Version bump to 1.12.0 across pyproject.toml, /healthz, and /api/v1/remediation/tnr/status.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import tomllib
from pathlib import Path
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi import Request

from app.api.auth import _b64url_decode, _b64url_encode, mint_auth_token, verify_auth_token
from app.api.main import create_app, sanitize_request_id
from app.shared.metrics import (
    HTTP_OVERFLOW_SERIES_KEY,
    MAX_HTTP_REQUEST_SERIES,
    IntermindMetricsRegistry,
)
from evals.harness_card import PLATFORM_VERSION

AUTH_SECRET = "v112-test-auth-secret-0123456789abcdef"
WS_A = UUID("01944000-0000-7000-8000-000000000001")
_B64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
_SAFE_REQ_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,128}")


def _flip_trailing_padding_bit(b64: str) -> str:
    """Flip the lowest unused padding bit of an unpadded base64url segment (len % 4 in {2, 3})."""
    assert len(b64) % 4 in (2, 3), f"segment length {len(b64)} has no padding bits"
    last_idx = _B64URL_ALPHABET.index(b64[-1])
    # Non-zero trailing bit produces identical decoded bytes under non-strict decoders.
    flipped_char = _B64URL_ALPHABET[last_idx ^ 0x01]
    assert flipped_char != b64[-1]
    return b64[:-1] + flipped_char


def _mint_payload_with_padding_bits() -> tuple[str, str, str]:
    """Find an actor_id whose canonical token has trailing padding bits in both payload and sig."""
    for pad_len in range(1, 5):
        token = mint_auth_token(
            secret=AUTH_SECRET,
            workspace_id=WS_A,
            actor_id="op" + ("x" * pad_len),
            roles=("operator",),
            ttl_seconds=600,
        )
        payload_b64, sig_b64 = token.split(".")
        if len(payload_b64) % 4 in (2, 3) and len(sig_b64) % 4 in (2, 3):
            return token, payload_b64, sig_b64
    raise AssertionError("Failed to generate payload with trailing base64url padding bits")


def test_strict_b64url_decode_rejects_non_canonical_and_invalid_inputs() -> None:
    # Valid round-trips
    for sample in (b"", b"a", b"ab", b"abc", b"\x00\xff\xfe\xfd"):
        encoded = _b64url_encode(sample)
        if not encoded:
            with pytest.raises(ValueError):
                _b64url_decode(encoded)
        else:
            assert _b64url_decode(encoded) == sample

    # Invalid length (len % 4 == 1), padding, non-alphabet, whitespace, trailing newline
    for bad in (
        "",
        "a",
        "abcde",
        "YQ==",
        "YWI=",
        "ab+c",
        "ab/c",
        "ab!c",
        "ab c",
        "ab\tc",
        "ab\n",
        "ab\r\n",
        " ab",
        "ab ",
        "AB",  # decodes to b"\x00" whose canonical encoding is "AA"
        "AAB",  # decodes to b"\x00\x00" whose canonical encoding is "AAA"
    ):
        with pytest.raises(ValueError):
            _b64url_decode(bad)


def test_verify_auth_token_strict_canonical_base64url_and_whitespace() -> None:
    token, payload_b64, sig_b64 = _mint_payload_with_padding_bits()

    # Valid minted token passes
    principal = verify_auth_token(token, secret=AUTH_SECRET)
    assert principal is not None
    assert principal.workspace_id == str(WS_A)
    assert principal.roles == ("operator",)

    # 1. Flip non-canonical trailing padding bit on signature
    # Confirm non-strict base64url decode would yield the SAME raw bytes
    malleable_sig = _flip_trailing_padding_bit(sig_b64)
    raw_sig_orig = base64.urlsafe_b64decode(sig_b64 + "=" * (-len(sig_b64) % 4))
    raw_sig_flip = base64.urlsafe_b64decode(malleable_sig + "=" * (-len(malleable_sig) % 4))
    assert raw_sig_orig == raw_sig_flip
    assert verify_auth_token(f"{payload_b64}.{malleable_sig}", secret=AUTH_SECRET) is None

    # 2. Flip non-canonical trailing padding bit on payload (both with original sig and re-signed!)
    malleable_payload = _flip_trailing_padding_bit(payload_b64)
    raw_p_orig = base64.urlsafe_b64decode(payload_b64 + "=" * (-len(payload_b64) % 4))
    raw_p_flip = base64.urlsafe_b64decode(malleable_payload + "=" * (-len(malleable_payload) % 4))
    assert raw_p_orig == raw_p_flip
    assert verify_auth_token(f"{malleable_payload}.{sig_b64}", secret=AUTH_SECRET) is None

    resigned_sig = _b64url_encode(
        hmac.new(
            AUTH_SECRET.encode("utf-8"),
            malleable_payload.encode("ascii"),
            hashlib.sha256,
        ).digest()
    )
    assert verify_auth_token(f"{malleable_payload}.{resigned_sig}", secret=AUTH_SECRET) is None

    # 3. Explicit '=' padding on either segment rejected
    padded_payload = payload_b64 + ("=" * (-len(payload_b64) % 4))
    padded_sig = sig_b64 + ("=" * (-len(sig_b64) % 4))
    assert verify_auth_token(f"{padded_payload}.{sig_b64}", secret=AUTH_SECRET) is None
    assert verify_auth_token(f"{payload_b64}.{padded_sig}", secret=AUTH_SECRET) is None

    # 4. Non-alphabet characters rejected (+, /, !, whitespace)
    for ch in ("+", "/", "!", " ", "\t", "\n"):
        assert verify_auth_token(f"{payload_b64}{ch}.{sig_b64}", secret=AUTH_SECRET) is None
        assert verify_auth_token(f"{payload_b64}.{sig_b64}{ch}", secret=AUTH_SECRET) is None

    # 5. Leading/trailing whitespace and malformed segment counts rejected
    for bad_tok in (
        f" {token}",
        f"{token} ",
        f"\t{token}",
        f"{token}\n",
        f"{payload_b64}",
        f"{payload_b64}.{sig_b64}.extra",
        f".{sig_b64}",
        f"{payload_b64}.",
    ):
        assert verify_auth_token(bad_tok, secret=AUTH_SECRET) is None


def test_sanitize_request_id_unit() -> None:
    assert sanitize_request_id("req-123.abc_XYZ") == "req-123.abc_XYZ"
    assert sanitize_request_id("a" * 128) == "a" * 128

    for bad in (
        None,
        "",
        "a" * 129,
        "req\r\nX-Injected: true",
        "req\n",
        "req with space",
        "req;drop",
        "req/path",
        "req:colon",
    ):
        sanitized = sanitize_request_id(bad)
        assert sanitized != bad
        assert _SAFE_REQ_ID_RE.fullmatch(sanitized)
        assert len(sanitized) == 32


@pytest.mark.asyncio
async def test_x_request_id_middleware_echo_sanitize_and_generate() -> None:
    isolated = IntermindMetricsRegistry()
    app = create_app(auth_secret=AUTH_SECRET, metrics=isolated)
    seen_state_ids: list[str] = []

    @app.get("/_test/reqid")
    async def _echo_state_id(request: Request) -> dict[str, str]:
        rid = request.state.request_id
        seen_state_ids.append(rid)
        return {"request_id": rid}

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        # 1. Valid client ID echoed and stored on request.state.request_id
        valid_id = "trace_01.alpha-beta_99"
        r1 = await client.get("/_test/reqid", headers={"X-Request-ID": valid_id})
        assert r1.status_code == 200
        assert r1.headers["x-request-id"] == valid_id
        assert r1.json()["request_id"] == valid_id

        # 2. Missing header generates a fresh safe ID
        r2 = await client.get("/healthz")
        assert r2.status_code == 200
        gen_id = r2.headers["x-request-id"]
        assert _SAFE_REQ_ID_RE.fullmatch(gen_id)
        assert len(gen_id) == 32

        # 3. Malicious / oversized / whitespace / invalid-char headers replaced
        for bad_id in (
            "bad id with spaces",
            "x" * 129,
            "bad!@#header",
            "",
        ):
            rb = await client.get("/_test/reqid", headers={"X-Request-ID": bad_id})
            assert rb.status_code == 200
            echoed = rb.headers["x-request-id"]
            assert echoed != bad_id
            assert _SAFE_REQ_ID_RE.fullmatch(echoed)
            assert rb.json()["request_id"] == echoed

        # 4. Also present on 404 responses
        r404 = await client.get("/api/v1/does-not-exist", headers={"X-Request-ID": "valid-404-id"})
        assert r404.status_code == 404
        assert r404.headers["x-request-id"] == "valid-404-id"

    assert len(seen_state_ids) == 5

    # 5. Raw ASGI test for CRLF & NUL control-char injection (httpx rejects raw CRLF/NUL client-side)
    for raw_bad in (b"abc\r\nX-Evil: 1", b"evil\x00null", b"bad\nline"):
        sent_headers: list[tuple[bytes, bytes]] = []

        async def _send(message: dict[str, object]) -> None:
            if message.get("type") == "http.response.start":
                sent_headers.extend(message.get("headers", []))  # type: ignore[arg-type]

        async def _receive() -> dict[str, object]:
            return {"type": "http.request", "body": b"", "more_body": False}

        scope: dict[str, object] = {
            "type": "http",
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": "/healthz",
            "raw_path": b"/healthz",
            "query_string": b"",
            "headers": [(b"x-request-id", raw_bad)],
            "client": ("127.0.0.1", 12345),
            "server": ("test", 80),
        }
        await app(scope, _receive, _send)
        req_id_headers = [v.decode("ascii") for k, v in sent_headers if k.lower() == b"x-request-id"]
        assert len(req_id_headers) == 1
        assert "\r" not in req_id_headers[0]
        assert "\n" not in req_id_headers[0]
        assert "\x00" not in req_id_headers[0]
        assert _SAFE_REQ_ID_RE.fullmatch(req_id_headers[0])


@pytest.mark.asyncio
async def test_metrics_404_cardinality_collapses_to_unmatched_and_caps_series() -> None:
    isolated = IntermindMetricsRegistry()
    app = create_app(auth_secret=AUTH_SECRET, metrics=isolated)
    token = mint_auth_token(
        secret=AUTH_SECRET,
        workspace_id=WS_A,
        actor_id="viewer-1",
        roles=("viewer",),
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        probe_ids = [uuid4().hex for _ in range(50)]
        for pid in probe_ids:
            resp = await client.get(f"/api/v1/nonexistent-{pid}")
            assert resp.status_code == 404

        # Matched dynamic route uses FastAPI route template, never raw entity URN.
        await client.get(
            "/api/v1/memory/entities/urn:k8s:prod:checkout/deployment/api-123/timeline",
            headers={"Authorization": f"Bearer {token}"},
        )

        metrics_resp = await client.get("/metrics")
        assert metrics_resp.status_code == 200
        body = metrics_resp.text

    assert 'intermind_http_requests_total{method="GET",path="unmatched",status="404"} 50' in body
    assert (
        'intermind_http_requests_total{method="GET",path="/api/v1/memory/entities/{entity_urn:path}/timeline",status="200"} 1'
        in body
    )
    assert "api-123" not in body
    for pid in probe_ids:
        assert pid not in body

    # Verify default cap is 2048 and overflow folds cleanly into "__overflow__".
    assert MAX_HTTP_REQUEST_SERIES == 2048
    capped_reg = IntermindMetricsRegistry()
    for i in range(MAX_HTTP_REQUEST_SERIES + 100):
        capped_reg.record_http_request(
            method="GET",
            path=f"/synthetic/path/{i}",
            status=200,
            duration_seconds=0.001,
        )
    rendered = capped_reg.render_prometheus()
    series_lines = [
        line for line in rendered.splitlines() if line.startswith("intermind_http_requests_total{")
    ]
    assert len(series_lines) == MAX_HTTP_REQUEST_SERIES
    assert HTTP_OVERFLOW_SERIES_KEY == ("OTHER", "__overflow__", "__overflow__")
    # First 2047 distinct keys + 101 overflowed keys (2048th through 2148th)
    assert (
        'intermind_http_requests_total{method="OTHER",path="__overflow__",status="__overflow__"} 101'
        in rendered
    )


@pytest.mark.asyncio
async def test_v112_version_reported_consistently() -> None:
    pyproject = tomllib.loads(
        (Path(__file__).resolve().parent.parent / "pyproject.toml").read_text(encoding="utf-8")
    )
    assert pyproject["project"]["version"] == "1.18.0"
    assert PLATFORM_VERSION == "1.18.0"

    app = create_app(auth_secret=AUTH_SECRET)
    assert app.version == "1.18.0"
    token = mint_auth_token(
        secret=AUTH_SECRET,
        workspace_id=WS_A,
        actor_id="viewer-v112",
        roles=("viewer",),
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        hz = await client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["version"] == "1.18.0"

        tnr_status = await client.get(
            "/api/v1/remediation/tnr/status",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert tnr_status.status_code == 200
        assert tnr_status.json()["version"] == "1.18.0"
