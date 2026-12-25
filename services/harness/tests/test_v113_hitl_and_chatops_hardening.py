"""Security and hardening tests for v1.13.0:
- Strict canonical unpadded base64url HITL approval token verification (Go RawURLEncoding.Strict parity).
- O(1) amortized head-eviction ReplayNonceCache (including non-monotonic clock safety).
- Hardened verify_callback_hmac edge cases (empty/whitespace secret, past/future skew,
  tampered body/route/provider/nonce, non-hex/non-ASCII signature, non-bypassable nonce_cache).
- Version bump to 1.13.0 across pyproject.toml, /healthz, /api/v1/remediation/tnr/status, and HarnessCard.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import tomllib
from pathlib import Path
from uuid import UUID

import httpx
import pytest

from app.api.auth import mint_auth_token
from app.api.main import create_app
from app.chatops.adapters import (
    ReplayNonceCache,
    compute_callback_hmac,
    verify_callback_hmac,
)
from app.investigation.tnr_saga import (
    HITLApprovalRegistry,
    HITLApprovalRequiredError,
    _b64url_decode,
    _b64url_encode,
    compute_args_hash,
)
from evals.harness_card import PLATFORM_VERSION, build_harness_card

AUTH_SECRET = "v113-test-auth-secret-0123456789abcdef"
HITL_SECRET = "v113-test-hitl-secret-0123456789abcdef"
CHATOPS_SECRET = "v113-test-chatops-secret-0123456789abcdef"
WS_A = UUID("01944000-0000-7000-8000-000000000001")
_B64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def _flip_trailing_padding_bit(b64: str) -> str:
    """Flip the lowest unused padding bit of an unpadded base64url segment (len % 4 in {2, 3})."""
    assert len(b64) % 4 in (2, 3), f"segment length {len(b64)} has no padding bits"
    last_idx = _B64URL_ALPHABET.index(b64[-1])
    flipped_char = _B64URL_ALPHABET[last_idx ^ 0x01]
    assert flipped_char != b64[-1]
    return b64[:-1] + flipped_char


def _register_and_approve(
    registry: HITLApprovalRegistry,
    *,
    txn_id: str,
    requested_by: str = "alice",
    approved_by: str = "bob",
    capability: str = "k8s.rollout_rollback",
    target_version: str = "checkout-api:rev41",
    args_hash: str | None = None,
    now: float = 1_766_385_600.0,
) -> tuple[str, str]:
    effective_hash = args_hash or compute_args_hash({"revision": 41})
    registry.create_proposal(
        workspace_id=str(WS_A),
        incident_id="inc_v113_hitl",
        requested_by=requested_by,
        capability=capability,
        target_urn="urn:k8s:prod:checkout/deployment/checkout-api",
        target_version=target_version,
        args_hash=effective_hash,
        txn_id=txn_id,
        now=now,
    )
    token = registry.approve(
        txn_id=txn_id,
        workspace_id=str(WS_A),
        approver_id=approved_by,
        capability=capability,
        target_version=target_version,
        args_hash=effective_hash,
        now=now,
    )
    return token, effective_hash


def _mint_hitl_token_with_padding_bits(
    registry: HITLApprovalRegistry,
    *,
    now: float = 1_766_385_600.0,
) -> tuple[str, str, str, str, str]:
    """Find a HITL token whose payload_b64 and sig_b64 both carry trailing padding bits."""
    for idx in range(1, 20):
        txn_id = f"tnr_pad_{'x' * idx}"
        args_hash = compute_args_hash({"revision": 41, "pad": idx})
        token, effective_hash = _register_and_approve(
            registry,
            txn_id=txn_id,
            args_hash=args_hash,
            now=now,
        )
        payload_b64, sig_b64 = token.split(".")
        if len(payload_b64) % 4 in (2, 3) and len(sig_b64) % 4 in (2, 3):
            return txn_id, effective_hash, token, payload_b64, sig_b64
    raise AssertionError("Failed to generate HITL token with padding bits on both segments")


def test_hitl_b64url_decode_strict_canonical_and_invalid_inputs() -> None:
    for sample in (b"a", b"ab", b"abc", b"\x00\xff\xfe\xfd"):
        encoded = _b64url_encode(sample)
        assert _b64url_decode(encoded) == sample

    for bad in (
        None,
        123,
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
            _b64url_decode(bad)  # type: ignore[arg-type]


@pytest.mark.asyncio
async def test_hitl_verify_and_consume_rejects_malleable_encoding_and_consumes_once() -> None:
    now = 1_766_385_600.0
    registry = HITLApprovalRegistry(secret=HITL_SECRET)
    txn_id, args_hash, token, payload_b64, sig_b64 = _mint_hitl_token_with_padding_bits(
        registry,
        now=now,
    )

    # 1. Flip trailing padding bit on signature (same raw bytes under non-strict decoder)
    malleable_sig = _flip_trailing_padding_bit(sig_b64)
    assert base64.urlsafe_b64decode(sig_b64 + "=" * (-len(sig_b64) % 4)) == base64.urlsafe_b64decode(
        malleable_sig + "=" * (-len(malleable_sig) % 4)
    )

    # 2. Flip trailing padding bit on payload (both with original sig and re-signed!)
    malleable_payload = _flip_trailing_padding_bit(payload_b64)
    assert base64.urlsafe_b64decode(
        payload_b64 + "=" * (-len(payload_b64) % 4)
    ) == base64.urlsafe_b64decode(malleable_payload + "=" * (-len(malleable_payload) % 4))
    resigned_sig = _b64url_encode(
        hmac.new(
            HITL_SECRET.encode("utf-8"),
            malleable_payload.encode("ascii"),
            hashlib.sha256,
        ).digest()
    )

    # 3. Explicit padding, whitespace, non-alphabet, and non-ASCII characters
    bad_tokens = [
        f"{payload_b64}.{malleable_sig}",
        f"{malleable_payload}.{sig_b64}",
        f"{malleable_payload}.{resigned_sig}",
        f"{payload_b64}.{sig_b64}=",
        f"{payload_b64}=.{sig_b64}",
        f" {token}",
        f"{token} ",
        f"\t{token}\n",
        f"{payload_b64[:-1]}+.{sig_b64}",
        f"{payload_b64}.{sig_b64[:-1]}/",
        f"{payload_b64}.{'é' * 43}",
        f"{'é' * 20}.{sig_b64}",
        f"{payload_b64}.",
        f".{sig_b64}",
        "",
        "   ",
        None,
    ]
    for bad in bad_tokens:
        with pytest.raises(HITLApprovalRequiredError):
            await registry.verify_and_consume(
                bad,
                txn_id=txn_id,
                workspace_id=str(WS_A),
                capability="k8s.rollout_rollback",
                target_version="checkout-api:rev41",
                args_hash=args_hash,
                now=now,
            )

    # 4. None of the invalid attempts consumed the valid token; valid token consumes exactly once.
    approved_by = await registry.verify_and_consume(
        token,
        txn_id=txn_id,
        workspace_id=str(WS_A),
        capability="k8s.rollout_rollback",
        target_version="checkout-api:rev41",
        args_hash=args_hash,
        now=now,
    )
    assert approved_by == "bob"

    # 5. Replay on second use MUST be rejected.
    with pytest.raises(HITLApprovalRequiredError, match="already consumed"):
        await registry.verify_and_consume(
            token,
            txn_id=txn_id,
            workspace_id=str(WS_A),
            capability="k8s.rollout_rollback",
            target_version="checkout-api:rev41",
            args_hash=args_hash,
            now=now,
        )


def test_replay_nonce_cache_o1_head_eviction_and_bounds() -> None:
    cache = ReplayNonceCache(ttl_seconds=600, max_size=2_500)
    t0 = 1_766_385_600.0

    # Insert 2,500 live entries within the 600s TTL window (span = 250s)
    for i in range(2_500):
        assert cache.check_and_record("slack", f"n-{i}", now=t0 + i * 0.1) is True

    assert cache._monotonic is True
    assert len(cache._entries) == 2_500

    # Duplicate nonce rejected
    assert cache.check_and_record("slack", "n-2499", now=t0 + 250.0) is False
    # Different provider with same nonce is allowed; triggers max-size eviction of oldest ("n-0")
    assert cache.check_and_record("feishu", "n-2499", now=t0 + 250.0) is True
    assert ("slack", "n-0") not in cache._entries
    assert ("slack", "n-1") in cache._entries
    assert len(cache._entries) == 2_500

    # Advancing now past TTL expires the oldest head slice in order without scanning live tail
    # At t0 + 700.0 with ttl=600, entries with inserted_at <= t0 + 100.0 (n-1 .. n-1000) expire.
    assert cache.check_and_record("slack", "fresh-1", now=t0 + 700.0) is True
    assert ("slack", "n-1000") not in cache._entries
    assert ("slack", "n-1001") in cache._entries
    assert cache._monotonic is True

    # Evict everything past TTL and re-accept an earlier nonce ID
    assert cache.check_and_record("slack", "n-0", now=t0 + 5_000) is True
    assert len(cache._entries) == 1


def test_replay_nonce_cache_handles_non_monotonic_clock_safely() -> None:
    cache = ReplayNonceCache(ttl_seconds=100, max_size=50)
    assert cache.check_and_record("wecom", "a", now=1000.0) is True
    # Clock steps backwards
    assert cache.check_and_record("wecom", "b", now=900.0) is True
    assert cache._monotonic is False

    # At now=1001.0: "b" (exp=1000.0) MUST be evicted while "a" (exp=1100.0) remains live
    assert cache.check_and_record("wecom", "c", now=1001.0) is True
    assert ("wecom", "b") not in cache._entries
    assert ("wecom", "a") in cache._entries
    # Cache self-heals back to monotonic O(1) mode once ordering is restored
    assert cache._monotonic is True


def test_verify_callback_hmac_hardened_edge_cases() -> None:
    now = 1_766_385_600.0
    ts = str(int(now))
    body = b'{"incidentId":"inc_1","action":"ack"}'
    route = "/api/v1/chatops/slack/callback"
    provider = "slack"
    nonce = "nonce-v113-1"
    sig = compute_callback_hmac(
        CHATOPS_SECRET,
        ts,
        body,
        provider=provider,
        route=route,
        nonce=nonce,
    )

    # Empty or whitespace-only secret rejected
    assert (
        verify_callback_hmac("", ts, body, sig, provider=provider, route=route, nonce=nonce, now=now)
        is False
    )
    assert (
        verify_callback_hmac(
            "   ", ts, body, sig, provider=provider, route=route, nonce=nonce, now=now
        )
        is False
    )

    # Non-bypassable replay nonce check when nonce_cache is supplied (even with require_nonce=False)
    cache = ReplayNonceCache()
    no_nonce_sig = compute_callback_hmac(
        CHATOPS_SECRET,
        ts,
        body,
        provider=provider,
        route=route,
        nonce="",
    )
    assert (
        verify_callback_hmac(
            CHATOPS_SECRET,
            ts,
            body,
            no_nonce_sig,
            provider=provider,
            route=route,
            nonce="",
            nonce_cache=cache,
            require_nonce=False,
            now=now,
        )
        is False
    )
    assert (
        verify_callback_hmac(
            CHATOPS_SECRET,
            ts,
            body,
            no_nonce_sig,
            provider=provider,
            route=route,
            nonce="   ",
            nonce_cache=cache,
            require_nonce=False,
            now=now,
        )
        is False
    )

    # Tampered body, route, provider, or nonce rejected
    assert (
        verify_callback_hmac(
            CHATOPS_SECRET, ts, body + b"!", sig, provider=provider, route=route, nonce=nonce, now=now
        )
        is False
    )
    assert (
        verify_callback_hmac(
            CHATOPS_SECRET,
            ts,
            body,
            sig,
            provider=provider,
            route="/api/v1/chatops/other/callback",
            nonce=nonce,
            now=now,
        )
        is False
    )
    assert (
        verify_callback_hmac(
            CHATOPS_SECRET, ts, body, sig, provider="feishu", route=route, nonce=nonce, now=now
        )
        is False
    )
    assert (
        verify_callback_hmac(
            CHATOPS_SECRET, ts, body, sig, provider=provider, route=route, nonce="other", now=now
        )
        is False
    )

    # Non-hex, wrong-length, whitespace-prefixed, and non-ASCII signatures rejected cleanly (no TypeError)
    for bad_sig in (
        "z" * 64,
        "a" * 63,
        "a" * 65,
        f"sha256= {sig}",
        "sha256=" + "é" * 64,
        "é" * 64,
        sig[:-1] + "g",
    ):
        assert (
            verify_callback_hmac(
                CHATOPS_SECRET,
                ts,
                body,
                bad_sig,
                provider=provider,
                route=route,
                nonce=nonce,
                now=now,
            )
            is False
        )

    # Past & future skew (including sub-second overshoot) rejected
    past_ts = str(int(now - 301))
    past_sig = compute_callback_hmac(CHATOPS_SECRET, past_ts, body, provider=provider, route=route, nonce=nonce)
    assert (
        verify_callback_hmac(
            CHATOPS_SECRET, past_ts, body, past_sig, provider=provider, route=route, nonce=nonce, now=now
        )
        is False
    )
    future_ts = str(int(now + 301))
    future_sig = compute_callback_hmac(
        CHATOPS_SECRET, future_ts, body, provider=provider, route=route, nonce=nonce
    )
    assert (
        verify_callback_hmac(
            CHATOPS_SECRET, future_ts, body, future_sig, provider=provider, route=route, nonce=nonce, now=now
        )
        is False
    )
    boundary_ts = str(int(now - 300))
    boundary_sig = compute_callback_hmac(
        CHATOPS_SECRET, boundary_ts, body, provider=provider, route=route, nonce=nonce
    )
    assert (
        verify_callback_hmac(
            CHATOPS_SECRET,
            boundary_ts,
            body,
            boundary_sig,
            provider=provider,
            route=route,
            nonce=nonce,
            now=now + 0.5,
        )
        is False
    )

    # Valid signature accepted once and replay rejected
    assert (
        verify_callback_hmac(
            CHATOPS_SECRET,
            ts,
            body,
            sig,
            provider=provider,
            route=route,
            nonce=nonce,
            nonce_cache=cache,
            now=now,
        )
        is True
    )
    assert (
        verify_callback_hmac(
            CHATOPS_SECRET,
            ts,
            body,
            sig,
            provider=provider,
            route=route,
            nonce=nonce,
            nonce_cache=cache,
            now=now,
        )
        is False
    )


@pytest.mark.asyncio
async def test_v113_version_reported_consistently() -> None:
    pyproject = tomllib.loads(
        (Path(__file__).resolve().parent.parent / "pyproject.toml").read_text(encoding="utf-8")
    )
    assert pyproject["project"]["version"] == "1.20.0"
    assert PLATFORM_VERSION == "1.20.0"

    card = build_harness_card([], tool_manifest_hash="sha256:test")
    assert card.platform_version == "1.20.0"

    app = create_app(auth_secret=AUTH_SECRET)
    assert app.version == "1.20.0"
    token = mint_auth_token(
        secret=AUTH_SECRET,
        workspace_id=WS_A,
        actor_id="viewer-v113",
        roles=("viewer",),
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        hz = await client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["version"] == "1.20.0"

        tnr_status = await client.get(
            "/api/v1/remediation/tnr/status",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert tnr_status.status_code == 200
        assert tnr_status.json()["version"] == "1.20.0"
