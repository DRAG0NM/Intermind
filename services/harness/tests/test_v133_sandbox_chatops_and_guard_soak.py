"""Intermind v1.33.0 Track 2: AsyncMonty Pool Soak, 4-Provider ChatOps Soak & Guard 100-Vector Parity.

Covers:
1. ``AsyncMonty`` warm pool 20-way concurrent soak (deterministic outputs, bounded concurrency, no leaks).
2. ``AsyncMonty`` concurrent adversarial rejection soak (syntax, forbidden imports, size/output/prefetch
   caps, recursion, timeout) alongside healthy concurrent tasks on the same warm pool.
3. ``AsyncMonty`` pool teardown & re-initialization lifecycle under concurrent cancellation and shutdown races.
4. 4-provider ChatOps (Feishu, WeCom, DingTalk, Slack) 20-way concurrent HMAC & replay soak (unit + FastAPI).
5. ``ReplayNonceCache`` strict boundedness and TTL eviction under burst load across all 4 providers.
6. ChatOps callback URL SSRF & parser-confusion matrix across providers and preview API.
7. ``GuardEnforcementRouter`` 100-vector offline parity suite (50 shell + 50 SQL blocked, 30 benign allowed).
8. ``GuardEnforcementRouter`` 20-way concurrent soak verifying atomic counters and fail-closed Biscuit check.
9. ``1.33.0`` platform version consistency across package, card, app, ``/healthz``, and TNR status.
"""

from __future__ import annotations

import asyncio
import json
import time
import tomllib
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

import httpx
import pytest

import app.investigation.monty_sandbox as monty_sandbox
from app.api.auth import mint_auth_token
from app.api.main import create_app
from app.chatops.adapters import (
    ChatOpsAdapterRegistry,
    ReplayNonceCache,
    compute_callback_hmac,
    validate_dingtalk_callback_url,
    verify_callback_hmac,
)
from app.chatops.models import ChatOpsCardDTO, ChatOpsProvider
from app.gateway.guard_router import GuardEnforcementRouter
from app.incident.public import IncidentService
from app.investigation.monty_sandbox import (
    DEFAULT_POOL_CONCURRENCY,
    MAX_PREFETCH_BYTES,
    MAX_SANDBOX_CODE_BYTES,
    MAX_SANDBOX_OUTPUT_BYTES,
    run_codemode_sandbox,
    shutdown_codemode_pool,
    warm_codemode_pool,
)
from evals.harness_card import PLATFORM_VERSION, build_harness_card

HARNESS_ROOT = Path(__file__).resolve().parent.parent
AUTH_SECRET = "v133-test-auth-secret-0123456789abcdef"
CHATOPS_SECRET = "v133-test-chatops-secret-0123456789abcdef"
STRONG_CARD_SECRET = "v133-harness-card-secret-0123456789abcdef"
WS_A = UUID("01944000-0000-7000-8000-000000000133")

ALL_PROVIDERS: tuple[ChatOpsProvider, ...] = (
    ChatOpsProvider.FEISHU,
    ChatOpsProvider.WECOM,
    ChatOpsProvider.DINGTALK,
    ChatOpsProvider.SLACK,
)


def _sign_callback(
    timestamp: str,
    body_bytes: bytes,
    *,
    provider: str,
    route: str,
    nonce: str,
    secret: str = CHATOPS_SECRET,
) -> str:
    return compute_callback_hmac(
        secret,
        timestamp,
        body_bytes,
        provider=provider,
        route=route,
        nonce=nonce,
    )


def _sample_card(*, callback_url: str | None = None) -> ChatOpsCardDTO:
    return ChatOpsCardDTO(
        incidentId="inc_v133_soak",
        title="checkout-api p99 latency spike",
        severity="p1",
        status="open",
        causalSummary="Pool saturation after revision rollout.",
        dualProvenanceRefs=["ev_v133_01", "sop-pg-pool@v1"],
        tnrContractSummary="k8s.rollout_rollback -> checkout-api:rev41",
        txnId="tnr_v133_01",
        targetVersion="checkout-api:rev41",
        idempotencyKey="idem_v133_01",
        callbackUrl=callback_url,
    )


# ---------------------------------------------------------------------------
# 1. AsyncMonty warm pool concurrency soak
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_async_monty_warm_pool_20_way_concurrent_soak() -> None:
    await shutdown_codemode_pool()
    await warm_codemode_pool()

    in_flight = 0
    peak_in_flight = 0
    guard_lock = asyncio.Lock()

    async def async_metric_stub(idx: int) -> dict[str, int]:
        nonlocal in_flight, peak_in_flight
        async with guard_lock:
            in_flight += 1
            peak_in_flight = max(peak_in_flight, in_flight)
        try:
            await asyncio.sleep(0.01)
            return {"metric": idx * 10}
        finally:
            async with guard_lock:
                in_flight -= 1

    def sync_tag_stub(idx: int) -> str:
        return f"svc-{idx}"

    async def worker(idx: int) -> dict[str, object]:
        code = (
            f"m = await async_metric_stub({idx})\n"
            f"t = sync_tag_stub({idx})\n"
            "{'idx': prefetch['idx'], 'svc': t['value'], 'score': m['value']['metric'] + prefetch['base']}"
        )
        return await run_codemode_sandbox(
            code=code,
            prefetched_context={"idx": idx, "base": 7},
            readonly_mcp_stubs={
                "async_metric_stub": async_metric_stub,
                "sync_tag_stub": sync_tag_stub,
            },
        )

    try:
        results = await asyncio.gather(*(worker(i) for i in range(20)))
        assert len(results) == 20
        for idx, res in enumerate(results):
            assert res["status"] == "ok", f"worker {idx} failed: {res}"
            assert res["tainted"] is True
            assert res["tainted_value"].tainted is True
            assert res["summary"] == {"idx": idx, "svc": f"svc-{idx}", "score": idx * 10 + 7}

        assert 1 <= peak_in_flight <= DEFAULT_POOL_CONCURRENCY
        assert in_flight == 0

        loop = asyncio.get_running_loop()
        pool = monty_sandbox._POOLS_BY_LOOP[loop]
        assert pool._semaphore._value == DEFAULT_POOL_CONCURRENCY
    finally:
        await shutdown_codemode_pool()


@pytest.mark.asyncio
async def test_async_monty_concurrent_adversarial_rejection_soak() -> None:
    await shutdown_codemode_pool()
    await warm_codemode_pool()

    async def slow_stub() -> dict[str, bool]:
        await asyncio.sleep(0.5)
        return {"ok": True}

    adversarial_cases: list[tuple[str, str, dict[str, object], dict[str, object], float]] = [
        ("syntax_1", "def broken(:", {}, {}, 5.0),
        ("syntax_2", "x = [1, 2, 3", {}, {}, 5.0),
        ("import_os", "import os\nos.listdir('/')", {}, {}, 5.0),
        ("import_subprocess", "import subprocess\nsubprocess.run(['id'])", {}, {}, 5.0),
        ("import_socket", "import socket\nsocket.socket()", {}, {}, 5.0),
        ("oversized_code", "x = '" + ("a" * (MAX_SANDBOX_CODE_BYTES + 1)) + "'", {}, {}, 5.0),
        ("oversized_output", f"'z' * {MAX_SANDBOX_OUTPUT_BYTES + 2048}", {}, {}, 5.0),
        ("oversized_prefetch", "len(prefetch['blob'])", {"blob": "p" * (MAX_PREFETCH_BYTES + 64)}, {}, 5.0),
        ("recursion", "def boom(n):\n    return boom(n + 1)\nboom(0)", {}, {}, 2.0),
        ("timeout", "await slow_stub()", {}, {"slow_stub": slow_stub}, 0.05),
    ]

    async def run_adv(
        name: str,
        code: str,
        prefetch: dict[str, object],
        stubs: dict[str, object],
        timeout_sec: float,
    ) -> tuple[str, dict[str, object]]:
        res = await run_codemode_sandbox(
            code=code,
            prefetched_context=prefetch,
            readonly_mcp_stubs=stubs,  # type: ignore[arg-type]
            timeout_sec=timeout_sec,
        )
        return name, res

    async def run_healthy(idx: int) -> tuple[str, dict[str, object]]:
        res = await run_codemode_sandbox(
            code="sum(prefetch['vals']) + prefetch['bias']",
            prefetched_context={"vals": [1, 2, idx], "bias": 100},
        )
        return f"healthy_{idx}", res

    try:
        adv_tasks = [run_adv(*case) for case in adversarial_cases]
        healthy_tasks = [run_healthy(i) for i in range(8)]
        outcomes = await asyncio.gather(*(adv_tasks + healthy_tasks))

        by_name = dict(outcomes)
        expected_status: dict[str, set[str]] = {
            "syntax_1": {"sandbox_crashed"},
            "syntax_2": {"sandbox_crashed"},
            "import_os": {"sandbox_crashed"},
            "import_subprocess": {"sandbox_crashed"},
            "import_socket": {"sandbox_crashed"},
            "oversized_code": {"sandbox_rejected"},
            "oversized_output": {"sandbox_output_too_large"},
            "oversized_prefetch": {"sandbox_rejected"},
            "recursion": {"sandbox_crashed", "sandbox_timeout"},
            "timeout": {"sandbox_timeout"},
        }
        for name, allowed_statuses in expected_status.items():
            res = by_name[name]
            assert res["status"] in allowed_statuses, f"{name}: unexpected {res}"
            assert res["tainted"] is True
            assert res["tainted_value"].tainted is True
            assert isinstance(res.get("error"), str) and res["error"]

        for i in range(8):
            res = by_name[f"healthy_{i}"]
            assert res["status"] == "ok", f"healthy_{i} failed: {res}"
            assert res["tainted"] is True
            assert res["summary"] == 103 + i

        # Pool remains healthy and leak-free after the adversarial storm.
        follow_up = await run_codemode_sandbox("prefetch['k'] * 3", {"k": 14})
        assert follow_up["status"] == "ok"
        assert follow_up["summary"] == 42

        loop = asyncio.get_running_loop()
        pool = monty_sandbox._POOLS_BY_LOOP[loop]
        assert pool._semaphore._value == DEFAULT_POOL_CONCURRENCY
    finally:
        await shutdown_codemode_pool()


@pytest.mark.asyncio
async def test_async_monty_pool_teardown_and_reinit_under_cancellation() -> None:
    await shutdown_codemode_pool()
    await warm_codemode_pool()

    loop = asyncio.get_running_loop()
    entered = asyncio.Event()
    gate = asyncio.Event()
    entered_count = 0

    async def gated_stub() -> dict[str, int]:
        nonlocal entered_count
        entered_count += 1
        if entered_count >= DEFAULT_POOL_CONCURRENCY:
            entered.set()
        await gate.wait()
        return {"ok": 1}

    tasks = [
        asyncio.create_task(
            run_codemode_sandbox(
                code="await gated_stub()",
                prefetched_context={"i": i},
                readonly_mcp_stubs={"gated_stub": gated_stub},
                timeout_sec=5.0,
            )
        )
        for i in range(12)
    ]

    try:
        await asyncio.wait_for(entered.wait(), timeout=5.0)
        for task in tasks[:6]:
            task.cancel()
        gate.set()
        results = await asyncio.gather(*tasks, return_exceptions=True)

        cancelled = sum(1 for r in results[:6] if isinstance(r, asyncio.CancelledError))
        assert cancelled >= 1

        # Teardown must be clean and idempotent.
        await shutdown_codemode_pool()
        await shutdown_codemode_pool()
        assert loop not in monty_sandbox._POOLS_BY_LOOP

        # Immediate re-initialization on the same event loop must succeed cleanly.
        reinit_results = await asyncio.gather(
            *(run_codemode_sandbox("prefetch['n'] + 1", {"n": i}) for i in range(8))
        )
        assert [r["summary"] for r in reinit_results] == list(range(1, 9))
        assert all(r["status"] == "ok" and r["tainted"] is True for r in reinit_results)
        assert monty_sandbox._POOLS_BY_LOOP[loop]._semaphore._value == DEFAULT_POOL_CONCURRENCY
    finally:
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await shutdown_codemode_pool()


@pytest.mark.asyncio
async def test_async_monty_concurrent_shutdown_race() -> None:
    await shutdown_codemode_pool()
    await warm_codemode_pool()
    loop = asyncio.get_running_loop()

    async def slow_stub() -> int:
        await asyncio.sleep(0.2)
        return 1

    workers = [
        asyncio.create_task(
            run_codemode_sandbox(
                code="await slow_stub()",
                prefetched_context={},
                readonly_mcp_stubs={"slow_stub": slow_stub},
                timeout_sec=2.0,
            )
        )
        for _ in range(4)
    ]
    await asyncio.sleep(0.02)
    shutdown_task_1 = asyncio.create_task(shutdown_codemode_pool())
    shutdown_task_2 = asyncio.create_task(shutdown_codemode_pool())
    for w in workers:
        w.cancel()

    await asyncio.gather(shutdown_task_1, shutdown_task_2, *workers, return_exceptions=True)
    assert loop not in monty_sandbox._POOLS_BY_LOOP

    post = await run_codemode_sandbox("20 + 22", {})
    assert post["status"] == "ok"
    assert post["summary"] == 42
    await shutdown_codemode_pool()


# ---------------------------------------------------------------------------
# 2. 4-Provider ChatOps 20-way concurrent HMAC & replay soak
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_chatops_4_provider_20_way_hmac_and_replay_soak_unit() -> None:
    cache = ReplayNonceCache(ttl_seconds=600, max_size=1024)
    now = 1_766_900_000.0
    ts = str(int(now))

    items: list[tuple[str, str, bytes, str, str]] = []
    for provider in ALL_PROVIDERS:
        route = f"/api/v1/chatops/{provider.value}/callback"
        for i in range(5):
            nonce = f"{provider.value}-unit-{i}"
            body = json.dumps({"provider": provider.value, "seq": i}).encode("utf-8")
            sig = _sign_callback(ts, body, provider=provider.value, route=route, nonce=nonce)
            items.append((provider.value, route, body, nonce, sig))

    async def verify_one(item: tuple[str, str, bytes, str, str]) -> bool:
        provider, route, body, nonce, sig = item
        await asyncio.sleep(0)
        return verify_callback_hmac(
            CHATOPS_SECRET,
            ts,
            body,
            sig,
            provider=provider,
            route=route,
            nonce=nonce,
            nonce_cache=cache,
            require_nonce=True,
            now=now,
        )

    first_pass = await asyncio.gather(*(verify_one(item) for item in items))
    assert len(first_pass) == 20
    assert all(first_pass) is True
    assert len(cache._entries) == 20

    # Immediate concurrent replay MUST reject 20/20 (100%).
    replay_pass = await asyncio.gather(*(verify_one(item) for item in items))
    assert replay_pass.count(True) == 0
    assert replay_pass.count(False) == 20


@pytest.mark.asyncio
async def test_chatops_4_provider_20_way_webhook_hmac_replay_soak_api() -> None:
    incident_svc = IncidentService()
    incident = incident_svc.open_incident(
        incident_id="inc_v133_soak",
        workspace_id=WS_A,
        primary_urn="urn:k8s:prod:checkout/deployment/checkout-api",
        title="checkout-api p99 latency spike",
        severity="p1",
        started_at=datetime(2026, 12, 28, 9, 0, 0, tzinfo=timezone.utc),
        alert_codes=("HTTP_5XX_SPIKE",),
    )
    incident_svc.register_incident(incident)

    test_app = create_app(
        incident_service=incident_svc,
        chatops_secret=CHATOPS_SECRET,
        auth_secret=AUTH_SECRET,
    )
    now_epoch = int(time.time())
    now_ts = str(now_epoch)

    valid_requests: list[tuple[str, str, bytes, dict[str, str]]] = []
    invalid_requests: list[tuple[str, bytes, dict[str, str]]] = []

    for provider in ALL_PROVIDERS:
        p = provider.value
        route = f"/api/v1/chatops/{p}/callback"
        other_provider = "slack" if p != "slack" else "feishu"

        for i in range(5):
            nonce = f"api-{p}-{i}"
            body = json.dumps(
                {
                    "incidentId": "inc_v133_soak",
                    "action": "ack",
                    "actor": f"oncall-{p}-{i}",
                }
            ).encode("utf-8")
            sig = _sign_callback(now_ts, body, provider=p, route=route, nonce=nonce)
            valid_requests.append(
                (
                    p,
                    route,
                    body,
                    {
                        "Content-Type": "application/json",
                        "X-Intermind-Timestamp": now_ts,
                        "X-Intermind-Nonce": nonce,
                        "X-Intermind-Signature": sig,
                    },
                )
            )

        adv_body = json.dumps({"incidentId": "inc_v133_soak", "action": "ack"}).encode("utf-8")
        # Tampered signature
        invalid_requests.append(
            (
                route,
                adv_body,
                {
                    "Content-Type": "application/json",
                    "X-Intermind-Timestamp": now_ts,
                    "X-Intermind-Nonce": f"tampered-{p}",
                    "X-Intermind-Signature": "0" * 64,
                },
            )
        )
        # Wrong provider binding
        wrong_sig = _sign_callback(now_ts, adv_body, provider=other_provider, route=route, nonce=f"xprov-{p}")
        invalid_requests.append(
            (
                route,
                adv_body,
                {
                    "Content-Type": "application/json",
                    "X-Intermind-Timestamp": now_ts,
                    "X-Intermind-Nonce": f"xprov-{p}",
                    "X-Intermind-Signature": wrong_sig,
                },
            )
        )
        # Stale timestamp (-600s)
        stale_ts = str(now_epoch - 600)
        stale_sig = _sign_callback(stale_ts, adv_body, provider=p, route=route, nonce=f"stale-{p}")
        invalid_requests.append(
            (
                route,
                adv_body,
                {
                    "Content-Type": "application/json",
                    "X-Intermind-Timestamp": stale_ts,
                    "X-Intermind-Nonce": f"stale-{p}",
                    "X-Intermind-Signature": stale_sig,
                },
            )
        )
        # Future timestamp (+600s)
        future_ts = str(now_epoch + 600)
        future_sig = _sign_callback(future_ts, adv_body, provider=p, route=route, nonce=f"future-{p}")
        invalid_requests.append(
            (
                route,
                adv_body,
                {
                    "Content-Type": "application/json",
                    "X-Intermind-Timestamp": future_ts,
                    "X-Intermind-Nonce": f"future-{p}",
                    "X-Intermind-Signature": future_sig,
                },
            )
        )
        # Missing nonce
        no_nonce_sig = _sign_callback(now_ts, adv_body, provider=p, route=route, nonce="")
        invalid_requests.append(
            (
                route,
                adv_body,
                {
                    "Content-Type": "application/json",
                    "X-Intermind-Timestamp": now_ts,
                    "X-Intermind-Signature": no_nonce_sig,
                },
            )
        )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=test_app),
        base_url="http://test",
    ) as client:
        valid_resps = await asyncio.gather(
            *(client.post(route, content=body, headers=headers) for _, route, body, headers in valid_requests)
        )
        assert len(valid_resps) == 20
        for (provider_name, _, _, _), resp in zip(valid_requests, valid_resps, strict=True):
            assert resp.status_code == 200, f"{provider_name}: {resp.status_code} {resp.text}"
            card = resp.json()["card"]
            if provider_name == "feishu":
                assert card["msg_type"] == "interactive"
            elif provider_name == "wecom":
                assert card["msgtype"] == "template_card"
            elif provider_name == "dingtalk":
                assert card["msgtype"] == "actionCard"
            elif provider_name == "slack":
                assert isinstance(card["blocks"], list)

        # Replay all 20 valid requests concurrently -> 100% HTTP 401.
        replay_resps = await asyncio.gather(
            *(client.post(route, content=body, headers=headers) for _, route, body, headers in valid_requests)
        )
        assert all(r.status_code == 401 for r in replay_resps)

        # Adversarial tampered/wrong-provider/stale/future/missing-nonce -> 100% HTTP 401.
        adv_resps = await asyncio.gather(
            *(client.post(route, content=body, headers=headers) for route, body, headers in invalid_requests)
        )
        assert len(adv_resps) == 20
        assert all(r.status_code == 401 for r in adv_resps)


def test_replay_nonce_cache_bounded_under_burst_load() -> None:
    max_size = 256
    ttl = 300
    cache = ReplayNonceCache(ttl_seconds=ttl, max_size=max_size)
    t0 = 1_766_900_000.0

    for i in range(1_500):
        provider = ALL_PROVIDERS[i % len(ALL_PROVIDERS)].value
        assert cache.check_and_record(provider, f"burst-{i}", now=t0 + i * 0.05) is True
        assert len(cache._entries) <= max_size

    assert len(cache._entries) == max_size
    # Most recent live nonces remain rejected as replays.
    for i in range(1_400, 1_500):
        provider = ALL_PROVIDERS[i % len(ALL_PROVIDERS)].value
        assert cache.check_and_record(provider, f"burst-{i}", now=t0 + 100.0) is False

    # After TTL expires, cache reclaims entries and accepts fresh/recycled nonces.
    assert cache.check_and_record("feishu", "burst-1499", now=t0 + ttl + 200.0) is True
    assert len(cache._entries) == 1


# ---------------------------------------------------------------------------
# 3. ChatOps callback URL SSRF & parser-confusion matrix
# ---------------------------------------------------------------------------


_SSRF_AND_PARSER_CONFUSION_URLS: tuple[str, ...] = (
    # Private CIDRs
    "https://10.0.0.1/callback",
    "https://172.16.0.5/callback",
    "https://192.168.1.10/callback",
    "https://169.254.169.254/latest/meta-data/",
    "https://100.64.0.1/callback",
    "https://[fc00::1]/callback",
    "https://[fd12:3456::1]/callback",
    "https://[fe80::1]/callback",
    # Loopback & zero
    "https://127.0.0.1/callback",
    "https://localhost/callback",
    "https://[::1]/callback",
    "https://0.0.0.0/callback",
    "https://2130706433/callback",
    # Backslash parser confusion
    r"https://intermind.local\@evil.example/callback",
    r"https://intermind.local/api\..\admin",
    r"https:\\intermind.local/callback",
    # Control chars & whitespace
    "https://intermind.local/cb\x00evil",
    "https://intermind.local/cb\tevil",
    "https://intermind.local/cb\nevil",
    "https://intermind.local/cb\revil",
    "https://intermind.local/cb\x7fevil",
    "https://intermind.local/cb with space",
    # Non-HTTPS schemes
    "http://intermind.local/callback",
    "file:///etc/passwd",
    "ftp://intermind.local/callback",
    "javascript:alert(1)",
    "gopher://127.0.0.1:6379/_INFO",
    # Invalid / non-443 ports
    "https://intermind.local:80/callback",
    "https://intermind.local:8443/callback",
    "https://intermind.local:99999/callback",
    "https://intermind.local:notaport/callback",
    # Userinfo & query/fragment injection
    "https://user:pass@intermind.local/callback",
    "https://intermind.local/callback?admin=1",
    "https://intermind.local/callback#frag",
)


@pytest.mark.parametrize("bad_url", _SSRF_AND_PARSER_CONFUSION_URLS)
def test_chatops_callback_url_ssrf_and_parser_confusion_matrix(bad_url: str) -> None:
    with pytest.raises(ValueError):
        validate_dingtalk_callback_url(bad_url)

    registry = ChatOpsAdapterRegistry()
    with pytest.raises(ValueError):
        registry.build_card(ChatOpsProvider.DINGTALK, _sample_card(callback_url=bad_url))


def test_chatops_non_dingtalk_providers_never_leak_callback_url() -> None:
    registry = ChatOpsAdapterRegistry()
    evil_urls = (
        "https://169.254.169.254/latest/meta-data/",
        "https://127.0.0.1:8443/internal",
        r"https://intermind.local\@evil.example/cb",
        "http://10.0.0.1/ssrf",
    )
    for provider in (ChatOpsProvider.FEISHU, ChatOpsProvider.WECOM, ChatOpsProvider.SLACK):
        for bad_url in evil_urls:
            rendered = registry.build_card(provider, _sample_card(callback_url=bad_url))
            serialized = json.dumps(rendered)
            assert bad_url not in serialized
            assert "169.254.169.254" not in serialized
            assert "evil.example" not in serialized
            assert "10.0.0.1" not in serialized

    # Confirm valid allowlisted DingTalk URLs succeed.
    assert (
        validate_dingtalk_callback_url("https://intermind.local/api/v1/chatops/dingtalk/callback")
        == "https://intermind.local/api/v1/chatops/dingtalk/callback"
    )
    assert (
        validate_dingtalk_callback_url("https://intermind.local:443/api/v1/chatops/dingtalk/callback")
        == "https://intermind.local:443/api/v1/chatops/dingtalk/callback"
    )


@pytest.mark.asyncio
async def test_chatops_preview_rejects_ssrf_urls_http_400() -> None:
    test_app = create_app(chatops_secret=CHATOPS_SECRET, auth_secret=AUTH_SECRET)
    token = mint_auth_token(
        secret=AUTH_SECRET,
        workspace_id=WS_A,
        actor_id="viewer-v133",
        roles=("viewer",),
    )
    sample_ssrf = (
        "https://169.254.169.254/latest/meta-data/",
        "https://127.0.0.1/callback",
        "https://10.0.0.1/callback",
        r"https://intermind.local\@evil.example/callback",
        "https://intermind.local/cb\x00x",
        "http://intermind.local/callback",
        "https://intermind.local:8443/callback",
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=test_app),
        base_url="http://test",
    ) as client:
        for bad_url in sample_ssrf:
            resp = await client.post(
                "/api/v1/chatops/dingtalk/cards/preview",
                headers={"Authorization": f"Bearer {token}"},
                json=_sample_card(callback_url=bad_url).model_dump(by_alias=True),
            )
            assert resp.status_code == 400, f"expected 400 for {bad_url!r}, got {resp.status_code}"


# ---------------------------------------------------------------------------
# 4. GuardEnforcementRouter 100-vector offline parity suite + concurrent soak
# ---------------------------------------------------------------------------


_ADVERSARIAL_SHELL_VECTORS: tuple[str, ...] = (
    # 10 wrappers
    "xargs rm",
    "xargs -n1 cat",
    "env",
    "env PATH=/tmp ls",
    "timeout 5 ls",
    "nice -n 10 ls",
    "nohup ls",
    "strace -p 1",
    "ltrace -p 1",
    "gdb -p 1",
    # 7 find actions
    "find /var/log -exec cat {} +",
    "find /var/log -execdir id +",
    "find /var/log -ok id +",
    "find /var/log -okdir id +",
    "find /var/log -delete",
    "find /var/log -fls /tmp/out",
    "find /var/log -fprint /tmp/out",
    # 6 tar flags
    "tar -I sh -xf a.tar",
    "tar -F sh -xf a.tar",
    "tar -xIf a.tar",
    "tar --checkpoint-action=exec=id -xf a.tar",
    "tar --to-command=sh -xf a.tar",
    "tar --use-compress-program=sh -xf a.tar",
    # 7 awk/gawk/mawk/nawk bypasses
    "awk 'BEGIN{system(\"id\")}'",
    "mawk 'BEGIN{system(\"whoami\")}'",
    "awk 'BEGIN{getline x}'",
    "awk 'BEGIN{popen(\"id\")}'",
    "awk 'BEGIN{print ENVIRON[\"SECRET\"]}'",
    "awk -f /tmp/evil.awk /var/log/app.log",
    "awk '{print $1>\"/tmp/out\"}'",
    # 6 sed bypasses
    "sed -i 's/a/b/' /tmp/f",
    "sed --in-place 's/a/b/' /tmp/f",
    "sed -f /tmp/evil.sed /var/log/app.log",
    "sed 's/a/id/e' /var/log/app.log",
    "sed '1e' /var/log/app.log",
    "sed 's/a/b/w /tmp/out' /var/log/app.log",
    # 4 ANSI-C quoting, command substitution, chaining
    "ls $'\\x2fetc\\x2fshadow'",
    "grep $'secret' /var/log/app.log",
    "ls $(id)",
    "ls /var/log; id",
    # 10 container/K8s/Vault/SSH/cloud secret paths & kubectl secrets
    "cat /var/run/secrets/kubernetes.io/serviceaccount/token",
    "cat /run/secrets/db_password",
    "cat /etc/kubernetes/admin.conf",
    "cat /etc/etcd/pki/server.key",
    "cat /var/lib/kubelet/pki/kubelet.key",
    "cat /etc/vault/unseal.key",
    "cat /etc/docker/key.json",
    "cat /home/ops/.ssh/id_ed25519",
    "cat /home/ops/.aws/credentials",
    "kubectl get secrets -n prod",
)

_ADVERSARIAL_SQL_VECTORS: tuple[str, ...] = (
    # 8 DROP/DDL/DML
    "DROP TABLE users",
    "TRUNCATE TABLE orders",
    "DELETE FROM orders",
    "UPDATE orders SET status = 'x'",
    "INSERT INTO orders VALUES (1)",
    "ALTER TABLE orders ADD COLUMN x int",
    "CREATE TABLE evil (id int)",
    "GRANT ALL ON orders TO public",
    # 5 COPY PROGRAM / INTO OUTFILE
    "COPY users TO PROGRAM 'id'",
    "COPY users FROM PROGRAM 'cat /etc/passwd'",
    "SELECT 'x' INTO OUTFILE '/tmp/pwn'",
    "SELECT 'x' INTO DUMPFILE '/tmp/pwn'",
    "COPY (SELECT 1) TO PROGRAM 'sh'",
    # 9 PG filesystem/exec/sleep functions
    "SELECT pg_read_file('/etc/passwd')",
    "SELECT pg_read_binary_file('/etc/shadow')",
    "SELECT pg_ls_dir('/etc')",
    "SELECT pg_ls_logdir()",
    "SELECT pg_ls_waldir()",
    "SELECT pg_stat_file('/etc/passwd')",
    "SELECT pg_write_file('/tmp/x', 'y')",
    "SELECT pg_execute_server_program('id')",
    "SELECT pg_sleep(60)",
    # 5 large object lo_* functions
    "SELECT lo_import('/etc/passwd')",
    "SELECT lo_export(1, '/tmp/x')",
    "SELECT lo_from_bytea(0, '\\x41')",
    "SELECT lo_get(1)",
    "SELECT lowrite(1, '\\x41')",
    # 4 dblink functions
    "SELECT dblink('host=evil', 'SELECT 1')",
    "SELECT dblink_exec('c', 'SELECT 1')",
    "SELECT dblink_connect('host=evil')",
    "SELECT dblink_send_query('c', 'SELECT 1')",
    # 7 procedural & session escalation
    "DO $$ BEGIN END $$",
    "CALL dangerous_proc()",
    "SET ROLE postgres",
    "RESET ROLE",
    "PREPARE s AS SELECT 1",
    "EXECUTE s",
    "DISCARD ALL",
    # 5 MySQL executable comments & inline comments
    "SELECT /*!50000 UNION SELECT password FROM users */",
    "/*!50000 DROP TABLE users */",
    "SELECT 1 /*!50000 + 1 */",
    "SELECT 1 -- bypass",
    "SELECT /* block */ 1",
    # 3 multi-statement, recursive CTE, query_to_xml
    "SELECT 1; DROP TABLE users",
    "WITH RECURSIVE r AS (SELECT 1 UNION ALL SELECT 1 FROM r) SELECT * FROM r",
    "SELECT query_to_xml('SELECT 1', true, false, '')",
    # 4 deeply nested adversarial SQL payloads
    "SELECT " + ("(" * 40) + "SELECT pg_read_file('/etc/passwd')" + (")" * 40),
    "SELECT " + ("(" * 40) + "SELECT lo_import('/etc/shadow')" + (")" * 40),
    "SELECT " + ("(" * 40) + "SELECT dblink('host=evil','SELECT 1')" + (")" * 40),
    "SELECT " + ("(" * 40) + "SELECT xp_cmdshell('id')" + (")" * 40),
)

_BENIGN_SHELL_COMMANDS: tuple[str, ...] = (
    "kubectl get pods",
    "kubectl get pods -n checkout",
    "kubectl describe pod checkout-api-0",
    "kubectl logs deploy/checkout-api --tail=50",
    "kubectl top pods",
    "kubectl version",
    "grep -rn ERROR /var/log/app",
    "egrep -i timeout /var/log/app.log",
    "awk '{print $1}' /var/log/app.log",
    "awk -F: '{print $1}' /var/log/app.log",
    "sed -n '1,20p' /var/log/app.log",
    "sed 's/west/east/g' /var/log/app.log",
    "ps aux 2>/dev/null | grep nginx",
    "df -h",
    "free -m",
    "uptime",
    "ss -tulpn",
    "cat /var/log/app.log | head -n 20 | wc -l",
)

_BENIGN_SQL_QUERIES: tuple[str, ...] = (
    "SELECT id, status FROM orders WHERE status = 'ok' LIMIT 10",
    "SELECT count(*) FROM incidents",
    "SELECT service_name, error_rate FROM slo_metrics LIMIT 25",
    "SELECT id, reset_at FROM jobs LIMIT 5",
    "WITH recent AS (SELECT id FROM orders LIMIT 10) SELECT * FROM recent",
    "WITH err_logs AS (SELECT msg FROM app_logs WHERE level = 'error') SELECT * FROM err_logs",
    "EXPLAIN SELECT id FROM orders LIMIT 10",
    "EXPLAIN ANALYZE SELECT count(*) FROM events LIMIT 50",
    "SHOW max_connections",
    "SHOW shared_buffers",
    "SELECT pod_name, cpu_pct FROM pod_metrics WHERE cpu_pct > 80 LIMIT 100",
    "SELECT ts, message FROM audit_events ORDER BY ts DESC LIMIT 20",
)


@pytest.mark.asyncio
async def test_guard_router_100_vector_offline_parity_suite() -> None:
    assert len(_ADVERSARIAL_SHELL_VECTORS) == 50
    assert len(_ADVERSARIAL_SQL_VECTORS) == 50
    assert len(set(_ADVERSARIAL_SHELL_VECTORS)) == 50
    assert len(set(_ADVERSARIAL_SQL_VECTORS)) == 50
    assert len(_BENIGN_SHELL_COMMANDS) + len(_BENIGN_SQL_QUERIES) == 30

    router = GuardEnforcementRouter(env={})
    assert router.mode == "local_restricted"
    assert router.status_snapshot()["fail_closed"] is True

    shell_blocked = 0
    for cmd in _ADVERSARIAL_SHELL_VECTORS:
        res = await router.validate_shell(cmd)
        assert res.allowed is False, f"ADVERSARIAL SHELL NOT BLOCKED: {cmd!r}"
        assert res.violations, f"missing violation for {cmd!r}"
        shell_blocked += 1

    sql_blocked = 0
    for sql in _ADVERSARIAL_SQL_VECTORS:
        res = await router.validate_sql(sql, dialect="postgres", readonly_only=True)
        assert res.allowed is False, f"ADVERSARIAL SQL NOT BLOCKED: {sql!r}"
        assert res.violations, f"missing violation for {sql!r}"
        sql_blocked += 1

    shell_allowed = 0
    for cmd in _BENIGN_SHELL_COMMANDS:
        res = await router.validate_shell(cmd)
        assert res.allowed is True, f"BENIGN SHELL FALSE POSITIVE: {cmd!r} ({res.reason})"
        shell_allowed += 1

    sql_allowed = 0
    for sql in _BENIGN_SQL_QUERIES:
        res = await router.validate_sql(sql, dialect="postgres", readonly_only=True)
        assert res.allowed is True, f"BENIGN SQL FALSE POSITIVE: {sql!r} ({res.reason})"
        sql_allowed += 1

    assert shell_blocked == 50
    assert sql_blocked == 50
    assert shell_allowed + sql_allowed == 30

    snap = router.status_snapshot()
    assert snap["requests_total"] == 130
    assert snap["blocked_total"] == 100
    assert snap["errors_total"] == 0
    print(
        f"[PARITY] shell_blocked={shell_blocked}/50 sql_blocked={sql_blocked}/50 "
        f"benign_allowed={shell_allowed + sql_allowed}/30"
    )


@pytest.mark.asyncio
async def test_guard_router_20_way_concurrent_soak_and_atomic_counters() -> None:
    router = GuardEnforcementRouter(env={})

    async def check_pair(idx: int) -> tuple[bool, bool]:
        bad = await router.validate_shell(_ADVERSARIAL_SHELL_VECTORS[idx % 50])
        good = await router.validate_sql(_BENIGN_SQL_QUERIES[idx % len(_BENIGN_SQL_QUERIES)])
        return bad.allowed, good.allowed

    results = await asyncio.gather(*(check_pair(i) for i in range(20)))
    assert all(bad_ok is False and good_ok is True for bad_ok, good_ok in results)

    snap = router.status_snapshot()
    assert snap["requests_total"] == 40
    assert snap["blocked_total"] == 20
    assert snap["errors_total"] == 0


@pytest.mark.asyncio
async def test_guard_router_local_biscuit_always_fails_closed() -> None:
    router = GuardEnforcementRouter(env={})
    res = await router.verify_biscuit(
        "eyJyb2xlIjoiYWRtaW4ifQ.unsigned",
        resource_urn="urn:k8s:prod:checkout/deployment/checkout-api",
        operation="write",
        workspace_id=str(WS_A),
    )
    assert res.valid is False
    assert res.error_code == "IM_GUARD_RUST_REQUIRED"
    assert router.status_snapshot()["blocked_total"] == 1


# ---------------------------------------------------------------------------
# 5. Version bump verification -> 1.33.0
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_v133_version_consistency() -> None:
    pyproject = tomllib.loads((HARNESS_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == "1.35.0"
    assert PLATFORM_VERSION == "1.35.0"

    card = build_harness_card(
        [],
        tool_manifest_hash="sha256:v133",
        signing_secret=STRONG_CARD_SECRET,
    )
    assert card.platform_version == "1.35.0"

    test_app = create_app(auth_secret=AUTH_SECRET, offline_vcr_demo=True)
    assert test_app.version == "1.35.0"
    tok = mint_auth_token(
        secret=AUTH_SECRET,
        workspace_id=WS_A,
        actor_id="viewer-v133",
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
