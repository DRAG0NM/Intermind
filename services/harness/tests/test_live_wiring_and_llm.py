"""Tests for OpenAI-compatible LLM client, PG/NATS lifespan wiring, and live AG-UI SSE stream."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from typing import Any

import httpx
import pytest

from app.api.auth import mint_auth_token
from app.api.main import create_app
from app.investigation.public import (
    DeterministicPlannerAdapter,
    LLMClientError,
    OpenAICompatibleLLMClient,
    build_llm_provider,
    parse_json_object,
)
from app.memory.public import InMemoryBiTemporalStore
from app.shared.config import load_settings
from app.shared.types import MemTXZone, TaintLevel

WS_A = "01944000-0000-7000-8000-000000000001"
AUTH_SECRET = "live-wiring-test-auth-secret"
URN = "urn:k8s:prod:checkout/deployment/checkout-api"


def _parse_sse_frames(body: str) -> list[tuple[str, dict[str, Any]]]:
    frames: list[tuple[str, dict[str, Any]]] = []
    for block in body.strip().split("\n\n"):
        event_id = ""
        data_line = ""
        for line in block.splitlines():
            if line.startswith("id:"):
                event_id = line.split(":", 1)[1].strip()
            elif line.startswith("data:"):
                data_line = line.split(":", 1)[1].strip()
        if data_line:
            frames.append((event_id, json.loads(data_line)))
    return frames


@pytest.mark.asyncio
async def test_openai_compatible_client_payload_auth_usage_and_json_parse() -> None:
    captured: list[httpx.Request] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(
            200,
            json={
                "model": "deepseek-chat",
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": '```json\n{"summary":"pool exhaustion","hypotheses":[]}\n```',
                        }
                    }
                ],
                "usage": {
                    "prompt_tokens": 142,
                    "completion_tokens": 38,
                    "total_tokens": 180,
                },
            },
        )

    client = OpenAICompatibleLLMClient(
        base_url="https://api.example.com/v1/",
        api_key="sk-test-secret-123",
        model="deepseek-chat",
        timeout_sec=10.0,
        max_retries=1,
        retry_backoff_sec=0.0,
        transport=httpx.MockTransport(_handler),
    )

    result = await client.complete(
        system_prompt="You are a triage assistant.",
        user_prompt="Analyze HTTP 5xx spike.",
        temperature=0.1,
        response_format_json=True,
        max_tokens=512,
    )

    assert len(captured) == 1
    req = captured[0]
    assert str(req.url) == "https://api.example.com/v1/chat/completions"
    assert req.headers["authorization"] == "Bearer sk-test-secret-123"
    body = json.loads(req.content.decode("utf-8"))
    assert body["model"] == "deepseek-chat"
    assert body["response_format"] == {"type": "json_object"}
    assert body["max_tokens"] == 512
    assert body["messages"][0]["role"] == "system"
    assert body["messages"][1]["role"] == "user"

    assert result.provider_mode == "openai_compatible"
    assert result.model == "deepseek-chat"
    assert result.prompt_tokens == 142
    assert result.completion_tokens == 38
    assert result.total_tokens == 180
    assert result.latency_ms >= 0.0
    parsed = result.parse_json()
    assert parsed == {"summary": "pool exhaustion", "hypotheses": []}


@pytest.mark.asyncio
async def test_openai_compatible_client_retries_429_and_fails_cleanly_on_401() -> None:
    attempts = 0

    def _retry_handler(_request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(429, headers={"Retry-After": "0"}, json={"error": "rate_limited"})
        if attempts == 2:
            return httpx.Response(503, json={"error": "upstream_unavailable"})
        return httpx.Response(
            200,
            json={
                "model": "qwen-plus",
                "choices": [{"message": {"content": '{"ok": true}'}}],
                "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18},
            },
        )

    client = OpenAICompatibleLLMClient(
        base_url="https://dashscope.example.com/compatible-mode/v1",
        api_key="sk-retry-key",
        model="qwen-plus",
        max_retries=2,
        retry_backoff_sec=0.0,
        transport=httpx.MockTransport(_retry_handler),
    )
    result = await client.complete(system_prompt="sys", user_prompt="usr")
    assert attempts == 3
    assert result.total_tokens == 18
    assert result.parse_json() == {"ok": True}

    secret_key = "sk-do-not-leak-this-secret"
    auth_fail_client = OpenAICompatibleLLMClient(
        base_url="https://api.example.com/v1",
        api_key=secret_key,
        model="gpt-4o-mini",
        max_retries=2,
        retry_backoff_sec=0.0,
        transport=httpx.MockTransport(lambda _req: httpx.Response(401, json={"error": "bad key"})),
    )
    with pytest.raises(LLMClientError) as exc_info:
        await auth_fail_client.complete(system_prompt="sys", user_prompt="usr")
    assert exc_info.value.status_code == 401
    assert exc_info.value.retryable is False
    assert secret_key not in str(exc_info.value)


@pytest.mark.asyncio
async def test_build_llm_provider_defaults_to_deterministic_adapter_without_key() -> None:
    provider = build_llm_provider(api_key="")
    assert isinstance(provider, DeterministicPlannerAdapter)
    assert provider.provider_mode == "deterministic_offline"
    res = await provider.complete(
        system_prompt="sys",
        user_prompt="Investigate checkout-api pool exhaustion",
        response_format_json=True,
    )
    assert res.provider_mode == "deterministic_offline"
    assert res.total_tokens == 0
    assert res.parse_json() is not None
    assert parse_json_object("not json at all") is None


@pytest.mark.asyncio
async def test_live_sse_get_stream_runs_orchestrator_monty_memory_and_verifier() -> None:
    store = InMemoryBiTemporalStore()
    await store.project_topology_entity_upserted(
        workspace_id=WS_A,
        entity_urn=URN,
        fact_key="db.max_pool_size",
        fact_value={"max_pool_size": 10},
        summary_text="Verified fact: rev42 reduced db.max_pool_size from 100 to 10",
        valid_from=datetime(2026, 12, 22, 4, 0, 0, tzinfo=timezone.utc),
        provenance_hash="sha256:fact_pool_10",
        evidence_refs=["ev_topo_rev42"],
        memtx_zone=MemTXZone.VERIFIED,
        taint_level=TaintLevel.CLEAN,
    )

    llm_calls = 0

    def _mock_llm(request: httpx.Request) -> httpx.Response:
        nonlocal llm_calls
        llm_calls += 1
        req_json = json.loads(request.content.decode("utf-8"))
        user_ctx = json.loads(req_json["messages"][1]["content"])
        ev_id = user_ctx["evidence"][0]["evidenceId"]
        return httpx.Response(
            200,
            json={
                "model": "gpt-4o-mini",
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "summary": "DB pool exhaustion confirmed",
                                    "hypotheses": [
                                        {
                                            "id": "H1",
                                            "title": "rev42 pool shrink saturated checkout-db",
                                            "status": "supported",
                                            "confidence": 0.93,
                                            "evidenceIds": [ev_id],
                                            "sopRefs": ["sop-pg-pool@v3"],
                                            "rationale": "Matches prefetched saturation & memory fact.",
                                        }
                                    ],
                                    "causal_chain": [
                                        {
                                            "fromUrn": URN,
                                            "toUrn": "urn:pg:prod:checkout/cluster/checkout-db",
                                            "relation": "saturated_pool",
                                            "evidenceId": ev_id,
                                        },
                                        {
                                            "fromUrn": URN,
                                            "toUrn": "urn:redis:prod:checkout/cache",
                                            "relation": "hallucinated_link",
                                            "evidenceId": "ev_does_not_exist",
                                        },
                                    ],
                                }
                            )
                        }
                    }
                ],
                "usage": {
                    "prompt_tokens": 210,
                    "completion_tokens": 95,
                    "total_tokens": 305,
                },
            },
        )

    llm_client = OpenAICompatibleLLMClient(
        base_url="https://api.openai.com/v1",
        api_key="sk-live-test",
        model="gpt-4o-mini",
        transport=httpx.MockTransport(_mock_llm),
    )

    live_app = create_app(
        memory_store=store,
        auth_secret=AUTH_SECRET,
        offline_vcr_demo=False,
        llm_client=llm_client,
    )
    tok = mint_auth_token(secret=AUTH_SECRET, workspace_id=WS_A, actor_id="sre-live", roles=("viewer",))
    hdrs = {"Authorization": f"Bearer {tok}", "Accept": "text/event-stream"}

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=live_app), base_url="http://test") as client:
        # Anonymous request MUST be rejected with 401 in live mode.
        unauth = await client.get("/api/v1/investigations/inc_live_01/stream")
        assert unauth.status_code == 401

        resp = await client.get(
            "/api/v1/investigations/inc_live_01/stream",
            params={
                "thread_id": "thr_live_1",
                "run_id": "run_live_1",
                "prompt": "Investigate checkout-api latency spike",
            },
            headers=hdrs,
        )
        assert resp.status_code == 200
        assert resp.headers["content-type"].startswith("text/event-stream")

        frames = _parse_sse_frames(resp.text)
        assert [fid for fid, _ in frames] == ["1", "2", "3", "4", "5", "6"]
        assert [ev["type"] for _, ev in frames] == [
            "RUN_STARTED",
            "STEP_STARTED",
            "STATE_DELTA",
            "STEP_FINISHED",
            "CUSTOM",
            "RUN_FINISHED",
        ]
        assert llm_calls == 1

        delta_ops = frames[2][1]["delta"]
        hyp_ops = [op for op in delta_ops if op["path"] == "/hypotheses/-"]
        chain_ops = [op for op in delta_ops if op["path"] == "/causalChain/-"]
        monty_op = next(op for op in delta_ops if op["path"] == "/telemetry/monty")
        usage_op = next(op for op in delta_ops if op["path"] == "/telemetry/usage")

        assert len(hyp_ops) == 1
        assert hyp_ops[0]["value"]["id"] == "H1"
        assert "saturated" in hyp_ops[0]["value"]["title"]

        # CitationVerifier MUST verify real evidence and flag hallucinated evidenceId as unverified!
        assert len(chain_ops) == 2
        assert chain_ops[0]["value"]["verified"] is True
        assert chain_ops[1]["value"]["verified"] is False

        # Warm AsyncMonty sandbox ran live and tagged output tainted=True.
        assert monty_op["value"]["status"] == "ok"
        assert monty_op["value"]["tainted"] is True
        assert monty_op["value"]["summary"]["metric_count"] >= 1

        # Real provider token usage + bi-temporal memory recall count captured.
        assert usage_op["value"]["providerMode"] == "openai_compatible"
        assert usage_op["value"]["model"] == "gpt-4o-mini"
        assert usage_op["value"]["promptTokens"] == 210
        assert usage_op["value"]["completionTokens"] == 95
        assert usage_op["value"]["totalTokens"] == 305
        assert usage_op["value"]["recalledFactsCount"] == 1
        assert usage_op["value"]["staticPrefixHash"]

        tnr_ev = frames[4][1]
        assert tnr_ev["name"] == "intermind.tnr_interrupt"
        assert tnr_ev["value"]["provider_mode"] == "openai_compatible"
        assert tnr_ev["value"]["simulated"] is False

        # Last-Event-ID resume works on GET live stream too.
        resumed = await client.get(
            "/api/v1/investigations/inc_live_01/stream",
            headers={**hdrs, "Last-Event-ID": "4"},
        )
        assert resumed.status_code == 200
        resumed_frames = _parse_sse_frames(resumed.text)
        assert [fid for fid, _ in resumed_frames] == ["5", "6"]


@pytest.mark.asyncio
async def test_live_sse_get_stream_zero_key_deterministic_fallback() -> None:
    live_app = create_app(
        auth_secret=AUTH_SECRET,
        offline_vcr_demo=False,
        llm_client=DeterministicPlannerAdapter(),
    )
    tok = mint_auth_token(secret=AUTH_SECRET, workspace_id=WS_A, actor_id="sre-offline", roles=("viewer",))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=live_app), base_url="http://test") as client:
        resp = await client.get(
            "/api/v1/investigations/inc_det_01/stream",
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert resp.status_code == 200
    frames = _parse_sse_frames(resp.text)
    assert [ev["type"] for _, ev in frames] == [
        "RUN_STARTED",
        "STEP_STARTED",
        "STATE_DELTA",
        "STEP_FINISHED",
        "CUSTOM",
        "RUN_FINISHED",
    ]
    delta_ops = frames[2][1]["delta"]
    usage_op = next(op for op in delta_ops if op["path"] == "/telemetry/usage")
    monty_op = next(op for op in delta_ops if op["path"] == "/telemetry/monty")
    assert usage_op["value"]["providerMode"] == "deterministic_offline"
    assert monty_op["value"]["status"] == "ok"
    assert monty_op["value"]["tainted"] is True


@pytest.mark.asyncio
async def test_lifespan_wires_pg_and_nats_and_cleans_up(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql://harness:pw@pg.internal:5432/intermind")
    monkeypatch.setenv("NATS_URL", "nats://nats.internal:4222")
    monkeypatch.delenv("INTERMIND_DISABLE_PG", raising=False)
    monkeypatch.delenv("INTERMIND_DISABLE_NATS", raising=False)

    events: list[str] = []

    class _FakePgRepo(InMemoryBiTemporalStore):
        def __init__(self, database_url: str) -> None:
            super().__init__()
            self.database_url = database_url

        async def open(self) -> None:
            events.append(f"pg.open:{self.database_url}")

        async def close(self) -> None:
            events.append("pg.close")

    class _FakeEventsWorker:
        def __init__(self, *, projector: Any, alert_consumer: Any, nats_url: str) -> None:
            self.projector = projector
            self.alert_consumer = alert_consumer
            self.nats_url = nats_url

        async def start(self) -> None:
            events.append(f"nats.start:{self.nats_url}")

        async def stop(self) -> None:
            events.append("nats.stop")

    wired_app = create_app(
        auth_secret=AUTH_SECRET,
        pg_repo_factory=_FakePgRepo,
        events_worker_factory=_FakeEventsWorker,
    )

    async with wired_app.router.lifespan_context(wired_app):
        # Allow background task to finish calling start().
        await asyncio.sleep(0.01)
        assert isinstance(wired_app.state.memory_store, _FakePgRepo)
        assert wired_app.state.storage_backend == "postgres"
        assert wired_app.state.events_worker_active is True
        assert wired_app.state.events_worker_task is not None
        assert not wired_app.state.events_worker_task.done()

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=wired_app), base_url="http://test"
        ) as client:
            hz = await client.get("/healthz")
        assert hz.status_code == 200
        hz_json = hz.json()
        assert hz_json["storageBackend"] == "postgres"
        assert hz_json["natsWorkerActive"] is True

    assert wired_app.state.events_worker_active is False
    assert wired_app.state.events_worker_task is None
    assert events == [
        "pg.open:postgresql://harness:pw@pg.internal:5432/intermind",
        "nats.start:nats://nats.internal:4222",
        "nats.stop",
        "pg.close",
    ]


@pytest.mark.asyncio
async def test_lifespan_respects_disable_pg_and_unset_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql://unused:pw@pg.internal:5432/intermind")
    monkeypatch.setenv("INTERMIND_DISABLE_PG", "true")
    monkeypatch.delenv("NATS_URL", raising=False)
    monkeypatch.delenv("INTERMIND_NATS_URL", raising=False)

    settings = load_settings()
    assert settings.database_url_configured is False
    assert settings.nats_url_configured is False

    called: list[str] = []
    app_offline = create_app(
        auth_secret=AUTH_SECRET,
        pg_repo_factory=lambda _url: called.append("pg"),
        events_worker_factory=lambda **_kw: called.append("nats"),
    )
    async with app_offline.router.lifespan_context(app_offline):
        assert isinstance(app_offline.state.memory_store, InMemoryBiTemporalStore)
        assert app_offline.state.storage_backend == "memory"
        assert app_offline.state.events_worker_active is False
    assert called == []
