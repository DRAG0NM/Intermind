"""Unit tests for Intermind v1.5 Track 1: progressive SSE, NATS auth/HMAC signing,
metrics Bearer auth, sleep run persistence, Monty lifespan, and migration 0004.
"""

from __future__ import annotations

import asyncio
import json
import ssl
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest

from app.api.auth import mint_auth_token
from app.api.events_worker import (
    HarnessEventsWorker,
    build_nats_connect_kwargs,
    compute_cloudevent_signature,
    verify_cloudevent_signature,
)
from app.api.main import create_app
from app.incident.public import IncidentService, TelemetryAlertConsumer
from app.investigation.public import (
    LLMCompletionResult,
    LLMProviderPort,
    TNRSagaRunner,
)
from app.memory.public import (
    InMemoryBiTemporalStore,
    PgBiTemporalRepository,
    SleepConsolidationReport,
    SleepConsolidationWorker,
    TopologyEntityProjector,
    build_demo_sleep_episodes,
)
from app.shared.types import MemTXZone, TaintLevel

WS_A = "01944000-0000-7000-8000-000000000001"
WS_A_UUID = UUID(WS_A)
AUTH_SECRET = "v15-track1-auth-secret"
SIGNING_SECRET = "v15-event-signing-hmac-secret"
URN = "urn:k8s:prod:checkout/deployment/checkout-api"
T_0441 = datetime(2026, 12, 22, 4, 41, 0, tzinfo=timezone.utc)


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


def _topology_event(
    *,
    event_id: str,
    pool_size: int = 100,
    source: str = "urn:intermind:control-plane:topology",
) -> dict[str, Any]:
    return {
        "specversion": "1.0",
        "id": event_id,
        "source": source,
        "type": "topology.entity.upserted.v1",
        "subject": f"intermind.v1.{WS_A}.topology.entity_upserted",
        "time": T_0441.isoformat(),
        "datacontenttype": "application/json",
        "workspaceid": WS_A,
        "data": {
            "entity_urn": URN,
            "entity_kind": "k8s.deployment",
            "name": "checkout-api",
            "version": 2,
            "observed_at": T_0441.isoformat(),
            "labels": {"env": "prod"},
            "properties": {"db.max_pool_size": {"value": pool_size, "rev": "rev42"}},
            "relations": [],
        },
    }


# ---------------------------------------------------------------------------
# 1. Progressive AG-UI SSE Streaming (H2-16 & M2-13)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_progressive_sse_yields_run_started_before_llm_finishes_and_resumes() -> None:
    llm_entered = asyncio.Event()
    release_llm = asyncio.Event()
    llm_calls = 0

    class _GatedLLMProvider:
        provider_mode = "openai_compatible"

        async def complete(
            self,
            *,
            system_prompt: str,
            user_prompt: str,
            temperature: float = 0.0,
            response_format_json: bool = True,
            max_tokens: int | None = None,
        ) -> LLMCompletionResult:
            nonlocal llm_calls
            llm_calls += 1
            llm_entered.set()
            await release_llm.wait()
            parsed_in = json.loads(user_prompt)
            ev_id = parsed_in["evidence"][0]["evidenceId"]
            return LLMCompletionResult(
                content=json.dumps(
                    {
                        "summary": "Gated progressive diagnosis complete",
                        "hypotheses": [
                            {
                                "id": "H1",
                                "title": "Progressive stream verified",
                                "status": "supported",
                                "confidence": 0.91,
                                "evidenceIds": [ev_id],
                            }
                        ],
                        "causal_chain": [
                            {
                                "fromUrn": URN,
                                "toUrn": "urn:pg:prod:checkout/cluster/checkout-db",
                                "relation": "exhausted_pool",
                                "evidenceId": ev_id,
                            }
                        ],
                    }
                ),
                model="gated-mock-model",
                provider_mode="openai_compatible",
                prompt_tokens=100,
                completion_tokens=40,
                total_tokens=140,
                latency_ms=12.0,
            )

    live_app = create_app(
        auth_secret=AUTH_SECRET,
        offline_vcr_demo=False,
        llm_client=_GatedLLMProvider(),  # type: ignore[arg-type]
    )
    token = mint_auth_token(
        secret=AUTH_SECRET,
        workspace_id=WS_A,
        actor_id="sre-sse",
        roles=("viewer",),
    )

    # Exercise raw ASGI streaming so we observe exact chunk emission order in real time!
    received_chunks: list[str] = []
    first_chunk_seen = asyncio.Event()

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": "/api/v1/investigations/inc_prog_01/stream",
        "raw_path": b"/api/v1/investigations/inc_prog_01/stream",
        "query_string": b"thread_id=thr_prog&run_id=run_prog",
        "headers": [
            (b"authorization", f"Bearer {token}".encode("ascii")),
            (b"accept", b"text/event-stream"),
        ],
        "client": ("127.0.0.1", 50000),
        "server": ("testserver", 80),
    }

    request_sent = False
    stream_done = asyncio.Event()

    async def _receive() -> dict[str, Any]:
        nonlocal request_sent
        if not request_sent:
            request_sent = True
            return {"type": "http.request", "body": b"", "more_body": False}
        await stream_done.wait()
        return {"type": "http.disconnect"}

    async def _send(message: dict[str, Any]) -> None:
        if message["type"] == "http.response.body":
            body_bytes = message.get("body", b"")
            if body_bytes:
                received_chunks.append(body_bytes.decode("utf-8"))
                first_chunk_seen.set()
            if not message.get("more_body", False):
                stream_done.set()

    asgi_task = asyncio.create_task(live_app(scope, _receive, _send))

    # RUN_STARTED MUST arrive BEFORE we release the LLM gate!
    await asyncio.wait_for(first_chunk_seen.wait(), timeout=2.0)
    early_payload = "".join(received_chunks)
    early_frames = _parse_sse_frames(early_payload)
    assert len(early_frames) >= 1
    assert early_frames[0][0] == "1"
    assert early_frames[0][1]["type"] == "RUN_STARTED"
    assert not release_llm.is_set()
    assert not asgi_task.done()

    # Wait until orchestrator actually enters LLM, confirming stream stayed open while LLM blocked.
    await asyncio.wait_for(llm_entered.wait(), timeout=5.0)
    assert "RUN_FINISHED" not in "".join(received_chunks)

    # Release LLM and wait for stream to complete cleanly.
    release_llm.set()
    await asyncio.wait_for(asgi_task, timeout=5.0)

    all_frames = _parse_sse_frames("".join(received_chunks))
    assert [fid for fid, _ in all_frames] == ["1", "2", "3", "4", "5", "6"]
    assert [ev["type"] for _, ev in all_frames] == [
        "RUN_STARTED",
        "STEP_STARTED",
        "STATE_DELTA",
        "STEP_FINISHED",
        "CUSTOM",
        "RUN_FINISHED",
    ]
    assert llm_calls == 1

    # Last-Event-ID resume via POST and GET replays remaining frames cleanly from cache
    # without invoking the LLM a second time!
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=live_app), base_url="http://test"
    ) as client:
        resumed_get = await client.get(
            "/api/v1/investigations/inc_prog_01/stream",
            params={"thread_id": "thr_prog", "run_id": "run_prog"},
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "text/event-stream",
                "Last-Event-ID": "3",
            },
        )
        assert resumed_get.status_code == 200
        resumed_frames = _parse_sse_frames(resumed_get.text)
        assert [fid for fid, _ in resumed_frames] == ["4", "5", "6"]
        assert llm_calls == 1  # Served from replay cache!

        # POST stream also works progressively and resumes via Last-Event-ID.
        resumed_post = await client.post(
            "/api/v1/investigations/inc_prog_01/stream",
            json={"threadId": "thr_prog", "runId": "run_prog", "messages": []},
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "text/event-stream",
                "Last-Event-ID": "4",
            },
        )
        assert resumed_post.status_code == 200
        post_frames = _parse_sse_frames(resumed_post.text)
        assert [fid for fid, _ in post_frames] == ["5", "6"]
        assert llm_calls == 1


# ---------------------------------------------------------------------------
# 2. NATS Auth/TLS + HMAC-Signed CloudEvent Source Verification (H2-14)
# ---------------------------------------------------------------------------


def test_nats_connect_kwargs_builder() -> None:
    assert build_nats_connect_kwargs() == {}
    kwargs = build_nats_connect_kwargs(
        token="tok-123",
        user="harness",
        password="secret",
        tls_enabled=True,
    )
    assert kwargs["token"] == "tok-123"
    assert kwargs["user"] == "harness"
    assert kwargs["password"] == "secret"
    assert isinstance(kwargs["tls"], ssl.SSLContext)


@pytest.mark.asyncio
async def test_unsigned_control_plane_cloudevent_quarantined_and_signed_accepted() -> None:
    store = InMemoryBiTemporalStore()
    projector = TopologyEntityProjector(store)
    consumer = TelemetryAlertConsumer(IncidentService())
    worker = HarnessEventsWorker(
        projector=projector,
        alert_consumer=consumer,
        event_signing_secret=SIGNING_SECRET,
    )

    # 1. Unsigned CloudEvent claiming urn:intermind:control-plane:topology MUST be downgraded.
    unsigned_ev = _topology_event(event_id="ce_unsigned_01", pool_size=10)
    assert verify_cloudevent_signature(unsigned_ev, SIGNING_SECRET) is False

    res_unsigned = await worker.dispatch_message(
        unsigned_ev["subject"],
        json.dumps(unsigned_ev).encode("utf-8"),
    )
    assert res_unsigned["sourceVerified"] is False
    assert res_unsigned["tainted"] is True
    assert res_unsigned["memtxZones"] == ["quarantined"]

    timeline_after_unsigned = await store.get_timeline(WS_A, URN)
    assert len(timeline_after_unsigned) == 1
    assert timeline_after_unsigned[0].taint_level == TaintLevel.TAINTED
    assert timeline_after_unsigned[0].memtx_zone == MemTXZone.QUARANTINED

    # 2. Tampered signature MUST also be downgraded to TAINTED / QUARANTINED.
    tampered_ev = _topology_event(event_id="ce_tampered_02", pool_size=20)
    tampered_ev["im_event_sig"] = "deadbeef" * 8
    assert verify_cloudevent_signature(tampered_ev, SIGNING_SECRET) is False

    res_tampered = await worker.dispatch_message(
        tampered_ev["subject"],
        json.dumps(tampered_ev).encode("utf-8"),
    )
    assert res_tampered["sourceVerified"] is False
    assert res_tampered["tainted"] is True
    assert res_tampered["memtxZones"] == ["quarantined"]

    # 3. Validly HMAC-signed CloudEvent MUST be accepted as CLEAN / VERIFIED.
    signed_ev = _topology_event(event_id="ce_signed_03", pool_size=250)
    signed_ev["im_event_sig"] = compute_cloudevent_signature(signed_ev, SIGNING_SECRET)
    assert verify_cloudevent_signature(signed_ev, SIGNING_SECRET) is True

    res_signed = await worker.dispatch_message(
        signed_ev["subject"],
        json.dumps(signed_ev).encode("utf-8"),
    )
    assert res_signed["sourceVerified"] is True
    assert res_signed["tainted"] is False
    assert res_signed["memtxZones"] == ["verified"]

    active = await store.get_active_facts(WS_A, URN)
    assert len(active) == 1
    assert active[0].fact_value["value"] == 250
    assert active[0].taint_level == TaintLevel.CLEAN
    assert active[0].memtx_zone == MemTXZone.VERIFIED


@pytest.mark.asyncio
async def test_strict_source_verification_without_secret_fails_closed() -> None:
    store = InMemoryBiTemporalStore()
    worker = HarnessEventsWorker(
        projector=TopologyEntityProjector(store),
        alert_consumer=TelemetryAlertConsumer(IncidentService()),
        event_signing_secret="",
        strict_source_verification=True,
    )
    ev = _topology_event(event_id="ce_strict_no_secret", pool_size=50)
    res = await worker.dispatch_message(ev["subject"], json.dumps(ev).encode("utf-8"))
    assert res["sourceVerified"] is False
    assert res["tainted"] is True
    assert res["memtxZones"] == ["quarantined"]


# ---------------------------------------------------------------------------
# 3. Metrics Bearer Token Auth (M2-03)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_metrics_endpoint_enforces_bearer_token_when_configured(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("INTERMIND_METRICS_TOKEN", "prom-scrape-secret-v15")
    protected_app = create_app(auth_secret=AUTH_SECRET)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=protected_app), base_url="http://test"
    ) as client:
        r_missing = await client.get("/metrics")
        assert r_missing.status_code == 401

        r_wrong = await client.get(
            "/metrics", headers={"Authorization": "Bearer wrong-token"}
        )
        assert r_wrong.status_code == 401

        r_bad_scheme = await client.get(
            "/metrics", headers={"Authorization": "Basic prom-scrape-secret-v15"}
        )
        assert r_bad_scheme.status_code == 401

        r_ok = await client.get(
            "/metrics",
            headers={"Authorization": "Bearer prom-scrape-secret-v15"},
        )
        assert r_ok.status_code == 200
        assert "intermind_http_requests_total" in r_ok.text


# ---------------------------------------------------------------------------
# 4. Sleep Consolidation Worker Persistence Callback & PG SQL Contract (M2-05)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_sleep_worker_records_run_metadata_via_persistence_callback() -> None:
    store = InMemoryBiTemporalStore()
    recorded_reports: list[SleepConsolidationReport] = []

    async def _persist_run(report: SleepConsolidationReport) -> None:
        recorded_reports.append(report)

    worker = SleepConsolidationWorker(
        store=store,
        on_run_completed=_persist_run,
    )
    report = await worker.consolidate(
        WS_A,
        build_demo_sleep_episodes(WS_A_UUID),
        min_recurrence=1,
        untrusted_input=False,
    )
    assert len(recorded_reports) == 1
    assert recorded_reports[0].run_id == report.run_id
    assert recorded_reports[0].workspace_id == WS_A
    assert recorded_reports[0].episodes_processed == 3
    assert recorded_reports[0].facts_blocked == 1


@pytest.mark.asyncio
async def test_pg_repo_record_sleep_run_sql_contract() -> None:
    expected_row_id = uuid4()
    sql_log: list[tuple[str, Any]] = []

    class _FakeCur:
        async def execute(self, sql_text: str, params: Any = None) -> None:
            sql_log.append((sql_text, params))

        async def fetchone(self) -> tuple[Any, ...]:
            return (expected_row_id,)

        async def __aenter__(self) -> _FakeCur:
            return self

        async def __aexit__(self, *_args: object) -> None:
            return None

    class _FakeConn:
        @asynccontextmanager
        async def transaction(self):
            yield self

        def cursor(self) -> _FakeCur:
            return _FakeCur()

    class _FakePool:
        @asynccontextmanager
        async def connection(self):
            yield _FakeConn()

    pg_repo = PgBiTemporalRepository(pool=_FakePool())
    now = datetime.now(timezone.utc)
    dummy_report = SleepConsolidationReport(
        run_id="sleep_sql_test_01",
        workspace_id=WS_A,
        db_role="sleep_worker_role",
        dry_run=False,
        started_at=now,
        completed_at=now,
        episodes_processed=3,
        facts_promoted=2,
        facts_redacted=0,
        facts_quarantined=0,
        facts_blocked=1,
        skills_promoted=1,
        negative_lessons_recorded=2,
    )
    row_id = await pg_repo.record_sleep_run(dummy_report)
    assert row_id == expected_row_id
    assert sql_log[0][0] == f"SET LOCAL app.current_workspace_id = '{WS_A}'"
    assert "INSERT INTO harness.sleep_consolidation_runs" in sql_log[1][0]


# ---------------------------------------------------------------------------
# 5. Monty Lifespan Warmup/Shutdown & Migration 0004 Invariants (M2-13, H2-10)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_monty_lifespan_warmup_and_shutdown(monkeypatch: pytest.MonkeyPatch) -> None:
    import app.api.main as api_main

    lifecycle: list[str] = []

    async def _fake_warm() -> None:
        lifecycle.append("warm")

    async def _fake_shutdown() -> None:
        lifecycle.append("shutdown")

    monkeypatch.setattr(api_main, "warm_codemode_pool", _fake_warm)
    monkeypatch.setattr(api_main, "shutdown_codemode_pool", _fake_shutdown)
    monkeypatch.delenv("INTERMIND_DISABLE_MONTY_WARMUP", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("NATS_URL", raising=False)

    app_v15 = create_app(auth_secret=AUTH_SECRET)
    assert app_v15.version == "1.21.0"
    async with app_v15.router.lifespan_context(app_v15):
        assert app_v15.state.monty_pool_warm is True
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_v15), base_url="http://test"
        ) as client:
            hz = await client.get("/healthz")
            assert hz.status_code == 200
            assert hz.json()["version"] == "1.21.0"
            assert hz.json()["montyPoolWarm"] is True

    assert app_v15.state.monty_pool_warm is False
    assert lifecycle == ["warm", "shutdown"]


def test_migration_0004_tnr_ledger_and_incidents_invariants() -> None:
    mig_path = (
        Path(__file__).resolve().parent.parent
        / "migrations"
        / "versions"
        / "0004_tnr_ledger_and_incidents.py"
    )
    text = mig_path.read_text(encoding="utf-8")
    assert 'revision: str = "0004_tnr_ledger_and_incidents"' in text
    assert 'down_revision: Union[str, None] = "0003_bitemporal_unique_active"' in text
    assert "CREATE SCHEMA" not in text
    for table in ("harness.incidents", "harness.tnr_proposals", "harness.tnr_ledger"):
        assert f"CREATE TABLE IF NOT EXISTS {table}" in text
        assert f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;" in text
        assert f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;" in text
    assert text.count("current_setting('app.current_workspace_id', true)::uuid") >= 6
