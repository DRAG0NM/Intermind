"""Tests for FastAPI AG-UI SSE endpoint, camelCase wire format, and Last-Event-ID resume."""

from __future__ import annotations

import json

import httpx
import pytest

from app.api.main import app


def _parse_sse_frames(body: str) -> list[tuple[str, dict[str, object]]]:
    frames: list[tuple[str, dict[str, object]]] = []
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
async def test_healthz_endpoint() -> None:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/healthz")
    assert resp.status_code == 200
    payload = resp.json()
    assert payload["status"] == "ok"
    assert payload["service"] == "intermind-harness"


@pytest.mark.asyncio
async def test_ag_ui_sse_stream_emits_camelcase_events_and_frame_ids() -> None:
    transport = httpx.ASGITransport(app=app)
    request_body = {
        "threadId": "thread_01",
        "runId": "run_01",
        "messages": [
            {"id": "m1", "role": "user", "content": "Investigate checkout-api 5xx spike"}
        ],
    }
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/api/v1/investigations/inc_demo_01/stream",
            json=request_body,
            headers={"Accept": "text/event-stream"},
        )

    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/event-stream")

    frames = _parse_sse_frames(resp.text)
    assert [fid for fid, _ in frames] == ["1", "2", "3", "4", "5", "6"]

    types = [ev["type"] for _, ev in frames]
    assert types == [
        "RUN_STARTED",
        "TOOL_CALL_START",
        "STATE_DELTA",
        "TOOL_CALL_END",
        "CUSTOM",
        "RUN_FINISHED",
    ]

    # Verify camelCase AG-UI serialization
    run_started = frames[0][1]
    assert run_started["threadId"] == "thread_01"
    assert run_started["runId"] == "run_01"

    tool_start = frames[1][1]
    assert tool_start["toolCallId"] == "tc_monty_1"
    assert tool_start["toolCallName"] == "monty.code_mode"

    state_delta = frames[2][1]
    delta_ops = state_delta["delta"]
    assert isinstance(delta_ops, list)
    assert delta_ops[0]["op"] == "add"
    assert delta_ops[0]["path"] == "/hypotheses/-"
    assert delta_ops[1]["path"] == "/causalChain/-"
    assert delta_ops[1]["value"]["verified"] is True

    tnr_custom = frames[4][1]
    assert tnr_custom["name"] == "intermind.tnr_interrupt"
    assert tnr_custom["value"]["action"] == "k8s.rollout_rollback"
    assert tnr_custom["value"]["target"] == "checkout-api:rev41"


@pytest.mark.asyncio
async def test_ag_ui_sse_stream_supports_last_event_id_resume() -> None:
    transport = httpx.ASGITransport(app=app)
    request_body = {
        "threadId": "thread_02",
        "runId": "run_02",
        "messages": [{"id": "m2", "role": "user", "content": "Resume stream"}],
    }
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/api/v1/investigations/inc_demo_01/stream",
            json=request_body,
            headers={"Accept": "text/event-stream", "Last-Event-ID": "3"},
        )

    assert resp.status_code == 200
    frames = _parse_sse_frames(resp.text)
    assert [fid for fid, _ in frames] == ["4", "5", "6"]
    assert [ev["type"] for _, ev in frames] == [
        "TOOL_CALL_END",
        "CUSTOM",
        "RUN_FINISHED",
    ]
