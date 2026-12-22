"""FastAPI entrypoint exposing health checks and AG-UI SSE investigation streams.

Protocol alignment:
- Uses real ``ag_ui.core`` events and ``ag_ui.encoder.EventEncoder`` (camelCase JSON).
- Emits SSE ``id: <seq>`` frames and honors ``Last-Event-ID`` for seamless resume.
- Emits Offline VCR demo fixtures matching ``v2/contracts/ag-ui/intermind_events.schema.json``.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import datetime, timezone
from uuid import UUID

from ag_ui.core import (
    BaseEvent,
    CustomEvent,
    EventType,
    RunAgentInput,
    RunFinishedEvent,
    RunStartedEvent,
    StateDeltaEvent,
    ToolCallEndEvent,
    ToolCallStartEvent,
)
from ag_ui.encoder import EventEncoder
from fastapi import FastAPI, Request
from fastapi.responses import StreamingResponse

from app.incident.public import IncidentService, PrefetchSnapshotDTO
from app.investigation.citation_verifier import CitationVerifier
from app.shared.config import load_settings
from app.shared.types import CausalEdge, EvidenceRef

_DEMO_WORKSPACE_ID = UUID("01944000-0000-7000-8000-000000000001")


def _parse_last_event_id(raw_value: str | None) -> int:
    if not raw_value:
        return 0
    try:
        parsed = int(raw_value.strip())
        return parsed if parsed >= 0 else 0
    except ValueError:
        return 0


def _build_offline_vcr_events(
    incident_id: str,
    body: RunAgentInput,
) -> list[tuple[int, BaseEvent]]:
    """Construct a deterministic Offline VCR AG-UI event sequence.

    Every causal edge emitted in STATE_DELTA is checked through CitationVerifier.
    """
    incident_svc = IncidentService()
    prefetch = PrefetchSnapshotDTO(
        snapshot_id=f"snap_{incident_id}",
        workspace_id=_DEMO_WORKSPACE_ID,
        primary_urn="urn:k8s:prod:checkout/deployment/checkout-api",
        captured_at=datetime(2026, 12, 22, 5, 0, 0, tzinfo=timezone.utc),
        active_alerts=[{"code": "HTTP_5XX_SPIKE", "rate": 0.14}],
        metrics_summary={"pg_active_conns_ratio": 0.98, "p99_latency_ms": 2450},
        recent_deploys=[{"rev": "rev42", "diff": "db.max_pool_size: 100 -> 10"}],
        topology_neighbors=["urn:pg:prod:checkout/cluster/checkout-db"],
        tainted=True,
    )
    incident = incident_svc.open_incident(
        incident_id=incident_id,
        workspace_id=_DEMO_WORKSPACE_ID,
        primary_urn=prefetch.primary_urn,
        title="checkout-api HTTP 5xx spike after rev42 rollout",
        severity="p1",
        started_at=prefetch.captured_at,
        alert_codes=("HTTP_5XX_SPIKE", "PG_POOL_SATURATED"),
        prefetch=prefetch,
    )

    evidence = [
        EvidenceRef(
            evidenceId="ev_deploy_rev42",
            source="k8s.deployment_diff",
            entityUrn=incident.primary_urn,
            summary="rev42 lowered db.max_pool_size from 100 to 10",
            tainted=True,
        ),
        EvidenceRef(
            evidenceId="ev_pg_pool_98",
            source="monty.code_mode",
            entityUrn="urn:pg:prod:checkout/cluster/checkout-db",
            summary="pg_active_conns_ratio reached 0.98 within 90s of rev42",
            tainted=True,
        ),
    ]
    edge = CausalEdge(
        fromUrn=incident.primary_urn,
        toUrn="urn:pg:prod:checkout/cluster/checkout-db",
        relation="exhausted_pool",
        evidenceId="ev_pg_pool_98",
        verified=False,
        tainted=True,
    )
    verification = CitationVerifier().verify([edge], evidence)
    verified_edge = verification.verified_edges[0].model_dump(by_alias=True)

    return [
        (
            1,
            RunStartedEvent(
                type=EventType.RUN_STARTED,
                thread_id=body.thread_id,
                run_id=body.run_id,
            ),
        ),
        (
            2,
            ToolCallStartEvent(
                type=EventType.TOOL_CALL_START,
                tool_call_id="tc_monty_1",
                tool_call_name="monty.code_mode",
            ),
        ),
        (
            3,
            StateDeltaEvent(
                type=EventType.STATE_DELTA,
                delta=[
                    {
                        "op": "add",
                        "path": "/hypotheses/-",
                        "value": {
                            "id": "H1",
                            "title": "rev42 reduced checkout-api DB pool causing 5xx saturation",
                            "status": "supported",
                            "confidence": 0.94,
                            "evidenceIds": [e.evidence_id for e in evidence],
                            "sopRefs": ["sop-k8s-pg-pool@v1"],
                        },
                    },
                    {
                        "op": "add",
                        "path": "/causalChain/-",
                        "value": verified_edge,
                    },
                ],
            ),
        ),
        (
            4,
            ToolCallEndEvent(
                type=EventType.TOOL_CALL_END,
                tool_call_id="tc_monty_1",
            ),
        ),
        (
            5,
            CustomEvent(
                type=EventType.CUSTOM,
                name="intermind.tnr_interrupt",
                value={
                    "txn_id": f"tnr_{incident_id}_01",
                    "action": "k8s.rollout_rollback",
                    "target": "checkout-api:rev41",
                    "idempotency_key": f"idem_{incident.fingerprint[:16]}",
                    "snapshot_id": prefetch.snapshot_id,
                    "observation_window_sec": 180,
                },
            ),
        ),
        (
            6,
            RunFinishedEvent(
                type=EventType.RUN_FINISHED,
                thread_id=body.thread_id,
                run_id=body.run_id,
            ),
        ),
    ]


def create_app() -> FastAPI:
    """Create and configure the Intermind v2.2 Harness FastAPI application."""
    settings = load_settings()
    fastapi_app = FastAPI(
        title="Intermind v2.2 AI Harness",
        version="2.2.0",
    )

    @fastapi_app.get("/healthz")
    async def healthz() -> dict[str, object]:
        return {
            "status": "ok",
            "service": "intermind-harness",
            "version": "2.2.0",
            "offlineVcrDemo": settings.offline_vcr_demo,
        }

    @fastapi_app.post("/api/v1/investigations/{incident_id}/stream")
    async def stream_investigation(
        incident_id: str,
        body: RunAgentInput,
        request: Request,
    ) -> StreamingResponse:
        encoder = EventEncoder(accept=request.headers.get("accept"))
        last_event_id = _parse_last_event_id(request.headers.get("last-event-id"))
        events = _build_offline_vcr_events(incident_id, body)

        async def event_gen() -> AsyncIterator[str]:
            for seq, event in events:
                if seq <= last_event_id:
                    continue
                yield f"id: {seq}\n{encoder.encode(event)}"

        return StreamingResponse(
            event_gen(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )

    return fastapi_app


app = create_app()
