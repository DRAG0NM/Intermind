"""FastAPI entrypoint exposing health checks, AG-UI SSE streams, and CQRS query APIs.

Protocol alignment:
- Uses real ``ag_ui.core`` events and ``ag_ui.encoder.EventEncoder`` (camelCase JSON).
- Emits SSE ``id: <seq>`` frames and honors ``Last-Event-ID`` for seamless resume.
- Emits Offline VCR demo fixtures matching ``v2/contracts/ag-ui/intermind_events.schema.json``.
- Exposes bi-temporal memory timeline, OWASP ASI06 temporal rollback, and incident queries.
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
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from app.incident.public import IncidentService, PrefetchSnapshotDTO
from app.investigation.citation_verifier import CitationVerifier
from app.investigation.tnr_saga import InvariantCheck, TNRContract, TNRSagaRunner
from app.memory.public import (
    BiTemporalFactDTO,
    BiTemporalStorePort,
    InMemoryBiTemporalStore,
)
from app.shared.config import load_settings
from app.shared.types import CausalEdge, ErrorCode, EvidenceRef
from evals.run_suite import run_eval_suite

_DEMO_WORKSPACE_ID = UUID("01944000-0000-7000-8000-000000000001")


class TemporalRollbackRequest(BaseModel):
    """Request body for POST /api/v1/memory/rollback (OWASP ASI06)."""

    model_config = ConfigDict(populate_by_name=True)

    workspace_id: str | None = Field(default=None, alias="workspaceId")
    since_recorded_at: datetime = Field(alias="sinceRecordedAt")
    provenance_hashes: list[str] = Field(alias="provenanceHashes", min_length=1)
    dry_run: bool = Field(default=True, alias="dryRun")


class TNRExecuteRequest(BaseModel):
    """Request body for POST /api/v1/investigations/{incident_id}/tnr."""

    model_config = ConfigDict(populate_by_name=True)

    dry_run: bool = Field(default=True, alias="dryRun")
    capability: str = Field(default="k8s.rollout_rollback")
    target_version: str = Field(default="checkout-api:rev41", alias="targetVersion")
    idempotency_key: str | None = Field(default=None, alias="idempotencyKey")
    simulate_degradation: bool = Field(default=False, alias="simulateDegradation")
    simulate_rollback_failure: bool = Field(default=False, alias="simulateRollbackFailure")


def _serialize_fact(fact: BiTemporalFactDTO) -> dict[str, object]:
    return fact.model_dump(mode="json")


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


def create_app(
    *,
    memory_store: BiTemporalStorePort | None = None,
    incident_service: IncidentService | None = None,
    tnr_runner: TNRSagaRunner | None = None,
) -> FastAPI:
    """Create and configure the Intermind v1 Harness FastAPI application."""
    settings = load_settings()
    store: BiTemporalStorePort = memory_store or InMemoryBiTemporalStore()
    incidents: IncidentService = incident_service or IncidentService()
    saga_runner: TNRSagaRunner = tnr_runner or TNRSagaRunner()

    fastapi_app = FastAPI(
        title="Intermind v1 Harness",
        version="1.0.0",
    )
    fastapi_app.state.memory_store = store
    fastapi_app.state.incident_service = incidents
    fastapi_app.state.tnr_runner = saga_runner

    @fastapi_app.get("/healthz")
    async def healthz() -> dict[str, object]:
        return {
            "status": "ok",
            "service": "intermind-harness",
            "version": "1.0.0",
            "offlineVcrDemo": settings.offline_vcr_demo,
        }

    @fastapi_app.get("/api/v1/memory/entities/{entity_urn:path}/timeline")
    async def get_entity_timeline(
        entity_urn: str,
        workspace_id: str | None = Query(default=None),
        as_of: datetime | None = Query(default=None),
        system_time: datetime | None = Query(default=None),
        include_invalidated: bool = Query(default=True),
    ) -> dict[str, object]:
        ws = workspace_id or settings.default_workspace_id
        try:
            timeline = await fastapi_app.state.memory_store.get_timeline(
                workspace_id=ws,
                entity_urn=entity_urn,
                include_invalidated=include_invalidated,
            )
            if as_of is not None:
                active = await fastapi_app.state.memory_store.query_as_of(
                    workspace_id=ws,
                    entity_urn=entity_urn,
                    as_of_valid_time=as_of,
                    as_of_system_time=system_time,
                )
            else:
                active = await fastapi_app.state.memory_store.get_active_facts(
                    workspace_id=ws,
                    entity_urn=entity_urn,
                )
        except ValueError as exc:
            raise HTTPException(
                status_code=400,
                detail={"code": ErrorCode.AUTH_WORKSPACE_REQUIRED.value, "message": str(exc)},
            ) from exc

        return {
            "workspaceId": ws,
            "entityUrn": entity_urn,
            "asOf": as_of.isoformat() if as_of is not None else None,
            "asOfSystemTime": system_time.isoformat() if system_time is not None else None,
            "facts": [_serialize_fact(f) for f in timeline],
            "activeFacts": [_serialize_fact(f) for f in active],
        }

    @fastapi_app.post("/api/v1/memory/rollback")
    async def temporal_rollback(body: TemporalRollbackRequest) -> dict[str, object]:
        ws = body.workspace_id or settings.default_workspace_id
        try:
            affected_ids = await fastapi_app.state.memory_store.execute_temporal_rollback(
                workspace_id=ws,
                since_recorded_at=body.since_recorded_at,
                provenance_hashes=body.provenance_hashes,
                dry_run=body.dry_run,
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=400,
                detail={"code": ErrorCode.COMMON_INVALID_ARGUMENT.value, "message": str(exc)},
            ) from exc

        return {
            "workspaceId": ws,
            "sinceRecordedAt": body.since_recorded_at.isoformat(),
            "provenanceHashes": body.provenance_hashes,
            "dryRun": body.dry_run,
            "affectedCount": len(affected_ids),
            "affectedFactIds": [str(uid) for uid in affected_ids],
        }

    @fastapi_app.get("/api/v1/incidents")
    async def list_incidents(
        workspace_id: str | None = Query(default=None),
        status: str | None = Query(default=None),
    ) -> dict[str, object]:
        try:
            rows = fastapi_app.state.incident_service.list_incidents(
                workspace_id=workspace_id,
                status=status,
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=400,
                detail={"code": ErrorCode.AUTH_WORKSPACE_REQUIRED.value, "message": str(exc)},
            ) from exc

        return {
            "incidents": [inc.model_dump(mode="json") for inc in rows],
            "total": len(rows),
        }

    @fastapi_app.get("/api/v1/evals/harness-card")
    async def get_harness_card() -> dict[str, object]:
        card, cases = await run_eval_suite()
        return {
            "harnessCard": card.model_dump(mode="json"),
            "cases": [c.model_dump(mode="json") for c in cases],
        }

    @fastapi_app.post("/api/v1/investigations/{incident_id}/tnr")
    async def execute_tnr_remediation(
        incident_id: str,
        body: TNRExecuteRequest,
    ) -> dict[str, object]:
        idem_key = (
            body.idempotency_key
            or f"idem_{incident_id}_{body.target_version}_{int(body.simulate_degradation)}_{int(body.simulate_rollback_failure)}"
        )
        contract = TNRContract(
            capability=body.capability,
            risk_level="write",
            requires_hitl=True,
            pre_snapshot_tool="k8s.snapshot_deployment",
            rollback_tool="k8s.restore_snapshot",
            observation_window_sec=180,
            rollback_timeout_sec=10.0,
            invariant_checks=[
                InvariantCheck(metric="p99_latency_ms", op="<", threshold=500.0),
                InvariantCheck(metric="error_rate_5xx", op="<", threshold=0.02),
            ],
        )

        async def _dry_run(target_ver: str) -> dict[str, object]:
            return {"ok": True, "summary": f"dry-run validated {target_ver}"}

        async def _snapshot(target_ver: str) -> str:
            return f"snap_{incident_id}_{target_ver.replace(':', '_')}"

        async def _execute(key: str, target_ver: str) -> dict[str, object]:
            return {"ok": True, "idempotency_key": key, "target_version": target_ver}

        async def _observe() -> dict[str, float]:
            if body.simulate_degradation:
                return {"p99_latency_ms": 2850.0, "error_rate_5xx": 0.19}
            return {"p99_latency_ms": 145.0, "error_rate_5xx": 0.002}

        async def _rollback(snapshot_id: str) -> dict[str, object]:
            if body.simulate_rollback_failure:
                raise RuntimeError(f"failed to restore snapshot {snapshot_id}: control-plane timeout")
            return {"ok": True, "restored_snapshot": snapshot_id}

        result = await fastapi_app.state.tnr_runner.run(
            txn_id=f"tnr_{incident_id}_01",
            contract=contract,
            idempotency_key=idem_key,
            target_version=body.target_version,
            dry_run_fn=_dry_run,
            snapshot_fn=_snapshot,
            execute_fn=_execute,
            observe_fn=_observe,
            rollback_fn=_rollback,
            dry_run_only=body.dry_run,
        )
        return result.model_dump(mode="json")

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
