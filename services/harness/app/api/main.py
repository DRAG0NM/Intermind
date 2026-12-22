"""FastAPI entrypoint exposing health checks, AG-UI SSE streams, and CQRS query APIs (v1.1 hardened).

Security & performance invariants:
- HMAC-SHA256 bearer-token authentication on all API routes except ``/healthz`` (H-01).
- Workspace and actor identity derived strictly from the verified principal (H-01).
- 1 MiB ASGI request body limit middleware and Pydantic ``max_length`` bounds (H-18).
- ChatOps webhook fails closed when secret is empty and binds HMAC to
  ``provider + route + timestamp + nonce + sha256(body)`` with replay nonce cache (H-02).
- TNR write executions enforce single-use server-side HITL approval tokens (H-03) and
  return HTTP 409 on idempotency fingerprint conflicts (H-04).
- ``/api/v1/evals/harness-card`` and ``/api/v1/evals/retriever-ab`` are lazily cached
  in memory with ``ETag`` / ``If-None-Match`` support (H-15).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
from collections.abc import AsyncIterator
from datetime import datetime, timezone
from typing import Any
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
from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.api.auth import (
    OPERATOR_ROLES,
    READER_ROLES,
    BodySizeLimitMiddleware,
    authenticate_request,
    enforce_workspace_match,
)
from app.chatops.public import (
    ChatOpsAdapterRegistry,
    ChatOpsCallbackDTO,
    ChatOpsCardDTO,
    ChatOpsProvider,
    ReplayNonceCache,
    verify_callback_hmac,
)
from app.incident.public import IncidentService, PrefetchSnapshotDTO
from app.investigation.citation_verifier import CitationVerifier
from app.investigation.tnr_saga import (
    HITLApprovalRegistry,
    HITLApprovalRequiredError,
    IdempotencyConflictError,
    InvariantCheck,
    TNRContract,
    TNRSagaResult,
    TNRSagaRunner,
    TNRState,
    compute_args_hash,
)
from app.memory.public import (
    BiTemporalFactDTO,
    BiTemporalStorePort,
    InMemoryBiTemporalStore,
    SleepConsolidationWorker,
    SleepEpisodeInput,
    build_demo_sleep_episodes,
)
from app.shared.config import load_settings
from app.shared.types import CausalEdge, ErrorCode, EvidenceRef
from evals.retriever_ab import run_retriever_ab_benchmark
from evals.run_suite import run_eval_suite

_DEMO_WORKSPACE_ID = UUID("01944000-0000-7000-8000-000000000001")


class TemporalRollbackRequest(BaseModel):
    """Request body for POST /api/v1/memory/rollback (OWASP ASI06)."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    workspace_id: str | None = Field(default=None, alias="workspaceId", max_length=64)
    since_recorded_at: datetime = Field(alias="sinceRecordedAt")
    provenance_hashes: list[str] = Field(
        alias="provenanceHashes",
        min_length=1,
        max_length=256,
    )
    dry_run: bool = Field(default=True, alias="dryRun")


class TNRApprovalRequest(BaseModel):
    """Request body for POST /api/v1/investigations/{incident_id}/tnr/approvals."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    txn_id: str = Field(alias="txnId", min_length=1, max_length=128)
    capability: str = Field(default="k8s.rollout_rollback", min_length=1, max_length=128)
    target_version: str = Field(default="checkout-api:rev41", alias="targetVersion", min_length=1, max_length=256)
    args: dict[str, Any] = Field(default_factory=dict)
    ttl_seconds: int = Field(default=300, alias="ttlSeconds", ge=10, le=3600)


class TNRExecuteRequest(BaseModel):
    """Request body for POST /api/v1/investigations/{incident_id}/tnr."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    dry_run: bool = Field(default=True, alias="dryRun")
    txn_id: str | None = Field(default=None, alias="txnId", max_length=128)
    capability: str = Field(default="k8s.rollout_rollback", min_length=1, max_length=128)
    target_version: str = Field(
        default="checkout-api:rev41",
        alias="targetVersion",
        min_length=1,
        max_length=256,
    )
    idempotency_key: str | None = Field(default=None, alias="idempotencyKey", max_length=128)
    approval_token: str | None = Field(default=None, alias="approvalToken", max_length=2048)
    args: dict[str, Any] = Field(default_factory=dict)
    allow_reconcile_retry: bool = Field(default=False, alias="allowReconcileRetry")
    simulate_degradation: bool = Field(default=False, alias="simulateDegradation")
    simulate_rollback_failure: bool = Field(default=False, alias="simulateRollbackFailure")


class SleepConsolidationRequest(BaseModel):
    """Request body for POST /api/v1/memory/sleep/run."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    workspace_id: str | None = Field(default=None, alias="workspaceId", max_length=64)
    min_recurrence: int = Field(default=1, alias="minRecurrence", ge=1, le=100)
    dry_run: bool = Field(default=False, alias="dryRun")
    episodes: list[SleepEpisodeInput] | None = Field(default=None, max_length=64)


def _serialize_fact(fact: BiTemporalFactDTO) -> dict[str, object]:
    return fact.model_dump(mode="json")


def _serialize_tnr_result(result: TNRSagaResult) -> dict[str, object]:
    """Emit canonical camelCase TNR fields plus snake_case compatibility fields."""
    raw = result.model_dump(mode="json")
    invariants_json = [inv.model_dump(mode="json") for inv in result.invariant_results]
    invariants_verified = bool(result.invariant_results) and all(
        inv.passed for inv in result.invariant_results
    )
    rollback_ready = bool(result.snapshot_id) or result.state == TNRState.DRY_RUN_OK
    return {
        **raw,
        "dryRun": result.dry_run_only,
        "capability": result.capability,
        "targetVersion": result.target_version,
        "txnId": result.txn_id,
        "workspaceId": result.workspace_id,
        "state": result.state.value,
        "invariantsVerified": invariants_verified,
        "rollbackReady": rollback_ready,
        "rollbackTriggered": result.rollback_triggered,
        "invariants": invariants_json,
        "approvedBy": result.approved_by,
        "simulated": result.simulated,
    }


def _parse_last_event_id(raw_value: str | None) -> int:
    if not raw_value:
        return 0
    try:
        parsed = int(raw_value.strip())
        return parsed if parsed >= 0 else 0
    except ValueError:
        return 0


def _compute_etag(payload_bytes: bytes) -> str:
    return f'"{hashlib.sha256(payload_bytes).hexdigest()[:24]}"'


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
                    "simulated": True,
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


def _parse_chatops_provider(raw_provider: str) -> ChatOpsProvider:
    try:
        return ChatOpsProvider(raw_provider.strip().lower())
    except ValueError as exc:
        supported = ", ".join(p.value for p in ChatOpsProvider)
        raise HTTPException(
            status_code=400,
            detail={
                "code": ErrorCode.COMMON_INVALID_ARGUMENT.value,
                "message": f"Unsupported ChatOps provider '{raw_provider}'. Supported: {supported}",
            },
        ) from exc


async def _run_default_tnr_saga(
    *,
    tnr_runner: TNRSagaRunner,
    incident_id: str,
    workspace_id: str,
    capability: str,
    target_version: str,
    idempotency_key: str | None,
    dry_run: bool,
    simulate_degradation: bool,
    simulate_rollback_failure: bool,
    txn_id: str | None = None,
    approval_token: str | None = None,
    args: dict[str, Any] | None = None,
    allow_reconcile_retry: bool = False,
    simulated: bool = True,
) -> TNRSagaResult:
    idem_key = (
        idempotency_key
        or f"idem_{incident_id}_{target_version}_{int(simulate_degradation)}_{int(simulate_rollback_failure)}"
    )
    effective_txn_id = txn_id or f"tnr_{incident_id}_01"
    contract = TNRContract(
        capability=capability,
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
        if simulate_degradation:
            return {"p99_latency_ms": 2850.0, "error_rate_5xx": 0.19}
        return {"p99_latency_ms": 145.0, "error_rate_5xx": 0.002}

    async def _rollback(snapshot_id: str) -> dict[str, object]:
        if simulate_rollback_failure:
            raise RuntimeError(f"failed to restore snapshot {snapshot_id}: control-plane timeout")
        return {"ok": True, "restored_snapshot": snapshot_id}

    return await tnr_runner.run(
        txn_id=effective_txn_id,
        workspace_id=workspace_id,
        contract=contract,
        idempotency_key=idem_key,
        target_version=target_version,
        dry_run_fn=_dry_run,
        snapshot_fn=_snapshot,
        execute_fn=_execute,
        observe_fn=_observe,
        rollback_fn=_rollback,
        dry_run_only=dry_run,
        args_hash=compute_args_hash(args),
        approval_token=approval_token,
        allow_reconcile_retry=allow_reconcile_retry,
        simulated=simulated,
    )


def create_app(
    *,
    memory_store: BiTemporalStorePort | None = None,
    incident_service: IncidentService | None = None,
    tnr_runner: TNRSagaRunner | None = None,
    chatops_registry: ChatOpsAdapterRegistry | None = None,
    chatops_secret: str | None = None,
    auth_secret: str | None = None,
    hitl_secret: str | None = None,
    eval_signing_secret: str | None = None,
    offline_vcr_demo: bool | None = None,
    max_request_body_bytes: int | None = None,
) -> FastAPI:
    """Create and configure the hardened Intermind v1 Harness FastAPI application."""
    settings = load_settings()
    store: BiTemporalStorePort = memory_store or InMemoryBiTemporalStore()
    incidents: IncidentService = incident_service or IncidentService()
    effective_hitl_secret = (
        hitl_secret if hitl_secret is not None else (settings.hitl_approval_secret or secrets.token_hex(32))
    )
    saga_runner: TNRSagaRunner = tnr_runner or TNRSagaRunner(
        hitl_registry=HITLApprovalRegistry(secret=effective_hitl_secret)
    )
    registry: ChatOpsAdapterRegistry = chatops_registry or ChatOpsAdapterRegistry()
    webhook_secret: str = (
        chatops_secret if chatops_secret is not None else settings.chatops_webhook_secret
    )
    effective_auth_secret: str = (
        auth_secret if auth_secret is not None else (settings.auth_secret or secrets.token_hex(32))
    )
    effective_eval_secret: str = (
        eval_signing_secret
        if eval_signing_secret is not None
        else (settings.eval_signing_secret or secrets.token_hex(32))
    )
    effective_demo = (
        offline_vcr_demo if offline_vcr_demo is not None else settings.offline_vcr_demo
    )
    body_limit = (
        max_request_body_bytes
        if max_request_body_bytes is not None
        else settings.max_request_body_bytes
    )

    fastapi_app = FastAPI(
        title="Intermind v1 Harness",
        version="1.0.0",
    )
    fastapi_app.add_middleware(BodySizeLimitMiddleware, max_body_bytes=body_limit)

    fastapi_app.state.memory_store = store
    fastapi_app.state.incident_service = incidents
    fastapi_app.state.tnr_runner = saga_runner
    fastapi_app.state.chatops_registry = registry
    fastapi_app.state.chatops_secret = webhook_secret
    fastapi_app.state.chatops_nonce_cache = ReplayNonceCache()
    fastapi_app.state.auth_secret = effective_auth_secret
    fastapi_app.state.eval_signing_secret = effective_eval_secret
    fastapi_app.state.offline_vcr_demo = effective_demo
    fastapi_app.state.default_workspace_id = settings.default_workspace_id
    # Lazy in-memory caches for expensive eval endpoints (H-15).
    fastapi_app.state.eval_cache_lock = asyncio.Lock()
    fastapi_app.state.harness_card_cache = None
    fastapi_app.state.retriever_ab_cache = None

    @fastapi_app.get("/healthz")
    async def healthz() -> dict[str, object]:
        return {
            "status": "ok",
            "service": "intermind-harness",
            "version": "1.0.0",
            "offlineVcrDemo": fastapi_app.state.offline_vcr_demo,
        }

    @fastapi_app.get("/api/v1/memory/entities/{entity_urn:path}/timeline")
    async def get_entity_timeline(
        request: Request,
        entity_urn: str,
        workspace_id: str | None = Query(default=None),
        as_of: datetime | None = Query(default=None),
        system_time: datetime | None = Query(default=None),
        include_invalidated: bool = Query(default=True),
    ) -> dict[str, object]:
        principal = authenticate_request(
            request,
            allowed_roles=READER_ROLES,
            allow_demo_readonly=True,
        )
        ws = enforce_workspace_match(principal, workspace_id)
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
    async def temporal_rollback(
        request: Request,
        body: TemporalRollbackRequest,
    ) -> dict[str, object]:
        principal = authenticate_request(
            request,
            allowed_roles=OPERATOR_ROLES,
            allow_demo_readonly=False,
        )
        ws = enforce_workspace_match(principal, body.workspace_id)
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
            "actorId": principal.actor_id,
            "sinceRecordedAt": body.since_recorded_at.isoformat(),
            "provenanceHashes": body.provenance_hashes,
            "dryRun": body.dry_run,
            "affectedCount": len(affected_ids),
            "affectedFactIds": [str(uid) for uid in affected_ids],
        }

    @fastapi_app.get("/api/v1/incidents")
    async def list_incidents(
        request: Request,
        workspace_id: str | None = Query(default=None),
        status: str | None = Query(default=None),
    ) -> dict[str, object]:
        principal = authenticate_request(
            request,
            allowed_roles=READER_ROLES,
            allow_demo_readonly=True,
        )
        ws = enforce_workspace_match(principal, workspace_id)
        try:
            rows = fastapi_app.state.incident_service.list_incidents(
                workspace_id=ws,
                status=status,
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=400,
                detail={"code": ErrorCode.AUTH_WORKSPACE_REQUIRED.value, "message": str(exc)},
            ) from exc

        return {
            "workspaceId": ws,
            "incidents": [inc.model_dump(mode="json") for inc in rows],
            "total": len(rows),
        }

    @fastapi_app.get("/api/v1/evals/harness-card")
    async def get_harness_card(request: Request) -> Response:
        authenticate_request(
            request,
            allowed_roles=READER_ROLES,
            allow_demo_readonly=True,
        )
        cached = fastapi_app.state.harness_card_cache
        if cached is None:
            async with fastapi_app.state.eval_cache_lock:
                cached = fastapi_app.state.harness_card_cache
                if cached is None:
                    card, cases = await run_eval_suite(
                        signing_secret=fastapi_app.state.eval_signing_secret
                    )
                    payload = {
                        "harnessCard": card.model_dump(mode="json"),
                        "cases": [c.model_dump(mode="json") for c in cases],
                    }
                    raw_bytes = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                    etag = _compute_etag(raw_bytes)
                    cached = (etag, raw_bytes)
                    fastapi_app.state.harness_card_cache = cached

        etag, raw_bytes = cached
        if request.headers.get("if-none-match") == etag:
            return Response(status_code=304, headers={"ETag": etag, "Cache-Control": "public, max-age=300"})
        return Response(
            content=raw_bytes,
            media_type="application/json",
            headers={"ETag": etag, "Cache-Control": "public, max-age=300"},
        )

    @fastapi_app.get("/api/v1/evals/retriever-ab")
    async def get_retriever_ab(request: Request) -> Response:
        authenticate_request(
            request,
            allowed_roles=READER_ROLES,
            allow_demo_readonly=True,
        )
        cached = fastapi_app.state.retriever_ab_cache
        if cached is None:
            async with fastapi_app.state.eval_cache_lock:
                cached = fastapi_app.state.retriever_ab_cache
                if cached is None:
                    report = await run_retriever_ab_benchmark()
                    raw_bytes = json.dumps(
                        report.model_dump(mode="json"),
                        separators=(",", ":"),
                        ensure_ascii=False,
                    ).encode("utf-8")
                    etag = _compute_etag(raw_bytes)
                    cached = (etag, raw_bytes)
                    fastapi_app.state.retriever_ab_cache = cached

        etag, raw_bytes = cached
        if request.headers.get("if-none-match") == etag:
            return Response(status_code=304, headers={"ETag": etag, "Cache-Control": "public, max-age=300"})
        return Response(
            content=raw_bytes,
            media_type="application/json",
            headers={"ETag": etag, "Cache-Control": "public, max-age=300"},
        )

    @fastapi_app.post("/api/v1/memory/sleep/run")
    async def run_sleep_consolidation(
        request: Request,
        body: SleepConsolidationRequest | None = None,
    ) -> dict[str, object]:
        principal = authenticate_request(
            request,
            allowed_roles=OPERATOR_ROLES,
            allow_demo_readonly=False,
        )
        req = body or SleepConsolidationRequest()
        ws = enforce_workspace_match(principal, req.workspace_id)
        ws_uuid = UUID(ws)

        is_caller_supplied = req.episodes is not None
        episodes = (
            req.episodes
            if is_caller_supplied
            else build_demo_sleep_episodes(ws_uuid)
        )
        worker = SleepConsolidationWorker(store=fastapi_app.state.memory_store)
        try:
            report = await worker.consolidate(
                workspace_id=ws,
                episodes=episodes,
                min_recurrence=req.min_recurrence,
                dry_run=req.dry_run,
                # Untrusted HTTP-supplied episodes NEVER bypass MemTX taint or promote skills.
                untrusted_input=is_caller_supplied,
                actor_id=principal.actor_id,
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=400,
                detail={"code": ErrorCode.COMMON_INVALID_ARGUMENT.value, "message": str(exc)},
            ) from exc
        data = report.model_dump(mode="json")
        data["simulated"] = not is_caller_supplied
        return data

    @fastapi_app.post("/api/v1/investigations/{incident_id}/tnr/approvals")
    async def approve_tnr_execution(
        request: Request,
        incident_id: str,
        body: TNRApprovalRequest,
    ) -> dict[str, object]:
        principal = authenticate_request(
            request,
            allowed_roles=OPERATOR_ROLES,
            allow_demo_readonly=False,
        )
        args_hash = compute_args_hash(body.args)
        registry: HITLApprovalRegistry = fastapi_app.state.tnr_runner.hitl_registry
        registry.register_pending(
            txn_id=body.txn_id,
            workspace_id=principal.workspace_id,
            capability=body.capability,
            target_version=body.target_version,
            args_hash=args_hash,
            ttl_seconds=body.ttl_seconds,
        )
        token = registry.approve(
            txn_id=body.txn_id,
            workspace_id=principal.workspace_id,
            approver_id=principal.actor_id,
            capability=body.capability,
            target_version=body.target_version,
            args_hash=args_hash,
            ttl_seconds=body.ttl_seconds,
        )
        return {
            "incidentId": incident_id,
            "txnId": body.txn_id,
            "workspaceId": principal.workspace_id,
            "capability": body.capability,
            "targetVersion": body.target_version,
            "argsHash": args_hash,
            "approvedBy": principal.actor_id,
            "approvalToken": token,
            "simulated": True,
        }

    @fastapi_app.post("/api/v1/investigations/{incident_id}/tnr")
    async def execute_tnr_remediation(
        request: Request,
        incident_id: str,
        body: TNRExecuteRequest,
    ) -> dict[str, object]:
        principal = authenticate_request(
            request,
            allowed_roles=OPERATOR_ROLES,
            allow_demo_readonly=False,
        )
        try:
            result = await _run_default_tnr_saga(
                tnr_runner=fastapi_app.state.tnr_runner,
                incident_id=incident_id,
                workspace_id=principal.workspace_id,
                capability=body.capability,
                target_version=body.target_version,
                idempotency_key=body.idempotency_key,
                dry_run=body.dry_run,
                simulate_degradation=body.simulate_degradation,
                simulate_rollback_failure=body.simulate_rollback_failure,
                txn_id=body.txn_id,
                approval_token=body.approval_token,
                args=body.args,
                allow_reconcile_retry=body.allow_reconcile_retry,
                simulated=True,
            )
        except HITLApprovalRequiredError as exc:
            raise HTTPException(
                status_code=403,
                detail={"code": ErrorCode.TNR_CONTRACT_VIOLATION.value, "message": str(exc)},
            ) from exc
        except IdempotencyConflictError as exc:
            raise HTTPException(
                status_code=409,
                detail={"code": ErrorCode.TNR_CONTRACT_VIOLATION.value, "message": str(exc)},
            ) from exc
        return _serialize_tnr_result(result)

    @fastapi_app.post("/api/v1/chatops/{provider}/cards/preview")
    async def preview_chatops_card(
        request: Request,
        provider: str,
        body: ChatOpsCardDTO,
    ) -> dict[str, object]:
        authenticate_request(
            request,
            allowed_roles=READER_ROLES,
            allow_demo_readonly=True,
        )
        resolved_provider = _parse_chatops_provider(provider)
        rendered = fastapi_app.state.chatops_registry.build_card(resolved_provider, body)
        return {
            "provider": resolved_provider.value,
            "incidentId": body.incident_id,
            "card": rendered,
        }

    @fastapi_app.post("/api/v1/chatops/{provider}/callback")
    async def handle_chatops_callback(
        provider: str,
        request: Request,
    ) -> dict[str, object]:
        resolved_provider = _parse_chatops_provider(provider)
        secret = fastapi_app.state.chatops_secret
        if not secret:
            raise HTTPException(
                status_code=503,
                detail={
                    "error": "webhook_secret_unconfigured",
                    "message": "INTERMIND_CHATOPS_WEBHOOK_SECRET is not configured; failing closed.",
                },
            )

        body_bytes = await request.body()
        timestamp = request.headers.get("X-Intermind-Timestamp", "")
        signature = request.headers.get("X-Intermind-Signature", "")
        nonce = request.headers.get("X-Intermind-Nonce", "")
        route = f"/api/v1/chatops/{resolved_provider.value}/callback"

        if not verify_callback_hmac(
            secret,
            timestamp,
            body_bytes,
            signature,
            provider=resolved_provider.value,
            route=route,
            nonce=nonce,
            nonce_cache=fastapi_app.state.chatops_nonce_cache,
            require_nonce=True,
        ):
            raise HTTPException(
                status_code=401,
                detail={
                    "error": "invalid_signature",
                    "message": "Invalid, expired, or replayed ChatOps callback HMAC signature",
                },
            )

        try:
            callback = ChatOpsCallbackDTO.model_validate_json(body_bytes)
        except ValidationError as exc:
            raise HTTPException(
                status_code=400,
                detail={
                    "code": ErrorCode.COMMON_INVALID_ARGUMENT.value,
                    "message": f"Invalid ChatOps callback payload: {exc.errors()}",
                },
            ) from exc

        action_value = callback.action.value
        incident = fastapi_app.state.incident_service.get_incident(callback.incident_id)
        workspace_id = (
            str(incident.workspace_id)
            if incident is not None
            else fastapi_app.state.default_workspace_id
        )
        incident_status = incident.status if incident is not None else "open"
        incident_title = (
            incident.title if incident is not None else f"Incident {callback.incident_id}"
        )
        incident_severity = incident.severity if incident is not None else "p1"
        target_version = callback.target_version or "checkout-api:rev41"
        tnr_result_payload: dict[str, object] | None = None
        verified_actor = callback.actor
        confirmation_note: str

        if action_value == "ack":
            if incident is not None and incident.status == "open":
                updated = fastapi_app.state.incident_service.update_status(
                    callback.incident_id,
                    "investigating",
                )
                if updated is not None:
                    incident_status = updated.status
            elif incident is None:
                incident_status = "investigating"
            confirmation_note = f"Acknowledged by {verified_actor}."
        elif action_value == "approve_tnr":
            try:
                tnr_result = await _run_default_tnr_saga(
                    tnr_runner=fastapi_app.state.tnr_runner,
                    incident_id=callback.incident_id,
                    workspace_id=workspace_id,
                    capability=callback.capability,
                    target_version=target_version,
                    idempotency_key=callback.idempotency_key,
                    dry_run=callback.dry_run,
                    simulate_degradation=callback.simulate_degradation,
                    simulate_rollback_failure=callback.simulate_rollback_failure,
                    txn_id=callback.txn_id,
                    approval_token=callback.approval_token,
                    simulated=True,
                )
            except HITLApprovalRequiredError as exc:
                raise HTTPException(
                    status_code=403,
                    detail={"code": ErrorCode.TNR_CONTRACT_VIOLATION.value, "message": str(exc)},
                ) from exc
            except IdempotencyConflictError as exc:
                raise HTTPException(
                    status_code=409,
                    detail={"code": ErrorCode.TNR_CONTRACT_VIOLATION.value, "message": str(exc)},
                ) from exc
            verified_actor = tnr_result.approved_by or verified_actor
            tnr_result_payload = _serialize_tnr_result(tnr_result)
            if tnr_result.state == TNRState.SUCCEEDED:
                if incident is not None:
                    updated = fastapi_app.state.incident_service.update_status(
                        callback.incident_id,
                        "mitigated",
                    )
                    if updated is not None:
                        incident_status = updated.status
                else:
                    incident_status = "mitigated"
            confirmation_note = (
                f"TNR approved by {verified_actor}: txn={tnr_result.txn_id} "
                f"state={tnr_result.state.value}."
            )
        elif action_value == "reject_tnr":
            suffix = f" Reason: {callback.comment}" if callback.comment else ""
            confirmation_note = f"TNR proposal rejected by {verified_actor}.{suffix}"
        else:
            confirmation_note = f"Memory verification requested by {verified_actor}."

        confirmation_card = ChatOpsCardDTO(
            incidentId=callback.incident_id,
            title=incident_title,
            severity=incident_severity,
            status=incident_status,
            causalSummary=confirmation_note,
            dualProvenanceRefs=[f"callback:{resolved_provider.value}:{action_value}"],
            tnrContractSummary=f"{callback.capability} -> {target_version}",
            txnId=callback.txn_id,
            capability=callback.capability,
            targetVersion=target_version,
            idempotencyKey=callback.idempotency_key,
            actions=[],
            confirmationNote=confirmation_note,
        )
        rendered_card = fastapi_app.state.chatops_registry.build_card(
            resolved_provider,
            confirmation_card,
        )

        return {
            "provider": resolved_provider.value,
            "incidentId": callback.incident_id,
            "action": action_value,
            "actor": verified_actor,
            "status": incident_status,
            "confirmation": confirmation_note,
            "tnrResult": tnr_result_payload,
            "card": rendered_card,
            "simulated": True,
        }

    @fastapi_app.post("/api/v1/investigations/{incident_id}/stream")
    async def stream_investigation(
        incident_id: str,
        body: RunAgentInput,
        request: Request,
    ) -> StreamingResponse:
        authenticate_request(
            request,
            allowed_roles=READER_ROLES,
            allow_demo_readonly=True,
        )
        if not fastapi_app.state.offline_vcr_demo:
            return JSONResponse(
                status_code=501,
                content={
                    "detail": {
                        "error": "live_stream_not_configured",
                        "message": "Live LLM investigation stream requires an external model provider.",
                    }
                },
            )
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
