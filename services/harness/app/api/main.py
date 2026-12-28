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
import logging
import os
import re
import secrets
from collections import Counter, OrderedDict
from collections.abc import AsyncIterator, Callable, Mapping
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, Literal
from uuid import UUID, uuid4

from ag_ui.core import (
    BaseEvent,
    CustomEvent,
    EventType,
    RunAgentInput,
    RunFinishedEvent,
    RunStartedEvent,
    StateDeltaEvent,
    StepFinishedEvent,
    StepStartedEvent,
    ToolCallEndEvent,
    ToolCallStartEvent,
    UserMessage,
)
from ag_ui.encoder import EventEncoder
from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.api.auth import (
    ADMIN_ROLES,
    OPERATOR_ROLES,
    READER_ROLES,
    BodySizeLimitMiddleware,
    authenticate_request,
    enforce_workspace_match,
)
from app.api.events_worker import HarnessEventsWorker
from app.api.metrics import (
    PROMETHEUS_CONTENT_TYPE,
    IntermindMetricsRegistry,
    PrometheusMetricsMiddleware,
    metrics_registry,
)
from app.chatops.public import (
    ChatOpsAdapterRegistry,
    ChatOpsCallbackDTO,
    ChatOpsCardDTO,
    ChatOpsProvider,
    ReplayNonceCache,
    verify_callback_hmac,
)
from app.gateway.public import GuardEnforcementRouter
from app.incident.public import (
    IncidentDTO,
    IncidentService,
    PgIncidentRepository,
    PrefetchSnapshotDTO,
    TelemetryAlertConsumer,
)
from app.investigation.public import (
    CitationVerifier,
    ControlPlaneTNRExecutor,
    HITLApprovalRegistry,
    HITLApprovalRequiredError,
    HypothesisEntry,
    HypothesisStatus,
    IdempotencyConflictError,
    InvariantCheck,
    InvestigationOrchestrator,
    LLMProviderPort,
    PgTNRLedgerStore,
    SelfApprovalForbiddenError,
    TNRContract,
    TNRExecutionContext,
    TNRExecutor,
    TNRExecutorMode,
    TNRReconciliationConflictError,
    TNRReconciliationNotFoundError,
    TNRSagaResult,
    TNRSagaRunner,
    TNRState,
    build_llm_provider,
    compute_args_hash,
    compute_evidence_provenance_hash,
    shutdown_codemode_pool,
    warm_codemode_pool,
)
from app.memory.public import (
    BiTemporalFactDTO,
    BiTemporalStorePort,
    InMemoryBiTemporalStore,
    PgBiTemporalRepository,
    SleepConsolidationWorker,
    SleepEpisodeInput,
    TopologyEntityProjector,
    build_demo_sleep_episodes,
)
from app.shared.config import is_production_env, load_settings
from app.shared.types import CausalEdge, ErrorCode, EvidenceRef
from evals.chaos_benchmark import run_chaos_benchmark
from evals.retriever_ab import run_retriever_ab_benchmark
from evals.run_suite import run_eval_suite

logger = logging.getLogger(__name__)
_DEMO_WORKSPACE_ID = UUID("01944000-0000-7000-8000-000000000001")
_DEFAULT_LIVE_MONTY_CODE = (
    "{'metric_keys': list(prefetch.keys()), 'metric_count': len(prefetch), 'metrics': prefetch}"
)
_MIN_PRODUCTION_SECRET_BYTES = 32
_MIN_PRODUCTION_UNIQUE_CHARS = 8
_DEV_DEFAULT_CORS_ORIGINS: tuple[str, ...] = (
    "http://127.0.0.1:5173",
    "http://localhost:5173",
)


def _resolve_cors_origins() -> list[str]:
    """Parse INTERMIND_CORS_ORIGINS; default to local Vite dev origins outside production."""
    raw = os.getenv("INTERMIND_CORS_ORIGINS", "").strip()
    if raw:
        return [item.strip() for item in raw.split(",") if item.strip()]
    if is_production_env():
        return []
    return list(_DEV_DEFAULT_CORS_ORIGINS)


class SecurityHeadersMiddleware:
    """Pure ASGI middleware adding baseline security headers (including SSE responses)."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        async def _send_with_headers(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                raw_headers = list(message.get("headers") or ())
                existing = {k.lower() for k, _ in raw_headers}
                defaults = (
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"strict-origin-when-cross-origin"),
                )
                for key, val in defaults:
                    if key not in existing:
                        raw_headers.append((key, val))
                message = {**message, "headers": raw_headers}
            await send(message)

        await self.app(scope, receive, _send_with_headers)
_FORBIDDEN_SECRET_PATTERNS: tuple[str, ...] = (
    "replace_with",
    "replace-with",
    "changeme",
    "change_me",
    "change-me",
    "example",
    "dev_only",
    "dev-only",
    "default_",
    "default-",
    "placeholder",
    "insecure",
)
_PRODUCTION_SECRET_SPECS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("INTERMIND_AUTH_SECRET", ("INTERMIND_AUTH_SECRET",)),
    ("INTERMIND_EVENT_SIGNING_SECRET", ("INTERMIND_EVENT_SIGNING_SECRET",)),
    ("INTERMIND_GUARD_API_TOKEN", ("INTERMIND_GUARD_API_TOKEN",)),
    (
        "INTERMIND_APPROVAL_HMAC_SECRET",
        ("INTERMIND_APPROVAL_HMAC_SECRET", "INTERMIND_HITL_APPROVAL_SECRET"),
    ),
    (
        "INTERMIND_HARNESS_CARD_HMAC_SECRET",
        ("INTERMIND_HARNESS_CARD_HMAC_SECRET", "INTERMIND_EVAL_SIGNING_SECRET"),
    ),
)


class ProductionSecretValidationError(ValueError):
    """Raised when production startup detects missing, short, placeholder, or low-entropy secrets."""


def _validate_single_production_secret(name: str, raw_value: str) -> str | None:
    value = (raw_value or "").strip()
    if not value:
        return f"{name} is missing or empty"
    if len(value.encode("utf-8")) < _MIN_PRODUCTION_SECRET_BYTES:
        return f"{name} must be at least {_MIN_PRODUCTION_SECRET_BYTES} bytes (got {len(value.encode('utf-8'))})"
    lowered = value.lower()
    for marker in _FORBIDDEN_SECRET_PATTERNS:
        if marker in lowered:
            return f"{name} contains forbidden placeholder pattern '{marker}'"
    if len(set(value)) < _MIN_PRODUCTION_UNIQUE_CHARS:
        return f"{name} has insufficient entropy (too few distinct characters)"
    most_common_count = Counter(value).most_common(1)[0][1]
    if most_common_count / len(value) > 0.5:
        return f"{name} has low entropy (repeated character dominates secret)"
    return None


def validate_production_secrets(
    env: Mapping[str, str] | None = None,
    *,
    overrides: Mapping[str, str | None] | None = None,
) -> None:
    """Enforce >=32-byte non-placeholder high-entropy secrets when ``INTERMIND_ENV`` is ``production`` or ``prod``."""
    source_env: Mapping[str, str] = os.environ if env is None else env
    env_mode = (source_env.get("INTERMIND_ENV") or "").strip().lower()
    if not is_production_env(env_mode):
        return

    override_map = overrides or {}
    violations: list[str] = []
    for canonical_name, env_keys in _PRODUCTION_SECRET_SPECS:
        raw_val = ""
        if canonical_name in override_map and override_map[canonical_name] is not None:
            raw_val = str(override_map[canonical_name])
        else:
            for key in env_keys:
                candidate = source_env.get(key)
                if candidate is not None and candidate.strip():
                    raw_val = candidate
                    break
        err = _validate_single_production_secret(canonical_name, raw_val)
        if err is not None:
            violations.append(err)

    if violations:
        raise ProductionSecretValidationError(
            f"Production secret validation failed (INTERMIND_ENV={env_mode}): "
            + "; ".join(violations)
        )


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


class TNRProposalRequest(BaseModel):
    """Request body for POST /api/v1/incidents/{incident_id}/tnr/proposals (H2-09)."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    txn_id: str | None = Field(default=None, alias="txnId", min_length=1, max_length=128)
    capability: str = Field(default="k8s.rollout_rollback", min_length=1, max_length=128)
    target_urn: str | None = Field(default=None, alias="targetUrn", max_length=256)
    target_version: str = Field(
        default="checkout-api:rev41",
        alias="targetVersion",
        min_length=1,
        max_length=256,
    )
    args: dict[str, Any] = Field(default_factory=dict)
    ttl_seconds: int = Field(default=600, alias="ttlSeconds", ge=10, le=3600)


class TNRApprovalRequest(BaseModel):
    """Request body for POST /api/v1/incidents/{incident_id}/tnr/approvals (H2-09)."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    proposal_id: str | None = Field(default=None, alias="proposalId", max_length=128)
    txn_id: str | None = Field(default=None, alias="txnId", max_length=128)
    capability: str | None = Field(default=None, min_length=1, max_length=128)
    target_urn: str | None = Field(default=None, alias="targetUrn", max_length=256)
    target_version: str | None = Field(default=None, alias="targetVersion", min_length=1, max_length=256)
    args: dict[str, Any] | None = Field(default=None)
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


class TNRReconcileRequest(BaseModel):
    """Request body for POST /api/v1/remediation/tnr/{idempotency_key}/reconcile (H3-07)."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    resolution: Literal["confirmed_applied", "confirmed_not_applied"]
    note: str = Field(default="", max_length=1024)
    workspace_id: str | None = Field(default=None, alias="workspaceId", max_length=64)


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
    incident_mitigated = bool(result.state == TNRState.SUCCEEDED and not result.simulated)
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
        "incidentMitigated": incident_mitigated,
        "reconciledBy": result.reconciled_by,
        "reconciledAt": result.reconciled_at,
        "reconciliationResolution": result.reconciliation_resolution,
        "reconciliationNote": result.reconciliation_note,
    }


def _parse_last_event_id(raw_value: str | None) -> int:
    if not raw_value:
        return 0
    try:
        parsed = int(raw_value.strip())
        return parsed if parsed >= 0 else 0
    except ValueError:
        return 0


_REQUEST_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,128}")


def sanitize_request_id(raw_value: str | None) -> str:
    """Accept incoming X-Request-ID only if 1..=128 chars in [A-Za-z0-9._-]; else generate uuid4 hex."""
    if raw_value is not None and _REQUEST_ID_RE.fullmatch(raw_value):
        return raw_value
    return uuid4().hex


class RequestIDMiddleware:
    """Pure ASGI middleware validating/generating X-Request-ID for correlation."""

    def __init__(self, app: Any) -> None:
        self._app = app

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Any,
        send: Any,
    ) -> None:
        if scope.get("type") != "http":
            await self._app(scope, receive, send)
            return

        raw_values = [
            value
            for name, value in (scope.get("headers") or ())
            if name.lower() == b"x-request-id"
        ]
        candidate: str | None = None
        if len(raw_values) == 1:
            try:
                candidate = raw_values[0].decode("ascii")
            except UnicodeDecodeError:
                candidate = None
        request_id = sanitize_request_id(candidate)
        scope.setdefault("state", {})["request_id"] = request_id
        encoded_id = request_id.encode("ascii")

        async def _send_wrapper(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                headers = [
                    (name, value)
                    for name, value in (message.get("headers") or [])
                    if name.lower() != b"x-request-id"
                ]
                headers.append((b"x-request-id", encoded_id))
                message = {**message, "headers": headers}
            await send(message)

        await self._app(scope, receive, _send_wrapper)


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


def _build_tnr_contract(capability: str) -> TNRContract:
    cap = capability.strip().lower()
    if cap in {"nginx.reload_config", "nginx.config_reload"}:
        pre_tool = "nginx.snapshot_config"
        rb_tool = "nginx.reload_config"
    elif cap in {"k8s.scale_deployment", "k8s.deployment_scale"}:
        pre_tool = "k8s.snapshot_deployment"
        rb_tool = "k8s.scale_deployment"
    else:
        pre_tool = "k8s.snapshot_deployment"
        rb_tool = "k8s.restore_snapshot"
    return TNRContract(
        capability=capability,
        risk_level="write",
        requires_hitl=True,
        pre_snapshot_tool=pre_tool,
        rollback_tool=rb_tool,
        observation_window_sec=180,
        rollback_timeout_sec=10.0,
        invariant_checks=[
            InvariantCheck(metric="p99_latency_ms", op="<", threshold=500.0),
            InvariantCheck(metric="error_rate_5xx", op="<", threshold=0.02),
        ],
    )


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
    tnr_executor: TNRExecutor | None = None,
    target_urn: str = "",
) -> TNRSagaResult:
    idem_key = (
        idempotency_key
        or f"idem_{incident_id}_{target_version}_{int(simulate_degradation)}_{int(simulate_rollback_failure)}"
    )
    effective_txn_id = txn_id or f"tnr_{incident_id}_01"
    contract = _build_tnr_contract(capability)

    if tnr_executor is not None:
        exec_ctx = TNRExecutionContext(
            txn_id=effective_txn_id,
            incident_id=incident_id,
            workspace_id=workspace_id,
            capability=capability,
            target_version=target_version,
            idempotency_key=idem_key,
            target_urn=target_urn,
            args=dict(args or {}),
            invariant_metrics=tuple(check.metric for check in contract.invariant_checks),
        )

        async def _live_dry_run(_target_ver: str) -> dict[str, Any]:
            return await tnr_executor.dry_run(exec_ctx)

        async def _live_snapshot(_target_ver: str) -> str:
            return await tnr_executor.snapshot(exec_ctx)

        async def _live_execute(_key: str, _target_ver: str) -> dict[str, Any]:
            return await tnr_executor.execute(exec_ctx)

        async def _live_observe() -> dict[str, float]:
            return await tnr_executor.observe(exec_ctx)

        async def _live_rollback(snapshot_id: str) -> dict[str, Any]:
            return await tnr_executor.rollback(exec_ctx, snapshot_id)

        return await tnr_runner.run(
            txn_id=effective_txn_id,
            workspace_id=workspace_id,
            incident_id=incident_id,
            contract=contract,
            idempotency_key=idem_key,
            target_version=target_version,
            dry_run_fn=_live_dry_run,
            snapshot_fn=_live_snapshot,
            execute_fn=_live_execute,
            observe_fn=_live_observe,
            rollback_fn=_live_rollback,
            dry_run_only=dry_run,
            args_hash=compute_args_hash(args),
            approval_token=approval_token,
            allow_reconcile_retry=allow_reconcile_retry,
            simulated=False,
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
        incident_id=incident_id,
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


async def _stream_live_investigation_events(
    *,
    incident_id: str,
    body: RunAgentInput,
    workspace_id: str,
    app_state: Any,
    monty_code: str | None = None,
    can_persist_incident: bool = True,
) -> AsyncIterator[tuple[int, BaseEvent]]:
    """Progressively execute the InvestigationOrchestrator pipeline and yield AG-UI SSE events.

    Yields ``RUN_STARTED`` (id=1) and ``STEP_STARTED`` (id=2) IMMEDIATELY before
    awaiting orchestrator/LLM/Monty execution, then streams ``STATE_DELTA``,
    ``STEP_FINISHED``, ``CUSTOM`` (TNR interrupt), and ``RUN_FINISHED`` frames.
    """
    yield (
        1,
        RunStartedEvent(
            type=EventType.RUN_STARTED,
            thread_id=body.thread_id,
            run_id=body.run_id,
        ),
    )
    yield (
        2,
        StepStartedEvent(
            type=EventType.STEP_STARTED,
            step_name="investigate.orchestrate",
        ),
    )

    ws_uuid = UUID(workspace_id)
    now_utc = datetime.now(timezone.utc)
    existing_incident: IncidentDTO | None = app_state.incident_service.get_incident(
        incident_id,
        workspace_id=workspace_id,
    )
    if existing_incident is None and getattr(app_state, "incident_pg_repo", None) is not None:
        existing_incident = await app_state.incident_pg_repo.get_incident(workspace_id, incident_id)
        if existing_incident is not None:
            app_state.incident_service.register_incident(existing_incident)
    user_prompt = ""
    for msg in reversed(body.messages or ()):
        content = getattr(msg, "content", None)
        if isinstance(content, str) and content.strip():
            user_prompt = content.strip()
            break

    if existing_incident is not None:
        incident = existing_incident
    else:
        prefetch = PrefetchSnapshotDTO(
            snapshot_id=f"snap_{incident_id}",
            workspace_id=ws_uuid,
            primary_urn="urn:k8s:prod:checkout/deployment/checkout-api",
            captured_at=now_utc,
            active_alerts=[{"code": "HTTP_5XX_SPIKE", "rate": 0.08}],
            metrics_summary={"pg_active_conns_ratio": 0.91, "p99_latency_ms": 1820},
            recent_deploys=[{"rev": "latest", "diff": "db.max_pool_size changed"}],
            topology_neighbors=["urn:pg:prod:checkout/cluster/checkout-db"],
            tainted=True,
        )
        incident = app_state.incident_service.open_incident(
            incident_id=incident_id,
            workspace_id=ws_uuid,
            primary_urn=prefetch.primary_urn,
            title=user_prompt or f"Live investigation for {incident_id}",
            severity="p1",
            started_at=now_utc,
            alert_codes=("HTTP_5XX_SPIKE",),
            prefetch=prefetch,
        )
        # H3-08: Only persist newly synthesized live SSE incidents when caller holds
        # operator/admin privileges; read-only viewers stream without mutating incidents.
        if can_persist_incident:
            app_state.incident_service.register_incident(incident)
            pg_inc_repo = getattr(app_state, "incident_pg_repo", None) or getattr(
                app_state.incident_service, "pg_repo", None
            )
            if pg_inc_repo is not None:
                await pg_inc_repo.upsert_incident(incident)

    neighbors = incident.prefetch.topology_neighbors if incident.prefetch else []
    neighbor_clause = f" neighbors={', '.join(neighbors)}" if neighbors else ""
    raw_prefetch_ev = EvidenceRef(
        evidenceId=f"ev_prefetch_{incident_id}",
        source="paste.prefetch",
        entityUrn=incident.primary_urn,
        summary=(
            f"Prefetched metrics for {incident.primary_urn}{neighbor_clause}: "
            f"{json.dumps(incident.prefetch.metrics_summary if incident.prefetch else {})}"
        ),
        tainted=True,
    )
    base_evidence = [
        raw_prefetch_ev.model_copy(
            update={"provenance_hash": compute_evidence_provenance_hash(raw_prefetch_ev)}
        )
    ]

    orchestrator: InvestigationOrchestrator = app_state.orchestrator or InvestigationOrchestrator(
        tnr_runner=app_state.tnr_runner,
        llm_provider=app_state.llm_provider,
        memory_retriever=app_state.memory_store,
        citation_verifier=CitationVerifier(),
    )

    effective_monty_code = (monty_code or "").strip() or _DEFAULT_LIVE_MONTY_CODE
    outcome = await orchestrator.investigate(
        incident=incident,
        evidence=base_evidence,
        authoritative_evidence=base_evidence,
        monty_code=effective_monty_code,
        raw_untrusted_logs=user_prompt,
    )

    hypotheses_payload: list[dict[str, Any]]
    causal_chain_payload: list[dict[str, Any]]
    if outcome.hypotheses:
        hypotheses_payload = [
            {
                "id": h.id,
                "title": h.title,
                "status": h.status.value,
                "confidence": h.confidence,
                "evidenceIds": list(h.evidence_ids),
                "sopRefs": list(h.sop_refs),
                "rationale": h.rationale,
                "provenance": h.provenance,
            }
            for h in outcome.hypotheses
        ]
    else:
        fallback_hyp = HypothesisEntry(
            id="H1",
            title=incident.title,
            status=HypothesisStatus.INCONCLUSIVE if outcome.mode == "zero_llm" else HypothesisStatus.SUPPORTED,
            confidence=0.72 if outcome.provider_mode == "deterministic_offline" else 0.85,
            evidence_ids=tuple(e.evidence_id for e in outcome.evidence),
            rationale="Grounded in PASTE prefetch, warm AsyncMonty sandbox, and bi-temporal memory recall.",
        )
        hypotheses_payload = [
            {
                "id": fallback_hyp.id,
                "title": fallback_hyp.title,
                "status": fallback_hyp.status.value,
                "confidence": fallback_hyp.confidence,
                "evidenceIds": list(fallback_hyp.evidence_ids),
                "sopRefs": list(fallback_hyp.sop_refs),
                "rationale": fallback_hyp.rationale,
                "provenance": fallback_hyp.provenance,
            }
        ]

    if outcome.citation_verification is not None and outcome.citation_verification.verified_edges:
        causal_chain_payload = [
            edge.model_dump(by_alias=True)
            for edge in outcome.citation_verification.verified_edges
        ]
    else:
        primary_ev_id = outcome.evidence[0].evidence_id if outcome.evidence else base_evidence[0].evidence_id
        target_urn = (
            outcome.prefetch.topology_neighbors[0]
            if outcome.prefetch.topology_neighbors
            else "urn:pg:prod:checkout/cluster/checkout-db"
        )
        candidate_edge = CausalEdge(
            fromUrn=incident.primary_urn,
            toUrn=target_urn,
            relation="investigated_dependency",
            evidenceId=primary_ev_id,
            verified=False,
            tainted=True,
        )
        fallback_ver = CitationVerifier().verify(
            [candidate_edge],
            outcome.evidence or base_evidence,
            authoritative_evidence=base_evidence,
        )
        causal_chain_payload = [e.model_dump(by_alias=True) for e in fallback_ver.verified_edges]

    monty_payload: dict[str, Any] = {}
    if outcome.monty_summary is not None:
        monty_payload = {
            "status": outcome.monty_summary.get("status"),
            "summary": outcome.monty_summary.get("summary"),
            "tainted": bool(outcome.monty_summary.get("tainted", True)),
        }
        if "error" in outcome.monty_summary:
            monty_payload["error"] = outcome.monty_summary["error"]

    delta_ops: list[dict[str, Any]] = [
        {
            "op": "add",
            "path": "/hypotheses/-",
            "value": hyp,
        }
        for hyp in hypotheses_payload
    ]
    delta_ops.extend(
        {
            "op": "add",
            "path": "/causalChain/-",
            "value": edge,
        }
        for edge in causal_chain_payload
    )
    delta_ops.append(
        {
            "op": "add",
            "path": "/telemetry/monty",
            "value": monty_payload,
        }
    )
    delta_ops.append(
        {
            "op": "add",
            "path": "/telemetry/usage",
            "value": {
                "providerMode": outcome.provider_mode,
                "model": outcome.llm_model,
                "promptTokens": outcome.prompt_tokens,
                "completionTokens": outcome.completion_tokens,
                "totalTokens": outcome.tokens_used,
                "staticPrefixHash": outcome.static_prefix_hash,
                "recalledFactsCount": outcome.recalled_facts_count,
                "latencyMs": outcome.latency_ms,
                "mode": outcome.mode,
            },
        }
    )

    is_simulated = outcome.provider_mode != "openai_compatible"
    yield (
        3,
        StateDeltaEvent(
            type=EventType.STATE_DELTA,
            delta=delta_ops,
        ),
    )
    yield (
        4,
        StepFinishedEvent(
            type=EventType.STEP_FINISHED,
            step_name="investigate.orchestrate",
        ),
    )
    yield (
        5,
        CustomEvent(
            type=EventType.CUSTOM,
            name="intermind.tnr_interrupt",
            value={
                "txn_id": f"tnr_{incident_id}_01",
                "action": "k8s.rollout_rollback",
                "target": "checkout-api:rev41",
                "idempotency_key": f"idem_{incident.fingerprint[:16]}",
                "snapshot_id": outcome.prefetch.snapshot_id,
                "observation_window_sec": 180,
                "provider_mode": outcome.provider_mode,
                "simulated": is_simulated,
            },
        ),
    )
    yield (
        6,
        RunFinishedEvent(
            type=EventType.RUN_FINISHED,
            thread_id=body.thread_id,
            run_id=body.run_id,
        ),
    )


async def _build_live_investigation_events(
    *,
    incident_id: str,
    body: RunAgentInput,
    workspace_id: str,
    app_state: Any,
    monty_code: str | None = None,
) -> list[tuple[int, BaseEvent]]:
    """Collect the progressive live investigation AG-UI event sequence."""
    return [
        item
        async for item in _stream_live_investigation_events(
            incident_id=incident_id,
            body=body,
            workspace_id=workspace_id,
            app_state=app_state,
            monty_code=monty_code,
        )
    ]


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
    metrics_token: str | None = None,
    offline_vcr_demo: bool | None = None,
    max_request_body_bytes: int | None = None,
    llm_client: LLMProviderPort | None = None,
    orchestrator: InvestigationOrchestrator | None = None,
    pg_repo_factory: Callable[[str], Any] | None = None,
    pg_tnr_store_factory: Callable[[str], Any] | None = None,
    pg_incident_repo_factory: Callable[[str], Any] | None = None,
    events_worker_factory: Callable[..., Any] | None = None,
    metrics: IntermindMetricsRegistry | None = None,
    guard_router: GuardEnforcementRouter | None = None,
    tnr_executor: TNRExecutor | None = None,
    sse_heartbeat_interval_sec: float | None = None,
) -> FastAPI:
    """Create and configure the hardened Intermind v1.9 Harness FastAPI application."""
    validate_production_secrets(
        overrides={
            "INTERMIND_AUTH_SECRET": auth_secret,
            "INTERMIND_APPROVAL_HMAC_SECRET": hitl_secret,
            "INTERMIND_HARNESS_CARD_HMAC_SECRET": eval_signing_secret,
        }
    )
    settings = load_settings()
    store: BiTemporalStorePort = memory_store or InMemoryBiTemporalStore()
    incidents: IncidentService = incident_service or IncidentService()
    effective_hitl_secret = (
        hitl_secret if hitl_secret is not None else (settings.hitl_approval_secret or secrets.token_hex(32))
    )
    saga_runner: TNRSagaRunner = tnr_runner or TNRSagaRunner(
        hitl_registry=HITLApprovalRegistry(secret=effective_hitl_secret),
        timeout_ms=settings.tnr_timeout_ms,
    )
    registry: ChatOpsAdapterRegistry = chatops_registry or ChatOpsAdapterRegistry()
    webhook_secret: str = (
        chatops_secret if chatops_secret is not None else settings.chatops_webhook_secret
    )
    effective_auth_secret: str = (
        auth_secret if auth_secret is not None else (settings.auth_secret or secrets.token_hex(32))
    )
    raw_eval_secret = (
        eval_signing_secret.strip()
        if eval_signing_secret is not None
        else settings.eval_signing_secret
    )
    eval_signing_key_configured = bool(raw_eval_secret)
    effective_eval_secret: str = raw_eval_secret or secrets.token_hex(32)
    effective_metrics_token: str | None = (
        metrics_token.strip() if metrics_token is not None else (settings.metrics_token or None)
    )
    effective_demo = (
        offline_vcr_demo if offline_vcr_demo is not None else settings.offline_vcr_demo
    )
    body_limit = (
        max_request_body_bytes
        if max_request_body_bytes is not None
        else settings.max_request_body_bytes
    )
    effective_llm_provider: LLMProviderPort = llm_client or build_llm_provider(
        base_url=settings.llm_base_url,
        api_key=settings.llm_api_key,
        model=settings.llm_model,
        timeout_sec=settings.llm_timeout_sec,
        max_retries=settings.llm_max_retries,
    )
    owns_guard_router = guard_router is None
    effective_guard_router: GuardEnforcementRouter = guard_router or GuardEnforcementRouter(
        workspace_id=settings.default_workspace_id,
    )

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI) -> AsyncIterator[None]:
        managed_pg_repo: Any | None = None
        managed_tnr_pg_store: Any | None = None
        managed_incident_pg_repo: Any | None = None
        managed_tnr_executor: ControlPlaneTNRExecutor | None = None
        owns_tnr_pg_store = False
        owns_incident_pg_repo = False
        worker: Any | None = None
        worker_task: asyncio.Task[None] | None = None
        monty_warmed = False

        try:
            if tnr_executor is None and settings.control_plane_url:
                managed_tnr_executor = ControlPlaneTNRExecutor(
                    control_plane_url=settings.control_plane_url,
                    control_plane_token=settings.control_plane_token,
                    auth_secret=effective_auth_secret,
                    prometheus_url=settings.prometheus_url,
                    timeout_sec=settings.tnr_timeout_ms / 1000.0,
                )
                app_instance.state.tnr_executor = managed_tnr_executor
                app_instance.state.tnr_executor_mode = "live_control_plane"
                logger.info(
                    "Initialized live ControlPlaneTNRExecutor targeting %s",
                    settings.control_plane_url,
                )

            if not settings.disable_monty_warmup:
                try:
                    await warm_codemode_pool()
                    monty_warmed = True
                    app_instance.state.monty_pool_warm = True
                except Exception:
                    logger.warning(
                        "AsyncMonty warmup failed during lifespan startup; will lazily retry on demand",
                        exc_info=True,
                    )

            if memory_store is None and settings.database_url_configured:
                if pg_repo_factory is not None:
                    managed_pg_repo = pg_repo_factory(settings.database_url)
                else:
                    managed_pg_repo = PgBiTemporalRepository(
                        database_url=settings.database_url,
                        max_scan_tuples=settings.hnsw_max_scan_tuples,
                    )
                open_fn = getattr(managed_pg_repo, "open", None)
                if callable(open_fn):
                    await open_fn()
                app_instance.state.memory_store = managed_pg_repo
                app_instance.state.storage_backend = "postgres"
                logger.info("Initialized PostgreSQL bi-temporal memory repository")

                shared_pool = getattr(managed_pg_repo, "_pool", None)
                if pg_tnr_store_factory is not None:
                    managed_tnr_pg_store = pg_tnr_store_factory(settings.database_url)
                    open_tnr = getattr(managed_tnr_pg_store, "open", None)
                    if callable(open_tnr):
                        await open_tnr()
                    owns_tnr_pg_store = True
                elif shared_pool is not None:
                    managed_tnr_pg_store = PgTNRLedgerStore(pool=shared_pool)

                if managed_tnr_pg_store is not None:
                    app_instance.state.tnr_pg_store = managed_tnr_pg_store
                    if hasattr(app_instance.state.tnr_runner, "set_pg_ledger_store"):
                        app_instance.state.tnr_runner.set_pg_ledger_store(managed_tnr_pg_store)

                if pg_incident_repo_factory is not None:
                    managed_incident_pg_repo = pg_incident_repo_factory(settings.database_url)
                    open_inc = getattr(managed_incident_pg_repo, "open", None)
                    if callable(open_inc):
                        await open_inc()
                    owns_incident_pg_repo = True
                elif shared_pool is not None:
                    managed_incident_pg_repo = PgIncidentRepository(pool=shared_pool)

                if managed_incident_pg_repo is not None:
                    app_instance.state.incident_pg_repo = managed_incident_pg_repo
                    if hasattr(app_instance.state.incident_service, "set_pg_repo"):
                        app_instance.state.incident_service.set_pg_repo(managed_incident_pg_repo)

            if settings.nats_url_configured:
                projector = TopologyEntityProjector(app_instance.state.memory_store)
                alert_consumer = TelemetryAlertConsumer(app_instance.state.incident_service)
                if events_worker_factory is not None:
                    worker = events_worker_factory(
                        projector=projector,
                        alert_consumer=alert_consumer,
                        nats_url=settings.nats_url,
                    )
                else:
                    worker = HarnessEventsWorker(
                        projector=projector,
                        alert_consumer=alert_consumer,
                        nats_url=settings.nats_url,
                        nats_token=settings.nats_token,
                        nats_user=settings.nats_user,
                        nats_password=settings.nats_password,
                        nats_tls_enabled=settings.nats_tls_enabled,
                        event_signing_secret=settings.event_signing_secret,
                        strict_source_verification=settings.event_signing_strict or is_production_env(),
                    )
                app_instance.state.events_worker = worker

                async def _run_events_worker() -> None:
                    try:
                        await worker.start()
                        app_instance.state.events_worker_active = True
                        stop_event = asyncio.Event()
                        await stop_event.wait()
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        app_instance.state.events_worker_active = False
                        logger.exception("HarnessEventsWorker failed during startup or runtime")
                        raise

                worker_task = asyncio.create_task(
                    _run_events_worker(),
                    name="intermind-harness-events-worker",
                )
                app_instance.state.events_worker_task = worker_task
                # Yield once so fast-starting workers bind immediately.
                await asyncio.sleep(0)

            yield
        finally:
            if worker_task is not None:
                worker_task.cancel()
                try:
                    await worker_task
                except asyncio.CancelledError:
                    pass
                except Exception:
                    logger.exception("Error while shutting down HarnessEventsWorker task")
                app_instance.state.events_worker_task = None
                app_instance.state.events_worker_active = False
            if worker is not None:
                stop_fn = getattr(worker, "stop", None)
                if callable(stop_fn):
                    await stop_fn()
                app_instance.state.events_worker = None
            if managed_tnr_pg_store is not None:
                if hasattr(app_instance.state.tnr_runner, "set_pg_ledger_store"):
                    app_instance.state.tnr_runner.set_pg_ledger_store(None)
                if owns_tnr_pg_store:
                    close_tnr = getattr(managed_tnr_pg_store, "close", None)
                    if callable(close_tnr):
                        await close_tnr()
                app_instance.state.tnr_pg_store = None
            if managed_incident_pg_repo is not None:
                if hasattr(app_instance.state.incident_service, "set_pg_repo"):
                    app_instance.state.incident_service.set_pg_repo(None)
                if owns_incident_pg_repo:
                    close_inc = getattr(managed_incident_pg_repo, "close", None)
                    if callable(close_inc):
                        await close_inc()
                app_instance.state.incident_pg_repo = None
            if managed_pg_repo is not None:
                close_fn = getattr(managed_pg_repo, "close", None)
                if callable(close_fn):
                    await close_fn()
                app_instance.state.storage_backend = "memory"
            try:
                await shutdown_codemode_pool()
            except Exception:
                logger.exception("Error while shutting down AsyncMonty pool")
            app_instance.state.monty_pool_warm = False
            if owns_guard_router:
                await effective_guard_router.aclose()
            if managed_tnr_executor is not None:
                await managed_tnr_executor.aclose()
                app_instance.state.tnr_executor = None
                app_instance.state.tnr_executor_mode = "simulated_local"

    fastapi_app = FastAPI(
        title="Intermind v1 Harness",
        version="1.37.0",
        lifespan=lifespan,
    )
    fastapi_app.add_middleware(BodySizeLimitMiddleware, max_body_bytes=body_limit)
    active_metrics: IntermindMetricsRegistry = metrics or metrics_registry
    fastapi_app.add_middleware(PrometheusMetricsMiddleware, registry=active_metrics)
    fastapi_app.add_middleware(RequestIDMiddleware)
    cors_origins = _resolve_cors_origins()
    if cors_origins:
        fastapi_app.add_middleware(
            CORSMiddleware,
            allow_origins=cors_origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
            allow_headers=["*"],
        )
    fastapi_app.add_middleware(SecurityHeadersMiddleware)
    fastapi_app.state.metrics_registry = active_metrics

    fastapi_app.state.memory_store = store
    fastapi_app.state.storage_backend = "memory"
    fastapi_app.state.incident_service = incidents
    fastapi_app.state.incident_pg_repo = incidents.pg_repo
    fastapi_app.state.tnr_runner = saga_runner
    fastapi_app.state.tnr_timeout_ms = saga_runner.timeout_ms
    fastapi_app.state.tnr_pg_store = saga_runner.pg_ledger_store
    fastapi_app.state.tnr_executor = tnr_executor
    fastapi_app.state.tnr_executor_mode: TNRExecutorMode = (
        "live_control_plane"
        if (tnr_executor is not None or bool(settings.control_plane_url))
        else "simulated_local"
    )
    fastapi_app.state.chatops_registry = registry
    fastapi_app.state.chatops_secret = webhook_secret
    fastapi_app.state.chatops_nonce_cache = ReplayNonceCache()
    fastapi_app.state.auth_secret = effective_auth_secret
    fastapi_app.state.eval_signing_secret = effective_eval_secret
    fastapi_app.state.eval_signing_key_configured = eval_signing_key_configured
    fastapi_app.state.metrics_token = effective_metrics_token
    fastapi_app.state.offline_vcr_demo = effective_demo
    fastapi_app.state.default_workspace_id = settings.default_workspace_id
    fastapi_app.state.llm_provider = effective_llm_provider
    fastapi_app.state.guard_router = effective_guard_router
    fastapi_app.state.orchestrator = orchestrator
    fastapi_app.state.events_worker = None
    fastapi_app.state.events_worker_task = None
    fastapi_app.state.events_worker_active = False
    fastapi_app.state.monty_pool_warm = False
    env_hb_raw = os.getenv("INTERMIND_SSE_HEARTBEAT_SEC", "").strip()
    if sse_heartbeat_interval_sec is not None:
        effective_hb_sec = max(0.01, float(sse_heartbeat_interval_sec))
    elif env_hb_raw:
        try:
            effective_hb_sec = max(0.01, float(env_hb_raw))
        except ValueError:
            effective_hb_sec = 15.0
    else:
        effective_hb_sec = 15.0
    fastapi_app.state.sse_heartbeat_interval_sec = effective_hb_sec
    fastapi_app.state.sse_replay_cache: OrderedDict[
        tuple[str, str, str, str], list[tuple[int, BaseEvent]]
    ] = OrderedDict()
    # Lazy in-memory caches for expensive eval endpoints (H-15).
    fastapi_app.state.eval_cache_lock = asyncio.Lock()
    fastapi_app.state.harness_card_cache = None
    fastapi_app.state.retriever_ab_cache = None
    fastapi_app.state.chaos_benchmark_cache = None

    @fastapi_app.get("/healthz")
    async def healthz() -> dict[str, object]:
        return {
            "status": "ok",
            "service": "intermind-harness",
            "version": "1.37.0",
            "offlineVcrDemo": fastapi_app.state.offline_vcr_demo,
            "storageBackend": fastapi_app.state.storage_backend,
            "natsWorkerActive": bool(fastapi_app.state.events_worker_active),
            "llmProviderMode": fastapi_app.state.llm_provider.provider_mode,
            "montyPoolWarm": bool(fastapi_app.state.monty_pool_warm),
            "tnrExecutorMode": fastapi_app.state.tnr_executor_mode,
            "tnr_executor_mode": fastapi_app.state.tnr_executor_mode,
        }

    @fastapi_app.get("/metrics")
    async def prometheus_metrics(request: Request) -> Response:
        """Expose Prometheus 0.0.4 text metrics with optional Bearer token auth (M2-03)."""
        expected_token = fastapi_app.state.metrics_token
        if expected_token is None:
            expected_token = os.getenv("INTERMIND_METRICS_TOKEN", "").strip()
        if expected_token:
            auth_header = request.headers.get("authorization", "")
            scheme, _, provided = auth_header.partition(" ")
            if (
                scheme.lower() != "bearer"
                or not provided.strip()
                or not secrets.compare_digest(provided.strip(), expected_token)
            ):
                raise HTTPException(
                    status_code=401,
                    detail={
                        "code": ErrorCode.AUTH_WORKSPACE_REQUIRED.value,
                        "error": "metrics_auth_required",
                        "message": "Valid Authorization: Bearer token required for /metrics",
                    },
                )
        return Response(
            content=fastapi_app.state.metrics_registry.render_prometheus(),
            media_type=PROMETHEUS_CONTENT_TYPE,
        )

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

    @fastapi_app.get("/api/v1/memory/timeline")
    async def get_memory_timeline_query(
        request: Request,
        entity: str = Query(..., min_length=1, max_length=256),
        workspace_id: str | None = Query(default=None),
        as_of: datetime | None = Query(default=None),
        system_time: datetime | None = Query(default=None),
        include_invalidated: bool = Query(default=True),
    ) -> dict[str, object]:
        return await get_entity_timeline(
            request=request,
            entity_urn=entity,
            workspace_id=workspace_id,
            as_of=as_of,
            system_time=system_time,
            include_invalidated=include_invalidated,
        )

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
            if fastapi_app.state.incident_pg_repo is not None:
                rows = await fastapi_app.state.incident_pg_repo.list_incidents(
                    workspace_id=ws,
                    status=status,
                )
            else:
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
                        signing_secret=fastapi_app.state.eval_signing_secret,
                        signing_key_mode=(
                            "configured_hmac"
                            if fastapi_app.state.eval_signing_key_configured
                            else "ephemeral_dev"
                        ),
                        tnr_execution_mode=fastapi_app.state.tnr_executor_mode,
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
            return Response(status_code=304, headers={"ETag": etag, "Cache-Control": "private, max-age=300"})
        return Response(
            content=raw_bytes,
            media_type="application/json",
            headers={"ETag": etag, "Cache-Control": "private, max-age=300"},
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
            return Response(status_code=304, headers={"ETag": etag, "Cache-Control": "private, max-age=300"})
        return Response(
            content=raw_bytes,
            media_type="application/json",
            headers={"ETag": etag, "Cache-Control": "private, max-age=300"},
        )

    @fastapi_app.get("/api/v1/guard/status")
    async def get_guard_status(request: Request) -> dict[str, object]:
        authenticate_request(
            request,
            allowed_roles=READER_ROLES,
            allow_demo_readonly=True,
        )
        router: GuardEnforcementRouter = fastapi_app.state.guard_router
        snapshot = router.status_snapshot()
        live_reachable = await router.healthz()
        return {
            **snapshot,
            "live_reachable": live_reachable,
            "liveReachable": live_reachable,
            "rustBridgeConnected": bool(snapshot["rust_bridge_connected"]),
            "cryptographicBiscuitEnabled": bool(snapshot["cryptographic_biscuit_enabled"]),
            "failClosed": bool(snapshot["fail_closed"]),
            "requestsTotal": snapshot["requests_total"],
            "blockedTotal": snapshot["blocked_total"],
            "errorsTotal": snapshot["errors_total"],
            "tnr_executor_mode": fastapi_app.state.tnr_executor_mode,
            "tnrExecutorMode": fastapi_app.state.tnr_executor_mode,
        }

    @fastapi_app.get("/api/v1/evals/chaos-benchmark")
    async def get_chaos_benchmark(request: Request) -> Response:
        authenticate_request(
            request,
            allowed_roles=READER_ROLES,
            allow_demo_readonly=True,
        )
        cached = fastapi_app.state.chaos_benchmark_cache
        if cached is None:
            async with fastapi_app.state.eval_cache_lock:
                cached = fastapi_app.state.chaos_benchmark_cache
                if cached is None:
                    try:
                        scorecard = await run_chaos_benchmark(
                            signing_secret=fastapi_app.state.eval_signing_secret,
                            signing_key_mode=(
                                "configured_hmac"
                                if fastapi_app.state.eval_signing_key_configured
                                else "ephemeral_dev"
                            ),
                        )
                    except Exception as exc:
                        logger.exception("Chaos benchmark execution failed")
                        raise HTTPException(
                            status_code=503,
                            detail={
                                "code": ErrorCode.COMMON_INTERNAL.value,
                                "error": "chaos_benchmark_unavailable",
                                "message": "Chaos benchmark temporarily unavailable. Check server logs for details.",
                            },
                        ) from exc
                    raw_bytes = json.dumps(
                        scorecard.model_dump(mode="json"),
                        separators=(",", ":"),
                        ensure_ascii=False,
                    ).encode("utf-8")
                    etag = _compute_etag(raw_bytes)
                    cached = (etag, raw_bytes)
                    fastapi_app.state.chaos_benchmark_cache = cached

        etag, raw_bytes = cached
        if request.headers.get("if-none-match") == etag:
            return Response(
                status_code=304,
                headers={"ETag": etag, "Cache-Control": "private, max-age=300"},
            )
        return Response(
            content=raw_bytes,
            media_type="application/json",
            headers={"ETag": etag, "Cache-Control": "private, max-age=300"},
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
        record_sleep_fn = getattr(fastapi_app.state.memory_store, "record_sleep_run", None)
        worker = SleepConsolidationWorker(
            store=fastapi_app.state.memory_store,
            on_run_completed=record_sleep_fn if callable(record_sleep_fn) else None,
        )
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

    async def _require_workspace_incident(incident_id: str, workspace_id: str) -> IncidentDTO:
        inc = fastapi_app.state.incident_service.get_incident(
            incident_id,
            workspace_id=workspace_id,
        )
        if inc is None and fastapi_app.state.incident_pg_repo is not None:
            inc = await fastapi_app.state.incident_pg_repo.get_incident(workspace_id, incident_id)
            if inc is not None:
                fastapi_app.state.incident_service.register_incident(inc)
        if inc is None or str(inc.workspace_id) != workspace_id:
            raise HTTPException(
                status_code=404,
                detail={
                    "code": ErrorCode.COMMON_INVALID_ARGUMENT.value,
                    "error": "incident_not_found",
                    "message": f"Incident '{incident_id}' not found in workspace '{workspace_id}'",
                },
            )
        return inc

    async def _create_tnr_proposal_handler(
        request: Request,
        incident_id: str,
        body: TNRProposalRequest,
    ) -> dict[str, object]:
        principal = authenticate_request(
            request,
            allowed_roles=OPERATOR_ROLES,
            allow_demo_readonly=False,
        )
        incident = await _require_workspace_incident(incident_id, principal.workspace_id)
        args_hash = compute_args_hash(body.args)
        target_urn = (body.target_urn or "").strip() or incident.primary_urn
        registry: HITLApprovalRegistry = fastapi_app.state.tnr_runner.hitl_registry
        proposal = registry.create_proposal(
            workspace_id=principal.workspace_id,
            incident_id=incident_id,
            requested_by=principal.actor_id,
            capability=body.capability,
            target_urn=target_urn,
            target_version=body.target_version,
            args_hash=args_hash,
            txn_id=body.txn_id,
            ttl_seconds=body.ttl_seconds,
        )
        if fastapi_app.state.tnr_pg_store is not None:
            await fastapi_app.state.tnr_pg_store.create_proposal(
                workspace_id=proposal.workspace_id,
                proposal_id=proposal.proposal_id,
                incident_id=proposal.incident_id,
                txn_id=proposal.txn_id,
                requested_by=proposal.requested_by,
                capability=proposal.capability,
                target_urn=proposal.target_urn,
                target_version=proposal.target_version,
                args_hash=proposal.args_hash,
            )
        return {
            "proposalId": proposal.proposal_id,
            "incidentId": proposal.incident_id,
            "txnId": proposal.txn_id,
            "workspaceId": proposal.workspace_id,
            "requestedBy": proposal.requested_by,
            "capability": proposal.capability,
            "targetUrn": proposal.target_urn,
            "targetVersion": proposal.target_version,
            "argsHash": proposal.args_hash,
            "expiresAt": proposal.expires_at,
            "status": "pending_approval",
        }

    @fastapi_app.post("/api/v1/incidents/{incident_id}/tnr/proposals", status_code=201)
    async def create_incident_tnr_proposal(
        request: Request,
        incident_id: str,
        body: TNRProposalRequest,
    ) -> dict[str, object]:
        return await _create_tnr_proposal_handler(request, incident_id, body)

    @fastapi_app.post("/api/v1/investigations/{incident_id}/tnr/proposals", status_code=201)
    async def create_investigation_tnr_proposal(
        request: Request,
        incident_id: str,
        body: TNRProposalRequest,
    ) -> dict[str, object]:
        return await _create_tnr_proposal_handler(request, incident_id, body)

    async def _approve_tnr_handler(
        request: Request,
        incident_id: str,
        body: TNRApprovalRequest,
    ) -> dict[str, object]:
        principal = authenticate_request(
            request,
            allowed_roles=OPERATOR_ROLES,
            allow_demo_readonly=False,
        )
        await _require_workspace_incident(incident_id, principal.workspace_id)
        registry: HITLApprovalRegistry = fastapi_app.state.tnr_runner.hitl_registry
        pending = registry.get_proposal(
            workspace_id=principal.workspace_id,
            proposal_id=body.proposal_id,
            txn_id=body.txn_id,
        )
        if pending is None and fastapi_app.state.tnr_pg_store is not None:
            pg_prop = await fastapi_app.state.tnr_pg_store.get_proposal(
                workspace_id=principal.workspace_id,
                proposal_id=body.proposal_id,
                txn_id=body.txn_id,
            )
            if pg_prop is not None and pg_prop.status == "pending":
                pending = registry.register_pending(
                    txn_id=pg_prop.txn_id,
                    workspace_id=pg_prop.workspace_id,
                    capability=pg_prop.capability,
                    target_version=pg_prop.target_version,
                    args_hash=pg_prop.args_hash,
                    proposal_id=pg_prop.proposal_id,
                    incident_id=pg_prop.incident_id,
                    requested_by=pg_prop.requested_by,
                    target_urn=pg_prop.target_urn,
                    ttl_seconds=max(body.ttl_seconds, 600),
                )
        if pending is None:
            raise HTTPException(
                status_code=404,
                detail={
                    "code": ErrorCode.TNR_CONTRACT_VIOLATION.value,
                    "error": "proposal_not_found",
                    "message": "No pending TNR proposal found; create a proposal first via /tnr/proposals",
                },
            )
        if (
            pending.requested_by
            and pending.requested_by.strip().lower() == principal.actor_id.strip().lower()
        ):
            raise HTTPException(
                status_code=403,
                detail={
                    "code": ErrorCode.TNR_SELF_APPROVAL_FORBIDDEN.value,
                    "message": (
                        f"IM_TNR_SELF_APPROVAL_FORBIDDEN: actor '{principal.actor_id}' "
                        "cannot approve their own TNR proposal"
                    ),
                },
            )
        args_hash = compute_args_hash(body.args) if body.args is not None else pending.args_hash
        try:
            token = registry.approve(
                proposal_id=body.proposal_id or pending.proposal_id,
                txn_id=body.txn_id or pending.txn_id,
                incident_id=incident_id,
                workspace_id=principal.workspace_id,
                approver_id=principal.actor_id,
                capability=body.capability or pending.capability,
                target_version=body.target_version or pending.target_version,
                args_hash=args_hash,
                ttl_seconds=body.ttl_seconds,
            )
        except SelfApprovalForbiddenError as exc:
            raise HTTPException(
                status_code=403,
                detail={
                    "code": ErrorCode.TNR_SELF_APPROVAL_FORBIDDEN.value,
                    "message": str(exc),
                },
            ) from exc
        except HITLApprovalRequiredError as exc:
            raise HTTPException(
                status_code=403,
                detail={
                    "code": ErrorCode.TNR_CONTRACT_VIOLATION.value,
                    "message": str(exc),
                },
            ) from exc
        if fastapi_app.state.tnr_pg_store is not None:
            await fastapi_app.state.tnr_pg_store.mark_approved(
                workspace_id=principal.workspace_id,
                proposal_id=pending.proposal_id,
                approved_by=principal.actor_id,
            )
        return {
            "proposalId": pending.proposal_id,
            "incidentId": incident_id,
            "txnId": pending.txn_id,
            "workspaceId": principal.workspace_id,
            "capability": pending.capability,
            "targetUrn": pending.target_urn,
            "targetVersion": pending.target_version,
            "argsHash": pending.args_hash,
            "requestedBy": pending.requested_by,
            "approvedBy": principal.actor_id,
            "approvalToken": token,
            "simulated": fastapi_app.state.tnr_executor is None,
        }

    @fastapi_app.post("/api/v1/incidents/{incident_id}/tnr/approvals")
    async def approve_incident_tnr_execution(
        request: Request,
        incident_id: str,
        body: TNRApprovalRequest,
    ) -> dict[str, object]:
        return await _approve_tnr_handler(request, incident_id, body)

    @fastapi_app.post("/api/v1/investigations/{incident_id}/tnr/approvals")
    async def approve_tnr_execution(
        request: Request,
        incident_id: str,
        body: TNRApprovalRequest,
    ) -> dict[str, object]:
        return await _approve_tnr_handler(request, incident_id, body)

    @fastapi_app.post("/api/v1/incidents/{incident_id}/tnr")
    async def execute_incident_tnr_remediation(
        request: Request,
        incident_id: str,
        body: TNRExecuteRequest,
    ) -> dict[str, object]:
        return await execute_tnr_remediation(request, incident_id, body)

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
        incident = await _require_workspace_incident(incident_id, principal.workspace_id)
        target_urn = (
            str(body.args.get("urn") or "").strip()
            or incident.primary_urn
        )
        active_executor: TNRExecutor | None = fastapi_app.state.tnr_executor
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
                simulated=active_executor is None,
                tnr_executor=active_executor,
                target_urn=target_urn,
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
        # C2-02: Only non-simulated live TNR with verified SLO recovery transitions incident to "mitigated".
        if result.state == TNRState.SUCCEEDED and not result.simulated:
            updated_inc = fastapi_app.state.incident_service.update_status(
                incident_id,
                "mitigated",
                workspace_id=principal.workspace_id,
            )
            if updated_inc is not None and fastapi_app.state.incident_pg_repo is not None:
                await fastapi_app.state.incident_pg_repo.upsert_incident(updated_inc)
        elif result.simulated and result.state == TNRState.SUCCEEDED:
            updated_inc = fastapi_app.state.incident_service.record_simulated_remediation(
                incident_id,
                {
                    "txnId": result.txn_id,
                    "capability": result.capability,
                    "targetVersion": result.target_version,
                    "state": result.state.value,
                    "approvedBy": result.approved_by,
                    "simulated": True,
                },
                workspace_id=principal.workspace_id,
            )
            if updated_inc is not None and fastapi_app.state.incident_pg_repo is not None:
                await fastapi_app.state.incident_pg_repo.upsert_incident(updated_inc)
        return _serialize_tnr_result(result)

    @fastapi_app.get("/api/v1/remediation/tnr/status")
    async def get_tnr_status(request: Request) -> dict[str, object]:
        """Report harness version and live vs simulated TNR executor mode (H3-06)."""
        authenticate_request(
            request,
            allowed_roles=READER_ROLES,
            allow_demo_readonly=True,
        )
        return {
            "version": "1.37.0",
            "tnr_executor_mode": fastapi_app.state.tnr_executor_mode,
            "tnrExecutorMode": fastapi_app.state.tnr_executor_mode,
            "control_plane_configured": fastapi_app.state.tnr_executor is not None
            or bool(settings.control_plane_url),
            "prometheus_configured": bool(settings.prometheus_url),
        }

    @fastapi_app.post("/api/v1/remediation/tnr/{idempotency_key}/reconcile")
    async def reconcile_tnr_execution(
        request: Request,
        idempotency_key: str,
        body: TNRReconcileRequest,
    ) -> dict[str, object]:
        """Admin-only operational reconciliation for stuck ``reconciliation_required`` TNR sagas (H3-07)."""
        principal = authenticate_request(
            request,
            allowed_roles=ADMIN_ROLES,
            allow_demo_readonly=False,
        )
        ws = enforce_workspace_match(principal, body.workspace_id)
        try:
            reconciled = await fastapi_app.state.tnr_runner.reconcile_execution(
                ws,
                idempotency_key,
                resolution=body.resolution,
                actor_id=principal.actor_id,
                note=body.note,
            )
        except TNRReconciliationNotFoundError as exc:
            raise HTTPException(
                status_code=404,
                detail={
                    "code": ErrorCode.TNR_CONTRACT_VIOLATION.value,
                    "error": "tnr_execution_not_found",
                    "message": str(exc),
                },
            ) from exc
        except TNRReconciliationConflictError as exc:
            raise HTTPException(
                status_code=409,
                detail={
                    "code": ErrorCode.TNR_CONTRACT_VIOLATION.value,
                    "error": "tnr_reconciliation_conflict",
                    "message": str(exc),
                },
            ) from exc
        except ValueError as exc:
            raise HTTPException(
                status_code=400,
                detail={
                    "code": ErrorCode.COMMON_INVALID_ARGUMENT.value,
                    "message": str(exc),
                },
            ) from exc
        incident_mitigated_actual = False
        if (
            body.resolution == "confirmed_applied"
            and reconciled.state == TNRState.SUCCEEDED
            and not reconciled.simulated
            and reconciled.incident_id
        ):
            updated_inc = fastapi_app.state.incident_service.update_status(
                reconciled.incident_id,
                "mitigated",
                workspace_id=ws,
            )
            if updated_inc is None and fastapi_app.state.incident_pg_repo is not None:
                existing_inc = await fastapi_app.state.incident_pg_repo.get_incident(
                    ws, reconciled.incident_id
                )
                if existing_inc is not None:
                    fastapi_app.state.incident_service.register_incident(existing_inc)
                    updated_inc = fastapi_app.state.incident_service.update_status(
                        reconciled.incident_id,
                        "mitigated",
                        workspace_id=ws,
                    )
            if updated_inc is not None:
                incident_mitigated_actual = True
                if fastapi_app.state.incident_pg_repo is not None:
                    await fastapi_app.state.incident_pg_repo.upsert_incident(updated_inc)
        payload = _serialize_tnr_result(reconciled)
        payload["incidentMitigated"] = incident_mitigated_actual
        return payload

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
        try:
            rendered = fastapi_app.state.chatops_registry.build_card(resolved_provider, body)
        except ValueError as exc:
            raise HTTPException(
                status_code=400,
                detail={
                    "code": ErrorCode.COMMON_INVALID_ARGUMENT.value,
                    "message": str(exc),
                },
            ) from exc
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
        if incident is None and fastapi_app.state.incident_pg_repo is not None:
            incident = await fastapi_app.state.incident_pg_repo.get_incident(
                fastapi_app.state.default_workspace_id,
                callback.incident_id,
            )
            if incident is not None:
                fastapi_app.state.incident_service.register_incident(incident)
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
        last_simulated_remediation: dict[str, object] | None = None
        incident_mitigated = False
        verified_actor = callback.actor
        confirmation_note: str

        if action_value == "ack":
            if incident is not None and incident.status == "open":
                updated = fastapi_app.state.incident_service.update_status(
                    callback.incident_id,
                    "investigating",
                    workspace_id=workspace_id,
                )
                if updated is not None:
                    incident_status = updated.status
                    if fastapi_app.state.incident_pg_repo is not None:
                        await fastapi_app.state.incident_pg_repo.upsert_incident(updated)
            elif incident is None:
                incident_status = "investigating"
            confirmation_note = f"Acknowledged by {verified_actor}."
        elif action_value == "approve_tnr":
            active_executor = fastapi_app.state.tnr_executor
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
                    simulated=active_executor is None,
                    tnr_executor=active_executor,
                    target_urn=incident.primary_urn if incident is not None else "",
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
            # C2-02: Only non-simulated live execution may transition incident status to "mitigated".
            if tnr_result.state == TNRState.SUCCEEDED and not tnr_result.simulated:
                incident_mitigated = True
                if incident is not None:
                    updated = fastapi_app.state.incident_service.update_status(
                        callback.incident_id,
                        "mitigated",
                        workspace_id=workspace_id,
                    )
                    if updated is not None:
                        incident_status = updated.status
                        if fastapi_app.state.incident_pg_repo is not None:
                            await fastapi_app.state.incident_pg_repo.upsert_incident(updated)
                else:
                    incident_status = "mitigated"
            elif tnr_result.state == TNRState.SUCCEEDED and tnr_result.simulated:
                last_simulated_remediation = {
                    "txnId": tnr_result.txn_id,
                    "capability": tnr_result.capability,
                    "targetVersion": tnr_result.target_version,
                    "state": tnr_result.state.value,
                    "approvedBy": verified_actor,
                    "simulated": True,
                }
                if incident is not None:
                    updated = fastapi_app.state.incident_service.record_simulated_remediation(
                        callback.incident_id,
                        last_simulated_remediation,
                        workspace_id=workspace_id,
                    )
                    if updated is not None and fastapi_app.state.incident_pg_repo is not None:
                        await fastapi_app.state.incident_pg_repo.upsert_incident(updated)
            confirmation_note = (
                f"TNR approved by {verified_actor}: txn={tnr_result.txn_id} "
                f"state={tnr_result.state.value}"
                + (" (simulated; incident status unchanged)." if tnr_result.simulated else ".")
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

        callback_simulated = (
            bool(tnr_result_payload.get("simulated", True))
            if tnr_result_payload is not None
            else (fastapi_app.state.tnr_executor is None)
        )
        return {
            "provider": resolved_provider.value,
            "incidentId": callback.incident_id,
            "action": action_value,
            "actor": verified_actor,
            "status": incident_status,
            "confirmation": confirmation_note,
            "tnrResult": tnr_result_payload,
            "lastSimulatedRemediation": last_simulated_remediation,
            "incidentMitigated": incident_mitigated,
            "card": rendered_card,
            "simulated": callback_simulated,
        }

    async def _stream_events(
        incident_id: str,
        body: RunAgentInput,
        request: Request,
        workspace_id: str,
        actor_id: str,
        *,
        monty_code: str | None = None,
        can_persist_incident: bool = False,
    ) -> StreamingResponse:
        # H-03: Reject cross-workspace incidents before opening the SSE stream.
        ws_inc = fastapi_app.state.incident_service.get_incident(
            incident_id,
            workspace_id=workspace_id,
        )
        if ws_inc is None and fastapi_app.state.incident_service.has_incident_in_other_workspace(
            incident_id,
            workspace_id,
        ):
            raise HTTPException(
                status_code=404,
                detail={
                    "code": ErrorCode.COMMON_INVALID_ARGUMENT.value,
                    "error": "incident_not_found",
                    "message": f"Incident '{incident_id}' not found in workspace '{workspace_id}'",
                },
            )
        encoder = EventEncoder(accept=request.headers.get("accept"))
        last_event_id = _parse_last_event_id(request.headers.get("last-event-id"))
        # M3-06: Scope replay cache strictly by (workspace_id, actor_id, incident_id, run_id)
        # so another actor in the same workspace cannot hijack or overwrite a replay buffer.
        normalized_actor = actor_id.strip().lower()
        cache_key = (workspace_id, normalized_actor, incident_id, body.run_id)
        replay_cache: OrderedDict[
            tuple[str, str, str, str], list[tuple[int, BaseEvent]]
        ] = fastapi_app.state.sse_replay_cache
        heartbeat_sec: float = float(fastapi_app.state.sse_heartbeat_interval_sec)

        async def event_gen() -> AsyncIterator[str]:
            if fastapi_app.state.offline_vcr_demo:
                events = _build_offline_vcr_events(incident_id, body)
                for seq, event in events:
                    if seq <= last_event_id:
                        continue
                    yield f"id: {seq}\n{encoder.encode(event)}"
                return

            if last_event_id > 0 and cache_key in replay_cache:
                replay_cache.move_to_end(cache_key)
                for seq, event in replay_cache[cache_key]:
                    if seq <= last_event_id:
                        continue
                    yield f"id: {seq}\n{encoder.encode(event)}"
                return

            recorded: list[tuple[int, BaseEvent]] = []
            stream_iter = _stream_live_investigation_events(
                incident_id=incident_id,
                body=body,
                workspace_id=workspace_id,
                app_state=fastapi_app.state,
                monty_code=monty_code,
                can_persist_incident=can_persist_incident,
            )
            next_task: asyncio.Task[tuple[int, BaseEvent]] | None = None
            try:
                while True:
                    next_task = asyncio.create_task(stream_iter.__anext__())
                    while not next_task.done():
                        done, _ = await asyncio.wait(
                            {next_task},
                            timeout=heartbeat_sec,
                        )
                        if not done:
                            # M3-06: Lightweight SSE comment heartbeat during long runs.
                            yield ": heartbeat\n\n"
                    try:
                        seq, event = next_task.result()
                    except StopAsyncIteration:
                        break
                    finally:
                        next_task = None
                    recorded.append((seq, event))
                    if seq <= last_event_id:
                        continue
                    yield f"id: {seq}\n{encoder.encode(event)}"
            finally:
                try:
                    if next_task is not None and not next_task.done():
                        next_task.cancel()
                        try:
                            await next_task
                        except (asyncio.CancelledError, StopAsyncIteration):
                            pass
                finally:
                    # H-11: Always close stream_iter even if awaiting next_task raises.
                    aclose = getattr(stream_iter, "aclose", None)
                    if callable(aclose):
                        await aclose()

            if recorded:
                replay_cache[cache_key] = recorded
                replay_cache.move_to_end(cache_key)
                while len(replay_cache) > 128:
                    replay_cache.popitem(last=False)

        return StreamingResponse(
            event_gen(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )

    @fastapi_app.get("/api/v1/investigations/{incident_id}/stream")
    async def stream_investigation_get(
        incident_id: str,
        request: Request,
        thread_id: str | None = Query(default=None, max_length=128),
        run_id: str | None = Query(default=None, max_length=128),
        prompt: str | None = Query(default=None, max_length=4096),
        monty_code: str | None = Query(default=None, max_length=8192),
    ) -> StreamingResponse:
        principal = authenticate_request(
            request,
            allowed_roles=READER_ROLES,
            allow_demo_readonly=True,
        )
        is_operator = (not principal.is_demo) and principal.has_any_role(OPERATOR_ROLES)
        # H-10: Restrict caller-supplied ?monty_code= strictly to authenticated operators.
        if monty_code is not None and monty_code.strip() and not is_operator:
            raise HTTPException(
                status_code=403,
                detail={
                    "code": ErrorCode.COMMON_INVALID_ARGUMENT.value,
                    "error": "monty_code_forbidden",
                    "message": "Caller-supplied monty_code requires an authenticated operator role",
                },
            )
        effective_thread_id = (thread_id or f"thread_{incident_id}").strip()
        effective_run_id = (run_id or f"run_{incident_id}").strip()
        messages = (
            [UserMessage(id="m_live_1", content=prompt.strip())]
            if prompt and prompt.strip()
            else []
        )
        body = RunAgentInput(
            thread_id=effective_thread_id,
            run_id=effective_run_id,
            state={},
            messages=messages,
            tools=[],
            context=[],
            forwarded_props={},
        )
        return await _stream_events(
            incident_id,
            body,
            request,
            principal.workspace_id,
            principal.actor_id,
            monty_code=monty_code,
            can_persist_incident=(not principal.is_demo) and principal.has_any_role(OPERATOR_ROLES),
        )

    @fastapi_app.post("/api/v1/investigations/{incident_id}/stream")
    async def stream_investigation(
        incident_id: str,
        body: RunAgentInput,
        request: Request,
    ) -> StreamingResponse:
        principal = authenticate_request(
            request,
            allowed_roles=READER_ROLES,
            allow_demo_readonly=True,
        )
        return await _stream_events(
            incident_id,
            body,
            request,
            principal.workspace_id,
            principal.actor_id,
            can_persist_incident=(not principal.is_demo) and principal.has_any_role(OPERATOR_ROLES),
        )

    return fastapi_app


app = create_app()
