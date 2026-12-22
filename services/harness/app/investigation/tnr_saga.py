"""STRATUS TNR Transactional Non-Regression Saga Runner (v1.1 hardened).

Security & correctness invariants (H-03, H-04):
- Enforces server-side ``HITLApprovalRegistry`` single-use signed approval tokens
  bound to ``(txn_id, workspace_id, capability, target_version, args_hash)``
  whenever ``contract.requires_hitl=True`` and ``dry_run_only=False``.
- Per-``(workspace_id, idempotency_key)`` ``asyncio.Lock`` singleflight prevents
  concurrent duplicate executions of ``execute_fn``.
- Idempotency ledger stores canonical ``request_fingerprint``; replaying the same
  key with different capability/target/args raises ``IdempotencyConflictError`` (HTTP 409).
- Any exception, timeout, or cancellation after ``execute_fn`` triggers automatic
  compensation (``rollback_triggered=True``).
- Strict fail-closed invariant evaluation rejects ``None``, ``bool``, ``NaN``, and
  ``Inf`` across ALL comparison operators (including ``!=``).
- Respects ``observation_window_sec`` (configurable poll interval / sample count).
- Explicit reconciliation retry after ``COMPENSATION_FAILED`` can re-run rollback
  against the preserved snapshot without re-executing the mutation.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import math
import secrets
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.shared.metrics import metrics_registry
from app.shared.types import ErrorCode


class TNRState(StrEnum):
    """Lifecycle state machine for a STRATUS TNR remediation transaction."""

    PENDING = "pending"
    DRY_RUN_OK = "dry_run_ok"
    SNAPSHOTTED = "snapshotted"
    EXECUTED = "executed"
    SUCCEEDED = "succeeded"
    ROLLED_BACK = "rolled_back"
    COMPENSATION_FAILED = "compensation_failed"
    FAILED_CONTRACT = "failed_contract"


class IdempotencyConflictError(ValueError):
    """Raised when an idempotency key is replayed with a mismatched request fingerprint."""


class HITLApprovalRequiredError(PermissionError):
    """Raised when a HITL-protected TNR execution lacks a valid single-use approval token."""


InvariantOp = Literal["<", "<=", ">", ">=", "==", "!="]


def compute_args_hash(args: dict[str, Any] | None = None) -> str:
    """Compute a canonical SHA-256 hash over TNR execution arguments."""
    canonical = json.dumps(args or {}, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_request_fingerprint(
    *,
    workspace_id: str,
    capability: str,
    target_version: str,
    args_hash: str,
) -> str:
    """Compute canonical fingerprint binding tenant, capability, target, and args."""
    canonical = json.dumps(
        {
            "workspace_id": workspace_id.strip(),
            "capability": capability.strip(),
            "target_version": target_version.strip(),
            "args_hash": args_hash.strip(),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))


@dataclass
class PendingHITLContract:
    """Server-side immutable pending approval record bound to exact TNR parameters."""

    txn_id: str
    workspace_id: str
    capability: str
    target_version: str
    args_hash: str
    expires_at: int
    approval_id: str | None = None
    approved_by: str | None = None
    consumed: bool = False


class HITLApprovalRegistry:
    """Server-side registry issuing and verifying single-use HMAC-signed HITL tokens."""

    def __init__(self, *, secret: str | None = None) -> None:
        self._secret = (secret or "").strip() or secrets.token_hex(32)
        self._pending: dict[tuple[str, str], PendingHITLContract] = {}
        self._issued_tokens: dict[str, tuple[str, str]] = {}
        self._lock = asyncio.Lock()

    def register_pending(
        self,
        *,
        txn_id: str,
        workspace_id: str,
        capability: str,
        target_version: str,
        args_hash: str,
        ttl_seconds: int = 600,
        now: float | None = None,
    ) -> PendingHITLContract:
        """Register or verify a server-side pending contract awaiting human approval."""
        clean_txn = txn_id.strip()
        clean_ws = workspace_id.strip()
        if not clean_txn or not clean_ws:
            raise ValueError("txn_id and workspace_id are required")
        current = time.time() if now is None else now
        record = PendingHITLContract(
            txn_id=clean_txn,
            workspace_id=clean_ws,
            capability=capability.strip(),
            target_version=target_version.strip(),
            args_hash=args_hash.strip(),
            expires_at=int(current) + int(ttl_seconds),
        )
        self._pending[(clean_ws, clean_txn)] = record
        return record

    def approve(
        self,
        *,
        txn_id: str,
        workspace_id: str,
        approver_id: str,
        capability: str,
        target_version: str,
        args_hash: str,
        ttl_seconds: int = 300,
        now: float | None = None,
    ) -> str:
        """Approve a registered pending contract and mint a single-use signed HITL token."""
        clean_txn = txn_id.strip()
        clean_ws = workspace_id.strip()
        clean_approver = approver_id.strip()
        if not clean_approver:
            raise ValueError("approver_id is required")
        key = (clean_ws, clean_txn)
        pending = self._pending.get(key)
        if pending is None:
            raise HITLApprovalRequiredError(
                f"No pending HITL contract found for txn_id='{clean_txn}' in workspace '{clean_ws}'"
            )
        current = time.time() if now is None else now
        if pending.consumed:
            raise HITLApprovalRequiredError(
                f"HITL contract for txn_id='{clean_txn}' has already been consumed"
            )
        if pending.expires_at <= int(current):
            raise HITLApprovalRequiredError(
                f"HITL contract for txn_id='{clean_txn}' has expired"
            )
        if (
            pending.capability != capability.strip()
            or pending.target_version != target_version.strip()
            or pending.args_hash != args_hash.strip()
        ):
            raise HITLApprovalRequiredError(
                "Approval parameters do not match server-side pending contract"
            )

        approval_id = f"hitl_{secrets.token_hex(12)}"
        exp = min(pending.expires_at, int(current) + int(ttl_seconds))
        pending.approval_id = approval_id
        pending.approved_by = clean_approver
        self._issued_tokens[approval_id] = key

        payload = {
            "approval_id": approval_id,
            "txn_id": pending.txn_id,
            "workspace_id": pending.workspace_id,
            "capability": pending.capability,
            "target_version": pending.target_version,
            "args_hash": pending.args_hash,
            "approved_by": clean_approver,
            "exp": exp,
        }
        payload_b64 = _b64url_encode(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        )
        sig = hmac.new(
            self._secret.encode("utf-8"),
            payload_b64.encode("ascii"),
            hashlib.sha256,
        ).digest()
        return f"{payload_b64}.{_b64url_encode(sig)}"

    async def verify_and_consume(
        self,
        token: str | None,
        *,
        txn_id: str,
        workspace_id: str,
        capability: str,
        target_version: str,
        args_hash: str,
        now: float | None = None,
    ) -> str:
        """Atomically verify and consume a single-use HITL approval token.

        Returns the authenticated ``approved_by`` actor ID on success.
        """
        if not token or not token.strip():
            raise HITLApprovalRequiredError(
                "Missing required HITL approval token for write execution"
            )
        parts = token.strip().split(".")
        if len(parts) != 2:
            raise HITLApprovalRequiredError("Malformed HITL approval token")
        payload_b64, sig_b64 = parts
        expected_sig = hmac.new(
            self._secret.encode("utf-8"),
            payload_b64.encode("ascii"),
            hashlib.sha256,
        ).digest()
        try:
            candidate_sig = _b64url_decode(sig_b64)
        except Exception as exc:
            raise HITLApprovalRequiredError("Invalid HITL approval token encoding") from exc
        if not hmac.compare_digest(expected_sig, candidate_sig):
            raise HITLApprovalRequiredError("Invalid HITL approval token signature")

        try:
            payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        except Exception as exc:
            raise HITLApprovalRequiredError("Invalid HITL approval token payload") from exc
        if not isinstance(payload, dict):
            raise HITLApprovalRequiredError("Invalid HITL approval token payload")

        current = time.time() if now is None else now
        raw_exp = payload.get("exp")
        if isinstance(raw_exp, bool) or not isinstance(raw_exp, int) or raw_exp <= int(current):
            raise HITLApprovalRequiredError("HITL approval token expired")

        approval_id = payload.get("approval_id")
        if not isinstance(approval_id, str) or not approval_id:
            raise HITLApprovalRequiredError("HITL approval token missing approval_id")

        async with self._lock:
            key = self._issued_tokens.get(approval_id)
            if key is None:
                raise HITLApprovalRequiredError("Unknown or revoked HITL approval token")
            pending = self._pending.get(key)
            if pending is None or pending.approval_id != approval_id:
                raise HITLApprovalRequiredError("HITL approval contract mismatch")
            if pending.consumed:
                raise HITLApprovalRequiredError("HITL approval token already consumed")
            if (
                payload.get("txn_id") != txn_id.strip()
                or payload.get("workspace_id") != workspace_id.strip()
                or payload.get("capability") != capability.strip()
                or payload.get("target_version") != target_version.strip()
                or payload.get("args_hash") != args_hash.strip()
                or pending.txn_id != txn_id.strip()
                or pending.workspace_id != workspace_id.strip()
                or pending.capability != capability.strip()
                or pending.target_version != target_version.strip()
                or pending.args_hash != args_hash.strip()
            ):
                raise HITLApprovalRequiredError(
                    "HITL approval token does not match requested TNR operation"
                )

            pending.consumed = True
            return str(payload.get("approved_by") or pending.approved_by or "")


class InvariantCheck(BaseModel):
    """Post-change invariant assertion checked during the observation window."""

    model_config = ConfigDict(frozen=True)

    metric: str = Field(min_length=1)
    op: InvariantOp
    threshold: float

    def evaluate(self, observed_value: float | None) -> bool:
        """Evaluate strictly fail-closed: None, bool, NaN, and Inf ALWAYS return False."""
        if observed_value is None or isinstance(observed_value, bool):
            return False
        try:
            obs = float(observed_value)
            thr = float(self.threshold)
        except (TypeError, ValueError):
            return False
        if not math.isfinite(obs) or not math.isfinite(thr):
            return False
        if self.op == "<":
            return obs < thr
        if self.op == "<=":
            return obs <= thr
        if self.op == ">":
            return obs > thr
        if self.op == ">=":
            return obs >= thr
        if self.op == "==":
            return obs == thr
        return obs != thr


class InvariantOutcome(BaseModel):
    """Result of evaluating a single invariant check."""

    model_config = ConfigDict(frozen=True)

    metric: str
    op: InvariantOp
    threshold: float
    observed: float | None
    passed: bool


class TNRContract(BaseModel):
    """Declarative STRATUS TNR contract matching contracts/mcp/tnr.schema.json."""

    model_config = ConfigDict(frozen=True)

    capability: str = Field(min_length=1)
    risk_level: Literal["write", "destructive"] = "write"
    requires_hitl: bool = True
    pre_snapshot_tool: str = Field(min_length=1)
    rollback_tool: str = Field(min_length=1)
    observation_window_sec: int = Field(default=180, ge=1)
    rollback_timeout_sec: float = Field(default=15.0, gt=0.0)
    observe_timeout_sec: float = Field(default=30.0, gt=0.0)
    invariant_checks: list[InvariantCheck] = Field(min_length=1)


class TNRSagaStep(BaseModel):
    """Audit record of a single executed phase in the TNR saga."""

    model_config = ConfigDict(frozen=True)

    phase: str
    status: Literal["ok", "failed", "skipped"]
    detail: str


class TNRSagaResult(BaseModel):
    """Immutable final outcome of a STRATUS TNR remediation saga."""

    model_config = ConfigDict(frozen=True)

    txn_id: str
    workspace_id: str = ""
    capability: str
    idempotency_key: str
    target_version: str
    state: TNRState
    dry_run_only: bool = False
    idempotent_replay: bool = False
    snapshot_id: str | None = None
    invariant_results: list[InvariantOutcome] = Field(default_factory=list)
    steps: list[TNRSagaStep] = Field(default_factory=list)
    escalated_to_human: bool = False
    rollback_triggered: bool = False
    approved_by: str | None = None
    error_code: ErrorCode | None = None
    reason: str = ""
    simulated: bool = False


@dataclass
class _IdempotencyRecord:
    fingerprint: str
    result: TNRSagaResult


DryRunFn = Callable[[str], Awaitable[dict[str, Any]]]
SnapshotFn = Callable[[str], Awaitable[str]]
ExecuteFn = Callable[[str, str], Awaitable[dict[str, Any]]]
ObserveFn = Callable[[], Awaitable[dict[str, float]]]
RollbackFn = Callable[[str], Awaitable[dict[str, Any]]]
SleepFn = Callable[[float], Awaitable[Any]]


class TNRSagaRunner:
    """Executes STRATUS TNR sagas with singleflight idempotency, HITL enforcement, and guaranteed compensation."""

    def __init__(
        self,
        *,
        hitl_registry: HITLApprovalRegistry | None = None,
        observation_samples: int = 1,
        poll_interval_sec: float = 0.0,
        sleep_fn: SleepFn | None = None,
    ) -> None:
        if observation_samples < 1:
            raise ValueError("observation_samples must be >= 1")
        if poll_interval_sec < 0.0:
            raise ValueError("poll_interval_sec must be >= 0.0")
        self._hitl_registry = hitl_registry or HITLApprovalRegistry()
        self._observation_samples = observation_samples
        self._poll_interval_sec = poll_interval_sec
        self._sleep_fn: SleepFn = sleep_fn or asyncio.sleep
        self._ledger: dict[tuple[str, str], _IdempotencyRecord] = {}
        self._key_locks: dict[tuple[str, str], asyncio.Lock] = {}

    @property
    def hitl_registry(self) -> HITLApprovalRegistry:
        return self._hitl_registry

    def _get_key_lock(self, key: tuple[str, str]) -> asyncio.Lock:
        lock = self._key_locks.get(key)
        if lock is None:
            lock = asyncio.Lock()
            self._key_locks[key] = lock
        return lock

    async def run(
        self,
        *,
        txn_id: str,
        contract: TNRContract,
        idempotency_key: str,
        target_version: str,
        dry_run_fn: DryRunFn,
        snapshot_fn: SnapshotFn,
        execute_fn: ExecuteFn,
        observe_fn: ObserveFn,
        rollback_fn: RollbackFn,
        dry_run_only: bool = False,
        workspace_id: str = "default",
        args_hash: str | None = None,
        approval_token: str | None = None,
        allow_reconcile_retry: bool = False,
        simulated: bool = False,
    ) -> TNRSagaResult:
        """Run the hardened TNR state machine with singleflight, HITL, and fail-closed compensation."""
        result = await self._run_impl(
            txn_id=txn_id,
            contract=contract,
            idempotency_key=idempotency_key,
            target_version=target_version,
            dry_run_fn=dry_run_fn,
            snapshot_fn=snapshot_fn,
            execute_fn=execute_fn,
            observe_fn=observe_fn,
            rollback_fn=rollback_fn,
            dry_run_only=dry_run_only,
            workspace_id=workspace_id,
            args_hash=args_hash,
            approval_token=approval_token,
            allow_reconcile_retry=allow_reconcile_retry,
            simulated=simulated,
        )
        if not result.idempotent_replay:
            metrics_registry.record_tnr_run(state=result.state.value)
        return result

    async def _run_impl(
        self,
        *,
        txn_id: str,
        contract: TNRContract,
        idempotency_key: str,
        target_version: str,
        dry_run_fn: DryRunFn,
        snapshot_fn: SnapshotFn,
        execute_fn: ExecuteFn,
        observe_fn: ObserveFn,
        rollback_fn: RollbackFn,
        dry_run_only: bool = False,
        workspace_id: str = "default",
        args_hash: str | None = None,
        approval_token: str | None = None,
        allow_reconcile_retry: bool = False,
        simulated: bool = False,
    ) -> TNRSagaResult:
        clean_key = idempotency_key.strip()
        clean_target = target_version.strip()
        clean_ws = workspace_id.strip() or "default"
        effective_args_hash = (args_hash or "").strip() or compute_args_hash()

        # 0. Strict contract validation.
        if not clean_key:
            return TNRSagaResult(
                txn_id=txn_id,
                workspace_id=clean_ws,
                capability=contract.capability,
                idempotency_key="",
                target_version=clean_target,
                state=TNRState.FAILED_CONTRACT,
                error_code=ErrorCode.TNR_CONTRACT_VIOLATION,
                reason="Missing required idempotency_key",
                steps=[TNRSagaStep(phase="contract", status="failed", detail="missing idempotency_key")],
                simulated=simulated,
            )
        if not clean_target:
            return TNRSagaResult(
                txn_id=txn_id,
                workspace_id=clean_ws,
                capability=contract.capability,
                idempotency_key=clean_key,
                target_version="",
                state=TNRState.FAILED_CONTRACT,
                error_code=ErrorCode.TNR_CONTRACT_VIOLATION,
                reason="Missing required target_version",
                steps=[TNRSagaStep(phase="contract", status="failed", detail="missing target_version")],
                simulated=simulated,
            )

        ledger_key = (clean_ws, clean_key)
        fingerprint = compute_request_fingerprint(
            workspace_id=clean_ws,
            capability=contract.capability,
            target_version=clean_target,
            args_hash=effective_args_hash,
        )

        # Singleflight lock per (workspace_id, idempotency_key) prevents concurrent double execution.
        async with self._get_key_lock(ledger_key):
            if not dry_run_only:
                existing = self._ledger.get(ledger_key)
                if existing is not None:
                    if existing.fingerprint != fingerprint:
                        raise IdempotencyConflictError(
                            f"Idempotency key '{clean_key}' already bound to a different request payload"
                        )
                    if (
                        existing.result.state == TNRState.COMPENSATION_FAILED
                        and allow_reconcile_retry
                        and existing.result.snapshot_id
                    ):
                        # Explicit reconciliation retry: compensate preserved snapshot without re-executing.
                        reconcile_steps = list(existing.result.steps)
                        reconcile_steps.append(
                            TNRSagaStep(
                                phase="reconcile_retry",
                                status="ok",
                                detail=f"Retrying compensation for snapshot {existing.result.snapshot_id}",
                            )
                        )
                        return await self._compensate(
                            ledger_key=ledger_key,
                            fingerprint=fingerprint,
                            txn_id=existing.result.txn_id,
                            workspace_id=clean_ws,
                            contract=contract,
                            idempotency_key=clean_key,
                            target_version=clean_target,
                            snapshot_id=existing.result.snapshot_id,
                            invariant_results=existing.result.invariant_results,
                            steps=reconcile_steps,
                            rollback_fn=rollback_fn,
                            trigger_reason="Reconciliation retry after COMPENSATION_FAILED",
                            approved_by=existing.result.approved_by,
                            simulated=simulated,
                        )
                    return existing.result.model_copy(update={"idempotent_replay": True})

            steps: list[TNRSagaStep] = []
            approved_by: str | None = None

            # Enforce server-side single-use HITL approval token before any non-dry-run mutation.
            if not dry_run_only and contract.requires_hitl:
                approved_by = await self._hitl_registry.verify_and_consume(
                    approval_token,
                    txn_id=txn_id,
                    workspace_id=clean_ws,
                    capability=contract.capability,
                    target_version=clean_target,
                    args_hash=effective_args_hash,
                )
                steps.append(
                    TNRSagaStep(
                        phase="hitl_approval",
                        status="ok",
                        detail=f"Single-use HITL token verified (approved_by={approved_by})",
                    )
                )

            # 1. Dry-run validation.
            try:
                dry_res = await dry_run_fn(clean_target)
            except Exception as exc:
                steps.append(TNRSagaStep(phase="dry_run", status="failed", detail=str(exc)))
                return TNRSagaResult(
                    txn_id=txn_id,
                    workspace_id=clean_ws,
                    capability=contract.capability,
                    idempotency_key=clean_key,
                    target_version=clean_target,
                    state=TNRState.FAILED_CONTRACT,
                    dry_run_only=dry_run_only,
                    approved_by=approved_by,
                    error_code=ErrorCode.TNR_CONTRACT_VIOLATION,
                    reason=f"dry_run failed: {exc}",
                    steps=steps,
                    simulated=simulated,
                )

            if dry_res.get("ok") is False:
                detail = str(dry_res.get("reason", "dry_run rejected"))
                steps.append(TNRSagaStep(phase="dry_run", status="failed", detail=detail))
                return TNRSagaResult(
                    txn_id=txn_id,
                    workspace_id=clean_ws,
                    capability=contract.capability,
                    idempotency_key=clean_key,
                    target_version=clean_target,
                    state=TNRState.FAILED_CONTRACT,
                    dry_run_only=dry_run_only,
                    approved_by=approved_by,
                    error_code=ErrorCode.TNR_CONTRACT_VIOLATION,
                    reason=detail,
                    steps=steps,
                    simulated=simulated,
                )

            steps.append(
                TNRSagaStep(
                    phase="dry_run",
                    status="ok",
                    detail=str(dry_res.get("summary", f"validated target {clean_target}")),
                )
            )
            if dry_run_only:
                return TNRSagaResult(
                    txn_id=txn_id,
                    workspace_id=clean_ws,
                    capability=contract.capability,
                    idempotency_key=clean_key,
                    target_version=clean_target,
                    state=TNRState.DRY_RUN_OK,
                    dry_run_only=True,
                    steps=steps,
                    reason="Dry-run passed; no mutation executed.",
                    simulated=simulated,
                )

            # 2. Pre-execution snapshot (structured error handling).
            try:
                snapshot_id = await snapshot_fn(clean_target)
                if not snapshot_id or not str(snapshot_id).strip():
                    raise RuntimeError("snapshot_fn returned empty snapshot_id")
                steps.append(
                    TNRSagaStep(
                        phase="pre_snapshot",
                        status="ok",
                        detail=f"captured snapshot {snapshot_id} via {contract.pre_snapshot_tool}",
                    )
                )
            except Exception as exc:
                steps.append(TNRSagaStep(phase="pre_snapshot", status="failed", detail=str(exc)))
                return TNRSagaResult(
                    txn_id=txn_id,
                    workspace_id=clean_ws,
                    capability=contract.capability,
                    idempotency_key=clean_key,
                    target_version=clean_target,
                    state=TNRState.FAILED_CONTRACT,
                    approved_by=approved_by,
                    error_code=ErrorCode.TNR_CONTRACT_VIOLATION,
                    reason=f"pre_snapshot failed: {exc}",
                    steps=steps,
                    simulated=simulated,
                )

            # 3. Execute idempotent mutation.
            try:
                exec_res = await execute_fn(clean_key, clean_target)
                if exec_res.get("ok") is False:
                    raise RuntimeError(str(exec_res.get("reason", "execute returned ok=False")))
                steps.append(
                    TNRSagaStep(
                        phase="execute",
                        status="ok",
                        detail=f"applied {contract.capability} -> {clean_target} (idem={clean_key})",
                    )
                )
            except BaseException as exc:
                steps.append(TNRSagaStep(phase="execute", status="failed", detail=str(exc)))
                comp_res = await self._compensate(
                    ledger_key=ledger_key,
                    fingerprint=fingerprint,
                    txn_id=txn_id,
                    workspace_id=clean_ws,
                    contract=contract,
                    idempotency_key=clean_key,
                    target_version=clean_target,
                    snapshot_id=snapshot_id,
                    invariant_results=[],
                    steps=steps,
                    rollback_fn=rollback_fn,
                    trigger_reason=f"Execution failed: {exc}",
                    approved_by=approved_by,
                    simulated=simulated,
                )
                if isinstance(exc, asyncio.CancelledError):
                    raise
                return comp_res

            # 4. Observe post-change invariants across the configured window / samples.
            # ANY exception, timeout, or cancellation after execute_fn MUST trigger rollback.
            invariant_results: list[InvariantOutcome] = []
            failed_metrics: list[str] = []
            observe_error: BaseException | None = None
            samples_taken = 0
            try:
                for sample_idx in range(self._observation_samples):
                    if sample_idx > 0:
                        wait_sec = (
                            self._poll_interval_sec
                            if self._poll_interval_sec > 0.0
                            else float(contract.observation_window_sec) / max(1, self._observation_samples)
                        )
                        await self._sleep_fn(wait_sec)
                    metrics = await asyncio.wait_for(
                        observe_fn(),
                        timeout=contract.observe_timeout_sec,
                    )
                    samples_taken += 1
                    sample_outcomes: list[InvariantOutcome] = []
                    sample_failures: list[str] = []
                    for check in contract.invariant_checks:
                        raw_obs = metrics.get(check.metric) if isinstance(metrics, dict) else None
                        obs_float: float | None
                        if raw_obs is None or isinstance(raw_obs, bool):
                            obs_float = None
                            passed = False
                        else:
                            try:
                                obs_float = float(raw_obs)
                            except (TypeError, ValueError):
                                obs_float = None
                                passed = False
                            else:
                                passed = check.evaluate(obs_float)
                        if obs_float is not None and not math.isfinite(obs_float):
                            obs_float = None
                        sample_outcomes.append(
                            InvariantOutcome(
                                metric=check.metric,
                                op=check.op,
                                threshold=check.threshold,
                                observed=obs_float,
                                passed=passed,
                            )
                        )
                        if not passed:
                            sample_failures.append(
                                f"{check.metric}={raw_obs} (expected {check.op} {check.threshold})"
                            )
                    invariant_results = sample_outcomes
                    if sample_failures:
                        failed_metrics = sample_failures
                        break
            except BaseException as exc:
                observe_error = exc

            if observe_error is not None:
                trigger = f"Invariant observation failed: {type(observe_error).__name__}: {observe_error}"
                steps.append(TNRSagaStep(phase="observe_invariants", status="failed", detail=trigger))
                comp_res = await self._compensate(
                    ledger_key=ledger_key,
                    fingerprint=fingerprint,
                    txn_id=txn_id,
                    workspace_id=clean_ws,
                    contract=contract,
                    idempotency_key=clean_key,
                    target_version=clean_target,
                    snapshot_id=snapshot_id,
                    invariant_results=invariant_results,
                    steps=steps,
                    rollback_fn=rollback_fn,
                    trigger_reason=trigger,
                    approved_by=approved_by,
                    simulated=simulated,
                )
                if isinstance(observe_error, asyncio.CancelledError):
                    raise observe_error
                return comp_res

            if not failed_metrics:
                steps.append(
                    TNRSagaStep(
                        phase="observe_invariants",
                        status="ok",
                        detail=(
                            f"all {len(invariant_results)} invariant(s) passed "
                            f"({samples_taken} sample(s), window={contract.observation_window_sec}s)"
                        ),
                    )
                )
                result = TNRSagaResult(
                    txn_id=txn_id,
                    workspace_id=clean_ws,
                    capability=contract.capability,
                    idempotency_key=clean_key,
                    target_version=clean_target,
                    state=TNRState.SUCCEEDED,
                    snapshot_id=snapshot_id,
                    invariant_results=invariant_results,
                    steps=steps,
                    rollback_triggered=False,
                    approved_by=approved_by,
                    reason="Remediation succeeded and all post-change invariants passed.",
                    simulated=simulated,
                )
                self._ledger[ledger_key] = _IdempotencyRecord(fingerprint=fingerprint, result=result)
                return result

            # 5. Invariant degraded -> auto rollback (or CompensationFailed escalation).
            trigger = "Invariant degradation detected: " + "; ".join(failed_metrics)
            steps.append(TNRSagaStep(phase="observe_invariants", status="failed", detail=trigger))
            return await self._compensate(
                ledger_key=ledger_key,
                fingerprint=fingerprint,
                txn_id=txn_id,
                workspace_id=clean_ws,
                contract=contract,
                idempotency_key=clean_key,
                target_version=clean_target,
                snapshot_id=snapshot_id,
                invariant_results=invariant_results,
                steps=steps,
                rollback_fn=rollback_fn,
                trigger_reason=trigger,
                approved_by=approved_by,
                simulated=simulated,
            )

    async def _compensate(
        self,
        *,
        ledger_key: tuple[str, str],
        fingerprint: str,
        txn_id: str,
        workspace_id: str,
        contract: TNRContract,
        idempotency_key: str,
        target_version: str,
        snapshot_id: str,
        invariant_results: list[InvariantOutcome],
        steps: list[TNRSagaStep],
        rollback_fn: RollbackFn,
        trigger_reason: str,
        approved_by: str | None,
        simulated: bool,
    ) -> TNRSagaResult:
        try:
            rb_res = await asyncio.wait_for(
                rollback_fn(snapshot_id),
                timeout=contract.rollback_timeout_sec,
            )
            if rb_res.get("ok") is False:
                raise RuntimeError(str(rb_res.get("reason", "rollback returned ok=False")))
            steps.append(
                TNRSagaStep(
                    phase="auto_rollback",
                    status="ok",
                    detail=f"rolled back to {snapshot_id} via {contract.rollback_tool}",
                )
            )
            result = TNRSagaResult(
                txn_id=txn_id,
                workspace_id=workspace_id,
                capability=contract.capability,
                idempotency_key=idempotency_key,
                target_version=target_version,
                state=TNRState.ROLLED_BACK,
                snapshot_id=snapshot_id,
                invariant_results=invariant_results,
                steps=steps,
                escalated_to_human=False,
                rollback_triggered=True,
                approved_by=approved_by,
                reason=f"{trigger_reason}; automatic rollback succeeded.",
                simulated=simulated,
            )
        except Exception as rb_exc:
            steps.append(
                TNRSagaStep(
                    phase="auto_rollback",
                    status="failed",
                    detail=f"rollback failed: {rb_exc}",
                )
            )
            steps.append(
                TNRSagaStep(
                    phase="escalate_human",
                    status="ok",
                    detail=f"locked txn {txn_id} and escalated for human intervention",
                )
            )
            result = TNRSagaResult(
                txn_id=txn_id,
                workspace_id=workspace_id,
                capability=contract.capability,
                idempotency_key=idempotency_key,
                target_version=target_version,
                state=TNRState.COMPENSATION_FAILED,
                snapshot_id=snapshot_id,
                invariant_results=invariant_results,
                steps=steps,
                escalated_to_human=True,
                rollback_triggered=True,
                approved_by=approved_by,
                error_code=ErrorCode.TNR_COMPENSATION_FAILED,
                reason=f"{trigger_reason}; rollback failed ({rb_exc}); escalated to human.",
                simulated=simulated,
            )

        self._ledger[ledger_key] = _IdempotencyRecord(fingerprint=fingerprint, result=result)
        return result
