"""STRATUS TNR Transactional Non-Regression Saga Runner.

Aligned with ``v2/contracts/mcp/tnr.schema.json``:
    dry_run -> pre_snapshot -> execute(idempotency_key, target_version)
            -> observe_invariants -> (succeeded | auto_rollback)
    If rollback itself fails or times out:
            -> state = COMPENSATION_FAILED, escalated_to_human = True,
               error_code = IM_TNR_COMPENSATION_FAILED
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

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


InvariantOp = Literal["<", "<=", ">", ">=", "==", "!="]


class InvariantCheck(BaseModel):
    """Post-change invariant assertion checked during the observation window."""

    model_config = ConfigDict(frozen=True)

    metric: str = Field(min_length=1)
    op: InvariantOp
    threshold: float

    def evaluate(self, observed_value: float) -> bool:
        """Evaluate this invariant check against an observed metric reading."""
        if self.op == "<":
            return observed_value < self.threshold
        if self.op == "<=":
            return observed_value <= self.threshold
        if self.op == ">":
            return observed_value > self.threshold
        if self.op == ">=":
            return observed_value >= self.threshold
        if self.op == "==":
            return observed_value == self.threshold
        return observed_value != self.threshold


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
    error_code: ErrorCode | None = None
    reason: str = ""


DryRunFn = Callable[[str], Awaitable[dict[str, Any]]]
SnapshotFn = Callable[[str], Awaitable[str]]
ExecuteFn = Callable[[str, str], Awaitable[dict[str, Any]]]
ObserveFn = Callable[[], Awaitable[dict[str, float]]]
RollbackFn = Callable[[str], Awaitable[dict[str, Any]]]


class TNRSagaRunner:
    """Executes STRATUS TNR sagas with idempotency tracking, invariant checks, and auto-rollback."""

    def __init__(self) -> None:
        self._completed_by_idempotency_key: dict[str, TNRSagaResult] = {}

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
    ) -> TNRSagaResult:
        """Run the full TNR state machine with automatic rollback on invariant degradation."""
        steps: list[TNRSagaStep] = []

        # 0. Strict contract validation.
        if not idempotency_key.strip():
            return TNRSagaResult(
                txn_id=txn_id,
                capability=contract.capability,
                idempotency_key="",
                target_version=target_version,
                state=TNRState.FAILED_CONTRACT,
                error_code=ErrorCode.TNR_CONTRACT_VIOLATION,
                reason="Missing required idempotency_key",
                steps=[TNRSagaStep(phase="contract", status="failed", detail="missing idempotency_key")],
            )
        if not target_version.strip():
            return TNRSagaResult(
                txn_id=txn_id,
                capability=contract.capability,
                idempotency_key=idempotency_key,
                target_version="",
                state=TNRState.FAILED_CONTRACT,
                error_code=ErrorCode.TNR_CONTRACT_VIOLATION,
                reason="Missing required target_version",
                steps=[TNRSagaStep(phase="contract", status="failed", detail="missing target_version")],
            )
        if not dry_run_only and idempotency_key in self._completed_by_idempotency_key:
            prior = self._completed_by_idempotency_key[idempotency_key]
            return prior.model_copy(update={"idempotent_replay": True})

        # 1. Dry-run validation.
        try:
            dry_res = await dry_run_fn(target_version)
        except Exception as exc:
            steps.append(TNRSagaStep(phase="dry_run", status="failed", detail=str(exc)))
            return TNRSagaResult(
                txn_id=txn_id,
                capability=contract.capability,
                idempotency_key=idempotency_key,
                target_version=target_version,
                state=TNRState.FAILED_CONTRACT,
                dry_run_only=dry_run_only,
                error_code=ErrorCode.TNR_CONTRACT_VIOLATION,
                reason=f"dry_run failed: {exc}",
                steps=steps,
            )

        if dry_res.get("ok") is False:
            detail = str(dry_res.get("reason", "dry_run rejected"))
            steps.append(TNRSagaStep(phase="dry_run", status="failed", detail=detail))
            return TNRSagaResult(
                txn_id=txn_id,
                capability=contract.capability,
                idempotency_key=idempotency_key,
                target_version=target_version,
                state=TNRState.FAILED_CONTRACT,
                dry_run_only=dry_run_only,
                error_code=ErrorCode.TNR_CONTRACT_VIOLATION,
                reason=detail,
                steps=steps,
            )

        steps.append(
            TNRSagaStep(
                phase="dry_run",
                status="ok",
                detail=str(dry_res.get("summary", f"validated target {target_version}")),
            )
        )
        if dry_run_only:
            return TNRSagaResult(
                txn_id=txn_id,
                capability=contract.capability,
                idempotency_key=idempotency_key,
                target_version=target_version,
                state=TNRState.DRY_RUN_OK,
                dry_run_only=True,
                steps=steps,
                reason="Dry-run passed; no mutation executed.",
            )

        # 2. Pre-execution snapshot.
        snapshot_id = await snapshot_fn(target_version)
        steps.append(
            TNRSagaStep(
                phase="pre_snapshot",
                status="ok",
                detail=f"captured snapshot {snapshot_id} via {contract.pre_snapshot_tool}",
            )
        )

        # 3. Execute idempotent mutation.
        try:
            exec_res = await execute_fn(idempotency_key, target_version)
            if exec_res.get("ok") is False:
                raise RuntimeError(str(exec_res.get("reason", "execute returned ok=False")))
            steps.append(
                TNRSagaStep(
                    phase="execute",
                    status="ok",
                    detail=f"applied {contract.capability} -> {target_version} (idem={idempotency_key})",
                )
            )
        except Exception as exc:
            steps.append(TNRSagaStep(phase="execute", status="failed", detail=str(exc)))
            return await self._compensate(
                txn_id=txn_id,
                contract=contract,
                idempotency_key=idempotency_key,
                target_version=target_version,
                snapshot_id=snapshot_id,
                invariant_results=[],
                steps=steps,
                rollback_fn=rollback_fn,
                trigger_reason=f"Execution failed: {exc}",
            )

        # 4. Observe post-change invariants.
        metrics = await observe_fn()
        invariant_results: list[InvariantOutcome] = []
        failed_metrics: list[str] = []
        for check in contract.invariant_checks:
            observed = metrics.get(check.metric)
            passed = observed is not None and check.evaluate(float(observed))
            invariant_results.append(
                InvariantOutcome(
                    metric=check.metric,
                    op=check.op,
                    threshold=check.threshold,
                    observed=float(observed) if observed is not None else None,
                    passed=passed,
                )
            )
            if not passed:
                failed_metrics.append(
                    f"{check.metric}={observed} (expected {check.op} {check.threshold})"
                )

        if not failed_metrics:
            steps.append(
                TNRSagaStep(
                    phase="observe_invariants",
                    status="ok",
                    detail=f"all {len(invariant_results)} invariant(s) passed",
                )
            )
            result = TNRSagaResult(
                txn_id=txn_id,
                capability=contract.capability,
                idempotency_key=idempotency_key,
                target_version=target_version,
                state=TNRState.SUCCEEDED,
                snapshot_id=snapshot_id,
                invariant_results=invariant_results,
                steps=steps,
                reason="Remediation succeeded and all post-change invariants passed.",
            )
            self._completed_by_idempotency_key[idempotency_key] = result
            return result

        # 5. Invariant degraded -> auto rollback (or CompensationFailed escalation).
        trigger = "Invariant degradation detected: " + "; ".join(failed_metrics)
        steps.append(TNRSagaStep(phase="observe_invariants", status="failed", detail=trigger))
        return await self._compensate(
            txn_id=txn_id,
            contract=contract,
            idempotency_key=idempotency_key,
            target_version=target_version,
            snapshot_id=snapshot_id,
            invariant_results=invariant_results,
            steps=steps,
            rollback_fn=rollback_fn,
            trigger_reason=trigger,
        )

    async def _compensate(
        self,
        *,
        txn_id: str,
        contract: TNRContract,
        idempotency_key: str,
        target_version: str,
        snapshot_id: str,
        invariant_results: list[InvariantOutcome],
        steps: list[TNRSagaStep],
        rollback_fn: RollbackFn,
        trigger_reason: str,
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
                capability=contract.capability,
                idempotency_key=idempotency_key,
                target_version=target_version,
                state=TNRState.ROLLED_BACK,
                snapshot_id=snapshot_id,
                invariant_results=invariant_results,
                steps=steps,
                escalated_to_human=False,
                reason=f"{trigger_reason}; automatic rollback succeeded.",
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
                capability=contract.capability,
                idempotency_key=idempotency_key,
                target_version=target_version,
                state=TNRState.COMPENSATION_FAILED,
                snapshot_id=snapshot_id,
                invariant_results=invariant_results,
                steps=steps,
                escalated_to_human=True,
                error_code=ErrorCode.TNR_COMPENSATION_FAILED,
                reason=f"{trigger_reason}; rollback failed ({rb_exc}); escalated to human.",
            )

        self._completed_by_idempotency_key[idempotency_key] = result
        return result
