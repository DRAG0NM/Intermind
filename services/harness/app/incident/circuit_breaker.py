"""4-level FinOps token cost circuit breaker and deterministic Zero-LLM report builder.

Budget levels evaluated in strict priority order:
1. ``workspace`` — per-workspace budget cap
2. ``env``       — per-environment budget cap (e.g. prod / staging / dev)
3. ``workflow``  — per-workflow budget cap (e.g. auto_rca / chatops)
4. ``daily``     — global daily rolling budget cap

When ANY level is exceeded, the breaker switches cleanly to ``mode="zero_llm"``
and ``ZeroLLMReportBuilder`` emits a deterministic diagnostic bundle with zero LLM calls.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.incident.models import IncidentDTO, PrefetchSnapshotDTO
from app.shared.types import ErrorCode

ExecutionMode = Literal["llm", "zero_llm"]
BudgetLevel = Literal["workspace", "env", "workflow", "daily"]


class CircuitBreakerPolicy(BaseModel):
    """Per-scope USD budget thresholds for the 4-level FinOps circuit breaker."""

    model_config = ConfigDict(frozen=True)

    workspace_budget_usd: float = Field(default=5.0, ge=0.0)
    env_budget_usd: float = Field(default=10.0, ge=0.0)
    workflow_budget_usd: float = Field(default=1.0, ge=0.0)
    daily_budget_usd: float = Field(default=25.0, ge=0.0)
    workspace_token_cap: int = Field(default=500_000, ge=0)
    workflow_token_cap: int = Field(default=50_000, ge=0)


class CircuitBreakerDecision(BaseModel):
    """Decision returned by CostCircuitBreaker before invoking any LLM."""

    model_config = ConfigDict(frozen=True)

    mode: ExecutionMode
    tripped_level: BudgetLevel | None = None
    error_code: ErrorCode | None = None
    reason: str
    remaining_budgets_usd: dict[str, float] = Field(default_factory=dict)


class ZeroLLMReport(BaseModel):
    """Deterministic diagnostic bundle produced with zero LLM calls."""

    model_config = ConfigDict(frozen=True)

    mode: Literal["zero_llm"] = "zero_llm"
    incident_id: str
    workspace_id: str
    primary_urn: str
    severity: str
    fingerprint: str
    tripped_level: BudgetLevel | None = None
    reason: str
    generated_at: datetime
    topology_neighbors: list[str] = Field(default_factory=list)
    recent_config_changes: list[dict[str, Any]] = Field(default_factory=list)
    top_error_signatures: list[str] = Field(default_factory=list)
    metrics_snapshot: dict[str, Any] = Field(default_factory=dict)
    deterministic_checklist: list[str] = Field(default_factory=list)
    llm_calls_made: int = 0


class CostCircuitBreaker:
    """In-memory 4-level FinOps circuit breaker tracking spend and token usage."""

    def __init__(self, policy: CircuitBreakerPolicy | None = None) -> None:
        self._policy = policy or CircuitBreakerPolicy()
        self._workspace_spend: dict[str, float] = {}
        self._workspace_tokens: dict[str, int] = {}
        self._env_spend: dict[str, float] = {}
        self._workflow_spend: dict[str, float] = {}
        self._workflow_tokens: dict[str, int] = {}
        self._daily_spend: dict[str, float] = {}

    @property
    def policy(self) -> CircuitBreakerPolicy:
        return self._policy

    def record_usage(
        self,
        *,
        workspace_id: str,
        env: str,
        workflow: str,
        cost_usd: float,
        tokens: int = 0,
        day_key: str | None = None,
    ) -> None:
        """Record actual token/USD consumption across all 4 FinOps scopes."""
        day = day_key or datetime.now(timezone.utc).strftime("%Y-%m-%d")
        ws = workspace_id.strip().lower()
        env_key = env.strip().lower()
        wf_key = f"{ws}:{workflow.strip().lower()}"

        self._workspace_spend[ws] = self._workspace_spend.get(ws, 0.0) + max(0.0, cost_usd)
        self._workspace_tokens[ws] = self._workspace_tokens.get(ws, 0) + max(0, tokens)
        self._env_spend[env_key] = self._env_spend.get(env_key, 0.0) + max(0.0, cost_usd)
        self._workflow_spend[wf_key] = self._workflow_spend.get(wf_key, 0.0) + max(0.0, cost_usd)
        self._workflow_tokens[wf_key] = self._workflow_tokens.get(wf_key, 0) + max(0, tokens)
        self._daily_spend[day] = self._daily_spend.get(day, 0.0) + max(0.0, cost_usd)

    def evaluate(
        self,
        *,
        workspace_id: str,
        env: str = "prod",
        workflow: str = "auto_rca",
        estimated_cost_usd: float = 0.0,
        estimated_tokens: int = 0,
        day_key: str | None = None,
    ) -> CircuitBreakerDecision:
        """Evaluate all 4 FinOps levels and return ``llm`` or ``zero_llm``."""
        day = day_key or datetime.now(timezone.utc).strftime("%Y-%m-%d")
        ws = workspace_id.strip().lower()
        env_key = env.strip().lower()
        wf_key = f"{ws}:{workflow.strip().lower()}"

        ws_used = self._workspace_spend.get(ws, 0.0) + max(0.0, estimated_cost_usd)
        ws_tok = self._workspace_tokens.get(ws, 0) + max(0, estimated_tokens)
        env_used = self._env_spend.get(env_key, 0.0) + max(0.0, estimated_cost_usd)
        wf_used = self._workflow_spend.get(wf_key, 0.0) + max(0.0, estimated_cost_usd)
        wf_tok = self._workflow_tokens.get(wf_key, 0) + max(0, estimated_tokens)
        day_used = self._daily_spend.get(day, 0.0) + max(0.0, estimated_cost_usd)

        remaining = {
            "workspace": round(max(0.0, self._policy.workspace_budget_usd - ws_used), 6),
            "env": round(max(0.0, self._policy.env_budget_usd - env_used), 6),
            "workflow": round(max(0.0, self._policy.workflow_budget_usd - wf_used), 6),
            "daily": round(max(0.0, self._policy.daily_budget_usd - day_used), 6),
        }

        checks: tuple[tuple[BudgetLevel, bool, str], ...] = (
            (
                "workspace",
                ws_used > self._policy.workspace_budget_usd
                or ws_tok > self._policy.workspace_token_cap,
                f"Workspace '{ws}' budget exceeded (spend={ws_used:.4f}/{self._policy.workspace_budget_usd:.4f} USD, tokens={ws_tok}/{self._policy.workspace_token_cap})",
            ),
            (
                "env",
                env_used > self._policy.env_budget_usd,
                f"Environment '{env_key}' budget exceeded ({env_used:.4f}/{self._policy.env_budget_usd:.4f} USD)",
            ),
            (
                "workflow",
                wf_used > self._policy.workflow_budget_usd
                or wf_tok > self._policy.workflow_token_cap,
                f"Workflow '{workflow}' budget exceeded (spend={wf_used:.4f}/{self._policy.workflow_budget_usd:.4f} USD, tokens={wf_tok}/{self._policy.workflow_token_cap})",
            ),
            (
                "daily",
                day_used > self._policy.daily_budget_usd,
                f"Daily global budget exceeded for {day} ({day_used:.4f}/{self._policy.daily_budget_usd:.4f} USD)",
            ),
        )

        for level, tripped, reason in checks:
            if tripped:
                return CircuitBreakerDecision(
                    mode="zero_llm",
                    tripped_level=level,
                    error_code=ErrorCode.HARNESS_BUDGET_EXCEEDED,
                    reason=reason,
                    remaining_budgets_usd=remaining,
                )

        return CircuitBreakerDecision(
            mode="llm",
            tripped_level=None,
            error_code=None,
            reason="Within all 4-level FinOps budgets",
            remaining_budgets_usd=remaining,
        )


class ZeroLLMReportBuilder:
    """Produces deterministic diagnostic bundles when LLM execution is circuit-broken."""

    def build(
        self,
        *,
        incident: IncidentDTO,
        prefetch: PrefetchSnapshotDTO | None,
        decision: CircuitBreakerDecision,
    ) -> ZeroLLMReport:
        """Assemble a structured diagnostic report without invoking any LLM."""
        snap = prefetch or incident.prefetch
        neighbors = list(snap.topology_neighbors) if snap else []
        changes = (
            list(snap.config_changes_15m or snap.recent_deploys) if snap else []
        )
        metrics = dict(snap.metrics_summary) if snap else {}
        error_sigs: list[str] = []
        if snap:
            for item in snap.top_error_signals[:10]:
                sig = str(
                    item.get("signature")
                    or item.get("message")
                    or item.get("code")
                    or item
                )
                error_sigs.append(sig)
            for alert in snap.active_alerts[:5]:
                code = str(alert.get("code") or alert.get("title") or "")
                if code and code not in error_sigs:
                    error_sigs.append(code)

        checklist = [
            f"Inspect primary entity health and saturation metrics for {incident.primary_urn}",
        ]
        if changes:
            checklist.append(
                f"Review {len(changes)} recent config/deploy change(s) captured in the 15m window"
            )
        if neighbors:
            checklist.append(
                f"Check 1-hop dependency neighbors: {', '.join(neighbors[:5])}"
            )
        if error_sigs:
            checklist.append(
                f"Correlate top {len(error_sigs)} error signal(s) against active alerts"
            )
        checklist.append(
            "If write remediation is required, run dry-run and obtain HITL approval via STRATUS TNR"
        )

        return ZeroLLMReport(
            incident_id=incident.incident_id,
            workspace_id=str(incident.workspace_id),
            primary_urn=incident.primary_urn,
            severity=incident.severity,
            fingerprint=incident.fingerprint,
            tripped_level=decision.tripped_level,
            reason=decision.reason,
            generated_at=datetime.now(timezone.utc),
            topology_neighbors=neighbors,
            recent_config_changes=changes,
            top_error_signatures=error_sigs,
            metrics_snapshot=metrics,
            deterministic_checklist=checklist,
            llm_calls_made=0,
        )
