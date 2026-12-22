"""DTOs for bidirectional ChatOps interactive cards and signed callbacks."""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class ChatOpsProvider(StrEnum):
    """Supported bidirectional ChatOps providers."""

    FEISHU = "feishu"
    WECOM = "wecom"
    DINGTALK = "dingtalk"
    SLACK = "slack"


class ChatOpsAction(StrEnum):
    """Interactive actions supported on Intermind incident approval cards."""

    ACK = "ack"
    APPROVE_TNR = "approve_tnr"
    REJECT_TNR = "reject_tnr"
    VERIFY_MEMORY = "verify_memory"


DEFAULT_CARD_ACTIONS: tuple[ChatOpsAction, ...] = (
    ChatOpsAction.ACK,
    ChatOpsAction.APPROVE_TNR,
    ChatOpsAction.REJECT_TNR,
    ChatOpsAction.VERIFY_MEMORY,
)


class ChatOpsCardDTO(BaseModel):
    """Provider-agnostic interactive approval card payload."""

    model_config = ConfigDict(frozen=True, populate_by_name=True)

    incident_id: str = Field(alias="incidentId", min_length=1)
    title: str = Field(min_length=1)
    severity: Literal["p0", "p1", "p2", "p3", "info"] = "p1"
    status: str = "open"
    causal_summary: str = Field(alias="causalSummary", min_length=1)
    dual_provenance_refs: list[str] = Field(
        default_factory=list,
        alias="dualProvenanceRefs",
    )
    tnr_contract_summary: str = Field(default="", alias="tnrContractSummary")
    txn_id: str | None = Field(default=None, alias="txnId")
    capability: str = "k8s.rollout_rollback"
    target_version: str | None = Field(default=None, alias="targetVersion")
    idempotency_key: str | None = Field(default=None, alias="idempotencyKey")
    callback_url: str | None = Field(default=None, alias="callbackUrl")
    actions: list[ChatOpsAction] = Field(
        default_factory=lambda: list(DEFAULT_CARD_ACTIONS)
    )
    confirmation_note: str | None = Field(default=None, alias="confirmationNote")


class ChatOpsCallbackDTO(BaseModel):
    """Normalized signed callback payload emitted by a ChatOps provider action."""

    model_config = ConfigDict(frozen=True, populate_by_name=True)

    incident_id: str = Field(alias="incidentId", min_length=1)
    action: ChatOpsAction
    actor: str = Field(default="oncall-operator", min_length=1)
    txn_id: str | None = Field(default=None, alias="txnId")
    capability: str = "k8s.rollout_rollback"
    target_version: str | None = Field(default=None, alias="targetVersion")
    idempotency_key: str | None = Field(default=None, alias="idempotencyKey")
    comment: str = ""
    dry_run: bool = Field(default=False, alias="dryRun")
    simulate_degradation: bool = Field(default=False, alias="simulateDegradation")
    simulate_rollback_failure: bool = Field(
        default=False,
        alias="simulateRollbackFailure",
    )
    metadata: dict[str, Any] = Field(default_factory=dict)
