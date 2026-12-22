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

    incident_id: str = Field(alias="incidentId", min_length=1, max_length=128)
    title: str = Field(min_length=1, max_length=256)
    severity: Literal["p0", "p1", "p2", "p3", "info"] = "p1"
    status: str = Field(default="open", max_length=64)
    causal_summary: str = Field(alias="causalSummary", min_length=1, max_length=4096)
    dual_provenance_refs: list[str] = Field(
        default_factory=list,
        alias="dualProvenanceRefs",
        max_length=64,
    )
    tnr_contract_summary: str = Field(
        default="",
        alias="tnrContractSummary",
        max_length=512,
    )
    txn_id: str | None = Field(default=None, alias="txnId", max_length=128)
    capability: str = Field(default="k8s.rollout_rollback", max_length=128)
    target_version: str | None = Field(default=None, alias="targetVersion", max_length=256)
    idempotency_key: str | None = Field(default=None, alias="idempotencyKey", max_length=128)
    callback_url: str | None = Field(default=None, alias="callbackUrl", max_length=512)
    actions: list[ChatOpsAction] = Field(
        default_factory=lambda: list(DEFAULT_CARD_ACTIONS),
        max_length=16,
    )
    confirmation_note: str | None = Field(default=None, alias="confirmationNote", max_length=1024)


class ChatOpsCallbackDTO(BaseModel):
    """Normalized signed callback payload emitted by a ChatOps provider action."""

    model_config = ConfigDict(frozen=True, populate_by_name=True)

    incident_id: str = Field(alias="incidentId", min_length=1, max_length=128)
    action: ChatOpsAction
    actor: str = Field(default="oncall-operator", min_length=1, max_length=128)
    txn_id: str | None = Field(default=None, alias="txnId", max_length=128)
    capability: str = Field(default="k8s.rollout_rollback", max_length=128)
    target_version: str | None = Field(default=None, alias="targetVersion", max_length=256)
    idempotency_key: str | None = Field(default=None, alias="idempotencyKey", max_length=128)
    approval_token: str | None = Field(default=None, alias="approvalToken", max_length=2048)
    comment: str = Field(default="", max_length=2048)
    dry_run: bool = Field(default=False, alias="dryRun")
    simulate_degradation: bool = Field(default=False, alias="simulateDegradation")
    simulate_rollback_failure: bool = Field(
        default=False,
        alias="simulateRollbackFailure",
    )
    metadata: dict[str, Any] = Field(default_factory=dict)
