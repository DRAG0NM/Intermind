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
import os
import re
import secrets
import time
import unicodedata
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.shared.config import is_production_env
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
    RECONCILIATION_REQUIRED = "reconciliation_required"
    FAILED_CONTRACT = "failed_contract"


class IdempotencyConflictError(ValueError):
    """Raised when an idempotency key is replayed with a mismatched request fingerprint."""


class HITLApprovalRequiredError(PermissionError):
    """Raised when a HITL-protected TNR execution lacks a valid single-use approval token."""


class SelfApprovalForbiddenError(HITLApprovalRequiredError):
    """Raised when a proposer attempts to approve their own TNR proposal (H2-09)."""


class TNRReconciliationNotFoundError(LookupError):
    """Raised when reconciling a TNR idempotency key that does not exist in the workspace ledger."""


class TNRReconciliationConflictError(ValueError):
    """Raised when reconciling a TNR ledger entry that is not in ``reconciliation_required`` state."""


DEFAULT_MAX_LEDGER_ENTRIES = 1024
DEFAULT_LEDGER_TTL_SEC = 3600.0
DEFAULT_MAX_POLL_INTERVAL_SEC = 30.0
DEFAULT_TNR_TIMEOUT_MS = 15000


InvariantOp = Literal["<", "<=", ">", ">=", "==", "!="]
TNRReconciliationResolution = Literal["confirmed_applied", "confirmed_not_applied"]


def resolve_tnr_timeout_ms(timeout_ms: int | float | None = None) -> float:
    """Resolve effective TNR execution timeout in ms (explicit override > INTERMIND_TNR_TIMEOUT_MS > 15000)."""
    if timeout_ms is not None:
        if isinstance(timeout_ms, bool):
            raise ValueError("timeout_ms must be a positive number")
        val = float(timeout_ms)
        if not math.isfinite(val) or val <= 0.0:
            raise ValueError("timeout_ms must be a positive finite number")
        return val
    raw = os.getenv("INTERMIND_TNR_TIMEOUT_MS", "").strip()
    if raw:
        try:
            parsed = float(raw)
            if math.isfinite(parsed) and parsed > 0.0:
                return parsed
        except ValueError:
            pass
    return float(DEFAULT_TNR_TIMEOUT_MS)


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


_ZERO_WIDTH_RE = re.compile(r"[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")


def _normalize_actor_id(actor_id: str) -> str:
    """Normalize actor identities (NFKC, zero-width strip, casefold) for dual-party approval guards (M3-04, v1.35.0)."""
    return _ZERO_WIDTH_RE.sub("", unicodedata.normalize("NFKC", actor_id)).strip().casefold()


_B64URL_RE = re.compile(r"[A-Za-z0-9_-]+")


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    """Strictly decode canonical unpadded RFC 4648 base64url (matches Go RawURLEncoding.Strict)."""
    if not isinstance(encoded, str) or not encoded:
        raise ValueError("empty base64url input")
    if not _B64URL_RE.fullmatch(encoded):
        raise ValueError("invalid base64url character")
    if len(encoded) % 4 == 1:
        raise ValueError("invalid base64url length")
    padding = "=" * (-len(encoded) % 4)
    decoded = base64.urlsafe_b64decode((encoded + padding).encode("ascii"))
    if _b64url_encode(decoded) != encoded:
        raise ValueError("non-canonical base64url trailing bits")
    return decoded


@dataclass
class PendingHITLContract:
    """Server-side immutable pending approval record bound to exact TNR parameters."""

    txn_id: str
    workspace_id: str
    capability: str
    target_version: str
    args_hash: str
    expires_at: int
    proposal_id: str = ""
    incident_id: str = ""
    requested_by: str = ""
    target_urn: str = ""
    approval_id: str | None = None
    approved_by: str | None = None
    consumed: bool = False


class HITLApprovalRegistry:
    """Server-side registry issuing and verifying single-use HMAC-signed HITL tokens."""

    def __init__(
        self,
        *,
        secret: str | None = None,
        max_entries: int = DEFAULT_MAX_LEDGER_ENTRIES,
    ) -> None:
        clean_secret = (secret or "").strip()
        if not clean_secret and is_production_env():
            raise ValueError(
                "HITLApprovalRegistry secret must be explicitly configured when INTERMIND_ENV is production/prod"
            )
        self._secret = clean_secret or secrets.token_hex(32)
        self._max_entries = max(16, int(max_entries))
        self._pending: OrderedDict[tuple[str, str], PendingHITLContract] = OrderedDict()
        self._proposals: OrderedDict[tuple[str, str], tuple[str, str]] = OrderedDict()
        self._issued_tokens: OrderedDict[str, tuple[str, str]] = OrderedDict()
        self._lock = asyncio.Lock()

    def _prune_expired(self, current: float) -> None:
        expired_keys = [
            key
            for key, rec in self._pending.items()
            if rec.expires_at <= int(current) or rec.consumed
        ]
        for key in expired_keys:
            rec = self._pending.pop(key, None)
            if rec is not None:
                if rec.proposal_id:
                    self._proposals.pop((rec.workspace_id, rec.proposal_id), None)
                if rec.approval_id:
                    self._issued_tokens.pop(rec.approval_id, None)
        while len(self._pending) > self._max_entries:
            _, evicted = self._pending.popitem(last=False)
            if evicted.proposal_id:
                self._proposals.pop((evicted.workspace_id, evicted.proposal_id), None)
            if evicted.approval_id:
                self._issued_tokens.pop(evicted.approval_id, None)

    def create_proposal(
        self,
        *,
        workspace_id: str,
        incident_id: str,
        requested_by: str,
        capability: str,
        target_urn: str,
        target_version: str | None = None,
        args_hash: str,
        txn_id: str | None = None,
        proposal_id: str | None = None,
        ttl_seconds: int = 600,
        now: float | None = None,
    ) -> PendingHITLContract:
        """Create an immutable server-side pending TNR proposal bound to proposer identity (H2-09)."""
        clean_actor = requested_by.strip()
        clean_inc = incident_id.strip()
        clean_urn = target_urn.strip()
        if not clean_actor:
            raise ValueError("requested_by is required")
        if not clean_inc:
            raise ValueError("incident_id is required")
        if not clean_urn:
            raise ValueError("target_urn is required")
        effective_txn = (txn_id or "").strip() or f"tnr_{clean_inc}_{secrets.token_hex(4)}"
        effective_prop = (proposal_id or "").strip() or f"prop_{secrets.token_hex(12)}"
        effective_target = (target_version or "").strip() or clean_urn
        return self.register_pending(
            txn_id=effective_txn,
            workspace_id=workspace_id,
            capability=capability,
            target_version=effective_target,
            args_hash=args_hash,
            proposal_id=effective_prop,
            incident_id=clean_inc,
            requested_by=clean_actor,
            target_urn=clean_urn,
            ttl_seconds=ttl_seconds,
            now=now,
        )

    def get_proposal(
        self,
        *,
        workspace_id: str,
        proposal_id: str | None = None,
        txn_id: str | None = None,
    ) -> PendingHITLContract | None:
        """Look up a pending proposal by proposal_id or txn_id within workspace_id."""
        clean_ws = workspace_id.strip()
        if proposal_id and proposal_id.strip():
            key = self._proposals.get((clean_ws, proposal_id.strip()))
            return self._pending.get(key) if key is not None else None
        if txn_id and txn_id.strip():
            return self._pending.get((clean_ws, txn_id.strip()))
        return None

    def register_pending(
        self,
        *,
        txn_id: str,
        workspace_id: str,
        capability: str,
        target_version: str,
        args_hash: str,
        proposal_id: str | None = None,
        incident_id: str = "",
        requested_by: str = "",
        target_urn: str = "",
        ttl_seconds: int = 600,
        now: float | None = None,
    ) -> PendingHITLContract:
        """Register a server-side pending contract awaiting independent human approval."""
        clean_txn = txn_id.strip()
        clean_ws = workspace_id.strip()
        if not clean_txn or not clean_ws:
            raise ValueError("txn_id and workspace_id are required")
        current = time.time() if now is None else now
        self._prune_expired(current)
        effective_prop = (proposal_id or "").strip() or f"prop_{secrets.token_hex(12)}"
        effective_target_urn = target_urn.strip() or target_version.strip()
        record = PendingHITLContract(
            txn_id=clean_txn,
            workspace_id=clean_ws,
            capability=capability.strip(),
            target_version=target_version.strip(),
            args_hash=args_hash.strip(),
            expires_at=int(current) + int(ttl_seconds),
            proposal_id=effective_prop,
            incident_id=incident_id.strip(),
            requested_by=requested_by.strip(),
            target_urn=effective_target_urn,
        )
        key = (clean_ws, clean_txn)
        self._pending[key] = record
        self._pending.move_to_end(key)
        self._proposals[(clean_ws, effective_prop)] = key
        self._proposals.move_to_end((clean_ws, effective_prop))
        return record

    def approve(
        self,
        *,
        txn_id: str = "",
        workspace_id: str,
        approver_id: str,
        capability: str = "",
        target_version: str = "",
        args_hash: str = "",
        proposal_id: str | None = None,
        incident_id: str | None = None,
        ttl_seconds: int = 300,
        now: float | None = None,
    ) -> str:
        """Approve a registered pending proposal and mint a single-use signed HITL token.

        Enforces dual-party separation (H2-09): ``approver_id`` MUST NOT equal
        ``pending.requested_by``.
        """
        clean_ws = workspace_id.strip()
        clean_approver = approver_id.strip()
        if not clean_approver:
            raise ValueError("approver_id is required")

        pending = self.get_proposal(
            workspace_id=clean_ws,
            proposal_id=proposal_id,
            txn_id=txn_id,
        )
        if pending is None:
            ref = proposal_id or txn_id
            raise HITLApprovalRequiredError(
                f"No pending HITL proposal found for '{ref}' in workspace '{clean_ws}'"
            )
        key = (clean_ws, pending.txn_id)
        current = time.time() if now is None else now
        if pending.consumed:
            raise HITLApprovalRequiredError(
                f"HITL contract for txn_id='{pending.txn_id}' has already been consumed"
            )
        if pending.expires_at <= int(current):
            raise HITLApprovalRequiredError(
                f"HITL contract for txn_id='{pending.txn_id}' has expired"
            )
        if incident_id and pending.incident_id and pending.incident_id != incident_id.strip():
            raise HITLApprovalRequiredError(
                f"Proposal '{pending.proposal_id}' is bound to incident '{pending.incident_id}', not '{incident_id.strip()}'"
            )
        if (
            pending.requested_by
            and _normalize_actor_id(pending.requested_by) == _normalize_actor_id(clean_approver)
        ):
            raise SelfApprovalForbiddenError(
                f"IM_TNR_SELF_APPROVAL_FORBIDDEN: actor '{clean_approver}' cannot approve their own TNR proposal"
            )
        if capability.strip() and pending.capability != capability.strip():
            raise HITLApprovalRequiredError(
                "Approval capability does not match server-side pending proposal"
            )
        if target_version.strip() and pending.target_version != target_version.strip():
            raise HITLApprovalRequiredError(
                "Approval target_version does not match server-side pending proposal"
            )
        if args_hash.strip() and pending.args_hash != args_hash.strip():
            raise HITLApprovalRequiredError(
                "Approval args_hash does not match server-side pending proposal"
            )

        approval_id = f"hitl_{secrets.token_hex(12)}"
        exp = min(pending.expires_at, int(current) + int(ttl_seconds))
        pending.approval_id = approval_id
        pending.approved_by = clean_approver
        self._issued_tokens[approval_id] = key
        self._issued_tokens.move_to_end(approval_id)

        payload = {
            "approval_id": approval_id,
            "proposal_id": pending.proposal_id,
            "incident_id": pending.incident_id,
            "txn_id": pending.txn_id,
            "workspace_id": pending.workspace_id,
            "capability": pending.capability,
            "target_urn": pending.target_urn,
            "target_version": pending.target_version,
            "args_hash": pending.args_hash,
            "requested_by": pending.requested_by,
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
        if not isinstance(token, str) or not token or not token.strip():
            raise HITLApprovalRequiredError(
                "Missing required HITL approval token for write execution"
            )
        if token != token.strip():
            raise HITLApprovalRequiredError("Malformed HITL approval token")
        parts = token.split(".")
        if len(parts) != 2:
            raise HITLApprovalRequiredError("Malformed HITL approval token")
        payload_b64, sig_b64 = parts
        if not payload_b64 or not sig_b64:
            raise HITLApprovalRequiredError("Malformed HITL approval token")
        try:
            payload_bytes = _b64url_decode(payload_b64)
            candidate_sig = _b64url_decode(sig_b64)
        except Exception as exc:
            raise HITLApprovalRequiredError("Invalid HITL approval token encoding") from exc
        expected_sig = hmac.new(
            self._secret.encode("utf-8"),
            payload_b64.encode("ascii"),
            hashlib.sha256,
        ).digest()
        if not hmac.compare_digest(expected_sig, candidate_sig):
            raise HITLApprovalRequiredError("Invalid HITL approval token signature")

        try:
            payload = json.loads(payload_bytes.decode("utf-8"))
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
            tok_req_by = str(payload.get("requested_by") or pending.requested_by or "")
            tok_app_by = str(payload.get("approved_by") or pending.approved_by or "")
            if tok_req_by and tok_app_by and _normalize_actor_id(tok_req_by) == _normalize_actor_id(tok_app_by):
                raise SelfApprovalForbiddenError(
                    "IM_TNR_SELF_APPROVAL_FORBIDDEN: proposer cannot approve their own TNR proposal"
                )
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
    observation_window_sec: int = Field(default=180, ge=0)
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
    incident_id: str | None = None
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
    reconciled_by: str | None = None
    reconciled_at: str | None = None
    reconciliation_resolution: TNRReconciliationResolution | None = None
    reconciliation_note: str | None = None


def build_reconciled_tnr_result(
    existing: TNRSagaResult,
    *,
    resolution: TNRReconciliationResolution,
    actor_id: str,
    note: str = "",
    reconciled_at: datetime | None = None,
) -> TNRSagaResult:
    """Build an audited terminal ``TNRSagaResult`` transitioning out of ``RECONCILIATION_REQUIRED`` (H3-07)."""
    clean_actor = actor_id.strip()
    if not clean_actor:
        raise ValueError("actor_id is required for reconciliation")
    if resolution not in ("confirmed_applied", "confirmed_not_applied"):
        raise ValueError(
            f"Invalid reconciliation resolution '{resolution}'; expected 'confirmed_applied' or 'confirmed_not_applied'"
        )
    if existing.state != TNRState.RECONCILIATION_REQUIRED:
        raise TNRReconciliationConflictError(
            f"TNR ledger entry '{existing.idempotency_key}' is in state '{existing.state.value}', "
            f"not '{TNRState.RECONCILIATION_REQUIRED.value}'"
        )

    clean_note = (note or "").strip()
    ts = reconciled_at or datetime.now(timezone.utc)
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    reconciled_at_iso = ts.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")

    if resolution == "confirmed_applied":
        target_state = TNRState.SUCCEEDED
        reason = (
            f"Admin '{clean_actor}' reconciled execution as confirmed_applied"
            + (f": {clean_note}" if clean_note else ".")
        )
        rollback_triggered = False
    else:
        target_state = TNRState.ROLLED_BACK
        reason = (
            f"Admin '{clean_actor}' reconciled execution as confirmed_not_applied "
            "(no rollback executed; saga closed)"
            + (f": {clean_note}" if clean_note else ".")
        )
        rollback_triggered = False

    steps = list(existing.steps)
    steps.append(
        TNRSagaStep(
            phase="operator_reconciliation",
            status="ok",
            detail=(
                f"resolution={resolution} actor={clean_actor} at={reconciled_at_iso}"
                + (f" note={clean_note}" if clean_note else "")
            ),
        )
    )
    return existing.model_copy(
        update={
            "state": target_state,
            "escalated_to_human": False,
            "rollback_triggered": rollback_triggered,
            "error_code": None,
            "reason": reason,
            "steps": steps,
            "reconciled_by": clean_actor,
            "reconciled_at": reconciled_at_iso,
            "reconciliation_resolution": resolution,
            "reconciliation_note": clean_note,
        }
    )


@dataclass
class _IdempotencyRecord:
    fingerprint: str
    result: TNRSagaResult
    created_at: float


class TNRLedgerStore:
    """In-memory bounded TNR idempotency ledger supporting operational reconciliation (H3-07)."""

    def __init__(
        self,
        *,
        max_entries: int = DEFAULT_MAX_LEDGER_ENTRIES,
        ttl_sec: float = DEFAULT_LEDGER_TTL_SEC,
    ) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be >= 1")
        if ttl_sec <= 0.0:
            raise ValueError("ttl_sec must be > 0.0")
        self._max_entries = int(max_entries)
        self._ttl_sec = float(ttl_sec)
        self._entries: OrderedDict[tuple[str, str], _IdempotencyRecord] = OrderedDict()

    @property
    def entries(self) -> OrderedDict[tuple[str, str], _IdempotencyRecord]:
        return self._entries

    def evict(self, now: float | None = None) -> None:
        current = time.monotonic() if now is None else now
        expired = [
            key
            for key, rec in self._entries.items()
            if (current - rec.created_at) > self._ttl_sec
        ]
        for key in expired:
            self._entries.pop(key, None)
        while len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)

    def store_entry(
        self,
        workspace_id: str | UUID,
        idempotency_key: str,
        fingerprint: str,
        result: TNRSagaResult,
    ) -> None:
        key = (str(workspace_id).strip(), idempotency_key.strip())
        now = time.monotonic()
        self._entries[key] = _IdempotencyRecord(
            fingerprint=fingerprint,
            result=result,
            created_at=now,
        )
        self._entries.move_to_end(key)
        self.evict(now)

    def get_entry(
        self,
        workspace_id: str | UUID,
        idempotency_key: str,
    ) -> _IdempotencyRecord | None:
        self.evict()
        key = (str(workspace_id).strip(), idempotency_key.strip())
        return self._entries.get(key)

    async def reconcile_execution(
        self,
        workspace_id: str | UUID,
        idempotency_key: str,
        *,
        resolution: TNRReconciliationResolution,
        actor_id: str,
        note: str = "",
    ) -> TNRSagaResult:
        """Transition a ``RECONCILIATION_REQUIRED`` ledger entry to a terminal audited state (H3-07)."""
        clean_ws = str(workspace_id).strip()
        clean_key = idempotency_key.strip()
        if not clean_key:
            raise ValueError("idempotency_key must not be empty")
        self.evict()
        key = (clean_ws, clean_key)
        record = self._entries.get(key)
        if record is None:
            raise TNRReconciliationNotFoundError(
                f"TNR ledger entry '{clean_key}' not found in workspace '{clean_ws}'"
            )
        reconciled = build_reconciled_tnr_result(
            record.result,
            resolution=resolution,
            actor_id=actor_id,
            note=note,
        )
        self.store_entry(clean_ws, clean_key, record.fingerprint, reconciled)
        return reconciled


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
        ledger_store: TNRLedgerStore | None = None,
        pg_ledger_store: Any | None = None,
        timeout_ms: int | float | None = None,
        observation_samples: int = 1,
        poll_interval_sec: float = 0.0,
        max_poll_interval_sec: float = DEFAULT_MAX_POLL_INTERVAL_SEC,
        sleep_fn: SleepFn | None = None,
        max_ledger_entries: int = DEFAULT_MAX_LEDGER_ENTRIES,
        ledger_ttl_sec: float = DEFAULT_LEDGER_TTL_SEC,
    ) -> None:
        if observation_samples < 1:
            raise ValueError("observation_samples must be >= 1")
        if poll_interval_sec < 0.0:
            raise ValueError("poll_interval_sec must be >= 0.0")
        if max_poll_interval_sec < 0.0:
            raise ValueError("max_poll_interval_sec must be >= 0.0")
        if max_ledger_entries < 1:
            raise ValueError("max_ledger_entries must be >= 1")
        if ledger_ttl_sec <= 0.0:
            raise ValueError("ledger_ttl_sec must be > 0.0")
        self._hitl_registry = hitl_registry or HITLApprovalRegistry()
        self._ledger_store = ledger_store or TNRLedgerStore(
            max_entries=int(max_ledger_entries),
            ttl_sec=float(ledger_ttl_sec),
        )
        self._pg_ledger_store = pg_ledger_store
        self._timeout_ms: float = resolve_tnr_timeout_ms(timeout_ms)
        self._observation_samples = observation_samples
        self._poll_interval_sec = poll_interval_sec
        self._max_poll_interval_sec = max_poll_interval_sec
        self._sleep_fn: SleepFn = sleep_fn or asyncio.sleep
        self._max_ledger_entries = int(max_ledger_entries)
        self._ledger_ttl_sec = float(ledger_ttl_sec)
        self._ledger: OrderedDict[tuple[str, str], _IdempotencyRecord] = self._ledger_store.entries
        self._key_locks: OrderedDict[tuple[str, str], asyncio.Lock] = OrderedDict()

    @property
    def hitl_registry(self) -> HITLApprovalRegistry:
        return self._hitl_registry

    @property
    def ledger_store(self) -> TNRLedgerStore:
        return self._ledger_store

    @property
    def pg_ledger_store(self) -> Any | None:
        return self._pg_ledger_store

    @property
    def timeout_ms(self) -> float:
        return self._timeout_ms

    def set_pg_ledger_store(self, store: Any | None) -> None:
        """Attach or detach a PostgreSQL-backed TNR ledger/proposal store."""
        self._pg_ledger_store = store

    async def reconcile_execution(
        self,
        workspace_id: str | UUID,
        idempotency_key: str,
        *,
        resolution: TNRReconciliationResolution,
        actor_id: str,
        note: str = "",
    ) -> TNRSagaResult:
        """Reconcile a stuck ``RECONCILIATION_REQUIRED`` execution via PG or in-memory ledger (H3-07)."""
        clean_ws = str(workspace_id).strip()
        clean_key = idempotency_key.strip()
        ledger_key = (clean_ws, clean_key)
        async with self._get_key_lock(ledger_key):
            if self._pg_ledger_store is not None:
                reconciled = await self._pg_ledger_store.reconcile_execution(
                    clean_ws,
                    clean_key,
                    resolution=resolution,
                    actor_id=actor_id,
                    note=note,
                )
                existing_mem = self._ledger_store.get_entry(clean_ws, clean_key)
                if existing_mem is not None:
                    self._ledger_store.store_entry(
                        clean_ws, clean_key, existing_mem.fingerprint, reconciled
                    )
                return reconciled
            return await self._ledger_store.reconcile_execution(
                clean_ws,
                clean_key,
                resolution=resolution,
                actor_id=actor_id,
                note=note,
            )

    async def _persist_ledger_result(
        self,
        ledger_key: tuple[str, str],
        fingerprint: str,
        result: TNRSagaResult,
        *,
        has_pg_claim: bool = False,
        pg_lease_epoch: int | None = None,
    ) -> None:
        self._store_ledger(ledger_key, fingerprint, result)
        if has_pg_claim and self._pg_ledger_store is not None:
            await self._pg_ledger_store.complete_entry(
                workspace_id=ledger_key[0],
                idempotency_key=ledger_key[1],
                result=result,
                lease_epoch=1 if pg_lease_epoch is None else pg_lease_epoch,
            )

    def _evict_ledger(self, now: float | None = None) -> None:
        self._ledger_store.evict(now)

    def _store_ledger(self, key: tuple[str, str], fingerprint: str, result: TNRSagaResult) -> None:
        self._ledger_store.store_entry(key[0], key[1], fingerprint, result)

    def _prune_key_locks(self) -> None:
        if len(self._key_locks) <= self._max_ledger_entries:
            return
        for key in list(self._key_locks.keys()):
            if len(self._key_locks) <= self._max_ledger_entries:
                break
            lock = self._key_locks.get(key)
            if lock is not None and not lock.locked():
                self._key_locks.pop(key, None)

    def _get_key_lock(self, key: tuple[str, str]) -> asyncio.Lock:
        lock = self._key_locks.get(key)
        if lock is None:
            lock = asyncio.Lock()
            self._key_locks[key] = lock
        else:
            self._key_locks.move_to_end(key)
        self._prune_key_locks()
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
        timeout_ms: int | float | None = None,
        incident_id: str | None = None,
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
            timeout_ms=timeout_ms,
            incident_id=incident_id,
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
        timeout_ms: int | float | None = None,
        incident_id: str | None = None,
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
            self._evict_ledger()
            pg_claimed = False
            pg_lease_epoch: int | None = None
            execution_started = False

            if not dry_run_only:
                if self._pg_ledger_store is not None:
                    claim = await self._pg_ledger_store.claim_or_load(
                        workspace_id=clean_ws,
                        idempotency_key=clean_key,
                        request_fingerprint=fingerprint,
                        txn_id=txn_id,
                        simulated=simulated,
                        allow_reconcile_retry=allow_reconcile_retry,
                        capability=contract.capability,
                        target_version=clean_target,
                        incident_id=incident_id,
                    )
                    if not claim.acquired:
                        if getattr(claim, "reconciliation_required", False):
                            if claim.existing_result is not None:
                                self._store_ledger(
                                    ledger_key,
                                    claim.existing_fingerprint,
                                    claim.existing_result,
                                )
                                return claim.existing_result
                            reconcile_result = TNRSagaResult(
                                txn_id=claim.txn_id or txn_id,
                                workspace_id=clean_ws,
                                incident_id=incident_id,
                                capability=contract.capability,
                                idempotency_key=clean_key,
                                target_version=clean_target,
                                state=TNRState.RECONCILIATION_REQUIRED,
                                escalated_to_human=True,
                                rollback_triggered=False,
                                error_code=ErrorCode.TNR_COMPENSATION_FAILED,
                                reason=(
                                    f"TNR ledger entry '{clean_key}' requires operator reconciliation "
                                    "(prior worker lease expired after execution started; refusing duplicate mutation)."
                                ),
                                steps=[
                                    TNRSagaStep(
                                        phase="at_most_once_guard",
                                        status="failed",
                                        detail="refused duplicate external mutation after post-execution lease expiry",
                                    )
                                ],
                                simulated=simulated,
                            )
                            self._store_ledger(
                                ledger_key,
                                claim.existing_fingerprint,
                                reconcile_result,
                            )
                            return reconcile_result
                        if claim.existing_result is None:
                            raise RuntimeError(
                                f"TNR ledger entry '{clean_key}' exists without a completed result"
                            )
                        self._store_ledger(
                            ledger_key,
                            claim.existing_fingerprint,
                            claim.existing_result,
                        )
                        return claim.existing_result.model_copy(
                            update={"idempotent_replay": True}
                        )
                    pg_claimed = True
                    pg_lease_epoch = getattr(claim, "lease_epoch", 1)
                    if (
                        claim.reconcile_retry
                        and claim.existing_result is not None
                        and claim.existing_result.snapshot_id
                    ):
                        reconcile_steps = list(claim.existing_result.steps)
                        reconcile_steps.append(
                            TNRSagaStep(
                                phase="reconcile_retry",
                                status="ok",
                                detail=f"Retrying compensation for snapshot {claim.existing_result.snapshot_id}",
                            )
                        )
                        return await self._compensate(
                            ledger_key=ledger_key,
                            fingerprint=fingerprint,
                            txn_id=claim.existing_result.txn_id,
                            workspace_id=clean_ws,
                            contract=contract,
                            idempotency_key=clean_key,
                            target_version=clean_target,
                            snapshot_id=claim.existing_result.snapshot_id,
                            invariant_results=claim.existing_result.invariant_results,
                            steps=reconcile_steps,
                            rollback_fn=rollback_fn,
                            trigger_reason="Reconciliation retry after COMPENSATION_FAILED",
                            approved_by=claim.existing_result.approved_by,
                            simulated=simulated,
                            has_pg_claim=True,
                            pg_lease_epoch=pg_lease_epoch,
                        )
                else:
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
                                has_pg_claim=False,
                            )
                        return existing.result.model_copy(update={"idempotent_replay": True})

            steps: list[TNRSagaStep] = []
            approved_by: str | None = None
            effective_simulated = bool(simulated)

            try:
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

                dry_simulated = effective_simulated
                if isinstance(dry_res, dict) and isinstance(dry_res.get("simulated"), bool):
                    dry_simulated = dry_simulated or dry_res["simulated"]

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
                        simulated=dry_simulated,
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

                if pg_claimed and self._pg_ledger_store is not None:
                    mark_fn = getattr(self._pg_ledger_store, "mark_execution_started", None)
                    if callable(mark_fn):
                        await mark_fn(
                            workspace_id=clean_ws,
                            idempotency_key=clean_key,
                            owner_instance=getattr(self._pg_ledger_store, "owner_instance", ""),
                            lease_epoch=1 if pg_lease_epoch is None else pg_lease_epoch,
                        )

                execution_started = True
            finally:
                if pg_claimed and not execution_started and self._pg_ledger_store is not None:
                    await self._pg_ledger_store.release_unexecuted_claim(
                        workspace_id=clean_ws,
                        idempotency_key=clean_key,
                        lease_epoch=pg_lease_epoch,
                    )

            # 3. Execute idempotent mutation (bounded by configurable timeout_ms).
            effective_exec_timeout_sec = (
                resolve_tnr_timeout_ms(timeout_ms) / 1000.0
                if timeout_ms is not None
                else self._timeout_ms / 1000.0
            )
            try:
                exec_res = await asyncio.wait_for(
                    execute_fn(clean_key, clean_target),
                    timeout=effective_exec_timeout_sec,
                )
                if isinstance(exec_res, dict) and isinstance(exec_res.get("simulated"), bool):
                    effective_simulated = effective_simulated or exec_res["simulated"]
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
                err_detail = (
                    f"execute timed out after {int(round(effective_exec_timeout_sec * 1000.0))}ms"
                    if isinstance(exc, TimeoutError)
                    else str(exc)
                )
                steps.append(TNRSagaStep(phase="execute", status="failed", detail=err_detail))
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
                    trigger_reason=f"Execution failed: {err_detail}",
                    approved_by=approved_by,
                    simulated=effective_simulated,
                    has_pg_claim=pg_claimed,
                    pg_lease_epoch=pg_lease_epoch,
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
                        if self._poll_interval_sec > 0.0:
                            wait_sec = min(self._poll_interval_sec, self._max_poll_interval_sec)
                        elif contract.observation_window_sec > 0:
                            derived = float(contract.observation_window_sec) / max(
                                1, self._observation_samples
                            )
                            wait_sec = min(derived, self._max_poll_interval_sec)
                        else:
                            wait_sec = 0.0
                        if wait_sec > 0.0:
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
                    simulated=effective_simulated,
                    has_pg_claim=pg_claimed,
                    pg_lease_epoch=pg_lease_epoch,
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
                    incident_id=incident_id,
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
                    simulated=effective_simulated,
                )
                await self._persist_ledger_result(
                    ledger_key,
                    fingerprint,
                    result,
                    has_pg_claim=pg_claimed,
                    pg_lease_epoch=pg_lease_epoch,
                )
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
                simulated=effective_simulated,
                has_pg_claim=pg_claimed,
                pg_lease_epoch=pg_lease_epoch,
                incident_id=incident_id,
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
        has_pg_claim: bool = False,
        pg_lease_epoch: int | None = None,
        incident_id: str | None = None,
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
                incident_id=incident_id,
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
        except BaseException as rb_exc:
            steps.append(
                TNRSagaStep(
                    phase="auto_rollback",
                    status="failed",
                    detail=f"rollback failed ({type(rb_exc).__name__}): {rb_exc}",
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
                incident_id=incident_id,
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
                reason=f"{trigger_reason}; rollback failed ({type(rb_exc).__name__}: {rb_exc}); escalated to human.",
                simulated=simulated,
            )
            await self._persist_ledger_result(
                ledger_key,
                fingerprint,
                result,
                has_pg_claim=has_pg_claim,
                pg_lease_epoch=pg_lease_epoch,
            )
            if isinstance(rb_exc, asyncio.CancelledError):
                raise
            return result

        await self._persist_ledger_result(
            ledger_key,
            fingerprint,
            result,
            has_pg_claim=has_pg_claim,
            pg_lease_epoch=pg_lease_epoch,
        )
        return result
