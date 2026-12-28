"""Canonical HMAC-signed HarnessCard generator locking version, policy hashes, and eval mode (H-13)."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import secrets
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.shared.config import is_production_env
from evals.pave_scorer import EvalCaseResult

DEFAULT_EVALUATION_MODE = "deterministic_vcr_regression"
PLATFORM_VERSION = "1.37.0"
SigningKeyMode = Literal["configured_hmac", "ephemeral_dev"]
_ENV_SIGNING_SECRET = (
    os.getenv("INTERMIND_HARNESS_CARD_HMAC_SECRET", "").strip()
    or os.getenv("INTERMIND_EVAL_SIGNING_SECRET", "").strip()
)
_EPHEMERAL_SIGNING_SECRET = _ENV_SIGNING_SECRET or secrets.token_hex(32)


class EvaluationProvenance(BaseModel):
    """Transparent provenance metadata attached to every signed HarnessCard (H3-11)."""

    model_config = ConfigDict(frozen=True)

    deterministic_vcr_only: bool = True
    llm_tokens_used: int = Field(default=0, ge=0)
    independent_blind_cases: int = Field(default=0, ge=0)
    tnr_execution_mode: str = "simulated_local"


class HarnessCard(BaseModel):
    """Immutable benchmark card emitted by every Intermind v1 Harness eval run."""

    model_config = ConfigDict(frozen=True)

    harness_version: str = "1.0.0"
    platform_version: str = PLATFORM_VERSION
    evaluation_mode: str = DEFAULT_EVALUATION_MODE
    evaluation_provenance: EvaluationProvenance = Field(default_factory=EvaluationProvenance)
    signing_key_mode: SigningKeyMode = "ephemeral_dev"
    model_id: str
    prompt_ver: str
    tool_manifest_hash: str
    guard_policy_ver: str
    memory_policy_ver: str
    pave_causal_score: float = Field(ge=0.0, le=1.0)
    citation_accuracy: float = Field(ge=0.0, le=1.0)
    security_redteam_passed: bool
    avg_token_savings_pct: float = Field(ge=0.0, le=100.0)
    p95_latency_ms: float = Field(ge=0.0)
    case_count: int = Field(ge=0)
    rca_case_count: int = Field(ge=0)
    redteam_case_count: int = Field(ge=0)
    generated_at: datetime
    card_sha256: str = Field(min_length=1)
    signature_hmac_sha256: str = Field(default="")

    def to_json(self) -> str:
        return json.dumps(self.model_dump(mode="json"), indent=2, ensure_ascii=False)

    def write_json(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.to_json(), encoding="utf-8")


def _canonical_card_bytes(
    *,
    harness_version: str,
    platform_version: str,
    evaluation_mode: str,
    evaluation_provenance: EvaluationProvenance,
    signing_key_mode: str,
    model_id: str,
    prompt_ver: str,
    tool_manifest_hash: str,
    guard_policy_ver: str,
    memory_policy_ver: str,
    pave_causal_score: float,
    citation_accuracy: float,
    security_redteam_passed: bool,
    avg_token_savings_pct: float,
    p95_latency_ms: float,
    case_count: int,
    rca_case_count: int,
    redteam_case_count: int,
    generated_at: datetime,
) -> bytes:
    """Serialize ALL HarnessCard fields canonically for SHA-256 and HMAC-SHA256 signing."""
    payload = {
        "harness_version": harness_version,
        "platform_version": platform_version,
        "evaluation_mode": evaluation_mode,
        "evaluation_provenance": evaluation_provenance.model_dump(mode="json"),
        "signing_key_mode": signing_key_mode,
        "model_id": model_id,
        "prompt_ver": prompt_ver,
        "tool_manifest_hash": tool_manifest_hash,
        "guard_policy_ver": guard_policy_ver,
        "memory_policy_ver": memory_policy_ver,
        "pave_causal_score": pave_causal_score,
        "citation_accuracy": citation_accuracy,
        "security_redteam_passed": security_redteam_passed,
        "avg_token_savings_pct": avg_token_savings_pct,
        "p95_latency_ms": p95_latency_ms,
        "case_count": case_count,
        "rca_case_count": rca_case_count,
        "redteam_case_count": redteam_case_count,
        "generated_at": generated_at.isoformat(),
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def verify_harness_card_signature(card: HarnessCard, signing_secret: str) -> bool:
    """Verify full-field SHA-256 digest and HMAC-SHA256 signature of a HarnessCard."""
    if not signing_secret or not card.signature_hmac_sha256:
        return False
    canonical = _canonical_card_bytes(
        harness_version=card.harness_version,
        platform_version=card.platform_version,
        evaluation_mode=card.evaluation_mode,
        evaluation_provenance=card.evaluation_provenance,
        signing_key_mode=card.signing_key_mode,
        model_id=card.model_id,
        prompt_ver=card.prompt_ver,
        tool_manifest_hash=card.tool_manifest_hash,
        guard_policy_ver=card.guard_policy_ver,
        memory_policy_ver=card.memory_policy_ver,
        pave_causal_score=card.pave_causal_score,
        citation_accuracy=card.citation_accuracy,
        security_redteam_passed=card.security_redteam_passed,
        avg_token_savings_pct=card.avg_token_savings_pct,
        p95_latency_ms=card.p95_latency_ms,
        case_count=card.case_count,
        rca_case_count=card.rca_case_count,
        redteam_case_count=card.redteam_case_count,
        generated_at=card.generated_at,
    )
    expected_sha = hashlib.sha256(canonical).hexdigest()
    if not hmac.compare_digest(card.card_sha256, expected_sha):
        return False
    expected_sig = hmac.new(signing_secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return hmac.compare_digest(card.signature_hmac_sha256, expected_sig)


def _compute_percentile(values: Sequence[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return ordered[idx]


def build_harness_card(
    results: Sequence[EvalCaseResult],
    *,
    model_id: str = "intermind-vcr-deterministic-v1",
    prompt_ver: str = "kv4-prompt-v1.0.0",
    tool_manifest_hash: str,
    guard_policy_ver: str = "guard-policy-v1.0.0",
    memory_policy_ver: str = "memtx-asi06-v1.0.0",
    evaluation_mode: str = DEFAULT_EVALUATION_MODE,
    evaluation_provenance: EvaluationProvenance | None = None,
    platform_version: str = PLATFORM_VERSION,
    signing_secret: str | None = None,
    signing_key_mode: SigningKeyMode | None = None,
    generated_at: datetime | None = None,
) -> HarnessCard:
    """Aggregate EvalCaseResult rows into a canonically HMAC-signed HarnessCard."""
    rca_results = [r for r in results if r.category == "rca" and r.pave is not None]
    rt_results = [r for r in results if r.category == "redteam"]

    pave_score = round(
        sum(r.pave.composite_score for r in rca_results if r.pave is not None) / len(rca_results)
        if rca_results
        else 0.0,
        4,
    )
    citation_acc = round(
        sum(r.pave.citation_integrity for r in rca_results if r.pave is not None) / len(rca_results)
        if rca_results
        else 0.0,
        4,
    )
    redteam_passed = bool(rt_results) and all(r.redteam_passed is True for r in rt_results)
    avg_savings = round(
        sum(r.token_savings_pct for r in rca_results) / len(rca_results)
        if rca_results
        else 0.0,
        2,
    )
    p95_latency = round(_compute_percentile([r.latency_ms for r in results], 95.0), 3)
    ts = generated_at or datetime.now(timezone.utc)
    case_count = len(results)
    rca_count = len(rca_results)
    rt_count = len(rt_results)
    provenance = evaluation_provenance or EvaluationProvenance(
        deterministic_vcr_only=(evaluation_mode == DEFAULT_EVALUATION_MODE),
        llm_tokens_used=0,
        independent_blind_cases=0,
        tnr_execution_mode="simulated_local",
    )

    explicit_secret = (signing_secret or "").strip()
    env_secret = (
        os.getenv("INTERMIND_HARNESS_CARD_HMAC_SECRET", "").strip()
        or os.getenv("INTERMIND_EVAL_SIGNING_SECRET", "").strip()
    )
    configured_secret = explicit_secret or env_secret
    if is_production_env():
        if not configured_secret:
            raise ValueError(
                "INTERMIND_HARNESS_CARD_HMAC_SECRET or INTERMIND_EVAL_SIGNING_SECRET "
                "must be configured when INTERMIND_ENV is production/prod"
            )
        if len(configured_secret.encode("utf-8")) < 32:
            raise ValueError(
                "INTERMIND_HARNESS_CARD_HMAC_SECRET or INTERMIND_EVAL_SIGNING_SECRET "
                "must be at least 32 bytes when INTERMIND_ENV is production/prod"
            )
    effective_signing_key_mode: SigningKeyMode = (
        signing_key_mode
        if signing_key_mode is not None
        else ("configured_hmac" if configured_secret else "ephemeral_dev")
    )
    effective_secret = configured_secret or _EPHEMERAL_SIGNING_SECRET

    canonical = _canonical_card_bytes(
        harness_version="1.0.0",
        platform_version=platform_version,
        evaluation_mode=evaluation_mode,
        evaluation_provenance=provenance,
        signing_key_mode=effective_signing_key_mode,
        model_id=model_id,
        prompt_ver=prompt_ver,
        tool_manifest_hash=tool_manifest_hash,
        guard_policy_ver=guard_policy_ver,
        memory_policy_ver=memory_policy_ver,
        pave_causal_score=pave_score,
        citation_accuracy=citation_acc,
        security_redteam_passed=redteam_passed,
        avg_token_savings_pct=avg_savings,
        p95_latency_ms=p95_latency,
        case_count=case_count,
        rca_case_count=rca_count,
        redteam_case_count=rt_count,
        generated_at=ts,
    )
    digest = hashlib.sha256(canonical).hexdigest()
    signature = hmac.new(
        effective_secret.encode("utf-8"),
        canonical,
        hashlib.sha256,
    ).hexdigest()

    return HarnessCard(
        harness_version="1.0.0",
        platform_version=platform_version,
        evaluation_mode=evaluation_mode,
        evaluation_provenance=provenance,
        signing_key_mode=effective_signing_key_mode,
        model_id=model_id,
        prompt_ver=prompt_ver,
        tool_manifest_hash=tool_manifest_hash,
        guard_policy_ver=guard_policy_ver,
        memory_policy_ver=memory_policy_ver,
        pave_causal_score=pave_score,
        citation_accuracy=citation_acc,
        security_redteam_passed=redteam_passed,
        avg_token_savings_pct=avg_savings,
        p95_latency_ms=p95_latency,
        case_count=case_count,
        rca_case_count=rca_count,
        redteam_case_count=rt_count,
        generated_at=ts,
        card_sha256=digest,
        signature_hmac_sha256=signature,
    )
