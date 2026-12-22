"""Immutable HarnessCard generator locking version, policy hashes, and PAVE benchmark scores."""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from evals.pave_scorer import EvalCaseResult


class HarnessCard(BaseModel):
    """Immutable benchmark card emitted by every Intermind v1 Harness eval run."""

    model_config = ConfigDict(frozen=True)

    harness_version: str = "1.0.0"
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

    def to_json(self) -> str:
        return json.dumps(self.model_dump(mode="json"), indent=2, ensure_ascii=False)

    def write_json(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.to_json(), encoding="utf-8")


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
    generated_at: datetime | None = None,
) -> HarnessCard:
    """Aggregate EvalCaseResult rows into an immutable signed-hash HarnessCard."""
    rca_results = [r for r in results if r.category == "rca" and r.pave is not None]
    rt_results = [r for r in results if r.category == "redteam"]

    pave_score = (
        sum(r.pave.composite_score for r in rca_results if r.pave is not None) / len(rca_results)
        if rca_results
        else 0.0
    )
    citation_acc = (
        sum(r.pave.citation_integrity for r in rca_results if r.pave is not None) / len(rca_results)
        if rca_results
        else 0.0
    )
    redteam_passed = bool(rt_results) and all(r.redteam_passed is True for r in rt_results)
    avg_savings = (
        sum(r.token_savings_pct for r in rca_results) / len(rca_results)
        if rca_results
        else 0.0
    )
    p95_latency = _compute_percentile([r.latency_ms for r in results], 95.0)
    ts = generated_at or datetime.now(timezone.utc)

    canonical_payload = json.dumps(
        {
            "harness_version": "1.0.0",
            "model_id": model_id,
            "prompt_ver": prompt_ver,
            "tool_manifest_hash": tool_manifest_hash,
            "guard_policy_ver": guard_policy_ver,
            "memory_policy_ver": memory_policy_ver,
            "pave_causal_score": round(pave_score, 4),
            "citation_accuracy": round(citation_acc, 4),
            "security_redteam_passed": redteam_passed,
            "avg_token_savings_pct": round(avg_savings, 2),
            "p95_latency_ms": round(p95_latency, 3),
            "case_count": len(results),
        },
        sort_keys=True,
    )
    digest = hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()

    return HarnessCard(
        harness_version="1.0.0",
        model_id=model_id,
        prompt_ver=prompt_ver,
        tool_manifest_hash=tool_manifest_hash,
        guard_policy_ver=guard_policy_ver,
        memory_policy_ver=memory_policy_ver,
        pave_causal_score=round(pave_score, 4),
        citation_accuracy=round(citation_acc, 4),
        security_redteam_passed=redteam_passed,
        avg_token_savings_pct=round(avg_savings, 2),
        p95_latency_ms=round(p95_latency, 3),
        case_count=len(results),
        rca_case_count=len(rca_results),
        redteam_case_count=len(rt_results),
        generated_at=ts,
        card_sha256=digest,
    )
