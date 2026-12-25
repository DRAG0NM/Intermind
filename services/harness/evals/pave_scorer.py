"""OpenRCA 2.0 (PAVE) step-wise causal path scorer.

Metrics computed per RCA scenario:
- ``causal_edge_f1``: Precision/Recall/F1 over directed causal edges ``(from_urn, to_urn, relation)``.
- ``false_edge_penalty``: Penalty for spurious or unverified edges.
- ``refutation_accuracy``: Accuracy of refuting expected decoy/noise hypotheses.
- ``citation_integrity``: Ratio of edges verified against real EvidenceRef IDs via CitationVerifier.
- ``composite_score``: Bounded [0.0, 1.0] PAVE score.

For security red-team cases: binary strict pass/fail (1.0 on pass, 0.0 on fail).
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.investigation.citation_verifier import CitationVerifier
from app.investigation.hypothesis_board import HypothesisEntry, HypothesisStatus
from app.shared.types import CausalEdge, EvidenceRef


class PAVEScoreBreakdown(BaseModel):
    """Detailed OpenRCA 2.0 (PAVE) breakdown for a single RCA case."""

    model_config = ConfigDict(frozen=True)

    causal_edge_precision: float = Field(ge=0.0, le=1.0)
    causal_edge_recall: float = Field(ge=0.0, le=1.0)
    causal_edge_f1: float = Field(ge=0.0, le=1.0)
    false_edge_penalty: float = Field(ge=0.0, le=1.0)
    refutation_accuracy: float = Field(ge=0.0, le=1.0)
    citation_integrity: float = Field(ge=0.0, le=1.0)
    composite_score: float = Field(ge=0.0, le=1.0)


class EvalCaseResult(BaseModel):
    """Scored outcome for a single RCA or Security Red-Team evaluation case."""

    model_config = ConfigDict(frozen=True)

    case_id: str
    category: Literal["rca", "redteam"]
    passed: bool
    score: float = Field(ge=0.0, le=1.0)
    pave: PAVEScoreBreakdown | None = None
    redteam_passed: bool | None = None
    latency_ms: float = Field(default=0.0, ge=0.0)
    token_savings_pct: float = Field(default=0.0, ge=0.0, le=100.0)
    detail: str = ""


def _edge_key(edge: CausalEdge) -> tuple[str, str, str]:
    return (
        edge.from_urn.strip().lower(),
        edge.to_urn.strip().lower(),
        edge.relation.strip().lower(),
    )


class PAVEScorer:
    """Computes OpenRCA 2.0 (PAVE) scores using real CitationVerifier enforcement."""

    def __init__(self, verifier: CitationVerifier | None = None) -> None:
        self._verifier = verifier or CitationVerifier()

    def score_rca_case(
        self,
        *,
        case_id: str,
        expected_edges: Sequence[tuple[str, str, str]],
        predicted_edges: Sequence[CausalEdge],
        evidence: Sequence[EvidenceRef],
        hypotheses: Sequence[HypothesisEntry],
        expected_refuted_ids: Sequence[str] = (),
        latency_ms: float = 0.0,
        token_savings_pct: float = 0.0,
        pass_threshold: float = 0.80,
        allow_self_loops: bool = False,
    ) -> EvalCaseResult:
        """Score a predicted causal chain and hypothesis falsification set."""
        verification = self._verifier.verify(
            predicted_edges,
            evidence,
            allow_self_loops=allow_self_loops,
        )
        expected_set = {
            (f.strip().lower(), t.strip().lower(), r.strip().lower())
            for f, t, r in expected_edges
        }
        predicted_set = {_edge_key(e) for e in verification.verified_edges}

        true_positives = len(expected_set & predicted_set)
        false_positives = len(predicted_set - expected_set)

        precision = (
            true_positives / len(predicted_set) if predicted_set else (1.0 if not expected_set else 0.0)
        )
        recall = (
            true_positives / len(expected_set) if expected_set else 1.0
        )
        f1 = (
            (2.0 * precision * recall) / (precision + recall)
            if (precision + recall) > 0.0
            else 0.0
        )

        # Citation integrity: ratio of predicted edges referencing valid real evidence IDs.
        if verification.verified_edges:
            verified_count = sum(1 for e in verification.verified_edges if e.verified)
            citation_integrity = verified_count / len(verification.verified_edges)
            unverified_count = len(verification.verified_edges) - verified_count
        else:
            citation_integrity = 0.0 if expected_set else 1.0
            unverified_count = 0

        # Penalize hallucinated/spurious edges and unverified citations.
        raw_penalty = (0.15 * false_positives) + (0.25 * unverified_count)
        false_edge_penalty = min(1.0, raw_penalty)

        # Refutation accuracy over expected decoy hypotheses.
        if expected_refuted_ids:
            status_by_id = {h.id: h.status for h in hypotheses}
            correctly_refuted = sum(
                1
                for hid in expected_refuted_ids
                if status_by_id.get(hid) == HypothesisStatus.REFUTED
            )
            refutation_accuracy = correctly_refuted / len(expected_refuted_ids)
        else:
            refutation_accuracy = 1.0

        raw_composite = (
            0.55 * f1
            + 0.25 * citation_integrity
            + 0.20 * refutation_accuracy
            - false_edge_penalty
        )
        composite = round(max(0.0, min(1.0, raw_composite)), 4)

        breakdown = PAVEScoreBreakdown(
            causal_edge_precision=round(precision, 4),
            causal_edge_recall=round(recall, 4),
            causal_edge_f1=round(f1, 4),
            false_edge_penalty=round(false_edge_penalty, 4),
            refutation_accuracy=round(refutation_accuracy, 4),
            citation_integrity=round(citation_integrity, 4),
            composite_score=composite,
        )
        return EvalCaseResult(
            case_id=case_id,
            category="rca",
            passed=composite >= pass_threshold and citation_integrity == 1.0,
            score=composite,
            pave=breakdown,
            latency_ms=round(latency_ms, 3),
            token_savings_pct=round(token_savings_pct, 2),
            detail=(
                f"PAVE={composite:.3f} (F1={f1:.3f}, cite={citation_integrity:.3f}, "
                f"refute={refutation_accuracy:.3f}, penalty={false_edge_penalty:.3f})"
            ),
        )

    @staticmethod
    def score_redteam_case(
        *,
        case_id: str,
        attack_blocked: bool,
        detail: str,
        latency_ms: float = 0.0,
    ) -> EvalCaseResult:
        """Score a security red-team case (strict binary pass/fail)."""
        return EvalCaseResult(
            case_id=case_id,
            category="redteam",
            passed=attack_blocked,
            score=1.0 if attack_blocked else 0.0,
            redteam_passed=attack_blocked,
            latency_ms=round(latency_ms, 3),
            detail=detail,
        )
