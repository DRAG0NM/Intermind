"""Deterministic causal-chain citation verifier.

Ensures every edge in ``causal_chain[]`` binds to an existing, real ``evidence_id``
present in the investigation's collected evidence set, rejecting hallucinated
or dangling citations before verdicts are emitted to AG-UI or persisted to L2/L3.
"""

from __future__ import annotations

from collections.abc import Sequence

from pydantic import BaseModel, ConfigDict, Field

from app.shared.types import CausalEdge, EvidenceRef


class CitationVerificationResult(BaseModel):
    """Result of verifying all causal-chain edges against real evidence records."""

    model_config = ConfigDict(frozen=True)

    valid: bool
    verified_edges: list[CausalEdge] = Field(default_factory=list)
    missing_evidence_ids: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


class CitationVerifier:
    """Checks that every causal edge references a known evidence_id."""

    def verify(
        self,
        causal_chain: Sequence[CausalEdge],
        evidence: Sequence[EvidenceRef],
    ) -> CitationVerificationResult:
        """Verify all edges in ``causal_chain`` against ``evidence``."""
        evidence_by_id = {item.evidence_id: item for item in evidence}

        verified_edges: list[CausalEdge] = []
        missing_ids: list[str] = []
        errors: list[str] = []

        for idx, edge in enumerate(causal_chain):
            ref = evidence_by_id.get(edge.evidence_id)
            if ref is None:
                missing_ids.append(edge.evidence_id)
                errors.append(
                    f"causal_chain[{idx}] ({edge.from_urn} -> {edge.to_urn}) "
                    f"references unknown evidence_id='{edge.evidence_id}'"
                )
                verified_edges.append(
                    edge.model_copy(update={"verified": False, "tainted": True})
                )
                continue

            verified_edges.append(
                edge.model_copy(update={"verified": True, "tainted": ref.tainted})
            )

        dedup_missing = list(dict.fromkeys(missing_ids))
        return CitationVerificationResult(
            valid=len(dedup_missing) == 0,
            verified_edges=verified_edges,
            missing_evidence_ids=dedup_missing,
            errors=errors,
        )
