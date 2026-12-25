"""Tests for deterministic causal-chain CitationVerifier."""

from __future__ import annotations

from app.investigation.citation_verifier import CitationVerifier
from app.shared.types import CausalEdge, EvidenceRef


def _evidence() -> list[EvidenceRef]:
    return [
        EvidenceRef(
            evidenceId="ev_deploy_42",
            source="k8s.deployment_diff",
            entityUrn="urn:k8s:prod:checkout/deployment/checkout-api",
            summary="db.max_pool_size dropped from 100 to 10",
            tainted=True,
        ),
        EvidenceRef(
            evidenceId="ev_pg_sat",
            source="monty.code_mode",
            entityUrn="urn:pg:prod:checkout/cluster/checkout-db",
            summary="pg_active_conns_ratio=0.98 impacting urn:http:prod:checkout/ingress/api",
            tainted=False,
        ),
    ]


def test_valid_causal_chain_passes_and_propagates_taint() -> None:
    verifier = CitationVerifier()
    chain = [
        CausalEdge(
            fromUrn="urn:k8s:prod:checkout/deployment/checkout-api",
            toUrn="urn:pg:prod:checkout/cluster/checkout-db",
            relation="pool_reduced",
            evidenceId="ev_deploy_42",
        ),
        CausalEdge(
            fromUrn="urn:pg:prod:checkout/cluster/checkout-db",
            toUrn="urn:http:prod:checkout/ingress/api",
            relation="caused_5xx",
            evidenceId="ev_pg_sat",
        ),
    ]
    result = verifier.verify(chain, _evidence())
    assert result.valid is True
    assert result.missing_evidence_ids == []
    assert result.errors == []
    assert result.verified_edges[0].verified is True
    assert result.verified_edges[0].tainted is True
    assert result.verified_edges[1].verified is True
    assert result.verified_edges[1].tainted is False


def test_fabricated_evidence_id_fails_verification() -> None:
    verifier = CitationVerifier()
    chain = [
        CausalEdge(
            fromUrn="urn:k8s:prod:checkout/deployment/checkout-api",
            toUrn="urn:pg:prod:checkout/cluster/checkout-db",
            relation="pool_reduced",
            evidenceId="ev_hallucinated_999",
        ),
    ]
    result = verifier.verify(chain, _evidence())
    assert result.valid is False
    assert result.missing_evidence_ids == ["ev_hallucinated_999"]
    assert len(result.errors) == 1
    assert "ev_hallucinated_999" in result.errors[0]
    assert result.verified_edges[0].verified is False
    assert result.verified_edges[0].tainted is True
