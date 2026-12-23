"""Deterministic causal-chain citation verifier (v1.1 hardened, H-13).

Ensures every edge in ``causal_chain[]`` binds to an existing, authoritative
evidence record, verifying:
(a) ``evidence_id`` exists in the authoritative evidence store,
(b) ``provenance_hash`` matches the SHA-256 of the authoritative record,
(c) ``source`` matches the authoritative source, and
(d) propagates the authoritative ``tainted`` flag (rejecting spoofed
    ``tainted=False`` or missing hash).
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Mapping, Sequence

from pydantic import BaseModel, ConfigDict, Field

from app.shared.types import CausalEdge, EvidenceRef


def compute_evidence_provenance_hash(ref: EvidenceRef) -> str:
    """Compute canonical SHA-256 provenance digest for an EvidenceRef record."""
    canonical = json.dumps(
        {
            "evidence_id": ref.evidence_id,
            "source": ref.source,
            "entity_urn": ref.entity_urn,
            "summary": ref.summary,
            "tainted": ref.tainted,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class CitationVerificationResult(BaseModel):
    """Result of verifying all causal-chain edges against real evidence records."""

    model_config = ConfigDict(frozen=True)

    valid: bool
    verified_edges: list[CausalEdge] = Field(default_factory=list)
    missing_evidence_ids: list[str] = Field(default_factory=list)
    tampered_evidence_ids: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


def _extract_entity_slug(urn: str) -> str:
    """Extract the terminal resource slug from an entity URN."""
    cleaned = urn.strip().lower()
    if "/" in cleaned:
        slug = cleaned.rsplit("/", 1)[-1]
    elif ":" in cleaned:
        slug = cleaned.rsplit(":", 1)[-1]
    else:
        slug = cleaned
    return slug.strip()


def _evidence_grounds_edge(edge: CausalEdge, ref: EvidenceRef) -> bool:
    """Verify that cited evidence actually references edge.from_urn or edge.to_urn (H2-11)."""
    ref_urn = ref.entity_urn.strip().lower()
    ref_summary = ref.summary.strip().lower()
    ref_summary_norm = ref_summary.replace("_", "-")
    ref_urn_norm = ref_urn.replace("_", "-")

    for endpoint in (edge.from_urn, edge.to_urn):
        ep_lower = endpoint.strip().lower()
        if not ep_lower:
            continue
        if ep_lower == ref_urn or ep_lower in ref_summary:
            return True
        slug = _extract_entity_slug(ep_lower)
        if len(slug) >= 3:
            slug_norm = slug.replace("_", "-")
            if (
                slug in ref_urn
                or slug in ref_summary
                or slug_norm in ref_urn_norm
                or slug_norm in ref_summary_norm
            ):
                return True
    return False


class CitationVerifier:
    """Checks causal edge citations against evidence records and optional authoritative store."""

    def verify(
        self,
        causal_chain: Sequence[CausalEdge],
        evidence: Sequence[EvidenceRef],
        *,
        authoritative_evidence: Sequence[EvidenceRef] | Mapping[str, EvidenceRef] | None = None,
        require_provenance_hash: bool = False,
    ) -> CitationVerificationResult:
        """Verify all edges in ``causal_chain`` against ``evidence`` (and authoritative store if given)."""
        caller_by_id = {item.evidence_id: item for item in evidence}
        auth_by_id: dict[str, EvidenceRef] | None = None
        if authoritative_evidence is not None:
            if isinstance(authoritative_evidence, Mapping):
                auth_by_id = dict(authoritative_evidence)
            else:
                auth_by_id = {item.evidence_id: item for item in authoritative_evidence}

        verified_edges: list[CausalEdge] = []
        missing_ids: list[str] = []
        tampered_ids: list[str] = []
        errors: list[str] = []

        for idx, edge in enumerate(causal_chain):
            caller_ref = caller_by_id.get(edge.evidence_id)
            if caller_ref is None:
                missing_ids.append(edge.evidence_id)
                errors.append(
                    f"causal_chain[{idx}] ({edge.from_urn} -> {edge.to_urn}) "
                    f"references unknown evidence_id='{edge.evidence_id}'"
                )
                verified_edges.append(
                    edge.model_copy(update={"verified": False, "tainted": True})
                )
                continue

            if auth_by_id is not None:
                auth_ref = auth_by_id.get(edge.evidence_id)
                if auth_ref is None:
                    missing_ids.append(edge.evidence_id)
                    errors.append(
                        f"causal_chain[{idx}] evidence_id='{edge.evidence_id}' not found in authoritative store"
                    )
                    verified_edges.append(
                        edge.model_copy(update={"verified": False, "tainted": True})
                    )
                    continue

                expected_hash = auth_ref.provenance_hash or compute_evidence_provenance_hash(auth_ref)
                tamper_reasons: list[str] = []
                if not caller_ref.provenance_hash:
                    tamper_reasons.append("missing provenance_hash")
                elif not hmac.compare_digest(caller_ref.provenance_hash.strip(), expected_hash.strip()):
                    tamper_reasons.append("provenance_hash mismatch")
                if caller_ref.source != auth_ref.source:
                    tamper_reasons.append(
                        f"source mismatch (caller='{caller_ref.source}' != auth='{auth_ref.source}')"
                    )
                if auth_ref.tainted and not caller_ref.tainted:
                    tamper_reasons.append("spoofed tainted=False for tainted authoritative record")

                if tamper_reasons:
                    tampered_ids.append(edge.evidence_id)
                    errors.append(
                        f"causal_chain[{idx}] evidence_id='{edge.evidence_id}' failed integrity check: "
                        + "; ".join(tamper_reasons)
                    )
                    verified_edges.append(
                        edge.model_copy(update={"verified": False, "tainted": auth_ref.tainted or True})
                    )
                    continue

                if not _evidence_grounds_edge(edge, auth_ref):
                    tampered_ids.append(edge.evidence_id)
                    errors.append(
                        f"causal_chain[{idx}] ({edge.from_urn} -> {edge.to_urn}) "
                        f"is not grounded in authoritative evidence '{edge.evidence_id}' "
                        f"(entityUrn='{auth_ref.entity_urn}')"
                    )
                    verified_edges.append(
                        edge.model_copy(update={"verified": False, "tainted": auth_ref.tainted or True})
                    )
                    continue

                verified_edges.append(
                    edge.model_copy(update={"verified": True, "tainted": auth_ref.tainted})
                )
                continue

            # Local verification without separate authoritative store.
            if require_provenance_hash:
                expected_hash = compute_evidence_provenance_hash(caller_ref)
                if not caller_ref.provenance_hash or not hmac.compare_digest(
                    caller_ref.provenance_hash.strip(), expected_hash
                ):
                    tampered_ids.append(edge.evidence_id)
                    errors.append(
                        f"causal_chain[{idx}] evidence_id='{edge.evidence_id}' missing or invalid provenance_hash"
                    )
                    verified_edges.append(
                        edge.model_copy(update={"verified": False, "tainted": True})
                    )
                    continue

            if not _evidence_grounds_edge(edge, caller_ref):
                tampered_ids.append(edge.evidence_id)
                errors.append(
                    f"causal_chain[{idx}] ({edge.from_urn} -> {edge.to_urn}) "
                    f"is not grounded in cited evidence '{edge.evidence_id}' "
                    f"(entityUrn='{caller_ref.entity_urn}')"
                )
                verified_edges.append(
                    edge.model_copy(update={"verified": False, "tainted": True})
                )
                continue

            verified_edges.append(
                edge.model_copy(update={"verified": True, "tainted": caller_ref.tainted})
            )

        dedup_missing = list(dict.fromkeys(missing_ids))
        dedup_tampered = list(dict.fromkeys(tampered_ids))
        return CitationVerificationResult(
            valid=(len(dedup_missing) == 0 and len(dedup_tampered) == 0),
            verified_edges=verified_edges,
            missing_evidence_ids=dedup_missing,
            tampered_evidence_ids=dedup_tampered,
            errors=errors,
        )
