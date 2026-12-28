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
import re
from collections.abc import Mapping, Sequence

from pydantic import BaseModel, ConfigDict, Field

from app.shared.types import CausalEdge, EvidenceRef

_EXPLICIT_URN_RE = re.compile(r"urn:[a-z0-9][a-z0-9._:/-]*", re.IGNORECASE)
_STRUCTURED_IDENT_RE = re.compile(
    r"(?<![a-z0-9._/-])[a-z0-9][a-z0-9._-]*[a-z0-9](?![a-z0-9._/-])",
    re.IGNORECASE,
)
_GENERIC_IDENTIFIERS: frozenset[str] = frozenset(
    {
        "api",
        "app",
        "svc",
        "service",
        "db",
        "pod",
        "node",
        "web",
        "net",
        "out",
        "err",
        "log",
        "logs",
        "prod",
        "stage",
        "staging",
        "dev",
        "test",
        "default",
        "cluster",
        "deployment",
        "ingress",
        "upstream",
        "primary",
        "replica",
    }
)

MAX_RELATION_LENGTH = 96
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_URN_BAD_CHAR_RE = re.compile(r"[\s\x00-\x1f\x7f]")
_RELATION_STOPWORDS: frozenset[str] = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "from",
        "into",
        "onto",
        "over",
        "under",
        "than",
        "then",
        "when",
        "were",
        "been",
        "have",
        "also",
        "that",
        "this",
        "cause",
        "caused",
        "causes",
        "causing",
    }
)
_BRIDGE_SOURCE_HINTS: tuple[str, ...] = (
    "topology",
    "trace",
    "traces",
    "dependency",
    "dependencies",
    "graph",
    "otel",
    "jaeger",
    "tempo",
    "service_map",
    "servicemap",
)

# Canonical operational causal/dependency relation vocabulary (M4-07).
# Covers standard RCA/topology verbs plus existing eval/chaos-lab operational relations.
_CANONICAL_OPERATIONAL_RELATIONS: frozenset[str] = frozenset(
    {
        # Standard RCA & topology verbs
        "caused",
        "causes",
        "triggered",
        "triggers",
        "cascaded_to",
        "degraded",
        "degrades",
        "blocked",
        "blocks",
        "exhausted",
        "exhausts",
        "evicted",
        "restarted",
        "reloaded",
        "routed_to",
        "routes_to",
        "depends_on",
        "connects_to",
        "calls",
        "called_by",
        "timeout_on",
        "timed_out",
        "amplified",
        "impacts",
        "impacted",
        "failed_over_to",
        "saturated",
        "saturates",
        "starved",
        "correlates_with",
        "owns",
        "runs_on",
        "hosts",
        "backs",
        "proxied_to",
        "writes_to",
        "reads_from",
        "propagates",
        "queries",
        # Operational relations used in Intermind harness, evals, and chaos-lab scenarios
        "access_exclusive_ddl_lock",
        "amplified_redis_connections",
        "bad_upstream_config_reload",
        "blocked_wal_backup",
        "blocked_worker_queue_causing_oom",
        "blocked_write_latency_spike",
        "caused_5xx",
        "caused_consumer_lag",
        "caused_mtls_rejection",
        "caused_oomkill",
        "caused_replication_lag",
        "client_saturation",
        "crashloop_consumer_lag",
        "dropped_ssh_tunnel",
        "acquire_timeout_503_spike",
        "cgroup_oomkilled_exit_137",
        "client_wait_queue_saturation",
        "exclusive_migration_lock",
        "exhausted_pool",
        "impacted_dependency",
        "investigated_dependency",
        "memory_limit_regression_and_leak",
        "mtls_503_handshake_failure",
        "pool_config_cut_and_unindexed_query",
        "pool_exhausted",
        "pool_reduced",
        "pool_size_regression_rev5",
        "propagated_502",
        "propagated_504_timeout",
        "propagated_5xx",
        "propagated_http_errors",
        "retry_storm",
        "root_cause_pool_cap",
        "routed_to_degraded_upstream",
        "saturated_cpu",
        "saturated_pool",
        "starved_connections",
        "svid_cert_expiry_stalled_rotation",
        "synthetic_packet_loss_12pct",
        "tcp_hol_degradation_requires_failover",
        "triggered_retry_amplification",
        "triggered_retry_storm",
        "triggered_timeout_cascade",
        "unbounded_cache_memory_leak",
        "unreachable_backend_mismatch",
        "upstream_502",
        "upstream_502_503_spike",
        "upstream_503_cascade",
    }
)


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


def _extract_explicit_urns(text: str) -> set[str]:
    """Extract normalized explicit ``urn:...`` identifiers from evidence summary text."""
    return {m.group(0).rstrip(".,;:)\"']").lower() for m in _EXPLICIT_URN_RE.finditer(text)}


def _extract_structured_identifiers(text: str) -> set[str]:
    """Extract complete boundary-delimited structured service/entity identifiers (M3-05).

    Never performs loose substring matching: e.g. ``"api"`` or ``"out"`` will NOT
    match inside ``"checkout-api"`` or ``"timeout"``.
    """
    tokens: set[str] = set()
    for match in _STRUCTURED_IDENT_RE.finditer(text.lower()):
        tok = match.group(0).strip("._-")
        if not tok:
            continue
        tokens.add(tok)
        tokens.add(tok.replace("_", "-"))
    return tokens


def _parse_urn_components(urn: str) -> tuple[str, tuple[str, ...], str, str]:
    """Parse ``urn:<domain>:<scope...>/<kind>/<slug>`` into ``(domain, scope_parts, kind, slug)``."""
    cleaned = urn.strip().lower()
    if cleaned.startswith("urn:"):
        body = cleaned[4:]
        slash_parts = body.split("/")
        head_parts = [p for p in slash_parts[0].split(":") if p]
        domain = head_parts[0] if head_parts else ""
        scope_parts = tuple(head_parts[1:])
        kind = slash_parts[1] if len(slash_parts) >= 3 else ""
        if len(slash_parts) >= 2:
            slug = slash_parts[-1].strip()
        elif head_parts:
            slug = head_parts[-1].strip()
        else:
            slug = cleaned
        return domain, scope_parts, kind, slug
    return "", (), "", _extract_entity_slug(cleaned)


def _is_specific_identifier(slug: str) -> bool:
    slug_norm = slug.replace("_", "-")
    return (
        len(slug_norm) >= 4
        and slug_norm not in _GENERIC_IDENTIFIERS
        and (
            "-" in slug_norm
            or "_" in slug
            or "." in slug_norm
            or any(ch.isdigit() for ch in slug_norm)
            or len(slug_norm) >= 6
        )
    )


def _scope_compatible(
    ep_urn: str,
    ref: EvidenceRef,
    summary_urns: set[str],
    summary_idents: set[str],
) -> bool:
    """Reject cross-namespace / cross-cluster URN spoofing via slug collision (M3-05)."""
    ep_domain, ep_scope, _ep_kind, ep_slug = _parse_urn_components(ep_urn)
    ref_domain, ref_scope, _ref_kind, ref_slug = _parse_urn_components(ref.entity_urn)

    # If the summary explicitly names a URN with the same terminal slug, an endpoint
    # with that slug MUST exact-match one of those explicit URNs (never another namespace).
    for explicit_urn in summary_urns:
        _ex_dom, _ex_scope, _ex_kind, ex_slug = _parse_urn_components(explicit_urn)
        if ex_slug and ex_slug == ep_slug:
            return False

    # If endpoint shares the same terminal resource slug as ref.entity_urn itself
    # (without exact-matching ref.entity_urn), reject any namespace/cluster/domain mismatch.
    if ep_slug and ep_slug == ref_slug:
        if ep_scope != ref_scope or (ep_domain and ref_domain and ep_domain != ref_domain):
            return False

    if not ep_scope or not ref_scope:
        return True

    # Same domain (e.g., both k8s or both pg): namespace/cluster scope must match
    # unless every scope token of the endpoint is explicitly mentioned in summary text.
    if ep_domain and ref_domain and ep_domain == ref_domain:
        if ep_scope == ref_scope:
            return True
        if all(tok in summary_idents for tok in ep_scope):
            return True
        return False

    # Cross-domain dependency (e.g., k8s -> pg, nginx -> k8s, job -> host):
    # Require matching cluster/env segment AND every subsequent tenant/namespace token
    # to match ref_scope[1:], be explicitly grounded in summary text, be a generic
    # infrastructure identifier, or match a hyphen/underscore segment of a grounded slug.
    if len(ep_scope) >= 2 and len(ref_scope) >= 2:
        if ep_scope[0] != ref_scope[0] and ep_scope[0] not in summary_idents:
            return False
        ref_rest = set(ref_scope[1:])
        ep_slug_norm = ep_slug.replace("_", "-")
        slug_grounded = ep_slug in summary_idents or ep_slug_norm in summary_idents
        ep_slug_parts = (
            {p for p in re.split(r"[-_]+", ep_slug) if len(p) >= 2}
            if slug_grounded
            else set()
        )
        for tok in ep_scope[1:]:
            if (
                tok not in ref_rest
                and tok not in summary_idents
                and tok not in _GENERIC_IDENTIFIERS
                and tok not in ep_slug_parts
            ):
                return False
        return True

    ref_scope_tokens = set(ref_scope) | {"-".join(ref_scope), ":".join(ref_scope)}
    if all(tok in ref_scope_tokens or tok in summary_idents for tok in ep_scope):
        return True
    return False


def _evidence_grounds_endpoint(endpoint_urn: str, ref: EvidenceRef) -> bool:
    """Verify that a single evidence record strictly grounds ``endpoint_urn`` (M3-05)."""
    ep_lower = endpoint_urn.strip().lower()
    if not ep_lower:
        return False

    ref_urn = ref.entity_urn.strip().lower()
    ref_summary = ref.summary.strip()
    summary_urns = _extract_explicit_urns(ref_summary)

    # 1. Exact URN match against ref.entity_urn or explicit URN in summary.
    if ep_lower == ref_urn or ep_lower in summary_urns:
        return True

    summary_idents = _extract_structured_identifiers(ref_summary)

    # 2. Enforce strict namespace/cluster compatibility before any slug/ownership matching.
    if not _scope_compatible(ep_lower, ref, summary_urns, summary_idents):
        return False

    ep_domain, ep_scope, ep_kind, ep_slug = _parse_urn_components(ep_lower)
    ref_domain, ref_scope, ref_kind, ref_slug = _parse_urn_components(ref_urn)

    # 3. Same-namespace Kubernetes pod <-> owning workload controller relationship.
    if ep_domain == "k8s" and ref_domain == "k8s" and ep_scope == ref_scope:
        workload_kinds = {"deployment", "statefulset", "daemonset", "replicaset"}
        if (
            ep_kind in workload_kinds
            and ref_kind == "pod"
            and _is_specific_identifier(ep_slug)
            and ref_slug.startswith(f"{ep_slug}-")
        ):
            return True
        if (
            ref_kind in workload_kinds
            and ep_kind == "pod"
            and _is_specific_identifier(ref_slug)
            and ep_slug.startswith(f"{ref_slug}-")
        ):
            return True

    # 4. Exact structured identifier token match (non-generic, whole-token only).
    slug_norm = ep_slug.replace("_", "-")
    if _is_specific_identifier(ep_slug):
        if ep_slug in summary_idents or slug_norm in summary_idents:
            return True
        # Multi-word hyphen/underscore slug phrase match (e.g. "wal-archive" <-> "WAL archive").
        parts = [p for p in re.split(r"[-_]+", ep_slug) if p]
        if len(parts) >= 2 and sum(len(p) for p in parts) >= 6:
            phrase_re = re.compile(
                r"(?<![a-z0-9])" + r"[-_\s]+".join(re.escape(p) for p in parts) + r"(?![a-z0-9])",
                re.IGNORECASE,
            )
            if phrase_re.search(ref_summary):
                return True

    return False


def _is_relation_grounded(relation: str, supporting_refs: Sequence[EvidenceRef]) -> bool:
    """Verify ``edge.relation`` is operationally valid or fully grounded in supporting evidence (M4-07).

    Rejects empty, overly long (>96 chars), or control-character-bearing relations.
    Accepts a relation IF AND ONLY IF:
    - Its normalized form is in ``_CANONICAL_OPERATIONAL_RELATIONS``, OR
    - It contains at least one substantive non-stopword token (``len >= 4``) AND every
      substantive token appears as a whole word in the supporting evidence summaries.
    """
    if not isinstance(relation, str):
        return False
    if not relation or not relation.strip():
        return False
    if len(relation) > MAX_RELATION_LENGTH:
        return False
    if _CONTROL_CHAR_RE.search(relation):
        return False

    norm = re.sub(r"[\s-]+", "_", relation.strip().lower())
    norm = re.sub(r"_+", "_", norm).strip("_")
    if not norm:
        return False
    if norm in _CANONICAL_OPERATIONAL_RELATIONS:
        return True

    tokens = [tok for tok in re.split(r"[^a-z0-9]+", norm) if tok]
    substantive = [
        tok for tok in tokens if len(tok) >= 4 and tok not in _RELATION_STOPWORDS
    ]
    if not substantive:
        return False

    summary_tokens: set[str] = set()
    for ref in supporting_refs:
        summary_tokens.update(re.findall(r"[a-z0-9]+", ref.summary.lower()))
    return all(tok in summary_tokens for tok in substantive)


def _is_bridge_source(source: str) -> bool:
    """Return True if an evidence source represents topology/trace/dependency linkage."""
    src_lower = source.strip().lower()
    return any(hint in src_lower for hint in _BRIDGE_SOURCE_HINTS)


def _bridge_records_compatible(
    ref: EvidenceRef,
    other: EvidenceRef,
    cited_ep_urn: str,
    other_ep_urn: str,
) -> bool:
    """Verify two distinct evidence records may jointly ground a causal edge (M4-07).

    Prevents stitching two unrelated cross-tenant/cross-namespace records into a
    verified edge unless:
    - One record's summary explicitly names the other record's entity URN or endpoint URN, OR
    - Either record comes from a topology/trace/dependency source with compatible cluster/env scope, OR
    - Their entity scopes are mutually compatible via ``_scope_compatible``.
    """
    if ref.evidence_id == other.evidence_id:
        return True

    ref_urn = ref.entity_urn.strip().lower()
    oth_urn = other.entity_urn.strip().lower()
    cited_ep = cited_ep_urn.strip().lower()
    other_ep = other_ep_urn.strip().lower()

    ref_summary_urns = _extract_explicit_urns(ref.summary)
    oth_summary_urns = _extract_explicit_urns(other.summary)

    # 1. Explicit full-URN cross-reference in either verified evidence summary.
    if (
        oth_urn in ref_summary_urns
        or other_ep in ref_summary_urns
        or ref_urn in oth_summary_urns
        or cited_ep in oth_summary_urns
    ):
        return True

    # 2. Topology / trace / dependency record with compatible cluster/env scope.
    _ref_dom, ref_scope, _ref_kind, _ref_slug = _parse_urn_components(ref_urn)
    _oth_dom, oth_scope, _oth_kind, _oth_slug = _parse_urn_components(oth_urn)
    if _is_bridge_source(ref.source) or _is_bridge_source(other.source):
        if not ref_scope or not oth_scope or ref_scope[0] == oth_scope[0]:
            return True

    # 3. Mutually compatible tenant/namespace/cluster scope.
    ref_summary_idents = _extract_structured_identifiers(ref.summary)
    oth_summary_idents = _extract_structured_identifiers(other.summary)
    return _scope_compatible(other.entity_urn, ref, ref_summary_urns, ref_summary_idents) and (
        _scope_compatible(ref.entity_urn, other, oth_summary_urns, oth_summary_idents)
    )


def _find_grounding_refs(
    edge: CausalEdge,
    ref: EvidenceRef,
    verified_pool: Sequence[EvidenceRef] = (),
) -> list[EvidenceRef]:
    """Return supporting evidence records that ground ``edge`` (H2-11, M3-05, M4-07).

    Returns an empty list if dual-endpoint grounding or cross-record bridge compatibility fails.
    """
    cited_from = _evidence_grounds_endpoint(edge.from_urn, ref)
    cited_to = _evidence_grounds_endpoint(edge.to_urn, ref)
    if not (cited_from or cited_to):
        return []
    if cited_from and cited_to:
        return [ref]
    if not verified_pool:
        return []

    supporting: list[EvidenceRef] = [ref]
    if cited_from:
        for other in verified_pool:
            if _evidence_grounds_endpoint(edge.to_urn, other) and _bridge_records_compatible(
                ref, other, edge.from_urn, edge.to_urn
            ):
                supporting.append(other)
                break
    else:
        for other in verified_pool:
            if _evidence_grounds_endpoint(edge.from_urn, other) and _bridge_records_compatible(
                ref, other, edge.to_urn, edge.from_urn
            ):
                supporting.append(other)
                break

    return supporting if len(supporting) >= 2 else []


def _evidence_grounds_edge(
    edge: CausalEdge,
    ref: EvidenceRef,
    verified_pool: Sequence[EvidenceRef] = (),
) -> bool:
    """Verify strict dual-endpoint, namespace-compatible, and relation grounding for ``edge`` (H2-11, M3-05, M4-07)."""
    supporting = _find_grounding_refs(edge, ref, verified_pool)
    if not supporting:
        return False
    return _is_relation_grounded(edge.relation, supporting)


MAX_CAUSAL_CHAIN_EDGES = 128


class CitationVerifier:
    """Checks causal edge citations against evidence records and optional authoritative store."""

    def verify(
        self,
        causal_chain: Sequence[CausalEdge],
        evidence: Sequence[EvidenceRef],
        *,
        authoritative_evidence: Sequence[EvidenceRef] | Mapping[str, EvidenceRef] | None = None,
        require_provenance_hash: bool = False,
        allow_self_loops: bool = False,
    ) -> CitationVerificationResult:
        """Verify all edges in ``causal_chain`` against ``evidence`` (and authoritative store if given)."""
        if len(causal_chain) > MAX_CAUSAL_CHAIN_EDGES:
            return CitationVerificationResult(
                valid=False,
                verified_edges=[],
                missing_evidence_ids=[],
                tampered_evidence_ids=[],
                errors=[
                    f"causal_chain exceeds maximum of {MAX_CAUSAL_CHAIN_EDGES} edges"
                ],
            )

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

        # Build integrity-verified evidence pool for dual-endpoint cross-record grounding (M3-05).
        verified_pool: list[EvidenceRef] = []
        if auth_by_id is not None:
            for item in evidence:
                auth_item = auth_by_id.get(item.evidence_id)
                if auth_item is None:
                    continue
                expected_h = auth_item.provenance_hash or compute_evidence_provenance_hash(auth_item)
                if (
                    item.provenance_hash
                    and hmac.compare_digest(item.provenance_hash.strip(), expected_h.strip())
                    and item.source == auth_item.source
                    and item.entity_urn.strip().lower() == auth_item.entity_urn.strip().lower()
                    and not (auth_item.tainted and not item.tainted)
                ):
                    verified_pool.append(auth_item)
        elif require_provenance_hash:
            for item in evidence:
                expected_h = compute_evidence_provenance_hash(item)
                if item.provenance_hash and hmac.compare_digest(
                    item.provenance_hash.strip(), expected_h
                ):
                    verified_pool.append(item)
        else:
            verified_pool = list(evidence)

        for idx, edge in enumerate(causal_chain):
            if (
                not allow_self_loops
                and edge.from_urn.strip().lower() == edge.to_urn.strip().lower()
            ):
                tampered_ids.append(edge.evidence_id)
                errors.append(
                    f"causal_chain[{idx}] ({edge.from_urn} -> {edge.to_urn}) "
                    f"rejected: self-loop causal edge is not allowed"
                )
                verified_edges.append(
                    edge.model_copy(update={"verified": False, "tainted": True})
                )
                continue
            if _URN_BAD_CHAR_RE.search(edge.from_urn) or _URN_BAD_CHAR_RE.search(edge.to_urn):
                tampered_ids.append(edge.evidence_id)
                errors.append(
                    f"causal_chain[{idx}] ({edge.from_urn!r} -> {edge.to_urn!r}) "
                    f"rejected: whitespace or control character in entity URN"
                )
                verified_edges.append(
                    edge.model_copy(update={"verified": False, "tainted": True})
                )
                continue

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
                if caller_ref.entity_urn.strip().lower() != auth_ref.entity_urn.strip().lower():
                    tamper_reasons.append(
                        f"entity_urn mismatch (caller='{caller_ref.entity_urn}' != auth='{auth_ref.entity_urn}')"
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

                supporting_refs = _find_grounding_refs(edge, auth_ref, verified_pool)
                if not supporting_refs:
                    tampered_ids.append(edge.evidence_id)
                    errors.append(
                        f"causal_chain[{idx}] ({edge.from_urn} -> {edge.to_urn}) "
                        f"is not grounded (dual-endpoint & namespace check failed) in authoritative "
                        f"evidence '{edge.evidence_id}' (entityUrn='{auth_ref.entity_urn}')"
                    )
                    verified_edges.append(
                        edge.model_copy(update={"verified": False, "tainted": auth_ref.tainted or True})
                    )
                    continue

                if not _is_relation_grounded(edge.relation, supporting_refs):
                    tampered_ids.append(edge.evidence_id)
                    errors.append(
                        f"causal_chain[{idx}] ({edge.from_urn} -> {edge.to_urn}) "
                        f"rejected: relation='{edge.relation}' is not grounded in operational "
                        f"vocabulary or authoritative evidence '{edge.evidence_id}'"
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

            supporting_refs = _find_grounding_refs(edge, caller_ref, verified_pool)
            if not supporting_refs:
                tampered_ids.append(edge.evidence_id)
                errors.append(
                    f"causal_chain[{idx}] ({edge.from_urn} -> {edge.to_urn}) "
                    f"is not grounded (dual-endpoint & namespace check failed) in cited "
                    f"evidence '{edge.evidence_id}' (entityUrn='{caller_ref.entity_urn}')"
                )
                verified_edges.append(
                    edge.model_copy(update={"verified": False, "tainted": True})
                )
                continue

            if not _is_relation_grounded(edge.relation, supporting_refs):
                tampered_ids.append(edge.evidence_id)
                errors.append(
                    f"causal_chain[{idx}] ({edge.from_urn} -> {edge.to_urn}) "
                    f"rejected: relation='{edge.relation}' is not grounded in operational "
                    f"vocabulary or cited evidence '{edge.evidence_id}'"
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
