"""Re-audit Wave 4 hardening tests for Intermind v1.23.0:

- M4-07: Causal relation semantic grounding and cross-record bridge checks in
  ``CitationVerifier``.
- M4-11: Finite histogram observations (rejecting NaN/+Inf/-Inf/bool) and bounded
  metric cardinality on ``_monty_executions``, ``_memtx_decisions``, and
  ``_tnr_runs`` with label normalization and ``__overflow__`` bucketing.
- Version bump consistency to 1.23.0.
"""

from __future__ import annotations

import math
import tomllib
from pathlib import Path
from uuid import UUID

import httpx
import pytest
from pydantic import ValidationError

from app.api.auth import mint_auth_token
from app.api.main import create_app
from app.investigation.citation_verifier import (
    MAX_RELATION_LENGTH,
    CitationVerifier,
    _is_relation_grounded,
    compute_evidence_provenance_hash,
)
from app.shared.metrics import (
    MAX_AUX_METRIC_SERIES,
    MAX_LABEL_VALUE_LENGTH,
    OVERFLOW_LABEL_VALUE,
    IntermindMetricsRegistry,
)
from app.shared.types import CausalEdge, EvidenceRef
from evals.harness_card import PLATFORM_VERSION, build_harness_card

HARNESS_ROOT = Path(__file__).resolve().parent.parent
WS_A = UUID("01944000-0000-7000-8000-000000000001")
AUTH_SECRET = "v123-wave4-auth-secret-material-9876543210"


def _signed_ev(
    evidence_id: str,
    entity_urn: str,
    summary: str,
    *,
    source: str = "metrics.query_range",
    tainted: bool = False,
) -> EvidenceRef:
    raw = EvidenceRef(
        evidenceId=evidence_id,
        source=source,
        entityUrn=entity_urn,
        summary=summary,
        tainted=tainted,
    )
    return raw.model_copy(update={"provenance_hash": compute_evidence_provenance_hash(raw)})


# ---------------------------------------------------------------------------
# M4-07: CitationVerifier causal relation grounding & bridge checks
# ---------------------------------------------------------------------------


def test_m4_07_fabricated_relation_rejected_with_two_real_evidence_records() -> None:
    """Two real verified records CANNOT ground relation='phase_of_the_moon_caused_it'."""
    ev_a = _signed_ev(
        "ev_a",
        "urn:k8s:prod:checkout/deployment/checkout-api",
        "checkout-api elevated 502 errors",
    )
    ev_b = _signed_ev(
        "ev_b",
        "urn:pg:prod:checkout/cluster/checkout-db",
        "checkout-db connection pool saturation at 99%",
    )
    pool = [ev_a, ev_b]
    verifier = CitationVerifier()

    bogus_edge = CausalEdge(
        fromUrn="urn:k8s:prod:checkout/deployment/checkout-api",
        toUrn="urn:pg:prod:checkout/cluster/checkout-db",
        relation="phase_of_the_moon_caused_it",
        evidenceId="ev_a",
    )

    # Local path
    res_local = verifier.verify([bogus_edge], pool, require_provenance_hash=True)
    assert res_local.valid is False
    assert "ev_a" in res_local.tampered_evidence_ids
    assert res_local.verified_edges[0].verified is False
    assert res_local.verified_edges[0].tainted is True
    assert any("relation='phase_of_the_moon_caused_it'" in err for err in res_local.errors)

    # Authoritative path
    res_auth = verifier.verify([bogus_edge], pool, authoritative_evidence=pool)
    assert res_auth.valid is False
    assert "ev_a" in res_auth.tampered_evidence_ids
    assert res_auth.verified_edges[0].verified is False
    assert res_auth.verified_edges[0].tainted is True
    assert any("relation='phase_of_the_moon_caused_it'" in err for err in res_auth.errors)


def test_m4_07_invalid_relation_bounds_and_control_chars_rejected() -> None:
    """Empty, oversized (>96 chars), control-char, and stopword-only relations MUST be rejected."""
    ev = _signed_ev(
        "ev_single",
        "urn:k8s:prod:checkout/deployment/checkout-api",
        "checkout-api exhausted connections to urn:pg:prod:checkout/cluster/checkout-db",
    )
    verifier = CitationVerifier()

    # Empty string is rejected by both Pydantic schema validation and _is_relation_grounded.
    with pytest.raises(ValidationError):
        CausalEdge(
            fromUrn="urn:k8s:prod:checkout/deployment/checkout-api",
            toUrn="urn:pg:prod:checkout/cluster/checkout-db",
            relation="",
            evidenceId="ev_single",
        )
    assert _is_relation_grounded("", [ev]) is False

    invalid_relations = [
        "   ",
        "a" * (MAX_RELATION_LENGTH + 1),
        "exhausted\npool",
        "caused\x00it",
        "the_of_and_it",
        "caused_it",
        "ungrounded_nonsense_relation",
    ]
    for bad_rel in invalid_relations:
        edge = CausalEdge(
            fromUrn="urn:k8s:prod:checkout/deployment/checkout-api",
            toUrn="urn:pg:prod:checkout/cluster/checkout-db",
            relation=bad_rel,
            evidenceId="ev_single",
        )
        res = verifier.verify([edge], [ev], authoritative_evidence=[ev])
        assert res.valid is False, f"Expected relation {bad_rel!r} to be rejected"
        assert res.verified_edges[0].verified is False
        assert res.verified_edges[0].tainted is True


def test_m4_07_evidence_grounded_custom_relation_accepted_when_substantive_tokens_present() -> None:
    """A non-canonical relation passes if all substantive tokens appear in supporting summaries."""
    ev = _signed_ev(
        "ev_custom",
        "urn:k8s:prod:checkout/deployment/checkout-api",
        "checkout-api triggered TLS handshake flap against urn:pg:prod:checkout/cluster/checkout-db",
    )
    verifier = CitationVerifier()

    grounded_custom = CausalEdge(
        fromUrn="urn:k8s:prod:checkout/deployment/checkout-api",
        toUrn="urn:pg:prod:checkout/cluster/checkout-db",
        relation="handshake_flap",
        evidenceId="ev_custom",
    )
    res_ok = verifier.verify([grounded_custom], [ev], authoritative_evidence=[ev])
    assert res_ok.valid is True
    assert res_ok.verified_edges[0].verified is True

    # Adding one ungrounded substantive token MUST fail.
    partial_ungrounded = CausalEdge(
        fromUrn="urn:k8s:prod:checkout/deployment/checkout-api",
        toUrn="urn:pg:prod:checkout/cluster/checkout-db",
        relation="handshake_flap_solarflare",
        evidenceId="ev_custom",
    )
    res_bad = verifier.verify([partial_ungrounded], [ev], authoritative_evidence=[ev])
    assert res_bad.valid is False
    assert res_bad.verified_edges[0].verified is False


def test_m4_07_cross_record_bridge_rejects_unrelated_tenants_and_allows_valid_bridges() -> None:
    """Unrelated cross-tenant records cannot bridge; same-tenant, explicit-URN, and trace bridges pass."""
    ev_tenant_a = _signed_ev(
        "ev_tenant_a",
        "urn:k8s:prod:tenant-a/deployment/orders-api",
        "orders-api elevated latency spike",
    )
    ev_tenant_b = _signed_ev(
        "ev_tenant_b",
        "urn:k8s:prod:tenant-b/deployment/billing-worker",
        "billing-worker elevated latency spike",
    )
    ev_tenant_a_db = _signed_ev(
        "ev_tenant_a_db",
        "urn:pg:prod:tenant-a/cluster/orders-db",
        "orders-db connection pool saturation",
    )
    ev_tenant_b_explicit = _signed_ev(
        "ev_tenant_b_explicit",
        "urn:k8s:prod:tenant-b/deployment/billing-worker",
        "billing-worker impacted by urn:k8s:prod:tenant-a/deployment/orders-api",
    )
    ev_tenant_b_trace = _signed_ev(
        "ev_tenant_b_trace",
        "urn:k8s:prod:tenant-b/deployment/billing-worker",
        "billing-worker upstream span latency spike",
        source="otel.traces",
    )
    verifier = CitationVerifier()

    # 1. Unrelated cross-tenant records MUST be rejected even with a canonical relation.
    cross_tenant_edge = CausalEdge(
        fromUrn="urn:k8s:prod:tenant-a/deployment/orders-api",
        toUrn="urn:k8s:prod:tenant-b/deployment/billing-worker",
        relation="calls",
        evidenceId="ev_tenant_a",
    )
    res_cross = verifier.verify(
        [cross_tenant_edge],
        [ev_tenant_a, ev_tenant_b],
        authoritative_evidence=[ev_tenant_a, ev_tenant_b],
    )
    assert res_cross.valid is False
    assert res_cross.verified_edges[0].verified is False
    assert res_cross.verified_edges[0].tainted is True

    # 2. Same-tenant cross-domain bridged edge with canonical relation MUST pass.
    same_tenant_edge = CausalEdge(
        fromUrn="urn:k8s:prod:tenant-a/deployment/orders-api",
        toUrn="urn:pg:prod:tenant-a/cluster/orders-db",
        relation="exhausted_pool",
        evidenceId="ev_tenant_a",
    )
    res_same = verifier.verify(
        [same_tenant_edge],
        [ev_tenant_a, ev_tenant_a_db],
        authoritative_evidence=[ev_tenant_a, ev_tenant_a_db],
    )
    assert res_same.valid is True
    assert res_same.verified_edges[0].verified is True

    # 3. Cross-tenant bridge WITH explicit full-URN cross-reference MUST pass.
    res_explicit = verifier.verify(
        [cross_tenant_edge],
        [ev_tenant_a, ev_tenant_b_explicit],
        authoritative_evidence=[ev_tenant_a, ev_tenant_b_explicit],
    )
    assert res_explicit.valid is True
    assert res_explicit.verified_edges[0].verified is True

    # 4. Cross-tenant bridge WITH compatible cluster/env topology/trace record MUST pass.
    res_trace = verifier.verify(
        [cross_tenant_edge],
        [ev_tenant_a, ev_tenant_b_trace],
        authoritative_evidence=[ev_tenant_a, ev_tenant_b_trace],
    )
    assert res_trace.valid is True
    assert res_trace.verified_edges[0].verified is True

    # 5. Trace record with DIFFERENT cluster/env scope MUST still be rejected.
    ev_staging_trace = _signed_ev(
        "ev_staging_trace",
        "urn:k8s:staging:tenant-b/deployment/billing-worker",
        "billing-worker upstream span latency spike",
        source="otel.traces",
    )
    staging_edge = CausalEdge(
        fromUrn="urn:k8s:prod:tenant-a/deployment/orders-api",
        toUrn="urn:k8s:staging:tenant-b/deployment/billing-worker",
        relation="calls",
        evidenceId="ev_tenant_a",
    )
    res_diff_env = verifier.verify(
        [staging_edge],
        [ev_tenant_a, ev_staging_trace],
        authoritative_evidence=[ev_tenant_a, ev_staging_trace],
    )
    assert res_diff_env.valid is False
    assert res_diff_env.verified_edges[0].verified is False


# ---------------------------------------------------------------------------
# M4-11: Bounded metric cardinality & finite histogram observations
# ---------------------------------------------------------------------------


def test_m4_11_histogram_ignores_non_finite_and_bool_observations() -> None:
    """NaN, +Inf, -Inf, and bool samples MUST be ignored so _sum stays finite."""
    reg = IntermindMetricsRegistry()

    reg.record_http_request(method="GET", path="/healthz", status=200, duration_seconds=0.25)
    reg.record_monty_execution(outcome="ok", duration_seconds=0.5)

    for bad_val in (math.nan, math.inf, -math.inf, True, False):
        reg.record_http_request(
            method="GET",
            path="/healthz",
            status=200,
            duration_seconds=bad_val,  # type: ignore[arg-type]
        )
        reg.record_monty_execution(
            outcome="ok",
            duration_seconds=bad_val,  # type: ignore[arg-type]
        )

    rendered = reg.render_prometheus()
    assert "nan" not in rendered.lower()
    assert "inf" not in rendered.lower().replace('+inf"', '""')
    assert "intermind_http_request_duration_seconds_sum 0.250000" in rendered
    assert "intermind_http_request_duration_seconds_count 1" in rendered
    assert "intermind_monty_duration_seconds_sum 0.500000" in rendered
    assert "intermind_monty_duration_seconds_count 1" in rendered


def test_m4_11_aux_metrics_cardinality_capped_and_labels_normalized() -> None:
    """monty/memtx/tnr counters cap at MAX_AUX_METRIC_SERIES with __overflow__ and sanitize labels."""
    assert MAX_AUX_METRIC_SERIES == 64
    assert MAX_LABEL_VALUE_LENGTH == 128
    assert OVERFLOW_LABEL_VALUE == "__overflow__"

    reg = IntermindMetricsRegistry()

    # Flood all three counters past MAX_AUX_METRIC_SERIES.
    flood_total = MAX_AUX_METRIC_SERIES + 36
    for i in range(flood_total):
        reg.record_monty_execution(outcome=f"outcome_{i}", duration_seconds=0.01)
        reg.record_memtx_decision(decision=f"decision_{i}")
        reg.record_tnr_run(state=f"state_{i}")

    rendered = reg.render_prometheus()
    monty_lines = [
        ln for ln in rendered.splitlines() if ln.startswith("intermind_monty_executions_total{")
    ]
    memtx_lines = [
        ln for ln in rendered.splitlines() if ln.startswith("intermind_memtx_decisions_total{")
    ]
    tnr_lines = [
        ln for ln in rendered.splitlines() if ln.startswith("intermind_tnr_runs_total{")
    ]

    expected_overflow = flood_total - (MAX_AUX_METRIC_SERIES - 1)
    assert len(monty_lines) == MAX_AUX_METRIC_SERIES
    assert len(memtx_lines) == MAX_AUX_METRIC_SERIES
    assert len(tnr_lines) == MAX_AUX_METRIC_SERIES
    assert (
        f'intermind_monty_executions_total{{outcome="{OVERFLOW_LABEL_VALUE}"}} {expected_overflow}'
        in rendered
    )
    assert (
        f'intermind_memtx_decisions_total{{decision="{OVERFLOW_LABEL_VALUE}"}} {expected_overflow}'
        in rendered
    )
    assert (
        f'intermind_tnr_runs_total{{state="{OVERFLOW_LABEL_VALUE}"}} {expected_overflow}'
        in rendered
    )

    # Verify control-character stripping, trimming, empty fallback, and 128-char truncation.
    reg_norm = IntermindMetricsRegistry(max_aux_series=8)
    noisy_label = "  bad\x00\n\x1f" + ("x" * 200)
    reg_norm.record_monty_execution(outcome=noisy_label, duration_seconds=0.1)
    reg_norm.record_memtx_decision(decision="   \x00\n  ")
    reg_norm.record_tnr_run(state="\x07committed\r\n")

    norm_rendered = reg_norm.render_prometheus()
    expected_truncated = ("bad" + ("x" * 200))[:MAX_LABEL_VALUE_LENGTH]
    assert f'intermind_monty_executions_total{{outcome="{expected_truncated}"}} 1' in norm_rendered
    assert 'intermind_memtx_decisions_total{decision="unknown"} 1' in norm_rendered
    assert 'intermind_tnr_runs_total{state="committed"} 1' in norm_rendered


# ---------------------------------------------------------------------------
# Version bump verification -> 1.23.0
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_v123_version_consistency() -> None:
    pyproject = tomllib.loads((HARNESS_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == "1.24.0"
    assert PLATFORM_VERSION == "1.24.0"

    card = build_harness_card(
        [],
        tool_manifest_hash="sha256:v123",
        signing_secret="test-card-secret-0123456789abcdef",
    )
    assert card.platform_version == "1.24.0"

    test_app = create_app(auth_secret=AUTH_SECRET, offline_vcr_demo=True)
    assert test_app.version == "1.24.0"
    tok = mint_auth_token(
        secret=AUTH_SECRET,
        workspace_id=WS_A,
        actor_id="viewer-v123",
        roles=("viewer",),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=test_app), base_url="http://test"
    ) as client:
        hz = await client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["version"] == "1.24.0"

        tnr_status = await client.get(
            "/api/v1/remediation/tnr/status",
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert tnr_status.status_code == 200
        assert tnr_status.json()["version"] == "1.24.0"
