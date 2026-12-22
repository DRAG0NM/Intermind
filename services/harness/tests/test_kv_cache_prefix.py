"""Tests for 4-segment KV-Cache prompt prefix stability."""

from __future__ import annotations

from app.gateway.prompt_prefix import (
    CodeModeStubSpec,
    KVCachePromptBuilder,
    SOPIndexEntry,
)


def _builder() -> KVCachePromptBuilder:
    return KVCachePromptBuilder(
        codemode_stubs=[
            CodeModeStubSpec(
                name="metrics.query_range",
                signature="(promql: str, window_sec: int) -> dict",
                description="Read-only Prometheus range query.",
            ),
            CodeModeStubSpec(
                name="k8s.get_deployment_diff",
                signature="(urn: str, rev_a: str, rev_b: str) -> dict",
                description="Read-only deployment revision diff.",
            ),
        ],
        sop_index=[
            SOPIndexEntry(
                slug="sop-k8s-pg-pool",
                version=1,
                applies_to_urn="urn:k8s:*",
                summary="Check pg_active_conns_ratio against recent deployment pool changes.",
            ),
        ],
    )


def test_static_prefix_hash_invariant_across_dynamic_incidents_and_timestamps() -> None:
    builder = _builder()
    p1 = builder.build(
        incident_id="inc_001",
        timestamp_iso="2026-12-22T05:00:00Z",
        evidence_items=[{"evidenceId": "ev_1", "value": 0.98}],
    )
    p2 = builder.build(
        incident_id="inc_999",
        timestamp_iso="2027-01-15T18:42:11Z",
        evidence_items=[
            {"evidenceId": "ev_2", "value": 0.42},
            {"evidenceId": "ev_3", "note": "completely different incident"},
        ],
    )

    assert p1.static_prefix_hash() == p2.static_prefix_hash()
    assert p1.static_prefix == p2.static_prefix
    assert p1.dynamic_evidence != p2.dynamic_evidence


def test_segment_order_places_dynamic_evidence_strictly_last() -> None:
    builder = _builder()
    prompt = builder.build(
        incident_id="inc_order_check",
        timestamp_iso="2026-12-22T05:10:00Z",
        evidence_items=[{"evidenceId": "ev_abc", "summary": "alert spike"}],
    )
    full = prompt.render_full_prompt()
    idx_sys = full.index("[SEGMENT 1: STATIC SYSTEM]")
    idx_stubs = full.index("[SEGMENT 2: STATIC CODEMODE STUBS]")
    idx_sop = full.index("[SEGMENT 3: STATIC SOP INDEX]")
    idx_dyn = full.index("[SEGMENT 4: DYNAMIC EVIDENCE]")

    assert idx_sys < idx_stubs < idx_sop < idx_dyn
    assert "inc_order_check" not in prompt.static_prefix
    assert "2026-12-22T05:10:00Z" not in prompt.static_prefix
    assert "inc_order_check" in prompt.dynamic_evidence
