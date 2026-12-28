"""Hardening tests for v1.17.0:

- TemporalRollbackService: MAX_ROLLBACK_HASHES cap in both build_rollback_plan
  and apply_in_memory, canonical UUID validation, and whitespace-padded hash
  consistency matching.
- CitationVerifier: reject self-loop causal edges even with valid evidence hash,
  and enforce MAX_CAUSAL_CHAIN_EDGES cap.
- InMemorySiteMindStore: reject oversized content_body (> 256 KiB), FIFO skill
  eviction that cleans _sections, and per-workspace negative lesson bounding.
- Version bump to 1.17.0 across pyproject.toml, PLATFORM_VERSION, /healthz, and
  /api/v1/remediation/tnr/status.
"""

from __future__ import annotations

import tomllib
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID

import httpx
import pytest

from app.api.auth import mint_auth_token
from app.api.main import create_app
from app.investigation.citation_verifier import (
    MAX_CAUSAL_CHAIN_EDGES,
    CitationVerifier,
    compute_evidence_provenance_hash,
)
from app.knowledge.public import CodeSkillDTO, SkillKind, SkillStatus
from app.knowledge.sitemind import (
    DEFAULT_MAX_LESSONS_PER_WORKSPACE,
    DEFAULT_MAX_SKILLS,
    MAX_SKILL_BODY_BYTES,
    InMemorySiteMindStore,
    NegativeLessonDTO,
)
from app.memory.models import BiTemporalFactDTO
from app.memory.rollback import MAX_ROLLBACK_HASHES, TemporalRollbackService
from app.shared.types import CausalEdge, EvidenceRef, MemTXZone, TaintLevel
from evals.harness_card import PLATFORM_VERSION, build_harness_card

AUTH_SECRET = "test-v117-harness-auth-secret-32b!"
WS_A = UUID("11111111-1111-4111-8111-111111111111")
WS_B = UUID("22222222-2222-4222-8222-222222222222")
T0 = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)


def _make_fact(
    *,
    workspace_id: UUID = WS_A,
    recorded_at: datetime = T0,
    provenance_hash: str = "sha256:poison_1",
) -> BiTemporalFactDTO:
    return BiTemporalFactDTO(
        workspace_id=workspace_id,
        entity_urn="urn:k8s:prod:checkout/deployment/checkout-api",
        fact_key="db.max_pool_size",
        fact_value={"value": 10},
        summary_text="Pool size changed",
        valid_from=recorded_at,
        recorded_at=recorded_at,
        memtx_zone=MemTXZone.VERIFIED,
        taint_level=TaintLevel.CLEAN,
        source_type="k8s_diff",
        author_actor="ci-bot",
        provenance_hash=provenance_hash,
    )


def _make_skill(
    *,
    slug: str,
    version: int = 1,
    workspace_id: UUID = WS_A,
    body: str = "## [sec-1.0] Overview\nValid body.\n",
) -> CodeSkillDTO:
    return CodeSkillDTO(
        workspace_id=workspace_id,
        skill_slug=slug,
        version=version,
        skill_kind=SkillKind.SOP_MARKDOWN,
        title=f"Runbook {slug}",
        description=f"Test SOP {slug}@v{version}",
        applies_to_urn="urn:*",
        content_body=body,
        content_sha256=CodeSkillDTO.compute_content_sha256(body),
        readonly_only=True,
        status=SkillStatus.ACTIVE,
        memtx_zone=MemTXZone.VERIFIED,
        author_actor="sre-test",
        provenance_hash=f"prov-{slug}-v{version}",
        created_at=T0,
    )


def _make_lesson(lesson_id: str, workspace_id: UUID = WS_A) -> NegativeLessonDTO:
    return NegativeLessonDTO(
        lesson_id=lesson_id,
        workspace_id=workspace_id,
        applies_to_urn="urn:*",
        title=f"Lesson {lesson_id}",
        anti_pattern="bad action",
        reason="breaks production",
        recommended_alternative="safe action",
    )


# ---------------------------------------------------------------------------
# 1. TemporalRollbackService hardening
# ---------------------------------------------------------------------------


def test_rollback_rejects_excessive_hashes_and_validates_uuid() -> None:
    svc = TemporalRollbackService()
    too_many = [f"sha256:{i:04d}" for i in range(MAX_ROLLBACK_HASHES + 1)]

    with pytest.raises(ValueError, match="exceeds maximum"):
        svc.build_rollback_plan(str(WS_A), T0, too_many)

    fact = _make_fact(recorded_at=T0 + timedelta(minutes=1))
    with pytest.raises(ValueError, match="exceeds maximum"):
        svc.apply_in_memory(
            [fact],
            workspace_id=str(WS_A),
            recorded_after=T0,
            provenance_hashes=too_many,
        )

    # Empty / whitespace-only hashes rejected in both paths
    with pytest.raises(ValueError, match="at least one hash"):
        svc.build_rollback_plan(str(WS_A), T0, ["   ", ""])
    with pytest.raises(ValueError, match="at least one hash"):
        svc.apply_in_memory(
            [fact],
            workspace_id=str(WS_A),
            recorded_after=T0,
            provenance_hashes=["   ", ""],
        )

    # Invalid workspace UUID rejected in apply_in_memory
    with pytest.raises(ValueError):
        svc.apply_in_memory(
            [fact],
            workspace_id="not-a-uuid",
            recorded_after=T0,
            provenance_hashes=["sha256:poison_1"],
        )

    # Exactly MAX_ROLLBACK_HASHES succeeds
    exact = [f"sha256:{i:04d}" for i in range(MAX_ROLLBACK_HASHES)]
    plan = svc.build_rollback_plan(f"  {str(WS_A).upper()}  ", T0, exact)
    assert plan.workspace_id == str(WS_A).lower()
    assert len(plan.provenance_hashes) == MAX_ROLLBACK_HASHES


def test_rollback_apply_in_memory_whitespace_and_uuid_case_consistency() -> None:
    svc = TemporalRollbackService()
    poisoned = _make_fact(
        recorded_at=T0 + timedelta(minutes=2),
        provenance_hash="sha256:bad_ws_pad",
    )
    poisoned_padded = _make_fact(
        recorded_at=T0 + timedelta(minutes=3),
        provenance_hash="  sha256:bad_ws_pad  ",
    )
    other_ws = _make_fact(
        workspace_id=WS_B,
        recorded_at=T0 + timedelta(minutes=2),
        provenance_hash="sha256:bad_ws_pad",
    )

    updated, affected = svc.apply_in_memory(
        [poisoned, poisoned_padded, other_ws],
        workspace_id=f"  {str(WS_A).upper()}  ",
        recorded_after=T0,
        provenance_hashes=["  sha256:bad_ws_pad  ", "   "],
        invalidated_at=T0 + timedelta(minutes=5),
    )
    assert affected == 2
    assert updated[0].invalidated_at is not None
    assert updated[0].memtx_zone == MemTXZone.QUARANTINED
    assert updated[0].taint_level == TaintLevel.BLOCKED
    assert updated[1].invalidated_at is not None
    assert updated[2].invalidated_at is None


# ---------------------------------------------------------------------------
# 2. CitationVerifier hardening
# ---------------------------------------------------------------------------


def test_citation_verifier_rejects_self_loop_even_with_valid_hash() -> None:
    verifier = CitationVerifier()
    urn = "urn:k8s:prod:checkout/deployment/checkout-api"
    raw_ev = EvidenceRef(
        evidenceId="ev_self_loop",
        source="k8s.deployment_diff",
        entityUrn=urn,
        summary="restart loop observed",
        tainted=False,
    )
    digest = compute_evidence_provenance_hash(raw_ev)
    ev = raw_ev.model_copy(update={"provenance_hash": digest})

    edge = CausalEdge(
        fromUrn=urn,
        toUrn=f"  {urn.upper()}  ",
        relation="causes_self",
        evidenceId="ev_self_loop",
    )

    # Local verification with required provenance hash
    res_local = verifier.verify([edge], [ev], require_provenance_hash=True)
    assert res_local.valid is False
    assert "ev_self_loop" in res_local.tampered_evidence_ids
    assert any("self-loop causal edge is not allowed" in err for err in res_local.errors)
    assert res_local.verified_edges[0].verified is False
    assert res_local.verified_edges[0].tainted is True

    # Authoritative verification
    res_auth = verifier.verify([edge], [ev], authoritative_evidence=[ev])
    assert res_auth.valid is False
    assert "ev_self_loop" in res_auth.tampered_evidence_ids
    assert any("self-loop causal edge is not allowed" in err for err in res_auth.errors)
    assert res_auth.verified_edges[0].verified is False
    assert res_auth.verified_edges[0].tainted is True


def test_citation_verifier_rejects_chain_exceeding_max_edges() -> None:
    verifier = CitationVerifier()
    chain = [
        CausalEdge(
            fromUrn=f"urn:k8s:prod:checkout/pod/api-{i}",
            toUrn=f"urn:k8s:prod:checkout/pod/api-{i + 1}",
            relation="propagates",
            evidenceId=f"ev_{i}",
        )
        for i in range(MAX_CAUSAL_CHAIN_EDGES + 1)
    ]
    res = verifier.verify(chain, [])
    assert res.valid is False
    assert res.verified_edges == []
    assert res.missing_evidence_ids == []
    assert res.tampered_evidence_ids == []
    assert res.errors == [
        f"causal_chain exceeds maximum of {MAX_CAUSAL_CHAIN_EDGES} edges"
    ]


# ---------------------------------------------------------------------------
# 3. InMemorySiteMindStore hardening
# ---------------------------------------------------------------------------


def test_sitemind_rejects_oversized_body_and_evicts_skills_and_sections() -> None:
    assert MAX_SKILL_BODY_BYTES == 256 * 1024
    assert DEFAULT_MAX_SKILLS == 1024
    assert DEFAULT_MAX_LESSONS_PER_WORKSPACE == 512

    store = InMemorySiteMindStore(max_skills=2, max_lessons_per_workspace=2)
    assert isinstance(store._skills, OrderedDict)

    oversized_body = "x" * (MAX_SKILL_BODY_BYTES + 1)
    with pytest.raises(ValueError, match="exceeds maximum"):
        store.register_skill(_make_skill(slug="too-big", body=oversized_body))

    # Multi-byte UTF-8 boundary check (2 bytes per char)
    utf8_oversized = "é" * ((MAX_SKILL_BODY_BYTES // 2) + 1)
    with pytest.raises(ValueError, match="exceeds maximum"):
        store.register_skill(_make_skill(slug="too-big-utf8", body=utf8_oversized))

    store.register_skill(_make_skill(slug="sop-1"))
    store.register_skill(_make_skill(slug="sop-2"))
    assert store.resolve_anchor(WS_A, "sop:sop-1@v1#sec-1.0") is not None

    # Adding a third skill evicts oldest ("sop-1") and cleans its _sections entry
    store.register_skill(_make_skill(slug="sop-3"))
    assert len(store._skills) == 2
    assert len(store._sections) == 2
    assert store.resolve_anchor(WS_A, "sop:sop-1@v1") is None
    assert (str(WS_A).lower(), "sop-1", 1) not in store._sections
    assert store.resolve_anchor(WS_A, "sop:sop-2@v1#sec-1.0") is not None
    assert store.resolve_anchor(WS_A, "sop:sop-3@v1#sec-1.0") is not None

    # Negative lessons bounded FIFO per workspace
    store.add_negative_lesson(_make_lesson("l1", WS_A))
    store.add_negative_lesson(_make_lesson("l2", WS_A))
    store.add_negative_lesson(_make_lesson("l3", WS_A))
    store.add_negative_lesson(_make_lesson("b1", WS_B))

    ws_a_lessons = store.list_negative_lessons(WS_A)
    ws_b_lessons = store.list_negative_lessons(WS_B)
    assert [item.lesson_id for item in ws_a_lessons] == ["l2", "l3"]
    assert [item.lesson_id for item in ws_b_lessons] == ["b1"]


# ---------------------------------------------------------------------------
# 4. Version bump verification -> 1.17.0
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_v117_version_reported_consistently() -> None:
    pyproject = tomllib.loads(
        (Path(__file__).resolve().parent.parent / "pyproject.toml").read_text(
            encoding="utf-8"
        )
    )
    assert pyproject["project"]["version"] == "1.27.0"
    assert PLATFORM_VERSION == "1.27.0"

    card = build_harness_card([], tool_manifest_hash="sha256:test")
    assert card.platform_version == "1.27.0"

    app = create_app(auth_secret=AUTH_SECRET)
    assert app.version == "1.27.0"
    token = mint_auth_token(
        secret=AUTH_SECRET,
        workspace_id=WS_A,
        actor_id="viewer-v117",
        roles=("viewer",),
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        hz = await client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["version"] == "1.27.0"

        tnr_status = await client.get(
            "/api/v1/remediation/tnr/status",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert tnr_status.status_code == 200
        assert tnr_status.json()["version"] == "1.27.0"
