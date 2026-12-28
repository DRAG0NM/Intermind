"""Hardening tests for v1.16.0:

- CostCircuitBreaker: non-finite/negative/bool fail-closed evaluation, strict
  record_usage validation, and bounded OrderedDict eviction caps.
- IncidentService: bounded max_incidents OrderedDict index with fingerprint
  pruning and PG-first write ordering (no phantom incidents on upsert failure).
- _cosine_similarity: NaN/Inf/overflow safety returning 0.0.
- Version bump to 1.16.0 across pyproject.toml, PLATFORM_VERSION, /healthz, and
  /api/v1/remediation/tnr/status.
"""

from __future__ import annotations

import asyncio
import math
import tomllib
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
import pytest

from app.api.auth import mint_auth_token
from app.api.main import create_app
from app.incident.circuit_breaker import (
    MAX_TRACKED_DAYS,
    MAX_TRACKED_SCOPES,
    CircuitBreakerPolicy,
    CostCircuitBreaker,
)
from app.incident.models import IncidentDTO
from app.incident.service import DEFAULT_MAX_INCIDENTS, IncidentService
from app.memory.retrievers import _cosine_similarity
from app.shared.types import ErrorCode
from evals.harness_card import PLATFORM_VERSION, build_harness_card

AUTH_SECRET = "test-v116-harness-auth-secret-32b!"
WS_A = UUID("11111111-1111-4111-8111-111111111111")


# ---------------------------------------------------------------------------
# 1. CostCircuitBreaker hardening
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_cost",
    [
        float("nan"),
        float("inf"),
        float("-inf"),
        -0.01,
        -100.0,
        True,
        False,
    ],
)
def test_circuit_breaker_evaluate_fails_closed_on_invalid_cost(bad_cost: Any) -> None:
    breaker = CostCircuitBreaker(
        CircuitBreakerPolicy(
            workspace_budget_usd=10.0,
            env_budget_usd=20.0,
            workflow_budget_usd=5.0,
            daily_budget_usd=50.0,
        )
    )
    decision = breaker.evaluate(
        workspace_id="ws-a",
        env="prod",
        workflow="auto_rca",
        estimated_cost_usd=bad_cost,
        estimated_tokens=100,
    )
    assert decision.mode == "zero_llm"
    assert decision.tripped_level == "workspace"
    assert decision.error_code == ErrorCode.HARNESS_BUDGET_EXCEEDED
    assert decision.reason == "Invalid or non-finite estimated budget input (fail-closed)"
    assert all(math.isfinite(v) for v in decision.remaining_budgets_usd.values())


@pytest.mark.parametrize("bad_tokens", [True, False, -1, -500])
def test_circuit_breaker_evaluate_fails_closed_on_invalid_tokens(
    bad_tokens: Any,
) -> None:
    breaker = CostCircuitBreaker()
    decision = breaker.evaluate(
        workspace_id="ws-a",
        env="prod",
        workflow="auto_rca",
        estimated_cost_usd=0.01,
        estimated_tokens=bad_tokens,
    )
    assert decision.mode == "zero_llm"
    assert decision.tripped_level == "workspace"
    assert decision.error_code == ErrorCode.HARNESS_BUDGET_EXCEEDED
    assert decision.reason == "Invalid or non-finite estimated budget input (fail-closed)"


def test_circuit_breaker_record_usage_rejects_non_finite_and_bool() -> None:
    breaker = CostCircuitBreaker()

    for bad_cost in (float("nan"), float("inf"), float("-inf"), True, False):
        with pytest.raises(ValueError):
            breaker.record_usage(
                workspace_id="ws-a",
                env="prod",
                workflow="auto_rca",
                cost_usd=bad_cost,  # type: ignore[arg-type]
                tokens=10,
            )

    for bad_tokens in (True, False):
        with pytest.raises(ValueError):
            breaker.record_usage(
                workspace_id="ws-a",
                env="prod",
                workflow="auto_rca",
                cost_usd=0.1,
                tokens=bad_tokens,
            )

    # Valid usage still records and allows normal LLM evaluation.
    breaker.record_usage(
        workspace_id="ws-a",
        env="prod",
        workflow="auto_rca",
        cost_usd=0.25,
        tokens=250,
    )
    decision = breaker.evaluate(
        workspace_id="ws-a",
        env="prod",
        workflow="auto_rca",
        estimated_cost_usd=0.25,
        estimated_tokens=250,
    )
    assert decision.mode == "llm"
    assert decision.remaining_budgets_usd["workspace"] == pytest.approx(4.5)


def test_circuit_breaker_bounded_ordered_dict_eviction() -> None:
    assert MAX_TRACKED_SCOPES == 4096
    assert MAX_TRACKED_DAYS == 90

    breaker = CostCircuitBreaker()
    assert isinstance(breaker._workspace_spend, OrderedDict)
    assert isinstance(breaker._workspace_tokens, OrderedDict)
    assert isinstance(breaker._env_spend, OrderedDict)
    assert isinstance(breaker._workflow_spend, OrderedDict)
    assert isinstance(breaker._workflow_tokens, OrderedDict)
    assert isinstance(breaker._daily_spend, OrderedDict)

    # Populate slightly past MAX_TRACKED_SCOPES and confirm MRU retention.
    for i in range(MAX_TRACKED_SCOPES):
        breaker.record_usage(
            workspace_id=f"ws-{i}",
            env=f"env-{i}",
            workflow=f"wf-{i}",
            cost_usd=0.001,
            tokens=1,
            day_key="2026-12-01",
        )
    # Touch ws-0 so it moves to MRU; ws-1 becomes the oldest.
    breaker.record_usage(
        workspace_id="ws-0",
        env="env-0",
        workflow="wf-0",
        cost_usd=0.001,
        tokens=1,
        day_key="2026-12-01",
    )
    for i in range(MAX_TRACKED_SCOPES, MAX_TRACKED_SCOPES + 5):
        breaker.record_usage(
            workspace_id=f"ws-{i}",
            env=f"env-{i}",
            workflow=f"wf-{i}",
            cost_usd=0.001,
            tokens=1,
            day_key="2026-12-01",
        )

    assert len(breaker._workspace_spend) == MAX_TRACKED_SCOPES
    assert len(breaker._workspace_tokens) == MAX_TRACKED_SCOPES
    assert len(breaker._env_spend) == MAX_TRACKED_SCOPES
    assert len(breaker._workflow_spend) == MAX_TRACKED_SCOPES
    assert len(breaker._workflow_tokens) == MAX_TRACKED_SCOPES
    assert "ws-0" in breaker._workspace_spend
    assert "ws-1" not in breaker._workspace_spend
    assert f"ws-{MAX_TRACKED_SCOPES + 4}" in breaker._workspace_spend

    # Populate past MAX_TRACKED_DAYS.
    base_day = datetime(2026, 1, 1, tzinfo=timezone.utc)
    for i in range(MAX_TRACKED_DAYS + 10):
        day = (base_day + timedelta(days=i)).strftime("%Y-%m-%d")
        breaker.record_usage(
            workspace_id="ws-daily",
            env="prod",
            workflow="auto_rca",
            cost_usd=0.01,
            tokens=10,
            day_key=day,
        )

    assert len(breaker._daily_spend) == MAX_TRACKED_DAYS
    assert "2026-01-01" not in breaker._daily_spend
    latest_day = (base_day + timedelta(days=MAX_TRACKED_DAYS + 9)).strftime("%Y-%m-%d")
    assert latest_day in breaker._daily_spend


# ---------------------------------------------------------------------------
# 2. IncidentService bounded index & PG-first write ordering
# ---------------------------------------------------------------------------


def test_incident_service_rejects_invalid_max_incidents() -> None:
    assert DEFAULT_MAX_INCIDENTS == 4096
    for bad in (0, -1, True, False):
        with pytest.raises(ValueError):
            IncidentService(max_incidents=bad)  # type: ignore[arg-type]


@pytest.mark.asyncio
async def test_incident_service_evicts_oldest_and_prunes_fingerprint() -> None:
    service = IncidentService(max_incidents=3)
    assert isinstance(service._incidents_by_id, OrderedDict)
    base = datetime(2026, 12, 25, 12, 0, tzinfo=timezone.utc)

    created: list[IncidentDTO] = []
    for i in range(3):
        inc = await service.ingest_alert(
            workspace_id=WS_A,
            alert_id=f"a-{i}",
            target_urn=f"urn:svc:api-{i}",
            title=f"High latency {i}",
            severity="critical",
            starts_at=base + timedelta(seconds=i),
            source_system="prometheus",
            alert_codes=(f"ERR_{i}",),
        )
        created.append(inc)

    assert len(service._incidents_by_id) == 3
    assert service.get_incident(created[0].incident_id) is not None
    assert created[0].fingerprint in service._active_by_fingerprint

    # Adding a 4th incident evicts incident 0 and prunes its fingerprint.
    fourth = await service.ingest_alert(
        workspace_id=WS_A,
        alert_id="a-3",
        target_urn="urn:svc:api-3",
        title="High latency 3",
        severity="critical",
        starts_at=base + timedelta(seconds=3),
        source_system="prometheus",
        alert_codes=("ERR_3",),
    )

    assert len(service._incidents_by_id) == 3
    assert service.get_incident(created[0].incident_id) is None
    assert created[0].fingerprint not in service._active_by_fingerprint
    assert service.get_incident(created[1].incident_id) is not None
    assert service.get_incident(fourth.incident_id) is not None

    # Registering an existing incident moves it to MRU so the next oldest (created[2])
    # is evicted instead of created[1].
    service.register_incident(created[1])
    fifth = service.open_incident(
        incident_id="inc_manual_5",
        workspace_id=WS_A,
        primary_urn="urn:svc:api-5",
        title="Manual 5",
        severity="p1",
        started_at=base + timedelta(seconds=5),
        alert_codes=("ERR_5",),
    )
    service.register_incident(fifth)

    assert len(service._incidents_by_id) == 3
    assert service.get_incident(created[1].incident_id) is not None
    assert service.get_incident(created[2].incident_id) is None
    assert created[2].fingerprint not in service._active_by_fingerprint
    assert service.get_incident("inc_manual_5") is not None


def test_incident_service_eviction_does_not_prune_newer_same_fingerprint() -> None:
    service = IncidentService(max_incidents=2)
    base = datetime(2026, 12, 25, 12, 0, tzinfo=timezone.utc)

    old_inc = service.open_incident(
        incident_id="inc_old",
        workspace_id=WS_A,
        primary_urn="urn:svc:shared",
        title="Shared symptom",
        severity="p1",
        started_at=base,
        alert_codes=("ERR_SHARED",),
    )
    newer_same_fp = service.open_incident(
        incident_id="inc_new",
        workspace_id=WS_A,
        primary_urn="urn:svc:shared",
        title="Shared symptom",
        severity="p1",
        started_at=base + timedelta(seconds=1),
        alert_codes=("ERR_SHARED",),
    )
    other = service.open_incident(
        incident_id="inc_other",
        workspace_id=WS_A,
        primary_urn="urn:svc:other",
        title="Other symptom",
        severity="p2",
        started_at=base + timedelta(seconds=2),
        alert_codes=("ERR_OTHER",),
    )

    assert old_inc.fingerprint == newer_same_fp.fingerprint
    service.register_incident(old_inc)
    service.register_incident(newer_same_fp)
    # Inserting `other` evicts `old_inc`, but fingerprint points to `newer_same_fp`.
    service.register_incident(other)

    assert service.get_incident("inc_old") is None
    assert service.get_incident("inc_new") is not None
    assert service._active_by_fingerprint[old_inc.fingerprint][0] == "inc_new"


class _FlakyPgRepo:
    def __init__(self) -> None:
        self.should_fail = True
        self.saved: list[IncidentDTO] = []

    async def upsert_incident(self, incident: IncidentDTO) -> None:
        await asyncio.sleep(0)
        if self.should_fail:
            raise RuntimeError("pg unavailable")
        self.saved.append(incident)


@pytest.mark.asyncio
async def test_incident_service_pg_first_prevents_phantom_incidents() -> None:
    repo = _FlakyPgRepo()
    service = IncidentService(pg_repo=repo)
    starts = datetime(2026, 12, 25, 13, 0, tzinfo=timezone.utc)
    fp = service.compute_fingerprint(
        workspace_id=WS_A,
        primary_urn="urn:svc:billing",
        alert_codes=("TIMEOUT",),
        symptom_key="Billing timeout",
    )

    with pytest.raises(RuntimeError, match="pg unavailable"):
        await service.ingest_alert(
            workspace_id=WS_A,
            alert_id="a-fail",
            target_urn="urn:svc:billing",
            title="Billing timeout",
            severity="critical",
            starts_at=starts,
            source_system="prometheus",
            alert_codes=("TIMEOUT",),
        )

    assert service.get_incident(f"inc_{fp[:12]}") is None
    assert fp not in service._active_by_fingerprint
    assert fp not in service._inflight
    assert repo.saved == []

    # Once PG recovers, a retry persists and indexes the incident cleanly.
    repo.should_fail = False
    inc = await service.ingest_alert(
        workspace_id=WS_A,
        alert_id="a-retry",
        target_urn="urn:svc:billing",
        title="Billing timeout",
        severity="critical",
        starts_at=starts + timedelta(seconds=1),
        source_system="prometheus",
        alert_codes=("TIMEOUT",),
    )
    assert len(repo.saved) == 1
    assert service.get_incident(inc.incident_id) is inc
    assert service._active_by_fingerprint[fp][0] == inc.incident_id


# ---------------------------------------------------------------------------
# 3. _cosine_similarity NaN/Inf safety
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("vec_a", "vec_b"),
    [
        ([float("nan"), 1.0], [1.0, 1.0]),
        ([1.0, 1.0], [float("nan"), 1.0]),
        ([float("inf"), 1.0], [1.0, 1.0]),
        ([1.0, 1.0], [float("-inf"), 1.0]),
        ([float("-inf"), float("inf")], [1.0, -1.0]),
        ([1e200, 1e200], [1e200, 1e200]),
        ([0.0, 0.0], [1.0, 1.0]),
        ([], []),
        ([1.0], [1.0, 2.0]),
    ],
)
def test_cosine_similarity_returns_zero_on_non_finite_or_invalid(
    vec_a: list[float],
    vec_b: list[float],
) -> None:
    score = _cosine_similarity(vec_a, vec_b)
    assert math.isfinite(score)
    assert score == 0.0


def test_cosine_similarity_finite_vectors_and_sorting() -> None:
    query = [1.0, 0.0]
    candidates = {
        "nan_vec": [float("nan"), 0.0],
        "inf_vec": [float("inf"), 0.0],
        "exact": [2.0, 0.0],
        "ortho": [0.0, 3.0],
        "opposite": [-1.0, 0.0],
    }
    scored = sorted(
        ((name, _cosine_similarity(query, vec)) for name, vec in candidates.items()),
        key=lambda item: item[1],
        reverse=True,
    )
    assert all(math.isfinite(score) for _, score in scored)
    assert scored[0] == ("exact", pytest.approx(1.0))
    assert scored[-1] == ("opposite", pytest.approx(-1.0))


# ---------------------------------------------------------------------------
# 4. Version bump verification -> 1.16.0
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_v116_version_reported_consistently() -> None:
    pyproject = tomllib.loads(
        (Path(__file__).resolve().parent.parent / "pyproject.toml").read_text(
            encoding="utf-8"
        )
    )
    assert pyproject["project"]["version"] == "1.30.0"
    assert PLATFORM_VERSION == "1.30.0"

    card = build_harness_card([], tool_manifest_hash="sha256:test")
    assert card.platform_version == "1.30.0"

    app = create_app(auth_secret=AUTH_SECRET)
    assert app.version == "1.30.0"
    token = mint_auth_token(
        secret=AUTH_SECRET,
        workspace_id=WS_A,
        actor_id="viewer-v116",
        roles=("viewer",),
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        hz = await client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["version"] == "1.30.0"

        tnr_status = await client.get(
            "/api/v1/remediation/tnr/status",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert tnr_status.status_code == 200
        assert tnr_status.json()["version"] == "1.30.0"
