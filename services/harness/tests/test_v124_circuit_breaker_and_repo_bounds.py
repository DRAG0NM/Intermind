"""Re-audit Wave 5 hardening tests for Intermind v1.24.0:

- M4-11: Fail-safe eviction in ``CostCircuitBreaker`` so flooding under-budget
  dummy workspaces/envs/workflows can never evict a previously tripped scope, and
  overflow fails closed (``mode="zero_llm"``, ``HARNESS_BUDGET_EXCEEDED``) when
  all tracked slots are tripped.
- M4-11: Bounded LRU caches (``_ws_revisions`` and ``_db_revision_cache``) on
  ``PgBiTemporalRepository``.
- Version bump consistency to 1.24.0.
"""

from __future__ import annotations

import tomllib
from collections import OrderedDict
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
from app.memory.pg_repo import MAX_CACHED_WORKSPACES, PgBiTemporalRepository
from app.shared.types import ErrorCode
from evals.harness_card import PLATFORM_VERSION, build_harness_card

HARNESS_ROOT = Path(__file__).resolve().parent.parent
WS_A = UUID("01944000-0000-7000-8000-000000000001")
AUTH_SECRET = "v124-wave5-auth-secret-material-9876543210"


# ---------------------------------------------------------------------------
# M4-11: CostCircuitBreaker fail-safe eviction
# ---------------------------------------------------------------------------


def test_circuit_breaker_clamps_bounds_parameters() -> None:
    breaker = CostCircuitBreaker(max_tracked_scopes=0, max_tracked_days=-5)
    assert breaker._max_tracked_scopes == 1
    assert breaker._max_tracked_days == 1

    default_breaker = CostCircuitBreaker()
    assert default_breaker._max_tracked_scopes == MAX_TRACKED_SCOPES
    assert default_breaker._max_tracked_days == MAX_TRACKED_DAYS


def test_circuit_breaker_flood_never_evicts_tripped_workspace_env_or_workflow() -> None:
    """Flooding max_tracked_scopes * 3 under-budget scopes MUST NOT evict tripped scopes."""
    max_scopes = 16
    policy = CircuitBreakerPolicy(
        workspace_budget_usd=5.0,
        env_budget_usd=10.0,
        workflow_budget_usd=1.0,
        daily_budget_usd=10_000.0,
        workspace_token_cap=1_000,
        workflow_token_cap=200,
    )
    breaker = CostCircuitBreaker(policy=policy, max_tracked_scopes=max_scopes)

    # Trip a workspace by spend, a workspace by tokens, an env by spend,
    # a workflow by spend, and a workflow by tokens.
    breaker.record_usage(
        workspace_id="ws-tripped-spend",
        env="env-tripped",
        workflow="wf-tripped-spend",
        cost_usd=10.5,
        tokens=10,
    )
    breaker.record_usage(
        workspace_id="ws-tripped-tok",
        env="env-ok",
        workflow="wf-tripped-tok",
        cost_usd=0.01,
        tokens=1_200,
    )

    # Sanity-check that all five tripped entries trigger zero_llm before the flood.
    assert (
        breaker.evaluate(
            workspace_id="ws-tripped-spend",
            env="fresh-env",
            workflow="fresh-wf",
            estimated_cost_usd=0.01,
        ).tripped_level
        == "workspace"
    )
    assert (
        breaker.evaluate(
            workspace_id="ws-tripped-tok",
            env="fresh-env",
            workflow="fresh-wf",
            estimated_cost_usd=0.0,
            estimated_tokens=1,
        ).tripped_level
        == "workspace"
    )
    assert (
        breaker.evaluate(
            workspace_id="fresh-ws",
            env="env-tripped",
            workflow="fresh-wf",
            estimated_cost_usd=0.01,
        ).tripped_level
        == "env"
    )
    assert (
        breaker.evaluate(
            workspace_id="ws-tripped-spend",
            env="fresh-env",
            workflow="wf-tripped-spend",
            estimated_cost_usd=0.01,
        ).mode
        == "zero_llm"
    )

    # Flood with max_scopes * 3 under-budget dummy workspaces, envs, and workflows.
    for i in range(max_scopes * 3):
        breaker.record_usage(
            workspace_id=f"dummy-ws-{i}",
            env=f"dummy-env-{i}",
            workflow=f"dummy-wf-{i}",
            cost_usd=0.001,
            tokens=1,
        )

    assert len(breaker._workspace_spend) == max_scopes
    assert len(breaker._workspace_tokens) == max_scopes
    assert len(breaker._env_spend) == max_scopes
    assert len(breaker._workflow_spend) == max_scopes
    assert len(breaker._workflow_tokens) == max_scopes
    assert set(breaker._workspace_spend.keys()) == set(breaker._workspace_tokens.keys())
    assert set(breaker._workflow_spend.keys()) == set(breaker._workflow_tokens.keys())
    assert breaker._workspace_overflow_tripped is False
    assert breaker._env_overflow_tripped is False
    assert breaker._workflow_overflow_tripped is False

    # Every tripped workspace/env/workflow MUST still be retained and blocked.
    ws_spend_dec = breaker.evaluate(
        workspace_id="ws-tripped-spend",
        env="dummy-env-0",
        workflow="fresh-wf",
        estimated_cost_usd=0.01,
    )
    assert ws_spend_dec.mode == "zero_llm"
    assert ws_spend_dec.tripped_level == "workspace"
    assert ws_spend_dec.error_code == ErrorCode.HARNESS_BUDGET_EXCEEDED

    ws_tok_dec = breaker.evaluate(
        workspace_id="ws-tripped-tok",
        env="dummy-env-0",
        workflow="fresh-wf",
        estimated_cost_usd=0.0,
        estimated_tokens=1,
    )
    assert ws_tok_dec.mode == "zero_llm"
    assert ws_tok_dec.tripped_level == "workspace"
    assert ws_tok_dec.error_code == ErrorCode.HARNESS_BUDGET_EXCEEDED

    env_dec = breaker.evaluate(
        workspace_id="fresh-ws",
        env="env-tripped",
        workflow="fresh-wf",
        estimated_cost_usd=0.01,
    )
    assert env_dec.mode == "zero_llm"
    assert env_dec.tripped_level == "env"
    assert env_dec.error_code == ErrorCode.HARNESS_BUDGET_EXCEEDED

    assert "ws-tripped-spend:wf-tripped-spend" in breaker._workflow_spend
    assert "ws-tripped-tok:wf-tripped-tok" in breaker._workflow_spend
    assert breaker._workflow_spend["ws-tripped-spend:wf-tripped-spend"] >= 10.5
    assert breaker._workflow_tokens["ws-tripped-tok:wf-tripped-tok"] >= 1_200

    # Under-budget fresh scope still runs in llm mode because non-tripped slots exist.
    fresh_dec = breaker.evaluate(
        workspace_id="brand-new-ws",
        env="brand-new-env",
        workflow="brand-new-wf",
        estimated_cost_usd=0.05,
        estimated_tokens=10,
    )
    assert fresh_dec.mode == "llm"


def test_circuit_breaker_all_slots_tripped_fails_closed_for_new_scopes() -> None:
    """When every slot is tripped, untracked scopes fail closed and tripped scopes stay tripped."""
    max_scopes = 8
    policy = CircuitBreakerPolicy(
        workspace_budget_usd=1.0,
        env_budget_usd=2.0,
        workflow_budget_usd=0.5,
        daily_budget_usd=10_000.0,
        workspace_token_cap=100,
        workflow_token_cap=50,
    )
    breaker = CostCircuitBreaker(policy=policy, max_tracked_scopes=max_scopes)

    # Fill every slot across workspace, env, and workflow with tripped entries.
    for i in range(max_scopes):
        breaker.record_usage(
            workspace_id=f"tripped-ws-{i}",
            env=f"tripped-env-{i}",
            workflow=f"tripped-wf-{i}",
            cost_usd=2.5,
            tokens=120,
        )

    # Attempting to record additional untracked scopes MUST NOT evict any tripped scope
    # and MUST flip all three overflow-tripped flags.
    for j in range(max_scopes * 2):
        breaker.record_usage(
            workspace_id=f"overflow-ws-{j}",
            env=f"overflow-env-{j}",
            workflow=f"overflow-wf-{j}",
            cost_usd=0.001,
            tokens=1,
        )

    assert breaker._workspace_overflow_tripped is True
    assert breaker._env_overflow_tripped is True
    assert breaker._workflow_overflow_tripped is True
    assert len(breaker._workspace_spend) == max_scopes
    assert len(breaker._env_spend) == max_scopes
    assert len(breaker._workflow_spend) == max_scopes

    # Every original tripped scope remains intact and blocked.
    for i in range(max_scopes):
        assert f"tripped-ws-{i}" in breaker._workspace_spend
        assert f"tripped-env-{i}" in breaker._env_spend
        assert f"tripped-ws-{i}:tripped-wf-{i}" in breaker._workflow_spend
        existing = breaker.evaluate(
            workspace_id=f"tripped-ws-{i}",
            env=f"tripped-env-{i}",
            workflow=f"tripped-wf-{i}",
            estimated_cost_usd=0.01,
        )
        assert existing.mode == "zero_llm"
        assert existing.tripped_level == "workspace"
        assert existing.error_code == ErrorCode.HARNESS_BUDGET_EXCEEDED

    # An untracked new workspace fails closed at workspace level.
    ws_overflow = breaker.evaluate(
        workspace_id="new-ws",
        env="tripped-env-0",
        workflow="new-wf",
        estimated_cost_usd=0.01,
    )
    assert ws_overflow.mode == "zero_llm"
    assert ws_overflow.tripped_level == "workspace"
    assert ws_overflow.error_code == ErrorCode.HARNESS_BUDGET_EXCEEDED
    assert ws_overflow.remaining_budgets_usd["workspace"] == 0.0

    # Even if a tracked workspace existed with headroom (verify per-level isolation),
    # env overflow and workflow overflow each fail closed at their own level.
    env_breaker = CostCircuitBreaker(
        policy=CircuitBreakerPolicy(
            workspace_budget_usd=100.0,
            env_budget_usd=1.0,
            workflow_budget_usd=100.0,
            daily_budget_usd=10_000.0,
        ),
        max_tracked_scopes=4,
    )
    for i in range(4):
        env_breaker.record_usage(
            workspace_id="shared-ws",
            env=f"full-env-{i}",
            workflow=f"wf-{i}",
            cost_usd=1.0,
        )
    env_breaker.record_usage(
        workspace_id="shared-ws",
        env="overflow-env",
        workflow="wf-overflow",
        cost_usd=0.01,
    )
    assert env_breaker._env_overflow_tripped is True
    env_res = env_breaker.evaluate(
        workspace_id="shared-ws",
        env="untracked-env",
        workflow="wf-0",
        estimated_cost_usd=0.01,
    )
    assert env_res.mode == "zero_llm"
    assert env_res.tripped_level == "env"
    assert env_res.error_code == ErrorCode.HARNESS_BUDGET_EXCEEDED
    assert env_res.remaining_budgets_usd["env"] == 0.0

    wf_breaker = CostCircuitBreaker(
        policy=CircuitBreakerPolicy(
            workspace_budget_usd=100.0,
            env_budget_usd=100.0,
            workflow_budget_usd=1.0,
            daily_budget_usd=10_000.0,
        ),
        max_tracked_scopes=4,
    )
    for i in range(4):
        wf_breaker.record_usage(
            workspace_id="shared-ws",
            env="shared-env",
            workflow=f"full-wf-{i}",
            cost_usd=1.0,
        )
    wf_breaker.record_usage(
        workspace_id="shared-ws",
        env="shared-env",
        workflow="overflow-wf",
        cost_usd=0.01,
    )
    assert wf_breaker._workflow_overflow_tripped is True
    wf_res = wf_breaker.evaluate(
        workspace_id="shared-ws",
        env="shared-env",
        workflow="untracked-wf",
        estimated_cost_usd=0.01,
    )
    assert wf_res.mode == "zero_llm"
    assert wf_res.tripped_level == "workflow"
    assert wf_res.error_code == ErrorCode.HARNESS_BUDGET_EXCEEDED
    assert wf_res.remaining_budgets_usd["workflow"] == 0.0


# ---------------------------------------------------------------------------
# M4-11: PgBiTemporalRepository bounded LRU revision caches
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_pg_repo_revision_caches_are_bounded_lru() -> None:
    """_ws_revisions and _db_revision_cache stay bounded at max_cached_workspaces."""
    assert MAX_CACHED_WORKSPACES == 4096

    class _FakeCursor:
        async def __aenter__(self) -> _FakeCursor:
            return self

        async def __aexit__(self, *args: Any) -> bool:
            return False

        async def execute(self, sql: str, params: Any = None) -> None:
            return None

        async def fetchone(self) -> tuple[int, float, float]:
            return (1, 100.0, 0.0)

    class _FakeTx:
        async def __aenter__(self) -> _FakeTx:
            return self

        async def __aexit__(self, *args: Any) -> bool:
            return False

    class _FakeConn:
        async def __aenter__(self) -> _FakeConn:
            return self

        async def __aexit__(self, *args: Any) -> bool:
            return False

        def transaction(self) -> _FakeTx:
            return _FakeTx()

        def cursor(self) -> _FakeCursor:
            return _FakeCursor()

    class _FakePool:
        def connection(self) -> _FakeConn:
            return _FakeConn()

    clamped_repo = PgBiTemporalRepository(pool=_FakePool(), max_cached_workspaces=0)
    assert clamped_repo._max_cached_workspaces == 1

    cap = 5
    repo = PgBiTemporalRepository(
        pool=_FakePool(),
        revision_ttl_sec=60.0,
        max_cached_workspaces=cap,
    )
    assert isinstance(repo._ws_revisions, OrderedDict)
    assert isinstance(repo._db_revision_cache, OrderedDict)

    workspaces = [f"01944000-0000-7000-8000-{i:012x}" for i in range(cap * 3)]

    for ws in workspaces:
        repo._bump_revision(ws)
        await repo.fetch_db_revision(ws)

    assert len(repo._ws_revisions) == cap
    assert len(repo._db_revision_cache) == cap
    # Oldest evicted, newest retained.
    assert workspaces[0] not in repo._ws_revisions
    assert workspaces[0] not in repo._db_revision_cache
    for ws in workspaces[-cap:]:
        assert ws in repo._ws_revisions
        assert ws in repo._db_revision_cache

    # Touching the oldest retained entry promotes it to MRU so the next insert evicts the second-oldest.
    oldest_retained = workspaces[-cap]
    second_oldest = workspaces[-cap + 1]
    repo._bump_revision(oldest_retained)
    # _bump_revision invalidates _db_revision_cache entry, re-populate and verify LRU on fetch_db_revision.
    await repo.fetch_db_revision(oldest_retained)
    new_ws = "01944000-0000-7000-8000-00000000ffff"
    repo._bump_revision(new_ws)
    await repo.fetch_db_revision(new_ws)

    assert len(repo._ws_revisions) == cap
    assert len(repo._db_revision_cache) == cap
    assert oldest_retained in repo._ws_revisions
    assert second_oldest not in repo._ws_revisions
    assert oldest_retained in repo._db_revision_cache
    assert second_oldest not in repo._db_revision_cache


# ---------------------------------------------------------------------------
# Version bump verification -> 1.24.0
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_v124_version_consistency() -> None:
    pyproject = tomllib.loads((HARNESS_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == "1.25.0"
    assert PLATFORM_VERSION == "1.25.0"

    card = build_harness_card(
        [],
        tool_manifest_hash="sha256:v124",
        signing_secret="test-card-secret-0123456789abcdef",
    )
    assert card.platform_version == "1.25.0"

    test_app = create_app(auth_secret=AUTH_SECRET, offline_vcr_demo=True)
    assert test_app.version == "1.25.0"
    tok = mint_auth_token(
        secret=AUTH_SECRET,
        workspace_id=WS_A,
        actor_id="viewer-v124",
        roles=("viewer",),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=test_app), base_url="http://test"
    ) as client:
        hz = await client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["version"] == "1.25.0"

        tnr_status = await client.get(
            "/api/v1/remediation/tnr/status",
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert tnr_status.status_code == 200
        assert tnr_status.json()["version"] == "1.25.0"
