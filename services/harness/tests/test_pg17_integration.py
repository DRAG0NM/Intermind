"""Live PostgreSQL 17 integration tests for Intermind v1.2 harness.

Auto-skips cleanly whenever ``INTERMIND_TEST_PG_URL`` is unset so normal offline
``pytest`` runs remain fast and green.

When ``INTERMIND_TEST_PG_URL`` IS set, executes real SQL against PG 17 verifying:
1. ``PgBiTemporalRepository.upsert_fact`` + ``query_as_of`` (02:00Z -> 250, Now -> 100)
2. Out-of-order stale write rejection (``new.valid_from < active.valid_from``)
3. ``FORCE RLS`` cross-tenant isolation (``WS_A`` vs ``WS_B``)
4. ``TemporalRollback`` preserving pre-rollback history via ``as_of_system_time``
5. ``harness.sleep_consolidation_runs`` insert & RLS isolation
"""

from __future__ import annotations

import asyncio
import json
import os
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import pytest

from app.incident.public import IncidentService, PgIncidentRepository
from app.investigation.public import (
    IdempotencyConflictError,
    InvariantCheck,
    PgTNRLedgerStore,
    TNRContract,
    TNRLedgerLeaseLostError,
    TNRReconciliationConflictError,
    TNRReconciliationNotFoundError,
    TNRSagaResult,
    TNRSagaRunner,
    TNRState,
    compute_args_hash,
)
from app.memory.public import (
    HippoRAGRetriever,
    PgBiTemporalRepository,
    SleepConsolidationWorker,
    TemporalRollbackService,
    build_demo_sleep_episodes,
)

_PG_URL = os.getenv("INTERMIND_TEST_PG_URL", "").strip()

pytestmark = [
    pytest.mark.skipif(
        not _PG_URL,
        reason="INTERMIND_TEST_PG_URL not set; skipping live PostgreSQL 17 integration tests.",
    ),
    pytest.mark.asyncio,
]

T_0000 = datetime(2026, 12, 22, 0, 0, 0, tzinfo=timezone.utc)
T_0200 = datetime(2026, 12, 22, 2, 0, 0, tzinfo=timezone.utc)
T_0441 = datetime(2026, 12, 22, 4, 41, 0, tzinfo=timezone.utc)


async def _open_repo() -> PgBiTemporalRepository:
    repo = PgBiTemporalRepository(database_url=_PG_URL, min_size=1, max_size=4)
    await repo.open()
    return repo


async def _maybe_set_non_superuser_role(cur) -> None:
    """If connected as a superuser, drop to harness_role so FORCE RLS is strictly tested."""
    await cur.execute("SELECT current_setting('is_superuser')")
    is_su = (await cur.fetchone())[0]
    if is_su == "on":
        await cur.execute("SELECT 1 FROM pg_roles WHERE rolname = 'harness_role'")
        if await cur.fetchone() is not None:
            await cur.execute("SET LOCAL ROLE harness_role")


async def test_pg17_upsert_fact_and_query_as_of() -> None:
    ws_a = str(uuid4())
    urn = f"urn:k8s:prod:checkout/deployment/checkout-api-{uuid4().hex[:8]}"
    repo = await _open_repo()
    try:
        v1 = await repo.upsert_fact(
            workspace_id=ws_a,
            entity_urn=urn,
            fact_key="db.max_pool_size",
            fact_value={"value": 250, "rev": "rev41"},
            summary_text="checkout-api db.max_pool_size=250 (rev41)",
            valid_from=T_0000,
            provenance_hash=f"sha256:rev41_{uuid4().hex[:8]}",
            evidence_refs=["ev_rev41"],
        )
        v2 = await repo.upsert_fact(
            workspace_id=ws_a,
            entity_urn=urn,
            fact_key="db.max_pool_size",
            fact_value={"value": 100, "rev": "rev42"},
            summary_text="checkout-api db.max_pool_size=100 (rev42)",
            valid_from=T_0441,
            provenance_hash=f"sha256:rev42_{uuid4().hex[:8]}",
            evidence_refs=["ev_rev42"],
        )
        assert v1.id != v2.id

        at_0200 = await repo.query_as_of(ws_a, urn, T_0200, fact_key="db.max_pool_size")
        assert len(at_0200) == 1
        assert at_0200[0].fact_value["value"] == 250
        assert at_0200[0].valid_to == T_0441

        now_utc = datetime.now(timezone.utc)
        at_now = await repo.query_as_of(ws_a, urn, max(now_utc, T_0441), fact_key="db.max_pool_size")
        assert len(at_now) == 1
        assert at_now[0].fact_value["value"] == 100
        assert at_now[0].valid_to is None
    finally:
        await repo.close()


async def test_pg17_rejects_out_of_order_stale_write() -> None:
    ws_a = str(uuid4())
    urn = f"urn:k8s:prod:checkout/deployment/stale-{uuid4().hex[:8]}"
    repo = await _open_repo()
    try:
        await repo.upsert_fact(
            workspace_id=ws_a,
            entity_urn=urn,
            fact_key="db.max_pool_size",
            fact_value={"value": 100, "rev": "rev42"},
            summary_text="active version at 04:41Z",
            valid_from=T_0441,
            provenance_hash=f"sha256:active_{uuid4().hex[:8]}",
        )
        with pytest.raises(ValueError, match="Out-of-order stale write rejected"):
            await repo.upsert_fact(
                workspace_id=ws_a,
                entity_urn=urn,
                fact_key="db.max_pool_size",
                fact_value={"value": 250, "rev": "rev41"},
                summary_text="stale write at 02:00Z",
                valid_from=T_0200,
                provenance_hash=f"sha256:stale_{uuid4().hex[:8]}",
            )

        active = await repo.get_active_facts(ws_a, urn)
        assert len(active) == 1
        assert active[0].fact_value["value"] == 100
    finally:
        await repo.close()


async def test_pg17_force_rls_cross_tenant_isolation() -> None:
    ws_a = str(uuid4())
    ws_b = str(uuid4())
    urn = f"urn:k8s:prod:shared/deployment/rls-probe-{uuid4().hex[:8]}"
    repo = await _open_repo()
    try:
        await repo.upsert_fact(
            workspace_id=ws_a,
            entity_urn=urn,
            fact_key="db.max_pool_size",
            fact_value={"value": 250},
            summary_text="tenant A secret config",
            valid_from=T_0000,
            provenance_hash=f"sha256:wsa_{uuid4().hex[:8]}",
        )
        await repo.upsert_fact(
            workspace_id=ws_b,
            entity_urn=urn,
            fact_key="db.max_pool_size",
            fact_value={"value": 42},
            summary_text="tenant B config",
            valid_from=T_0000,
            provenance_hash=f"sha256:wsb_{uuid4().hex[:8]}",
        )

        # Repository-level isolation
        rows_a = await repo.get_active_facts(ws_a, urn)
        rows_b = await repo.get_active_facts(ws_b, urn)
        assert [r.fact_value["value"] for r in rows_a] == [250]
        assert [r.fact_value["value"] for r in rows_b] == [42]

        # Direct SQL FORCE RLS verification without workspace_id WHERE filter
        pool = repo._require_pool()
        async with pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    await _maybe_set_non_superuser_role(cur)
                    await cur.execute(f"SET LOCAL app.current_workspace_id = '{ws_b}'")
                    await cur.execute(
                        "SELECT workspace_id::text, fact_value FROM harness.bi_temporal_facts WHERE entity_urn = %s",
                        (urn,),
                    )
                    visible = await cur.fetchall()
                    assert len(visible) == 1
                    assert visible[0][0] == ws_b
    finally:
        await repo.close()


async def test_pg17_temporal_rollback_preserves_pre_rollback_history() -> None:
    ws_a = str(uuid4())
    urn = f"urn:k8s:prod:checkout/deployment/rb-{uuid4().hex[:8]}"
    poison_hash = f"sha256:poison_{uuid4().hex[:8]}"
    repo = await _open_repo()
    try:
        pool = repo._require_pool()
        async with pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    await cur.execute("SELECT now()")
                    db_now = (await cur.fetchone())[0]

        recorded_at = db_now - timedelta(seconds=10)
        as_of_before_rollback = db_now - timedelta(seconds=5)

        await repo.upsert_fact(
            workspace_id=ws_a,
            entity_urn=urn,
            fact_key="db.max_pool_size",
            fact_value={"value": 100},
            summary_text="poisoned change",
            valid_from=T_0441,
            provenance_hash=poison_hash,
            recorded_at=recorded_at,
        )

        rollback_svc = TemporalRollbackService()
        affected = await rollback_svc.execute_rollback(
            repo,
            workspace_id=ws_a,
            recorded_after=recorded_at - timedelta(seconds=1),
            provenance_hashes=[poison_hash],
        )
        assert affected == 1

        # Current view excludes invalidated fact.
        current_view = await repo.query_as_of(ws_a, urn, T_0441, fact_key="db.max_pool_size")
        assert current_view == []

        # Historical system-time view BEFORE rollback preserves the original row.
        pre_rb_view = await repo.query_as_of(
            ws_a,
            urn,
            T_0441,
            as_of_system_time=as_of_before_rollback,
            fact_key="db.max_pool_size",
        )
        assert len(pre_rb_view) == 1
        assert pre_rb_view[0].fact_value["value"] == 100
        assert pre_rb_view[0].invalidated_at is None
    finally:
        await repo.close()


async def test_pg17_sleep_consolidation_runs_insert_and_rls_isolation() -> None:
    ws_a = str(uuid4())
    ws_b = str(uuid4())
    run_id_a = f"sleep_test_a_{uuid4().hex[:10]}"
    run_id_b = f"sleep_test_b_{uuid4().hex[:10]}"
    repo = await _open_repo()
    try:
        pool = repo._require_pool()
        async with pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    await _maybe_set_non_superuser_role(cur)
                    await cur.execute(f"SET LOCAL app.current_workspace_id = '{ws_a}'")
                    await cur.execute(
                        "INSERT INTO harness.sleep_consolidation_runs ("
                        "  workspace_id, run_id, status, episodes_processed, facts_promoted, report_payload"
                        ") VALUES (%s, %s, 'completed', 3, 2, %s::jsonb)",
                        (ws_a, run_id_a, json.dumps({"ws": "a"})),
                    )
        async with pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    await _maybe_set_non_superuser_role(cur)
                    await cur.execute(f"SET LOCAL app.current_workspace_id = '{ws_b}'")
                    await cur.execute(
                        "INSERT INTO harness.sleep_consolidation_runs ("
                        "  workspace_id, run_id, status, episodes_processed, facts_promoted, report_payload"
                        ") VALUES (%s, %s, 'dry_run', 1, 0, %s::jsonb)",
                        (ws_b, run_id_b, json.dumps({"ws": "b"})),
                    )

        # Cross-tenant isolation: WS_A cannot see WS_B's sleep run.
        async with pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    await _maybe_set_non_superuser_role(cur)
                    await cur.execute(f"SET LOCAL app.current_workspace_id = '{ws_a}'")
                    await cur.execute(
                        "SELECT run_id FROM harness.sleep_consolidation_runs WHERE run_id = ANY(%s::text[])",
                        ([run_id_a, run_id_b],),
                    )
                    visible_a = [row[0] for row in await cur.fetchall()]
                    assert visible_a == [run_id_a]
    finally:
        await repo.close()


async def test_pg17_true_bitemporal_system_time_history_not_overwritten() -> None:
    """H2-12: Querying (valid=Jan7, system=Jan2) returns v1 after v2 lands on Jan10."""
    ws_a = str(uuid4())
    urn = f"urn:k8s:prod:checkout/deployment/bitemp-sys-{uuid4().hex[:8]}"
    jan1 = datetime(2026, 1, 1, tzinfo=timezone.utc)
    jan2 = datetime(2026, 1, 2, tzinfo=timezone.utc)
    jan5 = datetime(2026, 1, 5, tzinfo=timezone.utc)
    jan7 = datetime(2026, 1, 7, tzinfo=timezone.utc)
    jan10 = datetime(2026, 1, 10, tzinfo=timezone.utc)

    repo = await _open_repo()
    try:
        rev0 = repo.revision(ws_a)
        await repo.upsert_fact(
            workspace_id=ws_a,
            entity_urn=urn,
            fact_key="db.max_pool_size",
            fact_value={"v": "v1", "pool": 250},
            summary_text="v1 active from Jan1",
            valid_from=jan1,
            recorded_at=jan1,
            provenance_hash=f"sha256:v1_{uuid4().hex[:8]}",
        )
        assert repo.revision(ws_a) == rev0 + 1

        await repo.upsert_fact(
            workspace_id=ws_a,
            entity_urn=urn,
            fact_key="db.max_pool_size",
            fact_value={"v": "v2", "pool": 100},
            summary_text="v2 effective Jan5 recorded Jan10",
            valid_from=jan5,
            recorded_at=jan10,
            provenance_hash=f"sha256:v2_{uuid4().hex[:8]}",
        )
        assert repo.revision(ws_a) == rev0 + 2

        # Historical system-time view (valid=Jan7, system=Jan2) MUST still return v1!
        as_of_jan2 = await repo.query_as_of(
            ws_a,
            urn,
            as_of_valid_time=jan7,
            as_of_system_time=jan2,
            fact_key="db.max_pool_size",
        )
        assert len(as_of_jan2) == 1
        assert as_of_jan2[0].fact_value["v"] == "v1"
        assert as_of_jan2[0].valid_to is None

        # Current system-time view at valid=Jan3 sees closed v1 [Jan1, Jan5).
        as_of_jan3_now = await repo.query_as_of(
            ws_a,
            urn,
            as_of_valid_time=datetime(2026, 1, 3, tzinfo=timezone.utc),
            fact_key="db.max_pool_size",
        )
        assert len(as_of_jan3_now) == 1
        assert as_of_jan3_now[0].fact_value["v"] == "v1"
        assert as_of_jan3_now[0].valid_to == jan5

        # Current system-time view at valid=Jan7 sees v2.
        as_of_jan7_now = await repo.query_as_of(
            ws_a,
            urn,
            as_of_valid_time=jan7,
            fact_key="db.max_pool_size",
        )
        assert len(as_of_jan7_now) == 1
        assert as_of_jan7_now[0].fact_value["v"] == "v2"
        assert as_of_jan7_now[0].valid_to is None
    finally:
        await repo.close()


async def test_pg17_concurrent_upserts_produce_single_active_row() -> None:
    """H2-12: 12 concurrent upsert_fact calls serialize via advisory lock -> exactly 1 active row."""
    import asyncio

    ws_a = str(uuid4())
    urn = f"urn:k8s:prod:checkout/deployment/concurrent-{uuid4().hex[:8]}"
    base_vf = datetime(2026, 2, 1, 0, 0, 0, tzinfo=timezone.utc)

    repo = await _open_repo()
    try:
        async def _worker(idx: int) -> None:
            await repo.upsert_fact(
                workspace_id=ws_a,
                entity_urn=urn,
                fact_key="db.max_pool_size",
                fact_value={"worker": idx, "pool": 100 + idx},
                summary_text=f"concurrent write {idx}",
                valid_from=base_vf,
                provenance_hash=f"sha256:conc_{idx}_{uuid4().hex[:6]}",
            )

        await asyncio.gather(*(_worker(i) for i in range(12)))

        active = await repo.get_active_facts(ws_a, urn)
        assert len(active) == 1
        assert active[0].valid_to is None
        assert active[0].invalidated_at is None
    finally:
        await repo.close()


async def test_pg17_two_tnr_runners_never_double_execute() -> None:
    """H2-10: Two separate TNRSagaRunner instances sharing PG 17 never double-execute."""
    ws_a = str(uuid4())
    idem_key = f"idem_multi_worker_{uuid4().hex[:10]}"
    store_1 = PgTNRLedgerStore(
        database_url=_PG_URL,
        owner_instance="worker-1",
        min_size=1,
        max_size=4,
    )
    store_2 = PgTNRLedgerStore(
        database_url=_PG_URL,
        owner_instance="worker-2",
        min_size=1,
        max_size=4,
    )
    await store_1.open()
    await store_2.open()
    try:
        runner_1 = TNRSagaRunner(pg_ledger_store=store_1)
        runner_2 = TNRSagaRunner(pg_ledger_store=store_2)

        contract = TNRContract(
            capability="k8s.rollout_rollback",
            risk_level="write",
            requires_hitl=False,
            pre_snapshot_tool="k8s.snapshot_deployment",
            rollback_tool="k8s.restore_snapshot",
            observation_window_sec=10,
            rollback_timeout_sec=5.0,
            invariant_checks=[InvariantCheck(metric="p99_latency_ms", op="<", threshold=500.0)],
        )

        execute_calls = 0

        async def _dry_run(v: str) -> dict[str, object]:
            return {"ok": True, "summary": f"validated {v}"}

        async def _snapshot(v: str) -> str:
            return f"snap_{v}"

        async def _execute(k: str, v: str) -> dict[str, object]:
            nonlocal execute_calls
            execute_calls += 1
            await asyncio.sleep(0.08)
            return {"ok": True, "key": k, "target": v}

        async def _observe() -> dict[str, float]:
            return {"p99_latency_ms": 110.0}

        async def _rollback(snap: str) -> dict[str, object]:
            return {"ok": True, "restored": snap}

        args_hash = compute_args_hash({"namespace": "checkout"})
        r1, r2 = await asyncio.gather(
            runner_1.run(
                txn_id="tnr_mw_1",
                workspace_id=ws_a,
                contract=contract,
                idempotency_key=idem_key,
                target_version="checkout-api:rev41",
                args_hash=args_hash,
                dry_run_fn=_dry_run,
                snapshot_fn=_snapshot,
                execute_fn=_execute,
                observe_fn=_observe,
                rollback_fn=_rollback,
                simulated=False,
            ),
            runner_2.run(
                txn_id="tnr_mw_2",
                workspace_id=ws_a,
                contract=contract,
                idempotency_key=idem_key,
                target_version="checkout-api:rev41",
                args_hash=args_hash,
                dry_run_fn=_dry_run,
                snapshot_fn=_snapshot,
                execute_fn=_execute,
                observe_fn=_observe,
                rollback_fn=_rollback,
                simulated=False,
            ),
        )

        assert execute_calls == 1
        assert r1.state == TNRState.SUCCEEDED
        assert r2.state == TNRState.SUCCEEDED
        assert {r1.idempotent_replay, r2.idempotent_replay} == {False, True}

        # Replay on runner_2 with a DIFFERENT target_version / payload MUST raise 409 conflict!
        with pytest.raises(IdempotencyConflictError):
            await runner_2.run(
                txn_id="tnr_mw_conflict",
                workspace_id=ws_a,
                contract=contract,
                idempotency_key=idem_key,
                target_version="checkout-api:rev99",
                args_hash=args_hash,
                dry_run_fn=_dry_run,
                snapshot_fn=_snapshot,
                execute_fn=_execute,
                observe_fn=_observe,
                rollback_fn=_rollback,
                simulated=False,
            )
        assert execute_calls == 1
    finally:
        await store_1.close()
        await store_2.close()


async def test_pg17_incidents_and_tnr_proposals_rls_isolation() -> None:
    """H2-23 & H2-10: FORCE RLS isolates harness.incidents and harness.tnr_proposals across workspaces."""
    ws_a = str(uuid4())
    ws_b = str(uuid4())
    inc_id_a = f"inc_rls_a_{uuid4().hex[:8]}"
    inc_id_b = f"inc_rls_b_{uuid4().hex[:8]}"
    prop_id_a = f"prop_rls_a_{uuid4().hex[:8]}"
    prop_id_b = f"prop_rls_b_{uuid4().hex[:8]}"

    inc_repo = PgIncidentRepository(database_url=_PG_URL, min_size=1, max_size=4)
    tnr_store = PgTNRLedgerStore(database_url=_PG_URL, min_size=1, max_size=4)
    await inc_repo.open()
    await tnr_store.open()
    try:
        inc_svc = IncidentService()
        inc_a = inc_svc.open_incident(
            incident_id=inc_id_a,
            workspace_id=UUID(ws_a),
            primary_urn="urn:k8s:prod:checkout/deployment/checkout-api",
            title="Tenant A checkout outage",
            severity="p1",
            started_at=T_0441,
        )
        inc_b = inc_svc.open_incident(
            incident_id=inc_id_b,
            workspace_id=UUID(ws_b),
            primary_urn="urn:k8s:prod:billing/deployment/billing-api",
            title="Tenant B billing latency",
            severity="p2",
            started_at=T_0441,
        )
        await inc_repo.upsert_incident(inc_a)
        await inc_repo.upsert_incident(inc_b)

        # Repository-level isolation for incidents.
        assert await inc_repo.get_incident(ws_a, inc_id_a) is not None
        assert await inc_repo.get_incident(ws_a, inc_id_b) is None
        assert [i.incident_id for i in await inc_repo.list_incidents(ws_a)] == [inc_id_a]
        assert [i.incident_id for i in await inc_repo.list_incidents(ws_b)] == [inc_id_b]

        # Persist proposals for both tenants.
        await tnr_store.create_proposal(
            workspace_id=ws_a,
            proposal_id=prop_id_a,
            incident_id=inc_id_a,
            txn_id="tnr_a_1",
            requested_by="alice",
            capability="k8s.rollout_rollback",
            target_urn=inc_a.primary_urn,
            target_version="checkout-api:rev41",
            args_hash=compute_args_hash(),
        )
        await tnr_store.create_proposal(
            workspace_id=ws_b,
            proposal_id=prop_id_b,
            incident_id=inc_id_b,
            txn_id="tnr_b_1",
            requested_by="carol",
            capability="k8s.rollout_rollback",
            target_urn=inc_b.primary_urn,
            target_version="billing-api:rev11",
            args_hash=compute_args_hash(),
        )
        approved = await tnr_store.mark_approved(
            workspace_id=ws_a,
            proposal_id=prop_id_a,
            approved_by="bob",
        )
        assert approved is not None
        assert approved.status == "approved"
        assert approved.approved_by == "bob"

        # Repository-level isolation for proposals.
        assert await tnr_store.get_proposal(workspace_id=ws_a, proposal_id=prop_id_a) is not None
        assert await tnr_store.get_proposal(workspace_id=ws_a, proposal_id=prop_id_b) is None

        # Direct SQL FORCE RLS check WITHOUT workspace_id WHERE clause.
        pool = inc_repo._require_pool()
        async with pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    await _maybe_set_non_superuser_role(cur)
                    await cur.execute(f"SET LOCAL app.current_workspace_id = '{ws_b}'")
                    await cur.execute(
                        "SELECT incident_id FROM harness.incidents WHERE incident_id = ANY(%s::text[])",
                        ([inc_id_a, inc_id_b],),
                    )
                    assert [r[0] for r in await cur.fetchall()] == [inc_id_b]

                    await cur.execute(
                        "SELECT proposal_id FROM harness.tnr_proposals WHERE proposal_id = ANY(%s::text[])",
                        ([prop_id_a, prop_id_b],),
                    )
                    assert [r[0] for r in await cur.fetchall()] == [prop_id_b]
    finally:
        await inc_repo.close()
        await tnr_store.close()


async def test_pg17_sleep_worker_records_sleep_run_row() -> None:
    """M2-05: SleepConsolidationWorker persists completed run row into harness.sleep_consolidation_runs."""
    ws_a = str(uuid4())
    repo = await _open_repo()
    try:
        worker = SleepConsolidationWorker(store=repo)
        report = await worker.consolidate(
            ws_a,
            build_demo_sleep_episodes(UUID(ws_a)),
            min_recurrence=1,
            untrusted_input=False,
        )
        pool = repo._require_pool()
        async with pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    await _maybe_set_non_superuser_role(cur)
                    await cur.execute(f"SET LOCAL app.current_workspace_id = '{ws_a}'")
                    await cur.execute(
                        "SELECT run_id, status, episodes_processed, facts_blocked "
                        "FROM harness.sleep_consolidation_runs WHERE run_id = %s",
                        (report.run_id,),
                    )
                    row = await cur.fetchone()
                    assert row is not None
                    assert row[0] == report.run_id
                    assert row[1] == "completed"
                    assert row[2] == 3
                    assert row[3] == 1
    finally:
        await repo.close()


async def test_pg17_tnr_stale_owner_cannot_overwrite_after_lease_expiry() -> None:
    """H3-07: After worker A's lease expires and worker B reclaims with lease_epoch+1, stale worker A raises TNRLedgerLeaseLostError."""
    ws_a = str(uuid4())
    idem_key = f"idem_fence_{uuid4().hex[:10]}"
    fingerprint = f"fp_{uuid4().hex[:10]}"

    store_a = PgTNRLedgerStore(
        database_url=_PG_URL,
        owner_instance="worker-A",
        lease_seconds=2.0,
        min_size=1,
        max_size=4,
    )
    store_b = PgTNRLedgerStore(
        database_url=_PG_URL,
        owner_instance="worker-B",
        lease_seconds=30.0,
        min_size=1,
        max_size=4,
    )
    await store_a.open()
    await store_b.open()
    try:
        claim_a = await store_a.claim_or_load(
            workspace_id=ws_a,
            idempotency_key=idem_key,
            request_fingerprint=fingerprint,
            txn_id="tnr_fence_1",
            simulated=False,
        )
        assert claim_a.acquired is True
        assert claim_a.lease_epoch == 1

        # Simulate worker A stalling past lease expiry.
        pool_a = store_a._require_pool()
        async with pool_a.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    await cur.execute(f"SET LOCAL app.current_workspace_id = '{ws_a}'")
                    await cur.execute(
                        "UPDATE harness.tnr_ledger "
                        "SET lease_expires_at = NOW() - INTERVAL '5 seconds' "
                        "WHERE workspace_id = %s AND idempotency_key = %s",
                        (ws_a, idem_key),
                    )

        # Worker B reclaims the expired lease with monotonically incremented lease_epoch.
        claim_b = await store_b.claim_or_load(
            workspace_id=ws_a,
            idempotency_key=idem_key,
            request_fingerprint=fingerprint,
            txn_id="tnr_fence_1",
            simulated=False,
        )
        assert claim_b.acquired is True
        assert claim_b.lease_epoch == claim_a.lease_epoch + 1

        stale_result_a = TNRSagaResult(
            txn_id="tnr_fence_1",
            workspace_id=ws_a,
            capability="k8s.rollout_rollback",
            idempotency_key=idem_key,
            target_version="checkout-api:rev41",
            state=TNRState.ROLLED_BACK,
            rollback_triggered=True,
            reason="stale worker A result",
            simulated=False,
        )
        with pytest.raises(TNRLedgerLeaseLostError):
            await store_a.complete_entry(
                workspace_id=ws_a,
                idempotency_key=idem_key,
                result=stale_result_a,
                lease_epoch=claim_a.lease_epoch,
            )

        # Worker B completes cleanly with its authoritative epoch.
        authoritative_result_b = TNRSagaResult(
            txn_id="tnr_fence_1",
            workspace_id=ws_a,
            capability="k8s.rollout_rollback",
            idempotency_key=idem_key,
            target_version="checkout-api:rev41",
            state=TNRState.SUCCEEDED,
            rollback_triggered=False,
            reason="authoritative worker B result",
            simulated=False,
        )
        await store_b.complete_entry(
            workspace_id=ws_a,
            idempotency_key=idem_key,
            result=authoritative_result_b,
            lease_epoch=claim_b.lease_epoch,
        )

        # Subsequent load returns worker B's authoritative result (never stale A).
        loaded = await store_a.claim_or_load(
            workspace_id=ws_a,
            idempotency_key=idem_key,
            request_fingerprint=fingerprint,
            txn_id="tnr_fence_1",
            simulated=False,
        )
        assert loaded.acquired is False
        assert loaded.existing_result is not None
        assert loaded.existing_result.state == TNRState.SUCCEEDED
        assert loaded.existing_result.reason == "authoritative worker B result"
    finally:
        await store_a.close()
        await store_b.close()


async def test_pg17_cross_worker_hipporag_db_revision_invalidates_cache() -> None:
    """M3-12: Multi-worker HippoRAGRetriever sees facts written by another worker via DB-backed revision."""
    ws_a = str(uuid4())
    urn_1 = f"urn:k8s:prod:checkout/deployment/mw-a-{uuid4().hex[:8]}"
    urn_2 = f"urn:pg:prod:checkout/cluster/mw-db-{uuid4().hex[:8]}"
    repo_writer = PgBiTemporalRepository(database_url=_PG_URL, min_size=1, max_size=4, revision_ttl_sec=0.0)
    repo_reader = PgBiTemporalRepository(database_url=_PG_URL, min_size=1, max_size=4, revision_ttl_sec=0.0)
    await repo_writer.open()
    await repo_reader.open()
    try:
        hippo = HippoRAGRetriever(repo_reader)
        await repo_writer.upsert_fact(
            workspace_id=ws_a,
            entity_urn=urn_1,
            fact_key="depends_on",
            fact_value={"target_urn": urn_2},
            summary_text=f"{urn_1} depends on {urn_2}",
            valid_from=T_0000,
            provenance_hash=f"sha256:mw1_{uuid4().hex[:8]}",
        )
        first = await hippo.retrieve(
            workspace_id=ws_a,
            query_embedding=[1.0, 0.0, 0.0, 0.0],
            seed_entities=[urn_1],
            limit=5,
        )
        assert len(first) == 1

        # Second write happens on repo_writer (separate worker instance); repo_reader MUST see it!
        await repo_writer.upsert_fact(
            workspace_id=ws_a,
            entity_urn=urn_2,
            fact_key="db.max_pool_size",
            fact_value={"value": 250},
            summary_text=f"{urn_2} pool capacity 250",
            valid_from=T_0441,
            provenance_hash=f"sha256:mw2_{uuid4().hex[:8]}",
        )
        second = await hippo.retrieve(
            workspace_id=ws_a,
            query_embedding=[1.0, 0.0, 0.0, 0.0],
            seed_entities=[urn_1],
            limit=5,
        )
        assert {item.fact.entity_urn for item in second} == {urn_1, urn_2}
    finally:
        await repo_writer.close()
        await repo_reader.close()


async def test_pg17_tnr_expired_lease_never_fires_second_external_mutation() -> None:
    """H3-07 (v1.8.0): Once execution_started_at is stamped, lease expiry MUST NOT fire a second external mutation (['A'], NEVER ['A', 'B'])."""
    ws_a = str(uuid4())
    idem_key = f"idem_at_most_once_{uuid4().hex[:10]}"
    idem_key_pre = f"idem_pre_exec_reclaim_{uuid4().hex[:10]}"

    store_a = PgTNRLedgerStore(
        database_url=_PG_URL,
        owner_instance="worker-A",
        lease_seconds=30.0,
        min_size=1,
        max_size=4,
    )
    store_b = PgTNRLedgerStore(
        database_url=_PG_URL,
        owner_instance="worker-B",
        lease_seconds=30.0,
        min_size=1,
        max_size=4,
    )
    await store_a.open()
    await store_b.open()
    try:
        runner_a = TNRSagaRunner(pg_ledger_store=store_a)
        runner_b = TNRSagaRunner(pg_ledger_store=store_b)

        contract = TNRContract(
            capability="k8s.rollout_rollback",
            risk_level="write",
            requires_hitl=False,
            pre_snapshot_tool="k8s.snapshot_deployment",
            rollback_tool="k8s.restore_snapshot",
            observation_window_sec=10,
            rollback_timeout_sec=5.0,
            invariant_checks=[InvariantCheck(metric="p99_latency_ms", op="<", threshold=500.0)],
        )
        args_hash = compute_args_hash({"namespace": "checkout"})

        executed_by: list[str] = []
        a_entered_execute = asyncio.Event()
        release_a = asyncio.Event()

        async def _dry_run(v: str) -> dict[str, object]:
            return {"ok": True, "summary": f"validated {v}"}

        async def _snapshot(v: str) -> str:
            return f"snap_{v}"

        async def _execute_a(k: str, v: str) -> dict[str, object]:
            executed_by.append("A")
            a_entered_execute.set()
            await release_a.wait()
            return {"ok": True, "key": k, "target": v}

        async def _execute_b(k: str, v: str) -> dict[str, object]:
            executed_by.append("B")
            return {"ok": True, "key": k, "target": v}

        async def _observe() -> dict[str, float]:
            return {"p99_latency_ms": 115.0}

        async def _rollback(snap: str) -> dict[str, object]:
            return {"ok": True, "restored": snap}

        task_a = asyncio.create_task(
            runner_a.run(
                txn_id="tnr_amo_a",
                workspace_id=ws_a,
                contract=contract,
                idempotency_key=idem_key,
                target_version="checkout-api:rev41",
                args_hash=args_hash,
                dry_run_fn=_dry_run,
                snapshot_fn=_snapshot,
                execute_fn=_execute_a,
                observe_fn=_observe,
                rollback_fn=_rollback,
                simulated=False,
            )
        )

        # Wait until worker A has stamped execution_started_at and entered execute_fn.
        await asyncio.wait_for(a_entered_execute.wait(), timeout=5.0)

        # Expire worker A's lease in PG while worker A is mid-execution.
        pool_a = store_a._require_pool()
        async with pool_a.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    await cur.execute(f"SET LOCAL app.current_workspace_id = '{ws_a}'")
                    await cur.execute(
                        "UPDATE harness.tnr_ledger "
                        "SET lease_expires_at = NOW() - INTERVAL '5 seconds' "
                        "WHERE workspace_id = %s AND idempotency_key = %s",
                        (ws_a, idem_key),
                    )

        # Worker B attempts to run the same key after lease expiry -> MUST refuse duplicate mutation!
        res_b = await runner_b.run(
            txn_id="tnr_amo_b",
            workspace_id=ws_a,
            contract=contract,
            idempotency_key=idem_key,
            target_version="checkout-api:rev41",
            args_hash=args_hash,
            dry_run_fn=_dry_run,
            snapshot_fn=_snapshot,
            execute_fn=_execute_b,
            observe_fn=_observe,
            rollback_fn=_rollback,
            simulated=False,
        )
        assert res_b.state == TNRState.RECONCILIATION_REQUIRED
        assert res_b.escalated_to_human is True
        assert executed_by == ["A"]

        # Release stale worker A: completing with stale lease_epoch MUST fail closed.
        release_a.set()
        with pytest.raises(TNRLedgerLeaseLostError):
            await task_a

        # Strictly at-most-once: ONLY worker A ever invoked external execution.
        assert executed_by == ["A"]

        # Verify PG ledger row remains in reconciliation_required with execution_started_at set.
        async with pool_a.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    await cur.execute(f"SET LOCAL app.current_workspace_id = '{ws_a}'")
                    await cur.execute(
                        "SELECT state, execution_started_at IS NOT NULL "
                        "FROM harness.tnr_ledger "
                        "WHERE workspace_id = %s AND idempotency_key = %s",
                        (ws_a, idem_key),
                    )
                    row = await cur.fetchone()
                    assert row is not None
                    assert row[0] == TNRState.RECONCILIATION_REQUIRED.value
                    assert row[1] is True

        # Conversely, if worker A crashed BEFORE execution_started_at (during preflight/snapshot),
        # worker B MUST still be allowed to reclaim and execute cleanly.
        from app.investigation.tnr_saga import compute_request_fingerprint

        fp_pre = compute_request_fingerprint(
            workspace_id=ws_a,
            capability=contract.capability,
            target_version="checkout-api:rev41",
            args_hash=args_hash,
        )
        claim_pre = await store_a.claim_or_load(
            workspace_id=ws_a,
            idempotency_key=idem_key_pre,
            request_fingerprint=fp_pre,
            txn_id="tnr_pre_a",
            simulated=False,
        )
        assert claim_pre.acquired is True
        async with pool_a.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    await cur.execute(f"SET LOCAL app.current_workspace_id = '{ws_a}'")
                    await cur.execute(
                        "UPDATE harness.tnr_ledger "
                        "SET lease_expires_at = NOW() - INTERVAL '5 seconds' "
                        "WHERE workspace_id = %s AND idempotency_key = %s",
                        (ws_a, idem_key_pre),
                    )

        executed_pre: list[str] = []

        async def _execute_pre_b(k: str, v: str) -> dict[str, object]:
            executed_pre.append("B")
            return {"ok": True, "key": k, "target": v}

        res_pre_b = await runner_b.run(
            txn_id="tnr_pre_b",
            workspace_id=ws_a,
            contract=contract,
            idempotency_key=idem_key_pre,
            target_version="checkout-api:rev41",
            args_hash=args_hash,
            dry_run_fn=_dry_run,
            snapshot_fn=_snapshot,
            execute_fn=_execute_pre_b,
            observe_fn=_observe,
            rollback_fn=_rollback,
            simulated=False,
        )
        assert res_pre_b.state == TNRState.SUCCEEDED
        assert executed_pre == ["B"]
    finally:
        await store_a.close()
        await store_b.close()


async def test_pg17_tnr_reconcile_execution_transitions_and_rls() -> None:
    """H3-07 (v1.9.0): Live PG 17 reconcile_execution transitions RECONCILIATION_REQUIRED -> SUCCEEDED / ROLLED_BACK with RLS & conflict enforcement."""
    from app.investigation.tnr_saga import compute_request_fingerprint

    ws_a = str(uuid4())
    ws_b = str(uuid4())
    idem_applied = f"idem_rec_applied_{uuid4().hex[:10]}"
    idem_not_applied = f"idem_rec_not_applied_{uuid4().hex[:10]}"

    store_a = PgTNRLedgerStore(
        database_url=_PG_URL,
        owner_instance="worker-A",
        lease_seconds=30.0,
        min_size=1,
        max_size=4,
    )
    store_b = PgTNRLedgerStore(
        database_url=_PG_URL,
        owner_instance="worker-B",
        lease_seconds=30.0,
        min_size=1,
        max_size=4,
    )
    await store_a.open()
    await store_b.open()
    try:
        pool_a = store_a._require_pool()

        async def _force_reconciliation_required(idem_key: str, txn_id: str) -> None:
            fp = compute_request_fingerprint(
                workspace_id=ws_a,
                capability="k8s.rollout_rollback",
                target_version="checkout-api:rev41",
                args_hash=compute_args_hash(),
            )
            claim_a = await store_a.claim_or_load(
                workspace_id=ws_a,
                idempotency_key=idem_key,
                request_fingerprint=fp,
                txn_id=txn_id,
                simulated=False,
            )
            assert claim_a.acquired is True
            await store_a.mark_execution_started(
                workspace_id=ws_a,
                idempotency_key=idem_key,
                owner_instance="worker-A",
                lease_epoch=claim_a.lease_epoch,
            )
            async with pool_a.connection() as conn:
                async with conn.transaction():
                    async with conn.cursor() as cur:
                        await cur.execute(f"SET LOCAL app.current_workspace_id = '{ws_a}'")
                        await cur.execute(
                            "UPDATE harness.tnr_ledger "
                            "SET lease_expires_at = NOW() - INTERVAL '5 seconds' "
                            "WHERE workspace_id = %s AND idempotency_key = %s",
                            (ws_a, idem_key),
                        )
            claim_b = await store_b.claim_or_load(
                workspace_id=ws_a,
                idempotency_key=idem_key,
                request_fingerprint=fp,
                txn_id=txn_id,
                simulated=False,
                capability="k8s.rollout_rollback",
                target_version="checkout-api:rev41",
            )
            assert claim_b.acquired is False
            assert claim_b.reconciliation_required is True

        await _force_reconciliation_required(idem_applied, "tnr_pg_rec_1")
        await _force_reconciliation_required(idem_not_applied, "tnr_pg_rec_2")

        # 1. Cross-workspace RLS check: WS_B cannot see or reconcile WS_A's row -> NotFound.
        with pytest.raises(TNRReconciliationNotFoundError):
            await store_b.reconcile_execution(
                ws_b,
                idem_applied,
                resolution="confirmed_applied",
                actor_id="admin-ws-b",
                note="cross-tenant attempt",
            )

        # 2. confirmed_applied -> SUCCEEDED with audit metadata persisted in PG result_json.
        res_applied = await store_b.reconcile_execution(
            ws_a,
            idem_applied,
            resolution="confirmed_applied",
            actor_id="admin-alice",
            note="Verified rev41 live in production k8s cluster",
        )
        assert res_applied.state == TNRState.SUCCEEDED
        assert res_applied.reconciled_by == "admin-alice"
        assert res_applied.reconciled_at is not None
        assert res_applied.reconciliation_resolution == "confirmed_applied"
        assert res_applied.reconciliation_note == "Verified rev41 live in production k8s cluster"

        # 3. Re-reconciling a now-SUCCEEDED row MUST raise TNRReconciliationConflictError.
        with pytest.raises(TNRReconciliationConflictError):
            await store_b.reconcile_execution(
                ws_a,
                idem_applied,
                resolution="confirmed_not_applied",
                actor_id="admin-bob",
                note="duplicate attempt",
            )

        # 4. confirmed_not_applied -> ROLLED_BACK with audit metadata persisted in PG result_json.
        res_not_applied = await store_b.reconcile_execution(
            ws_a,
            idem_not_applied,
            resolution="confirmed_not_applied",
            actor_id="admin-bob",
            note="Confirmed external mutation never reached k8s API",
        )
        assert res_not_applied.state == TNRState.ROLLED_BACK
        assert res_not_applied.reconciled_by == "admin-bob"
        assert res_not_applied.reconciled_at is not None
        assert res_not_applied.reconciliation_resolution == "confirmed_not_applied"

        # 5. Verify raw SQL state & result_json persisted cleanly in harness.tnr_ledger.
        async with pool_a.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    await _maybe_set_non_superuser_role(cur)
                    await cur.execute(f"SET LOCAL app.current_workspace_id = '{ws_a}'")
                    await cur.execute(
                        "SELECT idempotency_key, state, result_json->>'reconciled_by', "
                        "       result_json->>'reconciliation_note' "
                        "FROM harness.tnr_ledger "
                        "WHERE idempotency_key = ANY(%s::text[]) "
                        "ORDER BY idempotency_key",
                        ([idem_applied, idem_not_applied],),
                    )
                    rows = {r[0]: (r[1], r[2], r[3]) for r in await cur.fetchall()}
                    assert rows[idem_applied] == (
                        "succeeded",
                        "admin-alice",
                        "Verified rev41 live in production k8s cluster",
                    )
                    assert rows[idem_not_applied] == (
                        "rolled_back",
                        "admin-bob",
                        "Confirmed external mutation never reached k8s API",
                    )
    finally:
        await store_a.close()
        await store_b.close()
