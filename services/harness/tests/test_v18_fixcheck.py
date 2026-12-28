"""Comprehensive unit & ASGI tests for Intermind v1.8.0 Track 2 fixcheck remediation.

Covers:
- C3-01: Real Go wire CloudEvent verification (top-level & nested extensions.im_event_sig,
         raw wire data_sha256 without mutating nanosecond observed_at, sub-microsecond
         truncation on envelope time, raw-JSON verification before Pydantic in worker &
         projector, tamper rejection & quarantine).
- H3-07: Migration 0006 (execution_started_at) + PgTNRLedgerStore.mark_execution_started +
         strict at-most-once guard preventing duplicate external mutation on lease expiry.
- C3-02 residual: Fail-closed Prometheus preflight in ControlPlaneTNRExecutor.dry_run()
                  refusing live mutation when prometheus_url is unset.
- H3-08 residual: Read-only viewer GET /stream must NOT persist newly synthesized incidents
                  into IncidentService or PG, while operator/admin roles still persist.
- Version bump to 1.8.0 in FastAPI app & /healthz.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
import pytest

from app.api.auth import mint_auth_token
from app.api.events_worker import (
    HarnessEventsWorker,
    compute_cloudevent_signature,
    verify_cloudevent_raw_json,
    verify_cloudevent_signature,
)
from app.api.main import create_app
from app.incident.public import IncidentDTO, IncidentService, TelemetryAlertConsumer
from app.investigation.public import (
    ControlPlaneTNRExecutor,
    DeterministicPlannerAdapter,
    InvariantCheck,
    PgTNRLedgerStore,
    SLOObservationError,
    TNRContract,
    TNRExecutionContext,
    TNRLedgerLeaseLostError,
    TNRSagaRunner,
    TNRState,
    compute_args_hash,
)
from app.memory.public import InMemoryBiTemporalStore, TopologyEntityProjector
from app.shared.cloudevents import normalize_time_utc_us
from app.shared.types import MemTXZone, TaintLevel

WS_A = "01944000-0000-7000-8000-000000000001"
WS_A_UUID = UUID(WS_A)
AUTH_SECRET = "test-v18-fixcheck-auth-secret"
SIGNING_SECRET = "intermind-v18-go-wire-signing-secret"
K8S_URN = "urn:k8s:prod:checkout/deployment/checkout-api"
CP_BASE_URL = "http://control-plane.local:8080"


def _auth_headers(
    actor_id: str,
    *,
    roles: tuple[str, ...] = ("operator",),
    workspace_id: str = WS_A,
) -> dict[str, str]:
    tok = mint_auth_token(
        secret=AUTH_SECRET,
        workspace_id=workspace_id,
        actor_id=actor_id,
        roles=roles,
    )
    return {"Authorization": f"Bearer {tok}"}


def _go_wire_canonical_sign(envelope: dict[str, Any], secret: str) -> str:
    """Replicate Go ``kernel.SignCloudEvent`` byte-for-byte over raw JSON data."""
    data_bytes = json.dumps(
        envelope["data"],
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    data_sha256 = hashlib.sha256(data_bytes).hexdigest()
    # Go: ev.Time.UTC().Truncate(time.Microsecond).Format("2006-01-02T15:04:05.000000Z")
    time_utc_us = normalize_time_utc_us(envelope["time"])
    canonical_payload = json.dumps(
        [
            "v2",
            envelope["id"],
            envelope["workspaceid"],
            envelope["source"],
            envelope["type"],
            envelope.get("subject", ""),
            envelope["specversion"],
            envelope["datacontenttype"],
            time_utc_us,
            data_sha256,
        ],
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), canonical_payload, hashlib.sha256).hexdigest()


def _build_real_go_topology_wire_event(
    *,
    event_id: str = "evt-go-real-wire-01",
    observed_at: str = "2026-12-25T02:10:11.677989466Z",
    envelope_time: str = "2026-12-25T02:10:11.677989999Z",
    sig_mode: str = "extensions_only",
) -> bytes:
    """Construct a real Go-style topology CloudEvent JSON with nanosecond timestamps."""
    base: dict[str, Any] = {
        "specversion": "1.0",
        "id": event_id,
        "source": "urn:intermind:control-plane:topology",
        "type": "topology.entity.upserted.v1",
        "subject": f"intermind.v1.{WS_A}.topology.entity_upserted",
        "time": envelope_time,
        "datacontenttype": "application/json",
        "workspaceid": WS_A,
        "data": {
            "entity_urn": K8S_URN,
            "entity_kind": "deployment",
            "name": "checkout-api",
            "version": 4,
            "observed_at": observed_at,
            "labels": {"env": "prod", "tier": "checkout"},
            "properties": {"replicas": 3, "db.max_pool_size": 250},
            "relations": [],
        },
    }
    sig = _go_wire_canonical_sign(base, SIGNING_SECRET)
    if sig_mode == "extensions_only":
        base["extensions"] = {"im_event_sig": sig}
    elif sig_mode == "top_level_only":
        base["im_event_sig"] = sig
    elif sig_mode == "both":
        base["im_event_sig"] = sig
        base["extensions"] = {"im_event_sig": sig}
    return json.dumps(base, ensure_ascii=False).encode("utf-8")


# ---------------------------------------------------------------------------
# C3-01: Real Go Wire CloudEvent Verification (Top-Level & Nested + Raw Data)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("sig_mode", ["extensions_only", "top_level_only", "both"])
async def test_c3_01_real_go_wire_nanosecond_observed_at_verifies_and_projects_clean(
    sig_mode: str,
) -> None:
    """Go wire CloudEvent with nanosecond observed_at verifies across top-level and extensions.im_event_sig."""
    raw_bytes = _build_real_go_topology_wire_event(
        event_id=f"evt-go-{sig_mode}",
        observed_at="2026-12-25T02:10:11.677989466Z",
        envelope_time="2026-12-25T02:10:11.677989999Z",
        sig_mode=sig_mode,
    )

    # 1. Verify sub-microsecond envelope time truncation matches Go Truncate(time.Microsecond) (never rounds up!).
    assert normalize_time_utc_us("2026-12-25T02:10:11.677989999Z") == "2026-12-25T02:10:11.677989Z"

    # 2. Raw JSON verifier verifies True directly on wire bytes without mangling observed_at.
    assert verify_cloudevent_raw_json(raw_bytes, SIGNING_SECRET) is True
    raw_dict = json.loads(raw_bytes.decode("utf-8"))
    assert verify_cloudevent_signature(raw_dict, SIGNING_SECRET) is True
    assert compute_cloudevent_signature(raw_dict, SIGNING_SECRET) == _go_wire_canonical_sign(
        raw_dict, SIGNING_SECRET
    )

    # 3. HarnessEventsWorker.handle_raw_message verifies BEFORE Pydantic -> sourceVerified=True, CLEAN/VERIFIED.
    store = InMemoryBiTemporalStore()
    projector = TopologyEntityProjector(store)
    worker = HarnessEventsWorker(
        projector=projector,
        alert_consumer=TelemetryAlertConsumer(IncidentService()),
        event_signing_secret=SIGNING_SECRET,
    )
    res = await worker.handle_raw_message(raw_bytes)
    assert res["sourceVerified"] is True
    assert res["tainted"] is False
    assert all(z == "verified" for z in res["memtxZones"])

    active = await store.get_active_facts(WS_A, K8S_URN)
    assert len(active) == 2
    assert all(f.taint_level == TaintLevel.CLEAN for f in active)
    assert all(f.memtx_zone == MemTXZone.VERIFIED for f in active)

    # 4. TopologyEntityProjector.handle_raw_event also verifies raw JSON before Pydantic when secret is configured.
    proj_store = InMemoryBiTemporalStore()
    direct_projector = TopologyEntityProjector(
        proj_store,
        event_signing_secret=SIGNING_SECRET,
    )
    projected = await direct_projector.handle_raw_event(raw_bytes)
    assert len(projected) == 2
    assert all(f.taint_level == TaintLevel.CLEAN for f in projected)
    assert all(f.memtx_zone == MemTXZone.VERIFIED for f in projected)


@pytest.mark.asyncio
async def test_c3_01_tampered_nested_observed_at_or_subject_quarantined() -> None:
    """Tampering nested observed_at, subject, or top-level im_event_sig fails verification and quarantines."""
    valid_bytes = _build_real_go_topology_wire_event(
        event_id="evt-go-tamper-base",
        observed_at="2026-12-25T02:10:11.677989466Z",
        sig_mode="both",
    )

    # Case 1: Tamper nested observed_at nanosecond digit (466 -> 467).
    tampered_obs = json.loads(valid_bytes.decode("utf-8"))
    tampered_obs["id"] = "evt-go-tamper-base"
    tampered_obs["data"]["observed_at"] = "2026-12-25T02:10:11.677989467Z"
    tampered_obs_bytes = json.dumps(tampered_obs).encode("utf-8")
    assert verify_cloudevent_raw_json(tampered_obs_bytes, SIGNING_SECRET) is False

    store = InMemoryBiTemporalStore()
    worker = HarnessEventsWorker(
        projector=TopologyEntityProjector(store),
        alert_consumer=TelemetryAlertConsumer(IncidentService()),
        event_signing_secret=SIGNING_SECRET,
    )
    res_obs = await worker.handle_raw_message(tampered_obs_bytes)
    assert res_obs["sourceVerified"] is False
    assert res_obs["tainted"] is True
    assert all(z == "quarantined" for z in res_obs["memtxZones"])

    # Case 2: Tamper subject (swap workspace or suffix in signed envelope).
    tampered_subj = json.loads(valid_bytes.decode("utf-8"))
    tampered_subj["id"] = "evt-go-tamper-subj"
    # Re-sign for original subject, then tamper subject afterwards.
    orig_sig = _go_wire_canonical_sign(tampered_subj, SIGNING_SECRET)
    tampered_subj["im_event_sig"] = orig_sig
    tampered_subj["extensions"] = {"im_event_sig": orig_sig}
    tampered_subj["subject"] = f"intermind.v1.{WS_A}.topology.entity_upserted"
    # Tamper subject to a different valid subject string and verify raw JSON fails.
    tampered_subj_mismatch = {
        **tampered_subj,
        "subject": f"intermind.v1.01944000-0000-7000-8000-000000000099.topology.entity_upserted",
    }
    assert verify_cloudevent_raw_json(json.dumps(tampered_subj_mismatch).encode("utf-8"), SIGNING_SECRET) is False

    # Case 3: Top-level im_event_sig takes precedence over extensions.im_event_sig (tampered top-level fails!).
    tampered_top = json.loads(valid_bytes.decode("utf-8"))
    tampered_top["im_event_sig"] = "00" * 32
    tampered_top_bytes = json.dumps(tampered_top).encode("utf-8")
    assert verify_cloudevent_raw_json(tampered_top_bytes, SIGNING_SECRET) is False

    res_top = await worker.handle_raw_message(tampered_top_bytes)
    assert res_top["sourceVerified"] is False
    assert res_top["tainted"] is True
    assert all(z == "quarantined" for z in res_top["memtxZones"])


# ---------------------------------------------------------------------------
# H3-07: Migration 0006 & At-Most-Once Guard Preventing Duplicate External Mutation
# ---------------------------------------------------------------------------


def test_h3_07_migration_0006_tnr_at_most_once_invariants() -> None:
    mig_path = (
        Path(__file__).resolve().parent.parent
        / "migrations"
        / "versions"
        / "0006_tnr_at_most_once.py"
    )
    text = mig_path.read_text(encoding="utf-8")
    assert 'revision: str = "0006_tnr_at_most_once"' in text
    assert 'down_revision: Union[str, None] = "0005_tnr_lease_fencing"' in text
    assert "ALTER TABLE harness.tnr_ledger" in text
    assert "ADD COLUMN IF NOT EXISTS execution_started_at TIMESTAMPTZ" in text


@pytest.mark.asyncio
async def test_h3_07_at_most_once_guard_refuses_second_mutation_after_execution_started() -> None:
    """When lease expires AFTER mark_execution_started, second worker transitions to RECONCILIATION_REQUIRED without calling execute_fn."""
    now_ts = datetime(2026, 12, 25, 2, 30, 0, tzinfo=timezone.utc)
    ledger_row: dict[str, Any] = {}

    class _FakeCur:
        def __init__(self) -> None:
            self._result: tuple[Any, ...] | None = None
            self.rowcount = 0

        async def execute(self, sql_text: str, params: Any = None) -> None:
            self._result = None
            self.rowcount = 0
            if "INSERT INTO harness.tnr_ledger" in sql_text:
                if not ledger_row:
                    ledger_row.update(
                        {
                            "workspace_id": params[0],
                            "idempotency_key": params[1],
                            "request_fingerprint": params[2],
                            "txn_id": params[3],
                            "state": params[4],
                            "simulated": params[5],
                            "result_json": json.loads(params[6]),
                            "owner_instance": params[7],
                            "lease_epoch": 1,
                            "lease_expired": False,
                            "execution_started_at": None,
                        }
                    )
                    self._result = (ledger_row["txn_id"], ledger_row["lease_epoch"])
                return
            if "SELECT request_fingerprint" in sql_text:
                if ledger_row:
                    self._result = (
                        ledger_row["request_fingerprint"],
                        ledger_row["txn_id"],
                        ledger_row["state"],
                        ledger_row["simulated"],
                        ledger_row["result_json"],
                        ledger_row["owner_instance"],
                        ledger_row["lease_epoch"],
                        ledger_row["lease_expired"],
                        ledger_row["execution_started_at"],
                    )
                return
            if "SET execution_started_at = NOW()" in sql_text:
                if (
                    ledger_row
                    and ledger_row["state"] == "in_progress"
                    and ledger_row["owner_instance"] == params[3]
                    and ledger_row["lease_epoch"] == params[4]
                    and not ledger_row["lease_expired"]
                    and ledger_row["execution_started_at"] is None
                ):
                    ledger_row["execution_started_at"] = now_ts
                    self._result = (now_ts,)
                return
            if "AND execution_started_at IS NOT NULL" in sql_text:
                if (
                    ledger_row
                    and ledger_row["state"] == "in_progress"
                    and ledger_row["lease_expired"]
                    and ledger_row["execution_started_at"] is not None
                ):
                    ledger_row["state"] = params[0]
                    ledger_row["owner_instance"] = params[1]
                    ledger_row["lease_epoch"] += 1
                    ledger_row["result_json"] = json.loads(params[2])
                    self._result = (ledger_row["lease_epoch"],)
                return
            if "SET state = %s," in sql_text and "AND owner_instance = %s" in sql_text:
                if (
                    ledger_row
                    and ledger_row["owner_instance"] == params[5]
                    and ledger_row["lease_epoch"] == params[6]
                ):
                    ledger_row["state"] = params[0]
                    ledger_row["simulated"] = params[1]
                    ledger_row["result_json"] = json.loads(params[2])
                    self.rowcount = 1
                else:
                    self.rowcount = 0
                return

        async def fetchone(self) -> tuple[Any, ...] | None:
            return self._result

        async def __aenter__(self) -> _FakeCur:
            return self

        async def __aexit__(self, *_args: object) -> None:
            return None

    class _FakeConn:
        @asynccontextmanager
        async def transaction(self):
            yield self

        def cursor(self) -> _FakeCur:
            return _FakeCur()

    class _FakePool:
        @asynccontextmanager
        async def connection(self):
            yield _FakeConn()

    pool = _FakePool()
    store_a = PgTNRLedgerStore(pool=pool, owner_instance="worker-A")
    store_b = PgTNRLedgerStore(pool=pool, owner_instance="worker-B")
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
    executed_by: list[str] = []

    async def _dry_run(v: str) -> dict[str, Any]:
        return {"ok": True}

    async def _snapshot(v: str) -> str:
        return "snap-v18"

    async def _execute_a(k: str, v: str) -> dict[str, Any]:
        executed_by.append("A")
        # Simulate worker A's lease expiring mid-execution and worker B arriving immediately!
        ledger_row["lease_expired"] = True
        res_b = await runner_b.run(
            txn_id="tnr_v18_b",
            workspace_id=WS_A,
            contract=contract,
            idempotency_key="idem_v18_amo",
            target_version="checkout-api:rev41",
            args_hash=compute_args_hash(),
            dry_run_fn=_dry_run,
            snapshot_fn=_snapshot,
            execute_fn=_execute_b,
            observe_fn=_observe,
            rollback_fn=_rollback,
            simulated=False,
        )
        assert res_b.state == TNRState.RECONCILIATION_REQUIRED
        assert res_b.escalated_to_human is True
        return {"ok": True}

    async def _execute_b(k: str, v: str) -> dict[str, Any]:
        executed_by.append("B")
        return {"ok": True}

    async def _observe() -> dict[str, float]:
        return {"p99_latency_ms": 100.0}

    async def _rollback(snap: str) -> dict[str, Any]:
        return {"ok": True}

    # Stale worker A raises TNRLedgerLeaseLostError when trying to complete after worker B fenced the row.
    with pytest.raises(TNRLedgerLeaseLostError):
        await runner_a.run(
            txn_id="tnr_v18_a",
            workspace_id=WS_A,
            contract=contract,
            idempotency_key="idem_v18_amo",
            target_version="checkout-api:rev41",
            args_hash=compute_args_hash(),
            dry_run_fn=_dry_run,
            snapshot_fn=_snapshot,
            execute_fn=_execute_a,
            observe_fn=_observe,
            rollback_fn=_rollback,
            simulated=False,
        )

    assert executed_by == ["A"]
    assert ledger_row["state"] == TNRState.RECONCILIATION_REQUIRED.value


# ---------------------------------------------------------------------------
# C3-02 Residual: Fail-Closed Prometheus Preflight in ControlPlaneTNRExecutor.dry_run()
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_c3_02_dry_run_preflight_fails_closed_without_prometheus_url_before_mutation() -> None:
    """When prometheus_url is unset, dry_run raises SLOObservationError and ZERO mutation/snapshot/rollback calls are fired."""
    called_paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        called_paths.append(request.url.path)
        if request.url.path == "/api/v1/k8s/deployments/lookup":
            return httpx.Response(
                200,
                json={
                    "urn": K8S_URN,
                    "namespace": "checkout",
                    "name": "checkout-api",
                    "version": 5,
                    "version_tag": "v5",
                    "revision": 42,
                    "replicas": 3,
                },
            )
        return httpx.Response(500, json={"error": "should never be called without prometheus_url"})

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    executor = ControlPlaneTNRExecutor(
        control_plane_url=CP_BASE_URL,
        auth_secret=AUTH_SECRET,
        prometheus_url="",
        client=mock_client,
    )
    inc_svc = IncidentService()
    inc_svc.register_incident(
        inc_svc.open_incident(
            incident_id="inc_v18_noprom",
            workspace_id=WS_A_UUID,
            primary_urn=K8S_URN,
            title="Checkout 5xx",
            severity="p1",
            started_at=datetime(2026, 12, 25, 2, 0, 0, tzinfo=timezone.utc),
        )
    )
    test_app = create_app(
        incident_service=inc_svc,
        auth_secret=AUTH_SECRET,
        tnr_executor=executor,
    )
    try:
        # 1. Direct dry_run() fails closed with SLOObservationError.
        ctx = TNRExecutionContext(
            txn_id="tnr_noprom_direct",
            incident_id="inc_v18_noprom",
            workspace_id=WS_A,
            capability="k8s.rollout_rollback",
            target_version="checkout-api:rev41",
            idempotency_key="idem_noprom_direct",
            target_urn=K8S_URN,
        )
        with pytest.raises(SLOObservationError, match="prometheus_url required"):
            await executor.dry_run(ctx)

        called_paths.clear()

        # 2. Full ASGI TNR run fails in dry_run -> FAILED_CONTRACT, ZERO snapshot/execute/rollback calls!
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=test_app), base_url="http://test"
        ) as client:
            prop = await client.post(
                "/api/v1/incidents/inc_v18_noprom/tnr/proposals",
                headers=_auth_headers("alice"),
                json={"txnId": "tnr_noprom_http", "targetVersion": "checkout-api:rev41"},
            )
            assert prop.status_code == 201
            ap = await client.post(
                "/api/v1/incidents/inc_v18_noprom/tnr/approvals",
                headers=_auth_headers("bob"),
                json={"proposalId": prop.json()["proposalId"]},
            )
            assert ap.status_code == 200
            resp = await client.post(
                "/api/v1/investigations/inc_v18_noprom/tnr",
                headers=_auth_headers("bob"),
                json={
                    "dryRun": False,
                    "txnId": "tnr_noprom_http",
                    "idempotencyKey": "idem-v18-noprom",
                    "approvalToken": ap.json()["approvalToken"],
                },
            )
            assert resp.status_code == 200
            body = resp.json()
            assert body["state"] == "failed_contract"
            assert body["rollbackTriggered"] is False
            assert body["incidentMitigated"] is False
            assert "prometheus_url required" in body["reason"]

        assert called_paths == ["/api/v1/k8s/deployments/lookup"]
    finally:
        await mock_client.aclose()


# ---------------------------------------------------------------------------
# H3-08 Residual: Read-Only viewer GET /stream Must Not Persist New Incidents
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_h3_08_viewer_get_stream_does_not_write_incidents_while_operator_and_admin_do() -> None:
    """A viewer streaming GET /stream gets read-only SSE frames without mutating IncidentService or PG."""
    persisted_incidents: list[IncidentDTO] = []

    class _FakePgIncidentRepo:
        async def get_incident(self, workspace_id: str, incident_id: str) -> IncidentDTO | None:
            for item in persisted_incidents:
                if str(item.workspace_id) == workspace_id and item.incident_id == incident_id:
                    return item
            return None

        async def upsert_incident(self, incident: IncidentDTO) -> IncidentDTO:
            persisted_incidents.append(incident)
            return incident

        async def list_incidents(self, workspace_id: str, status: str | None = None) -> list[IncidentDTO]:
            return [
                item
                for item in persisted_incidents
                if str(item.workspace_id) == workspace_id and (status is None or item.status == status)
            ]

    inc_svc = IncidentService(pg_repo=_FakePgIncidentRepo())
    test_app = create_app(
        incident_service=inc_svc,
        auth_secret=AUTH_SECRET,
        offline_vcr_demo=False,
        llm_client=DeterministicPlannerAdapter(),
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=test_app), base_url="http://test"
    ) as client:
        # 0. Version check -> 1.13.0
        hz = await client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["version"] == "1.37.0"
        assert test_app.version == "1.37.0"

        # 1. Viewer calls GET /stream -> streams cleanly (200) but NEVER persists to IncidentService or PG!
        viewer_stream = await client.get(
            "/api/v1/investigations/inc_viewer_ro/stream",
            params={"prompt": "viewer checking checkout-api"},
            headers=_auth_headers("viewer-bob", roles=("viewer",)),
        )
        assert viewer_stream.status_code == 200
        assert "RUN_FINISHED" in viewer_stream.text
        assert inc_svc.get_incident("inc_viewer_ro") is None
        assert persisted_incidents == []

        list_after_viewer = await client.get(
            "/api/v1/incidents",
            headers=_auth_headers("viewer-bob", roles=("viewer",)),
        )
        assert list_after_viewer.status_code == 200
        assert list_after_viewer.json()["incidents"] == []

        # 2. Operator calls GET /stream -> persists synthesized incident.
        op_stream = await client.get(
            "/api/v1/investigations/inc_op_persist/stream",
            params={"prompt": "operator opening checkout-api incident"},
            headers=_auth_headers("op-alice", roles=("operator",)),
        )
        assert op_stream.status_code == 200
        assert "RUN_FINISHED" in op_stream.text
        assert inc_svc.get_incident("inc_op_persist") is not None
        assert [i.incident_id for i in persisted_incidents] == ["inc_op_persist"]

        # 3. Admin calls GET /stream -> also persists synthesized incident.
        admin_stream = await client.get(
            "/api/v1/investigations/inc_admin_persist/stream",
            params={"prompt": "admin opening billing-api incident"},
            headers=_auth_headers("admin-carol", roles=("admin",)),
        )
        assert admin_stream.status_code == 200
        assert "RUN_FINISHED" in admin_stream.text
        assert inc_svc.get_incident("inc_admin_persist") is not None
        assert [i.incident_id for i in persisted_incidents] == [
            "inc_op_persist",
            "inc_admin_persist",
        ]
