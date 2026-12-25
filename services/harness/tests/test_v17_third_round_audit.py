"""Comprehensive unit tests for Intermind v1.7.0 Track 1 third-round audit fixes.

Covers:
- C3-01 & M3-01: Cross-language CloudEvent canonical v2 HMAC golden vector & header tamper rejection
- C3-02: Deletion of fabricated healthy telemetry fallback & fail-closed rollback on empty alerts
- H3-07: Migration 0005 + PG TNR ledger owner/lease_epoch fencing & exponential backoff
- H3-08: Live SSE stream immediately registers synthesized incident for GET /incidents & TNR proposals
- M3-04: Case-insensitive actor normalization in HITL self-approval guard (ALICE vs alice)
- M3-05: Strict CitationVerifier entity grounding rejecting loose substring spoofing
- M3-06: Actor-scoped SSE replay cache isolation & SSE heartbeat comments during long runs
- M3-12: DB-backed PgBiTemporalRepository revision for cross-worker HippoRAG cache invalidation
"""

from __future__ import annotations

import asyncio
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
    _extract_event_fields,
    compute_cloudevent_signature,
    verify_cloudevent_signature,
)
from app.api.main import create_app
from app.incident.public import IncidentDTO, IncidentService
from app.investigation import live_tnr_executor
from app.investigation.public import (
    CitationVerifier,
    ControlPlaneTNRExecutor,
    DeterministicPlannerAdapter,
    HITLApprovalRegistry,
    LLMCompletionResult,
    PgTNRLedgerStore,
    PrometheusSLOObserver,
    SLOObservationError,
    SelfApprovalForbiddenError,
    TNRExecutionContext,
    TNRLedgerLeaseLostError,
    TNRSagaResult,
    TNRState,
    compute_args_hash,
    compute_evidence_provenance_hash,
)
from app.memory.public import BiTemporalFactDTO, HippoRAGRetriever, PgBiTemporalRepository
from app.shared.types import CausalEdge, EvidenceRef, MemTXZone, TaintLevel

WS_A = "01944000-0000-7000-8000-000000000001"
WS_A_UUID = UUID(WS_A)
AUTH_SECRET = "test-v17-third-round-auth-secret"
K8S_URN = "urn:k8s:prod:checkout/deployment/checkout-api"
CP_BASE_URL = "http://control-plane.local:8080"
PROM_BASE_URL = "http://prometheus.local:9090"

GOLDEN_VECTORS_PATH = (
    Path(__file__).resolve().parents[3]
    / "contracts"
    / "cloudevents"
    / "signing_golden_vectors.json"
)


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


def _parse_sse_frames(body: str) -> list[tuple[str, dict[str, Any]]]:
    frames: list[tuple[str, dict[str, Any]]] = []
    for block in body.strip().split("\n\n"):
        event_id = ""
        data_line = ""
        for line in block.splitlines():
            if line.startswith("id:"):
                event_id = line.split(":", 1)[1].strip()
            elif line.startswith("data:"):
                data_line = line.split(":", 1)[1].strip()
        if data_line:
            frames.append((event_id, json.loads(data_line)))
    return frames


# ---------------------------------------------------------------------------
# C3-01 & M3-01: Cross-Language CloudEvent Canonical v2 HMAC Signing
# ---------------------------------------------------------------------------


def test_c3_01_golden_vector_canonical_v2_hmac_exact_match() -> None:
    """Golden vector shared with Go control-plane MUST match bit-for-bit."""
    payload = json.loads(GOLDEN_VECTORS_PATH.read_text(encoding="utf-8"))
    assert payload["schema_version"] == "v2"
    assert len(payload["vectors"]) >= 1

    for vec in payload["vectors"]:
        event = dict(vec["event"])
        secret = vec["secret"]
        (
            event_id,
            workspace_id,
            source,
            event_type,
            subject,
            specversion,
            datacontenttype,
            time_utc_us,
            data_sha256,
            _,
        ) = _extract_event_fields(event)

        assert time_utc_us == vec["expected_time_utc_us"]
        assert data_sha256 == vec["expected_data_sha256"]

        canonical_json = json.dumps(
            [
                "v2",
                event_id,
                workspace_id,
                source,
                event_type,
                subject,
                specversion,
                datacontenttype,
                time_utc_us,
                data_sha256,
            ],
            separators=(",", ":"),
            ensure_ascii=False,
        )
        assert canonical_json == vec["expected_canonical_payload"]

        computed_sig = compute_cloudevent_signature(event, secret)
        assert computed_sig == vec["expected_hmac_sha256"]
        if vec["name"] == "topology_entity_updated_nanosecond_truncated":
            assert (
                computed_sig
                == "84ecbf75088f96203b8330e9302778f1d4062fefc8ffd7f13bbba5c822f12e47"
            )

        signed_event = {**event, "im_event_sig": computed_sig}
        assert verify_cloudevent_signature(signed_event, secret) is True


@pytest.mark.parametrize(
    ("field", "tampered_value"),
    [
        ("subject", "urn:k8s:prod:billing/deployment/tampered-svc"),
        ("specversion", "0.3"),
        ("datacontenttype", "text/plain"),
    ],
)
def test_m3_01_tampering_subject_specversion_or_datacontenttype_invalidates_signature(
    field: str,
    tampered_value: str,
) -> None:
    """Tampering subject, specversion, or datacontenttype MUST fail HMAC verification."""
    payload = json.loads(GOLDEN_VECTORS_PATH.read_text(encoding="utf-8"))
    vec = payload["vectors"][0]
    secret = vec["secret"]
    signed_event = {**vec["event"], "im_event_sig": vec["expected_hmac_sha256"]}
    assert verify_cloudevent_signature(signed_event, secret) is True

    tampered_event = {**signed_event, field: tampered_value}
    assert verify_cloudevent_signature(tampered_event, secret) is False


# ---------------------------------------------------------------------------
# C3-02: Fail-Closed PrometheusSLOObserver (No Fabricated Healthy Fallback)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_c3_02_fabricated_fallback_constants_removed_and_empty_alerts_rollback() -> None:
    """_HEALTHY/_DEGRADED fallbacks are deleted; empty /telemetry/alerts rolls back and NEVER mitigates."""
    assert not hasattr(live_tnr_executor, "_HEALTHY_TELEMETRY_FALLBACK")
    assert not hasattr(live_tnr_executor, "_DEGRADED_TELEMETRY_FALLBACK")

    rollback_called = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal rollback_called
        if request.url.host == "prometheus.local" and request.url.path == "/api/v1/query":
            return httpx.Response(503, json={"status": "error", "error": "prometheus unavailable"})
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
        if request.url.path == "/api/v1/k8s/deployments/snapshot":
            return httpx.Response(
                200,
                json={
                    "snapshot_id": "snap-c302-1",
                    "deployment_urn": K8S_URN,
                    "namespace": "checkout",
                    "name": "checkout-api",
                    "version": 5,
                    "revision": 42,
                    "replicas": 3,
                },
            )
        if request.url.path == "/api/v1/k8s/deployments/rollback":
            body = json.loads(request.content.decode("utf-8"))
            if body["idempotency_key"].startswith("rollback:"):
                rollback_called = True
            return httpx.Response(
                200,
                json={
                    "status": "ok",
                    "simulated": False,
                    "deployment": {"urn": K8S_URN, "version": 6, "version_tag": "v6", "revision": 43},
                },
            )
        if request.url.path == "/api/v1/telemetry/alerts":
            return httpx.Response(200, json={"alerts": [], "count": 0})
        return httpx.Response(404)

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    executor = ControlPlaneTNRExecutor(
        control_plane_url=CP_BASE_URL,
        auth_secret=AUTH_SECRET,
        prometheus_url=PROM_BASE_URL,
        client=mock_client,
    )
    inc_svc = IncidentService()
    inc_svc.register_incident(
        inc_svc.open_incident(
            incident_id="inc_c302_fail_closed",
            workspace_id=WS_A_UUID,
            primary_urn=K8S_URN,
            title="Checkout 5xx",
            severity="p1",
            started_at=datetime(2026, 12, 23, 4, 0, 0, tzinfo=timezone.utc),
        )
    )
    test_app = create_app(
        incident_service=inc_svc,
        auth_secret=AUTH_SECRET,
        tnr_executor=executor,
    )

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=test_app), base_url="http://test"
        ) as client:
            prop = await client.post(
                "/api/v1/incidents/inc_c302_fail_closed/tnr/proposals",
                headers=_auth_headers("alice"),
                json={"txnId": "tnr_c302_1", "targetVersion": "checkout-api:rev41"},
            )
            assert prop.status_code == 201
            ap = await client.post(
                "/api/v1/incidents/inc_c302_fail_closed/tnr/approvals",
                headers=_auth_headers("bob"),
                json={"proposalId": prop.json()["proposalId"]},
            )
            assert ap.status_code == 200
            resp = await client.post(
                "/api/v1/investigations/inc_c302_fail_closed/tnr",
                headers=_auth_headers("bob"),
                json={
                    "dryRun": False,
                    "txnId": "tnr_c302_1",
                    "idempotencyKey": "idem-c302-1",
                    "approvalToken": ap.json()["approvalToken"],
                },
            )
            assert resp.status_code == 200
            body = resp.json()
            assert body["state"] == "rolled_back"
            assert body["rollbackTriggered"] is True
            assert body["incidentMitigated"] is False
            assert rollback_called is True

        inc = inc_svc.get_incident("inc_c302_fail_closed")
        assert inc is not None
        assert inc.status == "open"
    finally:
        await mock_client.aclose()


@pytest.mark.asyncio
async def test_c3_02_control_plane_alerts_act_only_as_veto_alongside_prometheus() -> None:
    """When Prometheus returns healthy metrics, active critical alerts veto; empty alerts return real Prometheus values."""
    active_alerts: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "prometheus.local" and request.url.path == "/api/v1/query":
            q = request.url.params.get("query", "")
            val = "142.5" if "http_request_duration_seconds_bucket" in q else "0.004"
            return httpx.Response(
                200,
                json={
                    "status": "success",
                    "data": {
                        "resultType": "vector",
                        "result": [{"metric": {"service": "checkout-api"}, "value": [1734920000, val]}],
                    },
                },
            )
        if request.url.path == "/api/v1/telemetry/alerts":
            return httpx.Response(200, json={"alerts": active_alerts, "count": len(active_alerts)})
        return httpx.Response(404)

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    observer = PrometheusSLOObserver(
        prometheus_url=PROM_BASE_URL,
        control_plane_url=CP_BASE_URL,
        check_control_plane_alerts=True,
        client=mock_client,
    )
    ctx = TNRExecutionContext(
        txn_id="tnr_veto",
        incident_id="inc_veto",
        workspace_id=WS_A,
        capability="k8s.rollout_rollback",
        target_version="v1",
        idempotency_key="idem_veto",
        target_urn=K8S_URN,
    )
    try:
        # 1) Empty alerts + real Prometheus -> returns exact real Prometheus numbers (NOT 50.0 / 0.0!).
        metrics = await observer.observe(ctx)
        assert metrics == {"p99_latency_ms": 142.5, "error_rate_5xx": 0.004}

        # 2) Active critical alert + healthy Prometheus -> veto raises SLOObservationError!
        active_alerts.append({"alert_id": "crit-1", "severity": "critical", "ends_at": None})
        with pytest.raises(SLOObservationError, match="active severe alert"):
            await observer.observe(ctx)
    finally:
        await mock_client.aclose()


# ---------------------------------------------------------------------------
# H3-07: Migration 0005 + PG TNR Ledger Owner & lease_epoch Fencing + Backoff
# ---------------------------------------------------------------------------


def test_h3_07_migration_0005_tnr_lease_fencing_invariants() -> None:
    mig_path = (
        Path(__file__).resolve().parent.parent
        / "migrations"
        / "versions"
        / "0005_tnr_lease_fencing.py"
    )
    text = mig_path.read_text(encoding="utf-8")
    assert 'revision: str = "0005_tnr_lease_fencing"' in text
    assert 'down_revision: Union[str, None] = "0004_tnr_ledger_and_incidents"' in text
    assert "ALTER TABLE harness.tnr_ledger" in text
    assert "ADD COLUMN IF NOT EXISTS lease_epoch BIGINT NOT NULL DEFAULT 1" in text


@pytest.mark.asyncio
async def test_h3_07_stale_owner_complete_entry_raises_lease_lost_and_backoff_scales(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """complete_entry checks owner_instance + lease_epoch (rowcount==0 -> TNRLedgerLeaseLostError) and conflict polling backs off."""
    executed_sql: list[tuple[str, Any]] = []

    class _StaleCur:
        rowcount = 0

        async def execute(self, sql_text: str, params: Any = None) -> None:
            executed_sql.append((sql_text, params))

        async def __aenter__(self) -> _StaleCur:
            return self

        async def __aexit__(self, *_args: object) -> None:
            return None

    class _FakeConn:
        @asynccontextmanager
        async def transaction(self):
            yield self

        def cursor(self) -> _StaleCur:
            return _StaleCur()

    class _FakePool:
        @asynccontextmanager
        async def connection(self):
            yield _FakeConn()

    store = PgTNRLedgerStore(pool=_FakePool(), owner_instance="worker-stale")
    res = TNRSagaResult(
        txn_id="tnr_1",
        workspace_id=WS_A,
        capability="k8s.rollout_rollback",
        idempotency_key="idem_fenced",
        target_version="v1",
        state=TNRState.SUCCEEDED,
        simulated=False,
    )
    with pytest.raises(TNRLedgerLeaseLostError):
        await store.complete_entry(
            workspace_id=WS_A,
            idempotency_key="idem_fenced",
            result=res,
            lease_epoch=1,
        )
    update_sql, update_params = executed_sql[1]
    assert "AND owner_instance = %s" in update_sql
    assert "AND lease_epoch = %s" in update_sql
    assert update_params[-2:] == ("worker-stale", 1)

    # Verify exponential backoff schedule (0.05 -> 0.1 -> 0.2 -> 0.4) during in-progress contention.
    sleep_delays: list[float] = []
    polls = 0

    async def _fake_sleep(delay: float) -> None:
        sleep_delays.append(delay)

    class _ContendedCur:
        def __init__(self) -> None:
            self._last_sql = ""

        async def execute(self, sql_text: str, params: Any = None) -> None:
            self._last_sql = sql_text

        async def fetchone(self) -> tuple[Any, ...] | None:
            nonlocal polls
            if "INSERT INTO harness.tnr_ledger" in self._last_sql:
                return None
            polls += 1
            if polls <= 4:
                return ("fp_1", "tnr_1", "in_progress", False, {}, "worker-other", 1, False)
            return ("fp_1", "tnr_1", "succeeded", False, res.model_dump(mode="json"), "worker-other", 1, False)

        async def __aenter__(self) -> _ContendedCur:
            return self

        async def __aexit__(self, *_args: object) -> None:
            return None

    class _ContendedConn:
        @asynccontextmanager
        async def transaction(self):
            yield self

        def cursor(self) -> _ContendedCur:
            return _ContendedCur()

    class _ContendedPool:
        @asynccontextmanager
        async def connection(self):
            yield _ContendedConn()

    monkeypatch.setattr(asyncio, "sleep", _fake_sleep)
    wait_store = PgTNRLedgerStore(
        pool=_ContendedPool(),
        owner_instance="worker-waiter",
        wait_timeout_sec=10.0,
    )
    claim = await wait_store.claim_or_load(
        workspace_id=WS_A,
        idempotency_key="idem_fenced",
        request_fingerprint="fp_1",
        txn_id="tnr_1",
    )
    assert claim.acquired is False
    assert claim.existing_result is not None
    assert len(sleep_delays) == 4
    assert 0.05 <= sleep_delays[0] <= 0.065
    assert 0.10 <= sleep_delays[1] <= 0.125
    assert 0.20 <= sleep_delays[2] <= 0.245
    assert 0.40 <= sleep_delays[3] <= 0.485


# ---------------------------------------------------------------------------
# H3-08: Live SSE Stream Registers Synthesized Incident Immediately
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_h3_08_live_sse_registers_incident_for_listing_and_tnr_proposal() -> None:
    """Opening a new incident via live SSE registers it in IncidentService & PG repo so GET /incidents and POST /tnr/proposals succeed (never 404)."""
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
        stream_resp = await client.get(
            "/api/v1/investigations/inc_live_auto_reg/stream",
            params={"prompt": "checkout-api returning 502 errors"},
            headers=_auth_headers("alice"),
        )
        assert stream_resp.status_code == 200
        frames = _parse_sse_frames(stream_resp.text)
        assert frames[-1][1]["type"] == "RUN_FINISHED"

        # Immediately persisted and visible via GET /api/v1/incidents!
        assert len(persisted_incidents) == 1
        assert persisted_incidents[0].incident_id == "inc_live_auto_reg"

        list_resp = await client.get("/api/v1/incidents", headers=_auth_headers("alice"))
        assert list_resp.status_code == 200
        ids = [item["incident_id"] for item in list_resp.json()["incidents"]]
        assert "inc_live_auto_reg" in ids

        # Immediately accepts TNR proposal creation (201, NEVER 404)!
        prop_resp = await client.post(
            "/api/v1/incidents/inc_live_auto_reg/tnr/proposals",
            headers=_auth_headers("alice"),
            json={"txnId": "tnr_auto_reg_1", "targetVersion": "checkout-api:rev41"},
        )
        assert prop_resp.status_code == 201, prop_resp.text
        assert prop_resp.json()["incidentId"] == "inc_live_auto_reg"


# ---------------------------------------------------------------------------
# M3-04: Case-Insensitive Actor Normalization in Self-Approval Guard
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_m3_04_case_insensitive_self_approval_blocked_registry_and_http() -> None:
    """ALICE / ' Alice ' MUST NOT approve alice's TNR proposal; distinct actor bob succeeds."""
    reg = HITLApprovalRegistry(secret="m304-secret")
    prop = reg.create_proposal(
        workspace_id=WS_A,
        incident_id="inc_m304",
        requested_by="alice",
        capability="k8s.rollout_rollback",
        target_urn=K8S_URN,
        target_version="checkout-api:rev41",
        args_hash=compute_args_hash(),
        txn_id="tnr_m304_reg",
    )
    for variant in ("ALICE", " Alice ", "aLiCe"):
        with pytest.raises(SelfApprovalForbiddenError):
            reg.approve(
                proposal_id=prop.proposal_id,
                workspace_id=WS_A,
                approver_id=variant,
            )

    # Distinct actor succeeds
    tok = reg.approve(
        proposal_id=prop.proposal_id,
        workspace_id=WS_A,
        approver_id="bob",
    )
    assert tok

    # End-to-end HTTP test via /api/v1/incidents/{id}/tnr/proposals & /tnr/approvals
    inc_svc = IncidentService()
    inc_svc.register_incident(
        inc_svc.open_incident(
            incident_id="inc_m304_http",
            workspace_id=WS_A_UUID,
            primary_urn=K8S_URN,
            title="Self-approval case check",
            severity="p1",
            started_at=datetime(2026, 12, 23, 5, 0, 0, tzinfo=timezone.utc),
        )
    )
    test_app = create_app(incident_service=inc_svc, auth_secret=AUTH_SECRET)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=test_app), base_url="http://test"
    ) as client:
        created = await client.post(
            "/api/v1/incidents/inc_m304_http/tnr/proposals",
            headers=_auth_headers("alice"),
            json={"txnId": "tnr_m304_http", "targetVersion": "checkout-api:rev41"},
        )
        assert created.status_code == 201
        proposal_id = created.json()["proposalId"]

        for same_actor_variant in ("ALICE", " Alice ", "aLiCe"):
            blocked = await client.post(
                "/api/v1/incidents/inc_m304_http/tnr/approvals",
                headers=_auth_headers(same_actor_variant),
                json={"proposalId": proposal_id},
            )
            assert blocked.status_code == 403
            assert blocked.json()["detail"]["code"] == "IM_TNR_SELF_APPROVAL_FORBIDDEN"

        allowed = await client.post(
            "/api/v1/incidents/inc_m304_http/tnr/approvals",
            headers=_auth_headers("bob"),
            json={"proposalId": proposal_id},
        )
        assert allowed.status_code == 200
        assert allowed.json()["approvalToken"]


# ---------------------------------------------------------------------------
# M3-05: Strict CitationVerifier Entity Grounding (No Loose Substring Matching)
# ---------------------------------------------------------------------------


def test_m3_05_citation_verifier_rejects_loose_substring_and_fabricated_edges() -> None:
    """Short/substring slugs like 'api' or 'out' MUST NOT ground fabricated edges against 'checkout-api timeout'."""
    raw_ev = EvidenceRef(
        evidenceId="ev_checkout_timeout",
        source="metrics.query_range",
        entityUrn="urn:k8s:prod:checkout/deployment/checkout-api",
        summary="checkout-api experienced upstream timeout calling orders-primary",
        tainted=True,
    )
    auth_ev = raw_ev.model_copy(
        update={"provenance_hash": compute_evidence_provenance_hash(raw_ev)}
    )
    verifier = CitationVerifier()

    # Loose substring spoofing: 'api' is a substring of 'checkout-api' and 'out' is a substring of 'timeout'.
    spoofed_substring_edge = CausalEdge(
        fromUrn="urn:k8s:prod:billing/deployment/api",
        toUrn="urn:k8s:prod:evil/service/out",
        relation="hallucinated_link",
        evidenceId="ev_checkout_timeout",
    )
    res_spoof = verifier.verify(
        [spoofed_substring_edge],
        [auth_ev],
        authoritative_evidence=[auth_ev],
    )
    assert res_spoof.valid is False
    assert res_spoof.verified_edges[0].verified is False
    assert "not grounded" in res_spoof.errors[0]

    # Exact URN endpoint -> accepted.
    exact_urn_edge = CausalEdge(
        fromUrn="urn:k8s:prod:checkout/deployment/checkout-api",
        toUrn="urn:pg:prod:orders/db/orders-primary",
        relation="timed_out",
        evidenceId="ev_checkout_timeout",
    )
    res_exact = verifier.verify(
        [exact_urn_edge],
        [auth_ev],
        authoritative_evidence=[auth_ev],
    )
    assert res_exact.valid is True
    assert res_exact.verified_edges[0].verified is True

    # Explicit complete structured service identifier ('orders-primary') with both endpoints grounded -> accepted.
    structured_ident_edge = CausalEdge(
        fromUrn="urn:pg:prod:orders/db/orders-primary",
        toUrn="urn:k8s:prod:checkout/deployment/checkout-api",
        relation="propagated_5xx",
        evidenceId="ev_checkout_timeout",
    )
    res_ident = verifier.verify(
        [structured_ident_edge],
        [auth_ev],
        authoritative_evidence=[auth_ev],
    )
    assert res_ident.valid is True
    assert res_ident.verified_edges[0].verified is True

    # Single-endpoint edge with fabricated target -> rejected under v1.9 dual-endpoint grounding.
    single_ep_edge = CausalEdge(
        fromUrn="urn:pg:prod:orders/db/orders-primary",
        toUrn="urn:http:prod:edge/ingress/public",
        relation="propagated_5xx",
        evidenceId="ev_checkout_timeout",
    )
    res_single = verifier.verify(
        [single_ep_edge],
        [auth_ev],
        authoritative_evidence=[auth_ev],
    )
    assert res_single.valid is False
    assert res_single.verified_edges[0].verified is False


# ---------------------------------------------------------------------------
# M3-06: Actor-Scoped SSE Replay Isolation & Heartbeat Comments
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_m3_06_actor_scoped_sse_replay_isolation_and_heartbeat() -> None:
    """Actor B in the same workspace cannot hijack/read Actor A's SSE replay buffer; long runs emit ': heartbeat'."""
    llm_calls = 0
    release_llm = asyncio.Event()
    llm_entered = asyncio.Event()

    class _CountingSlowLLM:
        provider_mode = "openai_compatible"

        async def complete(
            self,
            *,
            system_prompt: str,
            user_prompt: str,
            temperature: float = 0.0,
            response_format_json: bool = True,
            max_tokens: int | None = None,
        ) -> LLMCompletionResult:
            nonlocal llm_calls
            llm_calls += 1
            llm_entered.set()
            await release_llm.wait()
            parsed_in = json.loads(user_prompt)
            ev_id = parsed_in["evidence"][0]["evidenceId"]
            return LLMCompletionResult(
                content=json.dumps(
                    {
                        "summary": f"Run #{llm_calls}",
                        "hypotheses": [
                            {
                                "id": "H1",
                                "title": f"Diagnosis run {llm_calls}",
                                "status": "supported",
                                "confidence": 0.9,
                                "evidenceIds": [ev_id],
                            }
                        ],
                        "causal_chain": [
                            {
                                "fromUrn": K8S_URN,
                                "toUrn": "urn:pg:prod:checkout/cluster/checkout-db",
                                "relation": "exhausted_pool",
                                "evidenceId": ev_id,
                            }
                        ],
                    }
                ),
                model="mock-v17",
                provider_mode="openai_compatible",
                prompt_tokens=50,
                completion_tokens=20,
                total_tokens=70,
                latency_ms=5.0,
            )

    test_app = create_app(
        auth_secret=AUTH_SECRET,
        offline_vcr_demo=False,
        llm_client=_CountingSlowLLM(),  # type: ignore[arg-type]
        sse_heartbeat_interval_sec=0.02,
    )

    async def _release_after_delay() -> None:
        await llm_entered.wait()
        await asyncio.sleep(0.08)
        release_llm.set()

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=test_app), base_url="http://test"
    ) as client:
        # 1) Actor 'alice' runs a slow live stream -> receives ': heartbeat\n\n' comment(s) + full frames.
        releaser = asyncio.create_task(_release_after_delay())
        alice_resp = await client.get(
            "/api/v1/investigations/inc_m306/stream",
            params={"thread_id": "thr_shared", "run_id": "run_shared"},
            headers=_auth_headers("alice", roles=("viewer",)),
        )
        await releaser
        assert alice_resp.status_code == 200
        assert ": heartbeat\n\n" in alice_resp.text
        alice_frames = _parse_sse_frames(alice_resp.text)
        assert [fid for fid, _ in alice_frames] == ["1", "2", "3", "4", "5", "6"]
        assert llm_calls == 1

        # 2) Actor 'alice' resumes via Last-Event-ID -> served from her own actor-scoped replay cache (llm_calls stays 1).
        alice_resume = await client.get(
            "/api/v1/investigations/inc_m306/stream",
            params={"thread_id": "thr_shared", "run_id": "run_shared"},
            headers={**_auth_headers("alice", roles=("viewer",)), "Last-Event-ID": "4"},
        )
        assert alice_resume.status_code == 200
        assert [fid for fid, _ in _parse_sse_frames(alice_resume.text)] == ["5", "6"]
        assert llm_calls == 1

        # 3) Actor 'bob' in the SAME workspace requests the SAME incident_id & run_id with Last-Event-ID:
        #    MUST NOT hit alice's replay cache (must run independently -> llm_calls increments to 2)
        #    AND must NOT overwrite alice's cache entry!
        bob_resp = await client.get(
            "/api/v1/investigations/inc_m306/stream",
            params={"thread_id": "thr_shared", "run_id": "run_shared"},
            headers={**_auth_headers("bob", roles=("viewer",)), "Last-Event-ID": "4"},
        )
        assert bob_resp.status_code == 200
        assert llm_calls == 2

        # Verify cache has two isolated actor-scoped keys.
        assert (WS_A, "alice", "inc_m306", "run_shared") in test_app.state.sse_replay_cache
        assert (WS_A, "bob", "inc_m306", "run_shared") in test_app.state.sse_replay_cache


# ---------------------------------------------------------------------------
# M3-12: DB-Backed PgBiTemporalRepository Revision for Multi-Worker HippoRAG
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_m3_12_pg_repo_db_backed_revision_invalidates_hipporag_cache() -> None:
    """PgBiTemporalRepository.fetch_db_revision queries COUNT(*) + MAX(recorded_at) under RLS and invalidates HippoRAG cache."""
    db_state = {"count": 1, "max_rec": 1000.0, "max_inv": 0.0}
    sql_log: list[str] = []

    class _RevCur:
        async def execute(self, sql_text: str, params: Any = None) -> None:
            sql_log.append(sql_text)

        async def fetchone(self) -> tuple[Any, ...]:
            return (db_state["count"], db_state["max_rec"], db_state["max_inv"])

        async def __aenter__(self) -> _RevCur:
            return self

        async def __aexit__(self, *_args: object) -> None:
            return None

    class _RevConn:
        @asynccontextmanager
        async def transaction(self):
            yield self

        def cursor(self) -> _RevCur:
            return _RevCur()

    class _RevPool:
        @asynccontextmanager
        async def connection(self):
            yield _RevConn()

    repo = PgBiTemporalRepository(pool=_RevPool(), revision_ttl_sec=0.0)
    list_calls = 0
    t0 = datetime(2026, 12, 23, 0, 0, 0, tzinfo=timezone.utc)
    stored_facts = [
        BiTemporalFactDTO(
            workspace_id=WS_A_UUID,
            entity_urn=K8S_URN,
            fact_key="rev",
            fact_value={"v": 1},
            summary_text="checkout-api rev1",
            valid_from=t0,
            memtx_zone=MemTXZone.VERIFIED,
            taint_level=TaintLevel.CLEAN,
            source_type="test",
            author_actor="worker-1",
            provenance_hash="sha256:r1",
        )
    ]

    async def _fake_list_workspace_facts(
        workspace_id: str,
        *,
        as_of_valid_time: datetime | None = None,
        as_of_system_time: datetime | None = None,
        verified_only: bool = True,
    ) -> list[BiTemporalFactDTO]:
        nonlocal list_calls
        list_calls += 1
        return list(stored_facts)

    repo.list_workspace_facts = _fake_list_workspace_facts  # type: ignore[method-assign]

    hippo = HippoRAGRetriever(repo)
    await hippo.retrieve(workspace_id=WS_A, query_embedding=[1.0, 0.0], limit=5)
    await hippo.retrieve(workspace_id=WS_A, query_embedding=[1.0, 0.0], limit=5)
    assert list_calls == 1  # Cache hit while DB revision unchanged.

    # Another worker writes a new fact -> DB revision changes -> cache MUST refresh!
    db_state["count"] = 2
    db_state["max_rec"] = 2000.0
    stored_facts.append(
        BiTemporalFactDTO(
            workspace_id=WS_A_UUID,
            entity_urn="urn:pg:prod:checkout/cluster/checkout-db",
            fact_key="pool",
            fact_value={"max": 250},
            summary_text="checkout-db pool 250",
            valid_from=t0,
            memtx_zone=MemTXZone.VERIFIED,
            taint_level=TaintLevel.CLEAN,
            source_type="test",
            author_actor="worker-2",
            provenance_hash="sha256:r2",
        )
    )
    recalled = await hippo.retrieve(workspace_id=WS_A, query_embedding=[1.0, 0.0], limit=5)
    assert list_calls == 2
    assert len(recalled) == 2
    assert any("SET LOCAL app.current_workspace_id" in q for q in sql_log)
    assert any("EXTRACT(EPOCH FROM MAX(recorded_at))" in q for q in sql_log)
