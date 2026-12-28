"""Tests for Intermind v1.6.0 Track 1: Live ControlPlaneTNRExecutor & PrometheusSLOObserver (C2-02)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

import httpx
import pytest

from app.api.auth import mint_auth_token
from app.api.main import create_app
from app.incident.public import IncidentService
from app.investigation.public import (
    ControlPlaneAuthError,
    ControlPlaneTNRExecutor,
    PrometheusSLOObserver,
    SLOObservationError,
    TNRExecutionContext,
    mint_control_plane_token,
)

WS_A = "01944000-0000-7000-8000-000000000010"
AUTH_SECRET = "test-v16-shared-auth-secret"
K8S_URN = "urn:k8s:prod:checkout/deployment/checkout-api"
NGINX_URN = "urn:nginx:prod:edge/upstream/checkout-edge"
CP_BASE_URL = "http://control-plane.local:8080"
PROM_BASE_URL = "http://prometheus.local:9090"


def _seed_incident(
    inc_svc: IncidentService,
    incident_id: str,
    *,
    primary_urn: str = K8S_URN,
) -> None:
    inc_svc.register_incident(
        inc_svc.open_incident(
            incident_id=incident_id,
            workspace_id=UUID(WS_A),
            primary_urn=primary_urn,
            title=f"Incident {incident_id}",
            severity="p1",
            started_at=datetime(2026, 12, 23, 3, 0, 0, tzinfo=timezone.utc),
            alert_codes=("HTTP_5XX_SPIKE",),
        )
    )


def _auth_headers(actor_id: str, roles: tuple[str, ...] = ("operator",)) -> dict[str, str]:
    tok = mint_auth_token(
        secret=AUTH_SECRET,
        workspace_id=WS_A,
        actor_id=actor_id,
        roles=roles,
    )
    return {"Authorization": f"Bearer {tok}"}


def _verify_go_compatible_token(auth_header: str, secret: str) -> dict[str, Any]:
    """Verify Authorization header using Go kernel.VerifySignedToken rules."""
    assert auth_header.startswith("Bearer ")
    token = auth_header.split(" ", 1)[1].strip()
    parts = token.split(".")
    assert len(parts) == 2
    payload_b64, sig_b64 = parts
    expected_sig = hmac.new(
        secret.encode("utf-8"),
        payload_b64.encode("ascii"),
        hashlib.sha256,
    ).digest()
    expected_b64 = base64.urlsafe_b64encode(expected_sig).rstrip(b"=").decode("ascii")
    assert hmac.compare_digest(expected_b64, sig_b64)
    padded = payload_b64 + ("=" * (-len(payload_b64) % 4))
    claims = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    assert claims["workspace_id"] == WS_A
    assert "operator" in claims["roles"]
    return claims


async def _propose_and_approve(
    client: httpx.AsyncClient,
    *,
    incident_id: str,
    txn_id: str,
    capability: str = "k8s.rollout_rollback",
    target_version: str = "checkout-api:rev41",
    args: dict[str, Any] | None = None,
) -> str:
    prop = await client.post(
        f"/api/v1/incidents/{incident_id}/tnr/proposals",
        headers=_auth_headers("sre-proposer"),
        json={
            "txnId": txn_id,
            "capability": capability,
            "targetVersion": target_version,
            "args": args or {},
        },
    )
    assert prop.status_code == 201, prop.text
    ap = await client.post(
        f"/api/v1/incidents/{incident_id}/tnr/approvals",
        headers=_auth_headers("sre-approver"),
        json={"proposalId": prop.json()["proposalId"]},
    )
    assert ap.status_code == 200, ap.text
    return str(ap.json()["approvalToken"])


def _prom_vector_response(value: str) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [{"metric": {"service": "checkout-api"}, "value": [1734920000, value]}],
            },
        },
    )


def _k8s_deployment_dto(*, version: int = 5, revision: int = 42, replicas: int = 3) -> dict[str, Any]:
    return {
        "id": "dep-1",
        "workspace_id": WS_A,
        "urn": K8S_URN,
        "cluster": "prod",
        "namespace": "checkout",
        "name": "checkout-api",
        "image": "registry.local/checkout-api:v42",
        "replicas": replicas,
        "available_replicas": replicas,
        "revision": revision,
        "status": "degraded",
        "version": version,
        "version_tag": f"v{version}",
        "updated_at": "2026-12-23T03:00:00Z",
    }


def _k8s_snapshot_dto(
    snapshot_id: str = "snap-k8s-authoritative-01",
    *,
    version: int = 5,
    revision: int = 42,
    replicas: int = 3,
) -> dict[str, Any]:
    return {
        "snapshot_id": snapshot_id,
        "workspace_id": WS_A,
        "deployment_urn": K8S_URN,
        "cluster": "prod",
        "namespace": "checkout",
        "name": "checkout-api",
        "image": "registry.local/checkout-api:v42",
        "replicas": replicas,
        "revision": revision,
        "version": version,
        "config_hash": "abc123",
        "captured_at": "2026-12-23T03:00:01Z",
    }


@pytest.mark.asyncio
async def test_live_k8s_rollback_non_simulated_healthy_slo_mitigates_incident() -> None:
    """Live CP (simulated=False) + healthy Prometheus SLO -> SUCCEEDED, simulated=False, incident='mitigated'."""
    recorded_requests: list[tuple[str, str, dict[str, Any] | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "control-plane.local":
            _verify_go_compatible_token(request.headers["authorization"], AUTH_SECRET)
            body = json.loads(request.content.decode("utf-8")) if request.content else None
            recorded_requests.append((request.method, request.url.path, body))
            if request.url.path == "/api/v1/k8s/deployments/lookup":
                assert request.url.params.get("urn") == K8S_URN
                return httpx.Response(200, json=_k8s_deployment_dto(version=5, revision=42))
            if request.url.path == "/api/v1/k8s/deployments/snapshot":
                assert body == {"urn": K8S_URN}
                return httpx.Response(200, json=_k8s_snapshot_dto("snap-live-001", version=5, revision=42))
            if request.url.path == "/api/v1/k8s/deployments/rollback":
                assert body is not None
                assert body["urn"] == K8S_URN
                assert body["namespace"] == "checkout"
                assert body["name"] == "checkout-api"
                assert body["target_revision"] == 41
                assert body["target_version"] == "v5"
                assert body["pre_snapshot_id"] == "snap-live-001"
                assert body["dry_run"] is False
                return httpx.Response(
                    200,
                    json={
                        "status": "ok",
                        "dry_run": False,
                        "replayed": False,
                        "simulated": False,
                        "pre_snapshot": _k8s_snapshot_dto("snap-live-001", version=5, revision=42),
                        "deployment": _k8s_deployment_dto(version=6, revision=43),
                    },
                )
            return httpx.Response(404, json={"error_code": "NOT_FOUND", "message": "unexpected path"})

        if request.url.host == "prometheus.local" and request.url.path == "/api/v1/query":
            q = request.url.params.get("query", "")
            if "http_request_duration_seconds_bucket" in q:
                return _prom_vector_response("138.5")
            if "http_requests_total" in q:
                return _prom_vector_response("0.0015")
            return httpx.Response(404, json={"status": "error"})

        return httpx.Response(404)

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    executor = ControlPlaneTNRExecutor(
        control_plane_url=CP_BASE_URL,
        auth_secret=AUTH_SECRET,
        prometheus_url=PROM_BASE_URL,
        client=mock_client,
    )
    inc_svc = IncidentService()
    _seed_incident(inc_svc, "inc_live_ok")
    app = create_app(
        incident_service=inc_svc,
        auth_secret=AUTH_SECRET,
        tnr_executor=executor,
    )

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            tok = await _propose_and_approve(
                client,
                incident_id="inc_live_ok",
                txn_id="tnr_inc_live_ok_01",
                capability="k8s.rollout_rollback",
                target_version="checkout-api:rev41",
            )
            resp = await client.post(
                "/api/v1/investigations/inc_live_ok/tnr",
                headers=_auth_headers("sre-approver"),
                json={
                    "dryRun": False,
                    "txnId": "tnr_inc_live_ok_01",
                    "capability": "k8s.rollout_rollback",
                    "targetVersion": "checkout-api:rev41",
                    "idempotencyKey": "idem-live-ok-1",
                    "approvalToken": tok,
                },
            )
            assert resp.status_code == 200, resp.text
            data = resp.json()
            assert data["state"] == "succeeded"
            assert data["simulated"] is False
            assert data["incidentMitigated"] is True
            assert data["snapshot_id"] == "snap-live-001"
            assert data["invariantsVerified"] is True
            assert data["rollbackTriggered"] is False

        inc = inc_svc.get_incident("inc_live_ok")
        assert inc is not None
        assert inc.status == "mitigated"
        assert [p for _, p, _ in recorded_requests] == [
            "/api/v1/k8s/deployments/lookup",
            "/api/v1/k8s/deployments/snapshot",
            "/api/v1/k8s/deployments/rollback",
        ]
    finally:
        await mock_client.aclose()


@pytest.mark.asyncio
async def test_live_cp_reporting_simulated_true_does_not_mitigate_incident() -> None:
    """When Go CP itself reports simulated=True (no live cluster), TNR MUST report simulated=True & NOT mitigate."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "control-plane.local":
            if request.url.path == "/api/v1/k8s/deployments/lookup":
                return httpx.Response(200, json=_k8s_deployment_dto(version=5, revision=42))
            if request.url.path == "/api/v1/k8s/deployments/snapshot":
                return httpx.Response(200, json=_k8s_snapshot_dto("snap-sim-001", version=5, revision=42))
            if request.url.path == "/api/v1/k8s/deployments/rollback":
                return httpx.Response(
                    200,
                    json={
                        "status": "ok",
                        "dry_run": False,
                        "replayed": False,
                        "simulated": True,
                        "pre_snapshot": _k8s_snapshot_dto("snap-sim-001", version=5, revision=42),
                        "deployment": _k8s_deployment_dto(version=6, revision=43),
                    },
                )
        if request.url.host == "prometheus.local" and request.url.path == "/api/v1/query":
            q = request.url.params.get("query", "")
            if "http_request_duration_seconds_bucket" in q:
                return _prom_vector_response("110.0")
            return _prom_vector_response("0.001")
        return httpx.Response(404)

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    executor = ControlPlaneTNRExecutor(
        control_plane_url=CP_BASE_URL,
        auth_secret=AUTH_SECRET,
        prometheus_url=PROM_BASE_URL,
        client=mock_client,
    )
    inc_svc = IncidentService()
    _seed_incident(inc_svc, "inc_cp_sim")
    app = create_app(
        incident_service=inc_svc,
        auth_secret=AUTH_SECRET,
        tnr_executor=executor,
    )

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            tok = await _propose_and_approve(
                client,
                incident_id="inc_cp_sim",
                txn_id="tnr_inc_cp_sim_01",
            )
            resp = await client.post(
                "/api/v1/investigations/inc_cp_sim/tnr",
                headers=_auth_headers("sre-approver"),
                json={
                    "dryRun": False,
                    "txnId": "tnr_inc_cp_sim_01",
                    "idempotencyKey": "idem-cp-sim-1",
                    "approvalToken": tok,
                },
            )
            assert resp.status_code == 200
            data = resp.json()
            assert data["state"] == "succeeded"
            assert data["simulated"] is True
            assert data["incidentMitigated"] is False

        inc = inc_svc.get_incident("inc_cp_sim")
        assert inc is not None
        assert inc.status == "open"
        assert inc.last_simulated_remediation is not None
        assert inc.last_simulated_remediation["simulated"] is True
    finally:
        await mock_client.aclose()


@pytest.mark.asyncio
async def test_live_slo_regression_triggers_real_cp_rollback_with_captured_snapshot_id() -> None:
    """Post-execute SLO regression triggers real CP rollback referencing the captured snapshot_id."""
    rollback_calls: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "control-plane.local":
            body = json.loads(request.content.decode("utf-8")) if request.content else None
            if request.url.path == "/api/v1/k8s/deployments/lookup":
                return httpx.Response(200, json=_k8s_deployment_dto(version=5, revision=42))
            if request.url.path == "/api/v1/k8s/deployments/snapshot":
                return httpx.Response(200, json=_k8s_snapshot_dto("snap-pre-exec-99", version=5, revision=42))
            if request.url.path == "/api/v1/k8s/deployments/rollback":
                assert body is not None
                rollback_calls.append(body)
                if len(rollback_calls) == 1:
                    # Initial forward remediation call.
                    return httpx.Response(
                        200,
                        json={
                            "status": "ok",
                            "simulated": False,
                            "pre_snapshot": _k8s_snapshot_dto("snap-pre-exec-99", version=5, revision=42),
                            "deployment": _k8s_deployment_dto(version=6, revision=43),
                        },
                    )
                # Compensating rollback call.
                assert body["pre_snapshot_id"] == "snap-pre-exec-99"
                assert body["target_revision"] == 42
                assert body["target_version"] == "v6"
                assert body["idempotency_key"] == "rollback:idem-regress-1"
                return httpx.Response(
                    200,
                    json={
                        "status": "ok",
                        "simulated": False,
                        "deployment": _k8s_deployment_dto(version=7, revision=44),
                    },
                )
        if request.url.host == "prometheus.local" and request.url.path == "/api/v1/query":
            q = request.url.params.get("query", "")
            if "http_request_duration_seconds_bucket" in q:
                return _prom_vector_response("2450.0")
            return _prom_vector_response("0.18")
        return httpx.Response(404)

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    executor = ControlPlaneTNRExecutor(
        control_plane_url=CP_BASE_URL,
        auth_secret=AUTH_SECRET,
        prometheus_url=PROM_BASE_URL,
        client=mock_client,
    )
    inc_svc = IncidentService()
    _seed_incident(inc_svc, "inc_regress")
    app = create_app(
        incident_service=inc_svc,
        auth_secret=AUTH_SECRET,
        tnr_executor=executor,
    )

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            tok = await _propose_and_approve(
                client,
                incident_id="inc_regress",
                txn_id="tnr_inc_regress_01",
            )
            resp = await client.post(
                "/api/v1/investigations/inc_regress/tnr",
                headers=_auth_headers("sre-approver"),
                json={
                    "dryRun": False,
                    "txnId": "tnr_inc_regress_01",
                    "idempotencyKey": "idem-regress-1",
                    "approvalToken": tok,
                },
            )
            assert resp.status_code == 200
            data = resp.json()
            assert data["state"] == "rolled_back"
            assert data["rollbackTriggered"] is True
            assert data["simulated"] is False
            assert data["incidentMitigated"] is False
            assert data["snapshot_id"] == "snap-pre-exec-99"
            assert len(rollback_calls) == 2

        inc = inc_svc.get_incident("inc_regress")
        assert inc is not None
        assert inc.status == "open"
    finally:
        await mock_client.aclose()


@pytest.mark.asyncio
async def test_live_rollback_recovers_from_go_cp_stale_snapshot_invalid() -> None:
    """If Go CP rejects pre-execute snapshot_id with TNR_SNAPSHOT_INVALID after version bump, executor refreshes snapshot and retries."""
    snapshot_calls = 0
    rollback_calls: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal snapshot_calls
        if request.url.host == "control-plane.local":
            body = json.loads(request.content.decode("utf-8")) if request.content else None
            if request.url.path == "/api/v1/k8s/deployments/lookup":
                return httpx.Response(200, json=_k8s_deployment_dto(version=5, revision=42))
            if request.url.path == "/api/v1/k8s/deployments/snapshot":
                snapshot_calls += 1
                if snapshot_calls == 1:
                    return httpx.Response(200, json=_k8s_snapshot_dto("snap-v5", version=5, revision=42))
                return httpx.Response(200, json=_k8s_snapshot_dto("snap-v6-comp", version=6, revision=43))
            if request.url.path == "/api/v1/k8s/deployments/rollback":
                assert body is not None
                rollback_calls.append(body)
                if len(rollback_calls) == 1:
                    return httpx.Response(
                        200,
                        json={
                            "status": "ok",
                            "simulated": False,
                            "deployment": _k8s_deployment_dto(version=6, revision=43),
                        },
                    )
                if body["pre_snapshot_id"] == "snap-v5":
                    return httpx.Response(
                        400,
                        json={
                            "error_code": "TNR_SNAPSHOT_INVALID",
                            "message": "snapshot snap-v5 is stale (snap v5 != current v6)",
                        },
                    )
                assert body["pre_snapshot_id"] == "snap-v6-comp"
                assert body["target_revision"] == 42
                return httpx.Response(
                    200,
                    json={
                        "status": "ok",
                        "simulated": False,
                        "deployment": _k8s_deployment_dto(version=7, revision=44),
                    },
                )
        if request.url.host == "prometheus.local":
            return _prom_vector_response("999.0")
        return httpx.Response(404)

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    executor = ControlPlaneTNRExecutor(
        control_plane_url=CP_BASE_URL,
        auth_secret=AUTH_SECRET,
        prometheus_url=PROM_BASE_URL,
        client=mock_client,
    )
    inc_svc = IncidentService()
    _seed_incident(inc_svc, "inc_stale_snap")
    app = create_app(incident_service=inc_svc, auth_secret=AUTH_SECRET, tnr_executor=executor)

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            tok = await _propose_and_approve(client, incident_id="inc_stale_snap", txn_id="tnr_stale_01")
            resp = await client.post(
                "/api/v1/investigations/inc_stale_snap/tnr",
                headers=_auth_headers("sre-approver"),
                json={
                    "dryRun": False,
                    "txnId": "tnr_stale_01",
                    "idempotencyKey": "idem-stale-1",
                    "approvalToken": tok,
                },
            )
            assert resp.status_code == 200
            data = resp.json()
            assert data["state"] == "rolled_back"
            assert data["rollbackTriggered"] is True
            assert snapshot_calls == 2
            assert len(rollback_calls) == 3
    finally:
        await mock_client.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize("failure_mode", ["cp_403_preflight", "cp_500_execute", "cp_timeout_execute"])
async def test_live_cp_http_errors_and_timeouts_fail_closed_and_compensate(failure_mode: str) -> None:
    """CP 403 / 500 / timeout fail closed cleanly and compensate when execution started."""
    rollback_attempted = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal rollback_attempted
        if request.url.path == "/api/v1/k8s/deployments/lookup":
            if failure_mode == "cp_403_preflight":
                return httpx.Response(403, json={"error_code": "AUTH_FORBIDDEN", "message": "denied"})
            return httpx.Response(200, json=_k8s_deployment_dto(version=5, revision=42))
        if request.url.path == "/api/v1/k8s/deployments/snapshot":
            return httpx.Response(200, json=_k8s_snapshot_dto("snap-err-01", version=5, revision=42))
        if request.url.path == "/api/v1/k8s/deployments/rollback":
            body = json.loads(request.content.decode("utf-8"))
            if body["idempotency_key"].startswith("rollback:"):
                rollback_attempted = True
                return httpx.Response(200, json={"status": "ok", "simulated": False})
            if failure_mode == "cp_500_execute":
                return httpx.Response(500, json={"error_code": "INTERNAL", "message": "apiserver down"})
            if failure_mode == "cp_timeout_execute":
                raise httpx.ReadTimeout("control plane timed out", request=request)
        return httpx.Response(404)

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    executor = ControlPlaneTNRExecutor(
        control_plane_url=CP_BASE_URL,
        auth_secret=AUTH_SECRET,
        prometheus_url=PROM_BASE_URL,
        client=mock_client,
    )
    inc_svc = IncidentService()
    inc_id = f"inc_{failure_mode}"
    _seed_incident(inc_svc, inc_id)
    app = create_app(incident_service=inc_svc, auth_secret=AUTH_SECRET, tnr_executor=executor)

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            tok = await _propose_and_approve(client, incident_id=inc_id, txn_id=f"tnr_{failure_mode}")
            resp = await client.post(
                f"/api/v1/investigations/{inc_id}/tnr",
                headers=_auth_headers("sre-approver"),
                json={
                    "dryRun": False,
                    "txnId": f"tnr_{failure_mode}",
                    "idempotencyKey": f"idem-{failure_mode}",
                    "approvalToken": tok,
                },
            )
            assert resp.status_code == 200
            data = resp.json()
            assert data["incidentMitigated"] is False
            if failure_mode == "cp_403_preflight":
                assert data["state"] == "failed_contract"
                assert rollback_attempted is False
            else:
                assert data["state"] == "rolled_back"
                assert data["rollbackTriggered"] is True
                assert rollback_attempted is True

        inc = inc_svc.get_incident(inc_id)
        assert inc is not None
        assert inc.status == "open"
    finally:
        await mock_client.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize("prom_mode", ["nan_value", "inf_value", "empty_vector", "unreachable"])
async def test_live_prometheus_nan_missing_or_unreachable_triggers_fail_closed_rollback(
    prom_mode: str,
) -> None:
    """NaN, Inf, missing vector, or unreachable Prometheus MUST fail closed and trigger rollback."""
    rollback_called = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal rollback_called
        if request.url.host == "control-plane.local":
            if request.url.path == "/api/v1/k8s/deployments/lookup":
                return httpx.Response(200, json=_k8s_deployment_dto(version=5, revision=42))
            if request.url.path == "/api/v1/k8s/deployments/snapshot":
                return httpx.Response(200, json=_k8s_snapshot_dto("snap-prom-fail", version=5, revision=42))
            if request.url.path == "/api/v1/k8s/deployments/rollback":
                body = json.loads(request.content.decode("utf-8"))
                if body["idempotency_key"].startswith("rollback:"):
                    rollback_called = True
                return httpx.Response(
                    200,
                    json={
                        "status": "ok",
                        "simulated": False,
                        "deployment": _k8s_deployment_dto(version=6, revision=43),
                    },
                )
        if request.url.host == "prometheus.local":
            if prom_mode == "nan_value":
                return _prom_vector_response("NaN")
            if prom_mode == "inf_value":
                return _prom_vector_response("+Inf")
            if prom_mode == "empty_vector":
                return httpx.Response(
                    200,
                    json={"status": "success", "data": {"resultType": "vector", "result": []}},
                )
            raise httpx.ConnectError("prometheus connection refused", request=request)
        return httpx.Response(404)

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    executor = ControlPlaneTNRExecutor(
        control_plane_url=CP_BASE_URL,
        auth_secret=AUTH_SECRET,
        prometheus_url=PROM_BASE_URL,
        client=mock_client,
    )
    inc_svc = IncidentService()
    inc_id = f"inc_prom_{prom_mode}"
    _seed_incident(inc_svc, inc_id)
    app = create_app(incident_service=inc_svc, auth_secret=AUTH_SECRET, tnr_executor=executor)

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            tok = await _propose_and_approve(client, incident_id=inc_id, txn_id=f"tnr_prom_{prom_mode}")
            resp = await client.post(
                f"/api/v1/investigations/{inc_id}/tnr",
                headers=_auth_headers("sre-approver"),
                json={
                    "dryRun": False,
                    "txnId": f"tnr_prom_{prom_mode}",
                    "idempotencyKey": f"idem-prom-{prom_mode}",
                    "approvalToken": tok,
                },
            )
            assert resp.status_code == 200
            data = resp.json()
            assert data["state"] == "rolled_back"
            assert data["rollbackTriggered"] is True
            assert data["incidentMitigated"] is False
            assert rollback_called is True

        inc = inc_svc.get_incident(inc_id)
        assert inc is not None
        assert inc.status == "open"
    finally:
        await mock_client.aclose()


@pytest.mark.asyncio
async def test_live_k8s_scale_and_nginx_reload_routes_with_real_prometheus_slo() -> None:
    """Verify k8s.deployment_scale and nginx.config_reload routes with real Prometheus numeric SLO metrics."""
    scale_bodies: list[dict[str, Any]] = []
    nginx_paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "prometheus.local" and request.url.path == "/api/v1/query":
            q = request.url.params.get("query", "")
            if "http_request_duration_seconds_bucket" in q:
                return _prom_vector_response("125.0")
            return _prom_vector_response("0.001")
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        if request.url.path == "/api/v1/k8s/deployments/lookup":
            return httpx.Response(200, json=_k8s_deployment_dto(version=3, revision=10, replicas=2))
        if request.url.path == "/api/v1/k8s/deployments/snapshot":
            return httpx.Response(200, json=_k8s_snapshot_dto("snap-scale-1", version=3, revision=10, replicas=2))
        if request.url.path == "/api/v1/k8s/deployments/scale":
            assert body is not None
            scale_bodies.append(body)
            return httpx.Response(
                200,
                json={
                    "status": "ok",
                    "simulated": False,
                    "deployment": _k8s_deployment_dto(version=4, revision=11, replicas=body["target_replicas"]),
                },
            )
        if request.url.path == "/api/v1/nginx/upstreams/lookup":
            nginx_paths.append(request.url.path)
            return httpx.Response(
                200,
                json={
                    "id": "ng-1",
                    "workspace_id": WS_A,
                    "urn": NGINX_URN,
                    "name": "checkout-edge",
                    "version": 2,
                    "version_tag": "v2",
                },
            )
        if request.url.path == "/api/v1/nginx/config/test":
            nginx_paths.append(request.url.path)
            return httpx.Response(
                200,
                json={
                    "upstream_urn": NGINX_URN,
                    "passed": True,
                    "message": "nginx: syntax is ok",
                    "simulated": False,
                },
            )
        if request.url.path == "/api/v1/nginx/config/snapshot":
            nginx_paths.append(request.url.path)
            return httpx.Response(
                200,
                json={
                    "snapshot_id": "nginx-snap-42",
                    "workspace_id": WS_A,
                    "upstream_urn": NGINX_URN,
                    "config_hash": "hash-v2",
                    "version": 2,
                },
            )
        if request.url.path == "/api/v1/nginx/config/reload":
            nginx_paths.append(request.url.path)
            assert body is not None
            assert body["pre_snapshot_id"] == "nginx-snap-42"
            assert body["target_version"] == "v2"
            return httpx.Response(
                200,
                json={
                    "status": "ok",
                    "simulated": False,
                    "applied": True,
                    "syntax_validated": True,
                    "test_passed": True,
                    "upstream": {"urn": NGINX_URN, "version": 3, "version_tag": "v3"},
                },
            )
        return httpx.Response(404)

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    executor = ControlPlaneTNRExecutor(
        control_plane_url=CP_BASE_URL,
        control_plane_token="static-cp-token-123",
        prometheus_url=PROM_BASE_URL,
        client=mock_client,
    )
    inc_svc = IncidentService()
    _seed_incident(inc_svc, "inc_scale", primary_urn=K8S_URN)
    _seed_incident(inc_svc, "inc_nginx", primary_urn=NGINX_URN)
    app = create_app(incident_service=inc_svc, auth_secret=AUTH_SECRET, tnr_executor=executor)

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            # 1) k8s.deployment_scale
            scale_args = {"target_replicas": 6}
            tok_scale = await _propose_and_approve(
                client,
                incident_id="inc_scale",
                txn_id="tnr_scale_01",
                capability="k8s.deployment_scale",
                target_version="v3",
                args=scale_args,
            )
            r_scale = await client.post(
                "/api/v1/investigations/inc_scale/tnr",
                headers=_auth_headers("sre-approver"),
                json={
                    "dryRun": False,
                    "txnId": "tnr_scale_01",
                    "capability": "k8s.deployment_scale",
                    "targetVersion": "v3",
                    "idempotencyKey": "idem-scale-1",
                    "args": scale_args,
                    "approvalToken": tok_scale,
                },
            )
            assert r_scale.status_code == 200
            assert r_scale.json()["state"] == "succeeded"
            assert r_scale.json()["simulated"] is False
            assert r_scale.json()["incidentMitigated"] is True
            assert scale_bodies[0]["target_replicas"] == 6
            assert inc_svc.get_incident("inc_scale").status == "mitigated"  # type: ignore[union-attr]

            # 2) nginx.config_reload
            nginx_args = {"config_snippet": "upstream checkout { server 10.0.0.1:8080; }"}
            tok_ng = await _propose_and_approve(
                client,
                incident_id="inc_nginx",
                txn_id="tnr_nginx_01",
                capability="nginx.config_reload",
                target_version="v2",
                args=nginx_args,
            )
            r_ng = await client.post(
                "/api/v1/investigations/inc_nginx/tnr",
                headers=_auth_headers("sre-approver"),
                json={
                    "dryRun": False,
                    "txnId": "tnr_nginx_01",
                    "capability": "nginx.config_reload",
                    "targetVersion": "v2",
                    "idempotencyKey": "idem-nginx-1",
                    "args": nginx_args,
                    "approvalToken": tok_ng,
                },
            )
            assert r_ng.status_code == 200
            assert r_ng.json()["state"] == "succeeded"
            assert r_ng.json()["simulated"] is False
            assert r_ng.json()["incidentMitigated"] is True
            assert nginx_paths == [
                "/api/v1/nginx/upstreams/lookup",
                "/api/v1/nginx/config/test",
                "/api/v1/nginx/config/snapshot",
                "/api/v1/nginx/config/reload",
            ]
            assert inc_svc.get_incident("inc_nginx").status == "mitigated"  # type: ignore[union-attr]
    finally:
        await mock_client.aclose()


@pytest.mark.asyncio
async def test_lifespan_wires_and_closes_live_executor_and_exposes_mode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify lifespan auto-instantiation of ControlPlaneTNRExecutor, /healthz & /api/v1/guard/status mode, and clean shutdown."""
    monkeypatch.setenv("INTERMIND_DISABLE_MONTY_WARMUP", "true")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("NATS_URL", raising=False)

    # 1) Unconfigured -> simulated_local
    monkeypatch.delenv("INTERMIND_CONTROL_PLANE_URL", raising=False)
    monkeypatch.delenv("INTERMIND_CONTROL_PLANE_TOKEN", raising=False)
    monkeypatch.delenv("INTERMIND_PROMETHEUS_URL", raising=False)

    sim_app = create_app(auth_secret=AUTH_SECRET)
    async with sim_app.router.lifespan_context(sim_app):
        assert sim_app.state.tnr_executor is None
        assert sim_app.state.tnr_executor_mode == "simulated_local"
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=sim_app),
            base_url="http://test",
        ) as client:
            hz = await client.get("/healthz")
            assert hz.status_code == 200
            assert hz.json()["version"] == "1.30.0"
            assert hz.json()["tnr_executor_mode"] == "simulated_local"
            assert hz.json()["tnrExecutorMode"] == "simulated_local"

            gs = await client.get("/api/v1/guard/status")
            assert gs.status_code == 200
            assert gs.json()["tnr_executor_mode"] == "simulated_local"

    # 2) Configured -> live_control_plane + clean client shutdown
    monkeypatch.setenv("INTERMIND_CONTROL_PLANE_URL", CP_BASE_URL)
    monkeypatch.setenv("INTERMIND_CONTROL_PLANE_TOKEN", "static-live-token")
    monkeypatch.setenv("INTERMIND_PROMETHEUS_URL", PROM_BASE_URL)

    live_app = create_app(auth_secret=AUTH_SECRET)
    captured_executor: ControlPlaneTNRExecutor | None = None
    async with live_app.router.lifespan_context(live_app):
        captured_executor = live_app.state.tnr_executor
        assert isinstance(captured_executor, ControlPlaneTNRExecutor)
        assert live_app.state.tnr_executor_mode == "live_control_plane"
        assert captured_executor._client.is_closed is False
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=live_app),
            base_url="http://test",
        ) as client:
            hz = await client.get("/healthz")
            assert hz.status_code == 200
            assert hz.json()["version"] == "1.30.0"
            assert hz.json()["tnr_executor_mode"] == "live_control_plane"
            assert hz.json()["tnrExecutorMode"] == "live_control_plane"

            gs = await client.get("/api/v1/guard/status")
            assert gs.status_code == 200
            assert gs.json()["tnr_executor_mode"] == "live_control_plane"

    assert captured_executor is not None
    assert captured_executor._client.is_closed is True
    assert live_app.state.tnr_executor is None


@pytest.mark.asyncio
async def test_empty_telemetry_alerts_without_prometheus_triggers_fail_closed_rollback() -> None:
    """C3-02: Missing Prometheus numeric data alongside empty /telemetry/alerts MUST raise SLOObservationError -> ROLLED_BACK and NEVER mitigate."""
    rollback_called = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal rollback_called
        if request.url.host == "prometheus.local" and request.url.path == "/api/v1/query":
            return httpx.Response(503, json={"status": "error", "error": "prometheus unavailable"})
        if request.url.path == "/api/v1/k8s/deployments/lookup":
            return httpx.Response(200, json=_k8s_deployment_dto(version=5, revision=42))
        if request.url.path == "/api/v1/k8s/deployments/snapshot":
            return httpx.Response(200, json=_k8s_snapshot_dto("snap-no-prom", version=5, revision=42))
        if request.url.path == "/api/v1/k8s/deployments/rollback":
            body = json.loads(request.content.decode("utf-8"))
            if body["idempotency_key"].startswith("rollback:"):
                rollback_called = True
            return httpx.Response(
                200,
                json={
                    "status": "ok",
                    "simulated": False,
                    "deployment": _k8s_deployment_dto(version=6, revision=43),
                },
            )
        if request.url.path == "/api/v1/telemetry/alerts":
            return httpx.Response(200, json={"alerts": [], "count": 0})
        return httpx.Response(404)

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    executor = ControlPlaneTNRExecutor(
        control_plane_url=CP_BASE_URL,
        control_plane_token="static-cp-token-123",
        prometheus_url=PROM_BASE_URL,
        client=mock_client,
    )
    inc_svc = IncidentService()
    _seed_incident(inc_svc, "inc_no_prom")
    app = create_app(incident_service=inc_svc, auth_secret=AUTH_SECRET, tnr_executor=executor)

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            tok = await _propose_and_approve(
                client,
                incident_id="inc_no_prom",
                txn_id="tnr_no_prom_01",
            )
            resp = await client.post(
                "/api/v1/investigations/inc_no_prom/tnr",
                headers=_auth_headers("sre-approver"),
                json={
                    "dryRun": False,
                    "txnId": "tnr_no_prom_01",
                    "idempotencyKey": "idem-no-prom-1",
                    "approvalToken": tok,
                },
            )
            assert resp.status_code == 200
            data = resp.json()
            assert data["state"] == "rolled_back"
            assert data["rollbackTriggered"] is True
            assert data["incidentMitigated"] is False
            assert rollback_called is True

        inc = inc_svc.get_incident("inc_no_prom")
        assert inc is not None
        assert inc.status == "open"
    finally:
        await mock_client.aclose()


@pytest.mark.asyncio
async def test_executor_and_observer_fail_closed_on_missing_auth_or_active_alerts() -> None:
    """Missing auth credentials fail closed; missing Prometheus fails closed; active CP alerts act strictly as a veto."""
    executor_no_auth = ControlPlaneTNRExecutor(control_plane_url=CP_BASE_URL)
    ctx = TNRExecutionContext(
        txn_id="tnr_noauth",
        incident_id="inc_noauth",
        workspace_id=WS_A,
        capability="k8s.rollout_rollback",
        target_version="v1",
        idempotency_key="idem-noauth",
        target_urn=K8S_URN,
    )
    try:
        with pytest.raises(ControlPlaneAuthError):
            await executor_no_auth.dry_run(ctx)
    finally:
        await executor_no_auth.aclose()

    # Verify mint_control_plane_token helper produces valid Go-compatible token
    minted = mint_control_plane_token(secret=AUTH_SECRET, workspace_id=WS_A)
    _verify_go_compatible_token(f"Bearer {minted}", AUTH_SECRET)

    # Without prometheus_url, empty OR active /telemetry/alerts MUST raise SLOObservationError (C3-02).
    def alert_handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "prometheus.local" and request.url.path == "/api/v1/query":
            q = request.url.params.get("query", "")
            if "http_request_duration_seconds_bucket" in q:
                return _prom_vector_response("120.0")
            return _prom_vector_response("0.001")
        if request.url.path == "/api/v1/telemetry/alerts":
            return httpx.Response(
                200,
                json={
                    "alerts": [
                        {
                            "alert_id": "a1",
                            "severity": "critical",
                            "target_urn": K8S_URN,
                            "ends_at": None,
                            "annotations": {"error_rate_5xx": "0.25"},
                        }
                    ],
                    "count": 1,
                },
            )
        return httpx.Response(404)

    alert_client = httpx.AsyncClient(transport=httpx.MockTransport(alert_handler))
    observer_no_prom = PrometheusSLOObserver(
        control_plane_url=CP_BASE_URL,
        client=alert_client,
    )
    observer_with_veto = PrometheusSLOObserver(
        prometheus_url=PROM_BASE_URL,
        control_plane_url=CP_BASE_URL,
        check_control_plane_alerts=True,
        client=alert_client,
    )
    try:
        with pytest.raises(SLOObservationError, match="INTERMIND_PROMETHEUS_URL"):
            await observer_no_prom.observe(ctx)
        # Active critical alert alongside healthy Prometheus metrics acts as a degradation veto.
        with pytest.raises(SLOObservationError, match="active severe alert"):
            await observer_with_veto.observe(ctx)
    finally:
        await alert_client.aclose()

    # Neither Prometheus nor CP URL configured -> SLOObservationError
    empty_obs = PrometheusSLOObserver()
    try:
        with pytest.raises(SLOObservationError):
            await empty_obs.observe(ctx)
    finally:
        await empty_obs.aclose()
