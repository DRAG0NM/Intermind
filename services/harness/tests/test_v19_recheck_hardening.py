"""Comprehensive unit & ASGI tests for Intermind v1.9.0 Track 2 recheck hardening.

Covers:
- C3-01: RFC 8785 (JCS) canonical JSON serialization (U+2028, U+2029, <=>, CJK, emoji,
         ECMAScript Number.toString() floats/ints, NaN/Inf rejection, golden vectors)
         and typed-model nanosecond wire preservation (_raw_wire_data / _raw_wire_time).
- H3-07: Operational reconciliation API (POST /api/v1/remediation/tnr/{idempotency_key}/reconcile),
         in-memory TNRLedgerStore.reconcile_execution, admin-only RBAC (401/403/404/409/200),
         confirmed_applied -> SUCCEEDED and confirmed_not_applied -> ROLLED_BACK.
- H3-08: Configurable TNR execution timeout via INTERMIND_TNR_TIMEOUT_MS (default 15000ms)
         plus explicit timeout_ms override triggering automatic rollback.
- M3-05: Strict CitationVerifier dual-endpoint grounding & namespace/cluster compatibility.
- Production >=32-byte secret strength guard when INTERMIND_ENV=production.
- Version bump to 1.9.0 across pyproject.toml, FastAPI app, and /healthz.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import math
import tomllib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
import pytest

from app.api.auth import mint_auth_token
from app.api.main import (
    ProductionSecretValidationError,
    create_app,
    validate_production_secrets,
)
from app.investigation.public import (
    DEFAULT_TNR_TIMEOUT_MS,
    CitationVerifier,
    InvariantCheck,
    TNRContract,
    TNRLedgerStore,
    TNRReconciliationConflictError,
    TNRReconciliationNotFoundError,
    TNRSagaResult,
    TNRSagaRunner,
    TNRState,
    compute_args_hash,
    compute_evidence_provenance_hash,
    resolve_tnr_timeout_ms,
)
from app.shared.cloudevents import (
    TelemetryAlertObservedEvent,
    TopologyEntityUpsertedEvent,
    canonicalize_cloudevent_data,
    canonicalize_json_value,
    compute_cloudevent_signature,
    extract_cloudevent_signing_fields,
    parse_cloudevent,
    verify_cloudevent_raw_json,
    verify_cloudevent_signature,
)
from app.shared.types import CausalEdge, EvidenceRef

WS_A = "01944000-0000-7000-8000-000000000001"
WS_B = "01944000-0000-7000-8000-000000000002"
AUTH_SECRET = "v19-recheck-test-auth-secret-key-0123456789"
SIGNING_SECRET = "v19-recheck-test-event-signing-secret-9876543210"
K8S_URN = "urn:k8s:prod:checkout/deployment/checkout-api"
PG_URN = "urn:pg:prod:orders/db/orders-primary"

HARNESS_ROOT = Path(__file__).resolve().parent.parent
GOLDEN_VECTORS_PATH = (
    HARNESS_ROOT.parents[1]
    / "contracts"
    / "cloudevents"
    / "signing_golden_vectors.json"
)


def _auth_headers(
    actor_id: str,
    *,
    roles: tuple[str, ...],
    workspace_id: str = WS_A,
) -> dict[str, str]:
    tok = mint_auth_token(
        secret=AUTH_SECRET,
        workspace_id=workspace_id,
        actor_id=actor_id,
        roles=roles,
    )
    return {"Authorization": f"Bearer {tok}"}


def _strong_prod_env() -> dict[str, str]:
    return {
        "INTERMIND_ENV": "production",
        "INTERMIND_AUTH_SECRET": "K8mP2vQ9xR4tW7yN1bC6fH3jL5sD0gZ8",
        "INTERMIND_EVENT_SIGNING_SECRET": "M3nB7vC1xZ9lK5jH2gF8dS4aP6oI0uY3",
        "INTERMIND_GUARD_API_TOKEN": "Q1wE5rT9yU3iO7pA2sD6fG0hJ4kL8zX5",
        "INTERMIND_APPROVAL_HMAC_SECRET": "Z9xC3vB7nM1qW5eR8tY2uI6oP4aS0dF7",
        "INTERMIND_HARNESS_CARD_HMAC_SECRET": "P4oI8uY2tR6eW0qA3sD7fG1hJ5kL9zX2",
    }


# ---------------------------------------------------------------------------
# C3-01: RFC 8785 (JCS) Canonical JSON & Golden Vectors
# ---------------------------------------------------------------------------


def test_c3_01_rfc8785_jcs_strings_unicode_and_numbers() -> None:
    """Verify RFC 8785 §3.2.2.2 / §3.2.2.3 strings, U+2028/U+2029, HTML chars, and ECMAScript numbers."""
    # Strings: U+2028, U+2029, <, >, &, CJK, emoji emitted raw UTF-8 (NEVER escaped).
    s_special = "a<b&c>d\u2028line\u2029para 中文🔥"
    assert canonicalize_json_value(s_special) == f'"{s_special}"'
    assert "\\u2028" not in canonicalize_json_value(s_special)
    assert "\\u2029" not in canonicalize_json_value(s_special)
    assert "\\u003c" not in canonicalize_json_value(s_special)

    # Control characters < 0x20 escaped minimally per RFC 8785.
    assert canonicalize_json_value('a"b\\c\b\f\n\r\t\x00\x07\x1f') == (
        '"a\\"b\\\\c\\b\\f\\n\\r\\t\\u0000\\u0007\\u001f"'
    )

    # Booleans & None
    assert canonicalize_json_value(True) == "true"
    assert canonicalize_json_value(False) == "false"
    assert canonicalize_json_value(None) == "null"

    # Numbers: exact RFC 8785 / ECMAScript Number.toString() formatting
    number_cases: list[tuple[int | float, str]] = [
        (0, "0"),
        (0.0, "0"),
        (-0.0, "0"),
        (1.0, "1"),
        (-42.0, "-42"),
        (0.1, "0.1"),
        (3.141592653589793, "3.141592653589793"),
        (1e20, "100000000000000000000"),
        (1e21, "1e+21"),
        (-1e21, "-1e+21"),
        (1e-6, "0.000001"),
        (-1e-6, "-0.000001"),
        (1e-7, "1e-7"),
        (1.23e-7, "1.23e-7"),
        (9007199254740991, "9007199254740991"),
        (-9007199254740991, "-9007199254740991"),
        (10**21, "1e+21"),
        (10**20, "100000000000000000000"),
    ]
    for raw_num, expected in number_cases:
        assert canonicalize_json_value(raw_num) == expected, f"mismatch for {raw_num!r}"

    # Reject NaN / Inf / -Inf
    for bad in (math.nan, math.inf, -math.inf):
        with pytest.raises(ValueError):
            canonicalize_json_value(bad)

    # Object key sorting + nested arrays/objects
    obj = {
        "z": [1.0, -0.0, 1e-6, 1e-7, 1e20, 1e21],
        "a": {"b": "<script>&\u2028\u2029", "a": True},
    }
    expected_obj = (
        '{"a":{"a":true,"b":"<script>&\u2028\u2029"},'
        '"z":[1,0,0.000001,1e-7,100000000000000000000,1e+21]}'
    )
    assert canonicalize_json_value(obj) == expected_obj
    assert canonicalize_cloudevent_data(obj) == expected_obj.encode("utf-8")


def test_c3_01_all_shared_golden_vectors_pass() -> None:
    """Every vector in contracts/cloudevents/signing_golden_vectors.json MUST pass."""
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
        ) = extract_cloudevent_signing_fields(event)

        assert time_utc_us == vec["expected_time_utc_us"]
        assert data_sha256 == vec["expected_data_sha256"]
        canonical_tuple = canonicalize_json_value(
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
            ]
        )
        assert canonical_tuple == vec["expected_canonical_payload"]
        sig = compute_cloudevent_signature(event, secret)
        assert sig == vec["expected_hmac_sha256"]

        signed_event = {**event, "im_event_sig": sig}
        assert verify_cloudevent_signature(signed_event, secret) is True
        assert verify_cloudevent_raw_json(json.dumps(signed_event, ensure_ascii=False), secret) is True


def test_c3_01_typed_model_preserves_nanosecond_wire_data_for_verification() -> None:
    """BOTH raw-JSON and parsed Pydantic typed models MUST verify Go nanosecond events."""
    wire_event: dict[str, Any] = {
        "specversion": "1.0",
        "id": "evt-nano-typed-01",
        "source": "urn:intermind:control-plane:topology",
        "type": "topology.entity.upserted.v1",
        "subject": f"intermind.v1.{WS_A}.topology.entity_upserted",
        "time": "2026-12-25T03:11:22.123456789Z",
        "datacontenttype": "application/json",
        "workspaceid": WS_A,
        "data": {
            "entity_urn": K8S_URN,
            "entity_kind": "deployment",
            "name": "checkout-api",
            "version": 7,
            "observed_at": "2026-12-25T03:11:22.677989466Z",
            "labels": {"env": "prod", "note": "a<b&c\u2028\u2029中文🔥"},
            "properties": {
                "ratio": 1e-6,
                "tiny": 1e-7,
                "huge": 1e20,
                "sci": 1e21,
                "neg_zero": -0.0,
                "whole_float": 1.0,
            },
            "relations": [],
        },
    }
    sig = compute_cloudevent_signature(wire_event, SIGNING_SECRET)
    wire_event["im_event_sig"] = sig
    raw_bytes = json.dumps(wire_event, ensure_ascii=False).encode("utf-8")

    # 1. Raw JSON verification succeeds.
    assert verify_cloudevent_raw_json(raw_bytes, SIGNING_SECRET) is True

    # 2. parse_cloudevent(raw_bytes) -> typed TopologyEntityUpsertedEvent verifies True!
    parsed_from_bytes = parse_cloudevent(raw_bytes, TopologyEntityUpsertedEvent)
    assert verify_cloudevent_signature(parsed_from_bytes, SIGNING_SECRET) is True
    assert compute_cloudevent_signature(parsed_from_bytes, SIGNING_SECRET) == sig

    # 3. model_validate_json(raw_bytes) directly -> verifies True!
    validated_json = TopologyEntityUpsertedEvent.model_validate_json(raw_bytes)
    assert verify_cloudevent_signature(validated_json, SIGNING_SECRET) is True

    # 4. model_validate(dict) -> verifies True!
    validated_dict = TopologyEntityUpsertedEvent.model_validate(wire_event)
    assert verify_cloudevent_signature(validated_dict, SIGNING_SECRET) is True

    # 5. Tampering data on typed model via model_copy MUST fail verification!
    tampered_data = parsed_from_bytes.data.model_copy(update={"version": 8})
    tampered_model = parsed_from_bytes.model_copy(update={"data": tampered_data})
    assert verify_cloudevent_signature(tampered_model, SIGNING_SECRET) is False

    # 6. TelemetryAlertObservedEvent with nanosecond starts_at also verifies cleanly!
    alert_wire: dict[str, Any] = {
        "specversion": "1.0",
        "id": "evt-alert-nano-01",
        "source": "urn:intermind:control-plane:telemetry",
        "type": "telemetry.alert.observed.v1",
        "subject": f"intermind.v1.{WS_A}.telemetry.alert_observed",
        "time": "2026-12-25T03:12:00.999999999Z",
        "datacontenttype": "application/json",
        "workspaceid": WS_A,
        "data": {
            "alert_id": "alt-9001",
            "fingerprint": "fp-9001",
            "severity": "critical",
            "title": "Checkout 5xx <spike> & \u2028alert",
            "target_urn": K8S_URN,
            "source_system": "prometheus",
            "starts_at": "2026-12-25T03:11:59.123456789Z",
            "labels": {},
            "annotations": {},
        },
    }
    alert_sig = compute_cloudevent_signature(alert_wire, SIGNING_SECRET)
    alert_wire["extensions"] = {"im_event_sig": alert_sig}
    alert_bytes = json.dumps(alert_wire, ensure_ascii=False).encode("utf-8")
    parsed_alert = parse_cloudevent(alert_bytes, TelemetryAlertObservedEvent)
    assert verify_cloudevent_signature(parsed_alert, SIGNING_SECRET) is True


# ---------------------------------------------------------------------------
# H3-07: Operational Reconciliation API & H3-08 Configurable TNR Timeout
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_h3_07_in_memory_tnr_ledger_store_reconcile_execution() -> None:
    """In-memory TNRLedgerStore transitions only RECONCILIATION_REQUIRED entries with full audit trail."""
    store = TNRLedgerStore()
    stuck_applied = TNRSagaResult(
        txn_id="tnr_stuck_1",
        workspace_id=WS_A,
        capability="k8s.rollout_rollback",
        idempotency_key="idem_stuck_applied",
        target_version="checkout-api:rev41",
        state=TNRState.RECONCILIATION_REQUIRED,
        escalated_to_human=True,
        reason="lease expired after execution_started_at",
    )
    stuck_not_applied = TNRSagaResult(
        txn_id="tnr_stuck_2",
        workspace_id=WS_A,
        capability="k8s.rollout_rollback",
        idempotency_key="idem_stuck_not_applied",
        target_version="checkout-api:rev41",
        state=TNRState.RECONCILIATION_REQUIRED,
        escalated_to_human=True,
        reason="lease expired after execution_started_at",
    )
    store.store_entry(WS_A, "idem_stuck_applied", "fp1", stuck_applied)
    store.store_entry(WS_A, "idem_stuck_not_applied", "fp2", stuck_not_applied)

    # 1. Not found -> TNRReconciliationNotFoundError
    with pytest.raises(TNRReconciliationNotFoundError):
        await store.reconcile_execution(
            WS_A,
            "idem_does_not_exist",
            resolution="confirmed_applied",
            actor_id="admin-alice",
            note="n/a",
        )

    # 2. confirmed_applied -> SUCCEEDED + audit fields
    res_applied = await store.reconcile_execution(
        WS_A,
        "idem_stuck_applied",
        resolution="confirmed_applied",
        actor_id="admin-alice",
        note="Verified rev41 live in k8s rollout history",
    )
    assert res_applied.state == TNRState.SUCCEEDED
    assert res_applied.escalated_to_human is False
    assert res_applied.reconciled_by == "admin-alice"
    assert res_applied.reconciled_at is not None
    assert res_applied.reconciliation_resolution == "confirmed_applied"
    assert res_applied.reconciliation_note == "Verified rev41 live in k8s rollout history"
    assert any(s.phase == "operator_reconciliation" for s in res_applied.steps)

    # 3. Reconciling an already SUCCEEDED entry -> TNRReconciliationConflictError
    with pytest.raises(TNRReconciliationConflictError):
        await store.reconcile_execution(
            WS_A,
            "idem_stuck_applied",
            resolution="confirmed_not_applied",
            actor_id="admin-bob",
            note="duplicate attempt",
        )

    # 4. confirmed_not_applied -> ROLLED_BACK + audit fields
    res_not_applied = await store.reconcile_execution(
        WS_A,
        "idem_stuck_not_applied",
        resolution="confirmed_not_applied",
        actor_id="admin-bob",
        note="Cluster audit log confirmed mutation never landed",
    )
    assert res_not_applied.state == TNRState.ROLLED_BACK
    assert res_not_applied.escalated_to_human is False
    assert res_not_applied.reconciled_by == "admin-bob"
    assert res_not_applied.reconciled_at is not None
    assert res_not_applied.reconciliation_resolution == "confirmed_not_applied"
    assert res_not_applied.reconciliation_note == "Cluster audit log confirmed mutation never landed"


@pytest.mark.asyncio
async def test_h3_07_reconcile_http_endpoint_rbac_and_state_transitions() -> None:
    """POST /api/v1/remediation/tnr/{idempotency_key}/reconcile enforces admin-only RBAC and 401/403/404/409/200."""
    runner = TNRSagaRunner()
    runner.ledger_store.store_entry(
        WS_A,
        "idem_http_rec_1",
        "fp-rec-1",
        TNRSagaResult(
            txn_id="tnr_http_rec_1",
            workspace_id=WS_A,
            capability="k8s.rollout_rollback",
            idempotency_key="idem_http_rec_1",
            target_version="checkout-api:rev41",
            state=TNRState.RECONCILIATION_REQUIRED,
            escalated_to_human=True,
        ),
    )
    runner.ledger_store.store_entry(
        WS_A,
        "idem_http_rec_2",
        "fp-rec-2",
        TNRSagaResult(
            txn_id="tnr_http_rec_2",
            workspace_id=WS_A,
            capability="k8s.rollout_rollback",
            idempotency_key="idem_http_rec_2",
            target_version="checkout-api:rev41",
            state=TNRState.RECONCILIATION_REQUIRED,
            escalated_to_human=True,
        ),
    )
    runner.ledger_store.store_entry(
        WS_A,
        "idem_http_already_ok",
        "fp-ok",
        TNRSagaResult(
            txn_id="tnr_http_ok",
            workspace_id=WS_A,
            capability="k8s.rollout_rollback",
            idempotency_key="idem_http_already_ok",
            target_version="checkout-api:rev41",
            state=TNRState.SUCCEEDED,
        ),
    )

    test_app = create_app(tnr_runner=runner, auth_secret=AUTH_SECRET, offline_vcr_demo=True)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=test_app), base_url="http://test"
    ) as client:
        # 401 unauthenticated
        r_unauth = await client.post(
            "/api/v1/remediation/tnr/idem_http_rec_1/reconcile",
            json={"resolution": "confirmed_applied", "note": "unauth"},
        )
        assert r_unauth.status_code == 401

        # 403 viewer
        r_viewer = await client.post(
            "/api/v1/remediation/tnr/idem_http_rec_1/reconcile",
            headers=_auth_headers("viewer-1", roles=("viewer",)),
            json={"resolution": "confirmed_applied", "note": "viewer"},
        )
        assert r_viewer.status_code == 403

        # 403 operator (MUST be admin only!)
        r_operator = await client.post(
            "/api/v1/remediation/tnr/idem_http_rec_1/reconcile",
            headers=_auth_headers("op-1", roles=("operator",)),
            json={"resolution": "confirmed_applied", "note": "operator"},
        )
        assert r_operator.status_code == 403

        # 403 cross-workspace admin
        r_cross_ws = await client.post(
            "/api/v1/remediation/tnr/idem_http_rec_1/reconcile",
            headers=_auth_headers("admin-a", roles=("admin",), workspace_id=WS_A),
            json={"resolution": "confirmed_applied", "note": "cross", "workspaceId": WS_B},
        )
        assert r_cross_ws.status_code == 403

        # 404 missing key
        r_404 = await client.post(
            "/api/v1/remediation/tnr/idem_nonexistent/reconcile",
            headers=_auth_headers("admin-a", roles=("admin",)),
            json={"resolution": "confirmed_applied", "note": "missing"},
        )
        assert r_404.status_code == 404

        # 409 not in reconciliation_required
        r_409 = await client.post(
            "/api/v1/remediation/tnr/idem_http_already_ok/reconcile",
            headers=_auth_headers("admin-a", roles=("admin",)),
            json={"resolution": "confirmed_applied", "note": "already ok"},
        )
        assert r_409.status_code == 409

        # 200 admin confirmed_applied -> succeeded
        r_ok1 = await client.post(
            "/api/v1/remediation/tnr/idem_http_rec_1/reconcile",
            headers=_auth_headers("admin-a", roles=("admin",)),
            json={"resolution": "confirmed_applied", "note": "Verified applied in prod"},
        )
        assert r_ok1.status_code == 200
        body1 = r_ok1.json()
        assert body1["state"] == "succeeded"
        assert body1["reconciledBy"] == "admin-a"
        assert body1["reconciledAt"]
        assert body1["reconciliationResolution"] == "confirmed_applied"
        assert body1["reconciliationNote"] == "Verified applied in prod"

        # Second reconcile attempt on same key -> 409 conflict
        r_dup = await client.post(
            "/api/v1/remediation/tnr/idem_http_rec_1/reconcile",
            headers=_auth_headers("admin-a", roles=("admin",)),
            json={"resolution": "confirmed_not_applied", "note": "second try"},
        )
        assert r_dup.status_code == 409

        # 200 admin confirmed_not_applied -> rolled_back
        r_ok2 = await client.post(
            "/api/v1/remediation/tnr/idem_http_rec_2/reconcile",
            headers=_auth_headers("admin-b", roles=("admin",)),
            json={"resolution": "confirmed_not_applied", "note": "Confirmed never applied"},
        )
        assert r_ok2.status_code == 200
        body2 = r_ok2.json()
        assert body2["state"] == "rolled_back"
        assert body2["reconciledBy"] == "admin-b"
        assert body2["reconciliationResolution"] == "confirmed_not_applied"
        assert body2["reconciliationNote"] == "Confirmed never applied"


@pytest.mark.asyncio
async def test_h3_08_configurable_tnr_timeout_ms(monkeypatch: pytest.MonkeyPatch) -> None:
    """INTERMIND_TNR_TIMEOUT_MS defaults to 15000ms and explicit timeout_ms overrides work in tests."""
    monkeypatch.delenv("INTERMIND_TNR_TIMEOUT_MS", raising=False)
    assert DEFAULT_TNR_TIMEOUT_MS == 15000
    assert resolve_tnr_timeout_ms() == 15000.0
    assert TNRSagaRunner().timeout_ms == 15000.0

    monkeypatch.setenv("INTERMIND_TNR_TIMEOUT_MS", "24000")
    assert resolve_tnr_timeout_ms() == 24000.0
    app_custom = create_app(auth_secret=AUTH_SECRET)
    assert app_custom.state.tnr_timeout_ms == 24000.0
    assert app_custom.state.tnr_runner.timeout_ms == 24000.0

    # Explicit timeout_ms override (40ms) times out slow execute_fn and triggers rollback.
    runner = TNRSagaRunner(timeout_ms=40)
    assert runner.timeout_ms == 40.0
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
    rolled_back = False

    async def _slow_exec(_k: str, _v: str) -> dict[str, Any]:
        await asyncio.sleep(0.25)
        return {"ok": True}

    async def _rb(_snap: str) -> dict[str, Any]:
        nonlocal rolled_back
        rolled_back = True
        return {"ok": True}

    res = await runner.run(
        txn_id="tnr_timeout_override",
        workspace_id=WS_A,
        contract=contract,
        idempotency_key="idem_timeout_override",
        target_version="checkout-api:rev41",
        args_hash=compute_args_hash(),
        dry_run_fn=lambda _v: asyncio.sleep(0, result={"ok": True}),
        snapshot_fn=lambda _v: asyncio.sleep(0, result="snap_to"),
        execute_fn=_slow_exec,
        observe_fn=lambda: asyncio.sleep(0, result={"p99_latency_ms": 100.0}),
        rollback_fn=_rb,
    )
    assert rolled_back is True
    assert res.state == TNRState.ROLLED_BACK
    assert res.rollback_triggered is True
    assert "timed out after 40ms" in res.reason


# ---------------------------------------------------------------------------
# M3-05: CitationVerifier Cross-Namespace & Single-Endpoint Spoofing Rejection
# ---------------------------------------------------------------------------


def test_m3_05_citation_verifier_rejects_cross_namespace_and_single_endpoint_spoofing() -> None:
    """CitationVerifier MUST reject cross-namespace slug collisions and single-endpoint fabricated nodes."""
    raw_ev = EvidenceRef(
        evidenceId="ev_prod_checkout",
        source="metrics.query_range",
        entityUrn=K8S_URN,
        summary="checkout-api in prod checkout experienced pool exhaustion calling orders-primary",
        tainted=True,
    )
    auth_ev = raw_ev.model_copy(
        update={"provenance_hash": compute_evidence_provenance_hash(raw_ev)}
    )
    verifier = CitationVerifier()

    # 1. Cross-namespace spoofing via matching trailing slug 'checkout-api' -> REJECTED!
    cross_ns_edges = [
        CausalEdge(
            fromUrn="urn:k8s:attacker-ns/deployment/checkout-api",
            toUrn=PG_URN,
            relation="exhausted_pool",
            evidenceId="ev_prod_checkout",
        ),
        CausalEdge(
            fromUrn="urn:k8s:evil:ns/deployment/checkout-api",
            toUrn=PG_URN,
            relation="exhausted_pool",
            evidenceId="ev_prod_checkout",
        ),
        CausalEdge(
            fromUrn="urn:k8s:prod:attacker-ns/deployment/checkout-api",
            toUrn=PG_URN,
            relation="exhausted_pool",
            evidenceId="ev_prod_checkout",
        ),
        CausalEdge(
            fromUrn="urn:k8s:staging:checkout/deployment/checkout-api",
            toUrn=PG_URN,
            relation="exhausted_pool",
            evidenceId="ev_prod_checkout",
        ),
        # Cross-cluster spoofing on target slug 'orders-primary'
        CausalEdge(
            fromUrn=K8S_URN,
            toUrn="urn:pg:evil:orders/db/orders-primary",
            relation="exhausted_pool",
            evidenceId="ev_prod_checkout",
        ),
        CausalEdge(
            fromUrn=K8S_URN,
            toUrn="urn:pg:attacker-ns/db/orders-primary",
            relation="exhausted_pool",
            evidenceId="ev_prod_checkout",
        ),
    ]
    for bad_edge in cross_ns_edges:
        res = verifier.verify([bad_edge], [auth_ev], authoritative_evidence=[auth_ev])
        assert res.valid is False, f"expected cross-ns edge to fail: {bad_edge}"
        assert res.verified_edges[0].verified is False
        assert res.verified_edges[0].tainted is True

    # 2. Single-endpoint grounding (fabricated target or fabricated source) -> REJECTED!
    fab_target = CausalEdge(
        fromUrn=K8S_URN,
        toUrn="urn:pg:prod:billing/cluster/fabricated-db",
        relation="hallucinated_impact",
        evidenceId="ev_prod_checkout",
    )
    fab_source = CausalEdge(
        fromUrn="urn:k8s:prod:checkout/deployment/fabricated-worker",
        toUrn=K8S_URN,
        relation="hallucinated_cause",
        evidenceId="ev_prod_checkout",
    )
    for single_edge in (fab_target, fab_source):
        res_local = verifier.verify([single_edge], [auth_ev])
        assert res_local.valid is False
        assert res_local.verified_edges[0].verified is False
        assert res_local.verified_edges[0].tainted is True

        res_auth = verifier.verify([single_edge], [auth_ev], authoritative_evidence=[auth_ev])
        assert res_auth.valid is False
        assert res_auth.verified_edges[0].verified is False
        assert res_auth.verified_edges[0].tainted is True

    # 3. Legitimate dual-endpoint cross-entity edge -> ACCEPTED!
    legit_edge = CausalEdge(
        fromUrn=K8S_URN,
        toUrn=PG_URN,
        relation="exhausted_pool",
        evidenceId="ev_prod_checkout",
    )
    res_ok = verifier.verify([legit_edge], [auth_ev], authoritative_evidence=[auth_ev])
    assert res_ok.valid is True
    assert res_ok.verified_edges[0].verified is True

    # 4. Tampered complementary evidence record MUST NOT ground the second endpoint!
    other_real = EvidenceRef(
        evidenceId="ev_redis_real",
        source="metrics.query_range",
        entityUrn="urn:redis:prod:checkout/cluster/cart-cache",
        summary="cart-cache healthy",
        tainted=True,
    )
    other_auth = other_real.model_copy(
        update={"provenance_hash": compute_evidence_provenance_hash(other_real)}
    )
    other_tampered = other_real.model_copy(update={"provenance_hash": "0" * 64})
    cross_edge = CausalEdge(
        fromUrn=K8S_URN,
        toUrn="urn:redis:prod:checkout/cluster/cart-cache",
        relation="retry_storm",
        evidenceId="ev_prod_checkout",
    )
    res_tampered_pool = verifier.verify(
        [cross_edge],
        [auth_ev, other_tampered],
        authoritative_evidence=[auth_ev, other_auth],
    )
    assert res_tampered_pool.valid is False
    assert res_tampered_pool.verified_edges[0].verified is False


# ---------------------------------------------------------------------------
# Production Secret Strength Guard (>=32 bytes, non-placeholder, high-entropy) & v1.9.0
# ---------------------------------------------------------------------------


def test_production_secret_strength_guard_and_version_1_9_0(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When INTERMIND_ENV=production, all 5 required secrets must be >=32B non-placeholder high-entropy."""
    strong = _strong_prod_env()
    # Valid production env passes cleanly.
    validate_production_secrets(strong)

    # Non-production env is a no-op.
    validate_production_secrets({"INTERMIND_ENV": "development", "INTERMIND_AUTH_SECRET": "short"})

    secret_keys = (
        "INTERMIND_AUTH_SECRET",
        "INTERMIND_EVENT_SIGNING_SECRET",
        "INTERMIND_GUARD_API_TOKEN",
        "INTERMIND_APPROVAL_HMAC_SECRET",
        "INTERMIND_HARNESS_CARD_HMAC_SECRET",
    )
    weak_samples = (
        "",
        "too-short-31-bytes-012345678901",  # 31 bytes
        "replace_with_a_very_long_secret_value_0123456789",
        "changeme_super_secret_token_value_0123456789",
        "example_production_secret_key_value_0123456789",
        "dev_only_secret_key_value_that_is_very_long_1234",
        "default_secret_key_value_that_is_very_long_12345",
        "a" * 40,
        "ab" * 20,
        "a" * 28 + "12345678",
    )
    for key in secret_keys:
        for bad_val in weak_samples:
            candidate = dict(strong)
            candidate[key] = bad_val
            with pytest.raises(ProductionSecretValidationError, match=key):
                validate_production_secrets(candidate)

    # Verify create_app() enforces the guard in production mode.
    for k, v in strong.items():
        monkeypatch.setenv(k, v)
    prod_app = create_app()
    assert prod_app.version == "1.11.0"

    monkeypatch.setenv("INTERMIND_GUARD_API_TOKEN", "changeme_placeholder_token_0123456789")
    with pytest.raises(ProductionSecretValidationError, match="INTERMIND_GUARD_API_TOKEN"):
        create_app()

    # Check pyproject.toml version == 1.11.0
    pyproject = tomllib.loads((HARNESS_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == "1.11.0"
