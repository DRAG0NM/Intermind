"""Tests for bidirectional ChatOps adapters, HMAC verification, and FastAPI routes."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from datetime import datetime, timezone
from uuid import UUID

import httpx
import pytest

from app.api.main import create_app
from app.chatops.public import (
    ChatOpsAdapterRegistry,
    ChatOpsCardDTO,
    ChatOpsProvider,
    verify_callback_hmac,
)
from app.incident.public import IncidentService

_TEST_SECRET = "intermind-test-chatops-secret"
_TEST_WORKSPACE_ID = UUID("01944000-0000-7000-8000-000000000001")


def _sign(secret: str, timestamp: str, body_bytes: bytes) -> str:
    payload = f"{timestamp}.".encode("utf-8") + body_bytes
    return hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def _sample_card() -> ChatOpsCardDTO:
    return ChatOpsCardDTO(
        incidentId="inc_chatops_01",
        title="checkout-api HTTP 5xx spike after rev42 rollout",
        severity="p1",
        status="open",
        causalSummary="rev42 reduced db.max_pool_size from 100 to 10 causing saturation.",
        dualProvenanceRefs=["ev_deploy_rev42", "sop-k8s-pg-pool@v1"],
        tnrContractSummary="k8s.rollout_rollback -> checkout-api:rev41 (obs=180s)",
        txnId="tnr_inc_chatops_01_01",
        targetVersion="checkout-api:rev41",
        idempotencyKey="idem_chatops_01",
    )


def test_verify_callback_hmac_accepts_valid_and_rejects_bad_inputs() -> None:
    now = 1_766_385_600.0
    body = b'{"incidentId":"inc_1","action":"ack"}'
    ts = str(int(now))
    sig = _sign(_TEST_SECRET, ts, body)

    assert verify_callback_hmac(_TEST_SECRET, ts, body, sig, now=now) is True
    assert verify_callback_hmac(_TEST_SECRET, ts, body, f"sha256={sig}", now=now) is True
    assert verify_callback_hmac(_TEST_SECRET, ts, body, "0" * 64, now=now) is False
    assert verify_callback_hmac(_TEST_SECRET, ts, body + b" ", sig, now=now) is False
    assert verify_callback_hmac(_TEST_SECRET, "not-a-ts", body, sig, now=now) is False

    # Replay window check (> 300s old or > 300s in future).
    stale_ts = str(int(now - 301))
    stale_sig = _sign(_TEST_SECRET, stale_ts, body)
    assert verify_callback_hmac(_TEST_SECRET, stale_ts, body, stale_sig, now=now) is False

    future_ts = str(int(now + 301))
    future_sig = _sign(_TEST_SECRET, future_ts, body)
    assert verify_callback_hmac(_TEST_SECRET, future_ts, body, future_sig, now=now) is False


def test_registry_builds_native_cards_for_all_four_providers() -> None:
    registry = ChatOpsAdapterRegistry()
    card = _sample_card()

    feishu = registry.build_card(ChatOpsProvider.FEISHU, card)
    assert feishu["msg_type"] == "interactive"
    assert feishu["card"]["schema"] == "2.0"
    columns = feishu["card"]["body"]["elements"][1]["columns"]
    assert len(columns) == 4
    assert [c["elements"][0]["value"]["action"] for c in columns] == [
        "ack",
        "approve_tnr",
        "reject_tnr",
        "verify_memory",
    ]

    wecom = registry.build_card(ChatOpsProvider.WECOM, card)
    assert wecom["msgtype"] == "template_card"
    assert wecom["template_card"]["card_type"] == "button_interaction"
    assert [b["key"] for b in wecom["template_card"]["button_list"]] == [
        "ack",
        "approve_tnr",
        "reject_tnr",
        "verify_memory",
    ]

    dingtalk = registry.build_card(ChatOpsProvider.DINGTALK, card)
    assert dingtalk["msgtype"] == "actionCard"
    btns = dingtalk["actionCard"]["btns"]
    assert len(btns) == 4
    assert "action=approve_tnr" in btns[1]["actionURL"]
    assert "incidentId=inc_chatops_01" in btns[1]["actionURL"]

    slack = registry.build_card(ChatOpsProvider.SLACK, card)
    assert isinstance(slack["blocks"], list)
    action_blocks = [b for b in slack["blocks"] if b["type"] == "actions"]
    assert len(action_blocks) == 1
    assert [el["action_id"] for el in action_blocks[0]["elements"]] == [
        "intermind_ack",
        "intermind_approve_tnr",
        "intermind_reject_tnr",
        "intermind_verify_memory",
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("provider", "expected_key"),
    [
        ("feishu", "card"),
        ("wecom", "template_card"),
        ("dingtalk", "actionCard"),
        ("slack", "blocks"),
    ],
)
async def test_preview_card_endpoint_all_providers(
    provider: str,
    expected_key: str,
) -> None:
    app = create_app(chatops_secret=_TEST_SECRET)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            f"/api/v1/chatops/{provider}/cards/preview",
            json=_sample_card().model_dump(by_alias=True),
        )

    assert resp.status_code == 200
    payload = resp.json()
    assert payload["provider"] == provider
    assert payload["incidentId"] == "inc_chatops_01"
    assert expected_key in payload["card"]


@pytest.mark.asyncio
async def test_callback_executes_ack_and_approve_tnr_and_rejects_bad_hmac() -> None:
    incident_svc = IncidentService()
    incident = incident_svc.open_incident(
        incident_id="inc_chatops_01",
        workspace_id=_TEST_WORKSPACE_ID,
        primary_urn="urn:k8s:prod:checkout/deployment/checkout-api",
        title="checkout-api HTTP 5xx spike after rev42 rollout",
        severity="p1",
        started_at=datetime(2026, 12, 22, 6, 0, 0, tzinfo=timezone.utc),
        alert_codes=("HTTP_5XX_SPIKE",),
    )
    incident_svc.register_incident(incident)

    app = create_app(incident_service=incident_svc, chatops_secret=_TEST_SECRET)
    transport = httpx.ASGITransport(app=app)
    now_ts = str(int(time.time()))

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Tampered signature -> 401
        ack_body = json.dumps(
            {
                "incidentId": "inc_chatops_01",
                "action": "ack",
                "actor": "alice",
            }
        ).encode("utf-8")
        bad_resp = await client.post(
            "/api/v1/chatops/feishu/callback",
            content=ack_body,
            headers={
                "Content-Type": "application/json",
                "X-Intermind-Timestamp": now_ts,
                "X-Intermind-Signature": "deadbeef" * 8,
            },
        )
        assert bad_resp.status_code == 401

        # 2. Expired replay timestamp -> 401
        expired_ts = str(int(time.time()) - 600)
        expired_sig = _sign(_TEST_SECRET, expired_ts, ack_body)
        expired_resp = await client.post(
            "/api/v1/chatops/feishu/callback",
            content=ack_body,
            headers={
                "Content-Type": "application/json",
                "X-Intermind-Timestamp": expired_ts,
                "X-Intermind-Signature": expired_sig,
            },
        )
        assert expired_resp.status_code == 401

        # 3. Valid HMAC ack -> updates incident status to investigating
        valid_ack_sig = _sign(_TEST_SECRET, now_ts, ack_body)
        ack_resp = await client.post(
            "/api/v1/chatops/feishu/callback",
            content=ack_body,
            headers={
                "Content-Type": "application/json",
                "X-Intermind-Timestamp": now_ts,
                "X-Intermind-Signature": valid_ack_sig,
            },
        )
        assert ack_resp.status_code == 200
        ack_data = ack_resp.json()
        assert ack_data["status"] == "investigating"
        assert ack_data["action"] == "ack"
        assert ack_data["tnrResult"] is None
        assert ack_data["card"]["msg_type"] == "interactive"
        stored = incident_svc.get_incident("inc_chatops_01")
        assert stored is not None and stored.status == "investigating"

        # 4. Valid HMAC approve_tnr -> triggers TNRSagaRunner and marks mitigated
        approve_body = json.dumps(
            {
                "incidentId": "inc_chatops_01",
                "action": "approve_tnr",
                "actor": "bob",
                "txnId": "tnr_chatops_01",
                "capability": "k8s.rollout_rollback",
                "targetVersion": "checkout-api:rev41",
                "idempotencyKey": "idem_chatops_approve_01",
            }
        ).encode("utf-8")
        approve_sig = _sign(_TEST_SECRET, now_ts, approve_body)
        approve_resp = await client.post(
            "/api/v1/chatops/slack/callback",
            content=approve_body,
            headers={
                "Content-Type": "application/json",
                "X-Intermind-Timestamp": now_ts,
                "X-Intermind-Signature": f"sha256={approve_sig}",
            },
        )
        assert approve_resp.status_code == 200
        approve_data = approve_resp.json()
        assert approve_data["action"] == "approve_tnr"
        assert approve_data["status"] == "mitigated"
        assert approve_data["tnrResult"]["state"] == "succeeded"
        assert approve_data["tnrResult"]["txn_id"] == "tnr_chatops_01"
        assert isinstance(approve_data["card"]["blocks"], list)
        stored_after = incident_svc.get_incident("inc_chatops_01")
        assert stored_after is not None and stored_after.status == "mitigated"
