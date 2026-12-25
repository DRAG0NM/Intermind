"""Re-audit remediation tests for Intermind v1.20.0:

- M4-01: RFC 8785 §3.2.3 UTF-16 code-unit key sorting in canonicalize_json_value.
- M4-07: CitationVerifier cross-domain tenant/namespace scope validation.
- M4-08: Honest reconcile semantics (rollback_triggered=False on confirmed_not_applied;
  incident_service updated to "mitigated" on confirmed_applied).
- M4-12 / M4-13: Unified is_production_env() alias ("prod" / "production") and
  fail-closed INTERMIND_EVENT_SIGNING_SECRET / auth / HITL / HarnessCard checks.
- Version bump consistency to 1.20.0.
"""

from __future__ import annotations

import tomllib
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

import httpx
import pytest

from app.api.auth import mint_auth_token
from app.api.main import (
    ProductionSecretValidationError,
    create_app,
    validate_production_secrets,
)
from app.incident.public import IncidentService
from app.investigation.citation_verifier import (
    CitationVerifier,
    compute_evidence_provenance_hash,
)
from app.investigation.tnr_saga import (
    HITLApprovalRegistry,
    TNRSagaResult,
    TNRSagaRunner,
    TNRState,
    build_reconciled_tnr_result,
)
from app.shared.cloudevents import canonicalize_json_value
from app.shared.config import is_production_env
from app.shared.types import CausalEdge, EvidenceRef
from evals.harness_card import PLATFORM_VERSION, build_harness_card

HARNESS_ROOT = Path(__file__).resolve().parent.parent
WS_A = "01944000-0000-7000-8000-000000000001"
AUTH_SECRET = "v120-reaudit-auth-secret-material-9876543210"
K8S_URN = "urn:k8s:prod:checkout/deployment/checkout-api"


def _auth_headers(actor_id: str, *, roles: tuple[str, ...], workspace_id: str = WS_A) -> dict[str, str]:
    tok = mint_auth_token(
        secret=AUTH_SECRET,
        workspace_id=workspace_id,
        actor_id=actor_id,
        roles=roles,
    )
    return {"Authorization": f"Bearer {tok}"}


def _strong_env(env_value: str) -> dict[str, str]:
    return {
        "INTERMIND_ENV": env_value,
        "INTERMIND_AUTH_SECRET": "K8mP2vQ9xR4tW7yN1bC6fH3jL5sD0gZ8",
        "INTERMIND_EVENT_SIGNING_SECRET": "M3nB7vC1xZ9lK5jH2gF8dS4aP6oI0uY3",
        "INTERMIND_GUARD_API_TOKEN": "Q1wE5rT9yU3iO7pA2sD6fG0hJ4kL8zX5",
        "INTERMIND_APPROVAL_HMAC_SECRET": "Z9xC3vB7nM1qW5eR8tY2uI6oP4aS0dF7",
        "INTERMIND_HARNESS_CARD_HMAC_SECRET": "P4oI8uY2tR6eW0qA3sD7fG1hJ5kL9zX2",
    }


def test_m4_01_rfc8785_utf16_code_unit_key_sorting() -> None:
    """RFC 8785 §3.2.3: U+1F600 (0xD83D 0xDE00) MUST sort before U+E000 (0xE000)."""
    payload = {
        "\uE000": "pua",
        "\U0001F600": "emoji",
        "z": 1,
        "a": 2,
        "\u007f": "del",
        "\u0080": "latin1",
    }
    encoded = canonicalize_json_value(payload)
    expected = '{"a":2,"z":1,"\u007f":"del","\u0080":"latin1","\U0001F600":"emoji","\uE000":"pua"}'
    assert encoded == expected


def test_m4_07_citation_verifier_rejects_cross_tenant_scope() -> None:
    """Cross-domain URNs sharing env ('prod') but differing in tenant ('attacker-tenant') MUST be rejected."""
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

    spoofed_edge = CausalEdge(
        fromUrn=K8S_URN,
        toUrn="urn:pg:prod:attacker-tenant/db/orders-primary",
        relation="exhausted_pool",
        evidenceId="ev_prod_checkout",
    )
    res_local = verifier.verify([spoofed_edge], [auth_ev])
    assert res_local.valid is False
    assert res_local.verified_edges[0].verified is False
    assert res_local.verified_edges[0].tainted is True

    res_auth = verifier.verify([spoofed_edge], [auth_ev], authoritative_evidence=[auth_ev])
    assert res_auth.valid is False
    assert res_auth.verified_edges[0].verified is False
    assert res_auth.verified_edges[0].tainted is True

    # Same-tenant cross-domain edge remains accepted.
    same_tenant_edge = CausalEdge(
        fromUrn=K8S_URN,
        toUrn="urn:pg:prod:checkout/db/orders-primary",
        relation="exhausted_pool",
        evidenceId="ev_prod_checkout",
    )
    res_ok = verifier.verify([same_tenant_edge], [auth_ev], authoritative_evidence=[auth_ev])
    assert res_ok.valid is True
    assert res_ok.verified_edges[0].verified is True


@pytest.mark.asyncio
async def test_m4_08_honest_reconcile_audit_and_incident_state() -> None:
    """confirmed_not_applied sets rollback_triggered=False; confirmed_applied mitigates real incident."""
    stuck_not_applied = TNRSagaResult(
        txn_id="tnr_m408_not_applied",
        workspace_id=WS_A,
        incident_id="inc_m408_not_applied",
        capability="k8s.rollout_rollback",
        idempotency_key="idem_m408_not_applied",
        target_version="checkout-api:rev41",
        state=TNRState.RECONCILIATION_REQUIRED,
        escalated_to_human=True,
        simulated=False,
    )
    reconciled_unit = build_reconciled_tnr_result(
        stuck_not_applied,
        resolution="confirmed_not_applied",
        actor_id="admin-alice",
        note="Verified mutation never reached k8s API",
    )
    assert reconciled_unit.state == TNRState.ROLLED_BACK
    assert reconciled_unit.rollback_triggered is False
    assert reconciled_unit.escalated_to_human is False

    incident_service = IncidentService()
    inc_applied = incident_service.open_incident(
        incident_id="inc_m408_applied",
        workspace_id=UUID(WS_A),
        primary_urn=K8S_URN,
        title="Checkout latency spike",
        severity="high",
        started_at=datetime.now(timezone.utc),
    )
    incident_service.register_incident(inc_applied)

    inc_not_applied = incident_service.open_incident(
        incident_id="inc_m408_not_applied",
        workspace_id=UUID(WS_A),
        primary_urn=K8S_URN,
        title="Checkout retry storm",
        severity="high",
        started_at=datetime.now(timezone.utc),
    )
    incident_service.register_incident(inc_not_applied)

    runner = TNRSagaRunner()
    runner.ledger_store.store_entry(
        WS_A,
        "idem_m408_applied",
        "fp-applied",
        TNRSagaResult(
            txn_id="tnr_m408_applied",
            workspace_id=WS_A,
            incident_id="inc_m408_applied",
            capability="k8s.rollout_rollback",
            idempotency_key="idem_m408_applied",
            target_version="checkout-api:rev41",
            state=TNRState.RECONCILIATION_REQUIRED,
            escalated_to_human=True,
            simulated=False,
        ),
    )
    runner.ledger_store.store_entry(
        WS_A,
        "idem_m408_not_applied",
        "fp-not-applied",
        stuck_not_applied,
    )
    runner.ledger_store.store_entry(
        WS_A,
        "idem_m408_missing_inc",
        "fp-missing-inc",
        TNRSagaResult(
            txn_id="tnr_m408_missing_inc",
            workspace_id=WS_A,
            incident_id=None,
            capability="k8s.rollout_rollback",
            idempotency_key="idem_m408_missing_inc",
            target_version="checkout-api:rev41",
            state=TNRState.RECONCILIATION_REQUIRED,
            escalated_to_human=True,
            simulated=False,
        ),
    )

    test_app = create_app(
        tnr_runner=runner,
        incident_service=incident_service,
        auth_secret=AUTH_SECRET,
        offline_vcr_demo=True,
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=test_app), base_url="http://test"
    ) as client:
        r_applied = await client.post(
            "/api/v1/remediation/tnr/idem_m408_applied/reconcile",
            headers=_auth_headers("admin-a", roles=("admin",)),
            json={"resolution": "confirmed_applied", "note": "Live rollout verified"},
        )
        assert r_applied.status_code == 200
        body_applied = r_applied.json()
        assert body_applied["state"] == "succeeded"
        assert body_applied["incidentMitigated"] is True
        assert body_applied["rollbackTriggered"] is False
        updated = incident_service.get_incident("inc_m408_applied")
        assert updated is not None
        assert updated.status == "mitigated"

        r_not_applied = await client.post(
            "/api/v1/remediation/tnr/idem_m408_not_applied/reconcile",
            headers=_auth_headers("admin-b", roles=("admin",)),
            json={"resolution": "confirmed_not_applied", "note": "Never applied"},
        )
        assert r_not_applied.status_code == 200
        body_not_applied = r_not_applied.json()
        assert body_not_applied["state"] == "rolled_back"
        assert body_not_applied["rollbackTriggered"] is False
        assert body_not_applied["incidentMitigated"] is False
        unchanged = incident_service.get_incident("inc_m408_not_applied")
        assert unchanged is not None
        assert unchanged.status == "open"

        r_missing_inc = await client.post(
            "/api/v1/remediation/tnr/idem_m408_missing_inc/reconcile",
            headers=_auth_headers("admin-c", roles=("admin",)),
            json={"resolution": "confirmed_applied", "note": "No linked incident"},
        )
        assert r_missing_inc.status_code == 200
        assert r_missing_inc.json()["incidentMitigated"] is False


@pytest.mark.asyncio
async def test_m4_12_m4_13_prod_alias_and_fail_closed_secrets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """INTERMIND_ENV=prod triggers identical fail-closed guards as INTERMIND_ENV=production."""
    assert is_production_env("production") is True
    assert is_production_env("PROD") is True
    assert is_production_env(" prod ") is True
    assert is_production_env("development") is False
    assert is_production_env("staging") is False
    assert is_production_env("") is False

    for env_val in ("prod", "PROD", "production"):
        strong = _strong_env(env_val)
        validate_production_secrets(strong)

        missing_event_sig = dict(strong)
        missing_event_sig["INTERMIND_EVENT_SIGNING_SECRET"] = ""
        with pytest.raises(
            ProductionSecretValidationError, match="INTERMIND_EVENT_SIGNING_SECRET"
        ):
            validate_production_secrets(missing_event_sig)

        short_event_sig = dict(strong)
        short_event_sig["INTERMIND_EVENT_SIGNING_SECRET"] = "short-key"
        with pytest.raises(
            ProductionSecretValidationError, match="INTERMIND_EVENT_SIGNING_SECRET"
        ):
            validate_production_secrets(short_event_sig)

    # Set INTERMIND_ENV=prod with strong secrets and verify fail-closed runtime guards.
    for key, val in _strong_env("prod").items():
        monkeypatch.setenv(key, val)

    # HITLApprovalRegistry rejects empty secret in prod.
    with pytest.raises(ValueError, match="HITLApprovalRegistry secret"):
        HITLApprovalRegistry(secret="")

    # build_harness_card rejects missing signing secret in prod.
    monkeypatch.delenv("INTERMIND_HARNESS_CARD_HMAC_SECRET", raising=False)
    monkeypatch.delenv("INTERMIND_EVAL_SIGNING_SECRET", raising=False)
    with pytest.raises(ValueError, match="INTERMIND_HARNESS_CARD_HMAC_SECRET"):
        build_harness_card([], tool_manifest_hash="sha256:test")

    # Restore card secret for create_app().
    monkeypatch.setenv(
        "INTERMIND_HARNESS_CARD_HMAC_SECRET",
        _strong_env("prod")["INTERMIND_HARNESS_CARD_HMAC_SECRET"],
    )
    prod_app = create_app(offline_vcr_demo=True)
    # Demo readonly fallback MUST remain blocked when INTERMIND_ENV=prod.
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=prod_app), base_url="http://test"
    ) as client:
        unauth = await client.get("/api/v1/remediation/tnr/status")
        assert unauth.status_code == 401


@pytest.mark.asyncio
async def test_v120_version_consistency() -> None:
    pyproject = tomllib.loads((HARNESS_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == "1.20.0"
    assert PLATFORM_VERSION == "1.20.0"

    card = build_harness_card(
        [],
        tool_manifest_hash="sha256:v120",
        signing_secret="test-card-secret-0123456789abcdef",
    )
    assert card.platform_version == "1.20.0"

    test_app = create_app(auth_secret=AUTH_SECRET, offline_vcr_demo=True)
    assert test_app.version == "1.20.0"
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=test_app), base_url="http://test"
    ) as client:
        hz = await client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["version"] == "1.20.0"

        tnr_status = await client.get(
            "/api/v1/remediation/tnr/status",
            headers=_auth_headers("viewer-1", roles=("viewer",)),
        )
        assert tnr_status.status_code == 200
        assert tnr_status.json()["version"] == "1.20.0"
