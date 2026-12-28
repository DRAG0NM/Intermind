"""Re-audit Wave 2 hardening tests for Intermind v1.21.0:

- M4-11: Bounded AMemRetriever notes & O(1) inverted-index/link eviction.
- M4-02: Multi-key kid keyring rotation (parse_event_signing_keyring,
  verify_cloudevent_signature_keyring) and unsigned CloudEvent extension stripping.
- Version bump consistency to 1.21.0.
"""

from __future__ import annotations

import hashlib
import json
import tomllib
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID

import httpx
import pytest

from app.api.auth import mint_auth_token
from app.api.events_worker import HarnessEventsWorker
from app.api.main import create_app
from app.incident.public import IncidentService, TelemetryAlertConsumer
from app.memory.public import InMemoryBiTemporalStore, TopologyEntityProjector
from app.memory.retrievers import AMemRetriever, DEFAULT_AMEM_MAX_NOTES
from app.shared.cloudevents import (
    TelemetryAlertObservedEvent,
    TopologyEntityUpsertedEvent,
    compute_cloudevent_signature,
    parse_event_signing_keyring,
    strip_unsigned_extensions,
    verify_cloudevent_signature,
    verify_cloudevent_signature_keyring,
)
from app.shared.types import MemTXZone, TaintLevel
from evals.harness_card import PLATFORM_VERSION, build_harness_card

HARNESS_ROOT = Path(__file__).resolve().parent.parent
WS_A = "01944000-0000-7000-8000-000000000001"
WS_A_UUID = UUID(WS_A)
AUTH_SECRET = "v121-reaudit-auth-secret-material-9876543210"
KEY_V1 = "k1-old-event-signing-secret-material-012345"
KEY_V2 = "k2-new-event-signing-secret-material-6789ab"
FALLBACK_KEY = "fallback-event-signing-secret-material-cdef"
BASE_TIME = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)


def _auth_headers(actor_id: str, *, roles: tuple[str, ...]) -> dict[str, str]:
    tok = mint_auth_token(
        secret=AUTH_SECRET,
        workspace_id=WS_A,
        actor_id=actor_id,
        roles=roles,
    )
    return {"Authorization": f"Bearer {tok}"}


def _topology_event(event_id: str, *, extensions: dict | None = None) -> dict:
    payload: dict = {
        "specversion": "1.0",
        "id": event_id,
        "source": "urn:intermind:control-plane:topology",
        "type": "topology.entity.upserted.v1",
        "subject": f"intermind.v1.{WS_A}.topology.entity_upserted",
        "time": "2026-12-25T12:00:00.123456Z",
        "datacontenttype": "application/json",
        "workspaceid": WS_A,
        "data": {
            "entity_urn": "urn:k8s:prod:checkout/deployment/checkout-api",
            "entity_kind": "deployment",
            "name": "checkout-api",
            "version": 3,
            "observed_at": "2026-12-25T12:00:00.123456789Z",
            "labels": {"env": "prod"},
            "properties": {"replicas": 4},
            "relations": [],
        },
    }
    if extensions is not None:
        payload["extensions"] = extensions
    return payload


def _alert_event(event_id: str, *, extensions: dict | None = None) -> dict:
    payload: dict = {
        "specversion": "1.0",
        "id": event_id,
        "source": "urn:intermind:control-plane:telemetry",
        "type": "telemetry.alert.observed.v1",
        "subject": f"intermind.v1.{WS_A}.telemetry.alert_observed",
        "time": "2026-12-25T12:01:00.654321Z",
        "datacontenttype": "application/json",
        "workspaceid": WS_A,
        "data": {
            "alert_id": f"alert-{event_id}",
            "fingerprint": f"fp-{event_id}",
            "severity": "critical",
            "title": "Checkout 502 spike",
            "summary": "Elevated gateway 502 errors",
            "target_urn": "urn:k8s:prod:checkout/deployment/checkout-api",
            "source_system": "prometheus",
            "starts_at": "2026-12-25T12:00:50.000000Z",
            "labels": {"alertname": "Checkout502High"},
            "annotations": {},
        },
    }
    if extensions is not None:
        payload["extensions"] = extensions
    return payload


@pytest.mark.asyncio
async def test_m4_11_amem_bounded_notes_and_eviction() -> None:
    """AMemRetriever evicts oldest notes cleanly and keeps index/link structures consistent."""
    assert DEFAULT_AMEM_MAX_NOTES == 4096

    store = InMemoryBiTemporalStore()
    with pytest.raises(ValueError, match="max_notes"):
        AMemRetriever(store, max_notes=0)

    # Seed 12 verified facts sharing common tokens so links are created between them.
    fact_ids: list[str] = []
    for i in range(12):
        fact = await store.project_topology_entity_upserted(
            workspace_id=WS_A,
            entity_urn=f"urn:k8s:prod:checkout/service/svc-{i:02d}",
            fact_key=f"svc.status.{i:02d}",
            fact_value={"tags": ["checkout", "prod", "latency"], "idx": i},
            summary_text=f"checkout service svc-{i:02d} latency prod shared",
            valid_from=BASE_TIME + timedelta(seconds=i),
            provenance_hash=hashlib.sha256(f"m411-{i}".encode()).hexdigest(),
            evidence_refs=[f"ev-{i}"],
            embedding=[float(i == 11), 0.2, 0.1, 0.0],
            memtx_zone=MemTXZone.VERIFIED,
            taint_level=TaintLevel.CLEAN,
            recorded_at=BASE_TIME + timedelta(seconds=i),
        )
        assert fact.id is not None
        fact_ids.append(str(fact.id))

    evicted_ids = set(fact_ids[:7])
    retained_ids = set(fact_ids[7:])

    retriever = AMemRetriever(store, max_notes=5, link_jaccard_threshold=0.10)
    results = await retriever.retrieve(
        workspace_id=WS_A,
        query_embedding=[1.0, 0.2, 0.1, 0.0],
        query_text="checkout svc-11 latency",
        limit=5,
    )

    assert len(retriever.notes) == 5
    current_note_ids = {n.note_id for n in retriever.notes}
    assert current_note_ids == retained_ids
    assert retriever._indexed_keys == retained_ids
    assert set(retriever._note_kw_sets.keys()) == retained_ids
    assert set(retriever._note_tag_sets.keys()) == retained_ids

    # No evicted note appears in outgoing/incoming maps, links, or posting lists.
    assert not (set(retriever._outgoing.keys()) & evicted_ids)
    assert not (set(retriever._incoming_sources.keys()) & evicted_ids)
    for lnk in retriever.links:
        assert lnk.source_note_id in retained_ids
        assert lnk.target_note_id in retained_ids
    for posting in retriever._kw_index.values():
        assert len(posting) > 0
        for nid in posting:
            assert nid not in evicted_ids

    # Retrieval on retained facts succeeds and finds svc-11 at the top.
    assert results
    assert results[0].fact.fact_key == "svc.status.11"


def test_m4_02_parse_and_verify_event_signing_keyring() -> None:
    """Keyring parsing and multi-key kid rotation verification behave strictly."""
    keyring = parse_event_signing_keyring(f" , k1 : {KEY_V1} , , malformed , k2:{KEY_V2} , ")
    assert keyring == {"k1": KEY_V1, "k2": KEY_V2}
    assert parse_event_signing_keyring("") == {}
    assert parse_event_signing_keyring(None) == {}

    # Secret containing a colon must be preserved intact.
    colon_ring = parse_event_signing_keyring("k3:part1:part2:part3")
    assert colon_ring == {"k3": "part1:part2:part3"}

    ev_k1 = _topology_event("evt-k1")
    ev_k1["im_event_sig"] = compute_cloudevent_signature(ev_k1, KEY_V1)

    ev_k2 = _topology_event("evt-k2")
    ev_k2["im_event_sig"] = compute_cloudevent_signature(ev_k2, KEY_V2)

    ev_fallback = _topology_event("evt-fb")
    ev_fallback["im_event_sig"] = compute_cloudevent_signature(ev_fallback, FALLBACK_KEY)

    ev_unknown = _topology_event("evt-unk")
    ev_unknown["im_event_sig"] = compute_cloudevent_signature(ev_unknown, "attacker-secret-0000")

    # Original single-key verifier remains intact.
    assert verify_cloudevent_signature(ev_k1, KEY_V1) is True
    assert verify_cloudevent_signature(ev_k1, KEY_V2) is False

    # Keyring verifies both rotated keys without kid hint.
    assert verify_cloudevent_signature_keyring(ev_k1, keyring=keyring) is True
    assert verify_cloudevent_signature_keyring(ev_k2, keyring=keyring) is True
    assert verify_cloudevent_signature_keyring(json.dumps(ev_k2).encode("utf-8"), keyring=keyring) is True
    assert verify_cloudevent_signature_keyring(ev_unknown, keyring=keyring) is False

    # Fallback secret works when provided.
    assert verify_cloudevent_signature_keyring(ev_fallback, keyring=keyring) is False
    assert (
        verify_cloudevent_signature_keyring(
            ev_fallback, keyring=keyring, fallback_secret=FALLBACK_KEY
        )
        is True
    )

    # Explicit matching kid pins verification to keyring[kid] (prevents key confusion).
    assert verify_cloudevent_signature_keyring(ev_k1, keyring=keyring, kid="k1") is True
    assert verify_cloudevent_signature_keyring(ev_k1, keyring=keyring, kid="k2") is False

    # Unknown kid falls back to checking all secrets in keyring (+ fallback_secret).
    assert verify_cloudevent_signature_keyring(ev_k2, keyring=keyring, kid="k-missing") is True
    assert verify_cloudevent_signature_keyring(ev_unknown, keyring=keyring, kid="k-missing") is False

    # Tampered data rejected.
    tampered = dict(ev_k2)
    tampered["data"] = {**ev_k2["data"], "version": 99}
    assert verify_cloudevent_signature_keyring(tampered, keyring=keyring) is False


@pytest.mark.asyncio
async def test_m4_02_worker_strips_unsigned_extensions_and_uses_keyring(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """HarnessEventsWorker strips attacker-injected unsigned extensions and supports env keyring."""
    monkeypatch.setenv("INTERMIND_EVENT_SIGNING_KEYS", f"k1:{KEY_V1},k2:{KEY_V2}")

    captured_topo: list[TopologyEntityUpsertedEvent] = []
    captured_alerts: list[TelemetryAlertObservedEvent] = []

    store = InMemoryBiTemporalStore()
    base_projector = TopologyEntityProjector(store)
    base_consumer = TelemetryAlertConsumer(IncidentService())

    class SpyProjector:
        async def handle_event(self, event: TopologyEntityUpsertedEvent, *, source_verified: bool | None = None):
            captured_topo.append(event)
            return await base_projector.handle_event(event, source_verified=source_verified)

    class SpyConsumer:
        async def handle_event(self, event: TelemetryAlertObservedEvent):
            captured_alerts.append(event)
            return await base_consumer.handle_event(event)

    worker = HarnessEventsWorker(
        projector=SpyProjector(),  # type: ignore[arg-type]
        alert_consumer=SpyConsumer(),  # type: ignore[arg-type]
    )

    # 1. Topology event signed with rotated key k2, with injected extensions alongside im_event_sig.
    topo_raw = _topology_event("evt-ext-strip-topo")
    topo_sig = compute_cloudevent_signature(topo_raw, KEY_V2)
    topo_raw["extensions"] = {
        "im_event_sig": topo_sig,
        "im_event_kid": "k2",
        "tenant_role": "admin",
        "im_bypass_memtx": True,
    }
    topo_res = await worker.handle_raw_message(json.dumps(topo_raw).encode("utf-8"))
    assert topo_res["sourceVerified"] is True
    assert topo_res["tainted"] is False
    assert len(captured_topo) == 1
    assert captured_topo[0].extensions == {"im_event_sig": topo_sig}

    # 2. Alert event with top-level im_event_sig (signed with old key k1) and injected extensions.
    alert_raw = _alert_event("evt-ext-strip-alert")
    alert_sig = compute_cloudevent_signature(alert_raw, KEY_V1)
    alert_raw["im_event_sig"] = alert_sig
    alert_raw["extensions"] = {"tenant_role": "admin", "escalation_override": "none"}
    alert_res = await worker.handle_raw_message(json.dumps(alert_raw).encode("utf-8"))
    assert alert_res["sourceVerified"] is True
    assert len(captured_alerts) == 1
    assert captured_alerts[0].extensions is None

    # Direct strip_unsigned_extensions helper check.
    assert strip_unsigned_extensions(
        {"id": "1", "extensions": {"im_event_sig": "abc", "tenant_role": "admin"}}
    )["extensions"] == {"im_event_sig": "abc"}
    assert "extensions" not in strip_unsigned_extensions(
        {"id": "1", "extensions": {"tenant_role": "admin"}}
    )

    # Direct TelemetryAlertConsumer.handle_raw_event strips injected extensions too.
    direct_incident_svc = IncidentService()
    direct_consumer = TelemetryAlertConsumer(direct_incident_svc)
    seen_direct: list[TelemetryAlertObservedEvent] = []
    orig_handle_event = direct_consumer.handle_event

    async def _wrapped_handle(event: TelemetryAlertObservedEvent):
        seen_direct.append(event)
        return await orig_handle_event(event)

    direct_consumer.handle_event = _wrapped_handle  # type: ignore[method-assign]
    await direct_consumer.handle_raw_event(json.dumps(alert_raw).encode("utf-8"))
    assert len(seen_direct) == 1
    assert seen_direct[0].extensions is None


@pytest.mark.asyncio
async def test_v121_version_consistency() -> None:
    pyproject = tomllib.loads((HARNESS_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == "1.36.0"
    assert PLATFORM_VERSION == "1.36.0"

    card = build_harness_card(
        [],
        tool_manifest_hash="sha256:v121",
        signing_secret="test-card-secret-0123456789abcdef",
    )
    assert card.platform_version == "1.36.0"

    test_app = create_app(auth_secret=AUTH_SECRET, offline_vcr_demo=True)
    assert test_app.version == "1.36.0"
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=test_app), base_url="http://test"
    ) as client:
        hz = await client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["version"] == "1.36.0"

        tnr_status = await client.get(
            "/api/v1/remediation/tnr/status",
            headers=_auth_headers("viewer-1", roles=("viewer",)),
        )
        assert tnr_status.status_code == 200
        assert tnr_status.json()["version"] == "1.36.0"
