"""CQRS one-way projector from ``cp.topology`` CloudEvents into ``harness.bi_temporal_facts``.

v1.1 hardening (H-10, M-06):
- Validates subject workspace segment matches ``event.workspaceid`` when present.
- Derives ``taint_level`` and ``memtx_zone`` from trusted source allowlist (never
  blindly marking arbitrary event sources CLEAN/VERIFIED).
- Deduplicates events idempotently by ``(workspace_id, event.id)``.
- Validates ALL candidate facts through ``MemTXGate`` before committing atomically
  in a single batch via ``store.project_batch(...)`` when supported.
"""

from __future__ import annotations

import json
from collections import OrderedDict
from collections.abc import Mapping
from typing import Any
from uuid import UUID

from app.memory.memtx import MemTXDecision, MemTXGate
from app.memory.models import BiTemporalFactDTO
from app.memory.pg_repo import BiTemporalStorePort
from app.shared.cloudevents import (
    TopologyEntityUpsertedEvent,
    compute_provenance_hash,
    parse_cloudevent,
    verify_cloudevent_raw_json,
)
from app.shared.db import _validate_workspace_id
from app.shared.types import MemTXZone, TaintLevel

DEFAULT_TRUSTED_TOPOLOGY_SOURCES: frozenset[str] = frozenset(
    {"urn:intermind:control-plane:topology"}
)
DEFAULT_DEDUP_CACHE_SIZE = 10_000
_CONTROL_PLANE_SOURCE_PREFIX = "urn:intermind:control-plane:"


class TopologyEntityProjector:
    """Projects validated ``topology.entity.upserted.v1`` events atomically into L3 memory."""

    def __init__(
        self,
        store: BiTemporalStorePort,
        *,
        memtx_gate: MemTXGate | None = None,
        trusted_sources: frozenset[str] | None = None,
        max_dedup_cache: int = DEFAULT_DEDUP_CACHE_SIZE,
        event_signing_secret: str | None = None,
        strict_source_verification: bool = False,
    ) -> None:
        self._store = store
        self._memtx_gate = memtx_gate or MemTXGate()
        self._trusted_sources = (
            trusted_sources if trusted_sources is not None else DEFAULT_TRUSTED_TOPOLOGY_SOURCES
        )
        self._max_dedup_cache = max_dedup_cache
        self._event_signing_secret = (event_signing_secret or "").strip()
        self._strict_source_verification = bool(strict_source_verification)
        self._processed_events: OrderedDict[tuple[str, str], list[BiTemporalFactDTO]] = OrderedDict()

    async def handle_raw_event(
        self,
        raw_payload: str | bytes | dict[str, Any],
        *,
        source_verified: bool | None = None,
        event_signing_secret: str | None = None,
        strict_source_verification: bool | None = None,
    ) -> list[BiTemporalFactDTO]:
        """Verify raw CloudEvent JSON signature BEFORE Pydantic parsing, then project into L3 (C3-01)."""
        effective_verified = source_verified
        effective_secret = (
            event_signing_secret.strip()
            if event_signing_secret is not None
            else self._event_signing_secret
        )
        effective_strict = (
            bool(strict_source_verification)
            if strict_source_verification is not None
            else self._strict_source_verification
        )
        if effective_verified is None and (effective_secret or effective_strict):
            raw_dict: Mapping[str, Any] | None = None
            if isinstance(raw_payload, Mapping):
                raw_dict = raw_payload
            else:
                try:
                    decoded = json.loads(
                        raw_payload.decode("utf-8")
                        if isinstance(raw_payload, (bytes, bytearray))
                        else raw_payload
                    )
                    if isinstance(decoded, Mapping):
                        raw_dict = decoded
                except Exception:
                    raw_dict = None
            raw_source = str(raw_dict.get("source") or "").strip() if raw_dict is not None else ""
            if raw_source.startswith(_CONTROL_PLANE_SOURCE_PREFIX):
                effective_verified = verify_cloudevent_raw_json(raw_payload, effective_secret)
            else:
                effective_verified = False

        event = parse_cloudevent(raw_payload, TopologyEntityUpsertedEvent)
        return await self.handle_event(event, source_verified=effective_verified)

    async def handle_event(
        self,
        event: TopologyEntityUpsertedEvent,
        *,
        source_verified: bool | None = None,
    ) -> list[BiTemporalFactDTO]:
        """Project a validated TopologyEntityUpsertedEvent atomically with event-id dedup."""
        canonical_ws = _validate_workspace_id(event.workspaceid)
        ws_uuid = UUID(canonical_ws)

        # Bind subject workspace segment to event.workspaceid when subject is supplied (H-10).
        if event.subject:
            parts = event.subject.split(".")
            if len(parts) == 5 and parts[0] == "intermind" and parts[1] == "v1":
                subj_ws = _validate_workspace_id(parts[2])
                if subj_ws != canonical_ws:
                    raise ValueError(
                        f"Subject workspace '{subj_ws}' does not match event.workspaceid '{canonical_ws}'"
                    )

        # Idempotent event-id deduplication (M-06).
        dedup_key = (canonical_ws, event.id)
        cached = self._processed_events.get(dedup_key)
        if cached is not None:
            return list(cached)

        data = event.data
        evidence_refs = [event.id, f"cloudevent:{event.source}:{event.type}"]
        if event.subject:
            evidence_refs.append(event.subject)

        # Derive taint from provenance source allowlist and optional cryptographic signature check (H2-14).
        is_trusted_source = event.source.strip() in self._trusted_sources
        if source_verified is False:
            is_trusted_source = False
        derived_zone = MemTXZone.VERIFIED if is_trusted_source else MemTXZone.QUARANTINED
        derived_taint = TaintLevel.CLEAN if is_trusted_source else TaintLevel.TAINTED
        derived_confidence = 1.0 if is_trusted_source else 0.5

        candidates: list[tuple[str, dict[str, Any], str]] = []
        if data.properties:
            for prop_key, prop_val in sorted(data.properties.items()):
                if isinstance(prop_val, dict):
                    fact_value = dict(prop_val)
                    fact_value.setdefault("version", data.version)
                else:
                    fact_value = {"value": prop_val, "version": data.version}
                summary_text = (
                    f"{data.name} {prop_key}={prop_val!r} (v{data.version})"
                )
                candidates.append((prop_key, fact_value, summary_text))
        else:
            meta_value: dict[str, Any] = {
                "entity_kind": data.entity_kind,
                "name": data.name,
                "version": data.version,
                "labels": dict(data.labels),
            }
            summary_text = (
                f"{data.entity_kind} {data.name} observed at v{data.version}"
            )
            candidates.append(("entity.meta", meta_value, summary_text))

        if data.relations:
            rel_value: dict[str, Any] = {
                "relations": [r.model_dump() for r in data.relations],
                "version": data.version,
            }
            rel_summary = (
                f"{data.name} relations ({len(data.relations)} edges) at v{data.version}"
            )
            candidates.append(("entity.relations", rel_value, rel_summary))

        # Validate ALL candidate facts through MemTXGate BEFORE persisting any,
        # so a single poisoned property blocks the entire CloudEvent atomically.
        approved_dtos: list[BiTemporalFactDTO] = []
        for fact_key, fact_value, summary_text in candidates:
            provenance_hash = compute_provenance_hash(event, fact_key, fact_value)
            candidate_dto = BiTemporalFactDTO(
                workspace_id=ws_uuid,
                entity_urn=data.entity_urn,
                fact_key=fact_key,
                fact_value=fact_value,
                summary_text=summary_text,
                valid_from=data.observed_at,
                recorded_at=event.time,
                memtx_zone=derived_zone,
                taint_level=derived_taint,
                source_type="cp_topology_event",
                author_actor=event.source,
                provenance_hash=provenance_hash,
                evidence_refs=evidence_refs,
                confidence=derived_confidence,
            )
            verdict = self._memtx_gate.evaluate(candidate_dto)
            if verdict.decision == MemTXDecision.BLOCK:
                raise ValueError(f"{verdict.error_code}: {verdict.reason}")

            effective = verdict.sanitized_fact or candidate_dto
            approved_dtos.append(
                effective.model_copy(
                    update={
                        "memtx_zone": verdict.target_zone,
                        "taint_level": verdict.taint_level,
                    }
                )
            )

        # Atomic batch commit when store supports project_batch (PostgreSQL + InMemory).
        batch_fn = getattr(self._store, "project_batch", None)
        if callable(batch_fn):
            projected = await batch_fn(
                canonical_ws,
                approved_dtos,
                recorded_at=event.time,
            )
        else:
            projected = []
            for dto in approved_dtos:
                stored = await self._store.project_topology_entity_upserted(
                    workspace_id=canonical_ws,
                    entity_urn=dto.entity_urn,
                    fact_key=dto.fact_key,
                    fact_value=dto.fact_value,
                    summary_text=dto.summary_text,
                    valid_from=dto.valid_from,
                    provenance_hash=dto.provenance_hash,
                    evidence_refs=dto.evidence_refs,
                    source_type=dto.source_type,
                    author_actor=dto.author_actor,
                    memtx_zone=dto.memtx_zone,
                    taint_level=dto.taint_level,
                    confidence=dto.confidence,
                    recorded_at=event.time,
                )
                projected.append(stored)

        while len(self._processed_events) >= self._max_dedup_cache:
            self._processed_events.popitem(last=False)
        self._processed_events[dedup_key] = list(projected)
        return projected
