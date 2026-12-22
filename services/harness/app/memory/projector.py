"""CQRS one-way projector from ``cp.topology`` CloudEvents into ``harness.bi_temporal_facts``."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from app.memory.memtx import MemTXDecision, MemTXGate
from app.memory.models import BiTemporalFactDTO
from app.memory.pg_repo import BiTemporalStorePort
from app.shared.cloudevents import (
    TopologyEntityUpsertedEvent,
    compute_provenance_hash,
    parse_cloudevent,
)
from app.shared.db import _validate_workspace_id
from app.shared.types import MemTXZone, TaintLevel


class TopologyEntityProjector:
    """Projects validated ``topology.entity.upserted.v1`` events into L3 memory."""

    def __init__(
        self,
        store: BiTemporalStorePort,
        *,
        memtx_gate: MemTXGate | None = None,
    ) -> None:
        self._store = store
        self._memtx_gate = memtx_gate or MemTXGate()

    async def handle_raw_event(
        self,
        raw_payload: str | bytes | dict[str, Any],
    ) -> list[BiTemporalFactDTO]:
        """Validate a raw CloudEvent 1.0 JSON payload and project it into L3."""
        event = parse_cloudevent(raw_payload, TopologyEntityUpsertedEvent)
        return await self.handle_event(event)

    async def handle_event(
        self,
        event: TopologyEntityUpsertedEvent,
    ) -> list[BiTemporalFactDTO]:
        """Project a validated TopologyEntityUpsertedEvent into bi-temporal facts."""
        canonical_ws = _validate_workspace_id(event.workspaceid)
        ws_uuid = UUID(canonical_ws)
        data = event.data

        evidence_refs = [event.id, f"cloudevent:{event.source}:{event.type}"]
        if event.subject:
            evidence_refs.append(event.subject)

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

        # Validate all candidate facts through MemTXGate BEFORE persisting any,
        # so a single poisoned property blocks the entire CloudEvent atomically.
        approved: list[tuple[BiTemporalFactDTO, MemTXZone, TaintLevel]] = []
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
                memtx_zone=MemTXZone.VERIFIED,
                taint_level=TaintLevel.CLEAN,
                source_type="cp_topology_event",
                author_actor=event.source,
                provenance_hash=provenance_hash,
                evidence_refs=evidence_refs,
                confidence=1.0,
            )
            verdict = self._memtx_gate.evaluate(candidate_dto)
            if verdict.decision == MemTXDecision.BLOCK:
                raise ValueError(f"{verdict.error_code}: {verdict.reason}")

            effective = verdict.sanitized_fact or candidate_dto
            approved.append((effective, verdict.target_zone, verdict.taint_level))

        projected: list[BiTemporalFactDTO] = []
        for effective, target_zone, taint_level in approved:
            stored = await self._store.project_topology_entity_upserted(
                workspace_id=canonical_ws,
                entity_urn=effective.entity_urn,
                fact_key=effective.fact_key,
                fact_value=effective.fact_value,
                summary_text=effective.summary_text,
                valid_from=effective.valid_from,
                provenance_hash=effective.provenance_hash,
                evidence_refs=effective.evidence_refs,
                source_type=effective.source_type,
                author_actor=effective.author_actor,
                memtx_zone=target_zone,
                taint_level=taint_level,
                confidence=effective.confidence,
                recorded_at=event.time,
            )
            projected.append(stored)

        return projected
