"""InvestigationOrchestrator tying together all Intermind v1 Harness subsystems.

Pipeline:
1. PASTE T=0ms ``SpeculativePrefetcher`` (concurrent 1-hop topo + 15m changes + top-50 errors)
2. 4-level FinOps ``CostCircuitBreaker`` (graceful ``ZeroLLMReport`` fallback if tripped)
3. ``CaMeLRuntime`` P-LLM plan (trusted metadata only) + Q-LLM extraction (always tainted=True)
4. ``AsyncMonty`` Code Mode sandbox execution (read-only, outputs always tainted=True)
5. 4-segment ``KVCachePromptBuilder`` locking shared static prefix hash
6. Bounded Top 2-3 ``HypothesisBoard`` (shared prefix hash + token budget cap)
7. Deterministic ``CitationVerifier`` (100% edge -> evidence verification)
8. SiteMind dual-provenance anchor & Negative Lesson attachment
9. Optional ``STRATUS TNR`` remediation saga + ``MemTXGate`` OWASP ASI06 check
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from typing import Any, Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field

from app.gateway.prompt_prefix import (
    CodeModeStubSpec,
    KVCachePromptBuilder,
    SOPIndexEntry,
)
from app.incident.public import (
    CircuitBreakerDecision,
    CostCircuitBreaker,
    IncidentDTO,
    PrefetchSnapshotDTO,
    SpeculativePrefetcher,
    ZeroLLMReport,
    ZeroLLMReportBuilder,
)
from app.investigation.camel_runtime import CaMeLPlan, CaMeLRuntime
from app.investigation.citation_verifier import (
    CitationVerificationResult,
    CitationVerifier,
)
from app.investigation.hypothesis_board import (
    HypothesisBoard,
    HypothesisEntry,
    HypothesisStatus,
)
from app.investigation.llm_client import LLMClientError, LLMProviderPort
from app.investigation.monty_sandbox import run_codemode_sandbox
from app.investigation.tnr_saga import TNRSagaResult, TNRSagaRunner
from app.knowledge.public import (
    InMemorySiteMindStore,
    NegativeLessonDTO,
    ProvenanceAnchorResult,
)
from app.memory.public import (
    BiTemporalFactDTO,
    MemoryRetrieverPort,
    MemTXGate,
    MemTXVerdict,
)
from app.shared.types import CausalEdge, EvidenceRef, MemTXZone, TaintLevel

_MAX_LLM_ERROR_CHARS = 240
_LLM_ERROR_WS_RE = re.compile(r"\s+")
_LLM_ERROR_SECRET_RES: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\bBearer\s+\S+"),
    re.compile(r"\b(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{12,}|glpat-[A-Za-z0-9_-]{12,})"),
    re.compile(r"(?i)\b(?:api[_-]?key|token|password|secret)\s*[:=]\s*['\"]?[^\s'\",;]+"),
)


def _format_llm_error(exc: Exception) -> str:
    """Format provider exceptions safely without leaking secrets or stack traces."""
    if not isinstance(exc, (LLMClientError, httpx.HTTPError)):
        return f"unexpected_llm_provider_error:{type(exc).__name__}"
    message = str(exc)
    for pattern in _LLM_ERROR_SECRET_RES:
        message = pattern.sub("[REDACTED]", message)
    collapsed = _LLM_ERROR_WS_RE.sub(" ", message).strip()
    if not collapsed:
        return type(exc).__name__
    if len(collapsed) > _MAX_LLM_ERROR_CHARS:
        return collapsed[: _MAX_LLM_ERROR_CHARS - 3] + "..."
    return collapsed


DEFAULT_CODEMODE_STUBS: tuple[CodeModeStubSpec, ...] = (
    CodeModeStubSpec(
        name="metrics.query_range",
        signature="(promql: str, window_sec: int) -> dict",
        description="Read-only Prometheus range query.",
    ),
    CodeModeStubSpec(
        name="k8s.get_deployment_diff",
        signature="(urn: str, rev_a: str, rev_b: str) -> dict",
        description="Read-only deployment revision diff.",
    ),
    CodeModeStubSpec(
        name="topology.get_neighbors",
        signature="(urn: str, depth: int = 1) -> list[str]",
        description="Read-only 1-hop topology snapshot.",
    ),
)

DEFAULT_SOP_INDEX: tuple[SOPIndexEntry, ...] = (
    SOPIndexEntry(slug="pg-pool", version=3, applies_to_urn="urn:*:checkout/*", summary="Pool saturation rollback"),
    SOPIndexEntry(slug="cpu-high", version=1, applies_to_urn="urn:host:*", summary="Host CPU saturation triage"),
    SOPIndexEntry(slug="db-backup", version=1, applies_to_urn="urn:pg:*", summary="WAL/storage backup failure"),
    SOPIndexEntry(slug="k8s-crashloop", version=2, applies_to_urn="urn:k8s:*", summary="Pod CrashLoopBackOff exit codes"),
    SOPIndexEntry(slug="nginx-502", version=1, applies_to_urn="urn:nginx:*", summary="Upstream 502 health triage"),
    SOPIndexEntry(slug="ssh-timeout", version=1, applies_to_urn="urn:host:*", summary="SSH tunnel and firewall check"),
)


class InvestigationOutcome(BaseModel):
    """Structured result emitted by InvestigationOrchestrator."""

    model_config = ConfigDict(frozen=True)

    incident_id: str
    mode: Literal["llm", "zero_llm"]
    circuit_breaker: CircuitBreakerDecision
    prefetch: PrefetchSnapshotDTO
    zero_llm_report: ZeroLLMReport | None = None
    camel_plan: CaMeLPlan | None = None
    monty_summary: dict[str, Any] | None = None
    static_prefix_hash: str | None = None
    hypotheses: list[HypothesisEntry] = Field(default_factory=list)
    causal_chain: list[CausalEdge] = Field(default_factory=list)
    evidence: list[EvidenceRef] = Field(default_factory=list)
    citation_verification: CitationVerificationResult | None = None
    sop_anchors: list[ProvenanceAnchorResult] = Field(default_factory=list)
    negative_lessons: list[NegativeLessonDTO] = Field(default_factory=list)
    tnr_result: TNRSagaResult | None = None
    memtx_verdict: MemTXVerdict | None = None
    tokens_used: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    provider_mode: str = "deterministic_offline"
    llm_model: str | None = None
    llm_error: str | None = None
    recalled_facts_count: int = 0
    latency_ms: float = 0.0


class InvestigationOrchestrator:
    """Coordinates prefetch, circuit breaking, CaMeL, Monty, HypothesisBoard, CitationVerifier, TNR, and MemTX."""

    def __init__(
        self,
        *,
        prefetcher: SpeculativePrefetcher | None = None,
        circuit_breaker: CostCircuitBreaker | None = None,
        camel: CaMeLRuntime | None = None,
        prompt_builder: KVCachePromptBuilder | None = None,
        citation_verifier: CitationVerifier | None = None,
        sitemind_store: InMemorySiteMindStore | None = None,
        tnr_runner: TNRSagaRunner | None = None,
        memtx_gate: MemTXGate | None = None,
        zero_llm_builder: ZeroLLMReportBuilder | None = None,
        llm_provider: LLMProviderPort | None = None,
        memory_retriever: MemoryRetrieverPort | None = None,
    ) -> None:
        self._prefetcher = prefetcher or SpeculativePrefetcher()
        self._circuit_breaker = circuit_breaker or CostCircuitBreaker()
        self._camel = camel or CaMeLRuntime()
        self._prompt_builder = prompt_builder or KVCachePromptBuilder(
            codemode_stubs=DEFAULT_CODEMODE_STUBS,
            sop_index=DEFAULT_SOP_INDEX,
        )
        self._citation_verifier = citation_verifier or CitationVerifier()
        self._sitemind = sitemind_store
        self._tnr_runner = tnr_runner or TNRSagaRunner()
        self._memtx_gate = memtx_gate or MemTXGate()
        self._zero_llm_builder = zero_llm_builder or ZeroLLMReportBuilder()
        self._llm_provider = llm_provider
        self._memory_retriever = memory_retriever

    @property
    def tnr_runner(self) -> TNRSagaRunner:
        return self._tnr_runner

    @property
    def circuit_breaker(self) -> CostCircuitBreaker:
        return self._circuit_breaker

    async def investigate(
        self,
        *,
        incident: IncidentDTO,
        env: str = "prod",
        workflow: str = "auto_rca",
        estimated_cost_usd: float = 0.05,
        estimated_tokens: int = 1200,
        hypotheses: Sequence[HypothesisEntry] = (),
        causal_chain: Sequence[CausalEdge] = (),
        evidence: Sequence[EvidenceRef] = (),
        authoritative_evidence: Sequence[EvidenceRef] | Mapping[str, EvidenceRef] | None = None,
        sop_anchors: Sequence[str] = (),
        monty_code: str | None = None,
        readonly_mcp_stubs: dict[str, Callable[..., Any]] | None = None,
        raw_untrusted_logs: str = "",
        persist_summary_text: str | None = None,
    ) -> InvestigationOutcome:
        """Execute a full end-to-end investigation with strict guardrails."""
        started = time.perf_counter()

        # 1. T=0ms PASTE speculative prefetch (runs regardless of LLM availability).
        prefetch_res = await self._prefetcher.prefetch(
            snapshot_id=f"snap_{incident.incident_id}",
            workspace_id=incident.workspace_id,
            primary_urn=incident.primary_urn,
            active_alerts=(
                incident.prefetch.active_alerts if incident.prefetch else []
            ),
            captured_at=incident.started_at,
        )
        snapshot = prefetch_res.snapshot
        if incident.prefetch and not snapshot.metrics_summary:
            merged_metrics = dict(incident.prefetch.metrics_summary)
            merged_changes = snapshot.config_changes_15m or incident.prefetch.config_changes_15m or incident.prefetch.recent_deploys
            merged_neighbors = snapshot.topology_neighbors or incident.prefetch.topology_neighbors
            merged_errors = snapshot.top_error_signals or incident.prefetch.top_error_signals
            snapshot = snapshot.model_copy(
                update={
                    "metrics_summary": merged_metrics,
                    "config_changes_15m": merged_changes,
                    "recent_deploys": merged_changes,
                    "topology_neighbors": merged_neighbors,
                    "top_error_signals": merged_errors,
                }
            )

        # 2. 4-level FinOps circuit breaker check.
        cb_decision = self._circuit_breaker.evaluate(
            workspace_id=str(incident.workspace_id),
            env=env,
            workflow=workflow,
            estimated_cost_usd=estimated_cost_usd,
            estimated_tokens=estimated_tokens,
        )
        if cb_decision.mode == "zero_llm":
            report = self._zero_llm_builder.build(
                incident=incident,
                prefetch=snapshot,
                decision=cb_decision,
            )
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return InvestigationOutcome(
                incident_id=incident.incident_id,
                mode="zero_llm",
                circuit_breaker=cb_decision,
                prefetch=snapshot,
                zero_llm_report=report,
                tokens_used=0,
                latency_ms=round(elapsed_ms, 3),
            )

        # 3. CaMeL P-LLM plan built strictly from trusted metadata.
        camel_plan = self._camel.build_privileged_plan(
            incident_id=incident.incident_id,
            primary_urn=incident.primary_urn,
            trusted_metadata={
                "incident_id": incident.incident_id,
                "workspace_id": str(incident.workspace_id),
                "primary_urn": incident.primary_urn,
                "severity": incident.severity,
                "alert_codes": list(incident.alert_codes),
            },
        )

        # Quarantined Q-LLM extracts untrusted logs into a tainted schema.
        evidence_list = list(evidence)
        if raw_untrusted_logs.strip():
            extracted = self._camel.extract_untrusted_logs(raw_untrusted_logs)
            if extracted.value.summary:
                evidence_list.append(
                    EvidenceRef(
                        evidenceId=f"ev_qllm_{incident.incident_id}",
                        source="q_llm.extractor",
                        entityUrn=incident.primary_urn,
                        summary=extracted.value.summary,
                        tainted=True,
                    )
                )

        # 3b. Optional bi-temporal memory recall via MemoryRetrieverPort.
        recalled_facts_count = 0
        if self._memory_retriever is not None:
            recalled = await self._memory_retriever.get_active_facts(
                str(incident.workspace_id),
                incident.primary_urn,
            )
            for fact in recalled:
                if (
                    fact.memtx_zone != MemTXZone.VERIFIED
                    or fact.taint_level == TaintLevel.BLOCKED
                ):
                    continue
                recalled_facts_count += 1
                evidence_list.append(
                    EvidenceRef(
                        evidenceId=f"ev_mem_{fact.fact_key}_{recalled_facts_count}",
                        source="memory.bi_temporal",
                        entityUrn=fact.entity_urn,
                        summary=fact.summary_text[:240],
                        tainted=fact.taint_level != TaintLevel.CLEAN,
                        provenanceHash=fact.provenance_hash,
                    )
                )

        # 4. AsyncMonty Code Mode sandbox (optional).
        monty_summary: dict[str, Any] | None = None
        if monty_code:
            monty_summary = await run_codemode_sandbox(
                code=monty_code,
                prefetched_context=dict(snapshot.metrics_summary),
                readonly_mcp_stubs=readonly_mcp_stubs,
            )

        # 5. 4-segment KV-Cache prompt prefix lock.
        prompt = self._prompt_builder.build(
            incident_id=incident.incident_id,
            timestamp_iso=incident.started_at.isoformat(),
            evidence_items=[e.model_dump(by_alias=True) for e in evidence_list],
        )
        prefix_hash = prompt.static_prefix_hash()

        # 5b. Optional LLM provider call using the locked prefix & bounded evidence summary.
        candidate_hypotheses = list(hypotheses)
        candidate_edges = list(causal_chain)
        prompt_tokens = 0
        completion_tokens = 0
        provider_tokens: int | None = None
        provider_mode = "deterministic_offline"
        llm_model: str | None = None
        llm_error: str | None = None

        if self._llm_provider is not None:
            system_prompt = (
                "You are Intermind's read-only incident triage planner. "
                "Respond with JSON containing keys: summary, hypotheses (list), causal_chain (list). "
                "Every causal_chain item MUST cite an existing evidenceId from the provided evidence."
            )
            user_payload = {
                "incidentId": incident.incident_id,
                "primaryUrn": incident.primary_urn,
                "severity": incident.severity,
                "staticPrefixHash": prefix_hash,
                "evidence": [e.model_dump(by_alias=True) for e in evidence_list[:16]],
                "montyStatus": monty_summary.get("status") if monty_summary else None,
            }
            try:
                llm_result = await self._llm_provider.complete(
                    system_prompt=system_prompt,
                    user_prompt=json.dumps(user_payload, ensure_ascii=False),
                    temperature=0.0,
                    response_format_json=True,
                )
            except (
                LLMClientError,
                httpx.HTTPError,
                ValueError,
                RuntimeError,
                TimeoutError,
            ) as exc:
                # M2-04: Graceful zero-LLM fallback on provider failure instead of unhandled 500.
                llm_error = _format_llm_error(exc)
                degraded_decision = cb_decision.model_copy(
                    update={
                        "mode": "zero_llm",
                        "reason": f"LLM provider unavailable; degraded to zero-LLM fallback: {llm_error}",
                    }
                )
                report = self._zero_llm_builder.build(
                    incident=incident,
                    prefetch=snapshot,
                    decision=degraded_decision,
                )
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                return InvestigationOutcome(
                    incident_id=incident.incident_id,
                    mode="zero_llm",
                    circuit_breaker=degraded_decision,
                    prefetch=snapshot,
                    zero_llm_report=report,
                    camel_plan=camel_plan,
                    monty_summary=monty_summary,
                    static_prefix_hash=prefix_hash,
                    evidence=evidence_list,
                    tokens_used=0,
                    provider_mode="degraded_fallback",
                    llm_model=getattr(self._llm_provider, "model", None),
                    llm_error=llm_error,
                    recalled_facts_count=recalled_facts_count,
                    latency_ms=round(elapsed_ms, 3),
                )

            prompt_tokens = llm_result.prompt_tokens
            completion_tokens = llm_result.completion_tokens
            provider_mode = llm_result.provider_mode
            llm_model = llm_result.model
            if llm_result.provider_mode == "openai_compatible":
                provider_tokens = llm_result.total_tokens

            parsed = llm_result.parse_json()
            if parsed is not None:
                if not candidate_hypotheses and isinstance(parsed.get("hypotheses"), list):
                    for idx, raw_h in enumerate(parsed["hypotheses"][:3]):
                        if not isinstance(raw_h, dict) or not raw_h.get("title"):
                            continue
                        raw_status = str(raw_h.get("status") or "inconclusive").lower()
                        try:
                            status = HypothesisStatus(raw_status)
                        except ValueError:
                            status = HypothesisStatus.INCONCLUSIVE
                        conf = raw_h.get("confidence", 0.5)
                        try:
                            conf_val = max(0.0, min(1.0, float(conf)))
                        except (TypeError, ValueError):
                            conf_val = 0.5
                        # H-14: Require list/tuple so string scalars are never char-split.
                        raw_ev_ids = raw_h.get("evidenceIds")
                        if raw_ev_ids is None:
                            raw_ev_ids = raw_h.get("evidence_ids")
                        ev_ids = (
                            tuple(str(x) for x in raw_ev_ids if str(x).strip())
                            if isinstance(raw_ev_ids, (list, tuple))
                            else ()
                        )
                        raw_sop_refs = raw_h.get("sopRefs")
                        if raw_sop_refs is None:
                            raw_sop_refs = raw_h.get("sop_refs")
                        sop_refs = (
                            tuple(str(x) for x in raw_sop_refs if str(x).strip())
                            if isinstance(raw_sop_refs, (list, tuple))
                            else ()
                        )
                        candidate_hypotheses.append(
                            HypothesisEntry(
                                id=str(raw_h.get("id") or f"H{idx + 1}"),
                                title=str(raw_h["title"]),
                                status=status,
                                confidence=conf_val,
                                evidence_ids=ev_ids,
                                sop_refs=sop_refs,
                                rationale=str(raw_h.get("rationale") or ""),
                                provenance="model_inferred",
                            )
                        )
                if not candidate_edges and isinstance(parsed.get("causal_chain"), list):
                    for raw_e in parsed["causal_chain"][:8]:
                        if not isinstance(raw_e, dict):
                            continue
                        try:
                            edge_obj = CausalEdge.model_validate(raw_e)
                            candidate_edges.append(
                                edge_obj.model_copy(update={"provenance": "model_inferred"})
                            )
                        except Exception:
                            continue

        # 6. Bounded Top 2-3 Hypothesis Board.
        board = HypothesisBoard(
            static_prefix_hash=prefix_hash,
            max_hypotheses=3,
            token_budget_cap=max(2048, estimated_tokens),
        )
        for hyp in candidate_hypotheses:
            board.add_or_update(hyp, allow_evict=True)

        # 7. Deterministic Citation Verifier.
        verification = self._citation_verifier.verify(
            candidate_edges,
            evidence_list,
            authoritative_evidence=authoritative_evidence,
        )

        # 8. SiteMind dual-provenance anchors & negative lessons.
        resolved_anchors: list[ProvenanceAnchorResult] = []
        negative_lessons: list[NegativeLessonDTO] = []
        if self._sitemind is not None:
            for anchor in sop_anchors:
                resolved = self._sitemind.resolve_anchor(incident.workspace_id, anchor)
                if resolved is not None:
                    resolved_anchors.append(resolved)
            negative_lessons = self._sitemind.list_negative_lessons(
                incident.workspace_id,
                applies_to_urn=incident.primary_urn,
            )

        # 9. MemTX OWASP ASI06 check if caller proposes persisting a lesson.
        memtx_verdict: MemTXVerdict | None = None
        if persist_summary_text:
            candidate_fact = BiTemporalFactDTO(
                workspace_id=incident.workspace_id,
                entity_urn=incident.primary_urn,
                fact_key="investigation.lesson",
                fact_value={"incident_id": incident.incident_id},
                summary_text=persist_summary_text,
                valid_from=datetime.now(timezone.utc),
                memtx_zone=MemTXZone.VERIFIED,
                taint_level=TaintLevel.TAINTED,
                source_type="investigation",
                author_actor="intermind-harness",
                provenance_hash=hashlib.sha256(
                    f"{incident.incident_id}:{persist_summary_text}".encode("utf-8")
                ).hexdigest(),
                evidence_refs=[e.evidence_id for e in evidence_list],
            )
            memtx_verdict = self._memtx_gate.evaluate(candidate_fact)

        tokens_used = provider_tokens if provider_tokens is not None else board.tokens_used
        self._circuit_breaker.record_usage(
            workspace_id=str(incident.workspace_id),
            env=env,
            workflow=workflow,
            cost_usd=estimated_cost_usd,
            tokens=tokens_used,
        )

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return InvestigationOutcome(
            incident_id=incident.incident_id,
            mode="llm",
            circuit_breaker=cb_decision,
            prefetch=snapshot,
            camel_plan=camel_plan,
            monty_summary=monty_summary,
            static_prefix_hash=prefix_hash,
            hypotheses=board.entries,
            causal_chain=verification.verified_edges,
            evidence=evidence_list,
            citation_verification=verification,
            sop_anchors=resolved_anchors,
            negative_lessons=negative_lessons,
            memtx_verdict=memtx_verdict,
            tokens_used=tokens_used,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            provider_mode=provider_mode,
            llm_model=llm_model,
            llm_error=llm_error,
            recalled_facts_count=recalled_facts_count,
            latency_ms=round(elapsed_ms, 3),
        )
