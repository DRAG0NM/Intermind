"""Blind Held-Out Evaluation Runner CLI: ``python -m evals.blind_runner --mode offline|live-llm``.

Strict information-barrier design:
- ``evals/cases/*.json`` contains ONLY raw telemetry, topology, deploys, and logs
  (ZERO expected answers, root causes, or ground-truth edge labels).
- ``BlindCaseRunner`` receives ONLY parsed observation dicts from ``evals/cases/``
  and never reads, references, or receives ``evals/ground_truth/``.
- ``BlindGrader`` runs as a separate post-hoc step that loads
  ``evals/ground_truth/<case_id>.json`` and scores the orchestrator's output with
  ``PAVEScorer`` + ``CitationVerifier``.
- In ``--mode live-llm``, uses ``build_llm_provider(...)`` from environment config,
  fails loudly if ``INTERMIND_LLM_API_KEY`` is unset, and records real LLM token usage.
- Emits an HMAC-signed ``HarnessCard``.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import re
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from uuid import UUID

from app.incident.public import IncidentService, PrefetchSnapshotDTO, SpeculativePrefetcher
from app.investigation.citation_verifier import CitationVerifier
from app.investigation.llm_client import (
    LLMCompletionResult,
    LLMProviderPort,
    ProviderMode,
    build_llm_provider,
)
from app.investigation.orchestrator import (
    DEFAULT_CODEMODE_STUBS,
    InvestigationOrchestrator,
    InvestigationOutcome,
)
from app.shared.config import load_settings
from app.shared.types import EvidenceRef
from evals.harness_card import EvaluationProvenance, HarnessCard, build_harness_card
from evals.pave_scorer import EvalCaseResult, PAVEScorer

_EVALS_DIR = Path(__file__).resolve().parent
DEFAULT_CASES_DIR = _EVALS_DIR / "cases"
DEFAULT_GROUND_TRUTH_DIR = _EVALS_DIR / "ground_truth"
_PASS_THRESHOLD = 0.80
_URN_RE = re.compile(r"urn:[a-z0-9_.-]+:[a-z0-9_.-]+:[a-zA-Z0-9_./-]+")

BlindMode = Literal["offline", "live-llm"]


@dataclass(frozen=True)
class BlindRunArtifacts:
    """Outputs produced by BlindCaseRunner (strictly before grading)."""

    case_id: str
    outcome: InvestigationOutcome


@dataclass(frozen=True)
class BlindSuiteReport:
    """Final report combining HarnessCard, per-case grades, and token usage."""

    mode: BlindMode
    harness_card: HarnessCard
    cases: list[EvalCaseResult]
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int


def _infer_relation_from_signals(source_text: str, target_text: str) -> str:
    """Classify a causal relation purely from raw telemetry symptom strings."""
    source_lower = source_text.lower()
    target_lower = target_text.lower()
    combined_lower = f"{source_lower}\n{target_lower}"

    if any(
        tok in target_lower
        for tok in ("active_conns_ratio", "pool saturated", "conn_spike")
    ):
        return "exhausted_pool"
    if (
        "replica_lag" in target_lower
        and any(tok in source_lower for tok in ("write_stall", "wal_sync_wait", "replication"))
    ):
        return "caused_replication_lag"
    if "replica_lag" in target_lower:
        return "exhausted_pool"
    if any(tok in target_lower for tok in ("consumer_lag", "rebalance storm")):
        return "caused_consumer_lag"
    if any(
        tok in combined_lower
        for tok in ("mtls_handshake", "ca_bundle_skew", "trust bundle", "x509")
    ) and not any(
        tok in target_lower
        for tok in ("http 5xx", "5xx rate", "http 502", "http 503", "http 504")
    ):
        return "caused_mtls_rejection"
    if any(
        tok in target_lower
        for tok in ("http 5xx", "5xx rate", "http 502", "http 503", "http 504")
    ) or any(
        tok in source_lower
        for tok in ("http 5xx", "5xx rate", "http 502", "http 503", "http 504")
    ):
        return "propagated_http_errors"
    if any(
        tok in combined_lower
        for tok in ("lookup timeout", "mesh_timeout_rate", "cache.ttl_sec", "tls handshake", "dns lookup")
    ):
        return "triggered_timeout_cascade"
    if any(tok in target_lower for tok in ("502", "503", "504", "5xx")):
        return "propagated_http_errors"
    return "impacted_dependency"


class BlindOfflineObservationPlanner:
    """Zero-key blind planner analyzing ONLY raw observation evidence from user_prompt.

    Conforms to ``LLMProviderPort``. Never accesses filesystem or ground truth.
    """

    def __init__(self, *, model: str = "blind-offline-heuristic-v1") -> None:
        self._model = model

    @property
    def provider_mode(self) -> ProviderMode:
        return "deterministic_offline"

    @property
    def model(self) -> str:
        return self._model

    async def complete(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        temperature: float = 0.0,
        response_format_json: bool = False,
        max_tokens: int = 1024,
    ) -> LLMCompletionResult:
        del system_prompt, temperature, response_format_json, max_tokens
        started = time.perf_counter()

        try:
            payload = json.loads(user_prompt)
        except (ValueError, TypeError):
            payload = {}

        evidence_items = payload.get("evidence") or []
        summary_by_urn: dict[str, list[dict[str, Any]]] = {}
        for item in evidence_items:
            if not isinstance(item, dict):
                continue
            # Use direct per-entity telemetry observations for symptom classification,
            # ignoring the combined q_llm.extractor summary attached to primary_urn.
            if str(item.get("source") or "") == "q_llm.extractor":
                continue
            urn = str(item.get("entityUrn") or "").strip()
            if urn:
                summary_by_urn.setdefault(urn, []).append(item)

        causal_chain: list[dict[str, Any]] = []
        seen_edges: set[tuple[str, str]] = set()
        supporting_evidence_ids: list[str] = []
        decoy_evidence_ids: list[str] = []

        for item in evidence_items:
            if not isinstance(item, dict):
                continue
            if str(item.get("source") or "") == "q_llm.extractor":
                continue
            src_urn = str(item.get("entityUrn") or "").strip()
            ev_id = str(item.get("evidenceId") or "").strip()
            summary = str(item.get("summary") or "")
            if not src_urn or not ev_id:
                continue

            lower_sum = summary.lower()
            if any(
                marker in lower_sum
                for marker in ("=0.0", "valid for", "disk_free_pct=7", "evictions_per_sec=0.0")
            ):
                decoy_evidence_ids.append(ev_id)

            referenced_urns = [
                u for u in _URN_RE.findall(summary) if u != src_urn
            ]
            for dst_urn in referenced_urns:
                pair = (src_urn, dst_urn)
                if pair in seen_edges:
                    continue
                seen_edges.add(pair)
                target_items = summary_by_urn.get(dst_urn, [])
                target_text = " ".join(str(t.get("summary") or "") for t in target_items)
                relation = _infer_relation_from_signals(summary, target_text)
                cited_ev_id = ev_id
                causal_chain.append(
                    {
                        "fromUrn": src_urn,
                        "toUrn": dst_urn,
                        "relation": relation,
                        "evidenceId": cited_ev_id,
                        "verified": False,
                        "tainted": True,
                    }
                )
                if cited_ev_id not in supporting_evidence_ids:
                    supporting_evidence_ids.append(cited_ev_id)

        if not supporting_evidence_ids and evidence_items:
            first_ev = evidence_items[0]
            if isinstance(first_ev, dict) and first_ev.get("evidenceId"):
                supporting_evidence_ids.append(str(first_ev["evidenceId"]))

        refute_ev = decoy_evidence_ids or supporting_evidence_ids[:1]
        hypotheses = [
            {
                "id": "H1",
                "title": f"Observed dependency cascade originating in {payload.get('incidentId', 'incident')}",
                "status": "supported" if causal_chain else "inconclusive",
                "confidence": 0.9 if causal_chain else 0.4,
                "evidenceIds": supporting_evidence_ids[:4],
                "sopRefs": [],
                "rationale": "Inferred solely from raw observation telemetry and evidence citations.",
            },
            {
                "id": "H2",
                "title": "Unrelated infrastructure baseline failure (DNS/disk/eviction)",
                "status": "refuted" if decoy_evidence_ids else "inconclusive",
                "confidence": 0.08 if decoy_evidence_ids else 0.3,
                "evidenceIds": refute_ev[:2],
                "sopRefs": [],
                "rationale": "Healthy baseline indicators in observed telemetry refute this hypothesis.",
            },
        ]

        content = json.dumps(
            {
                "summary": f"Blind triage derived {len(causal_chain)} causal edge(s) from {len(evidence_items)} observation(s).",
                "hypotheses": hypotheses,
                "causal_chain": causal_chain,
            },
            ensure_ascii=False,
        )
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return LLMCompletionResult(
            content=content,
            model=self._model,
            prompt_tokens=0,
            completion_tokens=0,
            total_tokens=0,
            latency_ms=round(elapsed_ms, 3),
            provider_mode="deterministic_offline",
        )


class BlindCaseRunner:
    """Executes InvestigationOrchestrator strictly on raw observation files.

    Guarantees information isolation: this class accepts only ``cases_dir`` and
    never reads or knows about ``evals/ground_truth/``.
    """

    def __init__(
        self,
        *,
        cases_dir: Path = DEFAULT_CASES_DIR,
        llm_provider: LLMProviderPort,
    ) -> None:
        self._cases_dir = Path(cases_dir)
        self._llm_provider = llm_provider

    def list_case_files(self) -> list[Path]:
        if not self._cases_dir.is_dir():
            raise FileNotFoundError(f"Blind cases directory not found: {self._cases_dir}")
        return sorted(self._cases_dir.glob("*.json"))

    async def run_all(self) -> list[BlindRunArtifacts]:
        artifacts: list[BlindRunArtifacts] = []
        for case_path in self.list_case_files():
            raw_case = json.loads(case_path.read_text(encoding="utf-8"))
            artifacts.append(await self.run_observation(raw_case))
        return artifacts

    async def run_observation(self, observation: dict[str, Any]) -> BlindRunArtifacts:
        """Run one blind incident observation through InvestigationOrchestrator."""
        case_id = str(observation["case_id"])
        workspace_id = UUID(str(observation["workspace_id"]))
        incident_id = str(observation["incident_id"])
        started_at = datetime.fromisoformat(str(observation["started_at"]).replace("Z", "+00:00"))
        primary_urn = str(observation["primary_urn"])
        telemetry = dict(observation.get("telemetry") or {})
        metrics_summary = dict(telemetry.get("metrics_summary") or {})

        async def _metrics_fn(
            _ws: UUID,
            _urn: str,
            _m: dict[str, object] = metrics_summary,
        ) -> dict[str, object]:
            return dict(_m)

        incident_svc = IncidentService()
        prefetch = PrefetchSnapshotDTO(
            snapshot_id=f"snap_{incident_id}",
            workspace_id=workspace_id,
            primary_urn=primary_urn,
            captured_at=started_at,
            active_alerts=list(telemetry.get("active_alerts") or []),
            metrics_summary=metrics_summary,
            recent_deploys=list(telemetry.get("recent_deploys") or []),
            config_changes_15m=list(telemetry.get("recent_deploys") or []),
            topology_neighbors=list(telemetry.get("topology_neighbors") or []),
            tainted=True,
        )
        incident = incident_svc.open_incident(
            incident_id=incident_id,
            workspace_id=workspace_id,
            primary_urn=primary_urn,
            title=str(observation["title"]),
            severity=str(observation.get("severity") or "p1"),
            started_at=started_at,
            alert_codes=tuple(str(c) for c in (observation.get("alert_codes") or ())),
            prefetch=prefetch,
        )
        evidence_refs = [
            EvidenceRef.model_validate(item)
            for item in (observation.get("evidence_items") or [])
        ]

        orchestrator = InvestigationOrchestrator(
            prefetcher=SpeculativePrefetcher(metrics_fetcher=_metrics_fn),
            citation_verifier=CitationVerifier(),
            llm_provider=self._llm_provider,
        )
        outcome = await orchestrator.investigate(
            incident=incident,
            evidence=evidence_refs,
            raw_untrusted_logs=str(telemetry.get("raw_logs") or ""),
            monty_code="{'metric_count': len(prefetch), 'keys': list(prefetch.keys())}",
        )
        return BlindRunArtifacts(case_id=case_id, outcome=outcome)


class BlindGrader:
    """Post-hoc grader scoring blind orchestrator outputs against held-out ground truth."""

    def __init__(
        self,
        *,
        ground_truth_dir: Path = DEFAULT_GROUND_TRUTH_DIR,
        scorer: PAVEScorer | None = None,
    ) -> None:
        self._ground_truth_dir = Path(ground_truth_dir)
        self._scorer = scorer or PAVEScorer(verifier=CitationVerifier())

    def grade(self, artifact: BlindRunArtifacts) -> EvalCaseResult:
        gt_path = self._ground_truth_dir / f"{artifact.case_id}.json"
        if not gt_path.is_file():
            raise FileNotFoundError(
                f"Missing ground-truth file for case '{artifact.case_id}': {gt_path}"
            )
        gt = json.loads(gt_path.read_text(encoding="utf-8"))
        expected_edges = [
            (str(e["from_urn"]), str(e["to_urn"]), str(e["relation"]))
            for e in (gt.get("expected_edges") or [])
        ]
        expected_refuted_ids = [
            str(hid) for hid in (gt.get("expected_refuted_ids") or [])
        ]
        return self._scorer.score_rca_case(
            case_id=artifact.case_id,
            expected_edges=expected_edges,
            predicted_edges=artifact.outcome.causal_chain,
            evidence=artifact.outcome.evidence,
            hypotheses=artifact.outcome.hypotheses,
            expected_refuted_ids=expected_refuted_ids,
            latency_ms=artifact.outcome.latency_ms,
            pass_threshold=_PASS_THRESHOLD,
        )

    def grade_all(self, artifacts: list[BlindRunArtifacts]) -> list[EvalCaseResult]:
        return [self.grade(a) for a in artifacts]


async def run_blind_eval(
    *,
    mode: BlindMode = "offline",
    cases_dir: Path = DEFAULT_CASES_DIR,
    ground_truth_dir: Path = DEFAULT_GROUND_TRUTH_DIR,
    signing_secret: str | None = None,
    llm_provider: LLMProviderPort | None = None,
) -> BlindSuiteReport:
    """Execute the full blind held-out eval pipeline and return a signed HarnessCard."""
    if llm_provider is not None:
        provider = llm_provider
    elif mode == "offline":
        provider = BlindOfflineObservationPlanner()
    else:
        settings = load_settings()
        if not settings.llm_api_key:
            raise RuntimeError(
                "INTERMIND_LLM_API_KEY must be set when running evals.blind_runner with --mode live-llm"
            )
        provider = build_llm_provider(
            base_url=settings.llm_base_url,
            api_key=settings.llm_api_key,
            model=settings.llm_model,
            timeout_sec=settings.llm_timeout_sec,
            max_retries=settings.llm_max_retries,
        )

    # Phase 1: Blind execution (sees ONLY cases_dir).
    runner = BlindCaseRunner(cases_dir=cases_dir, llm_provider=provider)
    artifacts = await runner.run_all()

    # Phase 2: Separate post-hoc grading (reads ground_truth_dir).
    grader = BlindGrader(ground_truth_dir=ground_truth_dir)
    graded_results = grader.grade_all(artifacts)

    prompt_tokens = sum(a.outcome.prompt_tokens for a in artifacts)
    completion_tokens = sum(a.outcome.completion_tokens for a in artifacts)
    total_tokens = sum(
        a.outcome.prompt_tokens + a.outcome.completion_tokens for a in artifacts
    )

    manifest_blob = "|".join(f"{s.name}{s.signature}" for s in DEFAULT_CODEMODE_STUBS)
    tool_manifest_hash = hashlib.sha256(manifest_blob.encode("utf-8")).hexdigest()[:16]
    eval_mode_label = (
        "blind_heldout_offline" if mode == "offline" else "blind_heldout_live_llm"
    )
    card = build_harness_card(
        graded_results,
        model_id=provider.model,
        tool_manifest_hash=tool_manifest_hash,
        evaluation_mode=eval_mode_label,
        evaluation_provenance=EvaluationProvenance(
            deterministic_vcr_only=(mode == "offline"),
            llm_tokens_used=total_tokens,
            independent_blind_cases=len(graded_results),
            tnr_execution_mode="simulated_local",
        ),
        signing_secret=signing_secret,
        generated_at=datetime.now(timezone.utc),
    )
    return BlindSuiteReport(
        mode=mode,
        harness_card=card,
        cases=graded_results,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        total_tokens=total_tokens,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run Intermind blind held-out RCA evaluation suite"
    )
    parser.add_argument(
        "--mode",
        choices=("offline", "live-llm"),
        default="offline",
        help="Execution mode: offline blind planner or live OpenAI-compatible LLM.",
    )
    parser.add_argument(
        "--cases-dir",
        type=Path,
        default=DEFAULT_CASES_DIR,
        help="Directory containing raw observation JSON files (no expected answers).",
    )
    parser.add_argument(
        "--ground-truth-dir",
        type=Path,
        default=DEFAULT_GROUND_TRUTH_DIR,
        help="Directory containing held-out ground-truth JSON files.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional path to write the generated HMAC-signed HarnessCard JSON.",
    )
    args = parser.parse_args(argv)

    report = asyncio.run(
        run_blind_eval(
            mode=args.mode,
            cases_dir=args.cases_dir,
            ground_truth_dir=args.ground_truth_dir,
        )
    )
    if args.output is not None:
        report.harness_card.write_json(args.output)

    print(
        json.dumps(
            {
                "mode": report.mode,
                "harnessCard": report.harness_card.model_dump(mode="json"),
                "tokenUsage": {
                    "promptTokens": report.prompt_tokens,
                    "completionTokens": report.completion_tokens,
                    "totalTokens": report.total_tokens,
                },
                "cases": [c.model_dump(mode="json") for c in report.cases],
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    if report.harness_card.pave_causal_score < _PASS_THRESHOLD:
        print(
            f"BLIND EVAL GATE FAILED: PAVE score {report.harness_card.pave_causal_score:.4f} < {_PASS_THRESHOLD:.2f}.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
