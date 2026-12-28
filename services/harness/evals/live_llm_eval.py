"""Independent Live LLM Blind Evaluation Runner (H3-11).

Runnable via:
    python -m evals.live_llm_eval

Strict honesty & isolation guarantees:
- Loads raw incident observations ONLY from ``evals/cases/*.json`` and builds
  prompts from an explicit allowlist of observation fields (NEVER reads or
  injects ``evals/ground_truth/*.json`` into the LLM prompt).
- Calls a real OpenAI-compatible Chat Completions endpoint configured via:
  - ``INTERMIND_LLM_BASE_URL`` (defaults to ``https://api.openai.com/v1``)
  - ``INTERMIND_LLM_API_KEY`` (REQUIRED — fails closed when unset)
  - ``INTERMIND_LLM_MODEL`` (REQUIRED — fails closed when unset)
- Uses ``httpx.AsyncClient`` directly (via ``OpenAICompatibleLLMClient``) and
  NEVER fakes LLM responses or falls back to canned answers.
- Parses structured JSON root-cause hypotheses and causal edges strictly;
  malformed JSON or schema violations fail closed per case and are recorded
  in ``failed_cases`` while still accounting for real provider token usage.
- Scores predictions strictly against ``evals/ground_truth/*.json`` via
  ``PAVEScorer`` and emits a canonically HMAC-signed ``HarnessCard`` with
  ``evaluation_provenance.deterministic_vcr_only = False``.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import math
import os
import re
import sys
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.investigation.citation_verifier import CitationVerifier
from app.investigation.hypothesis_board import HypothesisEntry, HypothesisStatus
from app.investigation.llm_client import (
    LLMClientError,
    OpenAICompatibleLLMClient,
    parse_json_object,
)
from app.investigation.orchestrator import DEFAULT_CODEMODE_STUBS
from app.shared.config import DEFAULT_LLM_BASE_URL, DEFAULT_LLM_TIMEOUT_SEC
from app.shared.types import CausalEdge, EvidenceRef
from evals.harness_card import EvaluationProvenance, HarnessCard, build_harness_card
from evals.pave_scorer import EvalCaseResult, PAVEScoreBreakdown, PAVEScorer

_EVALS_DIR = Path(__file__).resolve().parent
DEFAULT_CASES_DIR = _EVALS_DIR / "cases"
DEFAULT_GROUND_TRUTH_DIR = _EVALS_DIR / "ground_truth"
DEFAULT_PASS_THRESHOLD = 0.80
_MAX_TIMEOUT_SEC = 300.0
_MAX_SANITIZE_DEPTH = 16
EVALUATION_MODE: Literal["live_llm_blind_eval"] = "live_llm_blind_eval"

_BEARER_TOKEN_RE = re.compile(r"(?i)\b(Bearer\s+)([A-Za-z0-9._~+/=-]+)")
_SK_SECRET_RE = re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{4,}\b")

_ALLOWED_OBSERVATION_FIELDS: tuple[str, ...] = (
    "case_id",
    "incident_id",
    "title",
    "severity",
    "started_at",
    "primary_urn",
    "alert_codes",
    "telemetry",
    "evidence_items",
)

_FORBIDDEN_GROUND_TRUTH_KEYS: frozenset[str] = frozenset(
    {
        "ground_truth",
        "expected_edges",
        "expected_refuted_ids",
        "root_cause_urn",
        "root_cause_summary",
        "expected_answer",
    }
)

_BLIND_SYSTEM_PROMPT = (
    "You are an independent SRE root-cause analysis evaluator. "
    "Analyze ONLY the provided raw incident observation telemetry and evidence items. "
    "Return ONLY a strict JSON object with this exact structure (no prose outside JSON):\n"
    "{\n"
    '  "root_cause_urn": "urn:...",\n'
    '  "summary": "concise root-cause explanation",\n'
    '  "hypotheses": [\n'
    "    {\n"
    '      "id": "H1",\n'
    '      "title": "...",\n'
    '      "status": "supported",\n'
    '      "confidence": 0.9,\n'
    '      "evidenceIds": ["ev_..."],\n'
    '      "rationale": "..."\n'
    "    },\n"
    "    {\n"
    '      "id": "H2",\n'
    '      "title": "decoy/unrelated hypothesis",\n'
    '      "status": "refuted",\n'
    '      "confidence": 0.1,\n'
    '      "evidenceIds": ["ev_..."],\n'
    '      "rationale": "..."\n'
    "    }\n"
    "  ],\n"
    '  "causal_chain": [\n'
    "    {\n"
    '      "fromUrn": "urn:...",\n'
    '      "toUrn": "urn:...",\n'
    '      "relation": "snake_case_relation",\n'
    '      "evidenceId": "ev_..."\n'
    "    }\n"
    "  ]\n"
    "}\n"
    "Every edge in causal_chain MUST cite an existing evidenceId from evidence_items."
)


class LiveLLMEvalConfigError(ValueError):
    """Raised when required live LLM eval environment/config values are missing."""


class LiveLLMEvalResponseError(RuntimeError):
    """Raised when a live LLM returns malformed JSON or violates the output schema."""


class LiveEvalCaseResult(BaseModel):
    """Per-case result recorded by the independent live LLM blind eval runner."""

    model_config = ConfigDict(frozen=True)

    case_id: str
    passed: bool
    pave_score: float = Field(ge=0.0, le=1.0)
    root_cause_match: bool
    predicted_root_cause_urn: str = ""
    prompt_tokens: int = Field(default=0, ge=0)
    completion_tokens: int = Field(default=0, ge=0)
    total_tokens: int = Field(default=0, ge=0)
    latency_ms: float = Field(default=0.0, ge=0.0)
    error: str = ""
    eval_case: EvalCaseResult | None = None


class LiveLLMEvalReport(BaseModel):
    """Aggregate report emitted by ``run_live_llm_eval``."""

    model_config = ConfigDict(frozen=True)

    evaluation_mode: Literal["live_llm_blind_eval"] = EVALUATION_MODE
    independent_llm: Literal[True] = True
    model: str
    base_url: str
    cases_evaluated: int = Field(ge=0)
    avg_pave_score: float = Field(ge=0.0, le=1.0)
    min_pave_score: float = Field(ge=0.0, le=1.0)
    root_cause_accuracy: float = Field(ge=0.0, le=1.0)
    prompt_tokens: int = Field(ge=0)
    completion_tokens: int = Field(ge=0)
    total_tokens: int = Field(ge=0)
    avg_latency_ms: float = Field(ge=0.0)
    failed_cases: list[str] = Field(default_factory=list)
    cases: list[LiveEvalCaseResult] = Field(default_factory=list)
    harness_card: HarnessCard


def _strip_forbidden_nested(
    value: Any,
    *,
    max_depth: int = _MAX_SANITIZE_DEPTH,
    _depth: int = 0,
) -> Any:
    """Recursively strip forbidden ground-truth keys with a bounded depth guard."""
    if isinstance(value, Mapping):
        if _depth >= max_depth:
            return {}
        sanitized_map: dict[Any, Any] = {}
        for k, v in value.items():
            if isinstance(k, str) and k.strip().lower() in _FORBIDDEN_GROUND_TRUTH_KEYS:
                continue
            sanitized_map[k] = _strip_forbidden_nested(
                v,
                max_depth=max_depth,
                _depth=_depth + 1,
            )
        return sanitized_map
    if isinstance(value, (list, tuple)):
        if _depth >= max_depth:
            return []
        return [
            _strip_forbidden_nested(
                item,
                max_depth=max_depth,
                _depth=_depth + 1,
            )
            for item in value
        ]
    return value


def _sanitize_observation(
    observation: Mapping[str, Any],
    *,
    max_depth: int = _MAX_SANITIZE_DEPTH,
) -> dict[str, Any]:
    """Allowlist raw observation keys and recursively strip forbidden ground-truth fields."""
    clean: dict[str, Any] = {}
    for key in _ALLOWED_OBSERVATION_FIELDS:
        if key in observation:
            clean[key] = _strip_forbidden_nested(
                observation[key],
                max_depth=max_depth,
                _depth=0,
            )
    for forbidden in _FORBIDDEN_GROUND_TRUTH_KEYS:
        clean.pop(forbidden, None)
    return clean


def _validate_timeout_sec(timeout_sec: Any) -> float:
    """Validate that timeout_sec is a finite number in (0, 300.0] (rejecting bools)."""
    if (
        isinstance(timeout_sec, bool)
        or not isinstance(timeout_sec, (int, float))
        or not math.isfinite(timeout_sec)
    ):
        raise LiveLLMEvalConfigError(
            "Live LLM blind eval failed closed: timeout_sec must be a finite positive number"
        )
    resolved = float(timeout_sec)
    if resolved <= 0.0 or resolved > _MAX_TIMEOUT_SEC:
        raise LiveLLMEvalConfigError(
            f"Live LLM blind eval failed closed: timeout_sec must be in (0, {_MAX_TIMEOUT_SEC:g}]"
        )
    return resolved


def _redact_secret_text(text: str, api_key: str) -> str:
    """Redact configured API key, Bearer tokens, and sk-... secrets from error text."""
    if not text:
        return ""
    redacted = text
    cleaned_key = api_key.strip()
    if cleaned_key and cleaned_key in redacted:
        redacted = redacted.replace(cleaned_key, "[REDACTED]")
    redacted = _BEARER_TOKEN_RE.sub(r"\1[REDACTED]", redacted)
    redacted = _SK_SECRET_RE.sub("[REDACTED]", redacted)
    return redacted


def build_blind_case_prompt(observation: Mapping[str, Any]) -> tuple[str, str]:
    """Build strictly isolated ``(system_prompt, user_prompt)`` from raw observation data."""
    sanitized = _sanitize_observation(observation)
    user_prompt = json.dumps(sanitized, ensure_ascii=False, indent=2)
    return _BLIND_SYSTEM_PROMPT, user_prompt


def _parse_hypothesis(raw: Any) -> HypothesisEntry:
    if not isinstance(raw, dict):
        raise LiveLLMEvalResponseError(f"Hypothesis entry must be an object, got {type(raw).__name__}")
    raw_status = str(raw.get("status") or "inconclusive").strip().lower()
    try:
        status = HypothesisStatus(raw_status)
    except ValueError as exc:
        raise LiveLLMEvalResponseError(f"Invalid hypothesis status: {raw_status!r}") from exc
    raw_ev_ids = raw.get("evidenceIds", raw.get("evidence_ids", ()))
    if not isinstance(raw_ev_ids, list):
        raise LiveLLMEvalResponseError("Hypothesis evidenceIds must be a list")
    raw_sop_refs = raw.get("sopRefs", raw.get("sop_refs", ()))
    if not isinstance(raw_sop_refs, list):
        raw_sop_refs = []
    raw_conf = raw.get("confidence", 0.5)
    if isinstance(raw_conf, bool):
        raise LiveLLMEvalResponseError("Hypothesis confidence must be a finite number, not bool")
    try:
        conf_val = float(raw_conf)
    except (TypeError, ValueError) as exc:
        raise LiveLLMEvalResponseError(f"Invalid hypothesis confidence: {raw_conf!r}") from exc
    if not math.isfinite(conf_val):
        raise LiveLLMEvalResponseError(f"Hypothesis confidence must be finite, got {raw_conf!r}")
    try:
        return HypothesisEntry(
            id=str(raw["id"]).strip(),
            title=str(raw["title"]).strip(),
            status=status,
            confidence=conf_val,
            evidence_ids=tuple(str(eid).strip() for eid in raw_ev_ids if str(eid).strip()),
            sop_refs=tuple(str(sr).strip() for sr in raw_sop_refs if str(sr).strip()),
            rationale=str(raw.get("rationale") or ""),
            provenance="live_llm_blind_eval",
        )
    except (KeyError, TypeError, ValueError, ValidationError) as exc:
        raise LiveLLMEvalResponseError(f"Invalid hypothesis schema: {exc}") from exc


def _parse_causal_edge(raw: Any) -> CausalEdge:
    if not isinstance(raw, dict):
        raise LiveLLMEvalResponseError(f"Causal edge must be an object, got {type(raw).__name__}")
    normalized = {
        "fromUrn": str(raw.get("fromUrn") or raw.get("from_urn") or "").strip(),
        "toUrn": str(raw.get("toUrn") or raw.get("to_urn") or "").strip(),
        "relation": str(raw.get("relation") or "").strip(),
        "evidenceId": str(raw.get("evidenceId") or raw.get("evidence_id") or "").strip(),
        "verified": False,
        "tainted": True,
        "provenance": "live_llm_blind_eval",
    }
    try:
        return CausalEdge.model_validate(normalized)
    except ValidationError as exc:
        raise LiveLLMEvalResponseError(f"Invalid causal_chain edge schema: {exc}") from exc


def parse_live_llm_output(
    raw_content: str,
) -> tuple[str, list[HypothesisEntry], list[CausalEdge]]:
    """Strictly parse structured JSON returned by the live LLM (fail-closed on errors)."""
    if not raw_content or not raw_content.strip():
        raise LiveLLMEvalResponseError("LLM returned empty completion content")
    parsed = parse_json_object(raw_content)
    if parsed is None:
        raise LiveLLMEvalResponseError("LLM completion is not a valid JSON object")

    raw_edges = parsed.get("causal_chain")
    if not isinstance(raw_edges, list):
        raise LiveLLMEvalResponseError("LLM JSON missing required list field 'causal_chain'")
    raw_hyps = parsed.get("hypotheses")
    if not isinstance(raw_hyps, list):
        raise LiveLLMEvalResponseError("LLM JSON missing required list field 'hypotheses'")

    edges = [_parse_causal_edge(item) for item in raw_edges]
    hypotheses = [_parse_hypothesis(item) for item in raw_hyps]
    root_cause_urn = str(parsed.get("root_cause_urn") or "").strip()
    return root_cause_urn, hypotheses, edges


def _resolve_live_config(
    *,
    base_url: str | None,
    api_key: str | None,
    model: str | None,
    env: Mapping[str, str] | None = None,
) -> tuple[str, str, str]:
    source = os.environ if env is None else env
    resolved_base_url = (
        base_url if base_url is not None else source.get("INTERMIND_LLM_BASE_URL", DEFAULT_LLM_BASE_URL)
    ).strip().rstrip("/")
    resolved_api_key = (
        api_key if api_key is not None else source.get("INTERMIND_LLM_API_KEY", "")
    ).strip()
    resolved_model = (
        model if model is not None else source.get("INTERMIND_LLM_MODEL", "")
    ).strip()

    missing: list[str] = []
    if not resolved_api_key:
        missing.append("INTERMIND_LLM_API_KEY")
    if not resolved_model:
        missing.append("INTERMIND_LLM_MODEL")
    if not resolved_base_url:
        missing.append("INTERMIND_LLM_BASE_URL")
    if missing:
        raise LiveLLMEvalConfigError(
            f"Live LLM blind eval failed closed: missing required configuration ({', '.join(missing)})"
        )
    return resolved_base_url, resolved_api_key, resolved_model


def _failed_eval_case(case_id: str, detail: str, latency_ms: float) -> EvalCaseResult:
    return EvalCaseResult(
        case_id=case_id,
        category="rca",
        passed=False,
        score=0.0,
        pave=PAVEScoreBreakdown(
            causal_edge_precision=0.0,
            causal_edge_recall=0.0,
            causal_edge_f1=0.0,
            false_edge_penalty=0.0,
            refutation_accuracy=0.0,
            citation_integrity=0.0,
            composite_score=0.0,
        ),
        latency_ms=round(latency_ms, 3),
        detail=detail,
    )


async def run_live_llm_eval(
    *,
    base_url: str | None = None,
    api_key: str | None = None,
    model: str | None = None,
    cases_dir: Path = DEFAULT_CASES_DIR,
    ground_truth_dir: Path = DEFAULT_GROUND_TRUTH_DIR,
    timeout_sec: float = DEFAULT_LLM_TIMEOUT_SEC,
    max_retries: int = 1,
    pass_threshold: float = DEFAULT_PASS_THRESHOLD,
    tnr_execution_mode: str = "simulated_local",
    signing_secret: str | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    http_client: httpx.AsyncClient | None = None,
    env: Mapping[str, str] | None = None,
) -> LiveLLMEvalReport:
    """Execute the independent live LLM blind evaluation against held-out cases.

    Strictly isolates ``evals/cases/*.json`` from ``evals/ground_truth/*.json``.
    Never fabricates model responses or falls back to canned answers.
    """
    resolved_base_url, resolved_api_key, resolved_model = _resolve_live_config(
        base_url=base_url,
        api_key=api_key,
        model=model,
        env=env,
    )
    resolved_timeout_sec = _validate_timeout_sec(timeout_sec)

    cases_path = Path(cases_dir)
    gt_path_dir = Path(ground_truth_dir)
    if not cases_path.is_dir():
        raise FileNotFoundError(f"Held-out cases directory not found: {cases_path}")
    if not gt_path_dir.is_dir():
        raise FileNotFoundError(f"Ground-truth directory not found: {gt_path_dir}")

    case_files = sorted(cases_path.glob("*.json"))
    if not case_files:
        raise FileNotFoundError(f"No held-out case JSON files found in: {cases_path}")

    llm_client = OpenAICompatibleLLMClient(
        base_url=resolved_base_url,
        api_key=resolved_api_key,
        model=resolved_model,
        timeout_sec=resolved_timeout_sec,
        max_retries=max_retries,
        transport=transport,
        http_client=http_client,
    )
    scorer = PAVEScorer(verifier=CitationVerifier())

    case_results: list[LiveEvalCaseResult] = []
    graded_cases: list[EvalCaseResult] = []
    failed_cases: list[str] = []
    total_prompt_tokens = 0
    total_completion_tokens = 0
    total_tokens = 0
    total_latency_ms = 0.0
    root_cause_hits = 0

    for case_file in case_files:
        # Phase 1: Blind observation load & prompt creation (no ground truth touched).
        observation = json.loads(case_file.read_text(encoding="utf-8"))
        case_id = str(observation.get("case_id") or case_file.stem)
        evidence_refs = [
            EvidenceRef.model_validate(item)
            for item in (observation.get("evidence_items") or [])
        ]
        system_prompt, user_prompt = build_blind_case_prompt(observation)

        # Phase 2: Real OpenAI-compatible HTTP call via httpx.AsyncClient.
        prompt_tok = 0
        completion_tok = 0
        case_total_tok = 0
        latency_ms = 0.0
        error_msg = ""
        predicted_rc = ""
        hypotheses: list[HypothesisEntry] = []
        predicted_edges: list[CausalEdge] = []

        try:
            completion = await llm_client.complete(
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                temperature=0.0,
                response_format_json=True,
                max_tokens=1536,
            )
            prompt_tok = completion.prompt_tokens
            completion_tok = completion.completion_tokens
            case_total_tok = completion.total_tokens
            latency_ms = completion.latency_ms
            predicted_rc, hypotheses, predicted_edges = parse_live_llm_output(completion.content)
        except (LLMClientError, LiveLLMEvalResponseError, httpx.HTTPError) as exc:
            error_msg = _redact_secret_text(str(exc), resolved_api_key)

        total_prompt_tokens += prompt_tok
        total_completion_tokens += completion_tok
        total_tokens += case_total_tok
        total_latency_ms += latency_ms

        # Phase 3: Separate post-hoc grading strictly against evals/ground_truth/<case_id>.json.
        gt_file = gt_path_dir / f"{case_id}.json"
        if not gt_file.is_file():
            raise FileNotFoundError(
                f"Missing ground-truth file for case '{case_id}': {gt_file}"
            )
        ground_truth = json.loads(gt_file.read_text(encoding="utf-8"))
        expected_rc = str(ground_truth.get("root_cause_urn") or "").strip().lower()

        if error_msg:
            eval_case = _failed_eval_case(case_id, f"FAILED: {error_msg}", latency_ms)
            rc_match = False
            failed_cases.append(case_id)
        else:
            expected_edges = [
                (str(e["from_urn"]), str(e["to_urn"]), str(e["relation"]))
                for e in (ground_truth.get("expected_edges") or [])
            ]
            expected_refuted_ids = [
                str(hid) for hid in (ground_truth.get("expected_refuted_ids") or [])
            ]
            eval_case = scorer.score_rca_case(
                case_id=case_id,
                expected_edges=expected_edges,
                predicted_edges=predicted_edges,
                evidence=evidence_refs,
                hypotheses=hypotheses,
                expected_refuted_ids=expected_refuted_ids,
                latency_ms=latency_ms,
                pass_threshold=pass_threshold,
            )
            rc_match = bool(expected_rc) and (predicted_rc.strip().lower() == expected_rc)
            if not eval_case.passed:
                failed_cases.append(case_id)

        if rc_match:
            root_cause_hits += 1

        graded_cases.append(eval_case)
        case_results.append(
            LiveEvalCaseResult(
                case_id=case_id,
                passed=eval_case.passed,
                pave_score=eval_case.score,
                root_cause_match=rc_match,
                predicted_root_cause_urn=predicted_rc,
                prompt_tokens=prompt_tok,
                completion_tokens=completion_tok,
                total_tokens=case_total_tok,
                latency_ms=round(latency_ms, 3),
                error=error_msg,
                eval_case=eval_case,
            )
        )

    count = len(case_results)
    scores = [c.pave_score for c in case_results]
    avg_pave = round(sum(scores) / count, 4) if count else 0.0
    min_pave = round(min(scores), 4) if count else 0.0
    rc_accuracy = round(root_cause_hits / count, 4) if count else 0.0
    avg_latency = round(total_latency_ms / count, 3) if count else 0.0

    manifest_blob = "|".join(f"{s.name}{s.signature}" for s in DEFAULT_CODEMODE_STUBS)
    tool_manifest_hash = hashlib.sha256(manifest_blob.encode("utf-8")).hexdigest()[:16]
    provenance = EvaluationProvenance(
        deterministic_vcr_only=False,
        llm_tokens_used=total_tokens,
        independent_blind_cases=count,
        tnr_execution_mode=tnr_execution_mode,
    )
    card = build_harness_card(
        graded_cases,
        model_id=resolved_model,
        tool_manifest_hash=tool_manifest_hash,
        evaluation_mode=EVALUATION_MODE,
        evaluation_provenance=provenance,
        signing_secret=signing_secret,
        generated_at=datetime.now(timezone.utc),
    )

    return LiveLLMEvalReport(
        evaluation_mode=EVALUATION_MODE,
        independent_llm=True,
        model=resolved_model,
        base_url=resolved_base_url,
        cases_evaluated=count,
        avg_pave_score=avg_pave,
        min_pave_score=min_pave,
        root_cause_accuracy=rc_accuracy,
        prompt_tokens=total_prompt_tokens,
        completion_tokens=total_completion_tokens,
        total_tokens=total_tokens,
        avg_latency_ms=avg_latency,
        failed_cases=failed_cases,
        cases=case_results,
        harness_card=card,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run Intermind independent live LLM blind RCA evaluation (H3-11)"
    )
    parser.add_argument(
        "--base-url",
        default=None,
        help="OpenAI-compatible base URL (defaults to INTERMIND_LLM_BASE_URL).",
    )
    parser.add_argument(
        "--api-key",
        default=None,
        help="API key (defaults to INTERMIND_LLM_API_KEY; fails closed if unset).",
    )
    parser.add_argument(
        "--model",
        default=None,
        help="Model name (defaults to INTERMIND_LLM_MODEL; fails closed if unset).",
    )
    parser.add_argument(
        "--cases-dir",
        type=Path,
        default=DEFAULT_CASES_DIR,
        help="Directory containing held-out raw observation JSON files.",
    )
    parser.add_argument(
        "--ground-truth-dir",
        type=Path,
        default=DEFAULT_GROUND_TRUTH_DIR,
        help="Directory containing held-out ground-truth JSON files.",
    )
    parser.add_argument(
        "--pass-threshold",
        type=float,
        default=DEFAULT_PASS_THRESHOLD,
        help="Minimum PAVE composite score per case (default: 0.80).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional path to write the full JSON report.",
    )
    args = parser.parse_args(argv)

    try:
        report = asyncio.run(
            run_live_llm_eval(
                base_url=args.base_url,
                api_key=args.api_key,
                model=args.model,
                cases_dir=args.cases_dir,
                ground_truth_dir=args.ground_truth_dir,
                pass_threshold=args.pass_threshold,
            )
        )
    except LiveLLMEvalConfigError as exc:
        print(f"CONFIG ERROR: {exc}", file=sys.stderr)
        return 2

    serialized = json.dumps(report.model_dump(mode="json"), indent=2, ensure_ascii=False)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(serialized, encoding="utf-8")
    print(serialized)

    if report.failed_cases or report.avg_pave_score < args.pass_threshold:
        print(
            f"LIVE LLM EVAL FAILED: avg_pave={report.avg_pave_score:.4f}, "
            f"failed_cases={report.failed_cases}",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
