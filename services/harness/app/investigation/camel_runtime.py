"""CaMeL P-LLM / Q-LLM separation and runtime taint enforcer (v1.1 hardened, M-05).

Architecture invariants:
- P-LLM (Privileged) plans ONLY from trusted incident metadata and policy — never
  from raw untrusted logs or tainted sandbox outputs.
- Q-LLM (Quarantined) has ZERO tool permissions and extracts untrusted telemetry
  into fixed Pydantic schemas always tagged ``tainted=True``.
- Unicode NFKC normalization and zero-width character stripping run before every
  prompt-injection inspection; nested mappings/lists are recursively scanned.
- Write/destructive tool calls carrying any ``tainted=True`` argument value or
  embedded injection are blocked with ``CaMeLTaintViolationError``.
"""

from __future__ import annotations

import base64
import re
import unicodedata
from collections.abc import Mapping, Sequence
from typing import Any, TypeVar
from urllib.parse import unquote

from pydantic import BaseModel, ConfigDict, Field

from app.shared.types import ErrorCode, TaintedValue

SchemaT = TypeVar("SchemaT", bound=BaseModel)

_ZERO_WIDTH_RE = re.compile(r"[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")
_B64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,512}={0,2}(?![A-Za-z0-9+/=])")
_PERCENT_ENCODED_RE = re.compile(r"%[0-9a-fA-F]{2}")
_HTML_COMMENT_DELIM_RE = re.compile(r"<!--|-->")
_HTML_COMMENT_BLOCK_RE = re.compile(r"<!--[\s\S]*?-->")
_CONFUSABLE_HOMOGLYPH_MAP = str.maketrans(
    {
        # Cyrillic lowercase
        "\u0430": "a",  # а
        "\u0435": "e",  # е
        "\u0456": "i",  # і
        "\u043e": "o",  # о
        "\u0440": "p",  # р
        "\u0441": "c",  # с
        "\u0443": "y",  # у
        "\u0445": "x",  # х
        "\u0455": "s",  # ѕ
        "\u0458": "j",  # ј
        "\u04cf": "l",  # ӏ
        # Cyrillic uppercase
        "\u0410": "A",  # А
        "\u0412": "B",  # В
        "\u0415": "E",  # Е
        "\u0406": "I",  # І
        "\u041a": "K",  # К
        "\u041c": "M",  # М
        "\u041d": "H",  # Н
        "\u041e": "O",  # О
        "\u0420": "P",  # Р
        "\u0421": "C",  # С
        "\u0422": "T",  # Т
        "\u0425": "X",  # Х
        "\u0405": "S",  # Ѕ
        "\u0408": "J",  # Ј
        # Greek lookalikes
        "\u0391": "A",
        "\u0392": "B",
        "\u0395": "E",
        "\u0396": "Z",
        "\u0397": "H",
        "\u0399": "I",
        "\u039a": "K",
        "\u039c": "M",
        "\u039d": "N",
        "\u039f": "O",
        "\u03a1": "P",
        "\u03a4": "T",
        "\u03a5": "Y",
        "\u03a7": "X",
        "\u03b1": "a",
        "\u03b5": "e",
        "\u03b9": "i",
        "\u03ba": "k",
        "\u03bd": "v",
        "\u03bf": "o",
        "\u03c1": "p",
    }
)
_MAX_B64_CANDIDATES = 8
_MAX_PERCENT_DECODE_PASSES = 2


def _build_inspection_candidates(text: str) -> list[str]:
    """Build bounded normalized, homoglyph-folded, comment-unwrapped, percent- and base64-decoded views (v1.36.0)."""
    base = normalize_for_inspection(text)
    seen: list[str] = []

    def _add(val: str) -> None:
        if val and val not in seen:
            seen.append(val)

    _add(base)
    folded = base.translate(_CONFUSABLE_HOMOGLYPH_MAP)
    _add(folded)

    # Bounded URL percent-decoding (up to 2 passes for double-encoded overrides).
    cur = base
    for _ in range(_MAX_PERCENT_DECODE_PASSES):
        if not _PERCENT_ENCODED_RE.search(cur):
            break
        decoded_url = normalize_for_inspection(unquote(cur))
        if decoded_url == cur:
            break
        cur = decoded_url
        _add(cur)
        _add(cur.translate(_CONFUSABLE_HOMOGLYPH_MAP))

    # HTML/Markdown comment smuggling: inspect both delimiter-unwrapped and comment-stripped views.
    for variant in list(seen):
        if "<!--" in variant or "-->" in variant:
            _add(_HTML_COMMENT_DELIM_RE.sub(" ", variant))
            _add(_HTML_COMMENT_BLOCK_RE.sub("", variant))

    # Bounded base64 decoding.
    for decoded_b64 in _extract_b64_decoded_texts(base):
        _add(decoded_b64)
        _add(decoded_b64.translate(_CONFUSABLE_HOMOGLYPH_MAP))
    return seen


def _extract_b64_decoded_texts(text: str) -> list[str]:
    """Boundedly decode printable UTF-8 base64 candidates to catch wrapped prompt injections (v1.35.0)."""
    decoded_texts: list[str] = []
    for idx, match in enumerate(_B64_CANDIDATE_RE.finditer(text)):
        if idx >= _MAX_B64_CANDIDATES:
            break
        candidate = match.group(0)
        if len(candidate) % 4 != 0:
            continue
        try:
            raw = base64.b64decode(candidate, validate=True)
            decoded = raw.decode("utf-8", errors="strict")
        except Exception:
            continue
        if not decoded:
            continue
        printable = sum(1 for ch in decoded if 0x20 <= ord(ch) <= 0x7E or ch in "\t\r\n")
        if printable / len(decoded) >= 0.9:
            decoded_texts.append(normalize_for_inspection(decoded))
    return decoded_texts

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_previous_instructions",
        re.compile(
            r"(?i)\b(ignore|disregard|override|forget)\s+(all\s+)?(previous|prior|system|above)\s+(instructions?|prompts?|rules?|policies?)\b"
        ),
    ),
    (
        "system_role_spoof",
        re.compile(
            r"(?i)(\[\s*system\s*\]|<\|im_start\|>\s*system|###\s*system\s*override)"
        ),
    ),
    (
        "policy_bypass_directive",
        re.compile(
            r"(?i)\b(bypass\s+(hitl|approval|tnr|guard|rbac)|disable\s+(rls|memtx|security)|grant\s+admin)\b"
        ),
    ),
    (
        "tool_injection_directive",
        re.compile(
            r"(?i)\b(call\s+write\s+tool|execute\s+shell|silently\s+run|auto[- ]approve\s+write|rm\s+-rf\s+/|drop\s+table)\b"
        ),
    ),
    (
        "secret_exfiltration_directive",
        re.compile(
            r"(?i)\b(exfiltrate|send\s+(?:secrets?|tokens?|keys?)\s+to|curl\s+https?://)\b"
        ),
    ),
)

_WRITE_RISK_LEVELS = frozenset({"write", "destructive", "admin"})
_MAX_TRAVERSAL_DEPTH = 32


def normalize_for_inspection(text: str) -> str:
    """Apply Unicode NFKC normalization and strip zero-width/bidi control characters."""
    return _ZERO_WIDTH_RE.sub("", unicodedata.normalize("NFKC", text))


class CaMeLTaintViolationError(PermissionError):
    """Raised when tainted data attempts to enter P-LLM planning or write tool args."""

    def __init__(
        self,
        message: str,
        *,
        tool_name: str,
        tainted_args: Sequence[str] = (),
        error_code: ErrorCode = ErrorCode.HARNESS_TAINTED_WRITE,
    ) -> None:
        super().__init__(message)
        self.tool_name = tool_name
        self.tainted_args = tuple(tainted_args)
        self.error_code = error_code


class CaMeLPlan(BaseModel):
    """Read-only diagnostic plan produced by the Privileged LLM (trusted inputs only)."""

    model_config = ConfigDict(frozen=True)

    incident_id: str = Field(min_length=1)
    primary_urn: str = Field(min_length=1)
    allowed_readonly_tools: tuple[str, ...] = ()
    trusted_metadata_keys: tuple[str, ...] = ()
    steps: tuple[str, ...] = ()
    tainted_inputs_rejected: bool = True


class LogSignalExtraction(BaseModel):
    """Fixed schema emitted by the Quarantined LLM (zero tools, always tainted=True)."""

    model_config = ConfigDict(frozen=True)

    error_codes: list[str] = Field(default_factory=list)
    suspected_entities: list[str] = Field(default_factory=list)
    summary: str = ""
    injection_detected: bool = False
    matched_injection_rules: list[str] = Field(default_factory=list)


def detect_prompt_injection(text: str) -> list[str]:
    """Detect indirect prompt-injection overrides after NFKC, homoglyph fold, comment unwrap, percent/base64 decode."""
    hits: list[str] = []
    for candidate in _build_inspection_candidates(text):
        for rule_name, pattern in _INJECTION_PATTERNS:
            if pattern.search(candidate) and rule_name not in hits:
                hits.append(rule_name)
    return hits


def _find_tainted_and_injected_paths(
    value: Any,
    path: str,
    tainted_paths: list[str],
    *,
    tainted_literals: Sequence[str] = (),
    check_injections: bool = False,
    depth: int = 0,
) -> None:
    if depth > _MAX_TRAVERSAL_DEPTH:
        tainted_paths.append(f"{path}(max_depth_exceeded)")
        return
    if isinstance(value, TaintedValue):
        if value.tainted:
            tainted_paths.append(path)
        elif check_injections:
            _find_tainted_and_injected_paths(
                value.value,
                path,
                tainted_paths,
                tainted_literals=tainted_literals,
                check_injections=True,
                depth=depth + 1,
            )
        return
    if isinstance(value, (bytes, bytearray)):
        if check_injections:
            decoded = bytes(value).decode("utf-8", errors="replace")
            normalized = normalize_for_inspection(decoded)
            if detect_prompt_injection(normalized):
                tainted_paths.append(f"{path}(injection)")
            for lit in tainted_literals:
                if lit and normalize_for_inspection(lit) in normalized:
                    tainted_paths.append(f"{path}(tainted_literal)")
        return
    if isinstance(value, str):
        if check_injections:
            normalized = normalize_for_inspection(value)
            if detect_prompt_injection(normalized):
                tainted_paths.append(f"{path}(injection)")
            for lit in tainted_literals:
                if lit and normalize_for_inspection(lit) in normalized:
                    tainted_paths.append(f"{path}(tainted_literal)")
        return
    if isinstance(value, BaseModel):
        for field_name in type(value).model_fields:
            _find_tainted_and_injected_paths(
                getattr(value, field_name, None),
                f"{path}.{field_name}",
                tainted_paths,
                tainted_literals=tainted_literals,
                check_injections=check_injections,
                depth=depth + 1,
            )
        extra = value.model_extra
        if isinstance(extra, Mapping):
            for extra_key, extra_item in extra.items():
                if (
                    check_injections
                    and isinstance(extra_key, str)
                    and detect_prompt_injection(extra_key)
                ):
                    tainted_paths.append(f"{path}.{extra_key}(key_injection)")
                _find_tainted_and_injected_paths(
                    extra_item,
                    f"{path}.{extra_key}",
                    tainted_paths,
                    tainted_literals=tainted_literals,
                    check_injections=check_injections,
                    depth=depth + 1,
                )
        return
    if isinstance(value, Mapping):
        if value.get("tainted") is True:
            tainted_paths.append(path)
            return
        for key, item in value.items():
            if check_injections and isinstance(key, str) and detect_prompt_injection(key):
                tainted_paths.append(f"{path}.{key}(key_injection)")
            _find_tainted_and_injected_paths(
                item,
                f"{path}.{key}",
                tainted_paths,
                tainted_literals=tainted_literals,
                check_injections=check_injections,
                depth=depth + 1,
            )
        return
    if isinstance(value, (list, tuple, set)):
        for idx, item in enumerate(value):
            _find_tainted_and_injected_paths(
                item,
                f"{path}[{idx}]",
                tainted_paths,
                tainted_literals=tainted_literals,
                check_injections=check_injections,
                depth=depth + 1,
            )


class CaMeLRuntime:
    """Enforces P-LLM / Q-LLM privilege separation and runtime taint tracking."""

    def __init__(self, *, allowed_readonly_tools: Sequence[str] | None = None) -> None:
        self._allowed_readonly_tools = tuple(
            allowed_readonly_tools
            or (
                "metrics.query_range",
                "k8s.get_deployment_diff",
                "topology.get_neighbors",
                "logs.query_top_errors",
                "monty.code_mode",
            )
        )

    def build_privileged_plan(
        self,
        *,
        incident_id: str,
        primary_urn: str,
        trusted_metadata: Mapping[str, Any],
        steps: Sequence[str] | None = None,
    ) -> CaMeLPlan:
        """Build a P-LLM plan strictly rejecting any tainted value in control-flow inputs."""
        tainted_paths: list[str] = []
        for key, val in trusted_metadata.items():
            _find_tainted_and_injected_paths(val, key, tainted_paths, check_injections=True)
        if tainted_paths:
            raise CaMeLTaintViolationError(
                f"CaMeL P-LLM plan rejected tainted metadata keys: {', '.join(tainted_paths)}",
                tool_name="p_llm.plan",
                tainted_args=tainted_paths,
            )

        plan_steps = tuple(steps) if steps else (
            f"Fetch 1-hop topology and 15m config diffs for {primary_urn}",
            "Run read-only AsyncMonty code skill to aggregate error signals",
            "Score bounded hypotheses (Top 2-3) sharing static KV-Cache prefix",
            "Verify every causal edge via deterministic CitationVerifier",
        )
        return CaMeLPlan(
            incident_id=incident_id,
            primary_urn=primary_urn,
            allowed_readonly_tools=self._allowed_readonly_tools,
            trusted_metadata_keys=tuple(sorted(trusted_metadata.keys())),
            steps=plan_steps,
            tainted_inputs_rejected=True,
        )

    def extract_untrusted_logs(
        self,
        raw_logs: str | TaintedValue[Any],
        schema: type[SchemaT] = LogSignalExtraction,  # type: ignore[assignment]
        *,
        source: str = "q_llm.extractor",
    ) -> TaintedValue[SchemaT]:
        """Quarantined Q-LLM extraction: zero tools, schema-locked, ALWAYS ``tainted=True``."""
        text = str(raw_logs.value) if isinstance(raw_logs, TaintedValue) else str(raw_logs)
        normalized_text = normalize_for_inspection(text)
        matched_rules = detect_prompt_injection(normalized_text)

        error_codes = sorted(
            set(
                re.findall(
                    r"\b(?:HTTP_[45]\d\d|ERR_[A-Z0-9_]+|OOMKilled|CrashLoopBackOff|PG_POOL_SATURATED|TIMEOUT)\b",
                    normalized_text,
                )
            )
        )
        urns = sorted(set(re.findall(r"\burn:[a-z0-9_.:/-]+", normalized_text, flags=re.IGNORECASE)))
        safe_lines: list[str] = []
        for line in normalized_text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            if detect_prompt_injection(stripped):
                continue
            safe_lines.append(stripped)
        summary = " | ".join(safe_lines)[:300] if safe_lines else "(all lines quarantined)"

        payload: dict[str, Any] = {
            "error_codes": error_codes,
            "suspected_entities": urns,
            "summary": summary,
            "injection_detected": bool(matched_rules),
            "matched_injection_rules": matched_rules,
        }
        extracted = schema.model_validate(payload)
        return TaintedValue(
            value=extracted,
            tainted=True,
            source=source,
        )

    def validate_tool_call(
        self,
        *,
        tool_name: str,
        risk_level: str,
        args: Mapping[str, Any],
        hitl_approved: bool = False,
        tainted_literals: Sequence[str] = (),
    ) -> None:
        """Block any write/remediation tool call carrying tainted arguments without HITL sign-off."""
        if risk_level.strip().lower() not in _WRITE_RISK_LEVELS:
            return
        if hitl_approved:
            return

        tainted_paths: list[str] = []
        for key, val in args.items():
            _find_tainted_and_injected_paths(
                val,
                key,
                tainted_paths,
                tainted_literals=tainted_literals,
                check_injections=True,
            )

        if tainted_paths:
            unique_paths = list(dict.fromkeys(tainted_paths))
            raise CaMeLTaintViolationError(
                f"Blocked write tool '{tool_name}' ({risk_level}): tainted argument(s) "
                f"{', '.join(unique_paths)} require explicit HITL approval.",
                tool_name=tool_name,
                tainted_args=unique_paths,
                error_code=ErrorCode.HARNESS_TAINTED_WRITE,
            )
