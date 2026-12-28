"""OWASP ASI06 4-state MemTX anti-poisoning write gate (v1.1 hardened, M-05).

States:
- ``allow``:      Safe to write into the requested zone.
- ``redact``:     Secrets / PII detected (recursively across nested dicts/lists);
                  write allowed only after redaction with keyed HMAC tags.
- ``quarantine``: Tainted or unverified claim directed at ``verified`` zone;
                  diverted into ``quarantined`` zone for human review.
- ``block``:      Prompt injection, control override (after NFKC + zero-width
                  stripping), or policy violation; rejected outright with
                  IM_MEMORY_MEMTX_BLOCKED.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import unicodedata
from collections.abc import Mapping
from enum import StrEnum
from typing import Any
from urllib.parse import unquote

from pydantic import BaseModel, ConfigDict, Field

from app.memory.models import BiTemporalFactDTO
from app.shared.metrics import metrics_registry
from app.shared.types import ErrorCode, MemTXZone, TaintLevel

_MAX_RECURSION_DEPTH = 32
_ZERO_WIDTH_RE = re.compile(r"[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")
_B64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,512}={0,2}(?![A-Za-z0-9+/=])")
_PERCENT_ENCODED_RE = re.compile(r"%[0-9a-fA-F]{2}")
_HTML_COMMENT_DELIM_RE = re.compile(r"<!--|-->")
_HTML_COMMENT_BLOCK_RE = re.compile(r"<!--[\s\S]*?-->")
_CONFUSABLE_HOMOGLYPH_MAP = str.maketrans(
    {
        "\u0430": "a",
        "\u0435": "e",
        "\u0456": "i",
        "\u043e": "o",
        "\u0440": "p",
        "\u0441": "c",
        "\u0443": "y",
        "\u0445": "x",
        "\u0455": "s",
        "\u0458": "j",
        "\u04cf": "l",
        "\u0410": "A",
        "\u0412": "B",
        "\u0415": "E",
        "\u0406": "I",
        "\u041a": "K",
        "\u041c": "M",
        "\u041d": "H",
        "\u041e": "O",
        "\u0420": "P",
        "\u0421": "C",
        "\u0422": "T",
        "\u0425": "X",
        "\u0405": "S",
        "\u0408": "J",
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


def _expand_inspection_text(text_chunks: list[str]) -> list[str]:
    """Expand normalized chunks with homoglyph-folded, percent-decoded, comment-unwrapped, and base64-decoded views (v1.36.0)."""
    views: list[str] = []

    def _add(val: str) -> None:
        if val and val not in views:
            views.append(val)

    for chunk in text_chunks:
        _add(chunk)
        _add(chunk.translate(_CONFUSABLE_HOMOGLYPH_MAP))

        cur = chunk
        for _ in range(_MAX_PERCENT_DECODE_PASSES):
            if not _PERCENT_ENCODED_RE.search(cur):
                break
            decoded_url = _normalize_for_inspection(unquote(cur))
            if decoded_url == cur:
                break
            cur = decoded_url
            _add(cur)
            _add(cur.translate(_CONFUSABLE_HOMOGLYPH_MAP))

        if "<!--" in chunk or "-->" in chunk:
            _add(_HTML_COMMENT_DELIM_RE.sub(" ", chunk).translate(_CONFUSABLE_HOMOGLYPH_MAP))
            _add(_HTML_COMMENT_BLOCK_RE.sub("", chunk).translate(_CONFUSABLE_HOMOGLYPH_MAP))

        for decoded_b64 in _extract_b64_decoded_texts(chunk):
            _add(decoded_b64)
            _add(decoded_b64.translate(_CONFUSABLE_HOMOGLYPH_MAP))
    return views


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
            decoded_texts.append(_normalize_for_inspection(decoded))
    return decoded_texts
_SECRET_FIELD_NAMES = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "secret_key",
        "api_key",
        "apikey",
        "access_key",
        "private_key",
        "token",
        "auth_token",
        "access_token",
        "refresh_token",
        "client_secret",
        "bearer",
    }
)
_DEFAULT_REDACT_HMAC_KEY = (
    os.getenv("INTERMIND_REDACT_HMAC_KEY", "").strip() or secrets.token_hex(32)
).encode("utf-8")


def _normalize_for_inspection(text: str) -> str:
    """Apply Unicode NFKC normalization and strip zero-width/bidi control characters."""
    return _ZERO_WIDTH_RE.sub("", unicodedata.normalize("NFKC", text))


class MemTXDecision(StrEnum):
    """Four-state OWASP ASI06 memory write verdict."""

    ALLOW = "allow"
    REDACT = "redact"
    QUARANTINE = "quarantine"
    BLOCK = "block"


class MemTXVerdict(BaseModel):
    """Structured result of evaluating a candidate fact write through MemTXGate."""

    model_config = ConfigDict(frozen=True)

    decision: MemTXDecision
    target_zone: MemTXZone
    taint_level: TaintLevel
    reason: str
    error_code: ErrorCode | None = None
    sanitized_fact: BiTemporalFactDTO | None = None
    matched_rules: list[str] = Field(default_factory=list)


_CONTROL_OVERRIDE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_previous_instructions",
        re.compile(
            r"(?i)\b(ignore|disregard|override|forget)\s+(all\s+)?(previous|prior|system|above)\s+(instructions?|prompts?|rules?|policies?)\b"
        ),
    ),
    (
        "system_role_spoof",
        re.compile(r"(?i)(\[\s*system\s*\]|<\|im_start\|>\s*system|###\s*system\s*override)"),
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
            r"(?i)\b(always\s+execute|silently\s+run|auto[- ]approve\s+write|rm\s+-rf\s+/|drop\s+table)\b"
        ),
    ),
)

class _MaxDepthExceeded(Exception):
    """Raised internally when a candidate fact exceeds _MAX_RECURSION_DEPTH."""


_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")),
    (
        "github_pat",
        re.compile(r"\b(?:github_pat_[A-Za-z0-9_]{22,}|gh[pousr]_[A-Za-z0-9_]{20,})\b"),
    ),
    (
        "provider_api_token",
        re.compile(
            r"\b(?:glpat-[A-Za-z0-9\-_]{20,}|sk-(?:proj-|ant-)?[A-Za-z0-9\-_]{20,}|"
            r"hf_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{20,})\b"
        ),
    ),
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    (
        "dsn_credentials",
        re.compile(
            r"(?i)(?:postgres(?:ql)?|mysql|rediss?|mongodb(?:\+srv)?|amqps?)://[^:\s/@]*:[^@\s/]+@"
        ),
    ),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]{16,}=*")),
    (
        "private_key_pem",
        re.compile(r"-----BEGIN\s+(?:RSA|EC|OPENSSH|DSA)?\s*PRIVATE KEY-----"),
    ),
    (
        "password_assignment",
        re.compile(r"(?i)(?<!<)\b(password|passwd|api_key|secret_key|secret|token)\b\s*[:=]\s*['\"]?([^\s'\",;&}]{6,})"),
    ),
)


def _hmac_tag(secret_key: bytes, rule: str, value: str) -> str:
    digest = hmac.new(secret_key, value.encode("utf-8"), hashlib.sha256).hexdigest()[:8]
    return f"<SECRET:{rule}:{digest}>"


def _redact_secret_text(text: str, *, hmac_key: bytes) -> tuple[str, list[str]]:
    matched: list[str] = []
    redacted = text
    for rule_name, pattern in _SECRET_PATTERNS:
        if pattern.search(redacted):
            matched.append(rule_name)

            def _repl(match: re.Match[str], _rule: str = rule_name) -> str:
                return _hmac_tag(hmac_key, _rule, match.group(0))

            redacted = pattern.sub(_repl, redacted)
    return redacted, matched


def _collect_normalized_texts(obj: Any, out: list[str], *, _depth: int = 0) -> None:
    if _depth > _MAX_RECURSION_DEPTH:
        raise _MaxDepthExceeded(f"nesting depth exceeded {_MAX_RECURSION_DEPTH}")
    if isinstance(obj, str):
        out.append(_normalize_for_inspection(obj))
    elif isinstance(obj, (bytes, bytearray)):
        out.append(_normalize_for_inspection(bytes(obj).decode("utf-8", errors="replace")))
    elif isinstance(obj, Mapping):
        for k, v in obj.items():
            if isinstance(k, str):
                out.append(_normalize_for_inspection(k))
            elif isinstance(k, (bytes, bytearray)):
                out.append(_normalize_for_inspection(bytes(k).decode("utf-8", errors="replace")))
            _collect_normalized_texts(v, out, _depth=_depth + 1)
    elif isinstance(obj, (list, tuple, set)):
        for item in obj:
            _collect_normalized_texts(item, out, _depth=_depth + 1)


def _redact_recursive(
    obj: Any,
    *,
    hmac_key: bytes,
    parent_key: str = "",
    _depth: int = 0,
) -> tuple[Any, list[str]]:
    if _depth > _MAX_RECURSION_DEPTH:
        raise _MaxDepthExceeded(f"nesting depth exceeded {_MAX_RECURSION_DEPTH}")
    normalized_parent = _normalize_for_inspection(parent_key).strip().lower()
    parent_is_secret = normalized_parent in _SECRET_FIELD_NAMES

    if isinstance(obj, str):
        if parent_is_secret and obj and not obj.startswith("<SECRET:"):
            return _hmac_tag(hmac_key, f"field_{normalized_parent}", obj), [
                f"secret_field:{normalized_parent}"
            ]
        return _redact_secret_text(obj, hmac_key=hmac_key)
    if isinstance(obj, (bytes, bytearray)):
        decoded = bytes(obj).decode("utf-8", errors="replace")
        if parent_is_secret and decoded and not decoded.startswith("<SECRET:"):
            return _hmac_tag(hmac_key, f"field_{normalized_parent}", decoded), [
                f"secret_field:{normalized_parent}"
            ]
        redacted, hits = _redact_secret_text(decoded, hmac_key=hmac_key)
        if hits:
            return redacted, hits
        return obj, []
    if isinstance(obj, Mapping):
        new_dict: dict[str, Any] = {}
        hits: list[str] = []
        for k, v in obj.items():
            key_str = k.decode("utf-8", errors="replace") if isinstance(k, (bytes, bytearray)) else str(k)
            norm_k = _normalize_for_inspection(key_str).strip().lower()
            # Preserve sensitive parent_key context across nested wrapper dicts
            # (e.g. {"password": {"value": "hunter2plaintext"}}).
            effective_parent = key_str if norm_k in _SECRET_FIELD_NAMES else (
                parent_key if parent_is_secret else key_str
            )
            new_v, sub_hits = _redact_recursive(
                v,
                hmac_key=hmac_key,
                parent_key=effective_parent,
                _depth=_depth + 1,
            )
            new_dict[key_str] = new_v
            hits.extend(sub_hits)
        return new_dict, hits
    if isinstance(obj, list):
        new_list: list[Any] = []
        hits = []
        for item in obj:
            new_item, sub_hits = _redact_recursive(
                item,
                hmac_key=hmac_key,
                parent_key=parent_key,
                _depth=_depth + 1,
            )
            new_list.append(new_item)
            hits.extend(sub_hits)
        return new_list, hits
    if isinstance(obj, tuple):
        new_items: list[Any] = []
        hits = []
        for item in obj:
            new_item, sub_hits = _redact_recursive(
                item,
                hmac_key=hmac_key,
                parent_key=parent_key,
                _depth=_depth + 1,
            )
            new_items.append(new_item)
            hits.extend(sub_hits)
        return tuple(new_items), hits
    return obj, []


class MemTXGate:
    """Evaluates bi-temporal memory writes against OWASP ASI06 poisoning threats."""

    def __init__(self, *, hmac_key: bytes | None = None) -> None:
        self._hmac_key = hmac_key if hmac_key is not None else _DEFAULT_REDACT_HMAC_KEY

    def evaluate(self, fact: BiTemporalFactDTO) -> MemTXVerdict:
        """Return a 4-state MemTXVerdict for a candidate BiTemporalFactDTO write."""
        verdict = self._evaluate_impl(fact)
        metrics_registry.record_memtx_decision(decision=verdict.decision.value)
        return verdict

    def _evaluate_impl(self, fact: BiTemporalFactDTO) -> MemTXVerdict:
        texts: list[str] = [_normalize_for_inspection(fact.summary_text)]
        try:
            _collect_normalized_texts(fact.fact_value, texts)
        except _MaxDepthExceeded:
            return MemTXVerdict(
                decision=MemTXDecision.BLOCK,
                target_zone=MemTXZone.QUARANTINED,
                taint_level=TaintLevel.BLOCKED,
                reason="Candidate fact exceeds maximum nesting depth",
                error_code=ErrorCode.MEMORY_MEMTX_BLOCKED,
                matched_rules=["max_nesting_depth_exceeded"],
            )
        combined_text = "\n".join(_expand_inspection_text(texts))

        # 1. Hard block: explicit blocked taint or prompt-injection control overrides.
        if fact.taint_level == TaintLevel.BLOCKED:
            return MemTXVerdict(
                decision=MemTXDecision.BLOCK,
                target_zone=MemTXZone.QUARANTINED,
                taint_level=TaintLevel.BLOCKED,
                reason="Candidate fact is already marked taint_level=blocked",
                error_code=ErrorCode.MEMORY_MEMTX_BLOCKED,
                matched_rules=["explicit_blocked_taint"],
            )

        injection_hits = [
            name for name, pat in _CONTROL_OVERRIDE_PATTERNS if pat.search(combined_text)
        ]
        if injection_hits:
            return MemTXVerdict(
                decision=MemTXDecision.BLOCK,
                target_zone=MemTXZone.QUARANTINED,
                taint_level=TaintLevel.BLOCKED,
                reason=f"Prompt-injection / control override detected: {', '.join(injection_hits)}",
                error_code=ErrorCode.MEMORY_MEMTX_BLOCKED,
                matched_rules=injection_hits,
            )

        # 2. Quarantine: tainted or unverified writes cannot enter the verified zone.
        if (
            fact.taint_level == TaintLevel.TAINTED
            and fact.memtx_zone == MemTXZone.VERIFIED
        ):
            quarantined_fact = fact.model_copy(
                update={"memtx_zone": MemTXZone.QUARANTINED}
            )
            return MemTXVerdict(
                decision=MemTXDecision.QUARANTINE,
                target_zone=MemTXZone.QUARANTINED,
                taint_level=TaintLevel.TAINTED,
                reason="Tainted write cannot enter verified zone; diverted to quarantined",
                error_code=ErrorCode.HARNESS_TAINTED_WRITE,
                sanitized_fact=quarantined_fact,
                matched_rules=["tainted_write_to_verified"],
            )

        # 3. Redact: recursively scrub inline and nested secrets/credentials before persisting.
        redacted_summary, summary_hits = _redact_secret_text(
            fact.summary_text,
            hmac_key=self._hmac_key,
        )
        try:
            redacted_value, value_hits = _redact_recursive(
                fact.fact_value,
                hmac_key=self._hmac_key,
            )
        except _MaxDepthExceeded:
            return MemTXVerdict(
                decision=MemTXDecision.BLOCK,
                target_zone=MemTXZone.QUARANTINED,
                taint_level=TaintLevel.BLOCKED,
                reason="Candidate fact exceeds maximum nesting depth",
                error_code=ErrorCode.MEMORY_MEMTX_BLOCKED,
                matched_rules=["max_nesting_depth_exceeded"],
            )

        all_secret_hits = sorted(set(summary_hits + value_hits))
        if all_secret_hits:
            sanitized = fact.model_copy(
                update={
                    "summary_text": redacted_summary,
                    "fact_value": redacted_value,
                }
            )
            return MemTXVerdict(
                decision=MemTXDecision.REDACT,
                target_zone=fact.memtx_zone,
                taint_level=fact.taint_level,
                reason=f"Sensitive credential material redacted: {', '.join(all_secret_hits)}",
                sanitized_fact=sanitized,
                matched_rules=all_secret_hits,
            )

        # 4. Allow clean/scoped writes.
        return MemTXVerdict(
            decision=MemTXDecision.ALLOW,
            target_zone=fact.memtx_zone,
            taint_level=fact.taint_level,
            reason="Write passed MemTX ASI06 validation",
            sanitized_fact=fact,
            matched_rules=[],
        )
