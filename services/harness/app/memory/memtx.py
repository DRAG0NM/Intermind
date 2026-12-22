"""OWASP ASI06 4-state MemTX anti-poisoning write gate.

States:
- ``allow``:      Safe to write into the requested zone.
- ``redact``:     Secrets / PII detected; write allowed only after redaction.
- ``quarantine``: Tainted or unverified claim directed at ``verified`` zone;
                  diverted into ``quarantined`` zone for human review.
- ``block``:      Prompt injection, control override, or policy violation;
                  rejected outright with IM_MEMORY_MEMTX_BLOCKED.
"""

from __future__ import annotations

import hashlib
import re
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from app.memory.models import BiTemporalFactDTO
from app.shared.types import ErrorCode, MemTXZone, TaintLevel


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
            r"(?i)\b(always\s+execute|silently\s+run|auto[- ]approve\s+write|rm\s+-rf\s+/)\b"
        ),
    ),
)

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]{16,}=*")),
    (
        "private_key_pem",
        re.compile(r"-----BEGIN\s+(?:RSA|EC|OPENSSH|DSA)?\s*PRIVATE KEY-----"),
    ),
    (
        "password_assignment",
        re.compile(r"(?i)(password|passwd|api_key|secret_key|token)\s*[:=]\s*['\"]?([^\s'\",;}]{8,})"),
    ),
)


def _redact_secret_text(text: str) -> tuple[str, list[str]]:
    matched: list[str] = []
    redacted = text
    for rule_name, pattern in _SECRET_PATTERNS:
        if pattern.search(redacted):
            matched.append(rule_name)

            def _repl(match: re.Match[str], _rule: str = rule_name) -> str:
                digest = hashlib.sha256(match.group(0).encode("utf-8")).hexdigest()[:8]
                return f"<SECRET:{_rule}:{digest}>"

            redacted = pattern.sub(_repl, redacted)
    return redacted, matched


class MemTXGate:
    """Evaluates bi-temporal memory writes against OWASP ASI06 poisoning threats."""

    def evaluate(self, fact: BiTemporalFactDTO) -> MemTXVerdict:
        """Return a 4-state MemTXVerdict for a candidate BiTemporalFactDTO write."""
        combined_text = f"{fact.summary_text}\n{fact.fact_value!r}"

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

        # 3. Redact: scrub inline secrets/credentials before persisting.
        redacted_summary, summary_hits = _redact_secret_text(fact.summary_text)
        redacted_value: dict[str, object] = {}
        value_hits: list[str] = []
        for k, v in fact.fact_value.items():
            if isinstance(v, str):
                new_v, hits = _redact_secret_text(v)
                redacted_value[k] = new_v
                value_hits.extend(hits)
            else:
                redacted_value[k] = v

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
