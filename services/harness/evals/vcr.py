"""VCR Cassette recorder and deterministic replayer with secret redaction."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]{12,}=*")),
    (
        "private_key_pem",
        re.compile(r"-----BEGIN\s+(?:RSA|EC|OPENSSH|DSA)?\s*PRIVATE KEY-----[\s\S]*?(?:-----END[^\n]*PRIVATE KEY-----|$)"),
    ),
    (
        "secret_assignment",
        re.compile(r"(?i)(password|passwd|api_key|secret_key|access_token|auth_token|token)\s*([:=])\s*['\"]?([^\s'\",;}]{6,})['\"]?"),
    ),
)


def redact_secrets(value: Any) -> Any:
    """Recursively redact secrets/credentials from strings, dicts, and lists."""
    if isinstance(value, str):
        text = value
        for rule_name, pattern in _SECRET_PATTERNS:
            if not pattern.search(text):
                continue

            def _repl(match: re.Match[str], _rule: str = rule_name) -> str:
                digest = hashlib.sha256(match.group(0).encode("utf-8")).hexdigest()[:8]
                if _rule == "secret_assignment":
                    return f"{match.group(1)}{match.group(2)}<SECRET:{_rule}:{digest}>"
                return f"<SECRET:{_rule}:{digest}>"

            text = pattern.sub(_repl, text)
        return text
    if isinstance(value, dict):
        return {str(k): redact_secrets(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_secrets(item) for item in value]
    if isinstance(value, tuple):
        return [redact_secrets(item) for item in value]
    return value


class VCRInteraction(BaseModel):
    """A single recorded deterministic request/response interaction."""

    model_config = ConfigDict(frozen=True)

    interaction_key: str = Field(min_length=1)
    request: dict[str, Any] = Field(default_factory=dict)
    response: dict[str, Any] = Field(default_factory=dict)
    recorded_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class VCRCassette(BaseModel):
    """Immutable serialized cassette storing redacted interactions for deterministic replay."""

    model_config = ConfigDict(frozen=True)

    cassette_id: str = Field(min_length=1)
    scenario: str = Field(min_length=1)
    interactions: list[VCRInteraction] = Field(default_factory=list)
    version: str = "1.0"


class VCRStore:
    """Records, redacts, saves, loads, and deterministically replays VCR cassettes."""

    def __init__(self, cassette_dir: Path | None = None) -> None:
        self._dir = cassette_dir
        self._memory: dict[str, VCRCassette] = {}

    def record(
        self,
        *,
        cassette_id: str,
        scenario: str,
        interactions: list[tuple[str, dict[str, Any], dict[str, Any]]],
    ) -> VCRCassette:
        """Build a redacted VCRCassette and store it in memory (and on disk if configured)."""
        sanitized = [
            VCRInteraction(
                interaction_key=key,
                request=redact_secrets(req),
                response=redact_secrets(resp),
            )
            for key, req, resp in interactions
        ]
        cassette = VCRCassette(
            cassette_id=cassette_id,
            scenario=scenario,
            interactions=sanitized,
        )
        self._memory[cassette_id] = cassette
        if self._dir is not None:
            self._dir.mkdir(parents=True, exist_ok=True)
            path = self._dir / f"{cassette_id}.json"
            path.write_text(
                json.dumps(cassette.model_dump(mode="json"), indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
        return cassette

    def load(self, cassette_id: str) -> VCRCassette:
        """Load a cassette from memory or disk."""
        if cassette_id in self._memory:
            return self._memory[cassette_id]
        if self._dir is not None:
            path = self._dir / f"{cassette_id}.json"
            if path.exists():
                cassette = VCRCassette.model_validate_json(
                    path.read_text(encoding="utf-8")
                )
                self._memory[cassette_id] = cassette
                return cassette
        raise KeyError(f"VCR cassette '{cassette_id}' not found")

    def replay(self, cassette_id: str, interaction_key: str) -> dict[str, Any]:
        """Deterministically return the recorded response for an interaction key."""
        cassette = self.load(cassette_id)
        for item in cassette.interactions:
            if item.interaction_key == interaction_key:
                return dict(item.response)
        raise KeyError(
            f"Interaction '{interaction_key}' not found in cassette '{cassette_id}'"
        )
