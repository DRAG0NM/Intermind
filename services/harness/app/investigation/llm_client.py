"""OpenAI-compatible async LLM provider client and zero-key deterministic adapter.

Supports any OpenAI Chat Completions compatible endpoint via:
- ``INTERMIND_LLM_BASE_URL`` (OpenAI, DeepSeek, Qwen, Kimi, vLLM, Ollama)
- ``INTERMIND_LLM_API_KEY`` (when unset, ``build_llm_provider`` selects
  ``DeterministicPlannerAdapter`` for zero-key offline execution)
- ``INTERMIND_LLM_MODEL``

Uses ``httpx.AsyncClient`` directly with strict timeout, bounded retries on
HTTP 429 / 5xx and transient transport errors, real ``usage`` token capture,
and safe JSON parsing.
"""

from __future__ import annotations

import asyncio
import json
import math
import re
import time
from typing import Any, Literal, Protocol, runtime_checkable

import httpx
from pydantic import BaseModel, ConfigDict, Field

from app.shared.metrics import metrics_registry

_RETRYABLE_STATUS_CODES: frozenset[int] = frozenset({429, 500, 502, 503, 504})
_MAX_RETRY_AFTER_SEC = 5.0
_MAX_RESPONSE_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB response body cap (M2-04)
_CODE_FENCE_RE = re.compile(r"^\s*```(?:json)?\s*\n?(.*?)\n?\s*```\s*$", re.DOTALL | re.IGNORECASE)

ProviderMode = Literal["openai_compatible", "deterministic_offline"]


def _safe_nonneg_int(raw: Any) -> int:
    """Coerce provider usage numbers safely without raising on dicts/lists/bools/NaN (M2-04)."""
    if raw is None or isinstance(raw, bool):
        return 0
    if isinstance(raw, int):
        return max(0, raw)
    if isinstance(raw, float):
        return max(0, int(raw)) if math.isfinite(raw) else 0
    if isinstance(raw, str):
        try:
            parsed = float(raw.strip())
            return max(0, int(parsed)) if math.isfinite(parsed) else 0
        except ValueError:
            return 0
    return 0


def parse_json_object(raw_text: str) -> dict[str, Any] | None:
    """Safely parse a JSON object from raw model output (stripping markdown fences if present)."""
    text = raw_text.strip()
    if not text:
        return None

    candidates = [text]
    fence_match = _CODE_FENCE_RE.match(text)
    if fence_match:
        candidates.insert(0, fence_match.group(1).strip())

    start_idx = text.find("{")
    end_idx = text.rfind("}")
    if 0 <= start_idx < end_idx:
        candidates.append(text[start_idx : end_idx + 1])

    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
        except (ValueError, TypeError):
            continue
        if isinstance(parsed, dict):
            return parsed
    return None


def _extract_choice_content(payload: dict[str, Any]) -> str:
    """Extract text content from an OpenAI-compatible Chat Completions response payload."""
    choices = payload.get("choices")
    if not isinstance(choices, list) or not choices:
        return ""
    first = choices[0]
    if not isinstance(first, dict):
        return ""
    message = first.get("message")
    if not isinstance(message, dict):
        return ""
    content = message.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict) and isinstance(item.get("text"), str):
                parts.append(item["text"])
        return "".join(parts)
    return ""


def _parse_retry_after(header_value: str | None) -> float | None:
    if not header_value:
        return None
    try:
        delay = float(header_value.strip())
    except ValueError:
        return None
    if delay < 0:
        return None
    return min(delay, _MAX_RETRY_AFTER_SEC)


def _normalize_completions_url(base_url: str) -> str:
    cleaned = base_url.strip().rstrip("/")
    if not cleaned:
        raise ValueError("LLM base_url must not be empty")
    if cleaned.endswith("/chat/completions"):
        return cleaned
    return f"{cleaned}/chat/completions"


class LLMClientError(RuntimeError):
    """Raised when an LLM provider call fails (never includes secret API keys)."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        retryable: bool = False,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retryable = retryable


LLMProviderError = LLMClientError


class LLMCompletionResult(BaseModel):
    """Structured LLM completion carrying real provider token usage and latency."""

    model_config = ConfigDict(frozen=True)

    content: str
    model: str = Field(min_length=1)
    prompt_tokens: int = Field(default=0, ge=0)
    completion_tokens: int = Field(default=0, ge=0)
    total_tokens: int = Field(default=0, ge=0)
    latency_ms: float = Field(default=0.0, ge=0.0)
    provider_mode: ProviderMode = "openai_compatible"

    def parse_json(self) -> dict[str, Any] | None:
        """Safely parse the completion text as a JSON object."""
        return parse_json_object(self.content)


@runtime_checkable
class LLMProviderPort(Protocol):
    """Hexagonal port for async LLM chat completions."""

    @property
    def provider_mode(self) -> ProviderMode: ...

    @property
    def model(self) -> str: ...

    async def complete(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        temperature: float = 0.0,
        response_format_json: bool = False,
        max_tokens: int = 1024,
    ) -> LLMCompletionResult: ...


class OpenAICompatibleLLMClient:
    """Async OpenAI-compatible Chat Completions client built on ``httpx.AsyncClient``."""

    def __init__(
        self,
        *,
        base_url: str = "https://api.openai.com/v1",
        api_key: str = "",
        model: str = "gpt-4o-mini",
        timeout_sec: float = 30.0,
        max_retries: int = 2,
        retry_backoff_sec: float = 0.1,
        max_response_bytes: int = _MAX_RESPONSE_BODY_BYTES,
        transport: httpx.AsyncBaseTransport | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        if timeout_sec <= 0:
            raise ValueError("timeout_sec must be positive")
        if max_retries < 0:
            raise ValueError("max_retries must be non-negative")
        if max_response_bytes <= 0:
            raise ValueError("max_response_bytes must be positive")
        cleaned_model = model.strip()
        if not cleaned_model:
            raise ValueError("LLM model must not be empty")

        self._endpoint_url = _normalize_completions_url(base_url)
        self._api_key = api_key.strip()
        self._model = cleaned_model
        self._timeout_sec = float(timeout_sec)
        self._max_retries = int(max_retries)
        self._retry_backoff_sec = max(0.0, float(retry_backoff_sec))
        self._max_response_bytes = int(max_response_bytes)
        self._transport = transport
        self._http_client = http_client

    @property
    def provider_mode(self) -> ProviderMode:
        return "openai_compatible"

    @property
    def model(self) -> str:
        return self._model

    @property
    def endpoint_url(self) -> str:
        return self._endpoint_url

    def _build_headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        return headers

    async def _post_once(
        self,
        client: httpx.AsyncClient,
        payload: dict[str, Any],
    ) -> httpx.Response:
        return await client.post(
            self._endpoint_url,
            headers=self._build_headers(),
            json=payload,
        )

    async def complete(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        temperature: float = 0.0,
        response_format_json: bool = False,
        max_tokens: int = 1024,
    ) -> LLMCompletionResult:
        """Send a chat completion request with strict timeout and bounded 429/5xx retries."""
        payload: dict[str, Any] = {
            "model": self._model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if response_format_json:
            payload["response_format"] = {"type": "json_object"}

        started = time.perf_counter()
        last_error: LLMClientError | None = None

        async def _execute_with_client(client: httpx.AsyncClient) -> LLMCompletionResult:
            nonlocal last_error
            for attempt in range(self._max_retries + 1):
                try:
                    response = await self._post_once(client, payload)
                except (httpx.TimeoutException, httpx.TransportError) as exc:
                    last_error = LLMClientError(
                        f"LLM transport error ({type(exc).__name__})",
                        retryable=True,
                    )
                    if attempt < self._max_retries:
                        await asyncio.sleep(self._retry_backoff_sec * (2**attempt))
                        continue
                    raise last_error from exc

                if response.status_code in _RETRYABLE_STATUS_CODES:
                    last_error = LLMClientError(
                        f"LLM HTTP {response.status_code} from provider",
                        status_code=response.status_code,
                        retryable=True,
                    )
                    if attempt < self._max_retries:
                        retry_after = _parse_retry_after(
                            response.headers.get("retry-after")
                        )
                        delay = (
                            retry_after
                            if retry_after is not None
                            else self._retry_backoff_sec * (2**attempt)
                        )
                        await asyncio.sleep(delay)
                        continue
                    raise last_error

                if response.status_code >= 400:
                    raise LLMClientError(
                        f"LLM HTTP {response.status_code}: request rejected by provider",
                        status_code=response.status_code,
                        retryable=False,
                    )

                if len(response.content) > self._max_response_bytes:
                    raise LLMClientError(
                        f"LLM provider response body exceeded {self._max_response_bytes} byte cap",
                        status_code=response.status_code,
                        retryable=False,
                    )

                try:
                    data = response.json()
                except ValueError as exc:
                    raise LLMClientError(
                        "LLM provider returned non-JSON response body",
                        status_code=response.status_code,
                        retryable=False,
                    ) from exc

                if not isinstance(data, dict):
                    raise LLMClientError(
                        "LLM provider returned unexpected JSON root type",
                        status_code=response.status_code,
                        retryable=False,
                    )

                usage = data.get("usage")
                if not isinstance(usage, dict):
                    usage = {}
                prompt_tokens = _safe_nonneg_int(usage.get("prompt_tokens"))
                completion_tokens = _safe_nonneg_int(usage.get("completion_tokens"))
                raw_total = usage.get("total_tokens")
                parsed_total = _safe_nonneg_int(raw_total)
                total_tokens = (
                    parsed_total
                    if raw_total is not None and parsed_total > 0
                    else prompt_tokens + completion_tokens
                )
                resolved_model = str(data.get("model") or self._model).strip() or self._model
                content = _extract_choice_content(data)
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                metrics_registry.record_llm_tokens(
                    prompt_tokens=prompt_tokens,
                    completion_tokens=completion_tokens,
                )
                return LLMCompletionResult(
                    content=content,
                    model=resolved_model,
                    prompt_tokens=prompt_tokens,
                    completion_tokens=completion_tokens,
                    total_tokens=total_tokens,
                    latency_ms=round(elapsed_ms, 3),
                    provider_mode="openai_compatible",
                )

            raise last_error or LLMClientError("LLM completion failed after retries")

        if self._http_client is not None:
            return await _execute_with_client(self._http_client)

        timeout = httpx.Timeout(self._timeout_sec)
        async with httpx.AsyncClient(timeout=timeout, transport=self._transport) as client:
            return await _execute_with_client(client)


class DeterministicPlannerAdapter:
    """Zero-key offline planner adapter conforming to ``LLMProviderPort``."""

    def __init__(self, *, model: str = "deterministic-offline-v1") -> None:
        self._model = model.strip() or "deterministic-offline-v1"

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
        """Emit deterministic structured planning output with zero external API calls."""
        started = time.perf_counter()
        del system_prompt, temperature, max_tokens
        summary = " ".join(user_prompt.split())[:200] or "incident triage plan"
        if response_format_json:
            content = json.dumps(
                {
                    "summary": f"Deterministic offline triage for: {summary}",
                    "hypotheses": [],
                    "causal_chain": [],
                },
                ensure_ascii=False,
            )
        else:
            content = f"Deterministic offline triage for: {summary}"
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        # Truthful zero token usage: no external model provider was invoked.
        return LLMCompletionResult(
            content=content,
            model=self._model,
            prompt_tokens=0,
            completion_tokens=0,
            total_tokens=0,
            latency_ms=round(elapsed_ms, 3),
            provider_mode="deterministic_offline",
        )


def build_llm_provider(
    *,
    base_url: str = "https://api.openai.com/v1",
    api_key: str = "",
    model: str = "gpt-4o-mini",
    timeout_sec: float = 30.0,
    max_retries: int = 2,
    transport: httpx.AsyncBaseTransport | None = None,
) -> LLMProviderPort:
    """Build an OpenAI-compatible client when ``api_key`` is set, else offline deterministic adapter."""
    if api_key.strip():
        return OpenAICompatibleLLMClient(
            base_url=base_url,
            api_key=api_key,
            model=model,
            timeout_sec=timeout_sec,
            max_retries=max_retries,
            transport=transport,
        )
    return DeterministicPlannerAdapter()
