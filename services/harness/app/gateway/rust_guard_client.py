"""Async HTTP/UDS bridge client for the out-of-process Rust ``intermind-guard`` daemon.

Matches the HTTP/1.1 JSON bridge in ``crates/intermind-guard/src/bin/guard_server.rs``
and the Go ``RemoteGuardClient`` contract in ``services/control-plane/kernel/guard_client.go``:

- ``POST /v1/guard/shell``
- ``POST /v1/guard/sql``
- ``POST /v1/guard/redact``
- ``POST /v1/guard/biscuit/verify``

Security invariant: **strict fail-closed**. Any transport error, timeout, non-2xx HTTP
status, invalid JSON, or missing/invalid boolean verdict field returns ``allowed=False``
(or ``valid=False`` / ``failed_closed=True`` with empty ``redacted_text``). Never returns
``allowed=True`` or unredacted raw input on failure.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel, ConfigDict, Field

GUARD_HTTP_ADDR_ENV = "INTERMIND_GUARD_HTTP_ADDR"
GUARD_ADDR_ENV = "INTERMIND_GUARD_ADDR"
GUARD_API_TOKEN_ENV = "INTERMIND_GUARD_API_TOKEN"
DEFAULT_GUARD_HTTP_ADDR = "http://127.0.0.1:50052"
DEFAULT_GUARD_TIMEOUT_SEC = 3.0
MAX_GUARD_RESPONSE_BYTES = 1024 * 1024  # 1 MiB
_DEFAULT_UDS_BASE_URL = "http://intermind-guard"
_BISCUIT_INVALID_CODE = "IM_AUTH_BISCUIT_INVALID"


@dataclass(frozen=True, slots=True)
class ParsedGuardAddr:
    """Normalized transport target parsed from an HTTP, TCP, bare host:port, or UDS address."""

    raw: str
    base_url: str
    uds_path: str | None = None


def parse_guard_http_addr(raw: str) -> ParsedGuardAddr:
    """Parse ``http://``, ``https://``, ``tcp://``, bare ``host:port``, or ``unix:///path``.

    Raises ``ValueError`` for empty, malformed, or unsupported endpoint strings.
    """
    trimmed = raw.strip()
    if not trimmed:
        raise ValueError(f"{GUARD_HTTP_ADDR_ENV} is empty")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in trimmed):
        raise ValueError(f"guard address must not contain whitespace or control characters: {trimmed!r}")

    if trimmed.startswith("unix://"):
        parsed = urlparse(trimmed)
        uds_path = parsed.path
        if parsed.netloc:
            uds_path = f"/{parsed.netloc}{parsed.path}"
        if not uds_path:
            raise ValueError("unix:// guard address must include a socket path")
        return ParsedGuardAddr(raw=trimmed, base_url=_DEFAULT_UDS_BASE_URL, uds_path=uds_path)

    if trimmed.startswith("tcp://"):
        host_port = trimmed.removeprefix("tcp://").strip()
        if not host_port or ":" not in host_port:
            raise ValueError(f"tcp:// guard address must include host:port: {trimmed!r}")
        return ParsedGuardAddr(raw=trimmed, base_url=f"http://{host_port}")

    if trimmed.startswith(("http://", "https://")):
        parsed = urlparse(trimmed)
        if not parsed.netloc:
            raise ValueError(f"HTTP guard address must include host: {trimmed!r}")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError(f"HTTP guard address must not contain embedded credentials: {trimmed!r}")
        base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path.rstrip('/')}"
        return ParsedGuardAddr(raw=trimmed, base_url=base_url)

    if "://" in trimmed:
        raise ValueError(
            f"unsupported guard address scheme in {trimmed!r} "
            "(expected http://, https://, tcp://, host:port, or unix:///path)"
        )

    if ":" not in trimmed:
        raise ValueError(f"bare guard address must include host:port: {trimmed!r}")
    return ParsedGuardAddr(raw=trimmed, base_url=f"http://{trimmed.rstrip('/')}")


class GuardViolation(BaseModel):
    """Single policy violation returned by ``intermind-guard``."""

    model_config = ConfigDict(frozen=True)

    rule_id: str = ""
    message: str = ""
    token: str = ""


class GuardValidationResult(BaseModel):
    """Decision returned by ``check_shell`` or ``check_sql`` (always fail-closed)."""

    model_config = ConfigDict(frozen=True)

    allowed: bool
    reason: str = ""
    violations: tuple[GuardViolation, ...] = ()
    normalized_sql: str | None = None
    limit_enforced: bool | None = None
    detected_binaries: tuple[str, ...] = ()
    error: str | None = None


class RedactionEntryDTO(BaseModel):
    """Placeholder metadata returned by ``/v1/guard/redact``."""

    model_config = ConfigDict(frozen=True)

    placeholder: str
    category: str = ""


class GuardRedactResult(BaseModel):
    """Result returned by ``redact`` (never leaks raw input when fail-closed)."""

    model_config = ConfigDict(frozen=True)

    redacted_text: str
    contains_secrets: bool
    entries: tuple[RedactionEntryDTO, ...] = ()
    failed_closed: bool = False
    error: str | None = None


class GuardBiscuitVerifyResult(BaseModel):
    """Result returned by ``verify_biscuit`` (always fail-closed)."""

    model_config = ConfigDict(frozen=True)

    valid: bool
    reason: str = ""
    error_code: str = ""
    attenuation_depth: int = Field(default=0, ge=0)
    error: str | None = None


def _format_denial_reason(violations: tuple[GuardViolation, ...], fallback: str) -> str:
    if not violations:
        return fallback
    parts: list[str] = []
    for viol in violations:
        msg = viol.message.strip()
        if viol.rule_id:
            parts.append(f"{viol.rule_id}: {msg}" if msg else viol.rule_id)
        elif msg:
            parts.append(msg)
    return "; ".join(parts) if parts else fallback


def _parse_violations(raw: object) -> tuple[GuardViolation, ...]:
    if not isinstance(raw, list):
        return ()
    parsed: list[GuardViolation] = []
    for item in raw:
        if isinstance(item, dict):
            parsed.append(
                GuardViolation(
                    rule_id=str(item.get("rule_id") or ""),
                    message=str(item.get("message") or ""),
                    token=str(item.get("token") or ""),
                )
            )
    return tuple(parsed)


class RustGuardBridgeClient:
    """Async fail-closed client for the Rust ``intermind-guard`` HTTP/UDS JSON bridge."""

    def __init__(
        self,
        addr: str | None = None,
        *,
        workspace_id: str = "",
        timeout_sec: float = DEFAULT_GUARD_TIMEOUT_SEC,
        api_token: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        raw_addr = (
            addr
            if addr is not None
            else (
                os.getenv(GUARD_HTTP_ADDR_ENV)
                or os.getenv(GUARD_ADDR_ENV)
                or DEFAULT_GUARD_HTTP_ADDR
            )
        )
        self._parsed = parse_guard_http_addr(raw_addr)
        self._workspace_id = workspace_id.strip()
        self._timeout_sec = timeout_sec
        self._api_token = (
            api_token.strip()
            if api_token is not None
            else os.getenv(GUARD_API_TOKEN_ENV, "").strip()
        )
        self._owns_client = client is None

        if client is not None:
            self._client = client
        else:
            effective_transport = transport
            if effective_transport is None and self._parsed.uds_path is not None:
                effective_transport = httpx.AsyncHTTPTransport(uds=self._parsed.uds_path)
            headers = {"Accept": "application/json"}
            if self._api_token:
                headers["Authorization"] = f"Bearer {self._api_token}"
            self._client = httpx.AsyncClient(
                base_url=self._parsed.base_url,
                timeout=timeout_sec,
                transport=effective_transport,
                headers=headers,
                follow_redirects=False,
            )

    @property
    def base_url(self) -> str:
        return self._parsed.base_url

    @property
    def uds_path(self) -> str | None:
        return self._parsed.uds_path

    async def __aenter__(self) -> RustGuardBridgeClient:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    def _resolve_workspace(self, workspace_id: str | None) -> str:
        if workspace_id is not None:
            return workspace_id.strip()
        return self._workspace_id

    async def _post_json(
        self,
        path: str,
        payload: dict[str, Any],
    ) -> tuple[dict[str, Any] | None, str | None]:
        try:
            response = await self._client.post(path, json=payload)
        except httpx.TimeoutException as exc:
            return None, f"intermind-guard request {path} timed out: {exc}"
        except httpx.HTTPError as exc:
            return None, f"intermind-guard request {path} transport error: {exc}"

        if 300 <= response.status_code < 400:
            return None, (
                f"intermind-guard {path} returned unexpected redirect HTTP {response.status_code}"
            )

        if response.status_code < 200 or response.status_code >= 300:
            body_preview = response.text.strip()[:256]
            return None, (
                f"intermind-guard {path} returned HTTP {response.status_code}: {body_preview}"
            )

        content_length_raw = response.headers.get("content-length")
        if content_length_raw is not None:
            try:
                if int(content_length_raw) > MAX_GUARD_RESPONSE_BYTES:
                    return None, (
                        f"intermind-guard {path} response Content-Length exceeds "
                        f"{MAX_GUARD_RESPONSE_BYTES} bytes"
                    )
            except ValueError:
                pass

        if len(response.content) > MAX_GUARD_RESPONSE_BYTES:
            return None, (
                f"intermind-guard {path} response body exceeds "
                f"{MAX_GUARD_RESPONSE_BYTES} bytes"
            )

        try:
            data = response.json()
        except ValueError as exc:
            return None, f"intermind-guard {path} returned invalid JSON: {exc}"

        if not isinstance(data, dict):
            return None, f"intermind-guard {path} returned non-object JSON payload"
        return data, None

    async def healthz(self) -> bool:
        """Return True iff the guard bridge responds 2xx with ``{\"status\": \"ok\"}``."""
        try:
            response = await self._client.get("/healthz")
            if response.status_code < 200 or response.status_code >= 300:
                return False
            data = response.json()
            return isinstance(data, dict) and data.get("status") == "ok"
        except (httpx.HTTPError, ValueError):
            return False

    async def check_shell(
        self,
        command: str,
        *,
        workspace_id: str | None = None,
    ) -> GuardValidationResult:
        """Validate a shell command via ``POST /v1/guard/shell`` (fail-closed)."""
        payload: dict[str, Any] = {"command": command}
        ws = self._resolve_workspace(workspace_id)
        if ws:
            payload["workspace_id"] = ws

        data, err = await self._post_json("/v1/guard/shell", payload)
        if err is not None or data is None:
            msg = err or "intermind-guard shell check failed"
            return GuardValidationResult(allowed=False, reason=msg, error=msg)

        allowed = data.get("allowed")
        if not isinstance(allowed, bool):
            msg = "intermind-guard /v1/guard/shell response missing boolean 'allowed' field"
            return GuardValidationResult(allowed=False, reason=msg, error=msg)

        violations = _parse_violations(data.get("violations"))
        raw_bins = data.get("detected_binaries")
        bins = (
            tuple(str(b) for b in raw_bins if isinstance(b, str))
            if isinstance(raw_bins, list)
            else ()
        )
        reason = str(data.get("reason") or "").strip()
        if not allowed and not reason:
            reason = _format_denial_reason(violations, "blocked by intermind-guard shell policy")

        return GuardValidationResult(
            allowed=allowed,
            reason=reason,
            violations=violations,
            detected_binaries=bins,
        )

    async def check_sql(
        self,
        sql: str,
        *,
        dialect: str = "generic",
        readonly_only: bool = True,
        workspace_id: str | None = None,
    ) -> GuardValidationResult:
        """Validate a SQL query via ``POST /v1/guard/sql`` (fail-closed)."""
        payload: dict[str, Any] = {
            "sql": sql,
            "dialect": dialect,
            "readonly_only": bool(readonly_only),
        }
        ws = self._resolve_workspace(workspace_id)
        if ws:
            payload["workspace_id"] = ws

        data, err = await self._post_json("/v1/guard/sql", payload)
        if err is not None or data is None:
            msg = err or "intermind-guard sql check failed"
            return GuardValidationResult(allowed=False, reason=msg, error=msg)

        allowed = data.get("allowed")
        if not isinstance(allowed, bool):
            msg = "intermind-guard /v1/guard/sql response missing boolean 'allowed' field"
            return GuardValidationResult(allowed=False, reason=msg, error=msg)

        violations = _parse_violations(data.get("violations"))
        reason = str(data.get("reason") or "").strip()
        if not allowed and not reason:
            reason = _format_denial_reason(violations, "blocked by intermind-guard sql policy")

        norm_sql = data.get("normalized_sql")
        limit_enf = data.get("limit_enforced")
        return GuardValidationResult(
            allowed=allowed,
            reason=reason,
            violations=violations,
            normalized_sql=norm_sql if isinstance(norm_sql, str) else None,
            limit_enforced=limit_enf if isinstance(limit_enf, bool) else None,
        )

    async def redact(
        self,
        text: str,
        *,
        workspace_id: str | None = None,
    ) -> GuardRedactResult:
        """Redact secrets via ``POST /v1/guard/redact`` (fail-closed: never returns raw text)."""
        payload: dict[str, Any] = {"text": text}
        ws = self._resolve_workspace(workspace_id)
        if ws:
            payload["workspace_id"] = ws

        data, err = await self._post_json("/v1/guard/redact", payload)
        if err is not None or data is None:
            msg = err or "intermind-guard redact check failed"
            return GuardRedactResult(
                redacted_text="",
                contains_secrets=True,
                failed_closed=True,
                error=msg,
            )

        redacted_text = data.get("redacted_text")
        if not isinstance(redacted_text, str):
            msg = "intermind-guard /v1/guard/redact response missing string 'redacted_text' field"
            return GuardRedactResult(
                redacted_text="",
                contains_secrets=True,
                failed_closed=True,
                error=msg,
            )

        contains_secrets = data.get("contains_secrets")
        if not isinstance(contains_secrets, bool):
            contains_secrets = False

        raw_entries = data.get("entries")
        entries: list[RedactionEntryDTO] = []
        if isinstance(raw_entries, list):
            for item in raw_entries:
                if isinstance(item, dict) and isinstance(item.get("placeholder"), str):
                    entries.append(
                        RedactionEntryDTO(
                            placeholder=item["placeholder"],
                            category=str(item.get("category") or ""),
                        )
                    )

        return GuardRedactResult(
            redacted_text=redacted_text,
            contains_secrets=contains_secrets,
            entries=tuple(entries),
        )

    async def verify_biscuit(
        self,
        token_b64: str,
        *,
        resource_urn: str,
        operation: str,
        workspace_id: str | None = None,
    ) -> GuardBiscuitVerifyResult:
        """Verify an attenuated Biscuit token via ``POST /v1/guard/biscuit/verify`` (fail-closed)."""
        payload: dict[str, Any] = {
            "token_b64": token_b64,
            "workspace_id": self._resolve_workspace(workspace_id),
            "resource_urn": resource_urn,
            "operation": operation,
        }

        data, err = await self._post_json("/v1/guard/biscuit/verify", payload)
        if err is not None or data is None:
            msg = err or "intermind-guard biscuit verification failed"
            return GuardBiscuitVerifyResult(
                valid=False,
                reason=msg,
                error_code=_BISCUIT_INVALID_CODE,
                attenuation_depth=0,
                error=msg,
            )

        valid = data.get("valid")
        if not isinstance(valid, bool):
            msg = "intermind-guard /v1/guard/biscuit/verify response missing boolean 'valid' field"
            return GuardBiscuitVerifyResult(
                valid=False,
                reason=msg,
                error_code=_BISCUIT_INVALID_CODE,
                attenuation_depth=0,
                error=msg,
            )

        raw_depth = data.get("attenuation_depth", 0)
        depth = raw_depth if isinstance(raw_depth, int) and not isinstance(raw_depth, bool) and raw_depth >= 0 else 0
        error_code = str(data.get("error_code") or "")
        if not valid and not error_code:
            error_code = _BISCUIT_INVALID_CODE

        return GuardBiscuitVerifyResult(
            valid=valid,
            reason=str(data.get("reason") or ""),
            error_code=error_code,
            attenuation_depth=depth,
        )
