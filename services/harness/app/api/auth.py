"""HMAC-SHA256 bearer-token authentication and ASGI body-size limiting (H-01, H-18)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import re
import time
from collections.abc import Awaitable, Callable, Sequence
from typing import Any
from uuid import UUID

from fastapi import HTTPException, Request
from pydantic import BaseModel, ConfigDict

from app.shared.config import is_production_env
from app.shared.types import ErrorCode

ASGIApp = Callable[[dict[str, Any], Callable[[], Awaitable[dict[str, Any]]], Callable[[dict[str, Any]], Awaitable[None]]], Awaitable[None]]

DEFAULT_MAX_BODY_BYTES = 1_048_576  # 1 MiB
DEFAULT_MAX_BODY_CHUNKS = 2048
ADMIN_ROLES: frozenset[str] = frozenset({"admin"})
OPERATOR_ROLES: frozenset[str] = frozenset({"operator", "admin", "sre"})
READER_ROLES: frozenset[str] = frozenset({"viewer", "demo_reader", "operator", "admin", "sre"})


class AuthPrincipal(BaseModel):
    """Verified caller identity derived strictly from a signed bearer token."""

    model_config = ConfigDict(frozen=True)

    workspace_id: str
    actor_id: str
    roles: tuple[str, ...]
    exp: int
    is_demo: bool = False

    def has_any_role(self, allowed: frozenset[str] | set[str] | Sequence[str]) -> bool:
        allowed_set = set(allowed)
        return any(role in allowed_set for role in self.roles)


_B64URL_RE = re.compile(r"[A-Za-z0-9_-]+")


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    """Strictly decode canonical unpadded RFC 4648 base64url (matches Go RawURLEncoding.Strict)."""
    if not isinstance(encoded, str) or not encoded:
        raise ValueError("empty base64url input")
    if not _B64URL_RE.fullmatch(encoded):
        raise ValueError("invalid base64url character")
    if len(encoded) % 4 == 1:
        raise ValueError("invalid base64url length")
    padding = "=" * (-len(encoded) % 4)
    decoded = base64.urlsafe_b64decode((encoded + padding).encode("ascii"))
    if _b64url_encode(decoded) != encoded:
        raise ValueError("non-canonical base64url trailing bits")
    return decoded


def mint_auth_token(
    *,
    secret: str,
    workspace_id: str | UUID,
    actor_id: str,
    roles: Sequence[str] = ("viewer",),
    ttl_seconds: int = 3600,
    now: float | None = None,
) -> str:
    """Mint an HMAC-SHA256 signed bearer token encoding workspace/actor/roles/exp."""
    if not secret:
        raise ValueError("auth secret must not be empty")
    ws_str = str(UUID(str(workspace_id).strip()))
    actor = actor_id.strip()
    if not actor:
        raise ValueError("actor_id must not be empty")
    normalized_roles = [r.strip().lower() for r in roles if r.strip()]
    if not normalized_roles:
        raise ValueError("roles must contain at least one role")
    if ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be positive")

    current = time.time() if now is None else now
    exp = int(current) + int(ttl_seconds)
    payload = {
        "workspace_id": ws_str,
        "actor_id": actor,
        "roles": normalized_roles,
        "exp": exp,
    }
    payload_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    payload_b64 = _b64url_encode(payload_bytes)
    sig = hmac.new(
        secret.encode("utf-8"),
        payload_b64.encode("ascii"),
        hashlib.sha256,
    ).digest()
    return f"{payload_b64}.{_b64url_encode(sig)}"


def verify_auth_token(
    token: str,
    *,
    secret: str,
    now: float | None = None,
) -> AuthPrincipal | None:
    """Verify an HMAC-SHA256 signed bearer token and return the AuthPrincipal."""
    if not secret or not token or token != token.strip():
        return None
    parts = token.split(".")
    if len(parts) != 2:
        return None
    payload_b64, sig_b64 = parts
    if not payload_b64 or not sig_b64:
        return None

    try:
        payload_bytes = _b64url_decode(payload_b64)
        candidate_sig = _b64url_decode(sig_b64)
    except Exception:
        return None

    expected_sig = hmac.new(
        secret.encode("utf-8"),
        payload_b64.encode("ascii"),
        hashlib.sha256,
    ).digest()
    if not hmac.compare_digest(expected_sig, candidate_sig):
        return None

    try:
        data = json.loads(payload_bytes.decode("utf-8"))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None

    raw_exp = data.get("exp")
    if isinstance(raw_exp, bool) or not isinstance(raw_exp, int):
        return None
    current = time.time() if now is None else now
    if not math.isfinite(current) or raw_exp <= int(current):
        return None

    raw_ws = data.get("workspace_id")
    raw_actor = data.get("actor_id")
    raw_roles = data.get("roles")
    if not isinstance(raw_ws, str) or not isinstance(raw_actor, str):
        return None
    if not isinstance(raw_roles, list) or not raw_roles:
        return None
    try:
        ws_str = str(UUID(raw_ws.strip()))
    except ValueError:
        return None
    actor = raw_actor.strip()
    if not actor:
        return None
    roles: list[str] = []
    for item in raw_roles:
        if not isinstance(item, str) or not item.strip():
            return None
        roles.append(item.strip().lower())

    return AuthPrincipal(
        workspace_id=ws_str,
        actor_id=actor,
        roles=tuple(roles),
        exp=raw_exp,
        is_demo=False,
    )


def extract_bearer_token(request: Request) -> str | None:
    """Extract token from ``Authorization: Bearer <token>`` header."""
    header = request.headers.get("authorization", "")
    if not header:
        return None
    parts = header.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    return token or None


def authenticate_request(
    request: Request,
    *,
    allowed_roles: frozenset[str] = READER_ROLES,
    allow_demo_readonly: bool = False,
) -> AuthPrincipal:
    """Authenticate an incoming FastAPI request and authorize against ``allowed_roles``.

    Write endpoints MUST leave ``allow_demo_readonly=False`` so mutations always
    require a signed bearer token with operator/admin privileges.
    """
    auth_secret: str = getattr(request.app.state, "auth_secret", "")
    offline_vcr_demo: bool = bool(getattr(request.app.state, "offline_vcr_demo", False))
    default_workspace_id: str = getattr(request.app.state, "default_workspace_id", "")

    token = extract_bearer_token(request)
    if token is not None:
        principal = verify_auth_token(token, secret=auth_secret)
        if principal is None:
            raise HTTPException(
                status_code=401,
                detail={
                    "code": ErrorCode.AUTH_BISCUIT_INVALID.value,
                    "message": "Invalid or expired bearer token",
                },
            )
        if not principal.has_any_role(allowed_roles):
            raise HTTPException(
                status_code=403,
                detail={
                    "code": ErrorCode.AUTH_BISCUIT_INVALID.value,
                    "message": "Insufficient role permissions for this endpoint",
                },
            )
        return principal

    if allow_demo_readonly and offline_vcr_demo and default_workspace_id and not is_production_env():
        demo_principal = AuthPrincipal(
            workspace_id=str(UUID(default_workspace_id)),
            actor_id="demo-readonly",
            roles=("demo_reader",),
            exp=int(time.time()) + 300,
            is_demo=True,
        )
        if demo_principal.has_any_role(allowed_roles):
            return demo_principal

    raise HTTPException(
        status_code=401,
        detail={
            "code": ErrorCode.AUTH_WORKSPACE_REQUIRED.value,
            "message": "Authentication required: provide Authorization: Bearer <token>",
        },
    )


def enforce_workspace_match(principal: AuthPrincipal, requested_workspace_id: str | None) -> str:
    """Derive workspace strictly from ``principal``; reject mismatched overrides."""
    if requested_workspace_id is None or not requested_workspace_id.strip():
        return principal.workspace_id
    try:
        requested = str(UUID(requested_workspace_id.strip()))
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail={
                "code": ErrorCode.AUTH_WORKSPACE_REQUIRED.value,
                "message": f"Invalid workspace_id: {exc}",
            },
        ) from exc
    if requested != principal.workspace_id:
        raise HTTPException(
            status_code=403,
            detail={
                "code": ErrorCode.AUTH_BISCUIT_INVALID.value,
                "message": "Cross-workspace access denied",
            },
        )
    return principal.workspace_id


class _BodyTooLargeError(Exception):
    pass


class BodySizeLimitMiddleware:
    """Pure ASGI middleware enforcing a strict request body byte cap (default 1 MiB)."""

    def __init__(
        self,
        app: ASGIApp,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
        max_chunks: int = DEFAULT_MAX_BODY_CHUNKS,
    ) -> None:
        self._app = app
        self._max_body_bytes = int(max_body_bytes)
        self._max_chunks = max(1, int(max_chunks))

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http":
            await self._app(scope, receive, send)
            return

        content_length_values: list[bytes] = []
        for key, value in scope.get("headers") or ():
            if key.lower() == b"content-length":
                content_length_values.append(value)

        if len(content_length_values) > 1:
            await self._send_error(
                send,
                400,
                "duplicate_content_length",
                "Duplicate Content-Length header",
            )
            return

        if len(content_length_values) == 1:
            try:
                content_length_str = content_length_values[0].decode("ascii")
            except UnicodeDecodeError:
                await self._send_error(
                    send,
                    400,
                    "invalid_content_length",
                    "Invalid Content-Length header",
                )
                return
            if (
                not content_length_str
                or not content_length_str.isascii()
                or not content_length_str.isdigit()
            ):
                await self._send_error(
                    send,
                    400,
                    "invalid_content_length",
                    "Invalid Content-Length header",
                )
                return
            content_length = int(content_length_str)
            if content_length > self._max_body_bytes:
                await self._send_error(
                    send,
                    413,
                    "payload_too_large",
                    f"Request body exceeds {self._max_body_bytes} byte limit",
                )
                return

        received_total = 0
        chunk_count = 0
        chunks: list[dict[str, Any]] = []
        more_body = True
        while more_body:
            message = await receive()
            if message.get("type") == "http.disconnect":
                return
            chunk_count += 1
            if chunk_count > self._max_chunks:
                await self._send_error(
                    send,
                    400,
                    "too_many_body_chunks",
                    "Request body exceeded maximum chunk count",
                )
                return
            body = message.get("body", b"")
            if len(body) > self._max_body_bytes or received_total + len(body) > self._max_body_bytes:
                await self._send_error(
                    send,
                    413,
                    "payload_too_large",
                    f"Request body exceeds {self._max_body_bytes} byte limit",
                )
                return
            received_total += len(body)
            chunks.append(message)
            more_body = bool(message.get("more_body", False))

        chunk_iter = iter(chunks)

        async def _replay_receive() -> dict[str, Any]:
            try:
                return next(chunk_iter)
            except StopIteration:
                return await receive()

        await self._app(scope, _replay_receive, send)

    @staticmethod
    async def _send_error(
        send: Callable[[dict[str, Any]], Awaitable[None]],
        status_code: int,
        error_key: str,
        message: str,
    ) -> None:
        payload = json.dumps({"detail": {"error": error_key, "message": message}}).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": status_code,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(payload)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": payload})
