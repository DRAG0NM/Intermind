"""Native interactive card builders and hardened HMAC verification for ChatOps providers."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import time
from collections import OrderedDict
from typing import Any, Protocol, runtime_checkable
from urllib.parse import urlencode, urlparse

from app.chatops.models import ChatOpsAction, ChatOpsCardDTO, ChatOpsProvider

DEFAULT_MAX_SKEW_SECONDS = 300
DEFAULT_NONCE_CACHE_MAX_SIZE = 10_000
_STRICT_UINT_RE = re.compile(r"^[0-9]{1,18}$")
_SHA256_HEX_RE = re.compile(r"[0-9a-fA-F]{64}")
_MARKDOWN_ESCAPE_RE = re.compile(r"([\\`*_\[\]()#+\-!>|~<])")
_DEFAULT_ALLOWED_CALLBACK_HOSTS: frozenset[str] = frozenset({"intermind.local"})
_CALLBACK_ALLOWLIST_ENV = "INTERMIND_CHATOPS_ALLOWED_CALLBACK_HOSTS"


def _escape_markdown(text: str) -> str:
    """Escape untrusted Markdown control/link characters (M2-06)."""
    cleaned = text.replace("\r", " ").replace("\n", " ")
    return _MARKDOWN_ESCAPE_RE.sub(r"\\\1", cleaned)


def _escape_slack_mrkdwn(text: str) -> str:
    """Escape untrusted Slack mrkdwn special sequences (&, <, >, *, _, ~, `) (M2-06)."""
    cleaned = text.replace("\r", " ").replace("\n", " ")
    cleaned = cleaned.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    for ch in ("*", "_", "~", "`"):
        cleaned = cleaned.replace(ch, f"\\{ch}")
    return cleaned


def _resolve_allowed_callback_hosts(
    explicit_hosts: frozenset[str] | set[str] | None = None,
) -> frozenset[str]:
    if explicit_hosts is not None:
        return frozenset(h.strip().lower() for h in explicit_hosts if h.strip())
    raw_env = os.getenv(_CALLBACK_ALLOWLIST_ENV, "").strip()
    if raw_env:
        parsed = {h.strip().lower() for h in raw_env.split(",") if h.strip()}
        if parsed:
            return frozenset(parsed | _DEFAULT_ALLOWED_CALLBACK_HOSTS)
    return _DEFAULT_ALLOWED_CALLBACK_HOSTS


def validate_dingtalk_callback_url(
    url: str,
    *,
    allowed_hosts: frozenset[str] | set[str] | None = None,
) -> str:
    """Validate DingTalk callbackUrl against strict HTTPS + host allowlist with no query injection."""
    candidate = url.strip()
    if not candidate:
        raise ValueError("DingTalk callbackUrl must not be empty")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in candidate):
        raise ValueError("DingTalk callbackUrl must not contain whitespace or control characters")
    if "\\" in candidate:
        raise ValueError("DingTalk callbackUrl must not contain backslashes")
    parsed = urlparse(candidate)
    if parsed.scheme != "https":
        raise ValueError("DingTalk callbackUrl must use https:// scheme")
    if parsed.username or parsed.password:
        raise ValueError("DingTalk callbackUrl must not include userinfo credentials")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid port in DingTalk callbackUrl") from exc
    if port is not None and port != 443:
        raise ValueError(
            f"DingTalk callbackUrl port '{port}' is not allowed; expected default HTTPS port 443"
        )
    host = (parsed.hostname or "").strip().lower()
    allowed = _resolve_allowed_callback_hosts(allowed_hosts)
    if not host or host not in allowed:
        raise ValueError(
            f"DingTalk callbackUrl host '{host or '<empty>'}' is not in allowed callback hosts"
        )
    if parsed.query or parsed.fragment:
        raise ValueError("DingTalk callbackUrl must not contain pre-populated query or fragment parameters")
    return candidate

_ACTION_SPECS: dict[ChatOpsAction, tuple[str, str, str | None, int]] = {
    # action -> (label, feishu_type, slack_style, wecom_style)
    ChatOpsAction.ACK: ("Acknowledge", "default", None, 2),
    ChatOpsAction.APPROVE_TNR: ("Approve TNR", "primary", "primary", 1),
    ChatOpsAction.REJECT_TNR: ("Reject TNR", "danger", "danger", 3),
    ChatOpsAction.VERIFY_MEMORY: ("Verify Memory", "default", None, 2),
}

_FEISHU_HEADER_TEMPLATES: dict[str, str] = {
    "p0": "red",
    "p1": "orange",
    "p2": "yellow",
    "p3": "blue",
    "info": "grey",
}


class ReplayNonceCache:
    """Bounded TTL cache preventing ChatOps callback replay attacks per (provider, nonce)."""

    def __init__(
        self,
        *,
        ttl_seconds: int = DEFAULT_MAX_SKEW_SECONDS * 2,
        max_size: int = DEFAULT_NONCE_CACHE_MAX_SIZE,
    ) -> None:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        if max_size <= 0:
            raise ValueError("max_size must be positive")
        self._ttl_seconds = ttl_seconds
        self._max_size = max_size
        self._entries: OrderedDict[tuple[str, str], float] = OrderedDict()
        self._monotonic = True
        self._last_exp = -math.inf

    def _evict_expired(self, now: float) -> None:
        if not self._entries:
            self._monotonic = True
            self._last_exp = -math.inf
            return
        if not self._monotonic:
            expired_keys = [key for key, exp in self._entries.items() if exp <= now]
            for key in expired_keys:
                self._entries.pop(key, None)
            prev_exp = -math.inf
            is_sorted = True
            for exp in self._entries.values():
                if exp < prev_exp:
                    is_sorted = False
                    break
                prev_exp = exp
            if is_sorted:
                self._monotonic = True
                self._last_exp = prev_exp
            return
        while self._entries:
            oldest_key, oldest_exp = next(iter(self._entries.items()))
            if oldest_exp > now:
                break
            self._entries.pop(oldest_key, None)
        if not self._entries:
            self._last_exp = -math.inf

    def check_and_record(
        self,
        provider: str,
        nonce: str,
        *,
        now: float | None = None,
    ) -> bool:
        """Return True and record the nonce if unseen; False if empty or already replayed."""
        if not isinstance(provider, str) or not isinstance(nonce, str):
            return False
        clean_provider = provider.strip().lower()
        clean_nonce = nonce.strip()
        if not clean_nonce:
            return False
        current = time.time() if now is None else now
        if isinstance(current, bool) or not math.isfinite(current):
            return False
        self._evict_expired(current)
        cache_key = (clean_provider, clean_nonce)
        if cache_key in self._entries:
            return False
        while len(self._entries) >= self._max_size:
            self._entries.popitem(last=False)
        if not self._entries:
            self._monotonic = True
            self._last_exp = -math.inf
        exp = current + self._ttl_seconds
        if self._entries and exp < self._last_exp:
            self._monotonic = False
        else:
            self._last_exp = exp
        self._entries[cache_key] = exp
        return True


def _parse_strict_unix_timestamp(raw_timestamp: str) -> int | None:
    """Strictly parse a base-10 integer Unix timestamp (rejecting nan/inf/floats/scientific)."""
    candidate = raw_timestamp.strip()
    if not _STRICT_UINT_RE.fullmatch(candidate):
        return None
    try:
        return int(candidate, 10)
    except ValueError:
        return None


def compute_callback_hmac(
    secret: str,
    timestamp: str,
    body_bytes: bytes,
    *,
    provider: str = "",
    route: str = "",
    nonce: str = "",
) -> str:
    """Compute hex HMAC-SHA256 bound to provider, route, timestamp, nonce, and sha256(body)."""
    body_sha256 = hashlib.sha256(body_bytes).hexdigest()
    canonical = (
        f"{provider.strip().lower()}|{route.strip()}|{timestamp.strip()}|"
        f"{nonce.strip()}|{body_sha256}"
    ).encode("utf-8")
    return hmac.new(
        secret.encode("utf-8"),
        canonical,
        hashlib.sha256,
    ).hexdigest()


def verify_callback_hmac(
    secret: str,
    timestamp: str,
    body_bytes: bytes,
    signature: str,
    *,
    provider: str = "",
    route: str = "",
    nonce: str = "",
    nonce_cache: ReplayNonceCache | None = None,
    require_nonce: bool = False,
    max_skew_seconds: int = DEFAULT_MAX_SKEW_SECONDS,
    now: float | None = None,
) -> bool:
    """Verify constant-time HMAC-SHA256 callback signature with strict replay protection."""
    if not isinstance(secret, str) or not secret.strip():
        return False
    if not isinstance(timestamp, str) or not timestamp or not isinstance(signature, str) or not signature:
        return False
    if not isinstance(nonce, str) or not isinstance(provider, str) or not isinstance(route, str):
        return False
    if not isinstance(body_bytes, (bytes, bytearray, memoryview)):
        return False
    if (
        isinstance(max_skew_seconds, bool)
        or not isinstance(max_skew_seconds, (int, float))
        or not math.isfinite(max_skew_seconds)
        or max_skew_seconds < 0
    ):
        return False

    ts_value = _parse_strict_unix_timestamp(timestamp)
    if ts_value is None:
        return False

    clean_nonce = nonce.strip()
    if (require_nonce or nonce_cache is not None) and not clean_nonce:
        return False

    current_ts = time.time() if now is None else now
    if isinstance(current_ts, bool) or not isinstance(current_ts, (int, float)) or not math.isfinite(current_ts):
        return False
    if abs(current_ts - ts_value) > max_skew_seconds:
        return False

    candidate = signature.strip()
    if candidate.lower().startswith("sha256="):
        candidate = candidate[7:]
    if not _SHA256_HEX_RE.fullmatch(candidate):
        return False

    expected = compute_callback_hmac(
        secret,
        timestamp.strip(),
        body_bytes,
        provider=provider,
        route=route,
        nonce=clean_nonce,
    )
    if not hmac.compare_digest(expected, candidate.lower()):
        return False

    if nonce_cache is not None:
        if not nonce_cache.check_and_record(provider, clean_nonce, now=current_ts):
            return False

    return True


def _format_card_header(card: ChatOpsCardDTO) -> str:
    return f"[{card.severity.upper()}] {card.title}"


def _format_provenance(card: ChatOpsCardDTO) -> str:
    if not card.dual_provenance_refs:
        return "none"
    return ", ".join(card.dual_provenance_refs)


def _format_tnr_summary(card: ChatOpsCardDTO) -> str:
    if card.tnr_contract_summary:
        return card.tnr_contract_summary
    target = card.target_version or "pending"
    return f"{card.capability} -> {target}"


def _build_action_payload(card: ChatOpsCardDTO, action: ChatOpsAction) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "incidentId": card.incident_id,
        "action": action.value,
        "capability": card.capability,
    }
    if card.txn_id:
        payload["txnId"] = card.txn_id
    if card.target_version:
        payload["targetVersion"] = card.target_version
    if card.idempotency_key:
        payload["idempotencyKey"] = card.idempotency_key
    return payload


def _build_markdown_body(card: ChatOpsCardDTO) -> str:
    lines = [
        f"**Incident:** `{_escape_markdown(card.incident_id)}` | **Severity:** `{card.severity.upper()}` | **Status:** `{_escape_markdown(card.status)}`",
        f"**Causal Summary:** {_escape_markdown(card.causal_summary)}",
        f"**Dual Provenance:** {_escape_markdown(_format_provenance(card))}",
        f"**TNR Contract:** {_escape_markdown(_format_tnr_summary(card))}",
    ]
    if card.confirmation_note:
        lines.append(f"**Confirmation:** {_escape_markdown(card.confirmation_note)}")
    return "\n".join(lines)


@runtime_checkable
class ChatOpsCardAdapter(Protocol):
    """Port for rendering provider-native interactive ChatOps approval cards."""

    provider: ChatOpsProvider

    def build_card(self, card: ChatOpsCardDTO) -> dict[str, Any]:
        """Build a native interactive card JSON payload for this provider."""
        ...


class FeishuCardAdapter:
    """Feishu interactive card JSON v2 builder with callback action buttons."""

    provider: ChatOpsProvider = ChatOpsProvider.FEISHU

    def build_card(self, card: ChatOpsCardDTO) -> dict[str, Any]:
        elements: list[dict[str, Any]] = [
            {
                "tag": "markdown",
                "content": _build_markdown_body(card),
            }
        ]
        if card.actions:
            buttons: list[dict[str, Any]] = []
            for action in card.actions:
                label, feishu_type, _, _ = _ACTION_SPECS[action]
                action_payload = _build_action_payload(card, action)
                buttons.append(
                    {
                        "tag": "button",
                        "type": feishu_type,
                        "text": {"tag": "plain_text", "content": label},
                        "value": action_payload,
                        "behaviors": [
                            {
                                "type": "callback",
                                "value": action_payload,
                            }
                        ],
                    }
                )
            elements.append(
                {
                    "tag": "column_set",
                    "flex_mode": "none",
                    "columns": [
                        {
                            "tag": "column",
                            "width": "auto",
                            "elements": [button],
                        }
                        for button in buttons
                    ],
                }
            )

        return {
            "msg_type": "interactive",
            "card": {
                "schema": "2.0",
                "header": {
                    "template": _FEISHU_HEADER_TEMPLATES.get(card.severity, "blue"),
                    "title": {
                        "tag": "plain_text",
                        "content": _format_card_header(card),
                    },
                },
                "body": {
                    "elements": elements,
                },
            },
        }


class WeComCardAdapter:
    """WeCom template_card (button_interaction) builder."""

    provider: ChatOpsProvider = ChatOpsProvider.WECOM

    def build_card(self, card: ChatOpsCardDTO) -> dict[str, Any]:
        horizontal_content: list[dict[str, str]] = [
            {"keyname": "Incident", "value": card.incident_id},
            {"keyname": "Status", "value": card.status},
            {"keyname": "Provenance", "value": _format_provenance(card)},
            {"keyname": "TNR Contract", "value": _format_tnr_summary(card)},
        ]
        if card.confirmation_note:
            horizontal_content.append(
                {"keyname": "Confirmation", "value": card.confirmation_note}
            )

        button_list: list[dict[str, Any]] = []
        for action in card.actions:
            label, _, _, wecom_style = _ACTION_SPECS[action]
            button_list.append(
                {
                    "text": label,
                    "style": wecom_style,
                    "key": action.value,
                }
            )

        return {
            "msgtype": "template_card",
            "template_card": {
                "card_type": "button_interaction",
                "source": {"desc": "Intermind", "desc_color": 1},
                "main_title": {
                    "title": _format_card_header(card),
                    "desc": f"Incident {card.incident_id} ({card.status})",
                },
                "sub_title_text": card.causal_summary,
                "horizontal_content_list": horizontal_content,
                "task_id": card.txn_id or card.incident_id,
                "button_list": button_list,
            },
        }


class DingTalkCardAdapter:
    """DingTalk multi-button actionCard builder."""

    provider: ChatOpsProvider = ChatOpsProvider.DINGTALK

    def __init__(self, *, allowed_callback_hosts: frozenset[str] | set[str] | None = None) -> None:
        self._allowed_callback_hosts = allowed_callback_hosts

    def build_card(self, card: ChatOpsCardDTO) -> dict[str, Any]:
        raw_url = (
            card.callback_url
            or "https://intermind.local/api/v1/chatops/dingtalk/callback"
        )
        base_url = validate_dingtalk_callback_url(
            raw_url,
            allowed_hosts=self._allowed_callback_hosts,
        )
        btns: list[dict[str, str]] = []
        for action in card.actions:
            label, _, _, _ = _ACTION_SPECS[action]
            query = urlencode(_build_action_payload(card, action))
            btns.append(
                {
                    "title": label,
                    "actionURL": f"{base_url}?{query}",
                }
            )

        escaped_header = _escape_markdown(_format_card_header(card))
        return {
            "msgtype": "actionCard",
            "actionCard": {
                "title": _format_card_header(card),
                "text": f"### {escaped_header}\n\n{_build_markdown_body(card)}",
                "btnOrientation": "1",
                "btns": btns,
            },
        }


class SlackCardAdapter:
    """Slack Block Kit interactive message builder with actions buttons."""

    provider: ChatOpsProvider = ChatOpsProvider.SLACK

    def build_card(self, card: ChatOpsCardDTO) -> dict[str, Any]:
        blocks: list[dict[str, Any]] = [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": _format_card_header(card),
                },
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Incident:*\n`{_escape_slack_mrkdwn(card.incident_id)}`"},
                    {"type": "mrkdwn", "text": f"*Status:*\n`{_escape_slack_mrkdwn(card.status)}`"},
                    {"type": "mrkdwn", "text": f"*Severity:*\n`{card.severity.upper()}`"},
                    {"type": "mrkdwn", "text": f"*Capability:*\n`{_escape_slack_mrkdwn(card.capability)}`"},
                ],
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Causal Summary*\n{_escape_slack_mrkdwn(card.causal_summary)}",
                },
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        f"*Dual Provenance:* {_escape_slack_mrkdwn(_format_provenance(card))}\n"
                        f"*TNR Contract:* {_escape_slack_mrkdwn(_format_tnr_summary(card))}"
                    ),
                },
            },
        ]
        if card.confirmation_note:
            blocks.append(
                {
                    "type": "context",
                    "elements": [
                        {
                            "type": "mrkdwn",
                            "text": f":white_check_mark: {_escape_slack_mrkdwn(card.confirmation_note)}",
                        }
                    ],
                }
            )
        if card.actions:
            elements: list[dict[str, Any]] = []
            for action in card.actions:
                label, _, slack_style, _ = _ACTION_SPECS[action]
                btn: dict[str, Any] = {
                    "type": "button",
                    "text": {"type": "plain_text", "text": label},
                    "action_id": f"intermind_{action.value}",
                    "value": json.dumps(_build_action_payload(card, action), separators=(",", ":")),
                }
                if slack_style is not None:
                    btn["style"] = slack_style
                elements.append(btn)
            blocks.append(
                {
                    "type": "actions",
                    "block_id": f"intermind_{card.incident_id}",
                    "elements": elements,
                }
            )

        return {
            "text": _format_card_header(card),
            "blocks": blocks,
        }


class ChatOpsAdapterRegistry:
    """Registry of native interactive card adapters for all supported providers."""

    def __init__(self) -> None:
        self._adapters: dict[ChatOpsProvider, ChatOpsCardAdapter] = {
            ChatOpsProvider.FEISHU: FeishuCardAdapter(),
            ChatOpsProvider.WECOM: WeComCardAdapter(),
            ChatOpsProvider.DINGTALK: DingTalkCardAdapter(),
            ChatOpsProvider.SLACK: SlackCardAdapter(),
        }

    def providers(self) -> tuple[ChatOpsProvider, ...]:
        """Return all registered ChatOps providers."""
        return tuple(self._adapters.keys())

    def get(self, provider: ChatOpsProvider | str) -> ChatOpsCardAdapter:
        """Resolve a registered adapter by enum value or provider string."""
        resolved = (
            provider
            if isinstance(provider, ChatOpsProvider)
            else ChatOpsProvider(provider.strip().lower())
        )
        return self._adapters[resolved]

    def build_card(
        self,
        provider: ChatOpsProvider | str,
        card: ChatOpsCardDTO,
    ) -> dict[str, Any]:
        """Render a provider-native interactive card JSON payload."""
        return self.get(provider).build_card(card)
