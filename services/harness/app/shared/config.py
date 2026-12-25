"""Environment-driven configuration for Intermind v2.2 harness."""

from __future__ import annotations

import os
from dataclasses import dataclass

DEFAULT_MAX_REQUEST_BODY_BYTES = 1_048_576  # 1 MiB
DEFAULT_DATABASE_URL = "postgresql://harness_role:change_me_harness@localhost:5432/intermind"
DEFAULT_NATS_URL = "nats://localhost:4222"
DEFAULT_LLM_BASE_URL = "https://api.openai.com/v1"
DEFAULT_LLM_MODEL = "gpt-4o-mini"
DEFAULT_LLM_TIMEOUT_SEC = 30.0
DEFAULT_LLM_MAX_RETRIES = 2
DEFAULT_TNR_TIMEOUT_MS = 15000

_TRUTHY = frozenset({"1", "true", "yes"})
_PRODUCTION_ENV_VALUES = frozenset({"production", "prod"})


def is_production_env(raw: str | None = None) -> bool:
    """Return True when ``raw`` (or ``INTERMIND_ENV``) indicates production mode."""
    value = os.getenv("INTERMIND_ENV", "") if raw is None else raw
    return value.strip().lower() in _PRODUCTION_ENV_VALUES


@dataclass(frozen=True, slots=True)
class HarnessSettings:
    """Immutable runtime settings loaded from environment variables."""

    database_url: str
    nats_url: str
    guard_addr: str
    default_workspace_id: str
    offline_vcr_demo: bool
    llm_budget_usd: float
    hnsw_max_scan_tuples: int = 20000
    chatops_webhook_secret: str = ""
    auth_secret: str = ""
    hitl_approval_secret: str = ""
    eval_signing_secret: str = ""
    metrics_token: str = ""
    event_signing_secret: str = ""
    event_signing_strict: bool = False
    nats_token: str = ""
    nats_user: str = ""
    nats_password: str = ""
    nats_tls_enabled: bool = False
    disable_monty_warmup: bool = False
    max_request_body_bytes: int = DEFAULT_MAX_REQUEST_BODY_BYTES
    database_url_configured: bool = False
    nats_url_configured: bool = False
    llm_base_url: str = DEFAULT_LLM_BASE_URL
    llm_api_key: str = ""
    llm_model: str = DEFAULT_LLM_MODEL
    llm_timeout_sec: float = DEFAULT_LLM_TIMEOUT_SEC
    llm_max_retries: int = DEFAULT_LLM_MAX_RETRIES
    control_plane_url: str = ""
    control_plane_token: str = ""
    prometheus_url: str = ""
    tnr_timeout_ms: int = DEFAULT_TNR_TIMEOUT_MS


def _parse_positive_int_env(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        parsed = int(raw)
        return parsed if parsed > 0 else default
    except ValueError:
        return default


def load_settings() -> HarnessSettings:
    """Load harness settings from environment variables with fail-closed secret defaults."""
    raw_db_url = (
        os.getenv("DATABASE_URL")
        or os.getenv("INTERMIND_HARNESS_DATABASE_URL")
        or ""
    ).strip()
    disable_pg = os.getenv("INTERMIND_DISABLE_PG", "").strip().lower() in _TRUTHY

    raw_nats_url = (
        os.getenv("NATS_URL")
        or os.getenv("INTERMIND_NATS_URL")
        or ""
    ).strip()
    disable_nats = os.getenv("INTERMIND_DISABLE_NATS", "").strip().lower() in _TRUTHY

    raw_llm_base = os.getenv("INTERMIND_LLM_BASE_URL", DEFAULT_LLM_BASE_URL).strip()
    raw_llm_model = os.getenv("INTERMIND_LLM_MODEL", DEFAULT_LLM_MODEL).strip()

    return HarnessSettings(
        database_url=raw_db_url or DEFAULT_DATABASE_URL,
        nats_url=raw_nats_url or DEFAULT_NATS_URL,
        guard_addr=os.getenv("INTERMIND_GUARD_ADDR", "tcp://127.0.0.1:50051"),
        default_workspace_id=os.getenv(
            "INTERMIND_DEFAULT_WORKSPACE_ID",
            "01944000-0000-7000-8000-000000000001",
        ),
        offline_vcr_demo=os.getenv("INTERMIND_OFFLINE_VCR_DEMO", "true").lower()
        in _TRUTHY,
        llm_budget_usd=float(os.getenv("INTERMIND_LLM_BUDGET_USD", "2.0")),
        hnsw_max_scan_tuples=int(os.getenv("INTERMIND_HNSW_MAX_SCAN_TUPLES", "20000")),
        # Fail-closed: empty by default; webhook verification rejects requests when unset.
        chatops_webhook_secret=os.getenv("INTERMIND_CHATOPS_WEBHOOK_SECRET", "").strip(),
        auth_secret=os.getenv("INTERMIND_AUTH_SECRET", "").strip(),
        hitl_approval_secret=(
            os.getenv("INTERMIND_APPROVAL_HMAC_SECRET", "").strip()
            or os.getenv("INTERMIND_HITL_APPROVAL_SECRET", "").strip()
        ),
        eval_signing_secret=(
            os.getenv("INTERMIND_HARNESS_CARD_HMAC_SECRET", "").strip()
            or os.getenv("INTERMIND_EVAL_SIGNING_SECRET", "").strip()
        ),
        metrics_token=os.getenv("INTERMIND_METRICS_TOKEN", "").strip(),
        event_signing_secret=os.getenv("INTERMIND_EVENT_SIGNING_SECRET", "").strip(),
        event_signing_strict=os.getenv("INTERMIND_EVENT_SIGNING_STRICT", "").strip().lower()
        in _TRUTHY,
        nats_token=os.getenv("NATS_TOKEN", "").strip(),
        nats_user=os.getenv("NATS_USER", "").strip(),
        nats_password=os.getenv("NATS_PASSWORD", "").strip(),
        nats_tls_enabled=os.getenv("NATS_TLS_ENABLED", "").strip().lower() in _TRUTHY,
        disable_monty_warmup=os.getenv("INTERMIND_DISABLE_MONTY_WARMUP", "").strip().lower()
        in _TRUTHY,
        max_request_body_bytes=int(
            os.getenv("INTERMIND_MAX_REQUEST_BODY_BYTES", str(DEFAULT_MAX_REQUEST_BODY_BYTES))
        ),
        database_url_configured=bool(raw_db_url) and not disable_pg,
        nats_url_configured=bool(raw_nats_url) and not disable_nats,
        llm_base_url=raw_llm_base or DEFAULT_LLM_BASE_URL,
        llm_api_key=os.getenv("INTERMIND_LLM_API_KEY", "").strip(),
        llm_model=raw_llm_model or DEFAULT_LLM_MODEL,
        llm_timeout_sec=float(
            os.getenv("INTERMIND_LLM_TIMEOUT_SEC", str(DEFAULT_LLM_TIMEOUT_SEC))
        ),
        llm_max_retries=max(
            0,
            int(os.getenv("INTERMIND_LLM_MAX_RETRIES", str(DEFAULT_LLM_MAX_RETRIES))),
        ),
        control_plane_url=os.getenv("INTERMIND_CONTROL_PLANE_URL", "").strip().rstrip("/"),
        control_plane_token=os.getenv("INTERMIND_CONTROL_PLANE_TOKEN", "").strip(),
        prometheus_url=os.getenv("INTERMIND_PROMETHEUS_URL", "").strip().rstrip("/"),
        tnr_timeout_ms=_parse_positive_int_env("INTERMIND_TNR_TIMEOUT_MS", DEFAULT_TNR_TIMEOUT_MS),
    )
