"""Environment-driven configuration for Intermind v2.2 harness."""

from __future__ import annotations

import os
from dataclasses import dataclass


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
    chatops_webhook_secret: str = "intermind-dev-chatops-secret"


def load_settings() -> HarnessSettings:
    """Load harness settings from environment variables with safe local defaults."""
    return HarnessSettings(
        database_url=os.getenv(
            "INTERMIND_HARNESS_DATABASE_URL",
            "postgresql://harness_role:change_me_harness@localhost:5432/intermind",
        ),
        nats_url=os.getenv("INTERMIND_NATS_URL", "nats://localhost:4222"),
        guard_addr=os.getenv("INTERMIND_GUARD_ADDR", "tcp://127.0.0.1:50051"),
        default_workspace_id=os.getenv(
            "INTERMIND_DEFAULT_WORKSPACE_ID",
            "01944000-0000-7000-8000-000000000001",
        ),
        offline_vcr_demo=os.getenv("INTERMIND_OFFLINE_VCR_DEMO", "true").lower()
        in {"1", "true", "yes"},
        llm_budget_usd=float(os.getenv("INTERMIND_LLM_BUDGET_USD", "2.0")),
        hnsw_max_scan_tuples=int(os.getenv("INTERMIND_HNSW_MAX_SCAN_TUPLES", "20000")),
        chatops_webhook_secret=os.getenv(
            "INTERMIND_CHATOPS_WEBHOOK_SECRET",
            "intermind-dev-chatops-secret",
        ),
    )
