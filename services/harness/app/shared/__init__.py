"""Shared kernel utilities for Intermind v2.2 harness."""

from app.shared.config import HarnessSettings, load_settings
from app.shared.db import (
    DEFAULT_HNSW_MAX_SCAN_TUPLES,
    build_rls_transaction_statements,
    build_vector_search_sql,
)
from app.shared.types import (
    CausalEdge,
    ErrorCode,
    EvidenceRef,
    MemTXZone,
    TaintedValue,
    TaintLevel,
)

__all__ = [
    "CausalEdge",
    "DEFAULT_HNSW_MAX_SCAN_TUPLES",
    "ErrorCode",
    "EvidenceRef",
    "HarnessSettings",
    "MemTXZone",
    "TaintLevel",
    "TaintedValue",
    "build_rls_transaction_statements",
    "build_vector_search_sql",
    "load_settings",
]
