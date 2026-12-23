"""Public facade for app.incident (enforced by tach.toml [[interfaces]])."""

from app.incident.circuit_breaker import (
    BudgetLevel,
    CircuitBreakerDecision,
    CircuitBreakerPolicy,
    CostCircuitBreaker,
    ExecutionMode,
    ZeroLLMReport,
    ZeroLLMReportBuilder,
)
from app.incident.consumer import TelemetryAlertConsumer
from app.incident.fingerprinter import (
    FingerprintResult,
    ThreeLayerFingerprinter,
    compute_l1_exact_key,
    cosine_similarity,
    embed_text_vector,
    normalize_template_l2,
)
from app.incident.models import IncidentDTO, PrefetchSnapshotDTO
from app.incident.pg_repo import PgIncidentRepository
from app.incident.prefetch import PrefetchResult, SpeculativePrefetcher
from app.incident.service import IncidentService

__all__ = [
    "BudgetLevel",
    "CircuitBreakerDecision",
    "CircuitBreakerPolicy",
    "CostCircuitBreaker",
    "ExecutionMode",
    "FingerprintResult",
    "IncidentDTO",
    "IncidentService",
    "PgIncidentRepository",
    "PrefetchResult",
    "PrefetchSnapshotDTO",
    "SpeculativePrefetcher",
    "TelemetryAlertConsumer",
    "ThreeLayerFingerprinter",
    "ZeroLLMReport",
    "ZeroLLMReportBuilder",
    "compute_l1_exact_key",
    "cosine_similarity",
    "embed_text_vector",
    "normalize_template_l2",
]
