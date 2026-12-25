"""Pure-Python thread/async-safe Prometheus text exposition metrics registry.

Zero external dependencies. Emits valid Prometheus 0.0.4 exposition format
(``text/plain; version=0.0.4; charset=utf-8``).

Lives in ``app.shared`` (utility module in ``tach.toml``) so every bounded context
(``app.api``, ``app.investigation``, ``app.memory``) can record metrics without
introducing circular dependencies.
"""

from __future__ import annotations

import math
import re
import threading
from collections import defaultdict
from collections.abc import Sequence

PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"

ALLOWED_HTTP_METHODS: frozenset[str] = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
)

MAX_HTTP_REQUEST_SERIES = 2048
HTTP_OVERFLOW_SERIES_KEY: tuple[str, str, str] = ("OTHER", "__overflow__", "__overflow__")
MAX_AUX_METRIC_SERIES = 64
MAX_LABEL_VALUE_LENGTH = 128
OVERFLOW_LABEL_VALUE = "__overflow__"
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


def _normalize_label_value(
    value: str | None,
    *,
    fallback: str = "unknown",
    max_len: int = MAX_LABEL_VALUE_LENGTH,
) -> str:
    """Strip control characters, trim whitespace, and cap label length (M4-11)."""
    if not isinstance(value, str):
        return fallback
    cleaned = _CONTROL_CHAR_RE.sub("", value).strip()
    if not cleaned:
        return fallback
    return cleaned[:max_len]


def normalize_http_method(method: str | None) -> str:
    """Normalize HTTP method label to a bounded allowlist (M2-03)."""
    candidate = (method or "").strip().upper()
    return candidate if candidate in ALLOWED_HTTP_METHODS else "OTHER"

DEFAULT_HTTP_DURATION_BUCKETS: tuple[float, ...] = (
    0.005,
    0.01,
    0.025,
    0.05,
    0.1,
    0.25,
    0.5,
    1.0,
    2.5,
    5.0,
    10.0,
)

DEFAULT_MONTY_DURATION_BUCKETS: tuple[float, ...] = (
    0.001,
    0.005,
    0.01,
    0.025,
    0.05,
    0.1,
    0.25,
    0.5,
    1.0,
    2.5,
    5.0,
)


def _escape_label_value(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _format_labels(labels: Sequence[tuple[str, str]]) -> str:
    if not labels:
        return ""
    inner = ",".join(f'{k}="{_escape_label_value(str(v))}"' for k, v in labels)
    return "{" + inner + "}"


def _format_float(value: float) -> str:
    if value == int(value):
        return f"{value:.1f}"
    return f"{value:.6f}".rstrip("0").rstrip(".")


class _HistogramState:
    __slots__ = ("buckets", "counts", "total_sum", "total_count")

    def __init__(self, buckets: tuple[float, ...]) -> None:
        self.buckets = tuple(sorted(buckets))
        self.counts = [0] * len(self.buckets)
        self.total_sum = 0.0
        self.total_count = 0

    def observe(self, value: float) -> None:
        if isinstance(value, bool):
            return
        try:
            numeric = float(value)
        except (TypeError, ValueError, OverflowError):
            return
        if not math.isfinite(numeric):
            return
        sample = max(0.0, numeric)
        for idx, bound in enumerate(self.buckets):
            if sample <= bound:
                self.counts[idx] += 1
        self.total_sum += sample
        self.total_count += 1


class IntermindMetricsRegistry:
    """Thread-safe Prometheus 0.0.4 metrics collector for Intermind harness."""

    def __init__(
        self,
        *,
        max_http_series: int = MAX_HTTP_REQUEST_SERIES,
        max_aux_series: int = MAX_AUX_METRIC_SERIES,
    ) -> None:
        self._lock = threading.Lock()
        self._max_http_series = max(1, int(max_http_series))
        self._max_aux_series = max(1, int(max_aux_series))
        self._http_requests: dict[tuple[str, str, str], int] = defaultdict(int)
        self._http_duration = _HistogramState(DEFAULT_HTTP_DURATION_BUCKETS)
        self._monty_executions: dict[str, int] = defaultdict(int)
        self._monty_duration = _HistogramState(DEFAULT_MONTY_DURATION_BUCKETS)
        self._memtx_decisions: dict[str, int] = defaultdict(int)
        self._tnr_runs: dict[str, int] = defaultdict(int)
        self._llm_tokens: dict[str, int] = defaultdict(int)

    def _increment_bounded(self, counters: dict[str, int], raw_label: str) -> None:
        key = _normalize_label_value(raw_label)
        if key not in counters:
            reserved = 0 if OVERFLOW_LABEL_VALUE in counters else 1
            if len(counters) >= self._max_aux_series - reserved:
                key = OVERFLOW_LABEL_VALUE
        counters[key] += 1

    def reset(self) -> None:
        """Clear all recorded metric series (useful for isolated tests)."""
        with self._lock:
            self._http_requests.clear()
            self._http_duration = _HistogramState(DEFAULT_HTTP_DURATION_BUCKETS)
            self._monty_executions.clear()
            self._monty_duration = _HistogramState(DEFAULT_MONTY_DURATION_BUCKETS)
            self._memtx_decisions.clear()
            self._tnr_runs.clear()
            self._llm_tokens.clear()

    def record_http_request(
        self,
        *,
        method: str,
        path: str,
        status: int | str,
        duration_seconds: float,
    ) -> None:
        norm_method = normalize_http_method(method)
        norm_path = path if isinstance(path, str) and path else "unmatched"
        norm_status = str(status)
        key = (norm_method, norm_path, norm_status)
        with self._lock:
            if key not in self._http_requests:
                reserved = 0 if HTTP_OVERFLOW_SERIES_KEY in self._http_requests else 1
                if len(self._http_requests) >= self._max_http_series - reserved:
                    key = HTTP_OVERFLOW_SERIES_KEY
            self._http_requests[key] += 1
            self._http_duration.observe(duration_seconds)

    def record_monty_execution(self, *, outcome: str, duration_seconds: float) -> None:
        with self._lock:
            self._increment_bounded(self._monty_executions, outcome)
            self._monty_duration.observe(duration_seconds)

    def record_memtx_decision(self, *, decision: str) -> None:
        with self._lock:
            self._increment_bounded(self._memtx_decisions, decision)

    def record_tnr_run(self, *, state: str) -> None:
        with self._lock:
            self._increment_bounded(self._tnr_runs, state)

    def record_llm_tokens(self, *, prompt_tokens: int = 0, completion_tokens: int = 0) -> None:
        prompt = max(0, int(prompt_tokens))
        completion = max(0, int(completion_tokens))
        if prompt == 0 and completion == 0:
            return
        with self._lock:
            if prompt > 0:
                self._llm_tokens["prompt"] += prompt
            if completion > 0:
                self._llm_tokens["completion"] += completion

    def render_prometheus(self) -> str:
        """Render all metrics in Prometheus 0.0.4 text exposition format."""
        with self._lock:
            http_reqs = sorted(self._http_requests.items())
            http_buckets = self._http_duration.buckets
            http_counts = list(self._http_duration.counts)
            http_sum = self._http_duration.total_sum
            http_total = self._http_duration.total_count

            monty_execs = sorted(self._monty_executions.items())
            monty_buckets = self._monty_duration.buckets
            monty_counts = list(self._monty_duration.counts)
            monty_sum = self._monty_duration.total_sum
            monty_total = self._monty_duration.total_count

            memtx_decs = sorted(self._memtx_decisions.items())
            tnr_runs = sorted(self._tnr_runs.items())
            llm_tokens = sorted(self._llm_tokens.items())

        lines: list[str] = []

        # intermind_http_requests_total
        lines.append(
            "# HELP intermind_http_requests_total Total HTTP requests handled by Intermind harness."
        )
        lines.append("# TYPE intermind_http_requests_total counter")
        for (method, path, status), count in http_reqs:
            labels = _format_labels((("method", method), ("path", path), ("status", status)))
            lines.append(f"intermind_http_requests_total{labels} {count}")

        # intermind_http_request_duration_seconds
        lines.append(
            "# HELP intermind_http_request_duration_seconds HTTP request latency in seconds."
        )
        lines.append("# TYPE intermind_http_request_duration_seconds histogram")
        for bound, count in zip(http_buckets, http_counts, strict=True):
            lines.append(
                f'intermind_http_request_duration_seconds_bucket{{le="{_format_float(bound)}"}} {count}'
            )
        lines.append(
            f'intermind_http_request_duration_seconds_bucket{{le="+Inf"}} {http_total}'
        )
        lines.append(f"intermind_http_request_duration_seconds_sum {http_sum:.6f}")
        lines.append(f"intermind_http_request_duration_seconds_count {http_total}")

        # intermind_monty_executions_total
        lines.append(
            "# HELP intermind_monty_executions_total Total AsyncMonty sandbox executions by outcome."
        )
        lines.append("# TYPE intermind_monty_executions_total counter")
        for outcome, count in monty_execs:
            labels = _format_labels((("outcome", outcome),))
            lines.append(f"intermind_monty_executions_total{labels} {count}")

        # intermind_monty_duration_seconds
        lines.append(
            "# HELP intermind_monty_duration_seconds AsyncMonty sandbox execution latency in seconds."
        )
        lines.append("# TYPE intermind_monty_duration_seconds histogram")
        for bound, count in zip(monty_buckets, monty_counts, strict=True):
            lines.append(
                f'intermind_monty_duration_seconds_bucket{{le="{_format_float(bound)}"}} {count}'
            )
        lines.append(f'intermind_monty_duration_seconds_bucket{{le="+Inf"}} {monty_total}')
        lines.append(f"intermind_monty_duration_seconds_sum {monty_sum:.6f}")
        lines.append(f"intermind_monty_duration_seconds_count {monty_total}")

        # intermind_memtx_decisions_total
        lines.append(
            "# HELP intermind_memtx_decisions_total Total OWASP ASI06 MemTXGate decisions."
        )
        lines.append("# TYPE intermind_memtx_decisions_total counter")
        for decision, count in memtx_decs:
            labels = _format_labels((("decision", decision),))
            lines.append(f"intermind_memtx_decisions_total{labels} {count}")

        # intermind_tnr_runs_total
        lines.append(
            "# HELP intermind_tnr_runs_total Total STRATUS TNR saga runs by terminal state."
        )
        lines.append("# TYPE intermind_tnr_runs_total counter")
        for state, count in tnr_runs:
            labels = _format_labels((("state", state),))
            lines.append(f"intermind_tnr_runs_total{labels} {count}")

        # intermind_llm_tokens_total
        lines.append(
            "# HELP intermind_llm_tokens_total Total live LLM tokens consumed by type."
        )
        lines.append("# TYPE intermind_llm_tokens_total counter")
        for token_type, count in llm_tokens:
            labels = _format_labels((("type", token_type),))
            lines.append(f"intermind_llm_tokens_total{labels} {count}")

        return "\n".join(lines) + "\n"


metrics_registry = IntermindMetricsRegistry()


def get_metrics_registry() -> IntermindMetricsRegistry:
    """Return the process-wide IntermindMetricsRegistry singleton."""
    return metrics_registry
