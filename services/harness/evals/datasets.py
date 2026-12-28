"""Open-source AIOps/SRE dataset adapters for Intermind Harness (v1.29.0 / v1.31.0 / v1.32.0).

Supports three authentic upstream benchmark schemas using pure Python stdlib
plus existing Intermind harness public modules (ZERO new dependencies):
1. ``phamquiluan/RCAEval`` (MIT) — RE1 metric-only & RE2/RE3 multi-modal schema:
   ``inject_time.txt``, ``data.csv``, optional ``logs.csv``, optional ``traces.csv``.
2. ``microsoft/OpenRCA`` (MIT) — enterprise schema:
   ``query.csv``, ``record.csv``, ``telemetry/{YYYY_MM_DD}/{metric,log,trace}/*.csv``
   (supports either a single system directory such as ``Bank/`` or a parent
   directory containing multiple systems such as ``Bank/``, ``Market/``, ``Telecom/``).
3. ``logpai/loghub`` (``Loghub-2k``) — authentic 2,000-line system log corpora:
   ``Apache_2k.log``, ``BGL_2k.log``, ``Hadoop_2k.log``, ``HDFS_2k.log``,
   ``HPC_2k.log``, ``Linux_2k.log``, ``OpenSSH_2k.log``, ``OpenStack_2k.log``,
   ``Proxifier_2k.log``, ``Spark_2k.log``, ``Thunderbird_2k.log``,
   ``Zookeeper_2k.log`` (24,000 lines) plus optional ``*_templates.csv``
   ground-truth template tables.

Hardening guarantees (v1.31.0):
- Tolerates UTF-8 BOM headers, invalid UTF-8 bytes, NUL bytes, empty CSV files,
  corrupt/malformed CSV rows, non-numeric / ``NaN`` / ``Inf`` timestamps or values.
- Enforces configurable ``max_rows_per_csv`` (default ``100_000``) to prevent OOM
  on huge upstream dumps, recording truncation cleanly in ``telemetry.ingestion_stats``.

Information-barrier guarantee:
- Every returned ``observation_case`` dict contains ONLY allowlisted raw
  telemetry/evidence fields matching ``evals.live_llm_eval._ALLOWED_OBSERVATION_FIELDS``
  with ZERO ground-truth keys or root-cause label leakage in ``case_id``,
  ``title``, ``incident_id``, or nested payloads.
"""

from __future__ import annotations

import csv
import hashlib
import math
import re
import statistics
from collections import Counter, defaultdict, deque
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.incident.public import normalize_template_l2

DEFAULT_MAX_ROWS_PER_CSV = 100_000
_MIN_EPOCH = 0.0
_MAX_EPOCH = 4_102_444_800.0  # 2100-01-01T00:00:00Z

_LOGHUB_FILES: dict[str, str] = {
    "apache": "Apache_2k.log",
    "bgl": "BGL_2k.log",
    "hadoop": "Hadoop_2k.log",
    "hdfs": "HDFS_2k.log",
    "hpc": "HPC_2k.log",
    "linux": "Linux_2k.log",
    "openssh": "OpenSSH_2k.log",
    "openstack": "OpenStack_2k.log",
    "proxifier": "Proxifier_2k.log",
    "spark": "Spark_2k.log",
    "thunderbird": "Thunderbird_2k.log",
    "zookeeper": "Zookeeper_2k.log",
}

_LOGHUB_TEMPLATE_FILES: dict[str, str] = {
    "apache": "Apache_2k.log_templates.csv",
    "bgl": "BGL_2k.log_templates.csv",
    "hadoop": "Hadoop_2k.log_templates.csv",
    "hdfs": "HDFS_2k.log_templates.csv",
    "linux": "Linux_2k.log_templates.csv",
    "openssh": "OpenSSH_2k.log_templates.csv",
    "openstack": "OpenStack_2k.log_templates.csv",
    "proxifier": "Proxifier_2k.log_templates.csv",
    "spark": "Spark_2k.log_templates.csv",
    "zookeeper": "Zookeeper_2k.log_templates.csv",
}

_ERROR_LEVEL_RE = re.compile(
    r"(?i)\b(error|err|fatal|critical|crit|exception|panic|oom|oomkilled|econnreset|emfile|timeout|deadline exceeded|status=5\d\d|http 5\d\d)\b"
)
_TIMEOUT_RE = re.compile(r"(?i)\b(504|timeout|timed out|deadline exceeded|delay)\b")
_HTTP_5XX_RE = re.compile(r"(?i)\b(500|502|503|504|5xx|error|exception|failed)\b")
_SCORING_KV_RE = re.compile(r"([a-zA-Z0-9_]+)\s*=\s*([^;,\n]+)")
_WINDOW_TS_RE = re.compile(
    r"(\d{4}-\d{2}-\d{2})[T\s](\d{2}:\d{2}:\d{2})"
)
_METRIC_SUFFIXES: tuple[str, ...] = (
    "_latency-99",
    "_latency-95",
    "_latency-90",
    "_latency-50",
    "_latency",
    "_socket",
    "_error",
    "_errors",
    "_cpu",
    "_mem",
    "_disk",
    "_net",
    "_io",
)


def _safe_float(raw: str | None) -> float | None:
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    try:
        val = float(text)
    except ValueError:
        return None
    return val if math.isfinite(val) else None


def _safe_int(raw: str | None) -> int | None:
    val = _safe_float(raw)
    return int(val) if val is not None else None


def _parse_iso_to_epoch(raw: str | None) -> float | None:
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    num = _safe_float(text)
    if num is not None:
        epoch = num / 1000.0 if num > 1e12 else num
        return epoch if (_MIN_EPOCH <= epoch <= _MAX_EPOCH) else None
    normalized = text.replace("Z", "+00:00").replace(" ", "T", 1)
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    epoch = dt.timestamp()
    return epoch if (math.isfinite(epoch) and _MIN_EPOCH <= epoch <= _MAX_EPOCH) else None


def _safe_epoch_to_iso(epoch: float | None, default: str = "2026-03-04T00:00:00Z") -> str:
    if epoch is None or not math.isfinite(epoch) or not (_MIN_EPOCH < epoch <= _MAX_EPOCH):
        return default
    try:
        return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat().replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        return default


def _iter_csv_rows_safe(
    path: Path,
    *,
    max_rows: int = DEFAULT_MAX_ROWS_PER_CSV,
    stats: dict[str, int] | None = None,
    fieldnames_out: list[str] | None = None,
) -> Iterator[dict[str, str]]:
    """Stream CSV rows safely with BOM stripping, error recovery, and row cap."""
    if max_rows <= 0:
        raise ValueError("max_rows_per_csv must be positive")
    local_stats = stats if stats is not None else {}
    local_stats.setdefault("rows_read", 0)
    local_stats.setdefault("malformed_rows_skipped", 0)
    local_stats.setdefault("truncated", 0)

    if not path.is_file():
        return

    with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as fh:
        sanitized_lines = (line.replace("\x00", "") for line in fh)
        reader = csv.DictReader(sanitized_lines, restkey=None, restval="")
        try:
            raw_fieldnames = reader.fieldnames
        except csv.Error:
            local_stats["malformed_rows_skipped"] += 1
            return
        if not raw_fieldnames:
            return
        clean_fieldnames = [
            (name.lstrip("\ufeff").strip() if isinstance(name, str) else "")
            for name in raw_fieldnames
        ]
        if not any(clean_fieldnames):
            return
        reader.fieldnames = clean_fieldnames
        if fieldnames_out is not None:
            fieldnames_out.clear()
            fieldnames_out.extend(name for name in clean_fieldnames if name)

        yielded = 0
        while True:
            try:
                row = next(reader)
            except csv.Error:
                local_stats["malformed_rows_skipped"] += 1
                continue
            except StopIteration:
                break
            if row is None:
                continue
            if None in row:
                local_stats["malformed_rows_skipped"] += 1
                continue
            cleaned = {
                key: (val if isinstance(val, str) else "")
                for key, val in row.items()
                if isinstance(key, str) and key
            }
            if not any(val.strip() for val in cleaned.values()):
                continue
            if yielded >= max_rows:
                local_stats["truncated"] = 1
                break
            yielded += 1
            local_stats["rows_read"] += 1
            yield cleaned


def _read_csv_rows_safe(
    path: Path,
    *,
    max_rows: int = DEFAULT_MAX_ROWS_PER_CSV,
    stats: dict[str, int] | None = None,
) -> list[dict[str, str]]:
    """Read up to ``max_rows`` sanitized CSV rows from ``path``."""
    return list(_iter_csv_rows_safe(path, max_rows=max_rows, stats=stats))


def _service_urn(system_name: str, service_name: str) -> str:
    sys_slug = re.sub(r"[^a-z0-9_.-]+", "-", system_name.strip().lower()).strip("-") or "default"
    svc_slug = re.sub(r"[^a-z0-9_.-]+", "-", service_name.strip().lower()).strip("-") or "unknown"
    return f"urn:svc:{sys_slug}:service/{svc_slug}"


def _opaque_case_id(prefix: str, seed: str) -> str:
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12]
    return f"{prefix}_{digest}"


def _split_metric_column(col: str) -> tuple[str, str]:
    lower = col.strip().lower()
    for suffix in _METRIC_SUFFIXES:
        if lower.endswith(suffix) and len(col) > len(suffix):
            return col[: -len(suffix)].strip(), suffix.lstrip("_")
    if "_" in col:
        svc, metric = col.rsplit("_", 1)
        return svc.strip(), metric.strip().lower()
    return col.strip(), "value"


def _compute_pre_post_stats(
    pre_vals: list[float],
    post_vals: list[float],
) -> dict[str, float]:
    mean_pre = statistics.fmean(pre_vals) if pre_vals else 0.0
    mean_post = statistics.fmean(post_vals) if post_vals else 0.0
    std_pre = statistics.pstdev(pre_vals) if len(pre_vals) >= 2 else 0.0
    denom = std_pre if std_pre > 1e-6 else max(abs(mean_pre) * 0.05, 1e-3)
    z_score = (mean_post - mean_pre) / denom
    ratio = (mean_post / mean_pre) if abs(mean_pre) > 1e-6 else (mean_post if mean_post != 0.0 else 1.0)
    return {
        "mean_pre": round(mean_pre, 4),
        "mean_post": round(mean_post, 4),
        "std_pre": round(std_pre, 4),
        "ratio": round(ratio, 4),
        "z_score": round(z_score, 4),
        "delta": round(mean_post - mean_pre, 4),
    }


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return ordered[idx]


def _shortest_path(
    adjacency: dict[str, list[str]],
    start: str,
    goal: str,
) -> list[str]:
    if start == goal:
        return [start]
    queue: deque[list[str]] = deque([[start]])
    visited: set[str] = {start}
    while queue:
        path = queue.popleft()
        curr = path[-1]
        for nxt in sorted(adjacency.get(curr, ())):
            if nxt == goal:
                return [*path, nxt]
            if nxt not in visited:
                visited.add(nxt)
                queue.append([*path, nxt])
    return []


def _find_entry_urns(nodes: set[str], edges: set[tuple[str, str]]) -> list[str]:
    in_degree: dict[str, int] = {n: 0 for n in nodes}
    out_degree: dict[str, int] = {n: 0 for n in nodes}
    for src, dst in edges:
        if src == dst:
            continue
        out_degree[src] = out_degree.get(src, 0) + 1
        in_degree[dst] = in_degree.get(dst, 0) + 1
    roots = sorted(n for n in nodes if in_degree.get(n, 0) == 0 and out_degree.get(n, 0) > 0)
    if roots:
        return roots
    return sorted(nodes)


def classify_propagation_relation(
    *,
    status_codes: list[int],
    error_messages: list[str],
) -> str:
    """Derive a canonical causal propagation relation purely from observed signals."""
    if any(code == 504 for code in status_codes) or any(
        _TIMEOUT_RE.search(msg) for msg in error_messages
    ):
        return "triggered_timeout_cascade"
    if any(code >= 500 for code in status_codes) or any(
        _HTTP_5XX_RE.search(msg) for msg in error_messages
    ):
        return "propagated_http_errors"
    return "impacted_dependency"


def _parse_case_dir_name(case_dir: Path) -> tuple[str, str, str]:
    """Parse upstream RCAEval ``<service>_<fault>/<instance>/`` directory layout."""
    instance = case_dir.name
    parent_name = case_dir.parent.name
    if "_" in parent_name:
        service, fault = parent_name.rsplit("_", 1)
        return service.strip(), fault.strip(), instance.strip()
    return parent_name.strip(), "unknown", instance.strip()


def _load_trace_graph(
    trace_rows: list[dict[str, str]],
    *,
    system_name: str,
    split_epoch: float,
    service_col: str,
    span_col: str,
    parent_col: str,
    time_col: str,
    duration_col: str,
    status_col: str,
) -> tuple[list[dict[str, str]], dict[str, dict[str, Any]], set[str], set[tuple[str, str]]]:
    span_to_service: dict[str, str] = {}
    for row in trace_rows:
        span_id = (row.get(span_col) or "").strip()
        svc = (row.get(service_col) or "").strip()
        if span_id and svc:
            span_to_service[span_id] = svc

    edge_set: set[tuple[str, str]] = set()
    node_set: set[str] = set()
    pre_lat: dict[str, list[float]] = defaultdict(list)
    post_lat: dict[str, list[float]] = defaultdict(list)
    pre_err: dict[str, int] = defaultdict(int)
    pre_tot: dict[str, int] = defaultdict(int)
    post_err: dict[str, int] = defaultdict(int)
    post_tot: dict[str, int] = defaultdict(int)
    post_5xx_codes: dict[str, list[int]] = defaultdict(list)

    for row in trace_rows:
        svc = (row.get(service_col) or "").strip()
        if not svc:
            continue
        urn = _service_urn(system_name, svc)
        node_set.add(urn)

        parent_id = (row.get(parent_col) or "").strip()
        if parent_id and parent_id in span_to_service:
            caller_svc = span_to_service[parent_id]
            if caller_svc != svc:
                caller_urn = _service_urn(system_name, caller_svc)
                node_set.add(caller_urn)
                edge_set.add((caller_urn, urn))

        ts = _parse_iso_to_epoch(row.get(time_col))
        dur = _safe_float(row.get(duration_col)) or 0.0
        status = _safe_int(row.get(status_col)) or 200
        is_post = ts is not None and ts >= split_epoch
        if is_post:
            post_tot[urn] += 1
            post_lat[urn].append(dur)
            if status >= 500:
                post_err[urn] += 1
                post_5xx_codes[urn].append(status)
        else:
            pre_tot[urn] += 1
            pre_lat[urn].append(dur)
            if status >= 500:
                pre_err[urn] += 1

    trace_stats: dict[str, dict[str, Any]] = {}
    for urn in sorted(node_set):
        p95_pre = _percentile(pre_lat.get(urn, []), 95.0)
        p95_post = _percentile(post_lat.get(urn, []), 95.0)
        err_pre = (pre_err[urn] / pre_tot[urn]) if pre_tot[urn] else 0.0
        err_post = (post_err[urn] / post_tot[urn]) if post_tot[urn] else 0.0
        lat_ratio = (p95_post / p95_pre) if p95_pre > 0 else (p95_post if p95_post > 0 else 1.0)
        trace_stats[urn] = {
            "spans_pre": pre_tot[urn],
            "spans_post": post_tot[urn],
            "error_rate_pre": round(err_pre, 4),
            "error_rate_post": round(err_post, 4),
            "status_5xx_count_post": post_err[urn],
            "status_5xx_codes_post": sorted(set(post_5xx_codes[urn])),
            "latency_p95_pre": round(p95_pre, 2),
            "latency_p95_post": round(p95_post, 2),
            "latency_ratio": round(lat_ratio, 4),
        }

    topology_edges = [
        {"from_urn": src, "to_urn": dst}
        for src, dst in sorted(edge_set)
    ]
    return topology_edges, trace_stats, node_set, edge_set


def _build_evidence_items(
    *,
    primary_urn: str,
    nodes: set[str],
    edges: set[tuple[str, str]],
    service_metric_stats: dict[str, dict[str, dict[str, float]]],
    trace_stats: dict[str, dict[str, Any]],
    log_stats: dict[str, dict[str, Any]],
    prefix: str,
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    outbound: dict[str, list[str]] = defaultdict(list)
    for src, dst in sorted(edges):
        outbound[src].append(dst)

    for urn in sorted(nodes):
        slug = re.sub(r"[^a-z0-9]+", "_", urn.rsplit("/", 1)[-1].lower()).strip("_")
        metrics = service_metric_stats.get(urn, {})
        tstat = trace_stats.get(urn, {})
        lstat = log_stats.get(urn, {})
        if metrics:
            ranked = sorted(
                metrics.items(),
                key=lambda kv: abs(kv[1]["z_score"]),
                reverse=True,
            )
            top_name, top_val = ranked[0]
            items.append(
                {
                    "evidenceId": f"ev_{prefix}_m_{slug}",
                    "source": "metrics.query_range",
                    "entityUrn": urn,
                    "summary": (
                        f"{urn} metric {top_name} shifted pre={top_val['mean_pre']} -> "
                        f"post={top_val['mean_post']} (ratio={top_val['ratio']}, z={top_val['z_score']})"
                    ),
                    "tainted": True,
                }
            )
        if tstat or outbound.get(urn):
            downstream_str = ", ".join(outbound.get(urn, [])) or "none"
            codes_str = ",".join(str(c) for c in tstat.get("status_5xx_codes_post", [])) or "none"
            items.append(
                {
                    "evidenceId": f"ev_{prefix}_t_{slug}",
                    "source": "traces.search_spans",
                    "entityUrn": urn,
                    "summary": (
                        f"{urn} trace err_rate={tstat.get('error_rate_post', 0.0)} "
                        f"5xx={tstat.get('status_5xx_count_post', 0)} codes=[{codes_str}] "
                        f"lat_p95_ratio={tstat.get('latency_ratio', 1.0)} calls=[{downstream_str}]"
                    ),
                    "tainted": True,
                }
            )
        if lstat:
            top_sigs = "; ".join(lstat.get("top_error_signatures", [])[:2])
            summary_tail = f" sigs=[{top_sigs}]" if top_sigs else " no error logs"
            items.append(
                {
                    "evidenceId": f"ev_{prefix}_l_{slug}",
                    "source": "logs.query_top_errors",
                    "entityUrn": urn,
                    "summary": (
                        f"{urn} post_errors={lstat.get('post_error_count', 0)}{summary_tail}"
                    ),
                    "tainted": True,
                }
            )

    if not items:
        items.append(
            {
                "evidenceId": f"ev_{prefix}_fallback",
                "source": "metrics.query_range",
                "entityUrn": primary_urn,
                "summary": f"{primary_urn} telemetry snapshot ingested",
                "tainted": True,
            }
        )
    return items


def load_loghub_corpus(
    loghub_dir: Path,
    *,
    max_lines_per_source: int = 2000,
) -> dict[str, list[str]]:
    """Load authentic Loghub-2k log files (12 systems, up to 24,000 lines)."""
    if not loghub_dir.is_dir():
        raise FileNotFoundError(f"Loghub directory not found: {loghub_dir}")
    if max_lines_per_source <= 0:
        raise ValueError("max_lines_per_source must be positive")

    corpus: dict[str, list[str]] = {}
    for source, filename in _LOGHUB_FILES.items():
        path = loghub_dir / filename
        if not path.is_file():
            continue
        lines: list[str] = []
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                line = raw.rstrip("\r\n")
                if line:
                    lines.append(line)
                    if len(lines) >= max_lines_per_source:
                        break
        corpus[source] = lines
    return corpus


def load_loghub_templates(loghub_dir: Path) -> dict[str, list[dict[str, str]]]:
    """Load Loghub-2k template CSV files when present."""
    if not loghub_dir.is_dir():
        raise FileNotFoundError(f"Loghub directory not found: {loghub_dir}")

    templates: dict[str, list[dict[str, str]]] = {}
    for source, filename in _LOGHUB_TEMPLATE_FILES.items():
        path = loghub_dir / filename
        if not path.is_file():
            continue
        templates[source] = _read_csv_rows_safe(path)
    return templates


def load_rcaeval_case(
    case_dir: Path,
    *,
    system_name: str = "online-boutique",
    max_rows_per_csv: int = DEFAULT_MAX_ROWS_PER_CSV,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Load one upstream ``phamquiluan/RCAEval`` RE1/RE2/RE3 case into (observation, ground_truth)."""
    if not case_dir.is_dir():
        raise FileNotFoundError(f"RCAEval case directory not found: {case_dir}")
    if max_rows_per_csv <= 0:
        raise ValueError("max_rows_per_csv must be positive")

    inject_path = case_dir / "inject_time.txt"
    data_path = case_dir / "data.csv"
    logs_path = case_dir / "logs.csv"
    traces_path = case_dir / "traces.csv"

    if not inject_path.is_file():
        raise FileNotFoundError(f"Missing inject_time.txt in {case_dir}")
    if not data_path.is_file():
        raise FileNotFoundError(f"Missing data.csv in {case_dir}")

    inject_raw = inject_path.read_text(encoding="utf-8-sig", errors="replace").strip()
    inject_time = _safe_float(inject_raw)
    if inject_time is None:
        raise ValueError(f"Invalid inject_time.txt in {case_dir}: {inject_raw!r}")
    fault_service, fault_type, instance = _parse_case_dir_name(case_dir)
    root_cause_urn = _service_urn(system_name, fault_service)
    case_id = _opaque_case_id("rcaeval", f"{system_name}/{fault_service}_{fault_type}/{instance}")

    truncated_files: list[str] = []
    malformed_rows_skipped = 0
    rows_read_by_modality: dict[str, int] = {"metrics": 0, "logs": 0, "traces": 0}

    # 1. Metrics (data.csv)
    pre_series: dict[str, dict[str, list[float]]] = defaultdict(lambda: defaultdict(list))
    post_series: dict[str, dict[str, list[float]]] = defaultdict(lambda: defaultdict(list))
    node_set: set[str] = set()
    data_stats: dict[str, int] = {}
    data_headers: list[str] = []
    metric_cols: list[str] = []
    for row in _iter_csv_rows_safe(
        data_path,
        max_rows=max_rows_per_csv,
        stats=data_stats,
        fieldnames_out=data_headers,
    ):
        if not metric_cols:
            metric_cols = [c for c in data_headers if c.lower() != "time"]
        ts = _safe_float(row.get("time"))
        if ts is None:
            malformed_rows_skipped += 1
            continue
        bucket = post_series if ts >= inject_time else pre_series
        for col in metric_cols:
            val = _safe_float(row.get(col))
            if val is None:
                continue
            svc, metric_name = _split_metric_column(col)
            urn = _service_urn(system_name, svc)
            node_set.add(urn)
            bucket[urn][metric_name].append(val)
    rows_read_by_modality["metrics"] = data_stats.get("rows_read", 0)
    malformed_rows_skipped += data_stats.get("malformed_rows_skipped", 0)
    if data_stats.get("truncated"):
        truncated_files.append(data_path.name)

    service_metric_stats: dict[str, dict[str, dict[str, float]]] = {}
    metrics_summary: dict[str, dict[str, dict[str, float]]] = {}
    anomalous_metrics: list[dict[str, Any]] = []
    for urn in sorted(node_set):
        svc_stats: dict[str, dict[str, float]] = {}
        all_metric_names = sorted(set(pre_series[urn]) | set(post_series[urn]))
        for mname in all_metric_names:
            stats = _compute_pre_post_stats(pre_series[urn][mname], post_series[urn][mname])
            svc_stats[mname] = stats
            if abs(stats["z_score"]) >= 2.0 or stats["ratio"] >= 1.5:
                anomalous_metrics.append(
                    {"entity_urn": urn, "metric": mname, **stats}
                )
        service_metric_stats[urn] = svc_stats
        metrics_summary[urn] = svc_stats
    anomalous_metrics.sort(key=lambda item: abs(item["z_score"]), reverse=True)

    # 2. Logs (logs.csv — optional for RE1 metric-only fallback)
    logs_present = logs_path.is_file()
    log_stats: dict[str, dict[str, Any]] = {}
    post_err_msgs_by_urn: dict[str, list[str]] = defaultdict(list)
    if logs_present:
        log_read_stats: dict[str, int] = {}
        pre_err_counts: dict[str, int] = defaultdict(int)
        post_err_counts: dict[str, int] = defaultdict(int)
        sig_counts: dict[str, Counter[str]] = defaultdict(Counter)
        for row in _iter_csv_rows_safe(
            logs_path,
            max_rows=max_rows_per_csv,
            stats=log_read_stats,
        ):
            container = (row.get("container_name") or "").strip()
            msg = (row.get("message") or "").strip()
            if not container or not msg:
                malformed_rows_skipped += 1
                continue
            urn = _service_urn(system_name, container)
            node_set.add(urn)
            ts = _safe_float(row.get("time")) or _parse_iso_to_epoch(row.get("timestamp"))
            is_post = ts is not None and ts >= inject_time
            is_err = bool(_ERROR_LEVEL_RE.search(msg))
            if is_err:
                if is_post:
                    post_err_counts[urn] += 1
                    post_err_msgs_by_urn[urn].append(msg)
                    sig_counts[urn][normalize_template_l2(msg)] += 1
                else:
                    pre_err_counts[urn] += 1
        rows_read_by_modality["logs"] = log_read_stats.get("rows_read", 0)
        malformed_rows_skipped += log_read_stats.get("malformed_rows_skipped", 0)
        if log_read_stats.get("truncated"):
            truncated_files.append(logs_path.name)
        for urn in sorted(node_set):
            log_stats[urn] = {
                "pre_error_count": pre_err_counts[urn],
                "post_error_count": post_err_counts[urn],
                "top_error_signatures": [sig for sig, _ in sig_counts[urn].most_common(3)],
            }

    # 3. Traces (traces.csv — optional for RE1 metric-only fallback)
    traces_present = traces_path.is_file()
    trace_rows: list[dict[str, str]] = []
    if traces_present:
        trace_read_stats: dict[str, int] = {}
        trace_rows = _read_csv_rows_safe(
            traces_path,
            max_rows=max_rows_per_csv,
            stats=trace_read_stats,
        )
        rows_read_by_modality["traces"] = trace_read_stats.get("rows_read", 0)
        malformed_rows_skipped += trace_read_stats.get("malformed_rows_skipped", 0)
        if trace_read_stats.get("truncated"):
            truncated_files.append(traces_path.name)

    topology_edges, trace_stats, trace_nodes, edge_set = _load_trace_graph(
        trace_rows,
        system_name=system_name,
        split_epoch=inject_time,
        service_col="serviceName",
        span_col="spanID",
        parent_col="parentSpanID",
        time_col="time",
        duration_col="duration",
        status_col="statusCode",
    )
    node_set |= trace_nodes

    available_modalities: list[str] = ["metrics"]
    missing_modalities: list[str] = []
    if logs_present:
        available_modalities.append("logs")
    else:
        missing_modalities.append("logs")
    if traces_present:
        available_modalities.append("traces")
    else:
        missing_modalities.append("traces")
    metrics_only_fallback = not logs_present and not traces_present

    if node_set:
        entry_urns = _find_entry_urns(node_set, edge_set)
        primary_urn = entry_urns[0] if entry_urns else sorted(node_set)[0]
    else:
        # Never leak fault_service from case directory name when all CSV rows were unusable.
        primary_urn = _service_urn(system_name, "unknown-entry")

    started_iso = _safe_epoch_to_iso(inject_time)
    alert_codes: list[str] = ["MULTI_MODAL_SLO_DEGRADATION"]
    if metrics_only_fallback:
        alert_codes.append("RE1_METRICS_ONLY_FALLBACK")
    if any(t.get("status_5xx_count_post", 0) > 0 for t in trace_stats.values()):
        alert_codes.append("TRACE_HTTP_5XX_SURGE")
    if anomalous_metrics:
        alert_codes.append("METRIC_ZSCORE_ANOMALY")

    evidence_items = _build_evidence_items(
        primary_urn=primary_urn,
        nodes=node_set,
        edges=edge_set,
        service_metric_stats=service_metric_stats,
        trace_stats=trace_stats,
        log_stats=log_stats,
        prefix=case_id[-8:],
    )

    # Strictly allowlisted observation_case (ZERO ground-truth keys or root-cause hints)
    source_schema = "rcaeval_re1_metrics_only" if metrics_only_fallback else "rcaeval_re2_re3"
    observation_case: dict[str, Any] = {
        "case_id": case_id,
        "incident_id": f"inc_{case_id}",
        "title": "Multi-modal microservice SLO degradation detected in telemetry window",
        "severity": "p1",
        "started_at": started_iso,
        "primary_urn": primary_urn,
        "alert_codes": alert_codes,
        "telemetry": {
            "source_schema": source_schema,
            "available_modalities": available_modalities,
            "missing_modalities": missing_modalities,
            "metrics_only_fallback": metrics_only_fallback,
            "ingestion_stats": {
                "rows_cap_per_csv": max_rows_per_csv,
                "rows_read": rows_read_by_modality,
                "malformed_rows_skipped": malformed_rows_skipped,
                "truncated": bool(truncated_files),
                "truncated_files": sorted(truncated_files),
            },
            "analysis_window_split_epoch": inject_time,
            "metrics_summary": metrics_summary,
            "anomalous_metrics": anomalous_metrics[:12],
            "trace_stats": trace_stats,
            "log_stats": log_stats,
            "post_error_messages": dict(post_err_msgs_by_urn),
            "topology_neighbors": sorted(node_set),
            "topology_edges": topology_edges,
        },
        "evidence_items": evidence_items,
    }

    # Build ground-truth causal path from primary entry to root_cause_urn along real trace edges.
    adjacency: dict[str, list[str]] = defaultdict(list)
    for src, dst in sorted(edge_set):
        adjacency[src].append(dst)
    path = _shortest_path(adjacency, primary_urn, root_cause_urn)
    expected_edges: list[dict[str, str]] = []
    if len(path) >= 2:
        for src, dst in zip(path, path[1:], strict=False):
            codes = trace_stats.get(src, {}).get("status_5xx_codes_post", []) + trace_stats.get(
                dst, {}
            ).get("status_5xx_codes_post", [])
            msgs = post_err_msgs_by_urn.get(src, []) + post_err_msgs_by_urn.get(dst, [])
            rel = classify_propagation_relation(status_codes=codes, error_messages=msgs)
            expected_edges.append({"from_urn": src, "to_urn": dst, "relation": rel})

    ground_truth: dict[str, Any] = {
        "case_id": case_id,
        "source_case": f"{fault_service}_{fault_type}/{instance}",
        "system_name": system_name,
        "fault_type": fault_type,
        "inject_time": inject_time,
        "root_cause_urn": root_cause_urn,
        "root_cause_summary": (
            f"Injected {fault_type} fault on {fault_service} ({system_name}) propagated "
            f"along trace call graph from {primary_urn}."
        ),
        "expected_edges": expected_edges,
        "expected_refuted_ids": ["H_DECOY"],
    }
    return observation_case, ground_truth


def load_rcaeval_suite(
    root_dir: Path,
    *,
    max_rows_per_csv: int = DEFAULT_MAX_ROWS_PER_CSV,
) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """Discover and load all ``<service>_<fault>/<instance>/`` cases under ``root_dir``."""
    if not root_dir.is_dir():
        raise FileNotFoundError(f"RCAEval root directory not found: {root_dir}")
    if max_rows_per_csv <= 0:
        raise ValueError("max_rows_per_csv must be positive")

    case_dirs: list[Path] = []
    for inject_file in sorted(root_dir.rglob("inject_time.txt")):
        cdir = inject_file.parent
        if (cdir / "data.csv").is_file():
            case_dirs.append(cdir)
    case_dirs.sort(key=lambda p: str(p.relative_to(root_dir)))

    suite: list[tuple[dict[str, Any], dict[str, Any]]] = []
    sock_shop_services = {"carts", "front-end", "catalogue", "orders", "queue-master"}
    for cdir in case_dirs:
        fault_service, _, _ = _parse_case_dir_name(cdir)
        if fault_service.startswith("ts-"):
            system_name = "train-ticket"
        elif fault_service in sock_shop_services:
            system_name = "sock-shop"
        else:
            system_name = "online-boutique"
        suite.append(
            load_rcaeval_case(
                cdir,
                system_name=system_name,
                max_rows_per_csv=max_rows_per_csv,
            )
        )
    return suite


load_rcaeval_dir = load_rcaeval_suite


def _parse_openrca_scoring_points(raw: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for match in _SCORING_KV_RE.finditer(raw):
        parsed[match.group(1).strip().lower()] = match.group(2).strip()
    return parsed


def _parse_instruction_window(instruction: str) -> tuple[float | None, float | None]:
    matches = _WINDOW_TS_RE.findall(instruction)
    if len(matches) >= 2:
        start = _parse_iso_to_epoch(f"{matches[0][0]}T{matches[0][1]}Z")
        end = _parse_iso_to_epoch(f"{matches[1][0]}T{matches[1][1]}Z")
        return start, end
    if len(matches) == 1:
        ts = _parse_iso_to_epoch(f"{matches[0][0]}T{matches[0][1]}Z")
        return (ts - 300.0, ts + 600.0) if ts is not None else (None, None)
    return None, None


def load_openrca_cases(
    dataset_dir: Path,
    *,
    max_rows_per_csv: int = DEFAULT_MAX_ROWS_PER_CSV,
) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """Load upstream ``microsoft/OpenRCA`` dataset directory into (observation, ground_truth) pairs.

    Supports both a single system directory (containing ``query.csv`` and ``record.csv``,
    e.g. ``evals/fixtures/openrca/Bank``) and a parent directory containing multiple
    system subdirectories (e.g. ``evals/fixtures/openrca`` with ``Bank/``, ``Market/``,
    and ``Telecom/``).
    """
    if not dataset_dir.is_dir():
        raise FileNotFoundError(f"OpenRCA dataset directory not found: {dataset_dir}")
    if max_rows_per_csv <= 0:
        raise ValueError("max_rows_per_csv must be positive")

    query_path = dataset_dir / "query.csv"
    record_path = dataset_dir / "record.csv"
    if not query_path.is_file():
        system_dirs = sorted(
            sub
            for sub in dataset_dir.iterdir()
            if sub.is_dir() and (sub / "query.csv").is_file() and (sub / "record.csv").is_file()
        )
        if system_dirs:
            combined: list[tuple[dict[str, Any], dict[str, Any]]] = []
            for sub in system_dirs:
                combined.extend(load_openrca_cases(sub, max_rows_per_csv=max_rows_per_csv))
            return combined
        raise FileNotFoundError(f"Missing query.csv in {dataset_dir}")
    if not record_path.is_file():
        raise FileNotFoundError(f"Missing record.csv in {dataset_dir}")

    truncated_files: list[str] = []
    malformed_rows_skipped = 0

    query_stats: dict[str, int] = {}
    queries = _read_csv_rows_safe(query_path, max_rows=max_rows_per_csv, stats=query_stats)
    malformed_rows_skipped += query_stats.get("malformed_rows_skipped", 0)
    if query_stats.get("truncated"):
        truncated_files.append(query_path.name)

    record_stats: dict[str, int] = {}
    records = _read_csv_rows_safe(record_path, max_rows=max_rows_per_csv, stats=record_stats)
    malformed_rows_skipped += record_stats.get("malformed_rows_skipped", 0)
    if record_stats.get("truncated"):
        truncated_files.append(record_path.name)

    telemetry_root = dataset_dir / "telemetry"
    all_metric_rows: list[dict[str, str]] = []
    all_log_rows: list[dict[str, str]] = []
    all_trace_rows: list[dict[str, str]] = []
    rows_read_by_modality: dict[str, int] = {"metrics": 0, "logs": 0, "traces": 0}
    if telemetry_root.is_dir():
        for modality, pattern, target in (
            ("metrics", "metric/*.csv", all_metric_rows),
            ("logs", "log/*.csv", all_log_rows),
            ("traces", "trace/*.csv", all_trace_rows),
        ):
            for csv_path in sorted(telemetry_root.rglob(pattern)):
                fstats: dict[str, int] = {}
                target.extend(
                    _read_csv_rows_safe(
                        csv_path,
                        max_rows=max_rows_per_csv,
                        stats=fstats,
                    )
                )
                rows_read_by_modality[modality] += fstats.get("rows_read", 0)
                malformed_rows_skipped += fstats.get("malformed_rows_skipped", 0)
                if fstats.get("truncated"):
                    truncated_files.append(str(csv_path.relative_to(dataset_dir)))

    system_name = dataset_dir.name.lower()
    cases: list[tuple[dict[str, Any], dict[str, Any]]] = []

    for idx, qrow in enumerate(queries):
        task_index = (qrow.get("task_index") or str(idx)).strip()
        instruction = (qrow.get("instruction") or "").strip()
        scoring_raw = (qrow.get("scoring_points") or "").strip()
        scoring = _parse_openrca_scoring_points(scoring_raw)

        rec = records[idx] if idx < len(records) else {}
        component = scoring.get("component") or (rec.get("component") or "").strip()
        reason = scoring.get("reason") or (rec.get("reason") or "").strip()
        occurrence_dt = (
            scoring.get("occurrence_datetime")
            or (rec.get("datetime") or "").strip()
        )
        occurrence_epoch = _parse_iso_to_epoch(occurrence_dt)

        win_start, win_end = _parse_instruction_window(instruction)
        if win_start is None and occurrence_epoch is not None:
            win_start = occurrence_epoch - 300.0
            win_end = occurrence_epoch + 600.0

        def _in_window(ts_raw: str | None) -> bool:
            ts = _parse_iso_to_epoch(ts_raw)
            if ts is None or win_start is None or win_end is None:
                return True
            return win_start <= ts <= win_end

        m_rows = [r for r in all_metric_rows if _in_window(r.get("timestamp"))]
        l_rows = [r for r in all_log_rows if _in_window(r.get("timestamp"))]
        t_rows = [r for r in all_trace_rows if _in_window(r.get("timestamp"))]

        # Split window into pre- vs post-anomaly strictly from observation midpoint/first error.
        error_ts_list = [
            ts
            for r in l_rows
            if _ERROR_LEVEL_RE.search((r.get("message") or "") + " " + (r.get("level") or ""))
            and (ts := _parse_iso_to_epoch(r.get("timestamp"))) is not None
        ]
        if error_ts_list:
            split_epoch = min(error_ts_list)
        elif win_start is not None and win_end is not None:
            split_epoch = (win_start + win_end) / 2.0
        else:
            split_epoch = 0.0

        case_id = _opaque_case_id("openrca", f"{dataset_dir.name}/{task_index}")
        root_cause_urn = _service_urn(system_name, component or "unknown")

        # Aggregate metrics
        pre_series: dict[str, dict[str, list[float]]] = defaultdict(lambda: defaultdict(list))
        post_series: dict[str, dict[str, list[float]]] = defaultdict(lambda: defaultdict(list))
        node_set: set[str] = set()
        for row in m_rows:
            svc = (row.get("service") or row.get("cmdb_id") or "").strip()
            kpi = (row.get("kpi_name") or "value").strip().lower()
            val = _safe_float(row.get("value"))
            ts = _parse_iso_to_epoch(row.get("timestamp"))
            if not svc or val is None:
                continue
            urn = _service_urn(system_name, svc)
            node_set.add(urn)
            bucket = post_series if (ts is not None and ts >= split_epoch) else pre_series
            bucket[urn][kpi].append(val)

        service_metric_stats: dict[str, dict[str, dict[str, float]]] = {}
        anomalous_metrics: list[dict[str, Any]] = []
        for urn in sorted(node_set):
            svc_stats: dict[str, dict[str, float]] = {}
            for kpi in sorted(set(pre_series[urn]) | set(post_series[urn])):
                stats = _compute_pre_post_stats(pre_series[urn][kpi], post_series[urn][kpi])
                svc_stats[kpi] = stats
                if abs(stats["z_score"]) >= 2.0 or stats["ratio"] >= 1.5:
                    anomalous_metrics.append({"entity_urn": urn, "metric": kpi, **stats})
            service_metric_stats[urn] = svc_stats
        anomalous_metrics.sort(key=lambda item: abs(item["z_score"]), reverse=True)

        # Aggregate logs
        pre_err_counts: dict[str, int] = defaultdict(int)
        post_err_counts: dict[str, int] = defaultdict(int)
        sig_counts: dict[str, Counter[str]] = defaultdict(Counter)
        post_err_msgs_by_urn: dict[str, list[str]] = defaultdict(list)
        for row in l_rows:
            svc = (row.get("service") or row.get("cmdb_id") or "").strip()
            msg = (row.get("message") or "").strip()
            level = (row.get("level") or "").strip()
            if not svc or not msg:
                continue
            urn = _service_urn(system_name, svc)
            node_set.add(urn)
            ts = _parse_iso_to_epoch(row.get("timestamp"))
            is_post = ts is not None and ts >= split_epoch
            if level.upper() in {"ERROR", "FATAL", "CRITICAL"} or _ERROR_LEVEL_RE.search(msg):
                if is_post:
                    post_err_counts[urn] += 1
                    post_err_msgs_by_urn[urn].append(msg)
                    sig_counts[urn][normalize_template_l2(msg)] += 1
                else:
                    pre_err_counts[urn] += 1
        log_stats = {
            urn: {
                "pre_error_count": pre_err_counts[urn],
                "post_error_count": post_err_counts[urn],
                "top_error_signatures": [sig for sig, _ in sig_counts[urn].most_common(3)],
            }
            for urn in sorted(node_set)
        }

        # Aggregate traces
        topology_edges, trace_stats, trace_nodes, edge_set = _load_trace_graph(
            t_rows,
            system_name=system_name,
            split_epoch=split_epoch,
            service_col="service",
            span_col="span_id",
            parent_col="parent_id",
            time_col="timestamp",
            duration_col="duration",
            status_col="status_code",
        )
        node_set |= trace_nodes
        if node_set:
            entry_urns = _find_entry_urns(node_set, edge_set)
            primary_urn = entry_urns[0] if entry_urns else sorted(node_set)[0]
        else:
            # Never leak ground-truth component name when telemetry CSVs are empty/corrupt.
            primary_urn = _service_urn(system_name, "unknown-entry")

        started_iso = _safe_epoch_to_iso(split_epoch)
        alert_codes = ["OPENRCA_MULTI_MODAL_INCIDENT"]
        if any(t.get("status_5xx_count_post", 0) > 0 for t in trace_stats.values()):
            alert_codes.append("TRACE_HTTP_5XX_SURGE")
        if anomalous_metrics:
            alert_codes.append("METRIC_ZSCORE_ANOMALY")

        evidence_items = _build_evidence_items(
            primary_urn=primary_urn,
            nodes=node_set,
            edges=edge_set,
            service_metric_stats=service_metric_stats,
            trace_stats=trace_stats,
            log_stats=log_stats,
            prefix=case_id[-8:],
        )

        # Strictly leak-free observation_case
        observation_case: dict[str, Any] = {
            "case_id": case_id,
            "incident_id": f"inc_{case_id}",
            "title": f"Enterprise telemetry anomaly window task {task_index}",
            "severity": "p0",
            "started_at": started_iso,
            "primary_urn": primary_urn,
            "alert_codes": alert_codes,
            "telemetry": {
                "source_schema": "openrca_enterprise",
                "ingestion_stats": {
                    "rows_cap_per_csv": max_rows_per_csv,
                    "rows_read": rows_read_by_modality,
                    "malformed_rows_skipped": malformed_rows_skipped,
                    "truncated": bool(truncated_files),
                    "truncated_files": sorted(truncated_files),
                },
                "analysis_window_split_epoch": split_epoch,
                "metrics_summary": service_metric_stats,
                "anomalous_metrics": anomalous_metrics[:12],
                "trace_stats": trace_stats,
                "log_stats": log_stats,
                "post_error_messages": dict(post_err_msgs_by_urn),
                "topology_neighbors": sorted(node_set),
                "topology_edges": topology_edges,
            },
            "evidence_items": evidence_items,
        }

        adjacency: dict[str, list[str]] = defaultdict(list)
        for src, dst in sorted(edge_set):
            adjacency[src].append(dst)
        path = _shortest_path(adjacency, primary_urn, root_cause_urn)
        expected_edges: list[dict[str, str]] = []
        if len(path) >= 2:
            for src, dst in zip(path, path[1:], strict=False):
                codes = trace_stats.get(src, {}).get("status_5xx_codes_post", []) + trace_stats.get(
                    dst, {}
                ).get("status_5xx_codes_post", [])
                msgs = post_err_msgs_by_urn.get(src, []) + post_err_msgs_by_urn.get(dst, [])
                rel = classify_propagation_relation(status_codes=codes, error_messages=msgs)
                expected_edges.append({"from_urn": src, "to_urn": dst, "relation": rel})

        ground_truth: dict[str, Any] = {
            "case_id": case_id,
            "task_index": task_index,
            "source_dataset": dataset_dir.name,
            "component": component,
            "reason": reason,
            "occurrence_datetime": occurrence_dt,
            "root_cause_urn": root_cause_urn,
            "root_cause_summary": (
                f"Root cause component {component} failed with {reason} at {occurrence_dt}."
            ),
            "expected_edges": expected_edges,
            "expected_refuted_ids": ["H_DECOY"],
        }
        cases.append((observation_case, ground_truth))

    return cases


load_openrca_dir = load_openrca_cases
