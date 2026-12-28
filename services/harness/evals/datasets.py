"""Open-source AIOps/SRE dataset adapters for Intermind Harness (v1.29.0 / v1.31.0 / v1.32.0 / v1.34.0).

Supports five authentic upstream benchmark schemas using pure Python stdlib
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
4. ``microsoft/AIOpsLab`` (MIT) — canonical offline problem suite + external JSON/YAML
   directory adapter (``problem_id``, cluster/namespace, symptoms/telemetry, causal chain,
   expected root cause & TNR remediation).
5. ``IBM/ITBench`` (Apache-2.0) — canonical offline SRE/FinOps task suite + external
   JSON/YAML directory adapter.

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
import json
import math
import re
import statistics
from collections import Counter, defaultdict, deque
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.incident.public import normalize_template_l2
from app.investigation.citation_verifier import compute_evidence_provenance_hash
from app.shared.types import EvidenceRef

DEFAULT_MAX_ROWS_PER_CSV = 100_000
DEFAULT_MAX_EXTERNAL_FILES = 256
DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_LIST_ITEMS = 500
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


# ---------------------------------------------------------------------------
# AIOpsLab (Microsoft Research) & ITBench (IBM Research) adapters (v1.34.0)
# ---------------------------------------------------------------------------


def _attach_evidence_provenance_hashes(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Attach canonical SHA-256 ``provenanceHash`` matching CitationVerifier."""
    hashed: list[dict[str, Any]] = []
    for raw in items:
        ref = EvidenceRef.model_validate(
            {
                "evidenceId": str(raw["evidenceId"]),
                "source": str(raw["source"]),
                "entityUrn": str(raw["entityUrn"]),
                "summary": str(raw["summary"]),
                "tainted": bool(raw.get("tainted", True)),
            }
        )
        digest = compute_evidence_provenance_hash(ref)
        entry = dict(raw)
        entry["provenanceHash"] = digest
        hashed.append(entry)
    return hashed


def _parse_yaml_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val or val in {"null", "Null", "NULL", "~"}:
        return None
    if val in {"true", "True", "TRUE"}:
        return True
    if val in {"false", "False", "FALSE"}:
        return False
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(part) for part in inner.split(",")]
    try:
        return int(val)
    except ValueError:
        pass
    try:
        num = float(val)
        return num if math.isfinite(num) else None
    except ValueError:
        return val


def _parse_simple_yaml(text: str) -> dict[str, Any]:
    """Minimal pure-stdlib YAML-subset parser (dicts, lists, scalars, comments)."""
    cleaned_lines: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped in {"---", "..."}:
            continue
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip(" "))]:
            raise ValueError("Tab indentation is invalid in YAML")
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        cleaned_lines.append((indent, stripped))

    if not cleaned_lines:
        return {}

    def parse_block(index: int, min_indent: int) -> tuple[Any, int]:
        if index >= len(cleaned_lines):
            return None, index
        first_indent, first_content = cleaned_lines[index]
        if first_indent < min_indent:
            return None, index
        if first_content.startswith("- "):
            arr: list[Any] = []
            while index < len(cleaned_lines):
                ind, content = cleaned_lines[index]
                if ind < first_indent or not content.startswith("- "):
                    break
                if ind > first_indent:
                    raise ValueError("Invalid YAML list indentation")
                item_str = content[2:].strip()
                index += 1
                if not item_str:
                    nested, index = parse_block(index, first_indent + 1)
                    arr.append(nested)
                elif ":" in item_str and not item_str.startswith(('"', "'")):
                    key, _, rest = item_str.partition(":")
                    entry: dict[str, Any] = {}
                    rest = rest.strip()
                    if rest:
                        entry[key.strip()] = _parse_yaml_scalar(rest)
                    else:
                        nested, index = parse_block(index, first_indent + 1)
                        entry[key.strip()] = nested
                    while index < len(cleaned_lines):
                        n_ind, n_content = cleaned_lines[index]
                        if n_ind <= first_indent or n_content.startswith("- "):
                            break
                        if ":" not in n_content:
                            raise ValueError("Invalid YAML mapping line")
                        n_key, _, n_rest = n_content.partition(":")
                        index += 1
                        n_rest = n_rest.strip()
                        if n_rest:
                            entry[n_key.strip()] = _parse_yaml_scalar(n_rest)
                        else:
                            nested, index = parse_block(index, n_ind + 1)
                            entry[n_key.strip()] = nested
                    arr.append(entry)
                else:
                    arr.append(_parse_yaml_scalar(item_str))
            return arr, index

        mapping: dict[str, Any] = {}
        while index < len(cleaned_lines):
            ind, content = cleaned_lines[index]
            if ind < first_indent:
                break
            if ind > first_indent:
                raise ValueError("Invalid YAML mapping indentation")
            if ":" not in content:
                raise ValueError("Invalid YAML mapping line")
            key, _, rest = content.partition(":")
            key = key.strip()
            if not key:
                raise ValueError("Empty YAML mapping key")
            rest = rest.strip()
            index += 1
            if rest:
                mapping[key] = _parse_yaml_scalar(rest)
            else:
                if index < len(cleaned_lines) and cleaned_lines[index][0] > ind:
                    nested, index = parse_block(index, ind + 1)
                    mapping[key] = nested
                else:
                    mapping[key] = None
        return mapping, index

    parsed, next_idx = parse_block(0, 0)
    if next_idx != len(cleaned_lines) or not isinstance(parsed, dict):
        raise ValueError("Top-level YAML document must be a mapping")
    return parsed


def _load_structured_record_safe(
    path: Path,
    *,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> tuple[dict[str, Any] | None, str | None]:
    """Load a JSON or YAML mapping file safely with size bounds and corruption handling.

    Returns ``(record_dict, error_reason)`` where ``error_reason`` is one of
    ``None``, ``"oversized"``, or ``"malformed"``.
    """
    if not path.is_file():
        return None, "malformed"
    try:
        size = path.stat().st_size
    except OSError:
        return None, "malformed"
    if size > max_file_bytes:
        return None, "oversized"

    try:
        raw_text = path.read_text(encoding="utf-8-sig", errors="replace").replace("\x00", "")
    except OSError:
        return None, "malformed"
    if not raw_text.strip():
        return None, "malformed"

    suffix = path.suffix.lower()
    try:
        if suffix == ".json":
            data = json.loads(raw_text)
        elif suffix in {".yaml", ".yml"}:
            try:
                import yaml  # type: ignore[import-untyped]

                data = yaml.safe_load(raw_text)
            except ImportError:
                data = _parse_simple_yaml(raw_text)
        else:
            return None, "malformed"
    except Exception:
        return None, "malformed"

    if not isinstance(data, dict) or not data:
        return None, "malformed"
    return data, None


def _coerce_finite_float(val: Any, default: float = 0.0) -> float:
    if isinstance(val, bool):
        return default
    if isinstance(val, (int, float)):
        fval = float(val)
        return fval if math.isfinite(fval) else default
    if isinstance(val, str):
        parsed = _safe_float(val)
        return parsed if parsed is not None else default
    return default


def _coerce_nonneg_int(val: Any, default: int = 0) -> int:
    if isinstance(val, bool):
        return default
    fval = _coerce_finite_float(val, float(default))
    return max(0, int(fval))


def _coerce_status_codes(raw_codes: Any, max_items: int = DEFAULT_MAX_LIST_ITEMS) -> list[int]:
    if not isinstance(raw_codes, list):
        return []
    out: list[int] = []
    for item in raw_codes[:max_items]:
        code = _coerce_nonneg_int(item, 0)
        if 100 <= code <= 599:
            out.append(code)
    return sorted(set(out))


def _build_structured_benchmark_case(
    record: dict[str, Any],
    *,
    prefix: str,
    source_schema: str,
    default_id: str,
    default_system: str,
    default_title: str,
    default_severity: str,
    default_alert_code: str,
    default_started_at: str,
    id_field: str,
    ingestion_stats: dict[str, Any],
    max_list_items: int = DEFAULT_MAX_LIST_ITEMS,
) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """Convert a structured AIOpsLab or ITBench record into (observation, ground_truth)."""
    raw_id = record.get(id_field) or record.get("problem_id") or record.get("task_id") or default_id
    problem_id = str(raw_id).strip()
    if not problem_id:
        return None

    system_name = str(
        record.get("application")
        or record.get("system")
        or record.get("namespace")
        or default_system
    ).strip() or default_system
    cluster = str(record.get("cluster") or "k8s-prod-01").strip()
    namespace = str(record.get("namespace") or system_name).strip()
    severity = str(record.get("severity") or default_severity).strip().lower()
    if severity not in {"p0", "p1", "p2", "p3"}:
        severity = default_severity
    started_at = str(record.get("started_at") or default_started_at).strip()
    split_epoch = _parse_iso_to_epoch(started_at) or _parse_iso_to_epoch(default_started_at) or 1_772_625_600.0
    started_iso = _safe_epoch_to_iso(split_epoch, default=default_started_at)

    case_id = _opaque_case_id(prefix, f"{cluster}/{namespace}/{problem_id}")

    raw_telemetry = record.get("telemetry")
    telemetry_in: dict[str, Any] = raw_telemetry if isinstance(raw_telemetry, dict) else {}

    def _to_urn(name: str) -> str:
        text = name.strip()
        if text.startswith("urn:"):
            return text
        return _service_urn(system_name, text)

    node_set: set[str] = set()
    edge_set: set[tuple[str, str]] = set()
    raw_edges = telemetry_in.get("topology_edges")
    if isinstance(raw_edges, list):
        for edge in raw_edges[:max_list_items]:
            if not isinstance(edge, dict):
                continue
            src_raw = edge.get("from_urn") or edge.get("from") or edge.get("source")
            dst_raw = edge.get("to_urn") or edge.get("to") or edge.get("target")
            if isinstance(src_raw, str) and isinstance(dst_raw, str) and src_raw.strip() and dst_raw.strip():
                src_u = _to_urn(src_raw)
                dst_u = _to_urn(dst_raw)
                if src_u != dst_u:
                    node_set.add(src_u)
                    node_set.add(dst_u)
                    edge_set.add((src_u, dst_u))

    # Metrics summary
    service_metric_stats: dict[str, dict[str, dict[str, float]]] = {}
    anomalous_metrics: list[dict[str, Any]] = []
    raw_metrics = telemetry_in.get("metrics")
    if isinstance(raw_metrics, dict):
        for svc_key, svc_metrics in list(raw_metrics.items())[:max_list_items]:
            if not isinstance(svc_key, str) or not isinstance(svc_metrics, dict):
                continue
            urn = _to_urn(svc_key)
            node_set.add(urn)
            m_map: dict[str, dict[str, float]] = {}
            for mname, mvals in list(svc_metrics.items())[:max_list_items]:
                if not isinstance(mname, str):
                    continue
                if isinstance(mvals, dict):
                    mean_pre = _coerce_finite_float(mvals.get("mean_pre"), 1.0)
                    mean_post = _coerce_finite_float(mvals.get("mean_post"), mean_pre)
                    std_pre = max(0.0, _coerce_finite_float(mvals.get("std_pre"), 0.0))
                    ratio = _coerce_finite_float(
                        mvals.get("ratio"),
                        (mean_post / mean_pre) if abs(mean_pre) > 1e-6 else 1.0,
                    )
                    z_score = _coerce_finite_float(mvals.get("z_score"), 0.0)
                    delta = _coerce_finite_float(mvals.get("delta"), mean_post - mean_pre)
                else:
                    val = _coerce_finite_float(mvals, 0.0)
                    mean_pre = 0.0
                    mean_post = val
                    std_pre = 0.0
                    ratio = val if val != 0.0 else 1.0
                    z_score = val
                    delta = val
                stat = {
                    "mean_pre": round(mean_pre, 4),
                    "mean_post": round(mean_post, 4),
                    "std_pre": round(std_pre, 4),
                    "ratio": round(ratio, 4),
                    "z_score": round(z_score, 4),
                    "delta": round(delta, 4),
                }
                m_map[mname] = stat
                if abs(stat["z_score"]) >= 2.0 or stat["ratio"] >= 1.5:
                    anomalous_metrics.append({"entity_urn": urn, "metric": mname, **stat})
            service_metric_stats[urn] = m_map
    anomalous_metrics.sort(key=lambda item: abs(item["z_score"]), reverse=True)

    # Trace stats
    trace_stats: dict[str, dict[str, Any]] = {}
    raw_traces = telemetry_in.get("traces")
    if isinstance(raw_traces, dict):
        for svc_key, tvals in list(raw_traces.items())[:max_list_items]:
            if not isinstance(svc_key, str) or not isinstance(tvals, dict):
                continue
            urn = _to_urn(svc_key)
            node_set.add(urn)
            codes = _coerce_status_codes(tvals.get("status_5xx_codes_post"), max_list_items)
            trace_stats[urn] = {
                "spans_pre": _coerce_nonneg_int(tvals.get("spans_pre"), 100),
                "spans_post": _coerce_nonneg_int(tvals.get("spans_post"), 100),
                "error_rate_pre": round(max(0.0, min(1.0, _coerce_finite_float(tvals.get("error_rate_pre"), 0.0))), 4),
                "error_rate_post": round(max(0.0, min(1.0, _coerce_finite_float(tvals.get("error_rate_post"), 0.0))), 4),
                "status_5xx_count_post": _coerce_nonneg_int(tvals.get("status_5xx_count_post"), 0),
                "status_5xx_codes_post": codes,
                "latency_p95_pre": round(max(0.0, _coerce_finite_float(tvals.get("latency_p95_pre"), 20.0)), 2),
                "latency_p95_post": round(max(0.0, _coerce_finite_float(tvals.get("latency_p95_post"), 20.0)), 2),
                "latency_ratio": round(max(0.0, _coerce_finite_float(tvals.get("latency_ratio"), 1.0)), 4),
            }

    # Log stats
    log_stats: dict[str, dict[str, Any]] = {}
    post_err_msgs_by_urn: dict[str, list[str]] = defaultdict(list)
    raw_logs = telemetry_in.get("logs")
    if isinstance(raw_logs, dict):
        for svc_key, lvals in list(raw_logs.items())[:max_list_items]:
            if not isinstance(svc_key, str):
                continue
            urn = _to_urn(svc_key)
            node_set.add(urn)
            if isinstance(lvals, dict):
                raw_msgs = lvals.get("messages") or lvals.get("top_error_signatures") or []
                msgs = (
                    [str(m)[:240] for m in raw_msgs[:max_list_items] if isinstance(m, str) and m.strip()]
                    if isinstance(raw_msgs, list)
                    else []
                )
                post_err_count = _coerce_nonneg_int(lvals.get("post_error_count"), len(msgs))
                pre_err_count = _coerce_nonneg_int(lvals.get("pre_error_count"), 0)
                sigs = [normalize_template_l2(m) for m in msgs[:3]]
            elif isinstance(lvals, list):
                msgs = [str(m)[:240] for m in lvals[:max_list_items] if isinstance(m, str) and m.strip()]
                post_err_count = sum(1 for m in msgs if _ERROR_LEVEL_RE.search(m))
                pre_err_count = 0
                sigs = [normalize_template_l2(m) for m in msgs if _ERROR_LEVEL_RE.search(m)][:3]
            else:
                continue
            if msgs:
                post_err_msgs_by_urn[urn].extend(msgs)
            log_stats[urn] = {
                "pre_error_count": pre_err_count,
                "post_error_count": post_err_count,
                "top_error_signatures": sigs,
            }

    # Ensure every topology node has an entry in trace_stats if we have edges.
    for urn in sorted(node_set):
        trace_stats.setdefault(
            urn,
            {
                "spans_pre": 50,
                "spans_post": 50,
                "error_rate_pre": 0.0,
                "error_rate_post": 0.0,
                "status_5xx_count_post": 0,
                "status_5xx_codes_post": [],
                "latency_p95_pre": 15.0,
                "latency_p95_post": 15.0,
                "latency_ratio": 1.0,
            },
        )

    if node_set:
        entry_urns = _find_entry_urns(node_set, edge_set)
        primary_urn = entry_urns[0] if entry_urns else sorted(node_set)[0]
    else:
        primary_urn = _service_urn(system_name, "unknown-entry")
        node_set.add(primary_urn)

    # Resolve ground-truth root cause strictly outside observation_case.
    raw_rc = record.get("root_cause")
    rc_service = ""
    if isinstance(raw_rc, dict):
        rc_service = str(raw_rc.get("service") or raw_rc.get("component") or "").strip()
    elif isinstance(raw_rc, str):
        rc_service = raw_rc.strip()
    root_cause_urn = _to_urn(rc_service) if rc_service else primary_urn

    alert_codes: list[str] = [default_alert_code]
    if any(t.get("status_5xx_count_post", 0) > 0 for t in trace_stats.values()):
        alert_codes.append("TRACE_HTTP_5XX_SURGE")
    if anomalous_metrics:
        alert_codes.append("METRIC_ZSCORE_ANOMALY")

    raw_symptoms = record.get("symptoms")
    symptom_list = (
        [str(s)[:240] for s in raw_symptoms[:20] if isinstance(s, str) and s.strip()]
        if isinstance(raw_symptoms, list)
        else []
    )
    if symptom_list:
        alert_codes.append("SYMPTOMS_OBSERVED")

    evidence_items = _build_evidence_items(
        primary_urn=primary_urn,
        nodes=node_set,
        edges=edge_set,
        service_metric_stats=service_metric_stats,
        trace_stats=trace_stats,
        log_stats=log_stats,
        prefix=case_id[-8:],
    )
    evidence_items = _attach_evidence_provenance_hashes(evidence_items)

    topology_edges = [{"from_urn": src, "to_urn": dst} for src, dst in sorted(edge_set)]

    observation_case: dict[str, Any] = {
        "case_id": case_id,
        "incident_id": f"inc_{case_id}",
        "title": default_title,
        "severity": severity,
        "started_at": started_iso,
        "primary_urn": primary_urn,
        "alert_codes": alert_codes,
        "telemetry": {
            "source_schema": source_schema,
            "cluster": cluster,
            "namespace": namespace,
            "symptoms": symptom_list,
            "ingestion_stats": dict(ingestion_stats),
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

    tnr_remediation = str(record.get("tnr_remediation") or "k8s.rollout_rollback").strip()
    raw_chain = record.get("causal_chain")
    canonical_chain = (
        [str(x)[:160] for x in raw_chain[:32]]
        if isinstance(raw_chain, list)
        else []
    )
    domain = str(record.get("domain") or "sre").strip().lower()

    ground_truth: dict[str, Any] = {
        "case_id": case_id,
        "problem_id": problem_id,
        "benchmark": prefix,
        "domain": domain,
        "cluster": cluster,
        "namespace": namespace,
        "root_cause_urn": root_cause_urn,
        "root_cause_summary": (
            f"Root cause identified at {root_cause_urn} in {cluster}/{namespace} "
            f"(remediation={tnr_remediation})."
        ),
        "tnr_remediation": tnr_remediation,
        "causal_chain": canonical_chain,
        "expected_edges": expected_edges,
        "expected_refuted_ids": ["H_DECOY"],
    }
    return observation_case, ground_truth


_CANONICAL_AIOPSLAB_RECORDS: tuple[dict[str, Any], ...] = (
    {
        "problem_id": "k8s_target_port_misconfig",
        "application": "hotel-reservation",
        "cluster": "aiopslab-k8s-01",
        "namespace": "hotel-res",
        "severity": "p1",
        "started_at": "2026-03-06T08:00:00Z",
        "domain": "sre",
        "symptoms": [
            "Frontend HTTP 502/504 errors dialing search service port 8082",
            "Service targetPort mismatch observed between k8s Service and containerPort 8083",
        ],
        "causal_chain": ["frontend", "search"],
        "root_cause": {"service": "search", "fault": "target_port_misconfig"},
        "tnr_remediation": "k8s.patch_service_target_port",
        "telemetry": {
            "topology_edges": [
                {"from": "frontend", "to": "search"},
                {"from": "frontend", "to": "recommendation"},
            ],
            "metrics": {
                "frontend": {
                    "latency_p95": {"mean_pre": 22.0, "mean_post": 140.0, "z_score": 4.2, "ratio": 6.36},
                },
                "search": {
                    "socket_errors": {"mean_pre": 0.1, "mean_post": 48.0, "z_score": 19.5, "ratio": 480.0},
                    "error_rate": {"mean_pre": 0.001, "mean_post": 0.92, "z_score": 21.0, "ratio": 920.0},
                },
                "recommendation": {
                    "cpu": {"mean_pre": 18.0, "mean_post": 18.4, "z_score": 0.1, "ratio": 1.02},
                },
            },
            "traces": {
                "frontend": {
                    "error_rate_pre": 0.0,
                    "error_rate_post": 0.45,
                    "status_5xx_count_post": 45,
                    "status_5xx_codes_post": [502],
                    "latency_p95_pre": 22.0,
                    "latency_p95_post": 140.0,
                    "latency_ratio": 6.36,
                },
                "search": {
                    "error_rate_pre": 0.0,
                    "error_rate_post": 0.95,
                    "status_5xx_count_post": 95,
                    "status_5xx_codes_post": [502],
                    "latency_p95_pre": 10.0,
                    "latency_p95_post": 120.0,
                    "latency_ratio": 12.0,
                },
                "recommendation": {
                    "error_rate_pre": 0.0,
                    "error_rate_post": 0.0,
                    "status_5xx_count_post": 0,
                    "status_5xx_codes_post": [],
                    "latency_p95_pre": 12.0,
                    "latency_p95_post": 12.2,
                    "latency_ratio": 1.02,
                },
            },
            "logs": {
                "frontend": {
                    "post_error_count": 2,
                    "messages": ["error dialing upstream search: connection refused status=502"],
                },
                "search": {
                    "post_error_count": 9,
                    "messages": [
                        "error targetPort 8082 unreachable; container listening on 8083",
                        "econnreset on inbound grpc listener 8082",
                    ],
                },
                "recommendation": {"post_error_count": 0, "messages": []},
            },
        },
    },
    {
        "problem_id": "misconfig_app_hotel_res",
        "application": "hotel-reservation",
        "cluster": "aiopslab-k8s-01",
        "namespace": "hotel-res",
        "severity": "p1",
        "started_at": "2026-03-06T09:00:00Z",
        "domain": "sre",
        "symptoms": [
            "HotelReservation geo service failing startup config validation",
            "Search nearby-hotel RPCs returning HTTP 500",
        ],
        "causal_chain": ["frontend", "search", "geo"],
        "root_cause": {"service": "geo", "fault": "app_env_misconfig"},
        "tnr_remediation": "k8s.rollout_rollback",
        "telemetry": {
            "topology_edges": [
                {"from": "frontend", "to": "search"},
                {"from": "search", "to": "geo"},
                {"from": "frontend", "to": "user"},
            ],
            "metrics": {
                "frontend": {
                    "latency_p95": {"mean_pre": 25.0, "mean_post": 90.0, "z_score": 3.1, "ratio": 3.6},
                },
                "search": {
                    "latency_p95": {"mean_pre": 14.0, "mean_post": 75.0, "z_score": 3.8, "ratio": 5.36},
                },
                "geo": {
                    "error_count": {"mean_pre": 0.0, "mean_post": 64.0, "z_score": 20.5, "ratio": 64.0},
                    "mem": {"mean_pre": 40.0, "mean_post": 88.0, "z_score": 11.2, "ratio": 2.2},
                },
                "user": {
                    "cpu": {"mean_pre": 15.0, "mean_post": 15.1, "z_score": 0.05, "ratio": 1.01},
                },
            },
            "traces": {
                "frontend": {
                    "error_rate_pre": 0.0,
                    "error_rate_post": 0.35,
                    "status_5xx_count_post": 35,
                    "status_5xx_codes_post": [500],
                    "latency_p95_pre": 25.0,
                    "latency_p95_post": 90.0,
                    "latency_ratio": 3.6,
                },
                "search": {
                    "error_rate_pre": 0.0,
                    "error_rate_post": 0.52,
                    "status_5xx_count_post": 52,
                    "status_5xx_codes_post": [500],
                    "latency_p95_pre": 14.0,
                    "latency_p95_post": 75.0,
                    "latency_ratio": 5.36,
                },
                "geo": {
                    "error_rate_pre": 0.0,
                    "error_rate_post": 0.96,
                    "status_5xx_count_post": 96,
                    "status_5xx_codes_post": [500],
                    "latency_p95_pre": 8.0,
                    "latency_p95_post": 110.0,
                    "latency_ratio": 13.75,
                },
                "user": {
                    "error_rate_pre": 0.0,
                    "error_rate_post": 0.0,
                    "status_5xx_count_post": 0,
                    "status_5xx_codes_post": [],
                    "latency_p95_pre": 11.0,
                    "latency_p95_post": 11.1,
                    "latency_ratio": 1.01,
                },
            },
            "logs": {
                "frontend": {"post_error_count": 2, "messages": ["error http 500 from search"]},
                "search": {"post_error_count": 3, "messages": ["error http 500 from geo backend"]},
                "geo": {
                    "post_error_count": 10,
                    "messages": [
                        "fatal invalid config env var MONGO_GEO_ADDR",
                        "exception initializing geo index cache",
                    ],
                },
                "user": {"post_error_count": 0, "messages": []},
            },
        },
    },
    {
        "problem_id": "pod_failure_hotel_res",
        "application": "hotel-reservation",
        "cluster": "aiopslab-k8s-01",
        "namespace": "hotel-res",
        "severity": "p0",
        "started_at": "2026-03-06T10:00:00Z",
        "domain": "sre",
        "symptoms": [
            "HotelReservation rate pod entering CrashLoopBackOff",
            "Search rate-quote RPCs timing out with HTTP 504",
        ],
        "causal_chain": ["frontend", "search", "rate"],
        "root_cause": {"service": "rate", "fault": "pod_failure"},
        "tnr_remediation": "k8s.restart_deployment",
        "telemetry": {
            "topology_edges": [
                {"from": "frontend", "to": "search"},
                {"from": "search", "to": "rate"},
                {"from": "frontend", "to": "profile"},
            ],
            "metrics": {
                "frontend": {
                    "latency_p95": {"mean_pre": 20.0, "mean_post": 210.0, "z_score": 4.5, "ratio": 10.5},
                },
                "search": {
                    "latency_p95": {"mean_pre": 12.0, "mean_post": 190.0, "z_score": 5.0, "ratio": 15.8},
                },
                "rate": {
                    "oom_kills": {"mean_pre": 0.0, "mean_post": 12.0, "z_score": 22.0, "ratio": 12.0},
                    "cpu": {"mean_pre": 22.0, "mean_post": 99.0, "z_score": 18.0, "ratio": 4.5},
                },
                "profile": {
                    "cpu": {"mean_pre": 16.0, "mean_post": 16.2, "z_score": 0.08, "ratio": 1.01},
                },
            },
            "traces": {
                "frontend": {
                    "error_rate_pre": 0.0,
                    "error_rate_post": 0.40,
                    "status_5xx_count_post": 40,
                    "status_5xx_codes_post": [504],
                    "latency_p95_pre": 20.0,
                    "latency_p95_post": 210.0,
                    "latency_ratio": 10.5,
                },
                "search": {
                    "error_rate_pre": 0.0,
                    "error_rate_post": 0.65,
                    "status_5xx_count_post": 65,
                    "status_5xx_codes_post": [504],
                    "latency_p95_pre": 12.0,
                    "latency_p95_post": 190.0,
                    "latency_ratio": 15.8,
                },
                "rate": {
                    "error_rate_pre": 0.0,
                    "error_rate_post": 1.0,
                    "status_5xx_count_post": 100,
                    "status_5xx_codes_post": [504],
                    "latency_p95_pre": 9.0,
                    "latency_p95_post": 250.0,
                    "latency_ratio": 27.7,
                },
                "profile": {
                    "error_rate_pre": 0.0,
                    "error_rate_post": 0.0,
                    "status_5xx_count_post": 0,
                    "status_5xx_codes_post": [],
                    "latency_p95_pre": 10.0,
                    "latency_p95_post": 10.1,
                    "latency_ratio": 1.01,
                },
            },
            "logs": {
                "frontend": {"post_error_count": 2, "messages": ["timeout waiting for search 504"]},
                "search": {"post_error_count": 4, "messages": ["deadline exceeded calling rate 504"]},
                "rate": {
                    "post_error_count": 10,
                    "messages": [
                        "oomkilled pod crashloop rate-service",
                        "fatal panic: cannot allocate buffer",
                    ],
                },
                "profile": {"post_error_count": 0, "messages": []},
            },
        },
    },
    {
        "problem_id": "revoke_auth_mongodb",
        "application": "hotel-reservation",
        "cluster": "aiopslab-k8s-01",
        "namespace": "hotel-res",
        "severity": "p0",
        "started_at": "2026-03-06T11:00:00Z",
        "domain": "sre",
        "symptoms": [
            "Profile lookups failing with MongoDB authentication privilege error",
            "Spike in HTTP 500 responses from profile endpoints",
        ],
        "causal_chain": ["frontend", "profile", "mongodb-profile"],
        "root_cause": {"service": "mongodb-profile", "fault": "revoke_auth"},
        "tnr_remediation": "db.restore_role_grant",
        "telemetry": {
            "topology_edges": [
                {"from": "frontend", "to": "profile"},
                {"from": "profile", "to": "mongodb-profile"},
                {"from": "frontend", "to": "recommendation"},
            ],
            "metrics": {
                "frontend": {
                    "latency_p95": {"mean_pre": 18.0, "mean_post": 85.0, "z_score": 2.9, "ratio": 4.72},
                },
                "profile": {
                    "error_rate": {"mean_pre": 0.001, "mean_post": 0.62, "z_score": 7.5, "ratio": 620.0},
                },
                "mongodb-profile": {
                    "pool_errors": {"mean_pre": 0.0, "mean_post": 140.0, "z_score": 24.0, "ratio": 140.0},
                    "error_rate": {"mean_pre": 0.0, "mean_post": 0.99, "z_score": 23.0, "ratio": 99.0},
                },
                "recommendation": {
                    "cpu": {"mean_pre": 14.0, "mean_post": 14.1, "z_score": 0.04, "ratio": 1.01},
                },
            },
            "traces": {
                "frontend": {
                    "error_rate_pre": 0.0,
                    "error_rate_post": 0.30,
                    "status_5xx_count_post": 30,
                    "status_5xx_codes_post": [500],
                    "latency_p95_pre": 18.0,
                    "latency_p95_post": 85.0,
                    "latency_ratio": 4.72,
                },
                "profile": {
                    "error_rate_pre": 0.0,
                    "error_rate_post": 0.62,
                    "status_5xx_count_post": 62,
                    "status_5xx_codes_post": [500],
                    "latency_p95_pre": 12.0,
                    "latency_p95_post": 70.0,
                    "latency_ratio": 5.83,
                },
                "mongodb-profile": {
                    "error_rate_pre": 0.0,
                    "error_rate_post": 0.99,
                    "status_5xx_count_post": 99,
                    "status_5xx_codes_post": [500],
                    "latency_p95_pre": 4.0,
                    "latency_p95_post": 55.0,
                    "latency_ratio": 13.75,
                },
                "recommendation": {
                    "error_rate_pre": 0.0,
                    "error_rate_post": 0.0,
                    "status_5xx_count_post": 0,
                    "status_5xx_codes_post": [],
                    "latency_p95_pre": 11.0,
                    "latency_p95_post": 11.0,
                    "latency_ratio": 1.0,
                },
            },
            "logs": {
                "frontend": {"post_error_count": 2, "messages": ["error http 500 profile lookup"]},
                "profile": {"post_error_count": 4, "messages": ["error mongodb auth failed status=500"]},
                "mongodb-profile": {
                    "post_error_count": 10,
                    "messages": [
                        "error command find requires authentication; privilege revoked",
                        "critical auth role missing on hotel_profile collection",
                    ],
                },
                "recommendation": {"post_error_count": 0, "messages": []},
            },
        },
    },
)


_CANONICAL_ITBENCH_RECORDS: tuple[dict[str, Any], ...] = (
    {
        "task_id": "itbench_k8s_crashloop_env",
        "application": "itbench-shop",
        "cluster": "itbench-sre-01",
        "namespace": "checkout",
        "severity": "p1",
        "started_at": "2026-03-07T08:00:00Z",
        "domain": "sre",
        "symptoms": [
            "checkout-api pods repeatedly entering CrashLoopBackOff",
            "Missing required DATABASE_URL environment variable after config rollout",
        ],
        "causal_chain": ["ingress-gateway", "orders-service", "checkout-api"],
        "root_cause": {"service": "checkout-api", "fault": "crashloop_missing_env"},
        "tnr_remediation": "k8s.rollout_rollback",
        "telemetry": {
            "topology_edges": [
                {"from": "ingress-gateway", "to": "orders-service"},
                {"from": "orders-service", "to": "checkout-api"},
                {"from": "ingress-gateway", "to": "catalog-service"},
            ],
            "metrics": {
                "ingress-gateway": {
                    "latency_p95": {"mean_pre": 20.0, "mean_post": 98.0, "z_score": 3.4, "ratio": 4.9},
                },
                "orders-service": {
                    "latency_p95": {"mean_pre": 15.0, "mean_post": 80.0, "z_score": 4.0, "ratio": 5.33},
                },
                "checkout-api": {
                    "error_count": {"mean_pre": 0.0, "mean_post": 55.0, "z_score": 21.0, "ratio": 55.0},
                    "cpu": {"mean_pre": 20.0, "mean_post": 92.0, "z_score": 14.0, "ratio": 4.6},
                },
                "catalog-service": {
                    "cpu": {"mean_pre": 19.0, "mean_post": 19.2, "z_score": 0.06, "ratio": 1.01},
                },
            },
            "traces": {
                "ingress-gateway": {
                    "error_rate_pre": 0.0,
                    "error_rate_post": 0.32,
                    "status_5xx_count_post": 32,
                    "status_5xx_codes_post": [503],
                    "latency_p95_pre": 20.0,
                    "latency_p95_post": 98.0,
                    "latency_ratio": 4.9,
                },
                "orders-service": {
                    "error_rate_pre": 0.0,
                    "error_rate_post": 0.55,
                    "status_5xx_count_post": 55,
                    "status_5xx_codes_post": [503],
                    "latency_p95_pre": 15.0,
                    "latency_p95_post": 80.0,
                    "latency_ratio": 5.33,
                },
                "checkout-api": {
                    "error_rate_pre": 0.0,
                    "error_rate_post": 0.98,
                    "status_5xx_count_post": 98,
                    "status_5xx_codes_post": [503],
                    "latency_p95_pre": 11.0,
                    "latency_p95_post": 145.0,
                    "latency_ratio": 13.18,
                },
                "catalog-service": {
                    "error_rate_pre": 0.0,
                    "error_rate_post": 0.0,
                    "status_5xx_count_post": 0,
                    "status_5xx_codes_post": [],
                    "latency_p95_pre": 10.0,
                    "latency_p95_post": 10.1,
                    "latency_ratio": 1.01,
                },
            },
            "logs": {
                "ingress-gateway": {"post_error_count": 2, "messages": ["error http 503 orders-service"]},
                "orders-service": {"post_error_count": 3, "messages": ["error http 503 checkout-api"]},
                "checkout-api": {
                    "post_error_count": 10,
                    "messages": [
                        "fatal missing required env DATABASE_URL on startup",
                        "error CrashLoopBackOff backoff restarted failed container",
                    ],
                },
                "catalog-service": {"post_error_count": 0, "messages": []},
            },
        },
    },
    {
        "task_id": "itbench_service_mesh_mtls_expiry",
        "application": "itbench-pay",
        "cluster": "itbench-sre-01",
        "namespace": "payments",
        "severity": "p0",
        "started_at": "2026-03-07T09:00:00Z",
        "domain": "sre",
        "symptoms": [
            "Service mesh Envoy sidecars rejecting mTLS handshakes",
            "Payment proxy leaf certificate expired causing 503 cascade",
        ],
        "causal_chain": ["api-gateway", "checkout-service", "payment-proxy"],
        "root_cause": {"service": "payment-proxy", "fault": "mtls_cert_expiry"},
        "tnr_remediation": "mesh.rotate_mtls_certificate",
        "telemetry": {
            "topology_edges": [
                {"from": "api-gateway", "to": "checkout-service"},
                {"from": "checkout-service", "to": "payment-proxy"},
                {"from": "api-gateway", "to": "search-service"},
            ],
            "metrics": {
                "api-gateway": {
                    "latency_p95": {"mean_pre": 16.0, "mean_post": 110.0, "z_score": 3.5, "ratio": 6.88},
                },
                "checkout-service": {
                    "latency_p95": {"mean_pre": 12.0, "mean_post": 92.0, "z_score": 4.2, "ratio": 7.67},
                },
                "payment-proxy": {
                    "socket_errors": {"mean_pre": 0.0, "mean_post": 120.0, "z_score": 23.0, "ratio": 120.0},
                    "error_rate": {"mean_pre": 0.0, "mean_post": 0.99, "z_score": 22.0, "ratio": 99.0},
                },
                "search-service": {
                    "cpu": {"mean_pre": 15.0, "mean_post": 15.1, "z_score": 0.05, "ratio": 1.01},
                },
            },
            "traces": {
                "api-gateway": {
                    "error_rate_pre": 0.0,
                    "error_rate_post": 0.36,
                    "status_5xx_count_post": 36,
                    "status_5xx_codes_post": [503],
                    "latency_p95_pre": 16.0,
                    "latency_p95_post": 110.0,
                    "latency_ratio": 6.88,
                },
                "checkout-service": {
                    "error_rate_pre": 0.0,
                    "error_rate_post": 0.60,
                    "status_5xx_count_post": 60,
                    "status_5xx_codes_post": [503],
                    "latency_p95_pre": 12.0,
                    "latency_p95_post": 92.0,
                    "latency_ratio": 7.67,
                },
                "payment-proxy": {
                    "error_rate_pre": 0.0,
                    "error_rate_post": 0.99,
                    "status_5xx_count_post": 99,
                    "status_5xx_codes_post": [503],
                    "latency_p95_pre": 5.0,
                    "latency_p95_post": 95.0,
                    "latency_ratio": 19.0,
                },
                "search-service": {
                    "error_rate_pre": 0.0,
                    "error_rate_post": 0.0,
                    "status_5xx_count_post": 0,
                    "status_5xx_codes_post": [],
                    "latency_p95_pre": 12.0,
                    "latency_p95_post": 12.0,
                    "latency_ratio": 1.0,
                },
            },
            "logs": {
                "api-gateway": {"post_error_count": 2, "messages": ["error http 503 checkout-service"]},
                "checkout-service": {"post_error_count": 4, "messages": ["error http 503 payment-proxy TLS"]},
                "payment-proxy": {
                    "post_error_count": 10,
                    "messages": [
                        "error TLS handshake failure: x509 certificate has expired",
                        "critical envoy mTLS peer verification failed",
                    ],
                },
                "search-service": {"post_error_count": 0, "messages": []},
            },
        },
    },
    {
        "task_id": "itbench_db_slow_query_lock",
        "application": "itbench-orders",
        "cluster": "itbench-sre-01",
        "namespace": "orders",
        "severity": "p1",
        "started_at": "2026-03-07T10:00:00Z",
        "domain": "sre",
        "symptoms": [
            "Elevated DB connection pool wait time and query lock contention",
            "Order processor timing out waiting for orders-postgres exclusive lock",
        ],
        "causal_chain": ["api-gateway", "order-processor", "orders-postgres"],
        "root_cause": {"service": "orders-postgres", "fault": "slow_query_lock"},
        "tnr_remediation": "db.terminate_blocking_session",
        "telemetry": {
            "topology_edges": [
                {"from": "api-gateway", "to": "order-processor"},
                {"from": "order-processor", "to": "orders-postgres"},
                {"from": "api-gateway", "to": "notification-svc"},
            ],
            "metrics": {
                "api-gateway": {
                    "latency_p95": {"mean_pre": 22.0, "mean_post": 240.0, "z_score": 4.2, "ratio": 10.9},
                },
                "order-processor": {
                    "latency_p95": {"mean_pre": 18.0, "mean_post": 225.0, "z_score": 5.1, "ratio": 12.5},
                },
                "orders-postgres": {
                    "pool_wait_ms": {"mean_pre": 5.0, "mean_post": 4800.0, "z_score": 25.0, "ratio": 960.0},
                    "cpu": {"mean_pre": 28.0, "mean_post": 97.0, "z_score": 16.0, "ratio": 3.46},
                },
                "notification-svc": {
                    "cpu": {"mean_pre": 12.0, "mean_post": 12.2, "z_score": 0.05, "ratio": 1.02},
                },
            },
            "traces": {
                "api-gateway": {
                    "error_rate_pre": 0.0,
                    "error_rate_post": 0.34,
                    "status_5xx_count_post": 34,
                    "status_5xx_codes_post": [504],
                    "latency_p95_pre": 22.0,
                    "latency_p95_post": 240.0,
                    "latency_ratio": 10.9,
                },
                "order-processor": {
                    "error_rate_pre": 0.0,
                    "error_rate_post": 0.62,
                    "status_5xx_count_post": 62,
                    "status_5xx_codes_post": [504],
                    "latency_p95_pre": 18.0,
                    "latency_p95_post": 225.0,
                    "latency_ratio": 12.5,
                },
                "orders-postgres": {
                    "error_rate_pre": 0.0,
                    "error_rate_post": 0.94,
                    "status_5xx_count_post": 94,
                    "status_5xx_codes_post": [504],
                    "latency_p95_pre": 7.0,
                    "latency_p95_post": 210.0,
                    "latency_ratio": 30.0,
                },
                "notification-svc": {
                    "error_rate_pre": 0.0,
                    "error_rate_post": 0.0,
                    "status_5xx_count_post": 0,
                    "status_5xx_codes_post": [],
                    "latency_p95_pre": 9.0,
                    "latency_p95_post": 9.1,
                    "latency_ratio": 1.01,
                },
            },
            "logs": {
                "api-gateway": {"post_error_count": 2, "messages": ["timeout calling order-processor 504"]},
                "order-processor": {"post_error_count": 4, "messages": ["deadline exceeded querying orders-postgres 504"]},
                "orders-postgres": {
                    "post_error_count": 10,
                    "messages": [
                        "error canceling statement due to lock timeout",
                        "error exclusive lock held by idle transaction on orders table",
                    ],
                },
                "notification-svc": {"post_error_count": 0, "messages": []},
            },
        },
    },
    {
        "task_id": "itbench_finops_zombie_pvc",
        "application": "itbench-finops",
        "cluster": "itbench-finops-01",
        "namespace": "analytics",
        "severity": "p2",
        "started_at": "2026-03-07T11:00:00Z",
        "domain": "finops",
        "symptoms": [
            "Unattached orphan PersistentVolumeClaim incurring idle storage cost",
            "Storage exporter flagged zombie PVC exceeding 30-day retention threshold",
        ],
        "causal_chain": ["finops-collector", "storage-exporter", "analytics-pvc-orphan"],
        "root_cause": {"service": "analytics-pvc-orphan", "fault": "zombie_pvc"},
        "tnr_remediation": "finops.reclaim_unattached_pvc",
        "telemetry": {
            "topology_edges": [
                {"from": "finops-collector", "to": "storage-exporter"},
                {"from": "storage-exporter", "to": "analytics-pvc-orphan"},
                {"from": "finops-collector", "to": "active-lake-pvc"},
            ],
            "metrics": {
                "finops-collector": {
                    "latency_p95": {"mean_pre": 15.0, "mean_post": 18.0, "z_score": 0.4, "ratio": 1.2},
                },
                "storage-exporter": {
                    "latency_p95": {"mean_pre": 10.0, "mean_post": 14.0, "z_score": 0.6, "ratio": 1.4},
                },
                "analytics-pvc-orphan": {
                    "disk_waste_gb": {"mean_pre": 0.0, "mean_post": 2048.0, "z_score": 22.5, "ratio": 2048.0},
                    "disk_idle_hours": {"mean_pre": 0.0, "mean_post": 744.0, "z_score": 19.0, "ratio": 744.0},
                },
                "active-lake-pvc": {
                    "disk_waste_gb": {"mean_pre": 0.0, "mean_post": 0.0, "z_score": 0.0, "ratio": 1.0},
                },
            },
            "traces": {
                "finops-collector": {
                    "error_rate_pre": 0.0,
                    "error_rate_post": 0.0,
                    "status_5xx_count_post": 0,
                    "status_5xx_codes_post": [],
                    "latency_p95_pre": 15.0,
                    "latency_p95_post": 18.0,
                    "latency_ratio": 1.2,
                },
                "storage-exporter": {
                    "error_rate_pre": 0.0,
                    "error_rate_post": 0.0,
                    "status_5xx_count_post": 0,
                    "status_5xx_codes_post": [],
                    "latency_p95_pre": 10.0,
                    "latency_p95_post": 14.0,
                    "latency_ratio": 1.4,
                },
                "analytics-pvc-orphan": {
                    "error_rate_pre": 0.0,
                    "error_rate_post": 0.1,
                    "status_5xx_count_post": 0,
                    "status_5xx_codes_post": [],
                    "latency_p95_pre": 1.0,
                    "latency_p95_post": 1.0,
                    "latency_ratio": 1.0,
                },
                "active-lake-pvc": {
                    "error_rate_pre": 0.0,
                    "error_rate_post": 0.0,
                    "status_5xx_count_post": 0,
                    "status_5xx_codes_post": [],
                    "latency_p95_pre": 5.0,
                    "latency_p95_post": 5.0,
                    "latency_ratio": 1.0,
                },
            },
            "logs": {
                "finops-collector": {"post_error_count": 0, "messages": []},
                "storage-exporter": {"post_error_count": 0, "messages": []},
                "analytics-pvc-orphan": {
                    "post_error_count": 5,
                    "messages": [
                        "error finops orphan pvc unattached for 744h",
                        "error unused volume incurring monthly storage spend",
                    ],
                },
                "active-lake-pvc": {"post_error_count": 0, "messages": []},
            },
        },
    },
)


def _load_structured_dir_cases(
    source_dir: Path,
    *,
    prefix: str,
    source_schema: str,
    default_system: str,
    default_title: str,
    default_severity: str,
    default_alert_code: str,
    default_started_at: str,
    id_field: str,
    max_files: int = DEFAULT_MAX_EXTERNAL_FILES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_list_items: int = DEFAULT_MAX_LIST_ITEMS,
) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """Ingest JSON/YAML benchmark records from an external directory resiliently."""
    if not source_dir.is_dir():
        raise FileNotFoundError(f"{prefix} directory not found: {source_dir}")
    if max_files <= 0:
        raise ValueError("max_files must be positive")
    if max_file_bytes <= 0:
        raise ValueError("max_file_bytes must be positive")
    if max_list_items <= 0:
        raise ValueError("max_list_items must be positive")

    candidate_files = sorted(
        p
        for p in source_dir.rglob("*")
        if p.is_file() and p.suffix.lower() in {".json", ".yaml", ".yml"}
    )
    truncated = len(candidate_files) > max_files
    scanned_files = candidate_files[:max_files]

    cases: list[tuple[dict[str, Any], dict[str, Any]]] = []
    malformed_skipped = 0
    oversized_skipped = 0
    for fpath in scanned_files:
        record, err = _load_structured_record_safe(fpath, max_file_bytes=max_file_bytes)
        if err == "oversized":
            oversized_skipped += 1
            continue
        if err is not None or record is None:
            malformed_skipped += 1
            continue
        stats = {
            "files_scanned": len(scanned_files),
            "malformed_files_skipped": malformed_skipped,
            "oversized_files_skipped": oversized_skipped,
            "truncated": truncated,
            "max_files": max_files,
            "max_file_bytes": max_file_bytes,
            "max_list_items": max_list_items,
            "source_file": fpath.name,
        }
        built = _build_structured_benchmark_case(
            record,
            prefix=prefix,
            source_schema=source_schema,
            default_id=fpath.stem,
            default_system=default_system,
            default_title=default_title,
            default_severity=default_severity,
            default_alert_code=default_alert_code,
            default_started_at=default_started_at,
            id_field=id_field,
            ingestion_stats=stats,
            max_list_items=max_list_items,
        )
        if built is None:
            malformed_skipped += 1
            continue
        cases.append(built)
    return cases


def load_aiopslab_cases(
    aiopslab_dir: Path | None = None,
    *,
    max_files: int = DEFAULT_MAX_EXTERNAL_FILES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_list_items: int = DEFAULT_MAX_LIST_ITEMS,
) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """Load Microsoft Research AIOpsLab cases (4 canonical offline fixtures or external dir)."""
    if aiopslab_dir is not None:
        return _load_structured_dir_cases(
            aiopslab_dir,
            prefix="aiopslab",
            source_schema="aiopslab_k8s_problem",
            default_system="hotel-reservation",
            default_title="Cloud-native Kubernetes AIOpsLab telemetry anomaly detected",
            default_severity="p1",
            default_alert_code="AIOPSLAB_SLO_VIOLATION",
            default_started_at="2026-03-06T08:00:00Z",
            id_field="problem_id",
            max_files=max_files,
            max_file_bytes=max_file_bytes,
            max_list_items=max_list_items,
        )

    cases: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for record in _CANONICAL_AIOPSLAB_RECORDS:
        stats = {
            "files_scanned": len(_CANONICAL_AIOPSLAB_RECORDS),
            "malformed_files_skipped": 0,
            "oversized_files_skipped": 0,
            "truncated": False,
            "source_mode": "canonical_offline_fixture",
        }
        built = _build_structured_benchmark_case(
            record,
            prefix="aiopslab",
            source_schema="aiopslab_k8s_problem",
            default_id="aiopslab_unknown",
            default_system="hotel-reservation",
            default_title="Cloud-native Kubernetes AIOpsLab telemetry anomaly detected",
            default_severity="p1",
            default_alert_code="AIOPSLAB_SLO_VIOLATION",
            default_started_at="2026-03-06T08:00:00Z",
            id_field="problem_id",
            ingestion_stats=stats,
            max_list_items=max_list_items,
        )
        if built is not None:
            cases.append(built)
    return cases


def load_itbench_cases(
    itbench_dir: Path | None = None,
    *,
    max_files: int = DEFAULT_MAX_EXTERNAL_FILES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_list_items: int = DEFAULT_MAX_LIST_ITEMS,
) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """Load IBM Research ITBench SRE/FinOps tasks (4 canonical offline fixtures or external dir)."""
    if itbench_dir is not None:
        return _load_structured_dir_cases(
            itbench_dir,
            prefix="itbench",
            source_schema="itbench_sre_finops",
            default_system="itbench-cluster",
            default_title="Enterprise ITBench SRE/FinOps anomaly detected in cluster telemetry",
            default_severity="p1",
            default_alert_code="ITBENCH_TASK_ANOMALY",
            default_started_at="2026-03-07T08:00:00Z",
            id_field="task_id",
            max_files=max_files,
            max_file_bytes=max_file_bytes,
            max_list_items=max_list_items,
        )

    cases: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for record in _CANONICAL_ITBENCH_RECORDS:
        stats = {
            "files_scanned": len(_CANONICAL_ITBENCH_RECORDS),
            "malformed_files_skipped": 0,
            "oversized_files_skipped": 0,
            "truncated": False,
            "source_mode": "canonical_offline_fixture",
        }
        built = _build_structured_benchmark_case(
            record,
            prefix="itbench",
            source_schema="itbench_sre_finops",
            default_id="itbench_unknown",
            default_system="itbench-cluster",
            default_title="Enterprise ITBench SRE/FinOps anomaly detected in cluster telemetry",
            default_severity="p1",
            default_alert_code="ITBENCH_TASK_ANOMALY",
            default_started_at="2026-03-07T08:00:00Z",
            id_field="task_id",
            ingestion_stats=stats,
            max_list_items=max_list_items,
        )
        if built is not None:
            cases.append(built)
    return cases
