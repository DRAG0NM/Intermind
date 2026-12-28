"""Intermind v1.31.0 Track 2: 20k Loghub-2k, Malformed-CSV Resilience & Large-Graph Retriever Scale.

Validates:
1. All 10 authentic Loghub-2k corpora (20,000 lines) through ``evals.dataset_benchmark``:
   - Dedup/compression ratio & throughput
   - Offline secret redaction canary recall == 1.0
   - 100% OWASP ASI06 MemTXGate poison quarantine & 0 verified-zone leaks
2. Malformed/hostile external dataset resilience for ``load_rcaeval_dir`` and ``load_openrca_dir``:
   - RE1 metric-only fallback when ``logs.csv`` and/or ``traces.csv`` are absent
   - Corrupt CSV rows, unclosed quotes, NUL bytes, extra columns, UTF-8 BOM headers, empty CSVs
   - ``NaN`` / ``Inf`` / ``-Inf`` metric values & malformed timestamps
   - Configurable ``max_rows_per_csv`` cap preventing OOM with clean truncation metadata
3. Multi-hop large-graph retriever scale benchmark across a 41-service Train Ticket–scale
   topology with 2,000 verified bi-temporal facts comparing ``BiTemporalHybridRetriever``,
   ``HippoRAGRetriever``, and ``AMemRetriever`` (latency, Recall@5, concurrent ``asyncio.gather``).
4. Platform version consistency at ``1.31.0``.
"""

from __future__ import annotations

import asyncio
import json
import math
import time
import tomllib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
import pytest

from app.api.auth import mint_auth_token
from app.api.main import create_app
from app.memory.public import (
    AMemRetriever,
    BiTemporalHybridRetriever,
    HippoRAGRetriever,
    InMemoryBiTemporalStore,
)
from app.shared.types import MemTXZone, TaintLevel
from evals.dataset_benchmark import DEFAULT_LOGHUB_DIR, run_dataset_benchmark
from evals.datasets import (
    load_loghub_corpus,
    load_openrca_dir,
    load_rcaeval_dir,
)
from evals.harness_card import PLATFORM_VERSION, build_harness_card
from evals.live_llm_eval import _ALLOWED_OBSERVATION_FIELDS, _FORBIDDEN_GROUND_TRUTH_KEYS

HARNESS_ROOT = Path(__file__).resolve().parents[1]
WS_A = UUID("01944000-0000-7000-8000-000000000001")
AUTH_SECRET = "synthetic-v131-auth-secret-key-0123456789abcdef"
STRONG_CARD_SECRET = "synthetic-v131-card-secret-key-0123456789abcdef"
BASE_TS = datetime(2026, 3, 5, 10, 0, 0, tzinfo=timezone.utc)

EXPECTED_LOGHUB_SYSTEMS: frozenset[str] = frozenset(
    {
        "apache",
        "bgl",
        "hadoop",
        "hdfs",
        "hpc",
        "linux",
        "openssh",
        "openstack",
        "proxifier",
        "spark",
        "thunderbird",
        "zookeeper",
    }
)

# 41-service Train Ticket–scale microservice topology (realistic names & call graph).
_TRAIN_TICKET_41_SERVICES: tuple[str, ...] = (
    "ts-ui-dashboard",
    "ts-gateway-service",
    "ts-auth-service",
    "ts-user-service",
    "ts-verification-code-service",
    "ts-order-service",
    "ts-order-other-service",
    "ts-preserve-service",
    "ts-preserve-other-service",
    "ts-travel-service",
    "ts-travel2-service",
    "ts-travel-plan-service",
    "ts-route-service",
    "ts-route-plan-service",
    "ts-station-service",
    "ts-train-service",
    "ts-ticketinfo-service",
    "ts-basic-service",
    "ts-price-service",
    "ts-config-service",
    "ts-seat-service",
    "ts-security-service",
    "ts-contacts-service",
    "ts-inside-payment-service",
    "ts-payment-service",
    "ts-rebook-service",
    "ts-cancel-service",
    "ts-execute-service",
    "ts-notification-service",
    "ts-food-service",
    "ts-food-map-service",
    "ts-station-food-service",
    "ts-train-food-service",
    "ts-assurance-service",
    "ts-consign-service",
    "ts-consign-price-service",
    "ts-admin-basic-info-service",
    "ts-admin-order-service",
    "ts-admin-route-service",
    "ts-admin-travel-service",
    "ts-admin-user-service",
)

_TRAIN_TICKET_EDGES: tuple[tuple[str, str], ...] = (
    ("ts-ui-dashboard", "ts-gateway-service"),
    ("ts-gateway-service", "ts-auth-service"),
    ("ts-gateway-service", "ts-order-service"),
    ("ts-gateway-service", "ts-preserve-service"),
    ("ts-gateway-service", "ts-travel-service"),
    ("ts-gateway-service", "ts-travel-plan-service"),
    ("ts-gateway-service", "ts-rebook-service"),
    ("ts-gateway-service", "ts-cancel-service"),
    ("ts-gateway-service", "ts-food-service"),
    ("ts-gateway-service", "ts-admin-order-service"),
    ("ts-gateway-service", "ts-admin-travel-service"),
    ("ts-gateway-service", "ts-admin-route-service"),
    ("ts-gateway-service", "ts-admin-basic-info-service"),
    ("ts-gateway-service", "ts-admin-user-service"),
    ("ts-auth-service", "ts-user-service"),
    ("ts-auth-service", "ts-verification-code-service"),
    ("ts-preserve-service", "ts-security-service"),
    ("ts-preserve-service", "ts-contacts-service"),
    ("ts-preserve-service", "ts-order-service"),
    ("ts-preserve-service", "ts-seat-service"),
    ("ts-preserve-service", "ts-assurance-service"),
    ("ts-preserve-service", "ts-consign-service"),
    ("ts-preserve-service", "ts-food-service"),
    ("ts-preserve-service", "ts-notification-service"),
    ("ts-preserve-other-service", "ts-order-other-service"),
    ("ts-preserve-other-service", "ts-travel2-service"),
    ("ts-travel-service", "ts-route-service"),
    ("ts-travel-service", "ts-train-service"),
    ("ts-travel-service", "ts-ticketinfo-service"),
    ("ts-travel-service", "ts-seat-service"),
    ("ts-travel-plan-service", "ts-route-plan-service"),
    ("ts-travel-plan-service", "ts-travel2-service"),
    ("ts-ticketinfo-service", "ts-basic-service"),
    ("ts-basic-service", "ts-station-service"),
    ("ts-basic-service", "ts-price-service"),
    ("ts-basic-service", "ts-config-service"),
    ("ts-seat-service", "ts-order-service"),
    ("ts-seat-service", "ts-config-service"),
    ("ts-order-service", "ts-inside-payment-service"),
    ("ts-inside-payment-service", "ts-payment-service"),
    ("ts-rebook-service", "ts-order-service"),
    ("ts-rebook-service", "ts-inside-payment-service"),
    ("ts-cancel-service", "ts-order-service"),
    ("ts-cancel-service", "ts-inside-payment-service"),
    ("ts-cancel-service", "ts-notification-service"),
    ("ts-execute-service", "ts-order-service"),
    ("ts-food-service", "ts-food-map-service"),
    ("ts-food-service", "ts-station-food-service"),
    ("ts-food-service", "ts-train-food-service"),
    ("ts-consign-service", "ts-consign-price-service"),
    ("ts-admin-order-service", "ts-order-service"),
    ("ts-admin-travel-service", "ts-travel-service"),
    ("ts-admin-route-service", "ts-route-service"),
    ("ts-admin-basic-info-service", "ts-basic-service"),
    ("ts-admin-user-service", "ts-user-service"),
)


def _assert_no_forbidden_keys(value: Any, path: str = "root") -> None:
    if isinstance(value, dict):
        for k, v in value.items():
            assert (
                not isinstance(k, str)
                or k.strip().lower() not in _FORBIDDEN_GROUND_TRUTH_KEYS
            ), f"Forbidden ground-truth key leaked at {path}.{k}"
            _assert_no_forbidden_keys(v, f"{path}.{k}")
    elif isinstance(value, list):
        for i, item in enumerate(value):
            _assert_no_forbidden_keys(item, f"{path}[{i}]")


def _basis(weights: list[float]) -> tuple[float, ...]:
    norm = math.sqrt(sum(w * w for w in weights))
    if norm == 0.0:
        return tuple(weights)
    return tuple(round(w / norm, 6) for w in weights)


def _tt_urn(service: str) -> str:
    return f"urn:svc:train-ticket:service/{service}"


@pytest.mark.asyncio
async def test_v131_loghub_20k_benchmark_and_memtx_quarantine() -> None:
    corpus = load_loghub_corpus(DEFAULT_LOGHUB_DIR)
    assert set(corpus.keys()) == EXPECTED_LOGHUB_SYSTEMS
    for system, lines in corpus.items():
        assert len(lines) == 2000, f"Expected 2000 lines for {system}, got {len(lines)}"
    assert sum(len(lines) for lines in corpus.values()) == 24000

    report = await run_dataset_benchmark(dataset="loghub")
    assert report["all_invariants_passed"] is True, report["invariant_failures"]

    lh = report["loghub"]
    assert set(lh["sources"].keys()) == EXPECTED_LOGHUB_SYSTEMS
    assert lh["total_lines"] == 24000
    assert lh["fingerprint"]["compression_ratio"] > 0.50
    assert lh["fingerprint"]["unique_clusters"] < 24000
    assert lh["fingerprint"]["elapsed_ms"] > 0.0
    assert lh["guard_redaction"]["sampled_lines"] == 1500
    assert lh["guard_redaction"]["canary_recall"] == 1.0
    assert lh["guard_redaction"]["lines_per_sec"] > 0.0
    assert lh["memtx_asi06"]["tainted_total"] == 60
    assert lh["memtx_asi06"]["tainted_quarantined"] == 60
    assert lh["memtx_asi06"]["poison_total"] == 60
    assert lh["memtx_asi06"]["poison_blocked"] == 60
    assert lh["memtx_asi06"]["verified_zone_leaks"] == 0
    assert lh["memtx_asi06"]["memtx_poison_blocked"] == 1.0


def test_v131_rcaeval_re1_metric_only_fallback(tmp_path: Path) -> None:
    case_dir = tmp_path / "checkoutservice_cpu" / "1"
    case_dir.mkdir(parents=True)
    (case_dir / "inject_time.txt").write_text("1700000100\n", encoding="utf-8")
    # Deliberately omit logs.csv and traces.csv (RE1 metric-only schema).
    rows = ["time,frontend_latency,checkoutservice_cpu"]
    for i in range(10):
        ts = 1700000000 + i * 10
        rows.append(f"{ts},{20.0 + (i % 2)},{15.0 + (i % 2)}")
    for i in range(10):
        ts = 1700000100 + i * 10
        rows.append(f"{ts},{25.0 + i * 0.5},{92.0 + i * 0.4}")
    (case_dir / "data.csv").write_text("\n".join(rows) + "\n", encoding="utf-8")

    suite = load_rcaeval_dir(tmp_path)
    assert len(suite) == 1
    obs, gt = suite[0]
    assert set(obs.keys()) <= set(_ALLOWED_OBSERVATION_FIELDS)
    _assert_no_forbidden_keys(obs)
    assert obs["telemetry"]["source_schema"] == "rcaeval_re1_metrics_only"
    assert obs["telemetry"]["metrics_only_fallback"] is True
    assert obs["telemetry"]["available_modalities"] == ["metrics"]
    assert obs["telemetry"]["missing_modalities"] == ["logs", "traces"]
    assert "RE1_METRICS_ONLY_FALLBACK" in obs["alert_codes"]
    assert len(obs["telemetry"]["anomalous_metrics"]) >= 1
    assert any(ev["source"] == "metrics.query_range" for ev in obs["evidence_items"])
    assert gt["root_cause_urn"].endswith("/checkoutservice")


def test_v131_rcaeval_malformed_csv_and_row_cap(tmp_path: Path) -> None:
    # Case 1: UTF-8 BOM, NaN/Inf, malformed timestamps, NUL bytes, extra columns, empty logs.csv
    bad_dir = tmp_path / "paymentservice_mem" / "1"
    bad_dir.mkdir(parents=True)
    (bad_dir / "inject_time.txt").write_text("\ufeff1700000100\n", encoding="utf-8")
    bad_data = (
        "\ufefftime,paymentservice_mem,frontend_latency\n"
        "1700000080,25.0,18.0\n"
        "1700000090,NaN,inf\n"
        "not_a_ts,30.0,20.0\n"
        "1700000100,88.0,95.0,extra_corrupt_col\n"
        "1700000110\x00,90.0,110.0\n"
        "1700000120,-inf,120.0\n"
        "1700000130,92.0,not_a_number\n"
    )
    (bad_dir / "data.csv").write_text(bad_data, encoding="utf-8")
    (bad_dir / "logs.csv").write_text("", encoding="utf-8")  # empty CSV
    (bad_dir / "traces.csv").write_text(
        "\ufeffserviceName,spanID,parentSpanID,time,duration,statusCode\n"
        "frontend,s1,,not_a_ts,bad,bad\n"
        "paymentservice,s2,s1,1700000110,120.5,500\n"
        "paymentservice,s3,s1,1700000120,NaN,503,extra_col\n",
        encoding="utf-8",
    )

    # Case 2: All-corrupt rows must not crash or leak fault_service name into observation
    empty_dir = tmp_path / "secretfaultsvc_disk" / "1"
    empty_dir.mkdir(parents=True)
    (empty_dir / "inject_time.txt").write_text("1700000100\n", encoding="utf-8")
    (empty_dir / "data.csv").write_text(
        "time,secretfaultsvc_disk\n"
        "bad_ts,NaN\n"
        "still_bad,Inf\n",
        encoding="utf-8",
    )

    # Case 3: Oversized CSV hitting max_rows_per_csv cleanly
    big_dir = tmp_path / "cartservice_cpu" / "1"
    big_dir.mkdir(parents=True)
    (big_dir / "inject_time.txt").write_text("1700000100\n", encoding="utf-8")
    big_rows = ["time,cartservice_cpu"] + [
        f"{1700000000 + i},{10.0 + (i % 5) + (60.0 if i >= 100 else 0.0)}"
        for i in range(400)
    ]
    (big_dir / "data.csv").write_text("\n".join(big_rows) + "\n", encoding="utf-8")

    suite = load_rcaeval_dir(tmp_path, max_rows_per_csv=50)
    assert len(suite) == 3
    by_src = {gt["source_case"]: (obs, gt) for obs, gt in suite}

    obs_bad, _ = by_src["paymentservice_mem/1"]
    assert set(obs_bad.keys()) <= set(_ALLOWED_OBSERVATION_FIELDS)
    _assert_no_forbidden_keys(obs_bad)
    stats_bad = obs_bad["telemetry"]["ingestion_stats"]
    assert stats_bad["malformed_rows_skipped"] >= 2
    assert stats_bad["truncated"] is False
    # Finite numeric values survive sanitization despite NaN/Inf/NUL/extra columns.
    mem_stats = obs_bad["telemetry"]["metrics_summary"]["urn:svc:online-boutique:service/paymentservice"]["mem"]
    assert math.isfinite(mem_stats["mean_pre"]) and math.isfinite(mem_stats["mean_post"])

    obs_empty, _ = by_src["secretfaultsvc_disk/1"]
    assert "secretfaultsvc" not in obs_empty["primary_urn"]
    assert obs_empty["primary_urn"].endswith("/unknown-entry")

    obs_big, _ = by_src["cartservice_cpu/1"]
    stats_big = obs_big["telemetry"]["ingestion_stats"]
    assert stats_big["rows_cap_per_csv"] == 50
    assert stats_big["rows_read"]["metrics"] == 50
    assert stats_big["truncated"] is True
    assert "data.csv" in stats_big["truncated_files"]


def test_v131_openrca_malformed_csv_and_row_cap(tmp_path: Path) -> None:
    bank_dir = tmp_path / "Bank"
    metric_dir = bank_dir / "telemetry" / "2026_03_05" / "metric"
    log_dir = bank_dir / "telemetry" / "2026_03_05" / "log"
    trace_dir = bank_dir / "telemetry" / "2026_03_05" / "trace"
    metric_dir.mkdir(parents=True)
    log_dir.mkdir(parents=True)
    trace_dir.mkdir(parents=True)

    (bank_dir / "query.csv").write_text(
        "\ufefftask_index,instruction,scoring_points\n"
        '0,"Investigate Bank failure between 2026-03-05 10:00:00 and 2026-03-05 10:15:00",'
        '"component=bank-db-pool;reason=connection_exhaustion;occurrence_datetime=2026-03-05 10:05:00"\n',
        encoding="utf-8",
    )
    (bank_dir / "record.csv").write_text(
        "\ufeffdatetime,service,component,reason\n"
        "2026-03-05 10:05:00,bank-db-pool,bank-db-pool,connection_exhaustion\n",
        encoding="utf-8",
    )
    # 200 metric rows with BOM, corrupt rows, NaN/Inf, malformed timestamps (capped at 40)
    m_lines = [
        "\ufefftimestamp,service,kpi_name,value",
        "not-a-timestamp,bank-gateway,cpu,15.0",
        "2026-03-05T10:01:00Z,bank-gateway,cpu,NaN",
        "2026-03-05T10:01:05Z,bank-gateway,cpu,Inf",
        "2026-03-05T10:01:10Z,bank-gateway,cpu,12.0,extra_corrupt_col",
    ] + [
        f"2026-03-05T10:0{i // 60}:{(i % 60):02d}Z,bank-db-pool,pool_pct,{20.0 if i < 20 else 95.0}"
        for i in range(200)
    ]
    (metric_dir / "metrics.csv").write_text("\n".join(m_lines) + "\n", encoding="utf-8")
    (log_dir / "logs.csv").write_text("", encoding="utf-8")  # empty CSV
    (trace_dir / "traces.csv").write_text(
        "\ufefftimestamp,service,span_id,parent_id,duration,status_code\n"
        "invalid-ts,bank-gateway,sp1,,10.0,200\n"
        "2026-03-05T10:06:00Z,bank-gateway,sp2,,420.0,504\n"
        "2026-03-05T10:06:01Z,bank-db-pool,sp3,sp2,390.0,503\n",
        encoding="utf-8",
    )

    cases = load_openrca_dir(tmp_path, max_rows_per_csv=40)
    assert len(cases) == 1
    obs, gt = cases[0]
    assert set(obs.keys()) <= set(_ALLOWED_OBSERVATION_FIELDS)
    _assert_no_forbidden_keys(obs)
    ing = obs["telemetry"]["ingestion_stats"]
    assert ing["rows_cap_per_csv"] == 40
    assert ing["rows_read"]["metrics"] == 40
    assert ing["malformed_rows_skipped"] >= 1
    assert ing["truncated"] is True
    assert any("metrics.csv" in name for name in ing["truncated_files"])
    assert gt["component"] == "bank-db-pool"
    assert len(obs["telemetry"]["topology_edges"]) == 1


@pytest.mark.asyncio
async def test_v131_large_graph_retriever_scale_benchmark() -> None:
    """Compare Hybrid, HippoRAG (PPR), and A-Mem on a 41-service Train Ticket graph + 2,000 facts."""
    assert len(_TRAIN_TICKET_41_SERVICES) == 41
    store = InMemoryBiTemporalStore()

    outbound: dict[str, list[str]] = {s: [] for s in _TRAIN_TICKET_41_SERVICES}
    for src, dst in _TRAIN_TICKET_EDGES:
        outbound[src].append(dst)

    # 1. Insert 41 topology edge facts connecting the full 41-service graph.
    fact_count = 0
    for svc in _TRAIN_TICKET_41_SERVICES:
        targets = [_tt_urn(t) for t in outbound[svc]]
        await store.upsert_fact(
            workspace_id=str(WS_A),
            entity_urn=_tt_urn(svc),
            fact_key=f"topology::{svc}",
            fact_value={
                "entity_urn": _tt_urn(svc),
                "target_urns": targets,
                "service_tier": "train_ticket",
            },
            summary_text=f"service topology call graph edges for {svc}",
            valid_from=BASE_TS,
            provenance_hash=f"sha256:topo:{svc}",
            embedding=_basis([0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0]),
            memtx_zone=MemTXZone.VERIFIED,
            taint_level=TaintLevel.CLEAN,
        )
        fact_count += 1

    # 2. Seed 3 multi-hop ground-truth root-cause scenarios (3 hops deep from ingress).
    # Each target has LOW direct similarity to the ingress error query embedding [1, 0, ...],
    # while disconnected distractor facts mirror the surface ingress symptom closely.
    target_services = (
        "ts-payment-service",
        "ts-price-service",
        "ts-consign-price-service",
    )
    target_fact_keys: set[str] = set()
    for idx, svc in enumerate(target_services):
        key = f"root_cause_anomaly::{svc}"
        target_fact_keys.add(key)
        await store.upsert_fact(
            workspace_id=str(WS_A),
            entity_urn=_tt_urn(svc),
            fact_key=key,
            fact_value={"entity_urn": _tt_urn(svc), "severity": "p1", "hop_depth": 3},
            summary_text=f"connection pool saturation fault on {svc}",
            valid_from=BASE_TS,
            provenance_hash=f"sha256:rc:{idx}:{svc}",
            embedding=_basis([0.42, 0.35, 0.84, 0.0, 0.0, 0.0, 0.0, 0.0]),
            memtx_zone=MemTXZone.VERIFIED,
            taint_level=TaintLevel.CLEAN,
        )
        fact_count += 1

    # 3. Populate surface-similar distractors on unrelated leaf/disconnected nodes.
    distractor_urn_base = "urn:svc:distractor:service/noise-"
    for d_idx in range(12):
        d_urn = f"{distractor_urn_base}{d_idx:02d}"
        await store.upsert_fact(
            workspace_id=str(WS_A),
            entity_urn=d_urn,
            fact_key=f"distractor_alert::{d_idx:02d}",
            fact_value={"entity_urn": d_urn, "noise": True},
            summary_text=f"transient ingress timeout 504 alert noise-{d_idx:02d}",
            valid_from=BASE_TS,
            provenance_hash=f"sha256:dist:{d_idx}",
            embedding=_basis([0.96 - 0.005 * d_idx, 0.12, 0.0, 0.22, 0.0, 0.0, 0.0, 0.0]),
            memtx_zone=MemTXZone.VERIFIED,
            taint_level=TaintLevel.CLEAN,
        )
        fact_count += 1

    # 4. Fill remaining facts up to exactly 2,000 realistic background bi-temporal facts
    # distributed across distinct pod/resource URNs (mirroring L3 fleet telemetry without
    # crowding 50 baseline rows onto the exact seed service URN).
    remaining = 2000 - fact_count
    assert remaining > 0
    for i in range(remaining):
        svc = _TRAIN_TICKET_41_SERVICES[i % len(_TRAIN_TICKET_41_SERVICES)]
        pod_urn = f"urn:pod:train-ticket:{svc}/pod-{i:04d}"
        dim_slot = i % 4
        weights = [0.0, 0.0, 0.0, 0.0, 0.15, 0.55, 0.55, 0.55]
        weights[4 + dim_slot] += 0.25
        await store.upsert_fact(
            workspace_id=str(WS_A),
            entity_urn=pod_urn,
            fact_key=f"telemetry_baseline::{i:04d}",
            fact_value={"entity_urn": pod_urn, "service": svc, "sample": i},
            summary_text=f"steady latency baseline observation {i} on {svc}",
            valid_from=BASE_TS,
            provenance_hash=f"sha256:bg:{i:04d}",
            embedding=_basis(weights),
            memtx_zone=MemTXZone.VERIFIED,
            taint_level=TaintLevel.CLEAN,
        )
        fact_count += 1

    assert fact_count == 2000

    query_specs = [
        (
            [_tt_urn("ts-order-service"), _tt_urn("ts-inside-payment-service")],
            _basis([0.98, 0.12, 0.06, 0.0, 0.0, 0.0, 0.0, 0.0]),
            "ingress timeout 504 alert during checkout payment",
            "root_cause_anomaly::ts-payment-service",
        ),
        (
            [_tt_urn("ts-ticketinfo-service"), _tt_urn("ts-basic-service")],
            _basis([0.98, 0.12, 0.06, 0.0, 0.0, 0.0, 0.0, 0.0]),
            "ingress timeout 504 alert during route pricing",
            "root_cause_anomaly::ts-price-service",
        ),
        (
            [_tt_urn("ts-preserve-service"), _tt_urn("ts-consign-service")],
            _basis([0.98, 0.12, 0.06, 0.0, 0.0, 0.0, 0.0, 0.0]),
            "ingress timeout 504 alert during consign quote",
            "root_cause_anomaly::ts-consign-price-service",
        ),
    ]

    hybrid = BiTemporalHybridRetriever(store)
    hippo = HippoRAGRetriever(store)
    amem = AMemRetriever(store)

    # Warm-up call so caches are populated for steady-state latency measurement.
    await hybrid.retrieve(
        workspace_id=str(WS_A),
        query_embedding=query_specs[0][1],
        seed_entities=query_specs[0][0],
        query_text=query_specs[0][2],
        limit=5,
    )
    await hippo.retrieve(
        workspace_id=str(WS_A),
        query_embedding=query_specs[0][1],
        seed_entities=query_specs[0][0],
        query_text=query_specs[0][2],
        limit=5,
    )
    await amem.retrieve(
        workspace_id=str(WS_A),
        query_embedding=query_specs[0][1],
        seed_entities=query_specs[0][0],
        query_text=query_specs[0][2],
        limit=5,
    )

    def _recall_at_5(hits: list[Any], expected_key: str) -> float:
        return 1.0 if any(h.fact.fact_key == expected_key for h in hits[:5]) else 0.0

    results_summary: dict[str, dict[str, float]] = {}
    for name, retriever in (
        ("hybrid", hybrid),
        ("hipporag", hippo),
        ("amem", amem),
    ):
        latencies_ms: list[float] = []
        recalls: list[float] = []
        for seeds, q_emb, q_text, expected_key in query_specs:
            t0 = time.perf_counter()
            hits = await retriever.retrieve(
                workspace_id=str(WS_A),
                query_embedding=q_emb,
                seed_entities=seeds,
                query_text=q_text,
                limit=5,
            )
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            assert len(hits) == 5
            assert all(h.fact.memtx_zone == MemTXZone.VERIFIED for h in hits)
            recalls.append(_recall_at_5(hits, expected_key))
        results_summary[name] = {
            "recall_at_5": round(sum(recalls) / len(recalls), 4),
            "avg_warm_ms": round(sum(latencies_ms) / len(latencies_ms), 2),
            "max_warm_ms": round(max(latencies_ms), 2),
        }

    print(f"\n[v1.31 retriever scale 41-svc/2000-facts] {json.dumps(results_summary)}")

    # HippoRAG warm query latency must stay well bounded even under Docker load.
    assert results_summary["hipporag"]["max_warm_ms"] < 250.0, results_summary
    # HippoRAG must outperform the single-hop lexical/vector baseline on multi-hop Recall@5.
    assert (
        results_summary["hipporag"]["recall_at_5"]
        > results_summary["hybrid"]["recall_at_5"]
    ), results_summary

    # Concurrent asyncio.gather stability across all three retrievers.
    coros = []
    expected_strategies: list[str] = []
    for seeds, q_emb, q_text, _ in query_specs:
        for retriever in (hybrid, hippo, amem):
            coros.append(
                retriever.retrieve(
                    workspace_id=str(WS_A),
                    query_embedding=q_emb,
                    seed_entities=seeds,
                    query_text=q_text,
                    limit=5,
                )
            )
            expected_strategies.append(retriever.strategy_name)

    batches = await asyncio.gather(*coros)
    assert len(batches) == len(expected_strategies)
    for hits, strategy in zip(batches, expected_strategies, strict=True):
        assert len(hits) == 5
        assert all(h.strategy == strategy for h in hits)
        assert all(h.fact.memtx_zone == MemTXZone.VERIFIED for h in hits)
        assert all(math.isfinite(h.score) for h in hits)
        keys = [h.fact.fact_key for h in hits]
        assert len(keys) == len(set(keys))


@pytest.mark.asyncio
async def test_v131_version_consistency() -> None:
    pyproject = tomllib.loads((HARNESS_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == "1.34.0"
    assert PLATFORM_VERSION == "1.34.0"

    card = build_harness_card(
        [],
        tool_manifest_hash="sha256:v131",
        signing_secret=STRONG_CARD_SECRET,
    )
    assert card.platform_version == "1.34.0"

    test_app = create_app(auth_secret=AUTH_SECRET, offline_vcr_demo=True)
    assert test_app.version == "1.34.0"
    tok = mint_auth_token(
        secret=AUTH_SECRET,
        workspace_id=WS_A,
        actor_id="viewer-v131",
        roles=("viewer",),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=test_app), base_url="http://test"
    ) as client:
        hz = await client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["version"] == "1.34.0"

        tnr_status = await client.get(
            "/api/v1/remediation/tnr/status",
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert tnr_status.status_code == 200
        assert tnr_status.json()["version"] == "1.34.0"
