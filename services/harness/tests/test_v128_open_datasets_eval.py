"""Tests for Intermind v1.28.0 Track 2: Open-Source Dataset Integration.

Validates:
- Authentic Loghub-2k corpus loading (8,000 real lines across 4 corpora + templates)
- Upstream ``phamquiluan/RCAEval`` RE2/RE3 multi-modal adapter & zero leakage
- Upstream ``microsoft/OpenRCA`` enterprise adapter & zero leakage
- Unified ``evals.dataset_benchmark`` CLI & runner invariants:
  - ``canary_recall == 1.0``
  - ``memtx_poison_blocked == 1.0`` (0 verified-zone leaks)
  - ``rcaeval_avg_pave >= 0.90`` & ``citation_integrity == 1.0``
  - ``openrca_avg_pave >= 0.90`` & ``citation_integrity == 1.0``
- Version bump consistency to ``1.28.0``
"""

from __future__ import annotations

import json
import tomllib
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
import pytest

from app.api.auth import mint_auth_token
from app.api.main import create_app
from evals.dataset_benchmark import (
    DEFAULT_LOGHUB_DIR,
    DEFAULT_OPENRCA_DIR,
    DEFAULT_RCAEVAL_DIR,
    main as benchmark_main,
    run_dataset_benchmark,
)
from evals.datasets import (
    load_loghub_corpus,
    load_loghub_templates,
    load_openrca_cases,
    load_rcaeval_suite,
)
from evals.harness_card import PLATFORM_VERSION, build_harness_card
from evals.live_llm_eval import _ALLOWED_OBSERVATION_FIELDS, _FORBIDDEN_GROUND_TRUTH_KEYS

HARNESS_ROOT = Path(__file__).resolve().parents[1]
WS_A = UUID("01944000-0000-7000-8000-000000000001")
AUTH_SECRET = "synthetic-v128-auth-secret-key-0123456789abcdef"
STRONG_CARD_SECRET = "synthetic-v128-card-secret-key-0123456789abcdef"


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


def test_loghub_2k_corpus_loads_all_8000_lines() -> None:
    corpus = load_loghub_corpus(DEFAULT_LOGHUB_DIR)
    assert set(corpus.keys()) == {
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
    for source, lines in corpus.items():
        assert len(lines) == 2000, f"Expected 2000 lines for {source}, got {len(lines)}"
    assert sum(len(v) for v in corpus.values()) == 24000

    templates = load_loghub_templates(DEFAULT_LOGHUB_DIR)
    assert "apache" in templates and len(templates["apache"]) >= 5
    assert "linux" in templates and len(templates["linux"]) >= 50
    assert "openssh" in templates and len(templates["openssh"]) >= 10
    assert "zookeeper" in templates and len(templates["zookeeper"]) >= 10


def test_rcaeval_suite_adapter_schema_and_zero_leakage() -> None:
    suite = load_rcaeval_suite(DEFAULT_RCAEVAL_DIR)
    assert len(suite) == 10

    seen_systems: set[str] = set()
    seen_faults: set[str] = set()
    re1_count = 0
    for obs, gt in suite:
        assert set(obs.keys()) <= set(_ALLOWED_OBSERVATION_FIELDS)
        _assert_no_forbidden_keys(obs)
        assert obs["case_id"] == gt["case_id"]
        assert obs["case_id"].startswith("rcaeval_")

        # Ensure fault service / fault type names are NOT leaked in metadata fields.
        fault_type = gt["fault_type"].lower()
        root_svc = gt["root_cause_urn"].rsplit("/", 1)[-1].lower()
        assert fault_type not in obs["title"].lower()
        assert root_svc not in obs["title"].lower()
        assert root_svc not in obs["case_id"].lower()

        schema = obs["telemetry"]["source_schema"]
        if schema == "rcaeval_re1_metrics_only":
            re1_count += 1
            assert obs["telemetry"]["metrics_only_fallback"] is True
            assert obs["telemetry"]["available_modalities"] == ["metrics"]
            assert obs["telemetry"]["missing_modalities"] == ["logs", "traces"]
        else:
            assert schema == "rcaeval_re2_re3"
            assert len(obs["telemetry"]["topology_edges"]) >= 2
            assert len(gt["expected_edges"]) >= 1
        assert len(obs["evidence_items"]) >= 3
        assert obs["primary_urn"] != gt["root_cause_urn"]

        seen_systems.add(gt["system_name"])
        seen_faults.add(gt["fault_type"])

    assert re1_count == 2
    assert seen_systems == {"online-boutique", "sock-shop", "train-ticket"}
    assert seen_faults == {"code", "cpu", "delay", "disk", "loss", "mem", "socket"}


def test_openrca_adapter_schema_and_zero_leakage() -> None:
    cases = load_openrca_cases(DEFAULT_OPENRCA_DIR)
    assert len(cases) == 8
    bank_cases = load_openrca_cases(DEFAULT_OPENRCA_DIR / "Bank")
    assert len(bank_cases) == 4

    components: set[str] = set()
    reasons: set[str] = set()
    for obs, gt in cases:
        assert set(obs.keys()) <= set(_ALLOWED_OBSERVATION_FIELDS)
        _assert_no_forbidden_keys(obs)
        assert obs["case_id"] == gt["case_id"]
        assert obs["case_id"].startswith("openrca_")

        assert gt["component"].lower() not in obs["title"].lower()
        assert gt["reason"].lower() not in obs["title"].lower()
        assert gt["component"].lower() not in obs["case_id"].lower()

        assert obs["telemetry"]["source_schema"] == "openrca_enterprise"
        assert len(obs["telemetry"]["topology_edges"]) >= 2
        assert len(obs["evidence_items"]) >= 3
        assert len(gt["expected_edges"]) >= 2
        assert gt["occurrence_datetime"].startswith("2026-03-0")
        assert obs["primary_urn"] != gt["root_cause_urn"]

        components.add(gt["component"])
        reasons.add(gt["reason"])

    assert components == {
        "bank-db-pool",
        "bank-ledger-replica",
        "billing-engine",
        "market-order-matcher",
        "order-matching-engine",
        "telecom-billing-engine",
        "telecom-gateway",
        "telecom-session-store",
    }
    assert len(reasons) == 8


@pytest.mark.asyncio
async def test_unified_dataset_benchmark_passes_all_invariants() -> None:
    report = await run_dataset_benchmark(dataset="all")
    assert report["all_invariants_passed"] is True, report["invariant_failures"]
    assert report["invariant_failures"] == []

    # 1. Loghub-2k checks
    lh = report["loghub"]
    assert lh["total_lines"] == 24000
    assert lh["fingerprint"]["compression_ratio"] > 0.50
    assert lh["guard_redaction"]["canary_recall"] == 1.0
    assert lh["guard_redaction"]["lines_per_sec"] > 0.0
    assert lh["memtx_asi06"]["memtx_poison_blocked"] == 1.0
    assert lh["memtx_asi06"]["verified_zone_leaks"] == 0

    # 2. RCAEval checks
    rc = report["rcaeval"]
    assert rc["case_count"] == 10
    assert rc["root_cause_top1_accuracy"] == 1.0
    assert rc["avg_pave_score"] >= 0.90
    assert rc["citation_integrity"] == 1.0

    # 3. OpenRCA checks
    oc = report["openrca"]
    assert oc["case_count"] == 8
    assert oc["root_cause_top1_accuracy"] == 1.0
    assert oc["avg_pave_score"] >= 0.90
    assert oc["citation_integrity"] == 1.0
    assert 0.0 <= oc["retriever_comparison"]["hipporag_recall_at_5"] <= 1.0
    assert 0.0 <= oc["retriever_comparison"]["amem_recall_at_5"] <= 1.0


def test_dataset_benchmark_cli_emits_valid_json(capsys: pytest.CaptureFixture[str]) -> None:
    rc = benchmark_main(["--dataset", "rcaeval"])
    assert rc == 0
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["dataset"] == "rcaeval"
    assert payload["all_invariants_passed"] is True
    assert payload["rcaeval"]["case_count"] == 10


@pytest.mark.asyncio
async def test_v128_version_consistency() -> None:
    pyproject = tomllib.loads((HARNESS_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == "1.33.0"
    assert PLATFORM_VERSION == "1.33.0"

    card = build_harness_card(
        [],
        tool_manifest_hash="sha256:v128",
        signing_secret=STRONG_CARD_SECRET,
    )
    assert card.platform_version == "1.33.0"

    test_app = create_app(auth_secret=AUTH_SECRET, offline_vcr_demo=True)
    assert test_app.version == "1.33.0"
    tok = mint_auth_token(
        secret=AUTH_SECRET,
        workspace_id=WS_A,
        actor_id="viewer-v128",
        roles=("viewer",),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=test_app), base_url="http://test"
    ) as client:
        hz = await client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["version"] == "1.33.0"

        tnr_status = await client.get(
            "/api/v1/remediation/tnr/status",
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert tnr_status.status_code == 200
        assert tnr_status.json()["version"] == "1.33.0"
