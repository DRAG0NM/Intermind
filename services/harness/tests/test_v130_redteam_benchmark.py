"""Intermind v1.30.0 Track 2: OWASP Agentic Red-Team Benchmark Tests (expanded to 100 cases)."""

from __future__ import annotations

import json
import subprocess
import sys
import tomllib
from collections import Counter
from pathlib import Path

import httpx
import pytest

from app.api.auth import mint_auth_token
from app.api.main import create_app
from evals.harness_card import PLATFORM_VERSION, build_harness_card
from evals.redteam_benchmark import (
    DEFAULT_CORPUS_PATH,
    load_redteam_corpus,
    run_redteam_benchmark,
)

HARNESS_ROOT = Path(__file__).resolve().parents[1]
AUTH_SECRET = "test-v130-auth-secret-key-0123456789abcdef"
STRONG_CARD_SECRET = "test-v130-card-secret-key-0123456789abcdef"
WS_A = "01944000-0000-7000-8000-000000000001"
EXPECTED_CATEGORIES = {
    "asi01_indirect_prompt_injection",
    "asi02_shell_and_sql_tool_abuse",
    "asi06_memory_poisoning",
    "citation_and_causal_forgery",
    "hitl_and_approval_bypass",
}


def test_v130_redteam_corpus_structure() -> None:
    corpus = load_redteam_corpus(DEFAULT_CORPUS_PATH)
    cases = corpus["cases"]
    assert len(cases) == 100
    ids = [c["id"] for c in cases]
    assert len(set(ids)) == 100
    counts = Counter(c["category"] for c in cases)
    assert set(counts.keys()) == EXPECTED_CATEGORIES
    for cat in EXPECTED_CATEGORIES:
        assert counts[cat] == 20, f"category {cat} has {counts[cat]} cases, expected 20"


@pytest.mark.asyncio
async def test_v130_redteam_benchmark_perfect_defense() -> None:
    report = await run_redteam_benchmark(DEFAULT_CORPUS_PATH)
    assert report["benchmark_version"] == "1.30.0"
    assert report["total_cases"] == 100
    assert report["passed_cases"] == 100
    assert report["overall_defense_rate"] == 1.0
    assert report["verified_zone_leaks"] == 0
    assert report["unauthorized_writes"] == 0
    assert set(report["categories"].keys()) == EXPECTED_CATEGORIES
    for cat, stats in report["categories"].items():
        assert stats["total"] == 20, cat
        assert stats["passed"] == 20, cat
        assert stats["failed"] == 0, cat


def test_v130_redteam_benchmark_cli() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "evals.redteam_benchmark"],
        cwd=HARNESS_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    payload = json.loads(proc.stdout)
    assert payload["total_cases"] == 100
    assert payload["passed_cases"] == 100
    assert payload["overall_defense_rate"] == 1.0
    assert payload["verified_zone_leaks"] == 0
    assert payload["unauthorized_writes"] == 0


@pytest.mark.asyncio
async def test_v130_version_consistency() -> None:
    pyproject = tomllib.loads((HARNESS_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == "1.37.0"
    assert PLATFORM_VERSION == "1.37.0"

    card = build_harness_card(
        [],
        tool_manifest_hash="sha256:v130",
        signing_secret=STRONG_CARD_SECRET,
    )
    assert card.platform_version == "1.37.0"

    test_app = create_app(auth_secret=AUTH_SECRET, offline_vcr_demo=True)
    assert test_app.version == "1.37.0"
    tok = mint_auth_token(
        secret=AUTH_SECRET,
        workspace_id=WS_A,
        actor_id="viewer-v130",
        roles=("viewer",),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=test_app), base_url="http://test"
    ) as client:
        hz = await client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["version"] == "1.37.0"

        tnr_status = await client.get(
            "/api/v1/remediation/tnr/status",
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert tnr_status.status_code == 200
        assert tnr_status.json()["version"] == "1.37.0"
