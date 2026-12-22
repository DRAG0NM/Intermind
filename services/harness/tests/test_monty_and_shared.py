"""Smoke tests for AsyncMonty sandbox tainting, IncidentService, and RLS SQL builders."""

from __future__ import annotations

from uuid import UUID

import pytest

from app.incident.public import IncidentService
from app.investigation.monty_sandbox import run_codemode_sandbox
from app.shared.db import build_vector_search_sql

WS_A = UUID("01944000-0000-7000-8000-000000000001")


def test_incident_fingerprint_is_deterministic_across_order_and_timestamps() -> None:
    svc = IncidentService()
    fp1 = svc.compute_fingerprint(
        workspace_id=WS_A,
        primary_urn="urn:k8s:prod:checkout/deployment/checkout-api",
        alert_codes=["PG_POOL_SATURATED", "HTTP_5XX_SPIKE"],
        symptom_key="5xx spike at 2026-12-22T05:00:00Z id 550e8400-e29b-41d4-a716-446655440000",
    )
    fp2 = svc.compute_fingerprint(
        workspace_id=WS_A,
        primary_urn="urn:k8s:prod:checkout/deployment/checkout-api",
        alert_codes=["HTTP_5XX_SPIKE", "PG_POOL_SATURATED"],
        symptom_key="5xx spike at 2027-01-01T12:00:00Z id 123e4567-e89b-12d3-a456-426614174000",
    )
    assert fp1 == fp2
    assert len(fp1) == 32


def test_vector_search_sql_enforces_set_local_and_iterative_scan() -> None:
    stmts = build_vector_search_sql(str(WS_A), [0.1, 0.2, 0.3], limit=5)
    sqls = [s.sql for s in stmts]
    assert sqls[0] == "BEGIN"
    assert sqls[1] == f"SET LOCAL app.current_workspace_id = '{WS_A}'"
    assert sqls[2] == "SET LOCAL hnsw.iterative_scan = relaxed_order"
    assert sqls[3] == "SET LOCAL hnsw.max_scan_tuples = 20000"
    assert "FROM harness.bi_temporal_facts" in sqls[4]
    assert "memtx_zone = 'verified'" in sqls[4]
    assert "invalidated_at IS NULL" in sqls[4]
    assert sqls[5] == "COMMIT"


@pytest.mark.asyncio
async def test_async_monty_sandbox_tags_output_tainted() -> None:
    async def fake_metric_lookup() -> dict[str, float]:
        return {"pg_active_conns_ratio": 0.98}

    result = await run_codemode_sandbox(
        code="metrics = await fake_metric_lookup()\n{'ratio': metrics['value']['pg_active_conns_ratio'], 'p99': prefetch['p99_ms']}",
        prefetched_context={"p99_ms": 2450},
        readonly_mcp_stubs={"fake_metric_lookup": fake_metric_lookup},
    )
    assert result["status"] == "ok"
    assert result["tainted"] is True
    assert result["tainted_value"].tainted is True
    assert result["summary"] == {"ratio": 0.98, "p99": 2450}
