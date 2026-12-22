"""PgBouncer transaction-pooling safe RLS & pgvector 0.8 SQL builders.

Every query executed against ``harness.*`` MUST run inside an explicit transaction
prefixed with ``SET LOCAL app.current_workspace_id`` (never session-level ``SET``).
Vector recall queries MUST additionally enable ``SET LOCAL hnsw.iterative_scan``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from uuid import UUID

DEFAULT_HNSW_MAX_SCAN_TUPLES = 20000


@dataclass(frozen=True, slots=True)
class SQLStatement:
    """A parameterized SQL statement with ordered positional parameters."""

    sql: str
    params: tuple[Any, ...] = ()


def _validate_workspace_id(workspace_id: str) -> str:
    """Validate that workspace_id is a well-formed UUID string."""
    ws = workspace_id.strip()
    if not ws:
        raise ValueError("IM_AUTH_WORKSPACE_REQUIRED: workspace_id must not be empty")
    parsed = UUID(ws)
    return str(parsed)


def build_rls_transaction_statements(
    workspace_id: str,
    *,
    enable_vector_scan: bool = False,
    max_scan_tuples: int = DEFAULT_HNSW_MAX_SCAN_TUPLES,
) -> list[SQLStatement]:
    """Build ``SET LOCAL`` preamble statements for a PgBouncer-safe transaction.

    Note: PostgreSQL ``SET LOCAL`` does not accept ``$1`` placeholders directly in
    all protocol modes, so we validate ``workspace_id`` strictly as a canonical UUID
    and ``max_scan_tuples`` as a positive integer before formatting.
    """
    canonical_ws = _validate_workspace_id(workspace_id)
    if max_scan_tuples <= 0:
        raise ValueError("max_scan_tuples must be positive")

    stmts = [
        SQLStatement(sql="BEGIN"),
        SQLStatement(sql=f"SET LOCAL app.current_workspace_id = '{canonical_ws}'"),
    ]
    if enable_vector_scan:
        stmts.append(SQLStatement(sql="SET LOCAL hnsw.iterative_scan = relaxed_order"))
        stmts.append(
            SQLStatement(sql=f"SET LOCAL hnsw.max_scan_tuples = {int(max_scan_tuples)}")
        )
    return stmts


def build_vector_search_sql(
    workspace_id: str,
    embedding: list[float],
    *,
    limit: int = 10,
    max_scan_tuples: int = DEFAULT_HNSW_MAX_SCAN_TUPLES,
) -> list[SQLStatement]:
    """Build the full transactional SQL sequence for verified bi-temporal vector recall."""
    if limit <= 0 or limit > 100:
        raise ValueError("limit must be between 1 and 100")

    vector_literal = "[" + ",".join(f"{float(v):.8f}" for v in embedding) + "]"
    stmts = build_rls_transaction_statements(
        workspace_id,
        enable_vector_scan=True,
        max_scan_tuples=max_scan_tuples,
    )
    stmts.append(
        SQLStatement(
            sql=(
                "SELECT id, entity_urn, fact_key, fact_value, summary_text, "
                "(embedding <=> %s::vector) AS distance "
                "FROM harness.bi_temporal_facts "
                "WHERE invalidated_at IS NULL "
                "  AND valid_to IS NULL "
                "  AND memtx_zone = 'verified' "
                "ORDER BY embedding <=> %s::vector "
                "LIMIT %s"
            ),
            params=(vector_literal, vector_literal, limit),
        )
    )
    stmts.append(SQLStatement(sql="COMMIT"))
    return stmts
