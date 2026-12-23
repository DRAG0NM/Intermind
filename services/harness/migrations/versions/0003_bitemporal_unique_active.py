"""v1.4: Enforce unique active bi-temporal fact per (workspace_id, entity_urn, fact_key).

Revision ID: 0003_bitemporal_unique_active
Revises: 0002_v11_diskann_and_sleep_jobs
Create Date: 2026-12-23 00:00:00
"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op

revision: str = "0003_bitemporal_unique_active"
down_revision: Union[str, None] = "0002_v11_diskann_and_sleep_jobs"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Partial unique index ensuring at most one active (valid_to IS NULL AND invalidated_at IS NULL)
    # fact per (workspace_id, entity_urn, fact_key) at the database engine level (H2-12).
    op.execute(
        """
        CREATE UNIQUE INDEX IF NOT EXISTS uq_l3_active_fact_per_key
            ON harness.bi_temporal_facts (workspace_id, entity_urn, fact_key)
            WHERE valid_to IS NULL AND invalidated_at IS NULL;
        """
    )


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS harness.uq_l3_active_fact_per_key;")
