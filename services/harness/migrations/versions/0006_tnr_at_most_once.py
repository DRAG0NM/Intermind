"""v1.8: Add execution_started_at to harness.tnr_ledger for strict at-most-once mutation guard (H3-07).

Revision ID: 0006_tnr_at_most_once
Revises: 0005_tnr_lease_fencing
Create Date: 2026-12-25 03:00:00
"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op

revision: str = "0006_tnr_at_most_once"
down_revision: Union[str, None] = "0005_tnr_lease_fencing"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute(
        """
        ALTER TABLE harness.tnr_ledger
            ADD COLUMN IF NOT EXISTS execution_started_at TIMESTAMPTZ NULL;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        ALTER TABLE harness.tnr_ledger
            DROP COLUMN IF EXISTS execution_started_at;
        """
    )
