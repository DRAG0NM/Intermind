"""v1.7: Add monotonic lease_epoch fencing column to harness.tnr_ledger (H3-07).

Revision ID: 0005_tnr_lease_fencing
Revises: 0004_tnr_ledger_and_incidents
Create Date: 2026-12-23 13:30:00
"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op

revision: str = "0005_tnr_lease_fencing"
down_revision: Union[str, None] = "0004_tnr_ledger_and_incidents"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute(
        """
        ALTER TABLE harness.tnr_ledger
            ADD COLUMN IF NOT EXISTS lease_epoch BIGINT NOT NULL DEFAULT 1;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        ALTER TABLE harness.tnr_ledger
            DROP COLUMN IF EXISTS lease_epoch;
        """
    )
