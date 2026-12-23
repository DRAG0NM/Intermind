"""v1.5: Persistent TNR ledger, TNR proposals, and incidents tables with FORCE RLS.

Revision ID: 0004_tnr_ledger_and_incidents
Revises: 0003_bitemporal_unique_active
Create Date: 2026-12-23 02:30:00
"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op

revision: str = "0004_tnr_ledger_and_incidents"
down_revision: Union[str, None] = "0003_bitemporal_unique_active"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # ------------------------------------------------------------------
    # 1. harness.incidents (H2-23)
    # ------------------------------------------------------------------
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS harness.incidents (
            workspace_id  UUID NOT NULL,
            incident_id   TEXT NOT NULL,
            title         TEXT NOT NULL,
            severity      TEXT NOT NULL,
            status        TEXT NOT NULL,
            service_urn   TEXT NOT NULL,
            fingerprint   TEXT NOT NULL,
            payload       JSONB NOT NULL DEFAULT '{}'::jsonb,
            created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            PRIMARY KEY (workspace_id, incident_id)
        );
        """
    )

    op.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_incidents_ws_updated
            ON harness.incidents (workspace_id, updated_at DESC);
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_incidents_ws_fingerprint
            ON harness.incidents (workspace_id, fingerprint);
        """
    )

    op.execute("ALTER TABLE harness.incidents ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE harness.incidents FORCE ROW LEVEL SECURITY;")
    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM pg_policies
                WHERE schemaname = 'harness'
                  AND tablename = 'incidents'
                  AND policyname = 'incidents_ws_isolation'
            ) THEN
                CREATE POLICY incidents_ws_isolation ON harness.incidents
                    USING (workspace_id = current_setting('app.current_workspace_id', true)::uuid)
                    WITH CHECK (workspace_id = current_setting('app.current_workspace_id', true)::uuid);
            END IF;
        END $$;
        """
    )

    # ------------------------------------------------------------------
    # 2. harness.tnr_proposals (H2-09 / H2-10)
    # ------------------------------------------------------------------
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS harness.tnr_proposals (
            workspace_id    UUID NOT NULL,
            proposal_id     TEXT NOT NULL,
            incident_id     TEXT NOT NULL,
            txn_id          TEXT NOT NULL,
            requested_by    TEXT NOT NULL,
            capability      TEXT NOT NULL,
            target_urn      TEXT NOT NULL,
            target_version  TEXT NOT NULL,
            args_hash       TEXT NOT NULL,
            status          TEXT NOT NULL DEFAULT 'pending',
            approved_by     TEXT,
            approved_at     TIMESTAMPTZ,
            created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            PRIMARY KEY (workspace_id, proposal_id)
        );
        """
    )

    op.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_tnr_proposals_ws_txn
            ON harness.tnr_proposals (workspace_id, txn_id);
        """
    )

    op.execute("ALTER TABLE harness.tnr_proposals ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE harness.tnr_proposals FORCE ROW LEVEL SECURITY;")
    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM pg_policies
                WHERE schemaname = 'harness'
                  AND tablename = 'tnr_proposals'
                  AND policyname = 'tnr_proposals_ws_isolation'
            ) THEN
                CREATE POLICY tnr_proposals_ws_isolation ON harness.tnr_proposals
                    USING (workspace_id = current_setting('app.current_workspace_id', true)::uuid)
                    WITH CHECK (workspace_id = current_setting('app.current_workspace_id', true)::uuid);
            END IF;
        END $$;
        """
    )

    # ------------------------------------------------------------------
    # 3. harness.tnr_ledger (H2-10 multi-worker idempotency)
    # ------------------------------------------------------------------
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS harness.tnr_ledger (
            workspace_id         UUID NOT NULL,
            idempotency_key      TEXT NOT NULL,
            request_fingerprint  TEXT NOT NULL,
            txn_id               TEXT NOT NULL,
            state                TEXT NOT NULL,
            simulated            BOOLEAN NOT NULL DEFAULT TRUE,
            result_json          JSONB NOT NULL DEFAULT '{}'::jsonb,
            owner_instance       TEXT NOT NULL,
            lease_expires_at     TIMESTAMPTZ NOT NULL,
            updated_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            PRIMARY KEY (workspace_id, idempotency_key)
        );
        """
    )

    op.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_tnr_ledger_ws_updated
            ON harness.tnr_ledger (workspace_id, updated_at DESC);
        """
    )

    op.execute("ALTER TABLE harness.tnr_ledger ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE harness.tnr_ledger FORCE ROW LEVEL SECURITY;")
    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM pg_policies
                WHERE schemaname = 'harness'
                  AND tablename = 'tnr_ledger'
                  AND policyname = 'tnr_ledger_ws_isolation'
            ) THEN
                CREATE POLICY tnr_ledger_ws_isolation ON harness.tnr_ledger
                    USING (workspace_id = current_setting('app.current_workspace_id', true)::uuid)
                    WITH CHECK (workspace_id = current_setting('app.current_workspace_id', true)::uuid);
            END IF;
        END $$;
        """
    )

    # Grant least-privilege table access to harness_role when present.
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'harness_role') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON harness.incidents TO harness_role;
                GRANT SELECT, INSERT, UPDATE, DELETE ON harness.tnr_proposals TO harness_role;
                GRANT SELECT, INSERT, UPDATE, DELETE ON harness.tnr_ledger TO harness_role;
            END IF;
        END $$;
        """
    )


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS harness.tnr_ledger CASCADE;")
    op.execute("DROP TABLE IF EXISTS harness.tnr_proposals CASCADE;")
    op.execute("DROP TABLE IF EXISTS harness.incidents CASCADE;")
