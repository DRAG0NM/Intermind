"""v1.1: Optional pgvectorscale DiskANN index and sleep_consolidation_runs ledger.

Revision ID: 0002_v11_diskann_and_sleep_jobs
Revises: 0001_harness_memory_4plus1
Create Date: 2026-12-22 12:00:00
"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op

revision: str = "0002_v11_diskann_and_sleep_jobs"
down_revision: Union[str, None] = "0001_harness_memory_4plus1"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Schema `harness` is provisioned externally by DB init scripts.

    # ------------------------------------------------------------------
    # Sleep-Time Consolidation Run Audit Table (RLS enforced)
    # ------------------------------------------------------------------
    op.execute(
        """
        CREATE TABLE harness.sleep_consolidation_runs (
            id                         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            workspace_id               UUID NOT NULL,
            run_id                     TEXT NOT NULL UNIQUE,
            db_role                    TEXT NOT NULL DEFAULT 'sleep_worker_role',
            status                     TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed', 'dry_run')),
            episodes_processed         INTEGER NOT NULL DEFAULT 0 CHECK (episodes_processed >= 0),
            facts_promoted             INTEGER NOT NULL DEFAULT 0 CHECK (facts_promoted >= 0),
            facts_redacted             INTEGER NOT NULL DEFAULT 0 CHECK (facts_redacted >= 0),
            facts_quarantined          INTEGER NOT NULL DEFAULT 0 CHECK (facts_quarantined >= 0),
            facts_blocked              INTEGER NOT NULL DEFAULT 0 CHECK (facts_blocked >= 0),
            skills_promoted            INTEGER NOT NULL DEFAULT 0 CHECK (skills_promoted >= 0),
            negative_lessons_recorded  INTEGER NOT NULL DEFAULT 0 CHECK (negative_lessons_recorded >= 0),
            report_payload             JSONB NOT NULL DEFAULT '{}'::jsonb,
            started_at                 TIMESTAMPTZ NOT NULL DEFAULT now(),
            completed_at               TIMESTAMPTZ,
            error_message              TEXT
        );
        """
    )

    op.execute("ALTER TABLE harness.sleep_consolidation_runs ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE harness.sleep_consolidation_runs FORCE ROW LEVEL SECURITY;")
    op.execute(
        """
        CREATE POLICY sleep_consolidation_runs_ws_isolation ON harness.sleep_consolidation_runs
            USING (workspace_id = current_setting('app.current_workspace_id', true)::uuid)
            WITH CHECK (workspace_id = current_setting('app.current_workspace_id', true)::uuid);
        """
    )

    op.execute(
        """
        CREATE INDEX idx_sleep_runs_ws_started
            ON harness.sleep_consolidation_runs (workspace_id, started_at DESC);
        """
    )

    # Grant least-privilege table access to harness_role and sleep_worker_role when present.
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'harness_role') THEN
                GRANT SELECT, INSERT, UPDATE ON harness.sleep_consolidation_runs TO harness_role;
            END IF;
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sleep_worker_role') THEN
                GRANT SELECT, INSERT, UPDATE ON harness.sleep_consolidation_runs TO sleep_worker_role;
                GRANT SELECT ON harness.incident_episodes TO sleep_worker_role;
                GRANT SELECT, INSERT ON harness.bi_temporal_facts TO sleep_worker_role;
                GRANT SELECT, INSERT ON harness.procedural_skills TO sleep_worker_role;
            END IF;
        END $$;
        """
    )

    # ------------------------------------------------------------------
    # Optional pgvectorscale DiskANN index (gracefully keeps HNSW otherwise)
    # ------------------------------------------------------------------
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM pg_extension WHERE extname = 'vectorscale'
            ) THEN
                EXECUTE $idx$
                    CREATE INDEX IF NOT EXISTS idx_bitemp_embedding_diskann
                        ON harness.bi_temporal_facts USING diskann (embedding vector_cosine_ops)
                        WHERE invalidated_at IS NULL
                $idx$;
                RAISE NOTICE 'Created pgvectorscale DiskANN index idx_bitemp_embedding_diskann';
            ELSE
                RAISE NOTICE 'pgvectorscale extension not installed; retaining HNSW index idx_bitemp_embedding_hnsw';
            END IF;
        END $$;
        """
    )


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS harness.idx_bitemp_embedding_diskann;")
    op.execute("DROP TABLE IF EXISTS harness.sleep_consolidation_runs CASCADE;")
