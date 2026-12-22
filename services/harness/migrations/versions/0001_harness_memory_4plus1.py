"""Harness 4+1 memory schema: bi_temporal_facts, incident_episodes, procedural_skills.

Revision ID: 0001_harness_memory_4plus1
Revises:
Create Date: 2026-12-22 00:00:00
"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op

revision: str = "0001_harness_memory_4plus1"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Schema `harness` is pre-created by deploy/compose/init/00_init_schemas_roles.sql
    # so least-privilege `harness_role` runs migrations without DB-level CREATE privileges.

    # ------------------------------------------------------------------
    # L3: harness.bi_temporal_facts (implementation_spec.md §2.3)
    # ------------------------------------------------------------------
    op.execute(
        """
        CREATE TABLE harness.bi_temporal_facts (
            id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            workspace_id     UUID NOT NULL,
            entity_urn       TEXT NOT NULL,
            fact_key         TEXT NOT NULL,
            fact_value       JSONB NOT NULL,
            summary_text     TEXT NOT NULL,
            embedding        vector(1536),
            valid_from       TIMESTAMPTZ NOT NULL,
            valid_to         TIMESTAMPTZ,
            recorded_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
            invalidated_at   TIMESTAMPTZ,
            memtx_zone       TEXT NOT NULL CHECK (memtx_zone IN ('volatile', 'quarantined', 'verified')),
            taint_level      TEXT NOT NULL CHECK (taint_level IN ('clean', 'tainted', 'blocked')),
            source_type      TEXT NOT NULL,
            author_actor     TEXT NOT NULL,
            provenance_hash  TEXT NOT NULL,
            evidence_refs    JSONB NOT NULL DEFAULT '[]'::jsonb,
            confidence       REAL NOT NULL DEFAULT 0.5 CHECK (confidence >= 0.0 AND confidence <= 1.0)
        );
        """
    )

    op.execute("ALTER TABLE harness.bi_temporal_facts ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE harness.bi_temporal_facts FORCE ROW LEVEL SECURITY;")
    op.execute(
        """
        CREATE POLICY bi_temporal_ws_isolation ON harness.bi_temporal_facts
            USING (workspace_id = current_setting('app.current_workspace_id', true)::uuid)
            WITH CHECK (workspace_id = current_setting('app.current_workspace_id', true)::uuid);
        """
    )

    op.execute(
        """
        CREATE INDEX idx_bitemp_ws_entity_active
            ON harness.bi_temporal_facts (workspace_id, entity_urn, fact_key)
            WHERE valid_to IS NULL AND invalidated_at IS NULL;
        """
    )
    op.execute(
        """
        CREATE INDEX idx_bitemp_ws_valid_window
            ON harness.bi_temporal_facts (workspace_id, entity_urn, valid_from, valid_to);
        """
    )
    op.execute(
        """
        CREATE INDEX idx_bitemp_provenance_rollback
            ON harness.bi_temporal_facts (workspace_id, recorded_at, provenance_hash);
        """
    )
    op.execute(
        """
        CREATE INDEX idx_bitemp_embedding_hnsw
            ON harness.bi_temporal_facts USING hnsw (embedding vector_cosine_ops)
            WHERE invalidated_at IS NULL;
        """
    )

    # ------------------------------------------------------------------
    # L2: harness.incident_episodes (monthly RANGE partitioned by started_at)
    # ------------------------------------------------------------------
    op.execute(
        """
        CREATE TABLE harness.incident_episodes (
            id               UUID NOT NULL DEFAULT gen_random_uuid(),
            workspace_id     UUID NOT NULL,
            incident_id      TEXT NOT NULL,
            fingerprint      TEXT NOT NULL,
            primary_urn      TEXT NOT NULL,
            title            TEXT NOT NULL,
            status           TEXT NOT NULL CHECK (status IN ('open', 'investigating', 'mitigated', 'resolved', 'false_positive')),
            severity         TEXT NOT NULL CHECK (severity IN ('p0', 'p1', 'p2', 'p3', 'info')),
            started_at       TIMESTAMPTZ NOT NULL,
            resolved_at      TIMESTAMPTZ,
            prefetch_snapshot JSONB NOT NULL DEFAULT '{}'::jsonb,
            causal_chain     JSONB NOT NULL DEFAULT '[]'::jsonb,
            verdict          JSONB,
            evidence_refs    JSONB NOT NULL DEFAULT '[]'::jsonb,
            summary_text     TEXT NOT NULL DEFAULT '',
            embedding        vector(1536),
            degraded_mode    BOOLEAN NOT NULL DEFAULT false,
            pave_score       REAL CHECK (pave_score IS NULL OR (pave_score >= 0.0 AND pave_score <= 1.0)),
            created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
            PRIMARY KEY (started_at, id)
        ) PARTITION BY RANGE (started_at);
        """
    )
    op.execute(
        """
        CREATE TABLE harness.incident_episodes_default
            PARTITION OF harness.incident_episodes DEFAULT;
        """
    )
    op.execute(
        """
        CREATE TABLE harness.incident_episodes_2026_12
            PARTITION OF harness.incident_episodes
            FOR VALUES FROM ('2026-12-01T00:00:00Z') TO ('2027-01-01T00:00:00Z');
        """
    )
    op.execute(
        """
        CREATE TABLE harness.incident_episodes_2027_01
            PARTITION OF harness.incident_episodes
            FOR VALUES FROM ('2027-01-01T00:00:00Z') TO ('2027-02-01T00:00:00Z');
        """
    )

    op.execute("ALTER TABLE harness.incident_episodes ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE harness.incident_episodes FORCE ROW LEVEL SECURITY;")
    op.execute(
        """
        CREATE POLICY incident_episodes_ws_isolation ON harness.incident_episodes
            USING (workspace_id = current_setting('app.current_workspace_id', true)::uuid)
            WITH CHECK (workspace_id = current_setting('app.current_workspace_id', true)::uuid);
        """
    )

    op.execute(
        """
        CREATE INDEX idx_episodes_ws_fingerprint
            ON harness.incident_episodes (workspace_id, fingerprint, started_at DESC);
        """
    )
    op.execute(
        """
        CREATE INDEX idx_episodes_ws_primary_urn
            ON harness.incident_episodes (workspace_id, primary_urn, started_at DESC);
        """
    )

    # ------------------------------------------------------------------
    # L4: harness.procedural_skills (versioned SOP + Monty Code Skills)
    # ------------------------------------------------------------------
    op.execute(
        """
        CREATE TABLE harness.procedural_skills (
            id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            workspace_id     UUID NOT NULL,
            skill_slug       TEXT NOT NULL,
            version          INTEGER NOT NULL CHECK (version >= 1),
            skill_kind       TEXT NOT NULL CHECK (skill_kind IN ('sop_markdown', 'monty_code_skill')),
            title            TEXT NOT NULL,
            description      TEXT NOT NULL DEFAULT '',
            applies_to_urn   TEXT NOT NULL DEFAULT '*',
            content_body     TEXT NOT NULL,
            content_sha256   TEXT NOT NULL,
            readonly_only    BOOLEAN NOT NULL DEFAULT true,
            status           TEXT NOT NULL CHECK (status IN ('draft', 'active', 'deprecated', 'quarantined')),
            memtx_zone       TEXT NOT NULL CHECK (memtx_zone IN ('volatile', 'quarantined', 'verified')),
            author_actor     TEXT NOT NULL,
            provenance_hash  TEXT NOT NULL,
            created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
            deprecated_at    TIMESTAMPTZ,
            UNIQUE (workspace_id, skill_slug, version)
        );
        """
    )

    op.execute("ALTER TABLE harness.procedural_skills ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE harness.procedural_skills FORCE ROW LEVEL SECURITY;")
    op.execute(
        """
        CREATE POLICY procedural_skills_ws_isolation ON harness.procedural_skills
            USING (workspace_id = current_setting('app.current_workspace_id', true)::uuid)
            WITH CHECK (workspace_id = current_setting('app.current_workspace_id', true)::uuid);
        """
    )

    op.execute(
        """
        CREATE INDEX idx_skills_ws_active_slug
            ON harness.procedural_skills (workspace_id, skill_slug, version DESC)
            WHERE status = 'active' AND deprecated_at IS NULL;
        """
    )


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS harness.procedural_skills CASCADE;")
    op.execute("DROP TABLE IF EXISTS harness.incident_episodes CASCADE;")
    op.execute("DROP TABLE IF EXISTS harness.bi_temporal_facts CASCADE;")
