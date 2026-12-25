-- 1. Enable required extensions
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS vector;   -- requires pgvector >= 0.8.0
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- 2. Create isolated schemas
CREATE SCHEMA IF NOT EXISTS cp;
CREATE SCHEMA IF NOT EXISTS harness;

-- 3. Parameterize role passwords via psql \getenv (DEV ONLY warning if unset).
--    Run with INTERMIND_*_DB_PASSWORD env vars or psql -v overrides outside local dev.
\getenv cp_pw CP_ROLE_PASSWORD
\getenv cp_migrator_pw CP_MIGRATOR_PASSWORD
\getenv harness_pw HARNESS_ROLE_PASSWORD
\getenv sleep_pw SLEEP_ROLE_PASSWORD
\getenv pgbouncer_pw PGBOUNCER_DB_PASSWORD

\if :{?cp_pw}
\else
  \set cp_pw 'dev_only_local_cp_override_me'
\endif
\if :{?cp_migrator_pw}
\else
  \set cp_migrator_pw 'dev_only_local_cp_migrator_override_me'
\endif
\if :{?harness_pw}
\else
  \set harness_pw 'dev_only_local_harness_override_me'
\endif
\if :{?sleep_pw}
\else
  \set sleep_pw 'dev_only_local_sleep_override_me'
\endif
\if :{?pgbouncer_pw}
\else
  \set pgbouncer_pw 'dev_only_local_pgbouncer_override_me'
\endif

-- 4. Least-privilege service roles (NO SUPERUSER, NO BYPASSRLS, NO CREATEDB/CREATEROLE)
--    H3-01 Role Ownership Boundary:
--    - `cp_migrator` owns schema `cp` and all `cp.*` tables (used ONLY by one-shot `migrate-cp`).
--    - `cp_role` receives DML-only privileges (`USAGE` on schema `cp`, no `CREATE`, no ownership)
--      so the runtime control-plane CANNOT execute `ALTER TABLE ... DISABLE ROW LEVEL SECURITY`
--      or `DROP TABLE`.
SELECT format(
  'CREATE ROLE cp_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD %L',
  :'cp_migrator_pw'
) WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_migrator') \gexec

SELECT format(
  'ALTER ROLE cp_migrator WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD %L',
  :'cp_migrator_pw'
) WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_migrator') \gexec

SELECT format(
  'CREATE ROLE cp_role LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD %L',
  :'cp_pw'
) WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_role') \gexec

SELECT format(
  'CREATE ROLE harness_role LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD %L',
  :'harness_pw'
) WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'harness_role') \gexec

SELECT format(
  'CREATE ROLE sleep_worker_role LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD %L',
  :'sleep_pw'
) WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sleep_worker_role') \gexec

-- Dedicated low-privilege pool role for PgBouncer (replaces postgres superuser).
SELECT format(
  'CREATE ROLE pgbouncer_role LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD %L',
  :'pgbouncer_pw'
) WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pgbouncer_role') \gexec

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO cp_migrator, cp_role, harness_role, sleep_worker_role, pgbouncer_role;

ALTER SCHEMA cp OWNER TO cp_migrator;
REVOKE ALL ON SCHEMA cp FROM PUBLIC;
REVOKE CREATE ON SCHEMA cp FROM cp_role;
GRANT USAGE ON SCHEMA cp TO cp_role;

-- Idempotent ownership handoff for pre-existing v1.6 objects owned by cp_role (H3-01).
DO $$
DECLARE
    v_cp_role_oid OID;
    r RECORD;
BEGIN
    SELECT oid INTO v_cp_role_oid FROM pg_catalog.pg_roles WHERE rolname = 'cp_role';
    IF v_cp_role_oid IS NOT NULL THEN
        -- Tables, partitioned tables, foreign tables, views, materialized views.
        FOR r IN
            SELECT n.nspname, c.relname, c.relkind
            FROM pg_catalog.pg_class c
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'cp'
              AND c.relowner = v_cp_role_oid
              AND c.relkind IN ('r', 'p', 'f', 'v', 'm')
            ORDER BY CASE c.relkind WHEN 'p' THEN 0 WHEN 'r' THEN 1 ELSE 2 END, c.relname
        LOOP
            IF r.relkind = 'v' THEN
                EXECUTE format('ALTER VIEW %I.%I OWNER TO cp_migrator', r.nspname, r.relname);
            ELSIF r.relkind = 'm' THEN
                EXECUTE format('ALTER MATERIALIZED VIEW %I.%I OWNER TO cp_migrator', r.nspname, r.relname);
            ELSE
                EXECUTE format('ALTER TABLE %I.%I OWNER TO cp_migrator', r.nspname, r.relname);
            END IF;
        END LOOP;

        -- Standalone sequences still owned by cp_role.
        FOR r IN
            SELECT n.nspname, c.relname
            FROM pg_catalog.pg_class c
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'cp'
              AND c.relowner = v_cp_role_oid
              AND c.relkind = 'S'
        LOOP
            EXECUTE format('ALTER SEQUENCE %I.%I OWNER TO cp_migrator', r.nspname, r.relname);
        END LOOP;

        -- Functions, procedures, aggregates owned by cp_role.
        FOR r IN
            SELECT p.oid, p.prokind, n.nspname, p.proname,
                   pg_catalog.pg_get_function_identity_arguments(p.oid) AS args
            FROM pg_catalog.pg_proc p
            JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'cp'
              AND p.proowner = v_cp_role_oid
        LOOP
            IF r.prokind = 'p' THEN
                EXECUTE format('ALTER PROCEDURE %I.%I(%s) OWNER TO cp_migrator', r.nspname, r.proname, r.args);
            ELSIF r.prokind = 'a' THEN
                EXECUTE format('ALTER AGGREGATE %I.%I(%s) OWNER TO cp_migrator', r.nspname, r.proname, r.args);
            ELSE
                EXECUTE format('ALTER FUNCTION %I.%I(%s) OWNER TO cp_migrator', r.nspname, r.proname, r.args);
            END IF;
        END LOOP;

        -- Standalone user-defined types and domains owned by cp_role.
        FOR r IN
            SELECT n.nspname, t.typname, t.typtype
            FROM pg_catalog.pg_type t
            JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
            WHERE n.nspname = 'cp'
              AND t.typowner = v_cp_role_oid
              AND t.typrelid = 0
              AND t.typtype IN ('c', 'e', 'd', 'r', 'm')
              AND NOT EXISTS (
                  SELECT 1 FROM pg_catalog.pg_type el WHERE el.typarray = t.oid
              )
        LOOP
            IF r.typtype = 'd' THEN
                EXECUTE format('ALTER DOMAIN %I.%I OWNER TO cp_migrator', r.nspname, r.typname);
            ELSE
                EXECUTE format('ALTER TYPE %I.%I OWNER TO cp_migrator', r.nspname, r.typname);
            END IF;
        END LOOP;
    END IF;
END $$;

GRANT ALL PRIVILEGES ON SCHEMA cp TO cp_migrator;
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA cp TO cp_migrator;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA cp TO cp_migrator;
GRANT ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA cp TO cp_migrator;

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA cp TO cp_role;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA cp TO cp_role;

DO $$
BEGIN
    IF to_regclass('cp.outbox_events_default') IS NOT NULL THEN
        REVOKE ALL ON cp.outbox_events_default FROM cp_role;
    END IF;
END $$;

ALTER DEFAULT PRIVILEGES FOR ROLE cp_migrator IN SCHEMA cp
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO cp_role;
ALTER DEFAULT PRIVILEGES FOR ROLE cp_migrator IN SCHEMA cp
  GRANT USAGE, SELECT ON SEQUENCES TO cp_role;
ALTER DEFAULT PRIVILEGES FOR ROLE cp_migrator IN SCHEMA cp
  GRANT EXECUTE ON FUNCTIONS TO cp_role;

-- RLS-safe SECURITY DEFINER backfill helper owned by postgres (H3-01).
-- Allows cp_migrator (NOBYPASSRLS) running migration 00011 on upgraded v1.6 databases
-- to backfill pre-existing unpublished outbox workspaces under FORCE RLS without
-- granting superuser or BYPASSRLS to cp_migrator or exposing it to cp_role.
CREATE OR REPLACE FUNCTION cp.backfill_pending_outbox_workspaces()
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, cp
AS $$
DECLARE
    v_rows BIGINT := 0;
BEGIN
    IF to_regclass('cp.outbox_events') IS NULL OR to_regclass('cp.outbox_pending_workspaces') IS NULL THEN
        RETURN 0;
    END IF;

    INSERT INTO cp.outbox_pending_workspaces (workspace_id, updated_at)
    SELECT DISTINCT workspace_id, COALESCE(MAX(created_at), NOW())
    FROM cp.outbox_events
    WHERE published_at IS NULL
    GROUP BY workspace_id
    ON CONFLICT (workspace_id) DO UPDATE
        SET updated_at = LEAST(cp.outbox_pending_workspaces.updated_at, EXCLUDED.updated_at);

    GET DIAGNOSTICS v_rows = ROW_COUNT;
    RETURN v_rows;
END;
$$;

ALTER FUNCTION cp.backfill_pending_outbox_workspaces() OWNER TO postgres;
REVOKE ALL ON FUNCTION cp.backfill_pending_outbox_workspaces() FROM PUBLIC;
REVOKE ALL ON FUNCTION cp.backfill_pending_outbox_workspaces() FROM cp_role;
GRANT EXECUTE ON FUNCTION cp.backfill_pending_outbox_workspaces() TO cp_migrator;

GRANT USAGE, CREATE ON SCHEMA harness TO harness_role;
GRANT USAGE ON SCHEMA harness TO sleep_worker_role;

-- 5. Least-privilege PgBouncer auth_query function (M2-16):
--    pgbouncer_role NEVER receives access to cp.* or harness.* data tables.
--    Instead, a SECURITY DEFINER function owned by postgres exposes SCRAM-SHA-256
--    verifiers ONLY for the three non-superuser application service roles.
CREATE SCHEMA IF NOT EXISTS pgbouncer;
REVOKE ALL ON SCHEMA pgbouncer FROM PUBLIC;
GRANT USAGE ON SCHEMA pgbouncer TO pgbouncer_role;

CREATE OR REPLACE FUNCTION pgbouncer.get_auth(p_usename TEXT)
RETURNS TABLE (username TEXT, password TEXT)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT rolname::text, rolpassword::text
    FROM pg_catalog.pg_authid
    WHERE rolname = p_usename
      AND rolcanlogin
      AND NOT rolsuper
      AND NOT rolbypassrls
      AND rolname IN ('cp_role', 'harness_role', 'sleep_worker_role');
$$;

REVOKE ALL ON FUNCTION pgbouncer.get_auth(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION pgbouncer.get_auth(TEXT) TO pgbouncer_role;

-- 6. PgBouncer Transaction Pooling rule:
--    Never use session-level SET. Always execute SET LOCAL inside an explicit transaction:
--    BEGIN;
--    SET LOCAL app.current_workspace_id = '01944...';
--    SET LOCAL hnsw.iterative_scan = relaxed_order;
--    ... SQL ...
--    COMMIT;
