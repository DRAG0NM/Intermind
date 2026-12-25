-- Intermind v1.9.0 Standalone Idempotent Legacy Upgrade Script (H3-01):
-- Upgrades pre-existing v1.6 PostgreSQL databases (where docker-entrypoint-initdb.d
-- does not re-run and schema `cp` + all `cp.*` objects were owned by `cp_role`) to
-- the v1.9 least-privilege role ownership boundary (`cp_migrator` DDL owner,
-- `cp_role` DML-only runtime role) and installs the RLS-safe backfill helper
-- `cp.backfill_pending_outbox_workspaces()` owned by `postgres`.
--
-- Usage (run as `postgres` superuser BEFORE running `migrate-cp` as `cp_migrator`):
--   CP_MIGRATOR_PASSWORD='<strong-password>' psql -v ON_ERROR_STOP=1 -U postgres -d intermind \
--     -f deploy/compose/init/01_upgrade_v16_ownership.sql
--
-- Non-psql SQL drivers may optionally set session GUC `intermind.cp_migrator_password`
-- before executing the SQL body below.

\getenv cp_migrator_pw CP_MIGRATOR_PASSWORD
\if :{?cp_migrator_pw}
  SELECT CASE WHEN set_config('intermind.cp_migrator_password', :'cp_migrator_pw', false) IS NOT NULL THEN 'configured' END AS cp_migrator_password_status;
\endif

-- 1. Ensure `cp_migrator` role exists (updating password if CP_MIGRATOR_PASSWORD provided).
DO $$
DECLARE
    v_pw TEXT := NULLIF(current_setting('intermind.cp_migrator_password', true), '');
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'cp_migrator') THEN
        EXECUTE format(
            'CREATE ROLE cp_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD %L',
            COALESCE(v_pw, 'dev_only_local_cp_migrator_override_me')
        );
    ELSIF v_pw IS NOT NULL THEN
        EXECUTE format(
            'ALTER ROLE cp_migrator WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD %L',
            v_pw
        );
    ELSE
        ALTER ROLE cp_migrator WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;

    PERFORM set_config('intermind.cp_migrator_password', '', false);
END $$;

CREATE SCHEMA IF NOT EXISTS cp;
GRANT USAGE ON SCHEMA public TO cp_migrator;

-- 2. Transfer ownership of schema `cp` and ALL existing tables, partitioned tables,
--    views, materialized views, sequences, functions, procedures, aggregates, and
--    standalone types/domains in schema `cp` owned by `cp_role` to `cp_migrator`.
ALTER SCHEMA cp OWNER TO cp_migrator;
REVOKE ALL ON SCHEMA cp FROM PUBLIC;

DO $$
DECLARE
    v_cp_role_oid OID;
    r RECORD;
BEGIN
    SELECT oid INTO v_cp_role_oid FROM pg_catalog.pg_roles WHERE rolname = 'cp_role';
    IF v_cp_role_oid IS NULL THEN
        RETURN;
    END IF;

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

    -- Standalone sequences still owned by cp_role (serial/identity sequences follow their table).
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

    -- Functions, procedures, and aggregates owned by cp_role.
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
END $$;

-- 3. Restore full owner privileges for `cp_migrator` (clears empty ACLs inherited from
--    v1.6 tables such as `cp.outbox_events_default` where `cp_role` had self-revoked ALL)
--    and enforce DML-only least-privilege grants for `cp_role`.
GRANT ALL PRIVILEGES ON SCHEMA cp TO cp_migrator;
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA cp TO cp_migrator;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA cp TO cp_migrator;
GRANT ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA cp TO cp_migrator;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'cp_role') THEN
        GRANT USAGE ON SCHEMA public TO cp_role;
        REVOKE CREATE ON SCHEMA cp FROM cp_role;
        GRANT USAGE ON SCHEMA cp TO cp_role;
        GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA cp TO cp_role;
        GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA cp TO cp_role;
        GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA cp TO cp_role;
        IF to_regclass('cp.outbox_events_default') IS NOT NULL THEN
            REVOKE ALL ON cp.outbox_events_default FROM cp_role;
        END IF;

        ALTER DEFAULT PRIVILEGES FOR ROLE cp_migrator IN SCHEMA cp
            GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO cp_role;
        ALTER DEFAULT PRIVILEGES FOR ROLE cp_migrator IN SCHEMA cp
            GRANT USAGE, SELECT ON SEQUENCES TO cp_role;
        ALTER DEFAULT PRIVILEGES FOR ROLE cp_migrator IN SCHEMA cp
            GRANT EXECUTE ON FUNCTIONS TO cp_role;
    END IF;
END $$;

-- 4. Install RLS-safe SECURITY DEFINER backfill helper owned by `postgres`.
--    Executed by `cp_migrator` during migration 00011 so pre-existing v1.6 unpublished
--    outbox events are backfilled into `cp.outbox_pending_workspaces` under FORCE RLS.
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

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'cp_role') THEN
        REVOKE ALL ON FUNCTION cp.backfill_pending_outbox_workspaces() FROM cp_role;
    END IF;
    GRANT EXECUTE ON FUNCTION cp.backfill_pending_outbox_workspaces() TO cp_migrator;
END $$;
