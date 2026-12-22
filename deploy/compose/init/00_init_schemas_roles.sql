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
\getenv harness_pw HARNESS_ROLE_PASSWORD
\getenv sleep_pw SLEEP_ROLE_PASSWORD
\getenv pgbouncer_pw PGBOUNCER_DB_PASSWORD

\if :{?cp_pw}
\else
  \set cp_pw 'dev_only_local_cp_override_me'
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
GRANT USAGE ON SCHEMA public TO cp_role, harness_role, sleep_worker_role, pgbouncer_role;
GRANT USAGE, CREATE ON SCHEMA cp TO cp_role;
GRANT USAGE, CREATE ON SCHEMA harness TO harness_role;
GRANT USAGE ON SCHEMA harness TO sleep_worker_role;

-- 5. PgBouncer Transaction Pooling rule:
--    Never use session-level SET. Always execute SET LOCAL inside an explicit transaction:
--    BEGIN;
--    SET LOCAL app.current_workspace_id = '01944...';
--    SET LOCAL hnsw.iterative_scan = relaxed_order;
--    ... SQL ...
--    COMMIT;
