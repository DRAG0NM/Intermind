-- 1. 启用必要扩展
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS vector;   -- 强制 pgvector >= 0.8.0
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- 2. 创建隔离 Schema
CREATE SCHEMA IF NOT EXISTS cp;
CREATE SCHEMA IF NOT EXISTS harness;

-- 3. 创建最小权限服务角色（从 DB 引擎层杜绝跨 Schema 查询）
CREATE ROLE cp_role LOGIN PASSWORD 'change_me_cp';
CREATE ROLE harness_role LOGIN PASSWORD 'change_me_harness';
CREATE ROLE sleep_worker_role LOGIN PASSWORD 'change_me_sleep';

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO cp_role, harness_role, sleep_worker_role; -- allow reading pgvector/pgcrypto/pg_trgm extensions without CREATE
GRANT USAGE, CREATE ON SCHEMA cp TO cp_role;
GRANT USAGE, CREATE ON SCHEMA harness TO harness_role;
GRANT USAGE ON SCHEMA harness TO sleep_worker_role;

-- 4. PgBouncer Transaction Pooling 铁律：
--    严禁使用会话级 SET！所有请求必须在显式事务内执行 SET LOCAL：
--    BEGIN;
--    SET LOCAL app.current_workspace_id = '01944...';
--    SET LOCAL hnsw.iterative_scan = relaxed_order;
--    ... SQL ...
--    COMMIT;
