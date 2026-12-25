package kernel_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/migrations"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	envTestCPPGURL        = "INTERMIND_TEST_CP_PG_URL"
	envTestCPMigratePGURL = "INTERMIND_TEST_CP_MIGRATE_PG_URL"
	envTestPGAdminURL     = "INTERMIND_TEST_PG_ADMIN_URL"
)

func liveTestUUID(t *testing.T) string {
	t.Helper()
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])
}

func openLiveCPPool(t *testing.T, envVar string) *pgxpool.Pool {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv(envVar))
	if dsn == "" {
		t.Skipf("skipping live PostgreSQL 17 integration test (%s is unset)", envVar)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pool, err := kernel.OpenPGPool(ctx, dsn)
	if err != nil {
		t.Fatalf("connect live PostgreSQL 17 (%s): %v", envVar, err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// TestPgOutboxStoreLiveRestartDiscoveryUnderCPRole proves H3-04 is fixed under live PG 17 + cp_role (NOBYPASSRLS):
// 1. Store A appends an outbox event under workspace RLS.
// 2. A brand-new restarted Store B with ZERO RegisterWorkspace calls runs OutboxRelay.PollOnce
//    and delivers the event cleanly (Attempted == 1, Published == 1, Failed == 0).
// 3. The pending workspace pointer is automatically cleaned up once drained, and missing/reset
//    app.current_workspace_id GUCs return 0 rows cleanly instead of throwing 22P02.
func TestPgOutboxStoreLiveRestartDiscoveryUnderCPRole(t *testing.T) {
	pool := openLiveCPPool(t, envTestCPPGURL)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	ws := contracts.WorkspaceID(liveTestUUID(t))
	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanCancel()
		tx, err := pool.Begin(cleanCtx)
		if err != nil {
			return
		}
		defer func() { _ = tx.Rollback(cleanCtx) }()
		_, _ = tx.Exec(cleanCtx, `SELECT set_config('app.current_workspace_id', $1, true)`, ws.String())
		_, _ = tx.Exec(cleanCtx, `DELETE FROM cp.outbox_events WHERE workspace_id = $1::uuid`, ws.String())
		_, _ = tx.Exec(cleanCtx, `DELETE FROM cp.outbox_pending_workspaces WHERE workspace_id = $1::uuid`, ws.String())
		_ = tx.Commit(cleanCtx)
	})

	// 1. Store A appends an outbox event under cp_role + FORCE RLS.
	storeA := kernel.NewPgOutboxStore(pool).WithOwner("relay-store-a")
	subj, err := kernel.BuildSubject(ws, "topology", "entity_upserted")
	if err != nil {
		t.Fatalf("BuildSubject: %v", err)
	}
	evt, err := kernel.NewCloudEvent(
		ws,
		"urn:intermind:control-plane:topology",
		"topology.entity.upserted.v1",
		subj,
		map[string]any{
			"entity_urn":  "urn:k8s:prod/checkout/deployment/api",
			"observed_at": time.Now().UTC().Format(time.RFC3339Nano),
		},
	)
	if err != nil {
		t.Fatalf("NewCloudEvent: %v", err)
	}
	payload, err := json.Marshal(evt)
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}
	if err := storeA.Append(ctx, kernel.OutboxRecord{
		ID:           evt.ID,
		WorkspaceID:  ws,
		EventType:    evt.Type,
		Subject:      evt.Subject,
		AggregateURN: "urn:k8s:prod/checkout/deployment/api",
		Payload:      payload,
		CreatedAt:    evt.Time,
		NextRetryAt:  evt.Time,
	}); err != nil {
		t.Fatalf("storeA.Append failed: %v", err)
	}

	// Verify querying cp.outbox_events with no workspace GUC returns 0 rows (no 22P02 crash!).
	var noGUCCount int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM cp.outbox_events`).Scan(&noGUCCount); err != nil {
		t.Fatalf("expected missing/reset workspace GUC query on cp.outbox_events not to throw 22P02, got: %v", err)
	}
	if noGUCCount != 0 {
		t.Fatalf("expected 0 rows from cp.outbox_events when GUC unset, got %d", noGUCCount)
	}

	// 2. Brand-new restarted Store B with ZERO RegisterWorkspace calls polls via OutboxRelay.PollOnce.
	storeB := kernel.NewPgOutboxStore(pool).WithOwner("relay-store-b")
	pub := kernel.NewInMemoryEventPublisher()
	secret := []byte("live-outbox-signing-secret-32byt")
	relay := kernel.NewOutboxRelay(storeB, pub, 50, 100*time.Millisecond, 2*time.Second).WithSigningSecret(secret)

	stats, err := relay.PollOnce(ctx)
	if err != nil {
		t.Fatalf("restarted OutboxRelay.PollOnce failed: %v", err)
	}
	if stats.Attempted != 1 || stats.Published != 1 || stats.Failed != 0 {
		t.Fatalf("expected Attempted=1 Published=1 Failed=0, got %+v", stats)
	}

	published := pub.Events()
	if len(published) != 1 {
		t.Fatalf("expected 1 published event, got %d", len(published))
	}
	if published[0].ID != evt.ID || published[0].IMEventSig == "" || !kernel.VerifyCloudEventSignature(published[0], secret) {
		t.Fatalf("expected valid top-level signed CloudEvent, got id=%q sig=%q", published[0].ID, published[0].IMEventSig)
	}

	// 3. After publishing, ws pointer is cleaned up and a subsequent PollOnce returns 0 cleanly.
	pendingAfter, err := storeB.DiscoverPendingWorkspaces(ctx, 100)
	if err != nil {
		t.Fatalf("DiscoverPendingWorkspaces after drain failed: %v", err)
	}
	for _, pws := range pendingAfter {
		if pws == ws {
			t.Fatalf("expected workspace %s to be cleaned up from cp.outbox_pending_workspaces after drain", ws)
		}
	}
	stats2, err := relay.PollOnce(ctx)
	if err != nil {
		t.Fatalf("second PollOnce failed: %v", err)
	}
	if stats2.Attempted != 0 || stats2.Published != 0 || stats2.Failed != 0 {
		t.Fatalf("expected empty second PollOnce, got %+v", stats2)
	}
}

// TestMigrationsLiveUpgradeFromV16Database proves H3-01 is fixed under live PG 17:
// simulating an existing v1.6 database with migrations 00001..00009 already applied raw
// and NO cp.schema_migrations table, RunMigrationsFromFS succeeds with 0 errors and is idempotent.
func TestMigrationsLiveUpgradeFromV16Database(t *testing.T) {
	envVar := envTestCPMigratePGURL
	if strings.TrimSpace(os.Getenv(envVar)) == "" {
		envVar = envTestCPPGURL
	}
	pool := openLiveCPPool(t, envVar)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Drop cp.schema_migrations to simulate a pre-v1.7/v1.6 database that had 00001..00009 applied raw.
	if _, err := pool.Exec(ctx, `DROP TABLE IF EXISTS cp.schema_migrations`); err != nil {
		t.Skipf("skipping v1.6 upgrade DDL simulation (connected role cannot drop cp.schema_migrations; set %s): %v", envTestCPMigratePGURL, err)
	}

	entries, err := fs.ReadDir(migrations.Files, ".")
	if err != nil {
		t.Fatalf("read embedded migrations: %v", err)
	}
	files := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".sql") {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)

	// Apply 00001..00009 raw (simulating an existing v1.6 database without cp.schema_migrations).
	for _, name := range files {
		if name >= "00010_" {
			break
		}
		raw, err := fs.ReadFile(migrations.Files, path.Clean(name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		upSQL := kernel.ExtractGooseUpSQL(string(raw))
		if _, err := pool.Exec(ctx, upSQL); err != nil {
			t.Fatalf("apply simulated v1.6 migration %s raw: %v", name, err)
		}
	}

	// Now run RunMigrationsFromFS against the simulated v1.6 DB: MUST succeed with 0 errors!
	applied, err := kernel.RunMigrationsFromFS(ctx, pool, migrations.Files)
	if err != nil {
		t.Fatalf("RunMigrationsFromFS upgrade from v1.6 failed: %v", err)
	}
	if applied != len(files) {
		t.Fatalf("expected all %d migrations recorded on v1.6 upgrade, got %d", len(files), applied)
	}

	// Re-running RunMigrationsFromFS MUST be idempotent (0 newly applied).
	applied2, err := kernel.RunMigrationsFromFS(ctx, pool, migrations.Files)
	if err != nil {
		t.Fatalf("idempotent second RunMigrationsFromFS failed: %v", err)
	}
	if applied2 != 0 {
		t.Fatalf("expected 0 newly applied on second run, got %d", applied2)
	}
}

// TestPgOutboxStoreLivePaginationWith150StalePointersUnderCPRole proves H3-04 residual is fixed:
// pre-seeding 150 stale workspace UUID pointers (with earlier updated_at) in cp.outbox_pending_workspaces
// cannot starve workspace #151; a brand-new restarted OutboxRelay.PollOnce discovers & publishes
// workspace #151 on the VERY FIRST poll (Attempted=1, Published=1, Failed=0) AND drains stale pointers.
func TestPgOutboxStoreLivePaginationWith150StalePointersUnderCPRole(t *testing.T) {
	pool := openLiveCPPool(t, envTestCPPGURL)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	const staleCount = 150
	staleWorkspaces := make([]string, 0, staleCount)
	for i := 0; i < staleCount; i++ {
		staleWorkspaces = append(staleWorkspaces, liveTestUUID(t))
	}
	realWS := contracts.WorkspaceID(liveTestUUID(t))

	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cleanCancel()
		tx, err := pool.Begin(cleanCtx)
		if err != nil {
			return
		}
		defer func() { _ = tx.Rollback(cleanCtx) }()
		_, _ = tx.Exec(cleanCtx, `SELECT set_config('app.current_workspace_id', $1, true)`, realWS.String())
		_, _ = tx.Exec(cleanCtx, `DELETE FROM cp.outbox_events WHERE workspace_id = $1::uuid`, realWS.String())
		_, _ = tx.Exec(cleanCtx, `DELETE FROM cp.outbox_pending_workspaces WHERE workspace_id = $1::uuid`, realWS.String())
		_, _ = tx.Exec(cleanCtx, `DELETE FROM cp.outbox_pending_workspaces WHERE workspace_id = ANY($1::uuid[])`, staleWorkspaces)
		_ = tx.Commit(cleanCtx)
	})

	// Pre-seed 150 stale pointers with earlier updated_at timestamps (1 hour ago + i seconds).
	baseStaleTime := time.Now().UTC().Add(-1 * time.Hour)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin seed stale pointers tx: %v", err)
	}
	for i, sws := range staleWorkspaces {
		if _, err := tx.Exec(
			ctx,
			`INSERT INTO cp.outbox_pending_workspaces (workspace_id, updated_at) VALUES ($1::uuid, $2) ON CONFLICT (workspace_id) DO UPDATE SET updated_at = EXCLUDED.updated_at`,
			sws,
			baseStaleTime.Add(time.Duration(i)*time.Second),
		); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatalf("seed stale pointer %d: %v", i, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit seed stale pointers tx: %v", err)
	}

	// Append 1 real event for workspace #151 (newer updated_at = NOW()).
	storeA := kernel.NewPgOutboxStore(pool).WithOwner("relay-seed-151")
	subj, err := kernel.BuildSubject(realWS, "topology", "entity_upserted")
	if err != nil {
		t.Fatalf("BuildSubject: %v", err)
	}
	evt, err := kernel.NewCloudEvent(
		realWS,
		"urn:intermind:control-plane:topology",
		"topology.entity.upserted.v1",
		subj,
		map[string]any{
			"entity_urn":  "urn:k8s:prod/checkout/deployment/ws151",
			"observed_at": time.Now().UTC().Format(time.RFC3339Nano),
		},
	)
	if err != nil {
		t.Fatalf("NewCloudEvent: %v", err)
	}
	payload, err := json.Marshal(evt)
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}
	if err := storeA.Append(ctx, kernel.OutboxRecord{
		ID:           evt.ID,
		WorkspaceID:  realWS,
		EventType:    evt.Type,
		Subject:      evt.Subject,
		AggregateURN: "urn:k8s:prod/checkout/deployment/ws151",
		Payload:      payload,
		CreatedAt:    evt.Time,
		NextRetryAt:  evt.Time,
	}); err != nil {
		t.Fatalf("storeA.Append workspace #151 failed: %v", err)
	}

	// Brand-new restarted Store B with ZERO RegisterWorkspace calls polls ONCE.
	storeB := kernel.NewPgOutboxStore(pool).WithOwner("relay-paginated-b")
	pub := kernel.NewInMemoryEventPublisher()
	secret := []byte("live-paginated-outbox-secret-32b")
	relay := kernel.NewOutboxRelay(storeB, pub, 50, 100*time.Millisecond, 2*time.Second).WithSigningSecret(secret)

	stats, err := relay.PollOnce(ctx)
	if err != nil {
		t.Fatalf("restarted OutboxRelay.PollOnce failed: %v", err)
	}
	if stats.Attempted != 1 || stats.Published != 1 || stats.Failed != 0 {
		t.Fatalf("expected Attempted=1 Published=1 Failed=0 on first poll past 150 stale pointers, got %+v", stats)
	}

	published := pub.Events()
	if len(published) != 1 || published[0].ID != evt.ID || !kernel.VerifyCloudEventSignature(published[0], secret) {
		t.Fatalf("expected workspace #151 event %q signed & published, got %+v", evt.ID, published)
	}

	// Verify all 150 stale pointers + workspace #151 pointer were automatically drained!
	var remainingStale int
	if err := pool.QueryRow(
		ctx,
		`SELECT COUNT(*) FROM cp.outbox_pending_workspaces WHERE workspace_id = ANY($1::uuid[]) OR workspace_id = $2::uuid`,
		staleWorkspaces,
		realWS.String(),
	).Scan(&remainingStale); err != nil {
		t.Fatalf("count remaining pointers: %v", err)
	}
	if remainingStale != 0 {
		t.Fatalf("expected all 150 stale pointers and workspace #151 pointer to be drained, got %d remaining", remainingStale)
	}
}

func extractDSNPassword(rawDSN, fallback string) string {
	trimmed := strings.TrimSpace(rawDSN)
	if trimmed == "" {
		return fallback
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.User == nil {
		return fallback
	}
	if pw, ok := u.User.Password(); ok && pw != "" {
		return pw
	}
	return fallback
}

func replaceDSNUserAndDB(baseAdminDSN, user, password, dbName string) (string, error) {
	u, err := url.Parse(baseAdminDSN)
	if err != nil {
		return "", err
	}
	u.User = url.UserPassword(user, password)
	u.Path = "/" + dbName
	return u.String(), nil
}

func stripPsqlMetaDirectives(raw string) string {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	out := make([]string, 0, len(lines))
	inPsqlIf := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, `\if`) {
			inPsqlIf = true
			continue
		}
		if strings.HasPrefix(trimmed, `\endif`) {
			inPsqlIf = false
			continue
		}
		if inPsqlIf || strings.HasPrefix(trimmed, `\`) {
			continue
		}
		out = append(out, line)
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}

// TestMigrationsLiveUpgradeFromRealV16CPRoleOwnerDatabase proves H3-01 end-to-end on a TRUE v1.6 DB:
// 1. Creates an isolated temporary database where `cp_role` owns schema `cp` and applies 00001..00009
//    directly as `cp_role` (without cp.schema_migrations and without cp_migrator owning anything).
// 2. Inserts a real unpublished outbox event into cp.outbox_events as `cp_role`.
// 3. Runs deploy/compose/init/01_upgrade_v16_ownership.sql as `postgres` (and verifies idempotency).
// 4. Runs kernel.RunMigrationsFromFS as `cp_migrator` (00001..00012) and verifies 0 errors + idempotency.
// 5. Proves ALL cp.* tables/partitions are owned by `cp_migrator` (0 owned by `cp_role`), ALL have
//    ENABLE + FORCE RLS, `cp_role` fails ALTER TABLE cp.workspaces DISABLE ROW LEVEL SECURITY, and
//    `cp_role` cannot invoke cp.backfill_pending_outbox_workspaces().
// 6. Proves a brand-new restarted OutboxRelay.PollOnce running as `cp_role` with ZERO RegisterWorkspace
//    calls discovers and publishes the pre-existing v1.6 outbox row (Attempted=1, Published=1, Failed=0).
func TestMigrationsLiveUpgradeFromRealV16CPRoleOwnerDatabase(t *testing.T) {
	adminDSN := strings.TrimSpace(os.Getenv(envTestPGAdminURL))
	if adminDSN == "" {
		t.Skipf("skipping real v1.6 cp_role-owner live upgrade test (%s is unset)", envTestPGAdminURL)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	adminPool, err := kernel.OpenPGPool(ctx, adminDSN)
	if err != nil {
		t.Fatalf("connect admin PG (%s): %v", envTestPGAdminURL, err)
	}
	defer adminPool.Close()

	var randBytes [6]byte
	if _, err := rand.Read(randBytes[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	tempDB := "intermind_v16_upgrade_" + hex.EncodeToString(randBytes[:])

	if _, err := adminPool.Exec(ctx, fmt.Sprintf(`CREATE DATABASE %s`, tempDB)); err != nil {
		t.Fatalf("CREATE DATABASE %s: %v", tempDB, err)
	}
	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cleanCancel()
		_, _ = adminPool.Exec(cleanCtx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()`, tempDB)
		_, _ = adminPool.Exec(cleanCtx, fmt.Sprintf(`DROP DATABASE IF EXISTS %s`, tempDB))
	})

	cpRolePW := extractDSNPassword(os.Getenv(envTestCPPGURL), "dev_only_local_cp_override_me")
	cpMigratorPW := extractDSNPassword(os.Getenv(envTestCPMigratePGURL), "dev_only_local_cp_migrator_override_me")

	// Extract postgres user/password from adminDSN to connect to tempDB as superuser.
	adminURL, err := url.Parse(adminDSN)
	if err != nil || adminURL.User == nil {
		t.Fatalf("parse %s: %v", envTestPGAdminURL, err)
	}
	pgUser := adminURL.User.Username()
	pgPW, _ := adminURL.User.Password()

	tempAdminDSN, err := replaceDSNUserAndDB(adminDSN, pgUser, pgPW, tempDB)
	if err != nil {
		t.Fatalf("build temp admin DSN: %v", err)
	}
	tempCPRoleDSN, err := replaceDSNUserAndDB(adminDSN, "cp_role", cpRolePW, tempDB)
	if err != nil {
		t.Fatalf("build temp cp_role DSN: %v", err)
	}
	tempMigratorDSN, err := replaceDSNUserAndDB(adminDSN, "cp_migrator", cpMigratorPW, tempDB)
	if err != nil {
		t.Fatalf("build temp cp_migrator DSN: %v", err)
	}

	tempAdminPool, err := kernel.OpenPGPool(ctx, tempAdminDSN)
	if err != nil {
		t.Fatalf("connect temp admin pool: %v", err)
	}
	defer tempAdminPool.Close()

	// 1. Initialize tempDB in TRUE v1.6 state: cp_role owns schema `cp` and creates 00001..00009.
	escapedCPRolePW := strings.ReplaceAll(cpRolePW, "'", "''")
	setupV16SQL := fmt.Sprintf(`
CREATE EXTENSION IF NOT EXISTS pgcrypto;
DO $$
BEGIN
	IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'cp_role') THEN
		EXECUTE format('CREATE ROLE cp_role LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD %%L', '%s');
	END IF;
END $$;
GRANT CONNECT ON DATABASE %s TO cp_role;
GRANT USAGE ON SCHEMA public TO cp_role;
CREATE SCHEMA cp AUTHORIZATION cp_role;
`, escapedCPRolePW, tempDB)
	if _, err := tempAdminPool.Exec(ctx, setupV16SQL); err != nil {
		t.Fatalf("initialize v1.6 schema cp owned by cp_role: %v", err)
	}

	v16CPRolePool, err := kernel.OpenPGPool(ctx, tempCPRoleDSN)
	if err != nil {
		t.Fatalf("connect v1.6 cp_role pool: %v", err)
	}

	entries, err := fs.ReadDir(migrations.Files, ".")
	if err != nil {
		v16CPRolePool.Close()
		t.Fatalf("read embedded migrations: %v", err)
	}
	allMigrationFiles := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".sql") {
			allMigrationFiles = append(allMigrationFiles, e.Name())
		}
	}
	sort.Strings(allMigrationFiles)

	for _, name := range allMigrationFiles {
		if name >= "00010_" {
			break
		}
		raw, err := fs.ReadFile(migrations.Files, path.Clean(name))
		if err != nil {
			v16CPRolePool.Close()
			t.Fatalf("read migration %s: %v", name, err)
		}
		upSQL := kernel.ExtractGooseUpSQL(string(raw))
		if _, err := v16CPRolePool.Exec(ctx, upSQL); err != nil {
			v16CPRolePool.Close()
			t.Fatalf("apply v1.6 migration %s as cp_role: %v", name, err)
		}
	}

	// Verify v1.6 precondition: cp.outbox_events is genuinely owned by cp_role.
	var v16Owner string
	if err := tempAdminPool.QueryRow(ctx, `
		SELECT pg_catalog.pg_get_userbyid(c.relowner)
		FROM pg_catalog.pg_class c
		JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'cp' AND c.relname = 'outbox_events'
	`).Scan(&v16Owner); err != nil {
		v16CPRolePool.Close()
		t.Fatalf("verify v1.6 owner: %v", err)
	}
	if v16Owner != "cp_role" {
		v16CPRolePool.Close()
		t.Fatalf("expected v1.6 precondition owner=cp_role, got %q", v16Owner)
	}

	// 2. Insert a real pre-existing unpublished v1.6 outbox event as cp_role under RLS.
	v16WS := contracts.WorkspaceID(liveTestUUID(t))
	subj, err := kernel.BuildSubject(v16WS, "topology", "entity_upserted")
	if err != nil {
		v16CPRolePool.Close()
		t.Fatalf("BuildSubject: %v", err)
	}
	v16Event, err := kernel.NewCloudEvent(
		v16WS,
		"urn:intermind:control-plane:topology",
		"topology.entity.upserted.v1",
		subj,
		map[string]any{
			"entity_urn":  "urn:k8s:prod/legacy/deployment/v16-service",
			"observed_at": time.Now().UTC().Format(time.RFC3339Nano),
		},
	)
	if err != nil {
		v16CPRolePool.Close()
		t.Fatalf("NewCloudEvent: %v", err)
	}
	v16Payload, err := json.Marshal(v16Event)
	if err != nil {
		v16CPRolePool.Close()
		t.Fatalf("marshal v1.6 event: %v", err)
	}

	seedTx, err := v16CPRolePool.Begin(ctx)
	if err != nil {
		v16CPRolePool.Close()
		t.Fatalf("begin v1.6 seed tx: %v", err)
	}
	if _, err := seedTx.Exec(ctx, `SELECT set_config('app.current_workspace_id', $1, true)`, v16WS.String()); err != nil {
		_ = seedTx.Rollback(ctx)
		v16CPRolePool.Close()
		t.Fatalf("set v1.6 workspace GUC: %v", err)
	}
	if _, err := seedTx.Exec(
		ctx,
		`INSERT INTO cp.outbox_events (id, workspace_id, event_type, subject, aggregate_urn, payload, created_at, next_retry_at)
		 VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6::jsonb, $7, $8)`,
		v16Event.ID,
		v16WS.String(),
		v16Event.Type,
		v16Event.Subject,
		"urn:k8s:prod/legacy/deployment/v16-service",
		v16Payload,
		v16Event.Time,
		v16Event.Time,
	); err != nil {
		_ = seedTx.Rollback(ctx)
		v16CPRolePool.Close()
		t.Fatalf("insert v1.6 outbox event as cp_role: %v", err)
	}
	if err := seedTx.Commit(ctx); err != nil {
		v16CPRolePool.Close()
		t.Fatalf("commit v1.6 seed tx: %v", err)
	}
	v16CPRolePool.Close()

	// 3. Run deploy/compose/init/01_upgrade_v16_ownership.sql as postgres (twice to prove idempotency).
	upgradeScriptPath := filepath.Join("..", "..", "..", "deploy", "compose", "init", "01_upgrade_v16_ownership.sql")
	upgradeRaw, err := os.ReadFile(upgradeScriptPath)
	if err != nil {
		t.Fatalf("read %s: %v", upgradeScriptPath, err)
	}
	upgradeSQL := stripPsqlMetaDirectives(string(upgradeRaw))
	for run := 1; run <= 2; run++ {
		conn, err := tempAdminPool.Acquire(ctx)
		if err != nil {
			t.Fatalf("acquire admin conn run %d: %v", run, err)
		}
		if _, err := conn.Exec(ctx, `SELECT set_config('intermind.cp_migrator_password', $1, false)`, cpMigratorPW); err != nil {
			conn.Release()
			t.Fatalf("set cp_migrator password GUC run %d: %v", run, err)
		}
		if _, err := conn.Exec(ctx, upgradeSQL); err != nil {
			conn.Release()
			t.Fatalf("execute 01_upgrade_v16_ownership.sql run %d: %v", run, err)
		}
		conn.Release()
	}

	// 4. Run kernel.RunMigrationsFromFS as cp_migrator (00001..00012).
	migratorPool, err := kernel.OpenPGPool(ctx, tempMigratorDSN)
	if err != nil {
		t.Fatalf("connect cp_migrator pool: %v", err)
	}
	defer migratorPool.Close()

	applied, err := kernel.RunMigrationsFromFS(ctx, migratorPool, migrations.Files)
	if err != nil {
		t.Fatalf("RunMigrationsFromFS as cp_migrator after v1.6 ownership upgrade failed: %v", err)
	}
	if applied != len(allMigrationFiles) {
		t.Fatalf("expected all %d migrations applied, got %d", len(allMigrationFiles), applied)
	}
	applied2, err := kernel.RunMigrationsFromFS(ctx, migratorPool, migrations.Files)
	if err != nil {
		t.Fatalf("second idempotent RunMigrationsFromFS as cp_migrator failed: %v", err)
	}
	if applied2 != 0 {
		t.Fatalf("expected 0 migrations applied on second run, got %d", applied2)
	}

	// 5. Prove ALL cp.* tables/partitions are owned by cp_migrator (0 owned by cp_role) and have ENABLE + FORCE RLS.
	var (
		totalTables    int
		cpRoleOwned    int
		nonMigratorOwn int
		missingRLS     int
	)
	if err := tempAdminPool.QueryRow(ctx, `
		SELECT
			COUNT(*),
			COUNT(*) FILTER (WHERE pg_catalog.pg_get_userbyid(c.relowner) = 'cp_role'),
			COUNT(*) FILTER (WHERE pg_catalog.pg_get_userbyid(c.relowner) <> 'cp_migrator'),
			COUNT(*) FILTER (WHERE NOT (c.relrowsecurity AND c.relforcerowsecurity))
		FROM pg_catalog.pg_class c
		JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'cp'
		  AND c.relkind IN ('r', 'p')
	`).Scan(&totalTables, &cpRoleOwned, &nonMigratorOwn, &missingRLS); err != nil {
		t.Fatalf("inspect cp.* table ownership and RLS: %v", err)
	}
	if totalTables == 0 {
		t.Fatal("expected cp.* tables to exist after upgrade")
	}
	if cpRoleOwned != 0 || nonMigratorOwn != 0 {
		t.Fatalf("expected all %d cp.* tables/partitions owned by cp_migrator (0 cp_role), got cp_role=%d non_migrator=%d", totalTables, cpRoleOwned, nonMigratorOwn)
	}
	if missingRLS != 0 {
		t.Fatalf("expected all %d cp.* tables/partitions to have ENABLE+FORCE RLS, got %d missing", totalTables, missingRLS)
	}

	// Verify cp_role fails DDL RLS disable AND cannot call cp.backfill_pending_outbox_workspaces().
	upgradedCPRolePool, err := kernel.OpenPGPool(ctx, tempCPRoleDSN)
	if err != nil {
		t.Fatalf("connect upgraded cp_role pool: %v", err)
	}
	defer upgradedCPRolePool.Close()

	if _, err := upgradedCPRolePool.Exec(ctx, `ALTER TABLE cp.workspaces DISABLE ROW LEVEL SECURITY`); err == nil {
		t.Fatal("SECURITY VIOLATION: cp_role must NOT be able to DISABLE ROW LEVEL SECURITY on cp.workspaces")
	}
	if _, err := upgradedCPRolePool.Exec(ctx, `SELECT cp.backfill_pending_outbox_workspaces()`); err == nil {
		t.Fatal("SECURITY VIOLATION: cp_role must NOT have EXECUTE privilege on cp.backfill_pending_outbox_workspaces()")
	}

	// 6. Prove a brand-new restarted OutboxRelay.PollOnce running as cp_role with ZERO RegisterWorkspace
	//    calls discovers and publishes the pre-existing v1.6 outbox event!
	restartedStore := kernel.NewPgOutboxStore(upgradedCPRolePool).WithOwner("relay-v19-post-upgrade")
	pub := kernel.NewInMemoryEventPublisher()
	secret := []byte("v16-to-v19-upgrade-signing-key32")
	relay := kernel.NewOutboxRelay(restartedStore, pub, 50, 100*time.Millisecond, 2*time.Second).WithSigningSecret(secret)

	stats, err := relay.PollOnce(ctx)
	if err != nil {
		t.Fatalf("post-upgrade OutboxRelay.PollOnce failed: %v", err)
	}
	if stats.Attempted != 1 || stats.Published != 1 || stats.Failed != 0 {
		t.Fatalf("expected Attempted=1 Published=1 Failed=0 for pre-existing v1.6 outbox row, got %+v", stats)
	}
	events := pub.Events()
	if len(events) != 1 || events[0].ID != v16Event.ID || !kernel.VerifyCloudEventSignature(events[0], secret) {
		t.Fatalf("expected pre-existing v1.6 event %q signed & published, got %+v", v16Event.ID, events)
	}
}
