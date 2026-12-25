package kernel_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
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
