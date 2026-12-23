package repo

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/jackc/pgx/v5"
)

func TestPGXFailoverRepositoryNilPoolAndUUIDGuard(t *testing.T) {
	ctx := context.Background()
	nilRepo := NewPGXFailoverRepository(nil)
	validWS := contracts.WorkspaceID("11111111-1111-1111-1111-111111111111")

	if _, err := nilRepo.ListLeases(ctx, validWS); err == nil {
		t.Fatal("expected nil pool error on ListLeases")
	}
	if _, err := nilRepo.AcquireLease(ctx, domain.AcquireLeaseRequest{
		WorkspaceID:      validWS,
		Region:           "us-east-1",
		LeaderInstanceID: "cp-1",
		TTL:              30 * time.Second,
	}); err == nil {
		t.Fatal("expected nil pool error on AcquireLease")
	}

	tx := &stubTx{}
	r := &PGXFailoverRepository{db: &stubPool{tx: tx}}
	invalidWS := contracts.WorkspaceID("not-a-uuid")
	if _, err := r.ListLeases(ctx, invalidWS); err == nil {
		t.Fatal("expected UUID validation error on ListLeases")
	}
	if _, err := r.GetLease(ctx, invalidWS, "us-east-1"); err == nil {
		t.Fatal("expected UUID validation error on GetLease")
	}
	if _, err := r.AcquireLease(ctx, domain.AcquireLeaseRequest{
		WorkspaceID:      invalidWS,
		Region:           "us-east-1",
		LeaderInstanceID: "cp-1",
		TTL:              30 * time.Second,
	}); err == nil {
		t.Fatal("expected UUID validation error on AcquireLease")
	}
	if _, _, err := r.ExecuteFailover(ctx, domain.TriggerFailoverRequest{
		WorkspaceID:      invalidWS,
		SourceRegion:     "us-east-1",
		TargetRegion:     "eu-west-1",
		TargetInstanceID: "cp-eu-1",
	}, "ftok_1"); err == nil {
		t.Fatal("expected UUID validation error on ExecuteFailover")
	}
	if _, err := r.VerifyFencingToken(ctx, invalidWS, "us-east-1", "ftok_1", 1); err == nil {
		t.Fatal("expected UUID validation error on VerifyFencingToken")
	}
	if len(tx.execCalls) != 0 {
		t.Fatalf("expected zero DB calls on invalid UUID, got %d", len(tx.execCalls))
	}
}

func TestPGXFailoverRepositorySQLContractsAndRLS(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("11111111-1111-1111-1111-111111111111")
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	// 1. AcquireLease executes RLS set_config + atomic ON CONFLICT ... WHERE ... RETURNING.
	acquireTx := &stubTx{
		rowFn: func(sql string, args ...any) pgx.Row {
			if !strings.Contains(sql, "INSERT INTO cp.region_leases") ||
				!strings.Contains(sql, "ON CONFLICT (workspace_id, region) DO UPDATE") ||
				!strings.Contains(sql, "cp.region_leases.expires_at <= NOW()") ||
				!strings.Contains(sql, "cp.region_leases.leader_instance_id = EXCLUDED.leader_instance_id") ||
				!strings.Contains(sql, "cp.region_leases.lease_token = $6") ||
				!strings.Contains(sql, "cp.region_leases.health_state = 'fenced'") {
				t.Fatalf("unexpected AcquireLease SQL:\n%s", sql)
			}
			// Fresh CSPRNG token passed in $4 must NEVER equal client-supplied $6.
			if len(args) != 6 || args[3].(string) == "" || args[3].(string) == args[5].(string) {
				t.Fatalf("expected fresh CSPRNG token in $4 distinct from client proof $6, got args=%v", args)
			}
			return stubPgRow{scanFn: func(dest ...any) error {
				*(dest[0].(*string)) = ws.String()
				*(dest[1].(*string)) = "us-east-1"
				*(dest[2].(*string)) = "cp-us-1"
				*(dest[3].(*string)) = "ftok_abc"
				*(dest[4].(*int64)) = 1
				*(dest[5].(*string)) = "active"
				*(dest[6].(*int64)) = 0
				*(dest[7].(*time.Time)) = now
				*(dest[8].(*time.Time)) = now.Add(30 * time.Second)
				*(dest[9].(*time.Time)) = now
				return nil
			}}
		},
	}
	r := &PGXFailoverRepository{db: &stubPool{tx: acquireTx}}
	lease, err := r.AcquireLease(ctx, domain.AcquireLeaseRequest{
		WorkspaceID:      ws,
		Region:           "us-east-1",
		LeaderInstanceID: "cp-us-1",
		TTL:              30 * time.Second,
		LeaseToken:       "ftok_abc",
	})
	if err != nil {
		t.Fatalf("AcquireLease failed: %v", err)
	}
	if !acquireTx.committed || len(acquireTx.execCalls) != 1 || !strings.Contains(acquireTx.execCalls[0].sql, "app.current_workspace_id") {
		t.Fatalf("expected RLS set_config + commit on AcquireLease, execCalls=%+v committed=%v", acquireTx.execCalls, acquireTx.committed)
	}
	if lease.Epoch != 1 || lease.LeaseToken != "ftok_abc" || lease.HealthState != domain.RegionHealthActive {
		t.Fatalf("unexpected lease: %+v", lease)
	}

	// 2. AcquireLease maps pgx.ErrNoRows (WHERE predicate false) to domain.ErrLeaseHeldByOther.
	conflictTx := &stubTx{}
	r.db = &stubPool{tx: conflictTx}
	if _, err := r.AcquireLease(ctx, domain.AcquireLeaseRequest{
		WorkspaceID:      ws,
		Region:           "us-east-1",
		LeaderInstanceID: "cp-us-2",
		TTL:              30 * time.Second,
	}); !errors.Is(err, domain.ErrLeaseHeldByOther) {
		t.Fatalf("expected domain.ErrLeaseHeldByOther, got %v", err)
	}
	if conflictTx.committed {
		t.Fatal("expected rollback, not commit, on conflict")
	}

	// 3. GetLease maps pgx.ErrNoRows to domain.ErrLeaseNotFound.
	missTx := &stubTx{}
	r.db = &stubPool{tx: missTx}
	if _, err := r.GetLease(ctx, ws, "ap-northeast-1"); !errors.Is(err, domain.ErrLeaseNotFound) {
		t.Fatalf("expected domain.ErrLeaseNotFound, got %v", err)
	}

	// 4. ExecuteFailover fences source & promotes target in one RLS-scoped transaction.
	callIdx := 0
	failoverTx := &stubTx{
		rowFn: func(sql string, args ...any) pgx.Row {
			callIdx++
			if callIdx == 1 {
				if !strings.Contains(sql, "health_state = 'fenced'") {
					t.Fatalf("expected fence SQL on call 1, got:\n%s", sql)
				}
				return stubPgRow{scanFn: func(dest ...any) error {
					*(dest[0].(*string)) = ws.String()
					*(dest[1].(*string)) = "us-east-1"
					*(dest[2].(*string)) = "cp-us-1"
					*(dest[3].(*string)) = "ftok_abc"
					*(dest[4].(*int64)) = 2
					*(dest[5].(*string)) = "fenced"
					*(dest[6].(*int64)) = 0
					*(dest[7].(*time.Time)) = now.Add(-time.Minute)
					*(dest[8].(*time.Time)) = now
					*(dest[9].(*time.Time)) = now
					return nil
				}}
			}
			if !strings.Contains(sql, "failover_count     = cp.region_leases.failover_count + 1") {
				t.Fatalf("expected promote SQL on call 2, got:\n%s", sql)
			}
			// Verify minNewEpoch passed to promote SQL is source.Epoch + 1 = 3.
			if args[4].(int64) != 3 {
				t.Fatalf("expected minNewEpoch=3, got %v", args[4])
			}
			return stubPgRow{scanFn: func(dest ...any) error {
				*(dest[0].(*string)) = ws.String()
				*(dest[1].(*string)) = "eu-west-1"
				*(dest[2].(*string)) = "cp-eu-1"
				*(dest[3].(*string)) = "ftok_new"
				*(dest[4].(*int64)) = 3
				*(dest[5].(*string)) = "active"
				*(dest[6].(*int64)) = 1
				*(dest[7].(*time.Time)) = now
				*(dest[8].(*time.Time)) = now.Add(30 * time.Second)
				*(dest[9].(*time.Time)) = now
				return nil
			}}
		},
	}
	r.db = &stubPool{tx: failoverTx}
	src, dst, err := r.ExecuteFailover(ctx, domain.TriggerFailoverRequest{
		WorkspaceID:      ws,
		SourceRegion:     "us-east-1",
		TargetRegion:     "eu-west-1",
		TargetInstanceID: "cp-eu-1",
	}, "ftok_new")
	if err != nil {
		t.Fatalf("ExecuteFailover failed: %v", err)
	}
	if !failoverTx.committed || callIdx != 2 {
		t.Fatalf("expected single committed tx with 2 row queries, committed=%v calls=%d", failoverTx.committed, callIdx)
	}
	if src.HealthState != domain.RegionHealthFenced || dst.Epoch != 3 || dst.FailoverCount != 1 {
		t.Fatalf("unexpected failover result: src=%+v dst=%+v", src, dst)
	}

	// 5. VerifyFencingToken evaluates DB NOW() and rejects stale tokens cleanly.
	verifyTx := &stubTx{
		rowFn: func(sql string, _ ...any) pgx.Row {
			if !strings.Contains(sql, "NOW()") {
				t.Fatalf("expected DB NOW() in VerifyFencingToken SQL, got:\n%s", sql)
			}
			return stubPgRow{scanFn: func(dest ...any) error {
				*(dest[0].(*string)) = ws.String()
				*(dest[1].(*string)) = "eu-west-1"
				*(dest[2].(*string)) = "cp-eu-1"
				*(dest[3].(*string)) = "ftok_new"
				*(dest[4].(*int64)) = 3
				*(dest[5].(*string)) = "active"
				*(dest[6].(*int64)) = 1
				*(dest[7].(*time.Time)) = now
				*(dest[8].(*time.Time)) = now.Add(30 * time.Second)
				*(dest[9].(*time.Time)) = now
				*(dest[10].(*time.Time)) = now.Add(5 * time.Second)
				return nil
			}}
		},
	}
	r.db = &stubPool{tx: verifyTx}
	okRes, err := r.VerifyFencingToken(ctx, ws, "eu-west-1", "ftok_new", 3)
	if err != nil || !okRes.Valid || okRes.CurrentEpoch != 3 {
		t.Fatalf("expected valid fencing verification, got %+v err=%v", okRes, err)
	}
	staleRes, err := r.VerifyFencingToken(ctx, ws, "eu-west-1", "ftok_old", 1)
	if err != nil || staleRes.Valid {
		t.Fatalf("expected stale token rejection, got %+v err=%v", staleRes, err)
	}

	// 6. ListLeases reads sorted rows under RLS.
	listTx := &stubTx{
		queryFn: func(sql string, _ ...any) (pgx.Rows, error) {
			if !strings.Contains(sql, "ORDER BY region ASC") {
				t.Fatalf("expected ORDER BY region ASC, got:\n%s", sql)
			}
			return &stubPgRows{
				data: [][]any{
					{ws.String(), "eu-west-1", "cp-eu-1", "ftok_new", int64(3), "active", int64(1), now, now.Add(30 * time.Second), now},
					{ws.String(), "us-east-1", "cp-us-1", "ftok_abc", int64(2), "fenced", int64(0), now, now, now},
				},
			}, nil
		},
	}
	r.db = &stubPool{tx: listTx}
	leases, err := r.ListLeases(ctx, ws)
	if err != nil || len(leases) != 2 || leases[0].Region != "eu-west-1" || leases[1].HealthState != domain.RegionHealthFenced {
		t.Fatalf("unexpected ListLeases output: leases=%+v err=%v", leases, err)
	}
}
