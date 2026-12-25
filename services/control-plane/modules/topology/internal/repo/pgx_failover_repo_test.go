package repo

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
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

	// 4. ExecuteFailover locks source lease (FOR UPDATE), validates expected_epoch + lease_token,
	// records idempotency_key in cp.failover_executions, fences source & promotes target in one RLS-scoped tx.
	callIdx := 0
	failoverTx := &stubTx{
		rowFn: func(sql string, args ...any) pgx.Row {
			callIdx++
			switch callIdx {
			case 1:
				if !strings.Contains(sql, "INSERT INTO cp.failover_executions") {
					t.Fatalf("expected failover_executions placeholder insert on call 1, got:\n%s", sql)
				}
				return stubPgRow{scanFn: func(dest ...any) error {
					*(dest[0].(*string)) = "fo-idem-pgx-1"
					return nil
				}}
			case 2:
				if !strings.Contains(sql, "FOR UPDATE") || !strings.Contains(sql, "cp.region_leases") {
					t.Fatalf("expected SELECT ... FOR UPDATE on cp.region_leases on call 2, got:\n%s", sql)
				}
				return stubPgRow{scanFn: func(dest ...any) error {
					*(dest[0].(*string)) = ws.String()
					*(dest[1].(*string)) = "us-east-1"
					*(dest[2].(*string)) = "cp-us-1"
					*(dest[3].(*string)) = "ftok_abc"
					*(dest[4].(*int64)) = 2
					*(dest[5].(*string)) = "active"
					*(dest[6].(*int64)) = 0
					*(dest[7].(*time.Time)) = now.Add(-time.Minute)
					*(dest[8].(*time.Time)) = now.Add(30 * time.Second)
					*(dest[9].(*time.Time)) = now
					*(dest[10].(*time.Time)) = now
					return nil
				}}
			case 3:
				if !strings.Contains(sql, "health_state = 'fenced'") {
					t.Fatalf("expected fence SQL on call 3, got:\n%s", sql)
				}
				return stubPgRow{scanFn: func(dest ...any) error {
					*(dest[0].(*string)) = ws.String()
					*(dest[1].(*string)) = "us-east-1"
					*(dest[2].(*string)) = "cp-us-1"
					*(dest[3].(*string)) = "fenced_tok"
					*(dest[4].(*int64)) = 2
					*(dest[5].(*string)) = "fenced"
					*(dest[6].(*int64)) = 0
					*(dest[7].(*time.Time)) = now.Add(-time.Minute)
					*(dest[8].(*time.Time)) = now
					*(dest[9].(*time.Time)) = now
					return nil
				}}
			default:
				if !strings.Contains(sql, "failover_count     = cp.region_leases.failover_count + 1") {
					t.Fatalf("expected promote SQL on call 4, got:\n%s", sql)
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
			}
		},
	}
	r.db = &stubPool{tx: failoverTx}
	src, dst, replayed, err := r.ExecuteFailoverAtomic(ctx, domain.TriggerFailoverRequest{
		WorkspaceID:      ws,
		SourceRegion:     "us-east-1",
		TargetRegion:     "eu-west-1",
		TargetInstanceID: "cp-eu-1",
		ExpectedEpoch:    2,
		LeaseToken:       "ftok_abc",
		IdempotencyKey:   "fo-idem-pgx-1",
	}, "ftok_new")
	if err != nil {
		t.Fatalf("ExecuteFailoverAtomic failed: %v", err)
	}
	if replayed || !failoverTx.committed || callIdx != 4 {
		t.Fatalf("expected single committed tx with 4 row queries and replayed=false, committed=%v calls=%d replayed=%v", failoverTx.committed, callIdx, replayed)
	}
	if len(failoverTx.execCalls) != 2 || !strings.Contains(failoverTx.execCalls[1].sql, "UPDATE cp.failover_executions") {
		t.Fatalf("expected set_config + finalize failover_executions execs, got %+v", failoverTx.execCalls)
	}
	if src.HealthState != domain.RegionHealthFenced || dst.Epoch != 3 || dst.FailoverCount != 1 {
		t.Fatalf("unexpected failover result: src=%+v dst=%+v", src, dst)
	}

	// 4b. ExecuteFailoverAtomic rejects mismatched expected_epoch inside FOR UPDATE tx without fencing.
	badEpochTx := &stubTx{
		rowFn: func(sql string, _ ...any) pgx.Row {
			return stubPgRow{scanFn: func(dest ...any) error {
				*(dest[0].(*string)) = ws.String()
				*(dest[1].(*string)) = "us-east-1"
				*(dest[2].(*string)) = "cp-us-1"
				*(dest[3].(*string)) = "ftok_abc"
				*(dest[4].(*int64)) = 2
				*(dest[5].(*string)) = "active"
				*(dest[6].(*int64)) = 0
				*(dest[7].(*time.Time)) = now.Add(-time.Minute)
				*(dest[8].(*time.Time)) = now.Add(30 * time.Second)
				*(dest[9].(*time.Time)) = now
				*(dest[10].(*time.Time)) = now
				return nil
			}}
		},
	}
	r.db = &stubPool{tx: badEpochTx}
	if _, _, _, err := r.ExecuteFailoverAtomic(ctx, domain.TriggerFailoverRequest{
		WorkspaceID:      ws,
		SourceRegion:     "us-east-1",
		TargetRegion:     "eu-west-1",
		TargetInstanceID: "cp-eu-1",
		ExpectedEpoch:    99,
		LeaseToken:       "ftok_abc",
	}, ""); !errors.Is(err, domain.ErrEpochMismatch) {
		t.Fatalf("expected ErrEpochMismatch inside tx, got %v", err)
	}
	if badEpochTx.committed {
		t.Fatal("expected rollback on epoch mismatch")
	}

	// 4c. ExecuteFailoverAtomic replays cleanly when idempotency_key already exists in cp.failover_executions.
	replayReq := domain.TriggerFailoverRequest{
		WorkspaceID:      ws,
		SourceRegion:     "us-east-1",
		TargetRegion:     "eu-west-1",
		TargetInstanceID: "cp-eu-1",
		ExpectedEpoch:    2,
		LeaseToken:       "ftok_abc",
		IdempotencyKey:   "fo-idem-pgx-1",
	}
	normReplay, _ := replayReq.ValidateAndNormalize()
	storedPayload := `{"fingerprint":"` + domain.FailoverRequestFingerprint(normReplay) + `","source_lease":{"workspace_id":"` + ws.String() + `","region":"us-east-1","leader_instance_id":"cp-us-1","lease_token":"fenced_tok","epoch":2,"health_state":"fenced"},"target_lease":{"workspace_id":"` + ws.String() + `","region":"eu-west-1","leader_instance_id":"cp-eu-1","lease_token":"ftok_new","epoch":3,"health_state":"active","failover_count":1}}`
	replayIdx := 0
	replayTx := &stubTx{
		rowFn: func(sql string, _ ...any) pgx.Row {
			replayIdx++
			if replayIdx == 1 {
				// ON CONFLICT DO NOTHING RETURNING -> no rows
				return stubPgRow{scanFn: func(_ ...any) error { return pgx.ErrNoRows }}
			}
			if !strings.Contains(sql, "FROM cp.failover_executions") || !strings.Contains(sql, "FOR UPDATE") {
				t.Fatalf("expected SELECT ... FROM cp.failover_executions FOR UPDATE, got:\n%s", sql)
			}
			return stubPgRow{scanFn: func(dest ...any) error {
				*(dest[0].(*string)) = "us-east-1"
				*(dest[1].(*string)) = "eu-west-1"
				*(dest[2].(*int64)) = 3
				*(dest[3].(*[]byte)) = []byte(storedPayload)
				return nil
			}}
		},
	}
	r.db = &stubPool{tx: replayTx}
	rSrc, rDst, wasReplayed, err := r.ExecuteFailoverAtomic(ctx, replayReq, "")
	if err != nil || !wasReplayed || rDst.Epoch != 3 || rSrc.HealthState != domain.RegionHealthFenced {
		t.Fatalf("expected transactional idempotent replay, got src=%+v dst=%+v replayed=%v err=%v", rSrc, rDst, wasReplayed, err)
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

type failingExecTx struct {
	*stubTx
	execFn func(sql string, args ...any) error
}

func (t *failingExecTx) Exec(ctx context.Context, sql string, args ...any) error {
	if t.execFn != nil {
		if err := t.execFn(sql, args...); err != nil {
			t.execCalls = append(t.execCalls, recordedCall{sql: sql, args: args})
			return err
		}
	}
	return t.stubTx.Exec(ctx, sql, args...)
}

type failingExecPool struct {
	tx *failingExecTx
}

func (p *failingExecPool) Begin(_ context.Context) (pgxTx, error) { return p.tx, nil }

func makeFailoverRowFn(ws contracts.WorkspaceID, now time.Time, idemKey string, callIdx *int) func(sql string, args ...any) pgx.Row {
	return func(sql string, args ...any) pgx.Row {
		*callIdx++
		switch *callIdx {
		case 1:
			return stubPgRow{scanFn: func(dest ...any) error {
				*(dest[0].(*string)) = idemKey
				return nil
			}}
		case 2:
			return stubPgRow{scanFn: func(dest ...any) error {
				*(dest[0].(*string)) = ws.String()
				*(dest[1].(*string)) = "us-east-1"
				*(dest[2].(*string)) = "cp-us-1"
				*(dest[3].(*string)) = "ftok_abc"
				*(dest[4].(*int64)) = 2
				*(dest[5].(*string)) = "active"
				*(dest[6].(*int64)) = 0
				*(dest[7].(*time.Time)) = now.Add(-time.Minute)
				*(dest[8].(*time.Time)) = now.Add(30 * time.Second)
				*(dest[9].(*time.Time)) = now
				*(dest[10].(*time.Time)) = now
				return nil
			}}
		case 3:
			return stubPgRow{scanFn: func(dest ...any) error {
				*(dest[0].(*string)) = ws.String()
				*(dest[1].(*string)) = "us-east-1"
				*(dest[2].(*string)) = "cp-us-1"
				*(dest[3].(*string)) = "fenced_tok"
				*(dest[4].(*int64)) = 2
				*(dest[5].(*string)) = "fenced"
				*(dest[6].(*int64)) = 0
				*(dest[7].(*time.Time)) = now.Add(-time.Minute)
				*(dest[8].(*time.Time)) = now
				*(dest[9].(*time.Time)) = now
				return nil
			}}
		default:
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
		}
	}
}

func TestPGXFailoverRepositoryExecuteFailoverAtomicWithOutbox(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("11111111-1111-1111-1111-111111111111")
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	req := domain.TriggerFailoverRequest{
		WorkspaceID:      ws,
		SourceRegion:     "us-east-1",
		TargetRegion:     "eu-west-1",
		TargetInstanceID: "cp-eu-1",
		ExpectedEpoch:    2,
		LeaseToken:       "ftok_abc",
		IdempotencyKey:   "fo-idem-outbox-tx-1",
	}

	buildRec := func(src, dst domain.RegionLease) (kernel.OutboxRecord, error) {
		return kernel.OutboxRecord{
			ID:           "55555555-5555-5555-8555-555555555555",
			WorkspaceID:  ws,
			EventType:    "topology.region.failover.v1",
			Subject:      "intermind.v1." + ws.String() + ".topology.region_failover",
			AggregateURN: "urn:region:" + src.Region + "->" + dst.Region,
			Payload:      json.RawMessage(`{"ok":true}`),
			CreatedAt:    now,
		}, nil
	}

	// 1. Fresh execution inserts cp.outbox_events AND upserts cp.outbox_pending_workspaces in the SAME tx.
	callIdx := 0
	tx := &stubTx{rowFn: makeFailoverRowFn(ws, now, req.IdempotencyKey, &callIdx)}
	r := &PGXFailoverRepository{db: &stubPool{tx: tx}}

	src, dst, replayed, err := r.ExecuteFailoverAtomicWithOutbox(ctx, req, "ftok_new", buildRec)
	if err != nil {
		t.Fatalf("ExecuteFailoverAtomicWithOutbox failed: %v", err)
	}
	if replayed || !tx.committed || src.HealthState != domain.RegionHealthFenced || dst.Epoch != 3 {
		t.Fatalf("unexpected result: src=%+v dst=%+v replayed=%v committed=%v", src, dst, replayed, tx.committed)
	}
	if len(tx.execCalls) != 4 {
		t.Fatalf("expected 4 exec calls (set_config, finalize, insert outbox, upsert pending), got %d: %+v", len(tx.execCalls), tx.execCalls)
	}
	if !strings.Contains(tx.execCalls[2].sql, "INSERT INTO cp.outbox_events") {
		t.Fatalf("expected cp.outbox_events insert on exec 3, got:\n%s", tx.execCalls[2].sql)
	}
	if !strings.Contains(tx.execCalls[3].sql, "INSERT INTO cp.outbox_pending_workspaces") {
		t.Fatalf("expected cp.outbox_pending_workspaces upsert on exec 4, got:\n%s", tx.execCalls[3].sql)
	}

	// 2. Outbox insert failure rolls back the entire transaction (no committed failover without outbox).
	failIdx := 0
	failTx := &failingExecTx{
		stubTx: &stubTx{rowFn: makeFailoverRowFn(ws, now, req.IdempotencyKey, &failIdx)},
		execFn: func(sql string, _ ...any) error {
			if strings.Contains(sql, "INSERT INTO cp.outbox_events") {
				return errors.New("outbox disk full")
			}
			return nil
		},
	}
	r.db = &failingExecPool{tx: failTx}
	if _, _, _, err := r.ExecuteFailoverAtomicWithOutbox(ctx, req, "ftok_new", buildRec); err == nil || !strings.Contains(err.Error(), "outbox disk full") {
		t.Fatalf("expected outbox insert error, got %v", err)
	}
	if failTx.committed || !failTx.rolledBack {
		t.Fatalf("expected rollback (not commit) when outbox insert fails, committed=%v rolledBack=%v", failTx.committed, failTx.rolledBack)
	}

	// 3. Pending workspace upsert failure also rolls back the entire transaction.
	pendIdx := 0
	pendTx := &failingExecTx{
		stubTx: &stubTx{rowFn: makeFailoverRowFn(ws, now, req.IdempotencyKey, &pendIdx)},
		execFn: func(sql string, _ ...any) error {
			if strings.Contains(sql, "INSERT INTO cp.outbox_pending_workspaces") {
				return errors.New("pending pointer error")
			}
			return nil
		},
	}
	r.db = &failingExecPool{tx: pendTx}
	if _, _, _, err := r.ExecuteFailoverAtomicWithOutbox(ctx, req, "ftok_new", buildRec); err == nil || !strings.Contains(err.Error(), "pending pointer error") {
		t.Fatalf("expected pending workspace upsert error, got %v", err)
	}
	if pendTx.committed || !pendTx.rolledBack {
		t.Fatalf("expected rollback when pending workspace upsert fails, committed=%v rolledBack=%v", pendTx.committed, pendTx.rolledBack)
	}

	// 4. On replay, buildOutbox is NOT called and no outbox insert runs.
	normReplay, _ := req.ValidateAndNormalize()
	storedPayload := `{"fingerprint":"` + domain.FailoverRequestFingerprint(normReplay) + `","source_lease":{"workspace_id":"` + ws.String() + `","region":"us-east-1","leader_instance_id":"cp-us-1","lease_token":"fenced_tok","epoch":2,"health_state":"fenced"},"target_lease":{"workspace_id":"` + ws.String() + `","region":"eu-west-1","leader_instance_id":"cp-eu-1","lease_token":"ftok_new","epoch":3,"health_state":"active","failover_count":1}}`
	repIdx := 0
	repTx := &stubTx{
		rowFn: func(sql string, _ ...any) pgx.Row {
			repIdx++
			if repIdx == 1 {
				return stubPgRow{scanFn: func(_ ...any) error { return pgx.ErrNoRows }}
			}
			return stubPgRow{scanFn: func(dest ...any) error {
				*(dest[0].(*string)) = "us-east-1"
				*(dest[1].(*string)) = "eu-west-1"
				*(dest[2].(*int64)) = 3
				*(dest[3].(*[]byte)) = []byte(storedPayload)
				return nil
			}}
		},
	}
	r.db = &stubPool{tx: repTx}
	buildCalled := false
	_, _, wasReplayed, err := r.ExecuteFailoverAtomicWithOutbox(ctx, req, "ftok_new", func(src, dst domain.RegionLease) (kernel.OutboxRecord, error) {
		buildCalled = true
		return buildRec(src, dst)
	})
	if err != nil || !wasReplayed || buildCalled {
		t.Fatalf("expected replay without calling buildOutbox, wasReplayed=%v buildCalled=%v err=%v", wasReplayed, buildCalled, err)
	}
	if len(repTx.execCalls) != 1 {
		t.Fatalf("expected only set_config exec on replay, got %d exec calls", len(repTx.execCalls))
	}
}
