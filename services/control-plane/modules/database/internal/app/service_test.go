package app_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/database/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/database/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

type stubInspector struct {
	poolStats domain.PoolStats
	poolErr   error
	queries   []domain.ActiveQuery
	queryErr  error
	delay     time.Duration
}

func (s *stubInspector) InspectPoolStats(ctx context.Context, inst domain.DBInstance) (domain.PoolStats, error) {
	if s.delay > 0 {
		select {
		case <-time.After(s.delay):
		case <-ctx.Done():
			return domain.PoolStats{}, ctx.Err()
		}
	}
	if s.poolErr != nil {
		return domain.PoolStats{}, s.poolErr
	}
	st := s.poolStats
	st.InstanceURN = inst.URN
	return st, nil
}

func (s *stubInspector) InspectActiveQueries(ctx context.Context, _ string) ([]domain.ActiveQuery, error) {
	if s.delay > 0 {
		select {
		case <-time.After(s.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if s.queryErr != nil {
		return nil, s.queryErr
	}
	return s.queries, nil
}

type stubSQLGuard struct {
	dec kernel.GuardDecision
	err error
}

func (g *stubSQLGuard) CheckShell(_ context.Context, _ string) (kernel.GuardDecision, error) {
	return kernel.GuardDecision{Allowed: true}, nil
}

func (g *stubSQLGuard) CheckSQL(_ context.Context, _ string) (kernel.GuardDecision, error) {
	return g.dec, g.err
}

func (g *stubSQLGuard) Redact(_ context.Context, text string) (string, error) {
	return text, nil
}

func TestRedactCredentials(t *testing.T) {
	cases := []struct {
		name string
		in   string
		leak string
		want string
	}{
		{"empty", "", "", ""},
		{"postgres_dsn", "dial postgres://admin:s3cr3tPass@10.0.0.5:5432/prod failed", "s3cr3tPass", "postgres://[REDACTED]@10.0.0.5:5432/prod"},
		{"postgresql_dsn", "postgresql://user:p@ss@db.local/app", "p@ss", "postgresql://[REDACTED]@"},
		{"mysql_dsn", "mysql://root:topsecret@127.0.0.1:3306/db", "topsecret", "mysql://[REDACTED]@127.0.0.1:3306/db"},
		{"redis_dsn", "redis://:redispass@cache:6379/0", "redispass", "redis://[REDACTED]@cache:6379/0"},
		{"kv_password", "host=db password='my secret pw' port=5432", "my secret pw", "password=[REDACTED]"},
		{"kv_passwd", "passwd=hunter2;user=bob", "hunter2", "passwd=[REDACTED]"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := app.RedactCredentials(tc.in)
			if tc.leak != "" && strings.Contains(got, tc.leak) {
				t.Fatalf("secret %q leaked in %q", tc.leak, got)
			}
			if !strings.Contains(got, tc.want) {
				t.Fatalf("expected %q to contain %q", got, tc.want)
			}
		})
	}
}

func TestDatabaseUpsertGetListAndWorkspaceIsolation(t *testing.T) {
	ctx := context.Background()
	wsA := contracts.WorkspaceID("ws_db_alpha")
	wsB := contracts.WorkspaceID("ws_db_beta")
	svc := app.NewService(nil)

	// Plaintext credential_ref must be rejected.
	if _, err := svc.UpsertInstance(ctx, app.UpsertInstanceInput{
		WorkspaceID:   wsA,
		URN:           "urn:intermind:db:bad",
		Name:          "bad-db",
		Engine:        domain.EnginePostgres,
		Host:          "10.0.0.1",
		Port:          5432,
		CredentialRef: "postgres://admin:secret@10.0.0.1/app",
	}); err == nil {
		t.Fatal("expected plaintext DSN credential_ref to be rejected")
	}

	pg, err := svc.UpsertInstance(ctx, app.UpsertInstanceInput{
		WorkspaceID:     wsA,
		URN:             "urn:intermind:db:pg-02",
		Name:            "primary-pg",
		Engine:          domain.EnginePostgres,
		Host:            "10.0.0.10",
		Port:            5432,
		DatabaseName:    "intermind",
		CredentialRef:   "vault://prod/db/pg-02",
		PoolMaxConns:    100,
		PoolActiveConns: 40,
		PoolIdleConns:   60,
		Status:          domain.StatusOnline,
	})
	if err != nil {
		t.Fatalf("UpsertInstance failed: %v", err)
	}
	if pg.Version != 1 {
		t.Fatalf("expected version 1, got %d", pg.Version)
	}

	// Re-upsert increments version and preserves ID.
	pgUpdated, err := svc.UpsertInstance(ctx, app.UpsertInstanceInput{
		WorkspaceID:     wsA,
		URN:             "urn:intermind:db:pg-02",
		Name:            "primary-pg",
		Engine:          domain.EnginePostgres,
		Host:            "10.0.0.10",
		Port:            5432,
		DatabaseName:    "intermind",
		CredentialRef:   "vault://prod/db/pg-02",
		PoolMaxConns:    100,
		PoolActiveConns: 80,
		PoolIdleConns:   20,
		Status:          domain.StatusDegraded,
	})
	if err != nil {
		t.Fatalf("re-UpsertInstance failed: %v", err)
	}
	if pgUpdated.ID != pg.ID || pgUpdated.Version != 2 {
		t.Fatalf("expected same ID and version 2, got id=%s v=%d", pgUpdated.ID, pgUpdated.Version)
	}

	// Second instance for sort verification.
	if _, err := svc.UpsertInstance(ctx, app.UpsertInstanceInput{
		WorkspaceID:   wsA,
		URN:           "urn:intermind:db:mysql-01",
		Name:          "billing-mysql",
		Engine:        domain.EngineMySQL,
		Host:          "10.0.0.11",
		Port:          3306,
		CredentialRef: "secret://prod/mysql-01",
	}); err != nil {
		t.Fatalf("mysql UpsertInstance failed: %v", err)
	}

	listA, err := svc.ListInstances(ctx, wsA)
	if err != nil || len(listA) != 2 {
		t.Fatalf("expected 2 instances in wsA, got %d err=%v", len(listA), err)
	}
	if listA[0].URN != "urn:intermind:db:mysql-01" || listA[1].URN != "urn:intermind:db:pg-02" {
		t.Fatalf("expected sorted URNs, got %s, %s", listA[0].URN, listA[1].URN)
	}

	// Workspace isolation.
	if _, err := svc.GetInstance(ctx, wsB, pg.URN); !errors.Is(err, app.ErrInstanceNotFound) {
		t.Fatalf("expected cross-workspace GetInstance ErrInstanceNotFound, got %v", err)
	}
	listB, err := svc.ListInstances(ctx, wsB)
	if err != nil || len(listB) != 0 {
		t.Fatalf("expected empty list in wsB, got %d err=%v", len(listB), err)
	}
}

func TestDatabaseInspectPoolAndActiveQueries(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_db_inspect")
	svc := app.NewService(nil)

	pgURN := "urn:intermind:db:pg-live"
	redisURN := "urn:intermind:db:redis-01"
	for _, in := range []app.UpsertInstanceInput{
		{
			WorkspaceID:     ws,
			URN:             pgURN,
			Name:            "pg-live",
			Engine:          domain.EnginePostgres,
			Host:            "10.0.0.20",
			Port:            5432,
			CredentialRef:   "vault://prod/pg-live",
			PoolMaxConns:    50,
			PoolActiveConns: 10,
			PoolIdleConns:   40,
		},
		{
			WorkspaceID:     ws,
			URN:             redisURN,
			Name:            "redis-01",
			Engine:          domain.EngineRedis,
			Host:            "10.0.0.30",
			Port:            6379,
			CredentialRef:   "env://REDIS_HANDLE",
			PoolActiveConns: 12,
		},
	} {
		if _, err := svc.UpsertInstance(ctx, in); err != nil {
			t.Fatal(err)
		}
	}

	// Simulated pool stats when no inspector attached.
	simStats, err := svc.InspectPool(ctx, ws, pgURN)
	if err != nil || !simStats.Simulated || simStats.MaxConns != 50 {
		t.Fatalf("unexpected simulated pool stats: %+v err=%v", simStats, err)
	}

	// Arbitrary / mutating SQL rejected.
	for _, bad := range []string{"SELECT * FROM users", "DROP TABLE orders", "DELETE FROM t"} {
		if _, err := svc.InspectActiveQueries(ctx, ws, pgURN, bad); !errors.Is(err, app.ErrArbitrarySQLForbidden) {
			t.Fatalf("expected ErrArbitrarySQLForbidden for %q, got %v", bad, err)
		}
	}

	// Active SQL on Redis rejected.
	if _, err := svc.InspectActiveQueries(ctx, ws, redisURN, "active_connections"); !errors.Is(err, app.ErrInvalidEngine) {
		t.Fatalf("expected ErrInvalidEngine for Redis active queries, got %v", err)
	}

	// Live inspector returning credentials in error must be redacted.
	svc.WithTargetInspector(pgURN, &stubInspector{
		poolErr:  errors.New("connect failed: postgres://app:SuperSecret99@10.0.0.20:5432/db password=leakme"),
		queryErr: errors.New("auth failed: passwd='secret'"),
	})
	if _, err := svc.InspectPool(ctx, ws, pgURN); err == nil || strings.Contains(err.Error(), "SuperSecret99") || strings.Contains(err.Error(), "leakme") {
		t.Fatalf("expected redacted pool error, got %v", err)
	}
	if _, err := svc.InspectActiveQueries(ctx, ws, pgURN, "active_connections"); err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatalf("expected redacted query error, got %v", err)
	}

	// Live inspector timeout propagation.
	svc.WithInspectTimeout(20 * time.Millisecond).WithTargetInspector(pgURN, &stubInspector{
		delay: 200 * time.Millisecond,
	})
	if _, err := svc.InspectPool(ctx, ws, pgURN); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}

	// Successful live inspector execution.
	svc.WithInspectTimeout(time.Second).WithTargetInspector(pgURN, &stubInspector{
		poolStats: domain.PoolStats{MaxConns: 100, ActiveConns: 25, IdleConns: 75, Health: "healthy"},
		queries:   []domain.ActiveQuery{{PID: 77, State: "active", DurationMS: 5, Query: "SELECT 1"}},
	})
	liveStats, err := svc.InspectPool(ctx, ws, pgURN)
	if err != nil || liveStats.Simulated || liveStats.MaxConns != 100 {
		t.Fatalf("unexpected live pool stats: %+v err=%v", liveStats, err)
	}
	liveQ, err := svc.InspectActiveQueries(ctx, ws, pgURN, "replication_lag")
	if err != nil || liveQ.Simulated || liveQ.Template != "replication_lag" || len(liveQ.Queries) != 1 {
		t.Fatalf("unexpected live active queries: %+v err=%v", liveQ, err)
	}

	// Guard denial fails closed.
	svc.WithGuard(&stubSQLGuard{dec: kernel.GuardDecision{Allowed: false, Reason: "blocked by policy"}})
	if _, err := svc.InspectActiveQueries(ctx, ws, pgURN, "active_connections"); !errors.Is(err, app.ErrMutatingQueryForbidden) {
		t.Fatalf("expected ErrMutatingQueryForbidden on guard denial, got %v", err)
	}
	svc.WithGuard(&stubSQLGuard{err: errors.New("guard down")})
	if _, err := svc.InspectActiveQueries(ctx, ws, pgURN, "active_connections"); !errors.Is(err, app.ErrMutatingQueryForbidden) {
		t.Fatalf("expected ErrMutatingQueryForbidden on guard error, got %v", err)
	}

	// Redis readonly inspection.
	if _, err := svc.InspectRedisInfo(ctx, ws, pgURN, "INFO"); !errors.Is(err, app.ErrInvalidEngine) {
		t.Fatalf("expected ErrInvalidEngine for postgres redis_info, got %v", err)
	}
	if _, err := svc.InspectRedisInfo(ctx, ws, redisURN, "FLUSHALL"); !errors.Is(err, app.ErrMutatingQueryForbidden) {
		t.Fatalf("expected ErrMutatingQueryForbidden for FLUSHALL, got %v", err)
	}
	rInfo, err := svc.InspectRedisInfo(ctx, ws, redisURN, "")
	if err != nil || rInfo.Command != "INFO" || rInfo.ConnectedClients != 12 || !rInfo.Simulated {
		t.Fatalf("unexpected redis info: %+v err=%v", rInfo, err)
	}
}

func TestDatabaseConcurrentUpsertAndInspect(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_db_race")
	svc := app.NewService(nil)

	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			urn := "urn:intermind:db:pg-race"
			_, _ = svc.UpsertInstance(ctx, app.UpsertInstanceInput{
				WorkspaceID:     ws,
				URN:             urn,
				Name:            "race-db",
				Engine:          domain.EnginePostgres,
				Host:            "10.0.0.50",
				Port:            5432,
				CredentialRef:   "vault://race/pg",
				PoolMaxConns:    100,
				PoolActiveConns: i,
			})
			_, _ = svc.InspectPool(ctx, ws, urn)
		}(i)
	}
	wg.Wait()
}
