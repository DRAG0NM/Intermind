package app_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/database/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/database/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

type leakingSecretInspector struct {
	errMsg string
}

func (l *leakingSecretInspector) InspectPoolStats(_ context.Context, _ domain.DBInstance) (domain.PoolStats, error) {
	return domain.PoolStats{}, errors.New(l.errMsg)
}

func (l *leakingSecretInspector) InspectActiveQueries(_ context.Context, _ string) ([]domain.ActiveQuery, error) {
	return nil, errors.New(l.errMsg)
}

func TestDatabaseConcurrentSoak(t *testing.T) {
	ctx := context.Background()
	svc := app.NewService(nil)

	workspaces := []contracts.WorkspaceID{
		"ws_db_soak_alpha",
		"ws_db_soak_beta",
		"ws_db_soak_gamma",
		"ws_db_soak_delta",
	}
	wsEmpty := contracts.WorkspaceID("ws_db_soak_empty")

	const (
		totalWorkers = 16
		templates    = 3
	)
	allowedTemplates := []string{
		string(domain.DiagnosticTemplateActiveConnections),
		string(domain.DiagnosticTemplatePGSettingsSummary),
		string(domain.DiagnosticTemplateReplicationLag),
	}
	badCredRefs := []string{
		"postgres://admin:SuperSecretDBPass1@db.internal:5432/app",
		"mysql://root:MySQLSecretPass2@mysql.internal:3306/app",
		"redis://:RedisSecretPass3@redis.internal:6379/0",
		"vault://db:pass@vault.internal/creds",
		"password=PlaintextLeakPass",
	}
	secretErrSamples := []struct {
		errMsg string
		secret string
	}{
		{"dial failed for postgres://svc:TopSecretPg99@db.internal:5432/prod", "TopSecretPg99"},
		{"dial failed for mysql://root:TopSecretMySQL42@mysql.internal:3306/prod", "TopSecretMySQL42"},
		{"auth failed for redis://:TopSecretRedis88@redis.internal:6379/0", "TopSecretRedis88"},
		{"connection refused: host=db password=TopSecretKV77 sslmode=require", "TopSecretKV77"},
	}

	var (
		mu              sync.Mutex
		totalRegistered int
		totalInspected  int
		sqlRejected     int
		credRejected    int
		redactedChecks  int
		crossWSDenied   int
		wg              sync.WaitGroup
	)
	errCh := make(chan error, totalWorkers)

	for w := 0; w < totalWorkers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			ws := workspaces[workerID%len(workspaces)]
			otherWS := workspaces[(workerID+1)%len(workspaces)]

			// Reject plaintext / DSN credential refs.
			for _, badCred := range badCredRefs {
				_, err := svc.UpsertInstance(ctx, app.UpsertInstanceInput{
					WorkspaceID:   ws,
					URN:           fmt.Sprintf("urn:db:soak:bad-%d", workerID),
					Name:          "bad-db",
					Engine:        domain.EnginePostgres,
					Host:          "db.internal",
					Port:          5432,
					CredentialRef: badCred,
					PoolMaxConns:  50,
				})
				if err == nil {
					errCh <- fmt.Errorf("worker %d expected credential rejection for %q", workerID, badCred)
					return
				}
				mu.Lock()
				credRejected++
				mu.Unlock()
			}

			pgURN := fmt.Sprintf("urn:db:soak:pg-w%02d", workerID)
			if _, err := svc.UpsertInstance(ctx, app.UpsertInstanceInput{
				WorkspaceID:     ws,
				URN:             pgURN,
				Name:            fmt.Sprintf("pg-w%02d", workerID),
				Engine:          domain.EnginePostgres,
				Host:            fmt.Sprintf("pg-%02d.internal", workerID),
				Port:            5432,
				DatabaseName:    "intermind",
				CredentialRef:   fmt.Sprintf("vault://db/pg/worker-%02d", workerID),
				PoolMaxConns:    100,
				PoolActiveConns: 20 + workerID,
				PoolIdleConns:   10,
				Status:          domain.StatusOnline,
			}); err != nil {
				errCh <- fmt.Errorf("worker %d UpsertInstance pg failed: %w", workerID, err)
				return
			}

			redisURN := fmt.Sprintf("urn:db:soak:redis-w%02d", workerID)
			if _, err := svc.UpsertInstance(ctx, app.UpsertInstanceInput{
				WorkspaceID:     ws,
				URN:             redisURN,
				Name:            fmt.Sprintf("redis-w%02d", workerID),
				Engine:          domain.EngineRedis,
				Host:            fmt.Sprintf("redis-%02d.internal", workerID),
				Port:            6379,
				CredentialRef:   fmt.Sprintf("env://REDIS_HANDLE_W%02d", workerID),
				PoolMaxConns:    64,
				PoolActiveConns: 8,
				PoolIdleConns:   4,
				Status:          domain.StatusOnline,
			}); err != nil {
				errCh <- fmt.Errorf("worker %d UpsertInstance redis failed: %w", workerID, err)
				return
			}

			mu.Lock()
			totalRegistered += 2
			mu.Unlock()

			// Read-only template inspections succeed.
			for _, tmpl := range allowedTemplates {
				res, err := svc.InspectActiveQueries(ctx, ws, pgURN, tmpl)
				if err != nil {
					errCh <- fmt.Errorf("worker %d InspectActiveQueries(%s) failed: %w", workerID, tmpl, err)
					return
				}
				if res.Template != tmpl || !res.Simulated || len(res.Queries) == 0 {
					errCh <- fmt.Errorf("worker %d unexpected template result for %s: %+v", workerID, tmpl, res)
					return
				}
				mu.Lock()
				totalInspected++
				mu.Unlock()
			}
			if _, err := svc.InspectPool(ctx, ws, pgURN); err != nil {
				errCh <- fmt.Errorf("worker %d InspectPool failed: %w", workerID, err)
				return
			}
			if _, err := svc.InspectRedisInfo(ctx, ws, redisURN, "INFO"); err != nil {
				errCh <- fmt.Errorf("worker %d InspectRedisInfo(INFO) failed: %w", workerID, err)
				return
			}
			if _, err := svc.InspectRedisInfo(ctx, ws, redisURN, "FLUSHALL"); !errors.Is(err, app.ErrMutatingQueryForbidden) {
				errCh <- fmt.Errorf("worker %d expected FLUSHALL rejection, got %v", workerID, err)
				return
			}

			// Arbitrary / mutating SQL strictly rejected.
			for _, badSQL := range []string{"SELECT * FROM users", "DROP TABLE hosts", "DELETE FROM audit_logs"} {
				if _, err := svc.InspectActiveQueries(ctx, ws, pgURN, badSQL); !errors.Is(err, app.ErrArbitrarySQLForbidden) {
					errCh <- fmt.Errorf("worker %d expected ErrArbitrarySQLForbidden for %q, got %v", workerID, badSQL, err)
					return
				}
				mu.Lock()
				sqlRejected++
				mu.Unlock()
			}

			// Strict workspace isolation on Get/Inspect.
			if _, err := svc.GetInstance(ctx, otherWS, pgURN); !errors.Is(err, app.ErrInstanceNotFound) {
				errCh <- fmt.Errorf("worker %d cross-workspace GetInstance leaked %s", workerID, pgURN)
				return
			}
			if _, err := svc.InspectPool(ctx, otherWS, pgURN); !errors.Is(err, app.ErrInstanceNotFound) {
				errCh <- fmt.Errorf("worker %d cross-workspace InspectPool leaked %s", workerID, pgURN)
				return
			}
			if _, err := svc.InspectActiveQueries(ctx, otherWS, pgURN, "active_connections"); !errors.Is(err, app.ErrInstanceNotFound) {
				errCh <- fmt.Errorf("worker %d cross-workspace InspectActiveQueries leaked %s", workerID, pgURN)
				return
			}
			mu.Lock()
			crossWSDenied += 3
			mu.Unlock()

			// DSN password redaction on live inspector errors.
			sample := secretErrSamples[workerID%len(secretErrSamples)]
			redactURN := fmt.Sprintf("urn:db:soak:redact-w%02d", workerID)
			if _, err := svc.UpsertInstance(ctx, app.UpsertInstanceInput{
				WorkspaceID:   ws,
				URN:           redactURN,
				Name:          fmt.Sprintf("redact-w%02d", workerID),
				Engine:        domain.EnginePostgres,
				Host:          "db-redact.internal",
				Port:          5432,
				CredentialRef: "kms://db/redact-key",
				PoolMaxConns:  20,
			}); err != nil {
				errCh <- fmt.Errorf("worker %d UpsertInstance redact failed: %w", workerID, err)
				return
			}
			svc.WithTargetInspector(redactURN, &leakingSecretInspector{errMsg: sample.errMsg})
			_, poolErr := svc.InspectPool(ctx, ws, redactURN)
			if poolErr == nil || !strings.Contains(poolErr.Error(), "[REDACTED]") || strings.Contains(poolErr.Error(), sample.secret) {
				errCh <- fmt.Errorf("worker %d InspectPool failed to redact secret %q: %v", workerID, sample.secret, poolErr)
				return
			}
			_, queryErr := svc.InspectActiveQueries(ctx, ws, redactURN, "active_connections")
			if queryErr == nil || !strings.Contains(queryErr.Error(), "[REDACTED]") || strings.Contains(queryErr.Error(), sample.secret) {
				errCh <- fmt.Errorf("worker %d InspectActiveQueries failed to redact secret %q: %v", workerID, sample.secret, queryErr)
				return
			}
			mu.Lock()
			totalRegistered++
			redactedChecks += 2
			mu.Unlock()
		}(w)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	if totalRegistered != totalWorkers*3 {
		t.Fatalf("registered mismatch: got %d, want %d", totalRegistered, totalWorkers*3)
	}
	if totalInspected != totalWorkers*templates || sqlRejected != totalWorkers*3 {
		t.Fatalf("inspection metrics mismatch: inspected=%d sqlRejected=%d", totalInspected, sqlRejected)
	}
	if credRejected != totalWorkers*len(badCredRefs) || redactedChecks != totalWorkers*2 || crossWSDenied != totalWorkers*3 {
		t.Fatalf("security metrics mismatch: credRejected=%d redactedChecks=%d crossWSDenied=%d", credRejected, redactedChecks, crossWSDenied)
	}

	expectedPerWS := (totalWorkers / len(workspaces)) * 3
	for _, ws := range workspaces {
		list, err := svc.ListInstances(ctx, ws)
		if err != nil {
			t.Fatalf("ListInstances %s failed: %v", ws, err)
		}
		if len(list) != expectedPerWS {
			t.Fatalf("workspace %s instance count mismatch: got %d, want %d", ws, len(list), expectedPerWS)
		}
		for _, inst := range list {
			if inst.WorkspaceID != ws {
				t.Fatalf("ListInstances %s leaked instance from %s", ws, inst.WorkspaceID)
			}
		}
	}
	empty, err := svc.ListInstances(ctx, wsEmpty)
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty sentinel workspace leaked %d instances (err=%v)", len(empty), err)
	}
}
