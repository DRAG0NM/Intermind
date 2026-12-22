package domain_test

import (
	"errors"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/database/internal/domain"
)

func TestValidateReadOnlySQLBlocksSideEffectFunctionsAndExecutableComments(t *testing.T) {
	blocked := []string{
		"SELECT pg_read_file('/etc/passwd')",
		"SELECT pg_read_binary_file('/etc/shadow')",
		"SELECT pg_terminate_backend(1234)",
		"SELECT pg_sleep(5)",
		"SELECT nextval('orders_id_seq')",
		"SELECT setval('orders_id_seq', 99)",
		"SELECT /*!50000 1+1 */",
		"SELECT 1; DROP TABLE users",
		"DELETE FROM users",
	}
	for _, q := range blocked {
		if err := domain.ValidateReadOnlySQL(q); !errors.Is(err, domain.ErrMutatingQueryForbidden) {
			t.Errorf("expected SQL %q to be blocked, got %v", q, err)
		}
	}

	allowed := []string{
		"SELECT pid, state, query FROM pg_stat_activity WHERE state = 'active'",
		"SHOW PROCESSLIST",
		"EXPLAIN SELECT id FROM orders WHERE id = 1",
	}
	for _, q := range allowed {
		if err := domain.ValidateReadOnlySQL(q); err != nil {
			t.Errorf("expected SQL %q to be allowed, got %v", q, err)
		}
	}
}

func TestComputePoolStatsInvalidWhenMaxConnsZero(t *testing.T) {
	inst, err := domain.NewDBInstance(
		"id-1", "ws_db_01", "urn:db:prod/pg/main", "main-pg",
		domain.EnginePostgres, "10.0.0.5", 5432, "app",
		"vault:kv/prod/db", 0, 5, 0, domain.StatusOnline, nil, 1, time.Now().UTC(),
	)
	if err != nil {
		t.Fatal(err)
	}
	stats := inst.ComputePoolStats()
	if stats.Health != "invalid" {
		t.Fatalf("expected health='invalid' when pool_max_conns=0, got %q", stats.Health)
	}

	inst.PoolMaxConns = 100
	inst.PoolActiveConns = 95
	stats = inst.ComputePoolStats()
	if stats.Health != "critical" {
		t.Fatalf("expected health='critical' at 95%% saturation, got %q", stats.Health)
	}
}
