package domain_test

import (
	"errors"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/database/internal/domain"
)

func TestValidateReadOnlySQLBlocksSideEffectFunctionsGUCAndExecutableComments(t *testing.T) {
	blocked := []string{
		"SELECT action FROM cp.audit_logs WHERE (SELECT set_config('app.current_workspace_id', '00000000-0000-0000-0000-000000000000', true)) IS NOT NULL",
		"SELECT pg_catalog.set_config('app.current_workspace_id', '11111111-1111-1111-1111-111111111111', true)",
		"SELECT * FROM dblink('dbname=postgres', 'SELECT 1') AS t(a int)",
		"SET ROLE postgres",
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

func TestParseDiagnosticTemplateRejectsArbitrarySQL(t *testing.T) {
	for _, okName := range []string{"", "active_connections", "pg_settings_summary", "replication_lag", "  ACTIVE_CONNECTIONS  "} {
		tmpl, err := domain.ParseDiagnosticTemplate(okName)
		if err != nil {
			t.Fatalf("expected template %q to succeed, got %v", okName, err)
		}
		if sqlText, ok := domain.DiagnosticTemplateSQL(tmpl); !ok || sqlText == "" {
			t.Fatalf("expected non-empty SQL for template %q", tmpl)
		}
	}

	for _, bad := range []string{
		"SELECT 1",
		"SELECT action FROM cp.audit_logs WHERE (SELECT set_config('app.current_workspace_id', '00000000-0000-0000-0000-000000000000', true)) IS NOT NULL",
		"DELETE FROM users",
		"unknown_template",
	} {
		if _, err := domain.ParseDiagnosticTemplate(bad); !errors.Is(err, domain.ErrArbitrarySQLForbidden) {
			t.Errorf("expected ErrArbitrarySQLForbidden for %q, got %v", bad, err)
		}
	}
}

func TestValidateCredentialRefStrictSecretHandlePrefixes(t *testing.T) {
	valid := []string{
		"secret://prod/pg/main",
		"vault://kv/prod/db",
		"kms://aws/us-east-1/key-abc",
		"env://PROD_PG_CREDENTIAL",
	}
	for _, ref := range valid {
		if err := domain.ValidateCredentialRef(ref); err != nil {
			t.Errorf("expected credential_ref %q to be valid, got %v", ref, err)
		}
	}

	invalid := []string{
		"",
		"vault:kv/prod/db",
		"enc:envelope/db-01",
		"kms:arn:aws:kms:key",
		"spiffe://intermind.local/db/main",
		"postgres://admin:supersecret@10.0.0.5:5432/app",
		"vault://user:pass@vault.local/kv/db",
		"vault://kv/admin:s3cret@db",
		"secret://prod/db?password=123",
		"vault://kv/prod/has space",
		"secret://",
		"env://",
		"env://bad-var/path",
		"my-raw-password-123",
	}
	for _, ref := range invalid {
		if err := domain.ValidateCredentialRef(ref); err == nil {
			t.Errorf("expected credential_ref %q to be rejected", ref)
		}
	}
}

func TestComputePoolStatsInvalidWhenMaxConnsZero(t *testing.T) {
	inst, err := domain.NewDBInstance(
		"id-1", "ws_db_01", "urn:db:prod/pg/main", "main-pg",
		domain.EnginePostgres, "10.0.0.5", 5432, "app",
		"vault://kv/prod/db", 0, 5, 0, domain.StatusOnline, nil, 1, time.Now().UTC(),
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
