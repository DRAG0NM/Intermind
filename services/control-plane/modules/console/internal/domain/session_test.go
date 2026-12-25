package domain_test

import (
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/console/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func TestConsoleEnumsAndNewConsoleSession(t *testing.T) {
	if !domain.KindSSHReadOnly.Valid() || !domain.KindSQLWorkbench.Valid() || domain.SessionKind("tty").Valid() {
		t.Fatal("unexpected SessionKind.Valid results")
	}
	for _, st := range []domain.SessionStatus{domain.StatusActive, domain.StatusClosed, domain.StatusTerminated} {
		if !st.Valid() {
			t.Fatalf("expected status %q valid", st)
		}
	}
	if domain.SessionStatus("paused").Valid() {
		t.Fatal("expected paused status invalid")
	}

	ws := contracts.WorkspaceID("ws_con_01")
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	sess, err := domain.NewConsoleSession("sess-1", ws, "urn:host:prod/api-1", "alice", domain.KindSSHReadOnly, "", true, nil, "", 0, now, nil)
	if err != nil {
		t.Fatalf("NewConsoleSession failed: %v", err)
	}
	if sess.Status != domain.StatusActive || !sess.ReadOnly || sess.TranscriptHash != domain.GenesisHash("sess-1", ws, "urn:host:prod/api-1", domain.KindSSHReadOnly) {
		t.Fatalf("unexpected defaults: %+v", sess)
	}

	// Reject readOnly=false and invalid inputs.
	if _, err := domain.NewConsoleSession("s", ws, "urn:host:a", "alice", domain.KindSSHReadOnly, domain.StatusActive, false, nil, "", 0, now, nil); err == nil {
		t.Fatal("expected error when read_only=false")
	}
	if _, err := domain.NewConsoleSession("", ws, "urn:host:a", "alice", domain.KindSSHReadOnly, domain.StatusActive, true, nil, "", 0, now, nil); err == nil {
		t.Fatal("expected error for empty id")
	}
	if _, err := domain.NewConsoleSession("s", "bad ws", "urn:host:a", "alice", domain.KindSSHReadOnly, domain.StatusActive, true, nil, "", 0, now, nil); err == nil {
		t.Fatal("expected error for invalid workspace_id")
	}
	if _, err := domain.NewConsoleSession("s", ws, "host:a", "alice", domain.KindSSHReadOnly, domain.StatusActive, true, nil, "", 0, now, nil); err == nil {
		t.Fatal("expected error for non-urn target_urn")
	}
	if _, err := domain.NewConsoleSession("s", ws, "urn:host:a", " ", domain.KindSSHReadOnly, domain.StatusActive, true, nil, "", 0, now, nil); err == nil {
		t.Fatal("expected error for empty actor_id")
	}
	if _, err := domain.NewConsoleSession("s", ws, "urn:host:a", "alice", "bash", domain.StatusActive, true, nil, "", 0, now, nil); err == nil {
		t.Fatal("expected error for invalid kind")
	}
	if _, err := domain.NewConsoleSession("s", ws, "urn:host:a", "alice", domain.KindSSHReadOnly, "bad", true, nil, "", 0, now, nil); err == nil {
		t.Fatal("expected error for invalid status")
	}
}

func TestTranscriptChainsUnkeyedAndKeyedHMAC(t *testing.T) {
	ws := contracts.WorkspaceID("ws_con_01")
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)

	// Unkeyed SHA-256 chain.
	s, err := domain.NewConsoleSession("sess-u", ws, "urn:host:prod/api-1", "alice", domain.KindSSHReadOnly, domain.StatusActive, true, nil, "", 0, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.AppendEntry("input", "ps aux", now.Add(time.Second))
	s.AppendEntry("output", "root 1 init", now.Add(2*time.Second))
	if ok, reason := s.VerifyTranscriptChain(); !ok {
		t.Fatalf("expected valid unkeyed chain, got %q", reason)
	}
	tampered := s
	tampered.Entries = append([]domain.TranscriptEntry(nil), s.Entries...)
	tampered.Entries[0].Content = "rm -rf /"
	if ok, _ := tampered.VerifyTranscriptChain(); ok {
		t.Fatal("expected tampered unkeyed chain to fail verification")
	}

	// Keyed HMAC-SHA256 chain.
	key := []byte("super-secret-console-hmac-key-32b")
	wrongKey := []byte("different-secret-hmac-key-000000")
	genesis := domain.KeyedGenesisHash(key, "sess-k", ws, "urn:db:prod/pg", domain.KindSQLWorkbench)
	ks, err := domain.NewConsoleSession("sess-k", ws, "urn:db:prod/pg", "bob", domain.KindSQLWorkbench, domain.StatusActive, true, nil, genesis, 0, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	ks.AppendKeyedEntry(key, "input", "SELECT 1", now.Add(time.Second))
	ks.AppendKeyedEntry(key, "output", "1", now.Add(2*time.Second))

	if ok, reason := ks.VerifyKeyedTranscriptChain(key); !ok {
		t.Fatalf("expected valid keyed HMAC chain, got %q", reason)
	}
	if ok, _ := ks.VerifyKeyedTranscriptChain(nil); ok {
		t.Fatal("expected empty key to fail verification")
	}
	if ok, _ := ks.VerifyKeyedTranscriptChain(wrongKey); ok {
		t.Fatal("expected wrong key to fail verification")
	}
	truncated := ks
	truncated.Entries = append([]domain.TranscriptEntry(nil), ks.Entries[:1]...)
	if ok, _ := truncated.VerifyKeyedTranscriptChain(key); ok {
		t.Fatal("expected truncated keyed chain to fail verification")
	}
	nonContig := ks
	nonContig.Entries = append([]domain.TranscriptEntry(nil), ks.Entries...)
	nonContig.Entries[1].Seq = 9
	if ok, _ := nonContig.VerifyKeyedTranscriptChain(key); ok {
		t.Fatal("expected non-contiguous seq to fail verification")
	}
}

func TestGuardShellCommand(t *testing.T) {
	allowed := []string{
		"ls -la /var/log",
		"ps aux",
		"systemctl status nginx",
		"service nginx status",
		"nginx -t",
		"kubectl get pods",
		"docker ps",
		"redis-cli INFO",
		"find /var/log -name '*.log'",
		"echo 'a > b'",
	}
	for _, cmd := range allowed {
		dec := domain.EvaluateCommand(domain.KindSSHReadOnly, cmd)
		if !dec.Allowed {
			t.Fatalf("expected shell command %q allowed, got blocked: %s", cmd, dec.Reason)
		}
	}

	blocked := []string{
		"",
		"ls\npwd",
		"ls; rm -rf /",
		"cat /etc/passwd | grep root",
		"echo $(whoami)",
		"echo `id`",
		"ls && pwd",
		"echo hi > /tmp/out",
		"/bin/rm -rf /tmp/x",
		"sudo ls",
		"curl https://example.com",
		"wget https://example.com",
		"awk '{print $1}' /etc/passwd",
		"sed -i 's/a/b/' file",
		"python3 -c 'print(1)'",
		"find /tmp -delete",
		"systemctl restart nginx",
		"service nginx restart",
		"nginx -s reload",
		"kubectl delete pod api",
		"docker rm api",
		"redis-cli FLUSHALL",
		"redis-cli",
	}
	for _, cmd := range blocked {
		dec := domain.EvaluateCommand(domain.KindSSHReadOnly, cmd)
		if dec.Allowed {
			t.Fatalf("expected shell command %q blocked, got allowed", cmd)
		}
	}
}

func TestGuardSQLStatement(t *testing.T) {
	allowed := []string{
		"SELECT id, name FROM orders WHERE note = 'DROP TABLE users';",
		"WITH cte AS (SELECT 1 AS x) SELECT x FROM cte",
		"SHOW TABLES",
		"EXPLAIN SELECT * FROM events",
		"DESCRIBE users",
		"DESC users",
		"/* harmless comment with DELETE */ SELECT 1 -- UPDATE",
	}
	for _, q := range allowed {
		dec := domain.EvaluateCommand(domain.KindSQLWorkbench, q)
		if !dec.Allowed {
			t.Fatalf("expected SQL %q allowed, got blocked: %s", q, dec.Reason)
		}
	}

	blocked := []string{
		"",
		"-- only comment",
		"SELECT /*! 12345 1 */",
		"SELECT 1; SELECT 2",
		"DELETE FROM users",
		"UPDATE users SET name='x'",
		"INSERT INTO users VALUES (1)",
		"DROP TABLE users",
		"SELECT * INTO temp_t FROM users",
		"SELECT pg_read_file('/etc/passwd')",
		"SELECT pg_sleep(10)",
		"SELECT nextval('orders_seq')",
		"COPY users TO '/tmp/u.csv'",
	}
	for _, q := range blocked {
		dec := domain.EvaluateCommand(domain.KindSQLWorkbench, q)
		if dec.Allowed {
			t.Fatalf("expected SQL %q blocked, got allowed", q)
		}
	}
}
