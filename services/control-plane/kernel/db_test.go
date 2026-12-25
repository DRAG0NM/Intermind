package kernel_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
)

func TestOpenPGPoolValidation(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		dsn  string
	}{
		{name: "empty", dsn: ""},
		{name: "whitespace", dsn: "   "},
		{name: "unsupported scheme", dsn: "mysql://user:pass@localhost:3306/app"},
		{name: "missing host", dsn: "postgres:///app"},
		{name: "malformed url", dsn: "://bad"},
		{name: "trailing newline", dsn: "postgres://admin:SuperSecretPass999@127.0.0.1:1/db\n"},
		{name: "embedded cr", dsn: "postgres://admin:SuperSecretPass999@127.0.0.1:1/db\r"},
		{name: "embedded nul", dsn: "postgres://admin:SuperSecretPass999@127.0.0.1:1/db\x00"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pool, err := kernel.OpenPGPool(ctx, tc.dsn)
			if pool != nil {
				pool.Close()
				t.Fatalf("expected nil pool for invalid dsn %q", tc.dsn)
			}
			if !errors.Is(err, kernel.ErrInvalidDatabaseURL) {
				t.Fatalf("expected ErrInvalidDatabaseURL for %q, got %v", tc.dsn, err)
			}
		})
	}
}

func TestRedactDSNAndNoPasswordLeak(t *testing.T) {
	const secret = "SuperSecretPass999"

	redactCases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "postgres url",
			in:   `parse "postgres://admin:` + secret + `@bad host:5432/db": invalid character " " in host name`,
			want: `parse "postgres://admin:[REDACTED]@bad host:5432/db": invalid character " " in host name`,
		},
		{
			name: "postgresql url",
			in:   "postgresql://svc_user:" + secret + "@db.internal:5432/app",
			want: "postgresql://svc_user:[REDACTED]@db.internal:5432/app",
		},
		{
			name: "postgres url with at in password",
			in:   "postgres://admin:p@ss" + secret + "@db.internal:5432/app",
			want: "postgres://admin:[REDACTED]@db.internal:5432/app",
		},
		{
			name: "nats url",
			in:   "connect nats: nats://natsuser:" + secret + "@127.0.0.1:4222 failed",
			want: "connect nats: nats://natsuser:[REDACTED]@127.0.0.1:4222 failed",
		},
		{
			name: "natss url",
			in:   "natss://natsuser:" + secret + "@broker.internal:4222",
			want: "natss://natsuser:[REDACTED]@broker.internal:4222",
		},
		{
			name: "kv password",
			in:   "host=127.0.0.1 user=admin password=" + secret + " dbname=app",
			want: "host=127.0.0.1 user=admin password=[REDACTED] dbname=app",
		},
		{
			name: "kv passwd quoted",
			in:   "user=admin PASSWD='" + secret + "' host=db",
			want: "user=admin PASSWD=[REDACTED] host=db",
		},
		{
			name: "query param password",
			in:   "postgres://admin@127.0.0.1:5432/app?password=" + secret + "&sslmode=disable",
			want: "postgres://admin@127.0.0.1:5432/app?password=[REDACTED]&sslmode=disable",
		},
	}

	for _, tc := range redactCases {
		t.Run(tc.name, func(t *testing.T) {
			got := kernel.RedactDSN(tc.in)
			if strings.Contains(got, secret) {
				t.Fatalf("RedactDSN leaked secret: %q", got)
			}
			if got != tc.want {
				t.Fatalf("RedactDSN(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}

	// Verify ValidateDatabaseURL and OpenPGPool never leak embedded passwords.
	dsns := []string{
		"postgres://admin:" + secret + "@bad host:5432/db",
		"postgres://admin:" + secret + "@127.0.0.1:1/db\n",
		"postgres://admin:" + secret + "@127.0.0.1:1/db\r\n",
		"postgres://admin:" + secret + "@127.0.0.1:1/db\x00",
		"postgres://admin@127.0.0.1:1/db?password=" + secret + "&bad=%zz",
		"postgres://admin:" + secret + "@127.0.0.1:1/db",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, dsn := range dsns {
		if err := kernel.ValidateDatabaseURL(dsn); err != nil && strings.Contains(err.Error(), secret) {
			t.Fatalf("ValidateDatabaseURL(%q) leaked secret in error: %v", dsn, err)
		}
		pool, err := kernel.OpenPGPool(ctx, dsn)
		if pool != nil {
			pool.Close()
			t.Fatalf("expected OpenPGPool to fail for %q", dsn)
		}
		if err == nil {
			t.Fatalf("expected error from OpenPGPool for %q", dsn)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("OpenPGPool(%q) leaked secret in error: %v", dsn, err)
		}
	}
}

func TestOutboxRelayRunDispatchesAndStopsCleanly(t *testing.T) {
	store := kernel.NewInMemoryOutboxStore()
	pub := kernel.NewInMemoryEventPublisher()
	relay := kernel.NewOutboxRelay(store, pub, 10, 50*time.Millisecond, time.Second)

	evt, err := kernel.NewCloudEvent("ws_prod_01", "urn:intermind:cp:topology", "topology.entity.upserted.v1", "intermind.v1.ws_prod_01.topology.entity_upserted", map[string]any{"node": "api"})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(evt)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Append(context.Background(), kernel.OutboxRecord{
		ID:           evt.ID,
		WorkspaceID:  evt.WorkspaceID,
		EventType:    evt.Type,
		Subject:      evt.Subject,
		AggregateURN: "urn:k8s:prod/svc/api",
		Payload:      payload,
		CreatedAt:    evt.Time,
	}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- relay.Run(ctx, 15*time.Millisecond, nil)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(pub.Events()) == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := len(pub.Events()); got != 1 {
		cancel()
		<-done
		t.Fatalf("expected 1 dispatched event, got %d", got)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected nil error on graceful cancellation, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("OutboxRelay.Run did not exit after context cancellation")
	}

	rec, ok := store.Get(evt.ID)
	if !ok || rec.PublishedAt == nil {
		t.Fatalf("expected outbox record %q to be marked published, got %+v", evt.ID, rec)
	}
}

func TestRemoteGuardClientRoundTripAndFailClosed(t *testing.T) {
	var (
		mu         sync.Mutex
		shellCalls int
		sqlCalls   int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/guard/shell":
			var req struct {
				Command string `json:"command"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			shellCalls++
			mu.Unlock()
			if req.Command == "ls -la" {
				_ = json.NewEncoder(w).Encode(map[string]any{"allowed": true})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"allowed": false,
				"violations": []map[string]any{
					{"rule_id": "SHELL_DENY", "message": "forbidden by remote policy"},
				},
			})
		case "/v1/guard/sql":
			var req struct {
				SQL          string `json:"sql"`
				ReadOnlyOnly bool   `json:"readonly_only"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			sqlCalls++
			mu.Unlock()
			if !req.ReadOnlyOnly {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"allowed": false, "reason": "table denied"})
		case "/v1/guard/redact":
			_ = json.NewEncoder(w).Encode(map[string]any{"redacted_text": "token=<SECRET:abcd>"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := kernel.ParseGuardAddr("tcp://" + u.Host)
	if err != nil {
		t.Fatal(err)
	}

	client := kernel.NewRemoteGuardClient(addr, kernel.WithGuardWorkspaceID("ws_01"))

	dec, err := client.CheckShell(context.Background(), "ls -la")
	if err != nil || !dec.Allowed {
		t.Fatalf("expected allowed shell command, got dec=%+v err=%v", dec, err)
	}
	dec, err = client.CheckShell(context.Background(), "ps aux")
	if err != nil || dec.Allowed {
		t.Fatalf("expected denied shell command, got dec=%+v err=%v", dec, err)
	}
	dec, err = client.CheckSQL(context.Background(), "SELECT 1")
	if err != nil || dec.Allowed || dec.Reason != "table denied" {
		t.Fatalf("expected denied sql query, got dec=%+v err=%v", dec, err)
	}
	redacted, err := client.Redact(context.Background(), "token=secret")
	if err != nil || redacted != "token=<SECRET:abcd>" {
		t.Fatalf("unexpected redaction result: %q err=%v", redacted, err)
	}

	mu.Lock()
	if shellCalls != 2 || sqlCalls != 1 {
		t.Fatalf("unexpected call counts: shell=%d sql=%d", shellCalls, sqlCalls)
	}
	mu.Unlock()

	// Closed server must fail closed.
	srv.Close()
	dec, err = client.CheckShell(context.Background(), "ls -la")
	if err == nil || dec.Allowed {
		t.Fatalf("expected fail-closed error when guard unreachable, got dec=%+v err=%v", dec, err)
	}
}
