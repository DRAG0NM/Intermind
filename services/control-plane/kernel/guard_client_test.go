package kernel_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
)

func TestRemoteGuardClientBearerAuth(t *testing.T) {
	var seenAuth []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = append(seenAuth, r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/guard/shell", "/v1/guard/sql":
			_, _ = w.Write([]byte(`{"allowed":true,"reason":"ok"}`))
		case "/v1/guard/redact":
			_, _ = w.Write([]byte(`{"redacted_text":"[REDACTED]"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	addr, err := kernel.ParseGuardAddr("tcp://" + strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatalf("ParseGuardAddr failed: %v", err)
	}

	// 1. Explicit WithAPIToken sends Authorization: Bearer <token>.
	client := kernel.NewRemoteGuardClient(addr, kernel.WithAPIToken("guard-secret-token-xyz"))
	if d, err := client.CheckShell(context.Background(), "ps aux"); err != nil || !d.Allowed {
		t.Fatalf("CheckShell failed: d=%+v err=%v", d, err)
	}
	if d, err := client.CheckSQL(context.Background(), "SELECT 1"); err != nil || !d.Allowed {
		t.Fatalf("CheckSQL failed: d=%+v err=%v", d, err)
	}
	if out, err := client.Redact(context.Background(), "secret"); err != nil || out != "[REDACTED]" {
		t.Fatalf("Redact failed: out=%q err=%v", out, err)
	}
	if len(seenAuth) != 3 {
		t.Fatalf("expected 3 guard requests, got %d", len(seenAuth))
	}
	for i, got := range seenAuth {
		if got != "Bearer guard-secret-token-xyz" {
			t.Fatalf("request %d: expected Authorization 'Bearer guard-secret-token-xyz', got %q", i, got)
		}
	}

	// 2. Environment variable INTERMIND_GUARD_API_TOKEN is automatically picked up.
	seenAuth = nil
	t.Setenv(kernel.GuardAPITokenEnvVar, "env-guard-token-abc")
	envClient := kernel.NewRemoteGuardClient(addr)
	if d, err := envClient.CheckShell(context.Background(), "uptime"); err != nil || !d.Allowed {
		t.Fatalf("env CheckShell failed: d=%+v err=%v", d, err)
	}
	if len(seenAuth) != 1 || seenAuth[0] != "Bearer env-guard-token-abc" {
		t.Fatalf("expected env Bearer header, got %v", seenAuth)
	}

	// 3. Empty token omits Authorization header.
	seenAuth = nil
	noAuthClient := kernel.NewRemoteGuardClient(addr, kernel.WithAPIToken(""))
	if d, err := noAuthClient.CheckShell(context.Background(), "uptime"); err != nil || !d.Allowed {
		t.Fatalf("no-auth CheckShell failed: d=%+v err=%v", d, err)
	}
	if len(seenAuth) != 1 || seenAuth[0] != "" {
		t.Fatalf("expected empty Authorization header when token cleared, got %v", seenAuth)
	}
}

func TestParseGuardAddr(t *testing.T) {
	tests := []struct {
		name        string
		raw         string
		wantNetwork string
		wantAddr    string
		wantErr     bool
	}{
		{
			name:        "unix socket",
			raw:         "unix:///tmp/intermind-guard.sock",
			wantNetwork: "unix",
			wantAddr:    "/tmp/intermind-guard.sock",
		},
		{
			name:        "tcp endpoint",
			raw:         "tcp://127.0.0.1:50051",
			wantNetwork: "tcp",
			wantAddr:    "127.0.0.1:50051",
		},
		{
			name:    "empty",
			raw:     "",
			wantErr: true,
		},
		{
			name:    "unsupported scheme",
			raw:     "http://127.0.0.1:50051",
			wantErr: true,
		},
		{
			name:    "tcp missing port",
			raw:     "tcp://127.0.0.1",
			wantErr: true,
		},
		{
			name:    "unix missing path",
			raw:     "unix://",
			wantErr: true,
		},
		{
			name:    "tcp embedded credentials user:pass",
			raw:     "tcp://user:pass@127.0.0.1:50051",
			wantErr: true,
		},
		{
			name:    "tcp embedded credentials user only",
			raw:     "tcp://user@127.0.0.1:50051",
			wantErr: true,
		},
		{
			name:    "control character newline",
			raw:     "tcp://127.0.0.1:50051\nfoo",
			wantErr: true,
		},
		{
			name:    "control character nul",
			raw:     "tcp://127.0.0.1:50051\x00",
			wantErr: true,
		},
		{
			name:    "control character del",
			raw:     "unix:///tmp/guard\x7f.sock",
			wantErr: true,
		},
		{
			name:    "embedded whitespace",
			raw:     "unix:///tmp/my guard.sock",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := kernel.ParseGuardAddr(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.Network != tc.wantNetwork || got.Address != tc.wantAddr {
				t.Fatalf("got %s://%s, want %s://%s", got.Network, got.Address, tc.wantNetwork, tc.wantAddr)
			}
		})
	}
}

func TestRemoteGuardClientRejectsRedirect(t *testing.T) {
	var targetHit bool
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHit = true
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"allowed":true,"reason":"ok"}`))
	}))
	defer targetSrv.Close()

	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/v1/guard/shell", http.StatusFound)
	}))
	defer redirectSrv.Close()

	addr, err := kernel.ParseGuardAddr("tcp://" + strings.TrimPrefix(redirectSrv.URL, "http://"))
	if err != nil {
		t.Fatalf("ParseGuardAddr failed: %v", err)
	}
	client := kernel.NewRemoteGuardClient(addr, kernel.WithAPIToken("secret-bearer-token"))
	dec, err := client.CheckShell(context.Background(), "ps aux")
	if err == nil || dec.Allowed {
		t.Fatalf("expected redirect to fail closed, got dec=%+v err=%v", dec, err)
	}
	if targetHit {
		t.Fatal("redirect target server must not be contacted")
	}
	if !strings.Contains(err.Error(), "302") {
		t.Fatalf("expected 302 status in error, got %v", err)
	}
}

func TestRemoteGuardClientRejectsOversizedResponse(t *testing.T) {
	oversized := `{"allowed":true,"reason":"` + strings.Repeat("a", kernel.MaxGuardResponseBytes) + `"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(oversized))
	}))
	defer srv.Close()

	addr, err := kernel.ParseGuardAddr("tcp://" + strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatalf("ParseGuardAddr failed: %v", err)
	}
	client := kernel.NewRemoteGuardClient(addr)
	dec, err := client.CheckShell(context.Background(), "ps aux")
	if err == nil || dec.Allowed {
		t.Fatalf("expected oversized response to fail closed, got dec=%+v err=%v", dec, err)
	}
	if !strings.Contains(err.Error(), "exceeded 1 MiB limit") {
		t.Fatalf("expected 1 MiB limit error, got %v", err)
	}
}

func TestRemoteGuardClientCapsNon2xxErrorSnippet(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(strings.Repeat("E", 2048)))
	}))
	defer srv.Close()

	addr, err := kernel.ParseGuardAddr("tcp://" + strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatalf("ParseGuardAddr failed: %v", err)
	}
	client := kernel.NewRemoteGuardClient(addr)
	dec, err := client.CheckShell(context.Background(), "ps aux")
	if err == nil || dec.Allowed {
		t.Fatalf("expected non-2xx guard response to fail closed, got dec=%+v err=%v", dec, err)
	}
	if len(err.Error()) > 600 {
		t.Fatalf("expected non-2xx error snippet capped at 512 bytes, got len=%d", len(err.Error()))
	}
}
