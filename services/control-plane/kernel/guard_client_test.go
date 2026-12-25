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
