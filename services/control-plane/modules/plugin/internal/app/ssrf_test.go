package app

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/plugin/internal/domain"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func testL2Reg(endpoint string) domain.PluginRegistration {
	rt, _ := json.Marshal(domain.L2Runtime{
		Endpoint:   endpoint,
		Transport:  "streamable_http_mtls",
		HealthPath: "/healthz",
		Auth: domain.L2Auth{
			SPIFFEID:          "spiffe://intermind.local/plugins/ssrf-redirect-test",
			BiscuitOperations: []string{"read"},
		},
	})
	return domain.PluginRegistration{
		ID:          "reg-ssrf-test",
		WorkspaceID: "ws_ssrf_01",
		PluginID:    "ssrf-redirect-test",
		Tier:        domain.TierL2OCIMCP,
		Manifest: domain.PluginManifest{
			APIVersion:   domain.ExpectedAPIVersion,
			ID:           "ssrf-redirect-test",
			Name:         "SSRF Redirect Test",
			Version:      "1.0.0",
			Tier:         domain.TierL2OCIMCP,
			Capabilities: []domain.CapabilityDecl{{Name: "test.read", RiskLevel: "read"}},
			Runtime:      rt,
		},
	}
}

func TestHTTPHealthCheckerBlocksRedirectToIMDSAndLoopback(t *testing.T) {
	targets := []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://127.0.0.1:5432/",
		"https://10.0.0.1/secret",
		"http://[::1]:8080/internal",
	}

	for _, redirectTarget := range targets {
		t.Run(redirectTarget, func(t *testing.T) {
			checker := NewHTTPHealthChecker(2 * time.Second)
			checker.resolver = func(_ context.Context, _ string) ([]net.IP, error) {
				return []net.IP{net.ParseIP("93.184.216.34")}, nil
			}
			var calls atomic.Int32
			checker.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				n := calls.Add(1)
				if n > 1 {
					t.Errorf("redirect must NOT be followed; unexpected request #%d to %s", n, r.URL.String())
				}
				return &http.Response{
					StatusCode: http.StatusFound,
					Header:     http.Header{"Location": []string{redirectTarget}},
					Body:       http.NoBody,
					Request:    r,
				}, nil
			})

			status, msg := checker.Check(context.Background(), testL2Reg("https://public-plugin.example.com/mcp"))
			if status != domain.HealthUnhealthy {
				t.Fatalf("expected HealthUnhealthy on redirect to %s, got %q (%s)", redirectTarget, status, msg)
			}
			if calls.Load() != 1 {
				t.Fatalf("expected exactly 1 HTTP request (redirect blocked), got %d", calls.Load())
			}
		})
	}
}

func TestHTTPHealthCheckerBlocksDNSRebindingAndPrivateRanges(t *testing.T) {
	rebindTargets := []string{
		"127.0.0.1",
		"169.254.169.254",
		"10.0.0.5",
		"172.16.0.10",
		"192.168.1.20",
		"100.64.0.1",
		"::1",
		"fe80::1",
		"::ffff:169.254.169.254",
	}

	for _, evilIP := range rebindTargets {
		t.Run("rebind_"+evilIP, func(t *testing.T) {
			checker := NewHTTPHealthChecker(2 * time.Second)
			var lookups atomic.Int32
			checker.resolver = func(_ context.Context, _ string) ([]net.IP, error) {
				if lookups.Add(1) == 1 {
					// First lookup in Check() returns a public IP.
					return []net.IP{net.ParseIP("93.184.216.34")}, nil
				}
				// Second lookup inside DialContext rebinds to a private/link-local/loopback IP.
				return []net.IP{net.ParseIP(evilIP)}, nil
			}

			status, msg := checker.Check(context.Background(), testL2Reg("https://rebind.example.com/mcp"))
			if status != domain.HealthUnhealthy {
				t.Fatalf("expected HealthUnhealthy on DNS rebinding to %s, got %q (%s)", evilIP, status, msg)
			}
			if lookups.Load() < 2 {
				t.Fatalf("expected DialContext to re-resolve host, got %d lookups", lookups.Load())
			}
		})
	}
}

func TestHTTPHealthCheckerDialControlAndHostNormalization(t *testing.T) {
	checker := NewHTTPHealthChecker(2 * time.Second)
	if checker.dialer == nil || checker.dialer.Control == nil {
		t.Fatal("expected net.Dialer.Control SSRF guard to be configured")
	}
	transport, ok := checker.client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", checker.client.Transport)
	}
	if transport.Proxy != nil {
		t.Fatal("expected http.Transport.Proxy to be nil to prevent HTTP_PROXY SSRF bypass")
	}

	blockedAddrs := []string{
		"127.0.0.1:5432",
		"169.254.169.254:80",
		"10.0.0.1:443",
		"172.16.0.1:443",
		"192.168.1.1:443",
		"100.64.0.1:443",
		"[::1]:443",
		"[fe80::1]:443",
		"[fe80::1%eth0]:443",
		"[::ffff:169.254.169.254]:80",
	}
	for _, addr := range blockedAddrs {
		if err := ssrfDialControl("tcp", addr, nil); err == nil {
			t.Errorf("expected ssrfDialControl to block %q", addr)
		}
	}
	if err := ssrfDialControl("tcp", "93.184.216.34:443", nil); err != nil {
		t.Fatalf("expected ssrfDialControl to allow public IP, got %v", err)
	}

	// Trailing-dot localhost, IP literals with trailing dot, and zone IDs must be rejected.
	for _, host := range []string{"localhost.", "sub.localhost.", "127.0.0.1.", "fe80::1%eth0"} {
		if _, err := checker.resolveAndValidateHost(context.Background(), host); err == nil {
			t.Errorf("expected resolveAndValidateHost to block %q", host)
		}
	}
}
