package app_test

import (
	"context"
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/plugin/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/plugin/internal/domain"
)

func makeL2Manifest(id, endpoint string) domain.PluginManifest {
	rt, _ := json.Marshal(domain.L2Runtime{
		Endpoint:   endpoint,
		Transport:  "streamable_http_mtls",
		HealthPath: "/healthz",
		Auth: domain.L2Auth{
			SPIFFEID:          "spiffe://intermind.local/plugins/" + id,
			BiscuitOperations: []string{"read"},
		},
	})
	return domain.PluginManifest{
		APIVersion: domain.ExpectedAPIVersion,
		ID:         id,
		Name:       "Test Plugin " + id,
		Version:    "1.0.0",
		Tier:       domain.TierL2OCIMCP,
		Capabilities: []domain.CapabilityDecl{
			{Name: "finops.cost_summary", RiskLevel: "read"},
		},
		Runtime: rt,
	}
}

func TestPluginDefaultHealthIsUnknown(t *testing.T) {
	ctx := context.Background()
	svc := app.NewService(nil, nil)

	reg, err := svc.RegisterPlugin(ctx, "ws_plug_01", makeL2Manifest("finops-test", "https://plugin.example.com/mcp"))
	if err != nil {
		t.Fatal(err)
	}
	if reg.HealthStatus != domain.HealthUnknown {
		t.Fatalf("expected initial health 'unknown', got %q", reg.HealthStatus)
	}

	checked, err := svc.CheckHealth(ctx, "ws_plug_01", reg.PluginID)
	if err != nil {
		t.Fatal(err)
	}
	if checked.HealthStatus != domain.HealthUnknown {
		t.Fatalf("expected manifest-only health check to return 'unknown', got %q", checked.HealthStatus)
	}
}

func TestPluginHTTPHealthCheckerBlocksSSRFAndHTTP(t *testing.T) {
	ctx := context.Background()
	checker := app.NewHTTPHealthChecker(2 * time.Second)
	svc := app.NewService(nil, checker)

	blockedEndpoints := []string{
		"http://example.com/mcp",                  // non-HTTPS rejected
		"https://127.0.0.1:8443/mcp",              // IPv4 loopback
		"https://localhost:8443/mcp",              // localhost
		"https://10.0.0.1:8443/mcp",               // RFC1918 10/8
		"https://100.64.0.1:8443/mcp",             // CGNAT 100.64/10
		"https://172.16.0.5:8443/mcp",             // RFC1918 172.16/12
		"https://192.168.1.10:8443/mcp",           // RFC1918 192.168/16
		"https://198.18.0.1:8443/mcp",             // Benchmark 198.18/15
		"https://169.254.169.254/latest/meta-data", // link-local metadata
		"https://[::1]:8443/mcp",                  // IPv6 loopback
		"https://[::ffff:100.64.0.1]:8443/mcp",    // IPv4-mapped IPv6 CGNAT
		"https://[::ffff:127.0.0.1]:8443/mcp",     // IPv4-mapped IPv6 loopback
		"https://[fc00::1]:8443/mcp",              // IPv6 ULA
		"https://[fe80::1]:8443/mcp",              // IPv6 link-local
		"https://user:pass@example.com/mcp",       // embedded credentials
	}

	for i, ep := range blockedEndpoints {
		id := "ssrf-test-" + string(rune('a'+i))
		reg, err := svc.RegisterPlugin(ctx, "ws_plug_01", makeL2Manifest(id, ep))
		if err != nil {
			t.Fatalf("register %s (%s) failed: %v", id, ep, err)
		}
		res, err := svc.CheckHealth(ctx, "ws_plug_01", reg.PluginID)
		if err != nil {
			t.Fatalf("check %s (%s) unexpected err: %v", id, ep, err)
		}
		if res.HealthStatus != domain.HealthUnhealthy {
			t.Errorf("expected SSRF/insecure endpoint %q to be unhealthy, got %q (%s)", ep, res.HealthStatus, res.LastHealthMsg)
		}
	}
}

func TestIsBlockedSSRFIPCompleteCIDRBlocklist(t *testing.T) {
	blocked := []string{
		"0.0.0.1",
		"10.0.0.1",
		"100.64.0.1",
		"100.127.255.254",
		"127.0.0.1",
		"169.254.169.254",
		"172.16.0.1",
		"192.0.0.1",
		"192.0.2.1",
		"192.168.1.1",
		"198.18.0.1",
		"198.19.255.254",
		"198.51.100.1",
		"203.0.113.1",
		"224.0.0.1",
		"240.0.0.1",
		"255.255.255.255",
		"::",
		"::1",
		"fc00::1",
		"fd12:3456::1",
		"fe80::1",
		"ff02::1",
		"::ffff:100.64.0.1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:198.18.0.1",
	}
	for _, raw := range blocked {
		ip := net.ParseIP(raw)
		if ip == nil {
			t.Fatalf("failed to parse test IP %q", raw)
		}
		if !app.IsBlockedSSRFIP(ip) {
			t.Errorf("expected non-public IP %q to be blocked by SSRF CIDR list", raw)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"2606:2800:220:1:248:1893:25c8:1946",
	}
	for _, raw := range allowed {
		ip := net.ParseIP(raw)
		if ip == nil {
			t.Fatalf("failed to parse test IP %q", raw)
		}
		if app.IsBlockedSSRFIP(ip) {
			t.Errorf("expected public IP %q to be allowed", raw)
		}
	}
}
