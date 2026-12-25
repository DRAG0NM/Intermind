package domain_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func TestNewNginxUpstreamBounds(t *testing.T) {
	ws := contracts.WorkspaceID("ws_nginx_dom")
	now := time.Now().UTC()

	// Backends: exact MaxBackendsPerUpstream allowed, +1 rejected.
	backends := make([]domain.BackendServer, domain.MaxBackendsPerUpstream+1)
	for i := range backends {
		backends[i] = domain.BackendServer{Address: fmt.Sprintf("10.0.0.%d:8080", i%250+1), Weight: 1, Status: "up"}
	}
	if _, err := domain.NewNginxUpstream("u1", ws, "urn:nginx:prod/upstream/a", "a", "c", "", backends[:domain.MaxBackendsPerUpstream], nil, "", false, domain.StatusHealthy, 1, now); err != nil {
		t.Fatalf("expected exactly MaxBackendsPerUpstream (%d) to succeed, got %v", domain.MaxBackendsPerUpstream, err)
	}
	if _, err := domain.NewNginxUpstream("u1", ws, "urn:nginx:prod/upstream/a", "a", "c", "", backends, nil, "", false, domain.StatusHealthy, 1, now); err == nil {
		t.Fatalf("expected %d backends to be rejected", len(backends))
	}

	// Negative backend fields rejected; zero values accepted.
	if _, err := domain.NewNginxUpstream("u2", ws, "urn:nginx:prod/upstream/b", "b", "c", "", []domain.BackendServer{{Address: "10.0.0.1:80", Weight: 0, ActiveConns: 0, FailCount: 0}}, nil, "", false, domain.StatusHealthy, 1, now); err != nil {
		t.Fatalf("expected zero backend counters to succeed, got %v", err)
	}
	for _, tc := range []struct {
		name string
		b    domain.BackendServer
	}{
		{"negative_weight", domain.BackendServer{Address: "10.0.0.1:80", Weight: -1}},
		{"negative_active_conns", domain.BackendServer{Address: "10.0.0.1:80", ActiveConns: -1}},
		{"negative_fail_count", domain.BackendServer{Address: "10.0.0.1:80", FailCount: -1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := domain.NewNginxUpstream("u2", ws, "urn:nginx:prod/upstream/b", "b", "c", "", []domain.BackendServer{tc.b}, nil, "", false, domain.StatusHealthy, 1, now); err == nil {
				t.Fatalf("expected %s to be rejected", tc.name)
			}
		})
	}

	// VHosts: exact MaxVHostsPerUpstream allowed, +1 rejected.
	vhosts := make([]domain.VHost, domain.MaxVHostsPerUpstream+1)
	for i := range vhosts {
		vhosts[i] = domain.VHost{ServerName: fmt.Sprintf("s%d.example.com", i), ListenPort: 443}
	}
	if _, err := domain.NewNginxUpstream("u3", ws, "urn:nginx:prod/upstream/c", "c", "c", "", nil, vhosts[:domain.MaxVHostsPerUpstream], "", false, domain.StatusHealthy, 1, now); err != nil {
		t.Fatalf("expected exactly MaxVHostsPerUpstream (%d) to succeed, got %v", domain.MaxVHostsPerUpstream, err)
	}
	if _, err := domain.NewNginxUpstream("u3", ws, "urn:nginx:prod/upstream/c", "c", "c", "", nil, vhosts, "", false, domain.StatusHealthy, 1, now); err == nil {
		t.Fatalf("expected %d vhosts to be rejected", len(vhosts))
	}

	// VHost ListenPort bounds: 0, 80, 443, 65535 allowed; -1 and 65536 rejected.
	for _, port := range []int{0, 80, 443, 65535} {
		if _, err := domain.NewNginxUpstream("u4", ws, "urn:nginx:prod/upstream/d", "d", "c", "", nil, []domain.VHost{{ServerName: "ok.example.com", ListenPort: port}}, "", false, domain.StatusHealthy, 1, now); err != nil {
			t.Fatalf("expected ListenPort=%d to succeed, got %v", port, err)
		}
	}
	for _, port := range []int{-1, 65536} {
		if _, err := domain.NewNginxUpstream("u4", ws, "urn:nginx:prod/upstream/d", "d", "c", "", nil, []domain.VHost{{ServerName: "bad.example.com", ListenPort: port}}, "", false, domain.StatusHealthy, 1, now); err == nil {
			t.Fatalf("expected ListenPort=%d to be rejected", port)
		}
	}
}
