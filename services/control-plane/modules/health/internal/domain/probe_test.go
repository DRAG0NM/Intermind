package domain_test

import (
	"testing"
	"time"

	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/health/internal/domain"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

func TestNewProbeInvariants(t *testing.T) {
	now := time.Now().UTC()
	p, err := domain.NewProbe("p-1", "01944b5e-1111-7000-8000-000000000001", "postgres", domain.ProbeHealthy, 12, now)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !p.IsHealthy() {
		t.Fatalf("expected probe to be healthy")
	}

	cases := []struct {
		name      string
		id        string
		ws        string
		component string
		status    domain.ProbeStatus
		latency   int64
	}{
		{"empty id", "", "ws_1", "postgres", domain.ProbeHealthy, 1},
		{"empty workspace", "p-1", "", "postgres", domain.ProbeHealthy, 1},
		{"empty component", "p-1", "ws_1", "", domain.ProbeHealthy, 1},
		{"invalid status", "p-1", "ws_1", "postgres", domain.ProbeStatus("unknown"), 1},
		{"negative latency", "p-1", "ws_1", "postgres", domain.ProbeDegraded, -5},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := domain.NewProbe(tc.id, contracts.WorkspaceID(tc.ws), tc.component, tc.status, tc.latency, now); err == nil {
				t.Fatalf("expected invariant error")
			}
		})
	}
}
