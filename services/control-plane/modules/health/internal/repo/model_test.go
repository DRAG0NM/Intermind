package repo_test

import (
	"testing"
	"time"

	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/health/internal/domain"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/health/internal/repo"
)

func TestProbeModelDomainRoundTrip(t *testing.T) {
	now := time.Date(2026, 12, 22, 5, 50, 0, 0, time.UTC)
	orig, err := domain.NewProbe(
		"01944b5e-2222-7000-8000-000000000001",
		"01944b5e-1111-7000-8000-000000000001",
		"postgres",
		domain.ProbeHealthy,
		7,
		now,
	)
	if err != nil {
		t.Fatalf("NewProbe failed: %v", err)
	}

	po := repo.FromDomain(orig)
	if po.TableName() != "cp.health_probes" {
		t.Fatalf("unexpected table name: %s", po.TableName())
	}

	got, err := po.ToDomain()
	if err != nil {
		t.Fatalf("ToDomain failed: %v", err)
	}
	if got != orig {
		t.Fatalf("round-trip mismatch: got=%+v orig=%+v", got, orig)
	}

	// Corrupt PO status must fail domain invariant validation.
	po.Status = "corrupted"
	if _, err := po.ToDomain(); err == nil {
		t.Fatalf("expected ToDomain to reject invalid status")
	}
}
