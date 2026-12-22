package app_test

import (
	"context"
	"testing"
	"time"

	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/health/internal/app"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/health/internal/domain"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

type fakeProbeRepo struct {
	batchCalled bool
}

func (f *fakeProbeRepo) Ping(_ context.Context, ws contracts.WorkspaceID) (domain.Probe, error) {
	return domain.NewProbe("pg-1", ws, "postgres", domain.ProbeHealthy, 3, time.Now().UTC())
}

func (f *fakeProbeRepo) BatchGet(_ context.Context, ws contracts.WorkspaceID, ids []string) ([]domain.Probe, error) {
	f.batchCalled = true
	out := make([]domain.Probe, 0, len(ids))
	for _, id := range ids {
		p, err := domain.NewProbe(id, ws, "postgres", domain.ProbeHealthy, 2, time.Now().UTC())
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

func TestServicePingAndBatchGet(t *testing.T) {
	fake := &fakeProbeRepo{}
	svc := app.NewService(fake)

	ws := contracts.WorkspaceID("01944b5e-1111-7000-8000-000000000001")
	p, err := svc.Ping(context.Background(), ws)
	if err != nil || !p.IsHealthy() || p.Component != "postgres" {
		t.Fatalf("unexpected ping result: probe=%+v err=%v", p, err)
	}

	probes, err := svc.BatchGetProbes(context.Background(), ws, []string{"p1", "p2"})
	if err != nil || len(probes) != 2 || !fake.batchCalled {
		t.Fatalf("unexpected BatchGet result: probes=%+v err=%v called=%v", probes, err, fake.batchCalled)
	}
}
