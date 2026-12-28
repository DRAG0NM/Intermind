package app_test

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/health/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/health/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

type concurrentProbeRepo struct {
	mu    sync.RWMutex
	calls map[contracts.WorkspaceID]int
}

func (r *concurrentProbeRepo) Ping(_ context.Context, ws contracts.WorkspaceID) (domain.Probe, error) {
	r.mu.Lock()
	r.calls[ws]++
	r.mu.Unlock()
	return domain.NewProbe("pg-"+ws.String(), ws, "postgres", domain.ProbeHealthy, 1, time.Now().UTC())
}

func (r *concurrentProbeRepo) BatchGet(_ context.Context, ws contracts.WorkspaceID, ids []string) ([]domain.Probe, error) {
	r.mu.Lock()
	r.calls[ws] += len(ids)
	r.mu.Unlock()
	out := make([]domain.Probe, 0, len(ids))
	for _, id := range ids {
		p, err := domain.NewProbe(id, ws, "postgres", domain.ProbeHealthy, 1, time.Now().UTC())
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

func TestHealthServiceConcurrentSoak(t *testing.T) {
	workspaces := []contracts.WorkspaceID{
		"01944b5e-1111-7000-8000-000000000001",
		"01944b5e-1111-7000-8000-000000000002",
		"01944b5e-1111-7000-8000-000000000003",
		"01944b5e-1111-7000-8000-000000000004",
	}

	repo := &concurrentProbeRepo{calls: make(map[contracts.WorkspaceID]int)}
	svc := app.NewService(repo)
	ctx := context.Background()

	const (
		totalWorkers = 16
		iters        = 20
		batchSize    = 3
	)

	var wg sync.WaitGroup
	errCh := make(chan error, totalWorkers)
	for w := 0; w < totalWorkers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			ws := workspaces[workerID%len(workspaces)]
			for i := 0; i < iters; i++ {
				p, err := svc.Ping(ctx, ws)
				if err != nil || !p.IsHealthy() || p.WorkspaceID != ws {
					errCh <- fmt.Errorf("worker %d Ping %d failed: probe=%+v err=%v", workerID, i, p, err)
					return
				}
				ids := []string{
					fmt.Sprintf("p-%d-%d-a", workerID, i),
					fmt.Sprintf("p-%d-%d-b", workerID, i),
					fmt.Sprintf("p-%d-%d-c", workerID, i),
				}
				batch, err := svc.BatchGetProbes(ctx, ws, ids)
				if err != nil || len(batch) != batchSize {
					errCh <- fmt.Errorf("worker %d BatchGet %d failed: len=%d err=%v", workerID, i, len(batch), err)
					return
				}
				for _, bp := range batch {
					if bp.WorkspaceID != ws {
						errCh <- fmt.Errorf("worker %d cross-workspace probe leak: got %s want %s", workerID, bp.WorkspaceID, ws)
						return
					}
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	wantPerWS := (totalWorkers / len(workspaces)) * iters * (1 + batchSize)
	repo.mu.RLock()
	defer repo.mu.RUnlock()
	for _, ws := range workspaces {
		if got := repo.calls[ws]; got != wantPerWS {
			t.Fatalf("ws %s probe call count mismatch: got %d, want %d", ws, got, wantPerWS)
		}
	}
}
