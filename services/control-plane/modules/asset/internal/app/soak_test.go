package app_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/asset/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/asset/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func TestAssetConcurrentSoak(t *testing.T) {
	ctx := context.Background()
	svc := app.NewService(nil)

	workspaces := []contracts.WorkspaceID{
		"ws_asset_soak_alpha",
		"ws_asset_soak_beta",
		"ws_asset_soak_gamma",
		"ws_asset_soak_delta",
	}
	wsEmpty := contracts.WorkspaceID("ws_asset_soak_empty")

	const (
		totalWorkers    = 16
		hostsPerWorker  = 16
		expectedTotalUp = totalWorkers * hostsPerWorker
	)
	expectedPerWS := (totalWorkers / len(workspaces)) * hostsPerWorker

	badCreds := []string{
		"vault://admin:secretpass@vault.internal/ssh/host",
		"kms://keys/prod?password=leak",
		"spiffe://user:pass@intermind.local/ns/ws/sa/a1",
		"password=supersecret",
		"-----BEGIN RSA PRIVATE KEY-----",
		"http://vault.internal/ssh/host",
	}

	var (
		mu              sync.Mutex
		credRejected    int
		batchRejected   int
		batchOK         int
		crossWSDenied   int
		totalRegistered int
		wg              sync.WaitGroup
	)
	errCh := make(chan error, totalWorkers)

	for w := 0; w < totalWorkers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			ws := workspaces[workerID%len(workspaces)]
			otherWS := workspaces[(workerID+1)%len(workspaces)]

			for _, bad := range badCreds {
				_, err := svc.UpsertHost(ctx, app.UpsertHostInput{
					WorkspaceID:   ws,
					URN:           fmt.Sprintf("urn:host:soak:%s:bad-%d", ws, workerID),
					Hostname:      "bad-host",
					Address:       "10.10.0.1",
					CredentialRef: bad,
					Status:        domain.HostOnline,
				})
				if err == nil {
					errCh <- fmt.Errorf("worker %d expected credential rejection for %q", workerID, bad)
					return
				}
				mu.Lock()
				credRejected++
				mu.Unlock()
			}

			ownURNs := make([]string, 0, hostsPerWorker)
			for i := 0; i < hostsPerWorker; i++ {
				urn := fmt.Sprintf("urn:host:soak:w%02d-h%02d", workerID, i)
				ownURNs = append(ownURNs, urn)
				host, err := svc.UpsertHost(ctx, app.UpsertHostInput{
					WorkspaceID:   ws,
					URN:           urn,
					Hostname:      fmt.Sprintf("node-%02d-%02d", workerID, i),
					Address:       fmt.Sprintf("10.20.%d.%d", workerID, i+1),
					OS:            "linux",
					Arch:          "amd64",
					CredentialRef: fmt.Sprintf("vault://infra/ssh/ws-%d/node-%d", workerID, i),
					Labels:        map[string]string{"worker": fmt.Sprintf("%d", workerID)},
					ClusterID:     "prod-cluster",
					Region:        "us-west-2",
					Status:        domain.HostOnline,
				})
				if err != nil {
					errCh <- fmt.Errorf("worker %d UpsertHost %s failed: %w", workerID, urn, err)
					return
				}
				if host.WorkspaceID != ws {
					errCh <- fmt.Errorf("worker %d host workspace mismatch: got %s, want %s", workerID, host.WorkspaceID, ws)
					return
				}

				got, err := svc.GetHost(ctx, ws, urn)
				if err != nil || got.URN != urn || got.WorkspaceID != ws {
					errCh <- fmt.Errorf("worker %d GetHost %s failed: %v", workerID, urn, err)
					return
				}

				if _, err := svc.GetHost(ctx, otherWS, urn); !errors.Is(err, app.ErrHostNotFound) {
					errCh <- fmt.Errorf("worker %d cross-workspace GetHost leaked %s from %s to %s (err=%v)", workerID, urn, ws, otherWS, err)
					return
				}
				mu.Lock()
				totalRegistered++
				crossWSDenied++
				mu.Unlock()
			}

			// Exact MaxBatchURNs (256) succeeds and deduplicates cleanly.
			exactBatch := make([]string, app.MaxBatchURNs)
			for i := 0; i < app.MaxBatchURNs; i++ {
				if i < len(ownURNs) {
					exactBatch[i] = ownURNs[i]
				} else {
					exactBatch[i] = ownURNs[i%len(ownURNs)]
				}
			}
			gotBatch, err := svc.BatchGetByURNs(ctx, ws, exactBatch)
			if err != nil {
				errCh <- fmt.Errorf("worker %d BatchGetByURNs(%d) failed: %w", workerID, app.MaxBatchURNs, err)
				return
			}
			if len(gotBatch) != len(ownURNs) {
				errCh <- fmt.Errorf("worker %d BatchGetByURNs dedup count mismatch: got %d, want %d", workerID, len(gotBatch), len(ownURNs))
				return
			}
			for _, h := range gotBatch {
				if h.WorkspaceID != ws {
					errCh <- fmt.Errorf("worker %d BatchGetByURNs leaked host from %s", workerID, h.WorkspaceID)
					return
				}
			}

			// Cross-workspace BatchGetByURNs must return zero hosts.
			leaked, err := svc.BatchGetByURNs(ctx, otherWS, ownURNs)
			if err != nil || len(leaked) != 0 {
				errCh <- fmt.Errorf("worker %d cross-workspace BatchGetByURNs leaked %d hosts (err=%v)", workerID, len(leaked), err)
				return
			}

			// MaxBatchURNs+1 (257) must fail with ErrBatchTooLarge.
			tooLarge := make([]string, app.MaxBatchURNs+1)
			copy(tooLarge, exactBatch)
			tooLarge[app.MaxBatchURNs] = "urn:host:soak:overflow"
			if _, err := svc.BatchGetByURNs(ctx, ws, tooLarge); !errors.Is(err, app.ErrBatchTooLarge) {
				errCh <- fmt.Errorf("worker %d expected ErrBatchTooLarge for %d URNs, got %v", workerID, len(tooLarge), err)
				return
			}

			mu.Lock()
			batchOK++
			batchRejected++
			mu.Unlock()
		}(w)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	if totalRegistered != expectedTotalUp {
		t.Fatalf("registered count mismatch: got %d, want %d", totalRegistered, expectedTotalUp)
	}
	if credRejected != totalWorkers*len(badCreds) {
		t.Fatalf("credential rejections mismatch: got %d, want %d", credRejected, totalWorkers*len(badCreds))
	}
	if batchOK != totalWorkers || batchRejected != totalWorkers || crossWSDenied != expectedTotalUp {
		t.Fatalf("unexpected soak metrics: batchOK=%d batchRejected=%d crossWSDenied=%d", batchOK, batchRejected, crossWSDenied)
	}

	for _, ws := range workspaces {
		list, err := svc.ListHosts(ctx, ws)
		if err != nil {
			t.Fatalf("ListHosts %s failed: %v", ws, err)
		}
		if len(list) != expectedPerWS {
			t.Fatalf("workspace %s host count mismatch: got %d, want %d", ws, len(list), expectedPerWS)
		}
		for _, h := range list {
			if h.WorkspaceID != ws {
				t.Fatalf("ListHosts %s leaked host from %s", ws, h.WorkspaceID)
			}
		}
	}
	emptyList, err := svc.ListHosts(ctx, wsEmpty)
	if err != nil {
		t.Fatalf("ListHosts sentinel failed: %v", err)
	}
	if len(emptyList) != 0 {
		t.Fatalf("empty sentinel workspace leaked %d hosts", len(emptyList))
	}
}

func TestAssetBoundedFIFOEvictionUnderConcurrency(t *testing.T) {
	ctx := context.Background()
	const (
		maxHosts     = 64
		totalWorkers = 16
		perWorker    = 16
	)
	workspaces := []contracts.WorkspaceID{
		"ws_asset_fifo_a",
		"ws_asset_fifo_b",
		"ws_asset_fifo_c",
		"ws_asset_fifo_d",
	}

	// Concurrent capacity enforcement check.
	svc := app.NewService(nil).WithMaxInMemoryHosts(maxHosts)
	var wg sync.WaitGroup
	errCh := make(chan error, totalWorkers)
	for w := 0; w < totalWorkers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			ws := workspaces[workerID%len(workspaces)]
			for i := 0; i < perWorker; i++ {
				urn := fmt.Sprintf("urn:host:fifo:w%02d-h%02d", workerID, i)
				if _, err := svc.UpsertHost(ctx, app.UpsertHostInput{
					WorkspaceID:   ws,
					URN:           urn,
					Hostname:      fmt.Sprintf("fifo-%02d-%02d", workerID, i),
					Address:       "10.30.0.1",
					CredentialRef: "vault://infra/ssh/fifo",
					Status:        domain.HostOnline,
				}); err != nil {
					errCh <- err
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	totalRetained := 0
	for _, ws := range workspaces {
		list, err := svc.ListHosts(ctx, ws)
		if err != nil {
			t.Fatalf("ListHosts %s failed: %v", ws, err)
		}
		for _, h := range list {
			if h.WorkspaceID != ws {
				t.Fatalf("workspace leak in FIFO soak: got %s in %s", h.WorkspaceID, ws)
			}
		}
		totalRetained += len(list)
	}
	if totalRetained != maxHosts {
		t.Fatalf("expected bounded total retained hosts == %d, got %d", maxHosts, totalRetained)
	}

	// Deterministic FIFO ordering check.
	fifoSvc := app.NewService(nil).WithMaxInMemoryHosts(8)
	ws := workspaces[0]
	for i := 0; i < 20; i++ {
		if _, err := fifoSvc.UpsertHost(ctx, app.UpsertHostInput{
			WorkspaceID:   ws,
			URN:           fmt.Sprintf("urn:host:seq:%02d", i),
			Hostname:      fmt.Sprintf("seq-%02d", i),
			Address:       "10.30.1.1",
			CredentialRef: "kms://keys/seq",
			Status:        domain.HostOnline,
		}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 12; i++ {
		if _, err := fifoSvc.GetHost(ctx, ws, fmt.Sprintf("urn:host:seq:%02d", i)); !errors.Is(err, app.ErrHostNotFound) {
			t.Fatalf("expected oldest host %d to be evicted, got err=%v", i, err)
		}
	}
	for i := 12; i < 20; i++ {
		if _, err := fifoSvc.GetHost(ctx, ws, fmt.Sprintf("urn:host:seq:%02d", i)); err != nil {
			t.Fatalf("expected newest host %d to be retained, got err=%v", i, err)
		}
	}
}
