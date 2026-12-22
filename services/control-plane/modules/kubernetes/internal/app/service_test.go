package app_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/kubernetes/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/kubernetes/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func seedDeployment(t *testing.T, svc *app.Service, ws contracts.WorkspaceID, urn string, replicas int32) domain.Deployment {
	t.Helper()
	dep, err := svc.UpsertDeployment(context.Background(), app.UpsertDeploymentInput{
		WorkspaceID:       ws,
		URN:               urn,
		Cluster:           "prod-us-east",
		Namespace:         "checkout",
		Name:              urn,
		Image:             "registry.local/api:v1",
		Replicas:          replicas,
		AvailableReplicas: replicas,
		Status:            domain.StatusHealthy,
	})
	if err != nil {
		t.Fatalf("seed deployment %s failed: %v", urn, err)
	}
	return dep
}

func TestKubernetesRejectsForgedAndCrossTargetSnapshots(t *testing.T) {
	ctx := context.Background()
	svc := app.NewService(nil)
	ws := contracts.WorkspaceID("ws_k8s_01")
	depA := seedDeployment(t, svc, ws, "urn:k8s:prod/checkout/deployment/a", 2)
	depB := seedDeployment(t, svc, ws, "urn:k8s:prod/checkout/deployment/b", 2)

	// Forged/unknown pre_snapshot_id MUST fail.
	_, err := svc.ScaleDeployment(ctx, app.ScaleInput{
		WorkspaceID:    ws,
		URN:            depA.URN,
		TargetReplicas: 4,
		IdempotencyKey: "k-forged",
		TargetVersion:  depA.VersionTag(),
		PreSnapshotID:  "snap-does-not-exist",
	})
	if !errors.Is(err, app.ErrSnapshotInvalid) {
		t.Fatalf("expected ErrSnapshotInvalid for forged snapshot, got %v", err)
	}

	// Cross-target snapshot (snap of B used to scale A) MUST fail.
	snapB, err := svc.CreateSnapshot(ctx, ws, depB.URN)
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.ScaleDeployment(ctx, app.ScaleInput{
		WorkspaceID:    ws,
		URN:            depA.URN,
		TargetReplicas: 4,
		IdempotencyKey: "k-cross",
		TargetVersion:  depA.VersionTag(),
		PreSnapshotID:  snapB.SnapshotID,
	})
	if !errors.Is(err, app.ErrSnapshotInvalid) {
		t.Fatalf("expected ErrSnapshotInvalid for cross-target snapshot, got %v", err)
	}

	// Valid snapshot from A succeeds.
	snapA, err := svc.CreateSnapshot(ctx, ws, depA.URN)
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.ScaleDeployment(ctx, app.ScaleInput{
		WorkspaceID:    ws,
		URN:            depA.URN,
		TargetReplicas: 5,
		IdempotencyKey: "k-valid",
		TargetVersion:  depA.VersionTag(),
		PreSnapshotID:  snapA.SnapshotID,
	})
	if err != nil || res.Deployment.Replicas != 5 {
		t.Fatalf("expected valid scale to 5 replicas, got res=%+v err=%v", res, err)
	}
}

func TestKubernetesIdempotencyFingerprintConflict(t *testing.T) {
	ctx := context.Background()
	svc := app.NewService(nil)
	ws := contracts.WorkspaceID("ws_k8s_02")
	dep := seedDeployment(t, svc, ws, "urn:k8s:prod/checkout/deployment/api", 2)

	snap, err := svc.CreateSnapshot(ctx, ws, dep.URN)
	if err != nil {
		t.Fatal(err)
	}
	in := app.ScaleInput{
		WorkspaceID:    ws,
		URN:            dep.URN,
		TargetReplicas: 4,
		IdempotencyKey: "idem-same-key",
		TargetVersion:  dep.VersionTag(),
		PreSnapshotID:  snap.SnapshotID,
	}
	first, err := svc.ScaleDeployment(ctx, in)
	if err != nil || first.Replayed {
		t.Fatalf("first scale failed: res=%+v err=%v", first, err)
	}

	// Exact same request replays cleanly.
	replay, err := svc.ScaleDeployment(ctx, in)
	if err != nil || !replay.Replayed {
		t.Fatalf("expected idempotent replay, got res=%+v err=%v", replay, err)
	}

	// Reusing same key with different replicas MUST return ErrIdempotencyConflict (409).
	conflictIn := in
	conflictIn.TargetReplicas = 9
	_, err = svc.ScaleDeployment(ctx, conflictIn)
	if !errors.Is(err, app.ErrIdempotencyConflict) {
		t.Fatalf("expected ErrIdempotencyConflict, got %v", err)
	}
}

func TestKubernetesConcurrentCASOnlyOneSucceeds(t *testing.T) {
	ctx := context.Background()
	svc := app.NewService(nil)
	ws := contracts.WorkspaceID("ws_k8s_race")
	dep := seedDeployment(t, svc, ws, "urn:k8s:prod/checkout/deployment/race", 1)

	snap, err := svc.CreateSnapshot(ctx, ws, dep.URN)
	if err != nil {
		t.Fatal(err)
	}

	const workers = 16
	var (
		wg        sync.WaitGroup
		succeeded atomic.Int32
		conflicts atomic.Int32
		start     = make(chan struct{})
	)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			_, err := svc.ScaleDeployment(ctx, app.ScaleInput{
				WorkspaceID:    ws,
				URN:            dep.URN,
				TargetReplicas: int32(2 + idx),
				IdempotencyKey: fmt.Sprintf("race-key-%d", idx),
				TargetVersion:  dep.VersionTag(),
				PreSnapshotID:  snap.SnapshotID,
			})
			if err == nil {
				succeeded.Add(1)
			} else if errors.Is(err, app.ErrVersionConflict) || errors.Is(err, app.ErrSnapshotInvalid) {
				conflicts.Add(1)
			} else {
				t.Errorf("unexpected error from worker %d: %v", idx, err)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if succeeded.Load() != 1 {
		t.Fatalf("expected exactly 1 concurrent CAS winner, got %d (conflicts=%d)", succeeded.Load(), conflicts.Load())
	}
	if conflicts.Load() != workers-1 {
		t.Fatalf("expected %d conflicts, got %d", workers-1, conflicts.Load())
	}
}
