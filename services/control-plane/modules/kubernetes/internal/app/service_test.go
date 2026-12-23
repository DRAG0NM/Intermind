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

type stubClusterDriver struct {
	scaleCalls    int
	rollbackCalls int
	lastTarget    app.RollbackTargetSpec
}

func (d *stubClusterDriver) ScaleDeployment(_ context.Context, _, _ string, _ int32) error {
	d.scaleCalls++
	return nil
}

func (d *stubClusterDriver) RollbackDeployment(_ context.Context, _, _ string, target app.RollbackTargetSpec) error {
	d.rollbackCalls++
	d.lastTarget = target
	return nil
}

func TestKubernetesSimulatedFlagAndTargetInventoryVerification(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_k8s_sec")
	svc := app.NewService(nil)
	dep := seedDeployment(t, svc, ws, "urn:k8s:prod/checkout/deployment/web", 2)

	// Without a live cluster driver, scale reports simulated=true.
	snap, err := svc.CreateSnapshot(ctx, ws, dep.URN)
	if err != nil {
		t.Fatal(err)
	}
	simRes, err := svc.ScaleDeployment(ctx, app.ScaleInput{
		WorkspaceID:    ws,
		URN:            dep.URN,
		TargetReplicas: 3,
		IdempotencyKey: "k-sim-1",
		TargetVersion:  dep.VersionTag(),
		PreSnapshotID:  snap.SnapshotID,
	})
	if err != nil || !simRes.Simulated {
		t.Fatalf("expected simulated=true without live driver, got res=%+v err=%v", simRes, err)
	}

	// Attach live cluster driver: mismatched namespace/name MUST be rejected BEFORE driver invocation!
	drv := &stubClusterDriver{}
	svc.WithClusterDriver(drv)
	snap2, err := svc.CreateSnapshot(ctx, ws, dep.URN)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ScaleDeployment(ctx, app.ScaleInput{
		WorkspaceID:    ws,
		URN:            dep.URN,
		Namespace:      "kube-system", // mismatch!
		TargetReplicas: 1,
		IdempotencyKey: "k-mismatch-ns",
		TargetVersion:  simRes.Deployment.VersionTag(),
		PreSnapshotID:  snap2.SnapshotID,
	}); !errors.Is(err, app.ErrTargetMismatch) {
		t.Fatalf("expected ErrTargetMismatch for forged namespace, got %v", err)
	}
	if drv.scaleCalls != 0 {
		t.Fatalf("expected 0 cluster driver calls on mismatched namespace, got %d", drv.scaleCalls)
	}

	// Valid rollback passes target image & replicas to driver and reports simulated=false.
	rbRes, err := svc.RollbackDeployment(ctx, app.RollbackInput{
		WorkspaceID:    ws,
		URN:            dep.URN,
		TargetRevision: 1,
		IdempotencyKey: "k-rb-live",
		TargetVersion:  simRes.Deployment.VersionTag(),
		PreSnapshotID:  snap2.SnapshotID,
	})
	if err != nil || rbRes.Simulated || drv.rollbackCalls != 1 || drv.lastTarget.Image != "registry.local/api:v1" || drv.lastTarget.Replicas != 2 {
		t.Fatalf("unexpected live rollback outcome: res=%+v drv=%+v err=%v", rbRes, drv, err)
	}
}

func TestKubernetesBoundedSnapshotsAndIdempotencyEviction(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_k8s_bound")
	svc := app.NewService(nil).WithCapacityLimits(2, 2)
	dep := seedDeployment(t, svc, ws, "urn:k8s:prod/checkout/deployment/api", 2)

	snap1, err := svc.CreateSnapshot(ctx, ws, dep.URN)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateSnapshot(ctx, ws, dep.URN); err != nil {
		t.Fatal(err)
	}
	snap3, err := svc.CreateSnapshot(ctx, ws, dep.URN)
	if err != nil {
		t.Fatal(err)
	}

	// Oldest snapshot (snap1) must have been evicted when cap=2.
	if _, err := svc.ScaleDeployment(ctx, app.ScaleInput{
		WorkspaceID:    ws,
		URN:            dep.URN,
		TargetReplicas: 3,
		IdempotencyKey: "k-evicted-snap",
		TargetVersion:  dep.VersionTag(),
		PreSnapshotID:  snap1.SnapshotID,
	}); !errors.Is(err, app.ErrSnapshotInvalid) {
		t.Fatalf("expected ErrSnapshotInvalid for evicted snapshot, got %v", err)
	}

	// Newest snapshot (snap3) still succeeds.
	res1, err := svc.ScaleDeployment(ctx, app.ScaleInput{
		WorkspaceID:    ws,
		URN:            dep.URN,
		TargetReplicas: 3,
		IdempotencyKey: "k-idem-1",
		TargetVersion:  dep.VersionTag(),
		PreSnapshotID:  snap3.SnapshotID,
	})
	if err != nil || res1.Deployment.Replicas != 3 {
		t.Fatalf("expected scale with newest snapshot to succeed, res=%+v err=%v", res1, err)
	}

	// Perform 2 more scales so idempotency cache (cap=2) evicts k-idem-1.
	var lastCur domain.Deployment
	var lastSnap domain.PreSnapshot
	for i, target := range []int32{4, 5} {
		cur, err := svc.GetDeployment(ctx, ws, dep.URN)
		if err != nil {
			t.Fatal(err)
		}
		sn, err := svc.CreateSnapshot(ctx, ws, dep.URN)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.ScaleDeployment(ctx, app.ScaleInput{
			WorkspaceID:    ws,
			URN:            dep.URN,
			TargetReplicas: target,
			IdempotencyKey: fmt.Sprintf("k-idem-%d", i+2),
			TargetVersion:  cur.VersionTag(),
			PreSnapshotID:  sn.SnapshotID,
		}); err != nil {
			t.Fatalf("scale %d failed: %v", i+2, err)
		}
		lastCur = cur
		lastSnap = sn
	}

	// Reusing the most recent key k-idem-3 still replays from the bounded cache.
	replayRes, err := svc.ScaleDeployment(ctx, app.ScaleInput{
		WorkspaceID:    ws,
		URN:            dep.URN,
		TargetReplicas: 5,
		IdempotencyKey: "k-idem-3",
		TargetVersion:  lastCur.VersionTag(),
		PreSnapshotID:  lastSnap.SnapshotID,
	})
	if err != nil || !replayRes.Replayed {
		t.Fatalf("expected k-idem-3 to replay from bounded cache, res=%+v err=%v", replayRes, err)
	}

	// Reusing evicted key k-idem-1 no longer replays (proceeds to snapshot/version validation).
	if _, err := svc.ScaleDeployment(ctx, app.ScaleInput{
		WorkspaceID:    ws,
		URN:            dep.URN,
		TargetReplicas: 3,
		IdempotencyKey: "k-idem-1",
		TargetVersion:  dep.VersionTag(),
		PreSnapshotID:  snap3.SnapshotID,
	}); !errors.Is(err, app.ErrSnapshotInvalid) {
		t.Fatalf("expected ErrSnapshotInvalid (no replay) after idempotency eviction, got %v", err)
	}
}
