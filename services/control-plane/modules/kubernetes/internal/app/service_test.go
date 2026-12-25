package app_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/kubernetes/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/kubernetes/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func seedDeployment(t *testing.T, svc *app.Service, ws contracts.WorkspaceID, urn string, replicas int32) domain.Deployment {
	t.Helper()
	svc.AllowWorkspaceNamespace(ws, "checkout")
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
	scaleCalls     int
	rollbackCalls  int
	lastTarget     app.RollbackTargetSpec
	lastScaleWS    contracts.WorkspaceID
	lastRollbackWS contracts.WorkspaceID
}

func (d *stubClusterDriver) ScaleDeployment(ctx context.Context, _, _ string, _ int32) error {
	d.scaleCalls++
	if ws, ok := kernel.WorkspaceIDFromContext(ctx); ok {
		d.lastScaleWS = ws
	}
	return nil
}

func (d *stubClusterDriver) RollbackDeployment(ctx context.Context, _, _ string, target app.RollbackTargetSpec) error {
	d.rollbackCalls++
	d.lastTarget = target
	if ws, ok := kernel.WorkspaceIDFromContext(ctx); ok {
		d.lastRollbackWS = ws
	}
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

	// Attach live cluster driver: authorize "checkout" for this workspace, while mismatched namespace/name MUST be rejected BEFORE driver invocation!
	drv := &stubClusterDriver{}
	svc.AllowWorkspaceNamespace(ws, "checkout").WithClusterDriver(drv)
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

	// Valid rollback passes target image & replicas to driver, attaches workspaceID to ctx, and reports simulated=false.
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
	if drv.lastRollbackWS != ws {
		t.Fatalf("expected rollback driver ctx workspaceID=%q, got %q", ws, drv.lastRollbackWS)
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

func TestKubernetesWorkspaceNamespaceAuthorizationBinding(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("a1b2c3d4-1111-2222-3333-444444444444")

	// Verify KUBE_ALLOWED_NAMESPACES parser handles valid entries and rejects malformed syntax.
	parsed, err := app.ParseAllowedNamespaces("a1b2c3d4-1111-2222-3333-444444444444:payments-a,checkout-a;ws_other:ops")
	if err != nil {
		t.Fatalf("ParseAllowedNamespaces failed: %v", err)
	}
	if len(parsed[ws]) != 2 || parsed[ws][0] != "payments-a" || parsed[ws][1] != "checkout-a" {
		t.Fatalf("unexpected parsed namespaces for %s: %+v", ws, parsed[ws])
	}
	if _, err := app.ParseAllowedNamespaces("malformed-entry-without-colon"); err == nil {
		t.Fatal("expected malformed KUBE_ALLOWED_NAMESPACES entry to fail")
	}
	if _, err := app.ParseAllowedNamespaces("ws_empty:"); err == nil {
		t.Fatal("expected empty namespace list in KUBE_ALLOWED_NAMESPACES to fail")
	}

	svc := app.NewService(nil)

	// In default simulator mode (driver nil), unauthorized namespaces (including kube-system) MUST fail closed (H3-02).
	if _, err := svc.UpsertDeployment(ctx, app.UpsertDeploymentInput{
		WorkspaceID:       ws,
		URN:               "urn:k8s:prod/kube-system/deployment/coredns",
		Cluster:           "prod-shared",
		Namespace:         "kube-system",
		Name:              "coredns",
		Image:             "registry.local/coredns:v1",
		Replicas:          2,
		AvailableReplicas: 2,
		Status:            domain.StatusHealthy,
	}); !errors.Is(err, app.ErrNamespaceNotAuthorized) {
		t.Fatalf("expected ErrNamespaceNotAuthorized for kube-system in default simulator mode, got %v", err)
	}

	// Pre-seed a deployment in victim-prod using explicit legacy simulator opt-out to simulate a pre-existing DB row.
	svc.WithAllowAnyNamespaceInSimulator(true)
	victimDep, err := svc.UpsertDeployment(ctx, app.UpsertDeploymentInput{
		WorkspaceID:       ws,
		URN:               "urn:k8s:prod/victim-prod/deployment/payments",
		Cluster:           "prod-shared",
		Namespace:         "victim-prod",
		Name:              "payments",
		Image:             "registry.local/payments:v1",
		Replicas:          2,
		AvailableReplicas: 2,
		Status:            domain.StatusHealthy,
	})
	if err != nil {
		t.Fatalf("pre-seed victim-prod deployment with explicit simulator opt-out failed: %v", err)
	}
	victimSnap, err := svc.CreateSnapshot(ctx, ws, victimDep.URN)
	if err != nil {
		t.Fatal(err)
	}

	// Attach live cluster driver: strict namespace authorization is now enforced (H3-02).
	drv := &stubClusterDriver{}
	svc.WithClusterDriver(drv)
	if err := svc.ConfigureAllowedNamespacesFromEnv(func(k string) string {
		if k == app.EnvKubeAllowedNamespaces {
			return ws.String() + ":tenant-alpha"
		}
		return ""
	}); err != nil {
		t.Fatalf("ConfigureAllowedNamespacesFromEnv failed: %v", err)
	}

	// UpsertDeployment into unauthorized victim-prod MUST be rejected with ErrNamespaceNotAuthorized.
	if _, err := svc.UpsertDeployment(ctx, app.UpsertDeploymentInput{
		WorkspaceID:       ws,
		URN:               "urn:k8s:prod/victim-prod/deployment/billing",
		Cluster:           "prod-shared",
		Namespace:         "victim-prod",
		Name:              "billing",
		Image:             "registry.local/billing:v1",
		Replicas:          2,
		AvailableReplicas: 2,
		Status:            domain.StatusHealthy,
	}); !errors.Is(err, app.ErrNamespaceNotAuthorized) {
		t.Fatalf("expected ErrNamespaceNotAuthorized on UpsertDeployment to victim-prod, got %v", err)
	}

	// ScaleDeployment on pre-seeded victim-prod MUST be rejected with ErrNamespaceNotAuthorized and 0 driver calls.
	if _, err := svc.ScaleDeployment(ctx, app.ScaleInput{
		WorkspaceID:    ws,
		URN:            victimDep.URN,
		TargetReplicas: 0,
		IdempotencyKey: "k-scale-victim",
		TargetVersion:  victimDep.VersionTag(),
		PreSnapshotID:  victimSnap.SnapshotID,
	}); !errors.Is(err, app.ErrNamespaceNotAuthorized) {
		t.Fatalf("expected ErrNamespaceNotAuthorized on ScaleDeployment to victim-prod, got %v", err)
	}

	// RollbackDeployment on pre-seeded victim-prod MUST be rejected with ErrNamespaceNotAuthorized and 0 driver calls.
	if _, err := svc.RollbackDeployment(ctx, app.RollbackInput{
		WorkspaceID:    ws,
		URN:            victimDep.URN,
		TargetRevision: 1,
		IdempotencyKey: "k-rb-victim",
		TargetVersion:  victimDep.VersionTag(),
		PreSnapshotID:  victimSnap.SnapshotID,
	}); !errors.Is(err, app.ErrNamespaceNotAuthorized) {
		t.Fatalf("expected ErrNamespaceNotAuthorized on RollbackDeployment to victim-prod, got %v", err)
	}
	if drv.scaleCalls != 0 || drv.rollbackCalls != 0 {
		t.Fatalf("expected 0 live driver calls for unauthorized namespace, got scale=%d rollback=%d", drv.scaleCalls, drv.rollbackCalls)
	}

	// Default derived workspace namespace uses full sanitized UUID (128-bit, no 32-bit prefix collision) (H3-02).
	defaultNS := app.DefaultWorkspaceNamespace(ws)
	wantDefaultNS := "ws-a1b2c3d4-1111-2222-3333-444444444444"
	if defaultNS != wantDefaultNS {
		t.Fatalf("expected default namespace %q, got %q", wantDefaultNS, defaultNS)
	}
	wsSamePrefix := contracts.WorkspaceID("a1b2c3d4-9999-2222-3333-444444444444")
	if app.DefaultWorkspaceNamespace(wsSamePrefix) == defaultNS {
		t.Fatalf("expected distinct default namespaces for UUIDs sharing 8-char prefix, both got %q", defaultNS)
	}
	defDep, err := svc.UpsertDeployment(ctx, app.UpsertDeploymentInput{
		WorkspaceID:       ws,
		URN:               "urn:k8s:prod/" + defaultNS + "/deployment/api",
		Cluster:           "prod-shared",
		Namespace:         defaultNS,
		Name:              "api",
		Image:             "registry.local/api:v1",
		Replicas:          2,
		AvailableReplicas: 2,
		Status:            domain.StatusHealthy,
	})
	if err != nil {
		t.Fatalf("expected default workspace namespace %q upsert to succeed, got %v", defaultNS, err)
	}
	defSnap, err := svc.CreateSnapshot(ctx, ws, defDep.URN)
	if err != nil {
		t.Fatal(err)
	}
	scaleRes, err := svc.ScaleDeployment(ctx, app.ScaleInput{
		WorkspaceID:    ws,
		URN:            defDep.URN,
		TargetReplicas: 4,
		IdempotencyKey: "k-scale-default-ns",
		TargetVersion:  defDep.VersionTag(),
		PreSnapshotID:  defSnap.SnapshotID,
	})
	if err != nil || scaleRes.Simulated || drv.scaleCalls != 1 {
		t.Fatalf("expected default namespace live scale to succeed, res=%+v drv=%+v err=%v", scaleRes, drv, err)
	}
	if drv.lastScaleWS != ws {
		t.Fatalf("expected scale driver ctx workspaceID=%q, got %q", ws, drv.lastScaleWS)
	}

	// Explicitly bound namespace "tenant-alpha" succeeds on Upsert + Rollback!
	boundDep, err := svc.UpsertDeployment(ctx, app.UpsertDeploymentInput{
		WorkspaceID:       ws,
		URN:               "urn:k8s:prod/tenant-alpha/deployment/worker",
		Cluster:           "prod-shared",
		Namespace:         "tenant-alpha",
		Name:              "worker",
		Image:             "registry.local/worker:v1",
		Replicas:          2,
		AvailableReplicas: 2,
		Status:            domain.StatusHealthy,
	})
	if err != nil {
		t.Fatalf("expected bound namespace tenant-alpha upsert to succeed, got %v", err)
	}
	boundSnap, err := svc.CreateSnapshot(ctx, ws, boundDep.URN)
	if err != nil {
		t.Fatal(err)
	}
	rbRes, err := svc.RollbackDeployment(ctx, app.RollbackInput{
		WorkspaceID:    ws,
		URN:            boundDep.URN,
		TargetRevision: 1,
		IdempotencyKey: "k-rb-bound-ns",
		TargetVersion:  boundDep.VersionTag(),
		PreSnapshotID:  boundSnap.SnapshotID,
	})
	if err != nil || rbRes.Simulated || drv.rollbackCalls != 1 {
		t.Fatalf("expected bound namespace live rollback to succeed, res=%+v drv=%+v err=%v", rbRes, drv, err)
	}
}

func TestKubernetesRolloutHistoryTrimmedOnRepeatedMutations(t *testing.T) {
	ctx := context.Background()
	svc := app.NewService(nil)
	ws := contracts.WorkspaceID("ws_k8s_hist")
	svc.AllowWorkspaceNamespace(ws, "checkout")
	urn := "urn:k8s:prod/checkout/deployment/history"

	// Repeated upserts beyond MaxRolloutHistory must succeed and cap history.
	totalUpserts := domain.MaxRolloutHistory + 5
	var cur domain.Deployment
	var err error
	for i := 1; i <= totalUpserts; i++ {
		cur, err = svc.UpsertDeployment(ctx, app.UpsertDeploymentInput{
			WorkspaceID:       ws,
			URN:               urn,
			Cluster:           "prod",
			Namespace:         "checkout",
			Name:              "history",
			Image:             fmt.Sprintf("registry.local/api:v%d", i),
			Replicas:          2,
			AvailableReplicas: 2,
			Status:            domain.StatusHealthy,
		})
		if err != nil {
			t.Fatalf("upsert %d failed: %v", i, err)
		}
		if len(cur.RolloutHistory) > domain.MaxRolloutHistory {
			t.Fatalf("upsert %d: history len %d exceeds MaxRolloutHistory %d", i, len(cur.RolloutHistory), domain.MaxRolloutHistory)
		}
	}
	if len(cur.RolloutHistory) != domain.MaxRolloutHistory {
		t.Fatalf("expected history len %d after upserts, got %d", domain.MaxRolloutHistory, len(cur.RolloutHistory))
	}
	if cur.RolloutHistory[0].Revision != int64(totalUpserts-domain.MaxRolloutHistory+1) {
		t.Fatalf("expected oldest retained upsert revision %d, got %d", totalUpserts-domain.MaxRolloutHistory+1, cur.RolloutHistory[0].Revision)
	}

	// Scale mutations must also keep RolloutHistory capped at MaxRolloutHistory.
	for i := 1; i <= 5; i++ {
		snap, err := svc.CreateSnapshot(ctx, ws, urn)
		if err != nil {
			t.Fatalf("snapshot for scale %d failed: %v", i, err)
		}
		res, err := svc.ScaleDeployment(ctx, app.ScaleInput{
			WorkspaceID:    ws,
			URN:            urn,
			TargetReplicas: int32(2 + i),
			IdempotencyKey: fmt.Sprintf("hist-scale-%d", i),
			TargetVersion:  cur.VersionTag(),
			PreSnapshotID:  snap.SnapshotID,
		})
		if err != nil {
			t.Fatalf("scale %d failed: %v", i, err)
		}
		cur = res.Deployment
		if len(cur.RolloutHistory) != domain.MaxRolloutHistory {
			t.Fatalf("scale %d: expected history len %d, got %d", i, domain.MaxRolloutHistory, len(cur.RolloutHistory))
		}
	}

	// Rollback mutation must also keep RolloutHistory capped at MaxRolloutHistory.
	snap, err := svc.CreateSnapshot(ctx, ws, urn)
	if err != nil {
		t.Fatal(err)
	}
	targetRev := cur.RolloutHistory[len(cur.RolloutHistory)-2].Revision
	rbRes, err := svc.RollbackDeployment(ctx, app.RollbackInput{
		WorkspaceID:    ws,
		URN:            urn,
		TargetRevision: targetRev,
		IdempotencyKey: "hist-rollback-1",
		TargetVersion:  cur.VersionTag(),
		PreSnapshotID:  snap.SnapshotID,
	})
	if err != nil {
		t.Fatalf("rollback failed: %v", err)
	}
	cur = rbRes.Deployment
	if len(cur.RolloutHistory) != domain.MaxRolloutHistory {
		t.Fatalf("rollback: expected history len %d, got %d", domain.MaxRolloutHistory, len(cur.RolloutHistory))
	}
	expectedNewest := int64(totalUpserts + 6)
	if cur.RolloutHistory[len(cur.RolloutHistory)-1].Revision != expectedNewest {
		t.Fatalf("expected newest revision %d, got %d", expectedNewest, cur.RolloutHistory[len(cur.RolloutHistory)-1].Revision)
	}
	if cur.RolloutHistory[0].Revision != expectedNewest-int64(domain.MaxRolloutHistory)+1 {
		t.Fatalf("expected oldest retained revision %d, got %d", expectedNewest-int64(domain.MaxRolloutHistory)+1, cur.RolloutHistory[0].Revision)
	}
}

func TestKubernetesMemoryRepoFIFOEviction(t *testing.T) {
	ctx := context.Background()
	svc := app.NewService(nil).WithMaxInMemoryDeployments(3)
	ws1 := contracts.WorkspaceID("ws_k8s_evict_1")
	ws2 := contracts.WorkspaceID("ws_k8s_evict_2")

	seedDeployment(t, svc, ws1, "urn:k8s:prod/checkout/deployment/1", 1)
	seedDeployment(t, svc, ws2, "urn:k8s:prod/checkout/deployment/2", 1)
	seedDeployment(t, svc, ws1, "urn:k8s:prod/checkout/deployment/3", 1)

	// Updating an existing deployment must not double-count or evict the oldest entry.
	seedDeployment(t, svc, ws1, "urn:k8s:prod/checkout/deployment/1", 2)
	if _, err := svc.GetDeployment(ctx, ws1, "urn:k8s:prod/checkout/deployment/1"); err != nil {
		t.Fatalf("expected updated deployment 1 to remain present: %v", err)
	}
	if _, err := svc.GetDeployment(ctx, ws2, "urn:k8s:prod/checkout/deployment/2"); err != nil {
		t.Fatalf("expected deployment 2 to remain present after updating 1: %v", err)
	}

	// Inserting 4th distinct deployment evicts oldest (ws1/1).
	seedDeployment(t, svc, ws2, "urn:k8s:prod/checkout/deployment/4", 1)
	if _, err := svc.GetDeployment(ctx, ws1, "urn:k8s:prod/checkout/deployment/1"); !errors.Is(err, app.ErrDeploymentNotFound) {
		t.Fatalf("expected oldest deployment ws1/1 to be evicted, got err=%v", err)
	}
	for _, tc := range []struct {
		ws  contracts.WorkspaceID
		urn string
	}{
		{ws2, "urn:k8s:prod/checkout/deployment/2"},
		{ws1, "urn:k8s:prod/checkout/deployment/3"},
		{ws2, "urn:k8s:prod/checkout/deployment/4"},
	} {
		if _, err := svc.GetDeployment(ctx, tc.ws, tc.urn); err != nil {
			t.Fatalf("expected %s/%s to remain present: %v", tc.ws, tc.urn, err)
		}
	}

	// Inserting 5th distinct deployment evicts ws2/2.
	seedDeployment(t, svc, ws1, "urn:k8s:prod/checkout/deployment/5", 1)
	if _, err := svc.GetDeployment(ctx, ws2, "urn:k8s:prod/checkout/deployment/2"); !errors.Is(err, app.ErrDeploymentNotFound) {
		t.Fatalf("expected ws2/2 to be evicted, got err=%v", err)
	}
	ws1List, err := svc.ListDeployments(ctx, ws1)
	if err != nil || len(ws1List) != 2 {
		t.Fatalf("expected 2 deployments in ws1, got len=%d err=%v", len(ws1List), err)
	}
	ws2List, err := svc.ListDeployments(ctx, ws2)
	if err != nil || len(ws2List) != 1 {
		t.Fatalf("expected 1 deployment in ws2, got len=%d err=%v", len(ws2List), err)
	}
}
