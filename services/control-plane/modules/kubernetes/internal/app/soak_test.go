package app_test

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/kubernetes/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/kubernetes/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func TestKubernetesScaleDeploymentConcurrencySoak(t *testing.T) {
	const (
		sharedKeyWorkers  = 8
		distinctWSWorkers = 8
	)

	ctx := context.Background()
	svc := app.NewService(nil)

	// Shared deployment hammered by 8 goroutines sharing IdempotencyKey + TargetVersion.
	sharedWS := contracts.WorkspaceID("ws_soak_shared")
	sharedNS := "soak-shared"
	sharedURN := "urn:k8s:prod/soak-shared/deployment/api"
	svc.AllowWorkspaceNamespace(sharedWS, sharedNS)
	sharedDep, err := svc.UpsertDeployment(ctx, app.UpsertDeploymentInput{
		WorkspaceID:       sharedWS,
		URN:               sharedURN,
		Cluster:           "prod-soak",
		Namespace:         sharedNS,
		Name:              "api",
		Image:             "registry.local/api:v1",
		Replicas:          2,
		AvailableReplicas: 2,
		Status:            domain.StatusHealthy,
	})
	if err != nil {
		t.Fatalf("seed shared deployment: %v", err)
	}
	sharedSnap, err := svc.CreateSnapshot(ctx, sharedWS, sharedURN)
	if err != nil {
		t.Fatalf("snapshot shared deployment: %v", err)
	}

	// 8 distinct isolated workspaces each with its own deployment and snapshot.
	type wsTarget struct {
		ws             contracts.WorkspaceID
		ns             string
		urn            string
		dep            domain.Deployment
		snap           domain.PreSnapshot
		targetReplicas int32
		idemKey        string
	}
	targets := make([]wsTarget, distinctWSWorkers)
	for i := 0; i < distinctWSWorkers; i++ {
		ws := contracts.WorkspaceID(fmt.Sprintf("ws_soak_%02d", i))
		ns := fmt.Sprintf("soak-ns-%02d", i)
		urn := fmt.Sprintf("urn:k8s:prod/%s/deployment/worker", ns)
		svc.AllowWorkspaceNamespace(ws, ns)
		initReplicas := int32(1 + i)
		dep, err := svc.UpsertDeployment(ctx, app.UpsertDeploymentInput{
			WorkspaceID:       ws,
			URN:               urn,
			Cluster:           "prod-soak",
			Namespace:         ns,
			Name:              "worker",
			Image:             fmt.Sprintf("registry.local/worker:v%d", i+1),
			Replicas:          initReplicas,
			AvailableReplicas: initReplicas,
			Status:            domain.StatusHealthy,
		})
		if err != nil {
			t.Fatalf("seed workspace %s deployment: %v", ws, err)
		}
		snap, err := svc.CreateSnapshot(ctx, ws, urn)
		if err != nil {
			t.Fatalf("snapshot workspace %s deployment: %v", ws, err)
		}
		targets[i] = wsTarget{
			ws:             ws,
			ns:             ns,
			urn:            urn,
			dep:            dep,
			snap:           snap,
			targetReplicas: int32(10 + i),
			idemKey:        fmt.Sprintf("soak-idem-%02d", i),
		}
	}

	type sharedOutcome struct {
		res app.MutationResult
		err error
	}
	type wsOutcome struct {
		res app.MutationResult
		err error
	}

	sharedOutcomes := make([]sharedOutcome, sharedKeyWorkers)
	wsOutcomes := make([]wsOutcome, distinctWSWorkers)
	start := make(chan struct{})
	var wg sync.WaitGroup

	// Launch 8 goroutines sharing IdempotencyKey + TargetVersion against shared deployment.
	for i := 0; i < sharedKeyWorkers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			res, err := svc.ScaleDeployment(ctx, app.ScaleInput{
				WorkspaceID:    sharedWS,
				URN:            sharedURN,
				Namespace:      sharedNS,
				Name:           "api",
				TargetReplicas: 7,
				IdempotencyKey: "soak-shared-idem-key",
				TargetVersion:  sharedDep.VersionTag(),
				PreSnapshotID:  sharedSnap.SnapshotID,
			})
			sharedOutcomes[idx] = sharedOutcome{res: res, err: err}
		}(i)
	}

	// Launch 8 goroutines scaling distinct workspaces concurrently.
	for i := 0; i < distinctWSWorkers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			tgt := targets[idx]
			<-start
			res, err := svc.ScaleDeployment(ctx, app.ScaleInput{
				WorkspaceID:    tgt.ws,
				URN:            tgt.urn,
				Namespace:      tgt.ns,
				Name:           "worker",
				TargetReplicas: tgt.targetReplicas,
				IdempotencyKey: tgt.idemKey,
				TargetVersion:  tgt.dep.VersionTag(),
				PreSnapshotID:  tgt.snap.SnapshotID,
			})
			wsOutcomes[idx] = wsOutcome{res: res, err: err}
		}(i)
	}

	close(start)
	wg.Wait()

	// Assert strictly 1 non-replayed mutation and 7 clean idempotent replays on shared target.
	nonReplayed, replayed := 0, 0
	for i, out := range sharedOutcomes {
		if out.err != nil {
			t.Fatalf("shared worker %d unexpected error: %v", i, out.err)
		}
		if out.res.Deployment.WorkspaceID != sharedWS || out.res.Deployment.Replicas != 7 {
			t.Fatalf("shared worker %d inconsistent result: %+v", i, out.res.Deployment)
		}
		if out.res.Replayed {
			replayed++
		} else {
			nonReplayed++
		}
	}
	if nonReplayed != 1 || replayed != sharedKeyWorkers-1 {
		t.Fatalf("expected 1 non-replayed mutation and %d replays, got nonReplayed=%d replayed=%d",
			sharedKeyWorkers-1, nonReplayed, replayed)
	}

	finalShared, err := svc.GetDeployment(ctx, sharedWS, sharedURN)
	if err != nil {
		t.Fatalf("get final shared deployment: %v", err)
	}
	if finalShared.Replicas != 7 || finalShared.AvailableReplicas != 7 {
		t.Fatalf("shared deployment final replicas mismatch: got %d/%d, want 7/7",
			finalShared.Replicas, finalShared.AvailableReplicas)
	}
	if finalShared.Version != sharedDep.Version+1 || finalShared.Revision != sharedDep.Revision+1 {
		t.Fatalf("shared deployment version/revision mismatch: got v%d/r%d, want v%d/r%d",
			finalShared.Version, finalShared.Revision, sharedDep.Version+1, sharedDep.Revision+1)
	}

	// Assert 100% workspace isolation for the 8 distinct workspace workers.
	for i, out := range wsOutcomes {
		tgt := targets[i]
		if out.err != nil {
			t.Fatalf("workspace worker %s failed: %v", tgt.ws, out.err)
		}
		if out.res.Replayed {
			t.Fatalf("workspace worker %s unexpectedly marked replayed", tgt.ws)
		}
		if out.res.Deployment.WorkspaceID != tgt.ws || out.res.Deployment.Replicas != tgt.targetReplicas {
			t.Fatalf("workspace worker %s result mismatch: %+v", tgt.ws, out.res.Deployment)
		}

		items, err := svc.ListDeployments(ctx, tgt.ws)
		if err != nil {
			t.Fatalf("list deployments for %s: %v", tgt.ws, err)
		}
		if len(items) != 1 {
			t.Fatalf("workspace %s isolation breach: expected 1 deployment, got %d", tgt.ws, len(items))
		}
		got := items[0]
		if got.WorkspaceID != tgt.ws || got.URN != tgt.urn || got.Replicas != tgt.targetReplicas || got.Version != tgt.dep.Version+1 {
			t.Fatalf("workspace %s final state mismatch: got %+v (want replicas=%d version=%d)",
				tgt.ws, got, tgt.targetReplicas, tgt.dep.Version+1)
		}
	}

	sharedItems, err := svc.ListDeployments(ctx, sharedWS)
	if err != nil {
		t.Fatalf("list shared workspace deployments: %v", err)
	}
	if len(sharedItems) != 1 || sharedItems[0].URN != sharedURN {
		t.Fatalf("shared workspace isolation breach: %+v", sharedItems)
	}
}
