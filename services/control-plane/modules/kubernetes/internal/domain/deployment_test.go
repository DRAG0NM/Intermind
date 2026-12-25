package domain_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/kubernetes/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func TestNewDeploymentCollectionBounds(t *testing.T) {
	ws := contracts.WorkspaceID("ws_k8s_dom")
	now := time.Now().UTC()

	// Labels: exact MaxDeploymentLabels allowed, +1 rejected.
	labels := make(map[string]string, domain.MaxDeploymentLabels+1)
	for i := 0; i < domain.MaxDeploymentLabels; i++ {
		labels[fmt.Sprintf("k-%d", i)] = "v"
	}
	if _, err := domain.NewDeployment("d1", ws, "urn:k8s:prod/ns/dep/a", "c", "ns", "a", "img:1", 1, 1, 1, domain.StatusHealthy, labels, nil, nil, 1, now); err != nil {
		t.Fatalf("expected exactly MaxDeploymentLabels (%d) to succeed, got %v", domain.MaxDeploymentLabels, err)
	}
	labels["overflow"] = "v"
	if _, err := domain.NewDeployment("d1", ws, "urn:k8s:prod/ns/dep/a", "c", "ns", "a", "img:1", 1, 1, 1, domain.StatusHealthy, labels, nil, nil, 1, now); err == nil {
		t.Fatalf("expected %d labels to be rejected", len(labels))
	}

	// Pods: exact MaxPodsPerDeployment allowed, +1 rejected.
	pods := make([]domain.PodSummary, domain.MaxPodsPerDeployment+1)
	for i := range pods {
		pods[i] = domain.PodSummary{Name: fmt.Sprintf("pod-%d", i), Phase: "Running", Ready: true}
	}
	if _, err := domain.NewDeployment("d2", ws, "urn:k8s:prod/ns/dep/b", "c", "ns", "b", "img:1", 1, 1, 1, domain.StatusHealthy, nil, nil, pods[:domain.MaxPodsPerDeployment], 1, now); err != nil {
		t.Fatalf("expected exactly MaxPodsPerDeployment (%d) to succeed, got %v", domain.MaxPodsPerDeployment, err)
	}
	if _, err := domain.NewDeployment("d2", ws, "urn:k8s:prod/ns/dep/b", "c", "ns", "b", "img:1", 1, 1, 1, domain.StatusHealthy, nil, nil, pods, 1, now); err == nil {
		t.Fatalf("expected %d pods to be rejected", len(pods))
	}

	// RolloutHistory: exact MaxRolloutHistory allowed, +1 rejected.
	hist := make([]domain.RolloutRevision, domain.MaxRolloutHistory+1)
	for i := range hist {
		hist[i] = domain.RolloutRevision{Revision: int64(i + 1), Image: "img:1", Replicas: 1, RecordedAt: now}
	}
	if _, err := domain.NewDeployment("d3", ws, "urn:k8s:prod/ns/dep/c", "c", "ns", "c", "img:1", 1, 1, int64(len(hist)), domain.StatusHealthy, nil, hist[:domain.MaxRolloutHistory], nil, 1, now); err != nil {
		t.Fatalf("expected exactly MaxRolloutHistory (%d) to succeed, got %v", domain.MaxRolloutHistory, err)
	}
	if _, err := domain.NewDeployment("d3", ws, "urn:k8s:prod/ns/dep/c", "c", "ns", "c", "img:1", 1, 1, int64(len(hist)), domain.StatusHealthy, nil, hist, nil, 1, now); err == nil {
		t.Fatalf("expected %d rollout history entries to be rejected", len(hist))
	}
}

func TestAppendRolloutRevisionTrimsOldest(t *testing.T) {
	now := time.Now().UTC()
	var hist []domain.RolloutRevision
	total := domain.MaxRolloutHistory + 10
	for i := 1; i <= total; i++ {
		hist = domain.AppendRolloutRevision(hist, domain.RolloutRevision{
			Revision:   int64(i),
			Image:      fmt.Sprintf("img:%d", i),
			Replicas:   int32(i % 5),
			RecordedAt: now,
		})
		if len(hist) > domain.MaxRolloutHistory {
			t.Fatalf("after append %d, len(hist)=%d exceeded MaxRolloutHistory=%d", i, len(hist), domain.MaxRolloutHistory)
		}
	}
	if len(hist) != domain.MaxRolloutHistory {
		t.Fatalf("expected len(hist)=%d, got %d", domain.MaxRolloutHistory, len(hist))
	}
	wantFirst := int64(total - domain.MaxRolloutHistory + 1)
	if hist[0].Revision != wantFirst {
		t.Fatalf("expected oldest retained revision %d, got %d", wantFirst, hist[0].Revision)
	}
	if hist[len(hist)-1].Revision != int64(total) {
		t.Fatalf("expected newest retained revision %d, got %d", total, hist[len(hist)-1].Revision)
	}
}
