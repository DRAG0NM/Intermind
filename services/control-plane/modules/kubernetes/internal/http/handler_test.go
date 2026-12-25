package http_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/kubernetes/internal/app"
	k8shttp "github.com/DRAG0NM/Intermind/services/control-plane/modules/kubernetes/internal/http"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/gin-gonic/gin"
)

func setupK8sRouter(t *testing.T) (*gin.Engine, *app.Service, []byte) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	secret := []byte("k8s-http-test-auth-secret-32byte")
	svc := app.NewService(nil)
	svc.AllowWorkspaceNamespace("ws_k8s_a", "checkout")
	svc.AllowWorkspaceNamespace("ws_k8s_b", "billing")
	h := k8shttp.NewHandler(svc)
	r := gin.New()
	r.Use(kernel.WorkspaceActorMiddleware(secret, true))
	r.GET("/api/v1/k8s/clusters", h.ListClusters)
	r.GET("/api/v1/k8s/deployments", h.ListDeployments)
	r.GET("/api/v1/k8s/deployments/lookup", h.GetDeployment)
	r.POST("/api/v1/k8s/deployments", h.UpsertDeployment)
	r.GET("/api/v1/k8s/deployments/rollout-history", h.GetRolloutHistory)
	r.POST("/api/v1/k8s/deployments/snapshot", h.CreateSnapshot)
	r.POST("/api/v1/k8s/deployments/scale", h.ScaleDeployment)
	r.POST("/api/v1/k8s/deployments/rollback", h.RollbackDeployment)
	r.GET("/api/v1/k8s/pods", h.ListPods)
	return r, svc, secret
}

func mintK8sToken(t *testing.T, secret []byte, ws string) string {
	t.Helper()
	tok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: contracts.WorkspaceID(ws),
		ActorID:     "k8s-tester",
		Roles:       []string{"operator"},
		Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("MintSignedToken failed: %v", err)
	}
	return tok
}

func doK8sJSON(r *gin.Engine, tok, method, path, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	if tok != "" {
		req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
	}
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	return w
}

func TestK8sHandlerInventoryScaleRollbackAndIdempotency(t *testing.T) {
	r, _, secret := setupK8sRouter(t)
	tokA := mintK8sToken(t, secret, "ws_k8s_a")

	// Unauthorized namespace -> 403.
	w := doK8sJSON(r, tokA, http.MethodPost, "/api/v1/k8s/deployments", `{
		"urn": "urn:k8s:prod/kube-system/deployment/coredns",
		"cluster": "prod-1",
		"namespace": "kube-system",
		"name": "coredns",
		"image": "registry.local/coredns:v1",
		"replicas": 2
	}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 unauthorized namespace, got %d: %s", w.Code, w.Body.String())
	}

	// Upsert deployment in authorized namespace.
	w = doK8sJSON(r, tokA, http.MethodPost, "/api/v1/k8s/deployments", `{
		"urn": "urn:k8s:prod/checkout/deployment/api",
		"cluster": "prod-1",
		"namespace": "checkout",
		"name": "api",
		"image": "registry.local/api:v1",
		"replicas": 2,
		"available_replicas": 2,
		"status": "healthy",
		"pods": [{"name":"api-1","phase":"Running","ready":true,"node_name":"n1","image":"registry.local/api:v1"}]
	}`)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 upsert deployment, got %d: %s", w.Code, w.Body.String())
	}
	var dep struct {
		URN        string `json:"urn"`
		Revision   int64  `json:"revision"`
		VersionTag string `json:"version_tag"`
		Replicas   int32  `json:"replicas"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &dep); err != nil {
		t.Fatal(err)
	}

	// ListClusters, ListDeployments, GetDeployment, ListPods, RolloutHistory.
	for _, path := range []string{
		"/api/v1/k8s/clusters",
		"/api/v1/k8s/deployments",
		"/api/v1/k8s/deployments/lookup?urn=" + dep.URN,
		"/api/v1/k8s/deployments/rollout-history?urn=" + dep.URN,
		"/api/v1/k8s/pods?deployment_urn=" + dep.URN,
	} {
		if w := doK8sJSON(r, tokA, http.MethodGet, path, ""); w.Code != http.StatusOK {
			t.Fatalf("expected 200 GET %s, got %d: %s", path, w.Code, w.Body.String())
		}
	}

	// Missing idempotency_key on scale -> 400.
	if w := doK8sJSON(r, tokA, http.MethodPost, "/api/v1/k8s/deployments/scale", `{
		"urn": "urn:k8s:prod/checkout/deployment/api",
		"target_replicas": 5,
		"dry_run": true
	}`); w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 missing idempotency_key, got %d: %s", w.Code, w.Body.String())
	}

	// Dry-run scale -> 200 without mutating replicas.
	dryScalePayload, _ := json.Marshal(map[string]any{
		"urn":             dep.URN,
		"target_replicas": 5,
		"idempotency_key": "k-dry-1",
		"target_version":  dep.VersionTag,
		"dry_run":         true,
	})
	w = doK8sJSON(r, tokA, http.MethodPost, "/api/v1/k8s/deployments/scale", string(dryScalePayload))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 dry-run scale, got %d: %s", w.Code, w.Body.String())
	}
	var dryResp struct {
		Status string `json:"status"`
		DryRun bool   `json:"dry_run"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &dryResp); err != nil || !dryResp.DryRun || dryResp.Status != "dry_run_ok" {
		t.Fatalf("unexpected dry-run scale response: %+v err=%v", dryResp, err)
	}

	// Create snapshot.
	w = doK8sJSON(r, tokA, http.MethodPost, "/api/v1/k8s/deployments/snapshot", `{"urn":"urn:k8s:prod/checkout/deployment/api"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 snapshot, got %d: %s", w.Code, w.Body.String())
	}
	var snap struct {
		SnapshotID string `json:"snapshot_id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &snap); err != nil || snap.SnapshotID == "" {
		t.Fatalf("unexpected snapshot: %+v err=%v", snap, err)
	}

	// Invalid snapshot -> 400.
	scaleBadSnap, _ := json.Marshal(map[string]any{
		"urn":             dep.URN,
		"target_replicas": 4,
		"idempotency_key": "k-bad-snap",
		"target_version":  dep.VersionTag,
		"pre_snapshot_id": "snap-missing",
	})
	if w := doK8sJSON(r, tokA, http.MethodPost, "/api/v1/k8s/deployments/scale", string(scaleBadSnap)); w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid snapshot, got %d: %s", w.Code, w.Body.String())
	}

	// Version conflict -> 409.
	scaleBadVer, _ := json.Marshal(map[string]any{
		"urn":             dep.URN,
		"target_replicas": 4,
		"idempotency_key": "k-bad-ver",
		"target_version":  "v999",
		"pre_snapshot_id": snap.SnapshotID,
	})
	if w := doK8sJSON(r, tokA, http.MethodPost, "/api/v1/k8s/deployments/scale", string(scaleBadVer)); w.Code != http.StatusConflict {
		t.Fatalf("expected 409 version conflict, got %d: %s", w.Code, w.Body.String())
	}

	// Target mismatch -> 403.
	scaleMismatch, _ := json.Marshal(map[string]any{
		"urn":             dep.URN,
		"namespace":       "other-ns",
		"target_replicas": 4,
		"idempotency_key": "k-mismatch",
		"target_version":  dep.VersionTag,
		"pre_snapshot_id": snap.SnapshotID,
	})
	if w := doK8sJSON(r, tokA, http.MethodPost, "/api/v1/k8s/deployments/scale", string(scaleMismatch)); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 target mismatch, got %d: %s", w.Code, w.Body.String())
	}

	// Valid scale -> 200.
	scaleOK, _ := json.Marshal(map[string]any{
		"urn":             dep.URN,
		"target_replicas": 4,
		"idempotency_key": "k-scale-1",
		"target_version":  dep.VersionTag,
		"pre_snapshot_id": snap.SnapshotID,
	})
	w = doK8sJSON(r, tokA, http.MethodPost, "/api/v1/k8s/deployments/scale", string(scaleOK))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 valid scale, got %d: %s", w.Code, w.Body.String())
	}
	var scaleResp struct {
		Replayed   bool `json:"replayed"`
		Deployment struct {
			Replicas   int32  `json:"replicas"`
			VersionTag string `json:"version_tag"`
		} `json:"deployment"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &scaleResp); err != nil {
		t.Fatal(err)
	}
	if scaleResp.Replayed || scaleResp.Deployment.Replicas != 4 {
		t.Fatalf("unexpected scale response: %+v", scaleResp)
	}

	// Idempotency replay -> 200 replayed=true.
	w = doK8sJSON(r, tokA, http.MethodPost, "/api/v1/k8s/deployments/scale", string(scaleOK))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 idempotent replay, got %d: %s", w.Code, w.Body.String())
	}
	var replayResp struct {
		Replayed bool `json:"replayed"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &replayResp); err != nil || !replayResp.Replayed {
		t.Fatalf("expected replayed=true, got %+v err=%v", replayResp, err)
	}

	// Idempotency conflict -> 409.
	scaleConflict, _ := json.Marshal(map[string]any{
		"urn":             dep.URN,
		"target_replicas": 7,
		"idempotency_key": "k-scale-1",
		"target_version":  dep.VersionTag,
		"pre_snapshot_id": snap.SnapshotID,
	})
	if w := doK8sJSON(r, tokA, http.MethodPost, "/api/v1/k8s/deployments/scale", string(scaleConflict)); w.Code != http.StatusConflict {
		t.Fatalf("expected 409 idempotency conflict, got %d: %s", w.Code, w.Body.String())
	}

	// Rollback: missing revision -> 404, valid rollback -> 200.
	w = doK8sJSON(r, tokA, http.MethodPost, "/api/v1/k8s/deployments/snapshot", `{"urn":"urn:k8s:prod/checkout/deployment/api"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 snapshot before rollback, got %d: %s", w.Code, w.Body.String())
	}
	var snap2 struct {
		SnapshotID string `json:"snapshot_id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &snap2); err != nil {
		t.Fatal(err)
	}
	rbMissing, _ := json.Marshal(map[string]any{
		"urn":             dep.URN,
		"target_revision": 999,
		"idempotency_key": "k-rb-missing",
		"target_version":  scaleResp.Deployment.VersionTag,
		"pre_snapshot_id": snap2.SnapshotID,
	})
	if w := doK8sJSON(r, tokA, http.MethodPost, "/api/v1/k8s/deployments/rollback", string(rbMissing)); w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 missing rollback revision, got %d: %s", w.Code, w.Body.String())
	}
	rbOK, _ := json.Marshal(map[string]any{
		"urn":             dep.URN,
		"target_revision": dep.Revision,
		"idempotency_key": "k-rb-1",
		"target_version":  scaleResp.Deployment.VersionTag,
		"pre_snapshot_id": snap2.SnapshotID,
	})
	if w := doK8sJSON(r, tokA, http.MethodPost, "/api/v1/k8s/deployments/rollback", string(rbOK)); w.Code != http.StatusOK {
		t.Fatalf("expected 200 valid rollback, got %d: %s", w.Code, w.Body.String())
	}
}

func TestK8sHandlerErrorsAndWorkspaceIsolation(t *testing.T) {
	r, _, secret := setupK8sRouter(t)
	tokA := mintK8sToken(t, secret, "ws_k8s_a")
	tokB := mintK8sToken(t, secret, "ws_k8s_b")

	// Invalid JSON -> 400 across POST endpoints.
	for _, path := range []string{
		"/api/v1/k8s/deployments",
		"/api/v1/k8s/deployments/snapshot",
		"/api/v1/k8s/deployments/scale",
		"/api/v1/k8s/deployments/rollback",
	} {
		if w := doK8sJSON(r, tokA, http.MethodPost, path, `{bad`); w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 invalid JSON for %s, got %d: %s", path, w.Code, w.Body.String())
		}
	}

	// Register deployment in wsA, verify wsB cannot access it.
	if w := doK8sJSON(r, tokA, http.MethodPost, "/api/v1/k8s/deployments", `{
		"urn": "urn:k8s:prod/checkout/deployment/iso",
		"cluster": "prod-1",
		"namespace": "checkout",
		"name": "iso",
		"image": "registry.local/iso:v1",
		"replicas": 1
	}`); w.Code != http.StatusOK {
		t.Fatalf("setup upsert failed: %d %s", w.Code, w.Body.String())
	}

	for _, path := range []string{
		"/api/v1/k8s/deployments/lookup?urn=urn:k8s:prod/checkout/deployment/iso",
		"/api/v1/k8s/deployments/rollout-history?urn=urn:k8s:prod/checkout/deployment/iso",
		"/api/v1/k8s/pods?deployment_urn=urn:k8s:prod/checkout/deployment/iso",
	} {
		if w := doK8sJSON(r, tokB, http.MethodGet, path, ""); w.Code != http.StatusNotFound {
			t.Fatalf("expected 404 cross-workspace GET %s, got %d: %s", path, w.Code, w.Body.String())
		}
	}
	if w := doK8sJSON(r, tokB, http.MethodPost, "/api/v1/k8s/deployments/snapshot", `{"urn":"urn:k8s:prod/checkout/deployment/iso"}`); w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-workspace snapshot, got %d: %s", w.Code, w.Body.String())
	}
}
