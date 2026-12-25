package kubernetes_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/kubernetes"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/kubernetes/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/gin-gonic/gin"
)

type spyClusterDriver struct {
	scaleCalls    int
	rollbackCalls int
	lastNS        string
	lastName      string
}

func (d *spyClusterDriver) ScaleDeployment(_ context.Context, namespace, name string, _ int32) error {
	d.scaleCalls++
	d.lastNS = namespace
	d.lastName = name
	return nil
}

func (d *spyClusterDriver) RollbackDeployment(_ context.Context, namespace, name string, _ app.RollbackTargetSpec) error {
	d.rollbackCalls++
	d.lastNS = namespace
	d.lastName = name
	return nil
}

func TestOperatorGets403ForUnauthorizedNamespaceAnd200ForAuthorizedNamespace(t *testing.T) {
	gin.SetMode(gin.TestMode)
	secret := []byte("k8s-http-auth-test-secret-32byte")
	ws := contracts.WorkspaceID("9f8e7d6c-1111-2222-3333-444444444444")

	reg := kernel.NewCapabilityRegistry(kernel.NewRoleWorkspaceAuthorizer())
	mod := kubernetes.New(nil, reg)

	router := gin.New()
	router.Use(
		kernel.WorkspaceActorMiddleware(secret, true),
		kernel.HTTPRBACMiddleware(),
	)
	mod.RegisterRoutes(router)

	operatorTok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: ws,
		ActorID:     "op-alice",
		Roles:       []string{"operator"},
		Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}

	call := func(method, path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Header.Set(kernel.HeaderAuthorization, "Bearer "+operatorTok)
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(w, req)
		return w
	}

	// 0. Even in default simulator mode (no live driver), kube-system and victim-prod MUST be rejected with HTTP 403 (H3-02).
	w := call(http.MethodPost, "/api/v1/k8s/deployments", `{
		"urn":"urn:k8s:prod/kube-system/deployment/coredns",
		"cluster":"shared-prod",
		"namespace":"kube-system",
		"name":"coredns",
		"image":"registry.local/coredns:v1",
		"replicas":2,
		"available_replicas":2,
		"status":"healthy"
	}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for kube-system in default simulator mode, got %d: %s", w.Code, w.Body.String())
	}

	// Pre-seed victim-prod/payments with explicit legacy simulator opt-out BEFORE live driver is enabled
	// to verify scale is still blocked when live driver turns on.
	mod.WithAllowAnyNamespaceInSimulator(true)
	w = call(http.MethodPost, "/api/v1/k8s/deployments", `{
		"urn":"urn:k8s:prod/victim-prod/deployment/payments",
		"cluster":"shared-prod",
		"namespace":"victim-prod",
		"name":"payments",
		"image":"registry.local/payments:v1",
		"replicas":3,
		"available_replicas":3,
		"status":"healthy"
	}`)
	if w.Code != http.StatusOK {
		t.Fatalf("expected simulator pre-seed with explicit opt-out to succeed, got %d: %s", w.Code, w.Body.String())
	}
	var seeded struct {
		VersionTag string `json:"version_tag"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &seeded); err != nil {
		t.Fatal(err)
	}
	w = call(http.MethodPost, "/api/v1/k8s/deployments/snapshot", `{"urn":"urn:k8s:prod/victim-prod/deployment/payments"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("snapshot victim-prod failed: %d %s", w.Code, w.Body.String())
	}
	var victimSnap struct {
		SnapshotID string `json:"snapshot_id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &victimSnap); err != nil {
		t.Fatal(err)
	}

	// Enable live driver and bind ONLY "tenant-payments" (in addition to full UUID default "ws-9f8e7d6c-1111-2222-3333-444444444444").
	drv := &spyClusterDriver{}
	mod.AllowWorkspaceNamespace(ws, "tenant-payments").WithClusterDriver(drv)

	// 1. Authenticated operator trying to register victim-prod/payments MUST get HTTP 403!
	w = call(http.MethodPost, "/api/v1/k8s/deployments", `{
		"urn":"urn:k8s:prod/victim-prod/deployment/payments-2",
		"cluster":"shared-prod",
		"namespace":"victim-prod",
		"name":"payments",
		"image":"registry.local/payments:v2",
		"replicas":1,
		"available_replicas":1,
		"status":"healthy"
	}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 trying to register victim-prod/payments, got %d: %s", w.Code, w.Body.String())
	}

	// 2. Authenticated operator trying to scale pre-existing victim-prod/payments MUST get HTTP 403 with 0 driver calls!
	scaleVictimBody, _ := json.Marshal(map[string]any{
		"urn":             "urn:k8s:prod/victim-prod/deployment/payments",
		"target_replicas": 0,
		"idempotency_key": "attack-scale-victim",
		"target_version":  seeded.VersionTag,
		"pre_snapshot_id": victimSnap.SnapshotID,
	})
	w = call(http.MethodPost, "/api/v1/k8s/deployments/scale", string(scaleVictimBody))
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 trying to scale victim-prod/payments, got %d: %s", w.Code, w.Body.String())
	}
	if drv.scaleCalls != 0 {
		t.Fatalf("expected 0 driver calls for unauthorized victim-prod scale, got %d", drv.scaleCalls)
	}

	// 3. Authenticated operator registering & scaling in authorized namespace ("tenant-payments") succeeds with HTTP 200!
	w = call(http.MethodPost, "/api/v1/k8s/deployments", `{
		"urn":"urn:k8s:prod/tenant-payments/deployment/payments",
		"cluster":"shared-prod",
		"namespace":"tenant-payments",
		"name":"payments",
		"image":"registry.local/payments:v1",
		"replicas":2,
		"available_replicas":2,
		"status":"healthy"
	}`)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 registering authorized tenant-payments/payments, got %d: %s", w.Code, w.Body.String())
	}
	var authDep struct {
		VersionTag string `json:"version_tag"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &authDep); err != nil {
		t.Fatal(err)
	}
	w = call(http.MethodPost, "/api/v1/k8s/deployments/snapshot", `{"urn":"urn:k8s:prod/tenant-payments/deployment/payments"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("snapshot authorized deployment failed: %d %s", w.Code, w.Body.String())
	}
	var authSnap struct {
		SnapshotID string `json:"snapshot_id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &authSnap); err != nil {
		t.Fatal(err)
	}
	scaleAuthBody, _ := json.Marshal(map[string]any{
		"urn":             "urn:k8s:prod/tenant-payments/deployment/payments",
		"target_replicas": 4,
		"idempotency_key": "ok-scale-authorized",
		"target_version":  authDep.VersionTag,
		"pre_snapshot_id": authSnap.SnapshotID,
	})
	w = call(http.MethodPost, "/api/v1/k8s/deployments/scale", string(scaleAuthBody))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 scaling authorized tenant-payments/payments, got %d: %s", w.Code, w.Body.String())
	}
	if drv.scaleCalls != 1 || drv.lastNS != "tenant-payments" || drv.lastName != "payments" {
		t.Fatalf("expected live driver called once for tenant-payments/payments, got %+v", drv)
	}
}
