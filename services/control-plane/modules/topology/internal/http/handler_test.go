package http_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology/internal/app"
	topohttp "github.com/DRAG0NM/Intermind/services/control-plane/modules/topology/internal/http"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/gin-gonic/gin"
)

func setupTopologyRouter(t *testing.T, withFailover bool) (*gin.Engine, []byte) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	secret := []byte("topology-http-test-secret-32byte")
	svc := app.NewService(nil, nil)
	h := topohttp.NewHandler(svc)
	if withFailover {
		h.WithFailoverService(app.NewFailoverService(nil, svc, nil))
	}
	r := gin.New()
	r.Use(kernel.WorkspaceActorMiddleware(secret, true))
	r.POST("/api/v1/topology/nodes", h.UpsertNode)
	r.POST("/api/v1/topology/edges", h.UpsertEdge)
	r.GET("/api/v1/topology/neighbors", h.GetNeighbors)
	r.GET("/api/v1/topology/clusters", h.ListClusters)
	r.POST("/api/v1/topology/blast-radius", h.FederatedBlastRadius)
	r.GET("/api/v1/topology/region-leases", h.ListRegionLeases)
	r.POST("/api/v1/topology/region-leases", h.AcquireRegionLease)
	r.POST("/api/v1/topology/region-failover", h.TriggerRegionFailover)
	return r, secret
}

func mintTopoToken(t *testing.T, secret []byte, ws string) string {
	t.Helper()
	tok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: contracts.WorkspaceID(ws),
		ActorID:     "topo-admin",
		Roles:       []string{"admin"},
		Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("MintSignedToken failed: %v", err)
	}
	return tok
}

func TestTopologyHandlerGraphBlastRadiusAndErrors(t *testing.T) {
	r, secret := setupTopologyRouter(t, false)
	tokA := mintTopoToken(t, secret, "ws_topo_a")
	tokB := mintTopoToken(t, secret, "ws_topo_b")

	// Invalid JSON -> 400 on node, edge, blast-radius.
	for _, path := range []string{"/api/v1/topology/nodes", "/api/v1/topology/edges", "/api/v1/topology/blast-radius"} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(`{invalid`))
		req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokA)
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 invalid JSON on %s, got %d: %s", path, w.Code, w.Body.String())
		}
	}

	// Upsert two nodes in distinct clusters/regions.
	for _, body := range []string{
		`{"urn":"urn:intermind:svc:api","entity_kind":"service","name":"api","cluster_id":"c-east","region":"us-east-1"}`,
		`{"urn":"urn:intermind:db:orders","entity_kind":"database","name":"orders","cluster_id":"c-west","region":"us-west-2"}`,
	} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/topology/nodes", bytes.NewBufferString(body))
		req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokA)
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200 upsert node, got %d: %s", w.Code, w.Body.String())
		}
	}

	// Cross-workspace edge rejected with 400.
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/topology/edges", bytes.NewBufferString(`{
		"source_workspace_id": "ws_topo_b",
		"source_urn": "urn:intermind:svc:api",
		"relation_type": "reads_from",
		"target_urn": "urn:intermind:db:orders"
	}`))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokA)
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 cross-workspace edge, got %d: %s", w.Code, w.Body.String())
	}

	// Valid same-workspace edge.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/topology/edges", bytes.NewBufferString(`{
		"source_urn": "urn:intermind:svc:api",
		"relation_type": "reads_from",
		"target_urn": "urn:intermind:db:orders"
	}`))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokA)
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 upsert edge, got %d: %s", w.Code, w.Body.String())
	}

	// Neighbors query.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/topology/neighbors?urn=urn:intermind:svc:api&hops=2", nil)
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokA)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 get neighbors, got %d: %s", w.Code, w.Body.String())
	}
	var nbr struct {
		Nodes []map[string]any `json:"nodes"`
		Edges []map[string]any `json:"edges"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &nbr); err != nil {
		t.Fatal(err)
	}
	if len(nbr.Nodes) != 2 || len(nbr.Edges) != 1 {
		t.Fatalf("expected 2 nodes and 1 edge, got nodes=%d edges=%d", len(nbr.Nodes), len(nbr.Edges))
	}

	// List clusters.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/topology/clusters", nil)
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokA)
	r.ServeHTTP(w, req)
	var clusters struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &clusters); err != nil || clusters.Count != 2 {
		t.Fatalf("expected 2 clusters, got %d err=%v", clusters.Count, err)
	}

	// Federated blast radius.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/topology/blast-radius", bytes.NewBufferString(`{"seed_urn":"urn:intermind:svc:api","max_hops":2}`))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokA)
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 blast radius, got %d: %s", w.Code, w.Body.String())
	}
	var br struct {
		CrossClusterHops []map[string]any `json:"cross_cluster_hops"`
		ImpactedEntities []map[string]any `json:"impacted_entities"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &br); err != nil {
		t.Fatal(err)
	}
	if len(br.CrossClusterHops) != 1 || len(br.ImpactedEntities) != 2 {
		t.Fatalf("unexpected blast radius response: %+v", br)
	}

	// Workspace isolation: wsB sees no clusters.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/topology/clusters", nil)
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokB)
	r.ServeHTTP(w, req)
	var clustersB struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &clustersB); err != nil || clustersB.Count != 0 {
		t.Fatalf("expected 0 clusters for wsB, got %d err=%v", clustersB.Count, err)
	}

	// Failover endpoints return 503 when failover service is not wired.
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, "/api/v1/topology/region-leases", ""},
		{http.MethodPost, "/api/v1/topology/region-leases", `{}`},
		{http.MethodPost, "/api/v1/topology/region-failover", `{}`},
	} {
		w = httptest.NewRecorder()
		req = httptest.NewRequest(tc.method, tc.path, bytes.NewBufferString(tc.body))
		req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokA)
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 on %s %s without failover svc, got %d: %s", tc.method, tc.path, w.Code, w.Body.String())
		}
	}
}

func TestTopologyHandlerRegionLeaseAndFailover(t *testing.T) {
	r, secret := setupTopologyRouter(t, true)
	tokA := mintTopoToken(t, secret, "ws_topo_fo")
	tokB := mintTopoToken(t, secret, "ws_topo_fo_other")

	// Invalid JSON -> 400.
	for _, path := range []string{"/api/v1/topology/region-leases", "/api/v1/topology/region-failover"} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(`{bad`))
		req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokA)
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 invalid JSON on %s, got %d: %s", path, w.Code, w.Body.String())
		}
	}

	// Acquire lease in us-east-1.
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/topology/region-leases", bytes.NewBufferString(`{
		"region": "us-east-1",
		"leader_instance_id": "cp-east-1",
		"ttl_seconds": 60
	}`))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokA)
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 acquire lease, got %d: %s", w.Code, w.Body.String())
	}
	var acquired struct {
		LeaseToken            string `json:"lease_token"`
		LeaseTokenFingerprint string `json:"lease_token_fingerprint"`
		Epoch                 int64  `json:"epoch"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &acquired); err != nil {
		t.Fatal(err)
	}
	if acquired.LeaseToken == "" || acquired.LeaseTokenFingerprint == "" || acquired.Epoch != 1 {
		t.Fatalf("unexpected acquired lease: %+v", acquired)
	}

	// Competing leader gets 409 LEASE_HELD_BY_OTHER.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/topology/region-leases", bytes.NewBufferString(`{
		"region": "us-east-1",
		"leader_instance_id": "cp-east-2",
		"ttl_seconds": 60
	}`))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokA)
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 LEASE_HELD_BY_OTHER, got %d: %s", w.Code, w.Body.String())
	}

	// ListRegionLeases redacts raw lease_token.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/topology/region-leases", nil)
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokA)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 list leases, got %d: %s", w.Code, w.Body.String())
	}
	var listResp struct {
		Count  int              `json:"count"`
		Leases []map[string]any `json:"leases"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if listResp.Count != 1 {
		t.Fatalf("expected 1 lease, got %d", listResp.Count)
	}
	if _, leaked := listResp.Leases[0]["lease_token"]; leaked {
		t.Fatal("raw lease_token leaked in ListRegionLeases response")
	}

	// Workspace isolation on leases.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/topology/region-leases", nil)
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokB)
	r.ServeHTTP(w, req)
	var listB struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listB); err != nil || listB.Count != 0 {
		t.Fatalf("expected 0 leases in wsB, got %d err=%v", listB.Count, err)
	}

	// Dry-run failover succeeds without mutating or leaking target lease_token.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/topology/region-failover", bytes.NewBufferString(`{
		"source_region": "us-east-1",
		"target_region": "us-west-2",
		"target_instance_id": "cp-west-1",
		"reason": "drill",
		"dry_run": true
	}`))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokA)
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 dry-run failover, got %d: %s", w.Code, w.Body.String())
	}
	var dryResp struct {
		DryRun      bool           `json:"dry_run"`
		TargetLease map[string]any `json:"target_lease"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &dryResp); err != nil {
		t.Fatal(err)
	}
	if !dryResp.DryRun {
		t.Fatal("expected dry_run=true")
	}
	if _, leaked := dryResp.TargetLease["lease_token"]; leaked {
		t.Fatal("raw lease_token leaked in dry-run target_lease")
	}

	// Live failover with matching expected_epoch but without lease_token or force_fence -> 403.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/topology/region-failover", bytes.NewBufferString(`{
		"source_region": "us-east-1",
		"target_region": "us-west-2",
		"target_instance_id": "cp-west-1",
		"reason": "missing-auth",
		"expected_epoch": 1
	}`))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokA)
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 FAILOVER_AUTH_REQUIRED, got %d: %s", w.Code, w.Body.String())
	}

	// Live failover with wrong expected_epoch -> 409.
	wrongEpochBody, _ := json.Marshal(map[string]any{
		"source_region":      "us-east-1",
		"target_region":      "us-west-2",
		"target_instance_id": "cp-west-1",
		"reason":             "bad-epoch",
		"lease_token":        acquired.LeaseToken,
		"expected_epoch":     99,
	})
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/topology/region-failover", bytes.NewReader(wrongEpochBody))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokA)
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 FAILOVER_EPOCH_MISMATCH, got %d: %s", w.Code, w.Body.String())
	}

	// Live failover with valid lease_token and idempotency_key -> 200.
	liveBody, _ := json.Marshal(map[string]any{
		"source_region":      "us-east-1",
		"target_region":      "us-west-2",
		"target_instance_id": "cp-west-1",
		"reason":             "planned-switchover",
		"lease_token":        acquired.LeaseToken,
		"expected_epoch":     1,
		"idempotency_key":    "idem-fo-001",
	})
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/topology/region-failover", bytes.NewReader(liveBody))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokA)
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 live failover, got %d: %s", w.Code, w.Body.String())
	}
	var liveResp struct {
		Replayed      bool  `json:"replayed"`
		PreviousEpoch int64 `json:"previous_epoch"`
		NewEpoch      int64 `json:"new_epoch"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &liveResp); err != nil {
		t.Fatal(err)
	}
	if liveResp.Replayed || liveResp.NewEpoch <= liveResp.PreviousEpoch {
		t.Fatalf("unexpected live failover response: %+v", liveResp)
	}

	// Replay with same idempotency_key -> 200 replayed=true.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/topology/region-failover", bytes.NewReader(liveBody))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokA)
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 idempotent replay, got %d: %s", w.Code, w.Body.String())
	}
	var replayResp struct {
		Replayed bool `json:"replayed"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &replayResp); err != nil || !replayResp.Replayed {
		t.Fatalf("expected replayed=true, got %+v err=%v", replayResp, err)
	}

	// Reusing idempotency_key with different params -> 409 conflict.
	conflictBody, _ := json.Marshal(map[string]any{
		"source_region":      "us-east-1",
		"target_region":      "eu-central-1",
		"target_instance_id": "cp-eu-1",
		"reason":             "conflicting-target",
		"lease_token":        acquired.LeaseToken,
		"expected_epoch":     1,
		"idempotency_key":    "idem-fo-001",
	})
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/topology/region-failover", bytes.NewReader(conflictBody))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokA)
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 FAILOVER_IDEMPOTENCY_CONFLICT, got %d: %s", w.Code, w.Body.String())
	}
}
