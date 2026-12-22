package topology_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology"
	"github.com/gin-gonic/gin"
)

func TestFederatedTopologyHTTPRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	secret := []byte("topology-test-auth-secret-32byte")
	reg := kernel.NewCapabilityRegistry(kernel.NewRoleWorkspaceAuthorizer())
	mod := topology.New(nil, kernel.NewInMemoryEventPublisher(), reg)

	router := gin.New()
	router.Use(kernel.WorkspaceActorMiddleware(secret, true))
	mod.RegisterRoutes(router)

	tok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: "ws_topo_fed_01",
		ActorID:     "alice",
		Roles:       []string{"operator"},
		Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}

	doJSON := func(method, path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(w, req)
		return w
	}

	// Seed 3 clusters: prod-us-east, prod-eu-west, prod-ap-sg.
	seedNodes := []string{
		`{"urn":"urn:k8s:prod-us-east/svc/gw","entity_kind":"service","name":"gw","cluster_id":"prod-us-east","region":"us-east-1"}`,
		`{"urn":"urn:k8s:prod-eu-west/svc/api","entity_kind":"service","name":"api","cluster_id":"prod-eu-west","region":"eu-west-1"}`,
		`{"urn":"urn:k8s:prod-ap-sg/db/orders","entity_kind":"database","name":"orders","cluster_id":"prod-ap-sg","region":"ap-southeast-1"}`,
	}
	for _, body := range seedNodes {
		if w := doJSON(http.MethodPost, "/api/v1/topology/nodes", body); w.Code != http.StatusOK {
			t.Fatalf("upsert node failed: %d %s", w.Code, w.Body.String())
		}
	}

	seedEdges := []string{
		`{"source_urn":"urn:k8s:prod-us-east/svc/gw","relation_type":"calls","target_urn":"urn:k8s:prod-eu-west/svc/api"}`,
		`{"source_urn":"urn:k8s:prod-eu-west/svc/api","relation_type":"reads","target_urn":"urn:k8s:prod-ap-sg/db/orders"}`,
	}
	for _, body := range seedEdges {
		if w := doJSON(http.MethodPost, "/api/v1/topology/edges", body); w.Code != http.StatusOK {
			t.Fatalf("upsert edge failed: %d %s", w.Code, w.Body.String())
		}
	}

	// GET /api/v1/topology/clusters
	w := doJSON(http.MethodGet, "/api/v1/topology/clusters", "")
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/topology/clusters failed: %d %s", w.Code, w.Body.String())
	}
	var clustersResp struct {
		Count    int `json:"count"`
		Clusters []struct {
			ClusterID string `json:"cluster_id"`
			Region    string `json:"region"`
			NodeCount int    `json:"node_count"`
		} `json:"clusters"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &clustersResp); err != nil {
		t.Fatal(err)
	}
	if clustersResp.Count != 3 || len(clustersResp.Clusters) != 3 {
		t.Fatalf("expected 3 clusters, got %+v", clustersResp)
	}
	if clustersResp.Clusters[0].ClusterID != "prod-ap-sg" ||
		clustersResp.Clusters[1].ClusterID != "prod-eu-west" ||
		clustersResp.Clusters[2].ClusterID != "prod-us-east" {
		t.Fatalf("unexpected cluster ordering: %+v", clustersResp.Clusters)
	}

	// POST /api/v1/topology/federated/blast-radius
	w = doJSON(http.MethodPost, "/api/v1/topology/federated/blast-radius", `{"seed_urn":"urn:k8s:prod-us-east/svc/gw","max_hops":2}`)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/topology/federated/blast-radius failed: %d %s", w.Code, w.Body.String())
	}
	var brResp struct {
		SeedURN          string   `json:"seed_urn"`
		AffectedClusters []string `json:"affected_clusters"`
		CrossClusterHops []struct {
			SourceCluster string `json:"source_cluster"`
			TargetCluster string `json:"target_cluster"`
			RelationType  string `json:"relation_type"`
		} `json:"cross_cluster_hops"`
		ImpactedEntities []struct {
			URN       string `json:"urn"`
			ClusterID string `json:"cluster_id"`
			Region    string `json:"region"`
		} `json:"impacted_entities"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &brResp); err != nil {
		t.Fatal(err)
	}
	if brResp.SeedURN != "urn:k8s:prod-us-east/svc/gw" {
		t.Fatalf("unexpected seed_urn: %q", brResp.SeedURN)
	}
	if len(brResp.AffectedClusters) != 3 {
		t.Fatalf("expected 3 affected clusters, got %+v", brResp.AffectedClusters)
	}
	if len(brResp.CrossClusterHops) != 2 {
		t.Fatalf("expected 2 cross-cluster hops, got %+v", brResp.CrossClusterHops)
	}
	if len(brResp.ImpactedEntities) != 3 {
		t.Fatalf("expected 3 impacted entities, got %+v", brResp.ImpactedEntities)
	}

	// WithPGPool(nil) is a safe no-op leaving in-memory repository active.
	if mod.WithPGPool(nil) != mod {
		t.Fatal("expected WithPGPool to return receiver")
	}
}
