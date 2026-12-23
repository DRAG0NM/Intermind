package topology_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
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
		MaxHops          int      `json:"max_hops"`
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
	if brResp.SeedURN != "urn:k8s:prod-us-east/svc/gw" || brResp.MaxHops != 2 {
		t.Fatalf("unexpected seed_urn/max_hops: %+v", brResp)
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

	// Huge hops=1000000000 is clamped to <= 8 (M2-13).
	w = doJSON(http.MethodGet, "/api/v1/topology/neighbors?urn=urn:k8s:prod-us-east/svc/gw&hops=1000000000", "")
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/topology/neighbors failed: %d %s", w.Code, w.Body.String())
	}
	var neighResp struct {
		Hops int `json:"hops"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &neighResp); err != nil {
		t.Fatal(err)
	}
	if neighResp.Hops > 8 {
		t.Fatalf("expected hops clamped to <= 8, got %d", neighResp.Hops)
	}

	// WithPGPool(nil) is a safe no-op leaving in-memory repository active.
	if mod.WithPGPool(nil) != mod {
		t.Fatal("expected WithPGPool to return receiver")
	}
}

func TestRegionFailoverHTTPRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	secret := []byte("topology-test-auth-secret-32byte")
	reg := kernel.NewCapabilityRegistry(kernel.NewRoleWorkspaceAuthorizer())
	mod := topology.New(nil, kernel.NewInMemoryEventPublisher(), reg)

	router := gin.New()
	router.Use(kernel.WorkspaceActorMiddleware(secret, true))
	mod.RegisterRoutes(router)

	mint := func(ws string, roles ...string) string {
		tok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
			WorkspaceID: contracts.WorkspaceID(ws),
			ActorID:     "ops-lead",
			Roles:       roles,
			Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
		})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	tokAdminA := mint("ws_failover_a", "admin")
	tokOpA := mint("ws_failover_a", "operator")
	tokViewerA := mint("ws_failover_a", "viewer")
	tokAdminB := mint("ws_failover_b", "admin")

	doJSON := func(tok, method, path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(w, req)
		return w
	}

	// Seed topology entities in us-east-1 and eu-west-1 for workspace A.
	for _, body := range []string{
		`{"urn":"urn:k8s:prod-us-east/svc/edge","entity_kind":"service","name":"edge","cluster_id":"prod-us-east","region":"us-east-1"}`,
		`{"urn":"urn:k8s:prod-us-east/db/ledger","entity_kind":"database","name":"ledger","cluster_id":"prod-us-east","region":"us-east-1"}`,
		`{"urn":"urn:k8s:prod-eu-west/svc/edge","entity_kind":"service","name":"edge-eu","cluster_id":"prod-eu-west","region":"eu-west-1"}`,
	} {
		if w := doJSON(tokAdminA, http.MethodPost, "/api/v1/topology/nodes", body); w.Code != http.StatusOK {
			t.Fatalf("seed node failed: %d %s", w.Code, w.Body.String())
		}
	}

	// 0. RBAC: viewer and operator get 403 on admin-only lease acquire & failover.
	for _, tok := range []string{tokViewerA, tokOpA} {
		if w := doJSON(tok, http.MethodPost, "/api/v1/topology/regions/leases/acquire", `{"region":"us-east-1","leader_instance_id":"cp-us-1","ttl_seconds":45}`); w.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for non-admin lease acquire, got %d %s", w.Code, w.Body.String())
		}
		if w := doJSON(tok, http.MethodPost, "/api/v1/topology/regions/failover", `{"sourceRegion":"us-east-1","targetRegion":"eu-west-1","targetInstanceId":"cp-eu-1","dryRun":true}`); w.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for non-admin failover, got %d %s", w.Code, w.Body.String())
		}
	}

	// 1. Acquire lease on us-east-1 -> 200 OK, epoch 1, server-generated token (ignores client token!).
	w := doJSON(tokAdminA, http.MethodPost, "/api/v1/topology/regions/leases/acquire", `{"region":"us-east-1","leader_instance_id":"cp-us-1","ttl_seconds":45,"lease_token":"client-fixed-token"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("acquire lease failed: %d %s", w.Code, w.Body.String())
	}
	var acqResp struct {
		Region                string `json:"region"`
		LeaderInstanceID      string `json:"leader_instance_id"`
		LeaseToken            string `json:"lease_token"`
		LeaseTokenFingerprint string `json:"lease_token_fingerprint"`
		Epoch                 int64  `json:"epoch"`
		HealthState           string `json:"health_state"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &acqResp); err != nil {
		t.Fatal(err)
	}
	if acqResp.Epoch != 1 || acqResp.HealthState != "active" || acqResp.LeaseToken == "" || acqResp.LeaseToken == "client-fixed-token" || len(acqResp.LeaseTokenFingerprint) != 12 {
		t.Fatalf("unexpected acquire response: %+v", acqResp)
	}

	// 2. Competing instance gets 409 Conflict.
	w = doJSON(tokAdminA, http.MethodPost, "/api/v1/topology/regions/leases/acquire", `{"region":"us-east-1","leader_instance_id":"cp-us-2","ttl_seconds":45}`)
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for competing leader, got %d %s", w.Code, w.Body.String())
	}

	// 3. Invalid negative TTL gets 400 Bad Request.
	w = doJSON(tokAdminA, http.MethodPost, "/api/v1/topology/regions/leases/acquire", `{"region":"us-east-1","leader_instance_id":"cp-us-1","ttl_seconds":-10}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative ttl, got %d %s", w.Code, w.Body.String())
	}

	// 4. GET /api/v1/topology/regions/leases is workspace-scoped AND NEVER exposes raw lease_token!
	w = doJSON(tokViewerA, http.MethodGet, "/api/v1/topology/regions/leases", "")
	if w.Code != http.StatusOK {
		t.Fatalf("list leases wsA failed: %d %s", w.Code, w.Body.String())
	}
	if bytes.Contains(w.Body.Bytes(), []byte(acqResp.LeaseToken)) {
		t.Fatalf("SECURITY VIOLATION: GET /regions/leases leaked raw lease_token: %s", w.Body.String())
	}
	var listResp struct {
		Count  int              `json:"count"`
		Leases []map[string]any `json:"leases"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if listResp.Count != 1 {
		t.Fatalf("expected 1 lease in wsA, got %d", listResp.Count)
	}
	if _, hasRaw := listResp.Leases[0]["lease_token"]; hasRaw {
		t.Fatalf("GET /regions/leases must omit lease_token field, got %+v", listResp.Leases[0])
	}
	if fp, _ := listResp.Leases[0]["lease_token_fingerprint"].(string); fp != acqResp.LeaseTokenFingerprint {
		t.Fatalf("expected lease_token_fingerprint=%q, got %q", acqResp.LeaseTokenFingerprint, fp)
	}

	w = doJSON(tokAdminB, http.MethodGet, "/api/v1/topology/regions/leases", "")
	if w.Code != http.StatusOK {
		t.Fatalf("list leases wsB failed: %d %s", w.Code, w.Body.String())
	}
	listResp.Count = -1
	if err := json.Unmarshal(w.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if listResp.Count != 0 {
		t.Fatalf("expected 0 leases in wsB, got %d", listResp.Count)
	}

	// 5. Dry-run failover (camelCase) returns both impacted_services URNs and reroute_targets without mutating leases.
	w = doJSON(tokAdminA, http.MethodPost, "/api/v1/topology/regions/failover", `{"sourceRegion":"us-east-1","targetRegion":"eu-west-1","targetInstanceId":"cp-eu-1","reason":"drill","dryRun":true}`)
	if w.Code != http.StatusOK {
		t.Fatalf("dryRun failover failed: %d %s", w.Code, w.Body.String())
	}
	var foResp struct {
		DryRun                bool     `json:"dry_run"`
		Replayed              bool     `json:"replayed"`
		DataPlaneSwitched     bool     `json:"data_plane_switched"`
		ControlPlaneLeaseOnly bool     `json:"control_plane_lease_only"`
		PreviousEpoch         int64    `json:"previous_epoch"`
		NewEpoch              int64    `json:"new_epoch"`
		ImpactedClusters      []string `json:"impacted_clusters"`
		ImpactedServices      []string `json:"impacted_services"`
		RerouteTargets        []struct {
			URN    string `json:"urn"`
			Action string `json:"action"`
		} `json:"reroute_targets"`
		ImpactedEntityCount int `json:"impacted_entity_count"`
		SourceLease         *struct {
			HealthState string `json:"health_state"`
		} `json:"source_lease"`
		TargetLease struct {
			Region        string `json:"region"`
			Epoch         int64  `json:"epoch"`
			HealthState   string `json:"health_state"`
			FailoverCount int64  `json:"failover_count"`
		} `json:"target_lease"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &foResp); err != nil {
		t.Fatal(err)
	}
	if !foResp.DryRun || foResp.NewEpoch != 2 || foResp.ImpactedEntityCount != 2 || len(foResp.ImpactedClusters) != 1 ||
		len(foResp.ImpactedServices) != 2 || len(foResp.RerouteTargets) != 2 ||
		foResp.DataPlaneSwitched || !foResp.ControlPlaneLeaseOnly {
		t.Fatalf("unexpected dryRun failover response: %+v", foResp)
	}

	// 6a. Live failover without expected_epoch -> 409 Conflict.
	w = doJSON(tokAdminA, http.MethodPost, "/api/v1/topology/regions/failover", `{"source_region":"us-east-1","target_region":"eu-west-1","target_instance_id":"cp-eu-1","reason":"outage","dry_run":false}`)
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 when expected_epoch missing, got %d %s", w.Code, w.Body.String())
	}

	// 6b. Live failover with expected_epoch but without lease_token or force_fence -> 403 Forbidden.
	w = doJSON(tokAdminA, http.MethodPost, "/api/v1/topology/regions/failover", `{"source_region":"us-east-1","target_region":"eu-west-1","target_instance_id":"cp-eu-1","expected_epoch":1,"dry_run":false}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when lease_token/force_fence missing, got %d %s", w.Code, w.Body.String())
	}

	// 6c. Live failover with camelCase expectedEpoch + leaseToken + idempotencyKey succeeds.
	liveBody := fmt.Sprintf(`{"sourceRegion":"us-east-1","targetRegion":"eu-west-1","targetInstanceId":"cp-eu-1","reason":"outage","dryRun":false,"expectedEpoch":1,"leaseToken":%q,"idempotencyKey":"fo-idem-1"}`, acqResp.LeaseToken)
	w = doJSON(tokAdminA, http.MethodPost, "/api/v1/topology/regions/failover", liveBody)
	if w.Code != http.StatusOK {
		t.Fatalf("live failover failed: %d %s", w.Code, w.Body.String())
	}
	foResp = struct {
		DryRun                bool     `json:"dry_run"`
		Replayed              bool     `json:"replayed"`
		DataPlaneSwitched     bool     `json:"data_plane_switched"`
		ControlPlaneLeaseOnly bool     `json:"control_plane_lease_only"`
		PreviousEpoch         int64    `json:"previous_epoch"`
		NewEpoch              int64    `json:"new_epoch"`
		ImpactedClusters      []string `json:"impacted_clusters"`
		ImpactedServices      []string `json:"impacted_services"`
		RerouteTargets        []struct {
			URN    string `json:"urn"`
			Action string `json:"action"`
		} `json:"reroute_targets"`
		ImpactedEntityCount int `json:"impacted_entity_count"`
		SourceLease         *struct {
			HealthState string `json:"health_state"`
		} `json:"source_lease"`
		TargetLease struct {
			Region        string `json:"region"`
			Epoch         int64  `json:"epoch"`
			HealthState   string `json:"health_state"`
			FailoverCount int64  `json:"failover_count"`
		} `json:"target_lease"`
	}{}
	if err := json.Unmarshal(w.Body.Bytes(), &foResp); err != nil {
		t.Fatal(err)
	}
	if foResp.DryRun || foResp.SourceLease == nil || foResp.SourceLease.HealthState != "fenced" ||
		foResp.TargetLease.Epoch != 2 || foResp.TargetLease.FailoverCount != 1 ||
		foResp.DataPlaneSwitched || !foResp.ControlPlaneLeaseOnly {
		t.Fatalf("unexpected live failover response: %+v", foResp)
	}

	// 6d. Replaying exact same idempotencyKey returns replayed=true without incrementing epoch.
	w = doJSON(tokAdminA, http.MethodPost, "/api/v1/topology/regions/failover", liveBody)
	if w.Code != http.StatusOK {
		t.Fatalf("idempotent failover replay failed: %d %s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &foResp); err != nil {
		t.Fatal(err)
	}
	if !foResp.Replayed || foResp.NewEpoch != 2 {
		t.Fatalf("expected replayed=true with epoch=2, got %+v", foResp)
	}

	// 7. Listing leases now shows both eu-west-1 (active) and us-east-1 (fenced) with no raw tokens.
	w = doJSON(tokAdminA, http.MethodGet, "/api/v1/topology/regions/leases", "")
	if w.Code != http.StatusOK {
		t.Fatalf("list leases post-failover failed: %d %s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if listResp.Count != 2 {
		t.Fatalf("expected 2 leases post-failover, got %d", listResp.Count)
	}
}
