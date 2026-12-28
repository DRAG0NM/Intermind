package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/asset"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/compliance"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/console"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/database"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/gateway"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/health"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/iam"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/kubernetes"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/pki"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/plugin"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/telemetry"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology"
	"github.com/gin-gonic/gin"
)

func buildFullTestRouter(t *testing.T, secret []byte) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)

	pub := kernel.NewInMemoryEventPublisher()
	reg := kernel.NewCapabilityRegistry(kernel.NewRoleWorkspaceAuthorizer())
	compMod, err := compliance.New(nil, reg)
	if err != nil {
		t.Fatalf("init compliance module: %v", err)
	}
	pkiMod, err := pki.New("intermind.local", reg)
	if err != nil {
		t.Fatalf("init pki module: %v", err)
	}

	modules := []sliceModule{
		health.New(nil, reg),
		iam.New(nil, reg),
		pkiMod,
		asset.New(nil, reg),
		gateway.New(nil, reg, pkiMod.RootPool(), pkiMod.TrustDomain()),
		topology.New(nil, pub, reg),
		telemetry.New(nil, pub, reg),
		compMod,
		kubernetes.New(nil, reg),
		database.New(nil, reg),
		nginx.New(nil, reg),
		console.New(nil, reg),
		plugin.New(nil, reg),
	}
	router, err := buildRouter(secret, nil, modules)
	if err != nil {
		t.Fatalf("buildRouter failed: %v", err)
	}
	return router
}

func TestPublicReadinessSecurityMatrix(t *testing.T) {
	secret := []byte("public-readiness-secret-32-bytes")
	router := buildFullTestRouter(t, secret)

	mint := func(role string) string {
		tok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
			WorkspaceID: "ws_pubready_01",
			ActorID:     "actor-" + role,
			Roles:       []string{role},
			Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
		})
		if err != nil {
			t.Fatalf("mint %s token: %v", role, err)
		}
		return tok
	}
	viewerTok := mint("viewer")
	operatorTok := mint("operator")
	adminTok := mint("admin")

	call := func(tok, method, path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		if tok != "" {
			req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		router.ServeHTTP(w, req)
		return w
	}

	// 1. Unauthenticated requests to every protected /api/v1/* domain route MUST return 401.
	t.Run("unauthenticated_denied_401", func(t *testing.T) {
		protectedRoutes := []struct {
			domain string
			method string
			path   string
		}{
			{"health", http.MethodGet, "/healthz"},
			{"capabilities", http.MethodGet, "/api/v1/capabilities"},
			{"topology", http.MethodGet, "/api/v1/topology/clusters"},
			{"topology", http.MethodPost, "/api/v1/topology/regions/failover"},
			{"assets", http.MethodGet, "/api/v1/assets/hosts"},
			{"kubernetes", http.MethodGet, "/api/v1/k8s/deployments"},
			{"kubernetes", http.MethodPost, "/api/v1/k8s/deployments/scale"},
			{"databases", http.MethodGet, "/api/v1/databases/instances"},
			{"nginx", http.MethodGet, "/api/v1/nginx/upstreams"},
			{"nginx", http.MethodPost, "/api/v1/nginx/config/reload"},
			{"consoles", http.MethodGet, "/api/v1/console/sessions"},
			{"plugins", http.MethodGet, "/api/v1/plugins"},
			{"compliance", http.MethodGet, "/api/v1/compliance/audit-logs"},
			{"compliance", http.MethodGet, "/api/v1/compliance/audit/verify"},
			{"iam", http.MethodGet, "/api/v1/iam/roles"},
			{"iam", http.MethodGet, "/api/v1/workspaces"},
			{"pki", http.MethodGet, "/api/v1/pki/ca.pem"},
			{"pki", http.MethodPost, "/api/v1/pki/svids/revoke"},
			{"telemetry", http.MethodGet, "/api/v1/telemetry/alerts"},
			{"gateway", http.MethodGet, "/api/v1/gateway/tunnels"},
		}
		for _, tc := range protectedRoutes {
			w := call("", tc.method, tc.path, "")
			if w.Code != http.StatusUnauthorized {
				t.Errorf("[%s] expected 401 for unauthenticated %s %s, got %d: %s",
					tc.domain, tc.method, tc.path, w.Code, w.Body.String())
			}
			if w.Header().Get(kernel.HeaderRequestID) == "" {
				t.Errorf("[%s] missing X-Request-ID on 401 for %s %s", tc.domain, tc.method, tc.path)
			}
		}

		// Expired token must also be rejected with 401.
		expiredTok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
			WorkspaceID: "ws_pubready_01",
			ActorID:     "actor-expired",
			Roles:       []string{"admin"},
			Exp:         time.Now().UTC().Add(-1 * time.Minute).Unix(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if w := call(expiredTok, http.MethodGet, "/api/v1/topology/clusters", ""); w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for expired token, got %d: %s", w.Code, w.Body.String())
		}
	})

	// 2. Viewer token MUST be denied (403) on operator/admin mutations across domains.
	t.Run("viewer_denied_403_on_mutations", func(t *testing.T) {
		cases := []struct {
			method string
			path   string
			body   string
		}{
			{http.MethodPost, "/api/v1/k8s/deployments/scale", `{"urn":"urn:k8s:prod/ns/dep/web","target_replicas":2}`},
			{http.MethodPost, "/api/v1/nginx/config/reload", `{"urn":"urn:nginx:prod/api","idempotency_key":"k1","target_version":"v1","dry_run":true}`},
			{http.MethodPost, "/api/v1/topology/regions/failover", `{"source_region":"us-east-1","target_region":"eu-west-1","dry_run":true}`},
			{http.MethodPost, "/api/v1/workspaces", `{"slug":"ws-denied","name":"Denied"}`},
			{http.MethodPost, "/api/v1/topology/regions/leases/acquire", `{"region":"us-east-1","leader_instance_id":"cp-1","ttl_seconds":30}`},
			{http.MethodPost, "/api/v1/assets/hosts", `{"urn":"urn:host:prod/node/h1","hostname":"h1","address":"10.0.0.1","credential_ref":"vault://kv/prod/ssh"}`},
			{http.MethodPost, "/api/v1/databases/instances", `{"urn":"urn:db:prod/pg/main","name":"main","engine":"postgres","host":"10.0.0.2","port":5432,"credential_ref":"vault://kv/prod/db"}`},
			{http.MethodPost, "/api/v1/console/sessions", `{"target_urn":"urn:host:prod/node/h1","kind":"ssh_readonly"}`},
			{http.MethodPost, "/api/v1/plugins", `{"plugin_id":"p1","name":"plugin-1","endpoint":"https://example.com"}`},
			{http.MethodPost, "/api/v1/compliance/legal-holds", `{"reason":"audit","scope":"all"}`},
			{http.MethodPost, "/api/v1/telemetry/alerts", `{"title":"high cpu","severity":"warning"}`},
			{http.MethodPost, "/api/v1/pki/svids", `{"agent_id":"agent-1"}`},
			{http.MethodPost, "/api/v1/pki/svids/revoke", `{"serial":"12345"}`},
			{http.MethodPost, "/api/v1/gateway/tunnels/tun-1/revoke", `{}`},
		}
		for _, tc := range cases {
			w := call(viewerTok, tc.method, tc.path, tc.body)
			if w.Code != http.StatusForbidden {
				t.Errorf("expected 403 for viewer %s %s, got %d: %s", tc.method, tc.path, w.Code, w.Body.String())
			}
		}
	})

	// 3. Operator token MUST be denied (403) on admin-only high-privilege mutations.
	t.Run("operator_denied_403_on_admin_routes", func(t *testing.T) {
		adminOnly := []struct {
			path string
			body string
		}{
			{"/api/v1/topology/regions/failover", `{"source_region":"us-east-1","target_region":"eu-west-1","dry_run":true}`},
			{"/api/v1/topology/regions/leases/acquire", `{"region":"us-east-1","leader_instance_id":"cp-1","ttl_seconds":30}`},
			{"/api/v1/workspaces", `{"slug":"ws-op-denied","name":"Denied"}`},
			{"/api/v1/pki/svids", `{"agent_id":"agent-1"}`},
			{"/api/v1/pki/svids/revoke", `{"serial":"12345"}`},
		}
		for _, tc := range adminOnly {
			w := call(operatorTok, http.MethodPost, tc.path, tc.body)
			if w.Code != http.StatusForbidden {
				t.Errorf("expected 403 for operator POST %s, got %d: %s", tc.path, w.Code, w.Body.String())
			}
		}
	})

	// 4. /livez returns 200 with version 1.35.0 and /metrics returns valid Prometheus 0.0.4 exposition.
	t.Run("livez_version_and_metrics_exposition", func(t *testing.T) {
		w := call("", http.MethodGet, "/livez", "")
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200 on /livez, got %d: %s", w.Code, w.Body.String())
		}
		var livez struct {
			Status  string `json:"status"`
			Service string `json:"service"`
			Version string `json:"version"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &livez); err != nil {
			t.Fatalf("decode /livez JSON: %v", err)
		}
		if livez.Status != "ok" || livez.Service != "intermind-control-plane" || livez.Version != "1.35.0" {
			t.Fatalf("unexpected /livez payload: %+v", livez)
		}

		mw := call("", http.MethodGet, "/metrics", "")
		if mw.Code != http.StatusOK {
			t.Fatalf("expected 200 on /metrics, got %d: %s", mw.Code, mw.Body.String())
		}
		ct := mw.Header().Get("Content-Type")
		if !strings.Contains(ct, "text/plain; version=0.0.4") {
			t.Fatalf("expected Prometheus 0.0.4 Content-Type, got %q", ct)
		}
		body := mw.Body.String()
		for _, token := range []string{"# HELP ", "# TYPE ", `intermind_cp_http_requests_total{`, `route="/livez",status="200"`} {
			if !strings.Contains(body, token) {
				t.Fatalf("expected %q in /metrics exposition, got:\n%s", token, body)
			}
		}
	})

	// 5. Malformed JSON bodies never leak raw Go stack traces, panics, or database DSNs.
	t.Run("malformed_json_no_internal_leaks", func(t *testing.T) {
		endpoints := []string{
			"/api/v1/assets/hosts",
			"/api/v1/k8s/deployments/scale",
			"/api/v1/databases/instances",
			"/api/v1/nginx/config/reload",
			"/api/v1/topology/regions/failover",
			"/api/v1/topology/regions/leases/acquire",
			"/api/v1/console/sessions",
			"/api/v1/plugins",
			"/api/v1/compliance/legal-holds",
			"/api/v1/telemetry/alerts",
			"/api/v1/workspaces",
			"/api/v1/pki/svids",
			"/api/v1/pki/svids/revoke",
		}
		malformedPayloads := []string{
			`{not-valid-json`,
			`{"unexpected": [1, 2,`,
			`[]`,
		}
		leakMarkers := []string{
			"goroutine ",
			"runtime/debug",
			"panic:",
			".go:",
			"postgres://",
			"postgresql://",
			"password=",
			"sslmode=",
		}
		for _, path := range endpoints {
			for _, payload := range malformedPayloads {
				w := call(adminTok, http.MethodPost, path, payload)
				if w.Code != http.StatusBadRequest && w.Code != http.StatusUnprocessableEntity {
					t.Errorf("expected 400/422 for malformed JSON on %s (%q), got %d: %s",
						path, payload, w.Code, w.Body.String())
				}
				lower := strings.ToLower(w.Body.String())
				for _, marker := range leakMarkers {
					if strings.Contains(lower, strings.ToLower(marker)) {
						t.Errorf("internal detail %q leaked on %s: %s", marker, path, w.Body.String())
					}
				}
			}
		}
	})
}
