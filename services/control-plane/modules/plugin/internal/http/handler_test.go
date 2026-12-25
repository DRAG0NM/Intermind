package http_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/plugin/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/plugin/internal/domain"
	pluginhttp "github.com/DRAG0NM/Intermind/services/control-plane/modules/plugin/internal/http"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/gin-gonic/gin"
)

type stubHealthChecker struct {
	status domain.HealthStatus
	msg    string
}

func (s stubHealthChecker) Check(_ context.Context, _ domain.PluginRegistration) (domain.HealthStatus, string) {
	return s.status, s.msg
}

func setupPluginRouter(t *testing.T) (*gin.Engine, []byte) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	secret := []byte("plugin-http-test-auth-secret-32b")
	svc := app.NewService(nil, stubHealthChecker{status: domain.HealthHealthy, msg: "ok"})
	h := pluginhttp.NewHandler(svc)
	r := gin.New()
	r.Use(kernel.WorkspaceActorMiddleware(secret, true))
	r.POST("/api/v1/plugins", h.RegisterPlugin)
	r.GET("/api/v1/plugins", h.ListPlugins)
	r.GET("/api/v1/plugins/:plugin_id", h.GetPlugin)
	r.DELETE("/api/v1/plugins/:plugin_id", h.DeletePlugin)
	r.POST("/api/v1/plugins/:plugin_id/healthcheck", h.CheckHealth)
	return r, secret
}

func mintPluginToken(t *testing.T, secret []byte, ws string) string {
	t.Helper()
	tok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: contracts.WorkspaceID(ws),
		ActorID:     "plugin-tester",
		Roles:       []string{"operator"},
		Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("MintSignedToken failed: %v", err)
	}
	return tok
}

func doPluginJSON(r *gin.Engine, tok, method, path, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	if tok != "" {
		req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
	}
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	return w
}

func l1ManifestJSON(id string, allowNet bool) string {
	rt, _ := json.Marshal(domain.L1Runtime{
		WASMArtifact: "oci://registry.local/plugins/" + id + ":1.0.0",
		WITInterface: "intermind:plugin/probe@1.0.0",
		Engine:       "wasmtime",
		Sandbox: domain.L1Sandbox{
			AllowNetwork: allowNet,
		},
	})
	raw, _ := json.Marshal(domain.PluginManifest{
		APIVersion:   domain.ExpectedAPIVersion,
		ID:           id,
		Name:         "L1 " + id,
		Version:      "1.0.0",
		Tier:         domain.TierL1WASM,
		Capabilities: []domain.CapabilityDecl{{Name: "probe.check", RiskLevel: "read"}},
		Runtime:      rt,
	})
	return string(raw)
}

func l2ManifestJSON(id, spiffe string) string {
	rt, _ := json.Marshal(domain.L2Runtime{
		Endpoint:   "https://plugin.example.com/mcp",
		Transport:  "streamable_http_mtls",
		HealthPath: "/healthz",
		Auth: domain.L2Auth{
			SPIFFEID:          spiffe,
			BiscuitOperations: []string{"read"},
		},
	})
	raw, _ := json.Marshal(domain.PluginManifest{
		APIVersion:   domain.ExpectedAPIVersion,
		ID:           id,
		Name:         "L2 " + id,
		Version:      "1.0.0",
		Tier:         domain.TierL2OCIMCP,
		Capabilities: []domain.CapabilityDecl{{Name: "finops.summary", RiskLevel: "read"}},
		Runtime:      rt,
	})
	return string(raw)
}

func TestPluginHandlerRegisterListGetHealthDelete(t *testing.T) {
	r, secret := setupPluginRouter(t)
	tok := mintPluginToken(t, secret, "ws_plug_01")

	// Register L1 WASM -> 201.
	w := doPluginJSON(r, tok, http.MethodPost, "/api/v1/plugins", l1ManifestJSON("l1-probe", false))
	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201 register L1, got %d: %s", w.Code, w.Body.String())
	}

	// Register L2 OCI MCP -> 201.
	w = doPluginJSON(r, tok, http.MethodPost, "/api/v1/plugins", l2ManifestJSON("l2-finops", "spiffe://intermind.local/plugins/l2-finops"))
	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201 register L2, got %d: %s", w.Code, w.Body.String())
	}

	// List all -> 2, filter by tier=l1_wasm -> 1.
	w = doPluginJSON(r, tok, http.MethodGet, "/api/v1/plugins", "")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 list plugins, got %d: %s", w.Code, w.Body.String())
	}
	var listAll struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listAll); err != nil || listAll.Count != 2 {
		t.Fatalf("expected count=2, got count=%d err=%v", listAll.Count, err)
	}
	w = doPluginJSON(r, tok, http.MethodGet, "/api/v1/plugins?tier=l1_wasm", "")
	var listL1 struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listL1); err != nil || listL1.Count != 1 {
		t.Fatalf("expected tier=l1_wasm count=1, got count=%d err=%v", listL1.Count, err)
	}

	// GetPlugin -> 200.
	if w := doPluginJSON(r, tok, http.MethodGet, "/api/v1/plugins/l1-probe", ""); w.Code != http.StatusOK {
		t.Fatalf("expected 200 get plugin, got %d: %s", w.Code, w.Body.String())
	}

	// CheckHealth -> 200 healthy.
	w = doPluginJSON(r, tok, http.MethodPost, "/api/v1/plugins/l2-finops/healthcheck", "")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 healthcheck, got %d: %s", w.Code, w.Body.String())
	}
	var hc struct {
		HealthStatus string `json:"health_status"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &hc); err != nil || hc.HealthStatus != "healthy" {
		t.Fatalf("expected health_status=healthy, got %+v err=%v", hc, err)
	}

	// DeletePlugin -> 200, subsequent Get -> 404.
	if w := doPluginJSON(r, tok, http.MethodDelete, "/api/v1/plugins/l1-probe", ""); w.Code != http.StatusOK {
		t.Fatalf("expected 200 delete plugin, got %d: %s", w.Code, w.Body.String())
	}
	if w := doPluginJSON(r, tok, http.MethodGet, "/api/v1/plugins/l1-probe", ""); w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d: %s", w.Code, w.Body.String())
	}
}

func TestPluginHandlerErrorsAndWorkspaceIsolation(t *testing.T) {
	r, secret := setupPluginRouter(t)
	tokA := mintPluginToken(t, secret, "ws_plug_a")
	tokB := mintPluginToken(t, secret, "ws_plug_b")

	// Invalid JSON -> 400.
	if w := doPluginJSON(r, tokA, http.MethodPost, "/api/v1/plugins", `{bad`); w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid JSON, got %d: %s", w.Code, w.Body.String())
	}

	// Invalid manifest -> 400.
	if w := doPluginJSON(r, tokA, http.MethodPost, "/api/v1/plugins", `{"apiVersion":"wrong/v1","id":"bad"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid manifest, got %d: %s", w.Code, w.Body.String())
	}

	// Sandbox violation -> 403.
	if w := doPluginJSON(r, tokA, http.MethodPost, "/api/v1/plugins", l1ManifestJSON("l1-bad-net", true)); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 sandbox violation, got %d: %s", w.Code, w.Body.String())
	}

	// Scope violation (bad SPIFFE trust domain) -> 403.
	if w := doPluginJSON(r, tokA, http.MethodPost, "/api/v1/plugins", l2ManifestJSON("l2-bad-spiffe", "spiffe://evil.example/plugins/x")); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 scope violation, got %d: %s", w.Code, w.Body.String())
	}

	// Missing plugin -> 404.
	if w := doPluginJSON(r, tokA, http.MethodGet, "/api/v1/plugins/missing", ""); w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 get missing, got %d: %s", w.Code, w.Body.String())
	}
	if w := doPluginJSON(r, tokA, http.MethodDelete, "/api/v1/plugins/missing", ""); w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 delete missing, got %d: %s", w.Code, w.Body.String())
	}
	if w := doPluginJSON(r, tokA, http.MethodPost, "/api/v1/plugins/missing/healthcheck", ""); w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 healthcheck missing, got %d: %s", w.Code, w.Body.String())
	}

	// Workspace isolation.
	if w := doPluginJSON(r, tokA, http.MethodPost, "/api/v1/plugins", l1ManifestJSON("iso-plugin", false)); w.Code != http.StatusCreated {
		t.Fatalf("setup register failed: %d %s", w.Code, w.Body.String())
	}
	if w := doPluginJSON(r, tokB, http.MethodGet, "/api/v1/plugins/iso-plugin", ""); w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-workspace get, got %d: %s", w.Code, w.Body.String())
	}
	if w := doPluginJSON(r, tokB, http.MethodPost, "/api/v1/plugins/iso-plugin/healthcheck", ""); w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-workspace healthcheck, got %d: %s", w.Code, w.Body.String())
	}
	if w := doPluginJSON(r, tokB, http.MethodDelete, "/api/v1/plugins/iso-plugin", ""); w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-workspace delete, got %d: %s", w.Code, w.Body.String())
	}
}
