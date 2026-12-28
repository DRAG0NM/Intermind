package plugin_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/plugin"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/plugin/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/gin-gonic/gin"
)

type stubPluginHealthChecker struct {
	status domain.HealthStatus
	msg    string
}

func (s stubPluginHealthChecker) Check(_ context.Context, _ domain.PluginRegistration) (domain.HealthStatus, string) {
	return s.status, s.msg
}

const sampleL1ManifestJSON = `{
	"apiVersion":"intermind.local/v1",
	"id":"echo-wasm",
	"name":"Echo WASM",
	"version":"1.0.0",
	"tier":"l1_wasm",
	"capabilities":[{"name":"echo.run","risk_level":"read"}],
	"runtime":{
		"wasm_artifact":"oci://registry.intermind.local/plugins/echo:1.0.0",
		"wit_interface":"intermind:echo/runner@0.1.0",
		"engine":"wasmtime",
		"sandbox":{"allow_filesystem":false,"allow_network":false,"allow_env":false}
	}
}`

func TestPluginModuleRoutesCapabilitiesAndBuilders(t *testing.T) {
	gin.SetMode(gin.TestMode)
	secret := []byte("plugin-module-secret-32-bytes!!!")
	ws := contracts.WorkspaceID("ws_plugin_mod")

	reg := kernel.NewCapabilityRegistry(kernel.NewRoleWorkspaceAuthorizer())
	mod := plugin.New(nil, reg).
		WithHTTPHealthChecker(time.Second).
		WithHealthChecker(stubPluginHealthChecker{status: domain.HealthHealthy, msg: "stub ok"})
	if mod == nil {
		t.Fatal("expected non-nil plugin module")
	}

	if err := mod.RegisterCapabilities(); err != nil {
		t.Fatalf("RegisterCapabilities failed: %v", err)
	}
	for _, capName := range []string{
		plugin.ListRegistrationsCapability,
		plugin.HealthcheckCapability,
		plugin.ValidateManifestCapability,
	} {
		if _, ok := reg.Get(capName); !ok {
			t.Fatalf("expected capability %q to be registered", capName)
		}
	}

	router := gin.New()
	router.Use(kernel.WorkspaceActorMiddleware(secret, true))
	mod.RegisterRoutes(router)

	tok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: ws,
		ActorID:     "ops-admin",
		Roles:       []string{"operator"},
		Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	doReq := func(method, path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		router.ServeHTTP(w, req)
		return w
	}

	// Register plugin.
	w := doReq(http.MethodPost, "/api/v1/plugins", sampleL1ManifestJSON)
	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201 on POST /api/v1/plugins, got %d: %s", w.Code, w.Body.String())
	}

	// List plugins.
	w = doReq(http.MethodGet, "/api/v1/plugins?tier=l1_wasm", "")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET /api/v1/plugins, got %d: %s", w.Code, w.Body.String())
	}
	var listResp struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if listResp.Count != 1 {
		t.Fatalf("expected 1 plugin, got %d", listResp.Count)
	}

	// Get plugin.
	w = doReq(http.MethodGet, "/api/v1/plugins/echo-wasm", "")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET /api/v1/plugins/echo-wasm, got %d: %s", w.Code, w.Body.String())
	}

	// Healthcheck uses stubbed HealthChecker.
	w = doReq(http.MethodPost, "/api/v1/plugins/echo-wasm/healthcheck", "")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on healthcheck, got %d: %s", w.Code, w.Body.String())
	}
	var hcResp struct {
		HealthStatus  string `json:"health_status"`
		LastHealthMsg string `json:"last_health_msg"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &hcResp); err != nil {
		t.Fatal(err)
	}
	if hcResp.HealthStatus != string(domain.HealthHealthy) || hcResp.LastHealthMsg != "stub ok" {
		t.Fatalf("unexpected healthcheck response: %+v", hcResp)
	}

	// Invoke capabilities.
	actor := contracts.ActorContext{WorkspaceID: ws, ActorID: "ops-admin", Roles: []string{"viewer"}}
	res, err := reg.Invoke(context.Background(), actor, kernel.InvokeRequest{
		WorkspaceID:   ws,
		Capability:    plugin.ListRegistrationsCapability,
		ArgumentsJSON: `{"tier":"l1_wasm"}`,
	})
	if err != nil || res.Status != "ok" {
		t.Fatalf("plugin.list_registrations invoke failed: res=%+v err=%v", res, err)
	}

	res, err = reg.Invoke(context.Background(), actor, kernel.InvokeRequest{
		WorkspaceID:   ws,
		Capability:    plugin.HealthcheckCapability,
		ArgumentsJSON: `{"plugin_id":"echo-wasm"}`,
	})
	if err != nil || res.Status != "ok" {
		t.Fatalf("plugin.healthcheck invoke failed: res=%+v err=%v", res, err)
	}

	res, err = reg.Invoke(context.Background(), actor, kernel.InvokeRequest{
		WorkspaceID:   ws,
		Capability:    plugin.ValidateManifestCapability,
		ArgumentsJSON: sampleL1ManifestJSON,
	})
	if err != nil || res.Status != "ok" {
		t.Fatalf("plugin.validate_manifest invoke failed: res=%+v err=%v", res, err)
	}

	// Delete plugin.
	w = doReq(http.MethodDelete, "/api/v1/plugins/echo-wasm", "")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE /api/v1/plugins/echo-wasm, got %d: %s", w.Code, w.Body.String())
	}
	w = doReq(http.MethodGet, "/api/v1/plugins/echo-wasm", "")
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d: %s", w.Code, w.Body.String())
	}
}
