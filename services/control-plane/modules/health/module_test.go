package health_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/intermind-ai/intermind/v2/services/control-plane/kernel"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/health"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

func TestHealthModuleEndpointsAndCapability(t *testing.T) {
	gin.SetMode(gin.TestMode)
	reg := kernel.NewCapabilityRegistry(nil)
	mod := health.New(nil, reg)
	if err := mod.RegisterCapabilities(); err != nil {
		t.Fatalf("RegisterCapabilities failed: %v", err)
	}

	router := gin.New()
	router.Use(kernel.WorkspaceActorMiddleware(false))
	mod.RegisterRoutes(router)

	// GET /healthz
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set(kernel.HeaderWorkspaceID, "01944b5e-1111-7000-8000-000000000001")
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /healthz, got %d: %s", rec.Code, rec.Body.String())
	}

	// GET /api/v1/capabilities
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/capabilities", nil)
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /api/v1/capabilities, got %d: %s", rec.Code, rec.Body.String())
	}
	var payload struct {
		Count        int                            `json:"count"`
		Capabilities []contracts.CapabilityManifest `json:"capabilities"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal capabilities failed: %v", err)
	}
	if payload.Count != 1 || payload.Capabilities[0].Capability != health.SystemPingCapability {
		t.Fatalf("unexpected capabilities payload: %+v", payload)
	}

	// Invoke system.ping via MCP Hub.
	resp, err := reg.Invoke(context.Background(), contracts.ActorContext{WorkspaceID: "ws_prod_01"}, kernel.InvokeRequest{
		WorkspaceID: "ws_prod_01",
		Capability:  health.SystemPingCapability,
	})
	if err != nil || resp.Status != "ok" {
		t.Fatalf("system.ping invoke failed: resp=%+v err=%v", resp, err)
	}
}
