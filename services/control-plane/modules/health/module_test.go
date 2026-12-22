package health_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/health"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/gin-gonic/gin"
)

func TestHealthModuleEndpointsAndCapability(t *testing.T) {
	gin.SetMode(gin.TestMode)
	secret := []byte("test-control-plane-auth-secret-32b")
	reg := kernel.NewCapabilityRegistry(kernel.NewRoleWorkspaceAuthorizer())
	mod := health.New(nil, reg)
	if err := mod.RegisterCapabilities(); err != nil {
		t.Fatalf("RegisterCapabilities failed: %v", err)
	}

	router := gin.New()
	router.Use(kernel.WorkspaceActorMiddleware(secret, true))
	mod.RegisterRoutes(router)

	// Unauthenticated request with raw X-Workspace-ID MUST be rejected (401).
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set("X-Workspace-ID", "01944b5e-1111-7000-8000-000000000001")
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d: %s", rec.Code, rec.Body.String())
	}

	token, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: "01944b5e-1111-7000-8000-000000000001",
		ActorID:     "ops-bot",
		Roles:       []string{"viewer"},
		Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("MintSignedToken failed: %v", err)
	}

	// GET /healthz with valid bearer token.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+token)
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /healthz, got %d: %s", rec.Code, rec.Body.String())
	}

	// GET /api/v1/capabilities with valid bearer token.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/capabilities", nil)
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+token)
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

	// Invoke system.ping via MCP Hub with authorized actor.
	resp, err := reg.Invoke(context.Background(), contracts.ActorContext{
		ActorID:     "ops-bot",
		WorkspaceID: "ws_prod_01",
		Roles:       []string{"viewer"},
	}, kernel.InvokeRequest{
		WorkspaceID: "ws_prod_01",
		Capability:  health.SystemPingCapability,
	})
	if err != nil || resp.Status != "ok" {
		t.Fatalf("system.ping invoke failed: resp=%+v err=%v", resp, err)
	}
}
