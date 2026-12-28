package compliance_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/compliance"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/gin-gonic/gin"
)

func TestComplianceModuleRoutesCapabilitiesAndEnvFailClosed(t *testing.T) {
	// Production env without HMAC key must fail closed.
	if _, err := compliance.NewWithEnv(nil, kernel.NewCapabilityRegistry(kernel.NewRoleWorkspaceAuthorizer()), func(k string) string {
		if k == kernel.IntermindEnvVar {
			return "production"
		}
		return ""
	}); err == nil {
		t.Fatal("expected NewWithEnv to fail closed in production without HMAC key")
	}

	gin.SetMode(gin.TestMode)
	secret := []byte("compliance-module-secret-32bytes")
	ws := contracts.WorkspaceID("ws_comp_mod")

	reg := kernel.NewCapabilityRegistry(kernel.NewRoleWorkspaceAuthorizer())
	mod, err := compliance.NewWithEnv(nil, reg, func(k string) string {
		if k == compliance.ComplianceHMACKeyEnvVar {
			return "compliance-test-hmac-key-32bytes"
		}
		return ""
	})
	if err != nil {
		t.Fatalf("NewWithEnv failed: %v", err)
	}
	mod.WithPGPool(nil)

	if err := mod.RegisterCapabilities(); err != nil {
		t.Fatalf("RegisterCapabilities failed: %v", err)
	}
	if _, ok := reg.Get(compliance.ListLegalHoldsCapability); !ok {
		t.Fatalf("expected capability %q to be registered", compliance.ListLegalHoldsCapability)
	}

	router := gin.New()
	router.Use(kernel.WorkspaceActorMiddleware(secret, true))
	mod.RegisterRoutes(router)

	tok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: ws,
		ActorID:     "auditor-1",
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

	// Create legal hold.
	w := doReq(http.MethodPost, "/api/v1/compliance/legal-holds", `{"target_ref":"urn:host:prod/node/web-01","reason":"incident-42"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201 on POST legal-holds, got %d: %s", w.Code, w.Body.String())
	}

	// List legal holds.
	w = doReq(http.MethodGet, "/api/v1/compliance/legal-holds", "")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET legal-holds, got %d: %s", w.Code, w.Body.String())
	}
	var holdsResp struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &holdsResp); err != nil {
		t.Fatal(err)
	}
	if holdsResp.Count != 1 {
		t.Fatalf("expected 1 legal hold, got %d", holdsResp.Count)
	}

	// List audit logs.
	w = doReq(http.MethodGet, "/api/v1/compliance/audit-logs?limit=10", "")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET audit-logs, got %d: %s", w.Code, w.Body.String())
	}

	// Create signed evidence bundle.
	w = doReq(http.MethodPost, "/api/v1/compliance/evidence-bundles", `{"files":[{"path":"audit.txt","content":"verified"}]}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201 on POST evidence-bundles, got %d: %s", w.Code, w.Body.String())
	}

	// Invoke capability.
	actor := contracts.ActorContext{WorkspaceID: ws, ActorID: "auditor-1", Roles: []string{"auditor"}}
	res, err := reg.Invoke(context.Background(), actor, kernel.InvokeRequest{
		WorkspaceID:   ws,
		Capability:    compliance.ListLegalHoldsCapability,
		ArgumentsJSON: `{}`,
	})
	if err != nil || res.Status != "ok" {
		t.Fatalf("compliance.list_legal_holds invoke failed: res=%+v err=%v", res, err)
	}
	var capOut struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal([]byte(res.ResultJSON), &capOut); err != nil {
		t.Fatal(err)
	}
	if capOut.Count != 1 {
		t.Fatalf("expected 1 legal hold from capability, got %d", capOut.Count)
	}

	// Verify New works outside production.
	devMod, err := compliance.New(nil, kernel.NewCapabilityRegistry(kernel.NewRoleWorkspaceAuthorizer()))
	if err != nil || devMod == nil {
		t.Fatalf("expected compliance.New to succeed in non-prod, got mod=%v err=%v", devMod, err)
	}
}
