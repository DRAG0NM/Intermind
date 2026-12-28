package iam_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/iam"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/gin-gonic/gin"
)

func TestIAMModuleRoutesAndCapabilities(t *testing.T) {
	gin.SetMode(gin.TestMode)
	secret := []byte("iam-module-test-secret-32-bytes!")
	ws := contracts.WorkspaceID("ws_iam_mod")

	reg := kernel.NewCapabilityRegistry(kernel.NewRoleWorkspaceAuthorizer())
	mod := iam.New(nil, reg)
	if mod == nil {
		t.Fatal("expected non-nil iam module")
	}
	if err := mod.RegisterCapabilities(); err != nil {
		t.Fatalf("RegisterCapabilities failed: %v", err)
	}
	if _, ok := reg.Get(iam.ListWorkspacesCapability); !ok {
		t.Fatalf("expected capability %q to be registered", iam.ListWorkspacesCapability)
	}

	router := gin.New()
	router.Use(kernel.WorkspaceActorMiddleware(secret, true))
	mod.RegisterRoutes(router)

	adminTok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: ws,
		ActorID:     "admin-1",
		Roles:       []string{"admin"},
		Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	doReq := func(method, path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Header.Set(kernel.HeaderAuthorization, "Bearer "+adminTok)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		router.ServeHTTP(w, req)
		return w
	}

	// Create workspace (admin only).
	w := doReq(http.MethodPost, "/api/v1/workspaces", `{"slug":"prod-core","name":"Production Core"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201 on POST /api/v1/workspaces, got %d: %s", w.Code, w.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.ID == "" {
		t.Fatal("expected non-empty created workspace ID")
	}

	// List workspaces for caller's unrelated workspace returns 0 (tenant isolated).
	w = doReq(http.MethodGet, "/api/v1/workspaces", "")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET /api/v1/workspaces, got %d: %s", w.Code, w.Body.String())
	}
	var wsResp struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &wsResp); err != nil {
		t.Fatal(err)
	}
	if wsResp.Count != 0 {
		t.Fatalf("expected 0 workspaces for unrelated ws, got %d", wsResp.Count)
	}

	// List workspaces with token scoped to the created workspace returns 1.
	createdWS := contracts.WorkspaceID(created.ID)
	createdTok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: createdWS,
		ActorID:     "admin-1",
		Roles:       []string{"viewer"},
		Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/workspaces", nil)
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+createdTok)
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET /api/v1/workspaces for created ws, got %d: %s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &wsResp); err != nil {
		t.Fatal(err)
	}
	if wsResp.Count != 1 {
		t.Fatalf("expected 1 workspace for created ws, got %d", wsResp.Count)
	}

	// List built-in roles.
	w = doReq(http.MethodGet, "/api/v1/iam/roles", "")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET /api/v1/iam/roles, got %d: %s", w.Code, w.Body.String())
	}
	var rolesResp struct {
		Roles []string `json:"roles"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &rolesResp); err != nil {
		t.Fatal(err)
	}
	if len(rolesResp.Roles) == 0 {
		t.Fatal("expected built-in roles to be non-empty")
	}

	// Invoke capability.
	actor := contracts.ActorContext{WorkspaceID: ws, ActorID: "admin-1", Roles: []string{"viewer"}}
	res, err := reg.Invoke(context.Background(), actor, kernel.InvokeRequest{
		WorkspaceID:   ws,
		Capability:    iam.ListWorkspacesCapability,
		ArgumentsJSON: `{}`,
	})
	if err != nil || res.Status != "ok" {
		t.Fatalf("iam.list_workspaces invoke failed: res=%+v err=%v", res, err)
	}
}
