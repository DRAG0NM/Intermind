package asset_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/asset"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/gin-gonic/gin"
)

func TestAssetModuleRoutesAndCapabilities(t *testing.T) {
	gin.SetMode(gin.TestMode)
	secret := []byte("asset-module-test-secret-32bytes")
	ws := contracts.WorkspaceID("ws_asset_mod")

	reg := kernel.NewCapabilityRegistry(kernel.NewRoleWorkspaceAuthorizer())
	mod := asset.New(nil, reg).WithPGPool(nil)
	if mod == nil {
		t.Fatal("expected non-nil asset module")
	}
	if err := mod.RegisterCapabilities(); err != nil {
		t.Fatalf("RegisterCapabilities failed: %v", err)
	}
	for _, capName := range []string{asset.ListHostsCapability, asset.GetHostCapability} {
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

	// Upsert host via HTTP.
	w := doReq(http.MethodPost, "/api/v1/assets/hosts", `{
		"urn":"urn:host:prod/node/web-01",
		"hostname":"web-01.prod",
		"address":"10.1.0.10",
		"os":"linux",
		"arch":"amd64",
		"credential_ref":"vault://secret/data/prod/web-01"
	}`)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on POST /api/v1/assets/hosts, got %d: %s", w.Code, w.Body.String())
	}

	// List hosts via HTTP.
	w = doReq(http.MethodGet, "/api/v1/assets/hosts", "")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET /api/v1/assets/hosts, got %d: %s", w.Code, w.Body.String())
	}
	var listResp struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if listResp.Count != 1 {
		t.Fatalf("expected 1 host, got %d", listResp.Count)
	}

	// Lookup host by URN via HTTP.
	w = doReq(http.MethodGet, "/api/v1/assets/hosts/lookup?urn=urn:host:prod/node/web-01", "")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on lookup, got %d: %s", w.Code, w.Body.String())
	}

	// Missing host returns 404.
	w = doReq(http.MethodGet, "/api/v1/assets/hosts/lookup?urn=urn:host:prod/node/missing", "")
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing host, got %d: %s", w.Code, w.Body.String())
	}

	// Invoke registered capabilities.
	actor := contracts.ActorContext{WorkspaceID: ws, ActorID: "ops-admin", Roles: []string{"viewer"}}
	res, err := reg.Invoke(context.Background(), actor, kernel.InvokeRequest{
		WorkspaceID:   ws,
		Capability:    asset.ListHostsCapability,
		ArgumentsJSON: `{}`,
	})
	if err != nil || res.Status != "ok" {
		t.Fatalf("asset.list_hosts invoke failed: res=%+v err=%v", res, err)
	}

	res, err = reg.Invoke(context.Background(), actor, kernel.InvokeRequest{
		WorkspaceID:   ws,
		Capability:    asset.GetHostCapability,
		ArgumentsJSON: `{"urn":"urn:host:prod/node/web-01"}`,
	})
	if err != nil || res.Status != "ok" {
		t.Fatalf("asset.get_host invoke failed: res=%+v err=%v", res, err)
	}

	// Invalid JSON arguments fail cleanly.
	if _, err := reg.Invoke(context.Background(), actor, kernel.InvokeRequest{
		WorkspaceID:   ws,
		Capability:    asset.GetHostCapability,
		ArgumentsJSON: `{bad`,
	}); err == nil {
		t.Fatal("expected invalid JSON arguments error from asset.get_host")
	}
}
