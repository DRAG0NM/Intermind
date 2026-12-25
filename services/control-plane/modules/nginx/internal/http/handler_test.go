package http_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx/internal/app"
	nginxhttp "github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx/internal/http"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/gin-gonic/gin"
)

func setupNginxRouter(t *testing.T) (*gin.Engine, []byte) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	secret := []byte("nginx-http-test-auth-secret-32by")
	svc := app.NewService(nil)
	h := nginxhttp.NewHandler(svc)
	r := gin.New()
	r.Use(kernel.WorkspaceActorMiddleware(secret, true))
	r.GET("/api/v1/nginx/upstreams", h.ListUpstreams)
	r.GET("/api/v1/nginx/upstreams/lookup", h.GetUpstream)
	r.POST("/api/v1/nginx/upstreams", h.UpsertUpstream)
	r.GET("/api/v1/nginx/certificates", h.InspectCertificates)
	r.POST("/api/v1/nginx/config/test", h.TestConfig)
	r.POST("/api/v1/nginx/config/snapshot", h.CreateSnapshot)
	r.POST("/api/v1/nginx/config/reload", h.ReloadConfig)
	return r, secret
}

func mintNginxToken(t *testing.T, secret []byte, ws string) string {
	t.Helper()
	tok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: contracts.WorkspaceID(ws),
		ActorID:     "nginx-tester",
		Roles:       []string{"operator"},
		Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("MintSignedToken failed: %v", err)
	}
	return tok
}

func doNginxJSON(r *gin.Engine, tok, method, path, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	if tok != "" {
		req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
	}
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	return w
}

func TestNginxHandlerCRUDTestSnapshotReloadAndIdempotency(t *testing.T) {
	r, secret := setupNginxRouter(t)
	tok := mintNginxToken(t, secret, "ws_nginx_01")

	expires := time.Now().UTC().Add(45 * 24 * time.Hour).Format(time.RFC3339)
	upsertBody, _ := json.Marshal(map[string]any{
		"urn":      "urn:nginx:prod/upstream/api",
		"name":     "api",
		"cluster":  "edge-us",
		"host_urn": "urn:host:prod/node/edge-01",
		"backends": []map[string]any{{"address": "10.0.1.10:8080", "weight": 1, "status": "up"}},
		"vhosts": []map[string]any{{
			"server_name":     "api.example.com",
			"listen_port":     443,
			"upstream_name":   "api",
			"tls_enabled":     true,
			"cert_subject":    "CN=api.example.com",
			"cert_expires_at": expires,
		}},
		"config_snippet": "upstream api { server 10.0.1.10:8080; }",
	})
	w := doNginxJSON(r, tok, http.MethodPost, "/api/v1/nginx/upstreams", string(upsertBody))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 upsert upstream, got %d: %s", w.Code, w.Body.String())
	}
	var up struct {
		URN        string `json:"urn"`
		VersionTag string `json:"version_tag"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &up); err != nil {
		t.Fatal(err)
	}

	// Client-supplied last_test_passed rejected -> 400.
	w = doNginxJSON(r, tok, http.MethodPost, "/api/v1/nginx/upstreams", `{
		"urn": "urn:nginx:prod/upstream/api",
		"name": "api",
		"last_test_passed": true
	}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for client last_test_passed, got %d: %s", w.Code, w.Body.String())
	}

	// List, Get, Certificates.
	for _, path := range []string{
		"/api/v1/nginx/upstreams",
		"/api/v1/nginx/upstreams/lookup?urn=" + up.URN,
		"/api/v1/nginx/certificates",
	} {
		if w := doNginxJSON(r, tok, http.MethodGet, path, ""); w.Code != http.StatusOK {
			t.Fatalf("expected 200 GET %s, got %d: %s", path, w.Code, w.Body.String())
		}
	}

	// TestConfig -> 200 passed=true.
	validSnippet := "upstream api { server 10.0.1.11:8080; }"
	testPayload, _ := json.Marshal(map[string]string{
		"urn":            up.URN,
		"config_snippet": validSnippet,
	})
	w = doNginxJSON(r, tok, http.MethodPost, "/api/v1/nginx/config/test", string(testPayload))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 test config, got %d: %s", w.Code, w.Body.String())
	}
	var testResp struct {
		Passed bool `json:"passed"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &testResp); err != nil || !testResp.Passed {
		t.Fatalf("expected passed=true, got %+v err=%v", testResp, err)
	}

	// CreateSnapshot -> 200.
	w = doNginxJSON(r, tok, http.MethodPost, "/api/v1/nginx/config/snapshot", `{"urn":"urn:nginx:prod/upstream/api"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 snapshot, got %d: %s", w.Code, w.Body.String())
	}
	var snap struct {
		SnapshotID string `json:"snapshot_id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &snap); err != nil || snap.SnapshotID == "" {
		t.Fatalf("unexpected snapshot: %+v err=%v", snap, err)
	}

	// Missing idempotency_key on reload -> 400.
	noKeyPayload, _ := json.Marshal(map[string]any{
		"urn":            up.URN,
		"config_snippet": validSnippet,
		"dry_run":        true,
	})
	if w := doNginxJSON(r, tok, http.MethodPost, "/api/v1/nginx/config/reload", string(noKeyPayload)); w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 missing idempotency_key, got %d: %s", w.Code, w.Body.String())
	}

	// Dry-run reload -> 200.
	dryPayload, _ := json.Marshal(map[string]any{
		"urn":             up.URN,
		"config_snippet":  validSnippet,
		"idempotency_key": "k-dry-1",
		"target_version":  up.VersionTag,
		"dry_run":         true,
	})
	if w := doNginxJSON(r, tok, http.MethodPost, "/api/v1/nginx/config/reload", string(dryPayload)); w.Code != http.StatusOK {
		t.Fatalf("expected 200 dry-run reload, got %d: %s", w.Code, w.Body.String())
	}

	// Invalid snapshot -> 400.
	badSnapPayload, _ := json.Marshal(map[string]any{
		"urn":             up.URN,
		"config_snippet":  validSnippet,
		"idempotency_key": "k-bad-snap",
		"target_version":  up.VersionTag,
		"pre_snapshot_id": "snap-missing",
	})
	if w := doNginxJSON(r, tok, http.MethodPost, "/api/v1/nginx/config/reload", string(badSnapPayload)); w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid snapshot, got %d: %s", w.Code, w.Body.String())
	}

	// Version conflict -> 409.
	badVerPayload, _ := json.Marshal(map[string]any{
		"urn":             up.URN,
		"config_snippet":  validSnippet,
		"idempotency_key": "k-bad-ver",
		"target_version":  "v999",
		"pre_snapshot_id": snap.SnapshotID,
	})
	if w := doNginxJSON(r, tok, http.MethodPost, "/api/v1/nginx/config/reload", string(badVerPayload)); w.Code != http.StatusConflict {
		t.Fatalf("expected 409 version conflict, got %d: %s", w.Code, w.Body.String())
	}

	// Valid reload -> 200, replay -> 200 replayed=true, conflict -> 409.
	reloadPayload, _ := json.Marshal(map[string]any{
		"urn":             up.URN,
		"config_snippet":  validSnippet,
		"idempotency_key": "k-reload-1",
		"target_version":  up.VersionTag,
		"pre_snapshot_id": snap.SnapshotID,
	})
	w = doNginxJSON(r, tok, http.MethodPost, "/api/v1/nginx/config/reload", string(reloadPayload))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 valid reload, got %d: %s", w.Code, w.Body.String())
	}
	w = doNginxJSON(r, tok, http.MethodPost, "/api/v1/nginx/config/reload", string(reloadPayload))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 idempotent replay, got %d: %s", w.Code, w.Body.String())
	}
	var replayResp struct {
		Replayed bool `json:"replayed"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &replayResp); err != nil || !replayResp.Replayed {
		t.Fatalf("expected replayed=true, got %+v err=%v", replayResp, err)
	}

	conflictPayload, _ := json.Marshal(map[string]any{
		"urn":             up.URN,
		"config_snippet":  "upstream api { server 10.0.1.99:8080; }",
		"idempotency_key": "k-reload-1",
		"target_version":  up.VersionTag,
		"pre_snapshot_id": snap.SnapshotID,
	})
	if w := doNginxJSON(r, tok, http.MethodPost, "/api/v1/nginx/config/reload", string(conflictPayload)); w.Code != http.StatusConflict {
		t.Fatalf("expected 409 idempotency conflict, got %d: %s", w.Code, w.Body.String())
	}
}

func TestNginxHandlerOversizedSnippetErrorsAndWorkspaceIsolation(t *testing.T) {
	r, secret := setupNginxRouter(t)
	tokA := mintNginxToken(t, secret, "ws_nginx_a")
	tokB := mintNginxToken(t, secret, "ws_nginx_b")

	// Oversized snippet -> 413 across upsert, test, reload.
	oversized := strings.Repeat("a", app.MaxConfigSnippetBytes+1)
	for _, tc := range []struct {
		path string
		body map[string]string
	}{
		{"/api/v1/nginx/upstreams", map[string]string{"urn": "urn:nginx:big", "name": "big", "config_snippet": oversized}},
		{"/api/v1/nginx/config/test", map[string]string{"urn": "urn:nginx:big", "config_snippet": oversized}},
		{"/api/v1/nginx/config/reload", map[string]string{"urn": "urn:nginx:big", "config_snippet": oversized}},
	} {
		payload, _ := json.Marshal(tc.body)
		if w := doNginxJSON(r, tokA, http.MethodPost, tc.path, string(payload)); w.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("expected 413 oversized snippet on %s, got %d: %s", tc.path, w.Code, w.Body.String())
		}
	}

	// Invalid JSON -> 400.
	for _, path := range []string{
		"/api/v1/nginx/upstreams",
		"/api/v1/nginx/config/test",
		"/api/v1/nginx/config/snapshot",
		"/api/v1/nginx/config/reload",
	} {
		if w := doNginxJSON(r, tokA, http.MethodPost, path, `{bad`); w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 invalid JSON on %s, got %d: %s", path, w.Code, w.Body.String())
		}
	}

	// Workspace isolation.
	if w := doNginxJSON(r, tokA, http.MethodPost, "/api/v1/nginx/upstreams", `{
		"urn": "urn:nginx:iso/upstream/1",
		"name": "iso-up"
	}`); w.Code != http.StatusOK {
		t.Fatalf("setup upsert failed: %d %s", w.Code, w.Body.String())
	}
	if w := doNginxJSON(r, tokB, http.MethodGet, "/api/v1/nginx/upstreams/lookup?urn=urn:nginx:iso/upstream/1", ""); w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-workspace get, got %d: %s", w.Code, w.Body.String())
	}
	if w := doNginxJSON(r, tokB, http.MethodPost, "/api/v1/nginx/config/test", `{"urn":"urn:nginx:iso/upstream/1","config_snippet":"upstream x { server 10.0.0.1:80; }"}`); w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-workspace test, got %d: %s", w.Code, w.Body.String())
	}
	if w := doNginxJSON(r, tokB, http.MethodPost, "/api/v1/nginx/config/snapshot", `{"urn":"urn:nginx:iso/upstream/1"}`); w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-workspace snapshot, got %d: %s", w.Code, w.Body.String())
	}
	if w := doNginxJSON(r, tokB, http.MethodPost, "/api/v1/nginx/config/reload", `{"urn":"urn:nginx:iso/upstream/1"}`); w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-workspace reload, got %d: %s", w.Code, w.Body.String())
	}
}
