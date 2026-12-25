package http_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/asset/internal/app"
	assethttp "github.com/DRAG0NM/Intermind/services/control-plane/modules/asset/internal/http"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/gin-gonic/gin"
)

func setupAssetRouter(t *testing.T) (*gin.Engine, []byte) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	secret := []byte("asset-http-test-auth-secret-32by")
	svc := app.NewService(nil)
	h := assethttp.NewHandler(svc)
	r := gin.New()
	r.Use(kernel.WorkspaceActorMiddleware(secret, true))
	r.GET("/api/v1/assets/hosts", h.ListHosts)
	r.GET("/api/v1/assets/host", h.GetHostByURN)
	r.POST("/api/v1/assets/hosts", h.UpsertHost)
	return r, secret
}

func mintAssetToken(t *testing.T, secret []byte, ws string) string {
	t.Helper()
	tok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: contracts.WorkspaceID(ws),
		ActorID:     "asset-tester",
		Roles:       []string{"operator"},
		Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("MintSignedToken failed: %v", err)
	}
	return tok
}

func TestAssetHandlerUpsertGetList(t *testing.T) {
	r, secret := setupAssetRouter(t)
	tok := mintAssetToken(t, secret, "ws_asset_01")

	body := `{
		"urn": "urn:intermind:host:web-01",
		"hostname": "web-01.internal",
		"address": "10.0.1.10",
		"os": "linux",
		"arch": "amd64",
		"credential_ref": "vault://prod/ssh/web-01",
		"cluster_id": "cluster-a",
		"region": "us-west-2",
		"status": "online",
		"labels": {"env": "prod"}
	}`
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/assets/hosts", bytes.NewBufferString(body))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 upsert, got %d: %s", w.Code, w.Body.String())
	}

	var first struct {
		ID          string `json:"id"`
		WorkspaceID string `json:"workspace_id"`
		URN         string `json:"urn"`
		Version     int64  `json:"version"`
		ClusterID   string `json:"cluster_id"`
		Region      string `json:"region"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &first); err != nil {
		t.Fatalf("decode upsert: %v", err)
	}
	if first.WorkspaceID != "ws_asset_01" || first.Version != 1 || first.ClusterID != "cluster-a" || first.Region != "us-west-2" {
		t.Fatalf("unexpected upsert response: %+v", first)
	}

	// Re-upsert increments version.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/assets/hosts", bytes.NewBufferString(body))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 re-upsert, got %d: %s", w.Code, w.Body.String())
	}
	var second struct {
		ID      string `json:"id"`
		Version int64  `json:"version"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &second); err != nil {
		t.Fatal(err)
	}
	if second.ID != first.ID || second.Version != 2 {
		t.Fatalf("expected preserved id and version 2, got %+v", second)
	}

	// GET by URN.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/assets/host?urn=urn:intermind:host:web-01", nil)
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 get host, got %d: %s", w.Code, w.Body.String())
	}

	// LIST hosts.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/assets/hosts", nil)
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 list hosts, got %d: %s", w.Code, w.Body.String())
	}
	var listResp struct {
		Count int `json:"count"`
		Hosts []struct {
			URN string `json:"urn"`
		} `json:"hosts"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if listResp.Count != 1 || listResp.Hosts[0].URN != "urn:intermind:host:web-01" {
		t.Fatalf("unexpected list response: %+v", listResp)
	}
}

func TestAssetHandlerErrorsAndWorkspaceIsolation(t *testing.T) {
	r, secret := setupAssetRouter(t)
	tokA := mintAssetToken(t, secret, "ws_asset_a")
	tokB := mintAssetToken(t, secret, "ws_asset_b")

	// Invalid JSON -> 400.
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/assets/hosts", bytes.NewBufferString(`{bad-json`))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokA)
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid JSON, got %d: %s", w.Code, w.Body.String())
	}

	// Plaintext credential_ref -> 400.
	for _, cred := range []string{"password=supersecret", "root:pass@10.0.0.1", "http://example.com/key"} {
		payload, _ := json.Marshal(map[string]any{
			"urn":            "urn:intermind:host:bad",
			"hostname":       "bad.local",
			"address":        "10.0.0.9",
			"credential_ref": cred,
		})
		w = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, "/api/v1/assets/hosts", bytes.NewReader(payload))
		req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokA)
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for credential_ref %q, got %d: %s", cred, w.Code, w.Body.String())
		}
	}

	// Missing host -> 404.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/assets/host?urn=urn:intermind:host:missing", nil)
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokA)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing host, got %d: %s", w.Code, w.Body.String())
	}

	// Register host in wsA; verify wsB cannot see it.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/assets/hosts", bytes.NewBufferString(`{
		"urn": "urn:intermind:host:iso-01",
		"hostname": "iso-01",
		"address": "10.0.2.1",
		"credential_ref": "kms://prod/host/iso-01"
	}`))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokA)
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 setup upsert in wsA, got %d: %s", w.Code, w.Body.String())
	}

	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/assets/host?urn=urn:intermind:host:iso-01", nil)
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokB)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-workspace get, got %d: %s", w.Code, w.Body.String())
	}

	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/assets/hosts", nil)
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokB)
	r.ServeHTTP(w, req)
	var listB struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listB); err != nil || listB.Count != 0 {
		t.Fatalf("expected empty list for wsB, got count=%d err=%v", listB.Count, err)
	}

	// Missing workspace context fails closed with 400.
	unauthed := gin.New()
	unauthed.GET("/api/v1/assets/hosts", assethttp.NewHandler(app.NewService(nil)).ListHosts)
	w = httptest.NewRecorder()
	unauthed.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/assets/hosts", nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 without workspace context, got %d: %s", w.Code, w.Body.String())
	}
}
