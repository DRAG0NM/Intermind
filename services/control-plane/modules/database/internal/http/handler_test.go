package http_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/database/internal/app"
	dbhttp "github.com/DRAG0NM/Intermind/services/control-plane/modules/database/internal/http"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/gin-gonic/gin"
)

func setupDatabaseRouter(t *testing.T) (*gin.Engine, []byte) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	secret := []byte("database-http-test-secret-32byte")
	svc := app.NewService(nil)
	h := dbhttp.NewHandler(svc)
	r := gin.New()
	r.Use(kernel.WorkspaceActorMiddleware(secret, true))
	r.GET("/api/v1/databases/instances", h.ListInstances)
	r.GET("/api/v1/databases/instances/lookup", h.GetInstance)
	r.POST("/api/v1/databases/instances", h.UpsertInstance)
	r.POST("/api/v1/databases/inspect-pool", h.InspectPool)
	r.POST("/api/v1/databases/active-queries", h.ActiveQueries)
	r.POST("/api/v1/databases/redis-info", h.RedisInfo)
	return r, secret
}

func mintDBToken(t *testing.T, secret []byte, ws string) string {
	t.Helper()
	tok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: contracts.WorkspaceID(ws),
		ActorID:     "db-tester",
		Roles:       []string{"operator"},
		Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("MintSignedToken failed: %v", err)
	}
	return tok
}

func doDBJSON(r *gin.Engine, tok, method, path, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	if tok != "" {
		req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
	}
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	return w
}

func TestDatabaseHandlerUpsertGetListAndInspect(t *testing.T) {
	r, secret := setupDatabaseRouter(t)
	tok := mintDBToken(t, secret, "ws_db_01")

	pgBody := `{
		"urn": "urn:db:prod/pg/primary",
		"name": "primary-pg",
		"engine": "postgres",
		"host": "10.0.1.5",
		"port": 5432,
		"database_name": "appdb",
		"credential_ref": "vault://kv/prod/pg/primary",
		"pool_max_conns": 50,
		"pool_active_conns": 12,
		"pool_idle_conns": 8
	}`
	w := doDBJSON(r, tok, http.MethodPost, "/api/v1/databases/instances", pgBody)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 upsert pg, got %d: %s", w.Code, w.Body.String())
	}
	var inst struct {
		ID      string `json:"id"`
		Version int64  `json:"version"`
		URN     string `json:"urn"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &inst); err != nil {
		t.Fatal(err)
	}
	if inst.Version != 1 || inst.URN != "urn:db:prod/pg/primary" {
		t.Fatalf("unexpected upsert response: %+v", inst)
	}

	// Re-upsert increments version.
	w = doDBJSON(r, tok, http.MethodPost, "/api/v1/databases/instances", pgBody)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 re-upsert, got %d: %s", w.Code, w.Body.String())
	}
	var inst2 struct {
		ID      string `json:"id"`
		Version int64  `json:"version"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &inst2); err != nil {
		t.Fatal(err)
	}
	if inst2.ID != inst.ID || inst2.Version != 2 {
		t.Fatalf("expected version 2 same ID, got %+v", inst2)
	}

	// Get and List.
	w = doDBJSON(r, tok, http.MethodGet, "/api/v1/databases/instances/lookup?urn=urn:db:prod/pg/primary", "")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 get instance, got %d: %s", w.Code, w.Body.String())
	}
	w = doDBJSON(r, tok, http.MethodGet, "/api/v1/databases/instances", "")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 list instances, got %d: %s", w.Code, w.Body.String())
	}

	// InspectPool.
	w = doDBJSON(r, tok, http.MethodPost, "/api/v1/databases/inspect-pool", `{"urn":"urn:db:prod/pg/primary"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 inspect-pool, got %d: %s", w.Code, w.Body.String())
	}

	// ActiveQueries with allowed template.
	w = doDBJSON(r, tok, http.MethodPost, "/api/v1/databases/active-queries", `{"urn":"urn:db:prod/pg/primary","template":"active_connections"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 active-queries template, got %d: %s", w.Code, w.Body.String())
	}
	var aqResp struct {
		Template  string `json:"template"`
		Simulated bool   `json:"simulated"`
		Count     int    `json:"count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &aqResp); err != nil {
		t.Fatal(err)
	}
	if aqResp.Template != "active_connections" || !aqResp.Simulated || aqResp.Count != 1 {
		t.Fatalf("unexpected active-queries response: %+v", aqResp)
	}

	// Arbitrary/mutating SQL rejected -> 403.
	for _, sql := range []string{
		"DELETE FROM users",
		"DROP TABLE accounts",
		"SELECT * FROM pg_shadow",
	} {
		payload, _ := json.Marshal(map[string]string{
			"urn":   "urn:db:prod/pg/primary",
			"query": sql,
		})
		w = doDBJSON(r, tok, http.MethodPost, "/api/v1/databases/active-queries", string(payload))
		if w.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for SQL %q, got %d: %s", sql, w.Code, w.Body.String())
		}
	}

	// Redis instance read-only INFO allowed, FLUSHALL rejected 403.
	w = doDBJSON(r, tok, http.MethodPost, "/api/v1/databases/instances", `{
		"urn": "urn:db:prod/redis/cache",
		"name": "cache-redis",
		"engine": "redis",
		"host": "10.0.1.9",
		"port": 6379,
		"credential_ref": "secret://prod/redis/cache",
		"pool_max_conns": 100
	}`)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 upsert redis, got %d: %s", w.Code, w.Body.String())
	}
	w = doDBJSON(r, tok, http.MethodPost, "/api/v1/databases/redis-info", `{"urn":"urn:db:prod/redis/cache","command":"INFO"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 redis INFO, got %d: %s", w.Code, w.Body.String())
	}
	w = doDBJSON(r, tok, http.MethodPost, "/api/v1/databases/redis-info", `{"urn":"urn:db:prod/redis/cache","command":"FLUSHALL"}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 redis FLUSHALL, got %d: %s", w.Code, w.Body.String())
	}
}

func TestDatabaseHandlerErrorsAndWorkspaceIsolation(t *testing.T) {
	r, secret := setupDatabaseRouter(t)
	tokA := mintDBToken(t, secret, "ws_db_a")
	tokB := mintDBToken(t, secret, "ws_db_b")

	// Plaintext DSN / credential_ref -> 400.
	for _, cred := range []string{
		"postgres://admin:secret@10.0.0.1:5432/prod",
		"mysql://root:pass@10.0.0.1:3306/prod",
		"password=supersecret",
	} {
		payload, _ := json.Marshal(map[string]any{
			"urn":            "urn:db:prod/pg/bad",
			"name":           "bad-pg",
			"engine":         "postgres",
			"host":           "10.0.0.1",
			"port":           5432,
			"credential_ref": cred,
		})
		w := doDBJSON(r, tokA, http.MethodPost, "/api/v1/databases/instances", string(payload))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for credential_ref %q, got %d: %s", cred, w.Code, w.Body.String())
		}
	}

	// Invalid JSON -> 400 across write endpoints.
	for _, path := range []string{
		"/api/v1/databases/instances",
		"/api/v1/databases/inspect-pool",
		"/api/v1/databases/active-queries",
		"/api/v1/databases/redis-info",
	} {
		w := doDBJSON(r, tokA, http.MethodPost, path, `{invalid`)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 invalid JSON for %s, got %d: %s", path, w.Code, w.Body.String())
		}
	}

	// Missing datasource -> 404.
	if w := doDBJSON(r, tokA, http.MethodGet, "/api/v1/databases/instances/lookup?urn=urn:db:prod/pg/missing", ""); w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 lookup missing, got %d: %s", w.Code, w.Body.String())
	}
	if w := doDBJSON(r, tokA, http.MethodPost, "/api/v1/databases/inspect-pool", `{"urn":"urn:db:prod/pg/missing"}`); w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 inspect-pool missing, got %d: %s", w.Code, w.Body.String())
	}
	if w := doDBJSON(r, tokA, http.MethodPost, "/api/v1/databases/active-queries", `{"urn":"urn:db:prod/pg/missing"}`); w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 active-queries missing, got %d: %s", w.Code, w.Body.String())
	}
	if w := doDBJSON(r, tokA, http.MethodPost, "/api/v1/databases/redis-info", `{"urn":"urn:db:prod/redis/missing"}`); w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 redis-info missing, got %d: %s", w.Code, w.Body.String())
	}

	// Workspace isolation: register in wsA, verify wsB gets 404 & empty list.
	w := doDBJSON(r, tokA, http.MethodPost, "/api/v1/databases/instances", `{
		"urn": "urn:db:iso/pg/1",
		"name": "iso-pg",
		"engine": "postgres",
		"host": "10.0.2.5",
		"port": 5432,
		"credential_ref": "kms://prod/db/iso"
	}`)
	if w.Code != http.StatusOK {
		t.Fatalf("setup upsert failed: %d %s", w.Code, w.Body.String())
	}
	if w := doDBJSON(r, tokB, http.MethodGet, "/api/v1/databases/instances/lookup?urn=urn:db:iso/pg/1", ""); w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-workspace get, got %d: %s", w.Code, w.Body.String())
	}
	if w := doDBJSON(r, tokB, http.MethodPost, "/api/v1/databases/inspect-pool", `{"urn":"urn:db:iso/pg/1"}`); w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-workspace inspect-pool, got %d: %s", w.Code, w.Body.String())
	}
	w = doDBJSON(r, tokB, http.MethodGet, "/api/v1/databases/instances", "")
	var listB struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listB); err != nil || listB.Count != 0 {
		t.Fatalf("expected empty list for wsB, got count=%d err=%v", listB.Count, err)
	}
}
