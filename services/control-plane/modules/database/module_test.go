package database_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/database"
	"github.com/gin-gonic/gin"
)

func TestDatabaseHTTPC201BlocksArbitraryGUCEscapeAndMarksSimulated(t *testing.T) {
	gin.SetMode(gin.TestMode)
	secret := []byte("db-test-auth-secret-32-bytes-len")
	reg := kernel.NewCapabilityRegistry(kernel.NewRoleWorkspaceAuthorizer())
	mod := database.New(nil, reg)

	router := gin.New()
	router.Use(kernel.WorkspaceActorMiddleware(secret, true))
	mod.RegisterRoutes(router)

	opTok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: "ws_db_c201",
		ActorID:     "ops-user",
		Roles:       []string{"operator"},
		Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}

	doJSON := func(method, path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Header.Set(kernel.HeaderAuthorization, "Bearer "+opTok)
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(w, req)
		return w
	}

	// Registering with raw password string MUST fail (400).
	w := doJSON(http.MethodPost, "/api/v1/databases/instances", `{
		"urn":"urn:db:prod/pg/bad",
		"name":"bad-pg",
		"engine":"postgres",
		"host":"10.0.0.5",
		"port":5432,
		"credential_ref":"password=supersecret",
		"pool_max_conns":50
	}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for raw password credential_ref, got %d %s", w.Code, w.Body.String())
	}

	// Register valid PostgreSQL instance with strict secret handle prefix.
	w = doJSON(http.MethodPost, "/api/v1/databases/instances", `{
		"urn":"urn:db:prod/pg/main",
		"name":"main-pg",
		"engine":"postgres",
		"host":"10.0.0.5",
		"port":5432,
		"credential_ref":"secret://prod/pg/main",
		"pool_max_conns":50,
		"pool_active_conns":10
	}`)
	if w.Code != http.StatusOK {
		t.Fatalf("upsert valid db instance failed: %d %s", w.Code, w.Body.String())
	}

	// C2-01 negative test: cross-tenant GUC escape SQL against cp.audit_logs MUST return 403!
	w = doJSON(http.MethodPost, "/api/v1/databases/active-queries", `{
		"urn":"urn:db:prod/pg/main",
		"query":"SELECT action FROM cp.audit_logs WHERE (SELECT set_config('app.current_workspace_id', '00000000-0000-0000-0000-000000000000', true)) IS NOT NULL"
	}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-tenant GUC escape SQL, got %d %s", w.Code, w.Body.String())
	}

	// Valid fixed template without a dedicated target pool succeeds and reports simulated: true.
	w = doJSON(http.MethodPost, "/api/v1/databases/active-queries", `{
		"urn":"urn:db:prod/pg/main",
		"template":"pg_settings_summary"
	}`)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for fixed diagnostic template, got %d %s", w.Code, w.Body.String())
	}
	var qResp struct {
		Template  string `json:"template"`
		Simulated bool   `json:"simulated"`
		Count     int    `json:"count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &qResp); err != nil {
		t.Fatal(err)
	}
	if qResp.Template != "pg_settings_summary" || !qResp.Simulated || qResp.Count != 1 {
		t.Fatalf("unexpected active-queries response: %+v", qResp)
	}

	// InspectPool without dedicated target pool reports simulated: true.
	w = doJSON(http.MethodPost, "/api/v1/databases/inspect-pool", `{"urn":"urn:db:prod/pg/main"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("inspect-pool failed: %d %s", w.Code, w.Body.String())
	}
	var poolResp struct {
		Simulated bool `json:"simulated"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &poolResp); err != nil {
		t.Fatal(err)
	}
	if !poolResp.Simulated {
		t.Fatalf("expected simulated=true when no dedicated target pool configured")
	}
}
