package database_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/database"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/database/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/database/internal/domain"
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

type stubLiveInspector struct {
	poolFn  func(ctx context.Context, inst domain.DBInstance) (domain.PoolStats, error)
	queryFn func(ctx context.Context, templateName string) ([]domain.ActiveQuery, error)
}

func (s *stubLiveInspector) InspectPoolStats(ctx context.Context, inst domain.DBInstance) (domain.PoolStats, error) {
	if s.poolFn != nil {
		return s.poolFn(ctx, inst)
	}
	return domain.PoolStats{}, nil
}

func (s *stubLiveInspector) InspectActiveQueries(ctx context.Context, templateName string) ([]domain.ActiveQuery, error) {
	if s.queryFn != nil {
		return s.queryFn(ctx, templateName)
	}
	return nil, nil
}

func TestRedactCredentials(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "postgres DSN",
			in:   "connect failed: postgres://admin:s3cr3tPass@10.0.0.5:5432/app?sslmode=disable",
			want: "connect failed: postgres://[REDACTED]@10.0.0.5:5432/app?sslmode=disable",
		},
		{
			name: "postgresql DSN",
			in:   "POSTGRESQL://svc_user:my_pw@db.internal:5432/main",
			want: "POSTGRESQL://[REDACTED]@db.internal:5432/main",
		},
		{
			name: "mysql DSN",
			in:   "dial mysql://root:hunter2@127.0.0.1:3306/orders failed",
			want: "dial mysql://[REDACTED]@127.0.0.1:3306/orders failed",
		},
		{
			name: "redis DSN without username",
			in:   "redis://:topsecret@127.0.0.1:6379/0",
			want: "redis://[REDACTED]@127.0.0.1:6379/0",
		},
		{
			name: "keyword password and passwd",
			in:   "host=db user=app password=SuperSecretValue passwd='quoted secret' sslmode=require",
			want: "host=db user=app password=[REDACTED] passwd=[REDACTED] sslmode=require",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := app.RedactCredentials(tc.in); got != tc.want {
				t.Fatalf("RedactCredentials(%q)\n got: %q\nwant: %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestDatabaseLiveInspectorRedactsDSNErrorsAndEnforcesTimeout(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	rawSecret := "UltraSecretDBPass99!"

	insp := &stubLiveInspector{
		poolFn: func(_ context.Context, _ domain.DBInstance) (domain.PoolStats, error) {
			return domain.PoolStats{}, errors.New("dial postgres://admin:" + rawSecret + "@10.0.0.8:5432/prod failed password=" + rawSecret)
		},
		queryFn: func(_ context.Context, _ string) ([]domain.ActiveQuery, error) {
			return nil, errors.New("mysql://ops:" + rawSecret + "@10.0.0.9:3306/app passwd=" + rawSecret)
		},
	}

	// Verify via HTTP handler that raw secret never leaks in responses.
	secret := []byte("db-redact-auth-secret-32-bytes!!")
	reg := kernel.NewCapabilityRegistry(kernel.NewRoleWorkspaceAuthorizer())
	mod := database.New(nil, reg).WithLiveInspector(insp)

	router := gin.New()
	router.Use(kernel.WorkspaceActorMiddleware(secret, true))
	mod.RegisterRoutes(router)

	tok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: "ws_db_redact",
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
		req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(w, req)
		return w
	}

	if w := doJSON(http.MethodPost, "/api/v1/databases/instances", `{
		"urn":"urn:db:prod/pg/redact",
		"name":"redact-pg",
		"engine":"postgres",
		"host":"10.0.0.8",
		"port":5432,
		"credential_ref":"vault://kv/prod/pg-redact",
		"pool_max_conns":50
	}`); w.Code != http.StatusOK {
		t.Fatalf("upsert failed: %d %s", w.Code, w.Body.String())
	}

	w := doJSON(http.MethodPost, "/api/v1/databases/inspect-pool", `{"urn":"urn:db:prod/pg/redact"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 from failing live inspector, got %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), rawSecret) || !strings.Contains(w.Body.String(), "[REDACTED]") {
		t.Fatalf("expected redacted inspect-pool error without secret, got %s", w.Body.String())
	}

	w = doJSON(http.MethodPost, "/api/v1/databases/active-queries", `{"urn":"urn:db:prod/pg/redact","template":"active_connections"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 from failing live inspector, got %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), rawSecret) || !strings.Contains(w.Body.String(), "[REDACTED]") {
		t.Fatalf("expected redacted active-queries error without secret, got %s", w.Body.String())
	}

	// Verify bounded timeout enforcement and respect for shorter caller deadline.
	var capturedRemaining time.Duration
	slowInsp := &stubLiveInspector{
		poolFn: func(c context.Context, _ domain.DBInstance) (domain.PoolStats, error) {
			if dl, ok := c.Deadline(); ok {
				capturedRemaining = time.Until(dl)
			}
			<-c.Done()
			return domain.PoolStats{}, c.Err()
		},
		queryFn: func(c context.Context, _ string) ([]domain.ActiveQuery, error) {
			<-c.Done()
			return nil, c.Err()
		},
	}
	svc := app.NewService(nil).WithInspectTimeout(60 * time.Millisecond).WithLiveInspector(slowInsp)
	if _, err := svc.UpsertInstance(ctx, app.UpsertInstanceInput{
		WorkspaceID:   "ws_db_timeout",
		URN:           "urn:db:prod/pg/slow",
		Name:          "slow-pg",
		Engine:        domain.EnginePostgres,
		Host:          "10.0.0.8",
		Port:          5432,
		CredentialRef: "vault://kv/prod/pg-slow",
		PoolMaxConns:  10,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InspectPool(ctx, "ws_db_timeout", "urn:db:prod/pg/slow"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded from InspectPool, got %v", err)
	}
	if capturedRemaining <= 0 || capturedRemaining > 100*time.Millisecond {
		t.Fatalf("expected bounded inspect timeout ~60ms, got %v", capturedRemaining)
	}
	if _, err := svc.InspectActiveQueries(ctx, "ws_db_timeout", "urn:db:prod/pg/slow", "active_connections"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded from InspectActiveQueries, got %v", err)
	}

	// Shorter caller deadline must be respected instead of extended to inspectTimeout.
	shortCtx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	_, _ = svc.InspectPool(shortCtx, "ws_db_timeout", "urn:db:prod/pg/slow")
	if capturedRemaining <= 0 || capturedRemaining > 30*time.Millisecond {
		t.Fatalf("expected caller's shorter 20ms deadline to be respected, got %v", capturedRemaining)
	}
}
