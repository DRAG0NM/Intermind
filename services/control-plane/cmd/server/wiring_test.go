package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/asset"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/compliance"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/console"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/database"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/gateway"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/health"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/iam"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/kubernetes"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/pki"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/plugin"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology"
	"github.com/gin-gonic/gin"
)

type stubGuardClient struct {
	shellCalls int
	sqlCalls   int
	decision   kernel.GuardDecision
	err        error
}

func (s *stubGuardClient) CheckShell(_ context.Context, _ string) (kernel.GuardDecision, error) {
	s.shellCalls++
	return s.decision, s.err
}

func (s *stubGuardClient) CheckSQL(_ context.Context, _ string) (kernel.GuardDecision, error) {
	s.sqlCalls++
	return s.decision, s.err
}

func (s *stubGuardClient) Redact(_ context.Context, text string) (string, error) {
	return text, s.err
}

func TestParseOutboxPollInterval(t *testing.T) {
	d, err := parseOutboxPollInterval("")
	if err != nil || d != kernel.DefaultOutboxPollInterval {
		t.Fatalf("expected default %s, got %s err=%v", kernel.DefaultOutboxPollInterval, d, err)
	}
	d, err = parseOutboxPollInterval("100ms")
	if err != nil || d != 100*time.Millisecond {
		t.Fatalf("expected 100ms, got %s err=%v", d, err)
	}
	if _, err := parseOutboxPollInterval("0s"); err == nil {
		t.Fatal("expected error for zero interval")
	}
	if _, err := parseOutboxPollInterval("not-a-duration"); err == nil {
		t.Fatal("expected error for malformed interval")
	}
}

func TestBuildGuardClientFromEnv(t *testing.T) {
	c, err := buildGuardClientFromEnv(func(string) string { return "" })
	if err != nil || c != nil {
		t.Fatalf("expected nil client when unset, got %v err=%v", c, err)
	}
	if _, err := buildGuardClientFromEnv(func(string) string { return "http://127.0.0.1:50051" }); err == nil {
		t.Fatal("expected error for unsupported guard scheme")
	}

	var gotAuthHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuthHeader = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"allowed":true,"reason":"ok"}`))
	}))
	defer srv.Close()

	addr := "tcp://" + srv.Listener.Addr().String()
	env := map[string]string{
		kernel.GuardAddrEnvVar:     addr,
		kernel.GuardAPITokenEnvVar: "prod-guard-bearer-token-9f8a7b6c",
	}
	c, err = buildGuardClientFromEnv(func(k string) string { return env[k] })
	if err != nil || c == nil {
		t.Fatalf("expected guard client for valid tcp address, got %v err=%v", c, err)
	}
	dec, err := c.CheckShell(context.Background(), "ps aux")
	if err != nil || !dec.Allowed {
		t.Fatalf("expected CheckShell to succeed, got dec=%+v err=%v", dec, err)
	}
	if gotAuthHeader != "Bearer prod-guard-bearer-token-9f8a7b6c" {
		t.Fatalf("expected Authorization Bearer token forwarded via WithAPIToken, got %q", gotAuthHeader)
	}
}

func TestRunMigrateOnlyRequiresDatabaseURL(t *testing.T) {
	if err := runMigrateOnly(context.Background(), func(string) string { return "" }); err == nil {
		t.Fatal("expected runMigrateOnly to fail when DATABASE_URL is unset")
	}
}

func TestGuardWiringForConsoleAndDatabaseModules(t *testing.T) {
	gin.SetMode(gin.TestMode)
	secret := []byte("wiring-test-auth-secret-32-bytes")
	tok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: "ws_wiring_01",
		ActorID:     "alice",
		Roles:       []string{"operator"},
		Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}

	guard := &stubGuardClient{
		decision: kernel.GuardDecision{Allowed: false, Reason: "remote policy denied"},
	}

	reg := kernel.NewCapabilityRegistry(kernel.NewRoleWorkspaceAuthorizer())
	consoleMod := console.New(nil, reg).WithGuard(guard)
	dbMod := database.New(nil, reg).WithGuard(guard)

	router := gin.New()
	router.Use(kernel.WorkspaceActorMiddleware(secret, true), kernel.HTTPRBACMiddleware())
	consoleMod.RegisterRoutes(router)
	dbMod.RegisterRoutes(router)

	// Console command that passes local guard must be blocked by remote guard.
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/console/sessions", bytes.NewBufferString(`{"target_urn":"urn:host:prod/node/web-01","kind":"ssh_readonly"}`))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("create console session failed: %d %s", w.Code, w.Body.String())
	}
	var sess struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &sess); err != nil {
		t.Fatal(err)
	}

	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/console/sessions/"+sess.ID+"/exec", bytes.NewBufferString(`{"command":"ps aux"}`))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 from remote guard on console exec, got %d: %s", w.Code, w.Body.String())
	}
	if guard.shellCalls != 1 {
		t.Fatalf("expected 1 CheckShell call, got %d", guard.shellCalls)
	}

	// Database active-queries template probe must be forwarded to remote guard and blocked on denial.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/databases/instances", bytes.NewBufferString(`{
		"urn":"urn:db:prod/pg/main",
		"name":"main-pg",
		"engine":"postgres",
		"host":"127.0.0.1",
		"port":5432,
		"credential_ref":"vault://kv/prod/db",
		"pool_max_conns":50
	}`))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("upsert db instance failed: %d %s", w.Code, w.Body.String())
	}

	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/databases/active-queries", bytes.NewBufferString(`{
		"urn":"urn:db:prod/pg/main",
		"template":"active_connections"
	}`))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 from remote guard on db active-queries, got %d: %s", w.Code, w.Body.String())
	}
	if guard.sqlCalls != 1 {
		t.Fatalf("expected 1 CheckSQL call, got %d", guard.sqlCalls)
	}

	// Arbitrary SQL (including cross-tenant GUC escape) MUST be rejected with 403 before guard/DB!
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/databases/active-queries", bytes.NewBufferString(`{
		"urn":"urn:db:prod/pg/main",
		"query":"SELECT action FROM cp.audit_logs WHERE (SELECT set_config('app.current_workspace_id', '00000000-0000-0000-0000-000000000000', true)) IS NOT NULL"
	}`))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for arbitrary GUC escape SQL, got %d: %s", w.Code, w.Body.String())
	}

	// Fail closed when remote guard returns a transport error on a valid template.
	guard.err = errors.New("connection refused")
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/databases/active-queries", bytes.NewBufferString(`{
		"urn":"urn:db:prod/pg/main",
		"template":"pg_settings_summary"
	}`))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected fail-closed 403 when guard errors, got %d: %s", w.Code, w.Body.String())
	}
}

func TestHTTPRBACViewerAndOperatorEnforcement(t *testing.T) {
	gin.SetMode(gin.TestMode)
	secret := []byte("rbac-test-auth-secret-32-bytes!!")
	reg := kernel.NewCapabilityRegistry(kernel.NewRoleWorkspaceAuthorizer())
	pkiMod, err := pki.New("intermind.local", reg)
	if err != nil {
		t.Fatal(err)
	}

	router := gin.New()
	router.Use(
		kernel.MaxBodyBytesMiddleware(maxRequestBodyBytes),
		kernel.WorkspaceActorMiddleware(secret, true),
		kernel.HTTPRBACMiddleware(),
	)
	for _, mod := range []sliceModule{
		health.New(nil, reg),
		iam.New(nil, reg),
		pkiMod,
		asset.New(nil, reg),
		topology.New(nil, kernel.NewInMemoryEventPublisher(), reg),
		kubernetes.New(nil, reg),
		database.New(nil, reg),
		nginx.New(nil, reg),
		console.New(nil, reg),
	} {
		mod.RegisterRoutes(router)
	}

	mint := func(role string) string {
		tok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
			WorkspaceID: "ws_rbac_01",
			ActorID:     "user-" + role,
			Roles:       []string{role},
			Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
		})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	viewerTok := mint("viewer")
	operatorTok := mint("operator")
	adminTok := mint("admin")

	call := func(tok, method, path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(w, req)
		return w
	}

	// Viewer CAN call GET routes.
	for _, path := range []string{
		"/healthz",
		"/api/v1/assets/hosts",
		"/api/v1/k8s/deployments",
		"/api/v1/databases/instances",
		"/api/v1/topology/regions/leases",
		"/api/v1/nginx/upstreams",
		"/api/v1/console/sessions",
	} {
		if w := call(viewerTok, http.MethodGet, path, ""); w.Code != http.StatusOK {
			t.Fatalf("expected viewer GET %s to return 200, got %d: %s", path, w.Code, w.Body.String())
		}
	}

	// Viewer MUST get 403 on ALL write routes (H2-01).
	viewerWriteCases := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/v1/assets/hosts", `{"urn":"urn:host:prod/node/h1","hostname":"h1","address":"10.0.0.1","credential_ref":"vault://kv/prod/ssh"}`},
		{http.MethodPost, "/api/v1/k8s/deployments/scale", `{"urn":"urn:k8s:prod/ns/dep/a","target_replicas":3}`},
		{http.MethodPost, "/api/v1/databases/instances", `{"urn":"urn:db:prod/pg/a","name":"a","engine":"postgres","host":"10.0.0.1","port":5432,"credential_ref":"vault://kv/prod/db"}`},
		{http.MethodPost, "/api/v1/databases/active-queries", `{"urn":"urn:db:prod/pg/a","template":"active_connections"}`},
		{http.MethodPost, "/api/v1/topology/regions/failover", `{"source_region":"us-east-1","target_region":"eu-west-1","dry_run":true}`},
		{http.MethodPost, "/api/v1/topology/regions/leases/acquire", `{"region":"us-east-1","leader_instance_id":"cp-1"}`},
		{http.MethodPost, "/api/v1/console/sessions", `{"target_urn":"urn:host:prod/node/h1","kind":"ssh_readonly"}`},
		{http.MethodPost, "/api/v1/nginx/config/reload", `{"urn":"urn:nginx:prod/upstream/a","idempotency_key":"k1","target_version":"v1","dry_run":true}`},
		{http.MethodPost, "/api/v1/workspaces", `{"slug":"ws-new","name":"New WS"}`},
		{http.MethodPost, "/api/v1/pki/svids", `{"agent_id":"agent-1"}`},
	}
	for _, tc := range viewerWriteCases {
		if w := call(viewerTok, tc.method, tc.path, tc.body); w.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for viewer %s %s, got %d: %s", tc.method, tc.path, w.Code, w.Body.String())
		}
	}

	// Operator MUST get 403 on high-privilege admin routes.
	adminOnlyCases := []struct {
		path string
		body string
	}{
		{"/api/v1/topology/regions/failover", `{"source_region":"us-east-1","target_region":"eu-west-1","dry_run":true}`},
		{"/api/v1/topology/regions/leases/acquire", `{"region":"us-east-1","leader_instance_id":"cp-1"}`},
		{"/api/v1/workspaces", `{"slug":"ws-new","name":"New WS"}`},
		{"/api/v1/pki/svids", `{"agent_id":"agent-1"}`},
	}
	for _, tc := range adminOnlyCases {
		if w := call(operatorTok, http.MethodPost, tc.path, tc.body); w.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for operator POST %s, got %d: %s", tc.path, w.Code, w.Body.String())
		}
	}

	// Admin succeeds on admin-only routes.
	if w := call(adminTok, http.MethodPost, "/api/v1/topology/regions/leases/acquire", `{"region":"us-east-1","leader_instance_id":"cp-1","ttl_seconds":30}`); w.Code != http.StatusOK {
		t.Fatalf("expected admin lease acquire 200, got %d: %s", w.Code, w.Body.String())
	}
}

func TestStartGatewayListenersLifecycle(t *testing.T) {
	reg := kernel.NewCapabilityRegistry(kernel.NewRoleWorkspaceAuthorizer())
	pkiMod, err := pki.New("intermind.local", reg)
	if err != nil {
		t.Fatal(err)
	}
	gwMod := gateway.New(nil, reg, pkiMod.RootPool(), pkiMod.TrustDomain())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	env := map[string]string{
		envGatewayListenAddr: "127.0.0.1:0",
		envGatewayProtocol:   "quic",
		envGatewayYamuxAddr:  "127.0.0.1:0",
	}
	listeners, err := startGatewayListeners(ctx, pkiMod, gwMod, func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("startGatewayListeners failed: %v", err)
	}
	if len(listeners) != 2 {
		t.Fatalf("expected 2 listeners (quic + yamux), got %d", len(listeners))
	}
	for _, ln := range listeners {
		if ln.Addr() == nil {
			t.Fatal("expected non-nil listener address")
		}
	}

	cancel()
	for _, ln := range listeners {
		if err := ln.Close(); err != nil {
			t.Fatalf("close listener failed: %v", err)
		}
	}
}

func TestValidateProductionConfigFailClosed(t *testing.T) {
	// Non-production allows missing env vars.
	if err := ValidateProductionConfig(func(string) string { return "" }); err != nil {
		t.Fatalf("expected non-production config to pass, got %v", err)
	}

	makeEnv := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}
	validBase := func() map[string]string {
		return map[string]string{
			kernel.IntermindEnvVar:             "production",
			kernel.DatabaseURLEnvVar:           "postgres://user:pass@127.0.0.1:5432/intermind",
			kernel.IntermindAuthSecretEnvVar:   "a9f3e7b1c4d8026f5e1a9c3b7d4e8f02",
			compliance.ComplianceHMACKeyEnvVar: "b8e2d6a0f3c7195e4d0b8a2c6f3e7d19",
			kernel.EventSigningSecretEnvVar:    "c7d1e5f9a2b6084d3c9a7f1b5e2d6c08",
			console.ConsoleChainKeyEnvVar:      "d6c0f4e8b1a5973c2b8f6e0a4d1c5b97",
		}
	}

	// Production (and "prod" alias) missing all required keys -> refused.
	for _, envVal := range []string{"production", "prod", " PROD "} {
		if err := ValidateProductionConfig(makeEnv(map[string]string{
			kernel.IntermindEnvVar: envVal,
		})); err == nil {
			t.Fatalf("expected INTERMIND_ENV=%q config without required keys to fail", envVal)
		}
	}

	// Each required key missing individually -> refused.
	for _, key := range []string{
		kernel.DatabaseURLEnvVar,
		kernel.IntermindAuthSecretEnvVar,
		compliance.ComplianceHMACKeyEnvVar,
		kernel.EventSigningSecretEnvVar,
		console.ConsoleChainKeyEnvVar,
	} {
		env := validBase()
		delete(env, key)
		if err := ValidateProductionConfig(makeEnv(env)); err == nil {
			t.Fatalf("expected production config missing %s to fail", key)
		}
	}

	// Placeholder dev/.env.example secrets, <32-byte secrets, and low-entropy secrets MUST be rejected (H3-03).
	badSecretValues := []string{
		"dev_only_local_auth_secret_override_me",
		"DEV_ONLY_LOCAL_SIGNING_KEY_123456",
		"prefix_dev_only_key_9f8e7d6c5b4a3210",
		"some_prefix_OVERRIDE_ME_suffix_990011",
		"REPLACE_WITH_RANDOM_32BYTE_SECRET_99",
		"replace_with_prod_secret_value_01234",
		"ChangeMe_SuperSecret_Value_123456789",
		"intermind_example_secret_token_99887",
		"default_intermind_secret_key_0123456",
		"super_placeholder_token_9f8e7d6c5b4a",
		"too-short-15byt",
		"short-16-byte-ok",
		"thirty-one-bytes-is-still-short",
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"abababababababababababababababab",
		"12345671234567123456712345671234",
	}
	for _, key := range []string{
		kernel.IntermindAuthSecretEnvVar,
		compliance.ComplianceHMACKeyEnvVar,
		kernel.EventSigningSecretEnvVar,
		console.ConsoleChainKeyEnvVar,
		kernel.GuardAPITokenEnvVar,
	} {
		for _, badVal := range badSecretValues {
			env := validBase()
			env[key] = badVal
			if err := ValidateProductionConfig(makeEnv(env)); err == nil {
				t.Fatalf("expected production config with %s=%q to be rejected", key, badVal)
			}
		}
	}

	// Production with all required strong random secrets passes (including "prod" alias).
	if err := ValidateProductionConfig(makeEnv(validBase())); err != nil {
		t.Fatalf("expected valid production config with strong secrets to pass, got %v", err)
	}
	prodAlias := validBase()
	prodAlias[kernel.IntermindEnvVar] = "prod"
	if err := ValidateProductionConfig(makeEnv(prodAlias)); err != nil {
		t.Fatalf("expected valid prod config with strong secrets to pass, got %v", err)
	}
}

func TestLiveTLSInspectorAndPluginHTTPHealthCheckerWiring(t *testing.T) {
	if isLiveTLSInspectorEnabled(func(string) string { return "" }) {
		t.Fatal("expected live TLS inspector disabled when env unset")
	}
	if isLiveTLSInspectorEnabled(func(string) string { return "false" }) {
		t.Fatal("expected live TLS inspector disabled when env=false")
	}
	if !isLiveTLSInspectorEnabled(func(k string) string {
		if k == nginx.EnvEnableLiveTLSInspector {
			return "true"
		}
		return ""
	}) {
		t.Fatal("expected live TLS inspector enabled when env=true")
	}

	reg := kernel.NewCapabilityRegistry(kernel.NewRoleWorkspaceAuthorizer())
	nginxMod := nginx.New(nil, reg).WithTLSInspector(nginx.NewLiveTLSInspector(3*time.Second, nil))
	if nginxMod == nil {
		t.Fatal("expected nginx module with live TLS inspector")
	}
	pluginMod := plugin.New(nil, reg).WithHTTPHealthChecker(3 * time.Second)
	if pluginMod == nil {
		t.Fatal("expected plugin module with HTTPHealthChecker")
	}
}

func TestConfigureGinMode(t *testing.T) {
	prevMode := gin.Mode()
	defer gin.SetMode(prevMode)

	cases := []struct {
		name         string
		startMode    string
		intermindEnv string
		ginMode      string
		wantMode     string
	}{
		{name: "production_defaults_to_release", startMode: gin.DebugMode, intermindEnv: "production", ginMode: "", wantMode: gin.ReleaseMode},
		{name: "prod_case_insensitive_defaults_to_release", startMode: gin.DebugMode, intermindEnv: "  PROD ", ginMode: "", wantMode: gin.ReleaseMode},
		{name: "production_respects_explicit_debug", startMode: gin.ReleaseMode, intermindEnv: "production", ginMode: gin.DebugMode, wantMode: gin.DebugMode},
		{name: "production_respects_explicit_test", startMode: gin.ReleaseMode, intermindEnv: "production", ginMode: gin.TestMode, wantMode: gin.TestMode},
		{name: "non_prod_preserves_current_mode", startMode: gin.TestMode, intermindEnv: "development", ginMode: "", wantMode: gin.TestMode},
		{name: "non_prod_respects_explicit_release", startMode: gin.TestMode, intermindEnv: "", ginMode: gin.ReleaseMode, wantMode: gin.ReleaseMode},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gin.SetMode(tc.startMode)
			got := configureGinMode(tc.intermindEnv, tc.ginMode)
			if got != tc.wantMode || gin.Mode() != tc.wantMode {
				t.Fatalf("configureGinMode(%q, %q) = %q (gin.Mode()=%q), want %q", tc.intermindEnv, tc.ginMode, got, gin.Mode(), tc.wantMode)
			}
		})
	}
}

func TestLivezUnauthenticatedAndAPIRequiresAuth(t *testing.T) {
	gin.SetMode(gin.TestMode)
	secret := []byte("livez-wiring-test-auth-secret-32")
	reg := kernel.NewCapabilityRegistry(kernel.NewRoleWorkspaceAuthorizer())

	modules := []sliceModule{
		health.New(nil, reg),
		topology.New(nil, kernel.NewInMemoryEventPublisher(), reg),
	}
	router, err := buildRouter(secret, nil, modules)
	if err != nil {
		t.Fatalf("buildRouter failed: %v", err)
	}

	// GET /livez must succeed without any Authorization header.
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/livez", nil)
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected GET /livez without auth to return 200, got %d: %s", w.Code, w.Body.String())
	}
	var livezResp struct {
		Status  string `json:"status"`
		Service string `json:"service"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &livezResp); err != nil {
		t.Fatalf("decode /livez response: %v", err)
	}
	if livezResp.Status != "ok" || livezResp.Service != "intermind-control-plane" || livezResp.Version != "1.26.0" {
		t.Fatalf("unexpected /livez payload: %+v", livezResp)
	}

	// GET /metrics must succeed without auth and return Prometheus exposition format.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/metrics", nil)
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected GET /metrics without auth to return 200, got %d: %s", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); !strings.Contains(ct, "text/plain; version=0.0.4; charset=utf-8") {
		t.Fatalf("unexpected /metrics Content-Type: %q", ct)
	}

	// GET /api/v1/topology/clusters MUST remain behind WorkspaceActorMiddleware (401 without auth).
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/topology/clusters", nil)
	router.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected GET /api/v1/topology/clusters without auth to return 401, got %d: %s", w.Code, w.Body.String())
	}

	// GET /healthz MUST also remain behind WorkspaceActorMiddleware (401 without auth).
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/healthz", nil)
	router.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected GET /healthz without auth to return 401, got %d: %s", w.Code, w.Body.String())
	}
}

func TestRequestIDMiddleware(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(kernel.RequestIDMiddleware())
	r.GET("/ping", func(c *gin.Context) {
		id, ok := kernel.RequestIDFromContext(c.Request.Context())
		if !ok {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "missing request id in context"})
			return
		}
		c.JSON(http.StatusOK, gin.H{"request_id": id})
	})

	isHex32 := func(s string) bool {
		if len(s) != 32 {
			return false
		}
		for i := 0; i < len(s); i++ {
			ch := s[i]
			if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
				return false
			}
		}
		return true
	}

	// Valid incoming X-Request-ID is echoed verbatim and stored in context.
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/ping", nil)
	req.Header.Set(kernel.HeaderRequestID, "req_abc-123.ok")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK || w.Header().Get(kernel.HeaderRequestID) != "req_abc-123.ok" {
		t.Fatalf("expected echoed valid X-Request-ID, got code=%d hdr=%q body=%s", w.Code, w.Header().Get(kernel.HeaderRequestID), w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"req_abc-123.ok"`) {
		t.Fatalf("expected request_id in context, got body=%s", w.Body.String())
	}

	// CRLF/whitespace/invalid/overlong IDs MUST be rejected and replaced with a fresh random hex ID.
	invalidIDs := []string{
		"",
		"bad\r\nX-Injected: true",
		"has space",
		"bad;injection",
		strings.Repeat("a", 129),
	}
	for _, bad := range invalidIDs {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/ping", nil)
		if bad != "" {
			req.Header.Set(kernel.HeaderRequestID, bad)
		}
		r.ServeHTTP(w, req)
		got := w.Header().Get(kernel.HeaderRequestID)
		if w.Code != http.StatusOK || !isHex32(got) || got == bad {
			t.Fatalf("expected fresh 32-hex X-Request-ID for invalid input %q, got code=%d hdr=%q", bad, w.Code, got)
		}
	}
}

func TestMaxBodyBytesMiddlewareRejectsOversizedPayload(t *testing.T) {
	gin.SetMode(gin.TestMode)
	secret := []byte("bodylimit-test-auth-secret-32-by")
	reg := kernel.NewCapabilityRegistry(kernel.NewRoleWorkspaceAuthorizer())
	router, err := buildRouter(secret, nil, []sliceModule{nginx.New(nil, reg)})
	if err != nil {
		t.Fatalf("buildRouter failed: %v", err)
	}

	oversized := bytes.Repeat([]byte("x"), int(maxRequestBodyBytes)+1)
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/nginx/upstreams", bytes.NewReader(oversized))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected HTTP 413 for >1 MiB payload, got %d: %s", w.Code, w.Body.String())
	}
	if w.Header().Get(kernel.HeaderRequestID) == "" {
		t.Fatal("expected X-Request-ID header on 413 response")
	}
	var errResp struct {
		ErrorCode string `json:"error_code"`
		Message   string `json:"message"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("decode 413 body: %v", err)
	}
	if errResp.ErrorCode != "PAYLOAD_TOO_LARGE" || errResp.Message != "request body exceeds maximum allowed size" {
		t.Fatalf("unexpected 413 payload: %+v", errResp)
	}

	// Streaming/unknown Content-Length body is also capped via http.MaxBytesReader.
	r2 := gin.New()
	r2.Use(kernel.MaxBodyBytesMiddleware(16))
	r2.POST("/stream", func(c *gin.Context) {
		_, err := io.ReadAll(c.Request.Body)
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error_code": "PAYLOAD_TOO_LARGE"})
				return
			}
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		c.Status(http.StatusOK)
	})
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/stream", bytes.NewReader(bytes.Repeat([]byte("z"), 32)))
	req.ContentLength = -1
	r2.ServeHTTP(w, req)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected streaming body > limit to fail with 413, got %d: %s", w.Code, w.Body.String())
	}
}

func TestMetricsBoundedUnmatchedCardinality(t *testing.T) {
	gin.SetMode(gin.TestMode)
	secret := []byte("metrics-test-auth-secret-32-byte")
	reg := kernel.NewCapabilityRegistry(kernel.NewRoleWorkspaceAuthorizer())
	router, err := buildRouter(secret, nil, []sliceModule{health.New(nil, reg)})
	if err != nil {
		t.Fatalf("buildRouter failed: %v", err)
	}

	// Hit /livez once.
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/livez", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on /livez, got %d", w.Code)
	}

	// Hit 20 distinct random 404 paths with a valid bearer token.
	tok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: "ws_metrics_01",
		ActorID:     "scanner-test",
		Roles:       []string{"viewer"},
		Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		w := httptest.NewRecorder()
		path := fmt.Sprintf("/scan/nonexistent-random-%d-%d", i, time.Now().UnixNano())
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
		router.ServeHTTP(w, req)
		if w.Code != http.StatusNotFound {
			t.Fatalf("expected 404 on %s, got %d", path, w.Code)
		}
	}

	// Hit 5 distinct random paths without auth (returns 401 via fail-closed NoRoute chain).
	for i := 0; i < 5; i++ {
		w := httptest.NewRecorder()
		path := fmt.Sprintf("/probe/unauth-random-%d-%d", i, time.Now().UnixNano())
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 on unauthenticated %s, got %d", path, w.Code)
		}
	}

	w = httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on /metrics, got %d", w.Code)
	}
	body := w.Body.String()
	if !strings.Contains(body, `intermind_cp_http_requests_total{method="GET",route="/livez",status="200"} 1`) {
		t.Fatalf("expected /livez counter in /metrics, got:\n%s", body)
	}
	if !strings.Contains(body, `intermind_cp_http_requests_total{method="GET",route="unmatched",status="404"} 20`) {
		t.Fatalf("expected bounded unmatched 404 counter=20 in /metrics, got:\n%s", body)
	}
	if !strings.Contains(body, `intermind_cp_http_requests_total{method="GET",route="unmatched",status="401"} 5`) {
		t.Fatalf("expected bounded unmatched 401 counter=5 in /metrics, got:\n%s", body)
	}
	if strings.Contains(body, "/scan/nonexistent-random-") || strings.Contains(body, "/probe/unauth-random-") {
		t.Fatalf("unbounded unmatched path leaked into /metrics:\n%s", body)
	}

	// Direct cardinality cap test on HTTPMetrics(2).
	m := kernel.NewHTTPMetrics(2)
	mr := gin.New()
	mr.Use(m.Middleware())
	for i := 0; i < 5; i++ {
		route := fmt.Sprintf("/r%d", i)
		mr.GET(route, func(c *gin.Context) { c.Status(http.StatusOK) })
		mr.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, route, nil))
	}
	rendered := m.Render()
	if count := strings.Count(rendered, `intermind_cp_http_requests_total{`); count != 2 {
		t.Fatalf("expected strictly 2 series at cap=2, got %d:\n%s", count, rendered)
	}
	if !strings.Contains(rendered, "intermind_cp_http_metrics_dropped_total 3") {
		t.Fatalf("expected dropped_total=3 at cap=2, got:\n%s", rendered)
	}
}
