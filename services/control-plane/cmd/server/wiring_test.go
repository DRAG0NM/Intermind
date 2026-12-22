package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/console"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/database"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/gateway"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/pki"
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
	c, err = buildGuardClientFromEnv(func(string) string { return "tcp://127.0.0.1:50051" })
	if err != nil || c == nil {
		t.Fatalf("expected guard client for valid tcp address, got %v err=%v", c, err)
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
	router.Use(kernel.WorkspaceActorMiddleware(secret, true))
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

	// Database active-queries probe that passes local SQL check must be blocked by remote guard.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/databases/instances", bytes.NewBufferString(`{
		"urn":"urn:db:prod/pg/main",
		"name":"main-pg",
		"engine":"postgres",
		"host":"127.0.0.1",
		"port":5432,
		"credential_ref":"vault:kv/prod/db",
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
		"query":"SELECT pid FROM pg_stat_activity"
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

	// Fail closed when remote guard returns a transport error.
	guard.err = errors.New("connection refused")
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/databases/active-queries", bytes.NewBufferString(`{
		"urn":"urn:db:prod/pg/main",
		"query":"SELECT 1"
	}`))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected fail-closed 403 when guard errors, got %d: %s", w.Code, w.Body.String())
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
