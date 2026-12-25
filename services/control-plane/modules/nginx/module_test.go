package nginx_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx/internal/adapter"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/gin-gonic/gin"
)

type stubConfigTester struct{}

func (stubConfigTester) TestConfigSnippet(_ context.Context, _ string) (bool, string, error) {
	return true, "nginx: configuration file syntax is ok", nil
}

func TestNginxRejectsClientLastTestPassedAndForgedSnapshot(t *testing.T) {
	gin.SetMode(gin.TestMode)
	secret := []byte("nginx-test-auth-secret")
	reg := kernel.NewCapabilityRegistry(kernel.NewRoleWorkspaceAuthorizer())
	mod := nginx.New(nil, reg)

	router := gin.New()
	router.Use(kernel.WorkspaceActorMiddleware(secret, true))
	mod.RegisterRoutes(router)

	tok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: "ws_nginx_01",
		ActorID:     "ops-admin",
		Roles:       []string{"operator"},
		Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Client-supplied last_test_passed=true on Upsert MUST be rejected (400).
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/nginx/upstreams", bytes.NewBufferString(`{
		"urn":"urn:nginx:prod/upstream/edge",
		"name":"edge",
		"last_test_passed":true
	}`))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest || !bytes.Contains(w.Body.Bytes(), []byte("NGINX_CLIENT_TEST_FLAG_FORBIDDEN")) {
		t.Fatalf("expected 400 NGINX_CLIENT_TEST_FLAG_FORBIDDEN when client supplies last_test_passed, got %d: %s", w.Code, w.Body.String())
	}

	// Service-level tests for forged snapshot, snapshot immutability during TestConfig, and honest simulated reload.
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_nginx_01")
	svc := app.NewService(nil)

	if _, err := svc.UpsertUpstream(ctx, app.UpsertUpstreamInput{
		WorkspaceID:    ws,
		URN:            "urn:nginx:prod/upstream/edge",
		Name:           "edge",
		LastTestPassed: true,
	}); !errors.Is(err, app.ErrClientTestFlagRejected) {
		t.Fatalf("expected ErrClientTestFlagRejected, got %v", err)
	}

	uA, err := svc.UpsertUpstream(ctx, app.UpsertUpstreamInput{
		WorkspaceID: ws,
		URN:         "urn:nginx:prod/upstream/a",
		Name:        "a",
	})
	if err != nil {
		t.Fatal(err)
	}
	originalHash := uA.ConfigHash

	uB, err := svc.UpsertUpstream(ctx, app.UpsertUpstreamInput{
		WorkspaceID: ws,
		URN:         "urn:nginx:prod/upstream/b",
		Name:        "b",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Take snapshot BEFORE TestConfig: TestConfig MUST NOT mutate active uA.ConfigHash (H2-04)!
	snapA, err := svc.CreateSnapshot(ctx, ws, uA.URN)
	if err != nil {
		t.Fatal(err)
	}

	testRes, err := svc.TestConfig(ctx, ws, uA.URN, "upstream a { server 10.0.0.1:8080; }")
	if err != nil || !testRes.Passed || !testRes.Simulated {
		t.Fatalf("expected simulated passing test config, got res=%+v err=%v", testRes, err)
	}
	afterTest, err := svc.GetUpstream(ctx, ws, uA.URN)
	if err != nil {
		t.Fatal(err)
	}
	if afterTest.ConfigHash != originalHash {
		t.Fatalf("H2-04 violation: TestConfig mutated active ConfigHash from %q to %q", originalHash, afterTest.ConfigHash)
	}

	// Forged snapshot rejected.
	if _, err := svc.ReloadConfig(ctx, app.ReloadInput{
		WorkspaceID:    ws,
		URN:            uA.URN,
		IdempotencyKey: "reload-forged",
		TargetVersion:  uA.VersionTag(),
		PreSnapshotID:  "nginx-snap-forged",
	}); !errors.Is(err, app.ErrSnapshotInvalid) {
		t.Fatalf("expected ErrSnapshotInvalid for forged snapshot, got %v", err)
	}

	// Cross-target snapshot rejected.
	snapB, err := svc.CreateSnapshot(ctx, ws, uB.URN)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ReloadConfig(ctx, app.ReloadInput{
		WorkspaceID:    ws,
		URN:            uA.URN,
		IdempotencyKey: "reload-cross",
		TargetVersion:  uA.VersionTag(),
		PreSnapshotID:  snapB.SnapshotID,
	}); !errors.Is(err, app.ErrSnapshotInvalid) {
		t.Fatalf("expected ErrSnapshotInvalid for cross-target snapshot, got %v", err)
	}

	// Even with live nginx -t ConfigTester attached (but no live ConfigReloader),
	// ReloadConfig MUST honestly report simulated=true, applied=false, syntax_validated=true!
	svc.WithConfigTester(stubConfigTester{})
	reloadRes, err := svc.ReloadConfig(ctx, app.ReloadInput{
		WorkspaceID:    ws,
		URN:            uA.URN,
		ConfigSnippet:  "upstream a { server 10.0.0.2:8080; }",
		IdempotencyKey: "reload-ok",
		TargetVersion:  uA.VersionTag(),
		PreSnapshotID:  snapA.SnapshotID,
	})
	if err != nil || !reloadRes.Simulated || reloadRes.Applied || !reloadRes.SyntaxValidated || reloadRes.Status != "simulated" {
		t.Fatalf("expected honest simulated=true applied=false syntax_validated=true status=simulated, got res=%+v err=%v", reloadRes, err)
	}

	// Same idempotency key with different config snippet returns ErrIdempotencyConflict.
	if _, err := svc.ReloadConfig(ctx, app.ReloadInput{
		WorkspaceID:    ws,
		URN:            uA.URN,
		ConfigSnippet:  "upstream a { server 10.0.0.9:8080; }",
		IdempotencyKey: "reload-ok",
		TargetVersion:  uA.VersionTag(),
		PreSnapshotID:  snapA.SnapshotID,
	}); !errors.Is(err, app.ErrIdempotencyConflict) {
		t.Fatalf("expected ErrIdempotencyConflict, got %v", err)
	}
}

type stubTLSInspector struct {
	calls int
}

func (s *stubTLSInspector) InspectCertExpiry(_ context.Context, upstreamURN, _, serverName string) (domain.CertExpiryInfo, error) {
	s.calls++
	return domain.CertExpiryInfo{
		UpstreamURN:   upstreamURN,
		ServerName:    serverName,
		CertSubject:   "CN=" + serverName,
		ExpiresAt:     time.Now().UTC().Add(45 * 24 * time.Hour),
		DaysRemaining: 45,
		State:         "ok",
	}, nil
}

func TestNginxBoundedSnapshotsAndLiveTLSInspector(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_nginx_bound")
	insp := &stubTLSInspector{}
	svc := app.NewService(nil).WithCapacityLimits(2, 2).WithTLSInspector(insp)

	u, err := svc.UpsertUpstream(ctx, app.UpsertUpstreamInput{
		WorkspaceID: ws,
		URN:         "urn:nginx:prod/upstream/tls",
		Name:        "tls-edge",
		VHosts: []domain.VHost{
			{ServerName: "edge.example.com", ListenPort: 443, TLSEnabled: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Live TLS inspector is invoked for TLS vhosts.
	certs, err := svc.InspectCertificates(ctx, ws, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if insp.calls != 1 || len(certs) != 1 || certs[0].CertSubject != "CN=edge.example.com" {
		t.Fatalf("expected live TLS inspector result, calls=%d certs=%+v", insp.calls, certs)
	}

	// Creating 3 snapshots with cap=2 evicts snapshot #1.
	snap1, err := svc.CreateSnapshot(ctx, ws, u.URN)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateSnapshot(ctx, ws, u.URN); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateSnapshot(ctx, ws, u.URN); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ReloadConfig(ctx, app.ReloadInput{
		WorkspaceID:    ws,
		URN:            u.URN,
		ConfigSnippet:  "upstream tls-edge { server 10.0.0.1:8080; }",
		IdempotencyKey: "evicted-snap-test",
		TargetVersion:  u.VersionTag(),
		PreSnapshotID:  snap1.SnapshotID,
	}); !errors.Is(err, app.ErrSnapshotInvalid) {
		t.Fatalf("expected evicted oldest snapshot to fail with ErrSnapshotInvalid, got %v", err)
	}
}

func TestNginxConfigureFromEnvAtomicApplyAndRollback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell mock script test runs on POSIX/Linux")
	}

	dir := t.TempDir()
	confDir := filepath.Join(dir, "conf.d")
	if err := os.Mkdir(confDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mockBin := filepath.Join(dir, "mock-nginx")
	script := `#!/bin/sh
if [ "$1" = "-t" ] && [ "$2" = "-c" ]; then
  echo "nginx: test ok" >&2
  exit 0
fi
if [ "$1" = "-s" ] && [ "$2" = "reload" ]; then
  echo "nginx: reloaded" >&2
  exit 0
fi
exit 1
`
	if err := os.WriteFile(mockBin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	env := map[string]string{
		adapter.EnvNginxBin:       mockBin,
		adapter.EnvNginxConfigDir: confDir,
	}
	reg := kernel.NewCapabilityRegistry(kernel.NewRoleWorkspaceAuthorizer())
	mod := nginx.New(nil, reg)
	configured, err := mod.ConfigureFromEnv(func(k string) string { return env[k] })
	if err != nil || !configured {
		t.Fatalf("expected ConfigureFromEnv to succeed with NGINX_CONFIG_DIR, got configured=%v err=%v", configured, err)
	}

	// Verify active path via reloader helper.
	reloader, err := adapter.NewAtomicFileNginxReloaderFromEnv(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	urn := "urn:nginx:prod/upstream/live-edge"
	activePath, err := reloader.ConfigPathForUpstream(urn)
	if err != nil {
		t.Fatal(err)
	}

	// Exercise module HTTP routes end-to-end: Upsert -> Snapshot -> Reload v1 -> Snapshot(v1) -> Reload v2 -> Snapshot(v2) -> Rollback v1.
	gin.SetMode(gin.TestMode)
	secret := []byte("nginx-live-reload-test-secret-32")
	router := gin.New()
	router.Use(kernel.WorkspaceActorMiddleware(secret, true), kernel.HTTPRBACMiddleware())
	mod.RegisterRoutes(router)

	tok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: "ws_nginx_live",
		ActorID:     "ops-admin",
		Roles:       []string{"operator"},
		Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Verify via service wired inside Module using ConfigureFromEnv.
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_nginx_live")
	svc := app.NewService(nil)
	tester, err := adapter.NewNginxConfigTesterFromEnv(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	svc.WithConfigTester(tester).WithConfigReloader(reloader)

	u, err := svc.UpsertUpstream(ctx, app.UpsertUpstreamInput{
		WorkspaceID: ws,
		URN:         urn,
		Name:        "live-edge",
	})
	if err != nil {
		t.Fatal(err)
	}

	v1 := "upstream live_edge { server 10.0.1.1:8080; }\n"
	v2 := "upstream live_edge { server 10.0.2.2:8080; }\n"

	// 1. Apply v1 live.
	snap0, err := svc.CreateSnapshot(ctx, ws, urn)
	if err != nil {
		t.Fatal(err)
	}
	res1, err := svc.ReloadConfig(ctx, app.ReloadInput{
		WorkspaceID:    ws,
		URN:            urn,
		ConfigSnippet:  v1,
		IdempotencyKey: "apply-v1",
		TargetVersion:  u.VersionTag(),
		PreSnapshotID:  snap0.SnapshotID,
	})
	if err != nil || res1.Simulated || !res1.Applied || res1.Status != "ok" {
		t.Fatalf("expected live apply v1 simulated=false applied=true status=ok, got res=%+v err=%v", res1, err)
	}
	if got, _ := os.ReadFile(activePath); string(got) != v1 {
		t.Fatalf("expected v1 bytes on disk, got %q", string(got))
	}

	// 2. Create snapshot of v1 (captures exact v1 ConfigSnippet!).
	snapV1, err := svc.CreateSnapshot(ctx, ws, urn)
	if err != nil {
		t.Fatal(err)
	}
	if snapV1.ConfigSnippet != v1 {
		t.Fatalf("expected snapV1.ConfigSnippet to store exact v1 bytes, got %q", snapV1.ConfigSnippet)
	}

	// 3. Apply v2 live.
	res2, err := svc.ReloadConfig(ctx, app.ReloadInput{
		WorkspaceID:    ws,
		URN:            urn,
		ConfigSnippet:  v2,
		IdempotencyKey: "apply-v2",
		TargetVersion:  res1.Upstream.VersionTag(),
		PreSnapshotID:  snapV1.SnapshotID,
	})
	if err != nil || res2.Simulated || !res2.Applied || !strings.Contains(res2.TestMessage, activePath) {
		t.Fatalf("expected live apply v2 with active path in message, got res=%+v err=%v", res2, err)
	}
	if got, _ := os.ReadFile(activePath); string(got) != v2 {
		t.Fatalf("expected v2 bytes on disk, got %q", string(got))
	}

	// 4. Snapshot v2, then rollback to v1 using snapV1.ConfigSnippet.
	snapV2, err := svc.CreateSnapshot(ctx, ws, urn)
	if err != nil {
		t.Fatal(err)
	}
	rbRes, err := svc.ReloadConfig(ctx, app.ReloadInput{
		WorkspaceID:    ws,
		URN:            urn,
		ConfigSnippet:  snapV1.ConfigSnippet,
		IdempotencyKey: "rollback-to-v1",
		TargetVersion:  res2.Upstream.VersionTag(),
		PreSnapshotID:  snapV2.SnapshotID,
	})
	if err != nil || rbRes.Simulated || !rbRes.Applied || rbRes.Status != "ok" {
		t.Fatalf("expected live rollback simulated=false applied=true status=ok, got res=%+v err=%v", rbRes, err)
	}
	if got, _ := os.ReadFile(activePath); string(got) != v1 {
		t.Fatalf("expected exact original v1 bytes restored on disk, got %q", string(got))
	}

	// 5. Verify Module HTTP endpoint also returns simulated=false and applied=true when NGINX_CONFIG_DIR is set.
	post := func(path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(body))
		req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(w, req)
		return w
	}
	if w := post("/api/v1/nginx/upstreams", `{"urn":"urn:nginx:prod/upstream/http-edge","name":"http-edge"}`); w.Code != http.StatusOK {
		t.Fatalf("upsert failed: %d %s", w.Code, w.Body.String())
	}
	wSnap := post("/api/v1/nginx/config/snapshot", `{"urn":"urn:nginx:prod/upstream/http-edge"}`)
	if wSnap.Code != http.StatusOK {
		t.Fatalf("snapshot failed: %d %s", wSnap.Code, wSnap.Body.String())
	}
	var snapResp struct {
		SnapshotID string `json:"snapshot_id"`
	}
	if err := json.Unmarshal(wSnap.Body.Bytes(), &snapResp); err != nil {
		t.Fatal(err)
	}
	wReload := post("/api/v1/nginx/config/reload", `{"urn":"urn:nginx:prod/upstream/http-edge","config_snippet":"upstream http_edge { server 10.0.9.9:8080; }\n","idempotency_key":"http-live-1","target_version":"v1","pre_snapshot_id":"`+snapResp.SnapshotID+`"}`)
	if wReload.Code != http.StatusOK {
		t.Fatalf("reload failed: %d %s", wReload.Code, wReload.Body.String())
	}
	if !bytes.Contains(wReload.Body.Bytes(), []byte(`"simulated":false`)) || !bytes.Contains(wReload.Body.Bytes(), []byte(`"applied":true`)) {
		t.Fatalf("expected HTTP reload response to report simulated=false and applied=true, got: %s", wReload.Body.String())
	}
}

func TestNginxUpsertBaselineSnippetAndOnDiskSnapshotRollback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell mock script test runs on POSIX/Linux")
	}

	dir := t.TempDir()
	confDir := filepath.Join(dir, "conf.d")
	if err := os.Mkdir(confDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mockBin := filepath.Join(dir, "mock-nginx")
	script := `#!/bin/sh
if [ "$1" = "-t" ] && [ "$2" = "-c" ]; then
  echo "nginx: test ok" >&2
  exit 0
fi
if [ "$1" = "-s" ] && [ "$2" = "reload" ]; then
  echo "nginx: reloaded" >&2
  exit 0
fi
exit 1
`
	if err := os.WriteFile(mockBin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	env := map[string]string{
		adapter.EnvNginxBin:       mockBin,
		adapter.EnvNginxConfigDir: confDir,
	}
	getenv := func(k string) string { return env[k] }
	reloader, err := adapter.NewAtomicFileNginxReloaderFromEnv(getenv)
	if err != nil {
		t.Fatal(err)
	}

	// Case A (HTTP end-to-end): UpsertUpstream(config_snippet=v1) -> CreateSnapshot -> ReloadConfig(v2) -> Rollback(v1).
	reg := kernel.NewCapabilityRegistry(kernel.NewRoleWorkspaceAuthorizer())
	mod := nginx.New(nil, reg)
	if configured, err := mod.ConfigureFromEnv(getenv); err != nil || !configured {
		t.Fatalf("ConfigureFromEnv failed: configured=%v err=%v", configured, err)
	}

	gin.SetMode(gin.TestMode)
	secret := []byte("nginx-baseline-snippet-secret-32")
	router := gin.New()
	router.Use(kernel.WorkspaceActorMiddleware(secret, true), kernel.HTTPRBACMiddleware())
	mod.RegisterRoutes(router)

	tok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: "ws_nginx_base",
		ActorID:     "ops-admin",
		Roles:       []string{"operator"},
		Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	post := func(path string, payload map[string]any) *httptest.ResponseRecorder {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(w, req)
		return w
	}

	urn := "urn:nginx:prod/upstream/baseline-edge"
	v1 := "upstream baseline_edge { server 10.10.1.1:8080; }\n"
	v2 := "upstream baseline_edge { server 10.10.2.2:8080; }\n"
	activePath, err := reloader.ConfigPathForUpstream(urn)
	if err != nil {
		t.Fatal(err)
	}

	if w := post("/api/v1/nginx/upstreams", map[string]any{
		"urn":            urn,
		"name":           "baseline-edge",
		"config_snippet": v1,
	}); w.Code != http.StatusOK {
		t.Fatalf("upsert baseline failed: %d %s", w.Code, w.Body.String())
	}

	wSnap1 := post("/api/v1/nginx/config/snapshot", map[string]any{"urn": urn})
	if wSnap1.Code != http.StatusOK {
		t.Fatalf("snapshot v1 failed: %d %s", wSnap1.Code, wSnap1.Body.String())
	}
	var snap1 struct {
		SnapshotID    string `json:"snapshot_id"`
		ConfigSnippet string `json:"config_snippet"`
	}
	if err := json.Unmarshal(wSnap1.Body.Bytes(), &snap1); err != nil {
		t.Fatal(err)
	}
	if snap1.ConfigSnippet != v1 {
		t.Fatalf("expected snapshot v1 to capture baseline snippet %q, got %q", v1, snap1.ConfigSnippet)
	}

	wReload2 := post("/api/v1/nginx/config/reload", map[string]any{
		"urn":             urn,
		"config_snippet":  v2,
		"idempotency_key": "base-reload-v2",
		"target_version":  "v1",
		"pre_snapshot_id": snap1.SnapshotID,
	})
	if wReload2.Code != http.StatusOK {
		t.Fatalf("reload v2 failed: %d %s", wReload2.Code, wReload2.Body.String())
	}
	if !bytes.Contains(wReload2.Body.Bytes(), []byte(`"simulated":false`)) || !bytes.Contains(wReload2.Body.Bytes(), []byte(`"applied":true`)) {
		t.Fatalf("expected live reload v2 simulated=false applied=true, got: %s", wReload2.Body.String())
	}
	if got, _ := os.ReadFile(activePath); string(got) != v2 {
		t.Fatalf("expected v2 on disk, got %q", string(got))
	}

	wSnap2 := post("/api/v1/nginx/config/snapshot", map[string]any{"urn": urn})
	if wSnap2.Code != http.StatusOK {
		t.Fatalf("snapshot v2 failed: %d %s", wSnap2.Code, wSnap2.Body.String())
	}
	var snap2 struct {
		SnapshotID string `json:"snapshot_id"`
	}
	if err := json.Unmarshal(wSnap2.Body.Bytes(), &snap2); err != nil {
		t.Fatal(err)
	}

	wRollback := post("/api/v1/nginx/config/reload", map[string]any{
		"urn":             urn,
		"config_snippet":  snap1.ConfigSnippet,
		"idempotency_key": "base-rollback-v1",
		"target_version":  "v2",
		"pre_snapshot_id": snap2.SnapshotID,
	})
	if wRollback.Code != http.StatusOK {
		t.Fatalf("rollback v1 failed: %d %s", wRollback.Code, wRollback.Body.String())
	}
	if got, _ := os.ReadFile(activePath); string(got) != v1 {
		t.Fatalf("expected exact v1 restored on disk, got %q", string(got))
	}

	// Case B (on-disk fallback): file already exists on disk before UpsertUpstream(without config_snippet).
	diskURN := "urn:nginx:prod/upstream/preexisting-disk"
	diskV1 := "upstream preexisting_disk { server 10.20.1.1:8080; }\n"
	diskV2 := "upstream preexisting_disk { server 10.20.2.2:8080; }\n"
	diskPath, err := reloader.ConfigPathForUpstream(diskURN)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(diskPath, []byte(diskV1), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_nginx_disk")
	tester, err := adapter.NewNginxConfigTesterFromEnv(getenv)
	if err != nil {
		t.Fatal(err)
	}
	svc := app.NewService(nil).WithConfigTester(tester).WithConfigReloader(reloader)
	u, err := svc.UpsertUpstream(ctx, app.UpsertUpstreamInput{
		WorkspaceID: ws,
		URN:         diskURN,
		Name:        "preexisting-disk",
	})
	if err != nil {
		t.Fatal(err)
	}
	diskSnap1, err := svc.CreateSnapshot(ctx, ws, diskURN)
	if err != nil {
		t.Fatal(err)
	}
	if diskSnap1.ConfigSnippet != diskV1 {
		t.Fatalf("expected CreateSnapshot to read pre-existing on-disk v1 %q, got %q", diskV1, diskSnap1.ConfigSnippet)
	}
	resV2, err := svc.ReloadConfig(ctx, app.ReloadInput{
		WorkspaceID:    ws,
		URN:            diskURN,
		ConfigSnippet:  diskV2,
		IdempotencyKey: "disk-v2",
		TargetVersion:  u.VersionTag(),
		PreSnapshotID:  diskSnap1.SnapshotID,
	})
	if err != nil || resV2.Simulated || !resV2.Applied {
		t.Fatalf("expected live disk v2 reload, got res=%+v err=%v", resV2, err)
	}
	diskSnap2, err := svc.CreateSnapshot(ctx, ws, diskURN)
	if err != nil {
		t.Fatal(err)
	}
	rbRes, err := svc.ReloadConfig(ctx, app.ReloadInput{
		WorkspaceID:    ws,
		URN:            diskURN,
		ConfigSnippet:  diskSnap1.ConfigSnippet,
		IdempotencyKey: "disk-rollback-v1",
		TargetVersion:  resV2.Upstream.VersionTag(),
		PreSnapshotID:  diskSnap2.SnapshotID,
	})
	if err != nil || rbRes.Simulated || !rbRes.Applied {
		t.Fatalf("expected live disk rollback to v1, got res=%+v err=%v", rbRes, err)
	}
	if got, _ := os.ReadFile(diskPath); string(got) != diskV1 {
		t.Fatalf("expected exact pre-existing diskV1 restored on disk, got %q", string(got))
	}
}
