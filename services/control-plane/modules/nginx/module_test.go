package nginx_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx"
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
