package app_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

type fakeConfigTester struct {
	mu      sync.Mutex
	calls   int
	passed  bool
	message string
	err     error
}

func (f *fakeConfigTester) TestConfigSnippet(_ context.Context, _ string) (bool, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.passed, f.message, f.err
}

type fakeConfigReloader struct {
	mu          sync.Mutex
	calls       int
	message     string
	err         error
	hasSyntax   bool
	diskConfigs map[string]string
}

func (f *fakeConfigReloader) ApplyAndReload(_ context.Context, _, _ string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.message, f.err
}

func (f *fakeConfigReloader) ReadActiveConfig(urn string) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.diskConfigs[urn]
	return s, ok, nil
}

func (f *fakeConfigReloader) HasSyntaxValidator() bool {
	return f.hasSyntax
}

type fakeTLSInspector struct {
	info domain.CertExpiryInfo
	err  error
}

func (f *fakeTLSInspector) InspectCertExpiry(_ context.Context, _, _, _ string) (domain.CertExpiryInfo, error) {
	return f.info, f.err
}

func TestServiceUpsertListAndBounds(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_nginx_01")
	svc := app.NewService(nil).WithMaxInMemoryUpstreams(2)

	// Reject client-supplied last_test_passed=true.
	if _, err := svc.UpsertUpstream(ctx, app.UpsertUpstreamInput{
		WorkspaceID:    ws,
		URN:            "urn:nginx:prod/api",
		Name:           "api",
		LastTestPassed: true,
	}); !errors.Is(err, app.ErrClientTestFlagRejected) {
		t.Fatalf("expected ErrClientTestFlagRejected, got %v", err)
	}

	// Reject oversized config snippet.
	oversized := strings.Repeat("a", app.MaxConfigSnippetBytes+1)
	if _, err := svc.UpsertUpstream(ctx, app.UpsertUpstreamInput{
		WorkspaceID:   ws,
		URN:           "urn:nginx:prod/api",
		Name:          "api",
		ConfigSnippet: oversized,
	}); !errors.Is(err, app.ErrConfigSnippetTooLarge) {
		t.Fatalf("expected ErrConfigSnippetTooLarge, got %v", err)
	}

	snippet := "upstream api { server 10.0.0.1:8080; }"
	sum := sha256.Sum256([]byte(snippet))
	wantHash := hex.EncodeToString(sum[:])

	u1, err := svc.UpsertUpstream(ctx, app.UpsertUpstreamInput{
		WorkspaceID:   ws,
		URN:           "urn:nginx:prod/b",
		Name:          "b",
		ConfigSnippet: snippet,
	})
	if err != nil {
		t.Fatalf("UpsertUpstream b failed: %v", err)
	}
	if u1.Version != 1 || u1.ConfigHash != wantHash {
		t.Fatalf("unexpected v1 upstream: %+v", u1)
	}
	u1v2, err := svc.UpsertUpstream(ctx, app.UpsertUpstreamInput{
		WorkspaceID:   ws,
		URN:           "urn:nginx:prod/b",
		Name:          "b",
		ConfigSnippet: snippet,
	})
	if err != nil || u1v2.Version != 2 {
		t.Fatalf("expected version bump to 2, got %+v err=%v", u1v2, err)
	}

	if _, err := svc.UpsertUpstream(ctx, app.UpsertUpstreamInput{WorkspaceID: ws, URN: "urn:nginx:prod/a", Name: "a"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UpsertUpstream(ctx, app.UpsertUpstreamInput{WorkspaceID: ws, URN: "urn:nginx:prod/c", Name: "c"}); err != nil {
		t.Fatal(err)
	}

	items, err := svc.ListUpstreams(ctx, ws)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 || items[0].URN != "urn:nginx:prod/a" || items[1].URN != "urn:nginx:prod/c" {
		t.Fatalf("expected oldest upstream evicted and sorted [a, c], got %+v", items)
	}
	if _, err := svc.GetUpstream(ctx, ws, "urn:nginx:prod/b"); !errors.Is(err, app.ErrUpstreamNotFound) {
		t.Fatalf("expected evicted upstream ErrUpstreamNotFound, got %v", err)
	}
	if _, err := svc.GetUpstream(ctx, "bad ws", "urn:nginx:prod/a"); err == nil {
		t.Fatal("expected error for invalid workspace_id")
	}
}

func TestServiceInspectCertificates(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_nginx_01")
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

	liveInfo := domain.CertExpiryInfo{
		UpstreamURN:   "urn:nginx:prod/api",
		ServerName:    "api.example.com",
		CertSubject:   "CN=live",
		ExpiresAt:     now.Add(60 * 24 * time.Hour),
		DaysRemaining: 60,
		State:         "ok",
	}
	svc := app.NewService(nil).WithTLSInspector(&fakeTLSInspector{info: liveInfo})
	_, err := svc.UpsertUpstream(ctx, app.UpsertUpstreamInput{
		WorkspaceID: ws,
		URN:         "urn:nginx:prod/api",
		Name:        "api",
		VHosts: []domain.VHost{
			{ServerName: "plain.example.com", ListenPort: 80, TLSEnabled: false},
			{ServerName: "api.example.com", ListenPort: 443, TLSEnabled: true, CertExpiresAt: now.Add(5 * 24 * time.Hour)},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	certs, err := svc.InspectCertificates(ctx, ws, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 1 || certs[0].CertSubject != "CN=live" {
		t.Fatalf("expected live TLS inspector result, got %+v", certs)
	}

	// Falls back to static expiry metadata when inspector fails.
	svc.WithTLSInspector(&fakeTLSInspector{err: errors.New("dial refused")})
	certs, err = svc.InspectCertificates(ctx, ws, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 1 || certs[0].State != "critical" {
		t.Fatalf("expected fallback critical state, got %+v", certs)
	}
}

func TestServiceTestConfigReloadIdempotencyAndRollbackSemantics(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_nginx_01")
	urn := "urn:nginx:prod/edge"
	initialSnippet := "upstream edge { server 10.0.0.1:8080; }"
	nextSnippet := "upstream edge { server 10.0.0.2:8080; }"

	tester := &fakeConfigTester{passed: true, message: "nginx: syntax ok"}
	reloader := &fakeConfigReloader{
		message:     "reloaded ok",
		hasSyntax:   true,
		diskConfigs: map[string]string{urn: initialSnippet},
	}
	svc := app.NewService(nil).WithCapacityLimits(4, 4).WithConfigTester(tester).WithConfigReloader(reloader)

	u, err := svc.UpsertUpstream(ctx, app.UpsertUpstreamInput{
		WorkspaceID: ws,
		URN:         urn,
		Name:        "edge",
	})
	if err != nil {
		t.Fatal(err)
	}
	origHash := u.ConfigHash

	// TestConfig must NOT mutate active ConfigHash.
	testRes, err := svc.TestConfig(ctx, ws, urn, nextSnippet)
	if err != nil {
		t.Fatalf("TestConfig failed: %v", err)
	}
	if !testRes.Passed || testRes.Simulated || testRes.ConfigHash == origHash {
		t.Fatalf("unexpected TestConfig result: %+v", testRes)
	}
	afterTest, _ := svc.GetUpstream(ctx, ws, urn)
	if afterTest.ConfigHash != origHash || !afterTest.LastTestPassed {
		t.Fatalf("expected ConfigHash unchanged after TestConfig, got %+v", afterTest)
	}

	// Oversized snippet rejected in TestConfig and ReloadConfig.
	oversized := strings.Repeat("x", app.MaxConfigSnippetBytes+1)
	if _, err := svc.TestConfig(ctx, ws, urn, oversized); !errors.Is(err, app.ErrConfigSnippetTooLarge) {
		t.Fatalf("expected ErrConfigSnippetTooLarge in TestConfig, got %v", err)
	}
	if _, err := svc.ReloadConfig(ctx, app.ReloadInput{WorkspaceID: ws, URN: urn, ConfigSnippet: oversized}); !errors.Is(err, app.ErrConfigSnippetTooLarge) {
		t.Fatalf("expected ErrConfigSnippetTooLarge in ReloadConfig, got %v", err)
	}

	// Snapshot reads fallback from ConfigReader when active snippet not cached in memory.
	snap, err := svc.CreateSnapshot(ctx, ws, urn)
	if err != nil {
		t.Fatalf("CreateSnapshot failed: %v", err)
	}
	if snap.ConfigSnippet != initialSnippet {
		t.Fatalf("expected snapshot config from disk ConfigReader, got %q", snap.ConfigSnippet)
	}

	// Dry-run succeeds without snapshot and does NOT invoke reloader.
	dry, err := svc.ReloadConfig(ctx, app.ReloadInput{
		WorkspaceID:    ws,
		URN:            urn,
		ConfigSnippet:  nextSnippet,
		IdempotencyKey: "dry-1",
		TargetVersion:  "v1",
		DryRun:         true,
	})
	if err != nil || dry.Status != "dry_run_ok" || dry.Applied || reloader.calls != 0 {
		t.Fatalf("unexpected dry run result: %+v err=%v reloaderCalls=%d", dry, err, reloader.calls)
	}

	// Unknown snapshot rejected.
	if _, err := svc.ReloadConfig(ctx, app.ReloadInput{
		WorkspaceID:    ws,
		URN:            urn,
		ConfigSnippet:  nextSnippet,
		IdempotencyKey: "bad-snap",
		TargetVersion:  "v1",
		PreSnapshotID:  "missing",
	}); !errors.Is(err, app.ErrSnapshotInvalid) {
		t.Fatalf("expected ErrSnapshotInvalid, got %v", err)
	}

	// Missing snapshot rejected on live reload.
	if _, err := svc.ReloadConfig(ctx, app.ReloadInput{
		WorkspaceID:    ws,
		URN:            urn,
		ConfigSnippet:  nextSnippet,
		IdempotencyKey: "no-snap",
		TargetVersion:  "v1",
	}); !errors.Is(err, app.ErrPreSnapshotRequired) {
		t.Fatalf("expected ErrPreSnapshotRequired, got %v", err)
	}

	// Version conflict rejected.
	if _, err := svc.ReloadConfig(ctx, app.ReloadInput{
		WorkspaceID:    ws,
		URN:            urn,
		ConfigSnippet:  nextSnippet,
		IdempotencyKey: "bad-ver",
		TargetVersion:  "v99",
		PreSnapshotID:  snap.SnapshotID,
	}); !errors.Is(err, app.ErrVersionConflict) {
		t.Fatalf("expected ErrVersionConflict, got %v", err)
	}

	// Reloader error leaves version and ConfigHash intact (rollback/atomicity).
	reloader.err = errors.New("reload signal failed")
	if _, err := svc.ReloadConfig(ctx, app.ReloadInput{
		WorkspaceID:    ws,
		URN:            urn,
		ConfigSnippet:  nextSnippet,
		IdempotencyKey: "fail-1",
		TargetVersion:  "v1",
		PreSnapshotID:  snap.SnapshotID,
	}); err == nil {
		t.Fatal("expected error when reloader fails")
	}
	stillV1, _ := svc.GetUpstream(ctx, ws, urn)
	if stillV1.Version != 1 || stillV1.ConfigHash != origHash {
		t.Fatalf("expected upstream unchanged after failed reload, got %+v", stillV1)
	}

	// Live reload succeeds, bumps version, and updates ConfigHash.
	reloader.err = nil
	reloader.calls = 0
	liveIn := app.ReloadInput{
		WorkspaceID:    ws,
		URN:            urn,
		ConfigSnippet:  nextSnippet,
		IdempotencyKey: "idem-1",
		TargetVersion:  "v1",
		PreSnapshotID:  snap.SnapshotID,
	}
	res, err := svc.ReloadConfig(ctx, liveIn)
	if err != nil {
		t.Fatalf("live ReloadConfig failed: %v", err)
	}
	if res.Status != "ok" || !res.Applied || res.Simulated || !res.SyntaxValidated || res.Replayed || res.Upstream.Version != 2 {
		t.Fatalf("unexpected live reload result: %+v", res)
	}
	if reloader.calls != 1 {
		t.Fatalf("expected 1 reloader call, got %d", reloader.calls)
	}

	// Idempotency replay returns cached result without calling reloader again.
	replay, err := svc.ReloadConfig(ctx, liveIn)
	if err != nil {
		t.Fatalf("idempotency replay failed: %v", err)
	}
	if !replay.Replayed || replay.Upstream.Version != 2 || reloader.calls != 1 {
		t.Fatalf("unexpected replay result: %+v reloaderCalls=%d", replay, reloader.calls)
	}

	// Idempotency conflict when reusing key with different snippet.
	conflictIn := liveIn
	conflictIn.ConfigSnippet = "upstream edge { server 10.0.0.9:8080; }"
	if _, err := svc.ReloadConfig(ctx, conflictIn); !errors.Is(err, app.ErrIdempotencyConflict) {
		t.Fatalf("expected ErrIdempotencyConflict, got %v", err)
	}

	// Stale snapshot from v1 rejected now that upstream is v2.
	if _, err := svc.ReloadConfig(ctx, app.ReloadInput{
		WorkspaceID:    ws,
		URN:            urn,
		ConfigSnippet:  nextSnippet,
		IdempotencyKey: "stale-snap",
		TargetVersion:  "v2",
		PreSnapshotID:  snap.SnapshotID,
	}); !errors.Is(err, app.ErrSnapshotInvalid) {
		t.Fatalf("expected ErrSnapshotInvalid for stale snapshot, got %v", err)
	}
}
