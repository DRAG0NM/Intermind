package app_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/console/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/console/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

type stubGuard struct {
	shellDec kernel.GuardDecision
	shellErr error
	sqlDec   kernel.GuardDecision
	sqlErr   error
}

func (g *stubGuard) CheckShell(_ context.Context, _ string) (kernel.GuardDecision, error) {
	return g.shellDec, g.shellErr
}

func (g *stubGuard) CheckSQL(_ context.Context, _ string) (kernel.GuardDecision, error) {
	return g.sqlDec, g.sqlErr
}

func (g *stubGuard) Redact(_ context.Context, text string) (string, error) {
	return text, nil
}

func TestNewServiceWithEnvProductionRequiresKey(t *testing.T) {
	_, err := app.NewServiceWithEnv(nil, func(k string) string {
		if k == kernel.IntermindEnvVar {
			return "production"
		}
		return ""
	})
	if !errors.Is(err, app.ErrChainKeyMissing) {
		t.Fatalf("expected ErrChainKeyMissing in production, got %v", err)
	}

	svc, err := app.NewServiceWithEnv(nil, func(k string) string {
		switch k {
		case kernel.IntermindEnvVar:
			return "production"
		case app.ConsoleChainKeyEnvVar:
			return "prod-console-hmac-key-0123456789"
		default:
			return ""
		}
	})
	if err != nil || svc == nil {
		t.Fatalf("expected service creation to succeed with key, got err=%v", err)
	}

	if err := svc.ConfigureChainKeyFromEnv(func(k string) string {
		if k == kernel.IntermindEnvVar {
			return "prod"
		}
		return ""
	}); !errors.Is(err, app.ErrChainKeyMissing) {
		t.Fatalf("expected ConfigureChainKeyFromEnv to fail closed in prod, got %v", err)
	}
}

func TestConsoleSessionLifecycleAndTranscriptChain(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_console_01")
	svc := app.NewService(nil).WithChainKey([]byte("console-test-hmac-key-0123456789"))

	sess, err := svc.CreateSession(ctx, app.CreateSessionInput{
		WorkspaceID: ws,
		TargetURN:   "urn:intermind:host:web-01",
		ActorID:     "alice",
		Kind:        domain.KindSSHReadOnly,
	})
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}
	if sess.Status != domain.StatusActive || !sess.ReadOnly {
		t.Fatalf("unexpected initial session state: %+v", sess)
	}

	got, err := svc.GetSession(ctx, ws, sess.ID)
	if err != nil {
		t.Fatalf("GetSession failed: %v", err)
	}
	if got.ID != sess.ID || got.TranscriptHash != sess.TranscriptHash {
		t.Fatalf("GetSession mismatch: got=%+v want=%+v", got, sess)
	}

	// Second session to verify ListSessions ordering (newest first).
	sess2, err := svc.CreateSession(ctx, app.CreateSessionInput{
		WorkspaceID: ws,
		TargetURN:   "urn:intermind:db:pg-01",
		ActorID:     "bob",
		Kind:        domain.KindSQLWorkbench,
	})
	if err != nil {
		t.Fatalf("second CreateSession failed: %v", err)
	}
	list, err := svc.ListSessions(ctx, ws)
	if err != nil {
		t.Fatalf("ListSessions failed: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("expected 2 sessions, got %d", len(list))
	}

	// Allowed read-only command.
	res, err := svc.ExecuteCommand(ctx, ws, sess.ID, "ps aux")
	if err != nil {
		t.Fatalf("expected allowed command to succeed, got %v", err)
	}
	if !res.Decision.Allowed || !res.Simulated || res.EntryCount != 2 {
		t.Fatalf("unexpected exec result: %+v", res)
	}

	// Blocked mutating command.
	blockedRes, err := svc.ExecuteCommand(ctx, ws, sess.ID, "rm -rf /var/log")
	if !errors.Is(err, app.ErrCommandBlocked) {
		t.Fatalf("expected ErrCommandBlocked, got %v", err)
	}
	if blockedRes.Decision.Allowed || blockedRes.EntryCount != 3 {
		t.Fatalf("unexpected blocked exec result: %+v", blockedRes)
	}

	// Allowed SQL query on SQL workbench.
	sqlRes, err := svc.ExecuteCommand(ctx, ws, sess2.ID, "SELECT 1")
	if err != nil || !sqlRes.Decision.Allowed || sqlRes.EntryCount != 2 {
		t.Fatalf("expected SELECT 1 allowed, got res=%+v err=%v", sqlRes, err)
	}

	// Oversized command rejected before mutating transcript.
	if _, err := svc.ExecuteCommand(ctx, ws, sess.ID, strings.Repeat("a", app.MaxCommandBytes+1)); !errors.Is(err, app.ErrCommandTooLarge) {
		t.Fatalf("expected ErrCommandTooLarge, got %v", err)
	}

	// Verify HMAC transcript chain integrity.
	ver, err := svc.VerifySessionIntegrity(ctx, ws, sess.ID)
	if err != nil || !ver.Valid || ver.EntryCount != 3 {
		t.Fatalf("expected valid transcript chain with 3 entries, got ver=%+v err=%v", ver, err)
	}

	// Wrong HMAC key must fail verification.
	otherKeySvc := svc.WithChainKey([]byte("different-hmac-key-9876543210000"))
	badVer, err := otherKeySvc.VerifySessionIntegrity(ctx, ws, sess.ID)
	if err != nil || badVer.Valid {
		t.Fatalf("expected verification failure with wrong key, got ver=%+v err=%v", badVer, err)
	}
	svc.WithChainKey([]byte("console-test-hmac-key-0123456789"))

	// Close session and reject subsequent commands.
	closed, err := svc.CloseSession(ctx, ws, sess.ID)
	if err != nil {
		t.Fatalf("CloseSession failed: %v", err)
	}
	if closed.Status != domain.StatusClosed || closed.ClosedAt == nil {
		t.Fatalf("expected closed session with ClosedAt, got %+v", closed)
	}
	if _, err := svc.ExecuteCommand(ctx, ws, sess.ID, "uptime"); !errors.Is(err, app.ErrSessionClosed) {
		t.Fatalf("expected ErrSessionClosed after close, got %v", err)
	}
}

func TestConsoleGuardIntegrationFailClosed(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_console_guard")
	svc := app.NewService(nil).
		WithChainKey([]byte("console-guard-key-01234567890000")).
		WithGuard(&stubGuard{
			shellDec: kernel.GuardDecision{Allowed: false, Reason: "policy denied shell"},
			sqlErr:   errors.New("guard unreachable"),
		})

	sshSess, err := svc.CreateSession(ctx, app.CreateSessionInput{
		WorkspaceID: ws,
		TargetURN:   "urn:intermind:host:app-01",
		ActorID:     "alice",
		Kind:        domain.KindSSHReadOnly,
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.ExecuteCommand(ctx, ws, sshSess.ID, "uptime")
	if !errors.Is(err, app.ErrCommandBlocked) || res.Decision.Allowed {
		t.Fatalf("expected guard shell denial to fail closed, got res=%+v err=%v", res, err)
	}
	if !strings.Contains(res.Decision.Reason, "policy denied shell") {
		t.Fatalf("expected guard reason in decision, got %q", res.Decision.Reason)
	}

	sqlSess, err := svc.CreateSession(ctx, app.CreateSessionInput{
		WorkspaceID: ws,
		TargetURN:   "urn:intermind:db:pg-02",
		ActorID:     "alice",
		Kind:        domain.KindSQLWorkbench,
	})
	if err != nil {
		t.Fatal(err)
	}
	sqlRes, err := svc.ExecuteCommand(ctx, ws, sqlSess.ID, "SELECT 1")
	if !errors.Is(err, app.ErrCommandBlocked) || sqlRes.Decision.Allowed {
		t.Fatalf("expected guard SQL error to fail closed, got res=%+v err=%v", sqlRes, err)
	}
	if !strings.Contains(sqlRes.Decision.Reason, "guard unreachable") {
		t.Fatalf("expected guard error in decision reason, got %q", sqlRes.Decision.Reason)
	}
}

func TestConsoleTranscriptCap(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_console_cap")
	svc := app.NewService(nil).WithChainKey([]byte("console-cap-key-0123456789000000"))

	sess, err := svc.CreateSession(ctx, app.CreateSessionInput{
		WorkspaceID: ws,
		TargetURN:   "urn:intermind:host:cap-01",
		ActorID:     "alice",
		Kind:        domain.KindSSHReadOnly,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Each allowed command appends 2 entries (input + output).
	allowedCount := app.MaxTranscriptEntries / 2
	for i := 0; i < allowedCount; i++ {
		if _, err := svc.ExecuteCommand(ctx, ws, sess.ID, "uptime"); err != nil {
			t.Fatalf("command %d failed unexpectedly: %v", i, err)
		}
	}

	if _, err := svc.ExecuteCommand(ctx, ws, sess.ID, "uptime"); !errors.Is(err, app.ErrTranscriptLimitExceeded) {
		t.Fatalf("expected ErrTranscriptLimitExceeded for allowed command at cap, got %v", err)
	}
	if _, err := svc.ExecuteCommand(ctx, ws, sess.ID, "rm -rf /"); !errors.Is(err, app.ErrTranscriptLimitExceeded) {
		t.Fatalf("expected ErrTranscriptLimitExceeded for blocked command at cap, got %v", err)
	}

	ver, err := svc.VerifySessionIntegrity(ctx, ws, sess.ID)
	if err != nil || !ver.Valid || ver.EntryCount != app.MaxTranscriptEntries {
		t.Fatalf("expected valid full transcript of %d entries, got ver=%+v err=%v", app.MaxTranscriptEntries, ver, err)
	}
}

func TestConsoleWorkspaceIsolationAndMemoryEviction(t *testing.T) {
	ctx := context.Background()
	wsA := contracts.WorkspaceID("ws_console_a")
	wsB := contracts.WorkspaceID("ws_console_b")
	svc := app.NewService(nil).
		WithChainKey([]byte("console-iso-key-0123456789000000")).
		WithMaxInMemorySessions(2)

	s1, err := svc.CreateSession(ctx, app.CreateSessionInput{
		WorkspaceID: wsA,
		TargetURN:   "urn:intermind:host:a1",
		ActorID:     "alice",
		Kind:        domain.KindSSHReadOnly,
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := svc.GetSession(ctx, wsB, s1.ID); !errors.Is(err, app.ErrSessionNotFound) {
		t.Fatalf("expected cross-workspace GetSession ErrSessionNotFound, got %v", err)
	}
	if _, err := svc.ExecuteCommand(ctx, wsB, s1.ID, "uptime"); !errors.Is(err, app.ErrSessionNotFound) {
		t.Fatalf("expected cross-workspace ExecuteCommand ErrSessionNotFound, got %v", err)
	}
	if _, err := svc.CloseSession(ctx, wsB, s1.ID); !errors.Is(err, app.ErrSessionNotFound) {
		t.Fatalf("expected cross-workspace CloseSession ErrSessionNotFound, got %v", err)
	}
	if _, err := svc.VerifySessionIntegrity(ctx, wsB, s1.ID); !errors.Is(err, app.ErrSessionNotFound) {
		t.Fatalf("expected cross-workspace VerifySessionIntegrity ErrSessionNotFound, got %v", err)
	}
	listB, err := svc.ListSessions(ctx, wsB)
	if err != nil || len(listB) != 0 {
		t.Fatalf("expected empty list for wsB, got %d err=%v", len(listB), err)
	}

	// Eviction when exceeding maxSessions=2.
	_, err = svc.CreateSession(ctx, app.CreateSessionInput{
		WorkspaceID: wsA, TargetURN: "urn:intermind:host:a2", ActorID: "alice", Kind: domain.KindSSHReadOnly,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.CreateSession(ctx, app.CreateSessionInput{
		WorkspaceID: wsB, TargetURN: "urn:intermind:host:b1", ActorID: "bob", Kind: domain.KindSSHReadOnly,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.GetSession(ctx, wsA, s1.ID); !errors.Is(err, app.ErrSessionNotFound) {
		t.Fatalf("expected oldest session s1 to be evicted, got err=%v", err)
	}
}

func TestConsoleConcurrentExecRaceSafe(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_console_race")
	svc := app.NewService(nil).WithChainKey([]byte("console-race-key-012345678900000"))

	sess, err := svc.CreateSession(ctx, app.CreateSessionInput{
		WorkspaceID: ws,
		TargetURN:   "urn:intermind:host:race-01",
		ActorID:     "alice",
		Kind:        domain.KindSSHReadOnly,
	})
	if err != nil {
		t.Fatal(err)
	}

	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := svc.ExecuteCommand(ctx, ws, sess.ID, "uptime")
			if err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent ExecuteCommand failed: %v", err)
	}

	ver, err := svc.VerifySessionIntegrity(ctx, ws, sess.ID)
	if err != nil || !ver.Valid {
		t.Fatalf("expected valid HMAC chain after concurrent exec, got ver=%+v err=%v", ver, err)
	}
	if ver.EntryCount != workers*2 {
		t.Fatalf("expected %d entries, got %d", workers*2, ver.EntryCount)
	}
}
