package app_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/console/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/console/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func TestConsoleConcurrentSoak(t *testing.T) {
	ctx := context.Background()
	workspaces := []contracts.WorkspaceID{
		"ws_con_soak_alpha",
		"ws_con_soak_beta",
		"ws_con_soak_gamma",
		"ws_con_soak_delta",
	}
	wsSentinel := contracts.WorkspaceID("ws_con_soak_empty")

	const (
		totalWorkers = 16
		workersPerWS = totalWorkers / 4
		allowedCmds  = 6
		blockedCmds  = 3
	)
	chainKey := []byte("console-soak-hmac-chain-secret-32b")
	wrongKey := []byte("wrong-console-hmac-chain-secret-00")

	svc := app.NewService(nil).WithChainKey(chainKey)

	type sessionRef struct {
		ws contracts.WorkspaceID
		id string
	}
	var (
		mu       sync.Mutex
		sessions []sessionRef
		wg       sync.WaitGroup
	)
	errCh := make(chan error, totalWorkers)

	for w := 0; w < totalWorkers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			ws := workspaces[workerID%len(workspaces)]
			otherWS := workspaces[(workerID+1)%len(workspaces)]
			kind := domain.KindSSHReadOnly
			target := fmt.Sprintf("urn:intermind:host:%s-node-%02d", ws, workerID)
			allowedCmd := "uptime"
			blockedCmd := "rm -rf /var/log"
			if workerID%2 == 1 {
				kind = domain.KindSQLWorkbench
				target = fmt.Sprintf("urn:intermind:db:%s-pg-%02d", ws, workerID)
				allowedCmd = "SELECT 1"
				blockedCmd = "DROP TABLE users"
			}

			sess, err := svc.CreateSession(ctx, app.CreateSessionInput{
				WorkspaceID: ws,
				TargetURN:   target,
				ActorID:     fmt.Sprintf("operator-%02d", workerID),
				Kind:        kind,
			})
			if err != nil {
				errCh <- fmt.Errorf("worker %d CreateSession: %w", workerID, err)
				return
			}

			// Cross-workspace access must be denied immediately.
			if _, err := svc.GetSession(ctx, otherWS, sess.ID); !errors.Is(err, app.ErrSessionNotFound) {
				errCh <- fmt.Errorf("worker %d cross-ws GetSession returned %v", workerID, err)
				return
			}
			if _, err := svc.ExecuteCommand(ctx, otherWS, sess.ID, allowedCmd); !errors.Is(err, app.ErrSessionNotFound) {
				errCh <- fmt.Errorf("worker %d cross-ws ExecuteCommand returned %v", workerID, err)
				return
			}

			// Execute allowed read-only commands concurrently in two sub-goroutines on the same session
			// to stress atomic transcript serialization and HMAC chaining.
			var subWG sync.WaitGroup
			subErrs := make(chan error, 2)
			subWG.Add(2)
			go func() {
				defer subWG.Done()
				for i := 0; i < allowedCmds; i++ {
					res, err := svc.ExecuteCommand(ctx, ws, sess.ID, allowedCmd)
					if err != nil {
						subErrs <- fmt.Errorf("allowed cmd %d failed: %w", i, err)
						return
					}
					if !res.Decision.Allowed || !res.Simulated {
						subErrs <- fmt.Errorf("unexpected allowed result: %+v", res)
						return
					}
				}
			}()
			go func() {
				defer subWG.Done()
				for i := 0; i < blockedCmds; i++ {
					res, err := svc.ExecuteCommand(ctx, ws, sess.ID, blockedCmd)
					if !errors.Is(err, app.ErrCommandBlocked) {
						subErrs <- fmt.Errorf("blocked cmd %d expected ErrCommandBlocked, got %v", i, err)
						return
					}
					if res.Decision.Allowed {
						subErrs <- fmt.Errorf("blocked cmd %d unexpectedly allowed", i)
						return
					}
				}
			}()
			subWG.Wait()
			close(subErrs)
			for serr := range subErrs {
				errCh <- fmt.Errorf("worker %d: %w", workerID, serr)
				return
			}

			// Oversized command must fail cleanly without mutating transcript.
			oversized := strings.Repeat("x", app.MaxCommandBytes+1)
			if _, err := svc.ExecuteCommand(ctx, ws, sess.ID, oversized); !errors.Is(err, app.ErrCommandTooLarge) {
				errCh <- fmt.Errorf("worker %d expected ErrCommandTooLarge, got %v", workerID, err)
				return
			}

			ver, err := svc.VerifySessionIntegrity(ctx, ws, sess.ID)
			if err != nil {
				errCh <- fmt.Errorf("worker %d VerifySessionIntegrity: %w", workerID, err)
				return
			}
			wantEntries := allowedCmds*2 + blockedCmds
			if !ver.Valid || ver.EntryCount != wantEntries {
				errCh <- fmt.Errorf("worker %d invalid transcript: ver=%+v wantEntries=%d", workerID, ver, wantEntries)
				return
			}

			// Verify wrong HMAC key rejects the chain.
			loaded, err := svc.GetSession(ctx, ws, sess.ID)
			if err != nil {
				errCh <- fmt.Errorf("worker %d GetSession: %w", workerID, err)
				return
			}
			if ok, _ := loaded.VerifyKeyedTranscriptChain(wrongKey); ok {
				errCh <- fmt.Errorf("worker %d wrong HMAC key unexpectedly verified transcript", workerID)
				return
			}

			if _, err := svc.CloseSession(ctx, ws, sess.ID); err != nil {
				errCh <- fmt.Errorf("worker %d CloseSession: %w", workerID, err)
				return
			}
			if _, err := svc.ExecuteCommand(ctx, ws, sess.ID, allowedCmd); !errors.Is(err, app.ErrSessionClosed) {
				errCh <- fmt.Errorf("worker %d expected ErrSessionClosed after close, got %v", workerID, err)
				return
			}

			mu.Lock()
			sessions = append(sessions, sessionRef{ws: ws, id: sess.ID})
			mu.Unlock()
		}(w)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	if len(sessions) != totalWorkers {
		t.Fatalf("expected %d completed sessions, got %d", totalWorkers, len(sessions))
	}
	for _, ws := range workspaces {
		list, err := svc.ListSessions(ctx, ws)
		if err != nil {
			t.Fatalf("ListSessions %s failed: %v", ws, err)
		}
		if len(list) != workersPerWS {
			t.Fatalf("workspace %s session count mismatch: got %d, want %d", ws, len(list), workersPerWS)
		}
		for _, s := range list {
			if s.WorkspaceID != ws {
				t.Fatalf("workspace %s leaked session from %s", ws, s.WorkspaceID)
			}
		}
	}
	emptyList, err := svc.ListSessions(ctx, wsSentinel)
	if err != nil || len(emptyList) != 0 {
		t.Fatalf("sentinel workspace %s leaked %d sessions (err=%v)", wsSentinel, len(emptyList), err)
	}
}

func TestConsoleConcurrentTranscriptCapSoak(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_con_cap_soak")
	svc := app.NewService(nil).WithChainKey([]byte("console-cap-soak-hmac-secret-32b0"))

	sess, err := svc.CreateSession(ctx, app.CreateSessionInput{
		WorkspaceID: ws,
		TargetURN:   "urn:intermind:host:cap-soak-01",
		ActorID:     "soak-op",
		Kind:        domain.KindSSHReadOnly,
	})
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}

	// 16 concurrent goroutines hammer a single session well past MaxTranscriptEntries (500).
	const (
		workers       = 16
		cmdsPerWorker = 25 // 16 * 25 * 2 = 800 attempted entries > 500 cap
	)
	var (
		mu       sync.Mutex
		okCount  int
		capCount int
		wg       sync.WaitGroup
	)
	errCh := make(chan error, workers)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < cmdsPerWorker; i++ {
				_, err := svc.ExecuteCommand(ctx, ws, sess.ID, "uptime")
				switch {
				case err == nil:
					mu.Lock()
					okCount++
					mu.Unlock()
				case errors.Is(err, app.ErrTranscriptLimitExceeded):
					mu.Lock()
					capCount++
					mu.Unlock()
				default:
					errCh <- fmt.Errorf("unexpected error at cap: %w", err)
					return
				}
			}
		}()
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	wantOK := app.MaxTranscriptEntries / 2
	wantCap := workers*cmdsPerWorker - wantOK
	if okCount != wantOK || capCount != wantCap {
		t.Fatalf("cap accounting mismatch: ok=%d (want %d), cap_rejected=%d (want %d)", okCount, wantOK, capCount, wantCap)
	}

	ver, err := svc.VerifySessionIntegrity(ctx, ws, sess.ID)
	if err != nil || !ver.Valid || ver.EntryCount != app.MaxTranscriptEntries {
		t.Fatalf("transcript corrupted after hitting cap under concurrency: ver=%+v err=%v", ver, err)
	}
}
