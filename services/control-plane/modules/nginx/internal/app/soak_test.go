package app_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

type soakConfigReloader struct {
	mu           sync.Mutex
	callsByURN   map[string]int
	errByURN     map[string]error
	hasValidator bool
}

func newSoakConfigReloader() *soakConfigReloader {
	return &soakConfigReloader{
		callsByURN:   make(map[string]int),
		errByURN:     make(map[string]error),
		hasValidator: true,
	}
}

func (r *soakConfigReloader) ApplyAndReload(_ context.Context, upstreamURN, _ string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.callsByURN[upstreamURN]++
	if err := r.errByURN[upstreamURN]; err != nil {
		return "", err
	}
	return "nginx: reloaded " + upstreamURN, nil
}

func (r *soakConfigReloader) HasSyntaxValidator() bool {
	return r.hasValidator
}

func (r *soakConfigReloader) callsFor(urn string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.callsByURN[urn]
}

func (r *soakConfigReloader) setError(urn string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err == nil {
		delete(r.errByURN, urn)
		return
	}
	r.errByURN[urn] = err
}

func TestNginxReloadConcurrencySoak(t *testing.T) {
	ctx := context.Background()
	tester := &fakeConfigTester{passed: true, message: "nginx: configuration syntax ok"}
	reloader := newSoakConfigReloader()
	svc := app.NewService(nil).
		WithCapacityLimits(64, 64).
		WithConfigTester(tester).
		WithConfigReloader(reloader)

	// Prepare shared workspace upstream, run TestConfig and CreateSnapshot before the 16-goroutine storm.
	sharedWS := contracts.WorkspaceID("ws_nginx_soak_shared")
	sharedURN := "urn:nginx:prod/edge-shared"
	initialSnippet := "upstream edge_shared { server 10.1.0.1:8080; }"
	proposedSnippet := "upstream edge_shared { server 10.1.0.2:8080; }"

	if _, err := svc.UpsertUpstream(ctx, app.UpsertUpstreamInput{
		WorkspaceID:   sharedWS,
		URN:           sharedURN,
		Name:          "edge-shared",
		ConfigSnippet: initialSnippet,
	}); err != nil {
		t.Fatalf("seed shared upstream: %v", err)
	}
	testRes, err := svc.TestConfig(ctx, sharedWS, sharedURN, proposedSnippet)
	if err != nil || !testRes.Passed {
		t.Fatalf("seed TestConfig failed: res=%+v err=%v", testRes, err)
	}
	sharedSnap, err := svc.CreateSnapshot(ctx, sharedWS, sharedURN)
	if err != nil {
		t.Fatalf("seed CreateSnapshot failed: %v", err)
	}

	const sharedGoroutines = 8
	const independentGoroutines = 8

	type reloadOutcome struct {
		res app.ReloadResult
		err error
	}
	sharedOutcomes := make([]reloadOutcome, sharedGoroutines)
	indOutcomes := make([]reloadOutcome, independentGoroutines)
	indWS := make([]contracts.WorkspaceID, independentGoroutines)
	indURNs := make([]string, independentGoroutines)
	indSnippets := make([]string, independentGoroutines)

	var (
		wg      sync.WaitGroup
		startCh = make(chan struct{})
	)

	// 8 concurrent goroutines sharing identical IdempotencyKey + TargetVersion + PreSnapshotID.
	wg.Add(sharedGoroutines)
	for i := 0; i < sharedGoroutines; i++ {
		go func(slot int) {
			defer wg.Done()
			<-startCh
			res, err := svc.ReloadConfig(ctx, app.ReloadInput{
				WorkspaceID:    sharedWS,
				URN:            sharedURN,
				ConfigSnippet:  proposedSnippet,
				IdempotencyKey: "soak-shared-reload-key",
				TargetVersion:  "v1",
				PreSnapshotID:  sharedSnap.SnapshotID,
			})
			sharedOutcomes[slot] = reloadOutcome{res: res, err: err}
		}(i)
	}

	// 8 concurrent goroutines on independent workspaces executing Upsert -> Test -> Snapshot -> Reload.
	wg.Add(independentGoroutines)
	for i := 0; i < independentGoroutines; i++ {
		ws := contracts.WorkspaceID(fmt.Sprintf("ws_nginx_soak_ind_%02d", i))
		urn := fmt.Sprintf("urn:nginx:ind-%02d/api", i)
		snippet := fmt.Sprintf("upstream api_%d { server 10.2.%d.10:8080; }", i, i)
		indWS[i] = ws
		indURNs[i] = urn
		indSnippets[i] = snippet
		go func(slot int, w contracts.WorkspaceID, u, sn string) {
			defer wg.Done()
			<-startCh
			if _, err := svc.UpsertUpstream(ctx, app.UpsertUpstreamInput{
				WorkspaceID:   w,
				URN:           u,
				Name:          fmt.Sprintf("api-%d", slot),
				ConfigSnippet: "upstream init { server 127.0.0.1:9000; }",
			}); err != nil {
				indOutcomes[slot] = reloadOutcome{err: fmt.Errorf("upsert: %w", err)}
				return
			}
			tRes, err := svc.TestConfig(ctx, w, u, sn)
			if err != nil || !tRes.Passed {
				indOutcomes[slot] = reloadOutcome{err: fmt.Errorf("test: passed=%v err=%w", tRes.Passed, err)}
				return
			}
			snap, err := svc.CreateSnapshot(ctx, w, u)
			if err != nil {
				indOutcomes[slot] = reloadOutcome{err: fmt.Errorf("snapshot: %w", err)}
				return
			}
			res, err := svc.ReloadConfig(ctx, app.ReloadInput{
				WorkspaceID:    w,
				URN:            u,
				ConfigSnippet:  sn,
				IdempotencyKey: fmt.Sprintf("soak-ind-key-%02d", slot),
				TargetVersion:  "v1",
				PreSnapshotID:  snap.SnapshotID,
			})
			indOutcomes[slot] = reloadOutcome{res: res, err: err}
		}(i, ws, urn, snippet)
	}

	close(startCh)
	wg.Wait()

	// Assert strictly 1 non-replayed reload + 7 clean idempotent replays for the shared key.
	var (
		freshCount  int
		replayCount int
	)
	wantSharedSum := sha256.Sum256([]byte(proposedSnippet))
	wantSharedHash := hex.EncodeToString(wantSharedSum[:])
	for i, out := range sharedOutcomes {
		if out.err != nil {
			t.Fatalf("shared slot %d failed: %v", i, out.err)
		}
		if out.res.Status != "ok" || !out.res.Applied || out.res.Simulated || !out.res.SyntaxValidated {
			t.Fatalf("shared slot %d unexpected reload flags: %+v", i, out.res)
		}
		if out.res.Upstream.Version != 2 || out.res.Upstream.ConfigHash != wantSharedHash {
			t.Fatalf("shared slot %d expected v2 hash=%s, got v%d hash=%s",
				i, wantSharedHash, out.res.Upstream.Version, out.res.Upstream.ConfigHash)
		}
		if out.res.Replayed {
			replayCount++
		} else {
			freshCount++
		}
	}
	if freshCount != 1 || replayCount != sharedGoroutines-1 {
		t.Fatalf("expected 1 fresh + %d replays for shared key, got fresh=%d replay=%d",
			sharedGoroutines-1, freshCount, replayCount)
	}
	if calls := reloader.callsFor(sharedURN); calls != 1 {
		t.Fatalf("expected strictly 1 ApplyAndReload call for shared URN, got %d", calls)
	}

	// Assert every independent workspace succeeded with exact version increment (+1) and isolation.
	for i, out := range indOutcomes {
		if out.err != nil {
			t.Fatalf("independent slot %d failed: %v", i, out.err)
		}
		sum := sha256.Sum256([]byte(indSnippets[i]))
		wantHash := hex.EncodeToString(sum[:])
		if out.res.Replayed || out.res.Upstream.Version != 2 || out.res.Upstream.ConfigHash != wantHash {
			t.Fatalf("independent slot %d unexpected result: %+v", i, out.res)
		}
		if calls := reloader.callsFor(indURNs[i]); calls != 1 {
			t.Fatalf("independent slot %d expected 1 reloader call, got %d", i, calls)
		}
		// Cross-workspace lookup must fail with ErrUpstreamNotFound.
		if _, err := svc.GetUpstream(ctx, sharedWS, indURNs[i]); !errors.Is(err, app.ErrUpstreamNotFound) {
			t.Fatalf("cross-workspace isolation violated for %s: err=%v", indURNs[i], err)
		}
	}

	// Failing reloader rollback/non-mutation soak: concurrent reloads must leave version & ConfigHash intact
	// and must not poison the idempotency cache.
	t.Run("failing_reloader_non_mutation", func(t *testing.T) {
		failWS := contracts.WorkspaceID("ws_nginx_soak_fail")
		failURN := "urn:nginx:prod/fail-safe"
		origSnippet := "upstream failsafe { server 10.9.0.1:8080; }"
		badSnippet := "upstream failsafe { server 10.9.0.2:8080; }"

		origU, err := svc.UpsertUpstream(ctx, app.UpsertUpstreamInput{
			WorkspaceID:   failWS,
			URN:           failURN,
			Name:          "fail-safe",
			ConfigSnippet: origSnippet,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.TestConfig(ctx, failWS, failURN, badSnippet); err != nil {
			t.Fatal(err)
		}
		snap, err := svc.CreateSnapshot(ctx, failWS, failURN)
		if err != nil {
			t.Fatal(err)
		}

		reloader.setError(failURN, errors.New("nginx -s reload exited 1"))
		var (
			fwg      sync.WaitGroup
			fStartCh = make(chan struct{})
		)
		const failAttempts = 8
		fwg.Add(failAttempts)
		for i := 0; i < failAttempts; i++ {
			go func() {
				defer fwg.Done()
				<-fStartCh
				_, err := svc.ReloadConfig(ctx, app.ReloadInput{
					WorkspaceID:    failWS,
					URN:            failURN,
					ConfigSnippet:  badSnippet,
					IdempotencyKey: "soak-retry-after-fail",
					TargetVersion:  "v1",
					PreSnapshotID:  snap.SnapshotID,
				})
				if err == nil {
					t.Errorf("expected reload error while failing reloader is injected")
				}
			}()
		}
		close(fStartCh)
		fwg.Wait()

		unchanged, err := svc.GetUpstream(ctx, failWS, failURN)
		if err != nil {
			t.Fatal(err)
		}
		if unchanged.Version != 1 || unchanged.ConfigHash != origU.ConfigHash {
			t.Fatalf("failed reloads mutated upstream state: got v%d hash=%s, want v1 hash=%s",
				unchanged.Version, unchanged.ConfigHash, origU.ConfigHash)
		}

		// Clearing the fault lets the same IdempotencyKey succeed cleanly once with version 2.
		reloader.setError(failURN, nil)
		recovered, err := svc.ReloadConfig(ctx, app.ReloadInput{
			WorkspaceID:    failWS,
			URN:            failURN,
			ConfigSnippet:  badSnippet,
			IdempotencyKey: "soak-retry-after-fail",
			TargetVersion:  "v1",
			PreSnapshotID:  snap.SnapshotID,
		})
		if err != nil {
			t.Fatalf("expected clean reload after fault cleared: %v", err)
		}
		if recovered.Replayed || !recovered.Applied || recovered.Upstream.Version != 2 {
			t.Fatalf("unexpected recovered reload result: %+v", recovered)
		}
	})
}
