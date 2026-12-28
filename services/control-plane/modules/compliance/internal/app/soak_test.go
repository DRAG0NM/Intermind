package app

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/compliance/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func TestComplianceConcurrentSoak(t *testing.T) {
	ctx := context.Background()
	workspaces := []contracts.WorkspaceID{
		"ws_comp_soak_alpha",
		"ws_comp_soak_beta",
		"ws_comp_soak_gamma",
		"ws_comp_soak_delta",
	}
	wsSentinel := contracts.WorkspaceID("ws_comp_soak_empty")

	const (
		totalWorkers    = 16
		workersPerWS    = totalWorkers / 4
		auditsPerWorker = 10
		holdsPerWorker  = 3
		bundlesPerWkr   = 2
	)
	expectedAuditsPerWS := workersPerWS * (auditsPerWorker + bundlesPerWkr)
	expectedHoldsPerWS := workersPerWS * holdsPerWorker

	// Exercise the REAL production MemoryComplianceRepository hash chaining under heavy concurrency.
	repo := NewMemoryComplianceRepository()
	svc, err := NewServiceWithEnv(repo, func(k string) string {
		switch k {
		case IntermindEnvVar:
			return "production"
		case ComplianceHMACKeyEnvVar:
			return "compliance-soak-persistent-secret-key-32b"
		default:
			return ""
		}
	})
	if err != nil {
		t.Fatalf("NewServiceWithEnv failed: %v", err)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, totalWorkers)

	for w := 0; w < totalWorkers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			ws := workspaces[workerID%len(workspaces)]
			actor := fmt.Sprintf("auditor-%02d", workerID)

			for i := 0; i < auditsPerWorker; i++ {
				details := map[string]any{"worker": workerID, "iter": i}
				entry, err := svc.AppendAudit(
					ctx,
					ws,
					actor,
					"compliance.policy_check",
					fmt.Sprintf("urn:asset:%s:node-%d-%d", ws, workerID, i),
					"allow",
					details,
				)
				if err != nil {
					errCh <- fmt.Errorf("worker %d AppendAudit %d: %w", workerID, i, err)
					return
				}
				if entry.PrevHash == "" || entry.ChainHash == "" {
					errCh <- fmt.Errorf("worker %d AppendAudit %d missing chain hashes: prev=%q chain=%q", workerID, i, entry.PrevHash, entry.ChainHash)
					return
				}
				if got := domain.ComputeChainedAuditHash(entry.PrevHash, entry); got != entry.ChainHash {
					errCh <- fmt.Errorf("worker %d AppendAudit %d returned inconsistent chain hash", workerID, i)
					return
				}
				// Mutating caller's details map after AppendAudit must not corrupt stored chain state.
				details["worker"] = -1
			}

			for i := 0; i < holdsPerWorker; i++ {
				target := fmt.Sprintf("partition:%s:w%02d:%d", ws, workerID, i)
				if _, err := svc.CreateLegalHold(ctx, ws, target, "soak-investigation", actor); err != nil {
					errCh <- fmt.Errorf("worker %d CreateLegalHold %d: %w", workerID, i, err)
					return
				}
				if err := svc.AssertPurgeAllowed(ctx, ws, target); !errors.Is(err, domain.ErrLegalHoldProtected) {
					errCh <- fmt.Errorf("worker %d expected ErrLegalHoldProtected for %q, got %v", workerID, target, err)
					return
				}
				// Cross-workspace check: the same target must not block purge in another workspace.
				otherWS := workspaces[(workerID+1)%len(workspaces)]
				if err := svc.AssertPurgeAllowed(ctx, otherWS, target); err != nil {
					errCh <- fmt.Errorf("worker %d cross-workspace legal hold leaked to %s for %q: %w", workerID, otherWS, target, err)
					return
				}
			}

			for i := 0; i < bundlesPerWkr; i++ {
				bundle, err := svc.BuildSignedEvidenceBundle(ctx, ws, actor, []domain.EvidenceFileInput{
					{
						Path:    fmt.Sprintf("audit-%02d-%d.json", workerID, i),
						Content: []byte(fmt.Sprintf(`{"workspace":%q,"worker":%d,"bundle":%d}`, ws, workerID, i)),
					},
					{
						Path:    "manifest-note.txt",
						Content: []byte("tamper-evident soak evidence"),
					},
				})
				if err != nil {
					errCh <- fmt.Errorf("worker %d BuildSignedEvidenceBundle %d: %w", workerID, i, err)
					return
				}
				if bundle.WorkspaceID != ws {
					errCh <- fmt.Errorf("worker %d bundle workspace mismatch: got %s, want %s", workerID, bundle.WorkspaceID, ws)
					return
				}
				if err := svc.VerifyEvidenceBundle(bundle); err != nil {
					errCh <- fmt.Errorf("worker %d VerifyEvidenceBundle %d: %w", workerID, i, err)
					return
				}
				// Confirm tampering flips verification to ErrEvidenceTampered.
				tampered := bundle
				tampered.HMACSignatureHex = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
				if err := svc.VerifyEvidenceBundle(tampered); !errors.Is(err, domain.ErrEvidenceTampered) {
					errCh <- fmt.Errorf("worker %d expected ErrEvidenceTampered on tampered bundle, got %v", workerID, err)
					return
				}
			}
		}(w)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	for _, ws := range workspaces {
		count, err := svc.VerifyAuditChain(ctx, ws)
		if err != nil {
			t.Fatalf("VerifyAuditChain failed for %s: %v", ws, err)
		}
		if count != expectedAuditsPerWS {
			t.Fatalf("workspace %s audit chain count mismatch: got %d, want %d", ws, count, expectedAuditsPerWS)
		}

		audits, err := svc.ListAudit(ctx, ws, 500)
		if err != nil {
			t.Fatalf("ListAudit %s failed: %v", ws, err)
		}
		if len(audits) != expectedAuditsPerWS {
			t.Fatalf("workspace %s ListAudit count mismatch: got %d, want %d", ws, len(audits), expectedAuditsPerWS)
		}
		// Oldest entry (last in DESC list) must link from GENESIS.
		if audits[len(audits)-1].PrevHash != AuditGenesisPrevHash {
			t.Fatalf("workspace %s genesis prev_hash mismatch: got %q, want %q", ws, audits[len(audits)-1].PrevHash, AuditGenesisPrevHash)
		}
		for _, a := range audits {
			if a.WorkspaceID != ws {
				t.Fatalf("ListAudit %s leaked entry from %s", ws, a.WorkspaceID)
			}
			if a.ChainHash == "" || a.PrevHash == "" {
				t.Fatalf("ListAudit %s returned unchained entry id=%s", ws, a.ID)
			}
		}

		holds, err := svc.ListLegalHolds(ctx, ws)
		if err != nil {
			t.Fatalf("ListLegalHolds %s failed: %v", ws, err)
		}
		if len(holds) != expectedHoldsPerWS {
			t.Fatalf("workspace %s legal hold count mismatch: got %d, want %d", ws, len(holds), expectedHoldsPerWS)
		}
		for _, h := range holds {
			if h.WorkspaceID != ws {
				t.Fatalf("ListLegalHolds %s leaked hold from %s", ws, h.WorkspaceID)
			}
		}
	}

	// Empty sentinel workspace must have zero leaked records and clean empty chain verification.
	emptyAudits, err := svc.ListAudit(ctx, wsSentinel, 50)
	if err != nil || len(emptyAudits) != 0 {
		t.Fatalf("sentinel workspace %s leaked %d audits (err=%v)", wsSentinel, len(emptyAudits), err)
	}
	if n, err := svc.VerifyAuditChain(ctx, wsSentinel); err != nil || n != 0 {
		t.Fatalf("sentinel workspace %s VerifyAuditChain expected (0, nil), got (%d, %v)", wsSentinel, n, err)
	}
	emptyHolds, err := svc.ListLegalHolds(ctx, wsSentinel)
	if err != nil || len(emptyHolds) != 0 {
		t.Fatalf("sentinel workspace %s leaked %d legal holds (err=%v)", wsSentinel, len(emptyHolds), err)
	}

	// Positive tamper-detection tests against the real MemoryComplianceRepository storage.
	targetWS := workspaces[0]
	var targetIdx, middleIdx int
	seen := 0
	repo.mu.RLock()
	for i := range repo.audits {
		if repo.audits[i].WorkspaceID == targetWS {
			if seen == 0 {
				targetIdx = i
			} else if seen == 5 {
				middleIdx = i
				break
			}
			seen++
		}
	}
	repo.mu.RUnlock()

	// 1. Mutating an entry's Action must fail VerifyAuditChain with ErrAuditChainTampered.
	repo.mu.Lock()
	origAction := repo.audits[targetIdx].Action
	repo.audits[targetIdx].Action = "tampered.action"
	repo.mu.Unlock()
	if _, err := svc.VerifyAuditChain(ctx, targetWS); !errors.Is(err, ErrAuditChainTampered) {
		t.Fatalf("expected ErrAuditChainTampered on mutated Action in %s, got %v", targetWS, err)
	}
	repo.mu.Lock()
	repo.audits[targetIdx].Action = origAction
	repo.mu.Unlock()
	if n, err := svc.VerifyAuditChain(ctx, targetWS); err != nil || n != expectedAuditsPerWS {
		t.Fatalf("expected chain recovery after restoring Action, got n=%d err=%v", n, err)
	}

	// 2. Mutating an entry's PrevHash link must fail VerifyAuditChain with ErrAuditChainTampered.
	repo.mu.Lock()
	origPrev := repo.audits[middleIdx].PrevHash
	repo.audits[middleIdx].PrevHash = "0000000000000000000000000000000000000000000000000000000000000000"
	repo.mu.Unlock()
	if _, err := svc.VerifyAuditChain(ctx, targetWS); !errors.Is(err, ErrAuditChainTampered) {
		t.Fatalf("expected ErrAuditChainTampered on broken PrevHash in %s, got %v", targetWS, err)
	}
	repo.mu.Lock()
	repo.audits[middleIdx].PrevHash = origPrev
	repo.mu.Unlock()

	// 3. Mutating an entry's Details payload must fail VerifyAuditChain with ErrAuditChainTampered.
	repo.mu.Lock()
	origDetails := repo.audits[targetIdx].Details
	repo.audits[targetIdx].Details = map[string]any{"tampered": true}
	repo.mu.Unlock()
	if _, err := svc.VerifyAuditChain(ctx, targetWS); !errors.Is(err, ErrAuditChainTampered) {
		t.Fatalf("expected ErrAuditChainTampered on mutated Details in %s, got %v", targetWS, err)
	}
	repo.mu.Lock()
	repo.audits[targetIdx].Details = origDetails
	repo.mu.Unlock()

	// 4. Deleting a middle entry must break chain continuity and return ErrAuditChainTampered.
	repo.mu.Lock()
	repo.audits = append(repo.audits[:middleIdx], repo.audits[middleIdx+1:]...)
	repo.mu.Unlock()
	if _, err := svc.VerifyAuditChain(ctx, targetWS); !errors.Is(err, ErrAuditChainTampered) {
		t.Fatalf("expected ErrAuditChainTampered on deleted entry in %s, got %v", targetWS, err)
	}
}
