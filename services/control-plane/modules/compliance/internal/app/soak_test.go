package app_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/compliance/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/compliance/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

type chainedAuditRecord struct {
	entry     domain.AuditEntry
	seq       int64
	prevHash  string
	entryHash string
}

// hashChainedComplianceRepo implements app.ComplianceRepository with atomic
// per-workspace SHA-256 hash chaining to exercise tamper-evident audit logging,
// legal holds, and workspace isolation under heavy concurrent load.
type hashChainedComplianceRepo struct {
	mu     sync.RWMutex
	chains map[contracts.WorkspaceID][]chainedAuditRecord
	holds  map[contracts.WorkspaceID][]domain.LegalHold
}

func newHashChainedComplianceRepo() *hashChainedComplianceRepo {
	return &hashChainedComplianceRepo{
		chains: make(map[contracts.WorkspaceID][]chainedAuditRecord),
		holds:  make(map[contracts.WorkspaceID][]domain.LegalHold),
	}
}

func auditGenesisHash(ws contracts.WorkspaceID) string {
	sum := sha256.Sum256([]byte("intermind-compliance-audit-genesis-v1|" + ws.String()))
	return hex.EncodeToString(sum[:])
}

func computeChainedAuditHash(prevHash string, seq int64, entry domain.AuditEntry) string {
	payload := fmt.Sprintf(
		"%s|%d|%s|%s|%s|%s|%s|%s|%s",
		prevHash,
		seq,
		entry.WorkspaceID.String(),
		entry.ID,
		entry.ActorID,
		entry.Action,
		entry.ResourceURN,
		entry.Decision,
		entry.RecordedAt.UTC().Format(time.RFC3339Nano),
	)
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

func (r *hashChainedComplianceRepo) AppendAudit(_ context.Context, entry domain.AuditEntry) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	chain := r.chains[entry.WorkspaceID]
	prev := auditGenesisHash(entry.WorkspaceID)
	if len(chain) > 0 {
		prev = chain[len(chain)-1].entryHash
	}
	seq := int64(len(chain) + 1)
	entryHash := computeChainedAuditHash(prev, seq, entry)
	r.chains[entry.WorkspaceID] = append(chain, chainedAuditRecord{
		entry:     entry,
		seq:       seq,
		prevHash:  prev,
		entryHash: entryHash,
	})
	return nil
}

func (r *hashChainedComplianceRepo) ListAudit(_ context.Context, ws contracts.WorkspaceID, limit int) ([]domain.AuditEntry, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	chain := r.chains[ws]
	out := make([]domain.AuditEntry, 0, min(len(chain), limit))
	for i := len(chain) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, chain[i].entry)
	}
	return out, nil
}

func (r *hashChainedComplianceRepo) SaveLegalHold(_ context.Context, hold domain.LegalHold) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.holds[hold.WorkspaceID] = append(r.holds[hold.WorkspaceID], hold)
	return nil
}

func (r *hashChainedComplianceRepo) ListLegalHolds(_ context.Context, ws contracts.WorkspaceID) ([]domain.LegalHold, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	src := r.holds[ws]
	out := make([]domain.LegalHold, len(src))
	copy(out, src)
	return out, nil
}

func (r *hashChainedComplianceRepo) verifyChain(ws contracts.WorkspaceID) (int, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	chain := r.chains[ws]
	expectedPrev := auditGenesisHash(ws)
	for i, rec := range chain {
		if rec.entry.WorkspaceID != ws {
			return 0, fmt.Errorf("cross-workspace leakage in chain %s at seq %d: got %s", ws, rec.seq, rec.entry.WorkspaceID)
		}
		wantSeq := int64(i + 1)
		if rec.seq != wantSeq {
			return 0, fmt.Errorf("non-contiguous seq in %s: got %d, want %d", ws, rec.seq, wantSeq)
		}
		if rec.prevHash != expectedPrev {
			return 0, fmt.Errorf("broken prev_hash link in %s at seq %d", ws, rec.seq)
		}
		recomputed := computeChainedAuditHash(rec.prevHash, rec.seq, rec.entry)
		if rec.entryHash != recomputed {
			return 0, fmt.Errorf("entry_hash mismatch in %s at seq %d", ws, rec.seq)
		}
		expectedPrev = rec.entryHash
	}
	return len(chain), nil
}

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

	repo := newHashChainedComplianceRepo()
	svc, err := app.NewServiceWithEnv(repo, func(k string) string {
		switch k {
		case app.IntermindEnvVar:
			return "production"
		case app.ComplianceHMACKeyEnvVar:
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
				if _, err := svc.AppendAudit(
					ctx,
					ws,
					actor,
					"compliance.policy_check",
					fmt.Sprintf("urn:asset:%s:node-%d-%d", ws, workerID, i),
					"allow",
					map[string]any{"worker": workerID, "iter": i},
				); err != nil {
					errCh <- fmt.Errorf("worker %d AppendAudit %d: %w", workerID, i, err)
					return
				}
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
		count, err := repo.verifyChain(ws)
		if err != nil {
			t.Fatalf("hash chain verification failed for %s: %v", ws, err)
		}
		if count != expectedAuditsPerWS {
			t.Fatalf("workspace %s audit count mismatch: got %d, want %d", ws, count, expectedAuditsPerWS)
		}

		audits, err := svc.ListAudit(ctx, ws, 500)
		if err != nil {
			t.Fatalf("ListAudit %s failed: %v", ws, err)
		}
		if len(audits) != expectedAuditsPerWS {
			t.Fatalf("workspace %s ListAudit count mismatch: got %d, want %d", ws, len(audits), expectedAuditsPerWS)
		}
		for _, a := range audits {
			if a.WorkspaceID != ws {
				t.Fatalf("ListAudit %s leaked entry from %s", ws, a.WorkspaceID)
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

	// Empty sentinel workspace must have zero leaked records.
	emptyAudits, err := svc.ListAudit(ctx, wsSentinel, 50)
	if err != nil || len(emptyAudits) != 0 {
		t.Fatalf("sentinel workspace %s leaked %d audits (err=%v)", wsSentinel, len(emptyAudits), err)
	}
	emptyHolds, err := svc.ListLegalHolds(ctx, wsSentinel)
	if err != nil || len(emptyHolds) != 0 {
		t.Fatalf("sentinel workspace %s leaked %d legal holds (err=%v)", wsSentinel, len(emptyHolds), err)
	}

	// Tampering a single persisted record must break chain verification.
	targetWS := workspaces[0]
	repo.mu.Lock()
	repo.chains[targetWS][0].entry.Action = "tampered.action"
	repo.mu.Unlock()
	if _, err := repo.verifyChain(targetWS); err == nil {
		t.Fatalf("expected verifyChain to detect tampered record in %s", targetWS)
	}
}
