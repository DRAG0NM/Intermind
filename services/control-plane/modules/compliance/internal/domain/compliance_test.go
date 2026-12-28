package domain_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/compliance/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func TestLegalHoldBlocksRetentionPurge(t *testing.T) {
	ws := contracts.WorkspaceID("ws_prod_01")
	hold, err := domain.NewLegalHold("hold-1", ws, "cp.outbox_events_20261222", "incident litigation", "secops", true, time.Now().UTC(), nil)
	if err != nil {
		t.Fatalf("NewLegalHold failed: %v", err)
	}

	if !hold.IsProtected("cp.outbox_events_20261222") {
		t.Fatalf("expected active legal hold to protect matching partition")
	}
	if err := domain.CanPurge([]domain.LegalHold{hold}, "cp.outbox_events_20261222"); !errors.Is(err, domain.ErrLegalHoldProtected) {
		t.Fatalf("expected ErrLegalHoldProtected, got %v", err)
	}
	if err := domain.CanPurge([]domain.LegalHold{hold}, "cp.outbox_events_20261201"); err != nil {
		t.Fatalf("expected unprotected partition purge to be allowed, got %v", err)
	}

	hold.Release(time.Now().UTC())
	if hold.IsProtected("cp.outbox_events_20261222") {
		t.Fatalf("expected released hold to stop protecting partition")
	}
	if err := domain.CanPurge([]domain.LegalHold{hold}, "cp.outbox_events_20261222"); err != nil {
		t.Fatalf("expected purge allowed after hold release, got %v", err)
	}
}

func TestEvidenceBundleEd25519SignAndTamperDetection(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	bundle, err := domain.BuildEvidenceBundle(
		"bundle-001",
		"ws_prod_01",
		"sre-lead",
		time.Now().UTC(),
		priv,
		[]domain.EvidenceFileInput{
			{Path: "logs/checkout.log", Content: []byte("2026-12-22T06:00:00Z ERROR 502 upstream reset\n")},
			{Path: "summary.json", Content: []byte(`{"root_cause":"pg_pool_exhausted"}`)},
		},
	)
	if err != nil {
		t.Fatalf("BuildEvidenceBundle failed: %v", err)
	}

	if err := domain.VerifyEvidenceBundle(bundle, pub); err != nil {
		t.Fatalf("expected valid evidence bundle to verify: %v", err)
	}

	// Wrong public key fails verification.
	if err := domain.VerifyEvidenceBundle(bundle, otherPub); !errors.Is(err, domain.ErrEvidenceTampered) {
		t.Fatalf("expected ErrEvidenceTampered for wrong key, got %v", err)
	}

	// Tampered file content fails verification.
	tampered := bundle
	tampered.Files = append([]domain.EvidenceFile(nil), bundle.Files...)
	tampered.Files[0].Content = append([]byte(nil), bundle.Files[0].Content...)
	tampered.Files[0].Content[0] ^= 0xFF
	if err := domain.VerifyEvidenceBundle(tampered, pub); !errors.Is(err, domain.ErrEvidenceTampered) {
		t.Fatalf("expected ErrEvidenceTampered for tampered file content, got %v", err)
	}
}

func TestAuditHashChainingAndTamperDetection(t *testing.T) {
	ws := contracts.WorkspaceID("ws_chain_01")
	base := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)

	e1, err := domain.NewAuditEntry("a1", ws, "alice", "k8s.scale", "urn:k8s:prod/dep/web", "allow", map[string]any{"b": 2, "a": 1}, base)
	if err != nil {
		t.Fatal(err)
	}
	e1.PrevHash = domain.AuditGenesisPrevHash
	e1.ChainHash = domain.ComputeChainedAuditHash(e1.PrevHash, e1)

	e2, err := domain.NewAuditEntry("a2", ws, "bob", "nginx.reload", "urn:nginx:prod/api", "allow", map[string]any{"ver": "v2"}, base.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	e2.PrevHash = e1.ChainHash
	e2.ChainHash = domain.ComputeChainedAuditHash(e2.PrevHash, e2)

	e3, err := domain.NewAuditEntry("a3", ws, "carol", "db.query", "urn:db:prod/pg/main", "deny", nil, base.Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	e3.PrevHash = e2.ChainHash
	e3.ChainHash = domain.ComputeChainedAuditHash(e3.PrevHash, e3)

	// Determinism: map insertion order / nil vs empty Details hash identically.
	e1Alt := e1
	e1Alt.Details = map[string]any{"a": 1, "b": 2}
	if got := domain.ComputeChainedAuditHash(e1.PrevHash, e1Alt); got != e1.ChainHash {
		t.Fatalf("expected deterministic hash regardless of map order, got %s vs %s", got, e1.ChainHash)
	}
	e3Alt := e3
	e3Alt.Details = map[string]any{}
	if got := domain.ComputeChainedAuditHash(e3.PrevHash, e3Alt); got != e3.ChainHash {
		t.Fatalf("expected nil and empty Details to hash identically, got %s vs %s", got, e3.ChainHash)
	}

	chain := []domain.AuditEntry{e1, e2, e3}
	if n, err := domain.VerifyAuditChain(ws, chain); err != nil || n != 3 {
		t.Fatalf("expected valid chain length 3, got n=%d err=%v", n, err)
	}

	// Modified payload.
	mod := append([]domain.AuditEntry(nil), chain...)
	mod[1].Action = "nginx.tampered"
	if _, err := domain.VerifyAuditChain(ws, mod); !errors.Is(err, domain.ErrAuditChainTampered) {
		t.Fatalf("expected ErrAuditChainTampered on modified action, got %v", err)
	}

	// Deleted middle entry.
	deleted := []domain.AuditEntry{e1, e3}
	if _, err := domain.VerifyAuditChain(ws, deleted); !errors.Is(err, domain.ErrAuditChainTampered) {
		t.Fatalf("expected ErrAuditChainTampered on deleted entry, got %v", err)
	}

	// Broken prev_hash link.
	broken := append([]domain.AuditEntry(nil), chain...)
	broken[0].PrevHash = "NOT_GENESIS"
	if _, err := domain.VerifyAuditChain(ws, broken); !errors.Is(err, domain.ErrAuditChainTampered) {
		t.Fatalf("expected ErrAuditChainTampered on broken genesis link, got %v", err)
	}

	// Wrong workspace.
	if _, err := domain.VerifyAuditChain("ws_other", chain); !errors.Is(err, domain.ErrAuditChainTampered) {
		t.Fatalf("expected ErrAuditChainTampered on cross-workspace chain, got %v", err)
	}
}
