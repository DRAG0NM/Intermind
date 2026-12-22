package domain_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/compliance/internal/domain"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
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
