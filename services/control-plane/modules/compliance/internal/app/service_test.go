package app_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/compliance/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/compliance/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

type failingAuditRepo struct {
	err error
}

func (f *failingAuditRepo) AppendAudit(context.Context, domain.AuditEntry) error {
	return f.err
}
func (f *failingAuditRepo) ListAudit(context.Context, contracts.WorkspaceID, int) ([]domain.AuditEntry, error) {
	return nil, nil
}
func (f *failingAuditRepo) SaveLegalHold(context.Context, domain.LegalHold) error {
	return nil
}
func (f *failingAuditRepo) ListLegalHolds(context.Context, contracts.WorkspaceID) ([]domain.LegalHold, error) {
	return nil, nil
}

func TestComplianceKeyLoadingFailClosedInProductionAndPersistentWithEnv(t *testing.T) {
	// Production (and "prod" alias) without INTERMIND_COMPLIANCE_HMAC_KEY must fail closed.
	for _, envVal := range []string{"production", "prod", " PROD "} {
		_, err := app.NewServiceWithEnv(nil, func(k string) string {
			if k == app.IntermindEnvVar {
				return envVal
			}
			return ""
		})
		if !errors.Is(err, app.ErrComplianceKeyRequired) {
			t.Fatalf("expected ErrComplianceKeyRequired for INTERMIND_ENV=%q, got %v", envVal, err)
		}
	}

	// Dev without key falls back to ephemeral key.
	devSvc, err := app.NewServiceWithEnv(nil, func(string) string { return "" })
	if err != nil {
		t.Fatalf("expected dev ephemeral fallback to succeed, got %v", err)
	}
	if !devSvc.IsEphemeralKey() {
		t.Fatal("expected IsEphemeralKey=true when env key unset")
	}

	// Persistent env key yields deterministic signing keys across restarts.
	envWithKey := func(k string) string {
		switch k {
		case app.IntermindEnvVar:
			return "production"
		case app.ComplianceHMACKeyEnvVar:
			return "persistent-compliance-secret-key-32b"
		default:
			return ""
		}
	}
	svc1, err := app.NewServiceWithEnv(nil, envWithKey)
	if err != nil {
		t.Fatalf("svc1 init failed: %v", err)
	}
	svc2, err := app.NewServiceWithEnv(nil, envWithKey)
	if err != nil {
		t.Fatalf("svc2 init failed: %v", err)
	}
	if svc1.IsEphemeralKey() || svc2.IsEphemeralKey() {
		t.Fatal("expected IsEphemeralKey=false when INTERMIND_COMPLIANCE_HMAC_KEY is set")
	}

	bundle, err := svc1.BuildSignedEvidenceBundle(context.Background(), "ws_comp_01", "auditor-1", []domain.EvidenceFileInput{
		{Path: "audit.json", Content: []byte(`{"ok":true}`)},
	})
	if err != nil {
		t.Fatalf("BuildSignedEvidenceBundle failed: %v", err)
	}
	if bundle.HMACSignatureHex == "" {
		t.Fatal("expected HMACSignatureHex to be populated")
	}
	// Second instance after "restart" must verify bundle created by first instance.
	if err := svc2.VerifyEvidenceBundle(bundle); err != nil {
		t.Fatalf("expected persistent key to verify bundle across instances: %v", err)
	}

	// Tampering HMAC signature fails verification.
	tampered := bundle
	tampered.HMACSignatureHex = "0000000000000000000000000000000000000000000000000000000000000000"
	if err := svc2.VerifyEvidenceBundle(tampered); !errors.Is(err, domain.ErrEvidenceTampered) {
		t.Fatalf("expected ErrEvidenceTampered for forged HMAC, got %v", err)
	}
}

func TestComplianceBuildEvidenceBundlePropagatesAuditWriteErrors(t *testing.T) {
	writeErr := errors.New("disk full: audit log write failed")
	svc, err := app.NewServiceWithEnv(&failingAuditRepo{err: writeErr}, func(k string) string {
		if k == app.ComplianceHMACKeyEnvVar {
			return "test-compliance-key"
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.BuildSignedEvidenceBundle(context.Background(), "ws_comp_02", "auditor-2", []domain.EvidenceFileInput{
		{Path: "report.txt", Content: []byte("incident report")},
	})
	if !errors.Is(err, writeErr) {
		t.Fatalf("expected audit write error to propagate, got %v", err)
	}
}

func TestComplianceProductionWeakKeyRejected(t *testing.T) {
	for _, envVal := range []string{"production", "prod"} {
		_, err := app.NewServiceWithEnv(nil, func(k string) string {
			switch k {
			case app.IntermindEnvVar:
				return envVal
			case app.ComplianceHMACKeyEnvVar:
				return strings.Repeat("k", app.MinComplianceHMACKeyBytes-1)
			default:
				return ""
			}
		})
		if !errors.Is(err, app.ErrComplianceKeyWeak) {
			t.Fatalf("expected ErrComplianceKeyWeak for INTERMIND_ENV=%q with short key, got %v", envVal, err)
		}
	}

	// Exactly 32 bytes succeeds in production.
	svc, err := app.NewServiceWithEnv(nil, func(k string) string {
		switch k {
		case app.IntermindEnvVar:
			return "production"
		case app.ComplianceHMACKeyEnvVar:
			return strings.Repeat("k", app.MinComplianceHMACKeyBytes)
		default:
			return ""
		}
	})
	if err != nil || svc == nil {
		t.Fatalf("expected 32-byte key to succeed in production, got svc=%v err=%v", svc, err)
	}

	// Non-production still permits short keys for dev/test convenience.
	devSvc, err := app.NewServiceWithEnv(nil, func(k string) string {
		if k == app.ComplianceHMACKeyEnvVar {
			return "short-dev-key"
		}
		return ""
	})
	if err != nil || devSvc == nil {
		t.Fatalf("expected short key to succeed outside production, got err=%v", err)
	}
}

func TestComplianceLegalHoldBoundedFIFOEviction(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_comp_holds")
	svc, err := app.NewServiceWithEnv(nil, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	svc.WithMaxBufferedLegalHolds(3)

	for i := 0; i < 5; i++ {
		if _, err := svc.CreateLegalHold(ctx, ws, fmt.Sprintf("target-%d", i), "investigation", "secops"); err != nil {
			t.Fatalf("CreateLegalHold %d failed: %v", i, err)
		}
	}
	holds, err := svc.ListLegalHolds(ctx, ws)
	if err != nil {
		t.Fatal(err)
	}
	if len(holds) != 3 {
		t.Fatalf("expected bounded legal hold buffer length 3, got %d", len(holds))
	}
	if holds[0].TargetRef != "target-2" || holds[1].TargetRef != "target-3" || holds[2].TargetRef != "target-4" {
		t.Fatalf("expected oldest 2 holds evicted, got [%s, %s, %s]", holds[0].TargetRef, holds[1].TargetRef, holds[2].TargetRef)
	}
}

func TestComplianceEvidenceBundleSizeBounds(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_comp_bounds")
	svc, err := app.NewServiceWithEnv(nil, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}

	tooManyFiles := make([]domain.EvidenceFileInput, app.MaxEvidenceBundleFiles+1)
	for i := range tooManyFiles {
		tooManyFiles[i] = domain.EvidenceFileInput{
			Path:    fmt.Sprintf("f-%d.txt", i),
			Content: []byte("ok"),
		}
	}
	if _, err := svc.BuildSignedEvidenceBundle(ctx, ws, "auditor", tooManyFiles); !errors.Is(err, app.ErrEvidenceBundleTooLarge) {
		t.Fatalf("expected ErrEvidenceBundleTooLarge for >%d files, got %v", app.MaxEvidenceBundleFiles, err)
	}

	oversized := []domain.EvidenceFileInput{
		{Path: "big.bin", Content: make([]byte, app.MaxEvidenceBundleTotalBytes+1)},
	}
	if _, err := svc.BuildSignedEvidenceBundle(ctx, ws, "auditor", oversized); !errors.Is(err, app.ErrEvidenceBundleTooLarge) {
		t.Fatalf("expected ErrEvidenceBundleTooLarge for >%d total bytes, got %v", app.MaxEvidenceBundleTotalBytes, err)
	}
}

func TestComplianceMemoryAuditFIFOEvictionPreservesChainAnchor(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_comp_evict")
	wsOther := contracts.WorkspaceID("ws_comp_other")
	svc, err := app.NewServiceWithEnv(nil, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	svc.WithMaxBufferedAudits(4)

	for i := 0; i < 7; i++ {
		if _, err := svc.AppendAudit(ctx, ws, "auditor", "policy.check", fmt.Sprintf("urn:res:%d", i), "allow", map[string]any{"i": i}); err != nil {
			t.Fatalf("AppendAudit %d failed: %v", i, err)
		}
		if i == 2 {
			if _, err := svc.AppendAudit(ctx, wsOther, "auditor", "other.check", "urn:other:0", "allow", nil); err != nil {
				t.Fatalf("AppendAudit wsOther failed: %v", err)
			}
		}
	}

	// Retained entries for ws must verify cleanly from the evictedBasePrevHash anchor.
	n, err := svc.VerifyAuditChain(ctx, ws)
	if err != nil {
		t.Fatalf("expected VerifyAuditChain to succeed after FIFO eviction, got %v", err)
	}
	if n != 4 {
		t.Fatalf("expected 4 retained entries for ws, got %d", n)
	}

	// wsOther was completely evicted so VerifyAuditChain returns (0, nil).
	if m, err := svc.VerifyAuditChain(ctx, wsOther); err != nil || m != 0 {
		t.Fatalf("expected (0, nil) for evicted wsOther, got (%d, %v)", m, err)
	}

	// Default >4096 boundary check: appending 4100 entries with default cap still verifies.
	defaultSvc, err := app.NewServiceWithEnv(nil, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < app.DefaultMaxBufferedAudits+5; i++ {
		if _, err := defaultSvc.AppendAudit(ctx, ws, "auditor", "bulk.check", "urn:bulk", "allow", nil); err != nil {
			t.Fatalf("bulk AppendAudit %d failed: %v", i, err)
		}
	}
	count, err := defaultSvc.VerifyAuditChain(ctx, ws)
	if err != nil {
		t.Fatalf("expected VerifyAuditChain to succeed after >%d entries, got %v", app.DefaultMaxBufferedAudits, err)
	}
	if count != app.DefaultMaxBufferedAudits {
		t.Fatalf("expected %d retained entries, got %d", app.DefaultMaxBufferedAudits, count)
	}
}
