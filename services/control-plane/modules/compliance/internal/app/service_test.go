package app_test

import (
	"context"
	"errors"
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
	// Production without INTERMIND_COMPLIANCE_HMAC_KEY must fail closed.
	_, err := app.NewServiceWithEnv(nil, func(k string) string {
		if k == app.IntermindEnvVar {
			return "production"
		}
		return ""
	})
	if !errors.Is(err, app.ErrComplianceKeyRequired) {
		t.Fatalf("expected ErrComplianceKeyRequired in production, got %v", err)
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
