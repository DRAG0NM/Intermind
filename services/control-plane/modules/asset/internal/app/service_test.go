package app_test

import (
	"context"
	"testing"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/asset/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/asset/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func TestManagedHostCredentialRefInvariantAndBatchGet(t *testing.T) {
	svc := app.NewService(nil)
	ws := contracts.WorkspaceID("ws_prod_01")

	// Plaintext secrets, non-URI prefixes, embedded credentials, and whitespace must be rejected.
	badRefs := []string{
		"",
		"password=supersecret",
		"-----BEGIN OPENSSH PRIVATE KEY-----",
		"raw-static-api-key",
		"vault:secret/prod/ssh/web-01",
		"kms:arn:aws:kms:us-east-1:123:key/abc",
		"enc:envelope/db-01",
		"vault://user:pass@vault.local/kv/db",
		"vault://kv/prod/has space",
		" vault://kv/prod/leading",
		"kms://",
		"spiffe://intermind.local",
	}
	for _, ref := range badRefs {
		_, err := svc.UpsertHost(context.Background(), app.UpsertHostInput{
			WorkspaceID:   ws,
			URN:           "urn:host:prod/node/bad",
			Hostname:      "bad-node",
			Address:       "10.0.0.1",
			CredentialRef: ref,
			Status:        domain.HostOnline,
		})
		if err == nil {
			t.Fatalf("expected credential_ref %q to be rejected", ref)
		}
	}

	h1, err := svc.UpsertHost(context.Background(), app.UpsertHostInput{
		WorkspaceID:   ws,
		URN:           "urn:host:prod/node/web-01",
		Hostname:      "web-01",
		Address:       "10.0.1.10",
		OS:            "linux",
		Arch:          "amd64",
		CredentialRef: "vault://kv/prod/ssh/web-01",
		Status:        domain.HostOnline,
	})
	if err != nil {
		t.Fatalf("UpsertHost h1 failed: %v", err)
	}
	if h1.Version != 1 {
		t.Fatalf("expected version 1, got %d", h1.Version)
	}

	h1v2, err := svc.UpsertHost(context.Background(), app.UpsertHostInput{
		WorkspaceID:   ws,
		URN:           "urn:host:prod/node/web-01",
		Hostname:      "web-01",
		Address:       "10.0.1.10",
		CredentialRef: "kms://aws/us-east-1/key-abc",
		Status:        domain.HostDegraded,
	})
	if err != nil {
		t.Fatalf("UpsertHost h1v2 failed: %v", err)
	}
	if h1v2.Version != 2 || h1v2.ID != h1.ID {
		t.Fatalf("expected same ID and bumped version 2, got id=%s v=%d", h1v2.ID, h1v2.Version)
	}

	if _, err := svc.UpsertHost(context.Background(), app.UpsertHostInput{
		WorkspaceID:   ws,
		URN:           "urn:host:prod/node/db-01",
		Hostname:      "db-01",
		Address:       "10.0.2.20",
		CredentialRef: "spiffe://intermind.local/host/db-01",
		Status:        domain.HostOnline,
	}); err != nil {
		t.Fatalf("UpsertHost h2 failed: %v", err)
	}

	// BatchGetByURNs returns only matching workspace hosts without duplicates.
	batch, err := svc.BatchGetByURNs(context.Background(), ws, []string{
		"urn:host:prod/node/web-01",
		"urn:host:prod/node/web-01",
		"urn:host:prod/node/db-01",
		"urn:host:prod/node/missing",
	})
	if err != nil {
		t.Fatalf("BatchGetByURNs failed: %v", err)
	}
	if len(batch) != 2 {
		t.Fatalf("expected 2 hosts from BatchGetByURNs, got %d", len(batch))
	}

	// Cross-workspace isolation.
	otherBatch, err := svc.BatchGetByURNs(context.Background(), "ws_other", []string{"urn:host:prod/node/web-01"})
	if err != nil {
		t.Fatalf("BatchGetByURNs other ws failed: %v", err)
	}
	if len(otherBatch) != 0 {
		t.Fatalf("expected 0 hosts from other workspace, got %d", len(otherBatch))
	}
}
