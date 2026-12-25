package app_test

import (
	"context"
	"errors"
	"fmt"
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

func TestManagedHostCredentialRefRejectsEmbeddedUserPass(t *testing.T) {
	badRefs := []string{
		"vault://kv/admin:s3cret@host",
		"kms://region/admin:pw@key",
		"spiffe://cluster/ns/user:pass@sa",
		"vault://admin:s3cret@kv/prod/db",
	}
	for _, ref := range badRefs {
		if err := domain.ValidateCredentialRef(ref); err == nil {
			t.Fatalf("expected embedded user:pass@ credential_ref %q to be rejected", ref)
		}
	}
}

func TestManagedHostMemoryRepoFIFOEviction(t *testing.T) {
	ctx := context.Background()
	svc := app.NewService(nil).WithMaxInMemoryHosts(3)
	ws1 := contracts.WorkspaceID("ws_evict_1")
	ws2 := contracts.WorkspaceID("ws_evict_2")

	upsert := func(ws contracts.WorkspaceID, urn string) {
		t.Helper()
		if _, err := svc.UpsertHost(ctx, app.UpsertHostInput{
			WorkspaceID:   ws,
			URN:           urn,
			Hostname:      "node",
			Address:       "10.0.0.1",
			CredentialRef: "vault://kv/prod/ssh/node",
			Status:        domain.HostOnline,
		}); err != nil {
			t.Fatalf("UpsertHost(%s, %s) failed: %v", ws, urn, err)
		}
	}

	upsert(ws1, "urn:host:1")
	upsert(ws2, "urn:host:2")
	upsert(ws1, "urn:host:3")
	// Updating an existing host must not double-count or evict the oldest entry.
	upsert(ws1, "urn:host:1")
	if _, err := svc.GetHost(ctx, ws1, "urn:host:1"); err != nil {
		t.Fatalf("expected updated urn:host:1 to remain present: %v", err)
	}
	if _, err := svc.GetHost(ctx, ws2, "urn:host:2"); err != nil {
		t.Fatalf("expected urn:host:2 to remain present after update of urn:host:1: %v", err)
	}

	// Inserting 4th distinct host evicts oldest (urn:host:1).
	upsert(ws2, "urn:host:4")
	if _, err := svc.GetHost(ctx, ws1, "urn:host:1"); !errors.Is(err, app.ErrHostNotFound) {
		t.Fatalf("expected oldest urn:host:1 to be evicted, got err=%v", err)
	}
	for _, tc := range []struct {
		ws  contracts.WorkspaceID
		urn string
	}{
		{ws2, "urn:host:2"},
		{ws1, "urn:host:3"},
		{ws2, "urn:host:4"},
	} {
		if _, err := svc.GetHost(ctx, tc.ws, tc.urn); err != nil {
			t.Fatalf("expected %s/%s to remain present: %v", tc.ws, tc.urn, err)
		}
	}
	// Inserting 5th distinct host evicts urn:host:2, leaving ws2 with only urn:host:4.
	upsert(ws1, "urn:host:5")
	if _, err := svc.GetHost(ctx, ws2, "urn:host:2"); !errors.Is(err, app.ErrHostNotFound) {
		t.Fatalf("expected urn:host:2 to be evicted, got err=%v", err)
	}
	ws1List, err := svc.ListHosts(ctx, ws1)
	if err != nil || len(ws1List) != 2 {
		t.Fatalf("expected 2 hosts in ws1, got len=%d err=%v", len(ws1List), err)
	}
	ws2List, err := svc.ListHosts(ctx, ws2)
	if err != nil || len(ws2List) != 1 {
		t.Fatalf("expected 1 host in ws2, got len=%d err=%v", len(ws2List), err)
	}
}

func TestManagedHostBatchGetByURNsCap(t *testing.T) {
	ctx := context.Background()
	svc := app.NewService(nil)
	ws := contracts.WorkspaceID("ws_batch_cap")

	exact := make([]string, app.MaxBatchURNs)
	for i := range exact {
		exact[i] = fmt.Sprintf("urn:host:prod/node/%d", i)
	}
	if _, err := svc.BatchGetByURNs(ctx, ws, exact); err != nil {
		t.Fatalf("expected exactly MaxBatchURNs (%d) to succeed, got %v", app.MaxBatchURNs, err)
	}

	tooMany := append(exact, "urn:host:prod/node/overflow")
	if _, err := svc.BatchGetByURNs(ctx, ws, tooMany); !errors.Is(err, app.ErrBatchTooLarge) {
		t.Fatalf("expected ErrBatchTooLarge for %d URNs, got %v", len(tooMany), err)
	}
}
