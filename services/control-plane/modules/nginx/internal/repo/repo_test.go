package repo_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx/internal/repo"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func TestNginxUpstreamModelDomainRoundTrip(t *testing.T) {
	loc := time.FixedZone("UTC-5", -5*3600)
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, loc)
	certExp := now.Add(60 * 24 * time.Hour).UTC()
	wsID := contracts.WorkspaceID("01944b5e-1111-7000-8000-000000000001")

	orig, err := domain.NewNginxUpstream(
		"01944b5e-7777-7000-8000-000000000001",
		wsID,
		"urn:nginx:prod/upstream/edge-api",
		"edge-api",
		"prod-edge",
		"urn:host:prod/node/lb-01",
		[]domain.BackendServer{
			{Address: "10.0.1.10:8080", Weight: 5, Status: "up", ActiveConns: 12, FailCount: 0},
		},
		[]domain.VHost{
			{ServerName: "api.example.com", ListenPort: 443, UpstreamName: "edge-api", TLSEnabled: true, CertSubject: "CN=api.example.com", CertExpiresAt: certExp},
		},
		"abc123def456",
		true,
		domain.StatusHealthy,
		2,
		now,
	)
	if err != nil {
		t.Fatalf("NewNginxUpstream failed: %v", err)
	}

	po, err := repo.FromDomain(orig)
	if err != nil {
		t.Fatalf("FromDomain failed: %v", err)
	}
	if po.TableName() != "cp.nginx_upstreams" {
		t.Fatalf("unexpected table name: %s", po.TableName())
	}
	if po.UpdatedAt.Location() != time.UTC {
		t.Fatalf("expected UTC UpdatedAt, got %v", po.UpdatedAt.Location())
	}

	got, err := po.ToDomain()
	if err != nil {
		t.Fatalf("ToDomain failed: %v", err)
	}
	if got.ID != orig.ID || got.URN != orig.URN || got.Name != orig.Name ||
		got.Cluster != orig.Cluster || got.HostURN != orig.HostURN ||
		got.ConfigHash != orig.ConfigHash || got.LastTestPassed != orig.LastTestPassed ||
		got.Status != orig.Status || got.Version != orig.Version ||
		!got.UpdatedAt.Equal(orig.UpdatedAt) ||
		len(got.Backends) != 1 || got.Backends[0].Address != "10.0.1.10:8080" ||
		len(got.VHosts) != 1 || got.VHosts[0].ServerName != "api.example.com" {
		t.Fatalf("round-trip mismatch: got=%+v orig=%+v", got, orig)
	}

	// Empty slices marshal as "[]".
	empty, err := domain.NewNginxUpstream(
		"01944b5e-7777-7000-8000-000000000002",
		wsID,
		"urn:nginx:prod/upstream/empty",
		"empty",
		"prod-edge",
		"",
		nil,
		nil,
		"",
		false,
		domain.StatusDegraded,
		1,
		now,
	)
	if err != nil {
		t.Fatal(err)
	}
	emptyPO, err := repo.FromDomain(empty)
	if err != nil {
		t.Fatal(err)
	}
	if string(emptyPO.BackendsJSON) != "[]" || string(emptyPO.VHostsJSON) != "[]" {
		t.Fatalf("expected empty JSON arrays, got backends=%s vhosts=%s", emptyPO.BackendsJSON, emptyPO.VHostsJSON)
	}

	// Corrupt JSON / invalid status fail ToDomain.
	badBackends := po
	badBackends.BackendsJSON = json.RawMessage(`{bad`)
	if _, err := badBackends.ToDomain(); err == nil {
		t.Fatal("expected ToDomain to reject corrupt backends JSON")
	}
	badVHosts := po
	badVHosts.VHostsJSON = json.RawMessage(`{bad`)
	if _, err := badVHosts.ToDomain(); err == nil {
		t.Fatal("expected ToDomain to reject corrupt vhosts JSON")
	}
	badStatus := po
	badStatus.Status = "burning"
	if _, err := badStatus.ToDomain(); err == nil {
		t.Fatal("expected ToDomain to reject invalid status")
	}
}

func TestNginxRepositoryRejectsNonUUIDWorkspaceBeforeDB(t *testing.T) {
	r := repo.NewRepository(nil)
	if r == nil {
		t.Fatal("expected non-nil repository")
	}
	ctx := context.Background()
	badWS := contracts.WorkspaceID("ws_not_a_uuid")

	if err := r.Upsert(ctx, domain.NginxUpstream{WorkspaceID: badWS}); err == nil {
		t.Fatal("expected Upsert to reject non-UUID workspace")
	}
	if _, err := r.GetByURN(ctx, badWS, "urn:nginx:prod/upstream/edge-api"); err == nil {
		t.Fatal("expected GetByURN to reject non-UUID workspace")
	}
	if _, err := r.ListByWorkspace(ctx, badWS); err == nil {
		t.Fatal("expected ListByWorkspace to reject non-UUID workspace")
	}
}
