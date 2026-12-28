package repo_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/plugin/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/plugin/internal/repo"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func sampleL1Manifest() domain.PluginManifest {
	return domain.PluginManifest{
		APIVersion:  domain.ExpectedAPIVersion,
		ID:          "log-parser",
		Name:        "Log Parser",
		Version:     "1.2.3",
		Description: "Parses structured logs inside a strict L1 WASM sandbox.",
		Tier:        domain.TierL1WASM,
		Capabilities: []domain.CapabilityDecl{
			{Name: "logs.parse", RiskLevel: "read"},
		},
		Runtime: json.RawMessage(`{"wasm_artifact":"oci://registry.intermind.local/plugins/log-parser:1.2.3","wit_interface":"intermind:logs/parser@0.1.0","engine":"wasmtime","sandbox":{"allow_filesystem":false,"allow_network":false,"allow_env":false,"max_memory_mb":64,"execution_timeout_ms":500}}`),
	}
}

func TestPluginRegistrationModelDomainRoundTrip(t *testing.T) {
	loc := time.FixedZone("UTC+8", 8*3600)
	now := time.Date(2026, 12, 25, 18, 0, 0, 0, loc)
	healthAt := now.Add(-1 * time.Minute)
	wsID := contracts.WorkspaceID("01944b5e-1111-7000-8000-000000000001")

	orig, err := domain.NewPluginRegistration(
		"01944b5e-8888-7000-8000-000000000001",
		wsID,
		sampleL1Manifest(),
		true,
		domain.HealthHealthy,
		&healthAt,
		"wasm module ready",
		now,
		now,
	)
	if err != nil {
		t.Fatalf("NewPluginRegistration failed: %v", err)
	}

	po, err := repo.FromDomain(orig)
	if err != nil {
		t.Fatalf("FromDomain failed: %v", err)
	}
	if po.TableName() != "cp.plugin_registrations" {
		t.Fatalf("unexpected table name: %s", po.TableName())
	}
	if po.RegisteredAt.Location() != time.UTC || po.UpdatedAt.Location() != time.UTC {
		t.Fatalf("expected UTC timestamps in PO, got reg=%v upd=%v", po.RegisteredAt.Location(), po.UpdatedAt.Location())
	}

	got, err := po.ToDomain()
	if err != nil {
		t.Fatalf("ToDomain failed: %v", err)
	}
	if got.ID != orig.ID || got.PluginID != orig.PluginID || got.Name != orig.Name ||
		got.Version != orig.Version || got.Tier != orig.Tier || got.Enabled != orig.Enabled ||
		got.HealthStatus != orig.HealthStatus || got.LastHealthMsg != orig.LastHealthMsg ||
		got.LastHealthAt == nil || !got.LastHealthAt.Equal(healthAt) ||
		!got.RegisteredAt.Equal(orig.RegisteredAt) || !got.UpdatedAt.Equal(orig.UpdatedAt) {
		t.Fatalf("round-trip mismatch: got=%+v orig=%+v", got, orig)
	}

	// Nil LastHealthAt round-trips cleanly.
	noHealth, err := domain.NewPluginRegistration(
		"01944b5e-8888-7000-8000-000000000002",
		wsID,
		sampleL1Manifest(),
		false,
		domain.HealthUnknown,
		nil,
		"",
		now,
		now,
	)
	if err != nil {
		t.Fatal(err)
	}
	noHealthPO, err := repo.FromDomain(noHealth)
	if err != nil {
		t.Fatal(err)
	}
	noHealthGot, err := noHealthPO.ToDomain()
	if err != nil {
		t.Fatal(err)
	}
	if noHealthGot.LastHealthAt != nil {
		t.Fatalf("expected nil LastHealthAt, got %v", noHealthGot.LastHealthAt)
	}

	// Corrupt manifest JSON, invalid health status, and sandbox violation fail ToDomain.
	badManifest := po
	badManifest.ManifestJSON = json.RawMessage(`{corrupt`)
	if _, err := badManifest.ToDomain(); err == nil {
		t.Fatal("expected ToDomain to reject corrupt manifest JSON")
	}
	badHealth := po
	badHealth.HealthStatus = "on-fire"
	if _, err := badHealth.ToDomain(); err == nil {
		t.Fatal("expected ToDomain to reject invalid health_status")
	}
	unsafe := sampleL1Manifest()
	unsafe.Runtime = json.RawMessage(`{"wasm_artifact":"oci://registry.intermind.local/plugins/bad:1.0.0","wit_interface":"intermind:logs/parser@0.1.0","sandbox":{"allow_filesystem":true,"allow_network":false,"allow_env":false}}`)
	unsafeRaw, _ := json.Marshal(unsafe)
	badSandbox := po
	badSandbox.ManifestJSON = unsafeRaw
	if _, err := badSandbox.ToDomain(); err == nil {
		t.Fatal("expected ToDomain to reject L1 sandbox violation")
	}
}

func TestPluginRepositoryRejectsNonUUIDWorkspaceBeforeDB(t *testing.T) {
	r := repo.NewRepository(nil)
	if r == nil {
		t.Fatal("expected non-nil repository")
	}
	ctx := context.Background()
	badWS := contracts.WorkspaceID("ws_not_a_uuid")

	if err := r.Upsert(ctx, domain.PluginRegistration{WorkspaceID: badWS}); err == nil {
		t.Fatal("expected Upsert to reject non-UUID workspace")
	}
	if _, err := r.GetByPluginID(ctx, badWS, "log-parser"); err == nil {
		t.Fatal("expected GetByPluginID to reject non-UUID workspace")
	}
	if _, err := r.ListByWorkspace(ctx, badWS); err == nil {
		t.Fatal("expected ListByWorkspace to reject non-UUID workspace")
	}
	if err := r.Delete(ctx, badWS, "log-parser"); err == nil {
		t.Fatal("expected Delete to reject non-UUID workspace")
	}
}
