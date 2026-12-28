package repo_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/database/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/database/internal/repo"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func TestDBInstanceModelDomainRoundTrip(t *testing.T) {
	loc := time.FixedZone("UTC+8", 8*3600)
	now := time.Date(2026, 12, 25, 18, 0, 0, 0, loc)
	wsID := contracts.WorkspaceID("01944b5e-1111-7000-8000-000000000001")

	orig, err := domain.NewDBInstance(
		"01944b5e-5555-7000-8000-000000000001",
		wsID,
		"urn:db:prod/pg/orders",
		"orders-pg",
		domain.EnginePostgres,
		"10.0.0.10",
		5432,
		"orders",
		"vault://kv/prod/orders-pg",
		100,
		24,
		16,
		domain.StatusOnline,
		map[string]string{"tier": "primary", "region": "us-east-1"},
		3,
		now,
	)
	if err != nil {
		t.Fatalf("NewDBInstance failed: %v", err)
	}

	po, err := repo.FromDomain(orig)
	if err != nil {
		t.Fatalf("FromDomain failed: %v", err)
	}
	if po.TableName() != "cp.db_instances" {
		t.Fatalf("unexpected table name: %s", po.TableName())
	}
	if po.UpdatedAt.Location() != time.UTC {
		t.Fatalf("expected UTC UpdatedAt, got %v", po.UpdatedAt.Location())
	}

	got, err := po.ToDomain()
	if err != nil {
		t.Fatalf("ToDomain failed: %v", err)
	}
	if got.ID != orig.ID || got.WorkspaceID != orig.WorkspaceID || got.URN != orig.URN ||
		got.Engine != orig.Engine || got.Host != orig.Host || got.Port != orig.Port ||
		got.DatabaseName != orig.DatabaseName || got.CredentialRef != orig.CredentialRef ||
		got.PoolMaxConns != orig.PoolMaxConns || got.PoolActiveConns != orig.PoolActiveConns ||
		got.PoolIdleConns != orig.PoolIdleConns || got.Status != orig.Status ||
		got.Version != orig.Version || !got.UpdatedAt.Equal(orig.UpdatedAt) ||
		got.Metadata["tier"] != "primary" || got.Metadata["region"] != "us-east-1" {
		t.Fatalf("round-trip mismatch: got=%+v orig=%+v", got, orig)
	}

	// Empty metadata marshals as "{}".
	emptyMeta, err := domain.NewDBInstance(
		"01944b5e-5555-7000-8000-000000000002",
		wsID,
		"urn:db:prod/redis/cache",
		"cache-redis",
		domain.EngineRedis,
		"10.0.0.11",
		6379,
		"0",
		"secret://prod/redis/cache",
		50,
		5,
		10,
		domain.StatusDegraded,
		nil,
		1,
		now,
	)
	if err != nil {
		t.Fatal(err)
	}
	emptyPO, err := repo.FromDomain(emptyMeta)
	if err != nil {
		t.Fatal(err)
	}
	if string(emptyPO.MetadataJSON) != "{}" {
		t.Fatalf("expected empty JSON object for nil metadata, got %s", emptyPO.MetadataJSON)
	}

	// Corrupt metadata JSON / invalid fields fail ToDomain.
	badMeta := po
	badMeta.MetadataJSON = json.RawMessage(`{not-json`)
	if _, err := badMeta.ToDomain(); err == nil {
		t.Fatal("expected ToDomain to reject corrupt metadata JSON")
	}
	badEngine := po
	badEngine.Engine = "oracle"
	if _, err := badEngine.ToDomain(); err == nil {
		t.Fatal("expected ToDomain to reject invalid engine")
	}
	badCred := po
	badCred.CredentialRef = "password=leaked"
	if _, err := badCred.ToDomain(); err == nil {
		t.Fatal("expected ToDomain to reject plaintext credential_ref")
	}
	badStatus := po
	badStatus.Status = "exploding"
	if _, err := badStatus.ToDomain(); err == nil {
		t.Fatal("expected ToDomain to reject invalid status")
	}
}

func TestDatabaseRepositoryRejectsNonUUIDWorkspaceBeforeDB(t *testing.T) {
	r := repo.NewRepository(nil)
	if r == nil {
		t.Fatal("expected non-nil repository")
	}
	ctx := context.Background()
	badWS := contracts.WorkspaceID("ws_not_a_uuid")

	if err := r.Upsert(ctx, domain.DBInstance{WorkspaceID: badWS}); err == nil {
		t.Fatal("expected Upsert to reject non-UUID workspace")
	}
	if _, err := r.GetByURN(ctx, badWS, "urn:db:prod/pg/orders"); err == nil {
		t.Fatal("expected GetByURN to reject non-UUID workspace")
	}
	if _, err := r.ListByWorkspace(ctx, badWS); err == nil {
		t.Fatal("expected ListByWorkspace to reject non-UUID workspace")
	}
}
