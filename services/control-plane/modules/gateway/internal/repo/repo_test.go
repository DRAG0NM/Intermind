package repo_test

import (
	"context"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/gateway/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/gateway/internal/repo"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func TestSiteTunnelModelDomainRoundTrip(t *testing.T) {
	loc := time.FixedZone("UTC+8", 8*3600)
	now := time.Now().UTC().Truncate(time.Second).In(loc)
	expires := now.Add(24 * time.Hour)
	wsID := contracts.WorkspaceID("01944b5e-1111-7000-8000-000000000001")
	spiffeURI := "spiffe://intermind.local/ns/" + wsID.String() + "/sa/edge-agent-01"

	orig, err := domain.NewSiteTunnel(
		"01944b5e-6666-7000-8000-000000000001",
		wsID,
		"edge-agent-01",
		spiffeURI,
		domain.ProtocolQUIC,
		"192.0.2.10:4433",
		domain.StateConnected,
		expires,
		now,
		now,
	)
	if err != nil {
		t.Fatalf("NewSiteTunnel failed: %v", err)
	}

	po := repo.FromDomain(orig)
	if po.TableName() != "cp.site_tunnels" {
		t.Fatalf("unexpected table name: %s", po.TableName())
	}
	if po.CertExpiresAt.Location() != time.UTC || po.ConnectedAt.Location() != time.UTC || po.LastHeartbeatAt.Location() != time.UTC {
		t.Fatalf("expected UTC timestamps in PO, got expires=%v connected=%v hb=%v",
			po.CertExpiresAt.Location(), po.ConnectedAt.Location(), po.LastHeartbeatAt.Location())
	}

	got, err := po.ToDomain()
	if err != nil {
		t.Fatalf("ToDomain failed: %v", err)
	}
	if got != orig {
		t.Fatalf("round-trip mismatch: got=%+v orig=%+v", got, orig)
	}

	// Corrupt fields fail domain validation.
	badSPIFFE := po
	badSPIFFE.SPIFFEURI = "bearer://static-token"
	if _, err := badSPIFFE.ToDomain(); err == nil {
		t.Fatal("expected ToDomain to reject non-SPIFFE URI")
	}
	badWS := po
	badWS.WorkspaceID = "01944b5e-1111-7000-8000-000000000099"
	if _, err := badWS.ToDomain(); err == nil {
		t.Fatal("expected ToDomain to reject mismatched workspace_id vs SPIFFE URI")
	}
	badProto := po
	badProto.Protocol = "telnet"
	if _, err := badProto.ToDomain(); err == nil {
		t.Fatal("expected ToDomain to reject invalid protocol")
	}
	badState := po
	badState.State = "ghost"
	if _, err := badState.ToDomain(); err == nil {
		t.Fatal("expected ToDomain to reject invalid state")
	}
}

func TestGatewayRepositoryRejectsNonUUIDWorkspaceBeforeDB(t *testing.T) {
	r := repo.NewRepository(nil)
	if r == nil {
		t.Fatal("expected non-nil repository")
	}
	ctx := context.Background()
	badWS := contracts.WorkspaceID("ws_not_a_uuid")

	if err := r.Save(ctx, domain.SiteTunnel{WorkspaceID: badWS}); err == nil {
		t.Fatal("expected Save to reject non-UUID workspace")
	}
	if _, err := r.GetByID(ctx, badWS, "01944b5e-6666-7000-8000-000000000001"); err == nil {
		t.Fatal("expected GetByID to reject non-UUID workspace")
	}
	if _, err := r.ListByWorkspace(ctx, badWS); err == nil {
		t.Fatal("expected ListByWorkspace to reject non-UUID workspace")
	}
}
