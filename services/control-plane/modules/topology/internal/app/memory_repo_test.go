package app

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func TestMemoryRepoBoundedOutboxRetention(t *testing.T) {
	repo := newMemoryRepo()
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_outbox_bound")
	now := time.Now().UTC()

	total := DefaultMaxBufferedOutbox + 50
	for i := 0; i < total; i++ {
		node, err := domain.NewTopologyNode(
			fmt.Sprintf("id-%d", i),
			ws,
			fmt.Sprintf("urn:k8s:prod/svc/n%05d", i),
			"service",
			fmt.Sprintf("svc-%d", i),
			1,
			nil,
			nil,
			now,
		)
		if err != nil {
			t.Fatal(err)
		}
		rec := kernel.OutboxRecord{
			ID:           fmt.Sprintf("evt-%d", i),
			WorkspaceID:  ws,
			EventType:    EventTypeEntityUpserted,
			Subject:      "intermind.v1.ws_outbox_bound.topology.entity_upserted",
			AggregateURN: node.URN,
			CreatedAt:    now,
		}
		if err := repo.UpsertNodeWithOutbox(ctx, node, rec); err != nil {
			t.Fatal(err)
		}
	}

	if got := len(repo.outbox); got != DefaultMaxBufferedOutbox {
		t.Fatalf("expected outbox length capped at %d, got %d", DefaultMaxBufferedOutbox, got)
	}
	wantFirst := "evt-50"
	wantLast := fmt.Sprintf("evt-%d", total-1)
	if repo.outbox[0].ID != wantFirst {
		t.Fatalf("expected oldest retained outbox record %q, got %q", wantFirst, repo.outbox[0].ID)
	}
	if repo.outbox[len(repo.outbox)-1].ID != wantLast {
		t.Fatalf("expected newest retained outbox record %q, got %q", wantLast, repo.outbox[len(repo.outbox)-1].ID)
	}
}
