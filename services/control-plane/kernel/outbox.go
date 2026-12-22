package kernel

import (
	"context"
	"encoding/json"
	"time"

	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

// OutboxRecord mirrors a row written atomically to cp.outbox_events inside a
// domain database transaction before asynchronous NATS JetStream relay.
type OutboxRecord struct {
	ID           string
	WorkspaceID  contracts.WorkspaceID
	EventType    string
	Subject      string
	AggregateURN string
	Payload      json.RawMessage
	CreatedAt    time.Time
}

// OutboxWriter is the port for appending outbox records inside the caller's
// active database transaction.
type OutboxWriter interface {
	Append(ctx context.Context, record OutboxRecord) error
}
