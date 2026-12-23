package repo

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type recordedCall struct {
	sql  string
	args []any
}

type stubPgRow struct {
	scanFn func(dest ...any) error
}

func (r stubPgRow) Scan(dest ...any) error { return r.scanFn(dest...) }

type stubPgRows struct {
	idx  int
	data [][]any
	err  error
}

func (r *stubPgRows) Close()                                       {}
func (r *stubPgRows) Err() error                                   { return r.err }
func (r *stubPgRows) CommandTag() pgconn.CommandTag                { return pgconn.CommandTag{} }
func (r *stubPgRows) FieldDescriptions() []pgconn.FieldDescription { return nil }
func (r *stubPgRows) RawValues() [][]byte                          { return nil }
func (r *stubPgRows) Conn() *pgx.Conn                              { return nil }
func (r *stubPgRows) Values() ([]any, error)                       { return nil, nil }
func (r *stubPgRows) Next() bool {
	if r.idx >= len(r.data) {
		return false
	}
	r.idx++
	return true
}
func (r *stubPgRows) Scan(dest ...any) error {
	row := r.data[r.idx-1]
	if len(dest) != len(row) {
		return errors.New("column count mismatch")
	}
	for i := range dest {
		switch d := dest[i].(type) {
		case *string:
			*d = row[i].(string)
		case *int:
			*d = row[i].(int)
		case *int64:
			*d = row[i].(int64)
		case *[]byte:
			*d = row[i].([]byte)
		case *time.Time:
			*d = row[i].(time.Time)
		default:
			return errors.New("unsupported scan dest")
		}
	}
	return nil
}

type stubTx struct {
	execCalls  []recordedCall
	queryCalls []recordedCall
	queryFn    func(sql string, args ...any) (pgx.Rows, error)
	rowFn      func(sql string, args ...any) pgx.Row
	committed  bool
	rolledBack bool
}

func (t *stubTx) Exec(_ context.Context, sql string, args ...any) error {
	t.execCalls = append(t.execCalls, recordedCall{sql: sql, args: args})
	return nil
}
func (t *stubTx) Query(_ context.Context, sql string, args ...any) (pgx.Rows, error) {
	t.queryCalls = append(t.queryCalls, recordedCall{sql: sql, args: args})
	if t.queryFn != nil {
		return t.queryFn(sql, args...)
	}
	return &stubPgRows{}, nil
}
func (t *stubTx) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	t.queryCalls = append(t.queryCalls, recordedCall{sql: sql, args: args})
	if t.rowFn != nil {
		return t.rowFn(sql, args...)
	}
	return stubPgRow{scanFn: func(dest ...any) error { return pgx.ErrNoRows }}
}
func (t *stubTx) Commit(_ context.Context) error   { t.committed = true; return nil }
func (t *stubTx) Rollback(_ context.Context) error { t.rolledBack = true; return nil }

type stubPool struct {
	tx *stubTx
}

func (p *stubPool) Begin(_ context.Context) (pgxTx, error) { return p.tx, nil }

func TestPGXTopologyRepositoryNilPoolAndWorkspaceUUIDGuard(t *testing.T) {
	ctx := context.Background()
	nilRepo := NewPGXRepository(nil)
	validWS := contracts.WorkspaceID("11111111-1111-1111-1111-111111111111")

	if _, err := nilRepo.GetNodeByURN(ctx, validWS, "urn:k8s:prod/svc/a"); err == nil {
		t.Fatal("expected nil pool error on GetNodeByURN")
	}
	if _, err := nilRepo.ListClusters(ctx, validWS); err == nil {
		t.Fatal("expected nil pool error on ListClusters")
	}

	tx := &stubTx{}
	repo := &PGXTopologyRepository{db: &stubPool{tx: tx}}
	invalidWS := contracts.WorkspaceID("not-a-uuid")
	if _, err := repo.GetNodeByURN(ctx, invalidWS, "urn:k8s:prod/svc/a"); err == nil {
		t.Fatal("expected UUID validation error on GetNodeByURN")
	}
	if _, err := repo.BatchGetNodesByURNs(ctx, invalidWS, []string{}); err == nil {
		t.Fatal("expected UUID validation error on BatchGetNodesByURNs even with empty slice")
	}
	if _, err := repo.ListClusters(ctx, invalidWS); err == nil {
		t.Fatal("expected UUID validation error on ListClusters")
	}
	if _, err := repo.GetFederatedBlastRadius(ctx, invalidWS, "urn:k8s:prod/svc/a", 2); err == nil {
		t.Fatal("expected UUID validation error on GetFederatedBlastRadius")
	}
	if len(tx.execCalls) != 0 {
		t.Fatalf("expected zero DB calls when UUID validation fails, got %d", len(tx.execCalls))
	}
}

func TestPGXTopologyRepositoryEnforcesRLSAndSQLContracts(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 22, 11, 0, 0, 0, time.UTC)
	ws := contracts.WorkspaceID("11111111-1111-1111-1111-111111111111")

	node, err := domain.NewTopologyNode(
		"22222222-2222-2222-2222-222222222222",
		ws,
		"urn:k8s:prod-us-east/svc/gw",
		"service",
		"gw",
		1,
		map[string]string{"tier": "edge"},
		map[string]any{"replicas": 3},
		now,
	)
	if err != nil {
		t.Fatal(err)
	}
	node = node.WithCluster("prod-us-east", "us-east-1")

	tx := &stubTx{}
	repo := &PGXTopologyRepository{db: &stubPool{tx: tx}}
	err = repo.UpsertNodeWithOutbox(ctx, node, kernel.OutboxRecord{
		ID:           "33333333-3333-3333-3333-333333333333",
		WorkspaceID:  ws,
		EventType:    "topology.entity.upserted.v1",
		Subject:      "intermind.v1.ws.topology.entity_upserted",
		AggregateURN: node.URN,
		Payload:      json.RawMessage(`{"ok":true}`),
		CreatedAt:    now,
	})
	if err != nil {
		t.Fatalf("UpsertNodeWithOutbox failed: %v", err)
	}
	if !tx.committed || len(tx.execCalls) != 4 {
		t.Fatalf("expected committed tx with 4 exec calls (set_config + node + federated_clusters + outbox), committed=%v calls=%d", tx.committed, len(tx.execCalls))
	}
	if !strings.Contains(tx.execCalls[0].sql, "app.current_workspace_id") || tx.execCalls[0].args[0] != ws.String() {
		t.Fatalf("expected RLS set_config first with ws=%s, got %+v", ws, tx.execCalls[0])
	}
	if !strings.Contains(tx.execCalls[1].sql, "cp.topology_nodes") || !strings.Contains(tx.execCalls[1].sql, "cluster_id") || !strings.Contains(tx.execCalls[1].sql, "region") {
		t.Fatalf("expected upsert SQL targeting cp.topology_nodes with cluster_id/region, got:\n%s", tx.execCalls[1].sql)
	}
	if !strings.Contains(tx.execCalls[2].sql, "cp.federated_clusters") {
		t.Fatalf("expected federated_clusters upsert SQL, got:\n%s", tx.execCalls[2].sql)
	}
	if !strings.Contains(tx.execCalls[3].sql, "cp.outbox_events") {
		t.Fatalf("expected outbox insert SQL targeting cp.outbox_events, got:\n%s", tx.execCalls[3].sql)
	}

	// UpsertCluster persists directly to cp.federated_clusters under RLS.
	upClusterTx := &stubTx{}
	repo.db = &stubPool{tx: upClusterTx}
	if err := repo.UpsertCluster(ctx, ws, domain.FederatedClusterRecord{
		ClusterID: "prod-ap-sg",
		Region:    "ap-southeast-1",
		Provider:  "eks",
		Status:    "healthy",
		NodeCount: 5,
		UpdatedAt: now,
	}); err != nil {
		t.Fatalf("UpsertCluster failed: %v", err)
	}
	if !upClusterTx.committed || len(upClusterTx.execCalls) != 2 || !strings.Contains(upClusterTx.execCalls[1].sql, "cp.federated_clusters") {
		t.Fatalf("expected RLS set_config + federated_clusters upsert, got %+v", upClusterTx.execCalls)
	}

	// ListClusters executes under RLS and queries cp.federated_clusters.
	clusterTx := &stubTx{
		queryFn: func(sql string, _ ...any) (pgx.Rows, error) {
			if !strings.Contains(sql, "cp.federated_clusters") {
				t.Fatalf("expected cp.federated_clusters query, got:\n%s", sql)
			}
			return &stubPgRows{
				data: [][]any{
					{"prod-eu-west", "eu-west-1", 4},
					{"prod-us-east", "us-east-1", 7},
				},
			}, nil
		},
	}
	repo.db = &stubPool{tx: clusterTx}
	clusters, err := repo.ListClusters(ctx, ws)
	if err != nil {
		t.Fatalf("ListClusters failed: %v", err)
	}
	if !clusterTx.committed || len(clusterTx.execCalls) != 1 || !strings.Contains(clusterTx.execCalls[0].sql, "app.current_workspace_id") {
		t.Fatalf("expected RLS set_config + commit on ListClusters")
	}
	if len(clusters) != 2 || clusters[0].ClusterID != "prod-eu-west" || clusters[0].NodeCount != 4 {
		t.Fatalf("unexpected clusters: %+v", clusters)
	}

	// GetNodeByURN maps pgx.ErrNoRows to domain.ErrNodeNotFound.
	missTx := &stubTx{}
	repo.db = &stubPool{tx: missTx}
	if _, err := repo.GetNodeByURN(ctx, ws, "urn:k8s:missing"); !errors.Is(err, domain.ErrNodeNotFound) {
		t.Fatalf("expected domain.ErrNodeNotFound, got %v", err)
	}
}
