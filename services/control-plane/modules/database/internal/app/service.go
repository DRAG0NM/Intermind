// Package app implements read-only database diagnostic use cases.
package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/database/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

var (
	ErrInstanceNotFound       = domain.ErrInstanceNotFound
	ErrMutatingQueryForbidden = domain.ErrMutatingQueryForbidden
	ErrInvalidEngine          = domain.ErrInvalidEngine
)

// DBInstanceRepository defines persistence ports for database instances.
type DBInstanceRepository interface {
	Upsert(ctx context.Context, inst domain.DBInstance) error
	GetByURN(ctx context.Context, ws contracts.WorkspaceID, urn string) (domain.DBInstance, error)
	ListByWorkspace(ctx context.Context, ws contracts.WorkspaceID) ([]domain.DBInstance, error)
}

// UpsertInstanceInput carries attributes to register or update a database instance.
type UpsertInstanceInput struct {
	WorkspaceID     contracts.WorkspaceID
	URN             string
	Name            string
	Engine          domain.Engine
	Host            string
	Port            int
	DatabaseName    string
	CredentialRef   string
	PoolMaxConns    int
	PoolActiveConns int
	PoolIdleConns   int
	Status          domain.InstanceStatus
	Metadata        map[string]string
}

// LiveDBInspector executes live read-only diagnostic queries against PostgreSQL.
type LiveDBInspector interface {
	InspectPoolStats(ctx context.Context, inst domain.DBInstance) (domain.PoolStats, error)
	InspectActiveQueries(ctx context.Context, probeQuery string) ([]domain.ActiveQuery, error)
}

type Service struct {
	repo      DBInstanceRepository
	guard     kernel.GuardClient
	inspector LiveDBInspector
}

func NewService(repo DBInstanceRepository) *Service {
	if repo == nil {
		repo = newMemoryRepo()
	}
	return &Service{repo: repo}
}

// WithGuard attaches an optional out-of-process intermind-guard client.
// When configured, SQL probes that pass local checks are also validated by the guard (fail-closed).
func (s *Service) WithGuard(guard kernel.GuardClient) *Service {
	s.guard = guard
	return s
}

// WithLiveInspector attaches an optional live read-only PostgreSQL inspector.
func (s *Service) WithLiveInspector(inspector LiveDBInspector) *Service {
	s.inspector = inspector
	return s
}

func (s *Service) UpsertInstance(ctx context.Context, in UpsertInstanceInput) (domain.DBInstance, error) {
	id, err := newUUID()
	if err != nil {
		return domain.DBInstance{}, err
	}
	version := int64(1)
	if existing, err := s.repo.GetByURN(ctx, in.WorkspaceID, in.URN); err == nil {
		id = existing.ID
		version = existing.Version + 1
	}
	inst, err := domain.NewDBInstance(
		id,
		in.WorkspaceID,
		in.URN,
		in.Name,
		in.Engine,
		in.Host,
		in.Port,
		in.DatabaseName,
		in.CredentialRef,
		in.PoolMaxConns,
		in.PoolActiveConns,
		in.PoolIdleConns,
		in.Status,
		in.Metadata,
		version,
		time.Now().UTC(),
	)
	if err != nil {
		return domain.DBInstance{}, err
	}
	if err := s.repo.Upsert(ctx, inst); err != nil {
		return domain.DBInstance{}, err
	}
	return inst, nil
}

func (s *Service) GetInstance(ctx context.Context, ws contracts.WorkspaceID, urn string) (domain.DBInstance, error) {
	if err := ws.Validate(); err != nil {
		return domain.DBInstance{}, err
	}
	return s.repo.GetByURN(ctx, ws, urn)
}

func (s *Service) ListInstances(ctx context.Context, ws contracts.WorkspaceID) ([]domain.DBInstance, error) {
	if err := ws.Validate(); err != nil {
		return nil, err
	}
	items, err := s.repo.ListByWorkspace(ctx, ws)
	if err != nil {
		return nil, err
	}
	sort.Slice(items, func(i, j int) bool { return items[i].URN < items[j].URN })
	return items, nil
}

func (s *Service) InspectPool(ctx context.Context, ws contracts.WorkspaceID, urn string) (domain.PoolStats, error) {
	inst, err := s.GetInstance(ctx, ws, urn)
	if err != nil {
		return domain.PoolStats{}, err
	}
	if s.inspector != nil && inst.Engine == domain.EnginePostgres {
		return s.inspector.InspectPoolStats(ctx, inst)
	}
	return inst.ComputePoolStats(), nil
}

func (s *Service) InspectActiveQueries(ctx context.Context, ws contracts.WorkspaceID, urn string, probeQuery string) ([]domain.ActiveQuery, error) {
	inst, err := s.GetInstance(ctx, ws, urn)
	if err != nil {
		return nil, err
	}
	if inst.Engine == domain.EngineRedis {
		return nil, fmt.Errorf("%w: active SQL queries are only supported on postgres/mysql", ErrInvalidEngine)
	}
	if strings.TrimSpace(probeQuery) != "" {
		if err := domain.ValidateReadOnlySQL(probeQuery); err != nil {
			return nil, err
		}
		if s.guard != nil {
			decision, err := s.guard.CheckSQL(ctx, probeQuery)
			if err != nil {
				return nil, fmt.Errorf("%w: intermind-guard validation failed: %v", ErrMutatingQueryForbidden, err)
			}
			if !decision.Allowed {
				reason := decision.Reason
				if reason == "" {
					reason = "query denied by intermind-guard"
				}
				return nil, fmt.Errorf("%w: %s", ErrMutatingQueryForbidden, reason)
			}
		}
	}
	if s.inspector != nil && inst.Engine == domain.EnginePostgres {
		return s.inspector.InspectActiveQueries(ctx, probeQuery)
	}
	queryText := strings.TrimSpace(probeQuery)
	if queryText == "" {
		if inst.Engine == domain.EnginePostgres {
			queryText = "SELECT pid, state, query FROM pg_stat_activity WHERE state = 'active'"
		} else {
			queryText = "SHOW PROCESSLIST"
		}
	}
	return []domain.ActiveQuery{
		{
			PID:        1042,
			State:      "active",
			DurationMS: 18,
			Query:      queryText,
		},
	}, nil
}

func (s *Service) InspectRedisInfo(ctx context.Context, ws contracts.WorkspaceID, urn string, command string) (domain.RedisInfo, error) {
	inst, err := s.GetInstance(ctx, ws, urn)
	if err != nil {
		return domain.RedisInfo{}, err
	}
	if inst.Engine != domain.EngineRedis {
		return domain.RedisInfo{}, fmt.Errorf("%w: redis_info requires engine=redis, got %s", ErrInvalidEngine, inst.Engine)
	}
	if err := domain.ValidateRedisReadOnlyCommand(command); err != nil {
		return domain.RedisInfo{}, err
	}
	cmd := strings.TrimSpace(command)
	if cmd == "" {
		cmd = "INFO"
	}
	return domain.RedisInfo{
		InstanceURN:      inst.URN,
		Command:          strings.ToUpper(cmd),
		ConnectedClients: inst.PoolActiveConns,
		UsedMemoryHuman:  "128M",
		Role:             "master",
		UptimeSeconds:    86400,
	}, nil
}

type memoryRepo struct {
	mu    sync.RWMutex
	items map[contracts.WorkspaceID]map[string]domain.DBInstance
}

func newMemoryRepo() *memoryRepo {
	return &memoryRepo{items: make(map[contracts.WorkspaceID]map[string]domain.DBInstance)}
}

func (m *memoryRepo) Upsert(_ context.Context, inst domain.DBInstance) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	wsMap, ok := m.items[inst.WorkspaceID]
	if !ok {
		wsMap = make(map[string]domain.DBInstance)
		m.items[inst.WorkspaceID] = wsMap
	}
	wsMap[inst.URN] = inst
	return nil
}

func (m *memoryRepo) GetByURN(_ context.Context, ws contracts.WorkspaceID, urn string) (domain.DBInstance, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if wsMap, ok := m.items[ws]; ok {
		if inst, found := wsMap[urn]; found {
			return inst, nil
		}
	}
	return domain.DBInstance{}, ErrInstanceNotFound
}

func (m *memoryRepo) ListByWorkspace(_ context.Context, ws contracts.WorkspaceID) ([]domain.DBInstance, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	wsMap := m.items[ws]
	out := make([]domain.DBInstance, 0, len(wsMap))
	for _, inst := range wsMap {
		out = append(out, inst)
	}
	return out, nil
}

func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate uuid: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32]), nil
}
