// Package app implements asset use cases and repository ports including BatchGetByURNs.
package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/asset/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

const (
	// DefaultMaxInMemoryHosts caps the in-memory managed host store to prevent OOM.
	DefaultMaxInMemoryHosts = 4096
	// MaxBatchURNs caps the number of URNs allowed in a single BatchGetByURNs request.
	MaxBatchURNs = 256
)

// ErrHostNotFound re-exports domain.ErrHostNotFound for callers of app.
var ErrHostNotFound = domain.ErrHostNotFound

// ErrBatchTooLarge is returned when BatchGetByURNs receives more than MaxBatchURNs items.
var ErrBatchTooLarge = errors.New("batch URN count exceeds maximum limit")

// ManagedHostRepository defines persistence ports preventing cross-module N+1 lookups.
type ManagedHostRepository interface {
	Upsert(ctx context.Context, host domain.ManagedHost) error
	GetByURN(ctx context.Context, ws contracts.WorkspaceID, urn string) (domain.ManagedHost, error)
	BatchGetByURNs(ctx context.Context, ws contracts.WorkspaceID, urns []string) ([]domain.ManagedHost, error)
	ListByWorkspace(ctx context.Context, ws contracts.WorkspaceID) ([]domain.ManagedHost, error)
}

// UpsertHostInput carries validated attributes to register or update a managed host.
type UpsertHostInput struct {
	WorkspaceID   contracts.WorkspaceID
	URN           string
	Hostname      string
	Address       string
	OS            string
	Arch          string
	CredentialRef string
	Labels        map[string]string
	ClusterID     string
	Region        string
	Status        domain.HostStatus
}

// Service coordinates managed host operations.
type Service struct {
	repo ManagedHostRepository
}

func NewService(repo ManagedHostRepository) *Service {
	if repo == nil {
		repo = newMemoryRepo(DefaultMaxInMemoryHosts)
	}
	return &Service{repo: repo}
}

// WithMaxInMemoryHosts overrides the bounded host limit when using the in-memory repository.
func (s *Service) WithMaxInMemoryHosts(maxHosts int) *Service {
	if mr, ok := s.repo.(*memoryRepo); ok && maxHosts > 0 {
		mr.setMaxHosts(maxHosts)
	}
	return s
}

// WithRepository replaces the backing repository (used when wiring pgxpool after construction).
func (s *Service) WithRepository(repo ManagedHostRepository) *Service {
	if repo != nil {
		s.repo = repo
	}
	return s
}

func (s *Service) UpsertHost(ctx context.Context, in UpsertHostInput) (domain.ManagedHost, error) {
	id, err := newUUID()
	if err != nil {
		return domain.ManagedHost{}, err
	}
	version := int64(1)
	if existing, err := s.repo.GetByURN(ctx, in.WorkspaceID, in.URN); err == nil {
		id = existing.ID
		version = existing.Version + 1
	}
	host, err := domain.NewManagedHost(
		id,
		in.WorkspaceID,
		in.URN,
		in.Hostname,
		in.Address,
		in.OS,
		in.Arch,
		in.CredentialRef,
		in.Labels,
		in.Status,
		version,
		time.Now().UTC(),
	)
	if err != nil {
		return domain.ManagedHost{}, err
	}
	host = host.WithCluster(in.ClusterID, in.Region)
	if err := s.repo.Upsert(ctx, host); err != nil {
		return domain.ManagedHost{}, err
	}
	return host, nil
}

func (s *Service) GetHost(ctx context.Context, ws contracts.WorkspaceID, urn string) (domain.ManagedHost, error) {
	if err := ws.Validate(); err != nil {
		return domain.ManagedHost{}, err
	}
	return s.repo.GetByURN(ctx, ws, urn)
}

func (s *Service) BatchGetByURNs(ctx context.Context, ws contracts.WorkspaceID, urns []string) ([]domain.ManagedHost, error) {
	if err := ws.Validate(); err != nil {
		return nil, err
	}
	if len(urns) == 0 {
		return []domain.ManagedHost{}, nil
	}
	if len(urns) > MaxBatchURNs {
		return nil, ErrBatchTooLarge
	}
	return s.repo.BatchGetByURNs(ctx, ws, urns)
}

func (s *Service) ListHosts(ctx context.Context, ws contracts.WorkspaceID) ([]domain.ManagedHost, error) {
	if err := ws.Validate(); err != nil {
		return nil, err
	}
	return s.repo.ListByWorkspace(ctx, ws)
}

type hostOrderKey struct {
	ws  contracts.WorkspaceID
	urn string
}

type memoryRepo struct {
	mu         sync.RWMutex
	maxHosts   int
	totalCount int
	order      []hostOrderKey
	hosts      map[contracts.WorkspaceID]map[string]domain.ManagedHost
}

func newMemoryRepo(maxHosts int) *memoryRepo {
	if maxHosts <= 0 {
		maxHosts = DefaultMaxInMemoryHosts
	}
	return &memoryRepo{
		maxHosts: maxHosts,
		hosts:    make(map[contracts.WorkspaceID]map[string]domain.ManagedHost),
	}
}

func (m *memoryRepo) setMaxHosts(maxHosts int) {
	if maxHosts <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.maxHosts = maxHosts
	m.evictExcessLocked()
}

func (m *memoryRepo) evictExcessLocked() {
	limit := m.maxHosts
	if limit <= 0 {
		limit = DefaultMaxInMemoryHosts
	}
	for m.totalCount > limit && len(m.order) > 0 {
		oldest := m.order[0]
		m.order[0] = hostOrderKey{}
		m.order = m.order[1:]
		if wsMap, ok := m.hosts[oldest.ws]; ok {
			if _, exists := wsMap[oldest.urn]; exists {
				delete(wsMap, oldest.urn)
				m.totalCount--
				if len(wsMap) == 0 {
					delete(m.hosts, oldest.ws)
				}
			}
		}
	}
}

func (m *memoryRepo) Upsert(_ context.Context, host domain.ManagedHost) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	wsMap, ok := m.hosts[host.WorkspaceID]
	if !ok {
		wsMap = make(map[string]domain.ManagedHost)
		m.hosts[host.WorkspaceID] = wsMap
	}
	if _, exists := wsMap[host.URN]; !exists {
		m.order = append(m.order, hostOrderKey{ws: host.WorkspaceID, urn: host.URN})
		m.totalCount++
	}
	wsMap[host.URN] = host
	m.evictExcessLocked()
	return nil
}

func (m *memoryRepo) GetByURN(_ context.Context, ws contracts.WorkspaceID, urn string) (domain.ManagedHost, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if wsMap, ok := m.hosts[ws]; ok {
		if h, found := wsMap[urn]; found {
			return h, nil
		}
	}
	return domain.ManagedHost{}, ErrHostNotFound
}

func (m *memoryRepo) BatchGetByURNs(_ context.Context, ws contracts.WorkspaceID, urns []string) ([]domain.ManagedHost, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	wsMap := m.hosts[ws]
	out := make([]domain.ManagedHost, 0, len(urns))
	seen := make(map[string]struct{}, len(urns))
	for _, urn := range urns {
		if _, dup := seen[urn]; dup {
			continue
		}
		seen[urn] = struct{}{}
		if h, found := wsMap[urn]; found {
			out = append(out, h)
		}
	}
	return out, nil
}

func (m *memoryRepo) ListByWorkspace(_ context.Context, ws contracts.WorkspaceID) ([]domain.ManagedHost, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	wsMap := m.hosts[ws]
	out := make([]domain.ManagedHost, 0, len(wsMap))
	for _, h := range wsMap {
		out = append(out, h)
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
