// Package app implements gateway tunnel lifecycle use cases.
package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/gateway/internal/domain"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

var ErrTunnelNotFound = domain.ErrTunnelNotFound

type TunnelRepository interface {
	Save(ctx context.Context, t domain.SiteTunnel) error
	GetByID(ctx context.Context, ws contracts.WorkspaceID, id string) (domain.SiteTunnel, error)
	ListByWorkspace(ctx context.Context, ws contracts.WorkspaceID) ([]domain.SiteTunnel, error)
}

type RegisterTunnelInput struct {
	WorkspaceID   contracts.WorkspaceID
	AgentID       string
	SPIFFEURI     string
	Protocol      domain.TunnelProtocol
	RemoteAddr    string
	CertExpiresAt time.Time
}

type Service struct {
	repo TunnelRepository
}

func NewService(repo TunnelRepository) *Service {
	if repo == nil {
		repo = newMemoryRepo()
	}
	return &Service{repo: repo}
}

func (s *Service) RegisterTunnel(ctx context.Context, in RegisterTunnelInput) (domain.SiteTunnel, error) {
	id, err := newUUID()
	if err != nil {
		return domain.SiteTunnel{}, err
	}
	now := time.Now().UTC()
	t, err := domain.NewSiteTunnel(
		id,
		in.WorkspaceID,
		in.AgentID,
		in.SPIFFEURI,
		in.Protocol,
		in.RemoteAddr,
		domain.StateConnected,
		in.CertExpiresAt,
		now,
		now,
	)
	if err != nil {
		return domain.SiteTunnel{}, err
	}
	if err := s.repo.Save(ctx, t); err != nil {
		return domain.SiteTunnel{}, err
	}
	return t, nil
}

func (s *Service) RevokeTunnel(ctx context.Context, ws contracts.WorkspaceID, id string) (domain.SiteTunnel, error) {
	t, err := s.repo.GetByID(ctx, ws, id)
	if err != nil {
		return domain.SiteTunnel{}, err
	}
	t.Revoke()
	if err := s.repo.Save(ctx, t); err != nil {
		return domain.SiteTunnel{}, err
	}
	return t, nil
}

func (s *Service) ListTunnels(ctx context.Context, ws contracts.WorkspaceID) ([]domain.SiteTunnel, error) {
	if err := ws.Validate(); err != nil {
		return nil, err
	}
	items, err := s.repo.ListByWorkspace(ctx, ws)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	for i := range items {
		items[i].EnforceExpiry(now)
	}
	return items, nil
}

type memoryRepo struct {
	mu      sync.RWMutex
	tunnels map[contracts.WorkspaceID]map[string]domain.SiteTunnel
}

func newMemoryRepo() *memoryRepo {
	return &memoryRepo{tunnels: make(map[contracts.WorkspaceID]map[string]domain.SiteTunnel)}
}

func (m *memoryRepo) Save(_ context.Context, t domain.SiteTunnel) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	wsMap, ok := m.tunnels[t.WorkspaceID]
	if !ok {
		wsMap = make(map[string]domain.SiteTunnel)
		m.tunnels[t.WorkspaceID] = wsMap
	}
	wsMap[t.ID] = t
	return nil
}

func (m *memoryRepo) GetByID(_ context.Context, ws contracts.WorkspaceID, id string) (domain.SiteTunnel, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if wsMap, ok := m.tunnels[ws]; ok {
		if t, found := wsMap[id]; found {
			return t, nil
		}
	}
	return domain.SiteTunnel{}, ErrTunnelNotFound
}

func (m *memoryRepo) ListByWorkspace(_ context.Context, ws contracts.WorkspaceID) ([]domain.SiteTunnel, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	wsMap := m.tunnels[ws]
	out := make([]domain.SiteTunnel, 0, len(wsMap))
	for _, t := range wsMap {
		out = append(out, t)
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
