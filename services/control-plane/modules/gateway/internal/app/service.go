// Package app implements gateway tunnel lifecycle use cases.
package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"reflect"
	"sync"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/gateway/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

const (
	// DefaultMaxInMemoryTunnels caps the in-memory gateway tunnel store to prevent OOM.
	DefaultMaxInMemoryTunnels = 2048
	// MaxActiveConnsPerAgent caps concurrent active connections tracked per (workspace, agent).
	MaxActiveConnsPerAgent = 64
	// MaxTotalActiveConns caps total concurrent active connections tracked across all agents.
	MaxTotalActiveConns = 4096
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

type activeConnKey struct {
	ws      contracts.WorkspaceID
	agentID string
}

type Service struct {
	repo             TunnelRepository
	connMu           sync.Mutex
	activeConns      map[activeConnKey][]io.Closer
	totalActiveConns int
	maxConnsPerAgent int
	maxTotalConns    int
}

func NewService(repo TunnelRepository) *Service {
	if repo == nil {
		repo = newMemoryRepo(DefaultMaxInMemoryTunnels)
	}
	return &Service{
		repo:             repo,
		activeConns:      make(map[activeConnKey][]io.Closer),
		maxConnsPerAgent: MaxActiveConnsPerAgent,
		maxTotalConns:    MaxTotalActiveConns,
	}
}

// WithMaxInMemoryTunnels overrides the bounded tunnel limit when using the in-memory repository.
func (s *Service) WithMaxInMemoryTunnels(maxTunnels int) *Service {
	if mr, ok := s.repo.(*memoryRepo); ok && maxTunnels > 0 {
		mr.setMaxTunnels(maxTunnels)
	}
	return s
}

// WithActiveConnLimits overrides per-agent and global active connection caps.
func (s *Service) WithActiveConnLimits(perAgent, total int) *Service {
	s.connMu.Lock()
	if perAgent > 0 {
		s.maxConnsPerAgent = perAgent
	}
	if total > 0 {
		s.maxTotalConns = total
	}
	s.connMu.Unlock()
	return s
}

// RegisterActiveConn registers an open transport connection/session for (ws, agentID)
// so revocation or lease expiry immediately terminates the underlying socket/stream.
// If the per-agent or global cap is exceeded, closer is closed immediately to avoid FD leaks.
func (s *Service) RegisterActiveConn(ws contracts.WorkspaceID, agentID string, closer io.Closer) {
	_ = s.TryRegisterActiveConn(ws, agentID, closer)
}

// TryRegisterActiveConn attempts to register an open transport connection/session for (ws, agentID).
// Returns false and immediately closes closer (outside the mutex) if a cap is exceeded or inputs are invalid.
func (s *Service) TryRegisterActiveConn(ws contracts.WorkspaceID, agentID string, closer io.Closer) bool {
	if closer == nil {
		return false
	}
	if ws == "" || agentID == "" {
		_ = closer.Close()
		return false
	}
	key := activeConnKey{ws: ws, agentID: agentID}
	s.connMu.Lock()
	if s.activeConns == nil {
		s.activeConns = make(map[activeConnKey][]io.Closer)
	}
	for _, existing := range s.activeConns[key] {
		if sameCloser(existing, closer) {
			s.connMu.Unlock()
			return true
		}
	}
	perAgentLimit := s.maxConnsPerAgent
	if perAgentLimit <= 0 {
		perAgentLimit = MaxActiveConnsPerAgent
	}
	totalLimit := s.maxTotalConns
	if totalLimit <= 0 {
		totalLimit = MaxTotalActiveConns
	}
	if len(s.activeConns[key]) >= perAgentLimit || s.totalActiveConns >= totalLimit {
		s.connMu.Unlock()
		_ = closer.Close()
		return false
	}
	s.activeConns[key] = append(s.activeConns[key], closer)
	s.totalActiveConns++
	s.connMu.Unlock()
	return true
}

// UnregisterActiveConn removes a previously registered connection closer for (ws, agentID).
func (s *Service) UnregisterActiveConn(ws contracts.WorkspaceID, agentID string, closer io.Closer) {
	if closer == nil || ws == "" || agentID == "" {
		return
	}
	key := activeConnKey{ws: ws, agentID: agentID}
	s.connMu.Lock()
	defer s.connMu.Unlock()
	list := s.activeConns[key]
	if len(list) == 0 {
		return
	}
	kept := list[:0]
	for _, existing := range list {
		if !sameCloser(existing, closer) {
			kept = append(kept, existing)
		}
	}
	removed := len(list) - len(kept)
	s.totalActiveConns -= removed
	if s.totalActiveConns < 0 {
		s.totalActiveConns = 0
	}
	for i := len(kept); i < len(list); i++ {
		list[i] = nil
	}
	if len(kept) == 0 {
		delete(s.activeConns, key)
	} else {
		s.activeConns[key] = kept
	}
}

// ActiveConnCount returns the number of currently registered active connections for (ws, agentID).
func (s *Service) ActiveConnCount(ws contracts.WorkspaceID, agentID string) int {
	key := activeConnKey{ws: ws, agentID: agentID}
	s.connMu.Lock()
	defer s.connMu.Unlock()
	return len(s.activeConns[key])
}

// TotalActiveConnCount returns the total number of currently registered active connections across all agents.
func (s *Service) TotalActiveConnCount() int {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	return s.totalActiveConns
}

func (s *Service) closeActiveConns(ws contracts.WorkspaceID, agentID string) int {
	key := activeConnKey{ws: ws, agentID: agentID}
	s.connMu.Lock()
	closers := s.activeConns[key]
	delete(s.activeConns, key)
	s.totalActiveConns -= len(closers)
	if s.totalActiveConns < 0 {
		s.totalActiveConns = 0
	}
	s.connMu.Unlock()

	for _, c := range closers {
		if c != nil {
			_ = c.Close()
		}
	}
	return len(closers)
}

func sameCloser(a, b io.Closer) bool {
	if a == nil || b == nil {
		return a == b
	}
	ta, tb := reflect.TypeOf(a), reflect.TypeOf(b)
	if ta != tb {
		return false
	}
	if ta.Comparable() {
		return a == b
	}
	return reflect.DeepEqual(a, b)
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
	s.closeActiveConns(t.WorkspaceID, t.AgentID)
	return t, nil
}

// RevokeAgent marks all tunnels for (ws, agentID) as revoked and IMMEDIATELY closes
// every registered active connection/stream for that agent.
func (s *Service) RevokeAgent(ctx context.Context, ws contracts.WorkspaceID, agentID string) (int, error) {
	if err := ws.Validate(); err != nil {
		return 0, err
	}
	if agentID == "" {
		return 0, fmt.Errorf("agent_id is required")
	}
	items, err := s.repo.ListByWorkspace(ctx, ws)
	if err != nil {
		return 0, err
	}
	for i := range items {
		if items[i].AgentID == agentID && items[i].State != domain.StateRevoked {
			items[i].Revoke()
			if err := s.repo.Save(ctx, items[i]); err != nil {
				return 0, err
			}
		}
	}
	closed := s.closeActiveConns(ws, agentID)
	return closed, nil
}

// ExpireTunnels checks all tunnels in ws against now, marks expired SVID leases
// disconnected, and immediately closes their active transport connections.
func (s *Service) ExpireTunnels(ctx context.Context, ws contracts.WorkspaceID, now time.Time) (int, error) {
	if err := ws.Validate(); err != nil {
		return 0, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	items, err := s.repo.ListByWorkspace(ctx, ws)
	if err != nil {
		return 0, err
	}
	closedTotal := 0
	for i := range items {
		if items[i].EnforceExpiry(now) {
			if err := s.repo.Save(ctx, items[i]); err != nil {
				return closedTotal, err
			}
			closedTotal += s.closeActiveConns(items[i].WorkspaceID, items[i].AgentID)
		}
	}
	return closedTotal, nil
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
		if items[i].EnforceExpiry(now) {
			_ = s.repo.Save(ctx, items[i])
			s.closeActiveConns(items[i].WorkspaceID, items[i].AgentID)
		}
	}
	return items, nil
}

type tunnelOrderKey struct {
	ws contracts.WorkspaceID
	id string
}

type memoryRepo struct {
	mu         sync.RWMutex
	maxTunnels int
	totalCount int
	order      []tunnelOrderKey
	tunnels    map[contracts.WorkspaceID]map[string]domain.SiteTunnel
}

func newMemoryRepo(maxTunnels int) *memoryRepo {
	if maxTunnels <= 0 {
		maxTunnels = DefaultMaxInMemoryTunnels
	}
	return &memoryRepo{
		maxTunnels: maxTunnels,
		tunnels:    make(map[contracts.WorkspaceID]map[string]domain.SiteTunnel),
	}
}

func (m *memoryRepo) setMaxTunnels(maxTunnels int) {
	if maxTunnels <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.maxTunnels = maxTunnels
	m.evictExcessLocked()
}

func (m *memoryRepo) evictExcessLocked() {
	limit := m.maxTunnels
	if limit <= 0 {
		limit = DefaultMaxInMemoryTunnels
	}
	for m.totalCount > limit && len(m.order) > 0 {
		oldest := m.order[0]
		m.order[0] = tunnelOrderKey{}
		m.order = m.order[1:]
		if wsMap, ok := m.tunnels[oldest.ws]; ok {
			if _, exists := wsMap[oldest.id]; exists {
				delete(wsMap, oldest.id)
				m.totalCount--
				if len(wsMap) == 0 {
					delete(m.tunnels, oldest.ws)
				}
			}
		}
	}
}

func (m *memoryRepo) Save(_ context.Context, t domain.SiteTunnel) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	wsMap, ok := m.tunnels[t.WorkspaceID]
	if !ok {
		wsMap = make(map[string]domain.SiteTunnel)
		m.tunnels[t.WorkspaceID] = wsMap
	}
	if _, exists := wsMap[t.ID]; !exists {
		m.order = append(m.order, tunnelOrderKey{ws: t.WorkspaceID, id: t.ID})
		m.totalCount++
	}
	wsMap[t.ID] = t
	m.evictExcessLocked()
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
