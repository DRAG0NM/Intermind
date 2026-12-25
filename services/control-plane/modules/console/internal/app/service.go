// Package app implements guarded read-only diagnostic console session use cases.
package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/console/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

const (
	// ConsoleChainKeyEnvVar configures the HMAC-SHA256 secret for console transcript chains (M2-07).
	ConsoleChainKeyEnvVar = "INTERMIND_CONSOLE_CHAIN_KEY"
	// DefaultMaxInMemorySessions caps the in-memory console session store to prevent OOM (M2-09).
	DefaultMaxInMemorySessions = 2048
	// MaxCommandBytes caps the maximum byte length accepted for a single console command.
	MaxCommandBytes = 8192
	// MaxTranscriptEntries caps the total number of transcript entries stored per session.
	MaxTranscriptEntries = 500
	// MaxBlockedSnippetBytes caps the command snippet recorded in blocked transcript entries.
	MaxBlockedSnippetBytes = 512
)

var (
	ErrSessionNotFound         = domain.ErrSessionNotFound
	ErrSessionClosed           = domain.ErrSessionClosed
	ErrCommandBlocked          = domain.ErrCommandBlocked
	ErrChainKeyMissing         = errors.New("INTERMIND_CONSOLE_CHAIN_KEY is required when INTERMIND_ENV=production")
	ErrCommandTooLarge         = errors.New("console command exceeds maximum length")
	ErrTranscriptLimitExceeded = errors.New("console session transcript entry limit exceeded")
)

type SessionRepository interface {
	Save(ctx context.Context, s domain.ConsoleSession) error
	GetByID(ctx context.Context, ws contracts.WorkspaceID, id string) (domain.ConsoleSession, error)
	ListByWorkspace(ctx context.Context, ws contracts.WorkspaceID) ([]domain.ConsoleSession, error)
}

// AtomicSessionUpdater serializes read-modify-write mutations on a single console session
// (for PostgreSQL via SELECT ... FOR UPDATE under FORCE RLS) so concurrent Exec calls
// never lose transcript entries or fork the HMAC chain (M3-02).
type AtomicSessionUpdater interface {
	UpdateSessionAtomic(
		ctx context.Context,
		ws contracts.WorkspaceID,
		sessionID string,
		mutate func(sess *domain.ConsoleSession) error,
	) (domain.ConsoleSession, error)
}

type CreateSessionInput struct {
	WorkspaceID contracts.WorkspaceID
	TargetURN   string
	ActorID     string
	Kind        domain.SessionKind
}

type ExecResult struct {
	SessionID      string               `json:"session_id"`
	Decision       domain.GuardDecision `json:"decision"`
	Output         string               `json:"output,omitempty"`
	Simulated      bool                 `json:"simulated"`
	TranscriptHash string               `json:"transcript_hash"`
	EntryCount     int                  `json:"entry_count"`
}

type VerifyResult struct {
	SessionID      string `json:"session_id"`
	Valid          bool   `json:"valid"`
	Reason         string `json:"reason"`
	TranscriptHash string `json:"transcript_hash"`
	EntryCount     int    `json:"entry_count"`
}

type Service struct {
	repo     SessionRepository
	guard    kernel.GuardClient
	chainKey []byte
}

func NewService(repo SessionRepository) *Service {
	if repo == nil {
		repo = newMemoryRepo(DefaultMaxInMemorySessions)
	}
	key := resolveDefaultChainKey(os.Getenv)
	return &Service{repo: repo, chainKey: key}
}

// NewServiceWithEnv creates a console Service whose HMAC chain key is loaded from
// INTERMIND_CONSOLE_CHAIN_KEY (failing closed in INTERMIND_ENV=production when unset).
func NewServiceWithEnv(repo SessionRepository, getenv func(string) string) (*Service, error) {
	if repo == nil {
		repo = newMemoryRepo(DefaultMaxInMemorySessions)
	}
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	key, err := resolveChainKeyStrict(getenv)
	if err != nil {
		return nil, err
	}
	return &Service{repo: repo, chainKey: key}, nil
}

// WithChainKey sets the HMAC-SHA256 secret used to sign and verify transcript chains.
func (s *Service) WithChainKey(key []byte) *Service {
	if len(key) > 0 {
		cp := make([]byte, len(key))
		copy(cp, key)
		s.chainKey = cp
	}
	return s
}

// ConfigureChainKeyFromEnv loads INTERMIND_CONSOLE_CHAIN_KEY (fail-closed in production).
func (s *Service) ConfigureChainKeyFromEnv(getenv func(string) string) error {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	key, err := resolveChainKeyStrict(getenv)
	if err != nil {
		return err
	}
	s.chainKey = key
	return nil
}

// WithMaxInMemorySessions overrides the bounded session limit when using the in-memory repository.
func (s *Service) WithMaxInMemorySessions(maxSessions int) *Service {
	if mr, ok := s.repo.(*memoryRepo); ok && maxSessions > 0 {
		mr.setMaxSessions(maxSessions)
	}
	return s
}

func resolveChainKeyStrict(getenv func(string) string) ([]byte, error) {
	if raw := strings.TrimSpace(getenv(ConsoleChainKeyEnvVar)); raw != "" {
		return []byte(raw), nil
	}
	if strings.EqualFold(strings.TrimSpace(getenv(kernel.IntermindEnvVar)), "production") {
		return nil, ErrChainKeyMissing
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return nil, fmt.Errorf("generate ephemeral console chain key: %w", err)
	}
	return buf, nil
}

func resolveDefaultChainKey(getenv func(string) string) []byte {
	if getenv != nil {
		if raw := strings.TrimSpace(getenv(ConsoleChainKeyEnvVar)); raw != "" {
			return []byte(raw)
		}
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return []byte("intermind-ephemeral-console-fallback")
	}
	return buf
}

// WithGuard attaches an optional out-of-process intermind-guard client.
// When configured, commands that pass local checks are also validated by the guard (fail-closed).
func (s *Service) WithGuard(guard kernel.GuardClient) *Service {
	s.guard = guard
	return s
}

// WithRepository replaces the backing console session repository (used when wiring pgxpool).
func (s *Service) WithRepository(repo SessionRepository) *Service {
	if repo != nil {
		s.repo = repo
	}
	return s
}

func (s *Service) CreateSession(ctx context.Context, in CreateSessionInput) (domain.ConsoleSession, error) {
	id, err := newUUID()
	if err != nil {
		return domain.ConsoleSession{}, err
	}
	genesisHash := domain.KeyedGenesisHash(s.chainKey, id, in.WorkspaceID, in.TargetURN, in.Kind)
	sess, err := domain.NewConsoleSession(
		id,
		in.WorkspaceID,
		in.TargetURN,
		in.ActorID,
		in.Kind,
		domain.StatusActive,
		true,
		nil,
		genesisHash,
		0,
		time.Now().UTC(),
		nil,
	)
	if err != nil {
		return domain.ConsoleSession{}, err
	}
	if err := s.repo.Save(ctx, sess); err != nil {
		return domain.ConsoleSession{}, err
	}
	return sess, nil
}

func (s *Service) GetSession(ctx context.Context, ws contracts.WorkspaceID, id string) (domain.ConsoleSession, error) {
	if err := ws.Validate(); err != nil {
		return domain.ConsoleSession{}, err
	}
	return s.repo.GetByID(ctx, ws, id)
}

func (s *Service) ListSessions(ctx context.Context, ws contracts.WorkspaceID) ([]domain.ConsoleSession, error) {
	if err := ws.Validate(); err != nil {
		return nil, err
	}
	items, err := s.repo.ListByWorkspace(ctx, ws)
	if err != nil {
		return nil, err
	}
	sort.Slice(items, func(i, j int) bool { return items[i].CreatedAt.After(items[j].CreatedAt) })
	return items, nil
}

func (s *Service) ExecuteCommand(ctx context.Context, ws contracts.WorkspaceID, sessionID, command string) (ExecResult, error) {
	if len(command) > MaxCommandBytes {
		return ExecResult{}, ErrCommandTooLarge
	}
	sess, err := s.GetSession(ctx, ws, sessionID)
	if err != nil {
		return ExecResult{}, err
	}
	if sess.Status != domain.StatusActive {
		return ExecResult{}, ErrSessionClosed
	}

	decision := domain.EvaluateCommand(sess.Kind, command)
	if decision.Allowed && s.guard != nil {
		var (
			remote kernel.GuardDecision
			gerr   error
		)
		if sess.Kind == domain.KindSQLWorkbench {
			remote, gerr = s.guard.CheckSQL(ctx, command)
		} else {
			remote, gerr = s.guard.CheckShell(ctx, command)
		}
		if gerr != nil {
			decision = domain.GuardDecision{
				Allowed: false,
				Reason:  fmt.Sprintf("intermind-guard validation failed: %v", gerr),
				Kind:    string(sess.Kind),
			}
		} else if !remote.Allowed {
			reason := remote.Reason
			if reason == "" {
				reason = "command denied by intermind-guard"
			}
			decision = domain.GuardDecision{
				Allowed: false,
				Reason:  reason,
				Kind:    string(sess.Kind),
			}
		}
	}
	var output string
	applyMutation := func(cur *domain.ConsoleSession) error {
		if cur.Status != domain.StatusActive {
			return ErrSessionClosed
		}
		now := time.Now().UTC()
		if !decision.Allowed {
			if len(cur.Entries) >= MaxTranscriptEntries {
				return ErrTranscriptLimitExceeded
			}
			cur.BlockedAttempts++
			snippet := truncateUTF8(command, MaxBlockedSnippetBytes)
			cur.AppendKeyedEntry(s.chainKey, "blocked", fmt.Sprintf("%s [reason=%s]", snippet, decision.Reason), now)
			return nil
		}
		if len(cur.Entries)+2 > MaxTranscriptEntries {
			return ErrTranscriptLimitExceeded
		}
		cur.AppendKeyedEntry(s.chainKey, "input", command, now)
		output = fmt.Sprintf("[simulated:readonly:%s] ok target=%s", cur.Kind, cur.TargetURN)
		cur.AppendKeyedEntry(s.chainKey, "output", output, now.Add(time.Millisecond))
		return nil
	}

	var updated domain.ConsoleSession
	if updater, ok := s.repo.(AtomicSessionUpdater); ok {
		updated, err = updater.UpdateSessionAtomic(ctx, ws, sessionID, applyMutation)
		if err != nil {
			return ExecResult{}, err
		}
	} else {
		if err := applyMutation(&sess); err != nil {
			return ExecResult{}, err
		}
		if err := s.repo.Save(ctx, sess); err != nil {
			return ExecResult{}, err
		}
		updated = sess
	}

	if !decision.Allowed {
		return ExecResult{
			SessionID:      updated.ID,
			Decision:       decision,
			TranscriptHash: updated.TranscriptHash,
			EntryCount:     len(updated.Entries),
		}, fmt.Errorf("%w: %s", ErrCommandBlocked, decision.Reason)
	}

	return ExecResult{
		SessionID:      updated.ID,
		Decision:       decision,
		Output:         output,
		Simulated:      true,
		TranscriptHash: updated.TranscriptHash,
		EntryCount:     len(updated.Entries),
	}, nil
}

func (s *Service) CloseSession(ctx context.Context, ws contracts.WorkspaceID, sessionID string) (domain.ConsoleSession, error) {
	if err := ws.Validate(); err != nil {
		return domain.ConsoleSession{}, err
	}
	if updater, ok := s.repo.(AtomicSessionUpdater); ok {
		return updater.UpdateSessionAtomic(ctx, ws, sessionID, func(cur *domain.ConsoleSession) error {
			now := time.Now().UTC()
			cur.Status = domain.StatusClosed
			cur.ClosedAt = &now
			return nil
		})
	}
	sess, err := s.GetSession(ctx, ws, sessionID)
	if err != nil {
		return domain.ConsoleSession{}, err
	}
	now := time.Now().UTC()
	sess.Status = domain.StatusClosed
	sess.ClosedAt = &now
	if err := s.repo.Save(ctx, sess); err != nil {
		return domain.ConsoleSession{}, err
	}
	return sess, nil
}

func (s *Service) VerifySessionIntegrity(ctx context.Context, ws contracts.WorkspaceID, sessionID string) (VerifyResult, error) {
	sess, err := s.GetSession(ctx, ws, sessionID)
	if err != nil {
		return VerifyResult{}, err
	}
	valid, reason := sess.VerifyKeyedTranscriptChain(s.chainKey)
	return VerifyResult{
		SessionID:      sess.ID,
		Valid:          valid,
		Reason:         reason,
		TranscriptHash: sess.TranscriptHash,
		EntryCount:     len(sess.Entries),
	}, nil
}

type sessionOrderKey struct {
	ws contracts.WorkspaceID
	id string
}

type memoryRepo struct {
	mu          sync.RWMutex
	maxSessions int
	totalCount  int
	order       []sessionOrderKey
	items       map[contracts.WorkspaceID]map[string]domain.ConsoleSession
}

func newMemoryRepo(maxSessions int) *memoryRepo {
	if maxSessions <= 0 {
		maxSessions = DefaultMaxInMemorySessions
	}
	return &memoryRepo{
		maxSessions: maxSessions,
		items:       make(map[contracts.WorkspaceID]map[string]domain.ConsoleSession),
	}
}

func (m *memoryRepo) setMaxSessions(maxSessions int) {
	if maxSessions <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.maxSessions = maxSessions
	m.evictExcessLocked()
}

func (m *memoryRepo) evictExcessLocked() {
	limit := m.maxSessions
	if limit <= 0 {
		limit = DefaultMaxInMemorySessions
	}
	for m.totalCount > limit && len(m.order) > 0 {
		oldest := m.order[0]
		m.order[0] = sessionOrderKey{}
		m.order = m.order[1:]
		if wsMap, ok := m.items[oldest.ws]; ok {
			if _, exists := wsMap[oldest.id]; exists {
				delete(wsMap, oldest.id)
				m.totalCount--
				if len(wsMap) == 0 {
					delete(m.items, oldest.ws)
				}
			}
		}
	}
}

func cloneConsoleSession(s domain.ConsoleSession) domain.ConsoleSession {
	cp := s
	if len(s.Entries) > 0 {
		cp.Entries = make([]domain.TranscriptEntry, len(s.Entries))
		copy(cp.Entries, s.Entries)
	}
	if s.ClosedAt != nil {
		t := *s.ClosedAt
		cp.ClosedAt = &t
	}
	return cp
}

func (m *memoryRepo) Save(_ context.Context, s domain.ConsoleSession) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	wsMap, ok := m.items[s.WorkspaceID]
	if !ok {
		wsMap = make(map[string]domain.ConsoleSession)
		m.items[s.WorkspaceID] = wsMap
	}
	if _, exists := wsMap[s.ID]; !exists {
		m.order = append(m.order, sessionOrderKey{ws: s.WorkspaceID, id: s.ID})
		m.totalCount++
	}
	wsMap[s.ID] = cloneConsoleSession(s)
	m.evictExcessLocked()
	return nil
}

func (m *memoryRepo) UpdateSessionAtomic(
	_ context.Context,
	ws contracts.WorkspaceID,
	sessionID string,
	mutate func(sess *domain.ConsoleSession) error,
) (domain.ConsoleSession, error) {
	if mutate == nil {
		return domain.ConsoleSession{}, errors.New("console session mutate callback is nil")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	wsMap, ok := m.items[ws]
	if !ok {
		return domain.ConsoleSession{}, ErrSessionNotFound
	}
	existing, found := wsMap[sessionID]
	if !found {
		return domain.ConsoleSession{}, ErrSessionNotFound
	}
	sess := cloneConsoleSession(existing)
	if err := mutate(&sess); err != nil {
		return domain.ConsoleSession{}, err
	}
	wsMap[sessionID] = cloneConsoleSession(sess)
	return sess, nil
}

func (m *memoryRepo) GetByID(_ context.Context, ws contracts.WorkspaceID, id string) (domain.ConsoleSession, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if wsMap, ok := m.items[ws]; ok {
		if s, found := wsMap[id]; found {
			return cloneConsoleSession(s), nil
		}
	}
	return domain.ConsoleSession{}, ErrSessionNotFound
}

func (m *memoryRepo) ListByWorkspace(_ context.Context, ws contracts.WorkspaceID) ([]domain.ConsoleSession, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	wsMap := m.items[ws]
	out := make([]domain.ConsoleSession, 0, len(wsMap))
	for _, s := range wsMap {
		out = append(out, cloneConsoleSession(s))
	}
	return out, nil
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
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
