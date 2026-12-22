// Package app implements guarded read-only diagnostic console session use cases.
package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/console/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

var (
	ErrSessionNotFound = domain.ErrSessionNotFound
	ErrSessionClosed   = domain.ErrSessionClosed
	ErrCommandBlocked  = domain.ErrCommandBlocked
)

type SessionRepository interface {
	Save(ctx context.Context, s domain.ConsoleSession) error
	GetByID(ctx context.Context, ws contracts.WorkspaceID, id string) (domain.ConsoleSession, error)
	ListByWorkspace(ctx context.Context, ws contracts.WorkspaceID) ([]domain.ConsoleSession, error)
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
	repo  SessionRepository
	guard kernel.GuardClient
}

func NewService(repo SessionRepository) *Service {
	if repo == nil {
		repo = newMemoryRepo()
	}
	return &Service{repo: repo}
}

// WithGuard attaches an optional out-of-process intermind-guard client.
// When configured, commands that pass local checks are also validated by the guard (fail-closed).
func (s *Service) WithGuard(guard kernel.GuardClient) *Service {
	s.guard = guard
	return s
}

func (s *Service) CreateSession(ctx context.Context, in CreateSessionInput) (domain.ConsoleSession, error) {
	id, err := newUUID()
	if err != nil {
		return domain.ConsoleSession{}, err
	}
	sess, err := domain.NewConsoleSession(
		id,
		in.WorkspaceID,
		in.TargetURN,
		in.ActorID,
		in.Kind,
		domain.StatusActive,
		true,
		nil,
		"",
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
	now := time.Now().UTC()
	if !decision.Allowed {
		sess.BlockedAttempts++
		sess.AppendEntry("blocked", fmt.Sprintf("%s [reason=%s]", command, decision.Reason), now)
		if err := s.repo.Save(ctx, sess); err != nil {
			return ExecResult{}, err
		}
		return ExecResult{
			SessionID:      sess.ID,
			Decision:       decision,
			TranscriptHash: sess.TranscriptHash,
			EntryCount:     len(sess.Entries),
		}, fmt.Errorf("%w: %s", ErrCommandBlocked, decision.Reason)
	}

	sess.AppendEntry("input", command, now)
	output := fmt.Sprintf("[simulated:readonly:%s] ok target=%s", sess.Kind, sess.TargetURN)
	sess.AppendEntry("output", output, now.Add(time.Millisecond))
	if err := s.repo.Save(ctx, sess); err != nil {
		return ExecResult{}, err
	}
	return ExecResult{
		SessionID:      sess.ID,
		Decision:       decision,
		Output:         output,
		Simulated:      true,
		TranscriptHash: sess.TranscriptHash,
		EntryCount:     len(sess.Entries),
	}, nil
}

func (s *Service) CloseSession(ctx context.Context, ws contracts.WorkspaceID, sessionID string) (domain.ConsoleSession, error) {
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
	valid, reason := sess.VerifyTranscriptChain()
	return VerifyResult{
		SessionID:      sess.ID,
		Valid:          valid,
		Reason:         reason,
		TranscriptHash: sess.TranscriptHash,
		EntryCount:     len(sess.Entries),
	}, nil
}

type memoryRepo struct {
	mu    sync.RWMutex
	items map[contracts.WorkspaceID]map[string]domain.ConsoleSession
}

func newMemoryRepo() *memoryRepo {
	return &memoryRepo{items: make(map[contracts.WorkspaceID]map[string]domain.ConsoleSession)}
}

func (m *memoryRepo) Save(_ context.Context, s domain.ConsoleSession) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	wsMap, ok := m.items[s.WorkspaceID]
	if !ok {
		wsMap = make(map[string]domain.ConsoleSession)
		m.items[s.WorkspaceID] = wsMap
	}
	wsMap[s.ID] = s
	return nil
}

func (m *memoryRepo) GetByID(_ context.Context, ws contracts.WorkspaceID, id string) (domain.ConsoleSession, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if wsMap, ok := m.items[ws]; ok {
		if s, found := wsMap[id]; found {
			return s, nil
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
		out = append(out, s)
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
