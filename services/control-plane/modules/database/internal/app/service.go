// Package app implements read-only database diagnostic use cases.
package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/database/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

const (
	// DefaultInspectTimeout caps live read-only diagnostic calls against target databases.
	DefaultInspectTimeout = 5 * time.Second
)

var (
	dsnCredRegex = regexp.MustCompile(`(?i)\b(postgres(?:ql)?|mysql|redis)://[^\s/]*:[^\s/@]*@`)
	kvCredRegex  = regexp.MustCompile(`(?i)\b(password|passwd)(\s*=\s*)(?:'[^']*'|"[^"]*"|[^\s;&,]+)`)
)

// RedactCredentials masks embedded passwords in DSN URIs and password/passwd key-value pairs.
func RedactCredentials(msg string) string {
	if msg == "" {
		return ""
	}
	redacted := dsnCredRegex.ReplaceAllString(msg, "${1}://[REDACTED]@")
	redacted = kvCredRegex.ReplaceAllString(redacted, "${1}${2}[REDACTED]")
	return redacted
}

func sanitizeInspectorError(err error) error {
	if err == nil {
		return nil
	}
	if err == context.DeadlineExceeded || err == context.Canceled {
		return err
	}
	msg := RedactCredentials(err.Error())
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%s (%w)", msg, context.DeadlineExceeded)
	}
	if errors.Is(err, context.Canceled) {
		return fmt.Errorf("%s (%w)", msg, context.Canceled)
	}
	return errors.New(msg)
}

var (
	ErrInstanceNotFound       = domain.ErrInstanceNotFound
	ErrMutatingQueryForbidden = domain.ErrMutatingQueryForbidden
	ErrArbitrarySQLForbidden  = domain.ErrArbitrarySQLForbidden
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

// ActiveQueriesResult reports active diagnostic query entries along with template and simulation provenance.
type ActiveQueriesResult struct {
	Template  string               `json:"template"`
	Simulated bool                 `json:"simulated"`
	Queries   []domain.ActiveQuery `json:"queries"`
}

// LiveDBInspector executes fixed read-only diagnostic templates against a dedicated target database.
type LiveDBInspector interface {
	InspectPoolStats(ctx context.Context, inst domain.DBInstance) (domain.PoolStats, error)
	InspectActiveQueries(ctx context.Context, templateName string) ([]domain.ActiveQuery, error)
}

type Service struct {
	repo             DBInstanceRepository
	guard            kernel.GuardClient
	inspector        LiveDBInspector
	inspectTimeout   time.Duration
	mu               sync.RWMutex
	targetInspectors map[string]LiveDBInspector
}

func NewService(repo DBInstanceRepository) *Service {
	if repo == nil {
		repo = newMemoryRepo()
	}
	return &Service{
		repo:             repo,
		inspectTimeout:   DefaultInspectTimeout,
		targetInspectors: make(map[string]LiveDBInspector),
	}
}

// WithInspectTimeout overrides the default timeout applied to live diagnostic inspector calls.
func (s *Service) WithInspectTimeout(timeout time.Duration) *Service {
	if timeout > 0 {
		s.mu.Lock()
		s.inspectTimeout = timeout
		s.mu.Unlock()
	}
	return s
}

func (s *Service) effectiveInspectTimeout() time.Duration {
	s.mu.RLock()
	t := s.inspectTimeout
	s.mu.RUnlock()
	if t <= 0 {
		return DefaultInspectTimeout
	}
	return t
}

// WithGuard attaches an optional out-of-process intermind-guard client.
// When configured, resolved template SQL is also validated by the guard (fail-closed).
func (s *Service) WithGuard(guard kernel.GuardClient) *Service {
	s.guard = guard
	return s
}

// WithLiveInspector attaches a dedicated live read-only inspector (for explicit target pools or tests).
func (s *Service) WithLiveInspector(inspector LiveDBInspector) *Service {
	s.inspector = inspector
	return s
}

// WithTargetInspector binds a dedicated live read-only inspector to a specific registered instance URN.
func (s *Service) WithTargetInspector(instanceURN string, inspector LiveDBInspector) *Service {
	urn := strings.TrimSpace(instanceURN)
	if urn == "" || inspector == nil {
		return s
	}
	s.mu.Lock()
	if s.targetInspectors == nil {
		s.targetInspectors = make(map[string]LiveDBInspector)
	}
	s.targetInspectors[urn] = inspector
	s.mu.Unlock()
	return s
}

func (s *Service) inspectorFor(urn string) LiveDBInspector {
	s.mu.RLock()
	insp := s.targetInspectors[urn]
	s.mu.RUnlock()
	if insp != nil {
		return insp
	}
	return s.inspector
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
	if insp := s.inspectorFor(inst.URN); insp != nil && inst.Engine == domain.EnginePostgres {
		inspectCtx, cancel := context.WithTimeout(ctx, s.effectiveInspectTimeout())
		defer cancel()
		stats, err := insp.InspectPoolStats(inspectCtx, inst)
		if err != nil {
			return domain.PoolStats{}, sanitizeInspectorError(err)
		}
		stats.Simulated = false
		return stats, nil
	}
	stats := inst.ComputePoolStats()
	stats.Simulated = true
	return stats, nil
}

// InspectActiveQueries strictly rejects arbitrary user-supplied SQL and only runs fixed,
// server-defined diagnostic templates (active_connections, pg_settings_summary, replication_lag).
// When no dedicated target inspector is bound to the instance, it returns simulated output
// without ever touching the control-plane's own primary database pool.
func (s *Service) InspectActiveQueries(ctx context.Context, ws contracts.WorkspaceID, urn string, probeTemplate string) (ActiveQueriesResult, error) {
	inst, err := s.GetInstance(ctx, ws, urn)
	if err != nil {
		return ActiveQueriesResult{}, err
	}
	if inst.Engine == domain.EngineRedis {
		return ActiveQueriesResult{}, fmt.Errorf("%w: active SQL diagnostics are only supported on postgres/mysql", ErrInvalidEngine)
	}
	tmpl, err := domain.ParseDiagnosticTemplate(probeTemplate)
	if err != nil {
		return ActiveQueriesResult{}, err
	}
	templateSQL, _ := domain.DiagnosticTemplateSQL(tmpl)
	if s.guard != nil {
		decision, err := s.guard.CheckSQL(ctx, templateSQL)
		if err != nil {
			return ActiveQueriesResult{}, fmt.Errorf("%w: intermind-guard validation failed: %v", ErrMutatingQueryForbidden, err)
		}
		if !decision.Allowed {
			reason := decision.Reason
			if reason == "" {
				reason = "query denied by intermind-guard"
			}
			return ActiveQueriesResult{}, fmt.Errorf("%w: %s", ErrMutatingQueryForbidden, reason)
		}
	}
	if insp := s.inspectorFor(inst.URN); insp != nil && inst.Engine == domain.EnginePostgres {
		inspectCtx, cancel := context.WithTimeout(ctx, s.effectiveInspectTimeout())
		defer cancel()
		queries, err := insp.InspectActiveQueries(inspectCtx, string(tmpl))
		if err != nil {
			return ActiveQueriesResult{}, sanitizeInspectorError(err)
		}
		return ActiveQueriesResult{
			Template:  string(tmpl),
			Simulated: false,
			Queries:   queries,
		}, nil
	}
	queryText := templateSQL
	if inst.Engine == domain.EngineMySQL {
		queryText = "SHOW PROCESSLIST"
	}
	return ActiveQueriesResult{
		Template:  string(tmpl),
		Simulated: true,
		Queries: []domain.ActiveQuery{
			{
				PID:        1042,
				State:      "active",
				DurationMS: 18,
				Query:      queryText,
			},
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
		Simulated:        true,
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
