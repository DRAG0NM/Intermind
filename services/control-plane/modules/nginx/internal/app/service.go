// Package app implements Nginx upstream/TLS inspection and TNR-guarded reload use cases.
package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

const (
	// DefaultMaxInMemoryUpstreams caps the in-memory Nginx upstream store to prevent OOM.
	DefaultMaxInMemoryUpstreams = 2048
	// MaxConfigSnippetBytes caps the maximum byte length accepted for an nginx config snippet.
	MaxConfigSnippetBytes = 256 * 1024
	// DefaultMaxSnapshots caps stored pre-reload snapshots to prevent unbounded memory growth.
	DefaultMaxSnapshots = 2048
	// DefaultMaxIdempotencyEntries caps stored idempotency entries to prevent unbounded memory growth.
	DefaultMaxIdempotencyEntries = 2048
)

var (
	ErrUpstreamNotFound       = domain.ErrUpstreamNotFound
	ErrConfigTestRequired     = domain.ErrConfigTestRequired
	ErrPreSnapshotRequired    = domain.ErrPreSnapshotRequired
	ErrVersionConflict        = domain.ErrVersionConflict
	ErrSnapshotInvalid        = domain.ErrSnapshotInvalid
	ErrIdempotencyConflict    = domain.ErrIdempotencyConflict
	ErrClientTestFlagRejected = domain.ErrClientTestFlagRejected
	ErrConfigSnippetTooLarge  = errors.New("nginx config_snippet exceeds maximum byte limit")
)

type UpstreamRepository interface {
	Upsert(ctx context.Context, u domain.NginxUpstream) error
	GetByURN(ctx context.Context, ws contracts.WorkspaceID, urn string) (domain.NginxUpstream, error)
	ListByWorkspace(ctx context.Context, ws contracts.WorkspaceID) ([]domain.NginxUpstream, error)
}

type UpsertUpstreamInput struct {
	WorkspaceID    contracts.WorkspaceID
	URN            string
	Name           string
	Cluster        string
	HostURN        string
	Backends       []domain.BackendServer
	VHosts         []domain.VHost
	ConfigHash     string
	ConfigSnippet  string
	LastTestPassed bool
	Status         domain.UpstreamStatus
}

type ConfigTestResult struct {
	UpstreamURN string `json:"upstream_urn"`
	Passed      bool   `json:"passed"`
	Message     string `json:"message"`
	ConfigHash  string `json:"config_hash"`
	Simulated   bool   `json:"simulated"`
}

type ReloadInput struct {
	WorkspaceID    contracts.WorkspaceID
	URN            string
	ConfigSnippet  string
	IdempotencyKey string
	TargetVersion  string
	PreSnapshotID  string
	DryRun         bool
}

type ReloadResult struct {
	Status          string                `json:"status"` // "ok" | "simulated" | "dry_run_ok"
	DryRun          bool                  `json:"dry_run"`
	Replayed        bool                  `json:"replayed"`
	Simulated       bool                  `json:"simulated"`
	Applied         bool                  `json:"applied"`
	SyntaxValidated bool                  `json:"syntax_validated"`
	TestPassed      bool                  `json:"test_passed"`
	TestMessage     string                `json:"test_message"`
	PreSnapshot     domain.ConfigSnapshot `json:"pre_snapshot"`
	Upstream        domain.NginxUpstream  `json:"upstream"`
}

type idempotencyEntry struct {
	fingerprint string
	result      ReloadResult
}

// ConfigTester validates nginx configuration snippets against a live nginx binary.
type ConfigTester interface {
	TestConfigSnippet(ctx context.Context, snippet string) (passed bool, message string, err error)
}

// ConfigReloader applies a validated nginx configuration snippet and executes a live reload.
type ConfigReloader interface {
	ApplyAndReload(ctx context.Context, upstreamURN, snippet string) (message string, err error)
}

// ConfigReader optionally reads the active on-disk nginx configuration snippet for an upstream.
type ConfigReader interface {
	ReadActiveConfig(upstreamURN string) (snippet string, exists bool, err error)
}

// ConfigValidationReporter is optionally implemented by a ConfigReloader to report
// whether it performs live nginx -t syntax validation on reloads.
type ConfigValidationReporter interface {
	HasSyntaxValidator() bool
}

// TLSInspector probes live TLS endpoints for peer leaf certificate metadata.
type TLSInspector interface {
	InspectCertExpiry(ctx context.Context, upstreamURN, address, serverName string) (domain.CertExpiryInfo, error)
}

type Service struct {
	repo               UpstreamRepository
	configTester       ConfigTester
	configReloader     ConfigReloader
	tlsInspector       TLSInspector
	opMu               sync.Mutex // serializes Get -> Validate -> Mutate -> Upsert CAS sections
	mu                 sync.RWMutex
	maxSnapshots       int
	maxIdempotent      int
	maxActiveSnippets  int
	snapshotOrder      []string
	snapshots          map[string]domain.ConfigSnapshot
	activeSnippetOrder []string
	activeSnippets     map[string]string
	idemOrder          []string
	idempotent         map[string]idempotencyEntry
}

func NewService(repo UpstreamRepository) *Service {
	if repo == nil {
		repo = newMemoryRepo(DefaultMaxInMemoryUpstreams)
	}
	return &Service{
		repo:              repo,
		maxSnapshots:      DefaultMaxSnapshots,
		maxIdempotent:     DefaultMaxIdempotencyEntries,
		maxActiveSnippets: DefaultMaxInMemoryUpstreams,
		snapshots:         make(map[string]domain.ConfigSnapshot),
		activeSnippets:    make(map[string]string),
		idempotent:        make(map[string]idempotencyEntry),
	}
}

// WithMaxInMemoryUpstreams overrides the bounded upstream and active snippet limits.
func (s *Service) WithMaxInMemoryUpstreams(maxUpstreams int) *Service {
	if maxUpstreams <= 0 {
		return s
	}
	if mr, ok := s.repo.(*memoryRepo); ok {
		mr.setMaxUpstreams(maxUpstreams)
	}
	s.mu.Lock()
	s.maxActiveSnippets = maxUpstreams
	s.evictActiveSnippetsLocked()
	s.mu.Unlock()
	return s
}

func (s *Service) storeActiveSnippetLocked(key, snippet string) {
	if _, exists := s.activeSnippets[key]; !exists {
		s.activeSnippetOrder = append(s.activeSnippetOrder, key)
	}
	s.activeSnippets[key] = snippet
	s.evictActiveSnippetsLocked()
}

func (s *Service) evictActiveSnippetsLocked() {
	limit := s.maxActiveSnippets
	if limit <= 0 {
		limit = DefaultMaxInMemoryUpstreams
	}
	for len(s.activeSnippets) > limit && len(s.activeSnippetOrder) > 0 {
		oldest := s.activeSnippetOrder[0]
		s.activeSnippetOrder[0] = ""
		s.activeSnippetOrder = s.activeSnippetOrder[1:]
		delete(s.activeSnippets, oldest)
	}
}

// WithCapacityLimits overrides bounded in-memory snapshot and idempotency map capacities.
func (s *Service) WithCapacityLimits(maxSnapshots, maxIdempotent int) *Service {
	s.mu.Lock()
	defer s.mu.Unlock()
	if maxSnapshots > 0 {
		s.maxSnapshots = maxSnapshots
	}
	if maxIdempotent > 0 {
		s.maxIdempotent = maxIdempotent
	}
	return s
}

// WithConfigTester attaches an optional live nginx -t driver.
func (s *Service) WithConfigTester(tester ConfigTester) *Service {
	s.configTester = tester
	return s
}

// WithConfigReloader attaches an optional live nginx apply+reload driver.
func (s *Service) WithConfigReloader(reloader ConfigReloader) *Service {
	s.configReloader = reloader
	return s
}

// WithTLSInspector attaches an optional live TLS certificate inspector.
func (s *Service) WithTLSInspector(inspector TLSInspector) *Service {
	s.tlsInspector = inspector
	return s
}

func (s *Service) UpsertUpstream(ctx context.Context, in UpsertUpstreamInput) (domain.NginxUpstream, error) {
	if in.LastTestPassed {
		return domain.NginxUpstream{}, ErrClientTestFlagRejected
	}
	if len(in.ConfigSnippet) > MaxConfigSnippetBytes {
		return domain.NginxUpstream{}, ErrConfigSnippetTooLarge
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()

	id, err := newUUID()
	if err != nil {
		return domain.NginxUpstream{}, err
	}
	version := int64(1)
	if existing, err := s.repo.GetByURN(ctx, in.WorkspaceID, in.URN); err == nil {
		id = existing.ID
		version = existing.Version + 1
	}
	configHash := in.ConfigHash
	if strings.TrimSpace(configHash) == "" && strings.TrimSpace(in.ConfigSnippet) != "" {
		sum := sha256.Sum256([]byte(in.ConfigSnippet))
		configHash = hex.EncodeToString(sum[:])
	}
	u, err := domain.NewNginxUpstream(
		id,
		in.WorkspaceID,
		in.URN,
		in.Name,
		in.Cluster,
		in.HostURN,
		in.Backends,
		in.VHosts,
		configHash,
		false, // server-controlled via TestConfig only
		in.Status,
		version,
		time.Now().UTC(),
	)
	if err != nil {
		return domain.NginxUpstream{}, err
	}
	if err := s.repo.Upsert(ctx, u); err != nil {
		return domain.NginxUpstream{}, err
	}
	if strings.TrimSpace(in.ConfigSnippet) != "" {
		s.mu.Lock()
		s.storeActiveSnippetLocked(upstreamKey(in.WorkspaceID, u.URN), in.ConfigSnippet)
		s.mu.Unlock()
	}
	return u, nil
}

func (s *Service) GetUpstream(ctx context.Context, ws contracts.WorkspaceID, urn string) (domain.NginxUpstream, error) {
	if err := ws.Validate(); err != nil {
		return domain.NginxUpstream{}, err
	}
	return s.repo.GetByURN(ctx, ws, urn)
}

func (s *Service) ListUpstreams(ctx context.Context, ws contracts.WorkspaceID) ([]domain.NginxUpstream, error) {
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

func (s *Service) InspectCertificates(ctx context.Context, ws contracts.WorkspaceID, now time.Time) ([]domain.CertExpiryInfo, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	upstreams, err := s.ListUpstreams(ctx, ws)
	if err != nil {
		return nil, err
	}
	certs := make([]domain.CertExpiryInfo, 0)
	for _, u := range upstreams {
		for _, vh := range u.VHosts {
			if !vh.TLSEnabled {
				continue
			}
			if s.tlsInspector != nil && strings.TrimSpace(vh.ServerName) != "" {
				addr := vh.ServerName
				if _, _, err := net.SplitHostPort(addr); err != nil {
					port := vh.ListenPort
					if port <= 0 {
						port = 443
					}
					addr = net.JoinHostPort(vh.ServerName, strconv.Itoa(port))
				}
				if liveInfo, err := s.tlsInspector.InspectCertExpiry(ctx, u.URN, addr, vh.ServerName); err == nil {
					certs = append(certs, liveInfo)
					continue
				}
			}
			if info, ok := domain.ComputeCertExpiry(u.URN, vh, now); ok {
				certs = append(certs, info)
			}
		}
	}
	return certs, nil
}

// TestConfig validates a proposed nginx config snippet WITHOUT mutating the active
// upstream's ConfigHash, preserving pre-reload snapshot immutability.
func (s *Service) TestConfig(ctx context.Context, ws contracts.WorkspaceID, urn string, snippet string) (ConfigTestResult, error) {
	if len(snippet) > MaxConfigSnippetBytes {
		return ConfigTestResult{}, ErrConfigSnippetTooLarge
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()

	u, err := s.GetUpstream(ctx, ws, urn)
	if err != nil {
		return ConfigTestResult{}, err
	}
	passed, msg := false, ""
	simulated := true
	if s.configTester != nil {
		livePassed, liveMsg, err := s.configTester.TestConfigSnippet(ctx, snippet)
		if err != nil {
			return ConfigTestResult{}, fmt.Errorf("live nginx -t check: %w", err)
		}
		passed = livePassed
		msg = liveMsg
		simulated = false
	} else {
		passed, msg = domain.ValidateConfigSyntax(snippet)
		msg = "[simulated] " + msg
	}
	testedHash := u.ConfigHash
	if strings.TrimSpace(snippet) != "" {
		sum := sha256.Sum256([]byte(snippet))
		testedHash = hex.EncodeToString(sum[:])
	}
	// Do NOT mutate u.ConfigHash before an actual reload applies the config.
	u.LastTestPassed = passed
	u.UpdatedAt = time.Now().UTC()
	if err := s.repo.Upsert(ctx, u); err != nil {
		return ConfigTestResult{}, err
	}
	return ConfigTestResult{
		UpstreamURN: u.URN,
		Passed:      passed,
		Message:     msg,
		ConfigHash:  testedHash,
		Simulated:   simulated,
	}, nil
}

func (s *Service) CreateSnapshot(ctx context.Context, ws contracts.WorkspaceID, urn string) (domain.ConfigSnapshot, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()

	u, err := s.GetUpstream(ctx, ws, urn)
	if err != nil {
		return domain.ConfigSnapshot{}, err
	}
	id, err := newUUID()
	if err != nil {
		return domain.ConfigSnapshot{}, err
	}
	snap := u.Snapshot("nginx-snap-"+id, time.Now().UTC())
	key := snapKey(ws, snap.SnapshotID)
	s.mu.Lock()
	prevSnippet, ok := s.activeSnippets[upstreamKey(ws, u.URN)]
	s.mu.Unlock()
	if !ok && s.configReloader != nil {
		if reader, canRead := s.configReloader.(ConfigReader); canRead {
			if diskSnippet, exists, err := reader.ReadActiveConfig(u.URN); err == nil && exists {
				prevSnippet = diskSnippet
				ok = true
			}
		}
	}
	s.mu.Lock()
	if ok {
		snap.ConfigSnippet = prevSnippet
	}
	limit := s.maxSnapshots
	if limit <= 0 {
		limit = DefaultMaxSnapshots
	}
	if _, exists := s.snapshots[key]; !exists {
		for len(s.snapshots) >= limit && len(s.snapshotOrder) > 0 {
			oldest := s.snapshotOrder[0]
			s.snapshotOrder[0] = ""
			s.snapshotOrder = s.snapshotOrder[1:]
			delete(s.snapshots, oldest)
		}
		s.snapshotOrder = append(s.snapshotOrder, key)
	}
	s.snapshots[key] = snap
	s.mu.Unlock()
	return snap, nil
}

func (s *Service) ReloadConfig(ctx context.Context, in ReloadInput) (ReloadResult, error) {
	if err := in.WorkspaceID.Validate(); err != nil {
		return ReloadResult{}, err
	}
	if len(in.ConfigSnippet) > MaxConfigSnippetBytes {
		return ReloadResult{}, ErrConfigSnippetTooLarge
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()

	idemKey := in.WorkspaceID.String() + "|reload|" + in.IdempotencyKey
	fp := requestFingerprint(in.WorkspaceID, "reload", in.URN, in.TargetVersion, in.ConfigSnippet+"|"+in.PreSnapshotID)
	if !in.DryRun && in.IdempotencyKey != "" {
		s.mu.RLock()
		entry, ok := s.idempotent[idemKey]
		s.mu.RUnlock()
		if ok {
			if entry.fingerprint != fp {
				return ReloadResult{}, fmt.Errorf("%w: key %q", ErrIdempotencyConflict, in.IdempotencyKey)
			}
			prev := entry.result
			prev.Replayed = true
			return prev, nil
		}
	}

	u, err := s.repo.GetByURN(ctx, in.WorkspaceID, in.URN)
	if err != nil {
		return ReloadResult{}, err
	}

	testPassed := u.LastTestPassed
	syntaxValidated := false
	testMsg := "[simulated] nginx: using prior validated config"
	if strings.TrimSpace(in.ConfigSnippet) != "" {
		if s.configTester != nil {
			livePassed, liveMsg, err := s.configTester.TestConfigSnippet(ctx, in.ConfigSnippet)
			if err != nil {
				return ReloadResult{}, fmt.Errorf("live nginx -t check: %w", err)
			}
			testPassed = livePassed
			syntaxValidated = livePassed
			testMsg = liveMsg
		} else {
			passed, msg := domain.ValidateConfigSyntax(in.ConfigSnippet)
			testPassed = passed
			testMsg = "[simulated] " + msg
		}
	}

	var snap domain.ConfigSnapshot
	if in.PreSnapshotID != "" {
		s.mu.RLock()
		existing, ok := s.snapshots[snapKey(in.WorkspaceID, in.PreSnapshotID)]
		s.mu.RUnlock()
		if !ok {
			return ReloadResult{}, fmt.Errorf("%w: unknown snapshot %q", ErrSnapshotInvalid, in.PreSnapshotID)
		}
		if existing.WorkspaceID != in.WorkspaceID || existing.UpstreamURN != u.URN {
			return ReloadResult{}, fmt.Errorf("%w: snapshot %q does not belong to upstream %q", ErrSnapshotInvalid, in.PreSnapshotID, u.URN)
		}
		if existing.Version != u.Version || existing.ConfigHash != u.ConfigHash {
			return ReloadResult{}, fmt.Errorf("%w: snapshot %q is stale", ErrSnapshotInvalid, in.PreSnapshotID)
		}
		snap = existing
	} else if in.DryRun {
		snap = u.Snapshot("dryrun-preview", time.Now().UTC())
	}

	if err := domain.ValidateReloadGuards(u, in.IdempotencyKey, in.TargetVersion, in.PreSnapshotID, testPassed, in.DryRun); err != nil {
		return ReloadResult{}, err
	}

	effectiveSnippet := in.ConfigSnippet
	if strings.TrimSpace(effectiveSnippet) == "" && snap.ConfigSnippet != "" {
		effectiveSnippet = snap.ConfigSnippet
	}

	if in.DryRun {
		return ReloadResult{
			Status:          "dry_run_ok",
			DryRun:          true,
			Simulated:       s.configReloader == nil,
			Applied:         false,
			SyntaxValidated: syntaxValidated,
			TestPassed:      testPassed,
			TestMessage:     testMsg,
			PreSnapshot:     snap,
			Upstream:        u,
		}, nil
	}

	// Only report live applied=true, simulated=false when a real ConfigReloader executes and succeeds.
	// Only report syntax_validated=true when live nginx -t actually executed and passed.
	applied := false
	simulated := true
	status := "simulated"
	if s.configReloader != nil {
		reloadMsg, err := s.configReloader.ApplyAndReload(ctx, u.URN, effectiveSnippet)
		if err != nil {
			return ReloadResult{}, fmt.Errorf("live nginx reload: %w", err)
		}
		applied = true
		simulated = false
		status = "ok"
		if reporter, ok := s.configReloader.(ConfigValidationReporter); ok {
			syntaxValidated = reporter.HasSyntaxValidator()
		}
		if strings.TrimSpace(reloadMsg) != "" {
			testMsg = reloadMsg
		}
		if strings.TrimSpace(effectiveSnippet) != "" {
			sum := sha256.Sum256([]byte(effectiveSnippet))
			u.ConfigHash = hex.EncodeToString(sum[:])
			s.mu.Lock()
			s.storeActiveSnippetLocked(upstreamKey(in.WorkspaceID, u.URN), effectiveSnippet)
			s.mu.Unlock()
		}
		u.Version++
	}
	u.LastTestPassed = testPassed
	u.UpdatedAt = time.Now().UTC()
	if err := s.repo.Upsert(ctx, u); err != nil {
		return ReloadResult{}, err
	}

	res := ReloadResult{
		Status:          status,
		DryRun:          false,
		Simulated:       simulated,
		Applied:         applied,
		SyntaxValidated: syntaxValidated,
		TestPassed:      true,
		TestMessage:     testMsg,
		PreSnapshot:     snap,
		Upstream:        u,
	}
	s.mu.Lock()
	idemLimit := s.maxIdempotent
	if idemLimit <= 0 {
		idemLimit = DefaultMaxIdempotencyEntries
	}
	if _, exists := s.idempotent[idemKey]; !exists {
		for len(s.idempotent) >= idemLimit && len(s.idemOrder) > 0 {
			oldest := s.idemOrder[0]
			s.idemOrder[0] = ""
			s.idemOrder = s.idemOrder[1:]
			delete(s.idempotent, oldest)
		}
		s.idemOrder = append(s.idemOrder, idemKey)
	}
	s.idempotent[idemKey] = idempotencyEntry{fingerprint: fp, result: res}
	s.mu.Unlock()
	return res, nil
}

func requestFingerprint(ws contracts.WorkspaceID, op, targetURN, targetVersion, params string) string {
	sum := sha256.Sum256([]byte(ws.String() + "|" + op + "|" + targetURN + "|" + targetVersion + "|" + params))
	return hex.EncodeToString(sum[:])
}

func snapKey(ws contracts.WorkspaceID, id string) string {
	return ws.String() + "|" + id
}

func upstreamKey(ws contracts.WorkspaceID, urn string) string {
	return ws.String() + "|" + urn
}

type upstreamOrderKey struct {
	ws  contracts.WorkspaceID
	urn string
}

type memoryRepo struct {
	mu           sync.RWMutex
	maxUpstreams int
	totalCount   int
	order        []upstreamOrderKey
	items        map[contracts.WorkspaceID]map[string]domain.NginxUpstream
}

func newMemoryRepo(maxUpstreams int) *memoryRepo {
	if maxUpstreams <= 0 {
		maxUpstreams = DefaultMaxInMemoryUpstreams
	}
	return &memoryRepo{
		maxUpstreams: maxUpstreams,
		items:        make(map[contracts.WorkspaceID]map[string]domain.NginxUpstream),
	}
}

func (m *memoryRepo) setMaxUpstreams(maxUpstreams int) {
	if maxUpstreams <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.maxUpstreams = maxUpstreams
	m.evictExcessLocked()
}

func (m *memoryRepo) evictExcessLocked() {
	limit := m.maxUpstreams
	if limit <= 0 {
		limit = DefaultMaxInMemoryUpstreams
	}
	for m.totalCount > limit && len(m.order) > 0 {
		oldest := m.order[0]
		m.order[0] = upstreamOrderKey{}
		m.order = m.order[1:]
		if wsMap, ok := m.items[oldest.ws]; ok {
			if _, exists := wsMap[oldest.urn]; exists {
				delete(wsMap, oldest.urn)
				m.totalCount--
				if len(wsMap) == 0 {
					delete(m.items, oldest.ws)
				}
			}
		}
	}
}

func (m *memoryRepo) Upsert(_ context.Context, u domain.NginxUpstream) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	wsMap, ok := m.items[u.WorkspaceID]
	if !ok {
		wsMap = make(map[string]domain.NginxUpstream)
		m.items[u.WorkspaceID] = wsMap
	}
	if _, exists := wsMap[u.URN]; !exists {
		m.order = append(m.order, upstreamOrderKey{ws: u.WorkspaceID, urn: u.URN})
		m.totalCount++
	}
	wsMap[u.URN] = u
	m.evictExcessLocked()
	return nil
}

func (m *memoryRepo) GetByURN(_ context.Context, ws contracts.WorkspaceID, urn string) (domain.NginxUpstream, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if wsMap, ok := m.items[ws]; ok {
		if u, found := wsMap[urn]; found {
			return u, nil
		}
	}
	return domain.NginxUpstream{}, ErrUpstreamNotFound
}

func (m *memoryRepo) ListByWorkspace(_ context.Context, ws contracts.WorkspaceID) ([]domain.NginxUpstream, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	wsMap := m.items[ws]
	out := make([]domain.NginxUpstream, 0, len(wsMap))
	for _, u := range wsMap {
		out = append(out, u)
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
