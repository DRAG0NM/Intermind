// Package app implements dual-tier plugin registry use cases and health checks.
package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/plugin/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

var (
	ErrPluginNotFound   = domain.ErrPluginNotFound
	ErrSandboxViolation = domain.ErrSandboxViolation
	ErrScopeViolation   = domain.ErrScopeViolation
)

type PluginRepository interface {
	Upsert(ctx context.Context, reg domain.PluginRegistration) error
	GetByPluginID(ctx context.Context, ws contracts.WorkspaceID, pluginID string) (domain.PluginRegistration, error)
	ListByWorkspace(ctx context.Context, ws contracts.WorkspaceID) ([]domain.PluginRegistration, error)
	Delete(ctx context.Context, ws contracts.WorkspaceID, pluginID string) error
}

// HealthChecker probes a registered plugin runtime.
type HealthChecker interface {
	Check(ctx context.Context, reg domain.PluginRegistration) (domain.HealthStatus, string)
}

type Service struct {
	repo    PluginRepository
	checker HealthChecker
}

func NewService(repo PluginRepository, checker HealthChecker) *Service {
	if repo == nil {
		repo = newMemoryRepo()
	}
	if checker == nil {
		checker = defaultHealthChecker{}
	}
	return &Service{repo: repo, checker: checker}
}

func (s *Service) RegisterPlugin(ctx context.Context, ws contracts.WorkspaceID, manifest domain.PluginManifest) (domain.PluginRegistration, error) {
	now := time.Now().UTC()
	id, err := newUUID()
	if err != nil {
		return domain.PluginRegistration{}, err
	}
	registeredAt := now
	healthStatus := domain.HealthUnknown
	var lastHealthAt *time.Time
	lastHealthMsg := ""
	if existing, err := s.repo.GetByPluginID(ctx, ws, manifest.ID); err == nil {
		id = existing.ID
		registeredAt = existing.RegisteredAt
		healthStatus = existing.HealthStatus
		lastHealthAt = existing.LastHealthAt
		lastHealthMsg = existing.LastHealthMsg
	}
	reg, err := domain.NewPluginRegistration(
		id,
		ws,
		manifest,
		true,
		healthStatus,
		lastHealthAt,
		lastHealthMsg,
		registeredAt,
		now,
	)
	if err != nil {
		return domain.PluginRegistration{}, err
	}
	if err := s.repo.Upsert(ctx, reg); err != nil {
		return domain.PluginRegistration{}, err
	}
	return reg, nil
}

func (s *Service) GetPlugin(ctx context.Context, ws contracts.WorkspaceID, pluginID string) (domain.PluginRegistration, error) {
	if err := ws.Validate(); err != nil {
		return domain.PluginRegistration{}, err
	}
	return s.repo.GetByPluginID(ctx, ws, pluginID)
}

func (s *Service) ListPlugins(ctx context.Context, ws contracts.WorkspaceID, tierFilter domain.PluginTier) ([]domain.PluginRegistration, error) {
	if err := ws.Validate(); err != nil {
		return nil, err
	}
	items, err := s.repo.ListByWorkspace(ctx, ws)
	if err != nil {
		return nil, err
	}
	out := make([]domain.PluginRegistration, 0, len(items))
	for _, item := range items {
		if tierFilter != "" && item.Tier != tierFilter {
			continue
		}
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PluginID < out[j].PluginID })
	return out, nil
}

func (s *Service) DeletePlugin(ctx context.Context, ws contracts.WorkspaceID, pluginID string) error {
	if err := ws.Validate(); err != nil {
		return err
	}
	return s.repo.Delete(ctx, ws, pluginID)
}

func (s *Service) CheckHealth(ctx context.Context, ws contracts.WorkspaceID, pluginID string) (domain.PluginRegistration, error) {
	reg, err := s.GetPlugin(ctx, ws, pluginID)
	if err != nil {
		return domain.PluginRegistration{}, err
	}
	status, msg := s.checker.Check(ctx, reg)
	now := time.Now().UTC()
	reg.HealthStatus = status
	reg.LastHealthAt = &now
	reg.LastHealthMsg = msg
	reg.UpdatedAt = now
	if err := s.repo.Upsert(ctx, reg); err != nil {
		return domain.PluginRegistration{}, err
	}
	return reg, nil
}

type defaultHealthChecker struct{}

func (defaultHealthChecker) Check(_ context.Context, reg domain.PluginRegistration) (domain.HealthStatus, string) {
	if err := domain.ValidateManifest(reg.Manifest); err != nil {
		return domain.HealthUnhealthy, err.Error()
	}
	if reg.Tier == domain.TierL1WASM {
		return domain.HealthUnknown, "l1_wasm manifest validated only; no live runtime probe configured"
	}
	return domain.HealthUnknown, "l2_oci_mcp manifest validated only; no live runtime probe configured"
}

// HTTPHealthChecker probes live L2 plugin HTTPS /healthz endpoints with SSRF protection.
type HTTPHealthChecker struct {
	client               *http.Client
	allowInsecureForTest bool
	resolver             func(ctx context.Context, host string) ([]net.IP, error)
}

func NewHTTPHealthChecker(timeout time.Duration) *HTTPHealthChecker {
	return NewHTTPHealthCheckerWithOptions(timeout, false)
}

func NewHTTPHealthCheckerWithOptions(timeout time.Duration, allowInsecureForTest bool) *HTTPHealthChecker {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	checker := &HTTPHealthChecker{
		allowInsecureForTest: allowInsecureForTest,
		resolver: func(ctx context.Context, host string) ([]net.IP, error) {
			addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			ips := make([]net.IP, 0, len(addrs))
			for _, a := range addrs {
				ips = append(ips, a.IP)
			}
			return ips, nil
		},
	}
	dialer := &net.Dialer{Timeout: timeout}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := checker.resolveAndValidateHost(ctx, host)
			if err != nil {
				return nil, err
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
		},
	}
	checker.client = &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return errors.New("health check redirects are forbidden")
		},
	}
	return checker
}

func (c *HTTPHealthChecker) resolveAndValidateHost(ctx context.Context, host string) ([]net.IP, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil, errors.New("empty endpoint hostname")
	}
	if ip := net.ParseIP(host); ip != nil {
		if isBlockedSSRFIP(ip) {
			return nil, fmt.Errorf("blocked SSRF target IP %s", ip.String())
		}
		return []net.IP{ip}, nil
	}
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return nil, fmt.Errorf("blocked SSRF target host %q", host)
	}
	resolve := c.resolver
	if resolve == nil {
		resolve = func(ctx context.Context, h string) ([]net.IP, error) {
			addrs, err := net.DefaultResolver.LookupIPAddr(ctx, h)
			if err != nil {
				return nil, err
			}
			ips := make([]net.IP, 0, len(addrs))
			for _, a := range addrs {
				ips = append(ips, a.IP)
			}
			return ips, nil
		}
	}
	ips, err := resolve(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve endpoint host %q: %w", host, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("endpoint host %q resolved to no IP addresses", host)
	}
	for _, ip := range ips {
		if isBlockedSSRFIP(ip) {
			return nil, fmt.Errorf("blocked SSRF target IP %s resolved from %q", ip.String(), host)
		}
	}
	return ips, nil
}

func isBlockedSSRFIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		// Explicitly guard RFC1918, loopback, link-local, CGNAT, and 0.0.0.0/8.
		if v4[0] == 0 || v4[0] == 10 || v4[0] == 127 {
			return true
		}
		if v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31 {
			return true
		}
		if v4[0] == 192 && v4[1] == 168 {
			return true
		}
		if v4[0] == 169 && v4[1] == 254 {
			return true
		}
	} else if len(ip) == net.IPv6len {
		// Explicitly guard ::1, fc00::/7 (ULA), and fe80::/10 (link-local).
		if ip.Equal(net.IPv6loopback) {
			return true
		}
		if ip[0]&0xfe == 0xfc {
			return true
		}
		if ip[0] == 0xfe && ip[1]&0xc0 == 0x80 {
			return true
		}
	}
	return false
}

func (c *HTTPHealthChecker) Check(ctx context.Context, reg domain.PluginRegistration) (domain.HealthStatus, string) {
	if reg.Tier == domain.TierL1WASM {
		return defaultHealthChecker{}.Check(ctx, reg)
	}
	endpoint, healthPath, ok := reg.ExtractL2Endpoint()
	if !ok {
		return domain.HealthUnknown, "stdio/oci l2 plugin registered (no HTTP endpoint configured)"
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return domain.HealthUnhealthy, fmt.Sprintf("invalid endpoint URI: %v", err)
	}
	if u.User != nil {
		return domain.HealthUnhealthy, "endpoint URI must not contain embedded credentials"
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(c.allowInsecureForTest && scheme == "http") {
		return domain.HealthUnhealthy, fmt.Sprintf("blocked insecure endpoint scheme %q (https required)", u.Scheme)
	}
	if _, err := c.resolveAndValidateHost(ctx, u.Hostname()); err != nil {
		return domain.HealthUnhealthy, err.Error()
	}
	u.Path = strings.TrimRight(healthPath, "/")
	if u.Path == "" {
		u.Path = "/healthz"
	}
	u.RawQuery = ""
	u.Fragment = ""
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return domain.HealthUnhealthy, err.Error()
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return domain.HealthUnhealthy, err.Error()
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return domain.HealthHealthy, fmt.Sprintf("health endpoint returned %d", resp.StatusCode)
	}
	return domain.HealthDegraded, fmt.Sprintf("health endpoint returned %d", resp.StatusCode)
}

type memoryRepo struct {
	mu    sync.RWMutex
	items map[contracts.WorkspaceID]map[string]domain.PluginRegistration
}

func newMemoryRepo() *memoryRepo {
	return &memoryRepo{items: make(map[contracts.WorkspaceID]map[string]domain.PluginRegistration)}
}

func (m *memoryRepo) Upsert(_ context.Context, reg domain.PluginRegistration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	wsMap, ok := m.items[reg.WorkspaceID]
	if !ok {
		wsMap = make(map[string]domain.PluginRegistration)
		m.items[reg.WorkspaceID] = wsMap
	}
	wsMap[reg.PluginID] = reg
	return nil
}

func (m *memoryRepo) GetByPluginID(_ context.Context, ws contracts.WorkspaceID, pluginID string) (domain.PluginRegistration, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if wsMap, ok := m.items[ws]; ok {
		if r, found := wsMap[pluginID]; found {
			return r, nil
		}
	}
	return domain.PluginRegistration{}, ErrPluginNotFound
}

func (m *memoryRepo) ListByWorkspace(_ context.Context, ws contracts.WorkspaceID) ([]domain.PluginRegistration, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	wsMap := m.items[ws]
	out := make([]domain.PluginRegistration, 0, len(wsMap))
	for _, r := range wsMap {
		out = append(out, r)
	}
	return out, nil
}

func (m *memoryRepo) Delete(_ context.Context, ws contracts.WorkspaceID, pluginID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	wsMap, ok := m.items[ws]
	if !ok {
		return ErrPluginNotFound
	}
	if _, found := wsMap[pluginID]; !found {
		return ErrPluginNotFound
	}
	delete(wsMap, pluginID)
	return nil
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
