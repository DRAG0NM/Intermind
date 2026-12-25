// Package domain holds pure entities, TLS expiry inspection, and TNR reload guards for Nginx.
package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

var (
	ErrUpstreamNotFound       = errors.New("nginx upstream not found")
	ErrConfigTestRequired     = errors.New("nginx -t dry-run validation must pass before reload")
	ErrPreSnapshotRequired    = errors.New("pre_snapshot_id is required before nginx reload")
	ErrVersionConflict        = errors.New("nginx upstream target_version conflict")
	ErrSnapshotInvalid        = errors.New("pre_snapshot is invalid, unknown, or does not match target upstream/version")
	ErrIdempotencyConflict    = errors.New("idempotency_key reused with different request parameters")
	ErrClientTestFlagRejected = errors.New("client-supplied last_test_passed is not allowed")
)

type UpstreamStatus string

const (
	StatusHealthy  UpstreamStatus = "healthy"
	StatusDegraded UpstreamStatus = "degraded"
	StatusDown     UpstreamStatus = "down"
)

func (s UpstreamStatus) Valid() bool {
	switch s {
	case StatusHealthy, StatusDegraded, StatusDown:
		return true
	default:
		return false
	}
}

type BackendServer struct {
	Address     string `json:"address"`
	Weight      int    `json:"weight"`
	Status      string `json:"status"` // "up" | "down" | "draining"
	ActiveConns int    `json:"active_conns"`
	FailCount   int    `json:"fail_count"`
}

type VHost struct {
	ServerName    string    `json:"server_name"`
	ListenPort    int       `json:"listen_port"`
	UpstreamName  string    `json:"upstream_name"`
	TLSEnabled    bool      `json:"tls_enabled"`
	CertSubject   string    `json:"cert_subject,omitempty"`
	CertExpiresAt time.Time `json:"cert_expires_at,omitempty"`
}

type CertExpiryInfo struct {
	UpstreamURN   string    `json:"upstream_urn"`
	ServerName    string    `json:"server_name"`
	CertSubject   string    `json:"cert_subject"`
	ExpiresAt     time.Time `json:"expires_at"`
	DaysRemaining int       `json:"days_remaining"`
	State         string    `json:"state"` // "ok" | "expiring_soon" | "critical" | "expired"
}

type ConfigSnapshot struct {
	SnapshotID     string                `json:"snapshot_id"`
	WorkspaceID    contracts.WorkspaceID `json:"workspace_id"`
	UpstreamURN    string                `json:"upstream_urn"`
	ConfigHash     string                `json:"config_hash"`
	ConfigSnippet  string                `json:"config_snippet,omitempty"`
	Version        int64                 `json:"version"`
	LastTestPassed bool                  `json:"last_test_passed"`
	CapturedAt     time.Time             `json:"captured_at"`
}

const (
	MaxBackendsPerUpstream = 128
	MaxVHostsPerUpstream   = 128
)

type NginxUpstream struct {
	ID             string
	WorkspaceID    contracts.WorkspaceID
	URN            string
	Name           string
	Cluster        string
	HostURN        string
	Backends       []BackendServer
	VHosts         []VHost
	ConfigHash     string
	LastTestPassed bool
	Status         UpstreamStatus
	Version        int64
	UpdatedAt      time.Time
}

func NewNginxUpstream(
	id string,
	ws contracts.WorkspaceID,
	urn string,
	name string,
	cluster string,
	hostURN string,
	backends []BackendServer,
	vhosts []VHost,
	configHash string,
	lastTestPassed bool,
	status UpstreamStatus,
	version int64,
	updatedAt time.Time,
) (NginxUpstream, error) {
	if strings.TrimSpace(id) == "" {
		return NginxUpstream{}, errors.New("nginx upstream id is required")
	}
	if err := ws.Validate(); err != nil {
		return NginxUpstream{}, fmt.Errorf("invalid workspace_id: %w", err)
	}
	if !strings.HasPrefix(urn, "urn:") {
		return NginxUpstream{}, fmt.Errorf("nginx urn %q must start with 'urn:'", urn)
	}
	if strings.TrimSpace(name) == "" {
		return NginxUpstream{}, errors.New("nginx upstream name is required")
	}
	if len(backends) > MaxBackendsPerUpstream {
		return NginxUpstream{}, fmt.Errorf("nginx backends count %d exceeds maximum %d", len(backends), MaxBackendsPerUpstream)
	}
	for i, b := range backends {
		if b.Weight < 0 || b.ActiveConns < 0 || b.FailCount < 0 {
			return NginxUpstream{}, fmt.Errorf("nginx backend[%d] has negative weight, active_conns, or fail_count", i)
		}
	}
	if len(vhosts) > MaxVHostsPerUpstream {
		return NginxUpstream{}, fmt.Errorf("nginx vhosts count %d exceeds maximum %d", len(vhosts), MaxVHostsPerUpstream)
	}
	for i, vh := range vhosts {
		if vh.ListenPort < 0 || vh.ListenPort > 65535 {
			return NginxUpstream{}, fmt.Errorf("nginx vhost[%d] listen_port %d must be between 0 and 65535", i, vh.ListenPort)
		}
	}
	if status == "" {
		status = StatusHealthy
	}
	if !status.Valid() {
		return NginxUpstream{}, fmt.Errorf("invalid nginx upstream status %q", status)
	}
	if version <= 0 {
		version = 1
	}
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	if strings.TrimSpace(configHash) == "" {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d|%d", urn, name, len(backends), len(vhosts))))
		configHash = hex.EncodeToString(sum[:])
	}
	copiedBackends := make([]BackendServer, len(backends))
	copy(copiedBackends, backends)
	copiedVHosts := make([]VHost, len(vhosts))
	copy(copiedVHosts, vhosts)
	return NginxUpstream{
		ID:             id,
		WorkspaceID:    ws,
		URN:            urn,
		Name:           name,
		Cluster:        cluster,
		HostURN:        hostURN,
		Backends:       copiedBackends,
		VHosts:         copiedVHosts,
		ConfigHash:     configHash,
		LastTestPassed: lastTestPassed,
		Status:         status,
		Version:        version,
		UpdatedAt:      updatedAt.UTC(),
	}, nil
}

func (u NginxUpstream) VersionTag() string {
	return fmt.Sprintf("v%d", u.Version)
}

func (u NginxUpstream) MatchesTargetVersion(target string) bool {
	trimmed := strings.TrimSpace(target)
	return trimmed == u.VersionTag() || trimmed == fmt.Sprintf("%d", u.Version)
}

func (u NginxUpstream) Snapshot(snapshotID string, now time.Time) ConfigSnapshot {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return ConfigSnapshot{
		SnapshotID:     snapshotID,
		WorkspaceID:    u.WorkspaceID,
		UpstreamURN:    u.URN,
		ConfigHash:     u.ConfigHash,
		Version:        u.Version,
		LastTestPassed: u.LastTestPassed,
		CapturedAt:     now.UTC(),
	}
}

// ComputeCertExpiry classifies a TLS virtual host certificate relative to now.
func ComputeCertExpiry(upstreamURN string, vh VHost, now time.Time) (CertExpiryInfo, bool) {
	if !vh.TLSEnabled || vh.CertExpiresAt.IsZero() {
		return CertExpiryInfo{}, false
	}
	days := int(vh.CertExpiresAt.Sub(now).Hours() / 24)
	state := "ok"
	switch {
	case !vh.CertExpiresAt.After(now):
		state = "expired"
	case days <= 7:
		state = "critical"
	case days <= 30:
		state = "expiring_soon"
	}
	return CertExpiryInfo{
		UpstreamURN:   upstreamURN,
		ServerName:    vh.ServerName,
		CertSubject:   vh.CertSubject,
		ExpiresAt:     vh.CertExpiresAt.UTC(),
		DaysRemaining: days,
		State:         state,
	}, true
}

// ValidateReloadGuards enforces strict TNR preconditions for nginx.reload_config.
func ValidateReloadGuards(
	u NginxUpstream,
	idempotencyKey string,
	targetVersion string,
	preSnapshotID string,
	configTestPassed bool,
	dryRun bool,
) error {
	if strings.TrimSpace(idempotencyKey) == "" {
		return errors.New("idempotency_key is required for nginx.reload_config")
	}
	if strings.TrimSpace(targetVersion) == "" {
		return errors.New("target_version is required for nginx.reload_config")
	}
	if !u.MatchesTargetVersion(targetVersion) {
		return fmt.Errorf("%w: expected %s, got %s", ErrVersionConflict, u.VersionTag(), targetVersion)
	}
	if !dryRun {
		if !configTestPassed {
			return ErrConfigTestRequired
		}
		if strings.TrimSpace(preSnapshotID) == "" {
			return ErrPreSnapshotRequired
		}
	}
	return nil
}

// ValidateConfigSyntax simulates basic nginx -t checks on a proposed config snippet.
func ValidateConfigSyntax(snippet string) (bool, string) {
	trimmed := strings.TrimSpace(snippet)
	if trimmed == "" {
		return true, "nginx: configuration syntax ok (existing config)"
	}
	openBraces := strings.Count(trimmed, "{")
	closeBraces := strings.Count(trimmed, "}")
	if openBraces != closeBraces {
		return false, fmt.Sprintf("nginx: [emerg] unmatched braces (open=%d close=%d)", openBraces, closeBraces)
	}
	lower := strings.ToLower(trimmed)
	if strings.Contains(lower, ";;") {
		return false, "nginx: [emerg] unexpected double semicolon ';;'"
	}
	return true, "nginx: the configuration file syntax is ok; test is successful"
}
