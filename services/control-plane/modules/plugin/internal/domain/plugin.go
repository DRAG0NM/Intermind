// Package domain holds pure entities and policy invariants for the dual-tier
// L1 WASM & L2 OCI/mTLS MCP plugin registry conforming to contracts/mcp/plugin.schema.json.
package domain

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

var (
	ErrPluginNotFound   = errors.New("plugin registration not found")
	ErrSandboxViolation = errors.New("L1 WASM sandbox policy violation")
	ErrScopeViolation   = errors.New("plugin capability/biscuit scope violation")
)

const ExpectedAPIVersion = "intermind.local/v1"

type PluginTier string

const (
	TierL1WASM   PluginTier = "l1_wasm"
	TierL2OCIMCP PluginTier = "l2_oci_mcp"
)

func (t PluginTier) Valid() bool {
	return t == TierL1WASM || t == TierL2OCIMCP
}

type HealthStatus string

const (
	HealthUnknown   HealthStatus = "unknown"
	HealthHealthy   HealthStatus = "healthy"
	HealthDegraded  HealthStatus = "degraded"
	HealthUnhealthy HealthStatus = "unhealthy"
)

func (h HealthStatus) Valid() bool {
	switch h {
	case HealthUnknown, HealthHealthy, HealthDegraded, HealthUnhealthy:
		return true
	default:
		return false
	}
}

var (
	pluginIDPattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,63}$`)
	semverPattern     = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.-]+)?$`)
	capabilityPattern = regexp.MustCompile(`^[a-z0-9_]+\.[a-z0-9_]+$`)
	sha256HexPattern  = regexp.MustCompile(`^[a-f0-9]{64}$`)
	spiffeIDPattern   = regexp.MustCompile(`^spiffe://intermind\.local/.+`)
)

type CapabilityDecl struct {
	Name           string `json:"name"`
	RiskLevel      string `json:"risk_level"` // read | simulate | write | destructive
	TNRContractRef string `json:"tnr_contract_ref,omitempty"`
}

type L1Sandbox struct {
	AllowFilesystem    bool `json:"allow_filesystem"`
	AllowNetwork       bool `json:"allow_network"`
	AllowEnv           bool `json:"allow_env"`
	MaxMemoryMB        int  `json:"max_memory_mb,omitempty"`
	ExecutionTimeoutMS int  `json:"execution_timeout_ms,omitempty"`
}

type L1Runtime struct {
	WASMArtifact string    `json:"wasm_artifact"`
	SHA256       string    `json:"sha256,omitempty"`
	WITInterface string    `json:"wit_interface"`
	Engine       string    `json:"engine,omitempty"` // wasmtime | wassette
	Sandbox      L1Sandbox `json:"sandbox"`
}

type L2Auth struct {
	SPIFFEID          string   `json:"spiffe_id"`
	BiscuitOperations []string `json:"biscuit_operations"`
}

type L2Runtime struct {
	Image      string `json:"image,omitempty"`
	Endpoint   string `json:"endpoint,omitempty"`
	Transport  string `json:"transport"` // streamable_http_mtls | stdio
	Auth       L2Auth `json:"auth"`
	HealthPath string `json:"health_path,omitempty"`
}

type PluginManifest struct {
	APIVersion   string           `json:"apiVersion"`
	ID           string           `json:"id"`
	Name         string           `json:"name"`
	Version      string           `json:"version"`
	Description  string           `json:"description,omitempty"`
	Tier         PluginTier       `json:"tier"`
	Capabilities []CapabilityDecl `json:"capabilities"`
	Runtime      json.RawMessage  `json:"runtime"`
}

type PluginRegistration struct {
	ID            string
	WorkspaceID   contracts.WorkspaceID
	PluginID      string
	Name          string
	Version       string
	Tier          PluginTier
	Manifest      PluginManifest
	Enabled       bool
	HealthStatus  HealthStatus
	LastHealthAt  *time.Time
	LastHealthMsg string
	RegisteredAt  time.Time
	UpdatedAt     time.Time
}

func riskRank(level string) (int, bool) {
	switch level {
	case "read":
		return 1, true
	case "simulate":
		return 2, true
	case "write":
		return 3, true
	case "destructive":
		return 4, true
	default:
		return 0, false
	}
}

// ValidateManifest enforces plugin.schema.json plus zero-FS/net/env sandbox rules
// for L1 WASM and SPIFFE/Biscuit capability scope invariants for L2 OCI/mTLS MCP.
func ValidateManifest(m PluginManifest) error {
	if m.APIVersion != ExpectedAPIVersion {
		return fmt.Errorf("apiVersion must be %q, got %q", ExpectedAPIVersion, m.APIVersion)
	}
	if !pluginIDPattern.MatchString(m.ID) {
		return fmt.Errorf("plugin id %q violates pattern", m.ID)
	}
	if strings.TrimSpace(m.Name) == "" {
		return errors.New("plugin name is required")
	}
	if !semverPattern.MatchString(m.Version) {
		return fmt.Errorf("plugin version %q must be semver", m.Version)
	}
	if !m.Tier.Valid() {
		return fmt.Errorf("plugin tier %q must be l1_wasm or l2_oci_mcp", m.Tier)
	}
	if len(m.Capabilities) == 0 {
		return errors.New("plugin must declare at least one capability")
	}
	seenCaps := make(map[string]struct{}, len(m.Capabilities))
	for _, capDecl := range m.Capabilities {
		if !capabilityPattern.MatchString(capDecl.Name) {
			return fmt.Errorf("capability %q must match <domain>.<action>", capDecl.Name)
		}
		if _, dup := seenCaps[capDecl.Name]; dup {
			return fmt.Errorf("duplicate capability %q in manifest", capDecl.Name)
		}
		seenCaps[capDecl.Name] = struct{}{}
		rank, ok := riskRank(capDecl.RiskLevel)
		if !ok {
			return fmt.Errorf("capability %q has invalid risk_level %q", capDecl.Name, capDecl.RiskLevel)
		}
		if rank >= 3 && strings.TrimSpace(capDecl.TNRContractRef) == "" {
			return fmt.Errorf("%w: capability %q (risk_level=%s) requires tnr_contract_ref", ErrScopeViolation, capDecl.Name, capDecl.RiskLevel)
		}
	}
	if len(m.Runtime) == 0 {
		return errors.New("plugin runtime object is required")
	}

	switch m.Tier {
	case TierL1WASM:
		return validateL1Runtime(m)
	case TierL2OCIMCP:
		return validateL2Runtime(m)
	default:
		return fmt.Errorf("unsupported tier %q", m.Tier)
	}
}

func validateL1Runtime(m PluginManifest) error {
	var rt L1Runtime
	dec := json.NewDecoder(strings.NewReader(string(m.Runtime)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rt); err != nil {
		return fmt.Errorf("invalid l1_wasm runtime: %w", err)
	}
	if strings.TrimSpace(rt.WASMArtifact) == "" {
		return errors.New("l1_wasm runtime.wasm_artifact is required")
	}
	if rt.SHA256 != "" && !sha256HexPattern.MatchString(rt.SHA256) {
		return fmt.Errorf("l1_wasm runtime.sha256 %q must be 64 lowercase hex chars", rt.SHA256)
	}
	if strings.TrimSpace(rt.WITInterface) == "" {
		return errors.New("l1_wasm runtime.wit_interface is required")
	}
	if rt.Engine != "" && rt.Engine != "wasmtime" && rt.Engine != "wassette" {
		return fmt.Errorf("l1_wasm runtime.engine %q must be wasmtime or wassette", rt.Engine)
	}
	// Zero-FS / zero-network / zero-env sandbox policy enforcement.
	if rt.Sandbox.AllowFilesystem {
		return fmt.Errorf("%w: allow_filesystem must be false for L1 WASM plugins", ErrSandboxViolation)
	}
	if rt.Sandbox.AllowNetwork {
		return fmt.Errorf("%w: allow_network must be false for L1 WASM plugins", ErrSandboxViolation)
	}
	if rt.Sandbox.AllowEnv {
		return fmt.Errorf("%w: allow_env must be false for L1 WASM plugins", ErrSandboxViolation)
	}
	if rt.Sandbox.MaxMemoryMB != 0 && (rt.Sandbox.MaxMemoryMB < 1 || rt.Sandbox.MaxMemoryMB > 256) {
		return fmt.Errorf("%w: max_memory_mb %d must be between 1 and 256", ErrSandboxViolation, rt.Sandbox.MaxMemoryMB)
	}
	if rt.Sandbox.ExecutionTimeoutMS != 0 && (rt.Sandbox.ExecutionTimeoutMS < 10 || rt.Sandbox.ExecutionTimeoutMS > 10000) {
		return fmt.Errorf("%w: execution_timeout_ms %d must be between 10 and 10000", ErrSandboxViolation, rt.Sandbox.ExecutionTimeoutMS)
	}
	// L1 micro-plugins are restricted to read/simulate capabilities only.
	for _, capDecl := range m.Capabilities {
		if rank, _ := riskRank(capDecl.RiskLevel); rank >= 3 {
			return fmt.Errorf("%w: L1 WASM plugin capability %q cannot have risk_level=%s", ErrScopeViolation, capDecl.Name, capDecl.RiskLevel)
		}
	}
	return nil
}

func validateL2Runtime(m PluginManifest) error {
	var rt L2Runtime
	dec := json.NewDecoder(strings.NewReader(string(m.Runtime)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rt); err != nil {
		return fmt.Errorf("invalid l2_oci_mcp runtime: %w", err)
	}
	if strings.TrimSpace(rt.Image) == "" && strings.TrimSpace(rt.Endpoint) == "" {
		return errors.New("l2_oci_mcp runtime must specify image or endpoint")
	}
	if rt.Endpoint != "" {
		u, err := url.Parse(rt.Endpoint)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("l2_oci_mcp runtime.endpoint %q must be a valid http/https URI", rt.Endpoint)
		}
	}
	if rt.Transport != "streamable_http_mtls" && rt.Transport != "stdio" {
		return fmt.Errorf("l2_oci_mcp runtime.transport %q must be streamable_http_mtls or stdio", rt.Transport)
	}
	if !spiffeIDPattern.MatchString(rt.Auth.SPIFFEID) {
		return fmt.Errorf("%w: spiffe_id %q must start with spiffe://intermind.local/", ErrScopeViolation, rt.Auth.SPIFFEID)
	}
	if len(rt.Auth.BiscuitOperations) == 0 {
		return fmt.Errorf("%w: biscuit_operations must not be empty", ErrScopeViolation)
	}
	maxOpRank := 0
	for _, op := range rt.Auth.BiscuitOperations {
		switch op {
		case "read":
			if maxOpRank < 1 {
				maxOpRank = 1
			}
		case "simulate":
			if maxOpRank < 2 {
				maxOpRank = 2
			}
		case "write":
			if maxOpRank < 3 {
				maxOpRank = 3
			}
		default:
			return fmt.Errorf("%w: invalid biscuit_operation %q", ErrScopeViolation, op)
		}
	}
	for _, capDecl := range m.Capabilities {
		capRank, _ := riskRank(capDecl.RiskLevel)
		if capRank == 4 {
			return fmt.Errorf("%w: L2 plugin capability %q with risk_level=destructive exceeds allowed biscuit_operations", ErrScopeViolation, capDecl.Name)
		}
		if capRank > maxOpRank {
			return fmt.Errorf("%w: capability %q (risk_level=%s) exceeds declared biscuit_operations scope", ErrScopeViolation, capDecl.Name, capDecl.RiskLevel)
		}
	}
	return nil
}

// ExtractL2Endpoint returns the HTTP endpoint and health path if the plugin is L2 with an endpoint.
func (p PluginRegistration) ExtractL2Endpoint() (string, string, bool) {
	if p.Tier != TierL2OCIMCP {
		return "", "", false
	}
	var rt L2Runtime
	if err := json.Unmarshal(p.Manifest.Runtime, &rt); err != nil {
		return "", "", false
	}
	if rt.Endpoint == "" {
		return "", "", false
	}
	healthPath := rt.HealthPath
	if healthPath == "" {
		healthPath = "/healthz"
	}
	return rt.Endpoint, healthPath, true
}

func NewPluginRegistration(
	id string,
	ws contracts.WorkspaceID,
	manifest PluginManifest,
	enabled bool,
	healthStatus HealthStatus,
	lastHealthAt *time.Time,
	lastHealthMsg string,
	registeredAt time.Time,
	updatedAt time.Time,
) (PluginRegistration, error) {
	if strings.TrimSpace(id) == "" {
		return PluginRegistration{}, errors.New("plugin registration id is required")
	}
	if err := ws.Validate(); err != nil {
		return PluginRegistration{}, fmt.Errorf("invalid workspace_id: %w", err)
	}
	if err := ValidateManifest(manifest); err != nil {
		return PluginRegistration{}, err
	}
	if healthStatus == "" {
		healthStatus = HealthUnknown
	}
	if !healthStatus.Valid() {
		return PluginRegistration{}, fmt.Errorf("invalid health_status %q", healthStatus)
	}
	now := time.Now().UTC()
	if registeredAt.IsZero() {
		registeredAt = now
	}
	if updatedAt.IsZero() {
		updatedAt = now
	}
	var healthAtCopy *time.Time
	if lastHealthAt != nil {
		t := lastHealthAt.UTC()
		healthAtCopy = &t
	}
	return PluginRegistration{
		ID:            id,
		WorkspaceID:   ws,
		PluginID:      manifest.ID,
		Name:          manifest.Name,
		Version:       manifest.Version,
		Tier:          manifest.Tier,
		Manifest:      manifest,
		Enabled:       enabled,
		HealthStatus:  healthStatus,
		LastHealthAt:  healthAtCopy,
		LastHealthMsg: lastHealthMsg,
		RegisteredAt:  registeredAt.UTC(),
		UpdatedAt:     updatedAt.UTC(),
	}, nil
}
