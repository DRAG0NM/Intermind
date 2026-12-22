// Package contracts defines zero-dependency Published Language types and
// validation rules shared across control-plane modules.
package contracts

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var (
	workspaceIDPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
	uuidPattern        = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// WorkspaceID identifies a tenant isolation boundary across all events and SQL rows.
type WorkspaceID string

// Validate ensures the workspace identifier is non-empty and safe for subjects and headers.
func (id WorkspaceID) Validate() error {
	if id == "" {
		return errors.New("workspace_id is required")
	}
	if !workspaceIDPattern.MatchString(string(id)) {
		return fmt.Errorf("workspace_id %q contains invalid characters", id)
	}
	return nil
}

// ValidateUUID ensures the workspace identifier is a canonical UUID for PostgreSQL RLS.
func (id WorkspaceID) ValidateUUID() error {
	if !uuidPattern.MatchString(string(id)) {
		return fmt.Errorf("workspace_id %q must be a valid UUID", id)
	}
	return nil
}

// String returns the raw workspace identifier.
func (id WorkspaceID) String() string {
	return string(id)
}

// EntityURN is the canonical identifier for a workspace-scoped entity.
// Example raw URN: "urn:k8s:prod:checkout/deployment/checkout-api".
type EntityURN struct {
	WorkspaceID  WorkspaceID `json:"workspace_id"`
	Domain       string      `json:"domain"`
	Scope        string      `json:"scope"`
	ResourceType string      `json:"resource_type"`
	Name         string      `json:"name"`
	Raw          string      `json:"raw"`
}

// String returns Raw if populated, otherwise synthesizes the canonical URN form.
func (u EntityURN) String() string {
	if u.Raw != "" {
		return u.Raw
	}
	return fmt.Sprintf("urn:%s:%s/%s/%s", u.Domain, u.Scope, u.ResourceType, u.Name)
}

// RiskLevel classifies MCP capabilities and remediation operations.
// Numeric ordering matches contracts/proto/intermind/v1/common.proto.
type RiskLevel int

const (
	RiskUnspecified RiskLevel = 0
	RiskRead        RiskLevel = 1
	RiskSimulate    RiskLevel = 2
	RiskWrite       RiskLevel = 3
	RiskDestructive RiskLevel = 4
)

// String returns the lowercase canonical wire name of the risk level.
func (r RiskLevel) String() string {
	switch r {
	case RiskRead:
		return "read"
	case RiskSimulate:
		return "simulate"
	case RiskWrite:
		return "write"
	case RiskDestructive:
		return "destructive"
	default:
		return "unspecified"
	}
}

// ParseRiskLevel parses a case-insensitive risk level string.
func ParseRiskLevel(s string) (RiskLevel, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "read":
		return RiskRead, nil
	case "simulate":
		return RiskSimulate, nil
	case "write":
		return RiskWrite, nil
	case "destructive":
		return RiskDestructive, nil
	default:
		return RiskUnspecified, fmt.Errorf("unknown risk_level %q", s)
	}
}

// MarshalJSON encodes RiskLevel as its canonical lowercase string.
func (r RiskLevel) MarshalJSON() ([]byte, error) {
	return json.Marshal(r.String())
}

// UnmarshalJSON decodes RiskLevel from its canonical lowercase string.
func (r *RiskLevel) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	parsed, err := ParseRiskLevel(s)
	if err != nil {
		return err
	}
	*r = parsed
	return nil
}

// ActorContext captures the authenticated caller and tenant scope for a request.
type ActorContext struct {
	ActorID     string
	WorkspaceID WorkspaceID
	Roles       []string
	TraceID     string
	BiscuitB64  string
}

// InvariantCheck defines a post-remediation check evaluated during the TNR window.
type InvariantCheck struct {
	Metric    string  `json:"metric"`
	Op        string  `json:"op"` // "<" | "<=" | ">" | ">=" | "==" | "!="
	Threshold float64 `json:"threshold"`
}

// TnrContract defines the STRATUS TNR idempotent rollback contract required
// for all capabilities with RiskLevel >= RiskWrite.
type TnrContract struct {
	RequiresIdempotencyKey      bool             `json:"requires_idempotency_key"`
	RequiresTargetVersion       bool             `json:"requires_target_version"`
	SupportsDryRun              bool             `json:"supports_dry_run"`
	PreSnapshotTool             string           `json:"pre_snapshot_tool"`
	RollbackTool                string           `json:"rollback_tool"`
	DefaultObservationWindowSec uint32           `json:"default_observation_window_sec"`
	RollbackTimeoutSec          uint32           `json:"rollback_timeout_sec"`
	InvariantChecks             []InvariantCheck `json:"invariant_checks"`
}

// CapabilityManifest declaratively describes an MCP capability.
type CapabilityManifest struct {
	Capability       string       `json:"capability"`
	Description      string       `json:"description,omitempty"`
	Version          string       `json:"version,omitempty"`
	RiskLevel        RiskLevel    `json:"risk_level"`
	RequiresHITL     bool         `json:"requires_hitl"`
	InputSchemaJSON  string       `json:"input_schema_json,omitempty"`
	OutputSchemaJSON string       `json:"output_schema_json,omitempty"`
	TNR              *TnrContract `json:"tnr,omitempty"`
}
