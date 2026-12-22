package contracts

import (
	"errors"
	"fmt"
	"regexp"
)

var capabilityNamePattern = regexp.MustCompile(`^[a-z0-9_]+\.[a-z0-9_]+$`)

var validInvariantOps = map[string]struct{}{
	"<":  {},
	"<=": {},
	">":  {},
	">=": {},
	"==": {},
	"!=": {},
}

// ValidateTnrContract enforces the STRATUS TNR contract rules from
// contracts/mcp/tnr.schema.json. Any capability with RiskLevel >= RiskWrite
// must declare a complete idempotent snapshot/rollback contract.
func ValidateTnrContract(m CapabilityManifest) error {
	if !capabilityNamePattern.MatchString(m.Capability) {
		return fmt.Errorf("capability %q must match <domain>.<action>", m.Capability)
	}
	if m.RiskLevel < RiskRead || m.RiskLevel > RiskDestructive {
		return fmt.Errorf("capability %q has invalid risk_level %d", m.Capability, m.RiskLevel)
	}

	if m.RiskLevel < RiskWrite {
		return nil
	}

	if m.TNR == nil {
		return fmt.Errorf("capability %q (risk_level=%s) requires a TNR contract", m.Capability, m.RiskLevel)
	}
	if !m.TNR.RequiresIdempotencyKey {
		return fmt.Errorf("capability %q TNR must set requires_idempotency_key=true", m.Capability)
	}
	if !m.TNR.RequiresTargetVersion {
		return fmt.Errorf("capability %q TNR must set requires_target_version=true", m.Capability)
	}
	if !capabilityNamePattern.MatchString(m.TNR.PreSnapshotTool) {
		return fmt.Errorf("capability %q TNR pre_snapshot_tool %q must match <domain>.<action>", m.Capability, m.TNR.PreSnapshotTool)
	}
	if !capabilityNamePattern.MatchString(m.TNR.RollbackTool) {
		return fmt.Errorf("capability %q TNR rollback_tool %q must match <domain>.<action>", m.Capability, m.TNR.RollbackTool)
	}
	if m.TNR.DefaultObservationWindowSec < 10 {
		return fmt.Errorf("capability %q TNR default_observation_window_sec must be >= 10", m.Capability)
	}
	if m.TNR.RollbackTimeoutSec < 5 {
		return fmt.Errorf("capability %q TNR rollback_timeout_sec must be >= 5", m.Capability)
	}
	if len(m.TNR.InvariantChecks) == 0 {
		return errors.New("TNR contract must declare at least one invariant check")
	}
	for i, chk := range m.TNR.InvariantChecks {
		if chk.Metric == "" {
			return fmt.Errorf("TNR invariant_checks[%d].metric is required", i)
		}
		if _, ok := validInvariantOps[chk.Op]; !ok {
			return fmt.Errorf("TNR invariant_checks[%d].op %q is invalid", i, chk.Op)
		}
	}
	return nil
}
