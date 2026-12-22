// Package domain holds pure entities and hard invariants for managed hosts.
package domain

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

// ErrHostNotFound is returned when a requested managed host does not exist in the workspace.
var ErrHostNotFound = errors.New("managed host not found")

// HostStatus tracks the lifecycle/reachability state of a managed host.
type HostStatus string

const (
	HostOnline         HostStatus = "online"
	HostOffline        HostStatus = "offline"
	HostDegraded       HostStatus = "degraded"
	HostDecommissioned HostStatus = "decommissioned"
)

func (s HostStatus) Valid() bool {
	switch s {
	case HostOnline, HostOffline, HostDegraded, HostDecommissioned:
		return true
	default:
		return false
	}
}

var allowedCredentialRefPrefixes = []string{"enc:", "kms:", "vault:", "spiffe:"}

var forbiddenPlaintextHints = []string{
	"-----BEGIN ",
	"password=",
	"passwd=",
	"secret=",
	"api_key=",
	"token=",
	"ssh-rsa ",
	"ssh-ed25519 ",
}

// ValidateCredentialRef guarantees domain entities only carry encrypted envelope
// references and never raw plaintext secrets.
func ValidateCredentialRef(ref string) error {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" {
		return errors.New("credential_ref is required")
	}
	lower := strings.ToLower(trimmed)
	for _, hint := range forbiddenPlaintextHints {
		if strings.Contains(lower, strings.ToLower(hint)) {
			return fmt.Errorf("credential_ref must not contain plaintext secret material (%q)", hint)
		}
	}
	for _, prefix := range allowedCredentialRefPrefixes {
		if strings.HasPrefix(lower, prefix) && len(trimmed) > len(prefix) {
			return nil
		}
	}
	return fmt.Errorf("credential_ref %q must use an encrypted reference scheme (enc:, kms:, vault:, or spiffe:)", ref)
}

// ManagedHost is the aggregate root representing a host asset scoped by (workspace_id, urn).
type ManagedHost struct {
	ID            string
	WorkspaceID   contracts.WorkspaceID
	URN           string
	Hostname      string
	Address       string
	OS            string
	Arch          string
	CredentialRef string
	Labels        map[string]string
	Status        HostStatus
	Version       int64
	UpdatedAt     time.Time
}

// NewManagedHost constructs a ManagedHost while enforcing all domain invariants.
func NewManagedHost(
	id string,
	ws contracts.WorkspaceID,
	urn string,
	hostname string,
	address string,
	osName string,
	arch string,
	credentialRef string,
	labels map[string]string,
	status HostStatus,
	version int64,
	updatedAt time.Time,
) (ManagedHost, error) {
	if id == "" {
		return ManagedHost{}, errors.New("host id is required")
	}
	if err := ws.Validate(); err != nil {
		return ManagedHost{}, fmt.Errorf("invalid host workspace_id: %w", err)
	}
	if !strings.HasPrefix(urn, "urn:") {
		return ManagedHost{}, fmt.Errorf("host urn %q must start with 'urn:'", urn)
	}
	if strings.TrimSpace(hostname) == "" {
		return ManagedHost{}, errors.New("host hostname is required")
	}
	if strings.TrimSpace(address) == "" {
		return ManagedHost{}, errors.New("host address is required")
	}
	if err := ValidateCredentialRef(credentialRef); err != nil {
		return ManagedHost{}, err
	}
	if status == "" {
		status = HostOnline
	}
	if !status.Valid() {
		return ManagedHost{}, fmt.Errorf("invalid host status %q", status)
	}
	if version <= 0 {
		version = 1
	}
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	var copiedLabels map[string]string
	if len(labels) > 0 {
		copiedLabels = make(map[string]string, len(labels))
		for k, v := range labels {
			copiedLabels[k] = v
		}
	}
	return ManagedHost{
		ID:            id,
		WorkspaceID:   ws,
		URN:           urn,
		Hostname:      hostname,
		Address:       address,
		OS:            osName,
		Arch:          arch,
		CredentialRef: credentialRef,
		Labels:        copiedLabels,
		Status:        status,
		Version:       version,
		UpdatedAt:     updatedAt.UTC(),
	}, nil
}
