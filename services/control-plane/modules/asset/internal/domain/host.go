// Package domain holds pure entities and hard invariants for managed hosts.
package domain

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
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

var allowedCredentialRefSchemes = map[string]struct{}{
	"vault":  {},
	"kms":    {},
	"spiffe": {},
}

var embeddedUserPassPattern = regexp.MustCompile(`[^\s/:]+:[^\s/@]+@`)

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

// ValidateCredentialRef guarantees domain entities only carry strict URI secret
// handles (vault://..., kms://..., spiffe://...) with no embedded user:pass@ or whitespace.
func ValidateCredentialRef(ref string) error {
	if ref == "" {
		return errors.New("credential_ref is required")
	}
	for _, r := range ref {
		if unicode.IsSpace(r) {
			return errors.New("credential_ref must not contain whitespace")
		}
	}
	lower := strings.ToLower(ref)
	for _, hint := range forbiddenPlaintextHints {
		if strings.Contains(lower, strings.ToLower(hint)) {
			return fmt.Errorf("credential_ref must not contain plaintext secret material (%q)", hint)
		}
	}
	if embeddedUserPassPattern.MatchString(ref) {
		return errors.New("credential_ref must not contain embedded user:pass@ credentials")
	}
	u, err := url.Parse(ref)
	if err != nil {
		return fmt.Errorf("credential_ref %q is not a valid URI handle: %w", ref, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if _, ok := allowedCredentialRefSchemes[scheme]; !ok {
		return fmt.Errorf("credential_ref %q must use a strict URI handle scheme (vault://, kms://, or spiffe://)", ref)
	}
	if !strings.HasPrefix(lower, scheme+"://") {
		return fmt.Errorf("credential_ref %q must use '://' authority syntax", ref)
	}
	if u.User != nil {
		return errors.New("credential_ref must not contain embedded userinfo credentials")
	}
	if u.Host == "" || strings.Trim(u.Path, "/") == "" {
		return fmt.Errorf("credential_ref %q must include both host and non-empty path", ref)
	}
	return nil
}

const (
	// DefaultClusterID is assigned when a managed host omits cluster_id.
	DefaultClusterID = "default"
	// DefaultRegion is assigned when a managed host omits region.
	DefaultRegion = "us-east-1"
)

// NormalizeCluster fills default cluster_id and region values when omitted.
func NormalizeCluster(clusterID, region string) (string, string) {
	cid := strings.TrimSpace(clusterID)
	if cid == "" {
		cid = DefaultClusterID
	}
	reg := strings.TrimSpace(region)
	if reg == "" {
		reg = DefaultRegion
	}
	return cid, reg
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
	ClusterID     string
	Region        string
	Status        HostStatus
	Version       int64
	UpdatedAt     time.Time
}

// WithCluster sets the host's cluster_id and region, applying defaults when omitted.
func (h ManagedHost) WithCluster(clusterID, region string) ManagedHost {
	h.ClusterID, h.Region = NormalizeCluster(clusterID, region)
	return h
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
		ClusterID:     DefaultClusterID,
		Region:        DefaultRegion,
		Status:        status,
		Version:       version,
		UpdatedAt:     updatedAt.UTC(),
	}, nil
}
