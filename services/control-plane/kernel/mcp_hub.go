package kernel

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

// MaxCapabilityArgumentsBytes caps the serialized arguments_json payload accepted by Invoke.
const MaxCapabilityArgumentsBytes = 256 * 1024

// ErrCapabilityNotFound is returned when invoking an unregistered capability.
var ErrCapabilityNotFound = errors.New("capability not found")

// ErrUnauthorized is returned when the Biscuit authorization hook rejects a call.
var ErrUnauthorized = errors.New("capability invocation unauthorized")

// InvokeRequest mirrors intermind.v1.InvokeCapabilityRequest.
type InvokeRequest struct {
	WorkspaceID    contracts.WorkspaceID `json:"workspace_id"`
	Capability     string                `json:"capability"`
	ArgumentsJSON  string                `json:"arguments_json"`
	IdempotencyKey string                `json:"idempotency_key,omitempty"`
	TargetVersion  string                `json:"target_version,omitempty"`
	DryRun         bool                  `json:"dry_run,omitempty"`
	TraceID        string                `json:"trace_id,omitempty"`
}

// InvokeResponse mirrors intermind.v1.InvokeCapabilityResponse.
type InvokeResponse struct {
	Status       string `json:"status"` // "ok" | "dry_run_ok" | "denied" | "failed"
	ResultJSON   string `json:"result_json,omitempty"`
	SnapshotID   string `json:"snapshot_id,omitempty"`
	Tainted      bool   `json:"tainted"`
	ErrorCode    string `json:"error_code,omitempty"`
	ErrorMessage string `json:"error_message,omitempty"`
}

// CapabilityHandler executes a registered MCP capability.
type CapabilityHandler func(ctx context.Context, actor contracts.ActorContext, req InvokeRequest) (InvokeResponse, error)

// BiscuitAuthorizer is the optional hook verifying attenuated Biscuit tokens
// prior to executing a capability.
type BiscuitAuthorizer interface {
	Authorize(ctx context.Context, actor contracts.ActorContext, manifest contracts.CapabilityManifest, req InvokeRequest) error
}

type registeredCapability struct {
	manifest contracts.CapabilityManifest
	handler  CapabilityHandler
}

// CapabilityRegistry is the thread-safe MCP hub storing declarative capability
// manifests, enforcing STRATUS TNR contracts, and gating invocation via Biscuit.
type CapabilityRegistry struct {
	mu      sync.RWMutex
	entries map[string]registeredCapability
	auth    BiscuitAuthorizer
}

// NewCapabilityRegistry creates a CapabilityRegistry with an optional Biscuit authorizer.
func NewCapabilityRegistry(auth BiscuitAuthorizer) *CapabilityRegistry {
	return &CapabilityRegistry{
		entries: make(map[string]registeredCapability),
		auth:    auth,
	}
}

// Register validates the capability manifest (including strict TNR checks for
// RiskLevel >= RiskWrite) and registers its handler.
func (r *CapabilityRegistry) Register(manifest contracts.CapabilityManifest, handler CapabilityHandler) error {
	if handler == nil {
		return fmt.Errorf("capability %q handler must not be nil", manifest.Capability)
	}
	if err := contracts.ValidateTnrContract(manifest); err != nil {
		return err
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.entries[manifest.Capability]; exists {
		return fmt.Errorf("capability %q is already registered", manifest.Capability)
	}
	r.entries[manifest.Capability] = registeredCapability{
		manifest: cloneManifest(manifest),
		handler:  handler,
	}
	return nil
}

// Discover returns all registered capability manifests sorted by capability name.
func (r *CapabilityRegistry) Discover() []contracts.CapabilityManifest {
	r.mu.RLock()
	defer r.mu.RUnlock()

	out := make([]contracts.CapabilityManifest, 0, len(r.entries))
	for _, entry := range r.entries {
		out = append(out, cloneManifest(entry.manifest))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Capability < out[j].Capability
	})
	return out
}

// Get looks up a capability manifest by name.
func (r *CapabilityRegistry) Get(capability string) (contracts.CapabilityManifest, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	entry, ok := r.entries[capability]
	if !ok {
		return contracts.CapabilityManifest{}, false
	}
	return cloneManifest(entry.manifest), true
}

// Invoke enforces TNR runtime preconditions and runs the Biscuit authorizer
// hook before dispatching to the capability handler.
func (r *CapabilityRegistry) Invoke(ctx context.Context, actor contracts.ActorContext, req InvokeRequest) (InvokeResponse, error) {
	if err := req.WorkspaceID.Validate(); err != nil {
		return InvokeResponse{
			Status:       "denied",
			ErrorCode:    "INVALID_WORKSPACE_ID",
			ErrorMessage: err.Error(),
		}, err
	}
	if len(req.ArgumentsJSON) > MaxCapabilityArgumentsBytes {
		return InvokeResponse{
			Status:       "denied",
			ErrorCode:    "ARGUMENTS_TOO_LARGE",
			ErrorMessage: fmt.Sprintf("arguments_json exceeds maximum size of %d bytes", MaxCapabilityArgumentsBytes),
		}, errors.New("arguments_json exceeds maximum size")
	}

	r.mu.RLock()
	entry, ok := r.entries[req.Capability]
	auth := r.auth
	r.mu.RUnlock()

	if !ok {
		return InvokeResponse{
			Status:       "failed",
			ErrorCode:    "CAPABILITY_NOT_FOUND",
			ErrorMessage: fmt.Sprintf("capability %q not found", req.Capability),
		}, ErrCapabilityNotFound
	}

	if entry.manifest.RiskLevel >= contracts.RiskWrite && entry.manifest.TNR != nil {
		if entry.manifest.TNR.RequiresIdempotencyKey && strings.TrimSpace(req.IdempotencyKey) == "" {
			return InvokeResponse{
				Status:       "denied",
				ErrorCode:    "TNR_IDEMPOTENCY_KEY_REQUIRED",
				ErrorMessage: "idempotency_key is required for write/destructive capabilities",
			}, errors.New("idempotency_key is required by TNR contract")
		}
		if entry.manifest.TNR.RequiresTargetVersion && strings.TrimSpace(req.TargetVersion) == "" {
			return InvokeResponse{
				Status:       "denied",
				ErrorCode:    "TNR_TARGET_VERSION_REQUIRED",
				ErrorMessage: "target_version is required for write/destructive capabilities",
			}, errors.New("target_version is required by TNR contract")
		}
	}

	if auth != nil {
		if err := auth.Authorize(ctx, actor, cloneManifest(entry.manifest), req); err != nil {
			return InvokeResponse{
				Status:       "denied",
				ErrorCode:    "BISCUIT_UNAUTHORIZED",
				ErrorMessage: err.Error(),
			}, fmt.Errorf("%w: %v", ErrUnauthorized, err)
		}
	}

	return entry.handler(ctx, actor, req)
}

func cloneManifest(m contracts.CapabilityManifest) contracts.CapabilityManifest {
	cp := m
	if m.TNR != nil {
		tnr := *m.TNR
		if m.TNR.InvariantChecks != nil {
			tnr.InvariantChecks = make([]contracts.InvariantCheck, len(m.TNR.InvariantChecks))
			copy(tnr.InvariantChecks, m.TNR.InvariantChecks)
		}
		cp.TNR = &tnr
	}
	return cp
}
