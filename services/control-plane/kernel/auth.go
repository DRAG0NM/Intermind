package kernel

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/gin-gonic/gin"
)

const (
	// AuthSecretEnvVar holds the HMAC-SHA256 signing secret for control-plane bearer tokens.
	AuthSecretEnvVar = "CONTROL_PLANE_AUTH_SECRET"
	// IntermindAuthSecretEnvVar is the canonical alias for the control-plane auth signing secret.
	IntermindAuthSecretEnvVar = "INTERMIND_AUTH_SECRET"
	// IntermindEnvVar specifies the runtime environment (e.g. development, production).
	IntermindEnvVar = "INTERMIND_ENV"
	// DevEphemeralSecretEnvVar allows generating a random ephemeral secret when AuthSecretEnvVar is unset.
	DevEphemeralSecretEnvVar = "INTERMIND_DEV_EPHEMERAL_SECRET"
)

var (
	// ErrAuthSecretRequired is returned when no auth secret is configured and dev ephemeral mode is disabled.
	ErrAuthSecretRequired = errors.New("CONTROL_PLANE_AUTH_SECRET is required unless INTERMIND_DEV_EPHEMERAL_SECRET=true")
	// ErrMissingAuthToken is returned when Authorization: Bearer <token> is absent.
	ErrMissingAuthToken = errors.New("missing Authorization bearer token")
	// ErrInvalidAuthToken is returned when a bearer token fails format, signature, or claims validation.
	ErrInvalidAuthToken = errors.New("invalid bearer token")
	// ErrExpiredAuthToken is returned when a bearer token's exp timestamp has elapsed.
	ErrExpiredAuthToken = errors.New("bearer token expired")
)

// SignedTokenClaims encodes the authenticated principal carried by HMAC-SHA256 bearer tokens.
type SignedTokenClaims struct {
	WorkspaceID contracts.WorkspaceID `json:"workspace_id"`
	ActorID     string                `json:"actor_id"`
	Roles       []string              `json:"roles"`
	Exp         int64                 `json:"exp"`
}

// ResolveAuthSecretFromEnv returns the control-plane HMAC signing key or fails closed.
func ResolveAuthSecretFromEnv(getenv func(string) string) (secret []byte, ephemeral bool, err error) {
	if raw := strings.TrimSpace(getenv(AuthSecretEnvVar)); raw != "" {
		return []byte(raw), false, nil
	}
	if raw := strings.TrimSpace(getenv(IntermindAuthSecretEnvVar)); raw != "" {
		return []byte(raw), false, nil
	}
	if strings.EqualFold(strings.TrimSpace(getenv(IntermindEnvVar)), "production") {
		return nil, false, ErrAuthSecretRequired
	}
	if strings.EqualFold(strings.TrimSpace(getenv(DevEphemeralSecretEnvVar)), "true") {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return nil, false, fmt.Errorf("generate ephemeral auth secret: %w", err)
		}
		return buf, true, nil
	}
	return nil, false, ErrAuthSecretRequired
}

// MintSignedToken serializes claims and signs them with HMAC-SHA256.
// Format: base64url(json_claims).base64url(hmac_sha256(encoded_claims)).
func MintSignedToken(secret []byte, claims SignedTokenClaims) (string, error) {
	if len(secret) == 0 {
		return "", ErrAuthSecretRequired
	}
	if err := claims.WorkspaceID.Validate(); err != nil {
		return "", fmt.Errorf("invalid token workspace_id: %w", err)
	}
	if strings.TrimSpace(claims.ActorID) == "" {
		return "", errors.New("token actor_id is required")
	}
	if claims.Exp <= 0 {
		return "", errors.New("token exp must be a positive unix timestamp")
	}
	normalized := SignedTokenClaims{
		WorkspaceID: claims.WorkspaceID,
		ActorID:     strings.TrimSpace(claims.ActorID),
		Roles:       normalizeRoles(claims.Roles),
		Exp:         claims.Exp,
	}
	raw, err := json.Marshal(normalized)
	if err != nil {
		return "", fmt.Errorf("marshal token claims: %w", err)
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(payload))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return payload + "." + sig, nil
}

// VerifySignedToken validates an HMAC-SHA256 bearer token and returns its claims.
func VerifySignedToken(secret []byte, token string, now time.Time) (SignedTokenClaims, error) {
	if len(secret) == 0 {
		return SignedTokenClaims{}, ErrAuthSecretRequired
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return SignedTokenClaims{}, ErrMissingAuthToken
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return SignedTokenClaims{}, ErrInvalidAuthToken
	}
	providedSig, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return SignedTokenClaims{}, ErrInvalidAuthToken
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(parts[0]))
	expectedSig := mac.Sum(nil)
	if !hmac.Equal(providedSig, expectedSig) {
		return SignedTokenClaims{}, ErrInvalidAuthToken
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil {
		return SignedTokenClaims{}, ErrInvalidAuthToken
	}
	var claims SignedTokenClaims
	if err := json.Unmarshal(raw, &claims); err != nil {
		return SignedTokenClaims{}, ErrInvalidAuthToken
	}
	if err := claims.WorkspaceID.Validate(); err != nil {
		return SignedTokenClaims{}, ErrInvalidAuthToken
	}
	claims.ActorID = strings.TrimSpace(claims.ActorID)
	if claims.ActorID == "" || claims.Exp <= 0 {
		return SignedTokenClaims{}, ErrInvalidAuthToken
	}
	claims.Roles = normalizeRoles(claims.Roles)
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if now.Unix() >= claims.Exp {
		return SignedTokenClaims{}, ErrExpiredAuthToken
	}
	return claims, nil
}

func normalizeRoles(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, role := range in {
		r := strings.ToLower(strings.TrimSpace(role))
		if r == "" {
			continue
		}
		if _, dup := seen[r]; dup {
			continue
		}
		seen[r] = struct{}{}
		out = append(out, r)
	}
	return out
}

// RoleWorkspaceAuthorizer enforces workspace matching and role-based access
// controls for MCP capability invocations.
type RoleWorkspaceAuthorizer struct{}

// NewRoleWorkspaceAuthorizer constructs a RoleWorkspaceAuthorizer.
func NewRoleWorkspaceAuthorizer() *RoleWorkspaceAuthorizer {
	return &RoleWorkspaceAuthorizer{}
}

// Authorize verifies the caller's workspace binding and role against the capability risk level.
func (*RoleWorkspaceAuthorizer) Authorize(
	_ context.Context,
	actor contracts.ActorContext,
	manifest contracts.CapabilityManifest,
	req InvokeRequest,
) error {
	if err := actor.WorkspaceID.Validate(); err != nil {
		return fmt.Errorf("missing or invalid authenticated workspace_id: %w", err)
	}
	if strings.TrimSpace(actor.ActorID) == "" {
		return errors.New("missing authenticated actor_id")
	}
	if req.WorkspaceID != "" && req.WorkspaceID != actor.WorkspaceID {
		return fmt.Errorf("cross-workspace invocation from %q to %q denied", actor.WorkspaceID, req.WorkspaceID)
	}
	if !roleAllowsRisk(actor.Roles, manifest.RiskLevel) {
		return fmt.Errorf("actor %q lacks role for capability %q (risk_level=%s)", actor.ActorID, manifest.Capability, manifest.RiskLevel)
	}
	return nil
}

func roleAllowsRisk(roles []string, risk contracts.RiskLevel) bool {
	for _, raw := range roles {
		r := strings.ToLower(strings.TrimSpace(raw))
		switch risk {
		case contracts.RiskRead, contracts.RiskSimulate:
			if r == "viewer" || r == "auditor" || r == "operator" || r == "admin" {
				return true
			}
		case contracts.RiskWrite:
			if r == "operator" || r == "admin" {
				return true
			}
		case contracts.RiskDestructive:
			if r == "admin" {
				return true
			}
		}
	}
	return false
}

// MaxBodyBytesMiddleware caps incoming HTTP request body size globally.
func MaxBodyBytesMiddleware(maxBytes int64) gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.Body != nil && maxBytes > 0 {
			c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBytes)
		}
		c.Next()
	}
}
