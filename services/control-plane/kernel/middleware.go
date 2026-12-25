package kernel

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/gin-gonic/gin"
)

const (
	HeaderAuthorization = "Authorization"
	HeaderRequestID     = "X-Request-ID"
	HeaderTraceID       = "X-Trace-ID"

	maxRequestIDLen = 128

	ginActorContextKey     = "intermind.actor_context"
	ginRequestIDContextKey = "intermind.request_id"
)

type actorContextKey struct{}
type workspaceIDContextKey struct{}
type requestIDContextKey struct{}

// WithRequestID attaches a validated request ID to a standard context.Context.
func WithRequestID(ctx context.Context, requestID string) context.Context {
	return context.WithValue(ctx, requestIDContextKey{}, requestID)
}

// RequestIDFromContext extracts the request ID stored by RequestIDMiddleware.
func RequestIDFromContext(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	id, ok := ctx.Value(requestIDContextKey{}).(string)
	if !ok || id == "" {
		return "", false
	}
	return id, true
}

// RequestIDFromGin extracts the request ID stored by RequestIDMiddleware from a Gin context.
func RequestIDFromGin(c *gin.Context) (string, bool) {
	val, ok := c.Get(ginRequestIDContextKey)
	if !ok {
		return "", false
	}
	id, ok := val.(string)
	if !ok || id == "" {
		return "", false
	}
	return id, true
}

func isValidRequestID(s string) bool {
	if len(s) < 1 || len(s) > maxRequestIDLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		isAlpha := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
		isDigit := ch >= '0' && ch <= '9'
		if !isAlpha && !isDigit && ch != '.' && ch != '_' && ch != '-' {
			return false
		}
	}
	return true
}

func generateRequestID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// RequestIDMiddleware propagates a safe incoming X-Request-ID header (1..=128 ASCII chars
// matching [A-Za-z0-9._-]) or mints a fresh random hex ID when absent or invalid (e.g. CRLF,
// whitespace, or log-injection characters). The ID is echoed on the response header and
// stored in both the Gin context and the request context.
func RequestIDMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		reqID := c.GetHeader(HeaderRequestID)
		if !isValidRequestID(reqID) {
			reqID = generateRequestID()
		}
		c.Header(HeaderRequestID, reqID)
		c.Set(ginRequestIDContextKey, reqID)
		c.Request = c.Request.WithContext(WithRequestID(c.Request.Context(), reqID))
		c.Next()
	}
}

// MaxBodyBytesMiddleware caps incoming HTTP request body size globally.
// Requests whose Content-Length exceeds limit are immediately rejected with
// HTTP 413 Request Entity Too Large JSON; streaming/chunked bodies are wrapped
// with http.MaxBytesReader.
func MaxBodyBytesMiddleware(limit int64) gin.HandlerFunc {
	return func(c *gin.Context) {
		if limit > 0 {
			if c.Request.ContentLength > limit {
				c.AbortWithStatusJSON(http.StatusRequestEntityTooLarge, gin.H{
					"error_code": "PAYLOAD_TOO_LARGE",
					"message":    "request body exceeds maximum allowed size",
				})
				return
			}
			if c.Request.Body != nil {
				c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, limit)
			}
		}
		c.Next()
	}
}

// WithActor attaches an ActorContext to a standard context.Context.
func WithActor(ctx context.Context, actor contracts.ActorContext) context.Context {
	return context.WithValue(ctx, actorContextKey{}, actor)
}

// ActorFromContext extracts the ActorContext from a standard context.Context.
func ActorFromContext(ctx context.Context) (contracts.ActorContext, bool) {
	if ctx == nil {
		return contracts.ActorContext{}, false
	}
	actor, ok := ctx.Value(actorContextKey{}).(contracts.ActorContext)
	return actor, ok
}

// WithWorkspaceID attaches an explicit WorkspaceID to a standard context.Context.
func WithWorkspaceID(ctx context.Context, workspaceID contracts.WorkspaceID) context.Context {
	return context.WithValue(ctx, workspaceIDContextKey{}, workspaceID)
}

// WorkspaceIDFromContext extracts the WorkspaceID from ctx, checking an explicit
// WithWorkspaceID binding first and falling back to ActorFromContext.
func WorkspaceIDFromContext(ctx context.Context) (contracts.WorkspaceID, bool) {
	if ctx == nil {
		return "", false
	}
	if ws, ok := ctx.Value(workspaceIDContextKey{}).(contracts.WorkspaceID); ok && ws != "" {
		return ws, true
	}
	if actor, ok := ActorFromContext(ctx); ok && actor.WorkspaceID != "" {
		return actor.WorkspaceID, true
	}
	return "", false
}

// ActorFromGin extracts the ActorContext stored by WorkspaceActorMiddleware.
func ActorFromGin(c *gin.Context) (contracts.ActorContext, bool) {
	val, ok := c.Get(ginActorContextKey)
	if !ok {
		return contracts.ActorContext{}, false
	}
	actor, ok := val.(contracts.ActorContext)
	return actor, ok
}

// WorkspaceIDFromGin extracts the authenticated WorkspaceID stored by WorkspaceActorMiddleware.
func WorkspaceIDFromGin(c *gin.Context) (contracts.WorkspaceID, bool) {
	actor, ok := ActorFromGin(c)
	if !ok || actor.WorkspaceID == "" {
		return "", false
	}
	return actor.WorkspaceID, true
}

// WorkspaceActorMiddleware authenticates requests exclusively via an HMAC-SHA256
// signed Authorization: Bearer <token> header. Raw identity headers
// (X-Workspace-ID, X-Actor-ID, X-Actor-Roles, X-Biscuit-Token) are never trusted.
func WorkspaceActorMiddleware(secret []byte, requireWorkspace bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		token, err := extractBearerToken(c.GetHeader(HeaderAuthorization))
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error_code": "UNAUTHORIZED",
				"message":    err.Error(),
			})
			return
		}
		claims, err := VerifySignedToken(secret, token, time.Now().UTC())
		if err != nil {
			code := "INVALID_TOKEN"
			if errors.Is(err, ErrExpiredAuthToken) {
				code = "TOKEN_EXPIRED"
			}
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error_code": code,
				"message":    err.Error(),
			})
			return
		}
		if requireWorkspace && claims.WorkspaceID == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error_code": "WORKSPACE_ID_REQUIRED",
				"message":    "bearer token missing workspace_id",
			})
			return
		}

		actor := contracts.ActorContext{
			ActorID:     claims.ActorID,
			WorkspaceID: claims.WorkspaceID,
			Roles:       claims.Roles,
			TraceID:     strings.TrimSpace(c.GetHeader(HeaderTraceID)),
		}
		c.Set(ginActorContextKey, actor)
		c.Request = c.Request.WithContext(WithActor(c.Request.Context(), actor))
		c.Next()
	}
}

// RequireRoles enforces that the authenticated actor holds at least one of the
// specified roles, aborting with HTTP 403 JSON when unauthorized.
func RequireRoles(roles ...string) gin.HandlerFunc {
	allowed := make(map[string]struct{}, len(roles))
	for _, r := range roles {
		norm := strings.ToLower(strings.TrimSpace(r))
		if norm != "" {
			allowed[norm] = struct{}{}
		}
	}
	return func(c *gin.Context) {
		actor, ok := ActorFromGin(c)
		if !ok {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error_code": "UNAUTHORIZED",
				"message":    "authenticated actor context is required",
			})
			return
		}
		if !actorHasAnyRole(actor.Roles, allowed) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error_code": "FORBIDDEN",
				"message":    "actor lacks required role for this operation",
			})
			return
		}
		c.Next()
	}
}

// HTTPRBACMiddleware enforces method- and route-aware REST RBAC across all control-plane endpoints:
//   - GET / HEAD / OPTIONS: viewer, auditor, operator, admin
//   - High-privilege write mutations (failover, lease acquire, iam/workspaces write, pki write): admin
//   - All other write methods (POST, PUT, PATCH, DELETE): operator, admin
func HTTPRBACMiddleware() gin.HandlerFunc {
	readRoles := map[string]struct{}{
		"viewer":   {},
		"auditor":  {},
		"operator": {},
		"admin":    {},
	}
	writeRoles := map[string]struct{}{
		"operator": {},
		"admin":    {},
	}
	adminRoles := map[string]struct{}{
		"admin": {},
	}
	return func(c *gin.Context) {
		actor, ok := ActorFromGin(c)
		if !ok {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error_code": "UNAUTHORIZED",
				"message":    "authenticated actor context is required",
			})
			return
		}
		method := strings.ToUpper(c.Request.Method)
		path := c.Request.URL.Path

		switch method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			if !actorHasAnyRole(actor.Roles, readRoles) {
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
					"error_code": "FORBIDDEN",
					"message":    "read access requires viewer, auditor, operator, or admin role",
				})
				return
			}
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			if isAdminMutationPath(path) {
				if !actorHasAnyRole(actor.Roles, adminRoles) {
					c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
						"error_code": "FORBIDDEN",
						"message":    "admin role is required for this high-privilege mutation",
					})
					return
				}
			} else if !actorHasAnyRole(actor.Roles, writeRoles) {
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
					"error_code": "FORBIDDEN",
					"message":    "write access requires operator or admin role",
				})
				return
			}
		default:
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error_code": "FORBIDDEN",
				"message":    "HTTP method not permitted by RBAC policy",
			})
			return
		}
		c.Next()
	}
}

func isAdminMutationPath(path string) bool {
	p := strings.TrimRight(strings.ToLower(strings.TrimSpace(path)), "/")
	if p == "/api/v1/topology/regions/failover" || p == "/api/v1/topology/regions/leases/acquire" {
		return true
	}
	if p == "/api/v1/iam" || strings.HasPrefix(p, "/api/v1/iam/") ||
		p == "/api/v1/workspaces" || strings.HasPrefix(p, "/api/v1/workspaces/") ||
		p == "/api/v1/pki" || strings.HasPrefix(p, "/api/v1/pki/") {
		return true
	}
	return false
}

func actorHasAnyRole(actorRoles []string, allowed map[string]struct{}) bool {
	for _, raw := range actorRoles {
		r := strings.ToLower(strings.TrimSpace(raw))
		if _, ok := allowed[r]; ok {
			return true
		}
	}
	return false
}

func extractBearerToken(header string) (string, error) {
	header = strings.TrimSpace(header)
	if header == "" {
		return "", ErrMissingAuthToken
	}
	parts := strings.SplitN(header, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || strings.TrimSpace(parts[1]) == "" {
		return "", ErrInvalidAuthToken
	}
	return strings.TrimSpace(parts[1]), nil
}
