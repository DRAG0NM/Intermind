package kernel

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/gin-gonic/gin"
)

const (
	HeaderAuthorization = "Authorization"
	HeaderTraceID       = "X-Trace-ID"

	ginActorContextKey = "intermind.actor_context"
)

type actorContextKey struct{}

// WithActor attaches an ActorContext to a standard context.Context.
func WithActor(ctx context.Context, actor contracts.ActorContext) context.Context {
	return context.WithValue(ctx, actorContextKey{}, actor)
}

// ActorFromContext extracts the ActorContext from a standard context.Context.
func ActorFromContext(ctx context.Context) (contracts.ActorContext, bool) {
	actor, ok := ctx.Value(actorContextKey{}).(contracts.ActorContext)
	return actor, ok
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
