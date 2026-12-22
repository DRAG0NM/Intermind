package kernel

import (
	"context"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

const (
	HeaderWorkspaceID = "X-Workspace-ID"
	HeaderActorID     = "X-Actor-ID"
	HeaderActorRoles  = "X-Actor-Roles"
	HeaderBiscuit     = "X-Biscuit-Token"
	HeaderTraceID     = "X-Trace-ID"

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

// WorkspaceActorMiddleware is a pure HTTP transport adapter that extracts
// tenant workspace and actor metadata into the request context.
func WorkspaceActorMiddleware(requireWorkspace bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		ws := contracts.WorkspaceID(strings.TrimSpace(c.GetHeader(HeaderWorkspaceID)))
		if ws != "" {
			if err := ws.Validate(); err != nil {
				c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{
					"error_code": "INVALID_WORKSPACE_ID",
					"message":    err.Error(),
				})
				return
			}
		} else if requireWorkspace {
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{
				"error_code": "WORKSPACE_ID_REQUIRED",
				"message":    "missing X-Workspace-ID header",
			})
			return
		}

		var roles []string
		if rawRoles := strings.TrimSpace(c.GetHeader(HeaderActorRoles)); rawRoles != "" {
			for _, role := range strings.Split(rawRoles, ",") {
				if trimmed := strings.TrimSpace(role); trimmed != "" {
					roles = append(roles, trimmed)
				}
			}
		}

		actor := contracts.ActorContext{
			ActorID:     strings.TrimSpace(c.GetHeader(HeaderActorID)),
			WorkspaceID: ws,
			Roles:       roles,
			TraceID:     strings.TrimSpace(c.GetHeader(HeaderTraceID)),
			BiscuitB64:  strings.TrimSpace(c.GetHeader(HeaderBiscuit)),
		}
		c.Set(ginActorContextKey, actor)
		c.Request = c.Request.WithContext(WithActor(c.Request.Context(), actor))
		c.Next()
	}
}
