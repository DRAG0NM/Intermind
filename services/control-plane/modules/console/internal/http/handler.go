// Package http provides Gin HTTP handlers for the guarded diagnostic console module.
package http

import (
	"errors"
	"net/http"
	"time"

	"github.com/bytedance/sonic"
	"github.com/gin-gonic/gin"
	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/console/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/console/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

type sessionDTO struct {
	ID              string                   `json:"id"`
	WorkspaceID     string                   `json:"workspace_id"`
	TargetURN       string                   `json:"target_urn"`
	ActorID         string                   `json:"actor_id"`
	Kind            string                   `json:"kind"`
	Status          string                   `json:"status"`
	ReadOnly        bool                     `json:"read_only"`
	Entries         []domain.TranscriptEntry `json:"entries"`
	TranscriptHash  string                   `json:"transcript_hash"`
	BlockedAttempts int                      `json:"blocked_attempts"`
	CreatedAt       string                   `json:"created_at"`
	ClosedAt        string                   `json:"closed_at,omitempty"`
}

type Handler struct {
	svc *app.Service
}

func NewHandler(svc *app.Service) *Handler { return &Handler{svc: svc} }

func (h *Handler) CreateSession(c *gin.Context) {
	actor := actorFromGin(c)
	if actor.WorkspaceID == "" || actor.ActorID == "" {
		writeJSON(c, http.StatusUnauthorized, gin.H{"error_code": "UNAUTHORIZED", "message": "authenticated actor context required"})
		return
	}
	var req struct {
		TargetURN string `json:"target_urn"`
		Kind      string `json:"kind"`
	}
	if err := sonic.ConfigDefault.NewDecoder(c.Request.Body).Decode(&req); err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "INVALID_BODY", "message": err.Error()})
		return
	}
	// Never allow request body actor_id to override the verified auth context actor.
	sess, err := h.svc.CreateSession(c.Request.Context(), app.CreateSessionInput{
		WorkspaceID: actor.WorkspaceID,
		TargetURN:   req.TargetURN,
		ActorID:     actor.ActorID,
		Kind:        domain.SessionKind(req.Kind),
	})
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "CONSOLE_CREATE_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusCreated, toDTO(sess))
}

func (h *Handler) ListSessions(c *gin.Context) {
	items, err := h.svc.ListSessions(c.Request.Context(), actorFromGin(c).WorkspaceID)
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "CONSOLE_LIST_FAILED", "message": err.Error()})
		return
	}
	out := make([]sessionDTO, 0, len(items))
	for _, s := range items {
		out = append(out, toDTO(s))
	}
	writeJSON(c, http.StatusOK, gin.H{"sessions": out, "count": len(out)})
}

func (h *Handler) GetSession(c *gin.Context) {
	sess, err := h.svc.GetSession(c.Request.Context(), actorFromGin(c).WorkspaceID, c.Param("id"))
	if errors.Is(err, app.ErrSessionNotFound) {
		writeJSON(c, http.StatusNotFound, gin.H{"error_code": "CONSOLE_NOT_FOUND", "message": err.Error()})
		return
	}
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "CONSOLE_GET_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, toDTO(sess))
}

func (h *Handler) ExecuteCommand(c *gin.Context) {
	var req struct {
		Command string `json:"command"`
	}
	if err := sonic.ConfigDefault.NewDecoder(c.Request.Body).Decode(&req); err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "INVALID_BODY", "message": err.Error()})
		return
	}
	res, err := h.svc.ExecuteCommand(c.Request.Context(), actorFromGin(c).WorkspaceID, c.Param("id"), req.Command)
	if errors.Is(err, app.ErrCommandTooLarge) {
		writeJSON(c, http.StatusRequestEntityTooLarge, gin.H{"error_code": "CONSOLE_COMMAND_TOO_LARGE", "message": err.Error()})
		return
	}
	if errors.Is(err, app.ErrTranscriptLimitExceeded) {
		writeJSON(c, http.StatusUnprocessableEntity, gin.H{"error_code": "CONSOLE_TRANSCRIPT_LIMIT_EXCEEDED", "message": err.Error()})
		return
	}
	if errors.Is(err, app.ErrSessionNotFound) {
		writeJSON(c, http.StatusNotFound, gin.H{"error_code": "CONSOLE_NOT_FOUND", "message": err.Error()})
		return
	}
	if errors.Is(err, app.ErrSessionClosed) {
		writeJSON(c, http.StatusConflict, gin.H{"error_code": "CONSOLE_SESSION_CLOSED", "message": err.Error()})
		return
	}
	if errors.Is(err, app.ErrCommandBlocked) {
		writeJSON(c, http.StatusForbidden, gin.H{
			"error_code":      "CONSOLE_COMMAND_BLOCKED",
			"message":         err.Error(),
			"decision":        res.Decision,
			"transcript_hash": res.TranscriptHash,
		})
		return
	}
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "CONSOLE_EXEC_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, res)
}

func (h *Handler) CloseSession(c *gin.Context) {
	sess, err := h.svc.CloseSession(c.Request.Context(), actorFromGin(c).WorkspaceID, c.Param("id"))
	if errors.Is(err, app.ErrSessionNotFound) {
		writeJSON(c, http.StatusNotFound, gin.H{"error_code": "CONSOLE_NOT_FOUND", "message": err.Error()})
		return
	}
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "CONSOLE_CLOSE_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, toDTO(sess))
}

func (h *Handler) VerifyIntegrity(c *gin.Context) {
	res, err := h.svc.VerifySessionIntegrity(c.Request.Context(), actorFromGin(c).WorkspaceID, c.Param("id"))
	if errors.Is(err, app.ErrSessionNotFound) {
		writeJSON(c, http.StatusNotFound, gin.H{"error_code": "CONSOLE_NOT_FOUND", "message": err.Error()})
		return
	}
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "CONSOLE_VERIFY_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, res)
}

func actorFromGin(c *gin.Context) contracts.ActorContext {
	if actor, ok := kernel.ActorFromGin(c); ok {
		return actor
	}
	return contracts.ActorContext{}
}

func toDTO(s domain.ConsoleSession) sessionDTO {
	closedAt := ""
	if s.ClosedAt != nil {
		closedAt = s.ClosedAt.Format(time.RFC3339Nano)
	}
	return sessionDTO{
		ID:              s.ID,
		WorkspaceID:     s.WorkspaceID.String(),
		TargetURN:       s.TargetURN,
		ActorID:         s.ActorID,
		Kind:            string(s.Kind),
		Status:          string(s.Status),
		ReadOnly:        s.ReadOnly,
		Entries:         s.Entries,
		TranscriptHash:  s.TranscriptHash,
		BlockedAttempts: s.BlockedAttempts,
		CreatedAt:       s.CreatedAt.Format(time.RFC3339Nano),
		ClosedAt:        closedAt,
	}
}

func writeJSON(c *gin.Context, status int, payload any) {
	raw, err := sonic.Marshal(payload)
	if err != nil {
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	c.Data(status, "application/json; charset=utf-8", raw)
}
