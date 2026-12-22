package console

import (
	"context"
	"encoding/json"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/console/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/console/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

const (
	ListSessionsCapability = "console.list_sessions"
	EvalGuardCapability    = "console.eval_guard"
	ExecReadOnlyCapability = "console.exec_readonly"
)

func RegisterCapabilities(registry *kernel.CapabilityRegistry, svc *app.Service) error {
	if err := registry.Register(contracts.CapabilityManifest{
		Capability:       ListSessionsCapability,
		Description:      "Lists guarded read-only diagnostic console sessions in the workspace.",
		Version:          "v1",
		RiskLevel:        contracts.RiskRead,
		RequiresHITL:     false,
		InputSchemaJSON:  `{"type":"object","properties":{},"additionalProperties":false}`,
		OutputSchemaJSON: `{"type":"object","properties":{"count":{"type":"integer"},"sessions":{"type":"array"}}}`,
	}, func(ctx context.Context, actor contracts.ActorContext, req kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		items, err := svc.ListSessions(ctx, actorOrReqWS(actor, req))
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "CONSOLE_LIST_FAILED", ErrorMessage: err.Error()}, err
		}
		raw, err := json.Marshal(map[string]any{"count": len(items), "sessions": items})
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "SERIALIZATION_FAILED", ErrorMessage: err.Error()}, err
		}
		return kernel.InvokeResponse{Status: "ok", ResultJSON: string(raw)}, nil
	}); err != nil {
		return err
	}

	if err := registry.Register(contracts.CapabilityManifest{
		Capability:       EvalGuardCapability,
		Description:      "Evaluates a shell command or SQL statement against the read-only AST guard.",
		Version:          "v1",
		RiskLevel:        contracts.RiskRead,
		RequiresHITL:     false,
		InputSchemaJSON:  `{"type":"object","required":["kind","command"],"properties":{"kind":{"type":"string"},"command":{"type":"string"}}}`,
		OutputSchemaJSON: `{"type":"object","properties":{"allowed":{"type":"boolean"},"reason":{"type":"string"}}}`,
	}, func(_ context.Context, _ contracts.ActorContext, req kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		var args struct {
			Kind    string `json:"kind"`
			Command string `json:"command"`
		}
		if err := json.Unmarshal([]byte(req.ArgumentsJSON), &args); err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "INVALID_ARGUMENTS", ErrorMessage: err.Error()}, err
		}
		decision := domain.EvaluateCommand(domain.SessionKind(args.Kind), args.Command)
		raw, err := json.Marshal(decision)
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "SERIALIZATION_FAILED", ErrorMessage: err.Error()}, err
		}
		return kernel.InvokeResponse{Status: "ok", ResultJSON: string(raw)}, nil
	}); err != nil {
		return err
	}

	return registry.Register(contracts.CapabilityManifest{
		Capability:       ExecReadOnlyCapability,
		Description:      "Executes a read-only diagnostic command within an active session and updates its SHA-256 transcript hash.",
		Version:          "v1",
		RiskLevel:        contracts.RiskRead,
		RequiresHITL:     false,
		InputSchemaJSON:  `{"type":"object","required":["session_id","command"],"properties":{"session_id":{"type":"string"},"command":{"type":"string"}}}`,
		OutputSchemaJSON: `{"type":"object","properties":{"transcript_hash":{"type":"string"},"output":{"type":"string"}}}`,
	}, func(ctx context.Context, actor contracts.ActorContext, req kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		var args struct {
			SessionID string `json:"session_id"`
			Command   string `json:"command"`
		}
		if err := json.Unmarshal([]byte(req.ArgumentsJSON), &args); err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "INVALID_ARGUMENTS", ErrorMessage: err.Error()}, err
		}
		res, err := svc.ExecuteCommand(ctx, actorOrReqWS(actor, req), args.SessionID, args.Command)
		if err != nil {
			return kernel.InvokeResponse{Status: "denied", ErrorCode: "CONSOLE_COMMAND_BLOCKED", ErrorMessage: err.Error()}, err
		}
		raw, err := json.Marshal(res)
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "SERIALIZATION_FAILED", ErrorMessage: err.Error()}, err
		}
		return kernel.InvokeResponse{Status: "ok", ResultJSON: string(raw)}, nil
	})
}

func actorOrReqWS(actor contracts.ActorContext, req kernel.InvokeRequest) contracts.WorkspaceID {
	if actor.WorkspaceID != "" {
		return actor.WorkspaceID
	}
	return req.WorkspaceID
}
