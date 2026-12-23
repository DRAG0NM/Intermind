package database

import (
	"context"
	"encoding/json"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/database/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

const (
	InspectPoolCapability   = "db.inspect_pool"
	ActiveQueriesCapability = "db.active_queries"
	RedisInfoCapability     = "db.redis_info"
)

func RegisterCapabilities(registry *kernel.CapabilityRegistry, svc *app.Service) error {
	if err := registry.Register(contracts.CapabilityManifest{
		Capability:       InspectPoolCapability,
		Description:      "Inspects connection pool saturation for a registered database instance.",
		Version:          "v1",
		RiskLevel:        contracts.RiskRead,
		RequiresHITL:     false,
		InputSchemaJSON:  `{"type":"object","required":["urn"],"properties":{"urn":{"type":"string"}}}`,
		OutputSchemaJSON: `{"type":"object","properties":{"utilization_ratio":{"type":"number"},"health":{"type":"string"}}}`,
	}, func(ctx context.Context, actor contracts.ActorContext, req kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		var args struct {
			URN string `json:"urn"`
		}
		if err := json.Unmarshal([]byte(req.ArgumentsJSON), &args); err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "INVALID_ARGUMENTS", ErrorMessage: err.Error()}, err
		}
		stats, err := svc.InspectPool(ctx, actorOrReqWS(actor, req), args.URN)
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "DB_INSPECT_POOL_FAILED", ErrorMessage: err.Error()}, err
		}
		raw, err := json.Marshal(stats)
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "SERIALIZATION_FAILED", ErrorMessage: err.Error()}, err
		}
		return kernel.InvokeResponse{Status: "ok", ResultJSON: string(raw)}, nil
	}); err != nil {
		return err
	}

	if err := registry.Register(contracts.CapabilityManifest{
		Capability:       ActiveQueriesCapability,
		Description:      "Inspects active queries on PostgreSQL/MySQL instances with strict read-only SQL enforcement.",
		Version:          "v1",
		RiskLevel:        contracts.RiskRead,
		RequiresHITL:     false,
		InputSchemaJSON:  `{"type":"object","required":["urn"],"properties":{"urn":{"type":"string"},"query":{"type":"string"}}}`,
		OutputSchemaJSON: `{"type":"object","properties":{"count":{"type":"integer"},"queries":{"type":"array"}}}`,
	}, func(ctx context.Context, actor contracts.ActorContext, req kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		var args struct {
			URN   string `json:"urn"`
			Query string `json:"query"`
		}
		if err := json.Unmarshal([]byte(req.ArgumentsJSON), &args); err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "INVALID_ARGUMENTS", ErrorMessage: err.Error()}, err
		}
		res, err := svc.InspectActiveQueries(ctx, actorOrReqWS(actor, req), args.URN, args.Query)
		if err != nil {
			return kernel.InvokeResponse{Status: "denied", ErrorCode: "DB_ACTIVE_QUERIES_DENIED", ErrorMessage: err.Error()}, err
		}
		raw, err := json.Marshal(map[string]any{
			"template":  res.Template,
			"simulated": res.Simulated,
			"count":     len(res.Queries),
			"queries":   res.Queries,
		})
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "SERIALIZATION_FAILED", ErrorMessage: err.Error()}, err
		}
		return kernel.InvokeResponse{Status: "ok", ResultJSON: string(raw)}, nil
	}); err != nil {
		return err
	}

	return registry.Register(contracts.CapabilityManifest{
		Capability:       RedisInfoCapability,
		Description:      "Inspects read-only Redis diagnostic info for a registered Redis instance.",
		Version:          "v1",
		RiskLevel:        contracts.RiskRead,
		RequiresHITL:     false,
		InputSchemaJSON:  `{"type":"object","required":["urn"],"properties":{"urn":{"type":"string"},"command":{"type":"string"}}}`,
		OutputSchemaJSON: `{"type":"object","properties":{"command":{"type":"string"},"role":{"type":"string"}}}`,
	}, func(ctx context.Context, actor contracts.ActorContext, req kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		var args struct {
			URN     string `json:"urn"`
			Command string `json:"command"`
		}
		if err := json.Unmarshal([]byte(req.ArgumentsJSON), &args); err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "INVALID_ARGUMENTS", ErrorMessage: err.Error()}, err
		}
		info, err := svc.InspectRedisInfo(ctx, actorOrReqWS(actor, req), args.URN, args.Command)
		if err != nil {
			return kernel.InvokeResponse{Status: "denied", ErrorCode: "DB_REDIS_INFO_DENIED", ErrorMessage: err.Error()}, err
		}
		raw, err := json.Marshal(info)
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
