// Package health is the reference vertical slice proving strict DDD boundaries.
package health

import (
	"context"

	"github.com/gin-gonic/gin"
	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/health/internal/app"
	healthhttp "github.com/DRAG0NM/Intermind/services/control-plane/modules/health/internal/http"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/health/internal/repo"
	"gorm.io/gorm"
)

// Module wires the health vertical slice without leaking internal packages.
type Module struct {
	svc      *app.Service
	handler  *healthhttp.Handler
	registry *kernel.CapabilityRegistry
}

// New constructs the health Module. When db is nil, liveness checks report
// process-level control-plane health without requiring a live PostgreSQL pool.
func New(db *gorm.DB, registry *kernel.CapabilityRegistry) *Module {
	var probeRepo app.ProbeRepository
	if db != nil {
		probeRepo = repo.NewRepository(db)
	}
	svc := app.NewService(probeRepo)
	return &Module{
		svc:      svc,
		handler:  healthhttp.NewHandler(svc, registry),
		registry: registry,
	}
}

// WithDBPinger wires a live database ping function (such as *pgxpool.Pool.Ping)
// into the health module for readiness probes.
func (m *Module) WithDBPinger(ping func(context.Context) error) *Module {
	m.svc.WithDBPinger(ping)
	return m
}

// RegisterRoutes attaches health and capability discovery endpoints to the Gin engine.
func (m *Module) RegisterRoutes(router gin.IRoutes) {
	readGuard := kernel.RequireRoles("viewer", "auditor", "operator", "admin")

	router.GET("/healthz", readGuard, m.handler.Healthz)
	router.GET("/api/v1/capabilities", readGuard, m.handler.ListCapabilities)
}

// RegisterCapabilities publishes health module capabilities to the MCP Hub.
func (m *Module) RegisterCapabilities() error {
	return RegisterCapabilities(m.registry, m.svc)
}
