// Package health is the reference vertical slice proving strict DDD boundaries.
package health

import (
	"github.com/gin-gonic/gin"
	"github.com/intermind-ai/intermind/v2/services/control-plane/kernel"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/health/internal/app"
	healthhttp "github.com/intermind-ai/intermind/v2/services/control-plane/modules/health/internal/http"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/health/internal/repo"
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

// RegisterRoutes attaches health and capability discovery endpoints to the Gin engine.
func (m *Module) RegisterRoutes(router gin.IRoutes) {
	router.GET("/healthz", m.handler.Healthz)
	router.GET("/api/v1/capabilities", m.handler.ListCapabilities)
}

// RegisterCapabilities publishes health module capabilities to the MCP Hub.
func (m *Module) RegisterCapabilities() error {
	return RegisterCapabilities(m.registry, m.svc)
}
