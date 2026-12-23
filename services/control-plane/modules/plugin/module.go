// Package plugin is the vertical slice implementing the dual-tier L1 WASM & L2 OCI/mTLS MCP plugin registry.
package plugin

import (
	"time"

	"github.com/gin-gonic/gin"
	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/plugin/internal/app"
	pluginhttp "github.com/DRAG0NM/Intermind/services/control-plane/modules/plugin/internal/http"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/plugin/internal/repo"
	"gorm.io/gorm"
)

type Module struct {
	svc      *app.Service
	handler  *pluginhttp.Handler
	registry *kernel.CapabilityRegistry
}

func New(db *gorm.DB, registry *kernel.CapabilityRegistry) *Module {
	var r app.PluginRepository
	if db != nil {
		r = repo.NewRepository(db)
	}
	svc := app.NewService(r, app.NewHTTPHealthChecker(3*time.Second))
	return &Module{
		svc:      svc,
		handler:  pluginhttp.NewHandler(svc),
		registry: registry,
	}
}

// WithHealthChecker overrides the plugin health checker (e.g. for custom timeouts or tests).
func (m *Module) WithHealthChecker(checker app.HealthChecker) *Module {
	m.svc.WithHealthChecker(checker)
	return m
}

// WithHTTPHealthChecker configures an SSRF-hardened HTTPHealthChecker with the given timeout.
func (m *Module) WithHTTPHealthChecker(timeout time.Duration) *Module {
	m.svc.WithHealthChecker(app.NewHTTPHealthChecker(timeout))
	return m
}

func (m *Module) RegisterRoutes(router gin.IRoutes) {
	readGuard := kernel.RequireRoles("viewer", "auditor", "operator", "admin")
	writeGuard := kernel.RequireRoles("operator", "admin")

	router.POST("/api/v1/plugins", writeGuard, m.handler.RegisterPlugin)
	router.GET("/api/v1/plugins", readGuard, m.handler.ListPlugins)
	router.GET("/api/v1/plugins/:plugin_id", readGuard, m.handler.GetPlugin)
	router.DELETE("/api/v1/plugins/:plugin_id", writeGuard, m.handler.DeletePlugin)
	router.POST("/api/v1/plugins/:plugin_id/healthcheck", writeGuard, m.handler.CheckHealth)
}

func (m *Module) RegisterCapabilities() error {
	return RegisterCapabilities(m.registry, m.svc)
}
