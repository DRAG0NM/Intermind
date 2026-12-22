// Package plugin is the vertical slice implementing the dual-tier L1 WASM & L2 OCI/mTLS MCP plugin registry.
package plugin

import (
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
	svc := app.NewService(r, nil)
	return &Module{
		svc:      svc,
		handler:  pluginhttp.NewHandler(svc),
		registry: registry,
	}
}

func (m *Module) RegisterRoutes(router gin.IRoutes) {
	router.POST("/api/v1/plugins", m.handler.RegisterPlugin)
	router.GET("/api/v1/plugins", m.handler.ListPlugins)
	router.GET("/api/v1/plugins/:plugin_id", m.handler.GetPlugin)
	router.DELETE("/api/v1/plugins/:plugin_id", m.handler.DeletePlugin)
	router.POST("/api/v1/plugins/:plugin_id/healthcheck", m.handler.CheckHealth)
}

func (m *Module) RegisterCapabilities() error {
	return RegisterCapabilities(m.registry, m.svc)
}
