// Package nginx is the vertical slice for Nginx upstream, TLS cert inspection, and TNR-guarded reload.
package nginx

import (
	"github.com/gin-gonic/gin"
	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx/internal/app"
	nginxhttp "github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx/internal/http"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx/internal/repo"
	"gorm.io/gorm"
)

type Module struct {
	svc      *app.Service
	handler  *nginxhttp.Handler
	registry *kernel.CapabilityRegistry
}

func New(db *gorm.DB, registry *kernel.CapabilityRegistry) *Module {
	var r app.UpstreamRepository
	if db != nil {
		r = repo.NewRepository(db)
	}
	svc := app.NewService(r)
	return &Module{
		svc:      svc,
		handler:  nginxhttp.NewHandler(svc),
		registry: registry,
	}
}

func (m *Module) RegisterRoutes(router gin.IRoutes) {
	router.GET("/api/v1/nginx/upstreams", m.handler.ListUpstreams)
	router.GET("/api/v1/nginx/upstreams/lookup", m.handler.GetUpstream)
	router.POST("/api/v1/nginx/upstreams", m.handler.UpsertUpstream)
	router.GET("/api/v1/nginx/certificates", m.handler.InspectCertificates)
	router.POST("/api/v1/nginx/config/test", m.handler.TestConfig)
	router.POST("/api/v1/nginx/config/snapshot", m.handler.CreateSnapshot)
	router.POST("/api/v1/nginx/config/reload", m.handler.ReloadConfig)
}

func (m *Module) RegisterCapabilities() error {
	return RegisterCapabilities(m.registry, m.svc)
}
