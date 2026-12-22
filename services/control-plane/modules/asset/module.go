// Package asset is the vertical slice managing hosts and encrypted credential references.
package asset

import (
	"github.com/gin-gonic/gin"
	"github.com/intermind-ai/intermind/v2/services/control-plane/kernel"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/asset/internal/app"
	assethttp "github.com/intermind-ai/intermind/v2/services/control-plane/modules/asset/internal/http"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/asset/internal/repo"
	"gorm.io/gorm"
)

type Module struct {
	svc      *app.Service
	handler  *assethttp.Handler
	registry *kernel.CapabilityRegistry
}

func New(db *gorm.DB, registry *kernel.CapabilityRegistry) *Module {
	var r app.ManagedHostRepository
	if db != nil {
		r = repo.NewRepository(db)
	}
	svc := app.NewService(r)
	return &Module{
		svc:      svc,
		handler:  assethttp.NewHandler(svc),
		registry: registry,
	}
}

func (m *Module) RegisterRoutes(router gin.IRoutes) {
	router.GET("/api/v1/assets/hosts", m.handler.ListHosts)
	router.GET("/api/v1/assets/hosts/lookup", m.handler.GetHostByURN)
	router.POST("/api/v1/assets/hosts", m.handler.UpsertHost)
}

func (m *Module) RegisterCapabilities() error {
	return RegisterCapabilities(m.registry, m.svc)
}
