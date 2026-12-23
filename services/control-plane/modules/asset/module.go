// Package asset is the vertical slice managing hosts and encrypted credential references.
package asset

import (
	"github.com/gin-gonic/gin"
	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/asset/internal/app"
	assethttp "github.com/DRAG0NM/Intermind/services/control-plane/modules/asset/internal/http"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/asset/internal/repo"
	"github.com/jackc/pgx/v5/pgxpool"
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

// WithPGPool attaches a PostgreSQL pgxpool-backed managed host repository enforcing FORCE RLS.
func (m *Module) WithPGPool(pool *pgxpool.Pool) *Module {
	if pool != nil {
		m.svc.WithRepository(repo.NewPGXRepository(pool))
	}
	return m
}

func (m *Module) RegisterRoutes(router gin.IRoutes) {
	readGuard := kernel.RequireRoles("viewer", "auditor", "operator", "admin")
	writeGuard := kernel.RequireRoles("operator", "admin")

	router.GET("/api/v1/assets/hosts", readGuard, m.handler.ListHosts)
	router.GET("/api/v1/assets/hosts/lookup", readGuard, m.handler.GetHostByURN)
	router.POST("/api/v1/assets/hosts", writeGuard, m.handler.UpsertHost)
}

func (m *Module) RegisterCapabilities() error {
	return RegisterCapabilities(m.registry, m.svc)
}
