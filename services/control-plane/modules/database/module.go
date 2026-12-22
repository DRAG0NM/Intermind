// Package database is the vertical slice for read-only PostgreSQL/MySQL/Redis diagnostics.
package database

import (
	"github.com/gin-gonic/gin"
	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/database/internal/adapter"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/database/internal/app"
	dbhttp "github.com/DRAG0NM/Intermind/services/control-plane/modules/database/internal/http"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/database/internal/repo"
	"github.com/jackc/pgx/v5/pgxpool"
	"gorm.io/gorm"
)

type Module struct {
	svc      *app.Service
	handler  *dbhttp.Handler
	registry *kernel.CapabilityRegistry
}

func New(db *gorm.DB, registry *kernel.CapabilityRegistry) *Module {
	var r app.DBInstanceRepository
	if db != nil {
		r = repo.NewRepository(db)
	}
	svc := app.NewService(r)
	return &Module{
		svc:      svc,
		handler:  dbhttp.NewHandler(svc),
		registry: registry,
	}
}

// WithGuard attaches an optional intermind-guard client so SQL validation
// is forwarded to the external guard in addition to local checks.
func (m *Module) WithGuard(guard kernel.GuardClient) *Module {
	m.svc.WithGuard(guard)
	return m
}

// WithLiveInspector attaches an optional live read-only database inspector.
func (m *Module) WithLiveInspector(inspector app.LiveDBInspector) *Module {
	m.svc.WithLiveInspector(inspector)
	return m
}

// WithPGPool attaches a read-only PostgreSQL diagnostic driver backed by pool.
func (m *Module) WithPGPool(pool *pgxpool.Pool) *Module {
	if pool != nil {
		m.svc.WithLiveInspector(adapter.NewPGReadOnlyInspector(pool))
	}
	return m
}

func (m *Module) RegisterRoutes(router gin.IRoutes) {
	router.GET("/api/v1/databases", m.handler.ListInstances)
	router.GET("/api/v1/databases/instances", m.handler.ListInstances)
	router.GET("/api/v1/databases/instances/lookup", m.handler.GetInstance)
	router.POST("/api/v1/databases/instances", m.handler.UpsertInstance)
	router.POST("/api/v1/databases/inspect-pool", m.handler.InspectPool)
	router.POST("/api/v1/databases/active-queries", m.handler.ActiveQueries)
	router.POST("/api/v1/databases/redis-info", m.handler.RedisInfo)
}

func (m *Module) RegisterCapabilities() error {
	return RegisterCapabilities(m.registry, m.svc)
}
