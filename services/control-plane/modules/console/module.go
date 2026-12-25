// Package console is the vertical slice for AST-guarded read-only diagnostic SSH/SQL sessions.
package console

import (
	"github.com/gin-gonic/gin"
	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/console/internal/app"
	consolehttp "github.com/DRAG0NM/Intermind/services/control-plane/modules/console/internal/http"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/console/internal/repo"
	"github.com/jackc/pgx/v5/pgxpool"
	"gorm.io/gorm"
)

// ConsoleChainKeyEnvVar re-exports the env var name for composition root validation (H3-03).
const ConsoleChainKeyEnvVar = app.ConsoleChainKeyEnvVar

type Module struct {
	svc      *app.Service
	handler  *consolehttp.Handler
	registry *kernel.CapabilityRegistry
}

func New(db *gorm.DB, registry *kernel.CapabilityRegistry) *Module {
	var r app.SessionRepository
	if db != nil {
		r = repo.NewRepository(db)
	}
	svc := app.NewService(r)
	return &Module{
		svc:      svc,
		handler:  consolehttp.NewHandler(svc),
		registry: registry,
	}
}

// WithGuard attaches an optional intermind-guard client so command/SQL validation
// is forwarded to the external guard in addition to local checks.
func (m *Module) WithGuard(guard kernel.GuardClient) *Module {
	m.svc.WithGuard(guard)
	return m
}

// WithPGPool attaches a PostgreSQL pgxpool-backed console session repository enforcing FORCE RLS.
func (m *Module) WithPGPool(pool *pgxpool.Pool) *Module {
	if pool != nil {
		m.svc.WithRepository(repo.NewPgxSessionRepo(pool))
	}
	return m
}

// WithChainKey sets the HMAC-SHA256 secret used for console transcript chain integrity.
func (m *Module) WithChainKey(key []byte) *Module {
	m.svc.WithChainKey(key)
	return m
}

// ConfigureChainKeyFromEnv loads INTERMIND_CONSOLE_CHAIN_KEY (fail-closed in production).
func (m *Module) ConfigureChainKeyFromEnv(getenv func(string) string) error {
	return m.svc.ConfigureChainKeyFromEnv(getenv)
}

func (m *Module) RegisterRoutes(router gin.IRoutes) {
	readGuard := kernel.RequireRoles("viewer", "auditor", "operator", "admin")
	writeGuard := kernel.RequireRoles("operator", "admin")

	router.POST("/api/v1/console/sessions", writeGuard, m.handler.CreateSession)
	router.GET("/api/v1/console/sessions", readGuard, m.handler.ListSessions)
	router.GET("/api/v1/console/sessions/:id", readGuard, m.handler.GetSession)
	router.POST("/api/v1/console/sessions/:id/exec", writeGuard, m.handler.ExecuteCommand)
	router.POST("/api/v1/console/sessions/:id/close", writeGuard, m.handler.CloseSession)
	router.GET("/api/v1/console/sessions/:id/verify", readGuard, m.handler.VerifyIntegrity)
}

func (m *Module) RegisterCapabilities() error {
	return RegisterCapabilities(m.registry, m.svc)
}
