// Package iam is the vertical slice for workspaces and RBAC policy evaluation.
package iam

import (
	"github.com/gin-gonic/gin"
	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/iam/internal/app"
	iamhttp "github.com/DRAG0NM/Intermind/services/control-plane/modules/iam/internal/http"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/iam/internal/repo"
	"gorm.io/gorm"
)

type Module struct {
	svc      *app.Service
	handler  *iamhttp.Handler
	registry *kernel.CapabilityRegistry
}

func New(db *gorm.DB, registry *kernel.CapabilityRegistry) *Module {
	var r app.WorkspaceRepository
	if db != nil {
		r = repo.NewRepository(db)
	}
	svc := app.NewService(r)
	return &Module{
		svc:      svc,
		handler:  iamhttp.NewHandler(svc),
		registry: registry,
	}
}

func (m *Module) RegisterRoutes(router gin.IRoutes) {
	readGuard := kernel.RequireRoles("viewer", "auditor", "operator", "admin")
	adminGuard := kernel.RequireRoles("admin")

	router.GET("/api/v1/workspaces", readGuard, m.handler.ListWorkspaces)
	router.POST("/api/v1/workspaces", adminGuard, m.handler.CreateWorkspace)
	router.GET("/api/v1/iam/roles", readGuard, m.handler.ListRoles)
}

func (m *Module) RegisterCapabilities() error {
	return RegisterCapabilities(m.registry, m.svc)
}
