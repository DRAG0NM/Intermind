// Package kubernetes is the vertical slice for cluster/deployment inventory and TNR-guarded rollouts.
package kubernetes

import (
	"context"

	"github.com/gin-gonic/gin"
	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/kubernetes/internal/adapter"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/kubernetes/internal/app"
	k8shttp "github.com/DRAG0NM/Intermind/services/control-plane/modules/kubernetes/internal/http"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/kubernetes/internal/repo"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/jackc/pgx/v5/pgxpool"
	"gorm.io/gorm"
)

// EnvKubeAllowedNamespaces re-exports the workspace-to-namespace binding env var (H3-02).
const EnvKubeAllowedNamespaces = app.EnvKubeAllowedNamespaces

type kubeClusterDriver struct {
	client *adapter.KubeRESTClient
}

func (d kubeClusterDriver) ScaleDeployment(ctx context.Context, namespace, name string, replicas int32) error {
	_, err := d.client.ScaleDeployment(ctx, namespace, name, replicas)
	return err
}

func (d kubeClusterDriver) RollbackDeployment(ctx context.Context, namespace, name string, target app.RollbackTargetSpec) error {
	_, err := d.client.RollbackDeployment(ctx, namespace, name, target.Revision, target.Image, target.Replicas)
	return err
}

type Module struct {
	svc      *app.Service
	handler  *k8shttp.Handler
	registry *kernel.CapabilityRegistry
}

func New(db *gorm.DB, registry *kernel.CapabilityRegistry) *Module {
	var r app.DeploymentRepository
	if db != nil {
		r = repo.NewRepository(db)
	}
	svc := app.NewService(r)
	return &Module{
		svc:      svc,
		handler:  k8shttp.NewHandler(svc),
		registry: registry,
	}
}

// WithClusterDriver attaches an optional live Kubernetes cluster driver.
func (m *Module) WithClusterDriver(driver app.ClusterDriver) *Module {
	m.svc.WithClusterDriver(driver)
	return m
}

// AllowWorkspaceNamespace explicitly authorizes a Kubernetes namespace for workspaceID (H3-02).
func (m *Module) AllowWorkspaceNamespace(workspaceID contracts.WorkspaceID, namespace string) *Module {
	m.svc.AllowWorkspaceNamespace(workspaceID, namespace)
	return m
}

// WithAllowAnyNamespaceInSimulator optionally opts out of strict namespace authorization
// when running without a live ClusterDriver (legacy simulator tests only; default false).
func (m *Module) WithAllowAnyNamespaceInSimulator(allow bool) *Module {
	m.svc.WithAllowAnyNamespaceInSimulator(allow)
	return m
}

// WithPGPool attaches a PostgreSQL pgxpool-backed Kubernetes snapshot repository enforcing FORCE RLS.
func (m *Module) WithPGPool(pool *pgxpool.Pool) *Module {
	if pool != nil {
		m.svc.WithSnapshotRepository(repo.NewPgxSnapshotRepo(pool))
	}
	return m
}

// ConfigureFromEnv parses KUBE_ALLOWED_NAMESPACES and attaches a live KubeRESTClient when KUBE_API_URL is set.
// It returns (false, nil) when KUBE_API_URL is unset (simulator mode).
func (m *Module) ConfigureFromEnv(getenv func(string) string) (bool, error) {
	if err := m.svc.ConfigureAllowedNamespacesFromEnv(getenv); err != nil {
		return false, err
	}
	client, err := adapter.NewKubeRESTClientFromEnv(getenv)
	if err != nil {
		return false, err
	}
	if client == nil {
		return false, nil
	}
	m.svc.WithClusterDriver(kubeClusterDriver{client: client})
	return true, nil
}

func (m *Module) RegisterRoutes(router gin.IRoutes) {
	readGuard := kernel.RequireRoles("viewer", "auditor", "operator", "admin")
	writeGuard := kernel.RequireRoles("operator", "admin")

	router.GET("/api/v1/k8s/clusters", readGuard, m.handler.ListClusters)
	router.GET("/api/v1/k8s/deployments", readGuard, m.handler.ListDeployments)
	router.GET("/api/v1/k8s/deployments/lookup", readGuard, m.handler.GetDeployment)
	router.POST("/api/v1/k8s/deployments", writeGuard, m.handler.UpsertDeployment)
	router.GET("/api/v1/k8s/deployments/rollout-history", readGuard, m.handler.GetRolloutHistory)
	router.POST("/api/v1/k8s/deployments/snapshot", writeGuard, m.handler.CreateSnapshot)
	router.POST("/api/v1/k8s/deployments/scale", writeGuard, m.handler.ScaleDeployment)
	router.POST("/api/v1/k8s/deployments/rollback", writeGuard, m.handler.RollbackDeployment)
	router.GET("/api/v1/k8s/pods", readGuard, m.handler.ListPods)
}

func (m *Module) RegisterCapabilities() error {
	return RegisterCapabilities(m.registry, m.svc)
}
