// Package pki is the vertical slice providing a pure-Go SPIFFE X.509 CA.
package pki

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/pki/internal/app"
	pkihttp "github.com/DRAG0NM/Intermind/services/control-plane/modules/pki/internal/http"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

type Module struct {
	svc      *app.Service
	handler  *pkihttp.Handler
	registry *kernel.CapabilityRegistry
}

func New(trustDomain string, registry *kernel.CapabilityRegistry) (*Module, error) {
	svc, err := app.NewService(trustDomain)
	if err != nil {
		return nil, err
	}
	return &Module{
		svc:      svc,
		handler:  pkihttp.NewHandler(svc),
		registry: registry,
	}, nil
}

func (m *Module) TrustDomain() string      { return m.svc.TrustDomain() }
func (m *Module) RootPool() *x509.CertPool { return m.svc.RootPool() }

func (m *Module) IssueSVID(ws contracts.WorkspaceID, agentID string, ttl time.Duration, dnsNames []string, ips []net.IP) (tls.Certificate, *x509.Certificate, error) {
	issued, err := m.svc.IssueSVID(ws, agentID, ttl, dnsNames, ips)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return issued.TLSCert, issued.Leaf, nil
}

func (m *Module) RegisterRoutes(router gin.IRoutes) {
	readGuard := kernel.RequireRoles("viewer", "auditor", "operator", "admin")
	adminGuard := kernel.RequireRoles("admin")

	router.GET("/api/v1/pki/ca.pem", readGuard, m.handler.GetCABundle)
	router.POST("/api/v1/pki/svids", adminGuard, m.handler.IssueSVID)
	router.POST("/api/v1/pki/svids/revoke", adminGuard, m.handler.RevokeSVID)
}

func (m *Module) RegisterCapabilities() error {
	return RegisterCapabilities(m.registry, m.svc)
}
