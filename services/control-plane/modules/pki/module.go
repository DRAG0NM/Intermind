// Package pki is the vertical slice providing a pure-Go SPIFFE X.509 CA.
package pki

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/pki/internal/app"
	pkihttp "github.com/DRAG0NM/Intermind/services/control-plane/modules/pki/internal/http"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/pki/internal/repo"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"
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

// WithPGPool attaches a PostgreSQL pgxpool-backed SVID revocation store enforcing FORCE RLS.
func (m *Module) WithPGPool(pool *pgxpool.Pool) *Module {
	if pool != nil {
		m.svc.WithRevocationStore(repo.NewPgxRevocationStore(pool))
	}
	return m
}

// SetOnRevoked registers a callback invoked whenever an SVID is revoked.
func (m *Module) SetOnRevoked(fn func(ws contracts.WorkspaceID, serial string, agentID string)) *Module {
	m.svc.SetOnRevoked(fn)
	return m
}

// RevokeSVID revokes an SVID serial within workspaceID and triggers any configured revocation hook.
func (m *Module) RevokeSVID(ctx context.Context, workspaceID, serial string) error {
	return m.svc.RevokeSVID(ctx, workspaceID, serial)
}

// VerifyPeerCert verifies a peer SPIFFE SVID against the CA trust bundle and revocation store.
// Suitable for wiring into gateway.Module.WithPeerCertVerifier.
func (m *Module) VerifyPeerCert(cert *x509.Certificate) error {
	_, err := m.svc.VerifySVID(cert)
	return err
}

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
