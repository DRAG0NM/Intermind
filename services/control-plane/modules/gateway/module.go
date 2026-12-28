// Package gateway is the vertical slice managing SPIFFE mTLS QUIC/Yamux reverse tunnels.
package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/gateway/internal/adapter"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/gateway/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/gateway/internal/domain"
	gwhttp "github.com/DRAG0NM/Intermind/services/control-plane/modules/gateway/internal/http"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/gateway/internal/repo"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"gorm.io/gorm"
)

type Module struct {
	svc                 *app.Service
	handler             *gwhttp.Handler
	registry            *kernel.CapabilityRegistry
	rootPool            *x509.CertPool
	expectedTrustDomain string
	peerCertVerifier    adapter.PeerCertVerifier
}

func New(db *gorm.DB, registry *kernel.CapabilityRegistry, rootPool *x509.CertPool, expectedTrustDomain string) *Module {
	var r app.TunnelRepository
	if db != nil {
		r = repo.NewRepository(db)
	}
	svc := app.NewService(r)
	return &Module{
		svc:                 svc,
		handler:             gwhttp.NewHandler(svc),
		registry:            registry,
		rootPool:            rootPool,
		expectedTrustDomain: expectedTrustDomain,
	}
}

// WithPeerCertVerifier configures an additional peer certificate check (such as
// SPIFFE SVID revocation checking) enforced during mTLS handshakes and AcceptOne.
func (m *Module) WithPeerCertVerifier(verifier func(cert *x509.Certificate) error) *Module {
	if verifier != nil {
		m.peerCertVerifier = verifier
	}
	return m
}

func (m *Module) ListenQUIC(addr string, serverCert tls.Certificate) (*adapter.QUICTunnelServer, error) {
	return adapter.ListenQUICWithVerifier(addr, serverCert, m.rootPool, m.expectedTrustDomain, func(peer domain.PeerIdentity, protocol domain.TunnelProtocol, remoteAddr string, certExpiresAt time.Time) {
		_, _ = m.svc.RegisterTunnel(context.Background(), app.RegisterTunnelInput{
			WorkspaceID:   peer.WorkspaceID,
			AgentID:       peer.AgentID,
			SPIFFEURI:     peer.URI,
			Protocol:      protocol,
			RemoteAddr:    remoteAddr,
			CertExpiresAt: certExpiresAt,
		})
	}, m.peerCertVerifier)
}

func (m *Module) ListenYamux(addr string, serverCert tls.Certificate) (*adapter.YamuxTunnelServer, error) {
	return adapter.ListenYamuxWithVerifier(addr, serverCert, m.rootPool, m.expectedTrustDomain, func(peer domain.PeerIdentity, protocol domain.TunnelProtocol, remoteAddr string, certExpiresAt time.Time) {
		_, _ = m.svc.RegisterTunnel(context.Background(), app.RegisterTunnelInput{
			WorkspaceID:   peer.WorkspaceID,
			AgentID:       peer.AgentID,
			SPIFFEURI:     peer.URI,
			Protocol:      protocol,
			RemoteAddr:    remoteAddr,
			CertExpiresAt: certExpiresAt,
		})
	}, m.peerCertVerifier)
}

// TunnelListener represents a running mTLS reverse tunnel listener managed by the gateway module.
type TunnelListener interface {
	Addr() net.Addr
	Close() error
}

type managedTunnelListener struct {
	inner   TunnelListener
	stopped atomic.Bool
}

func (l *managedTunnelListener) Addr() net.Addr { return l.inner.Addr() }
func (l *managedTunnelListener) Close() error {
	l.stopped.Store(true)
	return l.inner.Close()
}

// StartQUIC binds the QUIC mTLS listener and accepts verified peer connections in the
// background until ctx is canceled or Close is called.
func (m *Module) StartQUIC(ctx context.Context, addr string, serverCert tls.Certificate, onError func(error)) (TunnelListener, error) {
	srv, err := m.ListenQUIC(addr, serverCert)
	if err != nil {
		return nil, err
	}
	managed := &managedTunnelListener{inner: srv}
	go func() {
		<-ctx.Done()
		_ = managed.Close()
	}()
	go func() {
		for {
			conn, peer, err := srv.AcceptOne(ctx)
			if err != nil {
				if managed.stopped.Load() || ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
				}
				if onError != nil {
					onError(err)
				}
				continue
			}
			closer := adapter.WrapQUICCloser(conn, "tunnel revoked")
			m.svc.RegisterActiveConn(peer.WorkspaceID, peer.AgentID, closer)
			go func() {
				select {
				case <-ctx.Done():
					_ = conn.CloseWithError(0, "server shutdown")
				case <-conn.Context().Done():
				}
				m.svc.UnregisterActiveConn(peer.WorkspaceID, peer.AgentID, closer)
			}()
		}
	}()
	return managed, nil
}

// StartYamux binds the TCP/TLS 1.3 Yamux fallback listener and accepts verified peer
// connections in the background until ctx is canceled or Close is called.
// TLS handshakes are dispatched concurrently behind a bounded semaphore so one stalled
// client can never block new Yamux accepts.
func (m *Module) StartYamux(ctx context.Context, addr string, serverCert tls.Certificate, onError func(error)) (TunnelListener, error) {
	srv, err := m.ListenYamux(addr, serverCert)
	if err != nil {
		return nil, err
	}
	managed := &managedTunnelListener{inner: srv}
	sem := make(chan struct{}, adapter.DefaultMaxConcurrentHandshakes)
	go func() {
		<-ctx.Done()
		_ = managed.Close()
	}()
	go func() {
		for {
			tlsConn, err := srv.AcceptRaw()
			if err != nil {
				if managed.stopped.Load() || ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
				}
				if onError != nil {
					onError(err)
				}
				continue
			}
			select {
			case sem <- struct{}{}:
			default:
				_ = tlsConn.Close()
				if onError != nil {
					onError(errors.New("yamux concurrent handshake limit reached"))
				}
				continue
			}
			go func(conn *tls.Conn) {
				defer func() { <-sem }()
				sess, peer, err := srv.HandshakeAndUpgrade(conn)
				if err != nil {
					if managed.stopped.Load() || ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
						return
					}
					if onError != nil {
						onError(err)
					}
					return
				}
				m.svc.RegisterActiveConn(peer.WorkspaceID, peer.AgentID, sess)
				select {
				case <-ctx.Done():
					_ = sess.Close()
				case <-sess.CloseChan():
				}
				m.svc.UnregisterActiveConn(peer.WorkspaceID, peer.AgentID, sess)
			}(tlsConn)
		}
	}()
	return managed, nil
}

// RegisterActiveConn registers an active tunnel connection closer for immediate revocation.
func (m *Module) RegisterActiveConn(ws contracts.WorkspaceID, agentID string, closer io.Closer) {
	m.svc.RegisterActiveConn(ws, agentID, closer)
}

// UnregisterActiveConn unregisters a previously tracked tunnel connection closer.
func (m *Module) UnregisterActiveConn(ws contracts.WorkspaceID, agentID string, closer io.Closer) {
	m.svc.UnregisterActiveConn(ws, agentID, closer)
}

// RevokeAgent revokes all tunnels and immediately closes active connections for (ws, agentID).
func (m *Module) RevokeAgent(ctx context.Context, ws contracts.WorkspaceID, agentID string) (int, error) {
	return m.svc.RevokeAgent(ctx, ws, agentID)
}

func (m *Module) RegisterRoutes(router gin.IRoutes) {
	readGuard := kernel.RequireRoles("viewer", "auditor", "operator", "admin")
	writeGuard := kernel.RequireRoles("operator", "admin")

	router.GET("/api/v1/gateway/tunnels", readGuard, m.handler.ListTunnels)
	router.POST("/api/v1/gateway/tunnels/:id/revoke", writeGuard, m.handler.RevokeTunnel)
}

func (m *Module) RegisterCapabilities() error {
	return RegisterCapabilities(m.registry, m.svc)
}
