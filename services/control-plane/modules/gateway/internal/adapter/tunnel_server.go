// Package adapter implements the dual-stack reverse tunnel server:
//   - Primary: QUIC (github.com/quic-go/quic-go) with ALPN "intermind-tunnel/1"
//   - Fallback: TCP/TLS 1.3 + Yamux (github.com/hashicorp/yamux)
//   - Compression: shared dictionary zstd (github.com/klauspost/compress/zstd)
//
// Zero InsecureSkipVerify: every peer must present a valid SPIFFE X.509 SVID.
package adapter

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/gateway/internal/domain"
	"github.com/klauspost/compress/zstd"
	"github.com/quic-go/quic-go"
)

const (
	// TunnelALPN must match Rust quinn alpn_protocols byte-for-byte.
	TunnelALPN = "intermind-tunnel/1"
	// MaxIdleTimeout prevents NAT state-table drops and reaps dead tunnels.
	MaxIdleTimeout = 30 * time.Second
	// KeepAlivePeriod keeps UDP NAT bindings alive.
	KeepAlivePeriod = 10 * time.Second
	// DefaultHandshakeTimeout caps the TLS 1.3 mTLS handshake duration on Yamux fallback sockets.
	DefaultHandshakeTimeout = 10 * time.Second
	// DefaultMaxConcurrentHandshakes bounds concurrent in-flight Yamux TLS handshakes.
	DefaultMaxConcurrentHandshakes = 64
)

// PeerCertVerifier validates a verified SPIFFE peer certificate (e.g., checking SVID revocation).
type PeerCertVerifier func(cert *x509.Certificate) error

// BuildServerTLSConfig builds a strict TLS 1.3 mTLS config verifying client SPIFFE SVIDs.
func BuildServerTLSConfig(serverCert tls.Certificate, rootPool *x509.CertPool, expectedTrustDomain string) (*tls.Config, error) {
	return BuildServerTLSConfigWithVerifier(serverCert, rootPool, expectedTrustDomain, nil)
}

// BuildServerTLSConfigWithVerifier builds a strict TLS 1.3 mTLS config verifying client
// SPIFFE SVIDs and invoking verifier (when non-nil) to reject revoked certificates during handshake.
func BuildServerTLSConfigWithVerifier(serverCert tls.Certificate, rootPool *x509.CertPool, expectedTrustDomain string, verifier PeerCertVerifier) (*tls.Config, error) {
	if rootPool == nil {
		return nil, errors.New("rootPool is required for mTLS")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{TunnelALPN},
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    rootPool,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("client did not present a SPIFFE SVID certificate")
			}
			leaf := cs.PeerCertificates[0]
			if _, err := domain.ExtractPeerSPIFFEIdentity(leaf, rootPool, expectedTrustDomain); err != nil {
				return err
			}
			if verifier != nil {
				if err := verifier(leaf); err != nil {
					return err
				}
			}
			return nil
		},
	}, nil
}

// BuildClientTLSConfig builds a strict TLS 1.3 mTLS config for a peer/agent.
func BuildClientTLSConfig(clientCert tls.Certificate, rootPool *x509.CertPool, serverName string) (*tls.Config, error) {
	if rootPool == nil {
		return nil, errors.New("rootPool is required for client mTLS")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{TunnelALPN},
		Certificates: []tls.Certificate{clientCert},
		RootCAs:      rootPool,
		ServerName:   serverName,
	}, nil
}

// DefaultQUICConfig returns the canonical Intermind v2.2 quic-go parameters.
func DefaultQUICConfig() *quic.Config {
	return &quic.Config{
		MaxIdleTimeout:  MaxIdleTimeout,
		KeepAlivePeriod: KeepAlivePeriod,
	}
}

// PeerConnectedFunc is invoked when a verified mTLS peer completes handshake.
type PeerConnectedFunc func(peer domain.PeerIdentity, protocol domain.TunnelProtocol, remoteAddr string, certExpiresAt time.Time)

// QUICTunnelServer accepts mTLS QUIC connections on ALPN "intermind-tunnel/1".
type QUICTunnelServer struct {
	listener            *quic.Listener
	rootPool            *x509.CertPool
	expectedTrustDomain string
	onConnected         PeerConnectedFunc
	verifier            PeerCertVerifier
	mu                  sync.Mutex
	closed              bool
}

// ListenQUIC binds a UDP socket and starts a QUIC mTLS listener.
func ListenQUIC(addr string, serverCert tls.Certificate, rootPool *x509.CertPool, expectedTrustDomain string, onConnected PeerConnectedFunc) (*QUICTunnelServer, error) {
	return ListenQUICWithVerifier(addr, serverCert, rootPool, expectedTrustDomain, onConnected, nil)
}

// ListenQUICWithVerifier binds a UDP socket and starts a QUIC mTLS listener enforcing verifier.
func ListenQUICWithVerifier(addr string, serverCert tls.Certificate, rootPool *x509.CertPool, expectedTrustDomain string, onConnected PeerConnectedFunc, verifier PeerCertVerifier) (*QUICTunnelServer, error) {
	tlsCfg, err := BuildServerTLSConfigWithVerifier(serverCert, rootPool, expectedTrustDomain, verifier)
	if err != nil {
		return nil, err
	}
	ln, err := quic.ListenAddr(addr, tlsCfg, DefaultQUICConfig())
	if err != nil {
		return nil, fmt.Errorf("listen quic %s: %w", addr, err)
	}
	return &QUICTunnelServer{
		listener:            ln,
		rootPool:            rootPool,
		expectedTrustDomain: expectedTrustDomain,
		onConnected:         onConnected,
		verifier:            verifier,
	}, nil
}

// Addr returns the bound listener address.
func (s *QUICTunnelServer) Addr() net.Addr {
	return s.listener.Addr()
}

// AcceptOne accepts a single verified QUIC connection and returns the peer SPIFFE identity.
func (s *QUICTunnelServer) AcceptOne(ctx context.Context) (quic.Connection, domain.PeerIdentity, error) {
	conn, err := s.listener.Accept(ctx)
	if err != nil {
		return nil, domain.PeerIdentity{}, err
	}
	tlsState := conn.ConnectionState().TLS
	if tlsState.NegotiatedProtocol != TunnelALPN {
		_ = conn.CloseWithError(0x01, "invalid alpn")
		return nil, domain.PeerIdentity{}, fmt.Errorf("unexpected ALPN %q, want %q", tlsState.NegotiatedProtocol, TunnelALPN)
	}
	if len(tlsState.PeerCertificates) == 0 {
		_ = conn.CloseWithError(0x02, "missing svid")
		return nil, domain.PeerIdentity{}, errors.New("quic peer missing certificate")
	}
	leaf := tlsState.PeerCertificates[0]
	peer, err := domain.ExtractPeerSPIFFEIdentity(leaf, s.rootPool, s.expectedTrustDomain)
	if err != nil {
		_ = conn.CloseWithError(0x03, "invalid svid")
		return nil, domain.PeerIdentity{}, err
	}
	if s.verifier != nil {
		if err := s.verifier(leaf); err != nil {
			_ = conn.CloseWithError(0x04, "revoked svid")
			return nil, domain.PeerIdentity{}, err
		}
	}
	if s.onConnected != nil {
		s.onConnected(peer, domain.ProtocolQUIC, conn.RemoteAddr().String(), leaf.NotAfter.UTC())
	}
	return conn, peer, nil
}

// Close closes the QUIC listener.
func (s *QUICTunnelServer) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return s.listener.Close()
}

type quicConnCloser struct {
	conn   quic.Connection
	reason string
}

func (q *quicConnCloser) Close() error {
	if q == nil || q.conn == nil {
		return nil
	}
	return q.conn.CloseWithError(0x04, q.reason)
}

// WrapQUICCloser adapts a quic.Connection into an io.Closer for immediate revocation.
func WrapQUICCloser(conn quic.Connection, reason string) io.Closer {
	if conn == nil {
		return nil
	}
	if reason == "" {
		reason = "tunnel revoked"
	}
	return &quicConnCloser{conn: conn, reason: reason}
}

// YamuxTunnelServer is the TCP/TLS 1.3 + Yamux fallback server for UDP-blocked networks.
type YamuxTunnelServer struct {
	listener            net.Listener
	rootPool            *x509.CertPool
	expectedTrustDomain string
	onConnected         PeerConnectedFunc
	verifier            PeerCertVerifier
	handshakeTimeout    time.Duration
	mu                  sync.Mutex
	closed              bool
}

// ListenYamux binds a TCP/TLS 1.3 mTLS listener for Yamux fallback sessions.
func ListenYamux(addr string, serverCert tls.Certificate, rootPool *x509.CertPool, expectedTrustDomain string, onConnected PeerConnectedFunc) (*YamuxTunnelServer, error) {
	return ListenYamuxWithVerifier(addr, serverCert, rootPool, expectedTrustDomain, onConnected, nil)
}

// ListenYamuxWithVerifier binds a TCP/TLS 1.3 mTLS listener enforcing verifier.
func ListenYamuxWithVerifier(addr string, serverCert tls.Certificate, rootPool *x509.CertPool, expectedTrustDomain string, onConnected PeerConnectedFunc, verifier PeerCertVerifier) (*YamuxTunnelServer, error) {
	tlsCfg, err := BuildServerTLSConfigWithVerifier(serverCert, rootPool, expectedTrustDomain, verifier)
	if err != nil {
		return nil, err
	}
	ln, err := tls.Listen("tcp", addr, tlsCfg)
	if err != nil {
		return nil, fmt.Errorf("listen yamux tls %s: %w", addr, err)
	}
	return &YamuxTunnelServer{
		listener:            ln,
		rootPool:            rootPool,
		expectedTrustDomain: expectedTrustDomain,
		onConnected:         onConnected,
		verifier:            verifier,
		handshakeTimeout:    DefaultHandshakeTimeout,
	}, nil
}

// WithHandshakeTimeout overrides the per-connection TLS handshake deadline.
func (s *YamuxTunnelServer) WithHandshakeTimeout(d time.Duration) *YamuxTunnelServer {
	if d > 0 {
		s.mu.Lock()
		s.handshakeTimeout = d
		s.mu.Unlock()
	}
	return s
}

func (s *YamuxTunnelServer) effectiveHandshakeTimeout() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.handshakeTimeout > 0 {
		return s.handshakeTimeout
	}
	return DefaultHandshakeTimeout
}

// Addr returns the bound TCP address.
func (s *YamuxTunnelServer) Addr() net.Addr {
	return s.listener.Addr()
}

// AcceptRaw accepts the next raw TLS connection without blocking on its TLS handshake.
func (s *YamuxTunnelServer) AcceptRaw() (*tls.Conn, error) {
	rawConn, err := s.listener.Accept()
	if err != nil {
		return nil, err
	}
	tlsConn, ok := rawConn.(*tls.Conn)
	if !ok {
		_ = rawConn.Close()
		return nil, errors.New("expected tls connection")
	}
	return tlsConn, nil
}

// HandshakeAndUpgrade enforces a strict TLS handshake deadline, validates the peer SPIFFE SVID
// (including any configured revocation verifier), clears the deadline, and upgrades to Yamux.
func (s *YamuxTunnelServer) HandshakeAndUpgrade(tlsConn *tls.Conn) (*yamux.Session, domain.PeerIdentity, error) {
	timeout := s.effectiveHandshakeTimeout()
	if err := tlsConn.SetDeadline(time.Now().Add(timeout)); err != nil {
		_ = tlsConn.Close()
		return nil, domain.PeerIdentity{}, fmt.Errorf("set yamux handshake deadline: %w", err)
	}
	if err := tlsConn.Handshake(); err != nil {
		_ = tlsConn.Close()
		return nil, domain.PeerIdentity{}, fmt.Errorf("yamux tls handshake: %w", err)
	}
	if err := tlsConn.SetDeadline(time.Time{}); err != nil {
		_ = tlsConn.Close()
		return nil, domain.PeerIdentity{}, fmt.Errorf("clear yamux handshake deadline: %w", err)
	}
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		_ = tlsConn.Close()
		return nil, domain.PeerIdentity{}, errors.New("yamux peer missing certificate")
	}
	leaf := state.PeerCertificates[0]
	peer, err := domain.ExtractPeerSPIFFEIdentity(leaf, s.rootPool, s.expectedTrustDomain)
	if err != nil {
		_ = tlsConn.Close()
		return nil, domain.PeerIdentity{}, err
	}
	if s.verifier != nil {
		if err := s.verifier(leaf); err != nil {
			_ = tlsConn.Close()
			return nil, domain.PeerIdentity{}, err
		}
	}
	cfg := yamux.DefaultConfig()
	cfg.KeepAliveInterval = KeepAlivePeriod
	session, err := yamux.Server(tlsConn, cfg)
	if err != nil {
		_ = tlsConn.Close()
		return nil, domain.PeerIdentity{}, fmt.Errorf("init yamux server: %w", err)
	}
	if s.onConnected != nil {
		s.onConnected(peer, domain.ProtocolYamux, tlsConn.RemoteAddr().String(), leaf.NotAfter.UTC())
	}
	return session, peer, nil
}

// AcceptOne accepts one TLS 1.3 connection, verifies its SPIFFE SVID under a handshake deadline,
// and upgrades to Yamux.
func (s *YamuxTunnelServer) AcceptOne() (*yamux.Session, domain.PeerIdentity, error) {
	tlsConn, err := s.AcceptRaw()
	if err != nil {
		return nil, domain.PeerIdentity{}, err
	}
	return s.HandshakeAndUpgrade(tlsConn)
}

// Close closes the TCP/TLS listener.
func (s *YamuxTunnelServer) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return s.listener.Close()
}

// ZstdDictCodec compresses and decompresses telemetry frames using a pre-trained
// zstd dictionary (or plain zstd when dict is empty).
type ZstdDictCodec struct {
	enc *zstd.Encoder
	dec *zstd.Decoder
}

// NewZstdDictCodec builds a reusable zstd encoder/decoder pair configured with dict.
func NewZstdDictCodec(dict []byte) (*ZstdDictCodec, error) {
	encOpts := []zstd.EOption{}
	decOpts := []zstd.DOption{}
	if len(dict) > 0 {
		encOpts = append(encOpts, zstd.WithEncoderDict(dict))
		decOpts = append(decOpts, zstd.WithDecoderDicts(dict))
	}
	enc, err := zstd.NewWriter(nil, encOpts...)
	if err != nil {
		return nil, fmt.Errorf("create zstd encoder: %w", err)
	}
	dec, err := zstd.NewReader(nil, decOpts...)
	if err != nil {
		_ = enc.Close()
		return nil, fmt.Errorf("create zstd decoder: %w", err)
	}
	return &ZstdDictCodec{enc: enc, dec: dec}, nil
}

// Compress compresses src using the configured zstd dictionary.
func (c *ZstdDictCodec) Compress(src []byte) []byte {
	return c.enc.EncodeAll(src, make([]byte, 0, len(src)/2))
}

// Decompress decompresses src using the configured zstd dictionary.
func (c *ZstdDictCodec) Decompress(src []byte) ([]byte, error) {
	return c.dec.DecodeAll(src, nil)
}

// Close releases encoder and decoder resources.
func (c *ZstdDictCodec) Close() {
	if c == nil {
		return
	}
	if c.enc != nil {
		_ = c.enc.Close()
	}
	if c.dec != nil {
		c.dec.Close()
	}
}
