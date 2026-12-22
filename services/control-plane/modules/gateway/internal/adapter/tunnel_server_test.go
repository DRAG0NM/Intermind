package adapter_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/gateway/internal/adapter"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/gateway/internal/domain"
	"github.com/quic-go/quic-go"
)

func generateTestSPIFFECAAndCerts(t *testing.T, trustDomain, ws, agentID string) (tls.Certificate, tls.Certificate, *x509.CertPool) {
	t.Helper()
	caPub, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test SPIFFE CA"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caPub, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	issue := func(serial int64, name string, ips []net.IP, spiffePath string) tls.Certificate {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: name},
			NotBefore:    now.Add(-time.Minute),
			NotAfter:     now.Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
			IPAddresses:  ips,
			URIs:         []*url.URL{{Scheme: "spiffe", Host: trustDomain, Path: spiffePath}},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, caPriv)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der, caDER}, PrivateKey: priv, Leaf: leaf}
	}

	serverCert := issue(2, "gateway", []net.IP{net.ParseIP("127.0.0.1")}, "/ns/"+ws+"/sa/gateway-server")
	clientCert := issue(3, agentID, nil, "/ns/"+ws+"/sa/"+agentID)
	return serverCert, clientCert, pool
}

func TestQUICLoopbackMTLSHandshakeWithSPIFFE(t *testing.T) {
	const trustDomain = "intermind.local"
	const ws = "ws_prod_01"
	const agentID = "agent-edge-01"

	serverCert, clientCert, rootPool := generateTestSPIFFECAAndCerts(t, trustDomain, ws, agentID)

	var callbackPeer domain.PeerIdentity
	var callbackProto domain.TunnelProtocol
	srv, err := adapter.ListenQUIC("127.0.0.1:0", serverCert, rootPool, trustDomain, func(peer domain.PeerIdentity, protocol domain.TunnelProtocol, _ string, _ time.Time) {
		callbackPeer = peer
		callbackProto = protocol
	})
	if err != nil {
		t.Fatalf("ListenQUIC failed: %v", err)
	}
	defer func() { _ = srv.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	errCh := make(chan error, 1)
	peerCh := make(chan domain.PeerIdentity, 1)
	clientDone := make(chan struct{})
	go func() {
		conn, peer, err := srv.AcceptOne(ctx)
		if err != nil {
			errCh <- err
			return
		}
		defer func() { _ = conn.CloseWithError(0, "done") }()

		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			errCh <- err
			return
		}
		buf, err := io.ReadAll(stream)
		if err != nil {
			errCh <- err
			return
		}
		if _, err := stream.Write(buf); err != nil {
			errCh <- err
			return
		}
		_ = stream.Close()
		peerCh <- peer
		errCh <- nil
		<-clientDone
	}()

	clientTLS, err := adapter.BuildClientTLSConfig(clientCert, rootPool, "127.0.0.1")
	if err != nil {
		t.Fatalf("BuildClientTLSConfig failed: %v", err)
	}
	conn, err := quic.DialAddr(ctx, srv.Addr().String(), clientTLS, adapter.DefaultQUICConfig())
	if err != nil {
		t.Fatalf("quic.DialAddr failed: %v", err)
	}
	defer func() {
		close(clientDone)
		_ = conn.CloseWithError(0, "bye")
	}()

	if conn.ConnectionState().TLS.NegotiatedProtocol != adapter.TunnelALPN {
		t.Fatalf("expected ALPN %q, got %q", adapter.TunnelALPN, conn.ConnectionState().TLS.NegotiatedProtocol)
	}

	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("OpenStreamSync failed: %v", err)
	}
	want := []byte("intermind-quic-control-ping")
	if _, err := stream.Write(want); err != nil {
		t.Fatalf("stream.Write failed: %v", err)
	}
	_ = stream.Close()
	got, err := io.ReadAll(stream)
	if err != nil {
		t.Fatalf("io.ReadAll failed: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("echo mismatch: got %q, want %q", got, want)
	}

	if err := <-errCh; err != nil {
		t.Fatalf("server error: %v", err)
	}
	peer := <-peerCh
	wantURI := "spiffe://intermind.local/ns/ws_prod_01/sa/agent-edge-01"
	if peer.URI != wantURI {
		t.Fatalf("unexpected peer SPIFFE URI: got %q, want %q", peer.URI, wantURI)
	}
	if callbackPeer.URI != wantURI || callbackProto != domain.ProtocolQUIC {
		t.Fatalf("callback mismatch: peer=%+v proto=%q", callbackPeer, callbackProto)
	}
}

func TestYamuxFallbackLoopbackMTLS(t *testing.T) {
	const trustDomain = "intermind.local"
	serverCert, clientCert, rootPool := generateTestSPIFFECAAndCerts(t, trustDomain, "ws_prod_01", "agent-yamux")

	srv, err := adapter.ListenYamux("127.0.0.1:0", serverCert, rootPool, trustDomain, nil)
	if err != nil {
		t.Fatalf("ListenYamux failed: %v", err)
	}
	defer func() { _ = srv.Close() }()

	done := make(chan error, 1)
	go func() {
		sess, peer, err := srv.AcceptOne()
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = sess.Close() }()
		if peer.AgentID != "agent-yamux" {
			done <- io.ErrUnexpectedEOF
			return
		}
		st, err := sess.Accept()
		if err != nil {
			done <- err
			return
		}
		_, err = io.Copy(st, st)
		_ = st.Close()
		done <- err
	}()

	clientTLS, err := adapter.BuildClientTLSConfig(clientCert, rootPool, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := tls.Dial("tcp", srv.Addr().String(), clientTLS)
	if err != nil {
		t.Fatalf("tls.Dial failed: %v", err)
	}
	sess, err := yamux.Client(raw, yamux.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()

	st, err := sess.Open()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("yamux-fallback-ok")
	if _, err := st.Write(msg); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(st, buf); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf, msg) {
		t.Fatalf("yamux echo mismatch: got %q, want %q", buf, msg)
	}
	if err := <-done; err != nil {
		t.Fatalf("yamux server error: %v", err)
	}
}

func TestZstdDictCodecRoundTrip(t *testing.T) {
	codec, err := adapter.NewZstdDictCodec(nil)
	if err != nil {
		t.Fatalf("NewZstdDictCodec failed: %v", err)
	}
	defer codec.Close()

	orig := bytes.Repeat([]byte(`{"metric":"cpu_usage","host":"checkout-api-01","value":0.82}`), 16)
	compressed := codec.Compress(orig)
	if len(compressed) >= len(orig) {
		t.Fatalf("expected compressed payload smaller than original (%d >= %d)", len(compressed), len(orig))
	}
	restored, err := codec.Decompress(compressed)
	if err != nil {
		t.Fatalf("Decompress failed: %v", err)
	}
	if !bytes.Equal(restored, orig) {
		t.Fatalf("zstd round-trip mismatch")
	}
}
