//! Dual-stack reverse tunnel client for Intermind edge agents.
//!
//! Primary transport: QUIC (`quinn` + `rustls` mTLS) with ALPN `intermind-tunnel/1`,
//! `max_idle_timeout = 30s`, `keep_alive_interval = 10s`.
//! Fallback transport: TCP + TLS 1.3 (`tokio-rustls` mTLS) + `yamux` when UDP/QUIC
//! handshake fails or times out (default 3s).
//!
//! Stream 0 is dedicated to long-lived control traffic (`ControlHello`, heartbeats,
//! commands). Every telemetry batch opens its own independent bidirectional stream
//! to eliminate head-of-line blocking under packet loss.

use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::poll_fn;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::RootCertStore;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio::task::JoinHandle;
use tokio_util::compat::{Compat, TokioAsyncReadCompatExt};
use tracing::{info, warn};

use crate::compression::DictCodec;
use crate::protocol::{
    read_envelope_futures, read_envelope_tokio, write_envelope_futures, write_envelope_tokio,
    ProtocolError, WireEnvelope, ALPN_PROTOCOL,
};

pub const DEFAULT_QUIC_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
pub const DEFAULT_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTransport {
    Quic,
    TcpYamux,
}

impl ActiveTransport {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Quic => "quic",
            Self::TcpYamux => "tcp-yamux",
        }
    }
}

#[derive(Debug, Error)]
pub enum TunnelError {
    #[error("TLS configuration error: {0}")]
    TlsConfig(String),
    #[error("invalid server DNS name '{0}'")]
    InvalidServerName(String),
    #[error("QUIC connect error: {0}")]
    QuicConnect(#[from] quinn::ConnectError),
    #[error("QUIC connection error: {0}")]
    QuicConnection(#[from] quinn::ConnectionError),
    #[error("QUIC write error: {0}")]
    QuicWrite(#[from] quinn::WriteError),
    #[error("QUIC closed stream: {0}")]
    QuicClosedStream(#[from] quinn::ClosedStream),
    #[error("Yamux connection error: {0}")]
    Yamux(#[from] yamux::ConnectionError),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    #[error("connection closed")]
    Closed,
    #[error("both QUIC ({quic_err}) and TCP-Yamux fallback ({tcp_err}) failed")]
    AllTransportsFailed { quic_err: String, tcp_err: String },
}

#[derive(Clone)]
pub struct TunnelConfig {
    pub server_addr: SocketAddr,
    /// Fallback TCP address when UDP/QUIC fails. Defaults to `server_addr`.
    pub fallback_tcp_addr: Option<SocketAddr>,
    /// DNS name / SNI presented during TLS verification.
    pub server_name: String,
    pub ca_cert_pem: Vec<u8>,
    pub client_cert_pem: Vec<u8>,
    pub client_key_pem: Vec<u8>,
    pub quic_connect_timeout: Duration,
    pub max_idle_timeout: Duration,
    pub keep_alive_interval: Duration,
}

impl TunnelConfig {
    pub fn new(
        server_addr: SocketAddr,
        server_name: impl Into<String>,
        ca_cert_pem: Vec<u8>,
        client_cert_pem: Vec<u8>,
        client_key_pem: Vec<u8>,
    ) -> Self {
        Self {
            server_addr,
            fallback_tcp_addr: None,
            server_name: server_name.into(),
            ca_cert_pem,
            client_cert_pem,
            client_key_pem,
            quic_connect_timeout: DEFAULT_QUIC_CONNECT_TIMEOUT,
            max_idle_timeout: DEFAULT_MAX_IDLE_TIMEOUT,
            keep_alive_interval: DEFAULT_KEEP_ALIVE_INTERVAL,
        }
    }

    pub fn effective_tcp_addr(&self) -> SocketAddr {
        self.fallback_tcp_addr.unwrap_or(self.server_addr)
    }
}

/// Return the pinned `ring` crypto provider shared across client/server builders.
/// Intentionally uses `ring` (pure C/asm bundled by `ring`) to avoid `aws-lc-rs` cmake/nasm toolchain requirements.
#[allow(deprecated)]
fn ring_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Ensure the process-global `rustls` ring crypto provider is installed.
pub fn ensure_crypto_provider() {
    let _ = rustls::crypto::CryptoProvider::install_default((*ring_crypto_provider()).clone());
}

/// Enforce TLS 1.2+ only (TLS 1.3 preferred; legacy SSL/TLS 1.0/1.1 are never enabled).
pub const ALLOWED_TLS_VERSIONS: &[&rustls::SupportedProtocolVersion] =
    &[&rustls::version::TLS13, &rustls::version::TLS12];

/// Validate SNI/server name syntax and tunnel timeout invariants before building TLS/transport state.
pub fn validate_tunnel_config(cfg: &TunnelConfig) -> Result<(), TunnelError> {
    if cfg.server_name.is_empty()
        || cfg
            .server_name
            .chars()
            .any(|c| c.is_whitespace() || c.is_ascii_control())
    {
        return Err(TunnelError::InvalidServerName(cfg.server_name.clone()));
    }
    ServerName::try_from(cfg.server_name.clone())
        .map_err(|_| TunnelError::InvalidServerName(cfg.server_name.clone()))?;

    if cfg.quic_connect_timeout.is_zero() {
        return Err(TunnelError::TlsConfig(
            "quic_connect_timeout must be greater than zero".into(),
        ));
    }
    if cfg.max_idle_timeout.is_zero() {
        return Err(TunnelError::TlsConfig(
            "max_idle_timeout must be greater than zero".into(),
        ));
    }
    if cfg.keep_alive_interval >= cfg.max_idle_timeout {
        return Err(TunnelError::TlsConfig(format!(
            "keep_alive_interval ({:?}) must be less than max_idle_timeout ({:?})",
            cfg.keep_alive_interval, cfg.max_idle_timeout
        )));
    }
    Ok(())
}

/// Build an mTLS `rustls::ClientConfig` enforcing TLS 1.2+, strict WebPKI root CA
/// verification (no insecure verifier), SNI, and ALPN `intermind-tunnel/1`.
pub fn build_rustls_client_config(cfg: &TunnelConfig) -> Result<rustls::ClientConfig, TunnelError> {
    validate_tunnel_config(cfg)?;
    ensure_crypto_provider();

    let mut roots = RootCertStore::empty();
    let ca_certs = load_certs_pem(&cfg.ca_cert_pem)?;
    if ca_certs.is_empty() {
        return Err(TunnelError::TlsConfig("CA certificate PEM is empty".into()));
    }
    for cert in ca_certs {
        roots
            .add(cert)
            .map_err(|e| TunnelError::TlsConfig(format!("add CA cert failed: {e}")))?;
    }

    let client_certs = load_certs_pem(&cfg.client_cert_pem)?;
    if client_certs.is_empty() {
        return Err(TunnelError::TlsConfig(
            "client certificate PEM is empty".into(),
        ));
    }
    let client_key = load_private_key_pem(&cfg.client_key_pem)?;

    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(ring_crypto_provider())
        .with_protocol_versions(ALLOWED_TLS_VERSIONS)
        .map_err(|e| TunnelError::TlsConfig(format!("protocol versions error: {e}")))?
        .with_root_certificates(roots)
        .with_client_auth_cert(client_certs, client_key)
        .map_err(|e| TunnelError::TlsConfig(format!("client auth cert error: {e}")))?;
    tls_cfg.enable_sni = true;
    tls_cfg.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
    Ok(tls_cfg)
}

/// Build a `quinn::TransportConfig` aligned with `quic-go` gateway timeouts.
pub fn build_quic_transport_config(cfg: &TunnelConfig) -> Result<quinn::TransportConfig, TunnelError> {
    let mut transport = quinn::TransportConfig::default();
    let idle: quinn::IdleTimeout = cfg
        .max_idle_timeout
        .try_into()
        .map_err(|e| TunnelError::TlsConfig(format!("invalid idle timeout: {e}")))?;
    transport.max_idle_timeout(Some(idle));
    transport.keep_alive_interval(Some(cfg.keep_alive_interval));
    Ok(transport)
}

enum TransportInner {
    Quic {
        endpoint: quinn::Endpoint,
        connection: quinn::Connection,
        ctrl_send: Mutex<quinn::SendStream>,
        ctrl_recv: Mutex<quinn::RecvStream>,
    },
    TcpYamux {
        open_tx: mpsc::Sender<oneshot::Sender<Result<yamux::Stream, yamux::ConnectionError>>>,
        ctrl_stream: Mutex<yamux::Stream>,
        _driver: Mutex<Option<JoinHandle<()>>>,
    },
}

/// Dual-stack mTLS reverse tunnel supporting QUIC primary and TCP+TLS+Yamux fallback.
pub struct TunnelTransport {
    control_timeout: Duration,
    active: ActiveTransport,
    inner: TransportInner,
}

impl TunnelTransport {
    /// Attempt QUIC first; fall back automatically to TCP + TLS 1.3 + `yamux` on failure/timeout.
    pub async fn connect(cfg: &TunnelConfig) -> Result<Self, TunnelError> {
        match Self::connect_quic(cfg).await {
            Ok(t) => {
                info!(addr = %cfg.server_addr, alpn = "intermind-tunnel/1", "tunnel connected via QUIC");
                Ok(t)
            }
            Err(quic_err) => {
                warn!(
                    quic_addr = %cfg.server_addr,
                    tcp_addr = %cfg.effective_tcp_addr(),
                    error = %quic_err,
                    "QUIC handshake failed/timed out; falling back to TCP + TLS 1.3 + Yamux"
                );
                match Self::connect_tcp_yamux(cfg).await {
                    Ok(t) => {
                        info!(addr = %cfg.effective_tcp_addr(), "tunnel connected via TCP-Yamux fallback");
                        Ok(t)
                    }
                    Err(tcp_err) => Err(TunnelError::AllTransportsFailed {
                        quic_err: quic_err.to_string(),
                        tcp_err: tcp_err.to_string(),
                    }),
                }
            }
        }
    }

    /// Connect explicitly over QUIC (`quinn` + `rustls` mTLS + ALPN `intermind-tunnel/1`).
    pub async fn connect_quic(cfg: &TunnelConfig) -> Result<Self, TunnelError> {
        validate_tunnel_config(cfg)?;
        let tls_cfg = build_rustls_client_config(cfg)?;
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
            .map_err(|e| TunnelError::TlsConfig(format!("quic crypto config error: {e}")))?;

        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
        client_cfg.transport_config(Arc::new(build_quic_transport_config(cfg)?));

        let bind_addr: SocketAddr = if cfg.server_addr.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };
        let mut endpoint = quinn::Endpoint::client(bind_addr)?;
        endpoint.set_default_client_config(client_cfg);

        let connecting = endpoint.connect(cfg.server_addr, &cfg.server_name)?;
        let connection = tokio::time::timeout(cfg.quic_connect_timeout, connecting)
            .await
            .map_err(|_| {
                TunnelError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("QUIC connect timed out after {:?}", cfg.quic_connect_timeout),
                ))
            })??;

        // Open dedicated Stream 0 bidirectional control stream.
        let (ctrl_send, ctrl_recv) = connection.open_bi().await?;

        Ok(Self {
            control_timeout: cfg.max_idle_timeout,
            active: ActiveTransport::Quic,
            inner: TransportInner::Quic {
                endpoint,
                connection,
                ctrl_send: Mutex::new(ctrl_send),
                ctrl_recv: Mutex::new(ctrl_recv),
            },
        })
    }

    /// Connect explicitly over TCP + TLS 1.3 + `yamux` fallback transport.
    pub async fn connect_tcp_yamux(cfg: &TunnelConfig) -> Result<Self, TunnelError> {
        validate_tunnel_config(cfg)?;
        let tls_cfg = build_rustls_client_config(cfg)?;
        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
        let server_name = ServerName::try_from(cfg.server_name.clone())
            .map_err(|_| TunnelError::InvalidServerName(cfg.server_name.clone()))?;

        let tcp_addr = cfg.effective_tcp_addr();
        let connect_timeout = cfg.quic_connect_timeout;
        let tcp_stream =
            tokio::time::timeout(connect_timeout, tokio::net::TcpStream::connect(tcp_addr))
                .await
                .map_err(|_| {
                    TunnelError::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("TCP connect to {tcp_addr} timed out after {connect_timeout:?}"),
                    ))
                })??;
        let tls_stream =
            tokio::time::timeout(connect_timeout, connector.connect(server_name, tcp_stream))
                .await
                .map_err(|_| {
                    TunnelError::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!(
                            "TLS handshake with {tcp_addr} timed out after {connect_timeout:?}"
                        ),
                    ))
                })??;

        let yamux_conn: yamux::Connection<Compat<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>> =
            yamux::Connection::new(tls_stream.compat(), yamux::Config::default(), yamux::Mode::Client);

        let (open_tx, open_rx) =
            mpsc::channel::<oneshot::Sender<Result<yamux::Stream, yamux::ConnectionError>>>(32);

        let driver = tokio::spawn(drive_yamux_client(yamux_conn, open_rx));

        let (reply_tx, reply_rx) = oneshot::channel();
        let ctrl_res = tokio::time::timeout(connect_timeout, async {
            open_tx.send(reply_tx).await.map_err(|_| TunnelError::Closed)?;
            let stream = reply_rx.await.map_err(|_| TunnelError::Closed)??;
            Ok::<_, TunnelError>(stream)
        })
        .await;
        let ctrl_stream = match ctrl_res {
            Ok(Ok(stream)) => stream,
            Ok(Err(err)) => {
                driver.abort();
                return Err(err);
            }
            Err(_) => {
                driver.abort();
                return Err(TunnelError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("Yamux control stream open timed out after {connect_timeout:?}"),
                )));
            }
        };

        Ok(Self {
            control_timeout: cfg.max_idle_timeout,
            active: ActiveTransport::TcpYamux,
            inner: TransportInner::TcpYamux {
                open_tx,
                ctrl_stream: Mutex::new(ctrl_stream),
                _driver: Mutex::new(Some(driver)),
            },
        })
    }

    pub fn active_transport(&self) -> ActiveTransport {
        self.active
    }

    /// Send a control message on dedicated Stream 0.
    pub async fn send_control(&self, envelope: &WireEnvelope) -> Result<(), TunnelError> {
        let timeout = self.control_timeout;
        tokio::time::timeout(timeout, async {
            match &self.inner {
                TransportInner::Quic { ctrl_send, .. } => {
                    let mut stream = ctrl_send.lock().await;
                    write_envelope_tokio(&mut *stream, envelope, None).await?;
                    Ok(())
                }
                TransportInner::TcpYamux { ctrl_stream, .. } => {
                    let mut stream = ctrl_stream.lock().await;
                    write_envelope_futures(&mut *stream, envelope, None).await?;
                    Ok(())
                }
            }
        })
        .await
        .map_err(|_| {
            TunnelError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("send_control timed out after {timeout:?}"),
            ))
        })?
    }

    /// Receive the next control message on dedicated Stream 0.
    pub async fn recv_control(&self) -> Result<WireEnvelope, TunnelError> {
        let timeout = self.control_timeout;
        tokio::time::timeout(timeout, async {
            match &self.inner {
                TransportInner::Quic { ctrl_recv, .. } => {
                    let mut stream = ctrl_recv.lock().await;
                    Ok(read_envelope_tokio(&mut *stream, None).await?)
                }
                TransportInner::TcpYamux { ctrl_stream, .. } => {
                    let mut stream = ctrl_stream.lock().await;
                    Ok(read_envelope_futures(&mut *stream, None).await?)
                }
            }
        })
        .await
        .map_err(|_| {
            TunnelError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("recv_control timed out after {timeout:?}"),
            ))
        })?
    }

    /// Open a dedicated per-batch bidirectional stream to send inventory or telemetry frames
    /// without head-of-line blocking, optionally compressing via the shared 64KB `DictCodec`.
    pub async fn send_batch_on_new_stream(
        &self,
        envelope: &WireEnvelope,
        codec: Option<&DictCodec>,
        expect_reply: bool,
    ) -> Result<Option<WireEnvelope>, TunnelError> {
        match &self.inner {
            TransportInner::Quic { connection, .. } => {
                let (mut send, mut recv) = connection.open_bi().await?;
                write_envelope_tokio(&mut send, envelope, codec).await?;
                send.finish()?;
                if expect_reply {
                    let reply = read_envelope_tokio(&mut recv, codec).await?;
                    Ok(Some(reply))
                } else {
                    Ok(None)
                }
            }
            TransportInner::TcpYamux { open_tx, .. } => {
                let (reply_tx, reply_rx) = oneshot::channel();
                open_tx.send(reply_tx).await.map_err(|_| TunnelError::Closed)?;
                let mut stream = reply_rx.await.map_err(|_| TunnelError::Closed)??;
                write_envelope_futures(&mut stream, envelope, codec).await?;
                use futures_util::AsyncWriteExt;
                stream.close().await?;
                if expect_reply {
                    let reply = read_envelope_futures(&mut stream, codec).await?;
                    Ok(Some(reply))
                } else {
                    Ok(None)
                }
            }
        }
    }

    /// Gracefully close the active tunnel connection.
    pub async fn close(&self) {
        match &self.inner {
            TransportInner::Quic {
                endpoint,
                connection,
                ..
            } => {
                connection.close(0u32.into(), b"agent-shutdown");
                endpoint.wait_idle().await;
            }
            TransportInner::TcpYamux { _driver, .. } => {
                if let Some(handle) = _driver.lock().await.take() {
                    handle.abort();
                }
            }
        }
    }
}

enum YamuxPollEvent {
    Inbound(Option<Result<yamux::Stream, yamux::ConnectionError>>),
    Outbound(Result<yamux::Stream, yamux::ConnectionError>),
}

async fn drive_yamux_client<T>(
    mut conn: yamux::Connection<T>,
    mut open_rx: mpsc::Receiver<oneshot::Sender<Result<yamux::Stream, yamux::ConnectionError>>>,
) where
    T: futures_util::AsyncRead + futures_util::AsyncWrite + Unpin + Send + 'static,
{
    let mut pending_outbound: std::collections::VecDeque<
        oneshot::Sender<Result<yamux::Stream, yamux::ConnectionError>>,
    > = std::collections::VecDeque::new();
    let mut open_closed = false;

    loop {
        let has_pending = !pending_outbound.is_empty();
        tokio::select! {
            // Single poll_fn borrows `conn` once and keeps polling inbound frames
            // continuously even while outbound stream opens wait on flow control.
            event = poll_fn(|cx| {
                if let std::task::Poll::Ready(inbound) = conn.poll_next_inbound(cx) {
                    return std::task::Poll::Ready(YamuxPollEvent::Inbound(inbound));
                }
                if has_pending {
                    if let std::task::Poll::Ready(outbound) = conn.poll_new_outbound(cx) {
                        return std::task::Poll::Ready(YamuxPollEvent::Outbound(outbound));
                    }
                }
                std::task::Poll::Pending
            }) => {
                match event {
                    YamuxPollEvent::Inbound(Some(Ok(_stream))) => {
                        // Inbound server-initiated streams are not expected on the agent client.
                    }
                    YamuxPollEvent::Inbound(Some(Err(err))) => {
                        warn!(error = %err, "yamux inbound poll error");
                        break;
                    }
                    YamuxPollEvent::Inbound(None) => break,
                    YamuxPollEvent::Outbound(outbound) => {
                        let is_err = outbound.is_err();
                        if let Some(reply_tx) = pending_outbound.pop_front() {
                            let _ = reply_tx.send(outbound);
                        }
                        if is_err {
                            break;
                        }
                    }
                }
            }
            req = open_rx.recv(), if !open_closed && pending_outbound.len() < 32 => {
                match req {
                    Some(reply_tx) => pending_outbound.push_back(reply_tx),
                    None => {
                        open_closed = true;
                        if pending_outbound.is_empty() {
                            break;
                        }
                    }
                }
            }
        }
    }
}

pub fn load_certs_pem(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, TunnelError> {
    let mut cursor = Cursor::new(pem);
    rustls_pemfile::certs(&mut cursor)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TunnelError::TlsConfig(format!("failed to parse cert PEM: {e}")))
}

pub fn load_private_key_pem(pem: &[u8]) -> Result<PrivateKeyDer<'static>, TunnelError> {
    let mut cursor = Cursor::new(pem);
    rustls_pemfile::private_key(&mut cursor)
        .map_err(|e| TunnelError::TlsConfig(format!("failed to parse key PEM: {e}")))?
        .ok_or_else(|| TunnelError::TlsConfig("no private key found in PEM".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{ControlCommand, ControlHello, FrameAck, KeyValue, TelemetryDeltaFrame};
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, SanType};
    use rustls::server::WebPkiClientVerifier;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::task::JoinSet;

    struct TestPki {
        ca_pem: Vec<u8>,
        server_cert_pem: Vec<u8>,
        server_key_pem: Vec<u8>,
        client_cert_pem: Vec<u8>,
        client_key_pem: Vec<u8>,
    }

    fn generate_test_pki() -> TestPki {
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let server_params =
            CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()]).unwrap();
        let server_key = KeyPair::generate().unwrap();
        let server_cert = server_params
            .signed_by(&server_key, &ca_cert, &ca_key)
            .unwrap();

        let mut client_params = CertificateParams::default();
        client_params.subject_alt_names = vec![SanType::URI(
            "spiffe://intermind.local/ns/prod/sa/agent-loopback-01"
                .try_into()
                .unwrap(),
        )];
        let client_key = KeyPair::generate().unwrap();
        let client_cert = client_params
            .signed_by(&client_key, &ca_cert, &ca_key)
            .unwrap();

        TestPki {
            ca_pem: ca_cert.pem().into_bytes(),
            server_cert_pem: server_cert.pem().into_bytes(),
            server_key_pem: server_key.serialize_pem().into_bytes(),
            client_cert_pem: client_cert.pem().into_bytes(),
            client_key_pem: client_key.serialize_pem().into_bytes(),
        }
    }

    fn build_mtls_server_tls(pki: &TestPki) -> rustls::ServerConfig {
        ensure_crypto_provider();
        let mut roots = RootCertStore::empty();
        for c in load_certs_pem(&pki.ca_pem).unwrap() {
            roots.add(c).unwrap();
        }
        let provider = ring_crypto_provider();
        let client_verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .unwrap();
        let server_certs = load_certs_pem(&pki.server_cert_pem).unwrap();
        let server_key = load_private_key_pem(&pki.server_key_pem).unwrap();

        let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(server_certs, server_key)
            .unwrap();
        tls_cfg.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
        tls_cfg
    }

    #[tokio::test]
    async fn quic_loopback_mtls_alpn_control_and_concurrent_telemetry_streams() {
        let pki = generate_test_pki();
        let codec = Arc::new(DictCodec::train_default().unwrap());
        let server_tls = build_mtls_server_tls(&pki);

        let quic_server_crypto =
            quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap();
        let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server_crypto));
        let server_endpoint =
            quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();

        let received_telemetry = Arc::new(AtomicUsize::new(0));
        let received_telemetry_srv = received_telemetry.clone();
        let codec_srv = codec.clone();

        let server_task = tokio::spawn(async move {
            let incoming = server_endpoint.accept().await.expect("incoming conn");
            let conn = incoming.await.expect("server handshake");

            // Confirm negotiated ALPN matches "intermind-tunnel/1".
            let handshake = conn
                .handshake_data()
                .unwrap()
                .downcast::<quinn::crypto::rustls::HandshakeData>()
                .unwrap();
            assert_eq!(handshake.protocol.as_deref(), Some(ALPN_PROTOCOL));

            // Accept Stream 0 control stream first.
            let (mut ctrl_send, mut ctrl_recv) = conn.accept_bi().await.expect("accept ctrl");
            let hello = read_envelope_tokio(&mut ctrl_recv, None)
                .await
                .expect("read hello");
            assert!(matches!(hello, WireEnvelope::ControlHello(_)));

            let cmd = WireEnvelope::ControlCommand(ControlCommand {
                command_id: "cmd-01".to_string(),
                kind: "enter_burst".to_string(),
                duration_sec: 30,
                interval_ms: 1000,
                ack_seq: 0,
                issued_at_ms: 1_766_390_000_000,
            });
            write_envelope_tokio(&mut ctrl_send, &cmd, None)
                .await
                .expect("write cmd");

            // Concurrently handle independent telemetry streams.
            while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                let codec_inner = codec_srv.clone();
                let counter = received_telemetry_srv.clone();
                tokio::spawn(async move {
                    let env = read_envelope_tokio(&mut recv, Some(&codec_inner))
                        .await
                        .expect("read telemetry");
                    let seq = env.sequence().unwrap_or(0);
                    counter.fetch_add(1, Ordering::SeqCst);
                    let ack = WireEnvelope::Ack(FrameAck {
                        ack_seq: seq,
                        ok: true,
                        message: "accepted".to_string(),
                    });
                    write_envelope_tokio(&mut send, &ack, Some(&codec_inner))
                        .await
                        .expect("write ack");
                    let _ = send.finish();
                });
            }
        });

        let client_cfg = TunnelConfig::new(
            server_addr,
            "localhost",
            pki.ca_pem,
            pki.client_cert_pem,
            pki.client_key_pem,
        );
        let transport = Arc::new(TunnelTransport::connect(&client_cfg).await.expect("connect"));
        assert_eq!(transport.active_transport(), ActiveTransport::Quic);

        // Verify control stream handshake.
        transport
            .send_control(&WireEnvelope::ControlHello(ControlHello {
                agent_id: "agent-loopback-01".to_string(),
                workspace_id: "ws_prod_01".to_string(),
                spiffe_id: "spiffe://intermind.local/ns/prod/sa/agent-loopback-01".to_string(),
                agent_version: "0.1.0".to_string(),
                zstd_dict_id: codec.dictionary_id(),
                transport_mode: transport.active_transport().as_str().to_string(),
                timestamp_ms: 1_766_390_000_000,
            }))
            .await
            .unwrap();

        let cmd = transport.recv_control().await.unwrap();
        match cmd {
            WireEnvelope::ControlCommand(c) => {
                assert_eq!(c.kind, "enter_burst");
                assert_eq!(c.interval_ms, 1000);
            }
            other => panic!("expected ControlCommand, got {other:?}"),
        }

        // Send 12 concurrent dictionary-compressed telemetry streams.
        let mut join_set = JoinSet::new();
        for seq in 1..=12u64 {
            let t = transport.clone();
            let c = codec.clone();
            join_set.spawn(async move {
                let frame = WireEnvelope::TelemetryDelta(TelemetryDeltaFrame {
                    seq,
                    agent_id: "agent-loopback-01".to_string(),
                    workspace_id: "ws_prod_01".to_string(),
                    timestamp_ms: 1_766_390_000_000 + seq * 1000,
                    sampling_mode: "burst".to_string(),
                    cpu_usage_pct: 88.2,
                    memory_used_bytes: 4_096_000_000,
                    memory_total_bytes: 8_192_000_000,
                    load_avg_1m: 3.1,
                    net_rx_bytes_delta: 4096,
                    net_tx_bytes_delta: 2048,
                    disk_read_bytes_delta: 512,
                    disk_write_bytes_delta: 1024,
                    error_rate_pct: 6.4,
                    open_fds: 312,
                    labels: vec![KeyValue {
                        key: "service.name".to_string(),
                        value: "checkout-api".to_string(),
                    }],
                });
                let reply = t
                    .send_batch_on_new_stream(&frame, Some(&c), true)
                    .await
                    .unwrap()
                    .expect("ack reply");
                match reply {
                    WireEnvelope::Ack(a) => {
                        assert!(a.ok);
                        assert_eq!(a.ack_seq, seq);
                    }
                    other => panic!("expected Ack, got {other:?}"),
                }
            });
        }

        while let Some(res) = join_set.join_next().await {
            res.unwrap();
        }
        assert_eq!(received_telemetry.load(Ordering::SeqCst), 12);

        transport.close().await;
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn falls_back_to_tcp_tls_yamux_when_quic_is_unreachable() {
        let pki = generate_test_pki();
        let server_tls = Arc::new(build_mtls_server_tls(&pki));
        let acceptor = tokio_rustls::TlsAcceptor::from(server_tls);

        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();

        // Bind a UDP socket we never serve QUIC on so QUIC times out cleanly.
        let dead_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_udp_addr = dead_udp.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (tcp_stream, _) = tcp_listener.accept().await.unwrap();
            let tls_stream = acceptor.accept(tcp_stream).await.unwrap();
            assert_eq!(tls_stream.get_ref().1.alpn_protocol(), Some(ALPN_PROTOCOL));

            let mut conn = yamux::Connection::new(
                tls_stream.compat(),
                yamux::Config::default(),
                yamux::Mode::Server,
            );
            let mut ctrl_stream = poll_fn(|cx| conn.poll_next_inbound(cx))
                .await
                .unwrap()
                .unwrap();

            // Drive yamux frames concurrently while servicing the control stream.
            let (done_tx, mut done_rx) = oneshot::channel::<()>();
            let handler = tokio::spawn(async move {
                let hello = read_envelope_futures(&mut ctrl_stream, None).await.unwrap();
                assert!(matches!(hello, WireEnvelope::ControlHello(_)));

                let ack = WireEnvelope::Ack(FrameAck {
                    ack_seq: 7,
                    ok: true,
                    message: "yamux-ok".to_string(),
                });
                write_envelope_futures(&mut ctrl_stream, &ack, None)
                    .await
                    .unwrap();
                let _ = done_tx.send(());
            });

            loop {
                tokio::select! {
                    ev = poll_fn(|cx| conn.poll_next_inbound(cx)) => {
                        match ev {
                            Some(Ok(_)) => {}
                            _ => break,
                        }
                    }
                    _ = &mut done_rx => {
                        // Continue polling briefly until the client closes the connection.
                        break;
                    }
                }
            }
            while let Ok(Some(Ok(_))) =
                tokio::time::timeout(Duration::from_millis(200), poll_fn(|cx| conn.poll_next_inbound(cx))).await
            {}
            let _ = handler.await;
        });

        let mut cfg = TunnelConfig::new(
            dead_udp_addr,
            "localhost",
            pki.ca_pem,
            pki.client_cert_pem,
            pki.client_key_pem,
        );
        cfg.fallback_tcp_addr = Some(tcp_addr);
        cfg.quic_connect_timeout = Duration::from_millis(250);

        let transport = TunnelTransport::connect(&cfg).await.expect("fallback connect");
        assert_eq!(transport.active_transport(), ActiveTransport::TcpYamux);

        transport
            .send_control(&WireEnvelope::ControlHello(ControlHello {
                agent_id: "agent-fallback-01".to_string(),
                workspace_id: "ws_prod_01".to_string(),
                spiffe_id: "spiffe://intermind.local/ns/prod/sa/agent-fallback-01".to_string(),
                agent_version: "0.1.0".to_string(),
                zstd_dict_id: 0,
                transport_mode: "tcp-yamux".to_string(),
                timestamp_ms: 1_766_390_000_000,
            }))
            .await
            .unwrap();

        match transport.recv_control().await.unwrap() {
            WireEnvelope::Ack(a) => {
                assert!(a.ok);
                assert_eq!(a.message, "yamux-ok");
            }
            other => panic!("expected Ack, got {other:?}"),
        }

        transport.close().await;
        let _ = server_task.await;
    }

    #[test]
    fn rustls_client_config_enforces_tls12_plus_sni_and_nonempty_ca() {
        let pki = generate_test_pki();

        // Only TLS 1.3 and TLS 1.2 may be permitted in production tunnel config.
        assert_eq!(ALLOWED_TLS_VERSIONS.len(), 2);
        assert!(ALLOWED_TLS_VERSIONS
            .iter()
            .all(|v| v.version == rustls::ProtocolVersion::TLSv1_3
                || v.version == rustls::ProtocolVersion::TLSv1_2));

        let valid_cfg = TunnelConfig::new(
            "127.0.0.1:4433".parse().unwrap(),
            "localhost",
            pki.ca_pem.clone(),
            pki.client_cert_pem.clone(),
            pki.client_key_pem.clone(),
        );
        let tls = build_rustls_client_config(&valid_cfg).expect("valid mTLS config builds");
        assert!(tls.enable_sni);
        assert_eq!(tls.alpn_protocols, vec![ALPN_PROTOCOL.to_vec()]);

        // Empty CA PEM must fail closed.
        let mut no_ca = valid_cfg.clone();
        no_ca.ca_cert_pem.clear();
        assert!(matches!(
            build_rustls_client_config(&no_ca),
            Err(TunnelError::TlsConfig(_))
        ));

        // Empty client cert PEM must fail closed.
        let mut no_client_cert = valid_cfg;
        no_client_cert.client_cert_pem.clear();
        assert!(matches!(
            build_rustls_client_config(&no_client_cert),
            Err(TunnelError::TlsConfig(_))
        ));
    }

    #[tokio::test]
    async fn tcp_yamux_rejects_untrusted_ca_and_hostname_mismatch() {
        let client_pki = generate_test_pki();
        let rogue_pki = generate_test_pki();

        // 1. Server presents cert signed by rogue CA -> client MUST reject.
        let rogue_server_tls = Arc::new(build_mtls_server_tls(&rogue_pki));
        let rogue_acceptor = tokio_rustls::TlsAcceptor::from(rogue_server_tls);
        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rogue_addr = tcp_listener.local_addr().unwrap();

        let rogue_srv = tokio::spawn(async move {
            if let Ok((stream, _)) = tcp_listener.accept().await {
                let _ = rogue_acceptor.accept(stream).await;
            }
        });

        let cfg = TunnelConfig::new(
            rogue_addr,
            "localhost",
            client_pki.ca_pem.clone(),
            client_pki.client_cert_pem.clone(),
            client_pki.client_key_pem.clone(),
        );
        assert!(
            TunnelTransport::connect_tcp_yamux(&cfg).await.is_err(),
            "client must reject server certificate signed by untrusted CA"
        );
        let _ = rogue_srv.await;

        // 2. Server presents cert signed by trusted CA but wrong SNI/hostname -> client MUST reject.
        let server_tls = Arc::new(build_mtls_server_tls(&client_pki));
        let acceptor = tokio_rustls::TlsAcceptor::from(server_tls);
        let tcp_listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = tcp_listener2.local_addr().unwrap();

        let srv2 = tokio::spawn(async move {
            if let Ok((stream, _)) = tcp_listener2.accept().await {
                let _ = acceptor.accept(stream).await;
            }
        });

        let wrong_sni_cfg = TunnelConfig::new(
            addr2,
            "wrong-hostname.invalid",
            client_pki.ca_pem,
            client_pki.client_cert_pem,
            client_pki.client_key_pem,
        );
        assert!(
            TunnelTransport::connect_tcp_yamux(&wrong_sni_cfg)
                .await
                .is_err(),
            "client must reject server certificate with mismatched hostname"
        );
        let _ = srv2.await;
    }

    #[tokio::test]
    async fn tcp_yamux_negotiates_tls12_plus() {
        let pki = generate_test_pki();
        let server_tls = Arc::new(build_mtls_server_tls(&pki));
        let acceptor = tokio_rustls::TlsAcceptor::from(server_tls);
        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp_listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (stream, _) = tcp_listener.accept().await.unwrap();
            let tls = acceptor.accept(stream).await.unwrap();
            tls.get_ref().1.protocol_version()
        });

        let cfg = TunnelConfig::new(
            addr,
            "localhost",
            pki.ca_pem,
            pki.client_cert_pem,
            pki.client_key_pem,
        );
        let transport = TunnelTransport::connect_tcp_yamux(&cfg)
            .await
            .expect("valid TLS 1.2+ connection succeeds");
        let negotiated = srv.await.unwrap();
        assert!(
            matches!(
                negotiated,
                Some(rustls::ProtocolVersion::TLSv1_3) | Some(rustls::ProtocolVersion::TLSv1_2)
            ),
            "expected TLS 1.2+ negotiated version, got {negotiated:?}"
        );
        transport.close().await;
    }

    #[test]
    fn validate_tunnel_config_rejects_invalid_server_name_and_timeouts() {
        let pki = generate_test_pki();
        let base = TunnelConfig::new(
            "127.0.0.1:4433".parse().unwrap(),
            "agent.intermind.local",
            pki.ca_pem,
            pki.client_cert_pem,
            pki.client_key_pem,
        );
        assert!(validate_tunnel_config(&base).is_ok());

        for bad_name in [
            "",
            " ",
            "agent intermind.local",
            "agent.intermind.local\n",
            "agent.intermind.local\0",
            "agent.intermind.local\t",
            "bad/name.local",
            "bad..host",
        ] {
            let mut cfg = base.clone();
            cfg.server_name = bad_name.to_string();
            assert!(
                matches!(
                    validate_tunnel_config(&cfg),
                    Err(TunnelError::InvalidServerName(_))
                ),
                "expected InvalidServerName for {bad_name:?}"
            );
            assert!(matches!(
                build_rustls_client_config(&cfg),
                Err(TunnelError::InvalidServerName(_))
            ));
        }

        let mut zero_connect = base.clone();
        zero_connect.quic_connect_timeout = Duration::ZERO;
        assert!(matches!(
            validate_tunnel_config(&zero_connect),
            Err(TunnelError::TlsConfig(_))
        ));

        let mut zero_idle = base.clone();
        zero_idle.max_idle_timeout = Duration::ZERO;
        assert!(matches!(
            validate_tunnel_config(&zero_idle),
            Err(TunnelError::TlsConfig(_))
        ));

        let mut eq_keepalive = base.clone();
        eq_keepalive.keep_alive_interval = eq_keepalive.max_idle_timeout;
        assert!(matches!(
            validate_tunnel_config(&eq_keepalive),
            Err(TunnelError::TlsConfig(_))
        ));

        let mut gt_keepalive = base;
        gt_keepalive.keep_alive_interval = gt_keepalive.max_idle_timeout + Duration::from_secs(1);
        assert!(matches!(
            validate_tunnel_config(&gt_keepalive),
            Err(TunnelError::TlsConfig(_))
        ));
    }
}
