use std::env;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use biscuit_auth::PublicKey;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{watch, Semaphore};
use tonic::transport::Server;
use tonic::{Request, Response, Status};

use intermind_guard::biscuit::verify_biscuit_now;
use intermind_guard::proto::guard_service_server::{GuardService, GuardServiceServer};
use intermind_guard::proto::{
    PolicyViolation as ProtoPolicyViolation, RedactTextRequest, RedactTextResponse,
    RedactionEntry as ProtoRedactionEntry, ValidateShellRequest, ValidateShellResponse,
    ValidateSqlRequest, ValidateSqlResponse, VerifyBiscuitRequest, VerifyBiscuitResponse,
};
use intermind_guard::{
    validate_shell, validate_sql, GuardPolicy, PolicyViolation, RedactionEntry, Redactor,
};

/// Maximum accepted HTTP request body size for the JSON guard bridge (256 KiB).
pub(crate) const MAX_HTTP_BODY_BYTES: usize = 256 * 1024;
/// Maximum accepted HTTP request header section size (16 KiB).
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
/// Per-connection HTTP read/write timeout.
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Default maximum concurrent HTTP bridge requests.
const DEFAULT_HTTP_MAX_CONCURRENCY: usize = 64;
/// Maximum concurrent HTTP 503 overload rejection tasks spawned when saturated.
const MAX_HTTP_OVERLOAD_REJECTION_TASKS: usize = 16;
/// Maximum concurrent gRPC RPCs per HTTP/2 connection.
const GRPC_CONCURRENCY_LIMIT_PER_CONNECTION: usize = 64;
/// HTTP/2 keepalive ping interval for gRPC servers.
const GRPC_HTTP2_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
/// HTTP/2 keepalive timeout for gRPC servers.
const GRPC_HTTP2_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum number of HTTP request headers accepted per request (RFC 9112 DoS bound).
const MAX_HTTP_HEADERS: usize = 64;

#[derive(Default)]
struct GuardMetrics {
    shell_total: AtomicU64,
    shell_denied: AtomicU64,
    sql_total: AtomicU64,
    sql_denied: AtomicU64,
    redact_total: AtomicU64,
    biscuit_total: AtomicU64,
    biscuit_denied: AtomicU64,
    auth_rejected_total: AtomicU64,
    inflight_requests: AtomicU64,
}

impl GuardMetrics {
    fn render_prometheus(&self) -> String {
        let shell_total = self.shell_total.load(Ordering::Relaxed);
        let shell_denied = self.shell_denied.load(Ordering::Relaxed);
        let sql_total = self.sql_total.load(Ordering::Relaxed);
        let sql_denied = self.sql_denied.load(Ordering::Relaxed);
        let redact_total = self.redact_total.load(Ordering::Relaxed);
        let biscuit_total = self.biscuit_total.load(Ordering::Relaxed);
        let biscuit_denied = self.biscuit_denied.load(Ordering::Relaxed);
        let auth_rejected = self.auth_rejected_total.load(Ordering::Relaxed);
        let inflight = self.inflight_requests.load(Ordering::Relaxed);

        format!(
            "# HELP intermind_guard_requests_total Total guard validation requests by endpoint.\n\
# TYPE intermind_guard_requests_total counter\n\
intermind_guard_requests_total{{endpoint=\"shell\"}} {shell_total}\n\
intermind_guard_requests_total{{endpoint=\"sql\"}} {sql_total}\n\
intermind_guard_requests_total{{endpoint=\"redact\"}} {redact_total}\n\
intermind_guard_requests_total{{endpoint=\"biscuit\"}} {biscuit_total}\n\
# HELP intermind_guard_denied_total Total guard requests denied by policy or verification.\n\
# TYPE intermind_guard_denied_total counter\n\
intermind_guard_denied_total{{endpoint=\"shell\"}} {shell_denied}\n\
intermind_guard_denied_total{{endpoint=\"sql\"}} {sql_denied}\n\
intermind_guard_denied_total{{endpoint=\"biscuit\"}} {biscuit_denied}\n\
# HELP intermind_guard_auth_rejected_total Total HTTP requests rejected due to missing or invalid bearer auth.\n\
# TYPE intermind_guard_auth_rejected_total counter\n\
intermind_guard_auth_rejected_total {auth_rejected}\n\
# HELP intermind_guard_inflight_requests Current number of in-flight guard requests.\n\
# TYPE intermind_guard_inflight_requests gauge\n\
intermind_guard_inflight_requests {inflight}\n"
        )
    }
}

struct InflightGuard(Arc<GuardMetrics>);

impl InflightGuard {
    fn enter(metrics: Arc<GuardMetrics>) -> Self {
        metrics.inflight_requests.fetch_add(1, Ordering::Relaxed);
        Self(metrics)
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.0.inflight_requests.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Clone)]
struct GuardState {
    policy: Arc<GuardPolicy>,
    hmac_key: Arc<Vec<u8>>,
    biscuit_public_key: Option<PublicKey>,
    allow_request_biscuit_pubkey: bool,
    allow_non_readonly_sql: bool,
    api_token: Option<Arc<Vec<u8>>>,
    http_semaphore: Arc<Semaphore>,
    overload_semaphore: Arc<Semaphore>,
    metrics: Arc<GuardMetrics>,
}

impl GuardState {
    fn check_shell(&self, command: &str) -> intermind_guard::ShellValidationResult {
        self.metrics.shell_total.fetch_add(1, Ordering::Relaxed);
        let res = validate_shell(command, &self.policy.shell);
        if !res.allowed {
            self.metrics.shell_denied.fetch_add(1, Ordering::Relaxed);
        }
        res
    }

    fn check_sql(
        &self,
        sql: &str,
        dialect: &str,
        requested_readonly: bool,
    ) -> intermind_guard::SqlValidationResult {
        self.metrics.sql_total.fetch_add(1, Ordering::Relaxed);
        let readonly_only = effective_readonly_only(requested_readonly, self.allow_non_readonly_sql);
        let res = validate_sql(sql, dialect, readonly_only, &self.policy.sql);
        if !res.allowed {
            self.metrics.sql_denied.fetch_add(1, Ordering::Relaxed);
        }
        res
    }

    fn redact(&self, text: &str, workspace_id: &str) -> intermind_guard::RedactionResult {
        self.metrics.redact_total.fetch_add(1, Ordering::Relaxed);
        let mut session_key = self.hmac_key.as_ref().clone();
        if !workspace_id.is_empty() {
            session_key.push(b':');
            session_key.extend_from_slice(workspace_id.as_bytes());
        }
        let redactor = Redactor::new(session_key, self.policy.redaction.clone());
        redactor.redact(text)
    }

    fn resolve_biscuit_pubkey(
        &self,
        request_pubkey_hex: Option<&str>,
    ) -> Result<PublicKey, String> {
        if let Some(ref pub_key) = self.biscuit_public_key {
            return Ok(*pub_key);
        }
        if self.allow_request_biscuit_pubkey {
            if let Some(raw) = request_pubkey_hex {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    let bytes = hex::decode(trimmed)
                        .map_err(|e| format!("invalid root_public_key_hex: {e}"))?;
                    return PublicKey::from_bytes(&bytes)
                        .map_err(|e| format!("invalid Ed25519 root public key: {e}"));
                }
            }
            return Err(
                "INTERMIND_GUARD_BISCUIT_PUBKEY_HEX is not configured and root_public_key_hex was not provided"
                    .to_string(),
            );
        }
        Err("INTERMIND_GUARD_BISCUIT_PUBKEY_HEX is not configured".to_string())
    }

    fn verify_biscuit_request(
        &self,
        token_b64: &str,
        workspace_id: &str,
        resource_urn: &str,
        operation: &str,
        request_pubkey_hex: Option<&str>,
    ) -> HttpGuardBiscuitVerifyResponse {
        self.metrics.biscuit_total.fetch_add(1, Ordering::Relaxed);
        let start = std::time::Instant::now();
        let pub_key = match self.resolve_biscuit_pubkey(request_pubkey_hex) {
            Ok(pk) => pk,
            Err(reason) => {
                self.metrics.biscuit_denied.fetch_add(1, Ordering::Relaxed);
                return HttpGuardBiscuitVerifyResponse {
                    valid: false,
                    reason,
                    verify_latency_us: start.elapsed().as_micros() as u64,
                };
            }
        };
        // Always use server wall-clock for Biscuit expiration verification; never trust client clock.
        let res = verify_biscuit_now(token_b64, &pub_key, workspace_id, resource_urn, operation);
        if !res.valid {
            self.metrics.biscuit_denied.fetch_add(1, Ordering::Relaxed);
        }
        HttpGuardBiscuitVerifyResponse {
            valid: res.valid,
            reason: res.reason,
            verify_latency_us: start.elapsed().as_micros() as u64,
        }
    }
}

struct GuardServiceImpl {
    state: GuardState,
}

impl GuardServiceImpl {
    fn authorize_grpc<T>(&self, request: &Request<T>) -> Result<(), Status> {
        if let Some(ref expected) = self.state.api_token {
            let auth_header = request
                .metadata()
                .get("authorization")
                .and_then(|v| v.to_str().ok());
            if !verify_bearer_auth(expected.as_slice(), auth_header) {
                self.state
                    .metrics
                    .auth_rejected_total
                    .fetch_add(1, Ordering::Relaxed);
                return Err(Status::unauthenticated("missing or invalid bearer token"));
            }
        }
        Ok(())
    }
}

#[tonic::async_trait]
impl GuardService for GuardServiceImpl {
    async fn validate_shell(
        &self,
        request: Request<ValidateShellRequest>,
    ) -> Result<Response<ValidateShellResponse>, Status> {
        self.authorize_grpc(&request)?;
        let _inflight = InflightGuard::enter(Arc::clone(&self.state.metrics));
        let req = request.into_inner();
        let res = self.state.check_shell(&req.command);
        Ok(Response::new(ValidateShellResponse {
            allowed: res.allowed,
            violations: res
                .violations
                .into_iter()
                .map(|v| ProtoPolicyViolation {
                    rule_id: v.rule_id,
                    message: v.message,
                    token: v.token,
                })
                .collect(),
            detected_binaries: res.detected_binaries,
        }))
    }

    async fn validate_sql(
        &self,
        request: Request<ValidateSqlRequest>,
    ) -> Result<Response<ValidateSqlResponse>, Status> {
        self.authorize_grpc(&request)?;
        let _inflight = InflightGuard::enter(Arc::clone(&self.state.metrics));
        let req = request.into_inner();
        let res = self
            .state
            .check_sql(&req.sql, &req.dialect, req.readonly_only);
        Ok(Response::new(ValidateSqlResponse {
            allowed: res.allowed,
            normalized_sql: res.normalized_sql,
            violations: res
                .violations
                .into_iter()
                .map(|v| ProtoPolicyViolation {
                    rule_id: v.rule_id,
                    message: v.message,
                    token: v.token,
                })
                .collect(),
            limit_enforced: res.limit_enforced,
        }))
    }

    async fn redact_text(
        &self,
        request: Request<RedactTextRequest>,
    ) -> Result<Response<RedactTextResponse>, Status> {
        self.authorize_grpc(&request)?;
        let _inflight = InflightGuard::enter(Arc::clone(&self.state.metrics));
        let req = request.into_inner();
        let res = self.state.redact(&req.text, &req.workspace_id);
        Ok(Response::new(RedactTextResponse {
            redacted_text: res.redacted_text,
            entries: res
                .entries
                .into_iter()
                .map(|e| ProtoRedactionEntry {
                    placeholder: e.placeholder,
                    category: e.category,
                })
                .collect(),
            contains_secrets: res.contains_secrets,
        }))
    }

    async fn verify_biscuit(
        &self,
        request: Request<VerifyBiscuitRequest>,
    ) -> Result<Response<VerifyBiscuitResponse>, Status> {
        self.authorize_grpc(&request)?;
        let _inflight = InflightGuard::enter(Arc::clone(&self.state.metrics));
        self.state
            .metrics
            .biscuit_total
            .fetch_add(1, Ordering::Relaxed);
        let req = request.into_inner();
        let Some(ref pub_key) = self.state.biscuit_public_key else {
            self.state
                .metrics
                .biscuit_denied
                .fetch_add(1, Ordering::Relaxed);
            return Ok(Response::new(VerifyBiscuitResponse {
                valid: false,
                reason: "INTERMIND_GUARD_BISCUIT_PUBKEY is not configured".to_string(),
                error_code: "IM_AUTH_BISCUIT_INVALID".to_string(),
                attenuation_depth: 0,
            }));
        };
        let token_b64 = req.biscuit.map(|b| b.token_b64).unwrap_or_default();
        // Always use server wall-clock for Biscuit expiration verification; ignore client-supplied time.
        let res = verify_biscuit_now(
            &token_b64,
            pub_key,
            &req.workspace_id,
            &req.resource_urn,
            &req.operation,
        );
        if !res.valid {
            self.state
                .metrics
                .biscuit_denied
                .fetch_add(1, Ordering::Relaxed);
        }
        Ok(Response::new(VerifyBiscuitResponse {
            valid: res.valid,
            reason: res.reason,
            error_code: res.error_code,
            attenuation_depth: res.attenuation_depth,
        }))
    }
}

// ---------------------------------------------------------------------------
// Lightweight HTTP/1.1 JSON Guard Bridge (matches Go RemoteGuardClient)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct HttpGuardShellRequest {
    command: String,
    #[serde(default)]
    #[allow(dead_code)]
    workspace_id: String,
}

fn default_dialect() -> String {
    "generic".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct HttpGuardSqlRequest {
    sql: String,
    #[serde(default = "default_dialect")]
    dialect: String,
    #[serde(default)]
    #[allow(dead_code)]
    workspace_id: String,
    #[serde(default = "default_true")]
    readonly_only: bool,
}

#[derive(Debug, Deserialize)]
struct HttpGuardRedactRequest {
    text: String,
    #[serde(default)]
    workspace_id: String,
}

#[derive(Debug, Deserialize)]
struct HttpGuardBiscuitVerifyRequest {
    token_b64: String,
    workspace_id: String,
    resource_urn: String,
    operation: String,
    #[serde(default)]
    root_public_key_hex: Option<String>,
}

#[derive(Debug, Serialize)]
struct HttpGuardBiscuitVerifyResponse {
    valid: bool,
    reason: String,
    verify_latency_us: u64,
}

#[derive(Debug, Serialize)]
struct HttpGuardViolation {
    rule_id: String,
    message: String,
    token: String,
}

impl From<PolicyViolation> for HttpGuardViolation {
    fn from(v: PolicyViolation) -> Self {
        Self {
            rule_id: v.rule_id,
            message: v.message,
            token: v.token,
        }
    }
}

#[derive(Debug, Serialize)]
struct HttpGuardValidationResponse {
    allowed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    violations: Vec<HttpGuardViolation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    normalized_sql: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limit_enforced: Option<bool>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    detected_binaries: Vec<String>,
}

#[derive(Debug, Serialize)]
struct HttpGuardRedactResponse {
    redacted_text: String,
    contains_secrets: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    entries: Vec<RedactionEntry>,
}

#[derive(Debug, Serialize)]
struct HttpErrorResponse {
    error: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HttpListenAddr {
    Tcp(SocketAddr),
    #[cfg_attr(not(unix), allow(dead_code))]
    Unix(String),
}

fn parse_http_listen_addr(raw: &str) -> Result<HttpListenAddr, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("INTERMIND_GUARD_HTTP_ADDR is empty".to_string());
    }
    if let Some(uds_path) = trimmed.strip_prefix("unix://") {
        if uds_path.is_empty() {
            return Err("unix:// HTTP address must include a socket path".to_string());
        }
        return Ok(HttpListenAddr::Unix(uds_path.to_string()));
    }
    let host_port = trimmed.strip_prefix("tcp://").unwrap_or(trimmed);
    let addr: SocketAddr = host_port.parse().map_err(|e| {
        format!("invalid INTERMIND_GUARD_HTTP_ADDR '{trimmed}' (expected host:port, tcp://host:port, or unix:///path): {e}")
    })?;
    Ok(HttpListenAddr::Tcp(addr))
}

fn format_denial_reason(violations: &[PolicyViolation], fallback: &str) -> String {
    if violations.is_empty() {
        return fallback.to_string();
    }
    violations
        .iter()
        .map(|v| {
            let msg = v.message.trim();
            if v.rule_id.is_empty() {
                msg.to_string()
            } else {
                format!("{}: {msg}", v.rule_id)
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

struct HttpResponse {
    status_code: u16,
    reason_phrase: &'static str,
    content_type: &'static str,
    body: Vec<u8>,
}

impl HttpResponse {
    fn json<T: Serialize>(status_code: u16, reason_phrase: &'static str, payload: &T) -> Self {
        let body = serde_json::to_vec(payload)
            .unwrap_or_else(|_| br#"{"error":"serialization failed"}"#.to_vec());
        Self {
            status_code,
            reason_phrase,
            content_type: "application/json",
            body,
        }
    }

    fn text(
        status_code: u16,
        reason_phrase: &'static str,
        content_type: &'static str,
        body: String,
    ) -> Self {
        Self {
            status_code,
            reason_phrase,
            content_type,
            body: body.into_bytes(),
        }
    }

    fn error(status_code: u16, reason_phrase: &'static str, message: impl Into<String>) -> Self {
        Self::json(
            status_code,
            reason_phrase,
            &HttpErrorResponse {
                error: message.into(),
            },
        )
    }

    async fn write_to<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> std::io::Result<()> {
        let header = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
            self.status_code,
            self.reason_phrase,
            self.content_type,
            self.body.len()
        );
        writer.write_all(header.as_bytes()).await?;
        writer.write_all(&self.body).await?;
        writer.flush().await
    }
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    authorization: Option<String>,
    body: Vec<u8>,
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn verify_bearer_auth(expected_token: &[u8], auth_header: Option<&str>) -> bool {
    let Some(header) = auth_header else {
        return false;
    };
    let trimmed = header.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() < 7 || !bytes[..7].eq_ignore_ascii_case(b"bearer ") {
        return false;
    }
    let Some(rest) = trimmed.get(7..) else {
        return false;
    };
    let provided = rest.trim();
    if provided.is_empty() {
        return false;
    }
    constant_time_eq(provided.as_bytes(), expected_token)
}

fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

async fn read_http_request<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<ParsedHttpRequest, HttpResponse> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(HttpResponse::error(
                431,
                "Request Header Fields Too Large",
                "HTTP request headers exceed 16 KiB limit",
            ));
        }
        let n = reader.read(&mut chunk).await.map_err(|_| {
            HttpResponse::error(400, "Bad Request", "failed to read HTTP request")
        })?;
        if n == 0 {
            return Err(HttpResponse::error(
                400,
                "Bad Request",
                "unexpected EOF while reading HTTP headers",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_HTTP_HEADER_BYTES && find_header_end(&buf).is_none() {
            return Err(HttpResponse::error(
                431,
                "Request Header Fields Too Large",
                "HTTP request headers exceed 16 KiB limit",
            ));
        }
    };

    let header_bytes = &buf[..header_end];
    let body_prefix = &buf[header_end + 4..];

    let header_str = std::str::from_utf8(header_bytes).map_err(|_| {
        HttpResponse::error(400, "Bad Request", "HTTP headers must be valid UTF-8")
    })?;

    let mut lines = header_str.split("\r\n");
    let request_line = lines.next().ok_or_else(|| {
        HttpResponse::error(400, "Bad Request", "missing HTTP request line")
    })?;
    if request_line.contains('\r') || request_line.contains('\n') {
        return Err(HttpResponse::error(
            400,
            "Bad Request",
            "stray CR or LF in HTTP request line",
        ));
    }
    let mut parts = request_line.split(' ');
    let method = parts
        .next()
        .filter(|s| !s.is_empty() && !s.bytes().any(|b| b.is_ascii_control()))
        .ok_or_else(|| HttpResponse::error(400, "Bad Request", "invalid or missing HTTP method"))?;
    let raw_target = parts
        .next()
        .filter(|s| !s.is_empty() && !s.bytes().any(|b| b.is_ascii_control()))
        .ok_or_else(|| HttpResponse::error(400, "Bad Request", "invalid or missing HTTP target"))?;
    let version = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| HttpResponse::error(400, "Bad Request", "missing HTTP version"))?;
    if parts.next().is_some() {
        return Err(HttpResponse::error(
            400,
            "Bad Request",
            "unexpected extra tokens in HTTP request line",
        ));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(HttpResponse::error(
            505,
            "HTTP Version Not Supported",
            format!("unsupported HTTP version: {version}"),
        ));
    }

    let path = raw_target
        .split('?')
        .next()
        .unwrap_or(raw_target)
        .to_string();

    let mut header_count: usize = 0;
    let mut content_length: Option<usize> = None;
    let mut authorization: Option<String> = None;
    for line in lines {
        if line.contains('\r') || line.contains('\n') {
            return Err(HttpResponse::error(
                400,
                "Bad Request",
                "stray CR or LF in HTTP header line",
            ));
        }
        if line.is_empty() {
            continue;
        }
        header_count += 1;
        if header_count > MAX_HTTP_HEADERS {
            return Err(HttpResponse::error(
                431,
                "Request Header Fields Too Large",
                format!("HTTP request exceeds maximum of {MAX_HTTP_HEADERS} headers"),
            ));
        }
        let (name, value) = line.split_once(':').ok_or_else(|| {
            HttpResponse::error(400, "Bad Request", "malformed HTTP header line")
        })?;
        if name.is_empty() || !name.bytes().all(is_http_tchar) {
            return Err(HttpResponse::error(
                400,
                "Bad Request",
                "invalid HTTP header name",
            ));
        }
        let name_lc = name.to_ascii_lowercase();
        let val = value.trim();
        if name_lc == "transfer-encoding" {
            return Err(HttpResponse::error(
                411,
                "Length Required",
                "Transfer-Encoding is not supported; send explicit Content-Length",
            ));
        }
        if name_lc == "authorization" {
            if authorization.is_some() {
                return Err(HttpResponse::error(
                    400,
                    "Bad Request",
                    "duplicate Authorization header",
                ));
            }
            authorization = Some(val.to_string());
        }
        if name_lc == "content-length" {
            if content_length.is_some() {
                return Err(HttpResponse::error(
                    400,
                    "Bad Request",
                    "duplicate Content-Length header",
                ));
            }
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(HttpResponse::error(
                    400,
                    "Bad Request",
                    "invalid Content-Length header",
                ));
            }
            let parsed = val.parse::<usize>().map_err(|_| {
                HttpResponse::error(400, "Bad Request", "invalid Content-Length header")
            })?;
            content_length = Some(parsed);
        }
    }

    let expected_len = content_length.unwrap_or(0);
    if expected_len > MAX_HTTP_BODY_BYTES {
        return Err(HttpResponse::error(
            413,
            "Payload Too Large",
            format!("request body exceeds maximum of {MAX_HTTP_BODY_BYTES} bytes"),
        ));
    }

    if body_prefix.len() > expected_len {
        return Err(HttpResponse::error(
            400,
            "Bad Request",
            "request body exceeds declared Content-Length",
        ));
    }

    let mut body = Vec::with_capacity(expected_len);
    let take_prefix = body_prefix.len().min(expected_len);
    body.extend_from_slice(&body_prefix[..take_prefix]);

    while body.len() < expected_len {
        let remaining = expected_len - body.len();
        let to_read = remaining.min(chunk.len());
        let n = reader.read(&mut chunk[..to_read]).await.map_err(|_| {
            HttpResponse::error(400, "Bad Request", "failed to read HTTP request body")
        })?;
        if n == 0 {
            return Err(HttpResponse::error(
                400,
                "Bad Request",
                "unexpected EOF while reading HTTP request body",
            ));
        }
        body.extend_from_slice(&chunk[..n]);
    }

    Ok(ParsedHttpRequest {
        method: method.to_string(),
        path,
        authorization,
        body,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn dispatch_http_request(state: &GuardState, req: &ParsedHttpRequest) -> HttpResponse {
    let method = req.method.as_str();
    let path = req.path.as_str();
    let body = req.body.as_slice();

    if path == "/healthz" {
        return match method {
            "GET" => HttpResponse::json(200, "OK", &serde_json::json!({ "status": "ok" })),
            _ => HttpResponse::error(
                405,
                "Method Not Allowed",
                format!("method {method} not allowed for {path}"),
            ),
        };
    }

    if path == "/metrics" {
        return match method {
            "GET" => HttpResponse::text(
                200,
                "OK",
                "text/plain; version=0.0.4; charset=utf-8",
                state.metrics.render_prometheus(),
            ),
            _ => HttpResponse::error(
                405,
                "Method Not Allowed",
                format!("method {method} not allowed for {path}"),
            ),
        };
    }

    if let Some(ref expected_token) = state.api_token {
        if !verify_bearer_auth(expected_token.as_slice(), req.authorization.as_deref()) {
            state
                .metrics
                .auth_rejected_total
                .fetch_add(1, Ordering::Relaxed);
            return HttpResponse::error(
                401,
                "Unauthorized",
                "missing or invalid Authorization bearer token",
            );
        }
    }

    match (method, path) {
        ("POST", "/v1/guard/shell") => {
            let req: HttpGuardShellRequest = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => {
                    return HttpResponse::error(
                        400,
                        "Bad Request",
                        format!("invalid shell guard JSON: {e}"),
                    );
                }
            };
            let res = state.check_shell(&req.command);
            let reason = if res.allowed {
                None
            } else {
                Some(format_denial_reason(
                    &res.violations,
                    "blocked by intermind-guard shell policy",
                ))
            };
            HttpResponse::json(
                200,
                "OK",
                &HttpGuardValidationResponse {
                    allowed: res.allowed,
                    reason,
                    violations: res.violations.into_iter().map(Into::into).collect(),
                    normalized_sql: None,
                    limit_enforced: None,
                    detected_binaries: res.detected_binaries,
                },
            )
        }
        ("POST", "/v1/guard/sql") => {
            let req: HttpGuardSqlRequest = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => {
                    return HttpResponse::error(
                        400,
                        "Bad Request",
                        format!("invalid sql guard JSON: {e}"),
                    );
                }
            };
            let res = state.check_sql(&req.sql, &req.dialect, req.readonly_only);
            let reason = if res.allowed {
                None
            } else {
                Some(format_denial_reason(
                    &res.violations,
                    "blocked by intermind-guard sql policy",
                ))
            };
            HttpResponse::json(
                200,
                "OK",
                &HttpGuardValidationResponse {
                    allowed: res.allowed,
                    reason,
                    violations: res.violations.into_iter().map(Into::into).collect(),
                    normalized_sql: Some(res.normalized_sql),
                    limit_enforced: Some(res.limit_enforced),
                    detected_binaries: Vec::new(),
                },
            )
        }
        ("POST", "/v1/guard/redact") => {
            let req: HttpGuardRedactRequest = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => {
                    return HttpResponse::error(
                        400,
                        "Bad Request",
                        format!("invalid redact guard JSON: {e}"),
                    );
                }
            };
            let res = state.redact(&req.text, &req.workspace_id);
            HttpResponse::json(
                200,
                "OK",
                &HttpGuardRedactResponse {
                    redacted_text: res.redacted_text,
                    contains_secrets: res.contains_secrets,
                    entries: res.entries,
                },
            )
        }
        ("POST", "/v1/guard/biscuit/verify") => {
            let req: HttpGuardBiscuitVerifyRequest = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => {
                    return HttpResponse::error(
                        400,
                        "Bad Request",
                        format!("invalid biscuit verify JSON: {e}"),
                    );
                }
            };
            let resp = state.verify_biscuit_request(
                &req.token_b64,
                &req.workspace_id,
                &req.resource_urn,
                &req.operation,
                req.root_public_key_hex.as_deref(),
            );
            HttpResponse::json(200, "OK", &resp)
        }
        (_, "/healthz")
        | (_, "/v1/guard/shell")
        | (_, "/v1/guard/sql")
        | (_, "/v1/guard/redact")
        | (_, "/v1/guard/biscuit/verify") => HttpResponse::error(
            405,
            "Method Not Allowed",
            format!("method {method} not allowed for {path}"),
        ),
        _ => HttpResponse::error(404, "Not Found", format!("unknown route: {path}")),
    }
}

async fn handle_http_stream<S>(mut stream: S, state: GuardState)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let _inflight = InflightGuard::enter(Arc::clone(&state.metrics));
    let resp = match tokio::time::timeout(HTTP_IO_TIMEOUT, read_http_request(&mut stream)).await {
        Ok(Ok(req)) => dispatch_http_request(&state, &req),
        Ok(Err(err_resp)) => err_resp,
        Err(_) => HttpResponse::error(408, "Request Timeout", "timed out reading HTTP request"),
    };
    let _ = tokio::time::timeout(HTTP_IO_TIMEOUT, resp.write_to(&mut stream)).await;
    let _ = tokio::time::timeout(Duration::from_millis(200), stream.shutdown()).await;
    // Drain bounded unread body bytes after early error responses (e.g. 413) so the kernel
    // sends a clean FIN rather than RST before the client reads the HTTP error payload.
    if resp.status_code >= 400 {
        let mut sink = [0u8; 8192];
        let mut drained = 0usize;
        const MAX_DRAIN_BYTES: usize = 1024 * 1024;
        let _ = tokio::time::timeout(Duration::from_millis(100), async {
            while drained < MAX_DRAIN_BYTES {
                match stream.read(&mut sink).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => drained += n,
                }
            }
        })
        .await;
    }
}

async fn spawn_bounded_http_stream<S>(mut stream: S, state: GuardState)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match state.http_semaphore.clone().try_acquire_owned() {
        Ok(permit) => {
            tokio::spawn(async move {
                let _permit = permit;
                handle_http_stream(stream, state).await;
            });
        }
        Err(_) => match state.overload_semaphore.clone().try_acquire_owned() {
            Ok(reject_permit) => {
                tokio::spawn(async move {
                    let _reject_permit = reject_permit;
                    let resp = HttpResponse::error(
                        503,
                        "Service Unavailable",
                        "guard HTTP concurrency limit exceeded",
                    );
                    let _ = tokio::time::timeout(
                        Duration::from_millis(500),
                        resp.write_to(&mut stream),
                    )
                    .await;
                    let _ = tokio::time::timeout(Duration::from_millis(100), stream.shutdown()).await;
                });
            }
            Err(_) => {
                // Overload rejection pool saturated; drop immediately to bound spawned tasks.
                drop(stream);
            }
        },
    }
}

async fn serve_http_tcp(
    listener: TcpListener,
    state: GuardState,
    mut shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<()> {
    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        spawn_bounded_http_stream(stream, state.clone()).await;
                    }
                    Err(e) => {
                        eprintln!("intermind-guard HTTP accept error: {e}");
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
async fn serve_http_unix(
    listener: tokio::net::UnixListener,
    state: GuardState,
    mut shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<()> {
    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        spawn_bounded_http_stream(stream, state.clone()).await;
                    }
                    Err(e) => {
                        eprintln!("intermind-guard HTTP UDS accept error: {e}");
                    }
                }
            }
        }
    }
    Ok(())
}

/// Fail-closed server-side `readonly_only` enforcement: defaults to `true` even if
/// the caller asks for `false`, unless the operator explicitly opted in.
pub(crate) fn effective_readonly_only(
    requested_readonly: bool,
    server_allow_non_readonly: bool,
) -> bool {
    if server_allow_non_readonly {
        requested_readonly
    } else {
        true
    }
}

/// Returns `true` when `INTERMIND_ENV` denotes a production deployment
/// (`"production"` or `"prod"`, trimmed and ASCII case-insensitive).
pub(crate) fn is_production_env(raw: &str) -> bool {
    matches!(raw.trim().to_ascii_lowercase().as_str(), "production" | "prod")
}

/// Validate that production secrets meet minimum length, non-placeholder, and entropy
/// requirements when `INTERMIND_ENV` is `"production"` or `"prod"` (case-insensitive),
/// and reject `INTERMIND_DEV_ALLOW_REQUEST_PUBKEY=true` in production mode.
#[cfg(test)]
pub(crate) fn validate_production_secrets(
    env_mode: &str,
    api_token: &str,
    hmac_key: &str,
) -> Result<(), String> {
    validate_production_secrets_with_flags(
        env_mode,
        api_token,
        hmac_key,
        parse_env_bool("INTERMIND_DEV_ALLOW_REQUEST_PUBKEY"),
    )
}

pub(crate) fn validate_production_secrets_with_flags(
    env_mode: &str,
    api_token: &str,
    hmac_key: &str,
    allow_request_biscuit_pubkey: bool,
) -> Result<(), String> {
    if !is_production_env(env_mode) {
        return Ok(());
    }
    if allow_request_biscuit_pubkey {
        return Err(
            "INTERMIND_DEV_ALLOW_REQUEST_PUBKEY=true is forbidden in production mode".to_string(),
        );
    }
    validate_secret_strength("INTERMIND_GUARD_API_TOKEN", api_token)?;
    validate_secret_strength("INTERMIND_GUARD_HMAC_KEY", hmac_key)?;
    let decoded_hmac_key = resolve_hmac_key(Some(hmac_key), false)?;
    if decoded_hmac_key.len() < 32 {
        return Err(format!(
            "INTERMIND_GUARD_HMAC_KEY must decode to at least 32 bytes in production mode (got {} decoded bytes)",
            decoded_hmac_key.len()
        ));
    }
    Ok(())
}

fn validate_secret_strength(name: &str, raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!(
            "{name} must be set and non-empty in production mode"
        ));
    }
    if trimmed.len() < 32 {
        return Err(format!(
            "{name} must be at least 32 bytes in production mode (got {} bytes)",
            trimmed.len()
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    const PLACEHOLDER_PATTERNS: &[&str] = &[
        "replace_with",
        "changeme",
        "example",
        "dev_only",
        "default_",
        "placeholder",
    ];
    for pat in PLACEHOLDER_PATTERNS {
        if lower.contains(pat) {
            return Err(format!(
                "{name} must not contain placeholder substring '{pat}' in production mode"
            ));
        }
    }
    let distinct_chars: std::collections::HashSet<char> = trimmed.chars().collect();
    if distinct_chars.len() < 8 {
        return Err(format!(
            "{name} has insufficient entropy in production mode ({} distinct characters, minimum 8 required)",
            distinct_chars.len()
        ));
    }
    Ok(())
}

/// Fail-closed HMAC key loader: refuses to start if `INTERMIND_GUARD_HMAC_KEY` is missing
/// or empty unless `INTERMIND_DEV_ALLOW_EPHEMERAL_KEY=true` generates a random 32-byte key.
pub(crate) fn resolve_hmac_key(
    env_key: Option<&str>,
    allow_ephemeral_dev_key: bool,
) -> Result<Vec<u8>, String> {
    if let Some(raw) = env_key {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Ok(hex::decode(trimmed).unwrap_or_else(|_| trimmed.as_bytes().to_vec()));
        }
    }

    if allow_ephemeral_dev_key {
        let mut buf = vec![0u8; 32];
        getrandom::getrandom(&mut buf)
            .map_err(|e| format!("failed to generate ephemeral HMAC key via OS RNG: {e}"))?;
        eprintln!(
            "warning: INTERMIND_GUARD_HMAC_KEY unset; generated ephemeral 32-byte key (INTERMIND_DEV_ALLOW_EPHEMERAL_KEY=true)"
        );
        return Ok(buf);
    }

    Err(
        "INTERMIND_GUARD_HMAC_KEY must be set (or set INTERMIND_DEV_ALLOW_EPHEMERAL_KEY=true for local dev)"
            .to_string(),
    )
}

fn default_listen_addr() -> String {
    if cfg!(unix) {
        "unix:///tmp/intermind-guard.sock".to_string()
    } else {
        "tcp://127.0.0.1:50051".to_string()
    }
}

fn parse_biscuit_pubkey(raw: Option<&str>) -> Result<Option<PublicKey>, String> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let bytes = hex::decode(trimmed)
        .map_err(|e| format!("invalid INTERMIND_GUARD_BISCUIT_PUBKEY_HEX hex: {e}"))?;
    let pk = PublicKey::from_bytes(&bytes)
        .map_err(|e| format!("invalid INTERMIND_GUARD_BISCUIT_PUBKEY_HEX Ed25519 key: {e}"))?;
    Ok(Some(pk))
}

fn load_biscuit_pubkey() -> Result<Option<PublicKey>, String> {
    let raw = env::var("INTERMIND_GUARD_BISCUIT_PUBKEY_HEX")
        .or_else(|_| env::var("INTERMIND_GUARD_BISCUIT_PUBKEY"))
        .ok();
    parse_biscuit_pubkey(raw.as_deref())
}

fn resolve_max_concurrency(env_val: Option<&str>) -> usize {
    env_val
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_HTTP_MAX_CONCURRENCY)
}

fn load_api_token() -> Option<Arc<Vec<u8>>> {
    let raw = env::var("INTERMIND_GUARD_API_TOKEN").ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(Arc::new(trimmed.as_bytes().to_vec()))
    }
}

fn parse_env_bool(name: &str) -> bool {
    env::var(name)
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes"))
        .unwrap_or(false)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr = env::var("INTERMIND_GUARD_ADDR").unwrap_or_else(|_| default_listen_addr());
    let http_addr_env = env::var("INTERMIND_GUARD_HTTP_ADDR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let policy_path = env::var("INTERMIND_GUARD_POLICY")
        .unwrap_or_else(|_| "contracts/policies/guard-policy.yaml".to_string());

    // Fail-closed: refuse to start if policy file is missing or invalid YAML.
    let policy = Arc::new(GuardPolicy::from_file(&policy_path)?);

    let allow_non_readonly_sql = parse_env_bool("INTERMIND_GUARD_ALLOW_NON_READONLY_SQL");
    let allow_request_biscuit_pubkey = parse_env_bool("INTERMIND_DEV_ALLOW_REQUEST_PUBKEY");
    let env_mode = env::var("INTERMIND_ENV").unwrap_or_default();
    let env_api_token = env::var("INTERMIND_GUARD_API_TOKEN").unwrap_or_default();
    let env_hmac_key = env::var("INTERMIND_GUARD_HMAC_KEY").ok();
    validate_production_secrets_with_flags(
        &env_mode,
        &env_api_token,
        env_hmac_key.as_deref().unwrap_or_default(),
        allow_request_biscuit_pubkey,
    )?;

    let allow_ephemeral = parse_env_bool("INTERMIND_DEV_ALLOW_EPHEMERAL_KEY");
    let hmac_key = Arc::new(resolve_hmac_key(env_hmac_key.as_deref(), allow_ephemeral)?);

    let biscuit_public_key = load_biscuit_pubkey()?;
    let api_token = load_api_token();
    let max_concurrency =
        resolve_max_concurrency(env::var("INTERMIND_GUARD_MAX_CONCURRENCY").ok().as_deref());

    let state = GuardState {
        policy,
        hmac_key,
        biscuit_public_key,
        allow_request_biscuit_pubkey,
        allow_non_readonly_sql,
        api_token,
        http_semaphore: Arc::new(Semaphore::new(max_concurrency)),
        overload_semaphore: Arc::new(Semaphore::new(MAX_HTTP_OVERLOAD_REJECTION_TASKS)),
        metrics: Arc::new(GuardMetrics::default()),
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // Optional lightweight HTTP/1.1 JSON bridge for Go RemoteGuardClient.
    let http_task = if let Some(raw_http_addr) = http_addr_env {
        let parsed = parse_http_listen_addr(&raw_http_addr)?;
        let http_state = state.clone();
        let http_shutdown = shutdown_rx.clone();
        println!("intermind-guard HTTP/JSON bridge listening on {raw_http_addr}");
        match parsed {
            HttpListenAddr::Tcp(sock_addr) => {
                let listener = TcpListener::bind(sock_addr).await?;
                Some(tokio::spawn(async move {
                    let _ = serve_http_tcp(listener, http_state, http_shutdown).await;
                }))
            }
            HttpListenAddr::Unix(uds_path) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    use std::path::Path;
                    let path = Path::new(&uds_path);
                    if let Some(parent) = path.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    if path.exists() {
                        std::fs::remove_file(path)?;
                    }
                    let listener = tokio::net::UnixListener::bind(path)?;
                    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
                    let cleanup_path = path.to_path_buf();
                    Some(tokio::spawn(async move {
                        let _ = serve_http_unix(listener, http_state, http_shutdown).await;
                        let _ = std::fs::remove_file(cleanup_path);
                    }))
                }
                #[cfg(not(unix))]
                {
                    return Err(format!(
                        "unix:// HTTP transport ('{uds_path}') is not supported on this platform; use tcp://host:port"
                    )
                    .into());
                }
            }
        }
    } else {
        None
    };

    let svc = GuardServiceImpl { state };
    let grpc_shutdown = async move {
        shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    };

    println!("intermind-guard gRPC listening on {addr}");

    if let Some(uds_path) = addr.strip_prefix("unix://") {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            use std::path::Path;
            use tokio::net::UnixListener;
            use tokio_stream::wrappers::UnixListenerStream;

            let path = Path::new(uds_path);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            if path.exists() {
                std::fs::remove_file(path)?;
            }
            let uds = UnixListener::bind(path)?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
            let stream = UnixListenerStream::new(uds);
            Server::builder()
                .timeout(HTTP_IO_TIMEOUT)
                .concurrency_limit_per_connection(GRPC_CONCURRENCY_LIMIT_PER_CONNECTION)
                .http2_keepalive_interval(Some(GRPC_HTTP2_KEEPALIVE_INTERVAL))
                .http2_keepalive_timeout(Some(GRPC_HTTP2_KEEPALIVE_TIMEOUT))
                .add_service(GuardServiceServer::new(svc).max_decoding_message_size(MAX_HTTP_BODY_BYTES))
                .serve_with_incoming_shutdown(stream, grpc_shutdown)
                .await?;
            let _ = std::fs::remove_file(path);
        }
        #[cfg(not(unix))]
        {
            return Err(format!(
                "unix:// transport ('{uds_path}') is not supported on this platform; use tcp://host:port"
            )
            .into());
        }
    } else if let Some(tcp_addr) = addr.strip_prefix("tcp://") {
        let socket_addr: SocketAddr = tcp_addr.parse()?;
        Server::builder()
            .timeout(HTTP_IO_TIMEOUT)
            .concurrency_limit_per_connection(GRPC_CONCURRENCY_LIMIT_PER_CONNECTION)
            .http2_keepalive_interval(Some(GRPC_HTTP2_KEEPALIVE_INTERVAL))
            .http2_keepalive_timeout(Some(GRPC_HTTP2_KEEPALIVE_TIMEOUT))
            .add_service(GuardServiceServer::new(svc).max_decoding_message_size(MAX_HTTP_BODY_BYTES))
            .serve_with_shutdown(socket_addr, grpc_shutdown)
            .await?;
    } else {
        return Err(format!(
            "unsupported INTERMIND_GUARD_ADDR '{addr}'; expected unix:///path or tcp://host:port"
        )
        .into());
    }

    if let Some(task) = http_task {
        let _ = task.await;
    }

    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(err) => {
                eprintln!("warning: failed to install SIGTERM handler: {err}");
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration as ChronoDuration, Utc};
    use intermind_guard::biscuit::{attenuate_token, generate_keypair, mint_root_token};
    use tokio::net::TcpStream;

    fn test_state() -> GuardState {
        GuardState {
            policy: Arc::new(GuardPolicy::default()),
            hmac_key: Arc::new(vec![1u8; 32]),
            biscuit_public_key: None,
            allow_request_biscuit_pubkey: false,
            allow_non_readonly_sql: false,
            api_token: None,
            http_semaphore: Arc::new(Semaphore::new(DEFAULT_HTTP_MAX_CONCURRENCY)),
            overload_semaphore: Arc::new(Semaphore::new(MAX_HTTP_OVERLOAD_REJECTION_TASKS)),
            metrics: Arc::new(GuardMetrics::default()),
        }
    }

    async fn send_http_request_raw(
        addr: SocketAddr,
        method: &str,
        path: &str,
        body: Option<&str>,
        auth_header: Option<&str>,
    ) -> (u16, String, String) {
        let mut stream = TcpStream::connect(addr).await.expect("connect HTTP bridge");
        let payload = body.unwrap_or("");
        let auth_line = match auth_header {
            Some(h) => format!("Authorization: {h}\r\n"),
            None => String::new(),
        };
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth_line}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        stream.write_all(req.as_bytes()).await.expect("write request");
        stream.flush().await.expect("flush request");

        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.expect("read response");
        let resp_str = String::from_utf8(raw).expect("utf8 response");
        let (head, resp_body) = resp_str.split_once("\r\n\r\n").expect("split HTTP response");
        let status_line = head.lines().next().expect("status line");
        let code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .expect("status code token")
            .parse()
            .expect("numeric status code");
        (code, head.to_string(), resp_body.to_string())
    }

    async fn send_http_request_with_auth(
        addr: SocketAddr,
        method: &str,
        path: &str,
        body: Option<&str>,
        auth_header: Option<&str>,
    ) -> (u16, String) {
        let (code, _head, resp_body) =
            send_http_request_raw(addr, method, path, body, auth_header).await;
        (code, resp_body)
    }

    async fn send_http_request(
        addr: SocketAddr,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> (u16, String) {
        send_http_request_with_auth(addr, method, path, body, None).await
    }

    #[test]
    fn validate_production_secrets_enforces_strength_in_prod_and_bypasses_non_prod() {
        let strong_token = "9f8e7d6c5b4a39281706f5e4d3c2b1a0_guard_tok";
        let strong_hmac = "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef013579bdf2468ace0";

        // Valid 32+ byte high-entropy secrets succeed in production / prod (case-insensitive).
        for mode in ["production", "prod", "PRODUCTION", "Prod", "  production  "] {
            assert!(
                validate_production_secrets(mode, strong_token, strong_hmac).is_ok(),
                "expected strong secrets to pass in mode '{mode}'"
            );
        }

        // Empty secrets rejected in production.
        assert!(validate_production_secrets("production", "", strong_hmac).is_err());
        assert!(validate_production_secrets("production", "   ", strong_hmac).is_err());
        assert!(validate_production_secrets("prod", strong_token, "").is_err());

        // Short (<32 byte) secrets rejected in production.
        let short_secret = "aB3$eF7*iJ1@mN5!qR9^uV2&yZ6(012"; // 31 bytes
        assert_eq!(short_secret.len(), 31);
        assert!(validate_production_secrets("production", short_secret, strong_hmac).is_err());
        assert!(validate_production_secrets("prod", strong_token, short_secret).is_err());

        // Placeholder substrings rejected (case-insensitive) for both secrets.
        for placeholder in [
            "REPLACE_WITH_REAL_PRODUCTION_GUARD_API_TOKEN_9876543210",
            "super_secret_CHANGEME_value_1234567890abcdef",
            "my_Example_production_secret_key_0123456789abcdef",
            "intermind_DEV_ONLY_key_0123456789abcdef987654",
            "DEFAULT_guard_secret_token_0123456789abcdef",
            "this_is_a_PLACEHOLDER_token_0123456789abcdef",
        ] {
            assert!(
                validate_production_secrets("production", placeholder, strong_hmac).is_err(),
                "expected placeholder api_token rejected: {placeholder}"
            );
            assert!(
                validate_production_secrets("prod", strong_token, placeholder).is_err(),
                "expected placeholder hmac_key rejected: {placeholder}"
            );
        }

        // Low-entropy / repeated-character secrets (< 8 distinct characters) rejected.
        let repeated_single = "a".repeat(64);
        let repeated_few = "a1b2c3d".repeat(6); // 7 distinct chars, 42 bytes
        let eight_distinct = "a1b2c3d4".repeat(4); // 8 distinct chars, 32 bytes
        assert!(validate_production_secrets("production", &repeated_single, strong_hmac).is_err());
        assert!(validate_production_secrets("production", strong_token, &repeated_single).is_err());
        assert!(validate_production_secrets("prod", &repeated_few, strong_hmac).is_err());
        assert!(validate_production_secrets("prod", strong_token, &repeated_few).is_err());
        assert!(validate_production_secrets("production", &eight_distinct, strong_hmac).is_ok());

        // Non-production modes bypass production secret checks.
        for mode in ["", "dev", "development", "staging", "test", "local"] {
            assert!(
                validate_production_secrets(mode, "", "").is_ok(),
                "expected non-prod mode '{mode}' to bypass empty secret check"
            );
            assert!(
                validate_production_secrets(mode, "short", "REPLACE_WITH_DEV_KEY").is_ok(),
                "expected non-prod mode '{mode}' to bypass weak/placeholder secret check"
            );
        }
    }

    #[test]
    fn resolve_hmac_key_fails_closed_when_missing() {
        assert!(resolve_hmac_key(None, false).is_err());
        assert!(resolve_hmac_key(Some("   "), false).is_err());
    }

    #[test]
    fn resolve_hmac_key_generates_random_32_bytes_in_ephemeral_dev_mode() {
        let k1 = resolve_hmac_key(None, true).expect("ephemeral key 1");
        let k2 = resolve_hmac_key(None, true).expect("ephemeral key 2");
        assert_eq!(k1.len(), 32);
        assert_eq!(k2.len(), 32);
        assert_ne!(k1, k2);
    }

    #[test]
    fn resolve_hmac_key_decodes_hex_or_raw() {
        let hex_key = resolve_hmac_key(Some("0011223344556677"), false).unwrap();
        assert_eq!(hex_key, vec![0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]);

        let raw_key = resolve_hmac_key(Some("non-hex-secret-key"), false).unwrap();
        assert_eq!(raw_key, b"non-hex-secret-key".to_vec());
    }

    #[test]
    fn effective_readonly_defaults_true_unless_server_allows() {
        assert!(effective_readonly_only(false, false));
        assert!(effective_readonly_only(true, false));
        assert!(!effective_readonly_only(false, true));
        assert!(effective_readonly_only(true, true));
    }

    #[test]
    fn parse_http_listen_addr_supports_tcp_bare_and_unix() {
        assert_eq!(
            parse_http_listen_addr("127.0.0.1:50052").unwrap(),
            HttpListenAddr::Tcp("127.0.0.1:50052".parse().unwrap())
        );
        assert_eq!(
            parse_http_listen_addr("tcp://127.0.0.1:50052").unwrap(),
            HttpListenAddr::Tcp("127.0.0.1:50052".parse().unwrap())
        );
        assert_eq!(
            parse_http_listen_addr("unix:///tmp/intermind-guard-http.sock").unwrap(),
            HttpListenAddr::Unix("/tmp/intermind-guard-http.sock".to_string())
        );
        assert!(parse_http_listen_addr("").is_err());
        assert!(parse_http_listen_addr("unix://").is_err());
        assert!(parse_http_listen_addr("http://127.0.0.1:50052").is_err());
    }

    #[tokio::test]
    async fn grpc_verify_biscuit_ignores_client_supplied_past_time() {
        let kp = generate_keypair();
        let expired_at = Utc::now() - ChronoDuration::minutes(5);
        let tok = mint_root_token(
            &kp,
            "ws_prod_01",
            &["urn:k8s:prod:checkout/"],
            &["read"],
            expired_at,
        )
        .expect("mint expired token");

        let mut state = test_state();
        state.biscuit_public_key = Some(kp.public());
        let svc = GuardServiceImpl { state };

        let past_time = (expired_at - ChronoDuration::hours(1)).to_rfc3339();
        let resp = svc
            .verify_biscuit(Request::new(VerifyBiscuitRequest {
                biscuit: Some(intermind_guard::proto::BiscuitHeader {
                    token_b64: tok,
                    required_operations: vec!["read".to_string()],
                    target_urns: vec!["urn:k8s:prod:checkout/pod/a".to_string()],
                    expires_at_rfc3339: expired_at.to_rfc3339(),
                }),
                workspace_id: "ws_prod_01".to_string(),
                resource_urn: "urn:k8s:prod:checkout/pod/a".to_string(),
                operation: "read".to_string(),
                current_time_rfc3339: past_time,
            }))
            .await
            .expect("rpc ok")
            .into_inner();

        assert!(!resp.valid, "expired token must be rejected using server clock");
    }

    #[tokio::test]
    async fn grpc_validate_sql_enforces_readonly_even_when_caller_requests_false() {
        let svc = GuardServiceImpl {
            state: test_state(),
        };

        let resp = svc
            .validate_sql(Request::new(ValidateSqlRequest {
                sql: "DROP TABLE users".to_string(),
                dialect: "postgres".to_string(),
                workspace_id: "ws_prod_01".to_string(),
                readonly_only: false,
            }))
            .await
            .expect("rpc ok")
            .into_inner();

        assert!(!resp.allowed);
    }

    #[tokio::test]
    async fn http_bridge_end_to_end_matches_go_remote_guard_client_contract() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral HTTP port");
        let addr = listener.local_addr().expect("local addr");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server_task = tokio::spawn(serve_http_tcp(listener, test_state(), shutdown_rx));

        // 1. Health check
        let (status, body) = send_http_request(addr, "GET", "/healthz", None).await;
        assert_eq!(status, 200);
        let v: serde_json::Value = serde_json::from_str(&body).expect("healthz json");
        assert_eq!(v["status"], "ok");

        // 2. Shell guard blocks arithmetic command substitution `((x = $(id)))`
        let shell_block_req = serde_json::json!({
            "command": "((x = $(id)))",
            "workspace_id": "ws_prod_01"
        })
        .to_string();
        let (status, body) =
            send_http_request(addr, "POST", "/v1/guard/shell", Some(&shell_block_req)).await;
        assert_eq!(status, 200);
        let v: serde_json::Value = serde_json::from_str(&body).expect("shell block json");
        assert_eq!(v["allowed"], false);
        assert!(v["reason"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(v["violations"].as_array().is_some_and(|a| !a.is_empty()));

        // Shell guard allows safe diagnostic pipeline
        let shell_ok_req = serde_json::json!({
            "command": "ps aux 2>/dev/null | grep nginx"
        })
        .to_string();
        let (status, body) =
            send_http_request(addr, "POST", "/v1/guard/shell", Some(&shell_ok_req)).await;
        assert_eq!(status, 200);
        let v: serde_json::Value = serde_json::from_str(&body).expect("shell ok json");
        assert_eq!(v["allowed"], true);

        // 3. SQL guard blocks `SELECT pg_read_file('/etc/passwd')`
        let sql_block_req = serde_json::json!({
            "sql": "SELECT pg_read_file('/etc/passwd')",
            "dialect": "generic",
            "workspace_id": "ws_prod_01",
            "readonly_only": true
        })
        .to_string();
        let (status, body) =
            send_http_request(addr, "POST", "/v1/guard/sql", Some(&sql_block_req)).await;
        assert_eq!(status, 200);
        let v: serde_json::Value = serde_json::from_str(&body).expect("sql block json");
        assert_eq!(v["allowed"], false);
        assert!(v["reason"].as_str().is_some_and(|s| !s.is_empty()));

        // SQL guard enforces server-side readonly_only=true even when caller sends false
        let sql_ddl_req = serde_json::json!({
            "sql": "DROP TABLE users",
            "dialect": "postgres",
            "readonly_only": false
        })
        .to_string();
        let (status, body) =
            send_http_request(addr, "POST", "/v1/guard/sql", Some(&sql_ddl_req)).await;
        assert_eq!(status, 200);
        let v: serde_json::Value = serde_json::from_str(&body).expect("sql ddl json");
        assert_eq!(v["allowed"], false);

        // SQL guard allows safe SELECT and enforces LIMIT
        let sql_ok_req = serde_json::json!({
            "sql": "SELECT id FROM orders",
            "dialect": "postgres",
            "readonly_only": true
        })
        .to_string();
        let (status, body) =
            send_http_request(addr, "POST", "/v1/guard/sql", Some(&sql_ok_req)).await;
        assert_eq!(status, 200);
        let v: serde_json::Value = serde_json::from_str(&body).expect("sql ok json");
        assert_eq!(v["allowed"], true);
        assert_eq!(v["limit_enforced"], true);

        // 4. Redact endpoint redacts `{"secret":"hunter2"}`
        let redact_req = serde_json::json!({
            "text": r#"{"secret":"hunter2"}"#,
            "workspace_id": "ws_prod_01"
        })
        .to_string();
        let (status, body) =
            send_http_request(addr, "POST", "/v1/guard/redact", Some(&redact_req)).await;
        assert_eq!(status, 200);
        let v: serde_json::Value = serde_json::from_str(&body).expect("redact json");
        assert_eq!(v["contains_secrets"], true);
        let redacted = v["redacted_text"].as_str().expect("redacted_text string");
        assert!(!redacted.contains("hunter2"), "secret leaked: {redacted}");
        assert!(redacted.contains("<SECRET:"), "missing placeholder: {redacted}");

        // 5. Enforces 256 KiB body limit
        let huge = format!(r#"{{"text":"{}"}}"#, "a".repeat(MAX_HTTP_BODY_BYTES + 16));
        let (status, _) = send_http_request(addr, "POST", "/v1/guard/redact", Some(&huge)).await;
        assert_eq!(status, 413);

        // 6. Error responses for unknown route / method / malformed JSON
        let (status, _) = send_http_request(addr, "GET", "/nope", None).await;
        assert_eq!(status, 404);
        let (status, _) = send_http_request(addr, "GET", "/v1/guard/shell", None).await;
        assert_eq!(status, 405);
        let (status, _) = send_http_request(addr, "GET", "/v1/guard/biscuit/verify", None).await;
        assert_eq!(status, 405);
        let (status, _) = send_http_request(addr, "POST", "/v1/guard/shell", Some("{bad")).await;
        assert_eq!(status, 400);
        let (status, _) =
            send_http_request(addr, "POST", "/v1/guard/biscuit/verify", Some("{bad")).await;
        assert_eq!(status, 400);

        let _ = shutdown_tx.send(true);
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn http_biscuit_verify_enforces_attenuation_workspace_and_server_clock() {
        let kp = generate_keypair();
        let pub_hex = hex::encode(kp.public().to_bytes());
        let now = Utc::now();
        let root_exp = now + ChronoDuration::hours(1);
        let att_exp = now + ChronoDuration::minutes(15);

        let root_tok = mint_root_token(
            &kp,
            "ws_prod_01",
            &["urn:k8s:prod:checkout/"],
            &["read", "write"],
            root_exp,
        )
        .expect("mint root biscuit");

        let read_only_tok = attenuate_token(
            &root_tok,
            Some("ws_prod_01"),
            Some("urn:k8s:prod:checkout/pod/"),
            Some(&["read"]),
            Some(att_exp),
        )
        .expect("attenuate read-only biscuit");

        let expired_tok = mint_root_token(
            &kp,
            "ws_prod_01",
            &["urn:k8s:prod:checkout/"],
            &["read"],
            now - ChronoDuration::minutes(5),
        )
        .expect("mint expired biscuit");

        let mut state = test_state();
        state.biscuit_public_key = Some(kp.public());

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral HTTP port");
        let addr = listener.local_addr().expect("local addr");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server_task = tokio::spawn(serve_http_tcp(listener, state, shutdown_rx));

        // 1. Valid attenuated read-only token succeeds.
        let ok_req = serde_json::json!({
            "token_b64": read_only_tok,
            "workspace_id": "ws_prod_01",
            "resource_urn": "urn:k8s:prod:checkout/pod/api-0",
            "operation": "read"
        })
        .to_string();
        let (status, body) =
            send_http_request(addr, "POST", "/v1/guard/biscuit/verify", Some(&ok_req)).await;
        assert_eq!(status, 200);
        let v: serde_json::Value = serde_json::from_str(&body).expect("ok json");
        assert_eq!(v["valid"], true, "unexpected deny: {v}");
        assert!(v["reason"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(v["verify_latency_us"].as_u64().is_some());

        // 2. Privilege escalation (`write` on read-only token) is denied.
        let esc_req = serde_json::json!({
            "token_b64": read_only_tok,
            "workspace_id": "ws_prod_01",
            "resource_urn": "urn:k8s:prod:checkout/pod/api-0",
            "operation": "write"
        })
        .to_string();
        let (status, body) =
            send_http_request(addr, "POST", "/v1/guard/biscuit/verify", Some(&esc_req)).await;
        assert_eq!(status, 200);
        let v: serde_json::Value = serde_json::from_str(&body).expect("esc json");
        assert_eq!(v["valid"], false);
        assert!(v["verify_latency_us"].as_u64().is_some());

        // 3. Cross-workspace access is denied.
        let xws_req = serde_json::json!({
            "token_b64": read_only_tok,
            "workspace_id": "ws_staging_02",
            "resource_urn": "urn:k8s:prod:checkout/pod/api-0",
            "operation": "read"
        })
        .to_string();
        let (status, body) =
            send_http_request(addr, "POST", "/v1/guard/biscuit/verify", Some(&xws_req)).await;
        assert_eq!(status, 200);
        let v: serde_json::Value = serde_json::from_str(&body).expect("xws json");
        assert_eq!(v["valid"], false);

        // 4. Expired token is rejected even if client supplies a past timestamp.
        let exp_req = serde_json::json!({
            "token_b64": expired_tok,
            "workspace_id": "ws_prod_01",
            "resource_urn": "urn:k8s:prod:checkout/pod/api-0",
            "operation": "read",
            "current_time_rfc3339": (now - ChronoDuration::hours(2)).to_rfc3339()
        })
        .to_string();
        let (status, body) =
            send_http_request(addr, "POST", "/v1/guard/biscuit/verify", Some(&exp_req)).await;
        assert_eq!(status, 200);
        let v: serde_json::Value = serde_json::from_str(&body).expect("exp json");
        assert_eq!(v["valid"], false);

        // 5. Server-configured pubkey cannot be overridden by a request-supplied pubkey.
        let attacker_kp = generate_keypair();
        let attacker_tok = mint_root_token(
            &attacker_kp,
            "ws_prod_01",
            &["urn:k8s:prod:checkout/"],
            &["read"],
            root_exp,
        )
        .expect("mint attacker biscuit");
        let attacker_pub_hex = hex::encode(attacker_kp.public().to_bytes());
        let spoof_req = serde_json::json!({
            "token_b64": attacker_tok,
            "workspace_id": "ws_prod_01",
            "resource_urn": "urn:k8s:prod:checkout/pod/api-0",
            "operation": "read",
            "root_public_key_hex": attacker_pub_hex
        })
        .to_string();
        let (status, body) =
            send_http_request(addr, "POST", "/v1/guard/biscuit/verify", Some(&spoof_req)).await;
        assert_eq!(status, 200);
        let v: serde_json::Value = serde_json::from_str(&body).expect("spoof json");
        assert_eq!(v["valid"], false);

        // Suppress unused warning on pub_hex by checking dev-flag mode separately below.
        let _ = shutdown_tx.send(true);
        let _ = server_task.await;

        // 6. Without server key configured, request pubkey is rejected unless dev flag is true.
        let mut dev_state = test_state();
        dev_state.allow_request_biscuit_pubkey = false;
        let denied = dev_state.verify_biscuit_request(
            &read_only_tok,
            "ws_prod_01",
            "urn:k8s:prod:checkout/pod/api-0",
            "read",
            Some(&pub_hex),
        );
        assert!(!denied.valid);
        assert!(denied.reason.contains("not configured"));

        dev_state.allow_request_biscuit_pubkey = true;
        let allowed = dev_state.verify_biscuit_request(
            &read_only_tok,
            "ws_prod_01",
            "urn:k8s:prod:checkout/pod/api-0",
            "read",
            Some(&pub_hex),
        );
        assert!(allowed.valid, "expected dev pubkey allow: {}", allowed.reason);
    }

    #[tokio::test]
    async fn http_bridge_enforces_optional_bearer_auth_and_keeps_healthz_open() {
        let mut state = test_state();
        state.api_token = Some(Arc::new(b"super-secret-bridge-token".to_vec()));

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral HTTP port");
        let addr = listener.local_addr().expect("local addr");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server_task = tokio::spawn(serve_http_tcp(listener, state, shutdown_rx));

        // /healthz stays open without Authorization header.
        let (status, _) = send_http_request(addr, "GET", "/healthz", None).await;
        assert_eq!(status, 200);

        let req_body = serde_json::json!({ "command": "ps aux" }).to_string();

        // Missing token -> 401.
        let (status, _) = send_http_request(addr, "POST", "/v1/guard/shell", Some(&req_body)).await;
        assert_eq!(status, 401);

        // Wrong token -> 401.
        let (status, _) = send_http_request_with_auth(
            addr,
            "POST",
            "/v1/guard/shell",
            Some(&req_body),
            Some("Bearer wrong-token"),
        )
        .await;
        assert_eq!(status, 401);

        // Multi-byte non-ASCII UTF-8 Authorization header -> clean 401 without panic (M3-07).
        assert!(!verify_bearer_auth(b"super-secret-bridge-token", Some("密码密")));
        assert!(!verify_bearer_auth(b"super-secret-bridge-token", Some("🔑🔑🔑")));
        let (status, _) = send_http_request_with_auth(
            addr,
            "POST",
            "/v1/guard/shell",
            Some(&req_body),
            Some("密码密"),
        )
        .await;
        assert_eq!(status, 401);

        // Correct token -> 200.
        let (status, body) = send_http_request_with_auth(
            addr,
            "POST",
            "/v1/guard/shell",
            Some(&req_body),
            Some("Bearer super-secret-bridge-token"),
        )
        .await;
        assert_eq!(status, 200);
        let v: serde_json::Value = serde_json::from_str(&body).expect("shell json");
        assert_eq!(v["allowed"], true);

        let _ = shutdown_tx.send(true);
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn http_bridge_enforces_bounded_concurrency_semaphore() {
        assert_eq!(resolve_max_concurrency(None), DEFAULT_HTTP_MAX_CONCURRENCY);
        assert_eq!(resolve_max_concurrency(Some("0")), DEFAULT_HTTP_MAX_CONCURRENCY);
        assert_eq!(resolve_max_concurrency(Some("128")), 128);

        let mut state = test_state();
        state.http_semaphore = Arc::new(Semaphore::new(1));

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral HTTP port");
        let addr = listener.local_addr().expect("local addr");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server_task = tokio::spawn(serve_http_tcp(listener, state, shutdown_rx));

        // Hold the single concurrency permit with an incomplete HTTP request.
        let mut slow_client = TcpStream::connect(addr).await.expect("connect slow client");
        slow_client
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n")
            .await
            .expect("write partial headers");
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Second concurrent request must be rejected with 503 Service Unavailable.
        let (status, _) = send_http_request(addr, "GET", "/healthz", None).await;
        assert_eq!(status, 503);

        // Complete the first request to release the permit.
        slow_client
            .write_all(b"Connection: close\r\n\r\n")
            .await
            .expect("finish headers");
        let mut buf = Vec::new();
        let _ = slow_client.read_to_end(&mut buf).await;
        drop(slow_client);

        tokio::time::sleep(Duration::from_millis(50)).await;

        // Subsequent request succeeds once concurrency slot is free.
        let (status, _) = send_http_request(addr, "GET", "/healthz", None).await;
        assert_eq!(status, 200);

        let _ = shutdown_tx.send(true);
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn http_metrics_endpoint_exposes_prometheus_counters_without_auth() {
        let mut state = test_state();
        state.api_token = Some(Arc::new(b"metrics-test-token".to_vec()));
        let metrics = Arc::clone(&state.metrics);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral HTTP port");
        let addr = listener.local_addr().expect("local addr");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server_task = tokio::spawn(serve_http_tcp(listener, state, shutdown_rx));

        let auth = Some("Bearer metrics-test-token");

        // 1. Shell: 1 allowed, 1 denied.
        let (status, _) = send_http_request_with_auth(
            addr,
            "POST",
            "/v1/guard/shell",
            Some(r#"{"command":"ps aux"}"#),
            auth,
        )
        .await;
        assert_eq!(status, 200);
        let (status, _) = send_http_request_with_auth(
            addr,
            "POST",
            "/v1/guard/shell",
            Some(r#"{"command":"cat /var/run/secrets/kubernetes.io/serviceaccount/token"}"#),
            auth,
        )
        .await;
        assert_eq!(status, 200);

        // 2. SQL: 1 allowed, 1 denied.
        let (status, _) = send_http_request_with_auth(
            addr,
            "POST",
            "/v1/guard/sql",
            Some(r#"{"sql":"SELECT id FROM orders","dialect":"postgres","readonly_only":true}"#),
            auth,
        )
        .await;
        assert_eq!(status, 200);
        let (status, _) = send_http_request_with_auth(
            addr,
            "POST",
            "/v1/guard/sql",
            Some(r#"{"sql":"DROP TABLE users","dialect":"postgres","readonly_only":true}"#),
            auth,
        )
        .await;
        assert_eq!(status, 200);

        // 3. Redact: 1 request.
        let (status, _) = send_http_request_with_auth(
            addr,
            "POST",
            "/v1/guard/redact",
            Some(r#"{"text":"{\"secret\":\"hunter2\"}"}"#),
            auth,
        )
        .await;
        assert_eq!(status, 200);

        // 4. Unauthorized request -> 401.
        let (status, _) =
            send_http_request(addr, "POST", "/v1/guard/shell", Some(r#"{"command":"ps"}"#)).await;
        assert_eq!(status, 401);

        // Wait for prior request tasks to drop their RAII inflight guards before scraping /metrics.
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        while metrics.inflight_requests.load(Ordering::Relaxed) != 0
            && std::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(metrics.inflight_requests.load(Ordering::Relaxed), 0);

        // 5. Scrape /metrics without Authorization header.
        let (status, head, body) = send_http_request_raw(addr, "GET", "/metrics", None, None).await;
        assert_eq!(status, 200);
        assert!(
            head.to_ascii_lowercase()
                .contains("content-type: text/plain; version=0.0.4; charset=utf-8"),
            "unexpected /metrics headers: {head}"
        );
        for expected in [
            "intermind_guard_requests_total{endpoint=\"shell\"} 2",
            "intermind_guard_requests_total{endpoint=\"sql\"} 2",
            "intermind_guard_requests_total{endpoint=\"redact\"} 1",
            "intermind_guard_requests_total{endpoint=\"biscuit\"} 0",
            "intermind_guard_denied_total{endpoint=\"shell\"} 1",
            "intermind_guard_denied_total{endpoint=\"sql\"} 1",
            "intermind_guard_denied_total{endpoint=\"biscuit\"} 0",
            "intermind_guard_auth_rejected_total 1",
            "intermind_guard_inflight_requests 1",
        ] {
            assert!(
                body.contains(expected),
                "missing metric line '{expected}' in:\n{body}"
            );
        }

        // Non-GET on /metrics is rejected with 405.
        let (status, _) = send_http_request(addr, "POST", "/metrics", None).await;
        assert_eq!(status, 405);

        let _ = shutdown_tx.send(true);
        let _ = server_task.await;

        // RAII drop guard must decrement inflight counter back to 0 once idle.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(metrics.inflight_requests.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn is_production_env_matches_prod_and_production_aliases() {
        for mode in ["prod", "PROD", "Prod", "  prod  ", "production", "PRODUCTION", "  Production "] {
            assert!(
                is_production_env(mode),
                "expected '{mode}' to be treated as production"
            );
            assert!(
                validate_production_secrets(mode, "", "").is_err(),
                "expected fail-closed secret validation for '{mode}'"
            );
        }
        for mode in ["", "dev", "development", "staging", "test", "local", "prodlike", "preprod"] {
            assert!(
                !is_production_env(mode),
                "expected '{mode}' not to be treated as production"
            );
            assert!(
                validate_production_secrets(mode, "", "").is_ok(),
                "expected non-prod mode '{mode}' to bypass secret validation"
            );
        }
    }

    #[test]
    fn http_bridge_rejects_deep_sql_on_2mib_tokio_worker_without_stack_overflow() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_stack_size(2 * 1024 * 1024)
            .enable_all()
            .build()
            .expect("build 2 MiB multi-thread Tokio runtime");

        rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind ephemeral HTTP port");
            let addr = listener.local_addr().expect("local addr");
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let server_task = tokio::spawn(serve_http_tcp(listener, test_state(), shutdown_rx));

            let mut deep_subquery = "SELECT 1".to_string();
            for _ in 0..70 {
                deep_subquery = format!("SELECT * FROM ({deep_subquery}) t");
            }
            let deep_parens = format!("SELECT {}1{}", "(".repeat(80), ")".repeat(80));
            let deep_not = format!("SELECT {}true", "NOT ".repeat(60));
            let mut deep_case = "1".to_string();
            for _ in 0..40 {
                deep_case = format!("CASE WHEN true THEN {deep_case} ELSE 0 END");
            }
            deep_case = format!("SELECT {deep_case}");

            for (label, sql) in [
                ("70-level subquery", deep_subquery),
                ("80-level parens", deep_parens),
                ("60-level NOT chain", deep_not),
                ("40-level CASE", deep_case),
            ] {
                let req_body = serde_json::json!({
                    "sql": sql,
                    "dialect": "postgres",
                    "readonly_only": true
                })
                .to_string();
                let (status, body) =
                    send_http_request(addr, "POST", "/v1/guard/sql", Some(&req_body)).await;
                assert_eq!(status, 200, "unexpected HTTP status for {label}: {body}");
                let v: serde_json::Value =
                    serde_json::from_str(&body).expect("sql guard response json");
                assert_eq!(v["allowed"], false, "expected {label} denied: {v}");
                let has_depth_violation = v["violations"]
                    .as_array()
                    .is_some_and(|arr| arr.iter().any(|viol| viol["rule_id"] == "SQL_AST_DEPTH_EXCEEDED"));
                assert!(
                    has_depth_violation,
                    "expected SQL_AST_DEPTH_EXCEEDED for {label}, got: {v}"
                );
            }

            let _ = shutdown_tx.send(true);
            let _ = server_task.await;
        });
    }

    #[tokio::test]
    async fn grpc_service_enforces_bearer_auth_when_token_configured() {
        let kp = generate_keypair();
        let exp = Utc::now() + ChronoDuration::hours(1);
        let tok = mint_root_token(
            &kp,
            "ws_prod_01",
            &["urn:k8s:prod:checkout/"],
            &["read"],
            exp,
        )
        .expect("mint valid token");

        let mut state = test_state();
        state.api_token = Some(Arc::new(b"grpc-bearer-secret-token".to_vec()));
        state.biscuit_public_key = Some(kp.public());
        let metrics = Arc::clone(&state.metrics);
        let svc = GuardServiceImpl { state };

        let with_auth = |val: &str| -> tonic::metadata::MetadataValue<tonic::metadata::Ascii> {
            val.parse().expect("valid ascii metadata value")
        };

        let make_shell = || ValidateShellRequest {
            biscuit: None,
            command: "ps aux".to_string(),
            workspace_id: "ws_prod_01".to_string(),
        };
        let make_sql = || ValidateSqlRequest {
            sql: "SELECT id FROM orders".to_string(),
            dialect: "postgres".to_string(),
            workspace_id: "ws_prod_01".to_string(),
            readonly_only: true,
        };
        let make_redact = || RedactTextRequest {
            text: r#"{"secret":"hunter2"}"#.to_string(),
            workspace_id: "ws_prod_01".to_string(),
        };
        let make_biscuit = || VerifyBiscuitRequest {
            biscuit: Some(intermind_guard::proto::BiscuitHeader {
                token_b64: tok.clone(),
                required_operations: vec!["read".to_string()],
                target_urns: vec!["urn:k8s:prod:checkout/pod/a".to_string()],
                expires_at_rfc3339: exp.to_rfc3339(),
            }),
            workspace_id: "ws_prod_01".to_string(),
            resource_urn: "urn:k8s:prod:checkout/pod/a".to_string(),
            operation: "read".to_string(),
            current_time_rfc3339: String::new(),
        };

        // Missing Authorization metadata -> Unauthenticated for all 4 RPCs.
        assert_eq!(
            svc.validate_shell(Request::new(make_shell()))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unauthenticated
        );
        assert_eq!(
            svc.validate_sql(Request::new(make_sql()))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unauthenticated
        );
        assert_eq!(
            svc.redact_text(Request::new(make_redact()))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unauthenticated
        );
        assert_eq!(
            svc.verify_biscuit(Request::new(make_biscuit()))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unauthenticated
        );
        assert_eq!(metrics.auth_rejected_total.load(Ordering::Relaxed), 4);

        // Wrong Authorization metadata -> Unauthenticated for all 4 RPCs.
        for req_idx in 0..4 {
            let err = match req_idx {
                0 => {
                    let mut r = Request::new(make_shell());
                    r.metadata_mut()
                        .insert("authorization", with_auth("Bearer wrong-token"));
                    svc.validate_shell(r).await.unwrap_err()
                }
                1 => {
                    let mut r = Request::new(make_sql());
                    r.metadata_mut()
                        .insert("authorization", with_auth("Bearer wrong-token"));
                    svc.validate_sql(r).await.unwrap_err()
                }
                2 => {
                    let mut r = Request::new(make_redact());
                    r.metadata_mut()
                        .insert("authorization", with_auth("Bearer wrong-token"));
                    svc.redact_text(r).await.unwrap_err()
                }
                _ => {
                    let mut r = Request::new(make_biscuit());
                    r.metadata_mut()
                        .insert("authorization", with_auth("Bearer wrong-token"));
                    svc.verify_biscuit(r).await.unwrap_err()
                }
            };
            assert_eq!(err.code(), tonic::Code::Unauthenticated);
        }
        assert_eq!(metrics.auth_rejected_total.load(Ordering::Relaxed), 8);

        // Valid Bearer token -> succeeds for all 4 RPCs without incrementing auth_rejected_total.
        let mut r_shell = Request::new(make_shell());
        r_shell
            .metadata_mut()
            .insert("authorization", with_auth("Bearer grpc-bearer-secret-token"));
        assert!(svc.validate_shell(r_shell).await.expect("shell ok").into_inner().allowed);

        let mut r_sql = Request::new(make_sql());
        r_sql
            .metadata_mut()
            .insert("authorization", with_auth("Bearer grpc-bearer-secret-token"));
        assert!(svc.validate_sql(r_sql).await.expect("sql ok").into_inner().allowed);

        let mut r_redact = Request::new(make_redact());
        r_redact
            .metadata_mut()
            .insert("authorization", with_auth("Bearer grpc-bearer-secret-token"));
        assert!(svc
            .redact_text(r_redact)
            .await
            .expect("redact ok")
            .into_inner()
            .contains_secrets);

        let mut r_biscuit = Request::new(make_biscuit());
        r_biscuit
            .metadata_mut()
            .insert("authorization", with_auth("Bearer grpc-bearer-secret-token"));
        assert!(svc
            .verify_biscuit(r_biscuit)
            .await
            .expect("biscuit ok")
            .into_inner()
            .valid);

        assert_eq!(metrics.auth_rejected_total.load(Ordering::Relaxed), 8);
    }

    #[test]
    fn production_hmac_key_enforces_32_effective_decoded_bytes() {
        let strong_token = "9f8e7d6c5b4a39281706f5e4d3c2b1a0_guard_tok";

        // 32 hex chars pass raw length check, but decode to only 16 bytes -> MUST be rejected.
        let hex_16_bytes = "0123456789abcdef0123456789abcdef";
        assert_eq!(hex_16_bytes.len(), 32);
        assert_eq!(resolve_hmac_key(Some(hex_16_bytes), false).unwrap().len(), 16);
        let err = validate_production_secrets("production", strong_token, hex_16_bytes)
            .expect_err("32-char hex key (16 decoded bytes) must be rejected in production");
        assert!(err.contains("16"), "unexpected error message: {err}");

        // 62 hex chars decode to 31 bytes -> MUST be rejected.
        let hex_31_bytes = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd";
        assert_eq!(hex_31_bytes.len(), 62);
        assert_eq!(resolve_hmac_key(Some(hex_31_bytes), false).unwrap().len(), 31);
        assert!(validate_production_secrets("prod", strong_token, hex_31_bytes).is_err());

        // 64 high-entropy hex chars decode to 32 bytes -> MUST be accepted.
        let hex_32_bytes = "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef013579bdf2468ace0";
        assert_eq!(hex_32_bytes.len(), 64);
        assert_eq!(resolve_hmac_key(Some(hex_32_bytes), false).unwrap().len(), 32);
        assert!(validate_production_secrets("production", strong_token, hex_32_bytes).is_ok());

        // 32-byte non-hex UTF-8 secret decodes as 32 raw bytes -> MUST be accepted.
        let raw_32_bytes = "gH1!jK2@mN3#pQ4$rS5%tU6^vW7&xY8*";
        assert_eq!(raw_32_bytes.len(), 32);
        assert_eq!(resolve_hmac_key(Some(raw_32_bytes), false).unwrap().len(), 32);
        assert!(validate_production_secrets("production", strong_token, raw_32_bytes).is_ok());
    }

    #[tokio::test]
    async fn http_parser_rejects_smuggling_and_writes_security_headers() {
        async fn parse_err_status(raw: &[u8]) -> u16 {
            let mut cursor = std::io::Cursor::new(raw);
            let err = read_http_request(&mut cursor)
                .await
                .err()
                .expect("expected HTTP parse error");
            err.status_code
        }

        // Extra request-line tokens -> 400.
        assert_eq!(
            parse_err_status(b"POST /v1/guard/shell HTTP/1.1 EXTRA\r\nHost: 127.0.0.1\r\n\r\n").await,
            400
        );

        // Whitespace before colon in header name -> 400.
        assert_eq!(
            parse_err_status(
                b"POST /v1/guard/shell HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length : 2\r\n\r\n{}"
            )
            .await,
            400
        );

        // Signed Content-Length -> 400.
        assert_eq!(
            parse_err_status(
                b"POST /v1/guard/shell HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: +2\r\n\r\n{}"
            )
            .await,
            400
        );

        // Duplicate Content-Length (even identical values) -> 400.
        assert_eq!(
            parse_err_status(
                b"POST /v1/guard/shell HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}"
            )
            .await,
            400
        );

        // Bare LF smuggling inside headers -> 400.
        assert_eq!(
            parse_err_status(
                b"POST /v1/guard/shell HTTP/1.1\r\nHost: 127.0.0.1\nContent-Length: 2\r\n\r\n{}"
            )
            .await,
            400
        );

        // Exceeding MAX_HTTP_HEADERS (65 headers) -> 431.
        let mut too_many = String::from("GET /healthz HTTP/1.1\r\n");
        for i in 0..=MAX_HTTP_HEADERS {
            too_many.push_str(&format!("X-Test-{i}: val\r\n"));
        }
        too_many.push_str("\r\n");
        assert_eq!(parse_err_status(too_many.as_bytes()).await, 431);

        // Trailing smuggled bytes beyond declared Content-Length -> 400.
        let mut cursor = std::io::Cursor::new(
            b"POST /v1/guard/shell HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n{\"command\":\"ls\"}".as_slice(),
        );
        let err = read_http_request(&mut cursor)
            .await
            .err()
            .expect("expected 400 for trailing bytes beyond Content-Length");
        assert_eq!(err.status_code, 400);
        let err_body = String::from_utf8_lossy(&err.body);
        assert!(
            err_body.contains("request body exceeds declared Content-Length"),
            "unexpected error body: {err_body}"
        );

        // GET /healthz with trailing smuggled body bytes after CRLFCRLF -> 400.
        let mut cursor = std::io::Cursor::new(
            b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nGET /v1/guard/shell HTTP/1.1\r\n\r\n".as_slice(),
        );
        let err = read_http_request(&mut cursor)
            .await
            .err()
            .expect("expected 400 for trailing smuggled bytes on GET /healthz");
        assert_eq!(err.status_code, 400);
        let err_body = String::from_utf8_lossy(&err.body);
        assert!(
            err_body.contains("request body exceeds declared Content-Length"),
            "unexpected error body: {err_body}"
        );

        // Response wire bytes include Cache-Control: no-store and X-Content-Type-Options: nosniff.
        let resp = HttpResponse::json(200, "OK", &serde_json::json!({ "status": "ok" }));
        let mut wire = Vec::new();
        resp.write_to(&mut wire).await.expect("write response");
        let wire_str = String::from_utf8(wire).expect("utf8 wire response");
        assert!(
            wire_str.contains("\r\nCache-Control: no-store\r\n"),
            "missing Cache-Control header in:\n{wire_str}"
        );
        assert!(
            wire_str.contains("\r\nX-Content-Type-Options: nosniff\r\n"),
            "missing X-Content-Type-Options header in:\n{wire_str}"
        );
    }

    #[test]
    fn r06_parse_biscuit_pubkey_fails_closed_on_malformed_input() {
        assert!(parse_biscuit_pubkey(None).unwrap().is_none());
        assert!(parse_biscuit_pubkey(Some("")).unwrap().is_none());
        assert!(parse_biscuit_pubkey(Some("   ")).unwrap().is_none());

        assert!(parse_biscuit_pubkey(Some("not-valid-hex!")).is_err());
        assert!(parse_biscuit_pubkey(Some("deadbeef")).is_err());

        let kp = generate_keypair();
        let valid_hex = hex::encode(kp.public().to_bytes());
        let parsed = parse_biscuit_pubkey(Some(&valid_hex))
            .expect("valid Ed25519 pubkey hex must parse")
            .expect("non-empty valid key must return Some");
        assert_eq!(parsed, kp.public());
    }

    #[test]
    fn r06_rejects_dev_allow_request_pubkey_in_production() {
        let strong_token = "9f8e7d6c5b4a39281706f5e4d3c2b1a0_guard_tok";
        let strong_hmac = "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef013579bdf2468ace0";

        for mode in ["production", "prod", "PRODUCTION", "Prod"] {
            let err = validate_production_secrets_with_flags(mode, strong_token, strong_hmac, true)
                .expect_err("INTERMIND_DEV_ALLOW_REQUEST_PUBKEY=true must be rejected in prod");
            assert!(
                err.contains("INTERMIND_DEV_ALLOW_REQUEST_PUBKEY"),
                "unexpected error for mode {mode}: {err}"
            );
        }

        assert!(
            validate_production_secrets_with_flags("dev", strong_token, strong_hmac, true).is_ok()
        );
        assert!(
            validate_production_secrets_with_flags("production", strong_token, strong_hmac, false)
                .is_ok()
        );
    }

    #[tokio::test]
    async fn r05_overload_semaphore_drops_excess_connections_without_spawning() {
        let mut state = test_state();
        state.http_semaphore = Arc::new(Semaphore::new(0));
        state.overload_semaphore = Arc::new(Semaphore::new(0));

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral port");
        let addr = listener.local_addr().expect("local addr");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server_task = tokio::spawn(serve_http_tcp(listener, state, shutdown_rx));

        let mut client = TcpStream::connect(addr).await.expect("connect");
        let mut buf = Vec::new();
        let read_res = tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut buf))
            .await
            .expect("dropped connection must close promptly");
        // Clean EOF or connection reset are both expected when dropped immediately.
        assert!(read_res.is_ok() || read_res.is_err());
        assert!(buf.is_empty(), "saturated overload pool must drop without writing 503");

        let _ = shutdown_tx.send(true);
        let _ = server_task.await;
    }
}
