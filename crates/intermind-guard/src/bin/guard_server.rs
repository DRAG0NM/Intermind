use std::env;
use std::net::SocketAddr;
use std::sync::Arc;

use biscuit_auth::PublicKey;
use tonic::transport::Server;
use tonic::{Request, Response, Status};

use intermind_guard::proto::guard_service_server::{GuardService, GuardServiceServer};
use intermind_guard::proto::{
    PolicyViolation as ProtoPolicyViolation, RedactTextRequest, RedactTextResponse,
    RedactionEntry as ProtoRedactionEntry, ValidateShellRequest, ValidateShellResponse,
    ValidateSqlRequest, ValidateSqlResponse, VerifyBiscuitRequest, VerifyBiscuitResponse,
};
use intermind_guard::{
    validate_shell, validate_sql, verify_biscuit, GuardPolicy, Redactor,
};

struct GuardServiceImpl {
    policy: Arc<GuardPolicy>,
    hmac_key: Vec<u8>,
    biscuit_public_key: Option<PublicKey>,
}

#[tonic::async_trait]
impl GuardService for GuardServiceImpl {
    async fn validate_shell(
        &self,
        request: Request<ValidateShellRequest>,
    ) -> Result<Response<ValidateShellResponse>, Status> {
        let req = request.into_inner();
        let res = validate_shell(&req.command, &self.policy.shell);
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
        let req = request.into_inner();
        let res = validate_sql(&req.sql, &req.dialect, req.readonly_only, &self.policy.sql);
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
        let req = request.into_inner();
        let mut session_key = self.hmac_key.clone();
        if !req.workspace_id.is_empty() {
            session_key.push(b':');
            session_key.extend_from_slice(req.workspace_id.as_bytes());
        }
        let redactor = Redactor::new(session_key, self.policy.redaction.clone());
        let res = redactor.redact(&req.text);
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
        let req = request.into_inner();
        let Some(ref pub_key) = self.biscuit_public_key else {
            return Ok(Response::new(VerifyBiscuitResponse {
                valid: false,
                reason: "INTERMIND_GUARD_BISCUIT_PUBKEY is not configured".to_string(),
                error_code: "IM_AUTH_BISCUIT_INVALID".to_string(),
                attenuation_depth: 0,
            }));
        };
        let token_b64 = req
            .biscuit
            .map(|b| b.token_b64)
            .unwrap_or_default();
        let res = verify_biscuit(
            &token_b64,
            pub_key,
            &req.workspace_id,
            &req.resource_urn,
            &req.operation,
            &req.current_time_rfc3339,
        );
        Ok(Response::new(VerifyBiscuitResponse {
            valid: res.valid,
            reason: res.reason,
            error_code: res.error_code,
            attenuation_depth: res.attenuation_depth,
        }))
    }
}

fn default_listen_addr() -> String {
    if cfg!(unix) {
        "unix:///tmp/intermind-guard.sock".to_string()
    } else {
        "tcp://127.0.0.1:50051".to_string()
    }
}

fn load_biscuit_pubkey() -> Option<PublicKey> {
    let raw = env::var("INTERMIND_GUARD_BISCUIT_PUBKEY").ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bytes = hex::decode(trimmed).ok()?;
    PublicKey::from_bytes(&bytes).ok()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr = env::var("INTERMIND_GUARD_ADDR").unwrap_or_else(|_| default_listen_addr());
    let policy_path = env::var("INTERMIND_GUARD_POLICY")
        .unwrap_or_else(|_| "contracts/policies/guard-policy.yaml".to_string());
    let policy = Arc::new(GuardPolicy::from_file_or_default(&policy_path));

    let hmac_key = env::var("INTERMIND_GUARD_HMAC_KEY")
        .map(|k| hex::decode(k.trim()).unwrap_or_else(|_| k.into_bytes()))
        .unwrap_or_else(|_| {
            eprintln!("warning: INTERMIND_GUARD_HMAC_KEY unset, using dev fallback key");
            b"intermind-dev-hmac-key".to_vec()
        });

    let biscuit_public_key = load_biscuit_pubkey();

    let svc = GuardServiceImpl {
        policy,
        hmac_key,
        biscuit_public_key,
    };

    println!("intermind-guard listening on {addr}");

    if let Some(uds_path) = addr.strip_prefix("unix://") {
        #[cfg(unix)]
        {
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
            let stream = UnixListenerStream::new(uds);
            Server::builder()
                .add_service(GuardServiceServer::new(svc))
                .serve_with_incoming_shutdown(stream, shutdown_signal())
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
            .add_service(GuardServiceServer::new(svc))
            .serve_with_shutdown(socket_addr, shutdown_signal())
            .await?;
    } else {
        return Err(format!(
            "unsupported INTERMIND_GUARD_ADDR '{addr}'; expected unix:///path or tcp://host:port"
        )
        .into());
    }

    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
