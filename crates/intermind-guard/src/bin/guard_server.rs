use std::env;
use std::net::SocketAddr;
use std::sync::Arc;

use biscuit_auth::PublicKey;
use tonic::transport::Server;
use tonic::{Request, Response, Status};

use intermind_guard::biscuit::verify_biscuit_now;
use intermind_guard::proto::guard_service_server::{GuardService, GuardServiceServer};
use intermind_guard::proto::{
    PolicyViolation as ProtoPolicyViolation, RedactTextRequest, RedactTextResponse,
    RedactionEntry as ProtoRedactionEntry, ValidateShellRequest, ValidateShellResponse,
    ValidateSqlRequest, ValidateSqlResponse, VerifyBiscuitRequest, VerifyBiscuitResponse,
};
use intermind_guard::{validate_shell, validate_sql, GuardPolicy, Redactor};

struct GuardServiceImpl {
    policy: Arc<GuardPolicy>,
    hmac_key: Vec<u8>,
    biscuit_public_key: Option<PublicKey>,
    allow_non_readonly_sql: bool,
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
        let readonly_only = effective_readonly_only(req.readonly_only, self.allow_non_readonly_sql);
        let res = validate_sql(&req.sql, &req.dialect, readonly_only, &self.policy.sql);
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
        let token_b64 = req.biscuit.map(|b| b.token_b64).unwrap_or_default();
        // Always use server wall-clock for Biscuit expiration verification; ignore client-supplied time.
        let res = verify_biscuit_now(
            &token_b64,
            pub_key,
            &req.workspace_id,
            &req.resource_urn,
            &req.operation,
        );
        Ok(Response::new(VerifyBiscuitResponse {
            valid: res.valid,
            reason: res.reason,
            error_code: res.error_code,
            attenuation_depth: res.attenuation_depth,
        }))
    }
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

fn load_biscuit_pubkey() -> Option<PublicKey> {
    let raw = env::var("INTERMIND_GUARD_BISCUIT_PUBKEY").ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bytes = hex::decode(trimmed).ok()?;
    PublicKey::from_bytes(&bytes).ok()
}

fn parse_env_bool(name: &str) -> bool {
    env::var(name)
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes"))
        .unwrap_or(false)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr = env::var("INTERMIND_GUARD_ADDR").unwrap_or_else(|_| default_listen_addr());
    let policy_path = env::var("INTERMIND_GUARD_POLICY")
        .unwrap_or_else(|_| "contracts/policies/guard-policy.yaml".to_string());

    // Fail-closed: refuse to start if policy file is missing or invalid YAML.
    let policy = Arc::new(GuardPolicy::from_file(&policy_path)?);

    let env_hmac_key = env::var("INTERMIND_GUARD_HMAC_KEY").ok();
    let allow_ephemeral = parse_env_bool("INTERMIND_DEV_ALLOW_EPHEMERAL_KEY");
    let hmac_key = resolve_hmac_key(env_hmac_key.as_deref(), allow_ephemeral)?;

    let allow_non_readonly_sql = parse_env_bool("INTERMIND_GUARD_ALLOW_NON_READONLY_SQL");
    let biscuit_public_key = load_biscuit_pubkey();

    let svc = GuardServiceImpl {
        policy,
        hmac_key,
        biscuit_public_key,
        allow_non_readonly_sql,
    };

    println!("intermind-guard listening on {addr}");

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

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, Utc};
    use intermind_guard::biscuit::{generate_keypair, mint_root_token};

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

    #[tokio::test]
    async fn grpc_verify_biscuit_ignores_client_supplied_past_time() {
        let kp = generate_keypair();
        let expired_at = Utc::now() - Duration::minutes(5);
        let tok = mint_root_token(
            &kp,
            "ws_prod_01",
            &["urn:k8s:prod:checkout/"],
            &["read"],
            expired_at,
        )
        .expect("mint expired token");

        let svc = GuardServiceImpl {
            policy: Arc::new(GuardPolicy::default()),
            hmac_key: vec![1u8; 32],
            biscuit_public_key: Some(kp.public()),
            allow_non_readonly_sql: false,
        };

        let past_time = (expired_at - Duration::hours(1)).to_rfc3339();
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
            policy: Arc::new(GuardPolicy::default()),
            hmac_key: vec![1u8; 32],
            biscuit_public_key: None,
            allow_non_readonly_sql: false,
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
}
