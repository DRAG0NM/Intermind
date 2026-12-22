use std::time::Duration;

use biscuit_auth::builder::BlockBuilder;
use biscuit_auth::{
    Authorizer, AuthorizerLimits, Biscuit, KeyPair, PublicKey, UnverifiedBiscuit,
};
use chrono::{DateTime, Utc};

use crate::{BiscuitVerificationResult, GuardError};

pub const ERROR_CODE_BISCUIT_INVALID: &str = "IM_AUTH_BISCUIT_INVALID";

/// Generate a fresh Ed25519 Biscuit root keypair.
pub fn generate_keypair() -> KeyPair {
    KeyPair::new()
}

/// Mint a root Biscuit token with workspace, resource prefixes, operations, and expiry.
pub fn mint_root_token(
    root_keypair: &KeyPair,
    workspace_id: &str,
    resource_prefixes: &[&str],
    operations: &[&str],
    expires_at: DateTime<Utc>,
) -> Result<String, GuardError> {
    let mut builder = Biscuit::builder();

    builder
        .add_fact(format!("granted_workspace({:?})", workspace_id).as_str())
        .map_err(|e| GuardError::Biscuit(format!("failed to add workspace fact: {e}")))?;

    for prefix in resource_prefixes {
        builder
            .add_fact(format!("granted_resource_prefix({:?})", prefix).as_str())
            .map_err(|e| GuardError::Biscuit(format!("failed to add resource_prefix fact: {e}")))?;
    }

    for op in operations {
        builder
            .add_fact(format!("granted_operation({:?})", op).as_str())
            .map_err(|e| GuardError::Biscuit(format!("failed to add operation fact: {e}")))?;
    }

    let exp_unix = expires_at.timestamp();
    builder
        .add_fact(format!("expires_at({exp_unix})").as_str())
        .map_err(|e| GuardError::Biscuit(format!("failed to add expires_at fact: {e}")))?;

    let token = builder
        .build(root_keypair)
        .map_err(|e| GuardError::Biscuit(format!("failed to build root biscuit: {e}")))?;

    token
        .to_base64()
        .map_err(|e| GuardError::Biscuit(format!("failed to encode biscuit to base64: {e}")))
}

/// Offline monotonic attenuation: appends a new Datalog check block that can only
/// restrict `workspace`, `resource` prefix, `operation`, and/or `expires_at`.
pub fn attenuate_token(
    token_b64: &str,
    workspace_id: Option<&str>,
    resource_prefix: Option<&str>,
    allowed_operations: Option<&[&str]>,
    expires_at: Option<DateTime<Utc>>,
) -> Result<String, GuardError> {
    let unverified = UnverifiedBiscuit::from_base64(token_b64)
        .map_err(|e| GuardError::Biscuit(format!("failed to decode biscuit: {e}")))?;

    let mut block = BlockBuilder::new();

    if let Some(ws) = workspace_id {
        block
            .add_check(format!("check if req_workspace($ws), $ws == {:?}", ws).as_str())
            .map_err(|e| GuardError::Biscuit(format!("failed to add workspace check: {e}")))?;
    }

    if let Some(prefix) = resource_prefix {
        block
            .add_check(
                format!(
                    "check if req_resource($res), $res.starts_with({:?})",
                    prefix
                )
                .as_str(),
            )
            .map_err(|e| GuardError::Biscuit(format!("failed to add resource check: {e}")))?;
    }

    if let Some(ops) = allowed_operations {
        let ops_list = ops
            .iter()
            .map(|op| format!("{:?}", op))
            .collect::<Vec<_>>()
            .join(", ");
        block
            .add_check(
                format!("check if req_operation($op), [{ops_list}].contains($op)").as_str(),
            )
            .map_err(|e| GuardError::Biscuit(format!("failed to add operation check: {e}")))?;
    }

    if let Some(exp) = expires_at {
        let exp_unix = exp.timestamp();
        block
            .add_check(format!("check if req_time($t), $t <= {exp_unix}").as_str())
            .map_err(|e| GuardError::Biscuit(format!("failed to add expiry check: {e}")))?;
    }

    let attenuated = unverified
        .append(block)
        .map_err(|e| GuardError::Biscuit(format!("failed to append attenuation block: {e}")))?;

    attenuated
        .to_base64()
        .map_err(|e| GuardError::Biscuit(format!("failed to encode attenuated biscuit: {e}")))
}

/// Verify a Biscuit token offline against the Ed25519 root public key using the
/// server wall-clock (`SystemTime::now()`). Preferred for server/RPC endpoints so
/// callers cannot roll back expiration checks.
pub fn verify_biscuit_now(
    token_b64: &str,
    root_public_key: &PublicKey,
    workspace_id: &str,
    resource_urn: &str,
    operation: &str,
) -> BiscuitVerificationResult {
    let now_utc = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => DateTime::<Utc>::from_timestamp(d.as_secs() as i64, d.subsec_nanos())
            .unwrap_or_else(|| DateTime::<Utc>::from_timestamp(0, 0).expect("unix epoch")),
        Err(_) => DateTime::<Utc>::from_timestamp(0, 0).expect("unix epoch"),
    };
    verify_biscuit_at(
        token_b64,
        root_public_key,
        workspace_id,
        resource_urn,
        operation,
        now_utc,
    )
}

/// Verify a Biscuit token offline against the Ed25519 root public key and request context
/// using an explicit timestamp string. Intended for deterministic unit tests and offline
/// callers; server endpoints must use `verify_biscuit_now`.
pub fn verify_biscuit(
    token_b64: &str,
    root_public_key: &PublicKey,
    workspace_id: &str,
    resource_urn: &str,
    operation: &str,
    current_time_rfc3339: &str,
) -> BiscuitVerificationResult {
    let parsed_time = match DateTime::parse_from_rfc3339(current_time_rfc3339) {
        Ok(dt) => dt.with_timezone(&Utc),
        Err(err) => {
            return BiscuitVerificationResult {
                valid: false,
                reason: format!("invalid current_time_rfc3339: {err}"),
                error_code: ERROR_CODE_BISCUIT_INVALID.to_string(),
                attenuation_depth: 0,
            };
        }
    };

    verify_biscuit_at(
        token_b64,
        root_public_key,
        workspace_id,
        resource_urn,
        operation,
        parsed_time,
    )
}

/// Verify a Biscuit token offline at an explicit UTC timestamp (internal/test helper).
pub fn verify_biscuit_at(
    token_b64: &str,
    root_public_key: &PublicKey,
    workspace_id: &str,
    resource_urn: &str,
    operation: &str,
    now: DateTime<Utc>,
) -> BiscuitVerificationResult {
    let biscuit = match Biscuit::from_base64(token_b64, *root_public_key) {
        Ok(b) => b,
        Err(err) => {
            return BiscuitVerificationResult {
                valid: false,
                reason: format!("signature or token format verification failed: {err}"),
                error_code: ERROR_CODE_BISCUIT_INVALID.to_string(),
                attenuation_depth: 0,
            };
        }
    };

    let attenuation_depth = biscuit.block_count().saturating_sub(1) as u32;
    let now_unix = now.timestamp();

    let mut authorizer = Authorizer::new();
    let code = format!(
        r#"
        req_workspace({ws:?});
        req_resource({res:?});
        req_operation({op:?});
        req_time({now_unix});

        allow if
            granted_workspace($ws),
            req_workspace($ws),
            granted_resource_prefix($prefix),
            req_resource($res),
            $res.starts_with($prefix),
            granted_operation($op),
            req_operation($op),
            expires_at($exp),
            req_time($t),
            $t <= $exp;
        "#,
        ws = workspace_id,
        res = resource_urn,
        op = operation,
    );

    if let Err(err) = authorizer.add_code(&code) {
        return BiscuitVerificationResult {
            valid: false,
            reason: format!("failed to build Datalog authorizer: {err}"),
            error_code: ERROR_CODE_BISCUIT_INVALID.to_string(),
            attenuation_depth,
        };
    }

    if let Err(err) = authorizer.add_token(&biscuit) {
        return BiscuitVerificationResult {
            valid: false,
            reason: format!("failed to attach biscuit to authorizer: {err}"),
            error_code: ERROR_CODE_BISCUIT_INVALID.to_string(),
            attenuation_depth,
        };
    }

    let limits = AuthorizerLimits {
        max_facts: 1000,
        max_iterations: 100,
        max_time: Duration::from_millis(50),
    };

    match authorizer.authorize_with_limits(limits) {
        Ok(_) => BiscuitVerificationResult {
            valid: true,
            reason: "authorized".to_string(),
            error_code: String::new(),
            attenuation_depth,
        },
        Err(err) => BiscuitVerificationResult {
            valid: false,
            reason: format!("authorization check failed: {err}"),
            error_code: ERROR_CODE_BISCUIT_INVALID.to_string(),
            attenuation_depth,
        },
    }
}
