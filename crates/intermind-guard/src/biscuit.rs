use std::collections::BTreeSet;
use std::time::Duration;

use biscuit_auth::builder::{BlockBuilder, Check, Fact, Term};
use biscuit_auth::{
    Authorizer, AuthorizerLimits, Biscuit, KeyPair, PublicKey, UnverifiedBiscuit,
};
use chrono::{DateTime, Utc};

use crate::{BiscuitVerificationResult, GuardError};

pub const ERROR_CODE_BISCUIT_INVALID: &str = "IM_AUTH_BISCUIT_INVALID";

/// Maximum allowed base64-encoded Biscuit token size (64 KiB) before decoding.
pub const MAX_BISCUIT_TOKEN_B64_BYTES: usize = 64 * 1024;

/// Maximum allowed attenuation block depth (excluding the authority block).
pub const MAX_ATTENUATION_DEPTH: u32 = 16;

/// Maximum allowed length in bytes for any Biscuit claim/request string.
pub const MAX_BISCUIT_CLAIM_BYTES: usize = 1024;

/// Validate a Biscuit claim or request identifier before embedding it in a token
/// or evaluating Datalog authorization.
fn validate_biscuit_claim(label: &str, value: &str) -> Result<(), GuardError> {
    if value.trim().is_empty() {
        return Err(GuardError::Biscuit(format!(
            "{label} must not be empty or whitespace-only"
        )));
    }
    if value.len() > MAX_BISCUIT_CLAIM_BYTES {
        return Err(GuardError::Biscuit(format!(
            "{label} length {} exceeds maximum {MAX_BISCUIT_CLAIM_BYTES} bytes",
            value.len()
        )));
    }
    if value.chars().any(|c| c.is_control()) {
        return Err(GuardError::Biscuit(format!(
            "{label} must not contain control characters"
        )));
    }
    Ok(())
}

/// Static Datalog authorization policy with zero string interpolation.
const AUTHORIZER_POLICY: &str = r#"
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
"#;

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
    validate_biscuit_claim("workspace_id", workspace_id)?;
    if resource_prefixes.is_empty() {
        return Err(GuardError::Biscuit(
            "resource_prefixes must not be empty".to_string(),
        ));
    }
    for prefix in resource_prefixes {
        validate_biscuit_claim("resource_prefix", prefix)?;
    }
    if operations.is_empty() {
        return Err(GuardError::Biscuit("operations must not be empty".to_string()));
    }
    for op in operations {
        validate_biscuit_claim("operation", op)?;
    }

    let mut builder = Biscuit::builder();

    builder
        .add_fact(Fact::new(
            "granted_workspace".to_string(),
            vec![Term::Str(workspace_id.to_string())],
        ))
        .map_err(|e| GuardError::Biscuit(format!("failed to add workspace fact: {e}")))?;

    for prefix in resource_prefixes {
        builder
            .add_fact(Fact::new(
                "granted_resource_prefix".to_string(),
                vec![Term::Str((*prefix).to_string())],
            ))
            .map_err(|e| GuardError::Biscuit(format!("failed to add resource_prefix fact: {e}")))?;
    }

    for op in operations {
        builder
            .add_fact(Fact::new(
                "granted_operation".to_string(),
                vec![Term::Str((*op).to_string())],
            ))
            .map_err(|e| GuardError::Biscuit(format!("failed to add operation fact: {e}")))?;
    }

    let exp_unix = expires_at.timestamp();
    builder
        .add_fact(Fact::new(
            "expires_at".to_string(),
            vec![Term::Integer(exp_unix)],
        ))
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
    if token_b64.len() > MAX_BISCUIT_TOKEN_B64_BYTES {
        return Err(GuardError::Biscuit(format!(
            "biscuit token size {} exceeds maximum {} bytes",
            token_b64.len(),
            MAX_BISCUIT_TOKEN_B64_BYTES
        )));
    }

    if let Some(ws) = workspace_id {
        validate_biscuit_claim("workspace_id", ws)?;
    }
    if let Some(prefix) = resource_prefix {
        validate_biscuit_claim("resource_prefix", prefix)?;
    }
    if let Some(ops) = allowed_operations {
        if ops.is_empty() {
            return Err(GuardError::Biscuit(
                "allowed_operations must not be empty".to_string(),
            ));
        }
        for op in ops {
            validate_biscuit_claim("operation", op)?;
        }
    }

    let unverified = UnverifiedBiscuit::from_base64(token_b64)
        .map_err(|e| GuardError::Biscuit(format!("failed to decode biscuit: {e}")))?;

    let current_depth = unverified.block_count().saturating_sub(1) as u32;
    if current_depth >= MAX_ATTENUATION_DEPTH {
        return Err(GuardError::Biscuit(format!(
            "biscuit attenuation depth {current_depth} has reached maximum {MAX_ATTENUATION_DEPTH}"
        )));
    }

    let mut block = BlockBuilder::new();

    if let Some(ws) = workspace_id {
        let mut check = Check::try_from("check if req_workspace($ws), $ws == {ws}")
            .map_err(|e| GuardError::Biscuit(format!("failed to parse workspace check: {e}")))?;
        check
            .set("ws", Term::Str(ws.to_string()))
            .map_err(|e| GuardError::Biscuit(format!("failed to bind workspace param: {e}")))?;
        block
            .add_check(check)
            .map_err(|e| GuardError::Biscuit(format!("failed to add workspace check: {e}")))?;
    }

    if let Some(prefix) = resource_prefix {
        let mut check = Check::try_from("check if req_resource($res), $res.starts_with({prefix})")
            .map_err(|e| GuardError::Biscuit(format!("failed to parse resource check: {e}")))?;
        check
            .set("prefix", Term::Str(prefix.to_string()))
            .map_err(|e| GuardError::Biscuit(format!("failed to bind resource param: {e}")))?;
        block
            .add_check(check)
            .map_err(|e| GuardError::Biscuit(format!("failed to add resource check: {e}")))?;
    }

    if let Some(ops) = allowed_operations {
        let ops_set: BTreeSet<Term> = ops.iter().map(|op| Term::Str((*op).to_string())).collect();
        let mut check = Check::try_from("check if req_operation($op), {ops}.contains($op)")
            .map_err(|e| GuardError::Biscuit(format!("failed to parse operation check: {e}")))?;
        check
            .set("ops", Term::Set(ops_set))
            .map_err(|e| GuardError::Biscuit(format!("failed to bind operation param: {e}")))?;
        block
            .add_check(check)
            .map_err(|e| GuardError::Biscuit(format!("failed to add operation check: {e}")))?;
    }

    if let Some(exp) = expires_at {
        let exp_unix = exp.timestamp();
        let mut check = Check::try_from("check if req_time($t), $t <= {exp}")
            .map_err(|e| GuardError::Biscuit(format!("failed to parse expiry check: {e}")))?;
        check
            .set("exp", Term::Integer(exp_unix))
            .map_err(|e| GuardError::Biscuit(format!("failed to bind expiry param: {e}")))?;
        block
            .add_check(check)
            .map_err(|e| GuardError::Biscuit(format!("failed to add expiry check: {e}")))?;
    }

    let attenuated = unverified
        .append(block)
        .map_err(|e| GuardError::Biscuit(format!("failed to append attenuation block: {e}")))?;

    attenuated
        .to_base64()
        .map_err(|e| GuardError::Biscuit(format!("failed to encode attenuated biscuit: {e}")))
}

fn system_time_to_utc(now: std::time::SystemTime) -> Result<DateTime<Utc>, String> {
    let d = now
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| format!("system clock is before Unix epoch: {e}"))?;
    DateTime::<Utc>::from_timestamp(d.as_secs() as i64, d.subsec_nanos())
        .ok_or_else(|| "system clock timestamp out of UTC range".to_string())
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
    let now_utc = match system_time_to_utc(std::time::SystemTime::now()) {
        Ok(dt) => dt,
        Err(reason) => {
            return BiscuitVerificationResult {
                valid: false,
                reason,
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
    if token_b64.len() > MAX_BISCUIT_TOKEN_B64_BYTES {
        return BiscuitVerificationResult {
            valid: false,
            reason: format!(
                "biscuit token size {} exceeds maximum {} bytes",
                token_b64.len(),
                MAX_BISCUIT_TOKEN_B64_BYTES
            ),
            error_code: ERROR_CODE_BISCUIT_INVALID.to_string(),
            attenuation_depth: 0,
        };
    }

    for (label, value) in [
        ("workspace_id", workspace_id),
        ("resource_urn", resource_urn),
        ("operation", operation),
    ] {
        if let Err(err) = validate_biscuit_claim(label, value) {
            return BiscuitVerificationResult {
                valid: false,
                reason: err.to_string(),
                error_code: ERROR_CODE_BISCUIT_INVALID.to_string(),
                attenuation_depth: 0,
            };
        }
    }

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
    if attenuation_depth > MAX_ATTENUATION_DEPTH {
        return BiscuitVerificationResult {
            valid: false,
            reason: format!(
                "biscuit attenuation depth {attenuation_depth} exceeds maximum {MAX_ATTENUATION_DEPTH}"
            ),
            error_code: ERROR_CODE_BISCUIT_INVALID.to_string(),
            attenuation_depth,
        };
    }

    let now_unix = now.timestamp();
    let mut authorizer = Authorizer::new();

    let facts = [
        Fact::new(
            "req_workspace".to_string(),
            vec![Term::Str(workspace_id.to_string())],
        ),
        Fact::new(
            "req_resource".to_string(),
            vec![Term::Str(resource_urn.to_string())],
        ),
        Fact::new(
            "req_operation".to_string(),
            vec![Term::Str(operation.to_string())],
        ),
        Fact::new("req_time".to_string(), vec![Term::Integer(now_unix)]),
    ];

    for fact in facts {
        if let Err(err) = authorizer.add_fact(fact) {
            return BiscuitVerificationResult {
                valid: false,
                reason: format!("failed to add request fact to authorizer: {err}"),
                error_code: ERROR_CODE_BISCUIT_INVALID.to_string(),
                attenuation_depth,
            };
        }
    }

    if let Err(err) = authorizer.add_code(AUTHORIZER_POLICY) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration as ChronoDuration;

    #[test]
    fn datalog_injection_strings_are_treated_as_literals() {
        let root = generate_keypair();
        let pub_key = root.public();
        let now = Utc::now();
        let exp = now + ChronoDuration::hours(1);

        let payloads = [
            "\"); allow if true; //",
            "ws'\"\\\n\r\t; allow if true;",
            "urn:k8s:prod/\" + \"\\u{0000}\"); deny if false; //",
            "op_日本語_🚀_\"quoted\"",
        ];

        let valid_root = mint_root_token(
            &root,
            "ws_safe",
            &["urn:k8s:safe/"],
            &["read"],
            exp,
        )
        .expect("mint safe root token");

        for payload in payloads {
            // 1. Untrusted injection strings passed to verify_biscuit_at must NEVER grant access
            //    and must fail cleanly with authorization denial (not a Datalog parse error).
            let res_ws = verify_biscuit_at(&valid_root, &pub_key, payload, "urn:k8s:safe/a", "read", now);
            assert!(!res_ws.valid, "injection in workspace_id must not authorize: {payload:?}");
            assert!(
                !res_ws.reason.contains("failed to build Datalog authorizer"),
                "unexpected Datalog parse error for workspace_id={payload:?}: {}",
                res_ws.reason
            );

            let res_res = verify_biscuit_at(&valid_root, &pub_key, "ws_safe", payload, "read", now);
            assert!(!res_res.valid, "injection in resource_urn must not authorize: {payload:?}");
            assert!(
                !res_res.reason.contains("failed to build Datalog authorizer"),
                "unexpected Datalog parse error for resource_urn={payload:?}: {}",
                res_res.reason
            );

            let res_op = verify_biscuit_at(&valid_root, &pub_key, "ws_safe", "urn:k8s:safe/a", payload, now);
            assert!(!res_op.valid, "injection in operation must not authorize: {payload:?}");
            assert!(
                !res_op.reason.contains("failed to build Datalog authorizer"),
                "unexpected Datalog parse error for operation={payload:?}: {}",
                res_op.reason
            );

            // 2. Payloads containing control characters are rejected on mint;
            //    all other special/Unicode strings round-trip as literals.
            if payload.chars().any(|c| c.is_control()) {
                let err = mint_root_token(&root, payload, &[payload], &[payload], exp)
                    .expect_err("control chars must be rejected in mint_root_token");
                assert!(
                    err.to_string().contains("control characters"),
                    "unexpected error for {payload:?}: {err}"
                );
                continue;
            }

            let special_tok = mint_root_token(
                &root,
                payload,
                &[payload],
                &[payload],
                exp,
            )
            .expect("mint literal special-char token");

            let att = attenuate_token(
                &special_tok,
                Some(payload),
                Some(payload),
                Some(&[payload]),
                Some(exp),
            )
            .expect("attenuate literal special-char token");

            let ok = verify_biscuit_at(&att, &pub_key, payload, payload, payload, now);
            assert!(
                ok.valid,
                "exact literal match should authorize for {payload:?}, got: {}",
                ok.reason
            );

            let mismatch = verify_biscuit_at(&att, &pub_key, "other", payload, payload, now);
            assert!(!mismatch.valid, "mismatched workspace must fail for {payload:?}");
        }
    }

    #[test]
    fn oversized_token_rejected_before_base64_decode() {
        let root = generate_keypair();
        let pub_key = root.public();
        let oversized = "A".repeat(MAX_BISCUIT_TOKEN_B64_BYTES + 1);

        let verify_res = verify_biscuit_at(
            &oversized,
            &pub_key,
            "ws_prod",
            "urn:k8s:prod/pod/a",
            "read",
            Utc::now(),
        );
        assert!(!verify_res.valid);
        assert_eq!(verify_res.error_code, ERROR_CODE_BISCUIT_INVALID);
        assert!(
            verify_res.reason.contains("exceeds maximum"),
            "unexpected reason: {}",
            verify_res.reason
        );

        let att_err = attenuate_token(&oversized, Some("ws_prod"), None, None, None)
            .expect_err("oversized token must be rejected in attenuate_token");
        assert!(
            att_err.to_string().contains("exceeds maximum"),
            "unexpected error: {att_err}"
        );
    }

    #[test]
    fn attenuation_depth_cap_enforced_in_attenuate_and_verify() {
        let root = generate_keypair();
        let pub_key = root.public();
        let now = Utc::now();
        let exp = now + ChronoDuration::hours(1);

        let mut token = mint_root_token(&root, "ws_prod", &["urn:k8s:prod/"], &["read"], exp)
            .expect("mint root token");

        // Attenuate up to exact MAX_ATTENUATION_DEPTH (16) -> must succeed and verify.
        for depth in 1..=MAX_ATTENUATION_DEPTH {
            token = attenuate_token(&token, Some("ws_prod"), None, None, None)
                .unwrap_or_else(|e| panic!("attenuation depth {depth} should succeed: {e}"));
        }

        let ok = verify_biscuit_at(&token, &pub_key, "ws_prod", "urn:k8s:prod/a", "read", now);
        assert!(ok.valid, "depth {MAX_ATTENUATION_DEPTH} should verify: {}", ok.reason);
        assert_eq!(ok.attenuation_depth, MAX_ATTENUATION_DEPTH);

        // Next attenuation (17) must be rejected by attenuate_token.
        let err = attenuate_token(&token, Some("ws_prod"), None, None, None)
            .expect_err("attenuation beyond MAX_ATTENUATION_DEPTH must fail");
        assert!(
            err.to_string().contains("maximum"),
            "unexpected error: {err}"
        );

        // Craft a raw token with depth > MAX_ATTENUATION_DEPTH and confirm verify_biscuit_at rejects it.
        let mut raw = UnverifiedBiscuit::from_base64(&token).expect("decode token");
        raw = raw.append(BlockBuilder::new()).expect("append raw block 17");
        let deep_b64 = raw.to_base64().expect("encode deep token");

        let deep_res = verify_biscuit_at(&deep_b64, &pub_key, "ws_prod", "urn:k8s:prod/a", "read", now);
        assert!(!deep_res.valid);
        assert_eq!(deep_res.error_code, ERROR_CODE_BISCUIT_INVALID);
        assert_eq!(deep_res.attenuation_depth, MAX_ATTENUATION_DEPTH + 1);
        assert!(
            deep_res.reason.contains("exceeds maximum"),
            "unexpected reason: {}",
            deep_res.reason
        );
    }

    #[test]
    fn empty_allowed_operations_rejected_and_raw_empty_set_denies() {
        let root = generate_keypair();
        let pub_key = root.public();
        let now = Utc::now();
        let exp = now + ChronoDuration::hours(1);

        let root_tok = mint_root_token(&root, "ws_prod", &["urn:k8s:prod/"], &["read"], exp)
            .expect("mint root token");
        let err = attenuate_token(&root_tok, None, None, Some(&[]), None)
            .expect_err("attenuate with empty operations must be rejected");
        assert!(
            err.to_string().contains("must not be empty"),
            "unexpected error: {err}"
        );

        // Even a crafted raw token with an empty allowed-operations check must deny at verify time.
        let unverified = UnverifiedBiscuit::from_base64(&root_tok).expect("decode root token");
        let mut block = BlockBuilder::new();
        let mut check = Check::try_from("check if req_operation($op), {ops}.contains($op)")
            .expect("parse operation check");
        check
            .set("ops", Term::Set(BTreeSet::new()))
            .expect("bind empty set");
        block.add_check(check).expect("add check");
        let raw_b64 = unverified
            .append(block)
            .expect("append block")
            .to_base64()
            .expect("encode token");
        let res = verify_biscuit_at(&raw_b64, &pub_key, "ws_prod", "urn:k8s:prod/a", "read", now);
        assert!(!res.valid, "raw empty allowed_operations must deny read");
    }

    #[test]
    fn mint_root_token_rejects_empty_wildcard_and_control_chars() {
        let root = generate_keypair();
        let exp = Utc::now() + ChronoDuration::hours(1);
        let too_long = "a".repeat(MAX_BISCUIT_CLAIM_BYTES + 1);

        // Empty / whitespace workspace_id
        for bad_ws in ["", "   ", "\t", "ws\nprod", "ws\0prod", "ws\x7fprod", too_long.as_str()] {
            assert!(
                mint_root_token(&root, bad_ws, &["urn:k8s:prod/"], &["read"], exp).is_err(),
                "mint_root_token must reject workspace_id={bad_ws:?}"
            );
        }

        // Empty resource_prefixes slice
        assert!(
            mint_root_token(&root, "ws_prod", &[], &["read"], exp).is_err(),
            "mint_root_token must reject empty resource_prefixes"
        );

        // Empty / whitespace / control-char / oversized resource prefix (prevents wildcard "")
        for bad_prefix in ["", "   ", "urn:k8s:prod/\n", "urn:k8s:prod/\0", too_long.as_str()] {
            assert!(
                mint_root_token(&root, "ws_prod", &[bad_prefix], &["read"], exp).is_err(),
                "mint_root_token must reject resource_prefix={bad_prefix:?}"
            );
            assert!(
                mint_root_token(&root, "ws_prod", &["urn:k8s:prod/", bad_prefix], &["read"], exp)
                    .is_err(),
                "mint_root_token must reject bad secondary resource_prefix={bad_prefix:?}"
            );
        }

        // Empty operations slice
        assert!(
            mint_root_token(&root, "ws_prod", &["urn:k8s:prod/"], &[], exp).is_err(),
            "mint_root_token must reject empty operations"
        );

        // Empty / whitespace / control-char / oversized operation
        for bad_op in ["", "  ", "read\n", "read\0", "read\x7f", too_long.as_str()] {
            assert!(
                mint_root_token(&root, "ws_prod", &["urn:k8s:prod/"], &[bad_op], exp).is_err(),
                "mint_root_token must reject operation={bad_op:?}"
            );
        }
    }

    #[test]
    fn attenuate_token_rejects_empty_and_control_char_claims() {
        let root = generate_keypair();
        let exp = Utc::now() + ChronoDuration::hours(1);
        let tok = mint_root_token(&root, "ws_prod", &["urn:k8s:prod/"], &["read", "write"], exp)
            .expect("mint valid root token");
        let too_long = "b".repeat(MAX_BISCUIT_CLAIM_BYTES + 1);

        for bad in ["", "   ", "a\nb", "a\0b", "a\rb", "a\x7fb", too_long.as_str()] {
            assert!(
                attenuate_token(&tok, Some(bad), None, None, None).is_err(),
                "attenuate_token must reject workspace_id={bad:?}"
            );
            assert!(
                attenuate_token(&tok, None, Some(bad), None, None).is_err(),
                "attenuate_token must reject resource_prefix={bad:?}"
            );
            assert!(
                attenuate_token(&tok, None, None, Some(&[bad]), None).is_err(),
                "attenuate_token must reject operation={bad:?}"
            );
        }

        assert!(
            attenuate_token(&tok, None, None, Some(&[]), None).is_err(),
            "attenuate_token must reject empty allowed_operations"
        );
    }

    #[test]
    fn verify_biscuit_at_rejects_invalid_request_inputs() {
        let root = generate_keypair();
        let pub_key = root.public();
        let now = Utc::now();
        let exp = now + ChronoDuration::hours(1);
        let tok = mint_root_token(&root, "ws_prod", &["urn:k8s:prod/"], &["read"], exp)
            .expect("mint valid root token");
        let too_long = "c".repeat(MAX_BISCUIT_CLAIM_BYTES + 1);

        // Sanity: valid request authorizes.
        let ok = verify_biscuit_at(&tok, &pub_key, "ws_prod", "urn:k8s:prod/pod/a", "read", now);
        assert!(ok.valid, "valid request should authorize: {}", ok.reason);

        for bad in ["", "   ", "bad\nval", "bad\0val", "bad\x7fval", too_long.as_str()] {
            let r_ws = verify_biscuit_at(&tok, &pub_key, bad, "urn:k8s:prod/pod/a", "read", now);
            assert!(!r_ws.valid, "verify must reject workspace_id={bad:?}");
            assert_eq!(r_ws.error_code, ERROR_CODE_BISCUIT_INVALID);
            assert_eq!(r_ws.attenuation_depth, 0);

            let r_res = verify_biscuit_at(&tok, &pub_key, "ws_prod", bad, "read", now);
            assert!(!r_res.valid, "verify must reject resource_urn={bad:?}");
            assert_eq!(r_res.error_code, ERROR_CODE_BISCUIT_INVALID);
            assert_eq!(r_res.attenuation_depth, 0);

            let r_op = verify_biscuit_at(&tok, &pub_key, "ws_prod", "urn:k8s:prod/pod/a", bad, now);
            assert!(!r_op.valid, "verify must reject operation={bad:?}");
            assert_eq!(r_op.error_code, ERROR_CODE_BISCUIT_INVALID);
            assert_eq!(r_op.attenuation_depth, 0);
        }
    }

    #[test]
    fn system_time_before_unix_epoch_fails_closed() {
        let pre_epoch = std::time::UNIX_EPOCH - std::time::Duration::from_secs(60);
        let err = system_time_to_utc(pre_epoch).expect_err("pre-epoch time must fail closed");
        assert!(err.contains("before Unix epoch"), "unexpected error: {err}");
    }
}
