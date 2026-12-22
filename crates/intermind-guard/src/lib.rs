pub mod biscuit;
pub mod policy;
pub mod redact;
pub mod shell;
pub mod sql;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use biscuit::{attenuate_token, generate_keypair, mint_root_token, verify_biscuit};
pub use policy::{GuardPolicy, RedactionPolicy, ShellPolicy, SqlPolicy};
pub use redact::{redact_text, shannon_entropy, Redactor};
pub use shell::validate_shell;
pub use sql::validate_sql;

#[derive(Debug, Error)]
pub enum GuardError {
    #[error("policy error: {0}")]
    Policy(String),
    #[error("biscuit error: {0}")]
    Biscuit(String),
    #[error("io error: {0}")]
    Io(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyViolation {
    pub rule_id: String,
    pub message: String,
    pub token: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellValidationResult {
    pub allowed: bool,
    pub violations: Vec<PolicyViolation>,
    pub detected_binaries: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqlValidationResult {
    pub allowed: bool,
    pub normalized_sql: String,
    pub violations: Vec<PolicyViolation>,
    pub limit_enforced: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionEntry {
    pub placeholder: String,
    pub category: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionResult {
    pub redacted_text: String,
    pub entries: Vec<RedactionEntry>,
    pub contains_secrets: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BiscuitVerificationResult {
    pub valid: bool,
    pub reason: String,
    pub error_code: String,
    pub attenuation_depth: u32,
}

#[cfg(feature = "grpc")]
pub mod proto {
    tonic::include_proto!("intermind.v1");
}

#[cfg(feature = "python")]
mod python_bindings {
    use super::*;
    use pyo3::exceptions::PyValueError;
    use pyo3::prelude::*;

    fn load_policy(policy_yaml: Option<&str>) -> PyResult<GuardPolicy> {
        match policy_yaml {
            Some(yaml) => {
                GuardPolicy::from_yaml(yaml).map_err(|e| PyValueError::new_err(e.to_string()))
            }
            None => Ok(GuardPolicy::default()),
        }
    }

    #[pyfunction]
    #[pyo3(signature = (command, policy_yaml=None))]
    fn validate_shell(command: &str, policy_yaml: Option<&str>) -> PyResult<String> {
        let policy = load_policy(policy_yaml)?;
        let res = crate::validate_shell(command, &policy.shell);
        serde_json::to_string(&res).map_err(|e| PyValueError::new_err(e.to_string()))
    }

    #[pyfunction]
    #[pyo3(signature = (sql, dialect="postgres", readonly_only=true, policy_yaml=None))]
    fn validate_sql(
        sql: &str,
        dialect: &str,
        readonly_only: bool,
        policy_yaml: Option<&str>,
    ) -> PyResult<String> {
        let policy = load_policy(policy_yaml)?;
        let res = crate::validate_sql(sql, dialect, readonly_only, &policy.sql);
        serde_json::to_string(&res).map_err(|e| PyValueError::new_err(e.to_string()))
    }

    #[pyfunction]
    #[pyo3(signature = (text, session_key, policy_yaml=None))]
    fn redact_text(text: &str, session_key: &str, policy_yaml: Option<&str>) -> PyResult<String> {
        let policy = load_policy(policy_yaml)?;
        let res = crate::redact_text(text, session_key.as_bytes(), &policy.redaction);
        serde_json::to_string(&res).map_err(|e| PyValueError::new_err(e.to_string()))
    }

    #[pyfunction]
    fn verify_biscuit(
        token_b64: &str,
        root_public_key_hex: &str,
        workspace_id: &str,
        resource_urn: &str,
        operation: &str,
        current_time_rfc3339: &str,
    ) -> PyResult<String> {
        let pk_bytes = hex::decode(root_public_key_hex)
            .map_err(|e| PyValueError::new_err(format!("invalid public key hex: {e}")))?;
        let pk = biscuit_auth::PublicKey::from_bytes(&pk_bytes)
            .map_err(|e| PyValueError::new_err(format!("invalid Ed25519 public key: {e}")))?;
        let res = crate::verify_biscuit(
            token_b64,
            &pk,
            workspace_id,
            resource_urn,
            operation,
            current_time_rfc3339,
        );
        serde_json::to_string(&res).map_err(|e| PyValueError::new_err(e.to_string()))
    }

    #[pymodule]
    fn intermind_guard(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(validate_shell, m)?)?;
        m.add_function(wrap_pyfunction!(validate_sql, m)?)?;
        m.add_function(wrap_pyfunction!(redact_text, m)?)?;
        m.add_function(wrap_pyfunction!(verify_biscuit, m)?)?;
        Ok(())
    }
}

#[cfg(feature = "wasm")]
mod wasm_bindings {
    use super::*;
    use wasm_bindgen::prelude::*;

    #[wasm_bindgen]
    pub fn validate_shell_json(command: &str, policy_yaml: Option<String>) -> String {
        let policy = policy_yaml
            .as_deref()
            .and_then(|y| GuardPolicy::from_yaml(y).ok())
            .unwrap_or_default();
        let res = crate::validate_shell(command, &policy.shell);
        serde_json::to_string(&res).unwrap_or_else(|e| format!(r#"{{"allowed":false,"error":"{e}"}}"#))
    }

    #[wasm_bindgen]
    pub fn validate_sql_json(
        sql: &str,
        dialect: &str,
        readonly_only: bool,
        policy_yaml: Option<String>,
    ) -> String {
        let policy = policy_yaml
            .as_deref()
            .and_then(|y| GuardPolicy::from_yaml(y).ok())
            .unwrap_or_default();
        let res = crate::validate_sql(sql, dialect, readonly_only, &policy.sql);
        serde_json::to_string(&res).unwrap_or_else(|e| format!(r#"{{"allowed":false,"error":"{e}"}}"#))
    }

    #[wasm_bindgen]
    pub fn redact_text_json(text: &str, session_key: &str, policy_yaml: Option<String>) -> String {
        let policy = policy_yaml
            .as_deref()
            .and_then(|y| GuardPolicy::from_yaml(y).ok())
            .unwrap_or_default();
        let res = crate::redact_text(text, session_key.as_bytes(), &policy.redaction);
        serde_json::to_string(&res)
            .unwrap_or_else(|e| format!(r#"{{"contains_secrets":false,"error":"{e}"}}"#))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, Duration, Utc};

    fn load_repo_policy() -> GuardPolicy {
        let path = format!(
            "{}/../../contracts/policies/guard-policy.yaml",
            env!("CARGO_MANIFEST_DIR")
        );
        GuardPolicy::from_file(&path).expect("guard-policy.yaml must parse and validate cleanly")
    }

    // -----------------------------------------------------------------------
    // Policy tests
    // -----------------------------------------------------------------------

    #[test]
    fn policy_loads_from_contract_yaml() {
        let policy = load_repo_policy();
        assert_eq!(policy.version, "2.2");
        assert!(policy.shell.allow_stderr_dev_null);
        assert_eq!(policy.sql.enforce_max_limit, 500);
        assert_eq!(policy.redaction.hmac_token_prefix, "<SECRET:");
        assert_eq!(policy.redaction.hmac_token_suffix, ">");
    }

    // -----------------------------------------------------------------------
    // Shell AST tests
    // -----------------------------------------------------------------------

    #[test]
    fn shell_allows_valid_diagnostic_pipeline() {
        let policy = load_repo_policy();
        let res = validate_shell("ps aux 2>/dev/null | grep nginx", &policy.shell);
        assert!(res.allowed, "unexpected violations: {:?}", res.violations);
        assert_eq!(res.detected_binaries, vec!["ps", "grep"]);
    }

    #[test]
    fn shell_blocks_chained_rm() {
        let policy = load_repo_policy();
        let res = validate_shell("ps; rm -rf /", &policy.shell);
        assert!(!res.allowed);
        assert!(res
            .violations
            .iter()
            .any(|v| v.rule_id == "SHELL_BINARY_NOT_ALLOWED" && v.token == "rm"));
    }

    #[test]
    fn shell_blocks_command_substitution_sensitive_path() {
        let policy = load_repo_policy();
        let res = validate_shell("echo $(cat /etc/shadow)", &policy.shell);
        assert!(!res.allowed);
        assert!(res
            .violations
            .iter()
            .any(|v| v.rule_id == "SHELL_BINARY_NOT_ALLOWED" && v.token == "echo"));
        assert!(res
            .violations
            .iter()
            .any(|v| v.rule_id == "SHELL_SENSITIVE_PATH" && v.token.contains("/etc/shadow")));
    }

    #[test]
    fn shell_blocks_sensitive_path_in_allowed_binary() {
        let policy = load_repo_policy();
        let res = validate_shell("cat /etc/shadow", &policy.shell);
        assert!(!res.allowed);
        assert!(res
            .violations
            .iter()
            .any(|v| v.rule_id == "SHELL_SENSITIVE_PATH"));
    }

    #[test]
    fn shell_blocks_forbidden_kubectl_flag() {
        let policy = load_repo_policy();
        let res = validate_shell("kubectl get pods --kubeconfig=/tmp/k", &policy.shell);
        assert!(!res.allowed);
        assert!(res
            .violations
            .iter()
            .any(|v| v.rule_id == "SHELL_FORBIDDEN_KUBECTL_FLAG"));
    }

    #[test]
    fn shell_blocks_disallowed_redirections() {
        let policy = load_repo_policy();
        let r1 = validate_shell("ps aux > /tmp/out.txt", &policy.shell);
        assert!(!r1.allowed);
        assert!(r1
            .violations
            .iter()
            .any(|v| v.rule_id == "SHELL_FORBIDDEN_REDIRECTION"));

        let r2 = validate_shell("ps aux 2>/tmp/err.log", &policy.shell);
        assert!(!r2.allowed);
        assert!(r2
            .violations
            .iter()
            .any(|v| v.rule_id == "SHELL_FORBIDDEN_REDIRECTION"));

        let r3 = validate_shell("grep nginx < /etc/passwd", &policy.shell);
        assert!(!r3.allowed);
        assert!(r3
            .violations
            .iter()
            .any(|v| v.rule_id == "SHELL_FORBIDDEN_REDIRECTION"));
    }

    #[test]
    fn shell_allows_safe_kubectl_readonly() {
        let policy = load_repo_policy();
        let res = validate_shell("kubectl get pods -n checkout", &policy.shell);
        assert!(res.allowed, "unexpected violations: {:?}", res.violations);
        assert_eq!(res.detected_binaries, vec!["kubectl"]);
    }

    // -----------------------------------------------------------------------
    // SQL AST tests
    // -----------------------------------------------------------------------

    #[test]
    fn sql_enforces_limit_when_missing() {
        let policy = load_repo_policy();
        let res = validate_sql("SELECT * FROM orders", "postgres", true, &policy.sql);
        assert!(res.allowed, "unexpected violations: {:?}", res.violations);
        assert!(res.limit_enforced);
        assert!(
            res.normalized_sql.to_uppercase().contains("LIMIT 500"),
            "normalized SQL was: {}",
            res.normalized_sql
        );
    }

    #[test]
    fn sql_clamps_excessive_limit() {
        let policy = load_repo_policy();
        let res = validate_sql(
            "SELECT id FROM orders LIMIT 5000",
            "postgres",
            true,
            &policy.sql,
        );
        assert!(res.allowed);
        assert!(res.limit_enforced);
        assert!(
            res.normalized_sql.to_uppercase().contains("LIMIT 500"),
            "normalized SQL was: {}",
            res.normalized_sql
        );
    }

    #[test]
    fn sql_preserves_valid_small_limit() {
        let policy = load_repo_policy();
        let res = validate_sql(
            "SELECT id FROM orders LIMIT 25",
            "postgres",
            true,
            &policy.sql,
        );
        assert!(res.allowed);
        assert!(!res.limit_enforced);
        assert!(res.normalized_sql.to_uppercase().contains("LIMIT 25"));
    }

    #[test]
    fn sql_blocks_stacked_drop() {
        let policy = load_repo_policy();
        let res = validate_sql("SELECT 1; DROP TABLE users", "postgres", true, &policy.sql);
        assert!(!res.allowed);
        assert!(res
            .violations
            .iter()
            .any(|v| v.rule_id == "SQL_STACKED_STATEMENTS"));
    }

    #[test]
    fn sql_blocks_dml_and_ddl() {
        let policy = load_repo_policy();
        for stmt in [
            "UPDATE users SET role = 'admin' WHERE id = 1",
            "DELETE FROM orders WHERE id = 1",
            "INSERT INTO logs(msg) VALUES ('x')",
            "DROP TABLE users",
            "EXPLAIN DELETE FROM users",
        ] {
            let res = validate_sql(stmt, "postgres", true, &policy.sql);
            assert!(!res.allowed, "expected blocked SQL: {stmt}");
        }
    }

    #[test]
    fn sql_allows_explain_and_show_and_mysql() {
        let policy = load_repo_policy();
        let explain = validate_sql("EXPLAIN SELECT * FROM orders", "postgres", true, &policy.sql);
        assert!(explain.allowed, "violations: {:?}", explain.violations);
        assert!(explain.limit_enforced);

        let show = validate_sql("SHOW TABLES", "mysql", true, &policy.sql);
        assert!(show.allowed, "violations: {:?}", show.violations);
    }

    // -----------------------------------------------------------------------
    // HMAC redaction & entropy tests
    // -----------------------------------------------------------------------

    #[test]
    fn redaction_is_deterministic_per_session() {
        let policy = load_repo_policy();
        let redactor = Redactor::new(b"session-key-alpha".to_vec(), policy.redaction);

        let input = "password=super_secret_pw1 and again password=super_secret_pw1; other password=different_secret_pw2";
        let res = redactor.redact(input);
        assert!(res.contains_secrets);
        assert!(!res.redacted_text.contains("super_secret_pw1"));
        assert!(!res.redacted_text.contains("different_secret_pw2"));

        let tag1 = redactor.pseudonymize("super_secret_pw1");
        let tag2 = redactor.pseudonymize("different_secret_pw2");
        assert_ne!(tag1, tag2);
        assert!(tag1.starts_with("<SECRET:") && tag1.ends_with('>'));
        assert_eq!(tag1.len(), "<SECRET:".len() + 8 + ">".len());
        assert_eq!(res.redacted_text.matches(&tag1).count(), 2);
        assert_eq!(res.redacted_text.matches(&tag2).count(), 1);
    }

    #[test]
    fn redaction_detects_high_entropy_and_known_patterns() {
        let policy = load_repo_policy();
        let redactor = Redactor::new(b"session-key-beta".to_vec(), policy.redaction);

        let high_ent = "aZ9kL2mQ8xR4vW7nP1cT6bY3fH0jD5";
        let input = format!("token blob: {high_ent} and aws AKIAIOSFODNN7EXAMPLE");
        let res = redactor.redact(&input);
        assert!(res.contains_secrets);
        assert!(!res.redacted_text.contains(high_ent));
        assert!(!res.redacted_text.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(res.entries.iter().any(|e| e.category == "high_entropy"));
        assert!(res.entries.iter().any(|e| e.category == "policy_pattern"));
    }

    // -----------------------------------------------------------------------
    // Biscuit attenuation & verification tests
    // -----------------------------------------------------------------------

    #[test]
    fn biscuit_monotonic_attenuation_enforced_offline() {
        let root = generate_keypair();
        let pub_key = root.public();
        let now = DateTime::parse_from_rfc3339("2026-12-22T06:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let root_exp = now + Duration::hours(1);
        let att_exp = now + Duration::minutes(10);

        let root_tok = mint_root_token(
            &root,
            "ws_prod_01",
            &["urn:k8s:prod:checkout/"],
            &["read", "write"],
            root_exp,
        )
        .expect("mint root biscuit");

        let att_tok = attenuate_token(
            &root_tok,
            Some("ws_prod_01"),
            Some("urn:k8s:prod:checkout/pod/"),
            Some(&["read"]),
            Some(att_exp),
        )
        .expect("attenuate biscuit");

        let now_str = now.to_rfc3339();
        let expired_str = (att_exp + Duration::seconds(5)).to_rfc3339();

        // Allowed: matching workspace, narrowed URN prefix, read op, within expiry.
        let ok = verify_biscuit(
            &att_tok,
            &pub_key,
            "ws_prod_01",
            "urn:k8s:prod:checkout/pod/checkout-api-0",
            "read",
            &now_str,
        );
        assert!(ok.valid, "expected valid biscuit: {}", ok.reason);
        assert_eq!(ok.attenuation_depth, 1);

        // Denied: write operation attenuated away.
        let deny_write = verify_biscuit(
            &att_tok,
            &pub_key,
            "ws_prod_01",
            "urn:k8s:prod:checkout/pod/checkout-api-0",
            "write",
            &now_str,
        );
        assert!(!deny_write.valid);
        assert_eq!(deny_write.error_code, "IM_AUTH_BISCUIT_INVALID");

        // Denied: wrong URN prefix (deployment vs pod).
        let deny_urn = verify_biscuit(
            &att_tok,
            &pub_key,
            "ws_prod_01",
            "urn:k8s:prod:checkout/deployment/checkout-api",
            "read",
            &now_str,
        );
        assert!(!deny_urn.valid);

        // Denied: wrong workspace.
        let deny_ws = verify_biscuit(
            &att_tok,
            &pub_key,
            "ws_staging_02",
            "urn:k8s:prod:checkout/pod/checkout-api-0",
            "read",
            &now_str,
        );
        assert!(!deny_ws.valid);

        // Denied: expired timestamp.
        let deny_exp = verify_biscuit(
            &att_tok,
            &pub_key,
            "ws_prod_01",
            "urn:k8s:prod:checkout/pod/checkout-api-0",
            "read",
            &expired_str,
        );
        assert!(!deny_exp.valid);
    }
}
