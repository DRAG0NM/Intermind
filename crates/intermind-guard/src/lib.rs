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
        assert_eq!(policy.version, "1.0");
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
        assert_eq!(tag1.len(), "<SECRET:".len() + 16 + ">".len());
        assert_eq!(res.redacted_text.matches(&tag1).count(), 2);
        assert_eq!(res.redacted_text.matches(&tag2).count(), 1);
    }

    // -----------------------------------------------------------------------
    // Regression tests: C-02, H-05, M-01
    // -----------------------------------------------------------------------

    #[test]
    fn shell_blocks_c02_arithmetic_command_substitution_pocs() {
        let policy = load_repo_policy();
        for cmd in [
            "((x = $(touch /tmp/audit_arith_pwn) + 0))",
            "for ((i=$(touch /tmp/audit_arith_for_pwn); i<1; i++)); do ps; done",
            "x='a[$(id)]'; cat $((x))",
            "cat $((1 + 2))",
            "((a[$(id)]))",
        ] {
            let res = validate_shell(cmd, &policy.shell);
            assert!(
                !res.allowed,
                "expected C-02 arithmetic PoC to be blocked: {cmd}, got {res:?}"
            );
        }
    }

    #[test]
    fn shell_blocks_h05_sensitive_path_obfuscation_and_globs() {
        let policy = load_repo_policy();
        for cmd in [
            "cat /etc/shado?",
            "cat /etc/pass*",
            "cat /etc/{passwd,hosts}",
            "d=/etc; f=passwd; cat $d/$f",
            "cat /etc/sh\"\"adow",
            "cat /etc/shad\\ow",
            "cat /proc/self/environ",
            "cat /proc/1234/environ",
            "cat /proc/*/environ",
            "grep root /etc/pass*",
            "grep root /etc/{passwd,hosts}",
            "cat /etc/./shadow",
        ] {
            let res = validate_shell(cmd, &policy.shell);
            assert!(
                !res.allowed,
                "expected H-05 sensitive path PoC to be blocked: {cmd}, got {res:?}"
            );
        }
    }

    #[test]
    fn shell_blocks_h05_kubectl_and_binary_subcommand_bypasses() {
        let policy = load_repo_policy();
        for cmd in [
            "kubectl delete pod x -n prod",
            "kubectl exec x -- sh -c id",
            "kubectl apply -f deploy.yaml",
            "kubectl scale deployment web --replicas=0",
            "kubectl patch pod x -p '{}'",
            "kubectl edit deployment web",
            "kubectl cp x:/tmp/a /tmp/b",
            "KUBECONFIG=/tmp/evil.yaml kubectl get pods",
            "f=--kubeconfig; kubectl get pods \"$f=/tmp/k\"",
            "kubectl get pods --kubecon\"\"fig=/tmp/k",
            "/tmp/cat /etc/hosts",
            "ip link set eth0 down",
            "ip route del default",
            "ip netns exec ns1 sh",
            "ss -K",
            "ss -tK",
            "ss --kill",
            "journalctl --vacuum-time=1s",
            "journalctl --rotate",
            "journalctl --flush",
        ] {
            let res = validate_shell(cmd, &policy.shell);
            assert!(
                !res.allowed,
                "expected H-05 subcommand/binary PoC to be blocked: {cmd}, got {res:?}"
            );
        }

        // Valid read-only commands must still pass.
        for cmd in [
            "kubectl get pods -n checkout",
            "kubectl -n checkout describe pod api-0",
            "kubectl logs api-0 -n checkout",
            "kubectl top pods",
            "kubectl events -n default",
            "kubectl explain pods.spec",
            "kubectl api-resources",
            "kubectl version",
            "ip addr show",
            "ip route list",
            "ip link show",
            "ip neigh show",
            "ss -tlnp",
            "journalctl -u nginx -n 50",
            "/usr/bin/cat /etc/hosts",
        ] {
            let res = validate_shell(cmd, &policy.shell);
            assert!(
                res.allowed,
                "expected safe read-only command to pass: {cmd}, got {:?}",
                res.violations
            );
        }
    }

    #[test]
    fn sql_blocks_h05_size_comments_explain_analyze_nested_locks_and_side_effect_fns() {
        let policy = load_repo_policy();

        // Max SQL size (262144 bytes).
        let huge = format!("SELECT '{}'", "a".repeat(262_200));
        let res = validate_sql(&huge, "postgres", true, &policy.sql);
        assert!(!res.allowed);
        assert!(res.violations.iter().any(|v| v.rule_id == "SQL_MAX_SIZE_EXCEEDED"));

        // MySQL executable versioned comments.
        for stmt in [
            "SELECT /*!50000 1, */ id FROM users",
            "/*!50000 DROP TABLE users */",
        ] {
            let res = validate_sql(stmt, "mysql", true, &policy.sql);
            assert!(!res.allowed, "expected MySQL executable comment blocked: {stmt}");
            assert!(res
                .violations
                .iter()
                .any(|v| v.rule_id == "SQL_EXECUTABLE_COMMENT_FORBIDDEN"));
        }

        // EXPLAIN ANALYZE variants.
        for stmt in [
            "EXPLAIN ANALYZE SELECT * FROM orders",
            "EXPLAIN (ANALYZE true) SELECT * FROM orders",
            "EXPLAIN (ANALYZE) SELECT * FROM orders",
        ] {
            let res = validate_sql(stmt, "postgres", true, &policy.sql);
            assert!(!res.allowed, "expected EXPLAIN ANALYZE blocked: {stmt}");
            assert!(res
                .violations
                .iter()
                .any(|v| v.rule_id == "SQL_EXPLAIN_ANALYZE_FORBIDDEN"));
        }

        // Nested locking clauses in subqueries / CTEs / JOINs / WHERE IN / EXISTS.
        for stmt in [
            "SELECT * FROM (SELECT id FROM accounts FOR UPDATE) t",
            "SELECT * FROM users u JOIN (SELECT id FROM accounts FOR SHARE) a ON u.id = a.id",
            "SELECT * FROM users WHERE id IN (SELECT user_id FROM orders FOR UPDATE)",
            "SELECT * FROM users WHERE EXISTS (SELECT 1 FROM orders FOR UPDATE)",
            "WITH cte AS (SELECT id FROM accounts FOR UPDATE) SELECT * FROM cte",
        ] {
            let res = validate_sql(stmt, "postgres", true, &policy.sql);
            assert!(!res.allowed, "expected nested locking clause blocked: {stmt}");
            assert!(res
                .violations
                .iter()
                .any(|v| v.rule_id == "SQL_LOCKING_CLAUSE_FORBIDDEN"));
        }

        // Dangerous side-effect functions.
        for stmt in [
            "SELECT pg_read_file('/etc/passwd')",
            "SELECT pg_read_binary_file('/etc/shadow')",
            "SELECT pg_ls_dir('/root')",
            "SELECT pg_stat_file('/etc/passwd')",
            "SELECT pg_sleep(5)",
            "SELECT pg_terminate_backend(1234)",
            "SELECT pg_cancel_backend(1234)",
            "SELECT pg_reload_conf()",
            "SELECT pg_rotate_logfile()",
            "SELECT nextval('orders_id_seq')",
            "SELECT setval('orders_id_seq', 100)",
            "SELECT lo_import('/etc/passwd')",
            "SELECT lo_export(1234, '/tmp/x')",
            "SELECT dblink('host=evil', 'SELECT 1')",
            "SELECT dblink_exec('host=evil', 'DROP TABLE x')",
            "SELECT sleep(5)",
            "SELECT benchmark(1000000, sha1('a'))",
            "SELECT load_file('/etc/passwd')",
            "SELECT pg_catalog.pg_read_file('/etc/passwd')",
            "SELECT * FROM pg_ls_dir('/etc') AS t",
        ] {
            let res = validate_sql(stmt, "postgres", true, &policy.sql);
            assert!(!res.allowed, "expected dangerous SQL function blocked: {stmt}");
            assert!(res
                .violations
                .iter()
                .any(|v| v.rule_id == "SQL_FORBIDDEN_FUNCTION"));
        }
    }

    #[test]
    fn redaction_fixes_m01_bypasses_and_placeholder_reentry() {
        let policy = load_repo_policy();
        let redactor = Redactor::new(b"session-key-m01".to_vec(), policy.redaction);

        // Placeholder re-entry bypass: forged non-16-hex placeholder MUST be redacted.
        let r1 = redactor.redact("password=<SECRET:hunter2>");
        assert!(r1.contains_secrets, "forged placeholder must be redacted");
        assert!(!r1.redacted_text.contains("hunter2"));

        // Double-redaction idempotency with legitimate 16-hex HMAC placeholder.
        let r1_again = redactor.redact(&r1.redacted_text);
        assert!(
            !r1_again.contains_secrets,
            "legitimate 16-hex placeholder should remain idempotent: {:?}",
            r1_again
        );
        assert_eq!(r1_again.redacted_text, r1.redacted_text);

        // JSON quoted secret keys, short passwords >= 4 chars, Redis no-user DSN,
        // Basic auth header, HTTPS embedded credentials.
        for (input, secret) in [
            (r#"{"secret":"hunter2"}"#, "hunter2"),
            (r#"{"password":"abcd"}"#, "abcd"),
            (r#"{"api_key":"k987654"}"#, "k987654"),
            (r#"{"token":"tok99"}"#, "tok99"),
            ("redis://:s3cr3tpass@redis.internal:6379/0", "s3cr3tpass"),
            ("Authorization: Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA=="),
            ("https://admin:topsecret@api.example.com/v1", "topsecret"),
            ("password=pw12", "pw12"),
        ] {
            let res = redactor.redact(input);
            assert!(res.contains_secrets, "expected secret detected in: {input}");
            assert!(
                !res.redacted_text.contains(secret),
                "expected '{secret}' redacted from '{input}', got '{}'",
                res.redacted_text
            );
        }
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
