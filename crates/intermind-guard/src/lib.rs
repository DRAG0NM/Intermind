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
    use super::GuardPolicy;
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

#[cfg(any(feature = "wasm", test))]
fn load_policy_fail_closed(policy_yaml: Option<&str>) -> Result<GuardPolicy, GuardError> {
    match policy_yaml {
        Some(yaml) => GuardPolicy::from_yaml(yaml),
        None => Ok(GuardPolicy::default()),
    }
}

#[cfg(any(feature = "wasm", test))]
fn validate_shell_json_impl(command: &str, policy_yaml: Option<&str>) -> String {
    let policy = match load_policy_fail_closed(policy_yaml) {
        Ok(p) => p,
        Err(err) => {
            let res = ShellValidationResult {
                allowed: false,
                violations: vec![PolicyViolation {
                    rule_id: "POLICY_PARSE_ERROR".to_string(),
                    message: format!("invalid policy_yaml: {err}"),
                    token: String::new(),
                }],
                detected_binaries: Vec::new(),
            };
            return serde_json::to_string(&res).unwrap_or_else(|_| {
                r#"{"allowed":false,"violations":[],"detected_binaries":[]}"#.to_string()
            });
        }
    };
    let res = crate::validate_shell(command, &policy.shell);
    serde_json::to_string(&res).unwrap_or_else(|e| {
        serde_json::json!({ "allowed": false, "error": e.to_string() }).to_string()
    })
}

#[cfg(any(feature = "wasm", test))]
fn validate_sql_json_impl(
    sql: &str,
    dialect: &str,
    readonly_only: bool,
    policy_yaml: Option<&str>,
) -> String {
    let policy = match load_policy_fail_closed(policy_yaml) {
        Ok(p) => p,
        Err(err) => {
            let res = SqlValidationResult {
                allowed: false,
                normalized_sql: String::new(),
                violations: vec![PolicyViolation {
                    rule_id: "POLICY_PARSE_ERROR".to_string(),
                    message: format!("invalid policy_yaml: {err}"),
                    token: String::new(),
                }],
                limit_enforced: false,
            };
            return serde_json::to_string(&res).unwrap_or_else(|_| {
                r#"{"allowed":false,"normalized_sql":"","violations":[],"limit_enforced":false}"#
                    .to_string()
            });
        }
    };
    let res = crate::validate_sql(sql, dialect, readonly_only, &policy.sql);
    serde_json::to_string(&res).unwrap_or_else(|e| {
        serde_json::json!({ "allowed": false, "error": e.to_string() }).to_string()
    })
}

#[cfg(any(feature = "wasm", test))]
fn redact_text_json_impl(text: &str, session_key: &str, policy_yaml: Option<&str>) -> String {
    let policy = match load_policy_fail_closed(policy_yaml) {
        Ok(p) => p,
        Err(err) => {
            return serde_json::json!({
                "allowed": false,
                "redacted_text": "",
                "entries": [],
                "contains_secrets": true,
                "error": format!("invalid policy_yaml: {err}")
            })
            .to_string();
        }
    };
    let res = crate::redact_text(text, session_key.as_bytes(), &policy.redaction);
    serde_json::to_string(&res).unwrap_or_else(|e| {
        serde_json::json!({
            "allowed": false,
            "redacted_text": "",
            "entries": [],
            "contains_secrets": true,
            "error": e.to_string()
        })
        .to_string()
    })
}

#[cfg(feature = "wasm")]
mod wasm_bindings {
    use super::*;
    use wasm_bindgen::prelude::*;

    #[wasm_bindgen]
    pub fn validate_shell_json(command: &str, policy_yaml: Option<String>) -> String {
        validate_shell_json_impl(command, policy_yaml.as_deref())
    }

    #[wasm_bindgen]
    pub fn validate_sql_json(
        sql: &str,
        dialect: &str,
        readonly_only: bool,
        policy_yaml: Option<String>,
    ) -> String {
        validate_sql_json_impl(sql, dialect, readonly_only, policy_yaml.as_deref())
    }

    #[wasm_bindgen]
    pub fn redact_text_json(text: &str, session_key: &str, policy_yaml: Option<String>) -> String {
        redact_text_json_impl(text, session_key, policy_yaml.as_deref())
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

    // -----------------------------------------------------------------------
    // Round-2 Audit Regression Tests: C2-03, H2-06, H2-07, L2-02, M2-01
    // -----------------------------------------------------------------------

    #[test]
    fn shell_blocks_c2_03_legacy_arithmetic_and_assignment_rhs_pocs() {
        let policy = load_repo_policy();
        for cmd in [
            "x='a[$(id)]'; y=$[x] ps",
            "y=$[$(id)] ps",
            "a='$(touch /tmp/pwn)'; b=$[a] uname",
            "ps $[1+1]",
            "ps \"$[1+1]\"",
            "ps '$[1+1]'",
            "x=$(id) ps",
            "x=`id` ps",
            "x='a[`id`]' ps",
            "a[$(id)]=1 ps",
        ] {
            let res = validate_shell(cmd, &policy.shell);
            assert!(
                !res.allowed,
                "expected C2-03 PoC to be blocked: {cmd}, got {res:?}"
            );
        }
    }

    #[test]
    fn shell_blocks_h2_06_sensitive_paths_recursive_grep_ps_kubectl_ip_ss_journalctl() {
        let policy = load_repo_policy();
        for cmd in [
            // Sensitive paths
            "cat /etc/shadow-",
            "cat /etc/passwd-",
            "cat /etc/gshadow",
            "cat /etc/gshadow-",
            "cat /etc/sudoers",
            "cat /etc/sudoers.d/wheel",
            "cat /etc/ssh/ssh_host_rsa_key",
            "cat /root/.kube/config",
            "cat ~/.aws/credentials",
            "cat ~/.aws/config",
            "cat ~/.bash_history",
            "cat ~/.zsh_history",
            "cat ~/.netrc",
            "cat ~/.pgpass",
            "cat /proc/1/root/etc/hosts",
            "cat /proc/self/root/etc/hosts",
            "cat /proc/1/environ",
            // Recursive grep targeting sensitive/root/tainted paths
            "grep -R password /",
            "grep -r root /etc",
            "grep --recursive secret /root",
            "grep -d recurse key ~",
            "grep -r token $HOME",
            "d=/etc; grep -r root \"$d\"",
            "grep -rn -e secret \"$d\"",
            // ps environment dumps
            "ps eww",
            "ps e",
            "ps auxe",
            "ps -eww",
            // kubectl pre-subcommand flag masquerading, forbidden flags, and secret variants
            "kubectl --cache-dir get delete pod x",
            "kubectl --tls-server-name get delete pod x",
            "kubectl get --raw /api/v1/secrets",
            "kubectl get pods --certificate-authority=/tmp/ca.crt",
            "kubectl get pods --client-certificate=/tmp/client.crt",
            "kubectl get pods --client-key=/tmp/client.key",
            "kubectl get pods --server=https://evil",
            "kubectl get pods -s https://evil",
            "kubectl get pods --token=abc",
            "kubectl get pods --as=system:admin",
            "kubectl get pods --as-group=system:masters",
            "kubectl get secrets",
            "kubectl get secret.v1",
            "kubectl get secrets.v1",
            "kubectl get secrets.v1.core",
            "kubectl get pods,secrets.v1",
            "kubectl get %73ecrets",
            "kubectl get %53ecrets",
            // ip / ss / journalctl bypasses
            "ip -batch /tmp/cmds",
            "ip -b /tmp/cmds",
            "ip -force addr show",
            "ip -netns ns1 addr show",
            "ss --kil",
            "ss --ki",
            "ss -D /tmp/dump",
            "ss -F /tmp/filter",
            "journalctl --rotat",
            "journalctl --vacuum-size=1M",
            "journalctl --flush",
            "journalctl --relinquish-var",
            "journalctl --file=/var/log/journal/x",
        ] {
            let res = validate_shell(cmd, &policy.shell);
            assert!(
                !res.allowed,
                "expected H2-06 PoC to be blocked: {cmd}, got {res:?}"
            );
        }

        // Valid POSIX `ps -e` / `ps -ef` / `ps -eo` and safe grep/ss/journalctl/ip must pass.
        for cmd in [
            "ps -e",
            "ps -ef",
            "ps -eo pid,etime,comm",
            "ps aux",
            "grep -r error /var/log/nginx",
            "ss -tlnp",
            "ss --tcp --listening --numeric",
            "journalctl -u nginx -n 50 --no-pager",
            "journalctl -b -1 -n 20",
            "ip -br addr show",
            "ip -4 route list",
            "kubectl -A get pods",
        ] {
            let res = validate_shell(cmd, &policy.shell);
            assert!(
                res.allowed,
                "expected safe command to pass: {cmd}, got {:?}",
                res.violations
            );
        }
    }

    #[test]
    fn sql_blocks_h2_07_ast_wrappers_functions_executable_comments_and_fixes_l2_02_fetch() {
        let policy = load_repo_policy();

        for (stmt, dialect) in [
            ("SELECT pg_read_file('/etc/passwd') COLLATE \"C\"", "postgres"),
            (
                "SELECT row_number() OVER (PARTITION BY nextval('s')) FROM t",
                "postgres",
            ),
            ("SELECT ARRAY(SELECT nextval('s'))", "postgres"),
            (
                "SELECT (SELECT now() FROM users LIMIT 1 FOR UPDATE) AT TIME ZONE 'UTC'",
                "postgres",
            ),
            (
                "SELECT set_config('app.current_workspace_id', 'x', true)",
                "postgres",
            ),
            ("SELECT pg_catalog.set_config('a', 'b', true)", "postgres"),
            ("SELECT pg_notify('ch', 'payload')", "postgres"),
            ("SELECT pg_advisory_lock(1)", "postgres"),
            ("SELECT lo_create(0)", "postgres"),
            ("SELECT pg_ls_waldir()", "postgres"),
            ("SELECT pg_stat_reset()", "postgres"),
            ("SELECT pg_switch_wal()", "postgres"),
            ("SELECT currval('s')", "postgres"),
            ("SELECT dblink_connect('host=evil')", "postgres"),
            ("SELECT get_lock('l', 1)", "mysql"),
            ("SELECT 1--0 /*!50000 UNION SELECT 2 */", "mysql"),
            ("SELECT /*M!100000 1 */", "mysql"),
        ] {
            let res = validate_sql(stmt, dialect, true, &policy.sql);
            assert!(
                !res.allowed,
                "expected H2-07 SQL PoC to be blocked ({dialect}): {stmt}, got {res:?}"
            );
        }

        // L2-02: FETCH FIRST ... ROWS ONLY must NOT append invalid LIMIT clause.
        let fetch_ok = validate_sql(
            "SELECT id FROM t FETCH FIRST 5 ROWS ONLY",
            "postgres",
            true,
            &policy.sql,
        );
        assert!(
            fetch_ok.allowed,
            "FETCH FIRST 5 ROWS ONLY should be allowed: {:?}",
            fetch_ok.violations
        );
        assert!(!fetch_ok.limit_enforced);
        assert!(
            !fetch_ok.normalized_sql.to_uppercase().contains("LIMIT"),
            "must not append LIMIT to FETCH query: {}",
            fetch_ok.normalized_sql
        );
        assert!(
            fetch_ok.normalized_sql.to_uppercase().contains("FETCH"),
            "FETCH clause should be preserved: {}",
            fetch_ok.normalized_sql
        );

        // Excessive FETCH count should be clamped without appending LIMIT.
        let fetch_big = validate_sql(
            "SELECT id FROM t FETCH FIRST 9999 ROWS ONLY",
            "postgres",
            true,
            &policy.sql,
        );
        assert!(fetch_big.allowed);
        assert!(fetch_big.limit_enforced);
        assert!(!fetch_big.normalized_sql.to_uppercase().contains("LIMIT"));
        assert!(fetch_big.normalized_sql.contains("500"));
    }

    #[test]
    fn redaction_handles_multibyte_utf8_without_panic_and_merges_overlapping_spans() {
        let policy = load_repo_policy();
        let redactor = Redactor::with_known_secrets(
            b"session-key-m201".to_vec(),
            policy.redaction,
            &["inner_secret_99"],
        );

        // Multi-byte UTF-8 immediately adjacent to high-entropy token (previously panicked on slice boundary).
        let utf8_input = "密码🔑密钥aZ9kL2mQ8xR4vW7nP1cT6bY3fH0jD5结束日志";
        let res = redactor.redact(utf8_input);
        assert!(res.contains_secrets);
        assert!(!res.redacted_text.contains("aZ9kL2mQ8xR4vW7nP1cT6bY3fH0jD5"));
        assert!(res.redacted_text.starts_with("密码🔑密钥<SECRET:"));
        assert!(res.redacted_text.ends_with(">结束日志"));

        // Authorization: Basic <b64> (including Proxy-Authorization and URL-safe base64)
        let basic_res = redactor.redact("Authorization: Basic dXNlcjpzZWNyZXQ= Proxy-Authorization: Basic YWJj_ZGVm-123");
        assert!(basic_res.contains_secrets);
        assert!(!basic_res.redacted_text.contains("dXNlcjpzZWNyZXQ="));
        assert!(!basic_res.redacted_text.contains("YWJj_ZGVm-123"));

        // Overlapping outer KV secret + inner known secret: neither outer nor inner leaks.
        let overlap = "password=prefix_inner_secret_99_suffix";
        let overlap_res = redactor.redact(overlap);
        assert!(overlap_res.contains_secrets);
        assert!(!overlap_res.redacted_text.contains("inner_secret_99"));
        assert!(!overlap_res.redacted_text.contains("prefix_"));
        assert!(overlap_res.entries.iter().any(|e| e.category == "hmac_secret"));
    }

    // -----------------------------------------------------------------------
    // Round-3 Audit Regression Tests: H3-09, H3-10, M3-07, L3-02
    // -----------------------------------------------------------------------

    #[test]
    fn sql_blocks_h3_09_xml_adminpack_replication_wait_and_show_where_pocs() {
        let policy = load_repo_policy();

        // H3-09: Dynamic SQL / XML / adminpack / large object / replication / MySQL wait functions
        for (stmt, dialect) in [
            (
                "SELECT query_to_xml('SELECT nextval(''audit_seq'')', true, true, '')",
                "postgres",
            ),
            (
                "SELECT query_to_xml('SELECT pg_read_file(''/etc/passwd'')', true, true, '')",
                "postgres",
            ),
            (
                "SELECT pg_catalog.query_to_xmlschema('SELECT 1', true, true, '')",
                "postgres",
            ),
            (
                "SELECT query_to_xml_and_xmlschema('SELECT 1', true, true, '')",
                "postgres",
            ),
            ("SELECT table_to_xml('users', true, true, '')", "postgres"),
            (
                "SELECT table_to_xmlschema('users', true, true, '')",
                "postgres",
            ),
            (
                "SELECT table_to_xml_and_xmlschema('users', true, true, '')",
                "postgres",
            ),
            ("SELECT database_to_xml(true, true, '')", "postgres"),
            ("SELECT database_to_xmlschema(true, true, '')", "postgres"),
            (
                "SELECT database_to_xml_and_xmlschema(true, true, '')",
                "postgres",
            ),
            (
                "SELECT schema_to_xml('public', true, true, '')",
                "postgres",
            ),
            (
                "SELECT schema_to_xmlschema('public', true, true, '')",
                "postgres",
            ),
            (
                "SELECT schema_to_xml_and_xmlschema('public', true, true, '')",
                "postgres",
            ),
            (
                "SELECT cursor_to_xml('c', 1, true, true, '')",
                "postgres",
            ),
            (
                "SELECT cursor_to_xmlschema('c', true, true, '')",
                "postgres",
            ),
            ("SELECT pg_file_read('/etc/passwd')", "postgres"),
            (
                "SELECT pg_file_write('/tmp/pwn', 'data', false)",
                "postgres",
            ),
            ("SELECT pg_file_rename('/tmp/a', '/tmp/b')", "postgres"),
            ("SELECT pg_file_unlink('/tmp/a')", "postgres"),
            ("SELECT lo_get(12345)", "postgres"),
            ("SELECT pg_log_backend_memory_contexts(1234)", "postgres"),
            ("SELECT pg_create_restore_point('rp1')", "postgres"),
            ("SELECT pg_promote()", "postgres"),
            (
                "SELECT pg_replication_slot_advance('s1', '0/1')",
                "postgres",
            ),
            (
                "SELECT pg_create_logical_replication_slot('s1', 'test_decoding')",
                "postgres",
            ),
            (
                "SELECT pg_create_physical_replication_slot('s1')",
                "postgres",
            ),
            ("SELECT master_pos_wait('binlog.000001', 100)", "mysql"),
            ("SELECT source_pos_wait('binlog.000001', 100)", "mysql"),
            ("SELECT wait_for_executed_gtid_set('uuid:1', 5)", "mysql"),
            (
                "SELECT wait_until_sql_thread_after_gtids('uuid:1', 5)",
                "mysql",
            ),
            // M3-07: SHOW ... WHERE <expr> traversal
            ("SHOW STATUS WHERE SLEEP(5)=0", "mysql"),
            ("SHOW TABLES WHERE GET_LOCK('x', 1)=1", "mysql"),
            ("SHOW VARIABLES WHERE SLEEP(5)=0", "mysql"),
            ("SHOW COLUMNS FROM users WHERE SLEEP(5)=0", "mysql"),
        ] {
            let res = validate_sql(stmt, dialect, true, &policy.sql);
            assert!(
                !res.allowed,
                "expected H3-09/M3-07 SQL PoC to be blocked ({dialect}): {stmt}, got {res:?}"
            );
            assert!(
                res.violations
                    .iter()
                    .any(|v| v.rule_id == "SQL_FORBIDDEN_FUNCTION"),
                "expected SQL_FORBIDDEN_FUNCTION for ({dialect}) {stmt}, got {:?}",
                res.violations
            );
        }

        // Benign SHOW statements without forbidden functions still pass.
        for (stmt, dialect) in [
            ("SHOW STATUS LIKE 'Threads%'", "mysql"),
            ("SHOW TABLES", "mysql"),
            ("SHOW VARIABLES LIKE 'max_connections'", "mysql"),
            ("SHOW COLUMNS FROM users", "mysql"),
        ] {
            let res = validate_sql(stmt, dialect, true, &policy.sql);
            assert!(
                res.allowed,
                "expected benign SHOW to pass ({dialect}): {stmt}, got {:?}",
                res.violations
            );
        }
    }

    #[test]
    fn shell_blocks_h3_10_sensitive_paths_recursive_grep_and_var_expanded_flags() {
        let policy = load_repo_policy();

        for cmd in [
            // Expanded sensitive paths (H3-10)
            "cat /etc/shadow.bak",
            "cat /etc/shadow~",
            "cat /etc/shadow.old",
            "cat /etc/shadow-",
            "cat /etc/gshadow.bak",
            "cat /etc/gshadow~",
            "cat /etc/passwd.bak",
            "cat /etc/passwd.old",
            "cat /etc/passwd~",
            "cat /etc/passwd-",
            "cat /etc/security/opasswd",
            "cat /etc/ssh/ssh_host_rsa_key",
            "cat /etc/ssh/ssh_host_ed25519_key",
            "cat /etc/ssh/ssh_host_ecdsa_key",
            "cat /etc/ssh/id_ecdsa",
            "cat /etc/ssh/server.pem",
            "cat /etc/ssh/server.key",
            "cat /etc/ssh/custom_key",
            "ls /etc/ssh/",
            "cat ~/.bashrc",
            "cat ~/.profile",
            "cat ~/.bash_profile",
            "cat ~/.python_history",
            "cat ~/.sqlite_history",
            "cat ~/.docker/config.json",
            "cat /root/.docker/config.json",
            "cat ~/.npmrc",
            "cat /home/app/.npmrc",
            "cat ~/.pypirc",
            "cat ~/.git-credentials",
            "cat ~/.config/gcloud/credentials.db",
            "cat ~/.azure/accessTokens.json",
            "cat ~/.kube/cache/discovery",
            "cat ~/.aws/sso/cache/token.json",
            // Tightened recursive grep (H3-10)
            "grep -R -a password",
            "grep -r -e password",
            "grep --recursive secret",
            "grep -d recurse password",
            "grep --directories=recurse password",
            "grep -R password .",
            "grep -R password ..",
            "grep -r password logs/app.log",
            "grep -R password /",
            "grep -R password /etc",
            "grep -R password /var",
            "grep -R password /var/run",
            "grep -R password /run",
            "grep -R password /root",
            "grep -R password /proc",
            "grep -R password /sys",
            "grep -R password /home",
            "grep -R password ~",
            "grep -R password /var/log/../../etc/shadow",
            "grep -R password /var/log/*",
            "grep -R password $LOGDIR",
            // Variable-expanded option arguments in ps, ss, journalctl (H3-10 / M3-07)
            "x=eww; ps \"$x\" -p 1",
            "ps $x -p 1",
            "ps ${x} -p 1",
            "x=-K; ss \"$x\"",
            "ss $x",
            "ss ${x}",
            "x=--vacuum-time=1s; journalctl \"$x\"",
            "journalctl $x",
            "journalctl ${x}",
        ] {
            let res = validate_shell(cmd, &policy.shell);
            assert!(
                !res.allowed,
                "expected H3-10/M3-07 shell PoC to be blocked: {cmd}, got {res:?}"
            );
        }

        // Safe recursive grep on explicit log paths must pass.
        for cmd in [
            "grep -r error /var/log/nginx",
            "grep -R timeout /var/log/syslog",
            "grep --recursive panic /tmp/intermind/diag.log",
            "journalctl -u nginx --grep='error$'",
        ] {
            let res = validate_shell(cmd, &policy.shell);
            assert!(
                res.allowed,
                "expected safe command to pass: {cmd}, got {:?}",
                res.violations
            );
        }
    }

    #[test]
    fn redaction_fixes_l3_02_placeholder_idempotency_non_ascii_and_short_creds() {
        let policy = load_repo_policy();
        let redactor = Redactor::with_known_secrets(
            b"session-key-l302".to_vec(),
            policy.redaction,
            &["超级机密密码", "пароль_секрет"],
        );

        // Already valid <SECRET:[0-9a-f]{16}> must NEVER be re-redacted into a nested placeholder.
        let valid_ph = "<SECRET:0123456789abcdef>";
        for sample in [
            valid_ph.to_string(),
            format!("token blob: {valid_ph} ok"),
            format!("Authorization: Bearer {valid_ph}"),
            format!("password={valid_ph}"),
            format!("prefix{valid_ph}suffix"),
        ] {
            let res = redactor.redact(&sample);
            assert!(
                !res.contains_secrets,
                "valid placeholder must not be re-redacted in '{sample}': {res:?}"
            );
            assert_eq!(res.redacted_text, sample);
            assert!(
                !res.redacted_text.contains("<SECRET:<SECRET:"),
                "nested placeholder produced: {}",
                res.redacted_text
            );
        }

        // Non-ASCII known secrets redacted cleanly and idempotently on second pass.
        let non_ascii_log = "用户登录失败 超级机密密码 и пароль_секрет 结束";
        let first = redactor.redact(non_ascii_log);
        assert!(first.contains_secrets);
        assert!(!first.redacted_text.contains("超级机密密码"));
        assert!(!first.redacted_text.contains("пароль_секрет"));
        let second = redactor.redact(&first.redacted_text);
        assert!(
            !second.contains_secrets,
            "second pass must be idempotent: {second:?}"
        );
        assert_eq!(second.redacted_text, first.redacted_text);

        // Detect pass=, password_hint=, and short credentials cleanly.
        for (input, secret) in [
            ("pass=abc", "abc"),
            ("pass=12", "12"),
            ("pwd=xy", "xy"),
            ("db_pass=s3c", "s3c"),
            ("password_hint=mycat", "mycat"),
            (r#"{"password_hint":"first_pet"}"#, "first_pet"),
            ("password=密码", "密码"),
        ] {
            let res = redactor.redact(input);
            assert!(res.contains_secrets, "expected secret detected in: {input}");
            assert!(
                !res.redacted_text.contains(secret),
                "expected '{secret}' redacted from '{input}', got '{}'",
                res.redacted_text
            );
            // Second pass must remain idempotent.
            let again = redactor.redact(&res.redacted_text);
            assert!(
                !again.contains_secrets,
                "second pass re-redacted '{}': {again:?}",
                res.redacted_text
            );
            assert_eq!(again.redacted_text, res.redacted_text);
        }

        // Benign identifiers containing 'pass' substring must NOT false-positive.
        let benign = "bypass=true compass=north passed=10";
        let benign_res = redactor.redact(benign);
        assert!(
            !benign_res.contains_secrets,
            "benign text should not be redacted: {benign_res:?}"
        );
        assert_eq!(benign_res.redacted_text, benign);
    }

    // -----------------------------------------------------------------------
    // v1.8.0 Fix-Verification Regression Tests: H3-09, H3-10, Redaction
    // -----------------------------------------------------------------------

    #[test]
    fn sql_blocks_v180_h3_09_ts_stat_ts_rewrite_and_remaining_pg_functions() {
        let policy = load_repo_policy();

        for stmt in [
            // Exact H3-09 PoCs
            "SELECT * FROM ts_stat('SELECT to_tsvector(''simple'', nextval(''audit_seq'')::text)')",
            "SELECT * FROM ts_stat('SELECT to_tsvector(''simple'', pg_read_file(''/etc/passwd''))')",
            "SELECT ts_rewrite(to_tsquery('a'), 'SELECT ''a''::tsquery, ''b''::tsquery')",
            "SELECT * FROM pg_catalog.TS_STAT('SELECT to_tsvector(''simple'', ''x'')')",
            "SELECT pg_catalog.\"ts_rewrite\"(to_tsquery('a'), 'SELECT ''a''::tsquery, ''b''::tsquery')",
            // Remaining directory-listing / tablespace / collation / replication functions
            "SELECT pg_ls_logicalsnapdir()",
            "SELECT pg_ls_logicalmapdir()",
            "SELECT pg_ls_replslotdir('slot1')",
            "SELECT pg_ls_summariesdir()",
            "SELECT pg_tablespace_location(1663)",
            "SELECT pg_relation_filepath('users')",
            "SELECT pg_filenode_relation(0, 1259)",
            "SELECT pg_import_system_collations('pg_catalog')",
            "SELECT pg_replication_origin_create('orig1')",
            "SELECT pg_replication_origin_drop('orig1')",
            "SELECT pg_replication_origin_advance('orig1', '0/1')",
            "SELECT pg_replication_origin_session_setup('orig1')",
            "SELECT pg_replication_origin_xact_setup('0/1', now())",
            "SELECT pg_logical_emit_message(true, 'p', 'msg')",
        ] {
            let res = validate_sql(stmt, "postgres", true, &policy.sql);
            assert!(
                !res.allowed,
                "expected v1.8.0 H3-09 SQL function to be blocked: {stmt}, got {res:?}"
            );
            assert!(
                res.violations
                    .iter()
                    .any(|v| v.rule_id == "SQL_FORBIDDEN_FUNCTION"),
                "expected SQL_FORBIDDEN_FUNCTION for {stmt}, got {:?}",
                res.violations
            );
        }
    }

    #[test]
    fn shell_v180_h3_10_blocks_residual_paths_and_allows_sshd_config() {
        let policy = load_repo_policy();

        for cmd in [
            "cat ~/.bashrc",
            "cat /root/.bashrc",
            "cat ~/.profile",
            "cat ~/.bash_profile",
            "cat /etc/security/opasswd",
            "cat /etc/security/opasswd.old",
            "cat ~/.python_history",
            "cat ~/.sqlite_history",
            "cat /etc/ssh/ssh_host_rsa_key",
            "cat /etc/ssh/ssh_host_ed25519_key",
            "cat /etc/ssh/ssh_host_ecdsa_key",
            "cat /etc/ssh/id_ecdsa",
            "cat /etc/ssh/id_rsa",
            "cat /etc/ssh/id_ed25519",
            "cat /etc/ssh/ca_key",
            "cat /etc/ssh/host.pem",
            "cat /etc/ssh/host.key",
        ] {
            let res = validate_shell(cmd, &policy.shell);
            assert!(
                !res.allowed,
                "expected v1.8.0 H3-10 sensitive path to be blocked: {cmd}, got {res:?}"
            );
            assert!(
                res.violations
                    .iter()
                    .any(|v| v.rule_id == "SHELL_SENSITIVE_PATH"),
                "expected SHELL_SENSITIVE_PATH for {cmd}, got {:?}",
                res.violations
            );
        }

        // Non-key SSH daemon/client config inspection must remain allowed.
        for cmd in [
            "cat /etc/ssh/sshd_config",
            "cat /etc/ssh/ssh_config",
            "head -n 20 /etc/ssh/sshd_config",
        ] {
            let res = validate_shell(cmd, &policy.shell);
            assert!(
                res.allowed,
                "expected benign SSH config inspection to be allowed: {cmd}, got {:?}",
                res.violations
            );
        }
    }

    #[test]
    fn redaction_fixes_v180_compound_keys_multword_passphrase_and_json_basic_auth() {
        let policy = load_repo_policy();
        let redactor = Redactor::with_known_secrets(
            b"session-key-v180".to_vec(),
            policy.redaction,
            &["overlap_abc", "abc_tail99"],
        );

        // 1. Compound *password / *passwd / *passphrase / *secret / *token / *api_key
        for (input, secret) in [
            ("mypassword=VerySecret123", "VerySecret123"),
            ("dbpasswd=SuperPass42", "SuperPass42"),
            ("mysecret=TopSecret99", "TopSecret99"),
            ("mytoken=TokVal88", "TokVal88"),
            ("my_api_key=KeyVal77", "KeyVal77"),
            ("myApiKey=KeyVal66", "KeyVal66"),
            ("pass=abc", "abc"),
            ("db_pass=abc", "abc"),
            ("pwd=xy", "xy"),
            ("db_pwd=xy", "xy"),
        ] {
            let res = redactor.redact(input);
            assert!(res.contains_secrets, "expected secret detected in: {input}");
            assert!(
                !res.redacted_text.contains(secret),
                "expected '{secret}' redacted from '{input}', got '{}'",
                res.redacted_text
            );
            let again = redactor.redact(&res.redacted_text);
            assert!(!again.contains_secrets, "second pass must be idempotent for '{input}'");
            assert_eq!(again.redacted_text, res.redacted_text);
        }

        // 2. Multi-word passphrases (unquoted up to line/delimiter end AND quoted)
        for input in [
            "passphrase=correct horse battery staple",
            "passphrase=correct horse battery staple; user=alice",
            "passphrase=correct horse battery staple\nuser=alice",
            r#"passphrase="correct horse battery staple""#,
            "passphrase='correct horse battery staple'",
            r#"{"passphrase": "correct horse battery staple", "user": "alice"}"#,
            "ssh_passphrase=correct horse battery staple",
        ] {
            let res = redactor.redact(input);
            assert!(res.contains_secrets, "expected passphrase detected in: {input}");
            for word in ["correct", "horse", "battery", "staple"] {
                assert!(
                    !res.redacted_text.contains(word),
                    "expected entire passphrase redacted (leaked '{word}') from '{input}', got '{}'",
                    res.redacted_text
                );
            }
            let again = redactor.redact(&res.redacted_text);
            assert!(
                !again.contains_secrets,
                "passphrase redaction must be idempotent for '{input}': {again:?}"
            );
            assert_eq!(again.redacted_text, res.redacted_text);
        }

        // 3. JSON Authorization / Proxy-Authorization Basic auth
        for input in [
            r#"{"Authorization":"Basic dXNlcjpwYXNz"}"#,
            r#"{"Authorization": "Basic dXNlcjpwYXNz"}"#,
            r#"{"Proxy-Authorization":"Basic dXNlcjpwYXNz"}"#,
            r#"{"Proxy-Authorization": "Basic dXNlcjpwYXNz"}"#,
        ] {
            let res = redactor.redact(input);
            assert!(res.contains_secrets, "expected JSON Basic auth detected in: {input}");
            assert!(
                !res.redacted_text.contains("dXNlcjpwYXNz"),
                "expected Basic token redacted from '{input}', got '{}'",
                res.redacted_text
            );
            let again = redactor.redact(&res.redacted_text);
            assert!(
                !again.contains_secrets,
                "JSON Basic auth redaction must be idempotent for '{input}'"
            );
            assert_eq!(again.redacted_text, res.redacted_text);
        }

        // 4. Overlapping known secrets must not leak trailing bytes
        let ov = redactor.redact("blob overlap_abc_tail99 end");
        assert!(ov.contains_secrets);
        assert!(!ov.redacted_text.contains("overlap_abc"));
        assert!(!ov.redacted_text.contains("tail99"));

        // 5. Benign bypass/compass/passed remain untouched
        for benign in [
            "bypass=true",
            "bypass=1 compass=north passed=true",
            r#"{"bypass":"true","compass":"north","passed":true}"#,
        ] {
            let res = redactor.redact(benign);
            assert!(
                !res.contains_secrets,
                "benign text should stay untouched for '{benign}': {res:?}"
            );
            assert_eq!(res.redacted_text, benign);
        }
    }

    #[test]
    fn wasm_json_helpers_fail_closed_on_invalid_policy_yaml() {
        let bad_yaml = Some(":::invalid: [yaml");

        let sh_raw = validate_shell_json_impl("ps aux", bad_yaml);
        let sh: serde_json::Value = serde_json::from_str(&sh_raw).expect("valid shell JSON");
        assert_eq!(sh["allowed"], false);
        assert_eq!(sh["violations"][0]["rule_id"], "POLICY_PARSE_ERROR");

        let sq_raw = validate_sql_json_impl("SELECT 1", "postgres", true, bad_yaml);
        let sq: serde_json::Value = serde_json::from_str(&sq_raw).expect("valid sql JSON");
        assert_eq!(sq["allowed"], false);
        assert_eq!(sq["violations"][0]["rule_id"], "POLICY_PARSE_ERROR");

        let rd_raw = redact_text_json_impl("password=supersecret", "sess-k", bad_yaml);
        let rd: serde_json::Value = serde_json::from_str(&rd_raw).expect("valid redact JSON");
        assert_eq!(rd["allowed"], false);
        assert_eq!(rd["redacted_text"], "");
        assert_eq!(rd["contains_secrets"], true);
        assert!(rd["error"].as_str().is_some_and(|s| s.contains("invalid policy_yaml")));
        assert!(!rd_raw.contains("supersecret"));

        // Valid None policy still succeeds.
        let ok_raw = validate_shell_json_impl("ps aux", None);
        let ok: serde_json::Value = serde_json::from_str(&ok_raw).expect("valid shell JSON");
        assert_eq!(ok["allowed"], true);
    }
}
