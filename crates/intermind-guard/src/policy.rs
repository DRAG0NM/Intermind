use std::fs;
use std::path::Path;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::GuardError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardPolicy {
    pub version: String,
    pub shell: ShellPolicy,
    pub sql: SqlPolicy,
    pub redaction: RedactionPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShellPolicy {
    pub allowed_binaries: Vec<String>,
    pub forbidden_redirections: Vec<String>,
    pub allow_stderr_dev_null: bool,
    pub forbidden_kubectl_flags: Vec<String>,
    pub sensitive_path_patterns: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SqlPolicy {
    pub allowed_statements_readonly: Vec<String>,
    pub enforce_max_limit: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactionPolicy {
    pub hmac_token_prefix: String,
    pub hmac_token_suffix: String,
    pub shannon_entropy_threshold: f64,
    pub min_secret_length: usize,
}

impl Default for GuardPolicy {
    fn default() -> Self {
        Self {
            version: "1.0".to_string(),
            shell: ShellPolicy {
                allowed_binaries: vec![
                    "ps",
                    "ss",
                    "ip",
                    "df",
                    "free",
                    "uptime",
                    "cat",
                    "head",
                    "tail",
                    "grep",
                    "kubectl",
                    "journalctl",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                forbidden_redirections: vec![">", ">>", "<"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                allow_stderr_dev_null: true,
                forbidden_kubectl_flags: vec![
                    "--kubeconfig",
                    "--token",
                    "--as",
                    "--as-group",
                    "--client-key",
                    "--server",
                    "-s",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                sensitive_path_patterns: vec![
                    r"(?i)(^|/)(shadow|passwd|sudoers|\.ssh|id_rsa|id_ed25519|kubeconfig|\.env(\..+)?|keyring|secrets?)($|/)".to_string(),
                    r"(?i)(^|/)proc/(?:self|thread-self|[0-9]+|\*|[^/]+)/(?:environ|mem|cmdline|maps)($|/)".to_string(),
                    r"(?i)^/proc/kcore$".to_string(),
                    r"(?i)\.(pem|key|p12|pfx|jks|kdbx)$".to_string(),
                ],
            },
            sql: SqlPolicy {
                allowed_statements_readonly: vec!["SELECT", "EXPLAIN", "SHOW"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                enforce_max_limit: 500,
            },
            redaction: RedactionPolicy {
                hmac_token_prefix: "<SECRET:".to_string(),
                hmac_token_suffix: ">".to_string(),
                shannon_entropy_threshold: 4.5,
                min_secret_length: 20,
            },
        }
    }
}

impl GuardPolicy {
    /// Parse and validate a `guard-policy.yaml` document.
    pub fn from_yaml(yaml: &str) -> Result<Self, GuardError> {
        let policy: GuardPolicy = serde_yaml::from_str(yaml)
            .map_err(|e| GuardError::Policy(format!("failed to parse policy YAML: {e}")))?;
        policy.validate()?;
        Ok(policy)
    }

    /// Load and validate policy from a file path.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, GuardError> {
        let path_ref = path.as_ref();
        let contents = fs::read_to_string(path_ref).map_err(|e| {
            GuardError::Policy(format!(
                "failed to read policy file {}: {e}",
                path_ref.display()
            ))
        })?;
        Self::from_yaml(&contents)
    }

    /// Load policy from file, falling back to `GuardPolicy::default()` on missing/invalid file.
    pub fn from_file_or_default(path: impl AsRef<Path>) -> Self {
        Self::from_file(path).unwrap_or_default()
    }

    /// Validate policy invariants and pre-check regular expressions.
    pub fn validate(&self) -> Result<(), GuardError> {
        if self.version.trim().is_empty() {
            return Err(GuardError::Policy("policy version must not be empty".into()));
        }
        if self.shell.allowed_binaries.is_empty() {
            return Err(GuardError::Policy(
                "shell.allowed_binaries must not be empty".into(),
            ));
        }
        self.compile_sensitive_path_regexes()?;

        if self.sql.allowed_statements_readonly.is_empty() {
            return Err(GuardError::Policy(
                "sql.allowed_statements_readonly must not be empty".into(),
            ));
        }
        if self.sql.enforce_max_limit == 0 {
            return Err(GuardError::Policy(
                "sql.enforce_max_limit must be greater than 0".into(),
            ));
        }
        if self.redaction.hmac_token_prefix.is_empty()
            || self.redaction.hmac_token_suffix.is_empty()
        {
            return Err(GuardError::Policy(
                "redaction HMAC prefix/suffix must not be empty".into(),
            ));
        }
        if self.redaction.shannon_entropy_threshold <= 0.0
            || !self.redaction.shannon_entropy_threshold.is_finite()
        {
            return Err(GuardError::Policy(
                "redaction.shannon_entropy_threshold must be a positive finite number".into(),
            ));
        }
        if self.redaction.min_secret_length == 0 {
            return Err(GuardError::Policy(
                "redaction.min_secret_length must be greater than 0".into(),
            ));
        }
        Ok(())
    }

    pub fn compile_sensitive_path_regexes(&self) -> Result<Vec<Regex>, GuardError> {
        self.shell
            .sensitive_path_patterns
            .iter()
            .map(|pat| {
                Regex::new(pat).map_err(|e| {
                    GuardError::Policy(format!("invalid sensitive_path_pattern '{pat}': {e}"))
                })
            })
            .collect()
    }
}
