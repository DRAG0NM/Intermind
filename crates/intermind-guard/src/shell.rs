use std::collections::{HashMap, HashSet};
use std::io::Cursor;
use std::sync::{Arc, OnceLock, RwLock};

use brush_parser::ast::{
    self, AndOr, Command, CommandPrefixOrSuffixItem, CompoundCommand, IoFileRedirectKind,
    IoFileRedirectTarget, IoRedirect, Pipeline, Program, SimpleCommand, Word,
};
use brush_parser::{Parser, ParserOptions, SourceInfo};
use regex::Regex;

use crate::policy::ShellPolicy;
use crate::{PolicyViolation, ShellValidationResult};

const MAX_SUBSTITUTION_DEPTH: usize = 8;
pub const MAX_SHELL_COMMAND_BYTES: usize = 16 * 1024;
const MAX_POLICY_CACHE_ENTRIES: usize = 64;

const ALLOWED_EXECUTABLE_PREFIXES: &[&str] = &["/bin/", "/usr/bin/", "/sbin/", "/usr/sbin/"];

const ALLOWED_KUBECTL_SUBCOMMANDS: &[&str] = &[
    "get",
    "describe",
    "logs",
    "top",
    "events",
    "explain",
    "api-resources",
    "version",
];

const EXTRA_FORBIDDEN_KUBECTL_FLAGS: &[&str] = &[
    "--kubeconfig",
    "--server",
    "-s",
    "--token",
    "--raw",
    "--as",
    "--as-group",
    "--as-uid",
    "--certificate-authority",
    "--client-certificate",
    "--client-key",
    "--password",
    "--username",
    "--insecure-skip-tls-verify",
    "--context",
    "--cluster",
    "--user",
    "--tls-server-name",
];

const ALLOWED_KUBECTL_PRE_SUBCMD_VALUE_FLAGS: &[&str] = &[
    "-n",
    "--namespace",
    "-l",
    "--selector",
    "-o",
    "--output",
    "--field-selector",
    "--sort-by",
];

const ALLOWED_KUBECTL_PRE_SUBCMD_BOOL_FLAGS: &[&str] = &["-A", "--all-namespaces"];

const ALLOWED_IP_FLAGS: &[&str] = &[
    "-4",
    "-6",
    "-br",
    "-brief",
    "--brief",
    "-o",
    "-oneline",
    "--oneline",
    "-s",
    "-stats",
    "--stats",
    "-statistics",
    "--statistics",
    "-d",
    "-details",
    "--details",
    "-c",
    "-color",
    "--color",
    "-j",
    "-json",
    "--json",
    "-p",
    "-pretty",
    "--pretty",
    "-h",
    "-human",
    "-human-readable",
    "--human-readable",
    "-r",
    "-resolve",
    "--resolve",
    "-V",
    "-Version",
    "--Version",
];

const ALLOWED_IP_OBJECTS: &[&str] = &[
    "addr",
    "address",
    "a",
    "route",
    "r",
    "link",
    "l",
    "neigh",
    "neighbour",
    "n",
];

const ALLOWED_IP_ACTIONS: &[&str] = &["show", "list"];

const ALLOWED_SS_SHORT_BOOL_FLAGS: &[char] = &[
    'h', 'V', 'n', 'r', 'a', 'l', 'o', 'e', 'm', 'p', 'i', 's', '4', '6', '0', 't', 'u', 'w', 'x',
    'd', 'S', 'H', 'O', 'Z', 'z', 'T', 'M', 'E', 'b', 'C',
];

const ALLOWED_SS_SHORT_VALUE_FLAGS: &[char] = &['f', 'A'];

const ALLOWED_SS_LONG_BOOL_FLAGS: &[&str] = &[
    "--help",
    "--version",
    "--numeric",
    "--resolve",
    "--all",
    "--listening",
    "--options",
    "--extended",
    "--memory",
    "--processes",
    "--info",
    "--summary",
    "--ipv4",
    "--ipv6",
    "--packet",
    "--tcp",
    "--udp",
    "--raw",
    "--unix",
    "--dccp",
    "--sctp",
    "--vsock",
    "--xdp",
    "--no-header",
    "--oneline",
    "--context",
    "--contexts",
    "--threads",
    "--mptcp",
    "--events",
    "--bpf",
    "--tipc",
    "--inet-sockopt",
    "--tos",
    "--cgroup",
];

const ALLOWED_SS_LONG_VALUE_FLAGS: &[&str] = &["--family", "--query"];

const ALLOWED_JOURNALCTL_SHORT_BOOL_FLAGS: &[char] = &[
    'a', 'e', 'f', 'h', 'k', 'l', 'm', 'q', 'r', 'x', 'N',
];

const ALLOWED_JOURNALCTL_SHORT_VALUE_FLAGS: &[char] = &[
    'b', 'g', 'n', 'o', 'p', 'S', 'U', 'u', 't', 'F', 'c',
];

const ALLOWED_JOURNALCTL_LONG_BOOL_FLAGS: &[&str] = &[
    "--all",
    "--pager-end",
    "--follow",
    "--help",
    "--version",
    "--dmesg",
    "--full",
    "--merge",
    "--quiet",
    "--reverse",
    "--catalog",
    "--no-pager",
    "--no-full",
    "--no-hostname",
    "--utc",
    "--show-cursor",
    "--list-boots",
    "--disk-usage",
    "--system",
    "--user",
    "--fields",
    "--case-sensitive",
    "--no-tail",
    "--header",
    "--verify",
];

const ALLOWED_JOURNALCTL_LONG_VALUE_FLAGS: &[&str] = &[
    "--unit",
    "--user-unit",
    "--lines",
    "--output",
    "--output-fields",
    "--priority",
    "--since",
    "--until",
    "--boot",
    "--identifier",
    "--syslog-identifier",
    "--grep",
    "--facility",
    "--field",
    "--cursor",
    "--after-cursor",
    "--invocation",
    "--namespace",
];

fn builtin_sensitive_regexes() -> &'static [Regex] {
    static BUILTINS: OnceLock<Vec<Regex>> = OnceLock::new();
    BUILTINS.get_or_init(|| {
        [
            r"(?i)(^|/)etc/(?:shadow|gshadow|passwd)[^/]*($|/)",
            r"(?i)(^|/)etc/security/opasswd[^/]*($|/)",
            r"(?i)(^|/)(?:shadow(?:-|~|\.bak|\.old)|gshadow(?:[-~]|\.bak|\.old)?|passwd(?:-|~|\.bak|\.old))($|/)",
            r"(?i)(^|/)etc/sudoers(?:\.d)?($|/)",
            r"(?i)(^|/)etc/ssh/ssh_host_[^/]*($|/)",
            r"(?i)(^|/)ssh_host_[^/]*($|/)",
            r"(?i)(^|/)id_(?:rsa|ed25519|ecdsa|dsa)(?:\.[^/]*)?($|/)",
            r"(?i)/[^/]*_key($|/)",
            r"(?i)\.(?:pem|key)($|/)",
            r"(?i)(^|/)\.docker/config\.json($|/)",
            r"(?i)(^|/)\.npmrc($|/)",
            r"(?i)(^|/)\.pypirc($|/)",
            r"(?i)(^|/)\.git-credentials($|/)",
            r"(?i)(^|/)\.config/gcloud($|/)",
            r"(?i)(^|/)\.azure($|/)",
            r"(?i)(^|/)\.kube($|/)",
            r"(?i)(^|/)\.aws($|/)",
            r"(?i)(^|/)\.(?:bashrc|profile|bash_profile|bash_login|zshrc|zprofile)($|/)",
            r"(?i)(^|/)etc/(?:bash\.bashrc|zshrc|profile(?:\.d)?)($|/)",
            r"(?i)(^|/)\.bash_history($|/)",
            r"(?i)(^|/)\.zsh_history($|/)",
            r"(?i)(^|/)\.(?:python_history|sqlite_history)($|/)",
            r"(?i)(^|/)\.netrc($|/)",
            r"(?i)(^|/)\.pgpass($|/)",
            r"(?i)(^|/)proc/[^/]+/(?:root|environ|mem|cmdline|maps)($|/)",
            r"(?i)(^|/)proc/kcore($|/)",
            r"(?i)(^|/)(?:var/)?run/secrets($|/)",
            r"(?i)(^|/)etc/kubernetes/(?:admin|kubelet|controller-manager|scheduler)\.conf($|/)",
            r"(?i)(^|/)etc/kubernetes/pki($|/)",
            r"(?i)(^|/)etc/ssl/private($|/)",
            r"(?i)(^|/)etc/docker/key\.json($|/)",
            r"(?i)(^|/)var/lib/kubelet/pki($|/)",
            r"(?i)(^|/)etc/etcd/pki($|/)",
            r"(?i)(^|/)etc/vault(?:\.d)?($|/)",
            r"(?i)(^|/)id_(?:ecdsa|ed25519)_sk(?:\.[^/]*)?($|/)",
        ]
        .iter()
        .map(|p| Regex::new(p).expect("valid builtin sensitive path regex"))
        .collect()
    })
}

struct CachedShellPolicy {
    allowed_bins: HashSet<String>,
    sensitive_regexes: Vec<Regex>,
}

fn compiled_policy_cache() -> &'static RwLock<HashMap<(Vec<String>, Vec<String>), Arc<CachedShellPolicy>>>
{
    static CACHE: OnceLock<
        RwLock<HashMap<(Vec<String>, Vec<String>), Arc<CachedShellPolicy>>>,
    > = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn get_or_compile_policy(policy: &ShellPolicy) -> Arc<CachedShellPolicy> {
    let key = (
        policy.allowed_binaries.clone(),
        policy.sensitive_path_patterns.clone(),
    );
    if let Ok(guard) = compiled_policy_cache().read() {
        if let Some(cached) = guard.get(&key) {
            return Arc::clone(cached);
        }
    }

    let sensitive_regexes: Vec<Regex> = policy
        .sensitive_path_patterns
        .iter()
        .filter_map(|p| Regex::new(p).ok())
        .collect();
    let allowed_bins: HashSet<String> = policy.allowed_binaries.iter().cloned().collect();
    let compiled = Arc::new(CachedShellPolicy {
        allowed_bins,
        sensitive_regexes,
    });

    if let Ok(mut guard) = compiled_policy_cache().write() {
        if guard.len() >= MAX_POLICY_CACHE_ENTRIES {
            guard.clear();
        }
        guard.insert(key, Arc::clone(&compiled));
    }
    compiled
}

/// Validate a shell command by parsing its POSIX/Bash AST with `brush-parser`
/// and recursively walking all commands, pipelines, compound blocks, command
/// substitutions, arithmetic expressions, and redirections.
pub fn validate_shell(command: &str, policy: &ShellPolicy) -> ShellValidationResult {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return ShellValidationResult {
            allowed: false,
            violations: vec![PolicyViolation {
                rule_id: "SHELL_EMPTY_COMMAND".to_string(),
                message: "shell command must not be empty".to_string(),
                token: String::new(),
            }],
            detected_binaries: Vec::new(),
        };
    }

    if trimmed.len() > MAX_SHELL_COMMAND_BYTES {
        return ShellValidationResult {
            allowed: false,
            violations: vec![PolicyViolation {
                rule_id: "SHELL_COMMAND_TOO_LARGE".to_string(),
                message: format!(
                    "shell command length {} bytes exceeds maximum {} bytes",
                    trimmed.len(),
                    MAX_SHELL_COMMAND_BYTES
                ),
                token: String::new(),
            }],
            detected_binaries: Vec::new(),
        };
    }

    let compiled = get_or_compile_policy(policy);
    let mut ctx = ShellCheckContext {
        policy,
        compiled,
        violations: Vec::new(),
        detected_binaries: Vec::new(),
        seen_binaries: HashSet::new(),
        depth: 0,
    };

    ctx.parse_and_walk(trimmed);

    ShellValidationResult {
        allowed: ctx.violations.is_empty(),
        violations: ctx.violations,
        detected_binaries: ctx.detected_binaries,
    }
}

struct ShellCheckContext<'a> {
    policy: &'a ShellPolicy,
    compiled: Arc<CachedShellPolicy>,
    violations: Vec<PolicyViolation>,
    detected_binaries: Vec<String>,
    seen_binaries: HashSet<String>,
    depth: usize,
}

impl<'a> ShellCheckContext<'a> {
    fn parse_and_walk(&mut self, script: &str) {
        if self.depth > MAX_SUBSTITUTION_DEPTH {
            self.violations.push(PolicyViolation {
                rule_id: "SHELL_NESTING_LIMIT".to_string(),
                message: "command substitution nesting exceeded maximum depth".to_string(),
                token: script.to_string(),
            });
            return;
        }

        let options = ParserOptions::default();
        let source_info = SourceInfo::default();
        let mut parser = Parser::new(Cursor::new(script.as_bytes()), &options, &source_info);

        match parser.parse_program() {
            Ok(program) => self.walk_program(&program),
            Err(err) => self.violations.push(PolicyViolation {
                rule_id: "SHELL_PARSE_ERROR".to_string(),
                message: format!("failed to parse shell AST: {err}"),
                token: script.to_string(),
            }),
        }
    }

    fn record_binary(&mut self, bin: &str) {
        if self.seen_binaries.insert(bin.to_string()) {
            self.detected_binaries.push(bin.to_string());
        }
    }

    fn check_sensitive_path(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        let unquoted = shell_quote_remove(text);
        let normalized = normalize_path(&unquoted);
        let rhs_normalized = unquoted.split_once('=').map(|(_, rhs)| normalize_path(rhs));

        let candidates: Vec<&str> = {
            let mut v = vec![text, unquoted.as_str(), normalized.as_str()];
            if let Some(ref rhs) = rhs_normalized {
                v.push(rhs.as_str());
            }
            v
        };

        for regex in self
            .compiled
            .sensitive_regexes
            .iter()
            .chain(builtin_sensitive_regexes().iter())
        {
            if candidates.iter().any(|c| regex.is_match(c)) {
                self.violations.push(PolicyViolation {
                    rule_id: "SHELL_SENSITIVE_PATH".to_string(),
                    message: format!(
                        "access to sensitive path matched policy pattern '{}'",
                        regex.as_str()
                    ),
                    token: unquoted,
                });
                return;
            }
        }
    }

    fn check_unsafe_path_expansion(&mut self, binary: &str, raw_arg: &str, unquoted_arg: &str) {
        // Ignore pure short/long flags on file readers like `-n`, `-f`, `--lines=10`.
        if unquoted_arg.starts_with('-') && !unquoted_arg.contains('/') && !unquoted_arg.contains('$')
        {
            return;
        }

        let has_glob = raw_arg.contains('*')
            || raw_arg.contains('?')
            || raw_arg.contains('[')
            || raw_arg.contains('{')
            || raw_arg.contains('}');
        let has_expansion = raw_arg.contains('$') || raw_arg.contains('`');

        let is_file_reader = matches!(binary, "cat" | "head" | "tail");
        let looks_like_path = unquoted_arg.contains('/')
            || unquoted_arg.starts_with('~')
            || raw_arg.starts_with('$');
        let touches_sensitive_root = looks_sensitive_root(&unquoted_arg)
            || looks_sensitive_root(raw_arg);

        if is_file_reader && (has_glob || has_expansion) {
            self.violations.push(PolicyViolation {
                rule_id: "SHELL_UNSAFE_PATH_EXPANSION".to_string(),
                message: format!(
                    "glob or variable expansion is forbidden in '{binary}' path arguments"
                ),
                token: raw_arg.to_string(),
            });
            return;
        }

        if (looks_like_path && (has_glob || has_expansion))
            || (touches_sensitive_root && (has_glob || has_expansion))
        {
            self.violations.push(PolicyViolation {
                rule_id: "SHELL_UNSAFE_PATH_EXPANSION".to_string(),
                message: "glob or variable expansion touching path argument is forbidden"
                    .to_string(),
                token: raw_arg.to_string(),
            });
        }
    }

    /// Inspect an arithmetic expression string from `((...))`, `for ((...))`, or `$((...))`.
    /// Bash arithmetic evaluates `$(...)`, backticks, and array subscripts `a[$(cmd)]`
    /// (including indirect expansion via variable names like `$((x))` where `x='a[$(cmd)]'`).
    fn scan_arithmetic_expr(&mut self, expr: &str, rule_id: &str) {
        self.scan_raw_substitutions(expr);

        // Always reject arithmetic evaluation containing command substitutions,
        // array subscripts, variable expansions, or non-literal identifiers.
        self.violations.push(PolicyViolation {
            rule_id: rule_id.to_string(),
            message: "arithmetic evaluation/expansion is forbidden in readonly guard mode (prevents command substitution and indirect array subscript execution)".to_string(),
            token: expr.to_string(),
        });
    }

    /// Inspect a raw shell word for embedded `$(...)`, `$((...))`, legacy `$[...]`,
    /// backtick `` `...` ``, and process substitution `<(...)` / `>(...)` expressions.
    fn scan_word_substitutions(&mut self, word: &Word) {
        let raw = word.value.as_str();
        let chars: Vec<char> = raw.chars().collect();
        let mut i = 0;
        let mut in_single = false;
        let mut in_double = false;

        while i < chars.len() {
            let c = chars[i];

            // Legacy Bash arithmetic expansion: $[ ... ] — forbidden EVERYWHERE
            // (command words, assignment RHS, quoted/unquoted tokens, arithmetic contexts).
            if c == '$' && i + 1 < chars.len() && chars[i + 1] == '[' {
                if let Some((inner, end_idx)) = extract_bracket_group(&chars, i + 2) {
                    self.depth += 1;
                    self.scan_arithmetic_expr(&inner, "SHELL_FORBIDDEN_ARITHMETIC_EXPANSION");
                    self.depth -= 1;
                    i = end_idx + 1;
                    continue;
                } else {
                    self.violations.push(PolicyViolation {
                        rule_id: "SHELL_FORBIDDEN_ARITHMETIC_EXPANSION".to_string(),
                        message: "legacy arithmetic expansion ($[...]) is forbidden in readonly guard mode".to_string(),
                        token: raw.to_string(),
                    });
                    return;
                }
            }

            if c == '\\' && !in_single {
                i += 2;
                continue;
            }
            if c == '\'' && !in_double {
                in_single = !in_single;
                i += 1;
                continue;
            }
            if c == '"' && !in_single {
                in_double = !in_double;
                i += 1;
                continue;
            }

            if !in_single {
                // Arithmetic expansion: $(( ... ))
                if c == '$' && i + 2 < chars.len() && chars[i + 1] == '(' && chars[i + 2] == '(' {
                    if let Some((inner, end_idx)) = extract_arith_group(&chars, i + 3) {
                        self.depth += 1;
                        self.scan_arithmetic_expr(&inner, "SHELL_FORBIDDEN_ARITHMETIC_EXPANSION");
                        self.depth -= 1;
                        i = end_idx + 1;
                        continue;
                    } else {
                        self.violations.push(PolicyViolation {
                            rule_id: "SHELL_PARSE_ERROR".to_string(),
                            message: "unterminated arithmetic expansion".to_string(),
                            token: raw.to_string(),
                        });
                        return;
                    }
                }

                // Command substitution: $( ... )
                if c == '$' && i + 1 < chars.len() && chars[i + 1] == '(' {
                    if let Some((inner, end_idx)) = extract_paren_group(&chars, i + 2) {
                        self.depth += 1;
                        self.parse_and_walk(&inner);
                        self.depth -= 1;
                        i = end_idx + 1;
                        continue;
                    } else {
                        self.violations.push(PolicyViolation {
                            rule_id: "SHELL_PARSE_ERROR".to_string(),
                            message: "unterminated command substitution".to_string(),
                            token: raw.to_string(),
                        });
                        return;
                    }
                }

                // Process substitution: <( ... ) or >( ... )
                if !in_double && (c == '<' || c == '>') && i + 1 < chars.len() && chars[i + 1] == '('
                {
                    self.violations.push(PolicyViolation {
                        rule_id: "SHELL_FORBIDDEN_SUBSTITUTION".to_string(),
                        message: "process substitution is forbidden by guard policy".to_string(),
                        token: raw.to_string(),
                    });
                    if let Some((inner, end_idx)) = extract_paren_group(&chars, i + 2) {
                        self.depth += 1;
                        self.parse_and_walk(&inner);
                        self.depth -= 1;
                        i = end_idx + 1;
                        continue;
                    } else {
                        return;
                    }
                }

                // Backtick substitution: ` ... `
                if c == '`' {
                    if let Some((inner, end_idx)) = extract_backtick_group(&chars, i + 1) {
                        self.depth += 1;
                        self.parse_and_walk(&inner);
                        self.depth -= 1;
                        i = end_idx + 1;
                        continue;
                    } else {
                        self.violations.push(PolicyViolation {
                            rule_id: "SHELL_PARSE_ERROR".to_string(),
                            message: "unterminated backtick command substitution".to_string(),
                            token: raw.to_string(),
                        });
                        return;
                    }
                }
            }

            i += 1;
        }
    }

    /// Inspect variable assignments (both LHS and RHS, including quoted values) to block
    /// deferred command substitution (`$(...)`, `` `...` ``), legacy arithmetic (`$[...]`),
    /// and array subscript execution payloads (`x='a[$(id)]'`, `a[$(id)]=1`).
    fn check_assignment(&mut self, assign_str: &str, word: &Word) {
        self.scan_raw_substitutions(assign_str);
        self.scan_word_substitutions(word);
        self.check_sensitive_path(assign_str);
        self.check_sensitive_path(&word.value);

        let raw_word = word.value.as_str();
        let unquoted_word = shell_quote_remove(raw_word);
        let unquoted_assign = shell_quote_remove(assign_str);

        let lhs = assign_str.split('=').next().unwrap_or("");
        let has_lhs_subscript = lhs.contains('[');

        let has_dangerous_payload = [
            assign_str,
            raw_word,
            unquoted_word.as_str(),
            unquoted_assign.as_str(),
        ]
        .iter()
        .any(|s| {
            s.contains("$(")
                || s.contains('`')
                || s.contains("$[")
                || s.contains("<(")
                || s.contains(">(")
        });

        if has_lhs_subscript || has_dangerous_payload {
            self.violations.push(PolicyViolation {
                rule_id: "SHELL_FORBIDDEN_ASSIGNMENT_SUBSTITUTION".to_string(),
                message: "command substitution, legacy arithmetic expansion, or array subscript payload is forbidden in variable assignments".to_string(),
                token: raw_word.to_string(),
            });
        }
    }

    fn walk_program(&mut self, program: &Program) {
        for complete_cmd in &program.complete_commands {
            for item in &complete_cmd.0 {
                if matches!(item.1, ast::SeparatorOperator::Async) {
                    self.violations.push(PolicyViolation {
                        rule_id: "SHELL_BACKGROUND_FORBIDDEN".to_string(),
                        message: "background execution (&) is forbidden by guard policy".to_string(),
                        token: "&".to_string(),
                    });
                }
                self.walk_and_or_list(&item.0);
            }
        }
    }

    fn walk_and_or_list(&mut self, list: &ast::AndOrList) {
        self.walk_pipeline(&list.first);
        for additional in &list.additional {
            match additional {
                AndOr::And(pipeline) | AndOr::Or(pipeline) => self.walk_pipeline(pipeline),
            }
        }
    }

    fn walk_pipeline(&mut self, pipeline: &Pipeline) {
        for cmd in &pipeline.seq {
            self.walk_command(cmd);
        }
    }

    fn walk_command(&mut self, cmd: &Command) {
        match cmd {
            Command::Simple(simple) => self.walk_simple_command(simple),
            Command::Compound(compound, redirects) => {
                self.walk_compound_command(compound);
                if let Some(redir_list) = redirects {
                    for redir in &redir_list.0 {
                        self.check_redirect(redir);
                    }
                }
            }
            Command::Function(func_def) => {
                self.violations.push(PolicyViolation {
                    rule_id: "SHELL_FUNCTION_DEFINITION_FORBIDDEN".to_string(),
                    message: "function definitions are forbidden in readonly guard mode"
                        .to_string(),
                    token: func_def.fname.clone(),
                });
                self.walk_compound_command(&func_def.body.0);
            }
            Command::ExtendedTest(expr) => {
                self.violations.push(PolicyViolation {
                    rule_id: "SHELL_EXTENDED_TEST_FORBIDDEN".to_string(),
                    message: "extended test expressions are forbidden in readonly guard mode"
                        .to_string(),
                    token: format!("{expr:?}"),
                });
            }
        }
    }

    fn walk_compound_command(&mut self, compound: &CompoundCommand) {
        match compound {
            CompoundCommand::BraceGroup(ast::BraceGroupCommand(list))
            | CompoundCommand::Subshell(ast::SubshellCommand(list)) => {
                self.walk_compound_list(list);
            }
            CompoundCommand::ForClause(for_cmd) => {
                if let Some(words) = &for_cmd.values {
                    for w in words {
                        self.scan_word_substitutions(w);
                        self.check_sensitive_path(&w.value);
                    }
                }
                self.walk_compound_list(&for_cmd.body.0);
            }
            CompoundCommand::WhileClause(while_cmd) | CompoundCommand::UntilClause(while_cmd) => {
                self.walk_compound_list(&while_cmd.0);
                self.walk_compound_list(&while_cmd.1.0);
            }
            CompoundCommand::IfClause(if_cmd) => {
                self.walk_compound_list(&if_cmd.condition);
                self.walk_compound_list(&if_cmd.then);
                if let Some(elses) = &if_cmd.elses {
                    for else_clause in elses {
                        if let Some(cond) = &else_clause.condition {
                            self.walk_compound_list(cond);
                        }
                        self.walk_compound_list(&else_clause.body);
                    }
                }
            }
            CompoundCommand::CaseClause(case_cmd) => {
                self.scan_word_substitutions(&case_cmd.value);
                self.check_sensitive_path(&case_cmd.value.value);
                for item in &case_cmd.cases {
                    for pat in &item.patterns {
                        self.scan_word_substitutions(pat);
                        self.check_sensitive_path(&pat.value);
                    }
                    if let Some(cmd_list) = &item.cmd {
                        self.walk_compound_list(cmd_list);
                    }
                }
            }
            CompoundCommand::ArithmeticForClause(arith_for) => {
                if let Some(init) = &arith_for.initializer {
                    self.scan_arithmetic_expr(&init.value, "SHELL_FORBIDDEN_ARITHMETIC");
                }
                if let Some(cond) = &arith_for.condition {
                    self.scan_arithmetic_expr(&cond.value, "SHELL_FORBIDDEN_ARITHMETIC");
                }
                if let Some(upd) = &arith_for.updater {
                    self.scan_arithmetic_expr(&upd.value, "SHELL_FORBIDDEN_ARITHMETIC");
                }
                // If header had no expressions at all, still reject arithmetic for loops.
                if arith_for.initializer.is_none()
                    && arith_for.condition.is_none()
                    && arith_for.updater.is_none()
                {
                    self.violations.push(PolicyViolation {
                        rule_id: "SHELL_FORBIDDEN_ARITHMETIC".to_string(),
                        message: "arithmetic for loops are forbidden in readonly guard mode"
                            .to_string(),
                        token: "for ((;;))".to_string(),
                    });
                }
                self.walk_compound_list(&arith_for.body.0);
            }
            CompoundCommand::Arithmetic(arith) => {
                self.scan_arithmetic_expr(&arith.expr.value, "SHELL_FORBIDDEN_ARITHMETIC");
            }
        }
    }

    fn walk_compound_list(&mut self, list: &ast::CompoundList) {
        for item in &list.0 {
            if matches!(item.1, ast::SeparatorOperator::Async) {
                self.violations.push(PolicyViolation {
                    rule_id: "SHELL_BACKGROUND_FORBIDDEN".to_string(),
                    message: "background execution (&) is forbidden by guard policy".to_string(),
                    token: "&".to_string(),
                });
            }
            self.walk_and_or_list(&item.0);
        }
    }

    fn walk_simple_command(&mut self, simple: &SimpleCommand) {
        let mut command_binary: Option<String> = None;
        let mut args: Vec<String> = Vec::new();
        let mut has_kubeconfig_env = false;

        if let Some(prefix) = &simple.prefix {
            for item in &prefix.0 {
                match item {
                    CommandPrefixOrSuffixItem::AssignmentWord(assignment, word) => {
                        let assign_str = assignment.to_string();
                        self.check_assignment(&assign_str, word);
                        let name_part = assign_str.split('=').next().unwrap_or("");
                        if name_part.eq_ignore_ascii_case("KUBECONFIG")
                            || assign_str.to_ascii_uppercase().contains("KUBECONFIG=")
                        {
                            has_kubeconfig_env = true;
                        }
                    }
                    CommandPrefixOrSuffixItem::IoRedirect(redir) => self.check_redirect(redir),
                    CommandPrefixOrSuffixItem::Word(word) => {
                        self.scan_word_substitutions(word);
                        self.check_sensitive_path(&word.value);
                        if command_binary.is_none() {
                            command_binary = Some(word.value.clone());
                        } else {
                            args.push(word.value.clone());
                        }
                    }
                    CommandPrefixOrSuffixItem::ProcessSubstitution(_, subshell) => {
                        self.violations.push(PolicyViolation {
                            rule_id: "SHELL_FORBIDDEN_SUBSTITUTION".to_string(),
                            message: "process substitution is forbidden by guard policy"
                                .to_string(),
                            token: subshell.to_string(),
                        });
                        self.walk_compound_list(&subshell.0);
                    }
                }
            }
        }

        if let Some(word_or_name) = &simple.word_or_name {
            self.scan_word_substitutions(word_or_name);
            self.check_sensitive_path(&word_or_name.value);
            if command_binary.is_none() {
                command_binary = Some(word_or_name.value.clone());
            } else {
                args.push(word_or_name.value.clone());
            }
        }

        if let Some(suffix) = &simple.suffix {
            for item in &suffix.0 {
                match item {
                    CommandPrefixOrSuffixItem::Word(word) => {
                        self.scan_word_substitutions(word);
                        self.check_sensitive_path(&word.value);
                        args.push(word.value.clone());
                    }
                    CommandPrefixOrSuffixItem::IoRedirect(redir) => self.check_redirect(redir),
                    CommandPrefixOrSuffixItem::AssignmentWord(assignment, word) => {
                        let assign_str = assignment.to_string();
                        self.check_assignment(&assign_str, word);
                        if assign_str.to_ascii_uppercase().contains("KUBECONFIG=") {
                            has_kubeconfig_env = true;
                        }
                        args.push(assign_str);
                    }
                    CommandPrefixOrSuffixItem::ProcessSubstitution(_, subshell) => {
                        self.violations.push(PolicyViolation {
                            rule_id: "SHELL_FORBIDDEN_SUBSTITUTION".to_string(),
                            message: "process substitution is forbidden by guard policy"
                                .to_string(),
                            token: subshell.to_string(),
                        });
                        self.walk_compound_list(&subshell.0);
                    }
                }
            }
        }

        if has_kubeconfig_env {
            self.violations.push(PolicyViolation {
                rule_id: "SHELL_FORBIDDEN_KUBECTL_ENV".to_string(),
                message: "KUBECONFIG environment override is forbidden by guard policy".to_string(),
                token: "KUBECONFIG".to_string(),
            });
        }

        if let Some(raw_bin) = command_binary {
            let unquoted = shell_quote_remove(&raw_bin);
            if unquoted.contains('$') || unquoted.contains('`') || raw_bin.contains('$') {
                self.violations.push(PolicyViolation {
                    rule_id: "SHELL_DYNAMIC_COMMAND".to_string(),
                    message: "dynamic command execution via expansion is forbidden".to_string(),
                    token: unquoted,
                });
                return;
            }

            if unquoted.contains('/') && !is_allowed_executable_path(&unquoted) {
                self.violations.push(PolicyViolation {
                    rule_id: "SHELL_BINARY_PATH_NOT_ALLOWED".to_string(),
                    message: format!(
                        "executable path '{unquoted}' is forbidden; only bare names or /bin, /usr/bin, /sbin, /usr/sbin are permitted"
                    ),
                    token: unquoted.clone(),
                });
            }

            let base_bin = unquoted.rsplit('/').next().unwrap_or(&unquoted);
            self.record_binary(base_bin);

            if !self.compiled.allowed_bins.contains(base_bin) {
                self.violations.push(PolicyViolation {
                    rule_id: "SHELL_BINARY_NOT_ALLOWED".to_string(),
                    message: format!("binary '{base_bin}' is not in shell.allowed_binaries"),
                    token: unquoted.clone(),
                });
            }

            let unquoted_args: Vec<String> = args.iter().map(|a| shell_quote_remove(a)).collect();
            for (raw_arg, unq_arg) in args.iter().zip(unquoted_args.iter()) {
                self.check_unsafe_path_expansion(base_bin, raw_arg, unq_arg);
            }

            match base_bin {
                "kubectl" => self.check_kubectl(&args, &unquoted_args),
                "ip" => self.check_ip(&args, &unquoted_args),
                "ss" => self.check_ss(&args, &unquoted_args),
                "journalctl" => self.check_journalctl(&args, &unquoted_args),
                "grep" => self.check_grep(&args, &unquoted_args),
                "ps" => self.check_ps(&args, &unquoted_args),
                _ => {}
            }
        }
    }

    fn scan_raw_substitutions(&mut self, text: &str) {
        let word = Word::from(text.to_string());
        self.scan_word_substitutions(&word);
    }

    fn check_kubectl(&mut self, raw_args: &[String], unquoted_args: &[String]) {
        // 1. Check all forbidden flags (policy + hardened extras), secret resources,
        // and dynamic flag expansions everywhere in arguments.
        for (raw, arg) in raw_args.iter().zip(unquoted_args.iter()) {
            if raw.contains('$') || raw.contains('`') {
                self.violations.push(PolicyViolation {
                    rule_id: "SHELL_FORBIDDEN_KUBECTL_FLAG".to_string(),
                    message: "variable or command expansion in kubectl arguments is forbidden"
                        .to_string(),
                    token: raw.clone(),
                });
            }
            if arg.to_ascii_uppercase().contains("KUBECONFIG=") {
                self.violations.push(PolicyViolation {
                    rule_id: "SHELL_FORBIDDEN_KUBECTL_ENV".to_string(),
                    message: "KUBECONFIG override is forbidden".to_string(),
                    token: arg.clone(),
                });
            }

            let decoded = percent_decode_recursive(arg);
            for candidate in [arg.as_str(), decoded.as_str()] {
                for flag in self
                    .policy
                    .forbidden_kubectl_flags
                    .iter()
                    .map(String::as_str)
                    .chain(EXTRA_FORBIDDEN_KUBECTL_FLAGS.iter().copied())
                {
                    let is_match = if flag.starts_with("--") {
                        candidate == flag
                            || candidate
                                .strip_prefix(flag)
                                .is_some_and(|rest| rest.starts_with('='))
                    } else {
                        !candidate.starts_with("--")
                            && (candidate == flag
                                || (candidate.starts_with(flag) && candidate.len() > flag.len()))
                    };
                    if is_match {
                        self.violations.push(PolicyViolation {
                            rule_id: "SHELL_FORBIDDEN_KUBECTL_FLAG".to_string(),
                            message: format!("kubectl flag '{flag}' is forbidden by guard policy"),
                            token: arg.clone(),
                        });
                        break;
                    }
                }
            }

            if is_forbidden_kubectl_secret_arg(arg) {
                self.violations.push(PolicyViolation {
                    rule_id: "SHELL_FORBIDDEN_KUBECTL_RESOURCE".to_string(),
                    message: "access to Kubernetes Secret resources is forbidden by guard policy"
                        .to_string(),
                    token: arg.clone(),
                });
            }
        }

        // 2. Enforce strict fail-closed pre-subcommand flag allowlist & read-only subcommand allowlist.
        let mut idx = 0usize;
        let mut subcommand: Option<&str> = None;
        while idx < unquoted_args.len() {
            let arg = unquoted_args[idx].as_str();
            if arg == "--" {
                self.violations.push(PolicyViolation {
                    rule_id: "SHELL_FORBIDDEN_KUBECTL_FLAG".to_string(),
                    message: "unexpected '--' before kubectl subcommand".to_string(),
                    token: arg.to_string(),
                });
                return;
            }
            if arg.starts_with('-') {
                if let Some((flag_name, _)) = arg.split_once('=') {
                    if !ALLOWED_KUBECTL_PRE_SUBCMD_VALUE_FLAGS.contains(&flag_name) {
                        self.violations.push(PolicyViolation {
                            rule_id: "SHELL_FORBIDDEN_KUBECTL_FLAG".to_string(),
                            message: format!(
                                "kubectl pre-subcommand flag '{flag_name}' is not in the read-only allowlist"
                            ),
                            token: arg.to_string(),
                        });
                        return;
                    }
                    idx += 1;
                } else if ALLOWED_KUBECTL_PRE_SUBCMD_VALUE_FLAGS.contains(&arg) {
                    if idx + 1 >= unquoted_args.len() {
                        self.violations.push(PolicyViolation {
                            rule_id: "SHELL_FORBIDDEN_KUBECTL_FLAG".to_string(),
                            message: format!(
                                "kubectl pre-subcommand flag '{arg}' is missing its value argument"
                            ),
                            token: arg.to_string(),
                        });
                        return;
                    }
                    // Skip allowlisted flag and its separate value token.
                    idx += 2;
                } else if ALLOWED_KUBECTL_PRE_SUBCMD_BOOL_FLAGS.contains(&arg) {
                    idx += 1;
                } else {
                    // Fail-closed: reject unknown flags before subcommand so a flag value
                    // (e.g. `--cache-dir get delete pod x`) can never masquerade as `get`.
                    self.violations.push(PolicyViolation {
                        rule_id: "SHELL_FORBIDDEN_KUBECTL_FLAG".to_string(),
                        message: format!(
                            "unknown or disallowed kubectl flag '{arg}' before subcommand"
                        ),
                        token: arg.to_string(),
                    });
                    return;
                }
                continue;
            }
            subcommand = Some(arg);
            break;
        }

        match subcommand {
            Some(cmd) if ALLOWED_KUBECTL_SUBCOMMANDS.contains(&cmd) => {}
            Some(cmd) => {
                self.violations.push(PolicyViolation {
                    rule_id: "SHELL_FORBIDDEN_KUBECTL_SUBCOMMAND".to_string(),
                    message: format!(
                        "kubectl subcommand '{cmd}' is not in the read-only allowlist"
                    ),
                    token: cmd.to_string(),
                });
            }
            None => {
                self.violations.push(PolicyViolation {
                    rule_id: "SHELL_FORBIDDEN_KUBECTL_SUBCOMMAND".to_string(),
                    message: "kubectl command requires an explicit read-only subcommand"
                        .to_string(),
                    token: "kubectl".to_string(),
                });
            }
        }
    }

    fn check_ip(&mut self, raw_args: &[String], args: &[String]) {
        for raw in raw_args {
            if contains_shell_expansion(raw) {
                self.violations.push(PolicyViolation {
                    rule_id: "SHELL_FORBIDDEN_IP_COMMAND".to_string(),
                    message: "variable or command expansion in ip arguments is forbidden in readonly guard mode".to_string(),
                    token: raw.clone(),
                });
                return;
            }
        }
        let mut positional: Vec<&str> = Vec::new();
        for arg in args {
            let s = arg.as_str();
            if s.starts_with('-') {
                let allowed_flag = ALLOWED_IP_FLAGS.contains(&s)
                    || s.split_once('=').is_some_and(|(flag, _)| {
                        matches!(flag, "-c" | "-color" | "--color")
                    });
                if !allowed_flag {
                    self.violations.push(PolicyViolation {
                        rule_id: "SHELL_FORBIDDEN_IP_COMMAND".to_string(),
                        message: format!(
                            "ip flag '{s}' is forbidden; only allowlisted read-only flags are permitted"
                        ),
                        token: s.to_string(),
                    });
                    return;
                }
            } else {
                positional.push(s);
            }
        }

        let Some(&obj) = positional.first() else {
            self.violations.push(PolicyViolation {
                rule_id: "SHELL_FORBIDDEN_IP_COMMAND".to_string(),
                message: "ip command requires an explicit read-only object (addr/route/link/neigh)"
                    .to_string(),
                token: "ip".to_string(),
            });
            return;
        };
        if !ALLOWED_IP_OBJECTS.contains(&obj) {
            self.violations.push(PolicyViolation {
                rule_id: "SHELL_FORBIDDEN_IP_COMMAND".to_string(),
                message: format!(
                    "ip object '{obj}' is forbidden; only addr/route/link/neigh are permitted"
                ),
                token: obj.to_string(),
            });
            return;
        }
        if let Some(&action) = positional.get(1) {
            if !ALLOWED_IP_ACTIONS.contains(&action) {
                self.violations.push(PolicyViolation {
                    rule_id: "SHELL_FORBIDDEN_IP_COMMAND".to_string(),
                    message: format!(
                        "ip action '{action}' is forbidden; only show/list are permitted"
                    ),
                    token: action.to_string(),
                });
            }
        }
    }

    fn check_ss(&mut self, raw_args: &[String], args: &[String]) {
        for raw in raw_args {
            if contains_shell_expansion(raw) {
                self.violations.push(PolicyViolation {
                    rule_id: "SHELL_FORBIDDEN_SS_FLAG".to_string(),
                    message: "variable or command expansion in ss arguments is forbidden in readonly guard mode".to_string(),
                    token: raw.clone(),
                });
            }
        }
        let mut expect_value = false;
        for arg in args {
            if expect_value {
                expect_value = false;
                continue;
            }
            if arg == "--" {
                break;
            }
            if arg.starts_with("--") {
                if let Some((flag_name, _)) = arg.split_once('=') {
                    if !ALLOWED_SS_LONG_VALUE_FLAGS.contains(&flag_name) {
                        self.violations.push(PolicyViolation {
                            rule_id: "SHELL_FORBIDDEN_SS_FLAG".to_string(),
                            message: format!(
                                "ss flag '{arg}' is not in the exact read-only allowlist"
                            ),
                            token: arg.clone(),
                        });
                    }
                } else if ALLOWED_SS_LONG_VALUE_FLAGS.contains(&arg.as_str()) {
                    expect_value = true;
                } else if !ALLOWED_SS_LONG_BOOL_FLAGS.contains(&arg.as_str()) {
                    self.violations.push(PolicyViolation {
                        rule_id: "SHELL_FORBIDDEN_SS_FLAG".to_string(),
                        message: format!(
                            "ss flag '{arg}' is not in the exact read-only allowlist"
                        ),
                        token: arg.clone(),
                    });
                }
            } else if arg.starts_with('-') && arg.len() > 1 {
                let mut chars = arg[1..].chars().peekable();
                while let Some(c) = chars.next() {
                    if ALLOWED_SS_SHORT_VALUE_FLAGS.contains(&c) {
                        if chars.peek().is_none() {
                            expect_value = true;
                        }
                        break;
                    } else if !ALLOWED_SS_SHORT_BOOL_FLAGS.contains(&c) {
                        self.violations.push(PolicyViolation {
                            rule_id: "SHELL_FORBIDDEN_SS_FLAG".to_string(),
                            message: format!(
                                "ss short flag '-{c}' in '{arg}' is forbidden in readonly guard mode"
                            ),
                            token: arg.clone(),
                        });
                        break;
                    }
                }
            }
        }
    }

    fn check_journalctl(&mut self, raw_args: &[String], args: &[String]) {
        for raw in raw_args {
            if contains_shell_expansion(raw) {
                self.violations.push(PolicyViolation {
                    rule_id: "SHELL_FORBIDDEN_JOURNALCTL_FLAG".to_string(),
                    message: "variable or command expansion in journalctl arguments is forbidden in readonly guard mode".to_string(),
                    token: raw.clone(),
                });
            }
        }
        let mut expect_value = false;
        let mut prev_was_boot = false;
        for arg in args {
            if expect_value {
                expect_value = false;
                prev_was_boot = false;
                continue;
            }
            if prev_was_boot {
                prev_was_boot = false;
                // Allow negative boot offsets like `journalctl -b -1`.
                if arg.starts_with('-') && arg.len() > 1 && arg[1..].bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
            }
            if arg == "--" {
                break;
            }
            if arg.starts_with("--") {
                if let Some((flag_name, _)) = arg.split_once('=') {
                    if !ALLOWED_JOURNALCTL_LONG_VALUE_FLAGS.contains(&flag_name) {
                        self.violations.push(PolicyViolation {
                            rule_id: "SHELL_FORBIDDEN_JOURNALCTL_FLAG".to_string(),
                            message: format!(
                                "journalctl flag '{arg}' is not in the exact read-only allowlist"
                            ),
                            token: arg.clone(),
                        });
                    }
                } else if arg == "--boot" {
                    prev_was_boot = true;
                } else if ALLOWED_JOURNALCTL_LONG_VALUE_FLAGS.contains(&arg.as_str()) {
                    expect_value = true;
                } else if !ALLOWED_JOURNALCTL_LONG_BOOL_FLAGS.contains(&arg.as_str()) {
                    self.violations.push(PolicyViolation {
                        rule_id: "SHELL_FORBIDDEN_JOURNALCTL_FLAG".to_string(),
                        message: format!(
                            "journalctl flag '{arg}' is not in the exact read-only allowlist"
                        ),
                        token: arg.clone(),
                    });
                }
            } else if arg.starts_with('-') && arg.len() > 1 {
                let mut chars = arg[1..].chars().peekable();
                while let Some(c) = chars.next() {
                    if c == 'b' {
                        if chars.peek().is_none() {
                            prev_was_boot = true;
                        }
                        break;
                    } else if ALLOWED_JOURNALCTL_SHORT_VALUE_FLAGS.contains(&c) {
                        if chars.peek().is_none() {
                            expect_value = true;
                        }
                        break;
                    } else if !ALLOWED_JOURNALCTL_SHORT_BOOL_FLAGS.contains(&c) {
                        self.violations.push(PolicyViolation {
                            rule_id: "SHELL_FORBIDDEN_JOURNALCTL_FLAG".to_string(),
                            message: format!(
                                "journalctl short flag '-{c}' in '{arg}' is forbidden in readonly guard mode"
                            ),
                            token: arg.clone(),
                        });
                        break;
                    }
                }
            }
        }
    }

    fn check_grep(&mut self, raw_args: &[String], unquoted_args: &[String]) {
        let mut is_recursive = false;
        let mut has_explicit_pattern = false;
        let mut positionals: Vec<(&str, &str)> = Vec::new();
        let mut after_double_dash = false;
        let mut idx = 0usize;

        while idx < unquoted_args.len() {
            let raw = raw_args[idx].as_str();
            let unq = unquoted_args[idx].as_str();

            if after_double_dash || !unq.starts_with('-') || unq == "-" {
                positionals.push((raw, unq));
                idx += 1;
                continue;
            }
            if unq == "--" {
                after_double_dash = true;
                idx += 1;
                continue;
            }

            if unq.starts_with("--") {
                if unq == "--recursive" || unq == "--dereference-recursive" {
                    is_recursive = true;
                } else if let Some((flag, val)) = unq.split_once('=') {
                    if flag == "--directories" && val.eq_ignore_ascii_case("recurse") {
                        is_recursive = true;
                    } else if matches!(flag, "--regexp" | "--file") {
                        has_explicit_pattern = true;
                    }
                } else if unq == "--directories" {
                    if let Some(next) = unquoted_args.get(idx + 1) {
                        if next.eq_ignore_ascii_case("recurse") {
                            is_recursive = true;
                        }
                        idx += 2;
                        continue;
                    }
                } else if matches!(unq, "--regexp" | "--file") {
                    has_explicit_pattern = true;
                    idx += 2;
                    continue;
                } else if matches!(
                    unq,
                    "--max-count"
                        | "--after-context"
                        | "--before-context"
                        | "--context"
                        | "--include"
                        | "--exclude"
                        | "--exclude-dir"
                        | "--exclude-from"
                        | "--label"
                        | "--binary-files"
                        | "--devices"
                ) {
                    idx += 2;
                    continue;
                }
                idx += 1;
                continue;
            }

            // Short flag cluster like `-rn`, `-R`, `-d`, `-drecurse`, `-efoo`
            let mut chars = unq[1..].chars().peekable();
            let mut consume_next = false;
            while let Some(c) = chars.next() {
                match c {
                    'r' | 'R' => is_recursive = true,
                    'd' => {
                        let rest: String = chars.collect();
                        if rest.is_empty() {
                            if let Some(next) = unquoted_args.get(idx + 1) {
                                if next.eq_ignore_ascii_case("recurse") {
                                    is_recursive = true;
                                }
                            }
                            consume_next = true;
                        } else if rest.eq_ignore_ascii_case("recurse") {
                            is_recursive = true;
                        }
                        break;
                    }
                    'e' | 'f' => {
                        has_explicit_pattern = true;
                        if chars.peek().is_none() {
                            consume_next = true;
                        }
                        break;
                    }
                    'm' | 'A' | 'B' | 'C' => {
                        if chars.peek().is_none() {
                            consume_next = true;
                        }
                        break;
                    }
                    _ => {}
                }
            }
            idx += if consume_next { 2 } else { 1 };
        }

        if !is_recursive {
            return;
        }

        let target_start = if has_explicit_pattern { 0 } else { 1 };
        let targets: Vec<(&str, &str)> = positionals.iter().skip(target_start).copied().collect();
        if targets.is_empty() {
            self.violations.push(PolicyViolation {
                rule_id: "SHELL_FORBIDDEN_GREP_TARGET".to_string(),
                message: "recursive grep requires an explicit safe log target path (/var/log/... or /tmp/intermind/...)".to_string(),
                token: "grep -r/-R".to_string(),
            });
            return;
        }

        for &(raw_target, unq_target) in &targets {
            let tainted_or_glob = raw_target.contains('$')
                || unq_target.contains('$')
                || raw_target.contains('`')
                || raw_target.contains('*')
                || raw_target.contains('?')
                || raw_target.contains('[')
                || raw_target.contains('{')
                || raw_target.contains('}');
            let is_relative_or_tilde = !unq_target.starts_with('/') || unq_target.starts_with('~');
            let norm = normalize_path(unq_target);
            let is_safe_log_path = norm == "/var/log"
                || norm.starts_with("/var/log/")
                || norm == "/tmp/intermind"
                || norm.starts_with("/tmp/intermind/");

            if tainted_or_glob || is_relative_or_tilde || !is_safe_log_path {
                self.violations.push(PolicyViolation {
                    rule_id: "SHELL_FORBIDDEN_GREP_TARGET".to_string(),
                    message: format!(
                        "recursive grep targeting '{unq_target}' is forbidden; only explicit /var/log/... or /tmp/intermind/... paths are permitted"
                    ),
                    token: raw_target.to_string(),
                });
            }
        }
    }

    fn check_ps(&mut self, raw_args: &[String], args: &[String]) {
        for raw in raw_args {
            if contains_shell_expansion(raw) {
                self.violations.push(PolicyViolation {
                    rule_id: "SHELL_FORBIDDEN_PS_FLAG".to_string(),
                    message: "variable or command expansion in ps arguments is forbidden in readonly guard mode".to_string(),
                    token: raw.clone(),
                });
            }
        }
        const PS_VALUE_LONG_FLAGS: &[&str] = &[
            "--format",
            "--pid",
            "--quick-pid",
            "--ppid",
            "--user",
            "--User",
            "--group",
            "--Group",
            "--tty",
            "--sid",
            "--sort",
            "--cols",
            "--columns",
            "--width",
            "--lines",
            "--rows",
            "--ns",
            "--nslist",
            "--deselect",
        ];
        const PS_POSIX_VALUE_SHORT: &[char] = &[
            'o', 'O', 'p', 'q', 'u', 'U', 'g', 'G', 'C', 't', 's',
        ];
        const PS_BSD_VALUE_SHORT: &[char] = &['o', 'O', 'p', 'q', 'U', 't', 'k'];

        let mut expect_value = false;
        for arg in args {
            if expect_value {
                expect_value = false;
                continue;
            }
            if arg == "--" {
                break;
            }
            if !arg.starts_with('-') {
                // BSD-style option cluster (e.g. `aux`, `e`, `eww`, `auxe`).
                let mut chars = arg.chars().peekable();
                while let Some(c) = chars.next() {
                    if c == 'e' {
                        self.violations.push(PolicyViolation {
                            rule_id: "SHELL_FORBIDDEN_PS_FLAG".to_string(),
                            message: "ps BSD 'e' environment dump flag is forbidden in readonly guard mode".to_string(),
                            token: arg.clone(),
                        });
                        break;
                    }
                    if PS_BSD_VALUE_SHORT.contains(&c) {
                        if chars.peek().is_none() {
                            expect_value = true;
                        }
                        break;
                    }
                }
            } else if arg.starts_with("--") {
                let flag_name = arg.split('=').next().unwrap_or(arg.as_str());
                if flag_name.eq_ignore_ascii_case("--env")
                    || flag_name.eq_ignore_ascii_case("--environment")
                {
                    self.violations.push(PolicyViolation {
                        rule_id: "SHELL_FORBIDDEN_PS_FLAG".to_string(),
                        message: format!(
                            "ps environment flag '{arg}' is forbidden in readonly guard mode"
                        ),
                        token: arg.clone(),
                    });
                } else if !arg.contains('=') && PS_VALUE_LONG_FLAGS.contains(&flag_name) {
                    expect_value = true;
                }
            } else if arg.len() > 1 {
                // POSIX single-dash option cluster. Pure POSIX `-e` / `-ef` / `-eF` / `-eo ...`
                // selects all processes, whereas combining `e` with BSD width/selector flags
                // (`-eww`, `-ew`, `-auxe`, `-xe`, `-ae`) is forbidden.
                let mut seen_e = false;
                let mut seen_bsd_modifier = false;
                let mut chars = arg[1..].chars().peekable();
                while let Some(c) = chars.next() {
                    if c == 'e' {
                        seen_e = true;
                    } else if matches!(c, 'w' | 'a' | 'u' | 'x') {
                        seen_bsd_modifier = true;
                    }
                    if PS_POSIX_VALUE_SHORT.contains(&c) {
                        if chars.peek().is_none() {
                            expect_value = true;
                        }
                        break;
                    }
                }
                if seen_e && seen_bsd_modifier {
                    self.violations.push(PolicyViolation {
                        rule_id: "SHELL_FORBIDDEN_PS_FLAG".to_string(),
                        message: format!(
                            "ps flag '{arg}' combines environment/BSD modifiers and is forbidden in readonly guard mode"
                        ),
                        token: arg.clone(),
                    });
                }
            }
        }
    }

    fn check_redirect(&mut self, redir: &IoRedirect) {
        match redir {
            IoRedirect::File(fd, kind, target) => {
                let target_str = match target {
                    IoFileRedirectTarget::Filename(w) => {
                        self.scan_word_substitutions(w);
                        self.check_sensitive_path(&w.value);
                        shell_quote_remove(&w.value)
                    }
                    IoFileRedirectTarget::Fd(target_fd) => format!("&{target_fd}"),
                    IoFileRedirectTarget::ProcessSubstitution(_, subshell) => {
                        self.violations.push(PolicyViolation {
                            rule_id: "SHELL_FORBIDDEN_SUBSTITUTION".to_string(),
                            message: "process substitution is forbidden by guard policy"
                                .to_string(),
                            token: subshell.to_string(),
                        });
                        self.walk_compound_list(&subshell.0);
                        subshell.to_string()
                    }
                    IoFileRedirectTarget::Duplicate(w) => {
                        self.scan_word_substitutions(w);
                        shell_quote_remove(&w.value)
                    }
                };

                let op_str = match kind {
                    IoFileRedirectKind::Read => "<",
                    IoFileRedirectKind::Write => ">",
                    IoFileRedirectKind::Append => ">>",
                    IoFileRedirectKind::Clobber => ">|",
                    IoFileRedirectKind::ReadAndWrite => "<>",
                    IoFileRedirectKind::DuplicateInput => "<&",
                    IoFileRedirectKind::DuplicateOutput => ">&",
                };

                // Allow strictly `2>/dev/null` when permitted by policy.
                if self.policy.allow_stderr_dev_null
                    && *fd == Some(2)
                    && matches!(kind, IoFileRedirectKind::Write)
                    && target_str == "/dev/null"
                {
                    return;
                }

                let is_forbidden = self
                    .policy
                    .forbidden_redirections
                    .iter()
                    .any(|f| f == op_str)
                    || matches!(
                        kind,
                        IoFileRedirectKind::Clobber
                            | IoFileRedirectKind::ReadAndWrite
                            | IoFileRedirectKind::DuplicateInput
                            | IoFileRedirectKind::DuplicateOutput
                    );

                if is_forbidden {
                    let fd_prefix = fd.map(|n| n.to_string()).unwrap_or_default();
                    self.violations.push(PolicyViolation {
                        rule_id: "SHELL_FORBIDDEN_REDIRECTION".to_string(),
                        message: format!(
                            "redirection '{fd_prefix}{op_str}' is forbidden by guard policy"
                        ),
                        token: format!("{fd_prefix}{op_str}{target_str}"),
                    });
                }
            }
            IoRedirect::HereDocument(_, _) => {
                self.violations.push(PolicyViolation {
                    rule_id: "SHELL_FORBIDDEN_REDIRECTION".to_string(),
                    message: "here-document redirection (<<) is forbidden by guard policy"
                        .to_string(),
                    token: "<<".to_string(),
                });
            }
            IoRedirect::HereString(_, word) => {
                self.scan_word_substitutions(word);
                self.check_sensitive_path(&word.value);
                self.violations.push(PolicyViolation {
                    rule_id: "SHELL_FORBIDDEN_REDIRECTION".to_string(),
                    message: "here-string redirection (<<<) is forbidden by guard policy"
                        .to_string(),
                    token: "<<<".to_string(),
                });
            }
            IoRedirect::OutputAndError(word, append) => {
                self.scan_word_substitutions(word);
                self.check_sensitive_path(&word.value);
                let op = if *append { "&>>" } else { "&>" };
                self.violations.push(PolicyViolation {
                    rule_id: "SHELL_FORBIDDEN_REDIRECTION".to_string(),
                    message: format!("redirection '{op}' is forbidden by guard policy"),
                    token: format!("{op}{}", word.value),
                });
            }
        }
    }
}

/// POSIX shell quote removal: removes unescaped `'`, `"`, and `\` escapes, and
/// decodes Bash ANSI-C `$'...'` escape sequences (`\xHH`, `\NNN`, `\uHHHH`,
/// `\UHHHHHHHH`, `\cX`, `\n`, etc.), so obfuscated tokens like `/etc/sh""adow`,
/// `/etc/shad\ow`, `$'/etc/\x73hadow'`, and `--kubecon""fig=...` normalize to
/// their actual runtime strings.
fn shell_quote_remove(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;

    while let Some(c) = chars.next() {
        if c == '$' && !in_single && !in_double && chars.peek() == Some(&'\'') {
            chars.next();
            decode_ansi_c_single_quoted(&mut chars, &mut out);
            continue;
        }
        if c == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if c == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if c == '\\' && !in_single {
            if let Some(&next) = chars.peek() {
                if in_double {
                    if matches!(next, '"' | '\\' | '$' | '`' | '\n') {
                        chars.next();
                        if next != '\n' {
                            out.push(next);
                        }
                        continue;
                    }
                    out.push(c);
                } else {
                    chars.next();
                    if next != '\n' {
                        out.push(next);
                    }
                }
                continue;
            }
        }
        out.push(c);
    }

    out
}

/// Decode a Bash ANSI-C single-quoted segment starting immediately after `$'`,
/// consuming characters through the closing `'`.
fn decode_ansi_c_single_quoted<I: Iterator<Item = char>>(
    chars: &mut std::iter::Peekable<I>,
    out: &mut String,
) {
    let mut bytes: Vec<u8> = Vec::new();
    while let Some(c) = chars.next() {
        if c == '\'' {
            break;
        }
        if c != '\\' {
            let mut buf = [0u8; 4];
            bytes.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            continue;
        }
        let Some(esc) = chars.next() else {
            bytes.push(b'\\');
            break;
        };
        match esc {
            'a' => bytes.push(0x07),
            'b' => bytes.push(0x08),
            'e' | 'E' => bytes.push(0x1b),
            'f' => bytes.push(0x0c),
            'n' => bytes.push(b'\n'),
            'r' => bytes.push(b'\r'),
            't' => bytes.push(b'\t'),
            'v' => bytes.push(0x0b),
            '\\' => bytes.push(b'\\'),
            '\'' => bytes.push(b'\''),
            '"' => bytes.push(b'"'),
            '?' => bytes.push(b'?'),
            'x' => {
                let mut val = 0u32;
                let mut digits = 0usize;
                while digits < 2 {
                    if let Some(&next) = chars.peek() {
                        if let Some(d) = next.to_digit(16) {
                            val = (val << 4) | d;
                            chars.next();
                            digits += 1;
                            continue;
                        }
                    }
                    break;
                }
                if digits > 0 {
                    bytes.push(val as u8);
                } else {
                    bytes.extend_from_slice(b"\\x");
                }
            }
            'u' | 'U' => {
                let max_digits = if esc == 'u' { 4 } else { 8 };
                let mut val = 0u32;
                let mut digits = 0usize;
                while digits < max_digits {
                    if let Some(&next) = chars.peek() {
                        if let Some(d) = next.to_digit(16) {
                            val = (val << 4) | d;
                            chars.next();
                            digits += 1;
                            continue;
                        }
                    }
                    break;
                }
                if digits > 0 {
                    if let Some(ch) = char::from_u32(val) {
                        let mut buf = [0u8; 4];
                        bytes.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    }
                } else {
                    bytes.push(b'\\');
                    let mut buf = [0u8; 4];
                    bytes.extend_from_slice(esc.encode_utf8(&mut buf).as_bytes());
                }
            }
            '0'..='7' => {
                let mut val = esc.to_digit(8).unwrap();
                let mut digits = 1usize;
                while digits < 3 {
                    if let Some(&next) = chars.peek() {
                        if let Some(d) = next.to_digit(8) {
                            val = (val << 3) | d;
                            chars.next();
                            digits += 1;
                            continue;
                        }
                    }
                    break;
                }
                bytes.push((val & 0xff) as u8);
            }
            'c' => {
                if let Some(ctrl) = chars.next() {
                    if ctrl.is_ascii() {
                        bytes.push((ctrl as u8) & 0x1f);
                    } else {
                        bytes.extend_from_slice(b"\\c");
                        let mut buf = [0u8; 4];
                        bytes.extend_from_slice(ctrl.encode_utf8(&mut buf).as_bytes());
                    }
                } else {
                    bytes.extend_from_slice(b"\\c");
                }
            }
            other => {
                bytes.push(b'\\');
                let mut buf = [0u8; 4];
                bytes.extend_from_slice(other.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push_str(&String::from_utf8_lossy(&bytes));
}

fn normalize_path(path: &str) -> String {
    let is_abs = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    if is_abs {
        format!("/{}", parts.join("/"))
    } else {
        parts.join("/")
    }
}

fn is_allowed_executable_path(path: &str) -> bool {
    if path.contains("..") {
        return false;
    }
    for prefix in ALLOWED_EXECUTABLE_PREFIXES {
        if let Some(rest) = path.strip_prefix(prefix) {
            return !rest.is_empty() && !rest.contains('/');
        }
    }
    false
}

fn looks_sensitive_root(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains("/etc")
        || lower.contains("/proc")
        || lower.contains("/root")
        || lower.contains("/var/run/secrets")
        || lower.contains("/run/secrets")
}

/// Returns `true` when `raw` contains an unescaped shell variable/command expansion
/// (`$...` or `` `...` ``) outside single quotes.
fn contains_shell_expansion(raw: &str) -> bool {
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;

    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && !in_single {
            i += 2;
            continue;
        }
        if c == '\'' && !in_double {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if c == '"' && !in_single {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if !in_single && (c == '$' || c == '`') {
            return true;
        }
        i += 1;
    }

    false
}

fn extract_paren_group(chars: &[char], start: usize) -> Option<(String, usize)> {
    let mut depth = 1usize;
    let mut i = start;
    let mut in_single = false;
    let mut in_double = false;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && !in_single {
            i += 2;
            continue;
        }
        if c == '\'' && !in_double {
            in_single = !in_single;
        } else if c == '"' && !in_single {
            in_double = !in_double;
        } else if !in_single && !in_double {
            if c == '(' {
                depth += 1;
            } else if c == ')' {
                depth -= 1;
                if depth == 0 {
                    let inner: String = chars[start..i].iter().collect();
                    return Some((inner, i));
                }
            }
        }
        i += 1;
    }
    None
}

/// Extract the body of `$(( ... ))`, returning `(inner_expr, index_of_second_closing_paren)`.
fn extract_arith_group(chars: &[char], start: usize) -> Option<(String, usize)> {
    let mut depth = 0usize;
    let mut i = start;
    let mut in_single = false;
    let mut in_double = false;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && !in_single {
            i += 2;
            continue;
        }
        if c == '\'' && !in_double {
            in_single = !in_single;
        } else if c == '"' && !in_single {
            in_double = !in_double;
        } else if !in_single && !in_double {
            if c == '(' {
                depth += 1;
            } else if c == ')' {
                if depth == 0 {
                    if i + 1 < chars.len() && chars[i + 1] == ')' {
                        let inner: String = chars[start..i].iter().collect();
                        return Some((inner, i + 1));
                    }
                    return None;
                }
                depth -= 1;
            }
        }
        i += 1;
    }
    None
}

/// Extract the body of legacy `$[ ... ]`, returning `(inner_expr, index_of_closing_bracket)`.
fn extract_bracket_group(chars: &[char], start: usize) -> Option<(String, usize)> {
    let mut depth = 1usize;
    let mut i = start;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' {
            i += 2;
            continue;
        }
        if c == '[' {
            depth += 1;
        } else if c == ']' {
            depth -= 1;
            if depth == 0 {
                let inner: String = chars[start..i].iter().collect();
                return Some((inner, i));
            }
        }
        i += 1;
    }
    None
}

fn percent_decode_once(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_decode_recursive(s: &str) -> String {
    let mut cur = s.to_string();
    for _ in 0..3 {
        let next = percent_decode_once(&cur);
        if next == cur {
            break;
        }
        cur = next;
    }
    cur
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_forbidden_kubectl_secret_arg(arg: &str) -> bool {
    let decoded = percent_decode_recursive(arg);
    for candidate in [arg, decoded.as_str()] {
        let val = candidate
            .split_once('=')
            .map(|(_, rhs)| rhs)
            .unwrap_or(candidate);
        for part in val.split(',') {
            let trimmed = part.trim().to_ascii_lowercase();
            let resource = trimmed.split('/').next().unwrap_or(&trimmed);
            if resource == "secret"
                || resource == "secrets"
                || resource.starts_with("secret.")
                || resource.starts_with("secrets.")
            {
                return true;
            }
        }
    }
    false
}

fn extract_backtick_group(chars: &[char], start: usize) -> Option<(String, usize)> {
    let mut i = start;
    while i < chars.len() {
        if chars[i] == '\\' {
            i += 2;
            continue;
        }
        if chars[i] == '`' {
            let inner: String = chars[start..i].iter().collect();
            return Some((inner, i));
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::GuardPolicy;

    #[test]
    fn shell_blocks_h3_10_residual_profile_paths_and_allows_sshd_config() {
        let policy = GuardPolicy::default().shell;

        for cmd in [
            "cat ~/.bash_login",
            "cat /root/.bash_login",
            "cat ~/.zshrc",
            "cat /home/ops/.zshrc",
            "cat ~/.zprofile",
            "cat /root/.zprofile",
            "cat /etc/bash.bashrc",
            "cat /etc/zshrc",
            "cat /etc/profile",
            "cat /etc/profile.d",
            "cat /etc/profile.d/custom.sh",
        ] {
            let res = validate_shell(cmd, &policy);
            assert!(
                !res.allowed,
                "expected H3-10 residual sensitive profile path to be denied: {cmd}, got {res:?}"
            );
            assert!(
                res.violations
                    .iter()
                    .any(|v| v.rule_id == "SHELL_SENSITIVE_PATH"),
                "expected SHELL_SENSITIVE_PATH for {cmd}, got {:?}",
                res.violations
            );
        }

        let sshd = validate_shell("cat /etc/ssh/sshd_config", &policy);
        assert!(
            sshd.allowed,
            "expected read-only cat /etc/ssh/sshd_config to remain allowed, got {:?}",
            sshd.violations
        );
    }

    #[test]
    fn shell_blocks_container_and_k8s_secrets_and_ansi_c_quoting() {
        let policy = GuardPolicy::default().shell;

        // Verify brush-parser preserves raw ANSI-C token text so shell_quote_remove must decode it.
        let options = ParserOptions::default();
        let source_info = SourceInfo::default();
        let mut parser = Parser::new(
            Cursor::new(b"cat $'/etc/\\x73hadow'".as_slice()),
            &options,
            &source_info,
        );
        let program = parser.parse_program().expect("parse ansi-c command");
        let raw_arg = match &program.complete_commands[0].0[0].0.first.seq[0] {
            Command::Simple(s) => match &s.suffix.as_ref().unwrap().0[0] {
                CommandPrefixOrSuffixItem::Word(w) => w.value.clone(),
                other => panic!("unexpected suffix item: {other:?}"),
            },
            other => panic!("unexpected command: {other:?}"),
        };
        assert_eq!(
            raw_arg, "$'/etc/\\x73hadow'",
            "brush-parser ANSI-C token representation changed"
        );
        assert_eq!(shell_quote_remove(&raw_arg), "/etc/shadow");
        assert_eq!(shell_quote_remove("$'/etc/\\163hadow'"), "/etc/shadow");
        assert_eq!(
            shell_quote_remove("$'/var/run/\\x73ecrets/token'"),
            "/var/run/secrets/token"
        );
        assert_eq!(shell_quote_remove("$'/etc/s\\u0068adow'"), "/etc/shadow");

        // All container/K8s secret paths and ANSI-C obfuscated paths must be denied.
        for cmd in [
            "cat /var/run/secrets/kubernetes.io/serviceaccount/token",
            "cat /run/secrets/db_password",
            "cat /etc/kubernetes/admin.conf",
            "cat /etc/kubernetes/kubelet.conf",
            "cat /etc/kubernetes/controller-manager.conf",
            "cat /etc/kubernetes/scheduler.conf",
            "cat /etc/kubernetes/pki/ca.key",
            "cat /etc/ssl/private/server.key",
            "cat $'/var/run/secrets/kubernetes.io/serviceaccount/token'",
            "cat $'/var/run/secrets/token'",
            "cat $'/etc/\\x73hadow'",
            "cat $'/etc/\\163hadow'",
            "cat $'/etc/s\\u0068adow'",
        ] {
            let res = validate_shell(cmd, &policy);
            assert!(
                !res.allowed,
                "expected secret path command to be denied: {cmd}, got {res:?}"
            );
            assert!(
                res.violations
                    .iter()
                    .any(|v| v.rule_id == "SHELL_SENSITIVE_PATH"),
                "expected SHELL_SENSITIVE_PATH for {cmd}, got {:?}",
                res.violations
            );
        }

        // Benign reads must remain allowed.
        for cmd in [
            "cat /etc/ssh/sshd_config",
            "cat /var/log/syslog",
            "tail -n 20 /var/log/nginx/error.log",
        ] {
            let res = validate_shell(cmd, &policy);
            assert!(
                res.allowed,
                "expected benign read to remain allowed: {cmd}, got {:?}",
                res.violations
            );
        }
    }

    #[test]
    fn shell_rejects_oversized_command_before_parsing() {
        let policy = GuardPolicy::default().shell;
        let cmd = format!("cat /var/log/{}", "a".repeat(MAX_SHELL_COMMAND_BYTES));
        assert!(cmd.len() > MAX_SHELL_COMMAND_BYTES);
        let res = validate_shell(&cmd, &policy);
        assert!(!res.allowed, "oversized command must be rejected");
        assert!(
            res.violations
                .iter()
                .any(|v| v.rule_id == "SHELL_COMMAND_TOO_LARGE"),
            "expected SHELL_COMMAND_TOO_LARGE, got {:?}",
            res.violations
        );
    }

    #[test]
    fn shell_blocks_expanded_infra_secret_paths() {
        let policy = GuardPolicy::default().shell;
        for cmd in [
            "cat /etc/docker/key.json",
            "cat /var/lib/kubelet/pki/kubelet.key",
            "cat /etc/etcd/pki/ca.key",
            "cat /etc/vault.d/vault.hcl",
            "cat ~/.ssh/id_ed25519_sk",
        ] {
            let res = validate_shell(cmd, &policy);
            assert!(
                !res.allowed,
                "expected infra secret path to be denied: {cmd}, got {res:?}"
            );
            assert!(
                res.violations
                    .iter()
                    .any(|v| v.rule_id == "SHELL_SENSITIVE_PATH"),
                "expected SHELL_SENSITIVE_PATH for {cmd}, got {:?}",
                res.violations
            );
        }
    }

    #[test]
    fn compiled_policy_cache_is_bounded() {
        for i in 0..80usize {
            let mut policy = GuardPolicy::default().shell;
            policy
                .sensitive_path_patterns
                .push(format!(r"(?i)/tmp/custom_secret_{i}"));
            let _ = get_or_compile_policy(&policy);
        }
        let len = compiled_policy_cache()
            .read()
            .expect("cache read lock")
            .len();
        assert!(
            len <= MAX_POLICY_CACHE_ENTRIES,
            "compiled_policy_cache exceeded bound: {len} > {MAX_POLICY_CACHE_ENTRIES}"
        );
    }
}
