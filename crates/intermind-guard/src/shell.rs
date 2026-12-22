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
    "--client-certificate",
    "--certificate-authority",
    "--password",
    "--username",
    "--insecure-skip-tls-verify",
    "--context",
    "--cluster",
    "--user",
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

const FORBIDDEN_JOURNALCTL_PREFIXES: &[&str] = &[
    "--vacuum",
    "--rotate",
    "--flush",
    "--relinquish-var",
    "--sync",
    "--update-catalog",
    "--setup-keys",
];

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

        for regex in &self.compiled.sensitive_regexes {
            if regex.is_match(text) || regex.is_match(&unquoted) || regex.is_match(&normalized) {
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

    /// Inspect a raw shell word for embedded `$(...)`, `$((...))`, backtick `` `...` ``,
    /// and process substitution `<(...)` / `>(...)` expressions.
    fn scan_word_substitutions(&mut self, word: &Word) {
        let raw = word.value.as_str();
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
                        self.scan_raw_substitutions(&assign_str);
                        self.check_sensitive_path(&assign_str);
                        self.scan_word_substitutions(word);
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
                        self.scan_raw_substitutions(&assign_str);
                        self.check_sensitive_path(&assign_str);
                        self.scan_word_substitutions(word);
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
                "ip" => self.check_ip(&unquoted_args),
                "ss" => self.check_ss(&unquoted_args),
                "journalctl" => self.check_journalctl(&unquoted_args),
                _ => {}
            }
        }
    }

    fn scan_raw_substitutions(&mut self, text: &str) {
        let word = Word::from(text.to_string());
        self.scan_word_substitutions(&word);
    }

    fn check_kubectl(&mut self, raw_args: &[String], unquoted_args: &[String]) {
        // 1. Check all forbidden flags (policy + hardened extras) and dynamic flag expansions.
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
            for flag in self
                .policy
                .forbidden_kubectl_flags
                .iter()
                .map(String::as_str)
                .chain(EXTRA_FORBIDDEN_KUBECTL_FLAGS.iter().copied())
            {
                let is_match = if flag.starts_with("--") {
                    arg == flag
                        || arg
                            .strip_prefix(flag)
                            .is_some_and(|rest| rest.starts_with('='))
                } else {
                    arg == flag || (arg.starts_with(flag) && arg.len() > flag.len())
                };
                if is_match {
                    self.violations.push(PolicyViolation {
                        rule_id: "SHELL_FORBIDDEN_KUBECTL_FLAG".to_string(),
                        message: format!("kubectl flag '{flag}' is forbidden by guard policy"),
                        token: arg.clone(),
                    });
                }
            }
        }

        // 2. Enforce strict read-only subcommand allowlist.
        let mut idx = 0usize;
        let mut subcommand: Option<&str> = None;
        while idx < unquoted_args.len() {
            let arg = unquoted_args[idx].as_str();
            if arg == "--" {
                idx += 1;
                if let Some(next) = unquoted_args.get(idx) {
                    subcommand = Some(next.as_str());
                }
                break;
            }
            if arg.starts_with('-') {
                if let Some((flag_name, _)) = arg.split_once('=') {
                    if !ALLOWED_KUBECTL_PRE_SUBCMD_VALUE_FLAGS.contains(&flag_name) {
                        // Unknown pre-subcommand flag with value; continue scanning safely.
                    }
                    idx += 1;
                } else if ALLOWED_KUBECTL_PRE_SUBCMD_VALUE_FLAGS.contains(&arg) {
                    // Skip flag and its separate value token.
                    idx += 2;
                } else {
                    idx += 1;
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

    fn check_ip(&mut self, args: &[String]) {
        let positional: Vec<&str> = args
            .iter()
            .map(String::as_str)
            .filter(|a| !a.starts_with('-'))
            .collect();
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

    fn check_ss(&mut self, args: &[String]) {
        for arg in args {
            let is_kill = arg == "-K"
                || arg == "--kill"
                || arg.starts_with("--kill=")
                || (arg.starts_with('-') && !arg.starts_with("--") && arg[1..].contains('K'));
            if is_kill {
                self.violations.push(PolicyViolation {
                    rule_id: "SHELL_FORBIDDEN_SS_FLAG".to_string(),
                    message: "ss -K/--kill is forbidden in readonly guard mode".to_string(),
                    token: arg.clone(),
                });
            }
        }
    }

    fn check_journalctl(&mut self, args: &[String]) {
        for arg in args {
            let flag_name = arg.split('=').next().unwrap_or(arg.as_str());
            if FORBIDDEN_JOURNALCTL_PREFIXES
                .iter()
                .any(|prefix| flag_name == *prefix || flag_name.starts_with(prefix))
            {
                self.violations.push(PolicyViolation {
                    rule_id: "SHELL_FORBIDDEN_JOURNALCTL_FLAG".to_string(),
                    message: format!("journalctl flag '{arg}' is forbidden in readonly guard mode"),
                    token: arg.clone(),
                });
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

/// POSIX shell quote removal: removes unescaped `'`, `"`, and `\` escapes so
/// obfuscated tokens like `/etc/sh""adow`, `/etc/shad\ow`, and `--kubecon""fig=...`
/// normalize to their actual runtime strings.
fn shell_quote_remove(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;

    while let Some(c) = chars.next() {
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
