use std::collections::HashSet;
use std::io::Cursor;

use brush_parser::ast::{
    self, AndOr, Command, CommandPrefixOrSuffixItem, CompoundCommand, IoFileRedirectKind,
    IoFileRedirectTarget, IoRedirect, Pipeline, Program, SimpleCommand, Word,
};
use brush_parser::{Parser, ParserOptions, SourceInfo};
use regex::Regex;

use crate::policy::ShellPolicy;
use crate::{PolicyViolation, ShellValidationResult};

/// Validate a shell command by parsing its POSIX/Bash AST with `brush-parser`
/// and recursively walking all commands, pipelines, compound blocks, command
/// substitutions, and redirections.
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

    let sensitive_regexes: Vec<Regex> = policy
        .sensitive_path_patterns
        .iter()
        .filter_map(|p| Regex::new(p).ok())
        .collect();

    let allowed_bins: HashSet<&str> = policy
        .allowed_binaries
        .iter()
        .map(String::as_str)
        .collect();

    let mut ctx = ShellCheckContext {
        policy,
        allowed_bins,
        sensitive_regexes,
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
    allowed_bins: HashSet<&'a str>,
    sensitive_regexes: Vec<Regex>,
    violations: Vec<PolicyViolation>,
    detected_binaries: Vec<String>,
    seen_binaries: HashSet<String>,
    depth: usize,
}

const MAX_SUBSTITUTION_DEPTH: usize = 8;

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
        // Strip outer matching single/double quotes when inspecting literal paths.
        let unquoted = strip_quotes(text);
        for regex in &self.sensitive_regexes {
            if regex.is_match(unquoted) {
                self.violations.push(PolicyViolation {
                    rule_id: "SHELL_SENSITIVE_PATH".to_string(),
                    message: format!("access to sensitive path matched policy pattern '{}'", regex.as_str()),
                    token: unquoted.to_string(),
                });
                break;
            }
        }
    }

    /// Inspect a raw shell word for embedded `$(...)`, backtick `` `...` ``,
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
                // Command substitution: $( ... )
                if c == '$' && i + 1 < chars.len() && chars[i + 1] == '(' {
                    // Skip arithmetic expansion $(( ... ))
                    if i + 2 < chars.len() && chars[i + 2] == '(' {
                        i += 3;
                        continue;
                    }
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
                self.walk_compound_list(&arith_for.body.0);
            }
            CompoundCommand::Arithmetic(_) => {}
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

        if let Some(prefix) = &simple.prefix {
            for item in &prefix.0 {
                match item {
                    CommandPrefixOrSuffixItem::AssignmentWord(assignment, word) => {
                        let assign_str = assignment.to_string();
                        self.scan_raw_substitutions(&assign_str);
                        self.check_sensitive_path(&assign_str);
                        self.scan_word_substitutions(word);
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

        if let Some(raw_bin) = command_binary {
            let unquoted = strip_quotes(&raw_bin);
            if unquoted.contains('$') || unquoted.contains('`') {
                self.violations.push(PolicyViolation {
                    rule_id: "SHELL_DYNAMIC_COMMAND".to_string(),
                    message: "dynamic command execution via expansion is forbidden".to_string(),
                    token: unquoted.to_string(),
                });
                return;
            }

            let base_bin = unquoted.rsplit('/').next().unwrap_or(unquoted);
            self.record_binary(base_bin);

            if !self.allowed_bins.contains(base_bin) {
                self.violations.push(PolicyViolation {
                    rule_id: "SHELL_BINARY_NOT_ALLOWED".to_string(),
                    message: format!("binary '{base_bin}' is not in shell.allowed_binaries"),
                    token: unquoted.to_string(),
                });
            }

            if base_bin == "kubectl" {
                self.check_kubectl_flags(&args);
            }
        }
    }

    fn scan_raw_substitutions(&mut self, text: &str) {
        let word = Word::from(text.to_string());
        self.scan_word_substitutions(&word);
    }

    fn check_kubectl_flags(&mut self, args: &[String]) {
        for arg in args {
            let unquoted = strip_quotes(arg);
            for flag in &self.policy.forbidden_kubectl_flags {
                let is_match = if flag.starts_with("--") {
                    unquoted == flag.as_str()
                        || unquoted
                            .strip_prefix(flag.as_str())
                            .is_some_and(|rest| rest.starts_with('='))
                } else {
                    // Short flag like `-s`: match `-s`, `-s=...`, or `-shttps://...`
                    unquoted == flag.as_str()
                        || (unquoted.starts_with(flag.as_str()) && unquoted.len() > flag.len())
                };
                if is_match {
                    self.violations.push(PolicyViolation {
                        rule_id: "SHELL_FORBIDDEN_KUBECTL_FLAG".to_string(),
                        message: format!("kubectl flag '{flag}' is forbidden by guard policy"),
                        token: unquoted.to_string(),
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
                        strip_quotes(&w.value).to_string()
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
                        strip_quotes(&w.value).to_string()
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
                        message: format!("redirection '{fd_prefix}{op_str}' is forbidden by guard policy"),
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

fn strip_quotes(s: &str) -> &str {
    if s.len() >= 2
        && ((s.starts_with('\'') && s.ends_with('\''))
            || (s.starts_with('"') && s.ends_with('"')))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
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
