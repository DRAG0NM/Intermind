use std::collections::HashSet;
use std::sync::OnceLock;

use sqlparser::ast::{
    Array, Distinct, Expr, FunctionArg, FunctionArgExpr, FunctionArgumentClause, FunctionArguments,
    GroupByExpr, JoinConstraint, JoinOperator, JsonPathElem, ListAggOnOverflow, NamedWindowExpr,
    Query, SelectItem, SetExpr, ShowStatementFilter, ShowStatementFilterPosition,
    ShowStatementOptions, Statement, Subscript, TableFactor, TableVersion, TopQuantity, Value,
    WindowFrameBound, WindowSpec, WindowType,
};
use sqlparser::dialect::{Dialect, GenericDialect, MySqlDialect, PostgreSqlDialect};
use sqlparser::parser::{Parser, ParserError};

use crate::policy::SqlPolicy;
use crate::{PolicyViolation, SqlValidationResult};

pub const MAX_SQL_BYTES: usize = 262_144; // 256 KiB
pub const MAX_SQL_AST_DEPTH: usize = 64;
/// Maximum allowed lexical parenthesis/subquery nesting depth before invoking `sqlparser`.
/// Prevents stack overflow in `sqlparser`'s recursive-descent parser on 2 MiB worker stacks.
/// Nested `SELECT * FROM (...) t` subqueries overflow a 2 MiB debug stack starting at depth 15.
pub const MAX_SQL_PAREN_DEPTH: usize = 12;
/// Maximum allowed consecutive unary/boolean/CASE nesting depth before invoking `sqlparser`.
pub const MAX_SQL_UNARY_DEPTH: usize = 16;
const MAX_SQL_PARSER_RECURSION_LIMIT: usize = 14;

fn blocked_functions() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| {
        [
            "set_config",
            "pg_notify",
            "pg_advisory_lock",
            "pg_advisory_lock_shared",
            "pg_advisory_xact_lock",
            "pg_advisory_xact_lock_shared",
            "pg_try_advisory_lock",
            "pg_try_advisory_lock_shared",
            "pg_try_advisory_xact_lock",
            "pg_try_advisory_xact_lock_shared",
            "pg_advisory_unlock",
            "pg_advisory_unlock_all",
            "pg_advisory_unlock_shared",
            "pg_export_snapshot",
            "lo_create",
            "lo_creat",
            "lo_open",
            "lo_import",
            "lo_export",
            "lo_unlink",
            "lo_put",
            "lo_get",
            "lo_from_bytea",
            "lo_lseek",
            "lo_lseek64",
            "lo_tell",
            "lo_tell64",
            "lo_truncate",
            "lo_truncate64",
            "loread",
            "lowrite",
            "query_to_xml",
            "query_to_xmlschema",
            "query_to_xml_and_xmlschema",
            "table_to_xml",
            "table_to_xmlschema",
            "table_to_xml_and_xmlschema",
            "database_to_xml",
            "database_to_xmlschema",
            "database_to_xml_and_xmlschema",
            "schema_to_xml",
            "schema_to_xmlschema",
            "schema_to_xml_and_xmlschema",
            "cursor_to_xml",
            "cursor_to_xmlschema",
            "cursor_to_xml_and_xmlschema",
            "pg_file_read",
            "pg_file_write",
            "pg_file_rename",
            "pg_file_unlink",
            "pg_log_backend_memory_contexts",
            "pg_create_restore_point",
            "pg_promote",
            "pg_replication_slot_advance",
            "pg_create_logical_replication_slot",
            "pg_create_physical_replication_slot",
            "pg_drop_replication_slot",
            "pg_copy_logical_replication_slot",
            "pg_copy_physical_replication_slot",
            "pg_logical_slot_get_changes",
            "pg_logical_slot_peek_changes",
            "pg_logical_slot_get_binary_changes",
            "pg_logical_slot_peek_binary_changes",
            "pg_sync_replication_slots",
            "pg_stat_clear_snapshot",
            "pg_stat_reset_slru",
            "pg_stat_reset_replication_slot",
            "pg_stat_reset_subscription_stats",
            "pg_current_logfile",
            "brin_summarize_new_values",
            "brin_summarize_range",
            "brin_desummarize_range",
            "gin_clean_pending_list",
            "pg_prewarm",
            "master_pos_wait",
            "source_pos_wait",
            "wait_for_executed_gtid_set",
            "wait_until_sql_thread_after_gtids",
            "pg_sleep",
            "pg_sleep_for",
            "pg_sleep_until",
            "pg_ls_dir",
            "pg_ls_logdir",
            "pg_logdir_ls",
            "pg_ls_waldir",
            "pg_ls_tmpdir",
            "pg_ls_archive_statusdir",
            "pg_ls_logicalsnapdir",
            "pg_ls_logicalmapdir",
            "pg_ls_replslotdir",
            "pg_ls_summariesdir",
            "pg_tablespace_location",
            "pg_relation_filepath",
            "pg_filenode_relation",
            "pg_import_system_collations",
            "pg_replication_origin_create",
            "pg_replication_origin_drop",
            "pg_replication_origin_advance",
            "pg_replication_origin_session_setup",
            "pg_replication_origin_xact_setup",
            "pg_logical_emit_message",
            "ts_stat",
            "ts_rewrite",
            "pg_read_file",
            "pg_read_binary_file",
            "pg_stat_file",
            "pg_stat_reset",
            "pg_stat_reset_shared",
            "pg_stat_reset_single_table_counters",
            "pg_stat_reset_single_function_counters",
            "pg_switch_wal",
            "pg_backup_start",
            "pg_backup_stop",
            "pg_start_backup",
            "pg_stop_backup",
            "pg_terminate_backend",
            "pg_cancel_backend",
            "pg_reload_conf",
            "pg_rotate_logfile",
            "nextval",
            "setval",
            "currval",
            "dblink",
            "dblink_connect",
            "dblink_connect_u",
            "dblink_disconnect",
            "dblink_exec",
            "dblink_send_query",
            "dblink_get_result",
            "dblink_open",
            "dblink_fetch",
            "dblink_close",
            "get_lock",
            "release_lock",
            "release_all_locks",
            "sleep",
            "benchmark",
            "load_file",
            "load_extension",
        ]
        .into_iter()
        .collect()
    })
}

/// Validate a SQL query using `sqlparser` AST inspection.
///
/// Enforces max query size, blocks MySQL executable versioned comments,
/// single-statement execution, readonly statement allowlist (`SELECT`, `EXPLAIN`, `SHOW`),
/// blocks `EXPLAIN ANALYZE`, nested locking clauses (`FOR UPDATE`/`FOR SHARE`),
/// dangerous side-effect functions, stacked statements and DML/DDL,
/// and appends or clamps `LIMIT <= policy.enforce_max_limit` on queries.
pub fn validate_sql(
    sql: &str,
    dialect_name: &str,
    readonly_only: bool,
    policy: &SqlPolicy,
) -> SqlValidationResult {
    if sql.len() > MAX_SQL_BYTES {
        return SqlValidationResult {
            allowed: false,
            normalized_sql: String::new(),
            violations: vec![PolicyViolation {
                rule_id: "SQL_MAX_SIZE_EXCEEDED".to_string(),
                message: format!(
                    "SQL statement length {} exceeds maximum allowed {} bytes",
                    sql.len(),
                    MAX_SQL_BYTES
                ),
                token: format!("{} bytes", sql.len()),
            }],
            limit_enforced: false,
        };
    }

    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return SqlValidationResult {
            allowed: false,
            normalized_sql: String::new(),
            violations: vec![PolicyViolation {
                rule_id: "SQL_EMPTY".to_string(),
                message: "SQL statement must not be empty".to_string(),
                token: String::new(),
            }],
            limit_enforced: false,
        };
    }

    let is_mysql = matches!(
        dialect_name.trim().to_ascii_lowercase().as_str(),
        "mysql" | "mariadb"
    );

    if contains_mysql_executable_comment(trimmed, is_mysql) {
        return SqlValidationResult {
            allowed: false,
            normalized_sql: String::new(),
            violations: vec![PolicyViolation {
                rule_id: "SQL_EXECUTABLE_COMMENT_FORBIDDEN".to_string(),
                message: "MySQL/MariaDB executable versioned comments (/*!...*/, /*M!...*/) are forbidden"
                    .to_string(),
                token: "/*!".to_string(),
            }],
            limit_enforced: false,
        };
    }

    let dialect: Box<dyn Dialect> = match dialect_name.trim().to_ascii_lowercase().as_str() {
        "postgres" | "postgresql" | "pg" => Box::new(PostgreSqlDialect {}),
        "mysql" | "mariadb" => Box::new(MySqlDialect {}),
        "generic" | "" => Box::new(GenericDialect {}),
        other => {
            return SqlValidationResult {
                allowed: false,
                normalized_sql: String::new(),
                violations: vec![PolicyViolation {
                    rule_id: "SQL_UNSUPPORTED_DIALECT".to_string(),
                    message: format!("unsupported SQL dialect '{other}'"),
                    token: other.to_string(),
                }],
                limit_enforced: false,
            };
        }
    };

    if exceeds_lexical_sql_depth(trimmed, is_mysql) {
        return SqlValidationResult {
            allowed: false,
            normalized_sql: String::new(),
            violations: vec![PolicyViolation {
                rule_id: "SQL_AST_DEPTH_EXCEEDED".to_string(),
                message: format!(
                    "SQL nesting depth exceeded maximum allowed (parens<={MAX_SQL_PAREN_DEPTH}, unary/case<={MAX_SQL_UNARY_DEPTH})"
                ),
                token: format!("depth>{MAX_SQL_PAREN_DEPTH}"),
            }],
            limit_enforced: false,
        };
    }

    let mut statements = match Parser::new(dialect.as_ref())
        .with_recursion_limit(MAX_SQL_PARSER_RECURSION_LIMIT)
        .try_with_sql(trimmed)
        .and_then(|mut parser| parser.parse_statements())
    {
        Ok(stmts) => stmts,
        Err(ParserError::RecursionLimitExceeded) => {
            return SqlValidationResult {
                allowed: false,
                normalized_sql: String::new(),
                violations: vec![PolicyViolation {
                    rule_id: "SQL_AST_DEPTH_EXCEEDED".to_string(),
                    message: format!(
                        "SQL AST nesting depth exceeded maximum allowed ({MAX_SQL_AST_DEPTH})"
                    ),
                    token: format!("depth>{MAX_SQL_AST_DEPTH}"),
                }],
                limit_enforced: false,
            };
        }
        Err(err) => {
            return SqlValidationResult {
                allowed: false,
                normalized_sql: String::new(),
                violations: vec![PolicyViolation {
                    rule_id: "SQL_PARSE_ERROR".to_string(),
                    message: format!("failed to parse SQL AST: {err}"),
                    token: trimmed.to_string(),
                }],
                limit_enforced: false,
            };
        }
    };

    if statements.is_empty() {
        return SqlValidationResult {
            allowed: false,
            normalized_sql: String::new(),
            violations: vec![PolicyViolation {
                rule_id: "SQL_EMPTY".to_string(),
                message: "no SQL statement found".to_string(),
                token: trimmed.to_string(),
            }],
            limit_enforced: false,
        };
    }

    if statements.len() > 1 {
        return SqlValidationResult {
            allowed: false,
            normalized_sql: String::new(),
            violations: vec![PolicyViolation {
                rule_id: "SQL_STACKED_STATEMENTS".to_string(),
                message: format!(
                    "stacked SQL statements are forbidden (found {} statements)",
                    statements.len()
                ),
                token: statements
                    .iter()
                    .map(statement_kind)
                    .collect::<Vec<_>>()
                    .join("; "),
            }],
            limit_enforced: false,
        };
    }

    let mut stmt = statements.remove(0);
    let mut violations = Vec::new();
    let mut limit_enforced = false;

    if readonly_only {
        check_readonly_statement(&stmt, policy, 0, &mut violations);
    }

    if violations.is_empty() {
        match &mut stmt {
            Statement::Query(query) => {
                limit_enforced = enforce_query_limit(query, policy.enforce_max_limit);
            }
            Statement::Explain { statement, .. } => {
                if let Statement::Query(query) = statement.as_mut() {
                    limit_enforced = enforce_query_limit(query, policy.enforce_max_limit);
                }
            }
            _ => {}
        }
    }

    let allowed = violations.is_empty();
    let normalized_sql = if allowed {
        stmt.to_string()
    } else {
        String::new()
    };

    SqlValidationResult {
        allowed,
        normalized_sql,
        violations,
        limit_enforced,
    }
}

/// Detect MySQL/MariaDB executable versioned comments (`/*!...*/`, `/*!50000 ...*/`,
/// `/*M!...*/`, `/*M!100000 ...*/`) outside string literals and real `-- <ws>` line comments.
///
/// Note: in MySQL, `--0` (double negation without trailing whitespace) is NOT a comment,
/// so we only skip `--` when followed by ASCII whitespace or EOF.
fn contains_mysql_executable_comment(sql: &str, is_mysql: bool) -> bool {
    let bytes = sql.as_bytes();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_backtick {
            if b == b'`' {
                in_backtick = false;
            }
            i += 1;
            continue;
        }

        // Line comment `--` only when followed by whitespace or EOF (prevents `--0 /*!50000 ...*/` bypass).
        if b == b'-'
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'-'
            && (i + 2 >= bytes.len() || bytes[i + 2].is_ascii_whitespace())
        {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // MySQL/MariaDB `#` line comment (prevents `# '\n /*!50000 ...*/` blind spot).
        if is_mysql && b == b'#' {
            i += 1;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // MySQL executable comment `/*! ... */`
        if b == b'/' && i + 2 < bytes.len() && bytes[i + 1] == b'*' && bytes[i + 2] == b'!' {
            return true;
        }
        // MariaDB executable comment `/*M! ... */` (case-insensitive M)
        if b == b'/'
            && i + 3 < bytes.len()
            && bytes[i + 1] == b'*'
            && (bytes[i + 2] == b'M' || bytes[i + 2] == b'm')
            && bytes[i + 3] == b'!'
        {
            return true;
        }
        // Regular block comment `/* ... */` (still scan inside for nested `/*!` / `/*M!`).
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'/' && i + 2 < bytes.len() && bytes[i + 1] == b'*' {
                    if bytes[i + 2] == b'!'
                        || (i + 3 < bytes.len()
                            && (bytes[i + 2] == b'M' || bytes[i + 2] == b'm')
                            && bytes[i + 3] == b'!')
                    {
                        return true;
                    }
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == b'\'' {
            in_single = true;
        } else if b == b'"' {
            in_double = true;
        } else if b == b'`' {
            in_backtick = true;
        }
        i += 1;
    }

    false
}

/// Check lexical nesting depth (parentheses, `CASE ... END`, and consecutive unary operators
/// like `NOT NOT ...` or `+`/`-`/`~`/`!`) outside string literals and comments in O(N) time
/// and O(1) stack space so pathological nesting can never overflow `sqlparser`'s thread stack.
fn exceeds_lexical_sql_depth(sql: &str, is_mysql: bool) -> bool {
    let bytes = sql.as_bytes();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut paren_depth = 0usize;
    let mut case_depth = 0usize;
    let mut unary_run = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_backtick {
            if b == b'`' {
                in_backtick = false;
            }
            i += 1;
            continue;
        }
        if b == b'-'
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'-'
            && (i + 2 >= bytes.len() || bytes[i + 2].is_ascii_whitespace())
        {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if is_mysql && b == b'#' {
            i += 1;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &sql[start..i];
            if word.eq_ignore_ascii_case("not") {
                unary_run += 1;
                if unary_run > MAX_SQL_UNARY_DEPTH {
                    return true;
                }
            } else {
                unary_run = 0;
                if word.eq_ignore_ascii_case("case") {
                    case_depth += 1;
                    if case_depth > MAX_SQL_UNARY_DEPTH {
                        return true;
                    }
                } else if word.eq_ignore_ascii_case("end") {
                    case_depth = case_depth.saturating_sub(1);
                }
            }
            continue;
        }
        match b {
            b'\'' => {
                in_single = true;
                unary_run = 0;
            }
            b'"' => {
                in_double = true;
                unary_run = 0;
            }
            b'`' => {
                in_backtick = true;
                unary_run = 0;
            }
            b'(' => {
                paren_depth += 1;
                if paren_depth > MAX_SQL_PAREN_DEPTH {
                    return true;
                }
            }
            b')' => {
                paren_depth = paren_depth.saturating_sub(1);
                unary_run = 0;
            }
            b'+' | b'-' | b'~' | b'!' => {
                unary_run += 1;
                if unary_run > MAX_SQL_UNARY_DEPTH {
                    return true;
                }
            }
            _ => {
                unary_run = 0;
            }
        }
        i += 1;
    }

    false
}

fn check_depth_exceeded(depth: usize, violations: &mut Vec<PolicyViolation>) -> bool {
    if depth > MAX_SQL_AST_DEPTH {
        if !violations
            .iter()
            .any(|v| v.rule_id == "SQL_AST_DEPTH_EXCEEDED")
        {
            violations.push(PolicyViolation {
                rule_id: "SQL_AST_DEPTH_EXCEEDED".to_string(),
                message: format!(
                    "SQL AST nesting depth exceeded maximum allowed ({MAX_SQL_AST_DEPTH})"
                ),
                token: format!("depth>{MAX_SQL_AST_DEPTH}"),
            });
        }
        return true;
    }
    false
}

fn check_readonly_statement(
    stmt: &Statement,
    policy: &SqlPolicy,
    depth: usize,
    violations: &mut Vec<PolicyViolation>,
) {
    if check_depth_exceeded(depth, violations) {
        return;
    }

    let kind = statement_kind(stmt);
    let is_allowed = policy
        .allowed_statements_readonly
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(kind));

    if !is_allowed {
        violations.push(PolicyViolation {
            rule_id: "SQL_STATEMENT_NOT_ALLOWED".to_string(),
            message: format!("SQL statement type '{kind}' is not allowed in readonly mode"),
            token: kind.to_string(),
        });
        return;
    }

    match stmt {
        Statement::Query(query) => check_query_readonly(query, depth + 1, violations),
        Statement::Explain {
            analyze,
            options,
            statement,
            ..
        } => {
            if *analyze {
                violations.push(PolicyViolation {
                    rule_id: "SQL_EXPLAIN_ANALYZE_FORBIDDEN".to_string(),
                    message: "EXPLAIN ANALYZE executes the query and is forbidden in readonly mode"
                        .to_string(),
                    token: "EXPLAIN ANALYZE".to_string(),
                });
            }
            if let Some(opts) = options {
                for opt in opts {
                    if opt.name.value.eq_ignore_ascii_case("analyze") {
                        let explicitly_false = matches!(
                            opt.arg.as_ref(),
                            Some(Expr::Value(Value::Boolean(false)))
                        );
                        if !explicitly_false {
                            violations.push(PolicyViolation {
                                rule_id: "SQL_EXPLAIN_ANALYZE_FORBIDDEN".to_string(),
                                message:
                                    "EXPLAIN (ANALYZE ...) executes the query and is forbidden in readonly mode"
                                        .to_string(),
                                token: opt.to_string(),
                            });
                        }
                    }
                }
            }
            check_readonly_statement(statement, policy, depth + 1, violations);
        }
        Statement::ShowTables { show_options, .. }
        | Statement::ShowColumns { show_options, .. }
        | Statement::ShowDatabases { show_options, .. }
        | Statement::ShowSchemas { show_options, .. }
        | Statement::ShowViews { show_options, .. } => {
            check_show_options_readonly(show_options, depth + 1, violations);
        }
        Statement::ShowStatus { filter, .. }
        | Statement::ShowVariables { filter, .. }
        | Statement::ShowFunctions { filter, .. }
        | Statement::ShowCollation { filter, .. } => {
            check_show_filter_readonly(filter, depth + 1, violations);
        }
        _ => {}
    }
}

fn check_show_options_readonly(
    opts: &ShowStatementOptions,
    depth: usize,
    violations: &mut Vec<PolicyViolation>,
) {
    if check_depth_exceeded(depth, violations) {
        return;
    }
    if let Some(limit_expr) = &opts.limit {
        check_expr_readonly(limit_expr, depth + 1, violations);
    }
    if let Some(pos) = &opts.filter_position {
        let filter = match pos {
            ShowStatementFilterPosition::Infix(f) | ShowStatementFilterPosition::Suffix(f) => f,
        };
        if let ShowStatementFilter::Where(expr) = filter {
            check_expr_readonly(expr, depth + 1, violations);
        }
    }
}

fn check_show_filter_readonly(
    filter: &Option<ShowStatementFilter>,
    depth: usize,
    violations: &mut Vec<PolicyViolation>,
) {
    if check_depth_exceeded(depth, violations) {
        return;
    }
    if let Some(ShowStatementFilter::Where(expr)) = filter {
        check_expr_readonly(expr, depth + 1, violations);
    }
}

fn check_query_readonly(query: &Query, depth: usize, violations: &mut Vec<PolicyViolation>) {
    if check_depth_exceeded(depth, violations) {
        return;
    }
    if !query.locks.is_empty() {
        violations.push(PolicyViolation {
            rule_id: "SQL_LOCKING_CLAUSE_FORBIDDEN".to_string(),
            message: "locking clauses (e.g. FOR UPDATE/FOR SHARE) are forbidden in readonly mode"
                .to_string(),
            token: "FOR UPDATE/SHARE".to_string(),
        });
    }

    if let Some(with) = &query.with {
        for cte in &with.cte_tables {
            check_query_readonly(&cte.query, depth + 1, violations);
        }
    }

    check_set_expr_readonly(&query.body, depth + 1, violations);

    if let Some(order_by) = &query.order_by {
        for ob in &order_by.exprs {
            check_expr_readonly(&ob.expr, depth + 1, violations);
        }
        if let Some(interp) = &order_by.interpolate {
            if let Some(exprs) = &interp.exprs {
                for ie in exprs {
                    if let Some(e) = &ie.expr {
                        check_expr_readonly(e, depth + 1, violations);
                    }
                }
            }
        }
    }
    if let Some(limit) = &query.limit {
        check_expr_readonly(limit, depth + 1, violations);
    }
    for e in &query.limit_by {
        check_expr_readonly(e, depth + 1, violations);
    }
    if let Some(offset) = &query.offset {
        check_expr_readonly(&offset.value, depth + 1, violations);
    }
    if let Some(fetch) = &query.fetch {
        if let Some(qty) = &fetch.quantity {
            check_expr_readonly(qty, depth + 1, violations);
        }
    }
}

fn check_join_operator_readonly(
    op: &JoinOperator,
    depth: usize,
    violations: &mut Vec<PolicyViolation>,
) {
    if check_depth_exceeded(depth, violations) {
        return;
    }
    match op {
        JoinOperator::Inner(c)
        | JoinOperator::LeftOuter(c)
        | JoinOperator::RightOuter(c)
        | JoinOperator::FullOuter(c)
        | JoinOperator::LeftSemi(c)
        | JoinOperator::RightSemi(c)
        | JoinOperator::LeftAnti(c)
        | JoinOperator::RightAnti(c)
        | JoinOperator::Semi(c)
        | JoinOperator::Anti(c) => {
            if let JoinConstraint::On(e) = c {
                check_expr_readonly(e, depth + 1, violations);
            }
        }
        JoinOperator::AsOf {
            match_condition,
            constraint,
        } => {
            check_expr_readonly(match_condition, depth + 1, violations);
            if let JoinConstraint::On(e) = constraint {
                check_expr_readonly(e, depth + 1, violations);
            }
        }
        JoinOperator::CrossJoin | JoinOperator::CrossApply | JoinOperator::OuterApply => {}
    }
}

fn check_window_spec_readonly(
    spec: &WindowSpec,
    depth: usize,
    violations: &mut Vec<PolicyViolation>,
) {
    if check_depth_exceeded(depth, violations) {
        return;
    }
    for e in &spec.partition_by {
        check_expr_readonly(e, depth + 1, violations);
    }
    for ob in &spec.order_by {
        check_expr_readonly(&ob.expr, depth + 1, violations);
    }
    if let Some(frame) = &spec.window_frame {
        check_window_frame_bound_readonly(&frame.start_bound, depth + 1, violations);
        if let Some(end_bound) = &frame.end_bound {
            check_window_frame_bound_readonly(end_bound, depth + 1, violations);
        }
    }
}

fn check_window_frame_bound_readonly(
    bound: &WindowFrameBound,
    depth: usize,
    violations: &mut Vec<PolicyViolation>,
) {
    if check_depth_exceeded(depth, violations) {
        return;
    }
    match bound {
        WindowFrameBound::CurrentRow => {}
        WindowFrameBound::Preceding(Some(e)) | WindowFrameBound::Following(Some(e)) => {
            check_expr_readonly(e, depth + 1, violations);
        }
        WindowFrameBound::Preceding(None) | WindowFrameBound::Following(None) => {}
    }
}

fn check_set_expr_readonly(expr: &SetExpr, depth: usize, violations: &mut Vec<PolicyViolation>) {
    if check_depth_exceeded(depth, violations) {
        return;
    }
    match expr {
        SetExpr::Select(select) => {
            if select.into.is_some() {
                violations.push(PolicyViolation {
                    rule_id: "SQL_SELECT_INTO_FORBIDDEN".to_string(),
                    message: "SELECT ... INTO is forbidden in readonly mode".to_string(),
                    token: "INTO".to_string(),
                });
            }

            if let Some(Distinct::On(exprs)) = &select.distinct {
                for e in exprs {
                    check_expr_readonly(e, depth + 1, violations);
                }
            }

            if let Some(top) = &select.top {
                if let Some(TopQuantity::Expr(e)) = &top.quantity {
                    check_expr_readonly(e, depth + 1, violations);
                }
            }

            for item in &select.projection {
                match item {
                    SelectItem::UnnamedExpr(e) | SelectItem::ExprWithAlias { expr: e, .. } => {
                        check_expr_readonly(e, depth + 1, violations);
                    }
                    SelectItem::QualifiedWildcard(_, opts) | SelectItem::Wildcard(opts) => {
                        if let Some(replace) = &opts.opt_replace {
                            for rep in &replace.items {
                                check_expr_readonly(&rep.expr, depth + 1, violations);
                            }
                        }
                    }
                }
            }

            for twj in &select.from {
                check_table_factor_readonly(&twj.relation, depth + 1, violations);
                for join in &twj.joins {
                    check_table_factor_readonly(&join.relation, depth + 1, violations);
                    check_join_operator_readonly(&join.join_operator, depth + 1, violations);
                }
            }

            for lv in &select.lateral_views {
                check_expr_readonly(&lv.lateral_view, depth + 1, violations);
            }

            if let Some(sel) = &select.selection {
                check_expr_readonly(sel, depth + 1, violations);
            }
            if let Some(prewhere) = &select.prewhere {
                check_expr_readonly(prewhere, depth + 1, violations);
            }
            if let GroupByExpr::Expressions(exprs, _) = &select.group_by {
                for e in exprs {
                    check_expr_readonly(e, depth + 1, violations);
                }
            }
            for e in &select.cluster_by {
                check_expr_readonly(e, depth + 1, violations);
            }
            for e in &select.distribute_by {
                check_expr_readonly(e, depth + 1, violations);
            }
            for e in &select.sort_by {
                check_expr_readonly(e, depth + 1, violations);
            }
            if let Some(having) = &select.having {
                check_expr_readonly(having, depth + 1, violations);
            }
            for nw in &select.named_window {
                if let NamedWindowExpr::WindowSpec(spec) = &nw.1 {
                    check_window_spec_readonly(spec, depth + 1, violations);
                }
            }
            if let Some(qualify) = &select.qualify {
                check_expr_readonly(qualify, depth + 1, violations);
            }
        }
        SetExpr::Query(inner) => check_query_readonly(inner, depth + 1, violations),
        SetExpr::SetOperation { left, right, .. } => {
            check_set_expr_readonly(left, depth + 1, violations);
            check_set_expr_readonly(right, depth + 1, violations);
        }
        SetExpr::Values(values) => {
            for row in &values.rows {
                for e in row {
                    check_expr_readonly(e, depth + 1, violations);
                }
            }
        }
        SetExpr::Table(_) => {}
        other => {
            violations.push(PolicyViolation {
                rule_id: "SQL_STATEMENT_NOT_ALLOWED".to_string(),
                message: "data-modifying set expression is forbidden in readonly mode".to_string(),
                token: format!("{other}"),
            });
        }
    }
}

fn check_table_factor_readonly(
    factor: &TableFactor,
    depth: usize,
    violations: &mut Vec<PolicyViolation>,
) {
    if check_depth_exceeded(depth, violations) {
        return;
    }
    match factor {
        TableFactor::Table {
            name,
            args,
            with_hints,
            version,
            ..
        } => {
            if let Some(fn_args) = args {
                check_function_name_readonly(&name.0, violations);
                for arg in &fn_args.args {
                    check_function_arg_readonly(arg, depth + 1, violations);
                }
            }
            for hint in with_hints {
                check_expr_readonly(hint, depth + 1, violations);
            }
            if let Some(TableVersion::ForSystemTimeAsOf(e)) = version {
                check_expr_readonly(e, depth + 1, violations);
            }
        }
        TableFactor::Derived { subquery, .. } => {
            check_query_readonly(subquery, depth + 1, violations);
        }
        TableFactor::NestedJoin {
            table_with_joins, ..
        } => {
            check_table_factor_readonly(&table_with_joins.relation, depth + 1, violations);
            for join in &table_with_joins.joins {
                check_table_factor_readonly(&join.relation, depth + 1, violations);
                check_join_operator_readonly(&join.join_operator, depth + 1, violations);
            }
        }
        TableFactor::TableFunction { expr, .. } => {
            check_expr_readonly(expr, depth + 1, violations);
        }
        TableFactor::UNNEST { array_exprs, .. } => {
            for e in array_exprs {
                check_expr_readonly(e, depth + 1, violations);
            }
        }
        TableFactor::Function { name, args, .. } => {
            check_function_name_readonly(&name.0, violations);
            for arg in args {
                check_function_arg_readonly(arg, depth + 1, violations);
            }
        }
        TableFactor::JsonTable { json_expr, .. } => {
            check_expr_readonly(json_expr, depth + 1, violations);
        }
        TableFactor::OpenJsonTable { json_expr, .. } => {
            check_expr_readonly(json_expr, depth + 1, violations);
        }
        TableFactor::Pivot {
            table,
            aggregate_functions,
            value_source,
            default_on_null,
            ..
        } => {
            check_table_factor_readonly(table, depth + 1, violations);
            for af in aggregate_functions {
                check_expr_readonly(&af.expr, depth + 1, violations);
            }
            match value_source {
                sqlparser::ast::PivotValueSource::List(items) => {
                    for item in items {
                        check_expr_readonly(&item.expr, depth + 1, violations);
                    }
                }
                sqlparser::ast::PivotValueSource::Any(order_by) => {
                    for ob in order_by {
                        check_expr_readonly(&ob.expr, depth + 1, violations);
                    }
                }
                sqlparser::ast::PivotValueSource::Subquery(q) => {
                    check_query_readonly(q, depth + 1, violations);
                }
            }
            if let Some(e) = default_on_null {
                check_expr_readonly(e, depth + 1, violations);
            }
        }
        TableFactor::Unpivot { table, .. } => {
            check_table_factor_readonly(table, depth + 1, violations);
        }
        TableFactor::MatchRecognize {
            table,
            partition_by,
            order_by,
            measures,
            symbols,
            ..
        } => {
            check_table_factor_readonly(table, depth + 1, violations);
            for e in partition_by {
                check_expr_readonly(e, depth + 1, violations);
            }
            for ob in order_by {
                check_expr_readonly(&ob.expr, depth + 1, violations);
            }
            for m in measures {
                check_expr_readonly(&m.expr, depth + 1, violations);
            }
            for s in symbols {
                check_expr_readonly(&s.definition, depth + 1, violations);
            }
        }
    }
}

fn check_function_arguments_readonly(
    args: &FunctionArguments,
    depth: usize,
    violations: &mut Vec<PolicyViolation>,
) {
    if check_depth_exceeded(depth, violations) {
        return;
    }
    match args {
        FunctionArguments::None => {}
        FunctionArguments::Subquery(q) => check_query_readonly(q, depth + 1, violations),
        FunctionArguments::List(arg_list) => {
            for arg in &arg_list.args {
                check_function_arg_readonly(arg, depth + 1, violations);
            }
            for clause in &arg_list.clauses {
                match clause {
                    FunctionArgumentClause::OrderBy(order_by) => {
                        for ob in order_by {
                            check_expr_readonly(&ob.expr, depth + 1, violations);
                        }
                    }
                    FunctionArgumentClause::Limit(e) => {
                        check_expr_readonly(e, depth + 1, violations);
                    }
                    FunctionArgumentClause::OnOverflow(ListAggOnOverflow::Truncate {
                        filler: Some(e),
                        ..
                    }) => check_expr_readonly(e, depth + 1, violations),
                    FunctionArgumentClause::Having(hb) => {
                        check_expr_readonly(&hb.1, depth + 1, violations);
                    }
                    FunctionArgumentClause::IgnoreOrRespectNulls(_)
                    | FunctionArgumentClause::OnOverflow(_)
                    | FunctionArgumentClause::Separator(_)
                    | FunctionArgumentClause::JsonNullClause(_) => {}
                }
            }
        }
    }
}

fn check_function_name_readonly(
    idents: &[sqlparser::ast::Ident],
    violations: &mut Vec<PolicyViolation>,
) {
    if let Some(last) = idents.last() {
        let lower = last.value.to_ascii_lowercase();
        if blocked_functions().contains(lower.as_str()) {
            violations.push(PolicyViolation {
                rule_id: "SQL_FORBIDDEN_FUNCTION".to_string(),
                message: format!(
                    "function '{lower}' has side effects or privileged access and is forbidden in readonly mode"
                ),
                token: lower,
            });
        }
    }
}

fn check_function_arg_readonly(
    arg: &FunctionArg,
    depth: usize,
    violations: &mut Vec<PolicyViolation>,
) {
    if check_depth_exceeded(depth, violations) {
        return;
    }
    match arg {
        FunctionArg::ExprNamed { name, arg, .. } => {
            check_expr_readonly(name, depth + 1, violations);
            if let FunctionArgExpr::Expr(e) = arg {
                check_expr_readonly(e, depth + 1, violations);
            }
        }
        FunctionArg::Named { arg, .. } | FunctionArg::Unnamed(arg) => {
            if let FunctionArgExpr::Expr(e) = arg {
                check_expr_readonly(e, depth + 1, violations);
            }
        }
    }
}

fn check_subscript_readonly(
    sub: &Subscript,
    depth: usize,
    violations: &mut Vec<PolicyViolation>,
) {
    if check_depth_exceeded(depth, violations) {
        return;
    }
    match sub {
        Subscript::Index { index } => check_expr_readonly(index, depth + 1, violations),
        Subscript::Slice {
            lower_bound,
            upper_bound,
            stride,
        } => {
            if let Some(e) = lower_bound {
                check_expr_readonly(e, depth + 1, violations);
            }
            if let Some(e) = upper_bound {
                check_expr_readonly(e, depth + 1, violations);
            }
            if let Some(e) = stride {
                check_expr_readonly(e, depth + 1, violations);
            }
        }
    }
}

/// Exhaustively inspect EVERY `sqlparser::ast::Expr` variant (no catch-all wildcard)
/// so no wrapper expression (`Collate`, `AtTimeZone`, `Cast`, `Array`, `Function.over`,
/// `FunctionArguments::Subquery`, `Subscript`, `JsonAccess`, etc.) can hide a subquery,
/// locking clause, or forbidden function.
fn check_expr_readonly(expr: &Expr, depth: usize, violations: &mut Vec<PolicyViolation>) {
    if check_depth_exceeded(depth, violations) {
        return;
    }
    match expr {
        Expr::Identifier(_)
        | Expr::CompoundIdentifier(_)
        | Expr::Value(_)
        | Expr::TypedString { .. }
        | Expr::Wildcard(_)
        | Expr::QualifiedWildcard(_, _)
        | Expr::IntroducedString { .. } => {}

        Expr::Function(func) => {
            check_function_name_readonly(&func.name.0, violations);
            check_function_arguments_readonly(&func.parameters, depth + 1, violations);
            check_function_arguments_readonly(&func.args, depth + 1, violations);
            if let Some(filter) = &func.filter {
                check_expr_readonly(filter, depth + 1, violations);
            }
            if let Some(WindowType::WindowSpec(spec)) = &func.over {
                check_window_spec_readonly(spec, depth + 1, violations);
            }
            for ob in &func.within_group {
                check_expr_readonly(&ob.expr, depth + 1, violations);
            }
        }
        Expr::Subquery(q) => check_query_readonly(q, depth + 1, violations),
        Expr::Exists { subquery, .. } => check_query_readonly(subquery, depth + 1, violations),
        Expr::InSubquery { expr, subquery, .. } => {
            check_expr_readonly(expr, depth + 1, violations);
            check_query_readonly(subquery, depth + 1, violations);
        }
        Expr::InList { expr, list, .. } => {
            check_expr_readonly(expr, depth + 1, violations);
            for item in list {
                check_expr_readonly(item, depth + 1, violations);
            }
        }
        Expr::InUnnest {
            expr, array_expr, ..
        } => {
            check_expr_readonly(expr, depth + 1, violations);
            check_expr_readonly(array_expr, depth + 1, violations);
        }
        Expr::BinaryOp { left, right, .. }
        | Expr::AnyOp { left, right, .. }
        | Expr::AllOp { left, right, .. } => {
            check_expr_readonly(left, depth + 1, violations);
            check_expr_readonly(right, depth + 1, violations);
        }
        Expr::UnaryOp { expr, .. }
        | Expr::Nested(expr)
        | Expr::IsNull(expr)
        | Expr::IsNotNull(expr)
        | Expr::IsTrue(expr)
        | Expr::IsNotTrue(expr)
        | Expr::IsFalse(expr)
        | Expr::IsNotFalse(expr)
        | Expr::IsUnknown(expr)
        | Expr::IsNotUnknown(expr)
        | Expr::Cast { expr, .. }
        | Expr::Extract { expr, .. }
        | Expr::Ceil { expr, .. }
        | Expr::Floor { expr, .. }
        | Expr::Collate { expr, .. }
        | Expr::Named { expr, .. }
        | Expr::Prior(expr)
        | Expr::OuterJoin(expr)
        | Expr::CompositeAccess { expr, .. } => {
            check_expr_readonly(expr, depth + 1, violations);
        }
        Expr::AtTimeZone {
            timestamp,
            time_zone,
        } => {
            check_expr_readonly(timestamp, depth + 1, violations);
            check_expr_readonly(time_zone, depth + 1, violations);
        }
        Expr::Position { expr, r#in } => {
            check_expr_readonly(expr, depth + 1, violations);
            check_expr_readonly(r#in, depth + 1, violations);
        }
        Expr::Convert { expr, styles, .. } => {
            check_expr_readonly(expr, depth + 1, violations);
            for s in styles {
                check_expr_readonly(s, depth + 1, violations);
            }
        }
        Expr::Interval(interval) => {
            check_expr_readonly(&interval.value, depth + 1, violations);
        }
        Expr::IsDistinctFrom(a, b) | Expr::IsNotDistinctFrom(a, b) => {
            check_expr_readonly(a, depth + 1, violations);
            check_expr_readonly(b, depth + 1, violations);
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            check_expr_readonly(expr, depth + 1, violations);
            check_expr_readonly(low, depth + 1, violations);
            check_expr_readonly(high, depth + 1, violations);
        }
        Expr::Like { expr, pattern, .. }
        | Expr::ILike { expr, pattern, .. }
        | Expr::SimilarTo { expr, pattern, .. }
        | Expr::RLike { expr, pattern, .. } => {
            check_expr_readonly(expr, depth + 1, violations);
            check_expr_readonly(pattern, depth + 1, violations);
        }
        Expr::Case {
            operand,
            conditions,
            results,
            else_result,
        } => {
            if let Some(op) = operand {
                check_expr_readonly(op, depth + 1, violations);
            }
            for c in conditions {
                check_expr_readonly(c, depth + 1, violations);
            }
            for r in results {
                check_expr_readonly(r, depth + 1, violations);
            }
            if let Some(e) = else_result {
                check_expr_readonly(e, depth + 1, violations);
            }
        }
        Expr::Tuple(exprs) | Expr::Array(Array { elem: exprs, .. }) => {
            for e in exprs {
                check_expr_readonly(e, depth + 1, violations);
            }
        }
        Expr::GroupingSets(sets) | Expr::Cube(sets) | Expr::Rollup(sets) => {
            for group in sets {
                for e in group {
                    check_expr_readonly(e, depth + 1, violations);
                }
            }
        }
        Expr::Substring {
            expr,
            substring_from,
            substring_for,
            ..
        } => {
            check_expr_readonly(expr, depth + 1, violations);
            if let Some(f) = substring_from {
                check_expr_readonly(f, depth + 1, violations);
            }
            if let Some(f) = substring_for {
                check_expr_readonly(f, depth + 1, violations);
            }
        }
        Expr::Trim {
            expr,
            trim_what,
            trim_characters,
            ..
        } => {
            check_expr_readonly(expr, depth + 1, violations);
            if let Some(w) = trim_what {
                check_expr_readonly(w, depth + 1, violations);
            }
            if let Some(chars) = trim_characters {
                for c in chars {
                    check_expr_readonly(c, depth + 1, violations);
                }
            }
        }
        Expr::Overlay {
            expr,
            overlay_what,
            overlay_from,
            overlay_for,
        } => {
            check_expr_readonly(expr, depth + 1, violations);
            check_expr_readonly(overlay_what, depth + 1, violations);
            check_expr_readonly(overlay_from, depth + 1, violations);
            if let Some(f) = overlay_for {
                check_expr_readonly(f, depth + 1, violations);
            }
        }
        Expr::JsonAccess { value, path } => {
            check_expr_readonly(value, depth + 1, violations);
            for elem in &path.path {
                if let JsonPathElem::Bracket { key } = elem {
                    check_expr_readonly(key, depth + 1, violations);
                }
            }
        }
        Expr::Subscript { expr, subscript } => {
            check_expr_readonly(expr, depth + 1, violations);
            check_subscript_readonly(subscript, depth + 1, violations);
        }
        Expr::Struct { values, .. } => {
            for v in values {
                check_expr_readonly(v, depth + 1, violations);
            }
        }
        Expr::Dictionary(fields) => {
            for f in fields {
                check_expr_readonly(&f.value, depth + 1, violations);
            }
        }
        Expr::Map(map) => {
            for entry in &map.entries {
                check_expr_readonly(&entry.key, depth + 1, violations);
                check_expr_readonly(&entry.value, depth + 1, violations);
            }
        }
        Expr::MapAccess { column, keys } => {
            check_expr_readonly(column, depth + 1, violations);
            for k in keys {
                check_expr_readonly(&k.key, depth + 1, violations);
            }
        }
        Expr::MatchAgainst { .. } => {}
        Expr::Lambda(lambda) => {
            check_expr_readonly(&lambda.body, depth + 1, violations);
        }
        Expr::Method(method) => {
            check_expr_readonly(&method.expr, depth + 1, violations);
            for func in &method.method_chain {
                check_function_name_readonly(&func.name.0, violations);
                check_function_arguments_readonly(&func.parameters, depth + 1, violations);
                check_function_arguments_readonly(&func.args, depth + 1, violations);
                if let Some(filter) = &func.filter {
                    check_expr_readonly(filter, depth + 1, violations);
                }
                if let Some(WindowType::WindowSpec(spec)) = &func.over {
                    check_window_spec_readonly(spec, depth + 1, violations);
                }
                for ob in &func.within_group {
                    check_expr_readonly(&ob.expr, depth + 1, violations);
                }
            }
        }
    }
}

fn enforce_query_limit(query: &mut Query, max_limit: u64) -> bool {
    let max_expr = Expr::Value(Value::Number(max_limit.to_string(), false));

    // L2-02: If the query already uses SQL-standard `FETCH FIRST ... ROWS ONLY`,
    // do NOT append `LIMIT` (which produces invalid `FETCH ... LIMIT ...` SQL).
    // Instead, preserve valid small FETCH counts and clamp excessive/percent FETCH counts.
    if let Some(fetch) = &mut query.fetch {
        if fetch.percent {
            fetch.percent = false;
            fetch.quantity = Some(max_expr);
            return true;
        }
        return match &fetch.quantity {
            None => false, // `FETCH FIRST ROW ONLY` => 1 row (<= max_limit)
            Some(Expr::Value(Value::Number(num_str, _))) => match num_str.parse::<u64>() {
                Ok(n) if n <= max_limit => false,
                _ => {
                    fetch.quantity = Some(max_expr);
                    true
                }
            },
            Some(_) => {
                fetch.quantity = Some(max_expr);
                true
            }
        };
    }

    match &query.limit {
        None => {
            query.limit = Some(max_expr);
            true
        }
        Some(Expr::Value(Value::Number(num_str, _))) => match num_str.parse::<u64>() {
            Ok(n) if n <= max_limit => false,
            _ => {
                query.limit = Some(max_expr);
                true
            }
        },
        Some(_) => {
            // Clamp non-literal expressions (e.g. `LIMIT ALL` or arithmetic) to max_limit.
            query.limit = Some(max_expr);
            true
        }
    }
}

fn statement_kind(stmt: &Statement) -> &'static str {
    match stmt {
        Statement::Query(_) => "SELECT",
        Statement::Explain { .. } => "EXPLAIN",
        Statement::ShowVariable { .. }
        | Statement::ShowVariables { .. }
        | Statement::ShowTables { .. }
        | Statement::ShowColumns { .. }
        | Statement::ShowCreate { .. }
        | Statement::ShowStatus { .. }
        | Statement::ShowDatabases { .. }
        | Statement::ShowSchemas { .. }
        | Statement::ShowFunctions { .. }
        | Statement::ShowCollation { .. } => "SHOW",
        Statement::Insert(_) => "INSERT",
        Statement::Update { .. } => "UPDATE",
        Statement::Delete(_) => "DELETE",
        Statement::Drop { .. } => "DROP",
        Statement::CreateTable(_)
        | Statement::CreateView { .. }
        | Statement::CreateIndex(_)
        | Statement::CreateSchema { .. }
        | Statement::CreateDatabase { .. }
        | Statement::CreateFunction(_)
        | Statement::CreateRole { .. } => "CREATE",
        Statement::AlterTable { .. }
        | Statement::AlterIndex { .. }
        | Statement::AlterView { .. }
        | Statement::AlterRole { .. } => "ALTER",
        Statement::Truncate { .. } => "TRUNCATE",
        Statement::Copy { .. } => "COPY",
        Statement::Grant { .. } => "GRANT",
        Statement::Revoke { .. } => "REVOKE",
        Statement::Merge { .. } => "MERGE",
        Statement::SetVariable { .. } => "SET",
        Statement::Call(_) => "CALL",
        Statement::Execute { .. } => "EXECUTE",
        _ => "OTHER",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::GuardPolicy;

    #[test]
    fn sql_blocks_h3_09_residual_pg_logdir_ls_and_load_extension() {
        let policy = GuardPolicy::default().sql;

        for (stmt, dialect) in [
            ("SELECT pg_logdir_ls()", "postgres"),
            ("SELECT pg_catalog.pg_logdir_ls()", "postgres"),
            ("SELECT PG_CATALOG.PG_LOGDIR_LS()", "postgres"),
            ("SELECT * FROM pg_catalog.pg_logdir_ls() AS d", "postgres"),
            ("SELECT load_extension('/tmp/evil.so')", "postgres"),
            ("SELECT load_extension('/tmp/evil.so')", "generic"),
            ("SELECT LOAD_EXTENSION('/tmp/evil.so')", "generic"),
            ("SELECT main.load_extension('/tmp/evil.so')", "generic"),
        ] {
            let res = validate_sql(stmt, dialect, true, &policy);
            assert!(
                !res.allowed,
                "expected residual dangerous function to be denied ({dialect}): {stmt}, got {res:?}"
            );
            assert!(
                res.violations
                    .iter()
                    .any(|v| v.rule_id == "SQL_FORBIDDEN_FUNCTION"),
                "expected SQL_FORBIDDEN_FUNCTION for ({dialect}) {stmt}, got {:?}",
                res.violations
            );
        }
    }

    #[test]
    fn sql_blocks_pg17_side_effect_replication_maintenance_and_logfile_functions() {
        let policy = GuardPolicy::default().sql;

        let functions = [
            ("pg_drop_replication_slot", "'slot_a'"),
            ("pg_copy_logical_replication_slot", "'src', 'dst'"),
            ("pg_copy_physical_replication_slot", "'src', 'dst'"),
            ("pg_logical_slot_get_changes", "'slot_a', NULL, NULL"),
            ("pg_logical_slot_peek_changes", "'slot_a', NULL, NULL"),
            ("pg_logical_slot_get_binary_changes", "'slot_a', NULL, NULL"),
            (
                "pg_logical_slot_peek_binary_changes",
                "'slot_a', NULL, NULL",
            ),
            ("pg_sync_replication_slots", ""),
            ("pg_stat_clear_snapshot", ""),
            ("pg_stat_reset_slru", "'checkpointer'"),
            ("pg_stat_reset_replication_slot", "'slot_a'"),
            ("pg_stat_reset_subscription_stats", "NULL"),
            ("pg_current_logfile", ""),
            ("brin_summarize_new_values", "'idx_brin'"),
            ("brin_summarize_range", "'idx_brin', 0"),
            ("brin_desummarize_range", "'idx_brin', 0"),
            ("gin_clean_pending_list", "'idx_gin'"),
            ("pg_prewarm", "'users'"),
        ];

        for (func, args) in functions {
            for stmt in [
                format!("SELECT {func}({args})"),
                format!("SELECT pg_catalog.{func}({args})"),
                format!("SELECT {}({args})", func.to_ascii_uppercase()),
                format!("SELECT * FROM {func}({args}) AS t"),
            ] {
                let res = validate_sql(&stmt, "postgres", true, &policy);
                assert!(
                    !res.allowed,
                    "expected PG17 function to be denied: {stmt}, got {res:?}"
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
    }

    #[test]
    fn sql_blocks_readonly_escape_statements_and_writable_ctes() {
        let policy = GuardPolicy::default().sql;

        let escapes = [
            // Writable CTEs
            (
                "WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d",
                "postgres",
            ),
            (
                "WITH u AS (UPDATE users SET role = 'admin' RETURNING *) SELECT * FROM u",
                "postgres",
            ),
            (
                "WITH i AS (INSERT INTO users (name) VALUES ('x') RETURNING *) SELECT * FROM i",
                "postgres",
            ),
            (
                "SELECT * FROM (WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d) t",
                "postgres",
            ),
            (
                "WITH d AS (DELETE FROM users RETURNING *) TABLE d",
                "postgres",
            ),
            (
                "SELECT 1 WHERE EXISTS (WITH u AS (UPDATE users SET active = false RETURNING 1) SELECT * FROM u)",
                "postgres",
            ),
            (
                "SELECT (WITH i AS (INSERT INTO users VALUES (1) RETURNING id) SELECT id FROM i)",
                "postgres",
            ),
            (
                "WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d",
                "generic",
            ),
            // SELECT INTO / OUTFILE
            ("SELECT * INTO backup_users FROM users", "postgres"),
            ("SELECT * INTO TEMPORARY backup_users FROM users", "postgres"),
            ("SELECT * INTO backup_users FROM users", "generic"),
            ("SELECT * INTO OUTFILE '/tmp/users.csv' FROM users", "mysql"),
            ("SELECT id INTO @uid FROM users LIMIT 1", "mysql"),
            // Privileged / side-effect statements
            ("COPY users TO PROGRAM 'id'", "postgres"),
            ("COPY users FROM '/etc/passwd'", "postgres"),
            ("DO $$ BEGIN END $$", "postgres"),
            ("PREPARE p AS SELECT 1", "postgres"),
            ("EXECUTE p", "postgres"),
            ("SET search_path = public", "postgres"),
            ("SET @x = 1", "mysql"),
            ("LISTEN chan", "postgres"),
            ("NOTIFY chan, 'payload'", "postgres"),
            ("LOCK TABLE users IN ACCESS EXCLUSIVE MODE", "postgres"),
            ("EXPLAIN SELECT * INTO backup_users FROM users", "postgres"),
        ];

        for (stmt, dialect) in escapes {
            let res = validate_sql(stmt, dialect, true, &policy);
            assert!(
                !res.allowed,
                "expected readonly escape to be denied ({dialect}): {stmt}, got {res:?}"
            );
            assert!(
                !res.violations.is_empty(),
                "expected violation details for ({dialect}): {stmt}"
            );
        }
    }

    #[test]
    fn sql_allows_normal_readonly_cte_select_with_limit() {
        let policy = GuardPolicy::default().sql;
        for (stmt, dialect) in [
            (
                "WITH cte AS (SELECT id, name FROM users WHERE active = true) SELECT * FROM cte LIMIT 10",
                "postgres",
            ),
            (
                "WITH cte AS (SELECT id FROM users) SELECT * FROM cte LIMIT 10",
                "mysql",
            ),
            (
                "WITH cte AS (SELECT id FROM users) SELECT * FROM cte",
                "postgres",
            ),
        ] {
            let res = validate_sql(stmt, dialect, true, &policy);
            assert!(
                res.allowed,
                "expected valid readonly CTE SELECT to be allowed ({dialect}): {stmt}, got {res:?}"
            );
            assert!(res.violations.is_empty());
        }
    }

    #[test]
    fn sql_rejects_excessive_ast_depth_and_allows_moderate_nesting() {
        let policy = GuardPolicy::default().sql;

        let moderate = format!("SELECT {}1{}", "(".repeat(10), ")".repeat(10));
        let ok = validate_sql(&moderate, "postgres", true, &policy);
        assert!(
            ok.allowed,
            "expected moderate nesting (depth 10) to pass: {:?}",
            ok.violations
        );

        let deep_expr = format!("SELECT {}1{}", "(".repeat(80), ")".repeat(80));
        let res_expr = validate_sql(&deep_expr, "postgres", true, &policy);
        assert!(
            !res_expr.allowed,
            "expected deeply nested expression (depth 80) to be rejected: {res_expr:?}"
        );
        assert!(
            res_expr
                .violations
                .iter()
                .any(|v| v.rule_id == "SQL_AST_DEPTH_EXCEEDED"),
            "expected SQL_AST_DEPTH_EXCEEDED for deep expr, got {:?}",
            res_expr.violations
        );

        let mut deep_subquery = "SELECT 1".to_string();
        for _ in 0..70 {
            deep_subquery = format!("SELECT * FROM ({deep_subquery}) t");
        }
        let res_sub = validate_sql(&deep_subquery, "postgres", true, &policy);
        assert!(
            !res_sub.allowed,
            "expected deeply nested subquery (70 levels) to be rejected: {res_sub:?}"
        );
        assert!(
            res_sub
                .violations
                .iter()
                .any(|v| v.rule_id == "SQL_AST_DEPTH_EXCEEDED"),
            "expected SQL_AST_DEPTH_EXCEEDED for deep subquery, got {:?}",
            res_sub.violations
        );

        let deep_not = format!("SELECT {}true", "NOT ".repeat(60));
        let res_not = validate_sql(&deep_not, "postgres", true, &policy);
        assert!(
            !res_not.allowed,
            "expected deeply nested NOT chain (60 levels) to be rejected: {res_not:?}"
        );
        assert!(
            res_not
                .violations
                .iter()
                .any(|v| v.rule_id == "SQL_AST_DEPTH_EXCEEDED"),
            "expected SQL_AST_DEPTH_EXCEEDED for deep NOT chain, got {:?}",
            res_not.violations
        );

        let quoted_parens = format!("SELECT '{}'", "(".repeat(50));
        let ok_quoted = validate_sql(&quoted_parens, "postgres", true, &policy);
        assert!(
            ok_quoted.allowed,
            "expected parens inside string literal to remain allowed: {:?}",
            ok_quoted.violations
        );
    }

    #[test]
    fn sql_blocks_mysql_into_outfile_dumpfile_and_load_data() {
        let policy = GuardPolicy::default().sql;

        for (stmt, dialect) in [
            ("SELECT * FROM users INTO OUTFILE '/tmp/pwn.txt'", "mysql"),
            ("SELECT * FROM users INTO OUTFILE '/tmp/pwn.txt'", "generic"),
            ("SELECT * FROM users INTO DUMPFILE '/tmp/pwn.bin'", "mysql"),
            ("SELECT * FROM users INTO DUMPFILE '/tmp/pwn.bin'", "generic"),
            ("LOAD DATA INFILE '/etc/passwd' INTO TABLE t", "mysql"),
            ("LOAD DATA INFILE '/etc/passwd' INTO TABLE t", "generic"),
            ("LOAD DATA LOCAL INFILE '/etc/passwd' INTO TABLE t", "mysql"),
        ] {
            let res = validate_sql(stmt, dialect, true, &policy);
            assert!(
                !res.allowed,
                "expected MySQL file exfil/load statement to be denied ({dialect}): {stmt}, got {res:?}"
            );
            assert!(
                !res.violations.is_empty(),
                "expected violation details for ({dialect}): {stmt}"
            );
        }
    }

    #[test]
    fn sql_blocks_wave6_pg_file_lo_dblink_xml_and_admin_functions() {
        let policy = GuardPolicy::default().sql;

        let functions = [
            ("pg_read_file", "'/etc/passwd'"),
            ("pg_read_binary_file", "'/etc/passwd'"),
            ("pg_ls_dir", "'.'"),
            ("pg_ls_logdir", ""),
            ("pg_ls_waldir", ""),
            ("pg_ls_tmpdir", ""),
            ("pg_stat_file", "'/etc/passwd'"),
            ("lo_import", "'/etc/passwd'"),
            ("lo_export", "12345, '/tmp/out'"),
            ("lo_from_bytea", "0, '\\x00'"),
            ("lo_get", "12345"),
            ("lo_put", "12345, 0, '\\x00'"),
            ("dblink", "'host=127.0.0.1', 'SELECT 1'"),
            ("dblink_exec", "'host=127.0.0.1', 'SELECT 1'"),
            ("dblink_connect", "'host=127.0.0.1'"),
            ("query_to_xml", "'SELECT 1', true, true, ''"),
            ("pg_terminate_backend", "1234"),
            ("pg_cancel_backend", "1234"),
            ("pg_reload_conf", ""),
            ("pg_rotate_logfile", ""),
            ("set_config", "'log_statement', 'none', false"),
        ];

        for (func, args) in functions {
            for stmt in [
                format!("SELECT {func}({args})"),
                format!("SELECT pg_catalog.{func}({args})"),
                format!("SELECT {}({args})", func.to_ascii_uppercase()),
            ] {
                let res = validate_sql(&stmt, "postgres", true, &policy);
                assert!(
                    !res.allowed,
                    "expected PG function to be denied: {stmt}, got {res:?}"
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
    }

    #[test]
    fn sql_blocks_wave6_procedural_exec_and_session_escalation_statements() {
        let policy = GuardPolicy::default().sql;

        let statements = [
            "DO $$ BEGIN PERFORM 1; END $$",
            "CALL my_procedure(1, 2)",
            "EXECUTE prepared_stmt",
            "PREPARE prepared_stmt AS SELECT 1",
            "COPY users TO PROGRAM 'id'",
            "COPY users FROM PROGRAM 'id'",
            "LISTEN events_channel",
            "NOTIFY events_channel, 'payload'",
            "DISCARD ALL",
            "SET ROLE postgres",
            "SET SESSION AUTHORIZATION postgres",
            "RESET ROLE",
        ];

        for stmt in statements {
            let res = validate_sql(stmt, "postgres", true, &policy);
            assert!(
                !res.allowed,
                "expected procedural/escalation statement to be denied: {stmt}, got {res:?}"
            );
            assert!(
                !res.violations.is_empty(),
                "expected violation details for {stmt}"
            );
        }

        // Legitimate read-only SELECT, WITH ... SELECT, and EXPLAIN SELECT must pass.
        for stmt in [
            "SELECT id, email FROM users WHERE active = true",
            "WITH recent AS (SELECT id, created_at FROM events) SELECT * FROM recent LIMIT 25",
            "EXPLAIN SELECT id FROM users WHERE active = true",
        ] {
            let res = validate_sql(stmt, "postgres", true, &policy);
            assert!(
                res.allowed,
                "expected legitimate readonly SQL to pass: {stmt}, got {:?}",
                res.violations
            );
        }
    }

    #[test]
    fn sql_blocks_r01_mysql_hash_comment_hidden_executable_comment_and_depth() {
        let policy = GuardPolicy::default().sql;

        for dialect in ["mysql", "mariadb"] {
            let res = validate_sql(
                "SELECT 1 # '\n /*!50000 DROP TABLE users */",
                dialect,
                true,
                &policy,
            );
            assert!(
                !res.allowed,
                "expected MySQL hash-comment bypass blocked for dialect {dialect}: {res:?}"
            );
            assert!(
                res.violations
                    .iter()
                    .any(|v| v.rule_id == "SQL_EXECUTABLE_COMMENT_FORBIDDEN"),
                "expected SQL_EXECUTABLE_COMMENT_FORBIDDEN for dialect {dialect}, got {:?}",
                res.violations
            );

            let deep = format!(
                "SELECT 1 # '\n {}1{}",
                "(".repeat(MAX_SQL_PAREN_DEPTH + 4),
                ")".repeat(MAX_SQL_PAREN_DEPTH + 4)
            );
            let deep_res = validate_sql(&deep, dialect, true, &policy);
            assert!(
                !deep_res.allowed,
                "expected MySQL hash-comment hidden depth blocked for dialect {dialect}: {deep_res:?}"
            );
            assert!(
                deep_res
                    .violations
                    .iter()
                    .any(|v| v.rule_id == "SQL_AST_DEPTH_EXCEEDED"),
                "expected SQL_AST_DEPTH_EXCEEDED for dialect {dialect}, got {:?}",
                deep_res.violations
            );
        }

        // PostgreSQL treats `#` as an operator, not a comment; ensure normal PG query still works.
        let pg_ok = validate_sql("SELECT 1 # 2", "postgres", true, &policy);
        assert!(
            pg_ok.allowed,
            "expected Postgres XOR operator `#` to remain valid: {:?}",
            pg_ok.violations
        );
    }
}
