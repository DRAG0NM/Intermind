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
use sqlparser::parser::Parser;

use crate::policy::SqlPolicy;
use crate::{PolicyViolation, SqlValidationResult};

pub const MAX_SQL_BYTES: usize = 262_144; // 256 KiB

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
            "dblink_exec",
            "dblink_send_query",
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

    if contains_mysql_executable_comment(trimmed) {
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

    let mut statements = match Parser::parse_sql(dialect.as_ref(), trimmed) {
        Ok(stmts) => stmts,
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
        check_readonly_statement(&stmt, policy, &mut violations);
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
fn contains_mysql_executable_comment(sql: &str) -> bool {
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

fn check_readonly_statement(
    stmt: &Statement,
    policy: &SqlPolicy,
    violations: &mut Vec<PolicyViolation>,
) {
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
        Statement::Query(query) => check_query_readonly(query, violations),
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
            check_readonly_statement(statement, policy, violations);
        }
        Statement::ShowTables { show_options, .. }
        | Statement::ShowColumns { show_options, .. }
        | Statement::ShowDatabases { show_options, .. }
        | Statement::ShowSchemas { show_options, .. }
        | Statement::ShowViews { show_options, .. } => {
            check_show_options_readonly(show_options, violations);
        }
        Statement::ShowStatus { filter, .. }
        | Statement::ShowVariables { filter, .. }
        | Statement::ShowFunctions { filter, .. }
        | Statement::ShowCollation { filter, .. } => {
            check_show_filter_readonly(filter, violations);
        }
        _ => {}
    }
}

fn check_show_options_readonly(
    opts: &ShowStatementOptions,
    violations: &mut Vec<PolicyViolation>,
) {
    if let Some(limit_expr) = &opts.limit {
        check_expr_readonly(limit_expr, violations);
    }
    if let Some(pos) = &opts.filter_position {
        let filter = match pos {
            ShowStatementFilterPosition::Infix(f) | ShowStatementFilterPosition::Suffix(f) => f,
        };
        if let ShowStatementFilter::Where(expr) = filter {
            check_expr_readonly(expr, violations);
        }
    }
}

fn check_show_filter_readonly(
    filter: &Option<ShowStatementFilter>,
    violations: &mut Vec<PolicyViolation>,
) {
    if let Some(ShowStatementFilter::Where(expr)) = filter {
        check_expr_readonly(expr, violations);
    }
}

fn check_query_readonly(query: &Query, violations: &mut Vec<PolicyViolation>) {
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
            check_query_readonly(&cte.query, violations);
        }
    }

    check_set_expr_readonly(&query.body, violations);

    if let Some(order_by) = &query.order_by {
        for ob in &order_by.exprs {
            check_expr_readonly(&ob.expr, violations);
        }
        if let Some(interp) = &order_by.interpolate {
            if let Some(exprs) = &interp.exprs {
                for ie in exprs {
                    if let Some(e) = &ie.expr {
                        check_expr_readonly(e, violations);
                    }
                }
            }
        }
    }
    if let Some(limit) = &query.limit {
        check_expr_readonly(limit, violations);
    }
    for e in &query.limit_by {
        check_expr_readonly(e, violations);
    }
    if let Some(offset) = &query.offset {
        check_expr_readonly(&offset.value, violations);
    }
    if let Some(fetch) = &query.fetch {
        if let Some(qty) = &fetch.quantity {
            check_expr_readonly(qty, violations);
        }
    }
}

fn check_join_operator_readonly(op: &JoinOperator, violations: &mut Vec<PolicyViolation>) {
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
                check_expr_readonly(e, violations);
            }
        }
        JoinOperator::AsOf {
            match_condition,
            constraint,
        } => {
            check_expr_readonly(match_condition, violations);
            if let JoinConstraint::On(e) = constraint {
                check_expr_readonly(e, violations);
            }
        }
        JoinOperator::CrossJoin | JoinOperator::CrossApply | JoinOperator::OuterApply => {}
    }
}

fn check_window_spec_readonly(spec: &WindowSpec, violations: &mut Vec<PolicyViolation>) {
    for e in &spec.partition_by {
        check_expr_readonly(e, violations);
    }
    for ob in &spec.order_by {
        check_expr_readonly(&ob.expr, violations);
    }
    if let Some(frame) = &spec.window_frame {
        check_window_frame_bound_readonly(&frame.start_bound, violations);
        if let Some(end_bound) = &frame.end_bound {
            check_window_frame_bound_readonly(end_bound, violations);
        }
    }
}

fn check_window_frame_bound_readonly(
    bound: &WindowFrameBound,
    violations: &mut Vec<PolicyViolation>,
) {
    match bound {
        WindowFrameBound::CurrentRow => {}
        WindowFrameBound::Preceding(Some(e)) | WindowFrameBound::Following(Some(e)) => {
            check_expr_readonly(e, violations);
        }
        WindowFrameBound::Preceding(None) | WindowFrameBound::Following(None) => {}
    }
}

fn check_set_expr_readonly(expr: &SetExpr, violations: &mut Vec<PolicyViolation>) {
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
                    check_expr_readonly(e, violations);
                }
            }

            if let Some(top) = &select.top {
                if let Some(TopQuantity::Expr(e)) = &top.quantity {
                    check_expr_readonly(e, violations);
                }
            }

            for item in &select.projection {
                match item {
                    SelectItem::UnnamedExpr(e) | SelectItem::ExprWithAlias { expr: e, .. } => {
                        check_expr_readonly(e, violations);
                    }
                    SelectItem::QualifiedWildcard(_, opts) | SelectItem::Wildcard(opts) => {
                        if let Some(replace) = &opts.opt_replace {
                            for rep in &replace.items {
                                check_expr_readonly(&rep.expr, violations);
                            }
                        }
                    }
                }
            }

            for twj in &select.from {
                check_table_factor_readonly(&twj.relation, violations);
                for join in &twj.joins {
                    check_table_factor_readonly(&join.relation, violations);
                    check_join_operator_readonly(&join.join_operator, violations);
                }
            }

            for lv in &select.lateral_views {
                check_expr_readonly(&lv.lateral_view, violations);
            }

            if let Some(sel) = &select.selection {
                check_expr_readonly(sel, violations);
            }
            if let Some(prewhere) = &select.prewhere {
                check_expr_readonly(prewhere, violations);
            }
            if let GroupByExpr::Expressions(exprs, _) = &select.group_by {
                for e in exprs {
                    check_expr_readonly(e, violations);
                }
            }
            for e in &select.cluster_by {
                check_expr_readonly(e, violations);
            }
            for e in &select.distribute_by {
                check_expr_readonly(e, violations);
            }
            for e in &select.sort_by {
                check_expr_readonly(e, violations);
            }
            if let Some(having) = &select.having {
                check_expr_readonly(having, violations);
            }
            for nw in &select.named_window {
                if let NamedWindowExpr::WindowSpec(spec) = &nw.1 {
                    check_window_spec_readonly(spec, violations);
                }
            }
            if let Some(qualify) = &select.qualify {
                check_expr_readonly(qualify, violations);
            }
        }
        SetExpr::Query(inner) => check_query_readonly(inner, violations),
        SetExpr::SetOperation { left, right, .. } => {
            check_set_expr_readonly(left, violations);
            check_set_expr_readonly(right, violations);
        }
        SetExpr::Values(values) => {
            for row in &values.rows {
                for e in row {
                    check_expr_readonly(e, violations);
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

fn check_table_factor_readonly(factor: &TableFactor, violations: &mut Vec<PolicyViolation>) {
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
                    check_function_arg_readonly(arg, violations);
                }
            }
            for hint in with_hints {
                check_expr_readonly(hint, violations);
            }
            if let Some(TableVersion::ForSystemTimeAsOf(e)) = version {
                check_expr_readonly(e, violations);
            }
        }
        TableFactor::Derived { subquery, .. } => {
            check_query_readonly(subquery, violations);
        }
        TableFactor::NestedJoin {
            table_with_joins, ..
        } => {
            check_table_factor_readonly(&table_with_joins.relation, violations);
            for join in &table_with_joins.joins {
                check_table_factor_readonly(&join.relation, violations);
                check_join_operator_readonly(&join.join_operator, violations);
            }
        }
        TableFactor::TableFunction { expr, .. } => {
            check_expr_readonly(expr, violations);
        }
        TableFactor::UNNEST { array_exprs, .. } => {
            for e in array_exprs {
                check_expr_readonly(e, violations);
            }
        }
        TableFactor::Function { name, args, .. } => {
            check_function_name_readonly(&name.0, violations);
            for arg in args {
                check_function_arg_readonly(arg, violations);
            }
        }
        TableFactor::JsonTable { json_expr, .. } => {
            check_expr_readonly(json_expr, violations);
        }
        TableFactor::OpenJsonTable { json_expr, .. } => {
            check_expr_readonly(json_expr, violations);
        }
        TableFactor::Pivot {
            table,
            aggregate_functions,
            value_source,
            default_on_null,
            ..
        } => {
            check_table_factor_readonly(table, violations);
            for af in aggregate_functions {
                check_expr_readonly(&af.expr, violations);
            }
            match value_source {
                sqlparser::ast::PivotValueSource::List(items) => {
                    for item in items {
                        check_expr_readonly(&item.expr, violations);
                    }
                }
                sqlparser::ast::PivotValueSource::Any(order_by) => {
                    for ob in order_by {
                        check_expr_readonly(&ob.expr, violations);
                    }
                }
                sqlparser::ast::PivotValueSource::Subquery(q) => {
                    check_query_readonly(q, violations);
                }
            }
            if let Some(e) = default_on_null {
                check_expr_readonly(e, violations);
            }
        }
        TableFactor::Unpivot { table, .. } => {
            check_table_factor_readonly(table, violations);
        }
        TableFactor::MatchRecognize {
            table,
            partition_by,
            order_by,
            measures,
            symbols,
            ..
        } => {
            check_table_factor_readonly(table, violations);
            for e in partition_by {
                check_expr_readonly(e, violations);
            }
            for ob in order_by {
                check_expr_readonly(&ob.expr, violations);
            }
            for m in measures {
                check_expr_readonly(&m.expr, violations);
            }
            for s in symbols {
                check_expr_readonly(&s.definition, violations);
            }
        }
    }
}

fn check_function_arguments_readonly(
    args: &FunctionArguments,
    violations: &mut Vec<PolicyViolation>,
) {
    match args {
        FunctionArguments::None => {}
        FunctionArguments::Subquery(q) => check_query_readonly(q, violations),
        FunctionArguments::List(arg_list) => {
            for arg in &arg_list.args {
                check_function_arg_readonly(arg, violations);
            }
            for clause in &arg_list.clauses {
                match clause {
                    FunctionArgumentClause::OrderBy(order_by) => {
                        for ob in order_by {
                            check_expr_readonly(&ob.expr, violations);
                        }
                    }
                    FunctionArgumentClause::Limit(e) => check_expr_readonly(e, violations),
                    FunctionArgumentClause::OnOverflow(ListAggOnOverflow::Truncate {
                        filler: Some(e),
                        ..
                    }) => check_expr_readonly(e, violations),
                    FunctionArgumentClause::Having(hb) => check_expr_readonly(&hb.1, violations),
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

fn check_function_arg_readonly(arg: &FunctionArg, violations: &mut Vec<PolicyViolation>) {
    match arg {
        FunctionArg::ExprNamed { name, arg, .. } => {
            check_expr_readonly(name, violations);
            if let FunctionArgExpr::Expr(e) = arg {
                check_expr_readonly(e, violations);
            }
        }
        FunctionArg::Named { arg, .. } | FunctionArg::Unnamed(arg) => {
            if let FunctionArgExpr::Expr(e) = arg {
                check_expr_readonly(e, violations);
            }
        }
    }
}

fn check_subscript_readonly(sub: &Subscript, violations: &mut Vec<PolicyViolation>) {
    match sub {
        Subscript::Index { index } => check_expr_readonly(index, violations),
        Subscript::Slice {
            lower_bound,
            upper_bound,
            stride,
        } => {
            if let Some(e) = lower_bound {
                check_expr_readonly(e, violations);
            }
            if let Some(e) = upper_bound {
                check_expr_readonly(e, violations);
            }
            if let Some(e) = stride {
                check_expr_readonly(e, violations);
            }
        }
    }
}

/// Exhaustively inspect EVERY `sqlparser::ast::Expr` variant (no catch-all wildcard)
/// so no wrapper expression (`Collate`, `AtTimeZone`, `Cast`, `Array`, `Function.over`,
/// `FunctionArguments::Subquery`, `Subscript`, `JsonAccess`, etc.) can hide a subquery,
/// locking clause, or forbidden function.
fn check_expr_readonly(expr: &Expr, violations: &mut Vec<PolicyViolation>) {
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
            check_function_arguments_readonly(&func.parameters, violations);
            check_function_arguments_readonly(&func.args, violations);
            if let Some(filter) = &func.filter {
                check_expr_readonly(filter, violations);
            }
            if let Some(WindowType::WindowSpec(spec)) = &func.over {
                check_window_spec_readonly(spec, violations);
            }
            for ob in &func.within_group {
                check_expr_readonly(&ob.expr, violations);
            }
        }
        Expr::Subquery(q) => check_query_readonly(q, violations),
        Expr::Exists { subquery, .. } => check_query_readonly(subquery, violations),
        Expr::InSubquery { expr, subquery, .. } => {
            check_expr_readonly(expr, violations);
            check_query_readonly(subquery, violations);
        }
        Expr::InList { expr, list, .. } => {
            check_expr_readonly(expr, violations);
            for item in list {
                check_expr_readonly(item, violations);
            }
        }
        Expr::InUnnest {
            expr, array_expr, ..
        } => {
            check_expr_readonly(expr, violations);
            check_expr_readonly(array_expr, violations);
        }
        Expr::BinaryOp { left, right, .. }
        | Expr::AnyOp { left, right, .. }
        | Expr::AllOp { left, right, .. } => {
            check_expr_readonly(left, violations);
            check_expr_readonly(right, violations);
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
            check_expr_readonly(expr, violations);
        }
        Expr::AtTimeZone {
            timestamp,
            time_zone,
        } => {
            check_expr_readonly(timestamp, violations);
            check_expr_readonly(time_zone, violations);
        }
        Expr::Position { expr, r#in } => {
            check_expr_readonly(expr, violations);
            check_expr_readonly(r#in, violations);
        }
        Expr::Convert { expr, styles, .. } => {
            check_expr_readonly(expr, violations);
            for s in styles {
                check_expr_readonly(s, violations);
            }
        }
        Expr::Interval(interval) => {
            check_expr_readonly(&interval.value, violations);
        }
        Expr::IsDistinctFrom(a, b) | Expr::IsNotDistinctFrom(a, b) => {
            check_expr_readonly(a, violations);
            check_expr_readonly(b, violations);
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            check_expr_readonly(expr, violations);
            check_expr_readonly(low, violations);
            check_expr_readonly(high, violations);
        }
        Expr::Like { expr, pattern, .. }
        | Expr::ILike { expr, pattern, .. }
        | Expr::SimilarTo { expr, pattern, .. }
        | Expr::RLike { expr, pattern, .. } => {
            check_expr_readonly(expr, violations);
            check_expr_readonly(pattern, violations);
        }
        Expr::Case {
            operand,
            conditions,
            results,
            else_result,
        } => {
            if let Some(op) = operand {
                check_expr_readonly(op, violations);
            }
            for c in conditions {
                check_expr_readonly(c, violations);
            }
            for r in results {
                check_expr_readonly(r, violations);
            }
            if let Some(e) = else_result {
                check_expr_readonly(e, violations);
            }
        }
        Expr::Tuple(exprs) | Expr::Array(Array { elem: exprs, .. }) => {
            for e in exprs {
                check_expr_readonly(e, violations);
            }
        }
        Expr::GroupingSets(sets) | Expr::Cube(sets) | Expr::Rollup(sets) => {
            for group in sets {
                for e in group {
                    check_expr_readonly(e, violations);
                }
            }
        }
        Expr::Substring {
            expr,
            substring_from,
            substring_for,
            ..
        } => {
            check_expr_readonly(expr, violations);
            if let Some(f) = substring_from {
                check_expr_readonly(f, violations);
            }
            if let Some(f) = substring_for {
                check_expr_readonly(f, violations);
            }
        }
        Expr::Trim {
            expr,
            trim_what,
            trim_characters,
            ..
        } => {
            check_expr_readonly(expr, violations);
            if let Some(w) = trim_what {
                check_expr_readonly(w, violations);
            }
            if let Some(chars) = trim_characters {
                for c in chars {
                    check_expr_readonly(c, violations);
                }
            }
        }
        Expr::Overlay {
            expr,
            overlay_what,
            overlay_from,
            overlay_for,
        } => {
            check_expr_readonly(expr, violations);
            check_expr_readonly(overlay_what, violations);
            check_expr_readonly(overlay_from, violations);
            if let Some(f) = overlay_for {
                check_expr_readonly(f, violations);
            }
        }
        Expr::JsonAccess { value, path } => {
            check_expr_readonly(value, violations);
            for elem in &path.path {
                if let JsonPathElem::Bracket { key } = elem {
                    check_expr_readonly(key, violations);
                }
            }
        }
        Expr::Subscript { expr, subscript } => {
            check_expr_readonly(expr, violations);
            check_subscript_readonly(subscript, violations);
        }
        Expr::Struct { values, .. } => {
            for v in values {
                check_expr_readonly(v, violations);
            }
        }
        Expr::Dictionary(fields) => {
            for f in fields {
                check_expr_readonly(&f.value, violations);
            }
        }
        Expr::Map(map) => {
            for entry in &map.entries {
                check_expr_readonly(&entry.key, violations);
                check_expr_readonly(&entry.value, violations);
            }
        }
        Expr::MapAccess { column, keys } => {
            check_expr_readonly(column, violations);
            for k in keys {
                check_expr_readonly(&k.key, violations);
            }
        }
        Expr::MatchAgainst { .. } => {}
        Expr::Lambda(lambda) => {
            check_expr_readonly(&lambda.body, violations);
        }
        Expr::Method(method) => {
            check_expr_readonly(&method.expr, violations);
            for func in &method.method_chain {
                check_function_name_readonly(&func.name.0, violations);
                check_function_arguments_readonly(&func.parameters, violations);
                check_function_arguments_readonly(&func.args, violations);
                if let Some(filter) = &func.filter {
                    check_expr_readonly(filter, violations);
                }
                if let Some(WindowType::WindowSpec(spec)) = &func.over {
                    check_window_spec_readonly(spec, violations);
                }
                for ob in &func.within_group {
                    check_expr_readonly(&ob.expr, violations);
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
}
