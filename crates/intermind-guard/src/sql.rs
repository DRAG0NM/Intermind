use std::collections::HashSet;
use std::sync::OnceLock;

use sqlparser::ast::{
    Expr, FunctionArg, FunctionArgExpr, FunctionArguments, Query, SelectItem, SetExpr, Statement,
    TableFactor, Value,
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
            "pg_read_file",
            "pg_read_binary_file",
            "pg_ls_dir",
            "pg_stat_file",
            "pg_sleep",
            "pg_terminate_backend",
            "pg_cancel_backend",
            "pg_reload_conf",
            "pg_rotate_logfile",
            "nextval",
            "setval",
            "lo_import",
            "lo_export",
            "dblink",
            "dblink_exec",
            "sleep",
            "benchmark",
            "load_file",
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
                message: "MySQL executable versioned comments (/*!...*/) are forbidden".to_string(),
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

/// Detect MySQL executable versioned comments (`/*!...*/` or `/*!50000 ...*/`) outside
/// string literals and `--` line comments.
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

        // Line comment -- ... \n
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // MySQL executable comment /*! ... */
        if b == b'/' && i + 2 < bytes.len() && bytes[i + 1] == b'*' && bytes[i + 2] == b'!' {
            return true;
        }
        // Regular block comment /* ... */
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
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
        _ => {}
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
    }
    if let Some(limit) = &query.limit {
        check_expr_readonly(limit, violations);
    }
    if let Some(offset) = &query.offset {
        check_expr_readonly(&offset.value, violations);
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

            for item in &select.projection {
                match item {
                    SelectItem::UnnamedExpr(e) | SelectItem::ExprWithAlias { expr: e, .. } => {
                        check_expr_readonly(e, violations);
                    }
                    _ => {}
                }
            }

            for twj in &select.from {
                check_table_factor_readonly(&twj.relation, violations);
                for join in &twj.joins {
                    check_table_factor_readonly(&join.relation, violations);
                    match &join.join_operator {
                        sqlparser::ast::JoinOperator::Inner(c)
                        | sqlparser::ast::JoinOperator::LeftOuter(c)
                        | sqlparser::ast::JoinOperator::RightOuter(c)
                        | sqlparser::ast::JoinOperator::FullOuter(c)
                        | sqlparser::ast::JoinOperator::LeftSemi(c)
                        | sqlparser::ast::JoinOperator::RightSemi(c)
                        | sqlparser::ast::JoinOperator::LeftAnti(c)
                        | sqlparser::ast::JoinOperator::RightAnti(c) => {
                            if let sqlparser::ast::JoinConstraint::On(e) = c {
                                check_expr_readonly(e, violations);
                            }
                        }
                        _ => {}
                    }
                }
            }

            if let Some(sel) = &select.selection {
                check_expr_readonly(sel, violations);
            }
            if let Some(prewhere) = &select.prewhere {
                check_expr_readonly(prewhere, violations);
            }
            if let sqlparser::ast::GroupByExpr::Expressions(exprs, _) = &select.group_by {
                for e in exprs {
                    check_expr_readonly(e, violations);
                }
            }
            if let Some(having) = &select.having {
                check_expr_readonly(having, violations);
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
        TableFactor::Table { name, args, .. } => {
            if let Some(fn_args) = args {
                check_function_name_readonly(&name.0, violations);
                for arg in &fn_args.args {
                    check_function_arg_readonly(arg, violations);
                }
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
        _ => {}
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
        FunctionArg::Named { arg, .. }
        | FunctionArg::ExprNamed { arg, .. }
        | FunctionArg::Unnamed(arg) => {
            if let FunctionArgExpr::Expr(e) = arg {
                check_expr_readonly(e, violations);
            }
        }
    }
}

fn check_expr_readonly(expr: &Expr, violations: &mut Vec<PolicyViolation>) {
    match expr {
        Expr::Function(func) => {
            check_function_name_readonly(&func.name.0, violations);
            if let FunctionArguments::List(arg_list) = &func.args {
                for arg in &arg_list.args {
                    check_function_arg_readonly(arg, violations);
                }
            }
            if let Some(filter) = &func.filter {
                check_expr_readonly(filter, violations);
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
        Expr::BinaryOp { left, right, .. } => {
            check_expr_readonly(left, violations);
            check_expr_readonly(right, violations);
        }
        Expr::AnyOp { left, right, .. } | Expr::AllOp { left, right, .. } => {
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
        | Expr::Floor { expr, .. } => {
            check_expr_readonly(expr, violations);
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
        Expr::Tuple(exprs) | Expr::Array(sqlparser::ast::Array { elem: exprs, .. }) => {
            for e in exprs {
                check_expr_readonly(e, violations);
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
            let _ = path;
        }
        _ => {}
    }
}

fn enforce_query_limit(query: &mut Query, max_limit: u64) -> bool {
    let max_expr = Expr::Value(Value::Number(max_limit.to_string(), false));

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
