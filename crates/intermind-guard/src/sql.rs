use sqlparser::ast::{Expr, Query, SetExpr, Statement, Value};
use sqlparser::dialect::{Dialect, GenericDialect, MySqlDialect, PostgreSqlDialect};
use sqlparser::parser::Parser;

use crate::policy::SqlPolicy;
use crate::{PolicyViolation, SqlValidationResult};

/// Validate a SQL query using `sqlparser` AST inspection.
///
/// Enforces single-statement execution, readonly statement allowlist
/// (`SELECT`, `EXPLAIN`, `SHOW`), blocks stacked statements and DML/DDL,
/// and appends or clamps `LIMIT <= policy.enforce_max_limit` on queries.
pub fn validate_sql(
    sql: &str,
    dialect_name: &str,
    readonly_only: bool,
    policy: &SqlPolicy,
) -> SqlValidationResult {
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
        Statement::Explain { statement, .. } => {
            check_readonly_statement(statement, policy, violations);
        }
        _ => {}
    }
}

fn check_query_readonly(query: &Query, violations: &mut Vec<PolicyViolation>) {
    if !query.locks.is_empty() {
        violations.push(PolicyViolation {
            rule_id: "SQL_LOCKING_CLAUSE_FORBIDDEN".to_string(),
            message: "locking clauses (e.g. FOR UPDATE) are forbidden in readonly mode".to_string(),
            token: "FOR UPDATE/SHARE".to_string(),
        });
    }

    if let Some(with) = &query.with {
        for cte in &with.cte_tables {
            check_query_readonly(&cte.query, violations);
        }
    }

    check_set_expr_readonly(&query.body, violations);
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
        }
        SetExpr::Query(inner) => check_query_readonly(inner, violations),
        SetExpr::SetOperation { left, right, .. } => {
            check_set_expr_readonly(left, violations);
            check_set_expr_readonly(right, violations);
        }
        SetExpr::Values(_) | SetExpr::Table(_) => {}
        other => {
            violations.push(PolicyViolation {
                rule_id: "SQL_STATEMENT_NOT_ALLOWED".to_string(),
                message: "data-modifying set expression is forbidden in readonly mode".to_string(),
                token: format!("{other}"),
            });
        }
    }
}

fn enforce_query_limit(query: &mut Query, max_limit: u64) -> bool {
    let max_expr = Expr::Value(Value::Number(max_limit.to_string(), false));

    match &query.limit {
        None => {
            query.limit = Some(max_expr);
            true
        }
        Some(Expr::Value(Value::Number(num_str, _))) => {
            match num_str.parse::<u64>() {
                Ok(n) if n <= max_limit => false,
                _ => {
                    query.limit = Some(max_expr);
                    true
                }
            }
        }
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
