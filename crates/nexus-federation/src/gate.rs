// =============================================================================
// File: crates/nexus-federation/src/gate.rs
// Purpose: The two SQL gates of the federation layer.
//          1. `check_duckdb`: DuckDB parses the model's SQL itself (`json_serialize_sql`, parse only, nothing is
//             bound or executed) and the resulting AST is walked: exactly one SELECT statement, no table
//             functions, only allow-listed base tables (CTE names excepted), no environment/file scalar
//             functions.
//          2. `check_lexical`: for Postgres and MySQL, whose parsers we do not embed: a deliberately
//             conservative text gate (one SELECT/WITH statement, no `;`, no comments, no forbidden words).
//             It is only a first layer; the READ ONLY transaction and server-side timeouts are the real control.
// Inputs:  SQL text from a model (untrusted). Outputs: Ok(()) or FedError::Denied.
// Security controls: CWE-89, CWE-943 (query injection), CWE-20, OWASP ASVS V5.3, NIST SI-10.
//          False positives (a literal containing a forbidden word) are accepted on purpose: fail closed.
// =============================================================================

use crate::{FedError, Result};
use duckdb::Connection;
use serde_json::Value;
use std::collections::BTreeSet;

/// Longest SQL text accepted (bytes).
pub const MAX_SQL_BYTES: usize = 8192;

/// Words that may not appear as whole tokens in Postgres / MySQL SQL.
const LEXICAL_DENY: &[&str] = &[
    "insert",
    "update",
    "delete",
    "drop",
    "alter",
    "create",
    "truncate",
    "grant",
    "revoke",
    "copy",
    "set",
    "call",
    "do",
    "execute",
    "prepare",
    "lock",
    "into",
    "outfile",
    "dumpfile",
    "load_file",
    "load",
    "handler",
    "pg_sleep",
    "sleep",
    "benchmark",
    "pg_read_file",
    "pg_read_binary_file",
    "pg_ls_dir",
    "pg_stat_file",
    "lo_import",
    "lo_export",
    "lo_get",
    "dblink",
    "dblink_exec",
    "pg_terminate_backend",
    "pg_cancel_backend",
    "set_config",
    "current_setting",
    "pg_reload_conf",
    "xp_cmdshell",
    "vacuum",
    "analyze",
    "listen",
    "notify",
    "begin",
    "commit",
    "rollback",
    "savepoint",
    "release",
    "use",
];

/// Scalar function names refused inside DuckDB SQL (they reach the OS or the environment).
const DUCK_FN_DENY: &[&str] = &[
    "getenv",
    "current_setting",
    "read_text",
    "read_blob",
    "read_csv",
    "read_csv_auto",
    "read_json",
    "read_json_auto",
    "read_parquet",
    "glob",
    "write_csv",
    "query",
    "query_table",
    "arrow",
    "load_extension",
    "install_extension",
    "sniff_csv",
    "parquet_scan",
    "csv_scan",
    "json_serialize_sql",
    "pragma_table_info",
];

fn deny(msg: impl Into<String>) -> FedError {
    FedError::Denied(msg.into())
}

/// Conservative text gate for a Postgres or MySQL query.
///
/// # Errors
/// `Denied` when the text is empty, too long, has a NUL, `;`, comment marker or forbidden word, or does not
/// start with SELECT or WITH.
///
/// # Security
/// CWE-89 first layer. Not sufficient alone: callers must also run in a READ ONLY transaction.
pub fn check_lexical(sql: &str) -> Result<()> {
    let t = sql.trim();
    if t.is_empty() || t.len() > MAX_SQL_BYTES {
        return Err(deny("query is empty or longer than the limit"));
    }
    if t.contains('\0')
        || t.contains(';')
        || t.contains("--")
        || t.contains("/*")
        || t.contains('#')
        || t.contains('\\')
    {
        return Err(deny(
            "query contains a statement separator, comment marker or escape character",
        ));
    }
    let lower = t.to_ascii_lowercase();
    let tokens: Vec<&str> = lower
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|s| !s.is_empty())
        .collect();
    match tokens.first() {
        Some(&"select") | Some(&"with") => {}
        _ => return Err(deny("only SELECT or WITH queries are allowed")),
    }
    if let Some(bad) = tokens.iter().find(|w| LEXICAL_DENY.contains(w)) {
        return Err(deny(format!(
            "word `{bad}` is not allowed in a federated query"
        )));
    }
    Ok(())
}

/// Parses `sql` with DuckDB and checks the AST against `allowed_tables`.
///
/// # Errors
/// `Denied` for anything but one SELECT over allow-listed tables; `Backend` if DuckDB itself fails.
///
/// # Security
/// The AST (not the text) is inspected, so comments, quoting tricks and case games do not matter (CWE-89).
pub fn check_duckdb(conn: &Connection, sql: &str, allowed_tables: &BTreeSet<String>) -> Result<()> {
    let t = sql.trim();
    if t.is_empty() || t.len() > MAX_SQL_BYTES || t.contains('\0') {
        return Err(deny("query is empty or longer than the limit"));
    }
    let ast: String = conn
        .query_row("SELECT json_serialize_sql(?)", [t], |r| r.get(0))
        .map_err(|_| FedError::Backend("the SQL parser failed".into()))?;
    let v: Value =
        serde_json::from_str(&ast).map_err(|_| FedError::Backend("unreadable SQL tree".into()))?;
    if v.get("error").and_then(Value::as_bool) == Some(true) {
        // json_serialize_sql only serialises SELECT statements, so this also rejects DDL, DML, PRAGMA and SET.
        return Err(deny("only a single valid SELECT statement is allowed"));
    }
    let stmts = v
        .get("statements")
        .and_then(Value::as_array)
        .ok_or_else(|| deny("no statement"))?;
    if stmts.len() != 1 {
        return Err(deny("exactly one statement is allowed"));
    }
    let mut ctes = BTreeSet::new();
    collect_ctes(&v, &mut ctes);
    walk(&v, allowed_tables, &ctes)
}

fn collect_ctes(v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::Object(m) => {
            if let Some(map) = m
                .get("cte_map")
                .and_then(|c| c.get("map"))
                .and_then(Value::as_array)
            {
                for e in map {
                    if let Some(k) = e.get("key").and_then(Value::as_str) {
                        out.insert(k.to_ascii_lowercase());
                    }
                }
            }
            m.values().for_each(|x| collect_ctes(x, out));
        }
        Value::Array(a) => a.iter().for_each(|x| collect_ctes(x, out)),
        _ => {}
    }
}

fn walk(v: &Value, allowed: &BTreeSet<String>, ctes: &BTreeSet<String>) -> Result<()> {
    match v {
        Value::Object(m) => {
            match m.get("type").and_then(Value::as_str) {
                Some("TABLE_FUNCTION") => return Err(deny("table functions are not allowed")),
                Some("BASE_TABLE") => {
                    let name = m
                        .get("table_name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    let schema = m.get("schema_name").and_then(Value::as_str).unwrap_or("");
                    let catalog = m.get("catalog_name").and_then(Value::as_str).unwrap_or("");
                    let cte_ref = schema.is_empty() && catalog.is_empty() && ctes.contains(&name);
                    let table_ok = (schema.is_empty() || schema == "main")
                        && catalog.is_empty()
                        && allowed.contains(&name);
                    if !cte_ref && !table_ok {
                        return Err(deny(format!("table `{name}` is not mounted")));
                    }
                }
                Some("FUNCTION") | Some("WINDOW") => {
                    let f = m
                        .get("function_name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if DUCK_FN_DENY.contains(&f.as_str()) {
                        return Err(deny(format!("function `{f}` is not allowed")));
                    }
                }
                Some("PIVOT") | Some("SHOW_REF") | Some("COLUMN_DATA") => {
                    return Err(deny("this table reference form is not allowed"));
                }
                _ => {}
            }
            for x in m.values() {
                walk(x, allowed, ctes)?;
            }
            Ok(())
        }
        Value::Array(a) => a.iter().try_for_each(|x| walk(x, allowed, ctes)),
        _ => Ok(()),
    }
}
