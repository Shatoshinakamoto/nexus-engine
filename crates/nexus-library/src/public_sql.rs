//! File: crates/nexus-library/src/public_sql.rs
//!
//! Purpose: read-only queries to database servers their owners publish for anonymous public use (KNOW-20),
//! such as Ensembl's and UCSC's public MySQL/MariaDB servers. Only servers listed in the terms registry are
//! reachable, with the account name the owner publishes; the person types the query; the answer is a capped
//! table that can be saved into the library (as CSV, with the service's licence and terms in `item.json`).
//!
//! Security:
//! - CWE-918: host and port must be one of the registry's pinned pairs; the name is resolved here, every
//!   address must be public (nexus-sitelearn's `is_public_ip`), and the client connects to that checked IP
//!   (no DNS rebinding).
//! - CWE-89 / CWE-400: [`crate::sql_gate::check`] (lexical read-only gate), `SET SESSION TRANSACTION READ
//!   ONLY` + `START TRANSACTION READ ONLY`, server statement timeout (MariaDB `max_statement_time` or MySQL
//!   `max_execution_time`, best effort), one prepared statement wrapped in `LIMIT`, read timeout, rows capped
//!   by the registry's `max_rows`, cell text capped; the database name must match the registry pattern.
//! - Pacing: the registry's `min_interval_ms` per service; services with `automated: false` (UCSC, whose page
//!   forbids bot access) refuse calls marked automatic.
//! - SECURITY-WARNING: these public servers speak plain MySQL without TLS. Only public data and the published
//!   anonymous account travel; no password or personal data is ever sent. Results are marked
//!   `transport: "plain"` so the desktop can say so.

use std::collections::BTreeMap;
use std::net::{IpAddr, ToSocketAddrs};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::sql_gate;
use crate::terms::{PublicSql, TermsRegistry};
use crate::{LibraryError, Result};

/// Longest text kept from one cell.
pub const MAX_CELL_CHARS: usize = 2_000;

/// A query answer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SqlAnswer {
    pub service: String,
    pub host: String,
    pub database: String,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
    pub truncated: bool,
    pub transport: String,
    pub licence: String,
    pub terms_url: String,
}

/// A query request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqlRequest {
    pub service: String,
    /// `host:port`; empty = the service's first server.
    #[serde(default)]
    pub server: String,
    pub database: String,
    pub sql: String,
    /// Rows wanted (capped by the service).
    #[serde(default = "default_rows")]
    pub max_rows: usize,
    /// Set by automatic callers; refused for services that forbid unattended use.
    #[serde(default)]
    pub automated: bool,
}

fn default_rows() -> usize {
    100
}

static LAST: Mutex<BTreeMap<String, Instant>> = Mutex::new(BTreeMap::new());

/// Validates a request against the registry; returns the service, host, port and checked query.
///
/// # Errors
/// `unknown_service`, `not_automated`, `server_not_listed`, `bad_database`, SQL gate codes.
pub fn prepare<'a>(
    terms: &'a TermsRegistry,
    req: &SqlRequest,
) -> Result<(&'a PublicSql, String, u16, String)> {
    let svc = terms
        .sql(&req.service)
        .ok_or(LibraryError("unknown_service"))?;
    if req.automated && !svc.automated {
        return Err(LibraryError("not_automated"));
    }
    let (host, port) = if req.server.is_empty() {
        (svc.servers[0].host.clone(), svc.servers[0].port)
    } else {
        let (h, p) = req
            .server
            .rsplit_once(':')
            .ok_or(LibraryError("server_not_listed"))?;
        let p: u16 = p.parse().map_err(|_| LibraryError("server_not_listed"))?;
        if !svc
            .servers
            .iter()
            .any(|s| s.host.eq_ignore_ascii_case(h) && s.port == p)
        {
            return Err(LibraryError("server_not_listed"));
        }
        (h.to_ascii_lowercase(), p)
    };
    // An empty database means "none selected" (for SHOW DATABASES); any other name must match the service's
    // published naming pattern (SECURITY: allow-list, CWE-89 defence in depth beside the read-only session).
    if !req.database.is_empty() && !sql_gate::db_name_ok(&svc.database_pattern, &req.database) {
        return Err(LibraryError("bad_database"));
    }
    let sql = sql_gate::check(&req.sql).map_err(LibraryError)?;
    Ok((svc, host, port, sql))
}

/// Resolves `host` and returns one public address.
fn public_addr(host: &str, port: u16) -> Result<IpAddr> {
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|_| LibraryError("dns_failed"))?
        .collect();
    if addrs.is_empty() {
        return Err(LibraryError("dns_failed"));
    }
    if addrs
        .iter()
        .any(|a| !nexus_sitelearn::net::is_public_ip(a.ip()))
    {
        return Err(LibraryError("private_address"));
    }
    Ok(addrs[0].ip())
}

fn cell(v: mysql::Value) -> Value {
    use mysql::Value as V;
    let s = |x: String| Value::String(x.chars().take(MAX_CELL_CHARS).collect());
    match v {
        V::NULL => Value::Null,
        V::Bytes(b) => match String::from_utf8(b) {
            Ok(t) => s(t),
            Err(e) => s(format!("0x{}", hex::encode(e.into_bytes()))),
        },
        V::Int(i) => serde_json::json!(i),
        V::UInt(u) => serde_json::json!(u),
        V::Float(f) => serde_json::json!(f),
        V::Double(d) => serde_json::json!(d),
        V::Date(y, mo, d, h, mi, se, us) => s(format!(
            "{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{se:02}.{us:06}"
        )),
        V::Time(neg, d, h, mi, se, us) => s(format!(
            "{}{d}d {h:02}:{mi:02}:{se:02}.{us:06}",
            if neg { "-" } else { "" }
        )),
    }
}

/// Runs one read-only query (blocking; call from `spawn_blocking` in async code).
///
/// # Errors
/// [`prepare`] codes, `wait_between_queries`, `dns_failed`, `private_address`, `sql_backend`.
pub fn query(terms: &TermsRegistry, req: &SqlRequest) -> Result<SqlAnswer> {
    use mysql::prelude::Queryable;
    let (svc, host, port, sql) = prepare(terms, req)?;
    {
        let mut last = LAST.lock().map_err(|_| LibraryError("sql_backend"))?;
        let now = Instant::now();
        if let Some(t) = last.get(&svc.id) {
            if now.duration_since(*t) < Duration::from_millis(svc.min_interval_ms) {
                return Err(LibraryError("wait_between_queries"));
            }
        }
        last.insert(svc.id.clone(), now);
    }
    let ip = public_addr(&host, port)?;
    let max_rows = req.max_rows.clamp(1, svc.max_rows);
    let opts = mysql::OptsBuilder::new()
        .ip_or_hostname(Some(ip.to_string()))
        .tcp_port(port)
        .user(Some(svc.user.clone()))
        .db_name((!req.database.is_empty()).then(|| req.database.clone()))
        .tcp_connect_timeout(Some(Duration::from_secs(10)))
        .read_timeout(Some(Duration::from_secs(40)))
        .write_timeout(Some(Duration::from_secs(10)));
    let be = |_e: mysql::Error| LibraryError("sql_backend");
    let mut conn = mysql::Conn::new(opts).map_err(be)?;
    let _ = conn.query_drop("SET SESSION max_statement_time=30");
    let _ = conn.query_drop("SET SESSION max_execution_time=30000");
    conn.query_drop("SET SESSION TRANSACTION READ ONLY")
        .map_err(be)?;
    conn.query_drop("START TRANSACTION READ ONLY").map_err(be)?;
    let upper = sql.trim_start().to_ascii_uppercase();
    // SHOW / DESCRIBE / EXPLAIN cannot be wrapped in a sub-select; their answers are small by nature and are
    // still cut to max_rows below.
    let wrapped = if upper.starts_with("SELECT") || upper.starts_with("WITH") {
        // SECURITY: (CWE-89) the person's own gated read-only query inside READ ONLY with an integer cap; no
        // values are interpolated, the query already passed sql_gate::check.
        format!("SELECT * FROM ({sql}) nexus_q LIMIT {}", max_rows + 1)
    } else {
        sql.clone()
    };
    let stmt = conn.prep(&wrapped).map_err(be)?;
    let columns: Vec<String> = stmt
        .columns()
        .iter()
        .map(|c| c.name_str().chars().take(128).collect())
        .collect();
    let mut rows = Vec::new();
    let mut truncated = false;
    let result = conn.exec_iter(&stmt, ()).map_err(be)?;
    for r in result {
        let r = r.map_err(be)?;
        if rows.len() >= max_rows {
            truncated = true;
            break;
        }
        rows.push(r.unwrap().into_iter().map(cell).collect());
    }
    let _ = conn.query_drop("ROLLBACK");
    Ok(SqlAnswer {
        service: svc.id.clone(),
        host,
        database: req.database.clone(),
        columns,
        rows,
        truncated,
        transport: "plain".into(),
        licence: svc.licence.clone(),
        terms_url: svc.terms_url.clone(),
    })
}

/// The answer as CSV (RFC 4180 quoting), for saving into the library.
pub fn to_csv(a: &SqlAnswer) -> String {
    let q = |s: &str| {
        if s.contains([',', '"', '\n', '\r']) {
            format!("\"{}\"", s.replace('"', "\"\""))
        } else {
            s.to_string()
        }
    };
    let mut out = a.columns.iter().map(|c| q(c)).collect::<Vec<_>>().join(",");
    out.push('\n');
    for r in &a.rows {
        let line: Vec<String> = r
            .iter()
            .map(|v| match v {
                Value::Null => String::new(),
                Value::String(s) => q(s),
                other => q(&other.to_string()),
            })
            .collect();
        out.push_str(&line.join(","));
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(service: &str, server: &str, db: &str, sql: &str, automated: bool) -> SqlRequest {
        SqlRequest {
            service: service.into(),
            server: server.into(),
            database: db.into(),
            sql: sql.into(),
            max_rows: 10,
            automated,
        }
    }

    #[test]
    fn only_listed_servers_and_read_only_queries() {
        let t = TermsRegistry::bundled().unwrap();
        assert!(prepare(
            &t,
            &req(
                "ensembl-mysql",
                "",
                "homo_sapiens_core_115_38",
                "SHOW TABLES",
                false
            )
        )
        .is_ok());
        assert!(prepare(
            &t,
            &req(
                "ensembl-mysql",
                "useastdb.ensembl.org:5306",
                "x",
                "SELECT 1",
                false
            )
        )
        .is_ok());
        for (r, code) in [
            (req("nope", "", "x", "SELECT 1", false), "unknown_service"),
            (
                req("ensembl-mysql", "127.0.0.1:3306", "x", "SELECT 1", false),
                "server_not_listed",
            ),
            (
                req(
                    "ensembl-mysql",
                    "ensembldb.ensembl.org:9999",
                    "x",
                    "SELECT 1",
                    false,
                ),
                "server_not_listed",
            ),
            (
                req("ensembl-mysql", "", "mysql.user", "SELECT 1", false),
                "bad_database",
            ),
            (
                req("ensembl-mysql", "", "x", "DROP TABLE gene", false),
                "sql_not_read_only",
            ),
            (
                req("ucsc-genome-mysql", "", "hg38", "SELECT 1", true),
                "not_automated",
            ),
        ] {
            assert_eq!(prepare(&t, &r).unwrap_err().0, code);
        }
    }

    #[test]
    fn csv_quoting() {
        let a = SqlAnswer {
            service: "s".into(),
            host: "h".into(),
            database: "d".into(),
            columns: vec!["a".into(), "b".into()],
            rows: vec![
                vec![serde_json::json!("x,y"), serde_json::json!(3)],
                vec![Value::Null, serde_json::json!("q\"q")],
            ],
            truncated: false,
            transport: "plain".into(),
            licence: "l".into(),
            terms_url: "t".into(),
        };
        assert_eq!(to_csv(&a), "a,b\n\"x,y\",3\n,\"q\"\"q\"\n");
    }
}
