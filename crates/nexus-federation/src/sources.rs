// =============================================================================
// File: crates/nexus-federation/src/sources.rs
// Purpose: Read-only query adapters for Postgres and MySQL / MariaDB (CAP-255). Each adapter opens a short-lived
//          connection, forces a READ ONLY transaction, runs ONE prepared SELECT wrapped with a row cap and a
//          server-side timeout, and returns JSON rows.
// Inputs:  `PgMount` / `MyMount` (operator-trusted; the password is read from the environment variable named by
//          `password_env`), SQL from a model (untrusted, lexically gated before it gets here).
// Outputs: `QueryResult`.
// Security controls: CWE-89 (gate + prepared single statement + READ ONLY), CWE-522 (secrets from env only),
//          CWE-319 (only loopback hosts and unix sockets: this build carries no TLS connector for the drivers, so
//          remote hosts fail closed), CWE-400 (row cap, connect and statement timeouts), CWE-209 (errors carry no
//          credentials). The database role should still be least-privilege (NIST AC-6); the gate is not a
//          substitute for it.
// Dependencies: postgres 0.19.15 (sync client), mysql 28.0.4.
// =============================================================================

use crate::analytics::{Limits, QueryResult};
use crate::gate;
use crate::{FedError, Result};
use serde_json::{json, Value};
use std::time::Duration;

/// A Postgres mount.
#[derive(Debug, Clone)]
pub struct PgMount {
    /// `127.0.0.1`, `::1`, `localhost`, or an absolute directory of a unix socket.
    pub host: String,
    /// TCP port (ignored for unix sockets other than the socket file name).
    pub port: u16,
    /// Role name (should be a read-only role).
    pub user: String,
    /// Database name.
    pub dbname: String,
    /// Name of the environment variable holding the password, if one is needed.
    pub password_env: Option<String>,
}

/// A MySQL / MariaDB mount.
#[derive(Debug, Clone)]
pub struct MyMount {
    /// `127.0.0.1`, `::1`, `localhost`, or ignored when `socket` is set.
    pub host: String,
    /// TCP port.
    pub port: u16,
    /// Absolute path of a unix socket file, if used instead of TCP.
    pub socket: Option<String>,
    /// Account name (should be a read-only account).
    pub user: String,
    /// Database name.
    pub dbname: String,
    /// Name of the environment variable holding the password, if one is needed.
    pub password_env: Option<String>,
}

fn is_local(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "::1" | "localhost")
        || (host.starts_with('/') && !host.contains(".."))
}

fn password(env: &Option<String>) -> Result<Option<String>> {
    match env {
        None => Ok(None),
        Some(n) => std::env::var(n)
            .map(Some)
            .map_err(|_| FedError::Invalid(format!("environment variable {n} is not set"))),
    }
}

fn cap(limits: &Limits) -> usize {
    limits.max_rows + 1
}

/// Runs a gated SELECT on Postgres.
///
/// # Errors
/// `Denied` for the lexical gate or a remote host; `Backend` for connection or SQL errors (message trimmed).
///
/// # Security
/// `BEGIN READ ONLY`, `statement_timeout`, extended protocol (one statement per prepare), result wrapped in a
/// `LIMIT` subquery, rolled back at the end (CWE-89, CWE-400).
pub fn pg_query(m: &PgMount, sql: &str, limits: &Limits) -> Result<QueryResult> {
    gate::check_lexical(sql)?;
    if !is_local(&m.host) {
        // TODO(security): add a rustls connector and allow verified TLS to remote hosts.
        return Err(FedError::Denied(
            "remote hosts need TLS, which this build does not include".into(),
        ));
    }
    let mut cfg = postgres::Config::new();
    cfg.host(&m.host)
        .port(m.port)
        .user(&m.user)
        .dbname(&m.dbname)
        .connect_timeout(Duration::from_secs(5));
    cfg.application_name("nexus-federation");
    cfg.options(&format!(
        "-c default_transaction_read_only=on -c statement_timeout={} -c idle_in_transaction_session_timeout=15000",
        limits.timeout.as_millis()
    ));
    if let Some(p) = password(&m.password_env)? {
        cfg.password(p);
    }
    let be = |e: postgres::Error| {
        FedError::Backend(
            e.as_db_error()
                .map(|d| d.message().to_string())
                .unwrap_or_else(|| "postgres connection failed".into()),
        )
    };
    let mut client = cfg.connect(postgres::NoTls).map_err(be)?;
    let inner = sql.trim();
    let (a1, a2) = (crate::fresh_alias(), crate::fresh_alias());
    let result = (|| {
        client.batch_execute("BEGIN READ ONLY").map_err(be)?;
        let probe = client
            // SECURITY: the caller's own read-only federated query (by design; run in BEGIN READ ONLY) wrapped with a generated alias; no values (CWE-89).
            .prepare(&format!("SELECT * FROM ({inner}) {a1}"))
            .map_err(be)?;
        let columns: Vec<String> = probe
            .columns()
            .iter()
            .map(|c| c.name().to_string())
            .collect();
        // SECURITY: generated aliases, the caller's own read-only query and an integer row cap; no values are interpolated (CWE-89).
        let wrapped = format!(
            "SELECT coalesce(json_agg(row_to_json({a2})), '[]'::json)::text FROM (SELECT * FROM ({inner}) {a1} LIMIT {}) {a2}",
            cap(limits)
        );
        let row = client.query_one(&wrapped, &[]).map_err(be)?;
        let text: String = row.get(0);
        let rows: Vec<Value> =
            serde_json::from_str(&text).map_err(|_| FedError::Backend("unreadable rows".into()))?;
        Ok((columns, rows))
    })();
    let _ = client.batch_execute("ROLLBACK");
    let (columns, mut rows) = result?;
    let truncated = rows.len() > limits.max_rows;
    rows.truncate(limits.max_rows);
    Ok(QueryResult {
        columns,
        rows,
        truncated,
    })
}

fn my_value(v: mysql::Value) -> Value {
    use mysql::Value as V;
    match v {
        V::NULL => Value::Null,
        V::Bytes(b) => match String::from_utf8(b) {
            Ok(s) => Value::String(s),
            Err(e) => Value::String(format!("0x{}", hex::encode(e.into_bytes()))),
        },
        V::Int(i) => json!(i),
        V::UInt(u) => json!(u),
        V::Float(f) => json!(f),
        V::Double(d) => json!(d),
        V::Date(y, mo, d, h, mi, s, us) => Value::String(format!(
            "{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}.{us:06}"
        )),
        V::Time(neg, d, h, mi, s, us) => Value::String(format!(
            "{}{}d {h:02}:{mi:02}:{s:02}.{us:06}",
            if neg { "-" } else { "" },
            d
        )),
    }
}

/// Runs a gated SELECT on MySQL or MariaDB.
///
/// # Errors
/// As [`pg_query`].
///
/// # Security
/// `SET SESSION TRANSACTION READ ONLY` + `START TRANSACTION READ ONLY`, one prepared statement (multi-statement
/// protocol flag is off), best-effort server statement timeout (`max_statement_time` on MariaDB,
/// `max_execution_time` on MySQL), `LIMIT` wrapper (CWE-89, CWE-400).
pub fn mysql_query(m: &MyMount, sql: &str, limits: &Limits) -> Result<QueryResult> {
    use mysql::prelude::Queryable;
    gate::check_lexical(sql)?;
    if m.socket.is_none() && !is_local(&m.host) {
        // TODO(security): enable SslOpts with certificate verification for remote hosts.
        return Err(FedError::Denied(
            "remote hosts need TLS, which this build does not include".into(),
        ));
    }
    let mut b = mysql::OptsBuilder::new()
        .user(Some(m.user.clone()))
        .db_name(Some(m.dbname.clone()))
        .pass(password(&m.password_env)?)
        .tcp_connect_timeout(Some(Duration::from_secs(5)))
        .read_timeout(Some(limits.timeout + Duration::from_secs(2)));
    b = match &m.socket {
        Some(s) => b.socket(Some(s.clone())),
        None => b.ip_or_hostname(Some(m.host.clone())).tcp_port(m.port),
    };
    let be = |e: mysql::Error| {
        FedError::Backend(match e {
            mysql::Error::MySqlError(me) => me.message,
            _ => "mysql connection or query failed".into(),
        })
    };
    let mut conn = mysql::Conn::new(b).map_err(be)?;
    let secs = limits.timeout.as_secs().max(1);
    // Best effort: one of the two variables exists, the other errors and is ignored.
    let _ = conn.query_drop(format!("SET SESSION max_statement_time={secs}"));
    let _ = conn.query_drop(format!("SET SESSION max_execution_time={}", secs * 1000));
    conn.query_drop("SET SESSION TRANSACTION READ ONLY")
        .map_err(be)?;
    conn.query_drop("START TRANSACTION READ ONLY").map_err(be)?;
    let inner = sql.trim();
    let stmt = conn
        // SECURITY: the caller's own read-only query (START TRANSACTION READ ONLY) and an integer row cap (CWE-89).
        .prep(format!("SELECT * FROM ({inner}) s LIMIT {}", cap(limits)))
        .map_err(be)?;
    let columns: Vec<String> = stmt
        .columns()
        .iter()
        .map(|c| c.name_str().to_string())
        .collect();
    let fetched: Vec<mysql::Row> = conn.exec(&stmt, ()).map_err(be)?;
    let _ = conn.query_drop("ROLLBACK");
    let mut rows: Vec<Value> = fetched
        .into_iter()
        .map(|r| {
            let vals = r.unwrap();
            let mut o = serde_json::Map::new();
            for (c, v) in columns.iter().zip(vals) {
                o.insert(c.clone(), my_value(v));
            }
            Value::Object(o)
        })
        .collect();
    let truncated = rows.len() > limits.max_rows;
    rows.truncate(limits.max_rows);
    Ok(QueryResult {
        columns,
        rows,
        truncated,
    })
}
