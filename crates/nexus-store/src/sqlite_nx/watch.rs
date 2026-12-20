// =============================================================================
// File: crates/nexus-store/src/sqlite_nx/watch.rs
// Purpose: Watchdog trigger tables (fourth mode CAP-276): declarative predicates registered in
//          the database that wake a sentinel model slice the moment a matching row is inserted.
//          `register_watch(name, table, column, op, value)` stores the predicate in nx_watches and
//          creates an AFTER INSERT trigger whose WHEN clause reads the comparison value FROM
//          nx_watches (so caller values never appear in SQL text). A match inserts a row into
//          nx_watch_events in the same transaction as the triggering insert.
//          `watch_subscribe` returns a channel receiver: an update hook collects new event row
//          ids, the commit hook delivers them, the rollback hook discards them — so a wake is
//          sent exactly when (and only if) the triggering write commits. The runtime's sentinel
//          slice (CAP-031) blocks on that receiver instead of polling.
// Inputs:  operator-registered predicates (name, table, column, operator, value); writes.
// Outputs: event ids on a channel; `WatchEvent` rows.
// Security controls:
//   - CWE-89: table/column checked against the live schema + identifier allow-list, operator
//     from a fixed list, value bound into nx_watches and read by a sub-select in the trigger.
//   - CWE-400: at most 64 watches per tenant; channel is unbounded but only commits feed it.
//   - Tenant scoping: the trigger compares NEW.tenant with the watch's tenant.
// Dependencies: rusqlite (hooks feature).
// =============================================================================

use super::{validate_tenant, SqliteNx};
use crate::StoreError;
use rusqlite::hooks::Action;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS nx_watches (
    tenant TEXT NOT NULL,
    name TEXT NOT NULL,
    table_name TEXT NOT NULL,
    column_name TEXT NOT NULL,
    op TEXT NOT NULL CHECK (op IN ('=','<>','<','<=','>','>=','LIKE')),
    value,
    PRIMARY KEY (tenant, name)
);
CREATE TABLE IF NOT EXISTS nx_watch_events (
    id INTEGER PRIMARY KEY,
    tenant TEXT NOT NULL,
    watch TEXT NOT NULL,
    table_name TEXT NOT NULL,
    row_id INTEGER NOT NULL,
    fired_at INTEGER NOT NULL
);
"#;

pub const WATCH_OPS: &[&str] = &["=", "<>", "<", "<=", ">", ">=", "LIKE"];
const MAX_WATCHES: i64 = 64;

/// A fired watch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchEvent {
    pub id: i64,
    pub watch: String,
    pub table_name: String,
    pub row_id: i64,
}

fn ident_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

impl SqliteNx {
    /// Registers (or replaces) a watch predicate `NEW.column op value` on inserts into `table`.
    pub fn register_watch(
        &self,
        tenant: &str,
        name: &str,
        table: &str,
        column: &str,
        op: &str,
        value: &serde_json::Value,
    ) -> Result<(), StoreError> {
        validate_tenant(tenant)?;
        if !ident_ok(name)
            || !ident_ok(table)
            || !ident_ok(column)
            || !WATCH_OPS.contains(&op)
            || table.starts_with("nx_watch")
        {
            return Err(StoreError::Validation(
                "bad watch name, table, column or operator".into(),
            ));
        }
        let v = super::sandbox::to_sql(value)?;
        let mut conn = self.lock();
        let cols: Vec<String> = {
            let mut st = conn.prepare("SELECT name FROM pragma_table_info(?1)")?;
            let v = st
                .query_map(params![table], |r| r.get(0))?
                .collect::<Result<_, _>>()?;
            v
        };
        if !cols.iter().any(|c| c == "tenant") || !cols.iter().any(|c| c == column) {
            return Err(StoreError::Validation(
                "table needs a tenant column and the watched column".into(),
            ));
        }
        let tx = crate::conncell::begin_write(&mut conn, rusqlite::TransactionBehavior::Deferred)?;
        let n: i64 = tx.query_row(
            "SELECT COUNT(*) FROM nx_watches WHERE tenant = ?1 AND name <> ?2",
            params![tenant, name],
            |r| r.get(0),
        )?;
        if n >= MAX_WATCHES {
            return Err(StoreError::Validation("too many watches".into()));
        }
        tx.execute(
            "INSERT INTO nx_watches(tenant, name, table_name, column_name, op, value) VALUES (?1,?2,?3,?4,?5,?6)
             ON CONFLICT(tenant, name) DO UPDATE SET table_name=excluded.table_name, column_name=excluded.column_name,
                 op=excluded.op, value=excluded.value",
            params![tenant, name, table, column, op, v],
        )?;
        let trig = format!("nx_watch__{}__{name}", tenant.replace('-', "_2d_"));
        // SECURITY: tenant passed validate_tenant ('-' re-encoded), name/table/column passed
        // ident_ok + schema checks, op is from WATCH_OPS; the compared VALUE is read from
        // nx_watches by a sub-select, never spliced into SQL (CWE-89).
        tx.execute_batch(&format!(
            "DROP TRIGGER IF EXISTS \"{trig}\";
             CREATE TRIGGER \"{trig}\" AFTER INSERT ON \"{table}\"
             WHEN NEW.tenant = '{tenant}' AND NEW.\"{column}\" {op}
                  (SELECT value FROM nx_watches WHERE tenant = '{tenant}' AND name = '{name}')
             BEGIN
               INSERT INTO nx_watch_events(tenant, watch, table_name, row_id, fired_at)
               VALUES (NEW.tenant, '{name}', '{table}', NEW.rowid, CAST(unixepoch('subsec') * 1000 AS INTEGER));
             END;"
        ))?;
        tx.commit()?;
        Ok(())
    }

    /// Removes a watch and its trigger.
    pub fn drop_watch(&self, tenant: &str, name: &str) -> Result<(), StoreError> {
        validate_tenant(tenant)?;
        if !ident_ok(name) {
            return Err(StoreError::Validation("bad watch name".into()));
        }
        let conn = self.lock();
        let trig = format!("nx_watch__{}__{name}", tenant.replace('-', "_2d_"));
        // SECURITY: validated identifiers only (CWE-89).
        conn.execute_batch(&format!("DROP TRIGGER IF EXISTS \"{trig}\";"))?;
        conn.execute(
            "DELETE FROM nx_watches WHERE tenant = ?1 AND name = ?2",
            params![tenant, name],
        )?;
        Ok(())
    }

    /// Subscribes the sentinel: returns a receiver of committed watch-event ids. One subscriber
    /// per engine (a new call replaces the previous hooks).
    pub fn watch_subscribe(&self) -> Receiver<i64> {
        let (tx, rx) = channel::<i64>();
        let pending: Arc<Mutex<Vec<i64>>> = Arc::default();
        let mut conn = self.lock();
        let p1 = pending.clone();
        conn.update_hook(Some(
            move |action: Action, _db: &str, table: &str, rowid: i64| {
                if action == Action::SQLITE_INSERT && table == "nx_watch_events" {
                    p1.lock().unwrap_or_else(|e| e.into_inner()).push(rowid);
                }
            },
        ))
        .ok();
        let p2 = pending.clone();
        conn.commit_hook(Some(move || {
            for id in p2.lock().unwrap_or_else(|e| e.into_inner()).drain(..) {
                let _ = tx.send(id);
            }
            false // never veto the commit
        }))
        .ok();
        let p3 = pending;
        conn.rollback_hook(Some(move || {
            p3.lock().unwrap_or_else(|e| e.into_inner()).clear();
        }))
        .ok();
        rx
    }

    /// Reads one fired event.
    pub fn watch_event(&self, tenant: &str, id: i64) -> Result<WatchEvent, StoreError> {
        validate_tenant(tenant)?;
        let conn = self.lock();
        Ok(conn.query_row(
            "SELECT id, watch, table_name, row_id FROM nx_watch_events WHERE tenant = ?1 AND id = ?2",
            params![tenant, id],
            |r| Ok(WatchEvent { id: r.get(0)?, watch: r.get(1)?, table_name: r.get(2)?, row_id: r.get(3)? }),
        )?)
    }
}
