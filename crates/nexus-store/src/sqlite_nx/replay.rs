// =============================================================================
// File: crates/nexus-store/src/sqlite_nx/replay.rs
// Purpose: Deterministic replay of an agent database's whole history, turn 0 to turn N (fourth
//          mode CAP-278, time-travel debugging). `journal_enable` puts AFTER INSERT / UPDATE /
//          DELETE triggers on every SQLite-NX table; each mutation appends one row to nx_journal
//          (seq, turn, time, table, op, rowid, typed values). `begin_turn(turn, ts)` stamps the
//          turn number and millisecond time that later rows carry. `replay_to(turn)` builds a
//          fresh in-memory database with the same tables and re-applies the journal up to the
//          end of that turn; `state_digest` hashes every journaled table row by row, so the
//          replayed state can be compared byte-for-byte with the live state that was digested
//          at the end of the same turn. `turn_at(ms)` maps a wall-clock millisecond to the last
//          turn that started before it (timeline slider).
// Inputs:  turn numbers / times from the agent loop; the journal (written by triggers).
// Outputs: replayed in-memory databases, SHA-256 state digests.
// Security controls:
//   - CWE-89: values are journaled as typed JSON ([type, value]; blobs hex, reals as %!.17g
//     text) and re-applied as BOUND parameters; table/column names come from sqlite_master /
//     table_info and pass an identifier allow-list.
//   - NIST AU-10 / AU-9: append-only journal written by the database itself inside the same
//     transaction as the change (no change without its journal row).
//   - CWE-400: replay is bounded by the journal size; turn numbers are i64.
// Dependencies: rusqlite, sha2, serde_json.
// =============================================================================

use super::SqliteNx;
use crate::StoreError;
use rusqlite::types::Value as SqlValue;
use rusqlite::{params, params_from_iter, Connection};
use sha2::{Digest, Sha256};

const JOURNAL: &str = r#"
CREATE TABLE IF NOT EXISTS nx_journal_clock (id INTEGER PRIMARY KEY CHECK (id = 1), turn INTEGER NOT NULL, ts INTEGER NOT NULL);
INSERT OR IGNORE INTO nx_journal_clock(id, turn, ts) VALUES (1, 0, 0);
CREATE TABLE IF NOT EXISTS nx_journal (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    turn INTEGER NOT NULL,
    ts INTEGER NOT NULL,
    tbl TEXT NOT NULL,
    op TEXT NOT NULL CHECK (op IN ('I','U','D')),
    row_id INTEGER NOT NULL,
    vals TEXT
);
CREATE TABLE IF NOT EXISTS nx_journal_turns (turn INTEGER PRIMARY KEY, ts INTEGER NOT NULL, first_seq INTEGER NOT NULL);
"#;

fn ident_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Journaled tables: ordinary nx_* tables, without the journal itself and FTS shadow tables.
fn journal_tables(conn: &Connection) -> Result<Vec<(String, String, Vec<String>)>, StoreError> {
    let mut st = conn.prepare(
        "SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name LIKE 'nx\\_%' ESCAPE '\\'
         AND name NOT LIKE 'nx\\_journal%' ESCAPE '\\' AND name NOT LIKE 'nx\\_docs\\_fts%' ESCAPE '\\'
         AND sql NOT LIKE 'CREATE VIRTUAL%' ORDER BY name",
    )?;
    let tabs: Vec<(String, String)> = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    let mut out = Vec::new();
    for (t, sql) in tabs {
        if !ident_ok(&t) {
            continue;
        }
        let mut c = conn.prepare("SELECT name FROM pragma_table_info(?1) ORDER BY cid")?;
        let cols: Vec<String> = c.query_map([&t], |r| r.get(0))?.collect::<Result<_, _>>()?;
        if cols.iter().all(|c| ident_ok(c)) {
            out.push((t, sql, cols));
        }
    }
    Ok(out)
}

fn typed(col: &str, side: &str) -> String {
    format!(
        "json_array(typeof({side}.\"{col}\"), CASE typeof({side}.\"{col}\") WHEN 'blob' THEN hex({side}.\"{col}\") \
         WHEN 'real' THEN printf('%!.17g', {side}.\"{col}\") ELSE {side}.\"{col}\" END)"
    )
}

fn decode(v: &serde_json::Value) -> Result<SqlValue, StoreError> {
    let bad = || StoreError::Validation("corrupt journal value".into());
    let a = v.as_array().filter(|a| a.len() == 2).ok_or_else(bad)?;
    Ok(match a[0].as_str().ok_or_else(bad)? {
        "null" => SqlValue::Null,
        "integer" => SqlValue::Integer(a[1].as_i64().ok_or_else(bad)?),
        "real" => SqlValue::Real(a[1].as_str().ok_or_else(bad)?.parse().map_err(|_| bad())?),
        "text" => SqlValue::Text(a[1].as_str().ok_or_else(bad)?.to_string()),
        "blob" => SqlValue::Blob(hex::decode(a[1].as_str().ok_or_else(bad)?).map_err(|_| bad())?),
        _ => return Err(bad()),
    })
}

/// SHA-256 over every row (rowid order) of the journaled tables of `conn`.
pub fn state_digest(conn: &Connection) -> Result<String, StoreError> {
    let mut h = Sha256::new();
    for (t, _, cols) in journal_tables(conn)? {
        h.update(t.as_bytes());
        h.update([0]);
        // SECURITY: t and cols passed ident_ok (CWE-89).
        let mut st = conn.prepare(&format!("SELECT rowid, * FROM \"{t}\" ORDER BY rowid"))?;
        let mut rows = st.query([])?;
        while let Some(r) = rows.next()? {
            for i in 0..=cols.len() {
                match r.get_ref(i)? {
                    rusqlite::types::ValueRef::Null => h.update(b"N"),
                    rusqlite::types::ValueRef::Integer(x) => {
                        h.update(b"I");
                        h.update(x.to_le_bytes());
                    }
                    rusqlite::types::ValueRef::Real(x) => {
                        h.update(b"R");
                        h.update(x.to_bits().to_le_bytes());
                    }
                    rusqlite::types::ValueRef::Text(x) => {
                        h.update(b"T");
                        h.update((x.len() as u64).to_le_bytes());
                        h.update(x);
                    }
                    rusqlite::types::ValueRef::Blob(x) => {
                        h.update(b"B");
                        h.update((x.len() as u64).to_le_bytes());
                        h.update(x);
                    }
                }
            }
        }
    }
    Ok(hex::encode(h.finalize()))
}

impl SqliteNx {
    /// Installs the journal tables and triggers (idempotent). Call once after opening.
    pub fn journal_enable(&self) -> Result<usize, StoreError> {
        let conn = self.lock();
        conn.execute_batch(JOURNAL)?;
        let tabs = journal_tables(&conn)?;
        let mut ddl = String::new();
        for (t, _, cols) in &tabs {
            // SECURITY: column names passed ident_ok in journal_tables (CWE-89).
            let newv = format!(
                "json_array({})",
                cols.iter()
                    .map(|c| typed(c, "NEW"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            let clock = "(SELECT turn FROM nx_journal_clock WHERE id = 1), (SELECT ts FROM nx_journal_clock WHERE id = 1)";
            // SECURITY: table and column names passed ident_ok; no caller text (CWE-89).
            ddl.push_str(&format!(
                "CREATE TRIGGER IF NOT EXISTS \"nx_jr_{t}_i\" AFTER INSERT ON \"{t}\" BEGIN
                   INSERT INTO nx_journal(turn, ts, tbl, op, row_id, vals) VALUES ({clock}, '{t}', 'I', NEW.rowid, {newv}); END;
                 CREATE TRIGGER IF NOT EXISTS \"nx_jr_{t}_u\" AFTER UPDATE ON \"{t}\" BEGIN
                   INSERT INTO nx_journal(turn, ts, tbl, op, row_id, vals) VALUES ({clock}, '{t}', 'D', OLD.rowid, NULL);
                   INSERT INTO nx_journal(turn, ts, tbl, op, row_id, vals) VALUES ({clock}, '{t}', 'I', NEW.rowid, {newv}); END;
                 CREATE TRIGGER IF NOT EXISTS \"nx_jr_{t}_d\" AFTER DELETE ON \"{t}\" BEGIN
                   INSERT INTO nx_journal(turn, ts, tbl, op, row_id, vals) VALUES ({clock}, '{t}', 'D', OLD.rowid, NULL); END;"
            ));
        }
        conn.execute_batch(&ddl)?;
        Ok(tabs.len())
    }

    /// Starts turn `turn` at wall-clock `ts_ms`; later mutations carry this stamp.
    pub fn begin_turn(&self, turn: i64, ts_ms: i64) -> Result<(), StoreError> {
        let conn = self.lock();
        let first: i64 = conn.query_row(
            "SELECT COALESCE(MAX(seq), 0) + 1 FROM nx_journal",
            [],
            |r| r.get(0),
        )?;
        conn.execute(
            "UPDATE nx_journal_clock SET turn = ?1, ts = ?2 WHERE id = 1",
            params![turn, ts_ms],
        )?;
        conn.execute(
            "INSERT OR REPLACE INTO nx_journal_turns(turn, ts, first_seq) VALUES (?1, ?2, ?3)",
            params![turn, ts_ms, first],
        )?;
        Ok(())
    }

    /// Digest of the live state.
    pub fn live_digest(&self) -> Result<String, StoreError> {
        state_digest(&self.lock())
    }

    /// Last turn that started at or before `ts_ms` (timeline slider).
    pub fn turn_at(&self, ts_ms: i64) -> Result<Option<i64>, StoreError> {
        let conn = self.lock();
        Ok(conn.query_row(
            "SELECT MAX(turn) FROM nx_journal_turns WHERE ts <= ?1",
            params![ts_ms],
            |r| r.get(0),
        )?)
    }

    /// Rebuilds the state at the END of `turn` in a fresh in-memory database.
    pub fn replay_to(&self, turn: i64) -> Result<Connection, StoreError> {
        let conn = self.lock();
        let tabs = journal_tables(&conn)?;
        let out = Connection::open_in_memory()?;
        for (_, sql, _) in &tabs {
            out.execute_batch(sql)?; // DDL text from sqlite_master of our own schema
        }
        let mut st = conn.prepare(
            "SELECT tbl, op, row_id, vals FROM nx_journal WHERE turn <= ?1 ORDER BY seq",
        )?;
        let mut rows = st.query(params![turn])?;
        let cols: std::collections::BTreeMap<&str, &Vec<String>> =
            tabs.iter().map(|(t, _, c)| (t.as_str(), c)).collect();
        while let Some(r) = rows.next()? {
            let t: String = r.get(0)?;
            let op: String = r.get(1)?;
            let rowid: i64 = r.get(2)?;
            let Some(cs) = cols.get(t.as_str()) else {
                continue;
            };
            if op == "D" {
                // SECURITY: t is a journaled table name (ident_ok) (CWE-89).
                out.execute(
                    &format!("DELETE FROM \"{t}\" WHERE rowid = ?1"),
                    params![rowid],
                )?;
            } else {
                let vals: String = r.get(3)?;
                let arr: Vec<serde_json::Value> = serde_json::from_str(&vals)?;
                if arr.len() != cs.len() {
                    return Err(StoreError::Validation(
                        "journal row does not match the table".into(),
                    ));
                }
                let mut bound = vec![SqlValue::Integer(rowid)];
                for v in &arr {
                    bound.push(decode(v)?);
                }
                let names = cs
                    .iter()
                    .map(|c| format!("\"{c}\""))
                    .collect::<Vec<_>>()
                    .join(", ");
                let qs = (2..=cs.len() + 1)
                    .map(|i| format!("?{i}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                // SECURITY: identifiers from table_info (ident_ok); values bound (CWE-89).
                out.execute(
                    &format!("INSERT INTO \"{t}\"(rowid, {names}) VALUES (?1, {qs})"),
                    params_from_iter(bound.iter()),
                )?;
            }
        }
        Ok(out)
    }
}
