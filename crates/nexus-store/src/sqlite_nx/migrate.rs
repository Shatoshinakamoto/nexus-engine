// =============================================================================
// File: crates/nexus-store/src/sqlite_nx/migrate.rs
// Purpose: Automated schema drift & migration compatibility checker across releases (fourth
//          mode CAP-271). A release ships an ordered list of versioned, forward-only migrations.
//          `migrate` brings any older database up to date:
//            - reads `PRAGMA user_version`; a database NEWER than the binary is refused
//              (no silent downgrade);
//            - before the first pending step writes an atomic backup snapshot with
//              `VACUUM INTO` (a consistent copy even while WAL readers exist);
//            - applies each pending step in its own IMMEDIATE transaction together with the
//              `user_version` bump and a row in `nx_migrations` (version, name, SHA-256 of the
//              SQL), so a crash leaves the database at a whole step;
//            - is idempotent: a second run applies nothing;
//            - refuses when an already-applied step's SQL checksum differs from the shipped
//              one (the release edited history).
//          `schema_drift` compares the live schema with the schema the migrations produce on an
//          empty database and lists every object that differs (missing, extra, changed).
// Inputs:  operator-supplied migration list (code constants), database connection, backup dir.
// Outputs: `MigrateReport`, drift lists.
// Security controls:
//   - NIST CM-3 / CM-6 (configuration change control): checksummed, ordered, recorded steps.
//   - NIST CP-9 (backup): snapshot before change; backup path bound as a parameter (CWE-89);
//     backup file name is built from the version number only (CWE-22).
//   - Fail closed: any error rolls back the step; downgrade and history edits are refused.
// Dependencies: rusqlite, sha2.
// =============================================================================

use crate::StoreError;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// One forward-only migration step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Migration {
    pub version: u32,
    pub name: &'static str,
    pub sql: &'static str,
}

/// What `migrate` did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrateReport {
    pub from_version: u32,
    pub to_version: u32,
    pub applied: Vec<u32>,
    pub backup: Option<PathBuf>,
}

/// One schema difference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Drift {
    pub object: String,
    /// `missing`, `extra` or `changed`.
    pub kind: String,
}

fn sha(sql: &str) -> String {
    hex::encode(Sha256::digest(sql.as_bytes()))
}

fn check_list(m: &[Migration]) -> Result<(), StoreError> {
    for w in m.windows(2) {
        if w[1].version <= w[0].version {
            return Err(StoreError::Validation(
                "migrations must have strictly increasing versions".into(),
            ));
        }
    }
    if m.first().is_some_and(|x| x.version == 0) {
        return Err(StoreError::Validation(
            "migration versions start at 1".into(),
        ));
    }
    Ok(())
}

const LEDGER: &str = "CREATE TABLE IF NOT EXISTS nx_migrations (
    version INTEGER PRIMARY KEY, name TEXT NOT NULL, sha256 TEXT NOT NULL, applied_at INTEGER NOT NULL)";

/// Brings `conn` up to the newest migration. `backup_dir` receives `pre-v<from>-to-v<to>.db`
/// when anything is pending (file databases only; in-memory databases get no backup).
pub fn migrate(
    conn: &mut Connection,
    migrations: &[Migration],
    backup_dir: Option<&Path>,
    now: i64,
) -> Result<MigrateReport, StoreError> {
    check_list(migrations)?;
    let latest = migrations.last().map(|m| m.version).unwrap_or(0);
    let from: u32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if from > latest {
        return Err(StoreError::Validation(format!(
            "database schema v{from} is newer than this release (v{latest}); refusing to downgrade"
        )));
    }
    conn.execute_batch(LEDGER)?;
    // History check: every applied step must match the shipped SQL byte for byte.
    {
        let mut st = conn.prepare("SELECT version, sha256 FROM nx_migrations")?;
        let applied: BTreeMap<u32, String> = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()?;
        for m in migrations.iter().filter(|m| m.version <= from) {
            if let Some(h) = applied.get(&m.version) {
                if *h != sha(m.sql) {
                    return Err(StoreError::Validation(format!(
                        "migration v{} was changed after it was applied",
                        m.version
                    )));
                }
            }
        }
    }
    let pending: Vec<&Migration> = migrations.iter().filter(|m| m.version > from).collect();
    let mut rep = MigrateReport {
        from_version: from,
        to_version: from,
        ..Default::default()
    };
    if pending.is_empty() {
        return Ok(rep);
    }
    let file: String = conn.query_row(
        "SELECT file FROM pragma_database_list WHERE name = 'main'",
        [],
        |r| r.get(0),
    )?;
    if let (Some(dir), false) = (backup_dir, file.is_empty()) {
        // SECURITY: the name is made of two integers only; the path is a bound parameter.
        let p = dir.join(format!("pre-v{from}-to-v{latest}.db"));
        if p.exists() {
            return Err(StoreError::Validation(
                "backup file already exists; refusing to overwrite".into(),
            ));
        }
        conn.execute("VACUUM INTO ?1", params![p.to_string_lossy()])?;
        rep.backup = Some(p);
    }
    for m in pending {
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute_batch(m.sql)?;
        tx.execute(
            "INSERT INTO nx_migrations(version, name, sha256, applied_at) VALUES (?1, ?2, ?3, ?4)",
            params![m.version, m.name, sha(m.sql), now],
        )?;
        // SECURITY: user_version is a u32 from code (PRAGMA cannot bind) (CWE-89).
        tx.execute_batch(&format!("PRAGMA user_version = {};", m.version))?;
        tx.commit()?;
        rep.applied.push(m.version);
        rep.to_version = m.version;
    }
    Ok(rep)
}

/// Normalised schema map name -> (type, whitespace-collapsed SQL), excluding SQLite internals
/// and the migration ledger.
pub fn schema_map(conn: &Connection) -> Result<BTreeMap<String, String>, StoreError> {
    let mut st = conn.prepare(
        "SELECT type, name, COALESCE(sql, '') FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' AND name <> 'nx_migrations'",
    )?;
    let rows = st.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
        ))
    })?;
    let mut m = BTreeMap::new();
    for r in rows {
        let (t, n, s) = r?;
        m.insert(
            format!("{t}:{n}"),
            s.split_whitespace().collect::<Vec<_>>().join(" "),
        );
    }
    Ok(m)
}

/// Differences between the live schema and the schema `migrations` produce from empty.
pub fn schema_drift(conn: &Connection, migrations: &[Migration]) -> Result<Vec<Drift>, StoreError> {
    let mut fresh = Connection::open_in_memory()?;
    migrate(&mut fresh, migrations, None, 0)?;
    let want = schema_map(&fresh)?;
    let have = schema_map(conn)?;
    let mut out = Vec::new();
    for (k, v) in &want {
        match have.get(k) {
            None => out.push(Drift {
                object: k.clone(),
                kind: "missing".into(),
            }),
            Some(h) if h != v => out.push(Drift {
                object: k.clone(),
                kind: "changed".into(),
            }),
            _ => {}
        }
    }
    for k in have.keys() {
        if !want.contains_key(k) {
            out.push(Drift {
                object: k.clone(),
                kind: "extra".into(),
            });
        }
    }
    Ok(out)
}

/// Applied migration versions recorded in the ledger.
pub fn applied_versions(conn: &Connection) -> Result<Vec<u32>, StoreError> {
    let exists = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE name = 'nx_migrations'",
            [],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    if !exists {
        return Ok(Vec::new());
    }
    let mut st = conn.prepare("SELECT version FROM nx_migrations ORDER BY version")?;
    let v = st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
    Ok(v)
}
