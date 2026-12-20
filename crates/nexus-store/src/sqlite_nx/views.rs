// =============================================================================
// Security references in this file: CWE-639, NIST AC-3, CWE-89, CWE-400 (cited in the comments below).
//
// File: crates/nexus-store/src/sqlite_nx/views.rs
// Purpose: Semantic materialized views & learned index triggers (fourth mode CAP-254).
//          Materialized views: the verified output of an expensive evidence program (search +
//          summarise over project files) is cached under the key
//          (query_canonical_hash, source_merkle_root, acl_scope):
//            - query_canonical_hash = SHA-256 of the query with whitespace collapsed and case
//              folded, so trivially different spellings share a view;
//            - source_merkle_root   = Merkle root over the (path, sha256) of ONLY the source
//              files the program read (its declared dependencies, as the twin knows them);
//            - acl_scope            = caller's access scope; a view is never served across scopes.
//          A trigger on nx_twin_files drops every view depending on a file the moment that file's
//          row is replaced (the twin replaces a row only when the file's hash changed), and every
//          read re-checks the dependency root, so a view is invalidated exactly when one of ITS
//          source hashes changes — edits to unrelated files keep it.
//          Learned index triggers: callers report which (table, column) they filter on; once a
//          pair has been seen `LEARNED_INDEX_THRESHOLD` times an index (tenant, column) is created
//          automatically, so repeated access paths become index searches.
// Inputs:  tenant, query text, acl scope, dependency paths, compute closure; filter reports.
// Outputs: cached JSON values with hit/miss info; created index names.
// Security controls:
//   - CWE-639 / NIST AC-3: acl_scope is part of the key; tenant scoping everywhere.
//   - CWE-89: index DDL only for allow-listed tables and columns found in PRAGMA table_info
//     (re-checked against [A-Za-z0-9_]); everything else bound parameters.
//   - CWE-400: caps on dependency count (1,024) and cached value size (1 MiB).
// Dependencies: rusqlite, sha2, serde_json; twin::merkle_root.
// =============================================================================

use super::twin::merkle_root;
use super::{validate_tenant, SqliteNx, MAX_BODY_BYTES};
use crate::StoreError;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS nx_matviews (
    tenant TEXT NOT NULL,
    view_key TEXT NOT NULL,
    query_hash TEXT NOT NULL,
    acl_scope TEXT NOT NULL,
    source_root TEXT NOT NULL,
    result TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    hits INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant, view_key)
);
CREATE TABLE IF NOT EXISTS nx_matview_deps (
    tenant TEXT NOT NULL,
    view_key TEXT NOT NULL,
    path TEXT NOT NULL,
    PRIMARY KEY (tenant, view_key, path)
);
CREATE INDEX IF NOT EXISTS nx_matview_deps_path ON nx_matview_deps(tenant, path);
CREATE TRIGGER IF NOT EXISTS nx_matview_invalidate AFTER DELETE ON nx_twin_files BEGIN
    DELETE FROM nx_matviews WHERE tenant = old.tenant AND view_key IN
        (SELECT view_key FROM nx_matview_deps WHERE tenant = old.tenant AND path = old.path);
END;
CREATE TABLE IF NOT EXISTS nx_filter_stats (
    tenant TEXT NOT NULL,
    table_name TEXT NOT NULL,
    column_name TEXT NOT NULL,
    seen INTEGER NOT NULL,
    index_name TEXT,
    PRIMARY KEY (tenant, table_name, column_name)
);
"#;

/// Filter reports before an index is learned.
pub const LEARNED_INDEX_THRESHOLD: i64 = 8;
/// Tables a learned index may be put on.
pub const LEARNABLE_TABLES: &[&str] = &[
    "nx_claims",
    "nx_docs",
    "nx_twin_symbols",
    "nx_twin_calls",
    "nx_vectors",
    "nx_entities",
    "nx_entity_aliases",
];
const MAX_DEPS: usize = 1_024;

/// Whether a view was served from cache.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ViewResult {
    pub value: Value,
    pub hit: bool,
    pub view_key: String,
    pub source_root: String,
}

/// Canonical hash of a query: whitespace collapsed, case folded, SHA-256 hex.
pub fn query_canonical_hash(query: &str) -> String {
    let canon = query
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    hex::encode(Sha256::digest(canon.as_bytes()))
}

fn ident_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

impl SqliteNx {
    /// Merkle root over the twin's current (path, sha256) for `deps`; a missing file contributes
    /// the hash "missing", so a deleted dependency changes the root too.
    fn deps_root(
        &self,
        conn: &rusqlite::Connection,
        tenant: &str,
        deps: &[String],
    ) -> Result<String, StoreError> {
        let mut m = BTreeMap::new();
        let mut st = conn
            .prepare_cached("SELECT sha256 FROM nx_twin_files WHERE tenant = ?1 AND path = ?2")?;
        for p in deps {
            let h: Option<String> = st.query_row(params![tenant, p], |r| r.get(0)).optional()?;
            m.insert(p.clone(), h.unwrap_or_else(|| "missing".into()));
        }
        Ok(merkle_root(&m))
    }

    /// Returns the cached value for (query, deps' current Merkle root, acl_scope), or runs
    /// `compute`, stores its result and returns it.
    ///
    /// # Errors
    /// `Validation` for bad input or an oversized result; whatever `compute` returns.
    pub fn matview_get_or_compute<F>(
        &self,
        tenant: &str,
        query: &str,
        acl_scope: &str,
        deps: &[String],
        now: i64,
        compute: F,
    ) -> Result<ViewResult, StoreError>
    where
        F: FnOnce() -> Result<Value, StoreError>,
    {
        validate_tenant(tenant)?;
        super::validate_text("query", query, 64 * 1024)?;
        super::validate_text("acl_scope", acl_scope, 256)?;
        if deps.is_empty() || deps.len() > MAX_DEPS {
            return Err(StoreError::Validation(format!(
                "deps must list 1..={MAX_DEPS} source paths"
            )));
        }
        let mut deps: Vec<String> = deps.to_vec();
        deps.sort();
        deps.dedup();
        let qh = query_canonical_hash(query);
        let root = {
            let conn = self.lock();
            self.deps_root(&conn, tenant, &deps)?
        };
        let key = hex::encode(Sha256::digest(
            format!("{qh}\0{root}\0{acl_scope}").as_bytes(),
        ));
        {
            let conn = self.lock();
            let cached: Option<String> = conn
                .query_row(
                    "SELECT result FROM nx_matviews WHERE tenant = ?1 AND view_key = ?2",
                    params![tenant, key],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(res) = cached {
                conn.execute(
                    "UPDATE nx_matviews SET hits = hits + 1 WHERE tenant = ?1 AND view_key = ?2",
                    params![tenant, key],
                )?;
                return Ok(ViewResult {
                    value: serde_json::from_str(&res)?,
                    hit: true,
                    view_key: key,
                    source_root: root,
                });
            }
        }
        // Run the program without holding the connection lock (it may query this engine).
        let value = compute()?;
        let text = serde_json::to_string(&value)?;
        if text.len() > MAX_BODY_BYTES {
            return Err(StoreError::Validation("view result over 1 MiB".into()));
        }
        let mut conn = self.lock();
        let tx = crate::conncell::begin_write(&mut conn, rusqlite::TransactionBehavior::Immediate)?;
        // Re-check the root inside the write transaction: if a dependency changed while the
        // program ran, the result is returned but not cached (it may mix old and new sources).
        if self.deps_root(&tx, tenant, &deps)? == root {
            // Drop older views of the same (query, acl) - their roots are stale now.
            tx.execute(
                "DELETE FROM nx_matviews WHERE tenant = ?1 AND query_hash = ?2 AND acl_scope = ?3",
                params![tenant, qh, acl_scope],
            )?;
            tx.execute(
                "INSERT INTO nx_matviews(tenant, view_key, query_hash, acl_scope, source_root, result, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![tenant, key, qh, acl_scope, root, text, now],
            )?;
            let mut st = tx.prepare(
                "INSERT OR IGNORE INTO nx_matview_deps(tenant, view_key, path) VALUES (?1, ?2, ?3)",
            )?;
            for p in &deps {
                st.execute(params![tenant, key, p])?;
            }
        }
        tx.commit()?;
        Ok(ViewResult {
            value,
            hit: false,
            view_key: key,
            source_root: root,
        })
    }

    /// Number of live materialized views of a tenant.
    pub fn matview_count(&self, tenant: &str) -> Result<i64, StoreError> {
        let conn = self.lock();
        Ok(conn.query_row(
            "SELECT COUNT(*) FROM nx_matviews WHERE tenant = ?1",
            params![tenant],
            |r| r.get(0),
        )?)
    }

    /// Reports one filter on `table.column`. Returns `Some(index_name)` when this report made
    /// the engine learn (create) an index.
    ///
    /// # Security
    /// Table must be in `LEARNABLE_TABLES`, column must exist in it (CWE-89).
    pub fn observe_filter(
        &self,
        tenant: &str,
        table: &str,
        column: &str,
    ) -> Result<Option<String>, StoreError> {
        validate_tenant(tenant)?;
        if !LEARNABLE_TABLES.contains(&table) || !ident_ok(column) {
            return Err(StoreError::Validation(
                "table not learnable or bad column".into(),
            ));
        }
        let conn = self.lock();
        let exists: bool = conn
            .query_row(
                "SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2",
                params![table, column],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !exists || column == "tenant" {
            return Err(StoreError::Validation("unknown column".into()));
        }
        conn.execute(
            "INSERT INTO nx_filter_stats(tenant, table_name, column_name, seen) VALUES (?1, ?2, ?3, 1)
             ON CONFLICT(tenant, table_name, column_name) DO UPDATE SET seen = seen + 1",
            params![tenant, table, column],
        )?;
        let (seen, idx): (i64, Option<String>) = conn.query_row(
            "SELECT seen, index_name FROM nx_filter_stats WHERE tenant = ?1 AND table_name = ?2 AND column_name = ?3",
            params![tenant, table, column],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if idx.is_some() || seen < LEARNED_INDEX_THRESHOLD {
            return Ok(None);
        }
        let name = format!("nx_learned_{table}_{column}");
        // SECURITY: table from the allow-list, column checked in table_info + ident_ok (CWE-89).
        conn.execute_batch(&format!(
            "CREATE INDEX IF NOT EXISTS {name} ON {table}(tenant, {column});"
        ))?;
        conn.execute(
            "UPDATE nx_filter_stats SET index_name = ?4 WHERE tenant = ?1 AND table_name = ?2 AND column_name = ?3",
            params![tenant, table, column, name],
        )?;
        Ok(Some(name))
    }

    /// `EXPLAIN QUERY PLAN` details of one read-only statement (diagnostics; nothing runs).
    pub fn query_plan(&self, sql: &str) -> Result<Vec<String>, StoreError> {
        super::validate_text("sql", sql, 16 * 1024)?;
        if !sql.trim_start().to_ascii_uppercase().starts_with("SELECT") {
            return Err(StoreError::Validation("only SELECT statements".into()));
        }
        let conn = self.lock();
        let st = conn.prepare(sql)?;
        if !st.readonly() {
            return Err(StoreError::Validation("only read-only statements".into()));
        }
        drop(st);
        // SECURITY: `sql` passed the SELECT + readonly() checks above; EXPLAIN never executes it (CWE-89).
        let mut st = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
        let n = st.parameter_count();
        let nulls: Vec<rusqlite::types::Value> = vec![rusqlite::types::Value::Null; n];
        let v = st
            .query_map(rusqlite::params_from_iter(nulls.iter()), |r| {
                r.get::<_, String>(3)
            })?
            .collect::<Result<_, _>>()?;
        Ok(v)
    }
}
