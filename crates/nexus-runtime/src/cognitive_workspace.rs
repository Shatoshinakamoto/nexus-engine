// =============================================================================
// File: crates/nexus-runtime/src/cognitive_workspace.rs
// @security NIST SP 800-53 SI-7 / SI-10 / SC-4 / SC-5, OWASP ASVS L2 V5.1, CWE-89 / CWE-345 /
//           CWE-400 / CWE-20
// Purpose: fourth mode Domain XI / XIV "Cognitive Git" with a real database side and a KV-cache
//          anchor (`CAP-401`..`CAP-404`, `CAP-527`..`CAP-529`). A [`CognitiveWorkspace`] pairs the
//          neural-state commit graph ([`crate::fourth_mode::CognitiveGitRepo`]) with:
//            - a working SQLite database (in memory) whose full image is snapshotted at every
//              fork, restored exactly at checkout/revert, diffed row by row, and merged three-way
//              against the branches' common ancestor;
//            - a KV-cache prefix anchor: the context token ids at the commit and their content id
//              (`nxkv_` + SHA-256). Re-sending those tokens hits the runtime's prefix cache, so a
//              checkout resumes on the cached KV pages instead of re-running prefill.
//          Opt-in: nothing else in the runtime creates a workspace unless asked.
// Inputs:  branch names, SSM deltas and bindings (validated by CognitiveGitRepo), SQL statements
//          from the trusted owner (management routes only), context token ids.
// Outputs: commit ids, restored database images, row-level diffs and merge reports.
// Trust boundaries: SQL comes from the management token holder, but it is still run only as
//          single statements with bound parameters, `ATTACH`/`load_extension` are refused, and
//          snapshots are bounded (CWE-89, CWE-400).
// Security controls:
//   - Content-addressed snapshots (SHA-256) included in the commit id: a commit names exactly
//     one database image, and a restored image is re-hashed before use (NIST SI-7, CWE-345).
//   - Size caps: 16 MiB per database image (the encyclopedia's "< 16 MB" commit budget),
//     256 MiB for all images, 1,048,576 context tokens (CWE-400).
//   - Merge refuses differing schemas and reports every conflicting row instead of choosing
//     silently.
// Dependencies: rusqlite 0.43 (already pinned in the workspace; adds its `serialize` feature for
//          sqlite3_serialize / sqlite3_deserialize), sha2, hex.
// =============================================================================

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::types::Value;
use rusqlite::{Connection, MAIN_DB};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Result, RuntimeError};
use crate::fourth_mode::{CognitiveGitRepo, CognitiveStateCommit, CognitiveStateDiff};

/// Largest database image kept per commit (16 MiB).
pub const MAX_DB_IMAGE_BYTES: usize = 16 << 20;
/// Largest total size of all kept database images (256 MiB).
pub const MAX_DB_IMAGES_TOTAL_BYTES: usize = 256 << 20;
/// Largest context (token ids) recorded as a KV anchor.
pub const MAX_ANCHOR_TOKENS: usize = 1 << 20;
/// Largest SQL statement accepted (64 KiB).
pub const MAX_SQL_BYTES: usize = 64 << 10;
/// Rows a query may return.
pub const MAX_QUERY_ROWS: usize = 10_000;

fn err(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}

fn sql_err(e: rusqlite::Error) -> RuntimeError {
    // SECURITY: SQLite messages name tables/columns only, never row data; still kept short.
    let mut m = e.to_string();
    m.truncate(200);
    RuntimeError::InvalidInput(format!("database: {m}"))
}

/// A KV-cache prefix anchor: the context tokens at a commit and their content id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvAnchor {
    /// `nxkv_` + first 24 hex chars of SHA-256 over the little-endian token ids.
    pub anchor_id: String,
    /// The context token ids (re-send these to hit the prefix cache).
    pub tokens: Vec<u32>,
}

impl KvAnchor {
    /// Builds the anchor for `tokens` (deterministic content id).
    pub fn of(tokens: &[u32]) -> Self {
        let mut h = Sha256::new();
        h.update(b"NXKV_ANCHOR_V1:");
        h.update((tokens.len() as u64).to_le_bytes());
        for t in tokens {
            h.update(t.to_le_bytes());
        }
        Self {
            anchor_id: format!("nxkv_{}", &hex::encode(h.finalize())[..24]),
            tokens: tokens.to_vec(),
        }
    }
}

/// Row-level change of one table between two commits.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TableDiff {
    /// rowids present only in B.
    pub added: Vec<i64>,
    /// rowids present only in A.
    pub removed: Vec<i64>,
    /// rowids present in both with different values.
    pub changed: Vec<i64>,
}

/// Neural diff plus database and KV-anchor differences (`CAP-404`, `CAP-529`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkspaceDiff {
    pub neural: CognitiveStateDiff,
    /// Tables whose rows differ (table name -> row changes).
    pub tables: BTreeMap<String, TableDiff>,
    /// True when the two commits have different database schemas.
    pub schema_differs: bool,
    /// Number of leading context tokens the two KV anchors share (re-usable KV prefix).
    pub shared_kv_prefix_tokens: usize,
}

/// Result of a workspace merge.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkspaceMerge {
    pub merged_commit_id: String,
    /// Entity binding keys bound differently in the two branches (A's value kept).
    pub conflicting_keys: Vec<String>,
    /// `table#rowid` changed differently by both branches since their common ancestor (A's kept).
    pub conflicting_rows: Vec<String>,
    /// The common ancestor the database merge was computed against.
    pub base_commit_id: String,
}

/// Cognitive Git with a branchable SQLite database and KV anchors.
pub struct CognitiveWorkspace {
    pub git: CognitiveGitRepo,
    db: Connection,
    images: BTreeMap<String, Vec<u8>>,
    images_bytes: usize,
    anchors: BTreeMap<String, KvAnchor>,
    context: Vec<u32>,
}

fn sha_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

/// Opens an in-memory connection holding a copy of `image`.
fn open_image(image: &[u8]) -> Result<Connection> {
    let mut c = Connection::open_in_memory().map_err(sql_err)?;
    c.deserialize_read_exact(MAIN_DB, image, image.len(), false)
        .map_err(sql_err)?;
    Ok(c)
}

/// User tables of a database (sqlite_* internals excluded), sorted.
fn tables(c: &Connection) -> Result<Vec<String>> {
    let mut st = c
        .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
        .map_err(sql_err)?;
    let names = st
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(sql_err)?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(sql_err)?;
    Ok(names)
}

/// Normalised schema text (table and index SQL), for "same schema" checks.
fn schema(c: &Connection) -> Result<Vec<String>> {
    let mut st = c
        .prepare("SELECT type || ':' || name || ':' || coalesce(sql, '') FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name")
        .map_err(sql_err)?;
    let v = st
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(sql_err)?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(sql_err)?;
    Ok(v)
}

/// Quotes an identifier for SQL (`"` doubled), used only for table names read from
/// `sqlite_schema` itself (CWE-89).
fn ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// All rows of `table` keyed by rowid, each row as its column values.
fn rows(c: &Connection, table: &str) -> Result<BTreeMap<i64, Vec<Value>>> {
    let mut st = c
        // SECURITY: table name escaped by ident() (double-quoted, quotes doubled); no values (CWE-89).
        .prepare(&format!("SELECT rowid, * FROM {}", ident(table)))
        .map_err(sql_err)?;
    let n = st.column_count();
    let mut out = BTreeMap::new();
    let mut q = st.query([]).map_err(sql_err)?;
    while let Some(r) = q.next().map_err(sql_err)? {
        let id: i64 = r.get(0).map_err(sql_err)?;
        let mut vals = Vec::with_capacity(n - 1);
        for i in 1..n {
            vals.push(r.get::<_, Value>(i).map_err(sql_err)?);
        }
        out.insert(id, vals);
    }
    Ok(out)
}

/// SECURITY: statements that could reach outside the in-memory database are refused (CWE-73).
fn check_sql(sql: &str) -> Result<()> {
    if sql.is_empty() || sql.len() > MAX_SQL_BYTES {
        return Err(err("SQL must be 1..=65536 bytes"));
    }
    let lower = sql.to_ascii_lowercase();
    for bad in [
        "attach",
        "detach",
        "load_extension",
        "vacuum into",
        "pragma",
    ] {
        if lower.contains(bad) {
            return Err(err(format!("SQL containing `{bad}` is not allowed here")));
        }
    }
    Ok(())
}

impl CognitiveWorkspace {
    /// A new workspace: genesis commit, empty in-memory database, empty context.
    pub fn new() -> Result<Self> {
        let db = Connection::open_in_memory().map_err(sql_err)?;
        let mut ws = Self {
            git: CognitiveGitRepo::new(),
            db,
            images: BTreeMap::new(),
            images_bytes: 0,
            anchors: BTreeMap::new(),
            context: Vec::new(),
        };
        // The genesis commit names the empty database and empty context.
        let digest = ws.snapshot_db()?;
        let anchor = ws.record_anchor();
        let genesis = ws.git.head_commit_id.clone();
        if let Some(c) = ws.git.commits.get_mut(&genesis) {
            c.db_snapshot_sha256 = Some(digest);
            c.kv_anchor_id = Some(anchor);
        }
        Ok(ws)
    }

    /// A workspace that adopts an existing commit graph (for example the runtime's persisted
    /// one). The current HEAD gets the empty database and the empty context as its anchors when
    /// it has none; older commits without anchors restore no database on checkout.
    pub fn with_git(git: CognitiveGitRepo) -> Result<Self> {
        let mut ws = Self::new()?;
        let genesis_anchor = ws.git.commits[&ws.git.head_commit_id].clone();
        ws.git = git;
        let head = ws.git.head_commit_id.clone();
        if let Some(c) = ws.git.commits.get_mut(&head) {
            if c.db_snapshot_sha256.is_none() {
                c.db_snapshot_sha256 = genesis_anchor.db_snapshot_sha256;
                c.kv_anchor_id = genesis_anchor.kv_anchor_id;
            }
        }
        Ok(ws)
    }

    /// Runs one SQL statement with bound parameters on the working database; returns rows changed.
    pub fn execute(&mut self, sql: &str, params: &[Value]) -> Result<usize> {
        check_sql(sql)?;
        self.db
            .execute(sql, rusqlite::params_from_iter(params.iter()))
            .map_err(sql_err)
    }

    /// Runs one read query with bound parameters; returns at most [`MAX_QUERY_ROWS`] rows.
    pub fn query(&self, sql: &str, params: &[Value]) -> Result<Vec<Vec<Value>>> {
        check_sql(sql)?;
        let mut st = self.db.prepare(sql).map_err(sql_err)?;
        if !st.readonly() {
            return Err(err("query must be read-only; use execute"));
        }
        let n = st.column_count();
        let mut q = st
            .query(rusqlite::params_from_iter(params.iter()))
            .map_err(sql_err)?;
        let mut out = Vec::new();
        while let Some(r) = q.next().map_err(sql_err)? {
            if out.len() >= MAX_QUERY_ROWS {
                return Err(err("query returned more than 10000 rows"));
            }
            out.push(
                (0..n)
                    .map(|i| r.get::<_, Value>(i))
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(sql_err)?,
            );
        }
        Ok(out)
    }

    /// Sets the current context tokens (the prompt so far) used for the next commit's KV anchor.
    pub fn set_context(&mut self, tokens: &[u32]) -> Result<()> {
        if tokens.len() > MAX_ANCHOR_TOKENS {
            return Err(err("context longer than 1,048,576 tokens"));
        }
        self.context = tokens.to_vec();
        Ok(())
    }

    /// The current context tokens.
    pub fn context(&self) -> &[u32] {
        &self.context
    }

    fn snapshot_db(&mut self) -> Result<String> {
        let data = self.db.serialize(MAIN_DB).map_err(sql_err)?;
        let bytes: &[u8] = &data;
        if bytes.len() > MAX_DB_IMAGE_BYTES {
            return Err(err(
                "working database is larger than 16 MiB; cannot commit it",
            ));
        }
        let digest = sha_hex(bytes);
        if !self.images.contains_key(&digest) {
            if self.images_bytes + bytes.len() > MAX_DB_IMAGES_TOTAL_BYTES {
                return Err(err("database snapshots would exceed 256 MiB"));
            }
            self.images_bytes += bytes.len();
            let owned = bytes.to_vec();
            drop(data);
            self.images.insert(digest.clone(), owned);
        }
        Ok(digest)
    }

    fn record_anchor(&mut self) -> String {
        let a = KvAnchor::of(&self.context);
        let id = a.anchor_id.clone();
        self.anchors.entry(id.clone()).or_insert(a);
        id
    }

    fn image(&self, digest: &str) -> Result<&[u8]> {
        let img = self
            .images
            .get(digest)
            .ok_or_else(|| err("database snapshot of this commit is not available"))?;
        // SECURITY: re-verify the image against its content id before use (CWE-345).
        if sha_hex(img) != digest {
            return Err(err("database snapshot failed its integrity check"));
        }
        Ok(img)
    }

    /// Forks HEAD: saves the working database image and the KV anchor of the current context in
    /// a new commit (`CAP-401`, `CAP-527`).
    pub fn fork(
        &mut self,
        branch: &str,
        ssm_delta: &[f32],
        bindings: BTreeMap<String, String>,
    ) -> Result<String> {
        let digest = self.snapshot_db()?;
        let anchor = self.record_anchor();
        self.git
            .fork_with_anchors(branch, ssm_delta, bindings, Some(digest), Some(anchor))
    }

    /// Restores a commit's exact database image and context, moving HEAD (checkout; with a
    /// lesson, a child commit carrying it, see [`CognitiveGitRepo::revert`]) (`CAP-402`, `CAP-528`).
    pub fn revert(&mut self, target: &str, lesson: Option<String>) -> Result<CognitiveStateCommit> {
        let commit = self
            .git
            .commits
            .get(target)
            .ok_or_else(|| err(format!("Commit {target} not found")))?
            .clone();
        // Load everything first so a failure leaves the workspace unchanged.
        let image = match &commit.db_snapshot_sha256 {
            Some(d) => Some(self.image(d)?.to_vec()),
            None => None,
        };
        let tokens = match &commit.kv_anchor_id {
            Some(a) => Some(
                self.anchors
                    .get(a)
                    .ok_or_else(|| err("KV anchor of this commit is not available"))?
                    .tokens
                    .clone(),
            ),
            None => None,
        };
        let out = self.git.revert(target, lesson)?;
        if let Some(img) = image {
            self.db
                .deserialize_read_exact(MAIN_DB, img.as_slice(), img.len(), false)
                .map_err(sql_err)?;
        }
        if let Some(t) = tokens {
            self.context = t;
        }
        Ok(out)
    }

    /// The KV anchor recorded for a commit.
    pub fn kv_anchor(&self, commit: &str) -> Option<&KvAnchor> {
        let id = self.git.commits.get(commit)?.kv_anchor_id.as_ref()?;
        self.anchors.get(id)
    }

    fn commit_image(&self, id: &str) -> Result<Connection> {
        let c = self
            .git
            .commits
            .get(id)
            .ok_or_else(|| err(format!("Commit {id} not found")))?;
        let d = c
            .db_snapshot_sha256
            .as_deref()
            .ok_or_else(|| err(format!("commit {id} has no database snapshot")))?;
        open_image(self.image(d)?)
    }

    /// Neural diff plus row-level database diff and shared KV prefix (`CAP-404`, `CAP-529`).
    pub fn diff(&self, a: &str, b: &str) -> Result<WorkspaceDiff> {
        let neural = self.git.diff(a, b)?;
        let (ca, cb) = (self.commit_image(a)?, self.commit_image(b)?);
        let schema_differs = schema(&ca)? != schema(&cb)?;
        let mut out = BTreeMap::new();
        let names: BTreeSet<String> = tables(&ca)?.into_iter().chain(tables(&cb)?).collect();
        for t in names {
            let ra = if tables(&ca)?.contains(&t) {
                rows(&ca, &t)?
            } else {
                BTreeMap::new()
            };
            let rb = if tables(&cb)?.contains(&t) {
                rows(&cb, &t)?
            } else {
                BTreeMap::new()
            };
            let mut d = TableDiff::default();
            for (id, v) in &rb {
                match ra.get(id) {
                    None => d.added.push(*id),
                    Some(va) if va != v => d.changed.push(*id),
                    _ => {}
                }
            }
            d.removed = ra
                .keys()
                .filter(|id| !rb.contains_key(id))
                .copied()
                .collect();
            if !(d.added.is_empty() && d.removed.is_empty() && d.changed.is_empty()) {
                out.insert(t, d);
            }
        }
        let shared = match (self.kv_anchor(a), self.kv_anchor(b)) {
            (Some(x), Some(y)) => x
                .tokens
                .iter()
                .zip(&y.tokens)
                .take_while(|(p, q)| p == q)
                .count(),
            _ => 0,
        };
        Ok(WorkspaceDiff {
            neural,
            tables: out,
            schema_differs,
            shared_kv_prefix_tokens: shared,
        })
    }

    /// Nearest common ancestor of two commits along parent links.
    pub fn common_ancestor(&self, a: &str, b: &str) -> Result<String> {
        let mut seen = BTreeSet::new();
        let mut cur = Some(a.to_string());
        while let Some(id) = cur {
            if !seen.insert(id.clone()) {
                break;
            }
            cur = self
                .git
                .commits
                .get(&id)
                .and_then(|c| c.parent_commit_id.clone());
        }
        let mut cur = Some(b.to_string());
        let mut guard = 0;
        while let Some(id) = cur {
            if seen.contains(&id) {
                return Ok(id);
            }
            guard += 1;
            if guard > 8192 {
                break;
            }
            cur = self
                .git
                .commits
                .get(&id)
                .and_then(|c| c.parent_commit_id.clone());
        }
        Err(err("the two commits have no common ancestor"))
    }

    /// Three-way merge of A and B against their common ancestor (`CAP-403`, `CAP-529`):
    /// neural state by weighted interpolation, bindings without overwriting conflicts, and the
    /// database row by row. A row changed by only one branch takes that branch's version; a row
    /// changed differently by both is a conflict, keeps A's version and is reported. Differing
    /// schemas are refused. The merged database becomes the working database and the new
    /// commit's snapshot; the context is A's.
    pub fn merge(&mut self, a: &str, b: &str, weight_a: f32) -> Result<WorkspaceMerge> {
        let base = self.common_ancestor(a, b)?;
        let (cbase, ca, cb) = (
            self.commit_image(&base)?,
            self.commit_image(a)?,
            self.commit_image(b)?,
        );
        let sa = schema(&ca)?;
        if sa != schema(&cb)? || sa != schema(&cbase)? {
            return Err(err(
                "cannot merge: the branches have different database schemas",
            ));
        }
        let mut conflicts = Vec::new();
        // Start from A and apply B's non-conflicting changes.
        for t in tables(&ca)? {
            let (r0, ra, rb) = (rows(&cbase, &t)?, rows(&ca, &t)?, rows(&cb, &t)?);
            let ids: BTreeSet<i64> = r0
                .keys()
                .chain(ra.keys())
                .chain(rb.keys())
                .copied()
                .collect();
            for id in ids {
                let (v0, va, vb) = (r0.get(&id), ra.get(&id), rb.get(&id));
                if vb == v0 || vb == va {
                    continue; // B did not change it, or both agree
                }
                if va != v0 {
                    conflicts.push(format!("{t}#{id}"));
                    continue; // both changed it differently: keep A
                }
                // Only B changed this row: apply B's version to A's copy.
                let qt = ident(&t);
                match vb {
                    None => {
                        // SECURITY: `qt` is ident(t); rowid is bound (CWE-89).
                        ca.execute(&format!("DELETE FROM {qt} WHERE rowid = ?1"), [id])
                            .map_err(sql_err)?;
                    }
                    Some(vals) => {
                        let ph: Vec<String> =
                            (0..=vals.len()).map(|i| format!("?{}", i + 1)).collect();
                        let mut p: Vec<Value> = vec![Value::Integer(id)];
                        p.extend(vals.iter().cloned());
                        ca.execute(
                            // SECURITY: `qt` and column list escaped by ident(); values are bound placeholders (CWE-89).
                            &format!(
                                "INSERT OR REPLACE INTO {qt} (rowid, {}) VALUES ({})",
                                column_list(&ca, &t)?,
                                ph.join(", ")
                            ),
                            rusqlite::params_from_iter(p.iter()),
                        )
                        .map_err(sql_err)?;
                    }
                }
            }
        }
        // Make the merged image the working database, then commit it.
        let mut merged = ca;
        let img = merged.serialize(MAIN_DB).map_err(sql_err)?.to_vec();
        let ctx_a = self
            .kv_anchor(a)
            .map(|k| k.tokens.clone())
            .unwrap_or_default();
        let prev_db = self.db.serialize(MAIN_DB).map_err(sql_err)?.to_vec();
        self.db
            .deserialize_read_exact(MAIN_DB, img.as_slice(), img.len(), false)
            .map_err(sql_err)?;
        let prev_ctx = std::mem::replace(&mut self.context, ctx_a);
        let res = (|| {
            let digest = self.snapshot_db()?;
            let anchor = self.record_anchor();
            self.git
                .merge_with_anchors(a, b, weight_a, Some(digest), Some(anchor))
        })();
        match res {
            Ok((id, keys)) => Ok(WorkspaceMerge {
                merged_commit_id: id,
                conflicting_keys: keys,
                conflicting_rows: conflicts,
                base_commit_id: base,
            }),
            Err(e) => {
                // Restore the previous working state on failure.
                let _ = self.db.deserialize_read_exact(
                    MAIN_DB,
                    prev_db.as_slice(),
                    prev_db.len(),
                    false,
                );
                self.context = prev_ctx;
                Err(e)
            }
        }
    }
}

/// Comma-separated quoted column names of a table, in declaration order.
fn column_list(c: &Connection, table: &str) -> Result<String> {
    let st = c
        // SECURITY: table name escaped by ident(); no values (CWE-89).
        .prepare(&format!("SELECT * FROM {} LIMIT 0", ident(table)))
        .map_err(sql_err)?;
    let names: Vec<String> = st.column_names().map(ident).collect();
    drop(st);
    Ok(names.join(", "))
}
