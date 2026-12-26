//! File: crates/nexus-catdb/src/partitions.rs
//!
//! Purpose: DBA-2 & DBA-5 (docs/roadmap/DBRT-ARCHITECTURE-PLAN.md): per-category partition files
//! for `nexus-catdb` following the Ledger-SQLite multi-store pattern (`catalog.sqlite` +
//! per-category `<partition_id>.part.sqlite` + sealed `.dbar` archives) with:
//! - Hot (RAM-open LRU handles) / Warm (closed SSD partition) / Archive (sealed `.dbar` verified
//!   via DBA-4) tiers;
//! - Use-based demotion (`demote_after_prompts`) and promote-on-use with fail-closed verification;
//! - Automatic or explicit sub-category split (`DBA-5`) preserving exact top-k query parity;
//! - Routed queries open ONLY the partition files routed by the confidence gate, keeping open
//!   handle count and RAM flat regardless of total partition count.
//!
//! Inputs: untrusted prompts, passages, category paths, `PartitionConfig`.
//! Outputs: `PartitionedCatDb`, `PartitionStats`, `PartitionQueryResult`, split report.
//!
//! Security controls:
//! - CWE-20 / CWE-22 / CWE-59: allow-listed category segments and partition ids (`[a-z0-9_-]`),
//!   no symlinks on catalog, partitions, temp files, or archives.
//! - CWE-89: parameterized SQL only; FTS5 MATCH query built strictly from allow-listed tokens.
//! - CWE-400: bounded hot handle LRU pool, capped passage text/prompt sizes.
//! - CWE-367 / CWE-732: 0600 file permissions, atomic write-to-tmp + sync + rename + single catalog
//!   transaction so a crash during split or promote leaves valid state.
//! - CWE-209: fixed error codes via `CatDbError`.
//!
//! Dependencies: rusqlite, sha2, hex, serde, crate::{archive, db, routing, text}.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::archive::{read_verified_extent, seal_archive, ArchiveInputExtent};
use crate::db::{
    check_label, check_text, now_secs, parse_category, sq, Classification, ContextPassage,
    RoutedPath, ALPHA, MAX_BEAM, MAX_CONTEXT_CHARS, MAX_DEPTH, MAX_K, MAX_NODES, MAX_PROMPT_BYTES,
    MAX_QUERY_TOKENS, MAX_SEARCH_TOKENS, MAX_TEXT_BYTES,
};
use crate::routing::{
    check_route_weight, format_context_block, mode_label, routing_margin, weigh_by_route,
    RoutingDecision, RoutingMode, DEFAULT_MARGIN_THRESHOLD,
};
use crate::text::{counts, fts_query, tokenize, top_tokens};
use crate::{validate_db_name, CatDbError};

const CATALOG_FILE: &str = "catalog.sqlite";
const PARTS_SUBDIR: &str = "parts";
const ARCHIVES_SUBDIR: &str = "archives";
const CATALOG_KIND: &str = "catdb-partition-catalog-v1";
const PART_KIND: &str = "catdb-part-v1";
const MAX_PARTITIONS: usize = 4096;

const CATALOG_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS node(
  id INTEGER PRIMARY KEY,
  parent INTEGER REFERENCES node(id),
  name TEXT NOT NULL,
  path TEXT NOT NULL UNIQUE,
  depth INTEGER NOT NULL,
  docs INTEGER NOT NULL DEFAULT 0,
  tokens INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS node_parent ON node(parent);
CREATE TABLE IF NOT EXISTS node_token(
  node INTEGER NOT NULL,
  token TEXT NOT NULL,
  count INTEGER NOT NULL,
  PRIMARY KEY(node, token)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS partition_meta(
  partition_id TEXT PRIMARY KEY,
  category_prefix TEXT NOT NULL UNIQUE,
  tier TEXT NOT NULL,
  filename TEXT NOT NULL UNIQUE,
  last_used_prompt INTEGER NOT NULL,
  passage_count INTEGER NOT NULL DEFAULT 0,
  bytes INTEGER NOT NULL DEFAULT 0,
  is_private INTEGER NOT NULL DEFAULT 1,
  seal_sha256 TEXT,
  archive_file TEXT);
INSERT OR IGNORE INTO node(id, parent, name, path, depth) VALUES (1, NULL, '', '', 0);
";

const PART_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS passage(
  id INTEGER PRIMARY KEY,
  category TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  source TEXT NOT NULL,
  text TEXT NOT NULL,
  counts TEXT NOT NULL,
  added_at INTEGER NOT NULL,
  UNIQUE(category, sha256));
CREATE INDEX IF NOT EXISTS passage_cat ON passage(category);
CREATE VIRTUAL TABLE IF NOT EXISTS passage_fts USING fts5(text, tokenize='unicode61');
";

/// Storage tier of a category partition.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PartitionTier {
    /// Handle kept open in bounded LRU pool.
    Hot,
    /// Closed `.part.sqlite` file on disk; opened on demand.
    Warm,
    /// Sealed `.dbar` archive verified via SHA-256 chain before re-attach.
    Archive,
}

impl PartitionTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hot => "hot",
            Self::Warm => "warm",
            Self::Archive => "archive",
        }
    }

    fn parse(s: &str) -> Result<Self, CatDbError> {
        match s {
            "hot" => Ok(Self::Hot),
            "warm" => Ok(Self::Warm),
            "archive" => Ok(Self::Archive),
            _ => Err(CatDbError("bad_tier")),
        }
    }
}

/// Tuning knobs for partitioned catdb stores.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PartitionConfig {
    /// Maximum number of `.part.sqlite` handles kept open simultaneously in RAM (LRU).
    pub max_hot_handles: usize,
    /// Prompts elapsed without use before Hot -> Warm (and Warm -> Archive at `2x`).
    pub demote_after_prompts: u64,
    /// Threshold triggering automatic sub-category split (`0` = manual split only).
    pub split_max_passages: usize,
    /// Byte threshold for automatic sub-category split (`0` = ignore byte cap).
    pub split_max_bytes: u64,
}

impl Default for PartitionConfig {
    fn default() -> Self {
        Self {
            max_hot_handles: 16,
            demote_after_prompts: 32,
            split_max_passages: 0,
            split_max_bytes: 0,
        }
    }
}

/// Public metadata snapshot of one partition.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PartitionInfo {
    pub partition_id: String,
    pub category_prefix: String,
    pub tier: PartitionTier,
    pub last_used_prompt: u64,
    pub passage_count: usize,
    pub bytes: u64,
    pub is_private: bool,
    pub seal_sha256: Option<String>,
}

/// Demotion summary produced by [`PartitionedCatDb::demote_unused`].
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct DemoteReport {
    pub hot_to_warm: usize,
    pub warm_to_archive: usize,
}

/// Result returned by [`PartitionedCatDb::context_with_routing`].
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PartitionQueryResult {
    pub routing: Classification,
    pub decision: RoutingDecision,
    pub passages: Vec<ContextPassage>,
    pub block: String,
    /// Number of partition files actually accessed/opened by this query.
    pub opened_partitions: usize,
    /// IDs of partitions touched by this query.
    pub partitions_touched: Vec<String>,
    /// Open handles currently held in the hot LRU pool after the query.
    pub active_hot_handles: usize,
}

/// Partitioned category database implementing DBA-2 & DBA-5.
pub struct PartitionedCatDb {
    root: PathBuf,
    catalog: Connection,
    cfg: PartitionConfig,
    prompt_seq: u64,
    next_passage_id: i64,
    last_seal_sha256: Option<String>,
    hot_handles: HashMap<String, Connection>,
    lru: VecDeque<String>,
}

fn ensure_dir_private(dir: &Path) -> Result<(), CatDbError> {
    if let Ok(m) = fs::symlink_metadata(dir) {
        if m.file_type().is_symlink() || !m.file_type().is_dir() {
            return Err(CatDbError("not_a_file"));
        }
    } else {
        fs::create_dir_all(dir).map_err(|_| CatDbError("io"))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|_| CatDbError("io"))?;
    }
    Ok(())
}

fn open_secure_sqlite(
    path: &Path,
    expected_kind: &str,
    schema: &str,
) -> Result<Connection, CatDbError> {
    match fs::symlink_metadata(path) {
        Ok(m) if !m.file_type().is_file() => return Err(CatDbError("not_a_file")),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut o = OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            o.open(path).map_err(|_| CatDbError("io"))?;
        }
        Err(_) => return Err(CatDbError("io")),
    }
    let con = Connection::open(path).map_err(sq)?;
    con.execute_batch(
        "PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON; PRAGMA secure_delete=ON; PRAGMA busy_timeout=5000;",
    )
    .map_err(sq)?;
    let kind: Option<String> = con
        .query_row("SELECT value FROM meta WHERE key='kind'", [], |r| r.get(0))
        .optional()
        .unwrap_or(None);
    let has_tables: i64 = con
        .query_row(
            "SELECT COUNT(*) FROM sqlite_schema WHERE type='table'",
            [],
            |r| r.get(0),
        )
        .map_err(|_| CatDbError("not_catdb"))?;
    match kind.as_deref() {
        Some(k) if k == expected_kind => {}
        None if has_tables == 0 => {}
        _ => return Err(CatDbError("not_catdb")),
    }
    con.execute_batch(schema).map_err(sq)?;
    con.execute(
        "INSERT OR IGNORE INTO meta(key, value) VALUES ('kind', ?1)",
        params![expected_kind],
    )
    .map_err(sq)?;
    Ok(con)
}

/// Deterministic `[a-z0-9_-]{1,48}` identifier for any canonical category path `a/b/c`.
pub fn partition_id_for(category_prefix: &str) -> Result<String, CatDbError> {
    let segs = parse_category(category_prefix)?;
    let norm = segs.join("/");
    let digest = hex::encode(Sha256::digest(norm.as_bytes()));
    let slug: String = norm
        .chars()
        .map(|c| match c {
            '/' => '-',
            'a'..='z' | '0'..='9' | '_' | '-' => c,
            _ => '_',
        })
        .take(28)
        .collect();
    let id = format!("p_{}_{}", slug.trim_end_matches('-'), &digest[..12]);
    validate_db_name(&id)?;
    Ok(id)
}

impl PartitionedCatDb {
    /// Opens or creates a partitioned category database at `root`.
    ///
    /// Cleans up leftover incomplete `.tmp` files in `parts/` safely (crash recovery).
    pub fn open(root: impl AsRef<Path>, cfg: PartitionConfig) -> Result<Self, CatDbError> {
        let root = root.as_ref().to_path_buf();
        ensure_dir_private(&root)?;
        ensure_dir_private(&root.join(PARTS_SUBDIR))?;
        ensure_dir_private(&root.join(ARCHIVES_SUBDIR))?;

        // Crash recovery: remove stale `.tmp` files created by an interrupted split/promote.
        if let Ok(rd) = fs::read_dir(root.join(PARTS_SUBDIR)) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if name.ends_with(".tmp") && e.file_type().is_ok_and(|t| t.is_file()) {
                    let _ = fs::remove_file(e.path());
                }
            }
        }

        let catalog = open_secure_sqlite(&root.join(CATALOG_FILE), CATALOG_KIND, CATALOG_SCHEMA)?;
        let prompt_seq: u64 = catalog
            .query_row("SELECT value FROM meta WHERE key='prompt_seq'", [], |r| {
                r.get::<_, String>(0)
            })
            .optional()
            .map_err(sq)?
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let next_passage_id: i64 = catalog
            .query_row(
                "SELECT value FROM meta WHERE key='next_passage_id'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(sq)?
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(1);
        let last_seal_sha256: Option<String> = catalog
            .query_row(
                "SELECT value FROM meta WHERE key='last_seal_sha256'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(sq)?;

        let mut cfg = cfg;
        cfg.max_hot_handles = cfg.max_hot_handles.clamp(1, 256);

        Ok(Self {
            root,
            catalog,
            cfg,
            prompt_seq,
            next_passage_id,
            last_seal_sha256,
            hot_handles: HashMap::new(),
            lru: VecDeque::new(),
        })
    }

    /// Creates an explicit partition owning `category_prefix` and all descendants under it
    /// (if no owning partition exists yet).
    pub fn create_partition(
        &mut self,
        category_prefix: &str,
        is_private: bool,
    ) -> Result<String, CatDbError> {
        let segs = parse_category(category_prefix)?;
        let prefix = segs.join("/");
        self.ensure_node(&segs)?;
        if let Some(existing) = self.find_owning_partition_id(&prefix)? {
            return Ok(existing);
        }
        self.create_partition_row(&prefix, is_private)
    }

    fn create_partition_row(
        &mut self,
        prefix: &str,
        is_private: bool,
    ) -> Result<String, CatDbError> {
        let count: i64 = self
            .catalog
            .query_row("SELECT COUNT(*) FROM partition_meta", [], |r| r.get(0))
            .map_err(sq)?;
        if count as usize >= MAX_PARTITIONS {
            return Err(CatDbError("too_many_categories"));
        }
        let pid = partition_id_for(prefix)?;
        let filename = format!("{pid}.part.sqlite");
        let ppath = self.root.join(PARTS_SUBDIR).join(&filename);
        let con = open_secure_sqlite(&ppath, PART_KIND, PART_SCHEMA)?;
        let bytes = fs::metadata(&ppath).map(|m| m.len()).unwrap_or(0);
        self.catalog
            .execute(
                "INSERT INTO partition_meta(partition_id, category_prefix, tier, filename, last_used_prompt, passage_count, bytes, is_private, seal_sha256, archive_file) \
                 VALUES (?1, ?2, 'hot', ?3, ?4, 0, ?5, ?6, NULL, NULL)",
                params![pid, prefix, filename, self.prompt_seq as i64, bytes as i64, if is_private { 1 } else { 0 }],
            )
            .map_err(sq)?;
        self.insert_hot_handle(pid.clone(), con)?;
        Ok(pid)
    }

    fn insert_hot_handle(&mut self, pid: String, con: Connection) -> Result<(), CatDbError> {
        if self.hot_handles.contains_key(&pid) {
            self.lru.retain(|id| id != &pid);
            self.lru.push_back(pid.clone());
            self.hot_handles.insert(pid, con);
            return Ok(());
        }
        while self.hot_handles.len() >= self.cfg.max_hot_handles {
            let Some(evict) = self.lru.pop_front() else {
                break;
            };
            self.hot_handles.remove(&evict);
            self.catalog
                .execute(
                    "UPDATE partition_meta SET tier='warm' WHERE partition_id=?1 AND tier='hot'",
                    params![evict],
                )
                .map_err(sq)?;
        }
        self.lru.push_back(pid.clone());
        self.hot_handles.insert(pid, con);
        Ok(())
    }

    fn ensure_node(&self, segs: &[String]) -> Result<(i64, Vec<i64>), CatDbError> {
        let mut parent = 1i64;
        let mut path = String::new();
        let mut chain = vec![1i64];
        for (i, s) in segs.iter().enumerate() {
            if !path.is_empty() {
                path.push('/');
            }
            path.push_str(s);
            let existing: Option<i64> = self
                .catalog
                .query_row("SELECT id FROM node WHERE path = ?1", params![path], |r| {
                    r.get(0)
                })
                .optional()
                .map_err(sq)?;
            parent = match existing {
                Some(id) => id,
                None => {
                    let count: i64 = self
                        .catalog
                        .query_row("SELECT COUNT(*) FROM node", [], |r| r.get(0))
                        .map_err(sq)?;
                    if count >= MAX_NODES {
                        return Err(CatDbError("too_many_categories"));
                    }
                    self.catalog
                        .execute(
                            "INSERT INTO node(parent, name, path, depth) VALUES (?1, ?2, ?3, ?4)",
                            params![parent, s, path, (i + 1) as i64],
                        )
                        .map_err(sq)?;
                    self.catalog.last_insert_rowid()
                }
            };
            chain.push(parent);
        }
        Ok((parent, chain))
    }

    fn find_owning_partition_id(&self, category: &str) -> Result<Option<String>, CatDbError> {
        self.catalog
            .query_row(
                "SELECT partition_id FROM partition_meta \
                 WHERE category_prefix = ?1 \
                    OR substr(?1, 1, length(category_prefix) + 1) = category_prefix || '/' \
                 ORDER BY length(category_prefix) DESC LIMIT 1",
                params![category],
                |r| r.get(0),
            )
            .optional()
            .map_err(sq)
    }

    fn matching_partitions(&self, prefix: &str) -> Result<Vec<String>, CatDbError> {
        let mut st = self
            .catalog
            .prepare(
                "SELECT partition_id FROM partition_meta \
                 WHERE ?1 = '' \
                    OR category_prefix = ?1 \
                    OR substr(category_prefix, 1, length(?1) + 1) = ?1 || '/' \
                    OR substr(?1, 1, length(category_prefix) + 1) = category_prefix || '/' \
                 ORDER BY category_prefix",
            )
            .map_err(sq)?;
        let rows = st.query_map(params![prefix], |r| r.get(0)).map_err(sq)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(sq)
    }

    fn open_partition(&mut self, pid: &str) -> Result<(), CatDbError> {
        validate_db_name(pid)?;
        if self.hot_handles.contains_key(pid) {
            self.lru.retain(|x| x != pid);
            self.lru.push_back(pid.to_string());
            self.catalog
                .execute(
                    "UPDATE partition_meta SET last_used_prompt=?1 WHERE partition_id=?2",
                    params![self.prompt_seq as i64, pid],
                )
                .map_err(sq)?;
            return Ok(());
        }

        let (tier_s, filename, seal_sha, archive_file): (String, String, Option<String>, Option<String>) =
            self.catalog
                .query_row(
                    "SELECT tier, filename, seal_sha256, archive_file FROM partition_meta WHERE partition_id=?1",
                    params![pid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()
                .map_err(sq)?
                .ok_or(CatDbError("not_found"))?;

        let tier = PartitionTier::parse(&tier_s)?;
        let part_path = self.root.join(PARTS_SUBDIR).join(&filename);

        if tier == PartitionTier::Archive {
            let arch_name = archive_file.ok_or(CatDbError("bad_archive"))?;
            let arch_path = self.root.join(ARCHIVES_SUBDIR).join(&arch_name);
            let (verified, payload) = read_verified_extent(&arch_path, "part.sqlite", None, &[])?;
            if let Some(exp) = seal_sha.as_deref() {
                if verified.seal_sha256 != exp {
                    return Err(CatDbError("seal_chain_mismatch"));
                }
            }
            let tmp = self
                .root
                .join(PARTS_SUBDIR)
                .join(format!(".{filename}.{}.restore.tmp", std::process::id()));
            let _ = fs::remove_file(&tmp);
            {
                let mut o = OpenOptions::new();
                o.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    o.mode(0o600);
                }
                use std::io::Write;
                let mut f = o.open(&tmp).map_err(|_| CatDbError("io"))?;
                f.write_all(&payload).map_err(|_| CatDbError("io"))?;
                f.sync_all().map_err(|_| CatDbError("io"))?;
            }
            fs::rename(&tmp, &part_path).map_err(|_| {
                let _ = fs::remove_file(&tmp);
                CatDbError("io")
            })?;
        }

        let con = open_secure_sqlite(&part_path, PART_KIND, PART_SCHEMA)?;
        let bytes = fs::metadata(&part_path).map(|m| m.len()).unwrap_or(0);
        self.catalog
            .execute(
                "UPDATE partition_meta SET tier='hot', last_used_prompt=?1, bytes=?2 WHERE partition_id=?3",
                params![self.prompt_seq as i64, bytes as i64, pid],
            )
            .map_err(sq)?;
        self.insert_hot_handle(pid.to_string(), con)?;
        Ok(())
    }

    /// Teaches a passage into `category`, routing updates into the owning partition (creating one if
    /// needed) and adding cumulative token counts to `catalog.sqlite`.
    pub fn teach(
        &mut self,
        category: &str,
        text: &str,
        source: &str,
    ) -> Result<(String, i64, bool), CatDbError> {
        let segs = parse_category(category)?;
        let cat_path = segs.join("/");
        check_text(text, MAX_TEXT_BYTES)?;
        let source = check_label(source, crate::db::MAX_SOURCE_LEN)?;
        let toks = tokenize(text);
        if toks.is_empty() {
            return Err(CatDbError("no_tokens"));
        }
        let cmap = counts(&toks);
        let cjson = serde_json::to_string(&cmap).map_err(|_| CatDbError("encode"))?;
        let sha = hex::encode(Sha256::digest(text.as_bytes()));

        let (_, chain) = self.ensure_node(&segs)?;
        let pid = match self.find_owning_partition_id(&cat_path)? {
            Some(id) => id,
            None => self.create_partition_row(&cat_path, true)?,
        };
        self.open_partition(&pid)?;

        let existing_id: Option<i64> = {
            let con = self.hot_handles.get(&pid).ok_or(CatDbError("internal"))?;
            con.query_row(
                "SELECT id FROM passage WHERE category = ?1 AND sha256 = ?2",
                params![cat_path, sha],
                |r| r.get(0),
            )
            .optional()
            .map_err(sq)?
        };
        if let Some(id) = existing_id {
            return Ok((pid, id, false));
        }

        let new_id = self.next_passage_id;
        self.next_passage_id += 1;
        let added_at = now_secs();
        let inserted = {
            let con = self
                .hot_handles
                .get_mut(&pid)
                .ok_or(CatDbError("internal"))?;
            let tx = con.unchecked_transaction().map_err(sq)?;
            tx.execute(
                "INSERT INTO passage(id, category, sha256, source, text, counts, added_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![new_id, cat_path, sha, source, text, cjson, added_at],
            )
            .map_err(sq)?;
            tx.execute(
                "INSERT INTO passage_fts(rowid, text) VALUES (?1, ?2)",
                params![new_id, text],
            )
            .map_err(sq)?;
            tx.commit().map_err(sq)?;
            new_id
        };

        let n_toks = toks.len() as i64;
        let tx = self.catalog.unchecked_transaction().map_err(sq)?;
        tx.execute(
            "INSERT INTO meta(key, value) VALUES ('next_passage_id', ?1) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![self.next_passage_id.to_string()],
        )
        .map_err(sq)?;
        for nid in &chain {
            tx.execute(
                "UPDATE node SET docs = docs + 1, tokens = tokens + ?1 WHERE id = ?2",
                params![n_toks, nid],
            )
            .map_err(sq)?;
            for (t, c) in &cmap {
                tx.execute(
                    "INSERT INTO node_token(node, token, count) VALUES (?1, ?2, ?3) \
                     ON CONFLICT(node, token) DO UPDATE SET count = count + excluded.count",
                    params![nid, t, *c as i64],
                )
                .map_err(sq)?;
            }
        }
        let part_file = format!("{pid}.part.sqlite");
        let bytes = fs::metadata(self.root.join(PARTS_SUBDIR).join(part_file))
            .map(|m| m.len())
            .unwrap_or(0);
        tx.execute(
            "UPDATE partition_meta SET passage_count = passage_count + 1, bytes = ?1 WHERE partition_id = ?2",
            params![bytes as i64, pid],
        )
        .map_err(sq)?;
        tx.commit().map_err(sq)?;

        // DBA-5: auto-split if configured caps are exceeded.
        if (self.cfg.split_max_passages > 0
            && self.partition_passage_count(&pid)? >= self.cfg.split_max_passages)
            || (self.cfg.split_max_bytes > 0 && bytes >= self.cfg.split_max_bytes)
        {
            let _ = self.split_partition(&pid);
        }

        Ok((pid, inserted, true))
    }

    fn partition_passage_count(&self, pid: &str) -> Result<usize, CatDbError> {
        let c: i64 = self
            .catalog
            .query_row(
                "SELECT passage_count FROM partition_meta WHERE partition_id=?1",
                params![pid],
                |r| r.get(0),
            )
            .map_err(sq)?;
        Ok(c.max(0) as usize)
    }

    /// Demotes unused partitions (`Hot` -> `Warm`, `Warm` -> sealed `Archive`) based on `demote_after_prompts`.
    pub fn demote_unused(&mut self) -> Result<DemoteReport, CatDbError> {
        let mut rep = DemoteReport::default();
        if self.cfg.demote_after_prompts == 0 {
            return Ok(rep);
        }
        let warm_cut = self.cfg.demote_after_prompts;
        let archive_cut = warm_cut.saturating_mul(2);

        let rows: Vec<(String, String, String, i64, i64)> = {
            let mut st = self
                .catalog
                .prepare(
                    "SELECT partition_id, tier, filename, last_used_prompt, is_private \
                     FROM partition_meta WHERE tier IN ('hot', 'warm')",
                )
                .map_err(sq)?;
            let out: Vec<_> = st
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, i64>(4)?,
                    ))
                })
                .map_err(sq)?
                .collect::<Result<_, _>>()
                .map_err(sq)?;
            out
        };

        for (pid, tier_s, filename, last_used, is_priv) in rows {
            let age = self.prompt_seq.saturating_sub(last_used.max(0) as u64);
            if tier_s == "hot" && age >= warm_cut {
                self.hot_handles.remove(&pid);
                self.lru.retain(|x| x != &pid);
                self.catalog
                    .execute(
                        "UPDATE partition_meta SET tier='warm' WHERE partition_id=?1",
                        params![pid],
                    )
                    .map_err(sq)?;
                rep.hot_to_warm += 1;
            } else if tier_s == "warm" && age >= archive_cut {
                self.hot_handles.remove(&pid);
                self.lru.retain(|x| x != &pid);
                let part_path = self.root.join(PARTS_SUBDIR).join(&filename);
                let payload = fs::read(&part_path).map_err(|_| CatDbError("io"))?;
                let arch_file = format!("{pid}.dbar");
                let arch_path = self.root.join(ARCHIVES_SUBDIR).join(&arch_file);
                let archive_id = format!("arc_{}_{}", &pid[..pid.len().min(20)], self.prompt_seq);
                let seal = seal_archive(
                    &arch_path,
                    &archive_id,
                    &pid,
                    now_secs(),
                    is_priv != 0,
                    false,
                    self.last_seal_sha256.as_deref(),
                    &[ArchiveInputExtent {
                        name: "part.sqlite",
                        data: &payload,
                    }],
                    None,
                )?;
                self.last_seal_sha256 = Some(seal.seal_sha256.clone());
                self.catalog
                    .execute(
                        "INSERT INTO meta(key, value) VALUES ('last_seal_sha256', ?1) \
                         ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        params![seal.seal_sha256],
                    )
                    .map_err(sq)?;
                self.catalog
                    .execute(
                        "UPDATE partition_meta SET tier='archive', seal_sha256=?1, archive_file=?2 WHERE partition_id=?3",
                        params![seal.seal_sha256, arch_file, pid],
                    )
                    .map_err(sq)?;
                let _ = fs::remove_file(&part_path);
                rep.warm_to_archive += 1;
            }
        }
        Ok(rep)
    }

    /// Splits a partition by its immediate child sub-category segments (`DBA-5`), creating atomic
    /// child `.part.sqlite` files and updating `catalog.sqlite` in one transaction.
    ///
    /// Returns the created child partition ids (or `[partition_id]` when only 1 child prefix exists).
    pub fn split_partition(&mut self, partition_id: &str) -> Result<Vec<String>, CatDbError> {
        validate_db_name(partition_id)?;
        self.open_partition(partition_id)?;

        let (parent_prefix, parent_filename, is_priv): (String, String, i64) = self
            .catalog
            .query_row(
                "SELECT category_prefix, filename, is_private FROM partition_meta WHERE partition_id=?1",
                params![partition_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(sq)?;
        let prefix_depth = if parent_prefix.is_empty() {
            0
        } else {
            parent_prefix.split('/').count()
        };

        #[derive(Clone)]
        struct Row {
            id: i64,
            category: String,
            sha256: String,
            source: String,
            text: String,
            counts: String,
            added_at: i64,
        }

        let rows: Vec<Row> = {
            let con = self
                .hot_handles
                .get(partition_id)
                .ok_or(CatDbError("internal"))?;
            let mut st = con
                .prepare("SELECT id, category, sha256, source, text, counts, added_at FROM passage")
                .map_err(sq)?;
            let out: Vec<_> = st
                .query_map([], |r| {
                    Ok(Row {
                        id: r.get(0)?,
                        category: r.get(1)?,
                        sha256: r.get(2)?,
                        source: r.get(3)?,
                        text: r.get(4)?,
                        counts: r.get(5)?,
                        added_at: r.get(6)?,
                    })
                })
                .map_err(sq)?
                .collect::<Result<_, _>>()
                .map_err(sq)?;
            out
        };

        let mut groups: BTreeMap<String, Vec<Row>> = BTreeMap::new();
        for r in rows {
            let segs: Vec<&str> = r.category.split('/').collect();
            let child_prefix = if segs.len() > prefix_depth {
                segs[..=prefix_depth].join("/")
            } else {
                r.category.clone()
            };
            groups.entry(child_prefix).or_default().push(r);
        }

        if groups.len() <= 1 {
            return Ok(vec![partition_id.to_string()]);
        }

        let mut staged: Vec<(String, String, String, PathBuf, PathBuf, usize, u64)> = Vec::new();
        for (child_prefix, items) in &groups {
            let cid = partition_id_for(child_prefix)?;
            let cfile = format!("{cid}.part.sqlite");
            let final_path = self.root.join(PARTS_SUBDIR).join(&cfile);
            let tmp_path = self
                .root
                .join(PARTS_SUBDIR)
                .join(format!(".{cfile}.{}.split.tmp", std::process::id()));
            let _ = fs::remove_file(&tmp_path);
            let write_res: Result<(), CatDbError> = (|| {
                let con = open_secure_sqlite(&tmp_path, PART_KIND, PART_SCHEMA)?;
                let tx = con.unchecked_transaction().map_err(sq)?;
                for r in items {
                    tx.execute(
                        "INSERT INTO passage(id, category, sha256, source, text, counts, added_at) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                        params![r.id, r.category, r.sha256, r.source, r.text, r.counts, r.added_at],
                    )
                    .map_err(sq)?;
                    tx.execute(
                        "INSERT INTO passage_fts(rowid, text) VALUES (?1, ?2)",
                        params![r.id, r.text],
                    )
                    .map_err(sq)?;
                }
                tx.commit().map_err(sq)?;
                con.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                    .map_err(sq)?;
                Ok(())
            })();
            if let Err(e) = write_res {
                for (_, _, _, tp, _, _, _) in &staged {
                    let _ = fs::remove_file(tp);
                }
                let _ = fs::remove_file(&tmp_path);
                return Err(e);
            }
            let bytes = fs::metadata(&tmp_path).map(|m| m.len()).unwrap_or(0);
            staged.push((
                cid,
                child_prefix.clone(),
                cfile,
                tmp_path,
                final_path,
                items.len(),
                bytes,
            ));
        }

        // Rename temp files to final partition files, then commit catalog replacement atomically.
        for (_, _, _, tmp_path, final_path, _, _) in &staged {
            if fs::rename(tmp_path, final_path).is_err() {
                for (_, _, _, tp, _, _, _) in &staged {
                    let _ = fs::remove_file(tp);
                }
                return Err(CatDbError("io"));
            }
        }

        self.hot_handles.remove(partition_id);
        self.lru.retain(|x| x != partition_id);

        let tx = self.catalog.unchecked_transaction().map_err(sq)?;
        tx.execute(
            "DELETE FROM partition_meta WHERE partition_id=?1",
            params![partition_id],
        )
        .map_err(sq)?;
        let mut out_ids = Vec::with_capacity(staged.len());
        for (cid, cprefix, cfile, _, _, pcount, bytes) in &staged {
            tx.execute(
                "INSERT INTO partition_meta(partition_id, category_prefix, tier, filename, last_used_prompt, passage_count, bytes, is_private, seal_sha256, archive_file) \
                 VALUES (?1, ?2, 'warm', ?3, ?4, ?5, ?6, ?7, NULL, NULL)",
                params![cid, cprefix, cfile, self.prompt_seq as i64, *pcount as i64, *bytes as i64, is_priv],
            )
            .map_err(sq)?;
            out_ids.push(cid.clone());
        }
        tx.commit().map_err(sq)?;

        let old_path = self.root.join(PARTS_SUBDIR).join(parent_filename);
        let _ = fs::remove_file(old_path);

        Ok(out_ids)
    }

    /// Classifies a prompt using only `catalog.sqlite` (zero partition files opened).
    pub fn classify(&self, prompt: &str, beam: usize) -> Result<Classification, CatDbError> {
        check_text(prompt, MAX_PROMPT_BYTES)?;
        let beam = beam.clamp(1, MAX_BEAM);
        let q = top_tokens(&counts(&tokenize(prompt)), MAX_QUERY_TOKENS);
        let q_json = serde_json::to_string(&q.iter().map(|(t, _)| t.as_str()).collect::<Vec<_>>())
            .map_err(|_| CatDbError("encode"))?;
        let vocab: i64 = self
            .catalog
            .query_row("SELECT COUNT(*) FROM node_token WHERE node = 1", [], |r| {
                r.get(0)
            })
            .map_err(sq)?;
        let known: i64 = self
            .catalog
            .query_row(
                "SELECT COUNT(*) FROM node_token WHERE node = 1 AND token IN (SELECT value FROM json_each(?1))",
                params![q_json],
                |r| r.get(0),
            )
            .map_err(sq)?;
        let v = vocab.max(1) as f64;
        let qmap: BTreeMap<&str, f64> = q.iter().map(|(t, c)| (t.as_str(), *c as f64)).collect();
        let mut children_st = self
            .catalog
            .prepare_cached(
                "SELECT id, path, docs, tokens FROM node WHERE parent = ?1 AND docs > 0",
            )
            .map_err(sq)?;
        let mut counts_st = self
            .catalog
            .prepare_cached(
                "SELECT token, count FROM node_token WHERE node = ?1 AND token IN (SELECT value FROM json_each(?2))",
            )
            .map_err(sq)?;
        let mut frontier: Vec<(i64, String, f64)> = vec![(1, String::new(), 0.0)];
        let mut done: Vec<(String, f64)> = Vec::new();
        for _ in 0..MAX_DEPTH {
            let mut next: Vec<(i64, String, f64)> = Vec::new();
            for (node, path, lp) in &frontier {
                let kids: Vec<(i64, String, i64, i64)> = children_st
                    .query_map(params![node], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                    })
                    .map_err(sq)?
                    .collect::<Result<_, _>>()
                    .map_err(sq)?;
                if kids.is_empty() {
                    done.push((path.clone(), *lp));
                    continue;
                }
                let docs_sum: f64 =
                    kids.iter().map(|k| k.2 as f64).sum::<f64>() + kids.len() as f64;
                let mut scores = Vec::with_capacity(kids.len());
                for (id, _, docs, toks) in &kids {
                    let mut s = ((*docs as f64 + 1.0) / docs_sum).ln();
                    let denom = (*toks as f64 + ALPHA * v).ln();
                    let mut seen: BTreeMap<String, i64> = BTreeMap::new();
                    for row in counts_st
                        .query_map(params![id, q_json], |r| {
                            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                        })
                        .map_err(sq)?
                    {
                        let (t, c) = row.map_err(sq)?;
                        seen.insert(t, c);
                    }
                    for (t, qc) in &qmap {
                        let c = seen.get(*t).copied().unwrap_or(0).max(0) as f64;
                        s += qc * ((c + ALPHA).ln() - denom);
                    }
                    scores.push(s);
                }
                let m = scores.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
                let lse = m + scores.iter().map(|s| (s - m).exp()).sum::<f64>().ln();
                for ((id, kpath, _, _), s) in kids.iter().zip(scores) {
                    next.push((*id, kpath.clone(), lp + (s - lse)));
                }
            }
            next.sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal));
            next.truncate(beam);
            frontier = next;
            if frontier.is_empty() {
                break;
            }
        }
        done.extend(frontier.into_iter().map(|(_, p, lp)| (p, lp)));
        done.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        done.truncate(beam);
        done.retain(|(p, _)| !p.is_empty());
        Ok(Classification {
            paths: done
                .into_iter()
                .map(|(category, log_prob)| RoutedPath {
                    prob: log_prob.exp(),
                    category,
                    log_prob,
                })
                .collect(),
            tokens_used: q.len(),
            unknown_tokens: q.len().saturating_sub(known as usize),
        })
    }

    fn search_partition(
        &mut self,
        pid: &str,
        query: &str,
        prefix: &str,
        limit: usize,
        scope: &'static str,
    ) -> Result<Vec<ContextPassage>, CatDbError> {
        self.open_partition(pid)?;
        let con = self.hot_handles.get(pid).ok_or(CatDbError("internal"))?;
        let mut st = con
            .prepare_cached(
                "SELECT p.id, p.category, p.source, bm25(passage_fts) AS s, p.text \
                 FROM passage_fts JOIN passage p ON p.id = passage_fts.rowid \
                 WHERE passage_fts MATCH ?1 \
                   AND (?2 = '' OR p.category = ?2 OR substr(p.category, 1, length(?2) + 1) = ?2 || '/') \
                 ORDER BY s LIMIT ?3",
            )
            .map_err(sq)?;
        let rows = st
            .query_map(params![query, prefix, limit as i64], |r| {
                Ok(ContextPassage {
                    id: r.get(0)?,
                    category: r.get(1)?,
                    source: r.get(2)?,
                    score: r.get(3)?,
                    scope,
                    text: r.get(4)?,
                })
            })
            .map_err(sq)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(sq)
    }

    /// Queries the partitioned store opening ONLY the routed partitions (or all on fallback/full mode).
    pub fn context_with_routing(
        &mut self,
        prompt: &str,
        k: usize,
        max_chars: usize,
        mode: RoutingMode,
    ) -> Result<PartitionQueryResult, CatDbError> {
        check_text(prompt, MAX_PROMPT_BYTES)?;
        match mode {
            RoutingMode::Blended { weight } => check_route_weight(weight)?,
            // Kept only for comparison on the single-file store.
            RoutingMode::RouteFirst => return Err(CatDbError("bad_routing_mode")),
            _ => {}
        }
        self.prompt_seq = self.prompt_seq.saturating_add(1);
        self.catalog
            .execute(
                "INSERT INTO meta(key, value) VALUES ('prompt_seq', ?1) \
                 ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                params![self.prompt_seq.to_string()],
            )
            .map_err(sq)?;

        let k = k.clamp(1, MAX_K);
        let max_chars = max_chars.clamp(200, MAX_CONTEXT_CHARS);
        let routing = self.classify(prompt, MAX_BEAM)?;
        let margin = routing_margin(&routing);

        let toks: Vec<String> = top_tokens(&counts(&tokenize(prompt)), MAX_SEARCH_TOKENS)
            .into_iter()
            .map(|(t, _)| t)
            .collect();
        let Some(query) = fts_query(&toks) else {
            return Ok(PartitionQueryResult {
                routing,
                decision: RoutingDecision {
                    mode_used: mode_label(mode),
                    margin,
                    threshold: 0.0,
                    fell_back_to_full: matches!(mode, RoutingMode::Full),
                    routed_categories: Vec::new(),
                },
                passages: Vec::new(),
                block: String::new(),
                opened_partitions: 0,
                partitions_touched: Vec::new(),
                active_hot_handles: self.hot_handles.len(),
            });
        };

        let mut target_prefixes: Vec<String> = Vec::new();
        let mut fell_back_to_full = false;
        let threshold = match mode {
            RoutingMode::Gated {
                margin_threshold, ..
            } if margin_threshold.is_finite() => margin_threshold.clamp(0.0, 1.0),
            RoutingMode::Gated { .. } => DEFAULT_MARGIN_THRESHOLD,
            _ => 0.0,
        };

        match mode {
            RoutingMode::Full | RoutingMode::Blended { .. } | RoutingMode::RouteFirst => {
                fell_back_to_full = true;
                target_prefixes.push(String::new());
            }
            RoutingMode::Top1 => {
                if let Some(best) = routing.paths.first() {
                    target_prefixes.push(best.category.clone());
                }
            }
            RoutingMode::Top2 => {
                for r in routing.paths.iter().take(2) {
                    target_prefixes.push(r.category.clone());
                }
            }
            RoutingMode::Gated { top_k, .. } => {
                if routing.paths.is_empty() || margin < threshold {
                    fell_back_to_full = true;
                    target_prefixes.push(String::new());
                } else {
                    for (i, r) in routing
                        .paths
                        .iter()
                        .take(top_k.clamp(1, MAX_BEAM))
                        .enumerate()
                    {
                        if i > 0 && r.prob < 0.05 {
                            break;
                        }
                        target_prefixes.push(r.category.clone());
                    }
                }
            }
        }

        let routed_categories = if fell_back_to_full {
            Vec::new()
        } else {
            target_prefixes.clone()
        };

        let mut touched: Vec<String> = Vec::new();
        let mut chosen: Vec<ContextPassage> = Vec::new();
        // The route can lift a passage from below the top k, so `Blended` looks deeper before it ranks.
        let depth = match mode {
            RoutingMode::Blended { .. } => (k * 4).max(32),
            _ => k,
        };
        for pfx in &target_prefixes {
            let pids = self.matching_partitions(pfx)?;
            let scope = if pfx.is_empty() { "global" } else { "category" };
            for pid in pids {
                if !touched.contains(&pid) {
                    touched.push(pid.clone());
                }
                chosen.extend(self.search_partition(&pid, &query, pfx, depth, scope)?);
            }
        }

        if matches!(mode, RoutingMode::Gated { .. }) && !fell_back_to_full && chosen.is_empty() {
            fell_back_to_full = true;
            for pid in self.matching_partitions("")? {
                if !touched.contains(&pid) {
                    touched.push(pid.clone());
                }
                chosen.extend(self.search_partition(&pid, &query, "", k, "global")?);
            }
        }

        if let RoutingMode::Blended { weight } = mode {
            weigh_by_route(&mut chosen, &routing, weight);
        }
        chosen.sort_by(|a, b| a.score.total_cmp(&b.score).then_with(|| a.id.cmp(&b.id)));
        let mut seen_ids = std::collections::HashSet::new();
        chosen.retain(|p| seen_ids.insert(p.id));
        chosen.truncate(k);

        let ctx = format_context_block(routing, chosen, max_chars);
        Ok(PartitionQueryResult {
            routing: ctx.routing,
            decision: RoutingDecision {
                mode_used: mode_label(mode),
                margin,
                threshold,
                fell_back_to_full,
                routed_categories,
            },
            passages: ctx.passages,
            block: ctx.block,
            opened_partitions: touched.len(),
            partitions_touched: touched,
            active_hot_handles: self.hot_handles.len(),
        })
    }

    /// Lists all partitions with their tier and counts.
    pub fn partitions(&self) -> Result<Vec<PartitionInfo>, CatDbError> {
        let mut st = self
            .catalog
            .prepare(
                "SELECT partition_id, category_prefix, tier, last_used_prompt, passage_count, bytes, is_private, seal_sha256 \
                 FROM partition_meta ORDER BY category_prefix",
            )
            .map_err(sq)?;
        let rows = st
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, Option<String>>(7)?,
                ))
            })
            .map_err(sq)?;
        let mut out = Vec::new();
        for row in rows {
            let (pid, pfx, ts, last, cnt, bytes, priv_i, seal) = row.map_err(sq)?;
            out.push(PartitionInfo {
                partition_id: pid,
                category_prefix: pfx,
                tier: PartitionTier::parse(&ts)?,
                last_used_prompt: last.max(0) as u64,
                passage_count: cnt.max(0) as usize,
                bytes: bytes.max(0) as u64,
                is_private: priv_i != 0,
                seal_sha256: seal,
            });
        }
        Ok(out)
    }

    /// Closes all hot handles so callers can inspect on-disk state or test LRU cold reopen cleanly.
    pub fn flush_handles(&mut self) {
        self.hot_handles.clear();
        self.lru.clear();
        let _ = self
            .catalog
            .execute("UPDATE partition_meta SET tier='warm' WHERE tier='hot'", []);
    }

    /// Active open handle count in RAM.
    pub fn active_hot_handles(&self) -> usize {
        self.hot_handles.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(tag: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        p.push(format!(
            "nexus_catdb_parts_{tag}_{}_{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        p
    }

    /// A wrong route hides the answer in `Top1`, not in `Blended`, also when each category is its own file.
    #[test]
    fn blended_finds_the_answer_across_partitions_and_refuses_bad_modes() {
        let dir = temp_dir("blended");
        let mut db = PartitionedCatDb::open(&dir, PartitionConfig::default()).unwrap();
        for i in 0..6 {
            let text =
                format!("Court surface upkeep note {i}: court court surface clay and grass.");
            db.teach("sport/tennis", &text, "tennis").unwrap();
            // BM25 weighs a word by how rare it is inside one partition file, so a file with a single
            // passage would score almost zero; a few unrelated passages make it a normal one.
            let text = format!("Statute filing number {i} about maritime insurance and licences.");
            db.teach("law/appeals", &text, "filler").unwrap();
        }
        db.teach(
            "law/appeals",
            "The appeal court overturned the zoning verdict.",
            "answer",
        )
        .unwrap();
        let q = "court surface court zoning verdict court";
        let mut ask = |mode| db.context_with_routing(q, 3, 4000, mode);
        let found = |r: &PartitionQueryResult| r.passages.iter().any(|p| p.source == "answer");
        assert!(!found(&ask(RoutingMode::Top1).unwrap()));
        let r = ask(RoutingMode::Blended { weight: 0.25 }).unwrap();
        assert!(found(&r));
        assert_eq!(r.decision.mode_used, "blended");
        for (mode, code) in [
            (
                RoutingMode::Blended { weight: f64::NAN },
                "bad_route_weight",
            ),
            (RoutingMode::RouteFirst, "bad_routing_mode"),
        ] {
            assert!(matches!(ask(mode), Err(CatDbError(c)) if c == code));
        }
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn routed_query_opens_only_its_partition_and_tiers_demote_and_restore() {
        let dir = temp_dir("tiers");
        let cfg = PartitionConfig {
            max_hot_handles: 3,
            demote_after_prompts: 2,
            split_max_passages: 0,
            split_max_bytes: 0,
        };
        let mut db = PartitionedCatDb::open(&dir, cfg).unwrap();

        for i in 0..8 {
            let cat = format!("topic_{i:02}/leaf");
            let text = format!(
                "UniqueTopic{i:02} keyword{i:02} alpine{i:02} specific vocabulary repeated {} times.",
                i + 2
            );
            db.teach(&cat, &text, "bench").unwrap();
        }
        // Handle pool bounded strictly at max_hot_handles (3) even with 8 partitions.
        assert!(db.active_hot_handles() <= 3);

        // Routed Top1 query must touch ONLY the 1 matching partition!
        let res = db
            .context_with_routing(
                "UniqueTopic05 keyword05 alpine05",
                2,
                2000,
                RoutingMode::Top1,
            )
            .unwrap();
        assert_eq!(res.opened_partitions, 1);
        assert!(res.active_hot_handles <= 3);
        assert_eq!(res.passages[0].category, "topic_05/leaf");

        // Advance prompts untouched and demote -> triggers Hot -> Warm -> Archive!
        for _ in 0..5 {
            let _ = db
                .context_with_routing(
                    "UniqueTopic00 keyword00 alpine00",
                    1,
                    1000,
                    RoutingMode::Top1,
                )
                .unwrap();
        }
        let d1 = db.demote_unused().unwrap();
        let d2 = db.demote_unused().unwrap();
        assert!(
            d1.hot_to_warm > 0
                || d2.warm_to_archive > 0
                || db
                    .partitions()
                    .unwrap()
                    .iter()
                    .any(|p| p.tier != PartitionTier::Hot)
        );

        // Demote until archive happens
        for _ in 0..6 {
            let _ = db
                .context_with_routing(
                    "UniqueTopic00 keyword00 alpine00",
                    1,
                    1000,
                    RoutingMode::Top1,
                )
                .unwrap();
            let _ = db.demote_unused().unwrap();
        }
        let parts = db.partitions().unwrap();
        assert!(
            parts.iter().any(|p| p.tier == PartitionTier::Archive),
            "expected unused partition to reach Archive tier: {parts:?}"
        );

        // Querying an archived partition verifies its .dbar seal, restores .part.sqlite, promotes back to Hot!
        let restored = db
            .context_with_routing(
                "UniqueTopic02 keyword02 alpine02",
                1,
                2000,
                RoutingMode::Top1,
            )
            .unwrap();
        assert_eq!(restored.opened_partitions, 1);
        assert_eq!(restored.passages[0].category, "topic_02/leaf");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn split_partition_preserves_exact_top_k_query_answers_and_survives_stale_tmp() {
        let dir = temp_dir("split");
        let parts_dir = dir.join(PARTS_SUBDIR);
        fs::create_dir_all(&parts_dir).unwrap();
        // Simulate leftover crash .tmp file before open.
        fs::write(
            parts_dir.join(".abandoned.part.sqlite.split.tmp"),
            b"garbage",
        )
        .unwrap();

        let mut db = PartitionedCatDb::open(&dir, PartitionConfig::default()).unwrap();
        assert!(!parts_dir.join(".abandoned.part.sqlite.split.tmp").exists());

        let parent_pid = db.create_partition("science", false).unwrap();
        db.teach(
            "science/space",
            "Apollo lunar lander descent engine gimbal telemetry and orbital transfer.",
            "s1",
        )
        .unwrap();
        db.teach(
            "science/space",
            "Cryogenic methane booster stage separation altitude checklist.",
            "s2",
        )
        .unwrap();
        db.teach(
            "science/bio",
            "Mitochondrial ribosome protein synthesis during mammalian cold shock.",
            "b1",
        )
        .unwrap();
        db.teach(
            "science/bio",
            "CRISPR cas9 ribonucleoprotein electroporation efficiency protocol.",
            "b2",
        )
        .unwrap();

        let q1_before = db
            .context_with_routing(
                "lunar orbital thruster apollo telemetry",
                2,
                2000,
                RoutingMode::Top1,
            )
            .unwrap();
        let q2_before = db
            .context_with_routing(
                "mitochondrial ribosome protein synthesis",
                2,
                2000,
                RoutingMode::Top1,
            )
            .unwrap();
        assert_eq!(q1_before.opened_partitions, 1);

        let split_children = db.split_partition(&parent_pid).unwrap();
        assert_eq!(split_children.len(), 2);

        let q1_after = db
            .context_with_routing(
                "lunar orbital thruster apollo telemetry",
                2,
                2000,
                RoutingMode::Top1,
            )
            .unwrap();
        let q2_after = db
            .context_with_routing(
                "mitochondrial ribosome protein synthesis",
                2,
                2000,
                RoutingMode::Top1,
            )
            .unwrap();

        // Identical top-k passage IDs and texts before vs after split, and after split each query opens ONLY 1 half!
        let ids = |r: &PartitionQueryResult| {
            r.passages
                .iter()
                .map(|p| (p.id, p.category.clone(), p.text.clone()))
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(&q1_before), ids(&q1_after));
        assert_eq!(ids(&q2_before), ids(&q2_after));
        assert_eq!(q1_after.opened_partitions, 1);
        assert_eq!(q2_after.opened_partitions, 1);

        let _ = fs::remove_dir_all(&dir);
    }
}
