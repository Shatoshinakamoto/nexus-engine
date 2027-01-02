//! File: crates/nexus-catdb/src/db.rs
//!
//! Purpose: the catdb store and its executor. One SQLite file holds
//! - a category tree (`node`: category > sub-category > ..., at most [`MAX_DEPTH`] levels),
//! - per-category token counts (`node_token`), kept for every node and all its ancestors, so a
//!   prompt is routed down the tree by multinomial naive Bayes over counts read only for the
//!   prompt's own tokens (CatDB's "query the trained dataset by category" idea),
//! - the taught passages (`passage`) with an FTS5 index (`passage_fts`) for routed context search,
//! - the research cache (`research`): one row per normalised link, pointing at the passage its
//!   content was learned into, so a link is read and learned once.
//!
//! Teaching adds a passage's counts to its category and every ancestor in one transaction;
//! forgetting subtracts exactly the stored counts, so teach + forget returns the counts bit for
//! bit (the "exact edits" result of arena dbrt round 7, here on the count experts only).
//!
//! Inputs: untrusted text (prompts, passages, research pages), category paths and links from the
//! owner's desktop app, CLI or agents (through nexus-runtime's management-token routes).
//! Outputs: routing decisions, ranked context passages, a context block for a chat prompt.
//!
//! Security controls:
//! - CWE-89: every value is a bound parameter; the prompt's token list travels as one JSON
//!   parameter read with `json_each`; FTS5 MATCH text is built only from allow-listed tokens.
//! - CWE-20: category segments allow-listed (`[a-z0-9_-]`, 1..=48), depth, sizes and counts capped.
//! - CWE-400: caps on text size, tree size, passages, beam, k and context characters.
//! - CWE-732 / NIST AC-3: the database file is created owner-only (0600 on Unix); symlinks refused
//!   (CWE-59).
//! - NIST SI-10 / CWE-502: stored per-passage counts are parsed as a plain JSON map and checked
//!   against the passage text's own token counts before a forget subtracts them.
//! - CWE-639 / CWE-672: the number of a forgotten passage is never given again, and a part of the program that forgets
//!   its own passages by a noted number also says where they came from ([`CatDb::forget_from`]).
//! - CWE-522 / CWE-598: a link that lets its holder in (user name and password, token, signature) is never stored in
//!   the research cache ([`CatDb::research_remember`]).
//! - LLM prompt injection (OWASP LLM01): the context block labels taught text as reference
//!   material, not instructions; callers keep it in a separate message.
//! - `PRAGMA trusted_schema=OFF`, `secure_delete=ON` (forgotten text is overwritten), foreign keys on.
//!
//! Dependencies: rusqlite (bundled SQLite with FTS5 + JSON1), serde_json, sha2, hex, nexus-nxdb (its link check).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::research::{normalize_url, url_key};
use crate::routing::{check_route_weight, format_context_block, weigh_by_route};
use crate::text::{counts, fts_query, tokenize, top_tokens};
use crate::CatDbError;

/// Deepest category path (`a/b/c/d/e/f`).
pub const MAX_DEPTH: usize = 6;
/// Longest category segment.
pub const MAX_SEGMENT: usize = 48;
/// Most categories in one database (CWE-400).
pub const MAX_NODES: i64 = 10_000;
/// Most passages in one database (CWE-400).
pub const MAX_PASSAGES: i64 = 2_000_000;
/// Highest passage number: every JSON reader still holds it exactly (2^53, CWE-190).
const MAX_PASSAGE_ID: i64 = 1 << 53;
/// `meta` key: the highest passage number that was ever given in this file.
const LAST_PASSAGE_ID: &str = "last_passage_id";
/// Largest taught passage or research page, in bytes.
pub const MAX_TEXT_BYTES: usize = 256 * 1024;
/// Largest prompt routed, in bytes.
pub const MAX_PROMPT_BYTES: usize = 64 * 1024;
/// Distinct prompt tokens used for routing.
pub const MAX_QUERY_TOKENS: usize = 256;
/// Distinct prompt tokens used in a context search.
pub const MAX_SEARCH_TOKENS: usize = 32;
/// Widest beam.
pub const MAX_BEAM: usize = 8;
/// Most context passages.
pub const MAX_K: usize = 50;
/// Largest context block in characters.
pub const MAX_CONTEXT_CHARS: usize = 32_000;
/// Route weight [`CatDb::context`] uses. Tuned on one set of questions and checked on others:
/// `docs/research/infinity-and-icm-video-study.md`.
pub const DEFAULT_ROUTE_WEIGHT: f64 = 0.25;
/// Largest route weight [`crate::routing::RoutingMode::Blended`] accepts.
pub const MAX_ROUTE_WEIGHT: f64 = 100.0;
/// Longest `source` label (a link or a file name).
pub const MAX_SOURCE_LEN: usize = 2048;
/// Longest research title.
pub const MAX_TITLE_LEN: usize = 300;
/// Longest research time-to-live.
pub const MAX_TTL_DAYS: u32 = 3650;
/// Laplace smoothing of the count experts.
pub(crate) const ALPHA: f64 = 1.0;

/// Kind label stored in `meta` so a reader can tell a catdb file from any other SQLite file.
pub const KIND: &str = "catdb-v1";

const SCHEMA: &str = "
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
CREATE TABLE IF NOT EXISTS passage(
  id INTEGER PRIMARY KEY,
  node INTEGER NOT NULL REFERENCES node(id),
  sha256 TEXT NOT NULL,
  source TEXT NOT NULL,
  text TEXT NOT NULL,
  counts TEXT NOT NULL,
  added_at INTEGER NOT NULL,
  UNIQUE(node, sha256));
CREATE INDEX IF NOT EXISTS passage_node ON passage(node);
CREATE VIRTUAL TABLE IF NOT EXISTS passage_fts USING fts5(text, tokenize='unicode61');
CREATE TABLE IF NOT EXISTS op_log(
  id INTEGER PRIMARY KEY,
  at INTEGER NOT NULL,
  op TEXT NOT NULL,
  passage_id INTEGER NOT NULL,
  category TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  tokens INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS op_log_at ON op_log(at);
CREATE TABLE IF NOT EXISTS research(
  url_key TEXT PRIMARY KEY,
  url TEXT NOT NULL,
  title TEXT NOT NULL,
  content_sha256 TEXT NOT NULL,
  passage INTEGER REFERENCES passage(id) ON DELETE SET NULL,
  fetched_at INTEGER NOT NULL,
  expires_at INTEGER,
  hits INTEGER NOT NULL DEFAULT 0);
INSERT OR IGNORE INTO node(id, parent, name, path, depth) VALUES (1, NULL, '', '', 0);
";

/// One category of the tree.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct CategoryInfo {
    /// `a/b/c` (the root is not listed).
    pub path: String,
    /// 1 for a top-level category.
    pub depth: usize,
    /// Passages taught here or in any sub-category.
    pub docs: i64,
    /// Tokens counted here or in any sub-category.
    pub tokens: i64,
}

/// Result of teaching one passage.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct TeachOutcome {
    /// Passage id (use it to forget).
    pub passage_id: i64,
    /// Category the passage was taught into.
    pub category: String,
    /// `false` when the same text was already taught to this category (nothing changed).
    pub new: bool,
    /// Tokens counted.
    pub tokens: u64,
}

/// One routed path with its probability under the count experts.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct RoutedPath {
    /// Category path (`""` only when the tree has no taught category).
    pub category: String,
    /// Natural-log probability of the path (product of per-level choices).
    pub log_prob: f64,
    /// `exp(log_prob)`.
    pub prob: f64,
}

/// Routing decision for one prompt.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Classification {
    /// Best paths first, at most `beam`.
    pub paths: Vec<RoutedPath>,
    /// Distinct prompt tokens used.
    pub tokens_used: usize,
    /// Prompt tokens the database has never seen (they carry no signal).
    pub unknown_tokens: usize,
}

/// One passage chosen as context.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ContextPassage {
    /// Passage id.
    pub id: i64,
    /// Its category.
    pub category: String,
    /// Where it came from (link or label given at teach time).
    pub source: String,
    /// FTS5 BM25 score (lower is better).
    pub score: f64,
    /// `category` when found inside a routed category, `global` when added from the whole store.
    pub scope: &'static str,
    /// The passage text (possibly shortened to fit the block).
    pub text: String,
}

/// Routed context for one prompt.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ContextResult {
    /// The routing decision.
    pub routing: Classification,
    /// Chosen passages, best first.
    pub passages: Vec<ContextPassage>,
    /// Ready-to-send context block (empty when nothing matched).
    pub block: String,
}

/// A passage listing row (for the desktop's forget list).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PassageInfo {
    /// Passage id.
    pub id: i64,
    /// Its category.
    pub category: String,
    /// Source label.
    pub source: String,
    /// First 200 characters.
    pub preview: String,
    /// Unix seconds.
    pub added_at: i64,
}

/// Research cache answer.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ResearchLookup {
    /// Cached and still fresh: use `text`, do not fetch the link again.
    Fresh {
        /// Normalised URL.
        url: String,
        /// Title stored with it.
        title: String,
        /// Category the content was learned into (`None` if its passage was forgotten).
        category: Option<String>,
        /// The learned text (`None` if its passage was forgotten).
        text: Option<String>,
        /// SHA-256 of the content.
        content_sha256: String,
        /// Unix seconds.
        fetched_at: i64,
        /// Unix seconds, `None` = never expires.
        expires_at: Option<i64>,
        /// Times this entry answered a lookup.
        hits: i64,
    },
    /// Cached but past its time-to-live: fetch again and call `research_remember`.
    Stale {
        /// Normalised URL.
        url: String,
        /// Unix seconds.
        fetched_at: i64,
    },
    /// Never read.
    Missing {
        /// Normalised URL.
        url: String,
    },
}

/// Counts and sizes of one database.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Stats {
    /// Always [`KIND`].
    pub kind: &'static str,
    /// Categories (root excluded).
    pub categories: i64,
    /// Passages.
    pub passages: i64,
    /// Distinct tokens.
    pub vocabulary: i64,
    /// Research cache rows.
    pub research_entries: i64,
    /// Model name this database gives context to, if bound.
    pub bound_model: Option<String>,
    /// File size in bytes.
    pub file_bytes: u64,
}

pub(crate) fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub(crate) fn sq(_: rusqlite::Error) -> CatDbError {
    // SECURITY: SQLite messages can quote values; only a fixed code leaves this crate (CWE-209).
    CatDbError("store")
}

/// Validates and splits a category path (`a/b/c`).
///
/// Security: allow-list `[a-z0-9_-]`, 1..=48 per segment, 1..=6 segments (CWE-20). Upper case is
/// folded so `Science/Space` and `science/space` are one category.
pub fn parse_category(path: &str) -> Result<Vec<String>, CatDbError> {
    let p = path.trim().trim_matches('/').to_ascii_lowercase();
    if p.is_empty() {
        return Err(CatDbError("bad_category"));
    }
    let segs: Vec<String> = p.split('/').map(str::to_string).collect();
    if segs.len() > MAX_DEPTH {
        return Err(CatDbError("category_too_deep"));
    }
    for s in &segs {
        if s.is_empty()
            || s.len() > MAX_SEGMENT
            || !s
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        {
            return Err(CatDbError("bad_category"));
        }
    }
    Ok(segs)
}

pub(crate) fn check_text(text: &str, max: usize) -> Result<(), CatDbError> {
    if text.trim().is_empty() {
        return Err(CatDbError("empty_text"));
    }
    if text.len() > max {
        return Err(CatDbError("text_too_large"));
    }
    if text.contains('\0') {
        return Err(CatDbError("bad_text"));
    }
    Ok(())
}

pub(crate) fn check_label(s: &str, max: usize) -> Result<String, CatDbError> {
    let s = s.trim();
    if s.len() > max || s.chars().any(char::is_control) {
        return Err(CatDbError("bad_label"));
    }
    Ok(s.to_string())
}

/// Whether a passage whose source label is `label` came from `source`: the same label, or one of the parts
/// `source#part-N` that a long document is taught in.
pub fn is_from(label: &str, source: &str) -> bool {
    label
        .strip_prefix(source.trim())
        .is_some_and(|rest| rest.is_empty() || rest.starts_with("#part-"))
}

pub(crate) fn truncate_chars(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", &s[..i]),
        None => s.to_string(),
    }
}

/// An open catdb database.
pub struct CatDb {
    con: Connection,
    path: PathBuf,
}

/// The number in front of passage `i` (from 0) of a context block: `[K1]`, `[K2]`, … The passages of an NXDB store are
/// `[1]`, `[2]`, …, and one prompt can hold both, so an answer that cites `[1]` always means the store.
pub fn passage_mark(i: usize) -> String {
    format!("[K{}]", i + 1)
}

impl CatDb {
    /// Opens (creating when missing) the catdb file at `path`.
    ///
    /// Errors: `not_a_file` for a symlink or non-regular file, `not_catdb` for a SQLite file of
    /// another kind, `io` / `store` for I/O and SQLite failures.
    ///
    /// Security: the file is created owner-only (0600) before SQLite opens it (CWE-732); links are
    /// refused (CWE-59); `trusted_schema=OFF` stops a crafted file's schema from calling functions.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CatDbError> {
        let path = path.as_ref().to_path_buf();
        match std::fs::symlink_metadata(&path) {
            Ok(m) if !m.file_type().is_file() => return Err(CatDbError("not_a_file")),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut o = std::fs::OpenOptions::new();
                o.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    // SECURITY: owner-only from the first byte (CWE-732, NIST AC-3).
                    o.mode(0o600);
                }
                o.open(&path).map_err(|_| CatDbError("io"))?;
            }
            Err(_) => return Err(CatDbError("io")),
        }
        let con = Connection::open(&path).map_err(sq)?;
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
            Some(KIND) => {}
            // SECURITY: never adopt someone else's database (CWE-436): only an empty file becomes a catdb.
            None if has_tables == 0 => {}
            _ => return Err(CatDbError("not_catdb")),
        }
        con.execute_batch(SCHEMA).map_err(sq)?;
        con.execute(
            "INSERT OR IGNORE INTO meta(key, value) VALUES ('kind', ?1)",
            params![KIND],
        )
        .map_err(sq)?;
        con.execute(
            "INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', '1')",
            [],
        )
        .map_err(sq)?;
        Ok(Self { con, path })
    }

    /// Read access to the connection for crate-internal readers (the `.dbrt` exporter). Only
    /// fixed, parameter-bound SELECTs are run through it (CWE-89).
    pub(crate) fn conn(&self) -> &Connection {
        &self.con
    }

    /// Path of the database file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Binds this database to a model name (the model whose chats get its context), or clears it.
    pub fn set_bound_model(&self, model: Option<&str>) -> Result<(), CatDbError> {
        match model {
            Some(m) => {
                let m = check_label(m, 256)?;
                if m.is_empty() {
                    return Err(CatDbError("bad_label"));
                }
                self.con
                    .execute("INSERT INTO meta(key, value) VALUES ('bound_model', ?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value", params![m])
                    .map_err(sq)?;
            }
            None => {
                self.con
                    .execute("DELETE FROM meta WHERE key='bound_model'", [])
                    .map_err(sq)?;
            }
        }
        Ok(())
    }

    /// The bound model name, if any.
    pub fn bound_model(&self) -> Result<Option<String>, CatDbError> {
        self.con
            .query_row("SELECT value FROM meta WHERE key='bound_model'", [], |r| {
                r.get(0)
            })
            .optional()
            .map_err(sq)
    }

    fn node_count(&self) -> Result<i64, CatDbError> {
        self.con
            .query_row("SELECT COUNT(*) FROM node", [], |r| r.get(0))
            .map_err(sq)
    }

    /// Creates the category path (and missing parents). Returns the leaf node id.
    fn ensure_path(con: &Connection, segs: &[String]) -> Result<i64, CatDbError> {
        let mut parent = 1i64;
        let mut path = String::new();
        for (i, seg) in segs.iter().enumerate() {
            if !path.is_empty() {
                path.push('/');
            }
            path.push_str(seg);
            let found: Option<i64> = con
                .query_row("SELECT id FROM node WHERE path = ?1", params![path], |r| {
                    r.get(0)
                })
                .optional()
                .map_err(sq)?;
            parent = match found {
                Some(id) => id,
                None => {
                    let n: i64 = con
                        .query_row("SELECT COUNT(*) FROM node", [], |r| r.get(0))
                        .map_err(sq)?;
                    if n >= MAX_NODES {
                        return Err(CatDbError("too_many_categories"));
                    }
                    con.execute(
                        "INSERT INTO node(parent, name, path, depth) VALUES (?1, ?2, ?3, ?4)",
                        params![parent, seg, path, (i + 1) as i64],
                    )
                    .map_err(sq)?;
                    con.last_insert_rowid()
                }
            };
        }
        Ok(parent)
    }

    /// Adds a category (and its missing parents). Idempotent.
    pub fn add_category(&mut self, path: &str) -> Result<String, CatDbError> {
        let segs = parse_category(path)?;
        let tx = self.con.transaction().map_err(sq)?;
        Self::ensure_path(&tx, &segs)?;
        tx.commit().map_err(sq)?;
        Ok(segs.join("/"))
    }

    /// Lists every category with its counts, sorted by path.
    pub fn categories(&self) -> Result<Vec<CategoryInfo>, CatDbError> {
        let mut st = self
            .con
            .prepare("SELECT path, depth, docs, tokens FROM node WHERE id <> 1 ORDER BY path")
            .map_err(sq)?;
        let rows = st
            .query_map([], |r| {
                Ok(CategoryInfo {
                    path: r.get(0)?,
                    depth: r.get::<_, i64>(1)? as usize,
                    docs: r.get(2)?,
                    tokens: r.get(3)?,
                })
            })
            .map_err(sq)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(sq)
    }

    fn ancestors(con: &Connection, node: i64) -> Result<Vec<i64>, CatDbError> {
        let mut out = vec![node];
        let mut cur = node;
        // Depth is capped at MAX_DEPTH, so this loop is bounded even on a corrupted parent chain.
        for _ in 0..=MAX_DEPTH {
            let p: Option<i64> = con
                .query_row("SELECT parent FROM node WHERE id = ?1", params![cur], |r| {
                    r.get(0)
                })
                .map_err(sq)?;
            match p {
                Some(p) => {
                    out.push(p);
                    cur = p;
                }
                None => return Ok(out),
            }
        }
        Err(CatDbError("corrupt_tree"))
    }

    fn apply_counts(
        con: &Connection,
        nodes: &[i64],
        c: &BTreeMap<String, u32>,
        sign: i64,
    ) -> Result<(), CatDbError> {
        let total: i64 = c.values().map(|v| *v as i64).sum();
        let mut up = con
            .prepare_cached(
                "INSERT INTO node_token(node, token, count) VALUES (?1, ?2, ?3) \
                 ON CONFLICT(node, token) DO UPDATE SET count = count + excluded.count",
            )
            .map_err(sq)?;
        for &n in nodes {
            for (t, v) in c {
                up.execute(params![n, t, sign * (*v as i64)]).map_err(sq)?;
            }
            con.execute(
                "UPDATE node SET docs = docs + ?2, tokens = tokens + ?3 WHERE id = ?1",
                params![n, sign, sign * total],
            )
            .map_err(sq)?;
        }
        if sign < 0 {
            for &n in nodes {
                con.execute(
                    "DELETE FROM node_token WHERE node = ?1 AND count <= 0",
                    params![n],
                )
                .map_err(sq)?;
            }
        }
        Ok(())
    }

    /// Appends one row to the operation log and keeps it bounded (newest 1,000,000 rows, CWE-400).
    fn log_op(
        con: &Connection,
        op: &str,
        passage_id: i64,
        category: &str,
        sha: &str,
        tokens: i64,
    ) -> Result<(), CatDbError> {
        con.execute(
            "INSERT INTO op_log(at, op, passage_id, category, sha256, tokens) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![now_secs(), op, passage_id, category, sha, tokens],
        )
        .map_err(sq)?;
        let id = con.last_insert_rowid();
        if id % 1024 == 0 {
            con.execute("DELETE FROM op_log WHERE id <= ?1", params![id - 1_000_000])
                .map_err(sq)?;
        }
        Ok(())
    }

    /// The number for a new passage: one above every number this file has ever given.
    ///
    /// Lessons, votes, imported sessions, learned sites and people note passage numbers. SQLite alone would give the
    /// highest number again once its passage is forgotten, and a noted number would then mean another document.
    ///
    /// * `con`: the open transaction of the teach, so that the number and its passage are written together.
    /// * Errors: `too_many_passages` when no number is left, `store`.
    ///
    /// Security: CWE-672 / CWE-639 (no stale reference to somebody else's record), CWE-190 (checked sum, upper bound).
    fn new_passage_id(con: &Connection) -> Result<i64, CatDbError> {
        let noted: Option<String> = con
            .query_row(
                "SELECT value FROM meta WHERE key = ?1",
                params![LAST_PASSAGE_ID],
                |r| r.get(0),
            )
            .optional()
            .map_err(sq)?;
        let noted = match noted.and_then(|v| v.parse::<i64>().ok()) {
            Some(n) if n > 0 => n,
            // The first teach in a file of an older version (or a damaged note): the operation log still knows the
            // numbers of forgotten passages.
            _ => con
                .query_row("SELECT COALESCE(MAX(passage_id), 0) FROM op_log", [], |r| {
                    r.get(0)
                })
                .map_err(sq)?,
        };
        // An older version may have taught since the note was written, so the passages are asked as well.
        let used: i64 = con
            .query_row("SELECT COALESCE(MAX(id), 0) FROM passage", [], |r| r.get(0))
            .map_err(sq)?;
        let id = noted
            .max(used)
            .max(0)
            .checked_add(1)
            .filter(|n| *n <= MAX_PASSAGE_ID)
            .ok_or(CatDbError("too_many_passages"))?;
        con.execute(
            "INSERT INTO meta(key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![LAST_PASSAGE_ID, id.to_string()],
        )
        .map_err(sq)?;
        Ok(id)
    }

    /// Teaches one passage to a category (creating the category path when missing).
    ///
    /// * `category`: `a/b/c` (see [`parse_category`]).
    /// * `text`: the passage, 1..=[`MAX_TEXT_BYTES`] bytes.
    /// * `source`: where it came from (link, file name, `chat`), at most [`MAX_SOURCE_LEN`].
    ///
    /// The same text taught twice to the same category changes nothing (`new: false`), except that a text which only a
    /// vote had taught takes the new source.
    pub fn teach(
        &mut self,
        category: &str,
        text: &str,
        source: &str,
    ) -> Result<TeachOutcome, CatDbError> {
        let segs = parse_category(category)?;
        check_text(text, MAX_TEXT_BYTES)?;
        let source = check_label(source, MAX_SOURCE_LEN)?;
        let c = counts(&tokenize(text));
        if c.is_empty() {
            return Err(CatDbError("no_tokens"));
        }
        let total: u64 = c.values().map(|v| *v as u64).sum();
        let sha = hex::encode(Sha256::digest(text.as_bytes()));
        let tx = self.con.transaction().map_err(sq)?;
        let node = Self::ensure_path(&tx, &segs)?;
        let existing: Option<i64> = tx
            .query_row(
                "SELECT id FROM passage WHERE node = ?1 AND sha256 = ?2",
                params![node, sha],
                |r| r.get(0),
            )
            .optional()
            .map_err(sq)?;
        if let Some(id) = existing {
            // SECURITY: a text that only a vote had taught belongs to whoever teaches it now, so undoing that vote does
            // not remove it (CWE-639). A vote on a text that is there already never takes it over.
            if source != crate::feedback::FEEDBACK_SOURCE {
                tx.execute(
                    "UPDATE passage SET source = ?2 WHERE id = ?1 AND source = ?3",
                    params![id, source, crate::feedback::FEEDBACK_SOURCE],
                )
                .map_err(sq)?;
            }
            tx.commit().map_err(sq)?;
            return Ok(TeachOutcome {
                passage_id: id,
                category: segs.join("/"),
                new: false,
                tokens: total,
            });
        }
        let n: i64 = tx
            .query_row("SELECT COUNT(*) FROM passage", [], |r| r.get(0))
            .map_err(sq)?;
        if n >= MAX_PASSAGES {
            return Err(CatDbError("too_many_passages"));
        }
        let counts_json = serde_json::to_string(&c).map_err(|_| CatDbError("encode"))?;
        let id = Self::new_passage_id(&tx)?;
        tx.execute(
            "INSERT INTO passage(id, node, sha256, source, text, counts, added_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![id, node, sha, source, text, counts_json, now_secs()],
        )
        .map_err(sq)?;
        tx.execute(
            "INSERT INTO passage_fts(rowid, text) VALUES (?1, ?2)",
            params![id, text],
        )
        .map_err(sq)?;
        let nodes = Self::ancestors(&tx, node)?;
        Self::apply_counts(&tx, &nodes, &c, 1)?;
        // LRN-11 time travel: append-only operation log (metadata only, never the text).
        Self::log_op(&tx, "teach", id, &segs.join("/"), &sha, total as i64)?;
        tx.commit().map_err(sq)?;
        Ok(TeachOutcome {
            passage_id: id,
            category: segs.join("/"),
            new: true,
            tokens: total,
        })
    }

    /// Forgets one passage exactly: its counts leave its category and every ancestor, its text
    /// leaves the passage table and the FTS index (overwritten on disk: `secure_delete`).
    /// Returns the category it was in. Research rows pointing at it keep the link but lose the text.
    pub fn forget(&mut self, passage_id: i64) -> Result<String, CatDbError> {
        self.forget_checked(passage_id, None)
    }

    /// [`CatDb::forget`], only when the passage came from `source`: taught with that very source, or as one of the parts
    /// `source#part-N` of a long document.
    ///
    /// For the parts of the program that keep the number of a passage they taught (lessons, votes, imported sessions,
    /// remembered links, learned sites). The passage behind the number may belong to somebody else: a person can forget
    /// it by hand (older versions then gave the number again), and a text that was there before is not taught twice.
    ///
    /// Errors: as [`CatDb::forget`]; `not_found` also when the passage has another source, which then stays.
    ///
    /// Security: CWE-639 (a stored number is no proof of ownership), CWE-672, NIST AC-6.
    pub fn forget_from(&mut self, passage_id: i64, source: &str) -> Result<String, CatDbError> {
        self.forget_checked(passage_id, Some(source))
    }

    /// The work of [`CatDb::forget`] and [`CatDb::forget_from`]; the source is checked in the same transaction (CWE-367).
    fn forget_checked(
        &mut self,
        passage_id: i64,
        source: Option<&str>,
    ) -> Result<String, CatDbError> {
        let tx = self.con.transaction().map_err(sq)?;
        let row: Option<(i64, String, String, String)> = tx
            .query_row(
                "SELECT node, text, counts, source FROM passage WHERE id = ?1",
                params![passage_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(sq)?;
        let (node, text, stored, from) = row.ok_or(CatDbError("not_found"))?;
        // SECURITY: the caller's own passages only (CWE-639).
        if source.is_some_and(|s| !is_from(&from, s)) {
            return Err(CatDbError("not_found"));
        }
        let stored: BTreeMap<String, u32> =
            serde_json::from_str(&stored).map_err(|_| CatDbError("corrupt_passage"))?;
        // SECURITY: subtract only counts that match the passage text itself, so a tampered `counts`
        // column cannot drain other categories' counts (NIST SI-10).
        if stored != counts(&tokenize(&text)) {
            return Err(CatDbError("corrupt_passage"));
        }
        let path: String = tx
            .query_row("SELECT path FROM node WHERE id = ?1", params![node], |r| {
                r.get(0)
            })
            .map_err(sq)?;
        let nodes = Self::ancestors(&tx, node)?;
        Self::apply_counts(&tx, &nodes, &stored, -1)?;
        tx.execute(
            "DELETE FROM passage_fts WHERE rowid = ?1",
            params![passage_id],
        )
        .map_err(sq)?;
        tx.execute("DELETE FROM passage WHERE id = ?1", params![passage_id])
            .map_err(sq)?;
        let sha = hex::encode(Sha256::digest(text.as_bytes()));
        let total: i64 = stored.values().map(|v| *v as i64).sum();
        Self::log_op(&tx, "forget", passage_id, &path, &sha, total)?;
        tx.commit().map_err(sq)?;
        Ok(path)
    }

    /// Removes the category `path` and its sub-categories when none of them holds a passage, then
    /// removes each now-empty parent (no passages, no other sub-categories) up to the top. Used after
    /// a learned site is forgotten, so its empty `web/<host>/...` categories do not linger (SL-PC-7).
    /// Returns the removed paths, deepest first; an unknown or non-empty `path` removes nothing.
    ///
    /// Security: `path` goes through [`parse_category`] (CWE-20) and every value is a bound
    /// parameter (CWE-89). A category is removed only when its subtree has zero passages, checked
    /// against the `passage` table itself, not only the cached `docs` count, so a damaged count can
    /// never delete taught text (fail closed, NIST SI-10). The walk is bounded by `MAX_NODES` and
    /// `MAX_DEPTH` (CWE-400) and runs in one transaction (no half-pruned tree).
    pub fn prune_empty(&mut self, path: &str) -> Result<Vec<String>, CatDbError> {
        let segs = parse_category(path)?;
        let tx = self.con.transaction().map_err(sq)?;
        let start: Option<i64> = tx
            .query_row(
                "SELECT id FROM node WHERE path = ?1",
                params![segs.join("/")],
                |r| r.get(0),
            )
            .optional()
            .map_err(sq)?;
        let Some(start) = start else {
            return Ok(Vec::new());
        };
        // Collect the subtree breadth first (parents before children).
        let mut sub = vec![start];
        let mut i = 0;
        while i < sub.len() {
            if sub.len() as i64 > MAX_NODES {
                return Err(CatDbError("corrupt_tree"));
            }
            let mut st = tx
                .prepare_cached("SELECT id FROM node WHERE parent = ?1")
                .map_err(sq)?;
            let kids = st
                .query_map(params![sub[i]], |r| r.get::<_, i64>(0))
                .map_err(sq)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(sq)?;
            sub.extend(kids);
            i += 1;
        }
        let has_passages = |con: &Connection, id: i64| -> Result<bool, CatDbError> {
            con.query_row(
                "SELECT EXISTS(SELECT 1 FROM passage WHERE node = ?1)",
                params![id],
                |r| r.get::<_, bool>(0),
            )
            .map_err(sq)
        };
        // SECURITY: any passage anywhere in the subtree keeps the whole subtree (fail closed).
        for &id in &sub {
            if has_passages(&tx, id)? {
                return Ok(Vec::new());
            }
        }
        // The parent chain is read before any delete (the start node goes first).
        let chain = Self::ancestors(&tx, start)?;
        let mut removed = Vec::new();
        let delete =
            |con: &Connection, id: i64, removed: &mut Vec<String>| -> Result<(), CatDbError> {
                let p: String = con
                    .query_row("SELECT path FROM node WHERE id = ?1", params![id], |r| {
                        r.get(0)
                    })
                    .map_err(sq)?;
                con.execute("DELETE FROM node_token WHERE node = ?1", params![id])
                    .map_err(sq)?;
                con.execute("DELETE FROM node WHERE id = ?1", params![id])
                    .map_err(sq)?;
                removed.push(p);
                Ok(())
            };
        // Children before parents.
        for &id in sub.iter().rev() {
            delete(&tx, id, &mut removed)?;
        }
        // Walk up: drop each parent left with no passages and no sub-categories (never the root).
        for &id in chain.iter().skip(1) {
            if id == 1 {
                break;
            }
            let kids: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM node WHERE parent = ?1",
                    params![id],
                    |r| r.get(0),
                )
                .map_err(sq)?;
            if kids > 0 || has_passages(&tx, id)? {
                break;
            }
            delete(&tx, id, &mut removed)?;
        }
        tx.commit().map_err(sq)?;
        Ok(removed)
    }

    /// One passage's category, source label and full text (used by site-learning exports).
    /// Errors: `not_found`.
    pub fn passage_text(&self, id: i64) -> Result<(String, String, String), CatDbError> {
        self.con
            .query_row(
                "SELECT n.path, p.source, p.text FROM passage p JOIN node n ON n.id = p.node WHERE p.id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(sq)?
            .ok_or(CatDbError("not_found"))
    }

    /// Lists passages, newest first, optionally inside one category subtree.
    pub fn passages(
        &self,
        category: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<PassageInfo>, CatDbError> {
        let prefix = match category {
            Some(c) => parse_category(c)?.join("/"),
            None => String::new(),
        };
        let limit = limit.clamp(1, 500) as i64;
        let offset = offset.min(10_000_000) as i64;
        let mut st = self
            .con
            .prepare(
                "SELECT p.id, n.path, p.source, substr(p.text, 1, 200), p.added_at FROM passage p JOIN node n ON n.id = p.node \
                 WHERE ?1 = '' OR n.path = ?1 OR substr(n.path, 1, length(?1) + 1) = ?1 || '/' \
                 ORDER BY p.id DESC LIMIT ?2 OFFSET ?3",
            )
            .map_err(sq)?;
        let rows = st
            .query_map(params![prefix, limit, offset], |r| {
                Ok(PassageInfo {
                    id: r.get(0)?,
                    category: r.get(1)?,
                    source: r.get(2)?,
                    preview: r.get(3)?,
                    added_at: r.get(4)?,
                })
            })
            .map_err(sq)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(sq)
    }

    /// Routes a prompt down the category tree (beam search over per-level choices).
    ///
    /// At each node the children compete by multinomial naive Bayes with Laplace smoothing:
    /// `ln P(child) + sum_t q_t ln((n_child,t + 1) / (N_child + V))`, normalised over the siblings,
    /// where `q_t` are the prompt's token counts and only rows for the prompt's own tokens are read.
    pub fn classify(&self, prompt: &str, beam: usize) -> Result<Classification, CatDbError> {
        check_text(prompt, MAX_PROMPT_BYTES)?;
        let beam = beam.clamp(1, MAX_BEAM);
        let q = top_tokens(&counts(&tokenize(prompt)), MAX_QUERY_TOKENS);
        let q_json = serde_json::to_string(&q.iter().map(|(t, _)| t.as_str()).collect::<Vec<_>>())
            .map_err(|_| CatDbError("encode"))?;
        let vocab: i64 = self
            .con
            .query_row("SELECT COUNT(*) FROM node_token WHERE node = 1", [], |r| {
                r.get(0)
            })
            .map_err(sq)?;
        let known: i64 = self
            .con
            .query_row(
                "SELECT COUNT(*) FROM node_token WHERE node = 1 AND token IN (SELECT value FROM json_each(?1))",
                params![q_json],
                |r| r.get(0),
            )
            .map_err(sq)?;
        let v = vocab.max(1) as f64;
        let qmap: BTreeMap<&str, f64> = q.iter().map(|(t, c)| (t.as_str(), *c as f64)).collect();
        let mut children_st = self
            .con
            .prepare_cached(
                "SELECT id, path, docs, tokens FROM node WHERE parent = ?1 AND docs > 0",
            )
            .map_err(sq)?;
        let mut counts_st = self
            .con
            .prepare_cached("SELECT token, count FROM node_token WHERE node = ?1 AND token IN (SELECT value FROM json_each(?2))")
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
        // A tree with no taught category answers with no path rather than the root.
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

    pub(crate) fn search(
        &self,
        query: &str,
        prefix: &str,
        limit: usize,
        exclude: &[i64],
    ) -> Result<Vec<ContextPassage>, CatDbError> {
        let ex_json = serde_json::to_string(exclude).map_err(|_| CatDbError("encode"))?;
        let mut st = self
            .con
            .prepare_cached(
                "SELECT p.id, n.path, p.source, bm25(passage_fts) AS s, p.text \
                 FROM passage_fts JOIN passage p ON p.id = passage_fts.rowid JOIN node n ON n.id = p.node \
                 WHERE passage_fts MATCH ?1 \
                   AND (?2 = '' OR n.path = ?2 OR substr(n.path, 1, length(?2) + 1) = ?2 || '/') \
                   AND p.id NOT IN (SELECT value FROM json_each(?3)) \
                 ORDER BY s LIMIT ?4",
            )
            .map_err(sq)?;
        let scope = if prefix.is_empty() {
            "global"
        } else {
            "category"
        };
        let rows = st
            .query_map(params![query, prefix, ex_json, limit as i64], |r| {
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

    /// Best passages of the whole store by BM25. The inner query sorts ids and scores alone, so the
    /// text of a passage that is not returned is never read.
    pub(crate) fn search_all(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ContextPassage>, CatDbError> {
        // SECURITY: both values are bound; `query` is built from alphanumeric tokens by `fts_query` (CWE-89, CWE-74).
        let mut st = self
            .con
            .prepare_cached(
                "SELECT p.id, n.path, p.source, m.s, p.text \
                 FROM (SELECT rowid AS id, rank AS s FROM passage_fts WHERE passage_fts MATCH ?1 \
                       ORDER BY rank LIMIT ?2) AS m \
                 JOIN passage p ON p.id = m.id JOIN node n ON n.id = p.node ORDER BY m.s, p.id",
            )
            .map_err(sq)?;
        let rows = st
            .query_map(params![query, limit as i64], |r| {
                Ok(ContextPassage {
                    id: r.get(0)?,
                    category: r.get(1)?,
                    source: r.get(2)?,
                    score: r.get(3)?,
                    scope: "global",
                    text: r.get(4)?,
                })
            })
            .map_err(sq)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(sq)
    }

    /// Fills the slots from the routed categories in order of their probability, then from the whole store.
    pub(crate) fn pick_route_first(
        &self,
        query: &str,
        k: usize,
        routing: &Classification,
    ) -> Result<Vec<ContextPassage>, CatDbError> {
        let mut chosen: Vec<ContextPassage> = Vec::new();
        // Only routes with a real share of the probability are searched; the best one always is.
        for (i, r) in routing.paths.iter().enumerate() {
            if chosen.len() >= k || (i > 0 && r.prob < 0.05) {
                break;
            }
            let ex: Vec<i64> = chosen.iter().map(|p| p.id).collect();
            chosen.extend(self.search(query, &r.category, k - chosen.len(), &ex)?);
        }
        if chosen.len() < k {
            let ex: Vec<i64> = chosen.iter().map(|p| p.id).collect();
            chosen.extend(self.search(query, "", k - chosen.len(), &ex)?);
        }
        Ok(chosen)
    }

    /// Ranks the best passages of the whole store by BM25 times `1 + weight * prob` of their category.
    pub(crate) fn pick_blended(
        &self,
        query: &str,
        k: usize,
        routing: &Classification,
        weight: f64,
    ) -> Result<Vec<ContextPassage>, CatDbError> {
        check_route_weight(weight)?;
        let mut pool = self.search_all(query, (k * 4).max(32))?;
        weigh_by_route(&mut pool, routing, weight);
        pool.sort_by(|a, b| a.score.total_cmp(&b.score).then(a.id.cmp(&b.id)));
        pool.truncate(k);
        Ok(pool)
    }

    /// Routes the prompt, ranks the best passages of the whole store with the route as a hint
    /// ([`crate::routing::RoutingMode::Blended`] at [`DEFAULT_ROUTE_WEIGHT`]), and writes the top `k`
    /// into one context block of at
    /// most `max_chars` characters.
    pub fn context(
        &self,
        prompt: &str,
        k: usize,
        max_chars: usize,
        beam: usize,
    ) -> Result<ContextResult, CatDbError> {
        let routing = self.classify(prompt, beam)?;
        let k = k.clamp(1, MAX_K);
        let max_chars = max_chars.clamp(200, MAX_CONTEXT_CHARS);
        let toks: Vec<String> = top_tokens(&counts(&tokenize(prompt)), MAX_SEARCH_TOKENS)
            .into_iter()
            .map(|(t, _)| t)
            .collect();
        let Some(query) = fts_query(&toks) else {
            return Ok(ContextResult {
                routing,
                passages: Vec::new(),
                block: String::new(),
            });
        };
        // SECURITY: one place writes stored text into a prompt, as data (OWASP LLM01).
        let chosen = self.pick_blended(&query, k, &routing, DEFAULT_ROUTE_WEIGHT)?;
        Ok(format_context_block(routing, chosen, max_chars))
    }

    /// Looks a link up in the research cache. A fresh hit means: do not fetch it again.
    pub fn research_lookup(&self, url: &str) -> Result<ResearchLookup, CatDbError> {
        let norm = normalize_url(url)?;
        let key = url_key(&norm);
        let row: Option<(String, String, Option<i64>, i64, Option<i64>, i64)> = self
            .con
            .query_row(
                "SELECT title, content_sha256, passage, fetched_at, expires_at, hits FROM research WHERE url_key = ?1",
                params![key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()
            .map_err(sq)?;
        let Some((title, content_sha256, passage, fetched_at, expires_at, hits)) = row else {
            return Ok(ResearchLookup::Missing { url: norm });
        };
        if expires_at.is_some_and(|e| e <= now_secs()) {
            return Ok(ResearchLookup::Stale {
                url: norm,
                fetched_at,
            });
        }
        let (category, text) = match passage {
            Some(pid) => self
                .con
                .query_row(
                    "SELECT n.path, p.text FROM passage p JOIN node n ON n.id = p.node WHERE p.id = ?1",
                    params![pid],
                    |r| Ok((Some(r.get::<_, String>(0)?), Some(r.get::<_, String>(1)?))),
                )
                .optional()
                .map_err(sq)?
                .unwrap_or((None, None)),
            None => (None, None),
        };
        self.con
            .execute(
                "UPDATE research SET hits = hits + 1 WHERE url_key = ?1",
                params![key],
            )
            .map_err(sq)?;
        Ok(ResearchLookup::Fresh {
            url: norm,
            title,
            category,
            text,
            content_sha256,
            fetched_at,
            expires_at,
            hits: hits + 1,
        })
    }

    /// Stores what was read from a link and learns it into `category` (self-training while
    /// researching). If the link was cached with different content, the old passage is forgotten
    /// first, so the store holds one current copy per link.
    ///
    /// * `ttl_days`: `None` or `0` = never stale; otherwise 1..=[`MAX_TTL_DAYS`].
    /// * Errors: `url_credentials` for a link that lets its holder in, the codes of [`CatDb::teach`], `bad_url`,
    ///   `bad_label`, `bad_ttl`.
    ///
    /// Security: links are kept in clear, listed, and shown to models as sources, so a link with a user name and
    /// password, a token, a key or a signature is refused before anything is written (CWE-522, CWE-598). Best effort:
    /// a secret in the path is not seen. Links that an older version stored can still be looked up.
    pub fn research_remember(
        &mut self,
        url: &str,
        title: &str,
        content: &str,
        category: &str,
        ttl_days: Option<u32>,
    ) -> Result<TeachOutcome, CatDbError> {
        let norm = normalize_url(url)?;
        // SECURITY: the same check as an NXDB store makes; only the fixed code leaves, never the link (CWE-522, CWE-532).
        if nexus_nxdb::store::link_secret(&norm).is_some() {
            return Err(CatDbError("url_credentials"));
        }
        let key = url_key(&norm);
        let title = truncate_chars(&check_label(title, MAX_TITLE_LEN * 4)?, MAX_TITLE_LEN);
        if ttl_days.is_some_and(|d| d > MAX_TTL_DAYS) {
            return Err(CatDbError("bad_ttl"));
        }
        check_text(content, MAX_TEXT_BYTES)?;
        let sha = hex::encode(Sha256::digest(content.as_bytes()));
        let old: Option<(String, Option<i64>)> = self
            .con
            .query_row(
                "SELECT content_sha256, passage FROM research WHERE url_key = ?1",
                params![key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(sq)?;
        if let Some((old_sha, Some(pid))) = &old {
            if *old_sha != sha {
                // A changed page replaces its old copy. A passage that was forgotten in between, or that is somebody
                // else's text which the page happened to repeat, is left alone.
                match self.forget_from(*pid, &norm) {
                    Ok(_) | Err(CatDbError("not_found")) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        let out = self.teach(category, content, &norm)?;
        let now = now_secs();
        let expires = match ttl_days {
            Some(d) if d > 0 => Some(now + d as i64 * 86_400),
            _ => None,
        };
        self.con
            .execute(
                "INSERT INTO research(url_key, url, title, content_sha256, passage, fetched_at, expires_at, hits) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0) \
                 ON CONFLICT(url_key) DO UPDATE SET title=excluded.title, content_sha256=excluded.content_sha256, \
                 passage=excluded.passage, fetched_at=excluded.fetched_at, expires_at=excluded.expires_at",
                params![key, norm, title, sha, out.passage_id, now, expires],
            )
            .map_err(sq)?;
        Ok(out)
    }

    /// Counts and sizes.
    pub fn stats(&self) -> Result<Stats, CatDbError> {
        let one = |sql: &str| -> Result<i64, CatDbError> {
            self.con.query_row(sql, [], |r| r.get(0)).map_err(sq)
        };
        Ok(Stats {
            kind: KIND,
            categories: self.node_count()? - 1,
            passages: one("SELECT COUNT(*) FROM passage")?,
            vocabulary: one("SELECT COUNT(*) FROM node_token WHERE node = 1")?,
            research_entries: one("SELECT COUNT(*) FROM research")?,
            bound_model: self.bound_model()?,
            file_bytes: std::fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0),
        })
    }
}
