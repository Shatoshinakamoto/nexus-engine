//! File: crates/nexus-catdb/src/memory.rs
//!
//! Security references in this file: CWE-532, CWE-200, CWE-20, CWE-400, CWE-770, CWE-89, CWE-74, CWE-362 (cited in the comments below).
//!
//! Purpose: NTI-58 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md). The **agent memory contract**: the four tools
//! that Agency agents with a "Memory Integration" section expect from an MCP memory server (`remember`, `recall`,
//! `rollback`, `search`; agency-agents `integrations/mcp-memory/README.md` and `examples/workflow-with-memory.md`),
//! stored inside a catdb file so the same database that holds lessons and routed context also holds agent
//! deliverables, hand-offs and checkpoints.
//!
//! Model: a memory lives in a **slot** (`key`, e.g. `retroboard/api-spec`). Every `remember` into a slot appends a
//! new **version** (a row id that only grows); the slot's head points at its current version. `rollback` never
//! deletes anything: it appends a version that copies an earlier one (by version id, by tag such as `known-good`,
//! or simply the version before the current one) and moves the head there, so a rollback can itself be rolled
//! back and the full history stays auditable.
//!
//! Inputs and trust boundaries: every text, tag, key and agent label comes from an MCP client driven by a MODEL
//! (untrusted; it may carry secrets pasted from tool output or prompt-injection text from pages). Text is scrubbed
//! of secrets before storage (the LRN-1 scrubber), length-capped and stored as data; recall/search results are
//! labelled as reference data written by agents. Nothing here executes stored text.
//!
//! Security controls: CWE-532 / CWE-200 (secret scrubbing before storage; the number of redactions is returned so
//! the agent knows), CWE-20 (allow-listed key, tag and agent syntax), CWE-400 / CWE-770 (text, tag, result and
//! row caps; a full store refuses new writes rather than silently evicting history a rollback may need), CWE-89
//! (bound parameters only), CWE-74 (FTS5 MATCH built only from allow-listed tokens via `text::fts_query`),
//! CWE-362 (each write is one IMMEDIATE transaction, so two agents writing one slot cannot lose a version),
//! NIST AU-10 (append-only versions with a SHA-256 of each text). Write tools are offered only with
//! `--allow-write` (see `mcp.rs`, NIST AC-6). Following these controls does not by itself make a system
//! compliant with any standard; that needs assessment.
//!
//! Dependencies: rusqlite (FTS5, workspace pin), sha2, hex, serde, serde_json (workspace pins); crate::lessons::scrub.

use rusqlite::{params, OptionalExtension};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::db::CatDb;
use crate::lessons::scrub;
use crate::text::{counts, fts_query, tokenize, top_tokens};
use crate::CatDbError;

/// Longest stored memory text in bytes (after scrubbing). A deliverable such as an API spec fits; a whole
/// repository does not (CWE-400).
pub const MAX_MEMORY_TEXT_BYTES: usize = 32 * 1024;
/// Most tags on one memory.
pub const MAX_TAGS: usize = 16;
/// Most memory versions kept in one database; beyond it `remember` refuses with `memory_full`.
pub const MAX_MEMORY_ROWS: i64 = 50_000;
/// Most results from one recall or search.
pub const MAX_RESULTS: usize = 50;
/// Most query tokens used for ranking.
const MAX_QUERY_TOKENS: usize = 24;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS memory(
  version INTEGER PRIMARY KEY,
  slot TEXT NOT NULL,
  kind TEXT NOT NULL,
  restores INTEGER,
  text TEXT NOT NULL,
  tags TEXT NOT NULL,
  agent TEXT,
  sha TEXT NOT NULL,
  at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS memory_slot ON memory(slot, version);
CREATE TABLE IF NOT EXISTS memory_head(slot TEXT PRIMARY KEY, version INTEGER NOT NULL);
CREATE VIRTUAL TABLE IF NOT EXISTS memory_fts USING fts5(text, tags, tokenize='unicode61');
";

fn sq(_: rusqlite::Error) -> CatDbError {
    CatDbError("store")
}

/// One stored memory version, as returned to agents.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Memory {
    /// The slot (`key`) it belongs to.
    pub key: String,
    /// Its version id (grows across the whole store).
    pub version: i64,
    /// `remember` or `rollback`.
    pub kind: String,
    /// For a rollback: the version whose text it restored.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restores: Option<i64>,
    /// Whether this version is the slot's current one.
    pub current: bool,
    /// The stored (scrubbed) text.
    pub text: String,
    /// Tags, lower case, sorted.
    pub tags: Vec<String>,
    /// The agent label given when it was written, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// Unix seconds.
    pub at: i64,
}

/// What `remember` or `rollback` did.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct MemoryWrite {
    /// The slot written.
    pub key: String,
    /// The new current version.
    pub version: i64,
    /// The version that was current before (None for a new slot).
    pub previous: Option<i64>,
    /// For a rollback: the version restored.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restores: Option<i64>,
    /// How many secret-looking values were replaced by `<redacted>` before storage.
    pub redacted: usize,
}

/// Where a rollback goes.
#[derive(Debug, Clone, PartialEq)]
pub enum RollbackTarget {
    /// The version before the current one (by content: a rollback of a rollback goes further back).
    Previous,
    /// A named version of the same slot.
    Version(i64),
    /// The newest earlier version of the slot that carries this tag (e.g. `known-good`, `checkpoint`).
    Tag(String),
}

/// Checks a slot key: 1-128 of `[a-z0-9_./-]`, starting with a letter or digit, no `..` (CWE-20).
pub fn check_key(k: &str) -> Result<(), CatDbError> {
    let ok = !k.is_empty()
        && k.len() <= 128
        && k.as_bytes()[0].is_ascii_alphanumeric()
        && !k.contains("..")
        && k.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'/' | b'-')
        });
    if ok {
        Ok(())
    } else {
        Err(CatDbError("bad_key"))
    }
}

/// Normalises and checks one tag: lower-cased, 1-48 of `[a-z0-9_.-]`, starting with a letter or digit.
fn norm_tag(t: &str) -> Result<String, CatDbError> {
    let t = t.trim().to_ascii_lowercase();
    let ok = !t.is_empty()
        && t.len() <= 48
        && t.as_bytes()[0].is_ascii_alphanumeric()
        && t.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
        });
    if ok {
        Ok(t)
    } else {
        Err(CatDbError("bad_tag"))
    }
}

/// Normalises a tag list: checked, sorted, de-duplicated, at most [`MAX_TAGS`].
pub fn norm_tags(tags: &[String]) -> Result<Vec<String>, CatDbError> {
    let mut v = tags
        .iter()
        .map(|t| norm_tag(t))
        .collect::<Result<Vec<_>, _>>()?;
    v.sort();
    v.dedup();
    if v.len() > MAX_TAGS {
        return Err(CatDbError("too_many_tags"));
    }
    Ok(v)
}

/// Checks an agent label: 1-64 of `[A-Za-z0-9_. -]` (CWE-20, also keeps log lines single-line, CWE-117).
fn check_agent(a: &str) -> Result<(), CatDbError> {
    let ok = !a.is_empty()
        && a.len() <= 64
        && a.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b' ' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(CatDbError("bad_agent"))
    }
}

/// Builds the FTS5 query for free text (allow-listed tokens only, CWE-74).
fn query_of(q: &str) -> Option<String> {
    let toks: Vec<String> = top_tokens(&counts(&tokenize(q)), MAX_QUERY_TOKENS)
        .into_iter()
        .map(|(t, _)| t)
        .collect();
    fts_query(&toks)
}

/// Does the stored tag list hold every wanted tag?
fn has_all(stored: &[String], want: &[String]) -> bool {
    want.iter().all(|w| stored.iter().any(|s| s == w))
}

impl CatDb {
    fn memory_schema(&self) -> Result<(), CatDbError> {
        self.conn().execute_batch(SCHEMA).map_err(sq)
    }

    fn memory_row(&self, version: i64) -> Result<Option<Memory>, CatDbError> {
        self.conn()
            .query_row(
                "SELECT m.slot, m.version, m.kind, m.restores, m.text, m.tags, m.agent, m.at, \
                 (h.version = m.version) FROM memory m LEFT JOIN memory_head h ON h.slot = m.slot \
                 WHERE m.version = ?1",
                params![version],
                |r| {
                    let tags: String = r.get(5)?;
                    Ok(Memory {
                        key: r.get(0)?,
                        version: r.get(1)?,
                        kind: r.get(2)?,
                        restores: r.get(3)?,
                        text: r.get(4)?,
                        tags: serde_json::from_str(&tags).unwrap_or_default(),
                        agent: r.get(6)?,
                        at: r.get(7)?,
                        current: r.get::<_, Option<bool>>(8)?.unwrap_or(false),
                    })
                },
            )
            .optional()
            .map_err(sq)
    }

    /// Appends one version row and moves the slot head; the caller holds the write transaction.
    #[allow(clippy::too_many_arguments)]
    fn memory_append(
        &self,
        slot: &str,
        kind: &str,
        restores: Option<i64>,
        text: &str,
        tags: &[String],
        agent: Option<&str>,
        now: i64,
    ) -> Result<i64, CatDbError> {
        let tags_json = serde_json::to_string(tags).map_err(|_| CatDbError("encode"))?;
        // SECURITY: integrity record of exactly what was stored (NIST AU-10).
        let sha = hex::encode(Sha256::digest(text.as_bytes()));
        let c = self.conn();
        c.execute(
            "INSERT INTO memory(slot, kind, restores, text, tags, agent, sha, at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![slot, kind, restores, text, tags_json, agent, sha, now],
        )
        .map_err(sq)?;
        let v = c.last_insert_rowid();
        // Only `remember` rows are indexed for search, so a rollback copy does not show up twice.
        if kind == "remember" {
            c.execute(
                "INSERT INTO memory_fts(rowid, text, tags) VALUES (?1, ?2, ?3)",
                params![v, text, tags.join(" ")],
            )
            .map_err(sq)?;
        }
        c.execute(
            "INSERT INTO memory_head(slot, version) VALUES (?1, ?2) \
             ON CONFLICT(slot) DO UPDATE SET version = excluded.version",
            params![slot, v],
        )
        .map_err(sq)?;
        Ok(v)
    }

    fn memory_head(&self, slot: &str) -> Result<Option<i64>, CatDbError> {
        self.conn()
            .query_row(
                "SELECT version FROM memory_head WHERE slot = ?1",
                params![slot],
                |r| r.get(0),
            )
            .optional()
            .map_err(sq)
    }

    /// Stores a memory (`remember`).
    ///
    /// * `text`: the decision, deliverable or hand-off (scrubbed, at most [`MAX_MEMORY_TEXT_BYTES`]).
    /// * `tags`: e.g. agent name, project, topic, receiving agent ([`MAX_TAGS`], `[a-z0-9_.-]`).
    /// * `key`: the slot; reuse it to store a new version of the same deliverable. `None` makes a new slot
    ///   `note-<version>`.
    /// * `agent`: optional writer label.
    ///
    /// Errors: `empty_text`, `text_too_large`, `bad_key`, `bad_tag`, `too_many_tags`, `bad_agent`,
    /// `memory_full`, `store`.
    ///
    /// Security: the text is scrubbed of secrets BEFORE it reaches SQLite (CWE-532); the count is returned.
    pub fn memory_remember(
        &mut self,
        text: &str,
        tags: &[String],
        key: Option<&str>,
        agent: Option<&str>,
        now: i64,
    ) -> Result<MemoryWrite, CatDbError> {
        self.memory_schema()?;
        if text.trim().is_empty() {
            return Err(CatDbError("empty_text"));
        }
        // SECURITY: cap before scrubbing so a huge input cannot cost much work (CWE-400).
        if text.len() > MAX_MEMORY_TEXT_BYTES {
            return Err(CatDbError("text_too_large"));
        }
        let tags = norm_tags(tags)?;
        if let Some(k) = key {
            check_key(k)?;
        }
        if let Some(a) = agent {
            check_agent(a)?;
        }
        let clean = scrub(text);
        let redacted = clean
            .matches("<redacted")
            .count()
            .saturating_sub(text.matches("<redacted").count());
        // SECURITY: one IMMEDIATE transaction per write: the row cap, the append and the head move are atomic, so
        // two agents writing the same slot cannot lose a version (CWE-362).
        let tx = rusqlite::Transaction::new_unchecked(
            self.conn(),
            rusqlite::TransactionBehavior::Immediate,
        )
        .map_err(sq)?;
        let rows: i64 = self
            .conn()
            .query_row("SELECT COUNT(*) FROM memory", [], |r| r.get(0))
            .map_err(sq)?;
        if rows >= MAX_MEMORY_ROWS {
            // SECURITY: refuse instead of evicting: an evicted version could be the checkpoint a rollback needs.
            return Err(CatDbError("memory_full"));
        }
        let (slot, previous) = match key {
            Some(k) => (k.to_string(), self.memory_head(k)?),
            None => {
                let next: i64 = self
                    .conn()
                    .query_row(
                        "SELECT COALESCE(MAX(version), 0) + 1 FROM memory",
                        [],
                        |r| r.get(0),
                    )
                    .map_err(sq)?;
                (format!("note-{next}"), None)
            }
        };
        let version = self.memory_append(&slot, "remember", None, &clean, &tags, agent, now)?;
        tx.commit().map_err(sq)?;
        Ok(MemoryWrite {
            key: slot,
            version,
            previous,
            restores: None,
            redacted,
        })
    }

    /// Current memories (`recall`): the head version of every slot whose tags hold all of `tags`, ranked by `query`
    /// when one is given (FTS5 bm25 over text and tags), else newest first. At most `limit` (<= [`MAX_RESULTS`]).
    ///
    /// Errors: `bad_tag`, `too_many_tags`, `store`.
    pub fn memory_recall(
        &self,
        query: Option<&str>,
        tags: &[String],
        limit: usize,
    ) -> Result<Vec<Memory>, CatDbError> {
        self.memory_schema()?;
        let want = norm_tags(tags)?;
        let limit = limit.clamp(1, MAX_RESULTS);
        let versions = match query.and_then(query_of) {
            // Ranked: search every version, then map each hit to its slot's head (a hit on an old version still
            // finds the deliverable), keeping the best rank per slot.
            Some(q) => {
                let mut st = self
                    .conn()
                    .prepare(
                        "SELECT h.version FROM memory_fts f JOIN memory m ON m.version = f.rowid \
                         JOIN memory_head h ON h.slot = m.slot WHERE memory_fts MATCH ?1 \
                         ORDER BY bm25(memory_fts) LIMIT 2000",
                    )
                    .map_err(sq)?;
                let rows = st
                    .query_map(params![q], |r| r.get::<_, i64>(0))
                    .map_err(sq)?;
                let mut v = Vec::new();
                for r in rows {
                    let r = r.map_err(sq)?;
                    if !v.contains(&r) {
                        v.push(r);
                    }
                }
                v
            }
            None => {
                let mut st = self
                    .conn()
                    .prepare("SELECT version FROM memory_head ORDER BY version DESC LIMIT 20000")
                    .map_err(sq)?;
                let rows = st.query_map([], |r| r.get::<_, i64>(0)).map_err(sq)?;
                rows.collect::<Result<Vec<_>, _>>().map_err(sq)?
            }
        };
        let mut out = Vec::new();
        for v in versions {
            if out.len() >= limit {
                break;
            }
            if let Some(m) = self.memory_row(v)? {
                if has_all(&m.tags, &want) {
                    out.push(m);
                }
            }
        }
        Ok(out)
    }

    /// Searches every version, history included (`search`), ranked by `query`; each hit says whether it is still
    /// current. Errors: `empty_query` (no searchable words), `bad_tag`, `too_many_tags`, `store`.
    pub fn memory_search(
        &self,
        query: &str,
        tags: &[String],
        limit: usize,
    ) -> Result<Vec<Memory>, CatDbError> {
        self.memory_schema()?;
        let want = norm_tags(tags)?;
        let limit = limit.clamp(1, MAX_RESULTS);
        let q = query_of(query).ok_or(CatDbError("empty_query"))?;
        let mut st = self
            .conn()
            .prepare("SELECT rowid FROM memory_fts WHERE memory_fts MATCH ?1 ORDER BY bm25(memory_fts) LIMIT 2000")
            .map_err(sq)?;
        let ids = st
            .query_map(params![q], |r| r.get::<_, i64>(0))
            .map_err(sq)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sq)?;
        let mut out = Vec::new();
        for v in ids {
            if out.len() >= limit {
                break;
            }
            if let Some(m) = self.memory_row(v)? {
                if has_all(&m.tags, &want) {
                    out.push(m);
                }
            }
        }
        Ok(out)
    }

    /// Every version of one slot, newest first (for the CLI and for agents choosing a rollback target).
    /// Errors: `bad_key`, `not_found`, `store`.
    pub fn memory_history(&self, key: &str, limit: usize) -> Result<Vec<Memory>, CatDbError> {
        self.memory_schema()?;
        check_key(key)?;
        let mut st = self
            .conn()
            .prepare("SELECT version FROM memory WHERE slot = ?1 ORDER BY version DESC LIMIT ?2")
            .map_err(sq)?;
        let ids = st
            .query_map(params![key, limit.clamp(1, MAX_RESULTS) as i64], |r| {
                r.get::<_, i64>(0)
            })
            .map_err(sq)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sq)?;
        if ids.is_empty() {
            return Err(CatDbError("not_found"));
        }
        let mut out = Vec::new();
        for v in ids {
            out.extend(self.memory_row(v)?);
        }
        Ok(out)
    }

    /// Restores an earlier version of a slot (`rollback`) by appending a copy of it and moving the head there.
    /// Nothing is deleted, so the rollback itself can be rolled back.
    ///
    /// Errors: `bad_key`, `bad_tag`, `not_found` (no such slot), `bad_version` (not an earlier version of this
    /// slot), `nothing_to_roll_back`, `memory_full`, `store`.
    pub fn memory_rollback(
        &mut self,
        key: &str,
        target: &RollbackTarget,
        agent: Option<&str>,
        now: i64,
    ) -> Result<MemoryWrite, CatDbError> {
        self.memory_schema()?;
        check_key(key)?;
        if let Some(a) = agent {
            check_agent(a)?;
        }
        let tx = rusqlite::Transaction::new_unchecked(
            self.conn(),
            rusqlite::TransactionBehavior::Immediate,
        )
        .map_err(sq)?;
        let head = self.memory_head(key)?.ok_or(CatDbError("not_found"))?;
        let head_row = self.memory_row(head)?.ok_or(CatDbError("store"))?;
        // The content the head currently shows: a rollback row shows the version it restored.
        let shown = head_row.restores.unwrap_or(head);
        let restore: i64 = match target {
            RollbackTarget::Previous => self
                .conn()
                .query_row(
                    "SELECT MAX(version) FROM memory WHERE slot = ?1 AND kind = 'remember' AND version < ?2",
                    params![key, shown],
                    |r| r.get::<_, Option<i64>>(0),
                )
                .map_err(sq)?
                .ok_or(CatDbError("nothing_to_roll_back"))?,
            RollbackTarget::Version(v) => {
                let ok: i64 = self
                    .conn()
                    .query_row(
                        "SELECT COUNT(*) FROM memory WHERE slot = ?1 AND version = ?2 AND kind = 'remember'",
                        params![key, v],
                        |r| r.get(0),
                    )
                    .map_err(sq)?;
                if ok == 0 {
                    return Err(CatDbError("bad_version"));
                }
                *v
            }
            RollbackTarget::Tag(t) => {
                let t = norm_tag(t)?;
                let mut st = self
                    .conn()
                    .prepare(
                        "SELECT version, tags FROM memory WHERE slot = ?1 AND kind = 'remember' AND version < ?2 \
                         ORDER BY version DESC",
                    )
                    .map_err(sq)?;
                let rows = st
                    .query_map(params![key, shown], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
                    .map_err(sq)?;
                let mut found = None;
                for r in rows {
                    let (v, tj) = r.map_err(sq)?;
                    let tags: Vec<String> = serde_json::from_str(&tj).unwrap_or_default();
                    if tags.contains(&t) {
                        found = Some(v);
                        break;
                    }
                }
                found.ok_or(CatDbError("nothing_to_roll_back"))?
            }
        };
        if restore == shown {
            return Err(CatDbError("nothing_to_roll_back"));
        }
        let src = self.memory_row(restore)?.ok_or(CatDbError("store"))?;
        let rows: i64 = self
            .conn()
            .query_row("SELECT COUNT(*) FROM memory", [], |r| r.get(0))
            .map_err(sq)?;
        if rows >= MAX_MEMORY_ROWS {
            return Err(CatDbError("memory_full"));
        }
        let version = self.memory_append(
            key,
            "rollback",
            Some(restore),
            &src.text,
            &src.tags,
            agent,
            now,
        )?;
        tx.commit().map_err(sq)?;
        Ok(MemoryWrite {
            key: key.to_string(),
            version,
            previous: Some(head),
            restores: Some(restore),
            redacted: 0,
        })
    }

    /// Deletes every version of one slot (person only: the CLI, never an MCP tool, so a model cannot erase another
    /// agent's work). Returns how many versions were removed. `secure_delete` is on for catdb files, so the text
    /// is overwritten on disk (CWE-212). Errors: `bad_key`, `not_found`, `store`.
    pub fn memory_forget(&mut self, key: &str) -> Result<usize, CatDbError> {
        self.memory_schema()?;
        check_key(key)?;
        let tx = rusqlite::Transaction::new_unchecked(
            self.conn(),
            rusqlite::TransactionBehavior::Immediate,
        )
        .map_err(sq)?;
        let c = self.conn();
        c.execute(
            "DELETE FROM memory_fts WHERE rowid IN (SELECT version FROM memory WHERE slot = ?1)",
            params![key],
        )
        .map_err(sq)?;
        let n = c
            .execute("DELETE FROM memory WHERE slot = ?1", params![key])
            .map_err(sq)?;
        c.execute("DELETE FROM memory_head WHERE slot = ?1", params![key])
            .map_err(sq)?;
        if n == 0 {
            return Err(CatDbError("not_found"));
        }
        tx.commit().map_err(sq)?;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("catdb-memory-{}-{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join("t.catdb")
    }

    fn tags(t: &[&str]) -> Vec<String> {
        t.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn versions_rollback_by_previous_tag_and_version_and_rollback_of_rollback() {
        let mut db = CatDb::open(tmp("rb")).unwrap();
        let k = Some("retroboard/api-spec");
        let a = db
            .memory_remember("schema v1 boards cards", &tags(&["known-good"]), k, None, 1)
            .unwrap();
        let b = db
            .memory_remember("schema v2 boards cards votes", &tags(&[]), k, None, 2)
            .unwrap();
        let c = db
            .memory_remember("schema v3 broken", &tags(&[]), k, None, 3)
            .unwrap();
        assert_eq!(b.previous, Some(a.version));
        let r = db
            .memory_rollback("retroboard/api-spec", &RollbackTarget::Previous, None, 4)
            .unwrap();
        assert_eq!(r.restores, Some(b.version));
        assert_eq!(r.previous, Some(c.version));
        // A second "previous" goes further back (by content), not back to v3.
        let r2 = db
            .memory_rollback("retroboard/api-spec", &RollbackTarget::Previous, None, 5)
            .unwrap();
        assert_eq!(r2.restores, Some(a.version));
        assert_eq!(
            db.memory_rollback("retroboard/api-spec", &RollbackTarget::Previous, None, 6)
                .unwrap_err()
                .0,
            "nothing_to_roll_back"
        );
        // Undo the rollback: go to v3 by version id.
        let r3 = db
            .memory_rollback(
                "retroboard/api-spec",
                &RollbackTarget::Version(c.version),
                None,
                7,
            )
            .unwrap();
        assert_eq!(r3.restores, Some(c.version));
        let now = db.memory_recall(None, &[], 10).unwrap();
        assert_eq!(now.len(), 1);
        assert_eq!(now[0].text, "schema v3 broken");
        // Tag target.
        let r4 = db
            .memory_rollback(
                "retroboard/api-spec",
                &RollbackTarget::Tag("Known-Good".into()),
                None,
                8,
            )
            .unwrap();
        assert_eq!(r4.restores, Some(a.version));
        // History keeps every version (3 remembered + 4 rollbacks).
        assert_eq!(
            db.memory_history("retroboard/api-spec", 50).unwrap().len(),
            7
        );
        // A version from another slot is refused.
        let o = db
            .memory_remember("other", &tags(&[]), Some("x"), None, 9)
            .unwrap();
        assert_eq!(
            db.memory_rollback(
                "retroboard/api-spec",
                &RollbackTarget::Version(o.version),
                None,
                10
            )
            .unwrap_err()
            .0,
            "bad_version"
        );
    }

    #[test]
    fn recall_filters_by_all_tags_and_ranks_by_query_search_sees_history() {
        let mut db = CatDb::open(tmp("recall")).unwrap();
        db.memory_remember(
            "Sprint plan: four weekly sprints",
            &tags(&["retroboard", "sprint-plan"]),
            Some("rb/sprint"),
            None,
            1,
        )
        .unwrap();
        db.memory_remember(
            "Research brief: competitors EasyRetro Parabol",
            &tags(&["retroboard", "research-brief"]),
            None,
            None,
            2,
        )
        .unwrap();
        db.memory_remember("Unrelated project notes", &tags(&["other"]), None, None, 3)
            .unwrap();
        db.memory_remember(
            "Sprint plan revised: cut voting",
            &tags(&["retroboard", "sprint-plan"]),
            Some("rb/sprint"),
            None,
            4,
        )
        .unwrap();
        let r = db.memory_recall(None, &tags(&["retroboard"]), 10).unwrap();
        assert_eq!(r.len(), 2);
        assert!(r.iter().all(|m| m.current));
        let r = db
            .memory_recall(Some("competitors"), &tags(&["retroboard"]), 10)
            .unwrap();
        assert!(r[0].text.starts_with("Research brief"));
        // A query that matches only the OLD sprint version still recalls the slot's current version.
        let r = db.memory_recall(Some("four weekly"), &[], 10).unwrap();
        assert_eq!(r[0].text, "Sprint plan revised: cut voting");
        let s = db.memory_search("sprint plan", &[], 10).unwrap();
        assert_eq!(s.len(), 2);
        assert_eq!(s.iter().filter(|m| m.current).count(), 1);
        assert_eq!(
            db.memory_search("!!! ???", &[], 10).unwrap_err().0,
            "empty_query"
        );
    }

    #[test]
    fn hostile_inputs_are_refused_and_secrets_are_scrubbed_before_storage() {
        let path = tmp("hostile");
        let mut db = CatDb::open(&path).unwrap();
        assert_eq!(
            db.memory_remember("x", &tags(&["../etc"]), None, None, 1)
                .unwrap_err()
                .0,
            "bad_tag"
        );
        assert_eq!(
            db.memory_remember("x", &[], Some("../a"), None, 1)
                .unwrap_err()
                .0,
            "bad_key"
        );
        assert_eq!(
            db.memory_remember("x", &[], Some("A"), None, 1)
                .unwrap_err()
                .0,
            "bad_key"
        );
        assert_eq!(
            db.memory_remember("x", &[], None, Some("a\nb"), 1)
                .unwrap_err()
                .0,
            "bad_agent"
        );
        assert_eq!(
            db.memory_remember("  ", &[], None, None, 1).unwrap_err().0,
            "empty_text"
        );
        let big = "a".repeat(MAX_MEMORY_TEXT_BYTES + 1);
        assert_eq!(
            db.memory_remember(&big, &[], None, None, 1).unwrap_err().0,
            "text_too_large"
        );
        let many: Vec<String> = (0..17).map(|i| format!("t{i}")).collect();
        assert_eq!(
            db.memory_remember("x", &many, None, None, 1).unwrap_err().0,
            "too_many_tags"
        );
        // FTS operators in a query are only words (CWE-74).
        db.memory_remember("plain words", &[], None, None, 1)
            .unwrap();
        assert!(db.memory_search("plain\" OR NEAR(x) *", &[], 5).is_ok());
        // Secrets: split so scanners do not flag the test itself.
        let secret = concat!("ghp_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");
        let w = db
            .memory_remember(
                &format!("deploy with token: {secret} then run"),
                &[],
                Some("ops"),
                None,
                2,
            )
            .unwrap();
        assert!(w.redacted >= 1);
        drop(db);
        let raw = std::fs::read(&path).unwrap();
        let hay = String::from_utf8_lossy(&raw);
        assert!(!hay.contains(secret), "secret reached the database file");
        let mut db = CatDb::open(&path).unwrap();
        assert_eq!(db.memory_forget("ops").unwrap(), 1);
        assert_eq!(db.memory_forget("ops").unwrap_err().0, "not_found");
        assert!(db.memory_search("deploy", &[], 5).unwrap().is_empty());
    }
}
