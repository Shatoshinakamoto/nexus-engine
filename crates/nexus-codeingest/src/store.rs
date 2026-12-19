// =============================================================================
// File: crates/nexus-codeingest/src/store.rs
// Purpose: the searchable code database: repositories, per-language statistics, files and licence-tagged snippets in
//          one SQLite file with an FTS5 index. Search can be limited to snippets whose licence may be reused in a
//          given target project (see `license::reusable_into`): unknown licences are never returned for reuse.
// Security: every statement is parameterised (CWE-89); the FTS query is rebuilt from quoted alphanumeric tokens so
//          user text can never be FTS syntax (no column filters, no operators); result counts are capped.
// =============================================================================

use crate::lang::Breakdown;
use crate::license;
use rusqlite::{params, Connection};
use serde::Serialize;
use std::path::Path;

/// One learned piece of code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snippet {
    pub path: String,
    pub lang: String,
    pub kind: String,
    pub name: String,
    /// SPDX id (or expression); empty when unknown.
    pub license: String,
    pub sha256: String,
    pub text: String,
}

/// A search result with the attribution needed to reuse it.
#[derive(Debug, Clone, Serialize)]
pub struct Hit {
    pub repo: String,
    pub rev: String,
    pub path: String,
    pub lang: String,
    pub kind: String,
    pub name: String,
    pub license: String,
    pub sha256: String,
    pub text: String,
}

pub const MAX_RESULTS: usize = 100;

pub struct Store {
    conn: Connection,
}

fn map_err(e: rusqlite::Error) -> String {
    format!("database error: {e}")
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, String> {
        let conn = Connection::open(path).map_err(map_err)?;
        Self::init(conn)
    }

    pub fn open_memory() -> Result<Self, String> {
        Self::init(Connection::open_in_memory().map_err(map_err)?)
    }

    fn init(conn: Connection) -> Result<Self, String> {
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS repo(
               id INTEGER PRIMARY KEY, source TEXT NOT NULL, rev TEXT NOT NULL, license TEXT NOT NULL,
               learned_at INTEGER NOT NULL, UNIQUE(source, rev));
             CREATE TABLE IF NOT EXISTS lang_stat(
               repo_id INTEGER NOT NULL, lang TEXT NOT NULL, kind TEXT NOT NULL, files INTEGER NOT NULL, bytes INTEGER NOT NULL,
               PRIMARY KEY(repo_id, lang));
             CREATE TABLE IF NOT EXISTS file(
               repo_id INTEGER NOT NULL, path TEXT NOT NULL, lang TEXT NOT NULL, bytes INTEGER NOT NULL,
               sha256 TEXT NOT NULL, license TEXT NOT NULL, PRIMARY KEY(repo_id, path));
             CREATE TABLE IF NOT EXISTS snippet(
               id INTEGER PRIMARY KEY, repo_id INTEGER NOT NULL, path TEXT NOT NULL, lang TEXT NOT NULL, kind TEXT NOT NULL,
               name TEXT NOT NULL, license TEXT NOT NULL, sha256 TEXT NOT NULL, text TEXT NOT NULL,
               UNIQUE(sha256, license));
             CREATE INDEX IF NOT EXISTS snippet_lang ON snippet(lang);
             CREATE VIRTUAL TABLE IF NOT EXISTS snippet_fts USING fts5(name, text);",
        )
        .map_err(map_err)?;
        Ok(Self { conn })
    }

    /// Adds (or finds) the repository row; re-learning the same revision reuses its id.
    pub fn add_repo(&mut self, source: &str, rev: &str, license: &str) -> Result<i64, String> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        self.conn
            .execute(
                "INSERT INTO repo(source, rev, license, learned_at) VALUES(?1,?2,?3,?4)
                 ON CONFLICT(source, rev) DO UPDATE SET license=excluded.license, learned_at=excluded.learned_at",
                params![source, rev, license, now],
            )
            .map_err(map_err)?;
        self.conn
            .query_row(
                "SELECT id FROM repo WHERE source=?1 AND rev=?2",
                params![source, rev],
                |r| r.get(0),
            )
            .map_err(map_err)
    }

    pub fn begin(&mut self) -> Result<(), String> {
        self.conn.execute_batch("BEGIN").map_err(map_err)
    }

    pub fn commit(&mut self) -> Result<(), String> {
        self.conn.execute_batch("COMMIT").map_err(map_err)
    }

    pub fn rollback(&mut self) {
        let _ = self.conn.execute_batch("ROLLBACK");
    }

    pub fn add_stats(&mut self, repo: i64, b: &Breakdown) -> Result<(), String> {
        self.conn
            .execute("DELETE FROM lang_stat WHERE repo_id=?1", params![repo])
            .map_err(map_err)?;
        for (lang, s) in &b.langs {
            let kind = serde_json::to_value(s.kind)
                .ok()
                .and_then(|v| v.as_str().map(String::from))
                .unwrap_or_default();
            self.conn
                .execute(
                    "INSERT INTO lang_stat(repo_id, lang, kind, files, bytes) VALUES(?1,?2,?3,?4,?5)",
                    params![repo, lang, kind, s.files as i64, s.bytes as i64],
                )
                .map_err(map_err)?;
        }
        Ok(())
    }

    pub fn add_file(
        &mut self,
        repo: i64,
        path: &str,
        lang: &str,
        bytes: u64,
        sha256: &str,
        license: &str,
    ) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO file(repo_id, path, lang, bytes, sha256, license) VALUES(?1,?2,?3,?4,?5,?6)",
                params![repo, path, lang, bytes as i64, sha256, license],
            )
            .map_err(map_err)?;
        Ok(())
    }

    /// Stores a snippet; returns `false` when the same text under the same licence is already known.
    pub fn add_snippet(&mut self, repo: i64, s: &Snippet) -> Result<bool, String> {
        let n = self
            .conn
            .execute(
                "INSERT OR IGNORE INTO snippet(repo_id, path, lang, kind, name, license, sha256, text) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                params![repo, s.path, s.lang, s.kind, s.name, s.license, s.sha256, s.text],
            )
            .map_err(map_err)?;
        if n == 0 {
            return Ok(false);
        }
        let id = self.conn.last_insert_rowid();
        self.conn
            .execute(
                "INSERT INTO snippet_fts(rowid, name, text) VALUES(?1,?2,?3)",
                params![id, s.name, s.text],
            )
            .map_err(map_err)?;
        Ok(true)
    }

    /// Full-text search. With `target_license`, only snippets reusable into that licence are returned.
    pub fn search(
        &self,
        query: &str,
        lang: Option<&str>,
        target_license: Option<&str>,
        limit: usize,
    ) -> Result<Vec<Hit>, String> {
        let toks: Vec<String> = query
            .split(|c: char| !c.is_alphanumeric() && c != '_')
            .filter(|t| !t.is_empty())
            .take(16)
            .map(|t| format!("\"{}\"", t.replace('"', "")))
            .collect();
        if toks.is_empty() {
            return Ok(Vec::new());
        }
        let fts = toks.join(" ");
        let limit = limit.clamp(1, MAX_RESULTS);
        let mut stmt = self
            .conn
            .prepare(
                "SELECT r.source, r.rev, s.path, s.lang, s.kind, s.name, s.license, s.sha256, s.text
                 FROM snippet_fts f JOIN snippet s ON s.id=f.rowid JOIN repo r ON r.id=s.repo_id
                 WHERE snippet_fts MATCH ?1 AND (?2 IS NULL OR s.lang=?2) ORDER BY rank LIMIT ?3",
            )
            .map_err(map_err)?;
        // Over-fetch when filtering by licence, then filter and cut.
        let fetch = if target_license.is_some() {
            (limit * 8) as i64
        } else {
            limit as i64
        };
        let rows = stmt
            .query_map(params![fts, lang, fetch], |r| {
                Ok(Hit {
                    repo: r.get(0)?,
                    rev: r.get(1)?,
                    path: r.get(2)?,
                    lang: r.get(3)?,
                    kind: r.get(4)?,
                    name: r.get(5)?,
                    license: r.get(6)?,
                    sha256: r.get(7)?,
                    text: r.get(8)?,
                })
            })
            .map_err(map_err)?;
        let mut out = Vec::new();
        for h in rows {
            let h = h.map_err(map_err)?;
            if let Some(t) = target_license {
                if !license::reusable_into(&h.license, t) {
                    continue;
                }
            }
            out.push(h);
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    /// `(lang, files, bytes)` for a repository, largest first.
    pub fn lang_stats(&self, repo: i64) -> Result<Vec<(String, i64, i64)>, String> {
        let mut st = self
            .conn
            .prepare("SELECT lang, files, bytes FROM lang_stat WHERE repo_id=?1 ORDER BY bytes DESC, lang")
            .map_err(map_err)?;
        let rows = st
            .query_map(params![repo], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(map_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_err)
    }

    pub fn snippet_count(&self) -> Result<i64, String> {
        self.conn
            .query_row("SELECT COUNT(*) FROM snippet", [], |r| r.get(0))
            .map_err(map_err)
    }
}
