//! File: crates/nexus-embodb/src/trails.rs
//!
//! Purpose: EMB-11 associative trails (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md sec 5.9), after Vannevar
//! Bush's Memex (1945). Two kinds of association across everything the agent touches (code symbols, screens,
//! tasks, catdb passages, links, files):
//!
//! - **Learned associations (Hebbian).** Items touched in the same working session within a short window are
//!   linked; links strengthen each time and fade with a half-life. `recall(item)` answers "what else was in
//!   play when I last worked on this?" (e.g. the test file, the screen and the doc that go with a function).
//! - **Named trails.** An explicit ordered path with a title and a note per step ("how the login bug was
//!   tracked down"), which a person or agent can replay later.
//!
//! Item references are typed strings: `symbol:<handle>`, `state:<id>`, `task:<id>`, `passage:<id>`,
//! `url:<link>`, `file:<path>`, `skill:<name>`, `sound:<label>`.
//!
//! Inputs and trust boundaries: references and notes come from an agent or a person (untrusted) and are stored
//! as data; a `url:` item is never fetched here (no SSRF surface, CWE-918).
//!
//! Security controls: allow-listed reference kinds and printable text <= 1 KiB (CWE-20); each touch links to at
//! most the 16 most recent items of the session (bounded O(n) work, CWE-400); <= 1,000,000 links (weakest
//! dropped) and <= 10,000 trails x 200 steps (CWE-770); every SQL value bound (CWE-89).
//!
//! Dependencies: rusqlite, serde, crate::store.

use std::collections::{HashMap, VecDeque};
use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

use crate::store::{now_ms, open_db, open_memory, printable, sq, EmbError};

/// `meta.kind` of a trails file.
pub const KIND: &str = "nexus-embodb-trails-v1";
/// Allowed reference kinds.
pub const REF_KINDS: &[&str] = &[
    "symbol", "state", "task", "passage", "url", "file", "skill", "sound",
];
/// Items of a session each touch links to.
pub const WINDOW: usize = 16;
/// Link half-life (14 days).
pub const HALF_LIFE_MS: f64 = 14.0 * 86_400_000.0;
const MAX_LINKS: i64 = 1_000_000;

const SCHEMA: &str = "
CREATE TABLE links(a TEXT NOT NULL, b TEXT NOT NULL, strength REAL NOT NULL, at_ms INTEGER NOT NULL, PRIMARY KEY(a, b));
CREATE INDEX links_b ON links(b);
CREATE TABLE trails(name TEXT PRIMARY KEY, title TEXT NOT NULL, created_ms INTEGER NOT NULL);
CREATE TABLE trail_steps(trail TEXT NOT NULL REFERENCES trails(name) ON DELETE CASCADE, pos INTEGER NOT NULL,
  item TEXT NOT NULL, note TEXT, PRIMARY KEY(trail, pos));
";

/// An associated item.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Associate {
    pub item: String,
    /// Current strength after decay.
    pub strength: f64,
}

/// A trail step.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct TrailStep {
    pub item: String,
    pub note: Option<String>,
}

/// Associative trails.
pub struct Trails {
    con: Connection,
    sessions: HashMap<String, VecDeque<String>>,
}

/// Checks a typed reference such as `symbol:src/a.rs:Foo::bar`.
pub fn check_ref(r: &str) -> Result<(), EmbError> {
    let (kind, rest) = r.split_once(':').ok_or(EmbError("bad_ref"))?;
    if !REF_KINDS.contains(&kind) || rest.is_empty() || !printable(r, 1024) {
        return Err(EmbError("bad_ref"));
    }
    Ok(())
}

fn check_name(n: &str) -> Result<(), EmbError> {
    if !n.is_empty()
        && n.len() <= 64
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
    {
        Ok(())
    } else {
        Err(EmbError("bad_name"))
    }
}

impl Trails {
    /// Opens or creates a trails file (0600, symlinks refused).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EmbError> {
        Ok(Trails {
            con: open_db(path.as_ref(), KIND, SCHEMA)?,
            sessions: HashMap::new(),
        })
    }

    /// In-memory trails.
    pub fn memory() -> Result<Self, EmbError> {
        Ok(Trails {
            con: open_memory(KIND, SCHEMA)?,
            sessions: HashMap::new(),
        })
    }

    /// Records that `item` was touched in `session` at `at_ms`; links it (both directions) to the last
    /// [`WINDOW`] distinct items of that session. Closer items in the window get stronger links.
    pub fn touch_at(&mut self, session: &str, item: &str, at_ms: i64) -> Result<(), EmbError> {
        check_name(session)?;
        check_ref(item)?;
        if self.sessions.len() >= 1024 && !self.sessions.contains_key(session) {
            return Err(EmbError("too_many_sessions"));
        }
        let recent = self.sessions.entry(session.to_string()).or_default();
        recent.retain(|x| x != item);
        let others: Vec<String> = recent.iter().rev().cloned().collect();
        recent.push_back(item.to_string());
        while recent.len() > WINDOW {
            recent.pop_front();
        }
        for (dist, other) in others.iter().enumerate() {
            let add = 1.0 / (1.0 + dist as f64);
            for (a, b) in [(item, other.as_str()), (other.as_str(), item)] {
                let old: Option<(f64, i64)> = self
                    .con
                    .query_row(
                        "SELECT strength, at_ms FROM links WHERE a=?1 AND b=?2",
                        params![a, b],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()
                    .map_err(sq)?;
                let s = old.map_or(0.0, |(s, t)| {
                    s * 0.5f64.powf((at_ms - t).max(0) as f64 / HALF_LIFE_MS)
                }) + add;
                self.con
                    .execute(
                        "INSERT INTO links(a, b, strength, at_ms) VALUES(?1,?2,?3,?4)
                         ON CONFLICT(a, b) DO UPDATE SET strength=excluded.strength, at_ms=excluded.at_ms",
                        params![a, b, s, at_ms],
                    )
                    .map_err(sq)?;
            }
        }
        let n: i64 = self
            .con
            .query_row("SELECT COUNT(*) FROM links", [], |r| r.get(0))
            .map_err(sq)?;
        if n > MAX_LINKS {
            self.con
                .execute("DELETE FROM links WHERE rowid IN (SELECT rowid FROM links ORDER BY strength LIMIT ?1)", [n - MAX_LINKS])
                .map_err(sq)?;
        }
        Ok(())
    }

    /// [`Trails::touch_at`] now.
    pub fn touch(&mut self, session: &str, item: &str) -> Result<(), EmbError> {
        self.touch_at(session, item, now_ms())
    }

    /// Ends a session (forgets its window; links stay).
    pub fn end_session(&mut self, session: &str) {
        self.sessions.remove(session);
    }

    /// Strongest associates of `item` as of `now`, optionally of one kind, at most `limit` (<= 100).
    pub fn recall_at(
        &self,
        item: &str,
        kind: Option<&str>,
        limit: usize,
        now: i64,
    ) -> Result<Vec<Associate>, EmbError> {
        check_ref(item)?;
        if kind.is_some_and(|k| !REF_KINDS.contains(&k)) {
            return Err(EmbError("bad_ref"));
        }
        let mut st = self
            .con
            .prepare("SELECT b, strength, at_ms FROM links WHERE a=?1")
            .map_err(sq)?;
        let rows = st
            .query_map([item], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, f64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .map_err(sq)?;
        let mut out = Vec::new();
        for row in rows {
            let (b, s, t) = row.map_err(sq)?;
            if kind.is_some_and(|k| !b.starts_with(&format!("{k}:"))) {
                continue;
            }
            out.push(Associate {
                item: b,
                strength: s * 0.5f64.powf((now - t).max(0) as f64 / HALF_LIFE_MS),
            });
        }
        out.sort_by(|a, b| {
            b.strength
                .partial_cmp(&a.strength)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.item.cmp(&b.item))
        });
        out.truncate(limit.min(100));
        Ok(out)
    }

    /// [`Trails::recall_at`] now.
    pub fn recall(
        &self,
        item: &str,
        kind: Option<&str>,
        limit: usize,
    ) -> Result<Vec<Associate>, EmbError> {
        self.recall_at(item, kind, limit, now_ms())
    }

    /// Saves (or replaces) a named trail: title <= 256 chars, 1..=200 steps, note <= 1 KiB each.
    pub fn save_trail(&self, name: &str, title: &str, steps: &[TrailStep]) -> Result<(), EmbError> {
        check_name(name)?;
        if !printable(title, 256) || steps.is_empty() || steps.len() > 200 {
            return Err(EmbError("bad_trail"));
        }
        for s in steps {
            check_ref(&s.item)?;
            if s.note.as_deref().is_some_and(|n| !printable(n, 1024)) {
                return Err(EmbError("bad_trail"));
            }
        }
        let n: i64 = self
            .con
            .query_row("SELECT COUNT(*) FROM trails", [], |r| r.get(0))
            .map_err(sq)?;
        let exists: bool = self
            .con
            .query_row("SELECT COUNT(*) FROM trails WHERE name=?1", [name], |r| {
                r.get::<_, i64>(0)
            })
            .map_err(sq)?
            > 0;
        if !exists && n >= 10_000 {
            return Err(EmbError("too_many_trails"));
        }
        let tx = self.con.unchecked_transaction().map_err(sq)?;
        tx.execute("DELETE FROM trail_steps WHERE trail=?1", [name])
            .map_err(sq)?;
        tx.execute(
            "INSERT OR REPLACE INTO trails(name, title, created_ms) VALUES(?1,?2,?3)",
            params![name, title, now_ms()],
        )
        .map_err(sq)?;
        for (i, s) in steps.iter().enumerate() {
            tx.execute(
                "INSERT INTO trail_steps(trail, pos, item, note) VALUES(?1,?2,?3,?4)",
                params![name, i as i64, s.item, s.note],
            )
            .map_err(sq)?;
        }
        tx.commit().map_err(sq)
    }

    /// Reads a named trail: (title, steps). Errors: `unknown_trail`.
    pub fn trail(&self, name: &str) -> Result<(String, Vec<TrailStep>), EmbError> {
        let title: String = self
            .con
            .query_row("SELECT title FROM trails WHERE name=?1", [name], |r| {
                r.get(0)
            })
            .optional()
            .map_err(sq)?
            .ok_or(EmbError("unknown_trail"))?;
        let mut st = self
            .con
            .prepare("SELECT item, note FROM trail_steps WHERE trail=?1 ORDER BY pos")
            .map_err(sq)?;
        let steps = st
            .query_map([name], |r| {
                Ok(TrailStep {
                    item: r.get(0)?,
                    note: r.get(1)?,
                })
            })
            .map_err(sq)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sq)?;
        Ok((title, steps))
    }

    /// Named trails that pass through `item`: (name, title).
    pub fn trails_through(&self, item: &str) -> Result<Vec<(String, String)>, EmbError> {
        check_ref(item)?;
        let mut st = self
            .con
            .prepare("SELECT DISTINCT t.name, t.title FROM trails t JOIN trail_steps s ON s.trail=t.name WHERE s.item=?1 ORDER BY t.name")
            .map_err(sq)?;
        let v = st
            .query_map([item], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(sq)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sq)?;
        Ok(v)
    }

    /// Forgets an item everywhere (links and trail steps); trails left empty are removed.
    pub fn forget(&self, item: &str) -> Result<usize, EmbError> {
        check_ref(item)?;
        let n = self
            .con
            .execute("DELETE FROM links WHERE a=?1 OR b=?1", [item])
            .map_err(sq)?;
        self.con
            .execute("DELETE FROM trail_steps WHERE item=?1", [item])
            .map_err(sq)?;
        self.con
            .execute(
                "DELETE FROM trails WHERE name NOT IN (SELECT DISTINCT trail FROM trail_steps)",
                [],
            )
            .map_err(sq)?;
        Ok(n)
    }
}
