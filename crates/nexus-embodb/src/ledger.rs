//! File: crates/nexus-embodb/src/ledger.rs
//!
//! Purpose: EMB-2 task ledger (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md sec 5.2). The agent's working
//! memory for long, step-by-step work, kept on disk so it survives a context cut, a crash or a new session:
//! a task tree (parent/children) plus dependency edges, leases so two workers never run the same step,
//! crash recovery of expired leases, retries, automatic completion of parents and a hash-chained event log.
//!
//! Inputs and trust boundaries: titles, checks and results come from an agent or a model (untrusted) and are
//! stored as data only; nothing here executes them.
//!
//! Security controls:
//! - Audit integrity (NIST AU-9, AU-10): every change appends an event whose hash is
//!   SHA-256(previous hash || canonical row); [`Ledger::verify_chain`] finds edits and deletions.
//! - Leases use 128-bit CSPRNG tokens (CWE-330); finishing needs the token (CWE-639: a worker cannot finish
//!   another worker's step).
//! - Dependency cycles are refused on insert (CWE-835: no step that can never become ready).
//! - Bounded text (title 512 B, check 2 KiB, result 8 KiB) and task count (100,000) (CWE-400, CWE-770).
//! - Every SQL value bound (CWE-89).
//!
//! Dependencies: rusqlite, serde, crate::store.

use std::collections::{HashSet, VecDeque};
use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

use crate::store::{now_ms, open_db, open_memory, random_token, sha256_hex, sq, EmbError};

/// `meta.kind` of a ledger file.
pub const KIND: &str = "nexus-embodb-ledger-v1";
/// Most tasks in one ledger.
pub const MAX_TASKS: i64 = 100_000;
/// Hash of "no previous event".
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const SCHEMA: &str = "
CREATE TABLE tasks(
  id INTEGER PRIMARY KEY, parent INTEGER REFERENCES tasks(id), title TEXT NOT NULL, check_text TEXT,
  status TEXT NOT NULL, attempts INTEGER NOT NULL, max_attempts INTEGER NOT NULL,
  lease TEXT, lease_until INTEGER, result TEXT, created_ms INTEGER NOT NULL, updated_ms INTEGER NOT NULL);
CREATE INDEX tasks_parent ON tasks(parent);
CREATE TABLE deps(task INTEGER NOT NULL REFERENCES tasks(id), needs INTEGER NOT NULL REFERENCES tasks(id),
  PRIMARY KEY(task, needs));
CREATE TABLE events(seq INTEGER PRIMARY KEY, task INTEGER, kind TEXT NOT NULL, detail TEXT NOT NULL,
  at_ms INTEGER NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL);
";

/// One task as returned to callers.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Task {
    pub id: i64,
    pub parent: Option<i64>,
    pub title: String,
    /// How to tell the step is done (a command or a sentence); data only.
    pub check: Option<String>,
    /// `pending`, `running`, `done`, `failed`.
    pub status: String,
    pub attempts: i64,
    pub max_attempts: i64,
    pub result: Option<String>,
    /// For pending tasks: ids of unmet dependencies (own or inherited from ancestors).
    pub waiting_on: Vec<i64>,
    /// True when a dependency failed, so this task can never become ready without a person.
    pub blocked: bool,
}

/// A started task: the lease token is needed to finish it.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Lease {
    pub task: i64,
    pub token: String,
    pub until_ms: i64,
}

/// Status counts.
#[derive(Debug, Clone, Serialize, PartialEq, Eq, Default)]
pub struct Progress {
    pub pending: i64,
    pub running: i64,
    pub done: i64,
    pub failed: i64,
    pub blocked: i64,
}

/// The task ledger.
pub struct Ledger {
    con: Connection,
}

fn text_ok(s: &str, max: usize) -> bool {
    s.len() <= max && !s.chars().any(|c| c.is_control() && c != '\n' && c != '\t')
}

impl Ledger {
    /// Opens or creates a ledger file (0600, symlinks refused).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EmbError> {
        Ok(Ledger {
            con: open_db(path.as_ref(), KIND, SCHEMA)?,
        })
    }

    /// An in-memory ledger.
    pub fn memory() -> Result<Self, EmbError> {
        Ok(Ledger {
            con: open_memory(KIND, SCHEMA)?,
        })
    }

    /// Appends an event to the hash chain.
    fn event(&self, task: Option<i64>, kind: &str, detail: &str) -> Result<(), EmbError> {
        let prev: String = self
            .con
            .query_row(
                "SELECT hash FROM events ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(sq)?
            .unwrap_or_else(|| GENESIS.to_string());
        let at = now_ms();
        let hash = chain_hash(&prev, task, kind, detail, at);
        self.con
            .execute(
                "INSERT INTO events(task, kind, detail, at_ms, prev, hash) VALUES(?1,?2,?3,?4,?5,?6)",
                params![task, kind, detail, at, prev, hash],
            )
            .map_err(sq)?;
        Ok(())
    }

    /// Adds a task under `parent` (None = top level).
    ///
    /// * `title` - 1..=512 bytes; `check` - optional "how to tell it is done", <= 2 KiB;
    /// * `max_attempts` - 1..=20 tries before the task is `failed`.
    ///
    /// Errors: `bad_text`, `bad_attempts`, `unknown_task`, `parent_not_open`, `too_many_tasks`.
    pub fn add(
        &self,
        parent: Option<i64>,
        title: &str,
        check: Option<&str>,
        max_attempts: i64,
    ) -> Result<i64, EmbError> {
        if title.trim().is_empty()
            || !text_ok(title, 512)
            || check.is_some_and(|c| !text_ok(c, 2048))
        {
            return Err(EmbError("bad_text"));
        }
        if !(1..=20).contains(&max_attempts) {
            return Err(EmbError("bad_attempts"));
        }
        let n: i64 = self
            .con
            .query_row("SELECT COUNT(*) FROM tasks", [], |r| r.get(0))
            .map_err(sq)?;
        if n >= MAX_TASKS {
            return Err(EmbError("too_many_tasks"));
        }
        if let Some(p) = parent {
            let st = self.status(p)?;
            // A finished or failed parent cannot get new children (it would silently reopen).
            if st != "pending" && st != "running" {
                return Err(EmbError("parent_not_open"));
            }
        }
        let now = now_ms();
        self.con
            .execute(
                "INSERT INTO tasks(parent, title, check_text, status, attempts, max_attempts, created_ms, updated_ms)
                 VALUES(?1,?2,?3,'pending',0,?4,?5,?5)",
                params![parent, title, check, max_attempts, now],
            )
            .map_err(sq)?;
        let id = self.con.last_insert_rowid();
        self.event(Some(id), "add", title)?;
        Ok(id)
    }

    fn status(&self, id: i64) -> Result<String, EmbError> {
        self.con
            .query_row("SELECT status FROM tasks WHERE id=?1", [id], |r| r.get(0))
            .optional()
            .map_err(sq)?
            .ok_or(EmbError("unknown_task"))
    }

    fn deps_of(&self, id: i64) -> Result<Vec<i64>, EmbError> {
        let mut st = self
            .con
            .prepare("SELECT needs FROM deps WHERE task=?1 ORDER BY needs")
            .map_err(sq)?;
        let v = st
            .query_map([id], |r| r.get(0))
            .map_err(sq)?
            .collect::<Result<Vec<i64>, _>>()
            .map_err(sq)?;
        Ok(v)
    }

    fn parent_of(&self, id: i64) -> Result<Option<i64>, EmbError> {
        self.con
            .query_row("SELECT parent FROM tasks WHERE id=?1", [id], |r| r.get(0))
            .map_err(sq)
    }

    fn children_of(&self, id: i64) -> Result<Vec<i64>, EmbError> {
        let mut st = self
            .con
            .prepare("SELECT id FROM tasks WHERE parent=?1 ORDER BY id")
            .map_err(sq)?;
        let v = st
            .query_map([id], |r| r.get(0))
            .map_err(sq)?
            .collect::<Result<Vec<i64>, _>>()
            .map_err(sq)?;
        Ok(v)
    }

    /// Says `task` cannot start before `needs` is done.
    ///
    /// Errors: `unknown_task`, `self_dependency`, `cycle` (refused, CWE-835), `ancestor_dependency` (a task
    /// cannot wait for its own ancestor, which only finishes after it).
    pub fn add_dep(&self, task: i64, needs: i64) -> Result<(), EmbError> {
        self.status(task)?;
        self.status(needs)?;
        if task == needs {
            return Err(EmbError("self_dependency"));
        }
        let mut a = self.parent_of(task)?;
        while let Some(p) = a {
            if p == needs {
                return Err(EmbError("ancestor_dependency"));
            }
            a = self.parent_of(p)?;
        }
        // Cycle check (CWE-835). After this edge every task in `task`'s subtree waits on `needs` (children
        // inherit their ancestors' dependencies). It is a cycle when `needs` already waits, transitively, on
        // any task in that subtree. "x waits on y" = y is a dependency of x or of an ancestor of x, or y is a
        // child of x (a parent finishes only after its children).
        let mut subtree = HashSet::from([task]);
        let mut q = VecDeque::from([task]);
        while let Some(t) = q.pop_front() {
            for c in self.children_of(t)? {
                if subtree.insert(c) {
                    q.push_back(c);
                }
            }
        }
        let mut seen = HashSet::new();
        let mut q = VecDeque::from([needs]);
        while let Some(t) = q.pop_front() {
            if subtree.contains(&t) {
                return Err(EmbError("cycle"));
            }
            if !seen.insert(t) || seen.len() > MAX_TASKS as usize {
                continue;
            }
            let mut cur = Some(t);
            while let Some(x) = cur {
                for d in self.deps_of(x)? {
                    q.push_back(d);
                }
                cur = self.parent_of(x)?;
            }
            for c in self.children_of(t)? {
                q.push_back(c);
            }
        }
        self.con
            .execute(
                "INSERT OR IGNORE INTO deps(task, needs) VALUES(?1,?2)",
                params![task, needs],
            )
            .map_err(sq)?;
        self.event(Some(task), "dep", &needs.to_string())?;
        Ok(())
    }

    /// Unmet dependencies of `id` and all its ancestors, and whether any of them failed.
    fn waiting(&self, id: i64) -> Result<(Vec<i64>, bool), EmbError> {
        let mut out = Vec::new();
        let mut blocked = false;
        let mut cur = Some(id);
        while let Some(t) = cur {
            for d in self.deps_of(t)? {
                let s = self.status(d)?;
                if s != "done" {
                    out.push(d);
                }
                if s == "failed" {
                    blocked = true;
                }
            }
            cur = self.parent_of(t)?;
        }
        out.sort_unstable();
        out.dedup();
        Ok((out, blocked))
    }

    /// Reads one task.
    pub fn get(&self, id: i64) -> Result<Task, EmbError> {
        let mut t = self
            .con
            .query_row(
                "SELECT id, parent, title, check_text, status, attempts, max_attempts, result FROM tasks WHERE id=?1",
                [id],
                |r| {
                    Ok(Task {
                        id: r.get(0)?,
                        parent: r.get(1)?,
                        title: r.get(2)?,
                        check: r.get(3)?,
                        status: r.get(4)?,
                        attempts: r.get(5)?,
                        max_attempts: r.get(6)?,
                        result: r.get(7)?,
                        waiting_on: Vec::new(),
                        blocked: false,
                    })
                },
            )
            .optional()
            .map_err(sq)?
            .ok_or(EmbError("unknown_task"))?;
        if t.status == "pending" {
            let (w, b) = self.waiting(id)?;
            t.waiting_on = w;
            t.blocked = b;
        }
        Ok(t)
    }

    /// All tasks in id order.
    pub fn list(&self) -> Result<Vec<Task>, EmbError> {
        let ids: Vec<i64> = {
            let mut st = self
                .con
                .prepare("SELECT id FROM tasks ORDER BY id")
                .map_err(sq)?;
            let v = st
                .query_map([], |r| r.get(0))
                .map_err(sq)?
                .collect::<Result<Vec<i64>, _>>()
                .map_err(sq)?;
            v
        };
        ids.into_iter().map(|i| self.get(i)).collect()
    }

    /// Runnable leaves: pending, no children, no unmet or failed dependency (own or ancestors'), oldest first.
    pub fn next_ready(&self, limit: usize) -> Result<Vec<Task>, EmbError> {
        let mut out = Vec::new();
        for t in self.list()? {
            if out.len() >= limit {
                break;
            }
            if t.status == "pending"
                && t.waiting_on.is_empty()
                && self.children_of(t.id)?.is_empty()
            {
                out.push(t);
            }
        }
        Ok(out)
    }

    /// Starts a ready leaf and returns its lease (valid `lease_ms`, 1 s..=24 h).
    ///
    /// Errors: `not_ready` (not pending, has children, or waits on something), `bad_lease`.
    pub fn start(&self, id: i64, lease_ms: i64) -> Result<Lease, EmbError> {
        if !(1_000..=86_400_000).contains(&lease_ms) {
            return Err(EmbError("bad_lease"));
        }
        let t = self.get(id)?;
        if t.status != "pending" || !t.waiting_on.is_empty() || !self.children_of(id)?.is_empty() {
            return Err(EmbError("not_ready"));
        }
        let token = random_token()?;
        let until = now_ms() + lease_ms;
        // Compare-and-set on status so two workers racing on one step cannot both win (CWE-362).
        let n = self
            .con
            .execute(
                "UPDATE tasks SET status='running', lease=?2, lease_until=?3, attempts=attempts+1, updated_ms=?4
                 WHERE id=?1 AND status='pending'",
                params![id, token, until, now_ms()],
            )
            .map_err(sq)?;
        if n != 1 {
            return Err(EmbError("not_ready"));
        }
        self.event(Some(id), "start", "")?;
        Ok(Lease {
            task: id,
            token,
            until_ms: until,
        })
    }

    /// Finishes a running task with its lease token. `ok=false` retries (back to pending) until
    /// `max_attempts`, then marks the task `failed`. A parent whose children are all done becomes done.
    ///
    /// A report that comes after the lease ended is accepted as long as the step was not given back by `recover`:
    /// nobody else works on it then, so finished work is not thrown away. After `recover` the token is `bad_lease`.
    ///
    /// Errors: `not_running`, `bad_lease` (wrong token, CWE-639), `bad_text`.
    pub fn finish(&self, id: i64, token: &str, ok: bool, result: &str) -> Result<Task, EmbError> {
        if !text_ok(result, 8192) {
            return Err(EmbError("bad_text"));
        }
        let (status, lease, attempts, max): (String, Option<String>, i64, i64) = self
            .con
            .query_row(
                "SELECT status, lease, attempts, max_attempts FROM tasks WHERE id=?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(sq)?
            .ok_or(EmbError("unknown_task"))?;
        if status != "running" {
            return Err(EmbError("not_running"));
        }
        // SECURITY: only the holder of the lease may finish the step (CWE-639).
        if lease.as_deref() != Some(token) {
            return Err(EmbError("bad_lease"));
        }
        let new_status = if ok {
            "done"
        } else if attempts >= max {
            "failed"
        } else {
            "pending"
        };
        self.con
            .execute(
                "UPDATE tasks SET status=?2, lease=NULL, lease_until=NULL, result=?3, updated_ms=?4 WHERE id=?1",
                params![id, new_status, result, now_ms()],
            )
            .map_err(sq)?;
        self.event(Some(id), if ok { "done" } else { "fail" }, result)?;
        if ok {
            self.close_parents(id)?;
        }
        self.get(id)
    }

    /// Marks ancestors done when all their children are done.
    fn close_parents(&self, id: i64) -> Result<(), EmbError> {
        let mut cur = self.parent_of(id)?;
        while let Some(p) = cur {
            let open: i64 = self
                .con
                .query_row(
                    "SELECT COUNT(*) FROM tasks WHERE parent=?1 AND status!='done'",
                    [p],
                    |r| r.get(0),
                )
                .map_err(sq)?;
            if open > 0 || self.status(p)? == "done" {
                break;
            }
            self.con
                .execute(
                    "UPDATE tasks SET status='done', updated_ms=?2 WHERE id=?1",
                    params![p, now_ms()],
                )
                .map_err(sq)?;
            self.event(Some(p), "done", "all children done")?;
            cur = self.parent_of(p)?;
        }
        Ok(())
    }

    /// Returns running tasks whose lease expired before `now_ms` to pending (crash recovery).
    /// Returns how many were recovered.
    pub fn recover(&self, now: i64) -> Result<usize, EmbError> {
        let ids: Vec<i64> = {
            let mut st = self
                .con
                .prepare(
                    "SELECT id FROM tasks WHERE status='running' AND lease_until < ?1 ORDER BY id",
                )
                .map_err(sq)?;
            let v = st
                .query_map([now], |r| r.get(0))
                .map_err(sq)?
                .collect::<Result<Vec<i64>, _>>()
                .map_err(sq)?;
            v
        };
        for id in &ids {
            self.con
                .execute(
                    "UPDATE tasks SET status='pending', lease=NULL, lease_until=NULL, updated_ms=?2 WHERE id=?1",
                    params![id, now_ms()],
                )
                .map_err(sq)?;
            self.event(Some(*id), "recover", "lease expired")?;
        }
        Ok(ids.len())
    }

    /// Status counts (blocked = pending with a failed dependency).
    pub fn progress(&self) -> Result<Progress, EmbError> {
        let mut p = Progress::default();
        for t in self.list()? {
            match t.status.as_str() {
                "pending" if t.blocked => p.blocked += 1,
                "pending" => p.pending += 1,
                "running" => p.running += 1,
                "done" => p.done += 1,
                _ => p.failed += 1,
            }
        }
        Ok(p)
    }

    /// The plan as a checklist: ✓ done, ✱ running, ✗ failed, ⊘ blocked, ○ pending; children indented.
    pub fn render_checklist(&self) -> Result<String, EmbError> {
        let all = self.list()?;
        let mut out = String::new();
        fn rec(all: &[Task], parent: Option<i64>, depth: usize, out: &mut String) {
            for t in all.iter().filter(|t| t.parent == parent) {
                let mark = match t.status.as_str() {
                    "done" => "✓",
                    "running" => "✱",
                    "failed" => "✗",
                    _ if t.blocked => "⊘",
                    _ => "○",
                };
                // Titles are single-line in the checklist (no injected extra lines).
                let title: String = t
                    .title
                    .chars()
                    .map(|c| if c.is_control() { ' ' } else { c })
                    .collect();
                out.push_str(&format!("{}{} {}\n", "  ".repeat(depth), mark, title));
                if depth < 32 {
                    rec(all, Some(t.id), depth + 1, out);
                }
            }
        }
        rec(&all, None, 0, &mut out);
        Ok(out)
    }

    /// Checks the event hash chain. Returns the number of events, or `chain_broken`.
    pub fn verify_chain(&self) -> Result<usize, EmbError> {
        let mut st = self
            .con
            .prepare("SELECT task, kind, detail, at_ms, prev, hash FROM events ORDER BY seq")
            .map_err(sq)?;
        let rows = st
            .query_map([], |r| {
                Ok((
                    r.get::<_, Option<i64>>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                ))
            })
            .map_err(sq)?;
        let mut prev = GENESIS.to_string();
        let mut n = 0;
        for row in rows {
            let (task, kind, detail, at, p, h) = row.map_err(sq)?;
            if p != prev || chain_hash(&prev, task, &kind, &detail, at) != h {
                return Err(EmbError("chain_broken"));
            }
            prev = h;
            n += 1;
        }
        Ok(n)
    }

    /// Raw connection for tests that tamper with the file.
    #[doc(hidden)]
    pub fn connection(&self) -> &Connection {
        &self.con
    }
}

/// SHA-256 over the previous hash and a length-prefixed canonical row (no field-boundary ambiguity).
fn chain_hash(prev: &str, task: Option<i64>, kind: &str, detail: &str, at: i64) -> String {
    let t = task.map(|v| v.to_string()).unwrap_or_default();
    let mut s = String::from("NEXUS-EMB-LEDGER-V1\0");
    for f in [prev, &t, kind, detail, &at.to_string()] {
        s.push_str(&format!("{}:{}\0", f.len(), f));
    }
    sha256_hex(s.as_bytes())
}
