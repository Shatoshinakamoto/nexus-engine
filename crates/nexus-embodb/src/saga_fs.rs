//! File: crates/nexus-embodb/src/saga_fs.rs
//!
//! Security references in this file: CWE-22, CWE-59, CWE-377, NIST AC-3, OWASP LLM06, CWE-862, CWE-367, CWE-400 (cited in the comments below).
//!
//! Purpose: EMB-18b file-acting saga journal, "undo for the real world" (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md
//! section 9). Complements `saga.rs` (EMB-18), which RECORDS effector calls and emits rollback plans: this journal
//! PERFORMS file and settings actions itself, keeps what it needs, and undoes them exactly.
//! Every action an agent takes through the journal is recorded with a reversibility class:
//! - `undoable`: the journal holds what it needs to restore the exact earlier state and runs the undo itself
//!   (file write / create / move / delete-to-journal / mkdir, one JSON settings key);
//! - `compensable`: the action happened outside the journal (an app, a site) and has a compensating action the
//!   executor must run (draft created -> delete draft); undo lists it as due;
//! - `irreversible`: send, pay, delete without trash, or a file too large to keep a copy of. The journal refuses to
//!   record or perform it without a matching approval that only the person can grant (CLI `journal-approve`).
//!
//! Undo walks steps newest first. Before restoring a step it checks that the world still looks exactly as the step
//! left it (SHA-256 of the file, the settings value); when the person or another program changed it since, undo
//! STOPS there and reports a conflict instead of destroying their change. "Undo the last ten minutes" is
//! [`FileSaga::undo_since`].
//!
//! Inputs: relative paths, bytes, JSON values and intents from an agent (untrusted); approvals from the person (CLI).
//! Outputs: files under the configured root; journal rows; undo reports.
//!
//! Security controls:
//! - Root confinement: relative paths only (`codegraph::safe_rel`), canonical parent under the canonical root, links
//!   never followed or replaced (CWE-22, CWE-59). Writes are temp file + fsync + rename with `create_new` (CWE-377).
//! - Irreversible actions are gated by the journal, not by the prompt: an approval row bound to the exact intent
//!   (SHA-256 of the canonical intent text), granted outside the model's tools, consumed once (NIST AC-3, OWASP LLM06
//!   excessive agency, CWE-862).
//! - Undo never overwrites a change it did not make: state precondition per step (CWE-367); it stops at the first
//!   conflict so later steps are not undone out of order.
//! - Caps: one stored copy <= 16 MiB, whole journal copies <= 256 MiB, texts <= 2 KiB, 10,000 steps per saga
//!   (CWE-400, CWE-770). Deleted rows are overwritten (`secure_delete`); the file is 0600 (`store::open_db`).
//! - Errors are fixed codes (CWE-209); every SQL value is bound (CWE-89).
//!
//! Dependencies: rusqlite, serde_json, sha2 (via `store`), getrandom (temp names); all already in this crate.

use std::io::Write;
use std::path::{Path, PathBuf};

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use serde_json::Value;

use crate::codegraph::safe_rel;
use crate::store::{
    now_ms, open_db, open_memory, printable, random_token, sha256_hex, sq, EmbError,
};

const KIND: &str = "nexus-embodb-saga-fs-v1";
/// Largest file copy kept for one step; a bigger delete/overwrite is irreversible and needs approval.
pub const MAX_COPY: usize = 16 * 1024 * 1024;
/// Largest total of kept copies in one journal.
pub const MAX_TOTAL_COPIES: i64 = 256 * 1024 * 1024;
/// Largest intent / compensation / label text.
pub const MAX_TEXT: usize = 2048;
/// Most steps in one saga.
pub const MAX_STEPS: i64 = 10_000;
/// Largest settings file handled by `set_json`.
pub const MAX_SETTINGS: usize = 4 * 1024 * 1024;

const SCHEMA: &str = "
CREATE TABLE sagas(id INTEGER PRIMARY KEY, label TEXT NOT NULL, started_ms INTEGER NOT NULL);
CREATE TABLE steps(
  id INTEGER PRIMARY KEY,
  saga INTEGER NOT NULL REFERENCES sagas(id),
  at_ms INTEGER NOT NULL,
  op TEXT NOT NULL,            -- write | mkdir | move | delete | set_json | external
  class TEXT NOT NULL,         -- undoable | compensable | irreversible
  intent TEXT NOT NULL,        -- canonical text; approvals bind to its SHA-256
  intent_sha TEXT NOT NULL,
  path TEXT, path2 TEXT,       -- relative paths (move: from, to; set_json: file, key)
  before BLOB,                 -- earlier bytes / JSON value; NULL with before_present=0 means 'did not exist'
  before_present INTEGER NOT NULL DEFAULT 0,
  after_sha TEXT,              -- state the step left (file SHA-256 or JSON value SHA-256)
  compensation TEXT,
  status TEXT NOT NULL         -- done | pending_approval | approved | undone | compensation_due | compensated | conflict
);
CREATE INDEX steps_saga ON steps(saga, id);
";

/// Reversibility of one step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    /// The journal restores the exact earlier state itself.
    Undoable,
    /// The executor must run a recorded compensating action.
    Compensable,
    /// Cannot be taken back; needs the person's approval first.
    Irreversible,
}

impl Class {
    fn as_str(self) -> &'static str {
        match self {
            Class::Undoable => "undoable",
            Class::Compensable => "compensable",
            Class::Irreversible => "irreversible",
        }
    }
    /// Parses `undoable` / `compensable` / `irreversible`.
    pub fn parse(s: &str) -> Result<Class, EmbError> {
        match s {
            "undoable" => Ok(Class::Undoable),
            "compensable" => Ok(Class::Compensable),
            "irreversible" => Ok(Class::Irreversible),
            _ => Err(EmbError("bad_class")),
        }
    }
}

/// One journal step as shown to a model or the person (no stored copies).
#[derive(Debug, Clone, Serialize)]
pub struct StepInfo {
    pub id: i64,
    pub saga: i64,
    pub at_ms: i64,
    pub op: String,
    pub class: String,
    pub intent: String,
    pub compensation: Option<String>,
    pub status: String,
}

/// What an undo did.
#[derive(Debug, Clone, Default, Serialize)]
pub struct UndoReport {
    /// Steps restored exactly by the journal.
    pub restored: Vec<i64>,
    /// Compensating actions the executor must now run: (step, compensation).
    pub compensations_due: Vec<(i64, String)>,
    /// Steps that cannot be taken back: (step, intent).
    pub irreversible: Vec<(i64, String)>,
    /// The step where undo stopped because the world changed since (the person's change is kept).
    pub stopped_at: Option<i64>,
}

/// The saga journal plus the file root it may act on.
pub struct FileSaga {
    con: Connection,
    root: PathBuf,
}

/// Canonical JSON text (sorted keys, no spaces) so equal values hash equally.
fn canon(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let inner: Vec<String> = keys
                .iter()
                .map(|k| format!("{}:{}", Value::String((*k).clone()), canon(&m[*k])))
                .collect();
            format!("{{{}}}", inner.join(","))
        }
        Value::Array(a) => format!("[{}]", a.iter().map(canon).collect::<Vec<_>>().join(",")),
        _ => v.to_string(),
    }
}

/// True for a settings key: 1..=8 dot-separated segments of `[A-Za-z0-9_-]`, each 1..=64 bytes.
fn valid_key(k: &str) -> bool {
    let segs: Vec<&str> = k.split('.').collect();
    !k.is_empty()
        && segs.len() <= 8
        && segs.iter().all(|s| {
            !s.is_empty()
                && s.len() <= 64
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
}

impl FileSaga {
    /// Opens (or creates) a journal at `db` (`None`: in memory) acting on files under `root`.
    ///
    /// Errors: `bad_root`, `not_a_file`, `wrong_kind`, `io`, `store`.
    pub fn open(db: Option<&Path>, root: impl AsRef<Path>) -> Result<FileSaga, EmbError> {
        let root = std::fs::canonicalize(root.as_ref()).map_err(|_| EmbError("bad_root"))?;
        if !root.is_dir() {
            return Err(EmbError("bad_root"));
        }
        let con = match db {
            Some(p) => open_db(p, KIND, SCHEMA)?,
            None => open_memory(KIND, SCHEMA)?,
        };
        Ok(FileSaga { con, root })
    }

    /// Starts a saga (one task's actions). `label`: 1..=2 KiB printable.
    pub fn begin(&self, label: &str) -> Result<i64, EmbError> {
        if !printable(label, MAX_TEXT) {
            return Err(EmbError("bad_text"));
        }
        self.con
            .execute(
                "INSERT INTO sagas(label, started_ms) VALUES(?1, ?2)",
                params![label, now_ms()],
            )
            .map_err(sq)?;
        Ok(self.con.last_insert_rowid())
    }

    // ----- path handling -------------------------------------------------------------------------------------

    /// Resolves a relative path for an action. The parent must exist under the root; the target itself must not be
    /// a link. Returns the full path and whether a regular file is there.
    ///
    /// Security: CWE-22 (relative only + canonical parent under root), CWE-59 (links refused).
    fn target(&self, rel: &str) -> Result<(PathBuf, Option<std::fs::Metadata>), EmbError> {
        let rel = safe_rel(rel)?;
        let full = self.root.join(&rel);
        let parent = full.parent().ok_or(EmbError("bad_path"))?;
        let cp = std::fs::canonicalize(parent).map_err(|_| EmbError("no_parent"))?;
        if !cp.starts_with(&self.root) {
            return Err(EmbError("bad_path"));
        }
        let full = cp.join(full.file_name().ok_or(EmbError("bad_path"))?);
        match std::fs::symlink_metadata(&full) {
            Ok(m) if m.file_type().is_symlink() => Err(EmbError("bad_path")),
            Ok(m) => Ok((full, Some(m))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((full, None)),
            Err(_) => Err(EmbError("io")),
        }
    }

    fn read_file(path: &Path, m: &std::fs::Metadata) -> Result<Option<Vec<u8>>, EmbError> {
        if !m.file_type().is_file() {
            return Err(EmbError("not_a_file"));
        }
        if m.len() as usize > MAX_COPY {
            return Ok(None); // too large to keep a copy: caller treats the action as irreversible
        }
        std::fs::read(path).map(Some).map_err(|_| EmbError("io"))
    }

    /// Atomic write (temp in the same folder, fsync, rename). New files are 0600 on Unix.
    fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), EmbError> {
        let dir = path.parent().ok_or(EmbError("bad_path"))?;
        let perms = std::fs::metadata(path).ok().map(|m| m.permissions());
        let tmp = dir.join(format!(".embodb-saga-{}.tmp", random_token()?));
        let res = (|| -> std::io::Result<()> {
            let mut o = std::fs::OpenOptions::new();
            // SECURITY: create_new refuses an existing file or link at the temp name (CWE-59, CWE-377).
            o.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            let mut f = o.open(&tmp)?;
            f.write_all(bytes)?;
            if let Some(p) = perms {
                f.set_permissions(p)?;
            }
            f.sync_all()?;
            std::fs::rename(&tmp, path)
        })();
        if res.is_err() {
            let _ = std::fs::remove_file(&tmp);
            return Err(EmbError("io"));
        }
        Ok(())
    }

    // ----- approvals -----------------------------------------------------------------------------------------

    fn step_count(&self, saga: i64) -> Result<i64, EmbError> {
        let n: Option<i64> = self
            .con
            .query_row("SELECT COUNT(*) FROM steps WHERE saga=?1", [saga], |r| {
                r.get(0)
            })
            .optional()
            .map_err(sq)?;
        let known: i64 = self
            .con
            .query_row("SELECT COUNT(*) FROM sagas WHERE id=?1", [saga], |r| {
                r.get(0)
            })
            .map_err(sq)?;
        if known == 0 {
            return Err(EmbError("unknown_saga"));
        }
        Ok(n.unwrap_or(0))
    }

    fn copies_total(&self) -> Result<i64, EmbError> {
        self.con
            .query_row(
                "SELECT COALESCE(SUM(LENGTH(before)),0) FROM steps WHERE status IN ('done','conflict')",
                [],
                |r| r.get(0),
            )
            .map_err(sq)
    }

    /// Asks for approval of an irreversible intent: stores a `pending_approval` step and returns its id. The person
    /// grants it with [`FileSaga::approve`] (CLI only; never a model tool).
    fn request(&self, saga: i64, op: &str, intent: &str) -> Result<i64, EmbError> {
        self.con
            .execute(
                "INSERT INTO steps(saga, at_ms, op, class, intent, intent_sha, status)
                 VALUES(?1, ?2, ?3, 'irreversible', ?4, ?5, 'pending_approval')",
                params![saga, now_ms(), op, intent, sha256_hex(intent.as_bytes())],
            )
            .map_err(sq)?;
        Ok(self.con.last_insert_rowid())
    }

    /// The person approves a pending irreversible step. Only for the person's own CLI.
    ///
    /// Errors: `unknown_step`, `not_pending`.
    pub fn approve(&self, step: i64) -> Result<StepInfo, EmbError> {
        let n = self
            .con
            .execute(
                "UPDATE steps SET status='approved' WHERE id=?1 AND status='pending_approval'",
                [step],
            )
            .map_err(sq)?;
        if n == 0 {
            return Err(if self.step(step).is_ok() {
                EmbError("not_pending")
            } else {
                EmbError("unknown_step")
            });
        }
        self.step(step)
    }

    /// Checks an approval for an irreversible action: same saga, same exact intent, approved, not used.
    /// Returns the step id to fill in. `None` -> records a request and fails with `needs_approval:<id>`-style code.
    fn gate(
        &self,
        saga: i64,
        op: &str,
        intent: &str,
        approval: Option<i64>,
    ) -> Result<i64, EmbError> {
        let Some(id) = approval else {
            // Re-use an open request for the same intent so asking twice does not pile up rows.
            let open: Option<i64> = self
                .con
                .query_row(
                    "SELECT id FROM steps WHERE saga=?1 AND intent_sha=?2 AND status='pending_approval'",
                    params![saga, sha256_hex(intent.as_bytes())],
                    |r| r.get(0),
                )
                .optional()
                .map_err(sq)?;
            if open.is_none() {
                self.request(saga, op, intent)?;
            }
            return Err(EmbError("needs_approval"));
        };
        let row: Option<(i64, String, String)> = self
            .con
            .query_row(
                "SELECT saga, intent_sha, status FROM steps WHERE id=?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(sq)?;
        match row {
            // SECURITY: the approval is bound to this saga and the exact intent text, and used once (CWE-862).
            Some((s, sha, st))
                if s == saga && sha == sha256_hex(intent.as_bytes()) && st == "approved" =>
            {
                Ok(id)
            }
            _ => Err(EmbError("approval_mismatch")),
        }
    }

    /// Pending approvals, oldest first (for the person's CLI / desktop list).
    pub fn pending(&self) -> Result<Vec<StepInfo>, EmbError> {
        self.query("WHERE status='pending_approval' ORDER BY id", params![])
    }

    // ----- recording -----------------------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    fn record(
        &self,
        saga: i64,
        fill: Option<i64>,
        op: &str,
        class: Class,
        intent: &str,
        path: Option<&str>,
        path2: Option<&str>,
        before: Option<&[u8]>,
        before_present: bool,
        after_sha: Option<&str>,
        compensation: Option<&str>,
    ) -> Result<i64, EmbError> {
        if let Some(id) = fill {
            // Consume the approval row: it becomes the step itself.
            self.con
                .execute(
                    "UPDATE steps SET at_ms=?2, path=?3, path2=?4, before=?5, before_present=?6, after_sha=?7,
                     compensation=?8, status='done' WHERE id=?1 AND status='approved'",
                    params![id, now_ms(), path, path2, before, before_present as i64, after_sha, compensation],
                )
                .map_err(sq)?;
            return Ok(id);
        }
        self.con
            .execute(
                "INSERT INTO steps(saga, at_ms, op, class, intent, intent_sha, path, path2, before, before_present,
                 after_sha, compensation, status) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
                params![
                    saga,
                    now_ms(),
                    op,
                    class.as_str(),
                    intent,
                    sha256_hex(intent.as_bytes()),
                    path,
                    path2,
                    before,
                    before_present as i64,
                    after_sha,
                    compensation,
                    "done"
                ],
            )
            .map_err(sq)?;
        Ok(self.con.last_insert_rowid())
    }

    fn precheck(&self, saga: i64, extra_copy: usize) -> Result<(), EmbError> {
        if self.step_count(saga)? >= MAX_STEPS {
            return Err(EmbError("too_many_steps"));
        }
        if self.copies_total()? + extra_copy as i64 > MAX_TOTAL_COPIES {
            return Err(EmbError("journal_full"));
        }
        Ok(())
    }

    /// Writes (creates or replaces) a file. Undoable when the earlier content fits a copy (or there was none);
    /// otherwise irreversible and gated by `approval`.
    ///
    /// Errors: `bad_path`, `no_parent`, `not_a_file`, `too_large`, `needs_approval`, `approval_mismatch`,
    /// `journal_full`, `io`.
    pub fn write(
        &self,
        saga: i64,
        rel: &str,
        bytes: &[u8],
        approval: Option<i64>,
    ) -> Result<StepInfo, EmbError> {
        if bytes.len() > MAX_COPY {
            return Err(EmbError("too_large"));
        }
        let (full, m) = self.target(rel)?;
        let before = match &m {
            Some(m) => Some(Self::read_file(&full, m)?),
            None => None,
        };
        let rel = crate::codegraph::norm_sep(rel);
        let after = sha256_hex(bytes);
        let intent = format!("write {rel} sha256={after}");
        let (class, fill) = match &before {
            Some(None) => (
                Class::Irreversible,
                Some(self.gate(saga, "write", &intent, approval)?),
            ),
            _ => (Class::Undoable, None),
        };
        let copy = before.as_ref().and_then(|b| b.as_deref());
        self.precheck(saga, copy.map_or(0, |b| b.len()))?;
        Self::atomic_write(&full, bytes)?;
        let id = self.record(
            saga,
            fill,
            "write",
            class,
            &intent,
            Some(&rel),
            None,
            copy,
            copy.is_some(),
            Some(&after),
            None,
        )?;
        self.step(id)
    }

    /// Creates a folder (parent must exist). Undo removes it when it is empty again.
    pub fn mkdir(&self, saga: i64, rel: &str) -> Result<StepInfo, EmbError> {
        let (full, m) = self.target(rel)?;
        if m.is_some() {
            return Err(EmbError("exists"));
        }
        self.precheck(saga, 0)?;
        std::fs::create_dir(&full).map_err(|_| EmbError("io"))?;
        let rel = crate::codegraph::norm_sep(rel);
        let id = self.record(
            saga,
            None,
            "mkdir",
            Class::Undoable,
            &format!("mkdir {rel}"),
            Some(&rel),
            None,
            None,
            false,
            None,
            None,
        )?;
        self.step(id)
    }

    /// Moves or renames a file or folder. Refuses to replace anything at `to` (that would lose data silently).
    pub fn move_path(&self, saga: i64, from: &str, to: &str) -> Result<StepInfo, EmbError> {
        let (f, fm) = self.target(from)?;
        let (t, tm) = self.target(to)?;
        let fm = fm.ok_or(EmbError("unknown_file"))?;
        if tm.is_some() {
            return Err(EmbError("exists"));
        }
        if fm.is_dir() && t.starts_with(&f) {
            return Err(EmbError("bad_path"));
        }
        self.precheck(saga, 0)?;
        // Fingerprint what moved so undo can tell if it changed at its new place.
        let after = if fm.is_file() {
            Some(sha256_hex(&std::fs::read(&f).map_err(|_| EmbError("io"))?))
        } else {
            None
        };
        std::fs::rename(&f, &t).map_err(|_| EmbError("io"))?;
        let (from, to) = (
            crate::codegraph::norm_sep(from),
            crate::codegraph::norm_sep(to),
        );
        let id = self.record(
            saga,
            None,
            "move",
            Class::Undoable,
            &format!("move {from} -> {to}"),
            Some(&from),
            Some(&to),
            None,
            false,
            after.as_deref(),
            None,
        )?;
        self.step(id)
    }

    /// Deletes a file into the journal (undoable). A file over the copy cap would be gone for good: irreversible,
    /// gated by `approval`.
    pub fn delete(
        &self,
        saga: i64,
        rel: &str,
        approval: Option<i64>,
    ) -> Result<StepInfo, EmbError> {
        let (full, m) = self.target(rel)?;
        let m = m.ok_or(EmbError("unknown_file"))?;
        let copy = Self::read_file(&full, &m)?;
        let rel = crate::codegraph::norm_sep(rel);
        let intent = format!("delete {rel}");
        let (class, fill) = match &copy {
            Some(_) => (Class::Undoable, None),
            None => (
                Class::Irreversible,
                Some(self.gate(saga, "delete", &intent, approval)?),
            ),
        };
        self.precheck(saga, copy.as_ref().map_or(0, |c| c.len()))?;
        std::fs::remove_file(&full).map_err(|_| EmbError("io"))?;
        let id = self.record(
            saga,
            fill,
            "delete",
            class,
            &intent,
            Some(&rel),
            None,
            copy.as_deref(),
            copy.is_some(),
            None,
            None,
        )?;
        self.step(id)
    }

    /// Sets one key of a JSON settings file (object at the top; dotted keys walk nested objects, creating them).
    /// The journal keeps only that key's earlier value, so undo restores it without touching other keys the person
    /// changed meanwhile.
    pub fn set_json(
        &self,
        saga: i64,
        rel: &str,
        key: &str,
        value: &Value,
    ) -> Result<StepInfo, EmbError> {
        if !valid_key(key) {
            return Err(EmbError("bad_key"));
        }
        let (full, m) = self.target(rel)?;
        let mut doc: Value = match &m {
            Some(m) => {
                if !m.is_file() || m.len() as usize > MAX_SETTINGS {
                    return Err(EmbError("not_a_file"));
                }
                serde_json::from_slice(&std::fs::read(&full).map_err(|_| EmbError("io"))?)
                    .map_err(|_| EmbError("bad_json"))?
            }
            None => Value::Object(Default::default()),
        };
        if canon(value).len() > MAX_SETTINGS / 4 {
            return Err(EmbError("too_large"));
        }
        // Normalise: when an intermediate object is missing, the step sets the first missing segment to a nested
        // object instead, so undo removes exactly what was created (no empty objects left behind).
        let segs: Vec<&str> = key.split('.').collect();
        // First pass (read-only): how deep do existing objects go?
        let mut depth = 0;
        {
            let mut look = &doc;
            while depth + 1 < segs.len() {
                match look.get(segs[depth]) {
                    Some(v) if v.is_object() => {
                        look = v;
                        depth += 1;
                    }
                    Some(_) => return Err(EmbError("bad_json")),
                    None => break,
                }
            }
        }
        let mut eff_value = value.clone();
        for s in segs[depth + 1..].iter().rev() {
            let mut m = serde_json::Map::new();
            m.insert(s.to_string(), eff_value);
            eff_value = Value::Object(m);
        }
        let mut cur = &mut doc;
        for s in &segs[..depth] {
            cur = cur.get_mut(*s).ok_or(EmbError("bad_json"))?;
        }
        let eff_key = segs[..=depth].join(".");
        let obj = cur.as_object_mut().ok_or(EmbError("bad_json"))?;
        let last = segs[depth];
        let before = obj.get(last).map(canon);
        let vtext = canon(&eff_value);
        obj.insert(last.to_string(), eff_value);
        let out = serde_json::to_vec_pretty(&doc).map_err(|_| EmbError("bad_json"))?;
        if out.len() > MAX_SETTINGS {
            return Err(EmbError("too_large"));
        }
        self.precheck(saga, before.as_ref().map_or(0, |b| b.len()))?;
        Self::atomic_write(&full, &out)?;
        let rel = crate::codegraph::norm_sep(rel);
        let id = self.record(
            saga,
            None,
            "set_json",
            Class::Undoable,
            &if vtext.len() > 256 {
                format!(
                    "set {rel} {eff_key} sha256={}",
                    sha256_hex(vtext.as_bytes())
                )
            } else {
                format!("set {rel} {eff_key}={vtext}")
            },
            Some(&rel),
            Some(&eff_key),
            before.as_deref().map(str::as_bytes),
            before.is_some(),
            Some(&sha256_hex(vtext.as_bytes())),
            None,
        )?;
        self.step(id)
    }

    /// Records an action done OUTSIDE the journal by an executor (click Send, create a draft, pay).
    /// `compensable` needs a compensation text; `irreversible` needs an approval of this exact intent;
    /// `undoable` is refused (the journal cannot undo what it did not do).
    pub fn external(
        &self,
        saga: i64,
        class: Class,
        intent: &str,
        compensation: Option<&str>,
        approval: Option<i64>,
    ) -> Result<StepInfo, EmbError> {
        if !printable(intent, MAX_TEXT) {
            return Err(EmbError("bad_text"));
        }
        let intent = format!("external {intent}");
        let fill = match class {
            Class::Undoable => return Err(EmbError("bad_class")),
            Class::Compensable => {
                if !compensation.is_some_and(|c| printable(c, MAX_TEXT)) {
                    return Err(EmbError("needs_compensation"));
                }
                None
            }
            Class::Irreversible => Some(self.gate(saga, "external", &intent, approval)?),
        };
        self.precheck(saga, 0)?;
        let id = self.record(
            saga,
            fill,
            "external",
            class,
            &intent,
            None,
            None,
            None,
            false,
            None,
            compensation,
        )?;
        self.step(id)
    }

    /// The executor ran a due compensation.
    pub fn compensated(&self, step: i64) -> Result<StepInfo, EmbError> {
        let n = self
            .con
            .execute(
                "UPDATE steps SET status='compensated' WHERE id=?1 AND status='compensation_due'",
                [step],
            )
            .map_err(sq)?;
        if n == 0 {
            return Err(EmbError("not_due"));
        }
        self.step(step)
    }

    // ----- reading -------------------------------------------------------------------------------------------

    fn query(
        &self,
        tail: &'static str,
        p: impl rusqlite::Params,
    ) -> Result<Vec<StepInfo>, EmbError> {
        let mut st = self
            .con
            // SECURITY: `tail` is a &'static str clause from this file; values are bound (CWE-89).
            .prepare(&format!(
                "SELECT id, saga, at_ms, op, class, intent, compensation, status FROM steps {tail}"
            ))
            .map_err(sq)?;
        let v = st
            .query_map(p, |r| {
                Ok(StepInfo {
                    id: r.get(0)?,
                    saga: r.get(1)?,
                    at_ms: r.get(2)?,
                    op: r.get(3)?,
                    class: r.get(4)?,
                    intent: r.get(5)?,
                    compensation: r.get(6)?,
                    status: r.get(7)?,
                })
            })
            .map_err(sq)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sq)?;
        Ok(v)
    }

    /// One step.
    pub fn step(&self, id: i64) -> Result<StepInfo, EmbError> {
        self.query("WHERE id=?1", [id])?
            .pop()
            .ok_or(EmbError("unknown_step"))
    }

    /// Steps of a saga, oldest first (at most 10,000).
    pub fn steps(&self, saga: i64) -> Result<Vec<StepInfo>, EmbError> {
        self.query("WHERE saga=?1 ORDER BY id LIMIT 10000", [saga])
    }

    // ----- undo ----------------------------------------------------------------------------------------------

    /// Undoes one saga, newest step first.
    pub fn undo(&self, saga: i64) -> Result<UndoReport, EmbError> {
        self.step_count(saga)?;
        let ids: Vec<i64> = self.ids("WHERE saga=?1 AND status='done' ORDER BY id DESC", [saga])?;
        self.undo_ids(&ids)
    }

    /// Undoes every step taken at or after `since_ms`, across sagas, newest first ("undo the last ten minutes").
    pub fn undo_since(&self, since_ms: i64) -> Result<UndoReport, EmbError> {
        let ids = self.ids(
            "WHERE at_ms>=?1 AND status='done' ORDER BY id DESC",
            [since_ms],
        )?;
        self.undo_ids(&ids)
    }

    fn ids(&self, tail: &'static str, p: impl rusqlite::Params) -> Result<Vec<i64>, EmbError> {
        let mut st = self
            .con
            // SECURITY: `tail` is a &'static str clause from this file; values are bound (CWE-89).
            .prepare(&format!("SELECT id FROM steps {tail}"))
            .map_err(sq)?;
        let v = st
            .query_map(p, |r| r.get(0))
            .map_err(sq)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sq)?;
        Ok(v)
    }

    fn set_status(&self, id: i64, s: &str) -> Result<(), EmbError> {
        self.con
            .execute("UPDATE steps SET status=?2 WHERE id=?1", params![id, s])
            .map_err(sq)?;
        Ok(())
    }

    fn undo_ids(&self, ids: &[i64]) -> Result<UndoReport, EmbError> {
        let mut rep = UndoReport::default();
        for &id in ids {
            type Row = (
                String,
                String,
                String,
                Option<String>,
                Option<String>,
                Option<Vec<u8>>,
                i64,
                Option<String>,
                Option<String>,
            );
            let (op, class, intent, path, path2, before, present, after, comp): Row = self
                .con
                .query_row(
                    "SELECT op, class, intent, path, path2, before, before_present, after_sha, compensation
                     FROM steps WHERE id=?1",
                    [id],
                    |r| {
                        Ok((
                            r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?,
                            r.get(8)?,
                        ))
                    },
                )
                .map_err(sq)?;
            match class.as_str() {
                "compensable" => {
                    self.set_status(id, "compensation_due")?;
                    rep.compensations_due.push((id, comp.unwrap_or_default()));
                    continue;
                }
                "irreversible" if op == "external" || op == "delete" => {
                    rep.irreversible.push((id, intent));
                    continue;
                }
                _ => {}
            }
            let ok = match op.as_str() {
                "write" => self.undo_write(
                    path.as_deref(),
                    before.as_deref(),
                    present != 0,
                    after.as_deref(),
                    &class,
                )?,
                "mkdir" => self.undo_mkdir(path.as_deref())?,
                "move" => self.undo_move(path.as_deref(), path2.as_deref(), after.as_deref())?,
                "delete" => self.undo_delete(path.as_deref(), before.as_deref())?,
                "set_json" => self.undo_set(
                    path.as_deref(),
                    path2.as_deref(),
                    before.as_deref(),
                    present != 0,
                    after.as_deref(),
                )?,
                _ => false,
            };
            if ok {
                self.set_status(id, "undone")?;
                rep.restored.push(id);
            } else if class == "irreversible" {
                // An irreversible overwrite: the file can't be restored; listed, and undo goes on.
                rep.irreversible.push((id, intent));
            } else {
                // SECURITY: the world changed since this step; keep the person's change and stop (CWE-367).
                self.set_status(id, "conflict")?;
                rep.stopped_at = Some(id);
                break;
            }
        }
        Ok(rep)
    }

    fn current_sha(&self, rel: &str) -> Result<Option<String>, EmbError> {
        let (full, m) = self.target(rel)?;
        match m {
            Some(m) if m.is_file() => Ok(Some(sha256_hex(
                &std::fs::read(&full).map_err(|_| EmbError("io"))?,
            ))),
            Some(_) => Ok(Some(String::new())),
            None => Ok(None),
        }
    }

    fn undo_write(
        &self,
        rel: Option<&str>,
        before: Option<&[u8]>,
        present: bool,
        after: Option<&str>,
        class: &str,
    ) -> Result<bool, EmbError> {
        let rel = rel.ok_or(EmbError("store"))?;
        if class == "irreversible" || self.current_sha(rel)?.as_deref() != after {
            return Ok(false);
        }
        let (full, _) = self.target(rel)?;
        if present {
            Self::atomic_write(&full, before.unwrap_or_default())?;
        } else {
            std::fs::remove_file(&full).map_err(|_| EmbError("io"))?;
        }
        Ok(true)
    }

    fn undo_mkdir(&self, rel: Option<&str>) -> Result<bool, EmbError> {
        let (full, m) = self.target(rel.ok_or(EmbError("store"))?)?;
        // Only an empty folder is removed; anything put there since stays (and stops the undo).
        Ok(m.is_some_and(|m| m.is_dir()) && std::fs::remove_dir(&full).is_ok())
    }

    fn undo_move(
        &self,
        from: Option<&str>,
        to: Option<&str>,
        after: Option<&str>,
    ) -> Result<bool, EmbError> {
        let (from, to) = (from.ok_or(EmbError("store"))?, to.ok_or(EmbError("store"))?);
        let (f, fm) = self.target(from)?;
        let (t, tm) = self.target(to)?;
        let Some(tm) = tm else { return Ok(false) };
        if fm.is_some() {
            return Ok(false);
        }
        if let Some(a) = after {
            if !tm.is_file() || self.current_sha(to)?.as_deref() != Some(a) {
                return Ok(false);
            }
        }
        Ok(std::fs::rename(&t, &f).is_ok())
    }

    fn undo_delete(&self, rel: Option<&str>, before: Option<&[u8]>) -> Result<bool, EmbError> {
        let (full, m) = self.target(rel.ok_or(EmbError("store"))?)?;
        if m.is_some() {
            return Ok(false); // something new is there: keep it
        }
        Self::atomic_write(&full, before.ok_or(EmbError("store"))?)?;
        Ok(true)
    }

    fn undo_set(
        &self,
        rel: Option<&str>,
        key: Option<&str>,
        before: Option<&[u8]>,
        present: bool,
        after: Option<&str>,
    ) -> Result<bool, EmbError> {
        let (rel, key) = (rel.ok_or(EmbError("store"))?, key.ok_or(EmbError("store"))?);
        let (full, m) = self.target(rel)?;
        let Some(m) = m else { return Ok(false) };
        if !m.is_file() || m.len() as usize > MAX_SETTINGS {
            return Ok(false);
        }
        let Ok(mut doc) =
            serde_json::from_slice::<Value>(&std::fs::read(&full).map_err(|_| EmbError("io"))?)
        else {
            return Ok(false);
        };
        let segs: Vec<&str> = key.split('.').collect();
        let mut cur = &mut doc;
        for s in &segs[..segs.len() - 1] {
            match cur.get_mut(*s) {
                Some(v) => cur = v,
                None => return Ok(false),
            }
        }
        let Some(obj) = cur.as_object_mut() else {
            return Ok(false);
        };
        let last = segs[segs.len() - 1];
        // Precondition: the key still holds exactly what this step wrote.
        if obj
            .get(last)
            .map(|v| sha256_hex(canon(v).as_bytes()))
            .as_deref()
            != after
        {
            return Ok(false);
        }
        if present {
            let Ok(v) = serde_json::from_slice::<Value>(before.unwrap_or_default()) else {
                return Ok(false);
            };
            obj.insert(last.to_string(), v);
        } else {
            obj.remove(last);
        }
        let out = serde_json::to_vec_pretty(&doc).map_err(|_| EmbError("bad_json"))?;
        Self::atomic_write(&full, &out)?;
        Ok(true)
    }
}

// ----- EMB-18 measurement --------------------------------------------------------------------------------------

/// Result of [`bench`].
#[derive(Debug, Clone, Serialize)]
pub struct BenchReport {
    pub actions: usize,
    /// Actions by op.
    pub by_op: std::collections::BTreeMap<String, usize>,
    /// Actions the journal undid itself.
    pub restored: usize,
    /// After undo, every file is byte-identical and every settings file JSON-equal to the start.
    pub tree_identical: bool,
    /// Bytes of copies the journal kept vs bytes of the whole tree (what a full snapshot would keep).
    pub journal_copy_bytes: i64,
    pub tree_bytes: u64,
    pub mean_action_us: f64,
    pub undo_ms: f64,
    /// Second run: the person edits a file the agent wrote halfway through; undo must stop there and keep it.
    pub conflict_kept_person_edit: bool,
    /// Undo stopped exactly at the agent's write of that file; nothing older was undone.
    pub conflict_stopped_at_agents_write: bool,
    pub conflict_steps_undone_before_stop: usize,
}

/// Snapshot of a tree: files as bytes, `.json` files as parsed values, folders as markers.
fn snapshot(root: &Path) -> std::collections::BTreeMap<String, String> {
    let mut out = std::collections::BTreeMap::new();
    fn walk(base: &Path, dir: &Path, out: &mut std::collections::BTreeMap<String, String>) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for e in rd.flatten() {
            let p = e.path();
            let rel = p
                .strip_prefix(base)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            if p.is_dir() {
                out.insert(rel, "dir".into());
                walk(base, &p, out);
            } else {
                let b = std::fs::read(&p).unwrap_or_default();
                let v = if rel.ends_with(".json") {
                    serde_json::from_slice::<Value>(&b)
                        .map(|v| canon(&v))
                        .unwrap_or_else(|_| sha256_hex(&b))
                } else {
                    sha256_hex(&b)
                };
                out.insert(rel, v);
            }
        }
    }
    walk(root, root, &mut out);
    out
}

/// Deterministic test-data generator (xorshift64*). NOT for security: it only picks scripted bench actions.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

fn bench_tree(root: &Path, rng: &mut Rng) -> Result<(), EmbError> {
    for d in ["docs", "photos", "downloads", "projects", "music"] {
        std::fs::create_dir_all(root.join(d)).map_err(|_| EmbError("io"))?;
        for i in 0..8 {
            let len = 100 + rng.below(64 * 1024);
            let bytes: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            std::fs::write(root.join(d).join(format!("f{i}.dat")), bytes)
                .map_err(|_| EmbError("io"))?;
        }
    }
    for (i, name) in ["app.json", "editor.json", "browser.json"]
        .iter()
        .enumerate()
    {
        let v = serde_json::json!({"theme": "light", "size": 10 + i, "panel": {"open": true, "width": 300}});
        std::fs::write(root.join(name), serde_json::to_vec(&v).unwrap_or_default())
            .map_err(|_| EmbError("io"))?;
    }
    Ok(())
}

fn files_under(root: &Path) -> Vec<String> {
    snapshot(root)
        .into_iter()
        .filter(|(k, v)| v != "dir" && !k.ends_with(".json"))
        .map(|(k, _)| k)
        .collect()
}

fn dirs_under(root: &Path) -> Vec<String> {
    snapshot(root)
        .into_iter()
        .filter(|(_, v)| v == "dir")
        .map(|(k, _)| k)
        .collect()
}

/// One scripted run of `actions` random file/settings actions (organise files, edit, tidy settings).
fn script(
    s: &FileSaga,
    g: i64,
    root: &Path,
    actions: usize,
    rng: &mut Rng,
    by_op: &mut std::collections::BTreeMap<String, usize>,
    spent: &mut std::time::Duration,
) -> Result<Vec<String>, EmbError> {
    let mut written = Vec::new();
    let mut done = 0;
    let mut n = 0u32;
    while done < actions {
        n += 1;
        let files = files_under(root);
        let dirs = dirs_under(root);
        let op = rng.below(6);
        // Only the journal call is timed (not the bench's own tree listing).
        let t = std::time::Instant::now();
        let r = match op {
            0 if !files.is_empty() => {
                let f = &files[rng.below(files.len())];
                let bytes: Vec<u8> = (0..(10 + rng.below(4096)))
                    .map(|_| rng.next() as u8)
                    .collect();
                written.push(f.clone());
                s.write(g, f, &bytes, None).map(|_| "write")
            }
            1 => {
                let d = if dirs.is_empty() {
                    String::new()
                } else {
                    format!("{}/", dirs[rng.below(dirs.len())])
                };
                let f = format!("{d}new{n}.txt");
                written.push(f.clone());
                s.write(g, &f, format!("note {n}").as_bytes(), None)
                    .map(|_| "create")
            }
            2 => {
                let d = if dirs.is_empty() {
                    String::new()
                } else {
                    format!("{}/", dirs[rng.below(dirs.len())])
                };
                s.mkdir(g, &format!("{d}sorted{n}")).map(|_| "mkdir")
            }
            3 if !files.is_empty() && !dirs.is_empty() => {
                let f = &files[rng.below(files.len())];
                let d = &dirs[rng.below(dirs.len())];
                let name = f.rsplit('/').next().unwrap_or("x");
                s.move_path(g, f, &format!("{d}/{n}-{name}"))
                    .map(|_| "move")
            }
            4 if !files.is_empty() => {
                let f = &files[rng.below(files.len())];
                s.delete(g, f, None).map(|_| "delete")
            }
            _ => {
                let file = ["app.json", "editor.json", "browser.json"][rng.below(3)];
                let key = [
                    "theme",
                    "size",
                    "panel.width",
                    "panel.open",
                    "fonts.mono.size",
                    "new.flag",
                ][rng.below(6)];
                s.set_json(g, file, key, &serde_json::json!(rng.below(100)))
                    .map(|_| "settings")
            }
        };
        *spent += t.elapsed();
        match r {
            Ok(op) => {
                *by_op.entry(op.to_string()).or_default() += 1;
                done += 1;
            }
            Err(EmbError("exists")) | Err(EmbError("bad_path")) => {} // e.g. moving a folder into itself: skip
            Err(e) => return Err(e),
        }
    }
    Ok(written)
}

/// EMB-18 measurement: a scripted organise/edit/settings run of `actions` steps on a generated tree inside the
/// empty folder `scratch`, then undo; and a second run where the person edits a file the agent wrote halfway.
///
/// Errors: `bad_root` (scratch missing or not empty), `io`, `store`.
pub fn bench(scratch: &Path, actions: usize, seed: u64) -> Result<BenchReport, EmbError> {
    let empty = std::fs::read_dir(scratch)
        .map_err(|_| EmbError("bad_root"))?
        .next()
        .is_none();
    if !empty || actions == 0 || actions > 5000 {
        return Err(EmbError("bad_root"));
    }
    let mut rng = Rng(seed.max(1));
    let run1 = scratch.join("run1");
    std::fs::create_dir(&run1).map_err(|_| EmbError("io"))?;
    bench_tree(&run1, &mut rng)?;
    let start = snapshot(&run1);
    let tree_bytes: u64 = files_under(&run1)
        .iter()
        .filter_map(|f| std::fs::metadata(run1.join(f)).ok())
        .map(|m| m.len())
        .sum();
    let s = FileSaga::open(None, &run1)?;
    let g = s.begin("bench")?;
    let mut by_op = std::collections::BTreeMap::new();
    let mut act = std::time::Duration::ZERO;
    script(&s, g, &run1, actions, &mut rng, &mut by_op, &mut act)?;
    let journal_copy_bytes = s.copies_total()?;
    let t1 = std::time::Instant::now();
    let rep = s.undo(g)?;
    let undo = t1.elapsed();
    let tree_identical = snapshot(&run1) == start;

    // Run 2: conflict.
    let run2 = scratch.join("run2");
    std::fs::create_dir(&run2).map_err(|_| EmbError("io"))?;
    bench_tree(&run2, &mut rng)?;
    let s2 = FileSaga::open(None, &run2)?;
    let g2 = s2.begin("bench-conflict")?;
    let half = actions / 2;
    let mut by2 = std::collections::BTreeMap::new();
    let mut spent2 = std::time::Duration::ZERO;
    let written = script(&s2, g2, &run2, half.max(1), &mut rng, &mut by2, &mut spent2)?;
    // The person edits the last file the agent wrote that still exists.
    let target = written
        .iter()
        .rev()
        .find(|f| run2.join(f).is_file())
        .cloned();
    let person = b"the person's own edit".to_vec();
    if let Some(t) = &target {
        std::fs::write(run2.join(t), &person).map_err(|_| EmbError("io"))?;
    }
    script(
        &s2,
        g2,
        &run2,
        actions - half.max(1),
        &mut rng,
        &mut by2,
        &mut spent2,
    )?;
    let rep2 = s2.undo(g2)?;
    // Right stop: the step undo stopped at is the agent's last write of the file the person edited, and every
    // step before it is still in place.
    let stop_ok = match (rep2.stopped_at, &target) {
        (Some(id), Some(t)) => {
            let st = s2.step(id)?;
            st.intent.starts_with(&format!("write {t} "))
                && s2
                    .steps(g2)?
                    .iter()
                    .filter(|x| x.id < id)
                    .all(|x| x.status == "done")
        }
        (None, None) => true,
        _ => false,
    };
    let kept = target.as_ref().is_none_or(|t| {
        std::fs::read(run2.join(t))
            .map(|b| b == person)
            .unwrap_or(false)
    });
    Ok(BenchReport {
        actions,
        by_op,
        restored: rep.restored.len(),
        tree_identical,
        journal_copy_bytes,
        tree_bytes,
        mean_action_us: act.as_secs_f64() * 1e6 / actions as f64,
        undo_ms: undo.as_secs_f64() * 1e3,
        conflict_kept_person_edit: kept,
        conflict_stopped_at_agents_write: stop_ok,
        conflict_steps_undone_before_stop: rep2.restored.len(),
    })
}
