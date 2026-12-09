//! File: crates/nexus-embodb/src/saga.rs
//!
//! Purpose: EMB-18 saga journal for real actions (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md §8–9).
//! Every effector call records its target, reversibility class (`undoable`, `compensable`, `irreversible`), and
//! compensating action before or as it runs. Reverse rollback ("undo the last N steps") walks executed steps in
//! reverse sequence order, skipping or stopping cleanly at any irreversible boundary, while irreversible actions
//! (send email, submit payment, permanent delete) are strictly refused unless explicit human approval is recorded
//! by the journal itself (`approved_by_person == true`).
//!
//! Inputs: session id, action kind, target selector, reversibility class, compensating action JSON, approval bit.
//! Outputs: monotonic step sequence ids, reverse rollback plans with exact compensating payloads, verification count.
//!
//! Security controls:
//! - Hard human gate (OWASP LLM06, NIST AC-3, CWE-862): `Reversibility::Irreversible` is refused with
//!   `needs_approval` unless `approved_by_person` is true; enforced by Rust/SQLite rather than prompt instructions.
//! - Input validation & caps (CWE-20, CWE-400, CWE-770): allow-listed session/kind strings, payload <= 16 KiB,
//!   at most 50,000 non-compacted saga rows, NUL-free printable text only.
//! - Parameterised SQL (CWE-89) inside 0600 symlink-refusing SQLite files (`open_db`, `secure_delete=ON`).
//!
//! Dependencies: rusqlite, serde, serde_json, crate::store.

use std::path::Path;

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};

use crate::store::{now_ms, open_db, open_memory, printable, sq, EmbError};

/// `meta.kind` of a saga journal file.
pub const KIND: &str = "nexus-embodb-saga-v1";
/// Maximum compensating payload bytes.
pub const MAX_PAYLOAD_BYTES: usize = 16 * 1024;
/// Maximum retained saga steps before refusal.
pub const MAX_SAGA_ROWS: i64 = 50_000;

const SCHEMA: &str = "
CREATE TABLE saga_steps(
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  session TEXT NOT NULL,
  action_kind TEXT NOT NULL,
  target TEXT NOT NULL,
  reversibility TEXT NOT NULL,
  comp_kind TEXT,
  comp_target TEXT,
  comp_payload TEXT,
  approved_by_person INTEGER NOT NULL,
  reverted INTEGER NOT NULL DEFAULT 0,
  created_ms INTEGER NOT NULL,
  reverted_ms INTEGER
);
CREATE INDEX saga_session_seq ON saga_steps(session, seq DESC);
";

/// Reversibility guarantee attached to an action in the saga journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reversibility {
    /// Action has a direct native inverse (e.g. `code_undo`, `doc_undo`, toggle revert).
    Undoable,
    /// Action requires an explicit compensating call (e.g. move file back, delete created draft).
    Compensable,
    /// Action cannot be compensated once committed (e.g. external network send, payment, unlink).
    Irreversible,
}

impl Reversibility {
    fn as_str(self) -> &'static str {
        match self {
            Self::Undoable => "undoable",
            Self::Compensable => "compensable",
            Self::Irreversible => "irreversible",
        }
    }

    fn from_str(s: &str) -> Result<Self, EmbError> {
        match s {
            "undoable" => Ok(Self::Undoable),
            "compensable" => Ok(Self::Compensable),
            "irreversible" => Ok(Self::Irreversible),
            _ => Err(EmbError("store")),
        }
    }
}

/// Action required to reverse a recorded step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompensatingAction {
    pub kind: String,
    pub target: String,
    pub payload_json: String,
}

/// One step in the saga log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SagaEntry {
    pub seq: i64,
    pub session: String,
    pub action_kind: String,
    pub target: String,
    pub reversibility: Reversibility,
    pub compensating: Option<CompensatingAction>,
    pub approved_by_person: bool,
    pub reverted: bool,
    pub created_ms: i64,
    pub reverted_ms: Option<i64>,
}

/// Result of rolling back one or more steps in reverse order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct RollbackPlan {
    pub undone_seqs: Vec<i64>,
    pub skipped_irreversible: Vec<i64>,
    pub stopped_at_irreversible: bool,
    pub actions: Vec<CompensatingAction>,
}

fn check_token(s: &str, max: usize, code: &'static str) -> Result<(), EmbError> {
    let ok = !s.is_empty()
        && s.len() <= max
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._:-/".contains(c));
    if ok {
        Ok(())
    } else {
        Err(EmbError(code))
    }
}

fn check_comp(c: &CompensatingAction) -> Result<(), EmbError> {
    check_token(&c.kind, 64, "bad_compensation")?;
    if !printable(&c.target, 512)
        || c.payload_json.len() > MAX_PAYLOAD_BYTES
        || c.payload_json.contains('\0')
    {
        return Err(EmbError("bad_compensation"));
    }
    Ok(())
}

/// Persistent saga journal mapping real-world effector steps to compensating actions.
pub struct SagaJournal {
    con: Connection,
}

impl SagaJournal {
    /// Opens or creates a saga journal file (0600, symlinks refused).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EmbError> {
        Ok(Self {
            con: open_db(path.as_ref(), KIND, SCHEMA)?,
        })
    }

    /// Creates an in-memory saga journal for tests and runtime sandbox runs.
    pub fn memory() -> Result<Self, EmbError> {
        Ok(Self {
            con: open_memory(KIND, SCHEMA)?,
        })
    }

    /// Records an executed or about-to-execute action.
    ///
    /// Hard enforcement:
    /// - `Reversibility::Irreversible` without `approved_by_person == true` returns `Err(EmbError("needs_approval"))`.
    /// - `Reversibility::Compensable` without a `CompensatingAction` returns `Err(EmbError("missing_compensation"))`.
    pub fn record(
        &self,
        session: &str,
        action_kind: &str,
        target: &str,
        reversibility: Reversibility,
        compensating: Option<&CompensatingAction>,
        approved_by_person: bool,
    ) -> Result<i64, EmbError> {
        check_token(session, 64, "bad_session")?;
        check_token(action_kind, 64, "bad_action")?;
        if !printable(target, 512) {
            return Err(EmbError("bad_target"));
        }
        if reversibility == Reversibility::Irreversible && !approved_by_person {
            return Err(EmbError("needs_approval"));
        }
        if reversibility == Reversibility::Compensable && compensating.is_none() {
            return Err(EmbError("missing_compensation"));
        }
        if let Some(c) = compensating {
            check_comp(c)?;
        }
        let rows: i64 = self
            .con
            .query_row("SELECT COUNT(*) FROM saga_steps", [], |r| r.get(0))
            .map_err(sq)?;
        if rows >= MAX_SAGA_ROWS {
            return Err(EmbError("saga_full"));
        }
        self.con
            .execute(
                "INSERT INTO saga_steps(
                   session, action_kind, target, reversibility,
                   comp_kind, comp_target, comp_payload, approved_by_person, created_ms
                 ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![
                    session,
                    action_kind,
                    target,
                    reversibility.as_str(),
                    compensating.map(|c| c.kind.as_str()),
                    compensating.map(|c| c.target.as_str()),
                    compensating.map(|c| c.payload_json.as_str()),
                    approved_by_person as i64,
                    now_ms(),
                ],
            )
            .map_err(sq)?;
        Ok(self.con.last_insert_rowid())
    }

    /// Walks up to `limit` un-reverted steps in `session` backwards (most recent first) and marks
    /// reversible/compensable steps as reverted, emitting compensating actions in execution order.
    /// Stops immediately upon hitting an irreversible step so later compensating steps never skip past
    /// an irreversible barrier blindly.
    pub fn rollback_last(&self, session: &str, limit: usize) -> Result<RollbackPlan, EmbError> {
        check_token(session, 64, "bad_session")?;
        let entries = self.query_entries(Some(session), limit.clamp(1, 500), true)?;
        self.apply_rollback(&entries)
    }

    /// Walks all un-reverted steps recorded at or after `since_ms` in `session` backwards.
    pub fn rollback_since(&self, session: &str, since_ms: i64) -> Result<RollbackPlan, EmbError> {
        check_token(session, 64, "bad_session")?;
        let all = self.query_entries(Some(session), 500, true)?;
        let filtered: Vec<_> = all
            .into_iter()
            .filter(|e| e.created_ms >= since_ms)
            .collect();
        self.apply_rollback(&filtered)
    }

    fn apply_rollback(&self, entries: &[SagaEntry]) -> Result<RollbackPlan, EmbError> {
        let mut plan = RollbackPlan::default();
        let tx = self.con.unchecked_transaction().map_err(sq)?;
        let ts = now_ms();
        for e in entries {
            if e.reversibility == Reversibility::Irreversible {
                plan.skipped_irreversible.push(e.seq);
                plan.stopped_at_irreversible = true;
                break;
            }
            if let Some(ref c) = e.compensating {
                plan.actions.push(c.clone());
            }
            tx.execute(
                "UPDATE saga_steps SET reverted=1, reverted_ms=?2 WHERE seq=?1 AND reverted=0",
                params![e.seq, ts],
            )
            .map_err(sq)?;
            plan.undone_seqs.push(e.seq);
        }
        tx.commit().map_err(sq)?;
        Ok(plan)
    }

    /// Lists recorded saga entries, newest first.
    pub fn list(&self, session: Option<&str>, limit: usize) -> Result<Vec<SagaEntry>, EmbError> {
        if let Some(s) = session {
            check_token(s, 64, "bad_session")?;
        }
        self.query_entries(session, limit.clamp(1, 500), false)
    }

    fn query_entries(
        &self,
        session: Option<&str>,
        limit: usize,
        only_active: bool,
    ) -> Result<Vec<SagaEntry>, EmbError> {
        let sql = if only_active {
            "SELECT seq, session, action_kind, target, reversibility, comp_kind, comp_target, comp_payload,
                    approved_by_person, reverted, created_ms, reverted_ms
             FROM saga_steps
             WHERE (?1 IS NULL OR session=?1) AND reverted=0
             ORDER BY seq DESC LIMIT ?2"
        } else {
            "SELECT seq, session, action_kind, target, reversibility, comp_kind, comp_target, comp_payload,
                    approved_by_person, reverted, created_ms, reverted_ms
             FROM saga_steps
             WHERE (?1 IS NULL OR session=?1)
             ORDER BY seq DESC LIMIT ?2"
        };
        let mut st = self.con.prepare(sql).map_err(sq)?;
        let rows = st
            .query_map(params![session, limit as i64], |r| {
                let rev: String = r.get(4)?;
                let ck: Option<String> = r.get(5)?;
                let ct: Option<String> = r.get(6)?;
                let cp: Option<String> = r.get(7)?;
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    rev,
                    ck,
                    ct,
                    cp,
                    r.get::<_, i64>(8)? != 0,
                    r.get::<_, i64>(9)? != 0,
                    r.get::<_, i64>(10)?,
                    r.get::<_, Option<i64>>(11)?,
                ))
            })
            .map_err(sq)?;
        let mut out = Vec::new();
        for row in rows {
            let (seq, sess, ak, tgt, rev, ck, ct, cp, app, revd, cms, rms) = row.map_err(sq)?;
            let compensating = match (ck, ct, cp) {
                (Some(kind), Some(target), Some(payload_json)) => Some(CompensatingAction {
                    kind,
                    target,
                    payload_json,
                }),
                _ => None,
            };
            out.push(SagaEntry {
                seq,
                session: sess,
                action_kind: ak,
                target: tgt,
                reversibility: Reversibility::from_str(&rev)?,
                compensating,
                approved_by_person: app,
                reverted: revd,
                created_ms: cms,
                reverted_ms: rms,
            });
        }
        Ok(out)
    }
}
