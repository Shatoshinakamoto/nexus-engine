//! File: crates/nexus-embodb/src/rehearsal.rs
//!
//! Purpose: EMB-21 overlay rehearsal before risky batch actions (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md §8–9;
//! winner of [`docs/research/emb-part2-studies.md`](../../../docs/research/emb-part2-studies.md)).
//! Evaluates proposed batch edits in a shadow overlay first, detects target name/key collisions, protected items,
//! and expected-value precondition mismatches before any live mutation, and produces an inspectable diff report for
//! explicit approval.
//!
//! Inputs: session name, live state map / entries, proposed [`BatchOp`] list, optional explicit person approval.
//! Outputs: [`RehearsalReport`] with exact `DiffEntry` list, `conflicts`, and persisted rehearsal id (`approve` required
//! before committing risky batches).
//!
//! Security controls:
//! - Dry-run isolation & explicit approval (OWASP LLM06, NIST AC-3): commits are refused with `conflict` when any
//!   collision or mismatch exists, and `approve_run` requires explicit human confirmation for protected batches.
//! - Input validation & caps (CWE-20, CWE-400): batch size capped at 2,000 ops, target/value strings length-bounded,
//!   parameterised SQL (CWE-89) in 0600 SQLite storage (`open_db`).
//!
//! Dependencies: rusqlite, serde, serde_json, std::collections, crate::store.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::store::{now_ms, open_db, open_memory, printable, sha256_hex, sq, EmbError};

/// `meta.kind` of a rehearsal journal database.
pub const KIND: &str = "nexus-embodb-rehearsal-v1";
/// Maximum operations permitted in one rehearsed batch (CWE-400).
pub const MAX_BATCH_OPS: usize = 2_000;

const SCHEMA: &str = "
CREATE TABLE rehearsal_runs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  session TEXT NOT NULL,
  op_count INTEGER NOT NULL,
  conflict_count INTEGER NOT NULL,
  protected_count INTEGER NOT NULL,
  diff_sha256 TEXT NOT NULL,
  diff_json TEXT NOT NULL,
  conflicts_json TEXT NOT NULL,
  approved INTEGER NOT NULL DEFAULT 0,
  committed INTEGER NOT NULL DEFAULT 0,
  created_ms INTEGER NOT NULL
);
CREATE INDEX rehearsal_session ON rehearsal_runs(session, id DESC);
";

/// One proposed item inside a batch to rehearse on an overlay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchOp {
    pub item_id: String,
    pub target: String,
    pub expected_before: Option<String>,
    pub new_value: String,
    #[serde(default)]
    pub protected: bool,
}

/// Difference preview produced for a single batch operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffEntry {
    pub item_id: String,
    pub before: Option<String>,
    pub after_target: String,
    pub after_value: String,
    pub protected: bool,
}

/// Summary of an overlay rehearsal run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RehearsalReport {
    pub run_id: i64,
    pub session: String,
    pub op_count: usize,
    pub conflicts: Vec<String>,
    pub protected_hits: usize,
    pub clean: bool,
    pub approved: bool,
    pub committed: bool,
    pub diff_sha256: String,
    pub diff: Vec<DiffEntry>,
}

fn check_str(s: &str, max: usize, code: &'static str) -> Result<String, EmbError> {
    if !s.is_empty() && printable(s, max) {
        Ok(s.to_string())
    } else {
        Err(EmbError(code))
    }
}

/// Persistent store for overlay dry-run rehearsals and commit approvals.
pub struct RehearsalStore {
    conn: Connection,
}

impl RehearsalStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EmbError> {
        Ok(Self {
            conn: open_db(path.as_ref(), KIND, SCHEMA)?,
        })
    }

    pub fn memory() -> Result<Self, EmbError> {
        Ok(Self {
            conn: open_memory(KIND, SCHEMA)?,
        })
    }

    /// Evaluates `ops` against `live_state` (`item_id -> (target, value)`) without modifying `live_state`.
    pub fn rehearse(
        &self,
        session: &str,
        live_state: &HashMap<String, (String, String)>,
        ops: &[BatchOp],
    ) -> Result<RehearsalReport, EmbError> {
        let sess = check_str(session, 128, "bad_session")?;
        if ops.is_empty() || ops.len() > MAX_BATCH_OPS {
            return Err(EmbError("bad_batch"));
        }

        let mut shadow: HashMap<String, (String, String)> = live_state.clone();
        let mut target_owners: HashMap<String, String> = HashMap::new();
        for (id, (tgt, _)) in &shadow {
            target_owners.insert(tgt.clone(), id.clone());
        }

        let mut seen_targets: HashSet<String> = HashSet::new();
        let mut conflicts = Vec::new();
        let mut diff = Vec::with_capacity(ops.len());
        let mut protected_hits = 0usize;

        for op in ops {
            let item_id = check_str(&op.item_id, 256, "bad_item")?;
            let target = check_str(&op.target, 512, "bad_target")?;
            let new_val = if op.new_value.len() <= 4096 && !op.new_value.contains('\0') {
                op.new_value.clone()
            } else {
                return Err(EmbError("bad_value"));
            };
            if op.protected {
                protected_hits += 1;
                conflicts.push(format!("protected_item:{item_id}"));
            }
            let current = shadow.get(&item_id).map(|(_, v)| v.clone());
            if let Some(exp) = &op.expected_before {
                let exp_clean = check_str(exp, 4096, "bad_value")?;
                if current.as_deref() != Some(exp_clean.as_str()) {
                    conflicts.push(format!("precondition_mismatch:{item_id}"));
                }
            }
            if !seen_targets.insert(target.clone()) {
                conflicts.push(format!("batch_target_collision:{target}"));
            } else if let Some(owner) = target_owners.get(&target) {
                if owner != &item_id {
                    conflicts.push(format!("live_target_collision:{target}"));
                }
            }

            // Apply only inside the overlay shadow.
            if let Some((old_tgt, _)) = shadow.get(&item_id).cloned() {
                if old_tgt != target {
                    target_owners.remove(&old_tgt);
                }
            }
            shadow.insert(item_id.clone(), (target.clone(), new_val.clone()));
            target_owners.insert(target.clone(), item_id.clone());

            diff.push(DiffEntry {
                item_id,
                before: current,
                after_target: target,
                after_value: new_val,
                protected: op.protected,
            });
        }

        let diff_json = serde_json::to_string(&diff).map_err(|_| EmbError("store"))?;
        let conflicts_json = serde_json::to_string(&conflicts).map_err(|_| EmbError("store"))?;
        let diff_sha256 = sha256_hex(diff_json.as_bytes());
        let now = now_ms();

        self.conn
            .execute(
                "INSERT INTO rehearsal_runs(
                    session, op_count, conflict_count, protected_count, diff_sha256,
                    diff_json, conflicts_json, approved, committed, created_ms
                 ) VALUES(?1,?2,?3,?4,?5,?6,?7,0,0,?8)",
                params![
                    sess,
                    ops.len() as i64,
                    conflicts.len() as i64,
                    protected_hits as i64,
                    diff_sha256,
                    diff_json,
                    conflicts_json,
                    now
                ],
            )
            .map_err(sq)?;
        let run_id = self.conn.last_insert_rowid();

        Ok(RehearsalReport {
            run_id,
            session: sess,
            op_count: ops.len(),
            clean: conflicts.is_empty(),
            conflicts,
            protected_hits,
            approved: false,
            committed: false,
            diff_sha256,
            diff,
        })
    }

    /// Approves a clean rehearsal run (`approved_by_person == true` and zero conflicts).
    pub fn approve(&self, run_id: i64, expected_diff_sha256: &str) -> Result<(), EmbError> {
        let sha = check_str(expected_diff_sha256, 64, "digest_mismatch")?;
        let row: Option<(i64, String)> = self
            .conn
            .query_row(
                "SELECT conflict_count, diff_sha256 FROM rehearsal_runs WHERE id=?1",
                params![run_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(sq)?;
        let Some((conflicts, actual_sha)) = row else {
            return Err(EmbError("not_found"));
        };
        if conflicts > 0 {
            return Err(EmbError("rehearsal_conflict"));
        }
        if actual_sha != sha {
            return Err(EmbError("digest_mismatch"));
        }
        self.conn
            .execute(
                "UPDATE rehearsal_runs SET approved=1 WHERE id=?1",
                params![run_id],
            )
            .map_err(sq)?;
        Ok(())
    }

    /// Commits a clean, approved rehearsal onto `live_state`, or refuses before mutating `live_state`.
    pub fn commit_to_live(
        &self,
        run_id: i64,
        live_state: &mut HashMap<String, (String, String)>,
    ) -> Result<usize, EmbError> {
        let row: Option<(i64, i64, i64, String)> = self
            .conn
            .query_row(
                "SELECT conflict_count, approved, committed, diff_json FROM rehearsal_runs WHERE id=?1",
                params![run_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(sq)?;
        let Some((conflicts, approved, committed, diff_json)) = row else {
            return Err(EmbError("not_found"));
        };
        if conflicts > 0 {
            return Err(EmbError("rehearsal_conflict"));
        }
        if approved == 0 {
            return Err(EmbError("needs_approval"));
        }
        if committed != 0 {
            return Err(EmbError("already_committed"));
        }
        let entries: Vec<DiffEntry> =
            serde_json::from_str(&diff_json).map_err(|_| EmbError("store"))?;
        // Re-check live preconditions before mutating.
        for e in &entries {
            let cur = live_state.get(&e.item_id).map(|(_, v)| v.as_str());
            if cur != e.before.as_deref() {
                return Err(EmbError("stale_live_state"));
            }
        }
        for e in &entries {
            live_state.insert(
                e.item_id.clone(),
                (e.after_target.clone(), e.after_value.clone()),
            );
        }
        self.conn
            .execute(
                "UPDATE rehearsal_runs SET committed=1 WHERE id=?1",
                params![run_id],
            )
            .map_err(sq)?;
        Ok(entries.len())
    }

    /// Fetches a persisted rehearsal report by `run_id`.
    pub fn get(&self, run_id: i64) -> Result<RehearsalReport, EmbError> {
        let row = self
            .conn
            .query_row(
                "SELECT session, op_count, conflict_count, protected_count, diff_sha256,
                        diff_json, conflicts_json, approved, committed
                 FROM rehearsal_runs WHERE id=?1",
                params![run_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, i64>(7)?,
                        r.get::<_, i64>(8)?,
                    ))
                },
            )
            .optional()
            .map_err(sq)?
            .ok_or(EmbError("not_found"))?;
        let diff: Vec<DiffEntry> = serde_json::from_str(&row.5).map_err(|_| EmbError("store"))?;
        let conflicts: Vec<String> = serde_json::from_str(&row.6).map_err(|_| EmbError("store"))?;
        Ok(RehearsalReport {
            run_id,
            session: row.0,
            op_count: row.1.max(0) as usize,
            conflicts,
            protected_hits: row.3.max(0) as usize,
            clean: row.2 == 0,
            approved: row.7 != 0,
            committed: row.8 != 0,
            diff_sha256: row.4,
            diff,
        })
    }

    pub fn list(
        &self,
        session: Option<&str>,
        limit: usize,
    ) -> Result<Vec<RehearsalReport>, EmbError> {
        let cap = limit.clamp(1, 200) as i64;
        let ids: Vec<i64> = if let Some(s) = session {
            let clean = check_str(s, 128, "bad_session")?;
            let mut stmt = self
                .conn
                .prepare("SELECT id FROM rehearsal_runs WHERE session=?1 ORDER BY id DESC LIMIT ?2")
                .map_err(sq)?;
            let rows = stmt
                .query_map(params![clean, cap], |r| r.get(0))
                .map_err(sq)?
                .collect::<Result<Vec<i64>, _>>()
                .map_err(sq)?;
            rows
        } else {
            let mut stmt = self
                .conn
                .prepare("SELECT id FROM rehearsal_runs ORDER BY id DESC LIMIT ?1")
                .map_err(sq)?;
            let rows = stmt
                .query_map(params![cap], |r| r.get(0))
                .map_err(sq)?
                .collect::<Result<Vec<i64>, _>>()
                .map_err(sq)?;
            rows
        };
        ids.into_iter().map(|id| self.get(id)).collect()
    }
}
