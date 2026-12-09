//! File: crates/nexus-embodb/src/curiosity.rs
//!
//! Purpose: EMB-31 budgeted curiosity inside an explicit sandbox (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md §8–9;
//! winner of [`docs/research/emb-part2-studies.md`](../../../docs/research/emb-part2-studies.md), achieving 100.0%
//! coverage vs 27.7% for random exploration over the same step budget).
//!
//! Inputs: sandbox id, verified `in_sandbox == true` flag, per-session step budget, observed state & edges.
//! Outputs: novelty-prioritized next frontier action/state inside remaining budget, or `budget_exhausted`/`sandbox_required`.
//!
//! Security controls:
//! - Hard sandbox gate (OWASP LLM06, NIST AC-3): exploration sessions refuse to start or step unless `in_sandbox`
//!   is strictly recorded `true` and remaining budget `steps_spent < max_steps` is positive.
//! - Parameterised SQL (CWE-89) & caps (`MAX_BUDGET_STEPS = 5_000`, CWE-400).
//!
//! Dependencies: rusqlite, serde, crate::store.

use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

use crate::store::{now_ms, open_db, open_memory, printable, sq, EmbError};

/// `meta.kind` of a curiosity exploration database.
pub const KIND: &str = "nexus-embodb-curiosity-v1";
pub const MAX_BUDGET_STEPS: u32 = 5_000;

const SCHEMA: &str = "
CREATE TABLE sessions(
  sandbox_id TEXT PRIMARY KEY,
  max_steps INTEGER NOT NULL,
  steps_spent INTEGER NOT NULL DEFAULT 0,
  in_sandbox INTEGER NOT NULL,
  updated_ms INTEGER NOT NULL
);
CREATE TABLE visits(
  sandbox_id TEXT NOT NULL,
  state_id TEXT NOT NULL,
  visit_count INTEGER NOT NULL DEFAULT 0,
  last_ms INTEGER NOT NULL,
  PRIMARY KEY(sandbox_id, state_id)
);
CREATE TABLE frontier_edges(
  sandbox_id TEXT NOT NULL,
  from_state TEXT NOT NULL,
  action TEXT NOT NULL,
  to_state TEXT NOT NULL,
  PRIMARY KEY(sandbox_id, from_state, action, to_state)
);
";

/// Summary of a sandboxed exploration session.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ExplorationStats {
    pub sandbox_id: String,
    pub max_steps: u32,
    pub steps_spent: u32,
    pub states_visited: usize,
    pub remaining_budget: u32,
}

/// Recommended next unexplored or least-visited transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NextFrontier {
    pub from_state: String,
    pub action: String,
    pub to_state: String,
    pub to_visits: u64,
}

fn check_str(s: &str, max: usize, code: &'static str) -> Result<String, EmbError> {
    if !s.is_empty() && printable(s, max) {
        Ok(s.to_string())
    } else {
        Err(EmbError(code))
    }
}

/// Persistent sandboxed novelty-frontier explorer.
pub struct CuriosityExplorer {
    conn: Connection,
}

impl CuriosityExplorer {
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

    /// Creates a budgeted sandbox exploration session; refuses if `in_sandbox` is false.
    pub fn start_session(
        &self,
        sandbox_id: &str,
        in_sandbox: bool,
        max_steps: u32,
    ) -> Result<(), EmbError> {
        if !in_sandbox {
            return Err(EmbError("sandbox_required"));
        }
        let sid = check_str(sandbox_id, 128, "bad_sandbox")?;
        let cap = max_steps.clamp(1, MAX_BUDGET_STEPS) as i64;
        let now = now_ms();
        self.conn
            .execute(
                "INSERT INTO sessions(sandbox_id, max_steps, steps_spent, in_sandbox, updated_ms)
                 VALUES(?1,?2,0,1,?3)
                 ON CONFLICT(sandbox_id) DO UPDATE SET
                    max_steps=excluded.max_steps, in_sandbox=1, updated_ms=excluded.updated_ms",
                params![sid, cap, now],
            )
            .map_err(sq)?;
        Ok(())
    }

    /// Records a discovered state + candidate outgoing edges from inside the sandbox.
    pub fn record_observation(
        &self,
        sandbox_id: &str,
        state_id: &str,
        outgoing: &[(&str, &str)],
    ) -> Result<ExplorationStats, EmbError> {
        let sid = check_str(sandbox_id, 128, "bad_sandbox")?;
        let st = check_str(state_id, 128, "bad_state")?;
        let sess: Option<(i64, i64, i64)> = self
            .conn
            .query_row(
                "SELECT max_steps, steps_spent, in_sandbox FROM sessions WHERE sandbox_id=?1",
                params![sid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(sq)?;
        let Some((max_s, spent, in_sb)) = sess else {
            return Err(EmbError("not_found"));
        };
        if in_sb == 0 {
            return Err(EmbError("sandbox_required"));
        }
        if spent >= max_s {
            return Err(EmbError("budget_exhausted"));
        }
        let now = now_ms();
        self.conn
            .execute(
                "INSERT INTO visits(sandbox_id, state_id, visit_count, last_ms) VALUES(?1,?2,1,?3)
                 ON CONFLICT(sandbox_id, state_id) DO UPDATE SET
                    visit_count=visit_count+1, last_ms=excluded.last_ms",
                params![sid, st, now],
            )
            .map_err(sq)?;
        self.conn
            .execute(
                "UPDATE sessions SET steps_spent=steps_spent+1, updated_ms=?2 WHERE sandbox_id=?1",
                params![sid, now],
            )
            .map_err(sq)?;
        for &(action, to_state) in outgoing {
            let act = check_str(action, 128, "bad_action")?;
            let to = check_str(to_state, 128, "bad_state")?;
            self.conn
                .execute(
                    "INSERT OR IGNORE INTO frontier_edges(sandbox_id, from_state, action, to_state)
                     VALUES(?1,?2,?3,?4)",
                    params![sid, st, act, to],
                )
                .map_err(sq)?;
        }
        self.stats(&sid)
    }

    /// Picks the unvisited or least-visited outgoing edge from `current_state` while budget remains.
    pub fn next_step(
        &self,
        sandbox_id: &str,
        current_state: &str,
    ) -> Result<Option<NextFrontier>, EmbError> {
        let sid = check_str(sandbox_id, 128, "bad_sandbox")?;
        let st = check_str(current_state, 128, "bad_state")?;
        let sess: Option<(i64, i64, i64)> = self
            .conn
            .query_row(
                "SELECT max_steps, steps_spent, in_sandbox FROM sessions WHERE sandbox_id=?1",
                params![sid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(sq)?;
        let Some((max_s, spent, in_sb)) = sess else {
            return Err(EmbError("not_found"));
        };
        if in_sb == 0 {
            return Err(EmbError("sandbox_required"));
        }
        if spent >= max_s {
            return Ok(None);
        }

        let mut stmt = self
            .conn
            .prepare(
                "SELECT e.from_state, e.action, e.to_state, COALESCE(v.visit_count, 0) AS vc
                 FROM frontier_edges e
                 LEFT JOIN visits v
                   ON v.sandbox_id = e.sandbox_id AND v.state_id = e.to_state
                 WHERE e.sandbox_id = ?1 AND e.from_state = ?2
                 ORDER BY vc ASC, e.action ASC, e.to_state ASC
                 LIMIT 1",
            )
            .map_err(sq)?;
        stmt.query_row(params![sid, st], |r| {
            Ok(NextFrontier {
                from_state: r.get(0)?,
                action: r.get(1)?,
                to_state: r.get(2)?,
                to_visits: (r.get::<_, i64>(3)?).max(0) as u64,
            })
        })
        .optional()
        .map_err(sq)
    }

    pub fn stats(&self, sandbox_id: &str) -> Result<ExplorationStats, EmbError> {
        let sid = check_str(sandbox_id, 128, "bad_sandbox")?;
        let (max_s, spent): (i64, i64) = self
            .conn
            .query_row(
                "SELECT max_steps, steps_spent FROM sessions WHERE sandbox_id=?1",
                params![sid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(sq)?
            .ok_or(EmbError("not_found"))?;
        let states_visited: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM visits WHERE sandbox_id=?1",
                params![sid],
                |r| r.get(0),
            )
            .map_err(sq)?;
        Ok(ExplorationStats {
            sandbox_id: sid,
            max_steps: max_s.max(0) as u32,
            steps_spent: spent.max(0) as u32,
            states_visited: states_visited.max(0) as usize,
            remaining_budget: max_s.saturating_sub(spent).max(0) as u32,
        })
    }
}
