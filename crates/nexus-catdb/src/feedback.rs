//! File: crates/nexus-catdb/src/feedback.rs
//!
//! Purpose: **answer feedback adjusts routing** (roadmap LRN-8). When a person says a routed answer was good, the
//! question is taught to the category it routed to (that route gets stronger for similar questions); when they
//! say it was wrong and name the right category, the question is taught there and any earlier feedback copy of it
//! in a wrong category is forgotten. It is exact and reversible (every change is one passage that `feedback_undo`
//! forgets), and needs no retraining: the category database is count-based, so one taught passage changes the
//! counts the router reads.
//!
//! Inputs: a question and a vote from the PERSON (CLI only). Outputs: taught/forgotten passages (source
//! `feedback`) and a `feedback` row per vote (question hash, routed category, chosen category, passage id).
//!
//! Security controls:
//! - Person-only: not offered as an MCP tool, so a model (or text injected into it) cannot steer routing
//!   (OWASP LLM01/LLM06, NIST AC-6). The CLI runs as the owner.
//! - The question is stored as a passage like any taught text (the person chose to vote on it); the feedback table
//!   keeps only its SHA-256, the categories and the passage id (CWE-200). `feedback_undo` forgets the passage
//!   with secure delete (inherited from `forget`).
//! - Inputs pass the same checks as `teach` (category syntax, text caps; CWE-20, CWE-400); the feedback table is
//!   capped at 100k rows (oldest undone rows dropped first, then oldest).
//!
//! Dependencies: rusqlite (workspace pin), sha2, hex, serde.

use rusqlite::{params, OptionalExtension};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::db::{parse_category, CatDb};
use crate::CatDbError;

/// Most feedback rows kept.
pub const MAX_FEEDBACK_ROWS: i64 = 100_000;
/// Source label of passages taught by feedback.
pub const FEEDBACK_SOURCE: &str = "feedback";

fn sq(_: rusqlite::Error) -> CatDbError {
    CatDbError("store")
}

/// What one vote did.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct FeedbackOutcome {
    /// Feedback row id (use it to undo).
    pub id: i64,
    /// Where the question routed before the vote (None: nothing taught yet).
    pub routed: Option<String>,
    /// `reinforced` (good answer), `moved` (right category named), `recorded` (bad, no category named).
    pub action: &'static str,
    /// The category the question was taught to, if any.
    pub taught_to: Option<String>,
    /// The passage taught (None for `recorded`).
    pub passage_id: Option<i64>,
    /// Earlier feedback passages of this question that were forgotten (they sat in a wrong category).
    pub forgotten: Vec<i64>,
}

impl CatDb {
    fn feedback_schema(&self) -> Result<(), CatDbError> {
        self.conn()
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS feedback(
                   id INTEGER PRIMARY KEY,
                   prompt_sha TEXT NOT NULL,
                   routed TEXT,
                   category TEXT,
                   vote INTEGER NOT NULL,
                   passage_id INTEGER,
                   at INTEGER NOT NULL,
                   undone INTEGER NOT NULL DEFAULT 0);
                 CREATE INDEX IF NOT EXISTS feedback_prompt ON feedback(prompt_sha, undone);",
            )
            .map_err(sq)
    }

    /// Records a person's vote on a routed answer and adjusts routing.
    ///
    /// * `prompt`: the question that was routed (same caps as `teach`).
    /// * `good`: the answer was right.
    /// * `correct`: the category it should have used (`a/b/c`), if the person named one.
    ///
    /// Errors: `bad_category`, `empty_text`, `too_long`, `no_tokens`, `too_many_passages`, `store`.
    pub fn feedback(
        &mut self,
        prompt: &str,
        good: bool,
        correct: Option<&str>,
        now: i64,
    ) -> Result<FeedbackOutcome, CatDbError> {
        self.feedback_schema()?;
        let correct = match correct {
            Some(c) => Some(parse_category(c)?.join("/")),
            None => None,
        };
        let routed = self
            .classify(prompt, 1)?
            .paths
            .into_iter()
            .next()
            .map(|p| p.category);
        let sha = hex::encode(Sha256::digest(prompt.as_bytes()));
        // Target: the named category wins; a good vote reinforces the route; a bad vote without a name only
        // removes earlier reinforcement of the wrong route (we do not guess where it belongs).
        let (action, target) = match (&correct, good) {
            (Some(c), _) => ("moved", Some(c.clone())),
            (None, true) => ("reinforced", routed.clone()),
            (None, false) => ("recorded", None),
        };
        // Forget earlier feedback copies of this question that sit outside the target (and, for a bad vote,
        // the copy in the route that was just judged wrong).
        let earlier: Vec<(i64, i64, Option<String>)> = {
            let mut st = self
                .conn()
                .prepare(
                    "SELECT id, passage_id, category FROM feedback WHERE prompt_sha = ?1 AND undone = 0 \
                     AND passage_id IS NOT NULL",
                )
                .map_err(sq)?;
            let rows = st
                .query_map(params![sha], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .map_err(sq)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(sq)?;
            rows
        };
        let mut forgotten = Vec::new();
        for (fid, pid, cat) in earlier {
            let wrong = match (&target, good) {
                (Some(t), _) => cat.as_deref() != Some(t.as_str()),
                (None, false) => cat.is_some() && cat == routed,
                (None, true) => false,
            };
            if wrong {
                // SECURITY: only a copy that a vote taught. It may be gone already, and the voted text may be a person's
                // own passage, which the vote only found (CWE-639).
                let gone = self.forget_from(pid, FEEDBACK_SOURCE).is_ok();
                self.conn()
                    .execute("UPDATE feedback SET undone = 1 WHERE id = ?1", params![fid])
                    .map_err(sq)?;
                if gone {
                    forgotten.push(pid);
                }
            }
        }
        let mut passage_id = None;
        if let Some(t) = &target {
            let o = self.teach(t, prompt, FEEDBACK_SOURCE)?;
            passage_id = Some(o.passage_id);
        }
        self.conn()
            .execute(
                "INSERT INTO feedback(prompt_sha, routed, category, vote, passage_id, at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![sha, routed, target, if good { 1 } else { -1 }, passage_id, now],
            )
            .map_err(sq)?;
        let id = self.conn().last_insert_rowid();
        // SECURITY: bounded table (CWE-400): drop undone rows first, then the oldest.
        self.conn()
            .execute(
                "DELETE FROM feedback WHERE id IN (SELECT id FROM feedback ORDER BY undone DESC, id ASC \
                 LIMIT MAX(0, (SELECT COUNT(*) FROM feedback) - ?1))",
                params![MAX_FEEDBACK_ROWS],
            )
            .map_err(sq)?;
        Ok(FeedbackOutcome {
            id,
            routed,
            action,
            taught_to: target,
            passage_id,
            forgotten,
        })
    }

    /// Undoes one vote: forgets the passage it taught (if no later vote re-used it). Returns whether anything
    /// changed. Errors: `not_found`.
    pub fn feedback_undo(&mut self, id: i64) -> Result<bool, CatDbError> {
        self.feedback_schema()?;
        let row: Option<(Option<i64>, i64)> = self
            .conn()
            .query_row(
                "SELECT passage_id, undone FROM feedback WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(sq)?;
        let (pid, undone) = row.ok_or(CatDbError("not_found"))?;
        if undone != 0 {
            return Ok(false);
        }
        if let Some(p) = pid {
            // A later vote on the same question may share this passage (teach de-duplicates): keep it then.
            let shared: i64 = self
                .conn()
                .query_row(
                    "SELECT COUNT(*) FROM feedback WHERE passage_id = ?1 AND undone = 0 AND id != ?2",
                    params![p, id],
                    |r| r.get(0),
                )
                .map_err(sq)?;
            if shared == 0 {
                // SECURITY: only a copy that a vote taught (CWE-639).
                let _ = self.forget_from(p, FEEDBACK_SOURCE);
            }
        }
        self.conn()
            .execute("UPDATE feedback SET undone = 1 WHERE id = ?1", params![id])
            .map_err(sq)?;
        Ok(true)
    }
}
