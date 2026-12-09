//! File: crates/nexus-catdb/src/insights.rs
//!
//! Purpose: LRN-11 (docs/roadmap/DB-SELF-LEARNING-PLAN.md), the "inspect it" features developers ask a learning
//! database for:
//! - [`CatDb::explain`]: why a prompt was routed where it went: per tree level, the chosen category, the runner-up
//!   and the prompt tokens that pushed the choice most (their share of the score gap).
//! - [`CatDb::knowledge_at`]: time travel over the append-only operation log (`op_log`, written by teach/forget):
//!   which categories held how many passages and tokens at a past moment, and what changed since.
//! - [`CatDb::install_views`]: read-only SQL views (`v_categories`, `v_lessons_by_tool`, `v_regressions`,
//!   `v_top_failures`, `v_recent_ops`) so any SQLite tool can inspect the database without knowing the schema.
//!
//! Inputs and trust boundaries: prompts are untrusted text (same caps and tokenizer as routing); everything else
//! reads the owner's own file. Nothing here changes knowledge; views are read-only by nature (SQLite views
//! cannot be written without triggers, and none are created).
//!
//! Security controls: CWE-89 (bound parameters; view SQL is fixed text), CWE-400 (token and row caps), CWE-200
//! (the operation log holds ids, categories, digests and counts, never passage text).
//!
//! Dependencies: rusqlite, serde (workspace pins).

use std::collections::BTreeMap;

use rusqlite::params;
use serde::Serialize;

use crate::db::{CatDb, MAX_DEPTH, MAX_PROMPT_BYTES, MAX_QUERY_TOKENS};
use crate::text::{counts, tokenize, top_tokens};
use crate::CatDbError;

const ALPHA: f64 = 1.0;

/// One token's push toward the chosen category over the runner-up.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct TokenPush {
    pub token: String,
    /// Score difference this token adds (chosen minus runner-up, natural log units).
    pub push: f64,
}

/// One level of an explained route.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ExplainedLevel {
    pub chosen: String,
    pub runner_up: Option<String>,
    /// Total score gap (chosen minus runner-up); `prior_gap + sum(token pushes)`.
    pub gap: f64,
    /// Part of the gap that comes from category sizes (how many passages each holds).
    pub prior_gap: f64,
    /// Strongest tokens, largest push first (at most 8).
    pub top_tokens: Vec<TokenPush>,
}

/// A route with its reasons.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Explanation {
    pub path: String,
    pub levels: Vec<ExplainedLevel>,
    pub unknown_tokens: Vec<String>,
}

/// Knowledge at a moment (from the operation log).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct KnowledgeAt {
    pub at: i64,
    /// First logged operation (`None` = empty log). Passages taught before the log existed are not counted.
    pub log_started_at: Option<i64>,
    /// category -> (passages, tokens) alive at `at`.
    pub categories: BTreeMap<String, (i64, i64)>,
    /// Operations after `at` (up to now): teaches and forgets.
    pub taught_since: i64,
    pub forgotten_since: i64,
}

fn sq(_: rusqlite::Error) -> CatDbError {
    CatDbError("store")
}

impl CatDb {
    /// Explains the greedy route of `prompt` (the same scores as [`CatDb::classify`] with beam 1).
    ///
    /// Errors: `empty_text`, `text_too_large`, `store`.
    pub fn explain(&self, prompt: &str) -> Result<Explanation, CatDbError> {
        if prompt.trim().is_empty() {
            return Err(CatDbError("empty_text"));
        }
        if prompt.len() > MAX_PROMPT_BYTES {
            return Err(CatDbError("text_too_large"));
        }
        let q = top_tokens(&counts(&tokenize(prompt)), MAX_QUERY_TOKENS);
        let con = self.conn();
        let v: i64 = con
            .query_row("SELECT COUNT(*) FROM node_token WHERE node = 1", [], |r| {
                r.get(0)
            })
            .map_err(sq)?;
        let v = v.max(1) as f64;
        let mut tok_st = con
            .prepare_cached("SELECT count FROM node_token WHERE node = ?1 AND token = ?2")
            .map_err(sq)?;
        let mut count = |node: i64, t: &str| -> Result<f64, CatDbError> {
            let mut rows = tok_st.query(params![node, t]).map_err(sq)?;
            Ok(match rows.next().map_err(sq)? {
                Some(r) => r.get::<_, i64>(0).map_err(sq)?.max(0) as f64,
                None => 0.0,
            })
        };
        let mut unknown = Vec::new();
        for (t, _) in &q {
            if count(1, t)? == 0.0 {
                unknown.push(t.clone());
            }
        }
        let mut kids_st = con
            .prepare_cached("SELECT id, path, docs, tokens FROM node WHERE parent = ?1 AND docs > 0 ORDER BY id")
            .map_err(sq)?;
        let mut node = 1i64;
        let mut levels = Vec::new();
        let mut path = String::new();
        for _ in 0..MAX_DEPTH {
            let kids: Vec<(i64, String, i64, i64)> = kids_st
                .query_map(params![node], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })
                .map_err(sq)?
                .collect::<Result<_, _>>()
                .map_err(sq)?;
            if kids.is_empty() {
                break;
            }
            let docs_sum: f64 = kids.iter().map(|k| k.2 as f64).sum::<f64>() + kids.len() as f64;
            // Per child: prior and per-token terms (same formula as classify).
            let mut scored = Vec::with_capacity(kids.len());
            for (id, kpath, docs, toks) in &kids {
                let prior = ((*docs as f64 + 1.0) / docs_sum).ln();
                let denom = (*toks as f64 + ALPHA * v).ln();
                let mut terms = Vec::with_capacity(q.len());
                for (t, qc) in &q {
                    terms.push(*qc as f64 * ((count(*id, t)? + ALPHA).ln() - denom));
                }
                let total = prior + terms.iter().sum::<f64>();
                scored.push((kpath.clone(), *id, prior, terms, total));
            }
            scored.sort_by(|a, b| b.4.partial_cmp(&a.4).unwrap_or(std::cmp::Ordering::Equal));
            let best = &scored[0];
            let level = match scored.get(1) {
                Some(second) => {
                    let mut pushes: Vec<TokenPush> = q
                        .iter()
                        .zip(best.3.iter().zip(&second.3))
                        .map(|((t, _), (a, b))| TokenPush {
                            token: t.clone(),
                            push: a - b,
                        })
                        .filter(|p| p.push > 1e-12)
                        .collect();
                    pushes.sort_by(|a, b| {
                        b.push
                            .partial_cmp(&a.push)
                            .unwrap_or(std::cmp::Ordering::Equal)
                    });
                    pushes.truncate(8);
                    ExplainedLevel {
                        chosen: best.0.clone(),
                        runner_up: Some(second.0.clone()),
                        gap: best.4 - second.4,
                        prior_gap: best.2 - second.2,
                        top_tokens: pushes,
                    }
                }
                None => ExplainedLevel {
                    chosen: best.0.clone(),
                    runner_up: None,
                    gap: 0.0,
                    prior_gap: 0.0,
                    top_tokens: Vec::new(),
                },
            };
            path = best.0.clone();
            node = best.1;
            levels.push(level);
        }
        Ok(Explanation {
            path,
            levels,
            unknown_tokens: unknown,
        })
    }

    /// Time travel: categories with their passage and token counts at unix time `at`, from the operation log.
    pub fn knowledge_at(&self, at: i64) -> Result<KnowledgeAt, CatDbError> {
        let con = self.conn();
        let log_started_at: Option<i64> = con
            .query_row("SELECT MIN(at) FROM op_log", [], |r| r.get(0))
            .map_err(sq)?;
        let mut st = con
            .prepare(
                "SELECT category, \
                   SUM(CASE op WHEN 'teach' THEN 1 ELSE -1 END), \
                   SUM(CASE op WHEN 'teach' THEN tokens ELSE -tokens END) \
                 FROM op_log WHERE at <= ?1 GROUP BY category ORDER BY category LIMIT 10000",
            )
            .map_err(sq)?;
        let mut categories = BTreeMap::new();
        for row in st
            .query_map(params![at], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .map_err(sq)?
        {
            let (c, p, t) = row.map_err(sq)?;
            if p > 0 {
                categories.insert(c, (p, t));
            }
        }
        let (taught_since, forgotten_since): (i64, i64) = con
            .query_row(
                "SELECT COALESCE(SUM(op = 'teach'), 0), COALESCE(SUM(op = 'forget'), 0) FROM op_log WHERE at > ?1",
                params![at],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(sq)?;
        Ok(KnowledgeAt {
            at,
            log_started_at,
            categories,
            taught_since,
            forgotten_since,
        })
    }

    /// Creates the read-only inspection views (idempotent). Returns their names.
    pub fn install_views(&self) -> Result<Vec<&'static str>, CatDbError> {
        // Lesson tables may not exist yet in an older file; views over them need them.
        self.lessons_list(None, None, 1)?;
        self.conn()
            .execute_batch(
                "CREATE VIEW IF NOT EXISTS v_categories AS
                   SELECT path, depth, docs AS passages, tokens FROM node WHERE id != 1;
                 CREATE VIEW IF NOT EXISTS v_lessons_by_tool AS
                   SELECT tool, COUNT(*) AS lessons, SUM(occurrences) AS failures,
                          SUM(status = 'verified') AS verified, SUM(status = 'regressed') AS regressed,
                          SUM(status = 'open') AS open
                   FROM lesson GROUP BY tool;
                 CREATE VIEW IF NOT EXISTS v_regressions AS
                   SELECT signature, tool, shape, regressions, occurrences, fix, last_seen FROM lesson
                   WHERE regressions > 0;
                 CREATE VIEW IF NOT EXISTS v_top_failures AS
                   SELECT signature, tool, shape, status, occurrences, confidence, last_seen FROM lesson
                   ORDER BY occurrences DESC;
                 CREATE VIEW IF NOT EXISTS v_recent_ops AS
                   SELECT at, op, passage_id, category, tokens FROM op_log ORDER BY id DESC LIMIT 1000;",
            )
            .map_err(sq)?;
        Ok(vec![
            "v_categories",
            "v_lessons_by_tool",
            "v_regressions",
            "v_top_failures",
            "v_recent_ops",
        ])
    }
}
