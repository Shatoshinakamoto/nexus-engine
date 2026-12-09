//! File: crates/nexus-embodb/src/preferences.rs
//!
//! Purpose: EMB-22 preference ledger from corrections, with evidence and decay
//! (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md §8–9). Every user correction ("no, put invoices in Finance",
//! "always use metric units") creates or reinforces a scoped preference row with supporting evidence,
//! contradiction tracking, half-life decay over time, a single-call explanation ("why did you pick that?"),
//! and exact forgetting (`secure_delete=ON`).
//!
//! Inputs: `(scope, key, preferred_value)`, evidence text, optional custom half-life in days.
//! Outputs: decayed score per preference, top choice for `(scope, key)`, structured explanations, deletion status.
//!
//! Security controls:
//! - Privacy & forgetfulness (CWE-200, CWE-359): `forget` deletes both the preference and its evidence rows inside
//!   an `open_db` SQLite connection (`secure_delete=ON`).
//! - Bounded input & validation (CWE-20, CWE-400): bounded scope/key/value/evidence sizes, at most 32 evidence
//!   snippets per option and 20,000 preference rows; NUL-free printable text only.
//! - Parameterised SQL (CWE-89).
//!
//! Dependencies: rusqlite, serde, crate::store.

use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

use crate::store::{now_ms, open_db, open_memory, printable, sq, EmbError};

/// `meta.kind` of a preference ledger file.
pub const KIND: &str = "nexus-embodb-preferences-v1";
/// Default preference half-life (30 days in milliseconds).
pub const DEFAULT_HALF_LIFE_MS: f64 = 30.0 * 86_400_000.0;
const MAX_PREFS: i64 = 20_000;
const MAX_EVIDENCE_PER_PREF: i64 = 32;

const SCHEMA: &str = "
CREATE TABLE prefs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scope TEXT NOT NULL,
  pref_key TEXT NOT NULL,
  value TEXT NOT NULL,
  ok_weight REAL NOT NULL DEFAULT 0.0,
  contradict_weight REAL NOT NULL DEFAULT 0.0,
  half_life_ms REAL NOT NULL,
  updated_ms INTEGER NOT NULL,
  UNIQUE(scope, pref_key, value)
);
CREATE INDEX prefs_lookup ON prefs(scope, pref_key);
CREATE TABLE evidence(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  pref_id INTEGER NOT NULL REFERENCES prefs(id) ON DELETE CASCADE,
  summary TEXT NOT NULL,
  kind TEXT NOT NULL,
  at_ms INTEGER NOT NULL
);
CREATE INDEX evidence_pref ON evidence(pref_id, at_ms DESC);
";

/// One evidence record behind a preference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EvidenceItem {
    pub kind: String,
    pub summary: String,
    pub at_ms: i64,
}

/// Active or candidate preference with decayed score and supporting evidence.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PreferenceView {
    pub scope: String,
    pub key: String,
    pub value: String,
    pub raw_support: f64,
    pub contradictions: f64,
    pub decayed_score: f64,
    pub half_life_days: f64,
    pub updated_ms: i64,
    pub evidence: Vec<EvidenceItem>,
}

fn check_ident(s: &str, max: usize, code: &'static str) -> Result<(), EmbError> {
    let ok = !s.is_empty()
        && s.len() <= max
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._:-/*".contains(c));
    if ok {
        Ok(())
    } else {
        Err(EmbError(code))
    }
}

/// Persistent preference ledger learned from corrections with exponential decay and auditability.
pub struct Preferences {
    con: Connection,
}

impl Preferences {
    /// Opens or creates a preference database (0600, symlinks refused).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EmbError> {
        let con = open_db(path.as_ref(), KIND, SCHEMA)?;
        con.execute_batch("PRAGMA foreign_keys = ON;").map_err(sq)?;
        Ok(Self { con })
    }

    /// Creates an in-memory preference ledger.
    pub fn memory() -> Result<Self, EmbError> {
        let con = open_memory(KIND, SCHEMA)?;
        con.execute_batch("PRAGMA foreign_keys = ON;").map_err(sq)?;
        Ok(Self { con })
    }

    /// Learns or reinforces a preference from a user correction or explicit choice at timestamp `now`.
    pub fn learn_at(
        &self,
        scope: &str,
        key: &str,
        value: &str,
        evidence: &str,
        half_life_days: Option<f64>,
        now: i64,
    ) -> Result<(), EmbError> {
        check_ident(scope, 64, "bad_scope")?;
        check_ident(key, 64, "bad_key")?;
        if !printable(value, 256) || !printable(evidence, 512) {
            return Err(EmbError("bad_preference"));
        }
        let hl_ms = match half_life_days {
            Some(d) => {
                if !d.is_finite() || !(0.01..=3650.0).contains(&d) {
                    return Err(EmbError("bad_half_life"));
                }
                d * 86_400_000.0
            }
            None => DEFAULT_HALF_LIFE_MS,
        };

        let existing: Option<(i64, f64, f64, i64)> = self
            .con
            .query_row(
                "SELECT id, ok_weight, half_life_ms, updated_ms FROM prefs
                 WHERE scope=?1 AND pref_key=?2 AND value=?3",
                params![scope, key, value],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(sq)?;

        let pref_id = match existing {
            Some((id, w, old_hl, prev_ms)) => {
                let age = (now - prev_ms).max(0) as f64;
                let decayed = w * 0.5f64.powf(age / old_hl.max(1.0));
                let next_w = (decayed + 1.0).min(10_000.0);
                self.con
                    .execute(
                        "UPDATE prefs SET ok_weight=?2, half_life_ms=?3, updated_ms=?4 WHERE id=?1",
                        params![id, next_w, hl_ms, now],
                    )
                    .map_err(sq)?;
                id
            }
            None => {
                let total: i64 = self
                    .con
                    .query_row("SELECT COUNT(*) FROM prefs", [], |r| r.get(0))
                    .map_err(sq)?;
                if total >= MAX_PREFS {
                    return Err(EmbError("prefs_full"));
                }
                self.con
                    .execute(
                        "INSERT INTO prefs(scope, pref_key, value, ok_weight, contradict_weight, half_life_ms, updated_ms)
                         VALUES(?1,?2,?3,1.0,0.0,?4,?5)",
                        params![scope, key, value, hl_ms, now],
                    )
                    .map_err(sq)?;
                self.con.last_insert_rowid()
            }
        };

        self.push_evidence(pref_id, "correction", evidence, now)
    }

    /// Learns or reinforces a preference at the current wall-clock time.
    pub fn learn(
        &self,
        scope: &str,
        key: &str,
        value: &str,
        evidence: &str,
        half_life_days: Option<f64>,
    ) -> Result<(), EmbError> {
        self.learn_at(scope, key, value, evidence, half_life_days, now_ms())
    }

    /// Records a contradiction against an existing option (`value`) when the user picks something else.
    pub fn contradict_at(
        &self,
        scope: &str,
        key: &str,
        value: &str,
        evidence: &str,
        now: i64,
    ) -> Result<bool, EmbError> {
        check_ident(scope, 64, "bad_scope")?;
        check_ident(key, 64, "bad_key")?;
        if !printable(value, 256) || !printable(evidence, 512) {
            return Err(EmbError("bad_preference"));
        }
        let row: Option<(i64, f64, f64, f64, i64)> = self
            .con
            .query_row(
                "SELECT id, ok_weight, contradict_weight, half_life_ms, updated_ms FROM prefs
                 WHERE scope=?1 AND pref_key=?2 AND value=?3",
                params![scope, key, value],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(sq)?;
        let Some((id, ok, cw, hl, prev_ms)) = row else {
            return Ok(false);
        };
        let age = (now - prev_ms).max(0) as f64;
        let factor = 0.5f64.powf(age / hl.max(1.0));
        let new_cw = (cw * factor + 1.0).min(10_000.0);
        let new_ok = ok * factor;
        self.con
            .execute(
                "UPDATE prefs SET ok_weight=?2, contradict_weight=?3, updated_ms=?4 WHERE id=?1",
                params![id, new_ok, new_cw, now],
            )
            .map_err(sq)?;
        self.push_evidence(id, "contradiction", evidence, now)?;
        Ok(true)
    }

    fn push_evidence(
        &self,
        pref_id: i64,
        kind: &str,
        summary: &str,
        now: i64,
    ) -> Result<(), EmbError> {
        self.con
            .execute(
                "INSERT INTO evidence(pref_id, summary, kind, at_ms) VALUES(?1,?2,?3,?4)",
                params![pref_id, summary, kind, now],
            )
            .map_err(sq)?;
        self.con
            .execute(
                "DELETE FROM evidence WHERE pref_id=?1 AND id NOT IN (
                   SELECT id FROM evidence WHERE pref_id=?1 ORDER BY id DESC LIMIT ?2
                 )",
                params![pref_id, MAX_EVIDENCE_PER_PREF],
            )
            .map_err(sq)?;
        Ok(())
    }

    /// Returns the winning preference for `(scope, key)` at `now`, if its decayed score is positive (>= 0.1).
    pub fn preferred_at(
        &self,
        scope: &str,
        key: &str,
        now: i64,
    ) -> Result<Option<PreferenceView>, EmbError> {
        let mut all = self.explain_at(scope, key, now)?;
        all.retain(|p| p.decayed_score >= 0.1);
        Ok(all.into_iter().next())
    }

    /// Convenience wrapper using current time.
    pub fn preferred(&self, scope: &str, key: &str) -> Result<Option<PreferenceView>, EmbError> {
        self.preferred_at(scope, key, now_ms())
    }

    /// Explains every candidate value learned for `(scope, key)` sorted strongest first.
    pub fn explain_at(
        &self,
        scope: &str,
        key: &str,
        now: i64,
    ) -> Result<Vec<PreferenceView>, EmbError> {
        check_ident(scope, 64, "bad_scope")?;
        check_ident(key, 64, "bad_key")?;
        self.fetch_rows(Some(scope), Some(key), now)
    }

    /// Explains all preferences (optionally filtered by scope) sorted strongest first.
    pub fn list(&self, scope: Option<&str>, now: i64) -> Result<Vec<PreferenceView>, EmbError> {
        if let Some(s) = scope {
            check_ident(s, 64, "bad_scope")?;
        }
        self.fetch_rows(scope, None, now)
    }

    /// Forgets every option and evidence recorded under `(scope, key)`.
    pub fn forget(&self, scope: &str, key: &str) -> Result<usize, EmbError> {
        check_ident(scope, 64, "bad_scope")?;
        check_ident(key, 64, "bad_key")?;
        let deleted = self
            .con
            .execute(
                "DELETE FROM prefs WHERE scope=?1 AND pref_key=?2",
                params![scope, key],
            )
            .map_err(sq)?;
        Ok(deleted)
    }

    fn fetch_rows(
        &self,
        scope: Option<&str>,
        key: Option<&str>,
        now: i64,
    ) -> Result<Vec<PreferenceView>, EmbError> {
        let mut st = self
            .con
            .prepare(
                "SELECT id, scope, pref_key, value, ok_weight, contradict_weight, half_life_ms, updated_ms
                 FROM prefs
                 WHERE (?1 IS NULL OR scope=?1) AND (?2 IS NULL OR pref_key=?2)",
            )
            .map_err(sq)?;
        let rows: Vec<(i64, String, String, String, f64, f64, f64, i64)> = st
            .query_map(params![scope, key], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            })
            .map_err(sq)?
            .collect::<Result<_, _>>()
            .map_err(sq)?;
        let mut out = Vec::with_capacity(rows.len());
        for (id, sc, k, val, ok, cw, hl, upd) in rows {
            let age = (now - upd).max(0) as f64;
            let factor = 0.5f64.powf(age / hl.max(1.0));
            let eff_ok = ok * factor;
            let eff_cw = cw * factor;
            let decayed_score = (eff_ok - 0.75 * eff_cw).max(0.0);
            let mut ev_st = self
                .con
                .prepare(
                    "SELECT kind, summary, at_ms FROM evidence WHERE pref_id=?1 ORDER BY id DESC",
                )
                .map_err(sq)?;
            let ev: Vec<EvidenceItem> = ev_st
                .query_map([id], |r| {
                    Ok(EvidenceItem {
                        kind: r.get(0)?,
                        summary: r.get(1)?,
                        at_ms: r.get(2)?,
                    })
                })
                .map_err(sq)?
                .collect::<Result<_, _>>()
                .map_err(sq)?;
            out.push(PreferenceView {
                scope: sc,
                key: k,
                value: val,
                raw_support: eff_ok,
                contradictions: eff_cw,
                decayed_score,
                half_life_days: hl / 86_400_000.0,
                updated_ms: upd,
                evidence: ev,
            });
        }
        out.sort_by(|a, b| {
            b.decayed_score
                .partial_cmp(&a.decayed_score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.updated_ms.cmp(&a.updated_ms))
        });
        Ok(out)
    }
}
