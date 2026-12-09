//! File: crates/nexus-embodb/src/affordance.rs
//!
//! Purpose: EMB-20 affordance manual (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md §8–9).
//! Records per `(app, control)` observed execution effects — UI state diffs, files touched, network activity seen,
//! measured reversibility outcomes, and settle times — so an agent can query evidence-backed reversibility predictions
//! ("is this safe/reversible to click?") instead of guessing before taking an action.
//!
//! Inputs: `(app, control)` identifiers and observed execution records.
//! Outputs: aggregated effect statistics, p50/p95 settle times, Laplace-smoothed reversibility probability & verdict.
//!
//! Security controls:
//! - Bounded storage & validation (CWE-20, CWE-400): app/control identifiers length-checked, printable-only, no NULs;
//!   settle histograms bounded to latest 128 samples per `(app, control)` so memory/DB stay O(1) per control.
//! - Privacy (CWE-200, CWE-359): stores only structural control selectors and counts, never typed text or secrets.
//! - Parameterised SQL (CWE-89) inside 0600 symlink-refusing SQLite files (`open_db`).
//!
//! Dependencies: rusqlite, serde, crate::store.

use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

use crate::store::{now_ms, open_db, open_memory, printable, sq, EmbError};

/// `meta.kind` of an affordance manual file.
pub const KIND: &str = "nexus-embodb-affordance-v1";
const MAX_CONTROLS: i64 = 50_000;
const MAX_SETTLE_HIST: usize = 128;

const SCHEMA: &str = "
CREATE TABLE controls(
  app TEXT NOT NULL,
  control TEXT NOT NULL,
  uses INTEGER NOT NULL DEFAULT 0,
  state_changed INTEGER NOT NULL DEFAULT 0,
  reversible_ok INTEGER NOT NULL DEFAULT 0,
  irreversible_seen INTEGER NOT NULL DEFAULT 0,
  network_seen INTEGER NOT NULL DEFAULT 0,
  files_touched INTEGER NOT NULL DEFAULT 0,
  settle_samples_json TEXT NOT NULL DEFAULT '[]',
  last_effect TEXT,
  updated_ms INTEGER NOT NULL,
  PRIMARY KEY(app, control)
);
";

/// One observed interaction outcome for `(app, control)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation<'a> {
    pub app: &'a str,
    pub control: &'a str,
    pub state_changed: bool,
    pub files_touched: u32,
    pub network_seen: bool,
    pub reversible: bool,
    pub settle_ms: u32,
    pub effect_summary: Option<&'a str>,
}

/// Aggregated knowledge about one UI/device control.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AffordanceEntry {
    pub app: String,
    pub control: String,
    pub uses: i64,
    pub state_changed_count: i64,
    pub reversible_count: i64,
    pub irreversible_count: i64,
    pub network_count: i64,
    pub files_touched_total: i64,
    pub p50_settle_ms: i64,
    pub p95_settle_ms: i64,
    pub p_reversible: f64,
    pub last_effect: Option<String>,
}

/// Prediction emitted before acting on `(app, control)`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ReversibilityPrediction {
    pub app: String,
    pub control: String,
    pub known: bool,
    pub predicted_reversible: bool,
    pub confidence: f64,
    pub p_reversible: f64,
    pub needs_confirmation: bool,
    pub suggested_settle_ms: i64,
}

fn check_app(app: &str) -> Result<(), EmbError> {
    let ok = !app.is_empty()
        && app.len() <= 64
        && app
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._:-".contains(c));
    if ok {
        Ok(())
    } else {
        Err(EmbError("bad_app"))
    }
}

fn check_control(ctrl: &str) -> Result<(), EmbError> {
    if !printable(ctrl, 256) {
        Err(EmbError("bad_control"))
    } else {
        Ok(())
    }
}

fn percentile(sorted: &[i64], pct: usize) -> i64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() - 1) * pct) / 100;
    sorted[idx]
}

/// Per-control operator's manual learned from actual execution outcomes.
pub struct AffordanceManual {
    con: Connection,
}

impl AffordanceManual {
    /// Opens or creates an affordance manual database (0600, symlinks refused).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EmbError> {
        Ok(Self {
            con: open_db(path.as_ref(), KIND, SCHEMA)?,
        })
    }

    /// Creates an in-memory affordance manual.
    pub fn memory() -> Result<Self, EmbError> {
        Ok(Self {
            con: open_memory(KIND, SCHEMA)?,
        })
    }

    /// Records one observed control execution.
    pub fn observe(&self, obs: Observation<'_>) -> Result<(), EmbError> {
        check_app(obs.app)?;
        check_control(obs.control)?;
        if obs.effect_summary.is_some_and(|e| !printable(e, 256)) {
            return Err(EmbError("bad_effect"));
        }
        let existing: Option<String> = self
            .con
            .query_row(
                "SELECT settle_samples_json FROM controls WHERE app=?1 AND control=?2",
                params![obs.app, obs.control],
                |r| r.get(0),
            )
            .optional()
            .map_err(sq)?;
        if existing.is_none() {
            let n: i64 = self
                .con
                .query_row("SELECT COUNT(*) FROM controls", [], |r| r.get(0))
                .map_err(sq)?;
            if n >= MAX_CONTROLS {
                return Err(EmbError("manual_full"));
            }
        }
        let mut samples: Vec<i64> = existing
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default();
        samples.push((obs.settle_ms as i64).clamp(0, 120_000));
        if samples.len() > MAX_SETTLE_HIST {
            let drop_n = samples.len() - MAX_SETTLE_HIST;
            samples.drain(0..drop_n);
        }
        let samples_json = serde_json::to_string(&samples).map_err(|_| EmbError("store"))?;
        self.con
            .execute(
                "INSERT INTO controls(
                   app, control, uses, state_changed, reversible_ok, irreversible_seen,
                   network_seen, files_touched, settle_samples_json, last_effect, updated_ms
                 ) VALUES(?1,?2,1,?3,?4,?5,?6,?7,?8,?9,?10)
                 ON CONFLICT(app, control) DO UPDATE SET
                   uses = uses + 1,
                   state_changed = state_changed + excluded.state_changed,
                   reversible_ok = reversible_ok + excluded.reversible_ok,
                   irreversible_seen = irreversible_seen + excluded.irreversible_seen,
                   network_seen = network_seen + excluded.network_seen,
                   files_touched = files_touched + excluded.files_touched,
                   settle_samples_json = excluded.settle_samples_json,
                   last_effect = COALESCE(excluded.last_effect, controls.last_effect),
                   updated_ms = excluded.updated_ms",
                params![
                    obs.app,
                    obs.control,
                    obs.state_changed as i64,
                    obs.reversible as i64,
                    (!obs.reversible) as i64,
                    obs.network_seen as i64,
                    obs.files_touched as i64,
                    samples_json,
                    obs.effect_summary,
                    now_ms(),
                ],
            )
            .map_err(sq)?;
        Ok(())
    }

    /// Reads the learned entry for `(app, control)`.
    pub fn get(&self, app: &str, control: &str) -> Result<Option<AffordanceEntry>, EmbError> {
        check_app(app)?;
        check_control(control)?;
        let row: Option<(i64, i64, i64, i64, i64, i64, String, Option<String>)> = self
            .con
            .query_row(
                "SELECT uses, state_changed, reversible_ok, irreversible_seen, network_seen,
                        files_touched, settle_samples_json, last_effect
                 FROM controls WHERE app=?1 AND control=?2",
                params![app, control],
                |r| {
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
                },
            )
            .optional()
            .map_err(sq)?;
        let Some((uses, sc, rev_ok, irrev, net, ft, samples_json, last_effect)) = row else {
            return Ok(None);
        };
        let mut samples: Vec<i64> = serde_json::from_str(&samples_json).unwrap_or_default();
        samples.sort_unstable();
        // Conservative prior: 1 reversible vs 1 irreversible until observed outcomes dominate.
        let p_reversible = (rev_ok as f64 + 1.0) / (uses as f64 + 2.0);
        Ok(Some(AffordanceEntry {
            app: app.into(),
            control: control.into(),
            uses,
            state_changed_count: sc,
            reversible_count: rev_ok,
            irreversible_count: irrev,
            network_count: net,
            files_touched_total: ft,
            p50_settle_ms: percentile(&samples, 50),
            p95_settle_ms: percentile(&samples, 95),
            p_reversible,
            last_effect,
        }))
    }

    /// Predicts whether acting on `(app, control)` is safe/reversible from historical outcomes.
    /// Unknown or network-triggering controls require confirmation (`needs_confirmation = true`).
    pub fn predict_reversible(
        &self,
        app: &str,
        control: &str,
    ) -> Result<ReversibilityPrediction, EmbError> {
        let Some(entry) = self.get(app, control)? else {
            return Ok(ReversibilityPrediction {
                app: app.into(),
                control: control.into(),
                known: false,
                predicted_reversible: false,
                confidence: 0.0,
                p_reversible: 0.5,
                needs_confirmation: true,
                suggested_settle_ms: 500,
            });
        };
        let predicted_reversible = entry.irreversible_count == 0
            || (entry.p_reversible >= 0.75 && entry.network_count == 0);
        let confidence = (entry.uses as f64 / (entry.uses as f64 + 4.0)).clamp(0.0, 1.0);
        let needs_confirmation =
            !predicted_reversible || entry.uses < 2 || entry.network_count > 0;
        Ok(ReversibilityPrediction {
            app: entry.app,
            control: entry.control,
            known: true,
            predicted_reversible,
            confidence,
            p_reversible: entry.p_reversible,
            needs_confirmation,
            suggested_settle_ms: entry.p95_settle_ms.max(50),
        })
    }

    /// Lists entries for `app` (or all apps), highest use count first.
    pub fn list(&self, app: Option<&str>, limit: usize) -> Result<Vec<AffordanceEntry>, EmbError> {
        if let Some(a) = app {
            check_app(a)?;
        }
        let mut st = self
            .con
            .prepare(
                "SELECT app, control FROM controls
                 WHERE (?1 IS NULL OR app=?1)
                 ORDER BY uses DESC, app, control LIMIT ?2",
            )
            .map_err(sq)?;
        let keys: Vec<(String, String)> = st
            .query_map(params![app, limit.clamp(1, 500) as i64], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .map_err(sq)?
            .collect::<Result<_, _>>()
            .map_err(sq)?;
        let mut out = Vec::with_capacity(keys.len());
        for (a, c) in keys {
            if let Some(e) = self.get(&a, &c)? {
                out.push(e);
            }
        }
        Ok(out)
    }
}
