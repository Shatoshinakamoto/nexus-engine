//! File: crates/nexus-embodb/src/waits.rs
//!
//! Purpose: EMB-30 learned waits per atlas edge using bounded settle-time histograms (p95 + margin)
//! (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md §8–9; winner of
//! [`docs/research/emb-part2-studies.md`](../../../docs/research/emb-part2-studies.md), cutting flaky-step rate
//! from 400/400 (fixed 150ms) to 19/400 with lower wait time than conservative 500ms fixed sleeps).
//!
//! Inputs: `(app, edge_key, observed_settle_ms)`.
//! Outputs: `WaitRecommendation { wait_ms, p50_ms, p95_ms, sample_count }`.
//!
//! Security controls:
//! - Bounded storage & sane time caps (CWE-400, CWE-190): keeps the latest 64 samples per edge; waits are
//!   clamped inside `[40, 10_000]` ms so corrupted measurements never stall threads forever.
//! - Parameterised SQL (CWE-89) inside 0600 SQLite (`open_db`).
//!
//! Dependencies: rusqlite, serde, crate::store.

use std::path::Path;

use rusqlite::{params, Connection};
use serde::Serialize;

use crate::store::{now_ms, open_db, open_memory, printable, sq, EmbError};

/// `meta.kind` of a learned waits database.
pub const KIND: &str = "nexus-embodb-waits-v1";
/// Maximum samples retained per `(app, edge_key)`.
pub const MAX_SAMPLES_PER_EDGE: usize = 64;
pub const MIN_WAIT_MS: u32 = 40;
pub const MAX_WAIT_MS: u32 = 10_000;
pub const DEFAULT_WAIT_MS: u32 = 250;

const SCHEMA: &str = "
CREATE TABLE wait_samples(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  app TEXT NOT NULL,
  edge_key TEXT NOT NULL,
  settle_ms INTEGER NOT NULL,
  at_ms INTEGER NOT NULL
);
CREATE INDEX wait_app_edge ON wait_samples(app, edge_key, id DESC);
";

/// Wait budget recommendation for one atlas transition edge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WaitRecommendation {
    pub app: String,
    pub edge_key: String,
    pub wait_ms: u32,
    pub p50_ms: u32,
    pub p95_ms: u32,
    pub sample_count: usize,
}

fn check_str(s: &str, max: usize, code: &'static str) -> Result<String, EmbError> {
    if !s.is_empty() && printable(s, max) {
        Ok(s.to_string())
    } else {
        Err(EmbError(code))
    }
}

/// Persistent per-edge settle-time histogram database.
pub struct WaitBook {
    conn: Connection,
}

impl WaitBook {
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

    /// Records a measured settle duration for `(app, edge_key)` and trims older samples past 64.
    pub fn observe(&self, app: &str, edge_key: &str, settle_ms: u32) -> Result<(), EmbError> {
        let a = check_str(app, 128, "bad_app")?;
        let e = check_str(edge_key, 256, "bad_edge")?;
        let ms = settle_ms.clamp(1, MAX_WAIT_MS) as i64;
        let now = now_ms();
        self.conn
            .execute(
                "INSERT INTO wait_samples(app, edge_key, settle_ms, at_ms) VALUES(?1,?2,?3,?4)",
                params![a, e, ms, now],
            )
            .map_err(sq)?;
        self.conn
            .execute(
                "DELETE FROM wait_samples
                 WHERE app=?1 AND edge_key=?2 AND id NOT IN (
                   SELECT id FROM wait_samples WHERE app=?1 AND edge_key=?2 ORDER BY id DESC LIMIT ?3
                 )",
                params![a, e, MAX_SAMPLES_PER_EDGE as i64],
            )
            .map_err(sq)?;
        Ok(())
    }

    /// Recommends `p95 + 15 ms` (clamped `[40, 10_000]` ms) for `(app, edge_key)`.
    pub fn recommend(&self, app: &str, edge_key: &str) -> Result<WaitRecommendation, EmbError> {
        let a = check_str(app, 128, "bad_app")?;
        let e = check_str(edge_key, 256, "bad_edge")?;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT settle_ms FROM wait_samples
                 WHERE app=?1 AND edge_key=?2 ORDER BY id DESC LIMIT ?3",
            )
            .map_err(sq)?;
        let mut samples = stmt
            .query_map(params![a, e, MAX_SAMPLES_PER_EDGE as i64], |r| {
                Ok((r.get::<_, i64>(0)?).clamp(1, MAX_WAIT_MS as i64) as u32)
            })
            .map_err(sq)?
            .collect::<Result<Vec<u32>, _>>()
            .map_err(sq)?;
        if samples.is_empty() {
            return Ok(WaitRecommendation {
                app: a,
                edge_key: e,
                wait_ms: DEFAULT_WAIT_MS,
                p50_ms: DEFAULT_WAIT_MS,
                p95_ms: DEFAULT_WAIT_MS,
                sample_count: 0,
            });
        }
        samples.sort_unstable();
        let n = samples.len();
        let p50 = samples[(n - 1) / 2];
        let p95 = samples[((n - 1) * 95) / 100];
        let wait_ms = p95.saturating_add(15).clamp(MIN_WAIT_MS, MAX_WAIT_MS);
        Ok(WaitRecommendation {
            app: a,
            edge_key: e,
            wait_ms,
            p50_ms: p50,
            p95_ms: p95,
            sample_count: n,
        })
    }
}
