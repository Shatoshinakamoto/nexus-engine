//! File: crates/nexus-embodb/src/effector.rs
//!
//! Purpose: EMB-24 effector ladder (CLI -> API -> MCP -> accessibility -> pixels) with recorded cost and success
//! rate per task family (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md §8–9; winner of
//! [`docs/research/emb-part2-studies.md`](../../../docs/research/emb-part2-studies.md), measured 4.3x fewer tokens
//! and 4.8x speedup over screenshot-first execution).
//!
//! Inputs: task family name, effector rung (`cli`, `api`, `mcp`, `a11y`, `pixels`), outcome, tokens, duration_ms.
//! Outputs: ordered rung recommendation for a task family and historical statistics per rung.
//!
//! Security controls:
//! - Parameterised SQL (CWE-89) & allow-listed effector rung enum (CWE-20) inside 0600 SQLite (`open_db`).
//! - Never executes actions directly; acts purely as an empirical cost/reliability advisor.
//!
//! Dependencies: rusqlite, serde, crate::store.

use std::path::Path;

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};

use crate::store::{now_ms, open_db, open_memory, printable, sq, EmbError};

/// `meta.kind` of an effector ladder store.
pub const KIND: &str = "nexus-embodb-effector-v1";
/// Default minimum Laplace-smoothed success probability to start at a rung without skipping ahead.
pub const DEFAULT_MIN_SUCCESS: f64 = 0.65;

const SCHEMA: &str = "
CREATE TABLE ladder_stats(
  family TEXT NOT NULL,
  tier TEXT NOT NULL,
  tier_rank INTEGER NOT NULL,
  successes INTEGER NOT NULL DEFAULT 0,
  failures INTEGER NOT NULL DEFAULT 0,
  total_tokens INTEGER NOT NULL DEFAULT 0,
  total_ms INTEGER NOT NULL DEFAULT 0,
  updated_ms INTEGER NOT NULL,
  PRIMARY KEY(family, tier)
);
CREATE INDEX ladder_family ON ladder_stats(family, tier_rank);
";

/// Canonical cheapest-first effector rungs (EMB-24).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectorTier {
    Cli,
    Api,
    Mcp,
    Accessibility,
    Pixels,
}

impl EffectorTier {
    pub fn rank(self) -> i64 {
        match self {
            Self::Cli => 0,
            Self::Api => 1,
            Self::Mcp => 2,
            Self::Accessibility => 3,
            Self::Pixels => 4,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::Api => "api",
            Self::Mcp => "mcp",
            Self::Accessibility => "a11y",
            Self::Pixels => "pixels",
        }
    }

    pub fn parse(s: &str) -> Result<Self, EmbError> {
        match s {
            "cli" => Ok(Self::Cli),
            "api" => Ok(Self::Api),
            "mcp" => Ok(Self::Mcp),
            "a11y" | "accessibility" => Ok(Self::Accessibility),
            "pixels" => Ok(Self::Pixels),
            _ => Err(EmbError("bad_tier")),
        }
    }

    /// Escalates one step toward richer / heavier observation when the cheaper rung cannot solve a task.
    pub fn escalate(self) -> Option<Self> {
        match self {
            Self::Cli => Some(Self::Api),
            Self::Api => Some(Self::Mcp),
            Self::Mcp => Some(Self::Accessibility),
            Self::Accessibility => Some(Self::Pixels),
            Self::Pixels => None,
        }
    }

    pub const ALL: [Self; 5] = [
        Self::Cli,
        Self::Api,
        Self::Mcp,
        Self::Accessibility,
        Self::Pixels,
    ];
}

/// Recorded metrics for one `(family, tier)` pair.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TierStats {
    pub family: String,
    pub tier: String,
    pub rank: i64,
    pub successes: u64,
    pub failures: u64,
    pub success_rate: f64,
    pub avg_tokens: f64,
    pub avg_ms: f64,
}

/// Recommendation returned by [`EffectorLadder::recommend`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LadderPlan {
    pub family: String,
    pub start_tier: String,
    pub order: Vec<String>,
    pub stats: Vec<TierStats>,
}

fn check_str(s: &str, max: usize, code: &'static str) -> Result<String, EmbError> {
    if !s.is_empty() && printable(s, max) {
        Ok(s.to_string())
    } else {
        Err(EmbError(code))
    }
}

/// Persistent empirical effector ladder advisor.
pub struct EffectorLadder {
    conn: Connection,
}

impl EffectorLadder {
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

    /// Records the result of executing `family` via `tier`.
    pub fn record(
        &self,
        family: &str,
        tier: EffectorTier,
        ok: bool,
        tokens: u32,
        elapsed_ms: u32,
    ) -> Result<(), EmbError> {
        let fam = check_str(family, 128, "bad_family")?;
        let now = now_ms();
        let (s_inc, f_inc) = if ok { (1i64, 0i64) } else { (0i64, 1i64) };
        self.conn
            .execute(
                "INSERT INTO ladder_stats(
                    family, tier, tier_rank, successes, failures, total_tokens, total_ms, updated_ms
                 ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)
                 ON CONFLICT(family, tier) DO UPDATE SET
                    successes = successes + excluded.successes,
                    failures = failures + excluded.failures,
                    total_tokens = total_tokens + excluded.total_tokens,
                    total_ms = total_ms + excluded.total_ms,
                    updated_ms = excluded.updated_ms",
                params![
                    fam,
                    tier.as_str(),
                    tier.rank(),
                    s_inc,
                    f_inc,
                    tokens as i64,
                    elapsed_ms as i64,
                    now
                ],
            )
            .map_err(sq)?;
        Ok(())
    }

    /// Lists recorded rung metrics for `family`, ordered cheapest-first (`cli` -> `pixels`).
    pub fn stats(&self, family: &str) -> Result<Vec<TierStats>, EmbError> {
        let fam = check_str(family, 128, "bad_family")?;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT tier, tier_rank, successes, failures, total_tokens, total_ms
                 FROM ladder_stats WHERE family=?1 ORDER BY tier_rank ASC",
            )
            .map_err(sq)?;
        let rows = stmt
            .query_map(params![fam], |r| {
                let tier: String = r.get(0)?;
                let rank: i64 = r.get(1)?;
                let succ = (r.get::<_, i64>(2)?).max(0) as u64;
                let fail = (r.get::<_, i64>(3)?).max(0) as u64;
                let tok = (r.get::<_, i64>(4)?).max(0) as f64;
                let ms = (r.get::<_, i64>(5)?).max(0) as f64;
                let total = (succ + fail).max(1) as f64;
                // Optimistic-prior Laplace smoothing: `(succ + 1) / (succ + fail + 1)` matches study prior `(1,0)`.
                let rate = (succ + 1) as f64 / (succ + fail + 1) as f64;
                Ok(TierStats {
                    family: fam.clone(),
                    tier,
                    rank,
                    successes: succ,
                    failures: fail,
                    success_rate: rate,
                    avg_tokens: if succ + fail == 0 { 0.0 } else { tok / total },
                    avg_ms: if succ + fail == 0 { 0.0 } else { ms / total },
                })
            })
            .map_err(sq)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sq)?;
        Ok(rows)
    }

    /// Chooses the cheapest rung whose smoothed success probability is `>= min_success`, followed by escalation rungs.
    pub fn recommend(&self, family: &str, min_success: f64) -> Result<LadderPlan, EmbError> {
        let fam = check_str(family, 128, "bad_family")?;
        let thresh = min_success.clamp(0.0, 1.0);
        let stats = self.stats(&fam)?;

        let mut start = EffectorTier::Cli;
        for t in EffectorTier::ALL {
            let rate = stats
                .iter()
                .find(|s| s.tier == t.as_str())
                .map(|s| s.success_rate)
                .unwrap_or(1.0);
            if rate >= thresh || t == EffectorTier::Pixels {
                start = t;
                break;
            }
        }

        let mut order = Vec::new();
        let mut cur = Some(start);
        while let Some(t) = cur {
            order.push(t.as_str().to_string());
            cur = t.escalate();
        }
        Ok(LadderPlan {
            family: fam,
            start_tier: start.as_str().to_string(),
            order,
            stats,
        })
    }
}
