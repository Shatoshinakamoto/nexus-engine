//! File: crates/nexus-embodb/src/competence.rs
//!
//! Purpose: EMB-10 competence ledger (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md sec 5.8). A self-model: how
//! good is the agent, measured, at each app, skill, tool or kind of task? Outcomes are recorded per domain
//! (`app:mail`, `skill:save-as`, `tool:cargo`, `task:refactor`), aged with a half-life so old luck fades, and
//! turned into a *conservative* estimate (Wilson 95 % lower bound). The ledger then recommends `act`,
//! `act_with_checks` or `ask_person`, which is how an agent knows when to stop and ask instead of guessing.
//! Outcomes can be seeded from the screen atlas (edge counts) and skill library (run counts).
//!
//! Inputs and trust boundaries: domains and outcomes come from an agent or executor (untrusted). The decision is
//! advice to the caller; it never grants permissions (approval gates stay where they are).
//!
//! Security controls: allow-listed domain names (CWE-20); bounded rows (<= 100,000 outcomes per domain, oldest
//! dropped; <= 10,000 domains) (CWE-770); every SQL value bound (CWE-89). Conservative by design: few samples
//! means low confidence, so a new domain always starts at `ask_person`.
//!
//! Dependencies: rusqlite, serde, crate::{atlas, skills, store}.

use std::path::Path;

use rusqlite::{params, Connection};
use serde::Serialize;

use crate::atlas::Atlas;
use crate::skills::SkillLibrary;
use crate::store::{now_ms, open_db, open_memory, sq, EmbError};

/// `meta.kind` of a competence file.
pub const KIND: &str = "nexus-embodb-competence-v1";
/// Default half-life of an outcome (30 days).
pub const DEFAULT_HALF_LIFE_MS: f64 = 30.0 * 86_400_000.0;
/// Lower bound at or above which the advice is `act`.
pub const ACT_AT: f64 = 0.8;
/// Lower bound at or above which the advice is `act_with_checks` (below: `ask_person`).
pub const CHECKS_AT: f64 = 0.5;

const SCHEMA: &str = "
CREATE TABLE outcomes(id INTEGER PRIMARY KEY, domain TEXT NOT NULL, ok INTEGER NOT NULL, weight REAL NOT NULL, at_ms INTEGER NOT NULL);
CREATE INDEX outcomes_domain ON outcomes(domain, id);
";

/// The assessment of one domain.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Assessment {
    pub domain: String,
    /// Decayed successes and total.
    pub successes: f64,
    pub total: f64,
    /// Plain success rate (decayed).
    pub rate: f64,
    /// Wilson 95 % lower bound of the success rate.
    pub lower: f64,
    /// `act`, `act_with_checks` or `ask_person`.
    pub advice: &'static str,
}

/// The competence ledger.
pub struct Competence {
    con: Connection,
    /// Half-life of an outcome in ms.
    pub half_life_ms: f64,
}

fn check_domain(d: &str) -> Result<(), EmbError> {
    let ok = d.len() <= 128
        && d.contains(':')
        && !d.starts_with(':')
        && d.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._:/-".contains(c));
    if ok {
        Ok(())
    } else {
        Err(EmbError("bad_domain"))
    }
}

/// Wilson score interval lower bound for `s` successes of `n` at z = 1.96.
pub fn wilson_lower(s: f64, n: f64) -> f64 {
    if n <= 0.0 {
        return 0.0;
    }
    let z = 1.96f64;
    let p = s / n;
    let den = 1.0 + z * z / n;
    let centre = p + z * z / (2.0 * n);
    let margin = z * ((p * (1.0 - p) + z * z / (4.0 * n)) / n).sqrt();
    ((centre - margin) / den).clamp(0.0, 1.0)
}

impl Competence {
    /// Opens or creates a competence file (0600, symlinks refused).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EmbError> {
        Ok(Competence {
            con: open_db(path.as_ref(), KIND, SCHEMA)?,
            half_life_ms: DEFAULT_HALF_LIFE_MS,
        })
    }

    /// In-memory ledger.
    pub fn memory() -> Result<Self, EmbError> {
        Ok(Competence {
            con: open_memory(KIND, SCHEMA)?,
            half_life_ms: DEFAULT_HALF_LIFE_MS,
        })
    }

    /// Records one outcome at time `at_ms` with weight 1..=1000 (a seeded count can carry its multiplicity).
    pub fn record_at(
        &self,
        domain: &str,
        ok: bool,
        weight: f64,
        at_ms: i64,
    ) -> Result<(), EmbError> {
        check_domain(domain)?;
        if !(weight.is_finite() && (1.0..=1000.0).contains(&weight)) {
            return Err(EmbError("bad_weight"));
        }
        let domains: i64 = self
            .con
            .query_row("SELECT COUNT(DISTINCT domain) FROM outcomes", [], |r| {
                r.get(0)
            })
            .map_err(sq)?;
        let known: i64 = self
            .con
            .query_row(
                "SELECT COUNT(*) FROM outcomes WHERE domain=?1",
                [domain],
                |r| r.get(0),
            )
            .map_err(sq)?;
        if known == 0 && domains >= 10_000 {
            return Err(EmbError("too_many_domains"));
        }
        self.con
            .execute(
                "INSERT INTO outcomes(domain, ok, weight, at_ms) VALUES(?1,?2,?3,?4)",
                params![domain, ok as i64, weight, at_ms],
            )
            .map_err(sq)?;
        if known >= 100_000 {
            self.con
                .execute(
                    "DELETE FROM outcomes WHERE id=(SELECT MIN(id) FROM outcomes WHERE domain=?1)",
                    [domain],
                )
                .map_err(sq)?;
        }
        Ok(())
    }

    /// Records one outcome now.
    pub fn record(&self, domain: &str, ok: bool) -> Result<(), EmbError> {
        self.record_at(domain, ok, 1.0, now_ms())
    }

    /// Assesses `domain` as of `now_ms`.
    pub fn assess_at(&self, domain: &str, now: i64) -> Result<Assessment, EmbError> {
        check_domain(domain)?;
        let mut st = self
            .con
            .prepare("SELECT ok, weight, at_ms FROM outcomes WHERE domain=?1")
            .map_err(sq)?;
        let rows = st
            .query_map([domain], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, f64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .map_err(sq)?;
        let (mut s, mut n) = (0.0, 0.0);
        for row in rows {
            let (ok, w, at) = row.map_err(sq)?;
            let age = (now - at).max(0) as f64;
            let w = w * 0.5f64.powf(age / self.half_life_ms);
            n += w;
            if ok != 0 {
                s += w;
            }
        }
        let lower = wilson_lower(s, n);
        let advice = if lower >= ACT_AT {
            "act"
        } else if lower >= CHECKS_AT {
            "act_with_checks"
        } else {
            "ask_person"
        };
        Ok(Assessment {
            domain: domain.to_string(),
            successes: s,
            total: n,
            rate: if n > 0.0 { s / n } else { 0.0 },
            lower,
            advice,
        })
    }

    /// Assesses `domain` now.
    pub fn assess(&self, domain: &str) -> Result<Assessment, EmbError> {
        self.assess_at(domain, now_ms())
    }

    /// Seeds `app:<app>` from the atlas: each edge's ok/fail counts as weighted outcomes now.
    /// Returns the number of edges read. (Call once per seeding; it adds, it does not replace.)
    pub fn seed_from_atlas(
        &self,
        atlas: &Atlas,
        app: &str,
        states: &[String],
    ) -> Result<usize, EmbError> {
        let domain = format!("app:{app}");
        let mut n = 0;
        for s in states {
            if atlas.app_of(s)?.as_deref() != Some(app) {
                continue;
            }
            for step in atlas.affordances(s)? {
                let (ok, fail) = atlas.local_edge_counts(&step.from, &step.action, &step.to)?;
                if ok > 0 {
                    self.record_at(&domain, true, (ok as f64).min(1000.0), now_ms())?;
                }
                if fail > 0 {
                    self.record_at(&domain, false, (fail as f64).min(1000.0), now_ms())?;
                }
                n += 1;
            }
        }
        Ok(n)
    }

    /// Seeds `skill:<name>` for every skill from its run counts.
    pub fn seed_from_skills(&self, lib: &SkillLibrary) -> Result<usize, EmbError> {
        let all = lib.list(None)?;
        for k in &all {
            let d = format!("skill:{}", k.name);
            if k.ok > 0 {
                self.record_at(&d, true, (k.ok as f64).min(1000.0), now_ms())?;
            }
            if k.fail > 0 {
                self.record_at(&d, false, (k.fail as f64).min(1000.0), now_ms())?;
            }
        }
        Ok(all.len())
    }

    /// Every domain assessed now, weakest first.
    pub fn report(&self) -> Result<Vec<Assessment>, EmbError> {
        let domains: Vec<String> = {
            let mut st = self
                .con
                .prepare("SELECT DISTINCT domain FROM outcomes ORDER BY domain")
                .map_err(sq)?;
            let v = st
                .query_map([], |r| r.get(0))
                .map_err(sq)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(sq)?;
            v
        };
        let now = now_ms();
        let mut out = domains
            .iter()
            .map(|d| self.assess_at(d, now))
            .collect::<Result<Vec<_>, _>>()?;
        out.sort_by(|a, b| {
            a.lower
                .partial_cmp(&b.lower)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        Ok(out)
    }
}
