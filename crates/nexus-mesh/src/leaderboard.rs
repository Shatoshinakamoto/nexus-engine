// =============================================================================
// File: crates/nexus-mesh/src/leaderboard.rs
// Purpose: Team-wide benchmark leaderboard across private mesh nodes (encyclopedia CAP-235).
//          Each node periodically runs a pinned held-out repository benchmark suite against its
//          local model after every new shared `.nxdataset` generation, signs the score, and the
//          signed entries replicate across the mesh; every node can show per-node / per-model
//          score trajectories over dataset generations and whether the shared data is improving
//          the team's models.
// Inputs:  a suite (cases), a model callback, signed entries from peers (untrusted).
// Outputs: [`Entry`] rows in the store; trajectories.
// Security controls: Ed25519 entry signatures (Purpose::Leaderboard, NIST SC-13 / AU-10
//          non-repudiation of scores); suite pinned by hash (a node cannot report against an
//          easier suite, CWE-345); only namespace members may post (AC-3); scores range-checked
//          (CWE-20); parameterised SQL (CWE-89).
// Dependencies: rusqlite via store.rs.
// =============================================================================

use rusqlite::params;
use serde::{Deserialize, Serialize};

use crate::identity::{verify, MeshIdentity, Purpose};
use crate::store::Store;
use crate::{MeshError, Result};

/// A held-out benchmark suite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Suite {
    /// Suite name.
    pub name: String,
    /// (prompt, expected answer) cases.
    pub cases: Vec<(String, String)>,
}

impl Suite {
    /// SHA-256 pin of the suite.
    pub fn hash(&self) -> String {
        hex::encode(crate::sha256(&[serde_json::to_vec(self)
            .unwrap_or_default()
            .as_slice()]))
    }

    /// Exact-match accuracy of `model` on the suite (answers trimmed).
    pub fn run(&self, model: &dyn Fn(&str) -> String) -> f64 {
        if self.cases.is_empty() {
            return 0.0;
        }
        let ok = self
            .cases
            .iter()
            .filter(|(p, e)| model(p).trim() == e.trim())
            .count();
        ok as f64 / self.cases.len() as f64
    }
}

/// One signed leaderboard entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// Node key (hex).
    pub node: String,
    /// Model hash (hex).
    pub model: String,
    /// Shared dataset generation the model was trained on.
    pub generation: u32,
    /// Suite pin.
    pub suite: String,
    /// Score in [0, 1].
    pub score: f64,
    /// Time.
    pub ts_ms: u64,
    /// Signature (hex).
    pub sig: String,
}

fn body(e: &Entry) -> Vec<u8> {
    format!(
        "{}|{}|{}|{}|{:.9}|{}",
        e.node, e.model, e.generation, e.suite, e.score, e.ts_ms
    )
    .into_bytes()
}

/// Runs the suite and signs an entry.
pub fn measure(
    id: &MeshIdentity,
    suite: &Suite,
    model_hash: &str,
    generation: u32,
    model: &dyn Fn(&str) -> String,
    now_ms: u64,
) -> Entry {
    let mut e = Entry {
        node: id.public_hex(),
        model: model_hash.into(),
        generation,
        suite: suite.hash(),
        score: suite.run(model),
        ts_ms: now_ms,
        sig: String::new(),
    };
    e.sig = hex::encode(id.sign(Purpose::Leaderboard, &body(&e)));
    e
}

const TABLE: &str = "CREATE TABLE IF NOT EXISTS leaderboard(node TEXT NOT NULL, model TEXT NOT NULL, generation INTEGER NOT NULL,
  suite TEXT NOT NULL, score REAL NOT NULL, ts_ms INTEGER NOT NULL, sig TEXT NOT NULL, PRIMARY KEY(node, model, generation, suite))";

impl Store {
    /// Accepts an entry (own or a peer's) for namespace `ns` and pinned suite `suite_pin`.
    /// Errors: `entry_sig`, `peer_not_allowed`, `suite_not_pinned`, `bad_score`.
    pub fn leaderboard_add(&mut self, ns: &str, suite_pin: &str, e: &Entry) -> Result<bool> {
        let pk: [u8; 32] = crate::parse_hex(&e.node).map_err(|_| MeshError("entry_sig"))?;
        let sig = hex::decode(&e.sig).map_err(|_| MeshError("entry_sig"))?;
        if !verify(&pk, Purpose::Leaderboard, &body(e), &sig) {
            return Err(MeshError("entry_sig"));
        }
        if e.node != self.identity().public_hex() && !self.config().peer_allowed(ns, &e.node) {
            return Err(MeshError("peer_not_allowed"));
        }
        if e.suite != suite_pin {
            return Err(MeshError("suite_not_pinned"));
        }
        if !(0.0..=1.0).contains(&e.score) || !e.score.is_finite() {
            return Err(MeshError("bad_score"));
        }
        let c = self.conn_mut();
        c.execute_batch(TABLE).map_err(|_| MeshError("db"))?;
        let n = c
            .execute(
                "INSERT OR IGNORE INTO leaderboard(node, model, generation, suite, score, ts_ms, sig) VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![e.node, e.model, e.generation, e.suite, e.score, e.ts_ms as i64, e.sig],
            )
            .map_err(|_| MeshError("db"))?;
        Ok(n == 1)
    }

    /// All entries (for replication to peers).
    pub fn leaderboard_entries(&self) -> Result<Vec<Entry>> {
        let c = self.conn();
        c.execute_batch(TABLE).map_err(|_| MeshError("db"))?;
        let mut st = c.prepare("SELECT node, model, generation, suite, score, ts_ms, sig FROM leaderboard ORDER BY node, model, generation").map_err(|_| MeshError("db"))?;
        let rows = st
            .query_map([], |r| {
                Ok(Entry {
                    node: r.get(0)?,
                    model: r.get(1)?,
                    generation: r.get(2)?,
                    suite: r.get(3)?,
                    score: r.get(4)?,
                    ts_ms: r.get::<_, i64>(5)? as u64,
                    sig: r.get(6)?,
                })
            })
            .map_err(|_| MeshError("db"))?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|_| MeshError("db"))
    }

    /// Score trajectory of one node's model over dataset generations: (generation, score).
    pub fn leaderboard_trajectory(&self, node: &str, model: &str) -> Result<Vec<(u32, f64)>> {
        Ok(self
            .leaderboard_entries()?
            .into_iter()
            .filter(|e| e.node == node && e.model == model)
            .map(|e| (e.generation, e.score))
            .collect())
    }
}

/// True when the mean score over all nodes at the latest generation beats the first generation.
pub fn team_improving(entries: &[Entry]) -> bool {
    let (Some(lo), Some(hi)) = (
        entries.iter().map(|e| e.generation).min(),
        entries.iter().map(|e| e.generation).max(),
    ) else {
        return false;
    };
    let mean = |g: u32| {
        let v: Vec<f64> = entries
            .iter()
            .filter(|e| e.generation == g)
            .map(|e| e.score)
            .collect();
        v.iter().sum::<f64>() / v.len().max(1) as f64
    };
    hi > lo && mean(hi) > mean(lo)
}
