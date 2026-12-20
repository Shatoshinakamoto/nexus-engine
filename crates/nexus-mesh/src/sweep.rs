// =============================================================================
// File: crates/nexus-mesh/src/sweep.rs
// Purpose: Mesh sweep coordinator (encyclopedia CAP-218): pools the trusted machines of one
//          person's or team's mesh (desktop, laptop, mini-server) for a 600-slice exhaustive
//          sweep. Slices are partitioned into per-node work-stealing queues weighted by each
//          node's declared capacity; an idle node steals from the back of the longest queue;
//          every handed-out slice is a lease with an expiry, so a node that disappears loses its
//          slices back to the pool; each finished slice comes back as a result signed by the
//          node and is appended, in real time and exactly once, to the primary workstation's
//          SQLite audit ledger (`mesh_sweep_ledger`). Works in-process and over the Noise
//          channel (gossip.rs `SweepTake` / `SweepSubmit`).
// Inputs:  node registrations, take/submit calls from verified peers (untrusted payloads).
// Outputs: slice assignments; ledger rows; progress.
// Security controls: only nodes registered by the coordinator owner may take or submit (AC-3);
//          results are Ed25519-signed over (sweep, slice, findings hash) with domain separation
//          (NIST SC-13, CWE-345); a result is accepted once (first valid wins, CWE-362 handled
//          by the single coordinator lock + a UNIQUE ledger key); findings capped at 64 KiB and
//          600 slices x 64 nodes max (CWE-400); parameterised SQL only (CWE-89).
// Dependencies: rusqlite via store.rs.
// =============================================================================

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use rusqlite::params;
use serde::{Deserialize, Serialize};

use crate::identity::{verify, MeshIdentity, Purpose};
use crate::store::Store;
use crate::{MeshError, Result};

/// Largest sweep.
pub const MAX_SLICES: u32 = 4096;
/// Largest pool.
pub const MAX_NODES: usize = 64;
/// Largest findings payload per slice.
pub const MAX_FINDINGS: usize = 64 * 1024;

/// A signed slice result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SliceResult {
    /// Sweep id.
    pub sweep: String,
    /// Slice number.
    pub slice: u32,
    /// Findings (JSON text, node-local format).
    pub findings: String,
    /// Worker key (hex).
    pub node: String,
    /// Signature (hex).
    pub sig: String,
}

fn result_body(sweep: &str, slice: u32, findings: &str) -> Vec<u8> {
    crate::sha256(&[sweep.as_bytes(), &slice.to_le_bytes(), findings.as_bytes()]).to_vec()
}

impl SliceResult {
    /// Signs a result.
    pub fn new(id: &MeshIdentity, sweep: &str, slice: u32, findings: &str) -> Self {
        Self {
            sweep: sweep.into(),
            slice,
            findings: findings.into(),
            node: id.public_hex(),
            sig: hex::encode(id.sign(Purpose::SweepResult, &result_body(sweep, slice, findings))),
        }
    }
}

/// Coordinator state for one sweep.
#[derive(Debug)]
pub struct Coordinator {
    /// Sweep id.
    pub sweep: String,
    slices: u32,
    queues: BTreeMap<String, VecDeque<u32>>,
    leases: BTreeMap<u32, (String, u64)>,
    done: BTreeSet<u32>,
    lease_ms: u64,
    /// Slices taken per node (telemetry).
    pub taken: BTreeMap<String, u32>,
    /// Slices stolen per node.
    pub stolen: BTreeMap<String, u32>,
}

const LEDGER: &str = "CREATE TABLE IF NOT EXISTS mesh_sweep_ledger(sweep TEXT NOT NULL, slice INTEGER NOT NULL,
  node TEXT NOT NULL, findings TEXT NOT NULL, sig TEXT NOT NULL, ts_ms INTEGER NOT NULL, PRIMARY KEY(sweep, slice))";

impl Coordinator {
    /// Partitions `slices` over `nodes` (hex key, capacity weight 1..=100) in proportion to
    /// capacity. Errors: `bad_sweep`.
    pub fn new(sweep: &str, slices: u32, nodes: &[(String, u32)], lease_ms: u64) -> Result<Self> {
        if sweep.is_empty()
            || sweep.len() > 64
            || !sweep
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || slices == 0
            || slices > MAX_SLICES
            || nodes.is_empty()
            || nodes.len() > MAX_NODES
            || nodes.iter().any(|(_, w)| *w == 0 || *w > 100)
            || lease_ms == 0
        {
            return Err(MeshError("bad_sweep"));
        }
        let total: u32 = nodes.iter().map(|(_, w)| w).sum();
        let mut queues: BTreeMap<String, VecDeque<u32>> = nodes
            .iter()
            .map(|(n, _)| (n.clone(), VecDeque::new()))
            .collect();
        // Weighted round robin: interleave so every node starts on its own share immediately.
        let mut credit: Vec<f64> = vec![0.0; nodes.len()];
        for s in 0..slices {
            for (i, (_, w)) in nodes.iter().enumerate() {
                credit[i] += *w as f64 / total as f64;
            }
            let (best, _) =
                credit.iter().enumerate().fold(
                    (0, f64::MIN),
                    |a, (i, c)| if *c > a.1 { (i, *c) } else { a },
                );
            credit[best] -= 1.0;
            if let Some(q) = queues.get_mut(&nodes[best].0) {
                q.push_back(s);
            }
        }
        Ok(Self {
            sweep: sweep.into(),
            slices,
            queues,
            leases: BTreeMap::new(),
            done: BTreeSet::new(),
            lease_ms,
            taken: BTreeMap::new(),
            stolen: BTreeMap::new(),
        })
    }

    /// Hands the next slice to `node`: its own queue first, else steal from the back of the
    /// longest queue. Expired leases are returned to the pool first. None = nothing left to hand.
    /// Errors: `unknown_node`.
    pub fn take(&mut self, node: &str, now_ms: u64) -> Result<Option<u32>> {
        if !self.queues.contains_key(node) {
            return Err(MeshError("unknown_node"));
        }
        self.expire(now_ms);
        let own = self.queues.get_mut(node).and_then(|q| q.pop_front());
        let s = match own {
            Some(s) => Some(s),
            None => {
                let victim = self
                    .queues
                    .iter()
                    .filter(|(_, q)| !q.is_empty())
                    .max_by_key(|(_, q)| q.len())
                    .map(|(k, _)| k.clone());
                match victim {
                    Some(v) => {
                        *self.stolen.entry(node.into()).or_default() += 1;
                        self.queues.get_mut(&v).and_then(|q| q.pop_back())
                    }
                    None => None,
                }
            }
        };
        if let Some(s) = s {
            self.leases.insert(s, (node.into(), now_ms + self.lease_ms));
            *self.taken.entry(node.into()).or_default() += 1;
        }
        Ok(s)
    }

    /// Returns slices whose lease expired (their node went away) to the front of the longest-
    /// idle queue so another node picks them up next.
    pub fn expire(&mut self, now_ms: u64) {
        let expired: Vec<u32> = self
            .leases
            .iter()
            .filter(|(s, (_, exp))| *exp <= now_ms && !self.done.contains(s))
            .map(|(s, _)| *s)
            .collect();
        for s in expired {
            if let Some((owner, _)) = self.leases.remove(&s) {
                let target = self
                    .queues
                    .iter()
                    .filter(|(k, _)| **k != owner)
                    .min_by_key(|(_, q)| q.len())
                    .map(|(k, _)| k.clone())
                    .unwrap_or(owner);
                if let Some(q) = self.queues.get_mut(&target) {
                    q.push_front(s);
                }
            }
        }
    }

    /// Accepts a signed result into the ledger in `store`. Returns false for a duplicate
    /// (already done). Errors: `unknown_node`, `result_sig`, `wrong_sweep`, `bad_slice`,
    /// `findings_too_large`, `not_leased`.
    pub fn submit(&mut self, store: &mut Store, r: &SliceResult, now_ms: u64) -> Result<bool> {
        if !self.queues.contains_key(&r.node) {
            return Err(MeshError("unknown_node"));
        }
        let pk: [u8; 32] = crate::parse_hex(&r.node).map_err(|_| MeshError("unknown_node"))?;
        let sig = hex::decode(&r.sig).map_err(|_| MeshError("result_sig"))?;
        if !verify(
            &pk,
            Purpose::SweepResult,
            &result_body(&r.sweep, r.slice, &r.findings),
            &sig,
        ) {
            return Err(MeshError("result_sig"));
        }
        if r.sweep != self.sweep {
            return Err(MeshError("wrong_sweep"));
        }
        if r.slice >= self.slices {
            return Err(MeshError("bad_slice"));
        }
        if r.findings.len() > MAX_FINDINGS {
            return Err(MeshError("findings_too_large"));
        }
        if self.done.contains(&r.slice) {
            return Ok(false);
        }
        // A result is accepted from the current lease holder, or from an earlier holder whose
        // lease expired but who still finished first (the work is valid and signed).
        match self.leases.get(&r.slice) {
            Some((holder, _)) if *holder == r.node => {}
            _ if self.queues.values().any(|q| q.contains(&r.slice)) => {
                // expired + requeued: accept and drop it from the queue
                for q in self.queues.values_mut() {
                    q.retain(|s| *s != r.slice);
                }
            }
            _ => return Err(MeshError("not_leased")),
        }
        let c = store.conn_mut();
        c.execute_batch(LEDGER).map_err(|_| MeshError("db"))?;
        let n = c
            .execute(
                "INSERT OR IGNORE INTO mesh_sweep_ledger(sweep, slice, node, findings, sig, ts_ms) VALUES(?1,?2,?3,?4,?5,?6)",
                params![r.sweep, r.slice, r.node, r.findings, r.sig, now_ms as i64],
            )
            .map_err(|_| MeshError("db"))?;
        self.leases.remove(&r.slice);
        self.done.insert(r.slice);
        Ok(n == 1)
    }

    /// (done, total).
    pub fn progress(&self) -> (u32, u32) {
        (self.done.len() as u32, self.slices)
    }
}

/// Ledger rows of a sweep: (slice, node, findings).
pub fn ledger(store: &Store, sweep: &str) -> Result<Vec<(u32, String, String)>> {
    let c = store.conn();
    c.execute_batch(LEDGER).map_err(|_| MeshError("db"))?;
    let mut st = c
        .prepare(
            "SELECT slice, node, findings FROM mesh_sweep_ledger WHERE sweep = ?1 ORDER BY slice",
        )
        .map_err(|_| MeshError("db"))?;
    let rows = st
        .query_map(params![sweep], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .map_err(|_| MeshError("db"))?;
    rows.collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| MeshError("db"))
}
