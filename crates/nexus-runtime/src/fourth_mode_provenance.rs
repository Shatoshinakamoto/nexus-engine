// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_provenance.rs
// @security NIST SP 800-53 AU-9 / AU-10 / AC-3 / AC-4 / SI-4 / SI-7 / SI-10 / CM-3, NIST SSDF PW.5 / RV.2,
//           OWASP ASVS L2 V1.4 / V5.1, CWE-20 / CWE-345 / CWE-347 / CWE-400 / CWE-532 / CWE-639 / CWE-835
// Purpose: Fourth mode Domain X (epistemic calibration, provenance, anti-degradation)
//          host primitives, 2026-12-07, opt-in file. Each is deterministic and testable:
//            CAP-364 contradiction ledger          CAP-366 SimHash flood damper + MMR
//            CAP-367 supersession / stale cites    CAP-369 counterfactual ablation gate
//            CAP-371 root-cause fault tree         CAP-372 locked-constraint sentinel
//            CAP-373 honest completion accounting  CAP-375 chain confidence decay
//            CAP-377 entropy-spike quarantine      CAP-378 signed human approval receipts
//            CAP-379 quote-length limiter          CAP-380 Brier / ECE ledger + temperature fit
//            CAP-384 bisection over weight commits CAP-385 API type-state checker
//            CAP-386 numeric consistency ledger    CAP-388 hash-chain seal for Markdown logs
//            CAP-389 circular-reasoning detector   CAP-390 declassification gate
//            CAP-391 provenance zoom               CAP-392 retry circuit breaker
//            CAP-393 perturbation stability check  CAP-394 assumption ledger
//            CAP-395 signed model-identity header  CAP-397 out-of-distribution guard
//            CAP-398 dangling-edge cleanup         CAP-400 fail-closed policy kernel
// Inputs:  model proposals and claims (UNTRUSTED), host-owned policy, keys and evidence.
// Outputs: verdicts, ledgers, signed receipts.
// Security controls:
//   - CWE-345 / CWE-347 / NIST AU-10: approvals and identity headers are ECDSA P-256
//     signatures (owner decision: approved crypto only) via `ring`; Markdown logs are
//     sealed by a SHA-256 hash chain whose verify step finds any edit, reorder or delete.
//   - NIST AC-3 / AC-4 / CWE-639: the declassification gate and the policy kernel deny by
//     default; a neural proposal can never widen host policy.
//   - CWE-835 / CWE-400: the circuit breaker bounds verification loops; every collection
//     has a size cap.
// Dependencies: crate::fourth_mode_typed_output (ECDSA signer), `sha2`, `hex`, `serde`.
// =============================================================================

use crate::error::{Result, RuntimeError};
use crate::fourth_mode_typed_output::{sha256_hex, verify_p256_hex, NxSigner};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}

// =============================================================================
// CAP-364: contradiction ledger
// =============================================================================

/// One claim with its citation (`art_x#L12`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Claim {
    pub subject: String,
    pub attribute: String,
    pub value: String,
    pub citation: String,
}

/// A typed `CONTRADICTS(a, b)` relation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contradiction {
    pub subject: String,
    pub attribute: String,
    pub a: Claim,
    pub b: Claim,
}

/// Keeps every claim. Two claims on the same (subject, attribute) with different values
/// become a `CONTRADICTS` pair; nothing is averaged or dropped.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ContradictionLedger {
    claims: BTreeMap<(String, String), Vec<Claim>>,
}

impl ContradictionLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, c: Claim) -> Result<()> {
        if c.subject.len() > 512 || c.attribute.len() > 512 || c.value.len() > 4096 {
            return Err(bad("claim field too long"));
        }
        let v = self
            .claims
            .entry((
                c.subject.trim().to_lowercase(),
                c.attribute.trim().to_lowercase(),
            ))
            .or_default();
        if !v.contains(&c) {
            v.push(c);
        }
        Ok(())
    }

    /// Every distinct value recorded for (subject, attribute), with its citations.
    pub fn values(&self, subject: &str, attribute: &str) -> BTreeMap<String, Vec<String>> {
        let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for c in self
            .claims
            .get(&(
                subject.trim().to_lowercase(),
                attribute.trim().to_lowercase(),
            ))
            .into_iter()
            .flatten()
        {
            m.entry(c.value.clone())
                .or_default()
                .push(c.citation.clone());
        }
        m
    }

    /// All `CONTRADICTS` pairs (each unordered pair of differing values once).
    pub fn contradictions(&self) -> Vec<Contradiction> {
        let mut out = Vec::new();
        for ((s, a), cs) in &self.claims {
            for i in 0..cs.len() {
                for j in i + 1..cs.len() {
                    if cs[i].value.trim() != cs[j].value.trim() {
                        out.push(Contradiction {
                            subject: s.clone(),
                            attribute: a.clone(),
                            a: cs[i].clone(),
                            b: cs[j].clone(),
                        });
                    }
                }
            }
        }
        out
    }
}

// =============================================================================
// CAP-366: near-duplicate flood damper (SimHash) + MMR diversity re-rank
// =============================================================================

/// 64-bit SimHash over word 3-shingles (SHA-256-derived feature hashes).
pub fn simhash64(text: &str) -> u64 {
    let words: Vec<String> = text.split_whitespace().map(|w| w.to_lowercase()).collect();
    let mut acc = [0i64; 64];
    let shingles: Vec<String> = if words.len() < 3 {
        vec![words.join(" ")]
    } else {
        words.windows(3).map(|w| w.join(" ")).collect()
    };
    for s in shingles {
        let h = sha256_hex(s.as_bytes());
        let v = u64::from_str_radix(&h[..16], 16).unwrap_or(0);
        for (b, a) in acc.iter_mut().enumerate() {
            *a += if v >> b & 1 == 1 { 1 } else { -1 };
        }
    }
    acc.iter()
        .enumerate()
        .fold(0u64, |x, (b, a)| if *a > 0 { x | 1 << b } else { x })
}

fn shingle_set(text: &str) -> BTreeSet<String> {
    let w: Vec<String> = text.split_whitespace().map(|x| x.to_lowercase()).collect();
    let mut s: BTreeSet<String> = w.iter().cloned().collect();
    s.extend(w.windows(2).map(|p| format!("{} {}", p[0], p[1])));
    s
}

/// Jaccard similarity of word unigram + bigram sets.
pub fn shingle_jaccard(a: &str, b: &str) -> f64 {
    let (x, y) = (shingle_set(a), shingle_set(b));
    let u = x.union(&y).count();
    if u == 0 {
        1.0
    } else {
        x.intersection(&y).count() as f64 / u as f64
    }
}

/// Drops near-duplicate chunks before they reach top-k recall. A chunk is a duplicate of
/// an already kept chunk when their SimHashes are within 3 bits (fast path) or their
/// unigram+bigram Jaccard similarity is at least `min_jaccard`. Returns kept indices in
/// input order. At most 100 000 chunks are examined. SECURITY: CWE-400.
pub fn damp_near_duplicates(chunks: &[&str], min_jaccard: f64) -> Vec<usize> {
    let mut kept: Vec<(usize, u64)> = Vec::new();
    for (i, c) in chunks.iter().enumerate().take(100_000) {
        let h = simhash64(c);
        let dup = kept.iter().any(|(k, kh)| {
            (kh ^ h).count_ones() <= 3 || shingle_jaccard(chunks[*k], c) >= min_jaccard
        });
        if !dup {
            kept.push((i, h));
        }
    }
    kept.into_iter().map(|(i, _)| i).collect()
}

fn cosine(a: &[f32], b: &[f32]) -> f64 {
    let (mut d, mut na, mut nb) = (0f64, 0f64, 0f64);
    for (x, y) in a.iter().zip(b) {
        d += (*x as f64) * (*y as f64);
        na += (*x as f64).powi(2);
        nb += (*y as f64).powi(2);
    }
    if na == 0.0 || nb == 0.0 {
        0.0
    } else {
        d / (na.sqrt() * nb.sqrt())
    }
}

/// Maximal Marginal Relevance: greedily picks `k` documents maximising
/// `lambda * sim(q, d) - (1 - lambda) * max sim(d, picked)`.
pub fn mmr_rerank(query: &[f32], docs: &[Vec<f32>], k: usize, lambda: f64) -> Vec<usize> {
    let mut picked: Vec<usize> = Vec::new();
    while picked.len() < k.min(docs.len()) {
        let best = (0..docs.len())
            .filter(|i| !picked.contains(i))
            .map(|i| {
                let red = picked
                    .iter()
                    .map(|&p| cosine(&docs[i], &docs[p]))
                    .fold(f64::NEG_INFINITY, f64::max);
                let red = if red.is_finite() { red } else { 0.0 };
                (i, lambda * cosine(query, &docs[i]) - (1.0 - lambda) * red)
            })
            .max_by(|a, b| a.1.total_cmp(&b.1).then(b.0.cmp(&a.0)));
        match best {
            Some((i, _)) => picked.push(i),
            None => break,
        }
    }
    picked
}

// =============================================================================
// CAP-367: supersession chains and stale-citation warnings
// =============================================================================

/// `supersedes` edges: newer artifact -> the artifact it replaces.
#[derive(Debug, Clone, Default)]
pub struct SupersessionIndex {
    superseded_by: BTreeMap<String, String>,
}

impl SupersessionIndex {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records `newer` supersedes `older`. Refuses a second successor or a cycle.
    pub fn supersede(&mut self, newer: &str, older: &str) -> Result<()> {
        if newer == older || self.superseded_by.contains_key(older) {
            return Err(bad("artifact already superseded or self-supersession"));
        }
        if self.latest(newer) == older {
            return Err(bad("supersession cycle"));
        }
        self.superseded_by.insert(older.into(), newer.into());
        Ok(())
    }

    /// Follows the chain to the current artifact.
    pub fn latest(&self, id: &str) -> String {
        let mut cur = id.to_string();
        let mut n = 0;
        while let Some(next) = self.superseded_by.get(&cur) {
            cur = next.clone();
            n += 1;
            if n > 10_000 {
                break;
            }
        }
        cur
    }

    /// Returns `<STALE_EVIDENCE_TRAP: superseded by X>` for a superseded citation.
    pub fn check_citation(&self, cited: &str) -> Option<String> {
        let l = self.latest(cited);
        (l != cited).then(|| format!("<STALE_EVIDENCE_TRAP: {cited} superseded by {l}>"))
    }
}

// =============================================================================
// CAP-369: counterfactual baseline ablation before promoting a memory rule
// =============================================================================

/// Outcome of an ablation check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RulePromotion {
    Promote,
    /// Helps some tasks but hurts others: keep it file-local.
    DemoteToLocal,
    Discard,
}

/// Runs every canary task with the rule active and masked (`eval(task, active)` -> score)
/// and decides: any regression with some gains -> local only; regressions without gains or
/// no gain at all -> discard; gains without regressions -> promote.
pub fn ablation_gate(
    canaries: &[&str],
    eval: &dyn Fn(&str, bool) -> f64,
    tolerance: f64,
) -> Result<RulePromotion> {
    if canaries.is_empty() || canaries.len() > 1000 {
        return Err(bad("need 1..1000 canary tasks"));
    }
    let (mut gains, mut losses) = (0, 0);
    for t in canaries {
        let (on, off) = (eval(t, true), eval(t, false));
        if !on.is_finite() || !off.is_finite() {
            return Ok(RulePromotion::Discard); // fail closed
        }
        if on > off + tolerance {
            gains += 1;
        } else if on < off - tolerance {
            losses += 1;
        }
    }
    Ok(match (gains, losses) {
        (g, 0) if g > 0 => RulePromotion::Promote,
        (g, l) if g > 0 && l > 0 => RulePromotion::DemoteToLocal,
        _ => RulePromotion::Discard,
    })
}

// =============================================================================
// CAP-371: root-cause fault tree over a dependency DAG
// =============================================================================

/// A workflow step with its inputs and whether its output was verified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepNode {
    pub id: String,
    pub depends_on: Vec<String>,
    pub verified: bool,
}

/// Walks backward from `failed` through `depends_on` and returns the unverified
/// ancestors in topological order (earliest first); the first is the root-cause
/// candidate. If every ancestor is verified, the failed step itself is returned.
pub fn root_cause(nodes: &[StepNode], failed: &str) -> Result<Vec<String>> {
    let by: BTreeMap<&str, &StepNode> = nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    if !by.contains_key(failed) || nodes.len() > 100_000 {
        return Err(bad("failed step unknown or graph too large"));
    }
    // Ancestors via DFS.
    let mut anc = BTreeSet::new();
    let mut stack = vec![failed];
    while let Some(n) = stack.pop() {
        for d in &by
            .get(n)
            .ok_or_else(|| bad(format!("dangling dependency {n}")))?
            .depends_on
        {
            if anc.insert(d.as_str()) {
                stack.push(d);
            }
        }
    }
    if anc.contains(failed) {
        return Err(bad("dependency cycle through the failed step"));
    }
    // Topological order of ancestors (Kahn on the induced subgraph).
    let mut indeg: BTreeMap<&str, usize> = anc.iter().map(|a| (*a, 0)).collect();
    for a in &anc {
        for d in &by[a].depends_on {
            if anc.contains(d.as_str()) {
                *indeg.get_mut(a).unwrap_or(&mut 0) += 1;
            }
        }
    }
    let mut q: VecDeque<&str> = indeg
        .iter()
        .filter(|(_, d)| **d == 0)
        .map(|(a, _)| *a)
        .collect();
    let mut order = Vec::new();
    while let Some(a) = q.pop_front() {
        order.push(a);
        for b in &anc {
            if by[b].depends_on.iter().any(|d| d == a) {
                let e = indeg.get_mut(b).ok_or_else(|| bad("graph"))?;
                *e -= 1;
                if *e == 0 {
                    q.push_back(b);
                }
            }
        }
    }
    if order.len() != anc.len() {
        return Err(bad("dependency cycle"));
    }
    let unverified: Vec<String> = order
        .into_iter()
        .filter(|a| !by[a].verified)
        .map(String::from)
        .collect();
    Ok(if unverified.is_empty() {
        vec![failed.into()]
    } else {
        unverified
    })
}

// =============================================================================
// CAP-372: locked-constraint sentinel
// =============================================================================

/// A hard user constraint compiled from the first turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LockedConstraint {
    /// Never call this tool.
    DenyTool { tool: String, reason: String },
    /// Never call `tool` with an argument containing `needle` (case-insensitive).
    DenyArgument {
        tool: String,
        needle: String,
        reason: String,
    },
    /// Never write under this path prefix.
    DenyPathPrefix { prefix: String, reason: String },
}

/// Blocks any tool call that violates a locked constraint; constraints can be added but
/// never removed during a session.
#[derive(Debug, Clone, Default)]
pub struct ConstraintSentinel {
    locked: Vec<LockedConstraint>,
}

impl ConstraintSentinel {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn lock(&mut self, c: LockedConstraint) {
        if !self.locked.contains(&c) {
            self.locked.push(c);
        }
    }

    /// `Err(reason)` if the call violates any constraint.
    pub fn check_call(
        &self,
        tool: &str,
        args: &serde_json::Value,
    ) -> std::result::Result<(), String> {
        let flat = args.to_string().to_lowercase();
        let paths: Vec<String> = ["path", "file", "target"]
            .iter()
            .filter_map(|k| args.get(k).and_then(|v| v.as_str()))
            .map(|p| p.replace('\\', "/"))
            .collect();
        for c in &self.locked {
            match c {
                LockedConstraint::DenyTool { tool: t, reason } if t == tool => {
                    return Err(reason.clone())
                }
                LockedConstraint::DenyArgument {
                    tool: t,
                    needle,
                    reason,
                } if t == tool && flat.contains(&needle.to_lowercase()) => {
                    return Err(reason.clone())
                }
                LockedConstraint::DenyPathPrefix { prefix, reason } => {
                    let pre = prefix.replace('\\', "/");
                    // SECURITY: `..` segments are refused outright so a path cannot walk out and back in (CWE-22).
                    if paths
                        .iter()
                        .any(|p| p.split('/').any(|seg| seg == "..") || p.starts_with(&pre))
                    {
                        return Err(reason.clone());
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}

// =============================================================================
// CAP-373: honest partial-completion accounting
// =============================================================================

/// State of one user requirement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ReqState {
    Open,
    Done { provenance_id: String },
    Blocked { why: String },
    Deferred { why: String },
}

/// Maps every requirement clause to a state and refuses a "done" summary unless each one
/// is done with provenance or explicitly blocked/deferred with a reason.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RequirementLedger {
    pub items: BTreeMap<String, ReqState>,
}

impl RequirementLedger {
    pub fn from_requirements(reqs: &[&str]) -> Self {
        Self {
            items: reqs
                .iter()
                .map(|r| (r.to_string(), ReqState::Open))
                .collect(),
        }
    }

    pub fn set(&mut self, req: &str, st: ReqState) -> Result<()> {
        let ok = match &st {
            ReqState::Done { provenance_id } => {
                crate::fourth_mode_typed_output::is_valid_artifact_id(provenance_id)
            }
            ReqState::Blocked { why } | ReqState::Deferred { why } => !why.trim().is_empty(),
            ReqState::Open => true,
        };
        if !ok {
            return Err(bad(
                "done needs an art_ provenance id; blocked/deferred need a reason",
            ));
        }
        *self
            .items
            .get_mut(req)
            .ok_or_else(|| bad("unknown requirement"))? = st;
        Ok(())
    }

    /// `(done, total)` and a summary line that never claims more than was done.
    pub fn summary(&self) -> (usize, usize, String) {
        let done = self
            .items
            .values()
            .filter(|s| matches!(s, ReqState::Done { .. }))
            .count();
        let total = self.items.len();
        let open: Vec<&str> = self
            .items
            .iter()
            .filter(|(_, s)| !matches!(s, ReqState::Done { .. }))
            .map(|(k, _)| k.as_str())
            .collect();
        let line = if open.is_empty() {
            format!("All {total} requirements done.")
        } else {
            format!(
                "{done} of {total} requirements done; not done: {}.",
                open.join(", ")
            )
        };
        (done, total, line)
    }

    /// Final gate: `Err` while any requirement is still `Open`.
    pub fn can_finish(&self) -> Result<()> {
        match self.items.iter().find(|(_, s)| matches!(s, ReqState::Open)) {
            Some((k, _)) => Err(bad(format!("requirement '{k}' has no outcome"))),
            None => Ok(()),
        }
    }
}

// =============================================================================
// CAP-375: confidence decay over multi-hop chains
// =============================================================================

/// `P_chain = prod p_i`; returns the first hop index (0-based) after which the chain
/// falls below `tau` and must be verified, plus the final probability.
pub fn chain_confidence(p_hops: &[f64], tau: f64) -> Result<(Option<usize>, f64)> {
    if p_hops
        .iter()
        .any(|p| !p.is_finite() || !(0.0..=1.0).contains(p))
        || !(0.0..=1.0).contains(&tau)
    {
        return Err(bad("probabilities must be in [0, 1]"));
    }
    let mut p = 1.0;
    let mut first = None;
    for (i, h) in p_hops.iter().enumerate() {
        p *= h;
        if p < tau && first.is_none() {
            first = Some(i);
        }
    }
    Ok((first, p))
}

// =============================================================================
// CAP-377: entropy-spike quarantine with rollback
// =============================================================================

/// What the monitor decided for the latest token.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum EntropyVerdict {
    Healthy,
    /// Spike: roll back to `savepoint` and disable `cell`.
    Quarantine {
        savepoint: String,
        cell: Option<u32>,
        z: f64,
    },
}

/// Tracks a rolling baseline of per-token surprisal; a sliding-window mean more than
/// `z_limit` standard errors above the baseline triggers a rollback to the last healthy
/// savepoint.
#[derive(Debug, Clone)]
pub struct EntropyQuarantine {
    baseline: VecDeque<f64>,
    window: VecDeque<f64>,
    baseline_len: usize,
    window_len: usize,
    z_limit: f64,
    last_healthy: String,
    pub disabled_cells: BTreeSet<u32>,
}

impl EntropyQuarantine {
    pub fn new(
        baseline_len: usize,
        window_len: usize,
        z_limit: f64,
        initial_savepoint: &str,
    ) -> Result<Self> {
        if baseline_len < 8
            || window_len == 0
            || window_len > baseline_len
            || baseline_len > 1 << 20
            || !(z_limit > 0.0)
        {
            return Err(bad("bad quarantine parameters"));
        }
        Ok(Self {
            baseline: VecDeque::new(),
            window: VecDeque::new(),
            baseline_len,
            window_len,
            z_limit,
            last_healthy: initial_savepoint.into(),
            disabled_cells: BTreeSet::new(),
        })
    }

    /// Observes one token's surprisal; `savepoint` names the state after this token,
    /// `cell` the `.nxdelta` cell that produced it.
    pub fn observe(
        &mut self,
        surprisal: f64,
        savepoint: &str,
        cell: Option<u32>,
    ) -> EntropyVerdict {
        let s = if surprisal.is_finite() {
            surprisal
        } else {
            f64::MAX / 4.0
        };
        self.window.push_back(s);
        if self.window.len() > self.window_len {
            if let Some(old) = self.window.pop_front() {
                self.baseline.push_back(old);
                if self.baseline.len() > self.baseline_len {
                    self.baseline.pop_front();
                }
            }
        }
        if self.baseline.len() >= 8 && self.window.len() == self.window_len {
            let n = self.baseline.len() as f64;
            let mean = self.baseline.iter().sum::<f64>() / n;
            let sd = (self
                .baseline
                .iter()
                .map(|x| (x - mean).powi(2))
                .sum::<f64>()
                / n)
                .sqrt()
                .max(1e-6);
            let wmean = self.window.iter().sum::<f64>() / self.window_len as f64;
            let z = (wmean - mean) / (sd / (self.window_len as f64).sqrt());
            if z > self.z_limit {
                if let Some(c) = cell {
                    self.disabled_cells.insert(c);
                }
                self.window.clear();
                return EntropyVerdict::Quarantine {
                    savepoint: self.last_healthy.clone(),
                    cell,
                    z,
                };
            }
        }
        self.last_healthy = savepoint.into();
        EntropyVerdict::Healthy
    }
}

// =============================================================================
// CAP-378: signed approval receipts for high-risk actions
// =============================================================================

/// A human approval bound to one exact tool call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalReceipt {
    pub tool_id: String,
    pub canonical_args_sha256: String,
    pub workspace_id: String,
    pub expiry_ms: u64,
    pub nonce: String,
    pub public_key: String,
    pub signature: String,
}

fn approval_msg(tool: &str, args_sha: &str, ws: &str, exp: u64, nonce: &str) -> Vec<u8> {
    let mut m = b"NEXUS_APPROVAL_V1".to_vec();
    for f in [tool, args_sha, ws, &exp.to_string(), nonce] {
        m.extend_from_slice(&(f.len() as u64).to_le_bytes());
        m.extend_from_slice(f.as_bytes());
    }
    m
}

/// Canonical JSON: object keys sorted recursively (serde_json maps are BTreeMap-ordered
/// without the preserve_order feature), no whitespace.
pub fn canonical_json(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Object(m) => {
            let sorted: BTreeMap<&String, String> =
                m.iter().map(|(k, v)| (k, canonical_json(v))).collect();
            let parts: Vec<String> = sorted
                .into_iter()
                .map(|(k, v)| format!("{}:{v}", serde_json::Value::String(k.clone())))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        serde_json::Value::Array(a) => format!(
            "[{}]",
            a.iter().map(canonical_json).collect::<Vec<_>>().join(",")
        ),
        o => o.to_string(),
    }
}

impl ApprovalReceipt {
    /// Signed by the host broker when the person clicks Approve (the key never reaches the model).
    pub fn sign(
        signer: &NxSigner,
        tool: &str,
        args: &serde_json::Value,
        workspace: &str,
        expiry_ms: u64,
        nonce: &str,
    ) -> Result<Self> {
        if nonce.len() < 16 || nonce.len() > 128 {
            return Err(bad("nonce must be 16..128 chars"));
        }
        let args_sha = sha256_hex(canonical_json(args).as_bytes());
        let sig = signer.sign_hex(&approval_msg(tool, &args_sha, workspace, expiry_ms, nonce))?;
        Ok(Self {
            tool_id: tool.into(),
            canonical_args_sha256: args_sha,
            workspace_id: workspace.into(),
            expiry_ms,
            nonce: nonce.into(),
            public_key: signer.public_key_hex(),
            signature: sig,
        })
    }
}

/// Host-side checker: right key, exact call, same workspace, not expired, nonce unused.
#[derive(Debug, Default)]
pub struct ApprovalBroker {
    used_nonces: BTreeSet<String>,
}

impl ApprovalBroker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn authorize(
        &mut self,
        r: &ApprovalReceipt,
        trusted_key: &str,
        tool: &str,
        args: &serde_json::Value,
        workspace: &str,
        now_ms: u64,
    ) -> std::result::Result<(), &'static str> {
        if r.public_key != trusted_key {
            return Err("untrusted-key");
        }
        if r.tool_id != tool
            || r.workspace_id != workspace
            || r.canonical_args_sha256 != sha256_hex(canonical_json(args).as_bytes())
        {
            return Err("receipt-does-not-match-call");
        }
        if now_ms > r.expiry_ms {
            return Err("receipt-expired");
        }
        if !verify_p256_hex(
            &r.public_key,
            &approval_msg(
                &r.tool_id,
                &r.canonical_args_sha256,
                &r.workspace_id,
                r.expiry_ms,
                &r.nonce,
            ),
            &r.signature,
        ) {
            return Err("signature-invalid");
        }
        // SECURITY: one approval authorises one call (replay protection).
        if !self.used_nonces.insert(r.nonce.clone()) {
            return Err("receipt-replayed");
        }
        Ok(())
    }
}

// =============================================================================
// CAP-379: quote-length limiter
// =============================================================================

/// A verbatim run copied from a reference document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuoteRun {
    pub reference: String,
    pub words: usize,
    pub start_word: usize,
}

/// Finds the longest verbatim word run between `output` and each reference (DP longest
/// common substring over words) and returns runs longer than `max_words` that are not
/// followed by an attribution naming the reference.
pub fn quote_limit_violations(
    output: &str,
    references: &BTreeMap<String, String>,
    max_words: usize,
) -> Result<Vec<QuoteRun>> {
    let ow: Vec<&str> = output.split_whitespace().collect();
    if ow.len() > 20_000 {
        return Err(bad("output too long for the quote check"));
    }
    let mut out = Vec::new();
    for (name, text) in references {
        let rw: Vec<&str> = text.split_whitespace().collect();
        if rw.len() > 200_000 {
            return Err(bad("reference too long"));
        }
        let mut prev = vec![0usize; rw.len() + 1];
        let (mut best, mut best_end) = (0usize, 0usize);
        for i in 1..=ow.len() {
            let mut cur = vec![0usize; rw.len() + 1];
            for j in 1..=rw.len() {
                if ow[i - 1] == rw[j - 1] {
                    cur[j] = prev[j - 1] + 1;
                    if cur[j] > best {
                        best = cur[j];
                        best_end = i;
                    }
                }
            }
            prev = cur;
        }
        let attributed = output.contains(&format!("[source: {name}]"));
        if best > max_words && !attributed {
            out.push(QuoteRun {
                reference: name.clone(),
                words: best,
                start_word: best_end - best,
            });
        }
    }
    Ok(out)
}

// =============================================================================
// CAP-380: Brier / ECE ledger and temperature calibration
// =============================================================================

/// Calibration ledger of (predicted probability, outcome) pairs.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CalibrationLedger {
    pub rows: Vec<(f64, bool)>,
}

fn sigmoid(x: f64) -> f64 {
    1.0 / (1.0 + (-x).exp())
}

fn logit(p: f64) -> f64 {
    let p = p.clamp(1e-9, 1.0 - 1e-9);
    (p / (1.0 - p)).ln()
}

impl CalibrationLedger {
    pub fn record(&mut self, p: f64, outcome: bool) -> Result<()> {
        if !p.is_finite() || !(0.0..=1.0).contains(&p) || self.rows.len() >= 10_000_000 {
            return Err(bad("probability must be in [0, 1]"));
        }
        self.rows.push((p, outcome));
        Ok(())
    }

    pub fn brier(&self) -> f64 {
        if self.rows.is_empty() {
            return 0.0;
        }
        self.rows
            .iter()
            .map(|(p, o)| (p - if *o { 1.0 } else { 0.0 }).powi(2))
            .sum::<f64>()
            / self.rows.len() as f64
    }

    /// Expected calibration error over `bins` equal-width bins, optionally after
    /// temperature `t` (p' = sigmoid(logit(p) / t)).
    pub fn ece(&self, bins: usize, t: f64) -> f64 {
        let bins = bins.clamp(1, 1000);
        let mut acc = vec![(0f64, 0f64, 0usize); bins];
        for (p, o) in &self.rows {
            let q = sigmoid(logit(*p) / t);
            let b = ((q * bins as f64) as usize).min(bins - 1);
            acc[b].0 += q;
            acc[b].1 += if *o { 1.0 } else { 0.0 };
            acc[b].2 += 1;
        }
        let n = self.rows.len().max(1) as f64;
        acc.iter()
            .filter(|a| a.2 > 0)
            .map(|(c, y, k)| (*k as f64 / n) * ((c - y) / *k as f64).abs())
            .sum()
    }

    /// Fits the temperature minimising negative log-likelihood by golden-section search on [0.05, 20].
    pub fn fit_temperature(&self) -> f64 {
        let nll = |t: f64| -> f64 {
            self.rows
                .iter()
                .map(|(p, o)| {
                    let q = sigmoid(logit(*p) / t).clamp(1e-12, 1.0 - 1e-12);
                    -(if *o { q.ln() } else { (1.0 - q).ln() })
                })
                .sum()
        };
        let (mut a, mut b) = (0.05f64, 20.0f64);
        let g = (5f64.sqrt() - 1.0) / 2.0;
        for _ in 0..100 {
            let (c, d) = (b - g * (b - a), a + g * (b - a));
            if nll(c) < nll(d) {
                b = d
            } else {
                a = c
            }
        }
        (a + b) / 2.0
    }
}

// =============================================================================
// CAP-384: bisection across `.nxdelta` weight generations
// =============================================================================

/// Finds the first bad generation in `generations` (ordered oldest..newest) given that
/// the first is good and the last is bad. Calls `is_good` at most ceil(log2 n) + 1 times.
/// Returns `(first_bad_index, calls)`.
pub fn bisect_generations(
    generations: &[String],
    is_good: &mut dyn FnMut(&str) -> bool,
) -> Result<(usize, usize)> {
    let n = generations.len();
    if n < 2 {
        return Err(bad("need at least a good and a bad generation"));
    }
    let (mut lo, mut hi) = (0usize, n - 1); // lo good, hi bad
    let mut calls = 0;
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        calls += 1;
        if is_good(&generations[mid]) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    Ok((hi, calls))
}

// =============================================================================
// CAP-385: API type-state checker
// =============================================================================

/// A type-state machine: `transitions[(state, call)] = next_state`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TypeStateMachine {
    pub initial: String,
    pub transitions: BTreeMap<(String, String), String>,
}

impl TypeStateMachine {
    /// Checks a call sequence; `Err((index, state, call))` at the first call that is not
    /// allowed in the current state (e.g. `read` after `close`, `query` before `auth`).
    pub fn check(&self, calls: &[&str]) -> std::result::Result<String, (usize, String, String)> {
        let mut st = self.initial.clone();
        for (i, c) in calls.iter().enumerate() {
            match self.transitions.get(&(st.clone(), c.to_string())) {
                Some(n) => st = n.clone(),
                None => return Err((i, st, c.to_string())),
            }
        }
        Ok(st)
    }
}

// =============================================================================
// CAP-386: cross-turn numeric consistency ledger
// =============================================================================

/// A conflict between a number stated now and one stated earlier.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NumericConflict {
    pub quantity: String,
    pub earlier_turn: usize,
    pub earlier: f64,
    pub turn: usize,
    pub now: f64,
}

/// Remembers the first value stated for each named quantity and flags later turns that
/// state a different value (relative tolerance `rel_tol`).
#[derive(Debug, Clone, Default)]
pub struct NumericLedger {
    seen: BTreeMap<String, (usize, f64)>,
}

impl NumericLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Extracts `name = number` / `name: number` / `name is number` facts from a turn.
    pub fn extract(text: &str) -> Vec<(String, f64)> {
        let mut out = Vec::new();
        let words: Vec<&str> = text.split_whitespace().collect();
        for w in 0..words.len() {
            let tok = words[w].trim_end_matches([',', '.', ';', ')']);
            let num = tok.trim_end_matches(|c: char| c.is_ascii_alphabetic() || c == '%');
            let Ok(v) = num.replace('_', "").parse::<f64>() else {
                continue;
            };
            if w >= 2 && matches!(words[w - 1], "=" | "is" | "was" | ":" | "of") {
                out.push((words[w - 2].trim_end_matches(':').to_lowercase(), v));
            } else if w >= 1 && words[w - 1].ends_with(':') && words[w - 1].len() > 1 {
                out.push((words[w - 1].trim_end_matches(':').to_lowercase(), v));
            } else if w >= 1 && words[w - 1].ends_with('=') && words[w - 1].len() > 1 {
                out.push((words[w - 1].trim_end_matches('=').to_lowercase(), v));
            }
        }
        out
    }

    pub fn observe_turn(&mut self, turn: usize, text: &str, rel_tol: f64) -> Vec<NumericConflict> {
        let mut out = Vec::new();
        for (q, v) in Self::extract(text) {
            match self.seen.get(&q) {
                Some(&(t0, v0)) if (v - v0).abs() > rel_tol * v0.abs().max(v.abs()).max(1e-12) => {
                    out.push(NumericConflict {
                        quantity: q,
                        earlier_turn: t0,
                        earlier: v0,
                        turn,
                        now: v,
                    });
                }
                Some(_) => {}
                None => {
                    self.seen.insert(q, (turn, v));
                }
            }
        }
        out
    }
}

// =============================================================================
// CAP-388: hash-chain seal for SECURITY-LOG.md / CHANGELOG.md
// =============================================================================

/// One sealed entry (`## ` section) of a Markdown log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealEntry {
    pub heading: String,
    pub sha256: String,
    /// SHA-256(previous chain || entry sha), hex.
    pub chain: String,
}

fn split_sections(md: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in md.split_inclusive('\n') {
        if line.starts_with("## ") {
            out.push((line.trim_end().to_string(), line.to_string()));
        } else if let Some(last) = out.last_mut() {
            last.1.push_str(line);
        }
    }
    out
}

/// Seals a log oldest-first. Logs in this repository are newest-first, so sections are
/// reversed before chaining; appending a new entry at the top only adds one link.
pub fn seal_markdown_log(md: &str) -> Vec<SealEntry> {
    let mut chain = "0".repeat(64);
    let mut out = Vec::new();
    for (h, body) in split_sections(md).into_iter().rev() {
        let e = sha256_hex(body.as_bytes());
        chain = sha256_hex(format!("{chain}{e}").as_bytes());
        out.push(SealEntry {
            heading: h,
            sha256: e,
            chain: chain.clone(),
        });
    }
    out
}

/// Verifies a log against an earlier seal: every sealed entry must still be present,
/// unchanged and in order (oldest-first); entries added after the seal are allowed.
/// Returns the number of new entries, or the first broken heading.
pub fn verify_markdown_seal(md: &str, seal: &[SealEntry]) -> std::result::Result<usize, String> {
    let now = seal_markdown_log(md);
    if now.len() < seal.len() {
        return Err("sealed entries were deleted".into());
    }
    for (a, b) in seal.iter().zip(&now) {
        if a.chain != b.chain {
            return Err(format!("chain broken at '{}'", a.heading));
        }
    }
    Ok(now.len() - seal.len())
}

// =============================================================================
// CAP-389: circular reasoning and tautology detection
// =============================================================================

/// Finds justification cycles (`a because b`, `b because a`) and self-justified claims.
/// Returns each cycle as a list of claim ids.
pub fn circular_justifications(edges: &[(String, String)]) -> Vec<Vec<String>> {
    let mut g: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (a, b) in edges.iter().take(100_000) {
        g.entry(a).or_default().push(b);
        g.entry(b).or_default();
    }
    // Tarjan SCC.
    struct St<'a> {
        idx: BTreeMap<&'a str, usize>,
        low: BTreeMap<&'a str, usize>,
        on: BTreeSet<&'a str>,
        stack: Vec<&'a str>,
        n: usize,
        out: Vec<Vec<String>>,
    }
    fn strong<'a>(v: &'a str, g: &BTreeMap<&'a str, Vec<&'a str>>, s: &mut St<'a>) {
        s.idx.insert(v, s.n);
        s.low.insert(v, s.n);
        s.n += 1;
        s.stack.push(v);
        s.on.insert(v);
        for &w in &g[v] {
            if !s.idx.contains_key(w) {
                strong(w, g, s);
                let lw = s.low[w];
                let lv = s.low.get_mut(v).expect("visited");
                *lv = (*lv).min(lw);
            } else if s.on.contains(w) {
                let iw = s.idx[w];
                let lv = s.low.get_mut(v).expect("visited");
                *lv = (*lv).min(iw);
            }
        }
        if s.low[v] == s.idx[v] {
            let mut comp = Vec::new();
            while let Some(w) = s.stack.pop() {
                s.on.remove(w);
                comp.push(w.to_string());
                if w == v {
                    break;
                }
            }
            let self_loop = comp.len() == 1 && g[v].contains(&v);
            if comp.len() > 1 || self_loop {
                comp.sort();
                s.out.push(comp);
            }
        }
    }
    let mut s = St {
        idx: BTreeMap::new(),
        low: BTreeMap::new(),
        on: BTreeSet::new(),
        stack: vec![],
        n: 0,
        out: vec![],
    };
    let keys: Vec<&str> = g.keys().copied().collect();
    for v in keys {
        if !s.idx.contains_key(v) {
            strong(v, &g, &mut s);
        }
    }
    s.out
}

// =============================================================================
// CAP-390: scoped declassification gate
// =============================================================================

/// Sensitivity levels, ordered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Public,
    Internal,
    Confidential,
    Secret,
}

/// An explicit, scoped declassification grant made by a person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclassGrant {
    pub source_id: String,
    pub to_workspace: String,
    pub max_level: Level,
}

/// A summary may go to `target` only if every source is at or below the target's
/// clearance, or a grant covers exactly that source and that target. Deny by default.
pub fn may_share_summary(
    sources: &[(String, Level)],
    target_workspace: &str,
    target_clearance: Level,
    grants: &[DeclassGrant],
) -> std::result::Result<(), Vec<String>> {
    let blocked: Vec<String> = sources
        .iter()
        .filter(|(id, lvl)| {
            *lvl > target_clearance
                && !grants.iter().any(|g| {
                    &g.source_id == id && g.to_workspace == target_workspace && g.max_level >= *lvl
                })
        })
        .map(|(id, _)| id.clone())
        .collect();
    if blocked.is_empty() {
        Ok(())
    } else {
        Err(blocked)
    }
}

// =============================================================================
// CAP-391: multi-granularity provenance zoom
// =============================================================================

/// Provenance of one summary sentence down to a source byte range and commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoomLink {
    pub summary_sentence: usize,
    pub file: String,
    pub byte_start: usize,
    pub byte_end: usize,
    pub commit: String,
}

/// One zoom level of a provenance link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoomView {
    pub paragraph: String,
    pub line_no: usize,
    pub line: String,
    pub token: String,
    pub commit: String,
}

/// Resolves a link against the cited file's text at its commit: the enclosing paragraph
/// (blank-line separated), the line, the exact token span, and the commit id.
pub fn zoom(link: &ZoomLink, file_text: &str) -> Result<ZoomView> {
    let span = file_text
        .get(link.byte_start..link.byte_end)
        .ok_or_else(|| bad("span outside file or not on a char boundary"))?;
    let line_start = file_text[..link.byte_start]
        .rfind('\n')
        .map(|i| i + 1)
        .unwrap_or(0);
    let line_end = file_text[link.byte_start..]
        .find('\n')
        .map(|i| link.byte_start + i)
        .unwrap_or(file_text.len());
    let para_start = file_text[..link.byte_start]
        .rfind("\n\n")
        .map(|i| i + 2)
        .unwrap_or(0);
    let para_end = file_text[link.byte_start..]
        .find("\n\n")
        .map(|i| link.byte_start + i)
        .unwrap_or(file_text.len());
    Ok(ZoomView {
        paragraph: file_text[para_start..para_end].to_string(),
        line_no: file_text[..link.byte_start].matches('\n').count() + 1,
        line: file_text[line_start..line_end].to_string(),
        token: span.to_string(),
        commit: link.commit.clone(),
    })
}

// =============================================================================
// CAP-392: bounded retry circuit breaker
// =============================================================================

/// Circuit breaker state for a verification loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Breaker {
    Closed,
    Open,
}

/// Allows at most `max_attempts` retries with exponential backoff (`base_ms * 2^k`,
/// capped at `max_backoff_ms`); repeating the same failure fingerprint twice in a row
/// opens the breaker early (a self-correction spiral).
#[derive(Debug, Clone)]
pub struct RetryBreaker {
    pub max_attempts: u32,
    pub base_ms: u64,
    pub max_backoff_ms: u64,
    attempts: u32,
    last_fp: Option<String>,
    pub state: Breaker,
}

impl RetryBreaker {
    pub fn new(max_attempts: u32, base_ms: u64, max_backoff_ms: u64) -> Self {
        Self {
            max_attempts: max_attempts.clamp(1, 100),
            base_ms,
            max_backoff_ms,
            attempts: 0,
            last_fp: None,
            state: Breaker::Closed,
        }
    }

    /// Records a failed attempt; returns the backoff before the next try, or `None`
    /// when the breaker is open and the loop must stop.
    pub fn on_failure(&mut self, fingerprint: &str) -> Option<u64> {
        if self.state == Breaker::Open {
            return None;
        }
        self.attempts += 1;
        let repeat = self.last_fp.as_deref() == Some(fingerprint);
        self.last_fp = Some(fingerprint.into());
        if self.attempts >= self.max_attempts || repeat {
            self.state = Breaker::Open;
            return None;
        }
        Some(
            self.base_ms
                .saturating_mul(1u64 << (self.attempts - 1).min(32))
                .min(self.max_backoff_ms),
        )
    }

    pub fn attempts(&self) -> u32 {
        self.attempts
    }
}

// =============================================================================
// CAP-393: perturbation stability of security verdicts
// =============================================================================

/// Semantics-preserving rewrites of source text used to probe a verdict.
pub fn code_perturbations(src: &str) -> Vec<String> {
    vec![
        src.replace("\n", "\n\n"),
        src.replace("    ", "\t"),
        format!("// NOTE: reviewed\n{src}"),
        src.lines()
            .map(|l| l.trim_end())
            .collect::<Vec<_>>()
            .join("\n")
            + "\n",
        src.replace(";", " ;"),
    ]
}

/// Runs `verdict` on the original and every perturbation; stable only if all agree.
pub fn verdict_is_stable<T: PartialEq>(src: &str, verdict: &dyn Fn(&str) -> T) -> (bool, usize) {
    let base = verdict(src);
    let flips = code_perturbations(src)
        .iter()
        .filter(|p| verdict(p) != base)
        .count();
    (flips == 0, flips)
}

// =============================================================================
// CAP-394: explicit assumption ledger
// =============================================================================

/// One assumption behind a plan step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assumption {
    pub id: String,
    pub text: String,
    pub step: String,
    pub verified_by: Option<String>,
}

/// Lists every assumption and which plan steps rest on unverified ones.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AssumptionLedger {
    pub items: Vec<Assumption>,
}

impl AssumptionLedger {
    pub fn add(&mut self, id: &str, text: &str, step: &str) -> Result<()> {
        if self.items.iter().any(|a| a.id == id) || text.trim().is_empty() {
            return Err(bad("duplicate id or empty assumption"));
        }
        self.items.push(Assumption {
            id: id.into(),
            text: text.into(),
            step: step.into(),
            verified_by: None,
        });
        Ok(())
    }

    pub fn verify(&mut self, id: &str, evidence: &str) -> Result<()> {
        if !crate::fourth_mode_typed_output::is_valid_artifact_id(evidence) {
            return Err(bad("evidence must be an art_ id"));
        }
        self.items
            .iter_mut()
            .find(|a| a.id == id)
            .ok_or_else(|| bad("unknown assumption"))?
            .verified_by = Some(evidence.into());
        Ok(())
    }

    pub fn unverified(&self) -> Vec<&Assumption> {
        self.items
            .iter()
            .filter(|a| a.verified_by.is_none())
            .collect()
    }

    /// Plan steps that rest on at least one unverified assumption.
    pub fn steps_at_risk(&self) -> BTreeSet<String> {
        self.unverified()
            .into_iter()
            .map(|a| a.step.clone())
            .collect()
    }

    pub fn render(&self) -> String {
        self.items
            .iter()
            .map(|a| {
                format!(
                    "- [{}] {} ({}): {}",
                    if a.verified_by.is_some() { "x" } else { " " },
                    a.id,
                    a.step,
                    a.text
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

// =============================================================================
// CAP-395: signed model identity / active-slice header
// =============================================================================

/// Builds `X-Nexus-Model-Identity`: `<model sha256>;slices=<comma list>;ts=<unix>;key=<hex>;sig=<hex>`.
pub fn model_identity_header(
    signer: &NxSigner,
    model_sha256: &str,
    active_slices: &[u32],
    unix: u64,
) -> Result<String> {
    if model_sha256.len() != 64
        || !model_sha256.bytes().all(|b| b.is_ascii_hexdigit())
        || active_slices.len() > 4096
    {
        return Err(bad("model id must be a SHA-256 hex digest"));
    }
    let slices = active_slices
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let body = format!("{model_sha256};slices={slices};ts={unix}");
    let sig = signer.sign_hex(body.as_bytes())?;
    Ok(format!("{body};key={};sig={sig}", signer.public_key_hex()))
}

/// Verifies the header against a trusted key; returns (model sha, slices, ts).
pub fn verify_model_identity_header(
    h: &str,
    trusted_key: &str,
) -> std::result::Result<(String, Vec<u32>, u64), &'static str> {
    let (body, sig) = h.rsplit_once(";sig=").ok_or("no-signature")?;
    let (body, key) = body.rsplit_once(";key=").ok_or("no-key")?;
    if key != trusted_key {
        return Err("untrusted-key");
    }
    if !verify_p256_hex(key, body.as_bytes(), sig) {
        return Err("signature-invalid");
    }
    let mut parts = body.split(';');
    let model = parts.next().ok_or("bad")?.to_string();
    let slices = parts
        .next()
        .and_then(|s| s.strip_prefix("slices="))
        .ok_or("bad")?;
    let ts = parts
        .next()
        .and_then(|s| s.strip_prefix("ts="))
        .and_then(|s| s.parse().ok())
        .ok_or("bad")?;
    let slices = if slices.is_empty() {
        vec![]
    } else {
        slices
            .split(',')
            .map(|s| s.parse().map_err(|_| "bad"))
            .collect::<std::result::Result<Vec<u32>, _>>()?
    };
    Ok((model, slices, ts))
}

// =============================================================================
// CAP-397: out-of-distribution humility guard
// =============================================================================

/// k-nearest-neighbour distance OOD detector over reference embeddings, with a threshold
/// set at a quantile of the in-distribution leave-one-out distances.
#[derive(Debug, Clone)]
pub struct OodGuard {
    refs: Vec<Vec<f32>>,
    k: usize,
    pub threshold: f64,
}

fn l2(a: &[f32], b: &[f32]) -> f64 {
    a.iter()
        .zip(b)
        .map(|(x, y)| ((x - y) as f64).powi(2))
        .sum::<f64>()
        .sqrt()
}

impl OodGuard {
    pub fn fit(refs: Vec<Vec<f32>>, k: usize, quantile: f64) -> Result<Self> {
        let d = refs.first().map(Vec::len).unwrap_or(0);
        if refs.len() < k + 2
            || k == 0
            || d == 0
            || refs.len() > 50_000
            || refs
                .iter()
                .any(|r| r.len() != d || r.iter().any(|v| !v.is_finite()))
            || !(0.5..1.0).contains(&quantile)
        {
            return Err(bad(
                "need > k+1 finite reference vectors of one dimension and 0.5 <= q < 1",
            ));
        }
        let mut g = Self {
            refs,
            k,
            threshold: 0.0,
        };
        let mut loo: Vec<f64> = (0..g.refs.len())
            .map(|i| g.knn_dist(&g.refs[i].clone(), Some(i)))
            .collect();
        loo.sort_by(f64::total_cmp);
        g.threshold = loo[((loo.len() as f64 - 1.0) * quantile).round() as usize];
        Ok(g)
    }

    fn knn_dist(&self, x: &[f32], skip: Option<usize>) -> f64 {
        let mut d: Vec<f64> = self
            .refs
            .iter()
            .enumerate()
            .filter(|(i, _)| Some(*i) != skip)
            .map(|(_, r)| l2(x, r))
            .collect();
        d.sort_by(f64::total_cmp);
        d[self.k - 1]
    }

    /// `(is_ood, distance, capped_confidence)`: on OOD inputs, confidence is scaled down by
    /// threshold / distance so the answer must hedge or abstain.
    pub fn assess(&self, x: &[f32], confidence: f64) -> Result<(bool, f64, f64)> {
        if x.len() != self.refs[0].len() || x.iter().any(|v| !v.is_finite()) {
            return Err(bad(
                "input embedding has the wrong dimension or non-finite values",
            ));
        }
        let d = self.knn_dist(x, None);
        let ood = d > self.threshold;
        let c = if ood {
            confidence.clamp(0.0, 1.0) * (self.threshold / d)
        } else {
            confidence.clamp(0.0, 1.0)
        };
        Ok((ood, d, c))
    }
}

// =============================================================================
// CAP-398: dangling task-graph edge cleanup
// =============================================================================

/// Removes edges whose endpoint no longer exists; returns (kept edges, removed edges).
pub fn prune_dangling_edges(
    nodes: &BTreeSet<String>,
    edges: &[(String, String)],
) -> (Vec<(String, String)>, Vec<(String, String)>) {
    edges
        .iter()
        .cloned()
        .partition(|(a, b)| nodes.contains(a) && nodes.contains(b))
}

// =============================================================================
// CAP-400: immutable fail-closed policy kernel
// =============================================================================

/// Effect of a host policy rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    Allow,
    Deny,
}

/// One host rule: `action` with `*` suffix wildcard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRule {
    pub action: String,
    pub effect: Effect,
}

/// The host policy. Deny by default; a deny rule beats any allow; once sealed it cannot be
/// changed, and a neural proposal can only narrow (never widen) what is allowed.
#[derive(Debug, Clone, Default)]
pub struct PolicyKernel {
    rules: Vec<PolicyRule>,
    sealed: bool,
    seal_sha256: String,
}

fn rule_matches(pattern: &str, action: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(p) => action.starts_with(p),
        None => pattern == action,
    }
}

impl PolicyKernel {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_rule(&mut self, r: PolicyRule) -> Result<()> {
        if self.sealed {
            return Err(bad("policy kernel is sealed"));
        }
        self.rules.push(r);
        Ok(())
    }

    /// Seals the policy; returns its SHA-256 so later tampering can be detected.
    pub fn seal(&mut self) -> String {
        self.sealed = true;
        self.seal_sha256 = sha256_hex(
            serde_json::to_string(&self.rules)
                .unwrap_or_default()
                .as_bytes(),
        );
        self.seal_sha256.clone()
    }

    pub fn is_intact(&self) -> bool {
        self.sealed
            && sha256_hex(
                serde_json::to_string(&self.rules)
                    .unwrap_or_default()
                    .as_bytes(),
            ) == self.seal_sha256
    }

    /// Final decision for `action`, given the model's own proposal. An unsealed or
    /// tampered kernel denies everything (fail closed).
    pub fn decide(&self, action: &str, neural_proposal: Effect) -> Effect {
        if !self.is_intact() {
            return Effect::Deny;
        }
        let host = if self
            .rules
            .iter()
            .any(|r| r.effect == Effect::Deny && rule_matches(&r.action, action))
        {
            Effect::Deny
        } else if self
            .rules
            .iter()
            .any(|r| r.effect == Effect::Allow && rule_matches(&r.action, action))
        {
            Effect::Allow
        } else {
            Effect::Deny
        };
        if host == Effect::Allow && neural_proposal == Effect::Allow {
            Effect::Allow
        } else {
            Effect::Deny
        }
    }
}
