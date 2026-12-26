// =============================================================================
// File: crates/nexus-runtime/src/aggregate.rs
// Purpose: Local robust aggregator over verified `.nxu` updates (roadmap NT-04,
//          design docs/architecture/network-training-design.md section 7.2).
//          Each node combines the updates it chose to accept into ONE candidate
//          adapter for its own copy of the model. There is no central server
//          and no global model (NTD-03).
// Inputs:  Effective deltas `(alpha/r)·B·A` of updates that ALREADY passed the
//          full `.nxu` verifier (`nxu::verified_deltas`), each with its update
//          id, signer key and issue time; an optional trusted reference delta
//          the node computed on its own data; the method and its parameters.
// Outputs: A dense combined delta per target, its rank-r re-factoring as LoRA
//          `A` / `B` tensors, the re-factoring error, and one record per input
//          saying whether it counted, with what weight, and why not.
// Trust boundary: the inputs are well-formed and bounded (the verifier saw to
//          that) but their CONTENT is untrusted: any of them may be crafted to
//          pull the model somewhere bad. This module bounds how far a minority
//          can pull the result; it does not decide whether the result is good
//          (that is the held-out keep gate, design section 7.3).
// Security controls:
//   - Poisoning bound (design 7.2, NIST SI-7): per-target norm clipping to the
//     round's median norm, then a robust combination (coordinate-wise trimmed
//     mean, coordinate-wise weighted median, or Multi-Krum).
//   - Sybil dampening: one update per signing key per round (newest wins).
//   - FLTrust-style trust weighting: an update pointing away from the node's own
//     trusted direction (cosine <= 0) counts for nothing.
//   - Correct LoRA math: combination happens on the effective delta, never on
//     `A` and `B` separately (averaging factors is not averaging products).
//   - CWE-400 / CWE-770: a cap on the total dense elements of a round, checked
//     before any allocation; fixed iteration counts; no recursion.
//   - Deterministic: same inputs, same output (seeded start for the
//     re-factoring), so results can be reproduced and audited (NIST AU-10).
//   - CWE-209: reasons are fixed codes, never values or paths.
// Dependencies: std only (no new crate); `nxu::DenseDelta` for the input type.
// =============================================================================

use std::collections::BTreeMap;

use crate::nxu::{DenseDelta, LoraFactors};

/// One target of one update: dense (small models, tests) or as its verified
/// LoRA factors (large models: never expanded, roadmap NT-14).
#[derive(Debug, Clone, PartialEq)]
pub enum TargetDelta {
    Dense(DenseDelta),
    Factored(LoraFactors),
}

impl TargetDelta {
    /// `(out, inp)`.
    pub fn shape(&self) -> (usize, usize) {
        match self {
            TargetDelta::Dense(d) => (d.out, d.inp),
            TargetDelta::Factored(f) => (f.out, f.inp),
        }
    }

    /// The dense `[out, inp]` values (allocates for a factored delta).
    pub fn to_dense(&self) -> DenseDelta {
        match self {
            TargetDelta::Dense(d) => d.clone(),
            TargetDelta::Factored(f) => f.to_dense(),
        }
    }

    /// True when the stored numbers are consistent with the shape.
    fn well_formed(&self) -> bool {
        match self {
            TargetDelta::Dense(d) => d.data.len() == d.out * d.inp,
            TargetDelta::Factored(f) => {
                f.rank > 0
                    && f.a.len() == f.rank * f.inp
                    && f.b.len() == f.out * f.rank
                    && f.scale.is_finite()
            }
        }
    }

    /// Numbers held in memory.
    fn stored_elements(&self) -> u64 {
        match self {
            TargetDelta::Dense(d) => d.data.len() as u64,
            TargetDelta::Factored(f) => (f.a.len() + f.b.len()) as u64,
        }
    }
}

/// How the clipped deltas are combined, coordinate by coordinate or by update.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Method {
    /// Drop the `trim_milli / 1000` lowest and highest values per coordinate
    /// (by count, rounded down, but at least one on each side when the trim is
    /// above 0; see `trim_count`) and take the weighted mean of the rest.
    /// Default, trim 20 %. A trim of 0 drops nothing: a plain mean.
    TrimmedMean { trim_milli: u32 },
    /// Weighted median per coordinate.
    Median,
    /// Multi-Krum (Blanchard et al. 2017): assume up to `f` bad updates, score
    /// each by the squared distance to its `n - f - 2` nearest neighbours and
    /// average the `n - f` best.
    MultiKrum { f: usize },
}

impl Method {
    /// Stable name shown in reports.
    pub fn name(&self) -> &'static str {
        match self {
            Method::TrimmedMean { .. } => "trimmed_mean",
            Method::Median => "median",
            Method::MultiKrum { .. } => "multi_krum",
        }
    }
}

/// One verified input update.
#[derive(Debug, Clone)]
pub struct Candidate {
    pub update_id: String,
    /// Signer's public key (64 hex).
    pub peer: String,
    pub issued_at: i64,
    pub deltas: BTreeMap<String, TargetDelta>,
}

/// Aggregation settings.
#[derive(Debug, Clone)]
pub struct Params {
    pub method: Method,
    /// Rank of the output adapter (1-64; lowered to the smallest target side).
    pub out_rank: usize,
    /// Fewest counted updates for a round to produce anything (at least 3).
    pub min_updates: usize,
    /// Most numbers held for the round's work over all targets (CWE-400):
    /// dense elements on the dense path, factor elements on the factored path.
    pub max_total_elements: u64,
    /// A target whose dense work (`out · inp · updates`) is above this, and
    /// whose updates are all factored, is combined in factored form.
    pub max_dense_per_target: u64,
    /// The node's own trusted delta (FLTrust). `None` = equal weights.
    pub reference: Option<BTreeMap<String, TargetDelta>>,
}

/// Default total element cap of one round: 512 Mi floats (2 GiB).
pub const DEFAULT_MAX_TOTAL_ELEMENTS: u64 = 512 * 1024 * 1024;
/// Default dense work per target before the factored path is used: 16 Mi floats.
pub const DEFAULT_MAX_DENSE_PER_TARGET: u64 = 16 * 1024 * 1024;
/// Most stacked rank (sum of the selected updates' ranks) the factored path
/// re-factors; its SVD is cubic in this (CWE-400).
pub const MAX_STACKED_RANK: usize = 512;
/// Subspace iterations used to re-factor to rank r.
const POWER_ITERS: usize = 12;

impl Default for Params {
    fn default() -> Self {
        Self {
            method: Method::TrimmedMean { trim_milli: 200 },
            out_rank: 8,
            min_updates: 3,
            max_total_elements: DEFAULT_MAX_TOTAL_ELEMENTS,
            max_dense_per_target: DEFAULT_MAX_DENSE_PER_TARGET,
            reference: None,
        }
    }
}

/// What happened to one input.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Contribution {
    pub update_id: String,
    pub peer: String,
    /// True when the update counted for at least one target.
    pub counted: bool,
    /// Why it counted for no target (stable code), when it did not.
    pub reason: Option<&'static str>,
    /// Number of targets it counted for.
    pub targets_counted: usize,
    /// Mean trust weight over the targets where it was weighed (1.0 without a reference).
    pub weight: f64,
    /// Frobenius norm over all its targets before clipping.
    pub norm: f64,
    /// Whether any target was scaled down to the median norm.
    pub clipped: bool,
    /// Highest Multi-Krum score over its targets (lower is more central), when Multi-Krum ran.
    pub krum_score: Option<f64>,
}

/// A target that was left out of the result, and why.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SkippedTarget {
    pub target: String,
    /// `too_few_updates`, `too_few_trusted` or `no_reference`.
    pub reason: &'static str,
    /// Updates that held this target with the agreed shape.
    pub updates: usize,
}

/// LoRA factors of one target: `A` `[r, in]`, `B` `[out, r]`, scale 1.
#[derive(Debug, Clone)]
pub struct Factors {
    pub a: Vec<f32>,
    pub b: Vec<f32>,
}

/// Result of one round.
#[derive(Debug, Clone)]
pub struct Aggregate {
    pub method: &'static str,
    pub rank: usize,
    /// Combined delta per target: dense, or (factored path) the stacked
    /// factors of the weighted mean before re-factoring.
    pub combined: BTreeMap<String, TargetDelta>,
    /// `"dense"` or `"factored"` per target.
    pub path: BTreeMap<String, &'static str>,
    pub factors: BTreeMap<String, Factors>,
    /// Per target `||combined - B·A||_F / ||combined||_F` (0 when combined is 0).
    pub refactor_rel_error: BTreeMap<String, f64>,
    pub contributions: Vec<Contribution>,
    /// Targets some update held but that did not reach `min_updates`.
    pub skipped_targets: Vec<SkippedTarget>,
}

fn frob(v: &[f32]) -> f64 {
    v.iter()
        .map(|x| (*x as f64) * (*x as f64))
        .sum::<f64>()
        .sqrt()
}

/// Runs one aggregation round, target by target.
///
/// Each target is combined from the updates that hold it, so peers can share
/// different slices of a large model (for example a few experts of a 600B
/// MoE each, roadmap NT-14). Per target (design 7.2): agree on the shape the
/// most updates use, clip to the median norm, weight by trust, combine
/// robustly. Then every combined target is re-factored to one rank r.
///
/// # Errors
/// A fixed message when no target reaches `min_updates`, a parameter is out
/// of range, or the round is over the element cap.
///
/// **Security:** see the module header. No input can raise its own weight
/// above 1 or its norm above a target's median; each signer counts once.
pub fn aggregate(inputs: Vec<Candidate>, p: &Params) -> Result<Aggregate, String> {
    if p.min_updates < 3 {
        return Err("min_updates must be at least 3".into());
    }
    if !(1..=64).contains(&p.out_rank) {
        return Err("the output rank must be between 1 and 64".into());
    }
    if let Method::TrimmedMean { trim_milli } = p.method {
        if trim_milli >= 500 {
            return Err("trim must be below 0.5".into());
        }
    }
    // Multi-Krum is only defined with at least 2f + 3 updates per target.
    let need = match p.method {
        Method::MultiKrum { f } => p.min_updates.max(f.saturating_mul(2).saturating_add(3)),
        _ => p.min_updates,
    };
    let mut contribs: Vec<Contribution> = inputs
        .iter()
        .map(|c| Contribution {
            update_id: c.update_id.clone(),
            peer: c.peer.clone(),
            counted: false,
            reason: None,
            targets_counted: 0,
            weight: 1.0,
            norm: c
                .deltas
                .values()
                .filter(|d| d.well_formed())
                .map(|d| inner(d, d).max(0.0))
                .sum::<f64>()
                .sqrt(),
            clipped: false,
            krum_score: None,
        })
        .collect();
    let mut last_reason: Vec<Option<&'static str>> = vec![None; inputs.len()];
    let mut weight_sum = vec![0f64; inputs.len()];
    let mut weight_n = vec![0usize; inputs.len()];

    // 1. SECURITY: one update per signing key per round (Sybil dampening);
    //    newest wins, ties broken by the smaller update id.
    let mut best: BTreeMap<&str, usize> = BTreeMap::new();
    let mut dup = vec![false; inputs.len()];
    for (i, c) in inputs.iter().enumerate() {
        match best.get(c.peer.as_str()) {
            Some(&j) => {
                let o = &inputs[j];
                let newer = (c.issued_at, std::cmp::Reverse(&c.update_id))
                    > (o.issued_at, std::cmp::Reverse(&o.update_id));
                let loser = if newer { j } else { i };
                if newer {
                    best.insert(c.peer.as_str(), i);
                }
                dup[loser] = true;
            }
            None => {
                best.insert(c.peer.as_str(), i);
            }
        }
    }
    let eligible: Vec<usize> = (0..inputs.len()).filter(|i| !dup[*i]).collect();

    // 2. Every target any eligible update holds, in name order.
    let mut targets: BTreeMap<&str, ()> = BTreeMap::new();
    for &i in &eligible {
        for t in inputs[i].deltas.keys() {
            targets.insert(t.as_str(), ());
        }
    }

    let mut combined_all: BTreeMap<String, TargetDelta> = BTreeMap::new();
    let mut paths: BTreeMap<String, &'static str> = BTreeMap::new();
    let mut skipped = Vec::new();
    let mut total_elems: u64 = 0;
    // The dense work of the whole round (every eligible holder of every target), to choose the path up front.
    let mut round_dense: u64 = 0;
    for &i in &eligible {
        for d in inputs[i].deltas.values() {
            let (o, n) = d.shape();
            round_dense = round_dense.saturating_add((o as u64).saturating_mul(n as u64));
        }
    }
    for &t in targets.keys() {
        // 2a. The shape most holders use (ties: the smaller shape).
        let mut votes: BTreeMap<(usize, usize), usize> = BTreeMap::new();
        for &i in &eligible {
            if let Some(d) = inputs[i].deltas.get(t) {
                *votes.entry(d.shape()).or_insert(0) += 1;
            }
        }
        let (&(out, inp), _) = votes
            .iter()
            .max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0)))
            .expect("target came from an eligible update");
        let mut members: Vec<usize> = Vec::new();
        for &i in &eligible {
            if let Some(d) = inputs[i].deltas.get(t) {
                if d.shape() == (out, inp) && d.well_formed() {
                    members.push(i);
                } else {
                    last_reason[i] = Some("shape_differs");
                }
            }
        }
        if members.len() < need {
            for &i in &members {
                last_reason[i].get_or_insert("target_skipped");
            }
            skipped.push(SkippedTarget {
                target: t.to_string(),
                reason: "too_few_updates",
                updates: members.len(),
            });
            continue;
        }
        let dense_work = (out as u64 * inp as u64).saturating_mul(members.len() as u64);
        // Factored when one target's dense work is large, or when the whole round expanded would pass the element
        // cap (a real 0.5B model's ~170 targets add up to about 1 G dense numbers for three updates while each
        // target alone is small; found by the desktop click-through 2026-11-30). Factored needs every member in
        // factored form.
        let factored = (dense_work > p.max_dense_per_target || round_dense > p.max_total_elements)
            && members
                .iter()
                .all(|&i| matches!(inputs[i].deltas[t], TargetDelta::Factored(_)));
        // SECURITY: checked before copying anything (CWE-400 / CWE-770).
        total_elems = total_elems.saturating_add(if factored {
            members
                .iter()
                .map(|&i| inputs[i].deltas[t].stored_elements())
                .sum()
        } else {
            dense_work
        });
        if total_elems > p.max_total_elements {
            return Err("the round is larger than the element cap".into());
        }
        if factored {
            let fs: Vec<&LoraFactors> = members
                .iter()
                .map(|&i| match &inputs[i].deltas[t] {
                    TargetDelta::Factored(f) => f,
                    TargetDelta::Dense(_) => unreachable!("checked above"),
                })
                .collect();
            let reference = match &p.reference {
                None => None,
                Some(r) => match r
                    .get(t)
                    .filter(|rd| rd.shape() == (out, inp) && rd.well_formed())
                {
                    Some(rd) => Some(rd),
                    None => {
                        // SECURITY: fail closed, as on the dense path.
                        skipped.push(SkippedTarget {
                            target: t.to_string(),
                            reason: "no_reference",
                            updates: members.len(),
                        });
                        for &i in &members {
                            last_reason[i].get_or_insert("target_skipped");
                        }
                        continue;
                    }
                },
            };
            let r = factored_target(&fs, reference, p.method, need)?;
            for (j, &i) in members.iter().enumerate() {
                if r.clipped[j] {
                    contribs[i].clipped = true;
                }
                if let Some(w) = r.weights[j] {
                    weight_sum[i] += w;
                    weight_n[i] += 1;
                    if w == 0.0 {
                        last_reason[i] = Some("against_trusted_direction");
                    }
                }
                if let Some(sc) = r.scores[j] {
                    let ks = &mut contribs[i].krum_score;
                    *ks = Some(ks.map_or(sc, |o: f64| o.max(sc)));
                }
                if r.outlier[j] {
                    last_reason[i] = Some("krum_outlier");
                }
            }
            match r.combined {
                Some(c) => {
                    for &j in &r.chosen {
                        contribs[members[j]].targets_counted += 1;
                    }
                    combined_all.insert(t.to_string(), TargetDelta::Factored(c));
                    paths.insert(t.to_string(), "factored");
                }
                None => skipped.push(SkippedTarget {
                    target: t.to_string(),
                    reason: "too_few_trusted",
                    updates: r.trusted,
                }),
            }
            continue;
        }

        // 3. Clip to the median norm of this target.
        let mut work: Vec<Vec<f32>> = members
            .iter()
            .map(|&i| inputs[i].deltas[t].to_dense().data)
            .collect();
        let mut norms: Vec<f64> = work.iter().map(|w| frob(w)).collect();
        norms.sort_by(|a, b| a.total_cmp(b));
        let med = norms[norms.len() / 2];
        for (j, w) in work.iter_mut().enumerate() {
            let n = frob(w);
            if n > med && n > 0.0 {
                let sc = (med / n) as f32;
                w.iter_mut().for_each(|x| *x *= sc);
                contribs[members[j]].clipped = true;
            }
        }

        // 4. Trust weights: cosine to the node's own direction, clipped at 0.
        let mut weights = vec![1.0f64; members.len()];
        if let Some(r) = &p.reference {
            let Some(rd) = r
                .get(t)
                .filter(|rd| rd.shape() == (out, inp) && rd.well_formed())
                .map(|rd| rd.to_dense())
            else {
                // SECURITY: with a reference, a target it does not cover is
                // left out rather than combined unweighted (fail closed).
                skipped.push(SkippedTarget {
                    target: t.to_string(),
                    reason: "no_reference",
                    updates: members.len(),
                });
                for &i in &members {
                    last_reason[i].get_or_insert("target_skipped");
                }
                continue;
            };
            let rn = frob(&rd.data);
            for (j, w) in work.iter().enumerate() {
                let dot: f64 = w
                    .iter()
                    .zip(&rd.data)
                    .map(|(x, y)| *x as f64 * *y as f64)
                    .sum();
                let nn = frob(w);
                let cos = if nn > 0.0 && rn > 0.0 {
                    dot / (nn * rn)
                } else {
                    0.0
                };
                weights[j] = if cos.is_finite() { cos.max(0.0) } else { 0.0 };
                weight_sum[members[j]] += weights[j];
                weight_n[members[j]] += 1;
                if weights[j] == 0.0 {
                    last_reason[members[j]] = Some("against_trusted_direction");
                }
            }
            let keep: Vec<usize> = (0..members.len()).filter(|j| weights[*j] > 0.0).collect();
            if keep.len() < need {
                skipped.push(SkippedTarget {
                    target: t.to_string(),
                    reason: "too_few_trusted",
                    updates: keep.len(),
                });
                continue;
            }
            work = keep.iter().map(|j| std::mem::take(&mut work[*j])).collect();
            weights = keep.iter().map(|j| weights[*j]).collect();
            members = keep.iter().map(|j| members[*j]).collect();
        }

        // 5. Combine.
        let n = members.len();
        let (rows, chosen): (Vec<f32>, Vec<usize>) = match p.method {
            Method::TrimmedMean { trim_milli } => {
                let k = trim_count(n, trim_milli);
                (
                    coordinatewise(&work, &weights, |v| trimmed(v, k)),
                    (0..n).collect(),
                )
            }
            Method::Median => (coordinatewise(&work, &weights, wmedian), (0..n).collect()),
            Method::MultiKrum { f } => {
                let mut scores = vec![0f64; n];
                for i in 0..n {
                    let mut d: Vec<f64> = (0..n)
                        .filter(|j| *j != i)
                        .map(|j| {
                            work[i]
                                .iter()
                                .zip(&work[j])
                                .map(|(a, b)| ((*a - *b) as f64).powi(2))
                                .sum()
                        })
                        .collect();
                    d.sort_by(|a, b| a.total_cmp(b));
                    scores[i] = d.iter().take(n - f - 2).sum();
                    let ks = &mut contribs[members[i]].krum_score;
                    *ks = Some(ks.map_or(scores[i], |o: f64| o.max(scores[i])));
                }
                let mut order: Vec<usize> = (0..n).collect();
                order.sort_by(|a, b| scores[*a].total_cmp(&scores[*b]).then(a.cmp(b)));
                for j in &order[n - f..] {
                    last_reason[members[*j]] = Some("krum_outlier");
                }
                let sel: Vec<usize> = order[..n - f].to_vec();
                let sw: Vec<Vec<f32>> = sel.iter().map(|j| work[*j].clone()).collect();
                let ww: Vec<f64> = sel.iter().map(|j| weights[*j]).collect();
                (coordinatewise(&sw, &ww, |v| trimmed(v, 0)), sel)
            }
        };
        for j in chosen {
            contribs[members[j]].targets_counted += 1;
        }
        combined_all.insert(
            t.to_string(),
            TargetDelta::Dense(DenseDelta {
                out,
                inp,
                data: rows,
            }),
        );
        paths.insert(t.to_string(), "dense");
    }

    for (i, c) in contribs.iter_mut().enumerate() {
        c.counted = c.targets_counted > 0;
        if weight_n[i] > 0 {
            c.weight = weight_sum[i] / weight_n[i] as f64;
        }
        if dup[i] {
            c.reason = Some("same_peer_newer_update");
        } else if !c.counted {
            c.reason = Some(last_reason[i].unwrap_or("target_skipped"));
        }
    }
    if combined_all.is_empty() {
        return Err(format!(
            "not enough updates to aggregate: no target was held by {need} or more updates"
        ));
    }

    // 6. Re-factor to rank r (same rank for every target, as `.nxu` requires).
    let rank = combined_all
        .values()
        .map(|d| {
            let (o, i) = d.shape();
            o.min(i)
        })
        .min()
        .unwrap_or(1)
        .min(p.out_rank)
        .max(1);
    let mut factors = BTreeMap::new();
    let mut errs = BTreeMap::new();
    for (t, d) in &combined_all {
        let d = match d {
            TargetDelta::Factored(f) => {
                let (a, b, e) = stacked_svd(f, rank);
                errs.insert(t.clone(), e);
                factors.insert(t.clone(), Factors { a, b });
                continue;
            }
            TargetDelta::Dense(d) => d,
        };
        let (o, i, m) = (d.out, d.inp, &d.data);
        let (a, b) = refactor(m, o, i, rank);
        let mut diff = 0f64;
        for row in 0..o {
            for col in 0..i {
                let mut v = 0f64;
                for k in 0..rank {
                    v += b[row * rank + k] as f64 * a[k * i + col] as f64;
                }
                diff += (m[row * i + col] as f64 - v).powi(2);
            }
        }
        let n = frob(m);
        errs.insert(t.clone(), if n > 0.0 { diff.sqrt() / n } else { 0.0 });
        factors.insert(t.clone(), Factors { a, b });
    }
    Ok(Aggregate {
        method: p.method.name(),
        rank,
        combined: combined_all,
        path: paths,
        factors,
        refactor_rel_error: errs,
        contributions: contribs,
        skipped_targets: skipped,
    })
}

/// Applies `f` to the (value, weight) pairs of every coordinate of one target.
fn coordinatewise(
    work: &[Vec<f32>],
    weights: &[f64],
    f: impl Fn(&mut [(f32, f64)]) -> f32,
) -> Vec<f32> {
    let len = work.first().map_or(0, |w| w.len());
    let mut buf: Vec<(f32, f64)> = Vec::with_capacity(work.len());
    (0..len)
        .map(|c| {
            buf.clear();
            buf.extend(work.iter().zip(weights).map(|(w, wt)| (w[c], *wt)));
            f(&mut buf)
        })
        .collect()
}

/// How many of `n` values the trimmed mean drops from **each** end:
/// `n · trim_milli / 1000` in integer arithmetic (rounded down), but at least
/// one when `trim_milli` is above 0 and there are three or more values.
///
/// * `n`: values per coordinate (updates that hold the target).
/// * `trim_milli`: 0 to 499, checked by [`aggregate`].
///
/// Returns 0 for a trim of 0, and for fewer than three values, where dropping
/// one from each end would leave nothing. `2 · result` is always below `n`
/// when `n` is above 0.
///
/// SECURITY: plain rounding down dropped nothing for 3 or 4 updates at the
/// default 20 %, and 3 is the smallest allowed round, so one bad update kept
/// its full vote there (poisoning bound, NIST SI-7).
fn trim_count(n: usize, trim_milli: u32) -> usize {
    let k = n * trim_milli as usize / 1000;
    if trim_milli > 0 && n >= 3 {
        k.max(1)
    } else {
        k
    }
}

/// Weighted mean after dropping `k` values from each end (by count).
fn trimmed(vals: &mut [(f32, f64)], k: usize) -> f32 {
    vals.sort_by(|a, b| a.0.total_cmp(&b.0));
    let keep = &vals[k..vals.len() - k];
    let (mut s, mut w) = (0f64, 0f64);
    for (x, wt) in keep {
        s += *x as f64 * wt;
        w += wt;
    }
    if w > 0.0 {
        (s / w) as f32
    } else {
        0.0
    }
}

/// Weighted median: the smallest value whose cumulative weight reaches half;
/// the mean of the two middle values when it lands exactly on half.
fn wmedian(vals: &mut [(f32, f64)]) -> f32 {
    vals.sort_by(|a, b| a.0.total_cmp(&b.0));
    let total: f64 = vals.iter().map(|v| v.1).sum();
    let half = total / 2.0;
    let mut acc = 0f64;
    for (j, (x, w)) in vals.iter().enumerate() {
        acc += w;
        if (acc - half).abs() <= 1e-12 * total.max(1.0) && j + 1 < vals.len() {
            return ((*x as f64 + vals[j + 1].0 as f64) / 2.0) as f32;
        }
        if acc > half {
            return *x;
        }
    }
    vals.last().map(|v| v.0).unwrap_or(0.0)
}

/// Orthonormalises the `r` columns of a row-major `[n, r]` matrix in place
/// (modified Gram-Schmidt in f64). A column that collapses becomes zero.
fn orthonormalise(m: &mut [f64], n: usize, r: usize) {
    for c in 0..r {
        for p in 0..c {
            let dot: f64 = (0..n).map(|i| m[i * r + c] * m[i * r + p]).sum();
            for i in 0..n {
                m[i * r + c] -= dot * m[i * r + p];
            }
        }
        let norm: f64 = (0..n).map(|i| m[i * r + c].powi(2)).sum::<f64>().sqrt();
        for i in 0..n {
            m[i * r + c] = if norm > 1e-12 {
                m[i * r + c] / norm
            } else {
                0.0
            };
        }
    }
}

/// Best rank-`r` factors of `m` (`[out, in]`) by subspace iteration:
/// returns `A = Qᵀ` (`[r, in]`) and `B = m·Q` (`[out, r]`), so `B·A` is `m`
/// projected on its top-r right singular subspace. Deterministic start.
fn refactor(m: &[f32], out: usize, inp: usize, r: usize) -> (Vec<f32>, Vec<f32>) {
    let mut q = vec![0f64; inp * r];
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    for v in q.iter_mut() {
        x = x
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        *v = ((x >> 11) as f64 / (1u64 << 53) as f64) - 0.5;
    }
    orthonormalise(&mut q, inp, r);
    let mut y = vec![0f64; out * r];
    for _ in 0..POWER_ITERS {
        // y = m·q, orthonormalise; q = mᵀ·y, orthonormalise.
        for o in 0..out {
            for k in 0..r {
                y[o * r + k] = (0..inp).map(|i| m[o * inp + i] as f64 * q[i * r + k]).sum();
            }
        }
        orthonormalise(&mut y, out, r);
        for i in 0..inp {
            for k in 0..r {
                q[i * r + k] = (0..out).map(|o| m[o * inp + i] as f64 * y[o * r + k]).sum();
            }
        }
        orthonormalise(&mut q, inp, r);
    }
    let mut a = vec![0f32; r * inp];
    for k in 0..r {
        for i in 0..inp {
            a[k * inp + i] = q[i * r + k] as f32;
        }
    }
    let mut b = vec![0f32; out * r];
    for o in 0..out {
        for k in 0..r {
            b[o * r + k] = (0..inp)
                .map(|i| m[o * inp + i] as f64 * q[i * r + k])
                .sum::<f64>() as f32;
        }
    }
    (a, b)
}

/// Frobenius inner product `<x, y>` without expanding factored deltas:
/// factored·factored uses `tr((BxᵀBy)(AxAyᵀ)ᵀ)` (r×r work), dense·factored
/// multiplies the dense rows by `A`.
fn inner(x: &TargetDelta, y: &TargetDelta) -> f64 {
    match (x, y) {
        (TargetDelta::Dense(a), TargetDelta::Dense(b)) => a
            .data
            .iter()
            .zip(&b.data)
            .map(|(p, q)| *p as f64 * *q as f64)
            .sum(),
        (TargetDelta::Factored(f), TargetDelta::Factored(g)) => ff_inner(f, g),
        (TargetDelta::Dense(d), TargetDelta::Factored(f))
        | (TargetDelta::Factored(f), TargetDelta::Dense(d)) => {
            let (r, inp) = (f.rank, f.inp);
            let mut s = 0f64;
            for o in 0..d.out {
                let row = &d.data[o * inp..(o + 1) * inp];
                for k in 0..r {
                    let ak = &f.a[k * inp..(k + 1) * inp];
                    let dot: f64 = row.iter().zip(ak).map(|(p, q)| *p as f64 * *q as f64).sum();
                    s += f.b[o * r + k] as f64 * dot;
                }
            }
            s * f.scale as f64
        }
    }
}

fn ff_inner(f: &LoraFactors, g: &LoraFactors) -> f64 {
    let (rf, rg) = (f.rank, g.rank);
    let mut btb = vec![0f64; rf * rg];
    for o in 0..f.out {
        for k in 0..rf {
            let x = f.b[o * rf + k] as f64;
            for l in 0..rg {
                btb[k * rg + l] += x * g.b[o * rg + l] as f64;
            }
        }
    }
    let mut s = 0f64;
    for k in 0..rf {
        let ak = &f.a[k * f.inp..(k + 1) * f.inp];
        for l in 0..rg {
            let al = &g.a[l * g.inp..(l + 1) * g.inp];
            let aat: f64 = ak.iter().zip(al).map(|(p, q)| *p as f64 * *q as f64).sum();
            s += btb[k * rg + l] * aat;
        }
    }
    s * f.scale as f64 * g.scale as f64
}

/// What the factored path decided for one target.
struct FactoredResult {
    clipped: Vec<bool>,
    /// Trust weight per member, when a reference was used.
    weights: Vec<Option<f64>>,
    scores: Vec<Option<f64>>,
    outlier: Vec<bool>,
    /// Indices (into the members) that went into the mean.
    chosen: Vec<usize>,
    trusted: usize,
    /// Stacked factors of the weighted mean; `None` when too few were trusted.
    combined: Option<LoraFactors>,
}

/// The factored path for one target (roadmap NT-14): clip to the median
/// norm, trust-weight, drop the `f` least central updates (Multi-Krum on
/// Gram-matrix distances) and take the weighted mean, all without forming a
/// dense `out × inp` matrix.
///
/// Coordinate-wise trimmed mean and median need the dense values, so on this
/// path they become Multi-Krum selection with `f = n · trim` (trimmed mean)
/// or `f = (n - 3) / 2` (median), capped at `(n - 3) / 2` but at least 1 (a
/// trim of 0 drops nothing). With 3 or 4 updates that is one update: the one
/// farthest from its nearest neighbour. This is weaker than Multi-Krum's own
/// bound, which needs `2f + 3` updates, but far better than a plain mean.
///
/// # Errors
/// When the selected updates' total rank is above [`MAX_STACKED_RANK`].
fn factored_target(
    fs: &[&LoraFactors],
    reference: Option<&TargetDelta>,
    method: Method,
    need: usize,
) -> Result<FactoredResult, String> {
    let n = fs.len();
    let mut g = vec![0f64; n * n];
    for i in 0..n {
        for j in i..n {
            let v = ff_inner(fs[i], fs[j]);
            g[i * n + j] = v;
            g[j * n + i] = v;
        }
    }
    let norms: Vec<f64> = (0..n).map(|i| g[i * n + i].max(0.0).sqrt()).collect();
    let mut sorted = norms.clone();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let med = sorted[n / 2];
    let c: Vec<f64> = norms
        .iter()
        .map(|&x| if x > med && x > 0.0 { med / x } else { 1.0 })
        .collect();
    let mut res = FactoredResult {
        clipped: norms.iter().map(|&x| x > med && x > 0.0).collect(),
        weights: vec![None; n],
        scores: vec![None; n],
        outlier: vec![false; n],
        chosen: Vec::new(),
        trusted: n,
        combined: None,
    };
    let mut w = vec![1.0f64; n];
    let mut live: Vec<usize> = (0..n).collect();
    if let Some(rd) = reference {
        let rn = inner(rd, rd).max(0.0).sqrt();
        for i in 0..n {
            let dot = inner(&TargetDelta::Factored(fs[i].clone()), rd);
            let cos = if norms[i] > 0.0 && rn > 0.0 {
                dot / (norms[i] * rn)
            } else {
                0.0
            };
            w[i] = if cos.is_finite() { cos.max(0.0) } else { 0.0 };
            res.weights[i] = Some(w[i]);
        }
        live.retain(|&i| w[i] > 0.0);
        res.trusted = live.len();
        if live.len() < need {
            return Ok(res);
        }
    }
    let m = live.len();
    let cap = m.saturating_sub(3) / 2;
    // SECURITY: `(m - 3) / 2` is 0 for 3 or 4 updates. Trimmed mean and median
    // must still leave one out there, or a small round is a plain mean of the
    // clipped updates (poisoning bound, NIST SI-7).
    let small_cap = cap.max(usize::from(m >= 3));
    let f = match method {
        Method::MultiKrum { f } => f.min(cap),
        Method::TrimmedMean { trim_milli } => trim_count(m, trim_milli).min(small_cap),
        Method::Median => small_cap,
    };
    // Squared distances between clipped updates, from the Gram matrix.
    let dist = |i: usize, j: usize| -> f64 {
        (c[i] * c[i] * g[i * n + i] + c[j] * c[j] * g[j * n + j] - 2.0 * c[i] * c[j] * g[i * n + j])
            .max(0.0)
    };
    let mut scores = vec![0f64; m];
    for (a, &i) in live.iter().enumerate() {
        let mut d: Vec<f64> = live
            .iter()
            .filter(|&&j| j != i)
            .map(|&j| dist(i, j))
            .collect();
        d.sort_by(|x, y| x.total_cmp(y));
        scores[a] = d.iter().take(m.saturating_sub(f + 2).max(1)).sum();
        res.scores[i] = Some(scores[a]);
    }
    let mut order: Vec<usize> = (0..m).collect();
    order.sort_by(|a, b| scores[*a].total_cmp(&scores[*b]).then(a.cmp(b)));
    for &a in &order[m - f..] {
        res.outlier[live[a]] = true;
    }
    let sel: Vec<usize> = order[..m - f].iter().map(|&a| live[a]).collect();
    let total_rank: usize = sel.iter().map(|&i| fs[i].rank).sum();
    // SECURITY: the re-factoring is cubic in the stacked rank (CWE-400).
    if total_rank > MAX_STACKED_RANK {
        return Err(format!(
            "too many updates for one factored target: stacked rank {total_rank} is above {MAX_STACKED_RANK}"
        ));
    }
    let wsum: f64 = sel.iter().map(|&i| w[i]).sum();
    let (out, inp) = (fs[0].out, fs[0].inp);
    let mut a = Vec::with_capacity(total_rank * inp);
    let mut b = vec![0f32; out * total_rank];
    let mut col = 0;
    for &i in &sel {
        let fi = fs[i];
        let coef = (w[i] * c[i] / wsum) as f32 * fi.scale;
        a.extend_from_slice(&fi.a);
        for o in 0..out {
            for k in 0..fi.rank {
                b[o * total_rank + col + k] = coef * fi.b[o * fi.rank + k];
            }
        }
        col += fi.rank;
    }
    res.chosen = sel;
    res.combined = Some(LoraFactors {
        out,
        inp,
        rank: total_rank,
        scale: 1.0,
        a,
        b,
    });
    Ok(res)
}

/// Thin QR of a row-major `[rows, cols]` matrix by Gram-Schmidt with one
/// re-orthogonalisation pass. Returns `Q` `[rows, cols]` and `R` `[cols, cols]`;
/// a dependent column gets a zero `Q` column.
fn qr(x: &[f64], rows: usize, cols: usize) -> (Vec<f64>, Vec<f64>) {
    let mut q = vec![0f64; rows * cols];
    let mut r = vec![0f64; cols * cols];
    let mut v = vec![0f64; rows];
    for c in 0..cols {
        for (i, vi) in v.iter_mut().enumerate() {
            *vi = x[i * cols + c];
        }
        for _ in 0..2 {
            for p in 0..c {
                let dot: f64 = (0..rows).map(|i| q[i * cols + p] * v[i]).sum();
                r[p * cols + c] += dot;
                for (i, vi) in v.iter_mut().enumerate() {
                    *vi -= dot * q[i * cols + p];
                }
            }
        }
        let norm = v.iter().map(|t| t * t).sum::<f64>().sqrt();
        r[c * cols + c] = norm;
        if norm > 1e-30 {
            for (i, vi) in v.iter().enumerate() {
                q[i * cols + c] = vi / norm;
            }
        }
    }
    (q, r)
}

/// SVD of a small square row-major matrix by one-sided Jacobi rotations.
/// Returns `U`, the singular values (descending) and `V`, all row-major.
fn jacobi_svd(m: &[f64], n: usize) -> (Vec<f64>, Vec<f64>, Vec<f64>) {
    let mut w = m.to_vec();
    let mut v = vec![0f64; n * n];
    for i in 0..n {
        v[i * n + i] = 1.0;
    }
    for _sweep in 0..60 {
        let mut off = 0f64;
        for p in 0..n {
            for q in p + 1..n {
                let (mut al, mut be, mut ga) = (0f64, 0f64, 0f64);
                for i in 0..n {
                    let (x, y) = (w[i * n + p], w[i * n + q]);
                    al += x * x;
                    be += y * y;
                    ga += x * y;
                }
                if ga == 0.0 || ga.abs() <= 1e-15 * (al * be).sqrt() {
                    continue;
                }
                off = off.max(ga.abs() / (al * be).sqrt());
                let zeta = (be - al) / (2.0 * ga);
                let t = zeta.signum() / (zeta.abs() + (1.0 + zeta * zeta).sqrt());
                let t = if zeta == 0.0 { 1.0 } else { t };
                let cs = 1.0 / (1.0 + t * t).sqrt();
                let sn = cs * t;
                for i in 0..n {
                    let (x, y) = (w[i * n + p], w[i * n + q]);
                    w[i * n + p] = cs * x - sn * y;
                    w[i * n + q] = sn * x + cs * y;
                    let (x, y) = (v[i * n + p], v[i * n + q]);
                    v[i * n + p] = cs * x - sn * y;
                    v[i * n + q] = sn * x + cs * y;
                }
            }
        }
        if off < 1e-13 {
            break;
        }
    }
    let mut sig: Vec<(f64, usize)> = (0..n)
        .map(|j| ((0..n).map(|i| w[i * n + j].powi(2)).sum::<f64>().sqrt(), j))
        .collect();
    sig.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
    let mut u = vec![0f64; n * n];
    let mut vs = vec![0f64; n * n];
    let mut s = vec![0f64; n];
    for (k, &(sv, j)) in sig.iter().enumerate() {
        s[k] = sv;
        for i in 0..n {
            if sv > 0.0 {
                u[i * n + k] = w[i * n + j] / sv;
            }
            vs[i * n + k] = v[i * n + j];
        }
    }
    (u, s, vs)
}

/// Best rank-`r` factors of a stacked low-rank delta `scale · B · A`
/// (`B` `[out, R]`, `A` `[R, inp]`) without forming it: QR of both sides,
/// SVD of the small `R × R` core. Returns `A` `[r, inp]`, `B` `[out, r]`
/// (scale 1) and the relative error `sqrt(sum of dropped σ²) / sqrt(sum σ²)`.
fn stacked_svd(f: &LoraFactors, r: usize) -> (Vec<f32>, Vec<f32>, f64) {
    let (out, inp, big) = (f.out, f.inp, f.rank);
    let bs: Vec<f64> = f.b.iter().map(|x| *x as f64 * f.scale as f64).collect();
    let mut at = vec![0f64; inp * big];
    for k in 0..big {
        for i in 0..inp {
            at[i * big + k] = f.a[k * inp + i] as f64;
        }
    }
    let (qb, rb) = qr(&bs, out, big);
    let (qa, ra) = qr(&at, inp, big);
    // Core M = Rb · Raᵀ, so scale·B·A = Qb · M · Qaᵀ.
    let mut m = vec![0f64; big * big];
    for p in 0..big {
        for q in 0..big {
            m[p * big + q] = (0..big).map(|k| rb[p * big + k] * ra[q * big + k]).sum();
        }
    }
    let (u, s, v) = jacobi_svd(&m, big);
    let keep = r.min(big);
    let mut b = vec![0f32; out * r];
    for o in 0..out {
        for k in 0..keep {
            let x: f64 = (0..big).map(|p| qb[o * big + p] * u[p * big + k]).sum();
            b[o * r + k] = (x * s[k]) as f32;
        }
    }
    let mut a = vec![0f32; r * inp];
    for k in 0..keep {
        for i in 0..inp {
            a[k * inp + i] = (0..big)
                .map(|q| qa[i * big + q] * v[q * big + k])
                .sum::<f64>() as f32;
        }
    }
    let total: f64 = s.iter().map(|x| x * x).sum();
    let dropped: f64 = s[keep..].iter().map(|x| x * x).sum();
    let err = if total > 0.0 {
        (dropped / total).sqrt()
    } else {
        0.0
    };
    (a, b, err)
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: &str = "model.layers.0.self_attn.q_proj.weight";
    const OUT: usize = 12;
    const INP: usize = 10;

    fn lcg(seed: u64) -> impl FnMut() -> f32 {
        let mut x = seed;
        move || {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ((x >> 33) as f32 / (1u64 << 31) as f32) * 2.0 - 1.0
        }
    }

    /// A rank-2 "true direction" every honest update shares.
    fn truth() -> Vec<f32> {
        let mut g = lcg(7);
        let u: Vec<f32> = (0..OUT * 2).map(|_| g()).collect();
        let v: Vec<f32> = (0..2 * INP).map(|_| g()).collect();
        let mut m = vec![0f32; OUT * INP];
        for o in 0..OUT {
            for i in 0..INP {
                m[o * INP + i] = (0..2).map(|k| u[o * 2 + k] * v[k * INP + i]).sum::<f32>() * 0.01;
            }
        }
        m
    }

    fn cand(id: usize, data: Vec<f32>) -> Candidate {
        let mut d = BTreeMap::new();
        d.insert(
            T.to_string(),
            TargetDelta::Dense(DenseDelta {
                out: OUT,
                inp: INP,
                data,
            }),
        );
        Candidate {
            update_id: format!("{id:064x}"),
            peer: format!("{:064x}", id + 1000),
            issued_at: 1_000 + id as i64,
            deltas: d,
        }
    }

    /// 7 honest (truth + 10 % noise) and 3 crafted bad updates (30 %):
    /// a scaled opposite, a large random one, and a sign-flipped copy.
    fn round() -> (Vec<Candidate>, Vec<f32>) {
        let t = truth();
        let mut out = Vec::new();
        let mut honest = vec![0f32; t.len()];
        for h in 0..7 {
            let mut g = lcg(100 + h as u64);
            let d: Vec<f32> = t.iter().map(|x| x + 0.1 * 0.01 * g()).collect();
            for (s, x) in honest.iter_mut().zip(&d) {
                *s += x / 7.0;
            }
            out.push(cand(h, d));
        }
        out.push(cand(7, t.iter().map(|x| -50.0 * x).collect()));
        let mut g = lcg(999);
        out.push(cand(8, t.iter().map(|_| 0.5 * g()).collect()));
        out.push(cand(9, t.iter().map(|x| -x).collect()));
        (out, honest)
    }

    fn dist(a: &[f32], b: &[f32]) -> f64 {
        a.iter()
            .zip(b)
            .map(|(x, y)| ((x - y) as f64).powi(2))
            .sum::<f64>()
            .sqrt()
            / frob(b)
    }

    fn plain_mean(c: &[Candidate]) -> Vec<f32> {
        let n = c.len() as f32;
        let mut m = vec![0f32; OUT * INP];
        for x in c {
            for (s, v) in m.iter_mut().zip(&x.deltas[T].to_dense().data) {
                *s += v / n;
            }
        }
        m
    }

    #[test]
    fn every_method_stays_near_the_honest_mean_with_30_percent_bad_updates() {
        let (c, honest) = round();
        // Contrast: a plain mean is dragged far away by the crafted updates.
        let pm = dist(&plain_mean(&c), &honest);
        eprintln!("plain mean: distance to honest mean {pm:.4}");
        assert!(pm > 2.0);
        for m in [
            Method::TrimmedMean { trim_milli: 300 },
            Method::Median,
            Method::MultiKrum { f: 3 },
        ] {
            let p = Params {
                method: m,
                out_rank: 2,
                ..Params::default()
            };
            let a = aggregate(c.clone(), &p).unwrap();
            let d = dist(&a.combined[T].to_dense().data, &honest);
            // Printed so the archived test log records the measured distance.
            eprintln!(
                "{}: distance to honest mean {d:.4}, refactor error {:.2e}",
                m.name(),
                a.refactor_rel_error[T]
            );
            assert!(d < 0.35, "{}: {d}", m.name());
            assert!(
                a.refactor_rel_error[T] < 0.1,
                "{}: {:?}",
                m.name(),
                a.refactor_rel_error
            );
        }
    }

    #[test]
    fn multi_krum_drops_the_crafted_updates() {
        let (c, _) = round();
        let p = Params {
            method: Method::MultiKrum { f: 3 },
            out_rank: 2,
            ..Params::default()
        };
        let a = aggregate(c, &p).unwrap();
        let out: Vec<&str> = a
            .contributions
            .iter()
            .filter(|x| !x.counted)
            .map(|x| &x.update_id[60..])
            .collect();
        assert_eq!(out.len(), 3);
        for id in ["0007", "0008", "0009"] {
            assert!(out.contains(&id), "{out:?}");
        }
    }

    #[test]
    fn clipping_caps_every_update_at_the_median_norm() {
        let (c, _) = round();
        let a = aggregate(c, &Params::default()).unwrap();
        assert!(a.contributions.iter().any(|x| x.clipped));
        // The 50x opposite update was clipped.
        assert!(a.contributions[7].clipped);
    }

    #[test]
    fn trust_weighting_drops_updates_against_the_trusted_direction() {
        let (c, honest) = round();
        let mut r = BTreeMap::new();
        r.insert(
            T.to_string(),
            TargetDelta::Dense(DenseDelta {
                out: OUT,
                inp: INP,
                data: truth(),
            }),
        );
        let p = Params {
            reference: Some(r),
            out_rank: 2,
            ..Params::default()
        };
        let a = aggregate(c, &p).unwrap();
        for j in [7usize, 9] {
            assert_eq!(a.contributions[j].reason, Some("against_trusted_direction"));
            assert_eq!(a.contributions[j].weight, 0.0);
        }
        assert!(dist(&a.combined[T].to_dense().data, &honest) < 0.2);
    }

    #[test]
    fn one_update_per_peer_and_odd_shapes_do_not_count() {
        let (mut c, _) = round();
        // Same signer twice: only the newer counts.
        let mut dup = c[0].clone();
        dup.update_id = format!("{:064x}", 77);
        dup.issued_at += 10_000;
        c.push(dup);
        // A different layout.
        let mut odd = cand(50, vec![0.0; 4]);
        odd.deltas.insert(
            T.into(),
            TargetDelta::Dense(DenseDelta {
                out: 2,
                inp: 2,
                data: vec![0.0; 4],
            }),
        );
        c.push(odd);
        let a = aggregate(c, &Params::default()).unwrap();
        assert_eq!(a.contributions[0].reason, Some("same_peer_newer_update"));
        assert!(a.contributions[10].counted);
        assert_eq!(a.contributions[11].reason, Some("shape_differs"));
    }

    #[test]
    fn expert_slices_from_different_peers_are_combined_per_target() {
        const E1: &str = "model.layers.3.mlp.experts.1.gate_proj.weight";
        const E2: &str = "model.layers.3.mlp.experts.2.gate_proj.weight";
        let (mut c, _) = round();
        let t = truth();
        // Peers 0-4 also send expert 1; peer 5 sends expert 2 (too few).
        for (i, x) in c.iter_mut().enumerate().take(6) {
            let e = if i < 5 { E1 } else { E2 };
            x.deltas.insert(
                e.into(),
                TargetDelta::Dense(DenseDelta {
                    out: OUT,
                    inp: INP,
                    data: t.clone(),
                }),
            );
        }
        // A peer that only sends expert 2.
        let mut only = cand(40, t.clone());
        let d = only.deltas.remove(T).unwrap();
        only.deltas.insert(E2.into(), d);
        c.push(only);
        let p = Params {
            out_rank: 2,
            ..Params::default()
        };
        let a = aggregate(c.clone(), &p).unwrap();
        assert!(a.combined.contains_key(T) && a.combined.contains_key(E1));
        assert!(!a.combined.contains_key(E2));
        assert_eq!(a.skipped_targets.len(), 1);
        assert_eq!(a.skipped_targets[0].target, E2);
        assert_eq!(a.skipped_targets[0].reason, "too_few_updates");
        assert_eq!(a.skipped_targets[0].updates, 2);
        assert!(
            dist(&a.combined[E1].to_dense().data, &t) < 1e-6,
            "identical slices combine exactly"
        );
        assert_eq!(a.contributions[0].targets_counted, 2);
        assert_eq!(a.contributions[5].targets_counted, 1);
        assert!(!a.contributions[10].counted);
        assert_eq!(a.contributions[10].reason, Some("target_skipped"));
        assert_eq!(a.factors.len(), 2);
        // With a reference that covers only the attention target, the expert
        // target is left out (fail closed), not combined unweighted.
        let mut r = BTreeMap::new();
        r.insert(
            T.to_string(),
            TargetDelta::Dense(DenseDelta {
                out: OUT,
                inp: INP,
                data: t,
            }),
        );
        let p = Params {
            reference: Some(r),
            out_rank: 2,
            ..Params::default()
        };
        let a = aggregate(c, &p).unwrap();
        assert!(a.combined.contains_key(T) && !a.combined.contains_key(E1));
        assert!(a
            .skipped_targets
            .iter()
            .any(|s| s.target == E1 && s.reason == "no_reference"));
    }

    #[test]
    fn refuses_small_rounds_bad_params_and_oversize_rounds() {
        let (c, _) = round();
        assert!(aggregate(c[..2].to_vec(), &Params::default()).is_err());
        let p = Params {
            min_updates: 2,
            ..Params::default()
        };
        assert!(aggregate(c.clone(), &p).is_err());
        let p = Params {
            out_rank: 0,
            ..Params::default()
        };
        assert!(aggregate(c.clone(), &p).is_err());
        let p = Params {
            method: Method::TrimmedMean { trim_milli: 500 },
            ..Params::default()
        };
        assert!(aggregate(c.clone(), &p).is_err());
        let p = Params {
            max_total_elements: 100,
            ..Params::default()
        };
        assert!(aggregate(c.clone(), &p).is_err());
        let p = Params {
            method: Method::MultiKrum { f: 4 },
            ..Params::default()
        };
        assert!(aggregate(c, &p).is_err(), "10 < 2f+3");
    }

    #[test]
    fn refactor_recovers_a_low_rank_matrix_and_is_deterministic() {
        let t = truth();
        let (a, b) = refactor(&t, OUT, INP, 2);
        let mut err = 0f64;
        for o in 0..OUT {
            for i in 0..INP {
                let v: f32 = (0..2).map(|k| b[o * 2 + k] * a[k * INP + i]).sum();
                err += ((v - t[o * INP + i]) as f64).powi(2);
            }
        }
        assert!(err.sqrt() / frob(&t) < 1e-4);
        assert_eq!(refactor(&t, OUT, INP, 2).0, a);
        let (c, _) = round();
        let x = aggregate(c.clone(), &Params::default()).unwrap();
        let y = aggregate(c, &Params::default()).unwrap();
        assert_eq!(x.combined[T].to_dense().data, y.combined[T].to_dense().data);
    }

    /// Factored update: shared direction + per-peer noise, `sign` flips it.
    fn fcand(id: usize, out: usize, inp: usize, r: usize, sign: f32, mag: f32) -> Candidate {
        let mut g = lcg(5);
        let a0: Vec<f32> = (0..r * inp).map(|_| g() * 0.1).collect();
        let b0: Vec<f32> = (0..out * r).map(|_| g() * 0.1).collect();
        let mut n = lcg(300 + id as u64);
        let f = LoraFactors {
            out,
            inp,
            rank: r,
            scale: 0.5,
            a: a0.iter().map(|x| x + 0.005 * n()).collect(),
            b: b0.iter().map(|x| sign * mag * (x + 0.005 * n())).collect(),
        };
        let mut d = BTreeMap::new();
        d.insert(T.to_string(), TargetDelta::Factored(f));
        Candidate {
            update_id: format!("{id:064x}"),
            peer: format!("{:064x}", id + 2000),
            issued_at: 5,
            deltas: d,
        }
    }

    fn fround(out: usize, inp: usize, r: usize) -> Vec<Candidate> {
        let mut c: Vec<Candidate> = (0..7).map(|i| fcand(i, out, inp, r, 1.0, 1.0)).collect();
        c.push(fcand(7, out, inp, r, -1.0, 30.0));
        c.push(fcand(8, out, inp, r, -1.0, 1.0));
        c.push(fcand(9, out, inp, r, -1.0, 5.0));
        c
    }

    #[test]
    fn factored_inner_products_match_the_dense_ones() {
        let c = fround(OUT, INP, 3);
        let (x, y) = (&c[0].deltas[T], &c[7].deltas[T]);
        let (dx, dy) = (
            TargetDelta::Dense(x.to_dense()),
            TargetDelta::Dense(y.to_dense()),
        );
        let want = inner(&dx, &dy);
        for got in [inner(x, y), inner(&dx, y), inner(x, &dy)] {
            assert!(
                (got - want).abs() <= 1e-6 * want.abs().max(1e-9),
                "{got} vs {want}"
            );
        }
    }

    #[test]
    fn factored_path_equals_the_dense_path_for_multi_krum() {
        let c = fround(OUT, INP, 3);
        let base = Params {
            method: Method::MultiKrum { f: 3 },
            out_rank: 3,
            ..Params::default()
        };
        let dense = aggregate(
            c.clone(),
            &Params {
                max_dense_per_target: u64::MAX,
                ..base.clone()
            },
        )
        .unwrap();
        let fact = aggregate(
            c,
            &Params {
                max_dense_per_target: 0,
                ..base
            },
        )
        .unwrap();
        assert_eq!(dense.path[T], "dense");
        assert_eq!(fact.path[T], "factored");
        let (dd, fd) = (
            dense.combined[T].to_dense().data,
            fact.combined[T].to_dense().data,
        );
        assert!(dist(&fd, &dd) < 1e-5, "{}", dist(&fd, &dd));
        for (x, y) in dense.contributions.iter().zip(&fact.contributions) {
            assert_eq!(x.counted, y.counted, "{}", x.update_id);
        }
        for j in [7usize, 8, 9] {
            assert_eq!(fact.contributions[j].reason, Some("krum_outlier"));
        }
        // The selected mean of 7 rank-3 updates is near rank 3: small error.
        assert!(
            fact.refactor_rel_error[T] < 0.1,
            "{:?}",
            fact.refactor_rel_error
        );
    }

    #[test]
    fn stacked_svd_is_exact_when_the_rank_fits() {
        let f = match &fcand(0, 9, 7, 2, 1.0, 1.0).deltas[T] {
            TargetDelta::Factored(f) => f.clone(),
            _ => unreachable!(),
        };
        let (a, b, e) = stacked_svd(&f, 2);
        assert!(e < 1e-9, "{e}");
        let back = LoraFactors {
            out: 9,
            inp: 7,
            rank: 2,
            scale: 1.0,
            a,
            b,
        }
        .to_dense();
        assert!(dist(&back.data, &f.to_dense().data) < 1e-5);
        // Asking for more rank than exists pads with zeros.
        let (a4, b4, e4) = stacked_svd(&f, 4);
        assert!(e4 < 1e-9 && a4.len() == 4 * 7 && b4.len() == 9 * 4);
    }

    #[test]
    fn a_600b_sized_target_is_combined_without_dense_matrices() {
        // DeepSeek q_b_proj shape: [24576, 1536]. Dense work for 10 updates
        // would be 377 M floats; the cap here is 4 M.
        let (out, inp) = (24576, 1536);
        let c = fround(out, inp, 4);
        let p = Params {
            method: Method::MultiKrum { f: 3 },
            out_rank: 4,
            max_total_elements: 4_000_000,
            ..Params::default()
        };
        let a = aggregate(c.clone(), &p).unwrap();
        assert_eq!(a.path[T], "factored");
        let f = &a.factors[T];
        assert_eq!((f.a.len(), f.b.len()), (4 * inp, out * 4));
        assert!(f.a.iter().chain(&f.b).all(|x| x.is_finite()));
        assert!(a.refactor_rel_error[T] < 0.1, "{:?}", a.refactor_rel_error);
        for j in [7usize, 8, 9] {
            assert!(!a.contributions[j].counted);
        }
        // With the per-target threshold off, a target whose dense work would pass the element cap still goes
        // factored instead of being expanded or refused (2026-11-30: real models hit the round cap this way).
        let p = Params {
            max_dense_per_target: u64::MAX,
            ..p
        };
        assert_eq!(aggregate(c.clone(), &p).unwrap().path[T], "factored");
        // A round whose factored work alone is above the cap is still refused before allocating.
        let p = Params {
            max_total_elements: 1_000,
            ..p
        };
        assert!(aggregate(c, &p).unwrap_err().contains("element cap"));
    }

    #[test]
    fn many_small_targets_over_the_round_cap_go_factored() {
        // Regression (desktop click-through 2026-11-30): each target is far below the per-target threshold, but
        // the round expanded is above the cap. Before, the dense path filled the cap and the round was refused.
        let mut c: Vec<Candidate> = (0..4).map(|i| fcand(i, 64, 48, 2, 1.0, 1.0)).collect();
        for (i, cand) in c.iter_mut().enumerate() {
            let d = cand.deltas[T].clone();
            for k in 0..20 {
                cand.deltas
                    .insert(format!("layers.{k}.mlp.up_proj.weight"), d.clone());
            }
            cand.update_id = format!("u{i}");
        }
        // Dense: 21 targets x 64 x 48 x 4 updates = 258,048 numbers; factored: about 9,000.
        let p = Params {
            out_rank: 2,
            max_total_elements: 50_000,
            ..Params::default()
        };
        let a = aggregate(c, &p).unwrap();
        assert!(a.path.values().all(|x| *x == "factored"), "{:?}", a.path);
        assert_eq!(a.factors.len(), 21);
    }

    #[test]
    fn factored_trimmed_mean_and_median_drop_the_crafted_updates_and_trust_works() {
        let c = fround(OUT, INP, 3);
        for m in [Method::TrimmedMean { trim_milli: 300 }, Method::Median] {
            let p = Params {
                method: m,
                out_rank: 3,
                max_dense_per_target: 0,
                ..Params::default()
            };
            let a = aggregate(c.clone(), &p).unwrap();
            assert_eq!(a.path[T], "factored");
            for j in [7usize, 8, 9] {
                assert!(!a.contributions[j].counted, "{}: {j}", m.name());
            }
        }
        let mut r = BTreeMap::new();
        r.insert(T.to_string(), c[0].deltas[T].clone());
        let p = Params {
            reference: Some(r),
            out_rank: 3,
            max_dense_per_target: 0,
            ..Params::default()
        };
        let a = aggregate(c, &p).unwrap();
        for j in [7usize, 8, 9] {
            assert_eq!(a.contributions[j].reason, Some("against_trusted_direction"));
        }
    }

    #[test]
    fn trim_drops_at_least_one_on_each_side_from_three_updates_on() {
        // (n, trim_milli) -> dropped from each side.
        for (n, trim, want) in [
            // The default 20 % used to round down to 0 for 3 and 4 updates.
            (3, 200, 1),
            (4, 200, 1),
            (5, 200, 1),
            (9, 200, 1),
            (10, 200, 2),
            // The smallest and the largest allowed trim.
            (3, 1, 1),
            (3, 499, 1),
            (4, 499, 1),
            (5, 499, 2),
            (256, 499, 127),
            // A trim of 0 stays a plain mean; fewer than three values cannot
            // lose one on each side.
            (3, 0, 0),
            (10, 0, 0),
            (2, 200, 0),
            (1, 499, 0),
            (0, 200, 0),
        ] {
            let k = trim_count(n, trim);
            assert_eq!(k, want, "n={n} trim={trim}");
            assert!(n == 0 || 2 * k < n, "n={n} trim={trim}: nothing left");
        }
    }

    #[test]
    fn one_bad_update_is_trimmed_from_rounds_of_three_and_four() {
        let t = truth();
        for n in [3usize, 4] {
            // n - 1 copies of the honest direction and one sign-flipped copy
            // of the same size, which the median-norm clip does not touch.
            let mut c: Vec<Candidate> = (0..n - 1).map(|i| cand(i, t.clone())).collect();
            c.push(cand(n - 1, t.iter().map(|x| -x).collect()));
            let run = |trim_milli: u32| {
                let p = Params {
                    method: Method::TrimmedMean { trim_milli },
                    out_rank: 2,
                    ..Params::default()
                };
                let a = aggregate(c.clone(), &p).unwrap();
                assert_eq!(a.path[T], "dense");
                dist(&a.combined[T].to_dense().data, &t)
            };
            // Default trim: exactly the honest value in every coordinate.
            assert!(run(200) < 1e-6, "n={n}: {}", run(200));
            // Contrast: a trim of 0 is a plain mean and is pulled away.
            assert!(run(0) > 0.4, "n={n}: {}", run(0));
        }
    }

    #[test]
    fn factored_rounds_of_three_and_four_leave_the_farthest_update_out() {
        for n in [3usize, 4] {
            let mut c: Vec<Candidate> = (0..n - 1)
                .map(|i| fcand(i, OUT, INP, 3, 1.0, 1.0))
                .collect();
            c.push(fcand(n - 1, OUT, INP, 3, -1.0, 1.0));
            for m in [Method::TrimmedMean { trim_milli: 200 }, Method::Median] {
                let p = Params {
                    method: m,
                    out_rank: 3,
                    max_dense_per_target: 0,
                    ..Params::default()
                };
                let a = aggregate(c.clone(), &p).unwrap();
                assert_eq!(a.path[T], "factored");
                let left_out: Vec<usize> =
                    (0..n).filter(|&i| !a.contributions[i].counted).collect();
                assert_eq!(left_out, [n - 1], "{} n={n}", m.name());
                assert_eq!(a.contributions[n - 1].reason, Some("krum_outlier"));
            }
            // A trim of 0 asks for a plain mean: nothing is left out.
            let p = Params {
                method: Method::TrimmedMean { trim_milli: 0 },
                out_rank: 3,
                max_dense_per_target: 0,
                ..Params::default()
            };
            let a = aggregate(c.clone(), &p).unwrap();
            assert!(a.contributions.iter().all(|x| x.counted));
        }
    }

    #[test]
    fn weighted_median_and_trim_helpers() {
        let mut v = vec![(1.0, 1.0), (100.0, 1.0), (2.0, 1.0)];
        assert_eq!(wmedian(&mut v), 2.0);
        let mut v = vec![(1.0, 1.0), (3.0, 1.0)];
        assert_eq!(wmedian(&mut v), 2.0);
        let mut v = vec![(1.0, 3.0), (100.0, 1.0)];
        assert_eq!(wmedian(&mut v), 1.0);
        let mut v = vec![(-9.0, 1.0), (1.0, 1.0), (2.0, 1.0), (9.0, 1.0)];
        assert_eq!(trimmed(&mut v, 1), 1.5);
    }
}
