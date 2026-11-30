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

use crate::nxu::DenseDelta;

/// How the clipped deltas are combined, coordinate by coordinate or by update.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Method {
    /// Drop the `trim_milli / 1000` lowest and highest values per coordinate
    /// (by count) and take the weighted mean of the rest. Default, trim 20 %.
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
    pub deltas: BTreeMap<String, DenseDelta>,
}

/// Aggregation settings.
#[derive(Debug, Clone)]
pub struct Params {
    pub method: Method,
    /// Rank of the output adapter (1-64; lowered to the smallest target side).
    pub out_rank: usize,
    /// Fewest counted updates for a round to produce anything (at least 3).
    pub min_updates: usize,
    /// Most dense elements over all counted updates (CWE-400).
    pub max_total_elements: u64,
    /// The node's own trusted delta (FLTrust). `None` = equal weights.
    pub reference: Option<BTreeMap<String, DenseDelta>>,
}

/// Default total element cap of one round: 512 Mi floats (2 GiB).
pub const DEFAULT_MAX_TOTAL_ELEMENTS: u64 = 512 * 1024 * 1024;
/// Subspace iterations used to re-factor to rank r.
const POWER_ITERS: usize = 12;

impl Default for Params {
    fn default() -> Self {
        Self {
            method: Method::TrimmedMean { trim_milli: 200 },
            out_rank: 8,
            min_updates: 3,
            max_total_elements: DEFAULT_MAX_TOTAL_ELEMENTS,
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
    pub combined: BTreeMap<String, DenseDelta>,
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
                .map(|d| frob(&d.data).powi(2))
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

    let mut combined_all: BTreeMap<String, DenseDelta> = BTreeMap::new();
    let mut skipped = Vec::new();
    let mut total_elems: u64 = 0;
    for &t in targets.keys() {
        // 2a. The shape most holders use (ties: the smaller shape).
        let mut votes: BTreeMap<(usize, usize), usize> = BTreeMap::new();
        for &i in &eligible {
            if let Some(d) = inputs[i].deltas.get(t) {
                *votes.entry((d.out, d.inp)).or_insert(0) += 1;
            }
        }
        let (&(out, inp), _) = votes
            .iter()
            .max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0)))
            .expect("target came from an eligible update");
        let mut members: Vec<usize> = Vec::new();
        for &i in &eligible {
            if let Some(d) = inputs[i].deltas.get(t) {
                if (d.out, d.inp) == (out, inp) && d.data.len() == out * inp {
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
        // SECURITY: checked before copying anything (CWE-400 / CWE-770).
        total_elems = total_elems
            .saturating_add((out as u64 * inp as u64).saturating_mul(members.len() as u64));
        if total_elems > p.max_total_elements {
            return Err("the round is larger than the element cap".into());
        }

        // 3. Clip to the median norm of this target.
        let mut work: Vec<Vec<f32>> = members
            .iter()
            .map(|&i| inputs[i].deltas[t].data.clone())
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
            let Some(rd) = r.get(t).filter(|rd| (rd.out, rd.inp) == (out, inp)) else {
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
                let k = n * trim_milli as usize / 1000;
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
            DenseDelta {
                out,
                inp,
                data: rows,
            },
        );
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
        .map(|d| d.out.min(d.inp))
        .min()
        .unwrap_or(1)
        .min(p.out_rank)
        .max(1);
    let mut factors = BTreeMap::new();
    let mut errs = BTreeMap::new();
    for (t, d) in &combined_all {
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
            DenseDelta {
                out: OUT,
                inp: INP,
                data,
            },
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
            for (s, v) in m.iter_mut().zip(&x.deltas[T].data) {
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
            let d = dist(&a.combined[T].data, &honest);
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
            DenseDelta {
                out: OUT,
                inp: INP,
                data: truth(),
            },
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
        assert!(dist(&a.combined[T].data, &honest) < 0.2);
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
        odd.deltas.get_mut(T).unwrap().out = 2;
        odd.deltas.get_mut(T).unwrap().inp = 2;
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
                DenseDelta {
                    out: OUT,
                    inp: INP,
                    data: t.clone(),
                },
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
            dist(&a.combined[E1].data, &t) < 1e-6,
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
            DenseDelta {
                out: OUT,
                inp: INP,
                data: t,
            },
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
        assert_eq!(x.combined[T].data, y.combined[T].data);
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
