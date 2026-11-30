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
    pub counted: bool,
    /// Why it did not count (stable code), when it did not.
    pub reason: Option<&'static str>,
    /// Trust weight used (1.0 without a reference).
    pub weight: f64,
    /// Frobenius norm over all targets before clipping.
    pub norm: f64,
    /// Whether any target was scaled down to the median norm.
    pub clipped: bool,
    /// Multi-Krum score (lower is more central), when Multi-Krum ran.
    pub krum_score: Option<f64>,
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
}

fn frob(v: &[f32]) -> f64 {
    v.iter()
        .map(|x| (*x as f64) * (*x as f64))
        .sum::<f64>()
        .sqrt()
}

fn shapes(c: &BTreeMap<String, DenseDelta>) -> Vec<(String, usize, usize)> {
    c.iter().map(|(k, d)| (k.clone(), d.out, d.inp)).collect()
}

/// Runs one aggregation round.
///
/// Steps (design 7.2): pick the round's target layout (the one most inputs
/// share), keep one update per signer, clip each target to the median norm,
/// weight by trust, combine robustly, re-factor to rank r.
///
/// # Errors
/// A fixed message when fewer than `min_updates` count, a parameter is out of
/// range, or the round is over the element cap.
///
/// **Security:** see the module header. No input can raise its own weight
/// above 1 or its norm above the round's median.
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
    let mut contribs: Vec<Contribution> = inputs
        .iter()
        .map(|c| Contribution {
            update_id: c.update_id.clone(),
            peer: c.peer.clone(),
            counted: true,
            reason: None,
            weight: 1.0,
            norm: frob(
                &c.deltas
                    .values()
                    .flat_map(|d| d.data.iter().copied())
                    .collect::<Vec<_>>(),
            ),
            clipped: false,
            krum_score: None,
        })
        .collect();

    // 1. The layout most inputs share (ties: the smaller layout text), so one
    //    odd input cannot choose the round's shape.
    let mut layouts: BTreeMap<String, usize> = BTreeMap::new();
    let lay: Vec<String> = inputs
        .iter()
        .map(|c| format!("{:?}", shapes(&c.deltas)))
        .collect();
    for l in &lay {
        *layouts.entry(l.clone()).or_insert(0) += 1;
    }
    let chosen = layouts
        .iter()
        .max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0)))
        .map(|(k, _)| k.clone())
        .unwrap_or_default();
    for (i, l) in lay.iter().enumerate() {
        if *l != chosen {
            contribs[i].counted = false;
            contribs[i].reason = Some("layout_differs");
        }
    }

    // 2. SECURITY: one update per signing key per round (Sybil dampening);
    //    newest wins, ties broken by the smaller update id.
    let mut best: BTreeMap<&str, usize> = BTreeMap::new();
    for (i, c) in inputs.iter().enumerate() {
        if !contribs[i].counted {
            continue;
        }
        match best.get(c.peer.as_str()) {
            Some(&j) => {
                let o = &inputs[j];
                let newer = (c.issued_at, std::cmp::Reverse(&c.update_id))
                    > (o.issued_at, std::cmp::Reverse(&o.update_id));
                let loser = if newer { j } else { i };
                if newer {
                    best.insert(c.peer.as_str(), i);
                }
                contribs[loser].counted = false;
                contribs[loser].reason = Some("same_peer_newer_update");
            }
            None => {
                best.insert(c.peer.as_str(), i);
            }
        }
    }
    // Same update twice (same id) from different keys cannot happen: the id
    // is the file hash and the file holds the signer key.

    let mut live: Vec<usize> = (0..inputs.len()).filter(|i| contribs[*i].counted).collect();
    if live.len() < p.min_updates {
        return Err(format!(
            "not enough updates to aggregate: {} counted, {} needed",
            live.len(),
            p.min_updates
        ));
    }
    let layout = shapes(&inputs[live[0]].deltas);
    let per_update: u64 = layout
        .iter()
        .map(|(_, o, i)| (*o as u64) * (*i as u64))
        .sum();
    // SECURITY: checked before copying anything (CWE-400 / CWE-770).
    if per_update.saturating_mul(live.len() as u64) > p.max_total_elements {
        return Err("the round is larger than the element cap".into());
    }
    if let Some(r) = &p.reference {
        if shapes(r) != layout {
            return Err("the reference delta does not match the round's layout".into());
        }
    }

    // 3. Clip each target to the median norm of that target over the round.
    let mut work: Vec<BTreeMap<String, Vec<f32>>> = live
        .iter()
        .map(|&i| {
            inputs[i]
                .deltas
                .iter()
                .map(|(k, d)| (k.clone(), d.data.clone()))
                .collect()
        })
        .collect();
    for (t, _, _) in &layout {
        let mut norms: Vec<f64> = work.iter().map(|w| frob(&w[t])).collect();
        norms.sort_by(|a, b| a.total_cmp(b));
        let med = norms[norms.len() / 2];
        for (j, w) in work.iter_mut().enumerate() {
            let n = frob(&w[t]);
            if n > med && n > 0.0 {
                let s = (med / n) as f32;
                for x in w.get_mut(t).unwrap().iter_mut() {
                    *x *= s;
                }
                contribs[live[j]].clipped = true;
            }
        }
    }

    // 4. Trust weights: cosine to the node's own direction, clipped at 0.
    let mut weights = vec![1.0f64; live.len()];
    if let Some(r) = &p.reference {
        let rv: Vec<f32> = r.values().flat_map(|d| d.data.iter().copied()).collect();
        let rn = frob(&rv);
        if rn == 0.0 {
            return Err("the reference delta is zero".into());
        }
        for (j, w) in work.iter().enumerate() {
            let (mut dot, mut nn) = (0f64, 0f64);
            for ((_, v), (_, rd)) in w.iter().zip(r.iter()) {
                for (x, y) in v.iter().zip(&rd.data) {
                    dot += *x as f64 * *y as f64;
                    nn += *x as f64 * *x as f64;
                }
            }
            let cos = if nn > 0.0 {
                dot / (nn.sqrt() * rn)
            } else {
                0.0
            };
            weights[j] = if cos.is_finite() { cos.max(0.0) } else { 0.0 };
            contribs[live[j]].weight = weights[j];
            if weights[j] == 0.0 {
                contribs[live[j]].counted = false;
                contribs[live[j]].reason = Some("against_trusted_direction");
            }
        }
        let keep: Vec<usize> = (0..live.len()).filter(|j| weights[*j] > 0.0).collect();
        work = keep.iter().map(|j| std::mem::take(&mut work[*j])).collect();
        weights = keep.iter().map(|j| weights[*j]).collect();
        live = keep.iter().map(|j| live[*j]).collect();
        if live.len() < p.min_updates {
            return Err(format!(
                "not enough updates agree with the trusted direction: {} counted, {} needed",
                live.len(),
                p.min_updates
            ));
        }
    }

    // 5. Combine.
    let combined: BTreeMap<String, Vec<f32>> = match p.method {
        Method::TrimmedMean { trim_milli } => {
            let k = live.len() * trim_milli as usize / 1000;
            coordinatewise(&work, &weights, &layout, |vals| trimmed(vals, k))
        }
        Method::Median => coordinatewise(&work, &weights, &layout, wmedian),
        Method::MultiKrum { f } => {
            let n = live.len();
            if n < 2 * f + 3 {
                return Err(format!(
                    "Multi-Krum with f = {f} needs at least {} updates",
                    2 * f + 3
                ));
            }
            let flat: Vec<Vec<f32>> = work
                .iter()
                .map(|w| w.values().flat_map(|v| v.iter().copied()).collect())
                .collect();
            let mut scores = vec![0f64; n];
            for i in 0..n {
                let mut d: Vec<f64> = (0..n)
                    .filter(|j| *j != i)
                    .map(|j| {
                        flat[i]
                            .iter()
                            .zip(&flat[j])
                            .map(|(a, b)| ((*a - *b) as f64).powi(2))
                            .sum()
                    })
                    .collect();
                d.sort_by(|a, b| a.total_cmp(b));
                scores[i] = d.iter().take(n - f - 2).sum();
                contribs[live[i]].krum_score = Some(scores[i]);
            }
            let mut order: Vec<usize> = (0..n).collect();
            order.sort_by(|a, b| scores[*a].total_cmp(&scores[*b]).then(a.cmp(b)));
            let chosen: Vec<usize> = order[..n - f].to_vec();
            for j in &order[n - f..] {
                contribs[live[*j]].counted = false;
                contribs[live[*j]].reason = Some("krum_outlier");
            }
            let sel: Vec<BTreeMap<String, Vec<f32>>> =
                chosen.iter().map(|j| work[*j].clone()).collect();
            let sw: Vec<f64> = chosen.iter().map(|j| weights[*j]).collect();
            coordinatewise(&sel, &sw, &layout, |vals| trimmed(vals, 0))
        }
    };

    // 6. Re-factor to rank r (same rank for every target, as `.nxu` requires).
    let rank = layout
        .iter()
        .map(|(_, o, i)| (*o).min(*i))
        .min()
        .unwrap_or(1)
        .min(p.out_rank)
        .max(1);
    let mut factors = BTreeMap::new();
    let mut errs = BTreeMap::new();
    let mut dense = BTreeMap::new();
    for (t, o, i) in &layout {
        let m = &combined[t];
        let (a, b) = refactor(m, *o, *i, rank);
        let mut diff = 0f64;
        for row in 0..*o {
            for col in 0..*i {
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
        dense.insert(
            t.clone(),
            DenseDelta {
                out: *o,
                inp: *i,
                data: m.clone(),
            },
        );
    }
    Ok(Aggregate {
        method: p.method.name(),
        rank,
        combined: dense,
        factors,
        refactor_rel_error: errs,
        contributions: contribs,
    })
}

/// Applies `f` to the (value, weight) pairs of every coordinate.
fn coordinatewise(
    work: &[BTreeMap<String, Vec<f32>>],
    weights: &[f64],
    layout: &[(String, usize, usize)],
    f: impl Fn(&mut [(f32, f64)]) -> f32,
) -> BTreeMap<String, Vec<f32>> {
    let mut out = BTreeMap::new();
    let mut buf: Vec<(f32, f64)> = Vec::with_capacity(work.len());
    for (t, o, i) in layout {
        let mut v = vec![0f32; o * i];
        for (c, slot) in v.iter_mut().enumerate() {
            buf.clear();
            buf.extend(work.iter().zip(weights).map(|(w, wt)| (w[t][c], *wt)));
            *slot = f(&mut buf);
        }
        out.insert(t.clone(), v);
    }
    out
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
    fn one_update_per_peer_and_odd_layouts_do_not_count() {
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
        assert_eq!(a.contributions[11].reason, Some("layout_differs"));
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
