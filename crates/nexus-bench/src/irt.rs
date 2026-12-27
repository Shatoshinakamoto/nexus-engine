// =============================================================================
// File: crates/nexus-bench/src/irt.rs
// Purpose: NBS-14 (plan docs/roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md section 6.3 "Version 2"): a two-parameter
//          item response theory (2PL) fitter per capability axis over the network's item-level results, Quick-tier
//          item selection (about 100 informative items per benchmark instead of the whole set, after
//          tinyBenchmarks), estimation of a full-benchmark score from a Quick run, and the anchor mapping of the
//          ability `theta` to 0..1 with fixed anchor models.
//
//          P(model m answers item i) = sigmoid( alpha_i * (theta(m, axis) - beta_i) )
//
// Inputs / trust boundaries: verified result records only (`verify_result` passed: signature and shape checks), so
//          every item score is already range-checked; an IRT file or a selection file read back from disk is
//          UNTRUSTED and is shape- and range-checked by `IrtFile::check` / `Selection::check` before use.
// Outputs: an `nexus-bench-irt-v1` file (integers in millionths only, so it is canonical JSON and anyone can
//          recompute it bit for bit from the same records: the fitter is deterministic, no random numbers) and an
//          `nexus-bench-irt-selection-v1` file naming the chosen item positions, bound to a selection seed that the
//          Quick run's record carries in `config.seed`.
// Security controls:
//   - CWE-20 / CWE-400: bounded sizes (items per set, sets, models, iterations), every value range-checked; no
//     float ever reaches a signed record.
//   - CWE-369 / CWE-682: guarded divisions and clamped Newton steps, so hostile or degenerate data (all items
//     right, all wrong, one model) cannot produce NaN or infinite values; such cases stay finite through priors.
//   - CWE-345: a Quick estimate is only made for a record whose benchmark, data digest, item count and seed match
//     the selection (the seed binds the record to the exact item positions).
//   - NIST AU-10: `input_sha256` digests the response matrix the fit used, so a published fit can be audited.
// Dependencies: serde / serde_json (strict structs), sha2 + hex (digests), nexus-share (canonical JSON); no new crate.
// =============================================================================

//! Item response theory (2PL) per axis, Quick-tier item selection and anchor mapping (NBS-14).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::parts::{item_runs, JobScore};
use crate::profile::AXES;
use crate::record::VerifiedResult;
use crate::registry::{id_ok, Registry};

/// Format tag of a fitted IRT file.
pub const IRT_FORMAT: &str = "nexus-bench-irt-v1";
/// Format tag of a Quick-tier item selection.
pub const SELECTION_FORMAT: &str = "nexus-bench-irt-selection-v1";
/// Fitter name and version written into every fit (a new version may give different numbers).
pub const FITTER: &str = "nexus-bench-irt 1 (2PL, joint MAP, diagonal Newton)";
/// Most items one item set may have (CWE-400).
pub const MAX_ITEMS_PER_SET: usize = 20_000;
/// Most item sets one fit may use.
pub const MAX_SETS: usize = 500;
/// Most models one fit may use.
pub const MAX_MODELS: usize = 20_000;
/// Default number of Newton rounds.
pub const DEFAULT_ITERATIONS: u32 = 300;
/// Default number of models an item set needs before it is fitted.
pub const DEFAULT_MIN_MODELS: usize = 3;

// Priors (MAP keeps the joint fit identified and finite: an item every model solved does not run off to
// difficulty minus infinity). theta ~ N(0, 1), beta ~ N(0, 3^2), log(alpha) ~ N(0, 0.5^2).
const THETA_PRIOR_VAR: f64 = 1.0;
const BETA_PRIOR_VAR: f64 = 9.0;
const LOG_ALPHA_PRIOR_VAR: f64 = 0.25;
/// Largest Newton step for any parameter in one round (keeps early rounds stable).
const MAX_STEP: f64 = 1.0;
/// Parameter bounds (finite by construction; also the read-back range check).
const THETA_BOUND: f64 = 8.0;
const BETA_BOUND: f64 = 12.0;
const ALPHA_MIN: f64 = 0.05;
const ALPHA_MAX: f64 = 8.0;

/// The items one record ran: a benchmark pack (`data_sha256`), how many items, and the selection seed. Two records
/// with the same item set ran the same items in the same order (the adapters pick items deterministically from
/// these values), so their `item_scores_micro` line up position by position.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemSet {
    pub benchmark: String,
    pub data_sha256: String,
    pub n_items: u32,
    pub seed: u64,
}

impl ItemSet {
    fn check(&self) -> Result<(), String> {
        if !id_ok(&self.benchmark, 64)
            || self.data_sha256.len() != 64
            || !self.data_sha256.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
            || self.n_items == 0
            || self.n_items as usize > MAX_ITEMS_PER_SET
            // Seeds stay below 2^53 so every JSON reader keeps them exact.
            || self.seed >= 1 << 53
        {
            return Err("bad_item_set".into());
        }
        Ok(())
    }
}

/// Item-level responses grouped by item set: model key -> per-item score in 0..=1 (averaged over that model's
/// records of the same set).
pub type Responses = BTreeMap<ItemSet, BTreeMap<String, Vec<f64>>>;

/// Groups runs with per-item scores into item sets: results of whole item lists, and jobs put together from all
/// their shards. A set is known by its item count, so a shard given as a result of its own would be mixed up with
/// another shard of the same size: pass only results that are no shards (see [`crate::parts::Combined::members`]).
///
/// Runs without per-item scores, for benchmarks the registry does not know, or whose item list does not match
/// `n_items` are skipped (they still count for the version-1 scorer).
///
/// Security: inputs passed `verify_result`, so each item score is already a checked whole number in millionths;
/// it is clamped to 0..=1 here anyway (defence in depth, CWE-20).
pub fn responses(reg: &Registry, results: &[VerifiedResult], jobs: &[JobScore]) -> Responses {
    let mut sums: BTreeMap<ItemSet, BTreeMap<String, (Vec<f64>, u32)>> = BTreeMap::new();
    for r in item_runs(results, jobs) {
        if r.items.is_empty()
            || r.items.len() != r.n_items as usize
            || r.items.len() > MAX_ITEMS_PER_SET
            || reg.get(r.benchmark).is_none()
            || r.seed >= 1 << 53
        {
            continue;
        }
        let set = ItemSet {
            benchmark: r.benchmark.to_string(),
            data_sha256: r.data_sha256.to_string(),
            n_items: r.n_items,
            seed: r.seed,
        };
        let e = sums
            .entry(set)
            .or_default()
            .entry(r.model_cid.to_string())
            .or_insert_with(|| (vec![0.0; r.items.len()], 0));
        for (s, x) in e.0.iter_mut().zip(r.items) {
            *s += (*x as f64 / 1e6).clamp(0.0, 1.0);
        }
        e.1 += 1;
    }
    sums.into_iter()
        .map(|(set, ms)| {
            let ms = ms
                .into_iter()
                .map(|(m, (s, n))| (m, s.into_iter().map(|x| x / f64::from(n)).collect()))
                .collect();
            (set, ms)
        })
        .collect()
}

/// One model's ability on an axis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelAbility {
    pub model: String,
    /// Fitted ability theta, in millionths.
    pub theta_micro: i64,
    /// Ability mapped to 0..1 (anchors when given, else sigmoid(theta)), in millionths.
    pub anchored_micro: i64,
    /// Items of this axis the model answered.
    pub n_items: u32,
}

/// Fitted parameters of one item set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetFit {
    pub set: ItemSet,
    /// Models that ran this item set.
    pub models: u32,
    /// Discrimination alpha per item position, in millionths.
    pub alpha_micro: Vec<i64>,
    /// Difficulty beta per item position, in millionths.
    pub beta_micro: Vec<i64>,
}

/// Two anchor models of an axis: `low` maps to 0, `high` to 1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Anchors {
    pub low: String,
    pub high: String,
}

/// The fit of one axis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AxisFit {
    pub axis: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchors: Option<Anchors>,
    pub iterations: u32,
    pub converged: bool,
    pub models: Vec<ModelAbility>,
    pub item_sets: Vec<SetFit>,
}

/// A fitted IRT file (`nexus-bench-irt-v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IrtFile {
    pub format: String,
    pub fitter: String,
    /// SHA-256 of the canonical response matrix the fit used (audit: same records, same digest, same numbers).
    pub input_sha256: String,
    pub axes: Vec<AxisFit>,
}

/// Fit options.
#[derive(Debug, Clone)]
pub struct FitOptions {
    /// An item set is fitted only when at least this many models ran it.
    pub min_models: usize,
    pub iterations: u32,
    /// Anchor models per axis.
    pub anchors: BTreeMap<String, Anchors>,
}

impl Default for FitOptions {
    fn default() -> Self {
        FitOptions {
            min_models: DEFAULT_MIN_MODELS,
            iterations: DEFAULT_ITERATIONS,
            anchors: BTreeMap::new(),
        }
    }
}

fn sigmoid(z: f64) -> f64 {
    // Clamp the exponent so very large |z| cannot overflow (CWE-682).
    1.0 / (1.0 + (-z.clamp(-40.0, 40.0)).exp())
}

fn to_micro(x: f64) -> i64 {
    // Values are bounded by the parameter bounds above; a non-finite value (never expected) becomes 0.
    if x.is_finite() {
        (x * 1e6).round() as i64
    } else {
        0
    }
}

fn step(g: f64, h: f64) -> f64 {
    // Newton step -g/h with a negative-definite h (priors keep |h| > 0); clamped for stability.
    if h.abs() < 1e-12 {
        0.0
    } else {
        (-g / h).clamp(-MAX_STEP, MAX_STEP)
    }
}

/// Raw 2PL fit of one axis: observations `(model, item, y)`. Returns theta per model, alpha and beta per item,
/// rounds used and whether the largest step fell below 1e-6. Deterministic: fixed start values, fixed order.
pub fn fit_2pl(
    n_models: usize,
    n_items: usize,
    obs: &[(usize, usize, f64)],
    iterations: u32,
) -> (Vec<f64>, Vec<f64>, Vec<f64>, u32, bool) {
    let mut theta = vec![0.0f64; n_models];
    let mut log_a = vec![0.0f64; n_items];
    let mut beta = vec![0.0f64; n_items];
    // Start difficulties from the observed share of credit (logit of 1 - mean), a standard and stable start.
    let mut sum = vec![0.0f64; n_items];
    let mut cnt = vec![0.0f64; n_items];
    for &(_, i, y) in obs {
        sum[i] += y;
        cnt[i] += 1.0;
    }
    for i in 0..n_items {
        if cnt[i] > 0.0 {
            let p = ((sum[i] + 0.5) / (cnt[i] + 1.0)).clamp(0.01, 0.99);
            beta[i] = (-(p / (1.0 - p)).ln()).clamp(-BETA_BOUND, BETA_BOUND);
        }
    }
    let mut used = 0;
    let mut converged = false;
    for round in 0..iterations {
        used = round + 1;
        let mut biggest = 0.0f64;
        // Abilities given items.
        let mut g = vec![0.0f64; n_models];
        let mut h = vec![0.0f64; n_models];
        for &(m, i, y) in obs {
            let a = log_a[i].exp();
            let p = sigmoid(a * (theta[m] - beta[i]));
            g[m] += a * (y - p);
            h[m] -= a * a * p * (1.0 - p);
        }
        for m in 0..n_models {
            let s = step(
                g[m] - theta[m] / THETA_PRIOR_VAR,
                h[m] - 1.0 / THETA_PRIOR_VAR,
            );
            theta[m] = (theta[m] + s).clamp(-THETA_BOUND, THETA_BOUND);
            biggest = biggest.max(s.abs());
        }
        // Difficulties and discriminations given abilities.
        let mut gb = vec![0.0f64; n_items];
        let mut hb = vec![0.0f64; n_items];
        let mut ga = vec![0.0f64; n_items];
        let mut ha = vec![0.0f64; n_items];
        for &(m, i, y) in obs {
            let a = log_a[i].exp();
            let d = theta[m] - beta[i];
            let p = sigmoid(a * d);
            let w = p * (1.0 - p);
            gb[i] -= a * (y - p);
            hb[i] -= a * a * w;
            ga[i] += a * d * (y - p);
            ha[i] -= a * a * d * d * w;
        }
        for i in 0..n_items {
            let s = step(
                gb[i] - beta[i] / BETA_PRIOR_VAR,
                hb[i] - 1.0 / BETA_PRIOR_VAR,
            );
            beta[i] = (beta[i] + s).clamp(-BETA_BOUND, BETA_BOUND);
            let s2 = step(
                ga[i] - log_a[i] / LOG_ALPHA_PRIOR_VAR,
                ha[i] - 1.0 / LOG_ALPHA_PRIOR_VAR,
            );
            log_a[i] = (log_a[i] + s2).clamp(ALPHA_MIN.ln(), ALPHA_MAX.ln());
            biggest = biggest.max(s.abs()).max(s2.abs());
        }
        if biggest < 1e-6 {
            converged = true;
            break;
        }
    }
    let alpha = log_a.iter().map(|x| x.exp()).collect();
    (theta, alpha, beta, used, converged)
}

/// SHA-256 of the canonical response matrix (sets in order, models in order, scores in millionths).
fn input_digest(r: &Responses) -> String {
    let v: Vec<serde_json::Value> = r
        .iter()
        .map(|(set, ms)| {
            serde_json::json!({
                "set": set,
                "models": ms.iter().map(|(m, ys)| serde_json::json!({
                    "model": m,
                    "items": ys.iter().map(|y| to_micro(*y)).collect::<Vec<_>>(),
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    let bytes = nexus_share::canonical::canonical(&serde_json::Value::Array(v)).unwrap_or_default();
    hex::encode(Sha256::digest(bytes))
}

/// Fits every axis that has item sets run by at least `min_models` models.
///
/// # Errors
/// `too_many_sets`, `too_many_models`, `bad_anchors` (an anchor model is missing from the axis, or both anchors
/// have the same ability), `nothing_to_fit`.
pub fn fit(reg: &Registry, resp: &Responses, opt: &FitOptions) -> Result<IrtFile, String> {
    let usable: Vec<(&ItemSet, &BTreeMap<String, Vec<f64>>)> = resp
        .iter()
        .filter(|(_, ms)| ms.len() >= opt.min_models.max(1))
        .collect();
    if usable.len() > MAX_SETS {
        return Err("too_many_sets".into());
    }
    let mut axes = Vec::new();
    for axis in AXES {
        let sets: Vec<_> = usable
            .iter()
            .filter(|(s, _)| reg.get(&s.benchmark).is_some_and(|b| b.axis == *axis))
            .collect();
        if sets.is_empty() {
            continue;
        }
        let models: BTreeSet<&String> = sets.iter().flat_map(|(_, ms)| ms.keys()).collect();
        if models.len() > MAX_MODELS {
            return Err("too_many_models".into());
        }
        let model_ix: BTreeMap<&String, usize> =
            models.iter().enumerate().map(|(i, m)| (*m, i)).collect();
        let mut obs = Vec::new();
        let mut offsets = Vec::new();
        let mut per_model = vec![0u32; models.len()];
        let mut next = 0usize;
        for (set, ms) in &sets {
            offsets.push(next);
            for (m, ys) in *ms {
                let mi = model_ix[m];
                for (k, y) in ys.iter().enumerate() {
                    obs.push((mi, next + k, *y));
                }
                per_model[mi] += ys.len() as u32;
            }
            next += set.n_items as usize;
        }
        let (theta, alpha, beta, used, converged) =
            fit_2pl(models.len(), next, &obs, opt.iterations);
        // Anchor mapping (plan 6.3): two fixed models per scoring version; else sigmoid(theta).
        let anchors = opt.anchors.get(*axis).cloned();
        let map: Box<dyn Fn(f64) -> f64> = match &anchors {
            Some(a) => {
                let lo = models
                    .iter()
                    .position(|m| **m == a.low)
                    .ok_or("bad_anchors")?;
                let hi = models
                    .iter()
                    .position(|m| **m == a.high)
                    .ok_or("bad_anchors")?;
                let (tl, th) = (theta[lo], theta[hi]);
                if th - tl < 1e-6 {
                    return Err("bad_anchors".into());
                }
                Box::new(move |t: f64| ((t - tl) / (th - tl)).clamp(0.0, 1.0))
            }
            None => Box::new(sigmoid),
        };
        let abilities = models
            .iter()
            .enumerate()
            .map(|(i, m)| ModelAbility {
                model: (*m).clone(),
                theta_micro: to_micro(theta[i]),
                anchored_micro: to_micro(map(theta[i])),
                n_items: per_model[i],
            })
            .collect();
        let item_sets = sets
            .iter()
            .zip(&offsets)
            .map(|((set, ms), &o)| {
                let n = set.n_items as usize;
                SetFit {
                    set: (*set).clone(),
                    models: ms.len() as u32,
                    alpha_micro: alpha[o..o + n].iter().map(|x| to_micro(*x)).collect(),
                    beta_micro: beta[o..o + n].iter().map(|x| to_micro(*x)).collect(),
                }
            })
            .collect();
        axes.push(AxisFit {
            axis: (*axis).to_string(),
            anchors,
            iterations: used,
            converged,
            models: abilities,
            item_sets,
        });
    }
    if axes.is_empty() {
        return Err("nothing_to_fit".into());
    }
    Ok(IrtFile {
        format: IRT_FORMAT.into(),
        fitter: FITTER.into(),
        input_sha256: input_digest(resp),
        axes,
    })
}

fn bounded(v: &[i64], lo: f64, hi: f64) -> bool {
    v.iter().all(|x| {
        let f = *x as f64 / 1e6;
        f >= lo - 1e-6 && f <= hi + 1e-6
    })
}

impl IrtFile {
    /// Shape and range checks for a file read back from disk (UNTRUSTED, CWE-20 / CWE-400).
    ///
    /// # Errors
    /// `bad_irt` on any failed check.
    pub fn check(&self) -> Result<(), String> {
        let bad = || Err("bad_irt".to_string());
        if self.format != IRT_FORMAT
            || self.input_sha256.len() != 64
            || self.axes.len() > AXES.len()
        {
            return bad();
        }
        let mut sets = 0;
        for a in &self.axes {
            if !AXES.contains(&a.axis.as_str()) || a.models.len() > MAX_MODELS {
                return bad();
            }
            sets += a.item_sets.len();
            for m in &a.models {
                if m.model.is_empty()
                    || m.model.len() > 512
                    || !bounded(&[m.theta_micro], -THETA_BOUND, THETA_BOUND)
                    || !bounded(&[m.anchored_micro], 0.0, 1.0)
                {
                    return bad();
                }
            }
            for s in &a.item_sets {
                let n = s.set.n_items as usize;
                if s.set.check().is_err()
                    || s.alpha_micro.len() != n
                    || s.beta_micro.len() != n
                    || !bounded(&s.alpha_micro, ALPHA_MIN, ALPHA_MAX)
                    || !bounded(&s.beta_micro, -BETA_BOUND, BETA_BOUND)
                {
                    return bad();
                }
            }
        }
        if sets > MAX_SETS {
            return bad();
        }
        Ok(())
    }

    /// The fitted item set and its axis's model abilities.
    pub fn set(&self, set: &ItemSet) -> Option<(&AxisFit, &SetFit)> {
        self.axes
            .iter()
            .find_map(|a| a.item_sets.iter().find(|s| s.set == *set).map(|s| (a, s)))
    }
}

/// A Quick-tier item selection (`nexus-bench-irt-selection-v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub format: String,
    /// The fitted item set the positions refer to.
    pub base: ItemSet,
    /// Chosen positions in the base set, ascending, unique.
    pub indices: Vec<u32>,
    /// Seed a Quick run's record must carry in `config.seed` (derived from the fields above, so it names exactly
    /// this selection; below 2^53).
    pub seed: u64,
    /// The IRT fit the selection came from.
    pub irt_sha256: String,
}

fn selection_seed(base: &ItemSet, indices: &[u32], irt_sha256: &str) -> u64 {
    let v = serde_json::json!({"format": SELECTION_FORMAT, "base": base, "indices": indices, "irt_sha256": irt_sha256});
    let bytes = nexus_share::canonical::canonical(&v).unwrap_or_default();
    let d = Sha256::digest(bytes);
    let mut b = [0u8; 8];
    b[2..].copy_from_slice(&d[..6]);
    // 48 bits, never 0 (a plain run's default seed).
    u64::from_be_bytes(b).max(1)
}

impl Selection {
    /// Shape checks and the seed binding (UNTRUSTED file).
    ///
    /// # Errors
    /// `bad_selection`.
    pub fn check(&self) -> Result<(), String> {
        let ok = self.format == SELECTION_FORMAT
            && self.base.check().is_ok()
            && !self.indices.is_empty()
            && self.indices.len() <= self.base.n_items as usize
            && self.indices.windows(2).all(|w| w[0] < w[1])
            && self.indices.iter().all(|i| *i < self.base.n_items)
            && self.irt_sha256.len() == 64
            && self.seed == selection_seed(&self.base, &self.indices, &self.irt_sha256);
        if ok {
            Ok(())
        } else {
            Err("bad_selection".into())
        }
    }

    /// The item set a Quick run of this selection produces.
    pub fn quick_set(&self) -> ItemSet {
        ItemSet {
            benchmark: self.base.benchmark.clone(),
            data_sha256: self.base.data_sha256.clone(),
            n_items: self.indices.len() as u32,
            seed: self.seed,
        }
    }
}

fn info(alpha: f64, beta: f64, theta: f64) -> f64 {
    let p = sigmoid(alpha * (theta - beta));
    alpha * alpha * p * (1.0 - p)
}

/// Chooses `k` items of a fitted set that together carry the most information across the range of abilities seen
/// on the axis (greedy D-optimal over an ability grid: maximise the sum over grid points of ln(1 + information)).
/// Deterministic: ties go to the lower position.
///
/// # Errors
/// `unknown_item_set`, `bad_k` (0, or more than the set has).
pub fn select(
    irt: &IrtFile,
    irt_sha256: &str,
    set: &ItemSet,
    k: usize,
) -> Result<Selection, String> {
    let (axis, fit) = irt.set(set).ok_or("unknown_item_set")?;
    let n = fit.alpha_micro.len();
    if k == 0 || k > n {
        return Err("bad_k".into());
    }
    let alpha: Vec<f64> = fit.alpha_micro.iter().map(|x| *x as f64 / 1e6).collect();
    let beta: Vec<f64> = fit.beta_micro.iter().map(|x| *x as f64 / 1e6).collect();
    // Ability grid: 11 points from the 5th to the 95th percentile of fitted abilities (wider than +-0.5 always).
    let mut th: Vec<f64> = axis
        .models
        .iter()
        .map(|m| m.theta_micro as f64 / 1e6)
        .collect();
    th.sort_by(f64::total_cmp);
    let q = |p: f64| th[((th.len() - 1) as f64 * p).round() as usize];
    let (mut lo, mut hi) = if th.is_empty() {
        (-2.0, 2.0)
    } else {
        (q(0.05), q(0.95))
    };
    if hi - lo < 1.0 {
        let mid = (hi + lo) / 2.0;
        lo = mid - 0.5;
        hi = mid + 0.5;
    }
    let grid: Vec<f64> = (0..11)
        .map(|g| lo + (hi - lo) * f64::from(g) / 10.0)
        .collect();
    let mut total = vec![0.0f64; grid.len()];
    let mut chosen = vec![false; n];
    let mut picks = Vec::with_capacity(k);
    for _ in 0..k {
        let mut best = (f64::NEG_INFINITY, 0usize);
        for i in 0..n {
            if chosen[i] {
                continue;
            }
            let gain: f64 = grid
                .iter()
                .zip(&total)
                .map(|(t, tot)| (1.0 + tot + info(alpha[i], beta[i], *t)).ln() - (1.0 + tot).ln())
                .sum();
            if gain > best.0 {
                best = (gain, i);
            }
        }
        chosen[best.1] = true;
        picks.push(best.1 as u32);
        for (g, t) in grid.iter().enumerate() {
            total[g] += info(alpha[best.1], beta[best.1], *t);
        }
    }
    picks.sort_unstable();
    let seed = selection_seed(set, &picks, irt_sha256);
    Ok(Selection {
        format: SELECTION_FORMAT.into(),
        base: set.clone(),
        indices: picks,
        seed,
        irt_sha256: irt_sha256.to_string(),
    })
}

/// A full-set estimate from a Quick run.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Estimate {
    pub benchmark: String,
    /// Ability from the Quick items (MAP with the theta prior).
    pub theta: f64,
    /// Approximate standard error of theta.
    pub theta_se: f64,
    /// Estimated mean item score over the WHOLE base set (what a full run would give), 0..1.
    pub full_score: f64,
    /// Plain mean over the Quick items, for comparison.
    pub quick_mean: f64,
    /// Ability on the axis's anchored 0..1 scale (the axis's anchors, or sigmoid(theta)).
    pub anchored: f64,
    pub items: usize,
}

/// MAP ability from responses `ys` to items with `(alpha, beta)`.
pub fn theta_map(items: &[(f64, f64)], ys: &[f64]) -> (f64, f64) {
    let mut t = 0.0f64;
    let mut h = -1.0;
    for _ in 0..100 {
        let mut g = -t / THETA_PRIOR_VAR;
        h = -1.0 / THETA_PRIOR_VAR;
        for ((a, b), y) in items.iter().zip(ys) {
            let p = sigmoid(a * (t - b));
            g += a * (y - p);
            h -= a * a * p * (1.0 - p);
        }
        let s = step(g, h);
        t = (t + s).clamp(-THETA_BOUND, THETA_BOUND);
        if s.abs() < 1e-9 {
            break;
        }
    }
    (t, (-1.0 / h).sqrt())
}

/// Estimates the full-set score from a Quick run's item scores (in selection order).
///
/// # Errors
/// `unknown_item_set` (the selection's base set is not in this fit), `bad_items` (wrong count).
pub fn estimate(irt: &IrtFile, sel: &Selection, item_scores: &[f64]) -> Result<Estimate, String> {
    let (axis, fit) = irt.set(&sel.base).ok_or("unknown_item_set")?;
    if item_scores.len() != sel.indices.len() {
        return Err("bad_items".into());
    }
    let par = |i: usize| {
        (
            fit.alpha_micro[i] as f64 / 1e6,
            fit.beta_micro[i] as f64 / 1e6,
        )
    };
    let items: Vec<(f64, f64)> = sel.indices.iter().map(|i| par(*i as usize)).collect();
    let ys: Vec<f64> = item_scores.iter().map(|y| y.clamp(0.0, 1.0)).collect();
    let (theta, se) = theta_map(&items, &ys);
    let n = fit.alpha_micro.len();
    // tinyBenchmarks-style: the chosen items are known exactly; the rest are predicted from theta.
    let picked: BTreeSet<usize> = sel.indices.iter().map(|i| *i as usize).collect();
    let mut sum: f64 = ys.iter().sum();
    for i in 0..n {
        if !picked.contains(&i) {
            let (a, b) = par(i);
            sum += sigmoid(a * (theta - b));
        }
    }
    let anchored = match &axis.anchors {
        Some(an) => {
            let get = |k: &str| {
                axis.models
                    .iter()
                    .find(|m| m.model == k)
                    .map(|m| m.theta_micro as f64 / 1e6)
            };
            match (get(&an.low), get(&an.high)) {
                (Some(l), Some(h)) if h - l > 1e-6 => ((theta - l) / (h - l)).clamp(0.0, 1.0),
                _ => return Err("bad_anchors".into()),
            }
        }
        None => sigmoid(theta),
    };
    Ok(Estimate {
        benchmark: sel.base.benchmark.clone(),
        theta,
        theta_se: se,
        full_score: sum / n as f64,
        quick_mean: ys.iter().sum::<f64>() / ys.len() as f64,
        anchored,
        items: ys.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Small deterministic generator for synthetic data (tests only; never for secrets).
    struct XorShift(u64);
    impl XorShift {
        fn next(&mut self) -> f64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 11) as f64 / (1u64 << 53) as f64
        }
        fn normal(&mut self) -> f64 {
            let (u, v) = (self.next().max(1e-12), self.next());
            (-2.0 * u.ln()).sqrt() * (std::f64::consts::TAU * v).cos()
        }
    }

    fn corr(a: &[f64], b: &[f64]) -> f64 {
        let n = a.len() as f64;
        let (ma, mb) = (a.iter().sum::<f64>() / n, b.iter().sum::<f64>() / n);
        let cov: f64 = a.iter().zip(b).map(|(x, y)| (x - ma) * (y - mb)).sum();
        let va: f64 = a.iter().map(|x| (x - ma).powi(2)).sum();
        let vb: f64 = b.iter().map(|y| (y - mb).powi(2)).sum();
        cov / (va * vb).sqrt()
    }

    struct World {
        theta: Vec<f64>,
        alpha: Vec<f64>,
        beta: Vec<f64>,
        y: Vec<Vec<f64>>,
    }

    fn world(models: usize, items: usize, seed: u64) -> World {
        let mut r = XorShift(seed);
        let theta: Vec<f64> = (0..models).map(|_| r.normal()).collect();
        let alpha: Vec<f64> = (0..items)
            .map(|_| (0.4 * r.normal()).exp().clamp(0.3, 3.0))
            .collect();
        let beta: Vec<f64> = (0..items).map(|_| 1.2 * r.normal()).collect();
        let y = theta
            .iter()
            .map(|t| {
                (0..items)
                    .map(|i| f64::from(u8::from(r.next() < sigmoid(alpha[i] * (t - beta[i])))))
                    .collect()
            })
            .collect();
        World {
            theta,
            alpha,
            beta,
            y,
        }
    }

    fn set(n: u32) -> ItemSet {
        ItemSet {
            benchmark: "gsm8k".into(),
            data_sha256: "ab".repeat(32),
            n_items: n,
            seed: 1,
        }
    }

    fn fit_world(w: &World, train: std::ops::Range<usize>, items: usize) -> IrtFile {
        let mut resp = Responses::new();
        let ms = resp.entry(set(items as u32)).or_default();
        for m in train {
            ms.insert(format!("m{m:03}"), w.y[m].clone());
        }
        fit(&Registry::builtin(), &resp, &FitOptions::default()).unwrap()
    }

    #[test]
    fn recovers_abilities_and_difficulties() {
        let w = world(60, 200, 7);
        let f = fit_world(&w, 0..60, 200);
        f.check().unwrap();
        let ax = &f.axes[0];
        assert_eq!(ax.axis, Registry::builtin().get("gsm8k").unwrap().axis);
        let th: Vec<f64> = ax
            .models
            .iter()
            .map(|m| m.theta_micro as f64 / 1e6)
            .collect();
        let b: Vec<f64> = ax.item_sets[0]
            .beta_micro
            .iter()
            .map(|x| *x as f64 / 1e6)
            .collect();
        eprintln!(
            "recovery: theta r={:.3}, beta r={:.3}",
            corr(&th, &w.theta),
            corr(&b, &w.beta)
        );
        assert!(
            corr(&th, &w.theta) > 0.95,
            "theta corr {}",
            corr(&th, &w.theta)
        );
        assert!(corr(&b, &w.beta) > 0.9, "beta corr {}", corr(&b, &w.beta));
        let a: Vec<f64> = ax.item_sets[0]
            .alpha_micro
            .iter()
            .map(|x| *x as f64 / 1e6)
            .collect();
        assert!(
            corr(&a, &w.alpha) > 0.4,
            "alpha corr {}",
            corr(&a, &w.alpha)
        );
        // Deterministic: the same input gives the same file, digest included.
        assert_eq!(f, fit_world(&w, 0..60, 200));
    }

    #[test]
    fn quick_selection_estimates_full_score_better_than_random_items() {
        // 50 models fit the items; 20 unseen models run only 30 of 300 items.
        let w = world(70, 300, 11);
        let f = fit_world(&w, 0..50, 300);
        let digest = "cd".repeat(32);
        let sel = select(&f, &digest, &set(300), 30).unwrap();
        sel.check().unwrap();
        assert_eq!(sel.quick_set().n_items, 30);
        let (mut irt_err, mut plain_err) = (0.0, 0.0);
        let mut r = XorShift(99);
        for row in &w.y[50..70] {
            let truth = row.iter().sum::<f64>() / 300.0;
            let ys: Vec<f64> = sel.indices.iter().map(|i| row[*i as usize]).collect();
            let e = estimate(&f, &sel, &ys).unwrap();
            irt_err += (e.full_score - truth).abs();
            // Baseline: plain mean of 30 random items.
            let mut pick: Vec<usize> = (0..300).collect();
            for i in 0..30 {
                let j = i + (r.next() * (300 - i) as f64) as usize;
                pick.swap(i, j);
            }
            plain_err += (pick[..30].iter().map(|i| row[*i]).sum::<f64>() / 30.0 - truth).abs();
        }
        let (irt_err, plain_err) = (irt_err / 20.0, plain_err / 20.0);
        eprintln!("quick 30/300: IRT mean abs error {irt_err:.4}, 30 random items {plain_err:.4}");
        assert!(irt_err < 0.05, "IRT estimate error {irt_err}");
        assert!(
            irt_err < plain_err,
            "IRT {irt_err} not better than random items {plain_err}"
        );
    }

    #[test]
    fn degenerate_data_stays_finite_and_bounded() {
        // Everyone right on half the items, everyone wrong on the rest, one model only on some.
        let mut resp = Responses::new();
        let ms = resp.entry(set(10)).or_default();
        for m in 0..4 {
            ms.insert(
                format!("m{m}"),
                (0..10).map(|i| f64::from(u8::from(i < 5))).collect(),
            );
        }
        let f = fit(&Registry::builtin(), &resp, &FitOptions::default()).unwrap();
        f.check().unwrap();
        // Too few models: nothing to fit.
        let mut small = Responses::new();
        small
            .entry(set(10))
            .or_default()
            .insert("a".into(), vec![1.0; 10]);
        assert_eq!(
            fit(&Registry::builtin(), &small, &FitOptions::default()).unwrap_err(),
            "nothing_to_fit"
        );
    }

    #[test]
    fn anchors_map_low_to_zero_and_high_to_one() {
        let w = world(30, 80, 5);
        let mut resp = Responses::new();
        let ms = resp.entry(set(80)).or_default();
        for (m, row) in w.y.iter().enumerate().take(30) {
            ms.insert(format!("m{m:03}"), row.clone());
        }
        let reg = Registry::builtin();
        let axis = reg.get("gsm8k").unwrap().axis.clone();
        let (lo, hi) = (0..30).fold((0, 0), |(l, h), m| {
            (
                if w.theta[m] < w.theta[l] { m } else { l },
                if w.theta[m] > w.theta[h] { m } else { h },
            )
        });
        let mut opt = FitOptions::default();
        opt.anchors.insert(
            axis.clone(),
            Anchors {
                low: format!("m{lo:03}"),
                high: format!("m{hi:03}"),
            },
        );
        let f = fit(&reg, &resp, &opt).unwrap();
        let get = |k: String| {
            f.axes[0]
                .models
                .iter()
                .find(|m| m.model == k)
                .unwrap()
                .anchored_micro
        };
        assert_eq!(get(format!("m{lo:03}")), 0);
        assert_eq!(get(format!("m{hi:03}")), 1_000_000);
        opt.anchors.insert(
            axis,
            Anchors {
                low: "nope".into(),
                high: format!("m{hi:03}"),
            },
        );
        assert_eq!(fit(&reg, &resp, &opt).unwrap_err(), "bad_anchors");
    }

    #[test]
    fn hostile_files_are_refused() {
        let w = world(10, 20, 3);
        let f = fit_world(&w, 0..10, 20);
        let mut bad = f.clone();
        bad.axes[0].item_sets[0].alpha_micro.pop();
        assert!(bad.check().is_err());
        let mut bad = f.clone();
        bad.axes[0].item_sets[0].beta_micro[0] = i64::MAX;
        assert!(bad.check().is_err());
        let mut bad = f.clone();
        bad.axes[0].axis = "nope".into();
        assert!(bad.check().is_err());
        let sel = select(&f, &"ef".repeat(32), &set(20), 5).unwrap();
        let mut s2 = sel.clone();
        s2.indices[0] = s2.indices[1]; // not ascending/unique
        assert!(s2.check().is_err());
        let mut s3 = sel.clone();
        s3.indices[4] = 19 - u32::from(s3.indices[4] == 19); // seed no longer matches
        if s3.indices != sel.indices {
            assert!(s3.check().is_err());
        }
        assert_eq!(
            select(&f, &"ef".repeat(32), &set(20), 0).unwrap_err(),
            "bad_k"
        );
        assert_eq!(
            select(&f, &"ef".repeat(32), &set(21), 3).unwrap_err(),
            "unknown_item_set"
        );
        assert_eq!(estimate(&f, &sel, &[1.0]).unwrap_err(), "bad_items");
    }
}
