// =============================================================================
// File: crates/nexus-runtime/src/train_native.rs
// Purpose: The real small-model CPU training backend for production jobs
//          (CWE-20, CWE-345, CWE-400; NIST SI-10).
//          Two job kinds on one deterministic trainer:
//            * train      - fit a one-hidden-layer ReLU classifier (an MLP)
//                           from scratch on a numeric JSONL dataset;
//            * fine-tune  - train a LoRA adapter (rank r, PEFT key names) on
//                           fc1 and fc2 of a frozen base MLP, the same
//                           low-rank update the LoRA-merge backend folds back.
//          Scope, stated plainly: this is a small CPU trainer for classifier
//          heads and study-sized models (the W3 digits study class). It is not
//          an LLM fine-tuner; LLM-scale training stays with the reviewed
//          user-installed tools (TRL/PEFT/unsloth) on the production route.
//          Public references: PyTorch `nn.Linear`/ReLU/cross-entropy with SGD
//          momentum, and PEFT LoRA (`W + (alpha/r) B A`, A random, B zero).
// Inputs:  A dataset file (`.jsonl`, one `{"x":[f32...],"y":int}` per line),
//          bounded hyper-parameters, and for fine-tune a base `.safetensors`
//          with `fc1.weight`, `fc1.bias`, `fc2.weight`, `fc2.bias` (F32).
// Outputs: A `.safetensors` (model or adapter) and a `TrainReport` holding
//          MEASURED held-out loss and accuracy before and after training and
//          the majority-class baseline.
// Trust boundary: dataset and base file are untrusted. Row count, feature
//          count, class count, value range and file size are bounded; labels
//          are range-checked against the class count.
// Security controls:
//   - CWE-20 / CWE-400: every dimension and hyper-parameter is bounded; the
//     total multiply-add budget is capped before the first step; a stop
//     callback is polled every few batches (cancel, wall-time cap).
//   - CWE-345 / UNX-QA-10: the gate compares held-out numbers measured on a
//     deterministic split; a model that does not beat the baseline fails.
//   - UNX-QA-11: single-threaded f32 arithmetic with a seeded SplitMix64
//     stream: the same inputs give the same bytes on the same build.
//   - CWE-502 / UNX-D18: only `.safetensors` is read or written.
//   - CWE-338 note: the PRNG is a seeded simulation stream, not a secret.
// Dependencies: `serde_json` (dataset lines), `native_io`.
// =============================================================================

use std::io::{BufRead, BufReader};
use std::path::Path;

use crate::native_io::{decode, encode, write_streaming, Dt, NResult, PlannedTensor, StSource};

pub const MAX_ROWS: usize = 200_000;
pub const MAX_FEATURES: usize = 4096;
pub const MAX_CLASSES: usize = 256;
pub const MAX_DATASET_BYTES: u64 = 64 * 1024 * 1024;
/// Hard budget of multiply-adds for one job (about a minute on a laptop core).
pub const MAX_MULTIPLY_ADDS: f64 = 3.0e10;

/// A parsed dataset.
pub struct Dataset {
    pub dim: usize,
    pub classes: usize,
    pub x: Vec<f32>,
    pub y: Vec<u32>,
}

impl Dataset {
    pub fn rows(&self) -> usize {
        self.y.len()
    }
    fn row(&self, i: usize) -> &[f32] {
        &self.x[i * self.dim..(i + 1) * self.dim]
    }
}

/// Reads and validates a JSONL dataset (`CWE-20`, `CWE-400`). Class count is
/// `max label + 1`; features must have one fixed length.
pub fn load_dataset(path: &Path) -> NResult<Dataset> {
    let f = std::fs::File::open(path).map_err(|_| "dataset could not be read".to_string())?;
    let mut x = Vec::new();
    let mut y: Vec<u32> = Vec::new();
    let mut dim = 0usize;
    for line in BufReader::new(f).lines() {
        let line = line.map_err(|_| "dataset is not valid UTF-8 text".to_string())?;
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if y.len() >= MAX_ROWS {
            return Err("dataset has too many rows".into());
        }
        let v: serde_json::Value =
            serde_json::from_str(t).map_err(|_| "dataset line is not valid JSON".to_string())?;
        let xs = v
            .get("x")
            .and_then(|a| a.as_array())
            .ok_or("dataset row needs an x array")?;
        let label = v
            .get("y")
            .and_then(|n| n.as_u64())
            .ok_or("dataset row needs an integer y")?;
        if xs.is_empty() || xs.len() > MAX_FEATURES {
            return Err("dataset feature count is out of range".into());
        }
        if dim == 0 {
            dim = xs.len();
        } else if xs.len() != dim {
            return Err("dataset rows have different feature counts".into());
        }
        if label as usize >= MAX_CLASSES {
            return Err("dataset label is out of range".into());
        }
        for n in xs {
            let f = n.as_f64().ok_or("dataset feature is not a number")?;
            if !f.is_finite() || f.abs() > 1.0e6 {
                return Err("dataset feature is out of range".into());
            }
            x.push(f as f32);
        }
        y.push(label as u32);
    }
    if y.len() < 10 {
        return Err("dataset needs at least 10 rows".into());
    }
    let classes = *y.iter().max().unwrap_or(&0) as usize + 1;
    if classes < 2 {
        return Err("dataset needs at least two classes".into());
    }
    Ok(Dataset { dim, classes, x, y })
}

/// Seeded SplitMix64.
pub(crate) struct Rng(pub(crate) u64);
impl Rng {
    pub(crate) fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    /// Uniform in `[-1, 1)`.
    pub(crate) fn unit(&mut self) -> f32 {
        ((self.next() >> 40) as f32) / 8_388_608.0 - 1.0
    }
    pub(crate) fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// Hyper-parameters (bounded).
#[derive(Debug, Clone, Copy)]
pub struct TrainParams {
    pub hidden: usize,
    pub rank: usize,
    pub alpha: f32,
    pub epochs: usize,
    pub lr: f32,
    pub batch: usize,
    pub seed: u64,
    /// Differentially private training (DP-SGD, roadmap NT-06): per-example
    /// clipping, Poisson sampling and Gaussian noise from the OS CSPRNG.
    /// `None` = ordinary training.
    pub dp: Option<crate::dp::DpParams>,
    /// Most optimiser steps in this run (`None` = every step of `epochs`). Short local runs between network rounds
    /// kept most of the quality at a fraction of the uploads in the NT-12 DiLoCo study
    /// (`docs/research/nt12-diloco.md`). The DP accountant counts the steps actually taken.
    pub max_steps: Option<usize>,
}

impl TrainParams {
    /// Range checks (`NaN` fails).
    pub fn validate(&self) -> Result<(), &'static str> {
        if !(1..=1024).contains(&self.hidden) {
            return Err("hidden size must be within 1..=1024");
        }
        if !(1..=256).contains(&self.rank) {
            return Err("rank must be within 1..=256");
        }
        if !(self.alpha > 0.0 && self.alpha <= 1.0e4) {
            return Err("alpha must be within (0, 10000]");
        }
        if !(1..=2000).contains(&self.epochs) {
            return Err("epochs must be within 1..=2000");
        }
        if !(self.lr > 0.0 && self.lr <= 10.0) {
            return Err("learning rate must be within (0, 10]");
        }
        if !(1..=4096).contains(&self.batch) {
            return Err("batch size must be within 1..=4096");
        }
        if let Some(dp) = &self.dp {
            dp.validate()?;
        }
        // SECURITY: bounded like every other count (CWE-20, CWE-400).
        if self
            .max_steps
            .is_some_and(|n| !(1..=1_000_000).contains(&n))
        {
            return Err("max_steps must be within 1..=1000000");
        }
        Ok(())
    }
}

/// What the training measured.
#[derive(Debug, Clone)]
pub struct TrainReport {
    pub kind: &'static str,
    pub rows_train: usize,
    pub rows_val: usize,
    pub parameters_trained: usize,
    pub epochs: usize,
    pub val_loss_before: f64,
    pub val_loss_after: f64,
    pub val_acc_before: f64,
    pub val_acc_after: f64,
    /// Accuracy of always predicting the most common training label.
    pub baseline_acc: f64,
    pub output_sha256: String,
    /// With DP-SGD: `(epsilon, delta, optimiser steps)` from the RDP accountant.
    pub dp: Option<(f64, f64, u64)>,
    /// Optimiser steps actually taken (fewer than `epochs` x batches when `max_steps` capped the run).
    pub steps: u64,
}

// Parameter groups: 0 w1[h*d] 1 b1[h] 2 w2[c*h] 3 b2[c] 4 a1[r*d] 5 bl1[h*r] 6 a2[r*h] 7 bl2[c*r]
struct Net {
    d: usize,
    h: usize,
    c: usize,
    r: usize,
    scale: f32,
    p: [Vec<f32>; 8],
}

impl Net {
    fn lora(&self) -> bool {
        self.r > 0
    }

    #[allow(clippy::needless_range_loop)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    /// Forward pass; returns logits in `z2` and keeps activations for backprop.
    fn forward(&self, x: &[f32], s: &mut Scratch) {
        let (d, h, c, r) = (self.d, self.h, self.c, self.r);
        for i in 0..h {
            let mut z = self.p[1][i];
            let row = &self.p[0][i * d..(i + 1) * d];
            for k in 0..d {
                z += row[k] * x[k];
            }
            s.z1[i] = z;
        }
        if self.lora() {
            for k in 0..r {
                let row = &self.p[4][k * d..(k + 1) * d];
                let mut a = 0f32;
                for j in 0..d {
                    a += row[j] * x[j];
                }
                s.ax[k] = a;
            }
            for i in 0..h {
                let mut u = 0f32;
                for k in 0..r {
                    u += self.p[5][i * r + k] * s.ax[k];
                }
                s.z1[i] += self.scale * u;
            }
        }
        for i in 0..h {
            s.h[i] = s.z1[i].max(0.0);
        }
        for j in 0..c {
            let mut z = self.p[3][j];
            let row = &self.p[2][j * h..(j + 1) * h];
            for i in 0..h {
                z += row[i] * s.h[i];
            }
            s.z2[j] = z;
        }
        if self.lora() {
            for k in 0..r {
                let row = &self.p[6][k * h..(k + 1) * h];
                let mut a = 0f32;
                for i in 0..h {
                    a += row[i] * s.h[i];
                }
                s.ah[k] = a;
            }
            for j in 0..c {
                let mut u = 0f32;
                for k in 0..r {
                    u += self.p[7][j * r + k] * s.ah[k];
                }
                s.z2[j] += self.scale * u;
            }
        }
    }

    #[allow(clippy::needless_range_loop)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    /// Backward pass for one sample; accumulates into `g` for the groups in
    /// `mask`. Returns the sample loss and whether the argmax was correct.
    fn backward(
        &self,
        x: &[f32],
        y: usize,
        s: &mut Scratch,
        g: &mut [Vec<f32>; 8],
        mask: &[bool; 8],
    ) -> (f64, bool) {
        let (d, h, c, r) = (self.d, self.h, self.c, self.r);
        self.forward(x, s);
        let m = s.z2.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
        let mut sum = 0f32;
        for j in 0..c {
            s.dz2[j] = (s.z2[j] - m).exp();
            sum += s.dz2[j];
        }
        let loss = -((s.z2[y] - m) as f64 - (sum as f64).ln());
        let correct = argmax(&s.z2[..c]) == y;
        for j in 0..c {
            s.dz2[j] = s.dz2[j] / sum - if j == y { 1.0 } else { 0.0 };
        }
        // dh = W2'^T dz2
        for i in 0..h {
            let mut a = 0f32;
            for j in 0..c {
                a += self.p[2][j * h + i] * s.dz2[j];
            }
            s.dh[i] = a;
        }
        if self.lora() {
            for k in 0..r {
                let mut t = 0f32;
                for j in 0..c {
                    t += self.p[7][j * r + k] * s.dz2[j];
                }
                s.tb[k] = t;
            }
            for i in 0..h {
                let mut a = 0f32;
                for k in 0..r {
                    a += self.p[6][k * h + i] * s.tb[k];
                }
                s.dh[i] += self.scale * a;
            }
        }
        if mask[2] {
            for j in 0..c {
                for i in 0..h {
                    g[2][j * h + i] += s.dz2[j] * s.h[i];
                }
            }
        }
        if mask[3] {
            for j in 0..c {
                g[3][j] += s.dz2[j];
            }
        }
        if mask[6] {
            for k in 0..r {
                for i in 0..h {
                    g[6][k * h + i] += self.scale * s.tb[k] * s.h[i];
                }
            }
        }
        if mask[7] {
            for j in 0..c {
                for k in 0..r {
                    g[7][j * r + k] += self.scale * s.dz2[j] * s.ah[k];
                }
            }
        }
        for i in 0..h {
            s.dz1[i] = if s.z1[i] > 0.0 { s.dh[i] } else { 0.0 };
        }
        if mask[0] {
            for i in 0..h {
                for k in 0..d {
                    g[0][i * d + k] += s.dz1[i] * x[k];
                }
            }
        }
        if mask[1] {
            for i in 0..h {
                g[1][i] += s.dz1[i];
            }
        }
        if self.lora() && (mask[4] || mask[5]) {
            for k in 0..r {
                let mut t = 0f32;
                for i in 0..h {
                    t += self.p[5][i * r + k] * s.dz1[i];
                }
                s.tb1[k] = t;
            }
            if mask[4] {
                for k in 0..r {
                    for j in 0..d {
                        g[4][k * d + j] += self.scale * s.tb1[k] * x[j];
                    }
                }
            }
            if mask[5] {
                for i in 0..h {
                    for k in 0..r {
                        g[5][i * r + k] += self.scale * s.dz1[i] * s.ax[k];
                    }
                }
            }
        }
        (loss, correct)
    }
}

struct Scratch {
    z1: Vec<f32>,
    h: Vec<f32>,
    z2: Vec<f32>,
    ax: Vec<f32>,
    ah: Vec<f32>,
    dz2: Vec<f32>,
    dh: Vec<f32>,
    dz1: Vec<f32>,
    tb: Vec<f32>,
    tb1: Vec<f32>,
}

impl Scratch {
    fn new(net: &Net) -> Self {
        Scratch {
            z1: vec![0.0; net.h],
            h: vec![0.0; net.h],
            z2: vec![0.0; net.c],
            ax: vec![0.0; net.r.max(1)],
            ah: vec![0.0; net.r.max(1)],
            dz2: vec![0.0; net.c],
            dh: vec![0.0; net.h],
            dz1: vec![0.0; net.h],
            tb: vec![0.0; net.r.max(1)],
            tb1: vec![0.0; net.r.max(1)],
        }
    }
}

fn argmax(v: &[f32]) -> usize {
    let mut best = 0;
    for (i, x) in v.iter().enumerate() {
        if *x > v[best] {
            best = i;
        }
    }
    best
}

/// Deterministic split: every fifth row is held out for validation.
fn split(rows: usize) -> (Vec<usize>, Vec<usize>) {
    let (mut tr, mut va) = (Vec::new(), Vec::new());
    for i in 0..rows {
        if i % 5 == 4 {
            va.push(i);
        } else {
            tr.push(i);
        }
    }
    (tr, va)
}

fn evaluate(net: &Net, ds: &Dataset, idx: &[usize]) -> (f64, f64) {
    let mut s = Scratch::new(net);
    let (mut loss, mut ok) = (0f64, 0usize);
    for &i in idx {
        net.forward(ds.row(i), &mut s);
        let z = &s.z2[..net.c];
        let m = z.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
        let sum: f64 = z.iter().map(|v| ((*v - m) as f64).exp()).sum();
        loss -= (z[ds.y[i] as usize] - m) as f64 - sum.ln();
        if argmax(z) == ds.y[i] as usize {
            ok += 1;
        }
    }
    let n = idx.len().max(1) as f64;
    (loss / n, ok as f64 / n)
}

fn baseline_accuracy(ds: &Dataset, train: &[usize], val: &[usize]) -> f64 {
    let mut counts = vec![0usize; ds.classes];
    for &i in train {
        counts[ds.y[i] as usize] += 1;
    }
    let maj = counts
        .iter()
        .enumerate()
        .max_by_key(|(_, c)| **c)
        .map(|(k, _)| k)
        .unwrap_or(0);
    let hits = val.iter().filter(|&&i| ds.y[i] as usize == maj).count();
    hits as f64 / val.len().max(1) as f64
}

/// Runs the SGD loop over the groups in `mask`.
fn fit(
    net: &mut Net,
    ds: &Dataset,
    train: &[usize],
    params: &TrainParams,
    mask: &[bool; 8],
    stop: &dyn Fn() -> Option<&'static str>,
) -> NResult<u64> {
    if let Some(dp) = params.dp {
        return fit_dp(net, ds, train, params, &dp, mask, stop);
    }
    let mut rng = Rng(params.seed ^ 0xD1B5_4A32_D192_ED03);
    let mut vel: [Vec<f32>; 8] = std::array::from_fn(|k| vec![0.0; net.p[k].len()]);
    let mut g: [Vec<f32>; 8] = std::array::from_fn(|k| vec![0.0; net.p[k].len()]);
    let mut s = Scratch::new(net);
    let mut order: Vec<usize> = train.to_vec();
    let mut batches = 0usize;
    let cap = params.max_steps.unwrap_or(usize::MAX);
    'epochs: for _ in 0..params.epochs {
        // Fisher-Yates with the seeded stream.
        for i in (1..order.len()).rev() {
            order.swap(i, rng.below(i + 1));
        }
        for chunk in order.chunks(params.batch) {
            if batches >= cap {
                break 'epochs;
            }
            batches += 1;
            if batches.is_multiple_of(16) {
                if let Some(cause) = stop() {
                    return Err(cause.to_string());
                }
            }
            for k in 0..8 {
                if mask[k] {
                    g[k].iter_mut().for_each(|v| *v = 0.0);
                }
            }
            for &i in chunk {
                net.backward(ds.row(i), ds.y[i] as usize, &mut s, &mut g, mask);
            }
            // Global gradient-norm clipping (max 5.0, as torch `clip_grad_norm_`):
            // keeps a confidently wrong base from blowing the step up.
            let mut inv = 1.0 / chunk.len() as f32;
            let mut sq = 0f64;
            for k in 0..8 {
                if mask[k] {
                    sq += g[k]
                        .iter()
                        .map(|v| (*v as f64 * inv as f64).powi(2))
                        .sum::<f64>();
                }
            }
            let norm = sq.sqrt();
            if norm > 5.0 {
                inv *= (5.0 / norm) as f32;
            }
            for k in 0..8 {
                if !mask[k] {
                    continue;
                }
                for j in 0..net.p[k].len() {
                    vel[k][j] = 0.9 * vel[k][j] + g[k][j] * inv;
                    net.p[k][j] -= params.lr * vel[k][j];
                }
            }
        }
    }
    Ok(batches as u64)
}

/// DP-SGD (Abadi et al. 2016) over the groups in `mask`: each step samples
/// every training row independently with probability `q = batch / rows`
/// (Poisson sampling, which the accountant assumes), clips each example's
/// gradient to `clip_norm`, sums, adds N(0, (sigma x clip)^2) to every
/// trained coordinate and divides by the expected batch size. Returns the
/// number of steps taken, for the accountant.
///
/// Security: sampling and noise come from the OS CSPRNG (`dp::DpRng`), so an
/// observer cannot reproduce and subtract the noise; the per-example clip
/// bounds any one row's influence (the sensitivity the guarantee needs).
fn fit_dp(
    net: &mut Net,
    ds: &Dataset,
    train: &[usize],
    params: &TrainParams,
    dp: &crate::dp::DpParams,
    mask: &[bool; 8],
    stop: &dyn Fn() -> Option<&'static str>,
) -> NResult<u64> {
    let rng = crate::dp::DpRng::default();
    let n = train.len().max(1);
    let q = (params.batch as f64 / n as f64).min(1.0);
    let expected = (q * n as f64).max(1.0);
    let steps_per_epoch = n.div_ceil(params.batch).max(1);
    let mut vel: [Vec<f32>; 8] = std::array::from_fn(|k| vec![0.0; net.p[k].len()]);
    let mut g: [Vec<f64>; 8] = std::array::from_fn(|k| vec![0.0; net.p[k].len()]);
    let mut pe: [Vec<f32>; 8] = std::array::from_fn(|k| vec![0.0; net.p[k].len()]);
    let mut noise: Vec<f64> = Vec::new();
    let mut s = Scratch::new(net);
    let mut steps = 0u64;
    let cap = params.max_steps.map_or(u64::MAX, |n| n as u64);
    'epochs: for _ in 0..params.epochs {
        for _ in 0..steps_per_epoch {
            if steps >= cap {
                break 'epochs;
            }
            steps += 1;
            if steps.is_multiple_of(16) {
                if let Some(cause) = stop() {
                    return Err(cause.to_string());
                }
            }
            for k in 0..8 {
                if mask[k] {
                    g[k].iter_mut().for_each(|v| *v = 0.0);
                }
            }
            for &i in train {
                if !rng.bernoulli(q)? {
                    continue;
                }
                for k in 0..8 {
                    if mask[k] {
                        pe[k].iter_mut().for_each(|v| *v = 0.0);
                    }
                }
                net.backward(ds.row(i), ds.y[i] as usize, &mut s, &mut pe, mask);
                let mut sq = 0f64;
                for k in 0..8 {
                    if mask[k] {
                        sq += pe[k].iter().map(|v| (*v as f64).powi(2)).sum::<f64>();
                    }
                }
                // SECURITY: per-example clip bounds one row's influence (DP sensitivity).
                let f = crate::dp::clip_factor(sq.sqrt(), dp.clip_norm);
                for k in 0..8 {
                    if mask[k] {
                        for (a, b) in g[k].iter_mut().zip(&pe[k]) {
                            *a += *b as f64 * f;
                        }
                    }
                }
            }
            for k in 0..8 {
                if !mask[k] {
                    continue;
                }
                noise.resize(g[k].len(), 0.0);
                // SECURITY: Gaussian noise scaled to the clip norm, from the OS CSPRNG.
                rng.gaussian(&mut noise, dp.noise_multiplier * dp.clip_norm)?;
                for j in 0..net.p[k].len() {
                    let gj = ((g[k][j] + noise[j]) / expected) as f32;
                    vel[k][j] = 0.9 * vel[k][j] + gj;
                    net.p[k][j] -= params.lr * vel[k][j];
                }
            }
        }
    }
    Ok(steps)
}

fn budget(rows: usize, d: usize, h: usize, c: usize, r: usize, epochs: usize) -> f64 {
    // forward + backward is about three passes over the layer matrices.
    let per = (d * h + h * c) as f64 * 3.0 + (r * (d + h) + r * (h + c)) as f64 * 3.0;
    per * rows as f64 * epochs as f64
}

fn finite_all(net: &Net) -> bool {
    net.p.iter().all(|g| g.iter().all(|v| v.is_finite()))
}

/// Trains a classifier from scratch and writes it as `.safetensors`.
pub fn run_train(
    dataset: &Path,
    params: &TrainParams,
    out: &Path,
    max_bytes: u64,
    stop: &dyn Fn() -> Option<&'static str>,
) -> NResult<TrainReport> {
    params.validate().map_err(|e| e.to_string())?;
    let ds = load_dataset(dataset)?;
    let (tr, va) = split(ds.rows());
    if budget(
        tr.len(),
        ds.dim,
        params.hidden,
        ds.classes,
        0,
        params.epochs,
    ) > MAX_MULTIPLY_ADDS
    {
        return Err("the training budget exceeds the compute cap".into());
    }
    let (d, h, c) = (ds.dim, params.hidden, ds.classes);
    let mut rng = Rng(params.seed);
    let b1 = (6.0f32 / d as f32).sqrt();
    let b2 = (6.0f32 / h as f32).sqrt();
    let mut net = Net {
        d,
        h,
        c,
        r: 0,
        scale: 0.0,
        p: [
            (0..h * d).map(|_| rng.unit() * b1).collect(),
            vec![0.0; h],
            (0..c * h).map(|_| rng.unit() * b2).collect(),
            vec![0.0; c],
            vec![],
            vec![],
            vec![],
            vec![],
        ],
    };
    let (loss0, acc0) = evaluate(&net, &ds, &va);
    let mask = [true, true, true, true, false, false, false, false];
    let steps = fit(&mut net, &ds, &tr, params, &mask, stop)?;
    let dp = match &params.dp {
        Some(p) => {
            let q = (params.batch as f64 / tr.len().max(1) as f64).min(1.0);
            let (eps, _) = crate::dp::epsilon(q, p.noise_multiplier, steps, p.delta)
                .map_err(|e| e.to_string())?;
            Some((eps, p.delta, steps))
        }
        None => None,
    };
    if !finite_all(&net) {
        return Err("training diverged (non-finite weights)".into());
    }
    let (loss1, acc1) = evaluate(&net, &ds, &va);
    let plan = vec![
        PlannedTensor {
            name: "fc1.weight".into(),
            dtype: Dt::F32,
            shape: vec![h, d],
        },
        PlannedTensor {
            name: "fc1.bias".into(),
            dtype: Dt::F32,
            shape: vec![h],
        },
        PlannedTensor {
            name: "fc2.weight".into(),
            dtype: Dt::F32,
            shape: vec![c, h],
        },
        PlannedTensor {
            name: "fc2.bias".into(),
            dtype: Dt::F32,
            shape: vec![c],
        },
    ];
    let sha = write_streaming(
        out,
        &[
            ("format", "pt".into()),
            ("trainer", "nexus-native-cpu".into()),
            ("seed", params.seed.to_string()),
        ],
        &plan,
        max_bytes,
        |i, _| Ok(encode(Dt::F32, &net.p[i])),
    )?;
    Ok(TrainReport {
        kind: "train",
        rows_train: tr.len(),
        rows_val: va.len(),
        parameters_trained: h * d + h + c * h + c,
        epochs: params.epochs,
        val_loss_before: loss0,
        val_loss_after: loss1,
        val_acc_before: acc0,
        val_acc_after: acc1,
        baseline_acc: baseline_accuracy(&ds, &tr, &va),
        output_sha256: sha,
        dp,
        steps,
    })
}

/// LoRA fine-tune of a frozen base MLP; writes a PEFT-named adapter.
pub fn run_finetune(
    base: &Path,
    dataset: &Path,
    params: &TrainParams,
    out: &Path,
    max_bytes: u64,
    stop: &dyn Fn() -> Option<&'static str>,
) -> NResult<TrainReport> {
    params.validate().map_err(|e| e.to_string())?;
    let src = StSource::open(base)?;
    let get = |name: &str, nd: usize| -> NResult<(Vec<f32>, Vec<usize>)> {
        let (dt, shape) = src
            .meta(name)
            .map_err(|_| "base is not a native MLP checkpoint".to_string())?;
        if dt != Dt::F32 || shape.len() != nd {
            return Err("base is not a native MLP checkpoint".into());
        }
        Ok((src.read(name)?, shape))
    };
    let (w1, s1) = get("fc1.weight", 2)?;
    let (b1, _) = get("fc1.bias", 1)?;
    let (w2, s2) = get("fc2.weight", 2)?;
    let (b2, _) = get("fc2.bias", 1)?;
    let (h, d, c) = (s1[0], s1[1], s2[0]);
    if s2[1] != h || b1.len() != h || b2.len() != c {
        return Err("base MLP tensor shapes are inconsistent".into());
    }
    let ds = load_dataset(dataset)?;
    if ds.dim != d || ds.classes > c {
        return Err("dataset does not fit the base model".into());
    }
    let r = params.rank;
    let (tr, va) = split(ds.rows());
    if budget(tr.len(), d, h, c, r, params.epochs) > MAX_MULTIPLY_ADDS {
        return Err("the training budget exceeds the compute cap".into());
    }
    let mut rng = Rng(params.seed);
    let bound = (6.0f32 / d as f32).sqrt();
    let bound2 = (6.0f32 / h as f32).sqrt();
    let mut net = Net {
        d,
        h,
        c,
        r,
        scale: params.alpha / r as f32,
        p: [
            w1,
            b1,
            w2,
            b2,
            (0..r * d).map(|_| rng.unit() * bound).collect(),
            vec![0.0; h * r],
            (0..r * h).map(|_| rng.unit() * bound2).collect(),
            vec![0.0; c * r],
        ],
    };
    // "Before" is the frozen base alone: B = 0, so the adapter contributes 0.
    let (loss0, acc0) = evaluate(&net, &ds, &va);
    let mask = [false, false, false, false, true, true, true, true];
    let steps = fit(&mut net, &ds, &tr, params, &mask, stop)?;
    // The privacy spent, from the RDP accountant (NT-06).
    let dp = match &params.dp {
        Some(p) => {
            let q = (params.batch as f64 / tr.len().max(1) as f64).min(1.0);
            let (eps, _) = crate::dp::epsilon(q, p.noise_multiplier, steps, p.delta)
                .map_err(|e| e.to_string())?;
            Some((eps, p.delta, steps))
        }
        None => None,
    };
    if !finite_all(&net) {
        return Err("fine-tuning diverged (non-finite weights)".into());
    }
    let (loss1, acc1) = evaluate(&net, &ds, &va);
    let plan = vec![
        PlannedTensor {
            name: "base_model.model.fc1.lora_A.weight".into(),
            dtype: Dt::F32,
            shape: vec![r, d],
        },
        PlannedTensor {
            name: "base_model.model.fc1.lora_B.weight".into(),
            dtype: Dt::F32,
            shape: vec![h, r],
        },
        PlannedTensor {
            name: "base_model.model.fc2.lora_A.weight".into(),
            dtype: Dt::F32,
            shape: vec![r, h],
        },
        PlannedTensor {
            name: "base_model.model.fc2.lora_B.weight".into(),
            dtype: Dt::F32,
            shape: vec![c, r],
        },
    ];
    let sha = write_streaming(
        out,
        &[
            ("format", "pt".into()),
            ("trainer", "nexus-native-cpu".into()),
            ("lora_alpha", params.alpha.to_string()),
            ("seed", params.seed.to_string()),
        ],
        &plan,
        max_bytes,
        |i, _| Ok(encode(Dt::F32, &net.p[4 + i])),
    )?;
    let trained = r * d + h * r + r * h + c * r;
    let _ = decode; // codec kept symmetrical for readers of this module
    Ok(TrainReport {
        kind: "fine-tune",
        rows_train: tr.len(),
        rows_val: va.len(),
        parameters_trained: trained,
        epochs: params.epochs,
        val_loss_before: loss0,
        val_loss_after: loss1,
        val_acc_before: acc0,
        val_acc_after: acc1,
        baseline_acc: baseline_accuracy(&ds, &tr, &va),
        output_sha256: sha,
        dp,
        steps,
    })
}

/// Evaluates a native MLP checkpoint (optionally with a folded-in adapter result)
/// on a dataset's validation split: `(loss, accuracy)`. Used by tests to prove a
/// merged adapter behaves like the adapter path.
pub fn evaluate_mlp_file(model: &Path, dataset: &Path) -> NResult<(f64, f64)> {
    let src = StSource::open(model)?;
    let rd = |n: &str| src.read(n);
    let (_, s1) = src.meta("fc1.weight")?;
    let (_, s2) = src.meta("fc2.weight")?;
    let net = Net {
        d: s1[1],
        h: s1[0],
        c: s2[0],
        r: 0,
        scale: 0.0,
        p: [
            rd("fc1.weight")?,
            rd("fc1.bias")?,
            rd("fc2.weight")?,
            rd("fc2.bias")?,
            vec![],
            vec![],
            vec![],
            vec![],
        ],
    };
    let ds = load_dataset(dataset)?;
    if ds.dim != net.d || ds.classes > net.c {
        return Err("dataset does not fit the model".into());
    }
    let (_, va) = split(ds.rows());
    Ok(evaluate(&net, &ds, &va))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitmix_is_deterministic_and_in_range() {
        let mut a = Rng(7);
        let mut b = Rng(7);
        for _ in 0..100 {
            let (x, y) = (a.unit(), b.unit());
            assert_eq!(x, y);
            assert!((-1.0..1.0).contains(&x));
        }
    }

    #[test]
    fn params_are_range_checked() {
        let ok = TrainParams {
            hidden: 8,
            rank: 2,
            alpha: 4.0,
            epochs: 1,
            lr: 0.1,
            batch: 4,
            seed: 0,
            dp: None,
            max_steps: None,
        };
        assert!(ok.validate().is_ok());
        assert!(TrainParams { lr: f32::NAN, ..ok }.validate().is_err());
        assert!(TrainParams { epochs: 0, ..ok }.validate().is_err());
        assert!(TrainParams { hidden: 5000, ..ok }.validate().is_err());
    }

    #[test]
    fn dp_sgd_still_learns_and_reports_the_accountant_epsilon() {
        use crate::native_io::{write_streaming, PlannedTensor};
        use std::io::Write;
        let d = std::env::temp_dir().join(format!("nexus_dpsgd_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        // A weak base and a learnable rule (label = x0 > x1).
        let (h, dim, c) = (8usize, 4usize, 2usize);
        let base = d.join("base.safetensors");
        let w1: Vec<f32> = (0..h * dim)
            .map(|i| ((i * 7 % 11) as f32 - 5.0) * 0.4)
            .collect();
        let w2: Vec<f32> = (0..c * h)
            .map(|i| ((i * 3 % 5) as f32 - 2.0) * 0.6)
            .collect();
        let t = [
            ("fc1.weight", vec![h, dim], w1),
            ("fc1.bias", vec![h], vec![0.0; h]),
            ("fc2.weight", vec![c, h], w2),
            ("fc2.bias", vec![c], vec![0.0; c]),
        ];
        let plan: Vec<PlannedTensor> = t
            .iter()
            .map(|(n, s, _)| PlannedTensor {
                name: n.to_string(),
                dtype: Dt::F32,
                shape: s.clone(),
            })
            .collect();
        write_streaming(&base, &[], &plan, 1 << 20, |i, _| {
            Ok(encode(Dt::F32, &t[i].2))
        })
        .unwrap();
        let ds = d.join("data.jsonl");
        let mut f = std::fs::File::create(&ds).unwrap();
        let mut rng = Rng(99);
        for _ in 0..2000 {
            let row: Vec<f32> = (0..4).map(|_| rng.unit()).collect();
            writeln!(
                f,
                "{}",
                serde_json::json!({"x": row, "y": usize::from(row[0] > row[1])})
            )
            .unwrap();
        }
        let params = TrainParams {
            hidden: 1,
            rank: 4,
            alpha: 8.0,
            epochs: 5,
            lr: 0.05,
            batch: 64,
            seed: 1,
            dp: Some(crate::dp::DpParams {
                noise_multiplier: 1.0,
                clip_norm: 1.0,
                delta: 1e-5,
            }),
            max_steps: None,
        };
        let rep = run_finetune(
            &base,
            &ds,
            &params,
            &d.join("a.safetensors"),
            1 << 20,
            &|| None,
        )
        .unwrap();
        let (eps, delta, steps) = rep.dp.unwrap();
        // 1600 training rows, batch 64 -> q = 0.04, 25 steps per epoch.
        assert_eq!(steps, 125);
        assert!((eps - crate::dp::epsilon(0.04, 1.0, 125, 1e-5).unwrap().0).abs() < 1e-12);
        assert_eq!(delta, 1e-5);
        eprintln!(
            "DP-SGD: held-out loss {:.4} -> {:.4}, accuracy {:.3} -> {:.3}, epsilon {eps:.3}",
            rep.val_loss_before, rep.val_loss_after, rep.val_acc_before, rep.val_acc_after
        );
        assert!(
            rep.val_loss_after < rep.val_loss_before,
            "DP-SGD should still learn this rule"
        );
        assert_eq!(rep.steps, 125);
        // NT-12 follow-up: `max_steps` ends the run early and the accountant counts only the steps taken.
        let capped = TrainParams {
            max_steps: Some(30),
            ..params
        };
        let rep = run_finetune(
            &base,
            &ds,
            &capped,
            &d.join("b.safetensors"),
            1 << 20,
            &|| None,
        )
        .unwrap();
        let (eps30, _, steps30) = rep.dp.unwrap();
        assert_eq!((steps30, rep.steps), (30, 30));
        assert!((eps30 - crate::dp::epsilon(0.04, 1.0, 30, 1e-5).unwrap().0).abs() < 1e-12);
        assert!(eps30 < eps, "fewer steps spend less privacy");
        // Without DP: 5 epochs x 25 batches, capped at 40.
        let plain = TrainParams {
            dp: None,
            max_steps: Some(40),
            ..params
        };
        let rep = run_finetune(
            &base,
            &ds,
            &plain,
            &d.join("c.safetensors"),
            1 << 20,
            &|| None,
        )
        .unwrap();
        assert_eq!(rep.steps, 40);
        let full = TrainParams { dp: None, ..params };
        let rep = run_finetune(
            &base,
            &ds,
            &full,
            &d.join("e.safetensors"),
            1 << 20,
            &|| None,
        )
        .unwrap();
        assert_eq!(rep.steps, 125);
        assert!(TrainParams {
            max_steps: Some(0),
            ..params
        }
        .validate()
        .is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
}
