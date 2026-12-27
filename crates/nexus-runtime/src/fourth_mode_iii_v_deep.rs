//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
//!
//! Fourth mode Domains III-V deep-expansion engines (CAP-3861..CAP-6860).
//!
//! Security references in this file: CWE-400, CWE-20, CWE-22, CWE-94, CWE-770, CWE-190 (cited in the comments below).
//!
//! Purpose: the encyclopedia's deep rows are "engine #n x quality column" cells: 5 topics per
//! domain x 8 copies x 25 columns. This module gives each of the 15 III-V deep topics a real
//! primitive behind the generic framed-record engine (`fourth_mode_deep_record::RecordEngine`),
//! so the shared harness (`fourth_mode_deep_grid`) can drive every quality column on it.
//!
//! Topics (domain, topic -> what a record really runs):
//! * III 0 Meta BLT entropy-patched byte codec: `segment_blt_entropy_patches`.
//! * III 1 Coconut continuous latent thought BFS: `step_coconut_latent_bfs` for `depth` levels.
//! * III 2 Titans / MIRAS (YAAD / MONETA / MEMORA) surprise memory: `TitansMirasMemory` (Huber
//!   surprise, momentum, forgetting, simplex) and `MonetaMemory` (p-norm associative memory).
//! * III 3 TTT-MLP fast weights + Gated DeltaNet-2: `TttMlp` (built here: a two-layer MLP whose
//!   weights are trained by one inner SGD step per token on a self-supervised reconstruction loss)
//!   and `GatedDeltaNet2State`.
//! * III 4 NSA, MLA and Differential attention: `native_sparse_attention`, `MlaLayer` (absorbed
//!   form), `differential_attention_step`.
//! * IV 0 Append-only Cell Allocation Table grower: `CellAllocationTable` + mitosis growth.
//! * IV 1 Surprise-driven expert mitosis + null-space splitter (built here: `null_space_split`).
//! * IV 2 Verifier-gated `.nxdataset` self-training ledger: `ContentLedger` behind an arithmetic
//!   verifier (rows whose proof does not check are refused).
//! * IV 3 System-2 -> System-1 reflex compiler: `ReflexCompiler`.
//! * IV 4 Sub-64 MB single-cell Lion trainer with 4-bit momentum (built here: `Lion4BitTrainer`).
//! * V 0 Ollama sha256-blob + GGUF v2/v3 streaming transcoder: a real Ollama store layout on disk,
//!   `discover_and_verify_ollama`, then `PushTranscoder` (GGUF -> ternary cells) fed in chunks.
//! * V 1 Dense-to-sparse k-means Cell-Major FFN decomposer: `balanced_kmeans_decompose`.
//! * V 2 Attention-to-SSM linearisation: `LinearizedAttentionState` vs its parallel form.
//! * V 3 Failure-driven teacher harvester: `harvest_on_gap`, `teacher_consensus`.
//! * V 4 Cross-architecture chimera subspace grafter (built here: `subspace_graft`, a least-squares
//!   bridge between hidden sizes, then `graft_chimera`).
//!
//! Trust boundaries: record inputs are untrusted JSON. Every size is capped before allocation
//! (`MAX_VEC`, `MAX_ROWS`, `MAX_TEXT`; CWE-400), every float must be finite (CWE-20), scratch
//! directories are created by `fourth_mode_assimilation::scratch` (fixed prefix, sanitised label,
//! CWE-22) and removed after use. Nothing from a record is executed (CWE-94).
//!
//! Dependencies: sha2, hex, serde_json and workspace crates already used by the runtime. No new
//! third-party crates.

use crate::error::{Result, RuntimeError};
use crate::fourth_mode_backbones as bb;
use crate::fourth_mode_deep_grid::DeepConfig;
use crate::fourth_mode_deep_record::{param, RecordTopic};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

fn bad(m: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(m.into())
}
fn sec(m: impl Into<String>) -> RuntimeError {
    RuntimeError::Security(m.into())
}

/// SECURITY: largest float vector a record may carry (CWE-400).
pub const MAX_VEC: usize = 1 << 16;
/// SECURITY: largest number of rows / items in a record list (CWE-400).
pub const MAX_ROWS: usize = 512;
/// SECURITY: largest text a record may carry (CWE-400).
pub const MAX_TEXT: usize = 64 * 1024;
/// Lion trainer hard ceiling: 64 MiB (the topic title's "sub-64MB").
pub const LION_CEILING: usize = 64 << 20;

// -----------------------------------------------------------------------------
// Input helpers (all bounded, all finite)
// -----------------------------------------------------------------------------

fn get<'a>(v: &'a Value, k: &str) -> Result<&'a Value> {
    v.get(k)
        .ok_or_else(|| bad(format!("record input: `{k}` missing")))
}
fn num(v: &Value, k: &str) -> Result<f64> {
    let x = get(v, k)?
        .as_f64()
        .ok_or_else(|| bad(format!("`{k}` is not a number")))?;
    if !x.is_finite() {
        return Err(bad(format!("`{k}` is not finite")));
    }
    Ok(x)
}
fn uint(v: &Value, k: &str, max: usize) -> Result<usize> {
    let x = get(v, k)?
        .as_u64()
        .ok_or_else(|| bad(format!("`{k}` is not an unsigned integer")))?;
    if x as usize > max {
        return Err(bad(format!("`{k}` over {max}")));
    }
    Ok(x as usize)
}
fn fvec_of(x: &Value, what: &str) -> Result<Vec<f32>> {
    let a = x
        .as_array()
        .ok_or_else(|| bad(format!("`{what}` is not an array")))?;
    if a.len() > MAX_VEC {
        return Err(bad(format!("`{what}` too long")));
    }
    a.iter()
        .map(|e| {
            let f = e
                .as_f64()
                .ok_or_else(|| bad(format!("`{what}` holds a non-number")))?;
            // SECURITY: finite and bounded values only (CWE-20).
            if !f.is_finite() || f.abs() > 1e6 {
                return Err(bad(format!("`{what}` holds a non-finite or huge value")));
            }
            Ok(f as f32)
        })
        .collect()
}
fn fvec(v: &Value, k: &str) -> Result<Vec<f32>> {
    fvec_of(get(v, k)?, k)
}
fn fmat(v: &Value, k: &str) -> Result<Vec<Vec<f32>>> {
    let a = get(v, k)?
        .as_array()
        .ok_or_else(|| bad(format!("`{k}` is not an array")))?;
    if a.len() > MAX_ROWS {
        return Err(bad(format!("`{k}` has too many rows")));
    }
    let m: Vec<Vec<f32>> = a.iter().map(|r| fvec_of(r, k)).collect::<Result<_>>()?;
    if m.iter().map(|r| r.len()).sum::<usize>() > MAX_VEC {
        return Err(bad(format!("`{k}` too large")));
    }
    Ok(m)
}
fn text(v: &Value, k: &str) -> Result<String> {
    let s = get(v, k)?
        .as_str()
        .ok_or_else(|| bad(format!("`{k}` is not a string")))?;
    if s.len() > MAX_TEXT {
        return Err(bad(format!("`{k}` too long")));
    }
    Ok(s.to_string())
}
fn strs(v: &Value, k: &str) -> Result<Vec<String>> {
    let a = get(v, k)?
        .as_array()
        .ok_or_else(|| bad(format!("`{k}` is not an array")))?;
    if a.len() > MAX_ROWS {
        return Err(bad(format!("`{k}` too long")));
    }
    a.iter()
        .map(|e| {
            e.as_str()
                .filter(|s| s.len() <= 4096)
                .map(str::to_string)
                .ok_or_else(|| bad(format!("`{k}` holds a non-string")))
        })
        .collect()
}
fn seeded(seed: u64, n: usize, scale: f32) -> Vec<f32> {
    bb::seeded_vec(seed, n, scale)
}
fn mix(a: u64, b: u64) -> u64 {
    let mut x = a ^ b.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x ^= x >> 31;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^ (x >> 29)
}
fn l2(v: &[f32]) -> f32 {
    v.iter().map(|x| x * x).sum::<f32>().sqrt()
}
fn max_abs_diff(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() {
        return f32::INFINITY;
    }
    a.iter()
        .zip(b)
        .map(|(x, y)| (x - y).abs())
        .fold(0.0, f32::max)
}
fn out_f32(o: &Value, k: &str) -> Result<f64> {
    o.get(k)
        .and_then(Value::as_f64)
        .ok_or_else(|| bad(format!("output `{k}` missing")))
}

// -----------------------------------------------------------------------------
// III 3: TTT-MLP (built here)
// -----------------------------------------------------------------------------

/// TTT-MLP layer: the hidden state is a two-layer MLP `f(x) = x + W2 tanh(W1 x)` (`W1`: h x d,
/// `W2`: d x h). For every token it takes one SGD step on the self-supervised loss
/// `|| f(view(x)) - x ||^2`, where `view` masks every odd coordinate to half strength (the
/// corrupted view the layer learns to reconstruct), then answers with the updated `f(x)`.
#[derive(Debug, Clone, PartialEq)]
pub struct TttMlp {
    pub d: usize,
    pub h: usize,
    pub w1: Vec<f32>,
    pub w2: Vec<f32>,
    pub lr: f32,
}

impl TttMlp {
    /// Seeded layer; `d`, `h` in 1..=256, `lr` in (0, 1].
    pub fn seeded(d: usize, h: usize, lr: f32, seed: u64) -> Result<Self> {
        if d == 0 || h == 0 || d > 256 || h > 256 || !(lr > 0.0 && lr <= 1.0) {
            return Err(bad("ttt-mlp: d, h in 1..=256 and lr in (0, 1]"));
        }
        Ok(Self {
            d,
            h,
            w1: seeded(seed, h * d, 0.4),
            w2: seeded(mix(seed, 1), d * h, 0.4),
            lr,
        })
    }
    fn view(x: &[f32]) -> Vec<f32> {
        x.iter()
            .enumerate()
            .map(|(i, v)| if i % 2 == 1 { 0.5 * v } else { *v })
            .collect()
    }
    fn forward(&self, x: &[f32]) -> (Vec<f32>, Vec<f32>) {
        let a: Vec<f32> = (0..self.h)
            .map(|r| {
                (0..self.d)
                    .map(|c| self.w1[r * self.d + c] * x[c])
                    .sum::<f32>()
                    .tanh()
            })
            .collect();
        let y = (0..self.d)
            .map(|o| {
                x[o] + (0..self.h)
                    .map(|r| self.w2[o * self.h + r] * a[r])
                    .sum::<f32>()
            })
            .collect();
        (a, y)
    }
    /// Self-supervised loss on token `x` (no update).
    pub fn loss(&self, x: &[f32]) -> f32 {
        let xv = Self::view(x);
        let (_, y) = self.forward(&xv);
        y.iter().zip(x).map(|(p, t)| (p - t) * (p - t)).sum()
    }
    /// Analytic gradient of `loss(x)` w.r.t. (W1, W2).
    pub fn grad(&self, x: &[f32]) -> (Vec<f32>, Vec<f32>) {
        let xv = Self::view(x);
        let (a, y) = self.forward(&xv);
        let e: Vec<f32> = y.iter().zip(x).map(|(p, t)| 2.0 * (p - t)).collect();
        let mut g2 = vec![0.0; self.d * self.h];
        let mut da = vec![0.0; self.h];
        for o in 0..self.d {
            for r in 0..self.h {
                g2[o * self.h + r] = e[o] * a[r];
                da[r] += self.w2[o * self.h + r] * e[o];
            }
        }
        let mut g1 = vec![0.0; self.h * self.d];
        for r in 0..self.h {
            let dz = da[r] * (1.0 - a[r] * a[r]);
            for c in 0..self.d {
                g1[r * self.d + c] = dz * xv[c];
            }
        }
        (g1, g2)
    }
    /// One token: loss before the update, inner SGD step, answer `f(x)` with the new weights.
    pub fn step(&mut self, x: &[f32]) -> Result<(f32, Vec<f32>)> {
        if x.len() != self.d {
            return Err(bad("ttt-mlp: token width"));
        }
        let l = self.loss(x);
        let (g1, g2) = self.grad(x);
        for (w, g) in self.w1.iter_mut().zip(&g1) {
            *w -= self.lr * g;
        }
        for (w, g) in self.w2.iter_mut().zip(&g2) {
            *w -= self.lr * g;
        }
        Ok((l, self.forward(x).1))
    }
}

// -----------------------------------------------------------------------------
// IV 1: null-space expert splitter (built here)
// -----------------------------------------------------------------------------

/// Result of a surprise-driven null-space split run.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SplitReport {
    /// Final expert rows (`rows x d`), parents first, then children in birth order.
    pub w: Vec<Vec<f32>>,
    /// Number of parent rows.
    pub parents: usize,
    /// Surprise of each input (share of its norm outside the row space at that moment).
    pub surprises: Vec<f32>,
    /// Indices of the inputs that caused a split.
    pub splits: Vec<usize>,
    /// Largest |output change| of the expert over all inputs caused by the children at birth.
    pub birth_output_delta: f32,
}

/// Expert `y = D relu(W x)`. For each input, its surprise is `||x - P_W x|| / ||x||` (`P_W` =
/// projection onto the row space of `W`). When surprise exceeds `threshold` and `W` has fewer than
/// `d` rows, a child row is born from the normalised residual: it lies in the null space of every
/// existing row (orthogonal initialisation, no interference with what the expert already
/// computes), and its down-projection column starts at zero, so the expert's output is unchanged
/// at birth.
pub fn null_space_split(
    w: &[Vec<f32>],
    down: &[Vec<f32>],
    inputs: &[Vec<f32>],
    threshold: f32,
) -> Result<SplitReport> {
    let d = w
        .first()
        .map(|r| r.len())
        .ok_or_else(|| bad("split: no rows"))?;
    if w.iter().any(|r| r.len() != d)
        || inputs.iter().any(|x| x.len() != d)
        || down.iter().any(|r| r.len() != w.len())
        || !(0.0..1.0).contains(&threshold)
    {
        return Err(bad("split: shapes or threshold"));
    }
    // Orthonormal basis of the current row space (modified Gram-Schmidt, f64).
    let mut basis: Vec<Vec<f64>> = Vec::new();
    let reduce = |basis: &[Vec<f64>], x: &[f64]| -> Vec<f64> {
        let mut r = x.to_vec();
        for q in basis {
            let p: f64 = q.iter().zip(&r).map(|(a, b)| a * b).sum();
            for (ri, qi) in r.iter_mut().zip(q) {
                *ri -= p * qi;
            }
        }
        r
    };
    for row in w {
        let r = reduce(&basis, &row.iter().map(|v| *v as f64).collect::<Vec<_>>());
        let n = r.iter().map(|v| v * v).sum::<f64>().sqrt();
        if n > 1e-9 {
            basis.push(r.iter().map(|v| v / n).collect());
        }
    }
    let expert = |w: &[Vec<f32>], down: &[Vec<f32>], x: &[f32]| -> Vec<f32> {
        let hid: Vec<f32> = w
            .iter()
            .map(|r| r.iter().zip(x).map(|(a, b)| a * b).sum::<f32>().max(0.0))
            .collect();
        down.iter()
            .map(|row| row.iter().zip(&hid).map(|(a, b)| a * b).sum())
            .collect()
    };
    let (mut rows, mut dn) = (w.to_vec(), down.to_vec());
    let (mut surprises, mut splits) = (Vec::new(), Vec::new());
    for (i, x) in inputs.iter().enumerate() {
        let xf: Vec<f64> = x.iter().map(|v| *v as f64).collect();
        let nx = xf.iter().map(|v| v * v).sum::<f64>().sqrt();
        if nx < 1e-12 {
            surprises.push(0.0);
            continue;
        }
        let r = reduce(&basis, &xf);
        let nr = r.iter().map(|v| v * v).sum::<f64>().sqrt();
        let s = (nr / nx) as f32;
        surprises.push(s);
        if s > threshold && rows.len() < d {
            let q: Vec<f64> = r.iter().map(|v| v / nr).collect();
            rows.push(q.iter().map(|v| *v as f32).collect());
            for drow in dn.iter_mut() {
                drow.push(0.0);
            }
            basis.push(q);
            splits.push(i);
        }
    }
    let delta = inputs
        .iter()
        .map(|x| max_abs_diff(&expert(w, down, x), &expert(&rows, &dn, x)))
        .fold(0.0, f32::max);
    Ok(SplitReport {
        w: rows,
        parents: w.len(),
        surprises,
        splits,
        birth_output_delta: delta,
    })
}

// -----------------------------------------------------------------------------
// IV 4: Lion with 4-bit momentum under a 64 MiB ceiling (built here)
// -----------------------------------------------------------------------------

/// Momentum block size (one f32 scale per block).
pub const LION_BLOCK: usize = 32;

/// Single-cell Lion trainer whose momentum is stored as signed 4-bit codes (-7..=7, two per byte)
/// with one f32 scale per 32 values, so a cell of `n` weights needs
/// `4n` (weights) + `4n` (one transient gradient) + `ceil(n/2) + 4 ceil(n/32)` (momentum) bytes.
#[derive(Debug, Clone, PartialEq)]
pub struct Lion4BitTrainer {
    pub n: usize,
    pub codes: Vec<u8>,
    pub scales: Vec<f32>,
    pub budget: usize,
}

impl Lion4BitTrainer {
    /// Bytes a cell of `n` weights needs while training.
    pub fn footprint(n: usize) -> usize {
        n.saturating_mul(8)
            .saturating_add(n.div_ceil(2))
            .saturating_add(4 * n.div_ceil(LION_BLOCK))
    }
    /// Momentum bytes for `n` weights.
    pub fn momentum_bytes(n: usize) -> usize {
        n.div_ceil(2) + 4 * n.div_ceil(LION_BLOCK)
    }
    /// SECURITY: refuses any cell whose footprint exceeds `budget` or the 64 MiB ceiling, before
    /// allocating (CWE-400, CWE-770).
    pub fn new(n: usize, budget: usize) -> Result<Self> {
        if n == 0 || budget > LION_CEILING || Self::footprint(n) > budget {
            return Err(sec(format!("lion4: cell of {n} weights needs {} bytes > budget {budget} (ceiling {LION_CEILING})", Self::footprint(n))));
        }
        Ok(Self {
            n,
            codes: vec![0x77; n.div_ceil(2)],
            scales: vec![0.0; n.div_ceil(LION_BLOCK)],
            budget,
        })
    }
    fn code(&self, i: usize) -> i8 {
        let b = self.codes[i / 2];
        let nib = if i.is_multiple_of(2) {
            b & 0x0f
        } else {
            b >> 4
        };
        nib as i8 - 7
    }
    /// Dequantised momentum.
    pub fn momentum(&self) -> Vec<f32> {
        (0..self.n)
            .map(|i| self.code(i) as f32 * self.scales[i / LION_BLOCK])
            .collect()
    }
    fn store(&mut self, m: &[f32]) {
        for (b, chunk) in m.chunks(LION_BLOCK).enumerate() {
            let mx = chunk.iter().fold(0f32, |a, v| a.max(v.abs()));
            self.scales[b] = mx / 7.0;
        }
        for i in 0..self.n {
            let s = self.scales[i / LION_BLOCK];
            let q = if s > 0.0 {
                (m[i] / s).round().clamp(-7.0, 7.0) as i8
            } else {
                0
            };
            let nib = (q + 7) as u8;
            let byte = &mut self.codes[i / 2];
            *byte = if i % 2 == 0 {
                (*byte & 0xf0) | nib
            } else {
                (*byte & 0x0f) | (nib << 4)
            };
        }
    }
    /// One Lion step: `c = b1 m + (1-b1) g; w -= lr (sign(c) + wd w); m = b2 m + (1-b2) g`.
    pub fn step(
        &mut self,
        w: &mut [f32],
        g: &[f32],
        lr: f32,
        b1: f32,
        b2: f32,
        wd: f32,
    ) -> Result<()> {
        if w.len() != self.n || g.len() != self.n || g.iter().any(|x| !x.is_finite()) {
            return Err(bad("lion4: shapes or non-finite gradient"));
        }
        let mut m = self.momentum();
        for i in 0..self.n {
            let c = b1 * m[i] + (1.0 - b1) * g[i];
            w[i] -= lr * (c.signum() * (c != 0.0) as u8 as f32 + wd * w[i]);
            m[i] = b2 * m[i] + (1.0 - b2) * g[i];
        }
        self.store(&m);
        Ok(())
    }
}

// -----------------------------------------------------------------------------
// V 0: GGUF writer for the transcoder fixtures
// -----------------------------------------------------------------------------

/// Writes a GGUF v2 or v3 file with F32 tensors (`(name, shape row-major, data)`), one string
/// metadata key and 32-byte alignment. Used to build the Ollama blobs the transcoder streams.
pub fn write_gguf_f32(version: u32, tensors: &[(String, Vec<usize>, Vec<f32>)]) -> Result<Vec<u8>> {
    if !(2..=3).contains(&version) || tensors.is_empty() || tensors.len() > MAX_ROWS {
        return Err(bad("gguf writer: version 2/3 and 1..=512 tensors"));
    }
    let mut h = b"GGUF".to_vec();
    h.extend(version.to_le_bytes());
    h.extend((tensors.len() as u64).to_le_bytes());
    h.extend(2u64.to_le_bytes());
    let gstr = |h: &mut Vec<u8>, s: &str| {
        h.extend((s.len() as u64).to_le_bytes());
        h.extend(s.as_bytes());
    };
    gstr(&mut h, "general.architecture");
    h.extend(8u32.to_le_bytes());
    gstr(&mut h, "nexus-deep");
    gstr(&mut h, "general.alignment");
    h.extend(4u32.to_le_bytes());
    h.extend(32u32.to_le_bytes());
    let mut off = 0u64;
    for (name, shape, data) in tensors {
        if shape.iter().product::<usize>() != data.len() || shape.is_empty() || shape.len() > 4 {
            return Err(bad("gguf writer: shape does not match data"));
        }
        gstr(&mut h, name);
        h.extend((shape.len() as u32).to_le_bytes());
        for d in shape.iter().rev() {
            h.extend((*d as u64).to_le_bytes());
        }
        h.extend(0u32.to_le_bytes()); // GGML_TYPE_F32
        h.extend(off.to_le_bytes());
        off = (off + 4 * data.len() as u64).div_ceil(32) * 32;
    }
    h.resize(h.len().div_ceil(32) * 32, 0);
    for (_, _, data) in tensors {
        let start = h.len();
        for v in data {
            h.extend(v.to_le_bytes());
        }
        let used = h.len() - start;
        h.resize(start + used.div_ceil(32) * 32, 0);
    }
    Ok(h)
}

// -----------------------------------------------------------------------------
// V 4: cross-architecture subspace graft (built here)
// -----------------------------------------------------------------------------

/// Least-squares bridge `P` (`d_dst x d_src`) with `A_dst P ~= A_src` from paired anchor
/// activations of the two architectures (ridge `lambda`), and the grafted donor tensor
/// `W' = W P^T` (`rows x d_dst`), which computes on the receiver's hidden states what `W` computed
/// on the donor's. Returns (P, W', mean squared anchor residual).
pub fn subspace_graft(
    a_src: &[Vec<f32>],
    a_dst: &[Vec<f32>],
    w: &[Vec<f32>],
    lambda: f64,
) -> Result<(Vec<f32>, Vec<Vec<f32>>, f64)> {
    let (n, ds, dd) = (
        a_src.len(),
        a_src.first().map(|r| r.len()).unwrap_or(0),
        a_dst.first().map(|r| r.len()).unwrap_or(0),
    );
    if n == 0
        || a_dst.len() != n
        || ds == 0
        || dd == 0
        || dd > 256
        || ds > 256
        || a_src.iter().any(|r| r.len() != ds)
        || a_dst.iter().any(|r| r.len() != dd)
        || w.iter().any(|r| r.len() != ds)
        || !(lambda >= 0.0 && lambda.is_finite())
    {
        return Err(bad("graft: anchor or tensor shapes"));
    }
    // G = A_dst^T A_dst + lambda I (dd x dd); B = A_dst^T A_src (dd x ds); P = G^-1 B.
    let mut g = vec![0f64; dd * dd];
    let mut b = vec![0f64; dd * ds];
    for t in 0..n {
        for i in 0..dd {
            let ai = a_dst[t][i] as f64;
            for j in 0..dd {
                g[i * dd + j] += ai * a_dst[t][j] as f64;
            }
            for j in 0..ds {
                b[i * ds + j] += ai * a_src[t][j] as f64;
            }
        }
    }
    for i in 0..dd {
        g[i * dd + i] += lambda;
    }
    let gi = crate::fourth_mode_growth::invert(&g, dd)?;
    let p: Vec<f64> = (0..dd * ds)
        .map(|ij| {
            (0..dd)
                .map(|k| gi[(ij / ds) * dd + k] * b[k * ds + ij % ds])
                .sum()
        })
        .collect();
    let mut resid = 0f64;
    for t in 0..n {
        for j in 0..ds {
            let pred: f64 = (0..dd).map(|i| a_dst[t][i] as f64 * p[i * ds + j]).sum();
            resid += (pred - a_src[t][j] as f64).powi(2);
        }
    }
    let wg: Vec<Vec<f32>> = w
        .iter()
        .map(|row| {
            (0..dd)
                .map(|i| (0..ds).map(|j| row[j] as f64 * p[i * ds + j]).sum::<f64>() as f32)
                .collect()
        })
        .collect();
    Ok((
        p.iter().map(|v| *v as f32).collect(),
        wg,
        resid / (n * ds) as f64,
    ))
}

// -----------------------------------------------------------------------------
// Topics
// -----------------------------------------------------------------------------

/// The 15 III-V deep topics (5 per domain, deep topic index 0..=4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IiiVDeepTopic {
    Blt,
    Coconut,
    Titans,
    TttGdn,
    NsaMla,
    Cat,
    Mitosis,
    Ledger,
    Reflex,
    Lion4,
    Transcoder,
    KMeans,
    Linearizer,
    Harvester,
    Grafter,
}

/// All 15, in id order.
pub const IIIV_DEEP_TOPICS: [IiiVDeepTopic; 15] = [
    IiiVDeepTopic::Blt,
    IiiVDeepTopic::Coconut,
    IiiVDeepTopic::Titans,
    IiiVDeepTopic::TttGdn,
    IiiVDeepTopic::NsaMla,
    IiiVDeepTopic::Cat,
    IiiVDeepTopic::Mitosis,
    IiiVDeepTopic::Ledger,
    IiiVDeepTopic::Reflex,
    IiiVDeepTopic::Lion4,
    IiiVDeepTopic::Transcoder,
    IiiVDeepTopic::KMeans,
    IiiVDeepTopic::Linearizer,
    IiiVDeepTopic::Harvester,
    IiiVDeepTopic::Grafter,
];

/// Engine type for the III-V deep rows.
pub type IiiVDeepEngine = crate::fourth_mode_deep_record::RecordEngine<IiiVDeepTopic>;

impl RecordTopic for IiiVDeepTopic {
    fn domain_topic(self) -> (u8, u8) {
        let i = IIIV_DEEP_TOPICS
            .iter()
            .position(|t| *t == self)
            .unwrap_or(0) as u8;
        (3 + i / 5, i % 5)
    }
    fn slug(self) -> &'static str {
        match self {
            Self::Blt => "iii_0_blt",
            Self::Coconut => "iii_1_coconut",
            Self::Titans => "iii_2_titans",
            Self::TttGdn => "iii_3_ttt_gdn2",
            Self::NsaMla => "iii_4_nsa_mla",
            Self::Cat => "iv_0_cat",
            Self::Mitosis => "iv_1_mitosis",
            Self::Ledger => "iv_2_ledger",
            Self::Reflex => "iv_3_reflex",
            Self::Lion4 => "iv_4_lion4",
            Self::Transcoder => "v_0_ollama_gguf",
            Self::KMeans => "v_1_kmeans",
            Self::Linearizer => "v_2_linearizer",
            Self::Harvester => "v_3_harvester",
            Self::Grafter => "v_4_grafter",
        }
    }
    fn ops(self) -> &'static [&'static str] {
        match self {
            Self::Blt => &["blt"],
            Self::Coconut => &["coconut"],
            Self::Titans => &["titans", "moneta"],
            Self::TttGdn => &["ttt_mlp", "gdn2"],
            Self::NsaMla => &["nsa", "mla", "diff"],
            Self::Cat => &["cat"],
            Self::Mitosis => &["mitosis"],
            Self::Ledger => &["ledger"],
            Self::Reflex => &["reflex"],
            Self::Lion4 => &["lion4"],
            Self::Transcoder => &["ollama_gguf"],
            Self::KMeans => &["kmeans"],
            Self::Linearizer => &["linearize"],
            Self::Harvester => &["harvest", "consensus"],
            Self::Grafter => &["graft"],
        }
    }
    fn config(self, copy: u8) -> Result<DeepConfig> {
        if !(1..=8).contains(&copy) {
            return Err(bad("deep: copy must be 1..=8"));
        }
        let c = copy as f64;
        let m3 = (copy % 3) as f64;
        let m2 = (copy % 2) as f64;
        let mut p = BTreeMap::new();
        p.insert("gain".to_string(), 0.5 + 0.02 * c);
        p.insert("variant".to_string(), 3.0 * c);
        let extra: Vec<(&str, f64)> = match self {
            Self::Blt => vec![("threshold", 1.5 + 0.25 * c), ("max_patch", 4.0 + 2.0 * c)],
            Self::Coconut => vec![("beam", 2.0 + c), ("depth", 2.0 + m3), ("dim", 4.0 + c)],
            Self::Titans => vec![("dim", 4.0 + 2.0 * c), ("huber", 0.5 + 0.1 * c)],
            Self::TttGdn => vec![
                ("d", 4.0 + c),
                ("hidden", 4.0 + 2.0 * c),
                ("lr", 0.02 + 0.005 * c),
            ],
            Self::NsaMla => vec![
                ("n", 8.0 + 4.0 * c),
                ("block", 2.0 + m3),
                ("top", 1.0 + m3),
                ("window", 2.0 + c),
            ],
            Self::Cat => vec![("grow", 1.0 + c), ("neurons", 4.0 + 4.0 * m2)],
            Self::Mitosis => vec![
                ("d", 6.0 + c),
                ("rows", 2.0 + m3),
                ("threshold", 0.2 + 0.05 * c),
            ],
            Self::Ledger => vec![("rows", 3.0 + c)],
            Self::Reflex => vec![("min_repeats", 2.0 + m3)],
            Self::Lion4 => vec![("n", 32.0 * c), ("steps", 20.0 + 5.0 * c), ("lr", 0.01)],
            Self::Transcoder => vec![
                ("version", 2.0 + m2),
                ("chunk", 7.0 + 13.0 * c),
                ("cell", 4.0 * (1.0 + (copy % 4) as f64)),
            ],
            Self::KMeans => vec![
                ("k", if copy.is_multiple_of(2) { 2.0 } else { 4.0 }),
                ("top", 1.0 + m2),
                ("iters", 10.0 + c),
            ],
            Self::Linearizer => vec![
                ("dk", 3.0 + (copy % 4) as f64),
                ("dv", 2.0 + m3),
                ("len", 4.0 + c),
            ],
            Self::Harvester => vec![("budget", 1.0 + c), ("gap", 0.5 + 0.1 * c)],
            Self::Grafter => vec![
                ("d_src", 3.0 + m3),
                ("extra", 1.0 + (copy % 4) as f64),
                ("rows", 2.0 + m3),
                ("anchors", 12.0 + 2.0 * c),
            ],
        };
        for (k, v) in extra {
            p.insert(k.to_string(), v);
        }
        let (d, t) = self.domain_topic();
        Ok(DeepConfig {
            copy,
            seed: (d as u64) << 32 | (t as u64) << 16 | copy as u64,
            params: p,
        })
    }
    fn run_op(self, op: &str, input: &Value) -> Result<Value> {
        run_op(op, input)
    }
    fn record(self, cfg: &DeepConfig, k: u64) -> Result<Value> {
        let ops = self.ops();
        let op = ops[(k as usize) % ops.len()];
        let s = mix(cfg.seed, k + 1);
        let pu = |name: &str| param(cfg, name).map(|v| v as usize);
        let pf = |name: &str| param(cfg, name);
        let v = match op {
            "blt" => {
                let words = [
                    "nexus", "byte", "latent", "patch", "entropy", "codec", "zz", "q!",
                ];
                let mut t = String::new();
                let mut st = s;
                for i in 0..(24 + k as usize * 3) {
                    st = mix(st, i as u64);
                    t.push_str(words[(st % words.len() as u64) as usize]);
                    t.push(if st.is_multiple_of(5) { '\n' } else { ' ' });
                }
                json!({"text": t, "threshold": pf("threshold")?, "max_patch": pu("max_patch")?})
            }
            "coconut" => {
                json!({"latent": seeded(s, pu("dim")?, 0.8), "branches": seeded(mix(s, 2), 3, 1.0), "beam": pu("beam")?, "depth": pu("depth")?})
            }
            "titans" => {
                let dim = pu("dim")?;
                let obs: Vec<Vec<f32>> = (0..6).map(|i| seeded(mix(s, i), dim, 1.0)).collect();
                json!({"dim": dim, "huber": pf("huber")?, "obs": obs})
            }
            "moneta" => {
                let dim = pu("dim")?.min(8);
                let keys: Vec<Vec<f32>> = (0..3).map(|i| seeded(mix(s, i), dim, 1.0)).collect();
                let vals: Vec<Vec<f32>> =
                    (0..3).map(|i| seeded(mix(s, 10 + i), dim, 1.0)).collect();
                json!({"dim": dim, "p": 1.5, "q": 1.5, "lambda": 0.01, "lr": 0.05, "keys": keys, "values": vals, "epochs": 20})
            }
            "ttt_mlp" => {
                let d = pu("d")?;
                let base = seeded(s, d, 1.0);
                // A sequence with shared structure (base + small noise), so inner training helps.
                let xs: Vec<Vec<f32>> = (0..8)
                    .map(|i| {
                        base.iter()
                            .zip(seeded(mix(s, 30 + i), d, 0.1))
                            .map(|(a, b)| a + b)
                            .collect()
                    })
                    .collect();
                json!({"d": d, "hidden": pu("hidden")?, "lr": pf("lr")?, "seed": s % 1_000_000, "xs": xs})
            }
            "gdn2" => {
                let d = pu("d")?;
                let norm = |v: Vec<f32>| {
                    let n = l2(&v).max(1e-6);
                    v.into_iter().map(|x| x / n).collect::<Vec<f32>>()
                };
                let keys: Vec<Vec<f32>> = (0..5).map(|i| norm(seeded(mix(s, i), d, 1.0))).collect();
                let vals: Vec<Vec<f32>> = (0..5).map(|i| seeded(mix(s, 20 + i), d, 1.0)).collect();
                json!({"dim": d, "keys": keys, "values": vals, "beta": 1.0, "gamma": 1.0})
            }
            "nsa" => {
                let n = pu("n")?;
                let keys: Vec<Vec<f32>> =
                    (0..n).map(|i| seeded(mix(s, i as u64), 4, 1.0)).collect();
                let vals: Vec<Vec<f32>> = (0..n)
                    .map(|i| seeded(mix(s, 1000 + i as u64), 3, 1.0))
                    .collect();
                json!({"q": seeded(mix(s, 7), 4, 1.0), "keys": keys, "values": vals, "block": pu("block")?, "top": pu("top")?, "window": pu("window")?, "gates": [0.2, 0.5, 0.3]})
            }
            "mla" => {
                let hs: Vec<Vec<f32>> = (0..6).map(|i| seeded(mix(s, i), 8, 1.0)).collect();
                json!({"d_model": 8, "heads": 2, "dh": 4, "dc": 3, "dr": 2, "seed": s % 1_000_000, "hs": hs, "q_c": seeded(mix(s, 50), 4, 1.0), "q_r": seeded(mix(s, 51), 2, 1.0), "head": (k % 2)})
            }
            "diff" => {
                json!({"a1": bb::softmax(&seeded(s, 8, 2.0)), "a2": bb::softmax(&seeded(mix(s, 1), 8, 2.0)), "lambda": 0.4 + 0.05 * cfg.copy as f64})
            }
            "cat" => {
                json!({"d_model": 32, "d_ff": 16, "neurons": pu("neurons")?, "seed": s % 1_000_000, "grow": pu("grow")?, "lineage": format!("lin{}", cfg.copy)})
            }
            "mitosis" => {
                let d = pu("d")?;
                let rows = pu("rows")?;
                let w: Vec<Vec<f32>> = (0..rows)
                    .map(|i| seeded(mix(s, i as u64), d, 1.0))
                    .collect();
                let down: Vec<Vec<f32>> =
                    (0..3).map(|i| seeded(mix(s, 100 + i), rows, 1.0)).collect();
                // Inputs: mostly inside the row space (low surprise) plus some novel directions.
                let inputs: Vec<Vec<f32>> = (0..6)
                    .map(|i| {
                        if i % 2 == 0 {
                            let a = seeded(mix(s, 200 + i), rows, 1.0);
                            (0..d)
                                .map(|c| (0..rows).map(|r| a[r] * w[r][c]).sum())
                                .collect()
                        } else {
                            seeded(mix(s, 300 + i), d, 1.0)
                        }
                    })
                    .collect();
                json!({"w": w, "down": down, "inputs": inputs, "threshold": pf("threshold")?})
            }
            "ledger" => {
                let n = pu("rows")?;
                let rows: Vec<Value> = (0..n)
                    .map(|i| {
                        let (a, b) = ((mix(s, i as u64) % 100) as i64, (mix(s, 50 + i as u64) % 100) as i64);
                        // Every third row carries a wrong claim; the verifier must refuse it.
                        let claimed = if i % 3 == 2 { a + b + 1 } else { a + b };
                        json!({"input": format!("{a}+{b}"), "a": a, "b": b, "claimed": claimed, "reward": 1.0 + i as f64 * 0.1, "tags": ["arith"]})
                    })
                    .collect();
                json!({"rows": rows})
            }
            "reflex" => {
                let mr = pu("min_repeats")?;
                let mut obs = Vec::new();
                // Signatures carry the record number, so every record is a distinct trajectory set.
                let sigs: Vec<String> = ["sum", "sort", "fmt", "parse"]
                    .iter()
                    .map(|x| format!("{x}{k}"))
                    .collect();
                for (i, sig) in sigs.iter().enumerate() {
                    for r in 0..(i + 1) {
                        obs.push(json!([sig, format!("out-{sig}-{}", s % 97), r % 4 != 3]));
                    }
                }
                obs.push(json!([sigs[2], "other", true])); // a differing output resets `fmt`
                let mut q = sigs.clone();
                q.push(format!("unknown{k}"));
                json!({"min_repeats": mr, "observations": obs, "queries": q})
            }
            "lion4" => {
                json!({"n": pu("n")?, "steps": pu("steps")?, "lr": pf("lr")?, "beta1": 0.9, "beta2": 0.99, "wd": 0.0, "seed": s % 1_000_000, "budget": LION_CEILING})
            }
            "ollama_gguf" => {
                let tensors: Vec<Value> = (0..2).map(|i| json!({"name": format!("blk.{i}.ffn.weight"), "rows": 3 + i, "cols": 8, "seed": mix(s, i) % 1_000_000})).collect();
                json!({"version": pu("version")?, "tensors": tensors, "chunk": pu("chunk")?, "cell": pu("cell")?, "tamper": k % 4 == 3})
            }
            "kmeans" => {
                json!({"k": pu("k")?, "top": pu("top")?, "iters": pu("iters")?, "seed": s % 1_000_000, "x": seeded(mix(s, 9), 4 * pu("k")?, 1.0)})
            }
            "linearize" => {
                let (dk, dv, len) = (pu("dk")?, pu("dv")?, pu("len")?);
                let m = |o: u64, w: usize| -> Vec<Vec<f32>> {
                    (0..len)
                        .map(|i| seeded(mix(s, o + i as u64), w, 0.2))
                        .collect()
                };
                json!({"dk": dk, "dv": dv, "qs": m(0, dk), "ks": m(100, dk), "vs": m(200, dv)})
            }
            "harvest" => {
                let logits: Vec<Vec<f32>> = (0..6)
                    .map(|i| {
                        if i % 3 == 0 {
                            vec![8.0, 0.0, 0.0, 0.0]
                        } else {
                            seeded(mix(s, i), 4, 0.3)
                        }
                    })
                    .collect();
                let answers: Vec<String> = (0..6)
                    .map(|i| {
                        if i % 4 == 2 {
                            format!("maybe{i}")
                        } else {
                            format!("{}", 40 + i)
                        }
                    })
                    .collect();
                json!({"logits": logits, "gap": pf("gap")?, "budget": pu("budget")?, "answers": answers})
            }
            "consensus" => {
                let a = 40 + (s % 50) as i64;
                json!({"answers": [["t1", a.to_string()], ["t2", a.to_string()], ["t3", (a - 1).to_string()], ["t4", "forty-two"], ["t5", (a + (k as i64 % 2)).to_string()]]})
            }
            "graft" => {
                let (ds, ex, rows, n) = (pu("d_src")?, pu("extra")?, pu("rows")?, pu("anchors")?);
                json!({"d_src": ds, "d_dst": ds + ex, "rows": rows, "anchors": n, "seed": s % 1_000_000})
            }
            _ => return Err(bad("deep: unknown op")),
        };
        Ok(json!({"op": op, "in": v}))
    }
    fn verify(self, op: &str, input: &Value, output: &Value) -> Result<()> {
        if !self.ops().contains(&op) {
            return Err(bad("verify: op not served by this topic"));
        }
        verify_op(op, input, output)
    }
}

// -----------------------------------------------------------------------------
// The primitives behind each op
// -----------------------------------------------------------------------------

/// Runs one record op on the real primitive.
pub fn run_op(op: &str, v: &Value) -> Result<Value> {
    use crate::fourth_mode_domains as dm;
    match op {
        "blt" => {
            let t = text(v, "text")?;
            let thr = num(v, "threshold")? as f32;
            let mp = uint(v, "max_patch", 64)?;
            let p = dm::segment_blt_entropy_patches(t.as_bytes(), thr, mp);
            Ok(
                json!({"patches": p.iter().map(|x| json!({"len": x.bytes.len(), "entropy": x.boundary_entropy})).collect::<Vec<_>>(),
                      "bytes": t.len(), "sha256": hex::encode(Sha256::digest(p.iter().flat_map(|x| x.bytes.clone()).collect::<Vec<u8>>()))}),
            )
        }
        "coconut" => {
            let lat = fvec(v, "latent")?;
            let br = fvec(v, "branches")?;
            let (beam, depth) = (uint(v, "beam", 64)?, uint(v, "depth", 8)?);
            if lat.is_empty() || br.is_empty() || br.len() > 16 {
                return Err(bad("coconut: latent and 1..=16 branches"));
            }
            let mut f = vec![dm::CoconutLatentNode {
                node_id: 0,
                latent_vector: lat,
                value_score: 0.0,
                visits: 0,
            }];
            for _ in 0..depth {
                f = dm::step_coconut_latent_bfs(&f, &br, beam);
            }
            Ok(
                json!({"frontier": f.iter().map(|n| json!({"score": n.value_score, "visits": n.visits, "latent": n.latent_vector})).collect::<Vec<_>>()}),
            )
        }
        "titans" => {
            let dim = uint(v, "dim", 4096)?;
            let obs = fmat(v, "obs")?;
            let mut m = crate::fourth_mode::TitansMirasMemory::new(dim, num(v, "huber")? as f32);
            let s: Vec<f32> = obs.iter().map(|o| m.observe_and_memorize(o)).collect();
            Ok(
                json!({"surprises": s, "slots": m.memory_slots, "slot_sum": m.memory_slots.iter().sum::<f32>()}),
            )
        }
        "moneta" => {
            let dim = uint(v, "dim", 64)?;
            let (keys, vals) = (fmat(v, "keys")?, fmat(v, "values")?);
            if keys.is_empty() || keys.len() != vals.len() {
                return Err(bad("moneta: keys/values"));
            }
            let mut m = bb::MonetaMemory::new(
                dim,
                num(v, "p")? as f32,
                num(v, "q")? as f32,
                num(v, "lambda")? as f32,
                num(v, "lr")? as f32,
            )?;
            let mean_loss = |m: &bb::MonetaMemory| -> Result<f32> {
                Ok(keys
                    .iter()
                    .zip(&vals)
                    .map(|(k, x)| m.loss(k, x))
                    .collect::<Result<Vec<f32>>>()?
                    .iter()
                    .sum::<f32>()
                    / keys.len() as f32)
            };
            let before = mean_loss(&m)?;
            for _ in 0..uint(v, "epochs", 1000)? {
                for (k, x) in keys.iter().zip(&vals) {
                    m.memorize(k, x)?;
                }
            }
            Ok(
                json!({"loss_before": before, "loss_after": mean_loss(&m)?, "read0": m.read(&keys[0])?}),
            )
        }
        "ttt_mlp" => {
            let xs = fmat(v, "xs")?;
            let mut t = TttMlp::seeded(
                uint(v, "d", 256)?,
                uint(v, "hidden", 256)?,
                num(v, "lr")? as f32,
                uint(v, "seed", usize::MAX)? as u64,
            )?;
            let mut pass1 = Vec::new();
            let mut outs = Vec::new();
            for x in &xs {
                let (l, y) = t.step(x)?;
                pass1.push(l);
                outs.push(y);
            }
            let pass2: Vec<f32> = xs.iter().map(|x| t.loss(x)).collect();
            let mean = |a: &[f32]| a.iter().sum::<f32>() / a.len().max(1) as f32;
            Ok(
                json!({"pass1": pass1, "pass2": pass2, "mean1": mean(&pass1), "mean2": mean(&pass2), "last_out": outs.last()}),
            )
        }
        "gdn2" => {
            let dim = uint(v, "dim", 256)?;
            let (keys, vals) = (fmat(v, "keys")?, fmat(v, "values")?);
            if keys.is_empty()
                || keys.len() != vals.len()
                || keys.iter().chain(&vals).any(|r| r.len() != dim)
            {
                return Err(bad("gdn2: shapes"));
            }
            let mut st = dm::GatedDeltaNet2State::new(dim);
            for (k, x) in keys.iter().zip(&vals) {
                st.step(k, x, num(v, "beta")? as f32, num(v, "gamma")? as f32);
            }
            let kl = keys.last().ok_or_else(|| bad("gdn2: no keys"))?;
            let read: Vec<f32> = (0..dim)
                .map(|r| (0..dim).map(|c| st.state_matrix[r * dim + c] * kl[c]).sum())
                .collect();
            let err = max_abs_diff(&read, vals.last().ok_or_else(|| bad("gdn2: no values"))?);
            Ok(json!({"read_last": read, "recall_err": err, "state_norm": l2(&st.state_matrix)}))
        }
        "nsa" => {
            let gates = fvec(v, "gates")?;
            if gates.len() != 3 {
                return Err(bad("nsa: three gates"));
            }
            let cfg = bb::NsaConfig {
                block: uint(v, "block", 4096)?,
                top_blocks: uint(v, "top", 4096)?,
                window: uint(v, "window", 4096)?,
                gates: [gates[0], gates[1], gates[2]],
            };
            let o = bb::native_sparse_attention(
                &fvec(v, "q")?,
                &fmat(v, "keys")?,
                &fmat(v, "values")?,
                &cfg,
            )?;
            Ok(serde_json::to_value(o)?)
        }
        "mla" => {
            let l = bb::MlaLayer::seeded(
                uint(v, "d_model", 256)?,
                uint(v, "heads", 16)?,
                uint(v, "dh", 64)?,
                uint(v, "dc", 64)?,
                uint(v, "dr", 64)?,
                uint(v, "seed", usize::MAX)? as u64,
            )?;
            let cache: Vec<bb::MlaCacheEntry> = fmat(v, "hs")?
                .iter()
                .enumerate()
                .map(|(p, h)| l.cache(h, p))
                .collect::<Result<_>>()?;
            let out = l.attend_absorbed(
                uint(v, "head", 16)?,
                &fvec(v, "q_c")?,
                &fvec(v, "q_r")?,
                &cache,
            )?;
            Ok(
                json!({"out": out, "cache_ratio": l.cache_ratio(), "cached_floats_per_token": l.dc + l.dr}),
            )
        }
        "diff" => {
            let (a1, a2) = (fvec(v, "a1")?, fvec(v, "a2")?);
            if a1.len() != a2.len() {
                return Err(bad("diff: lengths"));
            }
            Ok(json!({"out": dm::differential_attention_step(&a1, &a2, num(v, "lambda")? as f32)}))
        }
        "cat" => {
            use nexus_ollama::safetensors_nx::{compile_ffn_to_cell_major, CellAllocationTable};
            let (dm_, dff, nn, grow) = (
                uint(v, "d_model", 1024)?,
                uint(v, "d_ff", 1024)?,
                uint(v, "neurons", 1024)?,
                uint(v, "grow", 64)?,
            );
            let seed = uint(v, "seed", usize::MAX)? as u64;
            let lin = text(v, "lineage")?;
            let q = |s: u64, n: usize| {
                seeded(s, n, 1.0)
                    .iter()
                    .map(|x| (x * 1.5).round().clamp(-1.0, 1.0))
                    .collect::<Vec<f32>>()
            };
            let cells = compile_ffn_to_cell_major(
                0,
                dm_,
                dff,
                nn,
                &q(seed, dff * dm_),
                &q(mix(seed, 1), dff * dm_),
                &q(mix(seed, 2), dm_ * dff),
                &lin,
                "MIT",
            )
            .map_err(|e| bad(format!("cat: {e}")))?;
            let mut t = CellAllocationTable::new(cells);
            let base: Vec<String> = t
                .cells
                .iter()
                .map(|c| hex::encode(c.merkle_leaf_sha256))
                .collect();
            for i in 0..grow {
                let parent = t
                    .cells
                    .last()
                    .map(|c| c.cell_id)
                    .ok_or_else(|| bad("cat: empty"))?;
                t.trigger_expert_mitosis(parent, 2.0 + i as f32, &lin)
                    .map_err(|e| bad(format!("cat: {e}")))?;
            }
            Ok(
                json!({"generation": t.generation, "base": base, "digests": t.cells.iter().map(|c| hex::encode(c.merkle_leaf_sha256)).collect::<Vec<_>>(),
                      "leaf_ok": t.cells.iter().all(|c| c.merkle_leaf_sha256 == c.compute_leaf_digest()),
                      "ids": t.cells.iter().map(|c| c.cell_id).collect::<Vec<_>>(), "root": hex::encode(nexus_ollama::safetensors_nx::compute_cells_merkle_root(&t.cells)), "events": t.growth_events.len()}),
            )
        }
        "mitosis" => Ok(serde_json::to_value(null_space_split(
            &fmat(v, "w")?,
            &fmat(v, "down")?,
            &fmat(v, "inputs")?,
            num(v, "threshold")? as f32,
        )?)?),
        "ledger" => {
            use crate::fourth_mode_growth::{ContentLedger, LedgerRow};
            let rows = get(v, "rows")?
                .as_array()
                .ok_or_else(|| bad("ledger: rows"))?;
            if rows.len() > MAX_ROWS {
                return Err(bad("ledger: too many rows"));
            }
            let mut l = ContentLedger::default();
            let (mut appended, mut refused) = (Vec::new(), Vec::new());
            for (i, r) in rows.iter().enumerate() {
                let (a, b, c) = (
                    get(r, "a")?.as_i64(),
                    get(r, "b")?.as_i64(),
                    get(r, "claimed")?.as_i64(),
                );
                let (Some(a), Some(b), Some(c)) = (a, b, c) else {
                    return Err(bad("ledger: a, b, claimed must be integers"));
                };
                // The verifier: the claimed sum must check (checked add, CWE-190). Only a
                // verified row gets a proof hash; the ledger refuses rows without one.
                if a.checked_add(b) != Some(c) {
                    refused.push(i);
                    continue;
                }
                let proof = hex::encode(Sha256::digest(format!("{a}+{b}={c}")));
                let tags = strs(r, "tags")?;
                let tr: Vec<&str> = tags.iter().map(String::as_str).collect();
                appended.push(l.append(LedgerRow::new(
                    &text(r, "input")?,
                    &["add"],
                    &proof,
                    num(r, "reward")? as f32,
                    &tr,
                ))?);
            }
            Ok(
                json!({"appended": appended, "refused": refused, "head": l.head(), "chain_ok": l.verify_chain().is_ok()}),
            )
        }
        "reflex" => {
            let mut rc = crate::fourth_mode_growth::ReflexCompiler::new(uint(
                v,
                "min_repeats",
                1000,
            )? as u32);
            let obs = get(v, "observations")?
                .as_array()
                .ok_or_else(|| bad("reflex: observations"))?;
            if obs.len() > MAX_ROWS {
                return Err(bad("reflex: too many observations"));
            }
            for o in obs {
                let (s, out, ok) = (
                    o.get(0).and_then(Value::as_str),
                    o.get(1).and_then(Value::as_str),
                    o.get(2).and_then(Value::as_bool),
                );
                let (Some(s), Some(out), Some(ok)) = (s, out, ok) else {
                    return Err(bad("reflex: observation is [sig, out, verified]"));
                };
                rc.observe(s, out, ok);
            }
            let answers: Vec<Value> = strs(v, "queries")?
                .iter()
                .map(|q| {
                    let (a, steps) = rc.answer(q, || (format!("slow:{q}"), 7));
                    json!({"sig": q, "answer": a, "steps": steps})
                })
                .collect();
            Ok(json!({"answers": answers, "reflexes": rc.reflexes.len()}))
        }
        "lion4" => {
            let n = uint(v, "n", 1 << 24)?;
            let budget = uint(v, "budget", LION_CEILING)?;
            let mut tr = Lion4BitTrainer::new(n, budget)?;
            let target = seeded(uint(v, "seed", usize::MAX)? as u64, n, 1.0);
            let mut w = vec![0f32; n];
            let loss = |w: &[f32]| {
                w.iter()
                    .zip(&target)
                    .map(|(a, b)| (a - b) * (a - b))
                    .sum::<f32>()
                    / n as f32
            };
            let first = loss(&w);
            let (lr, b1, b2, wd) = (
                num(v, "lr")? as f32,
                num(v, "beta1")? as f32,
                num(v, "beta2")? as f32,
                num(v, "wd")? as f32,
            );
            for _ in 0..uint(v, "steps", 100_000)? {
                let g: Vec<f32> = w
                    .iter()
                    .zip(&target)
                    .map(|(a, b)| 2.0 * (a - b) / n as f32)
                    .collect();
                tr.step(&mut w, &g, lr, b1, b2, wd)?;
            }
            Ok(
                json!({"loss_first": first, "loss_last": loss(&w), "footprint": Lion4BitTrainer::footprint(n), "momentum_bytes": tr.codes.len() + 4 * tr.scales.len(), "budget": budget}),
            )
        }
        "ollama_gguf" => ollama_gguf(v),
        "kmeans" => {
            let k = uint(v, "k", 16)?;
            if k == 0 {
                return Err(bad("kmeans: k >= 1"));
            }
            let ffn = planted_ffn(k, uint(v, "seed", usize::MAX)? as u64);
            let dec = crate::fourth_mode_iii_v_closure::balanced_kmeans_decompose(
                &ffn,
                k,
                uint(v, "iters", 1000)?,
                uint(v, "seed", usize::MAX)? as u64,
            )?;
            dec.validate()?;
            let x = fvec(v, "x")?;
            if x.len() != ffn.d {
                return Err(bad("kmeans: x width"));
            }
            let dense = ffn.forward(&x);
            let rel = |y: &[f32]| {
                (max_abs_diff(y, &dense) / dense.iter().fold(1e-6f32, |a, b| a.max(b.abs()))) as f64
            };
            // Purity: share of neurons whose cluster's majority planted group is their own.
            let mut pure = 0usize;
            for c in &dec.clusters {
                let mut cnt = vec![0usize; k];
                for &n in c {
                    cnt[(n * 7) % k] += 1;
                }
                pure += cnt.iter().max().copied().unwrap_or(0);
            }
            Ok(
                json!({"sizes": dec.clusters.iter().map(Vec::len).collect::<Vec<_>>(), "rel_err_all": rel(&dec.forward(&ffn, &x, k)),
                      "rel_err_top": rel(&dec.forward(&ffn, &x, uint(v, "top", 16)?)), "purity": pure as f64 / ffn.d_ff as f64, "cell_bytes": dec.cell_bytes}),
            )
        }
        "linearize" => {
            let (dk, dv) = (uint(v, "dk", 256)?, uint(v, "dv", 256)?);
            let (qs, ks, vs) = (fmat(v, "qs")?, fmat(v, "ks")?, fmat(v, "vs")?);
            if qs.is_empty() || qs.len() != ks.len() || ks.len() != vs.len() {
                return Err(bad("linearize: sequence lengths"));
            }
            let mut st = crate::fourth_mode_assimilation::LinearizedAttentionState::new(dk, dv);
            let mut outs = Vec::new();
            let mut err = 0f32;
            for t in 0..qs.len() {
                let o = st.step(&qs[t], &ks[t], &vs[t])?;
                err = err.max(max_abs_diff(
                    &o,
                    &crate::fourth_mode_assimilation::linearized_attention_parallel(
                        &qs[t],
                        &ks[..=t],
                        &vs[..=t],
                    ),
                ));
                outs.push(o);
            }
            Ok(json!({"outs": outs, "max_err": err, "state_floats": st.s.len() + st.z.len()}))
        }
        "harvest" => {
            use crate::fourth_mode_assimilation::{harvest_on_gap, HarvestOutcome};
            let logits = fmat(v, "logits")?;
            let answers = strs(v, "answers")?;
            if answers.len() != logits.len() {
                return Err(bad("harvest: one teacher answer per case"));
            }
            let mut budget = uint(v, "budget", 1_000_000)? as u32;
            let gap = num(v, "gap")? as f32;
            let mut outcomes = Vec::new();
            let mut archived = Vec::new();
            for (l, a) in logits.iter().zip(&answers) {
                let o = harvest_on_gap(
                    l,
                    gap,
                    &mut budget,
                    || a.clone(),
                    |x| x.parse::<i64>().is_ok(),
                );
                outcomes.push(match &o {
                    HarvestOutcome::StudentConfident => "confident",
                    HarvestOutcome::Harvested(_) => "harvested",
                    HarvestOutcome::Rejected => "rejected",
                    HarvestOutcome::BudgetExhausted => "exhausted",
                });
                if let HarvestOutcome::Harvested(x) = o {
                    archived.push(x);
                }
            }
            Ok(json!({"outcomes": outcomes, "budget_left": budget, "archived": archived}))
        }
        "consensus" => {
            let a = get(v, "answers")?
                .as_array()
                .ok_or_else(|| bad("consensus: answers"))?;
            if a.len() > MAX_ROWS {
                return Err(bad("consensus: too many answers"));
            }
            let pairs: Vec<(String, String)> = a
                .iter()
                .map(|p| {
                    match (
                        p.get(0).and_then(Value::as_str),
                        p.get(1).and_then(Value::as_str),
                    ) {
                        (Some(t), Some(x)) => Ok((t.to_string(), x.to_string())),
                        _ => Err(bad("consensus: [teacher, answer]")),
                    }
                })
                .collect::<Result<_>>()?;
            let r = crate::fourth_mode_assimilation::teacher_consensus(&pairs, |x| {
                x.parse::<i64>().is_ok()
            });
            Ok(
                json!({"winner": r.as_ref().map(|x| x.0.clone()), "agreeing": r.map(|x| x.1).unwrap_or_default()}),
            )
        }
        "graft" => graft(v),
        _ => Err(bad("deep: unknown op")),
    }
}

/// Planted SwiGLU FFN for the k-means topic: `k` latent experts; neuron `n` belongs to group
/// `(n * 7) % k` (interleaved, so clustering has to discover the groups) and reads mostly the
/// input dims `[4g, 4g + 4)`. `d = 4k`, `d_ff = 8k`.
pub fn planted_ffn(k: usize, seed: u64) -> crate::fourth_mode_iii_v_closure::SwigluFfn {
    let (d, dff) = (4 * k, 8 * k);
    let noise = seeded(seed, dff * d, 1.0);
    let mut wg = vec![0f32; dff * d];
    for n in 0..dff {
        let g = (n * 7) % k;
        for j in 0..d {
            wg[n * d + j] = if j / 4 == g {
                1.0 + 0.2 * noise[n * d + j]
            } else {
                0.05 * noise[n * d + j]
            };
        }
    }
    crate::fourth_mode_iii_v_closure::SwigluFfn {
        d,
        d_ff: dff,
        wg,
        wu: seeded(mix(seed, 1), dff * d, 1.0),
        wd: seeded(mix(seed, 2), d * dff, 1.0),
    }
}

fn gguf_tensors(v: &Value) -> Result<Vec<(String, Vec<usize>, Vec<f32>)>> {
    let ts = get(v, "tensors")?
        .as_array()
        .ok_or_else(|| bad("gguf: tensors"))?;
    if ts.is_empty() || ts.len() > 16 {
        return Err(bad("gguf: 1..=16 tensors"));
    }
    ts.iter()
        .map(|t| {
            let name = text(t, "name")?;
            // SECURITY: tensor names are a fixed safe alphabet (they end up in an index file; CWE-20).
            if name.is_empty()
                || name.len() > 64
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
            {
                return Err(bad("gguf: tensor name"));
            }
            let (r, c) = (uint(t, "rows", 256)?, uint(t, "cols", 256)?);
            Ok((
                name,
                vec![r, c],
                seeded(uint(t, "seed", usize::MAX)? as u64, r * c, 1.0),
            ))
        })
        .collect()
}

/// V 0: writes a real Ollama store (manifest + `blobs/sha256-<hex>`) holding a GGUF v2/v3 model,
/// re-verifies every blob digest with `discover_and_verify_ollama` (optionally after tampering
/// with the blob), then streams the verified blob through the GGUF -> ternary push transcoder in
/// `chunk`-byte pieces.
fn ollama_gguf(v: &Value) -> Result<Value> {
    use crate::fourth_mode_iii_v_closure::{PushTranscoder, StreamFormat};
    let version = uint(v, "version", 3)? as u32;
    let tensors = gguf_tensors(v)?;
    let (chunk, cell) = (uint(v, "chunk", 1 << 20)?.max(1), uint(v, "cell", 4096)?);
    let tamper = get(v, "tamper")?
        .as_bool()
        .ok_or_else(|| bad("tamper must be a bool"))?;
    let gguf = write_gguf_f32(version, &tensors)?;
    let digest = hex::encode(Sha256::digest(&gguf));
    let dir = crate::fourth_mode_assimilation::scratch("deep-ollama")?;
    let res = (|| -> Result<Value> {
        let blob = dir.join("blobs").join(format!("sha256-{digest}"));
        let mdir = dir
            .join("manifests")
            .join("registry.ollama.ai")
            .join("library")
            .join("nexus-deep");
        std::fs::create_dir_all(blob.parent().ok_or_else(|| bad("blob path"))?)?;
        std::fs::create_dir_all(&mdir)?;
        let mut stored = gguf.clone();
        if tamper {
            let i = stored.len() - 5;
            stored[i] ^= 0x40;
        }
        std::fs::write(&blob, &stored)?;
        let manifest = json!({"schemaVersion": 2, "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
                              "layers": [{"mediaType": nexus_ollama::ollama::MEDIA_TYPE_MODEL, "digest": format!("sha256:{digest}"), "size": gguf.len()}]});
        std::fs::write(mdir.join("latest"), serde_json::to_vec(&manifest)?)?;
        let (ok, badl) = crate::fourth_mode_assimilation::discover_and_verify_ollama(&dir)?;
        if ok.is_empty() {
            return Ok(json!({"verified": false, "refused": badl, "digest": digest}));
        }
        let bytes = std::fs::read(&blob)?;
        let mut tc = PushTranscoder::new(StreamFormat::Gguf, Vec::new(), cell, 1 << 20)?;
        for c in bytes.chunks(chunk) {
            tc.feed(c)?;
        }
        let (out, rep) = tc.finish()?;
        Ok(
            json!({"verified": true, "digest": digest, "version": version, "report": rep, "ternary_sha256": hex::encode(Sha256::digest(&out))}),
        )
    })();
    let _ = std::fs::remove_dir_all(&dir);
    res
}

/// V 4: builds paired anchors for a donor (`d_src`) and receiver (`d_dst`) architecture related by
/// an unknown linear map, bridges them with `subspace_graft`, grafts the bridged donor tensor into
/// a receiver checkpoint with `graft_chimera`, and measures transfer on fresh probes.
fn graft(v: &Value) -> Result<Value> {
    use crate::fourth_mode_assimilation::{graft_chimera, Checkpoint};
    let (ds, dd, rows, n) = (
        uint(v, "d_src", 64)?,
        uint(v, "d_dst", 64)?,
        uint(v, "rows", 64)?,
        uint(v, "anchors", 256)?,
    );
    let seed = uint(v, "seed", usize::MAX)? as u64;
    if ds == 0 || dd < ds || rows == 0 || n < dd {
        return Err(bad("graft: need d_dst >= d_src and at least d_dst anchors"));
    }
    let m = seeded(mix(seed, 1), ds * dd, 1.0); // hidden map, row vector a_dst = a_src M
    let to_dst = |x: &[f32]| -> Vec<f32> {
        (0..dd)
            .map(|j| (0..ds).map(|i| x[i] * m[i * dd + j]).sum())
            .collect()
    };
    let a_src: Vec<Vec<f32>> = (0..n)
        .map(|t| seeded(mix(seed, 100 + t as u64), ds, 1.0))
        .collect();
    let a_dst: Vec<Vec<f32>> = a_src.iter().map(|x| to_dst(x)).collect();
    let w: Vec<Vec<f32>> = (0..rows)
        .map(|r| seeded(mix(seed, 500 + r as u64), ds, 1.0))
        .collect();
    let (_, wg, resid) = subspace_graft(&a_src, &a_dst, &w, 1e-9)?;
    let flat = |m: &[Vec<f32>]| m.iter().flatten().copied().collect::<Vec<f32>>();
    let donor = Checkpoint {
        id: "donor".into(),
        hidden: ds,
        tensors: [("proj".to_string(), (vec![rows, ds], flat(&w)))]
            .into_iter()
            .collect(),
    };
    let receiver = Checkpoint {
        id: "receiver".into(),
        hidden: dd,
        tensors: [
            ("proj".to_string(), (vec![rows, dd], vec![0.0; rows * dd])),
            ("norm".to_string(), (vec![dd], vec![1.0; dd])),
        ]
        .into_iter()
        .collect(),
    };
    // Without the bridge the graft is refused (hidden sizes differ).
    let naive_refused = ds != dd
        && graft_chimera(&[receiver.clone(), donor], &[("proj", "donor", "proj")]).is_err();
    let bridged = Checkpoint {
        id: "donor-bridged".into(),
        hidden: dd,
        tensors: [("proj".to_string(), (vec![rows, dd], flat(&wg)))]
            .into_iter()
            .collect(),
    };
    let ch = graft_chimera(
        &[receiver, bridged],
        &[
            ("proj", "donor-bridged", "proj"),
            ("norm", "receiver", "norm"),
        ],
    )?;
    let (gp, gw) = ch
        .tensors
        .get("proj")
        .ok_or_else(|| bad("graft: proj missing"))?;
    let mut err = 0f32;
    let mut scale = 1e-6f32;
    for t in 0..8u64 {
        let xs = seeded(mix(seed, 900 + t), ds, 1.0);
        let xd = to_dst(&xs);
        for (r, row) in w.iter().enumerate() {
            let want: f32 = row.iter().zip(&xs).map(|(a, b)| a * b).sum();
            let got: f32 = (0..dd).map(|j| gw[r * dd + j] * xd[j]).sum();
            err = err.max((want - got).abs());
            scale = scale.max(want.abs());
        }
    }
    let ser = serde_json::to_vec(&ch.tensors)?;
    Ok(
        json!({"anchor_mse": resid, "transfer_rel_err": err / scale, "shape": gp, "provenance": ch.provenance, "naive_refused": naive_refused, "chimera_sha256": hex::encode(Sha256::digest(ser))}),
    )
}

// -----------------------------------------------------------------------------
// Independent output checks
// -----------------------------------------------------------------------------

/// Re-derives each output and checks the topic invariant (used by the deep tests on every record).
pub fn verify_op(op: &str, v: &Value, o: &Value) -> Result<()> {
    let again = crate::fourth_mode_world_swe_profiles::canonical_floats(run_op(op, v)?);
    if crate::fourth_mode_world_swe_profiles::canonical_floats(o.clone()) != again {
        return Err(bad(format!("{op}: output is not reproducible")));
    }
    let fail = |m: String| Err(bad(format!("{op}: {m}")));
    match op {
        "blt" => {
            // Independent re-implementation of the surprise-bounded patching rule.
            let t = text(v, "text")?;
            let (thr, cap) = (
                num(v, "threshold")? as f32,
                uint(v, "max_patch", 64)?.clamp(1, 64),
            );
            let (mut counts, mut total, mut cur, mut lens) =
                ([0u32; 256], 0u32, 0usize, Vec::new());
            for &b in t.as_bytes() {
                counts[b as usize] += 1;
                total += 1;
                cur += 1;
                let s = -(counts[b as usize] as f32 / total as f32).log2();
                if (s >= thr && cur >= 2) || cur >= cap {
                    lens.push(cur);
                    cur = 0;
                }
            }
            if cur > 0 {
                lens.push(cur);
            }
            let got: Vec<u64> = o["patches"]
                .as_array()
                .map(|a| a.iter().filter_map(|p| p["len"].as_u64()).collect())
                .unwrap_or_default();
            if got != lens.iter().map(|x| *x as u64).collect::<Vec<_>>()
                || o["sha256"] != hex::encode(Sha256::digest(t.as_bytes()))
            {
                return fail("patches do not re-derive or do not cover the input".into());
            }
        }
        "coconut" => {
            let f = o["frontier"]
                .as_array()
                .ok_or_else(|| bad("coconut: frontier"))?;
            let sc: Vec<f64> = f.iter().filter_map(|n| n["score"].as_f64()).collect();
            let lat_ok = f.iter().all(|n| {
                n["latent"]
                    .as_array()
                    .is_some_and(|a| a.iter().all(|x| x.as_f64().is_some_and(|x| x.abs() < 1.0)))
            });
            if f.is_empty()
                || f.len() > uint(v, "beam", 64)?.max(1)
                || sc.windows(2).any(|w| w[0] < w[1])
                || !lat_ok
            {
                return fail("frontier exceeds the beam, is unsorted or leaves (-1, 1)".into());
            }
        }
        "titans" => {
            let s = out_f32(o, "slot_sum")?;
            let nonneg = o["slots"]
                .as_array()
                .is_some_and(|a| a.iter().all(|x| x.as_f64().is_some_and(|x| x >= 0.0)));
            if (s - 1.0).abs() > 1e-4 || !nonneg {
                return fail(format!("memory left the MEMORA simplex (sum {s})"));
            }
        }
        "moneta" => {
            if out_f32(o, "loss_after")? >= out_f32(o, "loss_before")? {
                return fail("memorising did not lower the associative loss".into());
            }
        }
        "ttt_mlp" => {
            if out_f32(o, "mean2")? >= out_f32(o, "mean1")? {
                return fail("inner-loop training did not lower the reconstruction loss".into());
            }
            // Finite-difference check of the analytic gradient on the record's own layer.
            let t = TttMlp::seeded(
                uint(v, "d", 256)?,
                uint(v, "hidden", 256)?,
                num(v, "lr")? as f32,
                uint(v, "seed", usize::MAX)? as u64,
            )?;
            let x = fmat(v, "xs")?
                .into_iter()
                .next()
                .ok_or_else(|| bad("ttt: no tokens"))?;
            let (g1, g2) = t.grad(&x);
            for (which, idx) in [(1, 0usize), (1, g1.len() / 2), (2, 0), (2, g2.len() - 1)] {
                let (mut a, mut b) = (t.clone(), t.clone());
                let h = 1e-3f32;
                if which == 1 {
                    a.w1[idx] += h;
                    b.w1[idx] -= h;
                } else {
                    a.w2[idx] += h;
                    b.w2[idx] -= h;
                }
                let num_g = (a.loss(&x) - b.loss(&x)) / (2.0 * h);
                let an = if which == 1 { g1[idx] } else { g2[idx] };
                if (num_g - an).abs() > 2e-2 * an.abs().max(1.0) {
                    return fail(format!(
                        "gradient check failed: numeric {num_g} vs analytic {an}"
                    ));
                }
            }
        }
        "gdn2" => {
            if num(v, "beta")? == 1.0 && num(v, "gamma")? == 1.0 && out_f32(o, "recall_err")? > 1e-4
            {
                return fail("delta rule with unit gates did not recall the last value".into());
            }
        }
        "nsa" => {
            // With every block selected, a window over every token and only the selected branch
            // gated on, NSA must equal full attention.
            let (q, keys, vals) = (fvec(v, "q")?, fmat(v, "keys")?, fmat(v, "values")?);
            let n = keys.len();
            let full = bb::full_attention(&q, &keys, &vals)?;
            let cover = bb::NsaConfig {
                block: uint(v, "block", 4096)?,
                top_blocks: n,
                window: n,
                gates: [0.0, 1.0, 0.0],
            };
            if max_abs_diff(
                &bb::native_sparse_attention(&q, &keys, &vals, &cover)?.out,
                &full,
            ) > 1e-5
            {
                return fail("full-coverage NSA differs from full attention".into());
            }
            let block = uint(v, "block", 4096)?;
            let nb = n.div_ceil(block);
            let sel = o["selected_blocks"]
                .as_array()
                .map(|a| a.len())
                .unwrap_or(0);
            if sel != uint(v, "top", 4096)?.max(1).min(nb) {
                return fail("wrong number of selected blocks".into());
            }
        }
        "mla" => {
            // Expanded (non-absorbed) reference: decompress per-head K and V from the latent.
            let l = bb::MlaLayer::seeded(
                uint(v, "d_model", 256)?,
                uint(v, "heads", 16)?,
                uint(v, "dh", 64)?,
                uint(v, "dc", 64)?,
                uint(v, "dr", 64)?,
                uint(v, "seed", usize::MAX)? as u64,
            )?;
            let hd = uint(v, "head", 16)?;
            let (qc, qr) = (fvec(v, "q_c")?, fvec(v, "q_r")?);
            let up = |w: &[f32], c: &[f32]| -> Vec<f32> {
                (0..l.dh)
                    .map(|r| {
                        (0..l.dc)
                            .map(|j| w[hd * l.dh * l.dc + r * l.dc + j] * c[j])
                            .sum()
                    })
                    .collect()
            };
            let cache: Vec<bb::MlaCacheEntry> = fmat(v, "hs")?
                .iter()
                .enumerate()
                .map(|(p, h)| l.cache(h, p))
                .collect::<Result<_>>()?;
            let scale = 1.0 / ((l.dh + l.dr) as f32).sqrt();
            let scores: Vec<f32> = cache
                .iter()
                .map(|e| (bb::dot(&qc, &up(&l.w_uk, &e.c)) + bb::dot(&qr, &e.k_rope)) * scale)
                .collect();
            let p = bb::softmax(&scores);
            let mut want = vec![0f32; l.dh];
            for (pi, e) in p.iter().zip(&cache) {
                for (a, x) in want.iter_mut().zip(up(&l.w_uv, &e.c)) {
                    *a += pi * x;
                }
            }
            if max_abs_diff(&fvec_of(&o["out"], "out")?, &want) > 1e-4
                || out_f32(o, "cache_ratio")? <= 1.0
            {
                return fail(
                    "absorbed MLA differs from the expanded form or caches no less".into(),
                );
            }
        }
        "diff" => {
            let (a1, a2, lam) = (fvec(v, "a1")?, fvec(v, "a2")?, num(v, "lambda")? as f32);
            let want: Vec<f32> = a1.iter().zip(&a2).map(|(x, y)| x - lam * y).collect();
            if max_abs_diff(&fvec_of(&o["out"], "out")?, &want) > 1e-6 {
                return fail("differential map is not A1 - lambda A2".into());
            }
        }
        "cat" => {
            let base = o["base"].as_array().ok_or_else(|| bad("cat: base"))?;
            let dg = o["digests"].as_array().ok_or_else(|| bad("cat: digests"))?;
            let grow = uint(v, "grow", 64)?;
            let ids: Vec<u64> = o["ids"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_u64).collect())
                .unwrap_or_default();
            let unique = ids.iter().collect::<std::collections::BTreeSet<_>>().len() == ids.len();
            if dg.len() != base.len() + grow
                || dg[..base.len()] != base[..]
                || o["generation"].as_u64() != Some(grow as u64)
                || o["leaf_ok"] != true
                || !unique
            {
                return fail(
                    "growth was not append-only (base cells changed, ids reused or digests broken)"
                        .into(),
                );
            }
        }
        "mitosis" => {
            let r: SplitReport = serde_json::from_value(o.clone())?;
            let thr = num(v, "threshold")? as f32;
            for (ci, row) in r.w.iter().enumerate().skip(r.parents) {
                if (l2(row) - 1.0).abs() > 1e-4
                    || r.w[..ci].iter().any(|p| bb::dot(p, row).abs() > 1e-4)
                {
                    return fail(format!(
                        "child row {ci} is not a unit vector in the null space of earlier rows"
                    ));
                }
            }
            let expected: Vec<usize> = r
                .surprises
                .iter()
                .enumerate()
                .filter(|(_, s)| **s > thr)
                .map(|(i, _)| i)
                .collect();
            if r.splits.iter().any(|i| !expected.contains(i))
                || r.birth_output_delta > 1e-5
                || r.w.len() != r.parents + r.splits.len()
            {
                return fail(
                    "splits not surprise-driven or the expert's output changed at birth".into(),
                );
            }
        }
        "ledger" => {
            let rows = get(v, "rows")?
                .as_array()
                .ok_or_else(|| bad("ledger: rows"))?;
            let wrong: Vec<u64> = rows
                .iter()
                .enumerate()
                .filter(|(_, r)| {
                    r["a"].as_i64().zip(r["b"].as_i64()).map(|(a, b)| a + b)
                        != r["claimed"].as_i64()
                })
                .map(|(i, _)| i as u64)
                .collect();
            let refused: Vec<u64> = o["refused"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_u64).collect())
                .unwrap_or_default();
            if refused != wrong
                || o["chain_ok"] != true
                || o["appended"].as_array().map(|a| a.len()) != Some(rows.len() - wrong.len())
            {
                return fail(
                    "verifier gate let a wrong row in, refused a right one, or broke the chain"
                        .into(),
                );
            }
        }
        "reflex" => {
            // Independent count: last run of identical verified outputs per signature.
            let mr = (uint(v, "min_repeats", 1000)? as u32).max(2);
            let mut seen: BTreeMap<String, (String, u32)> = BTreeMap::new();
            for ob in get(v, "observations")?.as_array().into_iter().flatten() {
                if ob[2] != true {
                    continue;
                }
                let (s, out) = (ob[0].as_str().unwrap_or(""), ob[1].as_str().unwrap_or(""));
                let e = seen.entry(s.to_string()).or_insert((out.to_string(), 0));
                if e.0 != out {
                    *e = (out.to_string(), 0);
                }
                e.1 += 1;
            }
            for a in o["answers"].as_array().into_iter().flatten() {
                let sig = a["sig"].as_str().unwrap_or("");
                let want_fast = seen.get(sig).is_some_and(|e| e.1 >= mr);
                let fast = a["steps"] == 1;
                if fast != want_fast || (fast && a["answer"] != seen[sig].0.as_str()) {
                    return fail(format!("signature {sig} answered on the wrong path"));
                }
            }
        }
        "lion4" => {
            let n = uint(v, "n", 1 << 24)?;
            if out_f32(o, "loss_last")? >= out_f32(o, "loss_first")?
                || o["momentum_bytes"].as_u64() != Some(Lion4BitTrainer::momentum_bytes(n) as u64)
                || out_f32(o, "footprint")? > LION_CEILING as f64
            {
                return fail(
                    "4-bit Lion did not train, or momentum/footprint are not as specified".into(),
                );
            }
            // A cell that would need more than 64 MiB is refused before allocation.
            if Lion4BitTrainer::new(8 << 20, LION_CEILING).is_ok() {
                return fail("an over-ceiling cell was accepted".into());
            }
        }
        "ollama_gguf" => {
            let tamper = v["tamper"] == true;
            if tamper {
                if o["verified"] != false || o.get("report").is_some() {
                    return fail("a tampered blob was transcoded".into());
                }
            } else {
                let ts = gguf_tensors(v)?;
                let gg = write_gguf_f32(uint(v, "version", 3)? as u32, &ts)?;
                let rep = &o["report"];
                let cell = uint(v, "cell", 4096)?;
                let shapes_ok = rep["tensors"].as_array().is_some_and(|a| {
                    a.len() == ts.len()
                        && a.iter().zip(&ts).all(|(t, (name, sh, d))| {
                            t["name"] == name.as_str()
                                && t["shape"] == json!(sh)
                                && t["cells"].as_u64() == Some(d.len().div_ceil(cell) as u64)
                        })
                });
                let max_t = ts.iter().map(|t| 4 * t.2.len()).max().unwrap_or(0);
                let chunk = uint(v, "chunk", 1 << 20)?;
                if o["verified"] != true
                    || rep["bytes_in"].as_u64() != Some(gg.len() as u64)
                    || rep["input_sha256"] != hex::encode(Sha256::digest(&gg))
                    || !shapes_ok
                    || rep["peak_buffered_bytes"].as_u64().unwrap_or(u64::MAX) as usize
                        > gg.len().min(1024 + max_t + chunk + 64)
                {
                    return fail("transcode report does not match the blob".into());
                }
            }
        }
        "kmeans" => {
            let k = uint(v, "k", 16)?;
            let sizes: Vec<u64> = o["sizes"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_u64).collect())
                .unwrap_or_default();
            if sizes.len() != k
                || sizes.iter().any(|s| *s as usize != 8)
                || out_f32(o, "rel_err_all")? > 1e-4
                || out_f32(o, "purity")? < 0.75
            {
                return fail("clusters unbalanced, routed-all forward differs from dense, or planted experts not found".into());
            }
        }
        "linearize" => {
            let (dk, dv) = (uint(v, "dk", 256)?, uint(v, "dv", 256)?);
            if out_f32(o, "max_err")? > 1e-4
                || o["state_floats"].as_u64() != Some(((dk + 1) * dv + dk + 1) as u64)
            {
                return fail(
                    "recurrent form differs from the parallel form or its state grows".into(),
                );
            }
        }
        "harvest" => {
            let (gap, mut budget) = (num(v, "gap")? as f32, uint(v, "budget", 1_000_000)?);
            let answers = strs(v, "answers")?;
            let mut want = Vec::new();
            for (l, a) in fmat(v, "logits")?.iter().zip(&answers) {
                let p = bb::softmax(l);
                let h: f32 = -p
                    .iter()
                    .filter(|x| **x > 0.0)
                    .map(|x| x * x.ln())
                    .sum::<f32>();
                want.push(if h <= gap {
                    "confident"
                } else if budget == 0 {
                    "exhausted"
                } else {
                    budget -= 1;
                    if a.parse::<i64>().is_ok() {
                        "harvested"
                    } else {
                        "rejected"
                    }
                });
            }
            if o["outcomes"] != json!(want) || o["budget_left"].as_u64() != Some(budget as u64) {
                return fail("harvest decisions do not re-derive".into());
            }
        }
        "consensus" => {
            let mut cnt: BTreeMap<String, usize> = BTreeMap::new();
            for p in get(v, "answers")?.as_array().into_iter().flatten() {
                if let Some(x) = p[1].as_str().filter(|x| x.parse::<i64>().is_ok()) {
                    *cnt.entry(x.to_string()).or_default() += 1;
                }
            }
            // Plurality among verified answers; a tie for first place gives no winner.
            let mut by: Vec<(&String, &usize)> = cnt.iter().collect();
            by.sort_by(|a, b| b.1.cmp(a.1));
            let win = match by.as_slice() {
                [] => None,
                [one] => Some(one.0.clone()),
                [a, b, ..] if a.1 > b.1 => Some(a.0.clone()),
                _ => None,
            };
            if o["winner"] != json!(win) {
                return fail(
                    "consensus winner is not the untied plurality of verified answers".into(),
                );
            }
        }
        "graft" => {
            if out_f32(o, "transfer_rel_err")? > 1e-3
                || o["provenance"]["proj"] != "donor-bridged:proj"
                || o["naive_refused"] != (uint(v, "d_src", 64)? != uint(v, "d_dst", 64)?)
            {
                return fail(
                    "bridged graft does not transfer the donor's function or provenance is wrong"
                        .into(),
                );
            }
        }
        _ => return fail("unknown op".into()),
    }
    Ok(())
}
