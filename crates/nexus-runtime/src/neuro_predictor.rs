// =============================================================================
// File: crates/nexus-runtime/src/neuro_predictor.rs
// Purpose: Neuro-Synaptic plan task NNS-5 (docs/roadmap/NEURO-SYNAPTIC-PLAN.md): predictor-based neuron skipping
//          for dense FFNs, in the spirit of Deja Vu (2023) contextual sparsity. A cheap low-rank copy of `gate_proj`
//          and `up_proj` predicts which FFN neurons (rows) will matter for the current token; the engine then computes
//          only those rows of `gate_proj` / `up_proj` exactly, and `down_proj` reads only the same rows of its
//          input-major copy. Unlike `sffn` (NNS-1b), which sparsifies the FFN *input*, this skips whole *neurons*, and
//          the row-major Q8_0 weights can skip rows without any copy.
//          The predictor is training-free: a rank-r factorisation W ~= Q (Q^T W) from a seeded randomised range
//          finder with one power iteration (Halko, Martinsson and Tropp, 2011). It is built from the loaded weights the
//          first time a layer runs with the `pred=<keep>` gate on.
// Inputs/Outputs: f32 weights decoded from the verified, loaded `.nexus` file; f32 activations from the engine
//                 (in-process, trusted). Outputs scores, selected row indices and exact row dot products.
// Trust Boundaries: none crossed here; model bytes were validated by the loader and every kernel call re-checks
//                   lengths.
// Security Controls:
//   - CWE-190 / CWE-400: every size is computed with checked arithmetic; the rank is a small constant; the engine
//     keeps all predictors of one model under `MAX_PREDICTOR_CACHE_BYTES` and runs dense past it.
//   - CWE-125: row indices are checked against the row count before any slice; Q8_0 rows go through the kernel's own
//     length checks.
//   - CWE-362: threads write disjoint output chunks only.
//   - NNS-SR-1: only used when the `pred=<keep>` gate is explicitly turned on; off by default.
//   - The random projection uses a fixed-seed xorshift generator. It is NOT a security primitive (no secret, no
//     unpredictability needed); a fixed seed makes the predictor, and so the model's output, reproducible.
// Dependencies: `nexus-ternary-kernels` (Q8_0 row kernel, already a dependency); no new crates.
// =============================================================================

use nexus_ternary_kernels::matvec_q8_0;

use crate::error::{Result, RuntimeError};

/// Rank of the low-rank predictor. 64 keeps the predictor at about 6 to 13 % of the gate/up cost on the models
/// measured (see plan section 7.11) while ranking neurons well enough to be useful.
pub const PRED_RANK: usize = 64;

/// Most bytes all predictors of one engine may hold together (CWE-400). A 4B-class dense model needs about 0.2 GiB.
pub const MAX_PREDICTOR_CACHE_BYTES: usize = 1 << 30;

/// Largest weight matrix (elements) this module factorises, so a huge model cannot exhaust RAM by accident.
pub const MAX_PREDICTOR_ELEMS: usize = 1 << 31;

/// A rank-`r` approximation `W ~= Q B` of an `m x n` matrix: `Q` is `m x r` with orthonormal columns, `B = Q^T W`.
#[derive(Debug)]
pub struct LowRank {
    m: usize,
    n: usize,
    r: usize,
    /// `m x r`, row-major.
    q: Vec<f32>,
    /// `r x n`, row-major.
    b: Vec<f32>,
}

/// Small deterministic generator for the random projection (xorshift64*). Not for security use (see file header).
struct XorShift(u64);

impl XorShift {
    fn next_f32(&mut self) -> f32 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        let v = self.0.wrapping_mul(0x2545_F491_4F6C_DD1D);
        // Uniform in [-1, 1): enough for a range finder (Gaussian is not required for a good subspace).
        ((v >> 40) as f32 / (1u64 << 24) as f32) * 2.0 - 1.0
    }
}

/// Orthonormalises the `r` columns of the `m x r` row-major matrix `y` in place (modified Gram-Schmidt, run twice
/// for numerical stability). A column that collapses to zero is left as zero (it then contributes nothing).
fn orthonormalise(y: &mut [f32], m: usize, r: usize) {
    for _pass in 0..2 {
        for j in 0..r {
            for k in 0..j {
                let mut dot = 0.0f64;
                for i in 0..m {
                    dot += f64::from(y[i * r + j]) * f64::from(y[i * r + k]);
                }
                let dot = dot as f32;
                for i in 0..m {
                    y[i * r + j] -= dot * y[i * r + k];
                }
            }
            let norm = (0..m)
                .map(|i| f64::from(y[i * r + j]).powi(2))
                .sum::<f64>()
                .sqrt() as f32;
            let inv = if norm > 1e-20 { 1.0 / norm } else { 0.0 };
            for i in 0..m {
                y[i * r + j] *= inv;
            }
        }
    }
}

impl LowRank {
    /// Factorises the `m x n` row-major matrix `w` at rank `r` (clamped to `min(m, n)`), with a fixed `seed`.
    ///
    /// # Errors
    /// Zero sizes, a length that does not match `m * n`, more than [`MAX_PREDICTOR_ELEMS`] elements, or a non-finite
    /// weight.
    ///
    /// # Security
    /// Checked sizes before allocation (CWE-190, CWE-400); non-finite weights refused so a corrupt model cannot make
    /// the predictor produce NaN scores (CWE-20).
    pub fn build(w: &[f32], m: usize, n: usize, r: usize, seed: u64) -> Result<Self> {
        let elems = m
            .checked_mul(n)
            .filter(|&e| e > 0 && e <= MAX_PREDICTOR_ELEMS)
            .ok_or_else(|| RuntimeError::Format("predictor: matrix size out of range".into()))?;
        if w.len() != elems {
            return Err(RuntimeError::Format(
                "predictor: weight length mismatch".into(),
            ));
        }
        if w.iter().any(|v| !v.is_finite()) {
            return Err(RuntimeError::Format("predictor: non-finite weight".into()));
        }
        let r = r.clamp(1, m.min(n));
        // Omega: n x r random test matrix.
        let mut rng = XorShift(seed | 1);
        let omega: Vec<f32> = (0..n * r).map(|_| rng.next_f32()).collect();
        // Y = W Omega (m x r).
        let mut y = vec![0.0f32; m * r];
        for i in 0..m {
            let row = &w[i * n..(i + 1) * n];
            let yi = &mut y[i * r..(i + 1) * r];
            for (c, &wv) in row.iter().enumerate() {
                if wv != 0.0 {
                    let om = &omega[c * r..(c + 1) * r];
                    for (a, &o) in yi.iter_mut().zip(om) {
                        *a += wv * o;
                    }
                }
            }
        }
        orthonormalise(&mut y, m, r);
        // One power iteration: Z = W^T Y (n x r), Y = W Z, re-orthonormalise. Sharpens the leading subspace.
        let mut z = vec![0.0f32; n * r];
        for i in 0..m {
            let row = &w[i * n..(i + 1) * n];
            let yi = &y[i * r..(i + 1) * r];
            for (c, &wv) in row.iter().enumerate() {
                let zc = &mut z[c * r..(c + 1) * r];
                for (a, &q) in zc.iter_mut().zip(yi) {
                    *a += wv * q;
                }
            }
        }
        orthonormalise(&mut z, n, r);
        y.iter_mut().for_each(|v| *v = 0.0);
        for i in 0..m {
            let row = &w[i * n..(i + 1) * n];
            let yi = &mut y[i * r..(i + 1) * r];
            for (c, &wv) in row.iter().enumerate() {
                let zc = &z[c * r..(c + 1) * r];
                for (a, &q) in yi.iter_mut().zip(zc) {
                    *a += wv * q;
                }
            }
        }
        orthonormalise(&mut y, m, r);
        // B = Q^T W (r x n).
        let mut b = vec![0.0f32; r * n];
        for i in 0..m {
            let row = &w[i * n..(i + 1) * n];
            let qi = &y[i * r..(i + 1) * r];
            for (k, &qv) in qi.iter().enumerate() {
                if qv != 0.0 {
                    let bk = &mut b[k * n..(k + 1) * n];
                    for (a, &wv) in bk.iter_mut().zip(row) {
                        *a += qv * wv;
                    }
                }
            }
        }
        Ok(Self { m, n, r, q: y, b })
    }

    /// Heap bytes held.
    pub fn bytes(&self) -> usize {
        (self.q.len() + self.b.len()) * std::mem::size_of::<f32>()
    }

    /// Approximates `W x` into `out` (length `m`).
    ///
    /// # Errors
    /// Length mismatch (CWE-125).
    pub fn apply(&self, x: &[f32], out: &mut [f32]) -> Result<()> {
        if x.len() != self.n || out.len() != self.m {
            return Err(RuntimeError::Format(
                "predictor: input or output length mismatch".into(),
            ));
        }
        let t: Vec<f32> = self
            .b
            .chunks_exact(self.n)
            .map(|bk| bk.iter().zip(x).map(|(a, b)| a * b).sum())
            .collect();
        for (o, qi) in out.iter_mut().zip(self.q.chunks_exact(self.r)) {
            *o = qi.iter().zip(&t).map(|(a, b)| a * b).sum();
        }
        Ok(())
    }
}

/// Predictor for one dense FFN layer: low-rank copies of `gate_proj` and `up_proj`.
#[derive(Debug)]
pub struct FfnPredictor {
    gate: LowRank,
    up: LowRank,
}

impl FfnPredictor {
    /// Builds both factorisations (`inter x hidden` each). `seed` should differ per layer.
    ///
    /// # Errors
    /// See [`LowRank::build`]; the two matrices must have the same shape.
    pub fn build(gate: &[f32], up: &[f32], inter: usize, hidden: usize, seed: u64) -> Result<Self> {
        Ok(Self {
            gate: LowRank::build(gate, inter, hidden, PRED_RANK, seed)?,
            up: LowRank::build(up, inter, hidden, PRED_RANK, seed.wrapping_add(0x9E37_79B9))?,
        })
    }

    /// Heap bytes held.
    pub fn bytes(&self) -> usize {
        self.gate.bytes() + self.up.bytes()
    }

    /// Predicted magnitude of each FFN neuron's output, `|act(g~) * u~|`, where `act` is SiLU (or tanh-GELU when
    /// `gelu` is true) and `g~`, `u~` are the low-rank estimates.
    pub fn scores(&self, x: &[f32], gelu: bool) -> Result<Vec<f32>> {
        let mut g = vec![0.0f32; self.gate.m];
        let mut u = vec![0.0f32; self.up.m];
        self.gate.apply(x, &mut g)?;
        self.up.apply(x, &mut u)?;
        Ok(g.iter()
            .zip(&u)
            .map(|(&a, &b)| {
                let act = if gelu {
                    0.5 * a * (1.0 + (0.797_884_6 * (a + 0.044_715 * a * a * a)).tanh())
                } else {
                    a / (1.0 + (-a).exp())
                };
                let s = (act * b).abs();
                if s.is_finite() {
                    s
                } else {
                    0.0
                }
            })
            .collect())
    }
}

/// Indices of the `ceil(keep * n)` largest scores, ascending (ties broken by index for determinism).
pub fn select_top(scores: &[f32], keep: f32) -> Vec<u32> {
    let n = scores.len();
    if n == 0 {
        return Vec::new();
    }
    let k = ((keep * n as f32).ceil() as usize).clamp(1, n);
    let mut idx: Vec<u32> = (0..n as u32).collect();
    if k < n {
        idx.select_nth_unstable_by(k - 1, |&a, &b| {
            scores[b as usize]
                .total_cmp(&scores[a as usize])
                .then(a.cmp(&b))
        });
        idx.truncate(k);
    }
    idx.sort_unstable();
    idx
}

/// Exact `out[j] = W[rows[j]] . x` for a row-major Q8_0 matrix with `cols` columns and `total_rows` rows, using up
/// to `threads` threads.
///
/// # Errors
/// A row index out of range, or the kernel's own length checks.
///
/// # Security
/// Every index is checked against `total_rows` and the byte length before slicing (CWE-125, CWE-190); threads
/// write disjoint chunks of `out` (CWE-362).
pub fn rows_q8_0(
    data: &[u8],
    total_rows: usize,
    cols: usize,
    rows: &[u32],
    x: &[f32],
    out: &mut [f32],
    threads: usize,
) -> Result<()> {
    if cols == 0 || !cols.is_multiple_of(32) || x.len() != cols || out.len() != rows.len() {
        return Err(RuntimeError::Format(
            "predicted rows: shape mismatch".into(),
        ));
    }
    let row_bytes = (cols / 32) * 34;
    let needed = total_rows
        .checked_mul(row_bytes)
        .ok_or_else(|| RuntimeError::Format("predicted rows: size overflow".into()))?;
    if data.len() < needed || rows.iter().any(|&r| r as usize >= total_rows) {
        return Err(RuntimeError::Format(
            "predicted rows: row index or data out of range".into(),
        ));
    }
    let run = |idx: &[u32], dst: &mut [f32]| -> Result<()> {
        for (&r, d) in idx.iter().zip(dst.iter_mut()) {
            let start = r as usize * row_bytes;
            matvec_q8_0(
                1,
                cols,
                &data[start..start + row_bytes],
                x,
                std::slice::from_mut(d),
            )
            .map_err(|e| RuntimeError::Format(format!("predicted rows: {e}")))?;
        }
        Ok(())
    };
    let threads = threads
        .clamp(1, crate::MATVEC_MAX_THREADS)
        .min(rows.len().max(1));
    if threads <= 1 {
        return run(rows, out);
    }
    let per = rows.len().div_ceil(threads);
    // NNS-10: disjoint output chunks on the persistent matvec pool (same kernel per row, same numbers).
    let items: Vec<(&[u32], &mut [f32])> = rows.chunks(per).zip(out.chunks_mut(per)).collect();
    crate::matvec_pool::run_shards(items, |(idx, dst)| run(idx, dst))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn low_rank_is_exact_for_a_low_rank_matrix_and_checks_lengths() {
        // A rank-2 matrix (8 x 6) is reproduced exactly at rank >= 2.
        let (m, n) = (8, 6);
        let a: Vec<f32> = (0..m).map(|i| i as f32 * 0.3 - 1.0).collect();
        let b: Vec<f32> = (0..n).map(|j| (j as f32).sin()).collect();
        let c: Vec<f32> = (0..m).map(|i| (i as f32).cos()).collect();
        let d: Vec<f32> = (0..n).map(|j| j as f32 * 0.1).collect();
        let w: Vec<f32> = (0..m * n)
            .map(|k| a[k / n] * b[k % n] + c[k / n] * d[k % n])
            .collect();
        let lr = LowRank::build(&w, m, n, 4, 7).unwrap();
        let x: Vec<f32> = (0..n).map(|j| 1.0 - j as f32 * 0.2).collect();
        let mut out = vec![0.0; m];
        lr.apply(&x, &mut out).unwrap();
        for i in 0..m {
            let exact: f32 = (0..n).map(|j| w[i * n + j] * x[j]).sum();
            assert!((out[i] - exact).abs() < 1e-4, "{i}: {} vs {exact}", out[i]);
        }
        assert!(lr.apply(&x[..5], &mut out).is_err());
        assert!(LowRank::build(&w[..10], m, n, 4, 7).is_err());
        let mut bad = w.clone();
        bad[3] = f32::NAN;
        assert!(LowRank::build(&bad, m, n, 4, 7).is_err());
        assert!(LowRank::build(&[], 0, 0, 4, 7).is_err());
    }

    #[test]
    fn select_top_keeps_the_strongest_sorted() {
        let s = [0.1, 5.0, 0.2, 3.0, 4.0, 0.0];
        assert_eq!(select_top(&s, 0.5), vec![1, 3, 4]);
        assert_eq!(select_top(&s, 0.01), vec![1]);
        assert_eq!(select_top(&s, 1.0), vec![0, 1, 2, 3, 4, 5]);
        assert!(select_top(&[], 0.5).is_empty());
    }

    #[test]
    fn q8_rows_match_the_full_kernel_and_refuse_bad_indices() {
        let (rows, cols) = (40usize, 64usize);
        let w: Vec<f32> = (0..rows * cols)
            .map(|k| ((k * 37 % 101) as f32 - 50.0) / 50.0)
            .collect();
        let mut data = Vec::new();
        for r in 0..rows {
            for blk in w[r * cols..(r + 1) * cols].chunks(32) {
                data.extend_from_slice(&nexus_ollama::quantize_q8_0(blk).unwrap());
            }
        }
        let x: Vec<f32> = (0..cols).map(|j| (j as f32 * 0.37).sin()).collect();
        let mut full = vec![0.0; rows];
        matvec_q8_0(rows, cols, &data, &x, &mut full).unwrap();
        let pick = [0u32, 5, 17, 39];
        for threads in [1, 3] {
            let mut out = vec![0.0; pick.len()];
            rows_q8_0(&data, rows, cols, &pick, &x, &mut out, threads).unwrap();
            for (o, &r) in out.iter().zip(&pick) {
                assert_eq!(*o, full[r as usize]);
            }
        }
        let mut out = vec![0.0; 1];
        assert!(rows_q8_0(&data, rows, cols, &[40], &x, &mut out, 1).is_err());
        assert!(rows_q8_0(&data[..100], rows, cols, &[0], &x, &mut out, 1).is_err());
    }
}
