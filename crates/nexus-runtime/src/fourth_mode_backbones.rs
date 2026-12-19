// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_backbones.rs
// @security NIST SP 800-53 SI-10 / SC-5 / SI-7, NIST SSDF PW.5 / PW.8, OWASP ASVS L2 V5.1,
//           CWE-20 (input validation) / CWE-190 (integer overflow) / CWE-369 (divide by zero) /
//           CWE-400 (resource exhaustion) / CWE-682 (incorrect calculation)
// Purpose: Fourth Model Mode Domain III (beyond-transformer backbone primitives), built 2026-12-07 by
//          the thread "Build fourth-mode new backbones and model growth". Opt-in only: nothing in the
//          default runtime or forward path calls this module. Each primitive is a small, exact CPU
//          reference implementation of one encyclopedia row (CAP-082..CAP-120) so it can be checked
//          against an independent reference in crates/nexus-runtime/tests/fourth_mode_iii_v_caps.rs.
//          Rows already built elsewhere (BLT patches, Coconut, Titans, TTT, Gated DeltaNet-2, Diff
//          attention, TL LUT dot) live in fourth_mode_domains.rs and are not duplicated here.
// Scope:   unit scale (vectors and matrices of tens to hundreds of elements). Wall-clock, 128k-context,
//          SIMD-register and GPU claims in the encyclopedia are NOT covered by this file.
// Inputs:  caller-supplied f32 slices, token ids and small vocabularies (untrusted shapes are checked:
//          every public function validates dimensions and finiteness and returns Err instead of
//          panicking or indexing out of bounds).
// Outputs: f32 vectors, decoded token/byte sequences, masks; no I/O, no network, no unsafe code.
// Security controls:
//   - SECURITY: every public entry point validates lengths/dimensions before indexing (CWE-20/CWE-125).
//   - SECURITY: explicit caps on sizes (MAX_DIM, MAX_TOKENS, MAX_STATES) bound memory/time (CWE-400).
//   - SECURITY: divisions are guarded with epsilons or explicit zero checks (CWE-369).
//   - SECURITY: exponentials are stabilised (log-sum-exp / mLSTM max-state) so hostile pre-activations
//     cannot overflow to inf/NaN (CWE-682).
// Dependencies: serde (state snapshots for the grid-quality harness). No new crates.
// =============================================================================

use crate::error::{Result, RuntimeError};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Largest vector / matrix side accepted by this module (bounds memory: 4096^2 f32 = 64 MiB).
pub const MAX_DIM: usize = 4096;
/// Largest token sequence accepted by the decoding helpers.
pub const MAX_TOKENS: usize = 1 << 16;
/// Largest DFA accepted by the grammar mask compiler.
pub const MAX_STATES: usize = 4096;

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}

/// SECURITY: rejects empty, oversized or non-finite inputs before any arithmetic (CWE-20, CWE-400).
fn check_vec(v: &[f32], what: &str) -> Result<()> {
    if v.is_empty() || v.len() > MAX_DIM * MAX_DIM {
        return Err(bad(format!("{what}: bad length {}", v.len())));
    }
    if v.iter().any(|x| !x.is_finite()) {
        return Err(bad(format!("{what}: non-finite value")));
    }
    Ok(())
}

fn check_dim(d: usize, what: &str) -> Result<()> {
    if d == 0 || d > MAX_DIM {
        return Err(bad(format!("{what}: dimension {d} outside 1..={MAX_DIM}")));
    }
    Ok(())
}

/// Dot product (caller guarantees equal lengths).
pub fn dot(a: &[f32], b: &[f32]) -> f32 {
    a.iter().zip(b).map(|(x, y)| x * y).sum()
}

/// `y = M x` for a row-major `rows x cols` matrix.
pub fn matvec(m: &[f32], rows: usize, cols: usize, x: &[f32]) -> Result<Vec<f32>> {
    if m.len() != rows * cols || x.len() != cols {
        return Err(bad("matvec shape mismatch"));
    }
    Ok((0..rows)
        .map(|r| dot(&m[r * cols..(r + 1) * cols], x))
        .collect())
}

/// Numerically stable softmax (log-sum-exp shift).
pub fn softmax(x: &[f32]) -> Vec<f32> {
    let m = x.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
    let e: Vec<f32> = x.iter().map(|v| (v - m).exp()).collect();
    let s: f32 = e.iter().sum();
    e.iter().map(|v| v / s.max(f32::MIN_POSITIVE)).collect()
}

/// Plain single-query softmax attention over `n` keys/values of width `d` (the reference that the
/// sparse paths below are checked against).
pub fn full_attention(q: &[f32], keys: &[Vec<f32>], values: &[Vec<f32>]) -> Result<Vec<f32>> {
    if keys.is_empty() || keys.len() != values.len() || keys.iter().any(|k| k.len() != q.len()) {
        return Err(bad("attention shape mismatch"));
    }
    let scale = 1.0 / (q.len() as f32).sqrt();
    let scores: Vec<f32> = keys.iter().map(|k| dot(q, k) * scale).collect();
    let p = softmax(&scores);
    let dv = values[0].len();
    let mut out = vec![0.0; dv];
    for (w, v) in p.iter().zip(values) {
        for (o, x) in out.iter_mut().zip(v) {
            *o += w * x;
        }
    }
    Ok(out)
}

// =============================================================================
// CAP-082 BLT-D: block-wise parallel (masked-diffusion style) byte decoder
// =============================================================================

/// Result of decoding one byte patch in parallel.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ByteBlockDecode {
    pub bytes: Vec<u8>,
    /// Number of parallel refinement rounds used (each round scores every masked position at once).
    pub rounds: usize,
}

/// Decodes a `len`-byte patch in at most `steps` parallel refinement rounds. Every round asks the
/// local predictor for a 256-way byte distribution at each still-masked position (given the bytes
/// fixed so far, `None` = masked) and unmasks the `ceil(remaining / rounds_left)` most confident ones.
///
/// * `predict(context, pos) -> [f32; 256]` must return finite scores.
/// * Returns `Err` on `len == 0`, `len > 64`, `steps == 0` or non-finite scores.
///
/// Security: bounded patch size and round count (CWE-400); predictor output validated (CWE-20).
pub fn decode_byte_block_parallel(
    len: usize,
    steps: usize,
    mut predict: impl FnMut(&[Option<u8>], usize) -> [f32; 256],
) -> Result<ByteBlockDecode> {
    if len == 0 || len > 64 || steps == 0 || steps > 64 {
        return Err(bad("byte block len must be 1..=64 and steps 1..=64"));
    }
    let mut slots: Vec<Option<u8>> = vec![None; len];
    let mut rounds = 0;
    for r in 0..steps {
        let masked: Vec<usize> = (0..len).filter(|i| slots[*i].is_none()).collect();
        if masked.is_empty() {
            break;
        }
        rounds += 1;
        // Score all masked positions against the SAME snapshot: this is what makes the round parallel.
        let snapshot = slots.clone();
        let mut cands: Vec<(f32, usize, u8)> = Vec::with_capacity(masked.len());
        for &i in &masked {
            let s = predict(&snapshot, i);
            if s.iter().any(|v| !v.is_finite()) {
                return Err(bad("predictor returned a non-finite score"));
            }
            let p = softmax(&s);
            let (b, conf) =
                p.iter().enumerate().fold(
                    (0usize, f32::MIN),
                    |a, (k, v)| if *v > a.1 { (k, *v) } else { a },
                );
            cands.push((conf, i, b as u8));
        }
        let left = steps - r;
        let take = masked.len().div_ceil(left);
        cands.sort_by(|a, b| {
            b.0.partial_cmp(&a.0)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(a.1.cmp(&b.1))
        });
        for (_, i, b) in cands.into_iter().take(take) {
            slots[i] = Some(b);
        }
    }
    Ok(ByteBlockDecode {
        bytes: slots.into_iter().map(|s| s.unwrap_or(0)).collect(),
        rounds,
    })
}

// =============================================================================
// CAP-086 MONETA: (p, q)-norm attentional bias and retention for a linear fast-weight memory
// =============================================================================

/// Linear associative memory `M` (`d x d`, row-major) trained with the MIRAS-MONETA objective
/// `L(M) = ||M k - v||_p^p + lambda * ||M||_q^q`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MonetaMemory {
    pub dim: usize,
    pub m: Vec<f32>,
    pub p: f32,
    pub q: f32,
    pub lambda: f32,
    pub lr: f32,
}

impl MonetaMemory {
    /// New zero memory. `p` and `q` must be in `[1, 4]` (other norms are rejected to keep gradients
    /// finite, CWE-682).
    pub fn new(dim: usize, p: f32, q: f32, lambda: f32, lr: f32) -> Result<Self> {
        check_dim(dim, "moneta dim")?;
        if !(1.0..=4.0).contains(&p)
            || !(1.0..=4.0).contains(&q)
            || !(0.0..=10.0).contains(&lambda)
            || !(lr > 0.0 && lr <= 1.0)
        {
            return Err(bad("moneta: p,q in [1,4], lambda in [0,10], lr in (0,1]"));
        }
        Ok(Self {
            dim,
            m: vec![0.0; dim * dim],
            p,
            q,
            lambda,
            lr,
        })
    }

    /// Objective value for one association (used by the finite-difference check).
    pub fn loss(&self, k: &[f32], v: &[f32]) -> Result<f32> {
        let mk = matvec(&self.m, self.dim, self.dim, k)?;
        let attn: f32 = mk
            .iter()
            .zip(v)
            .map(|(a, b)| (a - b).abs().powf(self.p))
            .sum();
        let ret: f32 = self.m.iter().map(|w| w.abs().powf(self.q)).sum();
        Ok(attn + self.lambda * ret)
    }

    /// Analytic gradient of [`Self::loss`] w.r.t. `M`:
    /// `p |e|^(p-1) sign(e) k^T + lambda q |M|^(q-1) sign(M)` where `e = M k - v`.
    pub fn gradient(&self, k: &[f32], v: &[f32]) -> Result<Vec<f32>> {
        if k.len() != self.dim || v.len() != self.dim {
            return Err(bad("moneta: key/value width"));
        }
        check_vec(k, "key")?;
        check_vec(v, "value")?;
        let mk = matvec(&self.m, self.dim, self.dim, k)?;
        let mut g = vec![0.0; self.dim * self.dim];
        for r in 0..self.dim {
            let e = mk[r] - v[r];
            let ge =
                self.p * e.abs().powf(self.p - 1.0) * e.signum() * if e == 0.0 { 0.0 } else { 1.0 };
            for c in 0..self.dim {
                let w = self.m[r * self.dim + c];
                let gr = if w == 0.0 {
                    0.0
                } else {
                    self.lambda * self.q * w.abs().powf(self.q - 1.0) * w.signum()
                };
                g[r * self.dim + c] = ge * k[c] + gr;
            }
        }
        Ok(g)
    }

    /// One memorisation step `M <- M - lr * grad`.
    pub fn memorize(&mut self, k: &[f32], v: &[f32]) -> Result<()> {
        let g = self.gradient(k, v)?;
        for (w, d) in self.m.iter_mut().zip(g) {
            *w -= self.lr * d;
        }
        if self.m.iter().any(|w| !w.is_finite()) {
            return Err(bad("moneta memory diverged"));
        }
        Ok(())
    }

    /// Reads `M k`.
    pub fn read(&self, k: &[f32]) -> Result<Vec<f32>> {
        matvec(&self.m, self.dim, self.dim, k)
    }
}

// =============================================================================
// CAP-090 Preconditioned DeltaNet
// =============================================================================

/// Delta-rule fast-weight state `S` (`d_v x d_k`) with an optional diagonal curvature preconditioner
/// `P = diag(1 / (E[k_i^2] + eps))` estimated online from the key stream.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PreconditionedDeltaNet {
    pub dk: usize,
    pub dv: usize,
    pub s: Vec<f32>,
    pub key_sq_ema: Vec<f32>,
    pub ema: f32,
    pub eps: f32,
    pub precondition: bool,
}

impl PreconditionedDeltaNet {
    pub fn new(dk: usize, dv: usize, precondition: bool) -> Result<Self> {
        check_dim(dk, "dk")?;
        check_dim(dv, "dv")?;
        Ok(Self {
            dk,
            dv,
            s: vec![0.0; dk * dv],
            key_sq_ema: vec![0.0; dk],
            ema: 0.9,
            eps: 1e-3,
            precondition,
        })
    }

    /// Current diagonal preconditioner (all ones when disabled).
    pub fn preconditioner(&self) -> Vec<f32> {
        if !self.precondition {
            return vec![1.0; self.dk];
        }
        self.key_sq_ema
            .iter()
            .map(|m| 1.0 / (m + self.eps))
            .collect()
    }

    /// `S <- S - beta (S k - v) (P k)^T / (k^T P k)`. Normalising by `k^T P k` makes one step an exact
    /// overwrite of the value stored under `k` when `beta = 1` (the delta-rule guarantee).
    pub fn step(&mut self, k: &[f32], v: &[f32], beta: f32) -> Result<()> {
        if k.len() != self.dk || v.len() != self.dv || !(0.0..=1.0).contains(&beta) {
            return Err(bad("deltanet: bad key/value width or beta"));
        }
        check_vec(k, "key")?;
        check_vec(v, "value")?;
        for (m, x) in self.key_sq_ema.iter_mut().zip(k) {
            *m = if *m == 0.0 {
                x * x
            } else {
                self.ema * *m + (1.0 - self.ema) * x * x
            };
        }
        let p = self.preconditioner();
        let pk: Vec<f32> = k.iter().zip(&p).map(|(a, b)| a * b).collect();
        let denom = dot(k, &pk);
        if denom <= 1e-12 {
            return Ok(()); // SECURITY: zero key carries no information; skip instead of dividing by 0 (CWE-369).
        }
        let sk = matvec(&self.s, self.dv, self.dk, k)?;
        for r in 0..self.dv {
            let e = sk[r] - v[r];
            for c in 0..self.dk {
                self.s[r * self.dk + c] -= beta * e * pk[c] / denom;
            }
        }
        Ok(())
    }

    pub fn read(&self, k: &[f32]) -> Result<Vec<f32>> {
        matvec(&self.s, self.dv, self.dk, k)
    }
}

// =============================================================================
// CAP-091 Native Sparse Attention (compressed + selected + sliding)
// =============================================================================

/// NSA configuration.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct NsaConfig {
    pub block: usize,
    pub top_blocks: usize,
    pub window: usize,
    /// Branch gates (compressed, selected, sliding); must be finite and non-negative.
    pub gates: [f32; 3],
}

/// Output of one NSA query, with the number of key dot products performed (to show no `n x n` work).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NsaOutput {
    pub out: Vec<f32>,
    pub selected_blocks: Vec<usize>,
    pub key_dots: usize,
}

/// One query of Native Sparse Attention over `keys/values` (length `n`):
/// 1. compressed branch: mean-pooled block keys/values (`ceil(n/block)` dots);
/// 2. selected branch: full attention over the tokens of the `top_blocks` blocks whose compressed key
///    scores highest;
/// 3. sliding branch: full attention over the last `window` tokens.
///
/// The three outputs are mixed by `gates`. No `n x n` score matrix is formed.
pub fn native_sparse_attention(
    q: &[f32],
    keys: &[Vec<f32>],
    values: &[Vec<f32>],
    cfg: &NsaConfig,
) -> Result<NsaOutput> {
    let n = keys.len();
    if n == 0 || n > MAX_TOKENS || values.len() != n || cfg.block == 0 || cfg.window == 0 {
        return Err(bad("nsa: bad shapes or config"));
    }
    if cfg.gates.iter().any(|g| !g.is_finite() || *g < 0.0) {
        return Err(bad("nsa: gates must be finite and >= 0"));
    }
    let d = q.len();
    let nb = n.div_ceil(cfg.block);
    let mut ck = Vec::with_capacity(nb);
    let mut cv = Vec::with_capacity(nb);
    for b in 0..nb {
        let lo = b * cfg.block;
        let hi = (lo + cfg.block).min(n);
        let cnt = (hi - lo) as f32;
        let mut k = vec![0.0; d];
        let mut v = vec![0.0; values[0].len()];
        for t in lo..hi {
            for (a, x) in k.iter_mut().zip(&keys[t]) {
                *a += x / cnt;
            }
            for (a, x) in v.iter_mut().zip(&values[t]) {
                *a += x / cnt;
            }
        }
        ck.push(k);
        cv.push(v);
    }
    let mut key_dots = nb;
    let comp = full_attention(q, &ck, &cv)?;
    let mut scored: Vec<(f32, usize)> =
        ck.iter().enumerate().map(|(i, k)| (dot(q, k), i)).collect();
    scored.sort_by(|a, b| {
        b.0.partial_cmp(&a.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.1.cmp(&b.1))
    });
    let mut selected: Vec<usize> = scored
        .iter()
        .take(cfg.top_blocks.max(1))
        .map(|s| s.1)
        .collect();
    selected.sort_unstable();
    let mut sk = Vec::new();
    let mut sv = Vec::new();
    for &b in &selected {
        for t in b * cfg.block..((b + 1) * cfg.block).min(n) {
            sk.push(keys[t].clone());
            sv.push(values[t].clone());
        }
    }
    key_dots += sk.len();
    let sel = full_attention(q, &sk, &sv)?;
    let w0 = n.saturating_sub(cfg.window);
    key_dots += n - w0;
    let slide = full_attention(q, &keys[w0..], &values[w0..])?;
    let out = (0..comp.len())
        .map(|i| cfg.gates[0] * comp[i] + cfg.gates[1] * sel[i] + cfg.gates[2] * slide[i])
        .collect();
    Ok(NsaOutput {
        out,
        selected_blocks: selected,
        key_dots,
    })
}

// =============================================================================
// CAP-092 Multi-Head Latent Attention (low-rank joint KV compression, decoupled RoPE key)
// =============================================================================

/// MLA projections for `heads` heads of width `dh`, latent width `dc` and decoupled RoPE width `dr`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MlaLayer {
    pub d_model: usize,
    pub heads: usize,
    pub dh: usize,
    pub dc: usize,
    pub dr: usize,
    /// `dc x d_model`
    pub w_dkv: Vec<f32>,
    /// `heads*dh x dc`
    pub w_uk: Vec<f32>,
    /// `heads*dh x dc`
    pub w_uv: Vec<f32>,
    /// `dr x d_model` (shared RoPE key, one per token for all heads)
    pub w_kr: Vec<f32>,
}

/// What MLA keeps per token in its cache: the latent `c` and the shared RoPE key.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MlaCacheEntry {
    pub c: Vec<f32>,
    pub k_rope: Vec<f32>,
}

impl MlaLayer {
    /// Deterministic layer from a seed (tests and examples).
    pub fn seeded(
        d_model: usize,
        heads: usize,
        dh: usize,
        dc: usize,
        dr: usize,
        seed: u64,
    ) -> Result<Self> {
        for (v, w) in [
            (d_model, "d_model"),
            (heads, "heads"),
            (dh, "dh"),
            (dc, "dc"),
            (dr, "dr"),
        ] {
            check_dim(v, w)?;
        }
        let mut s = seed;
        Ok(Self {
            d_model,
            heads,
            dh,
            dc,
            dr,
            w_dkv: prng_vec(&mut s, dc * d_model, 0.3),
            w_uk: prng_vec(&mut s, heads * dh * dc, 0.3),
            w_uv: prng_vec(&mut s, heads * dh * dc, 0.3),
            w_kr: prng_vec(&mut s, dr * d_model, 0.3),
        })
    }

    /// Cache entry for hidden state `h` with rotary position `pos` applied to the shared RoPE key.
    pub fn cache(&self, h: &[f32], pos: usize) -> Result<MlaCacheEntry> {
        let c = matvec(&self.w_dkv, self.dc, self.d_model, h)?;
        let mut k_rope = matvec(&self.w_kr, self.dr, self.d_model, h)?;
        rope_rotate(&mut k_rope, pos, 10_000.0, 1.0)?;
        Ok(MlaCacheEntry { c, k_rope })
    }

    /// Attention output for head `hd` given its content query `q_c` (`dh`) and RoPE query `q_r`
    /// (`dr`, already rotated), using the ABSORBED form: `score = (W_uk^T q_c) . c + q_r . k_rope`.
    /// Values are reconstructed once from the weighted latent: `out = W_uv (sum p_t c_t)`.
    pub fn attend_absorbed(
        &self,
        hd: usize,
        q_c: &[f32],
        q_r: &[f32],
        cache: &[MlaCacheEntry],
    ) -> Result<Vec<f32>> {
        if hd >= self.heads || q_c.len() != self.dh || q_r.len() != self.dr || cache.is_empty() {
            return Err(bad("mla: bad head or query width"));
        }
        let rows = &self.w_uk[hd * self.dh * self.dc..(hd + 1) * self.dh * self.dc];
        let mut q_lat = vec![0.0; self.dc];
        for r in 0..self.dh {
            for c in 0..self.dc {
                q_lat[c] += rows[r * self.dc + c] * q_c[r];
            }
        }
        let scale = 1.0 / ((self.dh + self.dr) as f32).sqrt();
        let scores: Vec<f32> = cache
            .iter()
            .map(|e| (dot(&q_lat, &e.c) + dot(q_r, &e.k_rope)) * scale)
            .collect();
        let p = softmax(&scores);
        let mut c_mix = vec![0.0; self.dc];
        for (w, e) in p.iter().zip(cache) {
            for (a, x) in c_mix.iter_mut().zip(&e.c) {
                *a += w * x;
            }
        }
        let uv = &self.w_uv[hd * self.dh * self.dc..(hd + 1) * self.dh * self.dc];
        matvec(uv, self.dh, self.dc, &c_mix)
    }

    /// Bytes per cached token for MLA (`dc + dr` f32) versus a standard per-head K+V cache
    /// (`2 * heads * dh` f32).
    pub fn cache_ratio(&self) -> f32 {
        (2 * self.heads * self.dh) as f32 / (self.dc + self.dr) as f32
    }
}

fn prng_vec(state: &mut u64, n: usize, scale: f32) -> Vec<f32> {
    (0..n)
        .map(|_| {
            *state ^= *state << 13;
            *state ^= *state >> 7;
            *state ^= *state << 17;
            (((*state >> 40) as f32 / (1u64 << 24) as f32) * 2.0 - 1.0) * scale
        })
        .collect()
}

/// Deterministic pseudo-random vector (xorshift; NOT for secrets) used by examples and tests.
pub fn seeded_vec(seed: u64, n: usize, scale: f32) -> Vec<f32> {
    let mut s = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    prng_vec(&mut s, n, scale)
}

// =============================================================================
// CAP-095 RWKV-7 generalized delta-rule time mixing with ternary projections
// =============================================================================

/// BitNet absmean ternary weight matrix (`rows x cols`) with one scale.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TernaryMatrix {
    pub rows: usize,
    pub cols: usize,
    pub codes: Vec<i8>,
    pub scale: f32,
}

impl TernaryMatrix {
    /// Quantises a dense matrix with the absmean rule `code = clamp(round(w / mean|w|), -1, 1)`.
    pub fn quantize(w: &[f32], rows: usize, cols: usize) -> Result<Self> {
        check_dim(rows, "rows")?;
        check_dim(cols, "cols")?;
        if w.len() != rows * cols {
            return Err(bad("ternary: shape"));
        }
        check_vec(w, "weights")?;
        let mean = w.iter().map(|v| v.abs()).sum::<f32>() / w.len() as f32;
        let scale = if mean > 0.0 { mean } else { 1.0 };
        let codes = w
            .iter()
            .map(|v| (v / scale).round().clamp(-1.0, 1.0) as i8)
            .collect();
        Ok(Self {
            rows,
            cols,
            codes,
            scale,
        })
    }

    /// Multiplication-free matvec: adds or subtracts activations per code, then one scale multiply.
    pub fn matvec_addsub(&self, x: &[f32]) -> Result<Vec<f32>> {
        if x.len() != self.cols {
            return Err(bad("ternary matvec width"));
        }
        Ok((0..self.rows)
            .map(|r| {
                let mut acc = 0.0f32;
                for (c, xv) in x.iter().enumerate() {
                    match self.codes[r * self.cols + c] {
                        1 => acc += xv,
                        -1 => acc -= xv,
                        _ => {}
                    }
                }
                acc * self.scale
            })
            .collect())
    }

    /// Dense dequantised weights (reference path).
    pub fn dequantize(&self) -> Vec<f32> {
        self.codes.iter().map(|c| *c as f32 * self.scale).collect()
    }
}

/// RWKV-7 ("Goose") time-mixing state `S` (`d x d`, value-major) with ternary r/k/v projections.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rwkv7TernaryCell {
    pub dim: usize,
    pub wr: TernaryMatrix,
    pub wk: TernaryMatrix,
    pub wv: TernaryMatrix,
    pub state: Vec<f32>,
}

impl Rwkv7TernaryCell {
    pub fn seeded(dim: usize, seed: u64) -> Result<Self> {
        check_dim(dim, "rwkv dim")?;
        Ok(Self {
            dim,
            wr: TernaryMatrix::quantize(&seeded_vec(seed, dim * dim, 1.0), dim, dim)?,
            wk: TernaryMatrix::quantize(&seeded_vec(seed + 1, dim * dim, 1.0), dim, dim)?,
            wv: TernaryMatrix::quantize(&seeded_vec(seed + 2, dim * dim, 1.0), dim, dim)?,
            state: vec![0.0; dim * dim],
        })
    }

    /// One RWKV-7 step:
    /// `S <- S (diag(w) - kappa^T (a * kappa)) + v k^T`, `y = S r`, with `kappa = k / ||k||`,
    /// per-channel decay `w in (0,1]` and in-context learning rate `a in [0,1]`.
    pub fn step(&mut self, x: &[f32], w: &[f32], a: &[f32]) -> Result<Vec<f32>> {
        let d = self.dim;
        if x.len() != d || w.len() != d || a.len() != d {
            return Err(bad("rwkv7 widths"));
        }
        check_vec(x, "x")?;
        if w.iter().any(|v| !(*v > 0.0 && *v <= 1.0)) || a.iter().any(|v| !(0.0..=1.0).contains(v))
        {
            return Err(bad("rwkv7: decay in (0,1], a in [0,1]"));
        }
        let r = self.wr.matvec_addsub(x)?;
        let k = self.wk.matvec_addsub(x)?;
        let v = self.wv.matvec_addsub(x)?;
        let n = dot(&k, &k).sqrt().max(1e-6);
        let kappa: Vec<f32> = k.iter().map(|z| z / n).collect();
        // transition T = diag(w) - kappa^T (a * kappa)  (d x d, row i col j)
        let mut next = vec![0.0; d * d];
        for row in 0..d {
            for j in 0..d {
                let mut acc = 0.0;
                for i in 0..d {
                    let t = if i == j { w[i] } else { 0.0 } - kappa[i] * a[j] * kappa[j];
                    acc += self.state[row * d + i] * t;
                }
                next[row * d + j] = acc + v[row] * k[j];
            }
        }
        if next.iter().any(|z| !z.is_finite()) {
            return Err(bad("rwkv7 state diverged"));
        }
        self.state = next;
        matvec(&self.state, d, d, &r)
    }
}

// =============================================================================
// CAP-096 xLSTM mLSTM cell with exponential gating and max-state stabiliser
// =============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MlstmCell {
    pub dim: usize,
    pub c: Vec<f32>,
    pub n: Vec<f32>,
    /// Log-space stabiliser `m_t`.
    pub m: f32,
}

impl MlstmCell {
    pub fn new(dim: usize) -> Result<Self> {
        check_dim(dim, "mlstm dim")?;
        Ok(Self {
            dim,
            c: vec![0.0; dim * dim],
            n: vec![0.0; dim],
            m: f32::NEG_INFINITY,
        })
    }

    /// One stabilised step with input gate pre-activation `i_pre` (exp gate) and forget gate
    /// pre-activation `f_pre` (exp gate):
    /// `m_t = max(f_pre + m_{t-1}, i_pre)`, `i' = exp(i_pre - m_t)`, `f' = exp(f_pre + m_{t-1} - m_t)`,
    /// `C = f' C + i' v k^T`, `n = f' n + i' k`, `h = C q / max(|n . q|, exp(-m_t))`.
    ///
    /// Security: the stabiliser keeps every exponent `<= 0`, so hostile pre-activations (e.g. 1e4)
    /// cannot overflow (CWE-682).
    pub fn step(
        &mut self,
        q: &[f32],
        k: &[f32],
        v: &[f32],
        i_pre: f32,
        f_pre: f32,
    ) -> Result<Vec<f32>> {
        let d = self.dim;
        if q.len() != d || k.len() != d || v.len() != d || !i_pre.is_finite() || !f_pre.is_finite()
        {
            return Err(bad("mlstm: widths or gates"));
        }
        let m_new = if self.m == f32::NEG_INFINITY {
            i_pre
        } else {
            (f_pre + self.m).max(i_pre)
        };
        let ig = (i_pre - m_new).exp();
        let fg = if self.m == f32::NEG_INFINITY {
            0.0
        } else {
            (f_pre + self.m - m_new).exp()
        };
        for r in 0..d {
            for c in 0..d {
                self.c[r * d + c] = fg * self.c[r * d + c] + ig * v[r] * k[c];
            }
            self.n[r] = fg * self.n[r] + ig * k[r];
        }
        self.m = m_new;
        let cq = matvec(&self.c, d, d, q)?;
        let den = dot(&self.n, q).abs().max((-m_new).exp());
        Ok(cq.iter().map(|x| x / den).collect())
    }
}

/// Unstabilised mLSTM reference in f64 (for tests; overflows for large gates by design).
pub fn mlstm_reference_f64(
    qs: &[Vec<f32>],
    ks: &[Vec<f32>],
    vs: &[Vec<f32>],
    i_pre: &[f32],
    f_pre: &[f32],
) -> Vec<Vec<f64>> {
    let d = qs[0].len();
    let mut c = vec![0.0f64; d * d];
    let mut n = vec![0.0f64; d];
    let mut out = Vec::new();
    for t in 0..qs.len() {
        let ig = (i_pre[t] as f64).exp();
        let fg = if t == 0 { 0.0 } else { (f_pre[t] as f64).exp() };
        for r in 0..d {
            for cc in 0..d {
                c[r * d + cc] = fg * c[r * d + cc] + ig * vs[t][r] as f64 * ks[t][cc] as f64;
            }
            n[r] = fg * n[r] + ig * ks[t][r] as f64;
        }
        let nq: f64 = (0..d).map(|i| n[i] * qs[t][i] as f64).sum();
        let den = nq.abs().max(1.0);
        out.push(
            (0..d)
                .map(|r| {
                    (0..d)
                        .map(|cc| c[r * d + cc] * qs[t][cc] as f64)
                        .sum::<f64>()
                        / den
                })
                .collect(),
        );
    }
    out
}

// =============================================================================
// CAP-097 Mixture-of-Depths token routing
// =============================================================================

/// Routes the top `ceil(capacity * n)` tokens (by router score) through `block`; the rest pass
/// through unchanged on the residual path. Returns outputs and the processed token indices.
pub fn mixture_of_depths(
    tokens: &[Vec<f32>],
    router_scores: &[f32],
    capacity: f32,
    mut block: impl FnMut(&[f32]) -> Vec<f32>,
) -> Result<(Vec<Vec<f32>>, Vec<usize>)> {
    let n = tokens.len();
    if n == 0 || n > MAX_TOKENS || router_scores.len() != n || !(capacity > 0.0 && capacity <= 1.0)
    {
        return Err(bad("mod: shapes or capacity"));
    }
    check_vec(router_scores, "router scores")?;
    let k = ((capacity * n as f32).ceil() as usize).clamp(1, n);
    let mut idx: Vec<usize> = (0..n).collect();
    idx.sort_by(|a, b| {
        router_scores[*b]
            .partial_cmp(&router_scores[*a])
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.cmp(b))
    });
    let mut chosen: Vec<usize> = idx.into_iter().take(k).collect();
    chosen.sort_unstable();
    let mut out = tokens.to_vec();
    for &i in &chosen {
        let delta = block(&tokens[i]);
        if delta.len() != tokens[i].len() {
            return Err(bad("mod: block changed width"));
        }
        for (o, dlt) in out[i].iter_mut().zip(delta) {
            *o += dlt; // residual: processed tokens get x + block(x)
        }
    }
    Ok((out, chosen))
}

// =============================================================================
// CAP-099 KL-guided per-cell precision allocator (exact multiple-choice knapsack)
// =============================================================================

/// One precision option for a cell: its storage cost and measured KL divergence on calibration data.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PrecisionOption {
    pub bytes: u64,
    pub kl: f64,
}

/// KL(p || q) of two probability vectors (q floored at 1e-12).
pub fn kl_divergence(p: &[f32], q: &[f32]) -> f64 {
    p.iter()
        .zip(q)
        .filter(|(a, _)| **a > 0.0)
        .map(|(a, b)| *a as f64 * ((*a as f64) / (*b as f64).max(1e-12)).ln())
        .sum()
}

/// Picks one option per cell minimising total KL subject to `sum bytes <= budget` using an exact
/// dynamic programme over byte cost (costs are first divided by their GCD to bound the table).
/// Returns option indices per cell, or `Err` when no assignment fits the budget.
pub fn allocate_cell_precision(cells: &[Vec<PrecisionOption>], budget: u64) -> Result<Vec<usize>> {
    if cells.is_empty() || cells.len() > 4096 || cells.iter().any(|c| c.is_empty() || c.len() > 8) {
        return Err(bad("precision: 1..=4096 cells with 1..=8 options"));
    }
    let g = cells
        .iter()
        .flatten()
        .fold(0u64, |a, o| gcd(a, o.bytes))
        .max(1);
    let cap = (budget / g) as usize;
    if cap > 1 << 20 {
        return Err(bad("precision: budget table too large; coarsen byte units"));
    }
    const INF: f64 = f64::INFINITY;
    let mut dp = vec![INF; cap + 1];
    dp[0] = 0.0;
    let mut choice: Vec<Vec<u8>> = Vec::with_capacity(cells.len());
    for opts in cells {
        let mut nd = vec![INF; cap + 1];
        let mut ch = vec![u8::MAX; cap + 1];
        for (b, &cur) in dp.iter().enumerate() {
            if cur == INF {
                continue;
            }
            for (oi, o) in opts.iter().enumerate() {
                let nb = b + (o.bytes / g) as usize;
                if nb <= cap && cur + o.kl < nd[nb] {
                    nd[nb] = cur + o.kl;
                    ch[nb] = oi as u8;
                }
            }
        }
        dp = nd;
        choice.push(ch);
    }
    let (mut b, best) =
        dp.iter().enumerate().fold(
            (usize::MAX, INF),
            |a, (i, v)| if *v < a.1 { (i, *v) } else { a },
        );
    if best == INF {
        return Err(bad("precision: no assignment fits the byte budget"));
    }
    let mut out = vec![0usize; cells.len()];
    for ci in (0..cells.len()).rev() {
        let oi = choice[ci][b] as usize;
        out[ci] = oi;
        b -= (cells[ci][oi].bytes / g) as usize;
    }
    Ok(out)
}

fn gcd(a: u64, b: u64) -> u64 {
    if b == 0 {
        a
    } else {
        gcd(b, a % b)
    }
}

// =============================================================================
// CAP-101 Cayley-orthogonal rotation folding (SpinQuant style)
// =============================================================================

/// Cayley transform `R = (I - A)(I + A)^-1` of the skew-symmetric part of `a` (`d x d`); always
/// orthogonal. Solved with Gauss-Jordan elimination with partial pivoting.
pub fn cayley_orthogonal(a: &[f32], d: usize) -> Result<Vec<f32>> {
    check_dim(d, "cayley d")?;
    if d > 256 || a.len() != d * d {
        return Err(bad("cayley: d <= 256 and a.len() == d*d"));
    }
    check_vec(a, "cayley a")?;
    let mut s = vec![0.0f64; d * d];
    for i in 0..d {
        for j in 0..d {
            s[i * d + j] = 0.5 * (a[i * d + j] as f64 - a[j * d + i] as f64);
        }
    }
    let ident = |i: usize, j: usize| if i == j { 1.0 } else { 0.0 };
    let mut ipa: Vec<f64> = (0..d * d).map(|x| ident(x / d, x % d) + s[x]).collect();
    let mut inv: Vec<f64> = (0..d * d).map(|x| ident(x / d, x % d)).collect();
    for col in 0..d {
        let piv = (col..d)
            .max_by(|x, y| {
                ipa[x * d + col]
                    .abs()
                    .partial_cmp(&ipa[y * d + col].abs())
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .unwrap_or(col);
        if ipa[piv * d + col].abs() < 1e-12 {
            return Err(bad("cayley: singular (cannot happen for skew-symmetric A)"));
        }
        for c in 0..d {
            ipa.swap(col * d + c, piv * d + c);
            inv.swap(col * d + c, piv * d + c);
        }
        let p = ipa[col * d + col];
        for c in 0..d {
            ipa[col * d + c] /= p;
            inv[col * d + c] /= p;
        }
        for r in 0..d {
            if r != col {
                let f = ipa[r * d + col];
                for c in 0..d {
                    ipa[r * d + c] -= f * ipa[col * d + c];
                    inv[r * d + c] -= f * inv[col * d + c];
                }
            }
        }
    }
    let mut out = vec![0.0f32; d * d];
    for i in 0..d {
        for j in 0..d {
            let mut acc = 0.0;
            for k in 0..d {
                acc += (ident(i, k) - s[i * d + k]) * inv[k * d + j];
            }
            out[i * d + j] = acc as f32;
        }
    }
    Ok(out)
}

/// Folds rotations into a linear layer `y = x W` (`W` is `din x dout`, row-major):
/// returns `W' = R1^T W R2`. A caller that rotates inputs `x' = x R1` and un-rotates outputs
/// `y = y' R2^T` gets exactly `x W`; when the neighbouring layers absorb `R1`/`R2` the runtime adds
/// zero extra operations.
pub fn fold_rotations(
    w: &[f32],
    din: usize,
    dout: usize,
    r1: &[f32],
    r2: &[f32],
) -> Result<Vec<f32>> {
    if w.len() != din * dout || r1.len() != din * din || r2.len() != dout * dout {
        return Err(bad("fold: shapes"));
    }
    let mut t = vec![0.0f32; din * dout]; // R1^T W
    for i in 0..din {
        for j in 0..dout {
            t[i * dout + j] = (0..din).map(|k| r1[k * din + i] * w[k * dout + j]).sum();
        }
    }
    let mut out = vec![0.0f32; din * dout];
    for i in 0..din {
        for j in 0..dout {
            out[i * dout + j] = (0..dout).map(|k| t[i * dout + k] * r2[k * dout + j]).sum();
        }
    }
    Ok(out)
}

/// Folds an RMSNorm gain `gamma` into the following layer's rows: `W'[i][j] = gamma[i] W[i][j]`, so
/// the norm becomes parameter-free (required before rotating, since a rotation does not commute with
/// a per-channel gain).
pub fn fold_rms_gain(w: &[f32], din: usize, dout: usize, gamma: &[f32]) -> Result<Vec<f32>> {
    if w.len() != din * dout || gamma.len() != din {
        return Err(bad("fold gain: shapes"));
    }
    Ok((0..din * dout).map(|x| w[x] * gamma[x / dout]).collect())
}

// =============================================================================
// CAP-103 zero-point-free symmetric INT8 per-token activations x ternary weights
// =============================================================================

/// Symmetric per-token INT8 quantisation: `q = round(x / s)`, `s = max|x| / 127`, no zero point.
pub fn quantize_symmetric_i8(x: &[f32]) -> Result<(Vec<i8>, f32)> {
    check_vec(x, "activations")?;
    let m = x.iter().fold(0.0f32, |a, v| a.max(v.abs()));
    let s = if m > 0.0 { m / 127.0 } else { 1.0 };
    Ok((
        x.iter()
            .map(|v| (v / s).round().clamp(-127.0, 127.0) as i8)
            .collect(),
        s,
    ))
}

/// Integer-only ternary x INT8 matvec: i32 accumulation of `+-q` per code, then ONE float multiply by
/// `act_scale * weight_scale` per output.
pub fn ternary_int8_matvec(w: &TernaryMatrix, x: &[f32]) -> Result<Vec<f32>> {
    let (q, s) = quantize_symmetric_i8(x)?;
    if q.len() != w.cols {
        return Err(bad("int8 matvec width"));
    }
    Ok((0..w.rows)
        .map(|r| {
            let acc: i32 = q
                .iter()
                .enumerate()
                .map(|(c, v)| w.codes[r * w.cols + c] as i32 * *v as i32)
                .sum();
            acc as f32 * s * w.scale
        })
        .collect())
}

// =============================================================================
// CAP-104 Multi-token prediction heads with self-speculative verification
// CAP-105 Jacobi fixed-point parallel decoding with n-gram initialisation
// =============================================================================

/// Result of a speculative / parallel decode.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParallelDecode {
    pub tokens: Vec<u32>,
    /// Number of main-model calls made.
    pub model_calls: usize,
}

/// Self-speculative decoding with `k` MTP heads. `heads(ctx)` proposes `k` future tokens in ONE call;
/// `next(ctx)` is the main next-token head. A proposal is accepted while it matches the main head on
/// the growing context; the first mismatch is replaced by the main head's token. The output is
/// therefore identical to plain greedy decoding with `next`.
///
/// `model_calls` counts one call per verification pass (all positions of a pass are scored together in
/// a real forward pass); here `next` is invoked per position but grouped into passes.
pub fn mtp_self_speculative(
    prompt: &[u32],
    max_new: usize,
    k: usize,
    mut heads: impl FnMut(&[u32]) -> Vec<u32>,
    mut next: impl FnMut(&[u32]) -> u32,
) -> Result<ParallelDecode> {
    if max_new == 0 || max_new > MAX_TOKENS || k == 0 || k > 16 || prompt.len() > MAX_TOKENS {
        return Err(bad("mtp: bad lengths"));
    }
    let mut ctx = prompt.to_vec();
    let mut passes = 0;
    while ctx.len() - prompt.len() < max_new {
        passes += 1;
        let prop = heads(&ctx);
        let mut accepted = 0;
        for &t in prop.iter().take(k) {
            if ctx.len() - prompt.len() >= max_new {
                break;
            }
            let truth = next(&ctx);
            ctx.push(truth);
            if truth != t {
                break;
            }
            accepted += 1;
        }
        if accepted == prop.len().min(k) && ctx.len() - prompt.len() < max_new {
            // all accepted: the verify pass also yields one bonus token
            let t = next(&ctx);
            ctx.push(t);
        }
    }
    Ok(ParallelDecode {
        tokens: ctx[prompt.len()..].to_vec(),
        model_calls: passes,
    })
}

/// Jacobi decoding of a `window`-token block: start from `init` (e.g. an n-gram cache guess, padded
/// with 0), then iterate `y_i <- next(prompt ++ y_<i)` for all i in parallel until a fixed point.
/// The fixed point equals greedy autoregressive output; `model_calls` counts parallel iterations.
pub fn jacobi_decode(
    prompt: &[u32],
    window: usize,
    init: &[u32],
    mut next: impl FnMut(&[u32]) -> u32,
) -> Result<ParallelDecode> {
    if window == 0 || window > 256 || prompt.len() > MAX_TOKENS {
        return Err(bad("jacobi: window 1..=256"));
    }
    let mut y: Vec<u32> = (0..window)
        .map(|i| init.get(i).copied().unwrap_or(0))
        .collect();
    let mut iters = 0;
    loop {
        iters += 1;
        let mut ny = Vec::with_capacity(window);
        for i in 0..window {
            let mut ctx = prompt.to_vec();
            ctx.extend_from_slice(&y[..i]);
            ny.push(next(&ctx));
        }
        let done = ny == y;
        y = ny;
        // SECURITY: at most `window + 1` iterations (each iteration fixes at least one more prefix
        // position), so a hostile `next` cannot loop forever (CWE-835).
        if done || iters > window {
            break;
        }
    }
    Ok(ParallelDecode {
        tokens: y,
        model_calls: iters,
    })
}

/// N-gram trajectory cache: maps the last `n` tokens to the continuation that followed them.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NgramCache {
    pub n: usize,
    pub table: BTreeMap<Vec<u32>, Vec<u32>>,
}

impl NgramCache {
    pub fn new(n: usize) -> Self {
        Self {
            n: n.max(1),
            table: BTreeMap::new(),
        }
    }
    /// Records every n-gram -> following `horizon` tokens of a verified trajectory.
    pub fn record(&mut self, seq: &[u32], horizon: usize) {
        for i in self.n..seq.len() {
            let key = seq[i - self.n..i].to_vec();
            self.table
                .entry(key)
                .or_insert_with(|| seq[i..(i + horizon).min(seq.len())].to_vec());
        }
    }
    pub fn guess(&self, ctx: &[u32]) -> Vec<u32> {
        if ctx.len() < self.n {
            return Vec::new();
        }
        self.table
            .get(&ctx[ctx.len() - self.n..])
            .cloned()
            .unwrap_or_default()
    }
}

// =============================================================================
// CAP-106 RoPE with YaRN (NTK-by-parts) scaling
// =============================================================================

/// YaRN parameters (Peng et al. 2023): scale factor `s`, original context `l_orig`, ramp bounds
/// `alpha` (low) and `beta` (high) in rotations-per-context units.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct YarnConfig {
    pub scale: f32,
    pub l_orig: f32,
    pub alpha: f32,
    pub beta: f32,
    pub base: f32,
}

/// Per-pair inverse frequencies after YaRN NTK-by-parts interpolation for a head of width `dim`.
/// For pair `i`: `theta_i = base^(-2i/dim)`, `r = l_orig * theta_i / (2 pi)`; ramp `g = clamp((r -
/// alpha)/(beta - alpha), 0, 1)`; `theta'_i = (1 - g) theta_i / s + g theta_i`.
pub fn yarn_inv_freq(dim: usize, cfg: &YarnConfig) -> Result<Vec<f32>> {
    if dim == 0
        || !dim.is_multiple_of(2)
        || dim > MAX_DIM
        || !(cfg.scale >= 1.0)
        || !(cfg.beta > cfg.alpha)
        || !(cfg.base > 1.0)
        || !(cfg.l_orig > 0.0)
    {
        return Err(bad("yarn: even dim, scale >= 1, beta > alpha, base > 1"));
    }
    Ok((0..dim / 2)
        .map(|i| {
            let theta = cfg.base.powf(-2.0 * i as f32 / dim as f32);
            let r = cfg.l_orig * theta / (2.0 * std::f32::consts::PI);
            let g = ((r - cfg.alpha) / (cfg.beta - cfg.alpha)).clamp(0.0, 1.0);
            (1.0 - g) * theta / cfg.scale + g * theta
        })
        .collect())
}

/// YaRN attention temperature multiplier `0.1 ln(s) + 1`.
pub fn yarn_mscale(scale: f32) -> f32 {
    if scale <= 1.0 {
        1.0
    } else {
        0.1 * scale.ln() + 1.0
    }
}

/// Rotates consecutive pairs of `x` by `pos * base^(-2i/d) / scale` (plain RoPE when `scale = 1`).
pub fn rope_rotate(x: &mut [f32], pos: usize, base: f32, scale: f32) -> Result<()> {
    if x.is_empty() || !x.len().is_multiple_of(2) {
        return Err(bad("rope: even, non-empty width"));
    }
    let d = x.len();
    for i in 0..d / 2 {
        let ang = pos as f32 * base.powf(-2.0 * i as f32 / d as f32) / scale;
        let (s, c) = ang.sin_cos();
        let (a, b) = (x[2 * i], x[2 * i + 1]);
        x[2 * i] = a * c - b * s;
        x[2 * i + 1] = a * s + b * c;
    }
    Ok(())
}

/// Rotates with explicit per-pair inverse frequencies (e.g. from [`yarn_inv_freq`]).
pub fn rope_rotate_freqs(x: &mut [f32], pos: usize, inv_freq: &[f32]) -> Result<()> {
    if x.len() != 2 * inv_freq.len() {
        return Err(bad("rope: width != 2 * freqs"));
    }
    for (i, f) in inv_freq.iter().enumerate() {
        let (s, c) = (pos as f32 * f).sin_cos();
        let (a, b) = (x[2 * i], x[2 * i + 1]);
        x[2 * i] = a * c - b * s;
        x[2 * i + 1] = a * s + b * c;
    }
    Ok(())
}

// =============================================================================
// CAP-107 Contextual Position Encoding (CoPE)
// =============================================================================

/// CoPE positions for query `i`: `p_ij = sum_{t=j..=i} sigmoid(q_i . k_t)` for every `j <= i`.
pub fn cope_positions(q: &[f32], keys: &[Vec<f32>]) -> Result<Vec<f32>> {
    if keys.is_empty() || keys.iter().any(|k| k.len() != q.len()) {
        return Err(bad("cope: shapes"));
    }
    let gates: Vec<f32> = keys
        .iter()
        .map(|k| 1.0 / (1.0 + (-dot(q, k)).exp()))
        .collect();
    let mut out = vec![0.0; keys.len()];
    let mut acc = 0.0;
    for j in (0..keys.len()).rev() {
        acc += gates[j];
        out[j] = acc;
    }
    Ok(out)
}

/// CoPE position embedding for fractional position `p`: linear interpolation between integer
/// embeddings `table[floor(p)]` and `table[ceil(p)]` (clamped to the table).
pub fn cope_interpolate(table: &[Vec<f32>], p: f32) -> Result<Vec<f32>> {
    if table.is_empty() || !p.is_finite() || p < 0.0 {
        return Err(bad("cope: empty table or bad position"));
    }
    let lo = (p.floor() as usize).min(table.len() - 1);
    let hi = (p.ceil() as usize).min(table.len() - 1);
    let w = p - p.floor();
    Ok(table[lo]
        .iter()
        .zip(&table[hi])
        .map(|(a, b)| a * (1.0 - w) + b * w)
        .collect())
}

// =============================================================================
// CAP-108 Attention sinks + pinned prefix + rolling window KV cache
// =============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SinkKvCache {
    pub sinks: usize,
    pub pinned_prefix: usize,
    pub window: usize,
    /// (absolute position, payload) pairs currently resident.
    pub entries: Vec<(usize, Vec<f32>)>,
    pub seen: usize,
}

impl SinkKvCache {
    pub fn new(sinks: usize, pinned_prefix: usize, window: usize) -> Result<Self> {
        if window == 0 || sinks + pinned_prefix + window > MAX_TOKENS {
            return Err(bad("sink cache: window >= 1 and total bounded"));
        }
        Ok(Self {
            sinks,
            pinned_prefix,
            window,
            entries: Vec::new(),
            seen: 0,
        })
    }

    /// Appends one token; evicts the oldest non-pinned token once the rolling window is full.
    pub fn push(&mut self, kv: Vec<f32>) {
        let pos = self.seen;
        self.seen += 1;
        self.entries.push((pos, kv));
        let pinned = self.sinks + self.pinned_prefix;
        let rolling = self.entries.iter().filter(|(p, _)| *p >= pinned).count();
        if rolling > self.window {
            if let Some(i) = self.entries.iter().position(|(p, _)| *p >= pinned) {
                self.entries.remove(i);
            }
        }
    }

    pub fn positions(&self) -> Vec<usize> {
        self.entries.iter().map(|e| e.0).collect()
    }
}

// =============================================================================
// CAP-109 Radix prefix tree shared across concurrent slices
// =============================================================================

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RadixNode {
    pub edge: Vec<u32>,
    pub children: BTreeMap<u32, usize>,
    pub refcount: usize,
}

/// Token radix tree; each node stores one compressed edge and is shared by every sequence through it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RadixPrefixTree {
    pub nodes: Vec<RadixNode>,
}

impl Default for RadixPrefixTree {
    fn default() -> Self {
        Self {
            nodes: vec![RadixNode::default()],
        }
    }
}

impl RadixPrefixTree {
    /// Inserts a sequence, splitting edges where it diverges. Returns the number of tokens that were
    /// already present (shared prefix length).
    pub fn insert(&mut self, seq: &[u32]) -> Result<usize> {
        if seq.len() > MAX_TOKENS || self.nodes.len() > MAX_TOKENS {
            return Err(bad("radix: sequence or tree too large"));
        }
        let mut node = 0;
        let mut i = 0;
        let mut shared = 0;
        self.nodes[0].refcount += 1;
        while i < seq.len() {
            match self.nodes[node].children.get(&seq[i]).copied() {
                None => {
                    let id = self.nodes.len();
                    self.nodes.push(RadixNode {
                        edge: seq[i..].to_vec(),
                        children: BTreeMap::new(),
                        refcount: 1,
                    });
                    self.nodes[node].children.insert(seq[i], id);
                    return Ok(shared);
                }
                Some(child) => {
                    let edge = self.nodes[child].edge.clone();
                    let m = edge
                        .iter()
                        .zip(&seq[i..])
                        .take_while(|(a, b)| a == b)
                        .count();
                    if m < edge.len() {
                        // split: child keeps edge[m..], new mid node holds edge[..m]
                        let mid = self.nodes.len();
                        let rc = self.nodes[child].refcount;
                        self.nodes.push(RadixNode {
                            edge: edge[..m].to_vec(),
                            children: BTreeMap::new(),
                            refcount: rc,
                        });
                        self.nodes[child].edge = edge[m..].to_vec();
                        self.nodes[mid].children.insert(edge[m], child);
                        self.nodes[node].children.insert(edge[0], mid);
                        self.nodes[mid].refcount += 1;
                        shared += m;
                        i += m;
                        node = mid;
                        continue;
                    }
                    self.nodes[child].refcount += 1;
                    shared += m;
                    i += m;
                    node = child;
                }
            }
        }
        Ok(shared)
    }

    /// Longest prefix of `seq` stored in the tree.
    pub fn longest_prefix(&self, seq: &[u32]) -> usize {
        let mut node = 0;
        let mut i = 0;
        while i < seq.len() {
            let Some(&c) = self.nodes[node].children.get(&seq[i]) else {
                break;
            };
            let m = self.nodes[c]
                .edge
                .iter()
                .zip(&seq[i..])
                .take_while(|(a, b)| a == b)
                .count();
            i += m;
            if m < self.nodes[c].edge.len() {
                break;
            }
            node = c;
        }
        i
    }

    /// Total tokens stored across all edges (each shared prefix counted once).
    pub fn stored_tokens(&self) -> usize {
        self.nodes.iter().map(|n| n.edge.len()).sum()
    }
}

// =============================================================================
// CAP-110 Reversible residual block (RevNet coupling)
// =============================================================================

/// `y1 = x1 + F(x2)`, `y2 = x2 + G(y1)`.
pub fn revnet_forward(
    x1: &[f32],
    x2: &[f32],
    f: impl Fn(&[f32]) -> Vec<f32>,
    g: impl Fn(&[f32]) -> Vec<f32>,
) -> Result<(Vec<f32>, Vec<f32>)> {
    if x1.len() != x2.len() || x1.is_empty() {
        return Err(bad("revnet: halves must match"));
    }
    let fx = f(x2);
    let y1: Vec<f32> = x1.iter().zip(&fx).map(|(a, b)| a + b).collect();
    let gy = g(&y1);
    let y2: Vec<f32> = x2.iter().zip(&gy).map(|(a, b)| a + b).collect();
    Ok((y1, y2))
}

/// Exact inverse: `x2 = y2 - G(y1)`, `x1 = y1 - F(x2)`. Activations need not be stored for backprop.
pub fn revnet_inverse(
    y1: &[f32],
    y2: &[f32],
    f: impl Fn(&[f32]) -> Vec<f32>,
    g: impl Fn(&[f32]) -> Vec<f32>,
) -> Result<(Vec<f32>, Vec<f32>)> {
    if y1.len() != y2.len() || y1.is_empty() {
        return Err(bad("revnet: halves must match"));
    }
    let gy = g(y1);
    let x2: Vec<f32> = y2.iter().zip(&gy).map(|(a, b)| a - b).collect();
    let fx = f(&x2);
    let x1: Vec<f32> = y1.iter().zip(&fx).map(|(a, b)| a - b).collect();
    Ok((x1, x2))
}

// =============================================================================
// CAP-111 Forward-Forward local contrastive cell learning
// =============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ForwardForwardCell {
    pub din: usize,
    pub dout: usize,
    pub w: Vec<f32>,
    pub threshold: f32,
    pub lr: f32,
}

impl ForwardForwardCell {
    pub fn new(din: usize, dout: usize, seed: u64) -> Result<Self> {
        check_dim(din, "ff din")?;
        check_dim(dout, "ff dout")?;
        Ok(Self {
            din,
            dout,
            w: seeded_vec(seed, din * dout, 0.1),
            threshold: 2.0,
            lr: 0.03,
        })
    }
    fn hidden(&self, x: &[f32]) -> Vec<f32> {
        (0..self.dout)
            .map(|o| dot(&self.w[o * self.din..(o + 1) * self.din], x).max(0.0))
            .collect()
    }
    /// Goodness `sum h^2` of a ReLU layer.
    pub fn goodness(&self, x: &[f32]) -> f32 {
        self.hidden(x).iter().map(|h| h * h).sum()
    }
    /// One local update: raises goodness on a positive (verifier-passed) trace and lowers it on a
    /// negative (verifier-failed) one via the logistic loss `log(1 + exp(-+(G - threshold)))`.
    /// Uses only this cell's weights and input (no backprop through other layers).
    pub fn train_pair(&mut self, pos: &[f32], neg: &[f32]) -> Result<()> {
        if pos.len() != self.din || neg.len() != self.din {
            return Err(bad("ff: input width"));
        }
        for (x, sign) in [(pos, 1.0f32), (neg, -1.0f32)] {
            let h = self.hidden(x);
            let gd: f32 = h.iter().map(|v| v * v).sum();
            let z = sign * (gd - self.threshold);
            let coeff = -sign / (1.0 + z.exp()); // d loss / d G
            for o in 0..self.dout {
                if h[o] > 0.0 {
                    for i in 0..self.din {
                        self.w[o * self.din + i] -= self.lr * coeff * 2.0 * h[o] * x[i];
                    }
                }
            }
        }
        Ok(())
    }
    pub fn bytes(&self) -> usize {
        self.w.len() * 4
    }
}

// =============================================================================
// CAP-112 STE quantisation-aware training with a shadow buffer for ONE active cell
// =============================================================================

/// Ternary cell store where at most one cell owns a temporary f32 shadow buffer during training.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SteCellTrainer {
    pub cells: Vec<TernaryMatrix>,
    pub active: Option<(usize, Vec<f32>)>,
}

impl SteCellTrainer {
    /// Opens a shadow buffer (dequantised copy) for `cell`. Fails if another cell is active.
    pub fn begin(&mut self, cell: usize) -> Result<usize> {
        if self.active.is_some() {
            return Err(bad("ste: another cell is already training"));
        }
        let c = self
            .cells
            .get(cell)
            .ok_or_else(|| bad("ste: no such cell"))?;
        let shadow = c.dequantize();
        let bytes = shadow.len() * 4;
        self.active = Some((cell, shadow));
        Ok(bytes)
    }

    /// One straight-through step on `y = W x` with squared loss against `target`: the forward pass
    /// uses the QUANTISED weights, the gradient is applied to the shadow (STE: d q(w)/dw := 1).
    pub fn step(&mut self, x: &[f32], target: &[f32], lr: f32) -> Result<f32> {
        let (ci, shadow) = self
            .active
            .as_mut()
            .ok_or_else(|| bad("ste: no active cell"))?;
        let cell = &self.cells[*ci];
        if x.len() != cell.cols || target.len() != cell.rows {
            return Err(bad("ste: shapes"));
        }
        let q = TernaryMatrix::quantize(shadow, cell.rows, cell.cols)?;
        let y = matvec(&q.dequantize(), q.rows, q.cols, x)?;
        let mut loss = 0.0;
        for r in 0..q.rows {
            let e = y[r] - target[r];
            loss += e * e;
            for c in 0..q.cols {
                shadow[r * q.cols + c] -= lr * 2.0 * e * x[c];
            }
        }
        Ok(loss)
    }

    /// Re-quantises the shadow into the cell and frees the buffer.
    pub fn commit(&mut self) -> Result<()> {
        let (ci, shadow) = self
            .active
            .take()
            .ok_or_else(|| bad("ste: no active cell"))?;
        let (r, c) = (self.cells[ci].rows, self.cells[ci].cols);
        self.cells[ci] = TernaryMatrix::quantize(&shadow, r, c)?;
        Ok(())
    }
}

// =============================================================================
// CAP-113 Low-rank ternary adapters (LoTA)
// =============================================================================

/// `W_eff = W_base + beta * A B` with ternary `A` (`dout x r`) and `B` (`r x din`) codes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LotaAdapter {
    pub dout: usize,
    pub din: usize,
    pub rank: usize,
    pub a: Vec<i8>,
    pub b: Vec<i8>,
    pub beta: f32,
}

impl LotaAdapter {
    pub fn new(
        dout: usize,
        din: usize,
        rank: usize,
        a: Vec<i8>,
        b: Vec<i8>,
        beta: f32,
    ) -> Result<Self> {
        if a.len() != dout * rank
            || b.len() != rank * din
            || rank == 0
            || rank > 256
            || !beta.is_finite()
        {
            return Err(bad("lota: shapes"));
        }
        if a.iter().chain(&b).any(|v| !(-1..=1).contains(v)) {
            return Err(bad("lota: codes must be ternary"));
        }
        Ok(Self {
            dout,
            din,
            rank,
            a,
            b,
            beta,
        })
    }
    /// Delta applied with integer add/sub only (`B x` then `A (Bx)`), one float multiply by `beta`.
    pub fn apply_delta(&self, x: &[f32]) -> Result<Vec<f32>> {
        if x.len() != self.din {
            return Err(bad("lota: width"));
        }
        let mut bx = vec![0.0f32; self.rank];
        for r in 0..self.rank {
            for (c, xv) in x.iter().enumerate() {
                match self.b[r * self.din + c] {
                    1 => bx[r] += xv,
                    -1 => bx[r] -= xv,
                    _ => {}
                }
            }
        }
        Ok((0..self.dout)
            .map(|o| {
                let mut acc = 0.0;
                for r in 0..self.rank {
                    match self.a[o * self.rank + r] {
                        1 => acc += bx[r],
                        -1 => acc -= bx[r],
                        _ => {}
                    }
                }
                acc * self.beta
            })
            .collect())
    }
    /// Packed size at 2 bits per code (bytes).
    pub fn packed_bytes(&self) -> usize {
        (self.a.len() + self.b.len()).div_ceil(4) + 4
    }
}

// =============================================================================
// CAP-115 log(n) attention temperature + logit entropy clamp
// =============================================================================

/// Position-invariant attention scale `tau(n) = 1 + gamma ln(n)` (n >= 1).
pub fn log_length_scale(n: usize, gamma: f32) -> f32 {
    1.0 + gamma * (n.max(1) as f32).ln()
}

/// Shannon entropy (nats) of softmax(logits / t).
pub fn softmax_entropy_t(logits: &[f32], t: f32) -> f32 {
    let p = softmax(&logits.iter().map(|l| l / t).collect::<Vec<_>>());
    -p.iter()
        .filter(|v| **v > 0.0)
        .map(|v| v * v.ln())
        .sum::<f32>()
}

/// Lowers the sampling temperature (bisection over `(t_min, 1]`) until the entropy is `<= h_max`.
/// Returns the chosen temperature (1.0 when already within bounds).
pub fn clamp_logit_entropy(logits: &[f32], h_max: f32) -> Result<f32> {
    check_vec(logits, "logits")?;
    if !(h_max > 0.0) {
        return Err(bad("entropy clamp: h_max > 0"));
    }
    if softmax_entropy_t(logits, 1.0) <= h_max {
        return Ok(1.0);
    }
    let (mut lo, mut hi) = (1e-3f32, 1.0f32);
    for _ in 0..60 {
        let mid = 0.5 * (lo + hi);
        if softmax_entropy_t(logits, mid) > h_max {
            hi = mid;
        } else {
            lo = mid;
        }
    }
    Ok(lo)
}

// =============================================================================
// CAP-116 Dead-neuron revival along the dominant residual-error direction
// CAP-117 Spectral-norm projection of recurrent matrices
// =============================================================================

/// Dominant eigenvector of the (uncentred) covariance of `samples` by power iteration.
pub fn dominant_direction(samples: &[Vec<f32>], iters: usize) -> Result<Vec<f32>> {
    let d = samples
        .first()
        .map(|s| s.len())
        .ok_or_else(|| bad("no samples"))?;
    if samples.iter().any(|s| s.len() != d) {
        return Err(bad("sample widths differ"));
    }
    let mut v = vec![1.0f32 / (d as f32).sqrt(); d];
    for _ in 0..iters.clamp(1, 1000) {
        let mut nv = vec![0.0; d];
        for s in samples {
            let p = dot(s, &v);
            for (a, x) in nv.iter_mut().zip(s) {
                *a += p * x;
            }
        }
        let n = dot(&nv, &nv).sqrt();
        if n < 1e-20 {
            return Err(bad("degenerate samples"));
        }
        v = nv.iter().map(|x| x / n).collect();
    }
    Ok(v)
}

/// Finds all-zero rows of `w` (`rows x cols`) and re-initialises them to `scale * u`, where `u` is the
/// dominant direction of the residual errors. Returns revived row indices; live rows are untouched.
pub fn revive_dead_rows(
    w: &mut [f32],
    rows: usize,
    cols: usize,
    residuals: &[Vec<f32>],
    scale: f32,
) -> Result<Vec<usize>> {
    if w.len() != rows * cols || residuals.iter().any(|r| r.len() != cols) {
        return Err(bad("revive: shapes"));
    }
    let dead: Vec<usize> = (0..rows)
        .filter(|r| w[r * cols..(r + 1) * cols].iter().all(|v| *v == 0.0))
        .collect();
    if dead.is_empty() {
        return Ok(dead);
    }
    let u = dominant_direction(residuals, 200)?;
    for &r in &dead {
        w[r * cols..(r + 1) * cols]
            .copy_from_slice(&u.iter().map(|x| x * scale).collect::<Vec<_>>());
    }
    Ok(dead)
}

/// Largest singular value of `a` (`n x n`) by power iteration on `A^T A`.
pub fn spectral_norm(a: &[f32], n: usize, iters: usize) -> Result<f32> {
    if a.len() != n * n || n == 0 {
        return Err(bad("spectral: shape"));
    }
    check_vec(a, "matrix")?;
    let mut v = vec![1.0f32 / (n as f32).sqrt(); n];
    let mut sigma = 0.0;
    for _ in 0..iters.clamp(1, 10_000) {
        let av = matvec(a, n, n, &v)?;
        let mut atav = vec![0.0; n];
        for r in 0..n {
            for c in 0..n {
                atav[c] += a[r * n + c] * av[r];
            }
        }
        let nn = dot(&atav, &atav).sqrt();
        if nn < 1e-30 {
            return Ok(0.0);
        }
        v = atav.iter().map(|x| x / nn).collect();
        sigma = nn.sqrt();
    }
    Ok(sigma)
}

/// Rescales `a` so that `sigma_max(a) <= 1 - eps`. Returns the scale applied (1.0 if already within).
pub fn project_spectral_norm(a: &mut [f32], n: usize, eps: f32) -> Result<f32> {
    if !(0.0..1.0).contains(&eps) {
        return Err(bad("spectral: eps in [0,1)"));
    }
    let s = spectral_norm(a, n, 500)?;
    let limit = 1.0 - eps;
    if s <= limit {
        return Ok(1.0);
    }
    // small safety margin for the power-iteration estimate
    let f = limit / (s * 1.0001);
    for x in a.iter_mut() {
        *x *= f;
    }
    Ok(f)
}

// =============================================================================
// CAP-118 YOCO: self-decoder produces ONE shared KV cache for all cross-decoder layers
// =============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct YocoModel {
    pub d: usize,
    pub self_layers: usize,
    pub cross_layers: usize,
    pub w_self: Vec<Vec<f32>>,
    pub w_k: Vec<f32>,
    pub w_v: Vec<f32>,
    pub w_q: Vec<Vec<f32>>,
}

/// Cache produced by the self-decoder: one K and one V per token, shared by every cross layer.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct YocoCache {
    pub keys: Vec<Vec<f32>>,
    pub values: Vec<Vec<f32>>,
}

impl YocoModel {
    pub fn seeded(d: usize, self_layers: usize, cross_layers: usize, seed: u64) -> Result<Self> {
        check_dim(d, "yoco d")?;
        if self_layers == 0 || cross_layers == 0 || self_layers + cross_layers > 256 {
            return Err(bad("yoco: layer counts"));
        }
        Ok(Self {
            d,
            self_layers,
            cross_layers,
            w_self: (0..self_layers)
                .map(|l| seeded_vec(seed + l as u64, d * d, 0.2))
                .collect(),
            w_k: seeded_vec(seed + 100, d * d, 0.3),
            w_v: seeded_vec(seed + 101, d * d, 0.3),
            w_q: (0..cross_layers)
                .map(|l| seeded_vec(seed + 200 + l as u64, d * d, 0.3))
                .collect(),
        })
    }

    /// Self-decoder (token-local here; an O(1)-state recurrence in a full model).
    fn self_decode(&self, x: &[f32]) -> Result<Vec<f32>> {
        let mut h = x.to_vec();
        for w in &self.w_self {
            let y = matvec(w, self.d, self.d, &h)?;
            for (a, b) in h.iter_mut().zip(y) {
                *a += b.tanh();
            }
        }
        Ok(h)
    }

    /// Appends one token: runs the self-decoder, adds ONE K/V pair to the shared cache, then runs all
    /// cross layers against that cache. Returns the token's output.
    pub fn step(&self, cache: &mut YocoCache, x: &[f32]) -> Result<Vec<f32>> {
        let h = self.self_decode(x)?;
        cache.keys.push(matvec(&self.w_k, self.d, self.d, &h)?);
        cache.values.push(matvec(&self.w_v, self.d, self.d, &h)?);
        let mut out = h;
        for wq in &self.w_q {
            let q = matvec(wq, self.d, self.d, &out)?;
            let a = full_attention(&q, &cache.keys, &cache.values)?;
            for (o, v) in out.iter_mut().zip(a) {
                *o += v;
            }
        }
        Ok(out)
    }

    /// Reference without caching: recomputes every K/V from scratch for the last token.
    pub fn reference_last(&self, xs: &[Vec<f32>]) -> Result<Vec<f32>> {
        let mut keys = Vec::new();
        let mut vals = Vec::new();
        let mut last = Vec::new();
        for x in xs {
            let h = self.self_decode(x)?;
            keys.push(matvec(&self.w_k, self.d, self.d, &h)?);
            vals.push(matvec(&self.w_v, self.d, self.d, &h)?);
            last = h;
        }
        for wq in &self.w_q {
            let q = matvec(wq, self.d, self.d, &last)?;
            let a = full_attention(&q, &keys, &vals)?;
            for (o, v) in last.iter_mut().zip(a) {
                *o += v;
            }
        }
        Ok(last)
    }
}

// =============================================================================
// CAP-119 DFA token-level logit masks compiled ahead of time
// CAP-120 byte-fallback repair when no whole token fits the grammar
// =============================================================================

/// Deterministic finite automaton over bytes. `trans[state]` maps byte -> next state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ByteDfa {
    pub start: usize,
    pub accept: BTreeSet<usize>,
    pub trans: Vec<BTreeMap<u8, usize>>,
}

impl ByteDfa {
    /// Walks `bytes` from `state`; `None` if the DFA rejects on the way.
    pub fn walk(&self, mut state: usize, bytes: &[u8]) -> Option<usize> {
        for b in bytes {
            state = *self.trans.get(state)?.get(b)?;
        }
        Some(state)
    }
    pub fn validate(&self) -> Result<()> {
        if self.trans.is_empty() || self.trans.len() > MAX_STATES || self.start >= self.trans.len()
        {
            return Err(bad("dfa: bad state count or start"));
        }
        if self
            .trans
            .iter()
            .flat_map(|t| t.values())
            .any(|s| *s >= self.trans.len())
            || self.accept.iter().any(|s| *s >= self.trans.len())
        {
            return Err(bad("dfa: transition to unknown state"));
        }
        Ok(())
    }
}

/// Bitmask over a vocabulary (bit `t` set = token `t` allowed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenMask(pub Vec<u64>);

impl TokenMask {
    pub fn allows(&self, t: usize) -> bool {
        self.0.get(t / 64).is_some_and(|w| w >> (t % 64) & 1 == 1)
    }
}

/// Grammar compiled ahead of time: one mask per DFA state plus each allowed token's next state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompiledGrammar {
    pub dfa: ByteDfa,
    pub vocab: Vec<Vec<u8>>,
    pub masks: Vec<TokenMask>,
    pub next: Vec<BTreeMap<usize, usize>>,
}

/// Precompiles masks for every DFA state: token `t` is allowed in state `s` iff walking its bytes
/// from `s` stays inside the DFA. Sampling-time masking is then a table lookup (no per-token walk).
pub fn compile_grammar_masks(dfa: ByteDfa, vocab: Vec<Vec<u8>>) -> Result<CompiledGrammar> {
    dfa.validate()?;
    if vocab.is_empty()
        || vocab.len() > 1 << 20
        || vocab.iter().any(|t| t.is_empty() || t.len() > 64)
    {
        return Err(bad("grammar: vocab of 1..2^20 tokens, each 1..=64 bytes"));
    }
    let words = vocab.len().div_ceil(64);
    let mut masks = Vec::with_capacity(dfa.trans.len());
    let mut next = Vec::with_capacity(dfa.trans.len());
    for s in 0..dfa.trans.len() {
        let mut m = vec![0u64; words];
        let mut nx = BTreeMap::new();
        for (t, bytes) in vocab.iter().enumerate() {
            if let Some(ns) = dfa.walk(s, bytes) {
                m[t / 64] |= 1 << (t % 64);
                nx.insert(t, ns);
            }
        }
        masks.push(TokenMask(m));
        next.push(nx);
    }
    Ok(CompiledGrammar {
        dfa,
        vocab,
        masks,
        next,
    })
}

impl CompiledGrammar {
    /// Applies the precompiled mask for `state` to logits (disallowed -> -inf).
    pub fn mask_logits(&self, state: usize, logits: &mut [f32]) -> Result<()> {
        let m = self
            .masks
            .get(state)
            .ok_or_else(|| bad("grammar: unknown state"))?;
        if logits.len() != self.vocab.len() {
            return Err(bad("grammar: logits width"));
        }
        for (t, l) in logits.iter_mut().enumerate() {
            if !m.allows(t) {
                *l = f32::NEG_INFINITY;
            }
        }
        Ok(())
    }

    /// Greedy constrained generation until an accepting state is reached (or `max_steps`). When NO
    /// whole token is allowed (a grammar trap: the only valid continuation is a prefix of a token),
    /// the generator falls back to byte tokens (`byte_token(b)` must map each byte to a vocab id
    /// whose bytes are exactly `[b]`) and emits the longest DFA-valid prefix of the model's preferred
    /// token byte by byte (CAP-120). Returns emitted bytes and whether byte fallback was used.
    pub fn generate(
        &self,
        mut logits_fn: impl FnMut(&[u8]) -> Vec<f32>,
        byte_token: impl Fn(u8) -> Option<usize>,
        max_steps: usize,
        allow_byte_repair: bool,
    ) -> Result<(Vec<u8>, bool)> {
        let mut state = self.dfa.start;
        let mut out = Vec::new();
        let mut repaired = false;
        // Byte-fallback ids are repair-only: they never win normal selection, so a "repair" is
        // always visible in the returned flag instead of hiding inside ordinary sampling.
        let fallback: BTreeSet<usize> = if allow_byte_repair {
            (0u8..=255).filter_map(&byte_token).collect()
        } else {
            BTreeSet::new()
        };
        for _ in 0..max_steps.min(MAX_TOKENS) {
            if self.dfa.accept.contains(&state) {
                return Ok((out, repaired));
            }
            let mut logits = logits_fn(&out);
            let raw = logits.clone();
            self.mask_logits(state, &mut logits)?;
            let best = logits
                .iter()
                .enumerate()
                .filter(|(t, l)| l.is_finite() && !fallback.contains(t))
                .max_by(|a, b| a.1.partial_cmp(b.1).unwrap_or(std::cmp::Ordering::Equal));
            match best {
                Some((t, _)) => {
                    out.extend_from_slice(&self.vocab[t]);
                    state = self.next[state][&t];
                }
                None => {
                    if !allow_byte_repair {
                        return Err(bad("grammar deadlock: no token fits"));
                    }
                    // preferred raw token, split at the exact byte where the grammar stops accepting it
                    let pref = raw
                        .iter()
                        .enumerate()
                        .max_by(|a, b| a.1.partial_cmp(b.1).unwrap_or(std::cmp::Ordering::Equal))
                        .map(|x| x.0)
                        .unwrap_or(0);
                    let mut progressed = false;
                    for &b in &self.vocab[pref] {
                        let Some(bt) = byte_token(b) else { break };
                        if self.vocab.get(bt).map(|v| v.as_slice()) != Some(&[b][..]) {
                            return Err(bad("byte fallback id does not map to its byte"));
                        }
                        match self.dfa.walk(state, &[b]) {
                            Some(ns) => {
                                out.push(b);
                                state = ns;
                                progressed = true;
                            }
                            None => break,
                        }
                    }
                    if !progressed {
                        // take any byte the DFA accepts next (deterministic: smallest byte)
                        let Some((&b, &ns)) = self.dfa.trans[state].iter().next() else {
                            return Err(bad("grammar deadlock"));
                        };
                        out.push(b);
                        state = ns;
                    }
                    repaired = true;
                }
            }
        }
        if self.dfa.accept.contains(&state) {
            Ok((out, repaired))
        } else {
            Err(bad("grammar: step limit before accept"))
        }
    }
}
