// =============================================================================
// File: crates/nexus-ternary-kernels/src/ops.rs
// Purpose: Track 2 neural inference math primitives for Transformer, Sparse MoE,
//          and Mamba/SSM execution (RMSNorm, RoPE, Softmax, SiLU, Softplus,
//          SwiGLU, GQA Attention with KV-cache, MoE Top-k Routing, F32/F16/
//          Q8_0/Q4_0 matrix-vector products).
// Inputs/Outputs: Operates on bounded slices of FP32 activations and quantized
//                 weight byte buffers (including zero-copy `memmap2` slices).
// Trust Boundaries: Untrusted model weight slices and dimension metadata.
// Security Controls:
//   - NIST SP 800-53 SI-10 (Information Input Validation).
//   - NIST SP 800-218 PW.4 (Memory Safe Systems Programming).
//   - CWE-125 / CWE-787 (Out-of-bounds Read/Write prevention): Explicit length
//     and shape validation before indexing or SIMD dispatch.
//   - CWE-190 (Integer Overflow): Checked arithmetic on matrix dimensions.
//   - CWE-369 (Divide By Zero prevention): Safe epsilon/zero guards in norms,
//     softmax, GQA scaling, and MoE probability renormalization.
// Dependencies: `crate::simd`, `crate::TernaryError`.
// =============================================================================

use crate::simd::{dot_f32_dispatch, matvec_f16_dispatch, matvec_q8_0_dispatch};
use crate::TernaryError;

/// Converts an IEEE 754 binary16 (`f16`) bit pattern to `f32`.
///
/// Handles zeros, subnormals, normal numbers, infinities, and NaNs accurately.
///
/// # Security
/// Pure bit-level conversion with no unsafe memory access (`CWE-125`).
#[inline]
pub fn f16_to_f32(h: u16) -> f32 {
    let sign = ((h >> 15) & 1) as u32;
    let exp = ((h >> 10) & 0x1f) as u32;
    let man = (h & 0x3ff) as u32;
    let bits = if exp == 0 {
        if man == 0 {
            sign << 31
        } else {
            // Normalize binary16 subnormal into binary32 normal representation.
            let mut e = 127 - 15 + 1;
            let mut m = man;
            while (m & 0x400) == 0 {
                m <<= 1;
                e -= 1;
            }
            (sign << 31) | ((e as u32) << 23) | ((m & 0x3ff) << 13)
        }
    } else if exp == 31 {
        (sign << 31) | (0xff << 23) | (man << 13)
    } else {
        (sign << 31) | ((exp + 127 - 15) << 23) | (man << 13)
    };
    f32::from_bits(bits)
}

/// Converts an `f32` value to IEEE 754 binary16 (`f16`) using round-to-nearest-even.
///
/// # Security
/// Pure bit-level conversion; clamps overflow cleanly to binary16 infinity (`CWE-190`).
#[inline]
pub fn f32_to_f16(f: f32) -> u16 {
    let x = f.to_bits();
    let sign = ((x >> 16) & 0x8000) as u16;
    let exp = ((x >> 23) & 0xff) as i32;
    let man = x & 0x7f_ffff;
    if exp == 0xff {
        return sign | 0x7c00 | if man != 0 { 0x200 } else { 0 };
    }
    let e = exp - 127 + 15;
    if e >= 31 {
        return sign | 0x7c00;
    }
    if e <= 0 {
        if e < -10 {
            return sign;
        }
        let m = man | 0x80_0000;
        let shift = (14 - e) as u32;
        let mut h = (m >> shift) as u16;
        let rem = m & ((1 << shift) - 1);
        let half = 1 << (shift - 1);
        if rem > half || (rem == half && (h & 1) == 1) {
            h = h.wrapping_add(1);
        }
        return sign | h;
    }
    let mut h = sign | ((e as u16) << 10) | ((man >> 13) as u16);
    let rem = man & 0x1fff;
    if rem > 0x1000 || (rem == 0x1000 && (h & 1) == 1) {
        h = h.wrapping_add(1);
    }
    h
}

/// Computes the SiLU (Swish) activation: `x * sigmoid(x) = x / (1 + exp(-x))`.
#[inline]
pub fn silu(x: f32) -> f32 {
    x / (1.0 + (-x).exp())
}

/// Computes the numerically stable Softplus activation: `ln(1 + exp(x))`.
///
/// Avoids floating-point overflow for large positive inputs (`x > 20.0`) and
/// underflow loss for large negative inputs (`x < -20.0`).
#[inline]
pub fn softplus(x: f32) -> f32 {
    if x > 20.0 {
        x
    } else if x < -20.0 {
        x.exp()
    } else {
        (1.0 + x.exp()).ln()
    }
}

/// Computes element-wise SwiGLU activation: `out[i] = silu(gate[i]) * up[i]`.
///
/// # Security
/// Validates exact slice length parity before element access (`CWE-125` / `CWE-787`).
pub fn swiglu_elementwise(gate: &[f32], up: &[f32], out: &mut [f32]) -> Result<(), TernaryError> {
    if gate.len() != up.len() {
        return Err(TernaryError::InputLengthMismatch {
            expected: gate.len(),
            found: up.len(),
        });
    }
    if out.len() != gate.len() {
        return Err(TernaryError::InputLengthMismatch {
            expected: gate.len(),
            found: out.len(),
        });
    }
    for i in 0..gate.len() {
        out[i] = silu(gate[i]) * up[i];
    }
    Ok(())
}

/// Applies Root Mean Square Layer Normalization (RMSNorm):
/// `out[i] = (x[i] / sqrt(mean(x^2) + eps)) * weight[i]`.
///
/// # Security
/// - CWE-125 / CWE-787: Validates `x.len() == weight.len() == out.len()` and non-empty input.
/// - CWE-369: Guards against division by zero via `eps.max(1e-12)`.
pub fn rmsnorm(x: &[f32], weight: &[f32], eps: f32, out: &mut [f32]) -> Result<(), TernaryError> {
    if x.is_empty() {
        return Err(TernaryError::ZeroDimensions { rows: 0, cols: 0 });
    }
    if weight.len() != x.len() {
        return Err(TernaryError::WeightLengthMismatch {
            expected: x.len(),
            found: weight.len(),
        });
    }
    if out.len() != x.len() {
        return Err(TernaryError::InputLengthMismatch {
            expected: x.len(),
            found: out.len(),
        });
    }

    let mut sum_sq = 0.0f64;
    for &v in x {
        let vf = v as f64;
        sum_sq += vf * vf;
    }
    // SECURITY: Clamp epsilon to positive floor to prevent division by zero (CWE-369).
    let safe_eps = (eps as f64).max(1e-12);
    let inv_rms = (1.0 / ((sum_sq / (x.len() as f64)) + safe_eps).sqrt()) as f32;

    for i in 0..x.len() {
        out[i] = x[i] * inv_rms * weight[i];
    }
    Ok(())
}

/// Applies numerically stable softmax in-place over `logits`.
///
/// # Security
/// Safe on empty slices and non-finite edge cases; avoids division by zero (`CWE-369`).
pub fn softmax_inplace(logits: &mut [f32]) {
    if logits.is_empty() {
        return;
    }
    let max_val = logits
        .iter()
        .copied()
        .fold(f32::NEG_INFINITY, |a, b| a.max(b));
    let mut sum = 0.0f64;
    for v in logits.iter_mut() {
        let e = (*v - max_val).exp();
        *v = e;
        sum += e as f64;
    }
    if sum > 0.0 && sum.is_finite() {
        let inv = (1.0 / sum) as f32;
        for v in logits.iter_mut() {
            *v *= inv;
        }
    } else {
        // Fallback uniform distribution if all values underflowed.
        let uniform = 1.0 / (logits.len() as f32);
        for v in logits.iter_mut() {
            *v = uniform;
        }
    }
}

/// Applies Rotary Positional Embeddings (RoPE, NeoX split-half convention) in-place
/// across `num_heads` heads of dimension `head_dim` at token position `pos`.
///
/// Pairs `(i, i + head_dim / 2)` are rotated by angle `pos * theta^(-2*i / head_dim)`.
///
/// # Security
/// Validates even `head_dim > 0`, `num_heads > 0`, checked product, and slice bounds (`CWE-125`, `CWE-190`).
pub fn rope_inplace(
    vec: &mut [f32],
    num_heads: usize,
    head_dim: usize,
    pos: usize,
    theta: f32,
) -> Result<(), TernaryError> {
    if num_heads == 0 || head_dim == 0 || head_dim & 1 != 0 {
        return Err(TernaryError::CorruptData(format!(
            "Invalid RoPE shape: num_heads={num_heads}, head_dim={head_dim} (must be non-zero even)"
        )));
    }
    let expected = num_heads
        .checked_mul(head_dim)
        .ok_or_else(|| TernaryError::CorruptData("RoPE dimension overflow".into()))?;
    if vec.len() != expected {
        return Err(TernaryError::InputLengthMismatch {
            expected,
            found: vec.len(),
        });
    }
    let safe_theta = if theta > 0.0 && theta.is_finite() {
        theta as f64
    } else {
        10_000.0
    };
    let half = head_dim / 2;
    let pos_f = pos as f64;

    // Angles depend on the frequency index, not the head. Compute them once
    // per index rather than repeating transcendental work for every head.
    for i in 0..half {
        let freq = safe_theta.powf(-((2 * i) as f64) / (head_dim as f64));
        let angle = pos_f * freq;
        let (sin_a, cos_a) = angle.sin_cos();
        for h in 0..num_heads {
            let base = h * head_dim;
            let x0 = vec[base + i] as f64;
            let x1 = vec[base + i + half] as f64;
            vec[base + i] = (x0 * cos_a - x1 * sin_a) as f32;
            vec[base + i + half] = (x0 * sin_a + x1 * cos_a) as f32;
        }
    }
    Ok(())
}

/// Applies Rotary Positional Embeddings (RoPE, GGML/Llama interleaved-pair convention)
/// in-place across `num_heads` heads of dimension `head_dim` at token position `pos`.
///
/// Pairs `(2*i, 2*i + 1)` are rotated by angle `pos * theta^(-2*i / head_dim)`.
///
/// # Security
/// Validates even `head_dim > 0`, `num_heads > 0`, checked product, and slice bounds (`CWE-125`, `CWE-190`).
pub fn rope_inplace_interleaved(
    vec: &mut [f32],
    num_heads: usize,
    head_dim: usize,
    pos: usize,
    theta: f32,
) -> Result<(), TernaryError> {
    if num_heads == 0 || head_dim == 0 || head_dim & 1 != 0 {
        return Err(TernaryError::CorruptData(format!(
            "Invalid RoPE shape: num_heads={num_heads}, head_dim={head_dim} (must be non-zero even)"
        )));
    }
    let expected = num_heads
        .checked_mul(head_dim)
        .ok_or_else(|| TernaryError::CorruptData("RoPE dimension overflow".into()))?;
    if vec.len() != expected {
        return Err(TernaryError::InputLengthMismatch {
            expected,
            found: vec.len(),
        });
    }
    let safe_theta = if theta > 0.0 && theta.is_finite() {
        theta as f64
    } else {
        10_000.0
    };
    let half = head_dim / 2;
    let pos_f = pos as f64;

    // Every head uses the same angle for a given frequency index.
    for i in 0..half {
        let freq = safe_theta.powf(-((2 * i) as f64) / (head_dim as f64));
        let angle = pos_f * freq;
        let (sin_a, cos_a) = angle.sin_cos();
        for h in 0..num_heads {
            let base = h * head_dim;
            let x0 = vec[base + 2 * i] as f64;
            let x1 = vec[base + 2 * i + 1] as f64;
            vec[base + 2 * i] = (x0 * cos_a - x1 * sin_a) as f32;
            vec[base + 2 * i + 1] = (x0 * sin_a + x1 * cos_a) as f32;
        }
    }
    Ok(())
}

/// Applies RoPE using per-frequency GGUF `rope_freqs.weight` divisors.
/// A divisor of one is ordinary RoPE; a larger divisor reduces the angle.
/// Both interleaved and split-half layouts are supported.
pub fn rope_inplace_with_factors(
    vec: &mut [f32],
    num_heads: usize,
    head_dim: usize,
    pos: usize,
    theta: f32,
    factors: &[f32],
    interleaved: bool,
) -> Result<(), TernaryError> {
    if num_heads == 0 || head_dim == 0 || head_dim & 1 != 0 {
        return Err(TernaryError::CorruptData(
            "invalid scaled RoPE shape".into(),
        ));
    }
    let expected = num_heads
        .checked_mul(head_dim)
        .ok_or_else(|| TernaryError::CorruptData("RoPE dimension overflow".into()))?;
    if vec.len() != expected {
        return Err(TernaryError::InputLengthMismatch {
            expected,
            found: vec.len(),
        });
    }
    let half = head_dim / 2;
    if factors.len() != half || factors.iter().any(|v| !v.is_finite() || *v <= 0.0) {
        return Err(TernaryError::CorruptData(
            "invalid RoPE frequency factors".into(),
        ));
    }
    let safe_theta = if theta > 0.0 && theta.is_finite() {
        theta as f64
    } else {
        10_000.0
    };
    for (i, &factor) in factors.iter().enumerate() {
        let frequency = safe_theta.powf(-((2 * i) as f64) / (head_dim as f64));
        let angle = (pos as f64) * frequency / (factor as f64);
        let (sin_a, cos_a) = angle.sin_cos();
        for h in 0..num_heads {
            let base = h * head_dim;
            let (x, y) = if interleaved {
                (base + 2 * i, base + 2 * i + 1)
            } else {
                (base + i, base + i + half)
            };
            let a = vec[x] as f64;
            let b = vec[y] as f64;
            vec[x] = (a * cos_a - b * sin_a) as f32;
            vec[y] = (a * sin_a + b * cos_a) as f32;
        }
    }
    Ok(())
}

/// Everything a RoPE variant needs (mock audit MA-22, MA-23): partial rotary (`rope_dim < head_dim`, Phi-4-mini
/// rotates 96 of 128 dimensions), linear position scaling (`freq_scale`, Gemma 3 global layers use 1/8), per-frequency
/// divisors (`factors`, Llama 3 `rope_freqs` and Phi-3 LongRoPE) and an attention factor (`mscale`, LongRoPE multiplies
/// cos and sin by it). The angle of frequency `i` is `pos * freq_scale * theta^(-2i / rope_dim) / factors[i]`, the
/// llama.cpp / Hugging Face definition. Dimensions at or beyond `rope_dim` are left unrotated.
#[derive(Debug, Clone, Copy)]
pub struct RopeSpec<'a> {
    pub head_dim: usize,
    pub rope_dim: usize,
    pub theta: f32,
    pub freq_scale: f32,
    pub factors: Option<&'a [f32]>,
    pub interleaved: bool,
    pub mscale: f32,
    /// YaRN `(factor, original_ctx, beta_fast, beta_slow)` (gpt-oss: 32, 4096, 32, 1). When set, `freq_scale` is
    /// ignored and the llama.cpp `rope_yarn` blend is used: interpolation by `1/factor` mixed with extrapolation by the
    /// correction ramp, and the attention factor gains `1 + 0.1 ln(factor)`.
    pub yarn: Option<(f32, usize, f32, f32)>,
}

/// llama.cpp `ggml_rope_yarn_corr_dims`: the dimension range over which YaRN blends interpolation and extrapolation.
fn yarn_corr_dims(
    n_dims: usize,
    n_ctx_orig: usize,
    base: f64,
    beta_fast: f64,
    beta_slow: f64,
) -> (f64, f64) {
    let corr = |n_rot: f64| {
        n_dims as f64 * ((n_ctx_orig as f64) / (n_rot * 2.0 * std::f64::consts::PI)).ln()
            / (2.0 * base.ln())
    };
    let low = corr(beta_fast).floor().max(0.0);
    let high = corr(beta_slow).ceil().min(n_dims as f64 - 1.0);
    (low, high)
}

/// Applies the RoPE variant described by `spec` to `num_heads` heads in place.
///
/// # Security
/// Validates the shape (`rope_dim` even, non-zero, at most `head_dim`), the checked length product, the factor count
/// and that every scalar is finite and positive before touching the slice (`CWE-20`, `CWE-125`, `CWE-190`).
pub fn rope_apply(
    vec: &mut [f32],
    num_heads: usize,
    pos: usize,
    spec: &RopeSpec<'_>,
) -> Result<(), TernaryError> {
    let RopeSpec {
        head_dim,
        rope_dim,
        theta,
        freq_scale,
        factors,
        interleaved,
        mscale,
        yarn,
    } = *spec;
    if num_heads == 0 || head_dim == 0 || rope_dim == 0 || rope_dim & 1 != 0 || rope_dim > head_dim
    {
        return Err(TernaryError::CorruptData(format!(
            "invalid RoPE shape: heads={num_heads}, head_dim={head_dim}, rope_dim={rope_dim}"
        )));
    }
    let expected = num_heads
        .checked_mul(head_dim)
        .ok_or_else(|| TernaryError::CorruptData("RoPE dimension overflow".into()))?;
    if vec.len() != expected {
        return Err(TernaryError::InputLengthMismatch {
            expected,
            found: vec.len(),
        });
    }
    let half = rope_dim / 2;
    if let Some(f) = factors {
        if f.len() != half || f.iter().any(|v| !v.is_finite() || *v <= 0.0) {
            return Err(TernaryError::CorruptData(
                "invalid RoPE frequency factors".into(),
            ));
        }
    }
    if !(theta.is_finite() && theta > 0.0)
        || !(freq_scale.is_finite() && freq_scale > 0.0)
        || !(mscale.is_finite() && mscale > 0.0)
    {
        return Err(TernaryError::CorruptData(
            "invalid RoPE base, scale or attention factor".into(),
        ));
    }
    if let Some((factor, orig, bf, bs)) = yarn {
        if !(factor.is_finite() && factor >= 1.0)
            || orig == 0
            || !(bf.is_finite() && bs.is_finite() && bf > 0.0 && bs > 0.0)
        {
            return Err(TernaryError::CorruptData("invalid YaRN parameters".into()));
        }
    }
    // LAT-A3: the scaled (sin, cos) of every frequency depends only on the position and the spec's scalars, not on
    // the layer or on q vs k. A token's q and k in every layer reuse one table from a small per-thread cache instead
    // of 2 x layers x rope_dim/2 f64 `powf` + `sin_cos`. The table holds exactly the values the loop computed before
    // (same function, same f64 operations), so the rotation is bit-identical.
    ROPE_TABLES.with(|cell| {
        let mut cache = cell.borrow_mut();
        let idx = match cache.entries.iter().position(|(k, _)| k.matches(pos, spec)) {
            Some(i) => i,
            None => {
                let table = rope_table(pos, spec, half);
                let key = RopeKey::of(pos, spec);
                // SECURITY: fixed number of entries, each at most rope_dim/2 pairs (CWE-400).
                if cache.entries.len() < ROPE_CACHE_ENTRIES {
                    cache.entries.push((key, table));
                    cache.entries.len() - 1
                } else {
                    let slot = cache.next_victim;
                    cache.next_victim = (slot + 1) % ROPE_CACHE_ENTRIES;
                    cache.entries[slot] = (key, table);
                    slot
                }
            }
        };
        let table = &cache.entries[idx].1;
        for (i, &(sin_a, cos_a)) in table.iter().enumerate() {
            for h in 0..num_heads {
                let base = h * head_dim;
                let (x, y) = if interleaved {
                    (base + 2 * i, base + 2 * i + 1)
                } else {
                    (base + i, base + i + half)
                };
                let a = vec[x] as f64;
                let b = vec[y] as f64;
                vec[x] = (a * cos_a - b * sin_a) as f32;
                vec[y] = (a * sin_a + b * cos_a) as f32;
            }
        }
    });
    Ok(())
}

/// LAT-A3: tables kept per thread (q and k of one token, then the next layer, run on the same thread).
const ROPE_CACHE_ENTRIES: usize = 4;

/// Identity of one RoPE angle table: the position and every spec scalar the angles depend on, compared by bits
/// (a NaN or a changed factor can never alias a cached table). `head_dim`, the head count and `interleaved` only
/// choose which elements are rotated, so they are not part of the key.
#[derive(Clone)]
struct RopeKey {
    pos: usize,
    rope_dim: usize,
    theta: u32,
    freq_scale: u32,
    mscale: u32,
    yarn: Option<(u32, usize, u32, u32)>,
    factors: Option<Vec<u32>>,
}

impl RopeKey {
    fn of(pos: usize, s: &RopeSpec<'_>) -> Self {
        Self {
            pos,
            rope_dim: s.rope_dim,
            theta: s.theta.to_bits(),
            freq_scale: s.freq_scale.to_bits(),
            mscale: s.mscale.to_bits(),
            yarn: s
                .yarn
                .map(|(f, o, a, b)| (f.to_bits(), o, a.to_bits(), b.to_bits())),
            factors: s.factors.map(|f| f.iter().map(|v| v.to_bits()).collect()),
        }
    }

    /// True when this key equals [`RopeKey::of`]`(pos, s)`, without allocating.
    fn matches(&self, pos: usize, s: &RopeSpec<'_>) -> bool {
        self.pos == pos
            && self.rope_dim == s.rope_dim
            && self.theta == s.theta.to_bits()
            && self.freq_scale == s.freq_scale.to_bits()
            && self.mscale == s.mscale.to_bits()
            && self.yarn
                == s.yarn
                    .map(|(f, o, a, b)| (f.to_bits(), o, a.to_bits(), b.to_bits()))
            && match (&self.factors, s.factors) {
                (None, None) => true,
                (Some(k), Some(f)) => {
                    k.len() == f.len() && k.iter().zip(f).all(|(a, b)| *a == b.to_bits())
                }
                _ => false,
            }
    }
}

/// Small round-robin cache of RoPE angle tables.
#[derive(Default)]
struct RopeCache {
    entries: Vec<(RopeKey, Vec<(f64, f64)>)>,
    next_victim: usize,
}

thread_local! {
    static ROPE_TABLES: std::cell::RefCell<RopeCache> = std::cell::RefCell::new(RopeCache::default());
}

/// The scaled `(sin, cos)` of each of the `half` frequencies at `pos`: the exact per-frequency computation
/// `rope_apply` always did (llama.cpp / Hugging Face angles, LongRoPE divisors, YaRN ramp, attention factor).
/// The caller has validated `spec` (finite positive scalars, `half` factors).
fn rope_table(pos: usize, spec: &RopeSpec<'_>, half: usize) -> Vec<(f64, f64)> {
    let RopeSpec {
        rope_dim,
        theta,
        freq_scale,
        factors,
        mscale,
        yarn,
        ..
    } = *spec;
    let corr = yarn.map(|(_, orig, bf, bs)| {
        yarn_corr_dims(rope_dim, orig, theta as f64, bf as f64, bs as f64)
    });
    let yarn_mscale = yarn.map_or(1.0, |(factor, ..)| 1.0 + 0.1 * (factor as f64).ln());
    let pos_f = pos as f64
        * if yarn.is_some() {
            1.0
        } else {
            freq_scale as f64
        };
    (0..half)
        .map(|i| {
            let freq = (theta as f64).powf(-((2 * i) as f64) / (rope_dim as f64));
            let divisor = factors.map_or(1.0, |f| f[i] as f64);
            let mut angle = pos_f * freq / divisor;
            if let (Some((factor, ..)), Some((low, high))) = (yarn, corr) {
                // rope_yarn_ramp(i0 = 2i): 1 below `low` (extrapolate), 0 above `high` (interpolate).
                let y = (i as f64 - low) / (high - low).max(0.001);
                let mix = 1.0 - y.clamp(0.0, 1.0);
                angle = (angle / factor as f64) * (1.0 - mix) + angle * mix;
            }
            let (sin_a, cos_a) = angle.sin_cos();
            let m = mscale as f64 * yarn_mscale;
            (sin_a * m, cos_a * m)
        })
        .collect()
}

/// GELU with the tanh approximation (`gelu_pytorch_tanh`, used by Gemma's GeGLU MLP).
#[inline]
pub fn gelu_tanh(x: f32) -> f32 {
    const SQRT_2_OVER_PI: f32 = 0.797_884_6;
    0.5 * x * (1.0 + (SQRT_2_OVER_PI * (x + 0.044_715 * x * x * x)).tanh())
}

/// GeGLU: `out[i] = gelu_tanh(gate[i]) * up[i]` (Gemma 1/2/3 MLP).
///
/// # Security
/// Validates exact slice length parity before element access (`CWE-125` / `CWE-787`).
pub fn geglu_elementwise(gate: &[f32], up: &[f32], out: &mut [f32]) -> Result<(), TernaryError> {
    if gate.len() != up.len() || out.len() != gate.len() {
        return Err(TernaryError::InputLengthMismatch {
            expected: gate.len(),
            found: if up.len() != gate.len() {
                up.len()
            } else {
                out.len()
            },
        });
    }
    for i in 0..gate.len() {
        out[i] = gelu_tanh(gate[i]) * up[i];
    }
    Ok(())
}

/// Computes a single autoregressive Grouped-Query Attention (GQA) step over cached
/// keys and values.
///
/// # Layout
/// - `q`: `[num_q_heads * head_dim]`
/// - `k_cache`, `v_cache`: `[seq_len * num_kv_heads * head_dim]` (flattened `[t, kv_head, d]`)
/// - `out`: `[num_q_heads * head_dim]`
///
/// # Security
/// - CWE-125 / CWE-787: Validates all slice sizes and `num_q_heads % num_kv_heads == 0`.
/// - CWE-190 / CWE-369: Checked dimension multiplication and positive `head_dim` check.
#[allow(clippy::too_many_arguments)]
pub fn gqa_attention_step(
    q: &[f32],
    k_cache: &[f32],
    v_cache: &[f32],
    seq_len: usize,
    num_q_heads: usize,
    num_kv_heads: usize,
    head_dim: usize,
    out: &mut [f32],
) -> Result<(), TernaryError> {
    if seq_len == 0 || num_q_heads == 0 || num_kv_heads == 0 || head_dim == 0 {
        return Err(TernaryError::ZeroDimensions {
            rows: num_q_heads,
            cols: head_dim,
        });
    }
    if num_q_heads.checked_rem(num_kv_heads) != Some(0) {
        return Err(TernaryError::CorruptData(format!(
            "num_q_heads ({num_q_heads}) must be divisible by num_kv_heads ({num_kv_heads})"
        )));
    }

    let q_len = num_q_heads
        .checked_mul(head_dim)
        .ok_or_else(|| TernaryError::CorruptData("GQA q dimension overflow".into()))?;
    let kv_stride = num_kv_heads
        .checked_mul(head_dim)
        .ok_or_else(|| TernaryError::CorruptData("GQA kv dimension overflow".into()))?;
    let cache_needed = seq_len
        .checked_mul(kv_stride)
        .ok_or_else(|| TernaryError::CorruptData("GQA cache length overflow".into()))?;

    if q.len() != q_len || out.len() != q_len {
        return Err(TernaryError::InputLengthMismatch {
            expected: q_len,
            found: if q.len() != q_len { q.len() } else { out.len() },
        });
    }
    if k_cache.len() < cache_needed || v_cache.len() < cache_needed {
        return Err(TernaryError::InputLengthMismatch {
            expected: cache_needed,
            found: k_cache.len().min(v_cache.len()),
        });
    }

    let group_size = num_q_heads / num_kv_heads;
    let scale = 1.0 / (head_dim as f32).sqrt();
    // LAT-10: group-shared KV loads — each key and value row is read once per KV group and
    // applied across all query heads in that group. Per-head arithmetic and accumulation order
    // stay bit-identical to scoring each query head separately.
    let mut scores = vec![0.0f32; group_size * seq_len];

    for kvh in 0..num_kv_heads {
        let q_start = kvh * group_size;
        for t in 0..seq_len {
            let k_off = t * kv_stride + kvh * head_dim;
            let k_slice = &k_cache[k_off..k_off + head_dim];
            for g in 0..group_size {
                let qh = q_start + g;
                let q_slice = &q[qh * head_dim..(qh + 1) * head_dim];
                scores[g * seq_len + t] = dot_f32_dispatch(q_slice, k_slice) * scale;
            }
        }

        for g in 0..group_size {
            softmax_inplace(&mut scores[g * seq_len..(g + 1) * seq_len]);
            let qh = q_start + g;
            out[qh * head_dim..(qh + 1) * head_dim].fill(0.0);
        }

        for t in 0..seq_len {
            let v_off = t * kv_stride + kvh * head_dim;
            let v_slice = &v_cache[v_off..v_off + head_dim];
            for g in 0..group_size {
                let w = scores[g * seq_len + t];
                let qh = q_start + g;
                let out_slice = &mut out[qh * head_dim..(qh + 1) * head_dim];
                for d in 0..head_dim {
                    out_slice[d] += w * v_slice[d];
                }
            }
        }
    }

    Ok(())
}

/// Paged-KV variant of [`gqa_attention_step`]: keys and values live in fixed-size pages of `page_tokens` tokens
/// (`k_pages[i]`/`v_pages[i]` each hold `page_tokens * num_kv_heads * head_dim` floats) instead of one contiguous
/// buffer. The arithmetic and its order are identical to the contiguous kernel, so results are bit-identical
/// (PagedAttention, Kwon et al. 2023, block-table gather).
///
/// # Security
/// Every page access is bounds-checked against `seq_len` and the page count before slicing (`CWE-125`).
#[allow(clippy::too_many_arguments)]
pub fn gqa_attention_step_paged(
    q: &[f32],
    k_pages: &[&[f32]],
    v_pages: &[&[f32]],
    page_tokens: usize,
    seq_len: usize,
    num_q_heads: usize,
    num_kv_heads: usize,
    head_dim: usize,
    out: &mut [f32],
) -> Result<(), TernaryError> {
    gqa_attention_step_paged_ext(
        q,
        k_pages,
        v_pages,
        page_tokens,
        seq_len,
        num_q_heads,
        num_kv_heads,
        head_dim,
        AttentionOptions::default(),
        out,
    )
}

/// Softmax over `scores` plus one extra logit `sink` whose probability is dropped (gpt-oss attention sinks).
///
/// Public so the runtime's compressed-KV attention (`kv_attention.rs`) uses the same arithmetic.
pub fn softmax_with_sink(scores: &mut [f32], sink: f32) {
    let max = scores.iter().copied().fold(sink, f32::max);
    let mut sum = ((sink - max) as f64).exp();
    for v in scores.iter_mut() {
        let e = (*v - max).exp();
        *v = e;
        sum += e as f64;
    }
    let inv = if sum > 0.0 && sum.is_finite() {
        (1.0 / sum) as f32
    } else {
        0.0
    };
    scores.iter_mut().for_each(|v| *v *= inv);
}

/// Per-layer attention variations used by Gemma 2/3 and Phi-3 (mock audit MA-22, MA-23).
///
/// * `window`: sliding-window attention. Only the last `window` cached tokens (the current one included) are
///   attended, the llama.cpp "standard" rule: a key at position `p0` is masked for a query at `p1` when
///   `p1 - p0 >= window`.
/// * `scale`: the score scale; `None` is `1 / sqrt(head_dim)`.
/// * `softcap`: Gemma 2 logit soft-capping, `score = cap * tanh(score / cap)`.
/// * `sinks`: gpt-oss attention sinks, one logit per query head that joins the softmax denominator but has no value
///   (weights = `exp(s_t) / (sum exp(s) + exp(sink))`).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct AttentionOptions<'a> {
    pub window: Option<usize>,
    pub scale: Option<f32>,
    pub softcap: Option<f32>,
    pub sinks: Option<&'a [f32]>,
}

/// [`gqa_attention_step_paged`] with [`AttentionOptions`].
///
/// # Security
/// Same bounds checks as the plain kernel (`CWE-125`, `CWE-787`); a zero window, a non-finite or non-positive scale
/// or soft-cap is refused (`CWE-20`, `CWE-369`).
#[allow(clippy::too_many_arguments)]
pub fn gqa_attention_step_paged_ext(
    q: &[f32],
    k_pages: &[&[f32]],
    v_pages: &[&[f32]],
    page_tokens: usize,
    seq_len: usize,
    num_q_heads: usize,
    num_kv_heads: usize,
    head_dim: usize,
    opts: AttentionOptions<'_>,
    out: &mut [f32],
) -> Result<(), TernaryError> {
    gqa_attention_step_paged_heads(
        q,
        k_pages,
        v_pages,
        page_tokens,
        seq_len,
        num_q_heads,
        num_kv_heads,
        head_dim,
        opts,
        0..num_q_heads,
        out,
    )
}

/// [`gqa_attention_step_paged_ext`] for the query heads in `heads` only (LAT-1, latency plan).
///
/// `out` holds just those heads: `heads.len() * head_dim` floats, head `heads.start` first. Each head's arithmetic is
/// exactly the arithmetic of the full call (same dot products, same softmax, same accumulation order), so splitting
/// the heads into disjoint ranges and running the ranges on different threads gives bit-identical output. This is
/// what lets the runtime spread attention over cores without changing any result.
///
/// # Security
/// Same validation as the full kernel plus a range check: `heads` must be non-empty and inside `0..num_q_heads`, and
/// `out` must be exactly the range's size (`CWE-125`, `CWE-787`, `CWE-20`). Every page access is bounds-checked
/// against `seq_len` and the page count before slicing.
#[allow(clippy::too_many_arguments)]
pub fn gqa_attention_step_paged_heads(
    q: &[f32],
    k_pages: &[&[f32]],
    v_pages: &[&[f32]],
    page_tokens: usize,
    seq_len: usize,
    num_q_heads: usize,
    num_kv_heads: usize,
    head_dim: usize,
    opts: AttentionOptions<'_>,
    heads: core::ops::Range<usize>,
    out: &mut [f32],
) -> Result<(), TernaryError> {
    if opts
        .sinks
        .is_some_and(|s| s.len() != num_q_heads || s.iter().any(|v| !v.is_finite()))
    {
        return Err(TernaryError::CorruptData(
            "attention sinks must hold one finite value per query head".into(),
        ));
    }
    if opts.window == Some(0)
        || opts.scale.is_some_and(|v| !v.is_finite() || v <= 0.0)
        || opts.softcap.is_some_and(|v| !v.is_finite() || v <= 0.0)
    {
        return Err(TernaryError::CorruptData(
            "invalid attention options (window must be > 0, scale and softcap finite and > 0)"
                .into(),
        ));
    }
    if seq_len == 0 || num_q_heads == 0 || num_kv_heads == 0 || head_dim == 0 || page_tokens == 0 {
        return Err(TernaryError::ZeroDimensions {
            rows: num_q_heads,
            cols: head_dim,
        });
    }
    if !num_q_heads.is_multiple_of(num_kv_heads) {
        return Err(TernaryError::CorruptData(format!(
            "num_q_heads ({num_q_heads}) must be divisible by num_kv_heads ({num_kv_heads})"
        )));
    }
    // SECURITY: the head range must be a non-empty sub-range of the query heads (CWE-125, CWE-20).
    if heads.start >= heads.end || heads.end > num_q_heads {
        return Err(TernaryError::CorruptData(format!(
            "attention head range {}..{} is empty or outside 0..{num_q_heads}",
            heads.start, heads.end
        )));
    }
    let q_len = num_q_heads * head_dim;
    let out_len = (heads.end - heads.start) * head_dim;
    let kv_stride = num_kv_heads * head_dim;
    let pages_needed = seq_len.div_ceil(page_tokens);
    if q.len() != q_len || out.len() != out_len {
        return Err(TernaryError::InputLengthMismatch {
            expected: if q.len() != q_len { q_len } else { out_len },
            found: if q.len() != q_len { q.len() } else { out.len() },
        });
    }
    if k_pages.len() < pages_needed
        || v_pages.len() < pages_needed
        || k_pages[..pages_needed]
            .iter()
            .any(|p| p.len() < page_tokens * kv_stride)
        || v_pages[..pages_needed]
            .iter()
            .any(|p| p.len() < page_tokens * kv_stride)
    {
        return Err(TernaryError::InputLengthMismatch {
            expected: pages_needed,
            found: k_pages.len().min(v_pages.len()),
        });
    }
    let group_size = num_q_heads / num_kv_heads;
    let scale = opts.scale.unwrap_or(1.0 / (head_dim as f32).sqrt());
    // Sliding window: the first attended token. Tokens before it are masked (weight exactly zero).
    let first = opts.window.map_or(0, |w| seq_len.saturating_sub(w));
    let mut scores = vec![0.0f32; seq_len - first];
    // LAT-3: exact AVX2 path (same bits, see `attention_fast.rs`); `NEXUS_CPU_KERNELS=classic` keeps the loop below.
    if crate::attention_fast::enabled() {
        for qh in heads.clone() {
            let kvh = qh / group_size;
            let q_slice = &q[qh * head_dim..(qh + 1) * head_dim];
            crate::attention_fast::scores(
                q_slice,
                k_pages,
                page_tokens,
                kv_stride,
                kvh,
                first,
                scale,
                opts.softcap,
                &mut scores,
            );
            match opts.sinks {
                Some(sinks) => softmax_with_sink(&mut scores, sinks[qh]),
                None => softmax_inplace(&mut scores),
            }
            let o = qh - heads.start;
            crate::attention_fast::weighted_values(
                &scores,
                v_pages,
                page_tokens,
                kv_stride,
                kvh,
                first,
                &mut out[o * head_dim..(o + 1) * head_dim],
            );
        }
        return Ok(());
    }
    // LAT-10: group-shared KV loads in the portable paged path; bit-identical per-head order.
    let win_len = seq_len - first;
    let first_kvh = heads.start / group_size;
    let last_kvh = (heads.end - 1) / group_size;
    let mut group_scores = vec![0.0f32; group_size * win_len];
    for kvh in first_kvh..=last_kvh {
        let q_lo = heads.start.max(kvh * group_size);
        let q_hi = heads.end.min((kvh + 1) * group_size);
        let n_grp = q_hi - q_lo;
        for i in 0..win_len {
            let t = first + i;
            let off = (t % page_tokens) * kv_stride + kvh * head_dim;
            let k_slice = &k_pages[t / page_tokens][off..off + head_dim];
            for g in 0..n_grp {
                let qh = q_lo + g;
                let q_slice = &q[qh * head_dim..(qh + 1) * head_dim];
                let raw = dot_f32_dispatch(q_slice, k_slice) * scale;
                group_scores[g * win_len + i] = match opts.softcap {
                    Some(cap) => cap * (raw / cap).tanh(),
                    None => raw,
                };
            }
        }
        for g in 0..n_grp {
            let qh = q_lo + g;
            let s_slice = &mut group_scores[g * win_len..(g + 1) * win_len];
            match opts.sinks {
                Some(sinks) => softmax_with_sink(s_slice, sinks[qh]),
                None => softmax_inplace(s_slice),
            }
            let o = qh - heads.start;
            out[o * head_dim..(o + 1) * head_dim].fill(0.0);
        }
        for i in 0..win_len {
            let t = first + i;
            let off = (t % page_tokens) * kv_stride + kvh * head_dim;
            let v_slice = &v_pages[t / page_tokens][off..off + head_dim];
            for g in 0..n_grp {
                let w = group_scores[g * win_len + i];
                let o = (q_lo + g) - heads.start;
                let out_slice = &mut out[o * head_dim..(o + 1) * head_dim];
                for d in 0..head_dim {
                    out_slice[d] += w * v_slice[d];
                }
            }
        }
    }
    Ok(())
}

/// One query of a shared-prefix attention call ([`gqa_attention_multi_shared`]).
pub struct SharedPrefixQuery<'a> {
    /// `num_q_heads * head_dim` rotated query values.
    pub q: &'a [f32],
    /// This query's KV pages; the first `shared_tokens / page_tokens` pages must be the same slices for every query.
    pub k_pages: &'a [&'a [f32]],
    pub v_pages: &'a [&'a [f32]],
    /// Cached tokens this query attends (its own length; may differ between queries).
    pub seq_len: usize,
    /// Output for the head range: `heads.len() * head_dim` values, overwritten.
    pub out: &'a mut [f32],
}

/// Tokens per tile of [`gqa_attention_multi_shared`]: small enough that one KV head's rows of a tile stay in L1
/// while every query of the group uses them (64 tokens x 64 floats x 4 bytes = 16 KiB per K or V head).
pub const SHARED_TILE_TOKENS: usize = 64;

/// Attention for several queries that share the first `shared_tokens` cached tokens (the same KV pages), e.g. a
/// batch of requests with one system prompt, or the prompt tokens of one sequence. Shared pages are read in tiles of
/// [`SHARED_TILE_TOKENS`] tokens and every query and head uses a tile before the next one is read; the rest of each
/// query's span is read per query. Per query the arithmetic and the order over tokens are the same as
/// [`gqa_attention_step_paged_heads`], so outputs are bit-identical to calling it once per query.
///
/// Falls back to one [`gqa_attention_step_paged_heads`] call per query when the exact AVX2 path is off, a sliding
/// window is set, there are fewer than two queries, or nothing is shared.
///
/// # Errors
/// The same errors as [`gqa_attention_step_paged_heads`] for any query; `CorruptData` when the declared shared pages
/// are not the same slices for every query.
///
/// # Security
/// Every query is validated like the single-query kernel before any read (CWE-20, CWE-125, CWE-787); the shared
/// pages are checked to be the very same slices (pointer and length), so one query can never read another's
/// private tail (CWE-200); scratch is bounded by the queries' own lengths (CWE-400).
#[allow(clippy::too_many_arguments)]
pub fn gqa_attention_multi_shared(
    items: &mut [SharedPrefixQuery<'_>],
    shared_tokens: usize,
    page_tokens: usize,
    num_q_heads: usize,
    num_kv_heads: usize,
    head_dim: usize,
    opts: AttentionOptions<'_>,
    heads: std::ops::Range<usize>,
) -> Result<(), TernaryError> {
    let per_query = |items: &mut [SharedPrefixQuery<'_>]| -> Result<(), TernaryError> {
        for it in items.iter_mut() {
            gqa_attention_step_paged_heads(
                it.q,
                it.k_pages,
                it.v_pages,
                page_tokens,
                it.seq_len,
                num_q_heads,
                num_kv_heads,
                head_dim,
                opts,
                heads.clone(),
                it.out,
            )?;
        }
        Ok(())
    };
    if page_tokens == 0 {
        return per_query(items);
    }
    let shared_pages = shared_tokens / page_tokens;
    if items.len() < 2
        || shared_pages == 0
        || opts.window.is_some()
        || !crate::attention_fast::enabled()
    {
        return per_query(items);
    }
    // SECURITY: the single-query kernel's checks, repeated before any read (CWE-20/125/787). Anything unusual goes
    // to the per-query path, which reports the precise error.
    if opts
        .sinks
        .is_some_and(|s| s.len() != num_q_heads || s.iter().any(|v| !v.is_finite()))
        || opts.scale.is_some_and(|v| !v.is_finite() || v <= 0.0)
        || opts.softcap.is_some_and(|v| !v.is_finite() || v <= 0.0)
        || num_q_heads == 0
        || num_kv_heads == 0
        || head_dim == 0
        || !num_q_heads.is_multiple_of(num_kv_heads)
        || heads.start >= heads.end
        || heads.end > num_q_heads
    {
        return per_query(items); // the per-query kernel reports the precise error
    }
    let kv_stride = num_kv_heads * head_dim;
    let need = page_tokens * kv_stride;
    let first_k = items[0].k_pages;
    let first_v = items[0].v_pages;
    for it in items.iter() {
        let pages = it.seq_len.div_ceil(page_tokens);
        let bad = it.seq_len < shared_pages * page_tokens
            || it.q.len() != num_q_heads * head_dim
            || it.out.len() != heads.len() * head_dim
            || it.k_pages.len() < pages
            || it.v_pages.len() < pages
            || it.k_pages[..pages].iter().any(|p| p.len() < need)
            || it.v_pages[..pages].iter().any(|p| p.len() < need);
        if bad {
            return per_query(items);
        }
        // SECURITY: the shared pages must be the very same slices for every query (CWE-200).
        for p in 0..shared_pages {
            let same =
                |a: &[f32], b: &[f32]| std::ptr::eq(a.as_ptr(), b.as_ptr()) && a.len() == b.len();
            if !same(it.k_pages[p], first_k[p]) || !same(it.v_pages[p], first_v[p]) {
                return Err(TernaryError::CorruptData(
                    "shared-prefix pages differ between queries".into(),
                ));
            }
        }
    }
    let shared = shared_pages * page_tokens;
    let group = num_q_heads / num_kv_heads;
    let scale = opts.scale.unwrap_or(1.0 / (head_dim as f32).sqrt());
    let nh = heads.len();
    // scores[b][h - heads.start]: one row of the query's own length.
    let mut scores: Vec<Vec<Vec<f32>>> = items
        .iter()
        .map(|it| (0..nh).map(|_| vec![0.0f32; it.seq_len]).collect())
        .collect();
    let shared_k: &[&[f32]] = &first_k[..shared_pages];
    let shared_v: &[&[f32]] = &first_v[..shared_pages];
    // Keys: shared tiles first (every query and head per tile), then each query's own tail.
    for t0 in (0..shared).step_by(SHARED_TILE_TOKENS) {
        let t1 = (t0 + SHARED_TILE_TOKENS).min(shared);
        for (b, it) in items.iter().enumerate() {
            for qh in heads.clone() {
                let q = &it.q[qh * head_dim..(qh + 1) * head_dim];
                crate::attention_fast::scores(
                    q,
                    shared_k,
                    page_tokens,
                    kv_stride,
                    qh / group,
                    t0,
                    scale,
                    opts.softcap,
                    &mut scores[b][qh - heads.start][t0..t1],
                );
            }
        }
    }
    for (b, it) in items.iter().enumerate() {
        for qh in heads.clone() {
            let q = &it.q[qh * head_dim..(qh + 1) * head_dim];
            let row = &mut scores[b][qh - heads.start];
            if it.seq_len > shared {
                crate::attention_fast::scores(
                    q,
                    it.k_pages,
                    page_tokens,
                    kv_stride,
                    qh / group,
                    shared,
                    scale,
                    opts.softcap,
                    &mut row[shared..],
                );
            }
            match opts.sinks {
                Some(sinks) => softmax_with_sink(row, sinks[qh]),
                None => softmax_inplace(row),
            }
        }
    }
    // Values: zero, shared tiles in token order, then each query's tail (order over tokens unchanged).
    for it in items.iter_mut() {
        it.out.fill(0.0);
    }
    for t0 in (0..shared).step_by(SHARED_TILE_TOKENS) {
        let t1 = (t0 + SHARED_TILE_TOKENS).min(shared);
        for (b, it) in items.iter_mut().enumerate() {
            for qh in heads.clone() {
                let o = qh - heads.start;
                crate::attention_fast::weighted_values_accumulate(
                    &scores[b][o][t0..t1],
                    shared_v,
                    page_tokens,
                    kv_stride,
                    qh / group,
                    t0,
                    &mut it.out[o * head_dim..(o + 1) * head_dim],
                );
            }
        }
    }
    for (b, it) in items.iter_mut().enumerate() {
        if it.seq_len > shared {
            for qh in heads.clone() {
                let o = qh - heads.start;
                crate::attention_fast::weighted_values_accumulate(
                    &scores[b][o][shared..],
                    it.v_pages,
                    page_tokens,
                    kv_stride,
                    qh / group,
                    shared,
                    &mut it.out[o * head_dim..(o + 1) * head_dim],
                );
            }
        }
    }
    Ok(())
}

/// The pre-LAT-3 scalar attention loop over all heads, kept verbatim as the reference the fast path is tested
/// against (tests only; options are assumed valid).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn attention_heads_scalar_for_tests(
    q: &[f32],
    k_pages: &[&[f32]],
    v_pages: &[&[f32]],
    page_tokens: usize,
    seq_len: usize,
    num_q_heads: usize,
    num_kv_heads: usize,
    head_dim: usize,
    opts: AttentionOptions<'_>,
    out: &mut [f32],
) {
    let kv_stride = num_kv_heads * head_dim;
    let group_size = num_q_heads / num_kv_heads;
    let scale = opts.scale.unwrap_or(1.0 / (head_dim as f32).sqrt());
    let first = opts.window.map_or(0, |w| seq_len.saturating_sub(w));
    let mut scores = vec![0.0f32; seq_len - first];
    for qh in 0..num_q_heads {
        let kvh = qh / group_size;
        let q_slice = &q[qh * head_dim..(qh + 1) * head_dim];
        for (i, score) in scores.iter_mut().enumerate() {
            let t = first + i;
            let off = (t % page_tokens) * kv_stride + kvh * head_dim;
            let raw =
                dot_f32_dispatch(q_slice, &k_pages[t / page_tokens][off..off + head_dim]) * scale;
            *score = match opts.softcap {
                Some(cap) => cap * (raw / cap).tanh(),
                None => raw,
            };
        }
        match opts.sinks {
            Some(sinks) => softmax_with_sink(&mut scores, sinks[qh]),
            None => softmax_inplace(&mut scores),
        }
        let out_slice = &mut out[qh * head_dim..(qh + 1) * head_dim];
        out_slice.fill(0.0);
        for (i, &w) in scores.iter().enumerate() {
            let t = first + i;
            let off = (t % page_tokens) * kv_stride + kvh * head_dim;
            let v_slice = &v_pages[t / page_tokens][off..off + head_dim];
            for d in 0..head_dim {
                out_slice[d] += w * v_slice[d];
            }
        }
    }
}

/// Selects the top-`k` Mixture-of-Experts (MoE) experts from router `logits`,
/// returning `(expert_index, normalized_weight)` pairs sorted in descending weight order.
///
/// Applies softmax across router logits, selects the top `min(top_k, logits.len())`
/// experts (deterministically tie-breaking by lower expert index), and renormalizes
/// the selected weights to sum to `1.0`.
///
/// # Security
/// Safe on empty `logits`, `top_k == 0`, or NaN logits (treated as `-inf`, `CWE-20`, `CWE-369`).
pub fn moe_topk_select(logits: &[f32], top_k: usize) -> Vec<(usize, f32)> {
    if logits.is_empty() || top_k == 0 {
        return Vec::new();
    }

    let mut probs: Vec<f32> = logits
        .iter()
        .map(|&v| if v.is_finite() { v } else { f32::NEG_INFINITY })
        .collect();
    softmax_inplace(&mut probs);

    let mut indexed: Vec<(usize, f32)> = probs.into_iter().enumerate().collect();
    indexed.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let k = top_k.min(indexed.len());
    indexed.truncate(k);

    let sum: f32 = indexed.iter().map(|(_, p)| *p).sum();
    if sum > 0.0 && sum.is_finite() {
        let inv = 1.0 / sum;
        for (_, p) in &mut indexed {
            *p *= inv;
        }
    } else {
        let uniform = 1.0 / (k as f32);
        for (_, p) in &mut indexed {
            *p = uniform;
        }
    }

    indexed
}

/// Computes the FP32 dot product of equal-length vectors `a` and `b` using SIMD dispatch.
///
/// # Security
/// Validates `a.len() == b.len()` prior to SIMD execution (`CWE-125`).
pub fn dot_f32(a: &[f32], b: &[f32]) -> Result<f32, TernaryError> {
    if a.len() != b.len() {
        return Err(TernaryError::InputLengthMismatch {
            expected: a.len(),
            found: b.len(),
        });
    }
    Ok(dot_f32_dispatch(a, b))
}

/// Computes FP32 matrix-vector product `out = weights * x` for row-major `weights [rows, cols]`.
///
/// # Security
/// Checked dimension multiplication and strict slice bounds validation (`CWE-125`, `CWE-190`).
pub fn matvec_f32(
    rows: usize,
    cols: usize,
    weights: &[f32],
    x: &[f32],
    out: &mut [f32],
) -> Result<(), TernaryError> {
    if rows == 0 || cols == 0 {
        return Err(TernaryError::ZeroDimensions { rows, cols });
    }
    let expected = rows
        .checked_mul(cols)
        .ok_or_else(|| TernaryError::CorruptData("F32 matvec dimension overflow".into()))?;
    if weights.len() != expected {
        return Err(TernaryError::WeightLengthMismatch {
            expected,
            found: weights.len(),
        });
    }
    if x.len() != cols {
        return Err(TernaryError::InputLengthMismatch {
            expected: cols,
            found: x.len(),
        });
    }
    if out.len() != rows {
        return Err(TernaryError::InputLengthMismatch {
            expected: rows,
            found: out.len(),
        });
    }

    for r in 0..rows {
        let row = &weights[r * cols..(r + 1) * cols];
        out[r] = dot_f32_dispatch(row, x);
    }
    Ok(())
}

/// Computes IEEE 754 `F16` matrix-vector product `out = W * x` directly on raw little-endian bytes.
///
/// Dispatches to AVX2/NEON when available with exact scalar fallback.
///
/// # Security
/// Bounds-checks `data.len() >= rows * cols * 2` using checked arithmetic (`CWE-125`, `CWE-190`).
pub fn matvec_f16(
    rows: usize,
    cols: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) -> Result<(), TernaryError> {
    // RTM-7: bit-identical F16C kernel unless NEXUS_CPU_KERNELS=classic.
    if let Some(r) = crate::fast_kernels::try_matvec_f16(rows, cols, data, x, out) {
        return r;
    }
    matvec_f16_dispatch(rows, cols, data, x, out)
}

/// Computes GGML `Q8_0` matrix-vector product `out = W * x` directly on raw block bytes.
///
/// Each `Q8_0` block encodes 32 weights in 34 bytes: `[f16 scale (2B), 32 x i8 quants (32B)]`.
/// Dispatches to AVX2/NEON when available with exact scalar fallback.
///
/// # Security
/// Validates `cols % 32 == 0` and exact byte buffer bounds (`CWE-125`, `CWE-190`).
pub fn matvec_q8_0(
    rows: usize,
    cols: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) -> Result<(), TernaryError> {
    // RTM-5: faster kernels (bit-identical by default; NEXUS_CPU_KERNELS=classic|exact|fast|int8|int16).
    if let Some(r) = crate::fast_kernels::try_matvec_q8_0(rows, cols, data, x, out) {
        return r;
    }
    matvec_q8_0_dispatch(rows, cols, data, x, out)
}

/// Computes GGML `Q4_0` matrix-vector product `out = W * x` directly on raw block bytes.
///
/// Each `Q4_0` block encodes 32 weights in 18 bytes: `[f16 scale (2B), 16 packed nibble bytes]`
/// where low nibbles decode weights `0..16` and high nibbles decode weights `16..32` as `(nibble - 8) * scale`.
///
/// # Security
/// Validates `cols % 32 == 0` and exact byte buffer bounds (`CWE-125`, `CWE-190`).
pub fn matvec_q4_0(
    rows: usize,
    cols: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) -> Result<(), TernaryError> {
    if rows == 0 || cols == 0 {
        return Err(TernaryError::ZeroDimensions { rows, cols });
    }
    if cols & 31 != 0 {
        return Err(TernaryError::CorruptData(format!(
            "Q4_0 cols ({cols}) must be a multiple of 32"
        )));
    }
    if x.len() != cols {
        return Err(TernaryError::InputLengthMismatch {
            expected: cols,
            found: x.len(),
        });
    }
    if out.len() != rows {
        return Err(TernaryError::InputLengthMismatch {
            expected: rows,
            found: out.len(),
        });
    }

    let blocks_per_row = cols / 32;
    let row_bytes = blocks_per_row
        .checked_mul(18)
        .ok_or_else(|| TernaryError::CorruptData("Q4_0 row byte overflow".into()))?;
    let expected_bytes = rows
        .checked_mul(row_bytes)
        .ok_or_else(|| TernaryError::CorruptData("Q4_0 total byte overflow".into()))?;
    if data.len() < expected_bytes {
        return Err(TernaryError::PackedBytesMismatch {
            expected: expected_bytes,
            found: data.len(),
        });
    }

    // SECURITY: sizes were validated above (data >= rows*row_bytes, x == cols, out == rows), which is the
    // precondition of the unsafe AVX2 kernel; AVX2 presence is checked at run time (CWE-125).
    #[cfg(target_arch = "x86_64")]
    {
        if crate::mount_probe::avx2_trusted() {
            unsafe {
                crate::simd::matvec_q4_0_avx2(rows, blocks_per_row, row_bytes, data, x, out);
            }
            return Ok(());
        }
    }

    for r in 0..rows {
        let row_data = &data[r * row_bytes..(r + 1) * row_bytes];
        let mut row_acc = 0.0f32;
        for b in 0..blocks_per_row {
            let blk = &row_data[b * 18..(b + 1) * 18];
            let d = f16_to_f32(u16::from_le_bytes([blk[0], blk[1]]));
            let x_blk = &x[b * 32..(b + 1) * 32];
            let mut blk_acc = 0.0f32;
            for j in 0..16 {
                let byte = blk[2 + j];
                let lo = ((byte & 0x0f) as i32 - 8) as f32;
                let hi = ((byte >> 4) as i32 - 8) as f32;
                blk_acc += lo * x_blk[j] + hi * x_blk[j + 16];
            }
            row_acc += blk_acc * d;
        }
        out[r] = row_acc;
    }

    Ok(())
}

/// NRT-4 (2026-12-07): `Q4_0` matrix times several vectors, each block decoded once for up to 8 of them
/// (`outs[i] = W * xs[i]`). Bit-identical to [`matvec_q4_0`] on each input (same AVX2 arithmetic per input).
///
/// Returns `None` when there is no AVX2 (the caller then runs [`matvec_q4_0`] per input, whose scalar fallback
/// rounds differently from the AVX2 path, so this function never mixes the two).
///
/// # Security
/// Every size is validated before the unsafe kernel runs: `cols % 32 == 0`, `data` holds `rows` rows, each input is
/// `cols` long and each output at least `rows` long (`CWE-125`, `CWE-190`).
pub fn try_matmul_q4_0_multi(
    rows: usize,
    cols: usize,
    data: &[u8],
    xs: &[&[f32]],
    outs: &mut [&mut [f32]],
) -> Option<Result<(), TernaryError>> {
    #[cfg(target_arch = "x86_64")]
    {
        if !crate::mount_probe::avx2_trusted() {
            return None;
        }
        let check = || -> Result<usize, TernaryError> {
            if rows == 0 || cols == 0 {
                return Err(TernaryError::ZeroDimensions { rows, cols });
            }
            if cols & 31 != 0 {
                return Err(TernaryError::CorruptData(format!(
                    "Q4_0 cols ({cols}) must be a multiple of 32"
                )));
            }
            let row_bytes = (cols / 32)
                .checked_mul(18)
                .ok_or_else(|| TernaryError::CorruptData("Q4_0 row byte overflow".into()))?;
            let need = rows
                .checked_mul(row_bytes)
                .ok_or_else(|| TernaryError::CorruptData("Q4_0 total byte overflow".into()))?;
            if data.len() < need {
                return Err(TernaryError::PackedBytesMismatch {
                    expected: need,
                    found: data.len(),
                });
            }
            if xs.len() != outs.len() {
                return Err(TernaryError::InputLengthMismatch {
                    expected: xs.len(),
                    found: outs.len(),
                });
            }
            if let Some(x) = xs.iter().find(|x| x.len() != cols) {
                return Err(TernaryError::InputLengthMismatch {
                    expected: cols,
                    found: x.len(),
                });
            }
            if let Some(o) = outs.iter().find(|o| o.len() < rows) {
                return Err(TernaryError::InputLengthMismatch {
                    expected: rows,
                    found: o.len(),
                });
            }
            Ok(row_bytes)
        };
        let row_bytes = match check() {
            Ok(rb) => rb,
            Err(e) => return Some(Err(e)),
        };
        let mut start = 0;
        while start < xs.len() {
            let end = (start + 8).min(xs.len());
            // SECURITY: AVX2 detected and every size checked above; at most 8 inputs per call (CWE-125).
            unsafe {
                crate::simd::matvec_q4_0_avx2_multi(
                    rows,
                    cols / 32,
                    row_bytes,
                    data,
                    &xs[start..end],
                    &mut outs[start..end],
                );
            }
            start = end;
        }
        Some(Ok(()))
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (rows, cols, data, xs, outs);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn q4_0_multi_matches_the_single_input_kernel_bit_for_bit() {
        // 5 rows x 64 cols of Q4_0 blocks with varied scales and nibbles; 11 inputs (one full group of 8, then 3).
        let (rows, cols) = (5usize, 64usize);
        let mut data = Vec::new();
        for r in 0..rows {
            for b in 0..cols / 32 {
                // f16 bit patterns of small positive scales (exponent 0x08..0x0a), varied per block.
                let scale_bits: u16 = 0x2000 + ((r * 2 + b) as u16) * 0x0123;
                data.extend_from_slice(&scale_bits.to_le_bytes());
                data.extend(
                    (0..16u8).map(|j| j.wrapping_mul(37).wrapping_add((r * 11 + b * 5) as u8)),
                );
            }
        }
        let xs: Vec<Vec<f32>> = (0..11)
            .map(|i| {
                (0..cols)
                    .map(|j| ((i * 31 + j * 7) as f32 * 0.13).sin())
                    .collect()
            })
            .collect();
        let xr: Vec<&[f32]> = xs.iter().map(|v| v.as_slice()).collect();
        let mut got: Vec<Vec<f32>> = (0..11).map(|_| vec![0.0; rows]).collect();
        let mut gr: Vec<&mut [f32]> = got.iter_mut().map(|v| v.as_mut_slice()).collect();
        let Some(res) = try_matmul_q4_0_multi(rows, cols, &data, &xr, &mut gr) else {
            return; // no AVX2 on this machine: nothing to compare
        };
        res.unwrap();
        for (x, g) in xs.iter().zip(&got) {
            let mut want = vec![0.0f32; rows];
            matvec_q4_0(rows, cols, &data, x, &mut want).unwrap();
            assert_eq!(
                g.iter().map(|v| v.to_bits()).collect::<Vec<_>>(),
                want.iter().map(|v| v.to_bits()).collect::<Vec<_>>()
            );
        }
        // A short input is refused before the kernel runs (CWE-125).
        let short = vec![0.0f32; cols - 32];
        let mut o = vec![0.0f32; rows];
        let mut orefs: Vec<&mut [f32]> = vec![o.as_mut_slice()];
        assert!(
            try_matmul_q4_0_multi(rows, cols, &data, &[short.as_slice()], &mut orefs)
                .unwrap()
                .is_err()
        );
    }

    #[test]
    fn rope_apply_matches_the_existing_full_rotary_kernels() {
        let base: Vec<f32> = (0..3 * 8).map(|i| (i as f32 * 0.37).sin()).collect();
        for interleaved in [false, true] {
            let mut want = base.clone();
            if interleaved {
                rope_inplace_interleaved(&mut want, 3, 8, 5, 10_000.0).unwrap();
            } else {
                rope_inplace(&mut want, 3, 8, 5, 10_000.0).unwrap();
            }
            let mut got = base.clone();
            let spec = RopeSpec {
                head_dim: 8,
                rope_dim: 8,
                theta: 10_000.0,
                freq_scale: 1.0,
                factors: None,
                interleaved,
                mscale: 1.0,
                yarn: None,
            };
            rope_apply(&mut got, 3, 5, &spec).unwrap();
            assert_eq!(got, want);
        }
    }

    #[test]
    fn rope_apply_partial_rotary_leaves_the_tail_and_scales() {
        let base: Vec<f32> = (0..2 * 8).map(|i| i as f32 + 1.0).collect();
        let mut v = base.clone();
        let factors = [1.0f32, 2.0];
        let spec = RopeSpec {
            head_dim: 8,
            rope_dim: 4,
            theta: 100.0,
            freq_scale: 0.5,
            factors: Some(&factors),
            interleaved: false,
            mscale: 2.0,
            yarn: None,
        };
        rope_apply(&mut v, 2, 3, &spec).unwrap();
        for h in 0..2 {
            assert_eq!(
                &v[h * 8 + 4..h * 8 + 8],
                &base[h * 8 + 4..h * 8 + 8],
                "unrotated tail changed"
            );
            // pair (0, 2): angle = 3 * 0.5 * 100^0 / 1; length is scaled by mscale.
            let (a, b) = (base[h * 8] as f64, base[h * 8 + 2] as f64);
            let (s, c) = (1.5f64).sin_cos();
            assert!(((a * c - b * s) * 2.0 - v[h * 8] as f64).abs() < 1e-4);
            // pair (1, 3): angle = 1.5 * 100^(-2/4) / 2.
            let (a, b) = (base[h * 8 + 1] as f64, base[h * 8 + 3] as f64);
            let (s, c) = (1.5f64 * 0.1 / 2.0).sin_cos();
            assert!(((a * s + b * c) * 2.0 - v[h * 8 + 3] as f64).abs() < 1e-4);
        }
        let bad = RopeSpec {
            rope_dim: 10,
            ..spec
        };
        assert!(rope_apply(&mut v, 2, 3, &bad).is_err());
    }

    #[test]
    fn windowed_attention_equals_attention_over_the_suffix_and_softcap_bounds_scores() {
        let (nq, nkv, hd, pt, seq, w) = (4usize, 2usize, 4usize, 3usize, 10usize, 4usize);
        let stride = nkv * hd;
        let rnd = |i: usize| (((i * 2654435761) % 1000) as f32 - 500.0) / 250.0;
        let q: Vec<f32> = (0..nq * hd).map(rnd).collect();
        let k: Vec<f32> = (0..seq * stride).map(|i| rnd(i + 3)).collect();
        let v: Vec<f32> = (0..seq * stride).map(|i| rnd(i + 51)).collect();
        let mut want = vec![0.0; nq * hd];
        gqa_attention_step(
            &q,
            &k[(seq - w) * stride..],
            &v[(seq - w) * stride..],
            w,
            nq,
            nkv,
            hd,
            &mut want,
        )
        .unwrap();
        let pages = |x: &Vec<f32>| -> Vec<Vec<f32>> {
            (0..seq.div_ceil(pt))
                .map(|p| {
                    let mut page = vec![0.0; pt * stride];
                    let src = &x[p * pt * stride..((p + 1) * pt * stride).min(x.len())];
                    page[..src.len()].copy_from_slice(src);
                    page
                })
                .collect()
        };
        let (kp, vp) = (pages(&k), pages(&v));
        let kr: Vec<&[f32]> = kp.iter().map(|p| p.as_slice()).collect();
        let vr: Vec<&[f32]> = vp.iter().map(|p| p.as_slice()).collect();
        let mut got = vec![0.0; nq * hd];
        let opts = AttentionOptions {
            window: Some(w),
            ..Default::default()
        };
        gqa_attention_step_paged_ext(&q, &kr, &vr, pt, seq, nq, nkv, hd, opts, &mut got).unwrap();
        for (a, b) in got.iter().zip(&want) {
            assert!((a - b).abs() < 1e-6);
        }
        // A tiny soft-cap makes every score nearly equal, so the output is close to the mean of V.
        let opts = AttentionOptions {
            softcap: Some(1e-4),
            ..Default::default()
        };
        gqa_attention_step_paged_ext(&q, &kr, &vr, pt, seq, nq, nkv, hd, opts, &mut got).unwrap();
        for d in 0..hd {
            let mean: f32 = (0..seq).map(|t| v[t * stride + d]).sum::<f32>() / seq as f32;
            assert!((got[d] - mean).abs() < 1e-3);
        }
        let bad = AttentionOptions {
            window: Some(0),
            ..Default::default()
        };
        assert!(
            gqa_attention_step_paged_ext(&q, &kr, &vr, pt, seq, nq, nkv, hd, bad, &mut got)
                .is_err()
        );
    }

    /// MA-24: a sink of -inf changes nothing; a huge sink takes all the weight, so the output goes to zero.
    #[test]
    fn attention_sinks_join_the_softmax_without_a_value() {
        let (nq, nkv, hd, pt, seq) = (2usize, 1usize, 4usize, 4usize, 3usize);
        let q: Vec<f32> = (0..nq * hd).map(|i| i as f32 * 0.1).collect();
        let k: Vec<f32> = (0..pt * hd).map(|i| (i as f32).sin()).collect();
        let v: Vec<f32> = (0..pt * hd).map(|i| (i as f32).cos()).collect();
        let (kr, vr) = ([k.as_slice()], [v.as_slice()]);
        let mut plain = vec![0.0; nq * hd];
        gqa_attention_step_paged_ext(
            &q,
            &kr,
            &vr,
            pt,
            seq,
            nq,
            nkv,
            hd,
            AttentionOptions::default(),
            &mut plain,
        )
        .unwrap();
        let low = [-1e30f32, -1e30];
        let mut got = vec![0.0; nq * hd];
        let o = AttentionOptions {
            sinks: Some(&low),
            ..Default::default()
        };
        gqa_attention_step_paged_ext(&q, &kr, &vr, pt, seq, nq, nkv, hd, o, &mut got).unwrap();
        for (a, b) in got.iter().zip(&plain) {
            assert!((a - b).abs() < 1e-6);
        }
        let high = [1e4f32, 1e4];
        let o = AttentionOptions {
            sinks: Some(&high),
            ..Default::default()
        };
        gqa_attention_step_paged_ext(&q, &kr, &vr, pt, seq, nq, nkv, hd, o, &mut got).unwrap();
        assert!(got.iter().all(|x| x.abs() < 1e-6));
        let bad = [0.0f32];
        let o = AttentionOptions {
            sinks: Some(&bad),
            ..Default::default()
        };
        assert!(
            gqa_attention_step_paged_ext(&q, &kr, &vr, pt, seq, nq, nkv, hd, o, &mut got).is_err()
        );
    }

    /// MA-24: YaRN keeps the highest frequencies (extrapolation), divides the lowest by the factor (interpolation),
    /// and scales by `1 + 0.1 ln(factor)`.
    #[test]
    fn yarn_rope_blends_like_llama_cpp() {
        let spec = RopeSpec {
            head_dim: 64,
            rope_dim: 64,
            theta: 150_000.0,
            freq_scale: 1.0,
            factors: None,
            interleaved: false,
            mscale: 1.0,
            yarn: Some((32.0, 4096, 32.0, 1.0)),
        };
        let mut v = vec![0.0f32; 64];
        v[0] = 1.0; // pair 0: highest frequency, angle = pos
        v[31] = 1.0; // pair 31: lowest frequency
        rope_apply(&mut v, 1, 10, &spec).unwrap();
        let m = 1.0 + 0.1 * 32f64.ln();
        assert!((v[0] as f64 - 10f64.cos() * m).abs() < 1e-4);
        let low_angle = 10.0 * 150_000f64.powf(-62.0 / 64.0) / 32.0;
        assert!((v[31] as f64 - low_angle.cos() * m).abs() < 1e-5);
        let (lo, hi) = yarn_corr_dims(64, 4096, 150_000.0, 32.0, 1.0);
        assert!(lo >= 0.0 && hi <= 63.0 && lo < hi);
    }

    #[test]
    fn geglu_matches_reference_values() {
        let mut out = [0.0f32; 3];
        geglu_elementwise(&[0.0, 1.0, -1.0], &[2.0, 2.0, 2.0], &mut out).unwrap();
        assert_eq!(out[0], 0.0);
        assert!((out[1] - 2.0 * 0.841_192).abs() < 1e-5);
        assert!((out[2] - 2.0 * -0.158_808).abs() < 1e-5);
    }

    #[test]
    fn paged_gqa_is_bit_identical_to_contiguous() {
        let (nq, nkv, hd, pt, seq) = (6usize, 2usize, 8usize, 4usize, 11usize);
        let stride = nkv * hd;
        let rnd = |i: usize| (((i * 2654435761) % 1000) as f32 - 500.0) / 250.0;
        let q: Vec<f32> = (0..nq * hd).map(rnd).collect();
        let k: Vec<f32> = (0..seq * stride).map(|i| rnd(i + 7)).collect();
        let v: Vec<f32> = (0..seq * stride).map(|i| rnd(i + 99)).collect();
        let mut want = vec![0.0; nq * hd];
        gqa_attention_step(&q, &k, &v, seq, nq, nkv, hd, &mut want).unwrap();
        let pages = seq.div_ceil(pt);
        let mut kp = vec![vec![0.0f32; pt * stride]; pages];
        let mut vp = kp.clone();
        for t in 0..seq {
            kp[t / pt][(t % pt) * stride..(t % pt + 1) * stride]
                .copy_from_slice(&k[t * stride..(t + 1) * stride]);
            vp[t / pt][(t % pt) * stride..(t % pt + 1) * stride]
                .copy_from_slice(&v[t * stride..(t + 1) * stride]);
        }
        let kr: Vec<&[f32]> = kp.iter().map(|p| p.as_slice()).collect();
        let vr: Vec<&[f32]> = vp.iter().map(|p| p.as_slice()).collect();
        let mut got = vec![0.0; nq * hd];
        gqa_attention_step_paged(&q, &kr, &vr, pt, seq, nq, nkv, hd, &mut got).unwrap();
        assert_eq!(
            want.iter().map(|x| x.to_bits()).collect::<Vec<_>>(),
            got.iter().map(|x| x.to_bits()).collect::<Vec<_>>()
        );
        assert!(
            gqa_attention_step_paged(&q, &kr[..1], &vr, pt, seq, nq, nkv, hd, &mut got).is_err()
        );
    }

    #[test]
    fn test_rmsnorm_exact() {
        let x = [3.0f32, 4.0];
        let w = [1.0f32, 2.0];
        let mut out = [0.0f32; 2];
        rmsnorm(&x, &w, 1e-6, &mut out).unwrap();
        // mean(x^2) = (9 + 16) / 2 = 12.5, rms = sqrt(12.5) = 3.5355339
        let rms = (12.5f32 + 1e-6).sqrt();
        assert!((out[0] - (3.0 / rms)).abs() < 1e-5);
        assert!((out[1] - (8.0 / rms)).abs() < 1e-5);
    }

    #[test]
    fn test_rope_preserves_vector_norm() {
        let mut v = vec![1.0f32, -2.0, 0.5, 3.0, -1.5, 0.25, 2.0, -0.75];
        let orig_norm: f32 = v.iter().map(|x| x * x).sum::<f32>().sqrt();
        rope_inplace(&mut v, 2, 4, 7, 10_000.0).unwrap();
        let rot_norm: f32 = v.iter().map(|x| x * x).sum::<f32>().sqrt();
        assert!((orig_norm - rot_norm).abs() < 1e-5);
    }

    /// LAT-A3: results through the per-thread angle cache (hits, evictions, specs that differ only in one scalar or
    /// one factor) are bit-identical to a cold computation on a fresh thread.
    #[test]
    fn rope_table_cache_is_bit_identical_to_cold_computation() {
        let factors_a: Vec<f32> = (0..8).map(|i| 1.0 + i as f32 * 0.25).collect();
        let mut factors_b = factors_a.clone();
        factors_b[3] += 0.5;
        let input: Vec<f32> = (0..2 * 16).map(|i| (i as f32 * 0.37).sin() * 3.0).collect();
        let specs = |f: &'static [f32]| RopeSpec {
            head_dim: 16,
            rope_dim: 16,
            theta: 10_000.0,
            freq_scale: 1.0,
            factors: Some(f),
            interleaved: false,
            mscale: 1.0,
            yarn: None,
        };
        let fa: &'static [f32] = Box::leak(factors_a.into_boxed_slice());
        let fb: &'static [f32] = Box::leak(factors_b.into_boxed_slice());
        let cases: Vec<(usize, RopeSpec<'static>)> = vec![
            (5, specs(fa)),
            (5, specs(fb)),
            (6, specs(fa)),
            (
                5,
                RopeSpec {
                    theta: 500_000.0,
                    ..specs(fa)
                },
            ),
            (
                5,
                RopeSpec {
                    factors: None,
                    yarn: Some((4.0, 4096, 32.0, 1.0)),
                    ..specs(fa)
                },
            ),
            (
                5,
                RopeSpec {
                    mscale: 1.25,
                    ..specs(fa)
                },
            ),
            (
                5,
                RopeSpec {
                    interleaved: true,
                    ..specs(fa)
                },
            ),
        ];
        // Cold: every case on its own fresh thread (empty cache).
        let cold: Vec<Vec<u32>> = cases
            .iter()
            .map(|(pos, spec)| {
                let (pos, spec, mut v) = (*pos, *spec, input.clone());
                std::thread::spawn(move || {
                    rope_apply(&mut v, 2, pos, &spec).unwrap();
                    v.iter().map(|x| x.to_bits()).collect()
                })
                .join()
                .unwrap()
            })
            .collect();
        // Warm: all cases three times over on this thread (hits and round-robin evictions).
        for _ in 0..3 {
            for ((pos, spec), want) in cases.iter().zip(&cold) {
                let mut v = input.clone();
                rope_apply(&mut v, 2, *pos, spec).unwrap();
                let got: Vec<u32> = v.iter().map(|x| x.to_bits()).collect();
                assert_eq!(&got, want, "pos {pos} spec {spec:?}");
            }
        }
    }

    #[test]
    fn rope_reuses_angles_without_changing_head_major_reference() {
        // Reference is the previous head-outer loop, including its f64 math.
        fn reference(
            values: &mut [f32],
            heads: usize,
            dim: usize,
            pos: usize,
            theta: f32,
            factors: Option<&[f32]>,
            interleaved: bool,
        ) {
            let theta = if theta.is_finite() && theta > 0.0 {
                theta as f64
            } else {
                10_000.0
            };
            for head in 0..heads {
                for i in 0..dim / 2 {
                    let frequency = theta.powf(-((2 * i) as f64) / dim as f64);
                    let mut angle = (pos as f64) * frequency;
                    if let Some(factors) = factors {
                        angle /= factors[i] as f64;
                    }
                    let (sin, cos) = angle.sin_cos();
                    let base = head * dim;
                    let (x, y) = if interleaved {
                        (base + 2 * i, base + 2 * i + 1)
                    } else {
                        (base + i, base + i + dim / 2)
                    };
                    let (a, b) = (values[x] as f64, values[y] as f64);
                    values[x] = (a * cos - b * sin) as f32;
                    values[y] = (a * sin + b * cos) as f32;
                }
            }
        }
        for (heads, dim) in [(1, 4), (4, 64), (32, 64), (32, 128), (48, 128)] {
            let input: Vec<f32> = (0..heads * dim)
                .map(|i| (i as f32 * 0.03125 - 10.0).sin())
                .collect();
            let factors: Vec<f32> = (0..dim / 2).map(|i| 1.0 + (i % 7) as f32 * 0.5).collect();
            for pos in [0, 1, 4095, 262143] {
                for theta in [500_000.0, 10_000_000.0, f32::NAN] {
                    for interleaved in [false, true] {
                        for use_factors in [false, true] {
                            let mut actual = input.clone();
                            let mut expected = input.clone();
                            let f = if use_factors {
                                Some(factors.as_slice())
                            } else {
                                None
                            };
                            reference(&mut expected, heads, dim, pos, theta, f, interleaved);
                            if let Some(f) = f {
                                rope_inplace_with_factors(
                                    &mut actual,
                                    heads,
                                    dim,
                                    pos,
                                    theta,
                                    f,
                                    interleaved,
                                )
                                .unwrap();
                            } else if interleaved {
                                rope_inplace_interleaved(&mut actual, heads, dim, pos, theta)
                                    .unwrap();
                            } else {
                                rope_inplace(&mut actual, heads, dim, pos, theta).unwrap();
                            }
                            assert_eq!(actual.iter().map(|x| x.to_bits()).collect::<Vec<_>>(), expected.iter().map(|x| x.to_bits()).collect::<Vec<_>>(), "heads={heads} dim={dim} pos={pos} interleaved={interleaved} factors={use_factors}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn test_rope_frequency_divisors_match_reference_angles_and_validate_inputs() {
        let original = [1.0f32, -2.0, 0.5, 3.0, -1.5, 0.25, 2.0, -0.75];
        for interleaved in [false, true] {
            let mut expected = original;
            if interleaved {
                rope_inplace_interleaved(&mut expected, 2, 4, 1, 10_000.0).unwrap();
            } else {
                rope_inplace(&mut expected, 2, 4, 1, 10_000.0).unwrap();
            }
            let mut scaled = original;
            rope_inplace_with_factors(&mut scaled, 2, 4, 8, 10_000.0, &[8.0, 8.0], interleaved)
                .unwrap();
            for (actual, reference) in scaled.iter().zip(expected) {
                assert!((actual - reference).abs() < 1e-6);
            }
        }
        let mut invalid = original;
        assert!(
            rope_inplace_with_factors(&mut invalid, 2, 4, 1, 10_000.0, &[0.0, 1.0], true).is_err()
        );
        assert!(rope_inplace_with_factors(&mut invalid, 2, 4, 1, 10_000.0, &[1.0], true).is_err());
        assert_eq!(invalid, original);
    }

    #[test]
    fn test_softmax_and_swiglu_and_softplus() {
        let mut logits = [1000.0f32, 1001.0, 1002.0];
        softmax_inplace(&mut logits);
        let sum: f32 = logits.iter().sum();
        assert!((sum - 1.0).abs() < 1e-5);
        assert!(logits[2] > logits[1] && logits[1] > logits[0]);

        let gate = [0.0f32, 1.0, -1.0];
        let up = [2.0f32, 3.0, 4.0];
        let mut out = [0.0f32; 3];
        swiglu_elementwise(&gate, &up, &mut out).unwrap();
        assert!((out[0] - 0.0).abs() < 1e-6);
        assert!((out[1] - silu(1.0) * 3.0).abs() < 1e-6);
        assert!((softplus(25.0) - 25.0).abs() < 1e-5);
        assert!((softplus(0.0) - 2.0f32.ln()).abs() < 1e-5);
    }

    #[test]
    fn test_gqa_attention_step_exact() {
        // 2 query heads sharing 1 KV head, head_dim = 2, seq_len = 2
        let q = [1.0f32, 0.0, 0.0, 1.0];
        let k_cache = [
            1.0f32, 0.0, // t=0
            0.0, 1.0, // t=1
        ];
        let v_cache = [
            10.0f32, 20.0, // t=0
            30.0, 40.0, // t=1
        ];
        let mut out = [0.0f32; 4];
        gqa_attention_step(&q, &k_cache, &v_cache, 2, 2, 1, 2, &mut out).unwrap();
        // Head 0 prefers t=0 (score = 1/sqrt(2) vs 0)
        assert!(out[0] < 20.0 && out[0] > 10.0);
        // Head 1 prefers t=1 (score = 0 vs 1/sqrt(2))
        assert!(out[2] > 20.0 && out[2] < 30.0);
    }

    #[test]
    fn test_moe_topk_select_renormalizes() {
        let logits = [0.1f32, 2.5, -1.0, 1.8];
        let selected = moe_topk_select(&logits, 2);
        assert_eq!(selected.len(), 2);
        assert_eq!(selected[0].0, 1);
        assert_eq!(selected[1].0, 3);
        let weight_sum: f32 = selected.iter().map(|(_, w)| *w).sum();
        assert!((weight_sum - 1.0).abs() < 1e-5);
        assert!(selected[0].1 > selected[1].1);
    }

    /// RRB-W1: the AVX2 Q4_0 kernel must agree with a plain scalar reference on arbitrary block data.
    #[test]
    fn test_matvec_q4_0_matches_scalar_reference_on_pseudo_random_blocks() {
        let (rows, cols) = (7usize, 96usize);
        let blocks = cols / 32;
        let mut state = 0x9e3779b9u32;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state
        };
        let mut data = Vec::new();
        for _ in 0..rows * blocks {
            data.extend_from_slice(&0x2e66u16.to_le_bytes()); // f16 scale ~0.1
            for _ in 0..16 {
                data.push((next() & 0xff) as u8);
            }
        }
        let x: Vec<f32> = (0..cols)
            .map(|i| ((next() % 2000) as f32 / 1000.0) - 1.0 + i as f32 * 1e-3)
            .collect();
        let mut got = vec![0.0f32; rows];
        matvec_q4_0(rows, cols, &data, &x, &mut got).unwrap();
        for r in 0..rows {
            let mut acc = 0.0f64;
            for b in 0..blocks {
                let blk = &data[(r * blocks + b) * 18..(r * blocks + b + 1) * 18];
                let d = f16_to_f32(u16::from_le_bytes([blk[0], blk[1]])) as f64;
                for j in 0..16 {
                    let lo = ((blk[2 + j] & 0x0f) as i32 - 8) as f64;
                    let hi = ((blk[2 + j] >> 4) as i32 - 8) as f64;
                    acc += d * (lo * x[b * 32 + j] as f64 + hi * x[b * 32 + j + 16] as f64);
                }
            }
            assert!(
                (got[r] as f64 - acc).abs() <= 1e-3 * acc.abs().max(1.0),
                "row {r}: {} vs {acc}",
                got[r]
            );
        }
    }

    #[test]
    fn test_matvec_q4_0_and_q8_0_and_f16() {
        let rows = 2;
        let cols = 32;
        let x: Vec<f32> = (0..cols).map(|i| (i as f32 + 1.0) * 0.1).collect();

        // F16 identity-like weights (all 1.0 for row 0, -0.5 for row 1)
        let mut f16_bytes = Vec::with_capacity(rows * cols * 2);
        for _ in 0..cols {
            f16_bytes.extend_from_slice(&f32_to_f16(1.0).to_le_bytes());
        }
        for _ in 0..cols {
            f16_bytes.extend_from_slice(&f32_to_f16(-0.5).to_le_bytes());
        }
        let mut out_f16 = vec![0.0f32; rows];
        matvec_f16(rows, cols, &f16_bytes, &x, &mut out_f16).unwrap();
        let sum_x: f32 = x.iter().sum();
        assert!((out_f16[0] - sum_x).abs() < 1e-3);
        assert!((out_f16[1] - (-0.5 * sum_x)).abs() < 1e-3);

        // Q8_0: scale = 0.5, all quants = +2 -> weight = 1.0 for row 0; -1 for row 1
        let mut q8_bytes = Vec::with_capacity(rows * 34);
        q8_bytes.extend_from_slice(&f32_to_f16(0.5).to_le_bytes());
        q8_bytes.extend_from_slice(&[2u8; 32]);
        q8_bytes.extend_from_slice(&f32_to_f16(0.5).to_le_bytes());
        q8_bytes.extend_from_slice(&[(-1i8) as u8; 32]);
        let mut out_q8 = vec![0.0f32; rows];
        matvec_q8_0(rows, cols, &q8_bytes, &x, &mut out_q8).unwrap();
        assert!((out_q8[0] - sum_x).abs() < 1e-3);
        assert!((out_q8[1] - (-0.5 * sum_x)).abs() < 1e-3);

        // Q4_0: scale = 1.0, all nibbles = 9 => (9 - 8) * 1.0 = +1.0 for row 0; nibbles = 7 => -1.0 for row 1
        let mut q4_bytes = Vec::with_capacity(rows * 18);
        q4_bytes.extend_from_slice(&f32_to_f16(1.0).to_le_bytes());
        q4_bytes.extend_from_slice(&[0x99u8; 16]);
        q4_bytes.extend_from_slice(&f32_to_f16(1.0).to_le_bytes());
        q4_bytes.extend_from_slice(&[0x77u8; 16]);
        let mut out_q4 = vec![0.0f32; rows];
        matvec_q4_0(rows, cols, &q4_bytes, &x, &mut out_q4).unwrap();
        assert!((out_q4[0] - sum_x).abs() < 1e-3);
        assert!((out_q4[1] - (-sum_x)).abs() < 1e-3);
    }
}

#[cfg(test)]
mod shared_prefix_tests {
    use super::*;

    fn fill(n: usize, seed: u64) -> Vec<f32> {
        let mut s = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        (0..n)
            .map(|_| {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                ((s >> 40) as f32 / (1u64 << 24) as f32) * 4.0 - 2.0
            })
            .collect()
    }

    /// Shared tiles + own tails must equal one single-query call per query, bit for bit.
    #[test]
    fn multi_shared_is_bit_identical_to_per_query() {
        let (n_q, n_kv, hd, page) = (6usize, 2usize, 72usize, 16usize);
        let stride = n_kv * hd;
        let shared_pages: Vec<Vec<f32>> = (0..9).map(|p| fill(page * stride, 100 + p)).collect();
        let sinks = vec![0.25f32; n_q];
        for opts in [
            AttentionOptions::default(),
            AttentionOptions {
                softcap: Some(20.0),
                scale: Some(0.11),
                ..Default::default()
            },
            AttentionOptions {
                sinks: Some(&sinks),
                ..Default::default()
            },
        ] {
            for heads in [0..n_q, 1..4] {
                let lens = [150usize, 144, 171];
                let tails: Vec<Vec<Vec<f32>>> = (0..3)
                    .map(|b| {
                        (0..4)
                            .map(|p| fill(page * stride, 900 + b * 10 + p))
                            .collect()
                    })
                    .collect();
                // Each query: the 9 shared pages (same slices) followed by its own pages.
                let kp: Vec<Vec<&[f32]>> = (0..3)
                    .map(|b| {
                        shared_pages
                            .iter()
                            .map(|p| p.as_slice())
                            .chain(tails[b].iter().map(|p| p.as_slice()))
                            .collect()
                    })
                    .collect();
                let vp = kp.clone();
                let qs: Vec<Vec<f32>> = (0..3).map(|b| fill(n_q * hd, 7 + b as u64)).collect();
                let mut want: Vec<Vec<f32>> = (0..3).map(|_| vec![0.0; heads.len() * hd]).collect();
                for b in 0..3 {
                    gqa_attention_step_paged_heads(
                        &qs[b],
                        &kp[b],
                        &vp[b],
                        page,
                        lens[b],
                        n_q,
                        n_kv,
                        hd,
                        opts,
                        heads.clone(),
                        &mut want[b],
                    )
                    .unwrap();
                }
                let mut got: Vec<Vec<f32>> = (0..3).map(|_| vec![1.0; heads.len() * hd]).collect();
                let mut it = got.iter_mut();
                let (o0, o1, o2) = (it.next().unwrap(), it.next().unwrap(), it.next().unwrap());
                let mut items = vec![
                    SharedPrefixQuery {
                        q: &qs[0],
                        k_pages: &kp[0],
                        v_pages: &vp[0],
                        seq_len: lens[0],
                        out: o0,
                    },
                    SharedPrefixQuery {
                        q: &qs[1],
                        k_pages: &kp[1],
                        v_pages: &vp[1],
                        seq_len: lens[1],
                        out: o1,
                    },
                    SharedPrefixQuery {
                        q: &qs[2],
                        k_pages: &kp[2],
                        v_pages: &vp[2],
                        seq_len: lens[2],
                        out: o2,
                    },
                ];
                gqa_attention_multi_shared(
                    &mut items,
                    9 * page,
                    page,
                    n_q,
                    n_kv,
                    hd,
                    opts,
                    heads.clone(),
                )
                .unwrap();
                for b in 0..3 {
                    assert!(
                        want[b]
                            .iter()
                            .zip(&got[b])
                            .all(|(a, c)| a.to_bits() == c.to_bits()),
                        "query {b} {opts:?} {heads:?}"
                    );
                }
            }
        }
    }

    /// Declared shared pages that are not the same slices are refused (a query must never read another's tail).
    #[test]
    fn multi_shared_refuses_pages_that_are_not_shared() {
        if !crate::attention_fast::enabled() {
            return;
        }
        let (n_q, n_kv, hd, page) = (2usize, 1usize, 8usize, 4usize);
        let a = fill(page * hd, 1);
        let b = fill(page * hd, 2);
        let pa: Vec<&[f32]> = vec![&a, &a];
        let pb: Vec<&[f32]> = vec![&b, &a];
        let q = fill(n_q * hd, 3);
        let (mut o1, mut o2) = (vec![0.0; n_q * hd], vec![0.0; n_q * hd]);
        let mut items = vec![
            SharedPrefixQuery {
                q: &q,
                k_pages: &pa,
                v_pages: &pa,
                seq_len: 8,
                out: &mut o1,
            },
            SharedPrefixQuery {
                q: &q,
                k_pages: &pb,
                v_pages: &pb,
                seq_len: 8,
                out: &mut o2,
            },
        ];
        assert!(gqa_attention_multi_shared(
            &mut items,
            4,
            page,
            n_q,
            n_kv,
            hd,
            AttentionOptions::default(),
            0..n_q
        )
        .is_err());
    }

    #[test]
    fn lat10_gqa_group_sharing_bit_identical() {
        let (seq_len, n_q, n_kv, hd, page) = (13, 8, 2, 16, 4);
        let fill = |n: usize, seed: u32| -> Vec<f32> {
            (0..n)
                .map(|i| {
                    (((i as u32).wrapping_mul(1664525).wrapping_add(seed)) % 97) as f32 * 0.03 - 1.4
                })
                .collect()
        };
        let q = fill(n_q * hd, 7);
        let k = fill(seq_len * n_kv * hd, 19);
        let v = fill(seq_len * n_kv * hd, 31);
        let mut got = vec![0.0f32; n_q * hd];
        gqa_attention_step(&q, &k, &v, seq_len, n_q, n_kv, hd, &mut got).unwrap();

        // Independent per-head reference (must be bit-identical).
        let gs = n_q / n_kv;
        let stride = n_kv * hd;
        let scale = 1.0 / (hd as f32).sqrt();
        let mut want = vec![0.0f32; n_q * hd];
        for qh in 0..n_q {
            let kvh = qh / gs;
            let qs = &q[qh * hd..(qh + 1) * hd];
            let mut s = vec![0.0f32; seq_len];
            for t in 0..seq_len {
                let off = t * stride + kvh * hd;
                s[t] = dot_f32_dispatch(qs, &k[off..off + hd]) * scale;
            }
            softmax_inplace(&mut s);
            let o = &mut want[qh * hd..(qh + 1) * hd];
            for t in 0..seq_len {
                let off = t * stride + kvh * hd;
                for d in 0..hd {
                    o[d] += s[t] * v[off + d];
                }
            }
        }
        assert_eq!(got.len(), want.len());
        for (i, (a, b)) in got.iter().zip(&want).enumerate() {
            assert_eq!(a.to_bits(), b.to_bits(), "bit mismatch at {i}: {a} vs {b}");
        }

        // Verify partial head range spanning two KV groups on paged attention.
        let n_pages = seq_len.div_ceil(page);
        let mut kp_buf = vec![0.0f32; n_pages * page * stride];
        let mut vp_buf = vec![0.0f32; n_pages * page * stride];
        kp_buf[..k.len()].copy_from_slice(&k);
        vp_buf[..v.len()].copy_from_slice(&v);
        let kp: Vec<&[f32]> = kp_buf.chunks(page * stride).collect();
        let vp: Vec<&[f32]> = vp_buf.chunks(page * stride).collect();
        let mut sub = vec![0.0f32; 5 * hd];
        gqa_attention_step_paged_heads(
            &q,
            &kp,
            &vp,
            page,
            seq_len,
            n_q,
            n_kv,
            hd,
            AttentionOptions::default(),
            1..6,
            &mut sub,
        )
        .unwrap();
        for (i, (a, b)) in sub.iter().zip(&want[hd..6 * hd]).enumerate() {
            assert_eq!(a.to_bits(), b.to_bits(), "paged slice bit mismatch at {i}");
        }
    }
}
