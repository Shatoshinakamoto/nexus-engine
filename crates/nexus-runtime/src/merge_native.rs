// =============================================================================
// File: crates/nexus-runtime/src/merge_native.rs
// Purpose: The real model-merge backend: linear, SLERP, TIES and DARE-linear
//          merges of two same-architecture `.safetensors` checkpoints, written
//          in Rust so `nexus-runtime` merges in-process. It is arithmetic- and
//          byte-compatible with the NumPy oracle
//          `research/merge-reference/merge_reference.py` (which was proven
//          correct on real SmolLM2 in workstream W3), and follows the public
//          mergekit method definitions (linear, slerp, ties, dare_linear).
// Inputs:  Two (or, for TIES/DARE, three: a base plus two fine-tunes)
//          validated `.safetensors` paths, the method and its bounded
//          parameters, an output path inside the job folder.
// Outputs: A merged `.safetensors` (same names, shapes and dtypes) and a
//          `MergeReport` of measured numbers (per-parent cosine, non-finite
//          count, output digest).
// Trust boundary: the checkpoints are untrusted bytes; they are read only via
//          `native_io::StSource` (bounds-checked). Parameters are validated by
//          `MergeParams::validate`.
// Security controls:
//   - CWE-345 / UNX-QA-10: the report carries MEASURED values (cosine to each
//     parent over every >=2-D tensor, count of non-finite outputs); the
//     caller's gate decides, nothing here is a constant score.
//   - CWE-20: the tensor name set, shapes and dtypes of all inputs must match
//     exactly or the merge refuses before writing (no silent skip).
//   - CWE-400: the output is bounded by the disk cap, one tensor is resident
//     at a time, and the loop polls a stop callback (cancel, wall time).
//   - CWE-338 note: the DARE mask uses a deterministic PCG64 stream seeded from
//     the operator's seed; it is NOT a secret and is not used for security.
//   - UNX-QA-11: no clocks, thread ids or hash-map order feed the arithmetic,
//     so a repeat run is byte-identical.
// Dependencies: `sha2` (per-tensor DARE seed, as the reference), `native_io`.
// =============================================================================

use std::path::Path;

use sha2::{Digest, Sha256};

use crate::native_io::{
    cosine, decode, encode, same_layout, write_streaming, NResult, PlannedTensor, StSource,
};

/// The merge methods the native backend implements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeMergeMethod {
    Linear,
    Slerp,
    Ties,
    Dare,
}

impl NativeMergeMethod {
    /// Parses the method name used by the job request.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "linear" => Some(Self::Linear),
            "slerp" => Some(Self::Slerp),
            "ties" => Some(Self::Ties),
            "dare" | "dare-linear" => Some(Self::Dare),
            _ => None,
        }
    }

    /// The stable name written to the output metadata and the record.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Linear => "linear",
            Self::Slerp => "slerp",
            Self::Ties => "ties",
            Self::Dare => "dare",
        }
    }

    /// TIES and DARE merge task vectors against a base checkpoint.
    pub fn needs_base(self) -> bool {
        matches!(self, Self::Ties | Self::Dare)
    }
}

/// Bounded merge parameters (same names and defaults as the reference CLI).
#[derive(Debug, Clone, Copy)]
pub struct MergeParams {
    pub method: NativeMergeMethod,
    /// Interpolation weight toward the second model, `0.0..=1.0`.
    pub t: f64,
    /// TIES: fraction of each task vector kept, `(0, 1]`.
    pub density: f64,
    /// DARE: drop probability, `[0, 1)`.
    pub drop: f64,
    /// DARE: mask seed.
    pub seed: u64,
}

impl MergeParams {
    /// Range-checks every parameter (`CWE-20`); `NaN` fails every range.
    pub fn validate(&self) -> Result<(), &'static str> {
        if !(0.0..=1.0).contains(&self.t) {
            return Err("merge weight t must be within 0..=1");
        }
        if !(self.density > 0.0 && self.density <= 1.0) {
            return Err("ties density must be within (0, 1]");
        }
        if !(0.0..1.0).contains(&self.drop) {
            return Err("dare drop must be within [0, 1)");
        }
        Ok(())
    }
}

/// What a merge measured.
#[derive(Debug, Clone)]
pub struct MergeReport {
    pub method: &'static str,
    pub tensors: usize,
    pub parameters: u64,
    /// Mean cosine of the merged weights to parent A / parent B over every
    /// tensor with at least two dimensions.
    pub mean_cosine_to_a: f64,
    pub mean_cosine_to_b: f64,
    /// Worst single-tensor cosine to either parent.
    pub worst_cosine: f64,
    /// Elements that came out NaN or infinite (must be 0).
    pub non_finite: u64,
    pub output_sha256: String,
}

// -----------------------------------------------------------------------------
// NumPy-compatible PCG64 (SeedSequence + XSL-RR 128/64) for the DARE mask.
// Verified against `numpy.random.default_rng` by unit test.
// -----------------------------------------------------------------------------

const INIT_A: u32 = 0x43b0_d7e5;
const MULT_A: u32 = 0x931e_8875;
const INIT_B: u32 = 0x8b51_f9dd;
const MULT_B: u32 = 0x58f3_8ded;
const MIX_MULT_L: u32 = 0xca01_f9dd;
const MIX_MULT_R: u32 = 0x4973_f715;
const PCG_MULT: u128 = 0x2360_ED05_1FC6_5DA4_4385_DF64_9FCC_F645;

fn hashmix(value: u32, hash_const: &mut u32) -> u32 {
    let mut v = value ^ *hash_const;
    *hash_const = hash_const.wrapping_mul(MULT_A);
    v = v.wrapping_mul(*hash_const);
    v ^ (v >> 16)
}

fn mix(x: u32, y: u32) -> u32 {
    let r = MIX_MULT_L
        .wrapping_mul(x)
        .wrapping_sub(MIX_MULT_R.wrapping_mul(y));
    r ^ (r >> 16)
}

/// The PCG64 generator NumPy's `default_rng(int)` builds from an integer seed.
pub struct NumpyPcg64 {
    state: u128,
    inc: u128,
}

impl NumpyPcg64 {
    /// Seeds like `numpy.random.default_rng(entropy)` for a non-negative
    /// integer below 2^64.
    pub fn from_entropy(entropy: u64) -> Self {
        // SeedSequence: entropy as little-endian u32 words (at least one).
        let mut words: Vec<u32> = Vec::new();
        let mut n = entropy;
        if n == 0 {
            words.push(0);
        }
        while n > 0 {
            words.push((n & 0xFFFF_FFFF) as u32);
            n >>= 32;
        }
        let mut pool = [0u32; 4];
        let mut hc = INIT_A;
        for (i, slot) in pool.iter_mut().enumerate() {
            let w = words.get(i).copied().unwrap_or(0);
            *slot = hashmix(w, &mut hc);
        }
        for i_src in 0..4 {
            for i_dst in 0..4 {
                if i_src != i_dst {
                    let h = hashmix(pool[i_src], &mut hc);
                    pool[i_dst] = mix(pool[i_dst], h);
                }
            }
        }
        for w in words.iter().skip(4) {
            for slot in pool.iter_mut() {
                let h = hashmix(*w, &mut hc);
                *slot = mix(*slot, h);
            }
        }
        // generate_state(4, uint64): eight u32 words, paired little-endian.
        let mut hc_b = INIT_B;
        let mut state32 = [0u32; 8];
        for (i, out) in state32.iter_mut().enumerate() {
            let mut d = pool[i % 4] ^ hc_b;
            hc_b = hc_b.wrapping_mul(MULT_B);
            d = d.wrapping_mul(hc_b);
            *out = d ^ (d >> 16);
        }
        let u64_at = |k: usize| (state32[2 * k] as u64) | ((state32[2 * k + 1] as u64) << 32);
        let seed = ((u64_at(0) as u128) << 64) | u64_at(1) as u128;
        let initseq = ((u64_at(2) as u128) << 64) | u64_at(3) as u128;
        let mut g = NumpyPcg64 {
            state: 0,
            inc: (initseq << 1) | 1,
        };
        g.step();
        g.state = g.state.wrapping_add(seed);
        g.step();
        g
    }

    fn step(&mut self) {
        self.state = self.state.wrapping_mul(PCG_MULT).wrapping_add(self.inc);
    }

    /// Next 64 random bits (XSL-RR output of the advanced state).
    pub fn next_u64(&mut self) -> u64 {
        self.step();
        let s = self.state;
        let x = ((s >> 64) as u64) ^ (s as u64);
        x.rotate_right((s >> 122) as u32)
    }

    /// Next double in `[0, 1)` exactly as `Generator.random()` produces it.
    pub fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 * (1.0 / 9_007_199_254_740_992.0)
    }
}

/// The per-tensor DARE entropy: first 8 bytes (little-endian) of
/// `sha256("<seed>:<tensor name>")`, as in the reference.
pub fn dare_entropy(seed: u64, name: &str) -> u64 {
    let d = Sha256::digest(format!("{seed}:{name}").as_bytes());
    u64::from_le_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]])
}

// -----------------------------------------------------------------------------
// Method kernels (single tensor, f32 in / f32 out).
// -----------------------------------------------------------------------------

fn linear(a: &[f32], b: &[f32], t: f64) -> Vec<f32> {
    let (ca, cb) = ((1.0 - t) as f32, t as f32);
    a.iter().zip(b).map(|(x, y)| ca * x + cb * y).collect()
}

/// SLERP. Mirrors the reference: norms and angle in `f64`; near-parallel
/// (cos > 0.9995) or near-zero tensors fall back to linear; the interpolation
/// itself runs in `f64` and is rounded once to `f32` (NumPy-2 promotion rules).
fn slerp(a: &[f32], b: &[f32], t: f64) -> Vec<f32> {
    const EPS: f64 = 1e-8;
    let (mut dot, mut sa, mut sb) = (0f64, 0f64, 0f64);
    for (x, y) in a.iter().zip(b) {
        let (x, y) = (*x as f64, *y as f64);
        dot += x * y;
        sa += x * x;
        sb += y * y;
    }
    let (na, nb) = (sa.sqrt(), sb.sqrt());
    if na < EPS || nb < EPS {
        return linear(a, b, t);
    }
    let cos = (dot / (na * nb)).clamp(-1.0, 1.0);
    if cos > 0.9995 {
        return linear(a, b, t);
    }
    let th = cos.acos();
    let s = th.sin();
    let c1 = ((1.0 - t) * th).sin() / s;
    let c2 = (t * th).sin() / s;
    a.iter()
        .zip(b)
        .map(|(x, y)| (c1 * (*x as f64) + c2 * (*y as f64)) as f32)
        .collect()
}

fn sgn(x: f32) -> f32 {
    if x > 0.0 {
        1.0
    } else if x < 0.0 {
        -1.0
    } else if x == 0.0 {
        0.0
    } else {
        x
    }
}

/// TIES: trim each task vector to its top-`density` magnitudes (ties at the
/// threshold are kept), elect the sign by summed weighted mass, and average
/// the entries that agree with it.
fn ties(base: &[f32], a: &[f32], b: &[f32], density: f64, t: f64) -> Vec<f32> {
    let n = base.len();
    let mut tv: [Vec<f32>; 2] = [Vec::with_capacity(n), Vec::with_capacity(n)];
    for (k, x) in [a, b].iter().enumerate() {
        let d: Vec<f32> = x.iter().zip(base).map(|(p, q)| p - q).collect();
        if d.is_empty() {
            continue;
        }
        // Python round() is banker's rounding.
        let kk = ((density * d.len() as f64).round_ties_even() as usize).clamp(1, d.len());
        let mut mags: Vec<f32> = d.iter().map(|v| v.abs()).collect();
        let idx = d.len() - kk;
        mags.select_nth_unstable_by(idx, |p, q| p.total_cmp(q));
        let thr = mags[idx];
        tv[k] = d
            .iter()
            .map(|v| if v.abs() >= thr { *v } else { 0.0 })
            .collect();
    }
    let (w0, w1) = ((1.0 - t) as f32, t as f32);
    let den_floor = 1e-12f64 as f32;
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let (s0, s1) = (tv[0][i] * w0, tv[1][i] * w1);
        let sign = sgn(s0 + s1);
        let a0 = if sgn(s0) == sign && s0 != 0.0 {
            1.0f32
        } else {
            0.0
        };
        let a1 = if sgn(s1) == sign && s1 != 0.0 {
            1.0f32
        } else {
            0.0
        };
        let num = s0 * a0 + s1 * a1;
        let den = w0.abs() * a0 + w1.abs() * a1;
        let merged = if den > 0.0 {
            num / den.max(den_floor)
        } else {
            0.0
        };
        out.push(base[i] + merged);
    }
    out
}

/// DARE-linear: randomly drop a fraction of each task vector, rescale the rest
/// by `1/(1-drop)`, then combine linearly onto the base. The mask stream is
/// NumPy's PCG64 seeded from `sha256("<seed>:<name>")`; model A draws first.
fn dare(base: &[f32], a: &[f32], b: &[f32], drop: f64, t: f64, seed: u64, name: &str) -> Vec<f32> {
    let mut rng = NumpyPcg64::from_entropy(dare_entropy(seed, name));
    let scale = (1.0 - drop) as f32;
    let mut outs: [Vec<f32>; 2] = [
        Vec::with_capacity(base.len()),
        Vec::with_capacity(base.len()),
    ];
    for (k, x) in [a, b].iter().enumerate() {
        for (xi, bi) in x.iter().zip(base) {
            let keep = rng.next_f64() >= drop;
            outs[k].push(if keep { (xi - bi) / scale } else { 0.0 });
        }
    }
    let (c0, c1) = ((1.0 - t) as f32, t as f32);
    (0..base.len())
        .map(|i| (base[i] + c0 * outs[0][i]) + c1 * outs[1][i])
        .collect()
}

/// Merges one tensor.
pub fn merge_tensor(
    params: &MergeParams,
    name: &str,
    ndim: usize,
    a: &[f32],
    b: &[f32],
    base: Option<&[f32]>,
) -> NResult<Vec<f32>> {
    Ok(match params.method {
        NativeMergeMethod::Linear => linear(a, b, params.t),
        NativeMergeMethod::Slerp => {
            if ndim >= 2 {
                slerp(a, b, params.t)
            } else {
                linear(a, b, params.t)
            }
        }
        NativeMergeMethod::Ties => ties(
            base.ok_or("ties needs a base checkpoint")?,
            a,
            b,
            params.density,
            params.t,
        ),
        NativeMergeMethod::Dare => dare(
            base.ok_or("dare needs a base checkpoint")?,
            a,
            b,
            params.drop,
            params.t,
            params.seed,
            name,
        ),
    })
}

/// Runs a whole-file merge.
///
/// * `stop` is polled between tensors; `Some(cause)` aborts with that fixed
///   cause and removes the partial output (`UNX-SR-24` cancel and wall caps).
/// * `max_bytes` bounds the output (`CWE-400`).
///
/// Preconditions: paths validated by `native_io::validate_input_file`.
pub fn run_merge(
    a_path: &Path,
    b_path: &Path,
    base_path: Option<&Path>,
    params: &MergeParams,
    out: &Path,
    max_bytes: u64,
    stop: &dyn Fn() -> Option<&'static str>,
) -> NResult<MergeReport> {
    params.validate().map_err(|e| e.to_string())?;
    if params.method.needs_base() && base_path.is_none() {
        return Err("this merge method needs a base checkpoint".into());
    }
    let a = StSource::open(a_path)?;
    let b = StSource::open(b_path)?;
    same_layout(&a, &b)?;
    let base = match base_path {
        Some(p) => {
            let s = StSource::open(p)?;
            same_layout(&a, &s)?;
            Some(s)
        }
        None => None,
    };

    let names = a.names();
    let mut plan = Vec::with_capacity(names.len());
    let mut params_total = 0u64;
    for n in &names {
        let (dtype, shape) = a.meta(n)?;
        let pt = PlannedTensor {
            name: n.clone(),
            dtype,
            shape,
        };
        params_total += pt.elements()? as u64;
        plan.push(pt);
    }

    let (mut cos_a, mut cos_b, mut counted) = (0f64, 0f64, 0u64);
    let mut worst = 1f64;
    let mut non_finite = 0u64;
    let mut stopped: Option<&'static str> = None;

    let sha = write_streaming(
        out,
        &[
            ("format", "pt".to_string()),
            ("merge_method", params.method.as_str().to_string()),
        ],
        &plan,
        max_bytes,
        |i, t| {
            if let Some(cause) = stop() {
                stopped = Some(cause);
                return Err("merge stopped".into());
            }
            let x = a.read(&t.name)?;
            let y = b.read(&t.name)?;
            let z = match &base {
                Some(s) => Some(s.read(&t.name)?),
                None => None,
            };
            let _ = i;
            let merged = merge_tensor(params, &t.name, t.shape.len(), &x, &y, z.as_deref())?;
            let bytes = encode(t.dtype, &merged);
            // Measure what was actually written (rounded), not the f32 working copy.
            let written = decode(t.dtype, &bytes);
            non_finite += written.iter().filter(|v| !v.is_finite()).count() as u64;
            if t.shape.len() >= 2 {
                let (ca, cb) = (cosine(&written, &x), cosine(&written, &y));
                cos_a += ca;
                cos_b += cb;
                counted += 1;
                worst = worst.min(ca).min(cb);
            }
            Ok(bytes)
        },
    );
    if let Some(cause) = stopped {
        return Err(cause.to_string());
    }
    let sha = sha?;
    let denom = counted.max(1) as f64;
    Ok(MergeReport {
        method: params.method.as_str(),
        tensors: plan.len(),
        parameters: params_total,
        mean_cosine_to_a: if counted == 0 {
            f64::NAN
        } else {
            cos_a / denom
        },
        mean_cosine_to_b: if counted == 0 {
            f64::NAN
        } else {
            cos_b / denom
        },
        worst_cosine: worst,
        non_finite,
        output_sha256: sha,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The PCG64 stream must equal NumPy's (`np.random.default_rng(seed).random()`).
    /// Expected values were produced by NumPy 2.5.3 (see test comment in
    /// `tests/native_backends.rs` which re-checks against live NumPy when present).
    #[test]
    fn pcg64_matches_numpy_default_rng() {
        let mut g = NumpyPcg64::from_entropy(5);
        let got = [g.next_f64(), g.next_f64(), g.next_f64()];
        let want = [0.8050029237453802, 0.8079407897364937, 0.515325561042142];
        for (x, y) in got.iter().zip(want) {
            assert_eq!(*x, y);
        }
        let mut g = NumpyPcg64::from_entropy(10750744267992260838);
        let want = [
            0.4623454216129166,
            0.8924941395179662,
            0.8227694348584311,
            0.2836541117977669,
        ];
        for w in want {
            assert_eq!(g.next_f64(), w);
        }
        // Entropy wider than 32 bits and >= 2^63.
        let mut g = NumpyPcg64::from_entropy((1u64 << 63) + 12345);
        let want = [0.4941863433683745, 0.5760172653236889, 0.04269575705039841];
        for w in want {
            assert_eq!(g.next_f64(), w);
        }
    }

    #[test]
    fn dare_entropy_matches_the_reference_hash() {
        // sha256("7:model.w")[:8] little-endian, computed with hashlib.
        assert_eq!(dare_entropy(7, "model.w"), 10750744267992260838);
    }

    #[test]
    fn linear_endpoints_equal_the_parents() {
        let a = [1.0f32, -2.0, 3.0];
        let b = [4.0f32, 5.0, -6.0];
        assert_eq!(linear(&a, &b, 0.0), a.to_vec());
        assert_eq!(linear(&a, &b, 1.0), b.to_vec());
    }

    #[test]
    fn slerp_of_orthogonal_vectors_keeps_unit_norm() {
        let a = [1.0f32, 0.0];
        let b = [0.0f32, 1.0];
        let m = slerp(&a, &b, 0.5);
        let n = (m[0] * m[0] + m[1] * m[1]).sqrt();
        assert!((n - 1.0).abs() < 1e-6, "norm {n}");
    }

    #[test]
    fn parameters_are_range_checked() {
        let base = MergeParams {
            method: NativeMergeMethod::Linear,
            t: 0.5,
            density: 0.5,
            drop: 0.3,
            seed: 0,
        };
        assert!(base.validate().is_ok());
        for bad in [
            MergeParams { t: 1.5, ..base },
            MergeParams {
                t: f64::NAN,
                ..base
            },
            MergeParams {
                density: 0.0,
                ..base
            },
            MergeParams { drop: 1.0, ..base },
        ] {
            assert!(bad.validate().is_err());
        }
    }
}
