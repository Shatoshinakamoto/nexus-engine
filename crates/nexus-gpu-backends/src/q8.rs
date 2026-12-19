// =============================================================================
// File: crates/nexus-gpu-backends/src/q8.rs
// Purpose: Validated GGML Q8_0 matrix (34-byte blocks: f16 scale + 32 signed bytes) and its GPU-friendly copy
//          (one f32 scale per block, four signed bytes packed per i32), plus the CPU references every GPU result is
//          compared against.
// Inputs: untrusted model bytes and shapes. Outputs: validated buffers, reference results.
// Security: checked arithmetic on every size (CWE-190), exact length checks before any read (CWE-125, CWE-20),
//           size caps so a hostile shape cannot ask for unbounded memory (CWE-400, CWE-770).
// Dependencies: nexus-ternary-kernels (f16 conversion, the production CPU Q8_0 matvec).
// =============================================================================

use crate::GpuError;

/// Bytes per Q8_0 block (f16 scale + 32 quants).
pub const Q8_BLOCK_BYTES: usize = 34;
/// Largest matrix this layer accepts (4 GiB of Q8_0 bytes). SECURITY (CWE-770): bounds host copies.
pub const MAX_MATRIX_BYTES: usize = 4 << 30;
/// Largest attention context (positions x head dim) accepted (CWE-770).
pub const MAX_ATTENTION_ELEMENTS: usize = 64 << 20;

/// A validated Q8_0 matrix with `rows` rows and `cols` columns (`cols` a multiple of 32).
#[derive(Debug, Clone)]
pub struct Q8Matrix {
    rows: usize,
    cols: usize,
    raw: Vec<u8>,
}

impl Q8Matrix {
    /// Validate and keep `raw` (row-major Q8_0 blocks).
    ///
    /// Errors: zero sizes, `cols` not a multiple of 32, a length that is not exactly `rows * cols / 32 * 34`, or
    /// more than `MAX_MATRIX_BYTES`.
    pub fn new(rows: usize, cols: usize, raw: Vec<u8>) -> Result<Self, GpuError> {
        if rows == 0 || cols == 0 || !cols.is_multiple_of(32) {
            return Err(GpuError::Config(
                "Q8_0 needs nonzero rows and columns divisible by 32".into(),
            ));
        }
        // SECURITY (CWE-190): checked multiply; a wrapped size could pass the length check.
        let expected = rows
            .checked_mul(cols / 32)
            .and_then(|b| b.checked_mul(Q8_BLOCK_BYTES))
            .ok_or_else(|| GpuError::Config("Q8_0 size overflow".into()))?;
        if expected != raw.len() {
            return Err(GpuError::Config(
                "Q8_0 byte length does not match the shape".into(),
            ));
        }
        if expected > MAX_MATRIX_BYTES {
            return Err(GpuError::Config(
                "Q8_0 matrix is larger than this layer accepts".into(),
            ));
        }
        Ok(Self { rows, cols, raw })
    }

    /// Row count.
    pub fn rows(&self) -> usize {
        self.rows
    }

    /// Column count.
    pub fn cols(&self) -> usize {
        self.cols
    }

    /// The validated raw Q8_0 bytes.
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// One f32 scale per 32-value block, row-major (`rows * cols / 32` values).
    pub fn scales_f32(&self) -> Vec<f32> {
        self.raw
            .as_chunks::<Q8_BLOCK_BYTES>()
            .0
            .iter()
            .map(|b| nexus_ternary_kernels::f16_to_f32(u16::from_le_bytes([b[0], b[1]])))
            .collect()
    }

    /// The signed quants packed four per i32 (little-endian byte order, `rows * cols / 4` values), so a GPU kernel
    /// recovers byte `k` with an arithmetic shift `(w << (24 - 8k)) >> 24`.
    pub fn quants_packed(&self) -> Vec<i32> {
        let mut out = Vec::with_capacity(self.rows * self.cols / 4);
        for block in self.raw.as_chunks::<Q8_BLOCK_BYTES>().0 {
            for word in block[2..].as_chunks::<4>().0 {
                out.push(i32::from_le_bytes([word[0], word[1], word[2], word[3]]));
            }
        }
        out
    }

    /// A deterministic test matrix (not a model): scales in [0.001, 0.02), quants in [-127, 127].
    /// The generator is a plain xorshift because this is test data, never a secret (no CSPRNG needed).
    pub fn synthetic(rows: usize, cols: usize, seed: u64) -> Result<Self, GpuError> {
        let blocks = rows
            .checked_mul(cols / 32)
            .ok_or_else(|| GpuError::Config("Q8_0 size overflow".into()))?;
        let mut rng = XorShift(seed | 1);
        let mut raw = Vec::with_capacity(blocks * Q8_BLOCK_BYTES);
        for _ in 0..blocks {
            let scale = 0.001 + (rng.next_u64() % 19_000) as f32 * 1e-6;
            raw.extend_from_slice(&nexus_ternary_kernels::f32_to_f16(scale).to_le_bytes());
            for _ in 0..32 {
                raw.push(((rng.next_u64() % 255) as i32 - 127) as i8 as u8);
            }
        }
        Self::new(rows, cols, raw)
    }
}

/// Deterministic xorshift64 for test data only.
pub struct XorShift(pub u64);

impl XorShift {
    /// Next pseudo-random value.
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    /// A value in [-1, 1).
    pub fn unit(&mut self) -> f32 {
        (self.next_u64() >> 40) as f32 / (1u64 << 23) as f32 - 1.0
    }
}

/// CPU reference: the production Q8_0 matvec of `nexus-ternary-kernels`.
pub fn cpu_q8_matvec(m: &Q8Matrix, x: &[f32]) -> Result<Vec<f32>, GpuError> {
    let mut out = vec![0f32; m.rows];
    nexus_ternary_kernels::matvec_q8_0(m.rows, m.cols, &m.raw, x, &mut out)
        .map_err(|e| GpuError::Config(format!("CPU reference: {e}")))?;
    Ok(out)
}

/// Validate decode-attention shapes: `q` has `d` values, `k` and `v` have `n * d`, both caps hold.
pub fn check_attention_shape(
    q: &[f32],
    k: &[f32],
    v: &[f32],
    n: usize,
    d: usize,
) -> Result<(), GpuError> {
    let nd = n
        .checked_mul(d)
        .ok_or_else(|| GpuError::Config("attention size overflow".into()))?;
    if n == 0 || d == 0 || q.len() != d || k.len() != nd || v.len() != nd {
        return Err(GpuError::Config("attention shapes do not match".into()));
    }
    if nd > MAX_ATTENTION_ELEMENTS {
        return Err(GpuError::Config(
            "attention context is larger than this layer accepts".into(),
        ));
    }
    Ok(())
}

/// CPU reference for single-head decode attention, in f64 so it is the more exact side of every comparison.
pub fn cpu_attention_decode(
    q: &[f32],
    k: &[f32],
    v: &[f32],
    n: usize,
    d: usize,
) -> Result<Vec<f32>, GpuError> {
    check_attention_shape(q, k, v, n, d)?;
    let scale = 1.0 / (d as f64).sqrt();
    let scores: Vec<f64> = (0..n)
        .map(|i| {
            (0..d)
                .map(|j| f64::from(k[i * d + j]) * f64::from(q[j]))
                .sum::<f64>()
                * scale
        })
        .collect();
    let max = scores.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
    let weights: Vec<f64> = scores.iter().map(|s| (s - max).exp()).collect();
    let total: f64 = weights.iter().sum();
    Ok((0..d)
        .map(|j| {
            ((0..n)
                .map(|i| weights[i] * f64::from(v[i * d + j]))
                .sum::<f64>()
                / total) as f32
        })
        .collect())
}

/// Largest relative error between `got` and `want`, measured against the largest magnitude in `want` so values
/// near zero do not dominate.
pub fn max_rel_error(got: &[f32], want: &[f32]) -> f64 {
    if got.len() != want.len() {
        return f64::INFINITY;
    }
    let scale = want
        .iter()
        .fold(0f64, |m, &w| m.max(f64::from(w).abs()))
        .max(1e-30);
    got.iter()
        .zip(want)
        .map(|(&g, &w)| {
            if !g.is_finite() {
                f64::INFINITY
            } else {
                (f64::from(g) - f64::from(w)).abs() / scale
            }
        })
        .fold(0f64, f64::max)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shape_checks_refuse_bad_input() {
        assert!(Q8Matrix::new(0, 32, vec![]).is_err());
        assert!(Q8Matrix::new(1, 31, vec![0; 34]).is_err());
        assert!(Q8Matrix::new(1, 32, vec![0; 33]).is_err());
        assert!(Q8Matrix::new(usize::MAX, 64, vec![]).is_err());
        assert!(Q8Matrix::new(1, 32, vec![0; 34]).is_ok());
    }

    #[test]
    fn packed_quants_decode_to_the_original_bytes() {
        let m = Q8Matrix::synthetic(3, 64, 7).unwrap();
        let packed = m.quants_packed();
        let scales = m.scales_f32();
        assert_eq!(packed.len(), 3 * 64 / 4);
        assert_eq!(scales.len(), 3 * 2);
        for (b, block) in m.raw().as_chunks::<34>().0.iter().enumerate() {
            for i in 0..32 {
                let w = packed[b * 8 + i / 4];
                let k = (i % 4) as u32;
                let got = (w << (24 - 8 * k)) >> 24;
                assert_eq!(got, block[2 + i] as i8 as i32);
            }
        }
    }

    #[test]
    fn packed_layout_reproduces_the_cpu_reference() {
        // The exact arithmetic the GPU kernels do, on the CPU: proves the layout, independent of any GPU.
        let m = Q8Matrix::synthetic(5, 96, 11).unwrap();
        let mut rng = XorShift(3);
        let x: Vec<f32> = (0..96).map(|_| rng.unit()).collect();
        let (scales, packed) = (m.scales_f32(), m.quants_packed());
        let nb = 96 / 32;
        let got: Vec<f32> = (0..5)
            .map(|r| {
                (0..nb)
                    .map(|b| {
                        let s: f32 = (0..32)
                            .map(|i| {
                                let w = packed[(r * 96 + b * 32) / 4 + i / 4];
                                let k = (i % 4) as u32;
                                ((w << (24 - 8 * k)) >> 24) as f32 * x[b * 32 + i]
                            })
                            .sum();
                        s * scales[r * nb + b]
                    })
                    .sum()
            })
            .collect();
        let want = cpu_q8_matvec(&m, &x).unwrap();
        assert!(max_rel_error(&got, &want) < 1e-5, "{got:?} vs {want:?}");
    }

    #[test]
    fn attention_reference_is_a_convex_mix_of_values() {
        let (n, d) = (4, 2);
        let q = vec![0.0; d];
        let k = vec![1.0; n * d];
        let v: Vec<f32> = (0..n * d).map(|i| i as f32).collect();
        // Equal scores: the output is the mean of the value rows.
        let out = cpu_attention_decode(&q, &k, &v, n, d).unwrap();
        assert!((out[0] - 3.0).abs() < 1e-6 && (out[1] - 4.0).abs() < 1e-6);
        assert!(check_attention_shape(&q, &k, &v[1..], n, d).is_err());
    }
}
