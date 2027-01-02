// =============================================================================
// File: crates/nexus-ternary-kernels/src/kquant.rs
// Purpose: NFL-2 native matvec kernels for GGML K-quants (Q4_K, Q5_K, Q6_K)
//          and BF16, so a GGUF load can keep these tensors in place (no
//          transcode to Q8_0 at load: about half the RAM for Q4_K) and the
//          engine reads them directly. In use with `NEXUS_KQUANT_NATIVE=1` and
//          by default in a `Q2_K` file (`nexus-ollama` `native_weights.rs`).
// How:     the block decoders (`dequant_block_q4_k` / `_q6_k`) follow ggml's
//          `dequantize_row_q4_K` / `dequantize_row_q6_K` exactly (port of the
//          MIT-licensed reference, bit-identical to `nexus-ollama`'s
//          `quant::dequantize`; used for embedding rows). The matvec kernels
//          regroup the same dot product per sub-block (scale times the integer
//          codes dotted with x, minus min times the sum of x) in eight fixed
//          lanes with plain multiply and add (no fused multiply-add). The AVX2
//          form and the portable form follow the same steps, so a row gives the
//          same bits on every CPU, thread count and row shard.
// Inputs:  untrusted tensor bytes (from a GGUF or `.nexus` file) and an f32
//          input vector. Outputs: one f32 per row.
// Security controls:
//   - CWE-20 / CWE-125 / CWE-190: dimensions, block alignment (256 columns)
//     and the byte length are checked with overflow-checked arithmetic before
//     any byte is read; every block is read through a fixed-size array.
//   - CWE-787: outputs are written only inside the checked `out` slice.
//   - `unsafe` only in the AVX2 module: intrinsics behind a runtime AVX2
//     check, every load inside a slice `check_args` validated (CWE-125);
//     `NEXUS_KQUANT_PORTABLE=1` forces the portable form for A/B checks.
// Dependencies: none beyond the crate (`ops::f16_to_f32`).
// Remove: delete this file, its `pub mod kquant;` line in lib.rs and the
//          dtype arms that call it (search `NFL-2` in nexus-runtime).
// =============================================================================

use crate::ops::f16_to_f32;
use crate::TernaryError;

/// Elements per K-quant super-block.
pub const QK_K: usize = 256;
/// Bytes per Q4_K block: f16 d, f16 dmin, 12 bytes of 6-bit scales / mins, 128 bytes of nibbles.
pub const Q4_K_BLOCK_BYTES: usize = 144;
/// Bytes per Q6_K block: 128 bytes low nibbles, 64 bytes high bits, 16 i8 scales, f16 d.
pub const Q6_K_BLOCK_BYTES: usize = 210;
/// Bytes per Q5_K block: f16 d, f16 dmin, 12 bytes of 6-bit scales / mins, 32 bytes of fifth bits, 128 bytes of
/// nibbles (NFL-2 follow-up, 2026-12-08).
pub const Q5_K_BLOCK_BYTES: usize = 176;

/// The 6-bit scale and min of sub-block `j` (0..8) of a Q4_K / Q5_K block (ggml `get_scale_min_k4`).
#[inline]
fn scale_min_k4(j: usize, q: &[u8; 12]) -> (u8, u8) {
    if j < 4 {
        (q[j] & 63, q[j + 4] & 63)
    } else {
        (
            (q[j + 4] & 0xF) | ((q[j - 4] >> 6) << 4),
            (q[j + 4] >> 4) | ((q[j] >> 6) << 4),
        )
    }
}

/// Decodes one Q4_K block into `y` (ggml `dequantize_row_q4_K`, one block).
#[inline]
pub fn dequant_block_q4_k(b: &[u8; Q4_K_BLOCK_BYTES], y: &mut [f32; QK_K]) {
    let d = f16_to_f32(u16::from_le_bytes([b[0], b[1]]));
    let dmin = f16_to_f32(u16::from_le_bytes([b[2], b[3]]));
    let mut sc = [0u8; 12];
    sc.copy_from_slice(&b[4..16]);
    let qs = &b[16..144];
    for j in 0..4 {
        let q = &qs[32 * j..32 * j + 32];
        let (s1, m1) = scale_min_k4(2 * j, &sc);
        let (s2, m2) = scale_min_k4(2 * j + 1, &sc);
        let (d1, mm1) = (d * f32::from(s1), dmin * f32::from(m1));
        let (d2, mm2) = (d * f32::from(s2), dmin * f32::from(m2));
        for l in 0..32 {
            y[64 * j + l] = d1 * f32::from(q[l] & 0xf) - mm1;
            y[64 * j + 32 + l] = d2 * f32::from(q[l] >> 4) - mm2;
        }
    }
}

/// Q5_K codes of a block (0..31) in natural order: low nibble or high nibble of `qs`, plus the fifth bit from `qh`
/// (ggml `dequantize_row_q5_K`: for the 64-element chunk `j`, bit `2j` of `qh[l]` lifts the low-nibble code and
/// bit `2j+1` the high-nibble code by 16).
#[inline]
fn q5_k_codes(b: &[u8; Q5_K_BLOCK_BYTES], q: &mut [u8; QK_K]) {
    let qh = &b[16..48];
    let qs = &b[48..176];
    for j in 0..4 {
        let ql = &qs[32 * j..32 * j + 32];
        for l in 0..32 {
            q[64 * j + l] = (ql[l] & 0xf) | (((qh[l] >> (2 * j)) & 1) << 4);
            q[64 * j + 32 + l] = (ql[l] >> 4) | (((qh[l] >> (2 * j + 1)) & 1) << 4);
        }
    }
}

/// Per-block scalars of a Q4_K / Q5_K block (same header layout): the eight `(d * sc_s, dmin * m_s)` pairs.
#[inline]
fn k4_scales(hdr: &[u8]) -> [(f32, f32); 8] {
    let d = f16_to_f32(u16::from_le_bytes([hdr[0], hdr[1]]));
    let dmin = f16_to_f32(u16::from_le_bytes([hdr[2], hdr[3]]));
    let mut sc = [0u8; 12];
    sc.copy_from_slice(&hdr[4..16]);
    let mut out = [(0.0f32, 0.0f32); 8];
    for (s, o) in out.iter_mut().enumerate() {
        let (a, m) = scale_min_k4(s, &sc);
        *o = (d * f32::from(a), dmin * f32::from(m));
    }
    out
}

/// Decodes one Q5_K block into `y` (ggml `dequantize_row_q5_K`, one block).
#[inline]
pub fn dequant_block_q5_k(b: &[u8; Q5_K_BLOCK_BYTES], y: &mut [f32; QK_K]) {
    let sm = k4_scales(&b[..16]);
    let mut q = [0u8; QK_K];
    q5_k_codes(b, &mut q);
    for (i, v) in y.iter_mut().enumerate() {
        let (ds, ms) = sm[i / 32];
        *v = ds * f32::from(q[i]) - ms;
    }
}

/// Decodes one Q6_K block into `y` (ggml `dequantize_row_q6_K`, one block).
#[inline]
pub fn dequant_block_q6_k(b: &[u8; Q6_K_BLOCK_BYTES], y: &mut [f32; QK_K]) {
    let d = f16_to_f32(u16::from_le_bytes([b[208], b[209]]));
    for n128 in 0..2 {
        let ql = &b[64 * n128..64 * n128 + 64];
        let qh = &b[128 + 32 * n128..128 + 32 * n128 + 32];
        let sc = &b[192 + 8 * n128..192 + 8 * n128 + 8];
        let base = 128 * n128;
        for l in 0..32 {
            let is = l / 16;
            let q1 = i32::from((ql[l] & 0xf) | ((qh[l] & 3) << 4)) - 32;
            let q2 = i32::from((ql[l + 32] & 0xf) | (((qh[l] >> 2) & 3) << 4)) - 32;
            let q3 = i32::from((ql[l] >> 4) | (((qh[l] >> 4) & 3) << 4)) - 32;
            let q4 = i32::from((ql[l + 32] >> 4) | (((qh[l] >> 6) & 3) << 4)) - 32;
            y[base + l] = d * f32::from(sc[is] as i8) * q1 as f32;
            y[base + l + 32] = d * f32::from(sc[is + 2] as i8) * q2 as f32;
            y[base + l + 64] = d * f32::from(sc[is + 4] as i8) * q3 as f32;
            y[base + l + 96] = d * f32::from(sc[is + 6] as i8) * q4 as f32;
        }
    }
}

/// BF16 bits to f32 (exact: BF16 is the top half of an f32).
#[inline]
pub fn bf16_to_f32(bits: u16) -> f32 {
    f32::from_bits(u32::from(bits) << 16)
}

#[inline]
pub(crate) fn reduce_lanes(a: &[f32; 8]) -> f32 {
    ((a[0] + a[4]) + (a[2] + a[6])) + ((a[1] + a[5]) + (a[3] + a[7]))
}

/// Checks the common matvec arguments and returns the bytes of one row.
///
/// # Security
/// Overflow-checked sizes; `data` must hold every row before anything is read (CWE-125, CWE-190).
fn check_args(
    kind: &str,
    rows: usize,
    cols: usize,
    data: &[u8],
    x: &[f32],
    out: &[f32],
    block_elems: usize,
    block_bytes: usize,
) -> Result<usize, TernaryError> {
    if rows == 0 || cols == 0 {
        return Err(TernaryError::ZeroDimensions { rows, cols });
    }
    if !cols.is_multiple_of(block_elems) {
        return Err(TernaryError::CorruptData(format!(
            "{kind} cols ({cols}) must be a multiple of {block_elems}"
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
    let row_bytes = (cols / block_elems)
        .checked_mul(block_bytes)
        .ok_or_else(|| TernaryError::CorruptData(format!("{kind} row byte overflow")))?;
    let expected = rows
        .checked_mul(row_bytes)
        .ok_or_else(|| TernaryError::CorruptData(format!("{kind} total byte overflow")))?;
    // SECURITY: exact length, as the row shard planner computes it; a short or padded tensor is refused (CWE-125).
    if data.len() != expected {
        return Err(TernaryError::PackedBytesMismatch {
            expected,
            found: data.len(),
        });
    }
    Ok(row_bytes)
}

// ---------------------------------------------------------------------------------------------------------------
// Row kernels. The arithmetic is defined once, in lanes of eight, and both paths follow it exactly:
//   * Q4_K, per 32-weight sub-block s with scale `ds = d * sc_s` and min `ms = dmin * m_s`:
//       L[i] = sum_k q[8k+i] * x[8k+i] (k = 0..3, in order; q is the 4-bit code as f32),
//       R[i] += ds * L[i]; and a scalar M += ms * xsum[s], where xsum[s] is the lane-reduced sum of that x slice.
//     The row is reduce(R) - M (= sum_s ds * (q . x) - ms * sum x, the dequantised dot product regrouped).
//   * Q6_K, per 16-weight group g with scale `dg = d * sc_g`: L[i] = sum_k (q-32)[8k+i] * x[8k+i] (k = 0..1),
//     R[i] += dg * L[i]; the row is reduce(R).
//   * BF16: R[i] += w[8k+i] * x[8k+i] over the row; the row is reduce(R).
// Only separate multiplies and adds are used (no fused multiply-add), so the AVX2 path gives the same bits as the
// portable path on every CPU, and any row shard gives the same bits as the whole matrix.
// ---------------------------------------------------------------------------------------------------------------

/// Lane-reduced sum of each 32-element slice of `x` (Q4_K's min term), filled into caller scratch.
fn xsums32_into(x: &[f32], out: &mut Vec<f32>) {
    out.clear();
    out.extend(x.as_chunks::<32>().0.iter().map(|c| {
        let mut l = [0.0f32; 8];
        for k in 0..4 {
            for i in 0..8 {
                l[i] += c[8 * k + i];
            }
        }
        reduce_lanes(&l)
    }));
}

/// Thread-local scratch wrapper eliminating per-matvec `Vec<f32>` heap allocations (`HWOPT-13`).
fn with_xsums32<R>(x: &[f32], f: impl FnOnce(&[f32]) -> R) -> R {
    thread_local! {
        static SCRATCH: std::cell::RefCell<Vec<f32>> = const { std::cell::RefCell::new(Vec::new()) };
    }
    SCRATCH.with(|cell| {
        let mut buf = cell.borrow_mut();
        xsums32_into(x, &mut buf);
        f(&buf)
    })
}

/// Lane-reduced sum of each 32-element slice of `x` (Q4_K's min term), computed once per matvec.
pub(crate) fn xsums32(x: &[f32]) -> Vec<f32> {
    let mut out = Vec::with_capacity(x.len() / 32);
    xsums32_into(x, &mut out);
    out
}

/// Per-block scalars of a Q4_K block: the eight `(ds, ms)` pairs.
#[inline]
fn q4_k_scales(b: &[u8; Q4_K_BLOCK_BYTES]) -> [(f32, f32); 8] {
    let d = f16_to_f32(u16::from_le_bytes([b[0], b[1]]));
    let dmin = f16_to_f32(u16::from_le_bytes([b[2], b[3]]));
    let mut sc = [0u8; 12];
    sc.copy_from_slice(&b[4..16]);
    let mut out = [(0.0f32, 0.0f32); 8];
    for (s, o) in out.iter_mut().enumerate() {
        let (a, m) = scale_min_k4(s, &sc);
        *o = (d * f32::from(a), dmin * f32::from(m));
    }
    out
}

/// Q6_K codes of a block as signed values (-32..31) in natural order, plus the sixteen group scales `d * sc_g`.
#[inline]
fn q6_k_codes(b: &[u8; Q6_K_BLOCK_BYTES], q: &mut [i8; QK_K]) -> [f32; 16] {
    let d = f16_to_f32(u16::from_le_bytes([b[208], b[209]]));
    for n128 in 0..2 {
        let ql = &b[64 * n128..64 * n128 + 64];
        let qh = &b[128 + 32 * n128..128 + 32 * n128 + 32];
        let base = 128 * n128;
        for l in 0..32 {
            q[base + l] = (((ql[l] & 0xf) | ((qh[l] & 3) << 4)) as i8) - 32;
            q[base + l + 32] = (((ql[l + 32] & 0xf) | (((qh[l] >> 2) & 3) << 4)) as i8) - 32;
            q[base + l + 64] = (((ql[l] >> 4) | (((qh[l] >> 4) & 3) << 4)) as i8) - 32;
            q[base + l + 96] = (((ql[l + 32] >> 4) | (((qh[l] >> 6) & 3) << 4)) as i8) - 32;
        }
    }
    // Group g covers elements 16g..16g+16: half n128 = g / 8, quarter (0, 32, 64, 96) = (g % 8) / 2, and the
    // scale index inside that half is (g % 2) + 2 * quarter (ggml's `is` + 0/2/4/6).
    let mut s = [0.0f32; 16];
    for (g, v) in s.iter_mut().enumerate() {
        let n128 = g / 8;
        let quarter = (g % 8) / 2;
        let idx = (g % 2) + 2 * quarter;
        *v = d * f32::from(b[192 + 8 * n128 + idx] as i8);
    }
    s
}

fn q4_k_row_portable(row: &[u8], x: &[f32], xs: &[f32]) -> f32 {
    let mut r = [0.0f32; 8];
    let mut m = 0.0f32;
    for (bi, blk) in row.as_chunks::<Q4_K_BLOCK_BYTES>().0.iter().enumerate() {
        let blk: &[u8; Q4_K_BLOCK_BYTES] = blk; // as_chunks yields whole blocks
        let sm = q4_k_scales(blk);
        let qs = &blk[16..144];
        for j in 0..4 {
            let q = &qs[32 * j..32 * j + 32];
            for half in 0..2 {
                let s = 2 * j + half;
                let xo = bi * QK_K + 64 * j + 32 * half;
                let mut l = [0.0f32; 8];
                for k in 0..4 {
                    for i in 0..8 {
                        let code = if half == 0 {
                            q[8 * k + i] & 0xf
                        } else {
                            q[8 * k + i] >> 4
                        };
                        l[i] += f32::from(code) * x[xo + 8 * k + i];
                    }
                }
                for i in 0..8 {
                    r[i] += sm[s].0 * l[i];
                }
                m += sm[s].1 * xs[bi * 8 + s];
            }
        }
    }
    reduce_lanes(&r) - m
}

/// Q5_K row: the Q4_K lane arithmetic (per 32-weight sub-block `R += ds * L`, `M += ms * xsum`) over 5-bit codes.
fn q5_k_row_portable(row: &[u8], x: &[f32], xs: &[f32]) -> f32 {
    let mut r = [0.0f32; 8];
    let mut m = 0.0f32;
    let mut q = [0u8; QK_K];
    for (bi, blk) in row.as_chunks::<Q5_K_BLOCK_BYTES>().0.iter().enumerate() {
        let blk: &[u8; Q5_K_BLOCK_BYTES] = blk; // as_chunks yields whole blocks
        let sm = k4_scales(&blk[..16]);
        q5_k_codes(blk, &mut q);
        for (s, &(ds, ms)) in sm.iter().enumerate() {
            let xo = bi * QK_K + 32 * s;
            let mut l = [0.0f32; 8];
            for k in 0..4 {
                for i in 0..8 {
                    l[i] += f32::from(q[32 * s + 8 * k + i]) * x[xo + 8 * k + i];
                }
            }
            for i in 0..8 {
                r[i] += ds * l[i];
            }
            m += ms * xs[bi * 8 + s];
        }
    }
    reduce_lanes(&r) - m
}

fn q6_k_row_portable(row: &[u8], x: &[f32]) -> f32 {
    let mut r = [0.0f32; 8];
    let mut q = [0i8; QK_K];
    for (bi, blk) in row.as_chunks::<Q6_K_BLOCK_BYTES>().0.iter().enumerate() {
        let blk: &[u8; Q6_K_BLOCK_BYTES] = blk; // as_chunks yields whole blocks
        let sc = q6_k_codes(blk, &mut q);
        for (g, &dg) in sc.iter().enumerate() {
            let xo = bi * QK_K + 16 * g;
            let mut l = [0.0f32; 8];
            for k in 0..2 {
                for i in 0..8 {
                    l[i] += f32::from(q[16 * g + 8 * k + i]) * x[xo + 8 * k + i];
                }
            }
            for i in 0..8 {
                r[i] += dg * l[i];
            }
        }
    }
    reduce_lanes(&r)
}

fn bf16_row_portable(row: &[u8], x: &[f32]) -> f32 {
    let mut r = [0.0f32; 8];
    for (wc, xc) in row.as_chunks::<16>().0.iter().zip(x.as_chunks::<8>().0) {
        for i in 0..8 {
            r[i] += bf16_to_f32(u16::from_le_bytes([wc[2 * i], wc[2 * i + 1]])) * xc[i];
        }
    }
    reduce_lanes(&r)
}

#[cfg(target_arch = "x86_64")]
mod avx2 {
    //! AVX2 forms of the three row kernels: the same lane arithmetic as the portable forms (multiply, then add).
    //!
    //! # Safety
    //! Every function needs AVX2 (checked by the caller with `is_x86_feature_detected!`). Pointer reads stay inside
    //! the row and `x` slices the caller validated: each `loadu` reads 8 f32 or 8 bytes at an offset whose bound is
    //! the block / slice length checked in `check_args` (CWE-125).
    use super::*;
    use std::arch::x86_64::*;

    #[inline]
    unsafe fn store_reduce(v: __m256) -> f32 {
        let mut a = [0.0f32; 8];
        _mm256_storeu_ps(a.as_mut_ptr(), v);
        reduce_lanes(&a)
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn q4_k_row(row: &[u8], x: &[f32], xs: &[f32]) -> f32 {
        let mask = _mm256_set1_epi8(0x0f);
        let mut r = _mm256_setzero_ps();
        let mut m = 0.0f32;
        let mut codes = [0u8; 64];
        for (bi, blk) in row.as_chunks::<Q4_K_BLOCK_BYTES>().0.iter().enumerate() {
            let blk: &[u8; Q4_K_BLOCK_BYTES] = blk; // as_chunks yields whole blocks
            let sm = q4_k_scales(blk);
            for j in 0..4 {
                // SECURITY: 32 bytes at 16 + 32j <= 112 + 32 = 144, inside the block (CWE-125).
                let v = _mm256_loadu_si256(blk.as_ptr().add(16 + 32 * j) as *const __m256i);
                _mm256_storeu_si256(
                    codes.as_mut_ptr() as *mut __m256i,
                    _mm256_and_si256(v, mask),
                );
                _mm256_storeu_si256(
                    codes.as_mut_ptr().add(32) as *mut __m256i,
                    _mm256_and_si256(_mm256_srli_epi16(v, 4), mask),
                );
                for half in 0..2 {
                    let s = 2 * j + half;
                    let xo = bi * QK_K + 64 * j + 32 * half;
                    let mut l = _mm256_setzero_ps();
                    for k in 0..4 {
                        let c8 = _mm_loadl_epi64(
                            codes.as_ptr().add(32 * half + 8 * k) as *const __m128i
                        );
                        let qf = _mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(c8));
                        let xv = _mm256_loadu_ps(x.as_ptr().add(xo + 8 * k));
                        l = _mm256_add_ps(l, _mm256_mul_ps(qf, xv));
                    }
                    r = _mm256_add_ps(r, _mm256_mul_ps(_mm256_set1_ps(sm[s].0), l));
                    m += sm[s].1 * xs[bi * 8 + s];
                }
            }
        }
        store_reduce(r) - m
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn q5_k_row(row: &[u8], x: &[f32], xs: &[f32]) -> f32 {
        let mut r = _mm256_setzero_ps();
        let mut m = 0.0f32;
        let mut q = [0u8; QK_K];
        for (bi, blk) in row.as_chunks::<Q5_K_BLOCK_BYTES>().0.iter().enumerate() {
            let blk: &[u8; Q5_K_BLOCK_BYTES] = blk; // as_chunks yields whole blocks
            let sm = k4_scales(&blk[..16]);
            q5_k_codes(blk, &mut q);
            for (s, &(ds, ms)) in sm.iter().enumerate() {
                let xo = bi * QK_K + 32 * s;
                let mut l = _mm256_setzero_ps();
                for k in 0..4 {
                    // SECURITY: 8 bytes at 32s + 8k <= 248, inside the 256-code buffer (CWE-125).
                    let c8 = _mm_loadl_epi64(q.as_ptr().add(32 * s + 8 * k) as *const __m128i);
                    let qf = _mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(c8));
                    let xv = _mm256_loadu_ps(x.as_ptr().add(xo + 8 * k));
                    l = _mm256_add_ps(l, _mm256_mul_ps(qf, xv));
                }
                r = _mm256_add_ps(r, _mm256_mul_ps(_mm256_set1_ps(ds), l));
                m += ms * xs[bi * 8 + s];
            }
        }
        store_reduce(r) - m
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn q6_k_row(row: &[u8], x: &[f32]) -> f32 {
        let mut r = _mm256_setzero_ps();
        let mut q = [0i8; QK_K];
        for (bi, blk) in row.as_chunks::<Q6_K_BLOCK_BYTES>().0.iter().enumerate() {
            let blk: &[u8; Q6_K_BLOCK_BYTES] = blk; // as_chunks yields whole blocks
            let sc = q6_k_codes(blk, &mut q);
            for (g, &dg) in sc.iter().enumerate() {
                let xo = bi * QK_K + 16 * g;
                let mut l = _mm256_setzero_ps();
                for k in 0..2 {
                    let c8 = _mm_loadl_epi64(q.as_ptr().add(16 * g + 8 * k) as *const __m128i);
                    let qf = _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(c8));
                    let xv = _mm256_loadu_ps(x.as_ptr().add(xo + 8 * k));
                    l = _mm256_add_ps(l, _mm256_mul_ps(qf, xv));
                }
                r = _mm256_add_ps(r, _mm256_mul_ps(_mm256_set1_ps(dg), l));
            }
        }
        store_reduce(r)
    }

    /// BSL-7: [`q4_k_row`] for up to [`super::MULTI_MAX`] inputs at once. The block's codes are unpacked and turned
    /// into f32 vectors once; each input then runs exactly the single-input steps in the same order, so
    /// `out[i]` has the bits of `q4_k_row(row, xs[i], xsums[i])`.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn q4_k_row_multi(
        row: &[u8],
        xs: &[&[f32]],
        xsums: &[Vec<f32>],
        out: &mut [f32],
    ) {
        let n = xs.len();
        let mask = _mm256_set1_epi8(0x0f);
        let mut r = [_mm256_setzero_ps(); super::MULTI_MAX];
        let mut m = [0.0f32; super::MULTI_MAX];
        let mut codes = [0u8; 64];
        let mut qf = [_mm256_setzero_ps(); 8];
        for (bi, blk) in row.as_chunks::<Q4_K_BLOCK_BYTES>().0.iter().enumerate() {
            let blk: &[u8; Q4_K_BLOCK_BYTES] = blk; // as_chunks yields whole blocks
            let sm = q4_k_scales(blk);
            for j in 0..4 {
                // SECURITY: 32 bytes at 16 + 32j <= 144, inside the block (CWE-125).
                let v = _mm256_loadu_si256(blk.as_ptr().add(16 + 32 * j) as *const __m256i);
                _mm256_storeu_si256(
                    codes.as_mut_ptr() as *mut __m256i,
                    _mm256_and_si256(v, mask),
                );
                _mm256_storeu_si256(
                    codes.as_mut_ptr().add(32) as *mut __m256i,
                    _mm256_and_si256(_mm256_srli_epi16(v, 4), mask),
                );
                for (t, q) in qf.iter_mut().enumerate() {
                    let c8 = _mm_loadl_epi64(codes.as_ptr().add(8 * t) as *const __m128i);
                    *q = _mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(c8));
                }
                for half in 0..2 {
                    let s = 2 * j + half;
                    let xo = bi * QK_K + 64 * j + 32 * half;
                    let ds = _mm256_set1_ps(sm[s].0);
                    for it in 0..n {
                        let x = xs[it];
                        let mut l = _mm256_setzero_ps();
                        for k in 0..4 {
                            let xv = _mm256_loadu_ps(x.as_ptr().add(xo + 8 * k));
                            l = _mm256_add_ps(l, _mm256_mul_ps(qf[4 * half + k], xv));
                        }
                        r[it] = _mm256_add_ps(r[it], _mm256_mul_ps(ds, l));
                        m[it] += sm[s].1 * xsums[it][bi * 8 + s];
                    }
                }
            }
        }
        for it in 0..n {
            out[it] = store_reduce(r[it]) - m[it];
        }
    }

    /// BSL-7: [`q6_k_row`] for up to [`super::MULTI_MAX`] inputs at once (codes decoded once; per-input steps as in
    /// the single-input kernel, so the bits match).
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn q6_k_row_multi(row: &[u8], xs: &[&[f32]], out: &mut [f32]) {
        let n = xs.len();
        let mut r = [_mm256_setzero_ps(); super::MULTI_MAX];
        let mut q = [0i8; QK_K];
        for (bi, blk) in row.as_chunks::<Q6_K_BLOCK_BYTES>().0.iter().enumerate() {
            let blk: &[u8; Q6_K_BLOCK_BYTES] = blk; // as_chunks yields whole blocks
            let sc = q6_k_codes(blk, &mut q);
            for (g, &dg) in sc.iter().enumerate() {
                let xo = bi * QK_K + 16 * g;
                let q0 = _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(_mm_loadl_epi64(
                    q.as_ptr().add(16 * g) as *const __m128i,
                )));
                let q1 = _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(_mm_loadl_epi64(
                    q.as_ptr().add(16 * g + 8) as *const __m128i,
                )));
                let d = _mm256_set1_ps(dg);
                for it in 0..n {
                    let x = xs[it];
                    let mut l = _mm256_setzero_ps();
                    l = _mm256_add_ps(l, _mm256_mul_ps(q0, _mm256_loadu_ps(x.as_ptr().add(xo))));
                    l = _mm256_add_ps(
                        l,
                        _mm256_mul_ps(q1, _mm256_loadu_ps(x.as_ptr().add(xo + 8))),
                    );
                    r[it] = _mm256_add_ps(r[it], _mm256_mul_ps(d, l));
                }
            }
        }
        for it in 0..n {
            out[it] = store_reduce(r[it]);
        }
    }

    /// BSL-7 / PRC-11: [`q5_k_row`] for up to [`super::MULTI_MAX`] inputs at once (codes decoded once; per-input
    /// steps as in the single-input kernel, so the bits match).
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn q5_k_row_multi(
        row: &[u8],
        xs: &[&[f32]],
        xsums: &[Vec<f32>],
        out: &mut [f32],
    ) {
        let n = xs.len();
        let mut r = [_mm256_setzero_ps(); super::MULTI_MAX];
        let mut m = [0.0f32; super::MULTI_MAX];
        let mut q = [0u8; QK_K];
        let mut qf = [_mm256_setzero_ps(); 4];
        for (bi, blk) in row.as_chunks::<Q5_K_BLOCK_BYTES>().0.iter().enumerate() {
            let blk: &[u8; Q5_K_BLOCK_BYTES] = blk; // as_chunks yields whole blocks
            let sm = k4_scales(&blk[..16]);
            q5_k_codes(blk, &mut q);
            for (s, &(ds, ms)) in sm.iter().enumerate() {
                let xo = bi * QK_K + 32 * s;
                for (k, qk) in qf.iter_mut().enumerate() {
                    let c8 = _mm_loadl_epi64(q.as_ptr().add(32 * s + 8 * k) as *const __m128i);
                    *qk = _mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(c8));
                }
                let dsv = _mm256_set1_ps(ds);
                for it in 0..n {
                    let x = xs[it];
                    let mut l = _mm256_setzero_ps();
                    for k in 0..4 {
                        let xv = _mm256_loadu_ps(x.as_ptr().add(xo + 8 * k));
                        l = _mm256_add_ps(l, _mm256_mul_ps(qf[k], xv));
                    }
                    r[it] = _mm256_add_ps(r[it], _mm256_mul_ps(dsv, l));
                    m[it] += ms * xsums[it][bi * 8 + s];
                }
            }
        }
        for it in 0..n {
            out[it] = store_reduce(r[it]) - m[it];
        }
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn bf16_row(row: &[u8], x: &[f32]) -> f32 {
        let mut r = _mm256_setzero_ps();
        for (c, xc) in row.as_chunks::<16>().0.iter().zip(x.as_chunks::<8>().0) {
            let w16 = _mm_loadu_si128(c.as_ptr() as *const __m128i);
            let w = _mm256_castsi256_ps(_mm256_slli_epi32(_mm256_cvtepu16_epi32(w16), 16));
            r = _mm256_add_ps(r, _mm256_mul_ps(w, _mm256_loadu_ps(xc.as_ptr())));
        }
        store_reduce(r)
    }
}

/// True when the AVX2 forms run (x86-64 with AVX2, unless `NEXUS_KQUANT_PORTABLE=1` forces the portable form,
/// for A/B checks). Both give the same bits. Public for callers that choose between these and other kernels.
pub fn use_avx2() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::env::var("NEXUS_KQUANT_PORTABLE").map_or(true, |v| v != "1")
            && crate::mount_probe::avx2_trusted()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// `out = W x` for a row-major Q4_K matrix (`rows x cols`, `cols` a multiple of 256).
///
/// # Errors
/// Zero dimensions, unaligned columns, or a vector / byte length that does not match.
pub fn matvec_q4_k(
    rows: usize,
    cols: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) -> Result<(), TernaryError> {
    let row_bytes = check_args("Q4_K", rows, cols, data, x, out, QK_K, Q4_K_BLOCK_BYTES)?;
    let simd = use_avx2();
    with_xsums32(x, |xs| {
        for (row, o) in data.chunks_exact(row_bytes).zip(out.iter_mut()) {
            *o = if simd {
                #[cfg(target_arch = "x86_64")]
                // SAFETY: AVX2 checked by `use_avx2`; `row` is whole blocks and `x` / `xs` match it (check_args).
                unsafe {
                    avx2::q4_k_row(row, x, xs)
                }
                #[cfg(not(target_arch = "x86_64"))]
                q4_k_row_portable(row, x, xs)
            } else {
                q4_k_row_portable(row, x, xs)
            };
        }
    });
    Ok(())
}

/// `out = W x` for a row-major Q5_K matrix (`rows x cols`, `cols` a multiple of 256).
///
/// # Errors
/// As [`matvec_q4_k`].
pub fn matvec_q5_k(
    rows: usize,
    cols: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) -> Result<(), TernaryError> {
    let row_bytes = check_args("Q5_K", rows, cols, data, x, out, QK_K, Q5_K_BLOCK_BYTES)?;
    let simd = use_avx2();
    with_xsums32(x, |xs| {
        for (row, o) in data.chunks_exact(row_bytes).zip(out.iter_mut()) {
            *o = if simd {
                #[cfg(target_arch = "x86_64")]
                // SAFETY: as in `matvec_q4_k`.
                unsafe {
                    avx2::q5_k_row(row, x, xs)
                }
                #[cfg(not(target_arch = "x86_64"))]
                q5_k_row_portable(row, x, xs)
            } else {
                q5_k_row_portable(row, x, xs)
            };
        }
    });
    Ok(())
}

/// `out = W x` for a row-major Q6_K matrix (`rows x cols`, `cols` a multiple of 256).
///
/// # Errors
/// As [`matvec_q4_k`].
pub fn matvec_q6_k(
    rows: usize,
    cols: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) -> Result<(), TernaryError> {
    let row_bytes = check_args("Q6_K", rows, cols, data, x, out, QK_K, Q6_K_BLOCK_BYTES)?;
    let simd = use_avx2();
    for (row, o) in data.chunks_exact(row_bytes).zip(out.iter_mut()) {
        *o = if simd {
            #[cfg(target_arch = "x86_64")]
            // SAFETY: as in `matvec_q4_k`.
            unsafe {
                avx2::q6_k_row(row, x)
            }
            #[cfg(not(target_arch = "x86_64"))]
            q6_k_row_portable(row, x)
        } else {
            q6_k_row_portable(row, x)
        };
    }
    Ok(())
}

/// `out = W x` for a row-major BF16 matrix (`cols` a multiple of 8, so the eight lanes stay whole).
///
/// # Errors
/// As [`matvec_q4_k`].
pub fn matvec_bf16(
    rows: usize,
    cols: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) -> Result<(), TernaryError> {
    let row_bytes = check_args("BF16", rows, cols, data, x, out, 8, 16)?;
    let simd = use_avx2();
    for (row, o) in data.chunks_exact(row_bytes).zip(out.iter_mut()) {
        *o = if simd {
            #[cfg(target_arch = "x86_64")]
            // SAFETY: as in `matvec_q4_k`.
            unsafe {
                avx2::bf16_row(row, x)
            }
            #[cfg(not(target_arch = "x86_64"))]
            bf16_row_portable(row, x)
        } else {
            bf16_row_portable(row, x)
        };
    }
    Ok(())
}

/// Test hook: the portable form of each kernel, to check the AVX2 form gives the same bits.
#[doc(hidden)]
pub fn portable_row(kind: &str, row: &[u8], x: &[f32]) -> Option<f32> {
    match kind {
        "Q4_K" => Some(with_xsums32(x, |xs| q4_k_row_portable(row, x, xs))),
        "Q5_K" => Some(with_xsums32(x, |xs| q5_k_row_portable(row, x, xs))),
        "Q6_K" => Some(q6_k_row_portable(row, x)),
        "BF16" => Some(bf16_row_portable(row, x)),
        _ => None,
    }
}

/// Most inputs one multi-input K-quant call serves (BSL-7).
pub const MULTI_MAX: usize = 8;

/// BSL-7 (Basalt plan): `outs[i] = W xs[i]` for a Q4_K, Q5_K or Q6_K matrix, decoding every weight block once for
/// up to [`MULTI_MAX`] inputs (speculative verify windows, batched decode, prefill chunks). Each output has exactly
/// the bits of the one-input kernel ([`matvec_q4_k`] / [`matvec_q5_k`] / [`matvec_q6_k`]). Returns `None` when the AVX2
/// form is not in use, the kind is not `"Q4_K"` / `"Q5_K"` / `"Q6_K"`, or the inputs do not fit; the caller then runs
/// one matvec per input.
///
/// # Security
/// Every input and output is size-checked with [`check_args`] before any unsafe read (CWE-125, CWE-787); at most
/// [`MULTI_MAX`] inputs (CWE-400).
pub fn try_matvec_k_multi(
    kind: &str,
    rows: usize,
    cols: usize,
    data: &[u8],
    xs: &[&[f32]],
    outs: &mut [&mut [f32]],
) -> Option<Result<(), TernaryError>> {
    if xs.len() < 2 || xs.len() > MULTI_MAX || xs.len() != outs.len() || !use_avx2() {
        return None;
    }
    let block_bytes = match kind {
        "Q4_K" => Q4_K_BLOCK_BYTES,
        "Q5_K" => Q5_K_BLOCK_BYTES,
        "Q6_K" => Q6_K_BLOCK_BYTES,
        _ => return None,
    };
    let mut row_bytes = 0;
    for (x, o) in xs.iter().zip(outs.iter()) {
        match check_args(kind, rows, cols, data, x, o, QK_K, block_bytes) {
            Ok(rb) => row_bytes = rb,
            Err(e) => return Some(Err(e)),
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let n = xs.len();
        let xsums: Vec<Vec<f32>> = if matches!(kind, "Q4_K" | "Q5_K") {
            xs.iter().map(|x| xsums32(x)).collect()
        } else {
            Vec::new()
        };
        let mut tmp = [0.0f32; MULTI_MAX];
        for (ri, row) in data.chunks_exact(row_bytes).enumerate() {
            // SAFETY: AVX2 checked by `use_avx2`; every `x` matches the row (check_args above).
            unsafe {
                match kind {
                    "Q4_K" => avx2::q4_k_row_multi(row, xs, &xsums, &mut tmp[..n]),
                    "Q5_K" => avx2::q5_k_row_multi(row, xs, &xsums, &mut tmp[..n]),
                    _ => avx2::q6_k_row_multi(row, xs, &mut tmp[..n]),
                }
            }
            for (o, v) in outs.iter_mut().zip(&tmp[..n]) {
                o[ri] = *v;
            }
        }
        Some(Ok(()))
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = row_bytes;
        None
    }
}

#[cfg(test)]
mod tests {
    /// BSL-7: the multi-input kernels give every input the bits of the one-input kernel.
    #[test]
    fn multi_input_k_kernels_match_single_input_bits() {
        let (rows, cols) = (5usize, 512usize);
        let mut seed = 0x9E37_79B9u32;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };
        for (kind, bb) in [
            ("Q4_K", Q4_K_BLOCK_BYTES),
            ("Q5_K", Q5_K_BLOCK_BYTES),
            ("Q6_K", Q6_K_BLOCK_BYTES),
        ] {
            let mut data: Vec<u8> = (0..rows * cols / QK_K * bb).map(|_| next() as u8).collect();
            // Keep the f16 scales finite and small: d / dmin (Q4_K / Q5_K bytes 0..4) or d (Q6_K bytes 208..210).
            for blk in data.chunks_exact_mut(bb) {
                let (a, b) = if matches!(kind, "Q4_K" | "Q5_K") {
                    (0, 4)
                } else {
                    (208, 210)
                };
                for k in (a..b).step_by(2) {
                    blk[k] = (next() % 256) as u8;
                    blk[k + 1] = 0x20 + (next() % 8) as u8; // exponent well inside the normal range
                }
            }
            for n in 2..=MULTI_MAX {
                let xs_own: Vec<Vec<f32>> = (0..n)
                    .map(|_| {
                        (0..cols)
                            .map(|_| (next() % 2001) as f32 / 1000.0 - 1.0)
                            .collect()
                    })
                    .collect();
                let xs: Vec<&[f32]> = xs_own.iter().map(|v| v.as_slice()).collect();
                let mut outs_own = vec![vec![0.0f32; rows]; n];
                let mut outs: Vec<&mut [f32]> =
                    outs_own.iter_mut().map(|v| v.as_mut_slice()).collect();
                let Some(res) = try_matvec_k_multi(kind, rows, cols, &data, &xs, &mut outs) else {
                    return; // no AVX2 on this CPU: nothing to compare
                };
                res.unwrap();
                for (x, got) in xs.iter().zip(&outs_own) {
                    let mut want = vec![0.0f32; rows];
                    match kind {
                        "Q4_K" => matvec_q4_k(rows, cols, &data, x, &mut want).unwrap(),
                        "Q5_K" => matvec_q5_k(rows, cols, &data, x, &mut want).unwrap(),
                        _ => matvec_q6_k(rows, cols, &data, x, &mut want).unwrap(),
                    }
                    let gb: Vec<u32> = got.iter().map(|v| v.to_bits()).collect();
                    let wb: Vec<u32> = want.iter().map(|v| v.to_bits()).collect();
                    assert_eq!(gb, wb, "{kind} n={n}");
                }
            }
            // Size errors are reported, not read past (CWE-125).
            let short = vec![0.0f32; cols - 1];
            let ok = vec![0.0f32; cols];
            let xs: Vec<&[f32]> = vec![&ok, &short];
            let mut o1 = vec![0.0f32; rows];
            let mut o2 = vec![0.0f32; rows];
            let mut outs: Vec<&mut [f32]> = vec![&mut o1, &mut o2];
            if let Some(r) = try_matvec_k_multi(kind, rows, cols, &data, &xs, &mut outs) {
                assert!(r.is_err());
            }
        }
    }

    use super::*;

    /// Deterministic bytes (xorshift), so blocks hold every bit pattern; f16 scales are forced into a normal,
    /// moderate range so values stay finite.
    fn bytes(n: usize, seed: u64) -> Vec<u8> {
        let mut s = seed | 1;
        (0..n)
            .map(|_| {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                (s >> 24) as u8
            })
            .collect()
    }

    fn set_f16(b: &mut [u8], at: usize, k: u16) {
        b[at..at + 2].copy_from_slice(&(0x2000u16 + k * 0x0123).to_le_bytes());
    }

    fn reference(rows: usize, cols: usize, w: &[f32], x: &[f32]) -> Vec<f64> {
        (0..rows)
            .map(|r| {
                (0..cols)
                    .map(|c| f64::from(w[r * cols + c]) * f64::from(x[c]))
                    .sum()
            })
            .collect()
    }

    fn check<const B: usize>(
        rows: usize,
        cols: usize,
        mut data: Vec<u8>,
        fix: impl Fn(&mut [u8], u16),
        decode: impl Fn(&[u8; B], &mut [f32; QK_K]),
        mv: fn(usize, usize, &[u8], &[f32], &mut [f32]) -> Result<(), TernaryError>,
    ) {
        for (i, blk) in data.as_chunks_mut::<B>().0.iter_mut().enumerate() {
            fix(blk, (i % 7) as u16);
        }
        let mut w = Vec::with_capacity(rows * cols);
        let mut buf = [0.0f32; QK_K];
        for blk in data.as_chunks::<B>().0 {
            decode(blk, &mut buf);
            w.extend_from_slice(&buf);
        }
        let x: Vec<f32> = (0..cols)
            .map(|i| ((i * 37 % 101) as f32 - 50.0) / 25.0)
            .collect();
        let mut out = vec![0.0f32; rows];
        mv(rows, cols, &data, &x, &mut out).unwrap();
        let want = reference(rows, cols, &w, &x);
        for (r, (&g, &e)) in out.iter().zip(&want).enumerate() {
            let scale = (0..cols)
                .map(|c| f64::from(w[r * cols + c] * x[c]).abs())
                .sum::<f64>()
                .max(1e-6);
            assert!(
                ((f64::from(g) - e) / scale).abs() < 1e-5,
                "row {r}: {g} vs {e}"
            );
        }
        // The AVX2 form (when present) and the portable form give the same bits.
        let kind = match B {
            Q4_K_BLOCK_BYTES => "Q4_K",
            Q5_K_BLOCK_BYTES => "Q5_K",
            Q6_K_BLOCK_BYTES => "Q6_K",
            _ => unreachable!(),
        };
        let rb = data.len() / rows;
        for r in 0..rows {
            let p = portable_row(kind, &data[r * rb..(r + 1) * rb], &x).unwrap();
            assert_eq!(
                p.to_bits(),
                out[r].to_bits(),
                "row {r}: AVX2 and portable differ"
            );
        }
        // Same result when rows are run one at a time (what a row shard does).
        for r in 0..rows {
            let rb = data.len() / rows;
            let mut one = [0.0f32];
            mv(1, cols, &data[r * rb..(r + 1) * rb], &x, &mut one).unwrap();
            assert_eq!(one[0].to_bits(), out[r].to_bits(), "row {r} differs alone");
        }
        // SECURITY: a short tensor, unaligned columns and a wrong x are refused (CWE-125).
        assert!(mv(rows, cols, &data[..data.len() - 1], &x, &mut out).is_err());
        assert!(mv(rows, cols + 8, &data, &x, &mut out).is_err());
        assert!(mv(rows, cols, &data, &x[1..], &mut out).is_err());
    }

    #[test]
    fn q4_k_matches_dequantised_reference() {
        let (rows, cols) = (5, 512);
        let data = bytes(rows * cols / QK_K * Q4_K_BLOCK_BYTES, 7);
        check::<Q4_K_BLOCK_BYTES>(
            rows,
            cols,
            data,
            |b, k| {
                set_f16(b, 0, k);
                set_f16(b, 2, k + 3);
            },
            dequant_block_q4_k,
            matvec_q4_k,
        );
    }

    #[test]
    fn q5_k_matches_dequantised_reference() {
        let (rows, cols) = (5, 512);
        let data = bytes(rows * cols / QK_K * Q5_K_BLOCK_BYTES, 13);
        check::<Q5_K_BLOCK_BYTES>(
            rows,
            cols,
            data,
            |b, k| {
                set_f16(b, 0, k);
                set_f16(b, 2, k + 3);
            },
            dequant_block_q5_k,
            matvec_q5_k,
        );
    }

    /// The Q5_K decoder follows ggml's loop literally (pointer walk with shifting masks u1/u2), checked here
    /// against a direct transcription so the index arithmetic in `q5_k_codes` cannot drift.
    #[test]
    fn q5_k_decoder_matches_ggml_loop() {
        let mut b: [u8; Q5_K_BLOCK_BYTES] = bytes(Q5_K_BLOCK_BYTES, 29).try_into().unwrap();
        set_f16(&mut b, 0, 2);
        set_f16(&mut b, 2, 5);
        let mut got = [0.0f32; QK_K];
        dequant_block_q5_k(&b, &mut got);
        let d = f16_to_f32(u16::from_le_bytes([b[0], b[1]]));
        let dmin = f16_to_f32(u16::from_le_bytes([b[2], b[3]]));
        let sc: [u8; 12] = b[4..16].try_into().unwrap();
        let (qh, mut ql) = (&b[16..48], &b[48..176]);
        let (mut is, mut u1, mut u2, mut y) = (0usize, 1u8, 2u8, 0usize);
        for _ in (0..QK_K).step_by(64) {
            let (s1, m1) = scale_min_k4(is, &sc);
            let (s2, m2) = scale_min_k4(is + 1, &sc);
            let (d1, mm1, d2, mm2) = (
                d * f32::from(s1),
                dmin * f32::from(m1),
                d * f32::from(s2),
                dmin * f32::from(m2),
            );
            for l in 0..32 {
                let v = d1 * f32::from((ql[l] & 0xf) + if qh[l] & u1 != 0 { 16 } else { 0 }) - mm1;
                assert_eq!(v.to_bits(), got[y].to_bits(), "element {y}");
                y += 1;
            }
            for l in 0..32 {
                let v = d2 * f32::from((ql[l] >> 4) + if qh[l] & u2 != 0 { 16 } else { 0 }) - mm2;
                assert_eq!(v.to_bits(), got[y].to_bits(), "element {y}");
                y += 1;
            }
            ql = &ql[32..];
            is += 2;
            u1 <<= 2;
            u2 <<= 2;
        }
    }

    #[test]
    fn q6_k_matches_dequantised_reference() {
        let (rows, cols) = (4, 768);
        let data = bytes(rows * cols / QK_K * Q6_K_BLOCK_BYTES, 11);
        check::<Q6_K_BLOCK_BYTES>(
            rows,
            cols,
            data,
            |b, k| set_f16(b, 208, k),
            dequant_block_q6_k,
            matvec_q6_k,
        );
    }

    #[test]
    fn bf16_matches_reference() {
        let (rows, cols) = (3, 40);
        let vals: Vec<f32> = (0..rows * cols)
            .map(|i| ((i * 13 % 29) as f32 - 14.0) / 7.0)
            .collect();
        let data: Vec<u8> = vals
            .iter()
            .flat_map(|v| ((v.to_bits() >> 16) as u16).to_le_bytes())
            .collect();
        let w: Vec<f32> = vals
            .iter()
            .map(|v| bf16_to_f32((v.to_bits() >> 16) as u16))
            .collect();
        let x: Vec<f32> = (0..cols).map(|i| i as f32 / 10.0 - 2.0).collect();
        let mut out = vec![0.0f32; rows];
        matvec_bf16(rows, cols, &data, &x, &mut out).unwrap();
        for (g, e) in out.iter().zip(reference(rows, cols, &w, &x)) {
            assert!((f64::from(*g) - e).abs() < 1e-4, "{g} vs {e}");
        }
        for r in 0..rows {
            let p = portable_row("BF16", &data[r * cols * 2..(r + 1) * cols * 2], &x).unwrap();
            assert_eq!(
                p.to_bits(),
                out[r].to_bits(),
                "BF16 row {r}: AVX2 and portable differ"
            );
        }
        assert!(matvec_bf16(rows, cols - 1, &data, &x, &mut out).is_err());
    }
}
