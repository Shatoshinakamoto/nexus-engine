// =============================================================================
// File: crates/nexus-ternary-kernels/src/block_sparse.rs
// Purpose: Block-masked matrix-vector kernels for the Neuro-Synaptic activation gate (NNS-1, see
//          docs/roadmap/NEURO-SYNAPTIC-PLAN.md). `out = W * x` where only the listed 32-wide input blocks of
//          `x` are non-zero: every other block of every weight row is never read, which saves memory traffic
//          and multiply-adds in proportion to the skipped blocks.
// Inputs/Outputs: Borrowed row-major weight bytes (Q8_0, Q4_0, F16, F32 as stored in `.nexus` files), an FP32
//                 input vector, a list of active block indices, and an FP32 output vector.
// Trust Boundaries: Weight bytes and shapes come from model files (untrusted); the active-block list comes
//                   from the runtime gate (trusted code, still validated because a bad list would index out
//                   of bounds).
// Security Controls:
//   - CWE-125 / CWE-787: every length (weights, x, out, active list) is checked before any loop; the unsafe
//     AVX2 loops run only after those checks and after runtime CPU feature detection.
//   - CWE-190: byte sizes are computed with checked arithmetic.
//   - CWE-20: the active list must be strictly increasing and inside the row, so no block is read twice or
//     outside the row (NIST SI-10).
// Exactness: with every block active, the Q8_0 / Q4_0 results are bit-identical to `matvec_q8_0` /
//            `matvec_q4_0` (same per-block arithmetic in the same order); tests pin this.
// Dependencies: `std::arch` only; `crate::ops::f16_to_f32`, `crate::simd::dot_f32_dispatch`.
// =============================================================================

use crate::ops::f16_to_f32;
use crate::TernaryError;

/// Elements per quantisation block (GGML Q8_0 / Q4_0 block width; also the gate's block width).
pub const GATE_BLOCK: usize = 32;

/// Checks the common arguments and returns `blocks_per_row`.
///
/// # Security
/// Refuses zero sizes, `cols` not a multiple of 32, wrong `x` / `out` lengths, and an active list that is not
/// strictly increasing or points past the row (CWE-20, CWE-125).
fn validate_common(
    rows: usize,
    cols: usize,
    x: &[f32],
    active: &[u32],
    out: &[f32],
) -> Result<usize, TernaryError> {
    if rows == 0 || cols == 0 {
        return Err(TernaryError::ZeroDimensions { rows, cols });
    }
    if !cols.is_multiple_of(GATE_BLOCK) {
        return Err(TernaryError::CorruptData(format!(
            "block-masked matvec cols ({cols}) must be a multiple of {GATE_BLOCK}"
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
    let blocks_per_row = cols / GATE_BLOCK;
    // SECURITY: strictly increasing and in range, so every unchecked block offset below stays inside the row.
    let mut prev: Option<u32> = None;
    for &b in active {
        if (b as usize) >= blocks_per_row || prev.is_some_and(|p| b <= p) {
            return Err(TernaryError::CorruptData(format!(
                "active block list must be strictly increasing and below {blocks_per_row}"
            )));
        }
        prev = Some(b);
    }
    Ok(blocks_per_row)
}

/// Checks that `data` holds `rows` rows of `row_bytes` bytes and returns `row_bytes`.
fn validate_bytes(
    rows: usize,
    blocks_per_row: usize,
    block_bytes: usize,
    data_len: usize,
) -> Result<usize, TernaryError> {
    let row_bytes = blocks_per_row
        .checked_mul(block_bytes)
        .ok_or_else(|| TernaryError::CorruptData("block-masked row byte overflow".into()))?;
    let total = rows
        .checked_mul(row_bytes)
        .ok_or_else(|| TernaryError::CorruptData("block-masked total byte overflow".into()))?;
    if data_len < total {
        return Err(TernaryError::PackedBytesMismatch {
            expected: total,
            found: data_len,
        });
    }
    Ok(row_bytes)
}

/// `Q8_0` matvec reading only the `active` input blocks (each block: f16 scale + 32 x i8, 34 bytes).
///
/// # Parameters
/// - `rows`, `cols`: weight shape (`cols % 32 == 0`).
/// - `data`: at least `rows * cols / 32 * 34` bytes, row-major.
/// - `x`: input of length `cols`; entries outside the active blocks are ignored (treated as zero).
/// - `active`: strictly increasing block indices below `cols / 32`; an empty list gives an all-zero output.
/// - `out`: output of length `rows`.
///
/// # Errors
/// [`TernaryError`] on any size or list violation; nothing is written to `out` in that case.
///
/// # Security
/// All checks happen before the AVX2 path, which is entered only when the CPU reports AVX2 (CWE-125).
// On aarch64 the NEON path always returns, so the scalar loop is only reached on other targets.
#[cfg_attr(target_arch = "aarch64", allow(unreachable_code))]
pub fn matvec_q8_0_active_blocks(
    rows: usize,
    cols: usize,
    data: &[u8],
    x: &[f32],
    active: &[u32],
    out: &mut [f32],
) -> Result<(), TernaryError> {
    let bpr = validate_common(rows, cols, x, active, out)?;
    let row_bytes = validate_bytes(rows, bpr, 34, data.len())?;

    #[cfg(target_arch = "x86_64")]
    {
        if crate::mount_probe::avx2_trusted() {
            // SECURITY: preconditions validated above (data, x, out lengths; active list in range).
            unsafe { q8_0_active_avx2(rows, row_bytes, data, x, active, out) };
            return Ok(());
        }
    }
    // NEON is baseline on aarch64, and the dense `matvec_q8_0` uses its NEON kernel there; the twin below keeps
    // the same per-block arithmetic so every-block-active stays bit-identical on ARM too (the scalar loop rounds
    // differently from the NEON lanes).
    #[cfg(target_arch = "aarch64")]
    if crate::mount_probe::simd_trusted() {
        // SECURITY: preconditions validated above (data, x, out lengths; active list in range) (CWE-125).
        unsafe { q8_0_active_neon(rows, row_bytes, data, x, active, out) };
        return Ok(());
    }

    for r in 0..rows {
        let row = &data[r * row_bytes..(r + 1) * row_bytes];
        let mut row_acc = 0.0f32;
        for &b in active {
            let b = b as usize;
            let blk = &row[b * 34..(b + 1) * 34];
            let d = f16_to_f32(u16::from_le_bytes([blk[0], blk[1]]));
            let xb = &x[b * 32..(b + 1) * 32];
            let mut acc = 0.0f32;
            for j in 0..32 {
                acc += (blk[2 + j] as i8 as f32) * xb[j];
            }
            row_acc += acc * d;
        }
        out[r] = row_acc;
    }
    Ok(())
}

/// `Q4_0` matvec reading only the `active` input blocks (each block: f16 scale + 16 nibble bytes, 18 bytes;
/// low nibbles are weights `0..16`, high nibbles `16..32`, each `(nibble - 8) * scale`).
///
/// Parameters, errors and security as in [`matvec_q8_0_active_blocks`].
pub fn matvec_q4_0_active_blocks(
    rows: usize,
    cols: usize,
    data: &[u8],
    x: &[f32],
    active: &[u32],
    out: &mut [f32],
) -> Result<(), TernaryError> {
    let bpr = validate_common(rows, cols, x, active, out)?;
    let row_bytes = validate_bytes(rows, bpr, 18, data.len())?;

    #[cfg(target_arch = "x86_64")]
    {
        if crate::mount_probe::avx2_trusted() {
            // SECURITY: preconditions validated above.
            unsafe { q4_0_active_avx2(rows, row_bytes, data, x, active, out) };
            return Ok(());
        }
    }

    for r in 0..rows {
        let row = &data[r * row_bytes..(r + 1) * row_bytes];
        let mut row_acc = 0.0f32;
        for &b in active {
            let b = b as usize;
            let blk = &row[b * 18..(b + 1) * 18];
            let d = f16_to_f32(u16::from_le_bytes([blk[0], blk[1]]));
            let xb = &x[b * 32..(b + 1) * 32];
            let mut acc = 0.0f32;
            for j in 0..16 {
                let byte = blk[2 + j];
                let lo = ((byte & 0x0f) as i32 - 8) as f32;
                let hi = ((byte >> 4) as i32 - 8) as f32;
                acc += lo * xb[j] + hi * xb[j + 16];
            }
            row_acc += acc * d;
        }
        out[r] = row_acc;
    }
    Ok(())
}

/// `F16` (little-endian IEEE half) matvec reading only the `active` input blocks.
///
/// Parameters, errors and security as in [`matvec_q8_0_active_blocks`]; `data` holds `rows * cols * 2` bytes.
/// Summation order differs from the SIMD dense kernel, so results match it to rounding, not bit for bit.
pub fn matvec_f16_active_blocks(
    rows: usize,
    cols: usize,
    data: &[u8],
    x: &[f32],
    active: &[u32],
    out: &mut [f32],
) -> Result<(), TernaryError> {
    let bpr = validate_common(rows, cols, x, active, out)?;
    let row_bytes = validate_bytes(rows, bpr, 64, data.len())?;
    for r in 0..rows {
        let row = &data[r * row_bytes..(r + 1) * row_bytes];
        let mut row_acc = 0.0f32;
        for &b in active {
            let b = b as usize;
            let blk = &row[b * 64..(b + 1) * 64];
            let xb = &x[b * 32..(b + 1) * 32];
            let mut acc = 0.0f32;
            for j in 0..32 {
                acc += f16_to_f32(u16::from_le_bytes([blk[2 * j], blk[2 * j + 1]])) * xb[j];
            }
            row_acc += acc;
        }
        out[r] = row_acc;
    }
    Ok(())
}

/// `F32` matvec reading only the `active` input blocks (`weights.len() >= rows * cols`).
///
/// Parameters, errors and security as in [`matvec_q8_0_active_blocks`]. Matches the dense kernel to rounding.
pub fn matvec_f32_active_blocks(
    rows: usize,
    cols: usize,
    weights: &[f32],
    x: &[f32],
    active: &[u32],
    out: &mut [f32],
) -> Result<(), TernaryError> {
    validate_common(rows, cols, x, active, out)?;
    let total = rows
        .checked_mul(cols)
        .ok_or_else(|| TernaryError::CorruptData("block-masked F32 size overflow".into()))?;
    if weights.len() < total {
        return Err(TernaryError::WeightLengthMismatch {
            expected: total,
            found: weights.len(),
        });
    }
    for r in 0..rows {
        let row = &weights[r * cols..(r + 1) * cols];
        let mut row_acc = 0.0f32;
        for &b in active {
            let b = b as usize;
            row_acc +=
                crate::simd::dot_f32_dispatch(&row[b * 32..(b + 1) * 32], &x[b * 32..(b + 1) * 32]);
        }
        out[r] = row_acc;
    }
    Ok(())
}

/// Horizontal sum of 8 lanes: the dense kernels' own reduction, so results stay bit-identical.
#[cfg(target_arch = "x86_64")]
use crate::simd::hsum256_ps as hsum;

/// AVX2 body of [`matvec_q8_0_active_blocks`]; same per-block arithmetic as `simd::matvec_q8_0_avx2`.
///
/// # Safety
/// Caller checked AVX2 and that `data.len() >= rows * row_bytes`, `x.len() == cols`, `out.len() == rows`, and
/// every `active` entry is `< row_bytes / 34` (CWE-125).
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn q8_0_active_avx2(
    rows: usize,
    row_bytes: usize,
    data: &[u8],
    x: &[f32],
    active: &[u32],
    out: &mut [f32],
) {
    use std::arch::x86_64::*;
    for r in 0..rows {
        let row_ptr = data.as_ptr().add(r * row_bytes);
        let mut row_acc = 0.0f32;
        for &b in active {
            let b = b as usize;
            let blk_ptr = row_ptr.add(b * 34);
            let d = f16_to_f32(u16::from_le_bytes([*blk_ptr, *blk_ptr.add(1)]));
            let q_ptr = blk_ptr.add(2);
            let x_ptr = x.as_ptr().add(b * 32);
            let mut vacc = _mm256_setzero_ps();
            for chunk in 0..4 {
                let off = chunk * 8;
                let q8 = _mm_loadl_epi64(q_ptr.add(off) as *const __m128i);
                let qf = _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(q8));
                let xf = _mm256_loadu_ps(x_ptr.add(off));
                vacc = _mm256_add_ps(vacc, _mm256_mul_ps(qf, xf));
            }
            row_acc += hsum(vacc) * d;
        }
        *out.get_unchecked_mut(r) = row_acc;
    }
}

/// NEON body of [`matvec_q8_0_active_blocks`]; same intrinsics, in the same order, as `simd::matvec_q8_0_neon`
/// (four 8-weight chunks, two 4-lane multiply-adds each, one across-lane add per block), so the result is
/// bit-identical to the dense kernel when every block is active.
///
/// # Safety
/// Caller checked that `data.len() >= rows * row_bytes`, `x.len() == cols`, `out.len() == rows`, and every
/// `active` entry is `< row_bytes / 34` (CWE-125). NEON is baseline on aarch64.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn q8_0_active_neon(
    rows: usize,
    row_bytes: usize,
    data: &[u8],
    x: &[f32],
    active: &[u32],
    out: &mut [f32],
) {
    use std::arch::aarch64::*;
    for r in 0..rows {
        let row_ptr = data.as_ptr().add(r * row_bytes);
        let mut row_acc = 0.0f32;
        for &b in active {
            let b = b as usize;
            let blk_ptr = row_ptr.add(b * 34);
            let d = f16_to_f32(u16::from_le_bytes([*blk_ptr, *blk_ptr.add(1)]));
            let q_ptr = blk_ptr.add(2) as *const i8;
            let x_ptr = x.as_ptr().add(b * 32);
            let mut vacc = vdupq_n_f32(0.0);
            for chunk in 0..4 {
                let off = chunk * 8;
                let q16 = vmovl_s8(vld1_s8(q_ptr.add(off)));
                let qf_lo = vcvtq_f32_s32(vmovl_s16(vget_low_s16(q16)));
                let qf_hi = vcvtq_f32_s32(vmovl_s16(vget_high_s16(q16)));
                vacc = vmlaq_f32(vacc, qf_lo, vld1q_f32(x_ptr.add(off)));
                vacc = vmlaq_f32(vacc, qf_hi, vld1q_f32(x_ptr.add(off + 4)));
            }
            row_acc += vaddvq_f32(vacc) * d;
        }
        *out.get_unchecked_mut(r) = row_acc;
    }
}

/// AVX2 body of [`matvec_q4_0_active_blocks`]; same per-block arithmetic as `simd::matvec_q4_0_avx2`.
///
/// # Safety
/// As [`q8_0_active_avx2`] with 18-byte blocks.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn q4_0_active_avx2(
    rows: usize,
    row_bytes: usize,
    data: &[u8],
    x: &[f32],
    active: &[u32],
    out: &mut [f32],
) {
    use std::arch::x86_64::*;
    let mask = _mm_set1_epi8(0x0f);
    let eight = _mm_set1_epi8(8);
    for r in 0..rows {
        let row_ptr = data.as_ptr().add(r * row_bytes);
        let mut row_acc = 0.0f32;
        for &b in active {
            let b = b as usize;
            let blk_ptr = row_ptr.add(b * 18);
            let d = f16_to_f32(u16::from_le_bytes([*blk_ptr, *blk_ptr.add(1)]));
            let packed = _mm_loadu_si128(blk_ptr.add(2) as *const __m128i);
            let lo = _mm_sub_epi8(_mm_and_si128(packed, mask), eight);
            let hi = _mm_sub_epi8(_mm_and_si128(_mm_srli_epi16(packed, 4), mask), eight);
            let x_ptr = x.as_ptr().add(b * 32);
            let lo0 = _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(lo));
            let lo1 = _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(_mm_srli_si128(lo, 8)));
            let hi0 = _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(hi));
            let hi1 = _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(_mm_srli_si128(hi, 8)));
            let mut vacc = _mm256_mul_ps(lo0, _mm256_loadu_ps(x_ptr));
            vacc = _mm256_add_ps(vacc, _mm256_mul_ps(lo1, _mm256_loadu_ps(x_ptr.add(8))));
            vacc = _mm256_add_ps(vacc, _mm256_mul_ps(hi0, _mm256_loadu_ps(x_ptr.add(16))));
            vacc = _mm256_add_ps(vacc, _mm256_mul_ps(hi1, _mm256_loadu_ps(x_ptr.add(24))));
            row_acc += hsum(vacc) * d;
        }
        *out.get_unchecked_mut(r) = row_acc;
    }
}

/// Input-major `Q8_0` sparse matvec for NNS-1b: `out = sum over i in idx of x[i] * column_i`.
///
/// Layout ("block-major"): for every output block `b` (32 outputs) and every input `i`, one Q8_0 block holding
/// the 32 weights that connect input `i` to outputs `b*32 .. b*32+32`, stored at block index `b * in_dim + i`.
/// For a fixed output block all inputs are contiguous, so the kernel walks memory forward, skips the 34-byte
/// blocks of zero inputs, and keeps the 32 sums in registers until the block is done.
///
/// Computes only output blocks `blk_lo..blk_hi` into `out` (length `(blk_hi - blk_lo) * 32`), so threads can
/// split the output range without sharing writes.
///
/// # Errors
/// Size violations, `out_dim % 32 != 0`, an index `>= in_dim`, or a block range outside the output.
///
/// # Security
/// All bounds are validated before the loops, including before the AVX2 path (CWE-125, CWE-190, CWE-20).
#[allow(clippy::too_many_arguments)]
pub fn axpy_q8_0_block_major(
    in_dim: usize,
    out_dim: usize,
    data: &[u8],
    x: &[f32],
    idx: &[u32],
    blk_lo: usize,
    blk_hi: usize,
    out: &mut [f32],
) -> Result<(), TernaryError> {
    if in_dim == 0 || out_dim == 0 {
        return Err(TernaryError::ZeroDimensions {
            rows: in_dim,
            cols: out_dim,
        });
    }
    if !out_dim.is_multiple_of(GATE_BLOCK) {
        return Err(TernaryError::CorruptData(format!(
            "input-major out_dim ({out_dim}) must be a multiple of 32"
        )));
    }
    let out_blocks = out_dim / GATE_BLOCK;
    if blk_lo > blk_hi || blk_hi > out_blocks || out.len() != (blk_hi - blk_lo) * GATE_BLOCK {
        return Err(TernaryError::CorruptData(
            "input-major output block range is invalid".into(),
        ));
    }
    if x.len() != in_dim {
        return Err(TernaryError::InputLengthMismatch {
            expected: in_dim,
            found: x.len(),
        });
    }
    // Same byte count as `in_dim` rows of `out_blocks` blocks.
    validate_bytes(in_dim, out_blocks, 34, data.len())?;
    // SECURITY: every index must name a real input (CWE-125).
    if idx.iter().any(|&i| (i as usize) >= in_dim) {
        return Err(TernaryError::CorruptData(format!(
            "input-major index out of range (in_dim {in_dim})"
        )));
    }

    #[cfg(target_arch = "x86_64")]
    {
        if crate::mount_probe::avx2_trusted() {
            // SECURITY: preconditions validated above.
            unsafe { axpy_block_major_avx2(in_dim, data, x, idx, blk_lo, blk_hi, out) };
            return Ok(());
        }
    }

    for (ob, b) in (blk_lo..blk_hi).enumerate() {
        let mut acc = [0.0f32; 32];
        for &i in idx {
            let i = i as usize;
            let off = (b * in_dim + i) * 34;
            let blk = &data[off..off + 34];
            let s = x[i] * f16_to_f32(u16::from_le_bytes([blk[0], blk[1]]));
            for j in 0..32 {
                acc[j] += s * (blk[2 + j] as i8 as f32);
            }
        }
        out[ob * 32..(ob + 1) * 32].copy_from_slice(&acc);
    }
    Ok(())
}

/// AVX2 body of [`axpy_q8_0_block_major`].
///
/// # Safety
/// Caller checked AVX2, `data.len() >= in_dim * out_blocks * 34`, every `idx < in_dim`, `x.len() == in_dim`,
/// `blk_hi <= out_blocks` and `out.len() == (blk_hi - blk_lo) * 32` (CWE-125).
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn axpy_block_major_avx2(
    in_dim: usize,
    data: &[u8],
    x: &[f32],
    idx: &[u32],
    blk_lo: usize,
    blk_hi: usize,
    out: &mut [f32],
) {
    use std::arch::x86_64::*;
    for (ob, b) in (blk_lo..blk_hi).enumerate() {
        let base = data.as_ptr().add(b * in_dim * 34);
        let mut a0 = _mm256_setzero_ps();
        let mut a1 = _mm256_setzero_ps();
        let mut a2 = _mm256_setzero_ps();
        let mut a3 = _mm256_setzero_ps();
        for &i in idx {
            let i = i as usize;
            let blk_ptr = base.add(i * 34);
            let s =
                *x.get_unchecked(i) * f16_to_f32(u16::from_le_bytes([*blk_ptr, *blk_ptr.add(1)]));
            let vs = _mm256_set1_ps(s);
            let q = blk_ptr.add(2);
            let q0 = _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(_mm_loadl_epi64(q as *const __m128i)));
            let q1 = _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(_mm_loadl_epi64(
                q.add(8) as *const __m128i
            )));
            let q2 = _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(_mm_loadl_epi64(
                q.add(16) as *const __m128i
            )));
            let q3 = _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(_mm_loadl_epi64(
                q.add(24) as *const __m128i
            )));
            a0 = _mm256_add_ps(a0, _mm256_mul_ps(q0, vs));
            a1 = _mm256_add_ps(a1, _mm256_mul_ps(q1, vs));
            a2 = _mm256_add_ps(a2, _mm256_mul_ps(q2, vs));
            a3 = _mm256_add_ps(a3, _mm256_mul_ps(q3, vs));
        }
        let o = out.as_mut_ptr().add(ob * 32);
        _mm256_storeu_ps(o, a0);
        _mm256_storeu_ps(o.add(8), a1);
        _mm256_storeu_ps(o.add(16), a2);
        _mm256_storeu_ps(o.add(24), a3);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::{matvec_f16, matvec_f32, matvec_q4_0, matvec_q8_0};

    /// Deterministic pseudo-random bytes (test data only; not used for anything secret).
    fn bytes(n: usize, seed: u32) -> Vec<u8> {
        let mut s = seed.wrapping_mul(2_654_435_761).wrapping_add(1);
        (0..n)
            .map(|_| {
                s ^= s << 13;
                s ^= s >> 17;
                s ^= s << 5;
                (s & 0xff) as u8
            })
            .collect()
    }

    /// Q8_0/Q4_0 rows with small finite f16 scales (0x2c00 = 0.0625) so sums stay finite.
    fn quant_rows(rows: usize, cols: usize, block_bytes: usize, seed: u32) -> Vec<u8> {
        let mut d = bytes(rows * cols / 32 * block_bytes, seed);
        for blk in d.chunks_mut(block_bytes) {
            blk[0] = 0x00;
            blk[1] = 0x2c;
        }
        d
    }

    fn xs(cols: usize) -> Vec<f32> {
        (0..cols).map(|i| ((i as f32) * 0.37).sin()).collect()
    }

    #[test]
    fn all_blocks_active_is_bit_identical_for_q8_0_and_q4_0() {
        let (rows, cols) = (7, 128);
        let all: Vec<u32> = (0..(cols / 32) as u32).collect();
        let x = xs(cols);
        let q8 = quant_rows(rows, cols, 34, 3);
        let (mut a, mut b) = (vec![0.0; rows], vec![0.0; rows]);
        matvec_q8_0(rows, cols, &q8, &x, &mut a).unwrap();
        matvec_q8_0_active_blocks(rows, cols, &q8, &x, &all, &mut b).unwrap();
        assert_eq!(a, b, "q8_0 must be bit-identical with every block active");
        let q4 = quant_rows(rows, cols, 18, 5);
        matvec_q4_0(rows, cols, &q4, &x, &mut a).unwrap();
        matvec_q4_0_active_blocks(rows, cols, &q4, &x, &all, &mut b).unwrap();
        assert_eq!(a, b, "q4_0 must be bit-identical with every block active");
    }

    #[test]
    fn skipped_blocks_equal_the_dense_kernel_on_zeroed_input() {
        let (rows, cols) = (5, 256);
        let active = [0u32, 3, 4, 7];
        let x = xs(cols);
        let mut xz = x.clone();
        for b in 0..cols / 32 {
            if !active.contains(&(b as u32)) {
                xz[b * 32..(b + 1) * 32].fill(0.0);
            }
        }
        let (mut want, mut got) = (vec![0.0; rows], vec![0.0; rows]);
        let q8 = quant_rows(rows, cols, 34, 11);
        matvec_q8_0(rows, cols, &q8, &xz, &mut want).unwrap();
        matvec_q8_0_active_blocks(rows, cols, &q8, &x, &active, &mut got).unwrap();
        for (w, g) in want.iter().zip(&got) {
            assert!((w - g).abs() <= 1e-5 * (1.0 + w.abs()), "q8 {w} vs {g}");
        }
        let q4 = quant_rows(rows, cols, 18, 13);
        matvec_q4_0(rows, cols, &q4, &xz, &mut want).unwrap();
        matvec_q4_0_active_blocks(rows, cols, &q4, &x, &active, &mut got).unwrap();
        for (w, g) in want.iter().zip(&got) {
            assert!((w - g).abs() <= 1e-5 * (1.0 + w.abs()), "q4 {w} vs {g}");
        }
        // F16: random bytes can be NaN/Inf, so build finite halves (sign + small exponent + mantissa).
        let mut f16b = bytes(rows * cols * 2, 17);
        for h in f16b.chunks_mut(2) {
            h[1] = (h[1] & 0x83) | 0x30;
        }
        matvec_f16(rows, cols, &f16b, &xz, &mut want).unwrap();
        matvec_f16_active_blocks(rows, cols, &f16b, &x, &active, &mut got).unwrap();
        for (w, g) in want.iter().zip(&got) {
            assert!((w - g).abs() <= 1e-4 * (1.0 + w.abs()), "f16 {w} vs {g}");
        }
        let f32w: Vec<f32> = (0..rows * cols)
            .map(|i| ((i as f32) * 0.011).cos())
            .collect();
        matvec_f32(rows, cols, &f32w, &xz, &mut want).unwrap();
        matvec_f32_active_blocks(rows, cols, &f32w, &x, &active, &mut got).unwrap();
        for (w, g) in want.iter().zip(&got) {
            assert!((w - g).abs() <= 1e-4 * (1.0 + w.abs()), "f32 {w} vs {g}");
        }
    }

    #[test]
    fn empty_active_list_gives_zero_output() {
        let q8 = quant_rows(3, 64, 34, 1);
        let mut out = vec![1.0; 3];
        matvec_q8_0_active_blocks(3, 64, &q8, &xs(64), &[], &mut out).unwrap();
        assert_eq!(out, vec![0.0; 3]);
    }

    #[test]
    fn bad_active_lists_and_sizes_are_refused() {
        let q8 = quant_rows(3, 64, 34, 1);
        let x = xs(64);
        let mut out = vec![0.0; 3];
        // SECURITY tests (CWE-125 / CWE-20): out-of-range, repeated, unsorted, short data, wrong x.
        assert!(matvec_q8_0_active_blocks(3, 64, &q8, &x, &[2], &mut out).is_err());
        assert!(matvec_q8_0_active_blocks(3, 64, &q8, &x, &[1, 1], &mut out).is_err());
        assert!(matvec_q8_0_active_blocks(3, 64, &q8, &x, &[1, 0], &mut out).is_err());
        assert!(matvec_q8_0_active_blocks(3, 64, &q8[..50], &x, &[0], &mut out).is_err());
        assert!(matvec_q8_0_active_blocks(3, 64, &q8, &x[..32], &[0], &mut out).is_err());
        assert!(matvec_q4_0_active_blocks(3, 60, &q8, &x, &[0], &mut out).is_err());
        assert!(matvec_f32_active_blocks(3, 64, &[0.0; 10], &x, &[0], &mut out).is_err());
    }

    #[test]
    fn block_major_axpy_matches_the_reference_sum() {
        let (in_dim, out_dim) = (96usize, 64usize);
        // Block-major data: block (b * in_dim + i) holds input i's weights for outputs b*32..b*32+32.
        let data = quant_rows(in_dim, out_dim, 34, 21);
        let x = xs(in_dim);
        let idx: Vec<u32> = vec![0, 5, 17, 40, 95];
        let mut want = vec![0.0f32; out_dim];
        for b in 0..2 {
            for &i in &idx {
                let off = (b * in_dim + i as usize) * 34;
                let d = f16_to_f32(u16::from_le_bytes([data[off], data[off + 1]]));
                for j in 0..32 {
                    want[b * 32 + j] += x[i as usize] * d * (data[off + 2 + j] as i8 as f32);
                }
            }
        }
        let mut got = vec![0.0f32; out_dim];
        axpy_q8_0_block_major(in_dim, out_dim, &data, &x, &idx, 0, 2, &mut got).unwrap();
        for (w, g) in want.iter().zip(&got) {
            assert!((w - g).abs() <= 1e-4 * (1.0 + w.abs()), "{w} vs {g}");
        }
        let mut hi = vec![0.0f32; 32];
        axpy_q8_0_block_major(in_dim, out_dim, &data, &x, &idx, 1, 2, &mut hi).unwrap();
        assert_eq!(&got[32..], &hi[..]);
        // SECURITY tests: index past in_dim, bad range, short data.
        assert!(axpy_q8_0_block_major(in_dim, out_dim, &data, &x, &[96], 0, 2, &mut got).is_err());
        assert!(axpy_q8_0_block_major(in_dim, out_dim, &data, &x, &idx, 1, 3, &mut got).is_err());
        assert!(
            axpy_q8_0_block_major(in_dim, out_dim, &data[..100], &x, &idx, 0, 2, &mut got).is_err()
        );
    }
}
