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
    if cols % GATE_BLOCK != 0 {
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
        if std::arch::is_x86_feature_detected!("avx2") {
            // SECURITY: preconditions validated above (data, x, out lengths; active list in range).
            unsafe { q8_0_active_avx2(rows, row_bytes, data, x, active, out) };
            return Ok(());
        }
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
        if std::arch::is_x86_feature_detected!("avx2") {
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
}
