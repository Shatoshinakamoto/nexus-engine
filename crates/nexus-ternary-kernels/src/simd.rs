// =============================================================================
// File: crates/nexus-ternary-kernels/src/simd.rs
// Purpose: Runtime-dispatched x86_64 AVX2 and aarch64 NEON SIMD kernels with
//          exact scalar fallbacks for grouped 1.58-bit ternary matvec, Q8_0
//          matvec, F16 matvec, and FP32 dot products.
// Inputs/Outputs: Operates directly on borrowed weight byte slices (`memmap2`
//                 compatible) and FP32 activation vectors without allocation.
// Trust Boundaries: Untrusted weight buffers and dimension metadata.
// Security Controls:
//   - NIST SP 800-53 SI-10 (Information Input Validation).
//   - NIST SP 800-218 PW.4 (Memory Safe Systems Programming).
//   - CWE-125 / CWE-787 (Out-of-bounds Read/Write prevention): All unsafe SIMD
//     intrinsic inner loops are strictly guarded by upfront bounds checks and
//     runtime CPU feature detection (`is_x86_feature_detected!("avx2")`).
//   - CWE-20 (Improper Input Validation): Reserved 2-bit ternary code `0b11`
//     safely evaluates to 0 in both SIMD and scalar paths.
//   - CWE-190 (Integer Overflow): Checked arithmetic on all buffer calculations.
// Dependencies: `std::arch`, `crate::ops::f16_to_f32`, `crate::TernaryError`.
// =============================================================================

use crate::ops::f16_to_f32;
use crate::TernaryError;

/// Returns `true` if the current CPU supports x86_64 AVX2 instructions at runtime.
pub fn has_avx2() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("avx2")
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Returns `true` if compiled for `aarch64` with NEON support.
pub fn has_neon() -> bool {
    cfg!(target_arch = "aarch64")
}

/// Returns a human-readable identifier for the active CPU SIMD dispatch path.
pub fn active_simd_name() -> &'static str {
    if has_avx2() {
        "avx2"
    } else if has_neon() {
        "neon"
    } else {
        "scalar"
    }
}

/// Scalar FP32 dot product over equal-length slices.
pub fn dot_f32_scalar(a: &[f32], b: &[f32]) -> f32 {
    debug_assert_eq!(a.len(), b.len());
    let mut sum0 = 0.0f32;
    let mut sum1 = 0.0f32;
    let mut sum2 = 0.0f32;
    let mut sum3 = 0.0f32;
    let mut i = 0;
    let n = a.len();
    while i + 4 <= n {
        sum0 += a[i] * b[i];
        sum1 += a[i + 1] * b[i + 1];
        sum2 += a[i + 2] * b[i + 2];
        sum3 += a[i + 3] * b[i + 3];
        i += 4;
    }
    while i < n {
        sum0 += a[i] * b[i];
        i += 1;
    }
    (sum0 + sum1) + (sum2 + sum3)
}

/// Runtime-dispatched FP32 dot product (AVX2 on x86_64, NEON on aarch64, else scalar).
pub fn dot_f32_dispatch(a: &[f32], b: &[f32]) -> f32 {
    debug_assert_eq!(a.len(), b.len());
    #[cfg(target_arch = "x86_64")]
    {
        if crate::mount_probe::avx2_trusted() {
            // SAFETY: Runtime check verified AVX2 support and slices have equal length.
            return unsafe { dot_f32_avx2(a, b) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    if crate::mount_probe::simd_trusted() {
        // SAFETY: NEON is mandatory on aarch64 and slices have equal length.
        return unsafe { dot_f32_neon(a, b) };
    }
    #[allow(unreachable_code)]
    dot_f32_scalar(a, b)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn dot_f32_avx2(a: &[f32], b: &[f32]) -> f32 {
    use std::arch::x86_64::*;
    let n = a.len().min(b.len());
    let mut acc = _mm256_setzero_ps();
    let mut i = 0usize;
    while i + 8 <= n {
        let va = _mm256_loadu_ps(a.as_ptr().add(i));
        let vb = _mm256_loadu_ps(b.as_ptr().add(i));
        acc = _mm256_add_ps(acc, _mm256_mul_ps(va, vb));
        i += 8;
    }
    let mut sum = hsum256_ps(acc);
    while i < n {
        sum += *a.get_unchecked(i) * *b.get_unchecked(i);
        i += 1;
    }
    sum
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn dot_f32_neon(a: &[f32], b: &[f32]) -> f32 {
    use std::arch::aarch64::*;
    let n = a.len().min(b.len());
    let mut acc = vdupq_n_f32(0.0);
    let mut i = 0usize;
    while i + 4 <= n {
        let va = vld1q_f32(a.as_ptr().add(i));
        let vb = vld1q_f32(b.as_ptr().add(i));
        acc = vmlaq_f32(acc, va, vb);
        i += 4;
    }
    let mut sum = vaddvq_f32(acc);
    while i < n {
        sum += *a.get_unchecked(i) * *b.get_unchecked(i);
        i += 1;
    }
    sum
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
pub(crate) unsafe fn hsum256_ps(v: std::arch::x86_64::__m256) -> f32 {
    use std::arch::x86_64::*;
    let lo = _mm256_castps256_ps128(v);
    let hi = _mm256_extractf128_ps(v, 1);
    let sum128 = _mm_add_ps(lo, hi);
    let shuf = _mm_movehdup_ps(sum128);
    let sums = _mm_add_ps(sum128, shuf);
    let shuf2 = _mm_movehl_ps(sums, sums);
    let final_sum = _mm_add_ss(sums, shuf2);
    _mm_cvtss_f32(final_sum)
}

/// Validates dimensions and buffer lengths for grouped 2-bit ternary matvec.
pub(crate) fn validate_grouped_args(
    rows: usize,
    cols: usize,
    group_size: usize,
    scales_len: usize,
    packed_len: usize,
    x_len: usize,
    out_len: usize,
) -> Result<(usize, usize), TernaryError> {
    if rows == 0 || cols == 0 || group_size == 0 {
        return Err(TernaryError::ZeroDimensions { rows, cols });
    }
    if x_len != cols {
        return Err(TernaryError::InputLengthMismatch {
            expected: cols,
            found: x_len,
        });
    }
    if out_len != rows {
        return Err(TernaryError::InputLengthMismatch {
            expected: rows,
            found: out_len,
        });
    }
    let groups_per_row = cols.div_ceil(group_size);
    let expected_scales = rows
        .checked_mul(groups_per_row)
        .ok_or_else(|| TernaryError::CorruptData("Grouped ternary scale count overflow".into()))?;
    if scales_len < expected_scales {
        return Err(TernaryError::WeightLengthMismatch {
            expected: expected_scales,
            found: scales_len,
        });
    }
    let row_packed_bytes = cols.div_ceil(4);
    let expected_packed = rows
        .checked_mul(row_packed_bytes)
        .ok_or_else(|| TernaryError::CorruptData("Grouped ternary packed byte overflow".into()))?;
    if packed_len < expected_packed {
        return Err(TernaryError::PackedBytesMismatch {
            expected: expected_packed,
            found: packed_len,
        });
    }
    Ok((groups_per_row, row_packed_bytes))
}

/// Exact scalar grouped ternary matrix-vector multiplication (`out = W_ternary * x`).
///
/// Storage contract:
/// - `scales`: `[rows * groups_per_row]` where `groups_per_row = ceil(cols / group_size)`.
/// - `packed`: `[rows * ceil(cols / 4)]`, row-aligned 2-bit packed bytes (4 weights/byte).
/// - Code mapping: `0b01 => +1`, `0b10 => -1`, `0b00 | 0b11 => 0` (`CWE-20`).
pub fn matmul_grouped_ternary_scalar(
    rows: usize,
    cols: usize,
    group_size: usize,
    scales: &[f32],
    packed: &[u8],
    x: &[f32],
    out: &mut [f32],
) -> Result<(), TernaryError> {
    let (groups_per_row, row_packed_bytes) = validate_grouped_args(
        rows,
        cols,
        group_size,
        scales.len(),
        packed.len(),
        x.len(),
        out.len(),
    )?;

    for r in 0..rows {
        let row_scales = &scales[r * groups_per_row..(r + 1) * groups_per_row];
        let row_packed = &packed[r * row_packed_bytes..(r + 1) * row_packed_bytes];
        let mut row_acc = 0.0f32;

        for (g, &alpha) in row_scales.iter().enumerate() {
            if alpha == 0.0 {
                continue;
            }
            let c_start = g * group_size;
            let c_end = (c_start + group_size).min(cols);
            let mut g_acc = 0.0f32;
            for c in c_start..c_end {
                let code = (row_packed[c >> 2] >> ((c & 3) * 2)) & 0b11;
                // SECURITY: Reserved 0b11 maps to 0 (skipped), matching CWE-20 invariant.
                if code == 0b01 {
                    g_acc += x[c];
                } else if code == 0b10 {
                    g_acc -= x[c];
                }
            }
            row_acc += g_acc * alpha;
        }
        out[r] = row_acc;
    }

    Ok(())
}

/// Runtime-dispatched grouped ternary matrix-vector multiplication using AVX2 (x86_64),
/// NEON (aarch64), or exact scalar fallback.
pub fn matmul_grouped_ternary_dispatch(
    rows: usize,
    cols: usize,
    group_size: usize,
    scales: &[f32],
    packed: &[u8],
    x: &[f32],
    out: &mut [f32],
) -> Result<(), TernaryError> {
    let (groups_per_row, row_packed_bytes) = validate_grouped_args(
        rows,
        cols,
        group_size,
        scales.len(),
        packed.len(),
        x.len(),
        out.len(),
    )?;

    #[cfg(target_arch = "x86_64")]
    {
        if crate::mount_probe::avx2_trusted() {
            // SAFETY: Upfront validate_grouped_args guaranteed all slice bounds and AVX2 was detected.
            unsafe {
                matmul_grouped_ternary_avx2(
                    rows,
                    cols,
                    group_size,
                    groups_per_row,
                    row_packed_bytes,
                    scales,
                    packed,
                    x,
                    out,
                );
            }
            return Ok(());
        }
    }

    #[cfg(target_arch = "aarch64")]
    if crate::mount_probe::simd_trusted() {
        // SAFETY: Upfront validate_grouped_args guaranteed all slice bounds and NEON is baseline on aarch64.
        unsafe {
            matmul_grouped_ternary_neon(
                rows,
                cols,
                group_size,
                groups_per_row,
                row_packed_bytes,
                scales,
                packed,
                x,
                out,
            );
        }
        return Ok(());
    }

    #[allow(unreachable_code)]
    matmul_grouped_ternary_scalar(rows, cols, group_size, scales, packed, x, out)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[allow(clippy::too_many_arguments)]
unsafe fn matmul_grouped_ternary_avx2(
    rows: usize,
    cols: usize,
    group_size: usize,
    groups_per_row: usize,
    row_packed_bytes: usize,
    scales: &[f32],
    packed: &[u8],
    x: &[f32],
    out: &mut [f32],
) {
    use std::arch::x86_64::*;
    let shifts = _mm256_setr_epi32(0, 2, 4, 6, 8, 10, 12, 14);
    // LC-29: shifts for the upper 8 weights of a 4-byte word (16 weights per load and broadcast).
    let shifts_hi = _mm256_setr_epi32(16, 18, 20, 22, 24, 26, 28, 30);
    let mask3 = _mm256_set1_epi32(0b11);
    let ones = _mm256_set1_epi32(0b01);
    let twos = _mm256_set1_epi32(0b10);

    for r in 0..rows {
        let row_scales = &scales[r * groups_per_row..(r + 1) * groups_per_row];
        let row_packed = &packed[r * row_packed_bytes..(r + 1) * row_packed_bytes];
        let mut row_acc = 0.0f32;

        for g in 0..groups_per_row {
            let alpha = *row_scales.get_unchecked(g);
            if alpha == 0.0 {
                continue;
            }
            let c_start = g * group_size;
            let c_end = (c_start + group_size).min(cols);
            let mut c = c_start;
            let mut scalar_acc = 0.0f32;

            // Align to 4-element (1-byte) boundary if group_size is not a multiple of 4.
            while c < c_end && (c & 3) != 0 {
                let code = (*row_packed.get_unchecked(c >> 2) >> ((c & 3) * 2)) & 0b11;
                if code == 0b01 {
                    scalar_acc += *x.get_unchecked(c);
                } else if code == 0b10 {
                    scalar_acc -= *x.get_unchecked(c);
                }
                c += 1;
            }

            // Vectorized 8-weight (2-byte) branchless masked add/sub (zero float muls in loop!).
            let mut vacc = _mm256_setzero_ps();
            // LC-29 (latency audit): decode 16 weights from ONE 4-byte load and ONE broadcast (two variable
            // shifts) instead of two byte loads plus a broadcast per 8. The loop is bound by that decode, not by
            // the accumulator chain; the add/sub sequence and its order are unchanged, so results are
            // bit-identical to the 8-wide loop below (unit test `grouped_avx2_16_wide_matches_scalar_bits`).
            // 1.3-1.5x on Qwen-0.5B FFN shapes (examples/ternary_kernel_lab.rs).
            while c + 16 <= c_end {
                // SECURITY: c % 4 == 0 here and c + 16 <= c_end <= cols, so bytes (c>>2)..(c>>2)+3 are inside
                // this row's `row_packed_bytes = ceil(cols/4)` bytes (validated upfront; CWE-125).
                let word = u32::from_le(std::ptr::read_unaligned(
                    row_packed.as_ptr().add(c >> 2) as *const u32
                ));
                let vword = _mm256_set1_epi32(word as i32);
                for (k, sh) in [(0usize, shifts), (8usize, shifts_hi)] {
                    let codes = _mm256_and_si256(_mm256_srlv_epi32(vword, sh), mask3);
                    // SECURITY: Reserved 0b11 fails both cmpeq(1) and cmpeq(2), safely yielding 0 (CWE-20).
                    let pos_mask = _mm256_castsi256_ps(_mm256_cmpeq_epi32(codes, ones));
                    let neg_mask = _mm256_castsi256_ps(_mm256_cmpeq_epi32(codes, twos));
                    let vx = _mm256_loadu_ps(x.as_ptr().add(c + k));
                    vacc = _mm256_add_ps(vacc, _mm256_and_ps(vx, pos_mask));
                    vacc = _mm256_sub_ps(vacc, _mm256_and_ps(vx, neg_mask));
                }
                c += 16;
            }
            while c + 8 <= c_end {
                let b_idx = c >> 2;
                let b0 = *row_packed.get_unchecked(b_idx) as u16;
                let b1 = *row_packed.get_unchecked(b_idx + 1) as u16;
                let word = (b0 | (b1 << 8)) as i32;

                let vword = _mm256_set1_epi32(word);
                let codes = _mm256_and_si256(_mm256_srlv_epi32(vword, shifts), mask3);
                // SECURITY: Reserved 0b11 fails both cmpeq(1) and cmpeq(2), safely yielding 0 (CWE-20).
                let pos_mask = _mm256_castsi256_ps(_mm256_cmpeq_epi32(codes, ones));
                let neg_mask = _mm256_castsi256_ps(_mm256_cmpeq_epi32(codes, twos));

                let vx = _mm256_loadu_ps(x.as_ptr().add(c));
                vacc = _mm256_add_ps(vacc, _mm256_and_ps(vx, pos_mask));
                vacc = _mm256_sub_ps(vacc, _mm256_and_ps(vx, neg_mask));
                c += 8;
            }

            let mut g_acc = scalar_acc + hsum256_ps(vacc);
            while c < c_end {
                let code = (*row_packed.get_unchecked(c >> 2) >> ((c & 3) * 2)) & 0b11;
                if code == 0b01 {
                    g_acc += *x.get_unchecked(c);
                } else if code == 0b10 {
                    g_acc -= *x.get_unchecked(c);
                }
                c += 1;
            }
            row_acc += g_acc * alpha;
        }
        *out.get_unchecked_mut(r) = row_acc;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[allow(clippy::too_many_arguments)]
unsafe fn matmul_grouped_ternary_neon(
    rows: usize,
    cols: usize,
    group_size: usize,
    groups_per_row: usize,
    row_packed_bytes: usize,
    scales: &[f32],
    packed: &[u8],
    x: &[f32],
    out: &mut [f32],
) {
    use std::arch::aarch64::*;
    let shifts: [i32; 4] = [0, -2, -4, -6];
    let vshifts = vld1q_s32(shifts.as_ptr());
    let mask3 = vdupq_n_u32(0b11);
    let ones = vdupq_n_u32(0b01);
    let twos = vdupq_n_u32(0b10);

    for r in 0..rows {
        let row_scales = &scales[r * groups_per_row..(r + 1) * groups_per_row];
        let row_packed = &packed[r * row_packed_bytes..(r + 1) * row_packed_bytes];
        let mut row_acc = 0.0f32;

        for g in 0..groups_per_row {
            let alpha = *row_scales.get_unchecked(g);
            if alpha == 0.0 {
                continue;
            }
            let c_start = g * group_size;
            let c_end = (c_start + group_size).min(cols);
            let mut c = c_start;
            let mut scalar_acc = 0.0f32;

            while c < c_end && (c & 3) != 0 {
                let code = (*row_packed.get_unchecked(c >> 2) >> ((c & 3) * 2)) & 0b11;
                if code == 0b01 {
                    scalar_acc += *x.get_unchecked(c);
                } else if code == 0b10 {
                    scalar_acc -= *x.get_unchecked(c);
                }
                c += 1;
            }

            let mut vacc = vdupq_n_f32(0.0);
            while c + 4 <= c_end {
                let byte = *row_packed.get_unchecked(c >> 2) as u32;
                let vbyte = vdupq_n_u32(byte);
                let codes = vandq_u32(vshlq_u32(vbyte, vshifts), mask3);
                let pos_mask = vceqq_u32(codes, ones);
                let neg_mask = vceqq_u32(codes, twos);

                let vx = vld1q_f32(x.as_ptr().add(c));
                let vx_u32 = vreinterpretq_u32_f32(vx);
                let pos_x = vreinterpretq_f32_u32(vandq_u32(vx_u32, pos_mask));
                let neg_x = vreinterpretq_f32_u32(vandq_u32(vx_u32, neg_mask));
                vacc = vaddq_f32(vacc, pos_x);
                vacc = vsubq_f32(vacc, neg_x);
                c += 4;
            }

            let mut g_acc = scalar_acc + vaddvq_f32(vacc);
            while c < c_end {
                let code = (*row_packed.get_unchecked(c >> 2) >> ((c & 3) * 2)) & 0b11;
                if code == 0b01 {
                    g_acc += *x.get_unchecked(c);
                } else if code == 0b10 {
                    g_acc -= *x.get_unchecked(c);
                }
                c += 1;
            }
            row_acc += g_acc * alpha;
        }
        *out.get_unchecked_mut(r) = row_acc;
    }
}

/// Validates dimensions and buffer lengths for `Q8_0` matvec.
fn validate_q8_0_args(
    rows: usize,
    cols: usize,
    data_len: usize,
    x_len: usize,
    out_len: usize,
) -> Result<(usize, usize), TernaryError> {
    if rows == 0 || cols == 0 {
        return Err(TernaryError::ZeroDimensions { rows, cols });
    }
    if cols & 31 != 0 {
        return Err(TernaryError::CorruptData(format!(
            "Q8_0 cols ({cols}) must be a multiple of 32"
        )));
    }
    if x_len != cols {
        return Err(TernaryError::InputLengthMismatch {
            expected: cols,
            found: x_len,
        });
    }
    if out_len != rows {
        return Err(TernaryError::InputLengthMismatch {
            expected: rows,
            found: out_len,
        });
    }
    let blocks_per_row = cols / 32;
    let row_bytes = blocks_per_row
        .checked_mul(34)
        .ok_or_else(|| TernaryError::CorruptData("Q8_0 row byte overflow".into()))?;
    let expected_bytes = rows
        .checked_mul(row_bytes)
        .ok_or_else(|| TernaryError::CorruptData("Q8_0 total byte overflow".into()))?;
    if data_len < expected_bytes {
        return Err(TernaryError::PackedBytesMismatch {
            expected: expected_bytes,
            found: data_len,
        });
    }
    Ok((blocks_per_row, row_bytes))
}

/// Exact scalar `Q8_0` matrix-vector multiplication (`out = W_q8_0 * x`).
pub fn matvec_q8_0_scalar(
    rows: usize,
    cols: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) -> Result<(), TernaryError> {
    let (blocks_per_row, row_bytes) =
        validate_q8_0_args(rows, cols, data.len(), x.len(), out.len())?;

    for r in 0..rows {
        let row_data = &data[r * row_bytes..(r + 1) * row_bytes];
        let mut row_acc = 0.0f32;
        for b in 0..blocks_per_row {
            let blk = &row_data[b * 34..(b + 1) * 34];
            let d = f16_to_f32(u16::from_le_bytes([blk[0], blk[1]]));
            let x_blk = &x[b * 32..(b + 1) * 32];
            let mut blk_acc = 0.0f32;
            for j in 0..32 {
                blk_acc += (blk[2 + j] as i8 as f32) * x_blk[j];
            }
            row_acc += blk_acc * d;
        }
        out[r] = row_acc;
    }
    Ok(())
}

/// Runtime-dispatched `Q8_0` matrix-vector multiplication (AVX2/NEON/scalar).
pub fn matvec_q8_0_dispatch(
    rows: usize,
    cols: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) -> Result<(), TernaryError> {
    let (blocks_per_row, row_bytes) =
        validate_q8_0_args(rows, cols, data.len(), x.len(), out.len())?;

    #[cfg(target_arch = "x86_64")]
    {
        if crate::mount_probe::avx2_trusted() {
            // SAFETY: validate_q8_0_args guaranteed exact buffer sizes and AVX2 was detected.
            unsafe {
                matvec_q8_0_avx2(rows, blocks_per_row, row_bytes, data, x, out);
            }
            return Ok(());
        }
    }

    #[cfg(target_arch = "aarch64")]
    if crate::mount_probe::simd_trusted() {
        // SAFETY: validate_q8_0_args guaranteed exact buffer sizes and NEON is baseline on aarch64.
        unsafe {
            matvec_q8_0_neon(rows, blocks_per_row, row_bytes, data, x, out);
        }
        return Ok(());
    }

    #[allow(unreachable_code)]
    matvec_q8_0_scalar(rows, cols, data, x, out)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn matvec_q8_0_avx2(
    rows: usize,
    blocks_per_row: usize,
    row_bytes: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) {
    use std::arch::x86_64::*;

    for r in 0..rows {
        let row_ptr = data.as_ptr().add(r * row_bytes);
        let mut row_acc = 0.0f32;
        for b in 0..blocks_per_row {
            let blk_ptr = row_ptr.add(b * 34);
            let d = f16_to_f32(u16::from_le_bytes([*blk_ptr, *blk_ptr.add(1)]));
            let q_ptr = blk_ptr.add(2);
            let x_ptr = x.as_ptr().add(b * 32);

            let mut vacc = _mm256_setzero_ps();
            for chunk in 0..4 {
                let off = chunk * 8;
                // Load 8 signed i8 bytes -> sign-extend to 8 x i32 -> convert to 8 x f32.
                let q8 = _mm_loadl_epi64(q_ptr.add(off) as *const __m128i);
                let q32 = _mm256_cvtepi8_epi32(q8);
                let qf = _mm256_cvtepi32_ps(q32);
                let xf = _mm256_loadu_ps(x_ptr.add(off));
                vacc = _mm256_add_ps(vacc, _mm256_mul_ps(qf, xf));
            }
            row_acc += hsum256_ps(vacc) * d;
        }
        *out.get_unchecked_mut(r) = row_acc;
    }
}

/// AVX2 `Q4_0` matrix-vector product (`out = W_q4_0 * x`), 8 weights per FMA-free multiply-add step.
///
/// Block layout: 2-byte f16 scale + 16 nibble bytes; low nibbles are weights `0..16`, high nibbles `16..32`, each
/// decoded as `(nibble - 8) * scale`. The scalar path in `ops.rs` decoded one nibble at a time (about half the
/// speed of `Q8_0`, RRB-W1 finding); this path unpacks 16 nibbles per instruction group.
///
/// # Safety
/// The caller must have detected AVX2 and validated that `data` holds `rows * row_bytes` bytes, `row_bytes ==
/// blocks_per_row * 18`, `x.len() == blocks_per_row * 32` and `out.len() == rows` (`CWE-125`).
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
pub unsafe fn matvec_q4_0_avx2(
    rows: usize,
    blocks_per_row: usize,
    row_bytes: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) {
    use std::arch::x86_64::*;

    let mask = _mm_set1_epi8(0x0f);
    let eight = _mm_set1_epi8(8);
    for r in 0..rows {
        let row_ptr = data.as_ptr().add(r * row_bytes);
        let mut row_acc = 0.0f32;
        for b in 0..blocks_per_row {
            let blk_ptr = row_ptr.add(b * 18);
            let d = f16_to_f32(u16::from_le_bytes([*blk_ptr, *blk_ptr.add(1)]));
            let packed = _mm_loadu_si128(blk_ptr.add(2) as *const __m128i);
            // Low nibbles -> weights 0..16, high nibbles -> weights 16..32, both minus 8 as signed bytes.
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
            row_acc += hsum256_ps(vacc) * d;
        }
        *out.get_unchecked_mut(r) = row_acc;
    }
}

/// NRT-4 (2026-12-07): [`matvec_q4_0_avx2`] for up to 8 inputs at once. Each block is decoded once and then used
/// for every input, which is what makes a batched prompt pass faster on `Q4_0` files (the single-input kernel
/// re-decoded each row per input). For every input the multiplies, adds, horizontal sum and accumulation run in the
/// same order as [`matvec_q4_0_avx2`], so each output is bit-identical to calling it on that input alone.
///
/// # Safety
/// The caller must have detected AVX2; `1 <= xs.len() <= 8`, `xs.len() == outs.len()`; `data` holds
/// `rows * row_bytes` bytes with `row_bytes == blocks_per_row * 18`; every `x.len() == blocks_per_row * 32` and every
/// `out.len() >= rows` (`CWE-125`).
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
pub unsafe fn matvec_q4_0_avx2_multi(
    rows: usize,
    blocks_per_row: usize,
    row_bytes: usize,
    data: &[u8],
    xs: &[&[f32]],
    outs: &mut [&mut [f32]],
) {
    use std::arch::x86_64::*;

    let k = xs.len();
    let mask = _mm_set1_epi8(0x0f);
    let eight = _mm_set1_epi8(8);
    for r in 0..rows {
        let row_ptr = data.as_ptr().add(r * row_bytes);
        let mut acc = [0.0f32; 8];
        for b in 0..blocks_per_row {
            let blk_ptr = row_ptr.add(b * 18);
            let d = f16_to_f32(u16::from_le_bytes([*blk_ptr, *blk_ptr.add(1)]));
            let packed = _mm_loadu_si128(blk_ptr.add(2) as *const __m128i);
            let lo = _mm_sub_epi8(_mm_and_si128(packed, mask), eight);
            let hi = _mm_sub_epi8(_mm_and_si128(_mm_srli_epi16(packed, 4), mask), eight);
            let lo0 = _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(lo));
            let lo1 = _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(_mm_srli_si128(lo, 8)));
            let hi0 = _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(hi));
            let hi1 = _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(_mm_srli_si128(hi, 8)));
            for i in 0..k {
                let x_ptr = xs.get_unchecked(i).as_ptr().add(b * 32);
                let mut vacc = _mm256_mul_ps(lo0, _mm256_loadu_ps(x_ptr));
                vacc = _mm256_add_ps(vacc, _mm256_mul_ps(lo1, _mm256_loadu_ps(x_ptr.add(8))));
                vacc = _mm256_add_ps(vacc, _mm256_mul_ps(hi0, _mm256_loadu_ps(x_ptr.add(16))));
                vacc = _mm256_add_ps(vacc, _mm256_mul_ps(hi1, _mm256_loadu_ps(x_ptr.add(24))));
                *acc.get_unchecked_mut(i) += hsum256_ps(vacc) * d;
            }
        }
        for i in 0..k {
            *outs.get_unchecked_mut(i).get_unchecked_mut(r) = *acc.get_unchecked(i);
        }
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn matvec_q8_0_neon(
    rows: usize,
    blocks_per_row: usize,
    row_bytes: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) {
    use std::arch::aarch64::*;

    for r in 0..rows {
        let row_ptr = data.as_ptr().add(r * row_bytes);
        let mut row_acc = 0.0f32;
        for b in 0..blocks_per_row {
            let blk_ptr = row_ptr.add(b * 34);
            let d = f16_to_f32(u16::from_le_bytes([*blk_ptr, *blk_ptr.add(1)]));
            let q_ptr = blk_ptr.add(2) as *const i8;
            let x_ptr = x.as_ptr().add(b * 32);

            let mut vacc = vdupq_n_f32(0.0);
            for chunk in 0..4 {
                let off = chunk * 8;
                let q8 = vld1_s8(q_ptr.add(off));
                let q16 = vmovl_s8(q8);
                let q32_lo = vmovl_s16(vget_low_s16(q16));
                let q32_hi = vmovl_s16(vget_high_s16(q16));
                let qf_lo = vcvtq_f32_s32(q32_lo);
                let qf_hi = vcvtq_f32_s32(q32_hi);
                let xf_lo = vld1q_f32(x_ptr.add(off));
                let xf_hi = vld1q_f32(x_ptr.add(off + 4));
                vacc = vmlaq_f32(vacc, qf_lo, xf_lo);
                vacc = vmlaq_f32(vacc, qf_hi, xf_hi);
            }
            row_acc += vaddvq_f32(vacc) * d;
        }
        *out.get_unchecked_mut(r) = row_acc;
    }
}

/// Validates dimensions and buffer lengths for `F16` matvec.
fn validate_f16_args(
    rows: usize,
    cols: usize,
    data_len: usize,
    x_len: usize,
    out_len: usize,
) -> Result<usize, TernaryError> {
    if rows == 0 || cols == 0 {
        return Err(TernaryError::ZeroDimensions { rows, cols });
    }
    if x_len != cols {
        return Err(TernaryError::InputLengthMismatch {
            expected: cols,
            found: x_len,
        });
    }
    if out_len != rows {
        return Err(TernaryError::InputLengthMismatch {
            expected: rows,
            found: out_len,
        });
    }
    let row_bytes = cols
        .checked_mul(2)
        .ok_or_else(|| TernaryError::CorruptData("F16 row byte overflow".into()))?;
    let expected_bytes = rows
        .checked_mul(row_bytes)
        .ok_or_else(|| TernaryError::CorruptData("F16 total byte overflow".into()))?;
    if data_len < expected_bytes {
        return Err(TernaryError::PackedBytesMismatch {
            expected: expected_bytes,
            found: data_len,
        });
    }
    Ok(row_bytes)
}

/// Exact scalar `F16` matrix-vector multiplication (`out = W_f16 * x`).
pub fn matvec_f16_scalar(
    rows: usize,
    cols: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) -> Result<(), TernaryError> {
    let row_bytes = validate_f16_args(rows, cols, data.len(), x.len(), out.len())?;
    for r in 0..rows {
        let row_data = &data[r * row_bytes..(r + 1) * row_bytes];
        let mut acc = 0.0f32;
        for c in 0..cols {
            let h = u16::from_le_bytes([row_data[c * 2], row_data[c * 2 + 1]]);
            acc += f16_to_f32(h) * x[c];
        }
        out[r] = acc;
    }
    Ok(())
}

/// Runtime-dispatched `F16` matrix-vector multiplication (AVX2/NEON/scalar).
pub fn matvec_f16_dispatch(
    rows: usize,
    cols: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) -> Result<(), TernaryError> {
    let row_bytes = validate_f16_args(rows, cols, data.len(), x.len(), out.len())?;

    #[cfg(target_arch = "x86_64")]
    {
        if crate::mount_probe::avx2_trusted() {
            // SAFETY: validate_f16_args verified all bounds and AVX2 was detected.
            unsafe {
                matvec_f16_avx2(rows, cols, row_bytes, data, x, out);
            }
            return Ok(());
        }
    }

    #[cfg(target_arch = "aarch64")]
    if crate::mount_probe::simd_trusted() {
        // SAFETY: validate_f16_args verified all bounds and NEON is baseline on aarch64.
        unsafe {
            matvec_f16_neon(rows, cols, row_bytes, data, x, out);
        }
        return Ok(());
    }

    #[allow(unreachable_code)]
    matvec_f16_scalar(rows, cols, data, x, out)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn matvec_f16_avx2(
    rows: usize,
    cols: usize,
    row_bytes: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) {
    use std::arch::x86_64::*;

    for r in 0..rows {
        let row_data = &data[r * row_bytes..(r + 1) * row_bytes];
        let mut vacc = _mm256_setzero_ps();
        let mut c = 0usize;
        let mut tmp = [0.0f32; 8];
        while c + 8 <= cols {
            for (k, entry) in tmp.iter_mut().enumerate() {
                let off = (c + k) * 2;
                let h = u16::from_le_bytes([
                    *row_data.get_unchecked(off),
                    *row_data.get_unchecked(off + 1),
                ]);
                *entry = f16_to_f32(h);
            }
            let vw = _mm256_loadu_ps(tmp.as_ptr());
            let vx = _mm256_loadu_ps(x.as_ptr().add(c));
            vacc = _mm256_add_ps(vacc, _mm256_mul_ps(vw, vx));
            c += 8;
        }
        let mut acc = hsum256_ps(vacc);
        while c < cols {
            let off = c * 2;
            let h = u16::from_le_bytes([
                *row_data.get_unchecked(off),
                *row_data.get_unchecked(off + 1),
            ]);
            acc += f16_to_f32(h) * *x.get_unchecked(c);
            c += 1;
        }
        *out.get_unchecked_mut(r) = acc;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn matvec_f16_neon(
    rows: usize,
    cols: usize,
    row_bytes: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) {
    use std::arch::aarch64::*;

    for r in 0..rows {
        let row_data = &data[r * row_bytes..(r + 1) * row_bytes];
        let mut vacc = vdupq_n_f32(0.0);
        let mut c = 0usize;
        let mut tmp = [0.0f32; 4];
        while c + 4 <= cols {
            for k in 0..4 {
                let off = (c + k) * 2;
                let h = u16::from_le_bytes([
                    *row_data.get_unchecked(off),
                    *row_data.get_unchecked(off + 1),
                ]);
                tmp[k] = f16_to_f32(h);
            }
            let vw = vld1q_f32(tmp.as_ptr());
            let vx = vld1q_f32(x.as_ptr().add(c));
            vacc = vmlaq_f32(vacc, vw, vx);
            c += 4;
        }
        let mut acc = vaddvq_f32(vacc);
        while c < cols {
            let off = c * 2;
            let h = u16::from_le_bytes([
                *row_data.get_unchecked(off),
                *row_data.get_unchecked(off + 1),
            ]);
            acc += f16_to_f32(h) * *x.get_unchecked(c);
            c += 1;
        }
        *out.get_unchecked_mut(r) = acc;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grouped::GroupedTernaryMatrix;
    use crate::ops::f32_to_f16;

    #[test]
    fn test_grouped_ternary_simd_vs_scalar_parity_many_shapes() {
        for &(rows, cols, group_size) in &[
            (1, 4, 4),
            (7, 13, 5),
            (16, 64, 32),
            (32, 137, 64),
            (24, 256, 128),
        ] {
            let weights: Vec<f32> = (0..rows * cols)
                .map(|i| (((i * 37 + 11) % 23) as f32 - 11.0) * 0.15)
                .collect();
            let x: Vec<f32> = (0..cols).map(|i| ((i as f32) * 0.31).sin() * 2.0).collect();
            let q = GroupedTernaryMatrix::quantize(rows, cols, group_size, &weights).unwrap();

            let mut out_scalar = vec![0.0f32; rows];
            let mut out_simd = vec![0.0f32; rows];
            matmul_grouped_ternary_scalar(
                rows,
                cols,
                group_size,
                &q.scales,
                &q.packed_bytes,
                &x,
                &mut out_scalar,
            )
            .unwrap();
            matmul_grouped_ternary_dispatch(
                rows,
                cols,
                group_size,
                &q.scales,
                &q.packed_bytes,
                &x,
                &mut out_simd,
            )
            .unwrap();

            for r in 0..rows {
                assert!(
                    (out_scalar[r] - out_simd[r]).abs() < 1e-4,
                    "shape=({rows},{cols},g={group_size}) row={r}: scalar={} simd={}",
                    out_scalar[r],
                    out_simd[r]
                );
            }
        }
    }

    /// LC-29: the 16-weight decode must give the SAME BITS as the previous 8-weight-only AVX2 loop, on random
    /// packed bytes (reserved 0b11 codes included), odd group sizes (unaligned group starts), tails and the
    /// last bytes of the buffer (the 4-byte read must never cross the row; Miri-free guard: exact-size Vecs).
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn grouped_avx2_16_wide_matches_scalar_bits() {
        if !std::arch::is_x86_feature_detected!("avx2") {
            return;
        }
        /// The kernel as it was before LC-29 (8 weights per step only), kept here as the bit reference.
        #[target_feature(enable = "avx2")]
        unsafe fn prev_8_wide(
            rows: usize,
            cols: usize,
            gs: usize,
            scales: &[f32],
            packed: &[u8],
            x: &[f32],
            out: &mut [f32],
        ) {
            use std::arch::x86_64::*;
            let (gpr, rb) = (cols.div_ceil(gs), cols.div_ceil(4));
            let shifts = _mm256_setr_epi32(0, 2, 4, 6, 8, 10, 12, 14);
            let (mask3, ones, twos) = (
                _mm256_set1_epi32(3),
                _mm256_set1_epi32(1),
                _mm256_set1_epi32(2),
            );
            let step = |rp: &[u8], c: usize, acc: &mut f32| {
                let code = (rp[c >> 2] >> ((c & 3) * 2)) & 0b11;
                if code == 0b01 {
                    *acc += x[c];
                } else if code == 0b10 {
                    *acc -= x[c];
                }
            };
            for r in 0..rows {
                let rp = &packed[r * rb..(r + 1) * rb];
                let mut row_acc = 0.0f32;
                for g in 0..gpr {
                    let alpha = scales[r * gpr + g];
                    if alpha == 0.0 {
                        continue;
                    }
                    let (cs, ce) = (g * gs, (g * gs + gs).min(cols));
                    let (mut c, mut sacc) = (cs, 0.0f32);
                    while c < ce && (c & 3) != 0 {
                        step(rp, c, &mut sacc);
                        c += 1;
                    }
                    let mut v = _mm256_setzero_ps();
                    while c + 8 <= ce {
                        let w = (rp[c >> 2] as u16 | ((rp[(c >> 2) + 1] as u16) << 8)) as i32;
                        let codes = _mm256_and_si256(
                            _mm256_srlv_epi32(_mm256_set1_epi32(w), shifts),
                            mask3,
                        );
                        let pm = _mm256_castsi256_ps(_mm256_cmpeq_epi32(codes, ones));
                        let nm = _mm256_castsi256_ps(_mm256_cmpeq_epi32(codes, twos));
                        let vx = _mm256_loadu_ps(x.as_ptr().add(c));
                        v = _mm256_add_ps(v, _mm256_and_ps(vx, pm));
                        v = _mm256_sub_ps(v, _mm256_and_ps(vx, nm));
                        c += 8;
                    }
                    let mut gacc = sacc + hsum256_ps(v);
                    while c < ce {
                        step(rp, c, &mut gacc);
                        c += 1;
                    }
                    row_acc += gacc * alpha;
                }
                out[r] = row_acc;
            }
        }
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for &(rows, cols, gs) in &[
            (3usize, 16usize, 16usize),
            (5, 17, 5),
            (4, 33, 13),
            (7, 64, 128),
            (9, 131, 32),
            (6, 1003, 128),
            (2, 4864, 128),
            (3, 896, 64),
        ] {
            let gpr = cols.div_ceil(gs);
            // SECURITY/test: exact-size buffers, so a read past the end would hit the allocation edge.
            let packed: Vec<u8> = (0..rows * cols.div_ceil(4)).map(|_| next() as u8).collect();
            let scales: Vec<f32> = (0..rows * gpr)
                .map(|i| {
                    if i % 7 == 3 {
                        0.0
                    } else {
                        (next() % 1000) as f32 * 1e-3 + 0.01
                    }
                })
                .collect();
            let x: Vec<f32> = (0..cols)
                .map(|_| (next() % 20_001) as f32 * 1e-4 - 1.0)
                .collect();
            let mut got = vec![0f32; rows];
            let mut want = vec![0f32; rows];
            matmul_grouped_ternary_dispatch(rows, cols, gs, &scales, &packed, &x, &mut got)
                .unwrap();
            // SAFETY: AVX2 detected above; all slices sized exactly as the kernel expects.
            unsafe { prev_8_wide(rows, cols, gs, &scales, &packed, &x, &mut want) };
            for r in 0..rows {
                assert_eq!(
                    got[r].to_bits(),
                    want[r].to_bits(),
                    "shape=({rows},{cols},g={gs}) row={r}: {} vs {}",
                    got[r],
                    want[r]
                );
            }
        }
    }

    #[test]
    fn test_grouped_ternary_reserved_0b11_parity() {
        // Fill packed bytes with 0xFF (all 0b11 reserved codes) -> must produce all zeros in SIMD & scalar
        let rows = 4;
        let cols = 32;
        let scales = vec![2.5f32; rows];
        let packed = vec![0xFFu8; rows * (cols / 4)];
        let x = vec![3.0f32; cols];
        let mut out_scalar = vec![99.0f32; rows];
        let mut out_simd = vec![99.0f32; rows];

        matmul_grouped_ternary_scalar(rows, cols, 32, &scales, &packed, &x, &mut out_scalar)
            .unwrap();
        matmul_grouped_ternary_dispatch(rows, cols, 32, &scales, &packed, &x, &mut out_simd)
            .unwrap();
        assert_eq!(out_scalar, vec![0.0; rows]);
        assert_eq!(out_simd, vec![0.0; rows]);
    }

    #[test]
    fn test_q8_0_and_f16_simd_vs_scalar_parity() {
        let rows = 9;
        let cols = 96;
        let x: Vec<f32> = (0..cols).map(|i| ((i as f32) * 0.19).cos()).collect();

        // Build Q8_0 data
        let blocks = cols / 32;
        let mut q8_data = Vec::with_capacity(rows * blocks * 34);
        for r in 0..rows {
            for b in 0..blocks {
                let scale = 0.05 * ((r + b + 1) as f32);
                q8_data.extend_from_slice(&f32_to_f16(scale).to_le_bytes());
                for j in 0..32 {
                    let q = (((r * 13 + b * 7 + j * 5) % 200) as i32 - 100) as i8;
                    q8_data.push(q as u8);
                }
            }
        }
        let mut q8_scalar = vec![0.0f32; rows];
        let mut q8_simd = vec![0.0f32; rows];
        matvec_q8_0_scalar(rows, cols, &q8_data, &x, &mut q8_scalar).unwrap();
        matvec_q8_0_dispatch(rows, cols, &q8_data, &x, &mut q8_simd).unwrap();
        for r in 0..rows {
            assert!((q8_scalar[r] - q8_simd[r]).abs() < 1e-4);
        }

        // Build F16 data
        let mut f16_data = Vec::with_capacity(rows * cols * 2);
        for r in 0..rows {
            for c in 0..cols {
                let w = (((r * 17 + c * 3) % 41) as f32 - 20.0) * 0.05;
                f16_data.extend_from_slice(&f32_to_f16(w).to_le_bytes());
            }
        }
        let mut f16_scalar = vec![0.0f32; rows];
        let mut f16_simd = vec![0.0f32; rows];
        matvec_f16_scalar(rows, cols, &f16_data, &x, &mut f16_scalar).unwrap();
        matvec_f16_dispatch(rows, cols, &f16_data, &x, &mut f16_simd).unwrap();
        for r in 0..rows {
            assert!((f16_scalar[r] - f16_simd[r]).abs() < 1e-4);
        }

        // Dot f32 parity
        let a: Vec<f32> = (0..77).map(|i| (i as f32 * 0.13).sin()).collect();
        let b: Vec<f32> = (0..77).map(|i| (i as f32 * 0.29).cos()).collect();
        assert!((dot_f32_scalar(&a, &b) - dot_f32_dispatch(&a, &b)).abs() < 1e-4);
    }
}
