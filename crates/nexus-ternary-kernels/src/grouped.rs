// =============================================================================
// File: crates/nexus-ternary-kernels/src/grouped.rs
// Purpose: Per-row / group-sized 1.58-bit Absmean ternary weight quantization
//          and zero-copy `memmap2`-compatible matrix-vector multiplication.
// Inputs/Outputs: Quantizes FP32 matrices into row-aligned 2-bit packed bytes
//                 plus per-group `f32` Absmean scales; executes matvec directly
//                 on borrowed scale & packed byte slices without heap copies.
// Trust Boundaries: Untrusted weight tensors and memory-mapped `.nexus` slices.
// Security Controls:
//   - NIST SP 800-53 SI-10 (Information Input Validation).
//   - NIST SP 800-218 PW.4 (Memory Safe Systems Programming).
//   - CWE-20 (Improper Input Validation): Reserved 2-bit code `0b11` maps to 0.
//   - CWE-125 / CWE-787: Strict bounds validation before indexing slices.
//   - CWE-190 (Integer Overflow): Checked arithmetic for scale & byte sizing.
//   - CWE-369 (Divide By Zero): Safe handling when a group's Absmean scale == 0.
// Dependencies: `serde`, `crate::simd`, `crate::{TernaryError, TernaryValue}`.
// =============================================================================

use crate::simd::{matmul_grouped_ternary_dispatch, matmul_grouped_ternary_scalar};
use crate::{TernaryError, TernaryValue};
use serde::{Deserialize, Serialize};

/// Grouped 1.58-bit ternary weight matrix with row-aligned 2-bit physical packing
/// and per-group `f32` Absmean scales.
///
/// Storage layout (designed for zero-copy `memmap2` execution):
/// - `groups_per_row = ceil(cols / group_size)`
/// - `scales`: `[rows * groups_per_row]` little-endian `f32` Absmean scale factors
/// - `row_packed_bytes = ceil(cols / 4)`
/// - `packed_bytes`: `[rows * row_packed_bytes]` row-aligned 2-bit packed weights
///   (`0b00 = 0`, `0b01 = +1`, `0b10 = -1`, `0b11 -> 0`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GroupedTernaryMatrix {
    /// Number of output rows.
    pub rows: usize,
    /// Number of input columns.
    pub cols: usize,
    /// Number of consecutive columns sharing one `f32` Absmean scale factor.
    pub group_size: usize,
    /// Flattened `[rows, groups_per_row]` Absmean scaling factors.
    pub scales: Vec<f32>,
    /// Row-aligned 2-bit packed ternary bytes (`rows * ceil(cols / 4)` bytes).
    pub packed_bytes: Vec<u8>,
}

impl GroupedTernaryMatrix {
    /// Quantizes a row-major FP32 matrix `[rows, cols]` using per-group Absmean scaling.
    ///
    /// If `group_size >= cols`, each row receives a single per-row Absmean scale.
    ///
    /// # Security
    /// - CWE-190: Checked arithmetic on `rows * cols`, scale count, and byte count.
    /// - CWE-369: Groups with `alpha == 0.0` emit zero weights without dividing by zero.
    pub fn quantize(
        rows: usize,
        cols: usize,
        group_size: usize,
        weights: &[f32],
    ) -> Result<Self, TernaryError> {
        if rows == 0 || cols == 0 || group_size == 0 {
            return Err(TernaryError::ZeroDimensions { rows, cols });
        }
        let expected_elems = rows
            .checked_mul(cols)
            .ok_or_else(|| TernaryError::CorruptData("Matrix dimensions overflow".into()))?;
        if weights.len() != expected_elems {
            return Err(TernaryError::WeightLengthMismatch {
                expected: expected_elems,
                found: weights.len(),
            });
        }

        let groups_per_row = cols.div_ceil(group_size);
        let total_scales = rows
            .checked_mul(groups_per_row)
            .ok_or_else(|| TernaryError::CorruptData("Scale array length overflow".into()))?;
        let row_packed_bytes = cols.div_ceil(4);
        let total_packed_bytes = rows
            .checked_mul(row_packed_bytes)
            .ok_or_else(|| TernaryError::CorruptData("Packed byte length overflow".into()))?;

        let mut scales = vec![0.0f32; total_scales];
        let mut packed_bytes = vec![0u8; total_packed_bytes];

        for r in 0..rows {
            let row_w = &weights[r * cols..(r + 1) * cols];
            let row_p = &mut packed_bytes[r * row_packed_bytes..(r + 1) * row_packed_bytes];

            for g in 0..groups_per_row {
                let c_start = g * group_size;
                let c_end = (c_start + group_size).min(cols);
                let g_len = c_end - c_start;

                let sum_abs: f64 = row_w[c_start..c_end]
                    .iter()
                    .map(|&v| if v.is_finite() { (v as f64).abs() } else { 0.0 })
                    .sum();
                let alpha = sum_abs / (g_len as f64);
                scales[r * groups_per_row + g] = alpha as f32;

                // SECURITY: Guard against divide-by-zero when all weights in group are zero (CWE-369).
                if alpha > 0.0 {
                    let inv_alpha = 1.0 / alpha;
                    for c in c_start..c_end {
                        let w = row_w[c];
                        let q = if w.is_finite() {
                            ((w as f64) * inv_alpha).round().clamp(-1.0, 1.0) as i8
                        } else {
                            0
                        };
                        let val = match q {
                            1 => TernaryValue::PosOne,
                            -1 => TernaryValue::NegOne,
                            _ => TernaryValue::Zero,
                        };
                        row_p[c >> 2] |= val.to_two_bit_code() << ((c & 3) * 2);
                    }
                }
            }
        }

        Ok(Self {
            rows,
            cols,
            group_size,
            scales,
            packed_bytes,
        })
    }

    /// Number of scale groups per matrix row.
    #[inline]
    pub fn groups_per_row(&self) -> usize {
        self.cols.div_ceil(self.group_size)
    }

    /// Number of 2-bit packed bytes per matrix row.
    #[inline]
    pub fn row_packed_bytes(&self) -> usize {
        self.cols.div_ceil(4)
    }

    /// Reconstructs the approximate FP32 matrix `[rows, cols]` from packed ternary weights and group scales.
    pub fn dequantize(&self) -> Vec<f32> {
        let mut out = vec![0.0f32; self.rows * self.cols];
        let groups_per_row = self.groups_per_row();
        let row_packed_bytes = self.row_packed_bytes();

        for r in 0..self.rows {
            let row_p = &self.packed_bytes[r * row_packed_bytes..(r + 1) * row_packed_bytes];
            for g in 0..groups_per_row {
                let alpha = self.scales[r * groups_per_row + g];
                let c_start = g * self.group_size;
                let c_end = (c_start + self.group_size).min(self.cols);
                for c in c_start..c_end {
                    let code = (row_p[c >> 2] >> ((c & 3) * 2)) & 0b11;
                    let tv = TernaryValue::from_two_bit_code(code);
                    out[r * self.cols + c] = (tv as i8 as f32) * alpha;
                }
            }
        }
        out
    }

    /// Serializes `[scales_le_f32_bytes || packed_bytes]` into a contiguous payload buffer
    /// suitable for `.nexus` v1 binary container storage.
    pub fn to_payload_bytes(&self) -> (Vec<u8>, u64) {
        let scales_byte_len = self.scales.len() * 4;
        let mut buf = Vec::with_capacity(scales_byte_len + self.packed_bytes.len());
        for &s in &self.scales {
            buf.extend_from_slice(&s.to_le_bytes());
        }
        buf.extend_from_slice(&self.packed_bytes);
        (buf, scales_byte_len as u64)
    }

    /// Computes matrix-vector product `out = W * x` using runtime SIMD dispatch.
    pub fn matmul(&self, x: &[f32], out: &mut [f32]) -> Result<(), TernaryError> {
        matmul_packed_slice(
            self.rows,
            self.cols,
            self.group_size,
            &self.scales,
            &self.packed_bytes,
            x,
            out,
        )
    }
}

/// Zero-copy grouped 1.58-bit ternary matrix-vector multiplication operating directly
/// on borrowed `scales: &[f32]` and `packed: &[u8]` slices (e.g., from `memmap2`).
///
/// Dispatches to AVX2 (x86_64) or NEON (aarch64) with exact scalar fallback.
///
/// # Security
/// Validates all dimensions and slice lengths prior to execution (`CWE-125`, `CWE-190`).
pub fn matmul_packed_slice(
    rows: usize,
    cols: usize,
    group_size: usize,
    scales: &[f32],
    packed: &[u8],
    x: &[f32],
    out: &mut [f32],
) -> Result<(), TernaryError> {
    matmul_grouped_ternary_dispatch(rows, cols, group_size, scales, packed, x, out)
}

/// Zero-copy grouped ternary matrix-vector multiplication accepting raw little-endian
/// `f32` scale bytes directly from a `memmap2` file slice.
///
/// If `scales_le_bytes` is 4-byte aligned on little-endian hosts, casts directly without
/// allocation via `bytemuck::try_cast_slice`; otherwise safely copies into aligned scales.
///
/// # Security
/// Validates exact byte lengths and alignment safely without UB (`CWE-125`, `CWE-704`).
pub fn matmul_packed_bytes(
    rows: usize,
    cols: usize,
    group_size: usize,
    scales_le_bytes: &[u8],
    packed: &[u8],
    x: &[f32],
    out: &mut [f32],
) -> Result<(), TernaryError> {
    if scales_le_bytes.len() & 3 != 0 {
        return Err(TernaryError::CorruptData(format!(
            "Ternary scale byte slice length ({}) is not a multiple of 4",
            scales_le_bytes.len()
        )));
    }
    #[cfg(target_endian = "little")]
    if let Ok(scales_f32) = bytemuck::try_cast_slice::<u8, f32>(scales_le_bytes) {
        return matmul_packed_slice(rows, cols, group_size, scales_f32, packed, x, out);
    }

    // The length check above ensures every chunk is complete, including on
    // unaligned buffers and big-endian hosts.
    let scales_f32: Vec<f32> = scales_le_bytes
        .chunks(4)
        .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    matmul_packed_slice(rows, cols, group_size, &scales_f32, packed, x, out)
}

/// Exact scalar reference implementation of [`matmul_packed_slice`] for verification.
pub fn matmul_packed_slice_scalar(
    rows: usize,
    cols: usize,
    group_size: usize,
    scales: &[f32],
    packed: &[u8],
    x: &[f32],
    out: &mut [f32],
) -> Result<(), TernaryError> {
    matmul_grouped_ternary_scalar(rows, cols, group_size, scales, packed, x, out)
}

/// Dequantizes raw grouped ternary bytes (`scales_le_bytes` + `packed`) into FP32 `[rows, cols]`.
///
/// # Security
/// Strict bounds checks prevent out-of-bounds reads on malformed binary payloads (`CWE-125`, `CWE-190`).
pub fn dequantize_grouped_bytes(
    rows: usize,
    cols: usize,
    group_size: usize,
    scales_le_bytes: &[u8],
    packed: &[u8],
) -> Result<Vec<f32>, TernaryError> {
    if rows == 0 || cols == 0 || group_size == 0 {
        return Err(TernaryError::ZeroDimensions { rows, cols });
    }
    let groups_per_row = cols.div_ceil(group_size);
    let expected_scales = rows
        .checked_mul(groups_per_row)
        .ok_or_else(|| TernaryError::CorruptData("Scale count overflow".into()))?;
    let expected_scale_bytes = expected_scales
        .checked_mul(4)
        .ok_or_else(|| TernaryError::CorruptData("Scale byte length overflow".into()))?;
    if scales_le_bytes.len() < expected_scale_bytes {
        return Err(TernaryError::PackedBytesMismatch {
            expected: expected_scale_bytes,
            found: scales_le_bytes.len(),
        });
    }
    let row_packed_bytes = cols.div_ceil(4);
    let expected_packed = rows
        .checked_mul(row_packed_bytes)
        .ok_or_else(|| TernaryError::CorruptData("Packed byte length overflow".into()))?;
    if packed.len() < expected_packed {
        return Err(TernaryError::PackedBytesMismatch {
            expected: expected_packed,
            found: packed.len(),
        });
    }

    let mut out = vec![0.0f32; rows * cols];
    for r in 0..rows {
        let row_p = &packed[r * row_packed_bytes..(r + 1) * row_packed_bytes];
        for g in 0..groups_per_row {
            let s_off = (r * groups_per_row + g) * 4;
            let alpha = f32::from_le_bytes([
                scales_le_bytes[s_off],
                scales_le_bytes[s_off + 1],
                scales_le_bytes[s_off + 2],
                scales_le_bytes[s_off + 3],
            ]);
            let c_start = g * group_size;
            let c_end = (c_start + group_size).min(cols);
            for c in c_start..c_end {
                let code = (row_p[c >> 2] >> ((c & 3) * 2)) & 0b11;
                let tv = TernaryValue::from_two_bit_code(code);
                out[r * cols + c] = (tv as i8 as f32) * alpha;
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_grouped_quantize_and_zero_copy_matmul_matches_dequantized_f32() {
        let rows = 6;
        let cols = 19;
        let group_size = 8;
        let weights: Vec<f32> = (0..rows * cols)
            .map(|i| ((i as f32) * 0.43).sin() * ((i / cols + 1) as f32))
            .collect();
        let x: Vec<f32> = (0..cols).map(|i| (i as f32) * 0.25 - 2.0).collect();

        let gm = GroupedTernaryMatrix::quantize(rows, cols, group_size, &weights).unwrap();
        let deq = gm.dequantize();

        let mut expected = vec![0.0f32; rows];
        for r in 0..rows {
            expected[r] = (0..cols).map(|c| deq[r * cols + c] * x[c]).sum();
        }

        let mut got = vec![0.0f32; rows];
        gm.matmul(&x, &mut got).unwrap();

        let (payload, scales_len) = gm.to_payload_bytes();
        let mut got_bytes = vec![0.0f32; rows];
        matmul_packed_bytes(
            rows,
            cols,
            group_size,
            &payload[..scales_len as usize],
            &payload[scales_len as usize..],
            &x,
            &mut got_bytes,
        )
        .unwrap();

        for r in 0..rows {
            assert!((expected[r] - got[r]).abs() < 1e-4);
            assert!((expected[r] - got_bytes[r]).abs() < 1e-4);
        }
    }

    #[test]
    fn test_packed_scale_bytes_unaligned_and_invalid_lengths() {
        let matrix =
            GroupedTernaryMatrix::quantize(2, 4, 4, &[1.0, -1.0, 0.0, 1.0, -2.0, 2.0, 0.0, 0.0])
                .unwrap();
        let x = [1.0, 2.0, 3.0, 4.0];
        let (payload, scale_len) = matrix.to_payload_bytes();
        let scale_len = scale_len as usize;
        let mut storage = vec![0u8; scale_len + 4];
        let offset = (0..4)
            .find(|&i| (storage.as_ptr() as usize + i) & 3 != 0)
            .unwrap();
        storage[offset..offset + scale_len].copy_from_slice(&payload[..scale_len]);
        let mut expected = [0.0; 2];
        let mut actual = [0.0; 2];
        matrix.matmul(&x, &mut expected).unwrap();
        matmul_packed_bytes(
            2,
            4,
            4,
            &storage[offset..offset + scale_len],
            &payload[scale_len..],
            &x,
            &mut actual,
        )
        .unwrap();
        assert_eq!(actual, expected);
        for len in [1, 2, 3, 5] {
            assert!(matches!(
                matmul_packed_bytes(
                    2,
                    4,
                    4,
                    &storage[offset..offset + len],
                    &payload[scale_len..],
                    &x,
                    &mut actual
                ),
                Err(TernaryError::CorruptData(_))
            ));
        }
    }

    #[test]
    fn test_grouped_all_zero_row_safe() {
        let weights = vec![0.0f32; 32];
        let x = vec![1.0f32; 8];
        let gm = GroupedTernaryMatrix::quantize(4, 8, 4, &weights).unwrap();
        let mut out = vec![1.0f32; 4];
        gm.matmul(&x, &mut out).unwrap();
        assert_eq!(out, vec![0.0f32; 4]);
    }
}
