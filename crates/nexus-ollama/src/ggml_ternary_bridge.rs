// =============================================================================
// File: crates/nexus-ollama/src/ggml_ternary_bridge.rs
// Security: NIST SP 800-53 SI-10, OWASP ASVS L2 V5.1, CWE-20, CWE-125, CWE-190.
// Purpose: Encoding size-class registry (`UNX-FMT-12`) and lossless bijective
//          ternary bridge (`UNX-FMT-13`) between upstream `ggml-org/llama.cpp`
//          ternary block types (`TQ1_0` id 34, `TQ2_0` id 35) and NEXUS native
//          `GroupedTernaryMatrix` (`Ternary2BitGrouped`, 128- or 256-column
//          groups).
// Inputs/Outputs:
//   - Inputs: Raw GGML `TQ1_0` / `TQ2_0` byte slices or `GroupedTernaryMatrix`
//     instances, plus matrix `[rows, cols]` dimensions.
//   - Outputs: Validated `GroupedTernaryMatrix` or GGML `TQ1_0`/`TQ2_0` byte
//     vectors paired with `BridgeFidelityReport` recording exactness, scale
//     rounding error, and bit-per-weight density.
// Trust Boundaries:
//   - Untrusted GGUF ternary tensor bytes (BitNet `b1.58`, TriLM, etc.) read
//     from external model files.
// Security Controls:
//   - NIST SP 800-53 SI-10 / CWE-20: Strict validation of reserved 2-bit code
//     `0b11` in `TQ2_0` (`strict_trit_range`), matrix alignment (`cols % 256 == 0`),
//     and finite IEEE-754 binary16 scale values (`NaN`/`Inf` rejected fail-closed).
//   - CWE-125 / CWE-190: Checked arithmetic on `rows * cols`, superblock counts,
//     and byte lengths prior to slice indexing or allocation.
//   - UNX-INV-09 / UNX-D15: Explicit `is_exact_lossless` boolean and measured
//     `max_scale_abs_error` so lossy `f32 -> f16` or mismatched sub-group scales
//     are never mislabelled as lossless.
// Attribution: the GGML block layouts and dequantization/quantization
//          algorithms here are reimplemented from ggml-org/llama.cpp
//          (https://github.com/ggml-org/llama.cpp), MIT License,
//          Copyright (c) 2023-2026 The ggml authors. See NOTICE and
//          third_party/licenses/llama.cpp-ggml-MIT.txt.
// Dependencies: `nexus_ternary_kernels::{GroupedTernaryMatrix, TernaryValue}`,
//               `serde`, `crate::error::{fmt_err, Error, Result}`,
//               `crate::quant::{f16_to_f32, f32_to_f16, GgmlType}`.
// =============================================================================

use nexus_ternary_kernels::{GroupedTernaryMatrix, TernaryValue};
use serde::{Deserialize, Serialize};

use crate::error::{fmt_err, Error, Result};
use crate::quant::{f16_to_f32, f32_to_f16, GgmlType};

/// Plain-language encoding size class (`UNX-FMT-12`, `BR-34`, `DR-32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EncodingSizeClass {
    /// Sub-2.2-bit ternary / extreme low-bit (`TQ1_0`, `TQ2_0`, `Ternary2BitGrouped`, `IQ1_*`, `IQ2_*`).
    SmallSub2Bit,
    /// 3-bit to 4-bit compact integer/K-quant (`Q3_K`, `Q4_0`, `Q4_1`, `Q4_K`, `IQ3_*`, `IQ4_*`).
    Small4Bit,
    /// 5-bit to 6-bit balanced K-quant (`Q5_0`, `Q5_1`, `Q5_K`, `Q6_K`).
    Balanced5To6Bit,
    /// 8-bit near-lossless (`Q8_0`, `Q8_1`, `Q8_K`, `I8`).
    Large8Bit,
    /// 16-bit half/brain float (`F16`, `BF16`, `I16`).
    Full16Bit,
    /// 32-bit / 64-bit full precision (`F32`, `F64`, `I32`, `I64`).
    Full32BitPlus,
    /// Unrecognized foreign codec stored bit-for-bit via passthrough (`UNX-FMT-12`).
    PassthroughForeign,
}

impl EncodingSizeClass {
    /// Human-readable desktop label (`DR-32`).
    pub const fn label(self) -> &'static str {
        match self {
            Self::SmallSub2Bit => "ultra-compact (~1.6-2.2 bits/weight)",
            Self::Small4Bit => "small (~3-4.5 bits/weight)",
            Self::Balanced5To6Bit => "balanced (~5-6.6 bits/weight)",
            Self::Large8Bit => "high-fidelity 8-bit (~8.5 bits/weight)",
            Self::Full16Bit => "half-precision 16-bit (16 bits/weight)",
            Self::Full32BitPlus => "full-precision (32+ bits/weight)",
            Self::PassthroughForeign => "foreign passthrough (stored bit-for-bit)",
        }
    }
}

/// Metadata entry for a named tensor encoding (`UNX-FMT-12`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EncodingDescriptor {
    /// Canonical codec identifier (e.g. `"TQ1_0"`, `"TQ2_0"`, `"nexus:ternary-2bit-grouped"`).
    pub codec: String,
    /// Plain size class (`UNX-FMT-12`).
    pub size_class: EncodingSizeClass,
    /// Effective bits per weight (`None` when opaque/foreign).
    pub bits_per_weight: Option<f32>,
    /// True when NEXUS native kernels execute this layout directly without an external backend.
    pub native_executable: bool,
    /// True when stored unchanged bit-for-bit in `.nxm` v2.1 passthrough blobs.
    pub passthrough_bit_exact: bool,
}

/// Classifies a canonical codec string under the `UNX-FMT-12` encoding registry.
pub fn describe_encoding(codec: &str) -> EncodingDescriptor {
    let trimmed = codec.trim();
    if trimmed.eq_ignore_ascii_case("nexus:ternary-2bit-grouped")
        || trimmed.eq_ignore_ascii_case("Ternary2BitGrouped")
        || trimmed.eq_ignore_ascii_case("1.58-bit-ternary")
    {
        return EncodingDescriptor {
            codec: "nexus:ternary-2bit-grouped".to_string(),
            size_class: EncodingSizeClass::SmallSub2Bit,
            bits_per_weight: Some(2.25),
            native_executable: true,
            passthrough_bit_exact: false,
        };
    }
    if let Some(ggml) = GgmlType::from_name(&trimmed.to_ascii_uppercase()) {
        let (elems, bytes) = ggml.block();
        let bpw = (bytes as f32 * 8.0) / (elems as f32);
        let size_class = match ggml {
            GgmlType::TQ1_0
            | GgmlType::TQ2_0
            | GgmlType::IQ1_S
            | GgmlType::IQ1_M
            | GgmlType::IQ2_XXS
            | GgmlType::IQ2_XS
            | GgmlType::IQ2_S
            | GgmlType::Q2_K => EncodingSizeClass::SmallSub2Bit,
            GgmlType::Q3_K
            | GgmlType::IQ3_XXS
            | GgmlType::IQ3_S
            | GgmlType::Q4_0
            | GgmlType::Q4_1
            | GgmlType::Q4_K
            | GgmlType::IQ4_NL
            | GgmlType::IQ4_XS
            | GgmlType::MXFP4 => EncodingSizeClass::Small4Bit,
            GgmlType::Q5_0 | GgmlType::Q5_1 | GgmlType::Q5_K | GgmlType::Q6_K => {
                EncodingSizeClass::Balanced5To6Bit
            }
            GgmlType::Q8_0 | GgmlType::Q8_1 | GgmlType::Q8_K | GgmlType::I8 => {
                EncodingSizeClass::Large8Bit
            }
            GgmlType::F16 | GgmlType::BF16 | GgmlType::I16 => EncodingSizeClass::Full16Bit,
            GgmlType::F32 | GgmlType::F64 | GgmlType::I32 | GgmlType::I64 => {
                EncodingSizeClass::Full32BitPlus
            }
        };
        let native_executable = matches!(
            ggml,
            GgmlType::F32 | GgmlType::F16 | GgmlType::Q8_0 | GgmlType::Q4_0
        );
        return EncodingDescriptor {
            codec: ggml.name().to_string(),
            size_class,
            bits_per_weight: Some(bpw),
            native_executable,
            passthrough_bit_exact: true,
        };
    }
    EncodingDescriptor {
        codec: trimmed.to_string(),
        size_class: EncodingSizeClass::PassthroughForeign,
        bits_per_weight: None,
        native_executable: false,
        passthrough_bit_exact: true,
    }
}

/// Every named codec a `.nxm` v2.1 container can declare (`UNX-FMT-12`): the
/// NEXUS native ternary encoding plus each classified GGML layout, each with
/// its size class and passthrough rule. A foreign name not listed here
/// classifies as `PassthroughForeign` through `describe_encoding` and is
/// stored bit-for-bit.
pub fn encoding_registry() -> Vec<EncodingDescriptor> {
    let mut out = vec![describe_encoding("nexus:ternary-2bit-grouped")];
    for t in crate::quant::ALL_TYPES {
        out.push(describe_encoding(t.name()));
    }
    out
}

/// Measured fidelity report for a `GGML <-> NEXUS` ternary transcode (`UNX-FMT-13`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BridgeFidelityReport {
    /// Source codec name.
    pub source_codec: String,
    /// Target codec name.
    pub target_codec: String,
    /// Matrix row count.
    pub rows: usize,
    /// Matrix column count.
    pub cols: usize,
    /// Target NEXUS group size (`128` or `256`).
    pub nexus_group_size: usize,
    /// True iff every trit and every scale survived with zero numerical change (`0.0` error).
    pub is_exact_lossless: bool,
    /// Maximum absolute difference across all superblock/group scales (`0.0` when exact).
    pub max_scale_abs_error: f32,
    /// Source payload size in bytes.
    pub source_bytes: usize,
    /// Target payload size in bytes (packed trits + scale table).
    pub target_bytes: usize,
}

fn checked_superblocks(rows: usize, cols: usize) -> Result<usize> {
    if rows == 0 || cols == 0 {
        return fmt_err("ternary bridge requires non-zero matrix dimensions");
    }
    if !cols.is_multiple_of(256) {
        return fmt_err(format!(
            "GGML ternary superblocks require cols ({cols}) to be a multiple of 256"
        ));
    }
    rows.checked_mul(cols / 256)
        .ok_or_else(|| Error::Format("ternary superblock count overflow".into()))
}

#[inline]
fn trit_to_nexus_code(trit: i8) -> Result<u8> {
    match trit {
        0 => Ok(TernaryValue::Zero.to_two_bit_code()),
        1 => Ok(TernaryValue::PosOne.to_two_bit_code()),
        -1 => Ok(TernaryValue::NegOne.to_two_bit_code()),
        other => fmt_err(format!(
            "out-of-range GGML trit value {other} (expected -1, 0, +1)"
        )),
    }
}

#[allow(clippy::needless_range_loop)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
/// Unpacks 256 trits `{-1, 0, +1}` and the `f32` scale from one 54-byte `TQ1_0` block.
fn unpack_tq1_0_block(block: &[u8; 54]) -> Result<([i8; 256], f32)> {
    const POW3: [u8; 5] = [1, 3, 9, 27, 81];
    let d = f16_to_f32(u16::from_le_bytes([block[52], block[53]]));
    if !d.is_finite() {
        return fmt_err("non-finite f16 scale in TQ1_0 block");
    }
    let mut trits = [0i8; 256];
    let mut idx = 0usize;
    for n in 0..5 {
        for m in 0..32 {
            let q = block[m].wrapping_mul(POW3[n]);
            let xi = (((q as u16) * 3) >> 8) as i8;
            trits[idx] = xi - 1;
            idx += 1;
        }
    }
    for n in 0..5 {
        for m in 0..16 {
            let q = block[32 + m].wrapping_mul(POW3[n]);
            let xi = (((q as u16) * 3) >> 8) as i8;
            trits[idx] = xi - 1;
            idx += 1;
        }
    }
    for n in 0..4 {
        for j in 0..4 {
            let q = block[48 + j].wrapping_mul(POW3[n]);
            let xi = (((q as u16) * 3) >> 8) as i8;
            trits[idx] = xi - 1;
            idx += 1;
        }
    }
    Ok((trits, d))
}

/// Unpacks 256 trits `{-1, 0, +1}` and the `f32` scale from one 66-byte `TQ2_0` block.
///
/// # Security
/// Rejects reserved 2-bit code `0b11` (`xi == 3`, which would decode to `+2` in GGML)
/// so untrusted files cannot inject non-ternary values (`CWE-20`).
fn unpack_tq2_0_block(block: &[u8; 66]) -> Result<([i8; 256], f32)> {
    let d = f16_to_f32(u16::from_le_bytes([block[64], block[65]]));
    if !d.is_finite() {
        return fmt_err("non-finite f16 scale in TQ2_0 block");
    }
    let mut trits = [0i8; 256];
    let mut idx = 0usize;
    for half in 0..2 {
        let base = half * 32;
        for l in 0..4 {
            for m in 0..32 {
                let xi = (block[base + m] >> (l * 2)) & 3;
                if xi == 3 {
                    return fmt_err("invalid reserved trit code 0b11 in TQ2_0 block");
                }
                trits[idx] = (xi as i8) - 1;
                idx += 1;
            }
        }
    }
    Ok((trits, d))
}

/// Losslessly transcodes a GGML `TQ1_0` or `TQ2_0` byte buffer (`[rows, cols]`) into a
/// NEXUS [`GroupedTernaryMatrix`] with `group_size` (`128` or `256`) (`UNX-FMT-13`).
///
/// Every trit `{-1, 0, +1}` and every `f16` superblock scale is preserved bit-for-bit
/// without intermediate FP32 re-quantization. When `nexus_group_size == 128` (NEXUS's
/// default SIMD/WGPU group size), each 256-weight GGML superblock scale is duplicated
/// across its two constituent 128-weight groups so `dequantize()` is bit-identical to
/// `llama.cpp` `dequantize_row_tq1_0` / `dequantize_row_tq2_0`.
pub fn transcode_ggml_ternary_to_nexus(
    ty: GgmlType,
    data: &[u8],
    rows: usize,
    cols: usize,
    nexus_group_size: usize,
) -> Result<(GroupedTernaryMatrix, BridgeFidelityReport)> {
    if !matches!(ty, GgmlType::TQ1_0 | GgmlType::TQ2_0) {
        return Err(Error::Unsupported(format!(
            "transcode_ggml_ternary_to_nexus expects TQ1_0 or TQ2_0, got {}",
            ty.name()
        )));
    }
    if nexus_group_size != 128 && nexus_group_size != 256 {
        return fmt_err(format!(
            "lossless GGML ternary bridge requires nexus_group_size 128 or 256, got {nexus_group_size}"
        ));
    }
    let total_superblocks = checked_superblocks(rows, cols)?;
    let (_, block_bytes) = ty.block();
    let expected_bytes = total_superblocks
        .checked_mul(block_bytes)
        .ok_or_else(|| Error::Format("GGML ternary byte size overflow".into()))?;
    if data.len() != expected_bytes {
        return fmt_err(format!(
            "{} buffer length mismatch: expected {expected_bytes} bytes for [{rows}, {cols}], got {}",
            ty.name(),
            data.len()
        ));
    }

    let superblocks_per_row = cols / 256;
    let groups_per_row = cols / nexus_group_size;
    let row_packed_bytes = cols / 4;
    let mut scales = Vec::with_capacity(rows * groups_per_row);
    let mut packed_bytes = vec![0u8; rows * row_packed_bytes];

    for r in 0..rows {
        let row_out = &mut packed_bytes[r * row_packed_bytes..(r + 1) * row_packed_bytes];
        for sb in 0..superblocks_per_row {
            let blk_idx = r * superblocks_per_row + sb;
            let raw = &data[blk_idx * block_bytes..(blk_idx + 1) * block_bytes];
            let (trits, scale) = match ty {
                GgmlType::TQ1_0 => {
                    let arr: &[u8; 54] = raw.try_into().unwrap();
                    unpack_tq1_0_block(arr)?
                }
                GgmlType::TQ2_0 => {
                    let arr: &[u8; 66] = raw.try_into().unwrap();
                    unpack_tq2_0_block(arr)?
                }
                _ => unreachable!(),
            };
            if nexus_group_size == 128 {
                scales.push(scale);
                scales.push(scale);
            } else {
                scales.push(scale);
            }
            let col_base = sb * 256;
            for (offset, &trit) in trits.iter().enumerate() {
                let code = trit_to_nexus_code(trit)?;
                let c = col_base + offset;
                row_out[c >> 2] |= code << ((c & 3) * 2);
            }
        }
    }

    let target_bytes = packed_bytes.len() + scales.len() * 4;
    let matrix = GroupedTernaryMatrix {
        rows,
        cols,
        group_size: nexus_group_size,
        scales,
        packed_bytes,
    };
    let report = BridgeFidelityReport {
        source_codec: ty.name().to_string(),
        target_codec: "nexus:ternary-2bit-grouped".to_string(),
        rows,
        cols,
        nexus_group_size,
        is_exact_lossless: true,
        max_scale_abs_error: 0.0,
        source_bytes: data.len(),
        target_bytes,
    };
    Ok((matrix, report))
}

fn pack_trits_tq1_0(trits: &[i8; 256], d_f16: u16, out: &mut Vec<u8>) {
    for m in 0..32 {
        let mut q = 0u8;
        for n in 0..5 {
            let xi = (trits[m + n * 32] + 1) as u8;
            q = q.wrapping_mul(3).wrapping_add(xi);
        }
        out.push(((q as u16) * 256).div_ceil(243) as u8);
    }
    for m in 0..16 {
        let mut q = 0u8;
        for n in 0..5 {
            let xi = (trits[160 + m + n * 16] + 1) as u8;
            q = q.wrapping_mul(3).wrapping_add(xi);
        }
        out.push(((q as u16) * 256).div_ceil(243) as u8);
    }
    for j in 0..4 {
        let mut q = 0u8;
        for m in 0..4 {
            let xi = (trits[240 + j + m * 4] + 1) as u8;
            q = q.wrapping_mul(3).wrapping_add(xi);
        }
        q = q.wrapping_mul(3);
        out.push(((q as u16) * 256).div_ceil(243) as u8);
    }
    out.extend_from_slice(&d_f16.to_le_bytes());
}

fn pack_trits_tq2_0(trits: &[i8; 256], d_f16: u16, out: &mut Vec<u8>) {
    for half in 0..2 {
        let base = half * 128;
        for m in 0..32 {
            let mut q = 0u8;
            for n in 0..4 {
                let xi = ((trits[base + m + n * 32] + 1) as u8) & 3;
                q |= xi << (2 * n);
            }
            out.push(q);
        }
    }
    out.extend_from_slice(&d_f16.to_le_bytes());
}

/// Transcodes a NEXUS [`GroupedTernaryMatrix`] (`group_size` `128` or `256`) into
/// GGML `TQ1_0` or `TQ2_0` blocks (`UNX-FMT-13`).
///
/// If `require_lossless` is `true`, refuses matrices whose 128-element sub-groups
/// within a 256-element superblock carry distinct scales or whose `f32` scale is not
/// exactly representable in IEEE-754 binary16. When `require_lossless` is `false`,
/// averages the sub-group pair and records `max_scale_abs_error` honestly.
pub fn transcode_nexus_to_ggml_ternary(
    matrix: &GroupedTernaryMatrix,
    target_ty: GgmlType,
    require_lossless: bool,
) -> Result<(Vec<u8>, BridgeFidelityReport)> {
    if !matches!(target_ty, GgmlType::TQ1_0 | GgmlType::TQ2_0) {
        return Err(Error::Unsupported(format!(
            "transcode_nexus_to_ggml_ternary expects TQ1_0 or TQ2_0, got {}",
            target_ty.name()
        )));
    }
    if matrix.group_size != 128 && matrix.group_size != 256 {
        return fmt_err(format!(
            "transcode_nexus_to_ggml_ternary requires group_size 128 or 256, got {}",
            matrix.group_size
        ));
    }
    let total_superblocks = checked_superblocks(matrix.rows, matrix.cols)?;
    let groups_per_row = matrix.groups_per_row();
    let row_packed_bytes = matrix.row_packed_bytes();
    if matrix.scales.len() != matrix.rows * groups_per_row {
        return fmt_err("GroupedTernaryMatrix scales length mismatch");
    }
    if matrix.packed_bytes.len() != matrix.rows * row_packed_bytes {
        return fmt_err("GroupedTernaryMatrix packed_bytes length mismatch");
    }

    let (_, block_bytes) = target_ty.block();
    let mut out = Vec::with_capacity(total_superblocks * block_bytes);
    let superblocks_per_row = matrix.cols / 256;
    let mut max_scale_abs_error = 0.0f32;
    let mut exact = true;

    for r in 0..matrix.rows {
        let row_in = &matrix.packed_bytes[r * row_packed_bytes..(r + 1) * row_packed_bytes];
        for sb in 0..superblocks_per_row {
            let merged_scale = if matrix.group_size == 256 {
                matrix.scales[r * groups_per_row + sb]
            } else {
                let s0 = matrix.scales[r * groups_per_row + sb * 2];
                let s1 = matrix.scales[r * groups_per_row + sb * 2 + 1];
                if s0.to_bits() != s1.to_bits() {
                    if require_lossless {
                        return fmt_err(format!(
                            "lossless TQ export refused at row {r} superblock {sb}: distinct 128-group scales ({s0} != {s1})"
                        ));
                    }
                    exact = false;
                }
                0.5 * (s0 + s1)
            };
            if !merged_scale.is_finite() || merged_scale < 0.0 {
                return fmt_err("GroupedTernaryMatrix contains negative or non-finite scale");
            }
            let d_f16 = f32_to_f16(merged_scale);
            let roundtrip_scale = f16_to_f32(d_f16);
            if matrix.group_size == 256 {
                let err = (merged_scale - roundtrip_scale).abs();
                if err > 0.0 {
                    if require_lossless {
                        return fmt_err(format!(
                            "lossless TQ export refused: scale {merged_scale} is not exact in IEEE-754 f16"
                        ));
                    }
                    exact = false;
                    max_scale_abs_error = max_scale_abs_error.max(err);
                }
            } else {
                let s0 = matrix.scales[r * groups_per_row + sb * 2];
                let s1 = matrix.scales[r * groups_per_row + sb * 2 + 1];
                let err = (s0 - roundtrip_scale)
                    .abs()
                    .max((s1 - roundtrip_scale).abs());
                if err > 0.0 {
                    if require_lossless {
                        return fmt_err(format!(
                            "lossless TQ export refused: scale rounding error {err} > 0"
                        ));
                    }
                    exact = false;
                    max_scale_abs_error = max_scale_abs_error.max(err);
                }
            }

            let mut trits = [0i8; 256];
            let col_base = sb * 256;
            for (offset, slot) in trits.iter_mut().enumerate() {
                let c = col_base + offset;
                let code = (row_in[c >> 2] >> ((c & 3) * 2)) & 0b11;
                *slot = TernaryValue::from_two_bit_code(code) as i8;
            }
            match target_ty {
                GgmlType::TQ1_0 => pack_trits_tq1_0(&trits, d_f16, &mut out),
                GgmlType::TQ2_0 => pack_trits_tq2_0(&trits, d_f16, &mut out),
                _ => unreachable!(),
            }
        }
    }

    let source_bytes = matrix.packed_bytes.len() + matrix.scales.len() * 4;
    let report = BridgeFidelityReport {
        source_codec: "nexus:ternary-2bit-grouped".to_string(),
        target_codec: target_ty.name().to_string(),
        rows: matrix.rows,
        cols: matrix.cols,
        nexus_group_size: matrix.group_size,
        is_exact_lossless: exact,
        max_scale_abs_error,
        source_bytes,
        target_bytes: out.len(),
    };
    Ok((out, report))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quant::{dequantize, quantize_tq1_0, quantize_tq2_0};

    #[test]
    fn encoding_registry_maps_all_size_classes_and_passthrough_foreign() {
        let tq1 = describe_encoding("TQ1_0");
        assert_eq!(tq1.size_class, EncodingSizeClass::SmallSub2Bit);
        assert!((tq1.bits_per_weight.unwrap() - 1.6875).abs() < 1e-5);
        assert!(tq1.passthrough_bit_exact);

        let nx = describe_encoding("Ternary2BitGrouped");
        assert_eq!(nx.codec, "nexus:ternary-2bit-grouped");
        assert!(nx.native_executable);

        let foreign = describe_encoding("exl2:4.25bpw");
        assert_eq!(foreign.size_class, EncodingSizeClass::PassthroughForeign);
        assert!(foreign.passthrough_bit_exact);
        assert!(!foreign.native_executable);
    }

    #[test]
    fn tq1_0_and_tq2_0_roundtrip_through_nexus_grouped_matrix_bit_exact() {
        let rows = 2;
        let cols = 512;
        let mut weights = vec![0.0f32; rows * cols];
        for r in 0..rows {
            let scale = if r == 0 { 0.75f32 } else { 0.375f32 };
            for c in 0..cols {
                let trit = ((r * 13 + c * 7 + 5) % 3) as i32 - 1;
                weights[r * cols + c] = (trit as f32) * scale;
            }
        }
        for ty in [GgmlType::TQ1_0, GgmlType::TQ2_0] {
            let raw = match ty {
                GgmlType::TQ1_0 => quantize_tq1_0(&weights).unwrap(),
                GgmlType::TQ2_0 => quantize_tq2_0(&weights).unwrap(),
                _ => unreachable!(),
            };
            let (nx_mat, rep_in) =
                transcode_ggml_ternary_to_nexus(ty, &raw, rows, cols, 128).unwrap();
            assert!(rep_in.is_exact_lossless);
            assert_eq!(rep_in.max_scale_abs_error, 0.0);
            assert_eq!(
                nx_mat.dequantize(),
                dequantize(ty, &raw, rows * cols).unwrap()
            );

            let (roundtrip_raw, rep_out) =
                transcode_nexus_to_ggml_ternary(&nx_mat, ty, true).unwrap();
            assert!(rep_out.is_exact_lossless);
            assert_eq!(roundtrip_raw, raw);
        }
    }

    #[test]
    fn tq2_0_rejects_reserved_trit_code_0b11() {
        let mut bad = [0u8; 66];
        bad[0] = 0b0000_0011; // reserved xi == 3
        bad[64..66].copy_from_slice(&f32_to_f16(1.0).to_le_bytes());
        assert!(transcode_ggml_ternary_to_nexus(GgmlType::TQ2_0, &bad, 1, 256, 128).is_err());
    }

    #[test]
    fn distinct_128_subgroup_scales_refused_in_strict_mode_and_measured_in_relaxed_mode() {
        let mut mat = GroupedTernaryMatrix {
            rows: 1,
            cols: 256,
            group_size: 128,
            scales: vec![0.5, 1.0],
            packed_bytes: vec![0b0101_0101; 64],
        };
        assert!(transcode_nexus_to_ggml_ternary(&mat, GgmlType::TQ1_0, true).is_err());
        let (_, rep) = transcode_nexus_to_ggml_ternary(&mat, GgmlType::TQ1_0, false).unwrap();
        assert!(!rep.is_exact_lossless);
        assert!((rep.max_scale_abs_error - 0.25).abs() < 1e-6);

        mat.scales = vec![0.5, 0.5];
        let (_, rep_ok) = transcode_nexus_to_ggml_ternary(&mat, GgmlType::TQ1_0, true).unwrap();
        assert!(rep_ok.is_exact_lossless);
    }
}
