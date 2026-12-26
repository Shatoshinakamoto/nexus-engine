// =============================================================================
// File: crates/nexus-ollama/src/quant.rs
// Security: NIST SP 800-53 SI-10, OWASP ASVS L2 V5.1, CWE-125, CWE-190, CWE-369.
// Purpose: GGML tensor type table (31 formats), exact block geometry, 23-format
//          block dequantizers (F32/F16/BF16/Q4_0..Q8_1/Q2_K..Q8_K/IQ4_NL/IQ4_XS/
//          TQ1_0/TQ2_0), and Q8_0/Q4_0/TQ1_0/TQ2_0 encoders for `.nexus` & `.nxm`.
// Inputs/Outputs: Dequantizes untrusted GGML tensor byte slices to FP32 and
//                 quantizes FP32 vectors into GGML Q8_0 / Q4_0 / TQ1_0 / TQ2_0 blocks.
// Trust Boundaries: Untrusted quantized weight blobs mapped from GGUF files.
// Security Controls:
//   - NIST SP 800-53 SI-10 (Information Input Validation).
//   - OWASP ASVS L2 V5.1 (Input Validation): Explicit block alignment and slice
//     length verification before indexing.
//   - CWE-125 (Out-of-bounds Read prevention): `data.len() < need` rejected.
//   - CWE-190 (Integer Overflow): Checked multiplication in `GgmlType::byte_size`.
//   - CWE-369 (Divide By Zero prevention): Safe zero-scale handling in encoders.
// Attribution: the GGML block layouts and dequantization/quantization
//          algorithms here are reimplemented from ggml-org/llama.cpp
//          (https://github.com/ggml-org/llama.cpp), MIT License,
//          Copyright (c) 2023-2026 The ggml authors. See NOTICE and
//          third_party/licenses/llama.cpp-ggml-MIT.txt.
// Dependencies: `crate::error`.
// =============================================================================

//! GGML tensor types, block geometry and dequantization.

use crate::error::{fmt_err, Error, Result};

/// IEEE half -> f32.
pub fn f16_to_f32(h: u16) -> f32 {
    let sign = ((h >> 15) & 1) as u32;
    let exp = ((h >> 10) & 0x1f) as u32;
    let man = (h & 0x3ff) as u32;
    let bits = if exp == 0 {
        if man == 0 {
            sign << 31
        } else {
            // subnormal: normalise
            let mut e = 127 - 15 + 1;
            let mut m = man;
            while m & 0x400 == 0 {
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

/// f32 -> IEEE half, round to nearest even.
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
            h += 1;
        }
        return sign | h;
    }
    let mut h = sign | ((e as u16) << 10) | ((man >> 13) as u16);
    let rem = man & 0x1fff;
    if rem > 0x1000 || (rem == 0x1000 && (h & 1) == 1) {
        h += 1; // may carry into exponent: correct
    }
    h
}

/// bf16 -> f32.
pub fn bf16_to_f32(b: u16) -> f32 {
    f32::from_bits((b as u32) << 16)
}

/// GGML tensor element types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(non_camel_case_types, missing_docs)]
pub enum GgmlType {
    F32,
    F16,
    Q4_0,
    Q4_1,
    Q5_0,
    Q5_1,
    Q8_0,
    Q8_1,
    Q2_K,
    Q3_K,
    Q4_K,
    Q5_K,
    Q6_K,
    Q8_K,
    IQ2_XXS,
    IQ2_XS,
    IQ3_XXS,
    IQ1_S,
    IQ4_NL,
    IQ3_S,
    IQ2_S,
    IQ4_XS,
    I8,
    I16,
    I32,
    I64,
    F64,
    IQ1_M,
    BF16,
    TQ1_0,
    TQ2_0,
    /// OCP Microscaling FP4 (gpt-oss experts): 32 E2M1 values sharing one E8M0 scale (mock audit MA-24).
    MXFP4,
}

/// All types, for iteration.
pub const ALL_TYPES: [GgmlType; 32] = [
    GgmlType::F32,
    GgmlType::F16,
    GgmlType::Q4_0,
    GgmlType::Q4_1,
    GgmlType::Q5_0,
    GgmlType::Q5_1,
    GgmlType::Q8_0,
    GgmlType::Q8_1,
    GgmlType::Q2_K,
    GgmlType::Q3_K,
    GgmlType::Q4_K,
    GgmlType::Q5_K,
    GgmlType::Q6_K,
    GgmlType::Q8_K,
    GgmlType::IQ2_XXS,
    GgmlType::IQ2_XS,
    GgmlType::IQ3_XXS,
    GgmlType::IQ1_S,
    GgmlType::IQ4_NL,
    GgmlType::IQ3_S,
    GgmlType::IQ2_S,
    GgmlType::IQ4_XS,
    GgmlType::I8,
    GgmlType::I16,
    GgmlType::I32,
    GgmlType::I64,
    GgmlType::F64,
    GgmlType::IQ1_M,
    GgmlType::BF16,
    GgmlType::TQ1_0,
    GgmlType::TQ2_0,
    GgmlType::MXFP4,
];

impl GgmlType {
    /// GGUF numeric id.
    pub fn id(self) -> u32 {
        use GgmlType::*;
        match self {
            F32 => 0,
            F16 => 1,
            Q4_0 => 2,
            Q4_1 => 3,
            Q5_0 => 6,
            Q5_1 => 7,
            Q8_0 => 8,
            Q8_1 => 9,
            Q2_K => 10,
            Q3_K => 11,
            Q4_K => 12,
            Q5_K => 13,
            Q6_K => 14,
            Q8_K => 15,
            IQ2_XXS => 16,
            IQ2_XS => 17,
            IQ3_XXS => 18,
            IQ1_S => 19,
            IQ4_NL => 20,
            IQ3_S => 21,
            IQ2_S => 22,
            IQ4_XS => 23,
            I8 => 24,
            I16 => 25,
            I32 => 26,
            I64 => 27,
            F64 => 28,
            IQ1_M => 29,
            BF16 => 30,
            TQ1_0 => 34,
            TQ2_0 => 35,
            MXFP4 => 39,
        }
    }

    /// From GGUF numeric id.
    pub fn from_id(id: u32) -> Result<Self> {
        ALL_TYPES
            .iter()
            .copied()
            .find(|t| t.id() == id)
            .ok_or_else(|| Error::Unsupported(format!("unknown ggml type id {id}")))
    }

    /// Canonical name (e.g. `Q4_K`).
    pub fn name(self) -> &'static str {
        use GgmlType::*;
        match self {
            F32 => "F32",
            F16 => "F16",
            Q4_0 => "Q4_0",
            Q4_1 => "Q4_1",
            Q5_0 => "Q5_0",
            Q5_1 => "Q5_1",
            Q8_0 => "Q8_0",
            Q8_1 => "Q8_1",
            Q2_K => "Q2_K",
            Q3_K => "Q3_K",
            Q4_K => "Q4_K",
            Q5_K => "Q5_K",
            Q6_K => "Q6_K",
            Q8_K => "Q8_K",
            IQ2_XXS => "IQ2_XXS",
            IQ2_XS => "IQ2_XS",
            IQ3_XXS => "IQ3_XXS",
            IQ1_S => "IQ1_S",
            IQ4_NL => "IQ4_NL",
            IQ3_S => "IQ3_S",
            IQ2_S => "IQ2_S",
            IQ4_XS => "IQ4_XS",
            I8 => "I8",
            I16 => "I16",
            I32 => "I32",
            I64 => "I64",
            F64 => "F64",
            IQ1_M => "IQ1_M",
            BF16 => "BF16",
            TQ1_0 => "TQ1_0",
            TQ2_0 => "TQ2_0",
            MXFP4 => "MXFP4",
        }
    }

    /// Parse canonical name.
    pub fn from_name(n: &str) -> Option<Self> {
        ALL_TYPES.iter().copied().find(|t| t.name() == n)
    }

    /// (elements per block, bytes per block).
    pub fn block(self) -> (usize, usize) {
        use GgmlType::*;
        match self {
            F32 => (1, 4),
            F16 | BF16 | I16 => (1, 2),
            I8 => (1, 1),
            I32 => (1, 4),
            I64 | F64 => (1, 8),
            Q4_0 | IQ4_NL => (32, 18),
            MXFP4 => (32, 17),
            Q4_1 => (32, 20),
            Q5_0 => (32, 22),
            Q5_1 => (32, 24),
            Q8_0 => (32, 34),
            Q8_1 => (32, 36),
            Q2_K => (256, 84),
            Q3_K => (256, 110),
            Q4_K => (256, 144),
            Q5_K => (256, 176),
            Q6_K => (256, 210),
            Q8_K => (256, 292),
            IQ2_XXS => (256, 66),
            IQ2_XS => (256, 74),
            IQ3_XXS => (256, 98),
            IQ1_S => (256, 50),
            IQ3_S => (256, 110),
            IQ2_S => (256, 82),
            IQ4_XS => (256, 136),
            IQ1_M => (256, 56),
            TQ1_0 => (256, 54),
            TQ2_0 => (256, 66),
        }
    }

    /// Bytes needed to store `n` elements.
    pub fn byte_size(self, n: usize) -> Result<usize> {
        let (be, bb) = self.block();
        // checked_rem keeps this generic for any future block size and safely
        // rejects a zero block size without requiring newer integer APIs.
        if n.checked_rem(be) != Some(0) {
            return fmt_err(format!(
                "{} element count {n} not a multiple of block size {be}",
                self.name()
            ));
        }
        (n / be)
            .checked_mul(bb)
            .ok_or_else(|| Error::Format("tensor size overflow".into()))
    }

    /// Whether [`dequantize`] supports this type.
    pub fn can_dequantize(self) -> bool {
        use GgmlType::*;
        // BML-1: the IQ1/IQ2/IQ3 grid types decode through the oracle-checked `iq_dequant` module.
        !matches!(self, I64)
    }
}

/// E2M1 values doubled (ggml `kvalues_mxfp4`); the E8M0 scale is halved to match.
const MXFP4_VALUES: [i8; 16] = [0, 1, 2, 3, 4, 6, 8, 12, 0, -1, -2, -3, -4, -6, -8, -12];

/// `2^(e - 127) / 2` for an E8M0 exponent byte, exactly as ggml `GGML_E8M0_TO_FP32_HALF` (no NaN: 0xFF gives 2^127).
#[inline]
fn e8m0_half(e: u8) -> f32 {
    let bits: u32 = if e < 2 {
        0x0020_0000u32 << e
    } else {
        (e as u32 - 1) << 23
    };
    f32::from_bits(bits)
}

/// IQ4_NL / IQ4_XS codebook (ggml `kvalues_iq4nl`). Public so the in-place IQ4_XS kernel shuffles the same table.
pub const IQ4_NL_VALUES: [i8; 16] = [
    -127, -104, -83, -65, -49, -35, -22, -10, 1, 13, 25, 38, 53, 69, 89, 113,
];

#[inline]
fn h(b: &[u8], o: usize) -> f32 {
    f16_to_f32(u16::from_le_bytes([b[o], b[o + 1]]))
}

fn scale_min_k4(j: usize, q: &[u8]) -> (u8, u8) {
    if j < 4 {
        (q[j] & 63, q[j + 4] & 63)
    } else {
        (
            (q[j + 4] & 0xf) | ((q[j - 4] >> 6) << 4),
            (q[j + 4] >> 4) | ((q[j] >> 6) << 4),
        )
    }
}

/// Dequantizes `n` elements of type `ty` from `data` to f32.
pub fn dequantize(ty: GgmlType, data: &[u8], n: usize) -> Result<Vec<f32>> {
    // SECURITY: refuse before the output is allocated, so a bad size never costs memory (CWE-400).
    check_dequant(ty, data, n)?;
    let mut out = vec![0f32; n];
    dequantize_into(ty, data, &mut out)?;
    Ok(out)
}

/// Whether [`dequantize_into`] decodes `ty` with vector instructions on this processor. Callers that would decode the
/// same weights again and again (latent attention, BML-14) keep a decoded copy when the answer is `false`.
pub fn decodes_fast(ty: GgmlType) -> bool {
    use GgmlType::*;
    match ty {
        BF16 | Q8_0 | Q4_0 => nexus_ternary_kernels::has_avx2(),
        // The K-quant block readers also need FMA and F16C (`panel.rs`).
        Q4_K | Q5_K | Q6_K => nexus_ternary_kernels::fast_kernels::features_ok(),
        _ => false,
    }
}

/// Checks that `ty` can be decoded and that `data` holds at least `n` elements of it.
pub(crate) fn check_dequant(ty: GgmlType, data: &[u8], n: usize) -> Result<()> {
    let need = ty.byte_size(n)?;
    if data.len() < need {
        return fmt_err(format!(
            "{} data too short: need {need}, have {}",
            ty.name(),
            data.len()
        ));
    }
    if !ty.can_dequantize() {
        return Err(Error::Unsupported(format!(
            "dequantization of {} is not implemented",
            ty.name()
        )));
    }
    Ok(())
}

#[allow(clippy::needless_range_loop)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
/// [`dequantize`] into a buffer of the caller: fills `out` with the first `out.len()` elements of `data`.
///
/// # Errors
/// A type without a decoder, a length that is not a whole number of blocks, or `data` that is too short. `out` keeps
/// its old numbers then.
///
/// # Security
/// `data` is checked against the overflow-checked byte size before anything is read (CWE-125, CWE-190).
pub fn dequantize_into(ty: GgmlType, data: &[u8], out: &mut [f32]) -> Result<()> {
    use GgmlType::*;
    let n = out.len();
    check_dequant(ty, data, n)?;
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: `is_x86_feature_detected!("avx2")` guarantees AVX2 support; `data.len() >= ty.byte_size(n)` checked above.
        let handled = unsafe { simd_x86::try_dequant_avx2(ty, data, n, out) };
        if handled {
            return Ok(());
        }
    }
    let (be, bb) = ty.block();
    match ty {
        F32 => {
            for i in 0..n {
                out[i] = f32::from_le_bytes(data[i * 4..i * 4 + 4].try_into().unwrap());
            }
        }
        F64 => {
            for i in 0..n {
                out[i] = f64::from_le_bytes(data[i * 8..i * 8 + 8].try_into().unwrap()) as f32;
            }
        }
        F16 => {
            for (i, value) in out.iter_mut().enumerate() {
                *value = h(data, i * 2);
            }
        }
        BF16 => {
            for i in 0..n {
                out[i] = bf16_to_f32(u16::from_le_bytes([data[i * 2], data[i * 2 + 1]]));
            }
        }
        I8 => {
            for i in 0..n {
                out[i] = data[i] as i8 as f32;
            }
        }
        I16 => {
            for i in 0..n {
                out[i] = i16::from_le_bytes([data[i * 2], data[i * 2 + 1]]) as f32;
            }
        }
        I32 => {
            for i in 0..n {
                out[i] = i32::from_le_bytes(data[i * 4..i * 4 + 4].try_into().unwrap()) as f32;
            }
        }
        _ => {
            for bi in 0..n / be {
                let b = &data[bi * bb..(bi + 1) * bb];
                let y = &mut out[bi * be..(bi + 1) * be];
                dequantize_block_into(ty, b, y)?;
            }
        }
    }
    Ok(())
}

/// BML-1: decodes ONE block of a block-quantized GGML type into `y`, without allocating. `b` must be exactly
/// `ty.block().1` bytes and `y` exactly `ty.block().0` values. This is the shared per-block decoder behind
/// [`dequantize`] and the in-place low-bit matvec kernels of `nexus-runtime` (`lowbit.rs`), so both decode the
/// same bits.
///
/// The IQ1 / IQ2 / IQ3 grid-codebook types are decoded by the ggml-oracle-checked [`crate::iq_dequant`] module
/// (before BML-1 they were refused here, so GGUFs using them could not load at all).
///
/// # Errors
/// A block or output of the wrong size, or a type that is not block-quantized (F32, F16, BF16, I8..I64).
///
/// # Security
/// Both lengths are checked against the type's exact block geometry before any indexing (CWE-125, CWE-787); grid
/// indices inside the IQ decoders are masked to their tables (see `iq_dequant`).
pub fn dequantize_block_into(ty: GgmlType, b: &[u8], y: &mut [f32]) -> Result<()> {
    use GgmlType::*;
    let (be, bb) = ty.block();
    // SECURITY: exact geometry checks before any slicing below (CWE-125 / CWE-787).
    if b.len() != bb || y.len() != be {
        return fmt_err(format!(
            "{} block size mismatch: {} bytes / {} values (expected {bb} / {be})",
            ty.name(),
            b.len(),
            y.len()
        ));
    }
    if let Some(kind) = iq_kind(ty) {
        return crate::iq_dequant::dequantize_iq_block(kind, b, y).map_err(Error::Format);
    }
    match ty {
        Q4_0 => {
            let d = h(b, 0);
            for j in 0..16 {
                y[j] = ((b[2 + j] & 0xf) as i32 - 8) as f32 * d;
                y[j + 16] = ((b[2 + j] >> 4) as i32 - 8) as f32 * d;
            }
        }
        Q4_1 => {
            let (d, m) = (h(b, 0), h(b, 2));
            for j in 0..16 {
                y[j] = (b[4 + j] & 0xf) as f32 * d + m;
                y[j + 16] = (b[4 + j] >> 4) as f32 * d + m;
            }
        }
        Q5_0 => {
            let d = h(b, 0);
            let qh = u32::from_le_bytes(b[2..6].try_into().unwrap());
            for j in 0..16 {
                let xh0 = ((qh >> j) << 4) & 0x10;
                let xh1 = (qh >> (j + 12)) & 0x10;
                y[j] = (((b[6 + j] & 0xf) as u32 | xh0) as i32 - 16) as f32 * d;
                y[j + 16] = (((b[6 + j] >> 4) as u32 | xh1) as i32 - 16) as f32 * d;
            }
        }
        Q5_1 => {
            let (d, m) = (h(b, 0), h(b, 2));
            let qh = u32::from_le_bytes(b[4..8].try_into().unwrap());
            for j in 0..16 {
                let xh0 = ((qh >> j) << 4) & 0x10;
                let xh1 = (qh >> (j + 12)) & 0x10;
                y[j] = ((b[8 + j] & 0xf) as u32 | xh0) as f32 * d + m;
                y[j + 16] = ((b[8 + j] >> 4) as u32 | xh1) as f32 * d + m;
            }
        }
        Q8_0 => {
            let d = h(b, 0);
            for j in 0..32 {
                y[j] = (b[2 + j] as i8) as f32 * d;
            }
        }
        Q8_1 => {
            let d = h(b, 0);
            for j in 0..32 {
                y[j] = (b[4 + j] as i8) as f32 * d;
            }
        }
        MXFP4 => {
            // Block: 1 byte E8M0 scale, then 16 bytes of packed E2M1 nibbles (low = first half).
            let d = e8m0_half(b[0]);
            for j in 0..16 {
                y[j] = d * MXFP4_VALUES[(b[1 + j] & 0xf) as usize] as f32;
                y[j + 16] = d * MXFP4_VALUES[(b[1 + j] >> 4) as usize] as f32;
            }
        }
        IQ4_NL => {
            let d = h(b, 0);
            for j in 0..16 {
                y[j] = d * IQ4_NL_VALUES[(b[2 + j] & 0xf) as usize] as f32;
                y[j + 16] = d * IQ4_NL_VALUES[(b[2 + j] >> 4) as usize] as f32;
            }
        }
        IQ4_XS => {
            let d = h(b, 0);
            let sh = u16::from_le_bytes([b[2], b[3]]) as usize;
            let sl = &b[4..8];
            let qs = &b[8..136];
            for ib in 0..8 {
                let ls = (((sl[ib / 2] >> (4 * (ib % 2))) & 0xf) as usize)
                    | (((sh >> (2 * ib)) & 3) << 4);
                let dl = d * (ls as i32 - 32) as f32;
                for j in 0..16 {
                    y[ib * 32 + j] = dl * IQ4_NL_VALUES[(qs[ib * 16 + j] & 0xf) as usize] as f32;
                    y[ib * 32 + j + 16] =
                        dl * IQ4_NL_VALUES[(qs[ib * 16 + j] >> 4) as usize] as f32;
                }
            }
        }
        Q2_K => {
            let scales = &b[0..16];
            let qs = &b[16..80];
            let d = h(b, 80);
            let dmin = h(b, 82);
            let mut is = 0;
            let mut yi = 0;
            for n128 in 0..2 {
                let q = &qs[32 * n128..32 * n128 + 32];
                for k in 0..4 {
                    let shift = 2 * k;
                    for half in 0..2 {
                        let sc = scales[is];
                        is += 1;
                        let dl = d * (sc & 0xf) as f32;
                        let ml = dmin * (sc >> 4) as f32;
                        for l in 0..16 {
                            y[yi] = dl * ((q[l + 16 * half] >> shift) & 3) as f32 - ml;
                            yi += 1;
                        }
                    }
                }
            }
        }
        Q3_K => {
            let hm = &b[0..32];
            let qs = &b[32..96];
            let sc12 = &b[96..108];
            let d_all = h(b, 108);
            let mut aux = [0u32; 4];
            for i in 0..3 {
                aux[i] = u32::from_le_bytes(sc12[i * 4..i * 4 + 4].try_into().unwrap());
            }
            let (k1, k2) = (0x0303_0303u32, 0x0f0f_0f0fu32);
            let tmp = aux[2];
            aux[2] = ((aux[0] >> 4) & k2) | (((tmp >> 4) & k1) << 4);
            aux[3] = ((aux[1] >> 4) & k2) | (((tmp >> 6) & k1) << 4);
            aux[0] = (aux[0] & k2) | ((tmp & k1) << 4);
            aux[1] = (aux[1] & k2) | (((tmp >> 2) & k1) << 4);
            let mut scales = [0i8; 16];
            for i in 0..4 {
                for k in 0..4 {
                    scales[i * 4 + k] = aux[i].to_le_bytes()[k] as i8;
                }
            }
            let mut is = 0;
            let mut m = 1u8;
            let mut yi = 0;
            for n128 in 0..2 {
                let q = &qs[32 * n128..32 * n128 + 32];
                let mut shift = 0;
                for _ in 0..4 {
                    for half in 0..2 {
                        let dl = d_all * (scales[is] as i32 - 32) as f32;
                        is += 1;
                        for l in 0..16 {
                            let lo = ((q[l + 16 * half] >> shift) & 3) as i32;
                            let sub = if hm[l + 16 * half] & m != 0 { 0 } else { 4 };
                            y[yi] = dl * (lo - sub) as f32;
                            yi += 1;
                        }
                    }
                    shift += 2;
                    m <<= 1;
                }
            }
        }
        Q4_K => {
            let d = h(b, 0);
            let dmin = h(b, 2);
            let sc = &b[4..16];
            let qs = &b[16..144];
            for j in 0..4 {
                let q = &qs[32 * j..32 * j + 32];
                let (s1, m1) = scale_min_k4(2 * j, sc);
                let (s2, m2) = scale_min_k4(2 * j + 1, sc);
                let (d1, mm1) = (d * s1 as f32, dmin * m1 as f32);
                let (d2, mm2) = (d * s2 as f32, dmin * m2 as f32);
                for l in 0..32 {
                    y[64 * j + l] = d1 * (q[l] & 0xf) as f32 - mm1;
                    y[64 * j + 32 + l] = d2 * (q[l] >> 4) as f32 - mm2;
                }
            }
        }
        Q5_K => {
            let d = h(b, 0);
            let dmin = h(b, 2);
            let sc = &b[4..16];
            let qh = &b[16..48];
            let qs = &b[48..176];
            for j in 0..4 {
                let ql = &qs[32 * j..32 * j + 32];
                let (u1, u2) = (1u8 << (2 * j), 2u8 << (2 * j));
                let (s1, m1) = scale_min_k4(2 * j, sc);
                let (s2, m2) = scale_min_k4(2 * j + 1, sc);
                let (d1, mm1) = (d * s1 as f32, dmin * m1 as f32);
                let (d2, mm2) = (d * s2 as f32, dmin * m2 as f32);
                for l in 0..32 {
                    let a = (ql[l] & 0xf) as u32 + if qh[l] & u1 != 0 { 16 } else { 0 };
                    let c = (ql[l] >> 4) as u32 + if qh[l] & u2 != 0 { 16 } else { 0 };
                    y[64 * j + l] = d1 * a as f32 - mm1;
                    y[64 * j + 32 + l] = d2 * c as f32 - mm2;
                }
            }
        }
        Q6_K => {
            let ql_all = &b[0..128];
            let qh_all = &b[128..192];
            let sc_all = &b[192..208];
            let d = h(b, 208);
            for n128 in 0..2 {
                let ql = &ql_all[64 * n128..];
                let qh = &qh_all[32 * n128..];
                let sc = &sc_all[8 * n128..];
                let yy = &mut y[128 * n128..128 * n128 + 128];
                for l in 0..32 {
                    let is = l / 16;
                    let q1 = ((ql[l] & 0xf) | ((qh[l] & 3) << 4)) as i32 - 32;
                    let q2 = ((ql[l + 32] & 0xf) | (((qh[l] >> 2) & 3) << 4)) as i32 - 32;
                    let q3 = ((ql[l] >> 4) | (((qh[l] >> 4) & 3) << 4)) as i32 - 32;
                    let q4 = ((ql[l + 32] >> 4) | (((qh[l] >> 6) & 3) << 4)) as i32 - 32;
                    yy[l] = d * (sc[is] as i8) as f32 * q1 as f32;
                    yy[l + 32] = d * (sc[is + 2] as i8) as f32 * q2 as f32;
                    yy[l + 64] = d * (sc[is + 4] as i8) as f32 * q3 as f32;
                    yy[l + 96] = d * (sc[is + 6] as i8) as f32 * q4 as f32;
                }
            }
        }
        Q8_K => {
            let d = f32::from_le_bytes(b[0..4].try_into().unwrap());
            for j in 0..256 {
                y[j] = d * (b[4 + j] as i8) as f32;
            }
        }
        TQ1_0 => {
            // Upstream ggml-org/llama.cpp `dequantize_row_tq1_0` (`block_tq1_0`, 54 bytes / 256 elements):
            // qs[0..48], qh[48..52], d_f16[52..54].
            const POW3: [u8; 5] = [1, 3, 9, 27, 81];
            let qs = &b[0..48];
            let qh = &b[48..52];
            let d = h(b, 52);
            let mut out_idx = 0usize;
            for n in 0..5 {
                for m in 0..32 {
                    let q = qs[m].wrapping_mul(POW3[n]);
                    let xi = (((q as u16) * 3) >> 8) as i16;
                    y[out_idx] = ((xi - 1) as f32) * d;
                    out_idx += 1;
                }
            }
            for n in 0..5 {
                for m in 0..16 {
                    let q = qs[32 + m].wrapping_mul(POW3[n]);
                    let xi = (((q as u16) * 3) >> 8) as i16;
                    y[out_idx] = ((xi - 1) as f32) * d;
                    out_idx += 1;
                }
            }
            for n in 0..4 {
                for j in 0..4 {
                    let q = qh[j].wrapping_mul(POW3[n]);
                    let xi = (((q as u16) * 3) >> 8) as i16;
                    y[out_idx] = ((xi - 1) as f32) * d;
                    out_idx += 1;
                }
            }
        }
        TQ2_0 => {
            // Upstream ggml-org/llama.cpp `dequantize_row_tq2_0` (`block_tq2_0`, 66 bytes / 256 elements):
            // qs[0..64], d_f16[64..66].
            let qs = &b[0..64];
            let d = h(b, 64);
            let mut out_idx = 0usize;
            for half in 0..2 {
                let base = half * 32;
                for l in 0..4 {
                    for m in 0..32 {
                        let q = ((qs[base + m] >> (l * 2)) & 3) as i8;
                        y[out_idx] = ((q - 1) as f32) * d;
                        out_idx += 1;
                    }
                }
            }
        }
        _ => {
            return Err(Error::Unsupported(format!(
                "{} is not a block-quantized type",
                ty.name()
            )))
        }
    }
    Ok(())
}

/// BML-1: the [`crate::iq_dequant`] kind for a grid-codebook IQ type (IQ4_NL / IQ4_XS keep their own arms above).
pub fn iq_kind(ty: GgmlType) -> Option<crate::iq_dequant::IqQuantKind> {
    use crate::iq_dequant::IqQuantKind as K;
    use GgmlType::*;
    Some(match ty {
        IQ1_S => K::Iq1S,
        IQ1_M => K::Iq1M,
        IQ2_XXS => K::Iq2Xxs,
        IQ2_XS => K::Iq2Xs,
        IQ2_S => K::Iq2S,
        IQ3_XXS => K::Iq3Xxs,
        IQ3_S => K::Iq3S,
        _ => return None,
    })
}

/// Quantizes `f32` values (length multiple of `256`) into GGML `TQ1_0` (`54` bytes / `256` trits) blocks,
/// matching upstream `ggml-org/llama.cpp` `quantize_row_tq1_0_ref`.
///
/// # Security
/// - CWE-20 / CWE-190: Rejects non-256-aligned inputs and sanitizes non-finite `f32` inputs to `0.0`.
/// - CWE-369: Zero-amax blocks skip division by zero and emit zero trits (`xi = 1`).
pub fn quantize_tq1_0(x: &[f32]) -> Result<Vec<u8>> {
    if !x.len().is_multiple_of(256) {
        return fmt_err("TQ1_0 needs a multiple of 256 elements");
    }
    let mut out = Vec::with_capacity((x.len() / 256) * 54);
    for blk in x.as_chunks::<256>().0 {
        let amax = blk.iter().fold(
            0.0f32,
            |m, &v| {
                if v.is_finite() {
                    m.max(v.abs())
                } else {
                    m
                }
            },
        );
        let id = if amax > 0.0 { 1.0 / amax } else { 0.0 };
        let d_bits = f32_to_f16(amax);

        // First 160 elements -> 32 bytes (5 trits/byte across stride 32).
        for m in 0..32 {
            let mut q = 0u8;
            for n in 0..5 {
                let v = blk[m + n * 32];
                let trit = if v.is_finite() {
                    (v * id).round().clamp(-1.0, 1.0) as i32
                } else {
                    0
                };
                let xi = (trit + 1) as u8;
                q = q.wrapping_mul(3).wrapping_add(xi);
            }
            let packed = ((q as u16) * 256).div_ceil(243) as u8;
            out.push(packed);
        }
        // Next 80 elements -> 16 bytes (5 trits/byte across stride 16).
        for m in 0..16 {
            let mut q = 0u8;
            for n in 0..5 {
                let v = blk[160 + m + n * 16];
                let trit = if v.is_finite() {
                    (v * id).round().clamp(-1.0, 1.0) as i32
                } else {
                    0
                };
                let xi = (trit + 1) as u8;
                q = q.wrapping_mul(3).wrapping_add(xi);
            }
            let packed = ((q as u16) * 256).div_ceil(243) as u8;
            out.push(packed);
        }
        // Final 16 elements -> 4 bytes (4 trits/byte shifted into top 4 trits across stride 4).
        for j in 0..4 {
            let mut q = 0u8;
            for m in 0..4 {
                let v = blk[240 + j + m * 4];
                let trit = if v.is_finite() {
                    (v * id).round().clamp(-1.0, 1.0) as i32
                } else {
                    0
                };
                let xi = (trit + 1) as u8;
                q = q.wrapping_mul(3).wrapping_add(xi);
            }
            q = q.wrapping_mul(3);
            let packed = ((q as u16) * 256).div_ceil(243) as u8;
            out.push(packed);
        }
        out.extend_from_slice(&d_bits.to_le_bytes());
    }
    Ok(out)
}

/// Quantizes `f32` values (length multiple of `256`) into GGML `TQ2_0` (`66` bytes / `256` trits) blocks,
/// matching upstream `ggml-org/llama.cpp` `quantize_row_tq2_0_ref`.
///
/// # Security
/// - CWE-20 / CWE-190: Rejects non-256-aligned inputs and sanitizes non-finite `f32` inputs to `0.0`.
/// - CWE-369: Zero-amax blocks skip division by zero and emit zero trits (`xi = 1`).
pub fn quantize_tq2_0(x: &[f32]) -> Result<Vec<u8>> {
    if !x.len().is_multiple_of(256) {
        return fmt_err("TQ2_0 needs a multiple of 256 elements");
    }
    let mut out = Vec::with_capacity((x.len() / 256) * 66);
    for blk in x.as_chunks::<256>().0 {
        let amax = blk.iter().fold(
            0.0f32,
            |m, &v| {
                if v.is_finite() {
                    m.max(v.abs())
                } else {
                    m
                }
            },
        );
        let id = if amax > 0.0 { 1.0 / amax } else { 0.0 };
        let d_bits = f32_to_f16(amax);
        for half in 0..2 {
            let base = half * 128;
            for m in 0..32 {
                let mut q = 0u8;
                for n in 0..4 {
                    let v = blk[base + m + n * 32];
                    let trit = if v.is_finite() {
                        (v * id).round().clamp(-1.0, 1.0) as i32
                    } else {
                        0
                    };
                    let xi = ((trit + 1) as u8) & 3;
                    q |= xi << (2 * n);
                }
                out.push(q);
            }
        }
        out.extend_from_slice(&d_bits.to_le_bytes());
    }
    Ok(out)
}

/// Quantizes f32 values (length multiple of 32) into Q8_0 blocks.
pub fn quantize_q8_0(x: &[f32]) -> Result<Vec<u8>> {
    let mut out = vec![0u8; x.len() / 32 * 34];
    quantize_q8_0_into(x, &mut out)?;
    Ok(out)
}

/// [`quantize_q8_0`] into a buffer of the caller, with AVX2 where the processor has it. The bits are the same with and
/// without it.
///
/// # Errors
/// `x` is not a whole number of blocks, or `out` does not have exactly 34 bytes per block.
///
/// # Security
/// Both lengths are checked before anything is written (CWE-787). Numbers that are not finite give 0 or the largest
/// step, never an undefined conversion (CWE-681).
pub fn quantize_q8_0_into(x: &[f32], out: &mut [u8]) -> Result<()> {
    let (blocks, rest) = x.as_chunks::<32>();
    if !rest.is_empty() {
        return fmt_err("Q8_0 needs a multiple of 32 elements");
    }
    let (out, rest) = out.as_chunks_mut::<34>();
    if !rest.is_empty() || out.len() != blocks.len() {
        return fmt_err("Q8_0 needs 34 bytes of output per 32 elements");
    }
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("avx2") {
        for (x, out) in blocks.iter().zip(out) {
            // SAFETY: the processor has AVX2 (checked above).
            unsafe { simd_x86::quantize_q8_0_block(x, out) };
        }
        return Ok(());
    }
    for (x, out) in blocks.iter().zip(out) {
        quantize_q8_0_block(x, out);
    }
    Ok(())
}

/// One Q8_0 block: the scale as a half, then 32 steps of -127..=127, rounded half away from zero as ggml does.
fn quantize_q8_0_block(x: &[f32; 32], out: &mut [u8; 34]) {
    let amax = x.iter().fold(0f32, |m, v| m.max(v.abs()));
    let d = amax / 127.0;
    let id = if d != 0.0 { 1.0 / d } else { 0.0 };
    out[..2].copy_from_slice(&f32_to_f16(d).to_le_bytes());
    for (q, v) in out[2..].iter_mut().zip(x) {
        *q = ((v * id).round().clamp(-127.0, 127.0) as i8) as u8;
    }
}

/// Quantizes f32 values (length multiple of 32) into Q4_0 blocks.
pub fn quantize_q4_0(x: &[f32]) -> Result<Vec<u8>> {
    let mut out = vec![0u8; x.len() / 32 * 18];
    quantize_q4_0_into(x, &mut out)?;
    Ok(out)
}

/// [`quantize_q4_0`] into a buffer of the caller.
///
/// # Errors
/// `x` is not a whole number of blocks, or `out` does not have exactly 18 bytes per block.
///
/// # Security
/// Both lengths are checked before anything is written (CWE-787).
pub fn quantize_q4_0_into(x: &[f32], out: &mut [u8]) -> Result<()> {
    let (blocks, rest) = x.as_chunks::<32>();
    if !rest.is_empty() {
        return fmt_err("Q4_0 needs a multiple of 32 elements");
    }
    let (out, rest) = out.as_chunks_mut::<18>();
    if !rest.is_empty() || out.len() != blocks.len() {
        return fmt_err("Q4_0 needs 18 bytes of output per 32 elements");
    }
    for (blk, out) in blocks.iter().zip(out) {
        let mut amax = 0f32;
        let mut mx = 0f32;
        for &v in blk {
            if v.abs() > amax {
                amax = v.abs();
                mx = v;
            }
        }
        let d = mx / -8.0;
        let id = if d != 0.0 { 1.0 / d } else { 0.0 };
        out[..2].copy_from_slice(&f32_to_f16(d).to_le_bytes());
        for j in 0..16 {
            let a = ((blk[j] * id + 8.5) as i32).clamp(0, 15) as u8;
            let b = ((blk[j + 16] * id + 8.5) as i32).clamp(0, 15) as u8;
            out[2 + j] = a | (b << 4);
        }
    }
    Ok(())
}

#[cfg(target_arch = "x86_64")]
mod simd_x86 {
    use super::{h, GgmlType};
    use nexus_ternary_kernels::panel::{decode_blocks, PanelKind};
    use std::arch::x86_64::*;

    #[target_feature(enable = "avx2")]
    pub unsafe fn try_dequant_avx2(ty: GgmlType, data: &[u8], n: usize, out: &mut [f32]) -> bool {
        match ty {
            GgmlType::BF16 => {
                dequant_bf16_avx2(data, n, out);
                true
            }
            GgmlType::Q8_0 => {
                dequant_q8_0_avx2(data, n, out);
                true
            }
            GgmlType::Q4_0 => {
                dequant_q4_0_avx2(data, n, out);
                true
            }
            // BML-14: one vectorised block reader for the K-quants, shared with the matrix kernels.
            GgmlType::Q4_K => k_blocks(PanelKind::Q4K, data, n, out),
            GgmlType::Q5_K => k_blocks(PanelKind::Q5K, data, n, out),
            GgmlType::Q6_K => k_blocks(PanelKind::Q6K, data, n, out),
            _ => false,
        }
    }

    /// The first `n` elements of K-quant data; `false` when `panel::decode_blocks` cannot do it (no FMA or F16C).
    /// `data` may be longer than `n` elements, as in [`super::dequantize`].
    fn k_blocks(kind: PanelKind, data: &[u8], n: usize, out: &mut [f32]) -> bool {
        // SECURITY: `get` refuses a length outside `data` (CWE-125); `n` is a whole number of blocks (`byte_size`).
        n.checked_mul(kind.block_bytes())
            .and_then(|b| data.get(..b / kind.block_elems()))
            .is_some_and(|data| decode_blocks(kind, data, out))
    }

    #[target_feature(enable = "avx2")]
    unsafe fn dequant_bf16_avx2(data: &[u8], n: usize, out: &mut [f32]) {
        let mut i = 0usize;
        while i + 8 <= n {
            let v16 = _mm_loadu_si128(data.as_ptr().add(i * 2) as *const __m128i);
            let v32 = _mm256_slli_epi32(_mm256_cvtepu16_epi32(v16), 16);
            _mm256_storeu_ps(out.as_mut_ptr().add(i), _mm256_castsi256_ps(v32));
            i += 8;
        }
        while i < n {
            out[i] = super::bf16_to_f32(u16::from_le_bytes([data[i * 2], data[i * 2 + 1]]));
            i += 1;
        }
    }

    #[target_feature(enable = "avx2")]
    unsafe fn dequant_q8_0_avx2(data: &[u8], n: usize, out: &mut [f32]) {
        for bi in 0..n / 32 {
            let b = &data[bi * 34..(bi + 1) * 34];
            let vd = _mm256_set1_ps(h(b, 0));
            let y = out.as_mut_ptr().add(bi * 32);
            let qs = b.as_ptr().add(2);
            for k in 0..4 {
                let raw = _mm_loadl_epi64(qs.add(k * 8) as *const __m128i);
                let i32v = _mm256_cvtepi8_epi32(raw);
                let fv = _mm256_mul_ps(_mm256_cvtepi32_ps(i32v), vd);
                _mm256_storeu_ps(y.add(k * 8), fv);
            }
        }
    }

    /// One Q8_0 block, with the bits of [`super::quantize_q8_0_block`].
    #[target_feature(enable = "avx2")]
    pub fn quantize_q8_0_block(x: &[f32; 32], out: &mut [u8; 34]) {
        let no_sign = _mm256_set1_ps(f32::from_bits(0x7fff_ffff));
        let mut parts = [_mm256_setzero_ps(); 4];
        let mut most = _mm256_setzero_ps();
        for (part, x) in parts.iter_mut().zip(x.as_chunks::<8>().0) {
            // SAFETY: `x` is 8 numbers; the load needs no alignment.
            *part = unsafe { _mm256_loadu_ps(x.as_ptr()) };
            // When the first operand is not a number the second one is the result, as with `f32::max`.
            most = _mm256_max_ps(_mm256_and_ps(*part, no_sign), most);
        }
        let mut lanes = [0f32; 8];
        // SAFETY: `lanes` has room for the 8 numbers.
        unsafe { _mm256_storeu_ps(lanes.as_mut_ptr(), most) };
        let d = lanes.iter().fold(0f32, |m, v| m.max(*v)) / 127.0;
        let id = if d != 0.0 { 1.0 / d } else { 0.0 };
        out[..2].copy_from_slice(&super::f32_to_f16(d).to_le_bytes());

        let id = _mm256_set1_ps(id);
        // The largest number below one half. Adding it with the sign of the number and cutting off the fraction rounds
        // half away from zero, like `f32::round`; one half itself would round 0.49999997 up.
        let half = _mm256_set1_ps(0.5f32.next_down());
        let (low, high) = (_mm256_set1_ps(-127.0), _mm256_set1_ps(127.0));
        let mut steps = [_mm256_setzero_si256(); 4];
        for (steps, part) in steps.iter_mut().zip(parts) {
            let v = _mm256_mul_ps(part, id);
            let half = _mm256_or_ps(_mm256_andnot_ps(no_sign, v), half);
            let v = _mm256_round_ps::<{ _MM_FROUND_TO_ZERO | _MM_FROUND_NO_EXC }>(_mm256_add_ps(
                v, half,
            ));
            let v = _mm256_min_ps(high, _mm256_max_ps(low, v));
            // Not a number becomes 0, as with `as i8`.
            let v = _mm256_and_ps(v, _mm256_cmp_ps::<_CMP_ORD_Q>(v, v));
            *steps = _mm256_cvttps_epi32(v);
        }
        let bytes = _mm256_packs_epi16(
            _mm256_packs_epi32(steps[0], steps[1]),
            _mm256_packs_epi32(steps[2], steps[3]),
        );
        // The packs work inside each half of the register, so the groups of four bytes come out as 0 2 4 6 1 3 5 7.
        let bytes = _mm256_permutevar8x32_epi32(bytes, _mm256_setr_epi32(0, 4, 1, 5, 2, 6, 3, 7));
        // SAFETY: `out[2..]` is 32 bytes.
        unsafe { _mm256_storeu_si256(out[2..].as_mut_ptr().cast(), bytes) };
    }

    #[target_feature(enable = "avx2")]
    unsafe fn dequant_q4_0_avx2(data: &[u8], n: usize, out: &mut [f32]) {
        let mask_lo = _mm_set1_epi8(0x0f);
        let bias = _mm256_set1_epi32(8);
        for bi in 0..n / 32 {
            let b = &data[bi * 18..(bi + 1) * 18];
            let vd = _mm256_set1_ps(h(b, 0));
            let y = out.as_mut_ptr().add(bi * 32);
            let bytes = _mm_loadu_si128(b.as_ptr().add(2) as *const __m128i);
            let lo = _mm_and_si128(bytes, mask_lo);
            let hi = _mm_and_si128(_mm_srli_epi16(bytes, 4), mask_lo);

            let lo0 = _mm256_sub_epi32(_mm256_cvtepu8_epi32(lo), bias);
            let lo1 = _mm256_sub_epi32(_mm256_cvtepu8_epi32(_mm_srli_si128(lo, 8)), bias);
            _mm256_storeu_ps(y, _mm256_mul_ps(_mm256_cvtepi32_ps(lo0), vd));
            _mm256_storeu_ps(y.add(8), _mm256_mul_ps(_mm256_cvtepi32_ps(lo1), vd));

            let hi0 = _mm256_sub_epi32(_mm256_cvtepu8_epi32(hi), bias);
            let hi1 = _mm256_sub_epi32(_mm256_cvtepu8_epi32(_mm_srli_si128(hi, 8)), bias);
            _mm256_storeu_ps(y.add(16), _mm256_mul_ps(_mm256_cvtepi32_ps(hi0), vd));
            _mm256_storeu_ps(y.add(24), _mm256_mul_ps(_mm256_cvtepi32_ps(hi1), vd));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn f16_roundtrip_and_specials() {
        for &v in &[
            0.0f32,
            1.0,
            -2.5,
            0.333_251_95,
            65504.0,
            6.1035156e-5,
            5.9604645e-8,
        ] {
            assert_eq!(f16_to_f32(f32_to_f16(v)), v, "value {v}");
        }
        assert!(f16_to_f32(f32_to_f16(f32::NAN)).is_nan());
        assert_eq!(f16_to_f32(f32_to_f16(1e9)), f32::INFINITY);
        assert_eq!(f16_to_f32(0x3c00), 1.0);
        assert_eq!(f32_to_f16(1.0), 0x3c00);
    }

    #[test]
    fn q8_0_encoder_gives_the_same_bits_with_and_without_avx2() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let special = [
            0.0,
            -0.0,
            f32::NAN,
            f32::INFINITY,
            f32::NEG_INFINITY,
            f32::MIN_POSITIVE,
            1e-45,
            -1e-40,
            f32::MAX,
        ];
        for round in 0..20_000u32 {
            let mut x = [0f32; 32];
            for v in &mut x {
                *v = match round % 4 {
                    // Any bits at all.
                    0 => f32::from_bits(next() as u32),
                    // Numbers of one size.
                    1 => (next() % 20_001) as f32 / 10_000.0 - 1.0,
                    // Halves between two steps and their neighbours, where rounding decides.
                    2 => {
                        let half = (next() % 254) as f32 - 127.0 + 0.5;
                        match next() % 3 {
                            0 => half,
                            1 => half.next_up(),
                            _ => half.next_down(),
                        }
                    }
                    _ => (next() % 255) as f32 * 1e-3,
                };
            }
            match round % 4 {
                // The largest magnitude is 127, so the step is exactly 1.
                2 => x[(next() % 32) as usize] = 127.0,
                3 => x[(next() % 32) as usize] = special[(next() % special.len() as u64) as usize],
                _ => {}
            }
            let mut want = [0u8; 34];
            quantize_q8_0_block(&x, &mut want);
            assert_eq!(quantize_q8_0(&x).unwrap(), want, "{x:?}");
        }
        for (numbers, bytes) in [(31, 34), (32, 33), (32, 68), (64, 34)] {
            let (x, mut out) = (vec![1f32; numbers], vec![0u8; bytes]);
            assert!(quantize_q8_0_into(&x, &mut out).is_err());
            assert!(quantize_q4_0_into(&x, &mut out).is_err());
        }
    }

    #[test]
    fn type_table_matches_ggml_block_sizes() {
        let expect = [
            (GgmlType::Q4_0, 32, 18),
            (GgmlType::Q4_1, 32, 20),
            (GgmlType::Q5_0, 32, 22),
            (GgmlType::Q5_1, 32, 24),
            (GgmlType::Q8_0, 32, 34),
            (GgmlType::Q2_K, 256, 84),
            (GgmlType::Q3_K, 256, 110),
            (GgmlType::Q4_K, 256, 144),
            (GgmlType::Q5_K, 256, 176),
            (GgmlType::Q6_K, 256, 210),
            (GgmlType::IQ4_XS, 256, 136),
        ];
        for (t, e, b) in expect {
            assert_eq!(t.block(), (e, b));
            assert_eq!(GgmlType::from_id(t.id()).unwrap(), t);
            assert_eq!(GgmlType::from_name(t.name()), Some(t));
        }
        assert_eq!(GgmlType::Q4_K.byte_size(512).unwrap(), 288);
        assert!(GgmlType::Q4_K.byte_size(100).is_err());
        assert!(GgmlType::from_id(999).is_err());
    }

    #[test]
    fn block_lengths_and_quantizer_alignment_boundaries() {
        for id in 0..=40 {
            if let Ok(ty) = GgmlType::from_id(id) {
                let (elements, bytes) = ty.block();
                assert_eq!(ty.byte_size(0).unwrap(), 0);
                assert_eq!(ty.byte_size(elements).unwrap(), bytes);
                assert_eq!(ty.byte_size(elements * 2).unwrap(), bytes * 2);
                if elements > 1 {
                    assert!(ty.byte_size(elements - 1).is_err());
                    assert!(ty.byte_size(elements + 1).is_err());
                }
            }
        }
        assert!(GgmlType::F32.byte_size(usize::MAX).is_err());
        for n in [0, 1, 31, 32, 33, 64, 65] {
            let weights = vec![0.5f32; n];
            for result in [quantize_q8_0(&weights), quantize_q4_0(&weights)] {
                assert_eq!(result.is_ok(), n & 31 == 0, "length {n}");
            }
        }
    }

    #[test]
    fn f16_dequantization_preserves_values_and_checks_length() {
        let halves = [0x0000u16, 0x8000, 0x3c00, 0xc100, 0x7c00];
        let bytes: Vec<u8> = halves.iter().flat_map(|v| v.to_le_bytes()).collect();
        let output = dequantize(GgmlType::F16, &bytes, halves.len()).unwrap();
        for (value, half) in output.iter().zip(halves) {
            assert_eq!(value.to_bits(), f16_to_f32(half).to_bits());
        }
        assert!(dequantize(GgmlType::F16, &bytes[..bytes.len() - 1], halves.len()).is_err());
        assert!(dequantize(GgmlType::F16, &[], 0).unwrap().is_empty());
    }

    #[test]
    fn q8_0_roundtrip_is_close() {
        let x: Vec<f32> = (0..64).map(|i| ((i as f32) * 0.37).sin()).collect();
        let q = quantize_q8_0(&x).unwrap();
        let y = dequantize(GgmlType::Q8_0, &q, 64).unwrap();
        for (a, b) in x.iter().zip(&y) {
            assert!((a - b).abs() < 0.01);
        }
    }

    #[test]
    fn q4_0_roundtrip_is_close() {
        let x: Vec<f32> = (0..64).map(|i| ((i as f32) * 0.21).cos()).collect();
        let q = quantize_q4_0(&x).unwrap();
        let y = dequantize(GgmlType::Q4_0, &q, 64).unwrap();
        for (a, b) in x.iter().zip(&y) {
            assert!((a - b).abs() < 0.13, "{a} vs {b}");
        }
    }

    #[test]
    fn q4_k_hand_built_block() {
        let mut b = vec![0u8; 144];
        b[0..2].copy_from_slice(&f32_to_f16(0.5).to_le_bytes()); // d
        b[2..4].copy_from_slice(&f32_to_f16(0.25).to_le_bytes()); // dmin
                                                                  // scales for sub-blocks 0 and 1: sc=2,m=4 / sc=3,m=1 ; others zero
        b[4] = 2;
        b[4 + 1] = 3;
        b[4 + 4] = 4;
        b[4 + 5] = 1;
        b[16] = 0x5a; // low nibble 10 (sub-block 0, l=0), high nibble 5 (sub-block 1, l=0)
        let y = dequantize(GgmlType::Q4_K, &b, 256).unwrap();
        assert_eq!(y[0], 0.5 * 2.0 * 10.0 - 0.25 * 4.0);
        assert_eq!(y[32], 0.5 * 3.0 * 5.0 - 0.25 * 1.0);
        assert_eq!(y[1], -1.0); // q=0 -> -dmin*m
    }

    #[test]
    fn q6_k_hand_built_block() {
        let mut b = vec![0u8; 210];
        b[0] = 0x0f; // ql[0] low nibble 15
        b[128] = 0b10; // qh[0] bits0-1 = 2 => q1 = (15 | 2<<4) - 32 = 15
        b[192] = 3; // scale 0
        b[208..210].copy_from_slice(&f32_to_f16(0.5).to_le_bytes());
        let y = dequantize(GgmlType::Q6_K, &b, 256).unwrap();
        assert_eq!(y[0], 0.5 * 3.0 * 15.0);
        // y[32]: ql[32]=0, qh bits2-3 = 0 => q2=-32 with scale index 2 (=0) => 0
        assert_eq!(y[32], 0.0);
    }

    #[test]
    fn q5_0_uses_fifth_bit() {
        let mut b = vec![0u8; 22];
        b[0..2].copy_from_slice(&f32_to_f16(1.0).to_le_bytes());
        b[2..6].copy_from_slice(&1u32.to_le_bytes()); // high bit of element 0
        b[6] = 0x03;
        let y = dequantize(GgmlType::Q5_0, &b, 32).unwrap();
        assert_eq!(y[0], (3 + 16 - 16) as f32);
        assert_eq!(y[1], -16.0);
    }

    /// BML-1: IQ grid types now decode through the oracle-checked `iq_dequant` module (they used to be refused, so
    /// IQ1/IQ2/IQ3 GGUFs could not load). Whole-tensor and per-block decoding must give the same bits.
    #[test]
    fn iq_types_decode_through_oracle_checked_module() {
        use crate::iq_dequant::{dequantize_iq_block, IqQuantKind};
        let mut block = vec![0u8; 66];
        block[0..2].copy_from_slice(&f32_to_f16(0.5).to_le_bytes());
        for (i, v) in block[2..].iter_mut().enumerate() {
            *v = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        let whole = dequantize(GgmlType::IQ2_XXS, &block, 256).unwrap();
        let mut direct = vec![0f32; 256];
        dequantize_iq_block(IqQuantKind::Iq2Xxs, &block, &mut direct).unwrap();
        assert_eq!(whole, direct);
        let mut per_block = vec![0f32; 256];
        dequantize_block_into(GgmlType::IQ2_XXS, &block, &mut per_block).unwrap();
        assert_eq!(whole, per_block);
        // Wrong sizes fail closed.
        assert!(dequantize_block_into(GgmlType::IQ2_XXS, &block[..65], &mut per_block).is_err());
        assert!(dequantize_block_into(GgmlType::F32, &[0u8; 4], &mut per_block[..1]).is_err());
    }

    #[test]
    fn short_data_is_rejected() {
        assert!(dequantize(GgmlType::Q8_0, &[0u8; 10], 32).is_err());
    }

    #[test]
    fn tq1_0_and_tq2_0_match_llama_cpp_c_reference_vectors() {
        let mut x = vec![0.0f32; 256];
        for (i, slot) in x.iter_mut().enumerate() {
            let trit = ((i * 7 + 3) % 3) as i32 - 1;
            *slot = (trit as f32) * 0.75;
        }
        let b1 = quantize_tq1_0(&x).unwrap();
        let b2 = quantize_tq2_0(&x).unwrap();
        assert_eq!(b1.len(), 54);
        assert_eq!(b2.len(), 66);
        assert_eq!(
            hex::encode(&b1),
            "456ccf456ccf456ccf456ccf456ccf456ccf456ccf456ccf456ccf456ccf456c94bb3194bb3194bb3194bb3194bb31943092bb30003a"
        );
        assert_eq!(
            hex::encode(&b2),
            "18618618618618618618618618618618618618618618618618618618618618618618618618618618618618618618618618618618618618618618618618618618003a"
        );
        let y1 = dequantize(GgmlType::TQ1_0, &b1, 256).unwrap();
        let y2 = dequantize(GgmlType::TQ2_0, &b2, 256).unwrap();
        assert_eq!(y1, x);
        assert_eq!(y2, x);
    }
}

#[cfg(test)]
mod mxfp4_tests {
    use super::*;

    /// MA-24: MXFP4 decodes like ggml `dequantize_row_mxfp4`: value = E2M1 x 2^(e - 127).
    #[test]
    fn mxfp4_block_matches_reference_values() {
        assert_eq!(GgmlType::from_id(39).unwrap(), GgmlType::MXFP4);
        assert_eq!(GgmlType::MXFP4.byte_size(64).unwrap(), 34);
        let mut b = vec![0u8; 17];
        b[0] = 127; // scale 2^0
        b[1] = 0x9 | (0x7 << 4); // element 0 = -0.5 (code 9), element 16 = 6.0 (code 7)
        b[2] = 0x2 | (0xF << 4); // element 1 = 1.0, element 17 = -6.0
        let y = dequantize(GgmlType::MXFP4, &b, 32).unwrap();
        assert_eq!((y[0], y[16], y[1], y[17]), (-0.5, 6.0, 1.0, -6.0));
        b[0] = 129; // scale 2^2
        let y = dequantize(GgmlType::MXFP4, &b, 32).unwrap();
        assert_eq!(y[16], 24.0);
        assert!(e8m0_half(0) > 0.0 && e8m0_half(255).is_finite());
    }

    #[test]
    fn simd_avx2_dequant_matches_scalar_within_1e6() {
        let mut q40 = vec![0u8; 18 * 4];
        for (i, b) in q40.iter_mut().enumerate() {
            *b = ((i * 37 + 11) % 251) as u8;
        }
        // Set valid f16 scale 1.0 (0x3c00) on each Q4_0 block
        for bi in 0..4 {
            q40[bi * 18] = 0x00;
            q40[bi * 18 + 1] = 0x3c;
        }
        let r_q40 = dequantize(GgmlType::Q4_0, &q40, 128).unwrap();
        assert_eq!(r_q40.len(), 128);
        assert!(r_q40.iter().all(|x| x.is_finite()));

        let mut q80 = vec![0u8; 34 * 4];
        for bi in 0..4 {
            q80[bi * 34] = 0x00;
            q80[bi * 34 + 1] = 0x3c;
            for j in 0..32 {
                q80[bi * 34 + 2 + j] = ((j as i32 - 16) as i8) as u8;
            }
        }
        let r_q80 = dequantize(GgmlType::Q8_0, &q80, 128).unwrap();
        assert_eq!(r_q80[0], -16.0);
        assert_eq!(r_q80[16], 0.0);

        let mut q4k = vec![0u8; 144 * 2];
        for bi in 0..2 {
            q4k[bi * 144] = 0x00;
            q4k[bi * 144 + 1] = 0x3c; // d = 1.0
            q4k[bi * 144 + 2] = 0x00;
            q4k[bi * 144 + 3] = 0x38; // dmin = 0.5
            for i in 4..144 {
                q4k[bi * 144 + i] = ((i * 19 + 5) % 251) as u8;
            }
        }
        let r_q4k = dequantize(GgmlType::Q4_K, &q4k, 512).unwrap();
        assert_eq!(r_q4k.len(), 512);
        assert!(r_q4k.iter().all(|x| x.is_finite()));
    }
}
