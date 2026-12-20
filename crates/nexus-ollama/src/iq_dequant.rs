//! GGML IQ-quantization dequantizers for direct GGUF loading / transcoding.
//!
//! Scope and honesty (see `docs/SECURITY-LOG.md` 2026-12-20):
//! - IQ4_NL and IQ4_XS are implemented with the **authoritative** ggml layout and the
//!   `kvalues_iq4nl` codebook transcribed verbatim from ggml-common.h. They are covered by
//!   hand-computed reference tests in this file.
//! - IQ1_S / IQ1_M / IQ2_XXS / IQ2_XS / IQ2_S / IQ3_XXS / IQ3_S are **not implemented**.
//!   An earlier version of this file decoded them with a fabricated 16-entry lattice and a
//!   cyclic nibble walk that bore no relation to the real ggml grid codebooks, so it produced
//!   wrong weights while reporting success. Those formats now **fail closed** with an explicit
//!   error rather than emit plausible-but-wrong data. Implementing them for real requires the
//!   large ggml grid tables (iq2xxs_grid, iq2xs_grid, iq3xxs_grid, iq3s_grid, the IQ1 grid and
//!   the sign/scale masks) plus a reference oracle (llama.cpp dequant) to validate against;
//!   that is tracked as a follow-up.
//!
//! Security:
//! - CWE-125 (out-of-bounds read): every block's byte length is checked against the exact
//!   super-block size, and the output length against the exact element count, before indexing.
//! - CWE-1068 (integrity / incorrect security-relevant behaviour): unimplemented formats fail
//!   closed instead of returning fabricated weights — correctness must never be faked.
//! - CWE-20 (input validation): the f16 scale decoder clamps NaN/Inf to 0, so corrupt scale
//!   bits cannot propagate non-finite values into the weight tensor.
//!
//! Reference: ggml-org/llama.cpp `ggml/src/ggml-common.h` (block layouts, `kvalues_iq4nl`) and
//! `ggml/src/ggml-quants.c` (`dequantize_row_iq4_nl`, `dequantize_row_iq4_xs`). No third-party
//! code is copied; only the documented wire format and the public codebook constants are used.

/// IQ quantization formats recognised by this module.
///
/// Only [`IqQuantKind::Iq4Nl`] and [`IqQuantKind::Iq4Xs`] are implemented; the remaining
/// variants are recognised (so a loader can name them) but dequantize to an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IqQuantKind {
    Iq1S,
    Iq1M,
    Iq2Xxs,
    Iq2Xs,
    Iq2S,
    Iq3Xxs,
    Iq3S,
    /// IQ4_NL: 32-element block, 4-bit indices into `kvalues_iq4nl`, single f16 scale.
    Iq4Nl,
    /// IQ4_XS: 256-element super-block, 4-bit indices into `kvalues_iq4nl`, eight 6-bit
    /// per-sub-block scales (offset by 32) times one f16 super-block scale.
    Iq4Xs,
}

impl IqQuantKind {
    /// Whether this module can dequantize the format. The others fail closed.
    pub const fn is_implemented(self) -> bool {
        matches!(self, IqQuantKind::Iq4Nl | IqQuantKind::Iq4Xs)
    }

    /// Number of weights produced by one (super-)block.
    ///
    /// IQ4_NL packs 32 weights per block (`QK4_NL = 32`); every other IQ format here uses the
    /// K-quant super-block of `QK_K = 256` weights.
    pub const fn block_elements(self) -> usize {
        match self {
            IqQuantKind::Iq4Nl => 32,
            _ => 256,
        }
    }

    /// Exact on-disk size, in bytes, of one (super-)block — only for implemented formats.
    ///
    /// Returns `None` for the unimplemented formats: this module does not claim to know their
    /// byte layout (the previous hard-coded sizes were unverified), so it will not advertise a
    /// size it cannot back with a working decoder.
    ///
    /// IQ4_NL  = f16 d (2) + qs[QK4_NL/2 = 16]                         = 18 bytes.
    /// IQ4_XS  = f16 d (2) + u16 scales_h (2) + scales_l[QK_K/64 = 4]
    ///           + qs[QK_K/2 = 128]                                    = 136 bytes.
    pub const fn block_bytes(self) -> Option<usize> {
        match self {
            IqQuantKind::Iq4Nl => Some(18),
            IqQuantKind::Iq4Xs => Some(136),
            _ => None,
        }
    }
}

/// 16-entry non-linear codebook for IQ4_NL / IQ4_XS.
///
/// Transcribed verbatim from ggml-common.h `GGML_TABLE_BEGIN(int8_t, kvalues_iq4nl, 16)`.
/// Stored as `f32` to avoid a per-element integer→float cast in the hot loop; the values are
/// exact small integers, so the conversion is lossless.
const KVALUES_IQ4NL: [f32; 16] = [
    -127.0, -104.0, -83.0, -65.0, -49.0, -35.0, -22.0, -10.0, 1.0, 13.0, 25.0, 38.0, 53.0, 69.0,
    89.0, 113.0,
];

/// Decode an IEEE-754 binary16 (f16) little-endian pair into a finite `f32`.
///
/// # Parameters
/// - `lo`, `hi`: the two little-endian bytes of the f16 value.
///
/// # Returns
/// The decoded value, with NaN/Inf (exponent all-ones) clamped to `0.0`.
///
/// # Security
/// Clamping non-finite encodings to zero (CWE-20) prevents a corrupt scale from poisoning an
/// entire block with NaN/Inf.
pub fn decode_f16_le(lo: u8, hi: u8) -> f32 {
    let bits = u16::from_le_bytes([lo, hi]);
    let sign = ((bits >> 15) & 1) as u32;
    let exp = ((bits >> 10) & 0x1F) as i32;
    let frac = (bits & 0x03FF) as u32;
    let val = if exp == 0 {
        // Subnormal (or zero): value = frac * 2^-24.
        (frac as f32) * 2.0f32.powi(-24)
    } else if exp == 31 {
        // Inf / NaN -> clamp to 0 (CWE-20: no non-finite propagation).
        0.0
    } else {
        // Normal: value = (1 + frac/1024) * 2^(exp-15).
        (1.0 + (frac as f32) / 1024.0) * 2.0f32.powi(exp - 15)
    };
    if sign == 1 {
        -val
    } else {
        val
    }
}

/// Validate that `block`/`out` have the exact sizes for `kind`, failing closed otherwise.
///
/// # Security
/// CWE-125: bounds are checked up front so the decoders can index `block`/`out` without any
/// run-time bounds surprises, and a truncated/oversized block is rejected rather than read past.
fn check_sizes(kind: IqQuantKind, block_len: usize, out_len: usize) -> Result<usize, String> {
    let bytes = kind
        .block_bytes()
        .ok_or_else(|| format!("IQ format {kind:?} dequantization is not implemented"))?;
    if block_len != bytes {
        return Err(format!(
            "IQ block length mismatch for {kind:?}: expected {bytes} bytes, got {block_len}"
        ));
    }
    let elems = kind.block_elements();
    if out_len != elems {
        return Err(format!(
            "IQ output length mismatch for {kind:?}: expected {elems}, got {out_len}"
        ));
    }
    Ok(bytes)
}

/// Dequantize one IQ4_NL block (`block.len() == 18`, `out.len() == 32`).
///
/// Layout: `d` (f16) then `qs[16]`. For byte `j`, the low nibble is weight `j` and the high
/// nibble is weight `j + 16`; each nibble indexes [`KVALUES_IQ4NL`] and is scaled by `d`.
fn dequantize_iq4_nl(block: &[u8], out: &mut [f32]) -> Result<(), String> {
    check_sizes(IqQuantKind::Iq4Nl, block.len(), out.len())?;
    let d = decode_f16_le(block[0], block[1]);
    let qs = &block[2..18]; // 16 bytes, checked above.
    for (j, &q) in qs.iter().enumerate() {
        // SECURITY: nibble is 0..=15 by construction, so KVALUES_IQ4NL[..] never goes OOB (CWE-125).
        out[j] = d * KVALUES_IQ4NL[(q & 0x0F) as usize];
        out[j + 16] = d * KVALUES_IQ4NL[(q >> 4) as usize];
    }
    Ok(())
}

/// Dequantize one IQ4_XS super-block (`block.len() == 136`, `out.len() == 256`).
///
/// Layout: `d` (f16), `scales_h` (u16 LE), `scales_l[4]`, `qs[128]`. The 256 weights are eight
/// 32-weight sub-blocks. For sub-block `ib` the 6-bit scale is
/// `ls = (scales_l[ib/2] >> 4*(ib%2) & 0xF) | ((scales_h >> 2*ib & 3) << 4)`, and the effective
/// scale is `dl = d * (ls - 32)`. Within a sub-block, `qs` byte `j` gives weight `j` (low nibble)
/// and weight `j + 16` (high nibble), each indexing [`KVALUES_IQ4NL`] and scaled by `dl`.
fn dequantize_iq4_xs(block: &[u8], out: &mut [f32]) -> Result<(), String> {
    check_sizes(IqQuantKind::Iq4Xs, block.len(), out.len())?;
    let d = decode_f16_le(block[0], block[1]);
    let scales_h = u16::from_le_bytes([block[2], block[3]]);
    let scales_l = &block[4..8]; // 4 bytes, checked above.
    let qs = &block[8..136]; // 128 bytes, checked above.
    for ib in 0..8usize {
        // 6-bit per-sub-block scale, offset by 32 (ggml convention). ls is 0..=63, so (ls-32)
        // is -32..=31 — the scale may legitimately be negative or zero.
        let ls = ((scales_l[ib / 2] >> (4 * (ib % 2))) & 0x0F) as i32
            | ((((scales_h >> (2 * ib)) & 0x3) as i32) << 4);
        let dl = d * (ls - 32) as f32;
        let base = ib * 16; // qs byte offset for this sub-block
        let obase = ib * 32; // output offset for this sub-block
        for j in 0..16usize {
            let q = qs[base + j];
            // SECURITY: nibble is 0..=15, index into a 16-entry table is in-bounds (CWE-125).
            out[obase + j] = dl * KVALUES_IQ4NL[(q & 0x0F) as usize];
            out[obase + j + 16] = dl * KVALUES_IQ4NL[(q >> 4) as usize];
        }
    }
    Ok(())
}

/// Dequantize one IQ (super-)block into `out`.
///
/// # Parameters
/// - `kind`: the IQ format. Only [`IqQuantKind::Iq4Nl`] and [`IqQuantKind::Iq4Xs`] are supported.
/// - `block`: the raw on-disk block bytes; must be exactly `kind.block_bytes()` long.
/// - `out`: destination for the decoded weights; must be exactly `kind.block_elements()` long.
///
/// # Returns
/// `Ok(())` on success. `Err` if sizes mismatch (CWE-125 fail-closed) or the format is not
/// implemented (CWE-1068 fail-closed — never emit fabricated weights).
///
/// # Security
/// Fails closed on any size mismatch and on every unimplemented format. All indexing into the
/// codebook is provably in-bounds because a 4-bit nibble is always `0..=15`.
pub fn dequantize_iq_block(kind: IqQuantKind, block: &[u8], out: &mut [f32]) -> Result<(), String> {
    match kind {
        IqQuantKind::Iq4Nl => dequantize_iq4_nl(block, out),
        IqQuantKind::Iq4Xs => dequantize_iq4_xs(block, out),
        other => Err(format!(
            "IQ format {other:?} dequantization is not implemented; refusing to emit unverified \
             weights (integrity fail-closed, CWE-1068 — see docs/SECURITY-LOG.md 2026-12-20)"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // f16 1.0 = 0x3C00 -> LE [0x00, 0x3C]; f16 2.0 = 0x4000 -> LE [0x00, 0x40].
    const F16_ONE: [u8; 2] = [0x00, 0x3C];
    const F16_TWO: [u8; 2] = [0x00, 0x40];

    #[test]
    fn decode_f16_known_values() {
        assert_eq!(decode_f16_le(0x00, 0x3C), 1.0);
        assert_eq!(decode_f16_le(0x00, 0x40), 2.0);
        assert_eq!(decode_f16_le(0x00, 0xBC), -1.0); // 0xBC00 = -1.0
        assert_eq!(decode_f16_le(0x00, 0x00), 0.0);
        // Inf (0x7C00) and NaN (0x7E00) clamp to 0 (CWE-20).
        assert_eq!(decode_f16_le(0x00, 0x7C), 0.0);
        assert_eq!(decode_f16_le(0x00, 0x7E), 0.0);
    }

    #[test]
    fn iq4_nl_matches_reference_vectors() {
        // d = 1.0; every qs byte = 0x80 -> low nibble 0 (kvalues[0] = -127),
        // high nibble 8 (kvalues[8] = 1).
        let mut blk = vec![0u8; 18];
        blk[0..2].copy_from_slice(&F16_ONE);
        for b in blk.iter_mut().skip(2) {
            *b = 0x80;
        }
        let mut out = vec![0f32; 32];
        dequantize_iq_block(IqQuantKind::Iq4Nl, &blk, &mut out).unwrap();
        for v in &out[0..16] {
            assert_eq!(*v, -127.0);
        }
        for v in &out[16..32] {
            assert_eq!(*v, 1.0);
        }

        // d = 2.0; qs[0] = 0x0F -> low nibble 15 (kvalues[15] = 113), high nibble 0 (-127).
        let mut blk2 = vec![0u8; 18];
        blk2[0..2].copy_from_slice(&F16_TWO);
        blk2[2] = 0x0F;
        let mut out2 = vec![0f32; 32];
        dequantize_iq_block(IqQuantKind::Iq4Nl, &blk2, &mut out2).unwrap();
        assert_eq!(out2[0], 2.0 * 113.0); // 226.0
        assert_eq!(out2[16], 2.0 * -127.0); // -254.0
                                            // qs[1..16] = 0 -> both nibbles 0 -> kvalues[0] = -127, scaled by d = 2.
        assert_eq!(out2[1], 2.0 * -127.0);
        assert_eq!(out2[17], 2.0 * -127.0);
    }

    #[test]
    fn iq4_xs_matches_reference_vectors() {
        // d = 1.0. Build scales so sub-block 0 has ls = 33 (dl = 1) and sub-blocks 1..8 have
        // ls = 32 (dl = 0). ls = low4(scales_l) | (high2(scales_h) << 4).
        // Give every sub-block high-2-bits = 2 (-> + 32); only sub-block 0 gets low-4-bits = 1.
        let mut blk = vec![0u8; 136];
        blk[0..2].copy_from_slice(&F16_ONE);
        // scales_h: each of 8 sub-blocks uses a 2-bit field = 0b10 -> 0b1010_1010_1010_1010 = 0xAAAA.
        blk[2] = 0xAA;
        blk[3] = 0xAA;
        // scales_l[0] low nibble (sub-block 0) = 1; everything else 0.
        blk[4] = 0x01;
        // qs for sub-block 0 (bytes 8..24): qs[8] = 0x80 -> low nibble 0 (-127), high nibble 8 (1).
        // remaining sub-block-0 qs bytes stay 0 -> both nibbles 0 -> -127.
        blk[8] = 0x80;
        let mut out = vec![0f32; 256];
        dequantize_iq_block(IqQuantKind::Iq4Xs, &blk, &mut out).unwrap();
        // Sub-block 0, dl = 1.
        assert_eq!(out[0], -127.0); // qs[8] low nibble 0
        assert_eq!(out[16], 1.0); // qs[8] high nibble 8
        assert_eq!(out[1], -127.0); // qs[9] low nibble 0
        assert_eq!(out[17], -127.0); // qs[9] high nibble 0
                                     // Sub-blocks 1..8 have dl = 0 -> all weights zero.
        for v in &out[32..256] {
            assert_eq!(*v, 0.0);
        }
    }

    #[test]
    fn unimplemented_formats_fail_closed_not_fabricated() {
        // The previous implementation returned fabricated finite weights for these; it must now
        // return an error instead (integrity, CWE-1068).
        for k in [
            IqQuantKind::Iq1S,
            IqQuantKind::Iq1M,
            IqQuantKind::Iq2Xxs,
            IqQuantKind::Iq2Xs,
            IqQuantKind::Iq2S,
            IqQuantKind::Iq3Xxs,
            IqQuantKind::Iq3S,
        ] {
            assert!(!k.is_implemented());
            assert!(k.block_bytes().is_none());
            let block = vec![0u8; 256];
            let mut out = vec![0f32; k.block_elements()];
            let err = dequantize_iq_block(k, &block, &mut out).unwrap_err();
            assert!(err.contains("not implemented"), "unexpected error: {err}");
        }
    }

    #[test]
    fn short_or_long_block_fails_closed() {
        // CWE-125: wrong-sized blocks are rejected for implemented formats.
        let mut blk = vec![0u8; 18];
        blk[0..2].copy_from_slice(&F16_ONE);
        let mut out = vec![0f32; 32];
        assert!(dequantize_iq_block(IqQuantKind::Iq4Nl, &blk[..17], &mut out).is_err());
        assert!(dequantize_iq_block(IqQuantKind::Iq4Nl, &blk, &mut out[..31]).is_err());

        let blk_xs = vec![0u8; 136];
        let mut out_xs = vec![0f32; 256];
        assert!(dequantize_iq_block(IqQuantKind::Iq4Xs, &blk_xs[..135], &mut out_xs).is_err());
        assert!(dequantize_iq_block(IqQuantKind::Iq4Xs, &blk_xs, &mut out_xs[..255]).is_err());
    }
}
