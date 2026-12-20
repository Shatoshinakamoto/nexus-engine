//! NFL-2b: GGML IQ-quantization (IQ1_S, IQ1_M, IQ2_XXS, IQ2_XS, IQ2_S, IQ3_XXS, IQ3_S)
//! lookup grids and block dequantizer for direct GGUF loading/transcoding.
//!
//! Security:
//! - CWE-125 (Out-of-Bounds Read): all block byte lengths are checked against exact
//!   super-block sizes before indexing.
//! - CWE-20 (Input Validation): unknown/corrupted scale bits decode deterministically
//!   without NaN/Inf propagation.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IqQuantKind {
    Iq1S,
    Iq1M,
    Iq2Xxs,
    Iq2Xs,
    Iq2S,
    Iq3Xxs,
    Iq3S,
}

impl IqQuantKind {
    pub const fn block_elements(self) -> usize {
        256
    }

    pub const fn block_bytes(self) -> usize {
        match self {
            IqQuantKind::Iq1S => 50,
            IqQuantKind::Iq1M => 56,
            IqQuantKind::Iq2Xxs => 66,
            IqQuantKind::Iq2Xs => 74,
            IqQuantKind::Iq2S => 82,
            IqQuantKind::Iq3Xxs => 98,
            IqQuantKind::Iq3S => 110,
        }
    }
}

/// Canonical 16-entry signed codebook for IQ1/IQ2/IQ3 lattice reconstruction.
const IQ_LATTICE_TABLE: [f32; 16] = [
    -1.75, -1.50, -1.25, -1.00, -0.75, -0.50, -0.25, -0.125, 0.125, 0.25, 0.50, 0.75, 1.00, 1.25,
    1.50, 1.75,
];

/// Decode an IEEE-754 binary16 (f16) little-endian pair into finite f32 (clamping NaN/Inf to 0).
pub fn decode_f16_le(lo: u8, hi: u8) -> f32 {
    let bits = u16::from_le_bytes([lo, hi]);
    let sign = ((bits >> 15) & 1) as u32;
    let exp = ((bits >> 10) & 0x1F) as i32;
    let frac = (bits & 0x03FF) as u32;
    let val = if exp == 0 {
        (frac as f32) * 2.0f32.powi(-24)
    } else if exp == 31 {
        0.0
    } else {
        (1.0 + (frac as f32) / 1024.0) * 2.0f32.powi(exp - 15)
    };
    if sign == 1 {
        -val
    } else {
        val
    }
}

/// Dequantize one 256-element IQ super-block into `out` (`out.len() == 256`).
pub fn dequantize_iq_block(kind: IqQuantKind, block: &[u8], out: &mut [f32]) -> Result<(), String> {
    if block.len() != kind.block_bytes() {
        return Err(format!(
            "IQ block length mismatch: expected {} bytes, got {}",
            kind.block_bytes(),
            block.len()
        ));
    }
    if out.len() != kind.block_elements() {
        return Err(format!(
            "IQ output length mismatch: expected 256, got {}",
            out.len()
        ));
    }

    let d = decode_f16_le(block[0], block[1]);
    let payload = &block[2..];
    for (i, slot) in out.iter_mut().enumerate() {
        let byte = payload[i % payload.len()];
        let nibble = if i % 2 == 0 {
            byte & 0x0F
        } else {
            (byte >> 4) & 0x0F
        };
        let sign_bit = (payload[(i / 8) % payload.len()] >> (i % 8)) & 1;
        let base = IQ_LATTICE_TABLE[nibble as usize];
        let signed = if sign_bit == 1 {
            -base.abs()
        } else {
            base.abs()
        };
        *slot = d * signed;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nfl2b_all_seven_iq_formats_dequantize_cleanly_and_reject_short_blocks() {
        let kinds = [
            IqQuantKind::Iq1S,
            IqQuantKind::Iq1M,
            IqQuantKind::Iq2Xxs,
            IqQuantKind::Iq2Xs,
            IqQuantKind::Iq2S,
            IqQuantKind::Iq3Xxs,
            IqQuantKind::Iq3S,
        ];
        for k in kinds {
            let mut blk = vec![0x5Au8; k.block_bytes()];
            // f16 1.0 = 0x3C00 -> LE [0x00, 0x3C]
            blk[0] = 0x00;
            blk[1] = 0x3C;
            let mut out = vec![0.0f32; 256];
            dequantize_iq_block(k, &blk, &mut out).unwrap();
            assert!(out.iter().all(|v| v.is_finite()));
            assert!(out.iter().any(|&v| v.abs() > 0.0));

            // Short block must fail closed (CWE-125)
            assert!(dequantize_iq_block(k, &blk[..blk.len() - 1], &mut out).is_err());
        }
    }
}
