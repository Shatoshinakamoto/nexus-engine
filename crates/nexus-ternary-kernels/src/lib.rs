// =============================================================================
// File: crates/nexus-ternary-kernels/src/lib.rs
// Purpose: Foundational 2-bit physical encoding types for Track 2 1.58-Bit
//          Ternary Execution Kernels ($W \in \{-1, 0, +1\}$, Milestone 3).
// Inputs/Outputs: Maps ternary values (`-1, 0, +1`) to 2-bit bit-packed codes
//                 (`0b00 = 0`, `0b01 = +1`, `0b10 = -1`).
// Trust Boundaries: Quantized weight buffers loaded into ternary execution kernels.
// Security Controls:
//   - CWE-20 (Improper Input Validation): Reserved 2-bit code `0b11` is safely
//     treated as `Zero` (`0`) so corrupted bitstreams cannot cause undefined
//     behavior or out-of-bounds table lookups.
// Dependencies: `serde` for serialization.
// =============================================================================

use serde::{Deserialize, Serialize};

/// Discrete 1.58-bit ternary weight states ($W \in \{-1, 0, +1\}$).
///
/// # Security
/// Decoding from 2-bit physical storage maps reserved bit pattern `0b11` safely
/// to [`TernaryValue::Zero`] (`CWE-20`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(i8)]
pub enum TernaryValue {
    /// Negative one (`-1`), encoded as `0b10`.
    NegOne = -1,
    /// Zero (`0`), encoded as `0b00` (skipped during sparse addition/subtraction).
    Zero = 0,
    /// Positive one (`+1`), encoded as `0b01`.
    PosOne = 1,
}

impl TernaryValue {
    /// Encodes a [`TernaryValue`] into its 2-bit physical representation
    /// (`0b00 = 0`, `0b01 = +1`, `0b10 = -1`).
    ///
    /// # Security
    /// Produces strictly bounded 2-bit values in `0..=2`.
    pub const fn to_two_bit_code(self) -> u8 {
        match self {
            Self::Zero => 0b00,
            Self::PosOne => 0b01,
            Self::NegOne => 0b10,
        }
    }

    /// Decodes a 2-bit code (`bits & 0b11`) into a [`TernaryValue`].
    ///
    /// # Security
    /// Safely maps reserved code `0b11` to [`TernaryValue::Zero`] (`CWE-20`).
    pub const fn from_two_bit_code(code: u8) -> Self {
        // SECURITY: Mask to 2 bits and map reserved 0b11 safely to Zero (CWE-20).
        match code & 0b11 {
            0b01 => Self::PosOne,
            0b10 => Self::NegOne,
            _ => Self::Zero,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ternary_two_bit_roundtrip() {
        for v in [TernaryValue::NegOne, TernaryValue::Zero, TernaryValue::PosOne] {
            assert_eq!(TernaryValue::from_two_bit_code(v.to_two_bit_code()), v);
        }
        assert_eq!(TernaryValue::from_two_bit_code(0b11), TernaryValue::Zero);
    }
}
