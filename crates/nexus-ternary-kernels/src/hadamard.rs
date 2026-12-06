//! Block-diagonal randomized Hadamard rotation for 4-bit weights (`Q4_0H`, arena lab L6).
//!
//! Purpose: 4-bit block quantization loses most accuracy on rows with a few large values (outliers). Rotating the
//! input dimension with an orthonormal transform spreads each outlier over its 64-wide block before rounding.
//! The arena ideas lab (docs/research/arena-ideas-catalog.md, L6) measured mean KL to the full model -12% to -24%
//! and perplexity 37.5->34.7, 4.76->4.43, 5.49->4.81 against plain Q4_0 on three real models.
//!
//! Math: with `R = D * H` (`D` a fixed +-1 diagonal, `H` block-diagonal orthonormal 64-point Hadamard, symmetric),
//! `R * R^T = I`, so `W x = (W R)(R^T x)`. The converter stores `Q4_0(W R)`; at run time the input is rotated
//! with `R^T x = H (D x)` per 64-block. Both directions use [`rotate_in_place`] (`H` is symmetric).
//!
//! The sign pattern is the same for every tensor and depends only on the column index (a fixed splitmix64
//! stream), so renaming or slicing tensors can never pair weights with the wrong rotation.
//!
//! Security: lengths are checked before any indexing (CWE-125); no `unsafe`; the sign stream is not a secret and
//! is not used for anything security-related (it is a fixed public constant, so no CSPRNG is needed).
//! Attribution: rotation-before-quantization follows QuaRot (Ashkboos et al., 2024) and QuIP# (Tseng et al.,
//! 2024), as suggested by Arena `arena-nexus-engine` (EXP-N2, llm-next M1).

use crate::TernaryError;

/// Rotation block width. Rows must have a multiple of this many columns.
pub const BLOCK: usize = 64;

/// Fixed seed of the public sign stream (format constant of `Q4_0H`; changing it breaks existing files).
const SIGN_SEED: u64 = 0x4E58_5148_6164_3634; // "NXQHad64"

/// splitmix64 step: a well-known 64-bit mixer, used here only to make a fixed, reproducible sign pattern.
fn splitmix64(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// The sign (`1.0` or `-1.0`) of column `j`.
#[inline]
pub fn sign(j: usize) -> f32 {
    if splitmix64(SIGN_SEED ^ j as u64) & 1 == 0 {
        1.0
    } else {
        -1.0
    }
}

/// The signs of columns `0..cols`.
pub fn signs(cols: usize) -> Vec<f32> {
    (0..cols).map(sign).collect()
}

/// Applies `x <- H64 (D x)` per 64-wide block, in place. `signs` must hold `x.len()` values from [`signs`].
///
/// # Errors
/// `x.len()` not a multiple of 64, or `signs.len() != x.len()`.
///
/// # Security
/// Checks both lengths before indexing (CWE-125).
pub fn rotate_in_place(x: &mut [f32], signs: &[f32]) -> Result<(), TernaryError> {
    if !x.len().is_multiple_of(BLOCK) || signs.len() != x.len() {
        return Err(TernaryError::InputLengthMismatch {
            expected: signs.len(),
            found: x.len(),
        });
    }
    for (v, s) in x.iter_mut().zip(signs) {
        *v *= s;
    }
    for block in x.chunks_exact_mut(BLOCK) {
        fwht64(block);
    }
    Ok(())
}

/// Inverse of [`rotate_in_place`]: `x <- D (H64 x)` per block (used to rebuild original weights from `Q4_0H`).
///
/// # Errors
/// Same as [`rotate_in_place`].
pub fn unrotate_in_place(x: &mut [f32], signs: &[f32]) -> Result<(), TernaryError> {
    if !x.len().is_multiple_of(BLOCK) || signs.len() != x.len() {
        return Err(TernaryError::InputLengthMismatch {
            expected: signs.len(),
            found: x.len(),
        });
    }
    for block in x.chunks_exact_mut(BLOCK) {
        fwht64(block);
    }
    for (v, s) in x.iter_mut().zip(signs) {
        *v *= s;
    }
    Ok(())
}

/// Rotates (`unrotate == false`) or un-rotates every row of a row-major `rows x cols` matrix in place.
///
/// # Errors
/// `w.len()` not `rows * cols`, or `cols` not a multiple of 64.
pub fn rotate_rows(w: &mut [f32], cols: usize, unrotate: bool) -> Result<(), TernaryError> {
    if cols == 0 || !cols.is_multiple_of(BLOCK) || !w.len().is_multiple_of(cols) {
        return Err(TernaryError::InputLengthMismatch { expected: cols, found: w.len() });
    }
    let s = signs(cols);
    for row in w.chunks_exact_mut(cols) {
        if unrotate {
            unrotate_in_place(row, &s)?;
        } else {
            rotate_in_place(row, &s)?;
        }
    }
    Ok(())
}

/// Orthonormal fast Walsh-Hadamard transform of one 64-value block (6 butterfly stages, then `1/8`).
fn fwht64(b: &mut [f32]) {
    let mut h = 1;
    while h < BLOCK {
        for i in (0..BLOCK).step_by(2 * h) {
            for j in i..i + h {
                let (a, c) = (b[j], b[j + h]);
                b[j] = a + c;
                b[j + h] = a - c;
            }
        }
        h *= 2;
    }
    // 1/sqrt(64) makes H orthonormal, so H * H = I.
    for v in b.iter_mut() {
        *v *= 0.125;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotation_is_its_own_inverse_up_to_signs_and_keeps_dot_products() {
        let n = 192;
        let s = signs(n);
        let w: Vec<f32> = (0..n).map(|i| ((i * 37) % 11) as f32 - 5.0).collect();
        let x: Vec<f32> = (0..n).map(|i| ((i * 13) % 7) as f32 * 0.25 - 0.7).collect();
        let (mut wr, mut xr) = (w.clone(), x.clone());
        rotate_in_place(&mut wr, &s).unwrap();
        rotate_in_place(&mut xr, &s).unwrap();
        let d0: f32 = w.iter().zip(&x).map(|(a, b)| a * b).sum();
        let d1: f32 = wr.iter().zip(&xr).map(|(a, b)| a * b).sum();
        assert!((d0 - d1).abs() < 1e-3 * d0.abs().max(1.0), "{d0} vs {d1}");
        // H is symmetric and orthonormal: applying H again then D gives back the input.
        let mut back = wr.clone();
        unrotate_in_place(&mut back, &s).unwrap();
        assert!(back.iter().zip(&w).all(|(a, b)| (a - b).abs() < 1e-4));
    }

    #[test]
    fn signs_are_fixed_and_balanced() {
        let s = signs(4096);
        assert_eq!(s, signs(4096));
        let neg = s.iter().filter(|v| **v < 0.0).count();
        assert!((1800..2300).contains(&neg), "{neg}");
    }

    #[test]
    fn refuses_bad_lengths() {
        let mut x = vec![0.0; 63];
        assert!(rotate_in_place(&mut x, &signs(63)).is_err());
        let mut y = vec![0.0; 64];
        assert!(rotate_in_place(&mut y, &signs(128)).is_err());
    }
}
