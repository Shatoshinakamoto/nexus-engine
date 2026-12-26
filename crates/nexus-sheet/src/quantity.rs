// =============================================================================
// File: crates/nexus-sheet/src/quantity.rs
// Purpose: unit-checked settings (row OMS-E4 of docs/roadmap/OMASHEET-CONCEPTS-PLAN.md): one shared way to read a
//          size, a time or a rate from an environment variable, a flag or a config file. `10GiB`, `250ms` and `1.5h`
//          are read with their unit; a bare number keeps the unit the setting has always had, so old values still
//          work. A time where a size is expected is refused with both dimensions named.
// Inputs:  setting text (UNTRUSTED: environment, files, HTTP bodies).
// Outputs: an exact amount in the unit asked for, or a message that says what to write (never the whole input back).
// Security controls: CWE-1284 / CWE-20 (allow-listed units, dimension and range checked), CWE-190 (exact rationals,
//          then a checked conversion to u64), CWE-400 (64-byte cap), CWE-117 (input is not echoed), NIST SI-10.
// Dependencies: crate::expr (number reader), crate::units, num-rational.
// =============================================================================

use crate::expr;
use crate::units::{self, Dim};
use num_rational::BigRational;
use num_traits::ToPrimitive;

/// Longest setting text read. SECURITY: bounds parsing work (CWE-400).
pub const MAX_TEXT: usize = 64;

/// Reads `text` as an amount of `unit`. A bare number is taken to be in `unit` already.
///
/// # Errors
/// Not a number, an unknown unit, or a unit of another dimension (`a time (Time) where GiB (Data) is expected`).
pub fn amount(text: &str, unit: &str) -> Result<BigRational, String> {
    let want = units::parse(unit)?;
    let t = text.trim();
    let example = || format!("write a number with a unit, such as `10{unit}`");
    if t.is_empty() || t.len() > MAX_TEXT {
        return Err(format!("not a quantity: {}", example()));
    }
    let (n, used) = expr::number_prefix(t, true)
        .map_err(|_| {
            format!(
                "unknown unit or bad number: {}; units: {}",
                example(),
                units::ATOMS
            )
        })?
        .ok_or_else(|| format!("not a quantity: {}", example()))?;
    if used != t.len() || n.unc.is_some() {
        return Err(format!("not a quantity: {}", example()));
    }
    // `hint` is set exactly when a unit was written (`%` included); without one the setting's own unit applies.
    if n.dim == Dim::NONE && n.hint.is_none() {
        return Ok(n.v);
    }
    // SECURITY: a wrong dimension is refused, never converted or ignored (CWE-1284).
    if n.dim != want.dim {
        return Err(format!(
            "this setting measures {} (such as `10{unit}`), not {}",
            want.dim.name(),
            n.dim.name()
        ));
    }
    Ok(n.v / want.factor)
}

/// Reads `text` (bare numbers are in `unit`) and returns it as a whole number of `base`, rounded to the nearest,
/// inside `min..=max` (both in `base`). Example: `whole("1.5GiB", "MiB", "B", 0, 1 << 40)`.
///
/// # Errors
/// As [`amount`], or out of range (the allowed range is named, the value is not echoed).
pub fn whole(text: &str, unit: &str, base: &str, min: u64, max: u64) -> Result<u64, String> {
    let u = units::parse(unit)?;
    let b = units::parse(base)?;
    if u.dim != b.dim {
        return Err("the setting's units do not match each other".into());
    }
    let v = amount(text, unit)? * u.factor / b.factor;
    // SECURITY: exact value first, then a checked conversion, so a huge number can't wrap (CWE-190).
    v.round()
        .to_integer()
        .to_u64()
        .filter(|n| (min..=max).contains(n))
        .ok_or_else(|| format!("out of range: {min} to {max} {base}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_numbers_keep_their_old_unit() {
        assert_eq!(whole("10", "GiB", "B", 0, u64::MAX), Ok(10 << 30));
        assert_eq!(whole("0.5", "GiB", "B", 0, u64::MAX), Ok(1 << 29));
        assert_eq!(whole(" 90 ", "s", "s", 0, 86_400), Ok(90));
    }

    #[test]
    fn units_are_converted_exactly() {
        assert_eq!(whole("10GB", "GiB", "B", 0, u64::MAX), Ok(10_000_000_000));
        assert_eq!(whole("1536 MiB", "GiB", "MiB", 0, 1 << 30), Ok(1536));
        assert_eq!(whole("1.5h", "s", "s", 0, 86_400), Ok(5_400));
        assert_eq!(whole("2s", "ms", "ms", 0, 10_000), Ok(2_000));
    }

    #[test]
    fn wrong_dimension_and_bad_text_are_refused() {
        let e = whole("10s", "GiB", "B", 0, u64::MAX).unwrap_err();
        assert!(e.contains("measures Data") && e.contains("not Time"), "{e}");
        let e = whole("5GiB", "s", "s", 0, 60).unwrap_err();
        assert!(e.contains("measures Time") && e.contains("not Data"), "{e}");
        let long = "9".repeat(65);
        for bad in [
            "",
            "GiB",
            "-1",
            "10 parsec",
            "1GiB extra",
            "10(3)",
            "NaN",
            "inf",
            "50%",
            &long,
        ] {
            assert!(whole(bad, "GiB", "B", 0, u64::MAX).is_err(), "{bad}");
        }
        assert!(whole("1e30", "GiB", "B", 0, u64::MAX)
            .unwrap_err()
            .contains("out of range"));
        // The input is never repeated in the message (CWE-117).
        assert!(!amount("evil\u{1b}[2J", "s").unwrap_err().contains('\u{1b}'));
    }
}
