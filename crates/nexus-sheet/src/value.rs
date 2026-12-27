// =============================================================================
// File: crates/nexus-sheet/src/value.rs
// Purpose: values of `.nxs` sheets (row OMS-E1; concepts C2-C5 of docs/roadmap/OMASHEET-CONCEPTS-PLAN.md):
//          exact rational numbers in base units with a dimension, an optional first-order uncertainty and a
//          display-unit hint; booleans; text; empty cells. Arithmetic checks dimensions before it computes.
// Inputs:  values built by the evaluator from UNTRUSTED sheet text.
// Outputs: new values or an error message (never a panic).
// Security controls: every result's numerator and denominator are capped at MAX_BITS bits, so repeated
//          multiplication cannot exhaust memory (CWE-400, CWE-190 class: no silent overflow, exact or refused).
// Dependencies: num-rational / num-bigint (exact), f64 only for the uncertainty estimate.
// =============================================================================

use crate::units::{Dim, Unit};
use num_bigint::BigInt;
use num_rational::BigRational;
use num_traits::{Signed, ToPrimitive, Zero};
use std::cmp::Ordering;

/// Largest numerator or denominator, in bits. SECURITY: bounds big-number growth (CWE-400).
pub const MAX_BITS: u64 = 4096;

/// A number: exact value in base units, dimension, uncertainty (base units, one standard error) and the unit it
/// should be shown in.
#[derive(Clone, Debug, PartialEq)]
pub struct Num {
    /// Exact value in base units (seconds, bytes, tokens).
    pub v: BigRational,
    /// First-order standard uncertainty in base units, if any.
    pub unc: Option<f64>,
    /// Dimension.
    pub dim: Dim,
    /// Display unit ("value is not format": only used when printing).
    pub hint: Option<Unit>,
}

/// Any cell value.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    /// A number.
    Num(Num),
    /// A boolean.
    Bool(bool),
    /// Text.
    Text(String),
    /// An empty cell.
    Empty,
}

impl Num {
    /// A plain number with no unit.
    pub fn plain(v: BigRational) -> Num {
        Num {
            v,
            unc: None,
            dim: Dim::NONE,
            hint: None,
        }
    }

    /// A number written in `unit` (converted to base units).
    pub fn with_unit(v: BigRational, unit: &Unit) -> Num {
        let hint = if unit.text == "%" || unit.dim != Dim::NONE {
            Some(unit.clone())
        } else {
            None
        };
        Num {
            v: v * &unit.factor,
            unc: None,
            dim: unit.dim,
            hint,
        }
    }

    fn checked(self) -> Result<Num, String> {
        // SECURITY: refuse numbers that grew past the cap instead of letting them grow without bound (CWE-400).
        if self.v.numer().bits() > MAX_BITS || self.v.denom().bits() > MAX_BITS {
            return Err(format!("number too large (over {MAX_BITS} bits)"));
        }
        if let Some(u) = self.unc {
            if !u.is_finite() || u < 0.0 {
                return Err("uncertainty is not a finite, non-negative number".into());
            }
        }
        Ok(self)
    }

    fn f(&self) -> f64 {
        self.v.to_f64().unwrap_or(f64::NAN)
    }
}

fn same_dim(op: &str, a: &Num, b: &Num) -> Result<(), String> {
    if a.dim != b.dim {
        return Err(format!(
            "cannot {op} {} and {}: they measure {} and {}",
            unit_of(a),
            unit_of(b),
            a.dim.name(),
            b.dim.name()
        ));
    }
    Ok(())
}

fn unit_of(n: &Num) -> String {
    n.hint.as_ref().map(|u| u.text.clone()).unwrap_or_else(|| {
        if n.dim == Dim::NONE {
            "a number".into()
        } else {
            n.dim.name()
        }
    })
}

fn hint_for(dim: Dim, a: &Option<Unit>, b: &Option<Unit>, joiner: &str) -> Option<Unit> {
    if dim == Dim::NONE {
        return None;
    }
    match (a, b) {
        (Some(x), Some(y)) if x.dim != Dim::NONE && y.dim != Dim::NONE => {
            crate::units::parse(&format!("{}{}{}", x.text, joiner, y.text))
                .ok()
                .filter(|u| u.dim == dim)
        }
        (Some(x), _) if x.dim == dim => Some(x.clone()),
        (_, Some(y)) if y.dim == dim => Some(y.clone()),
        _ => None,
    }
}

/// Adds two numbers (same dimension). Uncertainties add in quadrature.
pub fn add(a: &Num, b: &Num, sub: bool) -> Result<Num, String> {
    same_dim(if sub { "subtract" } else { "add" }, a, b)?;
    let v = if sub { &a.v - &b.v } else { &a.v + &b.v };
    let unc = quad(a.unc, b.unc);
    let hint = a
        .hint
        .clone()
        .or_else(|| b.hint.clone())
        .filter(|h| h.dim == a.dim);
    Num {
        v,
        unc,
        dim: a.dim,
        hint,
    }
    .checked()
}

fn quad(a: Option<f64>, b: Option<f64>) -> Option<f64> {
    match (a, b) {
        (None, None) => None,
        (x, y) => Some((x.unwrap_or(0.0).powi(2) + y.unwrap_or(0.0).powi(2)).sqrt()),
    }
}

/// Multiplies or divides; relative uncertainties add in quadrature (first order, independent operands).
pub fn mul(a: &Num, b: &Num, div: bool) -> Result<Num, String> {
    if div && b.v.is_zero() {
        return Err("division by zero".into());
    }
    let v = if div { &a.v / &b.v } else { &a.v * &b.v };
    let dim = if div {
        a.dim.per(b.dim)
    } else {
        a.dim.times(b.dim)
    };
    if !dim.in_range() {
        return Err("unit power too large".into());
    }
    // Absolute form of the same first-order rule: the relative form divides by the value and fails at 0 ± u.
    let unc = match (a.unc, b.unc) {
        (None, None) => None,
        (ua, ub) => {
            let (x, y) = (a.f().abs(), b.f().abs());
            let (ua, ub) = (ua.unwrap_or(0.0), ub.unwrap_or(0.0));
            Some(if div {
                (ua / y).hypot(x * ub / (y * y))
            } else {
                (ua * y).hypot(x * ub)
            })
        }
    };
    let hint = hint_for(dim, &a.hint, &b.hint, if div { "/" } else { "*" });
    Num { v, unc, dim, hint }.checked()
}

/// Raises to a whole power in -16..=16.
pub fn pow(a: &Num, e: &Num) -> Result<Num, String> {
    if e.dim != Dim::NONE || !e.v.is_integer() {
        return Err("an exponent must be a whole plain number".into());
    }
    let n =
        e.v.to_integer()
            .to_i32()
            .filter(|n| n.abs() <= 16)
            .ok_or("exponents must be -16..16")?;
    if n < 0 && a.v.is_zero() {
        return Err("division by zero".into());
    }
    let mag = num_traits::pow(a.v.clone(), n.unsigned_abs() as usize);
    let v = if n < 0 {
        BigRational::from_integer(BigInt::from(1)) / mag
    } else {
        mag
    };
    let mut dim = Dim::NONE;
    for _ in 0..n.abs() {
        dim = if n > 0 {
            dim.times(a.dim)
        } else {
            dim.per(a.dim)
        };
    }
    if !dim.in_range() {
        return Err("unit power too large".into());
    }
    // |n| * |a|^(n-1) * u: also defined at a = 0 for whole powers above 0.
    let unc = a.unc.map(|u| match n {
        0 => 0.0,
        n => f64::from(n.abs()) * a.f().abs().powi(n - 1) * u,
    });
    Num {
        v,
        unc,
        dim,
        hint: None,
    }
    .checked()
}

/// Compares two numbers of the same dimension by value (the uncertainty is ignored).
pub fn cmp(a: &Num, b: &Num) -> Result<Ordering, String> {
    same_dim("compare", a, b)?;
    Ok(a.v.cmp(&b.v))
}

/// Converts a number to be shown in `unit` (same dimension).
pub fn to_unit(a: &Num, unit: &Unit) -> Result<Num, String> {
    if a.dim != unit.dim {
        return Err(format!(
            "cannot show {} in {}: they measure {} and {}",
            unit_of(a),
            unit.text,
            a.dim.name(),
            unit.dim.name()
        ));
    }
    Ok(Num {
        hint: Some(unit.clone()),
        ..a.clone()
    })
}

/// Rounds a rational to `places` decimals (half away from zero) and writes it without trailing zeros.
pub fn decimal(v: &BigRational, places: u32) -> String {
    let scale = BigInt::from(10).pow(places);
    let scaled = v * BigRational::from_integer(scale.clone());
    let r = scaled.round().to_integer();
    let neg = r.is_negative();
    let digits = r.abs().to_string();
    let p = places as usize;
    let digits = if digits.len() <= p {
        format!("{}{}", "0".repeat(p + 1 - digits.len()), digits)
    } else {
        digits
    };
    let (int, frac) = digits.split_at(digits.len() - p);
    let frac = frac.trim_end_matches('0');
    let body = if frac.is_empty() {
        int.to_string()
    } else {
        format!("{int}.{frac}")
    };
    if neg && body.chars().any(|c| c != '0' && c != '.') {
        format!("-{body}")
    } else {
        body
    }
}

/// Formats a number in its display unit. With an uncertainty, the value is rounded to the uncertainty's second
/// significant digit and written `v ± u unit`. `exact` writes the exact fraction instead.
pub fn format_num(n: &Num, exact: bool) -> String {
    let (v, factor_f) = match &n.hint {
        Some(u) => (&n.v / &u.factor, u.factor.to_f64().unwrap_or(1.0)),
        None => (n.v.clone(), 1.0),
    };
    let unit = n
        .hint
        .as_ref()
        .map(|u| {
            if u.text == "%" {
                "%".to_string()
            } else {
                format!(" {}", u.text)
            }
        })
        .unwrap_or_default();
    let unit = if n.hint.is_none() && n.dim != Dim::NONE {
        format!(" [{}]", n.dim.name())
    } else {
        unit
    };
    if exact {
        return format!("{v}{unit}");
    }
    match n.unc {
        Some(u) if u > 0.0 => {
            let u = u / factor_f;
            let places = (2 - 1 - u.log10().floor() as i32).clamp(0, 12) as u32;
            let ur = BigRational::from_float(u).unwrap_or_else(BigRational::zero);
            format!("{} ± {}{}", decimal(&v, places), decimal(&ur, places), unit)
        }
        _ => format!("{}{}", decimal(&v, 6), unit),
    }
}

/// Formats a number with its uncertainty in the last digits, `21.3(18) tok/s` for `21.3 ± 1.8 tok/s`. The text reads
/// back as the same rounded number (`expr::number_prefix`). Numbers without an uncertainty print as usual.
pub fn format_concise(n: &Num) -> String {
    let factor = n.hint.as_ref().map(|u| u.factor.clone());
    let one = || BigRational::from_integer(BigInt::from(1));
    let f = factor.unwrap_or_else(one);
    let u = match n.unc {
        Some(u) if u > 0.0 => u / f.to_f64().unwrap_or(1.0),
        _ => return format_num(n, false),
    };
    let places = (1 - u.log10().floor() as i32).clamp(0, 12) as u32;
    let scale = BigRational::from_integer(BigInt::from(10).pow(places));
    let digits = BigRational::from_float(u)
        .map(|u| (u * &scale).round().to_integer())
        .unwrap_or_default();
    if digits.is_zero() {
        // The uncertainty is below twelve decimals: `x(0)` would claim an exact value.
        return format_num(n, false);
    }
    // Trailing zeros are kept: the digits in brackets line up with the last digits written.
    let r = (&n.v / &f * &scale).round().to_integer();
    let sign = if r.is_negative() { "-" } else { "" };
    let mut body = format!("{:0>w$}", r.abs().to_string(), w = places as usize + 1);
    if places > 0 {
        body.insert(body.len() - places as usize, '.');
    }
    let unit = match &n.hint {
        Some(u) if u.text == "%" => "%".to_string(),
        Some(u) => format!(" {}", u.text),
        None if n.dim != Dim::NONE => format!(" [{}]", n.dim.name()),
        None => String::new(),
    };
    format!("{sign}{body}({digits}){unit}")
}

/// Formats any value for a table cell.
pub fn format_value(v: &Value, exact: bool) -> String {
    match v {
        Value::Num(n) => format_num(n, exact),
        Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Value::Text(t) => t.clone(),
        Value::Empty => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::units::parse;

    fn q(n: i64, d: i64, u: &str) -> Num {
        Num::with_unit(BigRational::new(n.into(), d.into()), &parse(u).unwrap())
    }

    fn int(n: i64) -> BigRational {
        BigRational::from_integer(BigInt::from(n))
    }

    #[test]
    fn exact_and_units() {
        let s = add(&q(1, 1, "s"), &q(250, 1, "ms"), false).unwrap();
        assert_eq!(format_num(&s, false), "1.25 s");
        let e = add(&q(1, 1, "s"), &q(1, 1, "GB"), false).unwrap_err();
        assert_eq!(e, "cannot add s and GB: they measure Time and Data");
        let third = mul(&Num::plain(int(1)), &Num::plain(int(3)), true).unwrap();
        let sixth = mul(&Num::plain(int(1)), &Num::plain(int(6)), true).unwrap();
        assert_eq!(
            add(&third, &sixth, false).unwrap().v,
            BigRational::new(1.into(), 2.into())
        );
    }

    #[test]
    fn rate_hint_and_uncertainty() {
        let r = mul(&q(10, 1, "GB"), &q(2, 1, "s"), true).unwrap();
        assert_eq!(format_num(&r, false), "5 GB/s");
        let mut a = q(100, 1, "ms");
        a.unc = Some(0.002);
        assert_eq!(format_num(&a, false), "100 ± 2 ms");
    }

    #[test]
    fn concise_uncertainty_reads_back() {
        let mut a = q(213, 10, "tok/s");
        a.unc = Some(1.8);
        assert_eq!(format_concise(&a), "21.3(18) tok/s");
        a.unc = Some(0.04);
        assert_eq!(format_concise(&a), "21.300(40) tok/s");
        let (back, used) = crate::expr::number_prefix("21.300(40) tok/s", true)
            .unwrap()
            .unwrap();
        assert_eq!(used, 16);
        assert_eq!(back.v, a.v);
        assert!((back.unc.unwrap() - 0.04).abs() < 1e-9);
        let mut p = q(821, 10, "%");
        p.unc = Some(0.004);
        assert_eq!(format_concise(&p), "82.10(40)%");
        p.v = -p.v;
        assert_eq!(format_concise(&p), "-82.10(40)%");
        // Without an uncertainty the usual text is kept.
        assert_eq!(format_concise(&q(5, 1, "ms")), "5 ms");
    }

    #[test]
    fn caps_growth() {
        let big = Num::plain(BigRational::from_integer(BigInt::from(2).pow(3000)));
        assert!(mul(&big, &big, false).is_err());
    }
}
