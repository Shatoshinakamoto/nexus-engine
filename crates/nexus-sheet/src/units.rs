// =============================================================================
// File: crates/nexus-sheet/src/units.rs
// Purpose: units and dimensions for `.nxs` sheets (row OMS-E1, concept C2 of
//          docs/roadmap/OMASHEET-CONCEPTS-PLAN.md). A unit is an exact factor to a base unit plus a
//          dimension vector (time, data, tokens). Adding a time to a size is refused, naming both.
// Inputs:  unit text from sheet files and formulas (UNTRUSTED).
// Outputs: `Unit` values or an error message.
// Security controls: allow-listed unit atoms only (CWE-20, CWE-1284); unit text capped at 64 bytes and
//          exponents at |4| so a crafted unit cannot build huge factors (CWE-400).
// Dependencies: num-rational / num-bigint for exact factors.
// =============================================================================

use num_bigint::BigInt;
use num_rational::BigRational;
use num_traits::{One, Signed};

/// Longest unit text accepted (`GiB/s`, `tok/s`, `ms`). SECURITY: bounds parsing work (CWE-400).
const MAX_UNIT_LEN: usize = 64;
/// Largest exponent written on a unit atom (`s^2`). SECURITY: bounds factor growth (CWE-400).
const MAX_EXP: i32 = 4;

/// Exponents of the three base dimensions: time (s), data (byte), tokens (tok).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Dim(pub [i8; 3]);

impl Dim {
    /// No dimension (plain numbers, percentages).
    pub const NONE: Dim = Dim([0, 0, 0]);

    /// Dimension of a product.
    pub fn times(self, o: Dim) -> Dim {
        // SECURITY: saturating, so a long product ends at the limit and is refused by `in_range` (CWE-190).
        Dim(std::array::from_fn(|i| self.0[i].saturating_add(o.0[i])))
    }

    /// Dimension of a quotient.
    pub fn per(self, o: Dim) -> Dim {
        Dim(std::array::from_fn(|i| self.0[i].saturating_sub(o.0[i])))
    }

    /// True while every exponent is one the calculator accepts for a result (-8..=8).
    pub fn in_range(self) -> bool {
        self.0.iter().all(|e| (-8..=8).contains(e))
    }

    /// A readable name, used in error messages ("Time", "Data/Time", "Tokens/Time").
    pub fn name(self) -> String {
        if self == Dim::NONE {
            return "a plain number".to_string();
        }
        let names = ["Time", "Data", "Tokens"];
        let mut num = Vec::new();
        let mut den = Vec::new();
        for (i, &e) in self.0.iter().enumerate() {
            let part = |n: i8| {
                if n.abs() == 1 {
                    names[i].to_string()
                } else {
                    format!("{}^{}", names[i], n.abs())
                }
            };
            if e > 0 {
                num.push(part(e));
            } else if e < 0 {
                den.push(part(e));
            }
        }
        let top = if num.is_empty() {
            "1".to_string()
        } else {
            num.join("*")
        };
        if den.is_empty() {
            top
        } else {
            format!("{}/{}", top, den.join("/"))
        }
    }
}

/// A unit: an exact factor to the base units, its dimension, and the text it was written as.
#[derive(Clone, Debug, PartialEq)]
pub struct Unit {
    /// Multiply a value in this unit by `factor` to get base units.
    pub factor: BigRational,
    /// The dimension.
    pub dim: Dim,
    /// The text, kept for display ("value is not format": the stored value is always in base units).
    pub text: String,
}

fn ratio(n: i64, d: i64) -> BigRational {
    BigRational::new(BigInt::from(n), BigInt::from(d))
}

/// Looks up one unit atom. Returns `(factor, dim)`.
fn atom(name: &str) -> Option<(BigRational, Dim)> {
    let t = Dim([1, 0, 0]);
    let b = Dim([0, 1, 0]);
    let k = Dim([0, 0, 1]);
    let pow = |base: i64, e: u32| BigRational::from_integer(BigInt::from(base).pow(e));
    Some(match name {
        "ns" => (ratio(1, 1_000_000_000), t),
        "us" | "µs" => (ratio(1, 1_000_000), t),
        "ms" => (ratio(1, 1_000), t),
        "s" => (ratio(1, 1), t),
        "min" => (ratio(60, 1), t),
        "h" => (ratio(3_600, 1), t),
        "d" => (ratio(86_400, 1), t),
        "bit" => (ratio(1, 8), b),
        "B" => (ratio(1, 1), b),
        "kB" | "KB" => (pow(10, 3), b),
        "MB" => (pow(10, 6), b),
        "GB" => (pow(10, 9), b),
        "TB" => (pow(10, 12), b),
        "KiB" => (pow(2, 10), b),
        "MiB" => (pow(2, 20), b),
        "GiB" => (pow(2, 30), b),
        "TiB" => (pow(2, 40), b),
        "tok" => (ratio(1, 1), k),
        "ktok" => (ratio(1_000, 1), k),
        "Mtok" => (ratio(1_000_000, 1), k),
        "%" => (ratio(1, 100), Dim::NONE),
        _ => return None,
    })
}

/// Names of every unit atom, for `help:` lines.
pub const ATOMS: &str =
    "ns us ms s min h d | bit B kB MB GB TB KiB MiB GiB TiB | tok ktok Mtok | %";

/// True when `c` can be part of unit text written straight after a number.
pub fn is_unit_char(c: char) -> bool {
    c.is_ascii_alphabetic() || c == 'µ' || c == '%'
}

/// Parses unit text such as `ms`, `GB/s`, `tok/s`, `B*s^-1`.
///
/// # Errors
/// A message naming the unknown atom and listing the known ones.
///
/// # Security
/// Allow-listed atoms only; length and exponent caps (CWE-20, CWE-400).
pub fn parse(text: &str) -> Result<Unit, String> {
    let text = text.trim();
    if text.is_empty() || text.len() > MAX_UNIT_LEN {
        return Err(format!("a unit must be 1 to {MAX_UNIT_LEN} characters"));
    }
    let mut factor = BigRational::one();
    let mut dim = Dim::NONE;
    let mut divide = false;
    let mut rest = text;
    loop {
        // One atom, then an optional ^exponent.
        let end = rest.find(|c: char| !is_unit_char(c)).unwrap_or(rest.len());
        let name = &rest[..end];
        let (f, d) = atom(name).ok_or_else(|| format!("unknown unit `{name}`"))?;
        rest = &rest[end..];
        let mut e: i32 = 1;
        if let Some(r) = rest.strip_prefix('^') {
            let n_end = r
                .find(|c: char| !(c.is_ascii_digit() || c == '-'))
                .unwrap_or(r.len());
            e = r[..n_end]
                .parse()
                .map_err(|_| format!("bad exponent in unit `{text}`"))?;
            if e == 0 || e.abs() > MAX_EXP {
                return Err(format!(
                    "unit exponents must be -{MAX_EXP}..{MAX_EXP} and not 0"
                ));
            }
            rest = &r[n_end..];
        }
        if divide {
            e = -e;
        }
        let fe = num_traits::pow(f, e.unsigned_abs() as usize);
        factor = if e > 0 { factor * fe } else { factor / fe };
        for _ in 0..e.abs() {
            dim = if e > 0 { dim.times(d) } else { dim.per(d) };
        }
        match rest.chars().next() {
            None => break,
            Some('/') => divide = true,
            Some('*') | Some('.') => divide = false,
            Some(c) => return Err(format!("unexpected `{c}` in unit `{text}`")),
        }
        rest = &rest[1..];
    }
    if dim.0.iter().any(|e| e.abs() > MAX_EXP as i8) || factor.is_negative() {
        return Err(format!("unit `{text}` is out of range"));
    }
    Ok(Unit {
        factor,
        dim,
        text: text.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rates_and_sizes() {
        let u = parse("GB/s").unwrap();
        assert_eq!(u.dim, Dim([-1, 1, 0]));
        assert_eq!(
            u.factor,
            BigRational::from_integer(BigInt::from(1_000_000_000))
        );
        assert_eq!(
            parse("MiB").unwrap().factor,
            BigRational::from_integer(BigInt::from(1_048_576))
        );
        assert_eq!(parse("tok/s").unwrap().dim.name(), "Tokens/Time");
    }

    #[test]
    fn refuses_unknown_and_huge() {
        assert!(parse("parsec").unwrap_err().contains("unknown unit"));
        assert!(parse("s^99").is_err());
        assert!(parse(&"s*".repeat(40)).is_err());
    }
}
