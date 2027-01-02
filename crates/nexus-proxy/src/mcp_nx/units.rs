// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/units.rs
// Purpose: Semantic unit and dimensional checks on tool inputs and outputs (CAP-318).
//          A schema property may carry `"x-nexus-unit": "ms"` (or s, bytes, MiB,
//          line_1_indexed, ...). A value for it may be
//            - a plain number: taken as already being in the declared unit;
//            - a tagged quantity `{"value": 5, "unit": "s"}`;
//            - a string with a suffix, `"5s"`, `"250ms"`, `"4KiB"`.
//          Tagged values are converted to the declared unit (5 s -> 5000 for a tool
//          that wants ms). A different dimension (bytes for a time) is refused, as is
//          an unknown unit, a negative size/duration, line 0 for a 1-indexed line, and
//          a conversion that would lose precision for an integer field.
// Inputs:  tool JSON Schemas and argument/output JSON (untrusted).
// Outputs: normalised JSON or a refusal naming the field.
// Security controls:
//   - CWE-20 / CWE-1284 (improper quantity validation): allow-listed units only,
//     finite numbers only, range checks per dimension.
//   - CWE-400: recursion depth cap; suffix strings capped at 64 bytes.
// Dependencies: serde_json; nexus-sheet (the shared unit table with exact factors).
// =============================================================================

use super::{McpNxError, Result};
use nexus_sheet::{units, BigRational, ToPrimitive};
use serde_json::{Map, Value};

/// Physical dimension of a unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dim {
    /// Duration.
    Time,
    /// Data size.
    Bytes,
    /// Line number.
    Line,
}

/// Looks up a unit: (dimension, exact factor to the base unit, or the offset for line bases).
/// Base units: seconds, bytes, 0-indexed line. Times and sizes come from the one table every NEXUS part uses
/// (`nexus_sheet::units`, OMS-E4), so a unit can't mean two things in two places.
///
/// SECURITY: one allow-listed atom only (CWE-1284): rates, products, tokens and `%` are not tool units.
pub fn unit(name: &str) -> Option<(Dim, BigRational)> {
    let whole = |n: i64| BigRational::from_integer(n.into());
    match name {
        // Line offsets: value_base = value - offset (the second field holds the offset here).
        "line_0_indexed" => return Some((Dim::Line, whole(0))),
        "line_1_indexed" => return Some((Dim::Line, whole(1))),
        "bytes" => return Some((Dim::Bytes, whole(1))),
        _ => {}
    }
    if !name.chars().all(units::is_unit_char) {
        return None;
    }
    let u = units::parse(name).ok()?;
    let dim = match u.dim.0 {
        [1, 0, 0] => Dim::Time,
        [0, 1, 0] => Dim::Bytes,
        _ => return None,
    };
    Some((dim, u.factor))
}

fn convert(v: f64, from: &str, to: &str, field: &str) -> Result<f64> {
    let (df, ff) =
        unit(from).ok_or_else(|| McpNxError::Invalid(format!("{field}: unknown unit")))?;
    let (dt, ft) = unit(to)
        .ok_or_else(|| McpNxError::Invalid(format!("{field}: schema declares an unknown unit")))?;
    if df != dt {
        return Err(McpNxError::Refused(format!(
            "{field}: unit {from} is not a {to} quantity"
        )));
    }
    // Exact in between, so 0.1 s is 100 ms and not 100.00000000000001.
    let v = BigRational::from_float(v)
        .ok_or_else(|| McpNxError::Invalid(format!("{field}: not a finite number")))?;
    let out = match df {
        // Line: base = v - offset_from; out = base + offset_to.
        Dim::Line => v - ff + ft,
        _ => v * ff / ft,
    };
    out.to_f64()
        .ok_or_else(|| McpNxError::Limit(format!("{field}: value too large")))
}

fn parse_suffixed(s: &str) -> Option<(f64, String)> {
    if s.len() > 64 {
        return None;
    }
    let s = s.trim();
    let split =
        s.find(|c: char| !(c.is_ascii_digit() || c == '.' || c == '-' || c == '+' || c == 'e'))?;
    let (n, u) = s.split_at(split);
    let n: f64 = n.parse().ok()?;
    Some((n, u.trim().to_string()))
}

fn check_range(v: f64, declared: &str, field: &str) -> Result<()> {
    if !v.is_finite() {
        return Err(McpNxError::Invalid(format!("{field}: not a finite number")));
    }
    let (d, off) = unit(declared)
        .ok_or_else(|| McpNxError::Invalid(format!("{field}: schema declares an unknown unit")))?;
    let off = off.to_f64().unwrap_or(0.0);
    match d {
        Dim::Line if v < off || v.fract() != 0.0 => Err(McpNxError::Refused(format!(
            "{field}: line must be a whole number >= {off}"
        ))),
        Dim::Time | Dim::Bytes if v < 0.0 => Err(McpNxError::Refused(format!(
            "{field}: must not be negative"
        ))),
        _ => Ok(()),
    }
}

fn number_value(v: f64, integer: bool, field: &str) -> Result<Value> {
    if integer {
        let r = v.round();
        // SECURITY: refuse silent truncation (1.5 ms into an integer ms field).
        if (v - r).abs() > 1e-9 * v.abs().max(1.0) {
            return Err(McpNxError::Refused(format!(
                "{field}: conversion is not a whole number"
            )));
        }
        if r.abs() > 9.0e15 {
            return Err(McpNxError::Limit(format!("{field}: value too large")));
        }
        Ok(Value::from(r as i64))
    } else {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| McpNxError::Invalid(format!("{field}: number")))
    }
}

/// Normalises every unit-annotated value in `value` against `schema` (inputs or outputs).
///
/// # Errors
/// `Refused` for a dimension mismatch, out-of-range value or lossy conversion;
/// `Invalid` for unknown units or malformed quantities; `Limit` past depth 16.
pub fn normalize(schema: &Value, value: &Value) -> Result<Value> {
    walk(schema, value, "$", 0)
}

fn walk(schema: &Value, value: &Value, path: &str, depth: usize) -> Result<Value> {
    if depth > 16 {
        return Err(McpNxError::Limit("unit check depth".into()));
    }
    let schema = schema.get("inputSchema").unwrap_or(schema);
    if let Some(declared) = schema.get("x-nexus-unit").and_then(Value::as_str) {
        let integer = schema.get("type").and_then(Value::as_str) == Some("integer")
            || unit(declared).is_some_and(|u| u.0 == Dim::Line);
        let v = match value {
            Value::Number(n) => n
                .as_f64()
                .ok_or_else(|| McpNxError::Invalid(format!("{path}: number")))?,
            Value::Object(m)
                if m.len() == 2 && m.contains_key("value") && m.contains_key("unit") =>
            {
                let n = m["value"].as_f64().ok_or_else(|| {
                    McpNxError::Invalid(format!("{path}: value must be a number"))
                })?;
                let u = m["unit"]
                    .as_str()
                    .ok_or_else(|| McpNxError::Invalid(format!("{path}: unit must be a string")))?;
                convert(n, u, declared, path)?
            }
            Value::String(s) => {
                let (n, u) = parse_suffixed(s).ok_or_else(|| {
                    McpNxError::Invalid(format!("{path}: expected a number with a unit"))
                })?;
                convert(n, &u, declared, path)?
            }
            _ => {
                return Err(McpNxError::Invalid(format!(
                    "{path}: expected a quantity in {declared}"
                )))
            }
        };
        check_range(v, declared, path)?;
        return number_value(v, integer, path);
    }
    match value {
        Value::Object(m) => {
            let props = schema.get("properties").and_then(Value::as_object);
            let mut out = Map::new();
            for (k, v) in m {
                let sub = props.and_then(|p| p.get(k));
                let nv = match sub {
                    Some(s) => walk(s, v, &format!("{path}.{k}"), depth + 1)?,
                    None => v.clone(),
                };
                out.insert(k.clone(), nv);
            }
            Ok(Value::Object(out))
        }
        Value::Array(a) => match schema.get("items") {
            Some(items) => a
                .iter()
                .enumerate()
                .map(|(i, x)| walk(items, x, &format!("{path}[{i}]"), depth + 1))
                .collect::<Result<Vec<_>>>()
                .map(Value::Array),
            None => Ok(value.clone()),
        },
        _ => Ok(value.clone()),
    }
}
