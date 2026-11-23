//! File: claude-rust/core/src/canonical.rs
//!
//! Purpose: canonical JSON (object keys sorted by UTF-16 code units, no white space, JavaScript number format),
//! the text approval digests and activity-log hash links are computed over. Port of claude-ui
//! `src/shared/canonical.ts`; `tests/parity.rs` checks both give the same text.
//! Inputs: any JSON value. Outputs: a deterministic string, or an error for values nested too deeply.
//! Security: a deterministic serialisation means an approval for one request cannot be replayed for a different
//! request that only reorders keys (CWE-347-style binding of consent to content); nesting depth is bounded so a
//! hostile value cannot exhaust the stack (CWE-674).
//! Dependencies: serde_json, crate::js (JavaScript string and number rules).

use serde_json::Value;

use crate::js::{cmp_utf16, json_f64, json_string, number_to_string};

/// Deepest nesting accepted (the same as the TypeScript MAX_DEPTH).
pub const MAX_DEPTH: usize = 32;

/// `prev` of the first entry of an activity log: 64 zeros.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// The error canonical JSON reports for a value nested deeper than [`MAX_DEPTH`].
pub const TOO_DEEP: &str = "Value nests too deeply";

fn write(value: Option<&Value>, depth: usize, out: &mut String) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err(TOO_DEEP.to_string());
    }
    match value {
        // `undefined` and `null` are both written as null (only object members that are undefined are left out,
        // and a serde_json object never holds one).
        None | Some(Value::Null) => out.push_str("null"),
        Some(Value::Bool(b)) => out.push_str(if *b { "true" } else { "false" }),
        Some(Value::Number(n)) => {
            let f = json_f64(n);
            if !f.is_finite() {
                return Err("Non-finite number".to_string());
            }
            out.push_str(&number_to_string(f));
        }
        Some(Value::String(s)) => out.push_str(&json_string(s)),
        Some(Value::Array(items)) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(Some(item), depth + 1, out)?;
            }
            out.push(']');
        }
        Some(Value::Object(map)) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            // SECURITY: keys sorted by UTF-16 code units, the order JavaScript's `<` uses, so both shells hash
            // the same text for the same request (CWE-347).
            entries.sort_by(|a, b| cmp_utf16(a.0, b.0));
            out.push('{');
            for (i, (k, item)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&json_string(k));
                out.push(':');
                write(Some(item), depth + 1, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Serialises `value` canonically; `None` stands for JavaScript's `undefined` and is written as `null`.
/// @returns Err("Value nests too deeply") beyond [`MAX_DEPTH`] levels.
pub fn canonical_json_opt(value: Option<&Value>) -> Result<String, String> {
    let mut out = String::new();
    write(value, 0, &mut out)?;
    Ok(out)
}

/// Serialises `value` canonically.
pub fn canonical_json(value: &Value) -> Result<String, String> {
    canonical_json_opt(Some(value))
}

/// True when two values have the same canonical JSON (`undefined` and `null` count as equal, as in the
/// TypeScript `same` helper). Values too deep to serialise are never equal.
pub fn same(a: Option<&Value>, b: Option<&Value>) -> bool {
    match (canonical_json_opt(a), canonical_json_opt(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sorts_keys_and_formats_numbers() {
        let v = json!({"b": [1.0, 2.5, null], "a": {"\u{ffff}": 1, "\u{10000}": 2}, "A": true});
        // U+10000 is the surrogate pair D800 DC00, which sorts before U+FFFF in UTF-16.
        assert_eq!(
            canonical_json(&v).unwrap(),
            "{\"A\":true,\"a\":{\"\u{10000}\":2,\"\u{ffff}\":1},\"b\":[1,2.5,null]}"
        );
    }

    #[test]
    fn depth_is_bounded() {
        let mut v = json!(1);
        for _ in 0..32 {
            v = json!([v]);
        }
        assert!(canonical_json(&v).is_ok());
        v = json!([v]);
        assert_eq!(canonical_json(&v).unwrap_err(), TOO_DEEP);
    }
}
