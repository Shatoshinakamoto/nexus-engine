// =============================================================================
// File: crates/nexus-share/src/canonical.rs
// Purpose: the canonical JSON text share manifests are signed over (plan row CSH-1). A strict subset of RFC 8785
//          (JCS): object keys must be ASCII (so byte order equals JCS's UTF-16 order), numbers must be integers
//          that fit in i64/u64 (so no float formatting rules are needed), strings are escaped as serde_json does
//          (which is the JCS escaping: \b \f \n \r \t short forms, other controls as lowercase \u00xx, nothing else).
// Inputs / trust boundaries: JSON values from manifests read off the network (UNTRUSTED).
// Outputs: the canonical bytes, or a fixed error code.
// Security controls:
//   - CWE-347: one value has exactly one signed text, so reordering keys or changing number spelling cannot make
//     a second text that the same signature covers.
//   - CWE-674 / CWE-400: depth at most 16 and output at most 1 MiB.
//   - CWE-20: floats and non-ASCII keys refused instead of being normalised differently by different writers.
// Dependencies: serde_json.
// =============================================================================

//! Strict canonical JSON (an integer-only, ASCII-key subset of RFC 8785).

use serde_json::Value;

/// Deepest nesting accepted.
pub const MAX_DEPTH: usize = 16;
/// Largest canonical text accepted.
pub const MAX_BYTES: usize = 1 << 20;

/// Returns the canonical text of `v`.
///
/// # Errors
/// `too_deep`, `too_big`, `float_refused`, `bad_key`.
pub fn canonical(v: &Value) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    write(v, 0, &mut out)?;
    Ok(out)
}

fn write(v: &Value, depth: usize, out: &mut Vec<u8>) -> Result<(), &'static str> {
    if depth > MAX_DEPTH {
        return Err("too_deep");
    }
    if out.len() > MAX_BYTES {
        return Err("too_big");
    }
    match v {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Value::Number(n) => {
            // SECURITY: integers only; a float could be printed two ways and break the one-text rule (CWE-347).
            if let Some(i) = n.as_i64() {
                out.extend_from_slice(i.to_string().as_bytes());
            } else if let Some(u) = n.as_u64() {
                out.extend_from_slice(u.to_string().as_bytes());
            } else {
                return Err("float_refused");
            }
        }
        Value::String(s) => {
            out.extend_from_slice(serde_json::to_string(s).map_err(|_| "too_big")?.as_bytes())
        }
        Value::Array(a) => {
            out.push(b'[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write(x, depth + 1, out)?;
            }
            out.push(b']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            if keys.iter().any(|k| !k.is_ascii()) {
                return Err("bad_key");
            }
            keys.sort();
            out.push(b'{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(serde_json::to_string(k).map_err(|_| "too_big")?.as_bytes());
                out.push(b':');
                write(&m[k], depth + 1, out)?;
            }
            out.push(b'}');
        }
    }
    if out.len() > MAX_BYTES {
        return Err("too_big");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sorts_and_escapes() {
        let v = json!({"b": 1, "a": [true, null, "x\n\u{1}é"], "c": {"z": -2, "y": 18446744073709551615u64}});
        let t = String::from_utf8(canonical(&v).unwrap()).unwrap();
        assert_eq!(
            t,
            "{\"a\":[true,null,\"x\\n\\u0001é\"],\"b\":1,\"c\":{\"y\":18446744073709551615,\"z\":-2}}"
        );
    }

    #[test]
    fn refuses_floats_deep_and_non_ascii_keys() {
        assert_eq!(canonical(&json!({"a": 1.5})), Err("float_refused"));
        assert_eq!(canonical(&json!({"é": 1})), Err("bad_key"));
        let mut v = json!(1);
        for _ in 0..20 {
            v = json!([v]);
        }
        assert_eq!(canonical(&v), Err("too_deep"));
    }
}
