// =============================================================================
// File: crates/nexus-mesh/src/schema.rs
// Purpose: Schema-versioned, forward- and backward-compatible `.nxdataset` records shared over
//          the mesh (encyclopedia CAP-223). Every record travels in an envelope
//          `{schema, version, fingerprint, fields}` serialised as canonical JSON (recursively
//          key-sorted, compact; the same method as packages/mcp-gateway schema-fingerprint.ts).
//          - Older node, newer record: known fields are read, unknown fields are preserved
//            byte-for-byte, and re-encoding gives the identical bytes, so the record can be
//            forwarded with its content id and signatures intact.
//          - Newer node, older record: missing fields take their documented defaults.
//          - The fingerprint (SHA-256 of the canonical schema description) must match the
//            claimed version when this node knows that version; unknown newer versions are kept
//            as opaque (`newer_schema`) but never mis-read.
// Inputs:  envelope bytes from peers (untrusted).
// Outputs: decoded [`Decoded`] records; canonical bytes.
// Security controls: CWE-20 strict validation (sizes, depth, finite numbers); integrity of
//          meaning via schema fingerprints (CWE-345, NIST SI-10); no field is silently dropped
//          (data integrity during mixed-version sync, NIST SI-7).
// Dependencies: serde_json, sha2.
// =============================================================================

use std::collections::BTreeMap;

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::scrubber::GeneralizedRecord;
use crate::{MeshError, Result};

/// Schema name of shared dataset rows.
pub const SCHEMA: &str = "nxdataset";
/// Highest version this build knows.
pub const CURRENT: u32 = 2;
const MAX_ENVELOPE: usize = 1024 * 1024;
const MAX_DEPTH: usize = 32;

/// Field list per known version: (name, type, default as JSON).
pub fn fields(version: u32) -> Option<Vec<(&'static str, &'static str, Value)>> {
    let v1 = vec![
        ("problem", "string", Value::String(String::new())),
        ("solution_pattern", "string", Value::String(String::new())),
        ("verifier_receipt", "string", Value::String(String::new())),
        ("tags", "string[]", Value::Array(vec![])),
    ];
    match version {
        1 => Some(v1),
        2 => {
            let mut v = v1;
            v.push(("license", "string", Value::String("unknown".into())));
            v.push(("language", "string", Value::String("und".into())));
            Some(v)
        }
        _ => None,
    }
}

/// Canonical JSON: keys sorted recursively, compact, arrays keep order; refuses non-finite
/// numbers and depth > 32.
pub fn canonical(v: &Value) -> Result<String> {
    fn go(v: &Value, d: usize, out: &mut String) -> Result<()> {
        if d > MAX_DEPTH {
            return Err(MeshError("schema_depth"));
        }
        match v {
            Value::Object(m) => {
                let sorted: BTreeMap<&String, &Value> = m.iter().collect();
                out.push('{');
                for (i, (k, val)) in sorted.into_iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&serde_json::to_string(k).map_err(|_| MeshError("encode"))?);
                    out.push(':');
                    go(val, d + 1, out)?;
                }
                out.push('}');
            }
            Value::Array(a) => {
                out.push('[');
                for (i, val) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    go(val, d + 1, out)?;
                }
                out.push(']');
            }
            Value::Number(n) if n.as_f64().map(|f| !f.is_finite()).unwrap_or(false) => {
                return Err(MeshError("schema_number"))
            }
            other => out.push_str(&serde_json::to_string(other).map_err(|_| MeshError("encode"))?),
        }
        Ok(())
    }
    let mut s = String::new();
    go(v, 0, &mut s)?;
    Ok(s)
}

/// Fingerprint of a known schema version (SHA-256 of its canonical description).
pub fn fingerprint(version: u32) -> Option<String> {
    let f = fields(version)?;
    let desc = serde_json::json!({
        "schema": SCHEMA,
        "version": version,
        "fields": f.iter().map(|(n, t, d)| serde_json::json!({"name": n, "type": t, "default": d})).collect::<Vec<_>>(),
    });
    Some(hex::encode(Sha256::digest(
        canonical(&desc).ok()?.as_bytes(),
    )))
}

/// Encodes a record at `version` (with optional extra fields a newer writer adds).
pub fn encode(
    rec: &GeneralizedRecord,
    version: u32,
    extra: &BTreeMap<String, Value>,
) -> Result<Vec<u8>> {
    let fp = fingerprint(version).ok_or(MeshError("schema_unknown_version"))?;
    let mut fields = serde_json::Map::new();
    fields.insert("problem".into(), Value::String(rec.problem.clone()));
    fields.insert(
        "solution_pattern".into(),
        Value::String(rec.solution_pattern.clone()),
    );
    fields.insert(
        "verifier_receipt".into(),
        Value::String(rec.verifier_receipt.clone()),
    );
    fields.insert(
        "tags".into(),
        Value::Array(rec.tags.iter().cloned().map(Value::String).collect()),
    );
    for (k, v) in extra {
        fields.insert(k.clone(), v.clone());
    }
    let env = serde_json::json!({"schema": SCHEMA, "version": version, "fingerprint": fp, "fields": Value::Object(fields)});
    Ok(canonical(&env)?.into_bytes())
}

/// A decoded envelope.
#[derive(Debug, Clone, PartialEq)]
pub struct Decoded {
    /// The record as this build understands it.
    pub record: GeneralizedRecord,
    /// Writer's version.
    pub version: u32,
    /// Fields this build does not know, preserved verbatim.
    pub unknown: BTreeMap<String, Value>,
    /// Fields of the current schema that the writer did not have (defaults applied).
    pub defaulted: Vec<String>,
    /// True when the writer used a version newer than [`CURRENT`].
    pub newer_schema: bool,
    /// The canonical bytes (re-encoding the envelope gives exactly these).
    pub canonical: Vec<u8>,
}

/// Decodes an envelope from any version, preserving unknown fields.
///
/// Errors: `schema_too_large`, `schema_parse`, `schema_name`, `schema_fingerprint`,
/// `schema_field_type`, `schema_depth`, `schema_number`.
pub fn decode(bytes: &[u8]) -> Result<Decoded> {
    if bytes.len() > MAX_ENVELOPE {
        return Err(MeshError("schema_too_large"));
    }
    let env: Value = serde_json::from_slice(bytes).map_err(|_| MeshError("schema_parse"))?;
    let canon = canonical(&env)?.into_bytes();
    if env["schema"] != SCHEMA {
        return Err(MeshError("schema_name"));
    }
    let version = env["version"]
        .as_u64()
        .filter(|v| *v >= 1 && *v <= 1_000)
        .ok_or(MeshError("schema_parse"))? as u32;
    let fp = env["fingerprint"]
        .as_str()
        .ok_or(MeshError("schema_parse"))?;
    // SECURITY: a known version must carry its exact fingerprint (no mislabelled meaning).
    if let Some(expect) = fingerprint(version) {
        if expect != fp {
            return Err(MeshError("schema_fingerprint"));
        }
    } else if fp.len() != 64 || !fp.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(MeshError("schema_fingerprint"));
    }
    let obj = env["fields"].as_object().ok_or(MeshError("schema_parse"))?;
    let current = fields(CURRENT).unwrap_or_default();
    let get_s = |k: &str| -> Result<String> {
        match obj.get(k) {
            None => Ok(String::new()),
            Some(Value::String(s)) => Ok(s.clone()),
            _ => Err(MeshError("schema_field_type")),
        }
    };
    let tags = match obj.get("tags") {
        None => vec![],
        Some(Value::Array(a)) => a
            .iter()
            .map(|t| {
                t.as_str()
                    .map(str::to_string)
                    .ok_or(MeshError("schema_field_type"))
            })
            .collect::<Result<Vec<_>>>()?,
        _ => return Err(MeshError("schema_field_type")),
    };
    let record = GeneralizedRecord {
        problem: get_s("problem")?,
        solution_pattern: get_s("solution_pattern")?,
        verifier_receipt: get_s("verifier_receipt")?,
        tags,
    };
    let known: Vec<&str> = current.iter().map(|(n, _, _)| *n).collect();
    let unknown: BTreeMap<String, Value> = obj
        .iter()
        .filter(|(k, _)| !known.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    for (n, t, _) in &current {
        if let Some(v) = obj.get(*n) {
            let ok = match *t {
                "string" => v.is_string(),
                "string[]" => v
                    .as_array()
                    .map(|a| a.iter().all(Value::is_string))
                    .unwrap_or(false),
                _ => true,
            };
            if !ok {
                return Err(MeshError("schema_field_type"));
            }
        }
    }
    let defaulted: Vec<String> = current
        .iter()
        .filter(|(n, _, _)| !obj.contains_key(*n))
        .map(|(n, _, _)| n.to_string())
        .collect();
    Ok(Decoded {
        record,
        version,
        unknown,
        defaulted,
        newer_schema: version > CURRENT,
        canonical: canon,
    })
}

/// The value of a current-schema field, falling back to its documented default.
pub fn field_or_default(bytes: &[u8], name: &str) -> Result<Value> {
    let env: Value = serde_json::from_slice(bytes).map_err(|_| MeshError("schema_parse"))?;
    if let Some(v) = env["fields"].get(name) {
        return Ok(v.clone());
    }
    fields(CURRENT)
        .unwrap_or_default()
        .into_iter()
        .find(|(n, _, _)| *n == name)
        .map(|(_, _, d)| d)
        .ok_or(MeshError("schema_unknown_field"))
}

/// Re-encodes a decoded record for forwarding: the exact canonical bytes it arrived with.
pub fn forward(d: &Decoded) -> Vec<u8> {
    d.canonical.clone()
}
