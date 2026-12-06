//! File: crates/nexus-p2p-profile/src/licence_pool.rs
//!
//! Purpose: LIC-10b, the one shape check for a licence-pool request shared by nexus-proxy and nexus-runtime. A
//! P2P-AI gateway whose licence pools are on may run a composite model without some of its optional parts (for
//! example a non-commercial expert) when the caller's accepted licences leave them out. The gateway names those
//! parts in `licence_pool.exclude`; the node forwards them as `nexus_licence_pool: {"exclude": [ids]}` to the
//! proxy, which forwards them to the runtime. Both services check the same shape with [`parse_licence_pool`].
//!
//! Inputs/outputs: one JSON value from a request body (untrusted: it crosses the node -> proxy -> runtime trust
//! boundary); returns the list of part ids or a fixed refusal text.
//!
//! Security controls:
//! - CWE-20 / ASVS V5.1: allow-listed shape (an object with only `exclude`), count (1..=64 ids), id length
//!   (1..=128 bytes) and id character set (`A-Z a-z 0-9 . _ : / @ + -`); anything else is refused, never ignored.
//! - CWE-400: the count and length caps bound the work the services do with the list.
//! - CWE-209: refusals are fixed texts that never echo the caller's value.
//! - Fail closed (NIST AC-3, CWE-863): an empty list is refused too, so a request can never say "licence pool"
//!   without saying what to leave out.
//!
//! Dependencies: serde_json only (already a dependency of this crate).

use serde_json::Value;

/// Name of the request field the node sends to nexus-proxy and the proxy forwards to nexus-runtime.
pub const LICENCE_POOL_FIELD: &str = "nexus_licence_pool";
/// Handshake feature a service lists when it honours [`LICENCE_POOL_FIELD`] (P2P-AI capability `licence_pool_v1`).
pub const LICENCE_POOL_FEATURE: &str = "licence_pool_v1";
/// Most part ids one request may exclude.
pub const MAX_EXCLUDED_PARTS: usize = 64;
/// Longest part id, in bytes.
pub const MAX_PART_ID_BYTES: usize = 128;

/// Fixed refusal for a malformed licence-pool field (CWE-209: the caller's value is not echoed).
pub const LICENCE_POOL_SHAPE_ERROR: &str =
    "nexus_licence_pool must be {\"exclude\": [1..=64 part ids of 1..=128 characters A-Z a-z 0-9 . _ : / @ + -]}";

/// Returns true when `id` is a part id the shape allows.
///
/// Security: allow-list of bytes, so ids cannot carry control characters, spaces or quotes into logs or lookups
/// (CWE-20, CWE-117).
pub fn valid_part_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_PART_ID_BYTES
        && id.bytes().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'/' | b'@' | b'+' | b'-')
        })
}

/// Parses a `nexus_licence_pool` value.
///
/// * `v` - the raw JSON value from the request body (untrusted).
///
/// Returns the excluded part ids, sorted and without duplicates, or [`LICENCE_POOL_SHAPE_ERROR`].
///
/// # Security
/// Only `{"exclude": [ids]}` is accepted: unknown keys, wrong types, an empty list, more than
/// [`MAX_EXCLUDED_PARTS`] ids or an id outside [`valid_part_id`] are refused (CWE-20, CWE-400, fail closed).
pub fn parse_licence_pool(v: &Value) -> Result<Vec<String>, &'static str> {
    let obj = v.as_object().ok_or(LICENCE_POOL_SHAPE_ERROR)?;
    // SECURITY: exactly one known key; an unknown key may be a newer contract this service does not honour.
    if obj.len() != 1 {
        return Err(LICENCE_POOL_SHAPE_ERROR);
    }
    let list = obj
        .get("exclude")
        .and_then(Value::as_array)
        .ok_or(LICENCE_POOL_SHAPE_ERROR)?;
    if list.is_empty() || list.len() > MAX_EXCLUDED_PARTS {
        return Err(LICENCE_POOL_SHAPE_ERROR);
    }
    let mut ids = Vec::with_capacity(list.len());
    for item in list {
        match item.as_str() {
            Some(id) if valid_part_id(id) => ids.push(id.to_string()),
            _ => return Err(LICENCE_POOL_SHAPE_ERROR),
        }
    }
    ids.sort();
    ids.dedup();
    Ok(ids)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn accepts_the_allowed_shape() {
        let ids =
            parse_licence_pool(&json!({"exclude": ["nc-expert", "rail/adapter@1", "nc-expert"]}))
                .unwrap();
        assert_eq!(
            ids,
            vec!["nc-expert".to_string(), "rail/adapter@1".to_string()]
        );
    }

    /// SECURITY: every malformed value is refused with the fixed text (CWE-20, CWE-209).
    #[test]
    fn refuses_malformed_values() {
        let long = "a".repeat(MAX_PART_ID_BYTES + 1);
        let many: Vec<String> = (0..=MAX_EXCLUDED_PARTS).map(|i| format!("p{i}")).collect();
        for bad in [
            json!(null),
            json!([]),
            json!("nc-expert"),
            json!({}),
            json!({"exclude": []}),
            json!({"exclude": "nc-expert"}),
            json!({"exclude": [1]}),
            json!({"exclude": [""]}),
            json!({"exclude": ["has space"]}),
            json!({"exclude": ["new\nline"]}),
            json!({"exclude": ["quote\""]}),
            json!({"exclude": [long]}),
            json!({"exclude": many}),
            json!({"exclude": ["a"], "include": ["b"]}),
        ] {
            assert_eq!(
                parse_licence_pool(&bad),
                Err(LICENCE_POOL_SHAPE_ERROR),
                "{bad}"
            );
        }
        assert!(!LICENCE_POOL_SHAPE_ERROR.contains("has space"));
    }
}
