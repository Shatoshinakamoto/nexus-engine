//! File: crates/nexus-swarm/src/envelope.rs
//!
//! Purpose: the signed envelope every NEXUS swarm control message travels in (task `SWM-3`), and the canonical JSON
//! form whose bytes are signed. Adverts ([`crate::advert`]) are the first message type; `have / want / verdict`
//! (`SWM-8`) follow.
//!
//! Wire form (JSON, at most [`MAX_ENVELOPE_LEN`] bytes):
//! `{"v":1,"type":"advert","node":"<64 hex>","body":{...},"sig":"<128 hex>"}`
//!
//! Signed bytes: `NEXUS-SWARM-V1\n` + type + `\n` + node hex + `\n` + canonical JSON of `body`.
//!
//! Inputs/outputs and trust boundary: [`open`] takes untrusted bytes from any peer, rendezvous or LAN packet and
//! returns the body only when the signature verifies.
//!
//! Security controls:
//! - CWE-347 / `SWM-SR-5`, `SWM-D2`: domain separation. The `NEXUS-SWARM-V1` prefix and the message type are inside
//!   the signed bytes, so a signature made for a P2P-AI message, a `.nxu` update (`NEXUS-NXU-V1`) or another swarm
//!   message type never verifies here, and the reverse.
//! - The node id is inside the signed bytes, so a body cannot be re-attributed to another key.
//! - Canonical JSON (sorted keys, integers only, ASCII strings, depth and item caps) gives one byte string per
//!   value; the signature is checked over the canonical form of what was parsed, so duplicate keys or odd spacing in
//!   the received text cannot make the verified meaning differ from the signed meaning (CWE-347, CWE-436).
//! - CWE-400 / CWE-20: size cap before parsing; unknown top-level keys, unknown types and bad hex are refused.
//! - Errors are fixed reason codes without input bytes (CWE-209).
//!
//! Dependencies: serde_json (parsing only; canonical output is written here), hex, ring through
//! [`crate::identity`].

use serde_json::{Map, Value};

use crate::identity::{self, NodeIdentity};

/// Domain prefix of every signed swarm message (`SWM-D2`).
pub const DOMAIN: &str = "NEXUS-SWARM-V1\n";
/// Largest envelope accepted (CWE-400).
pub const MAX_ENVELOPE_LEN: usize = 16 * 1024;
/// Deepest nesting accepted in a body.
pub const MAX_DEPTH: usize = 8;
/// Most values (all nodes) in one body.
pub const MAX_ITEMS: usize = 4096;
/// Longest string value.
pub const MAX_STRING: usize = 256;

/// The message types this version knows (closed set).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    /// A node's signed advert ([`crate::advert`]).
    Advert,
    /// A signed list of NEXUS STUN and rendezvous servers ([`crate::servers::verify_list`], `SWM-2`).
    ServerList,
}

impl MessageType {
    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            MessageType::Advert => "advert",
            MessageType::ServerList => "server-list",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "advert" => Some(MessageType::Advert),
            "server-list" => Some(MessageType::ServerList),
            _ => None,
        }
    }
}

/// Why an envelope or body was refused. Fixed codes only (CWE-209).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EnvelopeError {
    #[error("envelope-too-large")]
    TooLarge,
    #[error("envelope-not-json")]
    NotJson,
    #[error("envelope-bad-shape")]
    BadShape,
    #[error("envelope-unknown-type")]
    UnknownType,
    #[error("envelope-wrong-type")]
    WrongType,
    #[error("envelope-bad-node")]
    BadNode,
    #[error("envelope-bad-signature")]
    BadSignature,
    #[error("body-not-canonical-json")]
    NotCanonical,
}

/// Write `v` as canonical JSON into `out`.
///
/// Rules: objects with keys sorted by byte order, each key `[a-z0-9_]{1,32}`; arrays; strings of printable ASCII
/// (0x20..=0x7E) up to [`MAX_STRING`] bytes, escaped by serde_json's fixed rules; integers only (no floats);
/// booleans; no null; depth up to [`MAX_DEPTH`] and at most [`MAX_ITEMS`] values.
///
/// # Security
/// One byte string per meaning, so what is verified is what is used (CWE-347, CWE-436).
pub fn canonical(v: &Value) -> Result<String, EnvelopeError> {
    let mut out = String::new();
    let mut items = 0usize;
    write_canonical(v, 0, &mut items, &mut out)?;
    Ok(out)
}

fn write_canonical(
    v: &Value,
    depth: usize,
    items: &mut usize,
    out: &mut String,
) -> Result<(), EnvelopeError> {
    *items += 1;
    if depth > MAX_DEPTH || *items > MAX_ITEMS {
        return Err(EnvelopeError::NotCanonical);
    }
    match v {
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            // SECURITY: integers only; floats have more than one text form.
            if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else {
                return Err(EnvelopeError::NotCanonical);
            }
        }
        Value::String(s) => {
            if s.len() > MAX_STRING || !s.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
                return Err(EnvelopeError::NotCanonical);
            }
            out.push_str(&serde_json::to_string(s).map_err(|_| EnvelopeError::NotCanonical)?);
        }
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(x, depth + 1, items, out)?;
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if k.is_empty()
                    || k.len() > 32
                    || !k
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                {
                    return Err(EnvelopeError::NotCanonical);
                }
                if i > 0 {
                    out.push(',');
                }
                out.push('"');
                out.push_str(k);
                out.push_str("\":");
                write_canonical(&m[k.as_str()], depth + 1, items, out)?;
            }
            out.push('}');
        }
        Value::Null => return Err(EnvelopeError::NotCanonical),
    }
    Ok(())
}

/// The exact bytes that are signed for a message.
pub fn signed_bytes(
    t: MessageType,
    node_hex: &str,
    body: &Value,
) -> Result<Vec<u8>, EnvelopeError> {
    let mut b = Vec::new();
    b.extend_from_slice(DOMAIN.as_bytes());
    b.extend_from_slice(t.as_str().as_bytes());
    b.push(b'\n');
    b.extend_from_slice(node_hex.as_bytes());
    b.push(b'\n');
    b.extend_from_slice(canonical(body)?.as_bytes());
    Ok(b)
}

/// Sign `body` as message type `t` and return the wire bytes.
pub fn seal(id: &NodeIdentity, t: MessageType, body: &Value) -> Result<Vec<u8>, EnvelopeError> {
    let node = id.node_id();
    let sig = id.sign(&signed_bytes(t, &node, body)?);
    let mut m = Map::new();
    m.insert("v".into(), Value::from(1u64));
    m.insert("type".into(), Value::from(t.as_str()));
    m.insert("node".into(), Value::from(node));
    m.insert("body".into(), body.clone());
    m.insert("sig".into(), Value::from(hex::encode(sig)));
    let out = canonical(&Value::Object(m))?;
    if out.len() > MAX_ENVELOPE_LEN {
        return Err(EnvelopeError::TooLarge);
    }
    Ok(out.into_bytes())
}

/// A verified message.
#[derive(Debug, Clone)]
pub struct Opened {
    pub msg_type: MessageType,
    /// The signer's public key.
    pub node: [u8; 32],
    pub body: Value,
}

/// Decode 64 hex characters (lowercase only) into 32 bytes.
fn hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let v = hex::decode(s).ok()?;
    v.try_into().ok()
}

/// Parse and verify an envelope; `expected` must match its type.
///
/// # Errors
/// [`EnvelopeError`] for any size, shape, type, key or signature problem.
///
/// # Security
/// Size cap first; exact top-level key set; signature over the canonical re-encoding of the parsed body.
pub fn open(bytes: &[u8], expected: MessageType) -> Result<Opened, EnvelopeError> {
    if bytes.len() > MAX_ENVELOPE_LEN {
        return Err(EnvelopeError::TooLarge);
    }
    let v: Value = serde_json::from_slice(bytes).map_err(|_| EnvelopeError::NotJson)?;
    let m = v.as_object().ok_or(EnvelopeError::BadShape)?;
    // SECURITY: exactly these keys (deny unknown fields, CWE-20).
    let mut keys: Vec<&str> = m.keys().map(|k| k.as_str()).collect();
    keys.sort_unstable();
    if keys != ["body", "node", "sig", "type", "v"] || m["v"].as_u64() != Some(1) {
        return Err(EnvelopeError::BadShape);
    }
    let t = MessageType::parse(m["type"].as_str().ok_or(EnvelopeError::BadShape)?)
        .ok_or(EnvelopeError::UnknownType)?;
    if t != expected {
        return Err(EnvelopeError::WrongType);
    }
    let node_hex = m["node"].as_str().ok_or(EnvelopeError::BadShape)?;
    let node = hex32(node_hex).ok_or(EnvelopeError::BadNode)?;
    let sig_hex = m["sig"].as_str().ok_or(EnvelopeError::BadShape)?;
    if sig_hex.len() != 128 {
        return Err(EnvelopeError::BadSignature);
    }
    let sig: [u8; 64] = hex::decode(sig_hex)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or(EnvelopeError::BadSignature)?;
    let body = m["body"].clone();
    if !body.is_object() {
        return Err(EnvelopeError::BadShape);
    }
    let msg = signed_bytes(t, node_hex, &body)?;
    if !identity::verify(&node, &msg, &sig) {
        return Err(EnvelopeError::BadSignature);
    }
    Ok(Opened {
        msg_type: t,
        node,
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_form_is_sorted_and_strict() {
        assert_eq!(
            canonical(&json!({"b":1,"a":[true,"x"]})).unwrap(),
            r#"{"a":[true,"x"],"b":1}"#
        );
        assert!(canonical(&json!({"a":1.5})).is_err());
        assert!(canonical(&json!({"a":null})).is_err());
        assert!(canonical(&json!({"A":1})).is_err());
        assert!(canonical(&json!({"a":"caf\u{e9}"})).is_err());
        assert!(canonical(&json!({"a":"line\nbreak"})).is_err());
        let mut deep = json!(1);
        for _ in 0..(MAX_DEPTH + 1) {
            deep = json!([deep]);
        }
        assert!(canonical(&deep).is_err());
    }

    #[test]
    fn seal_and_open_round_trip_and_tamper() {
        let id = NodeIdentity::ephemeral().unwrap();
        let body = json!({"network":"nexus-swarm/1","seq":1});
        let wire = seal(&id, MessageType::Advert, &body).unwrap();
        let o = open(&wire, MessageType::Advert).unwrap();
        assert_eq!(o.node, id.public_key());
        assert_eq!(o.body, body);
        // Tampered body.
        let s = String::from_utf8(wire.clone())
            .unwrap()
            .replace("\"seq\":1", "\"seq\":2");
        assert_eq!(
            open(s.as_bytes(), MessageType::Advert).unwrap_err(),
            EnvelopeError::BadSignature
        );
        // Re-attributed to another key.
        let other = NodeIdentity::ephemeral().unwrap();
        let s = String::from_utf8(wire.clone())
            .unwrap()
            .replace(&id.node_id(), &other.node_id());
        assert_eq!(
            open(s.as_bytes(), MessageType::Advert).unwrap_err(),
            EnvelopeError::BadSignature
        );
        // Extra top-level key.
        let mut v: Value = serde_json::from_slice(&wire).unwrap();
        v["extra"] = json!(1);
        assert_eq!(
            open(v.to_string().as_bytes(), MessageType::Advert).unwrap_err(),
            EnvelopeError::BadShape
        );
        // Oversize and garbage.
        assert_eq!(
            open(&vec![b' '; MAX_ENVELOPE_LEN + 1], MessageType::Advert).unwrap_err(),
            EnvelopeError::TooLarge
        );
        assert_eq!(
            open(b"not json", MessageType::Advert).unwrap_err(),
            EnvelopeError::NotJson
        );
    }

    #[test]
    fn signatures_from_other_domains_never_verify() {
        let id = NodeIdentity::ephemeral().unwrap();
        let body = json!({"network":"nexus-swarm/1","seq":1});
        let canon = canonical(&body).unwrap();
        // A signature over the bare canonical body (as a P2P-AI canonical-JSON signer would make), and over the
        // `.nxu` domain, placed into a NEXUS envelope.
        for foreign in [
            canon.clone().into_bytes(),
            format!("NEXUS-NXU-V1\n{canon}").into_bytes(),
        ] {
            let sig = id.sign(&foreign);
            let wire = json!({"v":1,"type":"advert","node":id.node_id(),"body":body,"sig":hex::encode(sig)});
            assert_eq!(
                open(wire.to_string().as_bytes(), MessageType::Advert).unwrap_err(),
                EnvelopeError::BadSignature
            );
        }
        // Unknown message types are refused before any signature work.
        let wire = json!({"v":1,"type":"p2p-advert","node":id.node_id(),"body":body,"sig":"00".repeat(64)});
        assert_eq!(
            open(wire.to_string().as_bytes(), MessageType::Advert).unwrap_err(),
            EnvelopeError::UnknownType
        );
    }
}
