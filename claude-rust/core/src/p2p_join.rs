// =============================================================================
// File: claude-rust/core/src/p2p_join.rs
// Purpose: Local, offline validation of a P2P-AI `.p2pjoin` join document for the
//          Connections view's "Join file helper" (desktop plan P27 extension,
//          2026-11-26). This module mirrors the TypeScript helper
//          `claude-ui/src/shared/p2p-join.ts`, which itself mirrors the node's own
//          parser `crates/nexus-p2p-profile/src/node_core.rs::parse_and_validate_p2pjoin`
//          rule for rule, so the desktop's answer cannot disagree with the node's
//          parser (CWE-436 interpretation conflict). `parity/fixtures.json` keeps the
//          Rust and TypeScript answers in lockstep.
// Inputs: raw text the person pasted (untrusted) and the current unix time.
// Outputs: `P2pJoinDoc` or a stable error code; no network, no file access.
// Security:
//   - Byte cap (8192), duplicate-key refusal, strict JSON, version must be the
//     integer literal 1, gateway id is exactly 40 lowercase hex, attach URL is a
//     public https/wss address without credentials or private/loopback/reserved
//     addresses (CWE-918 SSRF), token charset, optional CA pin, expiry in the future.
//   - Pure functions only; the enrollment token is never logged or displayed.
// Dependencies: serde_json only.
// =============================================================================

use serde_json::Value;

/// Same byte cap as the node parser.
pub const P2PJOIN_MAX_BYTES: usize = 8192;

/// What went wrong, using the node parser's stable error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum P2pJoinError {
    JoinTooLarge,
    JoinBadJson,
    JoinUnsupportedVersion,
    JoinBadGatewayId,
    JoinBadAttachUrl,
    JoinBadToken,
    JoinBadCaSha256,
    JoinBadExpiry,
    JoinExpired,
}

impl P2pJoinError {
    /// The stable code string (same as the node parser's).
    pub const fn code(self) -> &'static str {
        match self {
            Self::JoinTooLarge => "join_too_large",
            Self::JoinBadJson => "join_bad_json",
            Self::JoinUnsupportedVersion => "join_unsupported_version",
            Self::JoinBadGatewayId => "join_bad_gateway_id",
            Self::JoinBadAttachUrl => "join_bad_attach_url",
            Self::JoinBadToken => "join_bad_token",
            Self::JoinBadCaSha256 => "join_bad_ca_sha256",
            Self::JoinBadExpiry => "join_bad_expiry",
            Self::JoinExpired => "join_expired",
        }
    }
}

/// A validated join document. The enrollment token is kept for length/shape display
/// only; the helper UI never prints it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2pJoinDoc {
    pub version: u32,
    /// 40 lowercase hex characters (first 40 of the gateway's SHA-256 public-key digest).
    pub gateway_id: String,
    /// Public `https://` (or `wss://`) attach address.
    pub attach_url: String,
    /// Enrollment token, 32..=256 chars of `[A-Za-z0-9._-]`.
    pub enrollment_token: String,
    /// Optional SHA-256 pin of the gateway's CA certificate, 64 lowercase hex.
    pub ca_sha256: Option<String>,
    /// Unix seconds after which the document is expired.
    pub expires_at: i64,
}

/// Rejects JSON with the same key twice in one object (mirrors `json_has_duplicate_keys`).
fn json_has_duplicate_keys(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut in_string = false;
    let mut escaped = false;
    let mut scopes: Vec<(bool, std::collections::BTreeSet<String>)> = Vec::new();
    let mut pending_key: Option<String> = None;
    let mut token_start = 0usize;
    for (i, &c) in bytes.iter().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if c == b'\\' {
                escaped = true;
            } else if c == b'"' {
                in_string = false;
                // A string just ended: it is a key when the next non-space char is ':'.
                let mut j = i + 1;
                while j < bytes.len() && (bytes[j] as char).is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b':' {
                    pending_key = Some(text[token_start..=i].to_string());
                }
            }
            continue;
        }
        match c {
            b'"' => {
                in_string = true;
                escaped = false;
                token_start = i;
            }
            b'{' => {
                scopes.push((true, std::collections::BTreeSet::new()));
                pending_key = None;
            }
            b'[' => {
                scopes.push((false, std::collections::BTreeSet::new()));
                pending_key = None;
            }
            b'}' | b']' => {
                scopes.pop();
            }
            b':' => {
                if let (Some(key), Some((is_obj, keys))) = (pending_key.take(), scopes.last_mut()) {
                    if *is_obj && !keys.insert(key) {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

/// Strict dotted-quad parse: four octets, no leading zeros, 0..255 (mirrors Rust `Ipv4Addr::from_str`).
fn parse_ipv4_octets(host: &str) -> Option<[u8; 4]> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut out = [0u8; 4];
    for (i, p) in parts.iter().enumerate() {
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if p.len() > 1 && p.starts_with('0') {
            return None;
        }
        let v: u32 = p.parse().ok()?;
        if v > 255 {
            return None;
        }
        out[i] = v as u8;
    }
    Some(out)
}

/// Private, loopback, link-local, CGNAT, benchmark, multicast and reserved ranges (mirrors
/// `is_forbidden_public_ip`; IPv6 literals are refused before this is reached).
fn forbidden_public_ipv4(o: [u8; 4]) -> bool {
    let (a, b, c, _d) = (o[0], o[1], o[2], o[3]);
    a == 10 || a == 127 || a == 0
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 169 && b == 254)
        || (a == 100 && (b & 0xc0) == 64)
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b & 0xfe) == 18)
        || a >= 224
        || (a == 255 && b == 255 && c == 255)
}

/// Validates a public `https://` URL (mirrors `valid_public_https_url`).
/// `allow_private` is the node parser's `allow_loopback_dev`; the UI passes `false`.
pub fn valid_public_https_url(raw: &str, allow_private: bool) -> Option<String> {
    if raw.is_empty() || raw.len() > 256 || raw.contains([' ', '\t', '\r', '\n']) {
        return None;
    }
    let rest = raw.strip_prefix("https://")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (auth, tail) = rest.split_at(end);
    if auth.is_empty() || auth.contains('@') || tail.contains('#') || raw.contains('[') {
        return None;
    }
    let (host, port) = match auth.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (auth, None),
    };
    if host.is_empty() || port.is_some_and(|p| p.is_empty() || p.parse::<u16>().is_err()) {
        return None;
    }
    if allow_private {
        return Some(raw.to_string());
    }
    let h = host.to_ascii_lowercase();
    if h == "localhost" || h.ends_with(".localhost") || h.ends_with(".local") || h.ends_with(".internal") {
        return None;
    }
    if let Some(o) = parse_ipv4_octets(&h) {
        return if forbidden_public_ipv4(o) { None } else { Some(raw.to_string()) };
    }
    // A dotted-quad-shaped host that failed the strict IPv4 parse is refused, not guessed.
    if h.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return None;
    }
    Some(raw.to_string())
}

/// Parses and validates a `.p2pjoin` document (mirrors `parse_and_validate_p2pjoin`).
pub fn parse_p2p_join(raw_text: &str, now_unix: i64, allow_loopback_dev: bool) -> Result<P2pJoinDoc, P2pJoinError> {
    if raw_text.is_empty() || raw_text.len() > P2PJOIN_MAX_BYTES {
        return Err(P2pJoinError::JoinTooLarge);
    }
    if json_has_duplicate_keys(raw_text) {
        return Err(P2pJoinError::JoinBadJson);
    }
    let value: Value = serde_json::from_str(raw_text).map_err(|_| P2pJoinError::JoinBadJson)?;
    let Value::Object(m) = value else {
        return Err(P2pJoinError::JoinBadJson);
    };
    if m.get("version").and_then(Value::as_i64) != Some(1) {
        return Err(P2pJoinError::JoinUnsupportedVersion);
    }
    let gid = m
        .get("gateway_id")
        .and_then(Value::as_str)
        .filter(|s| s.len() == 40 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        .ok_or(P2pJoinError::JoinBadGatewayId)?
        .to_string();
    let attach = m
        .get("attach_url")
        .and_then(Value::as_str)
        .ok_or(P2pJoinError::JoinBadAttachUrl)?;
    let attach_ok = if let Some(wss_rest) = attach.strip_prefix("wss://") {
        valid_public_https_url(&format!("https://{wss_rest}"), allow_loopback_dev).is_some()
    } else {
        valid_public_https_url(attach, allow_loopback_dev).is_some()
    };
    if !attach_ok {
        return Err(P2pJoinError::JoinBadAttachUrl);
    }
    let token = m
        .get("enrollment_token")
        .and_then(Value::as_str)
        .filter(|s| {
            s.len() >= 32
                && s.len() <= 256
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
        .ok_or(P2pJoinError::JoinBadToken)?
        .to_string();
    let ca_sha256 = match m.get("ca_sha256") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.is_empty() => None,
        Some(Value::String(s)) if s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) => {
            Some(s.clone())
        }
        Some(_) => return Err(P2pJoinError::JoinBadCaSha256),
    };
    let expires_at = m.get("expires_at").and_then(Value::as_i64).ok_or(P2pJoinError::JoinBadExpiry)?;
    if now_unix >= expires_at {
        return Err(P2pJoinError::JoinExpired);
    }
    Ok(P2pJoinDoc {
        version: 1,
        gateway_id: gid,
        attach_url: attach.to_string(),
        enrollment_token: token,
        ca_sha256,
        expires_at,
    })
}

/// What the helper card displays for a valid document (token value never included).
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct P2pJoinDisplay {
    pub gateway_id: String,
    pub attach_url: String,
    pub has_ca_pin: bool,
    pub expires_at: i64,
    pub expired: bool,
    pub token_chars: String,
}

/// Builds the display view (mirrors `describeP2pJoin`).
pub fn describe_p2p_join(doc: &P2pJoinDoc, now_unix: i64) -> P2pJoinDisplay {
    P2pJoinDisplay {
        gateway_id: doc.gateway_id.clone(),
        attach_url: doc.attach_url.clone(),
        has_ca_pin: doc.ca_sha256.is_some(),
        expires_at: doc.expires_at,
        expired: now_unix >= doc.expires_at,
        token_chars: format!("{} characters, letters/digits/._- only", doc.enrollment_token.len()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_100;

    fn join_doc() -> String {
        // gateway_id 40 hex, token 32 chars, future expiry.
        format!(
            r#"{{"version":1,"gateway_id":"fe812c12f3ab4ce6ac5db69ac352f906cb1b11ef","attach_url":"https://gw.example.net/attach","enrollment_token":"tok-0123456789abcdefABCDEF-0123456789abcdef","ca_sha256":null,"expires_at":{} }}"#,
            NOW + 3600
        )
    }

    #[test]
    fn valid_document_parses() {
        let doc = parse_p2p_join(&join_doc(), NOW, false).expect("valid");
        assert_eq!(doc.gateway_id, "fe812c12f3ab4ce6ac5db69ac352f906cb1b11ef");
        assert_eq!(doc.attach_url, "https://gw.example.net/attach");
        assert!(doc.ca_sha256.is_none());
        let d = describe_p2p_join(&doc, NOW);
        assert!(!d.expired);
        assert!(d.token_chars.starts_with("43 characters"));
    }

    #[test]
    fn wss_attach_is_accepted() {
        let raw = join_doc().replace("https://gw", "wss://gw");
        let doc = parse_p2p_join(&raw, NOW, false).expect("wss ok");
        assert!(doc.attach_url.starts_with("wss://"));
    }

    #[test]
    fn each_invalid_shape_has_its_code() {
        assert_eq!(parse_p2p_join("", NOW, false).unwrap_err().code(), "join_too_large");
        assert_eq!(parse_p2p_join(&"x".repeat(8193), NOW, false).unwrap_err().code(), "join_too_large");
        assert_eq!(parse_p2p_join("not json", NOW, false).unwrap_err().code(), "join_bad_json");
        // A duplicated key is valid JSON for serde (last value wins) but must be refused
        // before parsing, exactly like the node parser's duplicate-key gate.
        let dup = join_doc().replace(
            "\"gateway_id\":\"fe812c12f3ab4ce6ac5db69ac352f906cb1b11ef\"",
            "\"gateway_id\":\"fe812c12f3ab4ce6ac5db69ac352f906cb1b11ef\",\"gateway_id\":\"fe812c12f3ab4ce6ac5db69ac352f906cb1b11ef\"",
        );
        assert_eq!(parse_p2p_join(&dup, NOW, false).unwrap_err().code(), "join_bad_json");
        assert_eq!(parse_p2p_join(&join_doc().replace("\"version\":1", "\"version\":2"), NOW, false).unwrap_err().code(), "join_unsupported_version");
        assert_eq!(parse_p2p_join(&join_doc().replace("\"version\":1", "\"version\":1.0"), NOW, false).unwrap_err().code(), "join_unsupported_version");
        assert_eq!(parse_p2p_join(&join_doc().replace("fe812c12", "Fe812c12"), NOW, false).unwrap_err().code(), "join_bad_gateway_id");
        assert_eq!(parse_p2p_join(&join_doc().replace("https://gw.example.net", "http://gw.example.net"), NOW, false).unwrap_err().code(), "join_bad_attach_url");
        assert_eq!(parse_p2p_join(&join_doc().replace("https://gw.example.net", "https://127.0.0.1"), NOW, false).unwrap_err().code(), "join_bad_attach_url");
        assert_eq!(parse_p2p_join(&join_doc().replace("\"tok-0123456789abcdefABCDEF-0123456789abcdef\"", "\"short\""), NOW, false).unwrap_err().code(), "join_bad_token");
        assert_eq!(parse_p2p_join(&join_doc().replace("null", "\"abc\""), NOW, false).unwrap_err().code(), "join_bad_ca_sha256");
        assert_eq!(parse_p2p_join(&join_doc().replace(&format!("{}", NOW + 3600).as_str(), "\"soon\""), NOW, false).unwrap_err().code(), "join_bad_expiry");
        assert_eq!(parse_p2p_join(&join_doc(), NOW + 4000, false).unwrap_err().code(), "join_expired");
    }

    #[test]
    fn loopback_refused_unless_dev_flag() {
        let raw = join_doc().replace("https://gw.example.net", "https://127.0.0.1:11435");
        assert_eq!(parse_p2p_join(&raw, NOW, false).unwrap_err().code(), "join_bad_attach_url");
        assert!(parse_p2p_join(&raw, NOW, true).is_ok());
    }

    #[test]
    fn ca_pin_and_empty_ca_are_accepted() {
        let pinned = join_doc().replace(
            "\"ca_sha256\":null",
            "\"ca_sha256\":\"a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4\"",
        );
        let doc = parse_p2p_join(&pinned, NOW, false).expect("pinned ok");
        assert!(doc.ca_sha256.is_some());
        let empty = join_doc().replace("\"ca_sha256\":null", "\"ca_sha256\":\"\"");
        let doc2 = parse_p2p_join(&empty, NOW, false).expect("empty ca ok");
        assert!(doc2.ca_sha256.is_none());
    }
}
