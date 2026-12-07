//! SPIFFE peer ids from node certificates: `spiffe://<trust-domain>/peer/<peer-id>` in the one URI SAN
//! (the C++ `spiffe_id.hpp` rules), plus a minimal strict DER walk that finds the URI SANs of a certificate.
//!
//! Why a DER walk here: the TLS layer (rustls / webpki) verifies the certificate chain, validity and signatures,
//! but does not expose URI SANs. This walk only *reads* the subjectAltName of a certificate that webpki has
//! already verified against the pinned CA; it makes no trust decision of its own beyond "exactly one URI SAN of
//! the exact SPIFFE form".
//!
//! Security:
//! - CWE-295 / CWE-290 / NIST IA-3: one identity namespace (URI SAN), parsed strictly: lowercase scheme, trust
//!   domain `[a-z0-9._-]{1,255}` (no userinfo, port, IP literal or percent-encoding), path exactly `/peer/<id>`,
//!   id `[A-Za-z0-9._-]{1,128}` and not `.`/`..`, no query or fragment.
//! - CWE-170: the URI is taken by its DER length; an embedded NUL is refused.
//! - CWE-20 / CWE-125 / CWE-674: the DER walk is iterative, bounds-checked, refuses indefinite and non-minimal
//!   lengths and high tag numbers, and refuses a certificate with more than one subjectAltName extension (RFC 5280
//!   4.2) or more than one URI SAN (ambiguous identity).
//! - CWE-117: errors never echo the input.

use crate::error::{err, ErrorCode, Result};

/// SPIFFE URI limit.
pub const MAX_SPIFFE_URI: usize = 2048;
/// Trust domain limit.
pub const MAX_TRUST_DOMAIN: usize = 255;
/// Peer id limit.
pub const MAX_PEER_ID: usize = 128;

/// True for a valid trust domain: 1-255 bytes of `[a-z0-9._-]`.
pub fn valid_trust_domain(td: &str) -> bool {
    !td.is_empty()
        && td.len() <= MAX_TRUST_DOMAIN
        && td.bytes().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'-' | b'_')
        })
}

/// True for a peer id a SPIFFE path segment can carry: 1-128 bytes of `[A-Za-z0-9._-]`, not `.` or `..`.
pub fn valid_peer_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_PEER_ID
        && id != "."
        && id != ".."
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
}

/// Parses `uri` as `spiffe://<trust-domain>/peer/<peer-id>`; `trust_domain` empty accepts any valid domain.
///
/// # Errors
/// `InvalidArgument` with a fixed message (the input is never echoed).
pub fn parse_spiffe_peer_id(uri: &[u8], trust_domain: &str) -> Result<String> {
    const SCHEME: &[u8] = b"spiffe://";
    const PATH: &[u8] = b"/peer/";
    if uri.len() > MAX_SPIFFE_URI {
        return err(ErrorCode::InvalidArgument, "SPIFFE ID too long");
    }
    if uri.contains(&0) {
        return err(ErrorCode::InvalidArgument, "SPIFFE ID contains a NUL byte");
    }
    let Some(rest) = uri.strip_prefix(SCHEME) else {
        return err(ErrorCode::InvalidArgument, "not a spiffe:// URI");
    };
    let Some(slash) = rest.iter().position(|&c| c == b'/') else {
        return err(ErrorCode::InvalidArgument, "SPIFFE ID has no path");
    };
    let td = std::str::from_utf8(&rest[..slash]).unwrap_or("");
    if !valid_trust_domain(td) {
        return err(
            ErrorCode::InvalidArgument,
            "SPIFFE trust domain is not valid",
        );
    }
    if !trust_domain.is_empty() && td != trust_domain {
        return err(
            ErrorCode::InvalidArgument,
            "SPIFFE trust domain is not the configured one",
        );
    }
    let Some(id) = rest[slash..].strip_prefix(PATH) else {
        return err(
            ErrorCode::InvalidArgument,
            "SPIFFE ID path is not /peer/<id>",
        );
    };
    let id = std::str::from_utf8(id).unwrap_or("");
    if !valid_peer_id(id) {
        return err(
            ErrorCode::InvalidArgument,
            "SPIFFE peer id must match [A-Za-z0-9._-]{1,128}",
        );
    }
    Ok(id.to_owned())
}

/// One DER element: `(tag, contents, rest)`.
fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, b) = b.split_first()?;
    // SECURITY: high-tag-number form is not used in certificates; refuse it (CWE-20).
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (&l0, b) = b.split_first()?;
    let (len, b) = if l0 < 0x80 {
        (l0 as usize, b)
    } else {
        let n = (l0 & 0x7f) as usize;
        // SECURITY: indefinite length (0x80) and lengths over 4 bytes refused; minimal encodings only (CWE-130).
        if n == 0 || n > 4 || b.len() < n || b[0] == 0 {
            return None;
        }
        let mut len = 0usize;
        for &x in &b[..n] {
            len = (len << 8) | x as usize;
        }
        if len < 0x80 {
            return None;
        }
        (len, &b[n..])
    };
    if b.len() < len {
        return None;
    }
    Some((tag, &b[..len], &b[len..]))
}

/// OID 2.5.29.17 (subjectAltName), DER contents.
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];

/// Every URI SAN of a DER certificate, in order.
///
/// # Errors
/// `InvalidArgument` for malformed DER or more than one subjectAltName extension.
pub fn uri_sans(cert_der: &[u8]) -> Result<Vec<Vec<u8>>> {
    let bad = || crate::P2pgError::new(ErrorCode::InvalidArgument, "certificate is not valid DER");
    let (t, cert, _) = tlv(cert_der).ok_or_else(bad)?;
    if t != 0x30 {
        return Err(bad());
    }
    let (t, mut tbs, _) = tlv(cert).ok_or_else(bad)?;
    if t != 0x30 {
        return Err(bad());
    }
    let mut out = Vec::new();
    let mut san_exts = 0;
    while !tbs.is_empty() {
        let (t, v, rest) = tlv(tbs).ok_or_else(bad)?;
        tbs = rest;
        if t != 0xa3 {
            continue; // version, serial, algorithm, names, validity, key, unique ids
        }
        let (t, mut exts, _) = tlv(v).ok_or_else(bad)?;
        if t != 0x30 {
            return Err(bad());
        }
        while !exts.is_empty() {
            let (t, ext, rest) = tlv(exts).ok_or_else(bad)?;
            exts = rest;
            if t != 0x30 {
                return Err(bad());
            }
            let (t, oid, mut ext) = tlv(ext).ok_or_else(bad)?;
            if t != 0x06 {
                return Err(bad());
            }
            if oid != OID_SAN {
                continue;
            }
            san_exts += 1;
            if san_exts > 1 {
                return err(
                    ErrorCode::InvalidArgument,
                    "more than one subjectAltName extension",
                );
            }
            let (mut t, mut v, rest) = tlv(ext).ok_or_else(bad)?;
            if t == 0x01 {
                ext = rest; // critical flag
                (t, v, _) = tlv(ext).ok_or_else(bad)?;
            }
            if t != 0x04 {
                return Err(bad());
            }
            let (t, mut names, _) = tlv(v).ok_or_else(bad)?;
            if t != 0x30 {
                return Err(bad());
            }
            while !names.is_empty() {
                let (t, v, rest) = tlv(names).ok_or_else(bad)?;
                names = rest;
                if t == 0x86 {
                    out.push(v.to_vec()); // [6] uniformResourceIdentifier, IA5String contents
                }
            }
        }
    }
    Ok(out)
}

/// The SPIFFE peer id of a DER certificate (exactly one URI SAN).
///
/// # Errors
/// `InvalidArgument` when there is no URI SAN, more than one, or it is not a valid SPIFFE peer id.
pub fn peer_id_from_cert(cert_der: &[u8], trust_domain: &str) -> Result<String> {
    let uris = uri_sans(cert_der)?;
    match uris.as_slice() {
        [] => err(
            ErrorCode::InvalidArgument,
            "no URI SAN (expected spiffe://<trust-domain>/peer/<id>)",
        ),
        [u] => parse_spiffe_peer_id(u, trust_domain),
        _ => err(ErrorCode::InvalidArgument, "more than one URI SAN"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spiffe_rules() {
        assert_eq!(
            parse_spiffe_peer_id(b"spiffe://p2p.local/peer/node-a", "").unwrap(),
            "node-a"
        );
        assert_eq!(
            parse_spiffe_peer_id(b"spiffe://p2p.local/peer/node-a", "p2p.local").unwrap(),
            "node-a"
        );
        for bad in [
            &b"SPIFFE://td/peer/a"[..],
            b"spiffe://td/peer/a/b",
            b"spiffe://td/peer/",
            b"spiffe://td/peer/a?x",
            b"spiffe://td:443/peer/a",
            b"spiffe://user@td/peer/a",
            b"spiffe://td/peer/%61",
            b"spiffe://td/./peer/a",
            b"spiffe://td/peer/..",
            b"spiffe://td/peer/a\0b",
            b"spiffe://TD/peer/a",
        ] {
            assert!(parse_spiffe_peer_id(bad, "").is_err());
        }
        assert!(parse_spiffe_peer_id(b"spiffe://other/peer/a", "td").is_err());
    }

    #[test]
    fn der_lengths_are_strict() {
        assert!(tlv(&[0x30, 0x80, 0, 0]).is_none()); // indefinite
        assert!(tlv(&[0x30, 0x81, 0x05, 1, 2, 3, 4, 5]).is_none()); // non-minimal
        assert!(tlv(&[0x1f, 0x01, 0]).is_none()); // high tag
        assert!(tlv(&[0x30, 0x03, 1]).is_none()); // short
        assert!(uri_sans(&[0x30, 0x00]).is_err());
    }
}
