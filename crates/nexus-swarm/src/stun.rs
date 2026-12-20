//! File: crates/nexus-swarm/src/stun.rs
//!
//! Purpose: NEXUS's own STUN message codec (task `SWM-1`, decision `SWM-D5`): just enough of RFC 8489 for the
//! Binding method, which tells a node the public IP address and port its NAT gave it. Used by [`crate::client`]
//! and [`crate::responder`], and later by hole punching (`SWM-6`), which runs on the same UDP socket.
//!
//! Supported: Binding request / success response / error response; attributes XOR-MAPPED-ADDRESS, MAPPED-ADDRESS,
//! ERROR-CODE, SOFTWARE (written, skipped when read) and FINGERPRINT (written and verified). Other attributes that
//! RFC 8489 defines are recognised and skipped; any other comprehension-required attribute (type below 0x8000) is
//! reported in [`Parsed::unknown_required`] so the caller can discard the message as the RFC requires.
//!
//! Inputs/outputs: [`parse`] takes untrusted bytes straight from the network; the `build_*` functions produce bytes
//! to send. Trust boundary: the whole input of [`parse`].
//!
//! Security controls:
//! - CWE-20 / CWE-787 / CWE-125: every length is checked against the remaining input before it is used; the
//!   header length must equal the datagram length exactly; the input is capped at [`MAX_MESSAGE_LEN`] and the
//!   attribute count at [`MAX_ATTRIBUTES`] before any work (CWE-400, `SWM-SR-1`). No allocation depends on an
//!   attacker-chosen length.
//! - CWE-354: when a FINGERPRINT is present it must be the last attribute and must match, or the message is
//!   refused.
//! - Free text from the network (SOFTWARE, reason phrases) is never stored or logged (CWE-117).
//! - This is not cryptography: FINGERPRINT is a CRC-32 that only separates STUN from other traffic on the socket;
//!   NEXUS never relies on it for authenticity (peer sessions are authenticated in `SWM-6`).
//!
//! Dependencies: std only. CRC-32 (IEEE 802.3, the polynomial RFC 8489 section 14.7 names) is a 20-line table
//! function here rather than a new crate (`SWM-D5`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// The fixed magic cookie of every RFC 5389 / RFC 8489 message (section 5).
pub const MAGIC_COOKIE: u32 = 0x2112_A442;
/// Message type: Binding request.
pub const BINDING_REQUEST: u16 = 0x0001;
/// Message type: Binding success response.
pub const BINDING_SUCCESS: u16 = 0x0101;
/// Message type: Binding error response.
pub const BINDING_ERROR: u16 = 0x0111;
/// Message type: Binding indication (keep-alive; never answered).
pub const BINDING_INDICATION: u16 = 0x0011;

/// Attribute: MAPPED-ADDRESS (plain, kept for old servers).
pub const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
/// Attribute: ERROR-CODE.
pub const ATTR_ERROR_CODE: u16 = 0x0009;
/// Attribute: XOR-MAPPED-ADDRESS.
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
/// Attribute: SOFTWARE.
pub const ATTR_SOFTWARE: u16 = 0x8022;
/// Attribute: FINGERPRINT.
pub const ATTR_FINGERPRINT: u16 = 0x8028;

/// Comprehension-required attributes RFC 8489 defines that this codec knows and skips (USERNAME, MESSAGE-INTEGRITY,
/// UNKNOWN-ATTRIBUTES, REALM, NONCE, MESSAGE-INTEGRITY-SHA256, PASSWORD-ALGORITHM, USERHASH).
const KNOWN_SKIPPED_REQUIRED: [u16; 8] = [
    0x0006, 0x0008, 0x000A, 0x0014, 0x0015, 0x001C, 0x001D, 0x001E,
];

/// FINGERPRINT is the CRC-32 of the message XOR this constant ("STUN" in ASCII, RFC 8489 section 14.7).
const FINGERPRINT_XOR: u32 = 0x5354_554E;

/// Largest datagram the codec accepts.
///
/// SECURITY: STUN over UDP must fit the path MTU (RFC 8489 section 6.1 recommends staying under 548 bytes for
/// IPv4 when the MTU is unknown); NEXUS never sends more than 64 bytes. 1280 bytes (the IPv6 minimum MTU) leaves
/// room for other implementations while bounding work per datagram (CWE-400).
pub const MAX_MESSAGE_LEN: usize = 1280;
/// Most attributes parsed from one message (CWE-400 / CWE-770).
pub const MAX_ATTRIBUTES: usize = 32;
/// Size of the fixed STUN header.
pub const HEADER_LEN: usize = 20;

/// Why a datagram is not an acceptable STUN message. The variants carry no input bytes (CWE-209).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    #[error("datagram too short for a STUN header")]
    TooShort,
    #[error("datagram larger than the accepted maximum")]
    TooLong,
    #[error("not a STUN message (leading bits or magic cookie)")]
    NotStun,
    #[error("header length does not match the datagram")]
    BadLength,
    #[error("attribute runs past the end of the message")]
    Truncated,
    #[error("too many attributes")]
    TooManyAttributes,
    #[error("malformed address attribute")]
    BadAddress,
    #[error("malformed ERROR-CODE attribute")]
    BadErrorCode,
    #[error("FINGERPRINT is malformed, not last, or does not match")]
    BadFingerprint,
}

/// The parts of a STUN message NEXUS uses. Built only by [`parse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    /// The 14-bit message type (method and class), e.g. [`BINDING_REQUEST`].
    pub msg_type: u16,
    /// The 96-bit transaction id.
    pub txid: [u8; 12],
    /// XOR-MAPPED-ADDRESS, decoded.
    pub xor_mapped: Option<SocketAddr>,
    /// MAPPED-ADDRESS (only used when XOR-MAPPED-ADDRESS is missing).
    pub mapped: Option<SocketAddr>,
    /// ERROR-CODE as a number 300..=699.
    pub error_code: Option<u16>,
    /// A valid FINGERPRINT was present.
    pub has_fingerprint: bool,
    /// A comprehension-required attribute this codec does not know was present; RFC 8489 section 7.3 says such
    /// requests get a 420 error and such responses are discarded. NEXUS discards both (see the responder).
    pub unknown_required: bool,
}

impl Parsed {
    /// The address the server saw: XOR-MAPPED-ADDRESS, or MAPPED-ADDRESS from a pre-RFC 5389 server.
    pub fn reflexive_address(&self) -> Option<SocketAddr> {
        self.xor_mapped.or(self.mapped)
    }
}

/// Build the CRC-32 (IEEE, reflected, polynomial 0xEDB88320) lookup table at compile time.
const fn crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

const CRC32_TABLE: [u32; 256] = crc32_table();

/// CRC-32 (IEEE 802.3) of `data`, as RFC 8489 section 14.7 uses for FINGERPRINT.
pub fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c = CRC32_TABLE[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
    }
    c ^ 0xFFFF_FFFF
}

/// Read a big-endian u16 at `at`; callers have already checked the bounds.
fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

/// Quick check used to tell STUN from other traffic sharing a socket (later QUIC, `SWM-6`): two leading zero bits
/// and the magic cookie at bytes 4..8 (RFC 8489 section 5 and RFC 7983).
pub fn looks_like_stun(buf: &[u8]) -> bool {
    buf.len() >= HEADER_LEN
        && buf[0] & 0xC0 == 0
        && u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) == MAGIC_COOKIE
}

/// Parse one STUN datagram.
///
/// # Parameters
/// - `buf`: the complete datagram as received (untrusted).
///
/// # Returns
/// The decoded [`Parsed`] view, or a [`ParseError`] naming the first rule the input broke.
///
/// # Security
/// See the module header: exact length rules, bounded attribute walk, verified FINGERPRINT, no stored free text.
pub fn parse(buf: &[u8]) -> Result<Parsed, ParseError> {
    // SECURITY: bound the work before looking at anything else (CWE-400).
    if buf.len() > MAX_MESSAGE_LEN {
        return Err(ParseError::TooLong);
    }
    if buf.len() < HEADER_LEN {
        return Err(ParseError::TooShort);
    }
    if !looks_like_stun(buf) {
        return Err(ParseError::NotStun);
    }
    let body_len = be16(buf, 2) as usize;
    // SECURITY: the header length must cover exactly the rest of the datagram and be 4-aligned (CWE-130).
    if !body_len.is_multiple_of(4) || HEADER_LEN + body_len != buf.len() {
        return Err(ParseError::BadLength);
    }
    let msg_type = be16(buf, 0);
    let mut txid = [0u8; 12];
    txid.copy_from_slice(&buf[8..20]);

    let mut out = Parsed {
        msg_type,
        txid,
        xor_mapped: None,
        mapped: None,
        error_code: None,
        has_fingerprint: false,
        unknown_required: false,
    };

    let mut off = HEADER_LEN;
    let mut count = 0usize;
    while off < buf.len() {
        // SECURITY: FINGERPRINT must be the last attribute (RFC 8489 section 14.7); anything after it is refused.
        if out.has_fingerprint {
            return Err(ParseError::BadFingerprint);
        }
        count += 1;
        if count > MAX_ATTRIBUTES {
            return Err(ParseError::TooManyAttributes);
        }
        if buf.len() - off < 4 {
            return Err(ParseError::Truncated);
        }
        let attr_type = be16(buf, off);
        let attr_len = be16(buf, off + 2) as usize;
        let padded = (attr_len + 3) & !3;
        // SECURITY: the value plus its padding must fit in what is left (CWE-125).
        if padded > buf.len() - off - 4 {
            return Err(ParseError::Truncated);
        }
        let value = &buf[off + 4..off + 4 + attr_len];
        match attr_type {
            ATTR_XOR_MAPPED_ADDRESS => {
                // Only the first occurrence counts (RFC 8489 section 14).
                if out.xor_mapped.is_none() {
                    out.xor_mapped = Some(decode_address(value, Some(&txid))?);
                }
            }
            ATTR_MAPPED_ADDRESS => {
                if out.mapped.is_none() {
                    out.mapped = Some(decode_address(value, None)?);
                }
            }
            ATTR_ERROR_CODE => {
                if out.error_code.is_none() {
                    out.error_code = Some(decode_error_code(value)?);
                }
            }
            ATTR_FINGERPRINT => {
                if attr_len != 4 {
                    return Err(ParseError::BadFingerprint);
                }
                let got = u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
                // The CRC covers the message up to (not including) this attribute, with the header length already
                // counting the FINGERPRINT, which is exactly the received bytes before `off`.
                if crc32(&buf[..off]) ^ FINGERPRINT_XOR != got {
                    return Err(ParseError::BadFingerprint);
                }
                out.has_fingerprint = true;
            }
            t if t < 0x8000 && !KNOWN_SKIPPED_REQUIRED.contains(&t) => {
                out.unknown_required = true;
            }
            // Comprehension-optional (0x8000..) and known-but-unused attributes are skipped. SOFTWARE text is
            // deliberately not stored (CWE-117).
            _ => {}
        }
        off += 4 + padded;
    }
    Ok(out)
}

/// Decode a MAPPED-ADDRESS (`txid` = None) or XOR-MAPPED-ADDRESS (`txid` = Some) value.
///
/// # Security
/// Exact value lengths per family (8 for IPv4, 20 for IPv6); anything else is refused (CWE-130).
fn decode_address(v: &[u8], txid: Option<&[u8; 12]>) -> Result<SocketAddr, ParseError> {
    if v.len() < 4 {
        return Err(ParseError::BadAddress);
    }
    let family = v[1];
    let mut port = u16::from_be_bytes([v[2], v[3]]);
    let cookie = MAGIC_COOKIE.to_be_bytes();
    if txid.is_some() {
        port ^= (MAGIC_COOKIE >> 16) as u16;
    }
    match (family, v.len()) {
        (0x01, 8) => {
            let mut a = [v[4], v[5], v[6], v[7]];
            if txid.is_some() {
                for i in 0..4 {
                    a[i] ^= cookie[i];
                }
            }
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(a)), port))
        }
        (0x02, 20) => {
            let mut a = [0u8; 16];
            a.copy_from_slice(&v[4..20]);
            if let Some(t) = txid {
                let mut key = [0u8; 16];
                key[..4].copy_from_slice(&cookie);
                key[4..].copy_from_slice(t);
                for i in 0..16 {
                    a[i] ^= key[i];
                }
            }
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(a)), port))
        }
        _ => Err(ParseError::BadAddress),
    }
}

/// Decode an ERROR-CODE value into a number 300..=699 (RFC 8489 section 14.8). The reason text is ignored.
fn decode_error_code(v: &[u8]) -> Result<u16, ParseError> {
    if v.len() < 4 {
        return Err(ParseError::BadErrorCode);
    }
    let class = (v[2] & 0x07) as u16;
    let number = v[3] as u16;
    if !(3..=6).contains(&class) || number > 99 {
        return Err(ParseError::BadErrorCode);
    }
    Ok(class * 100 + number)
}

/// Write the 20-byte header with a zero length; [`set_length`] fixes the length at the end.
fn header(msg_type: u16, txid: &[u8; 12]) -> Vec<u8> {
    let mut m = Vec::with_capacity(64);
    m.extend_from_slice(&msg_type.to_be_bytes());
    m.extend_from_slice(&0u16.to_be_bytes());
    m.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    m.extend_from_slice(txid);
    m
}

/// Set the header length field to the current body length.
fn set_length(m: &mut [u8]) {
    let len = (m.len() - HEADER_LEN) as u16;
    m[2..4].copy_from_slice(&len.to_be_bytes());
}

/// Append one attribute with zero padding to a 4-byte boundary.
fn push_attr(m: &mut Vec<u8>, attr_type: u16, value: &[u8]) {
    m.extend_from_slice(&attr_type.to_be_bytes());
    m.extend_from_slice(&(value.len() as u16).to_be_bytes());
    m.extend_from_slice(value);
    while !m.len().is_multiple_of(4) {
        m.push(0);
    }
}

/// Append a FINGERPRINT as the last attribute (the header length must count it before the CRC is taken).
fn push_fingerprint(m: &mut Vec<u8>) {
    let len = (m.len() - HEADER_LEN + 8) as u16;
    m[2..4].copy_from_slice(&len.to_be_bytes());
    let fp = crc32(m) ^ FINGERPRINT_XOR;
    push_attr(m, ATTR_FINGERPRINT, &fp.to_be_bytes());
}

/// Encode an address as an XOR-MAPPED-ADDRESS value for transaction `txid`.
fn xor_address_value(addr: SocketAddr, txid: &[u8; 12]) -> Vec<u8> {
    let cookie = MAGIC_COOKIE.to_be_bytes();
    let port = addr.port() ^ (MAGIC_COOKIE >> 16) as u16;
    let mut v = vec![0u8];
    match addr.ip() {
        IpAddr::V4(ip) => {
            v.push(0x01);
            v.extend_from_slice(&port.to_be_bytes());
            let o = ip.octets();
            for i in 0..4 {
                v.push(o[i] ^ cookie[i]);
            }
        }
        IpAddr::V6(ip) => {
            v.push(0x02);
            v.extend_from_slice(&port.to_be_bytes());
            let o = ip.octets();
            let mut key = [0u8; 16];
            key[..4].copy_from_slice(&cookie);
            key[4..].copy_from_slice(txid);
            for i in 0..16 {
                v.push(o[i] ^ key[i]);
            }
        }
    }
    v
}

/// Build a Binding request: SOFTWARE `nexus-swarm/1` and FINGERPRINT (48 bytes).
///
/// # Parameters
/// - `txid`: a fresh 96-bit transaction id from the CSPRNG (see [`crate::client::new_transaction_id`]).
///
/// # Security
/// The SOFTWARE value is the fixed NEXUS protocol label, never the host program's version (CWE-200, `SWM-D2`).
pub fn build_binding_request(txid: &[u8; 12]) -> Vec<u8> {
    let mut m = header(BINDING_REQUEST, txid);
    push_attr(&mut m, ATTR_SOFTWARE, crate::SOFTWARE.as_bytes());
    push_fingerprint(&mut m);
    m
}

/// Build a Binding success response carrying `observed` as XOR-MAPPED-ADDRESS, with a FINGERPRINT when
/// `fingerprint` is set (32 / 44 bytes without, 40 / 52 with, for IPv4 / IPv6).
///
/// # Security
/// No SOFTWARE and no other attributes, so the answer stays as small as possible (anti-amplification,
/// `SWM-SR-2`, CWE-406); the responder also checks the final size against the request.
pub fn build_binding_success(txid: &[u8; 12], observed: SocketAddr, fingerprint: bool) -> Vec<u8> {
    let mut m = header(BINDING_SUCCESS, txid);
    push_attr(
        &mut m,
        ATTR_XOR_MAPPED_ADDRESS,
        &xor_address_value(observed, txid),
    );
    if fingerprint {
        push_fingerprint(&mut m);
    } else {
        set_length(&mut m);
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 5769 section 2.1 sample request (USERNAME, PRIORITY, ICE-CONTROLLED, MESSAGE-INTEGRITY, FINGERPRINT).
    const RFC5769_REQUEST: [u8; 108] = [
        0x00, 0x01, 0x00, 0x58, 0x21, 0x12, 0xa4, 0x42, 0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6,
        0x86, 0xfa, 0x87, 0xdf, 0xae, 0x80, 0x22, 0x00, 0x10, 0x53, 0x54, 0x55, 0x4e, 0x20, 0x74,
        0x65, 0x73, 0x74, 0x20, 0x63, 0x6c, 0x69, 0x65, 0x6e, 0x74, 0x00, 0x24, 0x00, 0x04, 0x6e,
        0x00, 0x01, 0xff, 0x80, 0x29, 0x00, 0x08, 0x93, 0x2f, 0xf9, 0xb1, 0x51, 0x26, 0x3b, 0x36,
        0x00, 0x06, 0x00, 0x09, 0x65, 0x76, 0x74, 0x6a, 0x3a, 0x68, 0x36, 0x76, 0x59, 0x20, 0x20,
        0x20, 0x00, 0x08, 0x00, 0x14, 0x9a, 0xea, 0xa7, 0x0c, 0xbf, 0xd8, 0xcb, 0x56, 0x78, 0x1e,
        0xf2, 0xb5, 0xb2, 0xd3, 0xf2, 0x49, 0xc1, 0xb5, 0x71, 0xa2, 0x80, 0x28, 0x00, 0x04, 0xe5,
        0x7a, 0x3b, 0xcf,
    ];

    /// RFC 5769 section 2.2 sample IPv4 response.
    const RFC5769_RESPONSE_V4: [u8; 80] = [
        0x01, 0x01, 0x00, 0x3c, 0x21, 0x12, 0xa4, 0x42, 0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6,
        0x86, 0xfa, 0x87, 0xdf, 0xae, 0x80, 0x22, 0x00, 0x0b, 0x74, 0x65, 0x73, 0x74, 0x20, 0x76,
        0x65, 0x63, 0x74, 0x6f, 0x72, 0x20, 0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0xa1, 0x47, 0xe1,
        0x12, 0xa6, 0x43, 0x00, 0x08, 0x00, 0x14, 0x2b, 0x91, 0xf5, 0x99, 0xfd, 0x9e, 0x90, 0xc3,
        0x8c, 0x74, 0x89, 0xf9, 0x2a, 0xf9, 0xba, 0x53, 0xf0, 0x6b, 0xe7, 0xd7, 0x80, 0x28, 0x00,
        0x04, 0xc0, 0x7d, 0x4c, 0x96,
    ];

    /// RFC 5769 section 2.3 sample IPv6 response.
    const RFC5769_RESPONSE_V6: [u8; 92] = [
        0x01, 0x01, 0x00, 0x48, 0x21, 0x12, 0xa4, 0x42, 0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6,
        0x86, 0xfa, 0x87, 0xdf, 0xae, 0x80, 0x22, 0x00, 0x0b, 0x74, 0x65, 0x73, 0x74, 0x20, 0x76,
        0x65, 0x63, 0x74, 0x6f, 0x72, 0x20, 0x00, 0x20, 0x00, 0x14, 0x00, 0x02, 0xa1, 0x47, 0x01,
        0x13, 0xa9, 0xfa, 0xa5, 0xd3, 0xf1, 0x79, 0xbc, 0x25, 0xf4, 0xb5, 0xbe, 0xd2, 0xb9, 0xd9,
        0x00, 0x08, 0x00, 0x14, 0xa3, 0x82, 0x95, 0x4e, 0x4b, 0xe6, 0x7b, 0xf1, 0x17, 0x84, 0xc9,
        0x7c, 0x82, 0x92, 0xc2, 0x75, 0xbf, 0xe3, 0xed, 0x41, 0x80, 0x28, 0x00, 0x04, 0xc8, 0xfb,
        0x0b, 0x4c,
    ];

    #[test]
    fn crc32_check_value() {
        // The standard CRC-32 check value of "123456789".
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn rfc5769_request_vector() {
        let p = parse(&RFC5769_REQUEST).expect("vector parses");
        assert_eq!(p.msg_type, BINDING_REQUEST);
        assert!(p.has_fingerprint);
        // PRIORITY (0x0024) is an ICE attribute this codec does not know: comprehension-required.
        assert!(p.unknown_required);
    }

    #[test]
    fn rfc5769_response_vectors() {
        let p = parse(&RFC5769_RESPONSE_V4).expect("v4 vector parses");
        assert_eq!(p.msg_type, BINDING_SUCCESS);
        assert!(p.has_fingerprint);
        assert!(!p.unknown_required);
        assert_eq!(
            p.reflexive_address(),
            Some("192.0.2.1:32853".parse().unwrap())
        );
        let p = parse(&RFC5769_RESPONSE_V6).expect("v6 vector parses");
        assert_eq!(
            p.reflexive_address(),
            Some(
                "[2001:db8:1234:5678:11:2233:4455:6677]:32853"
                    .parse()
                    .unwrap()
            )
        );
    }

    #[test]
    fn build_and_parse_round_trip() {
        let txid = [7u8; 12];
        let req = build_binding_request(&txid);
        assert_eq!(req.len(), 48);
        let p = parse(&req).unwrap();
        assert_eq!(
            (p.msg_type, p.txid, p.has_fingerprint, p.unknown_required),
            (BINDING_REQUEST, txid, true, false)
        );
        for (addr, fp, len) in [
            ("203.0.113.5:40000", false, 32usize),
            ("203.0.113.5:40000", true, 40),
            ("[2001:db8::7]:1", false, 44),
            ("[2001:db8::7]:65535", true, 52),
        ] {
            let a: SocketAddr = addr.parse().unwrap();
            let r = build_binding_success(&txid, a, fp);
            assert_eq!(r.len(), len);
            let p = parse(&r).unwrap();
            assert_eq!(p.msg_type, BINDING_SUCCESS);
            assert_eq!(p.xor_mapped, Some(a));
            assert_eq!(p.has_fingerprint, fp);
        }
    }

    #[test]
    fn refuses_malformed_input() {
        let good = build_binding_request(&[1u8; 12]);
        assert_eq!(parse(&good[..19]), Err(ParseError::TooShort));
        assert_eq!(
            parse(&vec![0u8; MAX_MESSAGE_LEN + 1]),
            Err(ParseError::TooLong)
        );
        let mut b = good.clone();
        b[0] |= 0x80;
        assert_eq!(parse(&b), Err(ParseError::NotStun));
        let mut b = good.clone();
        b[4] ^= 1;
        assert_eq!(parse(&b), Err(ParseError::NotStun));
        // Header length one word longer than the datagram.
        let mut b = good.clone();
        b[3] += 4;
        assert_eq!(parse(&b), Err(ParseError::BadLength));
        // Flipped byte inside SOFTWARE: FINGERPRINT no longer matches.
        let mut b = good.clone();
        b[25] ^= 0xFF;
        assert_eq!(parse(&b), Err(ParseError::BadFingerprint));
        // Attribute claiming more bytes than are left.
        let mut b = header(BINDING_REQUEST, &[0u8; 12]);
        b.extend_from_slice(&[0x80, 0x22, 0x00, 0x40, 0, 0, 0, 0]);
        set_length(&mut b);
        assert_eq!(parse(&b), Err(ParseError::Truncated));
        // An attribute after FINGERPRINT.
        let mut b = good.clone();
        b.extend_from_slice(&[0x80, 0x22, 0x00, 0x00]);
        set_length(&mut b);
        assert_eq!(parse(&b), Err(ParseError::BadFingerprint));
        // Too many attributes.
        let mut b = header(BINDING_REQUEST, &[0u8; 12]);
        for _ in 0..(MAX_ATTRIBUTES + 1) {
            push_attr(&mut b, ATTR_SOFTWARE, b"");
        }
        set_length(&mut b);
        assert_eq!(parse(&b), Err(ParseError::TooManyAttributes));
        // Address with a wrong length for its family.
        let mut b = header(BINDING_SUCCESS, &[0u8; 12]);
        push_attr(
            &mut b,
            ATTR_XOR_MAPPED_ADDRESS,
            &[0, 1, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8],
        );
        set_length(&mut b);
        assert_eq!(parse(&b), Err(ParseError::BadAddress));
        // Error class out of range.
        let mut b = header(BINDING_ERROR, &[0u8; 12]);
        push_attr(&mut b, ATTR_ERROR_CODE, &[0, 0, 7, 0]);
        set_length(&mut b);
        assert_eq!(parse(&b), Err(ParseError::BadErrorCode));
    }

    #[test]
    fn decodes_error_code() {
        let mut b = header(BINDING_ERROR, &[0u8; 12]);
        push_attr(&mut b, ATTR_ERROR_CODE, &[0, 0, 4, 20, b'x']);
        set_length(&mut b);
        assert_eq!(parse(&b).unwrap().error_code, Some(420));
    }
}
