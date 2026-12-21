// =============================================================================
// File: crates/nexus-share/src/cid.rs
// Purpose: IPFS-compatible content identifiers (CIDv1) for the community sharing hub (plan row CSH-2). Only what
//          share packages need: CIDv1, codecs raw (0x55) and dag-pb (0x70), multihash sha2-256 (0x12, 32 bytes),
//          text form base32 lower-case without padding with the multibase prefix `b` (the form `ipfs add
//          --cid-version=1` prints, e.g. `bafkrei...`).
// Inputs / trust boundaries: CID text and bytes come from manifests, peers and CAR files (UNTRUSTED). Outputs:
//          parsed CIDs; block checks that recompute the hash.
// Security controls:
//   - CWE-345 / NIST SI-7: [`Cid::verify_block`] recomputes SHA-256 over the block; a block is only accepted when
//     its digest equals the CID's. Only sha2-256 is accepted (no weak or unknown hash functions, CWE-327).
//   - CWE-20 / CWE-400: varints are at most 9 bytes, the text form at most 128 characters, and only the two codecs
//     are parsed; anything else is refused before allocation.
// Dependencies: sha2 (FIPS 180-4).
// =============================================================================

//! CIDv1 (raw / dag-pb, sha2-256) parsing, printing and block verification.

use sha2::{Digest, Sha256};

/// Multicodec of a raw block (a file chunk).
pub const CODEC_RAW: u64 = 0x55;
/// Multicodec of a dag-pb node (UnixFS file or directory node).
pub const CODEC_DAG_PB: u64 = 0x70;
/// Multihash code of sha2-256.
const MH_SHA2_256: u64 = 0x12;
/// Longest accepted CID text (a CIDv1 sha2-256 is 59 characters).
const MAX_TEXT: usize = 128;

/// A CIDv1 with a sha2-256 multihash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Cid {
    /// `CODEC_RAW` or `CODEC_DAG_PB`.
    pub codec: u64,
    /// SHA-256 of the block bytes.
    pub digest: [u8; 32],
}

/// Appends `v` as an unsigned LEB128 varint (the multiformats varint).
pub fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// Reads an unsigned varint from `b` at `*pos`, advancing it.
///
/// # Errors
/// `bad_varint` on truncation, more than 9 bytes, or a non-minimal encoding (multiformats requires minimal form).
pub fn get_varint(b: &[u8], pos: &mut usize) -> Result<u64, &'static str> {
    let mut v: u64 = 0;
    for i in 0..9 {
        // SECURITY: bounded loop and explicit bounds check (CWE-125, CWE-400).
        let byte = *b.get(*pos).ok_or("bad_varint")?;
        *pos += 1;
        v |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            if i > 0 && byte == 0 {
                return Err("bad_varint");
            }
            return Ok(v);
        }
    }
    Err("bad_varint")
}

const B32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

fn base32_lower(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let (mut buf, mut bits) = (0u32, 0u32);
    for &d in data {
        buf = (buf << 8) | u32::from(d);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn base32_lower_decode(s: &str) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::with_capacity(s.len() * 5 / 8);
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c {
            b'a'..=b'z' => c - b'a',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return Err("bad_cid"),
        };
        buf = (buf << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    // SECURITY: leftover bits must be zero padding, so each byte string has exactly one text form (CWE-436).
    if bits >= 5 || (buf & ((1 << bits) - 1)) != 0 {
        return Err("bad_cid");
    }
    Ok(out)
}

impl Cid {
    /// The CID of `block` under `codec`.
    pub fn of(codec: u64, block: &[u8]) -> Cid {
        Cid {
            codec,
            digest: Sha256::digest(block).into(),
        }
    }

    /// Binary form: `0x01 codec 0x12 0x20 digest`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(36);
        put_varint(&mut out, 1);
        put_varint(&mut out, self.codec);
        put_varint(&mut out, MH_SHA2_256);
        put_varint(&mut out, 32);
        out.extend_from_slice(&self.digest);
        out
    }

    /// Parses the binary form starting at `*pos` (used inside dag-pb links and CAR sections).
    ///
    /// # Errors
    /// `bad_cid` for anything but CIDv1 + raw/dag-pb + sha2-256/32.
    pub fn read(b: &[u8], pos: &mut usize) -> Result<Cid, &'static str> {
        let version = get_varint(b, pos).map_err(|_| "bad_cid")?;
        let codec = get_varint(b, pos).map_err(|_| "bad_cid")?;
        let mh = get_varint(b, pos).map_err(|_| "bad_cid")?;
        let len = get_varint(b, pos).map_err(|_| "bad_cid")?;
        // SECURITY: allow-list of version, codecs and hash (CWE-20, CWE-327).
        if version != 1
            || !(codec == CODEC_RAW || codec == CODEC_DAG_PB)
            || mh != MH_SHA2_256
            || len != 32
        {
            return Err("bad_cid");
        }
        let end = pos.checked_add(32).ok_or("bad_cid")?;
        let digest: [u8; 32] = b
            .get(*pos..end)
            .ok_or("bad_cid")?
            .try_into()
            .map_err(|_| "bad_cid")?;
        *pos = end;
        Ok(Cid { codec, digest })
    }

    /// Parses exactly one binary CID.
    pub fn from_bytes(b: &[u8]) -> Result<Cid, &'static str> {
        let mut pos = 0;
        let c = Cid::read(b, &mut pos)?;
        if pos != b.len() {
            return Err("bad_cid");
        }
        Ok(c)
    }

    /// Parses the text form (`b` + base32 lower).
    ///
    /// # Errors
    /// `bad_cid` for other bases, CIDv0 (`Qm...`), upper case, or any binary check failure.
    pub fn parse(s: &str) -> Result<Cid, &'static str> {
        if s.len() > MAX_TEXT || !s.starts_with('b') {
            return Err("bad_cid");
        }
        Cid::from_bytes(&base32_lower_decode(&s[1..])?)
    }

    /// True when `block` hashes to this CID.
    ///
    /// # Security
    /// The only way content from an untrusted provider is accepted (CWE-345, NIST SI-7).
    pub fn verify_block(&self, block: &[u8]) -> bool {
        let d: [u8; 32] = Sha256::digest(block).into();
        // Digest equality is not secret-dependent (the expected digest is public), so a plain compare is fine.
        d == self.digest
    }

    /// The SHA-256 digest as lowercase hex.
    pub fn digest_hex(&self) -> String {
        hex::encode(self.digest)
    }
}

impl std::fmt::Display for Cid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "b{}", base32_lower(&self.to_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_matches_kubo() {
        // `ipfs add --cid-version=1` of the 5 bytes "hello" (Kubo 0.39.0, 2026-12-21).
        let c = Cid::of(CODEC_RAW, b"hello");
        assert_eq!(
            c.to_string(),
            "bafkreibm6jg3ux5qumhcn2b3flc3tyu6dmlb4xa7u5bf44yegnrjhc4yeq"
        );
        assert_eq!(Cid::parse(&c.to_string()).unwrap(), c);
    }

    #[test]
    fn refuses_other_forms() {
        for s in [
            "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG",
            "BAFKREIBM6JG3UX5QUMHCN2B3FLC3TYU6DMLB4XA7U5BF44YEGNRJHC4YEQ",
            "zb2rhe5P4gXftAwvA4eXQ5HJwsER2owDyS9sKaQRRVQPn93bA",
            "b",
            "bafkreibm6jg3ux5qumhcn2b3flc3tyu6dmlb4xa7u5bf44yegnrjhc4ye",
        ] {
            assert!(Cid::parse(s).is_err(), "{s}");
        }
        let long = format!("b{}", "a".repeat(200));
        assert!(Cid::parse(&long).is_err());
    }

    #[test]
    fn varint_rejects_non_minimal_and_long() {
        let mut p = 0;
        assert_eq!(get_varint(&[0x80, 0x01], &mut p), Ok(128));
        let mut p = 0;
        assert!(get_varint(&[0x80, 0x00], &mut p).is_err());
        let mut p = 0;
        assert!(get_varint(&[0xff; 12], &mut p).is_err());
    }

    #[test]
    fn verify_block_detects_change() {
        let c = Cid::of(CODEC_RAW, b"abc");
        assert!(c.verify_block(b"abc"));
        assert!(!c.verify_block(b"abd"));
    }
}
