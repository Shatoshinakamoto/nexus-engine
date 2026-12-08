//! File: crates/nexus-mesh/src/frame.rs
//!
//! Purpose: the `NXMF` binary frame that wraps every mesh artefact on disk and on the wire
//! (`.nxskill`, `.nxbundle`, tombstones, handshake messages, outer deltas). Fourth mode rows
//! `CAP-1169`..`CAP-1176` ("Zero-Copy Wire Protocol & Binary Frame Encoding").
//!
//! Layout (all integers little-endian):
//! ```text
//! 0   4  magic  b"NXMF"
//! 4   1  version (1)
//! 5   1  kind    (FrameKind)
//! 6   2  reserved, must be 0
//! 8   4  payload length N
//! 12  N  payload
//! 12+N 32 SHA-256 over bytes [0, 12+N)
//! ```
//!
//! Decoding is zero-copy: [`decode`] returns a slice that borrows the caller's buffer.
//!
//! Trust boundary: frames arrive from peers, USB media and relays (untrusted).
//!
//! Security controls: magic/version/reserved checks and an exact length match reject truncated,
//! padded and smuggled frames (CWE-20, CWE-130); the caller's `max_payload` cap bounds memory
//! (CWE-400, CWE-789); the digest detects corruption (integrity only: authenticity comes from
//! the Ed25519 signature inside skill and bundle payloads, NIST SC-8).
//!
//! Dependencies: sha2 through [`crate::sha256`].

use crate::{MeshError, Result};

/// Frame magic.
pub const MAGIC: &[u8; 4] = b"NXMF";
/// Frame version.
pub const VERSION: u8 = 1;
/// Header length.
pub const HEADER_LEN: usize = 12;
/// Digest length.
pub const DIGEST_LEN: usize = 32;
/// Absolute payload cap for any frame (64 MiB). Callers pass smaller caps.
pub const MAX_PAYLOAD: usize = 64 * 1024 * 1024;

/// What a frame carries. Unknown kinds are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameKind {
    /// `.nxskill` capsule.
    Skill = 1,
    /// `.nxbundle` delta.
    Bundle = 2,
    /// Signed peer tombstone.
    Tombstone = 3,
    /// Handshake hello (certificate + nonce).
    Hello = 4,
    /// Handshake proof (signature over the transcript).
    Proof = 5,
    /// Ternary outer-momentum delta.
    OuterDelta = 6,
    /// Task-claim beacon.
    TaskClaim = 7,
    /// `.nxbrain` backup (outer container).
    Brain = 8,
    /// Request/response message on a Noise channel (transport.rs).
    Rpc = 9,
}

impl FrameKind {
    fn from_u8(v: u8) -> Result<Self> {
        Ok(match v {
            1 => Self::Skill,
            2 => Self::Bundle,
            3 => Self::Tombstone,
            4 => Self::Hello,
            5 => Self::Proof,
            6 => Self::OuterDelta,
            7 => Self::TaskClaim,
            8 => Self::Brain,
            9 => Self::Rpc,
            // SECURITY: allow-list of kinds; anything else is refused (CWE-20).
            _ => return Err(MeshError("frame_kind")),
        })
    }
}

/// Encodes `payload` as one frame.
///
/// Errors: `frame_too_large` when the payload exceeds [`MAX_PAYLOAD`].
pub fn encode(kind: FrameKind, payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > MAX_PAYLOAD {
        return Err(MeshError("frame_too_large"));
    }
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len() + DIGEST_LEN);
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.push(kind as u8);
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    let d = digest(&out);
    out.extend_from_slice(&d);
    Ok(out)
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

/// Decodes one frame without copying the payload.
///
/// Parameters: `bytes` the whole frame; `expect` the required kind; `max_payload` the caller's cap.
/// Returns the payload slice borrowed from `bytes`.
/// Errors: `frame_short`, `frame_magic`, `frame_version`, `frame_reserved`, `frame_kind`,
/// `frame_kind_mismatch`, `frame_too_large`, `frame_length`, `frame_digest`.
///
/// Security: every field is checked before the payload is used; the length must match exactly
/// (no trailing bytes), so a frame cannot smuggle extra data (CWE-130, CWE-20).
pub fn decode(bytes: &[u8], expect: FrameKind, max_payload: usize) -> Result<&[u8]> {
    if bytes.len() < HEADER_LEN + DIGEST_LEN {
        return Err(MeshError("frame_short"));
    }
    if &bytes[0..4] != MAGIC {
        return Err(MeshError("frame_magic"));
    }
    if bytes[4] != VERSION {
        return Err(MeshError("frame_version"));
    }
    let kind = FrameKind::from_u8(bytes[5])?;
    if bytes[6] != 0 || bytes[7] != 0 {
        return Err(MeshError("frame_reserved"));
    }
    if kind != expect {
        return Err(MeshError("frame_kind_mismatch"));
    }
    let n = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    // SECURITY: the declared length is checked against the cap before any arithmetic that could
    // allocate or overflow (CWE-789, CWE-190).
    if n > max_payload.min(MAX_PAYLOAD) {
        return Err(MeshError("frame_too_large"));
    }
    if bytes.len() != HEADER_LEN + n + DIGEST_LEN {
        return Err(MeshError("frame_length"));
    }
    let body_end = HEADER_LEN + n;
    let want = digest(&bytes[..body_end]);
    // Integrity check only; constant-time compare is not needed because the digest is public.
    if want[..] != bytes[body_end..] {
        return Err(MeshError("frame_digest"));
    }
    Ok(&bytes[HEADER_LEN..body_end])
}

/// Appends a u32-length-prefixed field to `out` (used by payload encoders).
pub fn put_field(out: &mut Vec<u8>, field: &[u8]) -> Result<()> {
    let n = u32::try_from(field.len()).map_err(|_| MeshError("field_too_large"))?;
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(field);
    Ok(())
}

/// Zero-copy reader of u32-length-prefixed fields.
pub struct FieldReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> FieldReader<'a> {
    /// Starts reading `buf` from the beginning.
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Reads the next field; errors with `field_truncated` on a short buffer (CWE-125).
    pub fn field(&mut self) -> Result<&'a [u8]> {
        let rest = &self.buf[self.pos..];
        if rest.len() < 4 {
            return Err(MeshError("field_truncated"));
        }
        let n = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        if rest.len() - 4 < n {
            return Err(MeshError("field_truncated"));
        }
        self.pos += 4 + n;
        Ok(&rest[4..4 + n])
    }

    /// True when every byte has been consumed.
    pub fn done(&self) -> bool {
        self.pos == self.buf.len()
    }
}
