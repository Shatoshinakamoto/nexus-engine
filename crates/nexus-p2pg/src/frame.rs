//! `P2PG` v0.1 frames (protocol-v0.1.md section 2, protocol-v0.2.md section 1).
//!
//! Layout, big-endian, 32-byte header then payload:
//! `magic u32 0x50325047 | version u16 (1) | type u16 (1..12) | session_id u64 | sequence u64 | payload_len u32 |
//! crc32 u32` (CRC-32/zlib of the payload).
//!
//! Security:
//! - CWE-20 / CWE-130 / CWE-770: magic, version, type and `payload_len <= max_payload` are checked from the header
//!   alone, before the payload is buffered or allocated ([`decode_header`]); framing errors are fatal (no resync on
//!   attacker-controlled bytes).
//! - The CRC is an accidental-corruption check only. Authenticity comes from mTLS plus the Ed25519 seal on every
//!   stage message (`seal` module).
//! - CWE-294: [`SequenceGuard`] enforces "first frame is 0, then strictly +1"; lower is `SequenceReplay`, higher is
//!   `SequenceGap`.

use crate::error::{err, ErrorCode, Result};
use crate::wire::{put_u16, put_u32, put_u64};

/// `"P2PG"`.
pub const MAGIC: u32 = 0x5032_5047;
/// Protocol version v0.1.
pub const VERSION: u16 = 1;
/// Header size in bytes.
pub const HEADER_SIZE: usize = 32;
/// Default receiver payload cap (256 MiB); stage channels use a much smaller, limit-derived cap.
pub const DEFAULT_MAX_PAYLOAD: usize = 256 * 1024 * 1024;

/// Frame types (v0.2 table; the stage protocol uses Activation, Cancel, Ack, Error, Hello and TokenEvent).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
#[allow(missing_docs)]
pub enum MsgType {
    Activation = 1,
    Cancel = 2,
    Ack = 3,
    Error = 4,
    Hello = 5,
    Challenge = 6,
    Register = 7,
    RegisterAck = 8,
    Heartbeat = 9,
    Checkpoint = 10,
    TokenEvent = 11,
    Metrics = 12,
}

impl MsgType {
    /// The type for a wire value; `None` for unknown types (denied, CWE-20).
    pub fn from_u16(t: u16) -> Option<Self> {
        Some(match t {
            1 => Self::Activation,
            2 => Self::Cancel,
            3 => Self::Ack,
            4 => Self::Error,
            5 => Self::Hello,
            6 => Self::Challenge,
            7 => Self::Register,
            8 => Self::RegisterAck,
            9 => Self::Heartbeat,
            10 => Self::Checkpoint,
            11 => Self::TokenEvent,
            12 => Self::Metrics,
            _ => return None,
        })
    }
}

/// A decoded header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Message type.
    pub msg_type: MsgType,
    /// Session id.
    pub session_id: u64,
    /// Sequence number.
    pub sequence: u64,
    /// Payload length (already checked against the cap).
    pub payload_len: u32,
    /// CRC-32 of the payload.
    pub crc32: u32,
}

/// A whole frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Header fields.
    pub header: Header,
    /// Payload bytes (CRC verified).
    pub payload: Vec<u8>,
}

/// CRC-32 (zlib / IEEE) of `p`.
pub fn crc32(p: &[u8]) -> u32 {
    crc32fast::hash(p)
}

/// Encodes one frame.
///
/// # Errors
/// `PayloadTooLarge` when the payload exceeds `max_payload` or `u32::MAX`.
pub fn encode(
    msg_type: MsgType,
    session_id: u64,
    sequence: u64,
    payload: &[u8],
    max_payload: usize,
) -> Result<Vec<u8>> {
    if payload.len() > max_payload || payload.len() > u32::MAX as usize {
        return err(ErrorCode::PayloadTooLarge, "encode");
    }
    let mut o = Vec::with_capacity(HEADER_SIZE + payload.len());
    put_u32(&mut o, MAGIC);
    put_u16(&mut o, VERSION);
    put_u16(&mut o, msg_type as u16);
    put_u64(&mut o, session_id);
    put_u64(&mut o, sequence);
    put_u32(&mut o, payload.len() as u32);
    put_u32(&mut o, crc32(payload));
    o.extend_from_slice(payload);
    Ok(o)
}

/// Decodes and checks a header from its 32 bytes.
///
/// # Errors
/// `BadMagic`, `UnsupportedVersion`, `UnknownMessageType`, `PayloadTooLarge` (checked before any allocation).
///
/// # Security
/// Called by the channel before it buffers the payload, so a peer cannot make the receiver allocate more than
/// `max_payload` (CWE-770).
pub fn decode_header(h: &[u8; HEADER_SIZE], max_payload: usize) -> Result<Header> {
    let u16_at = |i: usize| u16::from_be_bytes([h[i], h[i + 1]]);
    let u32_at = |i: usize| u32::from_be_bytes([h[i], h[i + 1], h[i + 2], h[i + 3]]);
    let u64_at = |i: usize| {
        let mut b = [0u8; 8];
        b.copy_from_slice(&h[i..i + 8]);
        u64::from_be_bytes(b)
    };
    if u32_at(0) != MAGIC {
        return err(ErrorCode::BadMagic, "bad frame magic");
    }
    if u16_at(4) != VERSION {
        return err(ErrorCode::UnsupportedVersion, "unsupported frame version");
    }
    // SECURITY: deny unknown types (CWE-20).
    let msg_type = MsgType::from_u16(u16_at(6))
        .ok_or(crate::P2pgError::new(ErrorCode::UnknownMessageType, ""))?;
    let payload_len = u32_at(24);
    // SECURITY: cap before any allocation sized from peer data (CWE-130, CWE-770).
    if payload_len as usize > max_payload {
        return err(ErrorCode::PayloadTooLarge, "frame payload exceeds cap");
    }
    Ok(Header {
        msg_type,
        session_id: u64_at(8),
        sequence: u64_at(16),
        payload_len,
        crc32: u32_at(28),
    })
}

/// Checks a payload against its header (length and CRC) and builds the frame.
///
/// # Errors
/// `Truncated` on a length mismatch, `ChecksumMismatch` on a CRC mismatch.
pub fn finish(header: Header, payload: Vec<u8>) -> Result<Frame> {
    if payload.len() != header.payload_len as usize {
        return err(ErrorCode::Truncated, "payload");
    }
    if crc32(&payload) != header.crc32 {
        return err(ErrorCode::ChecksumMismatch, "");
    }
    Ok(Frame { header, payload })
}

/// Decodes the first frame in `b`; returns it and the bytes consumed.
///
/// # Errors
/// As [`decode_header`] and [`finish`], plus `Truncated` when `b` holds less than a whole frame.
pub fn decode(b: &[u8], max_payload: usize) -> Result<(Frame, usize)> {
    if b.len() < HEADER_SIZE {
        return err(ErrorCode::Truncated, "header");
    }
    let mut h = [0u8; HEADER_SIZE];
    h.copy_from_slice(&b[..HEADER_SIZE]);
    let header = decode_header(&h, max_payload)?;
    let n = header.payload_len as usize;
    if b.len() - HEADER_SIZE < n {
        return err(ErrorCode::Truncated, "payload");
    }
    let frame = finish(header, b[HEADER_SIZE..HEADER_SIZE + n].to_vec())?;
    Ok((frame, HEADER_SIZE + n))
}

/// Per-session sequence checker: the first frame of a session is 0, then strictly +1.
///
/// Security: replays (lower) and gaps (higher) end the session (CWE-294); the number of tracked sessions is capped
/// (CWE-770).
#[derive(Debug)]
pub struct SequenceGuard {
    next: std::collections::HashMap<u64, u64>,
    max_sessions: usize,
}

impl SequenceGuard {
    /// A guard tracking at most `max_sessions` sessions.
    pub fn new(max_sessions: usize) -> Self {
        Self {
            next: std::collections::HashMap::new(),
            max_sessions,
        }
    }

    /// Accepts `seq` for `session_id` or reports why not.
    ///
    /// # Errors
    /// `SequenceReplay`, `SequenceGap`, or `ResourceExhausted` when a new session would pass the cap.
    pub fn accept(&mut self, session_id: u64, seq: u64) -> Result<()> {
        let expected = match self.next.get(&session_id) {
            Some(n) => *n,
            None => {
                if self.next.len() >= self.max_sessions {
                    return err(ErrorCode::ResourceExhausted, "sessions");
                }
                0
            }
        };
        if seq < expected {
            return err(ErrorCode::SequenceReplay, "");
        }
        if seq > expected {
            return err(ErrorCode::SequenceGap, "");
        }
        // SECURITY: checked increment; a sequence at u64::MAX cannot wrap back to 0 (CWE-190).
        let n = seq
            .checked_add(1)
            .ok_or(crate::P2pgError::new(ErrorCode::Overflow, "sequence"))?;
        self.next.insert(session_id, n);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_caps() {
        let f = encode(MsgType::Activation, 7, 3, b"abc", 16).unwrap();
        let (d, n) = decode(&f, 16).unwrap();
        assert_eq!(n, f.len());
        assert_eq!(d.payload, b"abc");
        assert_eq!(d.header.session_id, 7);
        assert_eq!(decode(&f, 2).unwrap_err().code, ErrorCode::PayloadTooLarge);
        let mut bad = f.clone();
        bad[0] = 0;
        assert_eq!(decode(&bad, 16).unwrap_err().code, ErrorCode::BadMagic);
        let mut bad = f.clone();
        bad[5] = 2;
        assert_eq!(
            decode(&bad, 16).unwrap_err().code,
            ErrorCode::UnsupportedVersion
        );
        let mut bad = f.clone();
        bad[7] = 13;
        assert_eq!(
            decode(&bad, 16).unwrap_err().code,
            ErrorCode::UnknownMessageType
        );
        let mut bad = f.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(
            decode(&bad, 16).unwrap_err().code,
            ErrorCode::ChecksumMismatch
        );
        assert_eq!(
            decode(&f[..f.len() - 1], 16).unwrap_err().code,
            ErrorCode::Truncated
        );
    }

    #[test]
    fn sequence_guard_rules() {
        let mut g = SequenceGuard::new(1);
        g.accept(9, 0).unwrap();
        assert_eq!(g.accept(9, 0).unwrap_err().code, ErrorCode::SequenceReplay);
        assert_eq!(g.accept(9, 2).unwrap_err().code, ErrorCode::SequenceGap);
        g.accept(9, 1).unwrap();
        assert_eq!(
            g.accept(10, 0).unwrap_err().code,
            ErrorCode::ResourceExhausted
        );
    }
}
