// =============================================================================
// File: crates/nexus-swarm/src/frame.rs
// Purpose: Per-message frames for peer sessions (peer swarm plan SWM-6, decision SWM-D11): every message is
//          compressed on its own (DEFLATE) when that makes it smaller, then sent inside the TLS 1.3 QUIC session,
//          which encrypts it. This module only does the compression layer; encryption is the QUIC session's.
// Inputs:  `encode`: a message from this node. `decode`: bytes from a peer (untrusted).
// Outputs: wire bytes; the original message.
// Wire format (all integers big-endian):
//          byte 0      kind: 1 = stored, 2 = DEFLATE (raw RFC 1951 stream)
//          bytes 1..5  u32 length of the original message
//          bytes 5..   payload: the message itself (kind 1) or its DEFLATE stream (kind 2)
// Security controls:
//   - Decompression bomb guard: the declared length is checked against the caller's cap before inflating, the
//     inflater is limited to that length, and the result must be exactly that length (CWE-409, CWE-400).
//   - A DEFLATE payload must be smaller than the message it declares (the encoder only compresses when it shrinks),
//     which bounds the wire size of any accepted frame (CWE-770).
//   - No dictionary or state is shared between messages, so attacker-chosen bytes are never compressed together
//     with secrets from another message (CRIME/BREACH-style length leaks; SWM-D11).
//   - Unknown kinds and short or inconsistent frames are refused without echoing peer bytes (CWE-20, CWE-117).
// Dependencies: miniz_oxide (pure Rust, forbid(unsafe_code), already pinned for `.nxz`).
// =============================================================================

use miniz_oxide::deflate::compress_to_vec;
use miniz_oxide::inflate::decompress_to_vec_with_limit;

/// Frame kind: the payload is the message itself.
pub const KIND_STORED: u8 = 1;
/// Frame kind: the payload is a raw DEFLATE stream of the message.
pub const KIND_DEFLATE: u8 = 2;
/// Header length (kind + u32 length).
pub const HEADER_LEN: usize = 5;
/// Largest message any frame may carry (16 MiB). Callers may pass a smaller cap to `decode`.
pub const MAX_MESSAGE_BYTES: usize = 16 << 20;
/// DEFLATE level: 6 is the usual speed / size balance.
const LEVEL: u8 = 6;
/// Messages shorter than this are always stored (compression cannot pay for itself).
const MIN_COMPRESS: usize = 64;

/// Why a frame was refused. Fixed codes only; no peer bytes are carried (CWE-117).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    /// The message or the declared length is over the cap.
    #[error("swarm-frame-too-large")]
    TooLarge,
    /// The frame is shorter than its header, has an unknown kind or inconsistent lengths, or does not inflate to
    /// exactly the declared length.
    #[error("swarm-frame-malformed")]
    Malformed,
}

/// Build the wire bytes for one message.
///
/// # Errors
/// [`FrameError::TooLarge`] when `msg` is longer than [`MAX_MESSAGE_BYTES`].
///
/// # Security
/// Compression is per message with no shared state; the stored form is used whenever DEFLATE does not shrink the
/// message, so a frame is never larger than the message plus the 5-byte header.
pub fn encode(msg: &[u8]) -> Result<Vec<u8>, FrameError> {
    if msg.len() > MAX_MESSAGE_BYTES {
        return Err(FrameError::TooLarge);
    }
    // The length fits in u32 because MAX_MESSAGE_BYTES < 2^32.
    let len = (msg.len() as u32).to_be_bytes();
    if msg.len() >= MIN_COMPRESS {
        let packed = compress_to_vec(msg, LEVEL);
        if packed.len() < msg.len() {
            let mut out = Vec::with_capacity(HEADER_LEN + packed.len());
            out.push(KIND_DEFLATE);
            out.extend_from_slice(&len);
            out.extend_from_slice(&packed);
            return Ok(out);
        }
    }
    let mut out = Vec::with_capacity(HEADER_LEN + msg.len());
    out.push(KIND_STORED);
    out.extend_from_slice(&len);
    out.extend_from_slice(msg);
    Ok(out)
}

/// Largest wire size a frame for a message of at most `max_message` bytes can have.
pub fn max_wire_len(max_message: usize) -> usize {
    HEADER_LEN + max_message.min(MAX_MESSAGE_BYTES)
}

/// Recover a message from wire bytes received from a peer.
///
/// `max_message` is the caller's cap (clamped to [`MAX_MESSAGE_BYTES`]).
///
/// # Errors
/// [`FrameError::TooLarge`] when the declared length is over the cap; [`FrameError::Malformed`] otherwise.
///
/// # Security
/// The declared length is checked before any allocation that depends on it; inflating is limited to that length and
/// must produce exactly it (CWE-409, CWE-789).
pub fn decode(wire: &[u8], max_message: usize) -> Result<Vec<u8>, FrameError> {
    let cap = max_message.min(MAX_MESSAGE_BYTES);
    if wire.len() < HEADER_LEN {
        return Err(FrameError::Malformed);
    }
    let kind = wire[0];
    let declared = u32::from_be_bytes([wire[1], wire[2], wire[3], wire[4]]) as usize;
    if declared > cap {
        return Err(FrameError::TooLarge);
    }
    let payload = &wire[HEADER_LEN..];
    match kind {
        KIND_STORED => {
            if payload.len() != declared {
                return Err(FrameError::Malformed);
            }
            Ok(payload.to_vec())
        }
        KIND_DEFLATE => {
            // SECURITY: the encoder only compresses when it shrinks, so a longer payload is not ours (CWE-770).
            if payload.is_empty() || payload.len() >= declared {
                return Err(FrameError::Malformed);
            }
            // SECURITY: the inflater stops at `declared` bytes; more output is an error (CWE-409).
            let out = decompress_to_vec_with_limit(payload, declared)
                .map_err(|_| FrameError::Malformed)?;
            if out.len() != declared {
                return Err(FrameError::Malformed);
            }
            Ok(out)
        }
        _ => Err(FrameError::Malformed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_compresses_only_when_smaller() {
        let text = b"slice 0001 of model abc ".repeat(200);
        let w = encode(&text).unwrap();
        assert_eq!(w[0], KIND_DEFLATE);
        assert!(w.len() < text.len() / 4);
        assert_eq!(decode(&w, MAX_MESSAGE_BYTES).unwrap(), text);

        // Random-looking bytes do not shrink: stored.
        let mut noise = vec![0u8; 4096];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut noise).unwrap();
        let w = encode(&noise).unwrap();
        assert_eq!(w[0], KIND_STORED);
        assert_eq!(w.len(), noise.len() + HEADER_LEN);
        assert_eq!(decode(&w, MAX_MESSAGE_BYTES).unwrap(), noise);

        // Short and empty messages are stored.
        assert_eq!(encode(b"").unwrap(), vec![1, 0, 0, 0, 0]);
        assert_eq!(decode(&[1, 0, 0, 0, 0], 10).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn refuses_bombs_and_bad_frames() {
        // A 16 MiB run of zeros packs into a tiny payload; a 1 MiB cap refuses it before inflating.
        let zeros = vec![0u8; MAX_MESSAGE_BYTES];
        let w = encode(&zeros).unwrap();
        assert!(w.len() < 100_000);
        assert_eq!(decode(&w, 1 << 20), Err(FrameError::TooLarge));
        // Lying about the length: declared shorter than the stream inflates to.
        let mut lie = w.clone();
        lie[1..5].copy_from_slice(&1000u32.to_be_bytes());
        assert_eq!(decode(&lie, MAX_MESSAGE_BYTES), Err(FrameError::Malformed));
        // Declared longer than the stream gives.
        let small = encode(&b"a".repeat(1000)).unwrap();
        let mut long = small.clone();
        long[1..5].copy_from_slice(&2000u32.to_be_bytes());
        assert_eq!(decode(&long, MAX_MESSAGE_BYTES), Err(FrameError::Malformed));
        // Too large to send at all.
        assert_eq!(
            encode(&vec![0u8; MAX_MESSAGE_BYTES + 1]),
            Err(FrameError::TooLarge)
        );
        // Over the absolute cap even if the caller asks for more.
        let mut huge = vec![1u8];
        huge.extend_from_slice(&(MAX_MESSAGE_BYTES as u32 + 1).to_be_bytes());
        assert_eq!(decode(&huge, usize::MAX), Err(FrameError::TooLarge));
        // Short header, unknown kind, stored length mismatch, DEFLATE not smaller, garbage stream.
        assert_eq!(decode(&[1, 0, 0], 10), Err(FrameError::Malformed));
        assert_eq!(decode(&[9, 0, 0, 0, 0], 10), Err(FrameError::Malformed));
        assert_eq!(decode(&[1, 0, 0, 0, 2, 7], 10), Err(FrameError::Malformed));
        assert_eq!(
            decode(&[2, 0, 0, 0, 2, 7, 7], 10),
            Err(FrameError::Malformed)
        );
        assert_eq!(
            decode(&[2, 0, 0, 0, 9, 0xff, 0xff], 10),
            Err(FrameError::Malformed)
        );
        assert_eq!(max_wire_len(usize::MAX), HEADER_LEN + MAX_MESSAGE_BYTES);
    }
}
