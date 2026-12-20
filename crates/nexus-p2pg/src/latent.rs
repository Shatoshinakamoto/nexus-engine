// =============================================================================
// Security references in this file: CWE-20, CWE-130, CWE-770, CWE-345, CWE-347, CWE-290, CWE-294, CWE-117 (cited in the comments below).
//
// File: crates/nexus-p2pg/src/latent.rs
// Purpose: Latent thought packets over P2PG frames (p2p porting plan, Phase C item 1, "C1"): a NEXUS-to-NEXUS
//          extension that carries a fourth-mode `LatentThoughtPacket` (the `NXLP\x00\x01` anchor vector, CAP-406)
//          between two NEXUS peers on the same mutually authenticated TLS 1.3 channel the stage protocol uses.
// Inputs / trust boundaries: frame headers and payloads from a peer are untrusted; the signer id comes from the
//          peer's TLS certificate (SPIFFE id) and its Ed25519 key from the operator's trust file (`Verifier`).
// Outputs: verified [`LatentPacket`] values, or a [`P2pgError`] with a fixed code (no peer text).
// Wire (all integers big-endian except inside NXLP, which keeps the runtime's little-endian layout):
//   frame  = the P2PG v0.1/v0.2 32-byte header with type [`LATENT_TYPE`] (0x4E01) + payload
//   payload = body || Ed25519 signature[64]
//   body    = str sender_slice_id | str nxlp | u16 n | n x str provenance_id     (str = u32 length + bytes)
//   nxlp    = "NXLP\x00\x01" | u32le dim | dim x f32le anchor | f32le sigma_epistemic   (exactly 14 + 4*dim bytes)
//   signed  = str("NEXUS-P2PG-LATENT-V1") | u16 type | u64 session | u64 seq | u32 len | body
// Compatibility: 0x4E01 is outside the P2P-AI type table (1..12). `frame::decode_header` and the C++ reference
//          refuse it as an unknown type, so a C++ stage or a NEXUS stage channel closes on a latent frame instead of
//          misreading it; only a channel that asked for latent frames ([`decode_frame_header`]) accepts them.
// Security controls:
//   - CWE-20 / CWE-130 / CWE-770: type, dimension, id lengths and counts are checked against [`LatentLimits`] before
//     any allocation; the payload cap comes from the limits ([`latent_max_payload`]).
//   - CWE-345 / CWE-347: domain-separated Ed25519 signature binding type, session, sequence and body (ring).
//   - CWE-290: the caller passes the TLS peer id as the signer, so a node cannot sign as another node.
//   - CWE-294: sequence numbers are checked with `frame::SequenceGuard` by the caller.
//   - CWE-117 / CWE-74: ids are a fixed character allow-list (no control characters, no spaces).
//   - Non-finite floats (NaN, inf) are refused; NXLP length must be exact (no trailing bytes, no smuggling).
// Dependencies: crate-internal `wire`, `frame`, `keys` (ring Ed25519, crc32fast). No new crate.
// =============================================================================

//! Latent thought packets (`NXLP`) as a NEXUS extension frame on P2PG channels.

use crate::error::{err, ErrorCode, Result};
use crate::frame::{crc32, HEADER_SIZE, MAGIC, VERSION};
use crate::keys::{Identity, Verifier};
use crate::seal::SIG_LEN;
use crate::wire::{put_str, put_u16, put_u32, put_u64, Reader};

/// Frame type of a latent packet: `'N'` (NEXUS extension range) then 1. Not in the P2P-AI table.
pub const LATENT_TYPE: u16 = 0x4E01;
/// Domain tag of latent packet signatures (never shared with stage or plan signatures).
pub const LATENT_DOMAIN: &str = "NEXUS-P2PG-LATENT-V1";
/// Magic and version of the runtime's binary packet (`LatentThoughtPacket::to_wire_bytes`).
pub const NXLP_MAGIC: &[u8; 6] = b"NXLP\x00\x01";

/// Receiver limits for latent packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LatentLimits {
    /// Largest anchor dimension accepted (the universal anchor subspace is 512; the runtime caps at 4096).
    pub max_dim: u32,
    /// Longest slice or provenance id, in bytes.
    pub max_id_len: usize,
    /// Most provenance ids per packet.
    pub max_provenance: u16,
}

impl Default for LatentLimits {
    fn default() -> Self {
        Self {
            max_dim: 4096,
            max_id_len: 128,
            max_provenance: 32,
        }
    }
}

/// Largest payload a receiver with `l` must buffer: the cap passed to [`decode_frame_header`].
pub fn latent_max_payload(l: &LatentLimits) -> usize {
    let id = 4 + l.max_id_len;
    id + 4 + 14 + 4 * l.max_dim as usize + 2 + l.max_provenance as usize * id + SIG_LEN
}

/// One latent thought packet as it travels between NEXUS peers.
#[derive(Debug, Clone, PartialEq)]
pub struct LatentPacket {
    /// The sending sub-model or slice (allow-listed id).
    pub sender_slice_id: String,
    /// The anchor vector (finite f32 values, 1..=`max_dim`).
    pub anchor: Vec<f32>,
    /// The sender's epistemic uncertainty for this thought (finite, >= 0).
    pub sigma_epistemic: f32,
    /// Ids of the artifacts the thought came from (allow-listed ids).
    pub provenance: Vec<String>,
}

/// `true` when `s` is 1..=`max` bytes of `[A-Za-z0-9._:/-]` (CWE-117, CWE-74).
pub fn valid_id(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
}

/// The runtime's `NXLP\x00\x01` bytes for an anchor and sigma (byte-identical to
/// `LatentThoughtPacket::to_wire_bytes` in `nexus-runtime`).
pub fn encode_nxlp(anchor: &[f32], sigma_epistemic: f32) -> Vec<u8> {
    let mut o = Vec::with_capacity(14 + anchor.len() * 4);
    o.extend_from_slice(NXLP_MAGIC);
    o.extend_from_slice(&(anchor.len() as u32).to_le_bytes());
    for v in anchor {
        o.extend_from_slice(&v.to_le_bytes());
    }
    o.extend_from_slice(&sigma_epistemic.to_le_bytes());
    o
}

/// Strictly decodes NXLP bytes: magic, 1..=`max_dim` values, exact length, finite values, sigma >= 0.
///
/// # Errors
/// `BadMagic`, `PayloadTooLarge` (dimension), `Truncated` (length not exact), `InvalidArgument` (non-finite).
pub fn decode_nxlp(b: &[u8], l: &LatentLimits) -> Result<(Vec<f32>, f32)> {
    if b.len() < 14 || &b[..6] != NXLP_MAGIC {
        return err(ErrorCode::BadMagic, "nxlp");
    }
    let dim = u32::from_le_bytes([b[6], b[7], b[8], b[9]]);
    // SECURITY: the dimension is checked before the vector is allocated (CWE-770).
    if dim == 0 || dim > l.max_dim {
        return err(ErrorCode::PayloadTooLarge, "nxlp dimension");
    }
    let dim = dim as usize;
    if b.len() != 14 + 4 * dim {
        return err(ErrorCode::Truncated, "nxlp length");
    }
    let f = |i: usize| f32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    let mut anchor = Vec::with_capacity(dim);
    for i in 0..dim {
        let v = f(10 + 4 * i);
        if !v.is_finite() {
            return err(ErrorCode::InvalidArgument, "nxlp value");
        }
        anchor.push(v);
    }
    let sigma = f(10 + 4 * dim);
    if !sigma.is_finite() || sigma < 0.0 {
        return err(ErrorCode::InvalidArgument, "nxlp sigma");
    }
    Ok((anchor, sigma))
}

fn check(p: &LatentPacket, l: &LatentLimits) -> Result<()> {
    if !valid_id(&p.sender_slice_id, l.max_id_len) {
        return err(ErrorCode::InvalidArgument, "slice id");
    }
    if p.anchor.is_empty() || p.anchor.len() > l.max_dim as usize {
        return err(ErrorCode::PayloadTooLarge, "anchor dimension");
    }
    if p.anchor.iter().any(|v| !v.is_finite())
        || !p.sigma_epistemic.is_finite()
        || p.sigma_epistemic < 0.0
    {
        return err(ErrorCode::InvalidArgument, "non-finite value");
    }
    if p.provenance.len() > l.max_provenance as usize {
        return err(ErrorCode::PayloadTooLarge, "provenance count");
    }
    if p.provenance.iter().any(|id| !valid_id(id, l.max_id_len)) {
        return err(ErrorCode::InvalidArgument, "provenance id");
    }
    Ok(())
}

/// The unsigned body of `p`, after checking it against `l` (a sender never emits what a receiver would refuse).
///
/// # Errors
/// As the receiver's checks: `InvalidArgument` or `PayloadTooLarge`.
pub fn encode_body(p: &LatentPacket, l: &LatentLimits) -> Result<Vec<u8>> {
    check(p, l)?;
    let mut o = Vec::new();
    put_str(&mut o, p.sender_slice_id.as_bytes());
    put_str(&mut o, &encode_nxlp(&p.anchor, p.sigma_epistemic));
    put_u16(&mut o, p.provenance.len() as u16);
    for id in &p.provenance {
        put_str(&mut o, id.as_bytes());
    }
    Ok(o)
}

/// Decodes and checks a body.
///
/// # Errors
/// `Truncated` on short or trailing bytes, plus the NXLP and id checks.
pub fn decode_body(b: &[u8], l: &LatentLimits) -> Result<LatentPacket> {
    let mut r = Reader::new(b);
    let slice = r.str(l.max_id_len);
    let nxlp = r.str(14 + 4 * l.max_dim as usize);
    let n = r.u16();
    if r.bad {
        return err(ErrorCode::Truncated, "latent body");
    }
    // SECURITY: the count is capped before ids are read (CWE-770).
    if n > l.max_provenance {
        return err(ErrorCode::PayloadTooLarge, "provenance count");
    }
    let mut ids = Vec::with_capacity(n as usize);
    for _ in 0..n {
        ids.push(r.str(l.max_id_len));
    }
    if r.bad || r.off != r.len() {
        return err(ErrorCode::Truncated, "latent body");
    }
    let (anchor, sigma) = decode_nxlp(&nxlp, l)?;
    let text = |v: Vec<u8>| {
        String::from_utf8(v).map_err(|_| crate::P2pgError::new(ErrorCode::InvalidArgument, "id"))
    };
    let p = LatentPacket {
        sender_slice_id: text(slice)?,
        anchor,
        sigma_epistemic: sigma,
        provenance: ids.into_iter().map(text).collect::<Result<_>>()?,
    };
    check(&p, l)?;
    Ok(p)
}

fn transcript(session: u64, seq: u64, body: &[u8]) -> Vec<u8> {
    let mut o = Vec::with_capacity(64 + body.len());
    put_str(&mut o, LATENT_DOMAIN.as_bytes()); // SECURITY: domain separation from stage and plan signatures (CWE-347)
    put_u16(&mut o, LATENT_TYPE);
    put_u64(&mut o, session);
    put_u64(&mut o, seq);
    put_u32(&mut o, body.len() as u32);
    o.extend_from_slice(body);
    o
}

/// `body || signature` for `p`, signed by `id` for this session and sequence.
///
/// # Errors
/// As [`encode_body`].
pub fn seal_latent(
    id: &Identity,
    session: u64,
    seq: u64,
    p: &LatentPacket,
    l: &LatentLimits,
) -> Result<Vec<u8>> {
    let mut body = encode_body(p, l)?;
    let sig = id.sign(&transcript(session, seq, &body));
    body.extend_from_slice(&sig);
    Ok(body)
}

/// Verifies `payload` as sealed by `signer` (the TLS peer id) and returns the packet.
///
/// # Errors
/// `Truncated`, `BadSignature` (also for an unknown signer), then the body checks.
pub fn open_latent(
    v: &Verifier,
    signer: &str,
    session: u64,
    seq: u64,
    payload: &[u8],
    l: &LatentLimits,
) -> Result<LatentPacket> {
    if payload.len() < SIG_LEN {
        return err(ErrorCode::Truncated, "latent message");
    }
    let (body, sig) = payload.split_at(payload.len() - SIG_LEN);
    // SECURITY: verify before parsing anything else from the body (CWE-347).
    if !v.verify(&transcript(session, seq, body), sig, signer) {
        return err(ErrorCode::BadSignature, "latent message");
    }
    decode_body(body, l)
}

/// A whole latent frame (header fields plus CRC-checked payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LatentFrame {
    /// Session id.
    pub session_id: u64,
    /// Sequence number.
    pub sequence: u64,
    /// Payload (sealed body).
    pub payload: Vec<u8>,
}

/// Header fields of a latent frame, checked from the 32 header bytes alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LatentHeader {
    /// Session id.
    pub session_id: u64,
    /// Sequence number.
    pub sequence: u64,
    /// Payload length (already under the cap).
    pub payload_len: u32,
    /// CRC-32 of the payload.
    pub crc32: u32,
}

/// Encodes one latent frame (same 32-byte header as every P2PG frame, type [`LATENT_TYPE`]).
///
/// # Errors
/// `PayloadTooLarge` past `max_payload` or `u32::MAX`.
pub fn encode_frame(session: u64, seq: u64, payload: &[u8], max_payload: usize) -> Result<Vec<u8>> {
    if payload.len() > max_payload || payload.len() > u32::MAX as usize {
        return err(ErrorCode::PayloadTooLarge, "latent encode");
    }
    let mut o = Vec::with_capacity(HEADER_SIZE + payload.len());
    put_u32(&mut o, MAGIC);
    put_u16(&mut o, VERSION);
    put_u16(&mut o, LATENT_TYPE);
    put_u64(&mut o, session);
    put_u64(&mut o, seq);
    put_u32(&mut o, payload.len() as u32);
    put_u32(&mut o, crc32(payload));
    o.extend_from_slice(payload);
    Ok(o)
}

/// Checks a latent frame header: magic, version, type exactly [`LATENT_TYPE`], length under the cap.
///
/// # Errors
/// `BadMagic`, `UnsupportedVersion`, `UnknownMessageType` (any other type, stage types included),
/// `PayloadTooLarge` (before any allocation, CWE-770).
pub fn decode_frame_header(h: &[u8; HEADER_SIZE], max_payload: usize) -> Result<LatentHeader> {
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
    // SECURITY: a latent channel takes latent frames only; stage frames on it are refused (CWE-20).
    if u16_at(6) != LATENT_TYPE {
        return err(ErrorCode::UnknownMessageType, "not a latent frame");
    }
    let payload_len = u32_at(24);
    if payload_len as usize > max_payload {
        return err(ErrorCode::PayloadTooLarge, "latent frame exceeds cap");
    }
    Ok(LatentHeader {
        session_id: u64_at(8),
        sequence: u64_at(16),
        payload_len,
        crc32: u32_at(28),
    })
}

/// Checks a payload against its header (length and CRC).
///
/// # Errors
/// `Truncated` or `ChecksumMismatch`.
pub fn finish_frame(h: LatentHeader, payload: Vec<u8>) -> Result<LatentFrame> {
    if payload.len() != h.payload_len as usize {
        return err(ErrorCode::Truncated, "latent payload");
    }
    if crc32(&payload) != h.crc32 {
        return err(ErrorCode::ChecksumMismatch, "");
    }
    Ok(LatentFrame {
        session_id: h.session_id,
        sequence: h.sequence,
        payload,
    })
}

/// Decodes the first latent frame in `b`; returns it and the bytes consumed.
///
/// # Errors
/// As [`decode_frame_header`] and [`finish_frame`], plus `Truncated` for a partial frame.
pub fn decode_frame(b: &[u8], max_payload: usize) -> Result<(LatentFrame, usize)> {
    if b.len() < HEADER_SIZE {
        return err(ErrorCode::Truncated, "header");
    }
    let mut h = [0u8; HEADER_SIZE];
    h.copy_from_slice(&b[..HEADER_SIZE]);
    let header = decode_frame_header(&h, max_payload)?;
    let n = header.payload_len as usize;
    if b.len() - HEADER_SIZE < n {
        return err(ErrorCode::Truncated, "payload");
    }
    Ok((
        finish_frame(header, b[HEADER_SIZE..HEADER_SIZE + n].to_vec())?,
        HEADER_SIZE + n,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame;

    fn packet() -> LatentPacket {
        LatentPacket {
            sender_slice_id: "slice-7/expert:2".into(),
            anchor: (0..512).map(|i| (i as f32 - 256.0) / 100.0).collect(),
            sigma_epistemic: 0.25,
            provenance: vec!["artifact-1".into(), "doc.md".into()],
        }
    }

    fn keys() -> (Identity, Verifier) {
        let id = Identity::from_seed(&[9; 32]).unwrap();
        let mut v = Verifier::new();
        v.add("node-a", id.public_key()).unwrap();
        (id, v)
    }

    #[test]
    fn sealed_frame_round_trips() {
        let l = LatentLimits::default();
        let (id, v) = keys();
        let payload = seal_latent(&id, 5, 0, &packet(), &l).unwrap();
        let bytes = encode_frame(5, 0, &payload, latent_max_payload(&l)).unwrap();
        let (f, n) = decode_frame(&bytes, latent_max_payload(&l)).unwrap();
        assert_eq!(n, bytes.len());
        assert_eq!((f.session_id, f.sequence), (5, 0));
        assert_eq!(
            open_latent(&v, "node-a", 5, 0, &f.payload, &l).unwrap(),
            packet()
        );
    }

    #[test]
    fn stage_decoders_refuse_latent_frames_and_latent_decoders_refuse_stage_frames() {
        let l = LatentLimits::default();
        let bytes = encode_frame(1, 0, b"x", 16).unwrap();
        // The generic (C++-compatible) decoder treats 0x4E01 as unknown: a stage peer closes the channel.
        assert_eq!(
            frame::decode(&bytes, 16).unwrap_err().code,
            ErrorCode::UnknownMessageType
        );
        let stage = frame::encode(frame::MsgType::Activation, 1, 0, b"x", 16).unwrap();
        assert_eq!(
            decode_frame(&stage, latent_max_payload(&l))
                .unwrap_err()
                .code,
            ErrorCode::UnknownMessageType
        );
    }

    #[test]
    fn signature_binds_signer_session_sequence_and_body() {
        let l = LatentLimits::default();
        let (id, v) = keys();
        let p = seal_latent(&id, 5, 3, &packet(), &l).unwrap();
        assert_eq!(
            open_latent(&v, "node-b", 5, 3, &p, &l).unwrap_err().code,
            ErrorCode::BadSignature
        );
        assert_eq!(
            open_latent(&v, "node-a", 6, 3, &p, &l).unwrap_err().code,
            ErrorCode::BadSignature
        );
        assert_eq!(
            open_latent(&v, "node-a", 5, 4, &p, &l).unwrap_err().code,
            ErrorCode::BadSignature
        );
        let mut t = p.clone();
        t[20] ^= 1;
        assert_eq!(
            open_latent(&v, "node-a", 5, 3, &t, &l).unwrap_err().code,
            ErrorCode::BadSignature
        );
        assert_eq!(
            open_latent(&v, "node-a", 5, 3, &p[..10], &l)
                .unwrap_err()
                .code,
            ErrorCode::Truncated
        );
    }

    #[test]
    fn senders_refuse_what_receivers_would_refuse() {
        let l = LatentLimits::default();
        let (id, _) = keys();
        let bad = |f: fn(&mut LatentPacket)| {
            let mut p = packet();
            f(&mut p);
            seal_latent(&id, 1, 0, &p, &l).is_err()
        };
        assert!(bad(|p| p.anchor[3] = f32::NAN));
        assert!(bad(|p| p.anchor.clear()));
        assert!(bad(|p| p.anchor = vec![0.0; 4097]));
        assert!(bad(|p| p.sigma_epistemic = -1.0));
        assert!(bad(|p| p.sigma_epistemic = f32::INFINITY));
        assert!(bad(|p| p.sender_slice_id = "a b".into()));
        assert!(bad(|p| p.sender_slice_id = "x\n[admin]".into()));
        assert!(bad(|p| p.sender_slice_id = "s".repeat(129)));
        assert!(bad(|p| p.provenance = vec!["p".into(); 33]));
        assert!(bad(|p| p.provenance = vec![String::new()]));
    }

    #[test]
    fn receivers_refuse_malformed_bodies_without_large_allocations() {
        let l = LatentLimits::default();
        let good = encode_body(&packet(), &l).unwrap();
        // Trailing byte.
        let mut t = good.clone();
        t.push(0);
        assert_eq!(decode_body(&t, &l).unwrap_err().code, ErrorCode::Truncated);
        // Huge declared slice id length.
        let mut h = good.clone();
        h[..4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(decode_body(&h, &l).unwrap_err().code, ErrorCode::Truncated);
        // NXLP: huge dimension, short data, NaN, bad magic.
        let mut nx = encode_nxlp(&[1.0, 2.0], 0.1);
        nx[6..10].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            decode_nxlp(&nx, &l).unwrap_err().code,
            ErrorCode::PayloadTooLarge
        );
        let nx = encode_nxlp(&[1.0, 2.0], 0.1);
        assert_eq!(
            decode_nxlp(&nx[..nx.len() - 1], &l).unwrap_err().code,
            ErrorCode::Truncated
        );
        assert_eq!(
            decode_nxlp(&encode_nxlp(&[f32::NAN], 0.1), &l)
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );
        let mut m = encode_nxlp(&[1.0], 0.1);
        m[0] = b'X';
        assert_eq!(decode_nxlp(&m, &l).unwrap_err().code, ErrorCode::BadMagic);
        // Frame cap is checked from the header alone.
        let big = encode_frame(1, 0, &[0u8; 100], 1000).unwrap();
        assert_eq!(
            decode_frame(&big, 50).unwrap_err().code,
            ErrorCode::PayloadTooLarge
        );
        let mut crc = big.clone();
        crc[40] ^= 1;
        assert_eq!(
            decode_frame(&crc, 1000).unwrap_err().code,
            ErrorCode::ChecksumMismatch
        );
    }

    #[test]
    fn payload_cap_fits_the_largest_valid_packet() {
        let l = LatentLimits::default();
        let (id, _) = keys();
        let p = LatentPacket {
            sender_slice_id: "s".repeat(128),
            anchor: vec![1.0; 4096],
            sigma_epistemic: 0.0,
            provenance: vec!["p".repeat(128); 32],
        };
        assert_eq!(
            seal_latent(&id, 1, 0, &p, &l).unwrap().len(),
            latent_max_payload(&l)
        );
    }
}
