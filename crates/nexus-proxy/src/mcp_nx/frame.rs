// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/frame.rs
// Purpose: `nexus-binary-v1`, the binary frame used by MCP-NX instead of JSON strings
//          for large tool payloads (CAP-281, profile rows "Zero-Copy Wire Protocol &
//          Binary Frame Encoding" CAP-1323..1327). A frame carries a small JSON header
//          and raw payload bytes; decoding borrows the payload from the input buffer
//          (no copy, no UTF-8/JSON escaping of binary data).
//
//          Layout (all integers little-endian):
//            0   4  magic  b"NXB1"
//            4   1  version (1)
//            5   1  kind    (see FrameKind)
//            6   1  flags   (bit 0 = DATA_UNTRUSTED taint; other bits must be 0)
//            7   1  reserved (must be 0)
//            8   4  header_len  (<= MAX_HEADER_BYTES)
//            12  8  payload_len (<= the decoder's payload cap)
//            20  32 SHA-256 over bytes [0..20) ++ header ++ payload
//            52  .. header (UTF-8 JSON object) then payload
//
// Inputs:  untrusted byte buffers from MCP servers or peers.
// Outputs: `FrameRef` views that borrow the input buffer.
// Security controls:
//   - CWE-20 / CWE-130: every length is checked against the buffer and a cap before use;
//     trailing bytes are refused (one frame per buffer, no smuggling).
//   - CWE-400: header capped at 64 KiB, payload at a caller-chosen cap (default 256 MiB).
//   - CWE-345 / NIST SI-7: the SHA-256 covers the fixed fields, header and payload, so a
//     flipped taint bit or kind is detected as well as payload corruption.
//   - Unknown versions, kinds or flag bits fail closed.
// Dependencies: sha2, serde_json.
// =============================================================================

use super::{McpNxError, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Frame magic bytes.
pub const MAGIC: &[u8; 4] = b"NXB1";
/// The only supported version.
pub const VERSION: u8 = 1;
/// Fixed prefix length before the header.
pub const PREFIX_LEN: usize = 52;
/// Largest JSON header (CWE-400).
pub const MAX_HEADER_BYTES: usize = 64 * 1024;
/// Default payload cap for [`decode`].
pub const DEFAULT_MAX_PAYLOAD: u64 = 256 * 1024 * 1024;
/// Taint flag bit: the payload came from an untrusted external source.
pub const FLAG_UNTRUSTED: u8 = 0b0000_0001;

/// The MCP capability name advertised during `initialize`.
pub const CAPABILITY: &str = "nexus-binary-v1";

/// What a frame carries. One kind per MCP-NX topic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameKind {
    /// Raw artifact bytes with an `art_<hash12>` handle in the header (CAP-1323).
    Artifact = 1,
    /// A routed ToolCard list: compact cards, no full schemas (CAP-1324).
    ToolCards = 2,
    /// A schema pin set: tool id -> SHA-256 fingerprint (CAP-1325).
    SchemaPins = 3,
    /// An argument-validation verdict (CAP-1326).
    Verdict = 4,
    /// A `$ref` pipe request: source handle, path, target tool (CAP-1327).
    PipeRef = 5,
}

impl FrameKind {
    fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::Artifact,
            2 => Self::ToolCards,
            3 => Self::SchemaPins,
            4 => Self::Verdict,
            5 => Self::PipeRef,
            _ => return None,
        })
    }
}

/// A decoded frame that borrows its payload from the input buffer.
#[derive(Debug, PartialEq)]
pub struct FrameRef<'a> {
    /// Frame kind.
    pub kind: FrameKind,
    /// True when the DATA_UNTRUSTED flag is set.
    pub untrusted: bool,
    /// Parsed JSON header (always an object).
    pub header: Value,
    /// Payload bytes, borrowed from the input (zero copy).
    pub payload: &'a [u8],
}

/// Encodes one frame.
///
/// # Parameters
/// - `kind`: frame kind.
/// - `header`: JSON object (anything else is refused).
/// - `payload`: raw bytes.
/// - `untrusted`: sets the DATA_UNTRUSTED flag.
///
/// # Errors
/// `Invalid` for a non-object header, `Limit` when the header is over 64 KiB.
pub fn encode(kind: FrameKind, header: &Value, payload: &[u8], untrusted: bool) -> Result<Vec<u8>> {
    if !header.is_object() {
        return Err(McpNxError::Invalid(
            "frame header must be a JSON object".into(),
        ));
    }
    let h = serde_json::to_vec(header).map_err(|_| McpNxError::Invalid("header".into()))?;
    if h.len() > MAX_HEADER_BYTES {
        return Err(McpNxError::Limit("frame header over 64 KiB".into()));
    }
    let mut out = Vec::with_capacity(PREFIX_LEN + h.len() + payload.len());
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.push(kind as u8);
    out.push(if untrusted { FLAG_UNTRUSTED } else { 0 });
    out.push(0);
    out.extend_from_slice(&(h.len() as u32).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    // SECURITY: the digest covers the fixed fields too, so kind/flags cannot be flipped.
    let mut d = Sha256::new();
    d.update(&out[..20]);
    d.update(&h);
    d.update(payload);
    out.extend_from_slice(&d.finalize());
    out.extend_from_slice(&h);
    out.extend_from_slice(payload);
    // CAP-1363: transport telemetry (bytes framed, by frame kind; numbers only).
    super::telemetry::emit(
        "mcp_nx.transport",
        &format!("{kind:?}"),
        super::telemetry::MetricKind::Progress,
        payload.len() as f64,
        Some(payload.len() as f64),
        true,
    );
    Ok(out)
}

/// Decodes exactly one frame with the default payload cap.
pub fn decode(buf: &[u8]) -> Result<FrameRef<'_>> {
    decode_with_cap(buf, DEFAULT_MAX_PAYLOAD)
}

/// Decodes exactly one frame; the payload must be at most `max_payload` bytes.
///
/// # Errors
/// `Invalid` for bad magic/version/kind/flags/header JSON or trailing bytes, `Limit` for
/// lengths over the caps, `Integrity` for a digest mismatch.
///
/// # Security
/// Lengths are checked with `checked_add` against the real buffer before any slicing
/// (CWE-130, CWE-190); nothing is allocated from an untrusted length.
pub fn decode_with_cap(buf: &[u8], max_payload: u64) -> Result<FrameRef<'_>> {
    if buf.len() < PREFIX_LEN {
        return Err(McpNxError::Invalid("frame shorter than its prefix".into()));
    }
    if &buf[0..4] != MAGIC {
        return Err(McpNxError::Invalid("bad frame magic".into()));
    }
    if buf[4] != VERSION {
        return Err(McpNxError::Invalid("unsupported frame version".into()));
    }
    let kind = FrameKind::from_u8(buf[5])
        .ok_or_else(|| McpNxError::Invalid("unknown frame kind".into()))?;
    let flags = buf[6];
    // SECURITY: unknown flag bits and a non-zero reserved byte fail closed.
    if flags & !FLAG_UNTRUSTED != 0 || buf[7] != 0 {
        return Err(McpNxError::Invalid("unknown frame flags".into()));
    }
    let header_len = u32::from_le_bytes(buf[8..12].try_into().expect("4 bytes")) as usize;
    let payload_len = u64::from_le_bytes(buf[12..20].try_into().expect("8 bytes"));
    if header_len > MAX_HEADER_BYTES {
        return Err(McpNxError::Limit("frame header over 64 KiB".into()));
    }
    if payload_len > max_payload {
        return Err(McpNxError::Limit("frame payload over the cap".into()));
    }
    let payload_len =
        usize::try_from(payload_len).map_err(|_| McpNxError::Limit("payload length".into()))?;
    let end = PREFIX_LEN
        .checked_add(header_len)
        .and_then(|x| x.checked_add(payload_len))
        .ok_or_else(|| McpNxError::Limit("frame length overflow".into()))?;
    if buf.len() < end {
        return Err(McpNxError::Invalid("truncated frame".into()));
    }
    if buf.len() > end {
        return Err(McpNxError::Invalid("trailing bytes after frame".into()));
    }
    let header_bytes = &buf[PREFIX_LEN..PREFIX_LEN + header_len];
    let payload = &buf[PREFIX_LEN + header_len..end];
    let mut d = Sha256::new();
    d.update(&buf[..20]);
    d.update(header_bytes);
    d.update(payload);
    if d.finalize().as_slice() != &buf[20..52] {
        return Err(McpNxError::Integrity("frame digest mismatch".into()));
    }
    let header: Value = serde_json::from_slice(header_bytes)
        .map_err(|_| McpNxError::Invalid("frame header is not JSON".into()))?;
    if !header.is_object() {
        return Err(McpNxError::Invalid(
            "frame header must be a JSON object".into(),
        ));
    }
    Ok(FrameRef {
        kind,
        untrusted: flags & FLAG_UNTRUSTED != 0,
        header,
        payload,
    })
}

/// MCP `initialize` capability negotiation for `nexus-binary-v1`.
///
/// Returns `true` only when the peer's capabilities object lists
/// `experimental["nexus-binary-v1"]` with `{"version": 1}`; anything else (absent,
/// another version, wrong type) returns `false` and the session stays on plain JSON-RPC,
/// so old MCP servers keep working unchanged.
pub fn negotiate(peer_capabilities: &Value) -> bool {
    peer_capabilities
        .get("experimental")
        .and_then(|e| e.get(CAPABILITY))
        .and_then(|c| c.get("version"))
        .and_then(Value::as_u64)
        == Some(VERSION as u64)
}

/// The capabilities fragment MCP-NX advertises in its own `initialize` reply.
pub fn advertised_capabilities() -> Value {
    serde_json::json!({ "experimental": { CAPABILITY: { "version": VERSION, "maxHeaderBytes": MAX_HEADER_BYTES } } })
}
