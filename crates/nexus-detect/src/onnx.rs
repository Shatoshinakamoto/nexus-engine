// =============================================================================
// File: crates/nexus-detect/src/onnx.rs
// Purpose: Bounded, zero-execution ONNX `ModelProto` Protobuf wire reader
//          (`UNX-FMT-09`) and Piper `.onnx.json` auxiliary voice config reader
//          (`UNX-FMT-14`). Parses ONNX `ir_version`, `opset_import`,
//          `producer_name`, `metadata_props`, `GraphProto` `input`/`output`
//          tensor shapes & element types, operator inventory (`NodeProto`),
//          initializer descriptors (`TensorProto`), and `external_data`
//          confinement without running ONNX Runtime or allocating tensor data.
// Inputs:  A seekable byte stream (`Read + Seek`) or byte slice of an untrusted
//          `.onnx` file, plus optional `.onnx.json` sidecar bytes.
// Outputs: `OnnxHeader`, optional `PiperVoiceConfig`, `Facts` for the rule
//          engine, and structural `RuleOutcome` hits.
// Trust boundary: Every byte in `.onnx` and `.onnx.json` is attacker-controlled.
// Security controls:
//   - UNX-SR-01 / UNX-SR-03 / CWE-400: Custom bounded Protobuf wire walker;
//     `TensorProto.raw_data` (field 9) and packed numeric arrays are skipped
//     by seeking/advancing offsets without heap allocation; recursion depth,
//     varint length (10 bytes), node count, initializer count, and string sizes
//     are strictly capped.
//   - UNX-SR-04 / CWE-22 / CVE-2024-27318 / CVE-2024-5187: Every
//     `TensorProto.external_data` `"location"` entry is validated to be a
//     single-folder relative filename free of `..`, leading `/` or `\`, drive
//     prefixes, NUL bytes, or local path disclosures (`looks_local`).
//   - UNX-SR-10 / UNX-SR-11: All retained strings pass through `display_safe`
//     and local-path scrubbing before entering `OnnxHeader` or `Facts`.
//   - CWE-190: Checked arithmetic on every wire length and cursor advance.
// Dependencies: `serde`, `serde_json`, `std` (no external protobuf runtime).
// =============================================================================

//! Bounded ONNX `ModelProto` wire reader (`UNX-FMT-09`) and Piper voice sidecar
//! reader (`UNX-FMT-14`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Seek, SeekFrom};

use serde::{Deserialize, Serialize};

use crate::acquire::Limits;
use crate::record::looks_local;
use crate::rules::{Emit, Facts, RuleHit, RuleOutcome, TensorFact};
use crate::sniff::Trust as SniffTrust;
use crate::text::display_safe;
use crate::{DetectError, Result};

/// Maximum Protobuf message nesting depth (`CWE-674`).
pub const MAX_PROTO_DEPTH: usize = 8;
/// Maximum `GraphProto.node` entries recorded (`CWE-400`).
pub const MAX_ONNX_NODES: usize = 100_000;
/// Maximum `GraphProto.initializer` descriptors recorded (`CWE-400`).
pub const MAX_ONNX_INITIALIZERS: usize = 100_000;
/// Maximum `GraphProto.input` or `output` descriptors recorded (`CWE-400`).
pub const MAX_ONNX_IO: usize = 4_096;
/// Maximum UTF-8 string length retained from an ONNX header field (`64 KiB`).
pub const MAX_ONNX_STRING_BYTES: usize = 64 * 1024;
/// Maximum `.onnx.json` sidecar file size (`2 MiB`).
pub const MAX_PIPER_JSON_BYTES: usize = 2 * 1024 * 1024;

/// Imported ONNX operator set (`OperatorSetIdProto`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnnxOpsetImport {
    /// Domain (`""` or `"ai.onnx"` for standard ONNX).
    pub domain: String,
    /// Opset version (`>= 1`).
    pub version: i64,
}

/// Graph input or output tensor signature (`ValueInfoProto`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnnxValueInfo {
    /// Tensor name.
    pub name: String,
    /// ONNX `TensorProto.DataType` label (`"FLOAT"`, `"INT64"`, `"FLOAT16"`, ...).
    pub elem_type: String,
    /// Dimensions (`Some(n)` for static `dim_value`, `None` for symbolic `dim_param`).
    pub dims: Vec<Option<u64>>,
    /// Symbolic dimension parameter names (`"batch_size"`, `"sequence_length"`, ...).
    pub dim_params: Vec<String>,
}

/// Initializer weight descriptor (`TensorProto`, weight payload skipped).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnnxInitializer {
    /// Tensor name.
    pub name: String,
    /// ONNX `DataType` label.
    pub dtype: String,
    /// Static dimensions.
    pub shape: Vec<u64>,
    /// Validated relative external-data filename when `data_location == EXTERNAL`.
    pub external_location: Option<String>,
}

/// Unsafe external-data reference rejected under `UNX-SR-04` (`CVE-2024-27318`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnnxExternalViolation {
    /// Tensor name declaring external data.
    pub tensor_name: String,
    /// Plain-language reason why the `external_data` entry was refused.
    pub reason: String,
}

/// Bounded summary extracted from an ONNX `ModelProto` (`UNX-FMT-09`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnnxHeader {
    /// `ModelProto.ir_version`.
    pub ir_version: Option<i64>,
    /// `ModelProto.producer_name` (display-safe, local paths scrubbed).
    pub producer_name: Option<String>,
    /// `ModelProto.producer_version`.
    pub producer_version: Option<String>,
    /// `ModelProto.domain`.
    pub domain: Option<String>,
    /// `ModelProto.model_version`.
    pub model_version: Option<i64>,
    /// `GraphProto.name`.
    pub graph_name: Option<String>,
    /// `ModelProto.opset_import`.
    pub opset_imports: Vec<OnnxOpsetImport>,
    /// `ModelProto.metadata_props` and `GraphProto.metadata_props` (path-scrubbed).
    pub metadata_props: BTreeMap<String, String>,
    /// `GraphProto.input`.
    pub inputs: Vec<OnnxValueInfo>,
    /// `GraphProto.output`.
    pub outputs: Vec<OnnxValueInfo>,
    /// `GraphProto.initializer` descriptors (payloads never read into memory).
    pub initializers: Vec<OnnxInitializer>,
    /// Operator histogram (`NodeProto.op_type` -> count).
    pub op_counts: BTreeMap<String, u64>,
    /// Total `NodeProto` count in the primary graph.
    pub node_count: u64,
    /// Validated relative external-data filenames referenced by initializers.
    pub external_locations: BTreeSet<String>,
    /// Path-traversal or escape violations detected in `external_data` (`UNX-SR-04`).
    pub external_violations: Vec<OnnxExternalViolation>,
}

impl OnnxHeader {
    /// True when the wire stream proved all three required ONNX markers from
    /// `registry/unx-formats.json`: `ir_version`, at least one `opset_import`,
    /// and a `graph` field.
    pub fn is_valid_onnx_model(&self) -> bool {
        self.ir_version.is_some_and(|v| (1..=64).contains(&v))
            && !self.opset_imports.is_empty()
            && (self.graph_name.is_some()
                || !self.inputs.is_empty()
                || !self.outputs.is_empty()
                || !self.initializers.is_empty()
                || self.node_count > 0)
    }

    /// True when any initializer attempted to escape the model directory via `external_data`.
    pub fn has_unsafe_external_data(&self) -> bool {
        !self.external_violations.is_empty()
    }
}

/// Piper TTS `.onnx.json` sidecar metadata (`UNX-FMT-14`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PiperVoiceConfig {
    /// Audio sample rate in Hz (`audio.sample_rate`, e.g. `22050`).
    pub sample_rate_hz: Option<u64>,
    /// Audio quality label (`audio.quality`, e.g. `"medium"`).
    pub quality: Option<String>,
    /// Phonemizer / espeak voice code (`espeak.voice`, e.g. `"en-us"`).
    pub espeak_voice: Option<String>,
    /// Speaker count (`num_speakers`).
    pub num_speakers: Option<u64>,
    /// Dataset name when safe (`dataset`).
    pub dataset: Option<String>,
}

/// Converts an ONNX `TensorProto.DataType` integer (from `onnx/onnx.proto3`) to
/// its canonical ONNX dtype name.
pub fn onnx_dtype_name(code: i32) -> &'static str {
    match code {
        1 => "FLOAT",
        2 => "UINT8",
        3 => "INT8",
        4 => "UINT16",
        5 => "INT16",
        6 => "INT32",
        7 => "INT64",
        8 => "STRING",
        9 => "BOOL",
        10 => "FLOAT16",
        11 => "DOUBLE",
        12 => "UINT32",
        13 => "UINT64",
        14 => "COMPLEX64",
        15 => "COMPLEX128",
        16 => "BFLOAT16",
        17 => "FLOAT8E4M3FN",
        18 => "FLOAT8E4M3FNUZ",
        19 => "FLOAT8E5M2",
        20 => "FLOAT8E5M2FNUZ",
        21 => "UINT4",
        22 => "INT4",
        _ => "UNDEFINED",
    }
}

/// Fast byte-level probe used by Stage 1 (`sniff.rs`) on head bytes to test
/// whether a stream is a genuine ONNX `ModelProto` (`ir_version`, `opset_import`,
/// and `graph` present at wire level) without allocating tensor payloads.
pub fn sniff_onnx_prefix(prefix: &[u8]) -> bool {
    if prefix.len() < 8 {
        return false;
    }
    // Reject obvious non-protobuf magics early.
    if prefix.starts_with(b"GGUF")
        || prefix.starts_with(b"PK\x03\x04")
        || prefix.starts_with(b"NEXUS\x00")
        || prefix.starts_with(b"NXM\x00")
        || prefix.starts_with(b"\x93NUMPY")
        || prefix.starts_with(b"\x89HDF")
        || prefix[0] == b'{'
        || prefix[0] == b'<'
        || prefix[0] == 0x80
    {
        return false;
    }
    let mut cursor = std::io::Cursor::new(prefix);
    let limits = Limits {
        max_metadata_bytes: prefix.len() as u64,
        ..Limits::default()
    };
    if let Ok(hdr) = read_onnx_reader(&mut cursor, prefix.len() as u64, &limits) {
        return hdr.is_valid_onnx_model();
    }
    // A large ONNX file's `graph` message (field 7, tag byte `0x3a`) can exceed
    // `HEAD_BYTES` (64 KiB) so `read_onnx_reader` on a truncated prefix stops at
    // the truncated `graph` length. Check top-level tags up to the truncated
    // `graph` boundary!
    probe_truncated_onnx_head(prefix)
}

/// Whether the first bytes can be the start of an ONNX `ModelProto` at all: every top-level field that fits into
/// `head` is one that `ModelProto` has, with its wire type, and none is longer than the file.
///
/// Weaker than [`sniff_onnx_prefix`]: a real model whose `opset_import` stands behind a large graph passes here only. It
/// keeps a file of random bytes named `.onnx` from being called ONNX (CWE-434).
pub fn could_be_onnx(head: &[u8], file_len: u64) -> bool {
    let mut pos = 0usize;
    let mut fields = 0usize;
    // SECURITY: at most 256 fields of the bounded head are looked at (CWE-400).
    while pos < head.len() && fields < 256 {
        let Some((tag, next)) = decode_varint_slice(head, pos) else {
            break;
        };
        // onnx.proto: 1 ir_version and 5 model_version are numbers; 2 producer_name, 3 producer_version, 4 domain,
        // 6 doc_string, 7 graph, 8 opset_import, 14 metadata_props, 20 training_info, 25 functions and
        // 26 configuration have a length.
        let step = match (tag >> 3, tag & 7) {
            (1 | 5, 0) => decode_varint_slice(head, next).map(|(_, end)| end as u64),
            (2..=4 | 6..=8 | 14 | 20 | 25 | 26, 2) => match decode_varint_slice(head, next) {
                Some((len, start)) => match (start as u64).checked_add(len) {
                    Some(end) if end <= file_len => Some(end),
                    _ => return false,
                },
                None => None,
            },
            _ => return false,
        };
        fields += 1;
        match step {
            Some(end) if end < head.len() as u64 => pos = end as usize,
            _ => break,
        }
    }
    fields > 0
}

fn probe_truncated_onnx_head(prefix: &[u8]) -> bool {
    let mut pos = 0usize;
    let mut saw_ir = false;
    let mut saw_graph_start = false;
    let mut saw_opset = false;
    let mut fields = 0usize;

    while pos < prefix.len() && fields < 64 {
        fields += 1;
        let Some((tag, next)) = decode_varint_slice(prefix, pos) else {
            break;
        };
        pos = next;
        let field_num = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        if field_num == 0 || field_num > 100 {
            return false;
        }
        match wire_type {
            0 => {
                let Some((val, next_v)) = decode_varint_slice(prefix, pos) else {
                    return false;
                };
                pos = next_v;
                if field_num == 1 && (1..=64).contains(&val) {
                    saw_ir = true;
                }
            }
            1 => {
                let Some(next_v) = pos.checked_add(8) else {
                    return false;
                };
                if next_v > prefix.len() {
                    break;
                }
                pos = next_v;
            }
            2 => {
                let Some((len_u64, next_l)) = decode_varint_slice(prefix, pos) else {
                    return false;
                };
                pos = next_l;
                if field_num == 7 && len_u64 > 0 {
                    saw_graph_start = true;
                }
                if field_num == 8 && len_u64 > 0 {
                    saw_opset = true;
                }
                let Ok(len_usize) = usize::try_from(len_u64) else {
                    break;
                };
                let Some(end) = pos.checked_add(len_usize) else {
                    break;
                };
                if end > prefix.len() {
                    // Truncated inside a large `graph` message in the 64 KiB head window.
                    break;
                }
                pos = end;
            }
            5 => {
                let Some(next_v) = pos.checked_add(4) else {
                    return false;
                };
                if next_v > prefix.len() {
                    break;
                }
                pos = next_v;
            }
            _ => return false,
        }
    }
    saw_ir && (saw_graph_start && (saw_opset || fields >= 2))
}

/// Validates a relative `external_data` `"location"` value (`UNX-SR-04`, `CWE-22`).
///
/// Refuses empty strings, NUL bytes, leading `/` or `\`, Windows drive letters,
/// `..` path components, URL schemes, and strings flagged by [`looks_local`].
pub fn validate_external_data_location(raw: &str) -> std::result::Result<String, String> {
    if raw.is_empty() {
        return Err("empty external_data location".into());
    }
    if raw.len() > 255 {
        return Err("external_data location exceeds 255 bytes".into());
    }
    if raw.bytes().any(|b| b == 0 || b < 0x20) {
        return Err("external_data location contains control or NUL byte".into());
    }
    if raw.starts_with('/') || raw.starts_with('\\') || raw.starts_with('~') {
        return Err("external_data location is absolute or home-relative".into());
    }
    if raw.contains('\\') {
        return Err("external_data location contains backslash separator".into());
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err("external_data location contains drive prefix".into());
    }
    if raw.contains("://") || looks_local(raw) {
        return Err("external_data location names a URI or host path".into());
    }
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err("external_data location contains traversal or empty segment".into());
        }
    }
    let (safe, changed) = display_safe(raw);
    if changed || safe != raw {
        return Err("external_data location contains unsafe display characters".into());
    }
    Ok(safe)
}

fn clean_meta_text(raw: &str, max_len: usize) -> Option<String> {
    let (mut safe, _) = display_safe(raw);
    if safe.len() > max_len {
        let mut cut = max_len;
        while !safe.is_char_boundary(cut) {
            cut -= 1;
        }
        safe.truncate(cut);
    }
    let trimmed = safe.trim();
    // SECURITY: scrub local filesystem paths from producer/metadata fields (UNX-SR-11).
    if trimmed.is_empty() || looks_local(trimmed) {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn decode_varint_slice(buf: &[u8], mut pos: usize) -> Option<(u64, usize)> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let b = *buf.get(pos)?;
        pos += 1;
        if shift == 63 && b > 1 {
            return None;
        }
        result |= u64::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Some((result, pos));
        }
        shift += 7;
    }
    None
}

fn read_varint_seek<R: Read + Seek>(r: &mut R, pos: &mut u64, end: u64) -> Result<Option<u64>> {
    if *pos >= end {
        return Ok(None);
    }
    let mut result = 0u64;
    let mut shift = 0u32;
    let mut one = [0u8; 1];
    for _ in 0..10 {
        if *pos >= end {
            return Err(DetectError::Record("truncated protobuf varint".into()));
        }
        r.read_exact(&mut one)?;
        *pos += 1;
        let b = one[0];
        if shift == 63 && b > 1 {
            return Err(DetectError::Record("protobuf varint overflow".into()));
        }
        result |= u64::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Ok(Some(result));
        }
        shift += 7;
    }
    Err(DetectError::Record(
        "protobuf varint exceeds 10 bytes".into(),
    ))
}

fn read_small_bytes<R: Read + Seek>(
    r: &mut R,
    pos: &mut u64,
    len: u64,
    cap: usize,
    budget: &mut u64,
) -> Result<Vec<u8>> {
    if len > cap as u64 {
        // Read nothing into memory; skip on stream.
        *pos = pos
            .checked_add(len)
            .ok_or_else(|| DetectError::Limit("onnx field offset overflow".into()))?;
        r.seek(SeekFrom::Start(*pos))?;
        return Ok(Vec::new());
    }
    *budget = budget
        .checked_sub(len)
        .ok_or_else(|| DetectError::Limit("onnx metadata budget exceeded".into()))?;
    let mut buf = vec![0u8; len as usize];
    r.read_exact(&mut buf)?;
    *pos = pos
        .checked_add(len)
        .ok_or_else(|| DetectError::Limit("onnx field offset overflow".into()))?;
    Ok(buf)
}

fn skip_wire_value<R: Read + Seek>(
    r: &mut R,
    pos: &mut u64,
    end: u64,
    wire_type: u8,
) -> Result<()> {
    match wire_type {
        0 => {
            let _ = read_varint_seek(r, pos, end)?;
            Ok(())
        }
        1 => {
            let next = pos
                .checked_add(8)
                .ok_or_else(|| DetectError::Limit("onnx fixed64 overflow".into()))?;
            if next > end {
                return Err(DetectError::Record("truncated onnx fixed64".into()));
            }
            *pos = next;
            r.seek(SeekFrom::Start(*pos))?;
            Ok(())
        }
        2 => {
            let len = read_varint_seek(r, pos, end)?
                .ok_or_else(|| DetectError::Record("missing length varint".into()))?;
            let next = pos
                .checked_add(len)
                .ok_or_else(|| DetectError::Limit("onnx length-delimited overflow".into()))?;
            if next > end {
                return Err(DetectError::Record(
                    "truncated onnx length-delimited field".into(),
                ));
            }
            *pos = next;
            r.seek(SeekFrom::Start(*pos))?;
            Ok(())
        }
        5 => {
            let next = pos
                .checked_add(4)
                .ok_or_else(|| DetectError::Limit("onnx fixed32 overflow".into()))?;
            if next > end {
                return Err(DetectError::Record("truncated onnx fixed32".into()));
            }
            *pos = next;
            r.seek(SeekFrom::Start(*pos))?;
            Ok(())
        }
        other => Err(DetectError::Record(format!(
            "unsupported protobuf wire type {other}"
        ))),
    }
}

/// Reads an ONNX `ModelProto` header through a bounded seekable stream without
/// reading tensor weight payloads (`UNX-FMT-09`, `UNX-SR-01`, `UNX-SR-03`).
pub fn read_onnx_reader<R: Read + Seek>(
    r: &mut R,
    file_len: u64,
    limits: &Limits,
) -> Result<OnnxHeader> {
    r.seek(SeekFrom::Start(0))?;
    let mut pos = 0u64;
    let mut budget = limits.max_metadata_bytes;
    let mut out = OnnxHeader::default();

    while let Some(tag) = read_varint_seek(r, &mut pos, file_len)? {
        let field_num = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        match (field_num, wire_type) {
            (1, 0) => {
                if let Some(v) = read_varint_seek(r, &mut pos, file_len)? {
                    out.ir_version = Some(v as i64);
                }
            }
            (2, 2) => {
                let len = read_varint_seek(r, &mut pos, file_len)?.unwrap_or(0);
                if pos.saturating_add(len) > file_len {
                    return Err(DetectError::Record("truncated producer_name".into()));
                }
                let bytes = read_small_bytes(r, &mut pos, len, MAX_ONNX_STRING_BYTES, &mut budget)?;
                if let Ok(s) = std::str::from_utf8(&bytes) {
                    out.producer_name = clean_meta_text(s, 128);
                }
            }
            (3, 2) => {
                let len = read_varint_seek(r, &mut pos, file_len)?.unwrap_or(0);
                if pos.saturating_add(len) > file_len {
                    return Err(DetectError::Record("truncated producer_version".into()));
                }
                let bytes = read_small_bytes(r, &mut pos, len, MAX_ONNX_STRING_BYTES, &mut budget)?;
                if let Ok(s) = std::str::from_utf8(&bytes) {
                    out.producer_version = clean_meta_text(s, 64);
                }
            }
            (4, 2) => {
                let len = read_varint_seek(r, &mut pos, file_len)?.unwrap_or(0);
                if pos.saturating_add(len) > file_len {
                    return Err(DetectError::Record("truncated domain".into()));
                }
                let bytes = read_small_bytes(r, &mut pos, len, MAX_ONNX_STRING_BYTES, &mut budget)?;
                if let Ok(s) = std::str::from_utf8(&bytes) {
                    out.domain = clean_meta_text(s, 128);
                }
            }
            (5, 0) => {
                if let Some(v) = read_varint_seek(r, &mut pos, file_len)? {
                    out.model_version = Some(v as i64);
                }
            }
            (7, 2) => {
                let len = read_varint_seek(r, &mut pos, file_len)?.unwrap_or(0);
                let graph_end = pos
                    .checked_add(len)
                    .ok_or_else(|| DetectError::Limit("onnx graph end overflow".into()))?;
                if graph_end > file_len {
                    return Err(DetectError::Record("truncated onnx GraphProto".into()));
                }
                parse_graph_proto(r, &mut pos, graph_end, &mut budget, &mut out)?;
            }
            (8, 2) => {
                let len = read_varint_seek(r, &mut pos, file_len)?.unwrap_or(0);
                if pos.saturating_add(len) > file_len {
                    return Err(DetectError::Record("truncated opset_import".into()));
                }
                let bytes = read_small_bytes(r, &mut pos, len, 4096, &mut budget)?;
                if !bytes.is_empty() && out.opset_imports.len() < 64 {
                    if let Some(opset) = parse_opset_slice(&bytes) {
                        out.opset_imports.push(opset);
                    }
                }
            }
            (14, 2) => {
                let len = read_varint_seek(r, &mut pos, file_len)?.unwrap_or(0);
                if pos.saturating_add(len) > file_len {
                    return Err(DetectError::Record("truncated metadata_props".into()));
                }
                let bytes = read_small_bytes(r, &mut pos, len, MAX_ONNX_STRING_BYTES, &mut budget)?;
                if !bytes.is_empty() && out.metadata_props.len() < 512 {
                    if let Some((k, v)) = parse_string_entry_slice(&bytes) {
                        // SECURITY: drop trainer dataset paths at ingest (UNX-SR-11).
                        if !is_withheld_onnx_meta_key(&k) {
                            if let (Some(ck), Some(cv)) =
                                (clean_meta_text(&k, 128), clean_meta_text(&v, 256))
                            {
                                out.metadata_props.insert(ck, cv);
                            }
                        }
                    }
                }
            }
            _ => skip_wire_value(r, &mut pos, file_len, wire_type)?,
        }
    }

    Ok(out)
}

fn is_withheld_onnx_meta_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("dataset_dir")
        || lower.contains("local_path")
        || lower.contains("source_path")
        || lower.contains("output_dir")
}

fn parse_graph_proto<R: Read + Seek>(
    r: &mut R,
    pos: &mut u64,
    graph_end: u64,
    budget: &mut u64,
    out: &mut OnnxHeader,
) -> Result<()> {
    while *pos < graph_end {
        let Some(tag) = read_varint_seek(r, pos, graph_end)? else {
            break;
        };
        let field_num = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        match (field_num, wire_type) {
            // NodeProto = 1
            (1, 2) => {
                let len = read_varint_seek(r, pos, graph_end)?.unwrap_or(0);
                let node_end = pos
                    .checked_add(len)
                    .ok_or_else(|| DetectError::Limit("onnx node overflow".into()))?;
                if node_end > graph_end {
                    return Err(DetectError::Record("truncated NodeProto".into()));
                }
                out.node_count = out.node_count.saturating_add(1);
                if out.node_count > MAX_ONNX_NODES as u64 {
                    return Err(DetectError::Limit("onnx node count exceeds limit".into()));
                }
                parse_node_proto(r, pos, node_end, budget, out)?;
            }
            // Graph name = 2
            (2, 2) => {
                let len = read_varint_seek(r, pos, graph_end)?.unwrap_or(0);
                if pos.saturating_add(len) > graph_end {
                    return Err(DetectError::Record("truncated graph.name".into()));
                }
                let bytes = read_small_bytes(r, pos, len, 4096, budget)?;
                if let Ok(s) = std::str::from_utf8(&bytes) {
                    out.graph_name = clean_meta_text(s, 128);
                }
            }
            // Initializer TensorProto = 5
            (5, 2) => {
                let len = read_varint_seek(r, pos, graph_end)?.unwrap_or(0);
                let init_end = pos
                    .checked_add(len)
                    .ok_or_else(|| DetectError::Limit("onnx initializer overflow".into()))?;
                if init_end > graph_end {
                    return Err(DetectError::Record("truncated TensorProto".into()));
                }
                if out.initializers.len() >= MAX_ONNX_INITIALIZERS {
                    return Err(DetectError::Limit(
                        "onnx initializer count exceeds limit".into(),
                    ));
                }
                parse_initializer_proto(r, pos, init_end, budget, out)?;
            }
            // Input ValueInfoProto = 11, Output ValueInfoProto = 12
            (11, 2) | (12, 2) => {
                let is_input = field_num == 11;
                let len = read_varint_seek(r, pos, graph_end)?.unwrap_or(0);
                if pos.saturating_add(len) > graph_end {
                    return Err(DetectError::Record("truncated ValueInfoProto".into()));
                }
                let bytes = read_small_bytes(r, pos, len, 16 * 1024, budget)?;
                if !bytes.is_empty() {
                    if let Some(vi) = parse_value_info_slice(&bytes) {
                        let target = if is_input {
                            &mut out.inputs
                        } else {
                            &mut out.outputs
                        };
                        if target.len() < MAX_ONNX_IO {
                            target.push(vi);
                        }
                    }
                }
            }
            // Graph metadata_props = 16
            (16, 2) => {
                let len = read_varint_seek(r, pos, graph_end)?.unwrap_or(0);
                if pos.saturating_add(len) > graph_end {
                    return Err(DetectError::Record("truncated graph metadata_props".into()));
                }
                let bytes = read_small_bytes(r, pos, len, MAX_ONNX_STRING_BYTES, budget)?;
                if !bytes.is_empty() && out.metadata_props.len() < 512 {
                    if let Some((k, v)) = parse_string_entry_slice(&bytes) {
                        if !is_withheld_onnx_meta_key(&k) {
                            if let (Some(ck), Some(cv)) =
                                (clean_meta_text(&k, 128), clean_meta_text(&v, 256))
                            {
                                out.metadata_props.insert(ck, cv);
                            }
                        }
                    }
                }
            }
            _ => skip_wire_value(r, pos, graph_end, wire_type)?,
        }
    }
    Ok(())
}

fn parse_node_proto<R: Read + Seek>(
    r: &mut R,
    pos: &mut u64,
    node_end: u64,
    budget: &mut u64,
    out: &mut OnnxHeader,
) -> Result<()> {
    while *pos < node_end {
        let Some(tag) = read_varint_seek(r, pos, node_end)? else {
            break;
        };
        let field_num = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        match (field_num, wire_type) {
            // op_type = 4
            (4, 2) => {
                let len = read_varint_seek(r, pos, node_end)?.unwrap_or(0);
                if pos.saturating_add(len) > node_end {
                    return Err(DetectError::Record("truncated NodeProto.op_type".into()));
                }
                let bytes = read_small_bytes(r, pos, len, 256, budget)?;
                if let Ok(op) = std::str::from_utf8(&bytes) {
                    if let Some(clean_op) = clean_meta_text(op, 128) {
                        *out.op_counts.entry(clean_op).or_insert(0) += 1;
                    }
                }
            }
            // Note: AttributeProto = 5 (which may embed large constant tensors) is
            // skipped cleanly over the stream without allocating!
            _ => skip_wire_value(r, pos, node_end, wire_type)?,
        }
    }
    Ok(())
}

fn parse_initializer_proto<R: Read + Seek>(
    r: &mut R,
    pos: &mut u64,
    init_end: u64,
    budget: &mut u64,
    out: &mut OnnxHeader,
) -> Result<()> {
    let mut name = String::new();
    let mut data_type = 0i32;
    let mut dims: Vec<u64> = Vec::new();
    let mut data_location = 0i32;
    let mut ext_entries: Vec<(String, String)> = Vec::new();

    while *pos < init_end {
        let Some(tag) = read_varint_seek(r, pos, init_end)? else {
            break;
        };
        let field_num = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        match (field_num, wire_type) {
            // dims = 1 (either varint or packed repeated int64)
            (1, 0) => {
                if let Some(d) = read_varint_seek(r, pos, init_end)? {
                    if dims.len() < 16 {
                        dims.push(d);
                    }
                }
            }
            (1, 2) => {
                let len = read_varint_seek(r, pos, init_end)?.unwrap_or(0);
                if pos.saturating_add(len) > init_end {
                    return Err(DetectError::Record("truncated packed dims".into()));
                }
                let bytes = read_small_bytes(r, pos, len, 256, budget)?;
                let mut p = 0usize;
                while let Some((d, next)) = decode_varint_slice(&bytes, p) {
                    p = next;
                    if dims.len() < 16 {
                        dims.push(d);
                    }
                }
            }
            // data_type = 2
            (2, 0) => {
                if let Some(dt) = read_varint_seek(r, pos, init_end)? {
                    data_type = dt as i32;
                }
            }
            // name = 8
            (8, 2) => {
                let len = read_varint_seek(r, pos, init_end)?.unwrap_or(0);
                if pos.saturating_add(len) > init_end {
                    return Err(DetectError::Record("truncated TensorProto.name".into()));
                }
                let bytes = read_small_bytes(r, pos, len, 4096, budget)?;
                if let Ok(s) = std::str::from_utf8(&bytes) {
                    name = display_safe(s).0;
                }
            }
            // external_data = 13 (StringStringEntryProto)
            (13, 2) => {
                let len = read_varint_seek(r, pos, init_end)?.unwrap_or(0);
                if pos.saturating_add(len) > init_end {
                    return Err(DetectError::Record("truncated external_data".into()));
                }
                let bytes = read_small_bytes(r, pos, len, 2048, budget)?;
                if let Some(kv) = parse_raw_string_entry_slice(&bytes) {
                    ext_entries.push(kv);
                }
            }
            // data_location = 14 (0 = DEFAULT, 1 = EXTERNAL)
            (14, 0) => {
                if let Some(dl) = read_varint_seek(r, pos, init_end)? {
                    data_location = dl as i32;
                }
            }
            // SECURITY: raw_data = 9 and typed data arrays (4, 5, 6, 7, 10, 11)
            // are skipped via `Seek` so multi-GB initializers allocate 0 bytes!
            _ => skip_wire_value(r, pos, init_end, wire_type)?,
        }
    }

    let mut validated_ext: Option<String> = None;
    if data_location == 1 || !ext_entries.is_empty() {
        let loc = ext_entries
            .iter()
            .find(|(k, _)| k == "location")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        match validate_external_data_location(loc) {
            Ok(safe_loc) => {
                out.external_locations.insert(safe_loc.clone());
                validated_ext = Some(safe_loc);
            }
            Err(reason) => {
                out.external_violations.push(OnnxExternalViolation {
                    tensor_name: if name.is_empty() {
                        "<unnamed>".into()
                    } else {
                        name.clone()
                    },
                    reason,
                });
            }
        }
    }

    if !name.is_empty() {
        out.initializers.push(OnnxInitializer {
            name,
            dtype: onnx_dtype_name(data_type).to_string(),
            shape: dims,
            external_location: validated_ext,
        });
    }
    Ok(())
}

fn parse_opset_slice(buf: &[u8]) -> Option<OnnxOpsetImport> {
    let mut pos = 0usize;
    let mut domain = String::new();
    let mut version: Option<i64> = None;
    while pos < buf.len() {
        let (tag, next) = decode_varint_slice(buf, pos)?;
        pos = next;
        match (tag >> 3, (tag & 0x07) as u8) {
            (1, 2) => {
                let (len, n2) = decode_varint_slice(buf, pos)?;
                let end = n2.checked_add(usize::try_from(len).ok()?)?;
                let slice = buf.get(n2..end)?;
                domain = display_safe(std::str::from_utf8(slice).ok()?).0;
                pos = end;
            }
            (2, 0) => {
                let (v, n2) = decode_varint_slice(buf, pos)?;
                version = Some(v as i64);
                pos = n2;
            }
            (_, wt) => pos = skip_slice_field(buf, pos, wt)?,
        }
    }
    Some(OnnxOpsetImport {
        domain,
        version: version.unwrap_or(1),
    })
}

fn parse_raw_string_entry_slice(buf: &[u8]) -> Option<(String, String)> {
    let mut pos = 0usize;
    let mut key = String::new();
    let mut val = String::new();
    while pos < buf.len() {
        let (tag, next) = decode_varint_slice(buf, pos)?;
        pos = next;
        match (tag >> 3, (tag & 0x07) as u8) {
            (1, 2) => {
                let (len, n2) = decode_varint_slice(buf, pos)?;
                let end = n2.checked_add(usize::try_from(len).ok()?)?;
                key = std::str::from_utf8(buf.get(n2..end)?).ok()?.to_string();
                pos = end;
            }
            (2, 2) => {
                let (len, n2) = decode_varint_slice(buf, pos)?;
                let end = n2.checked_add(usize::try_from(len).ok()?)?;
                val = std::str::from_utf8(buf.get(n2..end)?).ok()?.to_string();
                pos = end;
            }
            (_, wt) => pos = skip_slice_field(buf, pos, wt)?,
        }
    }
    Some((key, val))
}

fn parse_string_entry_slice(buf: &[u8]) -> Option<(String, String)> {
    let (k, v) = parse_raw_string_entry_slice(buf)?;
    if k.is_empty() {
        None
    } else {
        Some((k, v))
    }
}

fn parse_value_info_slice(buf: &[u8]) -> Option<OnnxValueInfo> {
    let mut pos = 0usize;
    let mut name = String::new();
    let mut elem_type = "UNDEFINED".to_string();
    let mut dims = Vec::new();
    let mut dim_params = Vec::new();

    while pos < buf.len() {
        let (tag, next) = decode_varint_slice(buf, pos)?;
        pos = next;
        match (tag >> 3, (tag & 0x07) as u8) {
            (1, 2) => {
                let (len, n2) = decode_varint_slice(buf, pos)?;
                let end = n2.checked_add(usize::try_from(len).ok()?)?;
                name = display_safe(std::str::from_utf8(buf.get(n2..end)?).ok()?).0;
                pos = end;
            }
            // TypeProto = 2 -> tensor_type = 1
            (2, 2) => {
                let (len, n2) = decode_varint_slice(buf, pos)?;
                let end = n2.checked_add(usize::try_from(len).ok()?)?;
                parse_type_proto_slice(
                    buf.get(n2..end)?,
                    &mut elem_type,
                    &mut dims,
                    &mut dim_params,
                );
                pos = end;
            }
            (_, wt) => pos = skip_slice_field(buf, pos, wt)?,
        }
    }
    if name.is_empty() {
        None
    } else {
        Some(OnnxValueInfo {
            name,
            elem_type,
            dims,
            dim_params,
        })
    }
}

fn parse_type_proto_slice(
    buf: &[u8],
    elem_type: &mut String,
    dims: &mut Vec<Option<u64>>,
    dim_params: &mut Vec<String>,
) {
    let mut pos = 0usize;
    while pos < buf.len() {
        let Some((tag, next)) = decode_varint_slice(buf, pos) else {
            break;
        };
        pos = next;
        match (tag >> 3, (tag & 0x07) as u8) {
            // tensor_type = 1 (or sparse_tensor_type = 8)
            (1, 2) | (8, 2) => {
                let Some((len, n2)) = decode_varint_slice(buf, pos) else {
                    break;
                };
                let Ok(len_u) = usize::try_from(len) else {
                    break;
                };
                let Some(end) = n2.checked_add(len_u) else {
                    break;
                };
                if let Some(sub) = buf.get(n2..end) {
                    parse_tensor_type_slice(sub, elem_type, dims, dim_params);
                }
                pos = end;
            }
            (_, wt) => {
                let Some(next_p) = skip_slice_field(buf, pos, wt) else {
                    break;
                };
                pos = next_p;
            }
        }
    }
}

fn parse_tensor_type_slice(
    buf: &[u8],
    elem_type: &mut String,
    dims: &mut Vec<Option<u64>>,
    dim_params: &mut Vec<String>,
) {
    let mut pos = 0usize;
    while pos < buf.len() {
        let Some((tag, next)) = decode_varint_slice(buf, pos) else {
            break;
        };
        pos = next;
        match (tag >> 3, (tag & 0x07) as u8) {
            (1, 0) => {
                if let Some((dt, n2)) = decode_varint_slice(buf, pos) {
                    *elem_type = onnx_dtype_name(dt as i32).to_string();
                    pos = n2;
                } else {
                    break;
                }
            }
            // TensorShapeProto = 2 -> repeated Dimension dim = 1
            (2, 2) => {
                let Some((len, n2)) = decode_varint_slice(buf, pos) else {
                    break;
                };
                let Ok(len_u) = usize::try_from(len) else {
                    break;
                };
                let Some(end) = n2.checked_add(len_u) else {
                    break;
                };
                if let Some(shape_buf) = buf.get(n2..end) {
                    parse_shape_proto_slice(shape_buf, dims, dim_params);
                }
                pos = end;
            }
            (_, wt) => {
                let Some(next_p) = skip_slice_field(buf, pos, wt) else {
                    break;
                };
                pos = next_p;
            }
        }
    }
}

fn parse_shape_proto_slice(buf: &[u8], dims: &mut Vec<Option<u64>>, dim_params: &mut Vec<String>) {
    let mut pos = 0usize;
    while pos < buf.len() && dims.len() < 16 {
        let Some((tag, next)) = decode_varint_slice(buf, pos) else {
            break;
        };
        pos = next;
        if (tag >> 3) == 1 && (tag & 0x07) == 2 {
            let Some((len, n2)) = decode_varint_slice(buf, pos) else {
                break;
            };
            let Ok(len_u) = usize::try_from(len) else {
                break;
            };
            let Some(end) = n2.checked_add(len_u) else {
                break;
            };
            if let Some(dim_buf) = buf.get(n2..end) {
                let mut dpos = 0usize;
                let mut static_dim = None;
                while dpos < dim_buf.len() {
                    let Some((dtag, dnext)) = decode_varint_slice(dim_buf, dpos) else {
                        break;
                    };
                    dpos = dnext;
                    match (dtag >> 3, (dtag & 0x07) as u8) {
                        (1, 0) => {
                            if let Some((dv, dn2)) = decode_varint_slice(dim_buf, dpos) {
                                static_dim = Some(dv);
                                dpos = dn2;
                            } else {
                                break;
                            }
                        }
                        (2, 2) => {
                            if let Some((plen, dn2)) = decode_varint_slice(dim_buf, dpos) {
                                if let Ok(pu) = usize::try_from(plen) {
                                    if let Some(pend) = dn2.checked_add(pu) {
                                        if let Some(ps) = dim_buf
                                            .get(dn2..pend)
                                            .and_then(|s| std::str::from_utf8(s).ok())
                                        {
                                            if let Some(clean_p) = clean_meta_text(ps, 64) {
                                                dim_params.push(clean_p);
                                            }
                                        }
                                        dpos = pend;
                                        continue;
                                    }
                                }
                            }
                            break;
                        }
                        (_, wt) => {
                            let Some(dn2) = skip_slice_field(dim_buf, dpos, wt) else {
                                break;
                            };
                            dpos = dn2;
                        }
                    }
                }
                dims.push(static_dim);
            }
            pos = end;
        } else {
            let Some(next_p) = skip_slice_field(buf, pos, (tag & 0x07) as u8) else {
                break;
            };
            pos = next_p;
        }
    }
}

fn skip_slice_field(buf: &[u8], pos: usize, wire_type: u8) -> Option<usize> {
    match wire_type {
        0 => decode_varint_slice(buf, pos).map(|(_, n)| n),
        1 => pos.checked_add(8).filter(|&n| n <= buf.len()),
        2 => {
            let (len, n2) = decode_varint_slice(buf, pos)?;
            let len_u = usize::try_from(len).ok()?;
            n2.checked_add(len_u).filter(|&n| n <= buf.len())
        }
        5 => pos.checked_add(4).filter(|&n| n <= buf.len()),
        _ => None,
    }
}

/// Parses a Piper TTS `.onnx.json` sidecar (`UNX-FMT-14`).
pub fn parse_piper_onnx_json(bytes: &[u8]) -> Result<PiperVoiceConfig> {
    if bytes.len() > MAX_PIPER_JSON_BYTES {
        return Err(DetectError::Limit(
            "piper .onnx.json exceeds 2 MiB safety cap".into(),
        ));
    }
    let val: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|e| DetectError::Record(format!("invalid .onnx.json: {e}")))?;
    let sample_rate_hz = val
        .get("audio")
        .and_then(|a| a.get("sample_rate"))
        .and_then(|v| v.as_u64());
    let quality = val
        .get("audio")
        .and_then(|a| a.get("quality"))
        .and_then(|v| v.as_str())
        .and_then(|s| clean_meta_text(s, 64));
    let espeak_voice = val
        .get("espeak")
        .and_then(|e| e.get("voice"))
        .and_then(|v| v.as_str())
        .and_then(|s| clean_meta_text(s, 32));
    let num_speakers = val.get("num_speakers").and_then(|v| v.as_u64());
    let dataset = val
        .get("dataset")
        .and_then(|v| v.as_str())
        .and_then(|s| clean_meta_text(s, 64));
    Ok(PiperVoiceConfig {
        sample_rate_hz,
        quality,
        espeak_voice,
        num_speakers,
        dataset,
    })
}

/// Converts an [`OnnxHeader`] (and optional [`PiperVoiceConfig`]) into rule-engine [`Facts`].
pub fn facts_from_onnx(header: &OnnxHeader, piper: Option<&PiperVoiceConfig>) -> Facts {
    let mut f = Facts {
        format: Some("onnx".into()),
        ..Facts::default()
    };
    if let Some(ir) = header.ir_version {
        f.metadata.insert("onnx.ir_version".into(), ir.to_string());
    }
    if let Some(ref p) = header.producer_name {
        f.metadata.insert("onnx.producer_name".into(), p.clone());
    }
    if let Some(ref g) = header.graph_name {
        f.metadata.insert("onnx.graph_name".into(), g.clone());
    }
    if let Some(opset) = header
        .opset_imports
        .iter()
        .find(|o| o.domain.is_empty() || o.domain == "ai.onnx")
        .or_else(|| header.opset_imports.first())
    {
        f.metadata
            .insert("onnx.opset".into(), opset.version.to_string());
    }
    for (k, v) in &header.metadata_props {
        f.metadata.insert(format!("onnx.meta.{k}"), v.clone());
    }
    for init in &header.initializers {
        f.tensors.insert(
            init.name.clone(),
            TensorFact {
                dtype: init.dtype.clone(),
                shape: init.shape.clone(),
            },
        );
    }
    for (prefix, list) in [("input", &header.inputs), ("output", &header.outputs)] {
        for (idx, io) in list.iter().enumerate() {
            f.metadata
                .insert(format!("onnx.{prefix}.{idx}.name"), io.name.clone());
            f.metadata
                .insert(format!("onnx.{prefix}.{idx}.dtype"), io.elem_type.clone());
        }
    }
    if let Some(pv) = piper {
        f.metadata
            .insert("piper.voice_config".into(), "true".into());
        if let Some(sr) = pv.sample_rate_hz {
            f.metadata
                .insert("piper.sample_rate_hz".into(), sr.to_string());
        }
        if let Some(ns) = pv.num_speakers {
            f.metadata
                .insert("piper.num_speakers".into(), ns.to_string());
        }
    }
    f
}

/// Derives structural [`RuleOutcome`] tags directly from the ONNX graph I/O
/// tensor names, shapes, operator inventory, and optional Piper `.onnx.json`
/// sidecar (`UNX-FMT-09`, `UNX-FMT-14`).
pub fn derive_onnx_structural_outcome(
    header: &OnnxHeader,
    piper: Option<&PiperVoiceConfig>,
) -> RuleOutcome {
    let mut hits: Vec<RuleHit> = Vec::new();
    let in_names: Vec<String> = header
        .inputs
        .iter()
        .map(|i| i.name.to_ascii_lowercase())
        .collect();
    let out_names: Vec<String> = header
        .outputs
        .iter()
        .map(|o| o.name.to_ascii_lowercase())
        .collect();

    // 1. Piper / VITS ONNX TTS (`input`, `input_lengths`, `scales` -> `output` audio waveform).
    let looks_vits = (in_names.iter().any(|n| n == "input" || n == "phoneme_ids")
        && in_names.iter().any(|n| n.contains("lengths"))
        && in_names.iter().any(|n| n == "scales"))
        || piper.is_some();
    if looks_vits {
        let mut emit = vec![
            Emit {
                layer: "task".into(),
                value: "text-to-speech".into(),
            },
            Emit {
                layer: "role".into(),
                value: "tts-end-to-end".into(),
            },
            Emit {
                layer: "arch".into(),
                value: "vits".into(),
            },
            Emit {
                layer: "modality-in".into(),
                value: "text".into(),
            },
            Emit {
                layer: "modality-out".into(),
                value: "audio".into(),
            },
        ];
        if in_names.iter().any(|n| n == "sid" || n == "speaker_id")
            || piper.and_then(|p| p.num_speakers).unwrap_or(0) > 1
        {
            emit.push(Emit {
                layer: "feature".into(),
                value: "multi-speaker".into(),
            });
        }
        hits.push(RuleHit {
            rule_id: "onnx.structural.vits-tts".into(),
            family: "audio".into(),
            explain: "ONNX graph inputs (input/input_lengths/scales) match VITS/Piper TTS waveform synthesis".into(),
            confidence: 0.95,
            metadata_only: false,
            evidence: vec!["onnx inputs match VITS/Piper TTS signature".into()],
            emit,
        });
    }

    // 2. Whisper / ASR encoder or decoder (`input_features` / `mel` -> `last_hidden_state` / `logits`).
    let has_mel_in = header.inputs.iter().any(|i| {
        let nl = i.name.to_ascii_lowercase();
        (nl.contains("input_features") || nl == "mel" || nl == "audio_signal")
            && i.dims.iter().any(|d| matches!(d, Some(80) | Some(128)))
    });
    if has_mel_in {
        hits.push(RuleHit {
            rule_id: "onnx.structural.whisper-asr".into(),
            family: "audio".into(),
            explain: "ONNX graph accepts 80/128-bin log-mel spectrogram input_features characteristic of Whisper ASR".into(),
            confidence: 0.94,
            metadata_only: false,
            evidence: vec!["onnx input accepts 80/128-bin log-mel spectrogram".into()],
            emit: vec![
                Emit {
                    layer: "task".into(),
                    value: "automatic-speech-recognition".into(),
                },
                Emit {
                    layer: "role".into(),
                    value: "asr".into(),
                },
                Emit {
                    layer: "arch".into(),
                    value: "whisper".into(),
                },
                Emit {
                    layer: "modality-in".into(),
                    value: "audio".into(),
                },
                Emit {
                    layer: "modality-out".into(),
                    value: "text".into(),
                },
            ],
        });
    }

    // 3. Silero / streaming VAD (`input`, `sr`, `h`/`c` or `state` -> `output` speech probability).
    let looks_vad = in_names.iter().any(|n| n == "sr" || n == "sample_rate")
        && in_names
            .iter()
            .any(|n| n == "state" || n == "h" || n == "c")
        && header.op_counts.contains_key("LSTM");
    if looks_vad {
        hits.push(RuleHit {
            rule_id: "onnx.structural.vad".into(),
            family: "audio".into(),
            explain: "ONNX recurrent LSTM graph with sample_rate and recurrent state inputs matches Voice Activity Detection".into(),
            confidence: 0.92,
            metadata_only: false,
            evidence: vec!["onnx LSTM graph with sample_rate and recurrent state inputs".into()],
            emit: vec![
                Emit {
                    layer: "role".into(),
                    value: "vad".into(),
                },
                Emit {
                    layer: "modality-in".into(),
                    value: "audio".into(),
                },
                Emit {
                    layer: "modality-out".into(),
                    value: "score".into(),
                },
            ],
        });
    }

    // 4. Text Embedding / Reranker (`input_ids` + `attention_mask` -> `sentence_embedding` / `last_hidden_state` without KV cache).
    let has_token_inputs = in_names.iter().any(|n| n == "input_ids")
        && in_names.iter().any(|n| n == "attention_mask")
        && !in_names.iter().any(|n| n.contains("past_key_values"));
    if has_token_inputs {
        let is_rerank = out_names.iter().any(|n| n == "logits")
            && header
                .outputs
                .first()
                .and_then(|o| o.dims.last().copied().flatten())
                == Some(1);
        if is_rerank {
            hits.push(RuleHit {
                rule_id: "onnx.structural.text-reranker".into(),
                family: "text".into(),
                explain: "ONNX encoder graph maps (input_ids, attention_mask) to scalar relevance logits [batch, 1]".into(),
                confidence: 0.91,
                metadata_only: false,
                evidence: vec!["onnx inputs (input_ids, attention_mask) -> scalar logits [batch, 1]".into()],
                emit: vec![
                    Emit {
                        layer: "task".into(),
                        value: "text-ranking".into(),
                    },
                    Emit {
                        layer: "role".into(),
                        value: "reranker".into(),
                    },
                    Emit {
                        layer: "feature".into(),
                        value: "rerank".into(),
                    },
                    Emit {
                        layer: "arch".into(),
                        value: "bert".into(),
                    },
                    Emit {
                        layer: "modality-in".into(),
                        value: "text".into(),
                    },
                    Emit {
                        layer: "modality-out".into(),
                        value: "score".into(),
                    },
                ],
            });
        } else if out_names
            .iter()
            .any(|n| n.contains("embedding") || n == "last_hidden_state" || n == "pooler_output")
        {
            hits.push(RuleHit {
                rule_id: "onnx.structural.text-embedder".into(),
                family: "text".into(),
                explain:
                    "ONNX encoder graph maps (input_ids, attention_mask) to dense vector embeddings"
                        .into(),
                confidence: 0.92,
                metadata_only: false,
                evidence: vec![
                    "onnx inputs (input_ids, attention_mask) -> dense vector embeddings".into(),
                ],
                emit: vec![
                    Emit {
                        layer: "task".into(),
                        value: "feature-extraction".into(),
                    },
                    Emit {
                        layer: "role".into(),
                        value: "embedder".into(),
                    },
                    Emit {
                        layer: "feature".into(),
                        value: "embedding".into(),
                    },
                    Emit {
                        layer: "arch".into(),
                        value: "bert".into(),
                    },
                    Emit {
                        layer: "modality-in".into(),
                        value: "text".into(),
                    },
                    Emit {
                        layer: "modality-out".into(),
                        value: "vector".into(),
                    },
                ],
            });
        }
    }

    // 5. Image-to-Image Super-Resolution Upscaler (`[B, 3, H, W]` -> `[B, 3, H', W']`).
    if header.inputs.len() == 1 && header.outputs.len() == 1 {
        let inp = &header.inputs[0];
        let out = &header.outputs[0];
        if inp.dims.len() == 4
            && out.dims.len() == 4
            && inp.dims.get(1) == Some(&Some(3))
            && out.dims.get(1) == Some(&Some(3))
            && header.op_counts.contains_key("Conv")
        {
            hits.push(RuleHit {
                rule_id: "onnx.structural.image-upscaler".into(),
                family: "image".into(),
                explain: "ONNX convolutional 4D RGB-to-RGB tensor signature [N,3,H,W] -> [N,3,H',W'] matches image upscaler/restorer".into(),
                confidence: 0.88,
                metadata_only: false,
                evidence: vec!["onnx 4D RGB-to-RGB Conv signature [N,3,H,W] -> [N,3,H',W']".into()],
                emit: vec![
                    Emit {
                        layer: "task".into(),
                        value: "image-to-image".into(),
                    },
                    Emit {
                        layer: "role".into(),
                        value: "upscaler".into(),
                    },
                    Emit {
                        layer: "modality-in".into(),
                        value: "image".into(),
                    },
                    Emit {
                        layer: "modality-out".into(),
                        value: "image".into(),
                    },
                ],
            });
        }
    }

    let mut tags = Vec::new();
    for h in &hits {
        for e in &h.emit {
            tags.push(crate::rules::ChosenTag {
                layer: e.layer.clone(),
                value: e.value.clone(),
                confidence: h.confidence,
                trust: SniffTrust::Derived,
                rule_id: h.rule_id.clone(),
                alternatives: Vec::new(),
            });
        }
    }

    RuleOutcome {
        pack_id: "onnx-structural".into(),
        pack_version: "1.0.0".into(),
        pack_sha256: crate::record::NO_RULE_PACK_SHA256.into(),
        polyglot: false,
        tags,
        hits,
    }
}

// ----------------------------------------------------------------------------
// Minimal deterministic ONNX wire builder for tests & verification fixtures.
// ----------------------------------------------------------------------------

/// Encodes a deterministic synthetic ONNX `ModelProto` byte buffer for testing.
pub fn build_synthetic_onnx(
    ir_version: u64,
    opset_version: u64,
    graph_name: &str,
    inputs: &[(&str, i32, &[u64])],
    outputs: &[(&str, i32, &[u64])],
    ops: &[&str],
    external_location: Option<&str>,
) -> Vec<u8> {
    fn push_varint(buf: &mut Vec<u8>, mut v: u64) {
        loop {
            let mut b = (v & 0x7F) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            buf.push(b);
            if v == 0 {
                break;
            }
        }
    }
    fn push_bytes_field(buf: &mut Vec<u8>, field_num: u64, payload: &[u8]) {
        push_varint(buf, (field_num << 3) | 2);
        push_varint(buf, payload.len() as u64);
        buf.extend_from_slice(payload);
    }
    fn encode_value_info(name: &str, elem_type: i32, dims: &[u64]) -> Vec<u8> {
        let mut shape = Vec::new();
        for &d in dims {
            let mut dim_msg = Vec::new();
            push_varint(&mut dim_msg, 1 << 3);
            push_varint(&mut dim_msg, d);
            push_bytes_field(&mut shape, 1, &dim_msg);
        }
        let mut tensor_type = Vec::new();
        push_varint(&mut tensor_type, 1 << 3);
        push_varint(&mut tensor_type, elem_type as u64);
        push_bytes_field(&mut tensor_type, 2, &shape);

        let mut type_proto = Vec::new();
        push_bytes_field(&mut type_proto, 1, &tensor_type);

        let mut vi = Vec::new();
        push_bytes_field(&mut vi, 1, name.as_bytes());
        push_bytes_field(&mut vi, 2, &type_proto);
        vi
    }

    let mut graph = Vec::new();
    for op in ops {
        let mut node = Vec::new();
        push_bytes_field(&mut node, 4, op.as_bytes());
        push_bytes_field(&mut graph, 1, &node);
    }
    push_bytes_field(&mut graph, 2, graph_name.as_bytes());

    // Initializer weight (with optional external_data location)
    let mut init = Vec::new();
    push_varint(&mut init, 1 << 3);
    push_varint(&mut init, 4);
    push_varint(&mut init, 2 << 3);
    push_varint(&mut init, 1); // FLOAT
    push_bytes_field(&mut init, 8, b"weight_0");
    if let Some(loc) = external_location {
        let mut kv = Vec::new();
        push_bytes_field(&mut kv, 1, b"location");
        push_bytes_field(&mut kv, 2, loc.as_bytes());
        push_bytes_field(&mut init, 13, &kv);
        push_varint(&mut init, 14 << 3);
        push_varint(&mut init, 1); // EXTERNAL
    } else {
        push_bytes_field(&mut init, 9, &[0u8; 16]);
    }
    push_bytes_field(&mut graph, 5, &init);

    for (n, dt, dims) in inputs {
        let vi = encode_value_info(n, *dt, dims);
        push_bytes_field(&mut graph, 11, &vi);
    }
    for (n, dt, dims) in outputs {
        let vi = encode_value_info(n, *dt, dims);
        push_bytes_field(&mut graph, 12, &vi);
    }

    let mut opset = Vec::new();
    push_bytes_field(&mut opset, 1, b"");
    push_varint(&mut opset, 2 << 3);
    push_varint(&mut opset, opset_version);

    let mut model = Vec::new();
    push_varint(&mut model, 1 << 3);
    push_varint(&mut model, ir_version);
    push_bytes_field(&mut model, 2, b"nexus-synth");
    push_bytes_field(&mut model, 7, &graph);
    push_bytes_field(&mut model, 8, &opset);
    model
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn parses_whisper_and_piper_onnx_headers_without_reading_weights() {
        let bytes = build_synthetic_onnx(
            9,
            17,
            "whisper_encoder",
            &[("input_features", 1, &[1, 80, 3000])],
            &[("last_hidden_state", 1, &[1, 1500, 512])],
            &["Conv", "MatMul", "Softmax"],
            Some("model.onnx_data"),
        );
        assert!(sniff_onnx_prefix(&bytes));
        let hdr = read_onnx_reader(
            &mut Cursor::new(&bytes),
            bytes.len() as u64,
            &Limits::default(),
        )
        .unwrap();
        assert!(hdr.is_valid_onnx_model());
        assert!(!hdr.has_unsafe_external_data());
        assert!(hdr.external_locations.contains("model.onnx_data"));
        let outcome = derive_onnx_structural_outcome(&hdr, None);
        assert!(outcome
            .tags
            .iter()
            .any(|t| t.layer == "task" && t.value == "automatic-speech-recognition"));
    }

    #[test]
    fn refuses_external_data_path_traversal() {
        // SECURITY: CVE-2024-27318 / CVE-2024-5187 external_data escape attempt.
        let evil = build_synthetic_onnx(
            9,
            17,
            "evil_graph",
            &[("x", 1, &[1, 4])],
            &[("y", 1, &[1, 4])],
            &["MatMul"],
            Some("../../etc/passwd"),
        );
        let hdr = read_onnx_reader(
            &mut Cursor::new(&evil),
            evil.len() as u64,
            &Limits::default(),
        )
        .unwrap();
        assert!(hdr.has_unsafe_external_data());
        assert_eq!(hdr.external_violations.len(), 1);
    }
}
