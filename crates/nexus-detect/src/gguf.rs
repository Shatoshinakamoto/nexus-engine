// =============================================================================
// File: crates/nexus-detect/src/gguf.rs
// Purpose: Bounded GGUF header reader for tagging (`UNX-FMT-03`): reads the
//          key-value metadata of a GGUF file through a seekable handle and
//          exposes every descriptive key (page 02 section 6); `read_gguf_tensors`
//          then reads the tensor descriptors (names, types, shapes) for the
//          structural fingerprints (`UNX-DET-03`). Tensor data is never read.
// Inputs:  A confined file handle (or any `Read + Seek`) and its length.
// Outputs: `GgufHeader` with all keys (large arrays summarised, long strings
//          measured, text made display-safe) and `GgufDeclared`, the fields the
//          Tag Record needs: licence, tags, languages, datasets, base models,
//          size label, names, type, encoding label, split keys.
// Trust boundary: Every byte is attacker-controlled.
// Security controls:
//   - CWE-400 / CWE-770 / UNX-SR-03: caps on key count, key length, string
//     length, array length and nesting, and a total byte budget for metadata
//     (`Limits::max_metadata_bytes`), all checked before allocation. Large arrays
//     (tokenizer vocabularies) are skipped with seeks and only counted.
//   - CWE-190: checked arithmetic for every length and offset.
//   - CWE-20: unknown value types, bad UTF-8 keys, duplicate keys, GGUF v1 and
//     big-endian files are refused or reported, never guessed.
//   - UNX-SR-05: chat templates are never rendered; only their presence and
//     length are reported.
//   - UNX-SR-10: displayed strings are stripped of control and direction
//     characters (`text::display_safe`).
// Dependencies: standard library; serde for the report types.
// Attribution: GGUF type ids and metadata keys follow ggml-org/llama.cpp
//          (https://github.com/ggml-org/llama.cpp), MIT License,
//          Copyright (c) 2023-2026 The ggml authors. See NOTICE.
// =============================================================================

//! Bounded GGUF metadata reader (`UNX-FMT-03`).

use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};

use serde::Serialize;

use crate::acquire::Limits;
use crate::text::display_safe;
use crate::{DetectError, Result};

/// Most key-value pairs read from one file.
pub const MAX_KV_COUNT: u64 = 100_000;
/// Most tensors a header may declare (the tensors themselves are not read).
pub const MAX_TENSOR_COUNT: u64 = 10_000_000;
/// Longest key, from the GGUF specification (page 02 section 6).
pub const MAX_KEY_LEN: u64 = 65_535;
/// Longest string value kept in the report; longer ones are measured and skipped.
pub const MAX_KEPT_STRING: u64 = 64 * 1024;
/// Longest array whose elements are kept (only scalars and strings); longer arrays
/// are counted and skipped.
pub const MAX_KEPT_ARRAY: u64 = 1024;
/// Most elements any array may declare.
pub const MAX_ARRAY_LEN: u64 = 1 << 28;
/// Deepest nesting of arrays inside arrays.
const MAX_ARRAY_DEPTH: usize = 2;

/// One metadata value as reported.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "type", content = "value", rename_all = "kebab-case")]
pub enum GgufMeta {
    /// Any unsigned integer type.
    Uint(u64),
    /// Any signed integer type.
    Int(i64),
    /// f32 or f64.
    Float(f64),
    /// Boolean.
    Bool(bool),
    /// A string, made display-safe. `changed` is true when characters were removed
    /// or it was cut.
    Str {
        /// Display-safe text.
        text: String,
        /// Whether the display text differs from the raw value.
        changed: bool,
    },
    /// A string longer than [`MAX_KEPT_STRING`] bytes, or a chat template: its length only.
    LongStr {
        /// Length in bytes.
        len: u64,
    },
    /// An array whose elements were kept.
    Array(Vec<GgufMeta>),
    /// An array that was counted and skipped.
    ArraySummary {
        /// GGUF element type number.
        element_type: u32,
        /// Number of elements.
        len: u64,
    },
}

impl GgufMeta {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str { text, .. } => Some(text),
            _ => None,
        }
    }
    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Uint(v) => Some(*v),
            Self::Int(v) if *v >= 0 => Some(*v as u64),
            _ => None,
        }
    }
    fn as_strings(&self) -> Vec<String> {
        match self {
            Self::Array(items) => items
                .iter()
                .filter_map(|i| i.as_str().map(String::from))
                .collect(),
            Self::Str { text, .. } => vec![text.clone()],
            _ => Vec::new(),
        }
    }
}

/// A base model named in `general.base_model.{n}.*`.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct GgufBaseModel {
    /// `.name`
    pub name: Option<String>,
    /// `.author`
    pub author: Option<String>,
    /// `.version`
    pub version: Option<String>,
    /// `.organization`
    pub organization: Option<String>,
    /// `.url`
    pub url: Option<String>,
    /// `.doi`
    pub doi: Option<String>,
    /// `.uuid`
    pub uuid: Option<String>,
    /// `.repo_url`
    pub repo_url: Option<String>,
}

/// GGUF shard keys (`split.*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct GgufSplit {
    /// `split.no`, zero-based.
    pub no: u64,
    /// `split.count`.
    pub count: u64,
    /// `split.tensors.count`.
    pub tensors_count: Option<u64>,
}

/// The declared fields a Tag Record uses (trust level `declared`, page 03).
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct GgufDeclared {
    /// `general.architecture`; `None` gives the tag unknown (page 02).
    pub architecture: Option<String>,
    /// `general.type`: `model`, `adapter`, `imatrix` or `mmproj` when present.
    pub general_type: Option<String>,
    /// `adapter.type` (for example `lora`).
    pub adapter_type: Option<String>,
    /// `general.name`
    pub name: Option<String>,
    /// `general.basename`
    pub basename: Option<String>,
    /// `general.finetune`
    pub finetune: Option<String>,
    /// `general.version`
    pub version: Option<String>,
    /// `general.size_label`
    pub size_label: Option<String>,
    /// `general.author`
    pub author: Option<String>,
    /// `general.organization`
    pub organization: Option<String>,
    /// `general.quantized_by`
    pub quantized_by: Option<String>,
    /// `general.license`, else `general.license.name`.
    pub license: Option<String>,
    /// `general.license.link`
    pub license_link: Option<String>,
    /// `general.tags`
    pub tags: Vec<String>,
    /// `general.languages`
    pub languages: Vec<String>,
    /// `general.datasets`
    pub datasets: Vec<String>,
    /// `general.base_model.*`, in index order.
    pub base_models: Vec<GgufBaseModel>,
    /// `general.file_type`: an encoding label only; the real encoding is per tensor.
    pub file_type: Option<u64>,
    /// `split.*`, when the file is one shard of a set.
    pub split: Option<GgufSplit>,
    /// True when any `tokenizer.chat_template*` key is present (never rendered).
    pub has_chat_template: bool,
    /// True when `clip.*` keys are present (projector files, page 02 section 6).
    pub has_clip_keys: bool,
}

/// What the reader found.
#[derive(Debug, Clone, Serialize)]
pub struct GgufHeader {
    /// GGUF version (2 or 3).
    pub version: u32,
    /// Declared tensor count (descriptors not read).
    pub tensor_count: u64,
    /// Number of key-value pairs.
    pub kv_count: u64,
    /// Every key with its value as reported, sorted by key.
    pub metadata: BTreeMap<String, GgufMeta>,
    /// Byte offset where the tensor descriptors start (end of the metadata).
    pub metadata_end: u64,
    /// The declared fields.
    pub declared: GgufDeclared,
    /// Non-fatal observations, for example an invalid `general.alignment`.
    pub findings: Vec<String>,
}

/// Byte-budgeted reader over a seekable source.
struct Cursor<'a, R> {
    r: &'a mut R,
    pos: u64,
    len: u64,
    budget: u64,
}

impl<R: Read + Seek> Cursor<'_, R> {
    fn fail<T>(msg: impl Into<String>) -> Result<T> {
        Err(DetectError::Limit(msg.into()))
    }
    /// Moves forward `n` bytes; never past the end of the file (CWE-125).
    fn skip(&mut self, n: u64) -> Result<()> {
        let to = match self.pos.checked_add(n) {
            Some(t) if t <= self.len => t,
            _ => return Self::fail("GGUF value runs past end of file"),
        };
        self.r.seek(SeekFrom::Start(to))?;
        self.pos = to;
        Ok(())
    }
    /// Reads `n` bytes into memory, charged to the metadata budget (CWE-400).
    fn take(&mut self, n: u64) -> Result<Vec<u8>> {
        if self.pos.checked_add(n).is_none_or(|e| e > self.len) {
            return Self::fail("GGUF value runs past end of file");
        }
        if n > self.budget {
            return Self::fail("GGUF metadata exceeds the metadata byte budget");
        }
        self.budget -= n;
        let mut buf = vec![0u8; usize::try_from(n).map_err(|_| DetectError::Limit("size".into()))?];
        self.r.read_exact(&mut buf)?;
        self.pos += n;
        Ok(buf)
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().expect("4 bytes"),
        ))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().expect("8 bytes"),
        ))
    }
}

/// Size in bytes of a fixed-size GGUF value type, or `None` for string/array.
fn fixed_size(t: u32) -> Option<u64> {
    match t {
        0 | 1 | 7 => Some(1),
        2 | 3 => Some(2),
        4..=6 => Some(4),
        10..=12 => Some(8),
        _ => None,
    }
}

fn read_scalar(t: u32, b: &[u8]) -> GgufMeta {
    match t {
        0 => GgufMeta::Uint(u64::from(b[0])),
        1 => GgufMeta::Int(i64::from(b[0] as i8)),
        2 => GgufMeta::Uint(u64::from(u16::from_le_bytes([b[0], b[1]]))),
        3 => GgufMeta::Int(i64::from(i16::from_le_bytes([b[0], b[1]]))),
        4 => GgufMeta::Uint(u64::from(u32::from_le_bytes(b[..4].try_into().expect("4")))),
        5 => GgufMeta::Int(i64::from(i32::from_le_bytes(b[..4].try_into().expect("4")))),
        6 => GgufMeta::Float(f64::from(f32::from_le_bytes(b[..4].try_into().expect("4")))),
        7 => GgufMeta::Bool(b[0] != 0),
        10 => GgufMeta::Uint(u64::from_le_bytes(b[..8].try_into().expect("8"))),
        11 => GgufMeta::Int(i64::from_le_bytes(b[..8].try_into().expect("8"))),
        _ => GgufMeta::Float(f64::from_le_bytes(b[..8].try_into().expect("8"))),
    }
}

fn read_string<R: Read + Seek>(c: &mut Cursor<'_, R>, keep: bool) -> Result<GgufMeta> {
    let n = c.u64()?;
    if !keep || n > MAX_KEPT_STRING {
        c.skip(n)?;
        return Ok(GgufMeta::LongStr { len: n });
    }
    let raw = c.take(n)?;
    let s = String::from_utf8_lossy(&raw);
    let (text, mut changed) = display_safe(&s);
    changed |= matches!(s, std::borrow::Cow::Owned(_));
    Ok(GgufMeta::Str { text, changed })
}

fn read_value<R: Read + Seek>(
    c: &mut Cursor<'_, R>,
    t: u32,
    depth: usize,
    keep_strings: bool,
) -> Result<GgufMeta> {
    if let Some(sz) = fixed_size(t) {
        let b = c.take(sz)?;
        return Ok(read_scalar(t, &b));
    }
    match t {
        8 => read_string(c, keep_strings),
        9 => {
            if depth >= MAX_ARRAY_DEPTH {
                return Cursor::<R>::fail("GGUF arrays nested too deeply");
            }
            let et = c.u32()?;
            let n = c.u64()?;
            if n > MAX_ARRAY_LEN {
                return Cursor::<R>::fail("GGUF array too long");
            }
            if n <= MAX_KEPT_ARRAY && et != 9 {
                let mut items = Vec::with_capacity(n as usize);
                for _ in 0..n {
                    items.push(read_value(c, et, depth + 1, true)?);
                }
                return Ok(GgufMeta::Array(items));
            }
            // Counted and skipped: fixed-size elements in one seek, strings one by one.
            if let Some(sz) = fixed_size(et) {
                let total = n
                    .checked_mul(sz)
                    .ok_or_else(|| DetectError::Limit("GGUF array size overflow".into()))?;
                c.skip(total)?;
            } else if et == 8 {
                for _ in 0..n {
                    let l = c.u64()?;
                    c.skip(l)?;
                }
            } else if et == 9 {
                for _ in 0..n {
                    read_value(c, 9, depth + 1, false)?;
                }
            } else {
                return Err(DetectError::Limit(format!(
                    "unknown GGUF array element type {et}"
                )));
            }
            Ok(GgufMeta::ArraySummary {
                element_type: et,
                len: n,
            })
        }
        _ => Err(DetectError::Limit(format!("unknown GGUF value type {t}"))),
    }
}

/// Reads the GGUF header and metadata of a file of `len` bytes.
///
/// # Errors
/// [`DetectError::Limit`] for a wrong magic, GGUF v1, a probable big-endian file,
/// counts over the caps, a duplicate or non-ASCII key, an unknown value type, or a
/// value that runs past the end of the file or the budget. I/O errors as `Io`.
///
/// # Security
/// See the module header. Tensor descriptors and data are never read.
pub fn read_gguf_header<R: Read + Seek>(
    r: &mut R,
    len: u64,
    limits: &Limits,
) -> Result<GgufHeader> {
    r.seek(SeekFrom::Start(0))?;
    let mut c = Cursor {
        r,
        pos: 0,
        len,
        budget: limits.max_metadata_bytes,
    };
    if c.take(4)? != b"GGUF" {
        return Cursor::<R>::fail("not a GGUF file");
    }
    let version = c.u32()?;
    match version {
        2 | 3 => {}
        1 => return Cursor::<R>::fail("GGUF v1 (32-bit counts) is not read"),
        0x0200_0000 | 0x0300_0000 => {
            return Cursor::<R>::fail("probably a big-endian GGUF file; not parsed")
        }
        v => return Cursor::<R>::fail(format!("unsupported GGUF version {v}")),
    }
    let tensor_count = c.u64()?;
    let kv_count = c.u64()?;
    if tensor_count > MAX_TENSOR_COUNT || kv_count > MAX_KV_COUNT {
        return Cursor::<R>::fail("GGUF counts over the caps");
    }

    let mut metadata = BTreeMap::new();
    for _ in 0..kv_count {
        let klen = c.u64()?;
        if klen == 0 || klen > MAX_KEY_LEN {
            return Cursor::<R>::fail("GGUF key length out of range");
        }
        let kb = c.take(klen)?;
        // SECURITY: keys are ASCII by the specification; anything else is refused (CWE-20).
        if !kb.is_ascii() || kb.iter().any(|b| b.is_ascii_control()) {
            return Cursor::<R>::fail("GGUF key is not printable ASCII");
        }
        let key = String::from_utf8(kb).expect("ascii");
        let vt = c.u32()?;
        // SECURITY: chat templates and other long text are measured, never kept or
        // rendered (UNX-SR-05).
        let keep =
            !(key.starts_with("tokenizer.chat_template") || key == "tokenizer.huggingface.json");
        let value = read_value(&mut c, vt, 0, keep)?;
        if metadata.insert(key, value).is_some() {
            return Cursor::<R>::fail("duplicate GGUF key");
        }
    }
    let metadata_end = c.pos;
    let mut findings = Vec::new();
    if let Some(a) = metadata.get("general.alignment") {
        let ok = matches!(a.as_u64(), Some(v) if v > 0 && v.is_power_of_two() && v <= 1 << 20);
        if !ok {
            findings.push("general.alignment is not a non-zero power of two up to 1 MiB".into());
        }
    }
    let declared = declared_fields(&metadata);
    if declared.architecture.is_none() {
        findings.push("general.architecture is missing; architecture tag is unknown".into());
    }
    Ok(GgufHeader {
        version,
        tensor_count,
        kv_count,
        metadata,
        metadata_end,
        declared,
        findings,
    })
}

fn declared_fields(m: &BTreeMap<String, GgufMeta>) -> GgufDeclared {
    let s = |k: &str| m.get(k).and_then(GgufMeta::as_str).map(String::from);
    let mut d = GgufDeclared {
        architecture: s("general.architecture"),
        general_type: s("general.type"),
        adapter_type: s("adapter.type"),
        name: s("general.name"),
        basename: s("general.basename"),
        finetune: s("general.finetune"),
        version: s("general.version"),
        size_label: s("general.size_label"),
        author: s("general.author"),
        organization: s("general.organization"),
        quantized_by: s("general.quantized_by"),
        license: s("general.license").or_else(|| s("general.license.name")),
        license_link: s("general.license.link"),
        tags: m
            .get("general.tags")
            .map(GgufMeta::as_strings)
            .unwrap_or_default(),
        languages: m
            .get("general.languages")
            .map(GgufMeta::as_strings)
            .unwrap_or_default(),
        datasets: m
            .get("general.datasets")
            .map(GgufMeta::as_strings)
            .unwrap_or_default(),
        base_models: Vec::new(),
        file_type: m.get("general.file_type").and_then(GgufMeta::as_u64),
        split: None,
        has_chat_template: m.keys().any(|k| k.starts_with("tokenizer.chat_template")),
        has_clip_keys: m.keys().any(|k| k.starts_with("clip.")),
    };
    // Lineage: general.base_model.count, then .{n}.* (capped so a lying count cannot loop long).
    let count = m
        .get("general.base_model.count")
        .and_then(GgufMeta::as_u64)
        .unwrap_or(0)
        .min(64);
    for n in 0..count {
        let p = |f: &str| s(&format!("general.base_model.{n}.{f}"));
        d.base_models.push(GgufBaseModel {
            name: p("name"),
            author: p("author"),
            version: p("version"),
            organization: p("organization"),
            url: p("url"),
            doi: p("doi"),
            uuid: p("uuid"),
            repo_url: p("repo_url"),
        });
    }
    if let (Some(no), Some(count)) = (
        m.get("split.no").and_then(GgufMeta::as_u64),
        m.get("split.count").and_then(GgufMeta::as_u64),
    ) {
        d.split = Some(GgufSplit {
            no,
            count,
            tensors_count: m.get("split.tensors.count").and_then(GgufMeta::as_u64),
        });
    }
    d
}

/// Longest tensor name, from the GGUF specification (`GGML_MAX_NAME`).
pub const MAX_TENSOR_NAME: u64 = 64;
/// Most dimensions of one tensor (`GGML_MAX_DIMS`).
pub const MAX_TENSOR_DIMS: u32 = 4;

/// One tensor descriptor. Shape is outermost first, the same order as
/// safetensors, so rules and fingerprints see one convention (GGUF stores the
/// fastest-varying dimension first).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GgufTensor {
    /// Tensor name, display-safe.
    pub name: String,
    /// GGML type number.
    pub ggml_type: u32,
    /// Shape, outermost first.
    pub shape: Vec<u64>,
    /// Offset of the data, relative to the start of the data section.
    pub offset: u64,
}

/// A name for a GGML type number, or `GGML_<n>` when it is not one of the
/// common types.
pub fn ggml_type_name(t: u32) -> String {
    // Mirrors the canonical table in `crates/nexus-ollama/src/quant.rs` (C-verified
    // against `ggml-org/llama.cpp` `constants.py` / `ggml-common.h`). Types 31-33
    // (deprecated `Q4_0_4_4`/`Q4_0_4_8`/`Q4_0_8_8`) and 36-38 are intentionally not
    // named here: per page 02 section 3.8 they make a GGUF file inspect-only.
    match t {
        0 => "F32".into(),
        1 => "F16".into(),
        2 => "Q4_0".into(),
        3 => "Q4_1".into(),
        6 => "Q5_0".into(),
        7 => "Q5_1".into(),
        8 => "Q8_0".into(),
        9 => "Q8_1".into(),
        10 => "Q2_K".into(),
        11 => "Q3_K".into(),
        12 => "Q4_K".into(),
        13 => "Q5_K".into(),
        14 => "Q6_K".into(),
        15 => "Q8_K".into(),
        16 => "IQ2_XXS".into(),
        17 => "IQ2_XS".into(),
        18 => "IQ3_XXS".into(),
        19 => "IQ1_S".into(),
        20 => "IQ4_NL".into(),
        21 => "IQ3_S".into(),
        22 => "IQ2_S".into(),
        23 => "IQ4_XS".into(),
        24 => "I8".into(),
        25 => "I16".into(),
        26 => "I32".into(),
        27 => "I64".into(),
        28 => "F64".into(),
        29 => "IQ1_M".into(),
        30 => "BF16".into(),
        // GGML ternary types (BitNet 1.58-bit family); the NEXUS bridge for these
        // is `nexus_ollama::ggml_ternary_bridge` (`UNX-FMT-13`).
        34 => "TQ1_0".into(),
        35 => "TQ2_0".into(),
        n => format!("GGML_{n}"),
    }
}

/// Reads the tensor descriptors that follow the metadata of `header`.
/// Tensor data is never read.
///
/// # Errors
/// [`DetectError::Limit`] for a name longer than 64 bytes or not UTF-8, more than
/// four dimensions, an element count that overflows, a duplicate name, an offset
/// past the end of the file, or descriptors beyond the metadata byte budget.
///
/// # Security
/// Same byte budget and checked arithmetic as the metadata (CWE-400, CWE-190);
/// duplicate names are refused so two readers cannot disagree (CWE-436).
pub fn read_gguf_tensors<R: Read + Seek>(
    r: &mut R,
    len: u64,
    header: &GgufHeader,
    limits: &Limits,
) -> Result<Vec<GgufTensor>> {
    r.seek(SeekFrom::Start(header.metadata_end))?;
    let mut c = Cursor {
        r,
        pos: header.metadata_end,
        len,
        budget: limits.max_metadata_bytes,
    };
    let mut seen = std::collections::BTreeSet::new();
    // SECURITY: the count was capped when the header was read; each descriptor is
    // at least 24 bytes, so the byte budget bounds memory as well (CWE-770).
    let mut out = Vec::new();
    for _ in 0..header.tensor_count {
        let nlen = c.u64()?;
        if nlen == 0 || nlen > MAX_TENSOR_NAME {
            return Cursor::<R>::fail("GGUF tensor name length out of range");
        }
        let name = String::from_utf8(c.take(nlen)?)
            .map_err(|_| DetectError::Limit("GGUF tensor name is not UTF-8".into()))?;
        let nd = c.u32()?;
        if nd == 0 || nd > MAX_TENSOR_DIMS {
            return Cursor::<R>::fail("GGUF tensor has too many dimensions");
        }
        let mut dims = Vec::with_capacity(nd as usize);
        let mut elems: u64 = 1;
        for _ in 0..nd {
            let d = c.u64()?;
            elems = elems
                .checked_mul(d)
                .ok_or_else(|| DetectError::Limit("GGUF tensor element count overflows".into()))?;
            dims.push(d);
        }
        let ggml_type = c.u32()?;
        let offset = c.u64()?;
        if offset > len {
            return Cursor::<R>::fail("GGUF tensor offset past end of file");
        }
        let (safe, _) = display_safe(&name);
        if !seen.insert(safe.clone()) {
            return Cursor::<R>::fail("duplicate GGUF tensor name");
        }
        dims.reverse();
        out.push(GgufTensor {
            name: safe,
            ggml_type,
            shape: dims,
            offset,
        });
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod build {
    //! A GGUF metadata writer for tests.

    pub(crate) enum V<'a> {
        S(&'a str),
        U32(u32),
        U16(u16),
        I32(i32),
        Strs(Vec<&'a str>),
        BigU32Array(u64),
        BigStrArray(u64),
    }

    fn s(out: &mut Vec<u8>, v: &str) {
        out.extend_from_slice(&(v.len() as u64).to_le_bytes());
        out.extend_from_slice(v.as_bytes());
    }

    pub(crate) fn gguf(kvs: &[(&str, V<'_>)], tensors: u64) -> Vec<u8> {
        let mut out = b"GGUF".to_vec();
        out.extend_from_slice(&3u32.to_le_bytes());
        out.extend_from_slice(&tensors.to_le_bytes());
        out.extend_from_slice(&(kvs.len() as u64).to_le_bytes());
        for (k, v) in kvs {
            s(&mut out, k);
            match v {
                V::S(x) => {
                    out.extend_from_slice(&8u32.to_le_bytes());
                    s(&mut out, x);
                }
                V::U32(x) => {
                    out.extend_from_slice(&4u32.to_le_bytes());
                    out.extend_from_slice(&x.to_le_bytes());
                }
                V::U16(x) => {
                    out.extend_from_slice(&2u32.to_le_bytes());
                    out.extend_from_slice(&x.to_le_bytes());
                }
                V::I32(x) => {
                    out.extend_from_slice(&5u32.to_le_bytes());
                    out.extend_from_slice(&x.to_le_bytes());
                }
                V::Strs(xs) => {
                    out.extend_from_slice(&9u32.to_le_bytes());
                    out.extend_from_slice(&8u32.to_le_bytes());
                    out.extend_from_slice(&(xs.len() as u64).to_le_bytes());
                    for x in xs {
                        s(&mut out, x);
                    }
                }
                V::BigU32Array(n) => {
                    out.extend_from_slice(&9u32.to_le_bytes());
                    out.extend_from_slice(&4u32.to_le_bytes());
                    out.extend_from_slice(&n.to_le_bytes());
                    out.extend(std::iter::repeat_n(0u8, (*n as usize) * 4));
                }
                V::BigStrArray(n) => {
                    out.extend_from_slice(&9u32.to_le_bytes());
                    out.extend_from_slice(&8u32.to_le_bytes());
                    out.extend_from_slice(&n.to_le_bytes());
                    for i in 0..*n {
                        s(&mut out, &format!("tok{i}"));
                    }
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::build::{gguf, V};
    use super::*;
    use std::io::Cursor as Io;

    fn read(b: &[u8]) -> Result<GgufHeader> {
        read_gguf_header(&mut Io::new(b), b.len() as u64, &Limits::default())
    }

    fn with_tensors(descs: &[(&str, &[u64], u32)]) -> Vec<u8> {
        let mut b = gguf(
            &[("general.architecture", V::S("llama"))],
            descs.len() as u64,
        );
        for (name, dims, ty) in descs {
            b.extend_from_slice(&(name.len() as u64).to_le_bytes());
            b.extend_from_slice(name.as_bytes());
            b.extend_from_slice(&(dims.len() as u32).to_le_bytes());
            for d in *dims {
                b.extend_from_slice(&d.to_le_bytes());
            }
            b.extend_from_slice(&ty.to_le_bytes());
            b.extend_from_slice(&0u64.to_le_bytes());
        }
        b
    }

    fn tensors(b: &[u8]) -> Result<Vec<GgufTensor>> {
        let h = read(b)?;
        read_gguf_tensors(&mut Io::new(b), b.len() as u64, &h, &Limits::default())
    }

    #[test]
    fn tensor_descriptors_are_read_outermost_first() {
        // GGUF writes ne[0] = embedding width first; the reader reverses it.
        let b = with_tensors(&[
            ("token_embd.weight", &[896, 151_936], 12),
            ("blk.0.attn_q.weight", &[896, 896], 1),
        ]);
        let t = tensors(&b).unwrap();
        assert_eq!(t[0].name, "token_embd.weight");
        assert_eq!(t[0].shape, vec![151_936, 896]);
        assert_eq!(ggml_type_name(t[0].ggml_type), "Q4_K");
        assert_eq!(ggml_type_name(99), "GGML_99");
    }

    #[test]
    fn ternary_and_lowbit_type_names_match_the_canonical_table() {
        // `UNX-FMT-13` / page 02 section 3.9: the GGML ternary types and the
        // newer low-bit family carry their canonical names, not `GGML_<n>`.
        assert_eq!(ggml_type_name(34), "TQ1_0");
        assert_eq!(ggml_type_name(35), "TQ2_0");
        assert_eq!(ggml_type_name(16), "IQ2_XXS");
        assert_eq!(ggml_type_name(22), "IQ2_S");
        assert_eq!(ggml_type_name(29), "IQ1_M");
        // Deprecated block formats (31-33) and unknown ids stay unnamed on purpose.
        assert_eq!(ggml_type_name(31), "GGML_31");
        assert_eq!(ggml_type_name(36), "GGML_36");
    }

    #[test]
    fn hostile_tensor_descriptors_are_refused() {
        let long = "x".repeat(65);
        for b in [
            with_tensors(&[("a", &[1], 0), ("a", &[1], 0)]),
            with_tensors(&[(long.as_str(), &[1], 0)]),
            with_tensors(&[("a", &[1, 1, 1, 1, 1], 0)]),
            with_tensors(&[("a", &[u64::MAX, 2], 0)]),
            with_tensors(&[("a", &[], 0)]),
        ] {
            assert!(tensors(&b).is_err());
        }
        // Declared count larger than the descriptors present: runs past the end.
        let mut b = with_tensors(&[("a", &[1], 0)]);
        b[8..16].copy_from_slice(&5u64.to_le_bytes());
        assert!(tensors(&b).is_err());
    }

    #[test]
    fn descriptive_keys_reach_the_declared_fields() {
        let b = gguf(
            &[
                ("general.architecture", V::S("llama")),
                ("general.type", V::S("model")),
                ("general.name", V::S("Tiny Llama")),
                ("general.size_label", V::S("1.1B")),
                ("general.license", V::S("apache-2.0")),
                ("general.tags", V::Strs(vec!["text-generation", "chat"])),
                ("general.languages", V::Strs(vec!["en", "de"])),
                ("general.base_model.count", V::U32(1)),
                ("general.base_model.0.name", V::S("Llama 3.2 1B")),
                (
                    "general.base_model.0.repo_url",
                    V::S("https://example.org/base"),
                ),
                ("general.file_type", V::U32(7)),
                ("general.alignment", V::U32(32)),
                ("split.no", V::U16(0)),
                ("split.count", V::U16(2)),
                ("split.tensors.count", V::I32(291)),
                (
                    "tokenizer.chat_template",
                    V::S("{% for m in messages %}{{ m.content }}{% endfor %}"),
                ),
                ("tokenizer.ggml.tokens", V::BigStrArray(5000)),
                ("tokenizer.ggml.scores", V::BigU32Array(5000)),
            ],
            291,
        );
        let h = read(&b).unwrap();
        let d = &h.declared;
        assert_eq!(h.version, 3);
        assert_eq!(h.tensor_count, 291);
        assert_eq!(d.architecture.as_deref(), Some("llama"));
        assert_eq!(d.size_label.as_deref(), Some("1.1B"));
        assert_eq!(d.license.as_deref(), Some("apache-2.0"));
        assert_eq!(d.tags, vec!["text-generation", "chat"]);
        assert_eq!(d.languages, vec!["en", "de"]);
        assert_eq!(d.base_models[0].name.as_deref(), Some("Llama 3.2 1B"));
        assert_eq!(d.file_type, Some(7));
        assert_eq!(
            d.split,
            Some(GgufSplit {
                no: 0,
                count: 2,
                tensors_count: Some(291)
            })
        );
        assert!(d.has_chat_template);
        // SECURITY: the template is measured, not kept (UNX-SR-05).
        assert!(matches!(
            h.metadata["tokenizer.chat_template"],
            GgufMeta::LongStr { .. }
        ));
        // The vocabulary is counted, not loaded.
        assert_eq!(
            h.metadata["tokenizer.ggml.tokens"],
            GgufMeta::ArraySummary {
                element_type: 8,
                len: 5000
            }
        );
        assert_eq!(h.metadata_end, b.len() as u64);
        assert!(h.findings.is_empty(), "{:?}", h.findings);
    }

    #[test]
    fn hostile_headers_are_refused() {
        // Duplicate key.
        assert!(read(&gguf(&[("a.b", V::U32(1)), ("a.b", V::U32(2))], 0)).is_err());
        // Count over the cap.
        let mut b = gguf(&[], 0);
        b[16..24].copy_from_slice(&(MAX_KV_COUNT + 1).to_le_bytes());
        assert!(read(&b).is_err());
        // String length of several gigabytes: refused before allocation (UNX-SR-03).
        let mut b = gguf(&[("general.name", V::S("x"))], 0);
        let at = 24 + 8 + "general.name".len() + 4;
        b[at..at + 8].copy_from_slice(&(8u64 << 30).to_le_bytes());
        assert!(read(&b).is_err());
        // Array that claims more elements than the file holds.
        let mut b = gguf(&[("t", V::BigU32Array(2))], 0);
        let at = 24 + 8 + 1 + 4 + 4;
        b[at..at + 8].copy_from_slice(&(1u64 << 27).to_le_bytes());
        assert!(read(&b).is_err());
        // Big-endian version and v1.
        let mut b = gguf(&[], 0);
        b[4..8].copy_from_slice(&3u32.to_be_bytes());
        assert!(read(&b).unwrap_err().to_string().contains("big-endian"));
        b[4..8].copy_from_slice(&1u32.to_le_bytes());
        assert!(read(&b).is_err());
        // Non-ASCII key and unknown value type.
        assert!(read(&gguf(&[("ключ", V::U32(1))], 0)).is_err());
        let mut b = gguf(&[("k", V::U32(1))], 0);
        let at = 24 + 8 + 1;
        b[at..at + 4].copy_from_slice(&99u32.to_le_bytes());
        assert!(read(&b).is_err());
        // Tight metadata budget.
        let b = gguf(&[("general.name", V::S(&"n".repeat(4000)))], 0);
        let l = Limits {
            max_metadata_bytes: 1000,
            ..Limits::default()
        };
        assert!(read_gguf_header(&mut Io::new(&b), b.len() as u64, &l).is_err());
    }

    #[test]
    fn display_text_is_cleaned_and_bad_alignment_reported() {
        let b = gguf(
            &[
                ("general.name", V::S("evil\u{202E}fdp.exe")),
                ("general.alignment", V::U32(48)),
            ],
            0,
        );
        let h = read(&b).unwrap();
        assert_eq!(
            h.metadata["general.name"],
            GgufMeta::Str {
                text: "evilfdp.exe".into(),
                changed: true
            }
        );
        assert!(h.findings.iter().any(|f| f.contains("alignment")));
        assert!(h.findings.iter().any(|f| f.contains("architecture")));
    }
}
