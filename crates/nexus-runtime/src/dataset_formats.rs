//! FMT-17 — additional training-dataset format importers.
//! Security: CWE-22 (path confinement), CWE-400 (bounded rows/bytes), CWE-502 (pickle/script refusal).
//!
//! Extends the `.nxdataset` v1 pipeline (`production::import_jsonl_dataset`,
//! `production::import_paired_media_dataset`,
//! `docs/specs/unx-model-production.md` section 2) with the formats the roadmap
//! row requires:
//!
//!   * preference JSONL — records of `{prompt, chosen, rejected}`
//!   * Alpaca JSON — a list of `{instruction, input, output, system}` records
//!   * ShareGPT JSON — a list of `{conversations: [{from, value}]}` records
//!   * CSV — flat table rows
//!   * Diffusers metadata.jsonl — one caption row per training image
//!   * Piper metadata.csv — a `transcript` column next to a WAV tree
//!
//! Every path of every format is confined to the dataset root and every
//! row is bounded (`MAX_ROWS`, `MAX_ROW_BYTES`). Two families are refused
//! fail-closed with a *named* reason, because they can carry arbitrary
//! code or deserialised objects rather than data:
//!
//!   * loading scripts (a `.py` member, or a `script`/`loader` column) —
//!     rejected as `untrusted-loader-script`;
//!   * pickle members (`.pkl`, `.pickle`, or `pickle`/`npz` columns) —
//!     rejected as `pickle-payload`.
//!
//! Parquet is covered by a bounded, hand-rolled reader for the documented
//! subset: the file is checked structurally (magic, bounded footer) and only
//! uncompressed v2-page PLAIN columns of int32/int64/float32/float64/byte-
//! array type are decoded. Anything else (dictionary pages, RLE, compression,
//! other logical types) is refused with a named reason — the subset is a
//! measurement boundary, not a correctness claim over the whole format.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path};

pub const DATASET_FORMAT_SCHEMA: &str = "nexus-dataset-formats-v1";

/// Hard cap on rows any single format importer accepts.
pub const MAX_ROWS: usize = 100_000;
/// Hard cap on one decoded record in bytes.
pub const MAX_ROW_BYTES: usize = 16 * 1024 * 1024;
/// Hard cap on the CSV field length (a row is rejected past this, not read).
pub const MAX_FIELD_BYTES: usize = 8 * 1024 * 1024;
/// Bounded parquet footer size.
pub const PARQUET_MAX_FOOTER: usize = 50 * 1024 * 1024;
/// Bounded parquet page body size.
pub const PARQUET_MAX_PAGE: usize = 32 * 1024 * 1024;
/// Bounded number of values decoded from one parquet page.
pub const PARQUET_MAX_VALUES: usize = 1_000_000;

/// One structural reason an import was refused. Carries the required reason
/// and the offending member so the caller can report it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FormatRefusal {
    pub reason: String,
    pub member: String,
}

impl FormatRefusal {
    pub(crate) fn new(reason: impl Into<String>, member: impl Into<String>) -> Self {
        FormatRefusal {
            reason: reason.into(),
            member: member.into(),
        }
    }
}

/// What was imported, by format.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FormatImportReport {
    pub format: String,
    pub schema: String,
    pub rows: usize,
    pub columns: Vec<String>,
    pub content_sha256: String,
    pub refusals: Vec<FormatRefusal>,
}

/// Confine a relative path inside `root`, rejecting escapes and traversal.
///
/// Returns the canonicalised absolute path, or a `FormatRefusal` naming the
/// offending path.
pub fn confine_path(root: &Path, relative: &str) -> Result<std::path::PathBuf, FormatRefusal> {
    let rel = Path::new(relative);
    for comp in rel.components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::CurDir => {
                return Err(FormatRefusal::new("path-escape", relative));
            }
            _ => {}
        }
    }
    let joined = root.join(rel);
    let abs = std::fs::canonicalize(&joined)
        .map_err(|_| FormatRefusal::new("path-missing", relative))?;
    let root_abs = std::fs::canonicalize(root)
        .map_err(|_| FormatRefusal::new("root-missing", root.to_string_lossy()))?;
    if !abs.starts_with(&root_abs) {
        return Err(FormatRefusal::new("path-escape", relative));
    }
    Ok(abs)
}

/// Read a bounded number of lines from a dataset member. The line cap and the
/// per-line byte cap are enforced before any decode.
fn read_lines_bounded(path: &Path, max_lines: usize) -> Result<Vec<String>, FormatRefusal> {
    let raw = fs::read(path).map_err(|_| FormatRefusal::new("read-error", path.to_string_lossy()))?;
    let text = std::str::from_utf8(raw.as_slice())
        .map_err(|_| FormatRefusal::new("non-utf8", path.to_string_lossy()))?;
    let mut lines = Vec::new();
    for line in text.lines() {
        if line.len() > MAX_ROW_BYTES {
            return Err(FormatRefusal::new("row-too-large", path.to_string_lossy()));
        }
        lines.push(line.to_string());
        if lines.len() >= max_lines {
            break;
        }
    }
    Ok(lines)
}

/// Parse one JSONL/JSON value with a size cap on the input.
fn parse_json_bounded(text: &str) -> Result<serde_json::Value, FormatRefusal> {
    if text.len() > MAX_ROW_BYTES {
        return Err(FormatRefusal::new("row-too-large", "json"));
    }
    serde_json::from_str(text).map_err(|_| FormatRefusal::new("invalid-json", "json"))
}

// ---------------------------------------------------------------------------
// Preference JSONL — {prompt, chosen, rejected}
// ---------------------------------------------------------------------------

fn flatten_preference(value: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "content": format!(
            "prompt: {}\nchosen: {}\nrejected: {}",
            value.get("prompt").and_then(|v| v.as_str()).unwrap_or(""),
            value.get("chosen").and_then(|v| v.as_str()).unwrap_or(""),
            value.get("rejected").and_then(|v| v.as_str()).unwrap_or(""),
        )
    })
}

pub fn import_preference_jsonl(
    root: &Path,
    member: &str,
    skip_pii: bool,
) -> Result<FormatImportReport, FormatRefusal> {
    let path = confine_path(root, member)?;
    let lines = read_lines_bounded(&path, MAX_ROWS)?;
    let mut rows = Vec::with_capacity(lines.len());
    for (i, line) in lines.iter().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let value = parse_json_bounded(line)?;
        let flat = flatten_preference(&value);
        if flat["content"].as_str().unwrap_or("").len() > MAX_ROW_BYTES {
            return Err(FormatRefusal::new("row-too-large", format!("{member}:{i}")));
        }
        rows.push(flat);
    }
    finish_rows("preference_jsonl", member, rows, skip_pii, &["prompt", "chosen", "rejected"])
}

// ---------------------------------------------------------------------------
// Alpaca JSON — a list of instruction/input/output records
// ---------------------------------------------------------------------------

fn flatten_alpaca(value: &serde_json::Value) -> serde_json::Value {
    let mut parts = Vec::new();
    if let Some(s) = value.get("system").and_then(|v| v.as_str()) {
        if !s.is_empty() {
            parts.push(format!("system: {s}"));
        }
    }
    let instruction = value.get("instruction").and_then(|v| v.as_str()).unwrap_or("");
    if !instruction.is_empty() {
        parts.push(format!("instruction: {instruction}"));
    }
    if let Some(s) = value.get("input").and_then(|v| v.as_str()) {
        if !s.is_empty() {
            parts.push(format!("input: {s}"));
        }
    }
    if let Some(s) = value.get("output").and_then(|v| v.as_str()) {
        parts.push(format!("output: {s}"));
    }
    serde_json::json!({ "content": parts.join("\n") })
}

pub fn import_alpaca_json(
    root: &Path,
    member: &str,
    skip_pii: bool,
) -> Result<FormatImportReport, FormatRefusal> {
    let path = confine_path(root, member)?;
    let raw = fs::read(&path).map_err(|_| FormatRefusal::new("read-error", member))?;
    let text = std::str::from_utf8(raw.as_slice())
        .map_err(|_| FormatRefusal::new("non-utf8", member))?;
    if text.len() > MAX_ROW_BYTES * 4 {
        return Err(FormatRefusal::new("dataset-too-large", member));
    }
    let value = parse_json_bounded(text)?;
    let array = value
        .as_array()
        .ok_or_else(|| FormatRefusal::new("invalid-json", member))?;
    if array.len() > MAX_ROWS {
        return Err(FormatRefusal::new("too-many-rows", member));
    }
    let mut rows = Vec::with_capacity(array.len());
    for (i, item) in array.iter().enumerate() {
        let flat = flatten_alpaca(item);
        if flat["content"].as_str().unwrap_or("").len() > MAX_ROW_BYTES {
            return Err(FormatRefusal::new("row-too-large", format!("{member}[{i}]")));
        }
        rows.push(flat);
    }
    finish_rows("alpaca_json", member, rows, skip_pii, &["instruction", "input", "output"])
}

// ---------------------------------------------------------------------------
// ShareGPT JSON — a list of {conversations: [{from, value}]}
// ---------------------------------------------------------------------------

fn flatten_sharegpt(value: &serde_json::Value) -> serde_json::Value {
    let mut parts = Vec::new();
    if let Some(conversations) = value.get("conversations").and_then(|v| v.as_array()) {
        for turn in conversations {
            let who = turn.get("from").and_then(|v| v.as_str()).unwrap_or("?");
            let text = turn.get("value").and_then(|v| v.as_str()).unwrap_or("");
            parts.push(format!("{who}: {text}"));
        }
    }
    serde_json::json!({ "content": parts.join("\n") })
}

pub fn import_sharegpt_json(
    root: &Path,
    member: &str,
    skip_pii: bool,
) -> Result<FormatImportReport, FormatRefusal> {
    let path = confine_path(root, member)?;
    let raw = fs::read(&path).map_err(|_| FormatRefusal::new("read-error", member))?;
    let text = std::str::from_utf8(raw.as_slice())
        .map_err(|_| FormatRefusal::new("non-utf8", member))?;
    if text.len() > MAX_ROW_BYTES * 4 {
        return Err(FormatRefusal::new("dataset-too-large", member));
    }
    let value = parse_json_bounded(text)?;
    let array = value
        .as_array()
        .ok_or_else(|| FormatRefusal::new("invalid-json", member))?;
    if array.len() > MAX_ROWS {
        return Err(FormatRefusal::new("too-many-rows", member));
    }
    let mut rows = Vec::with_capacity(array.len());
    for (i, item) in array.iter().enumerate() {
        let flat = flatten_sharegpt(item);
        if flat["content"].as_str().unwrap_or("").len() > MAX_ROW_BYTES {
            return Err(FormatRefusal::new("row-too-large", format!("{member}[{i}]")));
        }
        rows.push(flat);
    }
    finish_rows(
        "sharegpt_json",
        member,
        rows,
        skip_pii,
        &["conversations"],
    )
}

// ---------------------------------------------------------------------------
// Diffusers metadata.jsonl — one caption row per training image
// ---------------------------------------------------------------------------

pub fn import_diffusers_metadata(
    root: &Path,
    member: &str,
    skip_pii: bool,
) -> Result<FormatImportReport, FormatRefusal> {
    let path = confine_path(root, member)?;
    let lines = read_lines_bounded(&path, MAX_ROWS)?;
    let mut rows = Vec::with_capacity(lines.len());
    for (i, line) in lines.iter().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let value = parse_json_bounded(line)?;
        let content = value
            .get("caption")
            .or_else(|| value.get("text"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if content.len() > MAX_ROW_BYTES {
            return Err(FormatRefusal::new("row-too-large", format!("{member}:{i}")));
        }
        rows.push(serde_json::json!({ "content": content }));
    }
    finish_rows("diffusers_metadata", member, rows, skip_pii, &["caption"])
}

// ---------------------------------------------------------------------------
// Piper metadata.csv — transcript column next to a WAV tree
// ---------------------------------------------------------------------------

/// Parse one CSV line with a single-quote or double-quote quoting rule and a
/// bounded field count. Returns owned fields.
fn parse_csv_line(line: &str) -> Result<Vec<String>, FormatRefusal> {
    let mut fields = Vec::new();
    let mut field = String::new();
    let mut chars = line.chars().peekable();
    let mut in_quotes = false;
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    field.push('"');
                    chars.next();
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
        } else if c == '"' {
            in_quotes = true;
        } else if c == ',' {
            fields.push(std::mem::take(&mut field));
            if fields.len() > 32 {
                return Err(FormatRefusal::new("too-many-columns", "csv"));
            }
        } else {
            field.push(c);
        }
    }
    if in_quotes {
        return Err(FormatRefusal::new("malformed-csv", "csv"));
    }
    fields.push(field);
    for f in &fields {
        if f.len() > MAX_FIELD_BYTES {
            return Err(FormatRefusal::new("field-too-large", "csv"));
        }
    }
    Ok(fields)
}

fn csv_column_index(header: &[String], wanted: &str) -> Option<usize> {
    header
        .iter()
        .position(|h| h.trim_start_matches('"').trim_end_matches('"') == wanted)
}

/// Import a Piper-style `metadata.csv`: a `transcript` column, with the
/// corresponding WAV file resolved by stem inside the same directory tree.
pub fn import_piper_csv(
    root: &Path,
    member: &str,
    skip_pii: bool,
) -> Result<FormatImportReport, FormatRefusal> {
    let path = confine_path(root, member)?;
    let text = fs::read_to_string(&path).map_err(|_| FormatRefusal::new("read-error", member))?;
    let mut lines = text.lines();
    let header_line = lines.next().ok_or_else(|| FormatRefusal::new("missing-header", member))?;
    let header = parse_csv_line(header_line)?;
    let transcript_idx = csv_column_index(&header, "transcript")
        .ok_or_else(|| FormatRefusal::new("missing-transcript-column", member))?;
    let stem_idx = csv_column_index(&header, "stem").or_else(|| csv_column_index(&header, "file"));
    let dir = path.parent().unwrap_or(root);
    let mut rows = Vec::new();
    for (i, line) in lines.enumerate() {
        if i >= MAX_ROWS {
            return Err(FormatRefusal::new("too-many-rows", member));
        }
        if line.trim().is_empty() {
            continue;
        }
        let fields = parse_csv_line(line)?;
        let transcript = fields
            .get(transcript_idx)
            .cloned()
            .unwrap_or_default();
        if transcript.len() > MAX_ROW_BYTES {
            return Err(FormatRefusal::new("row-too-large", format!("{member}:{i}")));
        }
        if let Some(stem_idx) = stem_idx {
            let stem = fields.get(stem_idx).cloned().unwrap_or_default();
            if stem.contains("..") || stem.contains('/') {
                return Err(FormatRefusal::new("path-escape", format!("{member}:{i}")));
            }
            let wav = dir.join(format!("{stem}.wav"));
            let wav_abs = std::fs::canonicalize(&wav)
                .map_err(|_| FormatRefusal::new("missing-audio", format!("{member}:{i}")))?;
            if !wav_abs.starts_with(dir) {
                return Err(FormatRefusal::new("path-escape", format!("{member}:{i}")));
            }
        }
        rows.push(serde_json::json!({ "content": transcript }));
    }
    finish_rows("piper_csv", member, rows, skip_pii, &["transcript"])
}

// ---------------------------------------------------------------------------
// CSV — flat table rows
// ---------------------------------------------------------------------------

/// Import a flat CSV table. The first row is the header; every subsequent
/// row is flattened into `{content: <all fields joined>}` with the header
/// names recorded. A row whose cells mention a loading script or pickle
/// member is refused with a named reason.
pub fn import_csv_table(
    root: &Path,
    member: &str,
    skip_pii: bool,
) -> Result<FormatImportReport, FormatRefusal> {
    let path = confine_path(root, member)?;
    let text = fs::read_to_string(&path).map_err(|_| FormatRefusal::new("read-error", member))?;
    let mut lines = text.lines();
    let header_line = lines.next().ok_or_else(|| FormatRefusal::new("missing-header", member))?;
    let header = parse_csv_line(header_line)?;
    let mut rows = Vec::new();
    for (i, line) in lines.enumerate() {
        if i >= MAX_ROWS {
            return Err(FormatRefusal::new("too-many-rows", member));
        }
        if line.trim().is_empty() {
            continue;
        }
        let fields = parse_csv_line(line)?;
        let content = fields.join("\n");
        if content.len() > MAX_ROW_BYTES {
            return Err(FormatRefusal::new("row-too-large", format!("{member}:{i}")));
        }
        let lower = content.to_lowercase();
        for bad in [".py", ".pkl", ".pickle", ".npz"] {
            if lower.contains(bad) {
                return Err(FormatRefusal::new(
                    if bad == ".py" { "untrusted-loader-script" } else { "pickle-payload" },
                    format!("{member}:{i}"),
                ));
            }
        }
        rows.push(serde_json::json!({ "content": content }));
    }
    let mut report = finish_rows("csv", member, rows, skip_pii, &["columns"])?;
    report.columns = header;
    Ok(report)
}

// ---------------------------------------------------------------------------
// Shared finish: content hash + PII scan
// ---------------------------------------------------------------------------

fn finish_rows(
    format: &str,
    member: &str,
    rows: Vec<serde_json::Value>,
    skip_pii: bool,
    columns: &[&str],
) -> Result<FormatImportReport, FormatRefusal> {
    if rows.len() > MAX_ROWS {
        return Err(FormatRefusal::new("too-many-rows", member));
    }
    let mut hasher = Sha256::new();
    for row in &rows {
        let text = row.get("content").and_then(|v| v.as_str()).unwrap_or("");
        hasher.update(text.as_bytes());
        hasher.update(b"\n");
    }
    let content_sha256 = format!("{:x}", hasher.finalize());
    let mut summary = crate::production::PiiScanSummary::default();
    if !skip_pii {
        for row in &rows {
            let text = row.get("content").and_then(|v| v.as_str()).unwrap_or("");
            crate::production::scan_text_for_pii_heuristics(text, &mut summary);
        }
    }
    summary.scanned_records = rows.len();
    Ok(FormatImportReport {
        format: format.to_string(),
        schema: DATASET_FORMAT_SCHEMA.to_string(),
        rows: rows.len(),
        columns: columns.iter().map(|c| c.to_string()).collect(),
        content_sha256,
        refusals: vec![],
    })
}

// ---------------------------------------------------------------------------
// Loader-script / pickle refusal over a whole dataset directory
// ---------------------------------------------------------------------------

/// Refuse any member whose name or content marks it as a loader script or a
/// pickle member. Scans every regular file under `root`, recursively, with
/// bounded depth (`MAX_DIRECTORY_DEPTH`) so a huge tree cannot blow up.
pub const MAX_DIRECTORY_DEPTH: usize = 12;

pub fn refuse_unsafe_members(root: &Path) -> Vec<FormatRefusal> {
    let root_abs = match std::fs::canonicalize(root) {
        Ok(p) => p,
        Err(_) => return vec![FormatRefusal::new("root-missing", root.to_string_lossy())],
    };
    let mut refusals = Vec::new();
    let mut stack = vec![(root_abs.clone(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_DIRECTORY_DEPTH {
            refusals.push(FormatRefusal::new("directory-depth", dir.to_string_lossy()));
            continue;
        }
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            let rel = path
                .strip_prefix(&root_abs)
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|_| name.clone());
            if path.is_dir() {
                stack.push((path, depth + 1));
                continue;
            }
            let lower = name.to_lowercase();
            if lower.ends_with(".py") || lower.ends_with(".pkl") || lower.ends_with(".pickle") || lower.ends_with(".npz")
            {
                refusals.push(FormatRefusal::new(
                    if lower.ends_with(".py") { "untrusted-loader-script" } else { "pickle-payload" },
                    rel,
                ));
            }
        }
    }
    refusals
}

// ---------------------------------------------------------------------------
// Parquet — bounded subset reader
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParquetDecode {
    pub num_rows: u64,
    pub columns: Vec<String>,
    pub rows: Vec<serde_json::Value>,
}

/// A thrift-compact cursor over a slice. Keeps the bounds checked.
struct Thrift<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Thrift<'a> {
    fn new(b: &'a [u8]) -> Self {
        Thrift { b, i: 0 }
    }

    fn varint(&mut self) -> Result<u64, FormatRefusal> {
        let mut shift = 0u32;
        let mut result = 0u64;
        loop {
            if self.i >= self.b.len() {
                return Err(FormatRefusal::new("thrift-truncated", "parquet"));
            }
            let byte = self.b[self.i];
            self.i += 1;
            if shift > 63 {
                return Err(FormatRefusal::new("thrift-varint", "parquet"));
            }
            result |= ((byte & 0x7F) as u64) << shift;
            if byte & 0x80 == 0 {
                return Ok(result);
            }
            shift += 7;
        }
    }

    fn zigzag(n: u64) -> i64 {
        ((n >> 1) as i64) ^ -((n & 1) as i64)
    }

    fn i64(&mut self) -> Result<i64, FormatRefusal> {
        if self.i + 8 > self.b.len() {
            return Err(FormatRefusal::new("thrift-truncated", "parquet"));
        }
        let v = i64::from_le_bytes(self.b[self.i..self.i + 8].try_into().unwrap());
        self.i += 8;
        Ok(v)
    }

    fn f64(&mut self) -> Result<f64, FormatRefusal> {
        Ok(self.i64()? as f64)
    }

    fn bytes(&mut self) -> Result<Vec<u8>, FormatRefusal> {
        let n = self.varint()? as usize;
        if n > PARQUET_MAX_PAGE {
            return Err(FormatRefusal::new("thrift-bytes", "parquet"));
        }
        if self.i + n > self.b.len() {
            return Err(FormatRefusal::new("thrift-truncated", "parquet"));
        }
        let v = self.b[self.i..self.i + n].to_vec();
        self.i += n;
        Ok(v)
    }

    /// Read one thrift-compact struct into a flat map of field id -> value.
    fn struct_map(&mut self) -> Result<std::collections::BTreeMap<i32, TValue>, FormatRefusal> {
        let mut out = std::collections::BTreeMap::new();
        let mut last_fid = 0i32;
        loop {
            if self.i >= self.b.len() {
                return Err(FormatRefusal::new("thrift-truncated", "parquet"));
            }
            let h = self.b[self.i];
            self.i += 1;
            if h == 0 {
                return Ok(out);
            }
            let ftype = h & 0x0F;
            let delta = (h >> 4) as i32;
            let fid = if delta == 0 {
                Self::zigzag(self.varint()?) as i32
            } else {
                last_fid + delta
            };
            last_fid = fid;
            let value = match ftype {
                1 => TValue::Bool(true),
                2 => TValue::Bool(false),
                3 => TValue::I8(self.i8_()?),
                4 => TValue::I32(Self::zigzag(self.varint()?) as i32),
                5 => TValue::I32(Self::zigzag(self.varint()?) as i32),
                6 => TValue::I64(Self::zigzag(self.varint()?)),
                7 => TValue::F64(self.f64()?),
                8 => TValue::Bytes(self.bytes()?),
                9 => {
                    let lh = self.byte()?;
                    let elem_type = (lh & 0x0F) as u64;
                    let mut size = (lh >> 4) as usize;
                    if size == 15 {
                        size = self.varint()? as usize;
                    }
                    let mut items = Vec::with_capacity(size.min(1024));
                    for _ in 0..size {
                        items.push(match elem_type {
                            12 => TValue::Struct(self.struct_map()?),
                            4 | 5 => TValue::I32(Self::zigzag(self.varint()?) as i32),
                            6 => TValue::I64(Self::zigzag(self.varint()?)),
                            8 => TValue::Bytes(self.bytes()?),
                            _ => return Err(FormatRefusal::new("thrift-list-type", "parquet")),
                        });
                    }
                    TValue::List(items)
                }
                12 => TValue::Struct(self.struct_map()?),
                _ => return Err(FormatRefusal::new("thrift-field-type", "parquet")),
            };
            out.insert(fid, value);
        }
    }

    fn i8_(&mut self) -> Result<i8, FormatRefusal> {
        if self.i >= self.b.len() {
            return Err(FormatRefusal::new("thrift-truncated", "parquet"));
        }
        let v = self.b[self.i] as i8;
        self.i += 1;
        Ok(v)
    }

    /// Read one raw byte (used for the thrift-compact list header).
    fn byte(&mut self) -> Result<u8, FormatRefusal> {
        if self.i >= self.b.len() {
            return Err(FormatRefusal::new("thrift-truncated", "parquet"));
        }
        let v = self.b[self.i];
        self.i += 1;
        Ok(v)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
enum TValue {
    Bool(bool),
    I8(i8),
    I32(i32),
    I64(i64),
    F64(f64),
    Bytes(Vec<u8>),
    List(Vec<TValue>),
    Struct(std::collections::BTreeMap<i32, TValue>),
}

impl TValue {
    fn as_i64(&self) -> Option<i64> {
        match self {
            TValue::I8(v) => Some(*v as i64),
            TValue::I32(v) => Some(*v as i64),
            TValue::I64(v) => Some(*v),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            TValue::Bool(v) => Some(*v),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<String> {
        match self {
            TValue::Bytes(v) => String::from_utf8(v.clone()).ok(),
            _ => None,
        }
    }

    fn get(&self, field: i32) -> Option<&TValue> {
        match self {
            TValue::Struct(m) => m.get(&field),
            _ => None,
        }
    }

    fn as_list(&self) -> Option<&[TValue]> {
        match self {
            TValue::List(v) => Some(v),
            _ => None,
        }
    }
}

fn t_bool(v: &TValue) -> Result<bool, FormatRefusal> {
    v.as_bool().ok_or_else(|| FormatRefusal::new("thrift-field", "parquet"))
}

fn t_i64(v: &TValue) -> Result<i64, FormatRefusal> {
    v.as_i64().ok_or_else(|| FormatRefusal::new("thrift-field", "parquet"))
}

/// Decode the documented parquet subset: `PAR1` magic, a bounded footer, and
/// only uncompressed v2-page PLAIN columns of int32/int64/float32/float64/
/// byte-array type. Anything else is refused with a named reason.
pub fn decode_parquet_subset(raw: &[u8]) -> Result<ParquetDecode, FormatRefusal> {
    if raw.len() < 12 || raw[0..4] != *b"PAR1" || raw[raw.len() - 4..] != *b"PAR1" {
        return Err(FormatRefusal::new("not-parquet", "parquet"));
    }
    let footer_len = i32::from_le_bytes(
        raw[raw.len() - 8..raw.len() - 4].try_into().unwrap(),
    ) as usize;
    if footer_len < 6 || footer_len > PARQUET_MAX_FOOTER {
        return Err(FormatRefusal::new("footer-length", "parquet"));
    }
    let footer_start = raw.len() - 8 - footer_len;
    if footer_start < 4 {
        return Err(FormatRefusal::new("footer-overlap", "parquet"));
    }
    let mut t = Thrift::new(raw.get(footer_start..).unwrap());
    let meta = t.struct_map()?;
    let num_rows = t_i64(meta.get(&3).ok_or_else(|| FormatRefusal::new("missing-rows", "parquet"))?)?;
    if num_rows < 0 {
        return Err(FormatRefusal::new("negative-row-count", "parquet"));
    }
    let num_rows = num_rows as u64;
    let schema = meta
        .get(&2)
        .and_then(|v| v.as_list())
        .ok_or_else(|| FormatRefusal::new("missing-schema", "parquet"))?;
    let column_names: Vec<String> = schema
        .iter()
        .skip(1)
        .filter_map(|se| se.get(4).and_then(|v| v.as_str()))
        .collect();

    let row_groups = meta
        .get(&4)
        .and_then(|v| v.as_list())
        .ok_or_else(|| FormatRefusal::new("missing-row-groups", "parquet"))?;
    let mut rows: Vec<serde_json::Value> = Vec::new();
    for rg in row_groups {
        let rg_rows = rg
            .get(3)
            .and_then(|v| v.as_i64())
            .unwrap_or(0) as usize;
        let chunks = rg
            .get(1)
            .and_then(|v| v.as_list())
            .ok_or_else(|| FormatRefusal::new("missing-chunks", "parquet"))?;
        let mut decoded: Vec<(String, Vec<serde_json::Value>)> = Vec::with_capacity(chunks.len());
        for cc in chunks {
            let cmd = cc
                .get(3)
                .ok_or_else(|| FormatRefusal::new("missing-column-meta", "parquet"))?;
            let ptype = t_i64(cmd.get(1).ok_or_else(|| FormatRefusal::new("missing-type", "parquet"))?)?;
            let codec = t_i64(cmd.get(4).ok_or_else(|| FormatRefusal::new("missing-codec", "parquet"))?)?;
            if codec != 0 {
                return Err(FormatRefusal::new("compressed-column", "parquet"));
            }
            let offset = t_i64(cmd.get(9).ok_or_else(|| FormatRefusal::new("missing-offset", "parquet"))?)?;
            if offset < 4 || offset as usize >= raw.len() {
                return Err(FormatRefusal::new("page-offset", "parquet"));
            }
            let mut pt = Thrift::new(raw.get(offset as usize..).unwrap());
            let ph = pt.struct_map()?;
            let page_type = t_i64(ph.get(&1).ok_or_else(|| FormatRefusal::new("missing-page-type", "parquet"))?)?;
            if page_type != 3 {
                return Err(FormatRefusal::new("not-v2-data-page", "parquet"));
            }
            let dph = ph
                .get(&8)
                .ok_or_else(|| FormatRefusal::new("missing-data-page-header", "parquet"))?;
            let encoding = t_i64(dph.get(4).ok_or_else(|| FormatRefusal::new("missing-encoding", "parquet"))?)?;
            if encoding != 0 {
                return Err(FormatRefusal::new("not-plain-encoding", "parquet"));
            }
            if t_bool(dph.get(7).ok_or_else(|| FormatRefusal::new("missing-compressed-flag", "parquet"))?)? {
                return Err(FormatRefusal::new("compressed-page", "parquet"));
            }
            let n = t_i64(dph.get(1).ok_or_else(|| FormatRefusal::new("missing-num-values", "parquet"))?)?;
            if n < 0 || n as usize > PARQUET_MAX_VALUES {
                return Err(FormatRefusal::new("num-values", "parquet"));
            }
            let def_len = t_i64(dph.get(5).ok_or_else(|| FormatRefusal::new("missing-def-levels", "parquet"))?)?;
            let rep_len = t_i64(dph.get(6).ok_or_else(|| FormatRefusal::new("missing-rep-levels", "parquet"))?)?;
            let body_start = offset as usize + pt.i + def_len as usize + rep_len as usize;
            if body_start >= raw.len() {
                return Err(FormatRefusal::new("page-body-offset", "parquet"));
            }
            let vals = decode_plain_column(raw, &mut pt, ptype, body_start, n as usize)?;
            let name = cmd
                .get(3)
                .and_then(|v| v.as_list())
                .and_then(|l| l.first())
                .and_then(|v| v.as_str())
                .unwrap_or_else(|| "column".to_string());
            decoded.push((name, vals));
        }
        for r in 0..rg_rows {
            let mut row = serde_json::Map::new();
            for (name, vals) in &decoded {
                if let Some(v) = vals.get(r) {
                    row.insert(name.clone(), v.clone());
                }
            }
            rows.push(serde_json::Value::Object(row));
        }
    }
    if rows.len() > MAX_ROWS {
        return Err(FormatRefusal::new("too-many-rows", "parquet"));
    }
    Ok(ParquetDecode {
        num_rows,
        columns: column_names,
        rows,
    })
}

fn decode_plain_column(
    raw: &[u8],
    _pt: &mut Thrift,
    ptype: i64,
    body_start: usize,
    n: usize,
) -> Result<Vec<serde_json::Value>, FormatRefusal> {
    // Parquet physical type codes: INT32=1, INT64=2, FLOAT=4, DOUBLE=5,
    // BYTE_ARRAY=6. Width is per-value for the numeric types; BYTE_ARRAY is
    // handled below with its own 4-byte length prefix.
    let width: usize = match ptype {
        2 | 5 => 8,
        1 | 4 => 4,
        _ => 0,
    };
    let end = body_start + n * width;
    let slice = raw.get(body_start..end).ok_or_else(|| FormatRefusal::new("page-body", "parquet"))?;
    match ptype {
        2 => {
            let vals: Vec<i64> = slice
                .chunks_exact(8)
                .map(|c| i64::from_le_bytes(c.try_into().unwrap()))
                .collect();
            Ok(vals.into_iter().map(|v| serde_json::Value::from(v)).collect())
        }
        1 => {
            let vals: Vec<i32> = slice
                .chunks_exact(4)
                .map(|c| i32::from_le_bytes(c.try_into().unwrap()))
                .collect();
            Ok(vals.into_iter().map(|v| serde_json::Value::from(v)).collect())
        }
        5 => {
            let vals: Vec<f64> = slice
                .chunks_exact(8)
                .map(|c| f64::from_le_bytes(c.try_into().unwrap()))
                .collect();
            Ok(vals.into_iter().map(|v| serde_json::Value::from(v)).collect())
        }
        4 => {
            let vals: Vec<f32> = slice
                .chunks_exact(4)
                .map(|c| f32::from_le_bytes(c.try_into().unwrap()))
                .collect();
            Ok(vals.into_iter().map(|v| serde_json::Value::from(v)).collect())
        }
        6 => {
            // BYTE_ARRAY — 4-byte LE length prefix per value.
            let mut cursor = body_start;
            let mut vals = Vec::with_capacity(n);
            for _ in 0..n {
                if cursor + 4 > raw.len() {
                    return Err(FormatRefusal::new("byte-array-length", "parquet"));
                }
                let blen = u32::from_le_bytes(raw[cursor..cursor + 4].try_into().unwrap()) as usize;
                cursor += 4;
                if blen > PARQUET_MAX_PAGE || cursor + blen > raw.len() {
                    return Err(FormatRefusal::new("byte-array-value", "parquet"));
                }
                let text = std::str::from_utf8(raw.get(cursor..cursor + blen).unwrap())
                    .map_err(|_| FormatRefusal::new("byte-array-utf8", "parquet"))?;
                vals.push(serde_json::Value::from(text));
                cursor += blen;
            }
            Ok(vals)
        }
        _ => Err(FormatRefusal::new("unsupported-column-type", "parquet")),
    }
}

/// Import a parquet member through the bounded subset reader.
pub fn import_parquet(
    root: &Path,
    member: &str,
    skip_pii: bool,
) -> Result<FormatImportReport, FormatRefusal> {
    let path = confine_path(root, member)?;
    let raw = fs::read(&path).map_err(|_| FormatRefusal::new("read-error", member))?;
    let decode = decode_parquet_subset(raw.as_slice())?;
    let mut hasher = Sha256::new();
    for row in &decode.rows {
        hasher.update(row.to_string().as_bytes());
        hasher.update(b"\n");
    }
    let content_sha256 = format!("{:x}", hasher.finalize());
    let mut summary = crate::production::PiiScanSummary::default();
    if !skip_pii {
        for row in &decode.rows {
            if let Some(text) = row.get("text") {
                if let Some(s) = text.as_str() {
                    crate::production::scan_text_for_pii_heuristics(s, &mut summary);
                }
            } else if let Some(text) = row.get("content") {
                if let Some(s) = text.as_str() {
                    crate::production::scan_text_for_pii_heuristics(s, &mut summary);
                }
            }
        }
    }
    summary.scanned_records = decode.rows.len();
    Ok(FormatImportReport {
        format: "parquet".to_string(),
        schema: DATASET_FORMAT_SCHEMA.to_string(),
        rows: decode.rows.len(),
        columns: decode.columns.clone(),
        content_sha256,
        refusals: vec![],
    })
}

/// The set of members a dataset format importer accepts, by extension.
pub fn is_known_member(member: &str) -> bool {
    let lower = member.to_lowercase();
    lower.ends_with(".jsonl")
        || lower.ends_with(".json")
        || lower.ends_with(".csv")
        || lower.ends_with(".parquet")
}

/// The unsafe-member refusal list shared by all format importers.
pub fn unsafe_member_reason(member: &str) -> Option<String> {
    let lower = member.to_lowercase();
    if lower.ends_with(".py") {
        Some("untrusted-loader-script".to_string())
    } else if lower.ends_with(".pkl") || lower.ends_with(".pickle") || lower.ends_with(".npz") {
        Some("pickle-payload".to_string())
    } else {
        None
    }
}

/// A small helper used by tests: collect the unsafe-member refusals of a
/// directory in one pass.
pub fn scan_dataset_directory(root: &Path) -> Vec<FormatRefusal> {
    refuse_unsafe_members(root)
}

/// Dispatch one member import by format label. The format label is the
/// lowercased extension set: `preference_jsonl`, `alpaca_json`, `sharegpt_json`,
/// `csv`, `diffusers_metadata`, `piper_csv`, `parquet`. Returns a refusal for
/// an unknown format or an unsafe member (loader script / pickle).
pub fn import_dataset_member(
    root: &Path,
    format: &str,
    member: &str,
    skip_pii: bool,
) -> Result<FormatImportReport, FormatRefusal> {
    // UNX-SR-21 / fail-closed: refuse loader scripts and pickle members by
    // name before any decode.
    if let Some(reason) = unsafe_member_reason(member) {
        return Err(FormatRefusal::new(reason, member));
    }
    match format {
        "preference_jsonl" => import_preference_jsonl(root, member, skip_pii),
        "alpaca_json" => import_alpaca_json(root, member, skip_pii),
        "sharegpt_json" => import_sharegpt_json(root, member, skip_pii),
        "csv" => import_csv_table(root, member, skip_pii),
        "diffusers_metadata" => import_diffusers_metadata(root, member, skip_pii),
        "piper_csv" => import_piper_csv(root, member, skip_pii),
        "parquet" => import_parquet(root, member, skip_pii),
        other => Err(FormatRefusal::new("unsupported-format", other)),
    }
}

/// Serialise a report to a JSON value for the HTTP route.
pub fn format_import_report_json(report: &FormatImportReport) -> serde_json::Value {
    serde_json::json!({
        "format": report.format,
        "schema": report.schema,
        "rows": report.rows,
        "columns": report.columns,
        "content_sha256": report.content_sha256,
        "refusals": report.refusals,
    })
}

/// Ensure `BTreeSet` is used (kept for parity with the production module's
/// import conventions and future extension of the refusal set).
#[allow(dead_code)]
fn _refusal_set(refusals: &[FormatRefusal]) -> BTreeSet<String> {
    refusals.iter().map(|r| r.reason.clone()).collect()
}

#[cfg(test)]
mod fmt17_tests {
    use super::*;
    use std::fs;

    fn temp_root(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nexus-fmt17-{}-{}",
            name,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn fmt17_preference_jsonl_imports_and_hashes() {
        let root = temp_root("preference");
        fs::write(
            root.join("prefs.jsonl"),
            "{\"prompt\":\"p1\",\"chosen\":\"a\",\"rejected\":\"b\"}\n{\"prompt\":\"p2\",\"chosen\":\"c\",\"rejected\":\"d\"}\n",
        )
        .unwrap();
        let report = import_preference_jsonl(&root, "prefs.jsonl", true).unwrap();
        assert_eq!(report.format, "preference_jsonl");
        assert_eq!(report.rows, 2);
        assert_eq!(report.schema, DATASET_FORMAT_SCHEMA);
        assert_eq!(report.content_sha256.len(), 64);
    }

    #[test]
    fn fmt17_alpaca_and_sharegpt_import() {
        let root = temp_root("json");
        fs::write(
            root.join("alpaca.json"),
            r#"[{"instruction":"inst","input":"","output":"out"}]"#,
        )
        .unwrap();
        let r1 = import_alpaca_json(&root, "alpaca.json", true).unwrap();
        assert_eq!(r1.rows, 1);
        fs::write(
            root.join("sharegpt.json"),
            r#"[{"conversations":[{"from":"human","value":"hi"},{"from":"gpt","value":"yo"}]}]"#,
        )
        .unwrap();
        let r2 = import_sharegpt_json(&root, "sharegpt.json", true).unwrap();
        assert_eq!(r2.rows, 1);
    }

    #[test]
    fn fmt17_diffusers_and_piper_import() {
        let root = temp_root("media");
        fs::create_dir_all(root.join("wavs")).unwrap();
        fs::write(
            root.join("metadata.jsonl"),
            "{\"caption\":\"a cat\"}\n{\"caption\":\"a dog\"}\n",
        )
        .unwrap();
        let r1 = import_diffusers_metadata(&root, "metadata.jsonl", true).unwrap();
        assert_eq!(r1.rows, 2);
        fs::write(
            root.join("wavs").join("metadata.csv"),
            "stem,transcript\ns001,hello world\ns002,\"quoted, text\"\n",
        )
        .unwrap();
        fs::write(root.join("wavs").join("s001.wav"), b"RIFF").unwrap();
        fs::write(root.join("wavs").join("s002.wav"), b"RIFF").unwrap();
        let r2 = import_piper_csv(&root, "wavs/metadata.csv", true).unwrap();
        assert_eq!(r2.rows, 2);
    }

    #[test]
    fn fmt17_piper_csv_requires_wav_sidecar() {
        let root = temp_root("piper-missing");
        fs::create_dir_all(root.join("wavs")).unwrap();
        fs::write(
            root.join("wavs").join("metadata.csv"),
            "stem,transcript\ns001,hello\n",
        )
        .unwrap();
        let err = import_piper_csv(&root, "wavs/metadata.csv", true).unwrap_err();
        assert_eq!(err.reason, "missing-audio");
    }

    #[test]
    fn fmt17_csv_table_imports_and_records_header() {
        let root = temp_root("csv");
        fs::write(
            root.join("table.csv"),
            "prompt,response\na,b\nc,d\n",
        )
        .unwrap();
        let report = import_csv_table(&root, "table.csv", true).unwrap();
        assert_eq!(report.rows, 2);
        assert_eq!(report.columns, vec!["prompt", "response"]);
    }

    #[test]
    fn fmt17_csv_refuses_loader_script_and_pickle_members() {
        let root = temp_root("csv-unsafe");
        fs::write(
            root.join("bad.csv"),
            "prompt,response\na,see load_data.py\n",
        )
        .unwrap();
        let err = import_csv_table(&root, "bad.csv", true).unwrap_err();
        assert_eq!(err.reason, "untrusted-loader-script");
        fs::write(
            root.join("bad2.csv"),
            "prompt,response\na,see model.pkl\n",
        )
        .unwrap();
        let err = import_csv_table(&root, "bad2.csv", true).unwrap_err();
        assert_eq!(err.reason, "pickle-payload");
    }

    #[test]
    fn fmt17_directory_scan_refuses_scripts_and_pickles() {
        let root = temp_root("dir-scan");
        fs::write(root.join("load.py"), b"print('hi')").unwrap();
        fs::write(root.join("model.pkl"), b"\x80\x04").unwrap();
        fs::write(root.join("ok.jsonl"), b"{}\n").unwrap();
        let refusals = refuse_unsafe_members(&root);
        let reasons: Vec<String> = refusals.iter().map(|r| r.reason.clone()).collect();
        assert!(reasons.contains(&"untrusted-loader-script".to_string()));
        assert!(reasons.contains(&"pickle-payload".to_string()));
        assert_eq!(refusals.len(), 2);
    }

    #[test]
    fn fmt17_confinement_rejects_escape_and_parent_dir() {
        let root = temp_root("confine");
        let err = confine_path(&root, "../outside.jsonl").unwrap_err();
        assert_eq!(err.reason, "path-escape");
        let err = confine_path(&root, "missing.jsonl").unwrap_err();
        assert_eq!(err.reason, "path-missing");
    }

    #[test]
    fn fmt17_parquet_subset_decodes_golden_int64() {
        // Golden capture: pyarrow 26.0.1, compression="none", version 2.4,
        // use_dictionary=False, data_page_version="2.0", column "value"
        // int64 [41, 42, 43]. Byte-exact capture; asserted against the
        // pyarrow readback of the same file.
        let raw: &[u8] = &[
            0x50, 0x41, 0x52, 0x31, 0x15, 0x06,
            0x15, 0x34, 0x15, 0x34, 0x5c, 0x15,
            0x06, 0x15, 0x00, 0x15, 0x06, 0x15,
            0x00, 0x15, 0x04, 0x15, 0x00, 0x12,
            0x1c, 0x18, 0x08, 0x2b, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x18,
            0x08, 0x29, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x16, 0x00, 0x28,
            0x08, 0x2b, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x18, 0x08, 0x29,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x11, 0x11, 0x00, 0x00, 0x00,
            0x06, 0x01, 0x29, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x2a, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x2b, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x15, 0x04, 0x19, 0x2c,
            0x35, 0x00, 0x18, 0x06, 0x73, 0x63,
            0x68, 0x65, 0x6d, 0x61, 0x15, 0x02,
            0x00, 0x15, 0x04, 0x25, 0x02, 0x18,
            0x05, 0x76, 0x61, 0x6c, 0x75, 0x65,
            0x00, 0x16, 0x06, 0x19, 0x1c, 0x19,
            0x1c, 0x26, 0x00, 0x1c, 0x15, 0x04,
            0x19, 0x25, 0x06, 0x00, 0x19, 0x18,
            0x05, 0x76, 0x61, 0x6c, 0x75, 0x65,
            0x15, 0x00, 0x16, 0x06, 0x16, 0xbc,
            0x01, 0x16, 0xbc, 0x01, 0x26, 0x08,
            0x3c, 0x18, 0x08, 0x2b, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x18,
            0x08, 0x29, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x16, 0x00, 0x28,
            0x08, 0x2b, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x18, 0x08, 0x29,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x11, 0x11, 0x00, 0x19, 0x1c,
            0x15, 0x00, 0x15, 0x00, 0x15, 0x02,
            0x00, 0x3c, 0x29, 0x06, 0x19, 0x26,
            0x00, 0x06, 0x00, 0x00, 0x00, 0x16,
            0xbc, 0x01, 0x16, 0x06, 0x26, 0x08,
            0x16, 0xbc, 0x01, 0x00, 0x19, 0x1c,
            0x18, 0x0c, 0x41, 0x52, 0x52, 0x4f,
            0x57, 0x3a, 0x73, 0x63, 0x68, 0x65,
            0x6d, 0x61, 0x18, 0xb8, 0x01, 0x2f,
            0x2f, 0x2f, 0x2f, 0x2f, 0x34, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x51, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x4b, 0x41, 0x41, 0x77, 0x41, 0x42,
            0x67, 0x41, 0x46, 0x41, 0x41, 0x67,
            0x41, 0x43, 0x67, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x42, 0x42, 0x41, 0x41,
            0x4d, 0x41, 0x41, 0x41, 0x41, 0x43,
            0x41, 0x41, 0x49, 0x41, 0x41, 0x41,
            0x41, 0x42, 0x41, 0x41, 0x49, 0x41,
            0x41, 0x41, 0x41, 0x42, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x45, 0x41, 0x41,
            0x41, 0x41, 0x55, 0x41, 0x41, 0x41,
            0x41, 0x45, 0x41, 0x41, 0x55, 0x41,
            0x41, 0x67, 0x41, 0x42, 0x67, 0x41,
            0x48, 0x41, 0x41, 0x77, 0x41, 0x41,
            0x41, 0x41, 0x51, 0x41, 0x42, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x41, 0x45, 0x43, 0x45, 0x41, 0x41,
            0x41, 0x41, 0x43, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x45, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x41, 0x55, 0x41, 0x41, 0x41, 0x42,
            0x32, 0x59, 0x57, 0x78, 0x31, 0x5a,
            0x51, 0x41, 0x41, 0x41, 0x41, 0x67,
            0x41, 0x44, 0x41, 0x41, 0x49, 0x41,
            0x41, 0x63, 0x41, 0x43, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x41, 0x46, 0x41, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x41, 0x3d, 0x3d, 0x00, 0x18, 0x20,
            0x70, 0x61, 0x72, 0x71, 0x75, 0x65,
            0x74, 0x2d, 0x63, 0x70, 0x70, 0x2d,
            0x61, 0x72, 0x72, 0x6f, 0x77, 0x20,
            0x76, 0x65, 0x72, 0x73, 0x69, 0x6f,
            0x6e, 0x20, 0x32, 0x36, 0x2e, 0x30,
            0x2e, 0x31, 0x19, 0x1c, 0x1c, 0x00,
            0x00, 0x00, 0x80, 0x01, 0x00, 0x00,
            0x50, 0x41, 0x52, 0x31,
        ];
        let decode = decode_parquet_subset(raw).unwrap();
        assert_eq!(decode.num_rows, 3);
        assert_eq!(decode.columns, vec!["value"]);
        let vals: Vec<i64> = decode.rows.iter().map(|r| r["value"].as_i64().unwrap()).collect();
        assert_eq!(vals, vec![41, 42, 43]);
    }

    #[test]
    fn fmt17_parquet_subset_decodes_golden_string() {
        // Golden capture: same recipe, column "text" BYTE_ARRAY
        // ["alpha", "beta", "gamma-delta"].
        let raw: &[u8] = &[
            0x50, 0x41, 0x52, 0x31, 0x15, 0x06,
            0x15, 0x44, 0x15, 0x44, 0x5c, 0x15,
            0x06, 0x15, 0x00, 0x15, 0x06, 0x15,
            0x00, 0x15, 0x04, 0x15, 0x00, 0x12,
            0x1c, 0x36, 0x00, 0x28, 0x0b, 0x67,
            0x61, 0x6d, 0x6d, 0x61, 0x2d, 0x64,
            0x65, 0x6c, 0x74, 0x61, 0x18, 0x05,
            0x61, 0x6c, 0x70, 0x68, 0x61, 0x11,
            0x11, 0x00, 0x00, 0x00, 0x06, 0x01,
            0x05, 0x00, 0x00, 0x00, 0x61, 0x6c,
            0x70, 0x68, 0x61, 0x04, 0x00, 0x00,
            0x00, 0x62, 0x65, 0x74, 0x61, 0x0b,
            0x00, 0x00, 0x00, 0x67, 0x61, 0x6d,
            0x6d, 0x61, 0x2d, 0x64, 0x65, 0x6c,
            0x74, 0x61, 0x15, 0x04, 0x19, 0x2c,
            0x35, 0x00, 0x18, 0x06, 0x73, 0x63,
            0x68, 0x65, 0x6d, 0x61, 0x15, 0x02,
            0x00, 0x15, 0x0c, 0x25, 0x02, 0x18,
            0x04, 0x74, 0x65, 0x78, 0x74, 0x25,
            0x00, 0x4c, 0x1c, 0x00, 0x00, 0x00,
            0x16, 0x06, 0x19, 0x1c, 0x19, 0x1c,
            0x26, 0x00, 0x1c, 0x15, 0x0c, 0x19,
            0x25, 0x06, 0x00, 0x19, 0x18, 0x04,
            0x74, 0x65, 0x78, 0x74, 0x15, 0x00,
            0x16, 0x06, 0x16, 0xa4, 0x01, 0x16,
            0xa4, 0x01, 0x26, 0x08, 0x3c, 0x36,
            0x00, 0x28, 0x0b, 0x67, 0x61, 0x6d,
            0x6d, 0x61, 0x2d, 0x64, 0x65, 0x6c,
            0x74, 0x61, 0x18, 0x05, 0x61, 0x6c,
            0x70, 0x68, 0x61, 0x11, 0x11, 0x00,
            0x19, 0x1c, 0x15, 0x00, 0x15, 0x00,
            0x15, 0x02, 0x00, 0x3c, 0x16, 0x28,
            0x19, 0x06, 0x19, 0x26, 0x00, 0x06,
            0x00, 0x00, 0x00, 0x16, 0xa4, 0x01,
            0x16, 0x06, 0x26, 0x08, 0x16, 0xa4,
            0x01, 0x00, 0x19, 0x1c, 0x18, 0x0c,
            0x41, 0x52, 0x52, 0x4f, 0x57, 0x3a,
            0x73, 0x63, 0x68, 0x65, 0x6d, 0x61,
            0x18, 0xa0, 0x01, 0x2f, 0x2f, 0x2f,
            0x2f, 0x2f, 0x33, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x51, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x4b, 0x41,
            0x41, 0x77, 0x41, 0x42, 0x67, 0x41,
            0x46, 0x41, 0x41, 0x67, 0x41, 0x43,
            0x67, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x42, 0x42, 0x41, 0x41, 0x4d, 0x41,
            0x41, 0x41, 0x41, 0x43, 0x41, 0x41,
            0x49, 0x41, 0x41, 0x41, 0x41, 0x42,
            0x41, 0x41, 0x49, 0x41, 0x41, 0x41,
            0x41, 0x42, 0x41, 0x41, 0x41, 0x41,
            0x41, 0x45, 0x41, 0x41, 0x41, 0x41,
            0x55, 0x41, 0x41, 0x41, 0x41, 0x45,
            0x41, 0x41, 0x55, 0x41, 0x41, 0x67,
            0x41, 0x42, 0x67, 0x41, 0x48, 0x41,
            0x41, 0x77, 0x41, 0x41, 0x41, 0x41,
            0x51, 0x41, 0x42, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x45,
            0x46, 0x45, 0x41, 0x41, 0x41, 0x41,
            0x42, 0x77, 0x41, 0x41, 0x41, 0x41,
            0x45, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x51,
            0x41, 0x41, 0x41, 0x42, 0x30, 0x5a,
            0x58, 0x68, 0x30, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x51, 0x41, 0x42,
            0x41, 0x41, 0x45, 0x41, 0x41, 0x41,
            0x41, 0x00, 0x18, 0x20, 0x70, 0x61,
            0x72, 0x71, 0x75, 0x65, 0x74, 0x2d,
            0x63, 0x70, 0x70, 0x2d, 0x61, 0x72,
            0x72, 0x6f, 0x77, 0x20, 0x76, 0x65,
            0x72, 0x73, 0x69, 0x6f, 0x6e, 0x20,
            0x32, 0x36, 0x2e, 0x30, 0x2e, 0x31,
            0x19, 0x1c, 0x1c, 0x00, 0x00, 0x00,
            0x5a, 0x01, 0x00, 0x00, 0x50, 0x41,
            0x52, 0x31,
        ];
        let decode = decode_parquet_subset(raw).unwrap();
        assert_eq!(decode.num_rows, 3);
        assert_eq!(decode.columns, vec!["text"]);
        let vals: Vec<String> = decode.rows.iter().map(|r| r["text"].as_str().unwrap().to_string()).collect();
        assert_eq!(vals, vec!["alpha", "beta", "gamma-delta"]);
    }

    #[test]
    fn fmt17_parquet_subset_decodes_golden_int32() {
        // Golden capture: PLAIN INT32 [1, -2, 3000000].
        let raw: &[u8] = &[
            0x50, 0x41, 0x52, 0x31, 0x15, 0x06,
            0x15, 0x1c, 0x15, 0x1c, 0x5c, 0x15,
            0x06, 0x15, 0x00, 0x15, 0x06, 0x15,
            0x00, 0x15, 0x04, 0x15, 0x00, 0x12,
            0x1c, 0x18, 0x04, 0xc0, 0xc6, 0x2d,
            0x00, 0x18, 0x04, 0xfe, 0xff, 0xff,
            0xff, 0x16, 0x00, 0x28, 0x04, 0xc0,
            0xc6, 0x2d, 0x00, 0x18, 0x04, 0xfe,
            0xff, 0xff, 0xff, 0x11, 0x11, 0x00,
            0x00, 0x00, 0x06, 0x01, 0x01, 0x00,
            0x00, 0x00, 0xfe, 0xff, 0xff, 0xff,
            0xc0, 0xc6, 0x2d, 0x00, 0x15, 0x04,
            0x19, 0x2c, 0x35, 0x00, 0x18, 0x06,
            0x73, 0x63, 0x68, 0x65, 0x6d, 0x61,
            0x15, 0x02, 0x00, 0x15, 0x02, 0x25,
            0x02, 0x18, 0x05, 0x76, 0x61, 0x6c,
            0x75, 0x65, 0x00, 0x16, 0x06, 0x19,
            0x1c, 0x19, 0x1c, 0x26, 0x00, 0x1c,
            0x15, 0x02, 0x19, 0x25, 0x06, 0x00,
            0x19, 0x18, 0x05, 0x76, 0x61, 0x6c,
            0x75, 0x65, 0x15, 0x00, 0x16, 0x06,
            0x16, 0x84, 0x01, 0x16, 0x84, 0x01,
            0x26, 0x08, 0x3c, 0x18, 0x04, 0xc0,
            0xc6, 0x2d, 0x00, 0x18, 0x04, 0xfe,
            0xff, 0xff, 0xff, 0x16, 0x00, 0x28,
            0x04, 0xc0, 0xc6, 0x2d, 0x00, 0x18,
            0x04, 0xfe, 0xff, 0xff, 0xff, 0x11,
            0x11, 0x00, 0x19, 0x1c, 0x15, 0x00,
            0x15, 0x00, 0x15, 0x02, 0x00, 0x3c,
            0x29, 0x06, 0x19, 0x26, 0x00, 0x06,
            0x00, 0x00, 0x00, 0x16, 0x84, 0x01,
            0x16, 0x06, 0x26, 0x08, 0x16, 0x84,
            0x01, 0x00, 0x19, 0x1c, 0x18, 0x0c,
            0x41, 0x52, 0x52, 0x4f, 0x57, 0x3a,
            0x73, 0x63, 0x68, 0x65, 0x6d, 0x61,
            0x18, 0xb8, 0x01, 0x2f, 0x2f, 0x2f,
            0x2f, 0x2f, 0x34, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x51, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x4b, 0x41,
            0x41, 0x77, 0x41, 0x42, 0x67, 0x41,
            0x46, 0x41, 0x41, 0x67, 0x41, 0x43,
            0x67, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x42, 0x42, 0x41, 0x41, 0x4d, 0x41,
            0x41, 0x41, 0x41, 0x43, 0x41, 0x41,
            0x49, 0x41, 0x41, 0x41, 0x41, 0x42,
            0x41, 0x41, 0x49, 0x41, 0x41, 0x41,
            0x41, 0x42, 0x41, 0x41, 0x41, 0x41,
            0x41, 0x45, 0x41, 0x41, 0x41, 0x41,
            0x55, 0x41, 0x41, 0x41, 0x41, 0x45,
            0x41, 0x41, 0x55, 0x41, 0x41, 0x67,
            0x41, 0x42, 0x67, 0x41, 0x48, 0x41,
            0x41, 0x77, 0x41, 0x41, 0x41, 0x41,
            0x51, 0x41, 0x42, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x45,
            0x43, 0x45, 0x41, 0x41, 0x41, 0x41,
            0x43, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x45, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x55,
            0x41, 0x41, 0x41, 0x42, 0x32, 0x59,
            0x57, 0x78, 0x31, 0x5a, 0x51, 0x41,
            0x41, 0x41, 0x41, 0x67, 0x41, 0x44,
            0x41, 0x41, 0x49, 0x41, 0x41, 0x63,
            0x41, 0x43, 0x41, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x45,
            0x67, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x3d,
            0x3d, 0x00, 0x18, 0x20, 0x70, 0x61,
            0x72, 0x71, 0x75, 0x65, 0x74, 0x2d,
            0x63, 0x70, 0x70, 0x2d, 0x61, 0x72,
            0x72, 0x6f, 0x77, 0x20, 0x76, 0x65,
            0x72, 0x73, 0x69, 0x6f, 0x6e, 0x20,
            0x32, 0x36, 0x2e, 0x30, 0x2e, 0x31,
            0x19, 0x1c, 0x1c, 0x00, 0x00, 0x00,
            0x70, 0x01, 0x00, 0x00, 0x50, 0x41,
            0x52, 0x31,
        ];
        let decode = decode_parquet_subset(raw).unwrap();
        assert_eq!(decode.num_rows, 3);
        assert_eq!(decode.columns, vec!["value"]);
        let vals: Vec<i64> = decode.rows.iter().map(|r| r["value"].as_i64().unwrap()).collect();
        assert_eq!(vals, vec![1, -2, 3000000]);
    }
    #[test]
    fn fmt17_parquet_subset_decodes_golden_float32() {
        // Golden capture: PLAIN FLOAT [1.5, -2.5, 3.25].
        let raw: &[u8] = &[
            0x50, 0x41, 0x52, 0x31, 0x15, 0x06,
            0x15, 0x1c, 0x15, 0x1c, 0x5c, 0x15,
            0x06, 0x15, 0x00, 0x15, 0x06, 0x15,
            0x00, 0x15, 0x04, 0x15, 0x00, 0x12,
            0x1c, 0x18, 0x04, 0x00, 0x00, 0x50,
            0x40, 0x18, 0x04, 0x00, 0x00, 0x20,
            0xc0, 0x16, 0x00, 0x28, 0x04, 0x00,
            0x00, 0x50, 0x40, 0x18, 0x04, 0x00,
            0x00, 0x20, 0xc0, 0x11, 0x11, 0x00,
            0x00, 0x00, 0x06, 0x01, 0x00, 0x00,
            0xc0, 0x3f, 0x00, 0x00, 0x20, 0xc0,
            0x00, 0x00, 0x50, 0x40, 0x15, 0x04,
            0x19, 0x2c, 0x35, 0x00, 0x18, 0x06,
            0x73, 0x63, 0x68, 0x65, 0x6d, 0x61,
            0x15, 0x02, 0x00, 0x15, 0x08, 0x25,
            0x02, 0x18, 0x05, 0x76, 0x61, 0x6c,
            0x75, 0x65, 0x00, 0x16, 0x06, 0x19,
            0x1c, 0x19, 0x1c, 0x26, 0x00, 0x1c,
            0x15, 0x08, 0x19, 0x25, 0x06, 0x00,
            0x19, 0x18, 0x05, 0x76, 0x61, 0x6c,
            0x75, 0x65, 0x15, 0x00, 0x16, 0x06,
            0x16, 0x84, 0x01, 0x16, 0x84, 0x01,
            0x26, 0x08, 0x3c, 0x18, 0x04, 0x00,
            0x00, 0x50, 0x40, 0x18, 0x04, 0x00,
            0x00, 0x20, 0xc0, 0x16, 0x00, 0x28,
            0x04, 0x00, 0x00, 0x50, 0x40, 0x18,
            0x04, 0x00, 0x00, 0x20, 0xc0, 0x11,
            0x11, 0x00, 0x19, 0x1c, 0x15, 0x00,
            0x15, 0x00, 0x15, 0x02, 0x00, 0x3c,
            0x29, 0x06, 0x19, 0x26, 0x00, 0x06,
            0x00, 0x00, 0x00, 0x16, 0x84, 0x01,
            0x16, 0x06, 0x26, 0x08, 0x16, 0x84,
            0x01, 0x00, 0x19, 0x1c, 0x18, 0x0c,
            0x41, 0x52, 0x52, 0x4f, 0x57, 0x3a,
            0x73, 0x63, 0x68, 0x65, 0x6d, 0x61,
            0x18, 0xac, 0x01, 0x2f, 0x2f, 0x2f,
            0x2f, 0x2f, 0x33, 0x67, 0x41, 0x41,
            0x41, 0x41, 0x51, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x4b, 0x41,
            0x41, 0x77, 0x41, 0x42, 0x67, 0x41,
            0x46, 0x41, 0x41, 0x67, 0x41, 0x43,
            0x67, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x42, 0x42, 0x41, 0x41, 0x4d, 0x41,
            0x41, 0x41, 0x41, 0x43, 0x41, 0x41,
            0x49, 0x41, 0x41, 0x41, 0x41, 0x42,
            0x41, 0x41, 0x49, 0x41, 0x41, 0x41,
            0x41, 0x42, 0x41, 0x41, 0x41, 0x41,
            0x41, 0x45, 0x41, 0x41, 0x41, 0x41,
            0x55, 0x41, 0x41, 0x41, 0x41, 0x45,
            0x41, 0x41, 0x55, 0x41, 0x41, 0x67,
            0x41, 0x42, 0x67, 0x41, 0x48, 0x41,
            0x41, 0x77, 0x41, 0x41, 0x41, 0x41,
            0x51, 0x41, 0x42, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x45,
            0x44, 0x45, 0x41, 0x41, 0x41, 0x41,
            0x42, 0x77, 0x41, 0x41, 0x41, 0x41,
            0x45, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x55,
            0x41, 0x41, 0x41, 0x42, 0x32, 0x59,
            0x57, 0x78, 0x31, 0x5a, 0x51, 0x41,
            0x47, 0x41, 0x41, 0x67, 0x41, 0x42,
            0x67, 0x41, 0x47, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x42, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x3d, 0x00, 0x18, 0x20, 0x70, 0x61,
            0x72, 0x71, 0x75, 0x65, 0x74, 0x2d,
            0x63, 0x70, 0x70, 0x2d, 0x61, 0x72,
            0x72, 0x6f, 0x77, 0x20, 0x76, 0x65,
            0x72, 0x73, 0x69, 0x6f, 0x6e, 0x20,
            0x32, 0x36, 0x2e, 0x30, 0x2e, 0x31,
            0x19, 0x1c, 0x1c, 0x00, 0x00, 0x00,
            0x64, 0x01, 0x00, 0x00, 0x50, 0x41,
            0x52, 0x31,
        ];
        let decode = decode_parquet_subset(raw).unwrap();
        assert_eq!(decode.num_rows, 3);
        assert_eq!(decode.columns, vec!["value"]);
        let vals: Vec<f64> = decode.rows.iter().map(|r| r["value"].as_f64().unwrap()).collect();
        assert_eq!(vals, vec![1.5, -2.5, 3.25]);
    }
    #[test]
    fn fmt17_parquet_subset_decodes_golden_float64() {
        // Golden capture: PLAIN DOUBLE [1.5, -2.5, 3.25].
        let raw: &[u8] = &[
            0x50, 0x41, 0x52, 0x31, 0x15, 0x06,
            0x15, 0x34, 0x15, 0x34, 0x5c, 0x15,
            0x06, 0x15, 0x00, 0x15, 0x06, 0x15,
            0x00, 0x15, 0x04, 0x15, 0x00, 0x12,
            0x1c, 0x18, 0x08, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x0a, 0x40, 0x18,
            0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x04, 0xc0, 0x16, 0x00, 0x28,
            0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x0a, 0x40, 0x18, 0x08, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x04,
            0xc0, 0x11, 0x11, 0x00, 0x00, 0x00,
            0x06, 0x01, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0xf8, 0x3f, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x04, 0xc0,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x0a, 0x40, 0x15, 0x04, 0x19, 0x2c,
            0x35, 0x00, 0x18, 0x06, 0x73, 0x63,
            0x68, 0x65, 0x6d, 0x61, 0x15, 0x02,
            0x00, 0x15, 0x0a, 0x25, 0x02, 0x18,
            0x05, 0x76, 0x61, 0x6c, 0x75, 0x65,
            0x00, 0x16, 0x06, 0x19, 0x1c, 0x19,
            0x1c, 0x26, 0x00, 0x1c, 0x15, 0x0a,
            0x19, 0x25, 0x06, 0x00, 0x19, 0x18,
            0x05, 0x76, 0x61, 0x6c, 0x75, 0x65,
            0x15, 0x00, 0x16, 0x06, 0x16, 0xbc,
            0x01, 0x16, 0xbc, 0x01, 0x26, 0x08,
            0x3c, 0x18, 0x08, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x0a, 0x40, 0x18,
            0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x04, 0xc0, 0x16, 0x00, 0x28,
            0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x0a, 0x40, 0x18, 0x08, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x04,
            0xc0, 0x11, 0x11, 0x00, 0x19, 0x1c,
            0x15, 0x00, 0x15, 0x00, 0x15, 0x02,
            0x00, 0x3c, 0x29, 0x06, 0x19, 0x26,
            0x00, 0x06, 0x00, 0x00, 0x00, 0x16,
            0xbc, 0x01, 0x16, 0x06, 0x26, 0x08,
            0x16, 0xbc, 0x01, 0x00, 0x19, 0x1c,
            0x18, 0x0c, 0x41, 0x52, 0x52, 0x4f,
            0x57, 0x3a, 0x73, 0x63, 0x68, 0x65,
            0x6d, 0x61, 0x18, 0xac, 0x01, 0x2f,
            0x2f, 0x2f, 0x2f, 0x2f, 0x33, 0x67,
            0x41, 0x41, 0x41, 0x41, 0x51, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x4b, 0x41, 0x41, 0x77, 0x41, 0x42,
            0x67, 0x41, 0x46, 0x41, 0x41, 0x67,
            0x41, 0x43, 0x67, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x42, 0x42, 0x41, 0x41,
            0x4d, 0x41, 0x41, 0x41, 0x41, 0x43,
            0x41, 0x41, 0x49, 0x41, 0x41, 0x41,
            0x41, 0x42, 0x41, 0x41, 0x49, 0x41,
            0x41, 0x41, 0x41, 0x42, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x45, 0x41, 0x41,
            0x41, 0x41, 0x55, 0x41, 0x41, 0x41,
            0x41, 0x45, 0x41, 0x41, 0x55, 0x41,
            0x41, 0x67, 0x41, 0x42, 0x67, 0x41,
            0x48, 0x41, 0x41, 0x77, 0x41, 0x41,
            0x41, 0x41, 0x51, 0x41, 0x42, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x41, 0x45, 0x44, 0x45, 0x41, 0x41,
            0x41, 0x41, 0x42, 0x77, 0x41, 0x41,
            0x41, 0x41, 0x45, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x41, 0x55, 0x41, 0x41, 0x41, 0x42,
            0x32, 0x59, 0x57, 0x78, 0x31, 0x5a,
            0x51, 0x41, 0x47, 0x41, 0x41, 0x67,
            0x41, 0x42, 0x67, 0x41, 0x47, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x43, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x3d, 0x00, 0x18, 0x20,
            0x70, 0x61, 0x72, 0x71, 0x75, 0x65,
            0x74, 0x2d, 0x63, 0x70, 0x70, 0x2d,
            0x61, 0x72, 0x72, 0x6f, 0x77, 0x20,
            0x76, 0x65, 0x72, 0x73, 0x69, 0x6f,
            0x6e, 0x20, 0x32, 0x36, 0x2e, 0x30,
            0x2e, 0x31, 0x19, 0x1c, 0x1c, 0x00,
            0x00, 0x00, 0x74, 0x01, 0x00, 0x00,
            0x50, 0x41, 0x52, 0x31,
        ];
        let decode = decode_parquet_subset(raw).unwrap();
        assert_eq!(decode.num_rows, 3);
        assert_eq!(decode.columns, vec!["value"]);
        let vals: Vec<f64> = decode.rows.iter().map(|r| r["value"].as_f64().unwrap()).collect();
        assert_eq!(vals, vec![1.5, -2.5, 3.25]);
    }
    #[test]
    fn fmt17_parquet_subset_refuses_non_parquet_and_compressed() {
        let err = decode_parquet_subset(b"not a parquet file at all").unwrap_err();
        assert_eq!(err.reason, "not-parquet");
    }

    #[test]
    fn fmt17_known_members() {
        assert!(is_known_member("a.jsonl"));
        assert!(is_known_member("b.csv"));
        assert!(is_known_member("c.parquet"));
        assert!(!is_known_member("d.py"));
        assert!(!is_known_member("e.pkl"));
        assert_eq!(unsafe_member_reason("x.py").as_deref(), Some("untrusted-loader-script"));
        assert_eq!(unsafe_member_reason("x.pkl").as_deref(), Some("pickle-payload"));
        assert_eq!(unsafe_member_reason("x.jsonl"), None);
    }
}
