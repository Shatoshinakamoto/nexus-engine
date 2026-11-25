// =============================================================================
// File: crates/nexus-detect/src/safetensors.rs
// Purpose: Bounded, strict safetensors header reader for tagging (`UNX-FMT-04`):
//          reads the 8-byte length and the JSON header only, and checks the
//          layout rules of page 04 section 3 without reading tensor data.
// Inputs:  A confined file handle (or any `Read + Seek`) and its length.
// Outputs: `SafetensorsHeader`: tensor descriptors, the `__metadata__` map with
//          sensitive trainer keys withheld, and the declared fields.
// Trust boundary: Every byte is attacker-controlled.
// Security controls:
//   - CWE-400 / UNX-SR-03: the header length is checked against
//     `Limits::max_metadata_bytes` and the file size before allocation; caps on
//     tensor count, rank and metadata entries.
//   - CWE-436 (parser disagreement): duplicate JSON keys at any depth are
//     rejected (serde_json alone would keep the last one); unknown fields in a
//     tensor entry are rejected.
//   - CWE-125 / CWE-190: offsets are checked; tensor byte ranges must match
//     dtype x shape, must not overlap, must cover the data buffer with no holes,
//     and the file must end exactly where the buffer ends.
//   - CWE-200 / UNX-SR-11: trainer keys that hold local paths, data-set
//     descriptions or captions (`ss_dataset_dirs`, `ss_datasets`,
//     `ss_tag_frequency`, `ss_sd_model_name` and similar) are never returned raw.
//     `modelspec.thumbnail` is never decoded.
//   - UNX-SR-10: names and values are made display-safe.
// Dependencies: serde, serde_json (strict map visitor defined here).
// =============================================================================

//! Strict, bounded safetensors header reader (`UNX-FMT-04`).

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::io::{Read, Seek, SeekFrom};

use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::Serialize;
use serde_json::Value;

use crate::acquire::Limits;
use crate::text::display_safe;
use crate::{DetectError, Result};

/// Most tensors one header may describe.
pub const MAX_TENSORS: usize = 1_000_000;
/// Highest tensor rank accepted.
pub const MAX_RANK: usize = 16;
/// Most `__metadata__` entries kept.
pub const MAX_METADATA_ENTRIES: usize = 4096;

/// Trainer metadata keys never shown raw (page 04 section 4.2, page 08).
const WITHHELD_KEYS: &[&str] = &[
    "ss_dataset_dirs",
    "ss_datasets",
    "ss_tag_frequency",
    "ss_sd_model_name",
    "ss_reg_dataset_dirs",
    "ss_training_comment",
    "ss_output_name",
    "ss_new_sd_model_hash",
];

/// Value shown instead of a withheld metadata value.
pub const WITHHELD: &str = "<withheld: may contain local paths or captions>";

/// One tensor descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TensorDesc {
    /// Display-safe name.
    pub name: String,
    /// dtype as written (for example `F16`).
    pub dtype: String,
    /// Shape.
    pub shape: Vec<u64>,
    /// `[begin, end)` relative to the data buffer.
    pub data_offsets: [u64; 2],
}

/// Declared fields used by the Tag Record (trust `declared`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SafetensorsDeclared {
    /// `__metadata__.format` (often `pt`).
    pub format: Option<String>,
    /// `modelspec.architecture`
    pub architecture: Option<String>,
    /// `modelspec.title`
    pub title: Option<String>,
    /// `modelspec.license`
    pub license: Option<String>,
    /// `modelspec.merged_from`
    pub merged_from: Option<String>,
    /// `ss_base_model_version` (kohya trainers)
    pub base_model_version: Option<String>,
    /// `ss_network_module` (kohya trainers, for example `networks.lora`)
    pub network_module: Option<String>,
    /// True when `modelspec.thumbnail` is present (never decoded).
    pub has_thumbnail: bool,
}

/// What the reader found.
#[derive(Debug, Clone, Serialize)]
pub struct SafetensorsHeader {
    /// Length of the JSON header in bytes.
    pub header_len: u64,
    /// Length of the data buffer in bytes.
    pub data_len: u64,
    /// Tensors sorted by name.
    pub tensors: Vec<TensorDesc>,
    /// `__metadata__`, display-safe, with sensitive keys withheld.
    pub metadata: BTreeMap<String, String>,
    /// Declared fields.
    pub declared: SafetensorsDeclared,
    /// Non-fatal observations (for example an unknown dtype whose size was not checked).
    pub findings: Vec<String>,
}

/// A JSON value parsed with duplicate keys rejected at every depth.
struct Strict(Value);

impl<'de> de::Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        d.deserialize_any(StrictVisitor).map(Strict)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_bool<E>(self, v: bool) -> std::result::Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> std::result::Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_u64<E>(self, v: u64) -> std::result::Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_f64<E>(self, v: f64) -> std::result::Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_str<E>(self, v: &str) -> std::result::Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }
    fn visit_string<E>(self, v: String) -> std::result::Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_unit<E>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_none<E>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Value, A::Error> {
        let mut v = Vec::new();
        while let Some(Strict(x)) = seq.next_element()? {
            v.push(x);
        }
        Ok(Value::Array(v))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<Value, A::Error> {
        let mut out = serde_json::Map::new();
        let mut seen = HashSet::new();
        while let Some(k) = map.next_key::<String>()? {
            // SECURITY: two parsers could pick different duplicates; refuse instead (CWE-436).
            if !seen.insert(k.clone()) {
                return Err(de::Error::custom("duplicate key in safetensors header"));
            }
            let Strict(v) = map.next_value()?;
            out.insert(k, v);
        }
        Ok(Value::Object(out))
    }
}

/// Size in bytes of one element, for dtypes whose size is fixed and known.
fn dtype_bytes(d: &str) -> Option<u64> {
    Some(match d {
        "BOOL" | "U8" | "I8" | "F8_E5M2" | "F8_E4M3" | "F8_E8M0" => 1,
        "U16" | "I16" | "F16" | "BF16" => 2,
        "U32" | "I32" | "F32" => 4,
        "U64" | "I64" | "F64" | "C64" => 8,
        _ => return None,
    })
}

fn bad(msg: impl Into<String>) -> DetectError {
    DetectError::Limit(msg.into())
}

/// Reads and checks the safetensors header of a file of `len` bytes.
///
/// # Errors
/// [`DetectError::Limit`] for a header length over the cap or the file, a header that
/// is not a strict JSON object, duplicate keys, malformed tensor entries, ranges that
/// overlap, leave holes, disagree with dtype x shape, or a file that does not end where
/// the data buffer ends. I/O errors as `Io`.
pub fn read_safetensors_header<R: Read + Seek>(
    r: &mut R,
    len: u64,
    limits: &Limits,
) -> Result<SafetensorsHeader> {
    if len < 8 {
        return Err(bad("file too short for a safetensors header"));
    }
    r.seek(SeekFrom::Start(0))?;
    let mut lb = [0u8; 8];
    r.read_exact(&mut lb)?;
    let header_len = u64::from_le_bytes(lb);
    // SECURITY: check the declared length against the cap and the file before allocating (CWE-400).
    let data_start = 8u64
        .checked_add(header_len)
        .ok_or_else(|| bad("header length overflow"))?;
    if header_len < 2 || header_len > limits.max_metadata_bytes || data_start > len {
        return Err(bad("safetensors header length out of range"));
    }
    let mut hb = vec![0u8; header_len as usize];
    r.read_exact(&mut hb)?;
    if hb[0] != b'{' {
        return Err(bad("safetensors header does not start with '{'"));
    }
    let text = std::str::from_utf8(&hb).map_err(|_| bad("safetensors header is not UTF-8"))?;
    // Trailing spaces are allowed padding (SafeTensors-NX pads to a page).
    let mut de = serde_json::Deserializer::from_str(text.trim_end_matches(' '));
    let Strict(value) = <Strict as de::Deserialize>::deserialize(&mut de)
        .map_err(|e| bad(format!("safetensors header JSON: {e}")))?;
    de.end()
        .map_err(|_| bad("bytes after the safetensors header JSON"))?;
    let Value::Object(obj) = value else {
        return Err(bad("safetensors header is not an object"));
    };
    if obj.len() > MAX_TENSORS + 1 {
        return Err(bad("too many tensors"));
    }

    let data_len = len - data_start;
    let mut findings = Vec::new();
    let mut metadata = BTreeMap::new();
    let mut raw_meta: BTreeMap<String, String> = BTreeMap::new();
    let mut tensors = Vec::with_capacity(obj.len());
    for (name, v) in obj {
        if name == "__metadata__" {
            let Value::Object(m) = v else {
                return Err(bad("__metadata__ is not an object"));
            };
            if m.len() > MAX_METADATA_ENTRIES {
                return Err(bad("too many __metadata__ entries"));
            }
            for (k, val) in m {
                let Value::String(s) = val else {
                    return Err(bad("__metadata__ values must be strings"));
                };
                let (kd, _) = display_safe(&k);
                let shown = if WITHHELD_KEYS.contains(&k.as_str()) {
                    // SECURITY: local paths and captions stay out of reports (CWE-200, UNX-SR-11).
                    WITHHELD.to_string()
                } else if k == "modelspec.thumbnail" {
                    format!("<image data, {} bytes, not decoded>", s.len())
                } else {
                    display_safe(&s).0
                };
                metadata.insert(kd, shown.clone());
                raw_meta.insert(k, shown);
            }
            continue;
        }
        let Value::Object(t) = v else {
            return Err(bad("tensor entry is not an object"));
        };
        if t.keys()
            .any(|k| !matches!(k.as_str(), "dtype" | "shape" | "data_offsets"))
        {
            return Err(bad("unknown field in a tensor entry"));
        }
        let dtype = t
            .get("dtype")
            .and_then(Value::as_str)
            .ok_or_else(|| bad("tensor dtype missing"))?
            .to_string();
        let shape: Vec<u64> = t
            .get("shape")
            .and_then(Value::as_array)
            .ok_or_else(|| bad("tensor shape missing"))?
            .iter()
            .map(|d| {
                d.as_u64()
                    .ok_or_else(|| bad("tensor shape entry is not an unsigned integer"))
            })
            .collect::<Result<_>>()?;
        if shape.len() > MAX_RANK {
            return Err(bad("tensor rank over the cap"));
        }
        let offs = t
            .get("data_offsets")
            .and_then(Value::as_array)
            .filter(|a| a.len() == 2)
            .ok_or_else(|| bad("tensor data_offsets must be two integers"))?;
        let (b, e) = match (offs[0].as_u64(), offs[1].as_u64()) {
            (Some(b), Some(e)) if b <= e && e <= data_len => (b, e),
            _ => return Err(bad("tensor data_offsets out of range")),
        };
        match dtype_bytes(&dtype) {
            Some(sz) => {
                let elems = shape
                    .iter()
                    .try_fold(1u64, |acc, &d| acc.checked_mul(d))
                    .ok_or_else(|| bad("tensor element count overflow"))?;
                let want = elems
                    .checked_mul(sz)
                    .ok_or_else(|| bad("tensor byte size overflow"))?;
                if want != e - b {
                    return Err(bad("tensor byte range does not match dtype and shape"));
                }
            }
            None => findings.push(format!(
                "dtype {} not checked for size",
                display_safe(&dtype).0
            )),
        }
        tensors.push(TensorDesc {
            name: display_safe(&name).0,
            dtype,
            shape,
            data_offsets: [b, e],
        });
    }

    // SECURITY: ranges must tile the data buffer exactly: no overlap, no hole, no tail
    // (page 04 section 3; parser disagreement and hidden payloads, CWE-436).
    let mut ranges: Vec<[u64; 2]> = tensors
        .iter()
        .map(|t| t.data_offsets)
        .filter(|r| r[0] != r[1])
        .collect();
    ranges.sort_unstable();
    let mut cursor = 0u64;
    for r in &ranges {
        if r[0] < cursor {
            return Err(bad("overlapping tensor ranges"));
        }
        if r[0] > cursor {
            return Err(bad("hole in the tensor data buffer"));
        }
        cursor = r[1];
    }
    if cursor != data_len {
        return Err(bad("file does not end where the tensor data ends"));
    }

    let g = |k: &str| raw_meta.get(k).cloned();
    let declared = SafetensorsDeclared {
        format: g("format"),
        architecture: g("modelspec.architecture"),
        title: g("modelspec.title"),
        license: g("modelspec.license"),
        merged_from: g("modelspec.merged_from"),
        base_model_version: g("ss_base_model_version"),
        network_module: g("ss_network_module"),
        has_thumbnail: raw_meta.contains_key("modelspec.thumbnail"),
    };
    tensors.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(SafetensorsHeader {
        header_len,
        data_len,
        tensors,
        metadata,
        declared,
        findings,
    })
}

#[cfg(test)]
pub(crate) mod build {
    /// Builds a safetensors file from a header JSON text and a data length.
    pub(crate) fn st(header: &str, data_len: usize) -> Vec<u8> {
        let mut v = (header.len() as u64).to_le_bytes().to_vec();
        v.extend_from_slice(header.as_bytes());
        v.resize(v.len() + data_len, 0);
        v
    }
}

#[cfg(test)]
mod tests {
    use super::build::st;
    use super::*;
    use std::io::Cursor;

    fn read(b: &[u8]) -> Result<SafetensorsHeader> {
        read_safetensors_header(&mut Cursor::new(b), b.len() as u64, &Limits::default())
    }

    const GOOD: &str = r#"{"__metadata__":{"format":"pt","modelspec.architecture":"stable-diffusion-xl-v1-base/lora","ss_network_module":"networks.lora","ss_dataset_dirs":"{\"C:/Users/someone/pics\": 10}","modelspec.thumbnail":"data:image/png;base64,AAAA"},"a":{"dtype":"F32","shape":[2,2],"data_offsets":[0,16]},"b":{"dtype":"F16","shape":[4],"data_offsets":[16,24]}}"#;

    #[test]
    fn good_header_is_read_and_sensitive_keys_withheld() {
        let h = read(&st(GOOD, 24)).unwrap();
        assert_eq!(h.tensors.len(), 2);
        assert_eq!(h.tensors[0].shape, vec![2, 2]);
        assert_eq!(h.declared.format.as_deref(), Some("pt"));
        assert_eq!(h.declared.network_module.as_deref(), Some("networks.lora"));
        assert!(h.declared.has_thumbnail);
        // SECURITY: local paths never appear (CWE-200, UNX-SR-11).
        assert_eq!(h.metadata["ss_dataset_dirs"], WITHHELD);
        let json = serde_json::to_string(&h).unwrap();
        assert!(!json.contains("someone") && !json.contains("AAAA"));
    }

    #[test]
    fn strictness_rules_reject_hostile_headers() {
        let cases = [
            // Duplicate keys at top level and inside an entry.
            (
                r#"{"a":{"dtype":"U8","shape":[1],"data_offsets":[0,1]},"a":{"dtype":"U8","shape":[1],"data_offsets":[0,1]}}"#,
                1,
                "duplicate",
            ),
            (
                r#"{"a":{"dtype":"U8","dtype":"F32","shape":[1],"data_offsets":[0,1]}}"#,
                1,
                "duplicate",
            ),
            // Overlap, hole, tail, size disagreement.
            (
                r#"{"a":{"dtype":"U8","shape":[2],"data_offsets":[0,2]},"b":{"dtype":"U8","shape":[2],"data_offsets":[1,3]}}"#,
                3,
                "overlap",
            ),
            (
                r#"{"a":{"dtype":"U8","shape":[1],"data_offsets":[1,2]}}"#,
                2,
                "hole",
            ),
            (
                r#"{"a":{"dtype":"U8","shape":[1],"data_offsets":[0,1]}}"#,
                9,
                "end",
            ),
            (
                r#"{"a":{"dtype":"F32","shape":[3],"data_offsets":[0,4]}}"#,
                4,
                "match",
            ),
            // Unknown field, bad offsets, overflowing shape, non-string metadata.
            (
                r#"{"a":{"dtype":"U8","shape":[1],"data_offsets":[0,1],"x":1}}"#,
                1,
                "unknown field",
            ),
            (
                r#"{"a":{"dtype":"U8","shape":[1],"data_offsets":[2,1]}}"#,
                1,
                "range",
            ),
            (
                r#"{"a":{"dtype":"F32","shape":[4294967296,4294967296,4294967296],"data_offsets":[0,0]}}"#,
                0,
                "overflow",
            ),
            (r#"{"__metadata__":{"k":1}}"#, 0, "strings"),
            (r#"[1,2]"#, 0, "start"),
        ];
        for (h, data, want) in cases {
            let err = read(&st(h, data)).unwrap_err().to_string();
            assert!(err.contains(want), "{h}: {err}");
        }
        // Header length of several gigabytes: refused before allocation (UNX-SR-03).
        let mut b = (8u64 << 30).to_le_bytes().to_vec();
        b.extend_from_slice(b"{}");
        assert!(read(&b).is_err());
    }

    #[test]
    fn padding_and_unknown_dtypes() {
        let mut h = String::from(r#"{"a":{"dtype":"F4","shape":[2],"data_offsets":[0,1]}}"#);
        h.push_str(&" ".repeat(20));
        let r = read(&st(&h, 1)).unwrap();
        assert!(r.findings.iter().any(|f| f.contains("F4")));
    }
}
