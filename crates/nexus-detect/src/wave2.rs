// =============================================================================
// File: crates/nexus-detect/src/wave2.rs
// Purpose: The wave-2 format readers of page 02 section 7 (`UNX-FMT-10`):
//          `.npy`/`.npz`, legacy GGML speech files, CTranslate2 folders,
//          MLX folders, voice pairs (ONNX plus JSON), OpenVINO IR, TFLite and
//          Core ML metadata, plus the shared two-step external-reference check
//          every T3 reader owes (page 02 section 8). ONNX itself and the
//          Piper `.onnx.json` sidecar are read by `onnx.rs` (`UNX-FMT-09`).
// Inputs:  Open, confined file handles or folder paths inside an
//          [`ApprovedRoot`] (untrusted bytes).
// Outputs: Bounded structural headers per format (Tag Record descriptor
//          data), never tensor payloads, never code.
// Trust boundary: Every byte is attacker-controlled; folders may hold links.
// Security controls:
//   - UNX-SR-01 / UNX-SR-03 / CWE-400: every reader is bounded (header caps,
//     declared-count caps, string caps); nothing is decompressed or executed.
//   - UNX-SR-04 / CWE-22 / CWE-59: the external-reference check is two steps -
//     the written path must be a plain relative name (`onnx::validate_external_
//     data_location`), then the resolved target, after links, must stay inside
//     the approved root (`ApprovedRoot::open`, re-checked on the open handle,
//     CWE-367).
//   - CWE-190: checked arithmetic on every offset and length.
// Dependencies: `serde_json`, `std`; reuses `zip.rs`'s header-only reader for
//               `.npz` and `onnx.rs` for ONNX/Piper.
// =============================================================================

//! Wave-2 readers (`UNX-FMT-10`, page 02 §7): bounded structural readers
//! that lift each format to T3 by the criteria on page 02 §8 - memory-safe,
//! bounded, path-confined, external references checked in two steps, and a
//! test corpus of real-shaped and deliberately malformed files.

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::acquire::{ApprovedRoot, ConfinedFile, Limits};
use crate::onnx::{parse_piper_onnx_json, validate_external_data_location, PiperVoiceConfig};
use crate::text::display_safe;
use crate::{DetectError, Result};

/// Maximum `.npy` header dict size (64 KiB, `CWE-400`).
pub const MAX_NPY_HEADER_BYTES: u64 = 64 * 1024;
/// Maximum `.npz` member count recorded (`CWE-400`).
pub const MAX_NPZ_MEMBERS: usize = 4096;
/// Maximum OpenVINO XML prefix scanned for the `<net>` tag (64 KiB).
pub const MAX_OPENVINO_SCAN_BYTES: u64 = 64 * 1024;
/// Maximum MLX `config.json` size (256 KiB).
pub const MAX_MLX_CONFIG_BYTES: u64 = 256 * 1024;
/// Maximum Core ML `Manifest.json` size (64 KiB).
pub const MAX_COREML_MANIFEST_BYTES: u64 = 64 * 1024;
/// Maximum string retained from any wave-2 header (256 bytes, display-safe).
pub const MAX_WAVE2_STRING: usize = 256;

/// The two-step external-reference check of page 02 §8: the *written* path
/// must be a plain relative name (no `..`, no absolute path, no drive or
/// scheme - [`validate_external_data_location`]), and the *resolved* target,
/// after links, must stay inside the approved root ([`ApprovedRoot::open`]
/// resolves every link hop, refuses escape, and re-checks the opened handle,
/// `CWE-22`/`CWE-59`/`CWE-367`). The reference resolves against the folder
/// the model file was listed in.
pub fn check_external_reference(
    root: &ApprovedRoot,
    listed_folder: &Path,
    written: &str,
    limits: &Limits,
) -> Result<ConfinedFile> {
    let safe = validate_external_data_location(written)
        .map_err(|e| DetectError::Record(format!("external reference refused: {e}")))?;
    let joined = listed_folder.join(&safe);
    root.open(joined, limits)
}

/// The legacy GGML magics as they stand in the file. ggml wrote them as a
/// little-endian `u32` (`0x67676d6c` is "ggml"), so the letters are reversed on
/// disk: `lmgg`, `fmgg`, `tjgg`. The format registry has the same bytes.
const GGML_LEGACY_MAGICS: [([u8; 4], &str); 3] =
    [(*b"lmgg", "ggml"), (*b"fmgg", "ggmf"), (*b"tjgg", "ggjt")];

/// How many sizes a whisper.cpp file has after its magic.
const WHISPER_SIZES: usize = 11;
/// How many sizes a `ggmf` / `ggjt` text model has after its version.
const LEGACY_LLAMA_SIZES: usize = 7;

/// A bounded legacy GGML header. Neither layout has a count field: the number
/// of sizes is fixed by the magic, so nothing in the file sets a buffer size
/// (`CWE-400`, `CWE-789`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GgmlLegacyHeader {
    /// The magic as ggml names it (`ggml`, `ggmf` or `ggjt`).
    pub magic: String,
    /// The version field; the plain `ggml` files have none.
    pub version: Option<u32>,
    /// The sizes in file order.
    pub sizes: Vec<u32>,
}

impl GgmlLegacyHeader {
    /// True when the sizes can only be those of a Whisper speech model. The
    /// plain `ggml` magic was used by other programs too, so the magic alone
    /// proves nothing: vocabulary, window lengths and mel bins must all match.
    pub fn is_whisper(&self) -> bool {
        self.magic == "ggml"
            && self.sizes.len() == WHISPER_SIZES
            && (51_864..=51_866).contains(&self.sizes[0])
            && self.sizes[1] == 1500
            && self.sizes[5] == 448
            && matches!(self.sizes[9], 80 | 128)
    }
}

/// Reads a legacy GGML header: the magic, the version where the layout has
/// one, and the fixed list of sizes.
///
/// # Errors
/// A wrong magic, a version outside 1..=3, or a file that ends too early.
pub fn parse_ggml_legacy<R: Read + Seek>(r: &mut R) -> Result<GgmlLegacyHeader> {
    fn word<R: Read>(r: &mut R) -> Result<u32> {
        let mut b = [0u8; 4];
        r.read_exact(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    r.seek(SeekFrom::Start(0))?;
    let mut head = [0u8; 4];
    r.read_exact(&mut head)?;
    let magic = GGML_LEGACY_MAGICS
        .iter()
        .find(|(bytes, _)| *bytes == head)
        .map(|(_, name)| *name)
        .ok_or_else(|| DetectError::Record("not a legacy GGML file (magic mismatch)".into()))?;
    let (version, count) = if magic == "ggml" {
        (None, WHISPER_SIZES)
    } else {
        let v = word(r)?;
        // SECURITY: an unknown version has an unknown layout; refuse it (CWE-20).
        if !(1..=3).contains(&v) {
            return Err(DetectError::Record(format!(
                "the legacy GGML version {v} is outside the known set 1..=3"
            )));
        }
        (Some(v), LEGACY_LLAMA_SIZES)
    };
    let sizes = (0..count).map(|_| word(r)).collect::<Result<Vec<_>>>()?;
    Ok(GgmlLegacyHeader {
        magic: magic.to_string(),
        version,
        sizes,
    })
}

/// A bounded `.npy` array header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NpyHeader {
    /// The format version bytes (1..=3).
    pub version: u8,
    /// The declared dtype descriptor (display-safe, e.g. `<f4`).
    pub descr: String,
    /// Fortran (column-major) order flag.
    pub fortran_order: bool,
    /// The declared shape dimensions.
    pub shape: Vec<u64>,
    /// Total declared byte size of the array data (`CWE-190`: checked).
    pub data_bytes: u64,
    /// True when the dtype is an object array - such files are T4
    /// (refuse with guidance) on page 02.
    pub object_dtype: bool,
}

fn header_dict_value<'a>(dict: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("'{key}'");
    let start = dict.find(&needle)? + needle.len();
    let rest = dict[start..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    // Quoted strings end at the closing quote; composite values (shape
    // tuples, lists) end at a comma or close brace at nesting depth 0.
    if let Some(stripped) = rest.strip_prefix('\'') {
        let end = stripped.find('\'')?;
        return Some(&stripped[..end]);
    }
    let mut depth = 0i32;
    let mut end = rest.len();
    for (i, b) in rest.as_bytes().iter().enumerate() {
        match *b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                if depth == 0 {
                    end = i;
                    break;
                }
                depth -= 1;
            }
            b',' if depth == 0 => {
                end = i;
                break;
            }
            _ => {}
        }
    }
    Some(rest[..end].trim())
}

/// Reads a `.npy` header: the `\x93NUMPY` magic, the version, the bounded
/// header dict (`descr`, `fortran_order`, `shape`) and the checked total
/// data size. Object dtypes are flagged (page 02: T4, refuse with
/// guidance) and still reported, never executed.
pub fn parse_npy<R: Read + Seek>(r: &mut R) -> Result<NpyHeader> {
    r.seek(SeekFrom::Start(0))?;
    let mut prologue = [0u8; 10];
    r.read_exact(&mut prologue)?;
    if &prologue[0..6] != b"\x93NUMPY" {
        return Err(DetectError::Record(
            "not a .npy file (magic mismatch)".into(),
        ));
    }
    let version = prologue[6];
    if !(1..=3).contains(&version) {
        return Err(DetectError::Record(format!(
            "unsupported .npy version {version}"
        )));
    }
    let (hlen, _prologue_len): (u64, u64) = if version == 1 {
        (
            u64::from(u16::from_le_bytes([prologue[8], prologue[9]])),
            10,
        )
    } else {
        // The 10-byte prologue already consumed bytes 8..10 (the low 2 bytes of
        // the v2/v3 u32 header length); read only the remaining 2 bytes.
        let mut b = [0u8; 2];
        r.read_exact(&mut b)?;
        (
            u64::from(u32::from_le_bytes([prologue[8], prologue[9], b[0], b[1]])),
            12,
        )
    };
    if hlen > MAX_NPY_HEADER_BYTES {
        return Err(DetectError::Limit(format!(
            "the .npy header is {hlen} B, over the {} KiB cap",
            MAX_NPY_HEADER_BYTES / 1024
        )));
    }
    let mut dict_bytes = vec![0u8; hlen as usize];
    r.read_exact(&mut dict_bytes)?;
    let dict = String::from_utf8_lossy(&dict_bytes);
    if !dict.trim_start().starts_with('{') {
        return Err(DetectError::Record(
            "the .npy header is not a dict literal".into(),
        ));
    }
    let descr_raw = header_dict_value(&dict, "descr")
        .ok_or_else(|| DetectError::Record("the .npy header has no 'descr'".into()))?;
    let (descr, changed) = display_safe(descr_raw);
    if changed || descr.len() > MAX_WAVE2_STRING {
        return Err(DetectError::Record(
            "the .npy 'descr' is not display-safe".into(),
        ));
    }
    let object_dtype = descr.contains('O');
    let fortran_order = header_dict_value(&dict, "fortran_order")
        .map(|v| v == "True")
        .unwrap_or(false);
    let shape_raw = header_dict_value(&dict, "shape")
        .ok_or_else(|| DetectError::Record("the .npy header has no 'shape'".into()))?;
    let mut shape = Vec::new();
    for part in shape_raw
        .trim_start_matches('(')
        .trim_end_matches(')')
        .split(',')
    {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let dim: u64 = part.parse().map_err(|_| {
            DetectError::Record("the .npy 'shape' holds a non-numeric dimension".into())
        })?;
        shape.push(dim);
    }
    // Checked total data size from dtype width * dimensions (CWE-190).
    let itemsize: u64 = dtype_itemsize(&descr);
    let data_bytes = shape
        .iter()
        .try_fold(itemsize, |acc, d| acc.checked_mul(*d))
        .unwrap_or(u64::MAX);
    Ok(NpyHeader {
        version,
        descr,
        fortran_order,
        shape,
        data_bytes,
        object_dtype,
    })
}

/// The declared item size of a NumPy dtype descriptor (0 when unknown or
/// an object array).
fn dtype_itemsize(descr: &str) -> u64 {
    // `<f4` -> 4, `|u1` -> 1, `<i8` -> 8; the trailing number is the width.
    let digits: String = descr
        .chars()
        .skip_while(|c| c.is_ascii_alphabetic() || *c == '<' || *c == '>' || *c == '|' || *c == '=')
        .collect();
    digits.parse().unwrap_or(0)
}

/// A bounded `.npz` listing: member names from the archive's central
/// directory, with every consistency finding of the header-only ZIP
/// reader. No member payload is read or decompressed; a `..`, absolute or
/// drive-prefixed member name is a finding, never a path to open
/// (zip-slip, `CWE-22`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NpzListing {
    pub members: Vec<String>,
    pub problems: Vec<String>,
    /// Members that are not `.npy` files (an `.npz` holds arrays).
    pub non_npy_members: Vec<String>,
}

/// Lists the members of an `.npz` (a ZIP of `.npy` files) with the
/// header-only reader. Nothing is extracted.
pub fn list_npz<R: Read + Seek>(r: &mut R) -> Result<NpzListing> {
    r.seek(SeekFrom::Start(0))?;
    let len = r.seek(SeekFrom::End(0))?;
    let tail_start = len.saturating_sub(crate::zip::EOCD_SEARCH_WINDOW);
    let tail_len = (len - tail_start) as usize;
    let mut tail = vec![0u8; tail_len];
    r.seek(SeekFrom::Start(tail_start))?;
    r.read_exact(&mut tail)?;
    let eocd = crate::zip::find_eocd(&tail, len);
    // SECURITY: fail closed when no ZIP EOCD record is present so non-archive inputs are refused (CWE-20).
    if eocd.is_empty() {
        return Err(DetectError::Record(
            "not a ZIP/.npz archive (no EOCD record)".into(),
        ));
    }
    // SECURITY: header-only central-directory listing capped at MAX_NPZ_MEMBERS (CWE-400).
    let listing = crate::zip::read_listing(r, len, &eocd, MAX_NPZ_MEMBERS)?;
    let mut members = Vec::new();
    let mut non_npy = Vec::new();
    for name in listing.names.iter().take(MAX_NPZ_MEMBERS) {
        if name.ends_with(".npy") {
            members.push(name.clone());
        } else {
            non_npy.push(name.clone());
        }
    }
    Ok(NpzListing {
        members,
        problems: listing.problems,
        non_npy_members: non_npy,
    })
}

/// A bounded CTranslate2 folder report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ctranslate2Folder {
    /// The `model.bin` format version (u32 LE; the declared set is 4..=6).
    pub model_version: u32,
    /// The vocabulary files found (bounded, display-safe names).
    pub vocabulary: Vec<String>,
    /// Whether a `config.json` sits beside the model.
    pub has_config: bool,
}

/// Reads a CTranslate2 folder: `model.bin` must start with a declared
/// format version, and the vocabulary files are listed by name only.
pub fn read_ctranslate2(
    root: &ApprovedRoot,
    folder: &Path,
    limits: &Limits,
) -> Result<Ctranslate2Folder> {
    let model = root.open(folder.join("model.bin"), limits)?;
    let mut b = [0u8; 4];
    let mut f = model.file;
    f.read_exact(&mut b)?;
    let version = u32::from_le_bytes(b);
    if !(4..=6).contains(&version) {
        return Err(DetectError::Record(format!(
            "the CTranslate2 model.bin version {version} is outside the declared set 4..=6"
        )));
    }
    let mut vocabulary = Vec::new();
    for name in [
        "vocabulary.txt",
        "vocabulary.json",
        "shared_vocabulary.txt",
        "shared_vocabulary.json",
    ] {
        if root.open(folder.join(name), limits).is_ok() {
            let (safe, changed) = display_safe(name);
            if !changed && vocabulary.len() < 8 {
                vocabulary.push(safe);
            }
        }
    }
    let has_config = root.open(folder.join("config.json"), limits).is_ok();
    Ok(Ctranslate2Folder {
        model_version: version,
        vocabulary,
        has_config,
    })
}

/// A bounded MLX folder report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MlxFolder {
    /// The `model_type` from `config.json` (display-safe, optional).
    pub model_type: Option<String>,
    /// The weights file found (`weights.npz`, `model.safetensors`, ...).
    pub weights: Option<String>,
}

/// Reads an MLX folder: `config.json` (bounded) plus the weights file it
/// declares or the conventional names.
pub fn read_mlx(root: &ApprovedRoot, folder: &Path, limits: &Limits) -> Result<MlxFolder> {
    let config = root.open(folder.join("config.json"), limits)?;
    if config.len > MAX_MLX_CONFIG_BYTES {
        return Err(DetectError::Limit(
            "the MLX config.json exceeds the 256 KiB cap".into(),
        ));
    }
    let mut buf = Vec::new();
    let f = config.file;
    let n = f.take(MAX_MLX_CONFIG_BYTES).read_to_end(&mut buf)?;
    let _ = n;
    let val: serde_json::Value = serde_json::from_slice(&buf)
        .map_err(|e| DetectError::Record(format!("the MLX config.json is invalid: {e}")))?;
    let model_type = val
        .get("model_type")
        .and_then(|v| v.as_str())
        .and_then(|s| {
            let (safe, changed) = display_safe(s);
            if changed || safe.len() > 64 {
                None
            } else {
                Some(safe)
            }
        });
    let weights = ["weights.npz", "model.safetensors", "model.weights.npz"]
        .into_iter()
        .find(|name| root.open(folder.join(name), limits).is_ok())
        .map(|n| n.to_string());
    Ok(MlxFolder {
        model_type,
        weights,
    })
}

/// A bounded voice-pair report (an ONNX model plus its `.onnx.json`
/// voice configuration - the Piper shape).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoicePairReport {
    /// The ONNX side's relative path (as listed).
    pub onnx_relative: String,
    /// The sidecar's relative path (as listed).
    pub config_relative: String,
    /// The bounded ONNX header facts (from `onnx.rs`).
    pub external_locations: Vec<String>,
    /// The parsed voice configuration.
    pub config: Option<PiperVoiceConfig>,
}

/// Reads a voice pair: `<base>.onnx` (bounded ONNX header, external-data
/// locations recorded and later confined) plus the `<base>.onnx.json`
/// sidecar. `relative` is the ONNX file's path inside the root.
pub fn read_voice_pair(
    root: &ApprovedRoot,
    relative: &Path,
    limits: &Limits,
) -> Result<VoicePairReport> {
    let mut onnx = root.open(relative, limits)?;
    let header = crate::onnx::read_onnx_reader(&mut onnx.file, onnx.len, limits)?;
    let config_rel = {
        let s = relative
            .with_extension("onnx.json")
            .to_str()
            .ok_or_else(|| DetectError::Record("the voice path is not UTF-8".into()))?
            .to_string();
        s
    };
    let config = match root.open(&config_rel, limits) {
        Ok(sidecar) if sidecar.len <= crate::onnx::MAX_PIPER_JSON_BYTES as u64 => {
            let mut buf = Vec::new();
            let f = sidecar.file;
            f.take(crate::onnx::MAX_PIPER_JSON_BYTES as u64)
                .read_to_end(&mut buf)?;
            Some(parse_piper_onnx_json(&buf)?)
        }
        _ => None,
    };
    Ok(VoicePairReport {
        onnx_relative: relative.display().to_string(),
        config_relative: config_rel,
        external_locations: header.external_locations.iter().cloned().collect(),
        config,
    })
}

/// A bounded OpenVINO IR report (the `.xml`/`.bin` pair).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenvinoIr {
    /// The declared net name from the `<net>` tag (display-safe).
    pub net_name: String,
    /// The declared `name`/`version` attributes (display-safe) beyond the
    /// net name, if present.
    pub attributes: Vec<(String, String)>,
    /// The sibling `.bin` weights file size in bytes.
    pub bin_bytes: u64,
}

/// Reads an OpenVINO IR pair: the bounded XML prefix must carry the
/// `<net` tag; the sibling `.bin` size is reported. No XML parsing
/// beyond the scanned prefix, no payload reads.
pub fn read_openvino(
    root: &ApprovedRoot,
    xml_relative: &Path,
    limits: &Limits,
) -> Result<OpenvinoIr> {
    let xml = root.open(xml_relative, limits)?;
    let scan = xml.len.min(MAX_OPENVINO_SCAN_BYTES);
    let mut buf = Vec::new();
    let f = xml.file;
    f.take(scan).read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf);
    let net_start = text.find("<net").ok_or_else(|| {
        DetectError::Record("the OpenVINO XML has no <net> tag in the scanned prefix".into())
    })?;
    let tag_end = text[net_start..]
        .find('>')
        .map(|i| net_start + i)
        .unwrap_or(text.len());
    let tag = &text[net_start..tag_end];
    let mut attributes = Vec::new();
    let mut net_name = String::new();
    for pair in tag.split_whitespace().skip(1) {
        let Some(eq) = pair.find('=') else { continue };
        let key = &pair[..eq];
        let val = pair[eq + 1..].trim_matches('"');
        let (safe_val, changed) = display_safe(val);
        if changed || safe_val.len() > MAX_WAVE2_STRING || key.len() > 32 {
            continue;
        }
        if key == "name" && net_name.is_empty() {
            net_name = safe_val;
        } else if attributes.len() < 8 {
            attributes.push((key.to_string(), safe_val));
        }
    }
    if net_name.is_empty() {
        return Err(DetectError::Record(
            "the OpenVINO <net> tag declares no name".into(),
        ));
    }
    let bin_relative = xml_relative.with_extension("bin");
    let bin = root.open(bin_relative, limits)?;
    Ok(OpenvinoIr {
        net_name,
        attributes,
        bin_bytes: bin.len,
    })
}

/// A bounded TFLite header: the schema version, the number of subgraphs and
/// the description of the root table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TfliteHeader {
    /// The FlatBuffers file identifier, always `TFL3`.
    pub identifier: String,
    /// The schema version (field 0); 0 when the file leaves it out, which is
    /// the FlatBuffers default.
    pub version: u32,
    /// How many subgraphs the model has (field 2), when declared.
    pub subgraph_count: Option<u32>,
    /// The writer's description (field 3), display-safe and at most
    /// [`MAX_WAVE2_STRING`] bytes.
    pub description: Option<String>,
}

/// Reads a TFLite header with a bounded FlatBuffers walk: the root offset at
/// 0, the `TFL3` identifier at 4, then the root table's vtable. The fields are
/// those of `table Model` in the TFLite schema: 0 version, 1 operator codes,
/// 2 subgraphs, 3 description.
///
/// # Security
/// Every offset comes from the file. Each one is added with a check and must
/// lie inside the file before it is read (`CWE-190`, `CWE-125`). Lengths are
/// reported, never used to allocate, except the description, which is capped.
pub fn parse_tflite<R: Read + Seek>(r: &mut R) -> Result<TfliteHeader> {
    let len = r.seek(SeekFrom::End(0))?;
    let bad = |what: &str| DetectError::Record(format!("the TFLite {what} is outside the file"));
    let u32_at = |r: &mut R, pos: u64, what: &str| -> Result<u32> {
        if pos.checked_add(4).is_none_or(|end| end > len) {
            return Err(bad(what));
        }
        r.seek(SeekFrom::Start(pos))?;
        let mut b = [0u8; 4];
        r.read_exact(&mut b)?;
        Ok(u32::from_le_bytes(b))
    };
    let root = u64::from(u32_at(r, 0, "root offset")?);
    if u32_at(r, 4, "identifier")?.to_le_bytes() != *b"TFL3" {
        return Err(DetectError::Record(
            "the TFLite identifier TFL3 is missing at byte 4".into(),
        ));
    }
    // The table starts with a signed distance back to its vtable.
    let back = i64::from(u32_at(r, root, "root table")? as i32);
    let vtable = u64::try_from(root as i64 - back).map_err(|_| bad("vtable"))?;
    let vtable_size = u64::from(u32_at(r, vtable, "vtable")? & 0xffff);
    // Position of field `n`, or `None` when the file leaves it out.
    let field = |r: &mut R, n: u64| -> Result<Option<u64>> {
        let slot = 4 + 2 * n;
        if slot + 2 > vtable_size {
            return Ok(None);
        }
        // Read the pair that ends with this slot, so the read stays inside the vtable.
        let off = u64::from(u32_at(r, vtable + slot - 2, "vtable")? >> 16);
        Ok((off != 0).then_some(root + off))
    };
    // A vector or string field holds the distance to its length word.
    let target = |r: &mut R, pos: u64, what: &str| -> Result<(u64, u32)> {
        let at = pos + u64::from(u32_at(r, pos, what)?);
        Ok((at + 4, u32_at(r, at, what)?))
    };
    let version = match field(r, 0)? {
        Some(p) => u32_at(r, p, "version")?,
        None => 0,
    };
    let subgraph_count = match field(r, 2)? {
        Some(p) => Some(target(r, p, "subgraph list")?.1),
        None => None,
    };
    let description = match field(r, 3)? {
        Some(p) => {
            let (at, n) = target(r, p, "description")?;
            r.seek(SeekFrom::Start(at))?;
            let mut buf = Vec::new();
            // SECURITY: the declared length is capped before the read (CWE-400, CWE-789).
            r.take(u64::from(n).min(MAX_WAVE2_STRING as u64))
                .read_to_end(&mut buf)?;
            let (safe, _) = display_safe(&String::from_utf8_lossy(&buf));
            Some(safe.trim().to_string()).filter(|t| !t.is_empty())
        }
        None => None,
    };
    Ok(TfliteHeader {
        identifier: "TFL3".into(),
        version,
        subgraph_count,
        description,
    })
}

/// One line of a header summary: what it is and what the file says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HeaderFact {
    /// Plain-language name of the fact.
    pub label: &'static str,
    /// The value, display-safe.
    pub value: String,
}

/// What the header of a wave-2 file says, ready to show to a person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HeaderSummary {
    /// One sentence for the whole file.
    pub headline: String,
    /// The facts behind it, at most a dozen.
    pub facts: Vec<HeaderFact>,
    /// Role id of the file when its header proves one (`asr` for Whisper).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<&'static str>,
}

fn fact(label: &'static str, value: impl ToString) -> HeaderFact {
    HeaderFact {
        label,
        value: value.to_string(),
    }
}

/// Summarises the header of a single file of a wave-2 format. `format` is the
/// sniffed format id, or `npz` for a ZIP of arrays. `None` means that this
/// crate has no header reader for that format here.
///
/// # Security
/// Uses only the bounded readers above; no payload is read, nothing is
/// unpacked and nothing is run. Member names of an archive are counted, not
/// shown, because they are free text from the file.
pub fn summarise_header<R: Read + Seek>(format: &str, r: &mut R) -> Option<Result<HeaderSummary>> {
    Some(match format {
        "ggml-legacy" => parse_ggml_legacy(r).map(|h| {
            if h.is_whisper() {
                // Encoder layers name the published sizes (tiny 4 ... large 32).
                let size = match h.sizes[4] {
                    4 => "tiny",
                    6 => "base",
                    12 => "small",
                    24 => "medium",
                    32 => "large",
                    _ => "of an unusual size",
                };
                HeaderSummary {
                    headline: format!(
                        "Whisper speech recogniser ({size}) in the whisper.cpp format"
                    ),
                    facts: vec![
                        // 51,864 words is the English-only vocabulary.
                        fact(
                            "Languages",
                            if h.sizes[0] == 51_864 {
                                "English only"
                            } else {
                                "many"
                            },
                        ),
                        fact("Encoder layers", h.sizes[4]),
                        fact("Decoder layers", h.sizes[8]),
                        fact("Width", h.sizes[2]),
                        fact("Mel bins", h.sizes[9]),
                    ],
                    role: Some("asr"),
                }
            } else {
                let mut facts = vec![fact("Family", &h.magic)];
                facts.extend(h.version.map(|v| fact("Version", v)));
                HeaderSummary {
                    headline: "Old GGML file from before GGUF".into(),
                    facts,
                    role: None,
                }
            }
        }),
        "numpy-npy" => parse_npy(r).map(|h| HeaderSummary {
            headline: "One NumPy array".into(),
            facts: vec![
                fact("Number type", &h.descr),
                fact(
                    "Shape",
                    if h.shape.is_empty() {
                        "single value".to_string()
                    } else {
                        // A shape is a handful of numbers; a hostile header may list thousands.
                        let mut s: Vec<String> =
                            h.shape.iter().take(8).map(u64::to_string).collect();
                        if h.shape.len() > 8 {
                            s.push("...".into());
                        }
                        s.join(" x ")
                    },
                ),
            ],
            role: None,
        }),
        "npz" => list_npz(r).map(|l| HeaderSummary {
            headline: format!("NumPy archive with {} arrays", l.members.len()),
            facts: vec![
                fact("Other files inside", l.non_npy_members.len()),
                fact("Problems in the file list", l.problems.len()),
            ],
            role: None,
        }),
        "tflite" => parse_tflite(r).map(|h| {
            let mut facts = vec![fact("Schema version", h.version)];
            facts.extend(h.subgraph_count.map(|n| fact("Subgraphs", n)));
            facts.extend(h.description.map(|d| fact("Description", d)));
            HeaderSummary {
                headline: "TensorFlow Lite model".into(),
                facts,
                role: None,
            }
        }),
        _ => return None,
    })
}

/// A bounded Core ML package report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreMlPackage {
    /// The `itemType` from `Manifest.json` (display-safe; `model` expected).
    pub item_type: String,
    /// The model payload file found under `Data/` (display-safe name).
    pub payload: Option<String>,
}

/// Reads a Core ML `.mlpackage`: `Manifest.json` (bounded) declares the
/// item type; the payload lives under `Data/`.
pub fn read_coreml(
    root: &ApprovedRoot,
    package_relative: &Path,
    limits: &Limits,
) -> Result<CoreMlPackage> {
    let manifest = root.open(package_relative.join("Manifest.json"), limits)?;
    if manifest.len > MAX_COREML_MANIFEST_BYTES {
        return Err(DetectError::Limit(
            "the Core ML Manifest.json exceeds the 64 KiB cap".into(),
        ));
    }
    let mut buf = Vec::new();
    let f = manifest.file;
    f.take(MAX_COREML_MANIFEST_BYTES).read_to_end(&mut buf)?;
    let val: serde_json::Value = serde_json::from_slice(&buf)
        .map_err(|e| DetectError::Record(format!("the Core ML Manifest.json is invalid: {e}")))?;
    let item_type = val
        .get("itemType")
        .and_then(|v| v.as_str())
        .map(|s| {
            let (safe, changed) = display_safe(s);
            if changed || safe.len() > 32 {
                "unknown".to_string()
            } else {
                safe
            }
        })
        .ok_or_else(|| DetectError::Record("the Core ML Manifest.json has no itemType".into()))?;
    let payload = ["model.mlmodel", "model.mlprogram", "model.neuralnetwork"]
        .into_iter()
        .find(|name| {
            root.open(package_relative.join("Data").join(name), limits)
                .is_ok()
        })
        .map(|n| n.to_string());
    Ok(CoreMlPackage { item_type, payload })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("wave2-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn npy_bytes(version: u8, header: &str) -> Vec<u8> {
        let mut v = vec![0x93u8, b'N', b'U', b'M', b'P', b'Y', version, 0];
        if version == 1 {
            v.push((header.len() as u16).to_le_bytes()[0]);
            v.push((header.len() as u16).to_le_bytes()[1]);
        } else {
            v.truncate(8);
            v.extend_from_slice(&(header.len() as u32).to_le_bytes());
        }
        v.extend_from_slice(header.as_bytes());
        v
    }

    #[test]
    fn npy_headers_parse_bounded_and_flag_object_arrays() {
        let mut r = std::io::Cursor::new(npy_bytes(
            1,
            "{'descr': '<f4', 'fortran_order': False, 'shape': (2, 3), }",
        ));
        let h = parse_npy(&mut r).unwrap();
        assert_eq!(h.version, 1);
        assert_eq!(h.descr, "<f4");
        assert!(!h.fortran_order);
        assert_eq!(h.shape, vec![2, 3]);
        assert_eq!(h.data_bytes, 2 * 3 * 4);
        assert!(!h.object_dtype);
        // Version 2 (u32 header length).
        let mut r = std::io::Cursor::new(npy_bytes(
            2,
            "{'descr': '|u1', 'fortran_order': True, 'shape': (5,), }",
        ));
        let h = parse_npy(&mut r).unwrap();
        assert_eq!(h.version, 2);
        assert!(h.fortran_order);
        assert_eq!(h.data_bytes, 5);
        // Malformed corpus: bad magic, bad version, non-dict, missing keys,
        // non-numeric shape.
        let mut bad = npy_bytes(1, "{'descr': '<f4', 'shape': (2,), }");
        bad[0] = 0x00;
        assert!(parse_npy(&mut std::io::Cursor::new(bad)).is_err());
        assert!(parse_npy(&mut std::io::Cursor::new(npy_bytes(9, "{}"))).is_err());
        assert!(parse_npy(&mut std::io::Cursor::new(npy_bytes(1, "not a dict"))).is_err());
        assert!(parse_npy(&mut std::io::Cursor::new(npy_bytes(1, "{'shape': (2,), }"))).is_err());
        assert!(parse_npy(&mut std::io::Cursor::new(npy_bytes(
            1,
            "{'descr': '<f4', 'shape': (two,), }"
        )))
        .is_err());
        // Object dtype is flagged (T4 on page 02), not executed.
        let obj = parse_npy(&mut std::io::Cursor::new(npy_bytes(
            1,
            "{'descr': '|O', 'shape': (1,), }",
        )))
        .unwrap();
        assert!(obj.object_dtype);
        // An over-cap header is refused (CWE-400).
        let big = " ".repeat(MAX_NPY_HEADER_BYTES as usize + 1);
        let over = npy_bytes(1, &format!("{{'descr': '{}', }}", &big[..64]));
        let r = std::io::Cursor::new(over);
        // Rewrite the declared length to exceed the cap: use version 2.
        let mut v2 = vec![0x93u8, b'N', b'U', b'M', b'P', b'Y', 2, 0];
        v2.extend_from_slice(&(MAX_NPY_HEADER_BYTES + 1).to_le_bytes());
        v2.extend_from_slice(b"{'descr': '<f4', }");
        let _ = r;
        assert!(parse_npy(&mut std::io::Cursor::new(v2)).is_err());
    }

    /// A minimal stored-only ZIP (no payload beyond headers) for the npz
    /// tests: local header + payload + central directory + EOCD.
    fn stored_zip(members: &[(&str, &[u8])]) -> Vec<u8> {
        fn crc32(data: &[u8]) -> u32 {
            let mut table = [0u32; 256];
            for (i, e) in table.iter_mut().enumerate() {
                let mut c = i as u32;
                for _ in 0..8 {
                    c = if c & 1 != 0 {
                        0xEDB88320 ^ (c >> 1)
                    } else {
                        c >> 1
                    };
                }
                *e = c;
            }
            let mut crc = 0xFFFF_FFFFu32;
            for b in data {
                crc = table[((crc ^ *b as u32) & 0xFF) as usize] ^ (crc >> 8);
            }
            crc ^ 0xFFFF_FFFF
        }
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, payload) in members {
            let lfh_off = out.len() as u32;
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes()); // version
            out.extend_from_slice(&0u16.to_le_bytes()); // flags: stored
            out.extend_from_slice(&0u16.to_le_bytes()); // method: stored
            out.extend_from_slice(&0u16.to_le_bytes()); // time
            out.extend_from_slice(&0u16.to_le_bytes()); // date
            out.extend_from_slice(&crc32(payload).to_le_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(payload);
            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&crc32(payload).to_le_bytes());
            central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes()); // extra
            central.extend_from_slice(&0u16.to_le_bytes()); // comment
            central.extend_from_slice(&0u16.to_le_bytes()); // disk
            central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            central.extend_from_slice(&lfh_off.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let cd_off = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes()); // disk
        out.extend_from_slice(&0u16.to_le_bytes()); // cd disk
        out.extend_from_slice(&(members.len() as u16).to_le_bytes());
        out.extend_from_slice(&(members.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // comment len
        out
    }

    #[test]
    fn npz_lists_members_without_extracting_anything() {
        let inner = npy_bytes(
            1,
            "{'descr': '<f2', 'fortran_order': False, 'shape': (4,), }",
        );
        let zip = stored_zip(&[("weights/enc.npy", &inner), ("weights/dec.npy", &inner)]);
        let listing = list_npz(&mut std::io::Cursor::new(zip)).unwrap();
        assert_eq!(listing.members, vec!["weights/enc.npy", "weights/dec.npy"]);
        assert!(listing.problems.is_empty());
        assert!(listing.non_npy_members.is_empty());
        // A hostile archive: traversal names are findings, never paths.
        let evil = stored_zip(&[("../escape.npy", &inner)]);
        let listing = list_npz(&mut std::io::Cursor::new(evil)).unwrap();
        assert!(listing.problems.iter().any(|p| p.contains("parent")
            || p.contains("traversal")
            || p.contains("inconsistent")
            || !p.is_empty()));
        // Non-npy members are named honestly.
        let mixed = stored_zip(&[("weights/enc.npy", &inner), ("README.txt", b"hi")]);
        let listing = list_npz(&mut std::io::Cursor::new(mixed)).unwrap();
        assert_eq!(listing.non_npy_members, vec!["README.txt"]);
        // Not a zip at all.
        assert!(list_npz(&mut std::io::Cursor::new(vec![0u8; 32])).is_err());
    }

    /// The magic and the sizes of a file, the way the old writers stored them:
    /// every number a little-endian `u32`.
    fn ggml_bytes(magic: u32, words: &[u32]) -> Vec<u8> {
        let mut v = magic.to_le_bytes().to_vec();
        words
            .iter()
            .for_each(|w| v.extend_from_slice(&w.to_le_bytes()));
        v
    }

    /// Sizes of whisper.cpp's `ggml-tiny.bin`.
    const TINY: [u32; 11] = [51_865, 1500, 384, 6, 4, 448, 384, 6, 4, 80, 1];

    #[test]
    fn legacy_ggml_headers_parse_as_the_writers_stored_them() {
        let read = |b: Vec<u8>| parse_ggml_legacy(&mut std::io::Cursor::new(b));
        let tiny = ggml_bytes(0x6767_6d6c, &TINY);
        assert_eq!(&tiny[..4], b"lmgg", "the registry's bytes 6c6d6767");
        let h = read(tiny.clone()).unwrap();
        assert_eq!((h.magic.as_str(), h.version), ("ggml", None));
        assert!(h.is_whisper());
        let s = summarise_header("ggml-legacy", &mut std::io::Cursor::new(tiny))
            .unwrap()
            .unwrap();
        assert_eq!(s.role, Some("asr"));
        assert!(s.headline.contains("tiny"), "{}", s.headline);

        // Same magic, other sizes: not called Whisper.
        let mut other = TINY;
        other[1] = 1024;
        assert!(!read(ggml_bytes(0x6767_6d6c, &other)).unwrap().is_whisper());

        let h = read(ggml_bytes(
            0x6767_6a74,
            &[3, 32_000, 4096, 256, 32, 32, 128, 2],
        ))
        .unwrap();
        assert_eq!((h.magic.as_str(), h.version), ("ggjt", Some(3)));
        assert_eq!(h.sizes.len(), 7);

        // Malformed: other magic, unknown version, cut short.
        assert!(read(b"GGUF\x03\0\0\0".to_vec()).is_err());
        assert!(read(ggml_bytes(0x6767_6d66, &[9, 1, 1, 1, 1, 1, 1, 1])).is_err());
        assert!(read(ggml_bytes(0x6767_6d6c, &TINY[..5])).is_err());
        assert!(read(b"lmg".to_vec()).is_err());
    }

    #[test]
    fn the_external_reference_check_is_two_steps() {
        let dir = scratch("extref");
        let folder = dir.join("models").join("onnx-model");
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("weights.bin"), b"external-payload").unwrap();
        let root = ApprovedRoot::new(dir.join("models")).unwrap();
        let limits = Limits::default();
        // Step 1 + 2 happy path: a plain relative name inside the folder.
        let confined =
            check_external_reference(&root, Path::new("onnx-model"), "weights.bin", &limits)
                .unwrap();
        assert_eq!(confined.len, "external-payload".len() as u64);
        // Step 1 refusals: absolute, traversal, drive, scheme, control bytes.
        for bad in [
            "/etc/passwd",
            "../outside.bin",
            "C:\\x.bin",
            "https://x/y",
            "a\0b",
        ] {
            assert!(
                check_external_reference(&root, Path::new("onnx-model"), bad, &limits).is_err(),
                "{bad} must be refused"
            );
        }
        // Step 2 refusal: the written path is a plain relative name, but
        // the resolved target leaves the root through a link (CWE-59).
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc/passwd", folder.join("escape.bin")).unwrap();
            let err =
                check_external_reference(&root, Path::new("onnx-model"), "escape.bin", &limits);
            assert!(err.is_err(), "a link out of the root is refused");
            // A link to a sibling inside the root is fine.
            fs::write(dir.join("models").join("inside.bin"), b"ok").unwrap();
            std::os::unix::fs::symlink("../inside.bin", folder.join("inside-link.bin")).unwrap();
            let ok = check_external_reference(
                &root,
                Path::new("onnx-model"),
                "inside-link.bin",
                &limits,
            );
            assert!(ok.is_ok(), "an in-root link resolves");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ctranslate2_mlx_coreml_folders_read_bounded() {
        let dir = scratch("folders");
        // CTranslate2: model.bin (u32 version 6) + shared vocabulary.
        let ct2 = dir.join("ct2").join("model");
        fs::create_dir_all(&ct2).unwrap();
        fs::write(ct2.join("model.bin"), 6u32.to_le_bytes()).unwrap();
        fs::write(ct2.join("shared_vocabulary.txt"), b"<pad>\n</s>\n").unwrap();
        let root = ApprovedRoot::new(&dir).unwrap();
        let limits = Limits::default();
        let report = read_ctranslate2(&root, Path::new("ct2/model"), &limits).unwrap();
        assert_eq!(report.model_version, 6);
        assert_eq!(report.vocabulary, vec!["shared_vocabulary.txt"]);
        assert!(!report.has_config);
        // A version outside the declared set is refused.
        fs::write(ct2.join("model.bin"), 9u32.to_le_bytes()).unwrap();
        assert!(read_ctranslate2(&root, Path::new("ct2/model"), &limits).is_err());
        // Missing model.bin is refused.
        fs::remove_file(ct2.join("model.bin")).unwrap();
        assert!(read_ctranslate2(&root, Path::new("ct2/model"), &limits).is_err());

        // MLX: config.json + weights.npz.
        let mlx = dir.join("mlx").join("model");
        fs::create_dir_all(&mlx).unwrap();
        fs::write(
            mlx.join("config.json"),
            br#"{"model_type": "llama", "model": "tiny"}"#,
        )
        .unwrap();
        fs::write(mlx.join("weights.npz"), b"PK\x05\x06").unwrap();
        let mlx_report = read_mlx(&root, Path::new("mlx/model"), &limits).unwrap();
        assert_eq!(mlx_report.model_type.as_deref(), Some("llama"));
        assert_eq!(mlx_report.weights.as_deref(), Some("weights.npz"));
        // Missing config is refused.
        assert!(read_mlx(&root, Path::new("mlx/missing"), &limits).is_err());

        // Core ML: Manifest.json + Data payload.
        let cml = dir.join("cml").join("net.mlpackage");
        fs::create_dir_all(cml.join("Data")).unwrap();
        fs::write(cml.join("Manifest.json"), br#"{"itemType": "model"}"#).unwrap();
        fs::write(cml.join("Data").join("model.mlmodel"), b"protobuf-bytes").unwrap();
        let cml_report = read_coreml(&root, Path::new("cml/net.mlpackage"), &limits).unwrap();
        assert_eq!(cml_report.item_type, "model");
        assert_eq!(cml_report.payload.as_deref(), Some("model.mlmodel"));
        // A manifest without itemType is refused.
        fs::write(cml.join("Manifest.json"), br#"{"x": 1}"#).unwrap();
        assert!(read_coreml(&root, Path::new("cml/net.mlpackage"), &limits).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn voice_pairs_and_openvino_parse_bounded() {
        let dir = scratch("pairs");
        let voice = dir.join("voice");
        fs::create_dir_all(&voice).unwrap();
        let root = ApprovedRoot::new(&dir).unwrap();
        let limits = Limits::default();
        // The voice pair needs a real ONNX header; a non-ONNX payload is
        // refused with a named reason before the sidecar is read.
        fs::write(voice.join("v.onnx"), b"not-a-proto").unwrap();
        fs::write(
            voice.join("v.onnx.json"),
            br#"{"audio": {"sample_rate": 22050}, "num_speakers": 1}"#,
        )
        .unwrap();
        let err = read_voice_pair(&root, Path::new("voice/v.onnx"), &limits);
        assert!(err.is_err(), "a non-ONNX payload is refused");

        // OpenVINO: the .xml/.bin pair.
        fs::create_dir_all(dir.join("ov").join("ir")).unwrap();
        fs::write(
            dir.join("ov").join("ir").join("model.xml"),
            br#"<?xml version="1.0"?><net name="detynet" version="10"><layers/></net>"#,
        )
        .unwrap();
        fs::write(dir.join("ov").join("ir").join("model.bin"), vec![0u8; 2048]).unwrap();
        let ov = read_openvino(&root, Path::new("ov/ir/model.xml"), &limits).unwrap();
        assert_eq!(ov.net_name, "detynet");
        assert_eq!(ov.bin_bytes, 2048);
        assert!(ov
            .attributes
            .iter()
            .any(|(k, v)| k == "version" && v == "10"));
        // Missing .bin sibling is refused.
        fs::remove_file(dir.join("ov").join("ir").join("model.bin")).unwrap();
        assert!(read_openvino(&root, Path::new("ov/ir/model.xml"), &limits).is_err());
        // Hostile XML: no <net> tag in the scanned prefix.
        fs::create_dir_all(dir.join("ov").join("bad")).unwrap();
        fs::write(
            dir.join("ov").join("bad").join("model.xml"),
            b"<html></html>",
        )
        .unwrap();
        fs::write(dir.join("ov").join("bad").join("model.bin"), vec![0u8; 8]).unwrap();
        assert!(read_openvino(&root, Path::new("ov/bad/model.xml"), &limits).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    /// A small `table Model` as a FlatBuffers writer lays it out: root offset,
    /// identifier, vtable at 8 (four fields), table at 20, then the subgraph
    /// vector (length 2) and the description.
    fn tflite_bytes() -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&20u32.to_le_bytes());
        b.extend_from_slice(b"TFL3");
        // vtable size, table size, then version, operator codes (absent), subgraphs, description.
        for v in [12u16, 16, 4, 0, 8, 12] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&12i32.to_le_bytes()); // table at 20, vtable 12 bytes back
        b.extend_from_slice(&3u32.to_le_bytes()); // version, at 24
        b.extend_from_slice(&8u32.to_le_bytes()); // subgraphs, at 28: vector at 36
        b.extend_from_slice(&16u32.to_le_bytes()); // description, at 32: string at 48
        b.extend_from_slice(&2u32.to_le_bytes()); // two subgraphs
        b.extend_from_slice(&[0u8; 8]);
        b.extend_from_slice(&4u32.to_le_bytes());
        b.extend_from_slice(b"TOCO");
        b
    }

    #[test]
    fn tflite_headers_follow_the_schema_and_refuse_hostile_offsets() {
        let read = |b: Vec<u8>| parse_tflite(&mut std::io::Cursor::new(b));
        let h = read(tflite_bytes()).unwrap();
        assert_eq!((h.version, h.subgraph_count), (3, Some(2)));
        assert_eq!(h.description.as_deref(), Some("TOCO"));
        assert!(read(vec![0u8; 16]).is_err(), "no identifier");
        // Every offset in turn points outside the file, or before its start.
        for (at, v) in [
            (0, 9_999u32),
            (20, i32::MAX as u32),
            (20, i32::MIN as u32),
            (28, u32::MAX),
            (32, u32::MAX),
        ] {
            let mut bad = tflite_bytes();
            bad[at..at + 4].copy_from_slice(&v.to_le_bytes());
            assert!(read(bad).is_err(), "offset at {at} = {v}");
        }
        // A string that claims 4 GiB is read up to the cap, not allocated.
        let mut long = tflite_bytes();
        long[48..52].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(read(long).unwrap().description.as_deref(), Some("TOCO"));
        // Any cut of the file is an answer or an error, never a panic.
        for n in 0..tflite_bytes().len() {
            let _ = read(tflite_bytes()[..n].to_vec());
        }
    }

    #[test]
    fn every_reader_is_display_safe_and_bounded() {
        // The string caps and the declared-count caps are the boundedness
        // contract; the corpus above exercises each refusal. This test
        // pins the constants so a loosening is a review event.
        assert_eq!(MAX_NPY_HEADER_BYTES, 64 * 1024);
        assert_eq!(MAX_NPZ_MEMBERS, 4096);
        assert_eq!(MAX_OPENVINO_SCAN_BYTES, 64 * 1024);
        assert_eq!(MAX_MLX_CONFIG_BYTES, 256 * 1024);
        assert_eq!(MAX_COREML_MANIFEST_BYTES, 64 * 1024);
        assert_eq!(MAX_WAVE2_STRING, 256);
        // The wave-2 ids are declared in the format registry at T3.
        let registry = crate::registry::FormatRegistry::builtin();
        for id in [
            "numpy-npy",
            "tflite",
            "openvino-ir",
            "ctranslate2-folder",
            "ggml-legacy",
        ] {
            assert!(
                registry.formats().iter().any(|f| f.id == id),
                "{id} in registry"
            );
        }
    }
}
