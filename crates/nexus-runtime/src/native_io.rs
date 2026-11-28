// =============================================================================
// File: crates/nexus-runtime/src/native_io.rs
// Purpose: Shared tensor I/O for the native production backends (merge, LoRA
//          merge, quantise, train, fine-tune): validated input paths, float
//          codecs (F32 / F16 / BF16), cosine similarity, and a deterministic
//          streaming `.safetensors` writer that hashes what it writes.
//          Part of the real backends that replace the SECURITY-WARNING
//          scaffolds (finding RRB-W3-01 / F1 of docs/qa/real-run/w3-merge.md).
// Inputs:  Operator-supplied local file paths (untrusted strings) and
//          `.safetensors` files (untrusted bytes).
// Outputs: Decoded `f32` vectors, a `.safetensors` file written under the job
//          folder and its SHA-256.
// Trust boundary: path strings and checkpoint bytes are untrusted. Paths are
//          allow-listed here; tensor bytes are read only through
//          `nexus_ollama::SafetensorsModel`, which bounds-checks the header
//          and every tensor offset.
// Security controls:
//   - CWE-22 / CWE-59: `validate_input_file` requires an absolute path with no
//     `..` component that is a regular, non-symlink file with an allowed
//     extension and a size cap; the writer opens its output with
//     `create_new` so it never follows or overwrites an existing entry.
//   - CWE-125 / CWE-190: sizes are computed with checked arithmetic; shapes
//     are validated against byte lengths before use.
//   - CWE-400: a byte cap bounds what the writer will produce.
//   - CWE-200: every error string is fixed and path-free.
//   - NIST SI-10 (input validation), SC-28 (no secrets handled here).
//   - UNX-D18: the writer only ever produces `.safetensors`, never pickle.
// Dependencies: `nexus-ollama` (bounds-checked safetensors reader, f16/bf16
//          conversion; already a workspace crate), `sha2` (digest of the
//          output). No new third-party crate.
// =============================================================================

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

/// Result type whose error is a fixed, path-free message (`CWE-209`).
pub type NResult<T> = Result<T, String>;

/// A tensor element type the native backends read and write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dt {
    F32,
    F16,
    Bf16,
}

impl Dt {
    /// Parses a safetensors dtype string; other dtypes are refused by the
    /// callers (a merge never silently drops or casts an unsupported tensor).
    pub fn parse(s: &str) -> Option<Dt> {
        match s {
            "F32" => Some(Dt::F32),
            "F16" => Some(Dt::F16),
            "BF16" => Some(Dt::Bf16),
            _ => None,
        }
    }

    /// The safetensors dtype string.
    pub fn name(self) -> &'static str {
        match self {
            Dt::F32 => "F32",
            Dt::F16 => "F16",
            Dt::Bf16 => "BF16",
        }
    }

    /// Bytes per element.
    pub fn bytes(self) -> usize {
        match self {
            Dt::F32 => 4,
            Dt::F16 | Dt::Bf16 => 2,
        }
    }
}

/// Decodes little-endian element bytes to `f32`. `raw.len()` must be a
/// multiple of the element size (checked by the caller from the shape).
pub fn decode(dt: Dt, raw: &[u8]) -> Vec<f32> {
    match dt {
        Dt::F32 => raw
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| f32::from_le_bytes(*c))
            .collect(),
        Dt::F16 => raw
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| nexus_ollama::quant::f16_to_f32(u16::from_le_bytes(*c)))
            .collect(),
        Dt::Bf16 => raw
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| nexus_ollama::quant::bf16_to_f32(u16::from_le_bytes(*c)))
            .collect(),
    }
}

/// `f32` to bfloat16 with round-to-nearest-even; non-finite values keep their
/// top bits. This is bit-for-bit the rounding of the NumPy reference merger
/// (`research/merge-reference/merge_reference.py`, `to_bytes`).
pub fn f32_to_bf16_bits(v: f32) -> u16 {
    let u = v.to_bits();
    if !v.is_finite() {
        return (u >> 16) as u16;
    }
    let rnd = ((u >> 16) & 1).wrapping_add(0x7FFF);
    (u.wrapping_add(rnd) >> 16) as u16
}

/// Encodes `f32` values to little-endian bytes of the given dtype.
pub fn encode(dt: Dt, vals: &[f32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(vals.len() * dt.bytes());
    match dt {
        Dt::F32 => {
            for v in vals {
                out.extend_from_slice(&v.to_le_bytes());
            }
        }
        Dt::F16 => {
            for v in vals {
                out.extend_from_slice(&nexus_ollama::quant::f32_to_f16(*v).to_le_bytes());
            }
        }
        Dt::Bf16 => {
            for v in vals {
                out.extend_from_slice(&f32_to_bf16_bits(*v).to_le_bytes());
            }
        }
    }
    out
}

/// Cosine similarity of two equal-length slices, accumulated in `f64`.
/// Two all-zero tensors count as identical (1.0); one zero tensor against a
/// non-zero one is 0.0. Non-finite inputs give `NaN`, which every gate treats
/// as a failure (a comparison with `NaN` is never `>=`).
pub fn cosine(a: &[f32], b: &[f32]) -> f64 {
    let (mut dot, mut na, mut nb) = (0f64, 0f64, 0f64);
    for (x, y) in a.iter().zip(b) {
        let (x, y) = (*x as f64, *y as f64);
        dot += x * y;
        na += x * x;
        nb += y * y;
    }
    if na == 0.0 && nb == 0.0 {
        return 1.0;
    }
    if na == 0.0 || nb == 0.0 {
        return 0.0;
    }
    dot / (na.sqrt() * nb.sqrt())
}

/// Validates an operator-supplied local input file and returns its path
/// (`CWE-22`, `CWE-59`).
///
/// * `ext` - the one allowed extension, lower-case, without a dot.
/// * `max_bytes` - the file size cap (`CWE-400`).
///
/// Preconditions: none. Security: the string must be absolute, free of `..`
/// and NUL, name an existing regular file that is not a symbolic link, with
/// the allowed extension and a size within the cap. A symlinked parent
/// directory is not followed-checked (documented limit; the folder is chosen
/// by the operator, and the file is opened read-only).
pub fn validate_input_file(path: &str, ext: &str, max_bytes: u64) -> NResult<PathBuf> {
    let t = path.trim();
    if t.is_empty() || t.len() > 4096 || t.contains('\0') {
        return Err("input path refused".into());
    }
    let p = Path::new(t);
    if !p.is_absolute() {
        return Err("input path must be absolute".into());
    }
    if p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("input path refused".into());
    }
    let ok_ext = p
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case(ext))
        .unwrap_or(false);
    if !ok_ext {
        return Err(format!("input must be a .{ext} file"));
    }
    let md = std::fs::symlink_metadata(p).map_err(|_| "input file not found".to_string())?;
    if md.file_type().is_symlink() || !md.is_file() {
        return Err("input must be a regular file".into());
    }
    if md.len() > max_bytes {
        return Err("input file exceeds the size cap".into());
    }
    Ok(p.to_path_buf())
}

/// SHA-256 of a whole file, streamed (`CWE-400`: constant memory).
pub fn sha256_file(path: &Path) -> NResult<String> {
    let mut f = std::fs::File::open(path).map_err(|_| "file could not be read".to_string())?;
    let mut h = Sha256::new();
    std::io::copy(&mut f, &mut h).map_err(|_| "file could not be read".to_string())?;
    Ok(format!("{:x}", h.finalize()))
}

/// One tensor of an output file, declared before any data is produced so the
/// header (which comes first in the file) is known up front.
#[derive(Debug, Clone)]
pub struct PlannedTensor {
    pub name: String,
    pub dtype: Dt,
    pub shape: Vec<usize>,
}

impl PlannedTensor {
    /// Element count with checked multiplication (`CWE-190`).
    pub fn elements(&self) -> NResult<usize> {
        self.shape
            .iter()
            .try_fold(1usize, |a, d| a.checked_mul(*d))
            .ok_or_else(|| "tensor shape overflows".to_string())
    }
}

/// Streams a `.safetensors` file: the header is written first from `plan`,
/// then `produce(i)` is called once per tensor in order and its bytes are
/// appended and hashed. The file is written to `<out>.part` (created with
/// `create_new`, so an existing file or symlink is never reused) and renamed
/// into place on success; on any error the partial file is removed.
///
/// `metadata` pairs are written last, in the given order, so the output of a
/// merge is byte-identical to the NumPy reference merger for the same inputs.
///
/// Returns the SHA-256 (hex) of the final file. Security: bounded by
/// `max_bytes` (`CWE-400`); sizes use checked arithmetic (`CWE-190`); the
/// result is `.safetensors` only (`UNX-D18`).
pub fn write_streaming<F>(
    out: &Path,
    metadata: &[(&str, String)],
    plan: &[PlannedTensor],
    max_bytes: u64,
    mut produce: F,
) -> NResult<String>
where
    F: FnMut(usize, &PlannedTensor) -> NResult<Vec<u8>>,
{
    // Header: tensors in plan order, then `__metadata__`.
    let mut header = String::from("{");
    let mut offset: u64 = 0;
    for t in plan {
        let len = (t.elements()? as u64)
            .checked_mul(t.dtype.bytes() as u64)
            .ok_or_else(|| "tensor size overflows".to_string())?;
        let end = offset
            .checked_add(len)
            .ok_or_else(|| "output size overflows".to_string())?;
        header
            .push_str(&serde_json::to_string(&t.name).map_err(|_| "bad tensor name".to_string())?);
        header.push_str(&format!(
            ":{{\"dtype\":\"{}\",\"shape\":{},\"data_offsets\":[{},{}]}},",
            t.dtype.name(),
            serde_json::to_string(&t.shape).map_err(|_| "bad shape".to_string())?,
            offset,
            end
        ));
        offset = end;
    }
    if !metadata.is_empty() {
        header.push_str("\"__metadata__\":{");
        for (i, (k, v)) in metadata.iter().enumerate() {
            if i > 0 {
                header.push(',');
            }
            header.push_str(&serde_json::to_string(k).map_err(|_| "bad metadata".to_string())?);
            header.push(':');
            header.push_str(&serde_json::to_string(v).map_err(|_| "bad metadata".to_string())?);
        }
        header.push_str("}}");
    } else if header.ends_with(',') {
        header.pop();
        header.push('}');
    } else {
        header.push('}');
    }
    while header.len() % 8 != 0 {
        header.push(' ');
    }
    let total = 8u64
        .checked_add(header.len() as u64)
        .and_then(|v| v.checked_add(offset))
        .ok_or_else(|| "output size overflows".to_string())?;
    if total > max_bytes {
        return Err("output would exceed the disk cap".into());
    }

    let part = PathBuf::from(format!("{}.part", out.display()));
    let result = (|| -> NResult<String> {
        // SECURITY: create_new = O_EXCL, never reuse or follow an existing entry (CWE-59).
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&part)
            .map_err(|_| "output could not be created".to_string())?;
        let mut hasher = Sha256::new();
        let hlen = (header.len() as u64).to_le_bytes();
        f.write_all(&hlen)
            .map_err(|_| "output write failed".to_string())?;
        f.write_all(header.as_bytes())
            .map_err(|_| "output write failed".to_string())?;
        hasher.update(hlen);
        hasher.update(header.as_bytes());
        for (i, t) in plan.iter().enumerate() {
            let bytes = produce(i, t)?;
            let expect = t.elements()? * t.dtype.bytes();
            if bytes.len() != expect {
                return Err("internal size mismatch".into());
            }
            f.write_all(&bytes)
                .map_err(|_| "output write failed".to_string())?;
            hasher.update(&bytes);
        }
        f.flush().map_err(|_| "output write failed".to_string())?;
        drop(f);
        std::fs::rename(&part, out).map_err(|_| "output could not be finalised".to_string())?;
        Ok(format!("{:x}", hasher.finalize()))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    result
}

/// A named-tensor view over a validated `.safetensors` file: the bounds-checked
/// `nexus-ollama` reader plus helpers that refuse unsupported dtypes.
pub struct StSource {
    model: nexus_ollama::SafetensorsModel,
}

impl StSource {
    /// Opens a `.safetensors` file through the bounds-checked reader
    /// (`CWE-125`). Sharded checkpoints are refused: one file per input.
    pub fn open(path: &Path) -> NResult<StSource> {
        let model = nexus_ollama::SafetensorsModel::open(path)
            .map_err(|_| "input is not a valid safetensors file".to_string())?;
        if model.tensors.iter().any(|t| t.shard_idx != 0) {
            return Err("sharded inputs are not supported".into());
        }
        Ok(StSource { model })
    }

    /// Tensor names ordered by data offset (the order the NumPy reference
    /// merger writes them in).
    pub fn names(&self) -> Vec<String> {
        let mut v: Vec<&nexus_ollama::SafetensorsTensorInfo> = self.model.tensors.iter().collect();
        v.sort_by_key(|t| t.abs_offset);
        v.into_iter().map(|t| t.name.clone()).collect()
    }

    /// Dtype and shape of a tensor, refusing dtypes the writer cannot
    /// round-trip (a merge never silently casts).
    pub fn meta(&self, name: &str) -> NResult<(Dt, Vec<usize>)> {
        let info = self
            .model
            .tensor_info(name)
            .ok_or_else(|| "tensor missing".to_string())?;
        let dt = Dt::parse(&info.dtype).ok_or_else(|| "unsupported tensor dtype".to_string())?;
        Ok((dt, info.shape.clone()))
    }

    /// Decodes one tensor to `f32`.
    pub fn read(&self, name: &str) -> NResult<Vec<f32>> {
        let info = self
            .model
            .tensor_info(name)
            .ok_or_else(|| "tensor missing".to_string())?;
        let dt = Dt::parse(&info.dtype).ok_or_else(|| "unsupported tensor dtype".to_string())?;
        let raw = self
            .model
            .tensor_bytes(info)
            .map_err(|_| "tensor out of bounds".to_string())?;
        if raw.len() != info.num_elements * dt.bytes() {
            return Err("tensor byte length does not match its shape".into());
        }
        Ok(decode(dt, raw))
    }

    /// Largest tensor size in elements (for the memory pre-check).
    pub fn max_elements(&self) -> usize {
        self.model
            .tensors
            .iter()
            .map(|t| t.num_elements)
            .max()
            .unwrap_or(0)
    }

    /// Total payload bytes.
    pub fn total_bytes(&self) -> u64 {
        self.model.total_file_bytes
    }
}

/// Checks that two sources describe the same tensors: identical name sets,
/// shapes and dtypes. A mismatch is a refusal, never a silent skip
/// (`merge` of unlike architectures must fail).
pub fn same_layout(a: &StSource, b: &StSource) -> NResult<()> {
    let mut na = a.names();
    let mut nb = b.names();
    na.sort();
    nb.sort();
    if na != nb {
        return Err("tensor name sets differ: refusing to merge unlike architectures".into());
    }
    for n in &na {
        if a.meta(n)? != b.meta(n)? {
            return Err("tensor shape or dtype differs between inputs".into());
        }
    }
    Ok(())
}

/// Metadata map helper for tests and reports.
pub fn meta_map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}
