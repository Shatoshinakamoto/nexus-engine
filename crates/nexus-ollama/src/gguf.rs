// =============================================================================
// File: crates/nexus-ollama/src/gguf.rs
// Purpose: Zero-copy `memmap2` GGUF v2/v3 reader extracting all metadata KV
//          types (scalars, strings, booleans, floats, nested arrays), respecting
//          `general.alignment`, normalizing GGML `[ne0, ne1]` shapes to
//          row-major `[rows, cols]`, and streaming tensor dequantization via
//          `crate::quant`.
// Inputs/Outputs: Maps `.gguf` files read-only and exposes metadata, tensor
//                 slices, FP32 dequantization, and embedded tokenizer metadata.
// Trust Boundaries: Untrusted GGUF binary files on disk.
// Security Controls:
//   - NIST SP 800-53 SI-10 (Information Input Validation).
//   - OWASP ASVS L2 V5.1 (Input Validation): Explicit magic, version, UTF-8,
//     and tensor data range checks.
//   - CWE-125 (Out-of-bounds Read prevention): Every read checked against mmap len.
//   - CWE-190 (Integer Overflow): Checked arithmetic on all offsets & sizes.
//   - CWE-400 (Resource Exhaustion): Hard bounds on KV count, tensor count,
//     string length, array length, nesting depth, and alignment.
// Dependencies: `memmap2`, `serde`, `crate::error`, `crate::quant`, `crate::nexus_format`.
// =============================================================================

use crate::error::{fmt_err, Error, Result};
use crate::nexus_format::NexusTokenizer;
use crate::quant::GgmlType;
use memmap2::Mmap;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::path::{Path, PathBuf};

/// Maximum GGUF KV entries accepted (`CWE-400`).
pub const MAX_GGUF_KV_COUNT: u64 = 1_000_000;
/// Maximum GGUF tensor entries accepted (`CWE-400`).
pub const MAX_GGUF_TENSOR_COUNT: u64 = 1_000_000;
/// Maximum GGUF string byte length (`CWE-400`).
pub const MAX_GGUF_STRING_LEN: u64 = 64 * 1024 * 1024;
/// Maximum GGUF array length (`CWE-400`).
pub const MAX_GGUF_ARRAY_LEN: u64 = 16_777_216;
/// Maximum GGUF data alignment (`CWE-400`).
pub const MAX_GGUF_ALIGNMENT: usize = 1 << 20;
/// Maximum GGUF nested array recursion depth (`CWE-674`).
const MAX_ARRAY_DEPTH: usize = 4;

/// Typed value stored in a GGUF metadata key-value entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum GgufValue {
    U8(u8),
    I8(i8),
    U16(u16),
    I16(i16),
    U32(u32),
    I32(i32),
    F32(f32),
    Bool(bool),
    String(String),
    Array(Vec<GgufValue>),
    U64(u64),
    I64(i64),
    F64(f64),
}

impl GgufValue {
    /// Returns string slice if this value is [`GgufValue::String`].
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns non-negative integer as `u64` if representable.
    pub fn as_u64(&self) -> Option<u64> {
        match *self {
            Self::U8(v) => Some(v as u64),
            Self::I8(v) if v >= 0 => Some(v as u64),
            Self::U16(v) => Some(v as u64),
            Self::I16(v) if v >= 0 => Some(v as u64),
            Self::U32(v) => Some(v as u64),
            Self::I32(v) if v >= 0 => Some(v as u64),
            Self::U64(v) => Some(v),
            Self::I64(v) if v >= 0 => Some(v as u64),
            _ => None,
        }
    }

    /// Returns non-negative integer as `usize` if representable.
    pub fn as_usize(&self) -> Option<usize> {
        self.as_u64().and_then(|v| usize::try_from(v).ok())
    }

    /// Returns numeric value coerced to `f32`.
    pub fn as_f32(&self) -> Option<f32> {
        match *self {
            Self::F32(v) => Some(v),
            Self::F64(v) => Some(v as f32),
            Self::U32(v) => Some(v as f32),
            Self::I32(v) => Some(v as f32),
            Self::U64(v) => Some(v as f32),
            Self::I64(v) => Some(v as f32),
            _ => None,
        }
    }

    /// Returns boolean value if [`GgufValue::Bool`].
    pub fn as_bool(&self) -> Option<bool> {
        match *self {
            Self::Bool(b) => Some(b),
            _ => None,
        }
    }

    /// Returns a vector of strings if this value is an array of strings.
    pub fn as_string_array(&self) -> Option<Vec<String>> {
        match self {
            Self::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(item.as_str()?.to_string());
                }
                Some(out)
            }
            _ => None,
        }
    }

    /// Returns a vector of `f32` values if this value is an array of floats/numbers.
    pub fn as_f32_array(&self) -> Option<Vec<f32>> {
        match self {
            Self::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(item.as_f32()?);
                }
                Some(out)
            }
            _ => None,
        }
    }
}

/// Metadata for a single tensor inside a GGUF file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GgufTensorInfo {
    /// Original GGUF tensor name (e.g., `blk.0.attn_q.weight`).
    pub name: String,
    /// Raw GGML dimension order `[ne0, ne1, ...]` where `ne0` is contiguous (columns).
    pub ggml_dims: Vec<usize>,
    /// Row-major shape `[rows, cols]` (`ggml_dims` reversed for 2D+ matrices).
    pub row_major_shape: Vec<usize>,
    /// GGML quantization/storage type name (e.g., `"Q4_K"`, `"Q8_0"`, `"F16"`).
    pub dtype_name: String,
    /// GGML numeric type ID.
    pub ggml_type_id: u32,
    /// Byte offset relative to `data_offset`.
    pub rel_offset: u64,
    /// Absolute byte offset in the GGUF file.
    pub abs_offset: u64,
    /// Exact tensor payload byte length.
    pub byte_len: usize,
    /// Total element count.
    pub num_elements: usize,
    /// Index of the split-set shard holding the tensor (`0` for a single file); `abs_offset` is relative to that
    /// shard. Set by [`GgufFile::open_split`].
    pub shard: usize,
}

impl GgufTensorInfo {
    /// Resolves the [`GgmlType`] enum for this tensor.
    pub fn ggml_type(&self) -> Result<GgmlType> {
        GgmlType::from_id(self.ggml_type_id)
    }
}

/// Zero-copy memory-mapped GGUF v2/v3 file reader.
pub struct GgufFile {
    /// Path to the mapped file.
    pub path: PathBuf,
    /// GGUF format version (`2` or `3`).
    pub version: u32,
    /// Tensor data section alignment in bytes (default `32`, or `general.alignment`).
    pub alignment: usize,
    /// Absolute byte offset where tensor binary data starts.
    pub data_offset: u64,
    /// Total mapped file size in bytes.
    pub file_size: u64,
    /// All parsed GGUF KV metadata entries.
    pub metadata: BTreeMap<String, GgufValue>,
    /// Ordered list of tensors in the file.
    pub tensors: Vec<GgufTensorInfo>,
    /// Number of KV metadata entries in the header (as declared and parsed).
    pub kv_count: u64,
    /// Absolute byte offset where the KV metadata section ends (it starts at 24).
    /// Lets a writer copy the source metadata verbatim (`big_model` fuse output)
    /// without re-encoding every value type.
    pub kv_section_end: u64,
    tensor_index: HashMap<String, usize>,
    mmap: Mmap,
    /// Shards 2..N of a split set (path, size, map), in `split.no` order; empty for a single file.
    extra_shards: Vec<(PathBuf, u64, Mmap)>,
    /// Byte offset of the GGUF inside `path` (0 for a plain `.gguf`; the stored member offset for a llamafile).
    pub member_offset: u64,
}

impl GgufFile {
    /// Constructs a [`GgufFile`] backed directly by NXDB `.nxdbp` partition files (zero-copy, no temp GGUF).
    ///
    /// # Security
    /// `placements` must supply `(tensor_name, shard_idx, abs_offset, byte_len)` for every tensor in the header;
    /// each range is bounds-checked against the mapped `.nxdbp` file length (CWE-125, CWE-190).
    pub fn from_nxdb_parts(
        path: PathBuf,
        header_bytes: &[u8],
        part_paths: &[PathBuf],
        placements: &[(String, usize, u64, u64)],
    ) -> Result<Self> {
        if part_paths.is_empty() {
            return fmt_err("NXDB model has no partition files".to_string());
        }
        let mut part_mmaps = Vec::with_capacity(part_paths.len());
        for p in part_paths {
            let f = File::open(p)?;
            let meta = f.metadata()?;
            if !meta.is_file() {
                return fmt_err(format!(
                    "NXDB partition '{}' is not a regular file",
                    p.display()
                ));
            }
            // SAFETY: read-only map of verified .nxdbp partition file.
            let m = unsafe { Mmap::map(&f)? };
            part_mmaps.push(m);
        }
        let data = header_bytes;
        if data.len() < 24 || &data[0..4] != b"GGUF" {
            return fmt_err("invalid NXDB gguf/header bytes".to_string());
        }
        let version = u32::from_le_bytes(data[4..8].try_into().unwrap());
        if version != 2 && version != 3 {
            return Err(Error::Unsupported(format!(
                "unsupported GGUF version {version} (expected 2 or 3)"
            )));
        }
        let tensor_count_u64 = u64::from_le_bytes(data[8..16].try_into().unwrap());
        let kv_count_u64 = u64::from_le_bytes(data[16..24].try_into().unwrap());
        if tensor_count_u64 > MAX_GGUF_TENSOR_COUNT || kv_count_u64 > MAX_GGUF_KV_COUNT {
            return fmt_err(format!(
                "GGUF counts exceed safety limits (tensors={tensor_count_u64}, kv={kv_count_u64})"
            ));
        }
        let tensor_count = tensor_count_u64 as usize;
        let kv_count = kv_count_u64 as usize;
        let mut cursor = 24usize;
        let mut metadata = BTreeMap::new();
        for _ in 0..kv_count {
            let key = read_str(data, &mut cursor)?;
            let vtype = read_u32(data, &mut cursor)?;
            let val = read_value(data, &mut cursor, vtype, 0)?;
            metadata.insert(key, val);
        }
        let kv_section_end = cursor as u64;
        let alignment = metadata
            .get("general.alignment")
            .and_then(|v| v.as_usize())
            .filter(|&a| a > 0 && a <= MAX_GGUF_ALIGNMENT)
            .unwrap_or(32);

        let place_map: HashMap<&str, (usize, u64, u64)> = placements
            .iter()
            .map(|(n, s, o, l)| (n.as_str(), (*s, *o, *l)))
            .collect();

        let mut tensors = Vec::with_capacity(tensor_count.min(4096));
        let mut tensor_index = HashMap::with_capacity(tensor_count.min(4096));
        for _ in 0..tensor_count {
            let name = read_str(data, &mut cursor)?;
            let n_dims = read_u32(data, &mut cursor)?;
            if n_dims > 16 {
                return fmt_err(format!("tensor '{name}' has excessive rank {n_dims}"));
            }
            let mut ggml_dims = Vec::with_capacity(n_dims as usize);
            for _ in 0..n_dims {
                let d_u64 = read_u64(data, &mut cursor)?;
                let d = usize::try_from(d_u64)
                    .map_err(|_| Error::Format("tensor dimension overflows usize".into()))?;
                ggml_dims.push(d);
            }
            let ggml_type_id = read_u32(data, &mut cursor)?;
            let rel_offset = read_u64(data, &mut cursor)?;
            let ty = GgmlType::from_id(ggml_type_id)?;
            let num_elements = ggml_dims.iter().try_fold(1usize, |acc, &d| {
                acc.checked_mul(d)
                    .ok_or_else(|| Error::Format(format!("tensor '{name}' element count overflow")))
            })?;
            let byte_len = ty.byte_size(num_elements)?;
            let &(shard, abs_offset, seg_len) = place_map
                .get(name.as_str())
                .ok_or_else(|| Error::Format(format!("NXDB schema missing tensor '{name}'")))?;
            let shard_mmap = part_mmaps.get(shard).ok_or_else(|| {
                Error::Format(format!("NXDB tensor '{name}' shard {shard} out of range"))
            })?;
            if seg_len != byte_len as u64 {
                return fmt_err(format!(
                    "NXDB tensor '{name}' length mismatch ({seg_len} vs {byte_len})"
                ));
            }
            if abs_offset
                .checked_add(seg_len)
                .is_none_or(|e| e > shard_mmap.len() as u64)
            {
                return fmt_err(format!("NXDB tensor '{name}' extends past partition end"));
            }
            let row_major_shape: Vec<usize> = ggml_dims.iter().rev().copied().collect();
            let idx = tensors.len();
            if tensor_index.insert(name.clone(), idx).is_some() {
                return fmt_err(format!("duplicate GGUF tensor name '{name}'"));
            }
            tensors.push(GgufTensorInfo {
                name,
                ggml_dims,
                row_major_shape,
                dtype_name: ty.name().to_string(),
                ggml_type_id,
                rel_offset,
                abs_offset,
                byte_len,
                num_elements,
                shard,
            });
        }
        let pad = (alignment - (cursor % alignment)) % alignment;
        let data_offset = cursor
            .checked_add(pad)
            .ok_or_else(|| Error::Format("GGUF data offset overflow".into()))?
            as u64;
        let first_len = part_mmaps[0].len() as u64;
        let mut it = part_mmaps.into_iter().zip(part_paths.iter());
        let (mmap, _) = it.next().unwrap();
        let extra_shards: Vec<(PathBuf, u64, Mmap)> = it
            .map(|(m, p)| {
                let len = m.len() as u64;
                (p.clone(), len, m)
            })
            .collect();
        Ok(Self {
            path,
            version,
            alignment,
            data_offset,
            file_size: first_len,
            metadata,
            tensors,
            kv_count: kv_count_u64,
            kv_section_end,
            tensor_index,
            mmap,
            extra_shards,
            member_offset: 0,
        })
    }

    /// Opens and validates a GGUF v2/v3 file via read-only `memmap2`.
    ///
    /// # Security
    /// - CWE-125 / CWE-190: All cursor increments, string lengths, and tensor
    ///   byte ranges are verified with checked arithmetic against `mmap.len()`.
    /// - CWE-400: Enforces upper bounds on KV count, tensor count, strings, and arrays.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_member(path, 0, None)
    }

    /// Opens a GGUF stored inside a larger file, starting at byte `offset` and `len` bytes long (`None` = to the
    /// end of the file). Used for llamafiles (PRC-12b), where the weights are a stored ZIP member. All offsets in
    /// the result (`data_offset`, tensor `abs_offset`, `file_size`) are relative to the member start, so every
    /// reader works unchanged; [`GgufFile::member_offset`] records where the member sits in the file.
    ///
    /// # Security
    /// The member range is checked against the real file length with checked arithmetic before it is mapped
    /// (CWE-125, CWE-190); only that range is mapped, so tensor bounds checks cannot reach outside it.
    pub fn open_member(path: impl AsRef<Path>, offset: u64, len: Option<u64>) -> Result<Self> {
        let path_buf = path.as_ref().to_path_buf();
        let file = File::open(&path_buf)?;
        let total = file.metadata()?.len();
        // SECURITY: member range inside the file (CWE-125, CWE-190).
        let file_size = match len {
            Some(l) if offset.checked_add(l).is_some_and(|e| e <= total) => l,
            None if offset <= total => total - offset,
            _ => return fmt_err("GGUF member range lies outside the file".to_string()),
        };
        if file_size < 24 {
            return fmt_err(format!(
                "GGUF file too short: {} bytes (minimum 24)",
                file_size
            ));
        }

        // SAFETY: Read-only memory map of immutable model file (only the member range when `offset` > 0).
        let mmap = unsafe {
            memmap2::MmapOptions::new()
                .offset(offset)
                .len(file_size as usize)
                .map(&file)?
        };
        let data: &[u8] = &mmap;

        if &data[0..4] != b"GGUF" {
            return fmt_err(format!("invalid GGUF magic: {:?}", &data[0..4]));
        }
        let version = u32::from_le_bytes(data[4..8].try_into().unwrap());
        if version != 2 && version != 3 {
            return Err(Error::Unsupported(format!(
                "unsupported GGUF version {version} (expected 2 or 3)"
            )));
        }

        let tensor_count_u64 = u64::from_le_bytes(data[8..16].try_into().unwrap());
        let kv_count_u64 = u64::from_le_bytes(data[16..24].try_into().unwrap());
        // SECURITY: Prevent excessive allocation from hostile headers (CWE-400).
        if tensor_count_u64 > MAX_GGUF_TENSOR_COUNT || kv_count_u64 > MAX_GGUF_KV_COUNT {
            return fmt_err(format!(
                "GGUF counts exceed safety limits (tensors={tensor_count_u64}, kv={kv_count_u64})"
            ));
        }
        let tensor_count = tensor_count_u64 as usize;
        let kv_count = kv_count_u64 as usize;

        let mut cursor = 24usize;
        let mut metadata = BTreeMap::new();

        for _ in 0..kv_count {
            let key = read_str(data, &mut cursor)?;
            let vtype = read_u32(data, &mut cursor)?;
            let val = read_value(data, &mut cursor, vtype, 0)?;
            metadata.insert(key, val);
        }
        // Recorded for verbatim metadata copies; `cursor` is bounds-checked by `read_*`.
        let kv_section_end = cursor as u64;

        let alignment = metadata
            .get("general.alignment")
            .and_then(|v| v.as_usize())
            .filter(|&a| a > 0 && a <= MAX_GGUF_ALIGNMENT)
            .unwrap_or(32);

        let mut raw_tensors = Vec::with_capacity(tensor_count.min(4096));
        for _ in 0..tensor_count {
            let name = read_str(data, &mut cursor)?;
            let n_dims = read_u32(data, &mut cursor)?;
            if n_dims > 16 {
                return fmt_err(format!("tensor '{name}' has excessive rank {n_dims}"));
            }
            let mut ggml_dims = Vec::with_capacity(n_dims as usize);
            for _ in 0..n_dims {
                let d_u64 = read_u64(data, &mut cursor)?;
                let d = usize::try_from(d_u64)
                    .map_err(|_| Error::Format("tensor dimension overflows usize".into()))?;
                ggml_dims.push(d);
            }
            let ggml_type_id = read_u32(data, &mut cursor)?;
            let rel_offset = read_u64(data, &mut cursor)?;
            raw_tensors.push((name, ggml_dims, ggml_type_id, rel_offset));
        }

        let pad = (alignment - (cursor % alignment)) % alignment;
        let data_offset_usize = cursor
            .checked_add(pad)
            .ok_or_else(|| Error::Format("GGUF data offset overflow".into()))?;
        let data_offset = data_offset_usize as u64;

        let mut tensors = Vec::with_capacity(raw_tensors.len());
        let mut tensor_index = HashMap::with_capacity(raw_tensors.len());

        for (name, ggml_dims, ggml_type_id, rel_offset) in raw_tensors {
            let ty = GgmlType::from_id(ggml_type_id)?;
            let num_elements = ggml_dims.iter().try_fold(1usize, |acc, &d| {
                acc.checked_mul(d)
                    .ok_or_else(|| Error::Format(format!("tensor '{name}' element count overflow")))
            })?;
            let byte_len = ty.byte_size(num_elements)?;
            let abs_offset = data_offset
                .checked_add(rel_offset)
                .ok_or_else(|| Error::Format(format!("tensor '{name}' offset overflow")))?;
            let end_offset = abs_offset
                .checked_add(byte_len as u64)
                .ok_or_else(|| Error::Format(format!("tensor '{name}' end offset overflow")))?;

            // SECURITY: Verify entire tensor payload resides inside mapped file (CWE-125).
            if end_offset > file_size {
                return fmt_err(format!(
                    "tensor '{name}' range [{abs_offset}..{end_offset}] exceeds file size {file_size}"
                ));
            }

            // GGML stores dimensions innermost-first [ne0, ne1, ...]; reversing gives row-major [rows, cols].
            let row_major_shape: Vec<usize> = ggml_dims.iter().rev().copied().collect();
            let idx = tensors.len();
            if tensor_index.insert(name.clone(), idx).is_some() {
                return fmt_err(format!("duplicate GGUF tensor name '{name}'"));
            }
            tensors.push(GgufTensorInfo {
                name,
                ggml_dims,
                row_major_shape,
                dtype_name: ty.name().to_string(),
                ggml_type_id,
                rel_offset,
                abs_offset,
                byte_len,
                num_elements,
                shard: 0,
            });
        }

        let mut file = Self {
            path: path_buf,
            version,
            alignment,
            data_offset,
            file_size,
            metadata,
            tensors,
            kv_count: kv_count_u64,
            kv_section_end,
            tensor_index,
            mmap,
            extra_shards: Vec::new(),
            member_offset: offset,
        };
        file.canonicalize_gemma_embedding();
        Ok(file)
    }

    /// Opens a GGUF model that may be a split set (`<stem>-00001-of-0000N.gguf`, as written by `llama-gguf-split`).
    /// A plain file opens as with [`GgufFile::open`]. For a set, every shard is opened and validated on its own, the
    /// set must be complete and in order (`split.no`, `split.count`), no tensor name may appear twice, and the total
    /// must match `split.tensors.count` when the first shard records it. The result has shard 1's metadata and every
    /// shard's tensors, each tagged with its [`GgufTensorInfo::shard`], so readers and the converter work unchanged.
    ///
    /// # Errors
    /// A missing shard, a shard from another set, a count or order mismatch, duplicate tensors, more than
    /// [`crate::big_model::MAX_SHARDS`] shards, or any error of [`GgufFile::open`].
    ///
    /// Security: fail closed on an incomplete or mixed set, so a model never runs with tensors silently missing or
    /// taken from another file (CWE-754, CWE-345); per-shard bounds checks still apply (CWE-125).
    pub fn open_split(path: impl AsRef<Path>) -> Result<Self> {
        let (paths, shards) = crate::big_model::ShardSet::open(path.as_ref())?.into_parts();
        let mut it = paths.into_iter().zip(shards);
        let (_, mut base) = it
            .next()
            .ok_or_else(|| Error::Format("empty split set".into()))?;
        let declared = base
            .get_meta("split.tensors.count")
            .and_then(|v| v.as_u64());
        for (shard_no, (p, s)) in it.enumerate() {
            let shard_no = shard_no + 1;
            let GgufFile {
                file_size,
                tensors,
                mmap,
                ..
            } = s;
            for mut t in tensors {
                t.shard = shard_no;
                // SECURITY: ShardSet already refuses duplicates; re-checked here because the index decides which
                // bytes a name reads (CWE-345).
                if base
                    .tensor_index
                    .insert(t.name.clone(), base.tensors.len())
                    .is_some()
                {
                    return fmt_err(format!("tensor '{}' appears in two shards", t.name));
                }
                base.tensors.push(t);
            }
            base.extra_shards.push((p, file_size, mmap));
        }
        if let Some(n) = declared {
            if !base.extra_shards.is_empty() && n != base.tensors.len() as u64 {
                return fmt_err(format!(
                    "split set declares {n} tensors but its shards hold {}; a shard is missing or from another set",
                    base.tensors.len()
                ));
            }
        }
        Ok(base)
    }

    /// Reads a `gemma-embedding` file (EmbeddingGemma as llama.cpp's converter writes it) under the names of the
    /// `gemma3` form of the same model, which Ollama publishes and the native graph runs: the metadata keys
    /// `gemma-embedding.*` become `gemma3.*`, attention is marked bidirectional (llama.cpp fixes that in its code
    /// and does not write it), and the projections `dense_2` / `dense_3` become `dense.0` / `dense.1`.
    ///
    /// Only names change: every offset, shape and type stays as the parser checked it. Any other file is untouched.
    fn canonicalize_gemma_embedding(&mut self) {
        const FROM: &str = "gemma-embedding";
        if self.architecture() != Some(FROM) {
            return;
        }
        let keys: Vec<String> = self
            .metadata
            .keys()
            .filter(|k| k.starts_with("gemma-embedding."))
            .cloned()
            .collect();
        for key in keys {
            if let Some(value) = self.metadata.remove(&key) {
                self.metadata
                    .insert(format!("gemma3{}", &key[FROM.len()..]), value);
            }
        }
        self.metadata.insert(
            "general.architecture".into(),
            GgufValue::String("gemma3".into()),
        );
        self.metadata
            .entry("gemma3.attention.causal".into())
            .or_insert(GgufValue::Bool(false));
        for (from, to) in [
            ("dense_2.weight", "dense.0.weight"),
            ("dense_3.weight", "dense.1.weight"),
        ] {
            // SECURITY: a file that also holds the target name keeps both under their own names, so the index can
            // never point one name at another tensor's bytes (CWE-345).
            if self.tensor_index.contains_key(to) {
                continue;
            }
            if let Some(i) = self.tensor_index.remove(from) {
                self.tensors[i].name = to.into();
                self.tensor_index.insert(to.into(), i);
            }
        }
    }

    /// Every file of the model with its size: the file itself, then shards 2..N of a split set.
    pub fn shard_files(&self) -> Vec<(&Path, u64)> {
        std::iter::once((self.path.as_path(), self.file_size))
            .chain(self.extra_shards.iter().map(|(p, n, _)| (p.as_path(), *n)))
            .collect()
    }

    /// Looks up a GGUF metadata value by key.
    pub fn get_meta(&self, key: &str) -> Option<&GgufValue> {
        self.metadata.get(key)
    }

    /// Returns `general.architecture` if present.
    pub fn architecture(&self) -> Option<&str> {
        self.get_meta("general.architecture")
            .and_then(|v| v.as_str())
    }

    /// Looks up a tensor descriptor by exact GGUF name.
    pub fn tensor_info(&self, name: &str) -> Option<&GgufTensorInfo> {
        self.tensor_index.get(name).map(|&i| &self.tensors[i])
    }

    /// Returns the zero-copy raw byte slice of `info` from the memory-mapped GGUF file.
    pub fn tensor_bytes(&self, info: &GgufTensorInfo) -> Result<&[u8]> {
        let start = usize::try_from(info.abs_offset)
            .map_err(|_| Error::Format("tensor offset exceeds usize".into()))?;
        let end = start
            .checked_add(info.byte_len)
            .ok_or_else(|| Error::Format("tensor slice end overflow".into()))?;
        // SECURITY: the shard index comes from `open_split`; an unknown shard is refused, never defaulted (CWE-125).
        let map: &[u8] = match info.shard {
            0 => &self.mmap,
            n => match self.extra_shards.get(n - 1) {
                Some((_, _, m)) => m,
                None => {
                    return fmt_err(format!(
                        "tensor '{}' names shard {n}, which is not open",
                        info.name
                    ))
                }
            },
        };
        if end > map.len() {
            return fmt_err(format!(
                "tensor '{}' slice [{}..{}] out of bounds (len {})",
                info.name,
                start,
                end,
                map.len()
            ));
        }
        Ok(&map[start..end])
    }

    /// Returns the raw, already-validated KV metadata bytes (`24..kv_section_end`),
    /// so a writer can carry the source metadata over verbatim.
    ///
    /// Security: the range was produced by the bounds-checked parser in
    /// [`GgufFile::open`], and `get` re-checks it against the map (`CWE-125`).
    pub fn header_kv_bytes(&self) -> Result<&[u8]> {
        let end = usize::try_from(self.kv_section_end)
            .map_err(|_| Error::Format("KV section end exceeds usize".into()))?;
        self.mmap
            .get(24..end)
            .ok_or_else(|| Error::Format("KV section out of bounds".into()))
    }

    /// Streams and dequantizes the named tensor into `Vec<f32>` via [`crate::quant::dequantize`].
    pub fn read_tensor_f32(&self, name: &str) -> Result<Vec<f32>> {
        let info = self
            .tensor_info(name)
            .ok_or_else(|| Error::NotFound(format!("GGUF tensor '{name}' not found")))?;
        self.read_tensor_f32_by_info(info)
    }

    /// Streams and dequantizes `info` into `Vec<f32>`.
    pub fn read_tensor_f32_by_info(&self, info: &GgufTensorInfo) -> Result<Vec<f32>> {
        let raw = self.tensor_bytes(info)?;
        let ty = info.ggml_type()?;
        crate::par_encode::unpack(ty, raw, info.num_elements)
    }

    /// Extracts an embedded [`NexusTokenizer`] from `tokenizer.ggml.*` metadata if present.
    pub fn extract_tokenizer(&self) -> Option<NexusTokenizer> {
        let vocab = self
            .get_meta("tokenizer.ggml.tokens")
            .and_then(|v| v.as_string_array())?;
        let kind = self
            .get_meta("tokenizer.ggml.model")
            .and_then(|v| v.as_str())
            .unwrap_or("llama")
            .to_string();
        let pre_tokenizer = self
            .get_meta("tokenizer.ggml.pre")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let add_space_prefix = self
            .get_meta("tokenizer.ggml.add_space_prefix")
            .and_then(GgufValue::as_bool);
        let scores = self
            .get_meta("tokenizer.ggml.scores")
            .and_then(|v| v.as_f32_array())
            .unwrap_or_default();
        let merges = self
            .get_meta("tokenizer.ggml.merges")
            .and_then(|v| v.as_string_array())
            .unwrap_or_default();
        let bos_token_id = self
            .get_meta("tokenizer.ggml.bos_token_id")
            .and_then(|v| v.as_u64())
            .map(|v| v as u32);
        let eos_token_id = self
            .get_meta("tokenizer.ggml.eos_token_id")
            .and_then(|v| v.as_u64())
            .map(|v| v as u32);
        let unk_token_id = self
            .get_meta("tokenizer.ggml.unknown_token_id")
            .and_then(|v| v.as_u64())
            .map(|v| v as u32);
        let chat_template = self
            .get_meta("tokenizer.chat_template")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        // The normaliser table of SentencePiece unigram files: an array of bytes (unsigned, or signed in old files).
        let charsmap_hex = match self.get_meta("tokenizer.ggml.precompiled_charsmap") {
            // SECURITY: bounded before it is copied (CWE-400); its structure is checked where it is used.
            Some(GgufValue::Array(items)) if items.len() <= crate::charsmap::MAX_CHARSMAP_BYTES => {
                items
                    .iter()
                    .map(|v| match *v {
                        GgufValue::U8(b) => Some(b),
                        GgufValue::I8(b) => Some(b as u8),
                        _ => None,
                    })
                    .collect::<Option<Vec<u8>>>()
                    .filter(|b| !b.is_empty())
                    .map(hex::encode)
            }
            _ => None,
        };

        Some(NexusTokenizer {
            charsmap_hex,
            kind,
            pre_tokenizer,
            // GGUF records whether the tokenizer prepends BOS; absent keeps the legacy default (prepend).
            add_bos: self
                .get_meta("tokenizer.ggml.add_bos_token")
                .and_then(|v| v.as_bool()),
            add_space_prefix,
            vocab,
            scores,
            merges,
            bos_token_id,
            eos_token_id,
            unk_token_id,
            stop_sequences: Vec::new(),
            chat_renderer: None,
            chat_template,
            system_prompt: None,
        })
    }
}

fn take_bytes<'a>(data: &'a [u8], cursor: &mut usize, n: usize) -> Result<&'a [u8]> {
    let end = cursor
        .checked_add(n)
        .ok_or_else(|| Error::Format("GGUF cursor overflow".into()))?;
    if end > data.len() {
        return fmt_err(format!(
            "unexpected EOF in GGUF at offset {} (needed {n} bytes, len {})",
            *cursor,
            data.len()
        ));
    }
    let slice = &data[*cursor..end];
    *cursor = end;
    Ok(slice)
}

fn read_u8(data: &[u8], cursor: &mut usize) -> Result<u8> {
    Ok(take_bytes(data, cursor, 1)?[0])
}

fn read_u16(data: &[u8], cursor: &mut usize) -> Result<u16> {
    let b = take_bytes(data, cursor, 2)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32(data: &[u8], cursor: &mut usize) -> Result<u32> {
    let b = take_bytes(data, cursor, 4)?;
    Ok(u32::from_le_bytes(b.try_into().unwrap()))
}

fn read_u64(data: &[u8], cursor: &mut usize) -> Result<u64> {
    let b = take_bytes(data, cursor, 8)?;
    Ok(u64::from_le_bytes(b.try_into().unwrap()))
}

fn read_str(data: &[u8], cursor: &mut usize) -> Result<String> {
    let len_u64 = read_u64(data, cursor)?;
    // SECURITY: Enforce string allocation bound (CWE-400).
    if len_u64 > MAX_GGUF_STRING_LEN {
        return fmt_err(format!(
            "GGUF string length {len_u64} exceeds limit {MAX_GGUF_STRING_LEN}"
        ));
    }
    let len = len_u64 as usize;
    let bytes = take_bytes(data, cursor, len)?;
    let s = std::str::from_utf8(bytes)
        .map_err(|e| Error::Format(format!("invalid UTF-8 in GGUF string: {e}")))?;
    Ok(s.to_string())
}

fn read_value(data: &[u8], cursor: &mut usize, vtype: u32, depth: usize) -> Result<GgufValue> {
    match vtype {
        0 => Ok(GgufValue::U8(read_u8(data, cursor)?)),
        1 => Ok(GgufValue::I8(read_u8(data, cursor)? as i8)),
        2 => Ok(GgufValue::U16(read_u16(data, cursor)?)),
        3 => Ok(GgufValue::I16(read_u16(data, cursor)? as i16)),
        4 => Ok(GgufValue::U32(read_u32(data, cursor)?)),
        5 => Ok(GgufValue::I32(read_u32(data, cursor)? as i32)),
        6 => Ok(GgufValue::F32(f32::from_bits(read_u32(data, cursor)?))),
        7 => Ok(GgufValue::Bool(read_u8(data, cursor)? != 0)),
        8 => Ok(GgufValue::String(read_str(data, cursor)?)),
        9 => {
            if depth >= MAX_ARRAY_DEPTH {
                return fmt_err("GGUF array nesting exceeds safety limit");
            }
            let elem_type = read_u32(data, cursor)?;
            let arr_len = read_u64(data, cursor)?;
            // SECURITY: Bound array element count to prevent OOM/DoS (CWE-400).
            if arr_len > MAX_GGUF_ARRAY_LEN {
                return fmt_err(format!(
                    "GGUF array length {arr_len} exceeds limit {MAX_GGUF_ARRAY_LEN}"
                ));
            }
            let n = arr_len as usize;
            let mut items = Vec::with_capacity(n.min(4096));
            for _ in 0..n {
                items.push(read_value(data, cursor, elem_type, depth + 1)?);
            }
            Ok(GgufValue::Array(items))
        }
        10 => Ok(GgufValue::U64(read_u64(data, cursor)?)),
        11 => Ok(GgufValue::I64(read_u64(data, cursor)? as i64)),
        12 => Ok(GgufValue::F64(f64::from_bits(read_u64(data, cursor)?))),
        other => fmt_err(format!("unknown GGUF value type {other}")),
    }
}
