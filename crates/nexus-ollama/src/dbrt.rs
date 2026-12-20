// =============================================================================
// Security references in this file: CWE-20, CWE-125, CWE-787, CWE-190, CWE-345, NIST SI-7, CWE-400, CWE-770 (cited in the comments below).
//
// File: crates/nexus-ollama/src/dbrt.rs
// Purpose: `.dbrt` model container (format 2, kind `dbrt-nexus-v1`): the database-style runtime format from
//          arena-nexus-engine `dbrt/`, carrying a complete NEXUS model so the native engine runs it like a `.nexus`
//          file. Every architecture, tensor dtype (F32, F16, Q8_0, Q4_0, ternary), tokenizer, chat template, vision
//          / audio projector and MoE layout the engine supports is carried unchanged, because the `.nexus` manifest
//          is stored verbatim and each tensor's bytes are stored as one page-aligned extent.
// Layout (shared with the Python reader `dbrt/dbrt/store.py`, spec `docs/files/dbrt-container.md`):
//   bytes 0..8   magic `DBRT\0\x01\0\0`
//   bytes 8..16  little-endian u64 header length H (<= 16 MiB)
//   16..16+H     UTF-8 JSON {"format": 2, "tensors": {name: {dtype, shape, offset, nbytes, sha256}}, "meta": {...}}
//   then         each tensor at a 4096-aligned offset (one page), zero padding between.
//   Kind `dbrt-nexus-v1`: tensor `nexus/manifest` = the NexusManifest JSON (|u1), and `t/<name>` = the raw bytes
//   of every manifest tensor (|u1, shape [byte_len]). The manifest's `byte_offset` of each tensor is the absolute
//   file offset of its `t/` extent, so the whole file maps as one region of a direct-load `NexusFile`.
// Inputs:  untrusted `.dbrt` files (reader); a validated `NexusFile` (writer).
// Outputs: a `DbrtModel` wrapping a zero-copy `NexusFile`; `.dbrt` and `.nexus` files written atomically.
// Trust boundary: every byte of a `.dbrt` file is untrusted until checked here.
// Security controls:
//   - CWE-20 / CWE-125 / CWE-787 / CWE-190: header length cap, dtype allow-list, <= 8 dims, checked size products,
//     page-aligned offsets after the header, extents inside the file, no overlaps, <= 100,000 tensors, names
//     <= 512 bytes; every manifest tensor must match its extent exactly (offset and length) and no stray `t/`
//     extents are accepted. `NexusFile::from_direct_parts` checks ranges again, and every read is bounds-checked.
//   - CWE-345 / NIST SI-7 / FIPS 180-4: SHA-256 per tensor. The manifest's digest is always checked before it is
//     parsed; weight digests are checked by `DbrtModel::verify_tensors` (the runtime calls it whenever weight
//     verification is on, the default).
//   - CWE-400 / CWE-770: header <= 16 MiB, manifest <= `MAX_NEXUS_MANIFEST_LEN`; the header is read through a
//     bounded `read_exact` from the same handle that is mapped (CWE-367) and the map length must equal the size
//     the header was checked against.
//   - CWE-436: a `.nexus` / `.nxm` extension on a `.dbrt` file is refused by the container sniffers.
//   - CWE-732 / CWE-377 / CWE-459: outputs are written to an exclusive (create_new) sibling temp file, mode 0600 on
//     Unix, synced, then renamed; the temp file is removed on failure. Input and output may not be the same file.
//   - CWE-209 / CWE-532: errors name tensors and sizes, never file contents.
// Dependencies: `memmap2`, `serde`, `serde_json`, `sha2`, `hex` (all already used by this crate).
// =============================================================================

//! `.dbrt` container support (`DBRT-NX-1`): open, verify, and write `.dbrt` files that hold a NEXUS model.
//!
//! ```no_run
//! use nexus_ollama::dbrt::{open_dbrt, write_dbrt};
//! let m = open_dbrt("model.dbrt")?;
//! m.verify_tensors()?;                         // SHA-256 of every weight extent
//! write_dbrt(m.file(), "copy.dbrt".as_ref())?;  // any NexusFile can be written as .dbrt
//! # Ok::<(), nexus_ollama::Error>(())
//! ```

use crate::error::{fmt_err, Error, Result};
use crate::nexus_format::{
    DirectRegion, DirectRegionData, NexusFile, NexusManifest, NexusPayloadStaging,
    NexusTensorEntry, MAX_NEXUS_MANIFEST_LEN, NEXUS_FORMAT_VERSION,
};
use memmap2::Mmap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// File magic shared with the Python reader (`dbrt/dbrt/store.py`).
pub const DBRT_MAGIC: [u8; 8] = *b"DBRT\x00\x01\x00\x00";
/// Extent alignment: one 4 KiB page, so every tensor can be mapped and paged on its own.
pub const DBRT_ALIGN: u64 = 4096;
/// Largest JSON header accepted (same cap as the Python reader, CWE-400).
pub const MAX_DBRT_HEADER: u64 = 16 * 1024 * 1024;
/// Largest number of tensors accepted (same cap as the Python reader, CWE-400).
pub const MAX_DBRT_TENSORS: usize = 100_000;
/// Longest tensor name accepted (same cap as the Python reader).
pub const MAX_DBRT_NAME: usize = 512;
/// Most dimensions per tensor.
pub const MAX_DBRT_DIMS: usize = 8;
/// `meta.kind` of a `.dbrt` file that carries a NEXUS model.
pub const DBRT_NEXUS_KIND: &str = "dbrt-nexus-v1";
/// Name of the tensor that holds the `.nexus` manifest JSON.
pub const DBRT_MANIFEST_TENSOR: &str = "nexus/manifest";
/// Prefix of the tensors that hold model weights (`t/<manifest tensor name>`).
pub const DBRT_TENSOR_PREFIX: &str = "t/";
/// Prefix reserved for optional sections (e.g. a passage store or edit counts); validated, then ignored.
pub const DBRT_EXT_PREFIX: &str = "ext/";
/// Container format versions this reader accepts (format 1 had the same framing).
const FORMATS: [u32; 2] = [1, 2];
/// Format written by [`write_dbrt`].
pub const DBRT_FORMAT: u32 = 2;
/// Placeholder used to bound the header length before offsets are known (16 digits, > any real offset).
const PLACEHOLDER: u64 = 1_000_000_000_000_000;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Element types allowed in a `.dbrt` file (numpy dtype strings, little-endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbrtDtype {
    F4,
    F8,
    I4,
    I8,
    U8,
    U2,
    I2,
    U1,
    I1,
}

impl DbrtDtype {
    /// Parses a numpy dtype string; anything outside the allow-list is refused (CWE-20).
    pub fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "<f4" => Self::F4,
            "<f8" => Self::F8,
            "<i4" => Self::I4,
            "<i8" => Self::I8,
            "<u8" => Self::U8,
            "<u2" => Self::U2,
            "<i2" => Self::I2,
            "|u1" => Self::U1,
            "|i1" => Self::I1,
            _ => return fmt_err("dbrt tensor has a dtype outside the allow-list"),
        })
    }

    /// Bytes per element.
    pub fn itemsize(self) -> u64 {
        match self {
            Self::F8 | Self::I8 | Self::U8 => 8,
            Self::F4 | Self::I4 => 4,
            Self::U2 | Self::I2 => 2,
            Self::U1 | Self::I1 => 1,
        }
    }
}

/// One validated tensor extent of a `.dbrt` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbrtTensor {
    /// Tensor name (<= 512 bytes).
    pub name: String,
    /// Element type.
    pub dtype: DbrtDtype,
    /// Shape (<= 8 dims).
    pub shape: Vec<u64>,
    /// Absolute, page-aligned file offset.
    pub offset: u64,
    /// Exact byte length (= product(shape) x itemsize).
    pub nbytes: u64,
    /// Expected SHA-256 of the extent.
    pub sha256: [u8; 32],
}

/// A validated `.dbrt` header.
#[derive(Debug, Clone)]
pub struct DbrtHeader {
    /// Container format (1 or 2).
    pub format: u32,
    /// Header JSON length in bytes.
    pub header_len: u64,
    /// Tensors, sorted by offset.
    pub tensors: Vec<DbrtTensor>,
    /// The `meta` object (unknown keys are kept and ignored).
    pub meta: serde_json::Value,
}

impl DbrtHeader {
    /// `meta.kind`, if it is a string.
    pub fn kind(&self) -> Option<&str> {
        self.meta.get("kind").and_then(|k| k.as_str())
    }
}

#[derive(Deserialize)]
struct RawEntry {
    dtype: String,
    shape: Vec<u64>,
    offset: u64,
    nbytes: u64,
    sha256: String,
}

#[derive(Deserialize)]
struct RawHeader {
    format: u32,
    tensors: BTreeMap<String, RawEntry>,
    #[serde(default)]
    meta: serde_json::Value,
}

/// Parses and validates a `.dbrt` header from the file's leading bytes.
///
/// # Parameters
/// - `prefix`: the first bytes of the file; must hold at least `16 + H` bytes.
/// - `file_len`: the file's total length; every extent must end inside it.
///
/// # Errors
/// [`Error::Format`] for any violation (wrong magic, oversized or non-JSON header, bad dtype / shape / offset /
/// digest, extent past the end, overlap, too many tensors).
///
/// # Security
/// Pure function over untrusted bytes; no allocation is sized from an unvalidated length except the JSON parse,
/// which is bounded by [`MAX_DBRT_HEADER`] (CWE-400). This is the fuzz target `fuzz_dbrt_header`.
pub fn parse_dbrt_header(prefix: &[u8], file_len: u64) -> Result<DbrtHeader> {
    if prefix.len() < 16 || prefix[..8] != DBRT_MAGIC {
        return fmt_err("not a .dbrt file (magic)");
    }
    let hlen = u64::from_le_bytes(prefix[8..16].try_into().expect("8 bytes"));
    // SECURITY: bound the header before using its length (CWE-400, CWE-125).
    if hlen > MAX_DBRT_HEADER || hlen.saturating_add(16) > file_len {
        return fmt_err("dbrt header length out of range");
    }
    let end = 16 + hlen as usize;
    let json = prefix
        .get(16..end)
        .ok_or_else(|| Error::Format("dbrt header truncated".into()))?;
    let raw: RawHeader = serde_json::from_slice(json)
        .map_err(|_| Error::Format("dbrt header is not valid JSON of the expected shape".into()))?;
    if !FORMATS.contains(&raw.format) {
        return Err(Error::Unsupported(format!(
            "dbrt container format {} (this reader knows 1 and 2)",
            raw.format
        )));
    }
    if raw.tensors.len() > MAX_DBRT_TENSORS {
        return fmt_err("dbrt file has too many tensors");
    }
    if !(raw.meta.is_object() || raw.meta.is_null()) {
        return fmt_err("dbrt meta must be an object");
    }
    let data_floor = 16 + hlen;
    let mut tensors = Vec::with_capacity(raw.tensors.len());
    for (name, e) in raw.tensors {
        // SECURITY: validate every field before any byte of the extent is read (CWE-20).
        if name.is_empty() || name.len() > MAX_DBRT_NAME {
            return fmt_err("dbrt tensor name is empty or too long");
        }
        let dtype = DbrtDtype::parse(&e.dtype)?;
        if e.shape.len() > MAX_DBRT_DIMS {
            return fmt_err(format!("dbrt tensor '{name}' has too many dimensions"));
        }
        // SECURITY: checked size product, so a lying shape cannot wrap (CWE-190).
        let count = e
            .shape
            .iter()
            .try_fold(1u64, |a, &d| a.checked_mul(d))
            .and_then(|c| c.checked_mul(dtype.itemsize()))
            .ok_or_else(|| Error::Format(format!("dbrt tensor '{name}' size overflows")))?;
        if count != e.nbytes {
            return fmt_err(format!(
                "dbrt tensor '{name}' nbytes does not match its shape"
            ));
        }
        if e.offset % DBRT_ALIGN != 0 || e.offset < data_floor {
            return fmt_err(format!(
                "dbrt tensor '{name}' offset is misaligned or inside the header"
            ));
        }
        if e.offset.checked_add(e.nbytes).is_none_or(|x| x > file_len) {
            return fmt_err(format!(
                "dbrt tensor '{name}' extends past the end of the file"
            ));
        }
        let mut sha = [0u8; 32];
        if e.sha256.len() != 64 || hex::decode_to_slice(&e.sha256, &mut sha).is_err() {
            return fmt_err(format!("dbrt tensor '{name}' has a malformed sha256"));
        }
        tensors.push(DbrtTensor {
            name,
            dtype,
            shape: e.shape,
            offset: e.offset,
            nbytes: e.nbytes,
            sha256: sha,
        });
    }
    tensors.sort_by_key(|t| (t.offset, t.nbytes));
    for w in tensors.windows(2) {
        // SECURITY: no two extents may share bytes (CWE-787 / confused-deputy reads).
        if w[1].offset < w[0].offset + w[0].nbytes {
            return fmt_err(format!(
                "dbrt tensors '{}' and '{}' overlap",
                w[0].name, w[1].name
            ));
        }
    }
    Ok(DbrtHeader {
        format: raw.format,
        header_len: hlen,
        tensors,
        meta: raw.meta,
    })
}

/// A `.dbrt` file holding a NEXUS model, opened and checked, with its weights mapped zero-copy.
pub struct DbrtModel {
    file: NexusFile,
    header: DbrtHeader,
    file_size: u64,
    /// SHA-256 per manifest tensor, in manifest order.
    digests: Vec<[u8; 32]>,
    /// SHA-256 of the embedded manifest JSON (checked at open).
    manifest_sha256: [u8; 32],
}

impl std::fmt::Debug for DbrtModel {
    /// Sizes and counts only, never tensor bytes (CWE-532).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbrtModel")
            .field("file_size", &self.file_size)
            .field("tensors", &self.digests.len())
            .field("format", &self.header.format)
            .finish()
    }
}

impl DbrtModel {
    /// The model as a [`NexusFile`] the engine runs (tensors point into the read-only map of the `.dbrt` file).
    pub fn file(&self) -> &NexusFile {
        &self.file
    }

    /// Consumes the wrapper and returns the [`NexusFile`].
    pub fn into_file(self) -> NexusFile {
        self.file
    }

    /// The validated container header.
    pub fn header(&self) -> &DbrtHeader {
        &self.header
    }

    /// Size of the `.dbrt` file in bytes.
    pub fn file_size(&self) -> u64 {
        self.file_size
    }

    /// SHA-256 of the embedded manifest JSON (the identity used in listings, like a `.nexus` header digest).
    pub fn manifest_sha256(&self) -> [u8; 32] {
        self.manifest_sha256
    }

    /// Checks the SHA-256 of every weight extent (one sequential read of the weights).
    ///
    /// # Errors
    /// [`Error::Digest`] naming the first tensor that does not match (fail closed, NIST SI-7).
    pub fn verify_tensors(&self) -> Result<()> {
        for (entry, want) in self.file.manifest().tensors.iter().zip(&self.digests) {
            let got: [u8; 32] = Sha256::digest(self.file.tensor_file_bytes(entry)?).into();
            if &got != want {
                return Err(Error::Digest {
                    what: format!("dbrt tensor '{}'", entry.name),
                    expected: hex::encode(want),
                    actual: hex::encode(got),
                });
            }
        }
        Ok(())
    }
}

/// Opens a `.dbrt` file that carries a NEXUS model (kind `dbrt-nexus-v1`).
///
/// The manifest digest is checked here; call [`DbrtModel::verify_tensors`] to check the weights.
///
/// # Errors
/// I/O errors, a non-regular file, any header violation ([`parse_dbrt_header`]), another `meta.kind`
/// ([`Error::Unsupported`]), a manifest whose digest, version or tensor table does not match the extents.
pub fn open_dbrt(path: impl AsRef<Path>) -> Result<DbrtModel> {
    let path = path.as_ref();
    let mut file = File::open(path)?;
    open_dbrt_from_handle(path.to_path_buf(), &mut file)
}

/// Like [`open_dbrt`] but from a handle the caller already opened (no second path lookup, CWE-367).
pub fn open_dbrt_from_handle(path: PathBuf, file: &mut File) -> Result<DbrtModel> {
    let meta = file.metadata()?;
    // SECURITY: only regular files (no FIFOs or devices, CWE-59 / CWE-400).
    if !meta.is_file() {
        return Err(Error::Security(
            "dbrt model path is not a regular file".into(),
        ));
    }
    let file_len = meta.len();
    file.seek(SeekFrom::Start(0))?;
    let mut head = [0u8; 16];
    file.read_exact(&mut head)
        .map_err(|_| Error::Format("file too short for a dbrt header".into()))?;
    let hlen = u64::from_le_bytes(head[8..16].try_into().expect("8 bytes"));
    if head[..8] != DBRT_MAGIC || hlen > MAX_DBRT_HEADER || hlen.saturating_add(16) > file_len {
        return fmt_err("not a .dbrt file or header length out of range");
    }
    // SECURITY: bounded read (hlen <= 16 MiB was checked above, CWE-400).
    let mut prefix = vec![0u8; 16 + hlen as usize];
    prefix[..16].copy_from_slice(&head);
    file.read_exact(&mut prefix[16..])?;
    let header = parse_dbrt_header(&prefix, file_len)?;
    drop(prefix);
    match header.kind() {
        Some(DBRT_NEXUS_KIND) => {}
        Some(other) => {
            return Err(Error::Unsupported(format!(
                "this .dbrt file is a '{}' model (dbrt runtime), not a NEXUS model; open it with `python3 -m dbrt`",
                truncate(other, 64)
            )))
        }
        None => return fmt_err("dbrt meta.kind is missing"),
    }

    // SAFETY: read-only map of a regular file; every slice taken from it is bounds-checked. As with every mapped
    // model file, the operator must not modify the file while it is loaded.
    let map = unsafe { Mmap::map(&*file)? };
    // SECURITY: the map must be exactly the size the extents were checked against (CWE-367).
    if map.len() as u64 != file_len {
        return fmt_err("dbrt file changed size while it was being opened");
    }

    let by_name: HashMap<&str, &DbrtTensor> = header
        .tensors
        .iter()
        .map(|t| (t.name.as_str(), t))
        .collect();
    let mt = by_name
        .get(DBRT_MANIFEST_TENSOR)
        .ok_or_else(|| Error::Format("dbrt file has no nexus/manifest tensor".into()))?;
    if mt.dtype != DbrtDtype::U1 || mt.nbytes > u64::from(MAX_NEXUS_MANIFEST_LEN) {
        return fmt_err("dbrt nexus/manifest must be |u1 and at most the manifest size cap");
    }
    // Offsets were checked against file_len == map.len(); try_from keeps 32-bit targets honest (CWE-190).
    let lo = usize::try_from(mt.offset)
        .map_err(|_| Error::Format("dbrt offset exceeds usize".into()))?;
    let hi = usize::try_from(mt.offset + mt.nbytes)
        .map_err(|_| Error::Format("dbrt offset exceeds usize".into()))?;
    let mbytes = map
        .get(lo..hi)
        .ok_or_else(|| Error::Format("dbrt manifest outside the file".into()))?;
    // SECURITY: the manifest is checked before it is parsed (CWE-345, FIPS 180-4).
    let got: [u8; 32] = Sha256::digest(mbytes).into();
    if got != mt.sha256 {
        return Err(Error::Digest {
            what: "dbrt nexus/manifest".into(),
            expected: hex::encode(mt.sha256),
            actual: hex::encode(got),
        });
    }
    let manifest_sha256 = got;
    let manifest: NexusManifest = serde_json::from_slice(mbytes)?;
    if manifest.format_version != NEXUS_FORMAT_VERSION {
        return Err(Error::Unsupported(format!(
            "embedded manifest version {}",
            manifest.format_version
        )));
    }
    if manifest.payload_sha256.is_some() {
        // The payload digest describes a `.nexus` payload; a `.dbrt` file verifies per tensor instead.
        return fmt_err("dbrt manifest must not carry a .nexus payload digest");
    }
    let mut digests = Vec::with_capacity(manifest.tensors.len());
    for entry in &manifest.tensors {
        let key = format!("{DBRT_TENSOR_PREFIX}{}", entry.name);
        let t = by_name.get(key.as_str()).ok_or_else(|| {
            Error::Format(format!(
                "manifest tensor '{}' has no dbrt extent",
                entry.name
            ))
        })?;
        // SECURITY: the manifest and the container must agree exactly (CWE-436).
        if t.dtype != DbrtDtype::U1
            || t.shape != [entry.byte_len]
            || t.offset != entry.byte_offset
            || t.nbytes != entry.byte_len
        {
            return fmt_err(format!(
                "manifest tensor '{}' does not match its dbrt extent",
                entry.name
            ));
        }
        digests.push(t.sha256);
    }
    let n_weight_extents = header
        .tensors
        .iter()
        .filter(|t| t.name.starts_with(DBRT_TENSOR_PREFIX))
        .count();
    if n_weight_extents != manifest.tensors.len() {
        return fmt_err("dbrt file has weight extents the manifest does not name");
    }
    if let Some(t) = header.tensors.iter().find(|t| {
        !(t.name == DBRT_MANIFEST_TENSOR
            || t.name.starts_with(DBRT_TENSOR_PREFIX)
            || t.name.starts_with(DBRT_EXT_PREFIX))
    }) {
        return fmt_err(format!(
            "dbrt tensor '{}' is not allowed in a {DBRT_NEXUS_KIND} file",
            truncate(&t.name, 64)
        ));
    }
    let nf = NexusFile::from_direct_parts(
        path,
        manifest,
        vec![DirectRegion {
            start: 0,
            data: DirectRegionData::Mapped(map),
        }],
    )?;
    Ok(DbrtModel {
        file: nf,
        header,
        file_size: file_len,
        digests,
        manifest_sha256,
    })
}

/// What [`write_dbrt`] wrote.
#[derive(Debug, Clone, Serialize)]
pub struct DbrtWriteReport {
    /// Output file size in bytes.
    pub file_bytes: u64,
    /// Number of weight tensors.
    pub tensors: usize,
    /// Sum of weight bytes.
    pub weight_bytes: u64,
    /// Architecture family copied from the manifest.
    pub family: String,
}

#[derive(Serialize)]
struct OutEntry {
    dtype: &'static str,
    shape: Vec<u64>,
    offset: u64,
    nbytes: u64,
    sha256: String,
}

#[derive(Serialize)]
struct OutHeader<'a> {
    format: u32,
    tensors: &'a BTreeMap<String, OutEntry>,
    meta: &'a serde_json::Value,
}

fn align_up(x: u64) -> Result<u64> {
    x.checked_add(DBRT_ALIGN - 1)
        .map(|v| v / DBRT_ALIGN * DBRT_ALIGN)
        .ok_or_else(|| Error::Format("dbrt offset overflow".into()))
}

/// Writes any [`NexusFile`] (a `.nexus` file, the payload of a `.nxm` v2 file, a direct GGUF / safetensors load,
/// or another `.dbrt` model) as a `.dbrt` file of kind `dbrt-nexus-v1`.
///
/// Tensor bytes are copied unchanged, so the engine's output from the new file is identical to the source's.
///
/// # Errors
/// Input and output are the same file, a tensor name is too long, I/O errors. On error no output is left behind.
///
/// # Security
/// Exclusive temp file, mode 0600, `sync_all`, atomic rename (CWE-377, CWE-732, CWE-459).
pub fn write_dbrt(src: &NexusFile, out: &Path) -> Result<DbrtWriteReport> {
    crate::compile_nxm_v2::reject_input_output_alias(&src.path, out)?;
    let m0 = src.manifest();
    if m0.tensors.len() + 1 > MAX_DBRT_TENSORS {
        return fmt_err("model has too many tensors for a dbrt file");
    }
    for t in &m0.tensors {
        if t.name.len() + DBRT_TENSOR_PREFIX.len() > MAX_DBRT_NAME {
            return fmt_err(format!(
                "tensor name '{}' is too long for a dbrt file",
                truncate(&t.name, 64)
            ));
        }
    }
    let meta = serde_json::json!({
        "kind": DBRT_NEXUS_KIND,
        "nexus_format_version": NEXUS_FORMAT_VERSION,
        "arch": {
            "name": "nexus",
            "family": m0.architecture.family,
            "kind": format!("{:?}", m0.architecture.kind),
            "layers": m0.layers.len(),
            "vocab_size": m0.architecture.vocab_size,
            "hidden_size": m0.architecture.hidden_size,
            "experts": m0.architecture.num_experts,
        },
        "source": {"format": m0.source.format, "quant_policy": m0.source.quant_policy},
    });

    // Pass 1: bound the header with placeholder offsets / digests (same idea as store.write in Python).
    let mut entries: BTreeMap<String, OutEntry> = BTreeMap::new();
    let ph = || "0".repeat(64);
    for t in &m0.tensors {
        entries.insert(
            format!("{DBRT_TENSOR_PREFIX}{}", t.name),
            OutEntry {
                dtype: "|u1",
                shape: vec![t.byte_len],
                offset: PLACEHOLDER,
                nbytes: t.byte_len,
                sha256: ph(),
            },
        );
    }
    entries.insert(
        DBRT_MANIFEST_TENSOR.into(),
        OutEntry {
            dtype: "|u1",
            shape: vec![PLACEHOLDER],
            offset: PLACEHOLDER,
            nbytes: PLACEHOLDER,
            sha256: ph(),
        },
    );
    let probe = serde_json::to_vec(&OutHeader {
        format: DBRT_FORMAT,
        tensors: &entries,
        meta: &meta,
    })?;
    if probe.len() as u64 > MAX_DBRT_HEADER {
        return fmt_err("dbrt header would exceed 16 MiB");
    }
    let data_start = align_up(16 + probe.len() as u64 + 64)?;

    // Offsets: weights in manifest order, then the manifest.
    let mut manifest = m0.clone();
    manifest.payload_sha256 = None;
    let mut off = data_start;
    for t in manifest.tensors.iter_mut() {
        t.byte_offset = off;
        off = align_up(
            off.checked_add(t.byte_len)
                .ok_or_else(|| Error::Format("dbrt size overflow".into()))?,
        )?;
    }
    let mbytes = serde_json::to_vec(&manifest)?;
    if mbytes.len() as u64 > u64::from(MAX_NEXUS_MANIFEST_LEN) {
        return fmt_err("manifest exceeds the size cap");
    }
    let m_off = off;
    let total = align_up(m_off + mbytes.len() as u64)?;
    if total >= PLACEHOLDER {
        return fmt_err("model too large for a dbrt file");
    }

    let tmp = temp_sibling(out);
    let result = (|| -> Result<DbrtWriteReport> {
        let f = create_private(&tmp)?;
        let mut header_handle = f.try_clone()?;
        let dir = out
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let guarded = crate::write_guard::GuardedWrite::new(f, Some(&dir));
        let mut w = BufWriter::with_capacity(8 << 20, guarded);
        let zeros = vec![0u8; DBRT_ALIGN as usize];
        write_zeros(&mut w, data_start, &zeros)?;
        let mut pos = data_start;
        let mut weight_bytes = 0u64;
        for (src_entry, dst_entry) in m0.tensors.iter().zip(&manifest.tensors) {
            let bytes = src.tensor_file_bytes(src_entry)?;
            if bytes.len() as u64 != src_entry.byte_len {
                return fmt_err(format!(
                    "tensor '{}' has an unexpected length",
                    src_entry.name
                ));
            }
            debug_assert_eq!(pos, dst_entry.byte_offset);
            w.write_all(bytes)?;
            let e = entries
                .get_mut(&format!("{DBRT_TENSOR_PREFIX}{}", src_entry.name))
                .expect("entry inserted above");
            e.offset = dst_entry.byte_offset;
            e.sha256 = hex::encode(Sha256::digest(bytes));
            pos += src_entry.byte_len;
            weight_bytes += src_entry.byte_len;
            let next = align_up(pos)?;
            write_zeros(&mut w, next - pos, &zeros)?;
            pos = next;
        }
        w.write_all(&mbytes)?;
        pos += mbytes.len() as u64;
        write_zeros(&mut w, total - pos, &zeros)?;
        let e = entries
            .get_mut(DBRT_MANIFEST_TENSOR)
            .expect("entry inserted above");
        *e = OutEntry {
            dtype: "|u1",
            shape: vec![mbytes.len() as u64],
            offset: m_off,
            nbytes: mbytes.len() as u64,
            sha256: hex::encode(Sha256::digest(&mbytes)),
        };
        w.flush()?;
        drop(w);
        let header = serde_json::to_vec(&OutHeader {
            format: DBRT_FORMAT,
            tensors: &entries,
            meta: &meta,
        })?;
        if 16 + header.len() as u64 > data_start {
            return fmt_err("dbrt header grew past its reserved space");
        }
        header_handle.seek(SeekFrom::Start(0))?;
        header_handle.write_all(&DBRT_MAGIC)?;
        header_handle.write_all(&(header.len() as u64).to_le_bytes())?;
        header_handle.write_all(&header)?;
        header_handle.sync_all()?;
        drop(header_handle);
        // SECURITY: re-read what was written with the loader's own checks before publishing it (CWE-345, NIST SI-7).
        open_dbrt(&tmp)?.verify_tensors()?;
        Ok(DbrtWriteReport {
            file_bytes: total,
            tensors: manifest.tensors.len(),
            weight_bytes,
            family: manifest.architecture.family.clone(),
        })
    })();
    match result {
        Ok(r) => {
            fs::rename(&tmp, out).inspect_err(|_| {
                let _ = fs::remove_file(&tmp);
            })?;
            Ok(r)
        }
        Err(e) => {
            // SECURITY: no partial output is left behind (CWE-459).
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Writes any [`NexusFile`] (for example one opened from a `.dbrt` file) as a `.nexus` v1 file, tensors in
/// manifest order, through the compiler's staging writer (payload SHA-256 recorded, atomic rename).
///
/// For a `.dbrt` file packed from a `.nexus` file this reproduces the original manifest and tensor bytes.
pub fn write_nexus(src: &NexusFile, out: &Path) -> Result<u64> {
    crate::compile_nxm_v2::reject_input_output_alias(&src.path, out)?;
    let mut staging = NexusPayloadStaging::create(out)?;
    for t in &src.manifest().tensors {
        staging.push_tensor(
            t.name.clone(),
            t.shape.clone(),
            t.dtype,
            src.tensor_file_bytes(t)?,
            t.group_size,
            t.scales_byte_len,
        )?;
    }
    let mut manifest = src.manifest().clone();
    manifest.tensors = staging.entries().to_vec();
    manifest.payload_sha256 = None;
    staging.finalize(out, &manifest)?;
    Ok(fs::metadata(out)?.len())
}

/// Bytes of one manifest tensor as stored (for tests and tools).
pub fn tensor_bytes<'a>(file: &'a NexusFile, entry: &NexusTensorEntry) -> Result<&'a [u8]> {
    file.tensor_file_bytes(entry)
}

fn write_zeros(w: &mut impl Write, mut n: u64, zeros: &[u8]) -> Result<()> {
    while n > 0 {
        let k = n.min(zeros.len() as u64) as usize;
        w.write_all(&zeros[..k])?;
        n -= k as u64;
    }
    Ok(())
}

fn temp_sibling(out: &Path) -> PathBuf {
    let name = out
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "model".into());
    let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    out.with_file_name(format!(".{name}.dbrt-tmp-{}-{n}", std::process::id()))
}

/// Creates `path` exclusively; owner read/write only on Unix (CWE-732, CWE-377).
fn create_private(path: &Path) -> Result<File> {
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    Ok(o.open(path)?)
}

fn truncate(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header_bytes(json: &str, file_len_pad: usize) -> (Vec<u8>, u64) {
        let mut v = DBRT_MAGIC.to_vec();
        v.extend_from_slice(&(json.len() as u64).to_le_bytes());
        v.extend_from_slice(json.as_bytes());
        let len = v.len() + file_len_pad;
        (v, len as u64)
    }

    #[test]
    fn hostile_headers_are_refused() {
        let sha = "0".repeat(64);
        let ok = format!(
            r#"{{"format":2,"tensors":{{"a":{{"dtype":"|u1","shape":[4],"offset":4096,"nbytes":4,"sha256":"{sha}"}}}},"meta":{{"kind":"x"}}}}"#
        );
        let (b, _) = header_bytes(&ok, 0);
        assert!(parse_dbrt_header(&b, 8192).is_ok());
        let cases = [
            ok.replace("|u1", "<f2"), // dtype outside the allow-list
            ok.replace("\"offset\":4096", "\"offset\":4097"), // misaligned
            ok.replace("\"offset\":4096", "\"offset\":0"), // inside the header
            ok.replace("\"nbytes\":4", "\"nbytes\":5"), // size lie
            ok.replace("[4]", "[4,1,1,1,1,1,1,1,1]"), // > 8 dims
            ok.replace("[4]", "[4294967296,4294967296,4294967296]"), // product overflow
            ok.replace(&sha, "zz"),   // bad digest
            ok.replace("\"format\":2", "\"format\":9"), // unknown format
            ok.replace("\"meta\":{\"kind\":\"x\"}", "\"meta\":[1]"),
            "not json".into(),
        ];
        for c in cases {
            let (b, _) = header_bytes(&c, 0);
            assert!(parse_dbrt_header(&b, 8192).is_err(), "accepted: {c}");
        }
        // Extent past the end of the file.
        let (b, _) = header_bytes(&ok, 0);
        assert!(parse_dbrt_header(&b, 4099).is_err());
        // Header length lie.
        let (mut b, _) = header_bytes(&ok, 0);
        b[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(parse_dbrt_header(&b, 8192).is_err());
        // Overlap.
        let two = format!(
            r#"{{"format":2,"tensors":{{"a":{{"dtype":"|u1","shape":[5000],"offset":4096,"nbytes":5000,"sha256":"{sha}"}},"b":{{"dtype":"|u1","shape":[4],"offset":8192,"nbytes":4,"sha256":"{sha}"}}}},"meta":{{}}}}"#
        );
        let (b, _) = header_bytes(&two, 0);
        assert!(parse_dbrt_header(&b, 16384).is_err());
    }

    /// Deterministic stable-Rust stand-in for `fuzz_dbrt_header` (cargo-fuzz needs nightly): 20,000 mutations of a
    /// real header (bit flips, byte overwrites with boundary values, truncations, length-field lies) must each give
    /// `Ok` or `Err`, never a panic or an overflow (UNX-SR-18).
    #[test]
    fn mutated_real_headers_never_panic() {
        let seed: &[u8] = include_bytes!("../../../fuzz/corpus/fuzz_dbrt_header/valid_header");
        let file_len = 188_416u64;
        assert!(
            parse_dbrt_header(seed, file_len).is_ok(),
            "seed header must parse"
        );
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let specials = [
            b'0', b'9', b'-', b'"', b'{', b'}', b'[', b']', b',', b':', 0x00, 0xff, b'e', b'.',
        ];
        let (mut ok, mut refused) = (0, 0);
        for _ in 0..20_000 {
            let mut b = seed.to_vec();
            for _ in 0..(1 + next() % 4) {
                let i = (next() as usize) % b.len();
                match next() % 5 {
                    0 => b[i] ^= 1 << (next() % 8),
                    1 => b[i] = specials[(next() as usize) % specials.len()],
                    2 => b.truncate(i.max(1)),
                    3 => {
                        let v = [0u64, 1, 15, 16, 4096, u64::MAX, u64::MAX / 2, 1 << 32]
                            [(next() % 8) as usize];
                        if b.len() >= 16 {
                            b[8..16].copy_from_slice(&v.to_le_bytes());
                        }
                    }
                    _ => b.insert(i, specials[(next() as usize) % specials.len()]),
                }
            }
            let len = [file_len, 0, 16, b.len() as u64, u64::MAX][(next() % 5) as usize];
            match parse_dbrt_header(&b, len) {
                Ok(_) => ok += 1,
                Err(_) => refused += 1,
            }
        }
        assert_eq!(ok + refused, 20_000);
        assert!(
            refused > 10_000,
            "most mutations must be refused ({refused})"
        );
    }

    #[test]
    fn short_or_foreign_files_are_refused() {
        assert!(parse_dbrt_header(b"", 0).is_err());
        assert!(
            parse_dbrt_header(b"NEXUS\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00", 16).is_err()
        );
    }
}
