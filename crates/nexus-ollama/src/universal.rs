// =============================================================================
// File: crates/nexus-ollama/src/universal.rs
// Purpose: Unified container sniffer, bounded single-handle loader (`UNX-FMT-02`,
//          Consolidation Stage 2.1), and streaming `.nexus` v1 -> `.nxm` v2
//          packager (`UNX-CON-13`, Consolidation Stage 2.2).
// Inputs/Outputs: Opens `.nexus` v1, `.nxm` v2, and polyglot `SafeTensors-NX`
//                 containers through a single entry point (`UniversalContainer::open`)
//                 using magic bytes rather than file extensions; streams compiled
//                 `.nexus` payloads into 4096-byte page-aligned `.nxm` v2 files.
// Trust Boundaries: Untrusted model files on disk, Page 0 segment tables, and
//                   embedded JSON superblocks.
// Security Controls:
//   - UNX-SR-02 / CWE-436: Bytes decide container identity; extension mismatches
//     are flagged (`extension_mismatch`) and unknown/unsafe magics (pickle, ZIP,
//     GGUF, truncated headers) are refused fail-closed (`UNX-INV-10`).
//   - UNX-SR-03 / CWE-190 / CWE-400: Checked 64-bit segment bounds, pairwise
//     non-overlap, and 16 MiB cap on `SEG 0`/`SEG 1` metadata reads so multi-GB
//     `.nxm` files open in constant heap memory (`UNX-GAP-04`).
//   - UNX-SR-06 / FIPS 180-4: Verifies RFC 6962 / SHA-256 segment Merkle root on
//     compiled `.nxm` v2 containers before mapping `SEG 2` weights.
//   - UNX-SR-14 / UNX-SR-19 / CWE-367: Single-handle verification and mapping;
//     exclusive sibling temp file + `sync_all` + atomic rename on writes.
// Dependencies: `serde`, `serde_json`, `sha2`, `hex`, `crate::{error, nexus_format, safetensors, safetensors_nx}`.
// =============================================================================

use crate::dbrt::{open_dbrt_from_handle, DbrtModel, DBRT_MAGIC};
use crate::error::{fmt_err, Error, Result};
use crate::nexus_format::{NexusFile, NexusManifest, NEXUS_HEADER_SIZE, NEXUS_MAGIC};
use crate::safetensors::SafetensorsModel;
use crate::safetensors_nx::{
    is_safetensors_nx_page_aligned, NXM_V2_MAGIC, SAFETENSORS_NX_PAGE_ALIGNMENT,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};

/// Maximum UTF-8 JSON size read from `.nxm` `SEG 0` or `SEG 1` (`16 MiB`, `CWE-400`).
pub const MAX_NXM_METADATA_SEGMENT_BYTES: u64 = 16 * 1024 * 1024;

/// Merkle scheme identifier written into `SEG 0` of compiled `.nxm` v2 containers (`UNX-SR-06`).
pub const NXM_COMPILED_MERKLE_SCHEME: &str = "nxm-v2-sha256-segments-v1";

static UNIVERSAL_TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Target output container format for `nexus-ollama compile` (`Consolidation Stage 2.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[derive(Default)]
pub enum OutputContainerFormat {
    /// Selects `.nxm` v2 when output ends with `.nxm`, otherwise `.nexus` v1 (`default`).
    #[default]
    Auto,
    /// Classic 64-byte-aligned `.nexus` v1 binary container.
    NexusV1,
    /// 4096-byte page-aligned 8-segment `.nxm` v2 universal container.
    NxmV2,
}

impl OutputContainerFormat {
    /// Resolves [`OutputContainerFormat::Auto`] from the output path extension.
    pub fn resolve_for_output(self, output: &Path) -> Self {
        match self {
            Self::Auto => {
                let is_nxm = output
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("nxm"));
                if is_nxm {
                    Self::NxmV2
                } else {
                    Self::NexusV1
                }
            }
            explicit => explicit,
        }
    }
}

impl FromStr for OutputContainerFormat {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "nexus-v1" | "nexus_v1" | "nexus" | "v1" => Ok(Self::NexusV1),
            "nxm-v2" | "nxm_v2" | "nxm" | "v2" => Ok(Self::NxmV2),
            other => fmt_err(format!(
                "unknown container format '{other}' (expected: auto, nexus-v1, nxm-v2)"
            )),
        }
    }
}

impl fmt::Display for OutputContainerFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => write!(f, "auto"),
            Self::NexusV1 => write!(f, "nexus-v1"),
            Self::NxmV2 => write!(f, "nxm-v2"),
        }
    }
}

/// Native container kind identified strictly by magic/header bytes (`UNX-FMT-02`, `UNX-SR-02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UniversalContainerKind {
    NexusV1,
    NxmV2,
    SafetensorsNx,
    /// `.dbrt` database-runtime container carrying a NEXUS model (`DBRT-NX-1`).
    Dbrt,
}

/// Sniffs the first bytes (up to `8192` bytes) of a candidate file to identify its native
/// NEXUS container kind, refusing unknown or unsafe formats (`UNX-FMT-02`, `UNX-INV-10`).
pub fn sniff_universal_container_magic(prefix: &[u8]) -> Result<UniversalContainerKind> {
    if prefix.len() < 8 {
        return fmt_err(format!(
            "container file too short to sniff magic ({} bytes, minimum 8)",
            prefix.len()
        ));
    }
    if prefix[0..8] == NEXUS_MAGIC {
        return Ok(UniversalContainerKind::NexusV1);
    }
    if prefix[0..8] == NXM_V2_MAGIC {
        return Ok(UniversalContainerKind::NxmV2);
    }
    if prefix[0..8] == DBRT_MAGIC {
        return Ok(UniversalContainerKind::Dbrt);
    }

    // Explicitly name common non-native / unsafe formats in refusal messages (`UNX-SR-02`).
    if &prefix[0..4] == b"GGUF" {
        return fmt_err(
            "refused GGUF source file in native container loader; compile to .nexus or .nxm first",
        );
    }
    if &prefix[0..4] == b"PK\x03\x04" || prefix[0] == 0x80 {
        return fmt_err(
            "refused unsafe ZIP/pickle archive: it can hold code that runs when it is loaded; \
             convert it to safetensors first",
        );
    }

    // Check polyglot 4096-byte page-aligned `SafeTensors-NX` header (`CAP-001`, `CAP-029`).
    let header_len = u64::from_le_bytes(prefix[0..8].try_into().unwrap());
    if header_len > 0
        && header_len <= 64 * 1024 * 1024
        && (8u64.saturating_add(header_len)) % (SAFETENSORS_NX_PAGE_ALIGNMENT as u64) == 0
        && prefix.get(8) == Some(&b'{')
    {
        if let Ok(true) = is_safetensors_nx_page_aligned(prefix) {
            let end = 8 + (header_len as usize);
            if end <= prefix.len() {
                if let Ok(hdr_json) = serde_json::from_slice::<serde_json::Value>(&prefix[8..end]) {
                    if hdr_json["__metadata__"]["format_profile"].as_str()
                        == Some("SafeTensors-NX-v1")
                    {
                        return Ok(UniversalContainerKind::SafetensorsNx);
                    }
                }
            }
        }
    }

    fmt_err(format!(
        "unknown or unsupported native container magic {:02x?} (expected .nexus v1, .nxm v2, or SafeTensors-NX)",
        &prefix[0..8]
    ))
}

/// Bounded, streaming-safe `.nxm` v2 container handle (`UNX-GAP-04`, `UNX-FMT-02`).
pub struct NxmV2Opened {
    pub path: PathBuf,
    pub file_size_bytes: u64,
    pub encrypted_segments_mask: u8,
    pub global_merkle_root: [u8; 32],
    /// `(offset, byte_len)` for each of `SEG 0` .. `SEG 7`.
    pub segment_extents: [(u64, u64); 8],
    pub seg0_superblock_json: String,
    pub seg1_execution_dag_json: String,
    /// True if file extension did not match `.nxm` (`UNX-GAP-18`).
    pub extension_mismatch: bool,
    /// Zero-copy mapped embedded `.nexus` payload when `SEG 2` holds compiled model weights.
    pub embedded_nexus: Option<NexusFile>,
}

#[allow(clippy::large_enum_variant)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
/// Unified opened native model container (`UNX-FMT-02`).
pub enum UniversalContainer {
    NexusV1 {
        file: NexusFile,
        file_size_bytes: u64,
        extension_mismatch: bool,
    },
    NxmV2(Box<NxmV2Opened>),
    SafetensorsNx {
        path: PathBuf,
        file_size_bytes: u64,
        header_json_len: u64,
        model: SafetensorsModel,
    },
    /// A `.dbrt` file (kind `dbrt-nexus-v1`): header, extents and manifest digest checked; the weights' SHA-256
    /// are checked by [`DbrtModel::verify_tensors`] (the runtime does so unless weight verification is off).
    Dbrt(Box<DbrtModel>),
}

impl UniversalContainer {
    /// Opens a `.nexus` v1, `.nxm` v2, or `SafeTensors-NX` container through a single
    /// open file handle, identifying the format strictly from bytes (`UNX-FMT-02`, `UNX-SR-19`).
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path_buf = path.as_ref().to_path_buf();
        let mut file = File::open(&path_buf)?;
        Self::open_handle_inner(path_buf, &mut file, true)
    }

    /// Opens a container from a handle the caller already opened and confined
    /// (for example a detection `ConfinedFile`), so the file is never looked up
    /// by path a second time (`CWE-367`). `path_hint` supplies only the
    /// extension check and the display name; it is never opened. The same
    /// integrity checks as [`UniversalContainer::open`] apply (manifest
    /// SHA-256, `.nxm` v2 segment Merkle root).
    /// A SafeTensors-NX file is refused here, because its reader opens by path.
    pub fn open_from_handle(path_hint: PathBuf, file: &mut File) -> Result<Self> {
        Self::open_handle_inner(path_hint, file, false)
    }

    fn open_handle_inner(
        path_hint: PathBuf,
        file: &mut File,
        path_reopen_ok: bool,
    ) -> Result<Self> {
        let path_buf = path_hint;
        // The caller's handle may have been read already; start at the front.
        file.seek(SeekFrom::Start(0))?;
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return fmt_err(format!(
                "container path '{}' must be a regular file",
                path_buf.display()
            ));
        }
        let file_len = meta.len();
        let probe_len = (file_len.min(8192)) as usize;
        let mut prefix = vec![0u8; probe_len];
        file.read_exact(&mut prefix)?;

        let ext_lower = path_buf
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();

        match sniff_universal_container_magic(&prefix)? {
            UniversalContainerKind::NexusV1 => {
                if ext_lower == "nxm" {
                    return Err(Error::Security(
                        "file extension `.nxm` does not match its `nexus-v1` content; refusing the file"
                            .into(),
                    ));
                }
                let nf = NexusFile::open_from_handle(path_buf, file)?;
                let mismatch = !matches!(ext_lower.as_str(), "" | "nexus" | "nxt");
                Ok(Self::NexusV1 {
                    file: nf,
                    file_size_bytes: file_len,
                    extension_mismatch: mismatch,
                })
            }
            UniversalContainerKind::NxmV2 => {
                if ext_lower == "nexus" {
                    return Err(Error::Security(
                        "file extension `.nexus` does not match its `nxm-v2` content; refusing the file"
                            .into(),
                    ));
                }
                let opened = open_nxm_v2_from_handle(path_buf, file, file_len, &ext_lower)?;
                Ok(Self::NxmV2(Box::new(opened)))
            }
            UniversalContainerKind::Dbrt => {
                // SECURITY: a `.nexus` / `.nxm` name on `.dbrt` bytes is an interpretation conflict (CWE-436).
                if ext_lower == "nexus" || ext_lower == "nxm" {
                    return Err(Error::Security(format!(
                        "file extension `.{ext_lower}` does not match its `dbrt` content; refusing the file"
                    )));
                }
                Ok(Self::Dbrt(Box::new(open_dbrt_from_handle(path_buf, file)?)))
            }
            UniversalContainerKind::SafetensorsNx => {
                // SECURITY: the SafeTensors reader opens by path; a caller that
                // confined a handle must not get a second path lookup (CWE-367).
                if !path_reopen_ok {
                    return fmt_err("SafeTensors-NX containers cannot be opened from a handle");
                }
                let header_json_len = u64::from_le_bytes(prefix[0..8].try_into().unwrap());
                let model = SafetensorsModel::open(&path_buf)?;
                Ok(Self::SafetensorsNx {
                    path: path_buf,
                    file_size_bytes: file_len,
                    header_json_len,
                    model,
                })
            }
        }
    }

    /// The verified `.nexus` manifest this container carries: the file itself
    /// for `.nexus` v1, the embedded executable payload for `.nxm` v2, and
    /// `None` for SafeTensors-NX or an `.nxm` v2 without a `.nexus` payload.
    pub fn nexus_manifest(&self) -> Option<&NexusManifest> {
        match self {
            Self::NexusV1 { file, .. } => Some(file.manifest()),
            Self::NxmV2(o) => o.embedded_nexus.as_ref().map(NexusFile::manifest),
            Self::SafetensorsNx { .. } => None,
            Self::Dbrt(m) => Some(m.file().manifest()),
        }
    }

    /// Returns the detected [`UniversalContainerKind`].
    pub fn kind(&self) -> UniversalContainerKind {
        match self {
            Self::NexusV1 { .. } => UniversalContainerKind::NexusV1,
            Self::NxmV2(_) => UniversalContainerKind::NxmV2,
            Self::SafetensorsNx { .. } => UniversalContainerKind::SafetensorsNx,
            Self::Dbrt(_) => UniversalContainerKind::Dbrt,
        }
    }
}

fn read_exact_at(file: &mut File, offset: u64, len: usize) -> Result<Vec<u8>> {
    file.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; len];
    file.read_exact(&mut buf)?;
    Ok(buf)
}

fn hash_file_range_sha256(file: &mut File, offset: u64, mut remaining: u64) -> Result<[u8; 32]> {
    file.seek(SeekFrom::Start(offset))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    while remaining > 0 {
        let to_read = (remaining.min(buf.len() as u64)) as usize;
        file.read_exact(&mut buf[..to_read])?;
        hasher.update(&buf[..to_read]);
        remaining -= to_read as u64;
    }
    Ok(hasher.finalize().into())
}

/// Computes the domain-separated SHA-256 root over all 8 `.nxm` v2 segment digests (`UNX-SR-06`).
pub fn compute_nxm_segments_root(segment_digests: &[[u8; 32]; 8], enc_mask: u8) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"NXM_V2_SEGMENTS_ROOT_V1:");
    h.update([enc_mask]);
    for d in segment_digests {
        h.update(d);
    }
    h.finalize().into()
}

#[allow(clippy::needless_range_loop)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
fn open_nxm_v2_from_handle(
    path_buf: PathBuf,
    file: &mut File,
    file_len: u64,
    ext_lower: &str,
) -> Result<NxmV2Opened> {
    let page = SAFETENSORS_NX_PAGE_ALIGNMENT as u64;
    if file_len < page {
        return fmt_err("Invalid .nxm v2 magic or truncated superblock");
    }
    // SECURITY: Copy 4096-byte Page 0 superblock into owned memory before parsing (UNX-SR-19).
    let page0 = read_exact_at(file, 0, SAFETENSORS_NX_PAGE_ALIGNMENT)?;
    if page0[0..8] != NXM_V2_MAGIC {
        return fmt_err("Invalid .nxm v2 magic or truncated superblock");
    }
    let encrypted_segments_mask = page0[8];
    let mut global_merkle_root = [0u8; 32];
    global_merkle_root.copy_from_slice(&page0[16..48]);

    let mut extents = [(0u64, 0u64); 8];
    let mut intervals: Vec<(u64, u64)> = Vec::with_capacity(8);
    for i in 0..8 {
        let base = 48 + i * 16;
        let off = u64::from_le_bytes(page0[base..base + 8].try_into().unwrap());
        let len = u64::from_le_bytes(page0[base + 8..base + 16].try_into().unwrap());
        // Compatibility (2026-12-08): `.nxm` v2.1 composites (composite_v21.rs) write only SEG 0 and leave the
        // unused legacy segments 1-7 as offset 0 / length 0. That pair means "absent", not "a segment over
        // Page 0", so it is accepted and nothing is read for it. Any other zero offset is still refused.
        if off == 0 && len == 0 {
            continue;
        }
        let end = off
            .checked_add(len)
            .ok_or_else(|| Error::Format(format!(".nxm v2 segment #{i} end overflow")))?;
        // SECURITY: present segments must start after Page 0, be page-aligned and end inside the file (CWE-125).
        if off < page || off % page != 0 || end > file_len {
            return fmt_err(format!("Invalid or unaligned .nxm v2 segment #{i} bounds"));
        }
        extents[i] = (off, len);
        if len > 0 {
            intervals.push((off, end));
        }
    }
    intervals.sort_unstable();
    for pair in intervals.windows(2) {
        if pair[1].0 < pair[0].1 {
            return fmt_err("Overlapping .nxm v2 segment ranges");
        }
    }

    // SECURITY: Enforce 16 MiB cap on SEG 0 and SEG 1 JSON metadata reads (CWE-400).
    for seg_idx in [0usize, 1usize] {
        if extents[seg_idx].1 > MAX_NXM_METADATA_SEGMENT_BYTES {
            return fmt_err(format!(
                ".nxm v2 SEG {seg_idx} metadata length {} exceeds {MAX_NXM_METADATA_SEGMENT_BYTES}-byte limit",
                extents[seg_idx].1
            ));
        }
    }

    let seg0_bytes = read_exact_at(file, extents[0].0, extents[0].1 as usize)?;
    let seg1_bytes = read_exact_at(file, extents[1].0, extents[1].1 as usize)?;
    let seg0_superblock_json =
        String::from_utf8(seg0_bytes).map_err(|_| Error::Format("SEG 0 invalid UTF-8".into()))?;
    let seg1_execution_dag_json =
        String::from_utf8(seg1_bytes).map_err(|_| Error::Format("SEG 1 invalid UTF-8".into()))?;

    // Check if SEG 0 declares our verified segment Merkle root (`UNX-SR-06`).
    if let Ok(seg0_val) = serde_json::from_str::<serde_json::Value>(&seg0_superblock_json) {
        if seg0_val["merkle_scheme"].as_str() == Some(NXM_COMPILED_MERKLE_SCHEME) {
            if encrypted_segments_mask != 0 {
                return fmt_err(
                    "compiled .nxm v2 container with non-zero encrypted_segments_mask is unsupported",
                );
            }
            let mut digests = [[0u8; 32]; 8];
            for i in 0..8 {
                digests[i] = hash_file_range_sha256(file, extents[i].0, extents[i].1)?;
            }
            let actual_root = compute_nxm_segments_root(&digests, encrypted_segments_mask);
            if actual_root != global_merkle_root {
                return Err(Error::Digest {
                    // SECURITY: file name only (CWE-200, RRB-W2-07).
                    what: format!(
                        "{}:global_merkle_root",
                        path_buf
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default()
                    ),
                    expected: hex::encode(global_merkle_root),
                    actual: hex::encode(actual_root),
                });
            }
        }
    }

    // If SEG 2 starts with `NEXUS\x00\x01\x00`, zero-copy map `[seg2_off..seg2_off+seg2_len]`.
    let (seg2_off, seg2_len) = extents[2];
    let embedded_nexus = if seg2_len >= NEXUS_HEADER_SIZE as u64 {
        let seg2_magic = read_exact_at(file, seg2_off, 8)?;
        if seg2_magic == NEXUS_MAGIC {
            let seg2_usize = usize::try_from(seg2_len)
                .map_err(|_| Error::Format(".nxm SEG 2 length exceeds address space".into()))?;
            Some(NexusFile::open_range_from_handle(
                path_buf.clone(),
                file,
                seg2_off,
                seg2_usize,
            )?)
        } else {
            None
        }
    } else {
        None
    };

    // RRB-W2-04: a `compile-nxm` file keeps its runnable `.nexus` v1 in the segment named by
    // SEG 1 `executable_segment` (6). The segment lies inside the Merkle-covered extents; only
    // segment 6 with the exact `.nexus` magic is accepted (CWE-345, CWE-20).
    let embedded_nexus = match embedded_nexus {
        Some(n) => Some(n),
        None => {
            let dag: serde_json::Value =
                serde_json::from_str(&seg1_execution_dag_json).unwrap_or_default();
            let wants = dag.get("executable_segment").and_then(|v| v.as_u64()) == Some(6)
                && dag.get("executable_format").and_then(|v| v.as_str()) == Some("nexus-v1");
            let (off, len) = extents[6];
            if wants
                && len >= NEXUS_HEADER_SIZE as u64
                && read_exact_at(file, off, 8)? == NEXUS_MAGIC
            {
                let len_usize = usize::try_from(len)
                    .map_err(|_| Error::Format(".nxm SEG 6 length exceeds address space".into()))?;
                Some(NexusFile::open_range_from_handle(
                    path_buf.clone(),
                    file,
                    off,
                    len_usize,
                )?)
            } else {
                None
            }
        }
    };

    let extension_mismatch = !matches!(ext_lower, "" | "nxm");
    Ok(NxmV2Opened {
        path: path_buf,
        file_size_bytes: file_len,
        encrypted_segments_mask,
        global_merkle_root,
        segment_extents: extents,
        seg0_superblock_json,
        seg1_execution_dag_json,
        extension_mismatch,
        embedded_nexus,
    })
}

fn align_page(len: u64) -> Result<u64> {
    let p = SAFETENSORS_NX_PAGE_ALIGNMENT as u64;
    if len == 0 {
        return Ok(p);
    }
    let rem = len % p;
    if rem == 0 {
        Ok(len)
    } else {
        len.checked_add(p - rem)
            .ok_or_else(|| Error::Format("page alignment overflow".into()))
    }
}

fn unique_nxm_temp_path(output: &Path, tag: &str) -> PathBuf {
    let parent = output.parent().unwrap_or_else(|| Path::new("."));
    let stem = output
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("model.nxm");
    let seq = UNIVERSAL_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(".{stem}.{}.{seq}.{tag}.tmp", std::process::id()))
}

/// Streams a staged `.nexus` v1 file into `SEG 2` of a 4096-byte page-aligned 8-segment
/// `.nxm` v2 container (`Consolidation Stage 2.2`, `UNX-CON-13`), computing and embedding
/// `global_merkle_root` with constant `256 KiB` peak buffer memory.
pub fn wrap_nexus_v1_into_nxm_v2_streaming(
    staged_nexus_v1: &Path,
    manifest: &NexusManifest,
    final_output: &Path,
) -> Result<()> {
    let v1_len = fs::metadata(staged_nexus_v1)?.len();

    let mut profiles = vec!["native_nexus"];
    if manifest.architecture.ssm_d_state.is_some() {
        profiles.push("mamba_hybrid");
    }
    if manifest.conversion_report.ternary_tensor_count > 0 {
        profiles.push("sliced_execution");
    }

    let seg0_json = serde_json::to_string(&serde_json::json!({
        "format": "nxm-v2",
        "merkle_scheme": NXM_COMPILED_MERKLE_SCHEME,
        "family": manifest.architecture.family,
        "architecture_kind": format!("{:?}", manifest.architecture.kind),
        "num_layers": manifest.layers.len(),
        "vocab_size": manifest.architecture.vocab_size,
        "hidden_size": manifest.architecture.hidden_size,
        "quant_policy": manifest.source.quant_policy,
        "source": manifest.source,
        "conversion_report": {
            "policy": manifest.conversion_report.policy,
            "total_source_bytes": manifest.conversion_report.total_source_bytes,
            "total_target_bytes": manifest.conversion_report.total_target_bytes,
            "compression_ratio": manifest.conversion_report.compression_ratio,
            "mean_cosine_similarity": manifest.conversion_report.mean_cosine_similarity,
            "mean_mse": manifest.conversion_report.mean_mse,
            "ternary_tensor_count": manifest.conversion_report.ternary_tensor_count,
            "preserved_tensor_count": manifest.conversion_report.preserved_tensor_count,
        }
    }))?;

    let seg1_json = serde_json::to_string(&serde_json::json!({
        "version": 2,
        "profiles": profiles,
        "seg2_encoding": "embedded-nexus-v1-aligned",
    }))?;

    let seg3_ssm = if let Some(d_state) = manifest.architecture.ssm_d_state {
        serde_json::to_vec(&serde_json::json!({
            "ssm_d_state": d_state,
            "ssm_d_conv": manifest.architecture.ssm_d_conv,
            "ssm_d_inner": manifest.architecture.ssm_d_inner,
        }))?
    } else {
        Vec::new()
    };
    let seg5_contracts = br#"{"safeguard_profile":"standard_safe"}"#.to_vec();

    let small_segs: [&[u8]; 8] = [
        seg0_json.as_bytes(),
        seg1_json.as_bytes(),
        &[], // SEG 2 streamed from `staged_nexus_v1`
        &seg3_ssm,
        &[],
        &seg5_contracts,
        &[],
        &[],
    ];
    let seg_lens: [u64; 8] = [
        small_segs[0].len() as u64,
        small_segs[1].len() as u64,
        v1_len,
        small_segs[3].len() as u64,
        0,
        small_segs[5].len() as u64,
        0,
        0,
    ];

    let page = SAFETENSORS_NX_PAGE_ALIGNMENT as u64;
    let mut offsets = [0u64; 8];
    let mut cursor = page;
    for i in 0..8 {
        offsets[i] = cursor;
        cursor = cursor
            .checked_add(align_page(seg_lens[i])?)
            .ok_or_else(|| Error::Format(".nxm v2 total file size overflow".into()))?;
    }

    let temp_out = unique_nxm_temp_path(final_output, "nxmv2");
    let write_res = (|| -> Result<()> {
        let raw_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&temp_out)?;
        let mut writer = BufWriter::new(raw_file);

        // Placeholder Page 0 (filled once segment SHA-256 digests are computed).
        writer.write_all(&[0u8; SAFETENSORS_NX_PAGE_ALIGNMENT])?;

        let mut digests = [[0u8; 32]; 8];
        let zero_page = [0u8; SAFETENSORS_NX_PAGE_ALIGNMENT];

        for i in 0..8 {
            let written_len = if i == 2 {
                let mut src = File::open(staged_nexus_v1)?;
                let mut hasher = Sha256::new();
                let mut buf = vec![0u8; 256 * 1024];
                let mut total = 0u64;
                loop {
                    let n = src.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&buf[..n]);
                    writer.write_all(&buf[..n])?;
                    total += n as u64;
                }
                if total != v1_len {
                    return fmt_err("staged .nexus v1 length changed during .nxm streaming");
                }
                digests[2] = hasher.finalize().into();
                total
            } else {
                let bytes = small_segs[i];
                digests[i] = Sha256::digest(bytes).into();
                writer.write_all(bytes)?;
                bytes.len() as u64
            };

            let target_padded = align_page(written_len)?;
            let pad_bytes = (target_padded - written_len) as usize;
            if pad_bytes > 0 {
                writer.write_all(&zero_page[..pad_bytes])?;
            }
        }

        writer.flush()?;
        let mut inner = writer.into_inner().map_err(|e| Error::Io(e.into_error()))?;

        let merkle_root = compute_nxm_segments_root(&digests, 0);
        let mut page0 = [0u8; SAFETENSORS_NX_PAGE_ALIGNMENT];
        page0[0..8].copy_from_slice(&NXM_V2_MAGIC);
        page0[8] = 0; // encrypted_segments_mask
        page0[16..48].copy_from_slice(&merkle_root);
        for i in 0..8 {
            let base = 48 + i * 16;
            page0[base..base + 8].copy_from_slice(&offsets[i].to_le_bytes());
            page0[base + 8..base + 16].copy_from_slice(&seg_lens[i].to_le_bytes());
        }
        inner.seek(SeekFrom::Start(0))?;
        inner.write_all(&page0)?;
        inner.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&temp_out);
        return Err(err);
    }

    if let Err(err) = fs::rename(&temp_out, final_output) {
        let _ = fs::remove_file(&temp_out);
        return Err(Error::Io(err));
    }
    Ok(())
}
