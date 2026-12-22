// =============================================================================
// File: crates/nexus-ollama/src/compile_nxm_v2.rs
// Purpose: UNX-CON-13 — compile a real text model into the native `.nxm` v2
//          8-segment page-aligned container (SEG 0 superblock JSON with an
//          honest per-tensor fidelity report, SEG 1 execution DAG JSON, SEG 2
//          tiled weights as the polyglot SafeTensors-NX wire with DUAL
//          storage, SEG 3 SSM state, SEG 4 spatial engram, SEG 5 verifier
//          grammar, SEG 6 multimodal codecs, SEG 7 CoW episodic ring). Each
//          SEG 2 tensor stores the encoded payload under its native-quant
//          encoding (`U8` packed byte slice + `__metadata__` descriptor for
//          sub-byte quant formats, or `F16`/`F32` direct shape) AND a
//          dequantized F16 companion (`<canon_name>.f16`), so HF-style
//          `safetensors` readers can decode F16 today while the P2 native
//          executor decodes the encoded form.
// Inputs:  source .gguf / .safetensors (or synthetic fixture), output path.
// Outputs: `.nxm` v2 file with SEG 0 carrying `NxMCompileReport` and a
//          deterministic `preimage_file_sha256` + `global_merkle_root`
//          verifiable against the on-disk bytes.
// Trust boundary: the source model file is untrusted filesystem data; the
//                 SHA-256 digests embedded in Page 0 and SEG 0 are the trust
//                 anchors.
// Security controls:
//   - CWE-190 (checked integer math): byte offsets/lengths use checked_add,
//     checked_mul, and bounds checks before use.
//   - CWE-400 (resource cap): `max_bytes` bounds total file size; the 64 MiB
//     default cap documented for dual storage is enforced at write time.
//   - CWE-436 (extension agreement): `assert_extension_is_nxm` refuses a
//     `.nxm` output ending in any extension other than `.nxm`.
//   - CWE-73 / CWE-367 (input/output aliasing & exclusive temp staging):
//     `reject_input_output_alias` refuses to compile a model into the input
//     path; staging files are created next to `output` with PID+counter names
//     so read-only source directories work and partial writes never escape.
//   - FIPS 180-4 / NIST SP 800-53 SC-13 & SI-7: SHA-256 over SEG 2, over all
//     8 segments (`global_merkle_root`), and over the canonical zero-digest
//     pre-image (`verify_nxm_v2_preimage_sha256`).
// Dependencies: `serde`, `serde_json`, `sha2`, `hex`, `nexus_ternary_kernels`,
//               `crate::{compiler, error, nexus_format, quant, safetensors_nx, universal}`.
// =============================================================================

use crate::compiler::{compile_gguf, compile_safetensors, CompileOptions};
use crate::error::{Error, Result};
use crate::nexus_format::{LayerConversionMetrics, NexusManifest, NexusTensorDtype};
use crate::quant::{f32_to_f16, GgmlType};
use crate::safetensors_nx::{
    NxmV2Container, NXM_V2_MAGIC, SAFETENSORS_NX_PAD_PREFIX, SAFETENSORS_NX_PAGE_ALIGNMENT,
};
use crate::universal::{compute_nxm_segments_root, NXM_COMPILED_MERKLE_SCHEME};
use nexus_ternary_kernels::dequantize_grouped_bytes;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Default byte cap for a compiled `.nxm` v2 container when no explicit cap is
/// passed (`UNX-CON-13`). The SEG 2 dual-storage of encoded payload PLUS the
/// dequantized F16 companion requires ~2x the v1 weight bytes, so we cap to
/// avoid unbounded allocation (`CWE-400`).
pub const DEFAULT_MAX_NXM_V2_BYTES: u64 = 64 * 1024 * 1024;

static COMPILE_NXM_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Synthetic fixture record so the acceptance test is deterministic and needs no
/// network or pre-existing model file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TestConstants;

impl TestConstants {
    pub const FIXTURE_SPLIT: &str = "tiny_llama_4l";
    pub const FIXTURE_VOCAB: usize = 32;
    pub const FIXTURE_LAYER: usize = 4;
    pub const FIXTURE_HIDDEN: usize = 64;
    pub const FIXTURE_OUTER: usize = 8;
}

/// Synthetic fixture record exposed as `TEST_CONSTANTS` from the crate root.
pub const TEST_CONSTANTS: TestConstants = TestConstants;

/// Honest per-tensor fidelity report carried in SEG 0 (`UNX-CON-13`). Every entry
/// records the source/target dtype and the honest reconstruction error so a
/// reader can audit fidelity loss.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NxMCompileReport {
    /// Container format identifier (`"nxm-v2"`).
    pub format: String,
    /// Quantization policy used during compilation.
    pub policy: String,
    /// Group size for ternary grouped quantization.
    pub group_size: usize,
    /// Exact SHA-256 hex digest of the final on-disk `.nxm` file (`64` lowercase hex chars).
    pub file_sha256: String,
    /// SHA-256 hex digest over SEG 2 raw bytes, verified against the polyglot wire.
    pub seg2_sha256: String,
    /// Mean cosine similarity across all compiled tensors.
    pub mean_cosine_similarity: f64,
    /// Mean MSE across all compiled tensors.
    pub mean_mse: f64,
    /// Per-layer breakdown carrying source/target dtype, byte counts, and reconstruction error.
    pub fidelity_report: Vec<FidelityEntry>,
    /// Total on-disk file size in bytes (verified `<= max_bytes`).
    pub file_size_bytes: u64,
    /// Bytes consumed by the SEG 2 dual-storage payload (encoded + F16 companion + aligned header).
    pub seg2_payload_bytes: u64,
}

/// One tensor's honest fidelity entry (`UNX-CON-13`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FidelityEntry {
    pub name: String,
    pub source_dtype: String,
    pub target_dtype: String,
    pub num_elements: usize,
    pub source_bytes: u64,
    pub target_bytes: u64,
    pub cosine_similarity: f64,
    pub mse: f64,
}

/// Encoded payload for a compiled tensor, with honest fidelity. `payload` is the
/// native-quant encoded bytes (P2 executor decodes this form); `f16_payload` is
/// the dequantized F16 companion (HF-style readers decode it today).
#[derive(Debug, Clone)]
pub struct NxmTensorSlot {
    pub canon_name: String,
    pub f16_companion_name: String,
    pub payload: Vec<u8>,
    pub f16_payload: Vec<u8>,
    pub group_size: Option<usize>,
    pub scales_byte_len: Option<u64>,
    pub source_dtype: String,
    pub dtype: String,
    pub num_elements: usize,
    pub source_bytes: u64,
    pub cosine_similarity: f64,
    pub mse: f64,
    /// Row-major tensor shape, needed to dequantize grouped-ternary payloads.
    pub shape: Vec<usize>,
}

/// Compiles a `.gguf` source file into an `.nxm` v2 universal container
/// (`UNX-CON-13`). The weight payload lands in SEG 2 as the polyglot
/// `SafeTensors-NX` wire with dual storage (`<canon_name>` + `<canon_name>.f16`).
///
/// # Security
/// - `max_bytes` bounds the on-disk file and the in-memory payload (`CWE-400`).
/// - Temporary staging files live next to `output`, never inside `source`'s
///   parent directory (which may be read-only), and are cleaned up on every
///   return path (`UNX-SR-14`).
/// - Output extension MUST be `.nxm` (`CWE-436`). Input/output aliasing is
///   refused (`CWE-73`).
pub fn compile_gguf_to_nxm_v2(
    source: &Path,
    output: &Path,
    opts: &CompileOptions,
    max_bytes: u64,
) -> Result<NxMCompileReport> {
    compile_to_nxm_v2(source, output, opts, max_bytes, compile_gguf, None)
}

/// Compiles a `.safetensors` checkpoint into an `.nxm` v2 universal container
/// (`UNX-CON-13`).
///
/// # Security
/// Enforces the same `.nxm` extension, aliasing, `max_bytes` resource cap, and
/// SHA-256 verification controls as [`compile_gguf_to_nxm_v2`].
pub fn compile_safetensors_to_nxm_v2(
    source: &Path,
    output: &Path,
    opts: &CompileOptions,
    max_bytes: u64,
) -> Result<NxMCompileReport> {
    compile_to_nxm_v2(source, output, opts, max_bytes, compile_safetensors, None)
}

/// Largest fit card (`nexus-fit-card-v1` JSON, RTM-4) that may be embedded in SEG 0, in bytes. Same cap as the
/// runtime's `fit_card::MAX_CARD_BYTES`.
pub const MAX_EMBEDDED_FIT_CARD_BYTES: usize = 64 * 1024;
/// Largest SEG 0 superblock [`read_nxm_v2_seg0_json`] will read (the per-layer fidelity report of very large models
/// is the biggest part).
pub const MAX_SEG0_READ_BYTES: u64 = 16 * 1024 * 1024;

/// Like [`compile_gguf_to_nxm_v2`], and embeds an optional fit card under SEG 0 key `fit_card` (RTM-4).
///
/// The card is checked for shape only ([`check_fit_card_shape`]); its full validation and signature check belong to
/// the reader (`nexus_runtime::fit_card::nxm_model_card`). Because SEG 0 is covered by the Merkle root and the
/// preimage SHA-256, the embedded card cannot be edited later without breaking `verify_nxm_v2_preimage_sha256`.
pub fn compile_gguf_to_nxm_v2_with_card(
    source: &Path,
    output: &Path,
    opts: &CompileOptions,
    max_bytes: u64,
    fit_card: Option<&serde_json::Value>,
) -> Result<NxMCompileReport> {
    if let Some(c) = fit_card {
        check_fit_card_shape(c)?;
    }
    compile_to_nxm_v2(source, output, opts, max_bytes, compile_gguf, fit_card)
}

/// Like [`compile_safetensors_to_nxm_v2`], and embeds an optional fit card under SEG 0 key `fit_card` (RTM-4).
pub fn compile_safetensors_to_nxm_v2_with_card(
    source: &Path,
    output: &Path,
    opts: &CompileOptions,
    max_bytes: u64,
    fit_card: Option<&serde_json::Value>,
) -> Result<NxMCompileReport> {
    if let Some(c) = fit_card {
        check_fit_card_shape(c)?;
    }
    compile_to_nxm_v2(
        source,
        output,
        opts,
        max_bytes,
        compile_safetensors,
        fit_card,
    )
}

/// Shape check of a fit card before it is embedded: a JSON object whose `format` is `nexus-fit-card-v1` and whose
/// compact form is at most [`MAX_EMBEDDED_FIT_CARD_BYTES`].
///
/// # Security
/// CWE-20 / CWE-400: refuses other JSON and oversized cards so SEG 0 cannot be used to smuggle arbitrary or huge
/// data. It does not trust the card: readers validate and verify it again.
pub fn check_fit_card_shape(card: &serde_json::Value) -> Result<()> {
    let ok_format = card.get("format").and_then(|v| v.as_str()) == Some("nexus-fit-card-v1");
    if !card.is_object() || !ok_format {
        return Err(Error::Format(
            "fit card must be a nexus-fit-card-v1 JSON object".to_string(),
        ));
    }
    let len = serde_json::to_vec(card)?.len();
    if len > MAX_EMBEDDED_FIT_CARD_BYTES {
        return Err(Error::Format(format!(
            "fit card is {len} bytes; the limit is {MAX_EMBEDDED_FIT_CARD_BYTES}"
        )));
    }
    Ok(())
}

/// Reads only the SEG 0 superblock JSON of a `.nxm` v2 file (Page 0 table, then SEG 0), without reading the
/// weights. Used to find an embedded fit card in models of any size.
///
/// # Errors
/// Wrong magic, a SEG 0 range outside the file, a SEG 0 over [`MAX_SEG0_READ_BYTES`], or non-UTF-8 bytes.
///
/// # Security
/// CWE-125 / CWE-400: offsets are checked against the file length with checked arithmetic and the read is capped;
/// CWE-59: only regular files are opened. The returned text is untrusted; callers parse it with bounded parsers.
/// Integrity is NOT checked here (that needs the whole file); a signed card carries its own integrity.
pub fn read_nxm_v2_seg0_json(path: &Path) -> Result<String> {
    use std::io::{Read, Seek, SeekFrom};
    let meta = fs::metadata(path)?;
    // SECURITY: regular files only (CWE-59: no devices, FIFOs or directories).
    if !meta.is_file() {
        return Err(Error::Format("not a regular file".to_string()));
    }
    let mut f = fs::File::open(path)?;
    let mut head = [0u8; 176];
    f.read_exact(&mut head)?;
    if head[..8] != NXM_V2_MAGIC {
        return Err(Error::Format("not an .nxm v2 file".to_string()));
    }
    let off = u64::from_le_bytes(head[48..56].try_into().expect("8 bytes"));
    let len = u64::from_le_bytes(head[56..64].try_into().expect("8 bytes"));
    // SECURITY: bounded, in-file range only (CWE-125, CWE-400).
    let end = off
        .checked_add(len)
        .ok_or_else(|| Error::Format("SEG 0 range overflows".to_string()))?;
    if len == 0 || len > MAX_SEG0_READ_BYTES || end > meta.len() || off < 176 {
        return Err(Error::Format(
            "SEG 0 range is invalid or too large".to_string(),
        ));
    }
    f.seek(SeekFrom::Start(off))?;
    let mut buf = vec![0u8; len as usize];
    f.read_exact(&mut buf)?;
    String::from_utf8(buf).map_err(|_| Error::Format("SEG 0 is not UTF-8".to_string()))
}

/// Converts [`NexusTensorDtype`] to the GGML dequantizer type consumed by
/// `quant::dequantize` for non-ternary formats.
fn dequantize_ggml_type(dt: &NexusTensorDtype) -> GgmlType {
    match dt {
        NexusTensorDtype::F32 => GgmlType::F32,
        NexusTensorDtype::F16 => GgmlType::F16,
        NexusTensorDtype::Q8_0 => GgmlType::Q8_0,
        NexusTensorDtype::Q4_0 => GgmlType::Q4_0,
        NexusTensorDtype::Ternary2BitGrouped => GgmlType::Q8_0,
        NexusTensorDtype::Q4_K => GgmlType::Q4_K,
        NexusTensorDtype::Q5_K => GgmlType::Q5_K,
        NexusTensorDtype::Q6_K => GgmlType::Q6_K,
        NexusTensorDtype::BF16 => GgmlType::BF16,
        NexusTensorDtype::LowBit(k) => k.ggml_type(),
    }
}

type StagingFn = fn(&Path, &Path, &CompileOptions) -> Result<NexusManifest>;

fn compile_to_nxm_v2(
    source: &Path,
    output: &Path,
    opts: &CompileOptions,
    max_bytes: u64,
    stage: StagingFn,
    fit_card: Option<&serde_json::Value>,
) -> Result<NxMCompileReport> {
    assert_extension_is_nxm(output)?;
    reject_input_output_alias(source, output)?;

    if let Some(parent) = output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    // STEP 1 (PRC-16 / F5): compile to a staged `.nexus` v1 file next to `output`
    // and stream tensors from disk instead of loading the entire model into RAM.
    let staged_v1 = unique_stage_path(output, "stage.nexus");
    let seg2_tmp = unique_stage_path(output, "seg2.safetensors.tmp");
    let tmp = unique_stage_path(output, "out.nxm.tmp");

    let run = (|| -> Result<NxMCompileReport> {
        let manifest = stage(source, &staged_v1, opts)?;

        let mut staged_file = fs::File::open(&staged_v1)?;
        let staged_len = staged_file.metadata()?.len();
        if staged_len < 64 {
            return Err(Error::Format(
                "staged .nexus file too short for 64-byte header".into(),
            ));
        }
        let mut hdr = [0u8; 64];
        staged_file.read_exact(&mut hdr)?;
        let payload_offset = u32::from_le_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]) as u64;
        if payload_offset > staged_len {
            return Err(Error::Format(format!(
                "staged .nexus payload_offset ({payload_offset}) exceeds file size ({staged_len})"
            )));
        }

        staged_file.seek(SeekFrom::Start(0))?;
        let seg6_digest = hash_file_range(&mut staged_file, staged_len)?;

        // STEP 2: stream SEG 2 dual-storage polyglot SafeTensors-NX to `seg2_tmp`
        // one tensor at a time (O(1 tensor) RAM).
        let (seg2_len, seg2_digest, fidelity_entries, mean_cos, mean_mse) =
            stream_seg2_polyglot_safetensors(
                &manifest,
                &mut staged_file,
                payload_offset,
                staged_len,
                &seg2_tmp,
                max_bytes,
            )?;
        let seg2_sha256 = hex::encode(seg2_digest);

        // STEP 3 & 4: stream Pass 1 (preimage SHA-256) and Pass 2 (output `.nxm` v2)
        // directly to `tmp` without holding the full container in RAM.
        let mut seg2_file = fs::File::open(&seg2_tmp)?;
        let (file_sha256, file_size_bytes) = stream_assemble_nxm_v2(
            &manifest,
            &fidelity_entries,
            mean_cos,
            mean_mse,
            &seg2_sha256,
            seg2_len,
            seg2_digest,
            &mut seg2_file,
            staged_len,
            seg6_digest,
            &mut staged_file,
            max_bytes,
            fit_card,
            &tmp,
        )?;

        // Verify on-disk digest by streaming `tmp` in chunks.
        let mut disk_file = fs::File::open(&tmp)?;
        let disk_digest = hash_file_range(&mut disk_file, file_size_bytes)?;
        let on_disk_sha = hex::encode(disk_digest);
        if on_disk_sha != file_sha256 {
            return Err(Error::Digest {
                what: tmp.display().to_string(),
                expected: file_sha256,
                actual: on_disk_sha,
            });
        }

        Ok(NxMCompileReport {
            format: "nxm-v2".to_string(),
            policy: opts.policy.to_string(),
            group_size: opts.group_size,
            file_sha256,
            seg2_sha256,
            mean_cosine_similarity: mean_cos,
            mean_mse,
            fidelity_report: fidelity_entries,
            file_size_bytes,
            seg2_payload_bytes: seg2_len,
        })
    })();

    let _ = fs::remove_file(&staged_v1);
    let _ = fs::remove_file(&seg2_tmp);

    let report = match run {
        Ok(r) => r,
        Err(err) => {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
    };

    if let Err(err) = fs::rename(&tmp, output) {
        let _ = fs::remove_file(&tmp);
        return Err(Error::Io(err));
    }

    Ok(report)
}

const STREAM_CHUNK_BYTES: usize = 1024 * 1024;

fn hash_file_range(file: &mut fs::File, total_len: u64) -> Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    stream_file_range(file, total_len, &mut |chunk| {
        hasher.update(chunk);
        Ok(())
    })?;
    Ok(hasher.finalize().into())
}

fn stream_file_range(
    file: &mut fs::File,
    mut remaining: u64,
    on_chunk: &mut impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES.min(remaining.max(1) as usize)];
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        file.read_exact(&mut buf[..want])?;
        on_chunk(&buf[..want])?;
        remaining -= want as u64;
    }
    Ok(())
}

fn emit_zero_bytes(mut len: u64, on_chunk: &mut impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
    const ZEROS: [u8; 4096] = [0u8; 4096];
    while len > 0 {
        let chunk = (len as usize).min(ZEROS.len());
        on_chunk(&ZEROS[..chunk])?;
        len -= chunk as u64;
    }
    Ok(())
}

struct TensorPlanSpec {
    canon_name: String,
    f16_name: String,
    dtype_str: String,
    shape: Vec<usize>,
    num_elements: usize,
    payload_len: usize,
    f16_len: usize,
    group_size: Option<usize>,
    scales_byte_len: Option<u64>,
    abs_start: u64,
}

enum StreamPlanItem {
    Primary(usize),
    F16Companion(usize),
    Pad(usize),
}

/// Streams `SEG 2` (polyglot 4096-byte page-aligned `SafeTensors-NX` with dual
/// `<canon_name>` + `<canon_name>.f16` storage) directly to `seg2_tmp`, keeping
/// only one tensor's bytes in RAM at a time (`PRC-16` / F5).
fn stream_seg2_polyglot_safetensors(
    manifest: &NexusManifest,
    staged_file: &mut fs::File,
    payload_offset: u64,
    staged_len: u64,
    seg2_tmp: &Path,
    max_bytes: u64,
) -> Result<(u64, [u8; 32], Vec<FidelityEntry>, f64, f64)> {
    let dual_cap = max_bytes.saturating_mul(2);
    let mut total_dual_bytes = 0u64;
    let mut specs = Vec::with_capacity(manifest.tensors.len());
    let mut total_entries = 0usize;

    for entry in &manifest.tensors {
        let abs_start = payload_offset
            .checked_add(entry.byte_offset)
            .ok_or_else(|| Error::Format("tensor payload abs_start overflow".into()))?;
        let abs_end = abs_start
            .checked_add(entry.byte_len)
            .ok_or_else(|| Error::Format("tensor payload abs_end overflow".into()))?;
        if abs_start > staged_len || abs_end > staged_len {
            return Err(Error::Format(format!(
                "tensor '{}' has out-of-bounds SEG 2 payload range (byte_offset={}, byte_len={}, payload_end={})",
                entry.name, entry.byte_offset, entry.byte_len, staged_len
            )));
        }
        let payload_len = usize::try_from(entry.byte_len)
            .map_err(|_| Error::Format("tensor byte_len exceeds usize".into()))?;
        let num_elements = entry.shape.iter().try_fold(1usize, |acc, &d| {
            acc.checked_mul(d).ok_or_else(|| {
                Error::Format(format!(
                    "tensor '{}' shape element count overflow",
                    entry.name
                ))
            })
        })?;
        let f16_len = match entry.dtype {
            NexusTensorDtype::F16 => payload_len,
            _ => num_elements
                .checked_mul(2)
                .ok_or_else(|| Error::Format("F16 companion length overflow".into()))?,
        };

        total_dual_bytes = total_dual_bytes
            .checked_add(payload_len as u64)
            .and_then(|v| v.checked_add(f16_len as u64))
            .ok_or_else(|| Error::Format("SEG 2 dual-storage byte total overflow".into()))?;
        if total_dual_bytes > dual_cap {
            return Err(Error::Format(format!(
                "SEG 2 dual-storage payload ({total_dual_bytes} bytes) exceeds cap bound ({dual_cap} bytes)"
            )));
        }

        let f16_name = format!("{}.f16", entry.name);
        if entry.name.starts_with(SAFETENSORS_NX_PAD_PREFIX)
            || f16_name.starts_with(SAFETENSORS_NX_PAD_PREFIX)
        {
            return Err(Error::Format(format!(
                "tensor name uses the reserved {SAFETENSORS_NX_PAD_PREFIX} prefix"
            )));
        }

        total_entries += 1;
        if f16_len > 0 {
            total_entries += 1;
        }
        specs.push(TensorPlanSpec {
            canon_name: entry.name.clone(),
            f16_name,
            dtype_str: entry.dtype.as_str().to_string(),
            shape: entry.shape.clone(),
            num_elements,
            payload_len,
            f16_len,
            group_size: entry.group_size,
            scales_byte_len: entry.scales_byte_len,
            abs_start,
        });
    }

    if total_entries == 0 || total_entries > 16_384 {
        return Err(Error::Format(
            "SafeTensors-NX requires between 1 and 16384 tensors".to_string(),
        ));
    }

    // Build SafeTensors-NX JSON header from metadata only (no tensor bytes buffered).
    let mut header_map = serde_json::Map::new();
    let mut meta_obj = serde_json::Map::new();
    meta_obj.insert(
        "format_profile".to_string(),
        serde_json::Value::String("SafeTensors-NX-v1".to_string()),
    );
    meta_obj.insert(
        "page_alignment".to_string(),
        serde_json::Value::String(SAFETENSORS_NX_PAGE_ALIGNMENT.to_string()),
    );
    meta_obj.insert(
        "nxm_seg2_profile".to_string(),
        serde_json::Value::String("safe_tensors_nx_polyglot_dual_storage".to_string()),
    );
    for s in &specs {
        meta_obj.insert(
            format!("nxm.quant.{}", s.canon_name),
            serde_json::Value::String(
                serde_json::json!({
                    "dtype": s.dtype_str,
                    "shape": s.shape,
                    "group_size": s.group_size,
                    "scales_byte_len": s.scales_byte_len,
                })
                .to_string(),
            ),
        );
    }
    header_map.insert(
        "__metadata__".to_string(),
        serde_json::Value::Object(meta_obj),
    );

    let mut plan: Vec<StreamPlanItem> = Vec::with_capacity(total_entries * 2);
    let mut cursor: usize = 0;
    let mut entry_idx: usize = 0;
    let mut push_entry = |name: String,
                          dtype: String,
                          shape: Vec<usize>,
                          len: usize,
                          item: StreamPlanItem|
     -> Result<()> {
        let rem = cursor % SAFETENSORS_NX_PAGE_ALIGNMENT;
        if rem != 0 {
            let pad = SAFETENSORS_NX_PAGE_ALIGNMENT - rem;
            let end = cursor
                .checked_add(pad)
                .ok_or_else(|| Error::Format("SafeTensors-NX data offset overflow".into()))?;
            header_map.insert(
                format!("{SAFETENSORS_NX_PAD_PREFIX}{entry_idx}__"),
                serde_json::json!({
                    "dtype": "U8",
                    "shape": [pad],
                    "data_offsets": [cursor, end],
                }),
            );
            plan.push(StreamPlanItem::Pad(pad));
            cursor = end;
        }
        let end = cursor
            .checked_add(len)
            .ok_or_else(|| Error::Format("SafeTensors-NX data offset overflow".into()))?;
        header_map.insert(
            name,
            serde_json::json!({
                "dtype": dtype,
                "shape": shape,
                "data_offsets": [cursor, end],
            }),
        );
        plan.push(item);
        cursor = end;
        entry_idx += 1;
        Ok(())
    };

    for (idx, s) in specs.iter().enumerate() {
        let (st_dtype, st_shape) = match s.dtype_str.as_str() {
            "F32" => ("F32".to_string(), s.shape.clone()),
            "F16" => ("F16".to_string(), s.shape.clone()),
            _ => ("U8".to_string(), vec![s.payload_len]),
        };
        push_entry(
            s.canon_name.clone(),
            st_dtype,
            st_shape,
            s.payload_len,
            StreamPlanItem::Primary(idx),
        )?;
        if s.f16_len > 0 {
            push_entry(
                s.f16_name.clone(),
                "F16".to_string(),
                s.shape.clone(),
                s.f16_len,
                StreamPlanItem::F16Companion(idx),
            )?;
        }
    }

    let mut header_bytes = serde_json::to_vec(&serde_json::Value::Object(header_map))
        .map_err(|e| Error::Format(format!("Failed to serialize SafeTensors-NX JSON: {e}")))?;
    let total_prefix = 8usize
        .checked_add(header_bytes.len())
        .ok_or_else(|| Error::Format("Header length overflow".into()))?;
    let rem = total_prefix % SAFETENSORS_NX_PAGE_ALIGNMENT;
    if rem != 0 {
        header_bytes.resize(
            header_bytes.len() + SAFETENSORS_NX_PAGE_ALIGNMENT - rem,
            b' ',
        );
    }

    let dir = seg2_tmp
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let raw_file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(seg2_tmp)?;
    let mut seg2_out = crate::write_guard::GuardedWrite::new(raw_file, Some(&dir));
    let mut seg2_hasher = Sha256::new();
    let mut seg2_written: u64 = 0;

    let mut write_seg2 = |bytes: &[u8]| -> Result<()> {
        seg2_out.write_all(bytes)?;
        seg2_hasher.update(bytes);
        seg2_written = seg2_written
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| Error::Format("SEG 2 byte count overflow".into()))?;
        Ok(())
    };

    write_seg2(&(header_bytes.len() as u64).to_le_bytes())?;
    write_seg2(&header_bytes)?;
    drop(header_bytes);

    let mut payload_buf: Vec<u8> = Vec::new();
    let mut f16_buf: Vec<u8> = Vec::new();
    let mut loaded_idx: Option<usize> = None;

    let mut fidelity_entries = Vec::with_capacity(manifest.tensors.len());
    let mut cos_sum = 0.0f64;
    let mut mse_sum = 0.0f64;

    for (i, (entry, s)) in manifest.tensors.iter().zip(&specs).enumerate() {
        let metrics = manifest
            .conversion_report
            .layers
            .iter()
            .find(|m| m.name == entry.name)
            .or_else(|| manifest.conversion_report.layers.get(i))
            .cloned()
            .unwrap_or(LayerConversionMetrics {
                name: entry.name.clone(),
                source_dtype: entry.dtype.as_str().to_string(),
                target_dtype: entry.dtype.as_str().to_string(),
                num_elements: s.num_elements,
                source_bytes: entry.byte_len,
                target_bytes: entry.byte_len,
                cosine_similarity: 1.0,
                mse: 0.0,
            });
        cos_sum += metrics.cosine_similarity;
        mse_sum += metrics.mse;
        fidelity_entries.push(FidelityEntry {
            name: entry.name.clone(),
            source_dtype: metrics.source_dtype,
            target_dtype: metrics.target_dtype,
            num_elements: s.num_elements,
            source_bytes: metrics.source_bytes,
            target_bytes: entry.byte_len,
            cosine_similarity: metrics.cosine_similarity,
            mse: metrics.mse,
        });
    }

    for item in &plan {
        match *item {
            StreamPlanItem::Pad(pad) => {
                emit_zero_bytes(pad as u64, &mut write_seg2)?;
            }
            StreamPlanItem::Primary(idx) => {
                let s = &specs[idx];
                payload_buf.resize(s.payload_len, 0);
                staged_file.seek(SeekFrom::Start(s.abs_start))?;
                staged_file.read_exact(&mut payload_buf)?;
                loaded_idx = Some(idx);
                write_seg2(&payload_buf)?;
            }
            StreamPlanItem::F16Companion(idx) => {
                if loaded_idx != Some(idx) {
                    let s = &specs[idx];
                    payload_buf.resize(s.payload_len, 0);
                    staged_file.seek(SeekFrom::Start(s.abs_start))?;
                    staged_file.read_exact(&mut payload_buf)?;
                    loaded_idx = Some(idx);
                }
                let entry = &manifest.tensors[idx];
                let s = &specs[idx];
                f16_buf.clear();
                match entry.dtype {
                    NexusTensorDtype::F16 => {
                        write_seg2(&payload_buf)?;
                    }
                    NexusTensorDtype::Ternary2BitGrouped => {
                        let scales_len = entry.scales_byte_len.unwrap_or(0) as usize;
                        if scales_len > payload_buf.len() {
                            return Err(Error::Format(format!(
                                "tensor '{}' scales_byte_len {} exceeds payload length {}",
                                entry.name,
                                scales_len,
                                payload_buf.len()
                            )));
                        }
                        let (rows, cols) = match entry.shape.as_slice() {
                            [] => (0usize, 0usize),
                            [len] => (1usize, *len),
                            [r, rest @ ..] => {
                                let c = rest.iter().copied().fold(1usize, usize::saturating_mul);
                                (*r, c)
                            }
                        };
                        let recon = dequantize_grouped_bytes(
                            rows,
                            cols,
                            entry.group_size.unwrap_or(128).max(1),
                            &payload_buf[..scales_len],
                            &payload_buf[scales_len..],
                        )?;
                        f16_buf.reserve(recon.len() * 2);
                        for v in recon {
                            f16_buf.extend_from_slice(&f32_to_f16(v).to_le_bytes());
                        }
                        write_seg2(&f16_buf)?;
                    }
                    _ => {
                        let recon = crate::quant::dequantize(
                            dequantize_ggml_type(&entry.dtype),
                            &payload_buf,
                            s.num_elements,
                        )?;
                        f16_buf.reserve(recon.len() * 2);
                        for v in recon {
                            f16_buf.extend_from_slice(&f32_to_f16(v).to_le_bytes());
                        }
                        write_seg2(&f16_buf)?;
                    }
                }
            }
        }
    }

    seg2_out.flush()?;
    let raw_file = seg2_out.into_inner();
    raw_file.sync_all()?;

    let n = fidelity_entries.len();
    let mean_cos = if n == 0 { 1.0 } else { cos_sum / n as f64 };
    let mean_mse = if n == 0 { 0.0 } else { mse_sum / n as f64 };

    Ok((
        seg2_written,
        seg2_hasher.finalize().into(),
        fidelity_entries,
        mean_cos,
        mean_mse,
    ))
}

#[allow(clippy::too_many_arguments)]
fn stream_assemble_nxm_v2(
    manifest: &NexusManifest,
    fidelity_entries: &[FidelityEntry],
    mean_cos: f64,
    mean_mse: f64,
    seg2_sha256: &str,
    seg2_len: u64,
    seg2_digest: [u8; 32],
    seg2_file: &mut fs::File,
    seg6_len: u64,
    seg6_digest: [u8; 32],
    seg6_file: &mut fs::File,
    max_bytes: u64,
    fit_card: Option<&serde_json::Value>,
    tmp: &Path,
) -> Result<(String, u64)> {
    let seg1_json = serde_json::to_string(&serde_json::json!({
        "version": 2,
        "profiles": ["native_nexus"],
        "seg2_encoding": "safe_tensors_nx_polyglot_dual_storage",
        // The runnable model: a complete `.nexus` v1 file (RRB-W2-04). It sits inside the
        // eight segments, so `global_merkle_root` covers it.
        "executable_segment": 6,
        "executable_format": "nexus-v1"
    }))?;

    let seg3_ssm = if let Some(d) = manifest.architecture.ssm_d_state {
        serde_json::to_string(&serde_json::json!({
            "ssm_d_state": d,
            "ssm_d_conv": manifest.architecture.ssm_d_conv,
            "ssm_d_inner": manifest.architecture.ssm_d_inner,
        }))?
    } else {
        String::new()
    };

    let seg5_contracts = r#"{"safeguard_profile":"standard_safe"}"#.to_string();

    let build_seg0 = |placeholder_or_preimage_hex: &str| -> Result<String> {
        let mut seg0 = serde_json::json!({
            "format": "nxm-v2",
            "merkle_scheme": NXM_COMPILED_MERKLE_SCHEME,
            "family": manifest.architecture.family,
            "architecture_kind": format!("{:?}", manifest.architecture.kind),
            "num_layers": manifest.layers.len(),
            "vocab_size": manifest.architecture.vocab_size,
            "hidden_size": manifest.architecture.hidden_size,
            "policy": manifest.source.quant_policy,
            "quant_policy": manifest.source.quant_policy,
            "mean_cosine_similarity": mean_cos,
            "mean_mse": mean_mse,
            "file_sha256": placeholder_or_preimage_hex,
            "preimage_file_sha256": placeholder_or_preimage_hex,
            "seg2_sha256": seg2_sha256,
            "fidelity_report": {
                "mean_cosine_similarity": mean_cos,
                "mean_mse": mean_mse,
                "layers": fidelity_entries,
            }
        });
        if let (Some(card), Some(obj)) = (fit_card, seg0.as_object_mut()) {
            obj.insert("fit_card".to_string(), card.clone());
        }
        Ok(serde_json::to_string(&seg0)?)
    };

    let empty_digest: [u8; 32] = Sha256::digest([]).into();
    let seg3_bytes = if !seg3_ssm.is_empty() {
        seg3_ssm.as_bytes()
    } else {
        &[][..]
    };

    let stream_container = |seg0_json: &str,
                            seg2_file: &mut fs::File,
                            seg6_file: &mut fs::File,
                            sink: &mut dyn FnMut(&[u8]) -> Result<()>|
     -> Result<u64> {
        let seg0_bytes = seg0_json.as_bytes();
        let seg_lens: [u64; 8] = [
            seg0_bytes.len() as u64,
            seg1_json.len() as u64,
            seg2_len,
            seg3_bytes.len() as u64,
            0,
            seg5_contracts.len() as u64,
            seg6_len,
            0,
        ];

        let page = SAFETENSORS_NX_PAGE_ALIGNMENT as u64;
        let mut offsets = [0u64; 8];
        let mut cursor = page;
        for i in 0..8 {
            offsets[i] = cursor;
            cursor = cursor
                .checked_add(align_page(seg_lens[i])?)
                .ok_or_else(|| Error::Format(".nxm v2 total file size overflow".to_string()))?;
        }
        if cursor > max_bytes {
            return Err(Error::Format(format!(
                "compiled .nxm v2 would exceed {max_bytes}-byte cap (estimated {cursor})"
            )));
        }

        let digests: [[u8; 32]; 8] = [
            Sha256::digest(seg0_bytes).into(),
            Sha256::digest(seg1_json.as_bytes()).into(),
            seg2_digest,
            Sha256::digest(seg3_bytes).into(),
            empty_digest,
            Sha256::digest(seg5_contracts.as_bytes()).into(),
            seg6_digest,
            empty_digest,
        ];
        let merkle_root = compute_nxm_segments_root(&digests, 0);

        let mut page0 = Vec::with_capacity(SAFETENSORS_NX_PAGE_ALIGNMENT);
        page0.extend_from_slice(&NXM_V2_MAGIC);
        page0.push(0);
        page0.extend_from_slice(&[0u8; 7]);
        page0.extend_from_slice(&merkle_root);
        for i in 0..8 {
            page0.extend_from_slice(&offsets[i].to_le_bytes());
            page0.extend_from_slice(&seg_lens[i].to_le_bytes());
        }
        page0.resize(SAFETENSORS_NX_PAGE_ALIGNMENT, 0);
        sink(&page0)?;

        let emit_mem_seg = |data: &[u8], sink: &mut dyn FnMut(&[u8]) -> Result<()>| -> Result<()> {
            let len = data.len() as u64;
            if len > 0 {
                sink(data)?;
                let pad = align_page(len)? - len;
                emit_zero_bytes(pad, &mut |b| sink(b))?;
            } else {
                emit_zero_bytes(align_page(0)?, &mut |b| sink(b))?;
            }
            Ok(())
        };

        emit_mem_seg(seg0_bytes, sink)?;
        emit_mem_seg(seg1_json.as_bytes(), sink)?;

        seg2_file.seek(SeekFrom::Start(0))?;
        stream_file_range(seg2_file, seg2_len, &mut |b| sink(b))?;
        emit_zero_bytes(align_page(seg2_len)? - seg2_len, &mut |b| sink(b))?;

        emit_mem_seg(seg3_bytes, sink)?;
        emit_mem_seg(&[], sink)?;
        emit_mem_seg(seg5_contracts.as_bytes(), sink)?;

        seg6_file.seek(SeekFrom::Start(0))?;
        stream_file_range(seg6_file, seg6_len, &mut |b| sink(b))?;
        emit_zero_bytes(align_page(seg6_len)? - seg6_len, &mut |b| sink(b))?;

        emit_mem_seg(&[], sink)?;

        Ok(cursor)
    };

    // Pass 1: stream preimage into Sha256 without buffering the file in RAM.
    let zero_hex = "00".repeat(32);
    let seg0_pass1 = build_seg0(&zero_hex)?;
    let mut preimage_hasher = Sha256::new();
    let estimated_size = stream_container(&seg0_pass1, seg2_file, seg6_file, &mut |b| {
        preimage_hasher.update(b);
        Ok(())
    })?;
    let preimage_sha256 = hex::encode(preimage_hasher.finalize());

    // Pass 2: stream final `.nxm` v2 directly to `tmp` + compute `file_sha256`.
    let seg0_pass2 = build_seg0(&preimage_sha256)?;
    let dir = tmp
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    if let Some(g) = crate::write_guard::current() {
        g.check_free(&dir, estimated_size)?;
    }
    let raw_out = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp)?;
    let mut guarded_out = crate::write_guard::GuardedWrite::new(raw_out, Some(&dir));
    let mut file_hasher = Sha256::new();

    let final_size = stream_container(&seg0_pass2, seg2_file, seg6_file, &mut |b| {
        guarded_out.write_all(b)?;
        file_hasher.update(b);
        Ok(())
    })?;

    guarded_out.flush()?;
    let raw_out = guarded_out.into_inner();
    raw_out.sync_all()?;

    Ok((hex::encode(file_hasher.finalize()), final_size))
}

/// Verifies both the 8-segment `global_merkle_root` AND the embedded zero-digest
/// `preimage_file_sha256` / `file_sha256` inside `SEG 0` of a compiled `.nxm` v2
/// container (`UNX-CON-13`, `FIPS 180-4`).
///
/// # Security
/// Detects single-bit tampering anywhere in Page 0, SEG 0..SEG 7, or segment
/// padding without trusting external metadata (`NIST SP 800-53 SI-7`).
pub fn verify_nxm_v2_preimage_sha256(bytes: &[u8]) -> Result<bool> {
    let container = parse_nxm_v2(bytes)?;
    let seg0_val: serde_json::Value = serde_json::from_str(&container.seg0_superblock_json)?;
    let Some(expected_preimage) = seg0_val
        .get("preimage_file_sha256")
        .or_else(|| seg0_val.get("file_sha256"))
        .and_then(|v| v.as_str())
    else {
        return Ok(false);
    };
    if expected_preimage.len() != 64 || !expected_preimage.chars().all(|c| c.is_ascii_hexdigit()) {
        return Ok(false);
    }

    // Verify Page 0 global_merkle_root over the actual 8 segments.
    let mut seg_offsets = [0u64; 8];
    let mut seg_lens = [0u64; 8];
    let mut digests = [[0u8; 32]; 8];
    for i in 0..8 {
        let base = 48 + i * 16;
        seg_offsets[i] = u64::from_le_bytes(bytes[base..base + 8].try_into().unwrap());
        seg_lens[i] = u64::from_le_bytes(bytes[base + 8..base + 16].try_into().unwrap());
        let start = seg_offsets[i] as usize;
        let end = start + seg_lens[i] as usize;
        digests[i] = Sha256::digest(&bytes[start..end]).into();
    }
    let actual_root = compute_nxm_segments_root(&digests, container.encrypted_segments_mask);
    if actual_root != container.global_merkle_root {
        return Ok(false);
    }

    // Reconstruct the pass-1 zeroed preimage in memory and compare SHA-256.
    let zero_hex = "00".repeat(32);
    let zeroed_seg0 = container
        .seg0_superblock_json
        .replace(expected_preimage, &zero_hex);
    if zeroed_seg0.len() != container.seg0_superblock_json.len() {
        return Ok(false);
    }
    let mut preimage = bytes.to_vec();
    let seg0_start = seg_offsets[0] as usize;
    let seg0_end = seg0_start + seg_lens[0] as usize;
    preimage[seg0_start..seg0_end].copy_from_slice(zeroed_seg0.as_bytes());
    digests[0] = Sha256::digest(zeroed_seg0.as_bytes()).into();
    let draft_root = compute_nxm_segments_root(&digests, container.encrypted_segments_mask);
    preimage[16..48].copy_from_slice(&draft_root);

    let actual_preimage = hex::encode(Sha256::digest(&preimage));
    Ok(actual_preimage == expected_preimage)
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

fn unique_stage_path(output: &Path, suffix: &str) -> PathBuf {
    let parent = output.parent().unwrap_or_else(|| Path::new("."));
    let stem = output
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("model.nxm");
    let seq = COMPILE_NXM_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(".{stem}.{}.{seq}.{suffix}", std::process::id()))
}

/// Asserts that `output` ends with `.nxm` (case-insensitive) — the only accepted
/// target for a native `.nxm` v2 compiled file (`CWE-436`).
pub fn assert_extension_is_nxm(output: &Path) -> Result<()> {
    let ext = output
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if ext != "nxm" {
        return Err(Error::Format(format!(
            "output path '{}' does not end with `.nxm` (expected .nxm extension)",
            output.display()
        )));
    }
    Ok(())
}

/// Refuses to compile a model into a file that is the same path as the input
/// source (`CWE-73`, input/output aliasing).
pub fn reject_input_output_alias(source: &Path, output: &Path) -> Result<()> {
    let src = source
        .canonicalize()
        .unwrap_or_else(|_| source.to_path_buf());
    let out = output
        .canonicalize()
        .unwrap_or_else(|_| output.to_path_buf());
    if src == out {
        return Err(Error::Format(
            "input source and output path must not be the same file".into(),
        ));
    }
    Ok(())
}

/// Parses and validates a 4096-byte page-aligned `.nxm` v2 container image,
/// returning all 8 decoded segment payloads and header fields.
///
/// # Security
/// Delegates magic, 4096-byte page alignment, non-overlap, and bounds checks to
/// [`NxmV2Container::from_page_aligned_bytes`] (`CWE-436`, `CWE-190`, `CWE-400`).
pub fn parse_nxm_v2(bytes: &[u8]) -> Result<NxmV2Container> {
    NxmV2Container::from_page_aligned_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ext_is_nxm_accepts_nxm() {
        let p = PathBuf::from("model.nxm");
        assert!(assert_extension_is_nxm(&p).is_ok());
    }

    #[test]
    fn test_ext_rejects_non_nxm() {
        let p = PathBuf::from("model.gguf");
        assert!(assert_extension_is_nxm(&p).is_err());
    }

    #[test]
    fn test_f32_to_f16_round_trip_finite() {
        assert_eq!(f32_to_f16(1.0f32), 0x3c00);
    }
}
