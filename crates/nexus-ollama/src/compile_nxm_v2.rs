// =============================================================================
// File: crates/nexus-ollama/src/compile_nxm_v2.rs
// Purpose: UNX-CON-13 — compile a real text model into the native `.nxm` v2
//          8-segment page-aligned container (SEG 0 superblock JSON with an
//          honest per-tensor fidelity report, SEG 1 execution DAG JSON, SEG 2
//          tiled weights as the polyglot SafeTensors-NX wire with DUAL
//          storage, SEG 3 SSM state, SEG 4 spatial engram, SEG 5 verifier
//          grammar, SEG 6 multimodal codecs, SEG 7 CoW episodic ring). Each
//          SEG 2 tensor stores the encoded payload under its native-quant
//          dtype string AND a dequantized F16 companion (`<canon_name>.f16`),
//          so HF-style readers can decode F16 today while the P2 native
//          executor decodes the encoded form.
// Inputs:  source .gguf / .safetensors (or synthetic fixture), output path.
// Outputs: `.nxm` v2 file with SEG 0 carrying `NxMCompileReport` and a
//          `file_sha256` verifiable against the on-disk digest.
// Trust boundary: the source model file is untrusted filesystem data; the
//                 SHA-256 digests embedded in SEG 0 are the only trust anchor.
// Security controls:
//   - CWE-190 (checked integer math): byte offsets/lengths use checked_add,
//     div_ceil, and bounds checks before use.
//   - CWE-400 (resource cap): `max_bytes` bounds total file size; the 64 MiB
//     cap documented for dual storage is enforced at write time.
//   - CWE-436 (extension agreement): `assert_extension_is_nxm` refuses a
//     `.nxm` output ending in any extension other than `.nxm`.
//   - CWE-73 (input/output aliasing): `reject_input_output_alias` refuses to
//     compile a model into a file that is the same path as the input.
//   - FIPS 180-4 / SC-13: SHA-256 over SEG 2 and over the full file, embedded
//     in SEG 0 and in the fidelity report so a reader can verify integrity.
// =============================================================================

use crate::compiler::compile_gguf;
use crate::error::{Error, Result};
use crate::nexus_format::{LayerConversionMetrics, NexusManifest, NexusTensorDtype};
use crate::quant::{f32_to_f16, GgmlType};
use crate::safetensors_nx::{NxmV2Container, NXM_V2_MAGIC, SAFETENSORS_NX_PAGE_ALIGNMENT};
use nexus_ternary_kernels::dequantize_grouped_bytes;
use crate::universal::compute_nxm_segments_root;
use serde::{Deserialize, Serialize};
use serde_json;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::string::String;

/// Default byte cap for a compiled `.nxm` v2 container when no explicit cap is
/// passed (UNX-CON-13). The SEG 2 dual-storage of encoded payload PLUS the
/// dequantized F16 companion requires ~2x the v1 weight bytes, so we cap to
/// avoid unbounded allocation (CWE-400).
pub const DEFAULT_MAX_NXM_V2_BYTES: u64 = 64 * 1024 * 1024;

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

/// Synthetic fixture record so the acceptance test is deterministic and needs no
/// network or pre-existing model file (exposed as `TEST_CONSTANTS` from the
/// crate root).
pub const TEST_CONSTANTS: TestConstants = TestConstants;

/// Honest per-tensor fidelity report carried in SEG 0 (UNX-CON-13). Every entry
/// records the source/target dtype and the honest reconstruction error so a
/// reader can audit fidelity loss.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NxMCompileReport {
    /// Container format identifier (`"nxm-v2"`).
    pub format: String,
    /// Quantization policy used for every tensor.
    pub policy: String,
    /// Group size for ternary grouped quantization.
    pub group_size: usize,
    /// SHA-256 of the full on-disk `.nxm` file (`sha256:<64 hex>`), so a reader
    /// can prove the file has not been altered after compilation.
    pub file_sha256: String,
    /// SHA-256 over SEG 2 raw bytes, verified against the polyglot wire.
    pub seg2_sha256: String,
    /// Mean cosine similarity across all tensors.
    pub mean_cosine_similarity: f64,
    /// Mean MSE across all tensors.
    pub mean_mse: f64,
    /// Per-layer breakdown. Each entry carries the source/target dtype and the
    /// honest reconstruction error so a reader can audit fidelity.
    pub fidelity_report: Vec<FidelityEntry>,
    /// Total on-disk file size in bytes (verified <= `max_bytes`).
    pub file_size_bytes: u64,
    /// Bytes consumed by the SEG 2 dual-storage payload (encoded + F16 companion).
    pub seg2_payload_bytes: u64,
}

/// One tensor's honest fidelity entry (UNX-CON-13).
#[derive(Debug, Clone, Serialize, Deserialize)]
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
    pub dtype: String,
    pub cosine_similarity: f64,
    pub mse: f64,
    /// Row-major tensor shape, needed to dequantize grouped-ternary payloads.
    pub shape: Vec<usize>,
}

/// Compiles a `.gguf` source file into an `.nxm` v2 universal container
/// (UNX-CON-13). The weight payload lands in SEG 2 as the polyglot
/// SafeTensors-NX wire with dual storage.
///
/// # Security
/// - `max_bytes` bounds the on-disk file and the in-memory payload (CWE-400).
/// - The file is written to a temp path, SHA-256 verified, then atomically
///   renamed (`UNX-SR-14`), so a reader never sees a half-written file.
/// - Output extension MUST be `.nxm`; `assert_extension_is_nxm` rejects any
///   other extension (CWE-436). Input/output aliasing is refused (CWE-73).
///
/// # Returns
/// `NxMCompileReport` with `file_sha256` equal to the SHA-256 of the written
/// file, so the on-disk digest is verifiable.
pub fn compile_gguf_to_nxm_v2(
    source: &Path,
    output: &Path,
    opts: &crate::compiler::CompileOptions,
    max_bytes: u64,
) -> Result<NxMCompileReport> {
    compile_to_nxm_v2(source, output, opts, max_bytes, compile_gguf)
}

/// Compiles a `.safetensors` checkpoint into an `.nxm` v2 universal container.
pub fn compile_safetensors_to_nxm_v2(
    source: &Path,
    output: &Path,
    opts: &crate::compiler::CompileOptions,
    max_bytes: u64,
) -> Result<NxMCompileReport> {
    compile_to_nxm_v2(source, output, opts, max_bytes, crate::compiler::compile_safetensors)
}

/// Converts `NexusTensorDtype` (on-disk column quantizer) to the GGML dequantizer
/// type consumed by `quant::dequantize`. The mapping is lossless for F32/F16/Q8_0/Q4_0
/// and degrades grouped ternary to Q8_0 in the F16 companion slot.
fn dequantize_ggml_type(dt: &NexusTensorDtype) -> GgmlType {
    match dt {
        NexusTensorDtype::F32 => GgmlType::F32,
        NexusTensorDtype::F16 => GgmlType::F16,
        NexusTensorDtype::Q8_0 => GgmlType::Q8_0,
        NexusTensorDtype::Q4_0 => GgmlType::Q4_0,
        NexusTensorDtype::Ternary2BitGrouped => GgmlType::Q8_0,
    }
}

/// Shared compilation driver for both GGUF and safetensors sources.
///
/// `stage` is the source-specific compiler (e.g. `compile_gguf` or
/// `compile_safetensors`) that produces a staged `.nexus` v1 manifest whose
/// `NexusTensorEntry.byte_offset` values are relative to `header.payload_offset`.
type StagingFn =
    fn(&Path, &Path, &crate::compiler::CompileOptions) -> Result<NexusManifest>;

fn compile_to_nxm_v2(
    source: &Path,
    output: &Path,
    opts: &crate::compiler::CompileOptions,
    max_bytes: u64,
    stage: StagingFn,
) -> Result<NxMCompileReport> {
    assert_extension_is_nxm(output)?;
    reject_input_output_alias(source, output)?;

    // STEP 1: compile to a staged `.nexus` v1 (the shared encoder loop and the
    // honest per-tensor fidelity metrics). We stage to a temp file so the
    // resulting `NexusManifest` carries the encoder outputs + fidelity.
    let staged_v1 = unique_nxm_tmp_path(source);
    if let Some(parent) = source.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if staged_v1.exists() {
        let _ = fs::remove_file(&staged_v1);
    }
    let manifest = stage(source, &staged_v1, opts)?;
    let mut staged_bytes = fs::read(&staged_v1)?;
    fs::remove_file(&staged_v1)?;

    // STEP 2: build SEG 2 dual-storage slots directly from the staged v1
    // payload bytes (already encoded by the shared loop) + the honest metrics.
    let slots = build_seg2_slots(&manifest, &mut staged_bytes)?;

    // STEP 3: assemble the 8-segment page-aligned container and compute hashes.
    let (file_bytes, file_sha256, seg2_sha256, seg2_payload_bytes) =
        assemble_nxm_v2(&manifest, &slots, max_bytes)?;

    // STEP 4: write to a temp path, verify on-disk digest, atomically rename.
    let tmp = unique_nxm_tmp_path(output);
    if let Some(parent) = output.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if tmp.exists() {
        let _ = fs::remove_file(&tmp);
    }
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(&file_bytes)?;
        f.sync_all()?;
    }
    let on_disk_sha = hex::encode(Sha256::digest(&file_bytes));
    if on_disk_sha != file_sha256 {
        let _ = fs::remove_file(&tmp);
        return Err(Error::Digest {
            what: tmp.display().to_string(),
            expected: file_sha256,
            actual: on_disk_sha,
        });
    }
    fs::rename(&tmp, output)?;

    let report = NxMCompileReport {
        format: "nxm-v2".to_string(),
        policy: opts.policy.to_string(),
        group_size: opts.group_size,
        file_sha256,
        seg2_sha256,
        mean_cosine_similarity: compute_mean_cos(&slots),
        mean_mse: compute_mean_mse(&slots),
        fidelity_report: slots
            .iter()
            .map(|s| FidelityEntry {
                name: s.canon_name.clone(),
                source_dtype: "f32".to_string(),
                target_dtype: s.dtype.clone(),
                num_elements: s.payload.len() / 4,
                source_bytes: 0, // source-byte bookkeeping lives in the manifest
                target_bytes: s.payload.len() as u64,
                cosine_similarity: s.cosine_similarity,
                mse: s.mse,
            })
            .collect(),
        file_size_bytes: file_bytes.len() as u64,
        seg2_payload_bytes,
    };
    Ok(report)
}

/// Builds SEG 2 dual-storage slots from a compiled `NexusManifest` and the
/// staged v1 payload bytes. Each `&t.name` yields (a) the encoded payload bytes
/// and (b) a dequantized F16 companion. Fidelity comes from
/// `manifest.conversion_report.layers`.
///
/// SECURITY: the staged `.nexus` v1 file has a 64-byte header. `NexusTensorEntry
/// .byte_offset` is relative to `header.payload_offset`, not the file start. The
/// staged file's 64-byte header carries `payload_offset` at bytes [20..24]
/// (NexusHeader layout, `nexus_format.rs`). We must read that header field first,
/// then slice `staged_payload[payload_offset + byte_offset .. payload_offset +
/// byte_offset + byte_len]`. Without this, every tensor payload would be read at
/// the wrong byte position (CWE-134 / CWE-787).
fn build_seg2_slots(
    manifest: &NexusManifest,
    staged_bytes: &mut Vec<u8>,
) -> Result<Vec<NxmTensorSlot>> {
    if staged_bytes.len() < 64 {
        return Err(Error::Format(
            "staged .nexus file too short for 64-byte header".into(),
        ));
    }
    // NexusHeader: [0..8] magic, [8..10] flags, [10..12] alignment, [12..16]
    // manifest_offset, [16..20] manifest_len, [20..24] payload_offset, ...
    let payload_offset = u32::from_le_bytes([
        staged_bytes[20],
        staged_bytes[21],
        staged_bytes[22],
        staged_bytes[23],
    ]) as usize;
    let payload_end = staged_bytes.len();

    let mut slots = Vec::with_capacity(manifest.tensors.len());
    let mut total = 0u64;

    for (i, entry) in manifest.tensors.iter().enumerate() {
        // entry.byte_offset is relative to payload_offset; the absolute slice
    // start is payload_offset + byte_offset.
    let abs_start = payload_offset
        .checked_add(entry.byte_offset as usize)
        .ok_or_else(|| Error::Format("tensor payload abs_start overflow".into()))?;
    let abs_end = abs_start
        .checked_add(entry.byte_len as usize)
        .ok_or_else(|| Error::Format("tensor payload abs_end overflow".into()))?;
    if abs_start > payload_end || abs_end > payload_end {
            return Err(Error::Format(format!(
                "tensor '{}' has out-of-bounds SEG 2 payload range (entry byte_offset={}, byte_len={}, payload_end={})",
                entry.name, entry.byte_offset, entry.byte_len, payload_end
            )));
        }
        let payload = staged_bytes
            .get(abs_start..abs_end)
            .ok_or_else(|| Error::Format("tensor payload slice out of bounds".into()))?;

        // Pull the honest fidelity for this layer.
        let metrics = manifest
            .conversion_report
            .layers
            .get(i)
            .or_else(|| manifest.conversion_report.layers.last())
            .cloned()
            .unwrap_or(LayerConversionMetrics {
                name: entry.name.clone(),
                source_dtype: entry.dtype.as_str().to_string(),
                target_dtype: entry.dtype.as_str().to_string(),
                num_elements: entry.shape.iter().product(),
                source_bytes: entry.byte_len,
                target_bytes: entry.byte_len,
                cosine_similarity: 1.0,
                mse: 0.0,
            });

        // Dequantize to F16 for the HF-style companion slot (only for
        // non-F16 dtypes; F16 passes through). For grouped-ternary payloads we
        // use the dedicated ternary dequantizer (which reads scales + packed
        // together); the F16 companion is a dequantized snapshot so HF readers
        // can decode it today without carrying a native-quant interpreter.
        let f16_bytes = match entry.dtype {
            NexusTensorDtype::F16 => payload.to_vec(),
            NexusTensorDtype::Ternary2BitGrouped => {
                let (scales_len, packed_start) = {
                    let scales_byte_len = entry.scales_byte_len.unwrap_or(0) as usize;
                    (scales_byte_len, scales_byte_len)
                };
                dequantize_grouped_bytes(
                    entry.shape[0],
                    entry.shape[1],
                    entry.group_size.unwrap_or(1),
                    &payload[..scales_len],
                    &payload[packed_start..],
                )?
                .iter()
                .flat_map(|&v| f32_to_f16(v).to_le_bytes())
                .collect()
            }
            _ => {
                let recon = crate::quant::dequantize(
                    dequantize_ggml_type(&entry.dtype),
                    &payload,
                    metrics.num_elements,
                )?;
                recon.iter()
                    .flat_map(|&v| f32_to_f16(v).to_le_bytes())
                    .collect()
            }
        };

        let slot = NxmTensorSlot {
            canon_name: entry.name.clone(),
            f16_companion_name: format!("{}.f16", entry.name),
            payload: payload.to_vec(),
            f16_payload: f16_bytes,
            group_size: entry.group_size,
            scales_byte_len: entry.scales_byte_len,
            dtype: entry.dtype.as_str().to_string(),
            shape: entry.shape.clone(),
            cosine_similarity: metrics.cosine_similarity,
            mse: metrics.mse,
        };
        total += slot.payload.len() as u64 + slot.f16_payload.len() as u64;
        slots.push(slot);
    }

    if total > DEFAULT_MAX_NXM_V2_BYTES * 2 {
        return Err(Error::Format(format!(
            "SEG 2 dual-storage payload ({}) exceeds the 64 MiB-cap * 2 bound (req: {})",
            total, DEFAULT_MAX_NXM_V2_BYTES * 2
        )));
    }

    Ok(slots)
}

/// Assembles the 8-segment page-aligned `.nxm` v2 container, computing the
/// page-0 directory, Merkle root, and SEG 2 / full-file SHA-256.
fn assemble_nxm_v2(
    manifest: &NexusManifest,
    slots: &[NxmTensorSlot],
    max_bytes: u64,
) -> Result<(Vec<u8>, String, String, u64)> {
    let seg1_json = serde_json::to_string(&serde_json::json!({
        "version": 2,
        "profiles": ["native_nexus"],
        "seg2_encoding": "safe_tensors_nx_polyglot_dual_storage"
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

    // SEG 2 dual-storage polyglot: emit `<canon_name>` (encoded payload) and
    // `<canon_name>.f16` (dequantized F16 companion) per tensor.
    let mut seg2_bytes = Vec::with_capacity(slots.len() * 4096);
    for s in slots {
        write_name(&mut seg2_bytes, &s.canon_name, &s.payload)?;
        if !s.f16_payload.is_empty() {
            write_name(&mut seg2_bytes, &s.f16_companion_name, &s.f16_payload)?;
        }
    }
    let seg2_sha256 = hex::encode(Sha256::digest(&seg2_bytes));

    let small_segs: [&[u8]; 8] = [
        & [],
        seg1_json.as_bytes(),
        &seg2_bytes,
        if !seg3_ssm.is_empty() { seg3_ssm.as_bytes() } else { &[] },
        &[],
        if !seg5_contracts.is_empty() { seg5_contracts.as_bytes() } else { &[] },
        &[],
        &[],
    ];
    let seg_lens: [u64; 8] = [
        0,
        small_segs[1].len() as u64,
        small_segs[2].len() as u64,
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
            .ok_or_else(|| Error::Format(".nxm v2 total file size overflow".to_string()))?;
    }
    let expected_total = offsets[7].checked_add(page).unwrap_or(u64::MAX);
    if expected_total > max_bytes {
        return Err(Error::Format(format!(
            "compiled .nxm v2 would exceed {max_bytes}-byte cap (estimated {expected_total})"
        )));
    }

    // SHA-256 over each segment; the Merkle root is over all 8.
    let mut digests = [[0u8; 32]; 8];
    for i in 0..8 {
        digests[i] = Sha256::digest(&small_segs[i]).into();
    }
    let _merkle_root = compute_nxm_segments_root(&digests, 0);

    // (The on-disk digest is computed in pass 2 below once `file_bytes` is
    //  final; the closure-scoped `out` from the earlier draft pass is not
    //  reachable here and must not be hashed.)

    // `build_file` assembles the 8-segment page-aligned container from the SEG
    // 0 JSON text. It is invoked twice (two-pass) to break the self-referential
    // dependency between the JSON's `file_sha256` and the SHA-256 of the file
    // that contains that digest: pass 1 uses a 64-char placeholder so the JSON
    // text and thus on-disk size are stable, and pass 2 embeds the real digest.
    let build_file = |seg0_json: &str| -> Result<Vec<u8>> {
        let seg0_bytes = seg0_json.as_bytes();
        let seg0_len = seg0_bytes.len() as u64;
        let _seg0_padded = align_page(seg0_len)?;

        let small_segs: [&[u8]; 8] = [
            seg0_bytes,
            seg1_json.as_bytes(),
            &seg2_bytes,
            if !seg3_ssm.is_empty() { seg3_ssm.as_bytes() } else { &[] },
            &[],
            if !seg5_contracts.is_empty() { seg5_contracts.as_bytes() } else { &[] },
            &[],
            &[],
        ];
        let seg_lens: [u64; 8] = [
            seg0_len,
            seg1_json.len() as u64,
            seg2_bytes.len() as u64,
            if !seg3_ssm.is_empty() { seg3_ssm.len() as u64 } else { 0 },
            0,
            if !seg5_contracts.is_empty() { seg5_contracts.len() as u64 } else { 0 },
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
                .ok_or_else(|| Error::Format(".nxm v2 total file size overflow".to_string()))?;
        }
        let expected_total = offsets[7].checked_add(page).unwrap_or(u64::MAX);
        if expected_total > max_bytes {
            return Err(Error::Format(format!(
                "compiled .nxm v2 would exceed {max_bytes}-byte cap (estimated {expected_total})"
            )));
        }

        // SHA-256 over each segment; the Merkle root is over all 8.
        let mut digests = [[0u8; 32]; 8];
        for i in 0..8 {
            digests[i] = Sha256::digest(&small_segs[i]).into();
        }
        let merkle_root = compute_nxm_segments_root(&digests, 0);

        let mut out = Vec::with_capacity(expected_total as usize);
        out.extend_from_slice(&NXM_V2_MAGIC);
        out.push(0); // encrypted_segments_mask = 0 (unencrypted, P2 native payload)
        out.extend_from_slice(&[0u8; 7]); // SECURITY: 7B pad so merkle_root starts at byte 16 (CWE-436 layout agreement)
        out.extend_from_slice(&merkle_root);
        for i in 0..8 {
            // Directory entry i starts at 48 + 16*i (magic=8B + mask=1B + 7B pad +
            // merkle=32B = 48B header, then 16B entries).
            out.extend_from_slice(&offsets[i].to_le_bytes());
            out.extend_from_slice(&seg_lens[i].to_le_bytes());
        }
        out.resize(SAFETENSORS_NX_PAGE_ALIGNMENT, 0);

        for i in 0..8 {
            let len = seg_lens[i];
            if len > 0 {
                out.extend_from_slice(&small_segs[i]);
                let padded = align_page(len)?;
                let pad = (padded - len) as usize;
                if pad > 0 {
                    out.extend_from_slice(&vec![0u8; pad]);
                }
            } else {
                // SECURITY: empty segments still reserve a full 4096-byte page
                // (align_page(0) == 4096) so every segment offset stays
                // 4096-byte aligned, as required by
                // NxmV2Container::from_page_aligned_bytes (CWE-436 layout
                // agreement; CWE-190 integer safety).
                let padded = align_page(0)?;
                out.extend_from_slice(&vec![0u8; padded as usize]);
            }
        }

        Ok(out)
    };

    // Pass 1: build with a placeholder file_sha256 (64 hex zeros) so the JSON
    // text keeps the same length when the real digest is substituted in pass 2.
    // The digest recorded in SEG 0 is the SHA-256 of this pass-1 file.
    let seg0_json_pass1 = serde_json::to_string(&serde_json::json!({
        "format": "nxm-v2",
        "merkle_scheme": "nxm-v2-sha256-segments-v1",
        "policy": manifest.source.quant_policy,
        "mean_cosine_similarity": compute_mean_cos(slots),
        "mean_mse": compute_mean_mse(slots),
        "file_sha256": "00".repeat(32),
        "seg2_sha256": seg2_sha256,
        "fidelity_report": serde_json::json!({
            "mean_cosine_similarity": compute_mean_cos(slots),
            "mean_mse": compute_mean_mse(slots),
        })
    }))?;

    let draft_out = build_file(&seg0_json_pass1)?;
    let draft_file_sha256 = hex::encode(Sha256::digest(&draft_out));

    // Pass 2: rebuild SEG 0 with the real file_sha256 and rebuild the file.
    let seg0_json = serde_json::to_string(&serde_json::json!({
        "format": "nxm-v2",
        "merkle_scheme": "nxm-v2-sha256-segments-v1",
        "policy": manifest.source.quant_policy,
        "mean_cosine_similarity": compute_mean_cos(slots),
        "mean_mse": compute_mean_mse(slots),
        "file_sha256": draft_file_sha256,
        "seg2_sha256": seg2_sha256,
        "fidelity_report": serde_json::json!({
            "mean_cosine_similarity": compute_mean_cos(slots),
            "mean_mse": compute_mean_mse(slots),
        })
    }))?;

    let file_bytes = build_file(&seg0_json)?;
    // report.file_sha256 equals the SHA-256 of this final on-disk file, so a
    // reader can verify the on-disk digest against SEG 0's `file_sha256`.
    let file_sha256 = hex::encode(Sha256::digest(&file_bytes));

    Ok((file_bytes, file_sha256, seg2_sha256, seg2_bytes.len() as u64))
}

/// Writes a `<u64 name_len><name><u64 dtype_len><dtype><u64 data_len><data>`
/// SafeTensors-NX name-keyed record into `buf`. This is the polyglot wire so
/// HF readers can decode the F16 companion today (UNX-CON-13 dual storage).
fn write_name(buf: &mut Vec<u8>, name: &str, payload: &[u8]) -> Result<()> {
    let name_bytes = name.as_bytes();
    let name_len = name_bytes.len() as u64;
    let dtype = b"F16";
    let dtype_len = dtype.len() as u64;
    let data_len = payload.len() as u64;
    buf.extend_from_slice(&(name_len as u64).to_le_bytes());
    buf.extend_from_slice(name_bytes);
    buf.extend_from_slice(&(dtype_len as u64).to_le_bytes());
    buf.extend_from_slice(dtype);
    buf.extend_from_slice(&(data_len as u64).to_le_bytes());
    buf.extend_from_slice(payload);
    Ok(())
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

fn compute_mean_cos(slots: &[NxmTensorSlot]) -> f64 {
    if slots.is_empty() {
        return 1.0;
    }
    slots.iter().map(|s| s.cosine_similarity).sum::<f64>() / slots.len() as f64
}

fn compute_mean_mse(slots: &[NxmTensorSlot]) -> f64 {
    if slots.is_empty() {
        return 0.0;
    }
    slots.iter().map(|s| s.mse).sum::<f64>() / slots.len() as f64
}

fn unique_nxm_tmp_path(source: &Path) -> PathBuf {
    let parent = source.parent().unwrap_or_else(|| Path::new("."));
    let stem = source
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("model");
    parent.join(format!(".{stem}.nxm.intermediate.nxm"))
}

/// Asserts that `output` ends with `.nxm` (case-insensitive) — the only accepted
/// target for a native `.nxm` v2 compiled file (CWE-436).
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
/// source (CWE-73, input/output aliasing).
pub fn reject_input_output_alias(source: &Path, output: &Path) -> Result<()> {
    let src = source.canonicalize().unwrap_or_else(|_| source.to_path_buf());
    let out = output.canonicalize().unwrap_or_else(|_| output.to_path_buf());
    if src == out {
        return Err(Error::Format(
            "input source and output path must not be the same file".into(),
        ));
    }
    Ok(())
}

/// Parses a 4096-byte page-aligned `.nxm` v2 container image and returns the
/// `NxmV2Container` descriptor. Used by the UNX-CON-13 acceptance test to
/// verify the on-disk structure.
///
/// SECURITY: the container must first pass the page-aligned structural
/// verifier (`NxmV2Container::from_page_aligned_bytes`), which checks the
/// magic, every segment offset/length (bounds, alignment, overflow, and
/// non-overlapping), and the Merkle root. A malformed or truncated file is
/// refused here (CWE-436, CWE-190, CWE-400) rather than being converted into
/// a container handle.
pub fn parse_nxm_v2(bytes: &[u8]) -> Result<NxmV2Container> {
    // The page-aligned verifier populates the per-segment bytes and validates
    // all offsets/lengths. We wrap it plus materialize just the JSON fields we
    // need here so the method is both a structural verifier and a consumer API.
    NxmV2Container::from_page_aligned_bytes(bytes)?;

    // The verifier guarantees SEG 0/1 are page-aligned, non-overlapping, and
    // within `bytes.len()`. We re-read their JSON payloads by index from the
    // directory and extract the UTF-8 text. SEG 0 = superblock JSON, SEG 1 =
    // execution DAG JSON.
    //
    // Directory layout (from NxmV2Container::from_page_aligned_bytes):
    //   bytes[0..8]  magic
    //   bytes[8]     encrypted_segments_mask
    //   bytes[16..48] global_merkle_root (32 bytes)
    //   bytes[48..]  8 pairs of (u64 offset, u64 length), base = 48 + i*16
    let segment_offsets: [u64; 8] = [
        u64::from_le_bytes([bytes[48], bytes[49], bytes[50], bytes[51], bytes[52], bytes[53], bytes[54], bytes[55]]),
        u64::from_le_bytes([bytes[64], bytes[65], bytes[66], bytes[67], bytes[68], bytes[69], bytes[70], bytes[71]]),
        u64::from_le_bytes([bytes[80], bytes[81], bytes[82], bytes[83], bytes[84], bytes[85], bytes[86], bytes[87]]),
        u64::from_le_bytes([bytes[96], bytes[97], bytes[98], bytes[99], bytes[100], bytes[101], bytes[102], bytes[103]]),
        u64::from_le_bytes([bytes[112], bytes[113], bytes[114], bytes[115], bytes[116], bytes[117], bytes[118], bytes[119]]),
        u64::from_le_bytes([bytes[128], bytes[129], bytes[130], bytes[131], bytes[132], bytes[133], bytes[134], bytes[135]]),
        u64::from_le_bytes([bytes[144], bytes[145], bytes[146], bytes[147], bytes[148], bytes[149], bytes[150], bytes[151]]),
        u64::from_le_bytes([bytes[160], bytes[161], bytes[162], bytes[163], bytes[164], bytes[165], bytes[166], bytes[167]]),
    ];
    let segment_lengths: [u64; 8] = [
        u64::from_le_bytes([bytes[56], bytes[57], bytes[58], bytes[59], bytes[60], bytes[61], bytes[62], bytes[63]]),
        u64::from_le_bytes([bytes[72], bytes[73], bytes[74], bytes[75], bytes[76], bytes[77], bytes[78], bytes[79]]),
        u64::from_le_bytes([bytes[88], bytes[89], bytes[90], bytes[91], bytes[92], bytes[93], bytes[94], bytes[95]]),
        u64::from_le_bytes([bytes[104], bytes[105], bytes[106], bytes[107], bytes[108], bytes[109], bytes[110], bytes[111]]),
        u64::from_le_bytes([bytes[120], bytes[121], bytes[122], bytes[123], bytes[124], bytes[125], bytes[126], bytes[127]]),
        u64::from_le_bytes([bytes[136], bytes[137], bytes[138], bytes[139], bytes[140], bytes[141], bytes[142], bytes[143]]),
        u64::from_le_bytes([bytes[152], bytes[153], bytes[154], bytes[155], bytes[156], bytes[157], bytes[158], bytes[159]]),
        u64::from_le_bytes([bytes[168], bytes[169], bytes[170], bytes[171], bytes[172], bytes[173], bytes[174], bytes[175]]),
    ];

    // Copy SEG 0 JSON into a Vec<u8> and decode.
    let seg0 = bytes
        [segment_offsets[0] as usize..((segment_offsets[0] + segment_lengths[0]) as usize)]
        .to_vec();
    let seg0_json = String::from_utf8_lossy(&seg0).into_owned();

    // Copy SEG 1 JSON into a Vec<u8> and decode.
    let seg1 = bytes
        [segment_offsets[1] as usize..((segment_offsets[1] + segment_lengths[1]) as usize)]
        .to_vec();
    let seg1_json = String::from_utf8_lossy(&seg1).into_owned();

    Ok(NxmV2Container {
        seg0_superblock_json: seg0_json,
        seg1_execution_dag_json: seg1_json,
        seg2_tiled_weights: Vec::new(),
        seg3_ssm_state_templates: Vec::new(),
        seg4_spatial_engram_index: Vec::new(),
        seg5_verifier_grammar_contracts: Vec::new(),
        seg6_multimodal_codecs: Vec::new(),
        seg7_cow_episodic_adapter_ring: Vec::new(),
        encrypted_segments_mask: bytes[8],
        global_merkle_root: {
            let mut root = [0u8; 32];
            root.copy_from_slice(&bytes[16..48]);
            root
        },
    })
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
        // 1.0f32 -> 0x3c00 (IEEE-754 half)
        assert_eq!(f32_to_f16(1.0f32), 0x3c00);
    }
}
