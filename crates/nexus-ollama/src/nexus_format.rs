// =============================================================================
// File: crates/nexus-ollama/src/nexus_format.rs
// Purpose: `.nexus` v1 unified binary model container format writer and
//          zero-copy `memmap2` reader (64-byte binary header with FIPS 180-4
//          SHA-256 manifest digest, bounded JSON manifest, 64-byte-aligned
//          multi-precision tensor payload supporting F32, F16, Q8_0, Q4_0,
//          and Ternary2BitGrouped).
// Inputs/Outputs: Writes self-contained `.nexus` files via streaming payload
//                 staging; reads `.nexus` files zero-copy with full validation.
// Trust Boundaries: Untrusted `.nexus` model files mapped from disk.
// Security Controls:
//   - NIST SP 800-53 SI-10 (Input Validation) & SC-13 (FIPS 180-4 SHA-256).
//   - OWASP ASVS L2 V5.1 / V6.2 (Cryptographic Integrity Verification):
//     Verifies SHA-256 digest of the JSON manifest against header bytes[32..64].
//   - CWE-125 (Out-of-bounds Read): Validates every tensor offset+len against payload.
//   - CWE-190 (Integer Overflow): Checked offset and alignment arithmetic.
//   - CWE-400 (Resource Exhaustion): Caps manifest JSON size to 64 MiB.
// Dependencies: `memmap2`, `serde`, `serde_json`, `sha2`, `hex`,
//               `nexus-ternary-kernels`, `crate::arch`, `crate::quant`.
// =============================================================================

use crate::arch::{ArchitectureConfig, LayerDescriptor};
use crate::error::{fmt_err, Error, Result};
use crate::quant::{dequantize, GgmlType};
use memmap2::Mmap;
use nexus_ternary_kernels::dequantize_grouped_bytes;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};

/// 8-byte binary magic for `.nexus` v1 containers (`NEXUS\x00\x01\x00`).
pub const NEXUS_MAGIC: [u8; 8] = *b"NEXUS\x00\x01\x00";
/// Fixed binary header size in bytes.
pub const NEXUS_HEADER_SIZE: usize = 64;
/// Tensor payload alignment in bytes (cache-line & AVX-512 aligned).
pub const NEXUS_ALIGNMENT: usize = 64;
/// Sector-aligned tensor payload alignment compatible with `O_DIRECT` / `FILE_FLAG_NO_BUFFERING` (`HWOPT-16`).
pub const NEXUS_DIRECT_IO_ALIGNMENT: usize = 4096;
/// Current `.nexus` container format version.
pub const NEXUS_FORMAT_VERSION: u32 = 1;
/// Maximum JSON manifest size allowed when loading untrusted `.nexus` files (64 MiB, `CWE-400`).
pub const MAX_NEXUS_MANIFEST_LEN: u32 = 64 * 1024 * 1024;

/// Header flag bitmasks.
pub const FLAG_HAS_TOKENIZER: u16 = 1 << 0;
pub const FLAG_HAS_MOE: u16 = 1 << 1;
pub const FLAG_HAS_SSM: u16 = 1 << 2;
pub const FLAG_HAS_TERNARY: u16 = 1 << 3;

/// Fixed 64-byte little-endian binary header of a `.nexus` v1 container file.
///
/// Exact byte layout:
/// - `[0..8]`: `magic` (`NEXUS\x00\x01\x00`)
/// - `[8..10]`: `flags: u16`
/// - `[10..12]`: `alignment: u16` (`64`)
/// - `[12..16]`: `manifest_offset: u32` (`64`)
/// - `[16..20]`: `manifest_len: u32`
/// - `[20..24]`: `payload_offset: u32` (`align_up(manifest_offset + manifest_len, alignment)`)
/// - `[24..32]`: `payload_len: u64`
/// - `[32..64]`: `manifest_sha256: [u8; 32]` (FIPS 180-4 SHA-256 of JSON manifest bytes)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NexusHeader {
    pub magic: [u8; 8],
    pub flags: u16,
    pub alignment: u16,
    pub manifest_offset: u32,
    pub manifest_len: u32,
    pub payload_offset: u32,
    pub payload_len: u64,
    pub manifest_sha256: [u8; 32],
}

impl NexusHeader {
    /// Serializes the header to its exact 64-byte little-endian representation.
    pub fn to_bytes(&self) -> [u8; NEXUS_HEADER_SIZE] {
        let mut buf = [0u8; NEXUS_HEADER_SIZE];
        buf[0..8].copy_from_slice(&self.magic);
        buf[8..10].copy_from_slice(&self.flags.to_le_bytes());
        buf[10..12].copy_from_slice(&self.alignment.to_le_bytes());
        buf[12..16].copy_from_slice(&self.manifest_offset.to_le_bytes());
        buf[16..20].copy_from_slice(&self.manifest_len.to_le_bytes());
        buf[20..24].copy_from_slice(&self.payload_offset.to_le_bytes());
        buf[24..32].copy_from_slice(&self.payload_len.to_le_bytes());
        buf[32..64].copy_from_slice(&self.manifest_sha256);
        buf
    }

    /// Parses and validates a 64-byte `.nexus` v1 header slice.
    pub fn from_bytes(buf: &[u8]) -> Result<Self> {
        if buf.len() < NEXUS_HEADER_SIZE {
            return fmt_err(format!(
                ".nexus file too short ({} bytes, minimum 64)",
                buf.len()
            ));
        }
        let magic: [u8; 8] = buf[0..8].try_into().unwrap();
        if magic != NEXUS_MAGIC {
            return fmt_err(format!(
                "invalid .nexus magic: expected {:?}, got {:?}",
                NEXUS_MAGIC, magic
            ));
        }
        let flags = u16::from_le_bytes([buf[8], buf[9]]);
        let alignment = u16::from_le_bytes([buf[10], buf[11]]);
        let manifest_offset = u32::from_le_bytes(buf[12..16].try_into().unwrap());
        let manifest_len = u32::from_le_bytes(buf[16..20].try_into().unwrap());
        let payload_offset = u32::from_le_bytes(buf[20..24].try_into().unwrap());
        let payload_len = u64::from_le_bytes(buf[24..32].try_into().unwrap());
        let manifest_sha256: [u8; 32] = buf[32..64].try_into().unwrap();

        if alignment == 0 || !alignment.is_power_of_two() {
            return fmt_err(format!("invalid .nexus alignment {alignment}"));
        }
        if manifest_offset < NEXUS_HEADER_SIZE as u32 {
            return fmt_err(format!("invalid manifest_offset {manifest_offset}"));
        }
        // SECURITY: Cap manifest JSON length to prevent uncontrolled allocation (CWE-400).
        if manifest_len == 0 || manifest_len > MAX_NEXUS_MANIFEST_LEN {
            return fmt_err(format!(
                "manifest_len {manifest_len} out of bounds (1..={MAX_NEXUS_MANIFEST_LEN})"
            ));
        }
        let manifest_end = manifest_offset
            .checked_add(manifest_len)
            .ok_or_else(|| Error::Format("manifest end offset overflow".into()))?;
        // Alignment was validated as a nonzero power of two above.
        if payload_offset < manifest_end || payload_offset & (u32::from(alignment) - 1) != 0 {
            return fmt_err(format!(
                "invalid payload_offset {payload_offset} (manifest_end={manifest_end}, align={alignment})"
            ));
        }

        Ok(Self {
            magic,
            flags,
            alignment,
            manifest_offset,
            manifest_len,
            payload_offset,
            payload_len,
            manifest_sha256,
        })
    }

    /// True when the container header and payload start align to >= 4 KiB sectors
    /// so cold extents can be read via `O_DIRECT` / `FILE_FLAG_NO_BUFFERING` without
    /// bounce-buffering (`HWOPT-16`).
    pub fn is_direct_io_aligned(&self) -> bool {
        let align = usize::from(self.alignment);
        align >= NEXUS_DIRECT_IO_ALIGNMENT
            && align.is_power_of_two()
            && (self.payload_offset as usize).is_multiple_of(align)
    }
}

/// Supported tensor binary encodings inside `.nexus` v1 payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NexusTensorDtype {
    /// IEEE 754 little-endian 32-bit float.
    F32,
    /// IEEE 754 little-endian 16-bit half float.
    F16,
    /// GGML Q8_0 (32 weights per 34-byte block: f16 scale + 32 x i8).
    Q8_0,
    /// GGML Q4_0 (32 weights per 18-byte block: f16 scale + 16 nibble bytes).
    Q4_0,
    /// NEXUS 1.58-bit grouped ternary: `[scales_le_f32 || row_aligned_2bit_packed]`.
    Ternary2BitGrouped,
    /// NFL-2: GGML Q4_K kept in place (256 weights per 144-byte super-block).
    #[allow(non_camel_case_types)]
    Q4_K,
    /// NFL-2: GGML Q5_K kept in place (256 weights per 176-byte super-block).
    #[allow(non_camel_case_types)]
    Q5_K,
    /// NFL-2: GGML Q6_K kept in place (256 weights per 210-byte super-block).
    #[allow(non_camel_case_types)]
    Q6_K,
    /// NFL-2: bfloat16 kept in place (2 bytes per weight).
    BF16,
    /// BML-1: a 1-3.5 bit GGML block type (Q2_K, Q3_K, IQ1..IQ4_XS) kept packed in place and decoded inside the
    /// matvec, one 256-weight block at a time, instead of being transcoded to Q8_0 at load (which made a 3-bit model
    /// ~2.6x bigger in RAM and in bytes read per token). `native_weights.rs` decides which files use it.
    LowBit(LowBitKind),
}

/// BML-1: the GGML block types [`NexusTensorDtype::LowBit`] keeps in place. All are 256-weight super-blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum LowBitKind {
    /// GGML Q2_K (84 bytes per 256 weights, 2.625 bpw).
    Q2K,
    /// GGML Q3_K (110 bytes per 256 weights, 3.4375 bpw).
    Q3K,
    /// GGML IQ1_S (50 bytes per 256 weights).
    Iq1S,
    /// GGML IQ1_M (56 bytes per 256 weights).
    Iq1M,
    /// GGML IQ2_XXS (66 bytes per 256 weights).
    Iq2Xxs,
    /// GGML IQ2_XS (74 bytes per 256 weights).
    Iq2Xs,
    /// GGML IQ2_S (82 bytes per 256 weights).
    Iq2S,
    /// GGML IQ3_XXS (98 bytes per 256 weights).
    Iq3Xxs,
    /// GGML IQ3_S (110 bytes per 256 weights).
    Iq3S,
    /// GGML IQ4_XS (136 bytes per 256 weights).
    Iq4Xs,
}

impl LowBitKind {
    /// Every kind, in a fixed order (tests and listings).
    pub const ALL: [LowBitKind; 10] = [
        LowBitKind::Q2K,
        LowBitKind::Q3K,
        LowBitKind::Iq1S,
        LowBitKind::Iq1M,
        LowBitKind::Iq2Xxs,
        LowBitKind::Iq2Xs,
        LowBitKind::Iq2S,
        LowBitKind::Iq3Xxs,
        LowBitKind::Iq3S,
        LowBitKind::Iq4Xs,
    ];

    /// The matching GGML type (its block geometry and decoder).
    pub const fn ggml_type(self) -> GgmlType {
        match self {
            LowBitKind::Q2K => GgmlType::Q2_K,
            LowBitKind::Q3K => GgmlType::Q3_K,
            LowBitKind::Iq1S => GgmlType::IQ1_S,
            LowBitKind::Iq1M => GgmlType::IQ1_M,
            LowBitKind::Iq2Xxs => GgmlType::IQ2_XXS,
            LowBitKind::Iq2Xs => GgmlType::IQ2_XS,
            LowBitKind::Iq2S => GgmlType::IQ2_S,
            LowBitKind::Iq3Xxs => GgmlType::IQ3_XXS,
            LowBitKind::Iq3S => GgmlType::IQ3_S,
            LowBitKind::Iq4Xs => GgmlType::IQ4_XS,
        }
    }

    /// The kind for a GGML type, `None` for every type this path does not keep in place.
    pub fn from_ggml(ty: GgmlType) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.ggml_type() == ty)
    }

    /// GGML name (`"IQ3_S"`, ...).
    pub fn as_str(self) -> &'static str {
        self.ggml_type().name()
    }

    /// Weights per block (always 256).
    pub fn block_elems(self) -> usize {
        self.ggml_type().block().0
    }

    /// Bytes per block.
    pub fn block_bytes(self) -> usize {
        self.ggml_type().block().1
    }
}

impl NexusTensorDtype {
    /// Canonical human-readable name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::F32 => "F32",
            Self::F16 => "F16",
            Self::Q8_0 => "Q8_0",
            Self::Q4_0 => "Q4_0",
            Self::Ternary2BitGrouped => "Ternary2BitGrouped",
            Self::Q4_K => "Q4_K",
            Self::Q5_K => "Q5_K",
            Self::Q6_K => "Q6_K",
            Self::BF16 => "BF16",
            Self::LowBit(k) => k.as_str(),
        }
    }

    /// The GGML type with the same bytes, whose rows can be decoded on their own; `None` for the grouped ternary
    /// format, which keeps its scales apart from the weights.
    pub fn ggml_type(self) -> Option<GgmlType> {
        Some(match self {
            Self::F32 => GgmlType::F32,
            Self::F16 => GgmlType::F16,
            Self::Q8_0 => GgmlType::Q8_0,
            Self::Q4_0 => GgmlType::Q4_0,
            Self::Q4_K => GgmlType::Q4_K,
            Self::Q5_K => GgmlType::Q5_K,
            Self::Q6_K => GgmlType::Q6_K,
            Self::BF16 => GgmlType::BF16,
            Self::LowBit(k) => k.ggml_type(),
            Self::Ternary2BitGrouped => return None,
        })
    }
}

/// Provenance metadata recording what source model produced this `.nexus` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NexusSourceInfo {
    /// Source format (`"ollama"`, `"gguf"`, `"safetensors"`).
    pub format: String,
    /// Original model tag or file path basename.
    pub origin: String,
    /// Optional source SHA-256 digest (`sha256:<hex>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    /// Quantization policy used during compilation.
    pub quant_policy: String,
}

/// Embedded tokenizer vocabulary, merges, scores, and chat formatting template.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct NexusTokenizer {
    /// Tokenizer kind (`"bpe"`, `"llama"`, `"gpt2"`, `"byte"`).
    pub kind: String,
    /// Source-declared pre-tokenizer identifier, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_tokenizer: Option<String>,
    /// Whether the tokenizer prepends the BOS token to plain text. `None` (old files, GGUF) keeps the legacy
    /// behaviour of always prepending it; safetensors compiles record the source `add_bos_token`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub add_bos: Option<bool>,
    /// Whether SentencePiece text fragments receive a leading space.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub add_space_prefix: Option<bool>,
    /// Vocabulary token strings indexed by token ID.
    pub vocab: Vec<String>,
    /// Optional SentencePiece token scores.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scores: Vec<f32>,
    /// Optional BPE merge rules (`"a b"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub merges: Vec<String>,
    /// Beginning-of-sequence token ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bos_token_id: Option<u32>,
    /// End-of-sequence token ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eos_token_id: Option<u32>,
    /// Unknown token ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unk_token_id: Option<u32>,
    /// Source-declared generation stop strings, applied in addition to request stops.
    /// Older v1 manifests omit this field and deserialize to an empty list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stop_sequences: Vec<String>,
    /// Source-declared chat renderer, when it is separate from the template.
    /// Older v1 manifests omit this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat_renderer: Option<String>,
    /// Optional Jinja/Ollama chat template.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat_template: Option<String>,
    /// Optional default system prompt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_prompt: Option<String>,
    /// SentencePiece `precompiled_charsmap` (the text normaliser of unigram tokenizers, kind `"t5"`), as lowercase
    /// hex. Checked by [`crate::charsmap::validate`] before a tokenizer is built from it. Older files omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub charsmap_hex: Option<String>,
}

/// Maximum number of generation stop strings accepted from a source or request.
pub const MAX_STOP_SEQUENCES: usize = 32;
/// Maximum UTF-8 byte length of an individual generation stop string.
pub const MAX_STOP_SEQUENCE_BYTES: usize = 1024;
/// Maximum combined UTF-8 byte length of generation stop strings.
pub const MAX_STOP_TOTAL_BYTES: usize = 16 * 1024;

/// Validate source or request stop strings before using them in streaming output.
pub fn validate_stop_sequences(stops: &[String]) -> Result<()> {
    if stops.len() > MAX_STOP_SEQUENCES {
        return fmt_err(format!(
            "too many stop sequences (maximum {MAX_STOP_SEQUENCES})"
        ));
    }
    let mut total = 0usize;
    for stop in stops {
        if stop.is_empty() || stop.len() > MAX_STOP_SEQUENCE_BYTES {
            return fmt_err(format!(
                "stop sequence must contain 1..={MAX_STOP_SEQUENCE_BYTES} UTF-8 bytes"
            ));
        }
        total = total
            .checked_add(stop.len())
            .ok_or_else(|| Error::Format("stop sequence size overflow".into()))?;
    }
    if total > MAX_STOP_TOTAL_BYTES {
        return fmt_err(format!(
            "total stop sequence length exceeds {MAX_STOP_TOTAL_BYTES} bytes"
        ));
    }
    Ok(())
}

/// Binary index entry for a single tensor stored inside the `.nexus` payload section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NexusTensorEntry {
    /// Canonical `.nexus` tensor name (e.g., `layers.0.attn.q_proj.weight`).
    pub name: String,
    /// Row-major shape (`[rows, cols]` or `[len]`).
    pub shape: Vec<usize>,
    /// Storage encoding.
    pub dtype: NexusTensorDtype,
    /// Byte offset relative to `header.payload_offset` (64-byte aligned).
    pub byte_offset: u64,
    /// Exact payload byte length.
    pub byte_len: u64,
    /// Column group size for [`NexusTensorDtype::Ternary2BitGrouped`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_size: Option<usize>,
    /// Leading scale-table byte length for [`NexusTensorDtype::Ternary2BitGrouped`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scales_byte_len: Option<u64>,
}

/// Hardware-adaptive tiering recommendation embedded in `.nexus` manifests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareProfileHint {
    /// Profile tier name (e.g., `"edge_streamed"`, `"desktop_balanced"`, `"workstation_pinned"`).
    pub name: String,
    /// Minimum recommended available RAM in MiB.
    pub min_ram_mb: u64,
    /// Recommended residency tier (`"streamed_mmap"`, `"hybrid_paged"`, `"pinned_ram"`).
    pub recommended_tier: String,
    /// Estimated active weight bytes read per generated token.
    pub estimated_active_bytes_per_token: u64,
}

/// Per-tensor quantization fidelity & compression metrics measured during compilation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LayerConversionMetrics {
    /// Canonical tensor name.
    pub name: String,
    /// Original source dtype string.
    pub source_dtype: String,
    /// Compiled `.nexus` dtype string.
    pub target_dtype: String,
    /// Number of scalar elements.
    pub num_elements: usize,
    /// Source tensor bytes.
    pub source_bytes: u64,
    /// Compiled `.nexus` tensor bytes.
    pub target_bytes: u64,
    /// Honest cosine similarity between dequantized source and reconstructed `.nexus` tensor.
    pub cosine_similarity: f64,
    /// Honest mean squared error between dequantized source and reconstructed `.nexus` tensor.
    pub mse: f64,
}

/// Aggregate compilation quality and compression report embedded in `.nexus` manifests.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConversionReport {
    /// Quantization policy applied.
    pub policy: String,
    /// Total source tensor bytes across all compiled tensors.
    pub total_source_bytes: u64,
    /// Total compiled `.nexus` tensor bytes.
    pub total_target_bytes: u64,
    /// Compression ratio (`total_source_bytes / total_target_bytes`).
    pub compression_ratio: f64,
    /// Unweighted mean cosine similarity across compiled tensors.
    pub mean_cosine_similarity: f64,
    /// Unweighted mean MSE across compiled tensors.
    pub mean_mse: f64,
    /// Count of tensors encoded as `Ternary2BitGrouped`.
    pub ternary_tensor_count: usize,
    /// Count of tensors preserved in `F16`/`F32`/`Q8_0`/`Q4_0`.
    pub preserved_tensor_count: usize,
    /// Per-tensor breakdown.
    pub layers: Vec<LayerConversionMetrics>,
}

/// Complete JSON manifest embedded in a `.nexus` v1 binary container.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NexusManifest {
    /// Container format version (`1`).
    pub format_version: u32,
    /// Provenance metadata.
    pub source: NexusSourceInfo,
    /// Unified model architecture configuration.
    pub architecture: ArchitectureConfig,
    /// Ordered heterogeneous layer execution graph.
    pub layers: Vec<LayerDescriptor>,
    /// Embedded tokenizer and chat template.
    pub tokenizer: NexusTokenizer,
    /// Indexed binary tensors inside the aligned payload section.
    pub tensors: Vec<NexusTensorEntry>,
    /// Hardware-adaptive execution profiles.
    pub hardware_profiles: Vec<HardwareProfileHint>,
    /// Honest per-tensor quantization fidelity & compression report.
    pub conversion_report: ConversionReport,
    /// Lower-case hex SHA-256 of the whole payload section (`payload_offset..+payload_len`),
    /// written by the compiler (`RRB-W2-08`). Optional so files from older compilers still
    /// open; [`NexusFile::verify_payload_digest`] reports `NotRecorded` for them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_sha256: Option<String>,
    /// Per-model retrieval / sweep defaults (owner 2026-11-30: "include configurable retrieval mode support to
    /// the .nxm model format"). Free-form JSON here so the format crate stays independent of the runtime; the
    /// runtime parses it strictly (`nexus_runtime::retrieval_settings::RetrievalProfile`, unknown keys refused)
    /// and uses it below request and runtime settings. Older files have none. Set it with
    /// [`rewrite_manifest`] (`nexus-runtime retrieval-defaults`), never by hand-editing the file, because the
    /// header carries the manifest SHA-256.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retrieval: Option<serde_json::Value>,
}

/// Largest serialized `retrieval` block accepted by [`rewrite_manifest`] (CWE-770).
pub const MAX_RETRIEVAL_DEFAULTS_BYTES: usize = 16 * 1024;

/// Writes a copy of the `.nexus` v1 file at `src` to the new file `dst`, with its manifest changed by `edit`.
///
/// The payload bytes are copied unchanged (so `payload_sha256` still holds and is re-checked while copying),
/// and the header's manifest SHA-256, length and payload offset are recomputed. Tensors, layers and
/// architecture must not change: `edit` may only touch metadata, which is enforced by comparing those parts
/// before and after.
///
/// # Errors
/// Refuses an existing `dst` (`create_new`, CWE-73), a `src` that does not open or verify, an edit that changes
/// tensors, layers or architecture, a payload whose digest no longer matches, and a manifest over the limit.
///
/// # Security
/// CWE-345 / NIST SI-7: the source manifest digest is verified on open and the payload digest while copying;
/// the new header digest covers the new manifest. CWE-367: written to a staging file, then renamed.
pub fn rewrite_manifest(
    src: &Path,
    dst: &Path,
    edit: impl FnOnce(&mut NexusManifest) -> Result<()>,
) -> Result<NexusHeader> {
    let file = NexusFile::open(src)?;
    let mut manifest = file.manifest().clone();
    edit(&mut manifest)?;
    // SECURITY: only metadata may change; executable structure must stay byte-for-byte equivalent.
    let before = file.manifest();
    if serde_json::to_value(&before.tensors)? != serde_json::to_value(&manifest.tensors)?
        || serde_json::to_value(&before.layers)? != serde_json::to_value(&manifest.layers)?
        || serde_json::to_value(&before.architecture)?
            != serde_json::to_value(&manifest.architecture)?
        || before.payload_sha256 != manifest.payload_sha256
    {
        return fmt_err(
            "a manifest rewrite may not change tensors, layers, architecture or the payload digest",
        );
    }
    if let Some(r) = &manifest.retrieval {
        if serde_json::to_vec(r)?.len() > MAX_RETRIEVAL_DEFAULTS_BYTES {
            return fmt_err(format!(
                "retrieval defaults exceed {MAX_RETRIEVAL_DEFAULTS_BYTES} bytes"
            ));
        }
    }
    let manifest_bytes = serde_json::to_vec(&manifest)?;
    let manifest_len = u32::try_from(manifest_bytes.len())
        .ok()
        .filter(|l| *l <= MAX_NEXUS_MANIFEST_LEN)
        .ok_or_else(|| Error::Format("manifest JSON exceeds the size limit".into()))?;
    let manifest_offset = NEXUS_HEADER_SIZE as u32;
    let manifest_end = manifest_offset
        .checked_add(manifest_len)
        .ok_or_else(|| Error::Format("manifest end overflow".into()))?;
    let align = NEXUS_ALIGNMENT as u32;
    let pad = (align - (manifest_end % align)) % align;
    let payload_offset = manifest_end
        .checked_add(pad)
        .ok_or_else(|| Error::Format("payload offset overflow".into()))?;
    let old = file.header().clone();
    let header = NexusHeader {
        magic: NEXUS_MAGIC,
        flags: old.flags,
        alignment: NEXUS_ALIGNMENT as u16,
        manifest_offset,
        manifest_len,
        payload_offset,
        payload_len: old.payload_len,
        // SECURITY: FIPS 180-4 SHA-256 over the new manifest bytes (NIST SC-13).
        manifest_sha256: Sha256::digest(&manifest_bytes).into(),
    };
    // `src` was opened from a `.nexus` file, so its backing is one map.
    let Backing::Mapped(mmap) = &file.backing else {
        return fmt_err("a directly loaded model has no .nexus file to rewrite");
    };
    let start = old.payload_offset as usize;
    let end = start
        .checked_add(old.payload_len as usize)
        .filter(|e| *e <= mmap.len())
        .ok_or_else(|| Error::Format("payload range out of the mapped file".into()))?;
    let payload = &mmap[start..end];
    if let Some(expected) = &manifest.payload_sha256 {
        let actual = hex::encode(Sha256::digest(payload));
        if !actual.eq_ignore_ascii_case(expected) {
            return Err(Error::Digest {
                what: "source payload".into(),
                expected: expected.clone(),
                actual,
            });
        }
    }
    let staging = unique_staging_path(dst, "rewrite");
    let res = (|| -> Result<()> {
        // SECURITY: never overwrite an existing destination (CWE-73).
        if dst.exists() {
            return fmt_err(format!("output '{}' already exists", dst.display()));
        }
        let f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staging)?;
        let mut out = BufWriter::new(f);
        out.write_all(&header.to_bytes())?;
        out.write_all(&manifest_bytes)?;
        out.write_all(&[0u8; NEXUS_ALIGNMENT][..pad as usize])?;
        out.write_all(payload)?;
        out.flush()?;
        out.into_inner()
            .map_err(|e| Error::Io(e.into_error()))?
            .sync_all()?;
        Ok(())
    })();
    if let Err(e) = res {
        let _ = fs::remove_file(&staging);
        return Err(e);
    }
    // SECURITY: never replaces an existing `dst`, without a check-then-rename window (CWE-73, CWE-367).
    publish_no_replace(&staging, dst)?;
    Ok(header)
}

/// Result of [`NexusFile::verify_payload_digest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadVerification {
    /// The payload bytes hash to the digest recorded in the manifest.
    Verified,
    /// The file predates the digest (old compiler); nothing could be checked.
    NotRecorded,
}

/// Streaming `.nexus` v1 container writer.
///
/// Stages 64-byte-aligned tensor payloads to a temporary sibling file so large
/// models never need to hold the entire binary payload in RAM, then writes the
/// 64-byte header + JSON manifest + aligned payload to the output path. Final
/// output publication is not atomic; callers must use a new path and handle failures.
/// Atomic counter ensuring concurrent staging files in the same process never collide (`B3`).
static STAGING_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn unique_staging_path(final_output: &Path, tag: &str) -> PathBuf {
    let seq = STAGING_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let pid = std::process::id();
    let stem = final_output
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("model.nexus");
    let file_name = format!(".{stem}.{tag}.{pid}.{seq}.tmp");
    match final_output.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(file_name),
        _ => PathBuf::from(file_name),
    }
}

/// The folder the output (and its staging files) is written to, for the free-space checks (DRV-15).
fn staging_dir(final_output: &Path) -> PathBuf {
    match final_output.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

pub struct NexusPayloadStaging {
    temp_path: PathBuf,
    // DRV-15: writes go through the current drive write guard (a pass-through outside a guarded job).
    writer: Option<BufWriter<crate::write_guard::GuardedWrite<File>>>,
    offset: u64,
    entries: Vec<NexusTensorEntry>,
    names: HashSet<String>,
}

impl NexusPayloadStaging {
    /// Creates a new uniquely-named exclusive staging file alongside `final_output` (`B3`).
    pub fn create(final_output: &Path) -> Result<Self> {
        if let Some(parent) = final_output.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        // DRV-15: the free-space floor is checked before anything is created and re-checked while writing, so a
        // refused conversion leaves no staging file behind (CWE-400, CWE-459).
        let dir = staging_dir(final_output);
        if let Some(g) = crate::write_guard::current() {
            g.check_free(&dir, 0)?;
        }
        let temp_path = unique_staging_path(final_output, "payload");
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)?;
        let guarded = crate::write_guard::GuardedWrite::new(file, Some(&dir));
        Ok(Self {
            temp_path,
            writer: Some(BufWriter::with_capacity(8 << 20, guarded)),
            offset: 0,
            entries: Vec::new(),
            names: HashSet::new(),
        })
    }

    /// Appends one tensor payload at the next 64-byte-aligned offset and returns its entry.
    pub fn push_tensor(
        &mut self,
        name: String,
        shape: Vec<usize>,
        dtype: NexusTensorDtype,
        bytes: &[u8],
        group_size: Option<usize>,
        scales_byte_len: Option<u64>,
    ) -> Result<NexusTensorEntry> {
        if !self.names.insert(name.clone()) {
            return fmt_err(format!("duplicate canonical tensor name '{name}'"));
        }
        let writer = self
            .writer
            .as_mut()
            .ok_or_else(|| Error::Format("staging writer already finalized".into()))?;
        let align = NEXUS_ALIGNMENT as u64;
        let pad = (align - (self.offset % align)) % align;
        if pad > 0 {
            let zeros = [0u8; NEXUS_ALIGNMENT];
            writer.write_all(&zeros[..pad as usize])?;
            self.offset = self
                .offset
                .checked_add(pad)
                .ok_or_else(|| Error::Format("payload offset overflow".into()))?;
        }
        let byte_offset = self.offset;
        writer.write_all(bytes)?;
        let byte_len = bytes.len() as u64;
        self.offset = self
            .offset
            .checked_add(byte_len)
            .ok_or_else(|| Error::Format("payload length overflow".into()))?;

        let entry = NexusTensorEntry {
            name,
            shape,
            dtype,
            byte_offset,
            byte_len,
            group_size,
            scales_byte_len,
        };
        self.entries.push(entry.clone());
        Ok(entry)
    }

    /// Returns accumulated tensor entries so far.
    pub fn entries(&self) -> &[NexusTensorEntry] {
        &self.entries
    }

    /// Finalizes the `.nexus` v1 binary file by writing the 64-byte header,
    /// JSON manifest, 64-byte padding, and streaming the staged payload bytes
    /// into a sibling staging file, flushing/syncing it, and atomically renaming
    /// it to `final_output` (`B3`).
    pub fn finalize(
        mut self,
        final_output: &Path,
        manifest: &NexusManifest,
    ) -> Result<NexusHeader> {
        if let Some(mut w) = self.writer.take() {
            w.flush()?;
        }

        // SECURITY (CWE-345, NIST SI-7, RRB-W2-08): record a SHA-256 of the whole payload in the
        // manifest, which the header digest already covers, so a flipped weight byte is
        // detectable. Hashed from the staged file before the manifest is serialised.
        let mut manifest = manifest.clone();
        {
            let mut staged = File::open(&self.temp_path)?;
            let mut h = Sha256::new();
            let mut buf = vec![0u8; 256 * 1024];
            loop {
                let n = staged.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            manifest.payload_sha256 = Some(hex::encode(h.finalize()));
        }
        let manifest = &manifest;
        let manifest_bytes = serde_json::to_vec(manifest)?;
        let manifest_len = u32::try_from(manifest_bytes.len())
            .map_err(|_| Error::Format("manifest JSON exceeds u32 max".into()))?;
        if manifest_len > MAX_NEXUS_MANIFEST_LEN {
            let _ = fs::remove_file(&self.temp_path);
            return fmt_err(format!(
                "manifest JSON length {manifest_len} exceeds limit {MAX_NEXUS_MANIFEST_LEN}"
            ));
        }

        let manifest_offset = NEXUS_HEADER_SIZE as u32;
        let manifest_end = manifest_offset
            .checked_add(manifest_len)
            .ok_or_else(|| Error::Format("manifest end overflow".into()))?;
        let align = NEXUS_ALIGNMENT as u32;
        let pad = (align - (manifest_end % align)) % align;
        let payload_offset = manifest_end
            .checked_add(pad)
            .ok_or_else(|| Error::Format("payload offset overflow".into()))?;

        // SECURITY: Compute FIPS 180-4 SHA-256 digest over manifest JSON bytes (NIST SC-13).
        let digest: [u8; 32] = Sha256::digest(&manifest_bytes).into();

        let mut flags = 0u16;
        if !manifest.tokenizer.vocab.is_empty() {
            flags |= FLAG_HAS_TOKENIZER;
        }
        if manifest.architecture.num_experts.is_some() {
            flags |= FLAG_HAS_MOE;
        }
        if manifest.architecture.ssm_d_state.is_some() {
            flags |= FLAG_HAS_SSM;
        }
        if manifest.conversion_report.ternary_tensor_count > 0 {
            flags |= FLAG_HAS_TERNARY;
        }

        let header = NexusHeader {
            magic: NEXUS_MAGIC,
            flags,
            alignment: NEXUS_ALIGNMENT as u16,
            manifest_offset,
            manifest_len,
            payload_offset,
            payload_len: self.offset,
            manifest_sha256: digest,
        };

        // DRV-15: the final copy needs the whole payload again on the same drive; stop before it would cross the
        // free-space floor instead of filling the disk half way (CWE-400, fail closed).
        let out_dir = staging_dir(final_output);
        if let Some(g) = crate::write_guard::current() {
            if let Err(e) = g.check_free(&out_dir, self.offset) {
                let _ = fs::remove_file(&self.temp_path);
                return Err(e);
            }
        }
        // Write complete container to an exclusive sibling staging file first (B3).
        let final_temp = unique_staging_path(final_output, "final");
        let write_result = (|| -> Result<()> {
            let out_file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&final_temp)?;
            let mut out = BufWriter::with_capacity(
                8 << 20,
                crate::write_guard::GuardedWrite::new(out_file, Some(&out_dir)),
            );
            out.write_all(&header.to_bytes())?;
            out.write_all(&manifest_bytes)?;
            if pad > 0 {
                let zeros = [0u8; NEXUS_ALIGNMENT];
                out.write_all(&zeros[..pad as usize])?;
            }

            let mut staged = File::open(&self.temp_path)?;
            let mut copy_buf = vec![0u8; 256 * 1024];
            // SECURITY (CWE-345, NIST SI-7): the payload is hashed again while it is copied. A second read that
            // differs from the first means the storage or memory returned different bytes (seen on the owner's PC
            // as a digest failure at load time); the file is refused here instead of being published.
            let mut copy_hash = Sha256::new();
            loop {
                let n = staged.read(&mut copy_buf)?;
                if n == 0 {
                    break;
                }
                copy_hash.update(&copy_buf[..n]);
                out.write_all(&copy_buf[..n])?;
            }
            if manifest.payload_sha256.as_deref()
                != Some(hex::encode(copy_hash.finalize()).as_str())
            {
                return Err(Error::Digest {
                    what:
                        "staged payload (read twice, different bytes: check the drive and memory)"
                            .into(),
                    expected: manifest.payload_sha256.clone().unwrap_or_default(),
                    actual: "changed between reads".into(),
                });
            }
            out.flush()?;
            let inner_file = out
                .into_inner()
                .map_err(|e| Error::Io(e.into_error()))?
                .into_inner();
            inner_file.sync_all()?;
            Ok(())
        })();

        let _ = fs::remove_file(&self.temp_path);
        if let Err(err) = write_result {
            let _ = fs::remove_file(&final_temp);
            return Err(err);
        }

        // SECURITY (remediation backlog item 5, 2026-12-07): publish without replacing. An existing output is never
        // overwritten (CWE-73); the converter's own temporary file is the only thing removed on refusal.
        publish_no_replace(&final_temp, final_output)?;

        Ok(header)
    }
}

/// Moves the finished staging file `temp` to `dst` without ever replacing an existing `dst`
/// (remediation plan 2026-11-20, backlog item 5 "safe conversion publication").
///
/// * `temp` - a fully written, synced sibling staging file owned by this process.
/// * `dst` - the requested output path.
///
/// Errors: `output '<dst>' already exists` when `dst` exists (the staging file is removed and `dst` is untouched),
/// or the I/O error of the publication.
///
/// # Security
/// A hard link is created atomically and fails with `AlreadyExists` when `dst` exists, on Linux, macOS and NTFS,
/// so a pre-existing file, a file an attacker raced into place, or a symlink at `dst` is never replaced or followed
/// (CWE-73, CWE-367, CWE-59). Only where the file system has no hard links (for example FAT/exFAT) does it fall back to
/// "check, then rename"; that fallback still refuses an existing `dst` but has a short check-to-use window.
pub fn publish_no_replace(temp: &Path, dst: &Path) -> Result<()> {
    match fs::hard_link(temp, dst) {
        Ok(()) => {
            // The output now has its final name; drop the staging name (a leftover is harmless and unique).
            let _ = fs::remove_file(temp);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(temp);
            fmt_err(format!("output '{}' already exists", dst.display()))
        }
        Err(_) => {
            // SECURITY-WARNING: no hard links on this file system; narrow TOCTOU window between the check and the
            // rename. Still refuses an existing output (fail closed on what can be seen).
            if fs::symlink_metadata(dst).is_ok() {
                let _ = fs::remove_file(temp);
                return fmt_err(format!("output '{}' already exists", dst.display()));
            }
            fs::rename(temp, dst).map_err(|e| {
                let _ = fs::remove_file(temp);
                Error::Io(e)
            })
        }
    }
}

impl Drop for NexusPayloadStaging {
    fn drop(&mut self) {
        // Close the staging handle before cleanup, especially on Windows.
        drop(self.writer.take());
        if self.temp_path.exists() {
            let _ = fs::remove_file(&self.temp_path);
        }
    }
}

/// Zero-copy memory-mapped `.nexus` v1 binary container reader.
pub struct NexusFile {
    /// Path to the mapped `.nexus` file.
    pub path: PathBuf,
    /// Parsed and validated 64-byte binary header.
    header: NexusHeader,
    /// Parsed and integrity-verified JSON manifest.
    manifest: NexusManifest,
    /// Fast tensor lookup index by canonical tensor name.
    tensor_index: HashMap<String, usize>,
    /// Where the tensor bytes live: one map of a `.nexus` file, or the regions of a directly loaded source.
    backing: Backing,
    /// DRV-5 (opt-in): RAM copies of hot tensors, installed once by [`NexusFile::enable_hot_cache`].
    hot: std::sync::OnceLock<crate::hot_cache::HotCache>,
}

/// Storage behind a [`NexusFile`].
///
/// A `.nexus` file is one read-only map, and tensor offsets are relative to `header.payload_offset`.
/// A directly loaded source (GGUF, safetensors; see `crate::direct`) has no `.nexus` file: its tensors are spread
/// over a virtual payload made of [`DirectRegion`]s laid end to end (the mapped source files, then RAM buffers for
/// tensors that were transcoded at load), and `header.payload_offset` is 0.
enum Backing {
    Mapped(Mmap),
    Regions(Vec<DirectRegion>),
}

/// One part of a directly loaded model's virtual payload (`NFL-1`).
pub struct DirectRegion {
    /// Offset of this region's first byte in the virtual payload.
    pub start: u64,
    /// The bytes.
    pub data: DirectRegionData,
}

/// Bytes of a [`DirectRegion`].
pub enum DirectRegionData {
    /// A read-only map of a source file (zero-copy tensors point into it).
    Mapped(Mmap),
    /// A RAM buffer holding tensors transcoded at load. Backed by `u64` words so the bytes are 8-byte aligned and
    /// F32 / F16 views never fail their alignment check.
    Owned { words: Box<[u64]>, len: usize },
    /// The same, in the buffer that the tensor was written to. Only [`DirectRegionData::from_vec`] makes these, after
    /// it has checked that the bytes are 8-byte aligned.
    Kept(Vec<u8>),
}

impl DirectRegionData {
    /// Keeps `bytes` without a copy when they are 8-byte aligned, which they are with every usual allocator.
    pub fn from_vec(bytes: Vec<u8>) -> Self {
        if bytes.as_ptr().cast::<u64>().is_aligned() {
            Self::Kept(bytes)
        } else {
            Self::owned_from(&bytes)
        }
    }

    /// Copies `bytes` into an 8-byte aligned owned buffer.
    pub fn owned_from(bytes: &[u8]) -> Self {
        let mut words = vec![0u64; bytes.len().div_ceil(8)].into_boxed_slice();
        let view: &mut [u8] = bytemuck_bytes_mut(&mut words);
        view[..bytes.len()].copy_from_slice(bytes);
        Self::Owned {
            words,
            len: bytes.len(),
        }
    }

    /// The region's bytes.
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::Mapped(m) => m,
            Self::Owned { words, len } => &bytemuck_bytes(words)[..*len],
            Self::Kept(bytes) => bytes,
        }
    }
}

fn bytemuck_bytes(words: &[u64]) -> &[u8] {
    // SAFETY: u64 has no padding and any byte pattern is a valid u8; the length is exact.
    unsafe { std::slice::from_raw_parts(words.as_ptr().cast::<u8>(), words.len() * 8) }
}

fn bytemuck_bytes_mut(words: &mut [u64]) -> &mut [u8] {
    // SAFETY: as above; the mutable borrow of `words` is held for the slice's lifetime.
    unsafe { std::slice::from_raw_parts_mut(words.as_mut_ptr().cast::<u8>(), words.len() * 8) }
}

impl NexusFile {
    /// Opens, maps, and cryptographically verifies a `.nexus` v1 binary container.
    ///
    /// # Security
    /// - FIPS 180-4 / NIST SC-13: Verifies SHA-256 digest of the JSON manifest against header.
    /// - CWE-125 / CWE-190 / CWE-400: Validates header bounds, manifest length,
    ///   payload range, non-overlapping tensor slices (`B7`), and every tensor's `[byte_offset..byte_offset+byte_len]`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path_buf = path.as_ref().to_path_buf();
        let file = File::open(&path_buf)?;
        Self::open_from_handle(path_buf, &file)
    }

    /// Opens a `.nexus` v1 container from an already-opened regular file handle (`UNX-SR-19`).
    pub fn open_from_handle(path_buf: PathBuf, file: &File) -> Result<Self> {
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return fmt_err(format!(
                ".nexus path '{}' must be a regular file",
                path_buf.display()
            ));
        }
        let file_len = meta.len();
        let len_usize = usize::try_from(file_len)
            .map_err(|_| Error::Format(".nexus file length exceeds address space".into()))?;
        let opened = Self::open_range_from_handle(path_buf, file, 0, len_usize)?;
        // SECURITY (CWE-345, RRB-W2-09): a standalone `.nexus` ends exactly where its payload
        // ends. Bytes after it are refused so nothing can ride along unverified. (An embedded
        // `.nxm` SEG 2 range is page-padded, so this check is not in the range opener.)
        let end = (opened.header.payload_offset as u64).saturating_add(opened.header.payload_len);
        if end != file_len {
            return fmt_err(format!(
                ".nexus file has {} unexpected trailing byte(s) after its payload",
                file_len.saturating_sub(end)
            ));
        }
        Ok(opened)
    }

    /// Hashes the payload section and compares it with `manifest.payload_sha256` (`RRB-W2-08`).
    ///
    /// Reads the whole payload, so it is separate from the zero-copy open; the runtime calls it
    /// when weight verification is on.
    ///
    /// # Errors
    /// [`Error::Digest`] when the payload does not match the recorded digest (fail closed).
    pub fn verify_payload_digest(&self) -> Result<PayloadVerification> {
        let Some(expected) = self.manifest.payload_sha256.as_deref() else {
            return Ok(PayloadVerification::NotRecorded);
        };
        let Backing::Mapped(mmap) = &self.backing else {
            // A direct load has no compiled payload, so nothing was recorded to compare against.
            return Ok(PayloadVerification::NotRecorded);
        };
        let start = self.header.payload_offset as usize;
        let end = start
            .checked_add(self.header.payload_len as usize)
            .filter(|e| *e <= mmap.len())
            .ok_or_else(|| Error::Format("payload range out of the mapped file".into()))?;
        let actual = hex::encode(Sha256::digest(&mmap[start..end]));
        if !actual.eq_ignore_ascii_case(expected) {
            return Err(Error::Digest {
                what: format!(
                    "{}:payload",
                    self.path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default()
                ),
                expected: expected.to_string(),
                actual,
            });
        }
        Ok(PayloadVerification::Verified)
    }

    /// Maps and cryptographically verifies a `.nexus` v1 container slice `[offset .. offset + len]`
    /// inside an already-opened regular file handle (used for zero-copy `.nxm` v2 `SEG 2` loading).
    pub fn open_range_from_handle(
        path_buf: PathBuf,
        file: &File,
        offset: u64,
        len: usize,
    ) -> Result<Self> {
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return fmt_err(format!(
                "container path '{}' must be a regular file",
                path_buf.display()
            ));
        }
        let total_file_len = meta.len();
        let range_end = offset
            .checked_add(len as u64)
            .ok_or_else(|| Error::Format("mapped container range overflow".into()))?;
        if range_end > total_file_len {
            return fmt_err(format!(
                "mapped container range [{offset}..{range_end}] exceeds file length {total_file_len}"
            ));
        }
        let file_len = len as u64;
        if file_len < NEXUS_HEADER_SIZE as u64 {
            return fmt_err(format!(
                ".nexus file '{}' too short ({file_len} bytes)",
                path_buf.display()
            ));
        }

        // SAFETY: Read-only bounded memory map over validated `[offset..offset+len]` of a regular file.
        let mmap = unsafe {
            memmap2::MmapOptions::new()
                .offset(offset)
                .len(len)
                .map(file)?
        };
        let data: &[u8] = &mmap;

        let header = NexusHeader::from_bytes(data)?;
        let m_start = header.manifest_offset as usize;
        let m_end = m_start
            .checked_add(header.manifest_len as usize)
            .ok_or_else(|| Error::Format("manifest range overflow".into()))?;
        let p_start = header.payload_offset as u64;
        let p_end = p_start
            .checked_add(header.payload_len)
            .ok_or_else(|| Error::Format("payload range overflow".into()))?;

        // SECURITY: Validate manifest and payload reside strictly inside mapped slice (CWE-125).
        if m_end > data.len() || p_end > file_len {
            return fmt_err(format!(
                ".nexus sections out of file bounds (file_len={file_len}, m_end={m_end}, p_end={p_end})"
            ));
        }

        // SECURITY: Verify FIPS 180-4 SHA-256 digest of manifest JSON bytes before parsing.
        let manifest_bytes = &data[m_start..m_end];
        let actual_digest: [u8; 32] = Sha256::digest(manifest_bytes).into();
        if actual_digest != header.manifest_sha256 {
            return Err(Error::Digest {
                // SECURITY: file name only; an absolute path leaks the host layout (CWE-200, RRB-W2-07).
                what: format!(
                    "{}:manifest",
                    path_buf
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default()
                ),
                expected: hex::encode(header.manifest_sha256),
                actual: hex::encode(actual_digest),
            });
        }

        let manifest: NexusManifest = serde_json::from_slice(manifest_bytes)?;
        if manifest.format_version != NEXUS_FORMAT_VERSION {
            return Err(Error::Unsupported(format!(
                "unsupported .nexus format_version {}",
                manifest.format_version
            )));
        }

        // SECURITY: Validate every tensor entry fits within payload bounds and intervals do not overlap (CWE-125, CWE-190, B7).
        let mut tensor_index = HashMap::with_capacity(manifest.tensors.len());
        let mut intervals: Vec<(u64, u64, &str)> = Vec::with_capacity(manifest.tensors.len());
        for (i, t) in manifest.tensors.iter().enumerate() {
            let t_end = t
                .byte_offset
                .checked_add(t.byte_len)
                .ok_or_else(|| Error::Format(format!("tensor '{}' offset overflow", t.name)))?;
            if t_end > header.payload_len {
                return fmt_err(format!(
                    "tensor '{}' range [{}..{}] exceeds payload_len {}",
                    t.name, t.byte_offset, t_end, header.payload_len
                ));
            }
            if t.dtype == NexusTensorDtype::Ternary2BitGrouped {
                let s_len = t.scales_byte_len.unwrap_or(0);
                if s_len > t.byte_len || t.group_size.unwrap_or(0) == 0 {
                    return fmt_err(format!(
                        "invalid Ternary2BitGrouped metadata for tensor '{}'",
                        t.name
                    ));
                }
            }
            if tensor_index.insert(t.name.clone(), i).is_some() {
                return fmt_err(format!("duplicate .nexus tensor name '{}'", t.name));
            }
            if t.byte_len > 0 {
                intervals.push((t.byte_offset, t_end, t.name.as_str()));
            }
        }
        intervals.sort_unstable_by_key(|&(start, end, _)| (start, end));
        for pair in intervals.windows(2) {
            let (_, prev_end, prev_name) = pair[0];
            let (next_start, _, next_name) = pair[1];
            if next_start < prev_end {
                return fmt_err(format!(
                    "overlapping .nexus tensor payload ranges between '{prev_name}' and '{next_name}'"
                ));
            }
        }

        Ok(Self {
            path: path_buf,
            header,
            manifest,
            tensor_index,
            backing: Backing::Mapped(mmap),
            hot: std::sync::OnceLock::new(),
        })
    }

    /// Builds a [`NexusFile`] over a directly loaded source (`NFL-1`): `manifest` names every tensor with an offset
    /// into the virtual payload made of `regions` laid end to end (sorted by `start`, no gaps required).
    ///
    /// No `.nexus` file is written. The header is synthesised (manifest digest computed here, payload offset 0,
    /// payload length = end of the last region) so code that reads the header sees consistent values.
    ///
    /// # Errors
    /// Refuses regions that overlap or are out of order, a tensor that is not wholly inside one region, duplicate
    /// tensor names and overlapping tensor ranges (the same checks as [`Self::open`], CWE-125, CWE-190).
    pub fn from_direct_parts(
        path: PathBuf,
        manifest: NexusManifest,
        regions: Vec<DirectRegion>,
    ) -> Result<Self> {
        let mut end = 0u64;
        for r in &regions {
            if r.start < end {
                return fmt_err("direct-load regions overlap or are out of order");
            }
            end = r
                .start
                .checked_add(r.data.bytes().len() as u64)
                .ok_or_else(|| Error::Format("direct-load region end overflow".into()))?;
        }
        let mut tensor_index = HashMap::with_capacity(manifest.tensors.len());
        let mut intervals: Vec<(u64, u64, &str)> = Vec::with_capacity(manifest.tensors.len());
        for (i, t) in manifest.tensors.iter().enumerate() {
            let t_end = t
                .byte_offset
                .checked_add(t.byte_len)
                .ok_or_else(|| Error::Format(format!("tensor '{}' offset overflow", t.name)))?;
            // SECURITY: each tensor must sit inside exactly one region (CWE-125).
            let idx = regions.partition_point(|r| r.start <= t.byte_offset);
            let inside = idx > 0 && {
                let r = &regions[idx - 1];
                t_end <= r.start + r.data.bytes().len() as u64
            };
            if !inside && t.byte_len > 0 {
                return fmt_err(format!(
                    "tensor '{}' is not inside one loaded region",
                    t.name
                ));
            }
            if tensor_index.insert(t.name.clone(), i).is_some() {
                return fmt_err(format!("duplicate tensor name '{}'", t.name));
            }
            if t.byte_len > 0 {
                intervals.push((t.byte_offset, t_end, t.name.as_str()));
            }
        }
        intervals.sort_unstable_by_key(|&(start, end, _)| (start, end));
        for pair in intervals.windows(2) {
            if pair[1].0 < pair[0].1 {
                return fmt_err(format!(
                    "overlapping tensor ranges between '{}' and '{}'",
                    pair[0].2, pair[1].2
                ));
            }
        }
        let manifest_bytes = serde_json::to_vec(&manifest)?;
        let header = NexusHeader {
            magic: NEXUS_MAGIC,
            flags: 0,
            alignment: 1,
            manifest_offset: NEXUS_HEADER_SIZE as u32,
            manifest_len: u32::try_from(manifest_bytes.len()).unwrap_or(u32::MAX),
            payload_offset: 0,
            payload_len: end,
            manifest_sha256: Sha256::digest(&manifest_bytes).into(),
        };
        Ok(Self {
            path,
            header,
            manifest,
            tensor_index,
            backing: Backing::Regions(regions),
            hot: std::sync::OnceLock::new(),
        })
    }

    /// `true` when this model was loaded directly from a GGUF / safetensors source rather than a `.nexus` file.
    pub fn is_direct(&self) -> bool {
        matches!(self.backing, Backing::Regions(_))
    }

    /// Bytes of the virtual payload held in RAM (transcoded at load) rather than mapped from disk. Zero for a
    /// `.nexus` file.
    pub fn owned_bytes(&self) -> u64 {
        match &self.backing {
            Backing::Mapped(_) => 0,
            Backing::Regions(rs) => rs
                .iter()
                .filter(|r| !matches!(r.data, DirectRegionData::Mapped(_)))
                .map(|r| r.data.bytes().len() as u64)
                .sum(),
        }
    }

    /// Returns the parsed 64-byte binary header.
    pub fn header(&self) -> &NexusHeader {
        &self.header
    }

    /// Returns the integrity-verified [`NexusManifest`].
    pub fn manifest(&self) -> &NexusManifest {
        &self.manifest
    }

    /// NFL-6: records the content digest of a directly loaded source (GGUF / safetensors) in its manifest, so the
    /// model has a stable identity for adapters and records. Only containers built from direct parts accept it: a
    /// `.nexus` / `.nxm` manifest is integrity-checked and never changed after loading (NIST SI-7).
    pub fn set_direct_source_digest(&mut self, digest: String) -> bool {
        if matches!(self.backing, Backing::Regions(_)) {
            self.manifest.source.digest = Some(digest);
            true
        } else {
            false
        }
    }

    /// Returns the total file size in bytes.
    pub fn file_size(&self) -> u64 {
        match &self.backing {
            Backing::Mapped(m) => m.len() as u64,
            Backing::Regions(_) => self.header.payload_len,
        }
    }

    /// Looks up a tensor entry by canonical name.
    pub fn tensor_entry(&self, name: &str) -> Option<&NexusTensorEntry> {
        self.tensor_index
            .get(name)
            .map(|&i| &self.manifest.tensors[i])
    }

    /// Returns the payload bytes of `entry`: the zero-copy slice of the mapping, or, when the opt-in DRV-5 hot cache
    /// is on and holds (or now copies) this tensor, an identical RAM copy.
    ///
    /// # Security
    /// Never hand the result of this function to `madvise(MADV_DONTNEED)` / `VirtualUnlock`: it may be heap memory
    /// (CWE-119). Use [`Self::tensor_file_bytes`] for that.
    pub fn tensor_bytes(&self, entry: &NexusTensorEntry) -> Result<&[u8]> {
        let mapped = self.tensor_file_bytes(entry)?;
        if let Some(hot) = self.hot.get() {
            if let Some(idx) = self.entry_index(entry) {
                if let Some(copy) = hot.get(idx, mapped) {
                    return Ok(copy);
                }
            }
        }
        Ok(mapped)
    }

    /// Index of `entry` in the manifest's tensor list when it is one of this file's own entries (found by address,
    /// so it costs no lookup); `None` for an entry from elsewhere.
    fn entry_index(&self, entry: &NexusTensorEntry) -> Option<usize> {
        let base = self.manifest.tensors.as_ptr() as usize;
        let size = std::mem::size_of::<NexusTensorEntry>().max(1);
        let off = (entry as *const NexusTensorEntry as usize).checked_sub(base)?;
        let idx = off / size;
        // SECURITY: confirm the address really is that element (CWE-125); safe code only.
        (off % size == 0).then_some(idx).filter(|&i| {
            self.manifest
                .tensors
                .get(i)
                .is_some_and(|e| std::ptr::eq(e, entry))
        })
    }

    /// DRV-5: turns on RAM copies of the named tensors (only file-backed ones are eligible; at most `budget` bytes;
    /// a tensor is copied on its `min_hits`-th read). Returns `false` when a cache was already installed (the first
    /// one stays, so slices handed out from it stay valid).
    ///
    /// # Security
    /// Budget bounded by the caller (CWE-400); unknown names are ignored; tensors in RAM buffers are not eligible.
    pub fn enable_hot_cache<S: AsRef<str>>(&self, names: &[S], budget: u64, min_hits: u32) -> bool {
        let mut eligible = vec![false; self.manifest.tensors.len()];
        for n in names {
            if let Some(&i) = self.tensor_index.get(n.as_ref()) {
                if self.tensor_is_file_backed(&self.manifest.tensors[i]) {
                    eligible[i] = true;
                }
            }
        }
        self.hot
            .set(crate::hot_cache::HotCache::new(eligible, budget, min_hits))
            .is_ok()
    }

    /// DRV-5: counters of the hot cache, or `None` when it is off.
    pub fn hot_cache_stats(&self) -> Option<crate::hot_cache::HotCacheStats> {
        self.hot.get().map(|h| h.stats())
    }

    /// Returns the zero-copy payload byte slice for `entry` directly from the mapping (or load region), never a
    /// DRV-5 RAM copy. Use this for anything that hands pages back to the OS.
    pub fn tensor_file_bytes(&self, entry: &NexusTensorEntry) -> Result<&[u8]> {
        let abs_start = (self.header.payload_offset as u64)
            .checked_add(entry.byte_offset)
            .ok_or_else(|| Error::Format("tensor abs_start overflow".into()))?;
        let abs_end = abs_start
            .checked_add(entry.byte_len)
            .ok_or_else(|| Error::Format("tensor abs_end overflow".into()))?;
        let start = usize::try_from(abs_start)
            .map_err(|_| Error::Format("tensor offset exceeds usize".into()))?;
        let end = usize::try_from(abs_end)
            .map_err(|_| Error::Format("tensor end exceeds usize".into()))?;
        match &self.backing {
            Backing::Mapped(mmap) => {
                if end > mmap.len() {
                    return fmt_err(format!(
                        "tensor '{}' range [{start}..{end}] out of mmap bounds ({})",
                        entry.name,
                        mmap.len()
                    ));
                }
                Ok(&mmap[start..end])
            }
            Backing::Regions(regions) => {
                // SECURITY: the range must lie inside one region (checked again here, CWE-125).
                let idx = regions.partition_point(|r| r.start <= abs_start);
                let region = idx
                    .checked_sub(1)
                    .and_then(|i| regions.get(i))
                    .ok_or_else(|| {
                        Error::Format(format!(
                            "tensor '{}' outside the loaded regions",
                            entry.name
                        ))
                    })?;
                let bytes = region.data.bytes();
                let lo = (abs_start - region.start) as usize;
                let hi = lo
                    .checked_add(entry.byte_len as usize)
                    .filter(|h| *h <= bytes.len())
                    .ok_or_else(|| {
                        Error::Format(format!("tensor '{}' crosses a loaded region", entry.name))
                    })?;
                Ok(&bytes[lo..hi])
            }
        }
    }

    /// True when `entry`'s bytes live in a read-only map of a file (a `.nexus` file, or a source tensor used in
    /// place by a direct load), false when they live in a RAM buffer (transcoded at load) or cannot be found.
    ///
    /// # Security
    /// Callers that hand pages back to the OS (`madvise(MADV_DONTNEED)`, NNS-9) must check this first: dropping
    /// pages of a RAM buffer would replace the weights with zeros (CWE-119 / CWE-1188), while a file map re-reads
    /// them from the file.
    pub fn tensor_is_file_backed(&self, entry: &NexusTensorEntry) -> bool {
        match &self.backing {
            Backing::Mapped(_) => true,
            Backing::Regions(regions) => {
                let abs = (self.header.payload_offset as u64).saturating_add(entry.byte_offset);
                let idx = regions.partition_point(|r| r.start <= abs);
                idx.checked_sub(1)
                    .and_then(|i| regions.get(i))
                    .is_some_and(|r| matches!(r.data, DirectRegionData::Mapped(_)))
            }
        }
    }

    /// Returns zero-copy `(scales_le_bytes, packed_bytes, group_size)` slices for a
    /// `Ternary2BitGrouped` tensor directly from `memmap2`.
    pub fn tensor_ternary_slices<'a>(
        &'a self,
        entry: &NexusTensorEntry,
    ) -> Result<(&'a [u8], &'a [u8], usize)> {
        if entry.dtype != NexusTensorDtype::Ternary2BitGrouped {
            return fmt_err(format!(
                "tensor '{}' is {:?}, not Ternary2BitGrouped",
                entry.name, entry.dtype
            ));
        }
        let raw = self.tensor_bytes(entry)?;
        let scales_len = entry.scales_byte_len.unwrap_or(0) as usize;
        let group_size = entry.group_size.unwrap_or(0);
        if scales_len > raw.len() || group_size == 0 {
            return fmt_err(format!(
                "corrupt Ternary2BitGrouped metadata for tensor '{}'",
                entry.name
            ));
        }
        Ok((&raw[..scales_len], &raw[scales_len..], group_size))
    }

    /// Decodes the named tensor to `Vec<f32>` (supports all 5 `.nexus` dtypes).
    pub fn read_tensor_f32(&self, name: &str) -> Result<Vec<f32>> {
        let entry = self
            .tensor_entry(name)
            .ok_or_else(|| Error::NotFound(format!(".nexus tensor '{name}' not found")))?;
        self.read_tensor_f32_entry(entry)
    }

    /// Decodes `entry` to `Vec<f32>`.
    pub fn read_tensor_f32_entry(&self, entry: &NexusTensorEntry) -> Result<Vec<f32>> {
        let raw = self.tensor_bytes(entry)?;
        let num_elems: usize = entry
            .shape
            .iter()
            .try_fold(1usize, |acc, &dim| acc.checked_mul(dim))
            .ok_or_else(|| {
                Error::Format(format!(
                    "tensor '{}' shape {:?} element count overflows usize",
                    entry.name, entry.shape
                ))
            })?;
        if let Some(ty) = entry.dtype.ggml_type() {
            return dequantize(ty, raw, num_elems);
        }
        // Grouped ternary weights: the only dtype without a GGML block layout.
        if entry.shape.len() != 2 {
            return fmt_err(format!(
                "Ternary2BitGrouped tensor '{}' must be 2D, got {:?}",
                entry.name, entry.shape
            ));
        }
        let (scales_bytes, packed, group_size) = self.tensor_ternary_slices(entry)?;
        Ok(dequantize_grouped_bytes(
            entry.shape[0],
            entry.shape[1],
            group_size,
            scales_bytes,
            packed,
        )?)
    }
}

#[cfg(test)]
mod header_tests {
    use super::*;

    #[test]
    fn publish_no_replace_keeps_an_existing_output_and_its_bytes() {
        // Remediation backlog item 5: the published file appears only when the name is free; an existing output
        // (or a link placed there) is never replaced, and the staging file does not linger after a refusal.
        let dir =
            std::env::temp_dir().join(format!("nexus-publish-{}-{}", std::process::id(), line!()));
        fs::create_dir_all(&dir).unwrap();
        let dst = dir.join("out.nexus");
        let t1 = dir.join(".out.a.tmp");
        fs::write(&t1, b"first").unwrap();
        publish_no_replace(&t1, &dst).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), b"first");
        assert!(!t1.exists());
        let t2 = dir.join(".out.b.tmp");
        fs::write(&t2, b"second").unwrap();
        let err = publish_no_replace(&t2, &dst).unwrap_err().to_string();
        assert!(err.contains("already exists"), "{err}");
        assert_eq!(
            fs::read(&dst).unwrap(),
            b"first",
            "the existing output must keep its bytes"
        );
        assert!(!t2.exists(), "the refused staging file is removed");
        #[cfg(unix)]
        {
            let victim = dir.join("victim.txt");
            fs::write(&victim, b"keep").unwrap();
            let link = dir.join("link.nexus");
            std::os::unix::fs::symlink(&victim, &link).unwrap();
            let t3 = dir.join(".out.c.tmp");
            fs::write(&t3, b"third").unwrap();
            assert!(publish_no_replace(&t3, &link).is_err());
            assert_eq!(
                fs::read(&victim).unwrap(),
                b"keep",
                "a symlink at the output is never followed"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn payload_alignment_and_manifest_boundaries_are_validated() {
        let mut header = NexusHeader {
            magic: NEXUS_MAGIC,
            flags: 0,
            alignment: 1,
            manifest_offset: NEXUS_HEADER_SIZE as u32,
            manifest_len: 1,
            payload_offset: 65,
            payload_len: 0,
            manifest_sha256: [0; 32],
        };
        for alignment in [1u16, 2, 64, 32768] {
            header.alignment = alignment;
            let a = u32::from(alignment);
            header.payload_offset = 65u32.div_ceil(a) * a;
            assert_eq!(NexusHeader::from_bytes(&header.to_bytes()).unwrap(), header);
            if alignment > 1 {
                header.payload_offset += 1;
                assert!(NexusHeader::from_bytes(&header.to_bytes()).is_err());
            }
        }
        header.alignment = 0;
        assert!(NexusHeader::from_bytes(&header.to_bytes()).is_err());
        header.alignment = 3;
        assert!(NexusHeader::from_bytes(&header.to_bytes()).is_err());
        header.alignment = 1;
        header.payload_offset = 64;
        assert!(NexusHeader::from_bytes(&header.to_bytes()).is_err());
    }
}
