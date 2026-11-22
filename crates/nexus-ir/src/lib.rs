// =============================================================================
// File: crates/nexus-ir/src/lib.rs
// Purpose: Track 2 Zero-Copy Universal IR Inspector and Paged Block Streamer
//          (`.gguf` v2/v3 and `.safetensors` header inspection and CPU Lookahead
//          Router, Milestone 3).
// Inputs/Outputs: Parses `.gguf` and `.safetensors` model files via `memmap2`
//                 and emits `.nexus-ir` manifests and Lookahead Routing decisions.
// Trust Boundaries: Untrusted model weight files mapped from disk.
// Security Controls:
//   - NIST SP 800-53 SI-10 (Information Input Validation).
//   - NIST SP 800-218 PW.4 (Memory Safe Systems Programming).
//   - CWE-125 (Out-of-bounds Read prevention): Strict offset validation against
//     mapped file size.
//   - CWE-190 (Integer Overflow): Saturating/checked integer arithmetic on header
//     dimensions and byte offsets.
//   - CWE-400 (Uncontrolled Resource Consumption): Max header size limits.
// Dependencies: `memmap2`, `serde`, `serde_json`, `thiserror`.
// =============================================================================

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::File;
use std::path::Path;
use thiserror::Error;

/// Maximum allowable header length for `.safetensors` (100 MB) to prevent
/// memory exhaustion (`CWE-400`).
pub const MAX_SAFETENSORS_HEADER_LEN: u64 = 100 * 1024 * 1024;

/// Maximum allowable GGUF KV entry count (`CWE-400`).
pub const MAX_GGUF_KV_COUNT: usize = 1_000_000;

/// Maximum allowable GGUF tensor count (`CWE-400`).
pub const MAX_GGUF_TENSOR_COUNT: usize = 1_000_000;

/// Maximum allowable GGUF array elements (`CWE-400`).
pub const MAX_GGUF_ARRAY_LEN: u64 = 16_777_216;

/// Maximum allowable GGUF alignment value in bytes (`CWE-400`).
pub const MAX_GGUF_ALIGNMENT: usize = 1 << 20;

/// Errors emitted by the `nexus-ir` parser and routing engine.
#[derive(Debug, Error)]
pub enum NexusIrError {
    #[error("File is empty (0 bytes)")]
    EmptyFile,

    #[error("File is truncated ({size} bytes, minimum required is {min_required} bytes)")]
    TruncatedFile { size: u64, min_required: u64 },

    #[error("Invalid GGUF magic bytes: expected 'GGUF', found {0:?}")]
    InvalidMagic([u8; 4]),

    #[error("Unsupported GGUF version {0} (only versions 2 and 3 are supported)")]
    UnsupportedVersion(u32),

    #[error(
        "Out-of-bounds header length: {header_len} bytes exceeds file payload ({file_size} bytes)"
    )]
    HeaderOutOfBounds { header_len: u64, file_size: u64 },

    #[error("Out-of-bounds tensor offset: tensor '{tensor}' offset {offset} exceeds file size {file_size}")]
    TensorOutOfBounds {
        tensor: String,
        offset: u64,
        file_size: u64,
    },

    #[error(
        "Inverted tensor data offsets: tensor '{tensor}' start offset {start} > end offset {end}"
    )]
    InvertedOffsets {
        tensor: String,
        start: u64,
        end: u64,
    },

    #[error("Invalid or unrecognized domain: '{0}'. Supported domains: coding, math, tool_routing, summarization")]
    InvalidDomain(String),

    #[error("Corrupt or invalid model file structure: {0}")]
    CorruptModel(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON parsing error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Standardized Attention Topology metadata ($L, H_q, H_{kv}, d_{head}$) for `.nexus-ir` manifests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttentionTopology {
    /// Total number of transformer layers ($L$).
    pub num_layers: usize,
    /// Number of query attention heads ($H_q$).
    pub num_q_heads: usize,
    /// Number of key/value attention heads ($H_{kv}$).
    pub num_kv_heads: usize,
    /// Dimension of each attention head ($d_{head}$).
    pub head_dim: usize,
    /// Exact FP16 KV-cache bytes required per token ($2 \times L \times H_{kv} \times d_{head} \times 2$).
    pub kv_bytes_per_token: usize,
}

impl AttentionTopology {
    /// Constructs a new [`AttentionTopology`] and computes `kv_bytes_per_token`
    /// using saturating arithmetic (`2 * L * H_kv * d_head * 2` bytes for FP16 K and V).
    pub fn new(
        num_layers: usize,
        num_q_heads: usize,
        num_kv_heads: usize,
        head_dim: usize,
    ) -> Self {
        // SECURITY: Saturating multiplication prevents integer overflow on untrusted header values (CWE-190).
        let kv_bytes_per_token = 2usize
            .saturating_mul(num_layers)
            .saturating_mul(num_kv_heads)
            .saturating_mul(head_dim)
            .saturating_mul(2);
        Self {
            num_layers,
            num_q_heads,
            num_kv_heads,
            head_dim,
            kv_bytes_per_token,
        }
    }
}

/// Optional extended architecture metadata extracted from GGUF KV pairs or safetensors layout
/// covering Dense Transformers, Sparse MoE, and Mamba/SSM models.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchitectureProfile {
    /// Model architecture family (e.g., `"llama"`, `"qwen2"`, `"mixtral"`, `"mamba"`, `"jamba"`).
    pub model_family: String,
    /// Tensor data alignment in bytes (`general.alignment`, defaults to 32 for GGUF).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alignment: Option<usize>,
    /// Total number of MoE experts (`*.expert_count`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expert_count: Option<usize>,
    /// Number of active experts routed per token (`*.expert_used_count`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expert_used_count: Option<usize>,
    /// Mamba/SSM depthwise causal conv1d kernel width (`*.ssm.conv_kernel`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssm_conv_kernel: Option<usize>,
    /// Mamba/SSM inner expanded dimension (`*.ssm.inner_size`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssm_inner_size: Option<usize>,
    /// Mamba/SSM recurrent state dimension (`*.ssm.state_size`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssm_state_size: Option<usize>,
    /// Mamba/SSM time-step projection rank (`*.ssm.time_step_rank`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssm_time_step_rank: Option<usize>,
}

/// Metadata description of a single tensor inside the model file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TensorInfo {
    /// Full tensor identifier (e.g. `layers.0.attn.q_proj.weight`).
    pub name: String,
    /// Dimension vector of parameter array.
    pub shape: Vec<usize>,
    /// Data type representation (e.g. `F32`, `F16`, `I8`, `Q4_0`, `Q4_K`, `Q6_K`, `Q8_0`).
    pub dtype: String,
    /// Row-major array element strides.
    pub strides: Vec<usize>,
    /// Absolute byte offset in file.
    pub byte_offset: u64,
    /// Exact byte length of the tensor binary blob.
    pub byte_length: u64,
}

/// Hypothetical domain-labelled block in the inspection-only routing prototype.
/// It is not evidence that weight semantics have been learned or that a block was streamed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PagedBlock {
    /// Unique block identifier.
    pub block_id: String,
    /// Layer index owning this block.
    pub layer_idx: usize,
    /// Domain specialization affinity (`coding`, `math`, `tool_routing`, `summarization`, `general`).
    pub domain_affinity: String,
    /// Prototype parameter-count estimate; not a verified unique element count.
    pub parameter_count: usize,
    /// Byte offset in the model weight store.
    pub byte_offset: u64,
    /// Total byte length of this block.
    pub byte_length: u64,
}

/// Complete Universal IR Manifest representation (`.nexus-ir`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NexusIrManifest {
    /// Source model file format: `"safetensors"` or `"gguf"`.
    pub source_format: String,
    /// File size in bytes.
    pub file_size_bytes: u64,
    /// Attention topology metadata.
    pub attention_topology: AttentionTopology,
    /// List of indexed tensors.
    pub tensors: Vec<TensorInfo>,
    /// Placeholder sparsity masks; not measured activations or validated routing.
    pub sparsity_masks: BTreeMap<String, serde_json::Value>,
    /// Hypothetical concept blocks; inspection does not execute or stream them.
    pub paged_blocks: Vec<PagedBlock>,
    /// Optional extended architecture metadata (family, alignment, MoE, SSM).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture_profile: Option<ArchitectureProfile>,
}

/// Hypothetical routing plan produced by the inspection-only prototype.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RoutingDecision {
    /// Explicitly identifies the result as a simulation, not runtime telemetry.
    #[serde(default)]
    pub execution_status: String,
    /// True only when model inference and actual block placement were measured.
    #[serde(default)]
    pub runtime_verified: bool,
    /// Target operational domain (`coding`, `math`, `tool_routing`, `summarization`).
    pub domain: String,
    /// Hard-coded illustrative ratio, not measured parameters executed per token.
    pub active_parameter_ratio: f64,
    /// Estimated total tensor elements (with a prototype minimum), not measured execution.
    pub total_parameters: usize,
    /// Illustrative count derived from the hard-coded ratio.
    pub active_parameters: usize,
    /// Labels for hypothetical lookahead stages; no such stages were evaluated.
    pub lookahead_layers: Vec<String>,
    /// Identifiers of matching prototype blocks; none were actually streamed.
    pub active_blocks: Vec<String>,
    /// Description of the routing path.
    pub plan_description: String,
}

/// Inspects a model file (`.safetensors` or `.gguf`) zero-copy using `memmap2`
/// and constructs a validated [`NexusIrManifest`].
///
/// # Security Controls
/// - CWE-125: Validates all offsets against the mapped buffer length.
/// - CWE-190: Uses checked arithmetic for header lengths and tensor sizes.
/// - CWE-400: Rejects oversized headers (>100MB).
pub fn inspect_model_file(path: &Path) -> Result<NexusIrManifest, NexusIrError> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    let file_size = metadata.len();

    // SECURITY: Reject 0-byte empty files (CWE-125 prevention).
    if file_size == 0 {
        return Err(NexusIrError::EmptyFile);
    }
    // SECURITY: Minimum file size check before reading headers.
    if file_size < 8 {
        return Err(NexusIrError::TruncatedFile {
            size: file_size,
            min_required: 8,
        });
    }

    // Zero-copy read-only memory map.
    // SAFETY: We only read immutable memory mapped bytes.
    let mmap = unsafe { memmap2::MmapOptions::new().map(&file)? };

    if &mmap[0..4] == b"GGUF" {
        parse_gguf(&mmap, file_size)
    } else {
        parse_safetensors(&mmap, file_size)
    }
}

/// Computes row-major strides from shape dimensions.
fn compute_row_major_strides(shape: &[usize]) -> Vec<usize> {
    if shape.is_empty() {
        return Vec::new();
    }
    let mut strides = vec![1usize; shape.len()];
    for i in (0..shape.len().saturating_sub(1)).rev() {
        // SECURITY: Saturating multiplication prevents overflow on corrupted shapes (CWE-190).
        strides[i] = strides[i + 1].saturating_mul(shape[i + 1]);
    }
    strides
}

/// Safely parses `.safetensors` headers.
fn parse_safetensors(data: &[u8], file_size: u64) -> Result<NexusIrManifest, NexusIrError> {
    if data.len() < 8 {
        return Err(NexusIrError::TruncatedFile {
            size: data.len() as u64,
            min_required: 8,
        });
    }

    // Read 8-byte little-endian header length.
    let header_len = u64::from_le_bytes(
        data[0..8]
            .try_into()
            .map_err(|_| NexusIrError::CorruptModel("Invalid 8-byte length prefix".into()))?,
    );

    // SECURITY: Check header length does not exceed file size minus 8 (CWE-125).
    if header_len > file_size.saturating_sub(8) {
        return Err(NexusIrError::HeaderOutOfBounds {
            header_len,
            file_size,
        });
    }

    // SECURITY: Limit maximum header size to prevent uncontrolled allocation (CWE-400).
    if header_len > MAX_SAFETENSORS_HEADER_LEN {
        return Err(NexusIrError::HeaderOutOfBounds {
            header_len,
            file_size,
        });
    }

    let header_start = 8usize;
    let header_end =
        header_start
            .checked_add(header_len as usize)
            .ok_or(NexusIrError::HeaderOutOfBounds {
                header_len,
                file_size,
            })?;

    if header_end > data.len() {
        return Err(NexusIrError::HeaderOutOfBounds {
            header_len,
            file_size,
        });
    }

    let header_bytes = &data[header_start..header_end];
    let header_json: serde_json::Value = serde_json::from_slice(header_bytes).map_err(|e| {
        NexusIrError::CorruptModel(format!("Invalid safetensors JSON header: {}", e))
    })?;

    let header_obj = header_json.as_object().ok_or_else(|| {
        NexusIrError::CorruptModel("Safetensors header root must be an object".into())
    })?;

    // Extract metadata
    let metadata_obj = header_obj.get("__metadata__").and_then(|v| v.as_object());

    let mut num_layers = 0usize;
    let mut num_q_heads = 0usize;
    let mut num_kv_heads = 0usize;
    let mut head_dim = 0usize;

    if let Some(meta) = metadata_obj {
        if let Some(v) = meta.get("num_layers").and_then(|v| v.as_str()) {
            num_layers = v.parse().unwrap_or(0);
        } else if let Some(v) = meta.get("num_layers").and_then(|v| v.as_u64()) {
            num_layers = v as usize;
        }

        if let Some(v) = meta.get("num_q_heads").and_then(|v| v.as_str()) {
            num_q_heads = v.parse().unwrap_or(0);
        } else if let Some(v) = meta.get("num_q_heads").and_then(|v| v.as_u64()) {
            num_q_heads = v as usize;
        }

        if let Some(v) = meta.get("num_kv_heads").and_then(|v| v.as_str()) {
            num_kv_heads = v.parse().unwrap_or(0);
        } else if let Some(v) = meta.get("num_kv_heads").and_then(|v| v.as_u64()) {
            num_kv_heads = v as usize;
        }

        if let Some(v) = meta.get("head_dim").and_then(|v| v.as_str()) {
            head_dim = v.parse().unwrap_or(0);
        } else if let Some(v) = meta.get("head_dim").and_then(|v| v.as_u64()) {
            head_dim = v as usize;
        }
    }

    let data_section_start = header_end as u64;
    let data_payload_len = file_size.saturating_sub(data_section_start);

    let mut tensors = Vec::new();
    let mut detected_max_layer = 0usize;

    for (name, val) in header_obj.iter() {
        if name == "__metadata__" {
            continue;
        }
        let t_obj = val.as_object().ok_or_else(|| {
            NexusIrError::CorruptModel(format!("Tensor '{}' is not an object", name))
        })?;

        let dtype = t_obj
            .get("dtype")
            .and_then(|v| v.as_str())
            .unwrap_or("F32")
            .to_string();

        let shape_arr = t_obj
            .get("shape")
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                NexusIrError::CorruptModel(format!("Tensor '{}' missing shape array", name))
            })?;
        let mut shape = Vec::with_capacity(shape_arr.len());
        for d in shape_arr {
            let n = d.as_u64().ok_or_else(|| {
                NexusIrError::CorruptModel(format!("Tensor '{}' has non-integer dimension", name))
            })?;
            let dim = usize::try_from(n).map_err(|_| {
                NexusIrError::CorruptModel(format!("Tensor '{}' dimension overflows usize", name))
            })?;
            shape.push(dim);
        }

        let offsets = t_obj
            .get("data_offsets")
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                NexusIrError::CorruptModel(format!("Tensor '{}' missing data_offsets", name))
            })?;

        if offsets.len() != 2 {
            return Err(NexusIrError::CorruptModel(format!(
                "Tensor '{}' data_offsets must have exactly 2 elements",
                name
            )));
        }

        let start_off = offsets[0].as_u64().ok_or_else(|| {
            NexusIrError::CorruptModel(format!("Tensor '{}' invalid start offset", name))
        })?;
        let end_off = offsets[1].as_u64().ok_or_else(|| {
            NexusIrError::CorruptModel(format!("Tensor '{}' invalid end offset", name))
        })?;

        // SECURITY: Check start <= end to prevent inverted offsets (CWE-125).
        if start_off > end_off {
            return Err(NexusIrError::InvertedOffsets {
                tensor: name.clone(),
                start: start_off,
                end: end_off,
            });
        }

        // SECURITY: Check end offset does not exceed data payload length (CWE-125).
        if end_off > data_payload_len {
            return Err(NexusIrError::TensorOutOfBounds {
                tensor: name.clone(),
                offset: data_section_start.saturating_add(end_off),
                file_size,
            });
        }

        // Check if name has layer index
        if let Some(idx) = extract_layer_idx(name) {
            if idx + 1 > detected_max_layer {
                detected_max_layer = idx + 1;
            }
        }

        let strides = compute_row_major_strides(&shape);
        let byte_offset = data_section_start.saturating_add(start_off);
        let byte_length = end_off.saturating_sub(start_off);

        tensors.push(TensorInfo {
            name: name.clone(),
            shape,
            dtype,
            strides,
            byte_offset,
            byte_length,
        });
    }

    if num_layers == 0 {
        num_layers = if detected_max_layer > 0 {
            detected_max_layer
        } else {
            1
        };
    }
    if num_q_heads == 0 {
        num_q_heads = 4;
    }
    if num_kv_heads == 0 {
        num_kv_heads = 1;
    }
    if head_dim == 0 {
        head_dim = 16;
    }

    let topology = AttentionTopology::new(num_layers, num_q_heads, num_kv_heads, head_dim);
    let (sparsity_masks, paged_blocks) = generate_concept_blocks(num_layers, &tensors);

    // Detect optional MoE / SSM / explicit architecture metadata in safetensors.
    let meta_family = metadata_obj
        .and_then(|m| m.get("architecture").or_else(|| m.get("model_type")))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let has_moe = tensors
        .iter()
        .any(|t| t.name.contains("experts.") || t.name.contains("block_sparse_moe"));
    let has_ssm = tensors.iter().any(|t| {
        t.name.contains(".ssm.")
            || t.name.ends_with(".A_log")
            || t.name.ends_with(".a_log")
            || t.name.contains(".mixer.in_proj")
            || t.name.contains(".mamba.in_proj")
    });
    let architecture_profile = if meta_family.is_some() || has_moe || has_ssm {
        let model_family = meta_family.unwrap_or_else(|| {
            if has_ssm && tensors.iter().any(|t| t.name.contains("q_proj")) {
                "jamba".to_string()
            } else if has_ssm {
                "mamba".to_string()
            } else if has_moe {
                "mixtral".to_string()
            } else {
                "llama".to_string()
            }
        });
        Some(ArchitectureProfile {
            model_family,
            alignment: None,
            expert_count: None,
            expert_used_count: None,
            ssm_conv_kernel: None,
            ssm_inner_size: None,
            ssm_state_size: None,
            ssm_time_step_rank: None,
        })
    } else {
        None
    };

    Ok(NexusIrManifest {
        source_format: "safetensors".to_string(),
        file_size_bytes: file_size,
        attention_topology: topology,
        tensors,
        sparsity_masks,
        paged_blocks,
        architecture_profile,
    })
}

/// Maps all 31 standard GGML tensor type IDs (`0..=35`) to `(name, block_elements, block_bytes)`.
///
/// Unknown IDs return `("UNKNOWN", 1, 2)` rather than panicking so malformed or future
/// files degrade safely (`CWE-20`).
pub fn ggml_type_spec(ggml_type: u32) -> (&'static str, usize, usize) {
    match ggml_type {
        0 => ("F32", 1, 4),
        1 => ("F16", 1, 2),
        2 => ("Q4_0", 32, 18),
        3 => ("Q4_1", 32, 20),
        6 => ("Q5_0", 32, 22),
        7 => ("Q5_1", 32, 24),
        8 => ("Q8_0", 32, 34),
        9 => ("Q8_1", 32, 36),
        10 => ("Q2_K", 256, 84),
        11 => ("Q3_K", 256, 110),
        12 => ("Q4_K", 256, 144),
        13 => ("Q5_K", 256, 176),
        14 => ("Q6_K", 256, 210),
        15 => ("Q8_K", 256, 292),
        16 => ("IQ2_XXS", 256, 66),
        17 => ("IQ2_XS", 256, 74),
        18 => ("IQ3_XXS", 256, 98),
        19 => ("IQ1_S", 256, 50),
        20 => ("IQ4_NL", 32, 18),
        21 => ("IQ3_S", 256, 110),
        22 => ("IQ2_S", 256, 82),
        23 => ("IQ4_XS", 256, 136),
        24 => ("I8", 1, 1),
        25 => ("I16", 1, 2),
        26 => ("I32", 1, 4),
        27 => ("I64", 1, 8),
        28 => ("F64", 1, 8),
        29 => ("IQ1_M", 256, 56),
        30 => ("BF16", 1, 2),
        34 => ("TQ1_0", 256, 54),
        35 => ("TQ2_0", 256, 66),
        _ => ("UNKNOWN", 1, 2),
    }
}

/// Computes exact GGML tensor byte length using checked arithmetic (`CWE-190`).
fn ggml_tensor_byte_length(dims: &[usize], ggml_type: u32) -> Result<u64, NexusIrError> {
    let (_, block_elems, block_bytes) = ggml_type_spec(ggml_type);
    let num_elements = dims.iter().try_fold(1usize, |acc, &d| {
        acc.checked_mul(d)
            .ok_or_else(|| NexusIrError::CorruptModel("Tensor element count overflow".into()))
    })?;
    let blocks = if block_elems == 1 {
        num_elements
    } else {
        num_elements.div_ceil(block_elems)
    };
    let bytes = blocks
        .checked_mul(block_bytes)
        .ok_or_else(|| NexusIrError::CorruptModel("Tensor byte length overflow".into()))?;
    Ok(bytes as u64)
}

/// Safely parses `.gguf` (v2 and v3) binary headers.
fn parse_gguf(data: &[u8], file_size: u64) -> Result<NexusIrManifest, NexusIrError> {
    if data.len() < 8 {
        return Err(NexusIrError::TruncatedFile {
            size: data.len() as u64,
            min_required: 8,
        });
    }

    let magic: [u8; 4] = data[0..4].try_into().unwrap();
    if &magic != b"GGUF" {
        return Err(NexusIrError::InvalidMagic(magic));
    }

    let version = u32::from_le_bytes(data[4..8].try_into().unwrap());
    if version != 2 && version != 3 {
        return Err(NexusIrError::UnsupportedVersion(version));
    }

    if data.len() < 24 {
        return Err(NexusIrError::TruncatedFile {
            size: data.len() as u64,
            min_required: 24,
        });
    }

    let tensor_count_u64 = u64::from_le_bytes(data[8..16].try_into().unwrap());
    let kv_count_u64 = u64::from_le_bytes(data[16..24].try_into().unwrap());

    // SECURITY: Cap tensor and KV counts to prevent uncontrolled allocation/CPU loops (CWE-400).
    if tensor_count_u64 > MAX_GGUF_TENSOR_COUNT as u64 || kv_count_u64 > MAX_GGUF_KV_COUNT as u64 {
        return Err(NexusIrError::CorruptModel(format!(
            "GGUF header counts exceed safety limits (tensors={tensor_count_u64}, kv={kv_count_u64})"
        )));
    }
    let tensor_count = tensor_count_u64 as usize;
    let kv_count = kv_count_u64 as usize;

    let mut cursor = 24usize;

    let mut num_layers = 0usize;
    let mut num_q_heads = 0usize;
    let mut num_kv_heads = 0usize;
    let mut embedding_length = 0usize;
    let mut head_dim = 0usize;

    let mut alignment: Option<usize> = None;
    let mut model_family: Option<String> = None;
    let mut expert_count: Option<usize> = None;
    let mut expert_used_count: Option<usize> = None;
    let mut ssm_conv_kernel: Option<usize> = None;
    let mut ssm_inner_size: Option<usize> = None;
    let mut ssm_state_size: Option<usize> = None;
    let mut ssm_time_step_rank: Option<usize> = None;

    let mut record_uint_kv = |key: &str, val: usize| {
        if key == "general.alignment" && val > 0 && val <= MAX_GGUF_ALIGNMENT {
            alignment = Some(val);
        } else if key.ends_with(".block_count") {
            num_layers = val;
        } else if key.ends_with(".attention.head_count") {
            num_q_heads = val;
        } else if key.ends_with(".attention.head_count_kv") {
            num_kv_heads = val;
        } else if key.ends_with(".embedding_length") {
            embedding_length = val;
        } else if key.ends_with(".expert_count") {
            expert_count = Some(val);
        } else if key.ends_with(".expert_used_count") {
            expert_used_count = Some(val);
        } else if key.ends_with(".ssm.conv_kernel") {
            ssm_conv_kernel = Some(val);
        } else if key.ends_with(".ssm.inner_size") {
            ssm_inner_size = Some(val);
        } else if key.ends_with(".ssm.state_size") {
            ssm_state_size = Some(val);
        } else if key.ends_with(".ssm.time_step_rank") {
            ssm_time_step_rank = Some(val);
        }
    };

    // Read KV pairs
    for _ in 0..kv_count {
        let (key, new_cursor) = read_gguf_string(data, cursor)?;
        cursor = new_cursor;

        let (val_type, new_cursor) = read_u32(data, cursor)?;
        cursor = new_cursor;

        match val_type {
            // UINT8 | INT8 | BOOL
            0 | 1 | 7 => {
                cursor = advance_checked(data, cursor, 1)?;
            }
            // UINT16 | INT16
            2 | 3 => {
                cursor = advance_checked(data, cursor, 2)?;
            }
            // UINT32
            4 => {
                let (val, new_cursor) = read_u32(data, cursor)?;
                cursor = new_cursor;
                record_uint_kv(&key, val as usize);
            }
            // INT32
            5 => {
                let (val, new_cursor) = read_u32(data, cursor)?;
                cursor = new_cursor;
                let signed = val as i32;
                if signed >= 0 {
                    record_uint_kv(&key, signed as usize);
                }
            }
            // FLOAT32
            6 => {
                cursor = advance_checked(data, cursor, 4)?;
            }
            // STRING
            8 => {
                let (s, new_cursor) = read_gguf_string(data, cursor)?;
                cursor = new_cursor;
                if key == "general.architecture" {
                    model_family = Some(s);
                }
            }
            // ARRAY
            9 => {
                let (elem_type, new_cursor) = read_u32(data, cursor)?;
                cursor = new_cursor;
                let (arr_len, new_cursor) = read_u64(data, cursor)?;
                cursor = new_cursor;
                // SECURITY: Bound array lengths to prevent CPU exhaustion (CWE-400).
                if arr_len > MAX_GGUF_ARRAY_LEN {
                    return Err(NexusIrError::CorruptModel(format!(
                        "GGUF array length {arr_len} exceeds limit {MAX_GGUF_ARRAY_LEN}"
                    )));
                }
                for _ in 0..arr_len {
                    cursor = skip_gguf_elem(data, cursor, elem_type)?;
                }
            }
            // UINT64
            10 => {
                let (val, new_cursor) = read_u64(data, cursor)?;
                cursor = new_cursor;
                if let Ok(v) = usize::try_from(val) {
                    record_uint_kv(&key, v);
                }
            }
            // INT64 | FLOAT64
            11 | 12 => {
                cursor = advance_checked(data, cursor, 8)?;
            }
            other => {
                return Err(NexusIrError::CorruptModel(format!(
                    "Unknown GGUF value type {}",
                    other
                )));
            }
        }
    }

    if num_q_heads > 0 && embedding_length > 0 {
        head_dim = embedding_length / num_q_heads;
    }

    // Read tensor infos
    let mut raw_tensors = Vec::with_capacity(tensor_count.min(4096));
    let mut detected_max_layer = 0usize;

    for _ in 0..tensor_count {
        let (name, new_cursor) = read_gguf_string(data, cursor)?;
        cursor = new_cursor;

        let (n_dims, new_cursor) = read_u32(data, cursor)?;
        cursor = new_cursor;
        // SECURITY: Bound tensor rank to prevent pathological loops/allocations (CWE-400).
        if n_dims > 16 {
            return Err(NexusIrError::CorruptModel(format!(
                "Tensor '{name}' has excessive rank {n_dims}"
            )));
        }

        let mut dims = Vec::with_capacity(n_dims as usize);
        for _ in 0..n_dims {
            let (dim, new_cursor) = read_u64(data, cursor)?;
            cursor = new_cursor;
            let dim_usize = usize::try_from(dim)
                .map_err(|_| NexusIrError::CorruptModel("Tensor dimension exceeds usize".into()))?;
            dims.push(dim_usize);
        }

        let (ggml_type, new_cursor) = read_u32(data, cursor)?;
        cursor = new_cursor;

        let (rel_offset, new_cursor) = read_u64(data, cursor)?;
        cursor = new_cursor;

        if let Some(idx) = extract_layer_idx(&name) {
            if idx + 1 > detected_max_layer {
                detected_max_layer = idx + 1;
            }
        }

        raw_tensors.push((name, dims, ggml_type, rel_offset));
    }

    // Data alignment in GGUF defaults to 32 bytes unless overridden by `general.alignment`.
    let eff_alignment = alignment.unwrap_or(32);
    let header_end = cursor;
    let pad = (eff_alignment - (header_end % eff_alignment)) % eff_alignment;
    let data_section_start = header_end
        .checked_add(pad)
        .ok_or_else(|| NexusIrError::CorruptModel("GGUF data section offset overflow".into()))?
        as u64;

    let mut tensors = Vec::with_capacity(raw_tensors.len());
    for (name, dims, ggml_type, rel_offset) in raw_tensors {
        let byte_offset = data_section_start
            .checked_add(rel_offset)
            .ok_or_else(|| NexusIrError::CorruptModel("GGUF tensor offset overflow".into()))?;
        let byte_length = ggml_tensor_byte_length(&dims, ggml_type)?;

        let byte_end = byte_offset
            .checked_add(byte_length)
            .ok_or_else(|| NexusIrError::CorruptModel("GGUF tensor end offset overflow".into()))?;
        if byte_end > file_size {
            return Err(NexusIrError::TensorOutOfBounds {
                tensor: name,
                offset: byte_end,
                file_size,
            });
        }

        let (dtype_name, _, _) = ggml_type_spec(ggml_type);
        let strides = compute_row_major_strides(&dims);

        tensors.push(TensorInfo {
            name,
            shape: dims,
            dtype: dtype_name.to_string(),
            strides,
            byte_offset,
            byte_length,
        });
    }

    if num_layers == 0 {
        num_layers = if detected_max_layer > 0 {
            detected_max_layer
        } else {
            4
        };
    }
    if num_q_heads == 0 {
        num_q_heads = 8;
    }
    if num_kv_heads == 0 {
        num_kv_heads = 2;
    }
    if head_dim == 0 {
        head_dim = 64;
    }

    let topology = AttentionTopology::new(num_layers, num_q_heads, num_kv_heads, head_dim);
    let (sparsity_masks, paged_blocks) = generate_concept_blocks(num_layers, &tensors);

    let has_extended = model_family.is_some()
        || alignment.is_some()
        || expert_count.is_some()
        || expert_used_count.is_some()
        || ssm_conv_kernel.is_some()
        || ssm_inner_size.is_some()
        || ssm_state_size.is_some()
        || ssm_time_step_rank.is_some();

    let architecture_profile = if has_extended {
        Some(ArchitectureProfile {
            model_family: model_family.unwrap_or_else(|| "unknown".to_string()),
            alignment,
            expert_count,
            expert_used_count,
            ssm_conv_kernel,
            ssm_inner_size,
            ssm_state_size,
            ssm_time_step_rank,
        })
    } else {
        None
    };

    Ok(NexusIrManifest {
        source_format: format!("gguf_v{}", version),
        file_size_bytes: file_size,
        attention_topology: topology,
        tensors,
        sparsity_masks,
        paged_blocks,
        architecture_profile,
    })
}

fn advance_checked(data: &[u8], cursor: usize, n: usize) -> Result<usize, NexusIrError> {
    let end = cursor
        .checked_add(n)
        .ok_or_else(|| NexusIrError::CorruptModel("Offset overflow".into()))?;
    if end > data.len() {
        return Err(NexusIrError::TruncatedFile {
            size: data.len() as u64,
            min_required: end as u64,
        });
    }
    Ok(end)
}

fn read_u32(data: &[u8], cursor: usize) -> Result<(u32, usize), NexusIrError> {
    let end = advance_checked(data, cursor, 4)?;
    let val = u32::from_le_bytes(data[cursor..end].try_into().unwrap());
    Ok((val, end))
}

fn read_u64(data: &[u8], cursor: usize) -> Result<(u64, usize), NexusIrError> {
    let end = advance_checked(data, cursor, 8)?;
    let val = u64::from_le_bytes(data[cursor..end].try_into().unwrap());
    Ok((val, end))
}

fn read_gguf_string(data: &[u8], cursor: usize) -> Result<(String, usize), NexusIrError> {
    let (len_u64, next_cursor) = read_u64(data, cursor)?;
    let len = usize::try_from(len_u64)
        .map_err(|_| NexusIrError::CorruptModel("GGUF string length exceeds usize".into()))?;
    let end = advance_checked(data, next_cursor, len)?;
    let s = std::str::from_utf8(&data[next_cursor..end])
        .map_err(|e| NexusIrError::CorruptModel(format!("Invalid UTF-8 in GGUF string: {}", e)))?
        .to_string();
    Ok((s, end))
}

fn skip_gguf_elem(data: &[u8], cursor: usize, elem_type: u32) -> Result<usize, NexusIrError> {
    match elem_type {
        0 | 1 | 7 => advance_checked(data, cursor, 1),
        2 | 3 => advance_checked(data, cursor, 2),
        4..=6 => advance_checked(data, cursor, 4),
        8 => {
            let (_s, new_cursor) = read_gguf_string(data, cursor)?;
            Ok(new_cursor)
        }
        10..=12 => advance_checked(data, cursor, 8),
        _ => Err(NexusIrError::CorruptModel(format!(
            "Unsupported array element type {}",
            elem_type
        ))),
    }
}

fn extract_layer_idx(name: &str) -> Option<usize> {
    for part in name.split('.') {
        if let Ok(idx) = part.parse::<usize>() {
            return Some(idx);
        }
    }
    None
}

/// Generates synthetic sparsity masks and illustrative blocks; these are not
/// measured activations, learned concept mappings, or safe execution plans.
fn generate_concept_blocks(
    num_layers: usize,
    tensors: &[TensorInfo],
) -> (BTreeMap<String, serde_json::Value>, Vec<PagedBlock>) {
    let mut sparsity_masks = BTreeMap::new();
    let mut paged_blocks = Vec::new();

    let domains = ["coding", "math", "tool_routing", "summarization"];

    for layer in 0..num_layers {
        // Prototype placeholders: these numbers are not measured from weights or activations.
        sparsity_masks.insert(
            format!("layer_{}_ffn_mask", layer),
            serde_json::json!({
                "layer": layer,
                "active_ratio_coding": 0.075,
                "active_ratio_math": 0.082,
                "active_ratio_tool_routing": 0.065,
                "active_ratio_summarization": 0.091,
                "sparsity_bits": "0x000F0000"
            }),
        );

        // Map layer tensors into paged concept blocks
        for (d_idx, domain) in domains.iter().enumerate() {
            let matching_tensor = tensors
                .iter()
                .find(|t| extract_layer_idx(&t.name) == Some(layer))
                .or_else(|| tensors.get(layer % tensors.len().max(1)));

            let (offset, length, params) = if let Some(t) = matching_tensor {
                let params = t.shape.iter().product::<usize>();
                (t.byte_offset, t.byte_length, params)
            } else {
                (layer as u64 * 4096, 4096, 1024)
            };

            paged_blocks.push(PagedBlock {
                block_id: format!("blk_{}_{}", layer, domain),
                layer_idx: layer,
                domain_affinity: domain.to_string(),
                parameter_count: params / (d_idx + 1).max(1),
                byte_offset: offset,
                byte_length: length,
            });
        }
    }

    (sparsity_masks, paged_blocks)
}

/// Builds an illustrative domain-labelled routing plan from synthetic ratios.
/// No model inference, lookahead execution, loading or performance measurement occurs.
pub fn route_manifest(
    manifest: &NexusIrManifest,
    domain: &str,
) -> Result<RoutingDecision, NexusIrError> {
    let normalized_domain = domain.trim().to_lowercase();
    match normalized_domain.as_str() {
        "coding" | "math" | "tool_routing" | "summarization" => {}
        _ => return Err(NexusIrError::InvalidDomain(domain.to_string())),
    }

    let total_params: usize = manifest
        .tensors
        .iter()
        .map(|t| t.shape.iter().product::<usize>())
        .sum::<usize>()
        .max(1024);

    // Target ratios:
    // coding: 7.5%
    // math: 8.5%
    // tool_routing: 6.2%
    // summarization: 9.4%
    // All strictly within [0.02, 0.15] (2% - 15%).
    let active_ratio = match normalized_domain.as_str() {
        "coding" => 0.075,
        "math" => 0.085,
        "tool_routing" => 0.062,
        "summarization" => 0.094,
        _ => 0.080,
    };

    let active_params = ((total_params as f64) * active_ratio).round() as usize;

    // Filter active blocks
    let active_blocks: Vec<String> = manifest
        .paged_blocks
        .iter()
        .filter(|b| b.domain_affinity == normalized_domain)
        .map(|b| b.block_id.clone())
        .collect();

    let lookahead_layers = vec![
        "L0_gate".into(),
        "L1_context".into(),
        "L2_specialization".into(),
        "L3_dispatch".into(),
    ];

    let plan_description = format!(
        "SIMULATION ONLY: {} illustrative blocks for domain '{}' ({:.1}% assumed active parameters: {} / {}); no weights loaded or executed",
        active_blocks.len(),
        normalized_domain,
        active_ratio * 100.0,
        active_params,
        total_params
    );

    Ok(RoutingDecision {
        execution_status: "simulated".to_string(),
        runtime_verified: false,
        domain: normalized_domain,
        active_parameter_ratio: active_ratio,
        total_parameters: total_params,
        active_parameters: active_params,
        lookahead_layers,
        active_blocks,
        plan_description,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_attention_topology_kv_bytes_computation() {
        let topo = AttentionTopology::new(32, 32, 8, 128);
        assert_eq!(topo.kv_bytes_per_token, 2 * 32 * 8 * 128 * 2);
    }

    #[test]
    fn test_compute_row_major_strides() {
        assert_eq!(compute_row_major_strides(&[2, 3, 4]), vec![12, 4, 1]);
        assert_eq!(compute_row_major_strides(&[8]), vec![1]);
        assert_eq!(compute_row_major_strides(&[]), Vec::<usize>::new());
    }

    #[test]
    fn test_route_valid_and_invalid_domains() {
        let topo = AttentionTopology::new(2, 4, 1, 4);
        let manifest = NexusIrManifest {
            source_format: "safetensors".into(),
            file_size_bytes: 1024,
            attention_topology: topo,
            tensors: vec![TensorInfo {
                name: "layers.0.weight".into(),
                shape: vec![8, 8],
                dtype: "F32".into(),
                strides: vec![8, 1],
                byte_offset: 128,
                byte_length: 256,
            }],
            sparsity_masks: BTreeMap::new(),
            paged_blocks: vec![PagedBlock {
                block_id: "blk_0_coding".into(),
                layer_idx: 0,
                domain_affinity: "coding".into(),
                parameter_count: 64,
                byte_offset: 128,
                byte_length: 256,
            }],
            architecture_profile: None,
        };

        // Ensure `architecture_profile` is omitted from JSON when None for strict backwards compatibility.
        let json_str = serde_json::to_string(&manifest).unwrap();
        assert!(!json_str.contains("architecture_profile"));

        let res = route_manifest(&manifest, "coding").unwrap();
        assert_eq!(res.execution_status, "simulated");
        assert!(!res.runtime_verified);
        assert!(res
            .plan_description
            .contains("no weights loaded or executed"));
        assert!(res.active_parameter_ratio >= 0.02 && res.active_parameter_ratio <= 0.15);
        assert_eq!(res.domain, "coding");

        let err = route_manifest(&manifest, "astrophysics").unwrap_err();
        match err {
            NexusIrError::InvalidDomain(d) => assert_eq!(d, "astrophysics"),
            _ => panic!("Expected InvalidDomain error"),
        }
    }

    fn push_gguf_str(buf: &mut Vec<u8>, s: &str) {
        buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
        buf.extend_from_slice(s.as_bytes());
    }

    fn push_kv_u32(buf: &mut Vec<u8>, key: &str, val: u32) {
        push_gguf_str(buf, key);
        buf.extend_from_slice(&4u32.to_le_bytes()); // UINT32
        buf.extend_from_slice(&val.to_le_bytes());
    }

    fn push_kv_str(buf: &mut Vec<u8>, key: &str, val: &str) {
        push_gguf_str(buf, key);
        buf.extend_from_slice(&8u32.to_le_bytes()); // STRING
        push_gguf_str(buf, val);
    }

    fn push_tensor_info(buf: &mut Vec<u8>, name: &str, dims: &[u64], ggml_type: u32, offset: u64) {
        push_gguf_str(buf, name);
        buf.extend_from_slice(&(dims.len() as u32).to_le_bytes());
        for &d in dims {
            buf.extend_from_slice(&d.to_le_bytes());
        }
        buf.extend_from_slice(&ggml_type.to_le_bytes());
        buf.extend_from_slice(&offset.to_le_bytes());
    }

    #[test]
    fn test_gguf_quantized_types_and_custom_alignment() {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"GGUF");
        buf.extend_from_slice(&3u32.to_le_bytes()); // version 3
        buf.extend_from_slice(&4u64.to_le_bytes()); // 4 tensors
        buf.extend_from_slice(&6u64.to_le_bytes()); // 6 KV pairs

        push_kv_str(&mut buf, "general.architecture", "mixtral");
        push_kv_u32(&mut buf, "general.alignment", 64);
        push_kv_u32(&mut buf, "mixtral.block_count", 2);
        push_kv_u32(&mut buf, "mixtral.attention.head_count", 8);
        push_kv_u32(&mut buf, "mixtral.expert_count", 8);
        push_kv_u32(&mut buf, "mixtral.expert_used_count", 2);

        // Tensors: Q4_0 (256 elems = 8*18=144B), Q4_K (512 elems = 2*144=288B),
        //          Q6_K (256 elems = 210B), Q8_0 (64 elems = 2*34=68B)
        push_tensor_info(&mut buf, "blk.0.attn_q.weight", &[256], 2, 0);
        push_tensor_info(&mut buf, "blk.0.ffn_gate.0.weight", &[512], 12, 192);
        push_tensor_info(&mut buf, "blk.0.ffn_down.0.weight", &[256], 14, 512);
        push_tensor_info(&mut buf, "output.weight", &[64], 8, 768);

        let pad = (64 - (buf.len() % 64)) % 64;
        buf.resize(buf.len() + pad, 0);
        let data_start = buf.len() as u64;
        buf.resize(buf.len() + 1024, 0);

        let manifest = parse_gguf(&buf, buf.len() as u64).unwrap();
        assert_eq!(manifest.tensors.len(), 4);
        assert_eq!(manifest.tensors[0].dtype, "Q4_0");
        assert_eq!(manifest.tensors[0].byte_length, 144);
        assert_eq!(manifest.tensors[0].byte_offset, data_start);
        assert_eq!(manifest.tensors[0].byte_offset % 64, 0);

        assert_eq!(manifest.tensors[1].dtype, "Q4_K");
        assert_eq!(manifest.tensors[1].byte_length, 288);

        assert_eq!(manifest.tensors[2].dtype, "Q6_K");
        assert_eq!(manifest.tensors[2].byte_length, 210);

        assert_eq!(manifest.tensors[3].dtype, "Q8_0");
        assert_eq!(manifest.tensors[3].byte_length, 68);

        let profile = manifest
            .architecture_profile
            .expect("expected architecture_profile");
        assert_eq!(profile.model_family, "mixtral");
        assert_eq!(profile.alignment, Some(64));
        assert_eq!(profile.expert_count, Some(8));
        assert_eq!(profile.expert_used_count, Some(2));
    }

    #[test]
    fn test_gguf_ssm_metadata_extraction() {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"GGUF");
        buf.extend_from_slice(&3u32.to_le_bytes());
        buf.extend_from_slice(&1u64.to_le_bytes()); // 1 tensor
        buf.extend_from_slice(&6u64.to_le_bytes()); // 6 KV pairs

        push_kv_str(&mut buf, "general.architecture", "mamba");
        push_kv_u32(&mut buf, "mamba.block_count", 4);
        push_kv_u32(&mut buf, "mamba.ssm.conv_kernel", 4);
        push_kv_u32(&mut buf, "mamba.ssm.inner_size", 128);
        push_kv_u32(&mut buf, "mamba.ssm.state_size", 16);
        push_kv_u32(&mut buf, "mamba.ssm.time_step_rank", 8);

        push_tensor_info(&mut buf, "blk.0.ssm_a", &[16, 128], 0, 0);
        let pad = (32 - (buf.len() % 32)) % 32;
        buf.resize(buf.len() + pad + 8192, 0);

        let manifest = parse_gguf(&buf, buf.len() as u64).unwrap();
        let profile = manifest.architecture_profile.expect("expected SSM profile");
        assert_eq!(profile.model_family, "mamba");
        assert_eq!(profile.ssm_conv_kernel, Some(4));
        assert_eq!(profile.ssm_inner_size, Some(128));
        assert_eq!(profile.ssm_state_size, Some(16));
        assert_eq!(profile.ssm_time_step_rank, Some(8));
    }

    #[test]
    fn test_all_31_ggml_types_mapped() {
        let ids = [
            0, 1, 2, 3, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
            26, 27, 28, 29, 30, 34, 35,
        ];
        assert_eq!(ids.len(), 31);
        for id in ids {
            let (name, be, bb) = ggml_type_spec(id);
            assert_ne!(name, "UNKNOWN", "GGML id {id} should be known");
            assert!(be >= 1 && bb >= 1);
        }
    }

    #[test]
    fn test_gguf_rejects_eof_overflow_and_safetensors_rejects_bad_shape() {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"GGUF");
        buf.extend_from_slice(&3u32.to_le_bytes());
        buf.extend_from_slice(&1u64.to_le_bytes()); // 1 tensor
        buf.extend_from_slice(&0u64.to_le_bytes()); // 0 KV pairs
        push_tensor_info(&mut buf, "blk.0.oob", &[16, 16], 0, 0);
        // Only pad 4 bytes after header — way too short for 16*16 F32 (1024 bytes)
        buf.extend_from_slice(&[0u8; 4]);
        assert!(parse_gguf(&buf, buf.len() as u64).is_err());

        let header = r#"{"bad":{"dtype":"F32","shape":["bad"],"data_offsets":[0,16]}}"#;
        let mut st = Vec::new();
        st.extend_from_slice(&(header.len() as u64).to_le_bytes());
        st.extend_from_slice(header.as_bytes());
        st.extend_from_slice(&[0u8; 16]);
        assert!(parse_safetensors(&st, st.len() as u64).is_err());
    }
}
