//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-ollama/src/nfl_formats.rs
// Purpose: Universal Native Format Loading (NFL-1..NFL-15) artifact classifier,
//          format probe, and modality/capability registry for `nexus-ollama` and
//          `nexus-runtime`. Extends NFL beyond GGUF and safetensors to recognize
//          Mamba/SSM & Hybrid checkpoints, Spatial/Graph neural models, ONNX
//          graphs (`.onnx` + external data), Tool-calling/Agentic models,
//          Ternary/1.58-bit (BitNet I2_S / TQ1_0 / TQ2_0 / `.nxm`), Any-to-Any
//          Omni multimodal models, Diffusers folders, Llamafile APE archives,
//          `.dbrt` split-category models, and `NXDB-60` partition model stores.
// Inputs/Outputs: Accepts a local filesystem path (file or model directory);
//                 reads bounded headers/manifests (<= 64 KiB per file) and
//                 returns a structured `NflArtifactReport`.
// Trust Boundaries: Untrusted local model files and directories on disk.
// Security Controls:
//   - CWE-22 (Path Traversal): rejects non-existent paths and never follows
//     external manifest references outside the probed directory root.
//   - CWE-400 (Resource Exhaustion): caps header/manifest reads to
//     `MAX_NFL_PROBE_BYTES` (64 KiB) before parsing.
//   - CWE-502 (Deserialization of Untrusted Data): explicitly classifies Python
//     pickle checkpoints (`.pt`, `.pth`, `.bin`, `.pkl`) as `PickleRefused`
//     (owner decision D5 — never unpickled in-process).
//   - NIST SP 800-53 SI-10 (Input Validation) & CM-7 (Least Functionality).
// Dependencies: `std`, `serde`, `serde_json`.
// =============================================================================

use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use crate::error::{Error, Result};

/// Maximum bytes read from any untrusted file header or JSON manifest during probing.
// SECURITY: bounds memory allocation on untrusted local model files (CWE-400).
pub const MAX_NFL_PROBE_BYTES: usize = 64 * 1024;

/// Physical container or store format detected by `probe_nfl_artifact`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NflContainerFormat {
    /// GGUF v2/v3 single or split checkpoint (`.gguf`).
    Gguf,
    /// Hugging Face safetensors single file, sharded index, or folder.
    Safetensors,
    /// Native `.nexus` v1 binary container.
    NexusV1,
    /// Native `.nxm` v2 / v2.1 polyglot or ternary container.
    NxmV2,
    /// Split-category `.dbrt` database-runtime model.
    Dbrt,
    /// `NXDB-60` key-addressed Merkle-partitioned model directory (`catalog.json` + `.nxp`).
    NxdbModelCatalog,
    /// ONNX protobuf model graph (`.onnx`, with optional `.onnx.data` external weights).
    Onnx,
    /// Llamafile Actively Portable Executable (APE) zip archive containing a stored GGUF.
    LlamafileApe,
    /// Hugging Face Diffusers pipeline directory (`model_index.json`).
    DiffusersFolder,
    /// Spatial / 3D / Graph neural model artifact (`.ply`, `.splat`, or `graph_config.json`).
    SpatialGraph,
    /// Python pickle archive (`.pt`, `.pth`, `.bin`, `.pkl`) — refused in-process (CWE-502).
    PickleRefused,
    /// Unrecognized format.
    Unknown,
}

/// High-level model architecture / capability family recognized by NFL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NflModelFamilyKind {
    DenseTransformer,
    SparseMoE,
    MambaSsm,
    HybridSsmAttention,
    SpatialGraph,
    OnnxGraph,
    ToolCallingAgent,
    TernaryBitNet,
    AnyToAnyOmni,
    DiffusionImageVideo,
    AudioSpeech,
    EmbeddingEncoder,
}

/// Input/output modalities supported by the probed artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NflModality {
    Text,
    Vision,
    Audio,
    ImageGen,
    VideoGen,
    Spatial3D,
    Graph,
    ToolCall,
}

/// Detected tool/function-calling template dialect (`NFL-12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolCallDialect {
    Hermes,
    Qwen,
    Llama3,
    Mistral,
    Granite,
    OpenAiHarmony,
    GenericJson,
}

/// Verified stored GGUF byte range inside a Llamafile APE zip archive (`NFL-5 / NFL-15`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlamafileGgufRegion {
    /// Entry path inside the ZIP archive.
    pub entry_name: String,
    /// Byte offset of the first `GGUF` magic byte from the start of the file.
    pub data_offset: u64,
    /// Uncompressed stored byte length of the GGUF payload.
    pub data_len: u64,
}

/// Metadata parsed from an ONNX `ModelProto` protobuf header (`NFL-11`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct OnnxHeaderSummary {
    pub ir_version: Option<u64>,
    pub producer_name: Option<String>,
    pub producer_version: Option<String>,
    pub domain: Option<String>,
    pub model_version: Option<u64>,
}

/// Structured result returned by `probe_nfl_artifact`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NflArtifactReport {
    /// Detected physical container or directory store format.
    pub format: NflContainerFormat,
    /// Architecture & capability families inferred from headers/configs.
    pub families: Vec<NflModelFamilyKind>,
    /// Modalities inferred from headers/configs.
    pub modalities: Vec<NflModality>,
    /// True when native tool/function-calling metadata or templates were detected (`NFL-12`).
    pub supports_tool_calling: bool,
    /// Detected tool-calling template dialect when `supports_tool_calling` is true (`NFL-12`).
    pub tool_dialect: Option<ToolCallDialect>,
    /// True when 1.58-bit / 2-bit ternary quantization metadata was detected (`NFL-13`).
    pub is_ternary: bool,
    /// Parsed ONNX `ModelProto` header summary when `format == Onnx` (`NFL-11`).
    pub onnx_header: Option<OnnxHeaderSummary>,
    /// Stored GGUF offset/length when `format == LlamafileApe` (`NFL-5 / NFL-15`).
    pub llamafile_gguf: Option<LlamafileGgufRegion>,
    /// True when the artifact can be opened directly in `nexus-runtime` today without conversion.
    pub is_native_direct_ready: bool,
    /// Governing NFL roadmap stage (e.g. `NFL-1`, `NFL-9`, `NFL-11`, `NFL-14`, `NFL-15`).
    pub nfl_stage: String,
    /// Human-readable diagnostic notes (never includes secrets or raw stack traces).
    pub notes: Vec<String>,
}

fn push_unique<T: PartialEq>(vec: &mut Vec<T>, item: T) {
    if !vec.contains(&item) {
        vec.push(item);
    }
}

/// Reads at most `MAX_NFL_PROBE_BYTES` from `path` safely.
///
/// # Security
/// Enforces an explicit upper bound on bytes read to prevent OOM on adversarial files (CWE-400).
fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let f = File::open(path)?;
    let cap = limit.min(MAX_NFL_PROBE_BYTES);
    let mut buf = Vec::with_capacity(cap.min(4096));
    let mut handle = f.take(cap as u64);
    handle.read_to_end(&mut buf)?;
    Ok(buf)
}

/// Decodes an unsigned protobuf varint from `bytes[pos..]` safely (CWE-125, CWE-190).
fn read_proto_varint(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val: u64 = 0;
    let mut shift: u32 = 0;
    while *pos < bytes.len() && shift < 64 {
        let b = bytes[*pos];
        *pos += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

/// Bounds-checked ONNX `ModelProto` protobuf header parser (`NFL-11`).
///
/// Extracts top-level fields (`ir_version` #1, `producer_name` #2, `producer_version` #3,
/// `domain` #4, `model_version` #5) without loading weight tensors or allocating unbounded strings.
///
/// # Security
/// Bounds-checks every slice index and caps parsed string fields to 256 bytes (CWE-125, CWE-400).
pub fn parse_onnx_header(bytes: &[u8]) -> Option<OnnxHeaderSummary> {
    let mut pos = 0usize;
    let mut out = OnnxHeaderSummary::default();
    let mut fields_seen = 0usize;

    while pos < bytes.len() && fields_seen < 64 {
        let tag = read_proto_varint(bytes, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x7;
        if field_num == 0 {
            break;
        }
        fields_seen += 1;
        match wire_type {
            0 => {
                let v = read_proto_varint(bytes, &mut pos)?;
                match field_num {
                    1 => out.ir_version = Some(v),
                    5 => out.model_version = Some(v),
                    _ => {}
                }
            }
            2 => {
                let len = read_proto_varint(bytes, &mut pos)? as usize;
                let end = pos.checked_add(len)?;
                if end > bytes.len() {
                    // Truncated at our 64 KiB header probe boundary — stop cleanly.
                    break;
                }
                let slice = &bytes[pos..end];
                pos = end;
                if len <= 256 {
                    if let Ok(s) = std::str::from_utf8(slice) {
                        match field_num {
                            2 => out.producer_name = Some(s.to_string()),
                            3 => out.producer_version = Some(s.to_string()),
                            4 => out.domain = Some(s.to_string()),
                            _ => {}
                        }
                    }
                }
            }
            1 => {
                pos = pos.checked_add(8)?;
                if pos > bytes.len() {
                    break;
                }
            }
            5 => {
                pos = pos.checked_add(4)?;
                if pos > bytes.len() {
                    break;
                }
            }
            _ => break,
        }
    }

    if out.ir_version.is_some() || out.producer_name.is_some() {
        Some(out)
    } else {
        None
    }
}

/// Locates an uncompressed (stored, method=0) `.gguf` member inside a Llamafile APE/ZIP archive (`NFL-5 / NFL-15`).
///
/// # Security
/// Scans at most 64 KiB for `PK\x03\x04` local file headers, verifies compression method 0,
/// rejects path-traversal entry names (`..`), and verifies `GGUF` magic bytes at the payload offset (CWE-22, CWE-125).
pub fn find_llamafile_gguf_region(bytes: &[u8]) -> Option<LlamafileGgufRegion> {
    let sig = b"PK\x03\x04";
    let mut i = 0usize;
    while i + 30 <= bytes.len() {
        if &bytes[i..i + 4] == sig {
            let method = u16::from_le_bytes([bytes[i + 8], bytes[i + 9]]);
            let comp_size =
                u32::from_le_bytes([bytes[i + 18], bytes[i + 19], bytes[i + 20], bytes[i + 21]])
                    as u64;
            let uncomp_size =
                u32::from_le_bytes([bytes[i + 22], bytes[i + 23], bytes[i + 24], bytes[i + 25]])
                    as u64;
            let name_len = u16::from_le_bytes([bytes[i + 26], bytes[i + 27]]) as usize;
            let extra_len = u16::from_le_bytes([bytes[i + 28], bytes[i + 29]]) as usize;
            let name_start = i + 30;
            let name_end = name_start.checked_add(name_len)?;
            let data_offset = name_end.checked_add(extra_len)?;
            if name_end <= bytes.len() && method == 0 {
                if let Ok(name) = std::str::from_utf8(&bytes[name_start..name_end]) {
                    // SECURITY: reject path traversal in ZIP entry names (CWE-22).
                    let safe_name =
                        !name.contains("..") && !name.starts_with('/') && !name.starts_with('\\');
                    if safe_name && name.to_ascii_lowercase().ends_with(".gguf") {
                        let has_magic = data_offset + 4 <= bytes.len()
                            && &bytes[data_offset..data_offset + 4] == b"GGUF";
                        if has_magic || data_offset >= bytes.len() {
                            return Some(LlamafileGgufRegion {
                                entry_name: name.to_string(),
                                data_offset: data_offset as u64,
                                data_len: uncomp_size.max(comp_size),
                            });
                        }
                    }
                }
            }
        }
        i += 1;
    }
    None
}

/// Classifies the tool/function-calling template dialect from metadata text (`NFL-12`).
pub fn detect_tool_call_dialect(text_lower: &str) -> ToolCallDialect {
    if text_lower.contains("[tool_calls]") {
        ToolCallDialect::Mistral
    } else if text_lower.contains("<|python_tag|>") || text_lower.contains("llama-3") {
        ToolCallDialect::Llama3
    } else if text_lower.contains("<|tool_call|>") || text_lower.contains("granite") {
        ToolCallDialect::Granite
    } else if text_lower.contains("harmony") || text_lower.contains("<|call|>") {
        ToolCallDialect::OpenAiHarmony
    } else if text_lower.contains("qwen") && text_lower.contains("<tool_call>") {
        ToolCallDialect::Qwen
    } else if text_lower.contains("<tool_call>") {
        ToolCallDialect::Hermes
    } else {
        ToolCallDialect::GenericJson
    }
}

/// Heuristically detects whether a byte prefix looks like an ONNX protobuf (`ModelProto`).
fn looks_like_onnx_protobuf(bytes: &[u8]) -> bool {
    if parse_onnx_header(bytes).is_some() {
        return true;
    }
    if bytes.len() < 4 {
        return false;
    }
    let hay = String::from_utf8_lossy(bytes);
    hay.contains("pytorch") || hay.contains("onnx") || hay.contains("ai.onnx")
}

/// Inspects a JSON object string (such as `config.json` or `tokenizer_config.json`)
/// to classify Mamba/SSM, Spatial/Graph, Ternary, Tool-Calling, and Any-to-Any Omni families.
fn classify_json_metadata(text_lower: &str, report: &mut NflArtifactReport) {
    // Mamba / SSM & Hybrid families (NFL-9)
    if text_lower.contains("mamba")
        || text_lower.contains("jamba")
        || text_lower.contains("zamba")
        || text_lower.contains("rwkv")
        || text_lower.contains("ssm_")
        || text_lower.contains("state_space")
        || text_lower.contains("recurrentgemma")
    {
        if text_lower.contains("hybrid")
            || text_lower.contains("jamba")
            || text_lower.contains("zamba")
            || text_lower.contains("granite")
        {
            push_unique(&mut report.families, NflModelFamilyKind::HybridSsmAttention);
        } else {
            push_unique(&mut report.families, NflModelFamilyKind::MambaSsm);
        }
        push_unique(&mut report.modalities, NflModality::Text);
        report.nfl_stage = "NFL-9".to_string();
        report
            .notes
            .push("Detected Mamba/SSM or hybrid state-space architecture metadata.".into());
    }

    // Spatial / Graph Neural Network models (NFL-10)
    if text_lower.contains("spatial")
        || text_lower.contains("scene_graph")
        || text_lower.contains("graph_neural")
        || text_lower.contains("\"gnn\"")
        || text_lower.contains("edge_index")
        || text_lower.contains("gaussian_splat")
        || text_lower.contains("jepa")
    {
        push_unique(&mut report.families, NflModelFamilyKind::SpatialGraph);
        push_unique(&mut report.modalities, NflModality::Spatial3D);
        push_unique(&mut report.modalities, NflModality::Graph);
        report.nfl_stage = "NFL-10".to_string();
        report
            .notes
            .push("Detected spatial or graph neural network metadata.".into());
    }

    // Tool-Calling / Agentic models (NFL-12)
    if text_lower.contains("tool_call")
        || text_lower.contains("function_call")
        || text_lower.contains("tools")
        || text_lower.contains("[tool_calls]")
        || text_lower.contains("tool_use")
    {
        report.supports_tool_calling = true;
        report.tool_dialect = Some(detect_tool_call_dialect(text_lower));
        push_unique(&mut report.families, NflModelFamilyKind::ToolCallingAgent);
        push_unique(&mut report.modalities, NflModality::ToolCall);
        report
            .notes
            .push("Detected native tool/function-calling template or schema metadata.".into());
    }

    // Ternary / 1.58-bit BitNet models (NFL-13)
    if text_lower.contains("bitnet")
        || text_lower.contains("ternary")
        || text_lower.contains("i2_s")
        || text_lower.contains("tq1_0")
        || text_lower.contains("tq2_0")
        || text_lower.contains("1.58")
    {
        report.is_ternary = true;
        push_unique(&mut report.families, NflModelFamilyKind::TernaryBitNet);
        report.nfl_stage = "NFL-13".to_string();
        report
            .notes
            .push("Detected 1.58-bit / 2-bit ternary quantization metadata.".into());
    }

    // Any-to-Any / Omni Multimodal models (NFL-14)
    let has_vision = text_lower.contains("vision_config")
        || text_lower.contains("mmproj")
        || text_lower.contains("image_token");
    let has_audio = text_lower.contains("audio_config")
        || text_lower.contains("speech")
        || text_lower.contains("whisper")
        || text_lower.contains("moshi");
    let has_video = text_lower.contains("video_config") || text_lower.contains("video_token");
    let is_omni = text_lower.contains("omni")
        || text_lower.contains("any_to_any")
        || text_lower.contains("any-to-any")
        || text_lower.contains("chameleon")
        || text_lower.contains("janus")
        || (has_vision && has_audio);

    if has_vision {
        push_unique(&mut report.modalities, NflModality::Vision);
    }
    if has_audio {
        push_unique(&mut report.modalities, NflModality::Audio);
        push_unique(&mut report.families, NflModelFamilyKind::AudioSpeech);
    }
    if has_video {
        push_unique(&mut report.modalities, NflModality::VideoGen);
    }
    if is_omni {
        push_unique(&mut report.families, NflModelFamilyKind::AnyToAnyOmni);
        push_unique(&mut report.modalities, NflModality::Text);
        push_unique(&mut report.modalities, NflModality::Vision);
        push_unique(&mut report.modalities, NflModality::Audio);
        report.nfl_stage = "NFL-14".to_string();
        report
            .notes
            .push("Detected any-to-any / omni multimodal model metadata.".into());
    }

    // Sparse MoE detection
    if text_lower.contains("num_local_experts")
        || text_lower.contains("n_routed_experts")
        || text_lower.contains("mixtral")
        || text_lower.contains("deepseek")
    {
        push_unique(&mut report.families, NflModelFamilyKind::SparseMoE);
    }

    // Embedding / Encoder detection
    if text_lower.contains("bert") || text_lower.contains("embedding") {
        push_unique(&mut report.families, NflModelFamilyKind::EmbeddingEncoder);
    }
}

/// Probes a local model file or model directory and classifies its container format,
/// architecture families, modalities, tool-calling capability, ternary encoding, and NFL stage.
///
/// # Parameters
/// - `path`: Local path to a model file (`.gguf`, `.safetensors`, `.onnx`, `.nxm`, `.dbrt`,
///   `.ply`, llamafile, etc.) or model directory (HF folder, Diffusers folder, `NXDB-60` model dir).
///
/// # Security
/// - CWE-22: verifies `path.exists()` and inspects only fixed filenames directly inside a directory.
/// - CWE-400: reads at most `MAX_NFL_PROBE_BYTES` (64 KiB) per file.
/// - CWE-502: refuses Python pickle files (`.pt`, `.pth`, `.bin`, `.pkl`) explicitly.
pub fn probe_nfl_artifact(path: &Path) -> Result<NflArtifactReport> {
    if !path.exists() {
        return Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("model artifact does not exist: {}", path.display()),
        )));
    }

    let mut report = NflArtifactReport {
        format: NflContainerFormat::Unknown,
        families: Vec::new(),
        modalities: Vec::new(),
        supports_tool_calling: false,
        tool_dialect: None,
        is_ternary: false,
        onnx_header: None,
        llamafile_gguf: None,
        is_native_direct_ready: false,
        nfl_stage: "NFL-1".to_string(),
        notes: Vec::new(),
    };

    if path.is_dir() {
        // 1. NXDB-60 key-addressed partition model directory (`catalog.json` + `.nxp`)
        let catalog = path.join("catalog.json");
        if catalog.is_file() {
            let raw = String::from_utf8_lossy(&read_bounded(&catalog, MAX_NFL_PROBE_BYTES)?)
                .to_lowercase();
            if raw.contains("nxdb") || raw.contains("partitions") || raw.contains("tensors") {
                report.format = NflContainerFormat::NxdbModelCatalog;
                report.is_native_direct_ready = true;
                report.nfl_stage = "NFL-15".to_string();
                push_unique(&mut report.modalities, NflModality::Text);
                classify_json_metadata(&raw, &mut report);
                report
                    .notes
                    .push("Key-addressed Merkle partition model catalog detected.".into());
                return Ok(report);
            }
        }

        // 2. Diffusers pipeline directory (`model_index.json`)
        let diffusers_idx = path.join("model_index.json");
        if diffusers_idx.is_file() {
            let raw = String::from_utf8_lossy(&read_bounded(&diffusers_idx, MAX_NFL_PROBE_BYTES)?)
                .to_lowercase();
            report.format = NflContainerFormat::DiffusersFolder;
            push_unique(
                &mut report.families,
                NflModelFamilyKind::DiffusionImageVideo,
            );
            push_unique(&mut report.modalities, NflModality::ImageGen);
            if raw.contains("video") || raw.contains("wan") || raw.contains("ltx") {
                push_unique(&mut report.modalities, NflModality::VideoGen);
            }
            report.nfl_stage = "NFL-14".to_string();
            report
                .notes
                .push("Diffusers pipeline folder detected (model_index.json).".into());
            return Ok(report);
        }

        // 3. Spatial / Graph neural network folder (`graph_config.json`)
        let graph_cfg = path.join("graph_config.json");
        if graph_cfg.is_file() {
            let raw = String::from_utf8_lossy(&read_bounded(&graph_cfg, MAX_NFL_PROBE_BYTES)?)
                .to_lowercase();
            report.format = NflContainerFormat::SpatialGraph;
            push_unique(&mut report.families, NflModelFamilyKind::SpatialGraph);
            push_unique(&mut report.modalities, NflModality::Spatial3D);
            push_unique(&mut report.modalities, NflModality::Graph);
            report.nfl_stage = "NFL-10".to_string();
            classify_json_metadata(&raw, &mut report);
            return Ok(report);
        }

        // 4. Hugging Face safetensors / ONNX directory with `config.json`
        let cfg = path.join("config.json");
        let tok_cfg = path.join("tokenizer_config.json");
        let mut combined_lower = String::new();
        if cfg.is_file() {
            combined_lower.push_str(
                &String::from_utf8_lossy(&read_bounded(&cfg, MAX_NFL_PROBE_BYTES)?).to_lowercase(),
            );
        }
        if tok_cfg.is_file() {
            combined_lower.push('\n');
            combined_lower.push_str(
                &String::from_utf8_lossy(&read_bounded(&tok_cfg, MAX_NFL_PROBE_BYTES)?)
                    .to_lowercase(),
            );
        }

        // Check directory entries (bounded scan, no recursion)
        let mut has_safetensors = false;
        let mut has_onnx = false;
        let mut has_gguf = false;
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.take(256).flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    let low = name.to_lowercase();
                    if low.ends_with(".safetensors") || low == "model.safetensors.index.json" {
                        has_safetensors = true;
                    } else if low.ends_with(".onnx") {
                        has_onnx = true;
                    } else if low.ends_with(".gguf") {
                        has_gguf = true;
                    }
                }
            }
        }

        if has_onnx && !has_safetensors {
            report.format = NflContainerFormat::Onnx;
            push_unique(&mut report.families, NflModelFamilyKind::OnnxGraph);
            report.nfl_stage = "NFL-11".to_string();
        } else if has_safetensors || cfg.is_file() {
            report.format = NflContainerFormat::Safetensors;
            report.is_native_direct_ready = true;
            report.nfl_stage = "NFL-1".to_string();
            push_unique(&mut report.modalities, NflModality::Text);
        } else if has_gguf {
            report.format = NflContainerFormat::Gguf;
            report.is_native_direct_ready = true;
            report.nfl_stage = "NFL-1".to_string();
            push_unique(&mut report.modalities, NflModality::Text);
        }

        if !combined_lower.is_empty() {
            classify_json_metadata(&combined_lower, &mut report);
        }
        if report.families.is_empty() && report.format != NflContainerFormat::Unknown {
            push_unique(&mut report.families, NflModelFamilyKind::DenseTransformer);
        }
        return Ok(report);
    }

    // Single-file probing
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();

    // SECURITY: refuse Python pickle formats explicitly (owner decision D5, CWE-502).
    if matches!(ext.as_str(), "pt" | "pth" | "pkl" | "pickle") {
        report.format = NflContainerFormat::PickleRefused;
        report.is_native_direct_ready = false;
        report.nfl_stage = "NFL-1".to_string();
        report.notes.push(
            "Refused in-process pickle checkpoint (CWE-502); convert in sandbox first.".into(),
        );
        return Ok(report);
    }

    let head = read_bounded(path, MAX_NFL_PROBE_BYTES)?;

    // Check binary magics first
    if head.len() >= 4 && &head[0..4] == b"GGUF" {
        report.format = NflContainerFormat::Gguf;
        report.is_native_direct_ready = true;
        report.nfl_stage = "NFL-1".to_string();
        push_unique(&mut report.modalities, NflModality::Text);
        let meta_lower = String::from_utf8_lossy(&head).to_lowercase();
        classify_json_metadata(&meta_lower, &mut report);
        if report.families.is_empty() {
            push_unique(&mut report.families, NflModelFamilyKind::DenseTransformer);
        }
        return Ok(report);
    }

    if head.len() >= 4 && (&head[0..4] == b"NXM2" || &head[0..4] == b"NXM\x02") {
        report.format = NflContainerFormat::NxmV2;
        report.is_native_direct_ready = true;
        report.nfl_stage = "NFL-13".to_string();
        push_unique(&mut report.modalities, NflModality::Text);
        let meta_lower = String::from_utf8_lossy(&head).to_lowercase();
        classify_json_metadata(&meta_lower, &mut report);
        return Ok(report);
    }

    if head.len() >= 4 && &head[0..4] == b"NXUS" {
        report.format = NflContainerFormat::NexusV1;
        report.is_native_direct_ready = true;
        report.nfl_stage = "NFL-1".to_string();
        push_unique(&mut report.modalities, NflModality::Text);
        return Ok(report);
    }

    if head.len() >= 4 && &head[0..4] == b"DBRT" {
        report.format = NflContainerFormat::Dbrt;
        report.is_native_direct_ready = true;
        report.nfl_stage = "NFL-15".to_string();
        push_unique(&mut report.modalities, NflModality::Text);
        return Ok(report);
    }

    // Llamafile APE magic (`MZqFpD` or `jartsr`)
    if head.len() >= 6 && (&head[0..6] == b"MZqFpD" || &head[0..6] == b"jartsr") {
        report.format = NflContainerFormat::LlamafileApe;
        report.llamafile_gguf = find_llamafile_gguf_region(&head);
        report.is_native_direct_ready = report.llamafile_gguf.is_some();
        report.nfl_stage = "NFL-15".to_string();
        push_unique(&mut report.modalities, NflModality::Text);
        report
            .notes
            .push("Llamafile APE archive detected; map stored GGUF offset directly.".into());
        return Ok(report);
    }

    // ONNX file (`.onnx` extension + protobuf header verification)
    if ext == "onnx" && looks_like_onnx_protobuf(&head) {
        report.format = NflContainerFormat::Onnx;
        report.onnx_header = parse_onnx_header(&head);
        push_unique(&mut report.families, NflModelFamilyKind::OnnxGraph);
        report.nfl_stage = "NFL-11".to_string();
        let meta_lower = String::from_utf8_lossy(&head).to_lowercase();
        classify_json_metadata(&meta_lower, &mut report);
        report
            .notes
            .push("ONNX ModelProto header recognised and read.".into());
        return Ok(report);
    }

    // 3D Spatial / Gaussian Splatting (`.ply` / `.splat`)
    if ext == "ply" || ext == "splat" {
        report.format = NflContainerFormat::SpatialGraph;
        push_unique(&mut report.families, NflModelFamilyKind::SpatialGraph);
        push_unique(&mut report.modalities, NflModality::Spatial3D);
        report.nfl_stage = "NFL-10".to_string();
        report
            .notes
            .push("3D spatial / point-cloud / Gaussian-splat artifact detected.".into());
        return Ok(report);
    }

    // Safetensors single file: 8-byte little-endian header length followed by JSON `{`
    if ext == "safetensors" && head.len() >= 10 {
        let hdr_len = u64::from_le_bytes(head[0..8].try_into().unwrap_or([0; 8]));
        if hdr_len > 2 && hdr_len < 64 * 1024 * 1024 && head[8] == b'{' {
            report.format = NflContainerFormat::Safetensors;
            report.is_native_direct_ready = true;
            report.nfl_stage = "NFL-1".to_string();
            push_unique(&mut report.modalities, NflModality::Text);
            let slice_end = (8 + hdr_len as usize).min(head.len());
            let meta_lower = String::from_utf8_lossy(&head[8..slice_end]).to_lowercase();
            classify_json_metadata(&meta_lower, &mut report);
            if report.families.is_empty() {
                push_unique(&mut report.families, NflModelFamilyKind::DenseTransformer);
            }
            return Ok(report);
        }
    }

    // Python pickle ZIP/protocol magic on `.bin` files
    if ext == "bin" && head.len() >= 2 && (head[0] == 0x80 || &head[0..2] == b"PK") {
        report.format = NflContainerFormat::PickleRefused;
        report.nfl_stage = "NFL-1".to_string();
        report
            .notes
            .push("Refused legacy PyTorch .bin pickle archive (CWE-502).".into());
        return Ok(report);
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn scratch_dir(label: &str) -> std::path::PathBuf {
        let base = std::env::temp_dir();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = base.join(format!("nfl_probe_{label}_{nanos}"));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn probes_gguf_mamba_tool_and_ternary_metadata() {
        let d = scratch_dir("gguf_mamba_tool");
        let p = d.join("mamba-bitnet-tools.gguf");
        let mut bytes = b"GGUF\x03\x00\x00\x00".to_vec();
        bytes.extend_from_slice(b"general.architecture=mamba2 bitnet_i2_s <tool_call>");
        fs::write(&p, &bytes).unwrap();

        let rep = probe_nfl_artifact(&p).unwrap();
        assert_eq!(rep.format, NflContainerFormat::Gguf);
        assert!(rep.is_native_direct_ready);
        assert!(rep.is_ternary);
        assert!(rep.supports_tool_calling);
        assert!(rep.families.contains(&NflModelFamilyKind::MambaSsm));
        assert!(rep.families.contains(&NflModelFamilyKind::TernaryBitNet));
        assert!(rep.families.contains(&NflModelFamilyKind::ToolCallingAgent));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn probes_onnx_protobuf_model() {
        let d = scratch_dir("onnx");
        let p = d.join("phi3-mini.onnx");
        // ModelProto ir_version = 9 (0x08, 0x09) + producer marker
        let mut bytes = vec![0x08, 0x09, 0x12, 0x07];
        bytes.extend_from_slice(b"pytorch");
        fs::write(&p, &bytes).unwrap();

        let rep = probe_nfl_artifact(&p).unwrap();
        assert_eq!(rep.format, NflContainerFormat::Onnx);
        assert_eq!(rep.nfl_stage, "NFL-11");
        assert!(rep.families.contains(&NflModelFamilyKind::OnnxGraph));
        let hdr = rep.onnx_header.expect("parsed ONNX ModelProto header");
        assert_eq!(hdr.ir_version, Some(9));
        assert_eq!(hdr.producer_name.as_deref(), Some("pytorch"));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn locates_stored_gguf_inside_llamafile_ape_archive() {
        let d = scratch_dir("llamafile");
        let p = d.join("tiny.llamafile");
        let mut bytes = b"MZqFpD\x00\x00\x00\x00".to_vec();
        // Append minimal ZIP local file header (PK\x03\x04) with method=0 (stored) and entry "model.gguf"
        let name = b"model.gguf";
        let payload = b"GGUF\x03\x00\x00\x00";
        bytes.extend_from_slice(b"PK\x03\x04");
        bytes.extend_from_slice(&20u16.to_le_bytes()); // version
        bytes.extend_from_slice(&0u16.to_le_bytes()); // flags
        bytes.extend_from_slice(&0u16.to_le_bytes()); // method = stored
        bytes.extend_from_slice(&0u16.to_le_bytes()); // mtime
        bytes.extend_from_slice(&0u16.to_le_bytes()); // mdate
        bytes.extend_from_slice(&0u32.to_le_bytes()); // crc32
        bytes.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // comp size
        bytes.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // uncomp size
        bytes.extend_from_slice(&(name.len() as u16).to_le_bytes()); // name len
        bytes.extend_from_slice(&0u16.to_le_bytes()); // extra len
        bytes.extend_from_slice(name);
        let expected_off = bytes.len() as u64;
        bytes.extend_from_slice(payload);
        fs::write(&p, &bytes).unwrap();

        let rep = probe_nfl_artifact(&p).unwrap();
        assert_eq!(rep.format, NflContainerFormat::LlamafileApe);
        assert!(rep.is_native_direct_ready);
        let reg = rep.llamafile_gguf.expect("stored GGUF region found");
        assert_eq!(reg.entry_name, "model.gguf");
        assert_eq!(reg.data_offset, expected_off);
        assert_eq!(reg.data_len, payload.len() as u64);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn probes_spatial_graph_and_any_to_any_omni_dirs() {
        let d1 = scratch_dir("spatial");
        fs::write(
            d1.join("graph_config.json"),
            r#"{"architecture":"scene_graph_gnn","edge_index":true}"#,
        )
        .unwrap();
        let r1 = probe_nfl_artifact(&d1).unwrap();
        assert_eq!(r1.format, NflContainerFormat::SpatialGraph);
        assert_eq!(r1.nfl_stage, "NFL-10");
        assert!(r1.modalities.contains(&NflModality::Spatial3D));
        assert!(r1.modalities.contains(&NflModality::Graph));
        let _ = fs::remove_dir_all(&d1);

        let d2 = scratch_dir("omni");
        fs::write(
            d2.join("config.json"),
            r#"{"model_type":"qwen2_5_omni","vision_config":{},"audio_config":{},"video_config":{}}"#,
        )
        .unwrap();
        fs::write(
            d2.join("tokenizer_config.json"),
            r#"{"chat_template":"<tool_call>{{ tools }}</tool_call>"}"#,
        )
        .unwrap();
        let r2 = probe_nfl_artifact(&d2).unwrap();
        assert_eq!(r2.format, NflContainerFormat::Safetensors);
        assert_eq!(r2.nfl_stage, "NFL-14");
        assert!(r2.supports_tool_calling);
        assert!(r2.families.contains(&NflModelFamilyKind::AnyToAnyOmni));
        assert!(r2.modalities.contains(&NflModality::Vision));
        assert!(r2.modalities.contains(&NflModality::Audio));
        assert!(r2.modalities.contains(&NflModality::VideoGen));
        let _ = fs::remove_dir_all(&d2);
    }

    #[test]
    fn probes_nxdb60_catalog_and_refuses_pickle() {
        let d = scratch_dir("nxdb60");
        fs::write(
            d.join("catalog.json"),
            r#"{"format":"nxdb-model-v1","partitions":43,"tensors":363}"#,
        )
        .unwrap();
        let r = probe_nfl_artifact(&d).unwrap();
        assert_eq!(r.format, NflContainerFormat::NxdbModelCatalog);
        assert_eq!(r.nfl_stage, "NFL-15");
        assert!(r.is_native_direct_ready);
        let _ = fs::remove_dir_all(&d);

        let d2 = scratch_dir("pickle");
        let p = d2.join("weights.pt");
        fs::write(&p, b"\x80\x04dummy").unwrap();
        let r2 = probe_nfl_artifact(&p).unwrap();
        assert_eq!(r2.format, NflContainerFormat::PickleRefused);
        assert!(!r2.is_native_direct_ready);
        let _ = fs::remove_dir_all(&d2);
    }
}
