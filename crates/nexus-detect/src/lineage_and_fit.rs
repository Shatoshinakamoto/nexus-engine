// =============================================================================
// File: crates/nexus-detect/src/lineage_and_fit.rs
// Purpose: Implements `UNX-DET-12` (cancellable chunked SHA-256 digester),
//          `UNX-DET-13` (header-derived RAM/VRAM & KV-cache fit estimator),
//          `UNX-DET-17` (path-scrubbed producer lineage extractor from GGUF,
//          kohya/ModelSpec safetensors, mergekit YAML, llm-compressor YAML, and
//          GPTQ quantize_config.json), `UNX-FMT-11`/`15`/`16` (GGUF kind
//          decision table & S2 refusal guidance), `UNX-TAX-06` (derived legacy
//          NEXUS capabilities replacing hardcoded constants), `UNX-TAX-09`
//          (image usage hints), `UNX-TAX-10` (capability status state machine),
//          and `UNX-API-02` (Ollama `/api/show` derived capabilities).
// Inputs:  `TagRecord`, `GgufHeader`, `SafetensorsHeader`, `SniffReport`,
//          bounded recipe/config text, and host RAM/VRAM budgets.
// Outputs: Plain serialisable structs (`FitEstimate`, `GgufKindReport`,
//          `RefusalGuidance`, `ImageUsageHints`, `LocalCapabilityStatus`) and
//          derived capability string lists.
// Trust boundary: All model headers, Civitai/ModelSpec hints, and recipe files
//                 are untrusted data.
// Security controls:
//   - UNX-SR-11 / UNX-SR-25 / CWE-200: Every extracted lineage target and usage
//     hint is stripped of control/bidi chars (`display_safe`) and rejected or
//     reduced to a non-path identifier if `looks_local` matches; trainer local
//     dataset paths (`ss_dataset_dirs`, `quantize.imatrix.file`) never appear.
//   - UNX-SR-09 / CWE-345: Producer lineage claims are stored strictly at
//     `Trust::Declared` (never `Derived`); image usage hints are marked
//     `untrusted_hint: true`.
//   - UNX-INV-05: Legacy NEXUS capability aliases are computed from `TagRecord`
//     structure & format rather than hardcoded arrays.
//   - CWE-190 / CWE-400: Checked u64 arithmetic in memory estimation and
//     cancellable 1 MiB chunked hashing.
// Dependencies: `serde`, `serde_json`, `sha2`, `std`.
// =============================================================================

//! Background digesting (`UNX-DET-12`), fit estimation (`UNX-DET-13`), lineage
//! extraction (`UNX-DET-17`), GGUF kind table (`UNX-FMT-15`), S2 refusal
//! guidance (`UNX-FMT-11`), and derived NEXUS/Ollama capabilities (`UNX-TAX-06`,
//! `UNX-API-02`).

use std::collections::BTreeSet;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::gguf::{GgufHeader, GgufMeta};
use crate::record::{looks_local, DerivedFrom, TagRecord, Trust};
use crate::registry::SafetyClass;
use crate::safetensors::SafetensorsHeader;
use crate::sniff::SniffReport;
use crate::text::display_safe;
use crate::{DetectError, Result};

// ----------------------------------------------------------------------------
// UNX-DET-12: Cancellable chunked SHA-256 digester with progress callback.
// ----------------------------------------------------------------------------

/// Progress snapshot emitted while hashing a large model in the background (`UNX-DET-12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestProgress {
    /// Bytes hashed so far.
    pub hashed_bytes: u64,
    /// Total expected bytes.
    pub total_bytes: u64,
}

/// Streams `reader` through SHA-256 in `1 MiB` chunks, checking `cancel` between
/// chunks and reporting [`DigestProgress`] (`UNX-DET-12`).
///
/// If cancelled, returns `Err(DetectError::Limit("digest cancelled"))` without
/// producing a partial digest.
pub fn content_digest_cancellable<R, F>(
    reader: &mut R,
    total_bytes: u64,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<String>
where
    R: Read,
    F: FnMut(DigestProgress),
{
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    let mut hashed = 0u64;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(DetectError::Limit("digest cancelled".into()));
        }
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        hashed = hashed.saturating_add(n as u64);
        on_progress(DigestProgress {
            hashed_bytes: hashed,
            total_bytes,
        });
    }
    Ok(format!("sha256:{}", crate::record::hex(&hasher.finalize())))
}

// ----------------------------------------------------------------------------
// UNX-DET-13: Header-derived resource & hardware fit estimator (`DR-06`).
// ----------------------------------------------------------------------------

/// Hardware fit verdict shown on model cards (`UNX-DET-13`, `DR-06`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FitVerdict {
    /// Weights + KV cache + runtime scratch fit comfortably inside fast memory.
    FitsInMemory,
    /// Exceeds VRAM (or 80% RAM threshold) so CPU/disk layer offload is needed.
    NeedsOffload,
    /// Exceeds combined host RAM + VRAM budget.
    TooLarge,
    /// Nothing to compare: the file is not a model format this program knows, its size is not known, or the memory of
    /// this computer is not known.
    Unknown,
}

impl FitVerdict {
    /// Plain-language badge label for `DR-06`.
    pub fn label(self) -> &'static str {
        match self {
            Self::FitsInMemory => "Fits in memory",
            Self::NeedsOffload => "Needs offload",
            Self::TooLarge => "Too large",
            Self::Unknown => "Fit unknown",
        }
    }
}

/// Header-derived memory & fit report (`UNX-DET-13`). Always marked as an
/// estimate (`is_estimate = true`) with explicit assumptions (`UNX-INV` honesty).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FitEstimate {
    /// Always `true`: computed from headers without loading weights.
    pub is_estimate: bool,
    /// Verdict against the supplied host memory profile.
    pub verdict: FitVerdict,
    /// Plain-language badge label (`"Fits in memory"`, `"Needs offload"`, `"Too large"`, `"Fit unknown"`).
    pub badge_label: String,
    /// Estimated weight residency in bytes.
    pub weights_bytes: u64,
    /// Estimated KV-cache / recurrent state bytes at `context_tokens`.
    pub kv_cache_bytes: u64,
    /// Estimated activation & runtime buffer overhead in bytes.
    pub runtime_overhead_bytes: u64,
    /// Sum of `weights_bytes + kv_cache_bytes + runtime_overhead_bytes`.
    pub total_estimated_bytes: u64,
    /// Context length assumed for KV-cache calculation (`0` for non-LLM tasks).
    pub assumed_context_tokens: u64,
    /// Plain-language explanation naming the limiting memory pool and numbers (`DR-06`).
    pub reason: String,
    /// Explicit assumptions disclosed to callers and UI tooltips.
    pub assumptions: Vec<String>,
}

/// The estimate for a file nobody can judge: verdict [`FitVerdict::Unknown`], every size 0, and the reason in words.
fn unknown_fit(reason: &str) -> FitEstimate {
    FitEstimate {
        is_estimate: true,
        verdict: FitVerdict::Unknown,
        badge_label: FitVerdict::Unknown.label().to_string(),
        weights_bytes: 0,
        kv_cache_bytes: 0,
        runtime_overhead_bytes: 0,
        total_estimated_bytes: 0,
        assumed_context_tokens: 0,
        reason: reason.to_string(),
        assumptions: Vec::new(),
    }
}

/// Computes a header-derived [`FitEstimate`] for `record` against `host_ram_bytes`
/// and optional `host_vram_bytes` (`UNX-DET-13`).
pub fn estimate_model_fit(
    record: &TagRecord,
    host_ram_bytes: u64,
    host_vram_bytes: Option<u64>,
    requested_context_tokens: Option<u64>,
) -> FitEstimate {
    let weights_bytes = record
        .resources
        .as_ref()
        .and_then(|r| r.total_bytes.or(r.estimated_ram_bytes))
        .or_else(|| estimate_weights_from_params(record))
        .unwrap_or(0);
    // A small file of an unknown kind is not a model that fits, and a missing size is not a size of 0.
    if record.format.container == "unknown" {
        return unknown_fit(
            "No estimate: this file is not a model format that NEXUS knows, so its memory use is not known.",
        );
    }
    if weights_bytes == 0 {
        return unknown_fit("No estimate: the size of the weights is not known.");
    }

    let is_ssm_only = matches!(
        record.architecture.arch.as_str(),
        "arch:mamba" | "arch:mamba2" | "arch:rwkv"
    );
    let is_text_llm = record.tasks.iter().any(|t| {
        matches!(
            t.id.as_str(),
            "text-generation" | "image-text-to-text" | "nx:voice-chat"
        )
    }) || record.roles.iter().any(|r| r.role == "llm");

    let ctx = if is_text_llm {
        requested_context_tokens
            .unwrap_or_else(|| record.architecture.context.unwrap_or(4096).min(8192))
    } else {
        0
    };

    let kv_cache_bytes = if !is_text_llm {
        0
    } else if is_ssm_only {
        // Mamba / RWKV recurrent state is O(1) wrt sequence length (~16 MiB upper bound).
        16 * 1024 * 1024
    } else {
        let layers = record.architecture.layers.unwrap_or(32);
        let width = record.architecture.width.unwrap_or(4096);
        // Assume GQA ~1/4 KV projection ratio with FP16 K+V (`2 * layers * (width / 2) * 2` = `2 * layers * width` bytes/token).
        layers
            .saturating_mul(width)
            .saturating_mul(ctx)
            .min(64 * 1024 * 1024 * 1024)
    };

    // Runtime activation / scratch overhead: max(128 MiB, 8% of weights).
    let runtime_overhead_bytes = (weights_bytes / 12).max(128 * 1024 * 1024);
    let total_estimated_bytes = weights_bytes
        .saturating_add(kv_cache_bytes)
        .saturating_add(runtime_overhead_bytes);

    let usable_ram = host_ram_bytes.saturating_mul(85) / 100;
    let usable_vram = host_vram_bytes.map(|v| v.saturating_mul(90) / 100);
    let combined_pool = usable_ram.saturating_add(usable_vram.unwrap_or(0));

    let (verdict, reason) = if host_ram_bytes == 0 {
        (
            FitVerdict::Unknown,
            format!(
                "Estimate: requires ~{} MiB ({} MiB weights + {} MiB state/KV); host RAM budget unknown.",
                total_estimated_bytes / (1024 * 1024),
                weights_bytes / (1024 * 1024),
                (kv_cache_bytes + runtime_overhead_bytes) / (1024 * 1024)
            ),
        )
    } else if let Some(vram) = usable_vram {
        if total_estimated_bytes <= vram {
            (
                FitVerdict::FitsInMemory,
                format!(
                    "Estimate: ~{} MiB fits inside usable GPU VRAM (~{} MiB).",
                    total_estimated_bytes / (1024 * 1024),
                    vram / (1024 * 1024)
                ),
            )
        } else if total_estimated_bytes <= combined_pool {
            (
                FitVerdict::NeedsOffload,
                format!(
                    "Estimate: ~{} MiB exceeds usable VRAM (~{} MiB) but fits with CPU/RAM tier offload (~{} MiB usable).",
                    total_estimated_bytes / (1024 * 1024),
                    vram / (1024 * 1024),
                    combined_pool / (1024 * 1024)
                ),
            )
        } else {
            (
                FitVerdict::TooLarge,
                format!(
                    "Estimate: ~{} MiB exceeds combined usable VRAM + RAM (~{} MiB).",
                    total_estimated_bytes / (1024 * 1024),
                    combined_pool / (1024 * 1024)
                ),
            )
        }
    } else if total_estimated_bytes <= usable_ram {
        (
            FitVerdict::FitsInMemory,
            format!(
                "Estimate: ~{} MiB fits inside usable system RAM (~{} MiB).",
                total_estimated_bytes / (1024 * 1024),
                usable_ram / (1024 * 1024)
            ),
        )
    } else if total_estimated_bytes <= host_ram_bytes.saturating_mul(115) / 100 {
        (
            FitVerdict::NeedsOffload,
            format!(
                "Estimate: ~{} MiB exceeds 85% usable RAM (~{} MiB); mmap/NVMe cold-tier paging required.",
                total_estimated_bytes / (1024 * 1024),
                usable_ram / (1024 * 1024)
            ),
        )
    } else {
        (
            FitVerdict::TooLarge,
            format!(
                "Estimate: ~{} MiB exceeds host RAM (~{} MiB).",
                total_estimated_bytes / (1024 * 1024),
                host_ram_bytes / (1024 * 1024)
            ),
        )
    };

    let mut assumptions = vec![
        "Header-only estimate; weights were not loaded or executed.".to_string(),
        "Usable memory assumes 85% of system RAM and 90% of dedicated VRAM.".to_string(),
    ];
    if ctx > 0 {
        assumptions.push(format!(
            "KV-cache estimated at {ctx} context tokens ({}).",
            if is_ssm_only {
                "O(1) recurrent SSM state"
            } else {
                "FP16 GQA approximation"
            }
        ));
    }

    FitEstimate {
        is_estimate: true,
        verdict,
        badge_label: verdict.label().to_string(),
        weights_bytes,
        kv_cache_bytes,
        runtime_overhead_bytes,
        total_estimated_bytes,
        assumed_context_tokens: ctx,
        reason,
        assumptions,
    }
}

fn estimate_weights_from_params(record: &TagRecord) -> Option<u64> {
    let params = record.architecture.params?;
    let bits_x2: u64 = match record.format.encoding.as_str() {
        "f32" => 64,
        "f16" | "bf16" => 32,
        "q8_0" => 17,
        "q6_k" => 13,
        "q5_0" | "q5_1" | "q5_k_s" | "q5_k_m" => 11,
        "q4_0" | "q4_1" | "q4_k_s" | "q4_k_m" => 9,
        "q3_k_s" | "q3_k_m" | "q3_k_l" => 7,
        "q2_k" | "ternary-hybrid" | "ternary_2bit_grouped" => 4,
        _ => 16,
    };
    Some(params.saturating_mul(bits_x2) / 16)
}

// ----------------------------------------------------------------------------
// UNX-FMT-15: GGUF kind decision table (`model`, `adapter`, `mmproj`, `imatrix`).
// ----------------------------------------------------------------------------

/// Specific artefact kind inside a `.gguf` container (`UNX-FMT-15`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GgufArtefactKind {
    /// Primary model weights (`general.type == "model"` or omitted without projector/adapter keys).
    Model,
    /// LoRA / ALoRA adapter (`general.type == "adapter"` or `adapter.type` present).
    Adapter,
    /// Vision / audio multimodal projector (`general.type == "mmproj"` or `clip.*` keys present).
    Projector,
    /// Quantization calibration importance matrix (`general.type == "imatrix"` or `imatrix.*` keys).
    ImportanceMatrix,
}

/// Result of running the `UNX-FMT-15` GGUF kind decision table over [`GgufHeader`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GgufKindReport {
    pub kind: GgufArtefactKind,
    pub roles: Vec<String>,
    pub has_vision_encoder: bool,
    pub has_audio_encoder: bool,
    pub lora_alpha: Option<f64>,
    pub imatrix_chunk_count: Option<u64>,
    /// Optional declared sampling defaults (`sampling.*` or `general.sampling.*`).
    pub sampling_temperature: Option<f64>,
    pub sampling_top_p: Option<f64>,
    pub sampling_top_k: Option<u64>,
}

/// Classifies a GGUF file by `general.type`, `adapter.*`, `clip.*`, and `imatrix.*`
/// header keys (`UNX-FMT-15`).
pub fn classify_gguf_kind(header: &GgufHeader) -> GgufKindReport {
    let gtype = header
        .declared
        .general_type
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let has_vision = matches!(
        header.metadata.get("clip.has_vision_encoder"),
        Some(GgufMeta::Bool(true))
    ) || matches!(
        header.metadata.get("clip.has_llava_projector"),
        Some(GgufMeta::Bool(true))
    ) || header.metadata.contains_key("clip.vision.image_size");
    let has_audio = matches!(
        header.metadata.get("clip.has_audio_encoder"),
        Some(GgufMeta::Bool(true))
    ) || header.metadata.contains_key("clip.audio.num_mel_bins");

    let lora_alpha = match header.metadata.get("adapter.lora.alpha") {
        Some(GgufMeta::Float(v)) => Some(*v),
        _ => None,
    };
    let imatrix_chunks = match header
        .metadata
        .get("imatrix.chunk_count")
        .or_else(|| header.metadata.get("quantize.imatrix.chunks_count"))
    {
        Some(GgufMeta::Uint(n)) => Some(*n),
        _ => None,
    };

    let (kind, roles) = if gtype == "imatrix" || header.metadata.contains_key("imatrix.chunk_count")
    {
        (
            GgufArtefactKind::ImportanceMatrix,
            vec!["importance-matrix".into()],
        )
    } else if gtype == "adapter" || header.declared.adapter_type.is_some() {
        (GgufArtefactKind::Adapter, vec!["lora".into()])
    } else if gtype == "mmproj" || header.declared.has_clip_keys {
        let mut r = vec!["mm-projector".into()];
        if has_vision || !has_audio {
            r.insert(0, "vision-encoder".into());
        }
        if has_audio {
            r.push("audio-encoder".into());
        }
        (GgufArtefactKind::Projector, r)
    } else {
        (GgufArtefactKind::Model, Vec::new())
    };

    let f_meta = |k: &str| match header.metadata.get(k) {
        Some(GgufMeta::Float(v)) => Some(*v),
        _ => None,
    };
    let u_meta = |k: &str| match header.metadata.get(k) {
        Some(GgufMeta::Uint(v)) => Some(*v),
        _ => None,
    };

    GgufKindReport {
        kind,
        roles,
        has_vision_encoder: has_vision,
        has_audio_encoder: has_audio,
        lora_alpha,
        imatrix_chunk_count: imatrix_chunks,
        sampling_temperature: f_meta("sampling.temp").or_else(|| f_meta("general.sampling.temp")),
        sampling_top_p: f_meta("sampling.top_p").or_else(|| f_meta("general.sampling.top_p")),
        sampling_top_k: u_meta("sampling.top_k").or_else(|| u_meta("general.sampling.top_k")),
    }
}

// ----------------------------------------------------------------------------
// UNX-FMT-11 & UNX-FMT-16: Actionable refusal guidance for S2 / opaque formats.
// ----------------------------------------------------------------------------

/// Structured refusal card payload for `S2` unsafe or opaque files (`UNX-FMT-11`, `DR-07`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefusalGuidance {
    pub format_id: String,
    pub safety_class: SafetyClass,
    pub headline: String,
    pub explanation: String,
    pub safe_next_step: String,
}

/// Builds actionable user-facing refusal guidance when a sniffed file is `S2`
/// or `refuse-with-guidance` (`UNX-FMT-11`, `DR-07`).
pub fn build_refusal_guidance(sniff: &SniffReport) -> Option<RefusalGuidance> {
    let sc = sniff.safety_class?;
    let action = sniff.default_action.as_deref().unwrap_or("");
    if sc != SafetyClass::S2 && action != "refuse-with-guidance" {
        return None;
    }
    let fmt = sniff
        .format
        .clone()
        .unwrap_or_else(|| "unknown-unsafe".into());
    let explanation = sniff.guidance.clone().unwrap_or_else(|| {
        "This container embeds executable code or Python pickle instructions and is never unpickled on the host.".into()
    });
    let safe_next_step = if sniff.polyglot {
        "Inspect the conflicting format findings in the Evidence drawer and re-export a clean single-format safetensors or GGUF checkpoint.".into()
    } else {
        "Convert weights inside an isolated network-disabled sandbox container to `.safetensors` or `.nxm` before loading.".into()
    };
    Some(RefusalGuidance {
        headline: format!("Refused unsafe {fmt} container"),
        format_id: fmt,
        safety_class: sc,
        explanation,
        safe_next_step,
    })
}

// ----------------------------------------------------------------------------
// UNX-DET-17: Path-scrubbed producer lineage extractor.
// ----------------------------------------------------------------------------

fn scrub_lineage_target(raw: &str) -> Option<String> {
    let (s, _) = display_safe(raw);
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    // SECURITY (UNX-SR-11, UNX-SR-25): If a tool wrote a local filesystem path
    // (`/home/alice/models/Llama-3-8B` or `C:\models\sdxl.safetensors`), NEVER
    // emit the path; reject it completely unless it is a clean `org/repo` or
    // `sha256:<hex>` or basename free of path markers.
    if looks_local(trimmed) || trimmed.contains('\\') || trimmed.contains("..") {
        return None;
    }
    let capped: String = trimmed.chars().take(128).collect();
    Some(capped)
}

/// Extracts `DerivedFrom` lineage edges at `Trust::Declared` from GGUF headers,
/// safetensors trainer/ModelSpec metadata, `mergekit_config.yml`,
/// `llm-compressor` `recipe.yaml`, and `quantize_config.json` (`UNX-DET-17`).
pub fn extract_producer_lineage(
    gguf: Option<&GgufHeader>,
    safetensors: Option<&SafetensorsHeader>,
    mergekit_yaml: Option<&str>,
    recipe_yaml: Option<&str>,
    quantize_config_json: Option<&str>,
) -> Vec<DerivedFrom> {
    let mut out: Vec<DerivedFrom> = Vec::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut push_edge = |target_raw: &str, relation: &str| {
        if let Some(target) = scrub_lineage_target(target_raw) {
            let key = (target.clone(), relation.to_string());
            if seen.insert(key) && out.len() < 64 {
                out.push(DerivedFrom {
                    target,
                    relation: relation.to_string(),
                    trust: Trust::Declared,
                });
            }
        }
    };

    if let Some(g) = gguf {
        let is_adapter = g.declared.general_type.as_deref() == Some("adapter")
            || g.declared.adapter_type.is_some();
        let is_quant = g.declared.quantized_by.is_some()
            || g.metadata.contains_key("quantize.imatrix.entries_count")
            || g.declared.file_type.is_some_and(|ft| ft >= 2 && ft != 32);
        let rel = if is_adapter {
            "adapter-for"
        } else if is_quant {
            "quantized-from"
        } else {
            "finetuned-from"
        };
        for bm in &g.declared.base_models {
            let candidate = match (&bm.organization, &bm.name) {
                (Some(org), Some(name)) if !name.contains('/') => format!("{org}/{name}"),
                (_, Some(name)) => name.clone(),
                (_, None) => bm.repo_url.clone().unwrap_or_default(),
            };
            push_edge(&candidate, rel);
        }
    }

    if let Some(st) = safetensors {
        if let Some(merged) = st.metadata.get("modelspec.merged_from") {
            for part in merged.split([',', ';']) {
                push_edge(part, "merged-from");
            }
        }
        // Kohya LoRA metadata: NEVER read `ss_dataset_dirs`; only clean model hash/version!
        let is_kohya_lora = st.metadata.contains_key("ss_network_module")
            || st.metadata.contains_key("ss_network_dim");
        if let Some(hash) = st
            .metadata
            .get("ss_sd_model_hash")
            .or_else(|| st.metadata.get("sshs_model_hash"))
        {
            push_edge(
                &format!("model-hash:{hash}"),
                if is_kohya_lora {
                    "adapter-for"
                } else {
                    "finetuned-from"
                },
            );
        } else if let Some(ver) = st.metadata.get("ss_base_model_version") {
            push_edge(
                ver,
                if is_kohya_lora {
                    "adapter-for"
                } else {
                    "finetuned-from"
                },
            );
        }
    }

    // Bounded line-by-line parser for `mergekit_config.yml` (no unsafe YAML tags!).
    if let Some(yml) = mergekit_yaml {
        for line in yml.lines().take(512) {
            let trimmed = line.trim().trim_start_matches('-').trim();
            for prefix in ["model:", "base_model:"] {
                if let Some(rest) = trimmed.strip_prefix(prefix) {
                    let val = rest.trim().trim_matches(['"', '\'']);
                    push_edge(val, "merged-from");
                }
            }
        }
    }

    // Bounded line-by-line parser for `llm-compressor` `recipe.yaml`.
    if let Some(yml) = recipe_yaml {
        let lower = yml.to_ascii_lowercase();
        let rel = if lower.contains("pruning") || lower.contains("sparsity") {
            "pruned-from"
        } else {
            "quantized-from"
        };
        for line in yml.lines().take(512) {
            let trimmed = line.trim();
            if let Some(rest) = trimmed
                .strip_prefix("model_name_or_path:")
                .or_else(|| trimmed.strip_prefix("target_model:"))
            {
                let val = rest.trim().trim_matches(['"', '\'']);
                push_edge(val, rel);
            }
        }
    }

    // Bounded JSON parser for GPTQModel / AutoAWQ `quantize_config.json`.
    if let Some(qc) = quantize_config_json {
        if qc.len() <= 256 * 1024 {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(qc) {
                for key in ["model_name_or_path", "base_model", "tokenizer_name_or_path"] {
                    if let Some(s) = val.get(key).and_then(|v| v.as_str()) {
                        push_edge(s, "quantized-from");
                    }
                }
            }
        }
    }

    out
}

// ----------------------------------------------------------------------------
// UNX-TAX-09: Image-ecosystem usage hints (ModelSpec & Civitai sidecar, untrusted).
// ----------------------------------------------------------------------------

/// Untrusted usage hints for image checkpoints & LoRAs (`UNX-TAX-09`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ImageUsageHints {
    /// Always `true`: hints come from untrusted ModelSpec/Civitai metadata.
    pub untrusted_hint: bool,
    pub trigger_words: Vec<String>,
    pub native_resolution: Option<String>,
    pub prediction_type: Option<String>,
    pub recommended_cfg: Option<f64>,
    pub recommended_steps: Option<u64>,
}

/// Extracts path-free, display-safe image usage hints from ModelSpec safetensors
/// keys and optional `.civitai.info` JSON (`UNX-TAX-09`, `UNX-SR-10`).
pub fn extract_image_usage_hints(
    safetensors: Option<&SafetensorsHeader>,
    civitai_info_json: Option<&str>,
) -> Option<ImageUsageHints> {
    let mut hints = ImageUsageHints {
        untrusted_hint: true,
        ..Default::default()
    };

    if let Some(st) = safetensors {
        if let Some(res) = st.metadata.get("modelspec.resolution") {
            hints.native_resolution = scrub_lineage_target(res);
        }
        if let Some(pred) = st.metadata.get("modelspec.prediction_type") {
            hints.prediction_type = scrub_lineage_target(pred);
        }
        if let Some(trig) = st.metadata.get("modelspec.trigger_phrase") {
            if let Some(clean_t) = scrub_lineage_target(trig) {
                hints.trigger_words.push(clean_t);
            }
        }
    }

    if let Some(raw) = civitai_info_json {
        if raw.len() <= 512 * 1024 {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) {
                if let Some(arr) = val.get("trainedWords").and_then(|v| v.as_array()) {
                    for w in arr.iter().take(32) {
                        if let Some(s) = w.as_str().and_then(scrub_lineage_target) {
                            if !hints.trigger_words.contains(&s) {
                                hints.trigger_words.push(s);
                            }
                        }
                    }
                }
            }
        }
    }

    if hints.trigger_words.is_empty()
        && hints.native_resolution.is_none()
        && hints.prediction_type.is_none()
    {
        None
    } else {
        Some(hints)
    }
}

// ----------------------------------------------------------------------------
// UNX-TAX-10: Capability status state machine (intrinsic vs machine-local).
// ----------------------------------------------------------------------------

/// Machine-local readiness state (`UNX-TAX-10`), never stored inside shared Tag Records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LocalReadinessState {
    Ready,
    IncompletePipeline,
    BackendMissing,
    HardwareInsufficient,
    ConsentRequired,
    RefusedUnsafe,
}

/// Combined intrinsic + local status for a capability (`UNX-TAX-10`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalCapabilityStatus {
    pub task: String,
    /// Intrinsic completeness (`"complete"` or `"incomplete"`).
    pub intrinsic_completeness: String,
    /// Machine-local readiness state.
    pub local_state: LocalReadinessState,
    /// Plain-language reason.
    pub reason: String,
}

/// Computes machine-local readiness for each task on `record` without mutating
/// the intrinsic `TagRecord` (`UNX-TAX-10`).
pub fn evaluate_local_capability_status(
    record: &TagRecord,
    available_backends: &[String],
    fit: &FitEstimate,
    voice_consent_granted: bool,
) -> Vec<LocalCapabilityStatus> {
    let unsafe_refused = record.format.safety_class == SafetyClass::S2;
    let needs_voice_consent = record.features.iter().any(|f| f.id == "voice-cloning")
        || record
            .governance
            .sensitive
            .iter()
            .any(|s| s.contains("voice") || s.contains("likeness"));

    record
        .tasks
        .iter()
        .map(|t| {
            let intrinsic = t
                .completeness
                .clone()
                .unwrap_or_else(|| "complete".to_string());
            if unsafe_refused {
                return LocalCapabilityStatus {
                    task: t.id.clone(),
                    intrinsic_completeness: intrinsic,
                    local_state: LocalReadinessState::RefusedUnsafe,
                    reason: "Refused: S2 container format may carry executable pickle/code.".into(),
                };
            }
            if intrinsic == "incomplete" {
                let missing = t
                    .missing_roles
                    .as_ref()
                    .map(|m| m.join(", "))
                    .unwrap_or_else(|| "required companion component".into());
                return LocalCapabilityStatus {
                    task: t.id.clone(),
                    intrinsic_completeness: intrinsic,
                    local_state: LocalReadinessState::IncompletePipeline,
                    reason: format!("Missing component roles: {missing}"),
                };
            }
            if needs_voice_consent && !voice_consent_granted {
                return LocalCapabilityStatus {
                    task: t.id.clone(),
                    intrinsic_completeness: intrinsic,
                    local_state: LocalReadinessState::ConsentRequired,
                    reason: "Explicit voice/likeness consent is required before synthesis.".into(),
                };
            }
            if fit.verdict == FitVerdict::TooLarge {
                return LocalCapabilityStatus {
                    task: t.id.clone(),
                    intrinsic_completeness: intrinsic,
                    local_state: LocalReadinessState::HardwareInsufficient,
                    reason: fit.reason.clone(),
                };
            }
            let backend_ok = available_backends.is_empty()
                || available_backends
                    .iter()
                    .any(|b| backend_supports_format_and_task(b, &record.format.container, &t.id));
            if !backend_ok {
                return LocalCapabilityStatus {
                    task: t.id.clone(),
                    intrinsic_completeness: intrinsic,
                    local_state: LocalReadinessState::BackendMissing,
                    reason: format!(
                        "No installed backend advertises {} for {}",
                        t.id, record.format.container
                    ),
                };
            }
            LocalCapabilityStatus {
                task: t.id.clone(),
                intrinsic_completeness: intrinsic,
                local_state: LocalReadinessState::Ready,
                reason: "All required components, hardware budget, and backend checks passed."
                    .into(),
            }
        })
        .collect()
}

fn backend_supports_format_and_task(backend: &str, container: &str, task: &str) -> bool {
    match backend {
        "nexus-native" => {
            matches!(container, "nexus-v1" | "nxm-v2" | "safetensors-nx")
                && task == "text-generation"
        }
        "llama.cpp" => {
            container == "gguf"
                && matches!(
                    task,
                    "text-generation"
                        | "feature-extraction"
                        | "text-ranking"
                        | "image-text-to-text"
                )
        }
        "onnxruntime" | "sherpa-onnx" => container == "onnx",
        "diffusers-worker" => {
            matches!(container, "safetensors" | "safetensors-nx" | "gguf")
                && matches!(
                    task,
                    "text-to-image" | "image-to-image" | "text-to-video" | "nx:image-outpainting"
                )
        }
        _ => false,
    }
}

// ----------------------------------------------------------------------------
// UNX-TAX-06 & UNX-API-02: Derived legacy NEXUS capabilities & Ollama `/api/show`.
// ----------------------------------------------------------------------------

/// Derives legacy NEXUS capability strings (`UNX-TAX-06`, `UNX-INV-05`) directly
/// from `record` so callers never receive hardcoded capability lies (for example,
/// `"mamba-ssm"` appears ONLY when the architecture is actually SSM/hybrid!).
pub fn derive_legacy_nexus_capabilities(record: &TagRecord) -> Vec<String> {
    let mut caps: BTreeSet<String> = BTreeSet::new();

    if matches!(
        record.format.container.as_str(),
        "nexus-v1" | "nxm-v2" | "safetensors-nx"
    ) {
        caps.insert("page-aligned-4096-mmap".into());
        caps.insert("merkle-segment-integrity".into());
    }
    if matches!(
        record.format.encoding.as_str(),
        "ternary-hybrid" | "ternary-all" | "ternary_2bit_grouped"
    ) {
        caps.insert("ternary-1.58bit-grouped".into());
    }
    if matches!(
        record.architecture.arch.as_str(),
        "arch:mamba" | "arch:mamba2" | "arch:jamba" | "arch:rwkv"
    ) {
        caps.insert("mamba-ssm".into());
    }
    if matches!(
        record.architecture.arch.as_str(),
        "arch:mixtral" | "arch:deepseek" | "arch:jamba"
    ) || record
        .architecture
        .structural_class
        .as_deref()
        .is_some_and(|c| c.contains("moe"))
    {
        caps.insert("moe-routing".into());
    }
    for t in &record.tasks {
        if t.completeness.as_deref() != Some("incomplete") {
            caps.insert(t.id.clone());
        }
    }
    for f in &record.features {
        caps.insert(f.id.clone());
    }
    caps.into_iter().collect()
}

/// Derives the exact `capabilities` array expected by Ollama's `/api/show`
/// endpoint (`UNX-API-02`, matching upstream `ollama/ollama`
/// `types/model/capability.go`: `"completion"`, `"tools"`, `"insert"`,
/// `"vision"`, `"embedding"`, `"thinking"`, `"image"`, `"audio"`, `"speech"`).
pub fn derive_ollama_capabilities(record: &TagRecord) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push_unique = |cap: &str| {
        if !out.iter().any(|x| x == cap) {
            out.push(cap.to_string());
        }
    };

    let has_task = |id: &str| {
        record
            .tasks
            .iter()
            .any(|t| t.id == id && t.completeness.as_deref() != Some("incomplete"))
    };
    let has_feat = |id: &str| record.features.iter().any(|f| f.id == id);

    if has_task("text-generation") || has_task("image-text-to-text") {
        push_unique("completion");
    }
    if has_feat("tools") {
        push_unique("tools");
    }
    if has_feat("insert") {
        push_unique("insert");
    }
    if has_feat("vision") || has_task("image-text-to-text") {
        push_unique("vision");
    }
    if has_feat("embedding") || has_task("feature-extraction") || has_task("sentence-similarity") {
        push_unique("embedding");
    }
    if has_feat("thinking") {
        push_unique("thinking");
    }
    if has_feat("image-out") || has_task("text-to-image") || has_task("image-to-image") {
        push_unique("image");
    }
    if has_feat("audio-in") || has_task("automatic-speech-recognition") {
        push_unique("audio");
    }
    if has_feat("audio-out") || has_task("text-to-speech") || has_task("nx:voice-chat") {
        push_unique("speech");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::{
        Architecture, FormatInfo, Governance, Integrity, Modality, Provenance, Resources,
        RulePackRef, Subject, SubjectKind, TaskTag, Taxonomy, NO_RULE_PACK_SHA256,
    };

    fn sample_record(arch: &str, task: &str, bytes: u64) -> TagRecord {
        TagRecord {
            tag_record_version: 1,
            taxonomy: Taxonomy {
                nx: "1.0.0".into(),
                hf_tasks: "0.28.0".into(),
            },
            rule_pack: RulePackRef {
                version: "none".into(),
                sha256: NO_RULE_PACK_SHA256.into(),
            },
            subject: Subject {
                kind: SubjectKind::Component,
                id: format!("sha256:{}", "a".repeat(64)),
                display_name: "qwen2.5-7b".into(),
                location: None,
            },
            modality: Modality {
                inputs: vec!["text".into()],
                outputs: vec!["text".into()],
            },
            tasks: vec![TaskTag {
                id: task.into(),
                subtask: None,
                trust: Trust::Derived,
                confidence: Some(0.95),
                completeness: Some("complete".into()),
                missing_roles: None,
                evidence: Vec::new(),
            }],
            features: vec![
                crate::record::FeatureTag {
                    id: "tools".into(),
                    trust: Trust::Declared,
                    evidence: Vec::new(),
                },
                crate::record::FeatureTag {
                    id: "thinking".into(),
                    trust: Trust::Declared,
                    evidence: Vec::new(),
                },
            ],
            roles: Vec::new(),
            architecture: Architecture {
                arch: arch.into(),
                structural_class: None,
                base_group: "base:qwen2.5-7b".into(),
                params: Some(7_000_000_000),
                layers: Some(28),
                width: Some(3584),
                context: Some(4096),
                derived_from: Vec::new(),
            },
            format: FormatInfo {
                container: "gguf".into(),
                encoding: "q4_k_m".into(),
                safety_class: SafetyClass::S0,
            },
            declared: None,
            governance: Governance {
                license: "apache-2.0".into(),
                license_flags: vec!["permissive".into()],
                integrity: Integrity::DigestVerified,
                provenance: Provenance::HubDownload,
                sensitive: Vec::new(),
            },
            resources: Some(Resources {
                total_bytes: Some(bytes),
                estimated_ram_bytes: None,
                native_resolution: None,
                sample_rate_hz: None,
            }),
            usage: None,
            disagreements: Vec::new(),
            unknowns: Vec::new(),
            generated_at: "2026-11-26T00:00:00Z".into(),
        }
    }

    #[test]
    fn derived_capabilities_are_truthful_and_match_ollama_spec() {
        let dense = sample_record("arch:qwen2", "text-generation", 4_500_000_000);
        let legacy = derive_legacy_nexus_capabilities(&dense);
        // Dense Qwen2 MUST NOT claim mamba-ssm (`UNX-INV-05`)!
        assert!(!legacy.iter().any(|c| c == "mamba-ssm"));
        assert!(legacy.iter().any(|c| c == "text-generation"));
        assert!(legacy.iter().any(|c| c == "tools"));

        let ollama_caps = derive_ollama_capabilities(&dense);
        assert_eq!(ollama_caps, vec!["completion", "tools", "thinking"]);

        let mamba = sample_record("arch:mamba2", "text-generation", 2_000_000_000);
        assert!(derive_legacy_nexus_capabilities(&mamba)
            .iter()
            .any(|c| c == "mamba-ssm"));
    }

    #[test]
    fn fit_estimator_distinguishes_fits_offload_and_too_large() {
        let rec = sample_record("arch:qwen2", "text-generation", 4 * 1024 * 1024 * 1024);
        let fits = estimate_model_fit(
            &rec,
            32 * 1024 * 1024 * 1024,
            Some(12 * 1024 * 1024 * 1024),
            Some(4096),
        );
        assert_eq!(fits.verdict, FitVerdict::FitsInMemory);
        assert!(fits.is_estimate);

        let offload = estimate_model_fit(
            &rec,
            32 * 1024 * 1024 * 1024,
            Some(3 * 1024 * 1024 * 1024),
            Some(4096),
        );
        assert_eq!(offload.verdict, FitVerdict::NeedsOffload);

        let too_big = estimate_model_fit(&rec, 2 * 1024 * 1024 * 1024, None, Some(4096));
        assert_eq!(too_big.verdict, FitVerdict::TooLarge);
    }

    /// A file of an unknown kind, a missing size and an unknown memory size must not read "Fits in memory".
    #[test]
    fn fit_estimator_says_unknown_instead_of_fits() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let mut odd = sample_record("arch:unknown", "text-generation", 12_000);
        odd.format.container = "unknown".into();
        let no_size = sample_record("arch:qwen2", "text-generation", 0);
        for rec in [&odd, &no_size] {
            let e = estimate_model_fit(rec, 32 * GIB, None, None);
            assert_eq!(e.verdict, FitVerdict::Unknown);
            assert_eq!(e.badge_label, "Fit unknown");
            assert_eq!(e.total_estimated_bytes, 0);
            assert!(e.reason.starts_with("No estimate: "), "{}", e.reason);
        }
        let known = sample_record("arch:qwen2", "text-generation", 4 * GIB);
        let no_ram = estimate_model_fit(&known, 0, None, None);
        assert_eq!(no_ram.verdict, FitVerdict::Unknown);
        assert!(no_ram.total_estimated_bytes > 4 * GIB);
    }

    #[test]
    fn lineage_extractor_scrubs_local_paths() {
        let yml =
            "models:\n  - model: Qwen/Qwen2.5-7B\n  - model: /home/alice/secret/local_model\n";
        let edges = extract_producer_lineage(None, None, Some(yml), None, None);
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].target, "Qwen/Qwen2.5-7B");
        assert_eq!(edges[0].relation, "merged-from");
        assert_eq!(edges[0].trust, Trust::Declared);
    }
}
