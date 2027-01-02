// =============================================================================
// File: crates/nexus-ollama/src/compiler.rs
// Purpose: Unified streaming `.nexus` v1 model compiler supporting Ollama local
//          stores, GGUF v2/v3 files, and HuggingFace `.safetensors` checkpoints
//          (Dense Transformer, Sparse MoE, Mamba/SSM, and Hybrid architectures).
// Inputs/Outputs: Streams source tensors one-by-one, applies configurable
//                 `QuantPolicy` (with sensitive-layer preservation), computes
//                 honest per-layer cosine similarity & MSE, and emits `.nexus` v1.
// Trust Boundaries: Untrusted model paths, Ollama store tags, and weight blobs.
// Security Controls:
//   - NIST SP 800-53 SI-10 (Input Validation) & SC-13 (Optional FIPS 180-4
//     SHA-256 verification of source Ollama model blobs before compilation).
//   - OWASP ASVS L2 V5.1 / V12.3 (Path Traversal): Delegates digest and model
//     ref validation to `crate::ollama`.
//   - CWE-22 / CWE-125 / CWE-190 / CWE-369: Safe zero-norm cosine handling and
//     checked tensor sizing throughout compilation.
// Dependencies: `serde`, `nexus_ternary_kernels`, `crate::{arch, gguf, nexus_format, ollama, quant, safetensors}`.
// =============================================================================

use crate::arch::{
    canonicalize_tensor_name, classify_gguf, classify_safetensors, is_sensitive_tensor,
    packed_experts, ArchitectureConfig, AudioSpec, LayerDescriptor, LayerKind, VisionSpec,
};
use crate::error::{fmt_err, Error, Result};
use crate::gguf::{GgufFile, GgufTensorInfo};
use crate::native_weights::NativeWeights;
use crate::nexus_format::{
    ConversionReport, HardwareProfileHint, LayerConversionMetrics, NexusManifest,
    NexusPayloadStaging, NexusSourceInfo, NexusTensorDtype, NexusTokenizer, NEXUS_FORMAT_VERSION,
};
use crate::ollama::{
    discover_models_dir, list_ollama_models, resolve_ollama_model, verify_file_sha256,
};
use crate::quant::GgmlType;
use crate::repack::{write_all, Sums, Weights};
use crate::safetensors::{SafetensorsModel, SafetensorsTensorInfo};
use nexus_ternary_kernels::GroupedTernaryMatrix;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;
use std::str::FromStr;

/// Quantization policy controlling how tensors are encoded in `.nexus` v1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum QuantPolicy {
    /// Packs bulk 2D linear projections into 1.58-bit `Ternary2BitGrouped` while
    /// preserving sensitive tensors (embeddings, norms, `lm_head`, MoE routers,
    /// SSM state/conv/dt parameters) in `F16`/`F32`.
    TernaryHybrid,
    /// Packs all 2D weight matrices into 1.58-bit `Ternary2BitGrouped` (1D vectors stay `F32`).
    TernaryAll,
    /// Packs eligible tensors into GGML `Q8_0` (near-lossless 8-bit).
    Q8_0,
    /// Packs eligible tensors into GGML `Q4_0` (compact 4-bit).
    Q4_0,
    /// Preserves all tensors in IEEE 754 `F16` (1D norms/biases in `F32`).
    F16,
}

impl FromStr for QuantPolicy {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_lowercase().as_str() {
            "ternary-hybrid" | "ternary_hybrid" => Ok(Self::TernaryHybrid),
            "ternary-all" | "ternary_all" => Ok(Self::TernaryAll),
            "q8_0" | "q8-0" => Ok(Self::Q8_0),
            "q4_0" | "q4-0" => Ok(Self::Q4_0),
            "f16" => Ok(Self::F16),
            other => fmt_err(format!(
                "unknown quant policy '{other}' (expected: ternary-hybrid, ternary-all, q8_0, q4_0, f16)"
            )),
        }
    }
}

impl fmt::Display for QuantPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TernaryHybrid => write!(f, "ternary-hybrid"),
            Self::TernaryAll => write!(f, "ternary-all"),
            Self::Q8_0 => write!(f, "q8_0"),
            Self::Q4_0 => write!(f, "q4_0"),
            Self::F16 => write!(f, "f16"),
        }
    }
}

/// Compilation options for `.nexus` v1 generation.
#[derive(Debug, Clone)]
pub struct CompileOptions {
    /// Target quantization policy (default `q8_0`).
    pub policy: QuantPolicy,
    /// Column group size for `Ternary2BitGrouped` scales (default `128`).
    pub group_size: usize,
    /// If `true` and compiling from an Ollama store, verify the GGUF blob SHA-256 digest first (`FIPS 180-4`).
    pub verify_digest: bool,
}

impl Default for CompileOptions {
    /// `q8_0` is the default because it keeps an ordinary model usable. The ternary policies fit only
    /// models that were trained for ternary weights, so they must be chosen by name.
    fn default() -> Self {
        Self {
            policy: QuantPolicy::Q8_0,
            group_size: 128,
            verify_digest: false,
        }
    }
}

/// Compiles a model from a local Ollama store (`models_dir` + `model_ref`) into `.nexus` v1.
pub fn compile_ollama_model(
    models_dir: &Path,
    model_ref: &str,
    output: &Path,
    opts: &CompileOptions,
) -> Result<NexusManifest> {
    let entry = resolve_ollama_model(models_dir, model_ref)?;
    if opts.verify_digest {
        // SECURITY: Verify SHA-256 digest of Ollama GGUF blob before mapping (FIPS 180-4).
        verify_file_sha256(&entry.model_blob_path, &entry.model_digest)?;
    }

    let gguf = GgufFile::open(&entry.model_blob_path)?;
    let source = NexusSourceInfo {
        format: "ollama".to_string(),
        origin: entry.full_ref.clone(),
        digest: Some(entry.model_digest.clone()),
        quant_policy: opts.policy.to_string(),
    };
    // Ollama ships the Gemma 3 vision encoder as a separate `image.projector` layer (a llama.cpp mmproj). It is
    // converted with the text model when its layout is supported; otherwise the text model is still converted and
    // the reason is printed (no path, CWE-532).
    let projector = match entry.projector_blob_path.as_ref() {
        Some(path) => match GgufFile::open(path) {
            Ok(mm) => {
                match classify_gguf(&gguf).map(|(a, _)| validate_mmproj(&mm, a.hidden_size)) {
                    Ok(Ok(_)) => Some(mm),
                    Ok(Err(e)) | Err(e) => {
                        eprintln!("note: the model's vision projector is not converted ({e}); the result is text-only");
                        None
                    }
                }
            }
            Err(e) => {
                eprintln!("note: the model's vision projector could not be read ({e}); the result is text-only");
                None
            }
        },
        None => None,
    };
    compile_gguf_loaded(
        &gguf,
        projector.as_ref(),
        source,
        (entry.chat_template.clone(), entry.chat_renderer.clone()),
        entry.system_prompt.clone(),
        ollama_stop_sequences(entry.parameters.as_ref())?,
        output,
        opts,
    )
}

/// Extract explicit Ollama stop strings rather than inferring stops from a model family.
pub(crate) fn ollama_stop_sequences(parameters: Option<&serde_json::Value>) -> Result<Vec<String>> {
    let Some(value) = parameters.and_then(|p| p.get("stop")) else {
        return Ok(Vec::new());
    };
    let stops = match value {
        serde_json::Value::String(s) => vec![s.clone()],
        serde_json::Value::Array(values) => {
            if values.len() > crate::nexus_format::MAX_STOP_SEQUENCES {
                return fmt_err("too many Ollama stop sequences");
            }
            values
                .iter()
                .map(|v| {
                    v.as_str().map(str::to_owned).ok_or_else(|| {
                        Error::Format("Ollama stop sequences must be strings".into())
                    })
                })
                .collect::<Result<Vec<_>>>()?
        }
        _ => return fmt_err("Ollama stop must be a string or an array of strings"),
    };
    crate::nexus_format::validate_stop_sequences(&stops)?;
    Ok(stops)
}

/// Rejects compilation when `output` resolves to the same existing file as `input` (`B3`, `CWE-73`).
fn reject_input_output_alias(input: &Path, output: &Path) -> Result<()> {
    if input == output {
        return Err(Error::Security(format!(
            "output path '{}' must not alias input path",
            output.display()
        )));
    }
    if let (Ok(canon_in), Ok(canon_out)) = (input.canonicalize(), output.canonicalize()) {
        if canon_in == canon_out {
            return Err(Error::Security(format!(
                "output path '{}' resolves to the same file as input '{}'",
                output.display(),
                input.display()
            )));
        }
    }
    Ok(())
}

/// Compiles a standalone `.gguf` file into `.nexus` v1.
pub fn compile_gguf(
    gguf_path: &Path,
    output: &Path,
    opts: &CompileOptions,
) -> Result<NexusManifest> {
    reject_input_output_alias(gguf_path, output)?;
    // A split set (`*-00001-of-0000N.gguf`) is opened whole; a plain file as before.
    let gguf = GgufFile::open_split(gguf_path)?;
    let origin = gguf_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("model.gguf")
        .to_string();
    let source = NexusSourceInfo {
        format: "gguf".to_string(),
        origin,
        digest: None,
        quant_policy: opts.policy.to_string(),
    };
    compile_gguf_loaded(
        &gguf,
        None,
        source,
        (None, None),
        None,
        Vec::new(),
        output,
        opts,
    )
}

/// Compiles a `.gguf` text model together with its llama.cpp vision projector (`mmproj`, a `clip` GGUF) into one
/// `.nexus` v1 file, so the converted model accepts images (Gemma 3). The projector's tensors keep their `v.*` /
/// `mm.*` names and are stored as F16 (F32 for 1-D tensors) whatever the text policy, because the encoder has no
/// quantised kernels and its accuracy decides what the model "sees".
///
/// # Errors
/// Refuses (fail closed, CWE-754) a projector type other than `gemma3`, a geometry outside [`VisionSpec`] bounds,
/// a projector whose output width differs from the text model, and any missing or unexpected tensor.
pub fn compile_gguf_with_mmproj(
    gguf_path: &Path,
    mmproj_path: &Path,
    output: &Path,
    opts: &CompileOptions,
) -> Result<NexusManifest> {
    reject_input_output_alias(gguf_path, output)?;
    reject_input_output_alias(mmproj_path, output)?;
    // A split set (`*-00001-of-0000N.gguf`) is opened whole; a plain file as before.
    let gguf = GgufFile::open_split(gguf_path)?;
    let mm = GgufFile::open(mmproj_path)?;
    let origin = gguf_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("model.gguf")
        .to_string();
    let source = NexusSourceInfo {
        format: "gguf".to_string(),
        origin,
        digest: None,
        quant_policy: opts.policy.to_string(),
    };
    compile_gguf_loaded(
        &gguf,
        Some(&mm),
        source,
        (None, None),
        None,
        Vec::new(),
        output,
        opts,
    )
}

/// Reads and validates the vision encoder geometry of a llama.cpp `clip` (mmproj) GGUF.
///
/// # Security
/// Every value comes from an untrusted file and is checked by [`VisionSpec::validate`] (CWE-20, CWE-400); the
/// tensor set must match the gemma3 layout exactly (no unknown tensor is silently ignored, CWE-754).
pub fn vision_spec_from_mmproj(mm: &GgufFile, text_hidden: usize) -> Result<VisionSpec> {
    if mm.architecture() != Some("clip") {
        return fmt_err("the vision projector file is not a llama.cpp clip (mmproj) GGUF");
    }
    if mm
        .get_meta("clip.has_vision_encoder")
        .and_then(|v| v.as_bool())
        != Some(true)
    {
        return fmt_err("the projector file has no vision encoder");
    }
    let u = |k: &str| {
        mm.get_meta(&format!("clip.vision.{k}"))
            .and_then(|v| v.as_usize())
    };
    let need = |k: &str| {
        u(k).ok_or_else(|| Error::Format(format!("projector file is missing clip.vision.{k}")))
    };
    let tri = |k: &str, d: f32| -> Result<[f32; 3]> {
        match mm
            .get_meta(&format!("clip.vision.{k}"))
            .and_then(|v| v.as_f32_array())
        {
            Some(v) if v.len() == 3 => Ok([v[0], v[1], v[2]]),
            Some(_) => fmt_err(format!("clip.vision.{k} must have three values")),
            None => Ok([d; 3]),
        }
    };
    let projector = mm
        .get_meta("clip.projector_type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let image_size = need("image_size")?;
    let patch_size = need("patch_size")?;
    // 0 when patch_size is 0 (refused by the shape checks that follow).
    let side = image_size.checked_div(patch_size).unwrap_or(0);
    // Gemma 3 pools the 64 x 64 patch grid 4 x 4 into 16 x 16 = 256 soft tokens (llama.cpp clip `GEMMA3`).
    // Qwen2-VL merges 2 x 2 patches per token (fixed in the model; the file has no key for it).
    let qwen = matches!(
        projector.as_str(),
        "qwen2vl_merger" | "qwen2.5vl_merger" | "qwen3vl_merger"
    );
    // Pixtral (PRC-18) keeps every patch as a token (no pooling or merging).
    let scale = if qwen {
        2
    } else if projector == "pixtral" {
        // Mistral 3 / Ministral 3 (PRC-18b) merge 2 x 2 patches (`clip.vision.spatial_merge_size`).
        u("spatial_merge_size").unwrap_or(1).max(1)
    } else {
        u("projector.scale_factor").unwrap_or(4).max(1)
    };
    let pooled = side / scale;
    // Qwen2-VL files carry the text width as `feed_forward_length`; the MLP width is read from the tensor instead.
    let ff = if qwen {
        mm.tensors
            .iter()
            .find(|t| t.name == "v.blk.0.ffn_up.weight")
            .and_then(|t| t.row_major_shape.iter().copied().max())
            .ok_or_else(|| {
                Error::Format("projector file is missing tensor 'v.blk.0.ffn_up.weight'".into())
            })?
    } else {
        need("feed_forward_length")?
    };
    let window_pattern = if projector == "qwen2.5vl_merger" {
        need("n_wa_pattern").map(Some)
    } else {
        Ok(None)
    };
    // Qwen3-VL DeepStack layers: the blocks that have their own merger in the file (PRC-18). Taken from the tensors,
    // and the layout check below then requires exactly those mergers.
    let deepstack: Vec<usize> = if projector == "qwen3vl_merger" {
        let mut d: Vec<usize> = mm
            .tensors
            .iter()
            .filter_map(|t| {
                t.name
                    .strip_prefix("v.deepstack.")?
                    .strip_suffix(".fc1.weight")?
                    .parse()
                    .ok()
            })
            .collect();
        d.sort_unstable();
        d
    } else {
        Vec::new()
    };
    let spec = VisionSpec {
        projector,
        image_size,
        patch_size,
        hidden: need("embedding_length")?,
        heads: need("attention.head_count")?,
        ff,
        layers: need("block_count")?,
        eps: mm
            .get_meta("clip.vision.attention.layer_norm_epsilon")
            .and_then(|v| v.as_f32())
            .unwrap_or(1e-6),
        image_mean: tri("image_mean", 0.5)?,
        image_std: tri("image_std", 0.5)?,
        tokens_per_image: pooled * pooled,
        projection_dim: need("projection_dim")?,
        // Qwen2.5-VL requires it (llama.cpp clip loader); absent for every other projector.
        window_pattern: window_pattern?,
        deepstack,
    };
    spec.validate(text_hidden)?;
    let expected = expected_vision_tensors(&spec);
    let present: std::collections::BTreeMap<&str, &[usize]> = mm
        .tensors
        .iter()
        .map(|t| (t.name.as_str(), t.row_major_shape.as_slice()))
        .collect();
    // SECURITY: every tensor must belong to the declared layout; nothing is silently ignored (CWE-754).
    for name in present.keys() {
        if !expected.iter().any(|(n, _)| n == name) {
            return fmt_err(format!(
                "projector tensor '{name}' is not part of the {} vision layout",
                spec.projector
            ));
        }
    }
    for (name, shapes) in &expected {
        match present.get(name.as_str()) {
            Some(shape) if shapes.iter().any(|s| s.as_slice() == *shape) => {}
            Some(shape) => {
                return fmt_err(format!(
                    "projector tensor '{name}' has shape {shape:?}, expected one of {shapes:?}"
                ))
            }
            None => return fmt_err(format!("projector file is missing tensor '{name}'")),
        }
    }
    Ok(spec)
}

/// Whether a llama.cpp `clip` GGUF carries an audio encoder and no vision encoder (NRT-8).
fn is_audio_mmproj(mm: &GgufFile) -> bool {
    let flag = |k: &str| mm.get_meta(k).and_then(|v| v.as_bool()) == Some(true);
    flag("clip.has_audio_encoder") && !flag("clip.has_vision_encoder")
}

/// Validates a projector file of either kind (vision or audio) against the text model width; used where a
/// projector is checked before conversion or a direct load (NRT-8).
///
/// # Security
/// Fails closed on any layout this runtime does not implement exactly (CWE-20, CWE-754).
pub fn validate_mmproj(mm: &GgufFile, text_hidden: usize) -> Result<()> {
    if is_audio_mmproj(mm) {
        audio_spec_from_mmproj(mm, text_hidden).map(|_| ())
    } else {
        vision_spec_from_mmproj(mm, text_hidden).map(|_| ())
    }
}

/// Reads and validates the audio encoder geometry of a llama.cpp `clip` (mmproj) GGUF (NRT-8, Voxtral).
///
/// # Security
/// Every value comes from an untrusted file and is checked by [`AudioSpec::validate`] (CWE-20, CWE-400); the
/// tensor set must match the projector's layout exactly (no unknown tensor is silently ignored, CWE-754).
pub fn audio_spec_from_mmproj(mm: &GgufFile, text_hidden: usize) -> Result<AudioSpec> {
    if mm.architecture() != Some("clip") {
        return fmt_err("the audio projector file is not a llama.cpp clip (mmproj) GGUF");
    }
    if !is_audio_mmproj(mm) {
        return fmt_err("the projector file has no audio encoder");
    }
    let u = |k: &str| {
        mm.get_meta(&format!("clip.audio.{k}"))
            .and_then(|v| v.as_usize())
    };
    let need = |k: &str| {
        u(k).ok_or_else(|| Error::Format(format!("projector file is missing clip.audio.{k}")))
    };
    let projector = mm
        .get_meta("clip.projector_type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let projector_is_qwen2a = projector == "qwen2a";
    // The learned positions give the encoder window (Whisper: 1500 frames after the stride-2 convolution).
    let max_positions = mm
        .tensors
        .iter()
        .find(|t| t.name == "a.position_embd.weight")
        .and_then(|t| t.row_major_shape.first().copied())
        .ok_or_else(|| {
            Error::Format("projector file is missing tensor 'a.position_embd.weight'".into())
        })?;
    let spec = AudioSpec {
        projector,
        n_mels: need("num_mel_bins")?,
        hidden: need("embedding_length")?,
        heads: need("attention.head_count")?,
        ff: need("feed_forward_length")?,
        layers: need("block_count")?,
        eps: mm
            .get_meta("clip.audio.attention.layer_norm_epsilon")
            .and_then(|v| v.as_f32())
            .unwrap_or(1e-5),
        max_positions,
        // Qwen2-Audio (PRC-21) has no stacking key: its fixed stride-2 average pool plays that role.
        stack_factor: if projector_is_qwen2a {
            2
        } else {
            need("projector.stack_factor")?
        },
        projection_dim: need("projection_dim")?,
    };
    spec.validate(text_hidden)?;
    let expected = expected_audio_tensors(&spec);
    let present: std::collections::BTreeMap<&str, &[usize]> = mm
        .tensors
        .iter()
        .map(|t| (t.name.as_str(), t.row_major_shape.as_slice()))
        .collect();
    // SECURITY: every tensor must belong to the declared layout; nothing is silently ignored (CWE-754).
    for name in present.keys() {
        if !expected.iter().any(|(n, _)| n == name) {
            return fmt_err(format!(
                "projector tensor '{name}' is not part of the {} audio layout",
                spec.projector
            ));
        }
    }
    for (name, shapes) in &expected {
        match present.get(name.as_str()) {
            Some(shape) if shapes.iter().any(|s| s.as_slice() == *shape) => {}
            Some(shape) => {
                return fmt_err(format!(
                    "projector tensor '{name}' has shape {shape:?}, expected one of {shapes:?}"
                ))
            }
            None => return fmt_err(format!("projector file is missing tensor '{name}'")),
        }
    }
    Ok(spec)
}

/// Every tensor of a Voxtral or Qwen2-Audio mmproj with its row-major shapes (NRT-8, PRC-21): the Whisper encoder
/// (two 1-D convolutions of width 3 with biases, learned positions, pre-LN blocks whose key projection has no bias,
/// final LayerNorm), then Voxtral's bias-free two-layer projector over `stack_factor` concatenated frames, or
/// Qwen2-Audio's single linear layer with bias (`mm.a.fc`).
pub fn expected_audio_tensors(spec: &AudioSpec) -> Vec<(String, Vec<Vec<usize>>)> {
    let (h, f, m) = (spec.hidden, spec.ff, spec.n_mels);
    let stacked = h * spec.stack_factor;
    let mut v = vec![
        ("a.conv1d.1.weight".to_string(), vec![vec![h, m, 3]]),
        ("a.conv1d.1.bias".to_string(), vec![vec![h, 1], vec![h]]),
        ("a.conv1d.2.weight".to_string(), vec![vec![h, h, 3]]),
        ("a.conv1d.2.bias".to_string(), vec![vec![h, 1], vec![h]]),
        (
            "a.position_embd.weight".to_string(),
            vec![vec![spec.max_positions, h]],
        ),
        ("a.post_ln.weight".to_string(), vec![vec![h]]),
        ("a.post_ln.bias".to_string(), vec![vec![h]]),
    ];
    if spec.projector == "qwen2a" {
        v.push((
            "mm.a.fc.weight".to_string(),
            vec![vec![spec.projection_dim, h]],
        ));
        v.push(("mm.a.fc.bias".to_string(), vec![vec![spec.projection_dim]]));
    } else {
        v.push((
            "mm.a.mlp.1.weight".to_string(),
            vec![vec![spec.projection_dim, stacked]],
        ));
        v.push((
            "mm.a.mlp.2.weight".to_string(),
            vec![vec![spec.projection_dim, spec.projection_dim]],
        ));
    }
    for i in 0..spec.layers {
        for t in ["attn_q", "attn_v", "attn_out"] {
            v.push((format!("a.blk.{i}.{t}.weight"), vec![vec![h, h]]));
            v.push((format!("a.blk.{i}.{t}.bias"), vec![vec![h]]));
        }
        v.push((format!("a.blk.{i}.attn_k.weight"), vec![vec![h, h]]));
        for t in ["ln1", "ln2"] {
            v.push((format!("a.blk.{i}.{t}.weight"), vec![vec![h]]));
            v.push((format!("a.blk.{i}.{t}.bias"), vec![vec![h]]));
        }
        v.push((format!("a.blk.{i}.ffn_up.weight"), vec![vec![f, h]]));
        v.push((format!("a.blk.{i}.ffn_up.bias"), vec![vec![f]]));
        v.push((format!("a.blk.{i}.ffn_down.weight"), vec![vec![h, f]]));
        v.push((format!("a.blk.{i}.ffn_down.bias"), vec![vec![h]]));
    }
    v
}

/// Every tensor of a gemma3 mmproj with its allowed row-major shapes. The two MLP matrices are matched by shape,
/// because some exporters (Ollama) swap the `ffn_up` / `ffn_down` names (llama.cpp clip loader does the same).
pub fn expected_gemma3_vision_tensors(spec: &VisionSpec) -> Vec<(String, Vec<Vec<usize>>)> {
    let h = spec.hidden;
    let mut v = siglip_encoder_tensors(spec);
    v.push(("mm.soft_emb_norm.weight".to_string(), vec![vec![h]]));
    v.push((
        "mm.input_projection.weight".to_string(),
        vec![vec![h, spec.projection_dim]],
    ));
    v
}

/// Every tensor of the declared projector type with its allowed row-major shapes (NRT-5): the shared SigLIP encoder
/// plus the projector's own tensors. Idefics3 (SmolVLM) has one bias-free linear layer `mm.model.fc.weight`
/// `[text_hidden, hidden * k * k]` after the k x k pixel shuffle.
pub fn expected_vision_tensors(spec: &VisionSpec) -> Vec<(String, Vec<Vec<usize>>)> {
    match spec.projector.as_str() {
        "idefics3" => {
            let k = spec.merge_factor();
            let mut v = siglip_encoder_tensors(spec);
            v.push((
                "mm.model.fc.weight".to_string(),
                vec![vec![spec.projection_dim, spec.hidden * k * k]],
            ));
            v
        }
        "pixtral" => {
            // Pixtral (PRC-18): a bias-free patch convolution, no learned positions (axial 2-D RoPE inside
            // attention), the RMSNorm `v.pre_ln`, RMSNorm blocks with bias-free attention and a SwiGLU MLP, the
            // two-layer Llava projector with biases, and the text model's `[IMG_BREAK]` embedding.
            // Mistral 3 (PRC-18b, merge 2): an RMSNorm and a bias-free 2 x 2 patch merger before a bias-free
            // projector instead of the projector biases.
            let (h, f, p, t) = (spec.hidden, spec.ff, spec.patch_size, spec.projection_dim);
            let m = spec.merge_factor();
            let mut v = vec![
                ("v.patch_embd.weight".to_string(), vec![vec![h, 3, p, p]]),
                ("v.pre_ln.weight".to_string(), vec![vec![h]]),
                ("mm.1.weight".to_string(), vec![vec![t, h]]),
                ("mm.2.weight".to_string(), vec![vec![t, t]]),
                ("v.token_embd.img_break".to_string(), vec![vec![t]]),
            ];
            if m > 1 {
                v.push(("mm.input_norm.weight".to_string(), vec![vec![h]]));
                v.push((
                    "mm.patch_merger.weight".to_string(),
                    vec![vec![h, h * m * m]],
                ));
            } else {
                v.push(("mm.1.bias".to_string(), vec![vec![t]]));
                v.push(("mm.2.bias".to_string(), vec![vec![t]]));
            }
            for i in 0..spec.layers {
                let b = |s: &str| format!("v.blk.{i}.{s}");
                for (n, shape) in [
                    ("ln1.weight", vec![h]),
                    ("ln2.weight", vec![h]),
                    ("attn_q.weight", vec![h, h]),
                    ("attn_k.weight", vec![h, h]),
                    ("attn_v.weight", vec![h, h]),
                    ("attn_out.weight", vec![h, h]),
                    ("ffn_gate.weight", vec![f, h]),
                    ("ffn_up.weight", vec![f, h]),
                    ("ffn_down.weight", vec![h, f]),
                ] {
                    v.push((b(n), vec![shape]));
                }
            }
            v
        }
        "qwen2vl_merger" => {
            // Qwen2-VL: the temporal-2 patch convolution split into two 2-D kernels (no bias), no learned positions
            // (2-D RoPE inside attention), pre-LN blocks with biases, the merger's LayerNorm as `v.post_ln`, then a
            // two-layer MLP over 2 x 2 merged patches.
            let (h, f, p) = (spec.hidden, spec.ff, spec.patch_size);
            let m = h * spec.merge_factor().pow(2);
            let mut v = vec![
                ("v.patch_embd.weight".to_string(), vec![vec![h, 3, p, p]]),
                ("v.patch_embd.weight.1".to_string(), vec![vec![h, 3, p, p]]),
                ("v.post_ln.weight".to_string(), vec![vec![h]]),
                ("v.post_ln.bias".to_string(), vec![vec![h]]),
                ("mm.0.weight".to_string(), vec![vec![m, m]]),
                ("mm.0.bias".to_string(), vec![vec![m]]),
                (
                    "mm.2.weight".to_string(),
                    vec![vec![spec.projection_dim, m]],
                ),
                ("mm.2.bias".to_string(), vec![vec![spec.projection_dim]]),
            ];
            v.extend(siglip_block_tensors(spec.layers, h, f));
            v
        }
        "qwen3vl_merger" => {
            // Qwen3-VL (PRC-18): Qwen2-VL's two temporal patch kernels plus a bias, learned positions on a square
            // grid (bilinearly resized to the picture), LayerNorm blocks with a fused QKV and a GELU MLP, the
            // Qwen2-VL merger, and one merger per DeepStack layer whose LayerNorm runs on the merged 4h vector.
            let (h, f, p) = (spec.hidden, spec.ff, spec.patch_size);
            let m = h * spec.merge_factor().pow(2);
            let n = (spec.image_size / spec.patch_size).pow(2);
            let mut v = vec![
                ("v.patch_embd.weight".to_string(), vec![vec![h, 3, p, p]]),
                ("v.patch_embd.weight.1".to_string(), vec![vec![h, 3, p, p]]),
                ("v.patch_embd.bias".to_string(), vec![vec![h]]),
                ("v.position_embd.weight".to_string(), vec![vec![n, h]]),
                ("v.post_ln.weight".to_string(), vec![vec![h]]),
                ("v.post_ln.bias".to_string(), vec![vec![h]]),
                ("mm.0.weight".to_string(), vec![vec![m, m]]),
                ("mm.0.bias".to_string(), vec![vec![m]]),
                (
                    "mm.2.weight".to_string(),
                    vec![vec![spec.projection_dim, m]],
                ),
                ("mm.2.bias".to_string(), vec![vec![spec.projection_dim]]),
            ];
            for i in 0..spec.layers {
                let b = |s: &str, shape: Vec<usize>| (format!("v.blk.{i}.{s}"), vec![shape]);
                v.extend([
                    b("ln1.weight", vec![h]),
                    b("ln1.bias", vec![h]),
                    b("ln2.weight", vec![h]),
                    b("ln2.bias", vec![h]),
                    b("attn_qkv.weight", vec![3 * h, h]),
                    b("attn_qkv.bias", vec![3 * h]),
                    b("attn_out.weight", vec![h, h]),
                    b("attn_out.bias", vec![h]),
                    b("ffn_up.weight", vec![f, h]),
                    b("ffn_up.bias", vec![f]),
                    b("ffn_down.weight", vec![h, f]),
                    b("ffn_down.bias", vec![h]),
                ]);
            }
            for i in &spec.deepstack {
                let b = |s: &str, shape: Vec<usize>| (format!("v.deepstack.{i}.{s}"), vec![shape]);
                v.extend([
                    b("norm.weight", vec![m]),
                    b("norm.bias", vec![m]),
                    b("fc1.weight", vec![m, m]),
                    b("fc1.bias", vec![m]),
                    b("fc2.weight", vec![spec.projection_dim, m]),
                    b("fc2.bias", vec![spec.projection_dim]),
                ]);
            }
            v
        }
        "qwen2.5vl_merger" => {
            // Qwen2.5-VL (PRC-18): Qwen2-VL's patch kernels and merger MLP, but RMSNorm (weight only) for the block
            // norms and the merger norm, and a SwiGLU MLP with biases (`ffn_gate`, `ffn_up`, `ffn_down`).
            let (h, f, p) = (spec.hidden, spec.ff, spec.patch_size);
            let m = h * spec.merge_factor().pow(2);
            let mut v = vec![
                ("v.patch_embd.weight".to_string(), vec![vec![h, 3, p, p]]),
                ("v.patch_embd.weight.1".to_string(), vec![vec![h, 3, p, p]]),
                ("v.post_ln.weight".to_string(), vec![vec![h]]),
                ("mm.0.weight".to_string(), vec![vec![m, m]]),
                ("mm.0.bias".to_string(), vec![vec![m]]),
                (
                    "mm.2.weight".to_string(),
                    vec![vec![spec.projection_dim, m]],
                ),
                ("mm.2.bias".to_string(), vec![vec![spec.projection_dim]]),
            ];
            for i in 0..spec.layers {
                let b = |s: &str, shape: Vec<usize>| (format!("v.blk.{i}.{s}"), vec![shape]);
                v.extend([
                    b("ln1.weight", vec![h]),
                    b("ln2.weight", vec![h]),
                    b("attn_q.weight", vec![h, h]),
                    b("attn_q.bias", vec![h]),
                    b("attn_k.weight", vec![h, h]),
                    b("attn_k.bias", vec![h]),
                    b("attn_v.weight", vec![h, h]),
                    b("attn_v.bias", vec![h]),
                    b("attn_out.weight", vec![h, h]),
                    b("attn_out.bias", vec![h]),
                    b("ffn_gate.weight", vec![f, h]),
                    b("ffn_gate.bias", vec![f]),
                    b("ffn_up.weight", vec![f, h]),
                    b("ffn_up.bias", vec![f]),
                    b("ffn_down.weight", vec![h, f]),
                    b("ffn_down.bias", vec![h]),
                ]);
            }
            v
        }
        _ => expected_gemma3_vision_tensors(spec),
    }
}

/// The SigLIP vision encoder tensors (patch embedding, learned positions, pre-LN blocks with biases, post LN).
fn siglip_encoder_tensors(spec: &VisionSpec) -> Vec<(String, Vec<Vec<usize>>)> {
    let (h, f, p) = (spec.hidden, spec.ff, spec.patch_size);
    let n = (spec.image_size / spec.patch_size).pow(2);
    let mut v = vec![
        ("v.patch_embd.weight".to_string(), vec![vec![h, 3, p, p]]),
        ("v.patch_embd.bias".to_string(), vec![vec![h]]),
        ("v.position_embd.weight".to_string(), vec![vec![n, h]]),
        ("v.post_ln.weight".to_string(), vec![vec![h]]),
        ("v.post_ln.bias".to_string(), vec![vec![h]]),
    ];
    v.extend(siglip_block_tensors(spec.layers, h, f));
    v
}

/// The pre-LN ViT block tensors shared by SigLIP and the Qwen2-VL vision tower (attention and MLP with biases; the
/// two MLP matrices matched by shape, since exporters disagree on which one is `ffn_up`).
fn siglip_block_tensors(layers: usize, h: usize, f: usize) -> Vec<(String, Vec<Vec<usize>>)> {
    let mut v = Vec::new();
    for i in 0..layers {
        for t in ["attn_q", "attn_k", "attn_v", "attn_out"] {
            v.push((format!("v.blk.{i}.{t}.weight"), vec![vec![h, h]]));
            v.push((format!("v.blk.{i}.{t}.bias"), vec![vec![h]]));
        }
        for t in ["ln1", "ln2"] {
            v.push((format!("v.blk.{i}.{t}.weight"), vec![vec![h]]));
            v.push((format!("v.blk.{i}.{t}.bias"), vec![vec![h]]));
        }
        for t in ["ffn_up", "ffn_down"] {
            v.push((
                format!("v.blk.{i}.{t}.weight"),
                vec![vec![f, h], vec![h, f]],
            ));
            v.push((format!("v.blk.{i}.{t}.bias"), vec![vec![f], vec![h]]));
        }
    }
    v
}

/// Compiles a single or sharded `.safetensors` file or HuggingFace model directory into `.nexus` v1.
pub fn compile_safetensors(
    st_path: &Path,
    output: &Path,
    opts: &CompileOptions,
) -> Result<NexusManifest> {
    reject_input_output_alias(st_path, output)?;
    let st = SafetensorsModel::open(st_path)?;
    let origin = st_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("model.safetensors")
        .to_string();
    let source = NexusSourceInfo {
        format: "safetensors".to_string(),
        origin,
        digest: None,
        quant_policy: opts.policy.to_string(),
    };
    let mut staging = NexusPayloadStaging::create(output)?;
    let (architecture, layers, tokenizer, tally) =
        emit_safetensors(&st, opts, NativeWeights::default(), &mut staging)?;
    let ConversionTally {
        metrics,
        total_source_bytes,
        total_target_bytes,
        ternary_count,
        preserved_count,
    } = tally;
    finalize_manifest(
        staging,
        output,
        source,
        architecture,
        layers,
        tokenizer,
        opts.policy,
        total_source_bytes,
        total_target_bytes,
        ternary_count,
        preserved_count,
        metrics,
    )
}

/// Classifies a safetensors checkpoint and sends every tensor the native graph runs to `sink` (shared by the
/// `.nexus` compiler and the direct loader). F32 / F16 tensors are offered to [`TensorSink::borrow`] with their shard
/// index as the source.
pub(crate) fn emit_safetensors<S: TensorSink>(
    st: &SafetensorsModel,
    opts: &CompileOptions,
    native: NativeWeights,
    sink: &mut S,
) -> Result<(
    ArchitectureConfig,
    Vec<LayerDescriptor>,
    NexusTokenizer,
    ConversionTally,
)> {
    let (architecture, layers) = classify_safetensors(st)?;
    let tokenizer = st
        .extract_tokenizer()
        .unwrap_or_else(|| default_byte_tokenizer(architecture.vocab_size));
    let mut tally = ConversionTally {
        metrics: Vec::with_capacity(st.tensors.len()),
        ..Default::default()
    };

    // LTX-E31: Gemma 2 names its norms differently and stores them as `w` where the graph multiplies by `1 + w`.
    let gemma2 = crate::arch::safetensors_family(st).as_deref() == Some("gemma2");
    let source_name = |raw: &str| {
        if gemma2 {
            crate::arch::gemma2_safetensors_name(raw)
        } else {
            raw.to_owned()
        }
    };
    let names: Vec<String> = st.tensors.iter().map(|t| source_name(&t.name)).collect();
    crate::arch::check_unmapped_layer_tensors(names.iter().map(String::as_str))?;
    note_skipped_towers(st.tensors.iter().map(|t| t.name.as_str()));
    for (info, name) in st.tensors.iter().zip(&names) {
        // The native graph is text-only: vision/audio tower tensors are left out (see `is_multimodal_tower_tensor`).
        if crate::arch::is_multimodal_tower_tensor(&info.name) {
            continue;
        }
        let (canon_name, layer_role) = canonicalize_tensor_name(name);
        let add_one = gemma2 && info.shape.len() == 1 && canon_name.ends_with("norm.weight");
        let in_place = match info.dtype.as_str() {
            // A norm that changes on the way can't be read from the source file.
            _ if add_one => None,
            "F32" => Some(NexusTensorDtype::F32),
            "F16" => Some(NexusTensorDtype::F16),
            // NFL-3: a checkpoint whose copy does not fit in memory runs on its stored BF16 matrices.
            "BF16"
                if native.kquant
                    && crate::native_weights::bf16_matrix(&canon_name, &info.shape) =>
            {
                Some(NexusTensorDtype::BF16)
            }
            _ => None,
        };
        if let Some(dt) = in_place {
            if sink.borrow(
                &canon_name,
                &info.shape,
                dt,
                info.shard_idx,
                info.abs_offset as u64,
                info.byte_len as u64,
            )? {
                tally.borrowed(canon_name, dt, info.num_elements, info.byte_len as u64);
                continue;
            }
        }
        let mut decoded = Vec::new();
        let weights = if add_one {
            // LTX-E31: this norm changes on the way (`1 + w`), so it is decoded first and never read as stored.
            decoded = st.read_tensor_f32_by_info(info)?;
            decoded.iter_mut().for_each(|w| *w += 1.0);
            Weights::Numbers(&decoded)
        } else {
            safetensors_weights(st, info, &mut decoded)?
        };
        let rewrite = Rewrite {
            name: canon_name,
            role: layer_role.map(|(_, r)| r),
            shape: info.shape.clone(),
            weights,
            stored_bytes: info.byte_len as u64,
        };
        push_rewritten(vec![rewrite], &info.dtype, opts, &mut tally, sink)?;
    }
    Ok((architecture, layers, tokenizer, tally))
}

/// The weights of a safetensors tensor: as they are stored when GGML has the same type, otherwise decoded into
/// `decoded` (unsigned bytes and the pre-quantised groups of `prequant.rs`).
fn safetensors_weights<'a>(
    st: &'a SafetensorsModel,
    info: &SafetensorsTensorInfo,
    decoded: &'a mut Vec<f32>,
) -> Result<Weights<'a>> {
    let ty = match info.dtype.as_str() {
        "F32" => GgmlType::F32,
        "F16" => GgmlType::F16,
        "BF16" => GgmlType::BF16,
        "F64" => GgmlType::F64,
        "I8" => GgmlType::I8,
        "I16" => GgmlType::I16,
        "I32" => GgmlType::I32,
        _ => {
            *decoded = st.read_tensor_f32_by_info(info)?;
            return Ok(Weights::Numbers(decoded));
        }
    };
    Ok(Weights::Stored {
        ty,
        bytes: st.tensor_bytes(info)?,
        count: info.num_elements,
    })
}

/// Automatically detects the source type (`.gguf`, `.safetensors` file/dir, Ollama store
/// directory, or Ollama `model:tag` reference) and compiles it into `.nexus` v1 or `.nxm` v2
/// (resolved from `output` extension by default, fixing `UNX-GAP-18`).
pub fn compile_auto(
    source: &str,
    models_dir_override: Option<&Path>,
    output: &Path,
    opts: &CompileOptions,
) -> Result<NexusManifest> {
    compile_auto_format(
        source,
        models_dir_override,
        output,
        opts,
        crate::universal::OutputContainerFormat::Auto,
    )
}

/// Compiles any supported source into an explicit [`crate::universal::OutputContainerFormat`]
/// (`NexusV1` or streaming 4096-byte page-aligned `NxmV2`, `UNX-CON-13`).
pub fn compile_auto_format(
    source: &str,
    models_dir_override: Option<&Path>,
    output: &Path,
    opts: &CompileOptions,
    format: crate::universal::OutputContainerFormat,
) -> Result<NexusManifest> {
    let manifest =
        compile_auto_format_unverified(source, models_dir_override, output, opts, format)?;
    // A model that would fail its integrity check at load must fail here, at conversion, where the user can act on
    // it, not later at the first chat (owner's PC 2026-11-30: two `.nxm` outputs passed conversion and then failed
    // the load-time digest check).
    if let Err(err) = verify_written_container(output) {
        let _ = std::fs::remove_file(output);
        return Err(err);
    }
    Ok(manifest)
}

/// Re-reads a freshly written `.nexus` / `.nxm` file and runs every integrity check the runtime runs at load: the
/// manifest SHA-256, the `.nxm` segment Merkle root, and the payload SHA-256 of the weights.
///
/// # Security
/// Detects a file that differs from what the compiler wrote (storage or memory fault, a concurrent writer) before it
/// is published (CWE-345, CWE-367, NIST SI-7). Costs one sequential read of the file.
pub fn verify_written_container(path: &Path) -> Result<()> {
    // The handle is opened once and checked by content, not by name: the extension rule belongs to loading, and
    // the compiler may be asked for any output name (the hint has no extension and is never opened).
    let mut handle = std::fs::File::open(path)?;
    let hint = std::path::PathBuf::from("written-model");
    let file = match crate::universal::UniversalContainer::open_from_handle(hint, &mut handle)? {
        crate::universal::UniversalContainer::NexusV1 { file, .. } => file,
        crate::universal::UniversalContainer::NxmV2(nxm) => match nxm.embedded_nexus {
            Some(f) => f,
            None => return Ok(()),
        },
        crate::universal::UniversalContainer::SafetensorsNx { .. } => return Ok(()),
        // A `.dbrt` file has no payload digest; it records SHA-256 per tensor instead (DBRT-NX-1).
        crate::universal::UniversalContainer::Dbrt(m) => return m.verify_tensors(),
    };
    match file.verify_payload_digest()? {
        crate::nexus_format::PayloadVerification::Verified => Ok(()),
        crate::nexus_format::PayloadVerification::NotRecorded => {
            fmt_err("the written model records no payload digest; it cannot be verified")
        }
    }
}

fn compile_auto_format_unverified(
    source: &str,
    models_dir_override: Option<&Path>,
    output: &Path,
    opts: &CompileOptions,
    format: crate::universal::OutputContainerFormat,
) -> Result<NexusManifest> {
    let resolved = format.resolve_for_output(output);
    if resolved == crate::universal::OutputContainerFormat::NxmV2 {
        if Path::new(source).exists() {
            reject_input_output_alias(Path::new(source), output)?;
        }
        let parent = output.parent().unwrap_or_else(|| Path::new("."));
        let stem = output
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("model.nxm");
        let staged_v1 = parent.join(format!(".{stem}.{}.v1stage.nexus", std::process::id()));
        let _ = std::fs::remove_file(&staged_v1);
        let manifest_res = compile_auto_v1(source, models_dir_override, &staged_v1, opts);
        let manifest = match manifest_res {
            Ok(m) => m,
            Err(err) => {
                let _ = std::fs::remove_file(&staged_v1);
                return Err(err);
            }
        };
        let wrap_res =
            crate::universal::wrap_nexus_v1_into_nxm_v2_streaming(&staged_v1, &manifest, output);
        let _ = std::fs::remove_file(&staged_v1);
        wrap_res?;
        return Ok(manifest);
    }
    compile_auto_v1(source, models_dir_override, output, opts)
}

fn compile_auto_v1(
    source: &str,
    models_dir_override: Option<&Path>,
    output: &Path,
    opts: &CompileOptions,
) -> Result<NexusManifest> {
    let p = Path::new(source);
    if p.is_file() {
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext.eq_ignore_ascii_case("gguf") {
            return compile_gguf(p, output, opts);
        }
        if ext.eq_ignore_ascii_case("safetensors")
            || p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.ends_with(".index.json"))
                .unwrap_or(false)
        {
            return compile_safetensors(p, output, opts);
        }
        // Probe magic bytes for extensionless GGUF blobs (e.g., Ollama blobs/sha256-*).
        if let Ok(mut f) = std::fs::File::open(p) {
            let mut magic = [0u8; 4];
            if std::io::Read::read_exact(&mut f, &mut magic).is_ok() && &magic == b"GGUF" {
                return compile_gguf(p, output, opts);
            }
        }
        return fmt_err(format!(
            "unrecognized model file format: '{}'",
            // SECURITY: file name only (CWE-200, RRB-W2-07).
            p.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        ));
    }

    if p.is_dir() {
        // Check if directory is an Ollama store (contains `manifests/` and `blobs/`).
        if p.join("manifests").is_dir() && p.join("blobs").is_dir() {
            let models = list_ollama_models(p)?;
            let first = models.first().ok_or_else(|| {
                Error::NotFound(format!("no Ollama models found in store '{}'", p.display()))
            })?;
            return compile_ollama_model(p, &first.full_ref, output, opts);
        }
        // Otherwise treat as HuggingFace safetensors directory.
        return compile_safetensors(p, output, opts);
    }

    // Not a filesystem path -> resolve as Ollama `name:tag` reference.
    let models_dir = discover_models_dir(models_dir_override).ok_or_else(|| {
        Error::NotFound(format!(
            "source '{source}' is not a local file/dir and no Ollama models directory was found"
        ))
    })?;
    compile_ollama_model(&models_dir, source, output, opts)
}

#[allow(clippy::too_many_arguments)]
fn compile_gguf_loaded(
    gguf: &GgufFile,
    mmproj: Option<&GgufFile>,
    source: NexusSourceInfo,
    (chat_template_override, chat_renderer): (Option<String>, Option<String>),
    system_prompt_override: Option<String>,
    source_stops: Vec<String>,
    output: &Path,
    opts: &CompileOptions,
) -> Result<NexusManifest> {
    let mut staging = NexusPayloadStaging::create(output)?;
    let meta = GgufTextMeta {
        chat_template_override,
        chat_renderer,
        system_prompt_override,
        source_stops,
    };
    // The staging sink writes every tensor itself, so nothing is kept in place here.
    let native = NativeWeights::default();
    let (architecture, layers, tokenizer, tally) =
        emit_gguf(gguf, mmproj, meta, opts, native, &mut staging)?;
    finalize_manifest(
        staging,
        output,
        source,
        architecture,
        layers,
        tokenizer,
        opts.policy,
        tally.total_source_bytes,
        tally.total_target_bytes,
        tally.ternary_count,
        tally.preserved_count,
        tally.metrics,
    )
}

/// Destination of the converter's per-tensor output (`NFL-1`).
///
/// The `.nexus` compiler writes every tensor to a staging file ([`NexusPayloadStaging`]); the direct loader
/// (`crate::direct`) keeps tensors in RAM or, through [`TensorSink::borrow`], points at the source bytes unchanged.
/// Both share the conversion loop below, so a direct load sees exactly the tensors a compiled file would hold.
pub(crate) trait TensorSink {
    /// Stores an encoded tensor under `name`.
    fn push(&mut self, name: String, shape: Vec<usize>, enc: EncodedTensor) -> Result<()>;

    /// Whether [`TensorSink::borrow`] can ever return `true`.
    fn borrows(&self) -> bool {
        false
    }

    /// Offers a source tensor that the engine can run as it is (`dtype` comes from [`NativeWeights::dtype_for`]).
    /// `source` is the source file index (0 = model file or first shard, 1 = vision projector, or shard index),
    /// `offset` its byte offset in that file. Returns `true` when the sink keeps a zero-copy reference; the
    /// default (the compiler) declines, so the tensor is decoded and encoded as usual.
    fn borrow(
        &mut self,
        _name: &str,
        _shape: &[usize],
        _dtype: NexusTensorDtype,
        _source: usize,
        _offset: u64,
        _len: u64,
    ) -> Result<bool> {
        Ok(false)
    }
}

impl TensorSink for NexusPayloadStaging {
    fn push(&mut self, name: String, shape: Vec<usize>, enc: EncodedTensor) -> Result<()> {
        self.push_tensor(
            name,
            shape,
            enc.dtype,
            &enc.bytes,
            enc.group_size,
            enc.scales_byte_len,
        )
        .map(|_| ())
    }
}

/// Most weights that are encoded together (BML-10): enough for all threads of a large computer, and at most 272 MiB of
/// `Q8_0` that is not with the sink yet.
const MOST_WAITING: usize = 256 << 20;

/// A tensor that the engine cannot use as it is stored.
struct Rewrite<'a> {
    name: String,
    role: Option<String>,
    shape: Vec<usize>,
    weights: Weights<'a>,
    /// Its share of the source file, for the report.
    stored_bytes: u64,
}

impl<'a> Rewrite<'a> {
    /// A whole tensor of a GGUF file under a new name.
    fn gguf(
        gguf: &'a GgufFile,
        info: &GgufTensorInfo,
        name: String,
        role: Option<String>,
    ) -> Result<Self> {
        Ok(Self {
            name,
            role,
            shape: info.row_major_shape.clone(),
            weights: gguf_weights(gguf, info)?,
            stored_bytes: info.byte_len as u64,
        })
    }
}

/// The weights of a GGUF tensor as they are stored.
fn gguf_weights<'a>(gguf: &'a GgufFile, info: &GgufTensorInfo) -> Result<Weights<'a>> {
    Ok(Weights::Stored {
        ty: info.ggml_type()?,
        bytes: gguf.tensor_bytes(info)?,
        count: info.num_elements,
    })
}

/// Writes `tensors` in the format that `opts` asks for and hands them to the sink in their order. All threads work on
/// all of them together (`repack.rs`).
fn push_rewritten<S: TensorSink>(
    tensors: Vec<Rewrite<'_>>,
    source_dtype: &str,
    opts: &CompileOptions,
    tally: &mut ConversionTally,
    sink: &mut S,
) -> Result<()> {
    let orders: Vec<_> = tensors
        .iter()
        .map(|t| {
            let to = target_dtype(&t.name, t.role.as_deref(), &t.shape, opts.policy);
            (t.weights, to)
        })
        .collect();
    let encoded = if orders
        .iter()
        .any(|(_, to)| *to == NexusTensorDtype::Ternary2BitGrouped)
    {
        // Ternary weights are grouped over a whole row and stored apart from their scales, so they are not cut into
        // chunks. One tensor after the other keeps only one of them in memory as numbers.
        tensors
            .iter()
            .zip(&orders)
            .map(|(t, &(weights, to))| encode_as(to, &t.shape, weights, opts))
            .collect::<Result<_>>()?
    } else {
        write_all(&orders)?
    };
    for (t, encoded) in tensors.into_iter().zip(encoded) {
        tally.encoded(
            t.name.clone(),
            source_dtype,
            &encoded,
            t.weights.count(),
            t.stored_bytes,
        );
        sink.push(t.name, t.shape, encoded)?;
    }
    Ok(())
}

/// Per-conversion counters and the honest fidelity report.
#[derive(Default)]
pub(crate) struct ConversionTally {
    pub metrics: Vec<LayerConversionMetrics>,
    pub total_source_bytes: u64,
    pub total_target_bytes: u64,
    pub ternary_count: usize,
    pub preserved_count: usize,
}

impl ConversionTally {
    fn encoded(
        &mut self,
        name: String,
        source_dtype: &str,
        enc: &EncodedTensor,
        elements: usize,
        src: u64,
    ) {
        let tgt = enc.bytes.len() as u64;
        self.total_source_bytes = self.total_source_bytes.saturating_add(src);
        self.total_target_bytes = self.total_target_bytes.saturating_add(tgt);
        if enc.dtype == NexusTensorDtype::Ternary2BitGrouped {
            self.ternary_count += 1;
        } else {
            self.preserved_count += 1;
        }
        self.metrics.push(LayerConversionMetrics {
            name,
            source_dtype: source_dtype.to_string(),
            target_dtype: enc.dtype.as_str().to_string(),
            num_elements: elements,
            source_bytes: src,
            target_bytes: tgt,
            cosine_similarity: enc.cosine_similarity,
            mse: enc.mse,
        });
    }

    fn borrowed(&mut self, name: String, dtype: NexusTensorDtype, elements: usize, bytes: u64) {
        self.total_source_bytes = self.total_source_bytes.saturating_add(bytes);
        self.total_target_bytes = self.total_target_bytes.saturating_add(bytes);
        self.preserved_count += 1;
        // Unchanged bytes: exact by construction.
        self.metrics.push(LayerConversionMetrics {
            name,
            source_dtype: dtype.as_str().to_string(),
            target_dtype: dtype.as_str().to_string(),
            num_elements: elements,
            source_bytes: bytes,
            target_bytes: bytes,
            cosine_similarity: 1.0,
            mse: 0.0,
        });
    }
}

/// BSL-4 step 2b (Basalt plan, opt-in): `NEXUS_MTP=1` keeps the first multi-token-prediction (`nextn`) block of a
/// GGUF (Qwen3.5) as plain tensors named `mtp.<tail>` (for example `mtp.attn_q.weight`, `mtp.nextn.eh_proj.weight`),
/// outside the layer list, so the runtime can run it as a self-drafter. Off (exactly `1` turns it on): the block is
/// left out as before and nothing about the forward graph changes.
///
/// # Security
/// A fixed switch value (CWE-20); the kept tensors go through the same checked sink as every other tensor.
pub fn mtp_tensors_enabled() -> bool {
    // `NEXUS_SPECULATIVE=mtp` (the drafter itself) implies keeping its tensors.
    std::env::var("NEXUS_MTP").is_ok_and(|v| v == "1")
        || std::env::var("NEXUS_SPECULATIVE").is_ok_and(|v| v.trim() == "mtp")
}

/// Text-model metadata that comes from outside the GGUF file (an Ollama manifest).
#[derive(Default)]
pub(crate) struct GgufTextMeta {
    pub chat_template_override: Option<String>,
    pub chat_renderer: Option<String>,
    pub system_prompt_override: Option<String>,
    pub source_stops: Vec<String>,
}

/// Classifies a GGUF model and sends every tensor the native graph runs to `sink` (shared by the `.nexus` compiler
/// and the direct loader).
///
/// `native` names the tensor types the sink may keep in place (`native_weights.rs`); all others are converted with
/// `opts`. It has no effect on a sink that declines every [`TensorSink::borrow`], such as the compiler's.
///
/// # Security
/// Every shape, offset and size comes from the untrusted file and is checked (CWE-125, CWE-190); unknown layer
/// tensors are refused by `check_unmapped_layer_tensors` instead of being dropped silently (CWE-754).
pub(crate) fn emit_gguf<S: TensorSink>(
    gguf: &GgufFile,
    mmproj: Option<&GgufFile>,
    meta: GgufTextMeta,
    opts: &CompileOptions,
    native: NativeWeights,
    sink: &mut S,
) -> Result<(
    ArchitectureConfig,
    Vec<LayerDescriptor>,
    NexusTokenizer,
    ConversionTally,
)> {
    let (mut architecture, layers) = classify_gguf(gguf)?;
    // NRT-2b: a BERT-family encoder (every tensor already matched by name and shape in `classify_gguf`).
    if architecture.variant.encoder.is_some() {
        if mmproj.is_some() {
            return Err(Error::Unsupported(
                "an embedding encoder takes no projector file".into(),
            ));
        }
        return emit_encoder_gguf(gguf, architecture, layers, opts, native, sink);
    }
    let mut audio_renderer = false;
    if let Some(mm) = mmproj {
        // NRT-8: a projector file carries a vision encoder or an audio encoder (each validated on its own).
        if is_audio_mmproj(mm) {
            let spec = audio_spec_from_mmproj(mm, architecture.hidden_size)?;
            audio_renderer = spec.projector == "voxtral";
            architecture.variant.audio = Some(spec);
        } else {
            architecture.variant.vision =
                Some(vision_spec_from_mmproj(mm, architecture.hidden_size)?);
        }
    }
    let mut tokenizer = gguf
        .extract_tokenizer()
        .unwrap_or_else(|| default_byte_tokenizer(architecture.vocab_size));
    if let Some(tpl) = meta.chat_template_override {
        tokenizer.chat_template = Some(tpl);
    }
    tokenizer.chat_renderer = meta.chat_renderer;
    // Voxtral GGUFs ship an unrelated (Devstral) template: the model's own Mistral format with audio markers is
    // rendered natively instead (NRT-8), unless the source named a renderer itself.
    if audio_renderer && tokenizer.chat_renderer.is_none() {
        tokenizer.chat_renderer = Some("voxtral".to_string());
    }
    if let Some(sys) = meta.system_prompt_override {
        tokenizer.system_prompt = Some(sys);
    }
    tokenizer.stop_sequences = meta.source_stops;

    let mut tally = ConversionTally {
        metrics: Vec::with_capacity(gguf.tensors.len()),
        ..Default::default()
    };

    // Multi-token-prediction (`nextn`) blocks after the main stack (Qwen3.5) are a draft head the forward graph never
    // runs: left out like the vision towers, so they are neither checked nor stored.
    let main_layers = crate::arch::gguf_main_layers(gguf).unwrap_or(usize::MAX);
    let in_graph = |name: &str| crate::arch::gguf_block_index(name).is_none_or(|i| i < main_layers);
    crate::arch::check_unmapped_layer_tensors(
        gguf.tensors
            .iter()
            .map(|t| t.name.as_str())
            .filter(|n| in_graph(n)),
    )?;
    note_skipped_towers(gguf.tensors.iter().map(|t| t.name.as_str()));
    let geometry = crate::arch::fused_geometry_gguf(gguf);
    for info in &gguf.tensors {
        if !in_graph(&info.name) {
            continue;
        }
        // The native graph is text-only: vision/audio tower tensors are left out (see `is_multimodal_tower_tensor`).
        if crate::arch::is_multimodal_tower_tensor(&info.name) {
            continue;
        }
        // Stacked per-expert biases (gpt-oss, MA-24) become one bias tensor per expert.
        if let Some((layer, suffix, experts, rows)) =
            crate::arch::packed_expert_biases(&info.name, &info.row_major_shape)?
        {
            let all = gguf.read_tensor_f32_by_info(info)?;
            if all.len() != experts * rows {
                return fmt_err(format!(
                    "packed expert bias size mismatch for '{}'",
                    info.name
                ));
            }
            let biases = all.chunks_exact(rows.max(1)).enumerate().map(|(e, one)| {
                let (name, role) = crate::arch::expert_bias_name(layer, suffix, e);
                Rewrite {
                    name,
                    role: Some(role),
                    shape: vec![rows],
                    weights: Weights::Numbers(one),
                    stored_bytes: (info.byte_len / experts) as u64,
                }
            });
            push_rewritten(biases.collect(), &info.dtype_name, opts, &mut tally, sink)?;
            continue;
        }
        // Fused Q/K/V and gate/up tensors (Phi-3/4, MA-22) are split by rows into the separate tensors the graph runs.
        if let Some(parts) =
            crate::arch::fused_parts(&info.name, &info.row_major_shape, geometry.as_ref())?
        {
            let weights = gguf_weights(gguf, info)?;
            let cols: usize = info
                .row_major_shape
                .iter()
                .skip(1)
                .product::<usize>()
                .max(1);
            let src_share = (info.byte_len as u64) / (parts.len() as u64).max(1);
            let mut rewrites = Vec::with_capacity(parts.len());
            for p in parts {
                // SECURITY: checked row range inside the tensor (CWE-125, CWE-190).
                let start = p
                    .row_start
                    .checked_mul(cols)
                    .ok_or_else(|| Error::Format("fused split offset overflow".into()))?;
                let end = (p.row_start + p.rows)
                    .checked_mul(cols)
                    .ok_or_else(|| Error::Format("fused split end overflow".into()))?;
                if end > weights.count() {
                    return fmt_err(format!("fused split outside '{}'", info.name));
                }
                rewrites.push(Rewrite {
                    name: p.canon,
                    role: Some(p.role),
                    shape: if info.row_major_shape.len() == 1 {
                        vec![p.rows]
                    } else {
                        vec![p.rows, cols]
                    },
                    // Rows are whole blocks in every GGUF type, so a run of rows can be cut out as it is stored.
                    weights: weights.part(start..end)?,
                    stored_bytes: src_share,
                });
            }
            push_rewritten(rewrites, &info.dtype_name, opts, &mut tally, sink)?;
            continue;
        }
        if let Some(packed) = packed_experts(&info.name, &info.row_major_shape)? {
            let elements = packed.rows.checked_mul(packed.cols).ok_or_else(|| {
                Error::Format(format!("expert size overflow for '{}'", info.name))
            })?;
            let ty = info.ggml_type()?;
            // Each expert must start on a GGML quantization-block boundary.
            let expert_bytes = ty.byte_size(elements)?;
            let expected_bytes = expert_bytes.checked_mul(packed.experts).ok_or_else(|| {
                Error::Format(format!("packed expert size overflow for '{}'", info.name))
            })?;
            if expected_bytes != info.byte_len {
                return fmt_err(format!(
                    "packed expert byte length mismatch for '{}'",
                    info.name
                ));
            }
            let source_bytes = gguf.tensor_bytes(info)?;
            // A fused `[gate; up]` slab (Gemma 4) is two row runs per expert; every other slab is one.
            let parts = packed.part_suffixes();
            let part_rows = packed.rows / parts.len();
            let part_elems = part_rows.checked_mul(packed.cols).ok_or_else(|| {
                Error::Format(format!("expert size overflow for '{}'", info.name))
            })?;
            let part_bytes = ty.byte_size(part_elems)?;
            // SECURITY: the parts must tile the expert exactly, on quantisation-block boundaries (CWE-125, CWE-190).
            if part_bytes.checked_mul(parts.len()) != Some(expert_bytes) {
                return fmt_err(format!(
                    "fused expert slab of '{}' does not split on block boundaries",
                    info.name
                ));
            }
            // Each part is a block-aligned run of rows, so a type the engine runs is used in place.
            let in_place = native.dtype_for(ty).filter(|_| sink.borrows());
            let mut waiting = Vec::new();
            for expert in 0..packed.experts {
                for (pi, suffix) in parts.iter().enumerate() {
                    let start = expert
                        .checked_mul(expert_bytes)
                        .and_then(|x| x.checked_add(pi * part_bytes))
                        .ok_or_else(|| Error::Format("packed expert offset overflow".into()))?;
                    let end = start
                        .checked_add(part_bytes)
                        .ok_or_else(|| Error::Format("packed expert end overflow".into()))?;
                    let (canon_name, role) = packed.part_name_and_role(expert, suffix);
                    let shape = [part_rows, packed.cols];
                    if let Some(dt) = in_place {
                        if sink.borrow(
                            &canon_name,
                            &shape,
                            dt,
                            info.shard,
                            info.abs_offset + start as u64,
                            part_bytes as u64,
                        )? {
                            tally.borrowed(canon_name, dt, part_elems, part_bytes as u64);
                            continue;
                        }
                    }
                    let raw = source_bytes.get(start..end).ok_or_else(|| {
                        Error::Format("packed expert outside tensor payload".into())
                    })?;
                    waiting.push(Rewrite {
                        name: canon_name,
                        role: Some(role),
                        shape: shape.to_vec(),
                        weights: Weights::Stored {
                            ty,
                            bytes: raw,
                            count: part_elems,
                        },
                        stored_bytes: part_bytes as u64,
                    });
                    // Next to experts that are used in place nothing waits, because the sink wants its tensors in order.
                    if in_place.is_some() || waiting.len() >= MOST_WAITING / part_elems.max(1) {
                        let waiting = std::mem::take(&mut waiting);
                        push_rewritten(waiting, &info.dtype_name, opts, &mut tally, sink)?;
                    }
                }
            }
            push_rewritten(waiting, &info.dtype_name, opts, &mut tally, sink)?;
            continue;
        }
        let (mut canon_name, layer_role) = canonicalize_tensor_name(&info.name);
        // LFM2 (NRT-3): llama.cpp names the model's final norm `token_embd_norm` (Hugging Face `embedding_norm`, applied
        // after the last layer), so it is the graph's `output_norm`.
        if architecture.family == "lfm2" && info.name == "token_embd_norm.weight" {
            canon_name = "output_norm.weight".to_string();
        }
        if let Some(dt) = native.dtype_for(info.ggml_type()?) {
            if sink.borrow(
                &canon_name,
                &info.row_major_shape,
                dt,
                info.shard,
                info.abs_offset,
                info.byte_len as u64,
            )? {
                tally.borrowed(canon_name, dt, info.num_elements, info.byte_len as u64);
                continue;
            }
        }
        let role = layer_role.map(|(_, r)| r);
        let rewrite = Rewrite::gguf(gguf, info, canon_name, role)?;
        push_rewritten(vec![rewrite], &info.dtype_name, opts, &mut tally, sink)?;
    }

    // BSL-4 step 2b (opt-in `NEXUS_MTP=1`): the first `nextn` block as `mtp.*` tensors for the MTP self-drafter. Only
    // plain (unfused, unpacked) tensors are kept; anything else in the block leaves the drafter unavailable (the
    // runtime checks for every tensor it needs before it offers the drafter).
    if mtp_tensors_enabled() && main_layers != usize::MAX {
        let prefix = format!("blk.{main_layers}.");
        for info in gguf.tensors.iter().filter(|t| t.name.starts_with(&prefix)) {
            let tail = &info.name[prefix.len()..];
            // SECURITY: a fixed name space and a bounded, plain tail; nothing outside `mtp.` is ever written (CWE-20).
            let plain = tail
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_');
            if tail.is_empty() || tail.len() > 64 || !plain {
                continue;
            }
            let name = format!("mtp.{tail}");
            if let Some(dt) = native.dtype_for(info.ggml_type()?) {
                if sink.borrow(
                    &name,
                    &info.row_major_shape,
                    dt,
                    info.shard,
                    info.abs_offset,
                    info.byte_len as u64,
                )? {
                    tally.borrowed(name, dt, info.num_elements, info.byte_len as u64);
                    continue;
                }
            }
            let rewrite = Rewrite::gguf(gguf, info, name, None)?;
            push_rewritten(vec![rewrite], &info.dtype_name, opts, &mut tally, sink)?;
        }
    }

    // Vision or audio encoder tensors (validated above by `vision_spec_from_mmproj` / `audio_spec_from_mmproj`),
    // kept at F16/F32 (quantised projector tensors, such as Voxtral's Q8_0, are widened to F16).
    if let Some(mm) = mmproj {
        // Sources are the model's shards (one per split file, `info.shard`), then the projector's own sources: one
        // for a projector file, or one per partition for an NXDB projector folder (NXDB-50), indexed by its
        // `info.shard`. The direct sink bounds-checks every index and range (CWE-125).
        let mm_source = gguf.shard_files().len();
        let f16 = CompileOptions {
            policy: QuantPolicy::F16,
            group_size: opts.group_size,
            verify_digest: false,
        };
        for info in &mm.tensors {
            // The vision encoder has no quantised kernels: only F16 / F32 are used in place.
            if let Some(dt @ (NexusTensorDtype::F16 | NexusTensorDtype::F32)) =
                native.dtype_for(info.ggml_type()?)
            {
                if sink.borrow(
                    &info.name,
                    &info.row_major_shape,
                    dt,
                    mm_source + info.shard,
                    info.abs_offset,
                    info.byte_len as u64,
                )? {
                    tally.borrowed(
                        info.name.clone(),
                        dt,
                        info.num_elements,
                        info.byte_len as u64,
                    );
                    continue;
                }
            }
            let rewrite = Rewrite::gguf(mm, info, info.name.clone(), None)?;
            push_rewritten(vec![rewrite], &info.dtype_name, &f16, &mut tally, sink)?;
        }
    }
    Ok((architecture, layers, tokenizer, tally))
}

/// Sends every tensor of a BERT-family encoder (NRT-2b) to `sink` under its GGUF name, and builds its WordPiece
/// tokenizer description (`[CLS]` as BOS, `[SEP]` as EOS).
///
/// F16 / F32 / Q8_0 / Q4_0 tensors and the types in `native` are used in place; any other type is widened to F16 (the
/// encoder reads every weight as f32 at load).
///
/// # Security
/// Names and shapes were matched against `expected_encoder_tensors` by `classify_gguf` (CWE-20, CWE-754); the
/// tokenizer must name its `[CLS]` / `[SEP]` / `[UNK]` tokens inside the vocabulary (CWE-125).
fn emit_encoder_gguf<S: TensorSink>(
    gguf: &GgufFile,
    architecture: ArchitectureConfig,
    layers: Vec<LayerDescriptor>,
    opts: &CompileOptions,
    native: NativeWeights,
    sink: &mut S,
) -> Result<(
    ArchitectureConfig,
    Vec<LayerDescriptor>,
    NexusTokenizer,
    ConversionTally,
)> {
    let mut tokenizer = gguf
        .extract_tokenizer()
        .ok_or_else(|| Error::Format("embedding encoder has no tokenizer".into()))?;
    // WordPiece (`bert`), or one of the BPE encoder tokenizers the runtime builds with the Hugging Face library
    // (`jina-v1-en`, `modern-bert`; PRC-14). Anything else is refused rather than tokenised wrongly.
    let hf_bpe = tokenizer.kind == "gpt2"
        && matches!(
            tokenizer.pre_tokenizer.as_deref(),
            Some("jina-v1-en" | "modern-bert")
        )
        && !tokenizer.merges.is_empty();
    // SentencePiece unigram (`t5`): the XLM-RoBERTa tokenizer of bge-m3, bge-reranker-v2-m3 and nomic-embed-text v2.
    // It needs a score per token and the normaliser table.
    let unigram = tokenizer.kind == "t5"
        && tokenizer.scores.len() == tokenizer.vocab.len()
        && tokenizer.charsmap_hex.is_some();
    if tokenizer.kind != "bert" && !hf_bpe && !unigram {
        return Err(Error::Unsupported(format!(
            "embedding encoder tokenizer '{}' is not supported (WordPiece 'bert', BPE 'jina-v1-en' / \
             'modern-bert', and SentencePiece unigram 't5' with scores and a character map are)",
            tokenizer.kind
        )));
    }
    if let Some(map) = tokenizer.charsmap_hex.as_deref().filter(|_| unigram) {
        // SECURITY: a damaged or hostile table is refused here, not met while a request is tokenised (CWE-125).
        crate::charsmap::decode(map)?;
    }
    let id = |key: &str| {
        gguf.get_meta(key)
            .and_then(|v| v.as_usize())
            .and_then(|v| u32::try_from(v).ok())
    };
    let vocab = tokenizer.vocab.len();
    let cls = id("tokenizer.ggml.cls_token_id").or(tokenizer.bos_token_id);
    let sep = id("tokenizer.ggml.seperator_token_id").or(tokenizer.eos_token_id);
    let (Some(cls), Some(sep), Some(unk)) = (cls, sep, tokenizer.unk_token_id) else {
        return Err(Error::Format(
            "embedding encoder tokenizer lacks [CLS], [SEP] or [UNK]".into(),
        ));
    };
    // SECURITY: special ids index the vocabulary and the embedding table (CWE-125).
    if [cls, sep, unk].iter().any(|&t| t as usize >= vocab) || vocab != architecture.vocab_size {
        return Err(Error::Format(
            "embedding encoder special tokens or vocabulary size are inconsistent".into(),
        ));
    }
    tokenizer.bos_token_id = Some(cls);
    tokenizer.eos_token_id = Some(sep);
    tokenizer.add_bos = Some(true);
    tokenizer.chat_template = None;

    let mut tally = ConversionTally {
        metrics: Vec::with_capacity(gguf.tensors.len()),
        ..Default::default()
    };
    let f16 = CompileOptions {
        policy: QuantPolicy::F16,
        group_size: opts.group_size,
        verify_digest: false,
    };
    for info in &gguf.tensors {
        if let Some(dt) = native.dtype_for(info.ggml_type()?) {
            if sink.borrow(
                &info.name,
                &info.row_major_shape,
                dt,
                info.shard,
                info.abs_offset,
                info.byte_len as u64,
            )? {
                tally.borrowed(
                    info.name.clone(),
                    dt,
                    info.num_elements,
                    info.byte_len as u64,
                );
                continue;
            }
        }
        let rewrite = Rewrite::gguf(gguf, info, info.name.clone(), None)?;
        push_rewritten(vec![rewrite], &info.dtype_name, &f16, &mut tally, sink)?;
    }
    Ok((architecture, layers, tokenizer, tally))
}

/// Tells the operator on stderr that a vision-language source was converted as its text model only, so a missing
/// image input is never a surprise. Prints nothing for a text-only source. Only a count is printed (no paths, CWE-532).
fn note_skipped_towers<'a>(names: impl Iterator<Item = &'a str>) {
    let skipped = names
        .filter(|n| crate::arch::is_multimodal_tower_tensor(n))
        .count();
    if skipped > 0 {
        eprintln!(
            "note: left out {skipped} vision/audio tower tensor(s); the converted model is the text model only \
             (text prompts work, image and audio input do not)"
        );
    }
}

pub struct EncodedTensor {
    pub dtype: NexusTensorDtype,
    pub bytes: Vec<u8>,
    pub group_size: Option<usize>,
    pub scales_byte_len: Option<u64>,
    pub cosine_similarity: f64,
    pub mse: f64,
}

/// Writes a tensor in the format that `opts` asks for. `canon_name` and `role` decide whether the tensor is one that
/// must keep more precision, such as a norm.
///
/// # Errors
/// A number of weights that does not fit the format or the shape.
pub fn encode_tensor(
    canon_name: &str,
    role: Option<&str>,
    shape: &[usize],
    weights_f32: &[f32],
    opts: &CompileOptions,
) -> Result<EncodedTensor> {
    let to = target_dtype(canon_name, role, shape, opts.policy);
    encode_as(to, shape, Weights::Numbers(weights_f32), opts)
}

/// The format for a tensor under `policy`.
fn target_dtype(
    canon_name: &str,
    role: Option<&str>,
    shape: &[usize],
    policy: QuantPolicy,
) -> NexusTensorDtype {
    let is_2d = shape.len() == 2 && shape[0] > 0 && shape[1] > 0;
    let sensitive = is_sensitive_tensor(canon_name, role);
    let keep_f32 = shape.len() <= 1
        || canon_name.contains("_norm")
        || canon_name.ends_with(".bias")
        || canon_name.contains("ssm.a_log")
        || canon_name.contains("ssm.d_skip")
        || canon_name.contains("ssm.conv1d")
        || canon_name.contains("ssm.dt_proj");

    match policy {
        QuantPolicy::TernaryHybrid => {
            if is_2d && !sensitive {
                NexusTensorDtype::Ternary2BitGrouped
            } else if keep_f32 {
                NexusTensorDtype::F32
            } else {
                NexusTensorDtype::F16
            }
        }
        QuantPolicy::TernaryAll => {
            if is_2d && !keep_f32 {
                NexusTensorDtype::Ternary2BitGrouped
            } else {
                NexusTensorDtype::F32
            }
        }
        // Both GGML formats use power-of-two blocks of 32 elements.
        QuantPolicy::Q8_0 => {
            if is_2d && !keep_f32 && shape[1] & 31 == 0 {
                NexusTensorDtype::Q8_0
            } else if keep_f32 {
                NexusTensorDtype::F32
            } else {
                NexusTensorDtype::F16
            }
        }
        QuantPolicy::Q4_0 => {
            if is_2d && !sensitive && shape[1] & 31 == 0 {
                NexusTensorDtype::Q4_0
            } else if keep_f32 {
                NexusTensorDtype::F32
            } else {
                NexusTensorDtype::F16
            }
        }
        QuantPolicy::F16 => {
            if keep_f32 {
                NexusTensorDtype::F32
            } else {
                NexusTensorDtype::F16
            }
        }
    }
}

/// Writes one tensor in format `to`.
fn encode_as(
    to: NexusTensorDtype,
    shape: &[usize],
    weights: Weights<'_>,
    opts: &CompileOptions,
) -> Result<EncodedTensor> {
    if to != NexusTensorDtype::Ternary2BitGrouped {
        let mut one = write_all(&[(weights, to)])?;
        return one
            .pop()
            .ok_or_else(|| Error::Format("no tensor was written".into()));
    }
    let mut decoded = Vec::new();
    let weights = weights.decode(&mut decoded)?;
    // `target_dtype` picks ternary for matrices only.
    let &[rows, cols] = shape else {
        return fmt_err("a ternary tensor must have two dimensions");
    };
    let eff_group = opts.group_size.max(1).min(cols);
    let gm = GroupedTernaryMatrix::quantize(rows, cols, eff_group, weights)?;
    let (cosine_similarity, mse) = Sums::compare(weights, &gm.dequantize());
    let (bytes, scales_byte_len) = gm.to_payload_bytes();
    Ok(EncodedTensor {
        dtype: to,
        bytes,
        group_size: Some(eff_group),
        scales_byte_len: Some(scales_byte_len),
        cosine_similarity,
        mse,
    })
}

#[allow(clippy::too_many_arguments)]
fn finalize_manifest(
    staging: NexusPayloadStaging,
    output: &Path,
    source: NexusSourceInfo,
    architecture: ArchitectureConfig,
    layers: Vec<LayerDescriptor>,
    tokenizer: NexusTokenizer,
    policy: QuantPolicy,
    total_source_bytes: u64,
    total_target_bytes: u64,
    ternary_tensor_count: usize,
    preserved_tensor_count: usize,
    metrics: Vec<LayerConversionMetrics>,
) -> Result<NexusManifest> {
    let tally = ConversionTally {
        metrics,
        total_source_bytes,
        total_target_bytes,
        ternary_count: ternary_tensor_count,
        preserved_count: preserved_tensor_count,
    };
    let manifest = build_manifest(
        staging.entries().to_vec(),
        source,
        architecture,
        layers,
        tokenizer,
        &policy.to_string(),
        tally,
    );
    staging.finalize(output, &manifest)?;
    Ok(manifest)
}

/// Assembles a [`NexusManifest`] (hardware hints, conversion report) from converted tensor entries. Used by the
/// compiler before writing and by the direct loader, which writes nothing. `payload_sha256` is left empty: the
/// compiler fills it while writing; a direct load has no payload file to hash.
pub(crate) fn build_manifest(
    tensors: Vec<crate::nexus_format::NexusTensorEntry>,
    source: NexusSourceInfo,
    architecture: ArchitectureConfig,
    layers: Vec<LayerDescriptor>,
    tokenizer: NexusTokenizer,
    policy: &str,
    tally: ConversionTally,
) -> NexusManifest {
    let ConversionTally {
        metrics,
        total_source_bytes,
        total_target_bytes,
        ternary_count: ternary_tensor_count,
        preserved_count: preserved_tensor_count,
    } = tally;
    let compression_ratio = if total_target_bytes > 0 {
        (total_source_bytes as f64) / (total_target_bytes as f64)
    } else {
        1.0
    };
    let n = metrics.len().max(1) as f64;
    let mean_cosine_similarity = metrics.iter().map(|m| m.cosine_similarity).sum::<f64>() / n;
    let mean_mse = metrics.iter().map(|m| m.mse).sum::<f64>() / n;

    let active_bytes_per_token = estimate_active_bytes(&architecture, &layers, total_target_bytes);
    let payload_mb = total_target_bytes.div_ceil(1024 * 1024).max(1);
    let hardware_profiles = vec![
        HardwareProfileHint {
            name: "edge_streamed".to_string(),
            min_ram_mb: (payload_mb / 4).max(64),
            recommended_tier: "streamed_mmap".to_string(),
            estimated_active_bytes_per_token: active_bytes_per_token,
        },
        HardwareProfileHint {
            name: "desktop_balanced".to_string(),
            min_ram_mb: (payload_mb / 2).max(128),
            recommended_tier: "hybrid_paged".to_string(),
            estimated_active_bytes_per_token: active_bytes_per_token,
        },
        HardwareProfileHint {
            name: "workstation_pinned".to_string(),
            min_ram_mb: payload_mb.saturating_add(128),
            recommended_tier: "pinned_ram".to_string(),
            estimated_active_bytes_per_token: active_bytes_per_token,
        },
    ];

    NexusManifest {
        format_version: NEXUS_FORMAT_VERSION,
        source,
        architecture,
        layers,
        tokenizer,
        tensors,
        hardware_profiles,
        payload_sha256: None, // filled by `NexusPayloadStaging::finalize` (RRB-W2-08)
        retrieval: None,
        conversion_report: ConversionReport {
            policy: policy.to_string(),
            total_source_bytes,
            total_target_bytes,
            compression_ratio,
            mean_cosine_similarity,
            mean_mse,
            ternary_tensor_count,
            preserved_tensor_count,
            layers: metrics,
        },
    }
}

fn estimate_active_bytes(
    arch: &ArchitectureConfig,
    layers: &[LayerDescriptor],
    total_target_bytes: u64,
) -> u64 {
    let moe_layers = layers
        .iter()
        .filter(|l| l.kind == LayerKind::AttentionMoe)
        .count();
    if moe_layers > 0 {
        if let (Some(n_exp), Some(top_k)) = (arch.num_experts, arch.num_experts_per_tok) {
            if n_exp > 0 && top_k <= n_exp {
                let ratio = (top_k as f64) / (n_exp as f64);
                // Account for shared embeddings/attention (~25%) + sparse expert fraction (~75% * ratio).
                return ((total_target_bytes as f64) * (0.25 + 0.75 * ratio)).round() as u64;
            }
        }
    }
    total_target_bytes
}

fn default_byte_tokenizer(vocab_size: usize) -> NexusTokenizer {
    let n = vocab_size.max(32);
    let mut vocab = Vec::with_capacity(n);
    for i in 0..n {
        if i == 0 {
            vocab.push("<unk>".to_string());
        } else if i == 1 {
            vocab.push("<s>".to_string());
        } else if i == 2 {
            vocab.push("</s>".to_string());
        } else if (32..=126).contains(&i) {
            vocab.push((i as u8 as char).to_string());
        } else {
            vocab.push(format!("<tok_{i}>"));
        }
    }
    NexusTokenizer {
        kind: "byte".to_string(),
        pre_tokenizer: None,
        add_bos: None,
        add_space_prefix: None,
        vocab,
        scores: Vec::new(),
        merges: Vec::new(),
        bos_token_id: Some(1),
        eos_token_id: Some(2),
        unk_token_id: Some(0),
        stop_sequences: Vec::new(),
        chat_renderer: None,
        chat_template: None,
        system_prompt: None,
        charsmap_hex: None,
    }
}

#[cfg(test)]
mod encoding_tests {
    use super::*;

    #[test]
    fn preserves_declared_ollama_stops_and_rejects_invalid_values() {
        let params = serde_json::json!({"stop": ["<|im_end|>", "<|endoftext|>"]});
        assert_eq!(
            ollama_stop_sequences(Some(&params)).unwrap(),
            vec!["<|im_end|>", "<|endoftext|>"]
        );
        assert_eq!(
            ollama_stop_sequences(Some(&serde_json::json!({"stop": "END"}))).unwrap(),
            vec!["END"]
        );
        assert!(ollama_stop_sequences(None).unwrap().is_empty());
        assert!(ollama_stop_sequences(Some(&serde_json::json!({"stop": ["ok", 7]}))).is_err());
        assert!(ollama_stop_sequences(Some(&serde_json::json!({"stop": ""}))).is_err());
        assert!(ollama_stop_sequences(Some(&serde_json::json!({"stop": vec!["x"; 33]}))).is_err());
        let legacy: NexusTokenizer =
            serde_json::from_value(serde_json::json!({"kind":"byte", "vocab":[]})).unwrap();
        assert!(legacy.stop_sequences.is_empty());
    }

    #[test]
    fn packed_expert_slices_require_complete_source_blocks() {
        for ty in [GgmlType::Q4_0, GgmlType::Q8_0, GgmlType::Q4_K] {
            let (block_elements, _) = ty.block();
            assert!(ty.byte_size(block_elements - 1).is_err());
            assert!(ty.byte_size(block_elements).is_ok());
        }
    }

    #[test]
    fn default_policy_is_q8_0_and_ternary_must_be_named() {
        assert_eq!(CompileOptions::default().policy, QuantPolicy::Q8_0);
        assert_eq!(
            "ternary-hybrid".parse::<QuantPolicy>().unwrap(),
            QuantPolicy::TernaryHybrid
        );
    }

    #[test]
    fn quantized_policy_respects_block_alignment_and_sensitive_weights() {
        for (policy, quantized) in [
            (QuantPolicy::Q8_0, NexusTensorDtype::Q8_0),
            (QuantPolicy::Q4_0, NexusTensorDtype::Q4_0),
        ] {
            let opts = CompileOptions {
                policy,
                ..CompileOptions::default()
            };
            for len in [31, 32, 33, 64, 65] {
                let weights = vec![0.5f32; len];
                let encoded = encode_tensor(
                    "layers.0.attn.q_proj.weight",
                    Some("q_proj"),
                    &[1, len],
                    &weights,
                    &opts,
                )
                .unwrap();
                let expected = if len & 31 == 0 {
                    quantized
                } else {
                    NexusTensorDtype::F16
                };
                assert_eq!(encoded.dtype, expected, "policy={policy:?} length={len}");
            }
            // A divisible total is insufficient: each row must have full GGML blocks.
            let short_rows = encode_tensor(
                "layers.0.attn.q_proj.weight",
                Some("q_proj"),
                &[2, 16],
                &[0.5; 32],
                &opts,
            )
            .unwrap();
            assert_eq!(short_rows.dtype, NexusTensorDtype::F16);
            let weights = vec![0.5f32; 32];
            let embedding =
                encode_tensor("token_embd.weight", None, &[1, 32], &weights, &opts).unwrap();
            let expected_embedding = if policy == QuantPolicy::Q8_0 {
                NexusTensorDtype::Q8_0
            } else {
                NexusTensorDtype::F16
            };
            assert_eq!(embedding.dtype, expected_embedding);
            let norm = encode_tensor("output_norm.weight", None, &[32], &weights, &opts).unwrap();
            assert_eq!(norm.dtype, NexusTensorDtype::F32);
        }
    }
}
