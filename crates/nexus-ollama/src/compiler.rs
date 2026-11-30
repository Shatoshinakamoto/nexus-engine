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
    packed_experts, ArchitectureConfig, LayerDescriptor, LayerKind, VisionSpec,
};
use crate::error::{fmt_err, Error, Result};
use crate::gguf::GgufFile;
use crate::nexus_format::{
    ConversionReport, HardwareProfileHint, LayerConversionMetrics, NexusManifest,
    NexusPayloadStaging, NexusSourceInfo, NexusTensorDtype, NexusTokenizer, NEXUS_FORMAT_VERSION,
};
use crate::ollama::{
    discover_models_dir, list_ollama_models, resolve_ollama_model, verify_file_sha256,
};
use crate::quant::{dequantize, f32_to_f16, quantize_q4_0, quantize_q8_0, GgmlType};
use crate::safetensors::SafetensorsModel;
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
    /// Target quantization policy.
    pub policy: QuantPolicy,
    /// Column group size for `Ternary2BitGrouped` scales (default `128`).
    pub group_size: usize,
    /// If `true` and compiling from an Ollama store, verify the GGUF blob SHA-256 digest first (`FIPS 180-4`).
    pub verify_digest: bool,
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            policy: QuantPolicy::TernaryHybrid,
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
            Ok(mm) => match classify_gguf(&gguf).map(|(a, _)| vision_spec_from_mmproj(&mm, a.hidden_size)) {
                Ok(Ok(_)) => Some(mm),
                Ok(Err(e)) | Err(e) => {
                    eprintln!("note: the model's vision projector is not converted ({e}); the result is text-only");
                    None
                }
            },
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
fn ollama_stop_sequences(parameters: Option<&serde_json::Value>) -> Result<Vec<String>> {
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
    let gguf = GgufFile::open(gguf_path)?;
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
    compile_gguf_loaded(&gguf, None, source, (None, None), None, Vec::new(), output, opts)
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
    let gguf = GgufFile::open(gguf_path)?;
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
    compile_gguf_loaded(&gguf, Some(&mm), source, (None, None), None, Vec::new(), output, opts)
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
    if mm.get_meta("clip.has_vision_encoder").and_then(|v| v.as_bool()) != Some(true) {
        return fmt_err("the projector file has no vision encoder");
    }
    let u = |k: &str| mm.get_meta(&format!("clip.vision.{k}")).and_then(|v| v.as_usize());
    let need = |k: &str| u(k).ok_or_else(|| Error::Format(format!("projector file is missing clip.vision.{k}")));
    let tri = |k: &str, d: f32| -> Result<[f32; 3]> {
        match mm.get_meta(&format!("clip.vision.{k}")).and_then(|v| v.as_f32_array()) {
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
    let side = if patch_size > 0 { image_size / patch_size } else { 0 };
    // Gemma 3 pools the 64 x 64 patch grid 4 x 4 into 16 x 16 = 256 soft tokens (llama.cpp clip `GEMMA3`).
    let scale = u("projector.scale_factor").unwrap_or(4).max(1);
    let pooled = side / scale;
    let spec = VisionSpec {
        projector,
        image_size,
        patch_size,
        hidden: need("embedding_length")?,
        heads: need("attention.head_count")?,
        ff: need("feed_forward_length")?,
        layers: need("block_count")?,
        eps: mm
            .get_meta("clip.vision.attention.layer_norm_epsilon")
            .and_then(|v| v.as_f32())
            .unwrap_or(1e-6),
        image_mean: tri("image_mean", 0.5)?,
        image_std: tri("image_std", 0.5)?,
        tokens_per_image: pooled * pooled,
        projection_dim: need("projection_dim")?,
    };
    spec.validate(text_hidden)?;
    let expected = expected_gemma3_vision_tensors(&spec);
    let present: std::collections::BTreeMap<&str, &[usize]> =
        mm.tensors.iter().map(|t| (t.name.as_str(), t.row_major_shape.as_slice())).collect();
    for name in present.keys() {
        if !expected.iter().any(|(n, _)| n == name) {
            return fmt_err(format!("projector tensor '{name}' is not part of the gemma3 vision layout"));
        }
    }
    for (name, shapes) in &expected {
        match present.get(name.as_str()) {
            Some(shape) if shapes.iter().any(|s| s.as_slice() == *shape) => {}
            Some(shape) => {
                return fmt_err(format!("projector tensor '{name}' has shape {shape:?}, expected one of {shapes:?}"))
            }
            None => return fmt_err(format!("projector file is missing tensor '{name}'")),
        }
    }
    Ok(spec)
}

/// Every tensor of a gemma3 mmproj with its allowed row-major shapes. The two MLP matrices are matched by shape,
/// because some exporters (Ollama) swap the `ffn_up` / `ffn_down` names (llama.cpp clip loader does the same).
pub fn expected_gemma3_vision_tensors(spec: &VisionSpec) -> Vec<(String, Vec<Vec<usize>>)> {
    let (h, f, p) = (spec.hidden, spec.ff, spec.patch_size);
    let n = (spec.image_size / spec.patch_size).pow(2);
    let mut v = vec![
        ("v.patch_embd.weight".to_string(), vec![vec![h, 3, p, p]]),
        ("v.patch_embd.bias".to_string(), vec![vec![h]]),
        ("v.position_embd.weight".to_string(), vec![vec![n, h]]),
        ("v.post_ln.weight".to_string(), vec![vec![h]]),
        ("v.post_ln.bias".to_string(), vec![vec![h]]),
        ("mm.soft_emb_norm.weight".to_string(), vec![vec![h]]),
        ("mm.input_projection.weight".to_string(), vec![vec![h, spec.projection_dim]]),
    ];
    for i in 0..spec.layers {
        for t in ["attn_q", "attn_k", "attn_v", "attn_out"] {
            v.push((format!("v.blk.{i}.{t}.weight"), vec![vec![h, h]]));
            v.push((format!("v.blk.{i}.{t}.bias"), vec![vec![h]]));
        }
        for t in ["ln1", "ln2"] {
            v.push((format!("v.blk.{i}.{t}.weight"), vec![vec![h]]));
            v.push((format!("v.blk.{i}.{t}.bias"), vec![vec![h]]));
        }
        for t in ["ffn_up", "ffn_down"] {
            v.push((format!("v.blk.{i}.{t}.weight"), vec![vec![f, h], vec![h, f]]));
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
    let (architecture, layers) = classify_safetensors(&st)?;
    let tokenizer = st
        .extract_tokenizer()
        .unwrap_or_else(|| default_byte_tokenizer(architecture.vocab_size));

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
    let mut metrics = Vec::with_capacity(st.tensors.len());
    let mut total_source_bytes = 0u64;
    let mut total_target_bytes = 0u64;
    let mut ternary_count = 0usize;
    let mut preserved_count = 0usize;

    crate::arch::check_unmapped_layer_tensors(st.tensors.iter().map(|t| t.name.as_str()))?;
    note_skipped_towers(st.tensors.iter().map(|t| t.name.as_str()));
    for info in &st.tensors {
        // The native graph is text-only: vision/audio tower tensors are left out (see `is_multimodal_tower_tensor`).
        if crate::arch::is_multimodal_tower_tensor(&info.name) {
            continue;
        }
        let (canon_name, layer_role) = canonicalize_tensor_name(&info.name);
        let role_str = layer_role.as_ref().map(|(_, r)| r.as_str());
        let weights_f32 = st.read_tensor_f32_by_info(info)?;

        let encoded = encode_tensor(&canon_name, role_str, &info.shape, &weights_f32, opts)?;
        staging.push_tensor(
            canon_name.clone(),
            info.shape.clone(),
            encoded.dtype,
            &encoded.bytes,
            encoded.group_size,
            encoded.scales_byte_len,
        )?;

        let src_bytes = info.byte_len as u64;
        let tgt_bytes = encoded.bytes.len() as u64;
        total_source_bytes = total_source_bytes.saturating_add(src_bytes);
        total_target_bytes = total_target_bytes.saturating_add(tgt_bytes);
        if encoded.dtype == NexusTensorDtype::Ternary2BitGrouped {
            ternary_count += 1;
        } else {
            preserved_count += 1;
        }

        metrics.push(LayerConversionMetrics {
            name: canon_name,
            source_dtype: info.dtype.clone(),
            target_dtype: encoded.dtype.as_str().to_string(),
            num_elements: info.num_elements,
            source_bytes: src_bytes,
            target_bytes: tgt_bytes,
            cosine_similarity: encoded.cosine_similarity,
            mse: encoded.mse,
        });
    }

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
    let manifest = compile_auto_format_unverified(source, models_dir_override, output, opts, format)?;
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
    let (mut architecture, layers) = classify_gguf(gguf)?;
    if let Some(mm) = mmproj {
        architecture.variant.vision = Some(vision_spec_from_mmproj(mm, architecture.hidden_size)?);
    }
    let mut tokenizer = gguf
        .extract_tokenizer()
        .unwrap_or_else(|| default_byte_tokenizer(architecture.vocab_size));
    if let Some(tpl) = chat_template_override {
        tokenizer.chat_template = Some(tpl);
    }
    tokenizer.chat_renderer = chat_renderer;
    if let Some(sys) = system_prompt_override {
        tokenizer.system_prompt = Some(sys);
    }
    tokenizer.stop_sequences = source_stops;

    let mut staging = NexusPayloadStaging::create(output)?;
    let mut metrics = Vec::with_capacity(gguf.tensors.len());
    let mut total_source_bytes = 0u64;
    let mut total_target_bytes = 0u64;
    let mut ternary_count = 0usize;
    let mut preserved_count = 0usize;

    crate::arch::check_unmapped_layer_tensors(gguf.tensors.iter().map(|t| t.name.as_str()))?;
    note_skipped_towers(gguf.tensors.iter().map(|t| t.name.as_str()));
    let geometry = crate::arch::fused_geometry_gguf(gguf);
    for info in &gguf.tensors {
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
                return fmt_err(format!("packed expert bias size mismatch for '{}'", info.name));
            }
            for e in 0..experts {
                let (canon, role) = crate::arch::expert_bias_name(layer, suffix, e);
                let slice = &all[e * rows..(e + 1) * rows];
                let encoded = encode_tensor(&canon, Some(&role), &[rows], slice, opts)?;
                staging.push_tensor(canon.clone(), vec![rows], encoded.dtype, &encoded.bytes, encoded.group_size, encoded.scales_byte_len)?;
                let tgt = encoded.bytes.len() as u64;
                let src = (info.byte_len / experts) as u64;
                total_source_bytes = total_source_bytes.saturating_add(src);
                total_target_bytes = total_target_bytes.saturating_add(tgt);
                preserved_count += 1;
                metrics.push(LayerConversionMetrics {
                    name: canon,
                    source_dtype: info.dtype_name.clone(),
                    target_dtype: encoded.dtype.as_str().to_string(),
                    num_elements: rows,
                    source_bytes: src,
                    target_bytes: tgt,
                    cosine_similarity: encoded.cosine_similarity,
                    mse: encoded.mse,
                });
            }
            continue;
        }
        // Fused Q/K/V and gate/up tensors (Phi-3/4, MA-22) are split by rows into the separate tensors the graph runs.
        if let Some(parts) =
            crate::arch::fused_parts(&info.name, &info.row_major_shape, geometry.as_ref())?
        {
            let weights_f32 = gguf.read_tensor_f32_by_info(info)?;
            let cols: usize = info
                .row_major_shape
                .iter()
                .skip(1)
                .product::<usize>()
                .max(1);
            let src_share = (info.byte_len as u64) / (parts.len() as u64).max(1);
            for p in parts {
                // SECURITY: checked row range inside the dequantised tensor (CWE-125, CWE-190).
                let start = p
                    .row_start
                    .checked_mul(cols)
                    .ok_or_else(|| Error::Format("fused split offset overflow".into()))?;
                let end = (p.row_start + p.rows)
                    .checked_mul(cols)
                    .ok_or_else(|| Error::Format("fused split end overflow".into()))?;
                let slice = weights_f32
                    .get(start..end)
                    .ok_or_else(|| Error::Format(format!("fused split outside '{}'", info.name)))?;
                let shape: Vec<usize> = if info.row_major_shape.len() == 1 {
                    vec![p.rows]
                } else {
                    vec![p.rows, cols]
                };
                let encoded = encode_tensor(&p.canon, Some(&p.role), &shape, slice, opts)?;
                staging.push_tensor(
                    p.canon.clone(),
                    shape.clone(),
                    encoded.dtype,
                    &encoded.bytes,
                    encoded.group_size,
                    encoded.scales_byte_len,
                )?;
                let tgt_bytes = encoded.bytes.len() as u64;
                total_source_bytes = total_source_bytes.saturating_add(src_share);
                total_target_bytes = total_target_bytes.saturating_add(tgt_bytes);
                if encoded.dtype == NexusTensorDtype::Ternary2BitGrouped {
                    ternary_count += 1;
                } else {
                    preserved_count += 1;
                }
                metrics.push(LayerConversionMetrics {
                    name: p.canon,
                    source_dtype: info.dtype_name.clone(),
                    target_dtype: encoded.dtype.as_str().to_string(),
                    num_elements: slice.len(),
                    source_bytes: src_share,
                    target_bytes: tgt_bytes,
                    cosine_similarity: encoded.cosine_similarity,
                    mse: encoded.mse,
                });
            }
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
            for expert in 0..packed.experts {
                let start = expert
                    .checked_mul(expert_bytes)
                    .ok_or_else(|| Error::Format("packed expert offset overflow".into()))?;
                let end = start
                    .checked_add(expert_bytes)
                    .ok_or_else(|| Error::Format("packed expert end overflow".into()))?;
                let raw = source_bytes
                    .get(start..end)
                    .ok_or_else(|| Error::Format("packed expert outside tensor payload".into()))?;
                let weights_f32 = dequantize(ty, raw, elements)?;
                let (canon_name, role) = packed.name_and_role(expert);
                let shape = [packed.rows, packed.cols];
                let encoded = encode_tensor(&canon_name, Some(&role), &shape, &weights_f32, opts)?;
                staging.push_tensor(
                    canon_name.clone(),
                    shape.to_vec(),
                    encoded.dtype,
                    &encoded.bytes,
                    encoded.group_size,
                    encoded.scales_byte_len,
                )?;
                let src_bytes = expert_bytes as u64;
                let tgt_bytes = encoded.bytes.len() as u64;
                total_source_bytes = total_source_bytes.saturating_add(src_bytes);
                total_target_bytes = total_target_bytes.saturating_add(tgt_bytes);
                if encoded.dtype == NexusTensorDtype::Ternary2BitGrouped {
                    ternary_count += 1;
                } else {
                    preserved_count += 1;
                }
                metrics.push(LayerConversionMetrics {
                    name: canon_name,
                    source_dtype: info.dtype_name.clone(),
                    target_dtype: encoded.dtype.as_str().to_string(),
                    num_elements: elements,
                    source_bytes: src_bytes,
                    target_bytes: tgt_bytes,
                    cosine_similarity: encoded.cosine_similarity,
                    mse: encoded.mse,
                });
            }
            continue;
        }
        let (canon_name, layer_role) = canonicalize_tensor_name(&info.name);
        let role_str = layer_role.as_ref().map(|(_, r)| r.as_str());
        let weights_f32 = gguf.read_tensor_f32_by_info(info)?;

        let encoded = encode_tensor(
            &canon_name,
            role_str,
            &info.row_major_shape,
            &weights_f32,
            opts,
        )?;
        staging.push_tensor(
            canon_name.clone(),
            info.row_major_shape.clone(),
            encoded.dtype,
            &encoded.bytes,
            encoded.group_size,
            encoded.scales_byte_len,
        )?;

        let src_bytes = info.byte_len as u64;
        let tgt_bytes = encoded.bytes.len() as u64;
        total_source_bytes = total_source_bytes.saturating_add(src_bytes);
        total_target_bytes = total_target_bytes.saturating_add(tgt_bytes);
        if encoded.dtype == NexusTensorDtype::Ternary2BitGrouped {
            ternary_count += 1;
        } else {
            preserved_count += 1;
        }

        metrics.push(LayerConversionMetrics {
            name: canon_name,
            source_dtype: info.dtype_name.clone(),
            target_dtype: encoded.dtype.as_str().to_string(),
            num_elements: info.num_elements,
            source_bytes: src_bytes,
            target_bytes: tgt_bytes,
            cosine_similarity: encoded.cosine_similarity,
            mse: encoded.mse,
        });
    }

    // Vision encoder tensors (validated above by `vision_spec_from_mmproj`), kept at F16/F32.
    if let Some(mm) = mmproj {
        let f16 = CompileOptions { policy: QuantPolicy::F16, group_size: opts.group_size, verify_digest: false };
        for info in &mm.tensors {
            let data = mm.read_tensor_f32_by_info(info)?;
            let encoded = encode_tensor(&info.name, None, &info.row_major_shape, &data, &f16)?;
            staging.push_tensor(
                info.name.clone(),
                info.row_major_shape.clone(),
                encoded.dtype,
                &encoded.bytes,
                encoded.group_size,
                encoded.scales_byte_len,
            )?;
            let tgt = encoded.bytes.len() as u64;
            total_source_bytes = total_source_bytes.saturating_add(info.byte_len as u64);
            total_target_bytes = total_target_bytes.saturating_add(tgt);
            preserved_count += 1;
            metrics.push(LayerConversionMetrics {
                name: info.name.clone(),
                source_dtype: info.dtype_name.clone(),
                target_dtype: encoded.dtype.as_str().to_string(),
                num_elements: info.num_elements,
                source_bytes: info.byte_len as u64,
                target_bytes: tgt,
                cosine_similarity: encoded.cosine_similarity,
                mse: encoded.mse,
            });
        }
    }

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

/// Tells the operator on stderr that a vision-language source was converted as its text model only, so a missing
/// image input is never a surprise. Prints nothing for a text-only source. Only a count is printed (no paths, CWE-532).
fn note_skipped_towers<'a>(names: impl Iterator<Item = &'a str>) {
    let skipped = names.filter(|n| crate::arch::is_multimodal_tower_tensor(n)).count();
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

pub fn encode_tensor(
    canon_name: &str,
    role: Option<&str>,
    shape: &[usize],
    weights_f32: &[f32],
    opts: &CompileOptions,
) -> Result<EncodedTensor> {
    let is_2d = shape.len() == 2 && shape[0] > 0 && shape[1] > 0;
    let sensitive = is_sensitive_tensor(canon_name, role);
    let keep_f32 = shape.len() <= 1
        || canon_name.contains("_norm")
        || canon_name.ends_with(".bias")
        || canon_name.contains("ssm.a_log")
        || canon_name.contains("ssm.d_skip")
        || canon_name.contains("ssm.conv1d")
        || canon_name.contains("ssm.dt_proj");

    let target_dtype = match opts.policy {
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
    };

    match target_dtype {
        NexusTensorDtype::Ternary2BitGrouped => {
            let rows = shape[0];
            let cols = shape[1];
            let eff_group = opts.group_size.max(1).min(cols);
            let gm = GroupedTernaryMatrix::quantize(rows, cols, eff_group, weights_f32)?;
            let recon = gm.dequantize();
            let (cosine_similarity, mse) = compute_fidelity(weights_f32, &recon);
            let (bytes, scales_byte_len) = gm.to_payload_bytes();
            Ok(EncodedTensor {
                dtype: NexusTensorDtype::Ternary2BitGrouped,
                bytes,
                group_size: Some(eff_group),
                scales_byte_len: Some(scales_byte_len),
                cosine_similarity,
                mse,
            })
        }
        NexusTensorDtype::Q8_0 => {
            let bytes = quantize_q8_0(weights_f32)?;
            let recon = dequantize(GgmlType::Q8_0, &bytes, weights_f32.len())?;
            let (cosine_similarity, mse) = compute_fidelity(weights_f32, &recon);
            Ok(EncodedTensor {
                dtype: NexusTensorDtype::Q8_0,
                bytes,
                group_size: None,
                scales_byte_len: None,
                cosine_similarity,
                mse,
            })
        }
        NexusTensorDtype::Q4_0 => {
            let bytes = quantize_q4_0(weights_f32)?;
            let recon = dequantize(GgmlType::Q4_0, &bytes, weights_f32.len())?;
            let (cosine_similarity, mse) = compute_fidelity(weights_f32, &recon);
            Ok(EncodedTensor {
                dtype: NexusTensorDtype::Q4_0,
                bytes,
                group_size: None,
                scales_byte_len: None,
                cosine_similarity,
                mse,
            })
        }
        NexusTensorDtype::F16 => {
            let mut bytes = Vec::with_capacity(weights_f32.len() * 2);
            for &v in weights_f32 {
                bytes.extend_from_slice(&f32_to_f16(v).to_le_bytes());
            }
            let recon = dequantize(GgmlType::F16, &bytes, weights_f32.len())?;
            let (cosine_similarity, mse) = compute_fidelity(weights_f32, &recon);
            Ok(EncodedTensor {
                dtype: NexusTensorDtype::F16,
                bytes,
                group_size: None,
                scales_byte_len: None,
                cosine_similarity,
                mse,
            })
        }
        NexusTensorDtype::F32 => {
            let mut bytes = Vec::with_capacity(weights_f32.len() * 4);
            for &v in weights_f32 {
                bytes.extend_from_slice(&v.to_le_bytes());
            }
            Ok(EncodedTensor {
                dtype: NexusTensorDtype::F32,
                bytes,
                group_size: None,
                scales_byte_len: None,
                cosine_similarity: 1.0,
                mse: 0.0,
            })
        }
    }
}

/// Computes honest cosine similarity and MSE between original and reconstructed tensors.
///
/// # Security
/// Guards against zero-norm vectors (`CWE-369`): two all-zero vectors have similarity `1.0`, MSE `0.0`.
fn compute_fidelity(orig: &[f32], recon: &[f32]) -> (f64, f64) {
    if orig.is_empty() || orig.len() != recon.len() {
        return (1.0, 0.0);
    }
    let mut dot = 0.0f64;
    let mut norm_a = 0.0f64;
    let mut norm_b = 0.0f64;
    let mut se = 0.0f64;

    for (&a, &b) in orig.iter().zip(recon.iter()) {
        let af = a as f64;
        let bf = b as f64;
        dot += af * bf;
        norm_a += af * af;
        norm_b += bf * bf;
        let diff = af - bf;
        se += diff * diff;
    }

    let mse = se / (orig.len() as f64);
    let denom = norm_a.sqrt() * norm_b.sqrt();
    let cos = if denom > 0.0 {
        (dot / denom).clamp(-1.0, 1.0)
    } else if norm_a == 0.0 && norm_b == 0.0 {
        1.0
    } else {
        0.0
    };
    (cos, mse)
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

    let manifest = NexusManifest {
        format_version: NEXUS_FORMAT_VERSION,
        source,
        architecture,
        layers,
        tokenizer,
        tensors: staging.entries().to_vec(),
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
    };

    staging.finalize(output, &manifest)?;
    Ok(manifest)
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
