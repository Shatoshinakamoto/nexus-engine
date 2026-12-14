// =============================================================================
// File: crates/nexus-ollama/src/gemma3n_audio.rs
// Purpose: PRC-21b. Finds and attaches the Gemma 3n audio tower (Universal
//          Speech Model Conformer + `embed_audio` embedder) to a direct load of
//          a Gemma 3n GGUF. Public GGUF builds of Gemma 3n hold the text model
//          only and llama.cpp has no Gemma 3n audio graph, so the audio weights
//          are read straight from the model's original Hugging Face safetensors
//          (bf16) placed next to the GGUF: no conversion step, no third-party
//          converter. The runtime's `audio_gemma3n.rs` runs them.
// Inputs:  The GGUF's path (to look for a sibling checkpoint) and the opened
//          safetensors headers. Both are local files chosen by the operator.
// Outputs: Tensor entries (zero-copy views into the mapped shards, or raw bf16
//          copies when zero-copy is off) named `a3n.<hf name without model.>`,
//          and the `AudioSpec` (projector `gemma3na`) for the manifest.
// Trust boundary: the safetensors files are untrusted input. Headers are parsed
//          by `SafetensorsModel::open` (bounded, CWE-22/125/190/400 checks).
// Security controls:
//   - CWE-20 / CWE-754: only an allow-listed, fixed set of tensor names is
//     attached and every shape must equal the Gemma 3n E2B/E4B geometry; any
//     other shape or dtype refuses the whole tower (the model stays text-only).
//   - CWE-400: the layer count is probed up to a fixed bound (32) and the
//     geometry is re-checked by `AudioSpec::validate`.
//   - CWE-125 / CWE-190: borrowed ranges are bounds-checked by the sink.
// Dependencies: crate-internal only (`safetensors`, `compiler::TensorSink`).
// =============================================================================

use crate::arch::AudioSpec;
use crate::compiler::{EncodedTensor, TensorSink};
use crate::error::{fmt_err, Result};
use crate::nexus_format::NexusTensorDtype;
use crate::safetensors::{SafetensorsModel, SafetensorsTensorInfo};
use std::path::{Path, PathBuf};

/// Prefix of the attached tensor names in the NEXUS manifest.
pub const TENSOR_PREFIX: &str = "a3n.";
/// Projector type recorded in the manifest's `AudioSpec`.
pub const PROJECTOR: &str = "gemma3na";
/// Conformer width (Gemma 3n `audio_config.hidden_size`).
pub const HIDDEN: usize = 1536;
/// Conformer attention heads.
pub const HEADS: usize = 8;
/// Log-mel bins.
pub const N_MELS: usize = 128;
/// Encoder frames of one 30 s clip after the two stride-2 convolutions (2997 mel frames -> 1499 -> 750).
pub const MAX_FRAMES: usize = 750;
/// Conformer reduction factor (every 4th frame becomes a soft token; ceil(750 / 4) = 188 tokens).
pub const REDUCTION: usize = 4;
/// Most conformer blocks probed (the released models have 12).
const MAX_LAYERS: usize = 32;
/// Probe tensor that marks a safetensors source as holding the Gemma 3n audio tower.
const PROBE: &str = "audio_tower.subsample_conv_projection.input_proj_linear.weight";

/// The sibling safetensors source with the Gemma 3n audio tower, if any: a Hugging Face checkpoint whose
/// `model.safetensors.index.json` (or `model.safetensors`) sits in the GGUF's own folder, or else the one
/// `mmproj*.safetensors` file there. The caller still checks that it really holds the tower ([`open_source`]).
pub fn sibling_source(model: &Path) -> Option<PathBuf> {
    let dir = model.parent()?;
    for name in ["model.safetensors.index.json", "model.safetensors"] {
        let p = dir.join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    let mut found = Vec::new();
    for e in std::fs::read_dir(dir).ok()?.flatten().take(10_000) {
        let name = e.file_name().to_string_lossy().to_ascii_lowercase();
        if name.starts_with("mmproj") && name.ends_with(".safetensors") && e.path().is_file() {
            found.push(e.path());
        }
    }
    (found.len() == 1).then(|| found.remove(0))
}

/// Opens `path` and returns it with the name prefix its audio tensors use (`"model."` for a Hugging Face
/// checkpoint, `""` for an extracted file), or `None` when it holds no Gemma 3n audio tower.
///
/// # Errors
/// A malformed safetensors source (bounded header parsing, CWE-20).
pub fn open_source(path: &Path) -> Result<Option<(SafetensorsModel, &'static str)>> {
    let st = SafetensorsModel::open(path)?;
    for prefix in ["model.", ""] {
        if st.tensor_info(&format!("{prefix}{PROBE}")).is_some() {
            return Ok(Some((st, prefix)));
        }
    }
    Ok(None)
}

/// Every tensor of the tower and embedder with its exact expected shape, for `layers` conformer blocks.
fn expected(layers: usize) -> Vec<(String, Vec<usize>)> {
    let h = HIDDEN;
    let mut v: Vec<(String, Vec<usize>)> = vec![
        (
            "audio_tower.subsample_conv_projection.conv_0.conv.weight".into(),
            vec![128, 1, 3, 3],
        ),
        (
            "audio_tower.subsample_conv_projection.conv_0.norm.weight".into(),
            vec![128],
        ),
        (
            "audio_tower.subsample_conv_projection.conv_1.conv.weight".into(),
            vec![32, 128, 3, 3],
        ),
        (
            "audio_tower.subsample_conv_projection.conv_1.norm.weight".into(),
            vec![32],
        ),
        (
            "audio_tower.subsample_conv_projection.input_proj_linear.weight".into(),
            vec![h, 1024],
        ),
        ("embed_audio.embedding.weight".into(), vec![128, h]),
        ("embed_audio.hard_embedding_norm.weight".into(), vec![h]),
        ("embed_audio.soft_embedding_norm.weight".into(), vec![h]),
    ];
    for i in 0..layers {
        let b = format!("audio_tower.conformer.{i}.");
        let mut add = |s: &str, shape: Vec<usize>| v.push((format!("{b}{s}"), shape));
        for ffw in ["ffw_layer_start", "ffw_layer_end"] {
            add(&format!("{ffw}.pre_layer_norm.weight"), vec![h]);
            add(&format!("{ffw}.ffw_layer_1.weight"), vec![4 * h, h]);
            add(&format!("{ffw}.ffw_layer_2.weight"), vec![h, 4 * h]);
            add(&format!("{ffw}.post_layer_norm.weight"), vec![h]);
        }
        add("attention.pre_attn_norm.weight", vec![h]);
        add("attention.attn.per_dim_scale", vec![h / HEADS]);
        for p in ["q_proj", "k_proj", "v_proj"] {
            add(&format!("attention.attn.{p}.weight"), vec![h, h]);
        }
        add(
            "attention.attn.relative_position_embedding.pos_proj.weight",
            vec![h, h],
        );
        add("attention.post.weight", vec![h, h]);
        add("attention.post_norm.weight", vec![h]);
        add("lconv1d.pre_layer_norm.weight", vec![h]);
        add("lconv1d.linear_start.weight", vec![2 * h, h]);
        add("lconv1d.depthwise_conv1d.weight", vec![h, 1, 5]);
        add("lconv1d.conv_norm.weight", vec![h]);
        add("lconv1d.linear_end.weight", vec![h, h]);
        add("norm.weight", vec![h]);
    }
    v
}

/// Attaches the tower in `st` (tensor names under `prefix`) to `sink`. `source_base` is the sink source index of
/// shard 0 of `st` (its shards were mapped as consecutive sources). The embedding projection's output width must
/// equal `text_hidden`.
///
/// # Errors
/// A missing tensor, a shape other than the Gemma 3n geometry, or a dtype other than BF16/F16/F32: the caller
/// leaves the model text-only (fail closed, CWE-754).
pub(crate) fn attach<S: TensorSink>(
    st: &SafetensorsModel,
    prefix: &str,
    source_base: usize,
    text_hidden: usize,
    sink: &mut S,
) -> Result<AudioSpec> {
    // SECURITY: bounded probe of the block count (CWE-400).
    let layers = (0..MAX_LAYERS)
        .take_while(|i| {
            st.tensor_info(&format!("{prefix}audio_tower.conformer.{i}.norm.weight"))
                .is_some()
        })
        .count();
    let mut list = expected(layers);
    list.push((
        "embed_audio.embedding_projection.weight".into(),
        vec![text_hidden, HIDDEN],
    ));
    // Check everything before attaching anything, so a bad source adds no tensor at all.
    let mut infos: Vec<(&str, &SafetensorsTensorInfo, NexusTensorDtype)> =
        Vec::with_capacity(list.len());
    for (name, shape) in &list {
        let info = st.tensor_info(&format!("{prefix}{name}")).ok_or_else(|| {
            crate::error::Error::Format(format!("Gemma 3n audio tensor '{name}' is missing"))
        })?;
        // SECURITY: exact shape allow-list (CWE-20).
        if info.shape != *shape {
            return fmt_err(format!(
                "Gemma 3n audio tensor '{name}' has shape {:?}, expected {shape:?}",
                info.shape
            ));
        }
        let dtype = match info.dtype.as_str() {
            "BF16" => NexusTensorDtype::BF16,
            "F16" => NexusTensorDtype::F16,
            "F32" => NexusTensorDtype::F32,
            other => {
                return fmt_err(format!(
                    "Gemma 3n audio tensor '{name}' has unsupported dtype {other}"
                ))
            }
        };
        infos.push((name.as_str(), info, dtype));
    }
    let spec = AudioSpec {
        projector: PROJECTOR.into(),
        n_mels: N_MELS,
        hidden: HIDDEN,
        heads: HEADS,
        ff: 4 * HIDDEN,
        layers,
        eps: 1e-6,
        max_positions: MAX_FRAMES,
        stack_factor: REDUCTION,
        projection_dim: text_hidden,
    };
    spec.validate(text_hidden)?;
    for (name, info, dtype) in infos {
        let out = format!("{TENSOR_PREFIX}{name}");
        let source = source_base + info.shard_idx;
        if !sink.borrow(
            &out,
            &info.shape,
            dtype,
            source,
            info.abs_offset as u64,
            info.byte_len as u64,
        )? {
            // Zero-copy off or not possible: keep the stored bytes as they are (exact, no transcode).
            let bytes = st.tensor_bytes(info)?.to_vec();
            let enc = EncodedTensor {
                dtype,
                bytes,
                group_size: None,
                scales_byte_len: None,
                cosine_similarity: 1.0,
                mse: 0.0,
            };
            sink.push(out, info.shape.clone(), enc)?;
        }
    }
    Ok(spec)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expected_list_is_complete_and_unique() {
        let v = expected(12);
        // 8 front/embedder tensors + 22 per block.
        assert_eq!(v.len(), 8 + 22 * 12);
        let mut names: Vec<&String> = v.iter().map(|(n, _)| n).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), v.len());
    }

    #[test]
    fn spec_validates_for_gemma3n() {
        let spec = AudioSpec {
            projector: PROJECTOR.into(),
            n_mels: N_MELS,
            hidden: HIDDEN,
            heads: HEADS,
            ff: 4 * HIDDEN,
            layers: 12,
            eps: 1e-6,
            max_positions: MAX_FRAMES,
            stack_factor: REDUCTION,
            projection_dim: 2048,
        };
        assert!(spec.validate(2048).is_ok());
        assert!(spec.validate(1024).is_err());
        let bad = AudioSpec {
            max_positions: 1500,
            ..spec
        };
        assert!(bad.validate(2048).is_err());
    }
}
