// =============================================================================
// @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
// File: crates/nexus-runtime/src/grow_native.rs
// Purpose: The real model-GROWTH backend (owner request 2026-11-29: "grow .nxm
//          models' parameter sizes by adding to them from smaller models ...
//          to truly create a real 600B model"). Fusing (`fuse_native.rs`)
//          blends same-shape models and never adds parameters; growing does.
//          Three published growth techniques are implemented, each writing a
//          normal GGUF file that llama.cpp / Ollama / LM Studio can load and
//          that can be added to a `.nxm` v2.1 composite as a component:
//
//            * DEPTH  (depth up-scaling, Kim et al. 2023 "SOLAR 10.7B";
//                      "passthrough" layer stacking): the output's blocks are
//                      a list of layer ranges taken from one or more models of
//                      one architecture and width. More layers = more params.
//            * WIDEN  (FFN width growth, Chen et al. 2016 "Net2Net"): every
//                      layer's feed-forward block becomes the concatenation of
//                      the FFN neurons of several same-shape models, each
//                      source's down-projection scaled by its weight, so the
//                      new FFN computes  sum_s w_s * FFN_s(x).  With one model
//                      repeated m times and weights 1/m this is exactly
//                      Net2Net's function-preserving widening.
//            * MOE    (sparse up-cycling, Komatsuzaki et al. 2023 "Sparse
//                      Upcycling"; mergekit-moe style): every layer's FFN is
//                      replaced by E experts, the FFNs of E dense same-shape
//                      models (a model may be repeated), plus a router. The
//                      output is a Mixtral-style `llama` MoE or a `qwen3moe`
//                      model. Repeating one model E times is function-
//                      preserving (normalised top-k weights sum to 1); distinct
//                      fine-tunes become distinct experts.
//
//          HONESTY NOTE (CWE-345 spirit, UNX-QA-10): growth adds real,
//          loadable parameters, but the new capacity is UNTRAINED. Duplicated
//          neurons/experts compute the same function as their parent; mixed
//          experts with an initialised router are usually worse than their
//          parents until trained. The report says which case applies and the
//          quality must be measured (see `tests/real/production/
//          live_grow_quality.py`), never assumed.
//
// Tensor data is copied BYTE-FOR-BYTE wherever possible: quantised rows are
// concatenated along their outer dimension (stacking experts, concatenating
// FFN neurons) and weights are applied by scaling each quantisation block's
// scale fields, which is exact up to one f16 rounding of the scale. No
// dequantise/requantise round trip happens unless two sources store the same
// tensor in different GGML types; then that one tensor is written Q8_0.
//
// Inputs:  validated absolute GGUF paths (regular files, no symlinks), a
//          bounded `GrowPlan`, an output path and a disk cap.
// Outputs: the grown GGUF file and a `GrowReport` of MEASURED facts
//          (parameter counts, tensor counts, bytes, sha256, how many tensors
//          were passed through vs. re-encoded).
// Trust boundary: model files are untrusted bytes, read only through the
//          bounds-checked `nexus_ollama::GgufFile` reader (mmap, checked
//          offsets); nothing is executed, no pickle is parsed.
// Security controls:
//   - CWE-20 / ASVS V5.1: `GrowPlan::validate` range-checks method, counts,
//     layer ranges, weights, experts-per-token and seeds; every source must
//     match the base's architecture, width, heads, vocabulary and tokenizer.
//   - CWE-22 / CWE-59: paths go through `fuse_native::validate_model_path`.
//   - CWE-190 / CWE-125: all sizes, offsets and element counts use checked
//     arithmetic; every byte range comes from the checked reader.
//   - CWE-400: output size is computed up front and refused over the cap;
//     at most one output tensor is resident at a time; caps on experts,
//     segments and sources; a stop callback is polled between tensors.
//   - CWE-59 / CWE-367: output is written to `<out>.part` with `create_new`
//     (O_EXCL) and hard-linked into place only on success, which never
//     replaces an existing file; a failed run removes the partial file.
//   - CWE-209: errors are fixed, path-free strings.
//   - CWE-338 note: the router initialisation uses a seeded SplitMix64
//     stream; it is model initialisation, not a secret.
// Dependencies: `nexus_ollama` (GGUF reader, GGML type table, dequantiser,
//          f16 and Q8_0 codecs), `fuse_native` (path validation, digests),
//          `sha2`, `serde`. No new crates.
// =============================================================================

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use nexus_ollama::quant::{dequantize, f16_to_f32, f32_to_f16, quantize_q8_0, GgmlType};
use nexus_ollama::{GgufFile, GgufTensorInfo, GgufValue};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::native_io::NResult;

/// Most distinct source files one grow may read (`CWE-400`).
pub const MAX_GROW_SOURCES: usize = 64;
/// Most depth segments (`CWE-400`).
pub const MAX_DEPTH_SEGMENTS: usize = 64;
/// Most output layers (`CWE-400`).
pub const MAX_OUTPUT_LAYERS: usize = 1024;
/// Most experts per MoE layer (llama.cpp's own cap is 256 per layer for its
/// router kernels; larger counts are refused, `CWE-400`).
pub const MAX_EXPERTS: usize = 256;
/// Most widen sources (FFN concatenation count).
pub const MAX_WIDEN_SOURCES: usize = 32;

/// The growth technique.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GrowMethod {
    /// Stack layer ranges (depth up-scaling).
    Depth,
    /// Concatenate FFN neurons (Net2Net-style width growth).
    Widen,
    /// Replace each FFN by experts plus a router (sparse up-cycling).
    Moe,
}

impl GrowMethod {
    /// Stable lower-case name used in metadata and reports.
    pub fn as_str(self) -> &'static str {
        match self {
            GrowMethod::Depth => "depth",
            GrowMethod::Widen => "widen",
            GrowMethod::Moe => "moe",
        }
    }
}

/// One depth segment: layers `[from, to)` of `model`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Segment {
    /// Absolute GGUF path.
    pub model: String,
    /// First layer (inclusive).
    pub from: usize,
    /// End layer (exclusive).
    pub to: usize,
}

/// One widen source: the model whose FFN neurons are appended and its weight.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FfnSource {
    /// Absolute GGUF path.
    pub model: String,
    /// Mixing weight applied to this source's FFN output (0 < w <= 4).
    pub weight: f64,
}

/// How the MoE router (`ffn_gate_inp`) is initialised.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum RouterInit {
    /// Seeded Gaussian, std 0.02 (mergekit "random").
    #[default]
    Random,
    /// Per expert: the unit-normalised mean of the base model's token
    /// embeddings of that expert's prompt tokens (mergekit "cheap_embed").
    /// Needs `router_tokens`, one list of token ids per expert.
    Tokens,
}

/// A validated description of one growth run (the JSON plan file).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrowPlan {
    /// The technique.
    pub method: GrowMethod,
    /// The base model: metadata, tokenizer, embeddings, output head and (for
    /// widen / moe) attention come from it.
    pub base: String,
    /// Depth: the layer ranges, in output order.
    #[serde(default)]
    pub segments: Vec<Segment>,
    /// Widen: the FFN sources (the base may be listed; it is not implied).
    #[serde(default)]
    pub ffn_sources: Vec<FfnSource>,
    /// MoE: one model path per expert (repeats allowed).
    #[serde(default)]
    pub experts: Vec<String>,
    /// MoE: experts used per token (1..=experts, at most 16).
    #[serde(default = "default_k")]
    pub experts_per_token: usize,
    /// MoE: router initialisation.
    #[serde(default)]
    pub router: RouterInit,
    /// MoE with `router = tokens`: token ids per expert.
    #[serde(default)]
    pub router_tokens: Vec<Vec<u32>>,
    /// Seed for the random router.
    #[serde(default = "default_seed")]
    pub seed: u64,
    /// Optional `general.name` for the output (1..=96 printable chars).
    #[serde(default)]
    pub name: Option<String>,
    /// Skips the kinship refusal for sources whose weights are unrelated to
    /// the base (see [`kinship`]). Off by default: such mixes produce
    /// unusable models (measured 2026-11-29), so this is for experiments only.
    #[serde(default)]
    pub allow_unrelated: bool,
}

fn default_k() -> usize {
    2
}
fn default_seed() -> u64 {
    7
}

impl GrowPlan {
    /// Range-checks the plan (`CWE-20`). File-level checks happen in
    /// [`run_grow`] once the headers are read.
    pub fn validate(&self) -> Result<(), &'static str> {
        if let Some(n) = &self.name {
            if n.is_empty() || n.len() > 96 || n.chars().any(|c| c.is_control()) {
                return Err("name must be 1..=96 printable characters");
            }
        }
        match self.method {
            GrowMethod::Depth => {
                if self.segments.is_empty() || self.segments.len() > MAX_DEPTH_SEGMENTS {
                    return Err("depth needs 1..=64 segments");
                }
                let mut total = 0usize;
                for s in &self.segments {
                    if s.from >= s.to {
                        return Err("a segment needs from < to");
                    }
                    total = total.saturating_add(s.to - s.from);
                }
                if total > MAX_OUTPUT_LAYERS {
                    return Err("depth output would exceed 1024 layers");
                }
                if !self.ffn_sources.is_empty() || !self.experts.is_empty() {
                    return Err("depth takes only segments");
                }
            }
            GrowMethod::Widen => {
                if self.ffn_sources.len() < 2 || self.ffn_sources.len() > MAX_WIDEN_SOURCES {
                    return Err("widen needs 2..=32 FFN sources");
                }
                for s in &self.ffn_sources {
                    if !(s.weight.is_finite() && s.weight > 0.0 && s.weight <= 4.0) {
                        return Err("widen weights must be in (0, 4]");
                    }
                }
                if !self.segments.is_empty() || !self.experts.is_empty() {
                    return Err("widen takes only ffn_sources");
                }
            }
            GrowMethod::Moe => {
                if self.experts.len() < 2 || self.experts.len() > MAX_EXPERTS {
                    return Err("moe needs 2..=256 experts");
                }
                if self.experts_per_token == 0
                    || self.experts_per_token > 16
                    || self.experts_per_token > self.experts.len()
                {
                    return Err("experts_per_token must be 1..=min(16, experts)");
                }
                if self.router == RouterInit::Tokens {
                    if self.router_tokens.len() != self.experts.len() {
                        return Err("router = tokens needs one token list per expert");
                    }
                    if self
                        .router_tokens
                        .iter()
                        .any(|t| t.is_empty() || t.len() > 4096)
                    {
                        return Err("each router token list must hold 1..=4096 ids");
                    }
                }
                if !self.segments.is_empty() || !self.ffn_sources.is_empty() {
                    return Err("moe takes only experts");
                }
            }
        }
        Ok(())
    }

    /// Every model path the plan reads, base first, de-duplicated in order.
    pub fn model_paths(&self) -> Vec<String> {
        let mut v = vec![self.base.clone()];
        let extra: Vec<&String> = match self.method {
            GrowMethod::Depth => self.segments.iter().map(|s| &s.model).collect(),
            GrowMethod::Widen => self.ffn_sources.iter().map(|s| &s.model).collect(),
            GrowMethod::Moe => self.experts.iter().collect(),
        };
        for p in extra {
            if !v.contains(p) {
                v.push(p.clone());
            }
        }
        v
    }
}

/// Measured facts about a finished grow.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GrowReport {
    pub method: &'static str,
    /// Output `general.architecture`.
    pub architecture: String,
    /// Parameters (tensor elements) of the base model.
    pub base_parameters: u64,
    /// Parameters of the grown model.
    pub output_parameters: u64,
    /// Output block count.
    pub layers: usize,
    /// Output FFN width per expert.
    pub feed_forward_length: usize,
    /// Experts per layer (0 for dense output).
    pub experts: usize,
    pub experts_per_token: usize,
    pub tensors: usize,
    /// Tensors whose bytes were copied unchanged (or only re-ordered).
    pub passthrough_tensors: usize,
    /// Tensors written with only their block scales multiplied (exact up to
    /// one f16 rounding per block).
    pub scaled_tensors: usize,
    /// Tensors that had to be dequantised and re-encoded (Q8_0/F32),
    /// including the routers.
    pub reencoded_tensors: usize,
    /// Which concatenated tensors were re-encoded because their sources
    /// disagree on the GGML type (`name: TYPE+TYPE -> OUT`, first 64).
    pub reencoded_detail: Vec<String>,
    /// True when the grown model computes the same function as the base
    /// (duplicated neurons / experts only), up to f16 scale rounding.
    pub function_preserving: bool,
    /// Distinct source files read.
    pub sources: usize,
    pub output_sha256: String,
    pub output_bytes: u64,
    /// Plain-language notes (what was done, what still needs training).
    pub notes: Vec<String>,
    /// Weight kinship of each distinct non-base source with the base.
    /// Absent in reports written before 2026-11-29.
    #[serde(default)]
    pub kinship: Vec<Kinship>,
}

/// How closely one source's weights match the base's.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Kinship {
    /// Source file name only (no folders, `CWE-200`).
    pub source: String,
    /// Mean cosine of the sampled tensors; 1.0 means identical weights.
    pub cosine: f64,
    /// Number of tensors compared.
    pub tensors: usize,
}

/// Below this mean weight cosine a source is treated as unrelated to the base.
/// Measured 2026-11-29: base vs instruct fine-tune 0.997 (SmolLM2), the same
/// model at Q4_K vs Q8_0 0.999, but Qwen2.5-Instruct vs Qwen2.5-Coder 0.45,
/// and that mix scored 0/8 on the answer probe.
pub const KINSHIP_MIN: f64 = 0.8;
const KINSHIP_LAYERS: usize = 8;
const KINSHIP_ROWS: usize = 256;

/// Dequantises up to [`KINSHIP_ROWS`] evenly spaced rows of `name`.
/// `None` when the tensor is missing, unreadable, or its type is unknown.
fn sample_rows(g: &GgufFile, name: &str) -> Option<(Vec<usize>, Vec<f32>)> {
    let i = g.tensor_info(name)?;
    let ty = i.ggml_type().ok()?;
    let row = *i.ggml_dims.first()?;
    if row == 0 || i.num_elements % row != 0 {
        return None;
    }
    let rows = i.num_elements / row;
    let raw = g.tensor_bytes(i).ok()?;
    if rows == 0 || raw.len() % rows != 0 {
        return None;
    }
    let rb = raw.len() / rows;
    let take = rows.min(KINSHIP_ROWS);
    let mut out = Vec::with_capacity(take * row);
    for k in 0..take {
        let r = k * rows / take;
        out.extend(dequantize(ty, &raw[r * rb..(r + 1) * rb], row).ok()?);
    }
    Some((i.ggml_dims.clone(), out))
}

/// Mean weight cosine of `other` against `base` over `attn_output` and
/// `ffn_down` of up to eight evenly spaced shared layers (only tensors with
/// the same shape). Fine-tunes of one parent score above 0.99; separately
/// trained models score far lower, and mixing those gives garbage.
///
/// # Security
/// Bounded work and memory (`CWE-400`): at most 16 tensors x 256 rows.
pub fn kinship(base: &GgufFile, other: &GgufFile, layers: usize) -> (f64, usize) {
    let n = layers.clamp(1, KINSHIP_LAYERS);
    let (mut sum, mut cnt) = (0f64, 0usize);
    for k in 0..n {
        let l = if n == 1 {
            0
        } else {
            k * (layers - 1) / (n - 1)
        };
        for t in ["attn_output.weight", "ffn_down.weight"] {
            let name = format!("blk.{l}.{t}");
            if let (Some((da, a)), Some((db, b))) =
                (sample_rows(base, &name), sample_rows(other, &name))
            {
                if da == db && a.len() == b.len() {
                    let c = crate::native_io::cosine(&a, &b);
                    // NaN (non-finite weights) counts as 0: fail closed.
                    sum += if c.is_finite() { c } else { 0.0 };
                    cnt += 1;
                }
            }
        }
    }
    if cnt == 0 {
        (0.0, 0)
    } else {
        (sum / cnt as f64, cnt)
    }
}

// -----------------------------------------------------------------------------
// Header profile
// -----------------------------------------------------------------------------

/// The shape facts growth needs from one GGUF header.
#[derive(Debug, Clone, PartialEq)]
pub struct Profile {
    pub arch: String,
    pub n_layer: usize,
    pub n_embd: usize,
    /// None when the FFN width is per-layer (array) or absent.
    pub n_ff: Option<usize>,
    pub n_head: Option<usize>,
    pub n_head_kv: Option<usize>,
    pub key_length: Option<usize>,
    pub vocab: usize,
    pub expert_count: usize,
    /// SHA-256 of the tokenizer token list (vocabulary identity).
    pub tokenizer_digest: String,
    pub parameters: u64,
}

fn meta_usize(g: &GgufFile, key: &str) -> Option<usize> {
    match g.get_meta(key) {
        Some(GgufValue::Array(_)) => None,
        Some(v) => v.as_usize(),
        None => None,
    }
}

/// Reads the growth profile of a GGUF header.
pub fn profile(g: &GgufFile) -> NResult<Profile> {
    let arch = g
        .architecture()
        .ok_or("the model has no general.architecture")?
        .to_string();
    let n_layer =
        meta_usize(g, &format!("{arch}.block_count")).ok_or("the model has no block_count")?;
    let n_embd = meta_usize(g, &format!("{arch}.embedding_length"))
        .ok_or("the model has no embedding_length")?;
    let emb = g
        .tensor_info("token_embd.weight")
        .ok_or("the model has no token_embd tensor")?;
    if emb.ggml_dims.len() != 2 || emb.ggml_dims[0] != n_embd {
        return Err("token_embd does not match embedding_length".into());
    }
    let mut h = Sha256::new();
    if let Some(GgufValue::Array(toks)) = g.get_meta("tokenizer.ggml.tokens") {
        for t in toks {
            if let GgufValue::String(s) = t {
                h.update((s.len() as u64).to_le_bytes());
                h.update(s.as_bytes());
            }
        }
    }
    let parameters = g
        .tensors
        .iter()
        .fold(0u64, |a, t| a.saturating_add(t.num_elements as u64));
    Ok(Profile {
        n_layer,
        n_embd,
        n_ff: meta_usize(g, &format!("{arch}.feed_forward_length")),
        n_head: meta_usize(g, &format!("{arch}.attention.head_count")),
        n_head_kv: meta_usize(g, &format!("{arch}.attention.head_count_kv")),
        key_length: meta_usize(g, &format!("{arch}.attention.key_length")),
        vocab: emb.ggml_dims[1],
        expert_count: meta_usize(g, &format!("{arch}.expert_count")).unwrap_or(0),
        tokenizer_digest: format!("{:x}", h.finalize()),
        parameters,
        arch,
    })
}

/// Splits `blk.<i>.<suffix>` into `(i, suffix)`.
pub fn split_block_name(name: &str) -> Option<(usize, &str)> {
    let rest = name.strip_prefix("blk.")?;
    let dot = rest.find('.')?;
    let i = rest[..dot].parse::<usize>().ok()?;
    Some((i, &rest[dot + 1..]))
}

/// Refuses a source that cannot share a model with the base (`CWE-20`).
fn check_compatible(base: &Profile, other: &Profile, need_same_layers: bool) -> NResult<()> {
    if other.arch != base.arch {
        return Err("all models must have the same architecture".into());
    }
    if other.n_embd != base.n_embd
        || other.n_head != base.n_head
        || other.n_head_kv != base.n_head_kv
        || other.key_length != base.key_length
    {
        return Err("all models must have the same width and attention heads".into());
    }
    if other.vocab != base.vocab || other.tokenizer_digest != base.tokenizer_digest {
        return Err("all models must share one vocabulary and tokenizer".into());
    }
    if other.expert_count != 0 || base.expert_count != 0 {
        return Err("growth sources must be dense models (no experts yet)".into());
    }
    if need_same_layers && other.n_layer != base.n_layer {
        return Err("widen and moe sources must have the same layer count as the base".into());
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Block-scale scaling (weights applied without re-quantising)
// -----------------------------------------------------------------------------

/// Byte offsets of the f16 scale fields inside one block of `ty` that are
/// multiplied when the block's values are scaled by a factor. All listed
/// fields enter the dequantised value linearly (x = d*q, x = d*q + m,
/// x = d*sc*q - dmin*m), so scaling them scales every element.
fn block_scale_fields(ty: GgmlType) -> Option<&'static [usize]> {
    use GgmlType::*;
    Some(match ty {
        Q4_0 | Q5_0 | Q8_0 | IQ4_NL => &[0],
        Q4_1 | Q5_1 => &[0, 2],
        Q2_K => &[80, 82],
        Q3_K => &[108],
        Q4_K | Q5_K => &[0, 2],
        Q6_K => &[208],
        IQ2_XXS | IQ2_XS | IQ3_XXS | IQ3_S | IQ2_S | IQ4_XS | IQ1_S => &[0],
        _ => return None,
    })
}

/// Multiplies every value of `data` (elements of type `ty`) by `w` in place.
/// Float types are scaled per element; quantised types by their block scale
/// fields. Returns false when `ty` cannot be scaled this way (the caller then
/// re-encodes the tensor).
pub fn scale_in_place(ty: GgmlType, data: &mut [u8], w: f32) -> bool {
    if w == 1.0 {
        return true;
    }
    match ty {
        GgmlType::F32 => {
            for c in data.as_chunks_mut::<4>().0 {
                let v = f32::from_le_bytes([c[0], c[1], c[2], c[3]]) * w;
                c.copy_from_slice(&v.to_le_bytes());
            }
            true
        }
        GgmlType::F16 => {
            for c in data.as_chunks_mut::<2>().0 {
                let v = f16_to_f32(u16::from_le_bytes([c[0], c[1]])) * w;
                c.copy_from_slice(&f32_to_f16(v).to_le_bytes());
            }
            true
        }
        GgmlType::BF16 => {
            for c in data.as_chunks_mut::<2>().0 {
                let v = nexus_ollama::quant::bf16_to_f32(u16::from_le_bytes([c[0], c[1]])) * w;
                // Round-to-nearest-even truncation of the f32 to bf16.
                let b = v.to_bits();
                let r = ((b + 0x7fff + ((b >> 16) & 1)) >> 16) as u16;
                c.copy_from_slice(&r.to_le_bytes());
            }
            true
        }
        _ => {
            let Some(fields) = block_scale_fields(ty) else {
                return false;
            };
            let (_, bb) = ty.block();
            for blk in data.chunks_exact_mut(bb) {
                for &o in fields {
                    let v = f16_to_f32(u16::from_le_bytes([blk[o], blk[o + 1]])) * w;
                    blk[o..o + 2].copy_from_slice(&f32_to_f16(v).to_le_bytes());
                }
            }
            true
        }
    }
}

// -----------------------------------------------------------------------------
// Output plan
// -----------------------------------------------------------------------------

/// Where an output tensor's bytes come from.
#[derive(Debug, Clone)]
enum TData {
    /// Copy one source tensor unchanged.
    Copy { src: usize, name: String },
    /// Concatenate whole tensors along the outermost dimension (stacking
    /// experts, concatenating FFN neurons of gate/up). `w` scales a part.
    Concat { parts: Vec<(usize, String, f32)> },
    /// Concatenate along the innermost dimension, row by row (FFN down
    /// projection: each output row = the source rows side by side). `w`
    /// scales a part.
    RowConcat {
        parts: Vec<(usize, String, f32)>,
        rows: usize,
    },
    /// Weighted sum of F32 vectors (shared biases).
    Sum { parts: Vec<(usize, String, f32)> },
    /// Rows of one source tensor in a new order (Q/K re-ordering when a
    /// model is relabelled to another rope layout). Bytes unchanged.
    Rows {
        src: usize,
        name: String,
        order: Vec<usize>,
    },
    /// Computed F32 values (router).
    F32(Vec<f32>),
}

#[derive(Debug, Clone)]
struct OutTensor {
    name: String,
    dims: Vec<usize>,
    ty: GgmlType,
    data: TData,
}

/// Counts for the report.
#[derive(Default)]
struct Counts {
    passthrough: usize,
    scaled: usize,
    reencoded: usize,
    /// `name: TYPE+TYPE -> OUT` for the first 64 re-encoded expert/FFN
    /// tensors, so a mixed-type grow can be diagnosed.
    reencoded_detail: Vec<String>,
}

impl Counts {
    fn note_reencode(&mut self, srcs: &[GgufFile], t: &OutTensor, parts: &[(usize, String, f32)]) {
        self.reencoded += 1;
        if self.reencoded_detail.len() < 64 {
            let types: Vec<String> = parts
                .iter()
                .map(|(s, n, _)| {
                    srcs[*s]
                        .tensor_info(n)
                        .map(|i| i.dtype_name.clone())
                        .unwrap_or_default()
                })
                .collect();
            self.reencoded_detail.push(format!(
                "{}: {} -> {}",
                t.name,
                types.join("+"),
                t.ty.name()
            ));
        }
    }
}

fn elems(dims: &[usize]) -> NResult<usize> {
    dims.iter()
        .try_fold(1usize, |a, &d| a.checked_mul(d))
        .ok_or_else(|| "tensor size overflows".to_string())
}

fn info<'a>(g: &'a GgufFile, name: &str) -> NResult<&'a GgufTensorInfo> {
    g.tensor_info(name)
        .ok_or_else(|| "a source is missing a tensor the plan needs".to_string())
}

fn ty_of(i: &GgufTensorInfo) -> NResult<GgmlType> {
    i.ggml_type()
        .map_err(|_| "a source tensor has an unknown GGML type".to_string())
}

/// Picks the output type of a concatenation: the common source type, or
/// Q8_0 (F32 for rows not divisible by 32) when the sources disagree or a
/// weight cannot be applied to the common type.
fn concat_type(
    srcs: &[GgufFile],
    parts: &[(usize, String, f32)],
    row: usize,
) -> NResult<(GgmlType, bool)> {
    let first = ty_of(info(&srcs[parts[0].0], &parts[0].1)?)?;
    let mut same = true;
    for (s, n, w) in parts {
        let t = ty_of(info(&srcs[*s], n)?)?;
        if t != first
            || (*w != 1.0
                && !matches!(t, GgmlType::F32 | GgmlType::F16 | GgmlType::BF16)
                && block_scale_fields(t).is_none())
        {
            same = false;
        }
    }
    // Re-encoding works part by part, so every part's own rows (ne0) must be
    // whole Q8_0 blocks; `row` is the output row length (checked too).
    let mut all32 = row.is_multiple_of(32);
    for (s, n, _) in parts {
        all32 &= info(&srcs[*s], n)?
            .ggml_dims
            .first()
            .map(|d| d % 32 == 0)
            .unwrap_or(false);
    }
    if same {
        Ok((first, false))
    } else if all32 {
        Ok((GgmlType::Q8_0, true))
    } else {
        Ok((GgmlType::F32, true))
    }
}

/// Encodes f32 values as `ty` (only F32 / F16 / Q8_0 are produced).
fn encode_as(ty: GgmlType, v: &[f32]) -> NResult<Vec<u8>> {
    match ty {
        GgmlType::F32 => Ok(v.iter().flat_map(|x| x.to_le_bytes()).collect()),
        GgmlType::F16 => Ok(v
            .iter()
            .flat_map(|x| f32_to_f16(*x).to_le_bytes())
            .collect()),
        GgmlType::Q8_0 => quantize_q8_0(v).map_err(|_| "re-encoding failed".to_string()),
        _ => Err("internal: unsupported re-encode type".into()),
    }
}

/// Reads part `(src, name)` as bytes of type `out_ty`, scaled by `w`.
fn part_bytes(
    srcs: &[GgufFile],
    src: usize,
    name: &str,
    w: f32,
    out_ty: GgmlType,
    reencode: bool,
) -> NResult<Vec<u8>> {
    let g = &srcs[src];
    let i = info(g, name)?;
    let raw = g
        .tensor_bytes(i)
        .map_err(|_| "a source tensor could not be read".to_string())?;
    if !reencode {
        let mut b = raw.to_vec();
        if !scale_in_place(out_ty, &mut b, w) {
            return Err("internal: unscalable type".into());
        }
        return Ok(b);
    }
    let ty = ty_of(i)?;
    let mut v = dequantize(ty, raw, i.num_elements)
        .map_err(|_| "a source tensor could not be dequantised".to_string())?;
    if w != 1.0 {
        for x in &mut v {
            *x *= w;
        }
    }
    encode_as(out_ty, &v)
}

/// Produces the bytes of one output tensor (`CWE-400`: one tensor at a time).
fn produce(srcs: &[GgufFile], t: &OutTensor, counts: &mut Counts) -> NResult<Vec<u8>> {
    match &t.data {
        TData::Copy { src, name } => {
            counts.passthrough += 1;
            let g = &srcs[*src];
            Ok(g.tensor_bytes(info(g, name)?)
                .map_err(|_| "a source tensor could not be read".to_string())?
                .to_vec())
        }
        TData::Rows { src, name, order } => {
            counts.passthrough += 1;
            let g = &srcs[*src];
            let i = info(g, name)?;
            let raw = g
                .tensor_bytes(i)
                .map_err(|_| "a source tensor could not be read".to_string())?;
            let rows = order.len();
            if rows == 0 || raw.len() % rows != 0 {
                return Err("internal: row re-order size".into());
            }
            let rb = raw.len() / rows;
            let mut out = Vec::with_capacity(raw.len());
            for &r in order {
                out.extend_from_slice(&raw[r * rb..(r + 1) * rb]);
            }
            Ok(out)
        }
        TData::Concat { parts } => {
            let (_, reencode) = concat_type(srcs, parts, t.dims[0])?;
            let mut out = Vec::new();
            let mut scaled = false;
            for (s, n, w) in parts {
                scaled |= *w != 1.0;
                out.extend_from_slice(&part_bytes(srcs, *s, n, *w, t.ty, reencode)?);
            }
            if reencode {
                counts.note_reencode(srcs, t, parts);
            } else if scaled {
                counts.scaled += 1;
            } else {
                counts.passthrough += 1;
            }
            Ok(out)
        }
        TData::RowConcat { parts, rows } => {
            let (_, reencode) = concat_type(srcs, parts, t.dims[0])?;
            let mut chunks = Vec::with_capacity(parts.len());
            let mut scaled = false;
            for (s, n, w) in parts {
                scaled |= *w != 1.0;
                let b = part_bytes(srcs, *s, n, *w, t.ty, reencode)?;
                if b.len() % rows != 0 {
                    return Err("internal: row size".into());
                }
                chunks.push(b);
            }
            let mut out = Vec::with_capacity(chunks.iter().map(|c| c.len()).sum());
            for r in 0..*rows {
                for c in &chunks {
                    let rb = c.len() / rows;
                    out.extend_from_slice(&c[r * rb..(r + 1) * rb]);
                }
            }
            if reencode {
                counts.note_reencode(srcs, t, parts);
            } else if scaled {
                counts.scaled += 1;
            } else {
                counts.passthrough += 1;
            }
            Ok(out)
        }
        TData::Sum { parts } => {
            counts.reencoded += 1;
            let mut acc: Vec<f32> = Vec::new();
            for (s, n, w) in parts {
                let v = srcs[*s]
                    .read_tensor_f32(n)
                    .map_err(|_| "a source tensor could not be dequantised".to_string())?;
                if acc.is_empty() {
                    acc = vec![0.0; v.len()];
                }
                if v.len() != acc.len() {
                    return Err("internal: bias size".into());
                }
                for (a, x) in acc.iter_mut().zip(v) {
                    *a += *w * x;
                }
            }
            encode_as(GgmlType::F32, &acc)
        }
        TData::F32(v) => {
            counts.reencoded += 1;
            encode_as(GgmlType::F32, v)
        }
    }
}

// -----------------------------------------------------------------------------
// Router initialisation
// -----------------------------------------------------------------------------

/// SplitMix64: a small deterministic generator for initialisation (not a
/// secret, `CWE-338` does not apply).
struct SplitMix(u64);
impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn unit(&mut self) -> f64 {
        ((self.next() >> 11) as f64 + 0.5) / (1u64 << 53) as f64
    }
    /// Box-Muller standard normal.
    fn normal(&mut self) -> f64 {
        let (u1, u2) = (self.unit(), self.unit());
        (-2.0 * u1.ln()).sqrt() * (std::f64::consts::TAU * u2).cos()
    }
}

/// Router weights for one layer, GGML dims `[n_embd, n_expert]` (expert-major
/// rows of n_embd values).
fn router_weights(
    plan: &GrowPlan,
    layer: usize,
    n_embd: usize,
    token_rows: &[Vec<f32>],
) -> Vec<f32> {
    let e = plan.experts.len();
    match plan.router {
        RouterInit::Random => {
            let mut r = SplitMix(plan.seed ^ (layer as u64).wrapping_mul(0xD6E8_FEB8_6659_FD93));
            (0..e * n_embd)
                .map(|_| (r.normal() * 0.02) as f32)
                .collect()
        }
        RouterInit::Tokens => {
            // The same direction for every layer (cheap_embed); the residual
            // stream keeps a component of the token embedding at every depth.
            let mut out = Vec::with_capacity(e * n_embd);
            for row in token_rows {
                out.extend_from_slice(row);
            }
            out
        }
    }
}

/// Unit-normalised mean token embedding per expert (router = tokens).
fn token_router_rows(
    base: &GgufFile,
    plan: &GrowPlan,
    n_embd: usize,
    vocab: usize,
) -> NResult<Vec<Vec<f32>>> {
    let emb = info(base, "token_embd.weight")?;
    let ty = ty_of(emb)?;
    let raw = base
        .tensor_bytes(emb)
        .map_err(|_| "token_embd could not be read".to_string())?;
    let rb = raw.len() / vocab;
    let mut rows = Vec::with_capacity(plan.router_tokens.len());
    for ids in &plan.router_tokens {
        let mut acc = vec![0f64; n_embd];
        for &id in ids {
            let id = id as usize;
            if id >= vocab {
                return Err("a router token id is outside the vocabulary".into());
            }
            let v = dequantize(ty, &raw[id * rb..(id + 1) * rb], n_embd)
                .map_err(|_| "token_embd could not be dequantised".to_string())?;
            for (a, x) in acc.iter_mut().zip(v) {
                *a += x as f64;
            }
        }
        let norm = acc.iter().map(|x| x * x).sum::<f64>().sqrt().max(1e-12);
        rows.push(acc.iter().map(|x| (x / norm) as f32).collect());
    }
    Ok(rows)
}

// -----------------------------------------------------------------------------
// Planning per method
// -----------------------------------------------------------------------------

/// Output metadata, starting from the base's.
type Meta = BTreeMap<String, GgufValue>;

fn layer_suffixes(g: &GgufFile, layer: usize) -> Vec<(String, Vec<usize>)> {
    let mut v: Vec<(String, Vec<usize>)> = g
        .tensors
        .iter()
        .filter_map(|t| {
            split_block_name(&t.name)
                .filter(|(i, _)| *i == layer)
                .map(|(_, s)| (s.to_string(), t.ggml_dims.clone()))
        })
        .collect();
    v.sort();
    v
}

fn globals(g: &GgufFile, src: usize) -> Vec<OutTensor> {
    g.tensors
        .iter()
        .filter(|t| split_block_name(&t.name).is_none())
        .filter_map(|t| {
            Some(OutTensor {
                name: t.name.clone(),
                dims: t.ggml_dims.clone(),
                ty: t.ggml_type().ok()?,
                data: TData::Copy {
                    src,
                    name: t.name.clone(),
                },
            })
        })
        .collect()
}

fn plan_depth(
    plan: &GrowPlan,
    srcs: &[GgufFile],
    idx: &BTreeMap<String, usize>,
    profs: &[Profile],
    meta: &mut Meta,
) -> NResult<Vec<OutTensor>> {
    let base = &profs[0];
    let arch = base.arch.clone();
    let reference = layer_suffixes(&srcs[0], 0);
    let mut out = globals(&srcs[0], 0);
    let mut layer_map: Vec<(usize, usize)> = Vec::new(); // (src, layer)
    for s in &plan.segments {
        let si = idx[&s.model];
        if s.to > profs[si].n_layer {
            return Err("a segment reaches past the model's last layer".into());
        }
        for l in s.from..s.to {
            let mut a = layer_suffixes(&srcs[si], l);
            let mut b = reference.clone();
            // Types may differ between layers/models; names and dims may not.
            a.iter_mut().for_each(|x| x.0.push('\0'));
            b.iter_mut().for_each(|x| x.0.push('\0'));
            if a != b {
                return Err(
                    "a stacked layer has different tensors or shapes from the base's layer 0"
                        .into(),
                );
            }
            layer_map.push((si, l));
        }
    }
    for (j, (si, l)) in layer_map.iter().enumerate() {
        for t in &srcs[*si].tensors {
            if let Some((i, suf)) = split_block_name(&t.name) {
                if i == *l {
                    out.push(OutTensor {
                        name: format!("blk.{j}.{suf}"),
                        dims: t.ggml_dims.clone(),
                        ty: ty_of(t)?,
                        data: TData::Copy {
                            src: *si,
                            name: t.name.clone(),
                        },
                    });
                }
            }
        }
    }
    // Per-layer metadata arrays (e.g. per-layer head counts) are rebuilt from
    // the stacked layers' own values.
    let n_out = layer_map.len();
    let prefix = format!("{arch}.");
    let keys: Vec<String> = meta
        .iter()
        .filter(|(k, v)| {
            k.starts_with(&prefix) && matches!(v, GgufValue::Array(a) if a.len() == base.n_layer)
        })
        .map(|(k, _)| k.clone())
        .collect();
    for k in keys {
        let mut vals = Vec::with_capacity(n_out);
        for (si, l) in &layer_map {
            match srcs[*si].get_meta(&k) {
                Some(GgufValue::Array(a)) if a.len() == profs[*si].n_layer => {
                    vals.push(a[*l].clone())
                }
                _ => {
                    return Err(
                        "a stacked model lacks a per-layer metadata array the base has".into(),
                    )
                }
            }
        }
        meta.insert(k, GgufValue::Array(vals));
    }
    meta.insert(format!("{arch}.block_count"), GgufValue::U32(n_out as u32));
    Ok(out)
}

/// The FFN tensor names of one layer (`ffn_gate` optional).
fn ffn_names(l: usize) -> [String; 3] {
    [
        format!("blk.{l}.ffn_gate.weight"),
        format!("blk.{l}.ffn_up.weight"),
        format!("blk.{l}.ffn_down.weight"),
    ]
}

fn check_ffn(g: &GgufFile, p: &Profile, l: usize, need_gate: bool) -> NResult<()> {
    let n_ff = p
        .n_ff
        .ok_or("the model's FFN width is per-layer or missing; widen/moe need one width")?;
    let [gate, up, down] = ffn_names(l);
    let u = info(g, &up)?;
    let d = info(g, &down)?;
    if u.ggml_dims != [p.n_embd, n_ff] || d.ggml_dims != [n_ff, p.n_embd] {
        return Err(
            "the FFN is not a plain up/down pair (fused or per-layer FFNs are not supported)"
                .into(),
        );
    }
    match (need_gate, g.tensor_info(&gate)) {
        (true, Some(gt)) if gt.ggml_dims == [p.n_embd, n_ff] => Ok(()),
        (false, None) => Ok(()),
        _ => Err("all models must agree on a gated or plain FFN".into()),
    }
}

fn plan_widen(
    plan: &GrowPlan,
    srcs: &[GgufFile],
    idx: &BTreeMap<String, usize>,
    profs: &[Profile],
    meta: &mut Meta,
) -> NResult<Vec<OutTensor>> {
    let base = &profs[0];
    let gated = srcs[0].tensor_info("blk.0.ffn_gate.weight").is_some();
    let parts: Vec<(usize, f32)> = plan
        .ffn_sources
        .iter()
        .map(|s| (idx[&s.model], s.weight as f32))
        .collect();
    let mut n_ff_total = 0usize;
    for (si, _) in &parts {
        n_ff_total = n_ff_total
            .checked_add(profs[*si].n_ff.ok_or("a source has no single FFN width")?)
            .ok_or("FFN width overflows")?;
    }
    let mut out: Vec<OutTensor> = Vec::new();
    for t in &srcs[0].tensors {
        let ffn = split_block_name(&t.name)
            .map(|(_, s)| {
                s.starts_with("ffn_gate.") || s.starts_with("ffn_up.") || s.starts_with("ffn_down.")
            })
            .unwrap_or(false);
        if !ffn {
            out.push(OutTensor {
                name: t.name.clone(),
                dims: t.ggml_dims.clone(),
                ty: ty_of(t)?,
                data: TData::Copy {
                    src: 0,
                    name: t.name.clone(),
                },
            });
        }
    }
    for l in 0..base.n_layer {
        for (si, _) in &parts {
            check_ffn(&srcs[*si], &profs[*si], l, gated)?;
        }
        let [gate, up, down] = ffn_names(l);
        let mut names = vec![];
        if gated {
            names.push(gate);
        }
        names.push(up.clone());
        for n in names {
            let ps: Vec<(usize, String, f32)> =
                parts.iter().map(|(s, _)| (*s, n.clone(), 1.0)).collect();
            let (ty, _) = concat_type(srcs, &ps, base.n_embd)?;
            out.push(OutTensor {
                name: n,
                dims: vec![base.n_embd, n_ff_total],
                ty,
                data: TData::Concat { parts: ps },
            });
        }
        let ps: Vec<(usize, String, f32)> =
            parts.iter().map(|(s, w)| (*s, down.clone(), *w)).collect();
        // Row-wise concatenation needs every source row to be whole blocks of
        // the common type; concat_type falls back to Q8_0/F32 otherwise.
        let (ty, _) = concat_type(srcs, &ps, n_ff_total)?;
        out.push(OutTensor {
            name: down,
            dims: vec![n_ff_total, base.n_embd],
            ty,
            data: TData::RowConcat {
                parts: ps,
                rows: base.n_embd,
            },
        });
        // Optional FFN biases: up/gate biases concatenate, the down bias is
        // the weighted sum (it is added once after the projection).
        for b in ["ffn_gate.bias", "ffn_up.bias"] {
            let n = format!("blk.{l}.{b}");
            if srcs[0].tensor_info(&n).is_some() {
                let ps: Vec<(usize, String, f32)> =
                    parts.iter().map(|(s, _)| (*s, n.clone(), 1.0)).collect();
                out.push(OutTensor {
                    name: n,
                    dims: vec![n_ff_total],
                    ty: GgmlType::F32,
                    data: TData::Concat { parts: ps },
                });
            }
        }
        let n = format!("blk.{l}.ffn_down.bias");
        if srcs[0].tensor_info(&n).is_some() {
            let ps: Vec<(usize, String, f32)> =
                parts.iter().map(|(s, w)| (*s, n.clone(), *w)).collect();
            out.push(OutTensor {
                name: n,
                dims: vec![base.n_embd],
                ty: GgmlType::F32,
                data: TData::Sum { parts: ps },
            });
        }
    }
    meta.insert(
        format!("{}.feed_forward_length", base.arch),
        GgufValue::U32(n_ff_total as u32),
    );
    Ok(out)
}

/// The MoE target architecture for a dense architecture, and whether the
/// target normalises the top-k expert weights (needed for function
/// preservation when experts are duplicated).
pub fn moe_target(arch: &str) -> Option<&'static str> {
    match arch {
        // llama.cpp's `llama` architecture is also the Mixtral MoE layout.
        "llama" => Some("llama"),
        // Qwen3 dense -> Qwen3 MoE (same attention with q/k norms).
        "qwen3" => Some("qwen3moe"),
        // Qwen2 / Qwen2.5 (and their distils, e.g. DeepSeek-R1-Distill-Qwen)
        // -> `llama` MoE. llama.cpp's llama layout accepts the q/k/v biases
        // Qwen2 has; the rope layout differs (NEOX vs. interleaved), which
        // `rope_neox_to_norm_order` fixes by re-ordering Q/K rows.
        "qwen2" => Some("llama"),
        _ => None,
    }
}

fn plan_moe(
    plan: &GrowPlan,
    srcs: &[GgufFile],
    idx: &BTreeMap<String, usize>,
    profs: &[Profile],
    meta: &mut Meta,
) -> NResult<(Vec<OutTensor>, String)> {
    let base = &profs[0];
    let target = moe_target(&base.arch).ok_or(
        "moe growth supports llama-family (llama, mistral, smollm) and qwen3 bases; use depth or widen for other architectures",
    )?;
    let n_ff = base.n_ff.ok_or("the base has no single FFN width")?;
    let gated = srcs[0].tensor_info("blk.0.ffn_gate.weight").is_some();
    if !gated {
        return Err("moe growth needs a gated (SwiGLU) FFN".into());
    }
    let ex: Vec<usize> = plan.experts.iter().map(|p| idx[p]).collect();
    for &e in &ex {
        if profs[e].n_ff != Some(n_ff) {
            return Err("every expert must have the base's FFN width".into());
        }
    }
    let token_rows = if plan.router == RouterInit::Tokens {
        token_router_rows(&srcs[0], plan, base.n_embd, base.vocab)?
    } else {
        Vec::new()
    };
    let e = ex.len();
    let relabel_rope = base.arch == "qwen2";
    let n_head = base.n_head.unwrap_or(0);
    let n_head_kv = base.n_head_kv.unwrap_or(n_head);
    if relabel_rope && (n_head == 0 || n_head_kv == 0) {
        return Err("the base has no attention head counts".into());
    }
    let mut out: Vec<OutTensor> = Vec::new();
    for t in &srcs[0].tensors {
        let ffn = split_block_name(&t.name)
            .map(|(_, s)| {
                s.starts_with("ffn_gate.") || s.starts_with("ffn_up.") || s.starts_with("ffn_down.")
            })
            .unwrap_or(false);
        if ffn {
            if t.name.ends_with(".bias") {
                return Err("moe growth does not support FFN biases".into());
            }
            continue;
        }
        let data = match (relabel_rope, split_block_name(&t.name)) {
            (true, Some((_, suf))) if suf.starts_with("attn_q.") || suf.starts_with("attn_k.") => {
                let heads = if suf.starts_with("attn_q.") {
                    n_head
                } else {
                    n_head_kv
                };
                let rows = *t.ggml_dims.last().unwrap_or(&0);
                let rows = if t.ggml_dims.len() == 1 {
                    t.ggml_dims[0]
                } else {
                    rows
                };
                TData::Rows {
                    src: 0,
                    name: t.name.clone(),
                    order: rope_neox_to_norm_order(rows, heads)?,
                }
            }
            _ => TData::Copy {
                src: 0,
                name: t.name.clone(),
            },
        };
        out.push(OutTensor {
            name: t.name.clone(),
            dims: t.ggml_dims.clone(),
            ty: ty_of(t)?,
            data,
        });
    }
    for l in 0..base.n_layer {
        for &s in &ex {
            check_ffn(&srcs[s], &profs[s], l, true)?;
        }
        out.push(OutTensor {
            name: format!("blk.{l}.ffn_gate_inp.weight"),
            dims: vec![base.n_embd, e],
            ty: GgmlType::F32,
            data: TData::F32(router_weights(plan, l, base.n_embd, &token_rows)),
        });
        let [gate, up, down] = ffn_names(l);
        for (n, newn, dims) in [
            (
                gate,
                format!("blk.{l}.ffn_gate_exps.weight"),
                vec![base.n_embd, n_ff, e],
            ),
            (
                up,
                format!("blk.{l}.ffn_up_exps.weight"),
                vec![base.n_embd, n_ff, e],
            ),
            (
                down,
                format!("blk.{l}.ffn_down_exps.weight"),
                vec![n_ff, base.n_embd, e],
            ),
        ] {
            let ps: Vec<(usize, String, f32)> = ex.iter().map(|s| (*s, n.clone(), 1.0)).collect();
            let (ty, _) = concat_type(srcs, &ps, dims[0])?;
            out.push(OutTensor {
                name: newn,
                dims,
                ty,
                data: TData::Concat { parts: ps },
            });
        }
    }
    // Metadata: relabel `<arch>.*` keys to the target architecture.
    if target != base.arch {
        let old = format!("{}.", base.arch);
        let moved: Vec<(String, GgufValue)> = meta
            .iter()
            .filter(|(k, _)| k.starts_with(&old))
            .map(|(k, v)| (format!("{target}.{}", &k[old.len()..]), v.clone()))
            .collect();
        meta.retain(|k, _| !k.starts_with(&old));
        meta.extend(moved);
        meta.insert(
            "general.architecture".into(),
            GgufValue::String(target.into()),
        );
    }
    meta.insert(format!("{target}.expert_count"), GgufValue::U32(e as u32));
    meta.insert(
        format!("{target}.expert_used_count"),
        GgufValue::U32(plan.experts_per_token as u32),
    );
    if target == "qwen3moe" {
        meta.insert(
            format!("{target}.expert_feed_forward_length"),
            GgufValue::U32(n_ff as u32),
        );
    }
    Ok((out, target.to_string()))
}

/// Row order that turns a NEOX-rope projection (rotation pairs `i`,
/// `i + d/2` of each head) into an interleaved-rope one (pairs `2i`, `2i+1`),
/// the same permutation llama.cpp's converter applies to Llama Q/K weights.
/// `rows` = output rows of the projection, `heads` = its head count.
pub fn rope_neox_to_norm_order(rows: usize, heads: usize) -> NResult<Vec<usize>> {
    if heads == 0 || !rows.is_multiple_of(heads) || !(rows / heads).is_multiple_of(2) {
        return Err("attention rows do not split into even-sized heads".into());
    }
    let hd = rows / heads;
    let half = hd / 2;
    let mut order = Vec::with_capacity(rows);
    for h in 0..heads {
        for i in 0..half {
            for j in 0..2 {
                order.push(h * hd + j * half + i);
            }
        }
    }
    Ok(order)
}

// -----------------------------------------------------------------------------
// GGUF v3 writer (any GGML type, bytes supplied per tensor)
// -----------------------------------------------------------------------------

fn gguf_type(v: &GgufValue) -> u32 {
    match v {
        GgufValue::U8(_) => 0,
        GgufValue::I8(_) => 1,
        GgufValue::U16(_) => 2,
        GgufValue::I16(_) => 3,
        GgufValue::U32(_) => 4,
        GgufValue::I32(_) => 5,
        GgufValue::F32(_) => 6,
        GgufValue::Bool(_) => 7,
        GgufValue::String(_) => 8,
        GgufValue::Array(_) => 9,
        GgufValue::U64(_) => 10,
        GgufValue::I64(_) => 11,
        GgufValue::F64(_) => 12,
    }
}

fn put_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn put_value(buf: &mut Vec<u8>, v: &GgufValue) -> NResult<()> {
    match v {
        GgufValue::U8(x) => buf.push(*x),
        GgufValue::I8(x) => buf.push(*x as u8),
        GgufValue::U16(x) => buf.extend_from_slice(&x.to_le_bytes()),
        GgufValue::I16(x) => buf.extend_from_slice(&x.to_le_bytes()),
        GgufValue::U32(x) => buf.extend_from_slice(&x.to_le_bytes()),
        GgufValue::I32(x) => buf.extend_from_slice(&x.to_le_bytes()),
        GgufValue::F32(x) => buf.extend_from_slice(&x.to_le_bytes()),
        GgufValue::Bool(x) => buf.push(u8::from(*x)),
        GgufValue::String(s) => put_str(buf, s),
        GgufValue::U64(x) => buf.extend_from_slice(&x.to_le_bytes()),
        GgufValue::I64(x) => buf.extend_from_slice(&x.to_le_bytes()),
        GgufValue::F64(x) => buf.extend_from_slice(&x.to_le_bytes()),
        GgufValue::Array(items) => {
            let et = items.first().map(gguf_type).unwrap_or(0);
            if items.iter().any(|i| gguf_type(i) != et) {
                return Err("a GGUF metadata array mixes element types".into());
            }
            buf.extend_from_slice(&et.to_le_bytes());
            buf.extend_from_slice(&(items.len() as u64).to_le_bytes());
            for i in items {
                put_value(buf, i)?;
            }
        }
    }
    Ok(())
}

fn align_up(x: u64, a: u64) -> NResult<u64> {
    let r = x % a;
    if r == 0 {
        Ok(x)
    } else {
        x.checked_add(a - r)
            .ok_or_else(|| "output size overflows".to_string())
    }
}

/// Streams the GGUF to `<out>.part` and renames it into place. Returns
/// (sha256, total bytes).
/// Error text for a failed output write (DRV-15). The drive guard's free-space stop keeps its own fixed message
/// so the person knows to free space; any other I/O error stays the fixed "output write failed".
///
/// Security: neither message carries a path or OS detail (CWE-209). The guard's own text is three numbers: what is free,
/// what is still to write and the floor.
pub(crate) fn guarded_write_err(e: &dyn std::fmt::Display) -> String {
    if nexus_ollama::write_guard::is_disk_floor(e) {
        let text = e.to_string();
        let numbers = text
            .split_once("disk-floor: ")
            .and_then(|(_, t)| t.split(';').next())
            .unwrap_or_default();
        format!("disk-floor: the output drive reached its free-space floor ({numbers}); free space and run again")
    } else {
        "output write failed".to_string()
    }
}

fn write_gguf(
    out: &Path,
    meta: &Meta,
    tensors: &[OutTensor],
    alignment: u64,
    max_bytes: u64,
    srcs: &[GgufFile],
    counts: &mut Counts,
    size_gate: &dyn Fn(u64) -> NResult<()>,
    stop: &dyn Fn() -> Option<&'static str>,
) -> NResult<(String, u64)> {
    let mut header = Vec::new();
    header.extend_from_slice(b"GGUF");
    header.extend_from_slice(&3u32.to_le_bytes());
    header.extend_from_slice(&(tensors.len() as u64).to_le_bytes());
    header.extend_from_slice(&(meta.len() as u64).to_le_bytes());
    // `general.architecture` first, as llama.cpp's writer does (readers do not
    // require it, but it keeps headers easy to inspect).
    let mut keys: Vec<&String> = meta.keys().collect();
    keys.sort_by_key(|k| (k.as_str() != "general.architecture", (*k).clone()));
    for k in keys {
        let v = &meta[k];
        put_str(&mut header, k);
        header.extend_from_slice(&gguf_type(v).to_le_bytes());
        put_value(&mut header, v)?;
    }
    let mut offsets = Vec::with_capacity(tensors.len());
    let mut lens = Vec::with_capacity(tensors.len());
    let mut offset = 0u64;
    for t in tensors {
        put_str(&mut header, &t.name);
        header.extend_from_slice(&(t.dims.len() as u32).to_le_bytes());
        for d in &t.dims {
            header.extend_from_slice(&(*d as u64).to_le_bytes());
        }
        header.extend_from_slice(&t.ty.id().to_le_bytes());
        offset = align_up(offset, alignment)?;
        header.extend_from_slice(&offset.to_le_bytes());
        let len =
            t.ty.byte_size(elems(&t.dims)?)
                .map_err(|_| "a grown tensor is not a whole number of blocks".to_string())?
                as u64;
        offsets.push(offset);
        lens.push(len);
        offset = offset.checked_add(len).ok_or("output size overflows")?;
    }
    let data_start = align_up(header.len() as u64, alignment)?;
    let total = data_start
        .checked_add(offset)
        .ok_or("output size overflows")?;
    if total > max_bytes {
        return Err("output would exceed the disk cap".into());
    }
    // SECURITY: growth limits (storage cap, free-disk floor) see the exact
    // output size before the output file is created (CWE-400, fail closed).
    size_gate(total)?;
    header.resize(data_start as usize, 0);

    let part = PathBuf::from(format!("{}.part", out.display()));
    let result = (|| -> NResult<(String, u64)> {
        // SECURITY: create_new = O_EXCL; never reuse or follow an existing entry (CWE-59).
        let f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&part)
            .map_err(|_| "output could not be created".to_string())?;
        // DRV-15: the drive write guard of the current job (free-space floor, slowdown pause, automatic
        // throttle) when its caller entered one; a plain pass-through otherwise. It never changes the bytes.
        let dir = out
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        if let Some(g) = nexus_ollama::write_guard::current() {
            g.check_free(&dir, total)
                .map_err(|e| crate::grow_native::guarded_write_err(&e))?;
        }
        let mut f = std::io::BufWriter::with_capacity(
            8 << 20,
            nexus_ollama::write_guard::GuardedWrite::new(f, Some(&dir)),
        );
        let mut h = Sha256::new();
        f.write_all(&header)
            .map_err(|e| crate::grow_native::guarded_write_err(&e))?;
        h.update(&header);
        let mut pos = 0u64;
        for ((t, off), len) in tensors.iter().zip(&offsets).zip(&lens) {
            if let Some(cause) = stop() {
                return Err(cause.to_string());
            }
            if *off > pos {
                let pad = vec![0u8; (*off - pos) as usize];
                f.write_all(&pad)
                    .map_err(|e| crate::grow_native::guarded_write_err(&e))?;
                h.update(&pad);
                pos = *off;
            }
            let bytes = produce(srcs, t, counts)?;
            if bytes.len() as u64 != *len {
                return Err("internal: produced tensor size mismatch".into());
            }
            f.write_all(&bytes)
                .map_err(|e| crate::grow_native::guarded_write_err(&e))?;
            h.update(&bytes);
            pos += *len;
        }
        f.flush()
            .map_err(|e| crate::grow_native::guarded_write_err(&e))?;
        let inner = f
            .into_inner()
            .map_err(|e| crate::grow_native::guarded_write_err(&e))?
            .into_inner();
        inner
            .sync_all()
            .map_err(|e| crate::grow_native::guarded_write_err(&e))?;
        drop(inner);
        // SECURITY: never replace an existing file (a source model, or a file
        // another job wrote meanwhile): a hard link fails atomically when
        // `out` exists (CWE-367 / CWE-59). File systems without hard links
        // fall back to an existence check plus rename.
        match std::fs::hard_link(&part, out) {
            Ok(()) => {
                let _ = std::fs::remove_file(&part);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err("the output file already exists".into());
            }
            Err(_) => {
                if std::fs::symlink_metadata(out).is_ok() {
                    return Err("the output file already exists".into());
                }
                std::fs::rename(&part, out)
                    .map_err(|_| "output could not be finalised".to_string())?;
            }
        }
        Ok((format!("{:x}", h.finalize()), total))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    result
}

// -----------------------------------------------------------------------------
// Entry point
// -----------------------------------------------------------------------------

/// Runs one growth plan and writes `out` (a `.gguf`).
///
/// # Arguments
/// * `plan` - the plan; validated here.
/// * `out` - absolute output path; must not exist (`create_new`).
/// * `max_bytes` - disk cap for the output.
/// * `stop` - polled between tensors; `Some(cause)` aborts and removes the
///   partial output.
///
/// # Errors
/// Fixed, path-free strings (`CWE-209`).
///
/// # Security
/// Every input path is validated (`CWE-22`, `CWE-59`); sources must match the
/// base's architecture, width, heads, vocabulary and tokenizer (`CWE-20`);
/// output size is capped before writing (`CWE-400`).
pub fn run_grow(
    plan: &GrowPlan,
    out: &Path,
    max_bytes: u64,
    stop: &dyn Fn() -> Option<&'static str>,
) -> NResult<GrowReport> {
    run_grow_capped(plan, out, max_bytes, None, stop)
}

/// User growth limits applied by [`run_grow_capped`] (owner 2026-11-30).
pub struct GrowGate<'a> {
    /// The effective policy (parameter cap, storage cap, free-disk floor).
    pub limits: &'a crate::growth_limits::GrowthLimits,
    /// Bytes already used by the `.nxm` composite the output joins (0 when
    /// the output stands alone); counted against the storage cap.
    pub existing_bytes: u64,
}

/// [`run_grow`] with user growth limits.
///
/// The parameter cap is checked as soon as the output's tensor list is
/// planned; the storage cap and the free-disk floor are checked against the
/// exact output byte size before the output file is created; the floor is
/// then polled between tensors while writing (the caller's `stop` is still
/// honoured). Nothing is written when a cap would be crossed.
///
/// # Security
/// `CWE-400` / NIST SC-5: growth cannot pass a user ceiling or fill the
/// disk; `CWE-636`: unreadable free space with a floor set is a refusal.
pub fn run_grow_capped(
    plan: &GrowPlan,
    out: &Path,
    max_bytes: u64,
    gate: Option<&GrowGate<'_>>,
    stop: &dyn Fn() -> Option<&'static str>,
) -> NResult<GrowReport> {
    plan.validate().map_err(|e| e.to_string())?;
    if !out.is_absolute()
        || !out
            .to_string_lossy()
            .to_ascii_lowercase()
            .ends_with(".gguf")
    {
        return Err("the output must be an absolute .gguf path".into());
    }
    // SECURITY: refuse up front when the output exists (it may be a source).
    if std::fs::symlink_metadata(out).is_ok() {
        return Err("the output file already exists".into());
    }
    let paths = plan.model_paths();
    if paths.len() > MAX_GROW_SOURCES {
        return Err("a grow may read at most 64 distinct models".into());
    }
    let mut srcs = Vec::with_capacity(paths.len());
    let mut idx = BTreeMap::new();
    for (i, p) in paths.iter().enumerate() {
        let (pb, fam) = crate::fuse_native::validate_model_path(p)?;
        if fam != crate::fuse_native::Family::Gguf {
            return Err("growth reads GGUF models (convert safetensors to GGUF first)".into());
        }
        srcs.push(
            GgufFile::open(&pb).map_err(|_| "a source is not a valid GGUF model".to_string())?,
        );
        idx.insert(p.clone(), i);
    }
    let profs: Vec<Profile> = srcs.iter().map(profile).collect::<NResult<_>>()?;
    let need_same_layers = plan.method != GrowMethod::Depth;
    for p in &profs[1..] {
        check_compatible(&profs[0], p, need_same_layers)?;
    }
    if profs[0].expert_count != 0 {
        return Err("the base is already an MoE model; grow a dense base".into());
    }
    // Kinship: mixing weights of separately trained models gives garbage, so
    // refuse sources unrelated to the base unless the plan opts in (`CWE-20`:
    // validate that the inputs make sense together, not only their shapes).
    let mut kin = Vec::new();
    for (p, &i) in &idx {
        if i == 0 {
            continue;
        }
        let layers = profs[0].n_layer.min(profs[i].n_layer);
        let (cosine, tensors) = kinship(&srcs[0], &srcs[i], layers);
        // SECURITY: report the file name only, never the host path (CWE-200).
        let source = Path::new(p)
            .file_name()
            .map(|f| f.to_string_lossy().into_owned())
            .unwrap_or_default();
        if !plan.allow_unrelated && (tensors == 0 || cosine < KINSHIP_MIN) {
            return Err(format!(
                "a source is unrelated to the base (weight cosine {cosine:.2} over {tensors} tensors, need {KINSHIP_MIN}): grow only from fine-tunes of the same parent, or set allow_unrelated for an experiment"
            ));
        }
        kin.push(Kinship {
            source,
            cosine: (cosine * 10000.0).round() / 10000.0,
            tensors,
        });
    }

    let mut meta: Meta = srcs[0].metadata.clone();
    let mut arch = profs[0].arch.clone();
    let tensors = match plan.method {
        GrowMethod::Depth => plan_depth(plan, &srcs, &idx, &profs, &mut meta)?,
        GrowMethod::Widen => plan_widen(plan, &srcs, &idx, &profs, &mut meta)?,
        GrowMethod::Moe => {
            let (t, a) = plan_moe(plan, &srcs, &idx, &profs, &mut meta)?;
            arch = a;
            t
        }
    };
    let mut names = std::collections::HashSet::new();
    if !tensors.iter().all(|t| names.insert(t.name.clone())) {
        return Err("internal: duplicate output tensor".into());
    }

    // Function preservation: only when every grown part is a copy of the base.
    let all_base = match plan.method {
        GrowMethod::Depth => false,
        GrowMethod::Widen => {
            plan.ffn_sources.iter().all(|s| s.model == plan.base)
                && (plan.ffn_sources.iter().map(|s| s.weight).sum::<f64>() - 1.0).abs() < 1e-9
        }
        GrowMethod::Moe => plan.experts.iter().all(|e| *e == plan.base),
    };
    let output_parameters = tensors.iter().try_fold(0u64, |a, t| {
        elems(&t.dims).map(|n| a.saturating_add(n as u64))
    })?;
    // SECURITY: parameter cap before any byte is written (fail closed, CWE-400).
    if let Some(g) = gate {
        if let Some(max) = g.limits.max_parameters {
            if output_parameters > max {
                return Err(format!(
                    "growth refused: the grown model would have {:.2}B parameters, over the {:.2}B parameter cap",
                    output_parameters as f64 / 1e9,
                    max as f64 / 1e9
                ));
            }
        }
    }
    let n_layer = match plan.method {
        GrowMethod::Depth => plan.segments.iter().map(|s| s.to - s.from).sum(),
        _ => profs[0].n_layer,
    };
    let n_ff = match plan.method {
        GrowMethod::Widen => meta
            .get(&format!("{arch}.feed_forward_length"))
            .and_then(|v| v.as_usize())
            .unwrap_or(0),
        _ => profs[0].n_ff.unwrap_or(0),
    };

    let name = plan.name.clone().unwrap_or_else(|| {
        let b = srcs[0]
            .get_meta("general.name")
            .and_then(|v| v.as_str())
            .unwrap_or("model");
        format!("{b} grown ({})", plan.method.as_str())
    });
    meta.insert("general.name".into(), GgufValue::String(name));
    meta.insert(
        "nexus.grow.method".into(),
        GgufValue::String(plan.method.as_str().into()),
    );
    meta.insert(
        "nexus.grow.base_parameters".into(),
        GgufValue::U64(profs[0].parameters),
    );
    meta.insert(
        "nexus.grow.function_preserving".into(),
        GgufValue::Bool(all_base),
    );
    // The file type no longer describes a single quantisation once tensors of
    // several types are mixed; llama.cpp only uses it for display.
    meta.remove("general.file_type");

    let mut counts = Counts::default();
    let alignment = srcs[0].alignment.max(1) as u64;
    let probe_dir = crate::growth_limits::volume_probe_dir(out);
    let size_gate = |total: u64| -> NResult<()> {
        match gate {
            None => Ok(()),
            Some(g) => g.limits.check_planned(
                output_parameters,
                total,
                g.existing_bytes,
                crate::growth_limits::free_disk_bytes(&probe_dir),
            ),
        }
    };
    // DURING the write: keep the free-disk floor (another process may be
    // filling the same drive), then the caller's own stop.
    let watch = gate.map(|g| {
        crate::growth_limits::DiskWatch::new(probe_dir.clone(), g.limits.min_free_disk_bytes)
    });
    let stop_all = || -> Option<&'static str> {
        if let Some(w) = &watch {
            if let Some(c) = w.check() {
                return Some(c);
            }
        }
        stop()
    };
    let (sha, bytes) = write_gguf(
        out,
        &meta,
        &tensors,
        alignment,
        max_bytes,
        &srcs,
        &mut counts,
        &size_gate,
        &stop_all,
    )?;

    let mut notes = Vec::new();
    match plan.method {
        GrowMethod::Depth => notes.push(format!(
            "Stacked {n_layer} layers from {} segment(s). Depth up-scaled models need continued pre-training to recover quality (SOLAR used extra training after stacking).",
            plan.segments.len()
        )),
        GrowMethod::Widen if all_base => notes.push(
            "Net2Net widening: duplicated FFN neurons with weights summing to 1, so the output equals the base up to f16 rounding. The extra width is untrained capacity.".into(),
        ),
        GrowMethod::Widen => notes.push(
            "Each FFN is the weighted sum of its sources' FFNs; attention comes from the base only. Measure quality before use.".into(),
        ),
        GrowMethod::Moe if all_base => notes.push(
            "Sparse up-cycling: every expert is a copy of the base FFN and the router normalises its top-k weights, so the output equals the base. The new experts are untrained capacity: train (or fine-tune each expert) to make them differ.".into(),
        ),
        GrowMethod::Moe => notes.push(
            "Experts are the FFNs of different same-shape models with an initialised (untrained) router; attention and embeddings come from the base. Quality is usually below the best parent until the router is trained. Measure it.".into(),
        ),
    }
    if kin.iter().any(|k| k.cosine < KINSHIP_MIN) {
        notes.push("allow_unrelated was set and at least one source is unrelated to the base: expect an unusable model until it is trained.".into());
    }
    Ok(GrowReport {
        method: plan.method.as_str(),
        architecture: arch,
        base_parameters: profs[0].parameters,
        output_parameters,
        layers: n_layer,
        feed_forward_length: n_ff,
        experts: if plan.method == GrowMethod::Moe {
            plan.experts.len()
        } else {
            0
        },
        experts_per_token: if plan.method == GrowMethod::Moe {
            plan.experts_per_token
        } else {
            0
        },
        tensors: tensors.len(),
        passthrough_tensors: counts.passthrough,
        scaled_tensors: counts.scaled,
        reencoded_tensors: counts.reencoded,
        reencoded_detail: counts.reencoded_detail,
        function_preserving: all_base,
        sources: srcs.len(),
        output_sha256: sha,
        output_bytes: bytes,
        notes,
        kinship: kin,
    })
}

// -----------------------------------------------------------------------------
// Growth planner: which local models can grow together, and how big
// -----------------------------------------------------------------------------

/// One readable GGUF found by the scanner.
#[derive(Debug, Clone, Serialize)]
pub struct ScannedModel {
    pub path: String,
    /// Where it came from (`ollama:<ref>`, `lmstudio:<id>`, or empty for a
    /// file named on the command line).
    pub source: String,
    pub name: String,
    pub arch: String,
    pub layers: usize,
    pub embedding: usize,
    pub feed_forward: Option<usize>,
    pub parameters: u64,
    pub bytes: u64,
    pub experts: usize,
}

/// Models that can be grown together (same shape signature).
#[derive(Debug, Clone, Serialize)]
pub struct GrowGroup {
    /// `arch/layers/embedding/ffn/vocab/tokenizer-prefix`.
    pub signature: String,
    pub arch: String,
    pub moe_capable: bool,
    pub models: Vec<String>,
    /// Parameters of one dense model of the group.
    pub dense_parameters: u64,
    /// Parameters one extra expert adds (one model's FFN weights).
    pub per_expert_parameters: u64,
    /// Experts needed (repeats allowed) to reach the requested target, when
    /// the group is MoE-capable.
    pub experts_for_target: Option<usize>,
    /// Approximate output size for that many experts, from the source's
    /// average bytes per parameter.
    pub approx_bytes_for_target: Option<u64>,
    /// False when even 256 experts stay below the target.
    pub target_reachable: Option<bool>,
}

/// Groups readable dense GGUF models by growth compatibility and computes how
/// many experts reach `target_params` (0 = no target).
pub fn plan_groups(
    files: &[PathBuf],
    target_params: u64,
) -> (Vec<ScannedModel>, Vec<GrowGroup>, Vec<(String, String)>) {
    let mut models = Vec::new();
    let mut groups: BTreeMap<String, GrowGroup> = BTreeMap::new();
    // Files that could not be read are reported, never dropped silently
    // (owner PC run 2026-11-29: MXFP4 and split GGUF files vanished).
    let mut skipped: Vec<(String, String)> = Vec::new();
    for f in files {
        let shown = f.to_string_lossy().into_owned();
        let Ok((pb, crate::fuse_native::Family::Gguf)) =
            crate::fuse_native::validate_model_path(&f.to_string_lossy())
        else {
            skipped.push((shown, "not a regular GGUF file".into()));
            continue;
        };
        let g = match GgufFile::open(&pb) {
            Ok(g) => g,
            Err(e) => {
                let why = e.to_string();
                let why = if why.contains("type id") || why.contains("ggml type") {
                    "uses a tensor type this reader does not know (for example MXFP4)".to_string()
                } else if why.contains("exceeds file size") {
                    "incomplete or one part of a split GGUF (split files are not read)".to_string()
                } else {
                    "not a readable GGUF file".to_string()
                };
                skipped.push((shown, why));
                continue;
            }
        };
        let p = match profile(&g) {
            Ok(p) => p,
            Err(e) => {
                skipped.push((shown, e));
                continue;
            }
        };
        let name = g
            .get_meta("general.name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_control())
            .take(96)
            .collect::<String>();
        let bytes = g.file_size;
        models.push(ScannedModel {
            path: pb.to_string_lossy().into_owned(),
            source: String::new(),
            name,
            arch: p.arch.clone(),
            layers: p.n_layer,
            embedding: p.n_embd,
            feed_forward: p.n_ff,
            parameters: p.parameters,
            bytes,
            experts: p.expert_count,
        });
        if p.expert_count != 0 {
            continue;
        }
        let sig = format!(
            "{}/{}/{}/{}/{}/{}",
            p.arch,
            p.n_layer,
            p.n_embd,
            p.n_ff
                .map(|n| n.to_string())
                .unwrap_or_else(|| "var".into()),
            p.vocab,
            &p.tokenizer_digest[..12]
        );
        let ffn: u64 = g
            .tensors
            .iter()
            .filter(|t| {
                split_block_name(&t.name)
                    .map(|(_, s)| {
                        s.starts_with("ffn_gate.weight")
                            || s.starts_with("ffn_up.weight")
                            || s.starts_with("ffn_down.weight")
                    })
                    .unwrap_or(false)
            })
            .map(|t| t.num_elements as u64)
            .sum();
        let gated = g.tensor_info("blk.0.ffn_gate.weight").is_some();
        let e = groups.entry(sig.clone()).or_insert_with(|| GrowGroup {
            signature: sig,
            arch: p.arch.clone(),
            moe_capable: moe_target(&p.arch).is_some() && gated && p.n_ff.is_some(),
            models: Vec::new(),
            dense_parameters: p.parameters,
            per_expert_parameters: ffn,
            experts_for_target: None,
            approx_bytes_for_target: None,
            target_reachable: None,
        });
        e.models.push(pb.to_string_lossy().into_owned());
        if target_params > 0 && e.moe_capable && ffn > 0 {
            let shared = p.parameters.saturating_sub(ffn);
            let raw = target_params.saturating_sub(shared).div_ceil(ffn);
            e.target_reachable = Some(raw <= MAX_EXPERTS as u64);
            let need = raw.clamp(2, MAX_EXPERTS as u64) as usize;
            e.experts_for_target = Some(need);
            let bpp = bytes as f64 / p.parameters.max(1) as f64;
            e.approx_bytes_for_target = Some(((shared + ffn * need as u64) as f64 * bpp) as u64);
        }
    }
    (models, groups.into_values().collect(), skipped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_ollama::quant::ALL_TYPES;

    #[test]
    fn block_names_split() {
        assert_eq!(
            split_block_name("blk.12.ffn_up.weight"),
            Some((12, "ffn_up.weight"))
        );
        assert_eq!(split_block_name("token_embd.weight"), None);
        assert_eq!(split_block_name("blk.x.ffn_up.weight"), None);
    }

    /// Scaling the block scale fields must equal scaling the dequantised
    /// values, for every type the scaler claims to support. A wrong field
    /// offset would make this fail.
    #[test]
    fn block_scaling_matches_dequantised_scaling() {
        let mut rng = SplitMix(11);
        for ty in ALL_TYPES {
            let Some(fields) = block_scale_fields(ty) else {
                continue;
            };
            if !ty.can_dequantize() {
                continue;
            }
            let (be, bb) = ty.block();
            let nblk = 4;
            let mut data: Vec<u8> = (0..bb * nblk).map(|_| rng.next() as u8).collect();
            for blk in data.chunks_exact_mut(bb) {
                for &o in fields {
                    let v = 0.01 + 0.02 * rng.unit() as f32;
                    blk[o..o + 2].copy_from_slice(&f32_to_f16(v).to_le_bytes());
                }
            }
            let before = dequantize(ty, &data, be * nblk).unwrap();
            let mut scaled = data.clone();
            assert!(scale_in_place(ty, &mut scaled, 0.5));
            let after = dequantize(ty, &scaled, be * nblk).unwrap();
            for (a, b) in after.iter().zip(&before) {
                assert!(
                    (a - 0.5 * b).abs() <= 1e-3 * b.abs().max(1e-3),
                    "{ty:?}: {a} vs {}",
                    0.5 * b
                );
            }
        }
    }

    #[test]
    fn float_scaling() {
        let mut b: Vec<u8> = [1.0f32, -2.0]
            .iter()
            .flat_map(|x| x.to_le_bytes())
            .collect();
        assert!(scale_in_place(GgmlType::F32, &mut b, 0.25));
        assert_eq!(f32::from_le_bytes(b[0..4].try_into().unwrap()), 0.25);
        let mut h: Vec<u8> = [f32_to_f16(1.0), f32_to_f16(-2.0)]
            .iter()
            .flat_map(|x| x.to_le_bytes())
            .collect();
        assert!(scale_in_place(GgmlType::F16, &mut h, 0.5));
        assert_eq!(f16_to_f32(u16::from_le_bytes([h[2], h[3]])), -1.0);
    }

    fn base_plan(m: GrowMethod) -> GrowPlan {
        GrowPlan {
            method: m,
            base: "/m/a.gguf".into(),
            segments: vec![],
            ffn_sources: vec![],
            experts: vec![],
            experts_per_token: 2,
            router: RouterInit::Random,
            router_tokens: vec![],
            seed: 1,
            name: None,
            allow_unrelated: false,
        }
    }

    #[test]
    fn plans_are_range_checked() {
        let mut p = base_plan(GrowMethod::Depth);
        assert!(p.validate().is_err());
        p.segments = vec![Segment {
            model: "/m/a.gguf".into(),
            from: 3,
            to: 3,
        }];
        assert!(p.validate().is_err());
        p.segments[0].to = 8;
        assert!(p.validate().is_ok());
        p.segments = vec![Segment {
            model: "/m/a.gguf".into(),
            from: 0,
            to: 2000,
        }];
        assert!(p.validate().is_err());

        let mut w = base_plan(GrowMethod::Widen);
        w.ffn_sources = vec![FfnSource {
            model: "/m/a.gguf".into(),
            weight: 0.5,
        }];
        assert!(w.validate().is_err());
        w.ffn_sources.push(FfnSource {
            model: "/m/b.gguf".into(),
            weight: f64::NAN,
        });
        assert!(w.validate().is_err());
        w.ffn_sources[1].weight = 0.5;
        assert!(w.validate().is_ok());

        let mut m = base_plan(GrowMethod::Moe);
        m.experts = vec!["/m/a.gguf".into(); 4];
        assert!(m.validate().is_ok());
        m.experts_per_token = 5;
        assert!(m.validate().is_err());
        m.experts_per_token = 2;
        m.router = RouterInit::Tokens;
        assert!(m.validate().is_err());
        m.router_tokens = vec![vec![1]; 4];
        assert!(m.validate().is_ok());
        m.experts = vec!["/m/a.gguf".into(); 300];
        assert!(m.validate().is_err());
    }

    #[test]
    fn model_paths_dedupe() {
        let mut m = base_plan(GrowMethod::Moe);
        m.experts = vec!["/m/a.gguf".into(), "/m/b.gguf".into(), "/m/b.gguf".into()];
        assert_eq!(
            m.model_paths(),
            vec!["/m/a.gguf".to_string(), "/m/b.gguf".to_string()]
        );
    }

    #[test]
    fn rope_order_is_a_permutation_pairing_halves() {
        let o = rope_neox_to_norm_order(8, 2).unwrap();
        assert_eq!(o, vec![0, 2, 1, 3, 4, 6, 5, 7]);
        let mut s = rope_neox_to_norm_order(64, 4).unwrap();
        s.sort();
        assert_eq!(s, (0..64).collect::<Vec<_>>());
        assert!(rope_neox_to_norm_order(6, 4).is_err());
    }

    #[test]
    fn router_is_deterministic() {
        let mut m = base_plan(GrowMethod::Moe);
        m.experts = vec!["/m/a.gguf".into(); 3];
        let a = router_weights(&m, 4, 8, &[]);
        let b = router_weights(&m, 4, 8, &[]);
        assert_eq!(a, b);
        assert_eq!(a.len(), 24);
        assert_ne!(a, router_weights(&m, 5, 8, &[]));
    }
}
