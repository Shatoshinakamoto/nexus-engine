// =============================================================================
// File: crates/nexus-ollama/src/encoder.rs
// Purpose: BERT-family text encoders (plan stage NRT-2b): reads the geometry of
//          a llama.cpp `bert` or `nomic-bert` GGUF embedding model, checks every
//          tensor name and shape, and describes the model in the manifest as an
//          `EncoderSpec` (no decoder layers). The runtime runs these models on
//          their own bidirectional, post-LayerNorm graph
//          (`crates/nexus-runtime/src/encoder_bert.rs`).
// Inputs:  A parsed GGUF file (untrusted: every number comes from the file).
// Outputs: `EncoderSpec`, the expected tensor list, and an `ArchitectureConfig`.
// Trust boundary: the model file is untrusted until every tensor has been
//          matched against `expected_encoder_tensors`.
// Security controls:
//   - CWE-20 / CWE-754 / NIST SI-10: allow-listed families, bounded geometry,
//     every tensor matched by name and shape; unknown tensors (for example a
//     reranker head or ALiBi slopes) are refused instead of ignored.
//   - CWE-400 / NIST SC-5: layer count, width, heads and positions are capped so
//     a crafted header cannot make the runtime allocate without bound.
//   - CWE-209: errors name tensors and families only, never paths.
// Dependencies: none beyond this crate.
// Reference semantics: Hugging Face `BertModel` and `NomicBertModel` and
//          llama.cpp `LLM_ARCH_BERT` / `LLM_ARCH_NOMIC_BERT`, read as
//          specifications only.
// =============================================================================

use crate::arch::{gguf_embedding_spec, ArchVariant, ArchitectureConfig, EmbeddingSpec, LayerDescriptor, ModelArchitectureKind};
use crate::error::{Error, Result};
use crate::gguf::GgufFile;
use serde::{Deserialize, Serialize};

/// Encoder families that run natively (NRT-2b).
pub const SUPPORTED_ENCODER_FAMILIES: &[&str] = &["bert", "nomic-bert"];

/// Geometry of a BERT-family encoder, stored in the manifest as `architecture.variant.encoder`.
///
/// Two families are defined:
/// - `bert`: learned absolute positions (`position_embd`), separate Q/K/V with biases, GELU (erf) MLP with biases.
/// - `nomic-bert`: rotary positions (NeoX halves, `rope_theta`), fused `attn_qkv`, SwiGLU MLP
///   (`silu(ffn_gate) * ffn_up`).
///
/// Both are post-LayerNorm: `x = LN(x + attn(x))`, `x = LN(x + mlp(x))`, with an embedding LayerNorm first.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EncoderSpec {
    /// `"bert"` or `"nomic-bert"`.
    pub family: String,
    /// Transformer blocks.
    pub layers: usize,
    /// Model width.
    pub hidden: usize,
    /// Attention heads (`hidden % heads == 0`).
    pub heads: usize,
    /// MLP width.
    pub ff: usize,
    /// LayerNorm epsilon.
    pub eps: f32,
    /// Rows of the learned position table (`bert`), 0 for rotary models.
    pub positions: usize,
    /// RoPE base for rotary models (`nomic-bert`), `None` for learned positions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rope_theta: Option<f32>,
    /// Rows of `token_types.weight` (segment embeddings); row 0 is added to every token. 0 when the file has none.
    pub token_types: usize,
}

/// Largest geometry accepted (well above BERT-large and nomic-embed; CWE-400).
const MAX_LAYERS: usize = 48;
const MAX_HIDDEN: usize = 4096;
const MAX_FF: usize = 16_384;
const MAX_POSITIONS: usize = 8192;
const MAX_TOKEN_TYPES: usize = 16;

impl EncoderSpec {
    /// Width of one attention head.
    pub fn head_dim(&self) -> usize {
        self.hidden / self.heads.max(1)
    }

    /// True for SwiGLU + RoPE + fused QKV (`nomic-bert`).
    pub fn is_nomic(&self) -> bool {
        self.family == "nomic-bert"
    }

    /// Checks the family and geometry against fixed bounds.
    ///
    /// # Security
    /// Called at conversion and again when the runtime builds the encoder, so a hand-edited manifest fails closed
    /// (CWE-20, CWE-400, CWE-754).
    pub fn validate(&self, vocab: usize) -> Result<()> {
        let bad = |why: &str| Err(Error::Format(format!("encoder geometry: {why}")));
        if !SUPPORTED_ENCODER_FAMILIES.contains(&self.family.as_str()) {
            return bad("family is not supported");
        }
        if self.layers == 0 || self.layers > MAX_LAYERS {
            return bad("layer count out of range");
        }
        if self.hidden == 0 || self.hidden > MAX_HIDDEN || self.heads == 0 || self.hidden % self.heads != 0 {
            return bad("width or head count out of range");
        }
        if self.ff == 0 || self.ff > MAX_FF {
            return bad("MLP width out of range");
        }
        if !self.eps.is_finite() || self.eps <= 0.0 || self.eps > 1e-2 {
            return bad("LayerNorm epsilon out of range");
        }
        if self.token_types > MAX_TOKEN_TYPES || vocab == 0 {
            return bad("token type count or vocabulary out of range");
        }
        match (self.is_nomic(), self.rope_theta) {
            (true, Some(t)) if t.is_finite() && t > 0.0 && self.positions == 0 && self.head_dim() % 2 == 0 => Ok(()),
            (false, None) if self.positions > 0 && self.positions <= MAX_POSITIONS => Ok(()),
            _ => bad("position scheme does not match the family"),
        }
    }
}

/// Every tensor an encoder of `spec` may carry: `(name, shape, required)`.
///
/// Biases of the `nomic-bert` linear layers are optional (v1.5 has none); `bert` requires them, as Hugging Face
/// `BertModel` always has them.
pub fn expected_encoder_tensors(spec: &EncoderSpec, vocab: usize) -> Vec<(String, Vec<usize>, bool)> {
    let (h, f) = (spec.hidden, spec.ff);
    let bert = !spec.is_nomic();
    let mut out = vec![
        ("token_embd.weight".to_string(), vec![vocab, h], true),
        ("token_embd_norm.weight".to_string(), vec![h], true),
        ("token_embd_norm.bias".to_string(), vec![h], true),
    ];
    if spec.token_types > 0 {
        out.push(("token_types.weight".to_string(), vec![spec.token_types, h], true));
    }
    if bert {
        out.push(("position_embd.weight".to_string(), vec![spec.positions, h], true));
    }
    for i in 0..spec.layers {
        let mut t = |s: &str, shape: Vec<usize>, req: bool| out.push((format!("blk.{i}.{s}"), shape, req));
        if bert {
            for p in ["attn_q", "attn_k", "attn_v"] {
                t(&format!("{p}.weight"), vec![h, h], true);
                t(&format!("{p}.bias"), vec![h], true);
            }
        } else {
            t("attn_qkv.weight", vec![3 * h, h], true);
            t("attn_qkv.bias", vec![3 * h], false);
            t("ffn_gate.weight", vec![f, h], true);
            t("ffn_gate.bias", vec![f], false);
        }
        t("attn_output.weight", vec![h, h], true);
        t("attn_output.bias", vec![h], bert);
        t("attn_output_norm.weight", vec![h], true);
        t("attn_output_norm.bias", vec![h], true);
        t("ffn_up.weight", vec![f, h], true);
        t("ffn_up.bias", vec![f], bert);
        t("ffn_down.weight", vec![h, f], true);
        t("ffn_down.bias", vec![h], bert);
        t("layer_output_norm.weight", vec![h], true);
        t("layer_output_norm.bias", vec![h], true);
    }
    out
}

/// Reads the [`EncoderSpec`] of a `bert` / `nomic-bert` GGUF and checks every tensor against it.
///
/// Returns `Ok(None)` for any other family.
///
/// # Errors
/// Missing metadata, geometry outside bounds, a missing or misshapen tensor, or a tensor the graph does not run
/// (fail closed, CWE-754).
pub fn encoder_spec_from_gguf(gguf: &GgufFile) -> Result<Option<EncoderSpec>> {
    let family = gguf.architecture().unwrap_or("").to_lowercase();
    if !SUPPORTED_ENCODER_FAMILIES.contains(&family.as_str()) {
        return Ok(None);
    }
    let meta = |suffix: &str| gguf.get_meta(&format!("{family}.{suffix}"));
    let need = |suffix: &str| -> Result<usize> {
        meta(suffix)
            .and_then(|v| v.as_usize())
            .ok_or_else(|| Error::Format(format!("encoder '{family}' metadata '{suffix}' is missing")))
    };
    let shape_of = |name: &str| gguf.tensors.iter().find(|t| t.name == name).map(|t| t.row_major_shape.clone());
    let hidden = need("embedding_length")?;
    let token_types = match shape_of("token_types.weight") {
        Some(s) if s.len() == 2 => s[0],
        Some(_) => return Err(Error::Format("encoder 'token_types.weight' must be 2D".into())),
        None => 0,
    };
    let positions = if family == "bert" {
        match shape_of("position_embd.weight") {
            Some(s) if s.len() == 2 => s[0],
            _ => return Err(Error::Format("encoder 'position_embd.weight' is missing or not 2D".into())),
        }
    } else {
        0
    };
    let spec = EncoderSpec {
        family: family.clone(),
        layers: need("block_count")?,
        hidden,
        heads: need("attention.head_count")?,
        ff: need("feed_forward_length")?,
        eps: meta("attention.layer_norm_epsilon").and_then(|v| v.as_f32()).unwrap_or(1e-12),
        positions,
        rope_theta: (family == "nomic-bert").then(|| meta("rope.freq_base").and_then(|v| v.as_f32()).unwrap_or(1000.0)),
        token_types,
    };
    let vocab = match shape_of("token_embd.weight") {
        Some(s) if s.len() == 2 && s[1] == hidden => s[0],
        _ => return Err(Error::Format("encoder 'token_embd.weight' is missing or has the wrong width".into())),
    };
    spec.validate(vocab)?;
    // SECURITY: every tensor in the file must be one the encoder graph runs, with the exact shape; a required one
    // must be present (CWE-20, CWE-754). Unknown tensors (reranker heads, ALiBi, MoE experts) are refused by name.
    let expected = expected_encoder_tensors(&spec, vocab);
    for t in &gguf.tensors {
        match expected.iter().find(|(n, _, _)| *n == t.name) {
            Some((_, shape, _)) if *shape == t.row_major_shape => {}
            Some((_, shape, _)) => {
                return Err(Error::Format(format!(
                    "encoder tensor '{}' has shape {:?}, expected {shape:?}",
                    t.name, t.row_major_shape
                )))
            }
            None => {
                return Err(Error::Unsupported(format!(
                    "'{family}' embedding model: tensor '{}' is not part of the supported encoder graph",
                    t.name
                )))
            }
        }
    }
    for (name, _, required) in &expected {
        if *required && shape_of(name).is_none() {
            return Err(Error::Format(format!("encoder tensor '{name}' is missing")));
        }
    }
    Ok(Some(spec))
}

/// Builds the manifest description of an encoder GGUF: an [`ArchitectureConfig`] with no decoder layers, the
/// [`EncoderSpec`] and the pooling [`EmbeddingSpec`] (bidirectional, `[CLS] text [SEP]`). `Ok(None)` for any other
/// family.
///
/// # Errors
/// As [`encoder_spec_from_gguf`]; a pooling type other than mean or CLS (CWE-754).
pub fn classify_encoder_gguf(gguf: &GgufFile) -> Result<Option<(ArchitectureConfig, Vec<LayerDescriptor>)>> {
    let Some(spec) = encoder_spec_from_gguf(gguf)? else { return Ok(None) };
    let vocab = gguf
        .tensors
        .iter()
        .find(|t| t.name == "token_embd.weight")
        .map(|t| t.row_major_shape[0])
        .unwrap_or(0);
    let ctx = gguf
        .get_meta(&format!("{}.context_length", spec.family))
        .and_then(|v| v.as_usize())
        .unwrap_or(512);
    let max_ctx = if spec.positions > 0 { ctx.min(spec.positions) } else { ctx }.clamp(2, MAX_POSITIONS);
    let mut embedding: EmbeddingSpec = gguf_embedding_spec(gguf, &spec.family, spec.hidden, max_ctx)?
        .ok_or_else(|| Error::Format("encoder declares no pooling type".into()))?;
    if !matches!(embedding.pooling.as_str(), "mean" | "cls") {
        return Err(Error::Unsupported(format!("encoder pooling '{}' is not supported (mean, cls are)", embedding.pooling)));
    }
    // A BERT encoder attends both ways and reads `[CLS] text [SEP]` (the tokenizer's BOS and EOS).
    embedding.causal = false;
    embedding.add_bos = true;
    embedding.add_eos = true;
    embedding.max_tokens = max_ctx;
    if !embedding.dense.is_empty() {
        return Err(Error::Unsupported("encoder projection layers ('dense.*') are not supported".into()));
    }
    let config = ArchitectureConfig {
        kind: ModelArchitectureKind::DenseTransformer,
        family: spec.family.clone(),
        vocab_size: vocab,
        hidden_size: spec.hidden,
        // The decoder graph never runs: the encoder has its own (see `EncoderSpec`).
        num_layers: 0,
        num_attention_heads: 0,
        num_kv_heads: 0,
        head_dim: 0,
        intermediate_size: spec.ff,
        max_seq_len: max_ctx,
        rms_norm_eps: spec.eps,
        rope_theta: spec.rope_theta.unwrap_or(10_000.0),
        rope_interleaved: false,
        tie_word_embeddings: false,
        num_experts: None,
        num_experts_per_tok: None,
        ssm_d_inner: None,
        ssm_d_conv: None,
        ssm_d_state: None,
        ssm_dt_rank: None,
        variant: ArchVariant { encoder: Some(spec), embedding: Some(embedding), ..ArchVariant::default() },
    };
    Ok(Some((config, Vec::new())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nomic() -> EncoderSpec {
        EncoderSpec {
            family: "nomic-bert".into(),
            layers: 12,
            hidden: 768,
            heads: 12,
            ff: 3072,
            eps: 1e-12,
            positions: 0,
            rope_theta: Some(1000.0),
            token_types: 2,
        }
    }

    #[test]
    fn geometry_bounds_fail_closed() {
        assert!(nomic().validate(30522).is_ok());
        let mut s = nomic();
        s.layers = 1000;
        assert!(s.validate(30522).is_err());
        let mut s = nomic();
        s.heads = 7;
        assert!(s.validate(30522).is_err());
        let mut s = nomic();
        s.family = "jina-bert-v2".into();
        assert!(s.validate(30522).is_err());
        // A learned-position family without a position table, and a rotary one with a NaN base, are refused.
        let mut s = nomic();
        s.family = "bert".into();
        assert!(s.validate(30522).is_err());
        let mut s = nomic();
        s.rope_theta = Some(f32::NAN);
        assert!(s.validate(30522).is_err());
    }

    #[test]
    fn expected_tensors_cover_both_families() {
        let n = expected_encoder_tensors(&nomic(), 30522);
        assert!(n.iter().any(|(t, s, r)| t == "blk.11.attn_qkv.weight" && *s == vec![2304, 768] && *r));
        assert!(n.iter().any(|(t, _, r)| t == "blk.0.ffn_up.bias" && !*r));
        assert!(!n.iter().any(|(t, _, _)| t == "position_embd.weight"));
        let mut b = nomic();
        b.family = "bert".into();
        b.rope_theta = None;
        b.positions = 512;
        let e = expected_encoder_tensors(&b, 30522);
        assert!(e.iter().any(|(t, s, r)| t == "position_embd.weight" && *s == vec![512, 768] && *r));
        assert!(e.iter().any(|(t, _, r)| t == "blk.3.attn_k.bias" && *r));
        assert!(!e.iter().any(|(t, _, _)| t.contains("ffn_gate")));
    }
}
