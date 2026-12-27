// =============================================================================
// File: crates/nexus-ollama/src/encoder.rs
// Purpose: BERT-family text encoders (plan stage NRT-2b): reads the geometry of
//          a llama.cpp GGUF embedding or reranker model of the families `bert`,
//          `nomic-bert`, `nomic-bert-moe`, `jina-bert-v2` and `modern-bert`,
//          checks every tensor name and shape, and describes the model in the
//          manifest as an `EncoderSpec` (no decoder layers). A reranker also has
//          a classification head (`RankHead`). The runtime runs these models on
//          their own bidirectional graph
//          (`crates/nexus-runtime/src/encoder_bert.rs`); `modern-bert` normalises
//          before each sub-layer, the other families after it.
// Inputs:  A parsed GGUF file (untrusted: every number comes from the file).
// Outputs: `EncoderSpec`, the expected tensor list, and an `ArchitectureConfig`.
// Trust boundary: the model file is untrusted until every tensor has been
//          matched against `expected_encoder_tensors`.
// Security controls:
//   - CWE-20 / CWE-754 / NIST SI-10: allow-listed families, bounded geometry,
//     every tensor matched by name and shape; unknown tensors (for example QK
//     norms, or MoE experts in a family without them) and an incomplete or
//     malformed reranker head are refused instead of ignored.
//   - CWE-400 / NIST SC-5: layer count, width, heads and positions are capped so
//     a crafted header cannot make the runtime allocate without bound.
//   - CWE-209: errors name tensors and families only, never paths.
// Dependencies: none beyond this crate.
// Reference semantics: Hugging Face `BertModel`, `NomicBertModel`, `JinaBertModel`
//          and `ModernBertModel` with their `ForSequenceClassification` heads, and
//          the llama.cpp architectures of the same families, read as
//          specifications only.
// =============================================================================

use crate::arch::{
    gguf_embedding_spec, ArchVariant, ArchitectureConfig, EmbeddingSpec, LayerDescriptor,
    ModelArchitectureKind,
};
use crate::error::{Error, Result};
use crate::gguf::GgufFile;
use serde::{Deserialize, Serialize};

/// Encoder families that run natively (NRT-2b; `jina-bert-v2` and `modern-bert` added for PRC-14, `nomic-bert-moe` for PRC-14b).
pub const SUPPORTED_ENCODER_FAMILIES: &[&str] = &[
    "bert",
    "nomic-bert",
    "nomic-bert-moe",
    "jina-bert-v2",
    "modern-bert",
];

/// Activations accepted for a cross-encoder classification head (llama.cpp `classifier.activation`; default tanh).
pub const RANK_HEAD_ACTIVATIONS: &[&str] = &["tanh", "gelu", "silu", "identity"];

/// The classification head of a cross-encoder reranker (PRC-14): `pool -> [cls (+bias) -> act -> cls.norm] ->
/// [cls.output (+bias)]`, as llama.cpp `LLAMA_POOLING_TYPE_RANK` and Hugging Face `*ForSequenceClassification`.
///
/// The pair input is `BOS query SEP [SEP] document EOS`: `double_sep` for RoBERTa-style tokenizers, token type 1 on
/// the document half (`type_b`) for BERT-style ones.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RankHead {
    /// `"cls"` (first token) or `"mean"` (ModernBERT `classifier_pooling = mean`).
    pub pool: String,
    /// Rows of `cls.weight` (the pooler / dense layer); its input width is the model width.
    pub dense_rows: usize,
    /// Activation after `cls` (one of [`RANK_HEAD_ACTIVATIONS`]).
    pub act: String,
    /// `cls.norm` LayerNorm after the activation (ModernBERT head norm).
    pub norm: bool,
    /// Output labels (rows of `cls.output.weight`, or of `cls.weight` when there is no `cls.output`).
    pub labels: usize,
    /// Whether `cls.output.*` exists (a two-layer head).
    pub has_output: bool,
    /// `</s></s>` between query and document (RoBERTa / Jina tokenizers).
    pub double_sep: bool,
    /// Document tokens get token type 1 (BERT `token_type_ids`).
    pub type_b: bool,
}

/// Geometry of a BERT-family encoder, stored in the manifest as `architecture.variant.encoder`.
///
/// The families of [`SUPPORTED_ENCODER_FAMILIES`]:
/// - `bert`: learned absolute positions (`position_embd`), separate Q/K/V with biases, GELU (erf) MLP with biases.
/// - `nomic-bert`: rotary positions (NeoX halves, `rope_theta`), fused `attn_qkv`, SwiGLU MLP
///   (`silu(ffn_gate) * ffn_up`).
/// - `nomic-bert-moe`: as `nomic-bert`, with a mixture of experts in place of the MLP on every
///   `moe_every_n_layers`-th layer.
/// - `jina-bert-v2`: ALiBi (no position table and no rotation), separate Q/K/V with biases, GeGLU MLP.
/// - `modern-bert`: rotary positions, fused `attn_qkv`, sliding-window and global layers in turn, GLU MLP (`glu_act`).
///
/// `modern-bert` is pre-LayerNorm: `x = x + attn(LN(x))`, `x = x + mlp(LN(x))`, with a LayerNorm at the end. The others
/// are post-LayerNorm: `x = LN(x + attn(x))`, `x = LN(x + mlp(x))`. All start with an embedding LayerNorm.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EncoderSpec {
    /// One of [`SUPPORTED_ENCODER_FAMILIES`].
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
    /// Rows of the learned position table (`bert`), 0 for rotary and ALiBi models.
    pub positions: usize,
    /// RoPE base for rotary models (`nomic-bert`, `nomic-bert-moe`, `modern-bert`), `None` for `bert` and
    /// `jina-bert-v2`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rope_theta: Option<f32>,
    /// Rows of `token_types.weight` (segment embeddings); row 0 is added to every token. 0 when the file has none.
    pub token_types: usize,
    /// Cross-encoder classification head (PRC-14); `None` for embedding models.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rank_head: Option<RankHead>,
    /// RoPE base of the sliding-window layers (`modern-bert`: 10,000; global layers use `rope_theta`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rope_theta_local: Option<f32>,
    /// Symmetric sliding window in tokens (`modern-bert`: 128, a token sees `|i - j| <= window / 2`); 0 = none.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub sliding_window: usize,
    /// Every `swa_pattern`-th layer (layer index `% swa_pattern == 0`) is global; the rest are windowed.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub swa_pattern: usize,
    /// GLU activation of `modern-bert` (`"gelu"` = GeGLU with erf GELU, `"silu"` = SwiGLU); empty for others.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub glu_act: String,
    /// Number of MoE experts (`nomic-bert-moe`); 0 for dense encoders.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub expert_count: usize,
    /// Active MoE experts per token (`nomic-bert-moe`); 0 for dense encoders.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub expert_used_count: usize,
    /// MoE layer cadence (`nomic-bert-moe`: layer `i` is MoE when `i % moe_every_n_layers == moe_every_n_layers - 1`).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub moe_every_n_layers: usize,
    /// Per-expert FFN width (`nomic-bert-moe`); 0 for dense encoders.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub expert_ff: usize,
}

fn is_zero(v: &usize) -> bool {
    *v == 0
}

/// Largest geometry accepted (well above BERT-large and nomic-embed; CWE-400).
const MAX_LAYERS: usize = 48;
const MAX_HIDDEN: usize = 4096;
const MAX_FF: usize = 16_384;
const MAX_POSITIONS: usize = 8192;
const MAX_TOKEN_TYPES: usize = 16;
const MAX_EXPERTS: usize = 256;
/// Most output labels a classification head may have (rerankers have 1).
const MAX_LABELS: usize = 64;

impl EncoderSpec {
    /// Width of one attention head.
    pub fn head_dim(&self) -> usize {
        self.hidden / self.heads.max(1)
    }

    /// True for SwiGLU + RoPE + fused QKV (`nomic-bert` and `nomic-bert-moe`).
    pub fn is_nomic(&self) -> bool {
        matches!(self.family.as_str(), "nomic-bert" | "nomic-bert-moe")
    }

    /// True for `nomic-bert-moe` (alternating dense/MoE SwiGLU layers).
    pub fn is_nomic_moe(&self) -> bool {
        self.family == "nomic-bert-moe"
    }

    /// Whether layer `i` is a Mixture-of-Experts layer (`nomic-bert-moe`).
    pub fn layer_is_moe(&self, i: usize) -> bool {
        self.is_nomic_moe()
            && self.expert_count > 0
            && self.moe_every_n_layers > 0
            && (i % self.moe_every_n_layers == self.moe_every_n_layers - 1)
    }

    /// True for ALiBi + GeGLU (`jina-bert-v2`).
    pub fn is_jina(&self) -> bool {
        self.family == "jina-bert-v2"
    }

    /// True for pre-LayerNorm + RoPE + alternating sliding/global attention + GLU (`modern-bert`).
    pub fn is_modern(&self) -> bool {
        self.family == "modern-bert"
    }

    /// Whether layer `i` of a `modern-bert` model attends inside the sliding window (all other layers are global).
    pub fn layer_is_windowed(&self, i: usize) -> bool {
        self.sliding_window > 0 && self.swa_pattern > 0 && !i.is_multiple_of(self.swa_pattern)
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
        if self.hidden == 0
            || self.hidden > MAX_HIDDEN
            || self.heads == 0
            || !self.hidden.is_multiple_of(self.heads)
        {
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
        if let Some(h) = &self.rank_head {
            if !matches!(h.pool.as_str(), "cls" | "mean")
                || !RANK_HEAD_ACTIVATIONS.contains(&h.act.as_str())
                || h.dense_rows == 0
                || h.dense_rows > MAX_HIDDEN
                || h.labels == 0
                || h.labels > MAX_LABELS
            {
                return bad("classification head out of range");
            }
        }
        let finite_pos = |t: f32| t.is_finite() && t > 0.0;
        let pos_ok = match self.family.as_str() {
            "nomic-bert" => {
                self.rope_theta.is_some_and(finite_pos)
                    && self.positions == 0
                    && self.head_dim().is_multiple_of(2)
                    && self.expert_count == 0
            }
            "nomic-bert-moe" => {
                self.rope_theta.is_some_and(finite_pos)
                    && self.positions == 0
                    && self.head_dim().is_multiple_of(2)
                    && (2..=MAX_EXPERTS).contains(&self.expert_count)
                    && (1..=self.expert_count).contains(&self.expert_used_count)
                    && (1..=MAX_LAYERS).contains(&self.moe_every_n_layers)
                    && (1..=MAX_FF).contains(&self.expert_ff)
            }
            "bert" => {
                self.rope_theta.is_none()
                    && self.positions > 0
                    && self.positions <= MAX_POSITIONS
                    && self.expert_count == 0
            }
            // ALiBi: no position table and no rotation.
            "jina-bert-v2" => {
                self.rope_theta.is_none() && self.positions == 0 && self.expert_count == 0
            }
            "modern-bert" => {
                self.rope_theta.is_some_and(finite_pos)
                    && self.rope_theta_local.is_some_and(finite_pos)
                    && self.positions == 0
                    && self.head_dim().is_multiple_of(2)
                    && self.sliding_window >= 2
                    && self.sliding_window <= MAX_POSITIONS
                    && (1..=MAX_LAYERS).contains(&self.swa_pattern)
                    && matches!(self.glu_act.as_str(), "gelu" | "silu")
                    && self.expert_count == 0
            }
            _ => false,
        };
        if !pos_ok {
            return bad("position scheme does not match the family");
        }
        Ok(())
    }
}

/// Every tensor an encoder of `spec` may carry: `(name, shape, required)`.
///
/// Biases of the `nomic-bert` linear layers are optional (v1.5 has none); `bert` requires them, as Hugging Face
/// `BertModel` always has them. `jina-bert-v2` has BERT attention with biases and a GeGLU MLP (`ffn_gate`, `ffn_up`
/// without biases). `modern-bert` is pre-LayerNorm without biases (all biases optional; layer 0 has no `attn_norm`).
/// `nomic-bert-moe` has an MLP on non-MoE layers and stacked `ffn_up_exps`/`ffn_down_exps` plus `ffn_gate_inp` on
/// MoE layers; with `ffn_gate`/`ffn_gate_exps` they are SwiGLU, without (nomic-embed-text v2) plain GELU. A cross-encoder adds the `cls.*` head of [`RankHead`].
pub fn expected_encoder_tensors(
    spec: &EncoderSpec,
    vocab: usize,
) -> Vec<(String, Vec<usize>, bool)> {
    let (h, f) = (spec.hidden, spec.ff);
    let fam = spec.family.as_str();
    let modern = spec.is_modern();
    let mut out = vec![
        ("token_embd.weight".to_string(), vec![vocab, h], true),
        ("token_embd_norm.weight".to_string(), vec![h], true),
        ("token_embd_norm.bias".to_string(), vec![h], !modern),
    ];
    if spec.token_types > 0 {
        out.push((
            "token_types.weight".to_string(),
            vec![spec.token_types, h],
            true,
        ));
    }
    if fam == "bert" {
        out.push((
            "position_embd.weight".to_string(),
            vec![spec.positions, h],
            true,
        ));
    }
    if modern {
        out.push(("output_norm.weight".to_string(), vec![h], true));
        out.push(("output_norm.bias".to_string(), vec![h], false));
    }
    for i in 0..spec.layers {
        let mut t =
            |s: &str, shape: Vec<usize>, req: bool| out.push((format!("blk.{i}.{s}"), shape, req));
        match fam {
            "modern-bert" => {
                // Layer 0 reads the embedding LayerNorm output directly (Hugging Face `attn_norm = Identity`).
                t("attn_norm.weight", vec![h], i > 0);
                t("attn_norm.bias", vec![h], false);
                t("attn_qkv.weight", vec![3 * h, h], true);
                t("attn_qkv.bias", vec![3 * h], false);
                t("attn_output.weight", vec![h, h], true);
                t("attn_output.bias", vec![h], false);
                t("ffn_norm.weight", vec![h], true);
                t("ffn_norm.bias", vec![h], false);
                t("ffn_up.weight", vec![2 * f, h], true);
                t("ffn_up.bias", vec![2 * f], false);
                t("ffn_down.weight", vec![h, f], true);
                t("ffn_down.bias", vec![h], false);
                continue;
            }
            "nomic-bert" | "nomic-bert-moe" => {
                t("attn_qkv.weight", vec![3 * h, h], true);
                t("attn_qkv.bias", vec![3 * h], false);
                if spec.layer_is_moe(i) {
                    let ne = spec.expert_count;
                    let ef = spec.expert_ff;
                    t("attn_output.weight", vec![h, h], true);
                    t("attn_output.bias", vec![h], false);
                    t("attn_output_norm.weight", vec![h], true);
                    t("attn_output_norm.bias", vec![h], true);
                    t("ffn_gate_inp.weight", vec![ne, h], true);
                    // Absent in nomic-embed-text v2: its experts are plain GELU layers, not gated ones.
                    t("ffn_gate_exps.weight", vec![ne, ef, h], false);
                    t("ffn_up_exps.weight", vec![ne, ef, h], true);
                    t("ffn_down_exps.weight", vec![ne, h, ef], true);
                    t("layer_output_norm.weight", vec![h], true);
                    t("layer_output_norm.bias", vec![h], true);
                    continue;
                }
                t("ffn_gate.weight", vec![f, h], fam == "nomic-bert");
                t("ffn_gate.bias", vec![f], false);
            }
            _ => {
                for p in ["attn_q", "attn_k", "attn_v"] {
                    t(&format!("{p}.weight"), vec![h, h], true);
                    t(&format!("{p}.bias"), vec![h], true);
                }
                if fam == "jina-bert-v2" {
                    t("ffn_gate.weight", vec![f, h], true);
                    t("ffn_gate.bias", vec![f], false);
                }
            }
        }
        let bert = fam == "bert";
        t("attn_output.weight", vec![h, h], true);
        t("attn_output.bias", vec![h], bert || fam == "jina-bert-v2");
        t("attn_output_norm.weight", vec![h], true);
        t("attn_output_norm.bias", vec![h], true);
        t("ffn_up.weight", vec![f, h], true);
        t("ffn_up.bias", vec![f], bert);
        t("ffn_down.weight", vec![h, f], true);
        t("ffn_down.bias", vec![h], bert || fam == "jina-bert-v2");
        t("layer_output_norm.weight", vec![h], true);
        t("layer_output_norm.bias", vec![h], true);
    }
    if let Some(head) = &spec.rank_head {
        let d = head.dense_rows;
        // A one-row `cls.weight` may be stored 1-D (`[hidden]`); [`encoder_spec_from_gguf`] accepts both spellings.
        out.push(("cls.weight".to_string(), vec![d, h], true));
        out.push(("cls.bias".to_string(), vec![d], false));
        if head.norm {
            out.push(("cls.norm.weight".to_string(), vec![d], true));
            out.push(("cls.norm.bias".to_string(), vec![d], false));
        }
        if head.has_output {
            out.push(("cls.output.weight".to_string(), vec![head.labels, d], true));
            out.push(("cls.output.bias".to_string(), vec![head.labels], false));
        }
    }
    out
}

/// Reads the [`RankHead`] of a cross-encoder GGUF (any `cls.*` tensor present), or `None` for an embedding model.
///
/// # Errors
/// An unknown activation or pooling, or `cls.*` tensors of impossible shapes (fail closed, CWE-754).
fn rank_head_from_gguf(gguf: &GgufFile, family: &str, hidden: usize) -> Result<Option<RankHead>> {
    let shape_of = |name: &str| {
        gguf.tensors
            .iter()
            .find(|t| t.name == name)
            .map(|t| t.row_major_shape.clone())
    };
    let Some(cls) = shape_of("cls.weight") else {
        if gguf.tensors.iter().any(|t| t.name.starts_with("cls.")) {
            return Err(Error::Format(
                "classification head has 'cls.*' tensors but no 'cls.weight'".into(),
            ));
        }
        return Ok(None);
    };
    let dense_rows = match cls.as_slice() {
        [w] if *w == hidden => 1,
        [r, w] if *w == hidden => *r,
        _ => {
            return Err(Error::Format(
                "classification head 'cls.weight' does not read the model width".into(),
            ))
        }
    };
    let out = shape_of("cls.output.weight");
    let labels = match out.as_deref() {
        None => dense_rows,
        Some([m, w]) if *w == dense_rows => *m,
        Some([w]) if *w == dense_rows => 1,
        Some(_) => {
            return Err(Error::Format(
                "classification head 'cls.output.weight' does not chain from 'cls'".into(),
            ))
        }
    };
    let meta = |suffix: &str| gguf.get_meta(&format!("{family}.{suffix}"));
    let act = meta("classifier.activation")
        .and_then(|v| v.as_str().map(str::to_lowercase))
        .unwrap_or_else(|| "tanh".into());
    let pool = match meta("classifier.pooling_type").and_then(|v| v.as_usize()) {
        None | Some(2) => "cls",
        Some(1) => "mean",
        Some(other) => {
            return Err(Error::Unsupported(format!(
                "classifier pooling type {other} is not supported"
            )))
        }
    };
    let pre = gguf
        .get_meta("tokenizer.ggml.pre")
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default();
    let kind = gguf
        .get_meta("tokenizer.ggml.model")
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default();
    Ok(Some(RankHead {
        pool: pool.into(),
        dense_rows,
        act,
        norm: shape_of("cls.norm.weight").is_some(),
        labels,
        has_output: out.is_some(),
        // RoBERTa-style pair (`<s> A </s></s> B </s>`): the Jina v1 English tokenizer is a `RobertaTokenizer`.
        // So are the XLM-RoBERTa tokenizers (`t5`, a SentencePiece unigram model) of bge-reranker-v2-m3.
        double_sep: family == "jina-bert-v2" && kind != "bert"
            || pre == "roberta-bpe"
            || kind == "t5",
        // BERT WordPiece pairs carry token type 1 on the second segment when the model has a type table.
        type_b: kind == "bert"
            && shape_of("token_types.weight").is_some_and(|s| s.first().is_some_and(|&n| n >= 2)),
    }))
}

/// Reads the [`EncoderSpec`] of a supported encoder GGUF and checks every tensor against it.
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
        meta(suffix).and_then(|v| v.as_usize()).ok_or_else(|| {
            Error::Format(format!("encoder '{family}' metadata '{suffix}' is missing"))
        })
    };
    let shape_of = |name: &str| {
        gguf.tensors
            .iter()
            .find(|t| t.name == name)
            .map(|t| t.row_major_shape.clone())
    };
    let hidden = need("embedding_length")?;
    let token_types = match shape_of("token_types.weight") {
        Some(s) if s.len() == 2 => s[0],
        // One segment only (XLM-RoBERTa models): the row is stored 1-D.
        Some(s) if s == [hidden] => 1,
        Some(_) => {
            return Err(Error::Format(
                "encoder 'token_types.weight' must be 2D".into(),
            ))
        }
        None => 0,
    };
    let positions = if family == "bert" {
        match shape_of("position_embd.weight") {
            Some(s) if s.len() == 2 => s[0],
            _ => {
                return Err(Error::Format(
                    "encoder 'position_embd.weight' is missing or not 2D".into(),
                ))
            }
        }
    } else {
        0
    };
    let modern = family == "modern-bert";
    let nomic_moe = family == "nomic-bert-moe";
    let ff = need("feed_forward_length")?;
    let expert_count = if nomic_moe { need("expert_count")? } else { 0 };
    let expert_used_count = if nomic_moe {
        need("expert_used_count")?
    } else {
        0
    };
    let moe_every_n_layers = if nomic_moe {
        meta("moe_every_n_layers")
            .and_then(|v| v.as_usize())
            .unwrap_or_else(|| {
                if shape_of("blk.0.ffn_gate_inp.weight").is_some() {
                    1
                } else {
                    2
                }
            })
    } else {
        0
    };
    let expert_ff = if nomic_moe {
        meta("expert_feed_forward_length")
            .and_then(|v| v.as_usize())
            .unwrap_or(ff)
    } else {
        0
    };
    let rope_theta = match family.as_str() {
        "nomic-bert" | "nomic-bert-moe" => Some(
            meta("rope.freq_base")
                .and_then(|v| v.as_f32())
                .unwrap_or(1000.0),
        ),
        "modern-bert" => Some(
            meta("rope.freq_base")
                .and_then(|v| v.as_f32())
                .unwrap_or(160_000.0),
        ),
        _ => None,
    };
    let spec = EncoderSpec {
        family: family.clone(),
        layers: need("block_count")?,
        hidden,
        heads: need("attention.head_count")?,
        ff,
        eps: meta("attention.layer_norm_epsilon")
            .and_then(|v| v.as_f32())
            .unwrap_or(if modern { 1e-5 } else { 1e-12 }),
        positions,
        rope_theta,
        token_types,
        rank_head: rank_head_from_gguf(gguf, &family, hidden)?,
        rope_theta_local: modern.then(|| {
            meta("rope.freq_base_swa")
                .and_then(|v| v.as_f32())
                .unwrap_or(10_000.0)
        }),
        sliding_window: if modern {
            meta("attention.sliding_window")
                .and_then(|v| v.as_usize())
                .unwrap_or(0)
        } else {
            0
        },
        swa_pattern: if modern {
            meta("attention.sliding_window_pattern")
                .and_then(|v| v.as_usize())
                .unwrap_or(3)
        } else {
            0
        },
        glu_act: if modern {
            meta("hidden_activation")
                .and_then(|v| v.as_str().map(str::to_lowercase))
                .unwrap_or_else(|| "gelu".into())
        } else {
            String::new()
        },
        expert_count,
        expert_used_count,
        moe_every_n_layers,
        expert_ff,
    };
    let vocab = match shape_of("token_embd.weight") {
        Some(s) if s.len() == 2 && s[1] == hidden => s[0],
        _ => {
            return Err(Error::Format(
                "encoder 'token_embd.weight' is missing or has the wrong width".into(),
            ))
        }
    };
    spec.validate(vocab)?;
    // SECURITY: every tensor in the file must be one the encoder graph runs, with the exact shape; a required one
    // must be present (CWE-20, CWE-754). Unknown tensors (for example QK norms) are refused by name.
    let expected = expected_encoder_tensors(&spec, vocab);
    for t in &gguf.tensors {
        match expected.iter().find(|(n, _, _)| *n == t.name) {
            Some((_, shape, _)) if *shape == t.row_major_shape => {}
            // A one-row head weight stored 1-D (`[hidden]`), as some converters write it.
            Some((n, shape, _))
                if matches!(
                    n.as_str(),
                    "cls.weight" | "cls.output.weight" | "token_types.weight"
                ) && shape[0] == 1
                    && t.row_major_shape == [shape[1]] => {}
            Some((_, shape, _)) => {
                return Err(Error::Format(format!(
                    "encoder tensor '{}' has shape {:?}, expected {shape:?}",
                    t.name, t.row_major_shape
                )))
            }
            None => {
                return Err(Error::Unsupported(format!(
                    "'{family}' encoder: tensor '{}' is not part of the supported encoder graph",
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
/// [`EncoderSpec`] and the pooling [`EmbeddingSpec`] (bidirectional, `[CLS] text [SEP]`). A cross-encoder gets
/// pooling `"rank"`: it scores query/document pairs (`/v1/rerank`) and is never used for embeddings. `Ok(None)` for
/// any other family.
///
/// # Errors
/// As [`encoder_spec_from_gguf`]; a pooling type other than mean or CLS (CWE-754).
pub fn classify_encoder_gguf(
    gguf: &GgufFile,
) -> Result<Option<(ArchitectureConfig, Vec<LayerDescriptor>)>> {
    let Some(spec) = encoder_spec_from_gguf(gguf)? else {
        return Ok(None);
    };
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
    let max_ctx = if spec.positions > 0 {
        ctx.min(spec.positions)
    } else {
        ctx
    }
    .clamp(2, MAX_POSITIONS);
    let mut embedding: EmbeddingSpec = if spec.rank_head.is_some() {
        // Rerankers declare no pooling type (llama.cpp picks RANK at run time with `--reranking`).
        EmbeddingSpec {
            pooling: "rank".into(),
            causal: false,
            dense: Vec::new(),
            max_tokens: max_ctx,
            add_eos: true,
            add_bos: true,
            rank_template: None,
        }
    } else {
        gguf_embedding_spec(gguf, &spec.family, spec.hidden, max_ctx)?
            .ok_or_else(|| Error::Format("encoder declares no pooling type".into()))?
    };
    if !matches!(embedding.pooling.as_str(), "mean" | "cls" | "rank") {
        return Err(Error::Unsupported(format!(
            "encoder pooling '{}' is not supported (mean, cls are)",
            embedding.pooling
        )));
    }
    // A BERT encoder attends both ways and reads `[CLS] text [SEP]` (the tokenizer's BOS and EOS).
    embedding.causal = false;
    embedding.add_bos = true;
    embedding.add_eos = true;
    embedding.max_tokens = max_ctx;
    if !embedding.dense.is_empty() {
        return Err(Error::Unsupported(
            "encoder projection layers ('dense.*') are not supported".into(),
        ));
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
        variant: ArchVariant {
            encoder: Some(spec),
            embedding: Some(embedding),
            ..ArchVariant::default()
        },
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
            rank_head: None,
            rope_theta_local: None,
            sliding_window: 0,
            swa_pattern: 0,
            glu_act: String::new(),
            expert_count: 0,
            expert_used_count: 0,
            moe_every_n_layers: 0,
            expert_ff: 0,
        }
    }

    #[test]
    fn nomic_moe_spec_and_tensors() {
        let mut s = nomic();
        s.family = "nomic-bert-moe".into();
        assert!(s.validate(30522).is_err());
        s.expert_count = 8;
        s.expert_used_count = 2;
        s.moe_every_n_layers = 2;
        s.expert_ff = 3072;
        assert!(s.validate(30522).is_ok());
        assert!(!s.layer_is_moe(0));
        assert!(s.layer_is_moe(1));
        let exp = expected_encoder_tensors(&s, 30522);
        assert!(exp
            .iter()
            .any(|(t, sh, r)| t == "blk.0.ffn_gate.weight" && *sh == vec![3072, 768] && !*r));
        assert!(exp
            .iter()
            .any(|(t, sh, r)| t == "blk.1.ffn_gate_inp.weight" && *sh == vec![8, 768] && *r));
        assert!(exp
            .iter()
            .any(|(t, sh, r)| t == "blk.1.ffn_gate_exps.weight"
                && *sh == vec![8, 3072, 768]
                && !*r));
        assert!(!exp.iter().any(|(t, _, _)| t == "blk.1.ffn_gate.weight"));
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
        assert!(n
            .iter()
            .any(|(t, s, r)| t == "blk.11.attn_qkv.weight" && *s == vec![2304, 768] && *r));
        assert!(n.iter().any(|(t, _, r)| t == "blk.0.ffn_up.bias" && !*r));
        assert!(!n.iter().any(|(t, _, _)| t == "position_embd.weight"));
        let mut b = nomic();
        b.family = "bert".into();
        b.rope_theta = None;
        b.positions = 512;
        let e = expected_encoder_tensors(&b, 30522);
        assert!(e
            .iter()
            .any(|(t, s, r)| t == "position_embd.weight" && *s == vec![512, 768] && *r));
        assert!(e.iter().any(|(t, _, r)| t == "blk.3.attn_k.bias" && *r));
        assert!(!e.iter().any(|(t, _, _)| t.contains("ffn_gate")));
    }
}
