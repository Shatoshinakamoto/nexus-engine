// =============================================================================
// File: crates/nexus-ollama/src/arch.rs
// Purpose: Unified model architecture classifier and canonical tensor name
//          mapper for Dense Transformers (llama, qwen2, mistral, gemma, phi3),
//          Sparse MoE (mixtral, deepseek, qwen2_moe), and Mamba/SSM & Hybrid
//          architectures (mamba, mamba2, jamba).
// Inputs/Outputs: Inspects `GgufFile` or `SafetensorsModel` metadata and tensor
//                 names to produce `ArchitectureConfig` and `Vec<LayerDescriptor>`.
// Trust Boundaries: Untrusted GGUF KV metadata, `config.json`, and tensor names.
// Security Controls:
//   - NIST SP 800-53 SI-10 (Information Input Validation).
//   - OWASP ASVS L2 V5.1 (Input Validation): Safe fallback defaults and bounded
//     layer/expert counts (`CWE-20`, `CWE-400`, `CWE-369`).
// Dependencies: `serde`, `crate::error`, `crate::gguf`, `crate::safetensors`.
// =============================================================================

use crate::error::{fmt_err, Error, Result};
use crate::gguf::GgufFile;
use crate::safetensors::SafetensorsModel;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// High-level model execution architecture family supported natively by `.nexus` v1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelArchitectureKind {
    /// Standard dense decoder-only Transformer (Llama, Qwen2, Mistral, Gemma, Phi3).
    DenseTransformer,
    /// Sparse Mixture-of-Experts Transformer (Mixtral, DeepSeek, Qwen2-MoE).
    SparseMoe,
    /// Pure Selective State-Space Model (Mamba, Mamba2).
    MambaSsm,
    /// Hybrid Attention + Mamba/SSM interleaved graph (Jamba).
    HybridAttentionSsm,
}

/// Unified architecture hyperparameter specification stored in `.nexus` manifests.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArchitectureConfig {
    /// High-level execution architecture kind.
    pub kind: ModelArchitectureKind,
    /// Canonical model family identifier (e.g., `"llama"`, `"mixtral"`, `"mamba"`, `"jamba"`).
    pub family: String,
    /// Vocabulary size (`token_embd` row count).
    pub vocab_size: usize,
    /// Hidden model dimension (`d_model`).
    pub hidden_size: usize,
    /// Total number of decoder layers.
    pub num_layers: usize,
    /// Number of query attention heads (0 for pure SSM models).
    pub num_attention_heads: usize,
    /// Number of key/value attention heads (0 for pure SSM models).
    pub num_kv_heads: usize,
    /// Dimension per attention head (`hidden_size / num_attention_heads`, 0 for pure SSM).
    pub head_dim: usize,
    /// FFN / SwiGLU intermediate dimension.
    pub intermediate_size: usize,
    /// Maximum context sequence length.
    pub max_seq_len: usize,
    /// RMSNorm epsilon.
    pub rms_norm_eps: f32,
    /// RoPE base frequency (`rope_theta`).
    pub rope_theta: f32,
    /// True if RoPE uses GGML interleaved pairs `(2i, 2i+1)`; false for NeoX split-half `(i, i+d/2)`.
    pub rope_interleaved: bool,
    /// True if `output.weight` is tied to `token_embd.weight`.
    pub tie_word_embeddings: bool,
    /// Total MoE experts per MoE layer (if MoE).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub num_experts: Option<usize>,
    /// Active MoE experts selected per token (if MoE).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub num_experts_per_tok: Option<usize>,
    /// Mamba/SSM inner channel dimension (`d_inner`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssm_d_inner: Option<usize>,
    /// Mamba/SSM causal depthwise convolution kernel width (`d_conv`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssm_d_conv: Option<usize>,
    /// Mamba/SSM recurrent state dimension (`d_state`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssm_d_state: Option<usize>,
    /// Mamba/SSM time-step projection rank (`dt_rank`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssm_dt_rank: Option<usize>,
    /// Model semantics beyond the plain Llama graph (Phi-3, Gemma 1/2/3; mock audit MA-22, MA-23). Absent (all
    /// defaults) for every family that needs none of it, so older `.nexus` files read back unchanged.
    #[serde(default, skip_serializing_if = "ArchVariant::is_plain")]
    pub variant: ArchVariant,
}

/// Per-family execution details read from the source metadata at conversion time and carried in the manifest, so the
/// engine runs exactly the source model's arithmetic instead of guessing from the family name at load time.
///
/// Every field is optional and the default is the plain Llama behaviour. The engine refuses a value it cannot honour
/// (fail closed, CWE-754): an unknown `ffn_activation`, a `rope_dim` larger than the head, a zero window.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ArchVariant {
    /// Rotary dimensions per head when smaller than `head_dim` (partial rotary; Phi-4-mini rotates 96 of 128).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rope_dim: Option<usize>,
    /// Linear position scaling for global-attention layers (`1 / rope.scaling.factor`; Gemma 3 4B+ uses 1/8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rope_freq_scale: Option<f32>,
    /// LongRoPE attention factor that multiplies cos and sin (Phi-3 128K, Phi-4-mini: about 1.19).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rope_attn_factor: Option<f32>,
    /// LongRoPE original training context: the short factors are valid up to this many positions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rope_original_ctx: Option<usize>,
    /// RoPE base of the sliding-window (local) layers when it differs from `rope_theta` (Gemma 3: 10 000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rope_theta_local: Option<f32>,
    /// Sliding-window size in tokens for the local layers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sliding_window: Option<usize>,
    /// Local/global layer pattern `n`: layer `i` is a sliding-window layer when `i % n < n - 1` (llama.cpp rule;
    /// Gemma 2 uses 2, Gemma 3 uses 6). `None` with a window means every layer slides (Phi-3, Mistral).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sliding_window_pattern: Option<usize>,
    /// Attention score scale when it is not `1 / sqrt(head_dim)` (Gemma 2/3 27B: `1 / sqrt(hidden / heads)`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attn_scale: Option<f32>,
    /// Attention logit soft-cap (Gemma 2: 50).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attn_softcap: Option<f32>,
    /// Final logit soft-cap (Gemma 2: 30).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_softcap: Option<f32>,
    /// Multiplier applied to the token embedding (Gemma: `sqrt(hidden_size)`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embed_scale: Option<f32>,
    /// MLP activation when it is not SiLU (SwiGLU). Only `"gelu_tanh"` (GeGLU, Gemma) is defined.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ffn_activation: Option<String>,
    /// Multiplier on each attention and MLP output before the residual add (Granite: `residual_scale`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub residual_scale: Option<f32>,
    /// Divisor applied to the final logits (Granite: `logit_scale`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logit_scale: Option<f32>,
    /// YaRN context-extension factor (gpt-oss: 32). With it the engine applies YaRN RoPE (llama.cpp `rope_yarn`):
    /// interpolation by `1 / factor` blended with extrapolation by the correction ramp, and the attention factor
    /// `1 + 0.1 ln(factor)`; `rope_original_ctx` is the original training context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rope_yarn_factor: Option<f32>,
    /// YaRN `beta_fast` / `beta_slow` (defaults 32 and 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rope_yarn_beta: Option<(f32, f32)>,
    /// Llama-4 style attention temperature (Ministral 3 / `mistral3`, PRC-18b; llama.cpp `attention.temperature_scale`,
    /// Hugging Face `llama_4_scaling_beta`): `(beta, floor)` scales every query at rotary position `p` by
    /// `1 + beta * ln(1 + floor(p / floor))`, so it is 1 for the first `floor` positions (the YaRN original context).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attn_temperature: Option<(f32, usize)>,
    /// Expert MLP activation when it is not SwiGLU. Only `"swiglu_oai"` (gpt-oss) is defined:
    /// `g = min(gate, limit)`, `u = clamp(up, -limit, limit)`, `out = g * sigmoid(alpha * g) * (u + 1)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expert_activation: Option<String>,
    /// `(alpha, limit)` of `swiglu_oai` (gpt-oss: 1.702, 7.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expert_activation_params: Option<(f32, f32)>,
    /// Attention layers use no rotary position embedding at all (Granite 4 hybrid, `rope.scaling.finetuned = false`;
    /// position comes from the Mamba-2 layers).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_rope: bool,
    /// Mamba-2 `B`/`C` group count (`ssm.group_count`); `None` for Mamba-1 and attention-only models.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssm_groups: Option<usize>,
    /// Head size of the global (not sliding-window) layers when it differs from `head_dim` (Gemma 4: 512 vs 256).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global_head_dim: Option<usize>,
    /// KV-head count of the global layers when it differs from `num_kv_heads` (Gemma 4 12B: 1 vs 8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global_kv_heads: Option<usize>,
    /// V is RMS-normalised per head without a weight before attention (Gemma 4).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub v_norm: bool,
    /// The `rope_freqs` divisors apply to global layers only (Gemma 4 proportional RoPE); sliding layers rotate fully.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rope_factors_global_only: bool,
    /// Vision encoder that turns an image into soft tokens for this text model (Gemma 3 SigLIP). Its tensors are
    /// stored under their llama.cpp `mmproj` names (`v.*`, `mm.*`). `None` for a text-only model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vision: Option<VisionSpec>,
    /// Audio encoder that turns sound into soft tokens for this text model (NRT-8, Voxtral). Its tensors keep their
    /// llama.cpp `mmproj` names (`a.*`, `mm.a.*`). `None` for a model without audio input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio: Option<AudioSpec>,
    /// Text-embedding model (NRT-2): how the last hidden states become one vector. `None` for a generative model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embedding: Option<EmbeddingSpec>,
    /// BERT-family text encoder (NRT-2b: `bert`, `nomic-bert`) that runs on its own bidirectional, post-LayerNorm
    /// graph instead of the decoder layers (the manifest then has no layers). `None` for every other model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoder: Option<crate::encoder::EncoderSpec>,
    /// Multi-head latent attention (NRT-3: DeepSeek-V2/V3, llama.cpp `deepseek2`). `None` for ordinary attention.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mla: Option<MlaSpec>,
    /// MoE routing when it is not "softmax, top-k, renormalise" (NRT-3: DeepSeek). `None` keeps the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moe_routing: Option<MoeRouting>,
    /// The attention query projection also yields a per-head output gate (Qwen3.5 / Qwen3-Next full-attention layers):
    /// `q_proj` rows are `[q_h | gate_h]` per head, and the attention output is multiplied by `sigmoid(gate)` before
    /// `o_proj`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub attn_output_gate: bool,
    /// Gated DeltaNet linear-attention geometry (Qwen3.5, llama.cpp `qwen35` / `qwen35moe`). `None` without such layers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gated_delta: Option<GatedDeltaSpec>,
    /// Multimodal RoPE sections in rotary pairs `[t, h, w]` (Qwen2-VL / Qwen2.5-VL text model, llama.cpp `MROPE`,
    /// NRT-5): rotary pair `i` takes its position from the temporal, height or width index by section. Text tokens
    /// have one position on all three axes, which equals ordinary NeoX RoPE; picture tokens carry their grid row and
    /// column. `None` for ordinary RoPE.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mrope_sections: Option<[usize; 3]>,
    /// Interleaved M-RoPE (Qwen3-VL, llama.cpp `IMROPE`, Hugging Face `apply_interleaved_mrope`, PRC-18): rotary pair
    /// `i` takes the height position when `i % 3 == 1 && i < 3 * h`, the width position when `i % 3 == 2 &&
    /// i < 3 * w`, and the temporal one otherwise, instead of contiguous sections.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mrope_interleaved: bool,
    /// Multiplies the shared expert's output by `sigmoid(w . x)` with the layer's `shared.gate_inp` vector
    /// (Qwen2-MoE / Qwen3.5-MoE `shared_expert_gate`). Read per layer from the tensor, so only documented here.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shared_expert_gated: bool,
    /// Per-layer embedding width (Gemma 4 E2B/E4B "PLE", `embedding_length_per_layer_input`, NRT-3). Each token
    /// gets one `ple_dim` vector per layer from `per_layer_token_embd` plus a projection of its scaled embedding
    /// (`per_layer_model_proj`, `per_layer_proj_norm`); after the FFN each layer gates it with `ple_gate`, maps it
    /// back with `ple_proj`, norms it with `ple_post_norm` and adds it to the residual stream. `None` without PLE.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ple_dim: Option<usize>,
    /// First layer that has no K/V of its own (Gemma 4 `attention.shared_kv_layers`, NRT-3). Layer `i >= n` attends
    /// over the cache of layer `n - 2` when it is a sliding-window layer and of layer `n - 1` when it is global
    /// (llama.cpp `kv_source`, Hugging Face `kv_sharing_modes`). `None` when every layer keeps its own cache.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kv_shared_from: Option<usize>,
    /// Gemma 3n alternating updates (AltUp) with Laurel blocks and Gaussian top-k activation sparsity (PRC-21b,
    /// llama.cpp `gemma3n`, Hugging Face `Gemma3nTextModel`). `None` for every other model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub altup: Option<AltUpSpec>,
}

/// Geometry of Gemma 3n's alternating updates (Baykal et al. 2023, "Alternating Updates for Efficient Transformers";
/// Hugging Face `Gemma3nTextAltUp`, llama.cpp `llm_build_gemma3n_iswa`).
///
/// The residual stream is widened to `inputs` copies of the hidden vector. Each layer runs attention and the FFN on
/// the `active` copy only (after a learned 4x4 "predict" mix of all copies) and then spreads the change to every copy
/// ("correct"). Every layer also has a Laurel block (a rank-`r` residual branch beside attention, `laurel_l` /
/// `laurel_r` / `laurel_post_norm`). Layers whose `sparsity` entry is non-zero keep only the FFN gate activations
/// above `mean + sparsity * std` (Gaussian top-k; the entry is the standard-normal quantile of the target sparsity).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AltUpSpec {
    /// Number of residual copies (`altup.num_inputs`, 4 in every released Gemma 3n).
    pub inputs: usize,
    /// The copy that runs through attention and the FFN (`altup.active_idx`, 0).
    pub active: usize,
    /// Per layer: standard-deviation multiplier of the Gaussian top-k gate (`activation_sparsity_scale`, the
    /// standard-normal quantile of the target sparsity); `None` = dense (llama.cpp writes `-inf` for sparsity 0).
    pub sparsity: Vec<Option<f32>>,
}

impl AltUpSpec {
    /// `true` when the geometry is bounded and consistent with `layers` (checked at conversion and load).
    ///
    /// # Security
    /// Bounds keep the `inputs * hidden` stream allocation and the `inputs^2` coefficient table small (CWE-400,
    /// CWE-190); a non-finite multiplier is refused instead of producing NaN activations (CWE-754).
    pub fn is_valid(&self, layers: usize) -> bool {
        (2..=8).contains(&self.inputs)
            && self.active < self.inputs
            && self.sparsity.len() == layers
            && self
                .sparsity
                .iter()
                .flatten()
                .all(|s| s.is_finite() && (-8.0..=8.0).contains(s))
    }
}

/// Geometry of a Gated DeltaNet layer (Yang, Kautz, Hatamizadeh 2024, "Gated Delta Networks"; Qwen3-Next / Qwen3.5).
///
/// One layer projects the normed input into `q, k, v` (through a depthwise causal conv of `conv_kernel` taps and
/// SiLU), a gate `z`, and per value head `beta` (write strength) and `alpha` (decay). Each value head keeps a
/// `head_k_dim x head_v_dim` state matrix `S` updated by the delta rule
/// `S = exp(g) S; S += k (beta (v - S^T k))^T; o = S^T q` with L2-normalised `q`, `k` and `q` scaled by
/// `1 / sqrt(head_k_dim)`, then `o` passes an RMS norm gated by `SiLU(z)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatedDeltaSpec {
    /// Key (and query) heads (`ssm.group_count`).
    pub k_heads: usize,
    /// Value heads (`ssm.time_step_rank`); a multiple of `k_heads`.
    pub v_heads: usize,
    /// Size of each key / query head (`ssm.state_size`).
    pub head_k_dim: usize,
    /// Size of each value head (`ssm.inner_size / v_heads`).
    pub head_v_dim: usize,
    /// Causal convolution taps (`ssm.conv_kernel`).
    pub conv_kernel: usize,
    /// `true` when value head `j` uses key head `j % k_heads` (llama.cpp's tiled order for `qwen35*`); `false` for
    /// the grouped order `j / (v_heads / k_heads)` of the original checkpoints.
    pub v_tiled: bool,
}

impl GatedDeltaSpec {
    /// Channels of the convolved `q | k | v` vector.
    pub fn conv_dim(&self) -> usize {
        2 * self.k_heads * self.head_k_dim + self.v_heads * self.head_v_dim
    }

    /// Size of the value / output vector (`v_heads * head_v_dim`).
    pub fn value_dim(&self) -> usize {
        self.v_heads * self.head_v_dim
    }

    /// `true` when every size is non-zero, bounded, and the heads divide evenly (checked at conversion and load).
    ///
    /// # Security
    /// Bounds keep the state allocation `v_heads * head_k_dim * head_v_dim` small and overflow-free (CWE-190,
    /// CWE-400); a geometry that fails is refused instead of guessed (CWE-754).
    pub fn is_valid(&self) -> bool {
        (1..=256).contains(&self.k_heads)
            && (1..=512).contains(&self.v_heads)
            && self.v_heads.is_multiple_of(self.k_heads)
            && (1..=1024).contains(&self.head_k_dim)
            && (1..=1024).contains(&self.head_v_dim)
            && (2..=16).contains(&self.conv_kernel)
    }
}

/// Geometry of multi-head latent attention (DeepSeek-V2 paper, section 2.1; llama.cpp `build_deepseek2`).
///
/// Per token the layer projects the input to a compressed latent `c_kv` of `kv_lora_rank` values plus one shared
/// rotary key of `qk_rope_dim` values (`kv_a_proj_with_mqa`), normalises the latent (`kv_a_norm`) and expands it per
/// head into a non-rotary key of `qk_nope_dim` values and a value of `v_head_dim` values (`kv_b_proj`). Queries are
/// `qk_nope_dim + qk_rope_dim` per head, from `q_proj` or from the low-rank pair `q_a_proj` / `q_a_norm` /
/// `q_b_proj` when `q_lora_rank` is set. Only the latent and the rotary key are cached.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MlaSpec {
    /// Rank of the query compression (`None`: plain `q_proj`, as in DeepSeek-V2-Lite).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub q_lora_rank: Option<usize>,
    /// Width of the compressed key/value latent (512 for every released DeepSeek-V2/V3).
    pub kv_lora_rank: usize,
    /// Non-rotary part of each query/key head (128).
    pub qk_nope_dim: usize,
    /// Rotary part of each query/key head, shared by all heads on the key side (64).
    pub qk_rope_dim: usize,
    /// Value head size (128).
    pub v_head_dim: usize,
}

impl MlaSpec {
    /// Checks the geometry against fixed bounds so a crafted manifest cannot request unbounded work (CWE-400) or a
    /// shape the engine does not implement (CWE-754).
    pub fn validate(&self, head_dim: usize) -> Result<()> {
        let ok = (1..=4096).contains(&self.kv_lora_rank)
            && (1..=1024).contains(&self.qk_nope_dim)
            && (2..=1024).contains(&self.qk_rope_dim)
            && self.qk_rope_dim.is_multiple_of(2)
            && (1..=1024).contains(&self.v_head_dim)
            && self.qk_nope_dim + self.qk_rope_dim == head_dim
            && self.q_lora_rank.is_none_or(|r| (1..=16384).contains(&r));
        if !ok {
            return fmt_err("multi-head latent attention geometry is outside the supported bounds");
        }
        Ok(())
    }
}

/// MoE expert routing (llama.cpp `build_moe_ffn`): the gating function, whether the chosen weights are renormalised,
/// a scale on them, and optional group-limited selection (DeepSeek-V3: 8 groups, best 4).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MoeRouting {
    /// `"softmax"` (DeepSeek-V2) or `"sigmoid"` (DeepSeek-V3, with the `expert_select_bias` added for selection only).
    pub gating: String,
    /// Renormalise the chosen weights to sum to one (`expert_weights_norm`).
    pub norm_topk: bool,
    /// Multiplier on the chosen weights (`expert_weights_scale`, DeepSeek-V3: 2.5).
    pub scale: f32,
    /// `(groups, groups kept)`: experts are split into equal groups, each group is scored by the sum of its best two
    /// experts, and only the experts of the best groups can be chosen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups: Option<(usize, usize)>,
}

/// How an embedding model (Qwen3-Embedding, EmbeddingGemma) pools its final hidden states into one vector.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EmbeddingSpec {
    /// `"mean"` (average over tokens), `"last"` (last token) or `"cls"` (first token); from GGUF `pooling_type`.
    pub pooling: String,
    /// `false` when tokens attend in both directions (EmbeddingGemma); `true` for decoder embedders (Qwen3).
    pub causal: bool,
    /// Linear layers applied after pooling, in order (sentence-transformers `Dense` modules), by tensor name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dense: Vec<String>,
    /// Longest input in tokens that is computed exactly (the sliding window for a bidirectional model with sliding
    /// layers, else the context); longer inputs are truncated and the response says so.
    pub max_tokens: usize,
    /// Append the end-of-sequence token after the text (GGUF `tokenizer.ggml.add_eos_token`).
    pub add_eos: bool,
    /// Prepend the beginning-of-sequence token (GGUF `tokenizer.ggml.add_bos_token`).
    pub add_bos: bool,
    /// The prompt of a decoder reranker (Qwen3-Reranker, pooling `"rank"`), with `{query}` and `{document}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rank_template: Option<String>,
}

/// Tensor that turns the last hidden state of a decoder reranker into its two label scores.
pub const DECODER_RANK_HEAD: &str = "cls.output.weight";
/// Longest reranker prompt template accepted, in bytes.
const MAX_RANK_TEMPLATE: usize = 16 * 1024;

/// Reads the prompt template of a decoder reranker (Qwen3-Reranker as llama.cpp's converter writes it: pooling type
/// 4, labels `yes` / `no`, head [`DECODER_RANK_HEAD`] of shape `[2, hidden]`, `tokenizer.chat_template.rerank`).
///
/// # Errors
/// Anything else that declares rank pooling is refused: a head read with the wrong labels would rank backwards
/// (CWE-754). The template is bounded and must hold each placeholder once (CWE-20, CWE-400).
fn decoder_rank_template(gguf: &GgufFile, family: &str, hidden: usize) -> Result<String> {
    let labels = gguf
        .get_meta(&format!("{family}.classifier.output_labels"))
        .and_then(|v| v.as_string_array())
        .unwrap_or_default();
    let head_ok = gguf
        .tensor_info(DECODER_RANK_HEAD)
        .is_some_and(|t| t.row_major_shape == [2, hidden]);
    if labels != ["yes", "no"] || !head_ok {
        return fmt_err(format!(
            "'{family}' reranker: only a yes/no head ('{DECODER_RANK_HEAD}' with the labels yes, no) is supported"
        ));
    }
    gguf.get_meta("tokenizer.chat_template.rerank")
        .and_then(|v| v.as_str())
        .filter(|t| {
            t.len() <= MAX_RANK_TEMPLATE
                && t.matches("{query}").count() == 1
                && t.matches("{document}").count() == 1
        })
        .map(str::to_owned)
        .ok_or_else(|| Error::Format("reranker file has no usable rerank prompt template".into()))
}

/// Families whose embedding variant runs on the native decoder graph (the layers are ordinary attention layers).
pub const NATIVE_EMBEDDING_FAMILIES: &[&str] = &["qwen3", "qwen2", "llama", "gemma3"];

/// Reads the [`EmbeddingSpec`] of a GGUF embedding model of a family in [`NATIVE_EMBEDDING_FAMILIES`], or `None`
/// when the file is a generative model (no pooling type, causal attention).
///
/// # Security
/// Unknown pooling types and `dense.*` tensors with impossible shapes are refused (CWE-754, CWE-20).
pub fn gguf_embedding_spec(
    gguf: &GgufFile,
    family: &str,
    hidden: usize,
    ctx: usize,
) -> Result<Option<EmbeddingSpec>> {
    let meta = |suffix: &str| gguf.get_meta(&format!("{family}.{suffix}"));
    let pooling = meta("pooling_type").and_then(|v| v.as_usize()).unwrap_or(0);
    let causal = meta("attention.causal")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    if pooling == 0 && causal {
        return Ok(None);
    }
    let pooling = match pooling {
        1 => "mean",
        2 => "cls",
        3 => "last",
        4 if family == "qwen3" => "rank",
        0 => return fmt_err("embedding model declares no pooling type"),
        other => {
            return fmt_err(format!(
                "embedding pooling type {other} is not supported (mean, cls, last are, and the yes/no head of a \
                 Qwen3 reranker)"
            ))
        }
    };
    let rank_template = match pooling {
        "rank" => Some(decoder_rank_template(gguf, family, hidden)?),
        _ => None,
    };
    // sentence-transformers Dense modules: `dense.0.weight`, `dense.1.weight`, ... chained from the model width.
    let mut dense = Vec::new();
    let mut width = hidden;
    for i in 0..8 {
        let name = format!("dense.{i}.weight");
        let Some(t) = gguf.tensors.iter().find(|t| t.name == name) else {
            break;
        };
        if t.row_major_shape.len() != 2
            || t.row_major_shape[1] != width
            || t.row_major_shape[0] == 0
        {
            return fmt_err(format!(
                "embedding projection '{name}' does not chain from width {width}"
            ));
        }
        width = t.row_major_shape[0];
        dense.push(name);
    }
    let window = meta("attention.sliding_window")
        .and_then(|v| v.as_usize())
        .filter(|&w| w > 0);
    let max_tokens = match (causal, window) {
        (false, Some(w)) => w.min(ctx),
        _ => ctx,
    }
    .clamp(1, 32_768);
    let flag = |k: &str| gguf.get_meta(k).and_then(|v| v.as_bool());
    Ok(Some(EmbeddingSpec {
        pooling: pooling.to_string(),
        causal,
        dense,
        max_tokens,
        add_eos: flag("tokenizer.ggml.add_eos_token").unwrap_or(false),
        add_bos: flag("tokenizer.ggml.add_bos_token").unwrap_or(true),
        rank_template,
    }))
}

/// Geometry of a vision encoder and its projector, read from a llama.cpp `clip` (mmproj) GGUF.
///
/// Two projectors over the same SigLIP ViT are defined: `gemma3` (4x4 average pool, soft-embedding RMS norm, linear
/// projection) and `idefics3` (SmolVLM / Idefics3: k x k pixel shuffle into one wide vector per token, then one
/// linear layer, NRT-5). [`VisionSpec::validate`] refuses anything else and any geometry outside fixed bounds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VisionSpec {
    /// Projector type (`clip.projector_type`): one of [`SUPPORTED_VISION_PROJECTORS`]. Pixtral (PRC-18) keeps one
    /// token per 16 x 16 patch (no merging), so its `tokens_per_image` is the full `(image_size / patch_size)^2` grid.
    pub projector: String,
    /// Square input image side in pixels (Gemma 3: 896).
    pub image_size: usize,
    /// Patch side in pixels (14).
    pub patch_size: usize,
    /// Encoder width (1152).
    pub hidden: usize,
    /// Encoder attention heads (16).
    pub heads: usize,
    /// Encoder MLP width (4304).
    pub ff: usize,
    /// Encoder blocks (27).
    pub layers: usize,
    /// LayerNorm / RMSNorm epsilon.
    pub eps: f32,
    /// Per-channel normalisation mean and std applied to `pixel / 255`.
    pub image_mean: [f32; 3],
    pub image_std: [f32; 3],
    /// Soft tokens per image after pooling or pixel shuffle (Gemma 3: 256; SmolVLM 512 px / 16 / 4: 64).
    pub tokens_per_image: usize,
    /// Text model width the projector outputs.
    pub projection_dim: usize,
    /// Qwen2.5-VL window attention (PRC-18): every `n`-th block (`(i + 1) % n == 0`) attends over the whole picture,
    /// the others only inside windows of [`Self::window_tokens`] merged tokens per side (`clip.vision.n_wa_pattern`).
    /// `None` for every other tower. Serde default keeps older manifests loadable.
    #[serde(default)]
    pub window_pattern: Option<usize>,
    /// Qwen3-VL DeepStack (PRC-18): vision block indices whose output, merged 2 x 2 by its own merger, is added to
    /// the text model's residual stream after text layer `k` for the `k`-th entry (picture tokens only). Empty for
    /// every other tower. Serde default keeps older manifests loadable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deepstack: Vec<usize>,
}

/// Vision projector types (`clip.projector_type`) with a native implementation.
pub const SUPPORTED_VISION_PROJECTORS: [&str; 6] = [
    "gemma3",
    "idefics3",
    "qwen2vl_merger",
    "qwen2.5vl_merger",
    "qwen3vl_merger",
    "pixtral",
];

impl VisionSpec {
    /// Side of the square window each soft token covers, in patches (Gemma 3: 4x4 average pool; Idefics3: the
    /// pixel-shuffle factor). `validate` guarantees it divides the patch grid exactly.
    pub fn merge_factor(&self) -> usize {
        let side = self.image_size / self.patch_size.max(1);
        let pooled = (self.tokens_per_image as f64).sqrt() as usize;
        side / pooled.max(1)
    }

    /// Whether the soft tokens of one image attend to each other in both directions in the text model (Gemma 3's
    /// `token_type_ids` mask). Idefics3 / SmolVLM feeds them causally like text.
    pub fn bidirectional_image_tokens(&self) -> bool {
        self.projector == "gemma3"
    }

    /// Whether the picture keeps its aspect ratio and its token count follows its size (Qwen2-VL: the picture is
    /// resized to multiples of `patch_size * merge` with at most `image_size^2` pixels, and each 2 x 2 patch window
    /// becomes one token). `tokens_per_image` is then the largest count, for a square picture.
    pub fn dynamic_resolution(&self) -> bool {
        matches!(
            self.projector.as_str(),
            "qwen2vl_merger" | "qwen2.5vl_merger" | "qwen3vl_merger"
        )
    }

    /// Qwen2.5-VL window side in merged tokens: the 112-pixel attention window (Hugging Face `window_size`, llama.cpp
    /// default) over 14-pixel patches merged 2 x 2.
    pub fn window_tokens(&self) -> usize {
        (112 / self.patch_size.max(1) / 2).max(1)
    }

    /// Checks the geometry against fixed bounds so a crafted file cannot request unbounded work or memory
    /// (CWE-400, CWE-190) or a shape the encoder does not implement (CWE-754).
    pub fn validate(&self, text_hidden: usize) -> Result<()> {
        // SECURITY: allow-list of projector types this runtime implements exactly (CWE-754).
        if !SUPPORTED_VISION_PROJECTORS.contains(&self.projector.as_str()) {
            return fmt_err(format!(
                "vision projector '{}' is not supported (supported: {})",
                self.projector,
                SUPPORTED_VISION_PROJECTORS.join(", ")
            ));
        }
        // 0 when patch_size is 0 (the config is then refused below).
        let patches_side = self.image_size.checked_div(self.patch_size).unwrap_or(0);
        let pooled_side = (self.tokens_per_image as f64).sqrt() as usize;
        let ok = (64..=2048).contains(&self.image_size)
            && (2..=64).contains(&self.patch_size)
            && self.image_size.is_multiple_of(self.patch_size)
            && (1..=4096).contains(&self.hidden)
            && (1..=64).contains(&self.heads)
            && self.hidden.is_multiple_of(self.heads)
            && (1..=16384).contains(&self.ff)
            && (1..=64).contains(&self.layers)
            && self.eps.is_finite()
            && self.eps > 0.0
            && self.image_std.iter().all(|s| s.is_finite() && *s > 0.0)
            && self.image_mean.iter().all(|m| m.is_finite())
            && pooled_side > 0
            && pooled_side * pooled_side == self.tokens_per_image
            && patches_side.is_multiple_of(pooled_side)
            && self.projection_dim == text_hidden
            // SECURITY: a window pattern only on the tower that implements it, and within the block count (CWE-20).
            && match self.window_pattern {
                None => true,
                Some(n) => self.projector == "qwen2.5vl_merger" && (1..=self.layers).contains(&n),
            }
            // SECURITY: DeepStack layers only on Qwen3-VL, strictly ascending, inside the block count, at most 8
            // (bounds the extra per-token work in the text model, CWE-400 / CWE-20).
            && (self.deepstack.is_empty()
                || (self.projector == "qwen3vl_merger"
                    && self.deepstack.len() <= 8
                    && self.deepstack.windows(2).all(|w| w[0] < w[1])
                    && self.deepstack.iter().all(|&i| i < self.layers)))
            // SECURITY: Pixtral merges no patches (Pixtral 12B) or 2 x 2 (Mistral 3, PRC-18b) and needs a head width the
            // axial 2-D rotary split covers (four equal quarters, CWE-20).
            && (self.projector != "pixtral"
                || ((pooled_side == patches_side || pooled_side * 2 == patches_side)
                    && (self.hidden / self.heads).is_multiple_of(4)));
        if !ok {
            return fmt_err("vision encoder geometry is outside the supported bounds");
        }
        Ok(())
    }
}

/// Geometry of a Whisper-style audio encoder plus its projector into the text model (NRT-8), read from a llama.cpp
/// `clip` GGUF with `clip.has_audio_encoder` (Voxtral: 128 mel bins, 32 blocks 1280 wide, 4-frame stacking into a
/// two-layer MLP to the text width; Qwen2-Audio `qwen2a` (PRC-21): the same encoder, a stride-2 average pool before
/// the final LayerNorm and one linear layer with bias to the text width).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AudioSpec {
    /// Projector type (`clip.projector_type`): `"voxtral"` or `"qwen2a"`.
    pub projector: String,
    /// Log-mel bins per frame (128).
    pub n_mels: usize,
    /// Encoder width (1280).
    pub hidden: usize,
    /// Encoder attention heads (20).
    pub heads: usize,
    /// Encoder MLP width (5120).
    pub ff: usize,
    /// Encoder blocks (32).
    pub layers: usize,
    /// LayerNorm epsilon.
    pub eps: f32,
    /// Encoder frames per window after the stride-2 convolution (1500 for a 30 s Whisper window).
    pub max_positions: usize,
    /// Consecutive encoder frames that become one soft token: concatenated for Voxtral
    /// (`clip.audio.projector.stack_factor`, 4), averaged for Qwen2-Audio (the fixed stride-2 pool, 2).
    pub stack_factor: usize,
    /// Text model width the projector outputs.
    pub projection_dim: usize,
}

/// Audio projector types (`clip.projector_type`) with a native implementation (NRT-8).
pub const SUPPORTED_AUDIO_PROJECTORS: [&str; 3] = ["voxtral", "qwen2a", "gemma3na"];

impl AudioSpec {
    /// Soft tokens one 30 s window becomes (Voxtral: 1500 / 4 = 375).
    pub fn tokens_per_window(&self) -> usize {
        self.max_positions / self.stack_factor.max(1)
    }

    /// Checks the geometry against fixed bounds so a crafted file cannot request unbounded work or memory
    /// (CWE-400, CWE-190) or a shape the encoder does not implement (CWE-754).
    pub fn validate(&self, text_hidden: usize) -> Result<()> {
        // SECURITY: allow-list of projector types this runtime implements exactly (CWE-754).
        if !SUPPORTED_AUDIO_PROJECTORS.contains(&self.projector.as_str()) {
            return fmt_err(format!(
                "audio projector '{}' is not supported (supported: {})",
                self.projector,
                SUPPORTED_AUDIO_PROJECTORS.join(", ")
            ));
        }
        let ok = (64..=256).contains(&self.n_mels)
            && (1..=4096).contains(&self.hidden)
            && (1..=64).contains(&self.heads)
            && self.hidden.is_multiple_of(self.heads)
            && (1..=16384).contains(&self.ff)
            && (1..=64).contains(&self.layers)
            && self.eps.is_finite()
            && self.eps > 0.0
            && (1..=16).contains(&self.stack_factor)
            && self.projection_dim == text_hidden
            && if self.projector == "gemma3na" {
                // PRC-21b Gemma 3n USM: one clip of at most 30 s, 2997 mel frames quartered by two stride-2
                // convolutions to 750, every 4th kept (188 soft tokens; 750 is not a multiple of 4).
                self.max_positions == 750 && self.stack_factor == 4
            } else {
                // Whisper windows: 30 s of 10 ms frames, halved by the stride-2 convolution.
                self.max_positions == 1500
                    // Qwen2-Audio's pool is fixed at stride 2 (Hugging Face `AvgPool1d(2, 2)`).
                    && (self.projector != "qwen2a" || self.stack_factor == 2)
                    && self.max_positions.is_multiple_of(self.stack_factor)
            };
        if !ok {
            return fmt_err("audio encoder geometry is outside the supported bounds");
        }
        Ok(())
    }
}

impl ArchVariant {
    /// `true` when nothing differs from the plain Llama graph.
    pub fn is_plain(&self) -> bool {
        *self == Self::default()
    }

    /// The layer whose KV cache layer `index` reads: itself, or for a KV-shared layer (Gemma 4) the last layer of the
    /// same kind (sliding or global) before `kv_shared_from`. `None` when that source would not exist.
    pub fn kv_source_layer(&self, index: usize) -> Option<usize> {
        match self.kv_shared_from {
            Some(n) if index >= n => {
                n.checked_sub(if self.is_sliding_layer(index) { 2 } else { 1 })
            }
            _ => Some(index),
        }
    }

    /// `true` when layer `index` uses sliding-window attention.
    pub fn is_sliding_layer(&self, index: usize) -> bool {
        match (self.sliding_window, self.sliding_window_pattern) {
            (None, _) => false,
            (Some(_), None) => true,
            (Some(_), Some(n)) => n > 0 && index % n < n - 1,
        }
    }
}

/// Execution kind for a single layer in the `.nexus` heterogeneous layer graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LayerKind {
    /// Grouped-Query Attention + SwiGLU dense MLP.
    AttentionMlp,
    /// Grouped-Query Attention + Sparse Top-k MoE experts.
    AttentionMoe,
    /// Mamba / Selective State-Space Model layer with $O(1)$ recurrent state.
    MambaSsm,
    /// Mamba-2 mixer (SSD, per-head scalar decay, grouped `B`/`C`, gated grouped RMS norm) behind the `attn_norm`
    /// pre-norm, followed by the layer's own FFN when it has one: dense SwiGLU, or MoE with an optional shared
    /// expert (Granite 4 hybrid; mock audit MA-25).
    Mamba2,
    /// Gated DeltaNet linear attention ([`GatedDeltaSpec`]) behind the `attn_norm` pre-norm, then the layer's FFN
    /// (dense SwiGLU, or MoE with a gated shared expert) behind `ffn_norm` (Qwen3.5; llama.cpp `qwen35`).
    GatedDeltaNet,
    /// LFM2 gated short convolution (NRT-3, llama.cpp `lfm2`) behind the `attn_norm` pre-norm: `in_proj` gives
    /// `B, C, x`; `C * causal_depthwise_conv(B * x)` (kernel `L`, no bias) goes through `out_proj`; then the dense
    /// SwiGLU FFN behind `ffn_norm`. Roles `sc_in`, `sc_conv`, `sc_out`.
    ShortConv,
}

/// Declarative per-layer execution descriptor referencing canonical `.nexus` tensor names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerDescriptor {
    /// Zero-based layer index.
    pub index: usize,
    /// Layer execution operator graph kind.
    pub kind: LayerKind,
    /// Maps layer-local role (e.g., `"q_proj"`, `"router"`, `"expert.0.gate_proj"`, `"a_log"`)
    /// to canonical tensor name in `NexusManifest::tensors`.
    pub tensors: BTreeMap<String, String>,
    /// Number of experts in this layer (for [`LayerKind::AttentionMoe`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub num_experts: Option<usize>,
    /// Top-k active experts routed per token (for [`LayerKind::AttentionMoe`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_k: Option<usize>,
    /// Mamba/SSM `d_inner` (for [`LayerKind::MambaSsm`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssm_d_inner: Option<usize>,
    /// Mamba/SSM `d_conv` (for [`LayerKind::MambaSsm`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssm_d_conv: Option<usize>,
    /// Mamba/SSM `d_state` (for [`LayerKind::MambaSsm`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssm_d_state: Option<usize>,
    /// Mamba/SSM `dt_rank` (for [`LayerKind::MambaSsm`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssm_dt_rank: Option<usize>,
}

/// Determines whether a canonical tensor should be preserved in high precision (`F16`/`F32`)
/// under `QuantPolicy::TernaryHybrid` to prevent catastrophic perplexity collapse.
///
/// Preserves: embeddings, RMSNorm weights, `lm_head` (`output.weight`), MoE router gates,
/// biases, and SSM state/conv/time-step parameters (`conv1d`, `a_log`, `d_skip`, `x_proj`, `dt_proj`).
pub fn is_sensitive_tensor(canonical_name: &str, role: Option<&str>) -> bool {
    if canonical_name == "token_embd.weight"
        || canonical_name == "output_norm.weight"
        || canonical_name == "output.weight"
        || canonical_name.ends_with(".bias")
        || canonical_name.contains("_norm")
        || canonical_name.contains(".norm.")
        || canonical_name.contains("moe.router")
        || canonical_name.contains("ssm.conv1d")
        || canonical_name.contains("ssm.a_log")
        || canonical_name.contains("ssm.d_skip")
        || canonical_name.contains("ssm.dt_proj")
        || canonical_name.contains("ssm.x_proj")
    {
        return true;
    }
    if let Some(r) = role {
        return matches!(
            r,
            "attn_norm"
                | "ffn_norm"
                | "post_attn_norm"
                | "post_ffn_norm"
                | "ssm_norm"
                | "router"
                | "conv1d_weight"
                | "conv1d_bias"
                | "x_proj"
                | "dt_proj_weight"
                | "dt_proj_bias"
                | "a_log"
                | "d_skip"
        );
    }
    false
}

/// `true` when a tensor that sits inside a transformer layer (`blk.N.` or `layers.N.`) was not mapped to any layer role
/// by [`canonicalize_tensor_name`]. The compiler stores such a tensor but the engine never reads it, so the compiled
/// model silently computes something different from the source (found with Qwen2.5 attention biases, RRW1-01).
/// Rotary frequency buffers are recomputed from the config and are never weights, and packed expert tensors (`_exps`)
/// are handled by the compiler separately, so both are exempt.
pub fn is_unmapped_layer_tensor(raw: &str, layer_role: &Option<(usize, String)>) -> bool {
    if layer_role.is_some() || raw.ends_with(".inv_freq") || raw.contains("_exps.") {
        return false;
    }
    let after = |marker: &str| -> bool {
        raw.find(marker)
            .map(|i| {
                raw[i + marker.len()..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_digit())
            })
            .unwrap_or(false)
    };
    after("blk.") || after("layers.")
}

/// `true` for a tensor of a vision or audio tower or of the multimodal projector that a vision-language GGUF carries
/// next to its text model (llama.cpp prefixes `v.`, `mm.` and `a.`; HF prefixes `vision_tower.`, `visual.`,
/// `multi_modal_projector.`). Gemma 3, Qwen3-VL and Ministral 3 from Ollama ship this way.
///
/// The native graph is text-only, so the compiler leaves these tensors out and the converted model answers text
/// prompts only; the text model's own tensors are all still checked and mapped. Leaving them out is safe because
/// the text graph never reads them: in llama.cpp they only feed image or audio embeddings into the token stream.
///
/// # Security
/// The prefixes are an exact allow-list, so a tensor inside a text layer (`blk.N.`, `layers.N.`) can never be
/// skipped by this rule and the unmapped-tensor check stays fail-closed for the text model (CWE-754, NIST SI-10).
pub fn is_multimodal_tower_tensor(raw: &str) -> bool {
    const PREFIXES: [&str; 10] = [
        "v.",
        "mm.",
        "a.",
        "vision_tower.",
        "model.vision_tower.",
        "visual.",
        "model.visual.",
        "multi_modal_projector.",
        "model.multi_modal_projector.",
        "vision_model.",
    ];
    PREFIXES.iter().any(|p| raw.starts_with(p))
}

/// The model family a safetensors folder names (`config.json` `model_type`, else the file's own metadata), in
/// lower case. Hugging Face's `gemma2` is the only family whose tensors need [`gemma2_safetensors_name`].
pub(crate) fn safetensors_family(st: &SafetensorsModel) -> Option<String> {
    st.config_json
        .as_ref()
        .and_then(|c| c.get("model_type"))
        .and_then(|v| v.as_str())
        .or_else(|| st.metadata.get("architecture").map(String::as_str))
        .map(str::to_lowercase)
}

/// The GGUF name of a Gemma 2 tensor from a Hugging Face checkpoint (LTX-E31, closes MA-23 for Gemma 2).
///
/// Gemma 2 has four norms per layer, and `post_attention_layernorm` is the one AFTER attention, while in every other
/// family that name means the norm before the feed-forward part. A checkpoint of the bare text model (without the
/// chat head) also has no `model.` prefix. Names this function does not know are returned as they are, so the
/// unmapped-tensor check still refuses them (CWE-754).
pub(crate) fn gemma2_safetensors_name(raw: &str) -> String {
    let name = raw.strip_prefix("model.").unwrap_or(raw);
    match name {
        "embed_tokens.weight" => return "token_embd.weight".into(),
        "norm.weight" => return "output_norm.weight".into(),
        _ => {}
    }
    let layer = name
        .strip_prefix("layers.")
        .and_then(|rest| rest.split_once('.'))
        .filter(|(i, _)| i.parse::<usize>().is_ok());
    let tail = match layer.map(|(_, tail)| tail) {
        Some("post_attention_layernorm.weight") => "post_attention_norm.weight",
        Some("pre_feedforward_layernorm.weight") => "ffn_norm.weight",
        Some("post_feedforward_layernorm.weight") => "post_ffw_norm.weight",
        Some(_) => return name.into(),
        None => return raw.into(),
    };
    let index = layer.map_or("", |(i, _)| i);
    format!("blk.{index}.{tail}")
}

/// What a Gemma 2 checkpoint needs beyond the shared geometry; the values of [`gguf_variant`] for `gemma2`, read
/// from `config.json`.
///
/// # Security
/// CWE-20 / CWE-754: another activation than the one the native graph has, or a scale that is not a positive
/// number, is refused instead of being replaced by a default.
fn gemma2_safetensors_variant(
    cfg: &serde_json::Value,
    hidden: usize,
    head_dim: usize,
    ctx: usize,
) -> Result<ArchVariant> {
    let activation = cfg
        .get("hidden_activation")
        .or_else(|| cfg.get("hidden_act"))
        .and_then(|v| v.as_str());
    if !matches!(activation, Some("gelu_pytorch_tanh")) {
        return fmt_err("gemma2 config.json: hidden_activation must be gelu_pytorch_tanh");
    }
    // A cap may be absent or null (none), but a number must be usable.
    let positive = |key: &str| -> Result<Option<f32>> {
        match cfg.get(key) {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(v) => match v.as_f64() {
                Some(x) if x.is_finite() && x > 0.0 => Ok(Some(x as f32)),
                _ => fmt_err(format!(
                    "gemma2 config.json: {key} must be a positive number"
                )),
            },
        }
    };
    let window = cfg
        .get("sliding_window")
        .and_then(|v| v.as_u64())
        .and_then(|w| usize::try_from(w).ok())
        .filter(|&w| w > 0 && w < ctx);
    Ok(ArchVariant {
        embed_scale: Some((hidden as f32).sqrt()),
        ffn_activation: Some("gelu_tanh".into()),
        attn_softcap: positive("attn_logit_softcapping")?,
        final_softcap: positive("final_logit_softcapping")?,
        sliding_window: window,
        sliding_window_pattern: window.map(|_| 2),
        // Only the 27B model divides by another number than the head size.
        attn_scale: positive("query_pre_attn_scalar")?
            .filter(|q| *q != head_dim as f32)
            .map(|q| 1.0 / q.sqrt()),
        ..ArchVariant::default()
    })
}

/// Checks the tensors of a source file for unmapped layer tensors. Refuses (fail closed) unless
/// `NEXUS_ALLOW_UNMAPPED_TENSORS=1`, in which case it warns on stderr and continues (the output is then NOT
/// equivalent to the source). `names` are raw source tensor names.
pub fn check_unmapped_layer_tensors<'a>(names: impl Iterator<Item = &'a str>) -> Result<()> {
    let bad: Vec<String> = names
        // Vision/audio tower tensors are left out of the text model on purpose, see `is_multimodal_tower_tensor`.
        .filter(|n| !is_multimodal_tower_tensor(n))
        .filter(|n| is_unmapped_layer_tensor(n, &canonicalize_tensor_name(n).1))
        .take(8)
        .map(str::to_owned)
        .collect();
    if bad.is_empty() {
        return Ok(());
    }
    if std::env::var("NEXUS_ALLOW_UNMAPPED_TENSORS")
        .ok()
        .as_deref()
        == Some("1")
    {
        eprintln!("warning: {} layer tensor(s) are not supported by the native graph and will be ignored (e.g. {:?}); the compiled model is NOT equivalent to the source", bad.len(), bad);
        return Ok(());
    }
    fmt_err(format!(
        "source has layer tensors the native graph does not implement (e.g. {:?}); compiling would silently change the model. Set NEXUS_ALLOW_UNMAPPED_TENSORS=1 to compile anyway (INSECURE: output not equivalent)",
        bad
    ))
}

/// Normalizes a raw GGUF or HuggingFace tensor name into `(canonical_name, Option<(layer_idx, role)>)`.
///
/// Supports Llama, Qwen2, Mistral, Gemma, Phi3, Mixtral, DeepSeek, Qwen2-MoE, Mamba, Mamba2, and Jamba naming conventions.
pub fn canonicalize_tensor_name(raw: &str) -> (String, Option<(usize, String)>) {
    // 1. Top-level embeddings, final norm, and output head.
    match raw {
        "token_embd.weight"
        | "model.embed_tokens.weight"
        | "backbone.embeddings.weight"
        | "backbone.embedding.weight"
        | "transformer.wte.weight"
        | "embeddings.weight" => return ("token_embd.weight".to_string(), None),
        "output_norm.weight"
        | "model.norm.weight"
        | "model.final_layernorm.weight"
        | "backbone.norm_f.weight"
        | "transformer.ln_f.weight"
        | "norm_f.weight" => return ("output_norm.weight".to_string(), None),
        "output.weight" | "lm_head.weight" => return ("output.weight".to_string(), None),
        _ => {}
    }

    // 2. GGUF block naming: `blk.{idx}.{rest}`
    if let Some(rest) = raw.strip_prefix("blk.") {
        if let Some((idx_str, tail)) = rest.split_once('.') {
            if let Ok(idx) = idx_str.parse::<usize>() {
                if let Some((canon, role)) = map_gguf_layer_tail(idx, tail) {
                    return (canon, Some((idx, role)));
                }
            }
        }
    }

    // 3. HuggingFace layer naming: `(model|backbone|transformer).(layers|h).{idx}.{rest}`
    for prefix in [
        "model.layers.",
        "backbone.layers.",
        "transformer.h.",
        "layers.",
    ] {
        if let Some(rest) = raw.strip_prefix(prefix) {
            if let Some((idx_str, tail)) = rest.split_once('.') {
                if let Ok(idx) = idx_str.parse::<usize>() {
                    if let Some((canon, role)) = map_hf_layer_tail(idx, tail) {
                        return (canon, Some((idx, role)));
                    }
                }
            }
        }
    }

    (raw.to_string(), None)
}

fn map_gguf_layer_tail(idx: usize, tail: &str) -> Option<(String, String)> {
    let direct = match tail {
        "attn_norm.weight" => Some((format!("layers.{idx}.attn_norm.weight"), "attn_norm".into())),
        "attn_q_norm.weight" => Some((format!("layers.{idx}.attn.q_norm.weight"), "q_norm".into())),
        "attn_k_norm.weight" => Some((format!("layers.{idx}.attn.k_norm.weight"), "k_norm".into())),
        "attn_q.weight" => Some((format!("layers.{idx}.attn.q_proj.weight"), "q_proj".into())),
        "attn_q.bias" => Some((format!("layers.{idx}.attn.q_proj.bias"), "q_bias".into())),
        "attn_k.weight" => Some((format!("layers.{idx}.attn.k_proj.weight"), "k_proj".into())),
        "attn_k.bias" => Some((format!("layers.{idx}.attn.k_proj.bias"), "k_bias".into())),
        "attn_v.weight" => Some((format!("layers.{idx}.attn.v_proj.weight"), "v_proj".into())),
        "attn_v.bias" => Some((format!("layers.{idx}.attn.v_proj.bias"), "v_bias".into())),
        "attn_output.weight" => Some((format!("layers.{idx}.attn.o_proj.weight"), "o_proj".into())),
        "attn_output.bias" => Some((format!("layers.{idx}.attn.o_proj.bias"), "o_bias".into())),
        // gpt-oss attention sinks: one learned logit per head that joins the softmax (MA-24).
        "attn_sinks.weight" => Some((format!("layers.{idx}.attn.sinks"), "attn_sinks".into())),
        "ffn_gate_inp.bias" => Some((
            format!("layers.{idx}.moe.router.bias"),
            "router_bias".into(),
        )),
        // DeepSeek-V2/V3 multi-head latent attention (NRT-3). Names follow the HF checkpoints so that LoRA targets
        // match the `.nxu` allow-list (`q_a_proj`, `q_b_proj`, `kv_a_proj_with_mqa`, `kv_b_proj`).
        "attn_q_a.weight" => Some((
            format!("layers.{idx}.attn.q_a_proj.weight"),
            "q_a_proj".into(),
        )),
        "attn_q_a_norm.weight" => Some((
            format!("layers.{idx}.attn.q_a_norm.weight"),
            "q_a_norm".into(),
        )),
        "attn_q_b.weight" => Some((
            format!("layers.{idx}.attn.q_b_proj.weight"),
            "q_b_proj".into(),
        )),
        "attn_kv_a_mqa.weight" => Some((
            format!("layers.{idx}.attn.kv_a_proj_with_mqa.weight"),
            "kv_a_proj_with_mqa".into(),
        )),
        "attn_kv_a_norm.weight" => Some((
            format!("layers.{idx}.attn.kv_a_norm.weight"),
            "kv_a_norm".into(),
        )),
        "attn_kv_b.weight" => Some((
            format!("layers.{idx}.attn.kv_b_proj.weight"),
            "kv_b_proj".into(),
        )),
        // DeepSeek-V3 selection bias: added to the sigmoid scores to choose experts, never to their weights.
        "exp_probs_b.bias" => Some((
            format!("layers.{idx}.moe.router.select_bias"),
            "expert_select_bias".into(),
        )),
        // Fused Q/K/V (Phi-3/4): split into q/k/v_proj by the compiler, see `fused_parts`.
        "attn_qkv.weight" => Some((
            format!("layers.{idx}.attn.qkv_proj.weight"),
            "qkv_proj".into(),
        )),
        "attn_qkv.bias" => Some((
            format!("layers.{idx}.attn.qkv_proj.bias"),
            "qkv_bias".into(),
        )),
        // Gemma 2/3 sandwich norms, applied to the attention and MLP outputs before the residual add.
        "post_attention_norm.weight" => Some((
            format!("layers.{idx}.post_attn_norm.weight"),
            "post_attn_norm".into(),
        )),
        "post_ffw_norm.weight" => Some((
            format!("layers.{idx}.post_ffn_norm.weight"),
            "post_ffn_norm".into(),
        )),
        "ffn_norm.weight" => Some((format!("layers.{idx}.ffn_norm.weight"), "ffn_norm".into())),
        "ffn_gate.weight" => Some((
            format!("layers.{idx}.mlp.gate_proj.weight"),
            "gate_proj".into(),
        )),
        "ffn_up.weight" => Some((format!("layers.{idx}.mlp.up_proj.weight"), "up_proj".into())),
        "ffn_down.weight" => Some((
            format!("layers.{idx}.mlp.down_proj.weight"),
            "down_proj".into(),
        )),
        "ffn_gate_inp.weight" => Some((format!("layers.{idx}.moe.router.weight"), "router".into())),
        // Qwen2-MoE / Qwen3.5-MoE shared-expert gate: one vector, `sigmoid(w . x)` scales the shared expert.
        "ffn_gate_inp_shexp.weight" => Some((
            format!("layers.{idx}.moe.shared.gate_inp"),
            "shared.gate_inp".into(),
        )),
        // LFM2 gated short convolution (NRT-3): input projection to `B, C, x`, depthwise causal conv, output projection.
        "shortconv.in_proj.weight" => Some((
            format!("layers.{idx}.shortconv.in_proj.weight"),
            "sc_in".into(),
        )),
        "shortconv.conv.weight" => Some((
            format!("layers.{idx}.shortconv.conv.weight"),
            "sc_conv".into(),
        )),
        "shortconv.out_proj.weight" => Some((
            format!("layers.{idx}.shortconv.out_proj.weight"),
            "sc_out".into(),
        )),
        // Gated DeltaNet (Qwen3.5), separate-tensor layout: output gate `z`, write strength `beta`, decay `alpha`.
        "attn_gate.weight" => Some((format!("layers.{idx}.gdn.in_proj_z.weight"), "gdn_z".into())),
        "ssm_beta.weight" => Some((
            format!("layers.{idx}.gdn.in_proj_b.weight"),
            "gdn_beta".into(),
        )),
        "ssm_alpha.weight" => Some((
            format!("layers.{idx}.gdn.in_proj_a.weight"),
            "gdn_alpha".into(),
        )),
        // Fused Gated DeltaNet inputs: split into the parts above by the compiler (`fused_parts`); named here so the
        // unmapped-tensor guard knows them.
        "attn_qkv_gate.weight" => Some((
            format!("layers.{idx}.gdn.in_proj_qkvz.weight"),
            "gdn_qkvz".into(),
        )),
        "ssm_beta_alpha.weight" => Some((
            format!("layers.{idx}.gdn.in_proj_ba.weight"),
            "gdn_ba".into(),
        )),
        // Dense MLP biases (Granite Code, an IBM `llama` GGUF with biased projections): added after each projection.
        "ffn_gate.bias" => Some((
            format!("layers.{idx}.mlp.gate_proj.bias"),
            "gate_bias".into(),
        )),
        "ffn_up.bias" => Some((format!("layers.{idx}.mlp.up_proj.bias"), "up_bias".into())),
        "ffn_down.bias" => Some((
            format!("layers.{idx}.mlp.down_proj.bias"),
            "down_bias".into(),
        )),
        // Gemma 4: one scalar that multiplies the whole residual stream at the end of the layer.
        "layer_output_scale.weight" => {
            Some((format!("layers.{idx}.out_scale"), "out_scale".into()))
        }
        // Gemma 4 E2B/E4B per-layer embeddings (NRT-3): input gate, projection back to the hidden size, and its norm.
        "inp_gate.weight" => Some((format!("layers.{idx}.ple.gate.weight"), "ple_gate".into())),
        "proj.weight" => Some((format!("layers.{idx}.ple.proj.weight"), "ple_proj".into())),
        "post_norm.weight" => Some((
            format!("layers.{idx}.ple.post_norm.weight"),
            "ple_post_norm".into(),
        )),
        // Gemma 3n (PRC-21b): AltUp predict/correct coefficients, router and its norm, correction scale, and the
        // Laurel low-rank residual branch.
        "altup_correct_coef.weight" => Some((
            format!("layers.{idx}.altup.correct_coef.weight"),
            "altup_correct_coef".into(),
        )),
        "altup_correct_scale.weight" => Some((
            format!("layers.{idx}.altup.correct_scale.weight"),
            "altup_correct_scale".into(),
        )),
        "altup_predict_coef.weight" => Some((
            format!("layers.{idx}.altup.predict_coef.weight"),
            "altup_predict_coef".into(),
        )),
        "altup_router.weight" => Some((
            format!("layers.{idx}.altup.router.weight"),
            "altup_router".into(),
        )),
        "altup_router_norm.weight" => Some((
            format!("layers.{idx}.altup.router_norm.weight"),
            "altup_router_norm".into(),
        )),
        "laurel_l.weight" => Some((format!("layers.{idx}.laurel.l.weight"), "laurel_l".into())),
        "laurel_r.weight" => Some((format!("layers.{idx}.laurel.r.weight"), "laurel_r".into())),
        "laurel_post_norm.weight" => Some((
            format!("layers.{idx}.laurel.post_norm.weight"),
            "laurel_post_norm".into(),
        )),
        // Gemma 4 26B-A4B MoE (NRT-3): router input scale, per-expert output scale, and the norms around the dense
        // MLP (`post_ffn_norm_1`) and the expert block (`pre_ffn_norm_2`, `post_ffn_norm_2`).
        "ffn_gate_inp.scale" => Some((
            format!("layers.{idx}.moe.router.scale"),
            "router_scale".into(),
        )),
        "ffn_down_exps.scale" => Some((
            format!("layers.{idx}.moe.experts.scale"),
            "expert_scale".into(),
        )),
        "pre_ffw_norm_2.weight" => Some((
            format!("layers.{idx}.pre_ffn_norm_2.weight"),
            "pre_ffn_norm_2".into(),
        )),
        "post_ffw_norm_1.weight" => Some((
            format!("layers.{idx}.post_ffn_norm_1.weight"),
            "post_ffn_norm_1".into(),
        )),
        "post_ffw_norm_2.weight" => Some((
            format!("layers.{idx}.post_ffn_norm_2.weight"),
            "post_ffn_norm_2".into(),
        )),
        // Shared expert (Granite 4 hybrid MoE, Qwen2-MoE style): a dense SwiGLU added to every token's MoE output.
        "ffn_gate_shexp.weight" => Some((
            format!("layers.{idx}.moe.shared.gate_proj.weight"),
            "shared.gate_proj".into(),
        )),
        "ffn_up_shexp.weight" => Some((
            format!("layers.{idx}.moe.shared.up_proj.weight"),
            "shared.up_proj".into(),
        )),
        "ffn_down_shexp.weight" => Some((
            format!("layers.{idx}.moe.shared.down_proj.weight"),
            "shared.down_proj".into(),
        )),
        // GGUF Mamba/SSM tensors
        "ssm_norm.weight" => Some((format!("layers.{idx}.ssm_norm.weight"), "ssm_norm".into())),
        "ssm_in.weight" => Some((format!("layers.{idx}.ssm.in_proj.weight"), "in_proj".into())),
        "ssm_conv1d.weight" => Some((
            format!("layers.{idx}.ssm.conv1d.weight"),
            "conv1d_weight".into(),
        )),
        "ssm_conv1d.bias" => Some((
            format!("layers.{idx}.ssm.conv1d.bias"),
            "conv1d_bias".into(),
        )),
        "ssm_x.weight" => Some((format!("layers.{idx}.ssm.x_proj.weight"), "x_proj".into())),
        "ssm_dt.weight" => Some((
            format!("layers.{idx}.ssm.dt_proj.weight"),
            "dt_proj_weight".into(),
        )),
        "ssm_dt.bias" => Some((
            format!("layers.{idx}.ssm.dt_proj.bias"),
            "dt_proj_bias".into(),
        )),
        "ssm_a" => Some((format!("layers.{idx}.ssm.a_log"), "a_log".into())),
        "ssm_d" => Some((format!("layers.{idx}.ssm.d_skip"), "d_skip".into())),
        "ssm_out.weight" => Some((
            format!("layers.{idx}.ssm.out_proj.weight"),
            "out_proj".into(),
        )),
        _ => None,
    };
    if direct.is_some() {
        return direct;
    }

    // Per-expert GGUF tensors: `ffn_{gate|up|down}.{e}.weight`
    for (prefix, role_suffix) in [
        ("ffn_gate.", "gate_proj"),
        ("ffn_up.", "up_proj"),
        ("ffn_down.", "down_proj"),
    ] {
        if let Some(rem) = tail.strip_prefix(prefix) {
            if let Some(e_str) = rem.strip_suffix(".weight") {
                if let Ok(e) = e_str.parse::<usize>() {
                    return Some((
                        format!("layers.{idx}.moe.experts.{e}.{role_suffix}.weight"),
                        format!("expert.{e}.{role_suffix}"),
                    ));
                }
            }
        }
    }
    None
}

fn map_hf_layer_tail(idx: usize, tail: &str) -> Option<(String, String)> {
    // Attention + Norms + Dense MLP
    let direct = match tail {
        "input_layernorm.weight" | "attn_norm.weight" => {
            Some((format!("layers.{idx}.attn_norm.weight"), "attn_norm".into()))
        }
        "self_attn.q_norm.weight" | "attn.q_norm.weight" => {
            Some((format!("layers.{idx}.attn.q_norm.weight"), "q_norm".into()))
        }
        "self_attn.k_norm.weight" | "attn.k_norm.weight" => {
            Some((format!("layers.{idx}.attn.k_norm.weight"), "k_norm".into()))
        }
        "self_attn.q_proj.weight" | "attn.q_proj.weight" => {
            Some((format!("layers.{idx}.attn.q_proj.weight"), "q_proj".into()))
        }
        "mlp.gate_proj.bias" => Some((
            format!("layers.{idx}.mlp.gate_proj.bias"),
            "gate_bias".into(),
        )),
        "mlp.up_proj.bias" => Some((format!("layers.{idx}.mlp.up_proj.bias"), "up_bias".into())),
        "mlp.down_proj.bias" => Some((
            format!("layers.{idx}.mlp.down_proj.bias"),
            "down_bias".into(),
        )),
        "self_attn.q_proj.bias" | "attn.q_proj.bias" => {
            Some((format!("layers.{idx}.attn.q_proj.bias"), "q_bias".into()))
        }
        "self_attn.k_proj.weight" | "attn.k_proj.weight" => {
            Some((format!("layers.{idx}.attn.k_proj.weight"), "k_proj".into()))
        }
        "self_attn.k_proj.bias" | "attn.k_proj.bias" => {
            Some((format!("layers.{idx}.attn.k_proj.bias"), "k_bias".into()))
        }
        "self_attn.v_proj.weight" | "attn.v_proj.weight" => {
            Some((format!("layers.{idx}.attn.v_proj.weight"), "v_proj".into()))
        }
        "self_attn.v_proj.bias" | "attn.v_proj.bias" => {
            Some((format!("layers.{idx}.attn.v_proj.bias"), "v_bias".into()))
        }
        "self_attn.o_proj.weight" | "attn.o_proj.weight" => {
            Some((format!("layers.{idx}.attn.o_proj.weight"), "o_proj".into()))
        }
        "post_attention_layernorm.weight" | "pre_ff_layernorm.weight" | "ffn_norm.weight" => {
            Some((format!("layers.{idx}.ffn_norm.weight"), "ffn_norm".into()))
        }
        "mlp.gate_proj.weight" | "feed_forward.gate_proj.weight" => Some((
            format!("layers.{idx}.mlp.gate_proj.weight"),
            "gate_proj".into(),
        )),
        "mlp.up_proj.weight" | "feed_forward.up_proj.weight" => {
            Some((format!("layers.{idx}.mlp.up_proj.weight"), "up_proj".into()))
        }
        "mlp.down_proj.weight" | "feed_forward.down_proj.weight" => Some((
            format!("layers.{idx}.mlp.down_proj.weight"),
            "down_proj".into(),
        )),
        // MoE router gates (Mixtral / Qwen2-MoE / DeepSeek)
        "block_sparse_moe.gate.weight"
        | "mlp.gate.weight"
        | "feed_forward.router.weight"
        | "moe.router.weight" => Some((format!("layers.{idx}.moe.router.weight"), "router".into())),
        // Mamba / Jamba SSM norm & projections
        "norm.weight" | "ssm_norm.weight" => {
            Some((format!("layers.{idx}.ssm_norm.weight"), "ssm_norm".into()))
        }
        "mixer.in_proj.weight" | "mamba.in_proj.weight" | "ssm.in_proj.weight" => {
            Some((format!("layers.{idx}.ssm.in_proj.weight"), "in_proj".into()))
        }
        "mixer.conv1d.weight" | "mamba.conv1d.weight" | "ssm.conv1d.weight" => Some((
            format!("layers.{idx}.ssm.conv1d.weight"),
            "conv1d_weight".into(),
        )),
        "mixer.conv1d.bias" | "mamba.conv1d.bias" | "ssm.conv1d.bias" => Some((
            format!("layers.{idx}.ssm.conv1d.bias"),
            "conv1d_bias".into(),
        )),
        "mixer.x_proj.weight" | "mamba.x_proj.weight" | "ssm.x_proj.weight" => {
            Some((format!("layers.{idx}.ssm.x_proj.weight"), "x_proj".into()))
        }
        "mixer.dt_proj.weight" | "mamba.dt_proj.weight" | "ssm.dt_proj.weight" => Some((
            format!("layers.{idx}.ssm.dt_proj.weight"),
            "dt_proj_weight".into(),
        )),
        "mixer.dt_proj.bias" | "mamba.dt_proj.bias" | "ssm.dt_proj.bias" => Some((
            format!("layers.{idx}.ssm.dt_proj.bias"),
            "dt_proj_bias".into(),
        )),
        "mixer.A_log" | "mamba.A_log" | "ssm.A_log" | "ssm.a_log" => {
            Some((format!("layers.{idx}.ssm.a_log"), "a_log".into()))
        }
        "mixer.D" | "mamba.D" | "ssm.D" | "ssm.d_skip" => {
            Some((format!("layers.{idx}.ssm.d_skip"), "d_skip".into()))
        }
        "mixer.out_proj.weight" | "mamba.out_proj.weight" | "ssm.out_proj.weight" => Some((
            format!("layers.{idx}.ssm.out_proj.weight"),
            "out_proj".into(),
        )),
        _ => None,
    };
    if direct.is_some() {
        return direct;
    }

    // MoE experts: `(block_sparse_moe|mlp|feed_forward|moe).experts.{e}.{w1|w2|w3|gate_proj|up_proj|down_proj}.weight`
    for prefix in [
        "block_sparse_moe.experts.",
        "mlp.experts.",
        "feed_forward.experts.",
        "moe.experts.",
    ] {
        if let Some(rem) = tail.strip_prefix(prefix) {
            if let Some((e_str, proj)) = rem.split_once('.') {
                if let Ok(e) = e_str.parse::<usize>() {
                    let role_suffix = match proj {
                        "w1.weight" | "gate_proj.weight" => Some("gate_proj"),
                        "w3.weight" | "up_proj.weight" => Some("up_proj"),
                        "w2.weight" | "down_proj.weight" => Some("down_proj"),
                        _ => None,
                    };
                    if let Some(rs) = role_suffix {
                        return Some((
                            format!("layers.{idx}.moe.experts.{e}.{rs}.weight"),
                            format!("expert.{e}.{rs}"),
                        ));
                    }
                }
            }
        }
    }

    None
}

/// Builds per-layer [`LayerDescriptor`]s and infers [`ModelArchitectureKind`] from canonicalized tensor roles.
#[allow(clippy::too_many_arguments)] // one flag per SSM dimension, matching the classifier's metadata keys
fn build_layers_from_roles(
    layer_maps: BTreeMap<usize, BTreeMap<String, String>>,
    default_num_experts: Option<usize>,
    default_top_k: Option<usize>,
    ssm_d_inner: Option<usize>,
    ssm_d_conv: Option<usize>,
    ssm_d_state: Option<usize>,
    ssm_dt_rank: Option<usize>,
    mamba2: bool,
    gated_delta: bool,
) -> (Vec<LayerDescriptor>, ModelArchitectureKind) {
    let mut layers = Vec::with_capacity(layer_maps.len());
    let mut has_attn = false;
    let mut has_moe = false;
    let mut has_ssm = false;

    for (index, mut tensors) in layer_maps {
        let is_ssm = tensors.contains_key("in_proj")
            || tensors.contains_key("a_log")
            || tensors.contains_key("conv1d_weight");
        let is_moe =
            tensors.contains_key("router") || tensors.keys().any(|k| k.starts_with("expert."));

        if tensors.contains_key("sc_in") {
            // LFM2 short-conv block (NRT-3): `attn_norm` pre-norm, the gated conv, then `ffn_norm` and the dense FFN.
            has_ssm = true;
            layers.push(LayerDescriptor {
                index,
                kind: LayerKind::ShortConv,
                tensors,
                num_experts: None,
                top_k: None,
                ssm_d_inner: None,
                ssm_d_conv: None,
                ssm_d_state: None,
                ssm_dt_rank: None,
            });
        } else if gated_delta && tensors.contains_key("gdn_qkv") {
            // Gated DeltaNet (Qwen3.5): `attn_norm` pre-norm, the DeltaNet mixer, then `ffn_norm` and the FFN.
            has_ssm = true;
            if is_moe {
                has_moe = true;
            }
            let n_exp = is_moe.then_some(default_num_experts).flatten();
            layers.push(LayerDescriptor {
                index,
                kind: LayerKind::GatedDeltaNet,
                tensors,
                num_experts: n_exp,
                top_k: n_exp.and(default_top_k),
                ssm_d_inner: None,
                ssm_d_conv: None,
                ssm_d_state: None,
                ssm_dt_rank: None,
            });
        } else if is_ssm && mamba2 {
            // Mamba-2 keeps `attn_norm` as its pre-norm: `ssm_norm` is the inner grouped norm after the gate.
            has_ssm = true;
            let n_exp = is_moe.then_some(default_num_experts).flatten();
            layers.push(LayerDescriptor {
                index,
                kind: LayerKind::Mamba2,
                tensors,
                num_experts: n_exp,
                top_k: n_exp.and(default_top_k),
                ssm_d_inner,
                ssm_d_conv,
                ssm_d_state,
                ssm_dt_rank,
            });
        } else if is_ssm {
            // If a hybrid/Mamba layer used `input_layernorm` mapped as `attn_norm`, alias as `ssm_norm`.
            if !tensors.contains_key("ssm_norm") {
                if let Some(an) = tensors.get("attn_norm").cloned() {
                    tensors.insert("ssm_norm".to_string(), an);
                }
            }
            has_ssm = true;
            layers.push(LayerDescriptor {
                index,
                kind: LayerKind::MambaSsm,
                tensors,
                num_experts: None,
                top_k: None,
                ssm_d_inner,
                ssm_d_conv,
                ssm_d_state,
                ssm_dt_rank,
            });
        } else if is_moe {
            has_attn = true;
            has_moe = true;
            let detected_experts = tensors
                .keys()
                .filter_map(|k| {
                    k.strip_prefix("expert.")
                        .and_then(|r| r.split_once('.'))
                        .and_then(|(e, _)| e.parse::<usize>().ok())
                })
                .max()
                .map(|m| m + 1);
            let n_exp = default_num_experts.or(detected_experts);
            let tk = default_top_k.or_else(|| n_exp.map(|n| n.min(2)));
            layers.push(LayerDescriptor {
                index,
                kind: LayerKind::AttentionMoe,
                tensors,
                num_experts: n_exp,
                top_k: tk,
                ssm_d_inner: None,
                ssm_d_conv: None,
                ssm_d_state: None,
                ssm_dt_rank: None,
            });
        } else {
            has_attn = true;
            layers.push(LayerDescriptor {
                index,
                kind: LayerKind::AttentionMlp,
                tensors,
                num_experts: None,
                top_k: None,
                ssm_d_inner: None,
                ssm_d_conv: None,
                ssm_d_state: None,
                ssm_dt_rank: None,
            });
        }
    }

    let kind = match (has_attn, has_moe, has_ssm) {
        (true, _, true) => ModelArchitectureKind::HybridAttentionSsm,
        (false, false, true) => ModelArchitectureKind::MambaSsm,
        (_, true, false) => ModelArchitectureKind::SparseMoe,
        _ => ModelArchitectureKind::DenseTransformer,
    };
    (layers, kind)
}

/// Descriptor for GGUF's stacked MoE projections, stored as
/// `[experts, rows, columns]` after reversing GGML dimensions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PackedExperts {
    pub layer: usize,
    pub role_suffix: &'static str,
    /// `ffn_gate_up_exps` (Gemma 4): each expert's rows are `[gate; up]`, split in half by the compiler into the
    /// `gate_proj` and `up_proj` roles (llama.cpp `build_moe_ffn`, gate first).
    pub gate_up: bool,
    pub experts: usize,
    pub rows: usize,
    pub cols: usize,
}

impl PackedExperts {
    /// Canonical name and role of expert `expert`'s projection `suffix` (`gate_proj`, `up_proj` or `down_proj`).
    pub fn part_name_and_role(&self, expert: usize, suffix: &str) -> (String, String) {
        (
            format!("layers.{}.moe.experts.{expert}.{suffix}.weight", self.layer),
            format!("expert.{expert}.{suffix}"),
        )
    }

    /// Projection suffixes this slab holds per expert: `[gate_proj, up_proj]` for a fused `gate_up` slab,
    /// otherwise just `role_suffix`. Converter and classifier both use this so their roles always agree.
    pub fn part_suffixes(&self) -> &'static [&'static str] {
        if self.gate_up {
            &["gate_proj", "up_proj"]
        } else {
            match self.role_suffix {
                "gate_proj" => &["gate_proj"],
                "up_proj" => &["up_proj"],
                _ => &["down_proj"],
            }
        }
    }

    #[cfg(test)]
    pub fn name_and_role(&self, expert: usize) -> (String, String) {
        (
            format!(
                "layers.{}.moe.experts.{expert}.{}.weight",
                self.layer, self.role_suffix
            ),
            format!("expert.{expert}.{}", self.role_suffix),
        )
    }
}

/// Recognizes only the standard GGUF stacked gate/up/down expert tensors.
/// Malformed recognized tensors fail rather than silently compiling unusable roles.
pub(crate) fn packed_experts(raw: &str, shape: &[usize]) -> Result<Option<PackedExperts>> {
    let Some(rest) = raw.strip_prefix("blk.") else {
        return Ok(None);
    };
    let Some((layer, tail)) = rest.split_once('.') else {
        return Ok(None);
    };
    let role_suffix = match tail {
        "ffn_gate_exps.weight" => "gate_proj",
        "ffn_up_exps.weight" => "up_proj",
        "ffn_down_exps.weight" => "down_proj",
        "ffn_gate_up_exps.weight" => "gate_up_proj",
        _ => return Ok(None),
    };
    let layer = layer
        .parse::<usize>()
        .map_err(|_| Error::Format(format!("invalid packed expert layer in '{raw}'")))?;
    let gate_up = role_suffix == "gate_up_proj";
    // SECURITY: a fused gate/up slab must split into two equal halves (CWE-20).
    if shape.len() != 3
        || shape[0] == 0
        || shape[0] > 4096
        || shape[1] == 0
        || shape[2] == 0
        || (gate_up && !shape[1].is_multiple_of(2))
    {
        return fmt_err(format!(
            "invalid packed expert shape for '{raw}': {shape:?}"
        ));
    }
    Ok(Some(PackedExperts {
        layer,
        role_suffix,
        gate_up,
        experts: shape[0],
        rows: shape[1],
        cols: shape[2],
    }))
}

/// Stacked per-expert biases (gpt-oss `blk.N.ffn_{gate,up,down}_exps.bias`, `[experts, rows]`), split into one bias
/// per expert: `(layer, role_suffix, experts, rows)`. Malformed recognised tensors fail (MA-24).
pub(crate) fn packed_expert_biases(
    raw: &str,
    shape: &[usize],
) -> Result<Option<(usize, &'static str, usize, usize)>> {
    let Some(rest) = raw.strip_prefix("blk.") else {
        return Ok(None);
    };
    let Some((layer, tail)) = rest.split_once('.') else {
        return Ok(None);
    };
    let suffix = match tail {
        "ffn_gate_exps.bias" => "gate_bias",
        "ffn_up_exps.bias" => "up_bias",
        "ffn_down_exps.bias" => "down_bias",
        _ => return Ok(None),
    };
    let layer = layer
        .parse::<usize>()
        .map_err(|_| Error::Format(format!("invalid packed expert layer in '{raw}'")))?;
    if shape.len() != 2 || shape[0] == 0 || shape[0] > 4096 || shape[1] == 0 {
        return fmt_err(format!(
            "invalid packed expert bias shape for '{raw}': {shape:?}"
        ));
    }
    Ok(Some((layer, suffix, shape[0], shape[1])))
}

/// Canonical name and role of expert `e`'s bias from [`packed_expert_biases`].
pub(crate) fn expert_bias_name(layer: usize, suffix: &str, e: usize) -> (String, String) {
    let proj = suffix.trim_end_matches("_bias");
    (
        format!("layers.{layer}.moe.experts.{e}.{proj}_proj.bias"),
        format!("expert.{e}.{suffix}"),
    )
}

fn gguf_rope_interleaved(family: &str) -> bool {
    !matches!(
        family,
        "qwen2"
            | "qwen2moe"
            | "qwen3"
            | "qwen3moe"
            // Qwen3-VL text model: llama.cpp IMROPE, which for text (one position for every section) is NeoX pairing.
            | "qwen3vl"
            | "qwen3vlmoe"
            // Qwen2-VL / Qwen2.5-VL text model: llama.cpp MROPE, NeoX pairing (NRT-5).
            | "qwen2vl"
            | "qwen25vl"
            | "gemma"
            | "gemma2"
            | "gemma3"
            | "gemma4"
            // Gemma 3n (PRC-21b): llama.cpp NEOX rope type, Hugging Face `rotate_half`.
            | "gemma3n"
            | "phi3"
            | "gpt-oss"
            // Qwen3.5: llama.cpp IMROPE; with one position per text token every section sees the same position, so
            // it is NeoX pairing over `rope.dimension_count` (the first 64 of 256 head dims).
            | "qwen35"
            | "qwen35moe"
            // LFM2 (NRT-3): llama.cpp NEOX rope type; Hugging Face `rotate_half`.
            | "lfm2"
    )
}

/// The block index of a `blk.N.*` GGUF tensor name.
pub(crate) fn gguf_block_index(name: &str) -> Option<usize> {
    name.strip_prefix("blk.")?.split('.').next()?.parse().ok()
}

/// The number of blocks in the forward graph: `block_count` minus the multi-token-prediction blocks
/// (`nextn_predict_layers`) that follow the main stack. `None` when `block_count` is missing.
pub(crate) fn gguf_main_layers(gguf: &GgufFile) -> Option<usize> {
    let family = gguf.architecture().unwrap_or("llama").to_lowercase();
    let u = |suffix: &str| {
        gguf.get_meta(&format!("{family}.{suffix}"))
            .and_then(|v| v.as_usize())
    };
    Some(u("block_count")?.saturating_sub(u("nextn_predict_layers").unwrap_or(0)))
}

/// The Gated DeltaNet geometry of a `qwen35` / `qwen35moe` GGUF, or `None` when the `ssm.*` keys are missing or out of
/// range (the caller then refuses the file).
///
/// # Security
/// Every value is bounds-checked by [`GatedDeltaSpec::is_valid`] before it sizes an allocation (CWE-190, CWE-400).
pub(crate) fn gguf_gated_delta(gguf: &GgufFile, family: &str) -> Option<GatedDeltaSpec> {
    let u = |suffix: &str| {
        gguf.get_meta(&format!("{family}.{suffix}"))
            .and_then(|v| v.as_usize())
    };
    let v_heads = u("ssm.time_step_rank")?;
    let inner = u("ssm.inner_size")?;
    let spec = GatedDeltaSpec {
        k_heads: u("ssm.group_count")?,
        v_heads,
        head_k_dim: u("ssm.state_size")?,
        head_v_dim: inner
            .checked_div(v_heads)
            .filter(|d| d * v_heads == inner)?,
        conv_kernel: u("ssm.conv_kernel")?,
        // llama.cpp's converter reorders value heads into the tiled order for every `qwen35*` file it writes.
        v_tiled: true,
    };
    spec.is_valid().then_some(spec)
}

/// Tensors the native `.nexus` graph has no operator for (`RRB-W2-06`).
///
/// A BitNet b1.58 GGUF carries `attn_sub_norm` and `ffn_sub_norm` (the extra RMS norm before
/// the attention output and FFN down projections). The compiler used to drop them and the
/// runtime then ran the file as a plain llama and produced fluent-looking garbage ("help.
/// help. help."), the worst kind of failure for a converter. The file is refused instead.
///
/// # Security
/// Fail closed on a model whose semantics the engine cannot execute (CWE-754, NIST SI-10).
fn unsupported_tensor_reason(name: &str) -> Option<&'static str> {
    if name.ends_with(".attn_k_b.weight") || name.ends_with(".attn_v_b.weight") {
        return Some(
            "the split MLA layout (`attn_k_b`/`attn_v_b`, newer llama.cpp converters) is not read yet; use a file with \
             `attn_kv_b`",
        );
    }
    if name.ends_with(".attn_sub_norm.weight") || name.ends_with(".ffn_sub_norm.weight") {
        return Some(
            "sub-layer norms (BitNet b1.58 `attn_sub_norm`/`ffn_sub_norm`) are not implemented by the native graph",
        );
    }
    None
}

/// Row geometry used to split fused source tensors (mock audit MA-22).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FusedGeometry {
    /// Rows of the query projection (`heads * head_dim`).
    pub q_rows: usize,
    /// Rows of each of the key and value projections (`kv_heads * head_dim`).
    pub kv_rows: usize,
    /// MLP intermediate size.
    pub ff: usize,
    /// The family stores gate and up as one `ffn_up` of `2 * ff` rows (Phi-3/4: gate first, then up).
    pub split_gate_up: bool,
    /// Gated DeltaNet `(conv_dim, value_dim, v_heads)` for `qwen35*` files: splits `attn_qkv_gate` and
    /// `ssm_beta_alpha`, and names a `conv_dim`-row `attn_qkv` as the DeltaNet input instead of Q/K/V.
    pub gdn: Option<(usize, usize, usize)>,
}

/// One output slice of a fused source tensor: rows `row_start .. row_start + rows` become `canon` with `role`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FusedPart {
    pub canon: String,
    pub role: String,
    pub row_start: usize,
    pub rows: usize,
}

/// Reads the split geometry from GGUF metadata. `None` when the heads are not declared (no fused tensor can then be
/// split safely, and a file that has one is refused by [`fused_parts`]).
pub(crate) fn fused_geometry_gguf(gguf: &GgufFile) -> Option<FusedGeometry> {
    let family = gguf.architecture().unwrap_or("llama").to_lowercase();
    let get = |suffix: &str| {
        gguf.get_meta(&format!("{family}.{suffix}"))
            .and_then(|v| v.as_usize())
    };
    let heads = get("attention.head_count").filter(|&h| h > 0)?;
    let kv_heads = get("attention.head_count_kv").unwrap_or(heads);
    let hidden = get("embedding_length")?;
    let head_dim = get("attention.key_length").unwrap_or(hidden / heads);
    let ff = get("feed_forward_length").unwrap_or(0);
    let has_gate = gguf
        .tensors
        .iter()
        .any(|t| t.name.ends_with(".ffn_gate.weight"));
    Some(FusedGeometry {
        q_rows: heads.checked_mul(head_dim)?,
        kv_rows: kv_heads.checked_mul(head_dim)?,
        ff,
        // Phi-3/4 and GLM-4 store gate and up as one `ffn_up` of `2 * ff` rows, gate first (llama.cpp swiglu order).
        split_gate_up: matches!(family.as_str(), "phi3" | "glm4") && !has_gate && ff > 0,
        gdn: if matches!(family.as_str(), "qwen35" | "qwen35moe") {
            gguf_gated_delta(gguf, &family)
        } else {
            None
        }
        .map(|g| (g.conv_dim(), g.value_dim(), g.v_heads)),
    })
}

/// Splits a fused GGUF tensor into the separate tensors the native graph runs (mock audit MA-22):
///
/// * `blk.N.attn_qkv.{weight,bias}` (Phi-3/4): rows `[q | k | v]` become `q_proj`, `k_proj`, `v_proj` (or the biases).
/// * `blk.N.ffn_up.weight` with `2 * ff` rows when the family fuses gate and up (Phi-3/4): rows `[gate | up]` become
///   `gate_proj` and `up_proj` (llama.cpp `ggml_swiglu` order: SiLU is applied to the first half).
///
/// Returns `Ok(None)` for every other tensor.
///
/// # Security
/// The row counts must add up exactly to the source rows; anything else is refused instead of guessing a split that
/// would silently change the model (CWE-20, CWE-754).
pub(crate) fn fused_parts(
    raw: &str,
    shape: &[usize],
    geometry: Option<&FusedGeometry>,
) -> Result<Option<Vec<FusedPart>>> {
    let Some(rest) = raw.strip_prefix("blk.") else {
        return Ok(None);
    };
    let Some((idx, tail)) = rest.split_once('.') else {
        return Ok(None);
    };
    let Ok(idx) = idx.parse::<usize>() else {
        return Ok(None);
    };
    let rows = shape.first().copied().unwrap_or(0);
    let part = |name: &str, role: &str, row_start: usize, rows: usize| FusedPart {
        canon: format!("layers.{idx}.{name}"),
        role: role.to_string(),
        row_start,
        rows,
    };
    // Gated DeltaNet (Qwen3.5): the fused input projections are split at the boundaries the converter concatenated
    // them on (llama.cpp `_merge_shared_input`: `[qkv | z]` and `[beta | alpha]`, both along the output rows).
    if let Some((conv, value, nv)) = geometry.and_then(|g| g.gdn) {
        let two_d = shape.len() == 2;
        match tail {
            "attn_qkv_gate.weight" => {
                // SECURITY: the rows must be exactly conv + value, else refuse (CWE-20, CWE-754).
                if !two_d || rows != conv + value {
                    return fmt_err(format!(
                        "fused DeltaNet input '{raw}' has shape {shape:?}; the declared heads need {} rows",
                        conv + value
                    ));
                }
                return Ok(Some(vec![
                    part("gdn.in_proj_qkv.weight", "gdn_qkv", 0, conv),
                    part("gdn.in_proj_z.weight", "gdn_z", conv, value),
                ]));
            }
            "ssm_beta_alpha.weight" => {
                if !two_d || rows != 2 * nv {
                    return fmt_err(format!(
                        "fused DeltaNet beta/alpha '{raw}' has shape {shape:?}; {} value heads need {} rows",
                        nv,
                        2 * nv
                    ));
                }
                return Ok(Some(vec![
                    part("gdn.in_proj_b.weight", "gdn_beta", 0, nv),
                    part("gdn.in_proj_a.weight", "gdn_alpha", nv, nv),
                ]));
            }
            // The separate layout names the DeltaNet `q | k | v` input `attn_qkv` too: keep it whole.
            "attn_qkv.weight" if two_d && rows == conv => {
                return Ok(Some(vec![part(
                    "gdn.in_proj_qkv.weight",
                    "gdn_qkv",
                    0,
                    conv,
                )]));
            }
            _ => {}
        }
    }
    match tail {
        "attn_qkv.weight" | "attn_qkv.bias" => {
            let g = geometry.ok_or_else(|| {
                Error::Format(format!(
                    "'{raw}' is a fused Q/K/V tensor but the head counts are not declared"
                ))
            })?;
            let want = g.q_rows + 2 * g.kv_rows;
            let dims_ok = if tail.ends_with("bias") {
                shape.len() == 1
            } else {
                shape.len() == 2
            };
            if rows != want || !dims_ok || g.kv_rows == 0 {
                return fmt_err(format!(
                    "fused Q/K/V tensor '{raw}' has shape {shape:?}; the declared heads need {want} rows ({} + 2 x {})",
                    g.q_rows, g.kv_rows
                ));
            }
            let (kind, sfx) = if tail.ends_with("bias") {
                ("bias", "_bias")
            } else {
                ("weight", "_proj")
            };
            Ok(Some(vec![
                part(
                    &format!("attn.q_proj.{kind}"),
                    &format!("q{sfx}"),
                    0,
                    g.q_rows,
                ),
                part(
                    &format!("attn.k_proj.{kind}"),
                    &format!("k{sfx}"),
                    g.q_rows,
                    g.kv_rows,
                ),
                part(
                    &format!("attn.v_proj.{kind}"),
                    &format!("v{sfx}"),
                    g.q_rows + g.kv_rows,
                    g.kv_rows,
                ),
            ]))
        }
        "ffn_up.weight" => match geometry {
            Some(g) if g.split_gate_up && shape.len() == 2 && rows == 2 * g.ff => Ok(Some(vec![
                part("mlp.gate_proj.weight", "gate_proj", 0, g.ff),
                part("mlp.up_proj.weight", "up_proj", g.ff, g.ff),
            ])),
            Some(g) if g.split_gate_up && rows != g.ff => fmt_err(format!(
                "fused gate/up tensor '{raw}' has {rows} rows; feed_forward_length {} needs {}",
                g.ff,
                2 * g.ff
            )),
            _ => Ok(None),
        },
        _ => Ok(None),
    }
}

/// Reads the [`ArchVariant`] of a GGUF file from its metadata (mock audit MA-22, MA-23). Values follow llama.cpp,
/// which is where GGUF files are defined: Gemma norms are already stored as `1 + w`, so only the embedding scale,
/// GeGLU, soft-caps, sliding windows and the second RoPE base remain.
fn gguf_variant(
    gguf: &GgufFile,
    family: &str,
    hidden: usize,
    heads: usize,
    head_dim: usize,
    blocks: usize,
    ctx: usize,
) -> Result<ArchVariant> {
    let key = |suffix: &str| format!("{family}.{suffix}");
    let u = |suffix: &str| gguf.get_meta(&key(suffix)).and_then(|v| v.as_usize());
    let f = |suffix: &str| gguf.get_meta(&key(suffix)).and_then(|v| v.as_f32());
    let mut v = ArchVariant::default();
    // Gemma 4 declares the global layers' rotary size (512) here and the sliding layers' size separately; both rotate
    // the whole head, which the gemma4 arm below checks.
    if let Some(rd) = u("rope.dimension_count").filter(|_| family != "gemma4") {
        if rd == 0 || rd > head_dim || rd % 2 != 0 {
            return fmt_err(format!(
                "rope.dimension_count {rd} is not valid for head_dim {head_dim}"
            ));
        }
        if rd < head_dim {
            v.rope_dim = Some(rd);
        }
    }
    let scaling_type = gguf
        .get_meta(&key("rope.scaling.type"))
        .and_then(|x| x.as_str())
        .map(str::to_ascii_lowercase);
    if scaling_type.as_deref() == Some("linear") {
        if let Some(factor) = f("rope.scaling.factor").filter(|x| x.is_finite() && *x > 0.0) {
            if (factor - 1.0).abs() > f32::EPSILON {
                v.rope_freq_scale = Some(1.0 / factor);
            }
        }
    }
    let has_longrope = gguf
        .tensors
        .iter()
        .any(|t| t.name == "rope_factors_short.weight");
    if has_longrope {
        v.rope_original_ctx = u("rope.scaling.original_context_length");
        v.rope_attn_factor =
            f("rope.scaling.attn_factor").filter(|x| (x - 1.0).abs() > f32::EPSILON);
    }
    let window = u("attention.sliding_window").filter(|&w| w > 0 && w < ctx);
    let big_gemma_scale = || 1.0 / ((hidden / heads.max(1)) as f32).sqrt();
    match family {
        "gemma" | "gemma2" | "gemma3" => {
            v.embed_scale = Some((hidden as f32).sqrt());
            v.ffn_activation = Some("gelu_tanh".into());
            if family == "gemma2" {
                v.attn_softcap = f("attn_logit_softcapping").filter(|x| *x > 0.0);
                v.final_softcap = f("final_logit_softcapping").filter(|x| *x > 0.0);
                v.sliding_window = window;
                v.sliding_window_pattern = window.map(|_| 2);
                if blocks == 46 {
                    v.attn_scale = Some(big_gemma_scale()); // Gemma 2 27B: query_pre_attn_scalar = hidden / heads
                }
            }
            if family == "gemma3" {
                v.final_softcap = f("final_logit_softcapping").filter(|x| *x > 0.0);
                v.sliding_window = window;
                v.sliding_window_pattern =
                    window.map(|_| u("attention.sliding_window_pattern").unwrap_or(6));
                v.rope_theta_local = window.map(|_| 10_000.0);
                if blocks == 62 {
                    v.attn_scale = Some(big_gemma_scale()); // Gemma 3 27B: query_pre_attn_scalar = hidden / heads
                }
            }
        }
        "gemma3n" => {
            // Gemma 3n (PRC-21b; llama.cpp `llama_model_gemma3n`, Hugging Face `Gemma3nTextModel`): embedding times
            // sqrt(hidden), GeGLU, sandwich norms (stored as raw weights, no `1 +`), attention scale 1.0 with Q/K norms
            // and a weightless V norm, 4 sliding + 1 global layer per period (`sliding_window_pattern` array), RoPE base
            // 10 000 on sliding layers, per-layer embeddings, KV-shared final layers, AltUp streams with Laurel blocks,
            // Gaussian top-k sparsity on the first FFNs, and a final logit soft-cap of 30 (llama.cpp's default: the
            // GGUF does not store it).
            let ple = u("embedding_length_per_layer_input").unwrap_or(0);
            // SECURITY: bounded widths and the model-level tensors present (CWE-20, CWE-754); shapes are checked again
            // when the engine loads.
            if ple == 0 || ple > 4096 {
                return fmt_err("Gemma 3n per-layer embedding width missing or out of range");
            }
            for t in [
                "per_layer_token_embd.weight",
                "per_layer_model_proj.weight",
                "per_layer_proj_norm.weight",
                "altup_proj.weight",
                "altup_unembd_proj.weight",
            ] {
                if !gguf.tensors.iter().any(|x| x.name == t) {
                    return fmt_err(format!("Gemma 3n file without '{t}'"));
                }
            }
            v.ple_dim = Some(ple);
            // `shared_kv_layers` is written as a float by llama.cpp's converter (10.0); accept an exact integer only.
            let shared = gguf
                .get_meta(&key("attention.shared_kv_layers"))
                .and_then(|x| {
                    x.as_usize().or_else(|| {
                        x.as_f32()
                            .filter(|f| f.fract() == 0.0 && *f >= 0.0)
                            .map(|f| f as usize)
                    })
                })
                .unwrap_or(0);
            if shared > 0 {
                let Some(first) = blocks.checked_sub(shared).filter(|&n| n >= 2) else {
                    return fmt_err(
                        "Gemma 3n shared_kv_layers leaves fewer than two layers with their own K/V",
                    );
                };
                v.kv_shared_from = Some(first);
            }
            let pattern = gemma4_sliding_pattern(gguf, family, blocks)?;
            let inputs = u("altup.num_inputs").unwrap_or(4);
            let active = u("altup.active_idx").unwrap_or(0);
            // `-inf` (the quantile of sparsity 0) marks a dense layer; any other non-finite value is refused below.
            let sparsity: Vec<Option<f32>> = match gguf.get_meta(&key("activation_sparsity_scale"))
            {
                Some(crate::gguf::GgufValue::Array(items)) => items
                    .iter()
                    .filter_map(|x| x.as_f32())
                    .map(|m| {
                        if m == f32::NEG_INFINITY {
                            None
                        } else {
                            Some(m)
                        }
                    })
                    .collect(),
                _ => Vec::new(),
            };
            let spec = AltUpSpec {
                inputs,
                active,
                sparsity,
            };
            if !spec.is_valid(blocks) {
                return fmt_err(
                    "Gemma 3n AltUp / activation-sparsity metadata is missing or out of range",
                );
            }
            v.altup = Some(spec);
            v.embed_scale = Some((hidden as f32).sqrt());
            v.ffn_activation = Some("gelu_tanh".into());
            v.final_softcap = Some(
                f("final_logit_softcapping")
                    .filter(|x| *x > 0.0)
                    .unwrap_or(30.0),
            );
            v.attn_scale = Some(1.0);
            v.v_norm = true;
            v.sliding_window = window;
            v.sliding_window_pattern = window.map(|_| pattern);
            v.rope_theta_local = window.map(|_| f("rope.freq_base_swa").unwrap_or(10_000.0));
        }
        "gemma4" => {
            // Gemma 4 dense (llama.cpp `llama_model_gemma4`): embedding times sqrt(hidden), GeGLU, sandwich norms,
            // attention scale 1.0 with Q/K norms and a weightless V norm, sliding layers of `key_length_swa` heads
            // with RoPE base `freq_base_swa`, global layers with their own head size and KV-head count, K reused as V
            // when `attn_v` is absent, proportional RoPE (`rope_freqs`) on global layers only, a per-layer output
            // scale and a final logit soft-cap.
            // E2B/E4B add per-layer embeddings (PLE) and KV-shared layers (NRT-3, 2026-12-06).
            let ple = u("embedding_length_per_layer_input").unwrap_or(0);
            if ple > 0 {
                // SECURITY: bounded width and the three model-level tensors present (CWE-20, CWE-754); their shapes
                // are checked again when the engine loads.
                if ple > 4096 {
                    return fmt_err("Gemma 4 per-layer embedding width out of range");
                }
                for t in [
                    "per_layer_token_embd.weight",
                    "per_layer_model_proj.weight",
                    "per_layer_proj_norm.weight",
                ] {
                    if !gguf.tensors.iter().any(|x| x.name == t) {
                        return fmt_err(format!("Gemma 4 per-layer embeddings without '{t}'"));
                    }
                }
                v.ple_dim = Some(ple);
            }
            let shared = u("attention.shared_kv_layers").unwrap_or(0);
            if shared > 0 {
                // At least one sliding and one global layer must keep their own K/V before the shared ones.
                let first = blocks.checked_sub(shared).filter(|&n| n >= 2);
                let Some(first) = first else {
                    return fmt_err(
                        "Gemma 4 shared_kv_layers leaves fewer than two layers with their own K/V",
                    );
                };
                v.kv_shared_from = Some(first);
            }
            // 26B-A4B (NRT-3, 2026-12-06): a dense GeGLU MLP and a softmax top-k expert block side by side, with the
            // router reading the RMS-normed residual times `ffn_gate_inp.scale / sqrt(hidden)` and a per-expert output
            // scale; the engine checks every tensor of it at load.
            let pattern = gemma4_sliding_pattern(gguf, family, blocks)?;
            let head_swa = u("attention.key_length_swa").unwrap_or(head_dim);
            let head_global = u("attention.key_length").unwrap_or(head_swa);
            if u("attention.value_length").is_some_and(|x| x != head_global)
                || u("attention.value_length_swa").is_some_and(|x| x != head_swa)
                || u("rope.dimension_count").is_some_and(|x| x != head_global)
                || u("rope.dimension_count_swa").is_some_and(|x| x != head_swa)
            {
                return fmt_err("Gemma 4 key/value/rotary sizes differ; not supported");
            }
            let kv = gemma4_kv_heads(gguf, family, blocks, pattern)?;
            v.embed_scale = Some((hidden as f32).sqrt());
            v.ffn_activation = Some("gelu_tanh".into());
            v.final_softcap = f("final_logit_softcapping").filter(|x| *x > 0.0);
            v.attn_scale = Some(1.0);
            v.v_norm = true;
            v.sliding_window = window;
            v.sliding_window_pattern = window.map(|_| pattern);
            v.rope_theta_local = window.map(|_| f("rope.freq_base_swa").unwrap_or(10_000.0));
            v.rope_factors_global_only = true;
            v.global_head_dim = (head_global != head_swa).then_some(head_global);
            v.global_kv_heads = (kv.1 != kv.0).then_some(kv.1);
        }
        "gpt-oss" => {
            // gpt-oss (llama.cpp `build_openai_moe`): alternating 128-token sliding window starting at layer 0, YaRN
            // RoPE, attention sinks (a tensor), biased experts with the clamped `swiglu_oai` activation.
            v.sliding_window = window;
            v.sliding_window_pattern = window.map(|_| 2);
            if scaling_type.as_deref() == Some("yarn") {
                v.rope_yarn_factor = f("rope.scaling.factor").filter(|x| *x > 1.0);
                v.rope_original_ctx = u("rope.scaling.original_context_length").or(Some(4096));
            }
            v.expert_activation = Some("swiglu_oai".into());
            v.expert_activation_params = Some((1.702, 7.0));
        }
        "granitehybrid" => {
            // Granite 4 hybrid (llama.cpp `build_granite_hybrid`): the Granite 3 scalars, Mamba-2 groups, and RoPE only
            // when `rope.scaling.finetuned` is set (the released models use none).
            v.embed_scale = f("embedding_scale").filter(|x| *x > 0.0);
            v.attn_scale = f("attention.scale").filter(|x| *x > 0.0);
            v.residual_scale = f("residual_scale").filter(|x| *x > 0.0);
            v.logit_scale = f("logit_scale").filter(|x| *x > 0.0);
            v.no_rope = !gguf
                .get_meta(&key("rope.scaling.finetuned"))
                .and_then(|x| x.as_bool())
                .unwrap_or(false);
            v.ssm_groups = Some(u("ssm.group_count").unwrap_or(1));
            v.rope_dim = None;
        }
        "mamba2" => {
            v.ssm_groups = Some(u("ssm.group_count").unwrap_or(1));
        }
        "qwen2vl" | "qwen25vl" | "qwen3vl" => {
            // Qwen3-VL (PRC-18): the same sections, assigned to rotary pairs interleaved (llama.cpp IMROPE).
            v.mrope_interleaved = family == "qwen3vl";
            // Qwen2-VL / Qwen2.5-VL text model (llama.cpp `build_qwen2vl`): Qwen2 with M-RoPE. The sections count
            // rotary pairs; they must cover exactly the rotated half of the head (NRT-5).
            let secs: Vec<usize> = gguf
                .get_meta(&key("rope.dimension_sections"))
                .and_then(|x| x.as_f32_array())
                .map(|a| a.iter().map(|&x| x as usize).collect())
                .unwrap_or_default();
            let rot = v.rope_dim.unwrap_or(head_dim);
            // SECURITY: sections from an untrusted file must add up to the rotary pairs exactly (CWE-20, CWE-129).
            match secs.as_slice() {
                [t, h, w, rest @ ..] if rest.iter().all(|&x| x == 0) && t + h + w == rot / 2 => {
                    v.mrope_sections = Some([*t, *h, *w]);
                }
                _ => {
                    return fmt_err(format!(
                        "'{family}' file has missing or invalid rope.dimension_sections for {rot} rotary dims"
                    ))
                }
            }
        }
        "qwen35" | "qwen35moe" => {
            // Qwen3.5 (llama.cpp `build_qwen35`): Gated DeltaNet layers, and gated full-attention layers every
            // `full_attention_interval` layers with Q/K norms and partial NeoX RoPE (`rope_dim` above).
            v.attn_output_gate = true;
            v.gated_delta = Some(gguf_gated_delta(gguf, family).ok_or_else(|| {
                Error::Format(format!(
                    "'{family}' file has missing or out-of-range Gated DeltaNet (ssm.*) metadata"
                ))
            })?);
            v.shared_expert_gated = gguf
                .tensors
                .iter()
                .any(|t| t.name.ends_with(".ffn_gate_inp_shexp.weight"));
        }
        "deepseek2" => {
            // DeepSeek-V2/V3 (llama.cpp `build_deepseek2`, NRT-3): multi-head latent attention, YaRN RoPE on the rotary
            // part only, and the attention scale `mscale^2 / sqrt(key_length)` with
            // `mscale = 1 + yarn_log_multiplier * ln(factor)`. llama.cpp hands the rope an attention factor of
            // `1 / (1 + 0.1 ln factor)`, which cancels the kernel's own YaRN magnitude, so cos/sin keep magnitude 1.
            let kv_lora_rank = u("attention.kv_lora_rank").unwrap_or(0);
            let rope_dim = u("rope.dimension_count").unwrap_or(0);
            let v_head_dim = u("attention.value_length").unwrap_or(0);
            let spec = MlaSpec {
                q_lora_rank: u("attention.q_lora_rank").filter(|&r| r > 0),
                kv_lora_rank,
                qk_nope_dim: head_dim.saturating_sub(rope_dim),
                qk_rope_dim: rope_dim,
                v_head_dim,
            };
            spec.validate(head_dim)?;
            v.mla = Some(spec);
            let mut mscale = 1.0f32;
            if scaling_type.as_deref() == Some("yarn") {
                if let Some(factor) = f("rope.scaling.factor").filter(|x| x.is_finite() && *x > 1.0)
                {
                    v.rope_yarn_factor = Some(factor);
                    v.rope_original_ctx = u("rope.scaling.original_context_length")
                        .filter(|&n| n > 0)
                        .or(Some(4096));
                    v.rope_attn_factor = Some(1.0 / (1.0 + 0.1 * factor.ln()));
                    let log_mul = f("rope.scaling.yarn_log_multiplier")
                        .filter(|x| x.is_finite() && *x >= 0.0);
                    mscale = 1.0 + log_mul.unwrap_or(0.0) * factor.ln();
                }
            } else if scaling_type.as_deref().is_some_and(|t| t != "none") {
                return Err(Error::Unsupported(format!(
                    "DeepSeek RoPE scaling '{}' is not supported (yarn is)",
                    scaling_type.as_deref().unwrap_or_default()
                )));
            }
            v.attn_scale = Some(mscale * mscale / (head_dim as f32).sqrt());
            // Routing: gating function 1 = softmax (V2), 2 = sigmoid (V3); V2 files predate the key.
            let gating = match u("expert_gating_func").unwrap_or(1) {
                1 => "softmax",
                2 => "sigmoid",
                other => {
                    return Err(Error::Unsupported(format!(
                        "DeepSeek expert gating function {other} is not supported"
                    )))
                }
            };
            let norm_topk = gguf
                .get_meta(&key("expert_weights_norm"))
                .and_then(|x| x.as_bool())
                .unwrap_or(false);
            let scale = f("expert_weights_scale")
                .filter(|x| x.is_finite() && *x > 0.0)
                .unwrap_or(1.0);
            let groups = match (u("expert_group_count"), u("expert_group_used_count")) {
                (Some(g), Some(k)) if g > 1 && k >= 1 && k <= g => Some((g, k)),
                (Some(g), _) if g > 1 => {
                    return fmt_err("DeepSeek expert groups declared without a valid used count")
                }
                _ => None,
            };
            v.moe_routing = Some(MoeRouting {
                gating: gating.into(),
                norm_topk,
                scale,
                groups,
            });
            // The rotary size describes the rotary part only; the engine reads it from `mla`.
            v.rope_dim = None;
        }
        "qwen2moe" => {
            // Qwen1.5-MoE / Qwen2-MoE (llama.cpp `build_qwen2moe`, Hugging Face `norm_topk_prob = false`): softmax
            // routing WITHOUT renormalising the chosen weights, unlike the default top-k rule (fixed 2026-12-12,
            // PRC-22; before, the engine renormalised and computed a different model).
            v.moe_routing = Some(MoeRouting {
                gating: "softmax".into(),
                norm_topk: false,
                scale: f("expert_weights_scale")
                    .filter(|x| x.is_finite() && *x > 0.0)
                    .unwrap_or(1.0),
                groups: None,
            });
            v.shared_expert_gated = gguf
                .tensors
                .iter()
                .any(|t| t.name.ends_with(".ffn_gate_inp_shexp.weight"));
        }
        "granite" | "granitemoe" => {
            // Granite 3: four scalars (llama.cpp `build_granite`): embedding times `embedding_scale`, attention score
            // scale `attention.scale`, each branch output times `residual_scale`, logits divided by `logit_scale`.
            v.embed_scale = f("embedding_scale").filter(|x| *x > 0.0);
            v.attn_scale = f("attention.scale").filter(|x| *x > 0.0);
            v.residual_scale = f("residual_scale").filter(|x| *x > 0.0);
            v.logit_scale = f("logit_scale").filter(|x| *x > 0.0);
            v.sliding_window = window;
        }
        _ => {
            // Phi-3 / Mistral style: one window for every layer.
            v.sliding_window = window;
            // YaRN context extension (Ministral 3 / `mistral3`, Qwen with YaRN). Without it the RoPE frequencies are
            // wrong at every position, not only past the original context.
            if scaling_type.as_deref() == Some("yarn") {
                if let Some(factor) = f("rope.scaling.factor").filter(|x| x.is_finite() && *x > 1.0)
                {
                    v.rope_yarn_factor = Some(factor);
                    v.rope_original_ctx =
                        u("rope.scaling.original_context_length").filter(|&n| n > 0);
                    // llama.cpp writes `yarn_beta_fast` / `yarn_beta_slow` (mistral3); older files `beta_fast`.
                    let beta = |k: &str| {
                        f(&format!("rope.scaling.yarn_{k}"))
                            .or_else(|| f(&format!("rope.scaling.{k}")))
                            .filter(|x| x.is_finite() && *x > 0.0)
                    };
                    let (beta_fast, beta_slow) = (beta("beta_fast"), beta("beta_slow"));
                    if beta_fast.is_some() || beta_slow.is_some() {
                        v.rope_yarn_beta =
                            Some((beta_fast.unwrap_or(32.0), beta_slow.unwrap_or(1.0)));
                    }
                    // PRC-18b: llama.cpp stores Hugging Face's `mscale_all_dim` as `yarn_log_multiplier` (with
                    // `mscale` assumed 1, `llama_model::get_yarn_attn_factor`); Ministral 3 has both at 1, so its
                    // cos/sin keep magnitude 1.
                    let log_mul = f("rope.scaling.yarn_log_multiplier")
                        .filter(|x| x.is_finite() && *x >= 0.0);
                    let (mscale, mscale_all) = match (
                        f("rope.scaling.mscale"),
                        f("rope.scaling.mscale_all_dim"),
                        log_mul,
                    ) {
                        (None, None, Some(m)) => (Some(1.0), Some(m)),
                        (a, b, _) => (a, b),
                    };
                    v.rope_attn_factor = yarn_attn_correction(factor, mscale, mscale_all);
                    // Llama-4 style attention temperature (PRC-18b), counted in original-context windows.
                    if let (Some(beta), Some(floor)) = (
                        f("attention.temperature_scale")
                            .filter(|x| x.is_finite() && *x > 0.0 && *x <= 10.0),
                        v.rope_original_ctx,
                    ) {
                        v.attn_temperature = Some((beta, floor));
                    }
                }
            }
        }
    }
    Ok(v)
}

/// The extra attention factor for YaRN when the model declares `mscale` / `mscale_all_dim` (HF
/// `_compute_yarn_parameters`): HF scales cos/sin by `get_mscale(f, mscale) / get_mscale(f, mscale_all_dim)`, while the
/// engine's YaRN kernel always applies `get_mscale(f, 1) = 1 + 0.1 ln f` (llama.cpp `rope_yarn`). The returned value
/// corrects the kernel to the HF result; `None` means the default already matches (no mscale keys, or both give the
/// default). Ministral 3 declares `mscale = mscale_all_dim = 1`, so its total factor is 1.
///
/// # Security
/// Non-finite or non-positive inputs fall back to the default instead of producing NaN logits (CWE-754).
fn yarn_attn_correction(
    factor: f32,
    mscale: Option<f32>,
    mscale_all_dim: Option<f32>,
) -> Option<f32> {
    if mscale.is_none() && mscale_all_dim.is_none() {
        return None;
    }
    let get = |m: f32| {
        if factor <= 1.0 {
            1.0
        } else {
            0.1 * m * factor.ln() + 1.0
        }
    };
    let m = mscale.filter(|x| x.is_finite() && *x >= 0.0).unwrap_or(1.0);
    let m_all = mscale_all_dim
        .filter(|x| x.is_finite() && *x >= 0.0)
        .unwrap_or(0.0);
    let hf = get(m) / get(m_all);
    let kernel = get(1.0);
    let correction = hf / kernel;
    (correction.is_finite() && correction > 0.0 && (correction - 1.0).abs() > 1e-6)
        .then_some(correction)
}

/// Reads `attention.head_count_kv`, which Granite 4 (and llama.cpp's hybrid converters) write as one value per layer,
/// 0 for a recurrent layer. Returns the attention layers' shared count.
///
/// # Security
/// Fails closed (CWE-754) when attention layers disagree, because the KV cache and the graph use one count.
fn gguf_kv_heads(gguf: &GgufFile, family: &str) -> Result<Option<usize>> {
    kv_heads_from(gguf.get_meta(&format!("{family}.attention.head_count_kv")))
}

fn kv_heads_from(v: Option<&crate::gguf::GgufValue>) -> Result<Option<usize>> {
    let Some(v) = v else {
        return Ok(None);
    };
    if let crate::gguf::GgufValue::Array(items) = v {
        let mut counts: Vec<usize> = items
            .iter()
            .filter_map(|x| x.as_usize())
            .filter(|&n| n > 0)
            .collect();
        counts.dedup();
        counts.sort_unstable();
        counts.dedup();
        return match counts.as_slice() {
            [] => Ok(Some(0)),
            [n] => Ok(Some(*n)),
            _ => fmt_err(format!(
                "attention.head_count_kv differs between attention layers ({counts:?}); not supported"
            )),
        };
    }
    Ok(v.as_usize())
}

/// Reads Gemma 4's per-layer `attention.sliding_window_pattern` (one bool per layer) and returns its period `n`, where
/// layer `i` slides when `i % n < n - 1` (the Gemma 3 rule). Any other layout is refused (CWE-754).
fn gemma4_sliding_pattern(gguf: &GgufFile, family: &str, blocks: usize) -> Result<usize> {
    let key = format!("{family}.attention.sliding_window_pattern");
    sliding_period_from(gguf.get_meta(&key), &key, blocks)
}

fn sliding_period_from(
    meta: Option<&crate::gguf::GgufValue>,
    key: &str,
    blocks: usize,
) -> Result<usize> {
    let flags: Vec<bool> = match meta {
        Some(crate::gguf::GgufValue::Array(items)) => {
            items.iter().filter_map(|x| x.as_bool()).collect()
        }
        Some(other) => {
            return other
                .as_usize()
                .filter(|&n| n > 0)
                .ok_or_else(|| Error::Format(format!("bad {key}")))
        }
        None => return Ok(6),
    };
    if flags.len() != blocks {
        return fmt_err(format!(
            "{key} has {} entries for {blocks} layers",
            flags.len()
        ));
    }
    let n = flags
        .iter()
        .position(|slides| !slides)
        .map(|i| i + 1)
        .unwrap_or(blocks + 1);
    if flags
        .iter()
        .enumerate()
        .any(|(i, &slides)| slides != (i % n < n - 1))
    {
        return fmt_err(format!(
            "{key} is not a repeating local/global pattern; not supported"
        ));
    }
    Ok(n)
}

/// Gemma 4 KV-head counts `(sliding, global)` from the per-layer `attention.head_count_kv` list (CWE-754 on a
/// layer that does not follow its kind).
fn gemma4_kv_heads(
    gguf: &GgufFile,
    family: &str,
    blocks: usize,
    pattern: usize,
) -> Result<(usize, usize)> {
    let key = format!("{family}.attention.head_count_kv");
    gemma4_kv_from(gguf.get_meta(&key), &key, blocks, pattern)
}

fn gemma4_kv_from(
    meta: Option<&crate::gguf::GgufValue>,
    key: &str,
    blocks: usize,
    pattern: usize,
) -> Result<(usize, usize)> {
    let list: Vec<usize> = match meta {
        Some(crate::gguf::GgufValue::Array(items)) => {
            items.iter().filter_map(|x| x.as_usize()).collect()
        }
        Some(other) => {
            let n = other.as_usize().unwrap_or(0);
            vec![n; blocks]
        }
        None => return fmt_err(format!("missing {key}")),
    };
    if list.len() != blocks || list.contains(&0) {
        return fmt_err(format!("{key} does not give one non-zero count per layer"));
    }
    let slides = |i: usize| i % pattern < pattern - 1;
    let swa = list
        .iter()
        .enumerate()
        .find(|(i, _)| slides(*i))
        .map(|(_, &n)| n)
        .unwrap_or(list[0]);
    let glob = list
        .iter()
        .enumerate()
        .find(|(i, _)| !slides(*i))
        .map(|(_, &n)| n)
        .unwrap_or(swa);
    if list
        .iter()
        .enumerate()
        .any(|(i, &n)| n != if slides(i) { swa } else { glob })
    {
        return fmt_err(format!(
            "{key} differs between layers of the same kind; not supported"
        ));
    }
    Ok((swa, glob))
}

/// GGUF families that are refused up front with a reason a user can act on, instead of failing later on a tensor
/// name (PC run 2026-11-29, mock audit MA-33).
///
/// - `gptoss` (no hyphen) is Ollama's first gpt-oss layout: fused `attn_qkv`, interleaved `ffn_gate_up_exps` and
///   Ollama's own MXFP4 type id 4. Ollama now ships the llama.cpp layout (`gpt-oss`), which this converter supports,
///   so the fix is a re-pull.
/// - `qwen35` / `qwen3next` use Gated DeltaNet linear-attention layers, which the native graph has no operator for.
/// - Embedding models (BERT family, or any file that declares `pooling_type` or non-causal attention) produce
///   vectors, not text; running them as a chat model gives garbage (seen with embeddinggemma and qwen3-embedding).
///
/// # Security
/// Fail closed with a clear reason rather than produce a model that silently computes something else (CWE-754,
/// NIST SI-10). The reason names only the family and public commands, never a path (CWE-209).
fn refused_family_reason(gguf: &GgufFile, family: &str) -> Option<String> {
    let meta = |suffix: &str| gguf.get_meta(&format!("{family}.{suffix}"));
    match family {
        "gptoss" => {
            return Some(
                "this is Ollama's first gpt-oss file layout (architecture 'gptoss': fused attn_qkv, interleaved \
                 gate/up experts in Ollama's own MXFP4 type). Run `ollama pull gpt-oss:20b` (or the tag you use) to \
                 get the current llama.cpp-layout file, which converts"
                    .into(),
            )
        }
        "qwen3next" => {
            // Qwen3.5 (`qwen35`, `qwen35moe`) runs natively; Qwen3-Next files keep `in_proj_ba` in its per-key-head
            // grouped order (`ssm_ba`), which is not split yet.
            return Some(
                "architecture 'qwen3next' (Qwen3-Next) stores its Gated DeltaNet beta/alpha in the grouped `ssm_ba` \
                 layout, which the native graph does not read yet; Qwen3.5 / Qwen3.6 files (architecture 'qwen35' or \
                 'qwen35moe') run natively"
                    .into(),
            )
        }
        // `bert`, `nomic-bert`, `nomic-bert-moe`, `jina-bert-v2`, `modern-bert` run on the native encoder graph.
        "jina-bert-v3" | "neo-bert" | "t5encoder" => {
            return Some(format!(
                "'{family}' is an embedding model: it turns text into vectors and cannot generate text, so it is not \
                 converted into a chat model"
            ))
        }
        _ => {}
    }
    let pooling = meta("pooling_type").and_then(|v| v.as_usize()).unwrap_or(0);
    let causal = meta("attention.causal")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    // NRT-2: decoder-family embedders run natively (pooling read by `gguf_embedding_spec`).
    if NATIVE_EMBEDDING_FAMILIES.contains(&family) {
        return None;
    }
    if pooling > 0 || !causal {
        return Some(format!(
            "this '{family}' file is an embedding model (it declares {}): it turns text into vectors and cannot \
             generate text, so it is not converted into a chat model",
            if pooling > 0 { "a pooling type" } else { "non-causal attention" }
        ));
    }
    None
}

/// Classifies a [`GgufFile`] into a canonical [`ArchitectureConfig`] and per-layer graph.
pub fn classify_gguf(gguf: &GgufFile) -> Result<(ArchitectureConfig, Vec<LayerDescriptor>)> {
    // NRT-2b: BERT-family encoders have their own graph and manifest shape (no decoder layers).
    if let Some(encoder) = crate::encoder::classify_encoder_gguf(gguf)? {
        return Ok(encoder);
    }
    // Page 09 section 6, change 7 (UNX-GAP-17, UNX-INV-10): a GGUF without `general.architecture` is reported as
    // unknown and refused, instead of being converted as if it were `llama` (fail closed, CWE-20).
    let family = gguf
        .architecture()
        .filter(|a| !a.trim().is_empty())
        .ok_or_else(|| {
            Error::Unsupported(
                "architecture unknown: the GGUF has no general.architecture key, so NEXUS cannot tell which graph \
                 it needs and does not guess"
                    .into(),
            )
        })?
        .to_lowercase();
    if let Some(why) = refused_family_reason(gguf, &family) {
        return Err(Error::Unsupported(why));
    }
    let meta_usize = |suffix: &str| -> Option<usize> {
        let exact = format!("{family}.{suffix}");
        gguf.get_meta(&exact)
            .or_else(|| {
                gguf.metadata
                    .iter()
                    .find(|(k, _)| k.ends_with(&format!(".{suffix}")))
                    .map(|(_, v)| v)
            })
            .and_then(|v| v.as_usize())
    };
    let meta_f32 = |suffix: &str| -> Option<f32> {
        let exact = format!("{family}.{suffix}");
        gguf.get_meta(&exact)
            .or_else(|| {
                gguf.metadata
                    .iter()
                    .find(|(k, _)| k.ends_with(&format!(".{suffix}")))
                    .map(|(_, v)| v)
            })
            .and_then(|v| v.as_f32())
    };

    let mut layer_maps: BTreeMap<usize, BTreeMap<String, String>> = BTreeMap::new();
    let mut has_output_weight = false;
    let mut inferred_vocab = 0usize;
    let mut inferred_hidden = 0usize;
    let mut inferred_inter = 0usize;
    let mut inferred_ssm_d_inner = None;
    let mut inferred_ssm_d_conv = None;
    let mut inferred_ssm_d_state = None;
    let mut inferred_ssm_dt_rank = None;
    let num_experts = meta_usize("expert_count");
    // Blocks after the main stack are multi-token-prediction heads (`nextn_predict_layers`, Qwen3.5 / GLM-4.5 MTP);
    // they are left out of the forward graph.
    let main_layers = meta_usize("block_count")
        .map(|b| b.saturating_sub(meta_usize("nextn_predict_layers").unwrap_or(0)))
        .unwrap_or(usize::MAX);
    let mut packed_role_count = 0usize;
    let mut packed_counts = BTreeMap::<usize, usize>::new();

    let geometry = fused_geometry_gguf(gguf);
    // PRC-21b: llama.cpp's Gemma 3n conversion keeps K/V weights in the KV-shared layers although those layers read
    // an earlier layer's cache (Hugging Face ignores them on load). They are left out of the layer roles so the
    // engine's shared-KV check (no K/V in a shared layer) holds and no unused projection runs.
    let gemma3n_shared_from = (family == "gemma3n")
        .then(|| {
            let shared = gguf
                .get_meta(&format!("{family}.attention.shared_kv_layers"))
                .and_then(|x| {
                    x.as_usize().or_else(|| {
                        x.as_f32()
                            .filter(|f| f.fract() == 0.0 && *f >= 0.0)
                            .map(|f| f as usize)
                    })
                })?;
            meta_usize("block_count")?
                .checked_sub(shared)
                .filter(|_| shared > 0)
        })
        .flatten();
    for t in &gguf.tensors {
        // Multi-token-prediction (`nextn`) blocks are a draft head, not part of the forward pass: left out whole.
        if gguf_block_index(&t.name).is_some_and(|i| i >= main_layers) {
            continue;
        }
        if let (Some(first), Some(i)) = (gemma3n_shared_from, gguf_block_index(&t.name)) {
            let tail = t.name.splitn(3, '.').nth(2).unwrap_or("");
            if i >= first
                && matches!(
                    tail,
                    "attn_k.weight" | "attn_v.weight" | "attn_k_norm.weight"
                )
            {
                continue;
            }
        }
        if let Some(why) = unsupported_tensor_reason(&t.name) {
            return Err(Error::Unsupported(format!(
                "architecture '{family}' is not supported: {why}"
            )));
        }
        if let Some((layer, suffix, experts, _rows)) =
            packed_expert_biases(&t.name, &t.row_major_shape)?
        {
            let roles = layer_maps.entry(layer).or_default();
            for e in 0..experts {
                let (name, role) = expert_bias_name(layer, suffix, e);
                roles.insert(role, name);
            }
            continue;
        }
        if let Some(parts) = fused_parts(&t.name, &t.row_major_shape, geometry.as_ref())? {
            for p in parts {
                let idx = t.name[4..]
                    .split('.')
                    .next()
                    .and_then(|i| i.parse::<usize>().ok())
                    .unwrap_or(0);
                if p.role == "gate_proj" && inferred_inter == 0 {
                    inferred_inter = p.rows;
                }
                layer_maps.entry(idx).or_default().insert(p.role, p.canon);
            }
            continue;
        }
        if let Some(packed) = packed_experts(&t.name, &t.row_major_shape)? {
            packed_role_count = packed_role_count
                .checked_add(packed.experts)
                .ok_or_else(|| Error::Format("packed expert role count overflow".into()))?;
            if packed_role_count > 131_072 {
                return fmt_err("packed expert role count exceeds safety limit");
            }
            if let Some(previous) = packed_counts.insert(packed.layer, packed.experts) {
                if previous != packed.experts {
                    return fmt_err(format!(
                        "inconsistent packed expert counts in layer {}",
                        packed.layer
                    ));
                }
            }
            if num_experts.is_some() && num_experts != Some(packed.experts) {
                return fmt_err(format!(
                    "expert count mismatch for '{}': tensor has {}, metadata says {:?}",
                    t.name, packed.experts, num_experts
                ));
            }
            let roles = layer_maps.entry(packed.layer).or_default();
            for expert in 0..packed.experts {
                // SECURITY: a fused gate_up slab registers both roles, so a duplicate separate gate/up slab
                // for the same layer is refused below instead of silently shadowing one (CWE-694).
                for suffix in packed.part_suffixes() {
                    let (name, role) = packed.part_name_and_role(expert, suffix);
                    if roles.insert(role.clone(), name).is_some() {
                        return fmt_err(format!(
                            "duplicate expert tensor role '{role}' in layer {}",
                            packed.layer
                        ));
                    }
                }
            }
            continue;
        }
        let (canon, layer_role) = canonicalize_tensor_name(&t.name);
        if canon == "token_embd.weight" && t.row_major_shape.len() == 2 {
            inferred_vocab = t.row_major_shape[0];
            inferred_hidden = t.row_major_shape[1];
        } else if canon == "output.weight" {
            has_output_weight = true;
        }
        if let Some((idx, role)) = layer_role {
            if role == "gate_proj" && t.row_major_shape.len() == 2 && inferred_inter == 0 {
                inferred_inter = t.row_major_shape[0];
            } else if role == "a_log" && t.row_major_shape.len() == 2 {
                inferred_ssm_d_inner = Some(t.row_major_shape[0]);
                inferred_ssm_d_state = Some(t.row_major_shape[1]);
            } else if role == "conv1d_weight" && t.row_major_shape.len() >= 2 {
                inferred_ssm_d_inner = Some(t.row_major_shape[0]);
                inferred_ssm_d_conv = Some(*t.row_major_shape.last().unwrap());
            } else if role == "dt_proj_weight" && t.row_major_shape.len() == 2 {
                inferred_ssm_d_inner = Some(t.row_major_shape[0]);
                inferred_ssm_dt_rank = Some(t.row_major_shape[1]);
            }
            // gpt-oss names its pre-MoE norm `post_attention_norm` (llama.cpp feeds it to the MoE, not a sandwich norm).
            // gpt-oss and Qwen3.5 name their pre-FFN norm `post_attention_norm` (llama.cpp feeds it to the FFN).
            let role = if matches!(family.as_str(), "gpt-oss" | "qwen35" | "qwen35moe")
                && role == "post_attn_norm"
            {
                "ffn_norm".to_string()
            } else {
                role
            };

            let roles = layer_maps.entry(idx).or_default();
            if role.starts_with("expert.") && roles.contains_key(&role) {
                return fmt_err(format!(
                    "duplicate expert tensor role '{role}' in layer {idx}"
                ));
            }
            roles.insert(role, canon);
        }
    }

    let num_experts_per_tok = meta_usize("expert_used_count");
    let ssm_d_inner = meta_usize("ssm.inner_size").or(inferred_ssm_d_inner);
    let ssm_d_conv = meta_usize("ssm.conv_kernel").or(inferred_ssm_d_conv);
    let ssm_d_state = meta_usize("ssm.state_size").or(inferred_ssm_d_state);
    let ssm_dt_rank = meta_usize("ssm.time_step_rank").or(inferred_ssm_dt_rank);

    let (layers, kind) = build_layers_from_roles(
        layer_maps,
        num_experts,
        num_experts_per_tok,
        ssm_d_inner,
        ssm_d_conv,
        ssm_d_state,
        ssm_dt_rank,
        matches!(family.as_str(), "granitehybrid" | "mamba2"),
        matches!(family.as_str(), "qwen35" | "qwen35moe"),
    );

    // LFM2 (NRT-3): the final norm is stored as `token_embd_norm`; without it the graph would skip a norm (CWE-754).
    if family == "lfm2"
        && !gguf
            .tensors
            .iter()
            .any(|t| t.name == "token_embd_norm.weight")
    {
        return fmt_err("LFM2 file has no final norm ('token_embd_norm.weight')");
    }
    let num_layers = if main_layers != usize::MAX {
        main_layers
    } else {
        layers.len().max(1)
    };
    let hidden_size = meta_usize("embedding_length").unwrap_or(inferred_hidden);
    if hidden_size == 0 {
        return fmt_err("unable to determine model hidden_size from GGUF metadata or embeddings");
    }
    let vocab_size = inferred_vocab.max(
        gguf.get_meta("tokenizer.ggml.tokens")
            .and_then(|v| match v {
                crate::gguf::GgufValue::Array(a) => Some(a.len()),
                _ => None,
            })
            .unwrap_or(0),
    );

    let num_attention_heads = if kind == ModelArchitectureKind::MambaSsm {
        0
    } else {
        meta_usize("attention.head_count").unwrap_or(1)
    };
    let num_kv_heads = if kind == ModelArchitectureKind::MambaSsm {
        0
    } else if family == "gemma4" {
        // Sliding layers' count; the global layers' count goes in the variant (`global_kv_heads`).
        let blocks = meta_usize("block_count").unwrap_or(layers.len());
        let pattern = gemma4_sliding_pattern(gguf, &family, blocks)?;
        gemma4_kv_heads(gguf, &family, blocks, pattern)?.0
    } else {
        gguf_kv_heads(gguf, &family)?.unwrap_or(num_attention_heads)
    };
    // Gemma 4's `key_length` is the global layers' head size; the base `head_dim` is the sliding layers'.
    let key_length_key = if family == "gemma4" {
        "attention.key_length_swa"
    } else {
        "attention.key_length"
    };
    let head_dim = hidden_size
        .checked_div(num_attention_heads)
        .map(|d| meta_usize(key_length_key).unwrap_or(d))
        .unwrap_or(0);
    let intermediate_size = meta_usize("feed_forward_length")
        .or(if inferred_inter > 0 {
            Some(inferred_inter)
        } else {
            None
        })
        .unwrap_or(hidden_size * 2);
    let max_seq_len = meta_usize("context_length").unwrap_or(2048);
    let rms_norm_eps = meta_f32("attention.layer_norm_rms_epsilon").unwrap_or(1e-5);
    let rope_theta = meta_f32("rope.freq_base").unwrap_or(10_000.0);
    // GGUF Qwen2/Qwen3, Phi3 and Gemma use NeoX split-half RoPE.
    // GLM-4 rotates adjacent pairs, except the GLM-4.xV builds that declare M-RoPE sections: llama.cpp runs those as
    // M-RoPE, whose rotation is split-half (NeoX); with one position per text token every section sees the same
    // position, so it equals plain split-half RoPE over `rope.dimension_count`.
    let rope_interleaved = gguf_rope_interleaved(&family)
        && !(family == "glm4" && gguf.get_meta("glm4.rope.dimension_sections").is_some());
    let mut variant = gguf_variant(
        gguf,
        &family,
        hidden_size,
        num_attention_heads,
        head_dim,
        num_layers,
        max_seq_len,
    )?;
    variant.embedding = gguf_embedding_spec(gguf, &family, hidden_size, max_seq_len)?;

    let config = ArchitectureConfig {
        kind,
        family,
        vocab_size,
        hidden_size,
        num_layers,
        num_attention_heads,
        num_kv_heads,
        head_dim,
        intermediate_size,
        max_seq_len,
        rms_norm_eps,
        rope_theta,
        rope_interleaved,
        tie_word_embeddings: !has_output_weight,
        num_experts,
        num_experts_per_tok,
        ssm_d_inner,
        ssm_d_conv,
        ssm_d_state,
        ssm_dt_rank,
        variant,
    };

    Ok((config, layers))
}

/// Classifies a [`SafetensorsModel`] (with optional sibling `config.json`) into a
/// canonical [`ArchitectureConfig`] and per-layer graph.
pub fn classify_safetensors(
    st: &SafetensorsModel,
) -> Result<(ArchitectureConfig, Vec<LayerDescriptor>)> {
    let cfg = st.config_json.as_ref();
    let cfg_usize = |keys: &[&str]| -> Option<usize> {
        let obj = cfg?.as_object()?;
        for &k in keys {
            if let Some(v) = obj.get(k).and_then(|v| v.as_u64()) {
                return usize::try_from(v).ok();
            }
        }
        None
    };
    let cfg_f32 = |keys: &[&str]| -> Option<f32> {
        let obj = cfg?.as_object()?;
        for &k in keys {
            if let Some(v) = obj.get(k).and_then(|v| v.as_f64()) {
                return Some(v as f32);
            }
        }
        None
    };

    let mut layer_maps: BTreeMap<usize, BTreeMap<String, String>> = BTreeMap::new();
    let mut has_output_weight = false;
    let mut inferred_vocab = 0usize;
    let mut inferred_hidden = 0usize;
    let mut inferred_inter = 0usize;
    let mut inferred_ssm_d_inner = None;
    let mut inferred_ssm_d_conv = None;
    let mut inferred_ssm_d_state = None;
    let mut inferred_ssm_dt_rank = None;

    let declared_family = safetensors_family(st);
    let gemma2 = declared_family.as_deref() == Some("gemma2");
    for t in &st.tensors {
        let (canon, layer_role) = if gemma2 {
            canonicalize_tensor_name(&gemma2_safetensors_name(&t.name))
        } else {
            canonicalize_tensor_name(&t.name)
        };
        if canon == "token_embd.weight" && t.shape.len() == 2 {
            inferred_vocab = t.shape[0];
            inferred_hidden = t.shape[1];
        } else if canon == "output.weight" {
            has_output_weight = true;
        }
        if let Some((idx, role)) = layer_role {
            if (role == "gate_proj" || role.ends_with(".gate_proj"))
                && t.shape.len() == 2
                && inferred_inter == 0
            {
                inferred_inter = t.shape[0];
            } else if role == "a_log" && t.shape.len() == 2 {
                inferred_ssm_d_inner = Some(t.shape[0]);
                inferred_ssm_d_state = Some(t.shape[1]);
            } else if role == "conv1d_weight" && t.shape.len() >= 2 {
                inferred_ssm_d_inner = Some(t.shape[0]);
                inferred_ssm_d_conv = Some(*t.shape.last().unwrap());
            } else if role == "dt_proj_weight" && t.shape.len() == 2 {
                inferred_ssm_d_inner = Some(t.shape[0]);
                inferred_ssm_dt_rank = Some(t.shape[1]);
            }
            layer_maps.entry(idx).or_default().insert(role, canon);
        }
    }

    let num_experts = cfg_usize(&["num_local_experts", "num_experts", "n_routed_experts"]);
    let num_experts_per_tok = cfg_usize(&["num_experts_per_tok", "top_k"]);
    let ssm_d_inner = cfg_usize(&["intermediate_size", "d_inner", "mamba_d_inner"])
        .filter(|_| inferred_ssm_d_inner.is_some())
        .or(inferred_ssm_d_inner);
    let ssm_d_conv = cfg_usize(&["conv_kernel", "d_conv", "mamba_d_conv"]).or(inferred_ssm_d_conv);
    let ssm_d_state =
        cfg_usize(&["state_size", "d_state", "mamba_d_state"]).or(inferred_ssm_d_state);
    let ssm_dt_rank =
        cfg_usize(&["time_step_rank", "dt_rank", "mamba_dt_rank"]).or(inferred_ssm_dt_rank);

    let (layers, kind) = build_layers_from_roles(
        layer_maps,
        num_experts,
        num_experts_per_tok,
        ssm_d_inner,
        ssm_d_conv,
        ssm_d_state,
        ssm_dt_rank,
        false,
        false,
    );

    let family = declared_family.unwrap_or_else(|| match kind {
        ModelArchitectureKind::DenseTransformer => "llama".to_string(),
        ModelArchitectureKind::SparseMoe => "mixtral".to_string(),
        ModelArchitectureKind::MambaSsm => "mamba".to_string(),
        ModelArchitectureKind::HybridAttentionSsm => "jamba".to_string(),
    });
    // SECURITY: fail closed (CWE-754, mock audit MA-23). Hugging Face Gemma checkpoints store RMSNorm weights as `w`
    // (the model computes `1 + w`), scale the embedding and use GeGLU. Gemma 2 is handled (names above, variant below,
    // `1 + w` in the compiler); the other generations would compile to a model that writes nonsense.
    // SECURITY: fail closed (CWE-754): a BERT-type folder has no decoder layers, so it would load and answer nothing.
    if matches!(
        family.as_str(),
        "bert" | "roberta" | "xlm-roberta" | "distilbert" | "modernbert" | "nomic_bert"
    ) {
        return Err(Error::Unsupported(format!(
            "'{family}' encoders load from GGUF only; use the GGUF build of this model"
        )));
    }
    if family.starts_with("gemma") && !gemma2 {
        return Err(Error::Unsupported(format!(
            "architecture '{family}' from safetensors is not supported yet (its norms and embedding need Gemma \
             semantics the safetensors path does not apply); convert the GGUF build of the model instead"
        )));
    }

    let num_layers = cfg_usize(&["num_hidden_layers", "n_layer", "num_layers"])
        .unwrap_or_else(|| layers.len().max(1));
    let hidden_size = cfg_usize(&["hidden_size", "d_model"]).unwrap_or(inferred_hidden);
    if hidden_size == 0 {
        return fmt_err("unable to determine model hidden_size from safetensors/config.json");
    }
    let vocab_size = cfg_usize(&["vocab_size"]).unwrap_or(inferred_vocab);

    let num_attention_heads = if kind == ModelArchitectureKind::MambaSsm {
        0
    } else {
        // SECURITY: fail closed (CWE-754, RRB-W2-05). The head count cannot be read from
        // tensor shapes; the old silent default of 4 compiled a model that then failed at
        // load ("matvec shape mismatch") or, worse, ran with the wrong geometry.
        match cfg_usize(&["num_attention_heads"]) {
            Some(n) if n > 0 => n,
            // A file with no layer tensors has nothing to run; later checks name its real fault.
            _ if layers.is_empty() => 4,
            _ => {
                return fmt_err(
                    "num_attention_heads is missing: it cannot be inferred from a bare safetensors file; \
                     provide config.json next to the weights",
                )
            }
        }
    };
    let num_kv_heads = if kind == ModelArchitectureKind::MambaSsm {
        0
    } else {
        cfg_usize(&["num_key_value_heads"]).unwrap_or(num_attention_heads)
    };
    let head_dim = hidden_size
        .checked_div(num_attention_heads)
        .map(|d| cfg_usize(&["head_dim"]).unwrap_or(d))
        .unwrap_or(0);
    let intermediate_size = cfg_usize(&["intermediate_size", "ffn_dim"])
        .or(if inferred_inter > 0 {
            Some(inferred_inter)
        } else {
            None
        })
        .unwrap_or(hidden_size * 2);
    let max_seq_len = cfg_usize(&["max_position_embeddings", "max_seq_len"]).unwrap_or(2048);
    let rms_norm_eps = cfg_f32(&["rms_norm_eps", "layer_norm_epsilon"]).unwrap_or(1e-5);
    let rope_theta = cfg_f32(&["rope_theta"]).unwrap_or(10_000.0);
    let tie_word_embeddings = cfg
        .and_then(|c| c.get("tie_word_embeddings"))
        .and_then(|v| v.as_bool())
        .unwrap_or(!has_output_weight);
    let variant = match cfg {
        Some(cfg) if gemma2 => gemma2_safetensors_variant(cfg, hidden_size, head_dim, max_seq_len)?,
        _ if gemma2 => return fmt_err("a gemma2 safetensors model needs its config.json"),
        _ => ArchVariant::default(),
    };

    let config = ArchitectureConfig {
        kind,
        family,
        vocab_size,
        hidden_size,
        num_layers,
        num_attention_heads,
        num_kv_heads,
        head_dim,
        intermediate_size,
        max_seq_len,
        rms_norm_eps,
        rope_theta,
        rope_interleaved: false,
        tie_word_embeddings,
        num_experts: num_experts.or_else(|| layers.iter().find_map(|l| l.num_experts)),
        num_experts_per_tok: num_experts_per_tok.or_else(|| layers.iter().find_map(|l| l.top_k)),
        ssm_d_inner,
        ssm_d_conv,
        ssm_d_state,
        ssm_dt_rank,
        variant,
    };

    Ok((config, layers))
}

#[cfg(test)]
mod packed_expert_tests {

    /// Page 09 section 6, change 7: a GGUF without `general.architecture` is refused as unknown, never read as llama.
    #[test]
    fn gguf_without_architecture_is_refused_as_unknown() {
        let dir = std::env::temp_dir().join(format!("nexus-arch-unknown-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = crate::synth::build_synthetic_transformer_gguf(&dir.join("t.gguf")).unwrap();
        // The known file converts; renaming the key (same length) removes the architecture.
        assert!(super::classify_gguf(&crate::gguf::GgufFile::open(&path).unwrap()).is_ok());
        let mut bytes = std::fs::read(&path).unwrap();
        let key = b"general.architecture";
        let at = bytes.windows(key.len()).position(|w| w == key).unwrap();
        bytes[at..at + key.len()].copy_from_slice(b"general.architectXre");
        let bad = dir.join("no-arch.gguf");
        std::fs::write(&bad, &bytes).unwrap();
        let err = super::classify_gguf(&crate::gguf::GgufFile::open(&bad).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("architecture unknown"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
    use super::{
        canonicalize_tensor_name, check_unmapped_layer_tensors, gguf_rope_interleaved,
        is_unmapped_layer_tensor, packed_experts, unsupported_tensor_reason,
    };

    /// MA-22: fused Q/K/V and gate/up rows are split exactly, and a shape that does not add up is refused.
    #[test]
    fn fused_tensors_split_by_declared_rows_or_are_refused() {
        use super::{fused_parts, FusedGeometry};
        let g = FusedGeometry {
            q_rows: 3072,
            kv_rows: 1024,
            ff: 8192,
            split_gate_up: true,
            gdn: None,
        };
        let qkv = fused_parts("blk.4.attn_qkv.weight", &[5120, 3072], Some(&g))
            .unwrap()
            .unwrap();
        let got: Vec<_> = qkv
            .iter()
            .map(|p| (p.role.as_str(), p.row_start, p.rows))
            .collect();
        assert_eq!(
            got,
            [
                ("q_proj", 0, 3072),
                ("k_proj", 3072, 1024),
                ("v_proj", 4096, 1024)
            ]
        );
        assert_eq!(qkv[1].canon, "layers.4.attn.k_proj.weight");
        let bias = fused_parts("blk.0.attn_qkv.bias", &[5120], Some(&g))
            .unwrap()
            .unwrap();
        assert_eq!(bias[2].role, "v_bias");
        assert!(fused_parts("blk.0.attn_qkv.weight", &[5000, 3072], Some(&g)).is_err());
        assert!(fused_parts("blk.0.attn_qkv.weight", &[5120, 3072], None).is_err());
        let up = fused_parts("blk.1.ffn_up.weight", &[16384, 3072], Some(&g))
            .unwrap()
            .unwrap();
        let got: Vec<_> = up
            .iter()
            .map(|p| (p.role.as_str(), p.row_start, p.rows))
            .collect();
        assert_eq!(got, [("gate_proj", 0, 8192), ("up_proj", 8192, 8192)]);
        assert!(fused_parts("blk.1.ffn_up.weight", &[12000, 3072], Some(&g)).is_err());
        let plain = FusedGeometry {
            split_gate_up: false,
            ..g
        };
        assert!(
            fused_parts("blk.1.ffn_up.weight", &[8192, 3072], Some(&plain))
                .unwrap()
                .is_none()
        );
        assert!(fused_parts("blk.1.attn_q.weight", &[3072, 3072], Some(&g))
            .unwrap()
            .is_none());
        // The fused and sandwich-norm tensors are mapped, so the unmapped-tensor check passes them.
        assert!(check_unmapped_layer_tensors(
            [
                "blk.0.attn_qkv.weight",
                "blk.0.post_attention_norm.weight",
                "blk.0.post_ffw_norm.weight"
            ]
            .into_iter()
        )
        .is_ok());
    }

    /// MA-24: gpt-oss stacked expert biases split into one bias per expert; a bad shape is refused; the new
    /// attention tensors are mapped so the unmapped-tensor check passes them.
    #[test]
    fn gpt_oss_expert_biases_and_sinks_are_mapped() {
        use super::{expert_bias_name, packed_expert_biases};
        assert_eq!(
            packed_expert_biases("blk.3.ffn_up_exps.bias", &[32, 2880]).unwrap(),
            Some((3, "up_bias", 32, 2880))
        );
        assert_eq!(
            expert_bias_name(3, "down_bias", 7),
            (
                "layers.3.moe.experts.7.down_proj.bias".to_string(),
                "expert.7.down_bias".to_string()
            )
        );
        assert!(packed_expert_biases("blk.3.ffn_up_exps.bias", &[32]).is_err());
        assert!(
            packed_expert_biases("blk.3.ffn_up_exps.weight", &[32, 2, 2])
                .unwrap()
                .is_none()
        );
        assert!(check_unmapped_layer_tensors(
            [
                "blk.0.attn_sinks.weight",
                "blk.0.attn_output.bias",
                "blk.0.ffn_gate_inp.bias"
            ]
            .into_iter()
        )
        .is_ok());
        assert!(!gguf_rope_interleaved("gpt-oss"));
    }

    /// PC run 2026-11-29: vision towers are skipped, text layers are not, and dense MLP biases are mapped.
    #[test]
    fn vision_towers_are_left_out_but_text_layers_stay_checked() {
        use super::is_multimodal_tower_tensor;
        // Ollama vision-language GGUFs (Gemma 3, Qwen3-VL, Ministral 3) carry `v.` and `mm.` tensors.
        assert!(is_multimodal_tower_tensor("v.blk.0.attn_k.bias"));
        assert!(is_multimodal_tower_tensor("mm.linear_1.weight"));
        assert!(is_multimodal_tower_tensor(
            "model.vision_tower.blocks.0.attn.qkv.weight"
        ));
        assert!(check_unmapped_layer_tensors(
            [
                "v.blk.0.attn_k.weight",
                "v.patch_conv.weight",
                "mm.patch_merger.merging_layer.weight"
            ]
            .into_iter()
        )
        .is_ok());
        // A text layer tensor is never skipped by the tower rule, so the check stays fail-closed.
        assert!(!is_multimodal_tower_tensor("blk.0.v.weird.weight"));
        assert!(check_unmapped_layer_tensors(["blk.0.weird.weight"].into_iter()).is_err());
        // Dense MLP biases (Granite Code) are mapped to roles the engine applies.
        for (raw, role) in [
            ("blk.3.ffn_gate.bias", "gate_bias"),
            ("blk.3.ffn_up.bias", "up_bias"),
            ("blk.3.ffn_down.bias", "down_bias"),
            ("model.layers.3.mlp.down_proj.bias", "down_bias"),
        ] {
            assert_eq!(
                canonicalize_tensor_name(raw).1,
                Some((3, role.to_string())),
                "{raw}"
            );
        }
    }

    #[test]
    fn yarn_attention_factor_follows_hf_mscale_rules() {
        use super::yarn_attn_correction;
        // No mscale keys: the kernel's 1 + 0.1 ln f already matches HF.
        assert_eq!(yarn_attn_correction(16.0, None, None), None);
        // Ministral 3: mscale = mscale_all_dim = 1, so HF uses a total factor of 1 and the kernel must be undone.
        let c = yarn_attn_correction(16.0, Some(1.0), Some(1.0)).unwrap();
        assert!((c * (1.0 + 0.1 * 16f32.ln()) - 1.0).abs() < 1e-5);
        // mscale = 1 and no mscale_all_dim gives the default again.
        assert_eq!(yarn_attn_correction(16.0, Some(1.0), None), None);
        // Bad values never produce NaN.
        assert_eq!(
            yarn_attn_correction(16.0, Some(f32::NAN), Some(f32::NAN)),
            None
        );
    }

    /// MA-25 / Gemma 4: per-layer KV-head lists and sliding patterns are read exactly or refused.
    #[test]
    fn per_layer_kv_heads_and_patterns_are_read_or_refused() {
        use super::{gemma4_kv_from, kv_heads_from, sliding_period_from};
        use crate::gguf::GgufValue as V;
        let arr = |xs: &[u32]| V::Array(xs.iter().map(|&x| V::U32(x)).collect());
        // Granite 4 hybrid: 0 for Mamba-2 layers, one shared count for attention layers.
        assert_eq!(
            kv_heads_from(Some(&arr(&[0, 0, 4, 0, 4]))).unwrap(),
            Some(4)
        );
        assert!(kv_heads_from(Some(&arr(&[0, 2, 4]))).is_err());
        assert_eq!(kv_heads_from(Some(&V::U32(8))).unwrap(), Some(8));
        // Gemma 4 12B: five sliding layers then one global, twice.
        let flags = V::Array(
            [true, true, true, true, true, false]
                .repeat(2)
                .into_iter()
                .map(V::Bool)
                .collect(),
        );
        assert_eq!(sliding_period_from(Some(&flags), "k", 12).unwrap(), 6);
        assert!(sliding_period_from(Some(&flags), "k", 13).is_err());
        let odd = V::Array([true, false, true, true].into_iter().map(V::Bool).collect());
        assert!(sliding_period_from(Some(&odd), "k", 4).is_err());
        let kv = arr(&[8, 8, 8, 8, 8, 1, 8, 8, 8, 8, 8, 1]);
        assert_eq!(gemma4_kv_from(Some(&kv), "k", 12, 6).unwrap(), (8, 1));
        let bad = arr(&[8, 8, 4, 8, 8, 1, 8, 8, 8, 8, 8, 1]);
        assert!(gemma4_kv_from(Some(&bad), "k", 12, 6).is_err());
        // Tensor names added for Granite 4 hybrid and Gemma 4 are mapped, not dropped.
        assert!(check_unmapped_layer_tensors(
            [
                "blk.0.ffn_gate_shexp.weight",
                "blk.0.ffn_up_shexp.weight",
                "blk.0.ffn_down_shexp.weight",
                "blk.0.layer_output_scale.weight",
                "blk.0.ssm_in.weight",
                "blk.0.ssm_dt.bias",
            ]
            .into_iter()
        )
        .is_ok());
    }

    /// MA-23: the Gemma 3 local/global pattern follows llama.cpp (`i % n < n - 1` slides).
    #[test]
    fn sliding_layer_pattern_matches_llama_cpp() {
        use super::ArchVariant;
        let v = ArchVariant {
            sliding_window: Some(512),
            sliding_window_pattern: Some(6),
            ..Default::default()
        };
        let global: Vec<usize> = (0..18).filter(|&i| !v.is_sliding_layer(i)).collect();
        assert_eq!(global, [5, 11, 17]);
        let every = ArchVariant {
            sliding_window: Some(2047),
            ..Default::default()
        };
        assert!((0..4).all(|i| every.is_sliding_layer(i)));
        assert!(!ArchVariant::default().is_sliding_layer(0));
        assert!(ArchVariant::default().is_plain());
    }

    /// RRB-W2-06: a real BitNet GGUF must be refused, not compiled into garbage.
    #[test]
    fn bitnet_sub_norms_are_refused_not_dropped() {
        assert!(unsupported_tensor_reason("blk.0.attn_sub_norm.weight").is_some());
        assert!(unsupported_tensor_reason("blk.23.ffn_sub_norm.weight").is_some());
        assert!(unsupported_tensor_reason("blk.0.attn_norm.weight").is_none());
        assert!(unsupported_tensor_reason("blk.0.ffn_norm.weight").is_none());
    }

    #[test]
    fn qwen3_uses_head_norm_roles_and_split_half_rope() {
        assert!(!gguf_rope_interleaved("qwen3moe"));
        assert!(!gguf_rope_interleaved("qwen3"));
        assert!(gguf_rope_interleaved("llama"));
        assert_eq!(
            canonicalize_tensor_name("blk.3.attn_q_norm.weight").1,
            Some((3, "q_norm".into()))
        );
        assert_eq!(
            canonicalize_tensor_name("blk.3.attn_k_norm.weight").1,
            Some((3, "k_norm".into()))
        );
        assert_eq!(
            canonicalize_tensor_name("model.layers.3.self_attn.q_norm.weight").1,
            Some((3, "q_norm".into()))
        );
    }

    #[test]
    fn packed_expert_names_are_checked_and_mapped_without_guessing() {
        let spec = packed_experts("blk.7.ffn_down_exps.weight", &[3, 64, 128])
            .unwrap()
            .unwrap();
        assert_eq!(
            (spec.layer, spec.experts, spec.rows, spec.cols),
            (7, 3, 64, 128)
        );
        assert_eq!(
            spec.name_and_role(2),
            (
                "layers.7.moe.experts.2.down_proj.weight".into(),
                "expert.2.down_proj".into()
            )
        );
        // Gemma 4 fused gate/up slab: two roles per expert, and an odd row count is refused.
        let fused = packed_experts("blk.2.ffn_gate_up_exps.weight", &[4, 1408, 2816])
            .unwrap()
            .unwrap();
        assert!(fused.gate_up);
        assert_eq!(fused.part_suffixes(), &["gate_proj", "up_proj"]);
        assert_eq!(
            fused.part_name_and_role(3, "up_proj"),
            (
                "layers.2.moe.experts.3.up_proj.weight".to_string(),
                "expert.3.up_proj".to_string()
            )
        );
        assert!(packed_experts("blk.2.ffn_gate_up_exps.weight", &[4, 1407, 2816]).is_err());
        assert_eq!(spec.part_suffixes(), &["down_proj"]);
        assert!(packed_experts("blk.7.ffn_gate_exps.weight", &[3, 64]).is_err());
        assert!(packed_experts("blk.7.ffn_gate_exps.weight", &[0, 64, 128]).is_err());
        assert!(packed_experts("blk.7.ffn_gate_exps.weight", &[4097, 64, 128]).is_err());
        assert!(packed_experts("blk.no.ffn_gate_exps.weight", &[3, 64, 128]).is_err());
        assert!(packed_experts("blk.7.ffn_gate.weight", &[64, 128])
            .unwrap()
            .is_none());
    }

    /// RRW1-01: layer tensors that no role maps (silently ignored by the engine) must be detected.
    #[test]
    fn gemma4_kv_sharing_reads_the_last_layer_of_the_same_kind() {
        use super::ArchVariant;
        // Gemma 4 E2B: 35 layers, every 5th global, layers 15.. share K/V (NRT-3).
        let v = ArchVariant {
            sliding_window: Some(512),
            sliding_window_pattern: Some(5),
            kv_shared_from: Some(15),
            ..ArchVariant::default()
        };
        assert_eq!(v.kv_source_layer(3), Some(3));
        assert_eq!(v.kv_source_layer(14), Some(14));
        assert_eq!(v.kv_source_layer(15), Some(13)); // sliding -> last sliding with own K/V
        assert_eq!(v.kv_source_layer(19), Some(14)); // global -> last global with own K/V
        assert_eq!(v.kv_source_layer(34), Some(14));
        let none = ArchVariant {
            kv_shared_from: Some(1),
            sliding_window: Some(4),
            ..ArchVariant::default()
        };
        assert_eq!(none.kv_source_layer(1), None);
        // The three per-layer embedding tensors are mapped, so the unmapped-tensor guard passes them.
        assert!(check_unmapped_layer_tensors(
            [
                "blk.0.inp_gate.weight",
                "blk.0.proj.weight",
                "blk.0.post_norm.weight"
            ]
            .into_iter()
        )
        .is_ok());
    }

    /// PRC-21b: the Gemma 3n AltUp geometry check accepts the released layout (4 copies, 10 sparse + 20 dense
    /// layers) and refuses out-of-range values (CWE-400, CWE-754).
    #[test]
    fn altup_spec_bounds() {
        use super::AltUpSpec;
        let mut sparsity = vec![Some(1.6448534f32); 10];
        sparsity.extend(vec![None; 20]);
        let ok = AltUpSpec {
            inputs: 4,
            active: 0,
            sparsity,
        };
        assert!(ok.is_valid(30));
        assert!(!ok.is_valid(29), "one entry per layer");
        assert!(
            !AltUpSpec {
                inputs: 4,
                active: 4,
                ..ok.clone()
            }
            .is_valid(30),
            "active copy inside the copies"
        );
        assert!(
            !AltUpSpec {
                inputs: 64,
                ..ok.clone()
            }
            .is_valid(30),
            "bounded copy count"
        );
        let mut nan = ok.clone();
        nan.sparsity[0] = Some(f32::NAN);
        assert!(!nan.is_valid(30), "non-finite multiplier");
    }

    #[test]
    fn unmapped_layer_tensors_are_detected_but_known_ones_are_not() {
        let check = |n: &str| is_unmapped_layer_tensor(n, &canonicalize_tensor_name(n).1);
        assert!(check("model.layers.3.self_attn.mystery_proj.weight"));
        assert!(check("blk.2.attn_mystery.weight"));
        assert!(!check("model.layers.3.self_attn.q_proj.weight"));
        assert!(!check("model.layers.3.self_attn.q_proj.bias"));
        assert!(!check("blk.0.attn_q.bias"));
        assert!(!check("model.layers.0.self_attn.rotary_emb.inv_freq"));
        assert!(!check("blk.0.ffn_gate_exps.weight"));
        assert!(!check("lm_head.weight"));
        assert!(check_unmapped_layer_tensors(
            ["model.layers.0.self_attn.q_proj.weight"].into_iter()
        )
        .is_ok());
        assert!(check_unmapped_layer_tensors(["model.layers.0.weird.weight"].into_iter()).is_err());
    }
}
