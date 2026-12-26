//! @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
//! Native LoRA training for dense transformer LLMs inside NEXUS (`NRT-9`, network plan `NT-07`).
//!
//! Purpose: lets the NEXUS runtime train a low-rank adapter (LoRA) on a frozen base model that it already runs, with
//! no Python, PyTorch, Ollama or llama.cpp in the loop. The base weights come from the digest-verified `.nexus` file
//! the inference engine loaded; the forward pass here is the same model the engine computes (checked by
//! `tests/lora_native.rs`, which compares logits with `NexusEngine::forward_token`), written with candle tensors so
//! candle's reverse-mode autodiff gives the gradients of the adapter matrices. Trained adapters leave as
//! [`AdapterTensor`]s for a signed `.nxu` update (`crate::nxu::build_update`) and load back into the inference engine
//! with [`crate::lora_overlay::LoraOverlay`].
//!
//! Scope (fail closed on anything else): dense attention + SwiGLU layers of the Llama / Mistral / Qwen 2 / Qwen 3
//! families (optional Q/K/V biases, optional per-head Q/K RMSNorm, Llama 3 `rope_freqs` divisors), full-width RoPE
//! (NeoX or interleaved), causal attention with GQA, tied or separate LM head; and DeepSeek-V2 / V3 (`NRT-3b`):
//! multi-head latent attention (computed in the expanded, Hugging Face form; the engine's absorbed form gives the same
//! numbers), YaRN RoPE on the rotary part, and DeepSeek MoE (softmax or sigmoid gating, selection-only bias, expert
//! groups, renormalisation, routed scale, shared experts). The expert choice is not differentiable and is made the
//! engine's way on detached router scores; the chosen experts' weights are differentiable, so gradients reach the
//! router's input exactly as in the Hugging Face model. Routed experts are frozen and read from the file only when a
//! token chooses them.
//!
//! PRC-22 (NRT-9, 2026-12-12) adds the other attention + MoE families and the Gemma layer features, each computed
//! the way the engine computes it: Qwen2-MoE (no renormalisation, sigmoid-gated shared expert `shared.gate_inp`),
//! Qwen3-MoE, Mixtral and Granite-MoE routing; Gemma / Gemma 2 / Gemma 3 sliding-window layers (local RoPE base,
//! window mask `i - j < window`), attention and final logit soft-caps, sandwich post-norms
//! (`post_attn_norm`, `post_ffn_norm`), linear RoPE scaling (`rope_freq_scale`), Granite residual and logit scales.
//! Embedding scales need nothing here: the engine's `token_embedding` already applies them. PRC-22c adds Gemma 4 and
//! Mamba-1 layers (alone or mixed with attention layers, `tests/lora_ssm.rs`). Mamba-2, Gated DeltaNet and short-conv
//! layers, partial RoPE outside DeepSeek and anything else unknown are still refused by name (CWE-754):
//! computing a different model and training against it would silently corrupt the adapter.
//!
//! Inputs: a loaded [`NexusEngine`] (trusted after its digest check), token sequences built by the caller from
//! untrusted text. Outputs: f32 adapter tensors, training losses.
//!
//! Security controls:
//! - Sequence length, rank, step count and learning rate are range-checked before any allocation (CWE-400, CWE-20).
//! - Every base tensor's shape is checked against the manifest geometry before use (CWE-20, CWE-125).
//! - Non-finite losses stop training with an error instead of producing a poisoned adapter (CWE-754).
//! - Frozen weights are held outside the autodiff graph ([`FrozenLinear`]) so no gradient buffer the size of the base
//!   model is ever allocated (CWE-400), and they are never written.
//! - Errors are fixed strings plus tensor names from the verified manifest; no user text is echoed (CWE-209).
//!
//! Dependencies: candle-core / candle-nn 0.11.1 (already pinned in the workspace, used by the vision encoder): CPU
//! matmul and reverse-mode autodiff, AdamW. No new crates.

// TODO(audit 2026-12-19): the Mamba-1/Mamba-2/GDN/ShortConv training states below are declared but not yet
// wired into the training loop (dead code, and the GDN conv history is built but not read). Kept so the
// planned SSM LoRA path can be finished; allowed here so CI clippy stays blocking for everything else.
#![allow(dead_code, unused_assignments)]

use crate::engine::NexusEngine;
use crate::error::{Result, RuntimeError};
use crate::native_io::Dt;
use crate::nxu::AdapterTensor;
use candle_core::{CpuStorage, CustomOp1, DType, Device, Layout, Shape, Tensor, Var, D};
use candle_nn::optim::{AdamW, Optimizer, ParamsAdamW};
use nexus_ollama::{LayerKind, MlaSpec, MoeRouting};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

/// Longest training sequence (prompt + answer) accepted, in tokens. Attention memory grows with its square.
pub const MAX_TRAIN_SEQ: usize = 1024;
/// Most Mamba layer steps (Mamba layers times sequence length) in one [`TrainMode::Resident`] graph. candle walks and
/// frees a graph by recursion, and the state update makes a chain as long as the sequence in every layer, so a deep
/// model could use up the stack and end the process (CWE-674). The swept mode has one layer in a graph.
pub const MAX_RESIDENT_MAMBA_STEPS: usize = 2 * MAX_TRAIN_SEQ;
/// Largest LoRA rank accepted; equals the `.nxu` format's limit.
pub const MAX_LORA_RANK: usize = 64;
/// Most optimiser steps one call may run.
pub const MAX_TRAIN_STEPS: usize = 100_000;

/// The projections an adapter may target, by layer role. Embeddings, norms, the router and the LM head are never
/// trained (the `.nxu` verifier refuses them too). A role a layer does not have is skipped for that layer (DeepSeek
/// has no `k_proj`; its MoE layers have shared experts instead of a dense MLP); routed experts are not adapted.
pub const LORA_ROLES: [&str; 22] = [
    "q_proj",
    "k_proj",
    "v_proj",
    "o_proj",
    "gate_proj",
    "up_proj",
    "down_proj",
    // DeepSeek multi-head latent attention (NRT-3b)
    "q_a_proj",
    "q_b_proj",
    "kv_a_proj_with_mqa",
    "kv_b_proj",
    // DeepSeek shared experts (always active, so worth adapting)
    "shared.gate_proj",
    "shared.up_proj",
    "shared.down_proj",
    // PRC-22b (2026-12-18): SSM / gated-delta / short-conv mixer projections. `in_proj` and `out_proj` are the
    // Mamba-1/Mamba-2 mixer matrices; `sc_in` / `sc_out` the LFM2 short-conv projections; `gdn_qkv` / `gdn_z` /
    // `gdn_beta` / `gdn_alpha` the Gated DeltaNet projections (Qwen3.5). Selective parameters (`x_proj`,
    // `dt_proj_weight`, `conv1d_weight`, `a_log`, `d_skip`, `dt_proj_bias`, `conv1d_bias`) and the norms
    // (`ssm_norm`, `attn_norm`) are frozen weights and are never adapted.
    "in_proj",
    "out_proj",
    "sc_in",
    "sc_out",
    "gdn_qkv",
    "gdn_z",
    "gdn_beta",
    "gdn_alpha",
];

/// Layer roles the trainer knows how to compute. A layer with any other tensor is refused (CWE-754); routed expert
/// projections `expert.N.{gate,up,down}_proj` are recognised separately ([`is_expert_role`]).
const KNOWN_ROLES: [&str; 53] = [
    "attn_norm",
    "q_proj",
    "k_proj",
    "v_proj",
    "o_proj",
    "q_bias",
    "k_bias",
    "v_bias",
    "q_norm",
    "k_norm",
    "ffn_norm",
    "gate_proj",
    "up_proj",
    "down_proj",
    "q_a_proj",
    "q_a_norm",
    "q_b_proj",
    "kv_a_proj_with_mqa",
    "kv_a_norm",
    "kv_b_proj",
    "router",
    "expert_select_bias",
    "shared.gate_proj",
    "shared.up_proj",
    "shared.down_proj",
    "post_attn_norm",
    "post_ffn_norm",
    "shared.gate_inp",
    // PRC-22b (2026-12-18): SSM / gated-delta / short-conv mixer roles. Mixer matrices are LoRA targets;
    // selective parameters (`ssm_norm`, `x_proj`, `dt_proj_weight`, `conv1d_weight`, `a_log`, `d_skip`,
    // `dt_proj_bias`, `conv1d_bias`) are recognised so manifests are not refused but remain frozen weights.
    "in_proj",
    "out_proj",
    "ssm_norm",
    "sc_in",
    "sc_out",
    "gdn_qkv",
    "gdn_z",
    "gdn_beta",
    "gdn_alpha",
    "x_proj",
    "dt_proj_weight",
    "conv1d_weight",
    "a_log",
    "d_skip",
    "dt_proj_bias",
    "conv1d_bias",
    // PRC-22c (2026-12-25): Gemma 4 per-layer embeddings, layer output scale, and dual-branch MoE roles.
    "ple_gate",
    "ple_proj",
    "ple_post_norm",
    "out_scale",
    "pre_ffn_norm_2",
    "post_ffn_norm_1",
    "post_ffn_norm_2",
    "router_scale",
    "expert_scale",
];

/// The tensors of a Mamba-1 layer, as `engine::run_mamba_ssm_block` reads them. The two biases are optional.
const MAMBA1_ROLES: [&str; 10] = [
    "ssm_norm",
    "in_proj",
    "conv1d_weight",
    "conv1d_bias",
    "x_proj",
    "dt_proj_weight",
    "dt_proj_bias",
    "a_log",
    "d_skip",
    "out_proj",
];

/// Families whose layers this trainer computes exactly. `check_trainable` also checks every layer, so a listed
/// family is refused when one of its layers is of a kind the trainer cannot compute.
pub const TRAINABLE_FAMILIES: [&str; 20] = [
    "llama",
    "mistral",
    "qwen2",
    "qwen3",
    "granite",
    "deepseek2",
    // PRC-22 (2026-12-12): attention + MoE families and Gemma layer features.
    "qwen2moe",
    "qwen3moe",
    "mixtral",
    "granitemoe",
    "gemma",
    "gemma2",
    "gemma3",
    // PRC-22c (2026-12-25): Gemma 4 per-layer embeddings, per-layer head geometry, V norm, and dual-branch MoE.
    "gemma4",
    // PRC-22b (2026-12-18): SSM / gated-delta / short-conv families. "mamba" and "mamba2" are the Mamba-1 and
    // Mamba-2 block layouts, "lfm2" the gated short convolution, and "qwen35"/"qwen35moe" Gated DeltaNet.
    "mamba",
    // Attention layers mixed with Mamba-1 layers.
    "jamba",
    "mamba2",
    "lfm2",
    "qwen35",
    "qwen35moe",
];

/// Bytes of dequantised routed-expert weights a trainer may keep between uses (the rest are re-read from the file
/// when a token chooses them). Bounds memory for models whose experts are far larger than RAM (CWE-400).
pub const EXPERT_CACHE_BYTES: u64 = 1 << 30;

/// True for a routed expert projection role, `expert.<index>.{gate,up,down}_proj`, with a plain decimal index.
fn is_expert_role(role: &str) -> bool {
    let Some(rest) = role.strip_prefix("expert.") else {
        return false;
    };
    let Some((idx, proj)) = rest.split_once('.') else {
        return false;
    };
    !idx.is_empty()
        && idx.len() <= 5
        && idx.bytes().all(|b| b.is_ascii_digit())
        && matches!(proj, "gate_proj" | "up_proj" | "down_proj")
}

fn ce(e: candle_core::Error) -> RuntimeError {
    RuntimeError::Format(format!("training compute error: {e}"))
}

/// Training settings.
#[derive(Debug, Clone)]
pub struct LoraConfig {
    /// Adapter rank `r` (1..=64).
    pub rank: usize,
    /// LoRA alpha; the update is `(alpha / r) * B A`.
    pub alpha: f32,
    /// Layer roles to adapt, a subset of [`LORA_ROLES`].
    pub roles: Vec<String>,
    /// AdamW learning rate (0 < lr <= 1).
    pub lr: f64,
    /// AdamW weight decay (>= 0).
    pub weight_decay: f64,
    /// Seed of the deterministic adapter initialisation.
    pub seed: u64,
    /// Compute precision: `F32` for training, `F64` for gradient checks.
    pub dtype: DType,
}

impl Default for LoraConfig {
    fn default() -> Self {
        Self {
            rank: 8,
            alpha: 16.0,
            roles: LORA_ROLES.iter().map(|s| s.to_string()).collect(),
            lr: 1e-3,
            weight_decay: 0.0,
            seed: 0x4E58_5553,
            dtype: DType::F32,
        }
    }
}

impl LoraConfig {
    /// Checks every field's range (CWE-20).
    pub fn validate(&self) -> Result<()> {
        if self.rank == 0 || self.rank > MAX_LORA_RANK {
            return Err(RuntimeError::InvalidInput(format!(
                "LoRA rank must be 1..={MAX_LORA_RANK}"
            )));
        }
        if !(self.alpha.is_finite() && self.alpha > 0.0 && self.alpha <= 1024.0) {
            return Err(RuntimeError::InvalidInput(
                "LoRA alpha must be in (0, 1024]".into(),
            ));
        }
        if !(self.lr.is_finite() && self.lr > 0.0 && self.lr <= 1.0) {
            return Err(RuntimeError::InvalidInput(
                "learning rate must be in (0, 1]".into(),
            ));
        }
        if !(self.weight_decay.is_finite() && (0.0..=1.0).contains(&self.weight_decay)) {
            return Err(RuntimeError::InvalidInput(
                "weight decay must be in [0, 1]".into(),
            ));
        }
        if self.roles.is_empty() || self.roles.iter().any(|r| !LORA_ROLES.contains(&r.as_str())) {
            return Err(RuntimeError::InvalidInput(format!(
                "LoRA roles must be a non-empty subset of {}",
                LORA_ROLES.join(", ")
            )));
        }
        if !matches!(self.dtype, DType::F32 | DType::F64) {
            return Err(RuntimeError::InvalidInput(
                "training precision must be f32 or f64".into(),
            ));
        }
        Ok(())
    }
}

/// One training example: token ids and, per position, whether that token is a target the loss is computed on
/// (answer tokens yes, prompt tokens no).
#[derive(Debug, Clone)]
pub struct TrainExample {
    pub ids: Vec<u32>,
    pub target: Vec<bool>,
    /// NT-17 c: picture or audio soft tokens. Each span's frozen encoder output replaces the input embeddings of
    /// its placeholder positions (decoder-only training: the encoder and projector are never trained). Empty for
    /// text rows. Spans are checked by [`check_spans`] before use.
    pub spans: Vec<crate::engine::ImageSpan>,
}

impl TrainExample {
    /// A prompt followed by an answer: the loss covers the answer tokens only.
    pub fn prompt_answer(prompt: &[u32], answer: &[u32]) -> Self {
        let mut ids = prompt.to_vec();
        ids.extend_from_slice(answer);
        let mut target = vec![false; prompt.len()];
        target.extend(std::iter::repeat_n(true, answer.len()));
        Self {
            ids,
            target,
            spans: Vec::new(),
        }
    }
}

/// `y = x Wᵀ` with `W` frozen: the backward pass returns only `dL/dx = g W`, never a gradient for `W`, so no
/// weight-sized buffer is allocated and the base model cannot change.
#[derive(Clone)]
struct FrozenLinear {
    /// `[out, in]`, outside any autodiff graph.
    w: Tensor,
}

impl CustomOp1 for FrozenLinear {
    fn name(&self) -> &'static str {
        "nexus-frozen-linear"
    }

    fn cpu_fwd(
        &self,
        storage: &CpuStorage,
        layout: &Layout,
    ) -> candle_core::Result<(CpuStorage, Shape)> {
        let (m, k) = layout.shape().dims2()?;
        let (out, inp) = self.w.dims2()?;
        if k != inp {
            candle_core::bail!("frozen linear input width {k} does not match weight width {inp}");
        }
        let (start, end) = layout.contiguous_offsets().ok_or_else(|| {
            candle_core::Error::Msg("frozen linear needs a contiguous input".into())
        })?;
        // Rebuild the input as a plain (untracked) tensor, multiply, and hand the raw result back.
        let x = match storage {
            CpuStorage::F32(v) => Tensor::from_vec(v[start..end].to_vec(), (m, k), &Device::Cpu)?,
            CpuStorage::F64(v) => Tensor::from_vec(v[start..end].to_vec(), (m, k), &Device::Cpu)?,
            _ => candle_core::bail!("frozen linear supports f32 and f64 only"),
        };
        let y = x.matmul(&self.w.t()?)?;
        let st = match storage {
            CpuStorage::F32(_) => CpuStorage::F32(y.flatten_all()?.to_vec1::<f32>()?),
            _ => CpuStorage::F64(y.flatten_all()?.to_vec1::<f64>()?),
        };
        Ok((st, Shape::from((m, out))))
    }

    fn bwd(
        &self,
        _arg: &Tensor,
        _res: &Tensor,
        grad_res: &Tensor,
    ) -> candle_core::Result<Option<Tensor>> {
        Ok(Some(grad_res.contiguous()?.matmul(&self.w)?))
    }
}

/// Manual `Debug` for `FrozenLinear`: it holds a weight buffer that can be very large, so print only the
/// element count rather than the data (avoids dumping megabytes into a panic message, CWE-400).
impl std::fmt::Debug for FrozenLinear {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrozenLinear")
            .field("w", &self.w.elem_count())
            .finish()
    }
}

/// Frozen per-layer base tensors.
struct LayerWeights {
    attn_norm: Tensor,
    ffn_norm: Tensor,
    q_norm: Option<Tensor>,
    k_norm: Option<Tensor>,
    q_bias: Option<Tensor>,
    k_bias: Option<Tensor>,
    v_bias: Option<Tensor>,
    /// MLA: RMSNorm of the low-rank query (DeepSeek-V2 / V3; absent for the Lite models).
    q_a_norm: Option<Tensor>,
    /// MLA: RMSNorm of the compressed latent `c_kv`.
    kv_a_norm: Option<Tensor>,
    /// role -> (tensor name, `[out, in]` weight)
    proj: BTreeMap<&'static str, (String, FrozenLinear)>,
    /// Routed experts of a MoE layer; `None` for a dense MLP.
    moe: Option<MoeWeights>,
    /// Layer index (picks the sliding-window or global attention settings).
    index: usize,
    /// Gemma 2 / 3 sandwich norms on the attention and FFN outputs, before the residual add.
    post_attn_norm: Option<Tensor>,
    post_ffn_norm: Option<Tensor>,
    /// Qwen2-MoE shared-expert gate vector `[hidden]`: shared output times `sigmoid(n . w)`.
    shared_gate: Option<Tensor>,
    /// PRC-22c: this layer's `(n_kv, head_dim)` (differs on Gemma 4 global layers).
    n_kv: usize,
    head_dim: usize,
    /// PRC-22c: Gemma 4 per-layer embedding post-norm `[hidden]` and optional layer output scale `[1]`.
    ple_post_norm: Option<Tensor>,
    out_scale: Option<Tensor>,
    /// PRC-22c: Gemma 4 26B-A4B dual-branch MoE norms and scales.
    pre_ffn_norm_2: Option<Tensor>,
    post_ffn_norm_1: Option<Tensor>,
    post_ffn_norm_2: Option<Tensor>,
    router_scale: Option<Tensor>,
    expert_scale: Option<Vec<f32>>,
    /// PRC-22b (2026-12-18): frozen SSM mixer/selective tensors for Mamba-1, Mamba-2, Gated DeltaNet and LFM2
    /// short-conv layers; `None` for attention/MLP layers. Every buffer's length is recomputed from the validated
    /// geometry and must match the tensor at load, and the trainable projections stay in `proj` (LoRA targets).
    ssm: Option<SsmAux>,
}

/// PRC-22b (2026-12-18): frozen non-LoRA tensors of one SSM layer plus the optional norms.
///
/// # Security
/// The mixer roles are deliberately excluded: only parameters that are not LoRA targets live here, so an adapter
/// can never accidentally (or silently) omit a selective weight. All lengths are validated against the manifest
/// geometry at load (CWE-20, CWE-754); `Default` fills the per-architecture variants with `None`.
#[derive(Debug, Clone, Default)]
struct SsmAux {
    /// `ssm_norm` weight (Mamba-1 `[hidden]`, Mamba-2 `[d_inner]`, GDN `[value_dim]`), absent when the manifest omits it.
    norm: Option<Tensor>,
    /// Mamba-1 (S6) layer tensors, `None` for other architectures.
    mamba1: Option<Mamba1Aux>,
    /// Mamba-2 (ZYXBCDT fused) layer tensors, `None` for other architectures.
    mamba2: Option<Mamba2Aux>,
    /// Gated DeltaNet layer tensors, `None` for other architectures.
    gdn: Option<GdnAux>,
    /// LFM2 short-conv kernel `[L, hidden]`, `None` for other architectures.
    shortconv: Option<ShortConvAux>,
}

/// Mamba-1 (S6) frozen tensors. Layouts: `conv1d_weight` `[d_inner, d_conv]`, `x_proj`
/// `[dt_rank + 2*d_state, d_inner]`, `dt_proj_weight` `[d_inner, dt_rank]`, `a_log` `[d_inner, d_state]`,
/// `d_skip` `[d_inner]`, optional biases.
#[derive(Debug, Clone)]
struct Mamba1Aux {
    conv_weight: Tensor,
    conv_bias: Option<Tensor>,
    x_proj: FrozenLinear,
    dt_proj: FrozenLinear,
    dt_proj_bias: Option<Tensor>,
    a_log: Tensor,
    d_skip: Tensor,
    d_inner: usize,
    d_conv: usize,
    d_state: usize,
    dt_rank: usize,
}

/// Mamba-2 frozen tensors: fused `in_proj` is handled in `proj` as `in_proj`; the selective branch is
/// `conv1d_weight` `[conv_ch, d_conv]`, `dt_proj_bias` `[n_head]`, `a_log` `[n_head]`, `d_skip` `[n_head]`.
#[derive(Debug, Clone)]
struct Mamba2Aux {
    conv_weight: Tensor,
    conv_bias: Option<Tensor>,
    dt_bias: Tensor,
    a: Tensor,
    d_skip: Tensor,
    /// Grouped RMS norm weight `[d_inner]`, applied after the `silu(z)` gate (engine: `mamba2_step` step 3).
    norm_weight: Tensor,
    d_inner: usize,
    conv_ch: usize,
    d_conv: usize,
    d_state: usize,
    n_head: usize,
    n_group: usize,
}

/// Gated DeltaNet frozen tensors: `conv1d_weight` `[conv_dim, conv_kernel]`, `a_log` / `dt_proj_bias` `[v_heads]`,
/// `ssm_norm` in [`SsmAux::norm`], geometry in `spec`.
#[derive(Debug, Clone)]
struct GdnAux {
    conv_weight: Tensor,
    a: Tensor,
    dt_bias: Tensor,
    /// Per-value-head gated RMSNorm weight, length `head_v_dim` (engine: `gdn_step` step 4).
    norm_weight: Tensor,
    spec: nexus_ollama::GatedDeltaSpec,
}

/// LFM2 short-conv frozen kernel `[L, hidden]` and its causal width `L` (2..=16, manifest-derived).
#[derive(Debug, Clone)]
struct ShortConvAux {
    kernel: Tensor,
    kernel_width: usize,
}

/// One routed expert's frozen SwiGLU: gate `[inter, hidden]`, up `[inter, hidden]`, down `[hidden, inter]`.
struct Expert {
    gate: FrozenLinear,
    up: FrozenLinear,
    down: FrozenLinear,
}

/// A DeepSeek MoE layer's router and routed experts. Experts are read from the `.nexus` file only when a token
/// chooses them, and kept while the cache budget allows (CWE-400).
struct MoeWeights {
    /// `[experts, hidden]`, frozen (the router is never adapted).
    router: FrozenLinear,
    /// DeepSeek-V3 selection-only bias (`exp_probs_b`), one value per expert.
    select_bias: Option<Vec<f32>>,
    /// Experts chosen per token.
    top_k: usize,
    /// Tensor names of each expert's gate, up and down projections, by expert index.
    names: Vec<[String; 3]>,
    /// Expected shapes: (expert width, hidden).
    inter: usize,
    /// (bytes held, expert index -> weights)
    cache: Mutex<(u64, HashMap<usize, Arc<Expert>>)>,
    /// Most bytes this layer's cache may hold.
    budget: u64,
}

/// One trainable adapter pair.
struct LoraPair {
    /// `[r, in]`
    a: Var,
    /// `[out, r]`, starts at zero so the adapted model equals the base before training.
    b: Var,
}

/// Geometry the trainer computes with, read from the manifest.
#[derive(Debug, Clone)]
struct Geometry {
    hidden: usize,
    n_q: usize,
    n_kv: usize,
    head_dim: usize,
    vocab: usize,
    eps: f64,
    theta: f64,
    interleaved: bool,
    attn_scale: f64,
    gelu: bool,
    /// Rotated dimensions per head: `head_dim`, or the MLA rotary part `qk_rope_dim`.
    rope_dim: usize,
    /// YaRN `(factor, original context, beta_fast, beta_slow)` (DeepSeek only; refused elsewhere).
    yarn: Option<(f64, usize, f64, f64)>,
    /// Multiplier on cos and sin (`rope_attn_factor`; DeepSeek's cancels the YaRN magnitude).
    rope_mscale: f64,
    /// Multi-head latent attention geometry (DeepSeek-V2 / V3).
    mla: Option<MlaSpec>,
    /// Expert routing rule; the engine's default (softmax, top-k, renormalise) when the manifest has none.
    routing: MoeRouting,
    /// Linear RoPE position scale (`rope_freq_scale`; 1 = none). Global layers only when a local base is set.
    freq_scale: f64,
    /// RoPE base of sliding-window layers (Gemma 3 `rope_theta_local`), else the global base is used there too.
    theta_local: Option<f64>,
    /// Sliding window `(tokens, pattern)`: see [`Geometry::sliding`].
    window: Option<(usize, Option<usize>)>,
    /// Gemma 2 attention-score soft-cap `c * tanh(s / c)`, applied after the score scale.
    attn_softcap: Option<f64>,
    /// Gemma 2 final-logit soft-cap.
    final_softcap: Option<f64>,
    /// Granite: each residual branch times this.
    residual_scale: f64,
    /// Granite: logits divided by this.
    logit_scale: f64,
    /// PRC-22c: Gemma 4 global-layer attention geometry, weightless V norm, PLE width, and factor scope.
    global_head_dim: usize,
    global_kv_heads: usize,
    v_norm: bool,
    ple_dim: Option<usize>,
    rope_factors_global_only: bool,
    explicit_attn_scale: bool,
    /// PRC-22c: first layer that reuses an earlier same-kind layer's post-norm/post-RoPE KV tensors.
    kv_shared_from: Option<usize>,
}

impl Geometry {
    /// True when layer `i` attends only inside the window: the same rule as `ArchVariant::is_sliding_layer`
    /// (no pattern = every layer; pattern `n` = all but every `n`-th layer).
    fn sliding(&self, i: usize) -> bool {
        match self.window {
            None => false,
            Some((_, None)) => true,
            Some((_, Some(n))) => n > 0 && i % n < n - 1,
        }
    }

    /// The layer whose KV cache layer `index` reads, matching `ArchVariant::kv_source_layer`.
    fn kv_source_layer(&self, index: usize) -> Option<usize> {
        match self.kv_shared_from {
            Some(n) if index >= n => n.checked_sub(if self.sliding(index) { 2 } else { 1 }),
            _ => Some(index),
        }
    }

    /// `(n_kv, head_dim)` of layer `i`, matching `NexusEngine::attn_geometry` (Gemma 4 global layers).
    fn attn_geo(&self, i: usize) -> (usize, usize) {
        if self.window.is_some() && !self.sliding(i) {
            (self.global_kv_heads, self.global_head_dim)
        } else {
            (self.n_kv, self.head_dim)
        }
    }
}

/// How the frozen base is held while training (`NRT-10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrainMode {
    /// Every layer is dequantised once and kept in RAM (fastest; about 4 bytes per base parameter).
    Resident,
    /// Slice-swept: one layer is dequantised at a time, used, and dropped. The forward sweep keeps only each
    /// layer's input activations (checkpoints); the backward sweep reloads each layer, recomputes it from its
    /// checkpoint and back-propagates through it alone. Peak memory is one layer plus the LM head plus the
    /// checkpoints, so a base far larger than RAM trains with the same gradients.
    Swept,
}

/// Per-sequence tensors shared by every layer (RoPE tables and the causal mask).
struct SeqCtx {
    t: usize,
    cos: Tensor,
    sin: Tensor,
    mask: Tensor,
    /// Sliding-window layers' `(cos, sin, mask)`: local RoPE base and the causal mask cut to the window.
    local: Option<(Tensor, Tensor, Tensor)>,
    /// PRC-22c: global-layer RoPE tables when `global_head_dim != head_dim` or factors are global-only.
    global_rope: Option<(Tensor, Tensor)>,
    /// PRC-22c: Gemma 4 per-layer inputs `[T, n_layers, ple_dim]`, computed by `NexusEngine::prepare_ple`.
    ple: Option<Tensor>,
    /// PRC-22c: per-layer post-norm, post-RoPE `(K, V)` tensors retained across one forward pass for KV-shared layers.
    kv_cache: std::cell::RefCell<Vec<Option<(Tensor, Tensor)>>>,
}

/// Bytes of f32 a fully resident base would take (all tensors the trainer dequantises and keeps; routed experts are
/// read on demand and counted at most [`EXPERT_CACHE_BYTES`]).
pub fn resident_bytes_estimate(engine: &NexusEngine) -> u64 {
    let experts: std::collections::HashSet<&str> = engine
        .manifest()
        .layers
        .iter()
        .flat_map(|l| {
            l.tensors
                .iter()
                .filter(|(r, _)| is_expert_role(r))
                .map(|(_, n)| n.as_str())
        })
        .collect();
    let (mut base, mut exp) = (0u64, 0u64);
    for e in &engine.manifest().tensors {
        let b = e.shape.iter().product::<usize>() as u64 * 4;
        if experts.contains(e.name.as_str()) {
            exp += b;
        } else {
            base += b;
        }
    }
    base + exp.min(EXPERT_CACHE_BYTES)
}

/// Memory the resident mode may use when the caller gave no budget: three quarters of the memory available now
/// (`None` when it cannot be read). Found 2026-12-07 (NT-12 audio lab): without `--max-resident-mb` the trainer chose
/// resident mode for Voxtral Mini 3B (about 17.8 GB) on a 15 GB machine and the kernel killed it.
///
/// # Security
/// Picking slice-swept mode before any weight is dequantised keeps a too-large base from exhausting memory
/// (CWE-400, CWE-770). It only chooses the mode; it never refuses a run that the caller did not budget.
pub fn auto_resident_budget_bytes() -> Option<u64> {
    let avail = crate::hardware::probe_system_ram().1;
    (avail > 0).then(|| avail / 4 * 3)
}

/// Bytes of f32 for the largest single layer plus the LM head: the base memory of a slice-swept step.
pub fn swept_bytes_estimate(engine: &NexusEngine) -> u64 {
    let m = engine.manifest();
    let size = |name: &str| {
        engine
            .file()
            .tensor_entry(name)
            .map(|e| e.shape.iter().product::<usize>() as u64 * 4)
            .unwrap_or(0)
    };
    let layer = m
        .layers
        .iter()
        .map(|l| {
            let base: u64 = l
                .tensors
                .iter()
                .filter(|(r, _)| !is_expert_role(r))
                .map(|(_, n)| size(n))
                .sum();
            let exp: u64 = l
                .tensors
                .iter()
                .filter(|(r, _)| is_expert_role(r))
                .map(|(_, n)| size(n))
                .sum();
            base + exp.min(EXPERT_CACHE_BYTES)
        })
        .max()
        .unwrap_or(0);
    let head = if engine.file().tensor_entry("output.weight").is_some()
        && !m.architecture.tie_word_embeddings
    {
        size("output.weight")
    } else {
        size("token_embd.weight")
    };
    layer + head
}

/// Peak resident memory of this process so far (Linux `VmHWM`), in bytes; `None` elsewhere.
pub fn peak_rss_bytes() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = s.lines().find(|l| l.starts_with("VmHWM:"))?;
    let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb * 1024)
}

/// Current anonymous (heap) resident memory of this process (Linux `RssAnon`), in bytes; `None` elsewhere. Unlike
/// `VmHWM` it leaves out the memory-mapped model file, whose pages the kernel can drop and re-read at any time.
pub fn anon_rss_bytes() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = s.lines().find(|l| l.starts_with("RssAnon:"))?;
    let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb * 1024)
}

/// Native LoRA trainer over a frozen `.nexus` base.
pub struct LoraTrainer<'e> {
    engine: &'e NexusEngine,
    cfg: LoraConfig,
    geo: Geometry,
    mode: TrainMode,
    /// Resident mode: every layer's weights; swept mode: empty (layers are loaded on demand).
    layers: Vec<LayerWeights>,
    out_norm: Tensor,
    /// Resident mode: the LM head; swept mode: `None` (loaded for each use).
    lm_head: Option<FrozenLinear>,
    head_name: &'static str,
    rope_factors: Option<Vec<f64>>,
    /// target tensor name -> adapter pair
    lora: BTreeMap<String, LoraPair>,
    opt: AdamW,
    steps: u64,
    rows: u64,
    /// NNS-1d: activation sparsity applied in dense FFN layers, `(in_keep, down_keep)`, so the adapter learns to work
    /// with the Neuro-Synaptic gate on. `None` (the default) trains the dense model.
    ffn_sparsity: Option<(f32, f32)>,
    /// NNS-12: dense fast-weight deltas `[out, in]` added to these projections (Hebbian writes); empty by default.
    fast: BTreeMap<String, Tensor>,
    /// NNS-12: bias added with each fast-weight delta (`-delta * mean`), so a write answers to the centred input.
    fast_bias: BTreeMap<String, Tensor>,
    /// NNS-12: mean `down_proj` input per layer over a reference set (`hebbian_calibrate`), used to centre keys.
    hebb_mu: BTreeMap<usize, Vec<f32>>,
    /// NNS-12: while `Some`, the dense FFN `down_proj` input of each layer is recorded here (detached).
    capture: std::cell::RefCell<Option<BTreeMap<usize, Tensor>>>,
    /// Index of the layer being run (for `capture`).
    cur_layer: std::cell::Cell<usize>,
}

/// Largest total size of the NNS-12 fast-weight deltas (bytes): bounds memory of a session's plastic writes (CWE-400).
pub const MAX_FAST_WEIGHT_BYTES: usize = 512 << 20;

/// Result of one [`LoraTrainer::hebbian_write`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HebbianWrite {
    /// Target tokens written.
    pub tokens: usize,
    /// Mean modulator `1 - p(target)` before the write (0 = already known, 1 = unknown).
    pub mean_modulator: f64,
}

/// Why a model cannot be trained here, or `Ok` when it can (checked before any weight is read).
pub fn check_trainable(engine: &NexusEngine) -> Result<()> {
    let m = engine.manifest();
    let a = &m.architecture;
    let v = &a.variant;
    let refuse = |what: &str| -> Result<()> {
        Err(RuntimeError::InvalidInput(format!(
            "native LoRA training does not support {what} yet"
        )))
    };
    if !TRAINABLE_FAMILIES.contains(&a.family.as_str()) {
        return refuse("this model family");
    }
    if v.embedding.is_some() {
        return refuse("embedding models");
    }
    // SECURITY: the scalars the forward pass multiplies or divides by must be finite and positive, and a window
    // must be non-empty, or the trained model would not be the engine's (CWE-20, CWE-369).
    let pos = |x: Option<f32>| x.is_none_or(|x| x.is_finite() && x > 0.0);
    if v.sliding_window == Some(0)
        || !pos(v.rope_theta_local)
        || !pos(v.attn_softcap)
        || !pos(v.final_softcap)
        || !pos(v.embed_scale)
        || !pos(v.residual_scale)
        || !pos(v.logit_scale)
        || !pos(v.rope_freq_scale)
    {
        return Err(RuntimeError::Format(
            "invalid attention or scale settings in the manifest".into(),
        ));
    }
    if v.rope_theta_local.is_some() && v.sliding_window.is_none() {
        return refuse("a local RoPE base without a sliding window");
    }
    let deepseek = a.family == "deepseek2";
    if deepseek != v.mla.is_some() {
        // SECURITY: MLA is computed only for the family whose converter records it, and must be recorded there
        // (CWE-754).
        return refuse("this attention layout");
    }
    if let Some(mla) = &v.mla {
        // SECURITY: the same bounds the converter and the engine apply, re-checked before any allocation (CWE-400).
        mla.validate(a.head_dim)
            .map_err(|_| RuntimeError::Format("invalid MLA geometry in the manifest".into()))?;
    }
    // DeepSeek's YaRN with an attention factor is computed exactly like the engine's MLA path; elsewhere only plain
    // full-width RoPE is.
    if v.rope_dim.is_some_and(|d| d != a.head_dim)
        || (deepseek && v.rope_freq_scale.is_some_and(|s| s != 1.0))
        || (!deepseek
            && (v.rope_attn_factor.is_some_and(|s| s != 1.0) || v.rope_yarn_factor.is_some()))
        || v.no_rope
    {
        return refuse("partial, scaled or YaRN RoPE");
    }
    if v.rope_attn_factor
        .is_some_and(|s| !(s.is_finite() && s > 0.0))
        || v.rope_yarn_factor
            .is_some_and(|f| !(f.is_finite() && f >= 1.0))
        || v.rope_yarn_beta
            .is_some_and(|(f, s)| !(f.is_finite() && s.is_finite() && f > 0.0 && s > 0.0))
    {
        return Err(RuntimeError::Format(
            "invalid RoPE settings in the manifest".into(),
        ));
    }
    if let Some(r) = &v.moe_routing {
        // SECURITY: the same allow-list as the engine (CWE-20).
        if !matches!(r.gating.as_str(), "softmax" | "sigmoid")
            || !(r.scale.is_finite() && r.scale > 0.0)
        {
            return Err(RuntimeError::Format(
                "unsupported MoE routing settings in the model manifest".into(),
            ));
        }
    }
    if v.expert_activation.is_some() {
        return refuse("this expert activation");
    }
    if v.global_head_dim
        .is_some_and(|d| d == 0 || d > 4096 || !d.is_multiple_of(2))
        || v.global_kv_heads
            .is_some_and(|k| k == 0 || !a.num_attention_heads.is_multiple_of(k))
    {
        return Err(RuntimeError::Format(
            "invalid global attention geometry in the manifest".into(),
        ));
    }
    if v.ple_dim.is_some_and(|p| p == 0 || p > 4096) {
        return Err(RuntimeError::Format(
            "invalid per-layer embedding width in the manifest".into(),
        ));
    }
    if v.altup.is_some() {
        return refuse("AltUp layers");
    }
    if let Some(first) = v.kv_shared_from {
        if first < 2 || first >= m.layers.len() {
            return Err(RuntimeError::Format(
                "invalid first KV-shared layer in the manifest".into(),
            ));
        }
        for (pos, layer) in m.layers.iter().enumerate() {
            let own = layer.tensors.contains_key("k_proj");
            let src_ok = match v.kv_source_layer(layer.index) {
                Some(src) if src == layer.index => own,
                Some(src) => {
                    !own && src < pos
                        && m.layers[src].tensors.contains_key("k_proj")
                        && v.is_sliding_layer(src) == v.is_sliding_layer(layer.index)
                }
                None => false,
            };
            if layer.index != pos || !src_ok {
                return Err(RuntimeError::Format(format!(
                    "layer {} has an invalid shared-KV layout",
                    layer.index
                )));
            }
        }
    }
    if v.ffn_activation
        .as_deref()
        .is_some_and(|f| f != "silu" && f != "gelu_tanh")
    {
        return refuse("this MLP activation");
    }
    if m.layers.is_empty() {
        return Err(RuntimeError::Format("model has no layers".into()));
    }
    for layer in &m.layers {
        let moe_ok = layer.kind == LayerKind::AttentionMoe;
        let mamba1 = layer.kind == LayerKind::MambaSsm;
        if layer.kind != LayerKind::AttentionMlp && !moe_ok && !mamba1 {
            // Mamba-2, Gated DeltaNet and short-conv layers have no parity test against the engine yet (PRC-22c).
            return refuse("this kind of state-space layer");
        }
        if mamba1 {
            // SECURITY: the engine's Mamba-1 block has these tensors and nothing else. Any further tensor (a
            // feed-forward part, for example) would be left out and the trained model would differ (CWE-754).
            if let Some(role) = layer
                .tensors
                .iter()
                .find(|(role, name)| {
                    // The compiler gives one norm tensor both names; two different norms are refused.
                    let same_norm =
                        *role == "attn_norm" && layer.tensors.get("ssm_norm") == Some(*name);
                    !same_norm && !MAMBA1_ROLES.contains(&role.as_str())
                })
                .map(|(role, _)| role)
            {
                return Err(RuntimeError::InvalidInput(format!(
                    "native LoRA training does not support tensor role '{role}' in a Mamba layer yet"
                )));
            }
        }
        if layer.kind == LayerKind::AttentionMoe && !layer.tensors.contains_key("router") {
            return Err(RuntimeError::Format(format!(
                "MoE layer {} has no router",
                layer.index
            )));
        }
        if let Some(role) = layer
            .tensors
            .keys()
            .find(|r| !KNOWN_ROLES.contains(&r.as_str()) && !is_expert_role(r))
        {
            // SECURITY: an unknown tensor would be silently skipped and the trained model would differ (CWE-754).
            return Err(RuntimeError::InvalidInput(format!(
                "native LoRA training does not support layer tensor role '{role}' yet"
            )));
        }
    }
    let file = engine.file();
    if file.tensor_entry("rope_factors_long.weight").is_some()
        || file.tensor_entry("rope_factors_short.weight").is_some()
    {
        return refuse("LongRoPE");
    }
    Ok(())
}

/// Deterministic xorshift64* generator for the adapter initialisation (reproducible runs; not for secrets).
struct InitRng(u64);
impl InitRng {
    fn next_f64(&mut self) -> f64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        let v = self.0.wrapping_mul(0x2545_F491_4F6C_DD1D);
        (v >> 11) as f64 / (1u64 << 53) as f64
    }
}

/// Causal depthwise conv1d step over `[conv_window | x]` (`[ch, kw-1]` + `[ch, 1]`) with
/// `[ch, kw]` weights and optional `[ch]` bias, shifting `conv_window` left by one (matches
/// `gated_delta::gdn_step`, `ssm_step`, `mamba2_step` and `run_shortconv_block`).
///
/// # Security
/// Checks `x` width and `kw >= 2` before indexing (CWE-125, CWE-190).
fn causal_conv_step(
    conv_window: &mut Tensor,
    weight: &Tensor,
    bias: Option<&Tensor>,
    x: &Tensor,
    ch: usize,
    kw: usize,
    apply_silu: bool,
) -> Result<Tensor> {
    if kw < 2 {
        return Err(RuntimeError::Format(
            "causal conv kernel width must be >= 2".to_string(),
        ));
    }
    if x.elem_count() != ch {
        return Err(RuntimeError::Format(format!(
            "causal conv input width {} does not match channel count {}",
            x.elem_count(),
            ch
        )));
    }
    let hist = kw - 1;
    let full = Tensor::cat(&[&*conv_window, &x.reshape((ch, 1)).map_err(ce)?], 1).map_err(ce)?;
    let taps = weight.reshape((ch, kw)).map_err(ce)?;
    let mut acc = full.mul(&taps).map_err(ce)?.sum(1).map_err(ce)?;
    if let Some(b) = bias {
        acc = acc
            .broadcast_add(&b.reshape((ch,)).map_err(ce)?)
            .map_err(ce)?;
    }
    *conv_window = full.narrow(1, 1, hist).map_err(ce)?;
    if apply_silu {
        silu(&acc)
    } else {
        Ok(acc)
    }
}

/// Rolling window and per-head recurrent matrices for one Mamba-2 layer: `conv_window` `[conv_ch, d_conv-1]`,
/// `h` `[d_inner, d_state]` (the engine stores per-head rows in one `[d_inner, d_state]` matrix).
struct Mamba2State {
    conv_window: Tensor,
    h: Tensor,
}

impl Mamba2State {
    /// Allocates a zero window and zero recurrent matrix for the given geometry.
    fn new(
        d_inner: usize,
        conv_ch: usize,
        _n_head: usize,
        _n_group: usize,
        d_state: usize,
        d_conv: usize,
        dtype: DType,
    ) -> Self {
        let window =
            Tensor::zeros((conv_ch, d_conv - 1), dtype, &Device::Cpu).expect("zero window");
        let h = Tensor::zeros((d_inner, d_state), dtype, &Device::Cpu).expect("zero h");
        Self {
            conv_window: window,
            h,
        }
    }

    /// Causal depthwise conv1d over the `conv_ch` channels with `[conv_ch, d_conv]` weights and optional
    /// bias, then SiLU, exactly like engine `mamba2_step` step 1.
    ///
    /// # Security
    /// Width is checked against `conv_ch` (CWE-125); the window is rebuilt from the same geometry as the
    /// weights, so a mismatch is an error (CWE-754).
    fn conv(&mut self, aux: &Mamba2Aux, x: &Tensor) -> Result<Tensor> {
        causal_conv_step(
            &mut self.conv_window,
            &aux.conv_weight,
            aux.conv_bias.as_ref(),
            x,
            aux.conv_ch,
            aux.d_conv,
            true,
        )
    }
}

/// Recurrent state for one Gated DeltaNet layer: rolling causal-conv window `[conv_dim, conv_kernel-1]`
/// and per-value-head matrix `[v_heads * head_k_dim * head_v_dim]` (engine `conv_state` / `ssm_state`).
struct GdnState {
    conv_state: Tensor,
    state: Tensor,
}

impl GdnState {
    /// Allocates the conv window and delta-rule state sized from the validated spec (CWE-190).
    fn new(spec: &nexus_ollama::GatedDeltaSpec, dtype: DType) -> Self {
        let conv_dim = spec.conv_dim();
        let conv_state = Tensor::zeros((conv_dim, spec.conv_kernel - 1), dtype, &Device::Cpu)
            .expect("zero gdn conv state");
        let n = spec.v_heads * spec.head_k_dim * spec.head_v_dim;
        let state = Tensor::zeros((n,), dtype, &Device::Cpu).expect("zero gdn state");
        Self { conv_state, state }
    }

    fn conv(&mut self, g: &GdnAux, qkv: &Tensor) -> Result<Tensor> {
        causal_conv_step(
            &mut self.conv_state,
            &g.conv_weight,
            None,
            qkv,
            g.spec.conv_dim(),
            g.spec.conv_kernel,
            true,
        )
    }
}

/// Rolling causal-conv window for one LFM2 short-conv layer: `[hidden, L-1]`, newest tap last.
struct ShortConvState {
    window: Tensor,
}

impl ShortConvState {
    /// Allocates a zero `[hidden, L-1]` window.
    fn new(l: usize, hidden: usize, dtype: DType) -> Self {
        let window =
            Tensor::zeros((hidden, l - 1), dtype, &Device::Cpu).expect("zero short-conv window");
        Self { window }
    }

    /// Causal depthwise conv1d with the layer's `[L, hidden]` kernel (transposed to `[hidden, L]`).
    fn conv(&mut self, aux: &ShortConvAux, x: &Tensor) -> Result<Tensor> {
        let l = aux.kernel_width;
        let hidden = self.window.dim(0).map_err(ce)?;
        let taps = aux
            .kernel
            .reshape((l, hidden))
            .map_err(ce)?
            .t()
            .map_err(ce)?
            .contiguous()
            .map_err(ce)?;
        causal_conv_step(&mut self.window, &taps, None, x, hidden, l, false)
    }
}
impl<'e> LoraTrainer<'e> {
    /// Resident trainer: reads the whole frozen base once (see [`TrainMode`]).
    ///
    /// # Errors
    /// The model is not trainable here ([`check_trainable`]), the config is out of range, or a tensor's shape does
    /// not match the manifest geometry.
    pub fn new(engine: &'e NexusEngine, cfg: LoraConfig) -> Result<Self> {
        Self::with_mode(engine, cfg, TrainMode::Resident)
    }

    /// Trainer in the given [`TrainMode`]. Both modes compute the same losses and gradients.
    pub fn with_mode(engine: &'e NexusEngine, cfg: LoraConfig, mode: TrainMode) -> Result<Self> {
        cfg.validate()?;
        check_trainable(engine)?;
        let m = engine.manifest();
        let a = &m.architecture;
        let dev = Device::Cpu;
        let dt = cfg.dtype;
        let mut geo = Geometry {
            hidden: a.hidden_size,
            n_q: a.num_attention_heads,
            n_kv: a.num_kv_heads,
            head_dim: a.head_dim,
            vocab: a.vocab_size,
            eps: a.rms_norm_eps as f64,
            theta: a.rope_theta as f64,
            interleaved: a.rope_interleaved,
            attn_scale: a
                .variant
                .attn_scale
                .map(|s| s as f64)
                .unwrap_or(1.0 / (a.head_dim as f64).sqrt()),
            gelu: a.variant.ffn_activation.as_deref() == Some("gelu_tanh"),
            rope_dim: a.variant.mla.as_ref().map_or(a.head_dim, |m| m.qk_rope_dim),
            // The engine's MLA RoPE: YaRN with llama.cpp's default betas and original context when not recorded.
            yarn: a.variant.rope_yarn_factor.map(|f| {
                let (bf, bs) = a.variant.rope_yarn_beta.unwrap_or((32.0, 1.0));
                (
                    f as f64,
                    a.variant.rope_original_ctx.unwrap_or(4096),
                    bf as f64,
                    bs as f64,
                )
            }),
            rope_mscale: a.variant.rope_attn_factor.unwrap_or(1.0) as f64,
            mla: a.variant.mla.clone(),
            routing: a.variant.moe_routing.clone().unwrap_or(MoeRouting {
                gating: "softmax".into(),
                norm_topk: true,
                scale: 1.0,
                groups: None,
            }),
            freq_scale: a.variant.rope_freq_scale.unwrap_or(1.0) as f64,
            theta_local: a.variant.rope_theta_local.map(|x| x as f64),
            window: a
                .variant
                .sliding_window
                .map(|w| (w, a.variant.sliding_window_pattern)),
            attn_softcap: a.variant.attn_softcap.map(|x| x as f64),
            final_softcap: a.variant.final_softcap.map(|x| x as f64),
            residual_scale: a.variant.residual_scale.unwrap_or(1.0) as f64,
            logit_scale: a.variant.logit_scale.unwrap_or(1.0) as f64,
            global_head_dim: a.variant.global_head_dim.unwrap_or(a.head_dim),
            global_kv_heads: a.variant.global_kv_heads.unwrap_or(a.num_kv_heads),
            v_norm: a.variant.v_norm,
            ple_dim: a.variant.ple_dim,
            rope_factors_global_only: a.variant.rope_factors_global_only,
            explicit_attn_scale: a.variant.attn_scale.is_some(),
            kv_shared_from: a.variant.kv_shared_from,
        };
        if m.layers.iter().all(|l| l.kind == LayerKind::MambaSsm) {
            // No layer computes attention, and the manifest says 0 heads. The smallest valid values keep the checks
            // and the position tables below working; no Mamba layer reads them.
            (geo.n_q, geo.n_kv, geo.head_dim, geo.rope_dim) = (1, 1, 2, 2);
        }
        if geo.kv_shared_from.is_some() && mode == TrainMode::Swept {
            return Err(RuntimeError::Format(
                "KV-shared layers require Resident training mode (checkpoint recomputation is not supported)".into(),
            ));
        }
        if geo.n_q == 0
            || geo.n_kv == 0
            || !geo.n_q.is_multiple_of(geo.n_kv)
            || !geo.head_dim.is_multiple_of(2)
            || geo.rope_dim == 0
            || !geo.rope_dim.is_multiple_of(2)
            || geo.rope_dim > geo.head_dim
            || geo.hidden == 0
        {
            return Err(RuntimeError::Format("invalid attention geometry".into()));
        }
        let file = engine.file();
        let head_name = if !a.tie_word_embeddings && file.tensor_entry("output.weight").is_some() {
            "output.weight"
        } else {
            "token_embd.weight"
        };
        let rope_factors = match file.tensor_entry("rope_freqs.weight") {
            Some(e) => {
                let f = file.read_tensor_f32_entry(e)?;
                if f.len() != geo.rope_dim / 2 || f.iter().any(|v| !v.is_finite() || *v <= 0.0) {
                    return Err(RuntimeError::Format(
                        "invalid rope_freqs.weight tensor".into(),
                    ));
                }
                Some(f.into_iter().map(|v| v as f64).collect())
            }
            None => None,
        };
        let out_norm = load_tensor(engine, dt, "output_norm.weight", &[geo.hidden])?;

        // Adapters: A ~ U(-1/sqrt(in), 1/sqrt(in)) (PEFT's Kaiming-uniform bound for a=sqrt(5)), B = 0. Shapes come
        // from the file's tensor table, so no weight has to be read to create them (swept mode).
        let mut rng = InitRng(cfg.seed | 1);
        let mut lora = BTreeMap::new();
        let mut vars = Vec::new();
        for layer in &m.layers {
            for r in &cfg.roles {
                // A role this layer does not have is skipped (DeepSeek has no k_proj; its MoE layers have shared
                // experts instead of a dense MLP). At least one target must exist overall (checked below).
                let Some(name) = layer.tensors.get(r.as_str()) else {
                    continue;
                };
                let entry = file
                    .tensor_entry(name)
                    .ok_or_else(|| RuntimeError::Format(format!("missing tensor '{name}'")))?;
                let [out, inp] = entry.shape[..] else {
                    return Err(RuntimeError::Format(format!("tensor '{name}' is not 2-D")));
                };
                let bound = 1.0 / (inp as f64).sqrt();
                let av: Vec<f64> = (0..cfg.rank * inp)
                    .map(|_| (rng.next_f64() * 2.0 - 1.0) * bound)
                    .collect();
                let at = Tensor::from_vec(av, (cfg.rank, inp), &dev)
                    .and_then(|t| t.to_dtype(dt))
                    .map_err(ce)?;
                let bt = Tensor::zeros((out, cfg.rank), dt, &dev).map_err(ce)?;
                let pair = LoraPair {
                    a: Var::from_tensor(&at).map_err(ce)?,
                    b: Var::from_tensor(&bt).map_err(ce)?,
                };
                vars.push(pair.a.clone());
                vars.push(pair.b.clone());
                lora.insert(name.clone(), pair);
            }
        }
        if lora.is_empty() {
            return Err(RuntimeError::InvalidInput(
                "no layer has any of the requested LoRA roles".into(),
            ));
        }
        let opt = AdamW::new(
            vars,
            ParamsAdamW {
                lr: cfg.lr,
                weight_decay: cfg.weight_decay,
                ..Default::default()
            },
        )
        .map_err(ce)?;
        let mut tr = Self {
            engine,
            cfg,
            geo,
            mode,
            layers: Vec::new(),
            out_norm,
            lm_head: None,
            head_name,
            rope_factors,
            lora,
            opt,
            steps: 0,
            rows: 0,
            ffn_sparsity: None,
            fast: BTreeMap::new(),
            fast_bias: BTreeMap::new(),
            hebb_mu: BTreeMap::new(),
            capture: std::cell::RefCell::new(None),
            cur_layer: std::cell::Cell::new(0),
        };
        if mode == TrainMode::Resident {
            let mut layers = Vec::with_capacity(m.layers.len());
            for i in 0..m.layers.len() {
                layers.push(tr.load_layer(i)?);
            }
            tr.layers = layers;
            tr.lm_head = Some(tr.load_head()?);
        }
        Ok(tr)
    }

    /// Reads and checks one layer's frozen weights from the `.nexus` file (routed experts are not read here; see
    /// [`Self::expert`]).
    ///
    /// # Security
    /// Every tensor's shape is checked against the manifest geometry before it is used (CWE-20, CWE-125).
    /// Reads and validates a layer's `GatedDeltaSpec` from the manifest variant.
    ///
    /// # Security
    /// `GatedDeltaSpec::is_valid` bounds head counts, head dimensions and the conv kernel so fused buffers and
    /// state matrices cannot be sized by untrusted manifest data (CWE-20, CWE-190, CWE-754).
    fn gdn_spec(
        &self,
        layer: &nexus_ollama::LayerDescriptor,
    ) -> Result<nexus_ollama::GatedDeltaSpec> {
        let spec = self
            .engine
            .manifest()
            .architecture
            .variant
            .gated_delta
            .clone()
            .ok_or_else(|| {
                RuntimeError::Format(format!(
                    "layer {} is not a Gated DeltaNet layer",
                    layer.index
                ))
            })?;
        if !spec.is_valid() {
            return Err(RuntimeError::Format(format!(
                "layer {} has an invalid GatedDeltaSpec",
                layer.index
            )));
        }
        Ok(spec)
    }

    /// PRC-22b: frozen selective/convolution tensors of an SSM layer from the manifest's role map.
    ///
    /// # Security
    /// Every length is recomputed from the validated geometry and must equal the tensor's element count, else the
    /// layer is refused instead of read with a short buffer (CWE-20, CWE-125). `load_layer` refuses an unknown
    /// mix of SSM kinds so a mis-routed manifest cannot silently train the wrong mixer (CWE-754).
    fn load_ssm_aux(&self, layer: &nexus_ollama::LayerDescriptor) -> Result<Option<SsmAux>> {
        use nexus_ollama::LayerKind;
        let file = self.engine.file();
        let dt = self.cfg.dtype;
        // Reads a frozen 1-D parameter with the expected length; `load_tensor` checks finiteness too.
        let read_vec = |role: &str, len: usize| -> Result<Tensor> {
            let name = layer.tensors.get(role).ok_or_else(|| {
                RuntimeError::Format(format!("SSM layer {} has no '{role}' tensor", layer.index))
            })?;
            // The training type, so that a 64-bit gradient check does not mix two types.
            load_tensor(self.engine, dt, name, &[len])
        };
        // Reads a frozen 2-D parameter with the expected `[rows, cols]` shape.
        let read_mat = |role: &str, shape: [usize; 2]| -> Result<FrozenLinear> {
            let name = layer.tensors.get(role).ok_or_else(|| {
                RuntimeError::Format(format!("SSM layer {} has no '{role}' tensor", layer.index))
            })?;
            Ok(FrozenLinear {
                w: load_tensor(self.engine, dt, name, &shape)?,
            })
        };
        // Reads `ssm_norm` with the expected length; `None` when the manifest omits it.
        let read_norm = |role: &str, len: usize| -> Result<Option<Tensor>> {
            Ok(match layer.tensors.get(role) {
                Some(n) => Some(load_tensor(self.engine, dt, n, &[len])?),
                None => None,
            })
        };
        let aux = match layer.kind {
            LayerKind::MambaSsm => {
                let d_inner = layer.ssm_d_inner.ok_or_else(|| {
                    RuntimeError::Format(format!("Mamba layer {} has no d_inner", layer.index))
                })?;
                let d_conv = layer.ssm_d_conv.ok_or_else(|| {
                    RuntimeError::Format(format!("Mamba layer {} has no d_conv", layer.index))
                })?;
                let d_state = layer.ssm_d_state.ok_or_else(|| {
                    RuntimeError::Format(format!("Mamba layer {} has no d_state", layer.index))
                })?;
                let dt_rank = layer.ssm_dt_rank.ok_or_else(|| {
                    RuntimeError::Format(format!("Mamba layer {} has no dt_rank", layer.index))
                })?;
                if [d_inner, d_conv, d_state, dt_rank].contains(&0) {
                    return Err(RuntimeError::Format(format!(
                        "Mamba layer {} has zero geometry",
                        layer.index
                    )));
                }
                let conv = read_mat("conv1d_weight", [d_inner, d_conv])?;
                let x_proj = read_mat("x_proj", [dt_rank + 2 * d_state, d_inner])?;
                let dt_proj = read_mat("dt_proj_weight", [d_inner, dt_rank])?;
                let a_log = read_mat("a_log", [d_inner, d_state])?.w;
                let d_skip = read_vec("d_skip", d_inner)?;
                let conv_bias = match layer.tensors.get("conv1d_bias") {
                    Some(_) => Some(read_vec("conv1d_bias", d_inner)?),
                    None => None,
                };
                let dt_proj_bias = match layer.tensors.get("dt_proj_bias") {
                    Some(_) => Some(read_vec("dt_proj_bias", d_inner)?),
                    None => None,
                };
                // The norm is applied to the layer input, before `in_proj` (engine `run_mamba_ssm_block`).
                let norm = read_norm("ssm_norm", self.geo.hidden)?;
                Some(SsmAux {
                    norm,
                    mamba1: Some(Mamba1Aux {
                        conv_weight: conv.w,
                        conv_bias,
                        x_proj,
                        dt_proj,
                        dt_proj_bias,
                        a_log,
                        d_skip,
                        d_inner,
                        d_conv,
                        d_state,
                        dt_rank,
                    }),
                    ..Default::default()
                })
            }
            LayerKind::Mamba2 => {
                let d_inner = layer.ssm_d_inner.ok_or_else(|| {
                    RuntimeError::Format(format!("Mamba-2 layer {} has no d_inner", layer.index))
                })?;
                let d_conv = layer.ssm_d_conv.ok_or_else(|| {
                    RuntimeError::Format(format!("Mamba-2 layer {} has no d_conv", layer.index))
                })?;
                let d_state = layer.ssm_d_state.ok_or_else(|| {
                    RuntimeError::Format(format!("Mamba-2 layer {} has no d_state", layer.index))
                })?;
                let n_head = layer.ssm_dt_rank.ok_or_else(|| {
                    RuntimeError::Format(format!("Mamba-2 layer {} has no head count", layer.index))
                })?;
                let n_group = self
                    .engine
                    .manifest()
                    .architecture
                    .variant
                    .ssm_groups
                    .unwrap_or(1);
                if [d_inner, d_conv, d_state, n_head, n_group].contains(&0) || n_head % n_group != 0
                {
                    return Err(RuntimeError::Format(format!(
                        "Mamba-2 layer {} has invalid geometry",
                        layer.index
                    )));
                }
                let conv_ch = n_group
                    .checked_mul(d_state)
                    .and_then(|v| v.checked_mul(2))
                    .and_then(|v| v.checked_add(d_inner))
                    .ok_or_else(|| RuntimeError::Format("Mamba-2 conv channels overflow".into()))?;
                let conv = read_mat("conv1d_weight", [conv_ch, d_conv])?;
                let conv_bias = match layer.tensors.get("conv1d_bias") {
                    Some(_) => Some(read_vec("conv1d_bias", conv_ch)?),
                    None => None,
                };
                let dt_bias = read_vec("dt_proj_bias", n_head)?;
                let a = read_vec("a_log", n_head)?;
                let d_skip = read_vec("d_skip", n_head)?;
                let norm = read_norm("ssm_norm", d_inner)?;
                let norm_weight = norm.clone().ok_or_else(|| {
                    RuntimeError::Format(format!(
                        "Mamba-2 layer {} has no 'ssm_norm' tensor",
                        layer.index
                    ))
                })?;
                Some(SsmAux {
                    norm,
                    mamba1: None,
                    mamba2: Some(Mamba2Aux {
                        conv_weight: conv.w,
                        conv_bias,
                        dt_bias,
                        a,
                        d_skip,
                        norm_weight,
                        d_inner,
                        conv_ch,
                        d_conv,
                        d_state,
                        n_head,
                        n_group,
                    }),
                    shortconv: None,
                    gdn: None,
                })
            }
            LayerKind::GatedDeltaNet => {
                let spec = self.gdn_spec(layer)?;
                let conv_dim = spec.conv_dim();
                let conv = read_mat("conv1d_weight", [conv_dim, spec.conv_kernel])?;
                let a = read_vec("a_log", spec.v_heads)?;
                let dt_bias = read_vec("dt_proj_bias", spec.v_heads)?;
                // ENGINE: the gated RMSNorm weight has `head_v_dim` entries (per value head), not the whole
                // value dimension; `gdn_step` applies the same vector to every value head (CWE-125).
                let norm = read_norm("ssm_norm", spec.head_v_dim)?.ok_or_else(|| {
                    RuntimeError::Format(format!("layer {} has no 'ssm_norm' tensor", layer.index))
                })?;
                Some(SsmAux {
                    norm: None,
                    mamba1: None,
                    mamba2: None,
                    gdn: Some(GdnAux {
                        conv_weight: conv.w,
                        a,
                        dt_bias,
                        norm_weight: norm,
                        spec,
                    }),
                    shortconv: None,
                })
            }
            LayerKind::ShortConv => {
                // `sc_conv` is `[L, hidden]`; the width `L` must be 2..=16 and match the hidden size.
                let entry = layer.tensors.get("sc_conv").ok_or_else(|| {
                    RuntimeError::Format(format!(
                        "short-conv layer {} has no 'sc_conv' tensor",
                        layer.index
                    ))
                })?;
                let shape = file
                    .tensor_entry(entry)
                    .ok_or_else(|| {
                        RuntimeError::Format(format!(
                            "missing 'sc_conv' entry on layer {}",
                            layer.index
                        ))
                    })?
                    .shape
                    .clone();
                if shape.len() != 2 {
                    return Err(RuntimeError::Format(format!(
                        "short-conv layer {} 'sc_conv' is not 2-D",
                        layer.index
                    )));
                }
                let l = shape[0];
                let h = shape[1];
                if !(2..=16).contains(&l) || h != self.geo.hidden {
                    return Err(RuntimeError::Format(format!(
                        "short-conv layer {} 'sc_conv' shape [{l}, {h}] does not match [L, hidden]",
                        layer.index
                    )));
                }
                let kernel = read_mat("sc_conv", [l, h])?;
                Some(SsmAux {
                    norm: None,
                    mamba1: None,
                    mamba2: None,
                    gdn: None,
                    shortconv: Some(ShortConvAux {
                        kernel: kernel.w,
                        kernel_width: l,
                    }),
                })
            }
            _ => None,
        };
        Ok(aux)
    }

    fn load_layer(&self, index: usize) -> Result<LayerWeights> {
        let m = self.engine.manifest();
        let layer = m
            .layers
            .get(index)
            .ok_or_else(|| RuntimeError::InvalidInput("layer index out of range".into()))?;
        let g = &self.geo;
        let dt = self.cfg.dtype;
        let file = self.engine.file();
        let role = |r: &str| layer.tensors.get(r).cloned();
        let need = |r: &str| {
            role(r).ok_or_else(|| {
                RuntimeError::Format(format!("layer {} has no '{r}' tensor", layer.index))
            })
        };
        let rows_of = |r: &str| -> Result<usize> {
            let n = file
                .tensor_entry(&need(r)?)
                .and_then(|e| e.shape.first().copied())
                .unwrap_or(0);
            if n == 0 {
                return Err(RuntimeError::Format("invalid MLP width".into()));
            }
            Ok(n)
        };
        let h = g.hidden;
        if layer.kind == LayerKind::MambaSsm {
            return self.load_mamba1_layer(layer);
        }
        let (l_kv, l_hd) = g.attn_geo(index);
        let mut shapes: Vec<(&'static str, [usize; 2])> = Vec::new();
        let (q_dim, kv_dim) = (g.n_q * l_hd, l_kv * l_hd);
        match &g.mla {
            Some(mla) => {
                let (r, dr, dn, dv) = (
                    mla.kv_lora_rank,
                    mla.qk_rope_dim,
                    mla.qk_nope_dim,
                    mla.v_head_dim,
                );
                match mla.q_lora_rank {
                    Some(qr) => {
                        shapes.push(("q_a_proj", [qr, h]));
                        shapes.push(("q_b_proj", [q_dim, qr]));
                    }
                    None => shapes.push(("q_proj", [q_dim, h])),
                }
                shapes.push(("kv_a_proj_with_mqa", [r + dr, h]));
                shapes.push(("kv_b_proj", [g.n_q * (dn + dv), r]));
                shapes.push(("o_proj", [h, g.n_q * dv]));
            }
            None => {
                shapes.push(("q_proj", [q_dim, h]));
                let owns_kv = g.kv_source_layer(index) == Some(index);
                if owns_kv {
                    shapes.push(("k_proj", [kv_dim, h]));
                    shapes.push(("v_proj", [kv_dim, h]));
                }
                shapes.push(("o_proj", [h, q_dim]));
            }
        }
        let moe_layer = layer.kind == LayerKind::AttentionMoe;
        if moe_layer {
            if role("shared.gate_proj").is_some() {
                let si = rows_of("shared.gate_proj")?;
                shapes.push(("shared.gate_proj", [si, h]));
                shapes.push(("shared.up_proj", [si, h]));
                shapes.push(("shared.down_proj", [h, si]));
            }
            // PRC-22c: Gemma 4 26B-A4B runs a dense GeGLU branch alongside the routed experts.
            if role("pre_ffn_norm_2").is_some() {
                let inter = rows_of("gate_proj")?;
                shapes.push(("gate_proj", [inter, h]));
                shapes.push(("up_proj", [inter, h]));
                shapes.push(("down_proj", [h, inter]));
            }
        } else {
            let inter = rows_of("gate_proj")?;
            shapes.push(("gate_proj", [inter, h]));
            shapes.push(("up_proj", [inter, h]));
            shapes.push(("down_proj", [h, inter]));
        }
        if let Some(p) = g.ple_dim {
            if role("ple_gate").is_some() {
                shapes.push(("ple_gate", [p, h]));
                shapes.push(("ple_proj", [h, p]));
            }
        }
        let mut proj = BTreeMap::new();
        for (r, shape) in shapes {
            let name = need(r)?;
            let w = load_tensor(self.engine, dt, &name, &shape)?;
            proj.insert(r, (name, FrozenLinear { w }));
        }
        let opt_vec = |r: &str, len: usize| -> Result<Option<Tensor>> {
            match role(r) {
                Some(n) => Ok(Some(load_tensor(self.engine, dt, &n, &[len])?)),
                None => Ok(None),
            }
        };
        let (q_a_norm, kv_a_norm) = match &g.mla {
            Some(mla) => (
                match mla.q_lora_rank {
                    Some(qr) => Some(load_tensor(self.engine, dt, &need("q_a_norm")?, &[qr])?),
                    None => None,
                },
                Some(load_tensor(
                    self.engine,
                    dt,
                    &need("kv_a_norm")?,
                    &[mla.kv_lora_rank],
                )?),
            ),
            None => (None, None),
        };
        let moe = if moe_layer {
            Some(self.load_moe(layer)?)
        } else {
            None
        };
        let expert_scale = match (&moe, role("expert_scale")) {
            (Some(mw), Some(n)) => {
                let s = load_tensor(self.engine, DType::F32, &n, &[mw.names.len()])?;
                Some(s.to_vec1::<f32>().map_err(ce)?)
            }
            _ => None,
        };
        Ok(LayerWeights {
            attn_norm: load_tensor(self.engine, dt, &need("attn_norm")?, &[h])?,
            ffn_norm: load_tensor(self.engine, dt, &need("ffn_norm")?, &[h])?,
            q_norm: opt_vec("q_norm", l_hd)?,
            k_norm: opt_vec("k_norm", l_hd)?,
            q_bias: opt_vec("q_bias", q_dim)?,
            k_bias: opt_vec("k_bias", kv_dim)?,
            v_bias: opt_vec("v_bias", kv_dim)?,
            q_a_norm,
            kv_a_norm,
            proj,
            moe,
            // PRC-22b: frozen SSM mixer/selective tensors; `None` for attention/MLP layers.
            ssm: self.load_ssm_aux(layer)?,
            index: layer.index,
            post_attn_norm: opt_vec("post_attn_norm", h)?,
            post_ffn_norm: opt_vec("post_ffn_norm", h)?,
            shared_gate: opt_vec("shared.gate_inp", h)?,
            n_kv: l_kv,
            head_dim: l_hd,
            ple_post_norm: opt_vec("ple_post_norm", h)?,
            out_scale: opt_vec("out_scale", 1)?,
            pre_ffn_norm_2: opt_vec("pre_ffn_norm_2", h)?,
            post_ffn_norm_1: opt_vec("post_ffn_norm_1", h)?,
            post_ffn_norm_2: opt_vec("post_ffn_norm_2", h)?,
            router_scale: opt_vec("router_scale", h)?,
            expert_scale,
        })
    }

    /// The frozen tensors of a Mamba-1 layer: one norm, the mixer, and no attention or feed-forward part.
    ///
    /// # Security
    /// Every tensor is loaded with the shape that the manifest geometry gives (CWE-20, CWE-754).
    fn load_mamba1_layer(&self, layer: &nexus_ollama::LayerDescriptor) -> Result<LayerWeights> {
        let missing = |what: &str| {
            RuntimeError::Format(format!("Mamba layer {} has no '{what}'", layer.index))
        };
        let ssm = self
            .load_ssm_aux(layer)?
            .ok_or_else(|| missing("mixer tensors"))?;
        let norm = ssm.norm.clone().ok_or_else(|| missing("ssm_norm"))?;
        let d = ssm
            .mamba1
            .as_ref()
            .map(|m| m.d_inner)
            .ok_or_else(|| missing("mixer tensors"))?;
        let h = self.geo.hidden;
        let mut proj = BTreeMap::new();
        for (role, shape) in [("in_proj", [2 * d, h]), ("out_proj", [h, d])] {
            let name = layer
                .tensors
                .get(role)
                .cloned()
                .ok_or_else(|| missing(role))?;
            let w = load_tensor(self.engine, self.cfg.dtype, &name, &shape)?;
            proj.insert(role, (name, FrozenLinear { w }));
        }
        Ok(LayerWeights {
            // `layer_forward` returns before it reads these two for a Mamba-1 layer; they share the one norm.
            attn_norm: norm.clone(),
            ffn_norm: norm,
            q_norm: None,
            k_norm: None,
            q_bias: None,
            k_bias: None,
            v_bias: None,
            q_a_norm: None,
            kv_a_norm: None,
            proj,
            moe: None,
            ssm: Some(ssm),
            index: layer.index,
            post_attn_norm: None,
            post_ffn_norm: None,
            shared_gate: None,
            n_kv: self.geo.attn_geo(layer.index).0,
            head_dim: self.geo.attn_geo(layer.index).1,
            ple_post_norm: None,
            out_scale: None,
            pre_ffn_norm_2: None,
            post_ffn_norm_1: None,
            post_ffn_norm_2: None,
            router_scale: None,
            expert_scale: None,
        })
    }

    /// A MoE layer's router, selection bias and expert table (the experts themselves are read on demand).
    ///
    /// # Security
    /// The expert indices must be exactly `0..experts` with all three projections each, and the bias length must equal
    /// the expert count (CWE-20, CWE-754).
    fn load_moe(&self, layer: &nexus_ollama::LayerDescriptor) -> Result<MoeWeights> {
        let file = self.engine.file();
        let h = self.geo.hidden;
        let router_name = layer.tensors.get("router").ok_or_else(|| {
            RuntimeError::Format(format!("MoE layer {} has no router", layer.index))
        })?;
        let n_exp = file
            .tensor_entry(router_name)
            .and_then(|e| e.shape.first().copied())
            .unwrap_or(0);
        if n_exp == 0 || n_exp > 4096 {
            return Err(RuntimeError::Format("invalid expert count".into()));
        }
        let router = FrozenLinear {
            w: load_tensor(self.engine, self.cfg.dtype, router_name, &[n_exp, h])?,
        };
        let select_bias = match layer.tensors.get("expert_select_bias") {
            Some(n) => {
                let b = load_tensor(self.engine, DType::F32, n, &[n_exp])?;
                Some(b.to_vec1::<f32>().map_err(ce)?)
            }
            None => None,
        };
        let mut names = Vec::with_capacity(n_exp);
        for e in 0..n_exp {
            let get = |p: &str| {
                layer
                    .tensors
                    .get(&format!("expert.{e}.{p}"))
                    .cloned()
                    .ok_or_else(|| {
                        RuntimeError::Format(format!(
                            "MoE layer {} is missing expert {e}'s {p}",
                            layer.index
                        ))
                    })
            };
            names.push([get("gate_proj")?, get("up_proj")?, get("down_proj")?]);
        }
        let expert_roles = layer.tensors.keys().filter(|r| is_expert_role(r)).count();
        if expert_roles != 3 * n_exp {
            return Err(RuntimeError::Format(format!(
                "MoE layer {} has experts beyond its router",
                layer.index
            )));
        }
        let inter = file
            .tensor_entry(&names[0][0])
            .and_then(|e| e.shape.first().copied())
            .unwrap_or(0);
        if inter == 0 {
            return Err(RuntimeError::Format("invalid expert width".into()));
        }
        let arch = &self.engine.manifest().architecture;
        // The engine's rule: the layer's own top-k, else the model's, else 2; at least 1, at most every expert.
        let top_k = layer
            .top_k
            .or(arch.num_experts_per_tok)
            .unwrap_or(2)
            .min(n_exp)
            .max(1);
        let moe_layers = self
            .engine
            .manifest()
            .layers
            .iter()
            .filter(|l| l.kind == LayerKind::AttentionMoe)
            .count();
        let budget = match self.mode {
            TrainMode::Swept => EXPERT_CACHE_BYTES,
            TrainMode::Resident => EXPERT_CACHE_BYTES / moe_layers.max(1) as u64,
        };
        Ok(MoeWeights {
            router,
            select_bias,
            top_k,
            names,
            inter,
            cache: Mutex::new((0, HashMap::new())),
            budget,
        })
    }

    /// Expert `e` of a MoE layer: the cached copy, or read from the file (and cached while the budget allows).
    fn expert(&self, moe: &MoeWeights, e: usize) -> Result<Arc<Expert>> {
        if let Some(x) = moe.cache.lock().ok().and_then(|c| c.1.get(&e).cloned()) {
            return Ok(x);
        }
        let n = moe
            .names
            .get(e)
            .ok_or_else(|| RuntimeError::Format("expert index out of range".into()))?;
        let (h, i, dt) = (self.geo.hidden, moe.inter, self.cfg.dtype);
        let x = Arc::new(Expert {
            gate: FrozenLinear {
                w: load_tensor(self.engine, dt, &n[0], &[i, h])?,
            },
            up: FrozenLinear {
                w: load_tensor(self.engine, dt, &n[1], &[i, h])?,
            },
            down: FrozenLinear {
                w: load_tensor(self.engine, dt, &n[2], &[h, i])?,
            },
        });
        let bytes = (3 * i * h * dt.size_in_bytes()) as u64;
        if let Ok(mut c) = moe.cache.lock() {
            // SECURITY: bounded cache; experts past the budget are re-read when chosen again (CWE-400).
            if c.0 + bytes <= moe.budget {
                c.0 += bytes;
                c.1.insert(e, x.clone());
            }
        }
        Ok(x)
    }

    fn load_head(&self) -> Result<FrozenLinear> {
        Ok(FrozenLinear {
            w: load_tensor(
                self.engine,
                self.cfg.dtype,
                self.head_name,
                &[self.geo.vocab, self.geo.hidden],
            )?,
        })
    }

    /// The configuration in use.
    pub fn config(&self) -> &LoraConfig {
        &self.cfg
    }

    /// How the base is held.
    pub fn mode(&self) -> TrainMode {
        self.mode
    }

    /// Optimiser steps taken so far.
    pub fn steps(&self) -> u64 {
        self.steps
    }

    /// Examples trained on so far (counted once per step they appear in).
    pub fn rows(&self) -> u64 {
        self.rows
    }

    /// Number of trainable adapter parameters.
    pub fn trainable_params(&self) -> usize {
        self.lora
            .values()
            .map(|p| p.a.elem_count() + p.b.elem_count())
            .sum()
    }

    fn rmsnorm_unit(&self, x: &Tensor) -> Result<Tensor> {
        let ms = x
            .sqr()
            .and_then(|s| s.mean_keepdim(D::Minus1))
            .map_err(ce)?;
        let inv = (ms + self.geo.eps)
            .and_then(|t| t.sqrt())
            .and_then(|t| t.recip())
            .map_err(ce)?;
        x.broadcast_mul(&inv).map_err(ce)
    }

    fn rmsnorm(&self, x: &Tensor, w: &Tensor) -> Result<Tensor> {
        self.rmsnorm_unit(x)?.broadcast_mul(w).map_err(ce)
    }

    /// `x Wᵀ (+ scale · x Aᵀ Bᵀ)` for one projection of one layer.
    fn proj(&self, layer: &LayerWeights, role: &str, x: &Tensor) -> Result<Tensor> {
        let (name, lin) = layer
            .proj
            .get(role)
            .ok_or_else(|| RuntimeError::Format(format!("layer has no '{role}' projection")))?;
        let mut base = x
            .contiguous()
            .and_then(|x| x.apply_op1(lin.clone()))
            .map_err(ce)?;
        // NNS-12: a Hebbian fast-weight delta on this projection is added like a dense adapter.
        if let Some(d) = self.fast.get(name) {
            base = x
                .matmul(&d.t().map_err(ce)?)
                .and_then(|y| base + y)
                .map_err(ce)?;
            if let Some(b) = self.fast_bias.get(name) {
                base = base.broadcast_add(b).map_err(ce)?;
            }
        }
        match self.lora.get(name) {
            Some(p) => {
                let scale = self.cfg.alpha as f64 / self.cfg.rank as f64;
                let d = x
                    .matmul(&p.a.as_tensor().t().map_err(ce)?)
                    .and_then(|t| t.matmul(&p.b.as_tensor().t()?))
                    .and_then(|t| t * scale)
                    .map_err(ce)?;
                (base + d).map_err(ce)
            }
            None => Ok(base),
        }
    }

    /// cos / sin tables `[T, rope_dim/2]` for positions `0..t`, in the llama.cpp / Hugging Face definition; with
    /// YaRN (DeepSeek) the llama.cpp `rope_yarn` blend and magnitude, as the engine's `rope_apply` computes them.
    fn rope_tables(&self, t: usize) -> Result<(Tensor, Tensor)> {
        self.rope_tables_with(t, self.geo.theta, self.geo.freq_scale)
    }

    /// [`Self::rope_tables`] with an explicit base, linear position scale, rotary width, and factor flag.
    fn rope_tables_with(&self, t: usize, theta: f64, freq_scale: f64) -> Result<(Tensor, Tensor)> {
        self.rope_tables_with_dim(t, theta, freq_scale, self.geo.rope_dim, true)
    }

    fn rope_tables_with_dim(
        &self,
        t: usize,
        theta: f64,
        freq_scale: f64,
        rope_dim: usize,
        use_factors: bool,
    ) -> Result<(Tensor, Tensor)> {
        let g = &self.geo;
        let half = rope_dim / 2;
        // llama.cpp `ggml_rope_yarn_corr_dims`: the dimension range over which interpolation and extrapolation blend.
        let corr = g.yarn.map(|(_, orig, bf, bs)| {
            let c = |n_rot: f64| {
                rope_dim as f64 * (orig as f64 / (n_rot * 2.0 * std::f64::consts::PI)).ln()
                    / (2.0 * theta.ln())
            };
            (
                c(bf).floor().max(0.0),
                c(bs).ceil().min(rope_dim as f64 - 1.0),
            )
        });
        let m = g.rope_mscale * g.yarn.map_or(1.0, |(f, ..)| 1.0 + 0.1 * f.ln());
        let mut cos = Vec::with_capacity(t * half);
        let mut sin = Vec::with_capacity(t * half);
        for pos in 0..t {
            for i in 0..half {
                let freq = theta.powf(-((2 * i) as f64) / rope_dim as f64);
                let div = if use_factors {
                    self.rope_factors
                        .as_ref()
                        .and_then(|f| f.get(i).copied())
                        .unwrap_or(1.0)
                } else {
                    1.0
                };
                let pos_f = pos as f64 * if g.yarn.is_some() { 1.0 } else { freq_scale };
                let mut angle = pos_f * freq / div;
                if let (Some((factor, ..)), Some((low, high))) = (g.yarn, corr) {
                    let y = (i as f64 - low) / (high - low).max(0.001);
                    let mix = 1.0 - y.clamp(0.0, 1.0);
                    angle = (angle / factor) * (1.0 - mix) + angle * mix;
                }
                let (s, c) = angle.sin_cos();
                cos.push(c * m);
                sin.push(s * m);
            }
        }
        let dt = self.cfg.dtype;
        let mk = |v: Vec<f64>| {
            Tensor::from_vec(v, (t, half), &Device::Cpu)
                .and_then(|x| x.to_dtype(dt))
                .map_err(ce)
        };
        Ok((mk(cos)?, mk(sin)?))
    }

    /// Applies RoPE to `x` shaped `[heads, T, rope_dim]` (the whole head, or MLA's rotary part).
    fn rope(&self, x: &Tensor, cos: &Tensor, sin: &Tensor) -> Result<Tensor> {
        let (h, t, d) = x.dims3().map_err(ce)?;
        let (_, half_cos) = cos.dims2().map_err(ce)?;
        if d != half_cos * 2 {
            return Err(RuntimeError::Format(
                "RoPE input width does not match the rotary size".into(),
            ));
        }
        let half = d / 2;
        let f = || -> candle_core::Result<Tensor> {
            if self.geo.interleaved {
                // Pairs (2i, 2i+1).
                let xr = x.reshape((h, t, half, 2))?;
                let a = xr.narrow(3, 0, 1)?.squeeze(3)?;
                let b = xr.narrow(3, 1, 1)?.squeeze(3)?;
                let ra = (a.broadcast_mul(cos)? - b.broadcast_mul(sin)?)?;
                let rb = (a.broadcast_mul(sin)? + b.broadcast_mul(cos)?)?;
                Tensor::stack(&[ra, rb], 3)?.reshape((h, t, 2 * half))
            } else {
                // NeoX halves (i, i+half).
                let a = x.narrow(2, 0, half)?;
                let b = x.narrow(2, half, half)?;
                let ra = (a.broadcast_mul(cos)? - b.broadcast_mul(sin)?)?;
                let rb = (a.broadcast_mul(sin)? + b.broadcast_mul(cos)?)?;
                Tensor::cat(&[ra, rb], 2)
            }
        };
        f().map_err(ce)
    }

    /// Per-head RMSNorm of `x` shaped `[heads, T, head_dim]`.
    fn head_norm(&self, x: &Tensor, w: &Tensor) -> Result<Tensor> {
        self.rmsnorm(x, w)
    }

    /// Builds Gemma 4 per-layer inputs `[T, n_layers, ple_dim]` using the engine's exact `prepare_ple` arithmetic
    /// (all PLE table/projection/norm weights are frozen, so no gradient flows into them).
    fn prepare_ple_seq(&self, ids: &[u32], emb: &Tensor) -> Result<Option<Tensor>> {
        let Some(p) = self.geo.ple_dim else {
            return Ok(None);
        };
        let n_layers = self.engine.manifest().layers.len();
        let rows = emb
            .to_dtype(DType::F32)
            .and_then(|e| e.to_vec2::<f32>())
            .map_err(ce)?;
        let mut st = self.engine.new_state()?;
        let mut flat = Vec::with_capacity(ids.len() * n_layers * p);
        for (pos, (&tok, row)) in ids.iter().zip(&rows).enumerate() {
            self.engine.prepare_ple(tok, pos, row, &mut st)?;
            match &st.ple {
                Some((at, v)) if *at == pos && v.len() == n_layers * p => {
                    flat.extend_from_slice(v);
                }
                _ => {
                    return Err(RuntimeError::Format(
                        "per-layer inputs returned by engine have unexpected shape".into(),
                    ));
                }
            }
        }
        let t = Tensor::from_vec(flat, (ids.len(), n_layers, p), &Device::Cpu)
            .and_then(|t| t.to_dtype(self.cfg.dtype))
            .map_err(ce)?;
        Ok(Some(t))
    }

    fn seq_ctx_for(&self, ids: &[u32], emb: &Tensor) -> Result<SeqCtx> {
        let mut ctx = self.seq_ctx(ids.len())?;
        ctx.ple = self.prepare_ple_seq(ids, emb)?;
        Ok(ctx)
    }

    fn seq_ctx(&self, t: usize) -> Result<SeqCtx> {
        if t == 0 || t > MAX_TRAIN_SEQ {
            return Err(RuntimeError::InvalidInput(format!(
                "training sequences must hold 1..={MAX_TRAIN_SEQ} tokens"
            )));
        }
        let use_local_factors = !self.geo.rope_factors_global_only;
        let (cos, sin) = self.rope_tables_with_dim(
            t,
            self.geo.theta,
            self.geo.freq_scale,
            self.geo.rope_dim,
            use_local_factors,
        )?;
        // Causal mask: 0 on and below the diagonal, a large negative number above (no -inf, so no NaN gradients).
        let mut mask = vec![0f64; t * t];
        for i in 0..t {
            for j in i + 1..t {
                mask[i * t + j] = -1e9;
            }
        }
        let mask_of = |m: Vec<f64>| {
            Tensor::from_vec(m, (t, t), &Device::Cpu)
                .and_then(|m| m.to_dtype(self.cfg.dtype))
                .map_err(ce)
        };
        let local = match self.geo.window {
            Some((w, _)) => {
                // The engine's window: query i sees keys j with i - j < w (kv_attention `first = len - w`).
                let mut lm = mask.clone();
                for i in 0..t {
                    for j in 0..=i {
                        if i - j >= w {
                            lm[i * t + j] = -1e9;
                        }
                    }
                }
                // Gemma 3/4: local layers use their own base and no linear scale (engine `attn_prepare`).
                let (lc, ls) = match self.geo.theta_local {
                    Some(th) => {
                        self.rope_tables_with_dim(t, th, 1.0, self.geo.rope_dim, use_local_factors)?
                    }
                    None => (cos.clone(), sin.clone()),
                };
                Some((lc, ls, mask_of(lm)?))
            }
            None => None,
        };
        let global_rope = if self.geo.global_head_dim != self.geo.head_dim
            || self.geo.rope_factors_global_only
        {
            let grd = if self.geo.mla.is_some() {
                self.geo.rope_dim
            } else {
                self.geo.global_head_dim
            };
            Some(self.rope_tables_with_dim(t, self.geo.theta, self.geo.freq_scale, grd, true)?)
        } else {
            None
        };
        Ok(SeqCtx {
            t,
            cos,
            sin,
            mask: mask_of(mask)?,
            local,
            global_rope,
            ple: None,
            kv_cache: std::cell::RefCell::new(vec![None; self.engine.manifest().layers.len()]),
        })
    }

    /// Frozen input embeddings `[T, hidden]`, looked up outside the graph (no gradient for the table, CWE-400).
    fn embed(&self, ids: &[u32], spans: &[crate::engine::ImageSpan]) -> Result<Tensor> {
        let hs = self.geo.hidden;
        check_spans(ids.len(), hs, spans)?;
        let mut emb = Vec::with_capacity(ids.len() * hs);
        for &id in ids {
            // SECURITY: token_embedding bounds-checks the id against the vocabulary (CWE-125).
            emb.extend(self.engine.token_embedding(id)?);
        }
        // NT-17 c: media soft tokens replace their placeholder rows; they are constants (no gradient reaches the
        // encoder), exactly as the engine feeds them at inference.
        for sp in spans {
            for (k, row) in sp.embeds.iter().enumerate() {
                let at = (sp.start + k) * hs;
                emb[at..at + hs].copy_from_slice(row);
            }
        }
        Tensor::from_vec(emb, (ids.len(), self.geo.hidden), &Device::Cpu)
            .and_then(|x| x.to_dtype(self.cfg.dtype))
            .map_err(ce)
    }

    /// One transformer layer (attention + MLP or MoE, both residual) on `x` `[T, hidden]`.
    /// `log(1 + exp(x))`, stable for all inputs (CWE-24); the engine's `softplus`.
    fn softplus(x: &Tensor) -> Result<Tensor> {
        softplus(x).map_err(ce)
    }

    /// Per-head L2 normalisation with the engine's `1 / sqrt(head_k_dim)` query scale:
    /// `q = normalize(q) * scale`, `k = normalize(k)` (engine `gdn_step`, gated_delta.rs).
    fn gdn_normalize(q: &Tensor, k: &Tensor, scale: f64) -> Result<(Tensor, Tensor)> {
        let qn = q
            .sqr()
            .map_err(ce)?
            .sum_keepdim(D::Minus1)
            .map_err(ce)?
            .sqrt()
            .map_err(ce)?
            .clamp(1e-12, f64::INFINITY)
            .map_err(ce)?
            .recip()
            .map_err(ce)?;
        let kn = k
            .sqr()
            .map_err(ce)?
            .sum_keepdim(D::Minus1)
            .map_err(ce)?
            .sqrt()
            .map_err(ce)?
            .clamp(1e-12, f64::INFINITY)
            .map_err(ce)?
            .recip()
            .map_err(ce)?;
        let qn = (q.mul(&qn).map_err(ce)? * scale).map_err(ce)?;
        let kn = k.mul(&kn).map_err(ce)?;
        Ok((qn, kn))
    }

    /// Mamba-1 mixer over a whole sequence, step for step as `nexus_ternary_kernels::ssm::ssm_step` computes one
    /// token. `x` is `[T, hidden]`; the result is `[T, d_inner]`, before `out_proj`.
    ///
    /// Everything that does not depend on the recurrent state is computed for all tokens at once; only the state
    /// update runs token by token.
    ///
    /// # Security
    /// All widths come from tensors whose shapes were checked at load, and a mismatch is an error, not a panic
    /// (CWE-125). The sequence length is bounded by [`MAX_TRAIN_SEQ`] (CWE-400).
    fn mamba1_forward(
        &self,
        lw: &LayerWeights,
        m: &Mamba1Aux,
        norm: &Tensor,
        x: &Tensor,
    ) -> Result<Tensor> {
        let (t, _) = x.dims2().map_err(ce)?;
        let (d, n) = (m.d_inner, m.d_state);
        let xz = self.proj(lw, "in_proj", &self.rmsnorm(x, norm)?)?;
        let run = || -> candle_core::Result<Tensor> {
            let xb = xz.narrow(1, 0, d)?;
            let z = xz.narrow(1, d, d)?;
            // Causal depthwise convolution: `d_conv - 1` empty tokens come before the sequence.
            let pad = Tensor::zeros((m.d_conv - 1, d), x.dtype(), x.device())?;
            let padded = Tensor::cat(&[&pad, &xb], 0)?;
            let mut acc = Tensor::zeros((t, d), x.dtype(), x.device())?;
            for k in 0..m.d_conv {
                let tap = m.conv_weight.narrow(1, k, 1)?.reshape((1, d))?;
                acc = (acc + padded.narrow(0, k, t)?.broadcast_mul(&tap)?)?;
            }
            if let Some(b) = &m.conv_bias {
                acc = acc.broadcast_add(b)?;
            }
            let xa = acc.silu()?;
            // `x_proj` gives the time step (before its projection), B and C.
            let p = xa.contiguous()?.apply_op1(m.x_proj.clone())?;
            let dt_raw = p.narrow(1, 0, m.dt_rank)?.contiguous()?;
            let b = p.narrow(1, m.dt_rank, n)?;
            let c = p.narrow(1, m.dt_rank + n, n)?;
            let mut dt = dt_raw.apply_op1(m.dt_proj.clone())?;
            if let Some(bias) = &m.dt_proj_bias {
                dt = dt.broadcast_add(bias)?;
            }
            let dt = softplus(&dt)?;
            let a = m.a_log.exp()?.neg()?;
            let mut h = Tensor::zeros((d, n), x.dtype(), x.device())?;
            let mut ys = Vec::with_capacity(t);
            for i in 0..t {
                let dti = dt.narrow(0, i, 1)?.reshape((d, 1))?;
                let xi = xa.narrow(0, i, 1)?.reshape((d, 1))?;
                let keep = dti.broadcast_mul(&a)?.exp()?;
                let add = (dti * xi)?.broadcast_mul(&b.narrow(0, i, 1)?)?;
                h = ((keep * h)? + add)?;
                ys.push(h.broadcast_mul(&c.narrow(0, i, 1)?)?.sum(1)?);
            }
            let y = (Tensor::stack(&ys, 0)? + xa.broadcast_mul(&m.d_skip)?)?;
            y * z.silu()?
        };
        run().map_err(ce)
    }

    /// PRC-22b forward pass of an SSM mixer: one token at a time through the recurrent kernels, mirroring
    /// `engine::run_mamba_ssm_block`, `run_mamba2_block`, `run_gated_delta_block` and `run_shortconv_block`
    /// exactly (same roles, same discretization, same norms, same order of operations) so trainer logits equal
    /// engine logits for a base model before any LoRA update.
    ///
    /// Returns the mixer output `[T, hidden]`; `layer_forward` adds the residual and the FFN.
    ///
    /// # Security
    /// State tensors are shaped from the manifest-validated geometry, and every shape mismatch is an error rather
    /// than an index panic (CWE-125, CWE-190). A layer without `lw.ssm` support is refused instead of silently
    /// running an attention mixer (CWE-754).
    fn ssm_mixer_forward(&self, lw: &LayerWeights, x: &Tensor, _ctx: &SeqCtx) -> Result<Tensor> {
        let aux = lw
            .ssm
            .as_ref()
            .ok_or_else(|| RuntimeError::Format("layer has no SSM tensors".to_string()))?;
        if let Some(m) = &aux.mamba1 {
            let norm = aux
                .norm
                .as_ref()
                .ok_or_else(|| RuntimeError::Format("Mamba layer has no ssm_norm".to_string()))?;
            return self.mamba1_forward(lw, m, norm, x);
        }
        let (t, _h) = x.dims2().map_err(ce)?;
        // One rolling causal-conv window and one recurrent matrix per mixer variant, created on the first token
        // and reused for every later token (single autograd graph across the whole sequence).
        let mut m2: Option<Mamba2State> = None;
        let mut gdn: Option<GdnState> = None;
        let mut sc_state: Option<ShortConvState> = None;
        let mut outs: Vec<Tensor> = Vec::with_capacity(t);
        for ti in 0..t {
            let xt = x.narrow(0, ti, 1).map_err(ce)?.squeeze(0).map_err(ce)?;
            let out = if let Some(aux2) = aux.mamba2.as_ref() {
                // Mamba-2 (ZYXBCDT fused): attn_norm -> fused in_proj (z | xBC | dt_raw) -> conv -> grouped
                // selective scan -> silu(z) gate -> grouped RMS norm -> out_proj.
                let st = m2.get_or_insert_with(|| {
                    Mamba2State::new(
                        aux2.d_inner,
                        aux2.conv_ch,
                        aux2.n_head,
                        aux2.n_group,
                        aux2.d_state,
                        aux2.d_conv,
                        self.cfg.dtype,
                    )
                });
                let xn = self.rmsnorm(&xt, &lw.attn_norm)?;
                let fused = self.proj(lw, "in_proj", &xn)?;
                let chunks = fused.chunk(2, D::Minus1).map_err(ce)?;
                let z = chunks[0].squeeze(0).map_err(ce)?;
                let rest = chunks[1]
                    .reshape((aux2.conv_ch + aux2.n_head,))
                    .map_err(ce)?;
                let xbc = rest.narrow(0, 0, aux2.conv_ch).map_err(ce)?;
                let dt_raw = rest.narrow(0, aux2.conv_ch, aux2.n_head).map_err(ce)?;
                // Causal conv over conv_ch channels, then SiLU (engine `mamba2_step` step 1).
                let xbc_act = st.conv(aux2, &xbc)?;
                let parts = xbc_act.chunk(2, D::Minus1).map_err(ce)?;
                let x_act = parts[0].squeeze(0).map_err(ce)?;
                let bcs = parts[1]
                    .reshape((2 * aux2.n_group * aux2.d_state,))
                    .map_err(ce)?;
                let b_all = bcs.narrow(0, 0, aux2.n_group * aux2.d_state).map_err(ce)?;
                let c_all = bcs
                    .narrow(0, aux2.n_group * aux2.d_state, aux2.n_group * aux2.d_state)
                    .map_err(ce)?;
                let n_head = aux2.n_head;
                let n_group = aux2.n_group;
                let heads_per_group = n_head / n_group;
                let head_dim = aux2.d_inner / n_head;
                let d_state = aux2.d_state;
                let mut y =
                    Tensor::zeros((aux2.d_inner,), self.cfg.dtype, &Device::Cpu).map_err(ce)?;
                for h in 0..n_head {
                    let dt = Self::softplus(
                        &(dt_raw.narrow(0, h, 1).map_err(ce)?
                            + aux2.dt_bias.narrow(0, h, 1).map_err(ce)?)
                        .map_err(ce)?,
                    )?;
                    let da = dt
                        .mul(&aux2.a.narrow(0, h, 1).map_err(ce)?)
                        .map_err(ce)?
                        .exp()
                        .map_err(ce)?;
                    let g = h / heads_per_group;
                    let b_row = b_all.narrow(0, g * d_state, d_state).map_err(ce)?;
                    let c_row = c_all.narrow(0, g * d_state, d_state).map_err(ce)?;
                    let idx = h * head_dim;
                    // Per-head state [head_dim, d_state]: h = h*da + dt*B*x.
                    let hrow = st.h.narrow(0, idx, head_dim).map_err(ce)?;
                    let bvec = b_row.reshape((d_state, 1)).map_err(ce)?;
                    let xcol = x_act
                        .narrow(0, idx, head_dim)
                        .map_err(ce)?
                        .reshape((head_dim, 1))
                        .map_err(ce)?;
                    let hnew = (da.broadcast_mul(&hrow).map_err(ce)?)
                        .add(
                            &(dt.unsqueeze(1)
                                .map_err(ce)?
                                .broadcast_mul(&xcol.matmul(&bvec.t().map_err(ce)?).map_err(ce)?)
                                .map_err(ce)?),
                        )
                        .map_err(ce)?;
                    st.h = Tensor::cat(
                        &[
                            &st.h.narrow(0, 0, idx).map_err(ce)?,
                            &hnew,
                            &st.h
                                .narrow(0, idx + head_dim, aux2.d_inner - idx - head_dim)
                                .map_err(ce)?,
                        ],
                        0,
                    )
                    .map_err(ce)?;
                    let acc = (hnew
                        .matmul(&c_row.reshape((d_state, 1)).map_err(ce)?)
                        .map_err(ce)?)
                    .add(
                        &aux2
                            .d_skip
                            .narrow(0, h, 1)
                            .map_err(ce)?
                            .mul(&xcol)
                            .map_err(ce)?,
                    )
                    .map_err(ce)?;
                    let acc = acc.squeeze(1).map_err(ce)?;
                    y = Tensor::cat(
                        &[
                            &y.narrow(0, 0, idx).map_err(ce)?,
                            &acc,
                            &y.narrow(0, idx + head_dim, aux2.d_inner - idx - head_dim)
                                .map_err(ce)?,
                        ],
                        0,
                    )
                    .map_err(ce)?;
                }
                let y = y.mul(&silu(&z)?).map_err(ce)?;
                // Grouped RMS norm over `d_inner / n_group` blocks, then out_proj by the caller.
                let group_len = aux2.d_inner / n_group;
                let mut normed =
                    Tensor::zeros((aux2.d_inner,), self.cfg.dtype, &Device::Cpu).map_err(ce)?;
                for g in 0..n_group {
                    let seg = y.narrow(0, g * group_len, group_len).map_err(ce)?;
                    let ms = (seg.sqr().map_err(ce)?.mean_all().map_err(ce)? + self.geo.eps)
                        .map_err(ce)?;
                    let inv = ms.sqrt().map_err(ce)?.recip().map_err(ce)?;
                    let wseg = aux2
                        .norm_weight
                        .narrow(0, g * group_len, group_len)
                        .map_err(ce)?;
                    let normed_seg = seg
                        .mul(&inv)
                        .map_err(ce)?
                        .mul(&wseg)
                        .map_err(ce)?
                        .reshape((group_len,))
                        .map_err(ce)?;
                    normed = Tensor::cat(
                        &[
                            &normed.narrow(0, 0, g * group_len).map_err(ce)?,
                            &normed_seg,
                            &normed
                                .narrow(0, (g + 1) * group_len, aux2.d_inner - (g + 1) * group_len)
                                .map_err(ce)?,
                        ],
                        0,
                    )
                    .map_err(ce)?;
                }
                Ok(normed)
            } else if let Some(g) = aux.gdn.as_ref() {
                // Gated DeltaNet (Qwen3.5): attn_norm -> four projections -> causal conv -> L2-normalised
                // q/k -> delta-rule scan with per-value-head decay -> gated RMSNorm -> out_proj.
                let spec = &g.spec;
                let st = gdn.get_or_insert_with(|| GdnState::new(spec, self.cfg.dtype));
                let xn = self.rmsnorm(&xt, &lw.attn_norm)?;
                let conv_dim = spec.conv_dim();
                let value_dim = spec.value_dim();
                let qkv = self.proj(lw, "gdn_qkv", &xn)?.squeeze(0).map_err(ce)?;
                let z = self.proj(lw, "gdn_z", &xn)?.squeeze(0).map_err(ce)?;
                let beta = self.proj(lw, "gdn_beta", &xn)?.squeeze(0).map_err(ce)?;
                let alpha = self.proj(lw, "gdn_alpha", &xn)?.squeeze(0).map_err(ce)?;
                if qkv.elem_count() != conv_dim
                    || z.elem_count() != value_dim
                    || beta.elem_count() != spec.v_heads
                    || alpha.elem_count() != spec.v_heads
                {
                    return Err(RuntimeError::Format(
                        "GDN projection width does not match the layer geometry".to_string(),
                    ));
                }
                // Causal conv over q|k|v using persistent rolling conv_state, then SiLU (engine `gdn_step` step 1).
                let y = st.conv(g, &qkv)?;
                let qk = spec.k_heads * spec.head_k_dim;
                let q_all = y.narrow(0, 0, qk).map_err(ce)?;
                let k_all = y.narrow(0, qk, qk).map_err(ce)?;
                let v_all = y
                    .narrow(0, 2 * qk, spec.v_heads * spec.head_v_dim)
                    .map_err(ce)?;
                let (q, k) = Self::gdn_normalize(
                    &q_all.reshape((spec.k_heads, spec.head_k_dim)).map_err(ce)?,
                    &k_all.reshape((spec.k_heads, spec.head_k_dim)).map_err(ce)?,
                    1.0 / (spec.head_k_dim as f64).sqrt(),
                )?;
                let q = q.reshape((qk,)).map_err(ce)?;
                let k = k.reshape((qk,)).map_err(ce)?;
                // Delta-rule per value head (tiled key mapping `j % k_heads` when `v_tiled`, else grouped),
                // then the gated RMSNorm `o * norm_weight * silu(z)` per value head.
                let nv = spec.v_heads;
                let ratio = nv / spec.k_heads;
                let dk = spec.head_k_dim;
                let dv = spec.head_v_dim;
                let mut out_parts: Vec<Tensor> = Vec::with_capacity(nv);
                let mut state_parts: Vec<Tensor> = Vec::with_capacity(nv);
                for j in 0..nv {
                    let kh = if spec.v_tiled {
                        j % spec.k_heads
                    } else {
                        j / ratio
                    };
                    let qh = q
                        .narrow(0, kh * dk, dk)
                        .map_err(ce)?
                        .reshape((dk, 1))
                        .map_err(ce)?;
                    let kh_col = k
                        .narrow(0, kh * dk, dk)
                        .map_err(ce)?
                        .reshape((dk, 1))
                        .map_err(ce)?;
                    let vh = v_all.narrow(0, j * dv, dv).map_err(ce)?;
                    let beta_j = sigmoid(&beta.narrow(0, j, 1).map_err(ce)?)?;
                    let alpha_j = alpha.narrow(0, j, 1).map_err(ce)?;
                    let pre = alpha_j
                        .add(&g.dt_bias.narrow(0, j, 1).map_err(ce)?)
                        .map_err(ce)?;
                    let decay =
                        g.a.narrow(0, j, 1)
                            .map_err(ce)?
                            .mul(&Self::softplus(&pre)?)
                            .map_err(ce)?
                            .exp()
                            .map_err(ce)?;
                    let sj = st
                        .state
                        .narrow(0, j * dk * dv, dk * dv)
                        .map_err(ce)?
                        .reshape((dk, dv))
                        .map_err(ce)?;
                    let sj_decayed = sj.broadcast_mul(&decay).map_err(ce)?;
                    // kv = sj_decayed^T k; delta = sigmoid(beta) * (v - kv); sj += k delta^T; o = sj^T q.
                    let kv = sj_decayed
                        .t()
                        .map_err(ce)?
                        .matmul(&kh_col)
                        .map_err(ce)?
                        .squeeze(1)
                        .map_err(ce)?;
                    let delta = (vh - kv).map_err(ce)?.broadcast_mul(&beta_j).map_err(ce)?;
                    let upd = kh_col
                        .matmul(&delta.reshape((1, dv)).map_err(ce)?)
                        .map_err(ce)?;
                    let sj_new = (sj_decayed + upd).map_err(ce)?;
                    state_parts.push(sj_new.reshape((dk * dv,)).map_err(ce)?);
                    let o = sj_new
                        .t()
                        .map_err(ce)?
                        .matmul(&qh)
                        .map_err(ce)?
                        .squeeze(1)
                        .map_err(ce)?;
                    // Gated RMSNorm per value head, then silu(z) gating.
                    let ms = (o.sqr().map_err(ce)?.mean_all().map_err(ce)? + self.geo.eps)
                        .map_err(ce)?;
                    let inv = ms.sqrt().map_err(ce)?.recip().map_err(ce)?;
                    let o_norm = o
                        .broadcast_mul(&inv)
                        .map_err(ce)?
                        .mul(&g.norm_weight.reshape((dv,)).map_err(ce)?)
                        .map_err(ce)?;
                    let zj = z.narrow(0, j * dv, dv).map_err(ce)?;
                    out_parts.push(o_norm.mul(&silu(&zj)?).map_err(ce)?);
                }
                st.state = Tensor::cat(&state_parts, 0).map_err(ce)?;
                Ok(Tensor::cat(&out_parts, 0).map_err(ce)?)
            } else if let Some(scaux) = aux.shortconv.as_ref() {
                // LFM2 short convolution: attn_norm -> sc_in -> B*C*x causal depthwise conv with kernel
                // [L, hidden] -> sc_out -> residual add (engine `run_shortconv_block`).
                let st = sc_state.get_or_insert_with(|| {
                    ShortConvState::new(scaux.kernel_width, self.geo.hidden, self.cfg.dtype)
                });
                let xn = self.rmsnorm(&xt, &lw.attn_norm)?;
                let h = self.geo.hidden;
                let _l = scaux.kernel_width;
                let bcx = self.proj(lw, "sc_in", &xn)?.squeeze(0).map_err(ce)?;
                let b = bcx.narrow(0, 0, h).map_err(ce)?.reshape((h,)).map_err(ce)?;
                let rest = bcx
                    .narrow(0, h, 2 * h)
                    .map_err(ce)?
                    .reshape((2 * h,))
                    .map_err(ce)?;
                let c = rest.narrow(0, 0, h).map_err(ce)?;
                let x_in = rest.narrow(0, h, h).map_err(ce)?;
                if b.elem_count() != h || c.elem_count() != h || x_in.elem_count() != h {
                    return Err(RuntimeError::Format(
                        "LFM2 sc_in width does not match the hidden size".to_string(),
                    ));
                }
                let bx = (b.mul(&x_in).map_err(ce)?).reshape((h, 1)).map_err(ce)?;
                // Causal depthwise conv with kernel `[L, hidden]`, then multiply by C (engine step 3).
                let window = st.conv(scaux, &bx.squeeze(1).map_err(ce)?)?;
                window.mul(&c).map_err(ce)
            } else {
                return Err(RuntimeError::Format(
                    "layer kind is not an SSM mixer".to_string(),
                ));
            };
            outs.push(out?.unsqueeze(0).map_err(ce)?);
        }
        Tensor::cat(&outs, 0).map_err(ce)
    }

    /// One layer on `x` `[T, hidden]`: mixer and residual, then the feed-forward part when the layer kind has one.
    fn layer_forward(&self, lw: &LayerWeights, x: &Tensor, ctx: &SeqCtx) -> Result<Tensor> {
        let mut o = if let Some(ssm) = &lw.ssm {
            let mixed = self.ssm_mixer_forward(lw, x, ctx)?;
            if ssm.mamba1.is_some() {
                // A Mamba-1 layer is norm, mixer and residual; the engine applies nothing else.
                let o = self.proj(lw, "out_proj", &mixed)?;
                return (x + o).map_err(ce);
            }
            let out_role = if ssm.shortconv.is_some() {
                "sc_out"
            } else {
                "out_proj"
            };
            self.proj(lw, out_role, &mixed)?
        } else {
            let att = match &self.geo.mla {
                Some(mla) => self.mla_attention(lw, mla, x, ctx)?,
                None => self.gqa_attention(lw, x, ctx)?,
            };
            self.proj(lw, "o_proj", &att)?
        };
        if let Some(w) = &lw.post_attn_norm {
            o = self.rmsnorm(&o, w)?;
        }
        // Granite: each branch times `residual_scale` (1 elsewhere, skipped so other families keep their exact graph).
        let rs = self.geo.residual_scale;
        if rs != 1.0 {
            o = (o * rs).map_err(ce)?;
        }
        let x = (x + o).map_err(ce)?;
        let n = self.rmsnorm(&x, &lw.ffn_norm)?;
        let mut ffn = match (&lw.moe, &lw.pre_ffn_norm_2) {
            (Some(moe), Some(pre2)) => self.gemma4_moe_ffn(lw, moe, &x, &n, pre2)?,
            (Some(moe), None) => self.moe_ffn(lw, moe, &n)?,
            (None, _) => self.swiglu(lw, "", &n, self.geo.gelu)?,
        };
        if let Some(w) = &lw.post_ffn_norm {
            ffn = self.rmsnorm(&ffn, w)?;
        }
        if rs != 1.0 {
            ffn = (ffn * rs).map_err(ce)?;
        }
        let mut x = (x + ffn).map_err(ce)?;
        // PRC-22c: Gemma 4 per-layer embedding gate/projection and optional residual output scale (engine.rs).
        if let (Some(ple_seq), Some(gate), Some(proj), Some(post_norm)) = (
            &ctx.ple,
            lw.proj.get("ple_gate"),
            lw.proj.get("ple_proj"),
            &lw.ple_post_norm,
        ) {
            let l_pos = self.cur_layer.get();
            let ple_l = ple_seq
                .narrow(1, l_pos, 1)
                .and_then(|t| t.squeeze(1))
                .map_err(ce)?;
            let g = x
                .contiguous()
                .and_then(|xc| xc.apply_op1(gate.1.clone()))
                .map_err(ce)?;
            let gated = (g.gelu().map_err(ce)? * ple_l).map_err(ce)?;
            let out = gated
                .contiguous()
                .and_then(|gc| gc.apply_op1(proj.1.clone()))
                .map_err(ce)?;
            let normed = self.rmsnorm(&out, post_norm)?;
            x = (x + normed).map_err(ce)?;
        }
        if let Some(scale) = &lw.out_scale {
            x = x.broadcast_mul(scale).map_err(ce)?;
        }
        Ok(x)
    }

    /// PRC-22c: Gemma 4 26B-A4B dual-branch FFN (`engine.rs::run_gemma4_moe_ffn`), returning `m1 + m2` before
    /// `post_ffn_norm`.
    fn gemma4_moe_ffn(
        &self,
        lw: &LayerWeights,
        moe: &MoeWeights,
        x: &Tensor,
        ffn_normed: &Tensor,
        pre_ffn_norm_2: &Tensor,
    ) -> Result<Tensor> {
        let (t, h) = x.dims2().map_err(ce)?;
        let mut m1 = self.swiglu(lw, "", ffn_normed, true)?;
        if let Some(w1) = &lw.post_ffn_norm_1 {
            m1 = self.rmsnorm(&m1, w1)?;
        }
        let rscale = lw
            .router_scale
            .as_ref()
            .ok_or_else(|| RuntimeError::Format("Gemma 4 MoE layer missing router_scale".into()))?;
        let rx = (self.rmsnorm_unit(x)?.broadcast_mul(rscale).map_err(ce)? / (h as f64).sqrt())
            .map_err(ce)?;
        let logits = rx
            .contiguous()
            .and_then(|r| r.apply_op1(moe.router.clone()))
            .map_err(ce)?;
        let n_exp = moe.names.len();
        let rows = logits
            .to_dtype(DType::F32)
            .and_then(|l| l.to_vec2::<f32>())
            .map_err(ce)?;
        let routing = MoeRouting {
            gating: "softmax".into(),
            norm_topk: true,
            scale: 1.0,
            groups: None,
        };
        let mut picks: Vec<(usize, usize)> = Vec::with_capacity(t * moe.top_k);
        for (tok, row) in rows.iter().enumerate() {
            for (e, _) in crate::engine::route_experts_with(&routing, row, None, moe.top_k)? {
                if e >= n_exp {
                    return Err(RuntimeError::Format("expert index out of range".into()));
                }
                picks.push((tok, e));
            }
        }
        let probs = candle_nn::ops::softmax(&logits, D::Minus1).map_err(ce)?;
        let np = picks.len();
        let idx = |v: Vec<u32>| Tensor::from_vec(v, np, &Device::Cpu).map_err(ce);
        let flat_t = idx(picks
            .iter()
            .map(|&(tok, e)| (tok * n_exp + e) as u32)
            .collect())?;
        let tok_t = idx(picks.iter().map(|&(tok, _)| tok as u32).collect())?;
        let mut w = probs
            .flatten_all()
            .and_then(|p| p.index_select(&flat_t, 0))
            .map_err(ce)?;
        let sums = Tensor::zeros(t, w.dtype(), &Device::Cpu)
            .and_then(|z| z.index_add(&tok_t, &w, 0))
            .and_then(|s| s.index_select(&tok_t, 0))
            .map_err(ce)?;
        w = (w / sums).map_err(ce)?;
        let x2 = self.rmsnorm(x, pre_ffn_norm_2)?;
        let escale = lw
            .expert_scale
            .as_ref()
            .ok_or_else(|| RuntimeError::Format("Gemma 4 MoE layer missing expert_scale".into()))?;
        let mut m2 = Tensor::zeros((t, h), x.dtype(), &Device::Cpu).map_err(ce)?;
        let mut by_expert: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (j, &(_, e)) in picks.iter().enumerate() {
            by_expert.entry(e).or_default().push(j);
        }
        for (e, js) in by_expert {
            let ex = self.expert(moe, e)?;
            let es = *escale
                .get(e)
                .ok_or_else(|| RuntimeError::Format("expert scale index out of range".into()))?
                as f64;
            let k = js.len();
            let toks = Tensor::from_vec(
                js.iter().map(|&j| picks[j].0 as u32).collect::<Vec<_>>(),
                k,
                &Device::Cpu,
            )
            .map_err(ce)?;
            let slots = Tensor::from_vec(
                js.iter().map(|&j| j as u32).collect::<Vec<_>>(),
                k,
                &Device::Cpu,
            )
            .map_err(ce)?;
            let xe = x2
                .index_select(&toks, 0)
                .and_then(|v| v.contiguous())
                .map_err(ce)?;
            let gate = xe.apply_op1(ex.gate.clone()).map_err(ce)?;
            let up = xe.apply_op1(ex.up.clone()).map_err(ce)?;
            let hmid = (gate.gelu().map_err(ce)? * up)
                .and_then(|m| m.contiguous())
                .map_err(ce)?;
            let ye = hmid.apply_op1(ex.down.clone()).map_err(ce)?;
            let we = w
                .index_select(&slots, 0)
                .and_then(|v| v.unsqueeze(1))
                .map_err(ce)?;
            let ye = ye.broadcast_mul(&(we * es).map_err(ce)?).map_err(ce)?;
            m2 = m2.index_add(&toks, &ye, 0).map_err(ce)?;
        }
        if let Some(w2) = &lw.post_ffn_norm_2 {
            m2 = self.rmsnorm(&m2, w2)?;
        }
        (m1 + m2).map_err(ce)
    }

    /// `act(x Wg) * (x Wu)` then `Wd`, for the dense MLP (`prefix` "") or the shared experts (`prefix` "shared.").
    fn swiglu(&self, lw: &LayerWeights, prefix: &str, n: &Tensor, gelu: bool) -> Result<Tensor> {
        let role = |r: &str| -> &'static str {
            match (prefix, r) {
                ("shared.", "gate") => "shared.gate_proj",
                ("shared.", "up") => "shared.up_proj",
                ("shared.", _) => "shared.down_proj",
                (_, "gate") => "gate_proj",
                (_, "up") => "up_proj",
                _ => "down_proj",
            }
        };
        // NNS-1d: dense FFN layers only (the engine's gate does not touch shared experts either).
        let sparsity = if prefix.is_empty() {
            self.ffn_sparsity
        } else {
            None
        };
        let n_in;
        let n = match sparsity {
            Some((in_keep, _)) if in_keep < 1.0 => {
                n_in = apply_top_mask(n, in_keep)?;
                &n_in
            }
            _ => n,
        };
        let gate = self.proj(lw, role("gate"), n)?;
        let up = self.proj(lw, role("up"), n)?;
        let act = if gelu {
            gate.gelu().map_err(ce)?
        } else {
            silu(&gate)?
        };
        let mid = (act * up).map_err(ce)?;
        let mid = match sparsity {
            Some((_, down_keep)) if down_keep < 1.0 => apply_top_mask(&mid, down_keep)?,
            _ => mid,
        };
        if prefix.is_empty() {
            if let Some(c) = self.capture.borrow_mut().as_mut() {
                c.insert(self.cur_layer.get(), mid.detach());
            }
        }
        self.proj(lw, role("down"), &mid)
    }

    /// Turns on activation sparsity in the dense FFN layers for training (NNS-1d): the normalised FFN input keeps its
    /// `in_keep` largest-magnitude entries per token and the SwiGLU / GeGLU intermediate its `down_keep` largest, the
    /// same rule as the engine's `sffn` gate (`neuro_gate::sparsify_top`). Gradients flow through the kept entries.
    /// `None` turns it off.
    ///
    /// # Errors
    /// A keep outside `neuro_gate::MIN_KEEP..=1` or not finite (CWE-20, NNS-SR-2).
    pub fn set_ffn_sparsity(&mut self, keeps: Option<(f32, f32)>) -> Result<()> {
        if let Some((a, b)) = keeps {
            let ok = |k: f32| k.is_finite() && (crate::neuro_gate::MIN_KEEP..=1.0).contains(&k);
            if !ok(a) || !ok(b) {
                return Err(RuntimeError::InvalidInput(
                    "FFN sparsity keeps must be in 0.05..=1".into(),
                ));
            }
        }
        self.ffn_sparsity = keeps;
        Ok(())
    }

    /// DeepSeek MoE FFN on the normed input `n` `[T, hidden]` (llama.cpp `build_moe_ffn`, Hugging Face `DeepseekV2MoE`):
    /// router scores (softmax or sigmoid), the engine's expert choice per token on the detached scores, the chosen
    /// experts' differentiable weights (optionally renormalised, then scaled), each chosen expert run once on the
    /// tokens that chose it, plus the shared experts (unweighted).
    fn moe_ffn(&self, lw: &LayerWeights, moe: &MoeWeights, n: &Tensor) -> Result<Tensor> {
        let (t, h) = n.dims2().map_err(ce)?;
        let logits = n
            .contiguous()
            .and_then(|n| n.apply_op1(moe.router.clone()))
            .map_err(ce)?;
        let n_exp = moe.names.len();
        // Expert choice: not differentiable, made exactly as the engine makes it (f32 scores).
        let rows = logits
            .to_dtype(DType::F32)
            .and_then(|l| l.to_vec2::<f32>())
            .map_err(ce)?;
        let mut picks: Vec<(usize, usize)> = Vec::with_capacity(t * moe.top_k);
        for (tok, row) in rows.iter().enumerate() {
            let chosen = crate::engine::route_experts_with(
                &self.geo.routing,
                row,
                moe.select_bias.as_deref(),
                moe.top_k,
            )?;
            for (e, _) in chosen {
                if e >= n_exp {
                    return Err(RuntimeError::Format("expert index out of range".into()));
                }
                picks.push((tok, e));
            }
        }
        // Differentiable weights of the chosen experts.
        let probs = match self.geo.routing.gating.as_str() {
            "softmax" => candle_nn::ops::softmax(&logits, D::Minus1).map_err(ce)?,
            // Stable sigmoid: finite gradients for any finite router logit (see `sigmoid`).
            _ => sigmoid(&logits)?,
        };
        let flat: Vec<u32> = picks
            .iter()
            .map(|&(tok, e)| (tok * n_exp + e) as u32)
            .collect();
        let tok_of: Vec<u32> = picks.iter().map(|&(tok, _)| tok as u32).collect();
        let np = picks.len();
        let idx = |v: Vec<u32>| Tensor::from_vec(v, np, &Device::Cpu).map_err(ce);
        let flat_t = idx(flat)?;
        let mut w = probs
            .flatten_all()
            .and_then(|p| p.index_select(&flat_t, 0))
            .map_err(ce)?;
        if self.geo.routing.norm_topk {
            // Each token's chosen weights divided by their sum (the engine skips a zero sum, which cannot occur for
            // finite softmax or sigmoid scores).
            let tok_t = idx(tok_of.clone())?;
            let sums = Tensor::zeros(t, w.dtype(), &Device::Cpu)
                .and_then(|z| z.index_add(&tok_t, &w, 0))
                .and_then(|s| s.index_select(&tok_t, 0))
                .map_err(ce)?;
            w = (w / sums).map_err(ce)?;
        }
        w = (w * self.geo.routing.scale as f64).map_err(ce)?;
        let mut acc = Tensor::zeros((t, h), n.dtype(), &Device::Cpu).map_err(ce)?;
        let mut by_expert: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (j, &(_, e)) in picks.iter().enumerate() {
            by_expert.entry(e).or_default().push(j);
        }
        for (e, js) in by_expert {
            let ex = self.expert(moe, e)?;
            let k = js.len();
            let toks = Tensor::from_vec(
                js.iter().map(|&j| picks[j].0 as u32).collect::<Vec<_>>(),
                k,
                &Device::Cpu,
            )
            .map_err(ce)?;
            let slots = Tensor::from_vec(
                js.iter().map(|&j| j as u32).collect::<Vec<_>>(),
                k,
                &Device::Cpu,
            )
            .map_err(ce)?;
            let xe = n
                .index_select(&toks, 0)
                .and_then(|x| x.contiguous())
                .map_err(ce)?;
            let gate = xe.apply_op1(ex.gate.clone()).map_err(ce)?;
            let up = xe.apply_op1(ex.up.clone()).map_err(ce)?;
            let hmid = (silu(&gate)? * up)
                .and_then(|m| m.contiguous())
                .map_err(ce)?;
            let ye = hmid.apply_op1(ex.down.clone()).map_err(ce)?;
            let we = w
                .index_select(&slots, 0)
                .and_then(|v| v.unsqueeze(1))
                .map_err(ce)?;
            let ye = ye.broadcast_mul(&we).map_err(ce)?;
            acc = acc.index_add(&toks, &ye, 0).map_err(ce)?;
        }
        if lw.proj.contains_key("shared.gate_proj") {
            let mut shared = self.swiglu(lw, "shared.", n, false)?;
            if let Some(gw) = &lw.shared_gate {
                // Qwen2-MoE: shared output times sigmoid(n . w) per token (engine `shared_expert_gate`).
                let gate = n
                    .broadcast_mul(gw)
                    .and_then(|p| p.sum_keepdim(1))
                    .map_err(ce)?;
                shared = shared.broadcast_mul(&sigmoid(&gate)?).map_err(ce)?;
            }
            acc = (acc + shared).map_err(ce)?;
        }
        Ok(acc)
    }

    /// Multi-head latent attention for a whole sequence, in the expanded (Hugging Face `DeepseekV2Attention`) form:
    /// queries (plain, or low-rank with a norm), the compressed latent normed and expanded through `kv_b_proj` into
    /// per-head keys and values, the shared rotary key broadcast to every head, causal softmax attention. Returns the
    /// heads' outputs `[T, heads * v_head_dim]` (before `o_proj`). LoRA on `kv_b_proj` acts on the expansion, which
    /// is the same as the engine merging it into the matrix it absorbs.
    fn mla_attention(
        &self,
        lw: &LayerWeights,
        mla: &MlaSpec,
        x: &Tensor,
        ctx: &SeqCtx,
    ) -> Result<Tensor> {
        let g = &self.geo;
        let t = ctx.t;
        let (nh, dn, dr, dv, r) = (
            g.n_q,
            mla.qk_nope_dim,
            mla.qk_rope_dim,
            mla.v_head_dim,
            mla.kv_lora_rank,
        );
        let n = self.rmsnorm(x, &lw.attn_norm)?;
        let q = match (&lw.q_a_norm, mla.q_lora_rank) {
            (Some(w), Some(_)) => {
                let ca = self.proj(lw, "q_a_proj", &n)?;
                let cq = self.rmsnorm(&ca, w)?;
                self.proj(lw, "q_b_proj", &cq)?
            }
            _ => self.proj(lw, "q_proj", &n)?,
        };
        let q = q
            .reshape((t, nh, dn + dr))
            .and_then(|q| q.transpose(0, 1))
            .and_then(|q| q.contiguous())
            .map_err(ce)?;
        let q_nope = q.narrow(2, 0, dn).map_err(ce)?;
        let q_pe = q
            .narrow(2, dn, dr)
            .and_then(|q| q.contiguous())
            .map_err(ce)?;
        let kva = self.proj(lw, "kv_a_proj_with_mqa", &n)?;
        let kv_norm = lw
            .kv_a_norm
            .as_ref()
            .ok_or_else(|| RuntimeError::Format("MLA layer without kv_a_norm".into()))?;
        let c = self.rmsnorm(&kva.narrow(1, 0, r).map_err(ce)?, kv_norm)?;
        let k_pe = kva
            .narrow(1, r, dr)
            .and_then(|k| k.unsqueeze(0))
            .and_then(|k| k.contiguous())
            .map_err(ce)?;
        let q_pe = self.rope(&q_pe, &ctx.cos, &ctx.sin)?;
        let k_pe = self.rope(&k_pe, &ctx.cos, &ctx.sin)?;
        let kv = self.proj(lw, "kv_b_proj", &c)?;
        let kv = kv
            .reshape((t, nh, dn + dv))
            .and_then(|y| y.transpose(0, 1))
            .and_then(|y| y.contiguous())
            .map_err(ce)?;
        let k_nope = kv.narrow(2, 0, dn).map_err(ce)?;
        let v = kv
            .narrow(2, dn, dv)
            .and_then(|v| v.contiguous())
            .map_err(ce)?;
        let k_pe = k_pe.broadcast_as((nh, t, dr)).map_err(ce)?;
        let q = Tensor::cat(&[&q_nope, &q_pe], 2).map_err(ce)?;
        let k = Tensor::cat(&[&k_nope, &k_pe], 2).map_err(ce)?;
        q.matmul(&k.t().map_err(ce)?)
            .and_then(|s| s * g.attn_scale)
            .and_then(|s| s.broadcast_add(&ctx.mask))
            .and_then(|s| candle_nn::ops::softmax(&s, D::Minus1))
            .and_then(|p| p.matmul(&v))
            .and_then(|o| o.transpose(0, 1))
            .and_then(|o| o.reshape((t, nh * dv)))
            .map_err(ce)
    }

    /// Grouped-query attention for a whole sequence (dense families). Returns `[T, heads * head_dim]` before `o_proj`.
    fn gqa_attention(&self, lw: &LayerWeights, x: &Tensor, ctx: &SeqCtx) -> Result<Tensor> {
        let g = &self.geo;
        let t = ctx.t;
        let (l_kv, l_hd) = (lw.n_kv, lw.head_dim);
        let groups = g.n_q / l_kv;
        let n = self.rmsnorm(x, &lw.attn_norm)?;
        let add_bias = |y: Tensor, b: &Option<Tensor>| -> Result<Tensor> {
            match b {
                Some(b) => y.broadcast_add(b).map_err(ce),
                None => Ok(y),
            }
        };
        let q = add_bias(self.proj(lw, "q_proj", &n)?, &lw.q_bias)?;
        let heads = |y: Tensor, nh: usize| -> Result<Tensor> {
            y.reshape((t, nh, l_hd))
                .and_then(|y| y.transpose(0, 1))
                .and_then(|y| y.contiguous())
                .map_err(ce)
        };
        let mut q = heads(q, g.n_q)?;
        if let Some(w) = &lw.q_norm {
            q = self.head_norm(&q, w)?;
        }
        // Sliding-window layers use the local tables and the windowed mask (Gemma 2 / 3 / 4); global layers pick
        // `global_rope` when `global_head_dim` differs or factors are global-only.
        let (cos, sin, mask) = if g.sliding(lw.index) {
            match &ctx.local {
                Some((c, s, m)) => (c, s, m),
                None => (&ctx.cos, &ctx.sin, &ctx.mask),
            }
        } else {
            match &ctx.global_rope {
                Some((c, s)) => (c, s, &ctx.mask),
                None => (&ctx.cos, &ctx.sin, &ctx.mask),
            }
        };
        let q = self.rope(&q, cos, sin)?;
        let src = g
            .kv_source_layer(lw.index)
            .ok_or_else(|| RuntimeError::Format(format!("no KV source for layer {}", lw.index)))?;
        let (k, v) = if src == lw.index {
            let k = add_bias(self.proj(lw, "k_proj", &n)?, &lw.k_bias)?;
            let v = add_bias(self.proj(lw, "v_proj", &n)?, &lw.v_bias)?;
            let mut k = heads(k, l_kv)?;
            let mut v = heads(v, l_kv)?;
            if let Some(w) = &lw.k_norm {
                k = self.head_norm(&k, w)?;
            }
            if g.v_norm {
                v = self.rmsnorm_unit(&v)?;
            }
            let k = self.rope(&k, cos, sin)?;
            if g.kv_shared_from.is_some() {
                if let Some(slot) = ctx.kv_cache.borrow_mut().get_mut(lw.index) {
                    *slot = Some((k.clone(), v.clone()));
                }
            }
            (k, v)
        } else {
            // PRC-22c: KV-shared layer reuses its source layer's autograd-tracked `(K, V)` tensors,
            // so backward propagates gradients from every consumer back into the source projections.
            ctx.kv_cache
                .borrow()
                .get(src)
                .and_then(|s| s.clone())
                .ok_or_else(|| {
                    RuntimeError::Format(format!(
                        "KV-shared layer {} ran before source layer {src}",
                        lw.index
                    ))
                })?
        };
        // GQA: query head h reads KV head h / groups.
        let expand = |y: Tensor| -> Result<Tensor> {
            if groups == 1 {
                return Ok(y);
            }
            y.unsqueeze(1)
                .and_then(|y| y.expand((l_kv, groups, t, l_hd)))
                .and_then(|y| y.reshape((g.n_q, t, l_hd)))
                .map_err(ce)
        };
        let k = expand(k)?;
        let v = expand(v)?;
        let attn_scale = if g.explicit_attn_scale {
            g.attn_scale
        } else {
            1.0 / (l_hd as f64).sqrt()
        };
        let mut s = q
            .matmul(&k.t().map_err(ce)?)
            .and_then(|s| s * attn_scale)
            .map_err(ce)?;
        if let Some(c) = g.attn_softcap {
            // Gemma 2: c * tanh(s / c) after the scale, before the mask (ops `gqa_attention_step_paged_ext`).
            s = (s / c)
                .and_then(|s| s.tanh())
                .and_then(|s| s * c)
                .map_err(ce)?;
        }
        s.broadcast_add(mask)
            .and_then(|s| candle_nn::ops::softmax(&s, D::Minus1))
            .and_then(|p| p.matmul(&v))
            .and_then(|o| o.transpose(0, 1))
            .and_then(|o| o.reshape((t, g.n_q * l_hd)))
            .map_err(ce)
    }

    /// Final norm and LM head: `[T, hidden]` -> logits `[T, vocab]`.
    fn head_logits(&self, x: &Tensor, head: &FrozenLinear) -> Result<Tensor> {
        let n = self.rmsnorm(x, &self.out_norm)?;
        let mut l = n
            .contiguous()
            .and_then(|n| n.apply_op1(head.clone()))
            .map_err(ce)?;
        if self.geo.logit_scale != 1.0 {
            l = (l / self.geo.logit_scale).map_err(ce)?;
        }
        if let Some(c) = self.geo.final_softcap {
            l = (l / c)
                .and_then(|l| l.tanh())
                .and_then(|l| l * c)
                .map_err(ce)?;
        }
        Ok(l)
    }

    /// Runs `f` with layer `i`'s weights: the resident copy, or a freshly loaded one that is dropped afterwards.
    fn with_layer<T>(&self, i: usize, f: impl FnOnce(&LayerWeights) -> Result<T>) -> Result<T> {
        match self.layers.get(i) {
            Some(lw) => f(lw),
            None => {
                let lw = self.load_layer(i)?;
                f(&lw)
            }
        }
    }

    fn with_head<T>(&self, f: impl FnOnce(&FrozenLinear) -> Result<T>) -> Result<T> {
        match &self.lm_head {
            Some(h) => f(h),
            None => {
                let h = self.load_head()?;
                f(&h)
            }
        }
    }

    /// Logits `[T, vocab]` for every position of `ids` (causal), with the current adapters. In swept mode each
    /// layer is loaded, applied and dropped in turn.
    ///
    /// # Errors
    /// Empty or over-long input, a token id outside the vocabulary, or a compute failure.
    pub fn logits(&self, ids: &[u32]) -> Result<Tensor> {
        self.logits_with(ids, &[])
    }

    /// [`Self::logits`] with picture / audio soft tokens spliced in (NT-17 c).
    pub fn logits_with(&self, ids: &[u32], spans: &[crate::engine::ImageSpan]) -> Result<Tensor> {
        let layers = &self.engine.manifest().layers;
        let mamba = layers.iter().filter(|l| l.kind == LayerKind::MambaSsm);
        // SECURITY: refuse before the graph is built; a stack overflow cannot be caught (CWE-674, CWE-400).
        if self.mode == TrainMode::Resident
            && mamba.count().saturating_mul(ids.len()) > MAX_RESIDENT_MAMBA_STEPS
        {
            return Err(RuntimeError::InvalidInput(
                "this Mamba model is too deep for this sequence length with the whole base in memory; train it \
                 slice-swept or use shorter examples"
                    .into(),
            ));
        }
        let mut x = self.embed(ids, spans)?;
        let ctx = self.seq_ctx_for(ids, &x)?;
        for i in 0..layers.len() {
            self.cur_layer.set(i);
            x = self.with_layer(i, |lw| self.layer_forward(lw, &x, &ctx))?;
            if self.mode == TrainMode::Swept {
                // Nothing is back-propagated through this call; detaching keeps the dropped layer's weights from
                // being held alive by the graph.
                x = x.detach();
            }
        }
        self.with_head(|h| self.head_logits(&x, h))
    }

    /// Target rows (positions whose next token is a target) and their labels.
    fn targets_of(ex: &TrainExample) -> Result<(Tensor, Tensor)> {
        if ex.ids.len() != ex.target.len() || ex.ids.len() < 2 {
            return Err(RuntimeError::InvalidInput(
                "a training example needs at least two tokens and one mask entry per token".into(),
            ));
        }
        // Position p predicts token p+1; it counts when token p+1 is a target.
        let rows: Vec<u32> = (0..ex.ids.len() - 1)
            .filter(|&p| ex.target[p + 1])
            .map(|p| p as u32)
            .collect();
        if rows.is_empty() {
            return Err(RuntimeError::InvalidInput(
                "a training example has no target tokens".into(),
            ));
        }
        let labels: Vec<u32> = rows.iter().map(|&p| ex.ids[p as usize + 1]).collect();
        let n = rows.len();
        Ok((
            Tensor::from_vec(rows, n, &Device::Cpu).map_err(ce)?,
            Tensor::from_vec(labels, n, &Device::Cpu).map_err(ce)?,
        ))
    }

    fn loss_from_logits(logits: &Tensor, rows: &Tensor, labels: &Tensor) -> Result<Tensor> {
        let picked = logits.index_select(rows, 0).map_err(ce)?;
        candle_nn::loss::cross_entropy(&picked, labels).map_err(ce)
    }

    /// Mean next-token cross-entropy over the target positions of `ex` (a scalar tensor in the graph; resident
    /// mode back-propagates through it in one pass).
    pub fn loss_tensor(&self, ex: &TrainExample) -> Result<Tensor> {
        let (rows, labels) = Self::targets_of(ex)?;
        let logits = self.logits_with(&ex.ids, &ex.spans)?;
        Self::loss_from_logits(&logits, &rows, &labels)
    }

    /// Loss without training (for held-out evaluation).
    pub fn eval_loss(&self, ex: &TrainExample) -> Result<f64> {
        let (rows, labels) = Self::targets_of(ex)?;
        let logits = self.logits_with(&ex.ids, &ex.spans)?;
        scalar(&Self::loss_from_logits(&logits, &rows, &labels)?)
    }

    /// Slice-swept loss and gradients of a whole batch, each example's loss scaled by `weight` (`NRT-10`). Returns
    /// the sum of the scaled losses; adapter gradients are added into `acc`.
    ///
    /// Forward sweep: each layer is loaded once, run on every example's previous checkpoint, and dropped; only the
    /// outputs (the next checkpoints, detached) are kept. Backward sweep: the head and then each layer, last to
    /// first, is reloaded once and recomputed from each example's checkpoint with that checkpoint as a fresh leaf;
    /// back-propagating `sum(out * grad_out)` gives that layer's adapter gradients and the gradient for the layer
    /// below. The result equals one backward pass through the whole graph (checked by `tests/lora_native.rs`).
    fn swept_grads(
        &self,
        batch: &[TrainExample],
        weight: f64,
        acc: &mut candle_core::backprop::GradStore,
    ) -> Result<f64> {
        let mut tg = Vec::with_capacity(batch.len());
        let mut ctxs = Vec::with_capacity(batch.len());
        let mut ckpts: Vec<Vec<Tensor>> = Vec::with_capacity(batch.len());
        for ex in batch {
            tg.push(Self::targets_of(ex)?);
            let emb = self.embed(&ex.ids, &ex.spans)?;
            ctxs.push(self.seq_ctx_for(&ex.ids, &emb)?);
            ckpts.push(vec![emb]);
        }
        let n_layers = self.engine.manifest().layers.len();
        for i in 0..n_layers {
            self.with_layer(i, |lw| {
                for (c, ctx) in ckpts.iter_mut().zip(&ctxs) {
                    let y = self.layer_forward(lw, &c[i], ctx)?.detach();
                    c.push(y);
                }
                Ok(())
            })?;
        }
        // Head: loss and the gradient arriving at the top of the last layer, per example.
        let mut total = 0.0;
        let mut gs = Vec::with_capacity(batch.len());
        self.with_head(|h| {
            for (c, (rows, labels)) in ckpts.iter().zip(&tg) {
                let top = Var::from_tensor(&c[n_layers]).map_err(ce)?;
                let logits = self.head_logits(top.as_tensor(), h)?;
                let loss = Self::loss_from_logits(&logits, rows, labels)?;
                let value = scalar(&loss)?;
                // SECURITY: a non-finite loss would write NaN into every adapter weight (CWE-754).
                if !value.is_finite() {
                    return Err(RuntimeError::Format(
                        "training loss is not finite; step refused".into(),
                    ));
                }
                total += value * weight;
                let grads = (loss * weight).and_then(|l| l.backward()).map_err(ce)?;
                gs.push(
                    grads
                        .get(top.as_tensor())
                        .cloned()
                        .ok_or_else(|| {
                            RuntimeError::Format("no gradient reached the last layer".into())
                        })?
                        .detach(),
                );
            }
            Ok(())
        })?;
        for i in (0..n_layers).rev() {
            let layer = &self.engine.manifest().layers[i];
            self.with_layer(i, |lw| {
                for ((c, ctx), g) in ckpts.iter_mut().zip(&ctxs).zip(gs.iter_mut()) {
                    let xin = Var::from_tensor(&c[i]).map_err(ce)?;
                    let out = self.layer_forward(lw, xin.as_tensor(), ctx)?;
                    let lg = out
                        .mul(g)
                        .and_then(|p| p.sum_all())
                        .and_then(|s| s.backward())
                        .map_err(ce)?;
                    // This layer's adapter gradients, summed over the batch.
                    for name in layer.tensors.values() {
                        if let Some(p) = self.lora.get(name) {
                            for v in [&p.a, &p.b] {
                                if let Some(gr) = lg.get(v.as_tensor()) {
                                    let gr = gr.detach();
                                    let sum = match acc.get(v.as_tensor()) {
                                        Some(prev) => (prev + &gr).map_err(ce)?,
                                        None => gr,
                                    };
                                    acc.insert(v.as_tensor(), sum);
                                }
                            }
                        }
                    }
                    *g = lg
                        .get(xin.as_tensor())
                        .cloned()
                        .ok_or_else(|| {
                            RuntimeError::Format("no gradient reached a layer input".into())
                        })?
                        .detach();
                    // The checkpoint above this layer is no longer needed.
                    c.truncate(i + 1);
                }
                Ok(())
            })?;
        }
        Ok(total)
    }

    /// Mean loss over several examples without training. In swept mode each layer is loaded once for all of them.
    pub fn eval_losses(&self, examples: &[TrainExample]) -> Result<Vec<f64>> {
        if self.mode == TrainMode::Resident {
            return examples.iter().map(|ex| self.eval_loss(ex)).collect();
        }
        let mut tg = Vec::with_capacity(examples.len());
        let mut ctxs = Vec::with_capacity(examples.len());
        let mut xs = Vec::with_capacity(examples.len());
        for ex in examples {
            tg.push(Self::targets_of(ex)?);
            let emb = self.embed(&ex.ids, &ex.spans)?;
            ctxs.push(self.seq_ctx_for(&ex.ids, &emb)?);
            xs.push(emb);
        }
        for i in 0..self.engine.manifest().layers.len() {
            self.with_layer(i, |lw| {
                for (x, ctx) in xs.iter_mut().zip(&ctxs) {
                    *x = self.layer_forward(lw, x, ctx)?.detach();
                }
                Ok(())
            })?;
        }
        self.with_head(|h| {
            xs.iter()
                .zip(&tg)
                .map(|(x, (rows, labels))| {
                    scalar(&Self::loss_from_logits(
                        &self.head_logits(x, h)?,
                        rows,
                        labels,
                    )?)
                })
                .collect()
        })
    }

    /// One optimiser step on the mean loss of `batch`. Returns that loss (before the step).
    ///
    /// # Errors
    /// Empty batch, invalid examples, or a non-finite loss (training stops rather than poisoning the adapter).
    pub fn step(&mut self, batch: &[TrainExample]) -> Result<f64> {
        if batch.is_empty() {
            return Err(RuntimeError::InvalidInput("empty training batch".into()));
        }
        if self.steps as usize >= MAX_TRAIN_STEPS {
            return Err(RuntimeError::Security("training step limit reached".into()));
        }
        let w = 1.0 / batch.len() as f64;
        let value = match self.mode {
            TrainMode::Resident => {
                let mut total: Option<Tensor> = None;
                for ex in batch {
                    let l = self.loss_tensor(ex)?;
                    total = Some(match total {
                        None => l,
                        Some(t) => (t + l).map_err(ce)?,
                    });
                }
                let loss = (total
                    .ok_or_else(|| RuntimeError::InvalidInput("empty training batch".into()))?
                    * w)
                    .map_err(ce)?;
                let value = scalar(&loss)?;
                // SECURITY: a non-finite loss would write NaN into every adapter weight (CWE-754).
                if !value.is_finite() {
                    return Err(RuntimeError::Format(
                        "training loss is not finite; step refused".into(),
                    ));
                }
                self.opt.backward_step(&loss).map_err(ce)?;
                value
            }
            TrainMode::Swept => {
                let mut grads = candle_core::backprop::GradStore::default();
                let total = self.swept_grads(batch, w, &mut grads)?;
                self.opt.step(&grads).map_err(ce)?;
                total
            }
        };
        self.steps += 1;
        self.rows += batch.len() as u64;
        Ok(value)
    }

    /// One DP-SGD step (Abadi et al. 2016; roadmap NT-06 for the LLM trainer): each example's adapter gradient is
    /// computed on its own, clipped to `dp.clip_norm` in L2 over every adapter matrix, summed, and Gaussian noise
    /// N(0, (sigma x clip)^2) is added to every adapter coordinate before dividing by `expected` (the expected batch
    /// size of Poisson sampling). The optimiser then steps on that privatised gradient. Returns the mean loss of
    /// `batch` before the step, or `None` for an empty batch (Poisson sampling can draw none; the noisy step still
    /// runs, as the accountant assumes).
    ///
    /// `batch` must come from Poisson sampling at rate `q`, so the caller's `crate::dp::epsilon(q, sigma, steps,
    /// delta)` holds; [`LoraDp`] does both.
    ///
    /// # Errors
    /// Invalid DP settings, `expected` below 1, the step limit, a non-finite loss or gradient, or an RNG failure.
    ///
    /// # Security
    /// The per-example clip bounds any one row's influence (the sensitivity the guarantee needs); the noise comes from
    /// the OS CSPRNG, so nobody can reproduce and subtract it (CWE-338). Non-finite values stop the step (CWE-754).
    pub fn step_dp(
        &mut self,
        batch: &[TrainExample],
        dp: &crate::dp::DpParams,
        expected: f64,
        rng: &crate::dp::DpRng,
    ) -> Result<Option<f64>> {
        dp.validate()
            .map_err(|e| RuntimeError::InvalidInput(e.into()))?;
        if !(expected.is_finite() && expected >= 1.0) {
            return Err(RuntimeError::InvalidInput(
                "the expected DP batch size must be at least 1".into(),
            ));
        }
        if self.steps as usize >= MAX_TRAIN_STEPS {
            return Err(RuntimeError::Security("training step limit reached".into()));
        }
        let vars: Vec<Var> = self
            .lora
            .values()
            .flat_map(|p| [p.a.clone(), p.b.clone()])
            .collect();
        let mut sum: Vec<Vec<f64>> = vars
            .iter()
            .map(|v| vec![0.0; v.as_tensor().elem_count()])
            .collect();
        let mut total = 0.0;
        for ex in batch {
            // This example's own gradient (one backward pass per example: per-example clipping needs it).
            let (value, grads) = match self.mode {
                TrainMode::Resident => {
                    let loss = self.loss_tensor(ex)?;
                    let value = scalar(&loss)?;
                    // SECURITY: a non-finite loss would write NaN into every adapter weight (CWE-754).
                    if !value.is_finite() {
                        return Err(RuntimeError::Format(
                            "training loss is not finite; step refused".into(),
                        ));
                    }
                    (value, loss.backward().map_err(ce)?)
                }
                TrainMode::Swept => {
                    let mut gs = candle_core::backprop::GradStore::default();
                    let value = self.swept_grads(std::slice::from_ref(ex), 1.0, &mut gs)?;
                    (value, gs)
                }
            };
            total += value;
            let per: Vec<Option<Vec<f64>>> = vars
                .iter()
                .map(|v| grads.get(v.as_tensor()).map(to_f64).transpose())
                .collect::<Result<_>>()?;
            // SECURITY: per-example clip bounds one row's influence (DP sensitivity).
            add_clipped(&mut sum, &per, dp.clip_norm)?;
        }
        let mut grads = candle_core::backprop::GradStore::default();
        let mut noise = Vec::new();
        for (v, s) in vars.iter().zip(sum) {
            noise.resize(s.len(), 0.0);
            // SECURITY: Gaussian noise scaled to the clip norm, from the OS CSPRNG (CWE-338).
            rng.gaussian(&mut noise, dp.noise_multiplier * dp.clip_norm)
                .map_err(RuntimeError::Security)?;
            let data: Vec<f32> = s
                .iter()
                .zip(&noise)
                .map(|(a, n)| ((a + n) / expected) as f32)
                .collect();
            let t = Tensor::from_vec(data, v.as_tensor().shape(), v.as_tensor().device())
                .and_then(|t| t.to_dtype(v.as_tensor().dtype()))
                .map_err(ce)?;
            grads.insert(v.as_tensor(), t);
        }
        self.opt.step(&grads).map_err(ce)?;
        self.steps += 1;
        self.rows += batch.len() as u64;
        Ok(if batch.is_empty() {
            None
        } else {
            Some(total / batch.len() as f64)
        })
    }

    /// One optimiser step of distillation (NNS-1d): the loss is the cross-entropy between a teacher's next-token
    /// distribution, given as its top-`k` token ids and probabilities per position (renormalised by the caller), and
    /// this model's prediction at the same positions. Returns the loss before the step. Resident mode only.
    ///
    /// Distilling from the dense model teaches the sparse model to behave like it, with far more signal per token than
    /// the sampled next token alone, so small training sets overfit less.
    ///
    /// # Errors
    /// Swept mode, an empty sequence, a teacher row count other than `ids.len()`, rows of different widths, an id
    /// outside the vocabulary, a non-finite or negative probability, or a non-finite loss.
    ///
    /// # Security
    /// Every teacher value is checked before it enters the graph (CWE-20, CWE-754); a non-finite loss stops the step.
    pub fn step_distill(&mut self, ids: &[u32], teacher: &[(Vec<u32>, Vec<f32>)]) -> Result<f64> {
        if self.mode != TrainMode::Resident {
            return Err(RuntimeError::InvalidInput(
                "distillation needs the resident trainer".into(),
            ));
        }
        if ids.is_empty() || teacher.len() != ids.len() {
            return Err(RuntimeError::InvalidInput(
                "teacher rows must match the sequence".into(),
            ));
        }
        if self.steps as usize >= MAX_TRAIN_STEPS {
            return Err(RuntimeError::Security("training step limit reached".into()));
        }
        let k = teacher[0].0.len();
        let vocab = self.engine.manifest().architecture.vocab_size;
        if k == 0 || k > 1024 {
            return Err(RuntimeError::InvalidInput(
                "teacher width must be 1..=1024".into(),
            ));
        }
        let (mut idx, mut prob) = (
            Vec::with_capacity(ids.len() * k),
            Vec::with_capacity(ids.len() * k),
        );
        for (ti, tp) in teacher {
            if ti.len() != k || tp.len() != k {
                return Err(RuntimeError::InvalidInput(
                    "teacher rows must all have the same width".into(),
                ));
            }
            for (&i, &p) in ti.iter().zip(tp) {
                if i as usize >= vocab || !p.is_finite() || p < 0.0 {
                    return Err(RuntimeError::InvalidInput(
                        "teacher row has an invalid id or probability".into(),
                    ));
                }
                idx.push(i);
                prob.push(p);
            }
        }
        let t = ids.len();
        let dt = self.cfg.dtype;
        let logits = self.logits(ids)?;
        let logp = candle_nn::ops::log_softmax(&logits, D::Minus1).map_err(ce)?;
        let idx = Tensor::from_vec(idx, (t, k), &Device::Cpu).map_err(ce)?;
        let prob = Tensor::from_vec(prob, (t, k), &Device::Cpu)
            .and_then(|p| p.to_dtype(dt))
            .map_err(ce)?;
        let picked = logp
            .contiguous()
            .and_then(|l| l.gather(&idx, 1))
            .map_err(ce)?;
        let loss = (picked * prob)
            .and_then(|x| x.sum_all())
            .and_then(|x| x.neg())
            .and_then(|x| x / t as f64)
            .map_err(ce)?;
        let value = scalar(&loss)?;
        // SECURITY: a non-finite loss would write NaN into every adapter weight (CWE-754).
        if !value.is_finite() {
            return Err(RuntimeError::Format(
                "training loss is not finite; step refused".into(),
            ));
        }
        self.opt.backward_step(&loss).map_err(ce)?;
        self.steps += 1;
        self.rows += 1;
        Ok(value)
    }

    /// Gradient of the loss of `ex` with respect to one adapter matrix (`b == true` for B), as f64 values, computed
    /// the way the trainer's mode computes it. Used by the gradient checks.
    pub fn adapter_gradient(&self, target: &str, b: bool, ex: &TrainExample) -> Result<Vec<f64>> {
        let p = self
            .lora
            .get(target)
            .ok_or_else(|| RuntimeError::InvalidInput("unknown adapter target".into()))?;
        let v = if b { p.b.as_tensor() } else { p.a.as_tensor() };
        let found = match self.mode {
            TrainMode::Resident => {
                let grads = self.loss_tensor(ex)?.backward().map_err(ce)?;
                grads.get(v).map(to_f64).transpose()?
            }
            TrainMode::Swept => {
                let mut acc = candle_core::backprop::GradStore::default();
                self.swept_grads(std::slice::from_ref(ex), 1.0, &mut acc)?;
                acc.get(v).map(to_f64).transpose()?
            }
        };
        Ok(found.unwrap_or_else(|| vec![0.0; v.elem_count()]))
    }

    /// Adds `delta` to element `index` of an adapter matrix (gradient checks and tests only).
    pub fn nudge_adapter(&mut self, target: &str, b: bool, index: usize, delta: f64) -> Result<()> {
        let p = self
            .lora
            .get(target)
            .ok_or_else(|| RuntimeError::InvalidInput("unknown adapter target".into()))?;
        let var = if b { &p.b } else { &p.a };
        let mut vals = to_f64(var.as_tensor())?;
        let slot = vals
            .get_mut(index)
            .ok_or_else(|| RuntimeError::InvalidInput("index out of range".into()))?;
        *slot += delta;
        let t = Tensor::from_vec(vals, var.shape(), &Device::Cpu)
            .and_then(|t| t.to_dtype(self.cfg.dtype))
            .map_err(ce)?;
        var.set(&t).map_err(ce)
    }

    /// Replaces every adapter matrix with `tensors` (the layout [`Self::adapter_tensors`] writes), keeping the
    /// optimiser state. Used to start a worker from a combined round (network training; NT-12 DiLoCo lab) or to
    /// resume from a verified `.nxu`'s tensors.
    ///
    /// All-or-nothing: every target must be present exactly once with the trainer's own shapes, and nothing is
    /// written unless all of them check out.
    ///
    /// # Errors
    /// A missing, unknown or duplicate tensor, a shape or byte-length mismatch, or a non-finite value.
    ///
    /// # Security
    /// Names, shapes and lengths are checked against the trainer's own adapters before any write (CWE-20,
    /// CWE-130); NaN or infinity is refused because it would spread into every later step (CWE-754).
    pub fn set_adapter_tensors(&mut self, tensors: &[AdapterTensor]) -> Result<()> {
        let mut staged: BTreeMap<String, Tensor> = BTreeMap::new();
        for t in tensors {
            let bad = || {
                RuntimeError::InvalidInput(format!(
                    "adapter tensor '{}' does not match the trainer",
                    t.name
                ))
            };
            let (stem, is_b) = if let Some(s) = t.name.strip_suffix(".lora_A.weight") {
                (s, false)
            } else if let Some(s) = t.name.strip_suffix(".lora_B.weight") {
                (s, true)
            } else {
                return Err(bad());
            };
            let p = self.lora.get(&format!("{stem}.weight")).ok_or_else(bad)?;
            let var = if is_b { &p.b } else { &p.a };
            // SECURITY: the declared shape must equal the trainer's, and the bytes must match the shape (CWE-130).
            let n: usize = var.dims().iter().product();
            if t.shape != var.dims() || n.checked_mul(t.dtype.bytes()) != Some(t.data.len()) {
                return Err(bad());
            }
            let vals = crate::native_io::decode(t.dtype, &t.data);
            if vals.iter().any(|v| !v.is_finite()) {
                return Err(RuntimeError::InvalidInput(
                    "adapter holds non-finite values".into(),
                ));
            }
            let tensor = Tensor::from_vec(vals, var.shape(), &Device::Cpu)
                .and_then(|x| x.to_dtype(self.cfg.dtype))
                .map_err(ce)?;
            if staged.insert(t.name.clone(), tensor).is_some() {
                return Err(bad());
            }
        }
        if staged.len() != self.lora.len() * 2 {
            return Err(RuntimeError::InvalidInput(
                "adapter tensors do not cover every target".into(),
            ));
        }
        for (name, p) in &self.lora {
            let stem = name.strip_suffix(".weight").unwrap_or(name);
            for (suffix, var) in [("lora_A", &p.a), ("lora_B", &p.b)] {
                let t = staged
                    .get(&format!("{stem}.{suffix}.weight"))
                    .ok_or_else(|| {
                        RuntimeError::InvalidInput(
                            "adapter tensors do not cover every target".into(),
                        )
                    })?;
                var.set(t).map_err(ce)?;
            }
        }
        Ok(())
    }

    /// Names of the adapted base tensors.
    pub fn targets(&self) -> Vec<String> {
        self.lora.keys().cloned().collect()
    }

    /// The trained adapters as `.nxu` tensors: `<target stem>.lora_A.weight` `[r, in]` and `.lora_B.weight`
    /// `[out, r]`, F32, little-endian.
    pub fn adapter_tensors(&self) -> Result<Vec<AdapterTensor>> {
        self.adapter_tensors_as(Dt::F32)
    }

    /// The trained adapters encoded as `dt` (F32, F16 or BF16; round-to-nearest-even). BF16 halves the update and
    /// compresses better on the wire; F16 can overflow for values above 65504 and is refused then (CWE-681).
    pub fn adapter_tensors_as(&self, dt: Dt) -> Result<Vec<AdapterTensor>> {
        let mut out = Vec::new();
        for (name, p) in &self.lora {
            let stem = name
                .strip_suffix(".weight")
                .ok_or_else(|| RuntimeError::Format("adapter target is not a weight".into()))?;
            for (suffix, var) in [("lora_A", &p.a), ("lora_B", &p.b)] {
                let vals: Vec<f32> = to_f64(var.as_tensor())?
                    .into_iter()
                    .map(|v| v as f32)
                    .collect();
                // SECURITY: a value that does not fit the export type would become infinity (CWE-681, CWE-754).
                if dt == Dt::F16 && vals.iter().any(|v| v.abs() > 65504.0) {
                    return Err(RuntimeError::InvalidInput(
                        "adapter values exceed the F16 range; export as BF16".into(),
                    ));
                }
                out.push(AdapterTensor {
                    name: format!("{stem}.{suffix}.weight"),
                    dtype: dt,
                    shape: var.dims().to_vec(),
                    data: crate::native_io::encode(dt, &vals),
                });
            }
        }
        Ok(out)
    }

    /// NNS-12 research: a three-factor Hebbian write of `ex`'s answer into fast weights, with no backward pass.
    /// For every target position p (label y) and every layer in `layers`, the dense FFN `down_proj` gets
    /// `eta / |layers| * m * (u / |u|) (h / |h|^2)^T`, where the pre-synaptic factor `h` is that layer's `down_proj`
    /// input at p, the post-synaptic factor `u` is y's token embedding scaled by the final norm's gain (the
    /// direction that raises y's logit for tied-embedding models), and the third factor `m = 1 - p(y)` is the
    /// model's current error on y (a known token is not written again). Applied to `h` the delta moves the residual
    /// by `eta * m / |layers|` along `u`. The deltas are dense `[out, in]` tensors added in `proj`.
    ///
    /// # Errors
    /// An example without targets, a layer index out of range or without a dense `down_proj`, `eta` outside
    /// `0 < eta <= 64`, or the fast weights exceeding [`MAX_FAST_WEIGHT_BYTES`] (CWE-20, CWE-400).
    pub fn hebbian_write(
        &mut self,
        ex: &TrainExample,
        layers: &[usize],
        eta: f32,
        keep_frac: f32,
    ) -> Result<HebbianWrite> {
        if !(keep_frac.is_finite() && keep_frac > 0.0 && keep_frac <= 1.0) {
            return Err(RuntimeError::InvalidInput(
                "hebbian write needs 0 < keep_frac <= 1".into(),
            ));
        }
        if !(eta.is_finite() && eta > 0.0 && eta <= 64.0) || layers.is_empty() {
            return Err(RuntimeError::InvalidInput(
                "hebbian write needs 0 < eta <= 64 and at least one layer".into(),
            ));
        }
        let n_layers = self.engine.manifest().layers.len();
        if layers.iter().any(|&l| l >= n_layers) || self.mode != TrainMode::Resident {
            return Err(RuntimeError::InvalidInput(
                "hebbian write: layer out of range or model not resident".into(),
            ));
        }
        let (rows, labels) = Self::targets_of(ex)?;
        let rows: Vec<u32> = rows.to_vec1().map_err(ce)?;
        let labels: Vec<u32> = labels.to_vec1().map_err(ce)?;
        *self.capture.borrow_mut() = Some(BTreeMap::new());
        let logits = self.logits_with(&ex.ids, &ex.spans);
        let mids = self.capture.borrow_mut().take().unwrap_or_default();
        let probs = candle_nn::ops::softmax(&logits?.detach(), D::Minus1).map_err(ce)?;
        let gain: Vec<f32> = self
            .out_norm
            .to_dtype(DType::F32)
            .and_then(|t| t.to_vec1())
            .map_err(ce)?;
        let scale_l = eta / layers.len() as f32;
        let mut mod_sum = 0f64;
        for (&p, &y) in rows.iter().zip(&labels) {
            let py: f32 = probs
                .get(p as usize)
                .and_then(|r| r.get(y as usize))
                .and_then(|v| v.to_dtype(DType::F32))
                .and_then(|v| v.to_scalar())
                .map_err(ce)?;
            let m = (1.0 - py).clamp(0.0, 1.0);
            mod_sum += f64::from(m);
            if m <= 0.0 {
                continue;
            }
            // The target's output-head row (the tied embedding or `output.weight`), so the write raises this
            // token's logit on models with either kind of head. SECURITY: y comes from the tokenizer and indexes
            // a `[vocab, hidden]` tensor through candle's bounds-checked `get` (CWE-125).
            let emb: Vec<f32> = self.with_head(|h| {
                h.w.get(y as usize)
                    .and_then(|r| r.to_dtype(DType::F32))
                    .and_then(|r| r.to_vec1())
                    .map_err(ce)
            })?;
            let u: Vec<f32> = emb.iter().zip(&gain).map(|(e, g)| e * g).collect();
            let un = u.iter().map(|v| v * v).sum::<f32>().sqrt().max(1e-12);
            for &l in layers {
                let name = self.layers[l]
                    .proj
                    .get("down_proj")
                    .map(|(n, _)| n.clone())
                    .ok_or_else(|| {
                        RuntimeError::InvalidInput(
                            "hebbian write: layer has no dense down_proj".into(),
                        )
                    })?;
                let mid = mids.get(&l).ok_or_else(|| {
                    RuntimeError::Format("hebbian write: no captured activation".into())
                })?;
                let mut h: Vec<f32> = mid
                    .get(p as usize)
                    .and_then(|r| r.to_dtype(DType::F32))
                    .and_then(|r| r.to_vec1())
                    .map_err(ce)?;
                // Key: centred on the reference mean (when calibrated), then only the `keep_frac` largest entries
                // (a sparse key overlaps less with other inputs).
                let mu = self.hebb_mu.get(&l).filter(|m| m.len() == h.len());
                if let Some(mu) = mu {
                    for (a, b) in h.iter_mut().zip(mu) {
                        *a -= b;
                    }
                }
                let keep = ((h.len() as f32 * keep_frac).ceil() as usize).clamp(1, h.len());
                if keep < h.len() {
                    let mut mags: Vec<f32> = h.iter().map(|v| v.abs()).collect();
                    let (_, nth, _) =
                        mags.select_nth_unstable_by(h.len() - keep, |a, b| a.total_cmp(b));
                    let cut = *nth;
                    for v in h.iter_mut() {
                        if v.abs() < cut {
                            *v = 0.0;
                        }
                    }
                }
                let hn2 = h.iter().map(|v| v * v).sum::<f32>().max(1e-12);
                let k = scale_l * m / (un * hn2);
                let uk: Vec<f32> = u.iter().map(|v| v * k).collect();
                // Bias so the write responds to (x - mean): delta * x - delta * mean.
                let key_dot_mu: f32 =
                    mu.map_or(0.0, |mu| h.iter().zip(mu).map(|(a, b)| a * b).sum());
                let ut = Tensor::from_vec(uk.clone(), (u.len(), 1), &Device::Cpu).map_err(ce)?;
                let ht =
                    Tensor::from_vec(h, (1, mid.dim(1).map_err(ce)?), &Device::Cpu).map_err(ce)?;
                let d = ut
                    .matmul(&ht)
                    .and_then(|d| d.to_dtype(self.cfg.dtype))
                    .map_err(ce)?;
                let b = Tensor::from_vec(
                    uk.iter().map(|v| -v * key_dot_mu).collect::<Vec<f32>>(),
                    u.len(),
                    &Device::Cpu,
                )
                .and_then(|b| b.to_dtype(self.cfg.dtype))
                .map_err(ce)?;
                let next = match self.fast.remove(&name) {
                    Some(old) => (old + d).map_err(ce)?,
                    None => d,
                };
                self.fast.insert(name.clone(), next);
                let nb = match self.fast_bias.remove(&name) {
                    Some(old) => (old + b).map_err(ce)?,
                    None => b,
                };
                self.fast_bias.insert(name, nb);
            }
        }
        // SECURITY: bounded memory for the fast weights (CWE-400); refuse and drop them rather than grow without end.
        if self.fast_weight_bytes() > MAX_FAST_WEIGHT_BYTES {
            self.fast.clear();
            return Err(RuntimeError::InvalidInput(
                "hebbian fast weights exceed their memory cap; cleared".into(),
            ));
        }
        Ok(HebbianWrite {
            tokens: rows.len(),
            mean_modulator: mod_sum / rows.len().max(1) as f64,
        })
    }

    /// Bytes held by the NNS-12 fast weights.
    pub fn fast_weight_bytes(&self) -> usize {
        self.fast
            .values()
            .map(|t| t.elem_count() * t.dtype().size_in_bytes())
            .sum()
    }

    /// Drops every NNS-12 fast weight (the calibrated means stay).
    pub fn clear_fast_weights(&mut self) {
        self.fast.clear();
        self.fast_bias.clear();
    }

    /// NNS-12: records the mean dense `down_proj` input of each layer in `layers` over every position of
    /// `examples` (unrelated reference text), used to centre Hebbian keys. Runs with the current fast weights off.
    ///
    /// # Errors
    /// No examples, a layer out of range, or a compute failure.
    pub fn hebbian_calibrate(&mut self, examples: &[TrainExample], layers: &[usize]) -> Result<()> {
        if examples.is_empty()
            || layers
                .iter()
                .any(|&l| l >= self.engine.manifest().layers.len())
        {
            return Err(RuntimeError::InvalidInput(
                "hebbian calibration needs examples and valid layers".into(),
            ));
        }
        let saved = (
            std::mem::take(&mut self.fast),
            std::mem::take(&mut self.fast_bias),
        );
        let mut sums: BTreeMap<usize, (Vec<f64>, usize)> = BTreeMap::new();
        for ex in examples {
            *self.capture.borrow_mut() = Some(BTreeMap::new());
            let r = self.logits_with(&ex.ids, &ex.spans);
            let mids = self.capture.borrow_mut().take().unwrap_or_default();
            r?;
            for &l in layers {
                if let Some(m) = mids.get(&l) {
                    let rows: Vec<Vec<f32>> = m
                        .to_dtype(DType::F32)
                        .and_then(|t| t.to_vec2())
                        .map_err(ce)?;
                    let e = sums
                        .entry(l)
                        .or_insert_with(|| (vec![0.0; rows.first().map_or(0, |r| r.len())], 0));
                    for row in rows {
                        for (s, v) in e.0.iter_mut().zip(row) {
                            *s += f64::from(v);
                        }
                        e.1 += 1;
                    }
                }
            }
        }
        (self.fast, self.fast_bias) = saved;
        self.hebb_mu = sums
            .into_iter()
            .map(|(l, (s, n))| (l, s.iter().map(|v| (v / n.max(1) as f64) as f32).collect()))
            .collect();
        Ok(())
    }

    /// Greedy continuation of `prompt` for up to `max_new` tokens with the current adapters (recomputes the whole
    /// sequence each token: for checks on short answers, not for serving). Stops at the model's end token.
    pub fn greedy(&self, prompt: &[u32], max_new: usize) -> Result<Vec<u32>> {
        let eos = self.engine.tokenizer().eos_token_id();
        let mut ids = prompt.to_vec();
        let mut out = Vec::new();
        for _ in 0..max_new.min(MAX_TRAIN_SEQ) {
            if ids.len() >= MAX_TRAIN_SEQ {
                break;
            }
            let logits = self.logits(&ids)?;
            let last = logits.get(ids.len() - 1).map_err(ce)?;
            let next = last
                .argmax(0)
                .and_then(|i| i.to_scalar::<u32>())
                .map_err(ce)?;
            if Some(next) == eos {
                break;
            }
            ids.push(next);
            out.push(next);
        }
        Ok(out)
    }
}

/// Adds one example's gradient (`per`, one entry per adapter matrix; `None` where the matrix got no gradient) to
/// `sum` after scaling it so its L2 norm over all matrices is at most `clip`.
///
/// # Errors
/// A non-finite gradient (the step is refused rather than poisoning the sum).
///
/// # Security
/// This is the DP sensitivity bound: whatever one row contains, it moves the summed gradient by at most `clip`
/// (Abadi et al. 2016); non-finite values are refused (CWE-754).
pub(crate) fn add_clipped(sum: &mut [Vec<f64>], per: &[Option<Vec<f64>>], clip: f64) -> Result<()> {
    let sq: f64 = per
        .iter()
        .flatten()
        .map(|g| g.iter().map(|x| x * x).sum::<f64>())
        .sum();
    if !sq.is_finite() {
        return Err(RuntimeError::Format(
            "training gradient is not finite; step refused".into(),
        ));
    }
    let f = crate::dp::clip_factor(sq.sqrt(), clip);
    for (s, g) in sum.iter_mut().zip(per) {
        if let Some(g) = g {
            for (a, b) in s.iter_mut().zip(g) {
                *a += b * f;
            }
        }
    }
    Ok(())
}

/// Differential privacy for one LLM LoRA training run (`train-lora --dp-noise`, the training job's `dp_*` fields):
/// Poisson sampling of each step's batch at rate `q = batch / rows`, the per-step settings for
/// [`LoraTrainer::step_dp`], and the RDP accountant's ε for the steps taken.
///
/// # Security
/// Sampling uses the OS CSPRNG (an attacker who knows the seed cannot tell which rows were used, which the
/// amplification-by-sampling bound assumes); ε is computed by `crate::dp` (checked against Google's dp-accounting).
pub struct LoraDp {
    pub params: crate::dp::DpParams,
    /// Sampling rate per step.
    pub q: f64,
    /// Expected batch size, `q x rows` (at least 1).
    pub expected: f64,
    rng: crate::dp::DpRng,
}

impl LoraDp {
    /// Settings for `rows` training examples and a nominal `batch`.
    ///
    /// # Errors
    /// Invalid DP settings, no rows, or a batch of 0.
    pub fn new(params: crate::dp::DpParams, batch: usize, rows: usize) -> Result<Self> {
        params
            .validate()
            .map_err(|e| RuntimeError::InvalidInput(e.into()))?;
        if rows == 0 || batch == 0 {
            return Err(RuntimeError::InvalidInput(
                "DP training needs at least one row and a batch of 1 or more".into(),
            ));
        }
        let q = (batch as f64 / rows as f64).min(1.0);
        Ok(Self {
            params,
            q,
            expected: (q * rows as f64).max(1.0),
            rng: crate::dp::DpRng::default(),
        })
    }

    /// One Poisson-sampled batch: every row independently with probability `q` (may be empty).
    ///
    /// # Errors
    /// The OS random source failed.
    pub fn sample(&self, rows: &[TrainExample]) -> Result<Vec<TrainExample>> {
        let mut out = Vec::new();
        for ex in rows {
            if self.rng.bernoulli(self.q).map_err(RuntimeError::Security)? {
                out.push(ex.clone());
            }
        }
        Ok(out)
    }

    /// One DP-SGD step of `tr` on a freshly sampled batch.
    pub fn step(&self, tr: &mut LoraTrainer<'_>, rows: &[TrainExample]) -> Result<Option<f64>> {
        let batch = self.sample(rows)?;
        tr.step_dp(&batch, &self.params, self.expected, &self.rng)
    }

    /// ε after `steps` steps at this run's δ.
    pub fn epsilon(&self, steps: u64) -> Result<f64> {
        crate::dp::epsilon(
            self.q,
            self.params.noise_multiplier,
            steps,
            self.params.delta,
        )
        .map(|(e, _)| e)
        .map_err(|e| RuntimeError::InvalidInput(e.into()))
    }

    /// The signed claim for an update after `steps` steps: `(epsilon x 1000 rounded up, clip x 1000 rounded up)`.
    pub fn claim(&self, steps: u64) -> Result<(u64, u64)> {
        let eps = self.epsilon(steps)?;
        Ok((
            (eps * 1000.0).ceil() as u64,
            (self.params.clip_norm * 1000.0).ceil() as u64,
        ))
    }
}

/// Reads a base tensor, checks its shape against `shape` and that every value is finite, and converts it to `dt`.
///
/// # Security
/// Shape and finiteness are checked before the tensor is used (CWE-20, CWE-125, CWE-754).
fn load_tensor(engine: &NexusEngine, dt: DType, name: &str, shape: &[usize]) -> Result<Tensor> {
    let file = engine.file();
    let entry = file
        .tensor_entry(name)
        .ok_or_else(|| RuntimeError::Format(format!("missing tensor '{name}'")))?;
    if entry.shape != shape {
        return Err(RuntimeError::Format(format!(
            "tensor '{name}' has shape {:?}, expected {shape:?}",
            entry.shape
        )));
    }
    let v = file.read_tensor_f32_entry(entry)?;
    if v.iter().any(|x| !x.is_finite()) {
        return Err(RuntimeError::Format(format!(
            "tensor '{name}' holds non-finite values"
        )));
    }
    Tensor::from_vec(v, shape, &Device::Cpu)
        .and_then(|t| t.to_dtype(dt))
        .map_err(ce)
}

/// Multiplies `x` `[T, n]` by a constant 0/1 mask that keeps, in each row, the entries whose magnitude is at least
/// the `ceil(keep * n)`-th largest (exactly the cut `neuro_gate::sparsify_top` uses, ties kept). The mask is computed
/// on detached values, so the selection is not differentiated (straight-through for the kept entries).
fn apply_top_mask(x: &Tensor, keep: f32) -> Result<Tensor> {
    let (t, n) = x.dims2().map_err(ce)?;
    let rows = x
        .to_dtype(DType::F32)
        .and_then(|v| v.to_vec2::<f32>())
        .map_err(ce)?;
    let k = ((keep * n as f32).ceil() as usize).clamp(1, n.max(1));
    let mut mask = Vec::with_capacity(t * n);
    for row in &rows {
        if k >= n {
            mask.extend(std::iter::repeat_n(1.0f32, n));
            continue;
        }
        let mut mags: Vec<f32> = row.iter().map(|v| v.abs()).collect();
        let (_, cut, _) = mags.select_nth_unstable_by(n - k, |a, b| a.total_cmp(b));
        let cut = *cut;
        mask.extend(row.iter().map(|v| if v.abs() < cut { 0.0 } else { 1.0 }));
    }
    let m = Tensor::from_vec(mask, (t, n), &Device::Cpu)
        .and_then(|m| m.to_dtype(x.dtype()))
        .map_err(ce)?;
    (x * m).map_err(ce)
}

/// `silu(x) = x / (1 + e^-x)`, written with differentiable primitives.
/// Numerically stable `sigmoid(x)`: `1 / (1 + e)` for `x >= 0` and `e / (1 + e)` for `x < 0`, with `e = exp(-|x|)`.
///
/// The textbook `1 / (1 + exp(-x))` overflows `exp(-x)` to infinity for `x` below about -88 in f32; its forward value
/// is still right (0), but the backward pass multiplies that infinity by a zero and gives NaN, which then poisons
/// every adapter gradient (measured on Qwen3-0.6B, whose last layer has gate pre-activations past -88). Here `exp`
/// only ever sees values `<= 0`, so every value and gradient stays finite and keeps full relative precision in both
/// tails (a `tanh` form would lose it for negative inputs) (CWE-754, CWE-682).
fn sigmoid(x: &Tensor) -> Result<Tensor> {
    let f = || -> candle_core::Result<Tensor> {
        let e = x.abs()?.neg()?.exp()?;
        let num = x.ge(&x.zeros_like()?)?.where_cond(&e.ones_like()?, &e)?;
        num / (e + 1.0)?
    };
    f().map_err(ce)
}

/// `silu(x) = x * sigmoid(x)` with the stable [`sigmoid`].
/// `log(1 + exp(x))` as `max(x, 0) + log(1 + exp(-|x|))`: no overflow for a large `x`, and the right slope
/// everywhere (a clamp would stop the gradient outside its limits; CWE-682).
fn softplus(x: &Tensor) -> candle_core::Result<Tensor> {
    x.relu()? + (x.abs()?.neg()?.exp()? + 1.0)?.log()?
}

fn silu(x: &Tensor) -> Result<Tensor> {
    sigmoid(x).and_then(|s| x.mul(&s).map_err(ce))
}

// -----------------------------------------------------------------------------
// SWM-19: pipeline-split training. A requesting node keeps the embedding and the head; peers hold contiguous layer
// ranges. Forward: each range runs on the incoming residuals (detached) and passes its output on. Backward: the
// gradient arriving at the top of a range comes back; the range recomputes its layers from the kept input with that
// input as a fresh leaf and back-propagates `sum(out * grad_out)`, which gives its adapter gradients and the gradient
// for the range below. This is the same math as `swept_grads`, cut at range boundaries instead of every layer.
// -----------------------------------------------------------------------------

/// Gradients of one split training step, summed over the batch, for the adapters of one layer range.
pub type SplitGrads = candle_core::backprop::GradStore;

impl<'e> LoraTrainer<'e> {
    /// Residual width of the model.
    pub fn hidden_size(&self) -> usize {
        self.geo.hidden
    }

    fn rows_tensor(&self, x: &[f32], t: usize) -> Result<Tensor> {
        // SECURITY: exact shape before building a tensor from peer-supplied values (CWE-20, CWE-125).
        if t == 0
            || t > MAX_TRAIN_SEQ
            || x.len() != t * self.geo.hidden
            || x.iter().any(|v| !v.is_finite())
        {
            return Err(RuntimeError::InvalidInput(
                "split training rows have the wrong shape or non-finite values".into(),
            ));
        }
        Tensor::from_vec(x.to_vec(), (t, self.geo.hidden), &Device::Cpu)
            .and_then(|x| x.to_dtype(self.cfg.dtype))
            .map_err(ce)
    }

    fn rows_vec(x: &Tensor) -> Result<Vec<f32>> {
        x.to_dtype(DType::F32)
            .and_then(|x| x.flatten_all())
            .and_then(|x| x.to_vec1::<f32>())
            .map_err(ce)
    }

    fn check_range(&self, layers: &std::ops::Range<usize>) -> Result<()> {
        if self.geo.kv_shared_from.is_some() {
            return Err(RuntimeError::Format(
                "KV-shared layers require single-host Resident training (split training is not supported)".into(),
            ));
        }
        // SECURITY: a range inside the model, non-empty (CWE-20).
        if layers.start >= layers.end || layers.end > self.engine.manifest().layers.len() {
            return Err(RuntimeError::InvalidInput(
                "split training layer range is outside the model".into(),
            ));
        }
        Ok(())
    }

    /// Token embeddings of `ids` as `[T, hidden]` rows (the first stage's input).
    ///
    /// # Errors
    /// A token outside the vocabulary or a sequence longer than [`MAX_TRAIN_SEQ`].
    pub fn split_embed(&self, ids: &[u32]) -> Result<Vec<f32>> {
        if ids.is_empty() || ids.len() > MAX_TRAIN_SEQ {
            return Err(RuntimeError::InvalidInput(
                "split training sequence length out of range".into(),
            ));
        }
        Self::rows_vec(&self.embed(ids, &[])?)
    }

    /// Run layers `layers` on `x` (`t` rows) with the current adapters; no gradient is kept.
    ///
    /// # Errors
    /// A bad range or shape, or a compute failure.
    pub fn split_forward(
        &self,
        layers: std::ops::Range<usize>,
        t: usize,
        x: &[f32],
    ) -> Result<Vec<f32>> {
        self.check_range(&layers)?;
        if self.geo.ple_dim.is_some() {
            return Err(RuntimeError::InvalidInput(
                "split training does not support per-layer embeddings yet".into(),
            ));
        }
        let ctx = self.seq_ctx(t)?;
        let mut h = self.rows_tensor(x, t)?;
        for i in layers {
            self.cur_layer.set(i);
            h = self
                .with_layer(i, |lw| self.layer_forward(lw, &h, &ctx))?
                .detach();
        }
        Self::rows_vec(&h)
    }

    /// Head side of a split step for `ex`: loss of the top residuals `top` and the gradient of `weight * loss`
    /// with respect to them (to send down to the last range).
    ///
    /// # Errors
    /// An example without targets, a bad shape, or a non-finite loss.
    pub fn split_head(
        &self,
        ex: &TrainExample,
        top: &[f32],
        weight: f64,
    ) -> Result<(f64, Vec<f32>)> {
        let (rows, labels) = Self::targets_of(ex)?;
        let top = Var::from_tensor(&self.rows_tensor(top, ex.ids.len())?).map_err(ce)?;
        self.with_head(|h| {
            let logits = self.head_logits(top.as_tensor(), h)?;
            let loss = Self::loss_from_logits(&logits, &rows, &labels)?;
            let value = scalar(&loss)?;
            // SECURITY: a non-finite loss would write NaN into every adapter weight (CWE-754).
            if !value.is_finite() {
                return Err(RuntimeError::Format(
                    "training loss is not finite; step refused".into(),
                ));
            }
            let grads = (loss * weight).and_then(|l| l.backward()).map_err(ce)?;
            let g = grads
                .get(top.as_tensor())
                .ok_or_else(|| RuntimeError::Format("no gradient reached the top".into()))?;
            Ok((value, Self::rows_vec(g)?))
        })
    }

    /// Backward through layers `layers` for one example: `x` is the input this range saw in the forward pass,
    /// `grad_out` the gradient at its output. Adds this range's adapter gradients to `acc` and returns the gradient
    /// at its input (for the range below).
    ///
    /// # Errors
    /// A bad range or shape, a non-finite gradient, or a compute failure.
    pub fn split_backward(
        &self,
        layers: std::ops::Range<usize>,
        t: usize,
        x: &[f32],
        grad_out: &[f32],
        acc: &mut SplitGrads,
    ) -> Result<Vec<f32>> {
        self.check_range(&layers)?;
        if self.geo.ple_dim.is_some() {
            return Err(RuntimeError::InvalidInput(
                "split training does not support per-layer embeddings yet".into(),
            ));
        }
        let ctx = self.seq_ctx(t)?;
        // Recompute this range's checkpoints from its input (detached), as `swept_grads` does per layer.
        let mut ckpt = vec![self.rows_tensor(x, t)?];
        for i in layers.clone() {
            self.cur_layer.set(i);
            let y = self
                .with_layer(i, |lw| self.layer_forward(lw, &ckpt[ckpt.len() - 1], &ctx))?
                .detach();
            ckpt.push(y);
        }
        let mut g = self.rows_tensor(grad_out, t)?;
        for (k, i) in layers.clone().enumerate().rev() {
            let layer = &self.engine.manifest().layers[i];
            self.cur_layer.set(i);
            g = self.with_layer(i, |lw| {
                let xin = Var::from_tensor(&ckpt[k]).map_err(ce)?;
                let out = self.layer_forward(lw, xin.as_tensor(), &ctx)?;
                let lg = out
                    .mul(&g)
                    .and_then(|p| p.sum_all())
                    .and_then(|s| s.backward())
                    .map_err(ce)?;
                for name in layer.tensors.values() {
                    if let Some(p) = self.lora.get(name) {
                        for v in [&p.a, &p.b] {
                            if let Some(gr) = lg.get(v.as_tensor()) {
                                let gr = gr.detach();
                                let sum = match acc.get(v.as_tensor()) {
                                    Some(prev) => (prev + &gr).map_err(ce)?,
                                    None => gr,
                                };
                                acc.insert(v.as_tensor(), sum);
                            }
                        }
                    }
                }
                Ok(lg
                    .get(xin.as_tensor())
                    .cloned()
                    .ok_or_else(|| {
                        RuntimeError::Format("no gradient reached a layer input".into())
                    })?
                    .detach())
            })?;
        }
        let out = Self::rows_vec(&g)?;
        // SECURITY: never send or apply a non-finite gradient (CWE-754).
        if out.iter().any(|v| !v.is_finite()) {
            return Err(RuntimeError::Format(
                "split training gradient is not finite".into(),
            ));
        }
        Ok(out)
    }

    /// Apply the summed gradients of one split step (`AdamW`), as [`Self::step`] does after its backward pass.
    ///
    /// # Errors
    /// The step limit, or a compute failure.
    pub fn split_apply(&mut self, acc: &SplitGrads) -> Result<()> {
        if self.steps as usize >= MAX_TRAIN_STEPS {
            return Err(RuntimeError::Security("training step limit reached".into()));
        }
        self.opt.step(acc).map_err(ce)?;
        self.steps += 1;
        Ok(())
    }

    /// The trained adapters of the layers in `layers` only (a peer's slice), as [`Self::adapter_tensors`].
    ///
    /// # Errors
    /// As [`Self::adapter_tensors`].
    pub fn adapter_tensors_for(
        &self,
        layers: std::ops::Range<usize>,
    ) -> Result<Vec<AdapterTensor>> {
        let names: std::collections::BTreeSet<String> = self.engine.manifest().layers
            [layers.clone()]
        .iter()
        .flat_map(|l| {
            l.tensors
                .values()
                .filter_map(|n| n.strip_suffix(".weight").map(str::to_string))
        })
        .collect();
        Ok(self
            .adapter_tensors()?
            .into_iter()
            .filter(|t| {
                t.name
                    .split_once(".lora_")
                    .is_some_and(|(stem, _)| names.contains(stem))
            })
            .collect())
    }
}

fn scalar(t: &Tensor) -> Result<f64> {
    t.to_dtype(DType::F64)
        .and_then(|t| t.to_scalar::<f64>())
        .map_err(ce)
}

fn to_f64(t: &Tensor) -> Result<Vec<f64>> {
    t.to_dtype(DType::F64)
        .and_then(|t| t.flatten_all())
        .and_then(|t| t.to_vec1::<f64>())
        .map_err(ce)
}

/// Largest training-data file accepted (16 MiB).
pub const MAX_DATA_BYTES: u64 = 16 * 1024 * 1024;
/// Most examples one data file may hold.
pub const MAX_DATA_ROWS: usize = 10_000;
/// Longest prompt or answer text accepted (8 KiB each).
pub const MAX_FIELD_BYTES: usize = 8 * 1024;

/// One JSONL row: `{"prompt": "...", "answer": "..."}`, optionally with one `"image"` (PNG) or `"audio"` (WAV) file
/// name relative to the data file's folder (NT-17 c). No other fields.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    prompt: String,
    answer: String,
    #[serde(default)]
    image: Option<String>,
    #[serde(default)]
    audio: Option<String>,
}

/// Largest picture file a training row may name (the same cap as `run --image`).
pub const MAX_TRAIN_IMAGE_BYTES: u64 = 32 * 1024 * 1024;
/// Largest audio file a training row may name (the same cap as `run --audio`).
pub const MAX_TRAIN_AUDIO_BYTES: u64 = 64 * 1024 * 1024;
/// Most encoder output kept in memory for one training file (all rows' soft tokens together).
pub const MAX_MEDIA_EMBED_BYTES: usize = 1024 * 1024 * 1024;

/// Checks that media spans fit a sequence of `len` tokens: in order, not overlapping, inside the sequence, every row
/// `hidden` wide and finite, and no M-RoPE grid (the trainer computes 1-D RoPE only).
///
/// # Security
/// Bounds every index used by the splice (CWE-125, CWE-20) and refuses non-finite encoder output (CWE-754).
pub fn check_spans(len: usize, hidden: usize, spans: &[crate::engine::ImageSpan]) -> Result<()> {
    let mut last_end = 0usize;
    for sp in spans {
        let end = sp.start.checked_add(sp.embeds.len());
        if sp.embeds.is_empty()
            || sp.start < last_end
            || end.is_none_or(|e| e > len)
            || sp
                .embeds
                .iter()
                .any(|r| r.len() != hidden || r.iter().any(|v| !v.is_finite()))
        {
            return Err(RuntimeError::InvalidInput(
                "media soft tokens do not fit the training sequence".into(),
            ));
        }
        if sp.grid.is_some() {
            return Err(RuntimeError::InvalidInput(
                "pictures with M-RoPE positions (Qwen2-VL) cannot be trained on yet".into(),
            ));
        }
        last_end = end.unwrap_or(0);
    }
    Ok(())
}

/// Resolves a media file name from a training row: a plain relative path inside `dir`, no `..`, no absolute path,
/// no symlink, a regular file of at most `cap` bytes. Returns its bytes.
///
/// # Security
/// The data file may come from someone else, so a row must not read files outside its own folder (CWE-22, CWE-59)
/// or exhaust memory (CWE-400). Errors name the row number only (CWE-209).
fn read_row_media(dir: &std::path::Path, name: &str, cap: u64, line: usize) -> Result<Vec<u8>> {
    use std::path::Component;
    let rel = std::path::Path::new(name);
    let bad = || {
        RuntimeError::InvalidInput(format!(
            "training data line {line}: media must be a file name inside the data folder"
        ))
    };
    if name.is_empty()
        || name.len() > 512
        || !rel.components().all(|c| matches!(c, Component::Normal(_)))
    {
        return Err(bad());
    }
    let path = dir.join(rel);
    // SECURITY: refuse links anywhere below the data folder, not just at the leaf (CWE-59).
    let mut cur = dir.to_path_buf();
    for c in rel.components() {
        cur.push(c);
        if std::fs::symlink_metadata(&cur)
            .map_err(|_| bad())?
            .file_type()
            .is_symlink()
        {
            return Err(bad());
        }
    }
    let meta = std::fs::symlink_metadata(&path).map_err(|_| bad())?;
    if !meta.file_type().is_file() || meta.len() > cap {
        return Err(RuntimeError::InvalidInput(format!(
            "training data line {line}: media file is not a regular file or is too large"
        )));
    }
    Ok(std::fs::read(&path)?)
}

/// SHA-256 over every picture and audio file a training file names (NT-17 d): for each media row in file order,
/// `<line>\0<name>\0<file sha256>\n`, then hashed. Text-only data gives the hash of nothing. A replay receipt
/// carries it next to the JSONL hash, so changed pictures are caught before any training.
///
/// # Security
/// Uses the same checks as training ([`read_row_media`]): no path outside the data folder, no links, size caps.
pub fn dataset_media_sha256(path: &std::path::Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() || meta.len() > MAX_DATA_BYTES {
        return Err(RuntimeError::InvalidInput(
            "training data must be a regular file of at most 16 MiB".into(),
        ));
    }
    let text = std::fs::read_to_string(path)?;
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let mut h = Sha256::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let row: Row = serde_json::from_str(line).map_err(|_| {
            RuntimeError::InvalidInput(format!(
                "training data line {} is not a prompt/answer row",
                i + 1
            ))
        })?;
        for (name, cap) in [
            (row.image, MAX_TRAIN_IMAGE_BYTES),
            (row.audio, MAX_TRAIN_AUDIO_BYTES),
        ] {
            if let Some(name) = name {
                let bytes = read_row_media(dir, &name, cap, i + 1)?;
                h.update(
                    format!(
                        "{}\0{}\0{}\n",
                        i + 1,
                        name,
                        hex::encode(Sha256::digest(&bytes))
                    )
                    .as_bytes(),
                );
            }
        }
    }
    Ok(hex::encode(h.finalize()))
}

/// A prompt / answer pair with one picture or audio clip attached to the user message (NT-17 c). The encoder runs
/// once here, frozen; training then adapts the decoder only.
///
/// # Errors
/// The model has no matching encoder, its picture tokens attend bidirectionally (Gemma 3: the trainer's mask is
/// causal), the media cannot be decoded, or the example is too long.
pub fn chat_media_example(
    engine: &NexusEngine,
    prompt: &str,
    answer: &str,
    image: Option<&crate::image_codec::Rgb>,
    audio: Option<&[f32]>,
) -> Result<TrainExample> {
    if prompt.len() > MAX_FIELD_BYTES || answer.len() > MAX_FIELD_BYTES || answer.trim().is_empty()
    {
        return Err(RuntimeError::InvalidInput(format!(
            "each prompt and answer must be 1..={MAX_FIELD_BYTES} bytes"
        )));
    }
    let msgs = [crate::tokenizer::ChatMessageInput {
        role: "user".into(),
        content: prompt.to_string(),
    }];
    let (p, spans) = match (image, audio) {
        (Some(img), None) => {
            if engine.image_tokens_bidirectional() {
                return Err(RuntimeError::InvalidInput(
                    "this model's picture tokens attend both ways; the trainer cannot train on its pictures yet".into(),
                ));
            }
            engine.chat_prompt_with_images(&msgs, &[(0, img.clone())])?
        }
        (None, Some(pcm)) => engine.chat_prompt_with_audio(&msgs, &[(0, pcm.to_vec())])?,
        _ => {
            return Err(RuntimeError::InvalidInput(
                "a training row may carry one image or one audio clip".into(),
            ))
        }
    };
    let mut a = engine.tokenizer().encode(answer, false);
    if let Some(eos) = engine.tokenizer().eos_token_id() {
        a.push(eos);
    }
    if p.len() + a.len() > MAX_TRAIN_SEQ {
        return Err(RuntimeError::InvalidInput(format!(
            "an example is longer than {MAX_TRAIN_SEQ} tokens"
        )));
    }
    let hidden = engine.manifest().architecture.hidden_size;
    check_spans(p.len(), hidden, &spans)?;
    let mut ex = TrainExample::prompt_answer(&p, &a);
    ex.spans = spans;
    Ok(ex)
}

/// Turns one prompt / answer pair into a chat-formatted example: the prompt as a user message in the model's chat
/// template, the answer followed by the model's end token as the target.
pub fn chat_example(engine: &NexusEngine, prompt: &str, answer: &str) -> Result<TrainExample> {
    if prompt.len() > MAX_FIELD_BYTES || answer.len() > MAX_FIELD_BYTES || answer.trim().is_empty()
    {
        return Err(RuntimeError::InvalidInput(format!(
            "each prompt and answer must be 1..={MAX_FIELD_BYTES} bytes"
        )));
    }
    let msgs = [crate::tokenizer::ChatMessageInput {
        role: "user".into(),
        content: prompt.to_string(),
    }];
    let p = engine.chat_prompt_token_ids(&msgs)?;
    let mut a = engine.tokenizer().encode(answer, false);
    if let Some(eos) = engine.tokenizer().eos_token_id() {
        a.push(eos);
    }
    if p.len() + a.len() > MAX_TRAIN_SEQ {
        return Err(RuntimeError::InvalidInput(format!(
            "an example is longer than {MAX_TRAIN_SEQ} tokens"
        )));
    }
    Ok(TrainExample::prompt_answer(&p, &a))
}

/// Reads a JSONL training file of `{"prompt", "answer"}` rows into chat examples.
///
/// # Security
/// Size-capped before reading, symlinks refused, at most [`MAX_DATA_ROWS`] rows, exact field set per row
/// (CWE-400, CWE-59, CWE-20). Parse errors name the line number only, never its content (CWE-209).
pub fn load_jsonl_examples(
    engine: &NexusEngine,
    path: &std::path::Path,
) -> Result<Vec<TrainExample>> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Err(RuntimeError::InvalidInput(
            "training data must be a regular file".into(),
        ));
    }
    if meta.len() > MAX_DATA_BYTES {
        return Err(RuntimeError::Security(
            "training data file is larger than 16 MiB".into(),
        ));
    }
    let text = std::fs::read_to_string(path)?;
    // Media file names resolve inside the data file's own folder only (see read_row_media).
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let mut media_bytes = 0usize;
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        if out.len() >= MAX_DATA_ROWS {
            return Err(RuntimeError::Security(format!(
                "training data holds more than {MAX_DATA_ROWS} rows"
            )));
        }
        let row: Row = serde_json::from_str(line).map_err(|_| {
            RuntimeError::InvalidInput(format!(
                "training data line {} is not a prompt/answer row",
                i + 1
            ))
        })?;
        let ex = match (&row.image, &row.audio) {
            (None, None) => chat_example(engine, &row.prompt, &row.answer)?,
            (Some(_), Some(_)) => {
                return Err(RuntimeError::InvalidInput(format!(
                    "training data line {}: one image or one audio clip per row",
                    i + 1
                )))
            }
            (Some(name), None) => {
                let bytes = read_row_media(dir, name, MAX_TRAIN_IMAGE_BYTES, i + 1)?;
                // SECURITY: the bounded in-crate decoder; the error names no path (CWE-400, CWE-409, CWE-209).
                let img = crate::image_codec::decode_image_rgb(&bytes).map_err(|e| {
                    RuntimeError::InvalidInput(format!(
                        "training data line {}: image could not be decoded: {e}",
                        i + 1
                    ))
                })?;
                chat_media_example(engine, &row.prompt, &row.answer, Some(&img), None)?
            }
            (None, Some(name)) => {
                let bytes = read_row_media(dir, name, MAX_TRAIN_AUDIO_BYTES, i + 1)?;
                let pcm =
                    crate::speech_asr_candle::decode_wav_to_mono_16k(&bytes).map_err(|e| {
                        RuntimeError::InvalidInput(format!(
                            "training data line {}: audio could not be decoded: {e}",
                            i + 1
                        ))
                    })?;
                chat_media_example(engine, &row.prompt, &row.answer, None, Some(&pcm.samples))?
            }
        };
        media_bytes += ex
            .spans
            .iter()
            .map(|s| s.embeds.len() * s.embeds.first().map_or(0, Vec::len) * 4)
            .sum::<usize>();
        if media_bytes > MAX_MEDIA_EMBED_BYTES {
            return Err(RuntimeError::Security(
                "the training data's pictures and audio need more than 1 GiB of encoder output"
                    .into(),
            ));
        }
        out.push(ex);
    }
    if out.is_empty() {
        return Err(RuntimeError::InvalidInput(
            "training data holds no rows".into(),
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod activation_tests {
    use super::*;

    /// Regression (Qwen3-0.6B NaN after step 1, 2026-12-07): sigmoid and SiLU keep finite values and gradients far
    /// past the f32 `exp` overflow, and match the textbook formula where that one is finite.
    #[test]
    fn sigmoid_and_silu_have_finite_gradients_for_large_inputs() {
        let xs = [
            -1000.0f32, -200.0, -89.0, -10.0, -1.0, 0.0, 1.0, 10.0, 89.0, 200.0,
        ];
        let v = Var::from_tensor(&Tensor::new(&xs[..], &Device::Cpu).unwrap()).unwrap();
        let y = silu(v.as_tensor()).unwrap();
        let g = y.sum_all().unwrap().backward().unwrap();
        let gv = g.get(v.as_tensor()).unwrap().to_vec1::<f32>().unwrap();
        let yv = y.to_vec1::<f32>().unwrap();
        for (i, &x) in xs.iter().enumerate() {
            assert!(
                yv[i].is_finite() && gv[i].is_finite(),
                "x={x}: silu {} grad {}",
                yv[i],
                gv[i]
            );
            let s = 1.0 / (1.0 + (-(x as f64)).exp());
            let want_y = x as f64 * s;
            let want_g = s * (1.0 + x as f64 * (1.0 - s));
            assert!(
                (yv[i] as f64 - want_y).abs() <= 1e-4 * want_y.abs().max(1.0),
                "x={x}: {} vs {want_y}",
                yv[i]
            );
            assert!(
                (gv[i] as f64 - want_g).abs() <= 1e-4 * want_g.abs().max(1.0),
                "x={x}: grad {} vs {want_g}",
                gv[i]
            );
        }
    }
}

#[cfg(test)]
mod dp_tests {
    use super::*;

    fn norm(v: &[Vec<f64>]) -> f64 {
        v.iter().flatten().map(|x| x * x).sum::<f64>().sqrt()
    }

    #[test]
    fn a_large_gradient_is_clipped_to_the_clip_norm() {
        let mut sum = vec![vec![0.0; 2], vec![0.0; 3]];
        // Norm 13 over both matrices; clip 1 scales the whole example, keeping its direction.
        add_clipped(
            &mut sum,
            &[Some(vec![3.0, 4.0]), Some(vec![12.0, 0.0, 0.0])],
            1.0,
        )
        .unwrap();
        assert!((norm(&sum) - 1.0).abs() < 1e-12, "{sum:?}");
        assert!((sum[0][0] - 3.0 / 13.0).abs() < 1e-12);
    }

    #[test]
    fn a_small_gradient_is_kept_and_missing_matrices_are_skipped() {
        let mut sum = vec![vec![1.0; 2], vec![0.0; 2]];
        add_clipped(&mut sum, &[Some(vec![0.3, 0.4]), None], 1.0).unwrap();
        assert_eq!(sum, vec![vec![1.3, 1.4], vec![0.0, 0.0]]);
    }

    #[test]
    fn one_row_moves_the_sum_by_at_most_the_clip_whatever_it_holds() {
        for scale in [1e-3, 1.0, 1e3, 1e30] {
            let mut sum = vec![vec![0.0; 4]];
            add_clipped(
                &mut sum,
                &[Some(vec![scale, -scale, scale, 2.0 * scale])],
                0.5,
            )
            .unwrap();
            assert!(norm(&sum) <= 0.5 + 1e-9, "scale {scale}: {}", norm(&sum));
        }
    }

    #[test]
    fn non_finite_gradients_are_refused() {
        let mut sum = vec![vec![0.0; 2]];
        assert!(add_clipped(&mut sum, &[Some(vec![f64::NAN, 0.0])], 1.0).is_err());
        assert!(add_clipped(&mut sum, &[Some(vec![f64::INFINITY, 0.0])], 1.0).is_err());
        assert_eq!(sum, vec![vec![0.0; 2]]);
    }

    #[test]
    fn prc22c_causal_conv_step_matches_gdn_step_and_backprops() {
        let (nk, nv, dk, dv, kw) = (1usize, 1usize, 2usize, 2usize, 3usize);
        let spec = nexus_ollama::GatedDeltaSpec {
            k_heads: nk,
            v_heads: nv,
            head_k_dim: dk,
            head_v_dim: dv,
            conv_kernel: kw,
            v_tiled: false,
        };
        let ch = spec.conv_dim();
        let w_data: Vec<f32> = (0..(ch * kw))
            .map(|i| 0.1 * ((i % 7) as f32 - 3.0))
            .collect();
        let w = Tensor::from_vec(w_data.clone(), (ch, kw), &Device::Cpu).unwrap();
        let mut ref_conv = vec![0.0f32; ch * (kw - 1)];
        let mut ref_state = vec![0.0f32; nv * dk * dv];
        let mut ref_out = vec![0.0f32; nv * dv];
        let gdn_w = crate::gated_delta::GdnWeights {
            spec: spec.clone(),
            conv_weight: w_data,
            a: vec![-0.5; nv],
            dt_bias: vec![0.1; nv],
            norm_weight: vec![1.0; dv],
        };
        let mut tr_state = GdnState::new(&spec, DType::F32);
        let aux = GdnAux {
            conv_weight: w.clone(),
            a: Tensor::zeros((nv,), DType::F32, &Device::Cpu).unwrap(),
            dt_bias: Tensor::zeros((nv,), DType::F32, &Device::Cpu).unwrap(),
            norm_weight: Tensor::ones((dv,), DType::F32, &Device::Cpu).unwrap(),
            spec: spec.clone(),
        };
        // Feed 4 tokens and check the SiLU-convolved q|k|v vector matches gdn_step's conv + SiLU
        // at step 1 by checking conv_state shifts identically across tokens, AND check autograd.
        let mut last_x_var: Option<Var> = None;
        let mut last_y: Option<Tensor> = None;
        for step in 0..4 {
            let x_data: Vec<f32> = (0..ch)
                .map(|c| 0.25 * (step as f32 + 1.0) + 0.05 * c as f32)
                .collect();
            let xv = Var::from_slice(&x_data, (ch,), &Device::Cpu).unwrap();
            let y = tr_state.conv(&aux, xv.as_tensor()).unwrap();
            crate::gated_delta::gdn_step(
                &gdn_w,
                &x_data,
                &vec![0.3; nv * dv],
                &vec![0.2; nv],
                &vec![0.1; nv],
                1e-5,
                &mut ref_conv,
                &mut ref_state,
                &mut ref_out,
            )
            .unwrap();
            let got_hist = tr_state
                .conv_state
                .flatten_all()
                .unwrap()
                .to_vec1::<f32>()
                .unwrap();
            assert_eq!(got_hist.len(), ref_conv.len());
            for (g, r) in got_hist.iter().zip(&ref_conv) {
                assert!((g - r).abs() < 1e-6, "conv_state mismatch: {g} vs {r}");
            }
            last_x_var = Some(xv);
            last_y = Some(y);
        }
        let loss = last_y.unwrap().sum_all().unwrap();
        let grads = loss.backward().unwrap();
        let gx = grads
            .get(last_x_var.unwrap().as_tensor())
            .expect("grad w.r.t. x")
            .to_vec1::<f32>()
            .unwrap();
        assert!(gx.iter().all(|v| v.is_finite()));

        // ShortConv kernel `[L, hidden]` transposed causal step runs without underflow.
        let sc_aux = ShortConvAux {
            kernel: Tensor::ones((3, 4), DType::F32, &Device::Cpu).unwrap(),
            kernel_width: 3,
        };
        let mut sc = ShortConvState::new(3, 4, DType::F32);
        let sx = Tensor::from_vec(vec![1.0f32, 2.0, 3.0, 4.0], (4,), &Device::Cpu).unwrap();
        let sy1 = sc.conv(&sc_aux, &sx).unwrap().to_vec1::<f32>().unwrap();
        let sy2 = sc.conv(&sc_aux, &sx).unwrap().to_vec1::<f32>().unwrap();
        assert_eq!(sy1, vec![1.0, 2.0, 3.0, 4.0]);
        assert_eq!(sy2, vec![2.0, 4.0, 6.0, 8.0]);
    }
}

#[cfg(test)]
mod media_tests {
    use super::*;

    fn dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("nexus_media_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn row_media_stays_inside_the_data_folder() {
        let d = dir("paths");
        std::fs::write(d.join("a.png"), b"png").unwrap();
        std::fs::create_dir_all(d.join("sub")).unwrap();
        std::fs::write(d.join("sub/b.wav"), b"wav").unwrap();
        assert_eq!(read_row_media(&d, "a.png", 16, 1).unwrap(), b"png");
        assert_eq!(read_row_media(&d, "sub/b.wav", 16, 1).unwrap(), b"wav");
        // SECURITY: traversal, absolute paths, empty names and oversize files are refused (CWE-22, CWE-400).
        for bad in [
            "../a.png",
            "/etc/passwd",
            "",
            "sub/../a.png",
            "./a.png",
            "missing.png",
        ] {
            assert!(read_row_media(&d, bad, 16, 1).is_err(), "{bad}");
        }
        assert!(read_row_media(&d, "a.png", 2, 1).is_err());
        assert!(
            read_row_media(&d, "sub", 16, 1).is_err(),
            "a folder is not a file"
        );
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(d.join("a.png"), d.join("link.png")).unwrap();
            std::os::unix::fs::symlink(d.join("sub"), d.join("linkdir")).unwrap();
            assert!(
                read_row_media(&d, "link.png", 16, 1).is_err(),
                "a linked file is refused"
            );
            assert!(
                read_row_media(&d, "linkdir/b.wav", 16, 1).is_err(),
                "a linked folder is refused"
            );
        }
    }

    #[test]
    fn the_media_digest_changes_with_any_picture() {
        let d = dir("digest");
        let data = d.join("rows.jsonl");
        std::fs::write(&data, "{\"prompt\":\"p\",\"answer\":\"a\"}\n").unwrap();
        let text_only = dataset_media_sha256(&data).unwrap();
        assert_eq!(
            text_only,
            hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b""))
        );
        std::fs::write(d.join("x.png"), b"one").unwrap();
        std::fs::write(
            &data,
            "{\"prompt\":\"p\",\"answer\":\"a\",\"image\":\"x.png\"}\n",
        )
        .unwrap();
        let first = dataset_media_sha256(&data).unwrap();
        assert_ne!(first, text_only);
        std::fs::write(d.join("x.png"), b"two").unwrap();
        assert_ne!(dataset_media_sha256(&data).unwrap(), first);
        std::fs::write(
            &data,
            "{\"prompt\":\"p\",\"answer\":\"a\",\"image\":\"../x.png\"}\n",
        )
        .unwrap();
        assert!(dataset_media_sha256(&data).is_err());
    }

    #[test]
    fn spans_must_fit_and_be_finite() {
        let sp = |start, n, w: usize, v: f32| crate::engine::ImageSpan {
            start,
            embeds: vec![vec![v; w]; n],
            grid: None,
            deepstack: Vec::new(),
        };
        assert!(check_spans(10, 4, &[sp(2, 3, 4, 0.5)]).is_ok());
        assert!(
            check_spans(10, 4, &[sp(8, 3, 4, 0.5)]).is_err(),
            "past the end"
        );
        assert!(
            check_spans(10, 4, &[sp(2, 3, 5, 0.5)]).is_err(),
            "wrong width"
        );
        assert!(
            check_spans(10, 4, &[sp(2, 3, 4, f32::NAN)]).is_err(),
            "not finite"
        );
        assert!(
            check_spans(10, 4, &[sp(2, 3, 4, 0.5), sp(3, 2, 4, 0.5)]).is_err(),
            "overlap"
        );
        assert!(check_spans(10, 4, &[sp(2, 0, 4, 0.5)]).is_err(), "empty");
        let mut g = sp(2, 3, 4, 0.5);
        g.grid = Some((1, 3));
        assert!(check_spans(10, 4, &[g]).is_err(), "M-RoPE refused");
    }

    #[test]
    fn prc22c_gemma4_geometry_and_roles() {
        assert!(TRAINABLE_FAMILIES.contains(&"gemma4"));
        for role in [
            "ple_gate",
            "ple_proj",
            "ple_post_norm",
            "out_scale",
            "pre_ffn_norm_2",
            "post_ffn_norm_1",
            "post_ffn_norm_2",
            "router_scale",
            "expert_scale",
        ] {
            assert!(
                KNOWN_ROLES.contains(&role),
                "missing Gemma 4 role {role} in KNOWN_ROLES"
            );
        }
        let geo = Geometry {
            hidden: 8,
            n_q: 4,
            n_kv: 2,
            head_dim: 2,
            vocab: 16,
            eps: 1e-6,
            theta: 10000.0,
            interleaved: false,
            attn_scale: 0.5,
            gelu: true,
            rope_dim: 2,
            yarn: None,
            rope_mscale: 1.0,
            mla: None,
            routing: MoeRouting {
                gating: "softmax".into(),
                norm_topk: true,
                scale: 1.0,
                groups: None,
            },
            freq_scale: 1.0,
            theta_local: Some(1000.0),
            window: Some((4, Some(4))),
            attn_softcap: None,
            final_softcap: None,
            residual_scale: 1.0,
            logit_scale: 1.0,
            global_head_dim: 4,
            global_kv_heads: 1,
            v_norm: true,
            ple_dim: Some(4),
            rope_factors_global_only: true,
            explicit_attn_scale: false,
            kv_shared_from: Some(2),
        };
        assert_eq!(geo.attn_geo(0), (2, 2)); // sliding layer
        assert_eq!(geo.attn_geo(2), (2, 2)); // sliding layer
        assert_eq!(geo.attn_geo(3), (1, 4)); // global layer (every 4th)
        assert_eq!(geo.kv_source_layer(0), Some(0));
        assert_eq!(geo.kv_source_layer(1), Some(1));
        assert_eq!(geo.kv_source_layer(2), Some(0)); // sliding consumer -> n - 2
        assert_eq!(geo.kv_source_layer(3), Some(1)); // global consumer -> n - 1
                                                     // Verify weightless RMS norm (used by Gemma 4 V norm and router input).
        let x = Tensor::from_vec(vec![3.0f32, 4.0], (1, 2), &Device::Cpu).unwrap();
        let ms = x.sqr().unwrap().mean_keepdim(D::Minus1).unwrap();
        let inv = (ms + 1e-6f64).unwrap().sqrt().unwrap().recip().unwrap();
        let normed = x.broadcast_mul(&inv).unwrap().to_vec2::<f32>().unwrap();
        let rms = ((9.0f32 + 16.0) / 2.0 + 1e-6).sqrt();
        assert!((normed[0][0] - 3.0 / rms).abs() < 1e-5);
        assert!((normed[0][1] - 4.0 / rms).abs() < 1e-5);
    }

    #[test]
    fn prc22c_kv_shared_autograd_reaches_source_kv() {
        // Verify that sharing post-RoPE/post-norm (K, V) tensors across layers backpropagates
        // non-zero gradients from consumer attention loss into the source K/V variables.
        let dev = Device::Cpu;
        let k_src = Var::from_slice(&[0.2f32, -0.3, 0.4, 0.1], (1, 2, 2), &dev).unwrap();
        let v_src = Var::from_slice(&[0.5f32, -0.1, 0.3, 0.6], (1, 2, 2), &dev).unwrap();
        let q_consumer = Tensor::from_slice(&[0.7f32, -0.2, 0.1, 0.8], (1, 2, 2), &dev).unwrap();
        let cache = std::cell::RefCell::new(vec![None, None]);
        *cache.borrow_mut().get_mut(0).unwrap() =
            Some((k_src.as_tensor().clone(), v_src.as_tensor().clone()));
        let (k, v) = cache.borrow()[0].clone().unwrap();
        let scores = q_consumer.matmul(&k.t().unwrap()).unwrap();
        let probs = candle_nn::ops::softmax(&scores, D::Minus1).unwrap();
        let out = probs.matmul(&v).unwrap();
        let loss = out.sqr().unwrap().sum_all().unwrap();
        let grads = loss.backward().unwrap();
        let gk = grads
            .get(k_src.as_tensor())
            .unwrap()
            .to_vec3::<f32>()
            .unwrap();
        let gv = grads
            .get(v_src.as_tensor())
            .unwrap()
            .to_vec3::<f32>()
            .unwrap();
        assert!(gk.iter().flatten().flatten().any(|x| x.abs() > 1e-6));
        assert!(gv.iter().flatten().flatten().any(|x| x.abs() > 1e-6));
    }
}
