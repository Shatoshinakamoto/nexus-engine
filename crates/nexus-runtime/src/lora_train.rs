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
//! (NeoX or interleaved), causal attention with GQA, tied or separate LM head. Sliding windows, soft-caps, logit or
//! residual scales, post-norms, MoE, SSM and partial / scaled RoPE are refused by name (CWE-754): computing a
//! different model and training against it would silently corrupt the adapter.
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

use crate::engine::NexusEngine;
use crate::error::{Result, RuntimeError};
use crate::native_io::Dt;
use crate::nxu::AdapterTensor;
use candle_core::{CpuStorage, CustomOp1, DType, Device, Layout, Shape, Tensor, Var, D};
use candle_nn::optim::{AdamW, Optimizer, ParamsAdamW};
use nexus_ollama::LayerKind;
use std::collections::BTreeMap;

/// Longest training sequence (prompt + answer) accepted, in tokens. Attention memory grows with its square.
pub const MAX_TRAIN_SEQ: usize = 1024;
/// Largest LoRA rank accepted; equals the `.nxu` format's limit.
pub const MAX_LORA_RANK: usize = 64;
/// Most optimiser steps one call may run.
pub const MAX_TRAIN_STEPS: usize = 100_000;

/// The projections an adapter may target, by layer role. Embeddings, norms and the LM head are never trained
/// (the `.nxu` verifier refuses them too).
pub const LORA_ROLES: [&str; 7] = ["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"];

/// Layer roles the trainer knows how to compute. A layer with any other tensor is refused (CWE-754).
const KNOWN_ROLES: [&str; 14] = [
    "attn_norm", "q_proj", "k_proj", "v_proj", "o_proj", "q_bias", "k_bias", "v_bias", "q_norm", "k_norm",
    "ffn_norm", "gate_proj", "up_proj", "down_proj",
];

/// Families whose dense layers this trainer computes exactly.
pub const TRAINABLE_FAMILIES: [&str; 5] = ["llama", "mistral", "qwen2", "qwen3", "granite"];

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
            return Err(RuntimeError::InvalidInput(format!("LoRA rank must be 1..={MAX_LORA_RANK}")));
        }
        if !(self.alpha.is_finite() && self.alpha > 0.0 && self.alpha <= 1024.0) {
            return Err(RuntimeError::InvalidInput("LoRA alpha must be in (0, 1024]".into()));
        }
        if !(self.lr.is_finite() && self.lr > 0.0 && self.lr <= 1.0) {
            return Err(RuntimeError::InvalidInput("learning rate must be in (0, 1]".into()));
        }
        if !(self.weight_decay.is_finite() && (0.0..=1.0).contains(&self.weight_decay)) {
            return Err(RuntimeError::InvalidInput("weight decay must be in [0, 1]".into()));
        }
        if self.roles.is_empty() || self.roles.iter().any(|r| !LORA_ROLES.contains(&r.as_str())) {
            return Err(RuntimeError::InvalidInput(format!(
                "LoRA roles must be a non-empty subset of {}",
                LORA_ROLES.join(", ")
            )));
        }
        if !matches!(self.dtype, DType::F32 | DType::F64) {
            return Err(RuntimeError::InvalidInput("training precision must be f32 or f64".into()));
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
}

impl TrainExample {
    /// A prompt followed by an answer: the loss covers the answer tokens only.
    pub fn prompt_answer(prompt: &[u32], answer: &[u32]) -> Self {
        let mut ids = prompt.to_vec();
        ids.extend_from_slice(answer);
        let mut target = vec![false; prompt.len()];
        target.extend(std::iter::repeat_n(true, answer.len()));
        Self { ids, target }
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

    fn cpu_fwd(&self, storage: &CpuStorage, layout: &Layout) -> candle_core::Result<(CpuStorage, Shape)> {
        let (m, k) = layout.shape().dims2()?;
        let (out, inp) = self.w.dims2()?;
        if k != inp {
            candle_core::bail!("frozen linear input width {k} does not match weight width {inp}");
        }
        let (start, end) = layout
            .contiguous_offsets()
            .ok_or_else(|| candle_core::Error::Msg("frozen linear needs a contiguous input".into()))?;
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

    fn bwd(&self, _arg: &Tensor, _res: &Tensor, grad_res: &Tensor) -> candle_core::Result<Option<Tensor>> {
        Ok(Some(grad_res.contiguous()?.matmul(&self.w)?))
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
    /// role -> (tensor name, `[out, in]` weight)
    proj: BTreeMap<&'static str, (String, FrozenLinear)>,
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
}

/// Bytes of f32 a fully resident base would take (all tensors the trainer dequantises).
pub fn resident_bytes_estimate(engine: &NexusEngine) -> u64 {
    engine
        .manifest()
        .tensors
        .iter()
        .map(|e| e.shape.iter().product::<usize>() as u64 * 4)
        .sum()
}

/// Bytes of f32 for the largest single layer plus the LM head: the base memory of a slice-swept step.
pub fn swept_bytes_estimate(engine: &NexusEngine) -> u64 {
    let m = engine.manifest();
    let size = |name: &str| {
        engine.file().tensor_entry(name).map(|e| e.shape.iter().product::<usize>() as u64 * 4).unwrap_or(0)
    };
    let layer = m.layers.iter().map(|l| l.tensors.values().map(|n| size(n)).sum::<u64>()).max().unwrap_or(0);
    let head = if engine.file().tensor_entry("output.weight").is_some() && !m.architecture.tie_word_embeddings {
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
}

/// Why a model cannot be trained here, or `Ok` when it can (checked before any weight is read).
pub fn check_trainable(engine: &NexusEngine) -> Result<()> {
    let m = engine.manifest();
    let a = &m.architecture;
    let v = &a.variant;
    let refuse = |what: &str| -> Result<()> {
        Err(RuntimeError::InvalidInput(format!("native LoRA training does not support {what} yet")))
    };
    if !TRAINABLE_FAMILIES.contains(&a.family.as_str()) {
        return refuse("this model family");
    }
    if v.embedding.is_some() {
        return refuse("embedding models");
    }
    if v.sliding_window.is_some() || v.rope_theta_local.is_some() {
        return refuse("sliding-window attention");
    }
    if v.attn_softcap.is_some() || v.final_softcap.is_some() {
        return refuse("soft-capped attention or logits");
    }
    if v.embed_scale.is_some() || v.residual_scale.is_some() || v.logit_scale.is_some() {
        return refuse("scaled embeddings, residuals or logits");
    }
    if v.rope_dim.is_some_and(|d| d != a.head_dim)
        || v.rope_freq_scale.is_some_and(|s| s != 1.0)
        || v.rope_attn_factor.is_some_and(|s| s != 1.0)
        || v.rope_yarn_factor.is_some()
        || v.no_rope
    {
        return refuse("partial, scaled or YaRN RoPE");
    }
    if v.global_head_dim.is_some() || v.global_kv_heads.is_some() || v.v_norm {
        return refuse("per-layer head geometry");
    }
    if v.ffn_activation.as_deref().is_some_and(|f| f != "silu" && f != "gelu_tanh") {
        return refuse("this MLP activation");
    }
    if m.layers.is_empty() {
        return Err(RuntimeError::Format("model has no layers".into()));
    }
    for layer in &m.layers {
        if layer.kind != LayerKind::AttentionMlp {
            return refuse("mixture-of-experts or state-space layers");
        }
        if let Some(role) = layer.tensors.keys().find(|r| !KNOWN_ROLES.contains(&r.as_str())) {
            // SECURITY: an unknown tensor would be silently skipped and the trained model would differ (CWE-754).
            return Err(RuntimeError::InvalidInput(format!(
                "native LoRA training does not support layer tensor role '{role}' yet"
            )));
        }
    }
    let file = engine.file();
    if file.tensor_entry("rope_factors_long.weight").is_some() || file.tensor_entry("rope_factors_short.weight").is_some()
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
        let geo = Geometry {
            hidden: a.hidden_size,
            n_q: a.num_attention_heads,
            n_kv: a.num_kv_heads,
            head_dim: a.head_dim,
            vocab: a.vocab_size,
            eps: a.rms_norm_eps as f64,
            theta: a.rope_theta as f64,
            interleaved: a.rope_interleaved,
            attn_scale: a.variant.attn_scale.map(|s| s as f64).unwrap_or(1.0 / (a.head_dim as f64).sqrt()),
            gelu: a.variant.ffn_activation.as_deref() == Some("gelu_tanh"),
        };
        if geo.n_q == 0
            || geo.n_kv == 0
            || !geo.n_q.is_multiple_of(geo.n_kv)
            || !geo.head_dim.is_multiple_of(2)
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
                if f.len() != geo.head_dim / 2 || f.iter().any(|v| !v.is_finite() || *v <= 0.0) {
                    return Err(RuntimeError::Format("invalid rope_freqs.weight tensor".into()));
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
                let name = layer.tensors.get(r.as_str()).ok_or_else(|| {
                    RuntimeError::Format(format!("layer {} has no '{r}' tensor", layer.index))
                })?;
                let entry = file
                    .tensor_entry(name)
                    .ok_or_else(|| RuntimeError::Format(format!("missing tensor '{name}'")))?;
                let [out, inp] = entry.shape[..] else {
                    return Err(RuntimeError::Format(format!("tensor '{name}' is not 2-D")));
                };
                let bound = 1.0 / (inp as f64).sqrt();
                let av: Vec<f64> = (0..cfg.rank * inp).map(|_| (rng.next_f64() * 2.0 - 1.0) * bound).collect();
                let at = Tensor::from_vec(av, (cfg.rank, inp), &dev).and_then(|t| t.to_dtype(dt)).map_err(ce)?;
                let bt = Tensor::zeros((out, cfg.rank), dt, &dev).map_err(ce)?;
                let pair = LoraPair { a: Var::from_tensor(&at).map_err(ce)?, b: Var::from_tensor(&bt).map_err(ce)? };
                vars.push(pair.a.clone());
                vars.push(pair.b.clone());
                lora.insert(name.clone(), pair);
            }
        }
        let opt = AdamW::new(
            vars,
            ParamsAdamW { lr: cfg.lr, weight_decay: cfg.weight_decay, ..Default::default() },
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

    /// Reads and checks one layer's frozen weights from the `.nexus` file.
    fn load_layer(&self, index: usize) -> Result<LayerWeights> {
        let m = self.engine.manifest();
        let layer = m.layers.get(index).ok_or_else(|| RuntimeError::InvalidInput("layer index out of range".into()))?;
        let g = &self.geo;
        let dt = self.cfg.dtype;
        let file = self.engine.file();
        let role = |r: &str| layer.tensors.get(r).cloned();
        let need =
            |r: &str| role(r).ok_or_else(|| RuntimeError::Format(format!("layer {} has no '{r}' tensor", layer.index)));
        let inter = file.tensor_entry(&need("gate_proj")?).and_then(|e| e.shape.first().copied()).unwrap_or(0);
        if inter == 0 {
            return Err(RuntimeError::Format("invalid MLP width".into()));
        }
        let (q_dim, kv_dim, h) = (g.n_q * g.head_dim, g.n_kv * g.head_dim, g.hidden);
        let mut proj = BTreeMap::new();
        for (r, shape) in [
            ("q_proj", [q_dim, h]),
            ("k_proj", [kv_dim, h]),
            ("v_proj", [kv_dim, h]),
            ("o_proj", [h, q_dim]),
            ("gate_proj", [inter, h]),
            ("up_proj", [inter, h]),
            ("down_proj", [h, inter]),
        ] {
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
        Ok(LayerWeights {
            attn_norm: load_tensor(self.engine, dt, &need("attn_norm")?, &[h])?,
            ffn_norm: load_tensor(self.engine, dt, &need("ffn_norm")?, &[h])?,
            q_norm: opt_vec("q_norm", g.head_dim)?,
            k_norm: opt_vec("k_norm", g.head_dim)?,
            q_bias: opt_vec("q_bias", q_dim)?,
            k_bias: opt_vec("k_bias", kv_dim)?,
            v_bias: opt_vec("v_bias", kv_dim)?,
            proj,
        })
    }

    fn load_head(&self) -> Result<FrozenLinear> {
        Ok(FrozenLinear { w: load_tensor(self.engine, self.cfg.dtype, self.head_name, &[self.geo.vocab, self.geo.hidden])? })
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
        self.lora.values().map(|p| p.a.elem_count() + p.b.elem_count()).sum()
    }

    fn rmsnorm(&self, x: &Tensor, w: &Tensor) -> Result<Tensor> {
        let ms = x.sqr().and_then(|s| s.mean_keepdim(D::Minus1)).map_err(ce)?;
        let inv = (ms + self.geo.eps).and_then(|t| t.sqrt()).and_then(|t| t.recip()).map_err(ce)?;
        x.broadcast_mul(&inv).and_then(|t| t.broadcast_mul(w)).map_err(ce)
    }

    /// `x Wᵀ (+ scale · x Aᵀ Bᵀ)` for one projection of one layer.
    fn proj(&self, layer: &LayerWeights, role: &str, x: &Tensor) -> Result<Tensor> {
        let (name, lin) = layer
            .proj
            .get(role)
            .ok_or_else(|| RuntimeError::Format(format!("layer has no '{role}' projection")))?;
        let base = x.contiguous().and_then(|x| x.apply_op1(lin.clone())).map_err(ce)?;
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

    /// cos / sin tables `[T, head_dim/2]` for positions `0..t`, in the llama.cpp / Hugging Face definition.
    fn rope_tables(&self, t: usize) -> Result<(Tensor, Tensor)> {
        let half = self.geo.head_dim / 2;
        let mut cos = Vec::with_capacity(t * half);
        let mut sin = Vec::with_capacity(t * half);
        for pos in 0..t {
            for i in 0..half {
                let freq = self.geo.theta.powf(-((2 * i) as f64) / self.geo.head_dim as f64);
                let div = self.rope_factors.as_ref().map_or(1.0, |f| f[i]);
                let (s, c) = (pos as f64 * freq / div).sin_cos();
                cos.push(c);
                sin.push(s);
            }
        }
        let dt = self.cfg.dtype;
        let mk = |v: Vec<f64>| Tensor::from_vec(v, (t, half), &Device::Cpu).and_then(|x| x.to_dtype(dt)).map_err(ce);
        Ok((mk(cos)?, mk(sin)?))
    }

    /// Applies RoPE to `x` shaped `[heads, T, head_dim]`.
    fn rope(&self, x: &Tensor, cos: &Tensor, sin: &Tensor) -> Result<Tensor> {
        let half = self.geo.head_dim / 2;
        let (h, t, _) = x.dims3().map_err(ce)?;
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

    fn seq_ctx(&self, t: usize) -> Result<SeqCtx> {
        if t == 0 || t > MAX_TRAIN_SEQ {
            return Err(RuntimeError::InvalidInput(format!("training sequences must hold 1..={MAX_TRAIN_SEQ} tokens")));
        }
        let (cos, sin) = self.rope_tables(t)?;
        // Causal mask: 0 on and below the diagonal, a large negative number above (no -inf, so no NaN gradients).
        let mut mask = vec![0f64; t * t];
        for i in 0..t {
            for j in i + 1..t {
                mask[i * t + j] = -1e9;
            }
        }
        let mask = Tensor::from_vec(mask, (t, t), &Device::Cpu).and_then(|m| m.to_dtype(self.cfg.dtype)).map_err(ce)?;
        Ok(SeqCtx { t, cos, sin, mask })
    }

    /// Frozen input embeddings `[T, hidden]`, looked up outside the graph (no gradient for the table, CWE-400).
    fn embed(&self, ids: &[u32]) -> Result<Tensor> {
        let mut emb = Vec::with_capacity(ids.len() * self.geo.hidden);
        for &id in ids {
            // SECURITY: token_embedding bounds-checks the id against the vocabulary (CWE-125).
            emb.extend(self.engine.token_embedding(id)?);
        }
        Tensor::from_vec(emb, (ids.len(), self.geo.hidden), &Device::Cpu)
            .and_then(|x| x.to_dtype(self.cfg.dtype))
            .map_err(ce)
    }

    /// One transformer layer (attention + MLP, both residual) on `x` `[T, hidden]`.
    fn layer_forward(&self, lw: &LayerWeights, x: &Tensor, ctx: &SeqCtx) -> Result<Tensor> {
        let g = &self.geo;
        let t = ctx.t;
        let groups = g.n_q / g.n_kv;
        let n = self.rmsnorm(x, &lw.attn_norm)?;
        let add_bias = |y: Tensor, b: &Option<Tensor>| -> Result<Tensor> {
            match b {
                Some(b) => y.broadcast_add(b).map_err(ce),
                None => Ok(y),
            }
        };
        let q = add_bias(self.proj(lw, "q_proj", &n)?, &lw.q_bias)?;
        let k = add_bias(self.proj(lw, "k_proj", &n)?, &lw.k_bias)?;
        let v = add_bias(self.proj(lw, "v_proj", &n)?, &lw.v_bias)?;
        let heads = |y: Tensor, nh: usize| -> Result<Tensor> {
            y.reshape((t, nh, g.head_dim)).and_then(|y| y.transpose(0, 1)).and_then(|y| y.contiguous()).map_err(ce)
        };
        let mut q = heads(q, g.n_q)?;
        let mut k = heads(k, g.n_kv)?;
        let v = heads(v, g.n_kv)?;
        if let Some(w) = &lw.q_norm {
            q = self.head_norm(&q, w)?;
        }
        if let Some(w) = &lw.k_norm {
            k = self.head_norm(&k, w)?;
        }
        let q = self.rope(&q, &ctx.cos, &ctx.sin)?;
        let k = self.rope(&k, &ctx.cos, &ctx.sin)?;
        // GQA: query head h reads KV head h / groups.
        let expand = |y: Tensor| -> Result<Tensor> {
            if groups == 1 {
                return Ok(y);
            }
            y.unsqueeze(1)
                .and_then(|y| y.expand((g.n_kv, groups, t, g.head_dim)))
                .and_then(|y| y.reshape((g.n_q, t, g.head_dim)))
                .map_err(ce)
        };
        let k = expand(k)?;
        let v = expand(v)?;
        let att = q
            .matmul(&k.t().map_err(ce)?)
            .and_then(|s| s * g.attn_scale)
            .and_then(|s| s.broadcast_add(&ctx.mask))
            .and_then(|s| candle_nn::ops::softmax(&s, D::Minus1))
            .and_then(|p| p.matmul(&v))
            .and_then(|o| o.transpose(0, 1))
            .and_then(|o| o.reshape((t, g.n_q * g.head_dim)))
            .map_err(ce)?;
        let o = self.proj(lw, "o_proj", &att)?;
        let x = (x + o).map_err(ce)?;
        let n = self.rmsnorm(&x, &lw.ffn_norm)?;
        let gate = self.proj(lw, "gate_proj", &n)?;
        let up = self.proj(lw, "up_proj", &n)?;
        let act = if g.gelu {
            gate.gelu().map_err(ce)?
        } else {
            // silu(x) = x / (1 + e^-x), written with differentiable primitives.
            gate.neg().and_then(|z| z.exp()).and_then(|z| z + 1.0).and_then(|z| &gate / &z).map_err(ce)?
        };
        let down = self.proj(lw, "down_proj", &(act * up).map_err(ce)?)?;
        (x + down).map_err(ce)
    }

    /// Final norm and LM head: `[T, hidden]` -> logits `[T, vocab]`.
    fn head_logits(&self, x: &Tensor, head: &FrozenLinear) -> Result<Tensor> {
        let n = self.rmsnorm(x, &self.out_norm)?;
        n.contiguous().and_then(|n| n.apply_op1(head.clone())).map_err(ce)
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
        let ctx = self.seq_ctx(ids.len())?;
        let mut x = self.embed(ids)?;
        for i in 0..self.engine.manifest().layers.len() {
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
        let rows: Vec<u32> = (0..ex.ids.len() - 1).filter(|&p| ex.target[p + 1]).map(|p| p as u32).collect();
        if rows.is_empty() {
            return Err(RuntimeError::InvalidInput("a training example has no target tokens".into()));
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
        let logits = self.logits(&ex.ids)?;
        Self::loss_from_logits(&logits, &rows, &labels)
    }

    /// Loss without training (for held-out evaluation).
    pub fn eval_loss(&self, ex: &TrainExample) -> Result<f64> {
        let (rows, labels) = Self::targets_of(ex)?;
        let logits = self.logits(&ex.ids)?;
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
            ctxs.push(self.seq_ctx(ex.ids.len())?);
            ckpts.push(vec![self.embed(&ex.ids)?]);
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
                    return Err(RuntimeError::Format("training loss is not finite; step refused".into()));
                }
                total += value * weight;
                let grads = (loss * weight).and_then(|l| l.backward()).map_err(ce)?;
                gs.push(
                    grads
                        .get(top.as_tensor())
                        .cloned()
                        .ok_or_else(|| RuntimeError::Format("no gradient reached the last layer".into()))?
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
                    let lg = out.mul(g).and_then(|p| p.sum_all()).and_then(|s| s.backward()).map_err(ce)?;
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
                        .ok_or_else(|| RuntimeError::Format("no gradient reached a layer input".into()))?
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
            ctxs.push(self.seq_ctx(ex.ids.len())?);
            xs.push(self.embed(&ex.ids)?);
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
                .map(|(x, (rows, labels))| scalar(&Self::loss_from_logits(&self.head_logits(x, h)?, rows, labels)?))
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
                let loss = (total.ok_or_else(|| RuntimeError::InvalidInput("empty training batch".into()))? * w)
                    .map_err(ce)?;
                let value = scalar(&loss)?;
                // SECURITY: a non-finite loss would write NaN into every adapter weight (CWE-754).
                if !value.is_finite() {
                    return Err(RuntimeError::Format("training loss is not finite; step refused".into()));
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

    /// Gradient of the loss of `ex` with respect to one adapter matrix (`b == true` for B), as f64 values, computed
    /// the way the trainer's mode computes it. Used by the gradient checks.
    pub fn adapter_gradient(&self, target: &str, b: bool, ex: &TrainExample) -> Result<Vec<f64>> {
        let p = self.lora.get(target).ok_or_else(|| RuntimeError::InvalidInput("unknown adapter target".into()))?;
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
        let p = self.lora.get(target).ok_or_else(|| RuntimeError::InvalidInput("unknown adapter target".into()))?;
        let var = if b { &p.b } else { &p.a };
        let mut vals = to_f64(var.as_tensor())?;
        let slot = vals.get_mut(index).ok_or_else(|| RuntimeError::InvalidInput("index out of range".into()))?;
        *slot += delta;
        let t = Tensor::from_vec(vals, var.shape(), &Device::Cpu)
            .and_then(|t| t.to_dtype(self.cfg.dtype))
            .map_err(ce)?;
        var.set(&t).map_err(ce)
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
                let vals: Vec<f32> = to_f64(var.as_tensor())?.into_iter().map(|v| v as f32).collect();
                // SECURITY: a value that does not fit the export type would become infinity (CWE-681, CWE-754).
                if dt == Dt::F16 && vals.iter().any(|v| v.abs() > 65504.0) {
                    return Err(RuntimeError::InvalidInput("adapter values exceed the F16 range; export as BF16".into()));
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
            let next = last.argmax(0).and_then(|i| i.to_scalar::<u32>()).map_err(ce)?;
            if Some(next) == eos {
                break;
            }
            ids.push(next);
            out.push(next);
        }
        Ok(out)
    }
}

/// Reads a base tensor, checks its shape against `shape` and that every value is finite, and converts it to `dt`.
///
/// # Security
/// Shape and finiteness are checked before the tensor is used (CWE-20, CWE-125, CWE-754).
fn load_tensor(engine: &NexusEngine, dt: DType, name: &str, shape: &[usize]) -> Result<Tensor> {
    let file = engine.file();
    let entry = file.tensor_entry(name).ok_or_else(|| RuntimeError::Format(format!("missing tensor '{name}'")))?;
    if entry.shape != shape {
        return Err(RuntimeError::Format(format!("tensor '{name}' has shape {:?}, expected {shape:?}", entry.shape)));
    }
    let v = file.read_tensor_f32_entry(entry)?;
    if v.iter().any(|x| !x.is_finite()) {
        return Err(RuntimeError::Format(format!("tensor '{name}' holds non-finite values")));
    }
    Tensor::from_vec(v, shape, &Device::Cpu).and_then(|t| t.to_dtype(dt)).map_err(ce)
}

fn scalar(t: &Tensor) -> Result<f64> {
    t.to_dtype(DType::F64).and_then(|t| t.to_scalar::<f64>()).map_err(ce)
}

fn to_f64(t: &Tensor) -> Result<Vec<f64>> {
    t.to_dtype(DType::F64).and_then(|t| t.flatten_all()).and_then(|t| t.to_vec1::<f64>()).map_err(ce)
}

/// Largest training-data file accepted (16 MiB).
pub const MAX_DATA_BYTES: u64 = 16 * 1024 * 1024;
/// Most examples one data file may hold.
pub const MAX_DATA_ROWS: usize = 10_000;
/// Longest prompt or answer text accepted (8 KiB each).
pub const MAX_FIELD_BYTES: usize = 8 * 1024;

/// One JSONL row: `{"prompt": "...", "answer": "..."}` (no other fields).
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    prompt: String,
    answer: String,
}

/// Turns one prompt / answer pair into a chat-formatted example: the prompt as a user message in the model's chat
/// template, the answer followed by the model's end token as the target.
pub fn chat_example(engine: &NexusEngine, prompt: &str, answer: &str) -> Result<TrainExample> {
    if prompt.len() > MAX_FIELD_BYTES || answer.len() > MAX_FIELD_BYTES || answer.trim().is_empty() {
        return Err(RuntimeError::InvalidInput(format!(
            "each prompt and answer must be 1..={MAX_FIELD_BYTES} bytes"
        )));
    }
    let msgs = [crate::tokenizer::ChatMessageInput { role: "user".into(), content: prompt.to_string() }];
    let p = engine.chat_prompt_token_ids(&msgs)?;
    let mut a = engine.tokenizer().encode(answer, false);
    if let Some(eos) = engine.tokenizer().eos_token_id() {
        a.push(eos);
    }
    if p.len() + a.len() > MAX_TRAIN_SEQ {
        return Err(RuntimeError::InvalidInput(format!("an example is longer than {MAX_TRAIN_SEQ} tokens")));
    }
    Ok(TrainExample::prompt_answer(&p, &a))
}

/// Reads a JSONL training file of `{"prompt", "answer"}` rows into chat examples.
///
/// # Security
/// Size-capped before reading, symlinks refused, at most [`MAX_DATA_ROWS`] rows, exact field set per row
/// (CWE-400, CWE-59, CWE-20). Parse errors name the line number only, never its content (CWE-209).
pub fn load_jsonl_examples(engine: &NexusEngine, path: &std::path::Path) -> Result<Vec<TrainExample>> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Err(RuntimeError::InvalidInput("training data must be a regular file".into()));
    }
    if meta.len() > MAX_DATA_BYTES {
        return Err(RuntimeError::Security("training data file is larger than 16 MiB".into()));
    }
    let text = std::fs::read_to_string(path)?;
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        if out.len() >= MAX_DATA_ROWS {
            return Err(RuntimeError::Security(format!("training data holds more than {MAX_DATA_ROWS} rows")));
        }
        let row: Row = serde_json::from_str(line)
            .map_err(|_| RuntimeError::InvalidInput(format!("training data line {} is not a prompt/answer row", i + 1)))?;
        out.push(chat_example(engine, &row.prompt, &row.answer)?);
    }
    if out.is_empty() {
        return Err(RuntimeError::InvalidInput("training data holds no rows".into()));
    }
    Ok(out)
}
