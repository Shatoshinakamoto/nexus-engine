// =============================================================================
// File: crates/nexus-runtime/src/image_diffusion_sd.rs
// Purpose: NRT-7 multi-step text-to-image, native on candle: the Stable
//          Diffusion 2 family (SD 2.1-base, 512 x 512) with real schedulers
//          (DDIM, UniPC), classifier-free guidance with a negative prompt, and
//          a per-step hook. `image_diffusion_candle.rs` runs SD-Turbo (one to
//          eight steps, no guidance); this file runs the ordinary 20-50 step
//          models that the NNS-7 step cache and the OGEC samplers build on.
// Inputs:  a diffusers-layout model folder on the person's disk (text_encoder,
//          tokenizer, unet, vae, scheduler; full- or half-precision
//          safetensors), and a request (prompt, negative prompt, size, steps,
//          guidance, scheduler, seed). The prompt and numbers are untrusted.
// Outputs: RGB8 pixels (`width * height * 3`).
// Trust boundary: the request comes from a client; the weights from disk.
// Security controls:
//   - CWE-502 / CWE-119: weights are safetensors read into memory with size
//     caps and loaded with `VarBuilder::from_buffered_safetensors` (no pickle,
//     no memory-mapped loader, no `unsafe`).
//   - CWE-400: file-size caps per component, side <= 768, steps <= 100,
//     guidance <= 20, prompt cut to the 77-token CLIP window.
//   - CWE-20: every number is range-checked before a tensor is built; the
//     scheduler and prediction type come from an allow-list (unknown values in
//     `scheduler_config.json` are refused, fail closed, CWE-754).
//   - Determinism: the starting noise comes from the seeded generator shared
//     with the SD-Turbo backend; DDIM runs with eta = 0 and UniPC has no noise,
//     so the same request gives the same picture (no thread RNG is used).
//   - The prompt is never logged (CWE-532). Offline; no network.
//   - NXDB-41: a component may also be an NXDB safetensors partition
//     (`<name>.nxdbp`, made by `nxdb safetensors import`). It is rebuilt in
//     memory with every chunk hash-checked and the whole file checked against
//     the source SHA-256 recorded at import (NIST SI-7, fail closed), so the
//     bytes, the model hash and the pixels equal the safetensors load.
// Dependencies: candle-core / candle-nn / candle-transformers 0.11.1 and
//   tokenizers (already pinned in the workspace; see docs/SECURITY-LOG.md).
// =============================================================================

use std::path::{Path, PathBuf};

use candle_core::{DType, Device, Module, Tensor};
use candle_nn::VarBuilder;
// CLIP comes from the vendored blocks so its GELU can be the exact one the model was trained with (QA-05).
use crate::sd_blocks::clip;
use candle_transformers::models::stable_diffusion::{
    ddim::DDIMSchedulerConfig, schedulers::PredictionType, schedulers::SchedulerConfig,
    schedulers::TimestepSpacing, uni_pc::UniPCSchedulerConfig, vae,
};
use tokenizers::Tokenizer;

use crate::image_diffusion_candle::{
    build_tokenizer, e2s, read_capped, unet_config, vae_config, Rng, CLIP_LEN, MAX_SIDE,
    MAX_TEXT_ENCODER_BYTES, MAX_UNET_BYTES, MAX_VAE_BYTES, MIN_SIDE, VAE_SCALE,
};

/// Most denoising steps accepted (CWE-400).
pub const MAX_SD_STEPS: u32 = 100;
/// Largest classifier-free guidance scale accepted.
pub const MAX_GUIDANCE: f64 = 20.0;

/// The noise schedulers this backend runs (an allow-list; both are deterministic).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SdScheduler {
    /// DDIM with eta = 0 (Song et al. 2021), leading spacing as in the model's own config.
    Ddim,
    /// UniPC, second order, Karras sigmas (Zhao et al. 2023): good pictures in 15-25 steps.
    UniPc,
}

impl SdScheduler {
    /// Parses `ddim` or `unipc` (anything else is refused, CWE-20).
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "ddim" => Ok(Self::Ddim),
            "unipc" | "uni_pc" => Ok(Self::UniPc),
            _ => Err("scheduler-unknown".into()),
        }
    }
}

/// One text-to-image request.
#[derive(Debug, Clone)]
pub struct SdRequest<'a> {
    /// What to draw (untrusted; cut to the CLIP window).
    pub prompt: &'a str,
    /// What to steer away from; empty for the unconditional embedding.
    pub negative: &'a str,
    /// Picture size, multiples of 64 in 64..=768.
    pub width: u32,
    pub height: u32,
    /// Denoising steps, 1..=100.
    pub steps: u32,
    /// Classifier-free guidance scale, 1.0..=20.0 (1.0 runs the U-Net once per step, without guidance).
    pub guidance: f64,
    pub scheduler: SdScheduler,
    /// Seed of the starting noise (not a secret).
    pub seed: u64,
}

/// A per-step hook: after the (guided) noise prediction of step `i`, gets `(i, t, latents, eps)` and may return a
/// replacement `eps` of the same shape. The NNS-7 step cache and the OGEC samplers use it. `None` changes nothing.
pub type StepHook<'h> =
    &'h mut dyn FnMut(usize, usize, &Tensor, &Tensor) -> Result<Option<Tensor>, String>;

/// A pre-step decision (NNS-7 step cache): called with `(i, t)` BEFORE the U-Net of step `i`. Returning `true` skips
/// the U-Net and reuses the previous step's guided noise prediction, which then goes through the [`StepHook`] as
/// usual. Skipping step 0 is refused (`step-skip-without-previous`): there is nothing to reuse.
pub type SkipHook<'h> = &'h mut dyn FnMut(usize, usize) -> bool;

/// NNS-7 part 2: what one step does (from a [`PlanHook`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepPlan {
    /// Run the whole U-Net.
    Full,
    /// DeepCache: run only the outer `depth` U-Net blocks and reuse the deeper features of the last full step.
    Shallow(usize),
    /// Reuse the previous guided prediction (no U-Net pass).
    Reuse,
}

/// Pre-step decision with three outcomes (NNS-7): `(step index, timestep) -> plan`.
pub type PlanHook<'h> = &'h mut dyn FnMut(usize, usize) -> StepPlan;

/// Result of [`SdPipeline::generate_with_hooks`]: the RGB8 pixels and how many U-Net passes were skipped.
#[derive(Debug, Clone)]
pub struct SdOutput {
    pub pixels: Vec<u8>,
    pub skipped_steps: usize,
}

/// The loaded SD 2 pipeline.
pub struct SdPipeline {
    tokenizer: Tokenizer,
    bos: u32,
    eos: u32,
    pad: u32,
    text_model: clip::ClipTextTransformer,
    /// NNS-7: candle's SD 2 U-Net reproduced with DeepCache support (same weights, same `forward`).
    unet: crate::unet_deepcache::DeepCacheUNet,
    vae: vae::AutoEncoderKL,
    device: Device,
    prediction: PredictionType,
    /// `steps_offset` of the model's scheduler config (1 for SD 2.1-base).
    steps_offset: usize,
    /// SHA-256 of the U-Net weight file (provenance for generated media).
    pub model_sha256: String,
    /// UNX-RUN-09 G4: [`crate::image_lora::cache_key`] of the merged adapters ("" for the plain base). The engine
    /// slot reloads when a request names a different adapter set.
    pub adapter_key: String,
    /// UNX-RUN-09 G4: (name, SHA-256 of the file, weight) of each merged adapter, in merge order (provenance).
    pub adapters: Vec<(String, String, f64)>,
}

/// `name.safetensors`, else `name.fp16.safetensors`, inside `dir/sub`.
fn weight_file(dir: &Path, sub: &str, name: &str) -> Option<PathBuf> {
    [
        format!("{name}.safetensors"),
        format!("{name}.fp16.safetensors"),
        // NXDB-41: the same file imported into an NXDB partition (used only when no safetensors file is there).
        format!("{name}.nxdbp"),
        format!("{name}.fp16.nxdbp"),
    ]
    .into_iter()
    .map(|f| dir.join(sub).join(f))
    .find(|p| p.is_file())
}

/// Reads a small JSON config (<= 64 KiB).
fn read_json(path: &Path) -> Result<serde_json::Value, String> {
    let b = read_capped(path, 64 * 1024)?;
    serde_json::from_slice(&b).map_err(|_| "config-invalid".to_string())
}

/// True when `dir` holds an SD 2 family diffusers folder this backend runs: the files are there, the U-Net is the
/// 1024-wide cross-attention model, and the scheduler is NOT trailing-spaced (that is SD-Turbo, which
/// `image_diffusion_candle.rs` runs with its own one-to-eight-step sampler).
pub fn is_sd2_multistep_folder(dir: &Path) -> bool {
    let files_ok = weight_file(dir, "text_encoder", "model").is_some()
        && weight_file(dir, "unet", "diffusion_pytorch_model").is_some()
        && weight_file(dir, "vae", "diffusion_pytorch_model").is_some()
        && [
            "tokenizer/vocab.json",
            "tokenizer/merges.txt",
            "unet/config.json",
            "scheduler/scheduler_config.json",
        ]
        .iter()
        .all(|f| dir.join(f).is_file());
    if !files_ok {
        return false;
    }
    let unet_ok = read_json(&dir.join("unet/config.json"))
        .map(|v| v["cross_attention_dim"].as_u64() == Some(1024))
        .unwrap_or(false);
    let sched = read_json(&dir.join("scheduler/scheduler_config.json")).unwrap_or_default();
    unet_ok && sched["timestep_spacing"].as_str() != Some("trailing")
}

/// `NEXUS_SD_GELU` value -> exact GELU? Only the literal `tanh` selects candle's approximation; anything else
/// (unset, empty, unknown) keeps the exact GELU that matches the reference engine.
fn exact_gelu_from_env(v: Option<&str>) -> bool {
    v.map(str::trim) != Some("tanh")
}

/// Reads a component's safetensors bytes (at most `cap`): the file itself, or, for a `.nxdbp` path, the source
/// rebuilt from an NXDB safetensors partition (NXDB-41).
///
/// Security: the partition header is re-validated, every chunk is hash-checked, the result must match the source
/// SHA-256 recorded at import, and the cap is checked before allocating (NIST SI-7, CWE-400). Errors are fixed
/// codes, never paths (CWE-209).
fn read_weights(path: &Path, cap: u64) -> Result<Vec<u8>, String> {
    if path.extension().and_then(|e| e.to_str()) == Some("nxdbp") {
        let limits = nexus_nxdb::safetensors::Limits::default();
        let mut part = nexus_nxdb::safetensors::StPartition::open(path, &limits)
            .map_err(|_| "nxdb-weights-invalid".to_string())?;
        return part
            .to_bytes(cap)
            .map_err(|_| "nxdb-weights-invalid".to_string());
    }
    read_capped(path, cap)
}

/// Loads a component's weights, half or full precision, as f32 (CPU arithmetic).
fn component(
    path: Option<PathBuf>,
    cap: u64,
    device: &Device,
    what: &str,
) -> Result<(VarBuilder<'static>, String), String> {
    let path = path.ok_or_else(|| format!("{what}-weights-missing"))?;
    let bytes = read_weights(&path, cap)?;
    let sha = crate::media_provenance::sha256_hex(&bytes);
    let vb = VarBuilder::from_buffered_safetensors(bytes, DType::F32, device)
        .map_err(|_| format!("{what}-weights-invalid"))?;
    Ok((vb, sha))
}

impl SdPipeline {
    /// Loads a folder accepted by [`is_sd2_multistep_folder`], one component after the other.
    ///
    /// # Errors
    /// A missing or oversized file, invalid weights, or a scheduler config outside the allow-list (fixed codes, no
    /// paths echoed).
    pub fn load(dir: &Path) -> Result<Self, String> {
        Self::load_with_adapters(dir, &[])
    }

    /// [`Self::load`] with LoRA adapters merged into the U-Net and text encoder weights (UNX-RUN-09 G4,
    /// `image_lora.rs`). With no adapters this is exactly `load`.
    ///
    /// # Errors
    /// As `load`, plus the named adapter refusals of `image_lora::merge_into` (an adapter whose layers the base
    /// does not have is refused, never half-applied).
    pub fn load_with_adapters(
        dir: &Path,
        adapters: &[crate::image_lora::Adapter],
    ) -> Result<Self, String> {
        if !is_sd2_multistep_folder(dir) {
            return Err("not-an-sd2-multistep-folder".into());
        }
        let sched = read_json(&dir.join("scheduler/scheduler_config.json"))?;
        // SECURITY: allow-list of prediction types (CWE-20, fail closed on anything else).
        let prediction = match sched["prediction_type"].as_str().unwrap_or("epsilon") {
            "epsilon" => PredictionType::Epsilon,
            "v_prediction" => PredictionType::VPrediction,
            _ => return Err("prediction-type-unsupported".into()),
        };
        let steps_offset = sched["steps_offset"].as_u64().unwrap_or(1).min(10) as usize;
        let device = Device::Cpu;
        let (tokenizer, bos, eos, pad) = build_tokenizer(dir)?;
        // SECURITY: adapter files are untrusted data: size-capped safetensors, shapes checked in merge_into (CWE-20).
        // SECURITY: the adapter count is capped before any file is read (CWE-400).
        if adapters.len() > crate::image_lora::MAX_ADAPTERS {
            return Err("adapters-cap-hit".into());
        }
        let adapter_key = crate::image_lora::cache_key(adapters);
        let mut adapter_digests = Vec::with_capacity(adapters.len());
        let mut loaded: Vec<(
            crate::image_lora::Adapter,
            std::collections::HashMap<String, Tensor>,
        )> = Vec::new();
        for a in adapters {
            let (t, sha) = crate::image_lora::read_tensors_sha(
                &a.path,
                crate::image_lora::MAX_ADAPTER_BYTES,
                &device,
            )
            .map_err(|_| format!("adapter-invalid:{}", a.name))?;
            // LTX-E15: known before the base model is read, so a refusal takes a moment instead of a full load.
            if let Some(what) = crate::image_lora::unsupported_layers(&t) {
                return Err(format!("adapter-layers-unsupported:{}:{what}", a.name));
            }
            if !crate::image_lora::has_lora_keys(&t) {
                return Err(format!("part-does-not-fit-base:{}", a.name));
            }
            adapter_digests.push((a.name.clone(), sha, a.weight));
            loaded.push((a.clone(), t));
        }
        let merged_component = |path: Option<PathBuf>,
                                cap: u64,
                                what: &str,
                                unet: bool|
         -> Result<(VarBuilder<'static>, String), String> {
            if loaded.is_empty() {
                return component(path, cap, &device, what);
            }
            let path = path.ok_or_else(|| format!("{what}-weights-missing"))?;
            let bytes = read_weights(&path, cap)?;
            let sha = crate::media_provenance::sha256_hex(&bytes);
            let mut map = crate::image_lora::tensors_from_bytes(&bytes, &device)
                .map_err(|_| format!("{what}-weights-invalid"))?;
            crate::image_lora::merge_into(&mut map, &loaded, unet)?;
            Ok((VarBuilder::from_tensors(map, DType::F32, &device), sha))
        };
        let (vb, _) = merged_component(
            weight_file(dir, "text_encoder", "model"),
            MAX_TEXT_ENCODER_BYTES,
            "text-encoder",
            false,
        )?;
        // QA-05: exact (erf) GELU by default, as transformers/diffusers run SD 2.1; candle's tanh approximation moved
        // pictures up to 120/255 per pixel. NEXUS_SD_GELU=tanh brings back the earlier pictures (allow-list: any
        // other value keeps the exact GELU).
        let exact_gelu = exact_gelu_from_env(std::env::var("NEXUS_SD_GELU").ok().as_deref());
        let clip_cfg = if exact_gelu {
            clip::Config::v2_1_exact()
        } else {
            clip::Config::v2_1()
        };
        let text_model = clip::ClipTextTransformer::new(vb, &clip_cfg).map_err(e2s)?;
        let (vb, model_sha256) = merged_component(
            weight_file(dir, "unet", "diffusion_pytorch_model"),
            MAX_UNET_BYTES,
            "unet",
            true,
        )?;
        let unet = crate::unet_deepcache::DeepCacheUNet::new_with_gelu(
            vb,
            4,
            4,
            unet_config(),
            exact_gelu,
        )
        .map_err(e2s)?;
        let (vb, _) = component(
            weight_file(dir, "vae", "diffusion_pytorch_model"),
            MAX_VAE_BYTES,
            &device,
            "vae",
        )?;
        let vae = vae::AutoEncoderKL::new(vb, 3, 3, vae_config()).map_err(e2s)?;
        Ok(Self {
            tokenizer,
            bos,
            eos,
            pad,
            text_model,
            unet,
            vae,
            device,
            prediction,
            steps_offset,
            model_sha256,
            adapter_key,
            adapters: adapter_digests,
        })
    }

    /// CLIP tokens: BOS, the text (cut to fit), EOS, padding to 77.
    fn tokens(&self, text: &str) -> Result<Vec<u32>, String> {
        let enc = self
            .tokenizer
            .encode(text, false)
            .map_err(|_| "tokenize-failed".to_string())?;
        let mut ids = vec![self.bos];
        ids.extend(enc.get_ids().iter().copied().take(CLIP_LEN - 2));
        ids.push(self.eos);
        ids.resize(CLIP_LEN, self.pad);
        Ok(ids)
    }

    fn embed(&self, text: &str) -> Result<Tensor, String> {
        let ids = self.tokens(text)?;
        let t = Tensor::new(ids.as_slice(), &self.device)
            .and_then(|t| t.unsqueeze(0))
            .map_err(e2s)?;
        self.text_model.forward(&t).map_err(e2s)
    }

    // ---- UNX-RUN-10 (2026-12-08): narrow accessors for `video_zero.rs` (same weights, same calls) ----

    pub(crate) fn device(&self) -> &Device {
        &self.device
    }
    pub(crate) fn prediction(
        &self,
    ) -> candle_transformers::models::stable_diffusion::schedulers::PredictionType {
        self.prediction
    }
    pub(crate) fn steps_offset(&self) -> usize {
        self.steps_offset
    }
    /// CLIP embedding of a text (cut to the 77-token window).
    pub(crate) fn embed_text(&self, text: &str) -> Result<Tensor, String> {
        self.embed(text)
    }
    /// One full U-Net pass.
    pub(crate) fn unet_forward(
        &self,
        input: &Tensor,
        t: f64,
        text: &Tensor,
    ) -> Result<Tensor, String> {
        self.unet
            .forward_pass(input, t, text, crate::unet_deepcache::UNetPass::Full, None)
            .map_err(e2s)
    }
    pub(crate) fn vae_decode(&self, lat: &Tensor) -> Result<Tensor, String> {
        self.vae.decode(lat).map_err(e2s)
    }
    /// A sample of the VAE posterior for an image in -1..1 (1, 3, H, W).
    pub(crate) fn vae_encode_sample(&self, img: &Tensor) -> Result<Tensor, String> {
        self.vae.encode(img).and_then(|d| d.sample()).map_err(e2s)
    }

    /// Text-to-image. Returns RGB8 pixels.
    pub fn generate(&self, req: &SdRequest<'_>) -> Result<Vec<u8>, String> {
        self.generate_with_hook(req, None)
    }

    /// [`Self::generate`] with an optional per-step hook ([`StepHook`]).
    ///
    /// # Security
    /// All numbers are range-checked first (CWE-20, CWE-400); a hook result of the wrong shape is refused before it
    /// touches the latents (`step-hook-shape`).
    pub fn generate_with_hook(
        &self,
        req: &SdRequest<'_>,
        hook: Option<StepHook<'_>>,
    ) -> Result<Vec<u8>, String> {
        self.generate_with_hooks(req, None, hook).map(|o| o.pixels)
    }

    /// [`Self::generate_with_hook`] plus an optional pre-step decision ([`SkipHook`]) that can skip a step's U-Net
    /// pass and reuse the previous guided noise prediction. Returns the pixels and the number of skipped passes.
    ///
    /// # Security
    /// Same range checks as [`Self::generate`] (CWE-20, CWE-400). A skip can only reuse a prediction this run made
    /// (never one from outside, and never at step 0), so it cannot inject a tensor of another shape (CWE-20).
    pub fn generate_with_hooks(
        &self,
        req: &SdRequest<'_>,
        skip: Option<SkipHook<'_>>,
        hook: Option<StepHook<'_>>,
    ) -> Result<SdOutput, String> {
        match skip {
            Some(f) => {
                let mut plan = |i: usize, t: usize| {
                    if f(i, t) {
                        StepPlan::Reuse
                    } else {
                        StepPlan::Full
                    }
                };
                self.generate_with_plan(req, Some(&mut plan), hook)
            }
            None => self.generate_with_plan(req, None, hook),
        }
    }

    /// [`Self::generate_with_hooks`] with a three-way pre-step plan ([`PlanHook`], NNS-7): full pass, shallow
    /// DeepCache pass, or reuse of the previous prediction. `skipped_steps` counts reused and shallow steps.
    ///
    /// # Security
    /// As [`Self::generate_with_hooks`]; a shallow pass is refused by the U-Net unless a full pass of this run stored
    /// features of the same shape (CWE-20), and a reuse needs a prediction of this run.
    pub fn generate_with_plan(
        &self,
        req: &SdRequest<'_>,
        plan: Option<PlanHook<'_>>,
        hook: Option<StepHook<'_>>,
    ) -> Result<SdOutput, String> {
        self.run_steps(req, plan, hook, None)
    }

    /// NXDB-41 (latent-cache resume): finishes a DDIM run from the latent a hook saw BEFORE step `start_step` of the
    /// same request (`x` in [`StepHook`]), running only steps `start_step..steps` and the VAE. DDIM with eta 0 keeps
    /// no state besides the latent and the timestep, so the pixels equal the uninterrupted run byte for byte.
    ///
    /// # Errors
    /// `resume-needs-ddim` (UniPC is multistep: its history is not in one latent), `resume-step-out-of-range`
    /// (`start_step` must be below `steps`), `resume-latent-shape` (wrong element count for the size) and
    /// `resume-latent-not-finite`, plus every check of [`Self::generate`].
    ///
    /// # Security
    /// The latent may come from a cache on disk, so it is treated as untrusted: exact length for the request's size
    /// and only finite values (CWE-20); nothing else in the run comes from it. The caller keys the cache by a model id
    /// that covers every setting ([`crate::sd_resume::resume_model_id`]) so a latent of another run is never found.
    pub fn generate_resumed(
        &self,
        req: &SdRequest<'_>,
        start_step: usize,
        latent: &[f32],
    ) -> Result<Vec<u8>, String> {
        if req.scheduler != SdScheduler::Ddim {
            return Err("resume-needs-ddim".into());
        }
        if start_step >= req.steps as usize {
            return Err("resume-step-out-of-range".into());
        }
        // SECURITY: CWE-20 - exact element count for this size (4 latent channels at 1/8 resolution), finite only.
        let want = 4 * (req.width as usize / 8) * (req.height as usize / 8);
        if latent.len() != want {
            return Err("resume-latent-shape".into());
        }
        if !latent.iter().all(|v| v.is_finite()) {
            return Err("resume-latent-not-finite".into());
        }
        self.run_steps(req, None, None, Some((start_step, latent)))
            .map(|o| o.pixels)
    }

    /// The step loop behind [`Self::generate_with_plan`] and [`Self::generate_resumed`]: `start` = (first step to
    /// run, latent before it); `None` starts from the seeded noise at step 0.
    fn run_steps(
        &self,
        req: &SdRequest<'_>,
        mut plan: Option<PlanHook<'_>>,
        mut hook: Option<StepHook<'_>>,
        start: Option<(usize, &[f32])>,
    ) -> Result<SdOutput, String> {
        // SECURITY: CWE-20 / CWE-400 range checks before any tensor is built.
        let (w, h) = (req.width, req.height);
        if !(MIN_SIDE..=MAX_SIDE).contains(&w)
            || !(MIN_SIDE..=MAX_SIDE).contains(&h)
            || w % 64 != 0
            || h % 64 != 0
        {
            return Err("size-out-of-range".into());
        }
        if req.steps == 0 || req.steps > MAX_SD_STEPS {
            return Err("steps-out-of-range".into());
        }
        if !req.guidance.is_finite() || !(1.0..=MAX_GUIDANCE).contains(&req.guidance) {
            return Err("guidance-out-of-range".into());
        }
        let guided = req.guidance > 1.0;
        let cond = self.embed(req.prompt)?;
        // Classifier-free guidance runs the U-Net on [unconditional, conditional] as one batch of two.
        let text = if guided {
            let uncond = self.embed(req.negative)?;
            Tensor::cat(&[&uncond, &cond], 0).map_err(e2s)?
        } else {
            cond
        };
        let steps = req.steps as usize;
        let mut sched = match req.scheduler {
            SdScheduler::Ddim => DDIMSchedulerConfig {
                prediction_type: self.prediction,
                steps_offset: self.steps_offset,
                timestep_spacing: TimestepSpacing::Leading,
                eta: 0.0,
                ..Default::default()
            }
            .build(steps),
            SdScheduler::UniPc => UniPCSchedulerConfig {
                prediction_type: self.prediction,
                ..Default::default()
            }
            .build(steps),
        }
        .map_err(e2s)?;
        let (lw, lh) = ((w / 8) as usize, (h / 8) as usize);
        let (first_step, mut x) = match start {
            // Resume: the saved latent already carries the noise and the first `s` steps.
            Some((s, lat)) => (
                s,
                Tensor::from_vec(lat.to_vec(), (1, 4, lh, lw), &self.device).map_err(e2s)?,
            ),
            None => {
                let mut rng = Rng(req.seed);
                let noise: Vec<f32> = (0..4 * lw * lh).map(|_| rng.normal()).collect();
                let x = (Tensor::from_vec(noise, (1, 4, lh, lw), &self.device).map_err(e2s)?
                    * sched.init_noise_sigma())
                .map_err(e2s)?;
                (0, x)
            }
        };
        let timesteps = sched.timesteps().to_vec();
        // NNS-7: the last guided prediction the U-Net made (or reused), for a skipped step.
        let mut prev_eps: Option<Tensor> = None;
        let mut skipped_steps = 0usize;
        // NNS-7 part 2: up-block features of this run's last full pass (dropped at the end of the call).
        let mut feats = crate::unet_deepcache::DeepFeatures::default();
        for (i, &t) in timesteps.iter().enumerate().skip(first_step) {
            let step_plan = plan.as_mut().map_or(StepPlan::Full, |f| f(i, t));
            let eps = if step_plan == StepPlan::Reuse {
                // SECURITY: CWE-20 - only a prediction of this run can be reused; none exists before step 0.
                skipped_steps += 1;
                prev_eps
                    .clone()
                    .ok_or_else(|| "step-skip-without-previous".to_string())?
            } else {
                let input = if guided {
                    Tensor::cat(&[&x, &x], 0).map_err(e2s)?
                } else {
                    x.clone()
                };
                let input = sched.scale_model_input(input, t).map_err(e2s)?;
                let pass = match step_plan {
                    StepPlan::Shallow(d) => {
                        skipped_steps += 1;
                        crate::unet_deepcache::UNetPass::Shallow(d)
                    }
                    _ => crate::unet_deepcache::UNetPass::Full,
                };
                let out = self
                    .unet
                    .forward_pass(&input, t as f64, &text, pass, Some(&mut feats))
                    .map_err(e2s)?;
                if guided {
                    let parts = out.chunk(2, 0).map_err(e2s)?;
                    let (u, c) = (&parts[0], &parts[1]);
                    (u + ((c - u).map_err(e2s)? * req.guidance).map_err(e2s)?).map_err(e2s)?
                } else {
                    out
                }
            };
            // Keep the guided prediction (before the post hook) for a later skip; a clone shares the storage.
            prev_eps = Some(eps.clone());
            let eps = match hook.as_mut() {
                Some(hk) => match hk(i, t, &x, &eps)? {
                    // SECURITY: CWE-20 - the replacement must keep the shape.
                    Some(r) if r.dims() == eps.dims() => r,
                    Some(_) => return Err("step-hook-shape".into()),
                    None => eps,
                },
                None => eps,
            };
            x = sched.step(&eps, t, &x).map_err(e2s)?;
        }
        let img = self
            .vae
            .decode(&(x / VAE_SCALE).map_err(e2s)?)
            .map_err(e2s)?;
        let img = ((img / 2.0).map_err(e2s)? + 0.5)
            .and_then(|i| i.clamp(0f32, 1f32))
            .and_then(|i| i * 255.0)
            .and_then(|i| i.to_dtype(DType::U8))
            .map_err(e2s)?;
        let px = img
            .squeeze(0)
            .and_then(|i| i.permute((1, 2, 0)))
            .and_then(|i| i.flatten_all())
            .and_then(|i| i.to_vec1::<u8>())
            .map_err(e2s)?;
        if px.len() != (w * h * 3) as usize {
            return Err("unexpected-image-shape".into());
        }
        Ok(SdOutput {
            pixels: px,
            skipped_steps,
        })
    }
}

/// The multi-step folder to use under `models_dir`: the first (sorted) sub-folder whose name starts with `sd21`,
/// `sd2-`, `stable-diffusion-2` and that [`is_sd2_multistep_folder`] accepts. Names only; nothing is followed outside
/// `models_dir` (symlinked folders are skipped, CWE-59).
pub fn find_sd2_multistep_dir(models_dir: &Path) -> Option<PathBuf> {
    let mut names: Vec<String> = std::fs::read_dir(models_dir)
        .ok()?
        .flatten()
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| {
            n.starts_with("sd21") || n.starts_with("sd2-") || n.starts_with("stable-diffusion-2")
        })
        .collect();
    names.sort();
    names
        .into_iter()
        .map(|n| models_dir.join(n))
        .find(|p| is_sd2_multistep_folder(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// NXDB-41: a component imported into an NXDB partition is found next to the config, loads as the very same
    /// bytes (so the same model hash and pixels), and a damaged partition is refused, never half-loaded.
    #[test]
    fn nxdb_partition_component_loads_the_same_bytes() {
        use nexus_nxdb::safetensors::{build_bytes, import, Dtype, Limits};
        let d = std::env::temp_dir().join(format!("nxdb41-sd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("unet")).unwrap();
        let w: Vec<u8> = (0..64u8).collect();
        let bytes = build_bytes(
            &[
                ("conv_in.weight", Dtype::F32, &[4, 4], w),
                ("conv_in.bias", Dtype::F32, &[4], vec![1; 16]),
            ],
            &[("format", "pt")],
        );
        let src = d.join("src.safetensors");
        std::fs::write(&src, &bytes).unwrap();
        let part = d.join("unet/diffusion_pytorch_model.nxdbp");
        import(&src, &part, &Limits::default()).unwrap();
        let found = weight_file(&d, "unet", "diffusion_pytorch_model").unwrap();
        assert_eq!(
            found, part,
            "partition is picked when no safetensors file is there"
        );
        let got = read_weights(&found, 1 << 20).unwrap();
        assert_eq!(got, bytes, "rebuilt bytes equal the source");
        let device = Device::Cpu;
        let (_, sha) = component(Some(found.clone()), 1 << 20, &device, "unet").unwrap();
        assert_eq!(
            sha,
            crate::media_provenance::sha256_hex(&bytes),
            "same model hash as the file"
        );
        assert!(read_weights(&found, 8).is_err(), "cap checked");
        // A safetensors file beside it wins (the plain diffusers layout is unchanged).
        std::fs::copy(&src, d.join("unet/diffusion_pytorch_model.safetensors")).unwrap();
        assert!(weight_file(&d, "unet", "diffusion_pytorch_model")
            .unwrap()
            .ends_with("diffusion_pytorch_model.safetensors"));
        // Flip one byte in the stored tensor data: refused (chunk hash), fail closed.
        let mut raw = std::fs::read(&part).unwrap();
        let pos = raw.windows(4).position(|x| x == [0u8, 1, 2, 3]).unwrap();
        raw[pos + 1] ^= 0xff;
        std::fs::write(&part, &raw).unwrap();
        assert_eq!(
            read_weights(&part, 1 << 20).unwrap_err(),
            "nxdb-weights-invalid"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// RCR-11 measurement (run by hand: `NEXUS_RCR11_SD_DIR=<sd2.1-base folder> cargo test --release -p nexus-runtime
    /// --lib rcr11_shared_unet_pass -- --ignored --nocapture`). Two guided requests at the same denoising step can
    /// share one U-Net pass (batch 4) instead of two passes of batch 2. This times both on the real SD 2.1 base U-Net
    /// at `NEXUS_RCR11_RES` (default 512) and prints the ratio; RCR-11 is only built if the shared pass is clearly
    /// faster (owner rule 2026-12-06: build only what a benchmark shows helps).
    #[test]
    #[ignore = "needs the SD 2.1 base folder; a CPU timing, run by hand"]
    fn rcr11_shared_unet_pass() {
        let dir = std::env::var("NEXUS_RCR11_SD_DIR").expect("set NEXUS_RCR11_SD_DIR");
        let res: usize = std::env::var("NEXUS_RCR11_RES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(512);
        let reps: usize = std::env::var("NEXUS_RCR11_REPS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(3);
        let p = SdPipeline::load(Path::new(&dir)).unwrap();
        let e = p.embed_text("a lighthouse on a cliff at sunset").unwrap();
        let text2 = Tensor::cat(&[&e, &e], 0).unwrap();
        let text4 = Tensor::cat(&[&e, &e, &e, &e], 0).unwrap();
        let l = res / 8;
        let mut rng = crate::image_diffusion_candle::Rng(7);
        let mut lat = |n: usize| {
            let v: Vec<f32> = (0..n * 4 * l * l).map(|_| rng.normal()).collect();
            Tensor::from_vec(v, (n, 4, l, l), p.device()).unwrap()
        };
        let (a, b) = (lat(2), lat(2));
        let ab = Tensor::cat(&[&a, &b], 0).unwrap();
        // Warm-up (first pass pays page faults of the mapped weights).
        p.unet_forward(&a, 500.0, &text2).unwrap();
        let (mut sep, mut shared) = (Vec::new(), Vec::new());
        for _ in 0..reps {
            let t0 = std::time::Instant::now();
            let ya = p.unet_forward(&a, 500.0, &text2).unwrap();
            let yb = p.unet_forward(&b, 500.0, &text2).unwrap();
            sep.push(t0.elapsed().as_secs_f64());
            let t1 = std::time::Instant::now();
            let yab = p.unet_forward(&ab, 500.0, &text4).unwrap();
            shared.push(t1.elapsed().as_secs_f64());
            // The shared pass must give the same predictions as the separate ones (batch rows are independent).
            let d = (Tensor::cat(&[&ya, &yb], 0).unwrap() - &yab)
                .unwrap()
                .abs()
                .unwrap()
                .max_all()
                .unwrap();
            let d: f32 = d.to_scalar().unwrap();
            println!("{{\"rcr11_max_abs_diff\":{d:e}}}");
        }
        let med = |v: &mut Vec<f64>| {
            v.sort_by(|x, y| x.partial_cmp(y).unwrap());
            v[v.len() / 2]
        };
        let (s, h) = (med(&mut sep), med(&mut shared));
        println!(
            "{{\"res\":{res},\"reps\":{reps},\"two_batch2_s\":{s:.3},\"one_batch4_s\":{h:.3},\"speedup\":{:.3}}}",
            s / h
        );
    }

    #[test]
    fn gelu_choice_defaults_to_exact() {
        assert!(exact_gelu_from_env(None));
        assert!(exact_gelu_from_env(Some("")));
        assert!(exact_gelu_from_env(Some("erf")));
        assert!(exact_gelu_from_env(Some("TANH; rm -rf /")));
        assert!(!exact_gelu_from_env(Some("tanh")));
        assert!(!exact_gelu_from_env(Some(" tanh ")));
    }

    #[test]
    fn scheduler_names_are_allow_listed() {
        assert_eq!(SdScheduler::parse("ddim").unwrap(), SdScheduler::Ddim);
        assert_eq!(SdScheduler::parse("unipc").unwrap(), SdScheduler::UniPc);
        assert!(SdScheduler::parse("euler_a; rm -rf /").is_err());
        assert!(SdScheduler::parse("").is_err());
    }

    #[test]
    fn folder_check_refuses_partial_and_turbo_folders() {
        let d = std::env::temp_dir().join(format!("nexus-sd2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for f in [
            "text_encoder/model.fp16.safetensors",
            "unet/diffusion_pytorch_model.fp16.safetensors",
            "vae/diffusion_pytorch_model.fp16.safetensors",
            "tokenizer/vocab.json",
            "tokenizer/merges.txt",
        ] {
            std::fs::create_dir_all(d.join(f).parent().unwrap()).unwrap();
            std::fs::write(d.join(f), b"x").unwrap();
        }
        assert!(!is_sd2_multistep_folder(&d), "configs missing");
        std::fs::write(
            d.join("unet/config.json"),
            br#"{"cross_attention_dim":1024}"#,
        )
        .unwrap();
        std::fs::create_dir_all(d.join("scheduler")).unwrap();
        std::fs::write(
            d.join("scheduler/scheduler_config.json"),
            br#"{"timestep_spacing":"trailing"}"#,
        )
        .unwrap();
        assert!(!is_sd2_multistep_folder(&d), "trailing spacing is SD-Turbo");
        std::fs::write(
            d.join("scheduler/scheduler_config.json"),
            br#"{"timestep_spacing":"leading"}"#,
        )
        .unwrap();
        assert!(is_sd2_multistep_folder(&d));
        std::fs::write(
            d.join("unet/config.json"),
            br#"{"cross_attention_dim":768}"#,
        )
        .unwrap();
        assert!(
            !is_sd2_multistep_folder(&d),
            "SD 1.x width is not this backend"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
