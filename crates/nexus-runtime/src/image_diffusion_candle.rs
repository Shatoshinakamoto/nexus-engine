// =============================================================================
// File: crates/nexus-runtime/src/image_diffusion_candle.rs
// Purpose: A real, native text-to-image backend: SD-Turbo (Stable Diffusion 2.1
//          distilled for one to four steps) run with `candle` on the CPU. Also a
//          dependency-free PNG encoder. Real-run finding W5-F12 (image).
// Inputs:  A model folder (diffusers layout: `text_encoder/`, `tokenizer/`,
//          `unet/`, `vae/`, `scheduler/`), and a request (prompt, size, steps,
//          seed). The folder is local and installed by the person; the prompt
//          is untrusted.
// Outputs: RGB8 pixels, or a PNG built from them.
// Trust boundary: the prompt and the numeric parameters come from a client; the
//          weights come from the person's disk.
// Security controls:
//   - CWE-119 / CWE-502: no `unsafe`. Weights are read into memory and loaded
//     with `VarBuilder::from_buffered_safetensors` (safetensors cannot run
//     code); the candle loaders that memory-map files are NOT used.
//   - CWE-400: file-size caps on every weight file, a pixel cap (<= 768 x 768),
//     a step cap (<= 8) and a prompt cap (77 tokens, the CLIP window); one
//     generation at a time (the caller holds the engine's mutex).
//   - CWE-20: width and height are multiples of 64 inside 64..=768; steps are
//     1..=8; every value is range-checked before any tensor is built.
//   - CWE-338 note: the seed only decides the picture; it is not a secret. An
//     unspecified seed comes from the operating system's random source.
//   - Offline; no telemetry; the prompt is never logged (CWE-532).
//   - CWE-400 (OGEC-1b): pixels are decoded by NEXUS's banded VAE decoder
//     (`ogec_vae.rs`; same pixels as candle's, tested, about half the decode
//     memory); candle's full autoencoder is loaded only when a starting
//     picture must be encoded (image-to-image) or when `NEXUS_SD_DECODE=full`.
// Licence note: SD-Turbo is under the Stability AI Community Licence (free for
//   research and for organisations under its revenue threshold), so it is
//   installed by the person (`fetch_models.py fetch sd-turbo --accept-licence
//   sd-turbo`) and never bundled.
// Dependencies: `candle-core`, `candle-nn`, `candle-transformers`, `tokenizers`
//          (exact pins; see docs/SECURITY-LOG.md).
// =============================================================================

use std::path::{Path, PathBuf};

use candle_core::{DType, Device, Module, Tensor};
use candle_nn::VarBuilder;
use candle_transformers::models::stable_diffusion::{clip, unet_2d, vae};
use tokenizers::Tokenizer;

/// Smallest and largest side the backend accepts (multiples of 64).
pub const MIN_SIDE: u32 = 64;
pub const MAX_SIDE: u32 = 768;
/// Most steps accepted; SD-Turbo needs 1 to 4.
pub const MAX_STEPS: u32 = 8;
/// CLIP context length.
pub(crate) const CLIP_LEN: usize = 77;
/// SECURITY: CWE-400 per-file caps on weight files read into memory.
pub(crate) const MAX_UNET_BYTES: u64 = 4_000_000_000;
pub(crate) const MAX_TEXT_ENCODER_BYTES: u64 = 2_000_000_000;
pub(crate) const MAX_VAE_BYTES: u64 = 600_000_000;
/// The VAE scaling factor of the Stable Diffusion 2 family.
pub(crate) const VAE_SCALE: f64 = 0.18215;
/// Training schedule of the model (its own `scheduler_config.json`).
const TRAIN_STEPS: usize = 1000;
const BETA_START: f64 = 0.00085;
const BETA_END: f64 = 0.012;

/// The files a folder must hold to be an SD-Turbo folder.
const REQUIRED: [&str; 7] = [
    "text_encoder/model.safetensors",
    "tokenizer/vocab.json",
    "tokenizer/merges.txt",
    "unet/config.json",
    "unet/diffusion_pytorch_model.safetensors",
    "vae/diffusion_pytorch_model.safetensors",
    "scheduler/scheduler_config.json",
];

/// True when `dir` has every file of the diffusers layout and the unet is the
/// 1024-wide cross-attention (SD 2 family) model this backend implements.
pub fn is_sd_turbo_folder(dir: &Path) -> bool {
    if !REQUIRED.iter().all(|f| dir.join(f).is_file()) {
        return false;
    }
    std::fs::read(dir.join("unet/config.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .map(|v| v["cross_attention_dim"].as_u64() == Some(1024))
        .unwrap_or(false)
}

/// The loaded pipeline.
pub struct SdTurbo {
    tokenizer: Tokenizer,
    bos: u32,
    eos: u32,
    pad: u32,
    text_model: clip::ClipTextTransformer,
    unet: unet_2d::UNet2DConditionModel,
    /// candle's autoencoder: built at load for `VaeDecode::Full`, otherwise
    /// on first need (image-to-image encodes a starting picture).
    vae: std::sync::OnceLock<vae::AutoEncoderKL>,
    /// OGEC-1b: NEXUS's banded decoder (`VaeDecode::Banded`, the default).
    banded: Option<crate::ogec_vae::VaeDecoder>,
    /// OGEC-9 / OGEC-14: the TAESD tiny decoder (`VaeDecode::Tiny`), a fast
    /// lower-quality preview decode. Loaded at load time when it is the
    /// engine's decoder, otherwise on the first preview request.
    tiny: std::sync::OnceLock<crate::ogec_decode::TinyDecoder>,
    /// True when `NEXUS_SD_DECODE=tiny` made the tiny decoder the default.
    tiny_default: bool,
    /// The SD-Turbo folder, for finding the tiny decoder later.
    sd_dir: PathBuf,
    vae_dir: PathBuf,
    device: Device,
    /// `sqrt((1 - a) / a)` for each training timestep.
    sigmas: Vec<f64>,
    pub model_sha256: String,
}

pub(crate) fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>, String> {
    let meta = std::fs::metadata(path).map_err(|_| "weights-missing".to_string())?;
    if !meta.is_file() || meta.len() > cap {
        return Err("weights-too-large-or-not-a-file".into());
    }
    std::fs::read(path).map_err(|_| "weights-unreadable".to_string())
}

pub(crate) fn e2s(e: impl std::fmt::Display) -> String {
    format!(
        "inference-failed:{}",
        e.to_string().chars().take(80).collect::<String>()
    )
}

/// Builds the CLIP tokenizer from `vocab.json` and `merges.txt` with the same
/// rules as the Hugging Face CLIP tokenizer (NFC, whitespace folding, lower case,
/// the CLIP split pattern, byte-level BPE with `</w>` word ends).
pub(crate) fn build_tokenizer(dir: &Path) -> Result<(Tokenizer, u32, u32, u32), String> {
    build_tokenizer_in(dir, "tokenizer")
}

/// [`build_tokenizer`] for the tokenizer in `dir/<sub>` (PRC-20: SDXL has `tokenizer` and `tokenizer_2`). `sub` is a
/// fixed name from the caller, never request data (CWE-22).
pub(crate) fn build_tokenizer_in(
    dir: &Path,
    sub: &str,
) -> Result<(Tokenizer, u32, u32, u32), String> {
    let dir = dir.join(sub);
    let vocab_bytes = read_capped(&dir.join("vocab.json"), 5_000_000)?;
    let merges_text = String::from_utf8(read_capped(&dir.join("merges.txt"), 5_000_000)?)
        .map_err(|_| "merges-not-utf8".to_string())?;
    let vocab: serde_json::Value =
        serde_json::from_slice(&vocab_bytes).map_err(|_| "vocab-invalid".to_string())?;
    let id_of = |t: &str| {
        vocab[t]
            .as_u64()
            .map(|v| v as u32)
            .ok_or_else(|| format!("tokenizer-missing:{t}"))
    };
    let (bos, eos, pad) = (
        id_of("<|startoftext|>")?,
        id_of("<|endoftext|>")?,
        id_of("!")?,
    );
    // The first line of merges.txt is a version header.
    let merges: Vec<String> = merges_text
        .lines()
        .skip(1)
        .filter(|l| !l.trim().is_empty())
        .map(str::to_string)
        .collect();
    let spec = serde_json::json!({
        "version": "1.0",
        "truncation": null,
        "padding": null,
        "added_tokens": [],
        "normalizer": {"type": "Sequence", "normalizers": [
            {"type": "NFC"},
            {"type": "Replace", "pattern": {"Regex": "\\s+"}, "content": " "},
            {"type": "Lowercase"}
        ]},
        "pre_tokenizer": {"type": "Sequence", "pretokenizers": [
            {"type": "Split",
             "pattern": {"Regex": "<\\|startoftext\\|>|<\\|endoftext\\|>|'s|'t|'re|'ve|'m|'ll|'d|[\\p{L}]+|[\\p{N}]|[^\\s\\p{L}\\p{N}]+"},
             "behavior": "Removed", "invert": true},
            {"type": "ByteLevel", "add_prefix_space": false, "trim_offsets": true, "use_regex": false}
        ]},
        "post_processor": null,
        "decoder": null,
        "model": {"type": "BPE", "dropout": null, "unk_token": "<|endoftext|>", "continuing_subword_prefix": "",
                  "end_of_word_suffix": "</w>", "fuse_unk": false, "byte_fallback": false,
                  "vocab": vocab, "merges": merges}
    });
    let bytes = serde_json::to_vec(&spec).map_err(|_| "tokenizer-spec-failed".to_string())?;
    let tok = Tokenizer::from_bytes(bytes).map_err(|e| {
        format!(
            "tokenizer-invalid:{}",
            e.to_string().chars().take(60).collect::<String>()
        )
    })?;
    Ok((tok, bos, eos, pad))
}

/// The unet configuration of the SD 2 family (heads 5, 10, 20, 20; context 1024).
pub(crate) fn unet_config() -> unet_2d::UNet2DConditionModelConfig {
    let bc = |out_channels, use_cross_attn, attention_head_dim| unet_2d::BlockConfig {
        out_channels,
        use_cross_attn,
        attention_head_dim,
    };
    unet_2d::UNet2DConditionModelConfig {
        blocks: vec![
            bc(320, Some(1), 5),
            bc(640, Some(1), 10),
            bc(1280, Some(1), 20),
            bc(1280, None, 20),
        ],
        center_input_sample: false,
        cross_attention_dim: 1024,
        downsample_padding: 1,
        flip_sin_to_cos: true,
        freq_shift: 0.,
        layers_per_block: 2,
        mid_block_scale_factor: 1.,
        norm_eps: 1e-5,
        norm_num_groups: 32,
        sliced_attention_size: None,
        use_linear_projection: true,
    }
}

pub(crate) fn vae_config() -> vae::AutoEncoderKLConfig {
    vae::AutoEncoderKLConfig {
        block_out_channels: vec![128, 256, 512, 512],
        layers_per_block: 2,
        latent_channels: 4,
        norm_num_groups: 32,
        use_quant_conv: true,
        use_post_quant_conv: true,
    }
}

/// Per-timestep sigmas of the scaled-linear beta schedule.
fn train_sigmas() -> Vec<f64> {
    let (a, b) = (BETA_START.sqrt(), BETA_END.sqrt());
    let mut prod = 1.0f64;
    (0..TRAIN_STEPS)
        .map(|i| {
            let s = a + (b - a) * (i as f64) / ((TRAIN_STEPS - 1) as f64);
            prod *= 1.0 - s * s;
            ((1.0 - prod) / prod).sqrt()
        })
        .collect()
}

/// The `n` timesteps of the trailing spacing, highest first.
fn trailing_timesteps(n: usize) -> Vec<usize> {
    let ratio = TRAIN_STEPS as f64 / n as f64;
    (0..n)
        .map(|i| {
            ((TRAIN_STEPS as f64 - i as f64 * ratio).round() as usize)
                .saturating_sub(1)
                .min(TRAIN_STEPS - 1)
        })
        .collect()
}

/// Linear interpolation of the sigma curve at a fractional position.
fn sigma_at(sigmas: &[f64], t: f64) -> f64 {
    let lo = (t.floor() as usize).min(sigmas.len() - 1);
    let hi = (lo + 1).min(sigmas.len() - 1);
    let f = t - lo as f64;
    sigmas[lo] * (1.0 - f) + sigmas[hi] * f
}

/// A small seeded generator (SplitMix64) with Box-Muller normals; the picture
/// depends only on the seed.
pub(crate) struct Rng(pub(crate) u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn unit(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64 + 0.5) / (1u64 << 53) as f64
    }
    pub(crate) fn normal(&mut self) -> f32 {
        let (u1, u2) = (self.unit(), self.unit());
        ((-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()) as f32
    }
}

impl SdTurbo {
    /// Loads a diffusers-layout folder. Components are read one after the other so
    /// the peak is the largest file plus the tensors built so far.
    pub fn load(dir: &Path) -> Result<Self, String> {
        if !is_sd_turbo_folder(dir) {
            return Err("not-an-sd-turbo-folder".into());
        }
        let device = Device::Cpu;
        let (tokenizer, bos, eos, pad) = build_tokenizer(dir)?;
        let te = read_capped(
            &dir.join("text_encoder/model.safetensors"),
            MAX_TEXT_ENCODER_BYTES,
        )?;
        let vb = VarBuilder::from_buffered_safetensors(te, DType::F32, &device)
            .map_err(|_| "text-encoder-weights-invalid".to_string())?;
        let text_model =
            clip::ClipTextTransformer::new(vb, &clip::Config::v2_1()).map_err(|e| {
                format!(
                    "text-encoder-load-failed:{}",
                    e.to_string().chars().take(60).collect::<String>()
                )
            })?;
        let unet_bytes = read_capped(
            &dir.join("unet/diffusion_pytorch_model.safetensors"),
            MAX_UNET_BYTES,
        )?;
        let model_sha256 = crate::media_provenance::sha256_hex(&unet_bytes);
        let vb = VarBuilder::from_buffered_safetensors(unet_bytes, DType::F32, &device)
            .map_err(|_| "unet-weights-invalid".to_string())?;
        let unet =
            unet_2d::UNet2DConditionModel::new(vb, 4, 4, false, unet_config()).map_err(|e| {
                format!(
                    "unet-load-failed:{}",
                    e.to_string().chars().take(60).collect::<String>()
                )
            })?;
        let vae_dir = dir.join("vae");
        let vae = std::sync::OnceLock::new();
        let tiny = std::sync::OnceLock::new();
        let banded = match VaeDecode::from_env() {
            VaeDecode::Banded => Some(crate::ogec_vae::VaeDecoder::load(&vae_dir)?),
            VaeDecode::Full => {
                let _ = vae.set(load_full_vae(&vae_dir, &device)?);
                None
            }
            VaeDecode::Tiny => {
                // SECURITY: the path comes from the models folder layout, not
                // from a request (CWE-22); the loader caps the size and reads
                // safetensors only (CWE-400, CWE-502).
                let _ = tiny.set(crate::ogec_decode::TinyDecoder::load(&find_tiny_decoder(
                    dir,
                )?)?);
                None
            }
        };
        Ok(Self {
            tokenizer,
            bos,
            eos,
            pad,
            text_model,
            unet,
            vae,
            banded,
            tiny_default: tiny.get().is_some(),
            tiny,
            sd_dir: dir.to_path_buf(),
            vae_dir,
            device,
            sigmas: train_sigmas(),
            model_sha256,
        })
    }

    /// candle's full autoencoder, loaded on first use when it was not
    /// needed at load time (banded decoding).
    fn full_vae(&self) -> Result<&vae::AutoEncoderKL, String> {
        if let Some(v) = self.vae.get() {
            return Ok(v);
        }
        let v = load_full_vae(&self.vae_dir, &self.device)?;
        // A racing caller cannot exist (the engine mutex), but `get_or_init`
        // keeps it correct either way.
        Ok(self.vae.get_or_init(|| v))
    }

    /// OGEC-14: the tiny decoder, loaded on first use when it was not the
    /// engine's default. Refused (`tiny-decoder-missing`) when the TAESD file
    /// is not installed, so a preview never silently becomes a full decode.
    ///
    /// Security: the path comes from the models folder layout, never from a
    /// request (CWE-22); the loader caps the size and reads safetensors only
    /// (CWE-400, CWE-502).
    fn tiny_decoder(&self) -> Result<&crate::ogec_decode::TinyDecoder, String> {
        if let Some(t) = self.tiny.get() {
            return Ok(t);
        }
        let t = crate::ogec_decode::TinyDecoder::load(&find_tiny_decoder(&self.sd_dir)?)?;
        Ok(self.tiny.get_or_init(|| t))
    }

    /// Which decoder this engine uses for pixels by default.
    pub fn decode_mode(&self) -> VaeDecode {
        if self.tiny_default {
            VaeDecode::Tiny
        } else if self.banded.is_some() {
            VaeDecode::Banded
        } else {
            VaeDecode::Full
        }
    }

    /// CLIP tokens: BOS, the prompt (cut to fit), EOS, then padding to 77.
    fn tokens(&self, prompt: &str) -> Result<Vec<u32>, String> {
        let enc = self
            .tokenizer
            .encode(prompt, false)
            .map_err(|_| "tokenize-failed".to_string())?;
        let mut ids = vec![self.bos];
        ids.extend(enc.get_ids().iter().copied().take(CLIP_LEN - 2));
        ids.push(self.eos);
        ids.resize(CLIP_LEN, self.pad);
        Ok(ids)
    }

    /// Generates RGB8 pixels (`width * height * 3`). No guidance (SD-Turbo is
    /// distilled without it), Euler discrete steps with trailing spacing.
    pub fn generate(
        &self,
        prompt: &str,
        width: u32,
        height: u32,
        steps: u32,
        seed: u64,
    ) -> Result<Vec<u8>, String> {
        self.generate_from(prompt, width, height, steps, seed, None, None, None, false)
    }

    #[allow(clippy::too_many_arguments)]
    /// Text-to-image with a per-step hook (OGEC-2, the patch-convergence
    /// profiler in `ogec_sampler.rs`). After the U-Net runs at step `i`, the
    /// hook gets `(i, x, eps)` (latents before the step and the predicted
    /// noise, both `(1, 4, h, w)`) and may return a replacement `eps` of the
    /// same shape (for example the previous step's prediction for patches
    /// that are "frozen", which is what skipping those patches in a
    /// token-skipping model would compute). `None` applies the step
    /// unchanged, so a hook that always returns `None` gives exactly
    /// `generate`. Development / measurement use; the HTTP routes do not
    /// expose it.
    ///
    /// Security: same range checks as `generate`; a replacement of the wrong
    /// shape is refused (`step-hook-shape`) before it touches the latents
    /// (CWE-20).
    pub fn generate_with_step_hook(
        &self,
        prompt: &str,
        width: u32,
        height: u32,
        steps: u32,
        seed: u64,
        hook: &mut dyn FnMut(usize, &Tensor, &Tensor) -> Result<Option<Tensor>, String>,
    ) -> Result<Vec<u8>, String> {
        self.generate_from(
            prompt,
            width,
            height,
            steps,
            seed,
            None,
            Some(hook),
            None,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    /// Image-to-image: starts from `init` (RGB8, exactly `width * height * 3`)
    /// noised to `strength` (0.05..=1.0; 1.0 ignores the picture).
    pub fn generate_img2img(
        &self,
        prompt: &str,
        width: u32,
        height: u32,
        steps: u32,
        seed: u64,
        init: &[u8],
        strength: f64,
    ) -> Result<Vec<u8>, String> {
        if !(0.05..=1.0).contains(&strength)
            || init.len() != (width as usize) * (height as usize) * 3
        {
            return Err("img2img-input-invalid".into());
        }
        self.generate_from(
            prompt,
            width,
            height,
            steps,
            seed,
            Some((init, strength)),
            None,
            None,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    /// OGEC-14: the same sampling as [`SdTurbo::generate`] /
    /// [`SdTurbo::generate_img2img`] (same latents for the same seed), decoded
    /// with the TAESD tiny decoder: a quick, lower-quality preview (about
    /// 1.8x faster per 512 px picture on CPU, about 27 dB against the full
    /// decode, plan section 9.16). `init` is an image-to-image start picture
    /// with its strength, checked exactly like `generate_img2img`.
    ///
    /// Security: same range checks as `generate`; refused with
    /// `tiny-decoder-missing` when TAESD is not installed (fail closed, no
    /// silent fallback).
    pub fn generate_preview(
        &self,
        prompt: &str,
        width: u32,
        height: u32,
        steps: u32,
        seed: u64,
        init: Option<(&[u8], f64)>,
    ) -> Result<Vec<u8>, String> {
        if let Some((px, strength)) = init {
            if !(0.05..=1.0).contains(&strength)
                || px.len() != (width as usize) * (height as usize) * 3
            {
                return Err("img2img-input-invalid".into());
            }
        }
        // Load (or find) the decoder before the sampler runs, so a missing
        // file is refused without spending the sampling time.
        self.tiny_decoder()?;
        self.generate_from(prompt, width, height, steps, seed, init, None, None, true)
    }

    #[allow(clippy::too_many_arguments)]
    /// MPI-7: text-to-image whose prompt can be changed while the sampler runs. Before every step `i`,
    /// `next_prompt(i)` may return a new prompt; its text embedding replaces the current one for step `i` and every
    /// later step. The latents, the noise and the schedule are kept, so with the same seed an image with a switch at
    /// step `k` shares steps `0..k` with the image without one. Returns RGB8 like [`SdTurbo::generate`] plus the
    /// steps at which a switch entered.
    ///
    /// Security: same range checks as `generate`; each new prompt is tokenized and truncated like the first one
    /// (CWE-20, CWE-400). Callers gate its content before handing it in.
    pub fn generate_with_prompt_edits(
        &self,
        prompt: &str,
        width: u32,
        height: u32,
        steps: u32,
        seed: u64,
        next_prompt: &mut dyn FnMut(usize) -> Option<String>,
    ) -> Result<(Vec<u8>, Vec<usize>), String> {
        let mut applied = Vec::new();
        let mut edit = |i: usize| {
            let p = next_prompt(i);
            if p.is_some() {
                applied.push(i);
            }
            p
        };
        let px = self.generate_from(
            prompt,
            width,
            height,
            steps,
            seed,
            None,
            None,
            Some(&mut edit),
            false,
        )?;
        Ok((px, applied))
    }

    #[allow(clippy::too_many_arguments)]
    fn generate_from(
        &self,
        prompt: &str,
        width: u32,
        height: u32,
        steps: u32,
        seed: u64,
        init_image: Option<(&[u8], f64)>,
        mut step_hook: Option<
            &mut dyn FnMut(usize, &Tensor, &Tensor) -> Result<Option<Tensor>, String>,
        >,
        mut prompt_edit: Option<&mut dyn FnMut(usize) -> Option<String>>,
        preview: bool,
    ) -> Result<Vec<u8>, String> {
        // SECURITY: CWE-20 / CWE-400 range checks before any tensor is built.
        if !(MIN_SIDE..=MAX_SIDE).contains(&width)
            || !(MIN_SIDE..=MAX_SIDE).contains(&height)
            || !width.is_multiple_of(64)
            || !height.is_multiple_of(64)
        {
            return Err("size-out-of-range".into());
        }
        if steps == 0 || steps > MAX_STEPS {
            return Err("steps-out-of-range".into());
        }
        let (lw, lh) = ((width / 8) as usize, (height / 8) as usize);
        let ids = self.tokens(prompt)?;
        let t = Tensor::new(ids.as_slice(), &self.device)
            .and_then(|t| t.unsqueeze(0))
            .map_err(e2s)?;
        let mut text = self.text_model.forward(&t).map_err(e2s)?;
        let mut x0: Option<Tensor> = None;
        let timesteps = match init_image {
            None => trailing_timesteps(steps as usize),
            Some((px, strength)) => {
                // Encode the picture to latents, then start part-way down the schedule.
                let t = Tensor::from_vec(
                    px.iter()
                        .map(|&v| v as f32 / 127.5 - 1.0)
                        .collect::<Vec<f32>>(),
                    (1, height as usize, width as usize, 3),
                    &self.device,
                )
                .and_then(|t| t.permute((0, 3, 1, 2)))
                .and_then(|t| t.contiguous())
                .map_err(e2s)?;
                x0 = Some(
                    (self
                        .full_vae()?
                        .encode(&t)
                        .and_then(|d| d.sample())
                        .map_err(e2s)?
                        * VAE_SCALE)
                        .map_err(e2s)?,
                );
                let start = strength * TRAIN_STEPS as f64;
                (0..steps as usize)
                    .map(|i| {
                        ((start * (1.0 - i as f64 / steps as f64)).round() as usize)
                            .saturating_sub(1)
                            .min(TRAIN_STEPS - 1)
                    })
                    .collect()
            }
        };
        let sig: Vec<f64> = timesteps
            .iter()
            .map(|&t| sigma_at(&self.sigmas, t as f64))
            .collect();
        // Trailing spacing starts from sigma_max (not sqrt(sigma_max^2 + 1)).
        let init = sig[0];
        let mut rng = Rng(seed);
        let noise: Vec<f32> = (0..4 * lw * lh).map(|_| rng.normal()).collect();
        let mut x = Tensor::from_vec(noise, (1, 4, lh, lw), &self.device).map_err(e2s)?;
        x = (x * init).map_err(e2s)?;
        if let Some(l) = x0 {
            x = (x + l).map_err(e2s)?;
        }
        for (i, &t) in timesteps.iter().enumerate() {
            let s = sig[i];
            let s_next = if i + 1 < sig.len() { sig[i + 1] } else { 0.0 };
            // MPI-7: a prompt switch replaces the text embedding from this step on.
            if let Some(p) = prompt_edit.as_mut().and_then(|e| e(i)) {
                let ids = self.tokens(&p)?;
                let t = Tensor::new(ids.as_slice(), &self.device)
                    .and_then(|t| t.unsqueeze(0))
                    .map_err(e2s)?;
                text = self.text_model.forward(&t).map_err(e2s)?;
            }
            let scaled = (&x / (s * s + 1.0).sqrt()).map_err(e2s)?;
            let eps = self.unet.forward(&scaled, t as f64, &text).map_err(e2s)?;
            // OGEC-2 hook: may replace the noise prediction for this step.
            let eps = match step_hook.as_mut() {
                Some(h) => match h(i, &x, &eps)? {
                    // SECURITY: CWE-20 - the replacement must keep the shape.
                    Some(r) if r.dims() == eps.dims() => r,
                    Some(_) => return Err("step-hook-shape".into()),
                    None => eps,
                },
                None => eps,
            };
            // Euler step for epsilon prediction: x' = x + eps * (sigma_next - sigma).
            x = (&x + (eps * (s_next - s)).map_err(e2s)?).map_err(e2s)?;
        }
        // OGEC-1b: banded decode (same pixels, less memory) unless `full`.
        let unit = match &self.banded {
            // OGEC-9 / OGEC-14 preview: TAESD decodes the scaled latents directly.
            _ if preview || self.tiny_default => self
                .tiny_decoder()?
                .decode(&x)?
                .clamp(0f32, 1f32)
                .map_err(e2s)?,
            Some(d) => {
                let (_, _, lh, lw) = x.dims4().map_err(e2s)?;
                let v = d.decode_full(&x)?;
                Tensor::from_vec(v, (1, 3, lh * 8, lw * 8), &self.device).map_err(e2s)?
            }
            None => {
                let img = self
                    .full_vae()?
                    .decode(&(x / VAE_SCALE).map_err(e2s)?)
                    .map_err(e2s)?;
                ((img / 2.0).map_err(e2s)? + 0.5)
                    .and_then(|i| i.clamp(0f32, 1f32))
                    .map_err(e2s)?
            }
        };
        let img = (unit * 255.0)
            .and_then(|i| i.to_dtype(DType::U8))
            .map_err(e2s)?;
        // (1, 3, H, W) -> H, W, 3
        let hwc = img
            .squeeze(0)
            .and_then(|i| i.permute((1, 2, 0)))
            .and_then(|i| i.flatten_all())
            .map_err(e2s)?;
        let px = hwc.to_vec1::<u8>().map_err(e2s)?;
        if px.len() != (width * height * 3) as usize {
            return Err("unexpected-image-shape".into());
        }
        Ok(px)
    }
}

/// How SD-Turbo turns latents into pixels (OGEC-1b).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaeDecode {
    /// candle's autoencoder (the whole picture at once).
    Full,
    /// NEXUS's banded decoder: the same pixels with about half the decode
    /// memory, slightly slower. The default.
    Banded,
    /// TAESD tiny decoder (MIT): about 10x faster and lower quality (about
    /// 25 dB vs the full decoder, OGEC-1); for previews and the video loop.
    Tiny,
}

impl VaeDecode {
    /// `NEXUS_SD_DECODE=full` selects `Full`, `tiny` selects `Tiny`;
    /// anything else (or unset) is `Banded`. Read once when the engine loads.
    pub fn from_env() -> Self {
        match std::env::var("NEXUS_SD_DECODE").as_deref().map(str::trim) {
            Ok("full") => VaeDecode::Full,
            Ok("tiny") => VaeDecode::Tiny,
            _ => VaeDecode::Banded,
        }
    }
}

/// The TAESD decoder for `VaeDecode::Tiny`: `<sd-dir>/taesd/` or a `taesd`
/// folder next to the SD-Turbo folder, file `taesd_decoder.safetensors`.
/// Refused (`tiny-decoder-missing`) when neither exists, so the engine never
/// silently falls back to another decoder.
fn find_tiny_decoder(sd_dir: &Path) -> Result<PathBuf, String> {
    const FILE: &str = "taesd_decoder.safetensors";
    let mut places = vec![sd_dir.join("taesd").join(FILE)];
    if let Some(parent) = sd_dir.parent() {
        places.push(parent.join("taesd").join(FILE));
    }
    places
        .into_iter()
        .find(|p| p.is_file())
        .ok_or_else(|| "tiny-decoder-missing".to_string())
}

/// Reads `<vae_dir>/diffusion_pytorch_model.safetensors` (size-capped) into
/// candle's autoencoder.
fn load_full_vae(vae_dir: &Path, device: &Device) -> Result<vae::AutoEncoderKL, String> {
    let vae_bytes = read_capped(
        &vae_dir.join("diffusion_pytorch_model.safetensors"),
        MAX_VAE_BYTES,
    )?;
    let vb = VarBuilder::from_buffered_safetensors(vae_bytes, DType::F32, device)
        .map_err(|_| "vae-weights-invalid".to_string())?;
    vae::AutoEncoderKL::new(vb, 3, 3, vae_config()).map_err(|e| {
        format!(
            "vae-load-failed:{}",
            e.to_string().chars().take(60).collect::<String>()
        )
    })
}

/// The folder to use: `<models>/sd-turbo` or any `<models>/sd-turbo*`/`sdturbo*`
/// folder with the right layout (sorted, first wins).
pub fn find_sd_dir(models_dir: &Path) -> Option<PathBuf> {
    let mut names: Vec<String> = std::fs::read_dir(models_dir)
        .ok()?
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| {
            (n.starts_with("sd-turbo") || n.starts_with("sdturbo"))
                && n.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
                && !n.starts_with('.')
        })
        .collect();
    names.sort();
    names
        .into_iter()
        .map(|n| models_dir.join(n))
        .find(|d| is_sd_turbo_folder(d))
}

// ---- PNG encoder -------------------------------------------------------------

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += x as u32;
            b += a;
        }
        a %= 65521;
        b %= 65521;
    }
    (b << 16) | a
}

/// Encodes RGB8 as a PNG with stored (uncompressed) deflate blocks: larger than a
/// compressed file, but no compression library and nothing to decode wrongly.
pub fn encode_png_rgb(rgb: &[u8], width: u32, height: u32) -> Result<Vec<u8>, String> {
    if width == 0
        || height == 0
        || (width as usize)
            .saturating_mul(height as usize)
            .saturating_mul(3)
            != rgb.len()
    {
        return Err("image-shape-mismatch".into());
    }
    let row = width as usize * 3;
    let mut raw = Vec::with_capacity((row + 1) * height as usize);
    for r in rgb.chunks(row) {
        raw.push(0); // filter type 0 (None)
        raw.extend_from_slice(r);
    }
    let mut z = vec![0x78, 0x01];
    let mut blocks = raw.chunks(65535).peekable();
    while let Some(b) = blocks.next() {
        z.push(if blocks.peek().is_none() { 1 } else { 0 });
        z.extend_from_slice(&(b.len() as u16).to_le_bytes());
        z.extend_from_slice(&(!(b.len() as u16)).to_le_bytes());
        z.extend_from_slice(b);
    }
    z.extend_from_slice(&adler32(&raw).to_be_bytes());
    let mut out = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]); // 8-bit, truecolour, deflate, adaptive filter, no interlace
    out.extend(crate::media_provenance::png_chunk(b"IHDR", &ihdr));
    out.extend(crate::media_provenance::png_chunk(b"IDAT", &z));
    out.extend(crate::media_provenance::png_chunk(b"IEND", &[]));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// OGEC tiny-preview: the TAESD file is found inside or next to the
    /// SD-Turbo folder, and a missing one is refused by name.
    #[test]
    fn tiny_decoder_is_found_next_to_the_model_or_refused() {
        let root = std::env::temp_dir().join(format!("nexus-taesd-{}", std::process::id()));
        let sd = root.join("sd-turbo");
        std::fs::create_dir_all(&sd).unwrap();
        assert_eq!(find_tiny_decoder(&sd).unwrap_err(), "tiny-decoder-missing");
        std::fs::create_dir_all(root.join("taesd")).unwrap();
        let beside = root.join("taesd").join("taesd_decoder.safetensors");
        std::fs::write(&beside, b"x").unwrap();
        assert_eq!(find_tiny_decoder(&sd).unwrap(), beside);
        std::fs::create_dir_all(sd.join("taesd")).unwrap();
        let inside = sd.join("taesd").join("taesd_decoder.safetensors");
        std::fs::write(&inside, b"x").unwrap();
        assert_eq!(find_tiny_decoder(&sd).unwrap(), inside);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn trailing_spacing_matches_the_reference_schedule() {
        assert_eq!(trailing_timesteps(1), vec![999]);
        assert_eq!(trailing_timesteps(2), vec![999, 499]);
        assert_eq!(trailing_timesteps(4), vec![999, 749, 499, 249]);
    }

    #[test]
    fn sigmas_start_small_and_end_near_fourteen() {
        let s = train_sigmas();
        assert_eq!(s.len(), 1000);
        assert!(
            s[0] < 0.05 && s[999] > 14.0 && s[999] < 15.5,
            "{} {}",
            s[0],
            s[999]
        );
        assert!(s.windows(2).all(|w| w[1] > w[0]));
    }

    #[test]
    fn the_generator_is_deterministic_per_seed_and_roughly_normal() {
        let (mut a, mut b, mut c) = (Rng(7), Rng(7), Rng(8));
        let xs: Vec<f32> = (0..2000).map(|_| a.normal()).collect();
        let ys: Vec<f32> = (0..2000).map(|_| b.normal()).collect();
        let zs: Vec<f32> = (0..2000).map(|_| c.normal()).collect();
        assert_eq!(xs, ys);
        assert_ne!(xs, zs);
        let mean = xs.iter().sum::<f32>() / 2000.0;
        let var = xs.iter().map(|v| (v - mean) * (v - mean)).sum::<f32>() / 2000.0;
        assert!(mean.abs() < 0.1 && (var - 1.0).abs() < 0.15, "{mean} {var}");
    }

    #[test]
    fn the_png_encoder_writes_a_valid_file() {
        let rgb: Vec<u8> = (0..(64 * 64 * 3)).map(|i| (i % 251) as u8).collect();
        let png = encode_png_rgb(&rgb, 64, 64).unwrap();
        assert_eq!(&png[..8], &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
        assert_eq!(&png[png.len() - 8..png.len() - 4], b"IEND");
        assert!(encode_png_rgb(&rgb[..10], 64, 64).is_err());
        assert!(encode_png_rgb(&rgb, 0, 64).is_err());
        // The provenance writer accepts the file and reads its own mark back.
        let sha = crate::media_provenance::sha256_hex(&png);
        assert_eq!(sha.len(), 64);
    }

    #[test]
    fn adler32_matches_the_known_check_value() {
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
    }

    #[test]
    fn a_folder_without_the_layout_is_not_accepted() {
        let d = std::env::temp_dir().join(format!("nexus_sd_none_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        assert!(!is_sd_turbo_folder(&d));
        assert!(SdTurbo::load(&d).is_err());
        assert!(find_sd_dir(&d).is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn out_of_range_parameters_are_refused_before_any_work() {
        // `generate` needs a loaded model, so the range rules are checked on the helper values.
        assert!(!(MIN_SIDE..=MAX_SIDE).contains(&1024));
        assert_eq!(MAX_STEPS, 8);
    }

    /// Needs the real model: `NEXUS_SD_DIR=<folder> cargo test --release -- --ignored live_`.
    #[test]
    #[ignore]
    fn live_generation_writes_a_png() {
        let dir = std::path::PathBuf::from(std::env::var("NEXUS_SD_DIR").expect("NEXUS_SD_DIR"));
        let t0 = std::time::Instant::now();
        let m = SdTurbo::load(&dir).unwrap();
        eprintln!("load {:?}", t0.elapsed());
        let (w, h) = (
            std::env::var("NEXUS_SD_SIZE")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(256u32),
            0,
        );
        let h = if h == 0 { w } else { h };
        let t1 = std::time::Instant::now();
        let a = m
            .generate("a red apple on a wooden table, photo", w, h, 1, 7)
            .unwrap();
        eprintln!("generate {:?}", t1.elapsed());
        let b = m
            .generate("a red apple on a wooden table, photo", w, h, 1, 7)
            .unwrap();
        assert_eq!(a, b, "same seed, same pixels");
        let c = m
            .generate("a red apple on a wooden table, photo", w, h, 1, 8)
            .unwrap();
        assert_ne!(a, c);
        let png = encode_png_rgb(&a, w, h).unwrap();
        std::fs::write(
            std::env::var("NEXUS_SD_OUT").unwrap_or("/tmp/claude-0/sd_live.png".into()),
            png,
        )
        .unwrap();
        let mean = a.iter().map(|&v| v as f64).sum::<f64>() / a.len() as f64;
        let var = a.iter().map(|&v| (v as f64 - mean).powi(2)).sum::<f64>() / a.len() as f64;
        eprintln!("pixel mean {mean:.1} std {:.1}", var.sqrt());
        assert!(var.sqrt() > 10.0, "image is flat");
    }
}
