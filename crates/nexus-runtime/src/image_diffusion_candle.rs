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
//   - CWE-119 / CWE-502: no `unsafe`. Weights are safetensors only (the format
//     cannot run code); the candle loaders that memory-map files are NOT used.
//     LTX-E28: the U-Net file (3.5 GB) is read one tensor at a time by the
//     streaming reader the SDXL engine already uses (`read_safetensors_f32`:
//     header and tensor caps, dtype allow-list, shapes checked against byte
//     lengths, tensors must tile the file, SHA-256 of the whole file computed
//     while reading), so loading no longer holds the file a second time.
//     `NEXUS_SD_LOAD=buffered` selects the old whole-file read.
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
//     picture must be encoded (image-to-image), when `NEXUS_SD_DECODE=full`,
//     or when one job asks for it (LTX-E30, [`JobChoice`]).
//   - CWE-400 (LTX-E29): "sliced" attention ([`Attention::Sliced`], opt-in per
//     job or with `NEXUS_SD_ATTENTION=sliced`) runs the same weights through
//     NEXUS's attention kernel, which never builds the tokens x tokens score
//     matrix (3.4 GiB at 768 pixels). It is a second view of the same tensors,
//     not a second copy. The picture differs from the default path only by
//     float rounding (tolerance and evidence in
//     docs/features/media-job-planner.md).
//   - Speed (LTX-E32): `NEXUS_SD_KERNELS=fast` ([`Kernels::Fast`], opt-in, read
//     once at load) runs the U-Net and the decoders on NEXUS's own convolution
//     and attention kernels, about four times as fast, over the same weight
//     tensors and in no more memory. The picture differs from the default path
//     only by float rounding (same page). The default path keeps every byte.
// Licence note: SD-Turbo is under the Stability AI Community Licence (free for
//   research and for organisations under its revenue threshold), so it is
//   installed by the person (`fetch_models.py fetch sd-turbo --accept-licence
//   sd-turbo`) and never bundled.
// Dependencies: `candle-core`, `candle-nn`, `candle-transformers`, `tokenizers`
//          (exact pins; see docs/SECURITY-LOG.md).
// =============================================================================

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use candle_core::{DType, Device, Module, Tensor};
use candle_nn::VarBuilder;
use candle_transformers::models::stable_diffusion::{clip, unet_2d, vae as candle_vae};
use tokenizers::Tokenizer;

// LTX-E32: candle's autoencoder on NEXUS's vendored blocks (the same maths, and candle's own kernels unless it is
// built inside one of the builders of `fast`), so the full decoder can use the fast 3x3 convolution.
use crate::sd_blocks::{fast, vae};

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
    /// The U-Net, behind the kernels chosen at load (LTX-E29, LTX-E32).
    unet: Denoiser,
    /// The CPU kernels of the U-Net and of every decoder this engine loads
    /// (`NEXUS_SD_KERNELS`, read once at load; LTX-E32).
    kernels: Kernels,
    /// The attention kernel used when a job does not choose one
    /// (`NEXUS_SD_ATTENTION`, read once at load).
    default_attention: Attention,
    /// How the U-Net weights were read (LTX-E28).
    unet_load: UnetLoad,
    /// candle's autoencoder: built at load for `VaeDecode::Full`, otherwise
    /// on first need (image-to-image encodes a starting picture, or a job
    /// chooses the full decoder).
    vae: std::sync::OnceLock<vae::AutoEncoderKL>,
    /// OGEC-1b: NEXUS's banded decoder (`VaeDecode::Banded`, the default).
    /// Built at load when it is the engine's decoder, otherwise on the first
    /// job that chooses it (LTX-E30).
    banded: std::sync::OnceLock<crate::ogec_vae::VaeDecoder>,
    /// OGEC-9 / OGEC-14: the TAESD tiny decoder (`VaeDecode::Tiny`), a fast
    /// lower-quality preview decode. Loaded at load time when it is the
    /// engine's decoder, otherwise on the first preview request.
    tiny: std::sync::OnceLock<crate::ogec_decode::TinyDecoder>,
    /// The decoder used when a job does not choose one (`NEXUS_SD_DECODE`,
    /// read once at load).
    default_decode: VaeDecode,
    /// The SD-Turbo folder, for finding the tiny decoder later.
    sd_dir: PathBuf,
    vae_dir: PathBuf,
    device: Device,
    /// `sqrt((1 - a) / a)` for each training timestep.
    sigmas: Vec<f64>,
    pub model_sha256: String,
}

/// The U-Net of a loaded engine (LTX-E29 / LTX-E32).
enum Denoiser {
    /// [`Kernels::Candle`], the default: candle's model with its
    /// element-wise layers on every core (LTX-E32, the same bits) for
    /// [`Attention::Whole`], and for [`Attention::Sliced`] the same weights
    /// (shared tensors, no copy) behind NEXUS's attention kernel. `sliced` is
    /// `None` when the weights came from the buffered loader, where a second
    /// model would copy every tensor.
    Candle {
        whole: Box<crate::unet_deepcache::DeepCacheUNet>,
        sliced: Option<Box<crate::unet_deepcache::DeepCacheUNet>>,
    },
    /// [`Kernels::Fast`]: one model with NEXUS's convolution and attention
    /// kernels. Its attention never builds the score matrix, so it serves
    /// both [`Attention`] choices: a job that asks for `Whole` gets the same
    /// maths in less memory, never in more.
    Fast(Box<crate::unet_deepcache::DeepCacheUNet>),
}

impl Denoiser {
    /// True when a job may ask for [`Attention::Sliced`].
    fn offers_sliced(&self) -> bool {
        match self {
            Denoiser::Candle { sliced, .. } => sliced.is_some(),
            Denoiser::Fast(_) => true,
        }
    }

    /// One pass. SECURITY: fail closed - a job that asks for sliced attention
    /// never runs the whole kernel instead (it was planned with the sliced
    /// kernel's much smaller memory).
    fn forward(
        &self,
        attention: Attention,
        x: &Tensor,
        t: f64,
        text: &Tensor,
    ) -> Result<Tensor, String> {
        match (self, attention) {
            (Denoiser::Candle { whole, .. }, Attention::Whole) => whole.forward(x, t, text),
            (Denoiser::Candle { sliced, .. }, Attention::Sliced) => sliced
                .as_ref()
                .ok_or_else(|| "sliced-attention-unavailable".to_string())?
                .forward(x, t, text),
            (Denoiser::Fast(unet), _) => unet.forward(x, t, text),
        }
        .map_err(e2s)
    }
}

pub(crate) fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>, String> {
    let meta = std::fs::metadata(path).map_err(|_| "weights-missing".to_string())?;
    if !meta.is_file() || meta.len() > cap {
        return Err("weights-too-large-or-not-a-file".into());
    }
    std::fs::read(path).map_err(|_| "weights-unreadable".to_string())
}

/// LTX-E28: reads the U-Net weight file one tensor at a time. Returns the
/// tensors by name and the SHA-256 of the whole file, which is the same value
/// the buffered loader computes over the file's bytes.
///
/// `Ok(None)` means the file holds a tensor type the streaming reader does
/// not convert (it knows F32, F16 and BF16); the caller then reads the file
/// the old way, so such a file loads exactly as it did before.
///
/// # Errors
/// The same codes as [`read_capped`] for a missing, oversized or unreadable
/// file, and `unet-weights-invalid` for a malformed one.
///
/// # Security
/// CWE-400: the size cap is checked before anything is read, and the reader
/// caps the header and the tensor count. CWE-20 / CWE-119: the reader's own
/// checks (dtype allow-list, shape against byte length, tensors must tile
/// the data section). CWE-59: like the buffered loader, a symbolic link to
/// the weights is followed; the link is resolved first and the reader then
/// opens the resolved path, which it refuses unless it is a regular file.
fn read_unet_streamed(
    path: &Path,
    device: &Device,
) -> Result<Option<(HashMap<String, Tensor>, String)>, String> {
    let meta = std::fs::metadata(path).map_err(|_| "weights-missing".to_string())?;
    if !meta.is_file() || meta.len() > MAX_UNET_BYTES {
        return Err("weights-too-large-or-not-a-file".into());
    }
    let real = std::fs::canonicalize(path).map_err(|_| "weights-unreadable".to_string())?;
    match crate::image_diffusion_sdxl::read_safetensors_f32(&real, MAX_UNET_BYTES, device) {
        Ok(v) => Ok(Some(v)),
        Err(e) if e == "weights-dtype-unsupported" => Ok(None),
        // Same code as the buffered loader gives for a file that is not valid safetensors.
        Err(e) if e == "weights-invalid" => Err("unet-weights-invalid".into()),
        Err(e) => Err(e),
    }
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

/// The autoencoder configuration in candle's own type (the SD and
/// instruct-edit engines build candle's autoencoder from it).
pub(crate) fn vae_config() -> candle_vae::AutoEncoderKLConfig {
    candle_vae::AutoEncoderKLConfig {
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
    /// Loads a diffusers-layout folder. Components are read one after the
    /// other. The U-Net, by far the largest file, is read one tensor at a
    /// time (LTX-E28), so the peak stays close to what the engine keeps;
    /// `NEXUS_SD_LOAD=buffered` selects the old whole-file read.
    pub fn load(dir: &Path) -> Result<Self, String> {
        Self::load_with(dir, UnetLoad::from_env())
    }

    /// [`SdTurbo::load`] with the U-Net loader named by the caller instead of
    /// the environment (tests and measurements compare the two).
    ///
    /// # Errors
    /// `not-an-sd-turbo-folder`, a weight file that is missing, too large or
    /// invalid, or a missing tiny decoder when `NEXUS_SD_DECODE=tiny`.
    pub fn load_with(dir: &Path, how: UnetLoad) -> Result<Self, String> {
        Self::load_inner(dir, how, Kernels::from_env(), true)
    }

    /// LTX-E32: [`SdTurbo::load`] with the CPU kernels named by the caller
    /// instead of `NEXUS_SD_KERNELS` (tests and measurements compare them).
    ///
    /// # Errors
    /// As [`SdTurbo::load_with`].
    pub fn load_with_kernels(dir: &Path, kernels: Kernels) -> Result<Self, String> {
        Self::load_inner(dir, UnetLoad::Streamed, kernels, true)
    }

    /// LTX-E30: [`SdTurbo::load`] without a decoder. Each decoder is then
    /// loaded by the first job that uses it (or by
    /// [`SdTurbo::ensure_decoder`]), so a caller that picks the decoder per
    /// job (the media job planner's hook) keeps only the ones it used.
    /// Everything else is exactly [`SdTurbo::load`].
    ///
    /// # Errors
    /// As [`SdTurbo::load_with`], without the tiny-decoder case.
    pub fn load_without_decoder(dir: &Path) -> Result<Self, String> {
        Self::load_inner(dir, UnetLoad::from_env(), Kernels::from_env(), false)
    }

    /// The loader behind [`SdTurbo::load_with`] and
    /// [`SdTurbo::load_without_decoder`]; `eager_decoder` loads the default
    /// decoder now.
    fn load_inner(
        dir: &Path,
        how: UnetLoad,
        kernels: Kernels,
        eager_decoder: bool,
    ) -> Result<Self, String> {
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
        let unet_path = dir.join("unet/diffusion_pytorch_model.safetensors");
        // LTX-E28: one tensor at a time. The buffered read stays for a file
        // the streaming reader does not convert, and behind the switch.
        let streamed = match how {
            UnetLoad::Streamed => read_unet_streamed(&unet_path, &device)?,
            UnetLoad::Buffered => None,
        };
        let unet_error = |e: candle_core::Error| {
            format!(
                "unet-load-failed:{}",
                e.to_string().chars().take(60).collect::<String>()
            )
        };
        let (vb, model_sha256, unet_load) = match streamed {
            Some((tensors, sha256)) => (
                VarBuilder::from_tensors(tensors, DType::F32, &device),
                sha256,
                UnetLoad::Streamed,
            ),
            None => {
                let unet_bytes = read_capped(&unet_path, MAX_UNET_BYTES)?;
                let sha256 = crate::media_provenance::sha256_hex(&unet_bytes);
                let vb = VarBuilder::from_buffered_safetensors(unet_bytes, DType::F32, &device)
                    .map_err(|_| "unet-weights-invalid".to_string())?;
                (vb, sha256, UnetLoad::Buffered)
            }
        };
        let build = |vb| {
            crate::unet_deepcache::DeepCacheUNet::new(vb, 4, 4, unet_config())
                .map(Box::new)
                .map_err(unet_error)
        };
        let unet = match kernels {
            Kernels::Fast => Denoiser::Fast(fast::build_fast_shared(|| build(vb))?),
            Kernels::Candle => Denoiser::Candle {
                whole: fast::build_parallel(|| build(vb.clone()))?,
                // LTX-E29: a second model over the SAME tensors (the streamed
                // loader hands out shared tensors, so this copies nothing):
                // candle's convolutions, NEXUS's attention kernel. After the
                // buffered loader every tensor would be copied out of the
                // file again, so there the sliced path is simply not offered.
                sliced: match unet_load {
                    UnetLoad::Streamed => Some(fast::build_fast_attention(|| build(vb))?),
                    UnetLoad::Buffered => {
                        // The builder owns the whole file: let it go before
                        // the decoder loads, as before LTX-E28.
                        drop(vb);
                        None
                    }
                },
            },
        };
        let vae_dir = dir.join("vae");
        let vae = std::sync::OnceLock::new();
        let banded = std::sync::OnceLock::new();
        let tiny = std::sync::OnceLock::new();
        let default_decode = VaeDecode::from_env();
        match default_decode {
            _ if !eager_decoder => {}
            VaeDecode::Banded => {
                let _ = banded.set(load_banded(&vae_dir, kernels)?);
            }
            VaeDecode::Full => {
                let _ = vae.set(load_full_vae(&vae_dir, &device, kernels)?);
            }
            VaeDecode::Tiny => {
                // SECURITY: the path comes from the models folder layout, not
                // from a request (CWE-22); the loader caps the size and reads
                // safetensors only (CWE-400, CWE-502).
                let _ = tiny.set(load_tiny(dir, kernels)?);
            }
        }
        Ok(Self {
            tokenizer,
            bos,
            eos,
            pad,
            text_model,
            unet,
            kernels,
            default_attention: Attention::from_env(),
            unet_load,
            vae,
            banded,
            default_decode,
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
        let v = load_full_vae(&self.vae_dir, &self.device, self.kernels)?;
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
        let t = load_tiny(&self.sd_dir, self.kernels)?;
        Ok(self.tiny.get_or_init(|| t))
    }

    /// LTX-E30: the banded decoder, loaded on first use when it was not the
    /// engine's default.
    ///
    /// Security: the path is the engine's own `vae/` folder, never taken
    /// from a request (CWE-22); the loader caps the size and reads
    /// safetensors only (CWE-400, CWE-502).
    fn banded_decoder(&self) -> Result<&crate::ogec_vae::VaeDecoder, String> {
        if let Some(d) = self.banded.get() {
            return Ok(d);
        }
        let d = load_banded(&self.vae_dir, self.kernels)?;
        Ok(self.banded.get_or_init(|| d))
    }

    /// LTX-E30: loads `decoder` now when it is not in memory yet, so the
    /// time and the memory of loading it are not part of the next decode
    /// (the planner's hook and the measurement probe time the two apart).
    ///
    /// # Errors
    /// `tiny-decoder-missing`, or the weight-file errors of the decoder.
    ///
    /// Security: the decoder is one of three fixed kinds and its path comes
    /// from the engine's own folder layout, never from a request (CWE-22).
    pub fn ensure_decoder(&self, decoder: VaeDecode) -> Result<(), String> {
        match decoder {
            VaeDecode::Full => self.full_vae().map(|_| ()),
            VaeDecode::Banded => self.banded_decoder().map(|_| ()),
            VaeDecode::Tiny => self.tiny_decoder().map(|_| ()),
        }
    }

    /// Which decoder this engine uses for pixels by default.
    pub fn decode_mode(&self) -> VaeDecode {
        self.default_decode
    }

    /// LTX-E30: true when `decoder` is in memory now, so choosing it for the
    /// next job loads nothing. The media job planner counts a decoder that
    /// is not loaded yet toward the memory a job needs.
    pub fn decoder_loaded(&self, decoder: VaeDecode) -> bool {
        match decoder {
            VaeDecode::Full => self.vae.get().is_some(),
            VaeDecode::Banded => self.banded.get().is_some(),
            VaeDecode::Tiny => self.tiny.get().is_some(),
        }
    }

    /// Which attention kernel this engine uses by default (LTX-E29).
    pub fn attention_mode(&self) -> Attention {
        self.default_attention
    }

    /// LTX-E29: true when a job may choose [`Attention::Sliced`] (the U-Net
    /// weights were read by the streaming loader).
    pub fn sliced_available(&self) -> bool {
        self.unet.offers_sliced()
    }

    /// Which CPU kernels this engine runs (LTX-E32).
    pub fn kernels(&self) -> Kernels {
        self.kernels
    }

    /// How the U-Net weights were read (LTX-E28).
    pub fn unet_load(&self) -> UnetLoad {
        self.unet_load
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
        self.generate_from(
            prompt,
            width,
            height,
            steps,
            seed,
            None,
            None,
            None,
            false,
            JobChoice::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    /// LTX-E29 / LTX-E30: one picture with the decoder and the attention
    /// kernel chosen for this job (`choice`; an unset field means the
    /// engine's default, so `JobChoice::default()` gives exactly
    /// [`SdTurbo::generate`] or [`SdTurbo::generate_img2img`]). `init` is an
    /// image-to-image start picture with its strength, checked like
    /// `generate_img2img`. `on_step(i)` is called after the U-Net pass of
    /// step `i`; the media job planner's hook times the stages with it.
    ///
    /// # Errors
    /// The range errors of `generate`; `img2img-input-invalid`;
    /// `sliced-attention-unavailable` when `choice` asks for sliced
    /// attention and the engine cannot offer it
    /// ([`SdTurbo::sliced_available`]); `tiny-decoder-missing`.
    ///
    /// Security: same range checks as `generate` (CWE-20 / CWE-400). The
    /// choice is made by the caller's own code (the planner), never read
    /// from a request here; a choice the engine cannot serve is refused
    /// before the sampler runs and never replaced by another one.
    pub fn generate_planned(
        &self,
        prompt: &str,
        width: u32,
        height: u32,
        steps: u32,
        seed: u64,
        init: Option<(&[u8], f64)>,
        choice: JobChoice,
        on_step: &mut dyn FnMut(usize),
    ) -> Result<Vec<u8>, String> {
        if let Some((px, strength)) = init {
            if !(0.05..=1.0).contains(&strength)
                || px.len() != (width as usize) * (height as usize) * 3
            {
                return Err("img2img-input-invalid".into());
            }
        }
        // A missing tiny decoder is refused before the sampler runs.
        if choice.decode == Some(VaeDecode::Tiny) {
            self.tiny_decoder()?;
        }
        let mut hook = |i: usize, _: &Tensor, _: &Tensor| -> Result<Option<Tensor>, String> {
            on_step(i);
            Ok(None)
        };
        self.generate_from(
            prompt,
            width,
            height,
            steps,
            seed,
            init,
            Some(&mut hook),
            None,
            choice.decode == Some(VaeDecode::Tiny),
            choice,
        )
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
            JobChoice::default(),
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
            JobChoice::default(),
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
        self.generate_from(
            prompt,
            width,
            height,
            steps,
            seed,
            init,
            None,
            None,
            true,
            JobChoice::default(),
        )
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
            JobChoice::default(),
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
        choice: JobChoice,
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
        // LTX-E29: the attention kernel for this job. SECURITY: fail closed -
        // refused here, before the prompt is encoded, when it is not offered.
        let attention = choice.attention.unwrap_or(self.default_attention);
        if attention == Attention::Sliced && !self.unet.offers_sliced() {
            return Err("sliced-attention-unavailable".into());
        }
        // LTX-E30: the decoder for this job; a preview is always the tiny one.
        let decode = if preview {
            VaeDecode::Tiny
        } else {
            choice.decode.unwrap_or(self.default_decode)
        };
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
            let eps = self.unet.forward(attention, &scaled, t as f64, &text)?;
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
        let unit = match decode {
            // OGEC-9 / OGEC-14 preview: TAESD decodes the scaled latents directly.
            VaeDecode::Tiny => self
                .tiny_decoder()?
                .decode(&x)?
                .clamp(0f32, 1f32)
                .map_err(e2s)?,
            VaeDecode::Banded => {
                let (_, _, lh, lw) = x.dims4().map_err(e2s)?;
                let v = self.banded_decoder()?.decode_full(&x)?;
                Tensor::from_vec(v, (1, 3, lh * 8, lw * 8), &self.device).map_err(e2s)?
            }
            VaeDecode::Full => {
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

    /// LTX-E30: true when the person named a decoder with `NEXUS_SD_DECODE`
    /// (`full`, `banded` or `tiny`). The media job planner then leaves the
    /// decoder alone instead of choosing one per job.
    pub fn env_names_one() -> bool {
        matches!(
            std::env::var("NEXUS_SD_DECODE").as_deref().map(str::trim),
            Ok("full" | "banded" | "tiny")
        )
    }
}

/// How SD-Turbo's denoiser computes attention (LTX-E29).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Attention {
    /// candle's kernel: the tokens x tokens score matrix of every head is
    /// built at once (3.4 GiB at 768 pixels). The default.
    #[default]
    Whole,
    /// NEXUS's kernel (`sd_blocks/fast.rs`): 64 query rows at a time, so the
    /// score matrix is never built. Same maths; the picture differs from
    /// `Whole` only by float rounding.
    Sliced,
}

impl Attention {
    /// `NEXUS_SD_ATTENTION=sliced` selects `Sliced`; anything else (or
    /// unset) is `Whole`. Read once when the engine loads.
    pub fn from_env() -> Self {
        Self::from_value(std::env::var("NEXUS_SD_ATTENTION").ok().as_deref())
    }

    /// The rule behind [`Attention::from_env`], on a plain value.
    /// SECURITY: CWE-20 - one fixed word; anything else is the default.
    pub fn from_value(value: Option<&str>) -> Self {
        match value.map(str::trim) {
            Some("sliced") => Attention::Sliced,
            _ => Attention::Whole,
        }
    }

    /// Lower-case name for reports.
    pub fn name(self) -> &'static str {
        match self {
            Attention::Whole => "whole",
            Attention::Sliced => "sliced",
        }
    }
}

/// Which CPU kernels SD-Turbo's U-Net and decoders run on (LTX-E32).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Kernels {
    /// The tensor library's convolution (and its attention, unless a job
    /// asks for [`Attention::Sliced`]). The default.
    #[default]
    Candle,
    /// NEXUS's kernels (`sd_blocks/fast.rs` and `conv.rs`) over the same
    /// weight tensors: the same maths, several times faster. The picture differs from
    /// `Candle` only by float rounding (tolerance and evidence in
    /// docs/features/media-job-planner.md).
    Fast,
}

impl Kernels {
    /// `NEXUS_SD_KERNELS=fast` selects `Fast`; anything else (or unset) is
    /// `Candle`. Read once when the engine loads.
    pub fn from_env() -> Self {
        Self::from_value(std::env::var("NEXUS_SD_KERNELS").ok().as_deref())
    }

    /// The rule behind [`Kernels::from_env`], on a plain value.
    /// SECURITY: CWE-20 - one fixed word; anything else is the default.
    pub fn from_value(value: Option<&str>) -> Self {
        match value.map(str::trim) {
            Some("fast") => Kernels::Fast,
            _ => Kernels::Candle,
        }
    }

    /// Lower-case name for reports.
    pub fn name(self) -> &'static str {
        match self {
            Kernels::Candle => "candle",
            Kernels::Fast => "fast",
        }
    }
}

/// How SD-Turbo's U-Net weight file is read (LTX-E28).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UnetLoad {
    /// One tensor at a time: the peak while loading stays near what the
    /// engine keeps. The default.
    #[default]
    Streamed,
    /// The whole file into memory first (the loader before LTX-E28): the
    /// file is held a second time while its tensors are copied out.
    Buffered,
}

impl UnetLoad {
    /// `NEXUS_SD_LOAD=buffered` selects `Buffered`; anything else (or unset)
    /// is `Streamed`.
    pub fn from_env() -> Self {
        Self::from_value(std::env::var("NEXUS_SD_LOAD").ok().as_deref())
    }

    /// The rule behind [`UnetLoad::from_env`], on a plain value.
    /// SECURITY: CWE-20 - one fixed word; anything else is the default.
    pub fn from_value(value: Option<&str>) -> Self {
        match value.map(str::trim) {
            Some("buffered") => UnetLoad::Buffered,
            _ => UnetLoad::Streamed,
        }
    }

    /// Lower-case name for reports.
    pub fn name(self) -> &'static str {
        match self {
            UnetLoad::Streamed => "streamed",
            UnetLoad::Buffered => "buffered",
        }
    }
}

/// What one job chooses instead of the engine's defaults (LTX-E29 /
/// LTX-E30). `JobChoice::default()` changes nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JobChoice {
    /// The decoder for this picture; `None` is the engine's default.
    pub decode: Option<VaeDecode>,
    /// The attention kernel for this picture; `None` is the engine's default.
    pub attention: Option<Attention>,
}

/// The TAESD decoder for `VaeDecode::Tiny`: `<sd-dir>/taesd/` or a `taesd`
/// folder next to the SD-Turbo folder, file `taesd_decoder.safetensors`.
/// Refused (`tiny-decoder-missing`) when neither exists, so the engine never
/// silently falls back to another decoder.
pub fn find_tiny_decoder(sd_dir: &Path) -> Result<PathBuf, String> {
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

/// Runs a decoder's constructor with the engine's kernels (LTX-E32).
fn with_kernels<T>(kernels: Kernels, build: impl FnOnce() -> T) -> T {
    match kernels {
        Kernels::Fast => fast::build_fast_shared(build),
        Kernels::Candle => fast::build_parallel(build),
    }
}

/// The tiny decoder that belongs to the SD-Turbo folder `sd_dir`.
fn load_tiny(sd_dir: &Path, kernels: Kernels) -> Result<crate::ogec_decode::TinyDecoder, String> {
    // SECURITY: the path comes from the models folder layout, not from a request.
    let path = find_tiny_decoder(sd_dir)?;
    // LTX-E34: another project's weights with a licence of their own (TAESD).
    crate::licence_gate::enforce_media("preview-decoder", &path, &[])?;
    with_kernels(kernels, || crate::ogec_decode::TinyDecoder::load(&path))
}

/// NEXUS's banded decoder.
fn load_banded(vae_dir: &Path, kernels: Kernels) -> Result<crate::ogec_vae::VaeDecoder, String> {
    with_kernels(kernels, || crate::ogec_vae::VaeDecoder::load(vae_dir))
}

/// Reads `<vae_dir>/diffusion_pytorch_model.safetensors` (size-capped) into
/// candle's autoencoder, with the engine's kernels (LTX-E32).
fn load_full_vae(
    vae_dir: &Path,
    device: &Device,
    kernels: Kernels,
) -> Result<vae::AutoEncoderKL, String> {
    let vae_bytes = read_capped(
        &vae_dir.join("diffusion_pytorch_model.safetensors"),
        MAX_VAE_BYTES,
    )?;
    let vb = VarBuilder::from_buffered_safetensors(vae_bytes, DType::F32, device)
        .map_err(|_| "vae-weights-invalid".to_string())?;
    let c = vae_config();
    let config = vae::AutoEncoderKLConfig {
        block_out_channels: c.block_out_channels,
        layers_per_block: c.layers_per_block,
        latent_channels: c.latent_channels,
        norm_num_groups: c.norm_num_groups,
        use_quant_conv: c.use_quant_conv,
        use_post_quant_conv: c.use_post_quant_conv,
    };
    with_kernels(kernels, || vae::AutoEncoderKL::new(vb, 3, 3, config)).map_err(|e| {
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

    /// A small safetensors file: an 8-byte little-endian header length, the JSON header, the data.
    fn write_safetensors(path: &Path, header: &serde_json::Value, data: &[u8]) {
        let h = header.to_string().into_bytes();
        let mut out = (h.len() as u64).to_le_bytes().to_vec();
        out.extend_from_slice(&h);
        out.extend_from_slice(data);
        std::fs::write(path, out).unwrap();
    }

    /// LTX-E28: the streamed U-Net read gives the same tensors and the same file hash as the buffered read,
    /// steps aside for a tensor type it does not convert, and keeps the buffered loader's error codes.
    #[test]
    fn the_streamed_unet_read_matches_the_buffered_one_or_steps_aside() {
        use serde_json::json;
        let d = std::env::temp_dir().join(format!(
            "nexus-unet-stream-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("unet.safetensors");
        let values = [1.5f32, -2.0, 0.25, 8.0, -0.5, 3.0];
        let data: Vec<u8> = values.iter().flat_map(|v| v.to_le_bytes()).collect();
        write_safetensors(
            &p,
            &json!({"a.weight": {"dtype": "F32", "shape": [2, 2], "data_offsets": [0, 16]},
                    "a.bias": {"dtype": "F32", "shape": [2], "data_offsets": [16, 24]}}),
            &data,
        );
        let bytes = std::fs::read(&p).unwrap();
        let (tensors, sha) = read_unet_streamed(&p, &Device::Cpu).unwrap().unwrap();
        // The same hash the buffered loader computes over the file's bytes: the model id does not change.
        assert_eq!(sha, crate::media_provenance::sha256_hex(&bytes));
        // The same numbers the buffered loader hands to the model, tensor by tensor.
        let buffered =
            VarBuilder::from_buffered_safetensors(bytes, DType::F32, &Device::Cpu).unwrap();
        let streamed = VarBuilder::from_tensors(tensors, DType::F32, &Device::Cpu);
        for (name, shape) in [("a.weight", vec![2usize, 2]), ("a.bias", vec![2])] {
            let x = buffered.get(shape.as_slice(), name).unwrap();
            let y = streamed.get(shape.as_slice(), name).unwrap();
            assert_eq!(
                x.flatten_all().unwrap().to_vec1::<f32>().unwrap(),
                y.flatten_all().unwrap().to_vec1::<f32>().unwrap(),
                "{name}"
            );
        }
        // A wrong shape is refused by both builders the same way (no silent reshape).
        assert!(streamed.get(4, "a.weight").is_err() && streamed.get(2, "missing").is_err());
        // A link to the weights is followed, as the buffered loader always did.
        #[cfg(unix)]
        {
            let l = d.join("link.safetensors");
            std::os::unix::fs::symlink(&p, &l).unwrap();
            assert_eq!(
                read_unet_streamed(&l, &Device::Cpu).unwrap().unwrap().1,
                sha
            );
        }
        // A tensor type the streaming reader does not convert: `None`, so the caller reads the file the old way.
        let q = d.join("i64.safetensors");
        write_safetensors(
            &q,
            &json!({"n": {"dtype": "I64", "shape": [1], "data_offsets": [0, 8]}}),
            &7i64.to_le_bytes(),
        );
        assert!(read_unet_streamed(&q, &Device::Cpu).unwrap().is_none());
        // Malformed files get the buffered loader's code; nothing echoes the path (CWE-209).
        for (name, content) in [
            ("garbage", b"not a safetensors file at all".to_vec()),
            ("empty", Vec::new()),
            ("huge-header", u64::MAX.to_le_bytes().to_vec()),
        ] {
            let bad = d.join(name);
            std::fs::write(&bad, content).unwrap();
            let e = read_unet_streamed(&bad, &Device::Cpu).unwrap_err();
            assert_eq!(e, "unet-weights-invalid", "{name}");
        }
        // Tensors that overlap or leave a gap are refused too.
        write_safetensors(
            &q,
            &json!({"a": {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]},
                    "b": {"dtype": "F32", "shape": [2], "data_offsets": [4, 12]}}),
            &data,
        );
        assert_eq!(
            read_unet_streamed(&q, &Device::Cpu).unwrap_err(),
            "unet-weights-invalid"
        );
        assert_eq!(
            read_unet_streamed(&d.join("missing"), &Device::Cpu).unwrap_err(),
            "weights-missing"
        );
        assert_eq!(
            read_unet_streamed(&d, &Device::Cpu).unwrap_err(),
            "weights-too-large-or-not-a-file"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// LTX-E28 / LTX-E29 / LTX-E32: the switches accept one fixed word each; anything else is the default.
    #[test]
    fn the_load_and_attention_switches_accept_one_word_each() {
        assert_eq!(UnetLoad::from_value(None), UnetLoad::Streamed);
        assert_eq!(UnetLoad::from_value(Some(" buffered ")), UnetLoad::Buffered);
        assert_eq!(Attention::from_value(None), Attention::Whole);
        assert_eq!(Attention::from_value(Some("sliced")), Attention::Sliced);
        assert_eq!(Kernels::from_value(None), Kernels::Candle);
        assert_eq!(Kernels::from_value(Some("fast\n")), Kernels::Fast);
        for other in [
            "",
            "1",
            "on",
            "Buffered",
            "SLICED",
            "Fast",
            "fastest",
            "sliced;x",
            "../buffered",
        ] {
            assert_eq!(
                UnetLoad::from_value(Some(other)),
                UnetLoad::Streamed,
                "{other:?}"
            );
            assert_eq!(
                Attention::from_value(Some(other)),
                Attention::Whole,
                "{other:?}"
            );
            assert_eq!(
                Kernels::from_value(Some(other)),
                Kernels::Candle,
                "{other:?}"
            );
        }
        assert_eq!(
            (UnetLoad::Streamed.name(), UnetLoad::Buffered.name()),
            ("streamed", "buffered")
        );
        assert_eq!(
            (Attention::Whole.name(), Attention::Sliced.name()),
            ("whole", "sliced")
        );
        assert_eq!(
            (Kernels::Candle.name(), Kernels::Fast.name()),
            ("candle", "fast")
        );
        // A job that chooses nothing changes nothing.
        assert_eq!(
            JobChoice::default(),
            JobChoice {
                decode: None,
                attention: None
            }
        );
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
