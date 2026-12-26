// =============================================================================
// Security references in this file: CWE-20, CWE-22, CWE-59, CWE-400, CWE-754, NIST SI-7 (cited in the comments below).
//
// File: crates/nexus-runtime/src/image_diffusion_sana.rs
// @security CWE-20 (request and config checked), CWE-400 (sizes capped), CWE-59 (links refused), NIST SI-7 (hash)
// Purpose: LTX-E31 step 1 (docs/roadmap/LTX-CONCEPTS-PLAN.md): native text-to-image with NVIDIA's Sana-Sprint, a
//          diffusion transformer that paints 1,024 pixels in two steps. OPT-IN: `NEXUS_SANA=1` and an installed
//          folder; nothing is downloaded or bundled (docs/features/native-sana.md).
// Parts:   `text` (Gemma 2 2B on the runtime's own text engine), `transformer`, `sampler`, `decoder`, `weights`;
//          the kernels are the shared ones in `sd_blocks` (`conv`, `planes`).
// Inputs:  a diffusers-layout folder on the person's disk (transformer, vae, text_encoder, tokenizer) and a request
//          (prompt, size, steps, guidance, seed). The request is untrusted.
// Outputs: RGB8 pixels (`width * height * 3`).
// Trust boundary: the request comes from a client; configs, tokenizer and weights from disk (untrusted data).
// Security controls:
//   - CWE-20: the request is range-checked first; every config value is an allow-listed constant or range-checked.
//   - CWE-400: file-size caps, sides <= 1,024, steps <= 4, guidance <= 20, at most 300 text tokens.
//   - CWE-22 / CWE-59: only fixed sub-paths of the chosen folder are read; linked files and folders are refused.
//   - CWE-502 / CWE-119: weights go through the bounds-checked safetensors readers (no pickle, no `unsafe` here).
//   - NIST SI-7: SHA-256 of the transformer file is computed while it streams (provenance of generated media).
//   - CWE-532: the prompt is never logged. Offline; no network.
// Licences: the transformer and the autoencoder are Apache-2.0 by their model card, the text encoder is under the
//   Gemma Terms of Use. The person fetches the weights and accepts the terms; NEXUS never ships them.
// Dependencies: candle-core, tokenizers, serde_json (already in the workspace; no new crate).
// =============================================================================

mod decoder;
mod sampler;
mod text;
mod transformer;
mod weights;

use std::path::{Path, PathBuf};

use candle_core::{Device, Tensor};

use crate::image_diffusion_candle::{e2s, read_capped, Rng};
use crate::image_diffusion_sdxl::read_safetensors_f32_where;
use decoder::{Decoder, LATENT, SCALE};
use text::TextEncoder;
use transformer::{Spec, Transformer};
use weights::Weights;

pub use sampler::MAX_STEPS;

/// Smallest and largest side in pixels; sides are multiples of 64.
pub const SIDES: std::ops::RangeInclusive<u32> = 256..=1024;
/// Steps when the request names none (the authors' default).
pub const DEFAULT_STEPS: u32 = 2;
/// Guidance when the request names none (the authors' default).
pub const DEFAULT_GUIDANCE: f64 = 4.5;
/// Largest guidance accepted.
pub const MAX_GUIDANCE: f64 = 20.0;
/// What the model reads for a guidance of 1 (`guidance_embeds_scale`).
const GUIDANCE_SCALE: f64 = 0.1;
/// File-size caps (CWE-400): the 1.6B transformer in half precision is 3.2 GB, the autoencoder 1.3 GB.
const MAX_TRANSFORMER_FILE: u64 = 7_000_000_000;
const MAX_AUTOENCODER_FILE: u64 = 1_500_000_000;
/// The one weight-file name of a diffusers component.
const WEIGHTS: &str = "diffusion_pytorch_model.safetensors";

/// One picture to paint.
#[derive(Clone, Copy, Debug)]
pub struct SanaRequest<'a> {
    pub prompt: &'a str,
    pub width: u32,
    pub height: u32,
    pub steps: u32,
    pub guidance: f64,
    pub seed: u64,
}

impl SanaRequest<'_> {
    /// Refuses what the model cannot paint, as a named code (CWE-20, CWE-400).
    ///
    /// # Errors
    /// `prompt-length-invalid`, `size-unsupported`, `steps-out-of-range` or `guidance-out-of-range`.
    pub fn check(&self) -> Result<(), String> {
        if self.prompt.trim().is_empty() || self.prompt.chars().count() > 2000 {
            return Err("prompt-length-invalid".into());
        }
        let side_ok = |s: u32| SIDES.contains(&s) && s.is_multiple_of(64);
        if !side_ok(self.width) || !side_ok(self.height) {
            return Err(format!(
                "size-unsupported:this backend makes multiples of 64 from {} to {}",
                SIDES.start(),
                SIDES.end()
            ));
        }
        if !(1..=MAX_STEPS).contains(&self.steps) {
            return Err(format!("steps-out-of-range:1..={MAX_STEPS}"));
        }
        // SECURITY: NaN and infinities fail the range check too.
        if !(1.0..=MAX_GUIDANCE).contains(&self.guidance) {
            return Err(format!("guidance-out-of-range:1.0..={MAX_GUIDANCE}"));
        }
        Ok(())
    }
}

/// A finished picture.
#[derive(Clone, Debug)]
pub struct SanaOutput {
    /// RGB8 pixels, row by row.
    pub pixels: Vec<u8>,
    /// SHA-256 of the transformer file.
    pub model_sha256: String,
}

/// A config file of the folder (at most 64 KiB).
fn config(dir: &Path, part: &str) -> Result<serde_json::Value, String> {
    let bytes = read_capped(&dir.join(part).join("config.json"), 64 * 1024)?;
    serde_json::from_slice(&bytes).map_err(|_| "config-invalid".to_string())
}

/// Whether `dir` is a Sana-Sprint folder this engine can run: every file is there, none is a link, and the
/// transformer's config is one the engine implements. Weights are not opened.
pub fn is_sana_folder(dir: &Path) -> bool {
    // SECURITY: a link could point anywhere (CWE-59).
    let regular =
        |f: &str| std::fs::symlink_metadata(dir.join(f)).is_ok_and(|m| m.file_type().is_file());
    regular(&format!("transformer/{WEIGHTS}"))
        && regular(&format!("vae/{WEIGHTS}"))
        && regular("vae/config.json")
        && regular("text_encoder/config.json")
        && regular("tokenizer/tokenizer.json")
        && config(dir, "transformer").is_ok_and(|c| Spec::from_config(&c).is_ok())
}

/// The first (sorted) sub-folder of `models_dir` whose name starts with `sana` and that [`is_sana_folder`] accepts.
/// Linked folders are skipped (CWE-59).
pub fn find_sana_dir(models_dir: &Path) -> Option<PathBuf> {
    let mut names: Vec<String> = std::fs::read_dir(models_dir)
        .ok()?
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.to_ascii_lowercase().starts_with("sana"))
        .collect();
    names.sort();
    names
        .into_iter()
        .map(|n| models_dir.join(n))
        .find(|p| is_sana_folder(p))
}

/// Seeded unit noise for a picture, one tensor after the other. Public so a reference engine can start from the
/// same numbers.
pub struct Noise {
    rng: Rng,
    size: (usize, usize),
}

impl Noise {
    /// Noise for a `width x height` picture; the same seed gives the same numbers.
    pub fn new(seed: u64, width: u32, height: u32) -> Self {
        Self {
            rng: Rng(seed),
            size: (height as usize / SCALE, width as usize / SCALE),
        }
    }

    /// The next `[1, 32, h, w]` values.
    ///
    /// # Errors
    /// Only if the tensor cannot be made.
    pub fn take(&mut self) -> candle_core::Result<Tensor> {
        let (h, w) = self.size;
        let values: Vec<f32> = (0..LATENT * h * w).map(|_| self.rng.normal()).collect();
        Tensor::from_vec(values, (1, LATENT, h, w), &Device::Cpu)
    }
}

/// The denoiser: transformer and sampler.
pub struct SanaDenoiser {
    model: Transformer,
    spec: Spec,
    sha256: String,
}

impl SanaDenoiser {
    /// Loads `transformer/` of a Sana folder.
    ///
    /// # Errors
    /// Fixed codes for a config, file or tensor that does not fit.
    pub fn load(dir: &Path) -> Result<Self, String> {
        let spec = Spec::from_config(&config(dir, "transformer")?)?;
        let file = dir.join("transformer").join(WEIGHTS);
        let (tensors, sha256) =
            read_safetensors_f32_where(&file, MAX_TRANSFORMER_FILE, &Device::Cpu, |_| true)?;
        let model = Transformer::new(spec, Weights::new(tensors)).map_err(e2s)?;
        Ok(Self {
            model,
            spec,
            sha256,
        })
    }

    /// Clean latents for text states ([`SanaText::encode`]), in the autoencoder's scale. `noise` gives unit noise:
    /// the start first, then one tensor between two steps.
    ///
    /// # Errors
    /// Text states of another width, or a failed operation.
    pub fn run(
        &self,
        states: &[f32],
        steps: u32,
        guidance: f64,
        noise: impl FnMut() -> candle_core::Result<Tensor>,
    ) -> Result<Tensor, String> {
        self.run_watched(states, steps, guidance, noise, &mut || {})
    }

    /// [`Self::run`] that calls `step_done` after every step, for the time estimates of the media job planner (LTX-E33).
    fn run_watched(
        &self,
        states: &[f32],
        steps: u32,
        guidance: f64,
        mut noise: impl FnMut() -> candle_core::Result<Tensor>,
        step_done: &mut dyn FnMut(),
    ) -> Result<Tensor, String> {
        let prompt = self.model.prompt(states).map_err(e2s)?;
        let guidance = guidance * GUIDANCE_SCALE;
        sampler::sample(
            steps,
            |_| noise(),
            |x, t| {
                let out = self.model.forward(x, &prompt, t, guidance);
                step_done();
                out
            },
        )
        .map_err(e2s)
    }
}

/// The picture decoder with its scale.
pub struct SanaDecoder {
    model: Decoder,
    scale: f64,
}

impl SanaDecoder {
    /// Loads the decoder half of `vae/` of a Sana folder.
    ///
    /// # Errors
    /// Fixed codes for a config, file or tensor that does not fit.
    pub fn load(dir: &Path) -> Result<Self, String> {
        let c = config(dir, "vae")?;
        // SECURITY: the architecture is written into the code, so the config must name exactly that one (CWE-20).
        let blocks = serde_json::json!([
            "ResBlock",
            "ResBlock",
            "ResBlock",
            "EfficientViTBlock",
            "EfficientViTBlock",
            "EfficientViTBlock"
        ]);
        let same = c["_class_name"].as_str() == Some("AutoencoderDC")
            && c["latent_channels"].as_u64() == Some(LATENT as u64)
            && c["decoder_block_types"] == blocks
            && c["decoder_block_out_channels"]
                == serde_json::json!([128, 256, 512, 512, 1024, 1024])
            && c["decoder_layers_per_block"] == serde_json::json!([3, 3, 3, 3, 3, 3])
            && c["decoder_qkv_multiscales"] == serde_json::json!([[], [], [], [5], [5], [5]])
            && c["decoder_norm_types"].as_str() == Some("rms_norm")
            && c["decoder_act_fns"].as_str() == Some("silu")
            && c["upsample_block_type"].as_str() == Some("interpolate")
            && c["attention_head_dim"].as_u64() == Some(32);
        let scale = c["scaling_factor"]
            .as_f64()
            .filter(|s| (0.01..=10.0).contains(s));
        let (true, Some(scale)) = (same, scale) else {
            return Err("sana-config-unsupported".into());
        };
        let (tensors, _) = read_safetensors_f32_where(
            &dir.join("vae").join(WEIGHTS),
            MAX_AUTOENCODER_FILE,
            &Device::Cpu,
            |name| name.starts_with("decoder."),
        )?;
        let model = Decoder::new(Weights::new(tensors)).map_err(e2s)?;
        Ok(Self { model, scale })
    }

    /// Latents of [`SanaDenoiser::run`] to RGB8 pixels, row by row.
    ///
    /// # Errors
    /// Another shape, or a failed operation.
    pub fn run(&self, latents: &Tensor) -> Result<Vec<u8>, String> {
        let picture = (latents / self.scale)
            .and_then(|z| self.model.forward(&z))
            .map_err(e2s)?;
        let (_, _, h, w) = picture.dims4().map_err(e2s)?;
        let v = picture
            .flatten_all()
            .and_then(|v| v.to_vec1::<f32>())
            .map_err(e2s)?;
        let plane = h * w;
        let mut pixels = Vec::with_capacity(3 * plane);
        for i in 0..plane {
            for c in 0..3 {
                // A NaN becomes 0 in the cast, never undefined.
                pixels.push(((v[c * plane + i].clamp(-1.0, 1.0) + 1.0) * 127.5).round() as u8);
            }
        }
        Ok(pixels)
    }
}

/// The text part; see [`text`].
pub struct SanaText(TextEncoder);

impl SanaText {
    /// Loads `text_encoder/` and `tokenizer/` of a Sana folder; `width` is what the transformer reads.
    ///
    /// # Errors
    /// Fixed codes, see [`text::TextEncoder::load`].
    pub fn load(dir: &Path, width: usize) -> Result<Self, String> {
        TextEncoder::load(dir, width).map(Self)
    }

    /// The text states of `prompt`, row by row.
    ///
    /// # Errors
    /// Fixed codes; the prompt is never echoed.
    pub fn encode(&self, prompt: &str) -> Result<Vec<f32>, String> {
        self.0.encode(prompt)
    }
}

/// A loaded Sana-Sprint model.
pub struct SanaPipeline {
    /// The folder it came from.
    pub dir: PathBuf,
    pub text: SanaText,
    pub denoiser: SanaDenoiser,
    pub decoder: SanaDecoder,
}

impl SanaPipeline {
    /// Loads every part of `dir`, one after the other.
    ///
    /// # Errors
    /// See the parts' `load`.
    pub fn load(dir: &Path) -> Result<Self, String> {
        let denoiser = SanaDenoiser::load(dir)?;
        Ok(Self {
            dir: dir.to_path_buf(),
            text: SanaText::load(dir, denoiser.spec.text_width)?,
            decoder: SanaDecoder::load(dir)?,
            denoiser,
        })
    }

    /// Paints one picture.
    ///
    /// # Errors
    /// A refused request first ([`SanaRequest::check`]), then fixed codes of the parts.
    pub fn generate(&self, req: &SanaRequest<'_>) -> Result<SanaOutput, String> {
        self.generate_watched(req, &mut || {})
    }

    /// [`Self::generate`] that calls `step_done` after every denoising step.
    ///
    /// # Errors
    /// As [`Self::generate`].
    pub fn generate_watched(
        &self,
        req: &SanaRequest<'_>,
        step_done: &mut dyn FnMut(),
    ) -> Result<SanaOutput, String> {
        req.check()?;
        let states = self.text.encode(req.prompt)?;
        let mut noise = Noise::new(req.seed, req.width, req.height);
        let latents = self.denoiser.run_watched(
            &states,
            req.steps,
            req.guidance,
            || noise.take(),
            step_done,
        )?;
        Ok(SanaOutput {
            pixels: self.decoder.run(&latents)?,
            model_sha256: self.denoiser.sha256.clone(),
        })
    }
}

/// The loaded model of the opt-in image route (`image_produce.rs`, `NEXUS_SANA=1`); `None` until first use.
pub static ENGINE: std::sync::Mutex<Option<SanaPipeline>> = std::sync::Mutex::new(None);

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> SanaRequest<'static> {
        SanaRequest {
            prompt: "a red boat",
            width: 1024,
            height: 768,
            steps: 2,
            guidance: 4.5,
            seed: 1,
        }
    }

    /// SECURITY: CWE-20 / CWE-400 - every field is refused outside its range, before any model work.
    #[test]
    fn requests_outside_the_limits_are_refused_by_name() {
        assert_eq!(request().check(), Ok(()));
        let long = "x".repeat(2001);
        let cases: [(SanaRequest<'_>, &str); 11] = [
            (
                SanaRequest {
                    prompt: "  ",
                    ..request()
                },
                "prompt-length",
            ),
            (
                SanaRequest {
                    prompt: &long,
                    ..request()
                },
                "prompt-length",
            ),
            (
                SanaRequest {
                    width: 1088,
                    ..request()
                },
                "size",
            ),
            (
                SanaRequest {
                    height: 192,
                    ..request()
                },
                "size",
            ),
            (
                SanaRequest {
                    width: 1000,
                    ..request()
                },
                "size",
            ),
            (
                SanaRequest {
                    height: u32::MAX,
                    ..request()
                },
                "size",
            ),
            (
                SanaRequest {
                    steps: 0,
                    ..request()
                },
                "steps",
            ),
            (
                SanaRequest {
                    steps: 5,
                    ..request()
                },
                "steps",
            ),
            (
                SanaRequest {
                    guidance: 0.5,
                    ..request()
                },
                "guidance",
            ),
            (
                SanaRequest {
                    guidance: f64::NAN,
                    ..request()
                },
                "guidance",
            ),
            (
                SanaRequest {
                    guidance: f64::INFINITY,
                    ..request()
                },
                "guidance",
            ),
        ];
        for (req, code) in cases {
            assert!(req.check().unwrap_err().starts_with(code), "{req:?}");
        }
    }

    #[test]
    fn noise_depends_on_the_seed_alone() {
        let take = |seed| {
            let mut n = Noise::new(seed, 256, 320);
            (n.take().unwrap(), n.take().unwrap())
        };
        let ((a, b), (c, _), (d, _)) = (take(3), take(3), take(4));
        assert_eq!(a.dims(), [1, 32, 10, 8]);
        let v = |t: &Tensor| t.flatten_all().unwrap().to_vec1::<f32>().unwrap();
        assert_eq!(v(&a), v(&c));
        assert_ne!(v(&a), v(&b));
        assert_ne!(v(&a), v(&d));
    }

    /// SECURITY: CWE-59 / CWE-754 - an empty or half-filled folder is not a model.
    #[test]
    fn a_folder_without_every_file_is_not_a_model() {
        let dir = std::env::temp_dir().join(format!("nexus-sana-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sana-x/transformer")).unwrap();
        std::fs::write(dir.join("sana-x/transformer/config.json"), "{}").unwrap();
        assert!(!is_sana_folder(&dir.join("sana-x")));
        assert_eq!(find_sana_dir(&dir), None);
        assert_eq!(find_sana_dir(&dir.join("missing")), None);
        assert!(SanaDenoiser::load(&dir.join("sana-x")).is_err());
        assert!(SanaDecoder::load(&dir.join("sana-x")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
