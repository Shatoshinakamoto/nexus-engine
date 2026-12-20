// =============================================================================
// File: crates/nexus-runtime/src/image_instruct_edit.rs
// Purpose: UNX-RUN-09 G3 / PAR-G3 - instruction editing ("make it winter",
//          "turn the apple green") natively with InstructPix2Pix (Brooks,
//          Holynski, Efros 2023; MIT weights). The model is an SD 1.5-layout
//          U-Net with 8 input channels: the noisy latent plus the latent of the
//          picture to edit. Sampling is DDIM (eta 0) with the paper's two-scale
//          classifier-free guidance:
//            eps = eps(none, none) + s_img * (eps(img, none) - eps(none, none))
//                                  + s_txt * (eps(img, txt) - eps(img, none)).
//          The batch order (text+img, none+img, none+none) and the un-scaled
//          picture latent (VAE posterior mode) follow the diffusers pipeline,
//          so a run with the same starting noise matches it.
// Inputs:  A diffusers folder (`<models>/instruct-pix2pix*`), the instruction
//          text (untrusted), the RGB8 picture (already decoded, size-checked and
//          content-gated by `image_produce.rs`), steps, both scales, seed.
// Outputs: RGB8 pixels of the edited picture, or a fixed refusal string.
// Trust boundary: the instruction and the picture come from the client; the
//          weights are a pinned, SHA-256-checked download (fetch_models.py).
// Security controls:
//   - CWE-20 / CWE-400: size (multiples of 64 in 64..=768), steps (1..=100),
//     both guidance scales (finite, bounded) are checked before any model work;
//     component files are size-capped when read (read_capped).
//   - CWE-22 / CWE-59: the folder is found by name under the models folder only
//     (no client path); safetensors only (no pickle, CWE-502).
//   - CWE-209: errors are fixed strings, no paths or tensor dumps.
// Dependencies: candle (workspace pin) and the vendored SD blocks (exact GELU).
// =============================================================================

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use candle_core::{DType, Device, Module, Tensor};
use candle_nn::VarBuilder;
use candle_transformers::models::stable_diffusion::{
    ddim::DDIMSchedulerConfig, schedulers::SchedulerConfig, schedulers::TimestepSpacing, unet_2d,
    vae,
};
use tokenizers::Tokenizer;

use crate::image_diffusion_candle::{
    build_tokenizer, e2s, read_capped, vae_config, Rng, CLIP_LEN, MAX_SIDE, MAX_TEXT_ENCODER_BYTES,
    MAX_UNET_BYTES, MAX_VAE_BYTES, MIN_SIDE, VAE_SCALE,
};
use crate::sd_blocks::clip;

/// Largest step count.
pub const MAX_STEPS: u32 = 100;
/// Text guidance upper bound (the paper uses 7.5).
pub const MAX_TEXT_GUIDANCE: f64 = 20.0;
/// Picture guidance upper bound (the paper uses 1.0-2.0; 1.5 default).
pub const MAX_IMAGE_GUIDANCE: f64 = 5.0;
pub const DEFAULT_STEPS: u32 = 20;
pub const DEFAULT_TEXT_GUIDANCE: f64 = 7.5;
pub const DEFAULT_IMAGE_GUIDANCE: f64 = 1.5;

/// One loaded engine, kept for the next request (the U-Net is about 3.4 GB as f32).
pub static ENGINE: Mutex<Option<Pix2Pix>> = Mutex::new(None);

/// An instruction edit request.
#[derive(Debug, Clone)]
pub struct EditRequest<'a> {
    pub instruction: &'a str,
    /// RGB8 pixels of the picture, `width * height * 3` bytes.
    pub picture: &'a [u8],
    pub width: u32,
    pub height: u32,
    pub steps: u32,
    pub text_guidance: f64,
    pub image_guidance: f64,
    pub seed: u64,
}

/// Named refusal for out-of-range numbers, or `None`.
pub fn check(req: &EditRequest<'_>) -> Option<String> {
    let (w, h) = (req.width, req.height);
    if !(MIN_SIDE..=MAX_SIDE).contains(&w)
        || !(MIN_SIDE..=MAX_SIDE).contains(&h)
        || w % 64 != 0
        || h % 64 != 0
    {
        return Some(format!(
            "size-unsupported:multiples of 64 from {MIN_SIDE} to {MAX_SIDE}"
        ));
    }
    if req.picture.len() != (w as usize) * (h as usize) * 3 {
        return Some("picture-size-mismatch".into());
    }
    if req.steps == 0 || req.steps > MAX_STEPS {
        return Some(format!("steps-out-of-range:1..={MAX_STEPS}"));
    }
    // SECURITY: NaN/inf fail these range checks too.
    if !(1.0..=MAX_TEXT_GUIDANCE).contains(&req.text_guidance) {
        return Some(format!("guidance-out-of-range:1.0..={MAX_TEXT_GUIDANCE}"));
    }
    if !(1.0..=MAX_IMAGE_GUIDANCE).contains(&req.image_guidance) {
        return Some(format!(
            "image-guidance-out-of-range:1.0..={MAX_IMAGE_GUIDANCE}"
        ));
    }
    if req.instruction.trim().is_empty() || req.instruction.chars().count() > 2000 {
        return Some("prompt-length-invalid".into());
    }
    None
}

fn read_json(path: &Path) -> Option<serde_json::Value> {
    serde_json::from_slice(&read_capped(path, 64 * 1024).ok()?).ok()
}

fn weight_file(dir: &Path, sub: &str, name: &str) -> Option<PathBuf> {
    [
        format!("{name}.safetensors"),
        format!("{name}.fp16.safetensors"),
    ]
    .into_iter()
    .map(|f| dir.join(sub).join(f))
    .find(|p| p.is_file())
}

/// True when `dir` is an InstructPix2Pix-style diffusers folder: an 8-input-channel U-Net with 768-wide cross
/// attention (SD 1.5 layout) and all components present.
pub fn is_pix2pix_folder(dir: &Path) -> bool {
    let files = weight_file(dir, "text_encoder", "model").is_some()
        && weight_file(dir, "unet", "diffusion_pytorch_model").is_some()
        && weight_file(dir, "vae", "diffusion_pytorch_model").is_some()
        && ["tokenizer/vocab.json", "tokenizer/merges.txt"]
            .iter()
            .all(|f| dir.join(f).is_file());
    files
        && read_json(&dir.join("unet/config.json"))
            .map(|v| {
                v["in_channels"].as_u64() == Some(8)
                    && v["cross_attention_dim"].as_u64() == Some(768)
            })
            .unwrap_or(false)
}

/// The first (sorted) folder under `models_dir` whose name starts with `instruct-pix2pix` and passes
/// [`is_pix2pix_folder`]. Symlinks are not followed out of the folder (CWE-59).
pub fn find_dir(models_dir: &Path) -> Option<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(models_dir)
        .ok()?
        .flatten()
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("instruct-pix2pix")
        })
        .map(|e| e.path())
        .collect();
    v.sort();
    v.into_iter().find(|d| is_pix2pix_folder(d))
}

/// SD 1.5 U-Net layout (heads 8 everywhere, 768-wide context, no linear projection).
fn sd15_unet_config() -> unet_2d::UNet2DConditionModelConfig {
    let bc = |out_channels, use_cross_attn, attention_head_dim| unet_2d::BlockConfig {
        out_channels,
        use_cross_attn,
        attention_head_dim,
    };
    unet_2d::UNet2DConditionModelConfig {
        blocks: vec![
            bc(320, Some(1), 8),
            bc(640, Some(1), 8),
            bc(1280, Some(1), 8),
            bc(1280, None, 8),
        ],
        center_input_sample: false,
        cross_attention_dim: 768,
        downsample_padding: 1,
        flip_sin_to_cos: true,
        freq_shift: 0.,
        layers_per_block: 2,
        mid_block_scale_factor: 1.,
        norm_eps: 1e-5,
        norm_num_groups: 32,
        sliced_attention_size: None,
        use_linear_projection: false,
    }
}

fn component(
    path: Option<PathBuf>,
    cap: u64,
    device: &Device,
    what: &str,
) -> Result<(VarBuilder<'static>, String), String> {
    let path = path.ok_or_else(|| format!("{what}-weights-missing"))?;
    let bytes = read_capped(&path, cap)?;
    let sha = crate::media_provenance::sha256_hex(&bytes);
    let vb = VarBuilder::from_buffered_safetensors(bytes, DType::F32, device)
        .map_err(|_| format!("{what}-weights-invalid"))?;
    Ok((vb, sha))
}

/// The loaded InstructPix2Pix model.
pub struct Pix2Pix {
    tokenizer: Tokenizer,
    bos: u32,
    eos: u32,
    text_model: clip::ClipTextTransformer,
    unet: crate::unet_deepcache::DeepCacheUNet,
    vae: vae::AutoEncoderKL,
    /// The same VAE file's encoder, returning the posterior mode.
    encoder: crate::sd_blocks::vae_encoder::VaeMeanEncoder,
    device: Device,
    steps_offset: usize,
    /// SHA-256 of the U-Net weight file (provenance).
    pub model_sha256: String,
}

impl Pix2Pix {
    /// Loads a folder accepted by [`is_pix2pix_folder`].
    pub fn load(dir: &Path) -> Result<Self, String> {
        if !is_pix2pix_folder(dir) {
            return Err("not-an-instruct-pix2pix-folder".into());
        }
        let sched = read_json(&dir.join("scheduler/scheduler_config.json")).unwrap_or_default();
        // SECURITY: only epsilon prediction is run (fail closed on anything else, CWE-20).
        if sched["prediction_type"].as_str().unwrap_or("epsilon") != "epsilon" {
            return Err("prediction-type-unsupported".into());
        }
        let steps_offset = sched["steps_offset"].as_u64().unwrap_or(1).min(10) as usize;
        let device = Device::Cpu;
        // SD 1.5 pads with the end token (not "!" as SD 2 does).
        let (tokenizer, bos, eos, _pad) = build_tokenizer(dir)?;
        let (vb, _) = component(
            weight_file(dir, "text_encoder", "model"),
            MAX_TEXT_ENCODER_BYTES,
            &device,
            "text-encoder",
        )?;
        // OpenAI CLIP ViT-L/14 text tower: quick_gelu, exactly as transformers runs it.
        let text_model = clip::ClipTextTransformer::new(vb, &clip::Config::v1_5()).map_err(e2s)?;
        let (vb, model_sha256) = component(
            weight_file(dir, "unet", "diffusion_pytorch_model"),
            MAX_UNET_BYTES,
            &device,
            "unet",
        )?;
        let unet =
            crate::unet_deepcache::DeepCacheUNet::new_with_gelu(vb, 8, 4, sd15_unet_config(), true)
                .map_err(e2s)?;
        let (vb, _) = component(
            weight_file(dir, "vae", "diffusion_pytorch_model"),
            MAX_VAE_BYTES,
            &device,
            "vae",
        )?;
        let encoder = crate::sd_blocks::vae_encoder::VaeMeanEncoder::new(
            vb.clone(),
            &[128, 256, 512, 512],
            2,
            32,
            4,
        )
        .map_err(e2s)?;
        let vae = vae::AutoEncoderKL::new(vb, 3, 3, vae_config()).map_err(e2s)?;
        Ok(Self {
            tokenizer,
            bos,
            eos,
            text_model,
            unet,
            vae,
            encoder,
            device,
            steps_offset,
            model_sha256,
        })
    }

    fn embed(&self, text: &str) -> Result<Tensor, String> {
        let enc = self
            .tokenizer
            .encode(text, false)
            .map_err(|_| "tokenize-failed".to_string())?;
        let mut ids = vec![self.bos];
        ids.extend(enc.get_ids().iter().copied().take(CLIP_LEN - 2));
        ids.push(self.eos);
        ids.resize(CLIP_LEN, self.eos);
        let t = Tensor::new(ids.as_slice(), &self.device)
            .and_then(|t| t.unsqueeze(0))
            .map_err(e2s)?;
        self.text_model.forward(&t).map_err(e2s)
    }

    /// The starting noise for a seed: the same SplitMix64/Box-Muller normals as the other native image paths
    /// (`(1, 4, h/8, w/8)`, row-major), so a reference run can be fed the identical tensor.
    pub fn start_noise(seed: u64, width: u32, height: u32) -> Vec<f32> {
        let mut rng = Rng(seed);
        (0..4 * (width / 8) as usize * (height / 8) as usize)
            .map(|_| rng.normal())
            .collect()
    }

    /// Edits the picture. Returns RGB8 pixels of the same size.
    pub fn edit(&self, req: &EditRequest<'_>) -> Result<Vec<u8>, String> {
        if let Some(r) = check(req) {
            return Err(r);
        }
        let (w, h) = (req.width as usize, req.height as usize);
        let (lw, lh) = (w / 8, h / 8);
        // Text conditions: [instruction, empty, empty] (diffusers order).
        let cond = self.embed(req.instruction)?;
        let uncond = self.embed("")?;
        let text = Tensor::cat(&[&cond, &uncond, &uncond], 0).map_err(e2s)?;
        // Picture latent: VAE posterior MODE, not scaled (as the model was trained).
        let img = Tensor::from_vec(req.picture.to_vec(), (h, w, 3), &self.device)
            .and_then(|t| t.permute((2, 0, 1)))
            .and_then(|t| t.to_dtype(DType::F32))
            .and_then(|t| (t / 127.5)? - 1.0)
            .and_then(|t| t.unsqueeze(0))
            .map_err(e2s)?;
        let img_lat = self.encoder.encode_mean(&img).map_err(e2s)?;
        let zeros = img_lat.zeros_like().map_err(e2s)?;
        let img_cond = Tensor::cat(&[&img_lat, &img_lat, &zeros], 0).map_err(e2s)?;
        let mut sched = DDIMSchedulerConfig {
            steps_offset: self.steps_offset,
            timestep_spacing: TimestepSpacing::Leading,
            eta: 0.0,
            ..Default::default()
        }
        .build(req.steps as usize)
        .map_err(e2s)?;
        let noise = Self::start_noise(req.seed, req.width, req.height);
        let mut x = (Tensor::from_vec(noise, (1, 4, lh, lw), &self.device).map_err(e2s)?
            * sched.init_noise_sigma())
        .map_err(e2s)?;
        let timesteps = sched.timesteps().to_vec();
        for &t in &timesteps {
            let lat3 = Tensor::cat(&[&x, &x, &x], 0).map_err(e2s)?;
            let lat3 = sched.scale_model_input(lat3, t).map_err(e2s)?;
            let input = Tensor::cat(&[&lat3, &img_cond], 1).map_err(e2s)?;
            let out = self
                .unet
                .forward_pass(
                    &input,
                    t as f64,
                    &text,
                    crate::unet_deepcache::UNetPass::Full,
                    None,
                )
                .map_err(e2s)?;
            let p = out.chunk(3, 0).map_err(e2s)?;
            let (e_txt, e_img, e_none) = (&p[0], &p[1], &p[2]);
            let eps = (e_none
                + ((e_txt - e_img).map_err(e2s)? * req.text_guidance).map_err(e2s)?
                + ((e_img - e_none).map_err(e2s)? * req.image_guidance).map_err(e2s)?)
            .map_err(e2s)?;
            x = sched.step(&eps, t, &x).map_err(e2s)?;
        }
        let img = self
            .vae
            .decode(&(x / VAE_SCALE).map_err(e2s)?)
            .map_err(e2s)?;
        let img = ((img / 2.0).map_err(e2s)? + 0.5)
            .and_then(|i| i.clamp(0f32, 1f32))
            .and_then(|i| i * 255.0)
            .and_then(|i| i.round())
            .and_then(|i| i.to_dtype(DType::U8))
            .map_err(e2s)?;
        let px = img
            .squeeze(0)
            .and_then(|i| i.permute((1, 2, 0)))
            .and_then(|i| i.flatten_all())
            .and_then(|i| i.to_vec1::<u8>())
            .map_err(e2s)?;
        if px.len() != w * h * 3 {
            return Err("unexpected-image-shape".into());
        }
        Ok(px)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(px: &[u8]) -> EditRequest<'_> {
        EditRequest {
            instruction: "make it snowy",
            picture: px,
            width: 64,
            height: 64,
            steps: 10,
            text_guidance: 7.5,
            image_guidance: 1.5,
            seed: 1,
        }
    }

    #[test]
    fn limits_are_named() {
        let px = vec![0u8; 64 * 64 * 3];
        assert!(check(&req(&px)).is_none());
        assert!(check(&EditRequest {
            width: 96,
            ..req(&px)
        })
        .unwrap()
        .starts_with("size"));
        assert!(check(&EditRequest {
            picture: &px[..10],
            ..req(&px)
        })
        .unwrap()
        .starts_with("picture-size"));
        assert!(check(&EditRequest {
            steps: 0,
            ..req(&px)
        })
        .unwrap()
        .starts_with("steps"));
        assert!(check(&EditRequest {
            text_guidance: f64::NAN,
            ..req(&px)
        })
        .unwrap()
        .starts_with("guidance"));
        assert!(check(&EditRequest {
            image_guidance: 9.0,
            ..req(&px)
        })
        .unwrap()
        .starts_with("image-guidance"));
        assert!(check(&EditRequest {
            instruction: " ",
            ..req(&px)
        })
        .unwrap()
        .starts_with("prompt"));
    }

    #[test]
    fn noise_is_seeded_and_sized() {
        let a = Pix2Pix::start_noise(7, 64, 128);
        assert_eq!(a.len(), 4 * 8 * 16);
        assert_eq!(a, Pix2Pix::start_noise(7, 64, 128));
        assert_ne!(a, Pix2Pix::start_noise(8, 64, 128));
    }

    #[test]
    fn a_folder_without_an_8_channel_unet_is_not_taken() {
        let d = std::env::temp_dir().join(format!("nexus_p2p_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("instruct-pix2pix/unet")).unwrap();
        std::fs::write(
            d.join("instruct-pix2pix/unet/config.json"),
            br#"{"in_channels":4,"cross_attention_dim":768}"#,
        )
        .unwrap();
        assert!(find_dir(&d).is_none());
        let _ = std::fs::remove_dir_all(&d);
    }
}
