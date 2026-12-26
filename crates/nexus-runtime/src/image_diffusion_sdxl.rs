// =============================================================================
// Security references in this file: CWE-502, CWE-119, CWE-754, CWE-400, CWE-20, CWE-22, CWE-59, NIST SI-7 (cited in the comments below).
//
// File: crates/nexus-runtime/src/image_diffusion_sdxl.rs
// Purpose: PRC-20 (docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md): native Stable Diffusion XL text-to-image on
//          candle, OPT-IN (nothing in the default image route loads it; see docs/features/native-sdxl.md).
//          candle-transformers 0.11.1 runs SDXL inexactly: its U-Net has no `addition_embed_type = "text_time"`
//          path, so the pooled text embedding and the six size/crop ids never reach the model. This file adds:
//            - the NEXUS-owned U-Net (`unet_deepcache.rs`, the SD 2 U-Net copy) with SDXL's add-embedding,
//            - SDXL's two CLIP text encoders (penultimate hidden states of both, concatenated, plus the pooled and
//              projected output of the second), with the exact GELU the reference runs,
//            - the Euler discrete scheduler SDXL ships with (deterministic, no churn), next to DDIM and UniPC,
//            - a streaming safetensors reader (one tensor at a time, half -> f32) so a 5 GB half-precision U-Net
//              does not need its file AND its f32 copy in memory at once,
//            - a low-memory mode that loads one component at a time (text encoders, U-Net, VAE) for 16 GB boxes.
// Inputs:  a diffusers-layout SDXL folder on the person's disk (text_encoder, text_encoder_2, tokenizer, tokenizer_2,
//          unet, vae, scheduler, model_index.json; full- or half-precision safetensors) and a request (prompt,
//          negative prompt, size, steps, guidance, scheduler, seed). The request is untrusted.
// Outputs: RGB8 pixels (`width * height * 3`).
// Trust boundary: the request comes from a client; the weights and configs from disk (treated as untrusted data).
// Security controls:
//   - CWE-502 / CWE-119: weights are safetensors parsed here with every offset, length, dtype and shape checked
//     (no pickle, no memory map, no `unsafe`); the tensors must tile the data section exactly (no gaps, no
//     overlaps), else the file is refused (fail closed, CWE-754).
//   - CWE-400: file-size caps per component, header <= 100 MiB, tensor count capped, side <= 1024, steps <= 100,
//     guidance <= 20, prompt cut to the 77-token CLIP window, config numbers range-checked.
//   - CWE-20: every config value used to build the graph comes from an allow-list (block types, activation,
//     scheduler, prediction type, beta schedule); unknown values are refused, never guessed.
//   - CWE-22 / CWE-59: only fixed sub-paths of the chosen folder are read; symlinked weight files are refused.
//   - NIST SI-7: SHA-256 of the U-Net file is computed while it streams (provenance for generated media).
//   - Determinism: starting noise from the shared seeded generator; Euler (no churn), DDIM (eta 0) and UniPC add no
//     noise, so the same request gives the same picture.
//   - CWE-532: the prompt is never logged. Offline; no network.
// Dependencies: candle-core / candle-nn / candle-transformers 0.11.1, tokenizers, half 2.7.1, sha2, serde_json (all
//   already in the workspace lockfile; no new crate).
// =============================================================================

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use candle_core::{DType, Device, Module, Tensor};
use candle_nn::VarBuilder;
use candle_transformers::models::stable_diffusion::{
    ddim::DDIMSchedulerConfig,
    schedulers::{PredictionType, Scheduler, SchedulerConfig, TimestepSpacing},
    unet_2d::{BlockConfig, UNet2DConditionModelConfig},
    uni_pc::UniPCSchedulerConfig,
};
use sha2::{Digest, Sha256};
use tokenizers::Tokenizer;

use crate::image_diffusion_candle::{build_tokenizer_in, e2s, read_capped, Rng, MIN_SIDE};
use crate::sd_blocks::clip;
// PRC-20 speed: candle's AutoEncoderKL vendored onto sd_blocks so the decoder can use the fast 3x3 conv.
use crate::sd_blocks::vae;
use crate::unet_deepcache::{AddedCond, DeepCacheUNet, UNetPass};

/// Largest side accepted (SDXL's native size; CWE-400).
pub const MAX_SDXL_SIDE: u32 = 1024;
/// Most denoising steps accepted (CWE-400).
pub const MAX_SDXL_STEPS: u32 = 100;
/// Largest classifier-free guidance scale accepted.
pub const MAX_SDXL_GUIDANCE: f64 = 20.0;
/// File-size caps (CWE-400): the full-precision SDXL U-Net is ~10.3 GB, the second text encoder ~2.8 GB.
const MAX_UNET_FILE: u64 = 11_000_000_000;
const MAX_TEXT_ENCODER_FILE: u64 = 3_000_000_000;
const MAX_VAE_FILE: u64 = 600_000_000;
/// Safetensors header and tensor-count caps (CWE-400).
const MAX_HEADER_BYTES: u64 = 100 * 1024 * 1024;
const MAX_TENSORS: usize = 100_000;
/// CLIP context length.
const CLIP_LEN: usize = 77;

/// The noise schedulers this backend runs (an allow-list; all deterministic).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SdxlScheduler {
    /// Euler discrete, no churn: the scheduler SDXL base ships with (`EulerDiscreteScheduler`).
    Euler,
    /// DDIM, eta = 0.
    Ddim,
    /// UniPC, second order.
    UniPc,
}

impl SdxlScheduler {
    /// Parses `euler`, `ddim` or `unipc` (anything else is refused, CWE-20).
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "euler" | "euler_discrete" => Ok(Self::Euler),
            "ddim" => Ok(Self::Ddim),
            "unipc" | "uni_pc" => Ok(Self::UniPc),
            _ => Err("scheduler-unknown".into()),
        }
    }
}

/// One SDXL text-to-image request.
#[derive(Debug, Clone)]
pub struct SdxlRequest<'a> {
    /// What to draw (untrusted; cut to the CLIP window).
    pub prompt: &'a str,
    /// What to steer away from. Empty means the model's own default: zero embeddings when its `model_index.json`
    /// says `force_zeros_for_empty_prompt` (SDXL base does), as diffusers does without a negative prompt.
    pub negative: &'a str,
    /// Picture size, multiples of 64 in 64..=1024.
    pub width: u32,
    pub height: u32,
    /// Denoising steps, 1..=100.
    pub steps: u32,
    /// Classifier-free guidance scale, 1.0..=20.0 (1.0 = one U-Net pass per step, no guidance).
    pub guidance: f64,
    pub scheduler: SdxlScheduler,
    /// Seed of the starting noise (not a secret).
    pub seed: u64,
}

/// Size/crop conditioning of SDXL (diffusers `original_size`, `crops_coords_top_left`, `target_size`): the
/// defaults (original = target = picture size, no crop) are what diffusers uses when nothing is passed.
fn time_ids(w: u32, h: u32) -> [f32; 6] {
    [h as f32, w as f32, 0.0, 0.0, h as f32, w as f32]
}

// ---------------------------------------------------------------------------------------------------------------
// Streaming safetensors reader
// ---------------------------------------------------------------------------------------------------------------

/// Reads a safetensors file one tensor at a time, converting F16/BF16/F32 to f32. Returns the tensors and the
/// SHA-256 of the whole file (computed while reading).
///
/// # Security
/// CWE-59: a symlink is refused. CWE-400: file and header caps. CWE-20 / CWE-119: dtype allow-list, shape and byte
/// length agree (checked multiplication), tensors must tile the data section exactly in offset order; anything else
/// fails closed with a fixed error code (no path echoed, CWE-209).
pub fn read_safetensors_f32(
    path: &Path,
    cap: u64,
    device: &Device,
) -> Result<(HashMap<String, Tensor>, String), String> {
    read_safetensors_f32_where(path, cap, device, |_| true)
}

/// [`read_safetensors_f32`] that keeps only the tensors whose name `keep` accepts (LTX-E31: an engine that paints
/// needs the decoder half of an autoencoder file). Every tensor is still read, checked and hashed, so the checks
/// and the SHA-256 are the same; only the conversion and the memory are saved.
pub fn read_safetensors_f32_where(
    path: &Path,
    cap: u64,
    device: &Device,
    keep: impl Fn(&str) -> bool,
) -> Result<(HashMap<String, Tensor>, String), String> {
    let meta = std::fs::symlink_metadata(path).map_err(|_| "weights-missing".to_string())?;
    if !meta.file_type().is_file() || meta.len() > cap {
        return Err("weights-too-large-or-not-a-file".into());
    }
    let file_len = meta.len();
    let mut f = std::io::BufReader::with_capacity(
        1 << 20,
        std::fs::File::open(path).map_err(|_| "weights-unreadable".to_string())?,
    );
    let mut hasher = Sha256::new();
    let mut n8 = [0u8; 8];
    f.read_exact(&mut n8)
        .map_err(|_| "weights-invalid".to_string())?;
    hasher.update(n8);
    let n = u64::from_le_bytes(n8);
    // SECURITY: header size bounded and inside the file (CWE-400, CWE-119).
    if !(2..=MAX_HEADER_BYTES).contains(&n) || n.checked_add(8).is_none_or(|e| e > file_len) {
        return Err("weights-invalid".into());
    }
    let mut header = vec![0u8; n as usize];
    f.read_exact(&mut header)
        .map_err(|_| "weights-invalid".to_string())?;
    hasher.update(&header);
    let header: serde_json::Value =
        serde_json::from_slice(&header).map_err(|_| "weights-invalid".to_string())?;
    let obj = header
        .as_object()
        .ok_or_else(|| "weights-invalid".to_string())?;
    if obj.len() > MAX_TENSORS + 1 {
        return Err("weights-invalid".into());
    }
    let data_len = file_len - 8 - n;
    // (begin, end, name, dtype width + kind, shape)
    let mut entries: Vec<(u64, u64, String, &'static str, Vec<usize>)> =
        Vec::with_capacity(obj.len());
    for (name, v) in obj {
        if name == "__metadata__" {
            continue;
        }
        if name.len() > 512 {
            return Err("weights-invalid".into());
        }
        let dtype = match v["dtype"].as_str() {
            Some("F16") => "F16",
            Some("BF16") => "BF16",
            Some("F32") => "F32",
            // SECURITY: dtype allow-list (CWE-20).
            _ => return Err("weights-dtype-unsupported".into()),
        };
        let shape: Vec<usize> = v["shape"]
            .as_array()
            .ok_or_else(|| "weights-invalid".to_string())?
            .iter()
            .map(|d| {
                d.as_u64()
                    .and_then(|d| usize::try_from(d).ok())
                    .ok_or_else(|| "weights-invalid".to_string())
            })
            .collect::<Result<_, _>>()?;
        if shape.len() > 8 {
            return Err("weights-invalid".into());
        }
        let off = v["data_offsets"]
            .as_array()
            .ok_or_else(|| "weights-invalid".to_string())?;
        let (b, e) = match (
            off.first().and_then(|x| x.as_u64()),
            off.get(1).and_then(|x| x.as_u64()),
            off.len(),
        ) {
            (Some(b), Some(e), 2) if b <= e && e <= data_len => (b, e),
            _ => return Err("weights-invalid".into()),
        };
        let width: u64 = if dtype == "F32" { 4 } else { 2 };
        // SECURITY: checked element count; the byte length must agree with the shape (CWE-190, CWE-119).
        let count = shape
            .iter()
            .try_fold(1u64, |a, &d| a.checked_mul(d as u64))
            .ok_or_else(|| "weights-invalid".to_string())?;
        if count.checked_mul(width) != Some(e - b) {
            return Err("weights-invalid".into());
        }
        entries.push((b, e, name.clone(), dtype, shape));
    }
    entries.sort_by_key(|x| x.0);
    let mut pos = 0u64;
    let mut out = HashMap::with_capacity(entries.len());
    let mut buf = Vec::new();
    for (b, e, name, dtype, shape) in entries {
        // SECURITY: tensors must tile the data section in order: no gap, no overlap (CWE-119, fail closed).
        if b != pos {
            return Err("weights-invalid".into());
        }
        let len = (e - b) as usize;
        buf.resize(len, 0);
        f.read_exact(&mut buf)
            .map_err(|_| "weights-invalid".to_string())?;
        hasher.update(&buf);
        if !keep(&name) {
            pos = e;
            continue;
        }
        let vals: Vec<f32> = match dtype {
            "F32" => buf
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                .collect(),
            "F16" => buf
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| half::f16::from_le_bytes([c[0], c[1]]).to_f32())
                .collect(),
            _ => buf
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| half::bf16::from_le_bytes([c[0], c[1]]).to_f32())
                .collect(),
        };
        let t = Tensor::from_vec(vals, shape, device).map_err(|_| "weights-invalid".to_string())?;
        out.insert(name, t);
        pos = e;
    }
    if pos != data_len {
        return Err("weights-invalid".into());
    }
    Ok((out, hex::encode(hasher.finalize())))
}

/// `name.safetensors`, else `name.fp16.safetensors`, inside `dir/sub` (fixed names only, CWE-22).
fn weight_file(dir: &Path, sub: &str, name: &str) -> Option<PathBuf> {
    [
        format!("{name}.safetensors"),
        format!("{name}.fp16.safetensors"),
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

/// A whole number from a config, inside `lo..=hi` (CWE-20).
fn cfg_usize(v: &serde_json::Value, lo: usize, hi: usize) -> Result<usize, String> {
    v.as_u64()
        .and_then(|x| usize::try_from(x).ok())
        .filter(|x| (lo..=hi).contains(x))
        .ok_or_else(|| "config-value-out-of-range".to_string())
}

/// True when `dir` looks like an SDXL diffusers folder: every file is there and the U-Net config names the
/// `text_time` add-embedding. Weights are not opened here.
pub fn is_sdxl_folder(dir: &Path) -> bool {
    let files_ok = weight_file(dir, "text_encoder", "model").is_some()
        && weight_file(dir, "text_encoder_2", "model").is_some()
        && weight_file(dir, "unet", "diffusion_pytorch_model").is_some()
        && weight_file(dir, "vae", "diffusion_pytorch_model").is_some()
        && [
            "tokenizer/vocab.json",
            "tokenizer/merges.txt",
            "tokenizer_2/vocab.json",
            "tokenizer_2/merges.txt",
            "text_encoder/config.json",
            "text_encoder_2/config.json",
            "unet/config.json",
            "vae/config.json",
            "scheduler/scheduler_config.json",
        ]
        .iter()
        .all(|f| dir.join(f).is_file());
    files_ok
        && read_json(&dir.join("unet/config.json"))
            .map(|v| v["addition_embed_type"].as_str() == Some("text_time"))
            .unwrap_or(false)
}

/// The first (sorted) sub-folder of `models_dir` named `sdxl*` or `stable-diffusion-xl*` that [`is_sdxl_folder`]
/// accepts. Symlinked folders are skipped (CWE-59).
pub fn find_sdxl_dir(models_dir: &Path) -> Option<PathBuf> {
    let mut names: Vec<String> = std::fs::read_dir(models_dir)
        .ok()?
        .flatten()
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.starts_with("sdxl") || n.starts_with("stable-diffusion-xl"))
        .collect();
    names.sort();
    names
        .into_iter()
        .map(|n| models_dir.join(n))
        .find(|p| is_sdxl_folder(p))
}

// ---------------------------------------------------------------------------------------------------------------
// Configs (allow-listed)
// ---------------------------------------------------------------------------------------------------------------

/// The U-Net graph described by `unet/config.json`, checked against what this backend builds.
#[derive(Debug, Clone)]
pub struct SdxlUnetSpec {
    pub config: UNet2DConditionModelConfig,
    /// `addition_time_embed_dim` (256 for SDXL).
    pub time_dim: usize,
    /// Pooled text width (`projection_class_embeddings_input_dim - 6 * time_dim`, 1280 for SDXL).
    pub text_dim: usize,
}

/// A number or a per-block list from a diffusers config (`attention_head_dim`, `transformer_layers_per_block`).
fn per_block(v: &serde_json::Value, n: usize, lo: usize, hi: usize) -> Result<Vec<usize>, String> {
    if let Some(a) = v.as_array() {
        if a.len() != n {
            return Err("config-value-out-of-range".into());
        }
        a.iter().map(|x| cfg_usize(x, lo, hi)).collect()
    } else {
        Ok(vec![cfg_usize(v, lo, hi)?; n])
    }
}

/// Parses and checks an SDXL-type `unet/config.json` (CWE-20: unknown block types, embeddings or features are
/// refused rather than ignored, so a model this code does not run exactly is never run inexactly).
pub fn unet_spec(c: &serde_json::Value) -> Result<SdxlUnetSpec, String> {
    let bad = || "unet-config-unsupported".to_string();
    // Features this graph does not have: refuse when present with a non-default value.
    let default_ok =
        |k: &str, ok: &[serde_json::Value]| c.get(k).is_none_or(|v| v.is_null() || ok.contains(v));
    use serde_json::json;
    let checks = [
        ("addition_embed_type", vec![json!("text_time")]),
        ("class_embed_type", vec![]),
        ("encoder_hid_dim", vec![]),
        ("encoder_hid_dim_type", vec![]),
        ("time_embedding_type", vec![json!("positional")]),
        ("resnet_time_scale_shift", vec![json!("default")]),
        ("mid_block_type", vec![json!("UNetMidBlock2DCrossAttn")]),
        ("dual_cross_attention", vec![json!(false)]),
        ("only_cross_attention", vec![json!(false)]),
        ("center_input_sample", vec![json!(false)]),
        ("in_channels", vec![json!(4)]),
        ("out_channels", vec![json!(4)]),
        ("flip_sin_to_cos", vec![json!(true)]),
        ("freq_shift", vec![json!(0)]),
        ("act_fn", vec![json!("silu")]),
        ("conv_in_kernel", vec![json!(3)]),
        ("conv_out_kernel", vec![json!(3)]),
        ("attention_type", vec![json!("default")]),
        ("class_embeddings_concat", vec![json!(false)]),
        ("time_cond_proj_dim", vec![]),
        ("time_embedding_dim", vec![]),
        ("time_embedding_act_fn", vec![]),
        ("timestep_post_act", vec![]),
        ("mid_block_only_cross_attention", vec![]),
        ("cross_attention_norm", vec![]),
        ("reverse_transformer_layers_per_block", vec![]),
    ];
    for (k, ok) in &checks {
        if !default_ok(k, ok) {
            return Err(bad());
        }
    }
    if c["addition_embed_type"].as_str() != Some("text_time") {
        return Err(bad());
    }
    let chans: Vec<usize> = c["block_out_channels"]
        .as_array()
        .ok_or_else(bad)?
        .iter()
        .map(|x| cfg_usize(x, 8, 4096))
        .collect::<Result<_, _>>()?;
    let n = chans.len();
    if !(2..=4).contains(&n) {
        return Err(bad());
    }
    let down: Vec<&str> = c["down_block_types"]
        .as_array()
        .ok_or_else(bad)?
        .iter()
        .filter_map(|x| x.as_str())
        .collect();
    let up: Vec<&str> = c["up_block_types"]
        .as_array()
        .ok_or_else(bad)?
        .iter()
        .filter_map(|x| x.as_str())
        .collect();
    if down.len() != n || up.len() != n {
        return Err(bad());
    }
    let mut cross = Vec::with_capacity(n);
    for (i, d) in down.iter().enumerate() {
        // SECURITY: block-type allow-list; the up path must mirror the down path (CWE-20).
        let (is_cross, want_up) = match *d {
            "DownBlock2D" => (false, "UpBlock2D"),
            "CrossAttnDownBlock2D" => (true, "CrossAttnUpBlock2D"),
            _ => return Err(bad()),
        };
        if up[n - 1 - i] != want_up {
            return Err(bad());
        }
        cross.push(is_cross);
    }
    let layers = per_block(
        c.get("transformer_layers_per_block").unwrap_or(&json!(1)),
        n,
        1,
        32,
    )?;
    // diffusers: `num_attention_heads = num_attention_heads or attention_head_dim` (the old name holds head counts).
    let heads_v = match c.get("num_attention_heads") {
        Some(v) if !v.is_null() => v,
        _ => c.get("attention_head_dim").ok_or_else(bad)?,
    };
    let heads = per_block(heads_v, n, 1, 128)?;
    let groups = cfg_usize(c.get("norm_num_groups").unwrap_or(&json!(32)), 1, 128)?;
    for (ch, h) in chans.iter().zip(&heads) {
        if ch % groups != 0 || ch % h != 0 {
            return Err(bad());
        }
    }
    let norm_eps = c.get("norm_eps").and_then(|v| v.as_f64()).unwrap_or(1e-5);
    if !(1e-8..=1e-2).contains(&norm_eps) {
        return Err(bad());
    }
    let time_dim = cfg_usize(&c["addition_time_embed_dim"], 2, 4096)?;
    let proj_in = cfg_usize(&c["projection_class_embeddings_input_dim"], 7, 65536)?;
    let text_dim = proj_in
        .checked_sub(6 * time_dim)
        .filter(|d| *d > 0)
        .ok_or_else(bad)?;
    let blocks = (0..n)
        .map(|i| BlockConfig {
            out_channels: chans[i],
            use_cross_attn: if cross[i] { Some(layers[i]) } else { None },
            attention_head_dim: heads[i],
        })
        .collect();
    let mut config = UNet2DConditionModelConfig {
        blocks,
        center_input_sample: false,
        cross_attention_dim: cfg_usize(&c["cross_attention_dim"], 1, 8192)?,
        downsample_padding: cfg_usize(c.get("downsample_padding").unwrap_or(&json!(1)), 0, 2)?,
        flip_sin_to_cos: true,
        freq_shift: 0.,
        layers_per_block: cfg_usize(c.get("layers_per_block").unwrap_or(&json!(2)), 1, 4)?,
        mid_block_scale_factor: c
            .get("mid_block_scale_factor")
            .and_then(|v| v.as_f64())
            .unwrap_or(1.0),
        norm_eps,
        norm_num_groups: groups,
        sliced_attention_size: None,
        use_linear_projection: c
            .get("use_linear_projection")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
    };
    if !(0.1..=10.0).contains(&config.mid_block_scale_factor) {
        return Err(bad());
    }
    // The mid block takes the last block's transformer depth (as diffusers does); a last block without
    // cross-attention would give a mid block with depth 1 in candle but `transformer_layers_per_block[-1]` in
    // diffusers, so require the last block to have cross-attention (SDXL does).
    if !cross[n - 1] {
        return Err(bad());
    }
    config.sliced_attention_size = None;
    Ok(SdxlUnetSpec {
        config,
        time_dim,
        text_dim,
    })
}

/// A CLIP text encoder config from its `config.json` (CWE-20 allow-list).
fn clip_config(c: &serde_json::Value) -> Result<(clip::Config, usize, usize), String> {
    let bad = || "text-encoder-config-unsupported".to_string();
    let act = match c["hidden_act"].as_str() {
        Some("quick_gelu") => clip::Activation::QuickGelu,
        // The exact (erf) GELU, as transformers runs `gelu` (QA-05 showed the tanh form moves pictures).
        Some("gelu") => clip::Activation::GeluErf,
        _ => return Err(bad()),
    };
    if c.get("max_position_embeddings").and_then(|v| v.as_u64()) != Some(CLIP_LEN as u64) {
        return Err(bad());
    }
    if c.get("vocab_size").and_then(|v| v.as_u64()) != Some(49408) {
        return Err(bad());
    }
    let eps = c
        .get("layer_norm_eps")
        .and_then(|v| v.as_f64())
        .unwrap_or(1e-5);
    // candle's CLIP uses 1e-5 layer norms; a model trained with another value would run inexactly.
    if (eps - 1e-5).abs() > 1e-12 {
        return Err(bad());
    }
    let hidden = cfg_usize(&c["hidden_size"], 8, 8192)?;
    let heads = cfg_usize(&c["num_attention_heads"], 1, 128)?;
    if hidden % heads != 0 {
        return Err(bad());
    }
    let layers = cfg_usize(&c["num_hidden_layers"], 2, 64)?;
    let proj = cfg_usize(
        c.get("projection_dim")
            .unwrap_or(&serde_json::json!(hidden)),
        1,
        8192,
    )?;
    let cfg = clip::Config::custom(
        49408,
        hidden,
        cfg_usize(&c["intermediate_size"], 1, 65536)?,
        layers,
        heads,
        proj,
        act,
    );
    Ok((cfg, hidden, proj))
}

/// The pad token a tokenizer folder names (`special_tokens_map.json`): `<|endoftext|>` (SDXL's first tokenizer) or
/// `!` (the second). Anything else is refused (CWE-20); a missing file means `<|endoftext|>`, as CLIP's default.
fn pad_token_of(dir: &Path, sub: &str) -> Result<&'static str, String> {
    let p = dir.join(sub).join("special_tokens_map.json");
    if !p.is_file() {
        return Ok("<|endoftext|>");
    }
    let v = read_json(&p)?;
    let pad = v["pad_token"]
        .as_str()
        .or_else(|| v["pad_token"]["content"].as_str());
    match pad {
        None | Some("<|endoftext|>") => Ok("<|endoftext|>"),
        Some("!") => Ok("!"),
        _ => Err("tokenizer-pad-unsupported".into()),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Components
// ---------------------------------------------------------------------------------------------------------------

/// One CLIP tokenizer with its special ids.
struct ClipTok {
    tok: Tokenizer,
    bos: u32,
    eos: u32,
    pad: u32,
}

impl ClipTok {
    fn load(dir: &Path, sub: &str) -> Result<Self, String> {
        let (tok, bos, eos, bang) = build_tokenizer_in(dir, sub)?;
        let pad = if pad_token_of(dir, sub)? == "!" {
            bang
        } else {
            eos
        };
        Ok(Self { tok, bos, eos, pad })
    }

    /// BOS, the text (cut to fit), EOS, padding to 77 (diffusers `padding="max_length", truncation=True`).
    fn ids(&self, text: &str) -> Result<Vec<u32>, String> {
        let enc = self
            .tok
            .encode(text, false)
            .map_err(|_| "tokenize-failed".to_string())?;
        let mut ids = vec![self.bos];
        ids.extend(enc.get_ids().iter().copied().take(CLIP_LEN - 2));
        ids.push(self.eos);
        ids.resize(CLIP_LEN, self.pad);
        Ok(ids)
    }
}

/// Accepts both CLIP weight layouts: the classic `text_model.*` names (SDXL base) and the flat names newer
/// transformers releases save (`embeddings.*`, `encoder.*`, `final_layer_norm.*`). Flat names get the prefix; other
/// names (e.g. `text_projection.weight`) stay as they are.
fn clip_layout(mut t: HashMap<String, Tensor>) -> HashMap<String, Tensor> {
    if t.keys().any(|k| k.starts_with("text_model.")) {
        return t;
    }
    t.drain()
        .map(|(k, v)| {
            if k.starts_with("embeddings.")
                || k.starts_with("encoder.")
                || k.starts_with("final_layer_norm.")
            {
                (format!("text_model.{k}"), v)
            } else {
                (k, v)
            }
        })
        .collect()
}

/// SDXL's two text encoders.
pub struct SdxlText {
    tok1: ClipTok,
    tok2: ClipTok,
    clip1: clip::ClipTextTransformer,
    clip2: clip::ClipTextTransformer,
    /// `text_projection` of the second encoder (`CLIPTextModelWithProjection`), no bias.
    proj2: candle_nn::Linear,
    /// Pooled width (projection_dim of the second encoder).
    pub pooled_dim: usize,
    /// Context width (hidden1 + hidden2), what the U-Net cross-attends to.
    pub context_dim: usize,
    device: Device,
}

/// Text conditioning of one prompt: the context `(1, 77, context_dim)` and the pooled embedding `(1, pooled_dim)`.
pub struct TextCond {
    pub context: Tensor,
    pub pooled: Tensor,
}

impl SdxlText {
    /// Loads both tokenizers and text encoders of `dir` (one file after the other).
    ///
    /// # Errors
    /// Missing, oversized or invalid files; configs outside the allow-list.
    pub fn load(dir: &Path) -> Result<Self, String> {
        let device = Device::Cpu;
        let tok1 = ClipTok::load(dir, "tokenizer")?;
        let tok2 = ClipTok::load(dir, "tokenizer_2")?;
        let (c1, h1, _) = clip_config(&read_json(&dir.join("text_encoder/config.json"))?)?;
        let (c2, h2, p2) = clip_config(&read_json(&dir.join("text_encoder_2/config.json"))?)?;
        let path1 =
            weight_file(dir, "text_encoder", "model").ok_or("text-encoder-weights-missing")?;
        let (t1, _) = read_safetensors_f32(&path1, MAX_TEXT_ENCODER_FILE, &device)?;
        let clip1 = clip::ClipTextTransformer::new(
            VarBuilder::from_tensors(clip_layout(t1), DType::F32, &device),
            &c1,
        )
        .map_err(|_| "text-encoder-weights-invalid".to_string())?;
        let path2 =
            weight_file(dir, "text_encoder_2", "model").ok_or("text-encoder-2-weights-missing")?;
        let (t2, _) = read_safetensors_f32(&path2, MAX_TEXT_ENCODER_FILE, &device)?;
        let vb2 = VarBuilder::from_tensors(clip_layout(t2), DType::F32, &device);
        let clip2 = clip::ClipTextTransformer::new(vb2.clone(), &c2)
            .map_err(|_| "text-encoder-2-weights-invalid".to_string())?;
        let proj2 = candle_nn::linear_no_bias(h2, p2, vb2.pp("text_projection"))
            .map_err(|_| "text-encoder-2-weights-invalid".to_string())?;
        Ok(Self {
            tok1,
            tok2,
            clip1,
            clip2,
            proj2,
            pooled_dim: p2,
            context_dim: h1 + h2,
            device,
        })
    }

    /// Encodes one text: penultimate hidden states of both encoders, concatenated (diffusers
    /// `hidden_states[-2]`), and the pooled, projected output of the second (hidden state of the first highest
    /// token id, i.e. the EOS, after the final layer norm, as transformers' `CLIPTextModelWithProjection`).
    ///
    /// # Errors
    /// Tokenizer or candle errors (fixed codes).
    pub fn encode(&self, text: &str) -> Result<TextCond, String> {
        let ids1 = self.tok1.ids(text)?;
        let ids2 = self.tok2.ids(text)?;
        let t1 = Tensor::new(ids1.as_slice(), &self.device)
            .and_then(|t| t.unsqueeze(0))
            .map_err(e2s)?;
        let t2 = Tensor::new(ids2.as_slice(), &self.device)
            .and_then(|t| t.unsqueeze(0))
            .map_err(e2s)?;
        let (_, h1) = self
            .clip1
            .forward_until_encoder_layer(&t1, usize::MAX, -2)
            .map_err(e2s)?;
        let (last2, h2) = self
            .clip2
            .forward_until_encoder_layer(&t2, usize::MAX, -2)
            .map_err(e2s)?;
        // transformers: pooled = last_hidden_state[arange, input_ids.argmax(-1)] (first maximum = the EOS).
        let mut eos_pos = 0usize;
        for (i, &id) in ids2.iter().enumerate() {
            if id > ids2[eos_pos] {
                eos_pos = i;
            }
        }
        let pooled = last2
            .narrow(1, eos_pos, 1)
            .and_then(|t| t.squeeze(1))
            .map_err(e2s)?;
        let pooled = self.proj2.forward(&pooled).map_err(e2s)?;
        let context = Tensor::cat(&[&h1, &h2], 2).map_err(e2s)?;
        Ok(TextCond { context, pooled })
    }

    /// Zero conditioning of the same shapes (diffusers `force_zeros_for_empty_prompt`).
    pub fn zeros(&self) -> Result<TextCond, String> {
        Ok(TextCond {
            context: Tensor::zeros((1, CLIP_LEN, self.context_dim), DType::F32, &self.device)
                .map_err(e2s)?,
            pooled: Tensor::zeros((1, self.pooled_dim), DType::F32, &self.device).map_err(e2s)?,
        })
    }
}

/// The SDXL U-Net (NEXUS-owned, with the text_time add-embedding).
pub struct SdxlUnet {
    unet: DeepCacheUNet,
    pub spec: SdxlUnetSpec,
    /// SHA-256 of the U-Net weight file (provenance).
    pub sha256: String,
}

/// PRC-20 speed: NEXUS's fast CPU kernels for the SDXL U-Net (im2col 3x3 conv, layout-preserving attention) are
/// on unless `NEXUS_SDXL_FAST_KERNELS=0` (then candle's kernels run, for comparison or if a problem shows up).
pub fn fast_kernels() -> bool {
    std::env::var("NEXUS_SDXL_FAST_KERNELS").map_or(true, |v| v.trim() != "0")
}

impl SdxlUnet {
    /// Loads `dir/unet` (streamed one tensor at a time; peak is the f32 weights plus one tensor).
    ///
    /// # Errors
    /// Missing, oversized or invalid file; config outside the allow-list.
    pub fn load(dir: &Path) -> Result<Self, String> {
        let device = Device::Cpu;
        let spec = unet_spec(&read_json(&dir.join("unet/config.json"))?)?;
        let path =
            weight_file(dir, "unet", "diffusion_pytorch_model").ok_or("unet-weights-missing")?;
        let (t, sha256) = read_safetensors_f32(&path, MAX_UNET_FILE, &device)?;
        let vb = VarBuilder::from_tensors(t, DType::F32, &device);
        // Exact (erf) GELU in the GEGLU feed-forward, as diffusers runs it (QA-05). Built inside `build_fast` so
        // the 3x3 convolutions and attention use NEXUS's CPU kernels (sd_blocks/fast.rs) unless switched off.
        let unet = crate::sd_blocks::fast::build_fast(fast_kernels(), || {
            DeepCacheUNet::new_with_gelu(vb.clone(), 4, 4, spec.config.clone(), true)
                .and_then(|u| u.with_text_time(vb, spec.time_dim, spec.text_dim))
        })
        .map_err(|_| "unet-weights-invalid".to_string())?;
        Ok(Self { unet, spec, sha256 })
    }

    /// One U-Net pass: `x (B,4,h,w)`, timestep, context `(B,77,C)`, pooled `(B,P)`, time ids `(B,6)`.
    ///
    /// # Errors
    /// Shape mismatches (checked by the U-Net, CWE-20) or candle errors.
    pub fn forward(
        &self,
        x: &Tensor,
        t: f64,
        context: &Tensor,
        pooled: &Tensor,
        time_ids: &Tensor,
    ) -> Result<Tensor, String> {
        let added = AddedCond {
            text_embeds: pooled,
            time_ids,
        };
        self.unet
            .forward_pass_added(x, t, context, Some(&added), UNetPass::Full, None)
            .map_err(e2s)
    }
}

/// The SDXL VAE with its scaling factor.
pub struct SdxlVae {
    vae: vae::AutoEncoderKL,
    scale: f64,
}

impl SdxlVae {
    /// Loads `dir/vae` (config allow-listed: 4 latent channels, 1..=4 blocks).
    ///
    /// # Errors
    /// Missing, oversized or invalid file; config outside the allow-list.
    pub fn load(dir: &Path) -> Result<Self, String> {
        let device = Device::Cpu;
        let c = read_json(&dir.join("vae/config.json"))?;
        let bad = || "vae-config-unsupported".to_string();
        let chans: Vec<usize> = c["block_out_channels"]
            .as_array()
            .ok_or_else(bad)?
            .iter()
            .map(|x| cfg_usize(x, 8, 2048))
            .collect::<Result<_, _>>()?;
        if !(1..=4).contains(&chans.len())
            || c.get("latent_channels").and_then(|v| v.as_u64()) != Some(4)
        {
            return Err(bad());
        }
        // latents_mean/std (SD3-style) are not part of this decode.
        if c.get("latents_mean").is_some_and(|v| !v.is_null()) {
            return Err(bad());
        }
        let scale = c
            .get("scaling_factor")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.13025);
        if !(0.01..=2.0).contains(&scale) {
            return Err(bad());
        }
        let cfg = vae::AutoEncoderKLConfig {
            block_out_channels: chans,
            layers_per_block: cfg_usize(
                c.get("layers_per_block").unwrap_or(&serde_json::json!(2)),
                1,
                4,
            )?,
            latent_channels: 4,
            norm_num_groups: cfg_usize(
                c.get("norm_num_groups").unwrap_or(&serde_json::json!(32)),
                1,
                128,
            )?,
            use_quant_conv: c
                .get("use_quant_conv")
                .and_then(|v| v.as_bool())
                .unwrap_or(true),
            use_post_quant_conv: c
                .get("use_post_quant_conv")
                .and_then(|v| v.as_bool())
                .unwrap_or(true),
        };
        let path =
            weight_file(dir, "vae", "diffusion_pytorch_model").ok_or("vae-weights-missing")?;
        let (t, _) = read_safetensors_f32(&path, MAX_VAE_FILE, &device)?;
        // Built inside `build_fast` so its 3x3 convolutions use NEXUS's kernel (sd_blocks/fast.rs) unless off.
        let vae = crate::sd_blocks::fast::build_fast(fast_kernels(), || {
            vae::AutoEncoderKL::new(VarBuilder::from_tensors(t, DType::F32, &device), 3, 3, cfg)
        })
        .map_err(|_| "vae-weights-invalid".to_string())?;
        Ok(Self { vae, scale })
    }

    /// Latents -> RGB8 pixels (`w * h * 3`).
    ///
    /// # Errors
    /// Candle errors or an unexpected output shape.
    pub fn decode(&self, latents: &Tensor) -> Result<Vec<u8>, String> {
        let (_, _, lh, lw) = latents.dims4().map_err(e2s)?;
        let img = self
            .vae
            .decode(&(latents / self.scale).map_err(e2s)?)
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
        if px.len() != lh * 8 * lw * 8 * 3 {
            return Err("unexpected-image-shape".into());
        }
        Ok(px)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Schedulers
// ---------------------------------------------------------------------------------------------------------------

/// The model's own `scheduler/scheduler_config.json`, allow-listed.
#[derive(Debug, Clone)]
pub struct SchedSpec {
    pub prediction: PredictionType,
    pub steps_offset: usize,
    pub spacing: TimestepSpacing,
    pub train_steps: usize,
    pub beta_start: f64,
    pub beta_end: f64,
}

/// Parses the scheduler config (CWE-20: only scaled-linear betas, discrete timesteps, linear sigma interpolation and
/// no Karras/exponential/beta sigmas; anything else is refused, fail closed).
pub fn sched_spec(c: &serde_json::Value) -> Result<SchedSpec, String> {
    let bad = || "scheduler-config-unsupported".to_string();
    let prediction = match c["prediction_type"].as_str().unwrap_or("epsilon") {
        "epsilon" => PredictionType::Epsilon,
        "v_prediction" => PredictionType::VPrediction,
        _ => return Err("prediction-type-unsupported".into()),
    };
    if c.get("beta_schedule")
        .and_then(|v| v.as_str())
        .unwrap_or("scaled_linear")
        != "scaled_linear"
    {
        return Err(bad());
    }
    for k in [
        "use_karras_sigmas",
        "use_exponential_sigmas",
        "use_beta_sigmas",
        "rescale_betas_zero_snr",
    ] {
        if c.get(k).and_then(|v| v.as_bool()).unwrap_or(false) {
            return Err(bad());
        }
    }
    if c.get("timestep_type")
        .and_then(|v| v.as_str())
        .is_some_and(|s| s != "discrete")
        || c.get("interpolation_type")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s != "linear")
        || c.get("trained_betas").is_some_and(|v| !v.is_null())
    {
        return Err(bad());
    }
    let spacing = match c
        .get("timestep_spacing")
        .and_then(|v| v.as_str())
        .unwrap_or("leading")
    {
        "leading" => TimestepSpacing::Leading,
        "trailing" => TimestepSpacing::Trailing,
        "linspace" => TimestepSpacing::Linspace,
        _ => return Err(bad()),
    };
    let beta_start = c
        .get("beta_start")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.00085);
    let beta_end = c.get("beta_end").and_then(|v| v.as_f64()).unwrap_or(0.012);
    if !(1e-6..0.5).contains(&beta_start) || !(beta_start..0.5).contains(&beta_end) {
        return Err(bad());
    }
    Ok(SchedSpec {
        prediction,
        steps_offset: cfg_usize(
            c.get("steps_offset").unwrap_or(&serde_json::json!(0)),
            0,
            10,
        )?,
        spacing,
        train_steps: cfg_usize(
            c.get("num_train_timesteps")
                .unwrap_or(&serde_json::json!(1000)),
            10,
            4000,
        )?,
        beta_start,
        beta_end,
    })
}

/// diffusers `EulerDiscreteScheduler` with `s_churn = 0` (deterministic), discrete timesteps, linear sigmas.
pub struct EulerDiscrete {
    /// Timesteps the U-Net sees, highest first.
    pub timesteps: Vec<f64>,
    /// Sigma of each step, plus a final 0.
    pub sigmas: Vec<f64>,
    pub init_noise_sigma: f64,
    prediction: PredictionType,
}

impl EulerDiscrete {
    /// Builds the schedule for `n` steps (1..=train_steps).
    pub fn new(spec: &SchedSpec, n: usize) -> Result<Self, String> {
        let tt = spec.train_steps;
        if n == 0 || n > tt {
            return Err("steps-out-of-range".into());
        }
        // Scaled-linear betas and the training sigmas sqrt((1 - abar) / abar).
        let (a, b) = (spec.beta_start.sqrt(), spec.beta_end.sqrt());
        let mut abar = 1.0f64;
        let train_sigmas: Vec<f64> = (0..tt)
            .map(|i| {
                let s = a + (b - a) * i as f64 / (tt - 1) as f64;
                abar *= 1.0 - s * s;
                ((1.0 - abar) / abar).sqrt()
            })
            .collect();
        let timesteps: Vec<f64> = match spec.spacing {
            TimestepSpacing::Linspace => (0..n)
                .rev()
                .map(|i| {
                    if n == 1 {
                        0.0
                    } else {
                        (tt - 1) as f64 * i as f64 / (n - 1) as f64
                    }
                })
                .collect(),
            TimestepSpacing::Leading => {
                let ratio = tt / n;
                (0..n)
                    .rev()
                    .map(|i| (i * ratio + spec.steps_offset) as f64)
                    .collect()
            }
            TimestepSpacing::Trailing => {
                let ratio = tt as f64 / n as f64;
                (0..n)
                    .map(|i| (tt as f64 - i as f64 * ratio).round() - 1.0)
                    .collect()
            }
        };
        // np.interp(timesteps, arange(T), sigmas): linear between neighbours, clamped at the ends.
        let interp = |t: f64| {
            let t = t.clamp(0.0, (tt - 1) as f64);
            let lo = t.floor() as usize;
            let hi = (lo + 1).min(tt - 1);
            let w = t - lo as f64;
            train_sigmas[lo] * (1.0 - w) + train_sigmas[hi] * w
        };
        let mut sigmas: Vec<f64> = timesteps.iter().map(|&t| interp(t)).collect();
        let max = sigmas.iter().cloned().fold(0.0, f64::max);
        let init_noise_sigma = match spec.spacing {
            TimestepSpacing::Linspace | TimestepSpacing::Trailing => max,
            TimestepSpacing::Leading => (max * max + 1.0).sqrt(),
        };
        sigmas.push(0.0);
        Ok(Self {
            timesteps,
            sigmas,
            init_noise_sigma,
            prediction: spec.prediction,
        })
    }

    /// `x / sqrt(sigma^2 + 1)` for step `i`.
    fn scale(&self, x: &Tensor, i: usize) -> candle_core::Result<Tensor> {
        x / (self.sigmas[i] * self.sigmas[i] + 1.0).sqrt()
    }

    /// One Euler step from step `i` to `i + 1`.
    fn step(&self, eps: &Tensor, i: usize, x: &Tensor) -> candle_core::Result<Tensor> {
        let (s, s_next) = (self.sigmas[i], self.sigmas[i + 1]);
        let x0 = match self.prediction {
            PredictionType::VPrediction => {
                ((eps * (-s / (s * s + 1.0).sqrt()))? + (x / (s * s + 1.0))?)?
            }
            // Epsilon (and Sample is not accepted by the config parser).
            _ => (x - (eps * s)?)?,
        };
        let derivative = ((x - x0)? / s)?;
        x + (derivative * (s_next - s))?
    }
}

/// A running schedule: SDXL's own Euler, or candle's DDIM / UniPC.
enum Sched {
    Euler(EulerDiscrete),
    Candle(Box<dyn Scheduler>),
}

impl Sched {
    fn new(kind: SdxlScheduler, spec: &SchedSpec, steps: usize) -> Result<Self, String> {
        Ok(match kind {
            SdxlScheduler::Euler => Sched::Euler(EulerDiscrete::new(spec, steps)?),
            SdxlScheduler::Ddim => Sched::Candle(
                DDIMSchedulerConfig {
                    prediction_type: spec.prediction,
                    steps_offset: spec.steps_offset,
                    timestep_spacing: spec.spacing,
                    beta_start: spec.beta_start,
                    beta_end: spec.beta_end,
                    train_timesteps: spec.train_steps,
                    eta: 0.0,
                    ..Default::default()
                }
                .build(steps)
                .map_err(e2s)?,
            ),
            SdxlScheduler::UniPc => Sched::Candle(
                // candle's UniPC default schedule is the scaled-linear 0.00085..0.012 one of SDXL; other betas are
                // refused for UniPC rather than run on the wrong schedule (CWE-20).
                {
                    if (spec.beta_start - 0.00085).abs() > 1e-12
                        || (spec.beta_end - 0.012).abs() > 1e-12
                    {
                        return Err("scheduler-config-unsupported".into());
                    }
                    UniPCSchedulerConfig {
                        prediction_type: spec.prediction,
                        num_training_timesteps: spec.train_steps,
                        ..Default::default()
                    }
                }
                .build(steps)
                .map_err(e2s)?,
            ),
        })
    }
    fn timesteps(&self) -> Vec<f64> {
        match self {
            Sched::Euler(e) => e.timesteps.clone(),
            Sched::Candle(s) => s.timesteps().iter().map(|&t| t as f64).collect(),
        }
    }
    fn init_noise_sigma(&self) -> f64 {
        match self {
            Sched::Euler(e) => e.init_noise_sigma,
            Sched::Candle(s) => s.init_noise_sigma(),
        }
    }
    fn scale(&self, x: Tensor, i: usize, t: f64) -> Result<Tensor, String> {
        match self {
            Sched::Euler(e) => e.scale(&x, i).map_err(e2s),
            Sched::Candle(s) => s.scale_model_input(x, t as usize).map_err(e2s),
        }
    }
    fn step(&mut self, eps: &Tensor, i: usize, t: f64, x: &Tensor) -> Result<Tensor, String> {
        match self {
            Sched::Euler(e) => e.step(eps, i, x).map_err(e2s),
            Sched::Candle(s) => s.step(eps, t as usize, x).map_err(e2s),
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Pipeline
// ---------------------------------------------------------------------------------------------------------------

/// The folder-level settings read once per folder.
#[derive(Debug, Clone)]
pub struct SdxlFolder {
    pub dir: PathBuf,
    pub sched: SchedSpec,
    /// `force_zeros_for_empty_prompt` of `model_index.json` (default true, as SDXL base).
    pub force_zeros_for_empty_prompt: bool,
}

impl SdxlFolder {
    /// Checks the folder and reads its scheduler config and `model_index.json`.
    ///
    /// # Errors
    /// Not an SDXL folder, or a config outside the allow-list.
    pub fn open(dir: &Path) -> Result<Self, String> {
        if !is_sdxl_folder(dir) {
            return Err("not-an-sdxl-folder".into());
        }
        let sched = sched_spec(&read_json(&dir.join("scheduler/scheduler_config.json"))?)?;
        let idx = dir.join("model_index.json");
        let force = if idx.is_file() {
            read_json(&idx)?
                .get("force_zeros_for_empty_prompt")
                .and_then(|v| v.as_bool())
                .unwrap_or(true)
        } else {
            true
        };
        Ok(Self {
            dir: dir.to_path_buf(),
            sched,
            force_zeros_for_empty_prompt: force,
        })
    }
}

/// Range checks shared by both modes (CWE-20, CWE-400).
fn check_request(req: &SdxlRequest<'_>) -> Result<(), String> {
    let (w, h) = (req.width, req.height);
    if !(MIN_SIDE..=MAX_SDXL_SIDE).contains(&w)
        || !(MIN_SIDE..=MAX_SDXL_SIDE).contains(&h)
        || w % 64 != 0
        || h % 64 != 0
    {
        return Err("size-out-of-range".into());
    }
    if req.steps == 0 || req.steps > MAX_SDXL_STEPS {
        return Err("steps-out-of-range".into());
    }
    if !req.guidance.is_finite() || !(1.0..=MAX_SDXL_GUIDANCE).contains(&req.guidance) {
        return Err("guidance-out-of-range".into());
    }
    Ok(())
}

/// The seeded starting noise `(1, 4, h/8, w/8)` before scaling by the scheduler's initial sigma. Public so a
/// reference engine can start from the same numbers (parity harness).
pub fn initial_noise(seed: u64, width: u32, height: u32) -> Result<Tensor, String> {
    let (lw, lh) = ((width / 8) as usize, (height / 8) as usize);
    let mut rng = Rng(seed);
    let noise: Vec<f32> = (0..4 * lw * lh).map(|_| rng.normal()).collect();
    Tensor::from_vec(noise, (1, 4, lh, lw), &Device::Cpu).map_err(e2s)
}

/// The prepared U-Net conditioning of one request (batch 2 when guided: [negative, positive]).
pub struct Conditioning {
    pub context: Tensor,
    pub pooled: Tensor,
    pub time_ids: Tensor,
    pub guided: bool,
}

/// Builds the conditioning of `req` with `text` (diffusers `encode_prompt` + `_get_add_time_ids`).
///
/// # Errors
/// Tokenizer or candle errors.
pub fn conditioning(
    text: &SdxlText,
    folder: &SdxlFolder,
    req: &SdxlRequest<'_>,
) -> Result<Conditioning, String> {
    let cond = text.encode(req.prompt)?;
    let guided = req.guidance > 1.0;
    let ids = time_ids(req.width, req.height);
    if !guided {
        let time_ids = Tensor::from_vec(ids.to_vec(), (1, 6), &Device::Cpu).map_err(e2s)?;
        return Ok(Conditioning {
            context: cond.context,
            pooled: cond.pooled,
            time_ids,
            guided,
        });
    }
    let neg = if req.negative.is_empty() && folder.force_zeros_for_empty_prompt {
        text.zeros()?
    } else {
        text.encode(req.negative)?
    };
    let context = Tensor::cat(&[&neg.context, &cond.context], 0).map_err(e2s)?;
    let pooled = Tensor::cat(&[&neg.pooled, &cond.pooled], 0).map_err(e2s)?;
    let both: Vec<f32> = ids.iter().chain(ids.iter()).copied().collect();
    let time_ids = Tensor::from_vec(both, (2, 6), &Device::Cpu).map_err(e2s)?;
    Ok(Conditioning {
        context,
        pooled,
        time_ids,
        guided,
    })
}

/// Runs the denoising loop and returns the final latents. `hook` sees `(step, latents, guided eps)` and may replace
/// eps (same shape only, CWE-20), as the SD 2 [`crate::image_diffusion_sd::StepHook`] does.
///
/// # Errors
/// Range errors, scheduler or candle errors, or a hook result of the wrong shape.
pub fn denoise(
    unet: &SdxlUnet,
    folder: &SdxlFolder,
    req: &SdxlRequest<'_>,
    c: &Conditioning,
    mut hook: Option<crate::image_diffusion_sd::StepHook<'_>>,
) -> Result<Tensor, String> {
    check_request(req)?;
    // SECURITY: the conditioning must fit the U-Net (CWE-20) - checked once here, again by the U-Net per pass.
    let (_, _, cw) = c.context.dims3().map_err(e2s)?;
    if cw != unet.spec.config.cross_attention_dim {
        return Err("context-width-mismatch".into());
    }
    let mut sched = Sched::new(req.scheduler, &folder.sched, req.steps as usize)?;
    let mut x = (initial_noise(req.seed, req.width, req.height)? * sched.init_noise_sigma())
        .map_err(e2s)?;
    for (i, t) in sched.timesteps().into_iter().enumerate() {
        let input = if c.guided {
            Tensor::cat(&[&x, &x], 0).map_err(e2s)?
        } else {
            x.clone()
        };
        let input = sched.scale(input, i, t)?;
        let out = unet.forward(&input, t, &c.context, &c.pooled, &c.time_ids)?;
        let eps = if c.guided {
            let parts = out.chunk(2, 0).map_err(e2s)?;
            let (u, k) = (&parts[0], &parts[1]);
            (u + ((k - u).map_err(e2s)? * req.guidance).map_err(e2s)?).map_err(e2s)?
        } else {
            out
        };
        let eps = match hook.as_mut() {
            Some(hk) => match hk(i, t as usize, &x, &eps)? {
                Some(r) if r.dims() == eps.dims() => r,
                Some(_) => return Err("step-hook-shape".into()),
                None => eps,
            },
            None => eps,
        };
        x = sched.step(&eps, i, t, &x)?;
    }
    Ok(x)
}

/// Result of an SDXL generation.
#[derive(Debug, Clone)]
pub struct SdxlOutput {
    pub pixels: Vec<u8>,
    /// SHA-256 of the U-Net weight file (provenance).
    pub model_sha256: String,
}

/// The loaded SDXL pipeline (all components resident: ~14 GB of f32 weights for SDXL base, a PC-sized load).
pub struct SdxlPipeline {
    pub folder: SdxlFolder,
    pub text: SdxlText,
    pub unet: SdxlUnet,
    pub vae: SdxlVae,
}

impl SdxlPipeline {
    /// Loads every component of an SDXL folder, one after the other.
    ///
    /// # Errors
    /// See [`SdxlFolder::open`], [`SdxlText::load`], [`SdxlUnet::load`], [`SdxlVae::load`].
    pub fn load(dir: &Path) -> Result<Self, String> {
        let folder = SdxlFolder::open(dir)?;
        let text = SdxlText::load(dir)?;
        let unet = SdxlUnet::load(dir)?;
        if text.context_dim != unet.spec.config.cross_attention_dim
            || text.pooled_dim != unet.spec.text_dim
        {
            return Err("text-encoder-unet-mismatch".into());
        }
        let vae = SdxlVae::load(dir)?;
        Ok(Self {
            folder,
            text,
            unet,
            vae,
        })
    }

    /// Text-to-image.
    ///
    /// # Errors
    /// Range errors first (CWE-20, CWE-400), then candle errors (fixed codes; the prompt is never echoed).
    pub fn generate(&self, req: &SdxlRequest<'_>) -> Result<SdxlOutput, String> {
        check_request(req)?;
        let c = conditioning(&self.text, &self.folder, req)?;
        let lat = denoise(&self.unet, &self.folder, req, &c, None)?;
        Ok(SdxlOutput {
            pixels: self.vae.decode(&lat)?,
            model_sha256: self.unet.sha256.clone(),
        })
    }
}

/// The resident pipeline of the opt-in image route (`image_produce.rs`, `NEXUS_SDXL=1`); `None` until first use.
pub static ENGINE: std::sync::Mutex<Option<SdxlPipeline>> = std::sync::Mutex::new(None);

/// Low-memory text-to-image: loads the text encoders, encodes, drops them; loads the U-Net, denoises, drops it;
/// loads the VAE and decodes. The peak is the largest component (the f32 U-Net, ~10.3 GB for SDXL base) instead of
/// all of them (~14 GB), at the cost of reading the weights on every call.
///
/// # Errors
/// As [`SdxlPipeline::load`] and [`SdxlPipeline::generate`].
pub fn generate_low_memory(dir: &Path, req: &SdxlRequest<'_>) -> Result<SdxlOutput, String> {
    check_request(req)?;
    let folder = SdxlFolder::open(dir)?;
    let c = {
        let text = SdxlText::load(dir)?;
        conditioning(&text, &folder, req)?
    };
    let (lat, sha) = {
        let unet = SdxlUnet::load(dir)?;
        (denoise(&unet, &folder, req, &c, None)?, unet.sha256.clone())
    };
    drop(c);
    let vae = SdxlVae::load(dir)?;
    Ok(SdxlOutput {
        pixels: vae.decode(&lat)?,
        model_sha256: sha,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sdxl_unet_config() -> serde_json::Value {
        // stabilityai/stable-diffusion-xl-base-1.0 unet/config.json (the keys this parser reads).
        serde_json::from_str(r#"{
            "_class_name": "UNet2DConditionModel", "act_fn": "silu", "addition_embed_type": "text_time",
            "addition_embed_type_num_heads": 64, "addition_time_embed_dim": 256, "attention_head_dim": [5, 10, 20],
            "block_out_channels": [320, 640, 1280], "center_input_sample": false, "class_embed_type": null,
            "class_embeddings_concat": false, "conv_in_kernel": 3, "conv_out_kernel": 3, "cross_attention_dim": 2048,
            "cross_attention_norm": null, "down_block_types": ["DownBlock2D", "CrossAttnDownBlock2D", "CrossAttnDownBlock2D"],
            "downsample_padding": 1, "dual_cross_attention": false, "encoder_hid_dim": null, "encoder_hid_dim_type": null,
            "flip_sin_to_cos": true, "freq_shift": 0, "in_channels": 4, "layers_per_block": 2, "mid_block_only_cross_attention": null,
            "mid_block_scale_factor": 1, "mid_block_type": "UNetMidBlock2DCrossAttn", "norm_eps": 1e-05, "norm_num_groups": 32,
            "num_attention_heads": null, "num_class_embeds": null, "only_cross_attention": false, "out_channels": 4,
            "projection_class_embeddings_input_dim": 2816, "resnet_out_scale_factor": 1.0, "resnet_skip_time_act": false,
            "resnet_time_scale_shift": "default", "sample_size": 128, "time_cond_proj_dim": null, "time_embedding_act_fn": null,
            "time_embedding_dim": null, "time_embedding_type": "positional", "timestep_post_act": null,
            "transformer_layers_per_block": [1, 2, 10], "up_block_types": ["CrossAttnUpBlock2D", "CrossAttnUpBlock2D", "UpBlock2D"],
            "upcast_attention": null, "use_linear_projection": true
        }"#).unwrap()
    }

    #[test]
    fn sdxl_base_unet_config_parses_to_the_known_graph() {
        let s = unet_spec(&sdxl_unet_config()).unwrap();
        assert_eq!((s.time_dim, s.text_dim), (256, 1280));
        let b = &s.config.blocks;
        assert_eq!(b.len(), 3);
        assert_eq!(
            (
                b[0].out_channels,
                b[0].use_cross_attn,
                b[0].attention_head_dim
            ),
            (320, None, 5)
        );
        assert_eq!(
            (
                b[1].out_channels,
                b[1].use_cross_attn,
                b[1].attention_head_dim
            ),
            (640, Some(2), 10)
        );
        assert_eq!(
            (
                b[2].out_channels,
                b[2].use_cross_attn,
                b[2].attention_head_dim
            ),
            (1280, Some(10), 20)
        );
        assert_eq!(s.config.cross_attention_dim, 2048);
        assert!(s.config.use_linear_projection);
    }

    #[test]
    fn unet_config_refuses_unknown_features() {
        for (k, v) in [
            ("addition_embed_type", json!("image")),
            ("class_embed_type", json!("timestep")),
            ("in_channels", json!(9)),
            ("resnet_time_scale_shift", json!("scale_shift")),
            (
                "down_block_types",
                json!([
                    "DownBlock2D",
                    "SimpleCrossAttnDownBlock2D",
                    "CrossAttnDownBlock2D"
                ]),
            ),
            (
                "up_block_types",
                json!(["UpBlock2D", "CrossAttnUpBlock2D", "CrossAttnUpBlock2D"]),
            ),
            ("projection_class_embeddings_input_dim", json!(1000)),
            ("transformer_layers_per_block", json!([1, 2])),
            ("attention_head_dim", json!([5, 10, 7])),
        ] {
            let mut c = sdxl_unet_config();
            c[k] = v;
            assert!(unet_spec(&c).is_err(), "{k} should be refused");
        }
    }

    #[test]
    fn scheduler_config_allow_list() {
        let base = json!({"_class_name": "EulerDiscreteScheduler", "beta_end": 0.012, "beta_schedule": "scaled_linear",
            "beta_start": 0.00085, "interpolation_type": "linear", "num_train_timesteps": 1000, "prediction_type": "epsilon",
            "sample_max_value": 1.0, "set_alpha_to_one": false, "skip_prk_steps": true, "steps_offset": 1,
            "timestep_spacing": "leading", "trained_betas": null, "use_karras_sigmas": false});
        let s = sched_spec(&base).unwrap();
        assert_eq!(s.steps_offset, 1);
        for (k, v) in [
            ("use_karras_sigmas", json!(true)),
            ("beta_schedule", json!("linear")),
            ("prediction_type", json!("sample")),
            ("timestep_spacing", json!("karras")),
            ("interpolation_type", json!("log_linear")),
        ] {
            let mut c = base.clone();
            c[k] = v;
            assert!(sched_spec(&c).is_err(), "{k} should be refused");
        }
    }

    #[test]
    fn euler_leading_schedule_matches_diffusers_numbers() {
        // Numbers printed by diffusers 0.43.0 EulerDiscreteScheduler.from_pretrained(<sdxl-base>/scheduler) on
        // 2026-12-12: set_timesteps(4) -> timesteps [751, 501, 251, 1], sigmas [4.1166983, 1.6236930, 0.6983986,
        // 0.0413145, 0], init_noise_sigma 4.2364140; set_timesteps(30) -> timesteps [958, 925, 892, ...], sigma0 11.476851.
        // diffusers computes in float32, NEXUS in float64: agreement to ~1e-6 relative.
        let spec = SchedSpec {
            prediction: PredictionType::Epsilon,
            steps_offset: 1,
            spacing: TimestepSpacing::Leading,
            train_steps: 1000,
            beta_start: 0.00085,
            beta_end: 0.012,
        };
        let e = EulerDiscrete::new(&spec, 4).unwrap();
        assert_eq!(e.timesteps, vec![751.0, 501.0, 251.0, 1.0]);
        assert_eq!(e.sigmas.len(), 5);
        assert_eq!(*e.sigmas.last().unwrap(), 0.0);
        for (got, want) in e
            .sigmas
            .iter()
            .zip([4.1166983, 1.6236930, 0.6983986, 0.0413145, 0.0])
        {
            assert!(
                (got - want).abs() <= 1e-5 * want.max(1.0),
                "{got} vs {want}"
            );
        }
        assert!((e.init_noise_sigma - 4.2364140).abs() < 1e-5);
        let e30 = EulerDiscrete::new(&spec, 30).unwrap();
        assert_eq!(&e30.timesteps[..3], &[958.0, 925.0, 892.0]);
        assert!((e30.sigmas[0] - 11.476851).abs() < 1e-4);
        assert!(EulerDiscrete::new(&spec, 0).is_err());
    }

    #[test]
    fn scheduler_names_are_allow_listed() {
        assert_eq!(SdxlScheduler::parse("euler").unwrap(), SdxlScheduler::Euler);
        assert_eq!(SdxlScheduler::parse("ddim").unwrap(), SdxlScheduler::Ddim);
        assert!(SdxlScheduler::parse("dpm++; rm -rf /").is_err());
    }

    #[test]
    fn request_ranges_are_checked() {
        let ok = SdxlRequest {
            prompt: "a",
            negative: "",
            width: 1024,
            height: 1024,
            steps: 30,
            guidance: 5.0,
            scheduler: SdxlScheduler::Euler,
            seed: 1,
        };
        assert!(check_request(&ok).is_ok());
        for bad in [
            SdxlRequest {
                width: 1088,
                ..ok.clone()
            },
            SdxlRequest {
                height: 100,
                ..ok.clone()
            },
            SdxlRequest {
                steps: 0,
                ..ok.clone()
            },
            SdxlRequest {
                steps: 101,
                ..ok.clone()
            },
            SdxlRequest {
                guidance: f64::NAN,
                ..ok.clone()
            },
            SdxlRequest {
                guidance: 0.5,
                ..ok.clone()
            },
        ] {
            assert!(check_request(&bad).is_err());
        }
    }

    /// Writes a safetensors file by hand (header + data) for the reader tests.
    fn write_st(path: &Path, header: &serde_json::Value, data: &[u8]) {
        let h = serde_json::to_vec(header).unwrap();
        let mut b = (h.len() as u64).to_le_bytes().to_vec();
        b.extend_from_slice(&h);
        b.extend_from_slice(data);
        std::fs::write(path, b).unwrap();
    }

    #[test]
    fn streaming_reader_converts_and_refuses_bad_files() {
        let d = std::env::temp_dir().join(format!("nexus-sdxl-st-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("a.safetensors");
        let mut data = Vec::new();
        for v in [1.5f32, -2.0] {
            data.extend_from_slice(&half::f16::from_f32(v).to_le_bytes());
        }
        data.extend_from_slice(&3.25f32.to_le_bytes());
        write_st(
            &p,
            &json!({"__metadata__": {"format": "pt"}, "h": {"dtype": "F16", "shape": [2], "data_offsets": [0, 4]},
                              "f": {"dtype": "F32", "shape": [1, 1], "data_offsets": [4, 8]}}),
            &data,
        );
        let (m, sha) = read_safetensors_f32(&p, 1 << 20, &Device::Cpu).unwrap();
        assert_eq!(m["h"].to_vec1::<f32>().unwrap(), vec![1.5, -2.0]);
        assert_eq!(
            m["f"].flatten_all().unwrap().to_vec1::<f32>().unwrap(),
            vec![3.25]
        );
        assert_eq!(
            sha,
            crate::media_provenance::sha256_hex(&std::fs::read(&p).unwrap())
        );
        // Gap, overlap, wrong length, bad dtype, out of range, oversize cap: all refused.
        for h in [
            json!({"h": {"dtype": "F16", "shape": [2], "data_offsets": [0, 4]}, "f": {"dtype": "F32", "shape": [1], "data_offsets": [5, 9]}}),
            json!({"h": {"dtype": "F16", "shape": [2], "data_offsets": [0, 4]}, "f": {"dtype": "F32", "shape": [1], "data_offsets": [2, 6]}}),
            json!({"h": {"dtype": "F16", "shape": [3], "data_offsets": [0, 4]}, "f": {"dtype": "F32", "shape": [1], "data_offsets": [4, 8]}}),
            json!({"h": {"dtype": "I64", "shape": [1], "data_offsets": [0, 8]}}),
            json!({"h": {"dtype": "F32", "shape": [4], "data_offsets": [0, 16]}}),
            json!({"h": {"dtype": "F32", "shape": [18446744073709551615u64, 2], "data_offsets": [0, 8]}}),
        ] {
            write_st(&p, &h, &data);
            assert!(
                read_safetensors_f32(&p, 1 << 20, &Device::Cpu).is_err(),
                "{h}"
            );
        }
        assert!(
            read_safetensors_f32(&p, 4, &Device::Cpu).is_err(),
            "size cap"
        );
        #[cfg(unix)]
        {
            let l = d.join("link.safetensors");
            let _ = std::fs::remove_file(&l);
            std::os::unix::fs::symlink(&p, &l).unwrap();
            assert!(
                read_safetensors_f32(&l, 1 << 20, &Device::Cpu).is_err(),
                "symlink refused"
            );
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn text_time_unet_refuses_missing_or_misshaped_conditioning() {
        use candle_nn::VarMap;
        let dev = Device::Cpu;
        let vm = VarMap::new();
        let vb = VarBuilder::from_varmap(&vm, DType::F32, &dev);
        let mut cfg = sdxl_unet_config();
        cfg["block_out_channels"] = json!([32, 64]);
        cfg["down_block_types"] = json!(["DownBlock2D", "CrossAttnDownBlock2D"]);
        cfg["up_block_types"] = json!(["CrossAttnUpBlock2D", "UpBlock2D"]);
        cfg["attention_head_dim"] = json!([2, 4]);
        cfg["transformer_layers_per_block"] = json!([1, 2]);
        cfg["norm_num_groups"] = json!(8);
        cfg["cross_attention_dim"] = json!(16);
        cfg["addition_time_embed_dim"] = json!(4);
        cfg["projection_class_embeddings_input_dim"] = json!(32); // 8 text + 6 * 4
        let s = unet_spec(&cfg).unwrap();
        let u = DeepCacheUNet::new_with_gelu(vb.clone(), 4, 4, s.config.clone(), true)
            .unwrap()
            .with_text_time(vb, s.time_dim, s.text_dim)
            .unwrap();
        assert!(u.needs_added_cond());
        let x = Tensor::randn(0f32, 1.0, (1, 4, 8, 8), &dev).unwrap();
        let ctx = Tensor::randn(0f32, 1.0, (1, 5, 16), &dev).unwrap();
        let pooled = Tensor::randn(0f32, 1.0, (1, 8), &dev).unwrap();
        let ids = Tensor::new(&[[64f32, 64., 0., 0., 64., 64.]], &dev).unwrap();
        // Missing conditioning: refused.
        assert!(u.forward(&x, 500.0, &ctx).is_err());
        let ok = u.forward_pass_added(
            &x,
            500.0,
            &ctx,
            Some(&AddedCond {
                text_embeds: &pooled,
                time_ids: &ids,
            }),
            UNetPass::Full,
            None,
        );
        assert_eq!(ok.unwrap().dims(), &[1, 4, 8, 8]);
        // The size ids change the output (the add-embedding is really used).
        let ids2 = Tensor::new(&[[128f32, 128., 0., 0., 64., 64.]], &dev).unwrap();
        let a = u
            .forward_pass_added(
                &x,
                500.0,
                &ctx,
                Some(&AddedCond {
                    text_embeds: &pooled,
                    time_ids: &ids,
                }),
                UNetPass::Full,
                None,
            )
            .unwrap();
        let b = u
            .forward_pass_added(
                &x,
                500.0,
                &ctx,
                Some(&AddedCond {
                    text_embeds: &pooled,
                    time_ids: &ids2,
                }),
                UNetPass::Full,
                None,
            )
            .unwrap();
        assert_ne!(
            a.flatten_all().unwrap().to_vec1::<f32>().unwrap(),
            b.flatten_all().unwrap().to_vec1::<f32>().unwrap()
        );
        // Wrong widths: refused.
        let bad = Tensor::randn(0f32, 1.0, (1, 7), &dev).unwrap();
        assert!(u
            .forward_pass_added(
                &x,
                500.0,
                &ctx,
                Some(&AddedCond {
                    text_embeds: &bad,
                    time_ids: &ids
                }),
                UNetPass::Full,
                None
            )
            .is_err());
        let bad_ids = Tensor::new(&[[64f32, 64., 0., 0., 64.]], &dev).unwrap();
        assert!(u
            .forward_pass_added(
                &x,
                500.0,
                &ctx,
                Some(&AddedCond {
                    text_embeds: &pooled,
                    time_ids: &bad_ids
                }),
                UNetPass::Full,
                None
            )
            .is_err());
    }

    #[test]
    fn find_and_folder_check_need_the_text_time_unet() {
        let root = std::env::temp_dir().join(format!("nexus-sdxl-dir-{}", std::process::id()));
        let d = root.join("sdxl-base");
        let _ = std::fs::remove_dir_all(&root);
        for f in [
            "text_encoder/model.fp16.safetensors",
            "text_encoder_2/model.fp16.safetensors",
            "unet/diffusion_pytorch_model.fp16.safetensors",
            "vae/diffusion_pytorch_model.fp16.safetensors",
            "tokenizer/vocab.json",
            "tokenizer/merges.txt",
            "tokenizer_2/vocab.json",
            "tokenizer_2/merges.txt",
            "text_encoder/config.json",
            "text_encoder_2/config.json",
            "vae/config.json",
            "scheduler/scheduler_config.json",
        ] {
            std::fs::create_dir_all(d.join(f).parent().unwrap()).unwrap();
            std::fs::write(d.join(f), b"{}").unwrap();
        }
        std::fs::write(
            d.join("unet/config.json"),
            br#"{"cross_attention_dim":2048}"#,
        )
        .unwrap();
        assert!(!is_sdxl_folder(&d), "no text_time: not SDXL");
        std::fs::write(
            d.join("unet/config.json"),
            br#"{"addition_embed_type":"text_time"}"#,
        )
        .unwrap();
        assert!(is_sdxl_folder(&d));
        assert_eq!(find_sdxl_dir(&root), Some(d.clone()));
        let _ = std::fs::remove_dir_all(&root);
    }
}
