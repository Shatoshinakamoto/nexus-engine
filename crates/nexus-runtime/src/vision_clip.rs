// =============================================================================
// File: crates/nexus-runtime/src/vision_clip.rs
// Purpose: UNX-RUN-16 - a native CLIP vision encoder backend: image embeddings and zero-shot labels computed by the
//          runtime itself (candle-transformers' CLIP), instead of vectors supplied by the caller.
// Inputs:  a CLIP folder under the models directory (HF layout: config.json, model.safetensors, tokenizer.json,
//          optional preprocessor_config.json), decoded RGB pictures and label texts from requests.
// Outputs: L2-normalised image / text embeddings in the model's projection space, and zero-shot scores (softmax over
//          the model's own logit scale times cosine similarity, as CLIP was trained).
// Trust boundary: the folder content and the request data are untrusted.
// Security controls:
//   - CWE-400: weight file read with a size cap; config values bounded before they size anything; at most
//     `MAX_LABELS` labels of at most `MAX_LABEL_CHARS` characters; text truncated to the model's 77 positions.
//   - CWE-20: only `model_type: clip` with `quick_gelu` activations (what candle implements) is loaded; any other
//     configuration is refused by name instead of being run with the wrong activation.
//   - CWE-22 / CWE-59: the folder is found by name directly under the models directory; symlinks are skipped.
//   - CWE-502: safetensors only (no pickle).
//   - CWE-209: errors are fixed codes, no paths.
// Dependencies: candle-core / candle-nn / candle-transformers 0.11.1, tokenizers (all already in the workspace).
// =============================================================================

use std::path::{Path, PathBuf};

use candle_core::{DType, Device, Tensor};
use candle_nn::VarBuilder;
use candle_transformers::models::clip::{self, text_model, vision_model};
use tokenizers::Tokenizer;

use crate::image_codec::Rgb;

/// Most labels one zero-shot request may score.
pub const MAX_LABELS: usize = 64;
/// Longest label, in characters.
pub const MAX_LABEL_CHARS: usize = 256;
/// Largest CLIP weight file read (ViT-L/14 is about 1.7 GB in f32).
pub const MAX_CLIP_BYTES: u64 = 2_500_000_000;

/// A loaded CLIP model.
pub struct ClipBackend {
    model: clip::ClipModel,
    tokenizer: Tokenizer,
    device: Device,
    image_size: usize,
    mean: [f32; 3],
    std: [f32; 3],
    max_positions: usize,
    /// `exp(logit_scale)` read from the weights (CLIP's learned temperature; 100 for the OpenAI models).
    logit_scale_exp: f32,
    /// SHA-256 of the weight file (provenance; also the identity of the embedding space).
    pub model_sha256: String,
    /// Width of the shared projection space.
    pub projection_dim: usize,
    /// The folder name (display only).
    pub name: String,
}

fn e2s<E: std::fmt::Display>(_: E) -> String {
    "clip-compute-failed".to_string()
}

fn usize_in(v: &serde_json::Value, key: &str, lo: usize, hi: usize) -> Result<usize, String> {
    let n = v[key]
        .as_u64()
        .ok_or_else(|| format!("clip-config-missing:{key}"))? as usize;
    if (lo..=hi).contains(&n) {
        Ok(n)
    } else {
        Err(format!("clip-config-out-of-range:{key}"))
    }
}

/// True when `dir` looks like a CLIP folder this backend can load (files present, `model_type` clip).
pub fn is_clip_folder(dir: &Path) -> bool {
    ["config.json", "model.safetensors", "tokenizer.json"]
        .iter()
        .all(|f| dir.join(f).is_file())
        && std::fs::read(dir.join("config.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .is_some_and(|v| v["model_type"].as_str() == Some("clip"))
}

/// The CLIP folder to use: `name` when given (a direct sub-folder, letters/digits/`-_.` only), else the first sorted
/// sub-folder whose name starts with `clip` and that [`is_clip_folder`] accepts. Symlinks are never followed.
pub fn find_clip_dir(models_dir: &Path, name: Option<&str>) -> Result<PathBuf, String> {
    let ok_name = |n: &str| {
        !n.is_empty()
            && n.len() <= 128
            && n.chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
            && !n.starts_with('.')
    };
    let usable = |p: &Path| {
        std::fs::symlink_metadata(p)
            .map(|m| m.file_type().is_dir())
            .unwrap_or(false)
            && is_clip_folder(p)
    };
    if let Some(n) = name {
        // SECURITY: CWE-22 - a plain folder name, never a path.
        if !ok_name(n) {
            return Err("clip-model-name-invalid".into());
        }
        let p = models_dir.join(n);
        return if usable(&p) {
            Ok(p)
        } else {
            Err("clip-model-not-found".into())
        };
    }
    let mut names: Vec<String> = std::fs::read_dir(models_dir)
        .map_err(|_| "clip-model-not-found".to_string())?
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.starts_with("clip") && ok_name(n))
        .collect();
    names.sort();
    names
        .into_iter()
        .map(|n| models_dir.join(n))
        .find(|p| usable(p))
        .ok_or_else(|| "clip-model-not-found".into())
}

impl ClipBackend {
    /// Loads a CLIP folder accepted by [`is_clip_folder`].
    ///
    /// # Errors
    /// Fixed codes: missing files, a config out of range, an unsupported activation, oversized or invalid weights.
    pub fn load(dir: &Path) -> Result<Self, String> {
        if !is_clip_folder(dir) {
            return Err("not-a-clip-folder".into());
        }
        let cfg: serde_json::Value = serde_json::from_slice(
            &std::fs::read(dir.join("config.json"))
                .map_err(|_| "clip-config-unreadable".to_string())?,
        )
        .map_err(|_| "clip-config-invalid".to_string())?;
        let (t, v) = (&cfg["text_config"], &cfg["vision_config"]);
        // SECURITY: CWE-20 - candle's CLIP implements quick_gelu only; another activation would silently give wrong
        // vectors, so it is refused.
        for part in [t, v] {
            let act = part["hidden_act"].as_str().unwrap_or("quick_gelu");
            if act != "quick_gelu" {
                return Err("clip-activation-unsupported".into());
            }
        }
        let projection_dim = usize_in(&cfg, "projection_dim", 64, 2048)?;
        let max_positions = t["max_position_embeddings"]
            .as_u64()
            .unwrap_or(77)
            .clamp(8, 512) as usize;
        let text_config = text_model::ClipTextConfig {
            vocab_size: usize_in(t, "vocab_size", 1000, 300_000)?,
            embed_dim: usize_in(t, "hidden_size", 64, 4096)?,
            activation: text_model::Activation::QuickGelu,
            intermediate_size: usize_in(t, "intermediate_size", 64, 16384)?,
            max_position_embeddings: max_positions,
            pad_with: None,
            num_hidden_layers: usize_in(t, "num_hidden_layers", 1, 64)?,
            num_attention_heads: usize_in(t, "num_attention_heads", 1, 64)?,
            projection_dim,
        };
        let image_size = usize_in(v, "image_size", 32, 1024)?;
        let vision_config = vision_model::ClipVisionConfig {
            embed_dim: usize_in(v, "hidden_size", 64, 4096)?,
            activation: text_model::Activation::QuickGelu,
            intermediate_size: usize_in(v, "intermediate_size", 64, 16384)?,
            num_hidden_layers: usize_in(v, "num_hidden_layers", 1, 64)?,
            num_attention_heads: usize_in(v, "num_attention_heads", 1, 64)?,
            projection_dim,
            num_channels: 3,
            image_size,
            patch_size: usize_in(v, "patch_size", 4, 64)?,
        };
        let config = clip::ClipConfig {
            text_config,
            vision_config,
            logit_scale_init_value: cfg["logit_scale_init_value"].as_f64().unwrap_or(2.6592) as f32,
            image_size,
        };
        let (mut mean, mut std) = (
            [0.481_454_66, 0.457_827_5, 0.408_210_73],
            [0.268_629_54, 0.261_302_6, 0.275_777_1],
        );
        if let Some(pp) = std::fs::read(dir.join("preprocessor_config.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        {
            for (dst, key) in [(&mut mean, "image_mean"), (&mut std, "image_std")] {
                if let Some(a) = pp[key].as_array().filter(|a| a.len() == 3) {
                    for (i, x) in a.iter().enumerate() {
                        let f = x.as_f64().unwrap_or(-1.0) as f32;
                        // SECURITY: CWE-20 - bounded normalisation constants (no division by ~0).
                        if f.is_finite() && (0.01..=1.0).contains(&f) {
                            dst[i] = f;
                        }
                    }
                }
            }
        }
        let wpath = dir.join("model.safetensors");
        let len = std::fs::metadata(&wpath)
            .map_err(|_| "clip-weights-missing".to_string())?
            .len();
        if len > MAX_CLIP_BYTES {
            return Err("clip-weights-too-large".into());
        }
        let bytes = std::fs::read(&wpath).map_err(|_| "clip-weights-unreadable".to_string())?;
        let model_sha256 = crate::media_provenance::sha256_hex(&bytes);
        let device = Device::Cpu;
        let vb = VarBuilder::from_buffered_safetensors(bytes, DType::F32, &device)
            .map_err(|_| "clip-weights-invalid".to_string())?;
        let logit_scale_exp = if vb.contains_tensor("logit_scale") {
            vb.get(&[], "logit_scale")
                .and_then(|t| t.to_scalar::<f32>())
                .map_err(|_| "clip-weights-invalid".to_string())?
                .exp()
        } else {
            config.logit_scale_init_value.exp()
        };
        // SECURITY: CWE-20 - a bounded temperature (CLIP clamps it at 100 in training).
        if !logit_scale_exp.is_finite() || !(1.0..=1000.0).contains(&logit_scale_exp) {
            return Err("clip-logit-scale-out-of-range".into());
        }
        let model =
            clip::ClipModel::new(vb, &config).map_err(|_| "clip-weights-invalid".to_string())?;
        let tokenizer = Tokenizer::from_file(dir.join("tokenizer.json"))
            .map_err(|_| "clip-tokenizer-invalid".to_string())?;
        let name = dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("clip")
            .to_string();
        Ok(Self {
            model,
            tokenizer,
            device,
            image_size,
            mean,
            std,
            max_positions,
            logit_scale_exp,
            model_sha256,
            projection_dim,
            name,
        })
    }

    /// CLIP pixel values `[1, 3, S, S]`: shortest side resized to S with PIL-style bicubic (antialiased, rounded to
    /// 8 bits like PIL), centre crop, rescale and normalise - the `CLIPImageProcessor` steps.
    pub fn pixel_values(&self, img: &Rgb) -> Result<Tensor, String> {
        let s = self.image_size;
        let (w, h) = (img.width as usize, img.height as usize);
        if w == 0 || h == 0 || img.pixels.len() != w * h * 3 {
            return Err("image-invalid".into());
        }
        let (nw, nh) = if w <= h {
            (s, (s as u64 * h as u64 / w as u64) as usize)
        } else {
            ((s as u64 * w as u64 / h as u64) as usize, s)
        };
        let resized = resize_bicubic_u8(&img.pixels, w, h, nw.max(s), nh.max(s));
        let (rw, rh) = (nw.max(s), nh.max(s));
        let (top, left) = ((rh - s) / 2, (rw - s) / 2);
        let mut out = vec![0f32; 3 * s * s];
        for y in 0..s {
            for x in 0..s {
                let src = ((top + y) * rw + left + x) * 3;
                for c in 0..3 {
                    out[c * s * s + y * s + x] =
                        (resized[src + c] as f32 / 255.0 - self.mean[c]) / self.std[c];
                }
            }
        }
        Tensor::from_vec(out, (1, 3, s, s), &self.device).map_err(e2s)
    }

    /// The L2-normalised image embedding.
    pub fn embed_image(&self, img: &Rgb) -> Result<Vec<f32>, String> {
        let px = self.pixel_values(img)?;
        let f = self.model.get_image_features(&px).map_err(e2s)?;
        clip::div_l2_norm(&f)
            .and_then(|t| t.flatten_all())
            .and_then(|t| t.to_vec1::<f32>())
            .map_err(e2s)
    }

    /// The L2-normalised text embedding (one text, start/end tokens from the tokenizer, cut to the model's positions
    /// with the end token kept last so the pooled position is right).
    pub fn embed_text(&self, text: &str) -> Result<Vec<f32>, String> {
        let enc = self
            .tokenizer
            .encode(text, true)
            .map_err(|_| "tokenize-failed".to_string())?;
        let mut ids: Vec<u32> = enc.get_ids().to_vec();
        if ids.is_empty() {
            return Err("tokenize-failed".into());
        }
        if ids.len() > self.max_positions {
            let last = *ids.last().unwrap_or(&0);
            ids.truncate(self.max_positions - 1);
            ids.push(last);
        }
        let n = ids.len();
        let t = Tensor::from_vec(ids, (1, n), &self.device).map_err(e2s)?;
        let f = self.model.get_text_features(&t).map_err(e2s)?;
        clip::div_l2_norm(&f)
            .and_then(|t| t.flatten_all())
            .and_then(|t| t.to_vec1::<f32>())
            .map_err(e2s)
    }

    /// `exp(logit_scale)` of the model (CLIP's learned temperature, 100 for the OpenAI models).
    pub fn logit_scale(&self) -> f32 {
        self.logit_scale_exp
    }

    /// Zero-shot scores of `labels` for `img`: softmax over `logit_scale * cosine`, highest first, with the
    /// raw cosine kept per label. Labels are validated (count, length, display-safe).
    pub fn zero_shot(
        &self,
        img: &Rgb,
        labels: &[String],
    ) -> Result<Vec<crate::vision::LabeledScore>, String> {
        if labels.is_empty() {
            return Err("labels-empty".into());
        }
        if labels.len() > MAX_LABELS {
            return Err(format!("labels-cap-hit:{}>{}", labels.len(), MAX_LABELS));
        }
        for l in labels {
            if l.trim().is_empty()
                || l.chars().count() > MAX_LABEL_CHARS
                || l.chars().any(char::is_control)
            {
                return Err("label-invalid".into());
            }
        }
        let iv = self.embed_image(img)?;
        let mut sims = Vec::with_capacity(labels.len());
        for l in labels {
            let tv = self.embed_text(l)?;
            sims.push(tv.iter().zip(&iv).map(|(a, b)| a * b).sum::<f32>());
        }
        let scale = self.logit_scale();
        let max = sims.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
        let exps: Vec<f32> = sims.iter().map(|s| ((s - max) * scale).exp()).collect();
        let total: f32 = exps.iter().sum();
        let mut out: Vec<crate::vision::LabeledScore> = labels
            .iter()
            .zip(sims.iter().zip(&exps))
            .map(|(l, (s, e))| crate::vision::LabeledScore {
                label: l.clone(),
                similarity: *s,
                score: e / total,
                rank: 0,
            })
            .collect();
        out.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        for (i, s) in out.iter_mut().enumerate() {
            s.rank = i + 1;
        }
        Ok(out)
    }
}

/// One cached backend per process (the last folder used): loading CLIP takes a second or two and ~600 MB.
static CACHE: std::sync::Mutex<Option<(PathBuf, std::sync::Arc<ClipBackend>)>> =
    std::sync::Mutex::new(None);

/// The backend for `dir`, loaded once and reused (blocking: call from `spawn_blocking`).
pub fn cached(dir: &Path) -> Result<std::sync::Arc<ClipBackend>, String> {
    let mut g = CACHE
        .lock()
        .map_err(|_| "clip-cache-poisoned".to_string())?;
    if let Some((p, b)) = g.as_ref() {
        if p == dir {
            return Ok(std::sync::Arc::clone(b));
        }
    }
    // LTX-E34: the operator's licence list comes before any weight (NIST AC-3).
    crate::licence_gate::enforce_media("picture-search-model", dir, &[])?;
    let b = std::sync::Arc::new(ClipBackend::load(dir)?);
    *g = Some((dir.to_path_buf(), std::sync::Arc::clone(&b)));
    Ok(b)
}

/// Decodes a request picture: a `data:image/...;base64,` URL or bare base64 (PNG or JPEG, bounded decoder).
pub fn decode_request_image(image: &str) -> Result<Rgb, String> {
    let r = if image.starts_with("data:") {
        crate::vision_input::decode_data_url_picture(image)
    } else {
        crate::vision_input::decode_base64_picture(image)
    };
    r.map_err(|_| "image-invalid".to_string())
}

/// PIL `Image.resize(..., BICUBIC)` for RGB8: separable cubic convolution (a = -0.5) whose support widens with the
/// shrink factor (antialiasing), horizontal pass first, each pass rounded and clamped to 8 bits like PIL.
pub fn resize_bicubic_u8(src: &[u8], w: usize, h: usize, nw: usize, nh: usize) -> Vec<u8> {
    fn cubic(x: f64) -> f64 {
        let a = -0.5;
        let x = x.abs();
        if x < 1.0 {
            ((a + 2.0) * x - (a + 3.0)) * x * x + 1.0
        } else if x < 2.0 {
            (((x - 5.0) * x + 8.0) * x - 4.0) * a
        } else {
            0.0
        }
    }
    fn coeffs(src: usize, dst: usize) -> Vec<(usize, Vec<f64>)> {
        let scale = src as f64 / dst as f64;
        let fscale = scale.max(1.0);
        let support = 2.0 * fscale;
        (0..dst)
            .map(|i| {
                let center = (i as f64 + 0.5) * scale;
                let lo = (center - support + 0.5).floor().max(0.0) as usize;
                let hi = ((center + support + 0.5).floor() as usize).min(src);
                let mut ws: Vec<f64> = (lo..hi)
                    .map(|j| cubic((j as f64 - center + 0.5) / fscale))
                    .collect();
                let sum: f64 = ws.iter().sum();
                if sum != 0.0 {
                    ws.iter_mut().for_each(|v| *v /= sum);
                }
                (lo, ws)
            })
            .collect()
    }
    let clamp8 = |v: f64| v.round().clamp(0.0, 255.0) as u8;
    let cx = coeffs(w, nw);
    let mut tmp = vec![0u8; h * nw * 3];
    for y in 0..h {
        for (x, (lo, ws)) in cx.iter().enumerate() {
            let mut acc = [0f64; 3];
            for (j, wt) in ws.iter().enumerate() {
                let s = (y * w + lo + j) * 3;
                for c in 0..3 {
                    acc[c] += wt * src[s + c] as f64;
                }
            }
            for c in 0..3 {
                tmp[(y * nw + x) * 3 + c] = clamp8(acc[c]);
            }
        }
    }
    let cy = coeffs(h, nh);
    let mut out = vec![0u8; nh * nw * 3];
    for (y, (lo, ws)) in cy.iter().enumerate() {
        for x in 0..nw {
            let mut acc = [0f64; 3];
            for (j, wt) in ws.iter().enumerate() {
                let s = ((lo + j) * nw + x) * 3;
                for c in 0..3 {
                    acc[c] += wt * tmp[s + c] as f64;
                }
            }
            for c in 0..3 {
                out[(y * nw + x) * 3 + c] = clamp8(acc[c]);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bicubic_keeps_a_flat_picture_flat_and_sizes_right() {
        let src = vec![77u8; 40 * 30 * 3];
        let out = resize_bicubic_u8(&src, 40, 30, 20, 15);
        assert_eq!(out.len(), 20 * 15 * 3);
        assert!(out.iter().all(|&v| v == 77));
        let up = resize_bicubic_u8(&src, 40, 30, 80, 60);
        assert!(up.iter().all(|&v| v == 77));
    }

    #[test]
    fn folder_lookup_refuses_paths_and_missing_models() {
        let dir = std::env::temp_dir().join(format!("nexus-clip-find-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(
            find_clip_dir(&dir, Some("../etc")).unwrap_err(),
            "clip-model-name-invalid"
        );
        assert_eq!(
            find_clip_dir(&dir, Some("clip-x")).unwrap_err(),
            "clip-model-not-found"
        );
        assert_eq!(
            find_clip_dir(&dir, None).unwrap_err(),
            "clip-model-not-found"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
