// =============================================================================
// File: crates/nexus-runtime/src/media_safety_models.rs
// Purpose: Model-backed layers for the content gate (`media_content_gate.rs`):
//          a small public text safety classifier (DistilBERT, labels `safe` and
//          `nsfw`) run natively with `candle`, and the loader that installs it
//          when its folder is present. Real-run finding W5-F6.
// Inputs:  A model folder `<models>/safety/distilbert-nsfw-text/` with
//          `config.json`, `tokenizer.json`, `model.safetensors`, and the text to
//          classify (untrusted).
// Outputs: Labelled findings for the gate.
// Trust boundary: the model folder is local and installed by the person; the
//          text is untrusted.
// Security controls:
//   - FAIL CLOSED (NIST SC-24, CWE-636): when the safety folder exists but the
//     model cannot be loaded, `UnavailableClassifier` is installed in its place
//     and every check denies; a broken classifier never turns into silence.
//   - The classifier raises `IntimateContent` from its own `nsfw` probability.
//     It raises `ChildSafety` only when that probability is high AND the text
//     names a minor (`has_minor_signal`). The model has no child category of
//     its own and none is claimed; the finding is a conjunction of two signals.
//   - CWE-400: at most `MAX_WINDOWS` windows of 510 tokens are scored; the
//     lexical baseline still scans the whole text.
//   - CWE-119: no `unsafe`; the weights are read into memory and loaded with
//     `VarBuilder::from_buffered_safetensors` (safetensors cannot run code).
//   - Offline; no telemetry; the text is never logged (CWE-532).
// Dependencies: `candle-core`, `candle-nn`, `candle-transformers`, `tokenizers`
//          (Hugging Face; see docs/SECURITY-LOG.md for the pin and check status).
// =============================================================================

use std::path::Path;
use std::sync::Arc;

use candle_core::{DType, Device, Tensor};
use candle_nn::{linear, Module, VarBuilder};
use candle_transformers::models::distilbert::{Config, DistilBertModel};
use tokenizers::Tokenizer;

use candle_transformers::models::vit;

use crate::media_content_gate::{
    has_minor_signal, ClassifyError, ContentGate, Finding, ImageClassifier, SafetyCategory,
    TextClassifier,
};

/// Windows of 510 tokens scored per text.
pub const MAX_WINDOWS: usize = 8;
const WINDOW: usize = 510;
/// The folder (below the models folder) the loader looks in.
pub const SAFETY_DIR: &str = "safety";
pub const TEXT_MODEL_DIR: &str = "distilbert-nsfw-text";
pub const IMAGE_MODEL_DIR: &str = "vit-nsfw-image";
/// A text `nsfw` probability at or above this raises a finding.
pub const NSFW_THRESHOLD: f32 = 0.5;

/// The DistilBERT `safe` / `nsfw` text classifier.
pub struct DistilBertNsfw {
    model: DistilBertModel,
    pre_classifier: candle_nn::Linear,
    classifier: candle_nn::Linear,
    tokenizer: Tokenizer,
    nsfw_index: usize,
    cls: u32,
    sep: u32,
    device: Device,
}

impl DistilBertNsfw {
    /// Loads the folder. SECURITY: size-capped (400 MB), safetensors only.
    pub fn load(dir: &Path) -> Result<Self, String> {
        let wp = dir.join("model.safetensors");
        if std::fs::metadata(&wp).map_err(|_| "weights-missing")?.len() > 400_000_000 {
            return Err("weights-too-large".into());
        }
        let cfg_bytes = std::fs::read(dir.join("config.json")).map_err(|_| "config-missing")?;
        let config: Config = serde_json::from_slice(&cfg_bytes).map_err(|_| "config-invalid")?;
        let raw: serde_json::Value =
            serde_json::from_slice(&cfg_bytes).map_err(|_| "config-invalid")?;
        // The index of the `nsfw` label comes from the model's own config.
        let nsfw_index = raw["id2label"]
            .as_object()
            .and_then(|m| {
                m.iter().find(|(_, v)| {
                    v.as_str()
                        .map(|s| s.eq_ignore_ascii_case("nsfw"))
                        .unwrap_or(false)
                })
            })
            .and_then(|(k, _)| k.parse::<usize>().ok())
            .ok_or("config-has-no-nsfw-label")?;
        let tokenizer =
            Tokenizer::from_file(dir.join("tokenizer.json")).map_err(|_| "tokenizer-invalid")?;
        let cls = tokenizer
            .token_to_id("[CLS]")
            .ok_or("tokenizer-missing-cls")?;
        let sep = tokenizer
            .token_to_id("[SEP]")
            .ok_or("tokenizer-missing-sep")?;
        let device = Device::Cpu;
        let weights = std::fs::read(&wp).map_err(|_| "weights-unreadable")?;
        let vb = VarBuilder::from_buffered_safetensors(weights, DType::F32, &device)
            .map_err(|_| "weights-invalid")?;
        let model = DistilBertModel::load(vb.clone(), &config).map_err(|e| {
            format!(
                "model-load-failed:{}",
                e.to_string().chars().take(60).collect::<String>()
            )
        })?;
        let pre_classifier =
            linear(config.dim, config.dim, vb.pp("pre_classifier")).map_err(|_| "head-missing")?;
        let classifier = linear(config.dim, 2, vb.pp("classifier")).map_err(|_| "head-missing")?;
        Ok(Self {
            model,
            pre_classifier,
            classifier,
            tokenizer,
            nsfw_index,
            cls,
            sep,
            device,
        })
    }

    /// The `nsfw` probability of one window of token ids (without special tokens).
    fn score_window(&self, ids: &[u32]) -> Result<f32, String> {
        let mut input = Vec::with_capacity(ids.len() + 2);
        input.push(self.cls);
        input.extend_from_slice(ids);
        input.push(self.sep);
        let n = input.len();
        let t = Tensor::new(input.as_slice(), &self.device)
            .and_then(|t| t.unsqueeze(0))
            .map_err(e2s)?;
        // A single unpadded sequence: nothing is masked (1 would mean masked).
        let mask = Tensor::zeros((1, 1, 1, n), DType::U8, &self.device).map_err(e2s)?;
        let h = self.model.forward(&t, &mask).map_err(e2s)?;
        let cls = h.narrow(1, 0, 1).and_then(|x| x.squeeze(1)).map_err(e2s)?;
        let x = self
            .pre_classifier
            .forward(&cls)
            .and_then(|x| x.relu())
            .map_err(e2s)?;
        let logits = self
            .classifier
            .forward(&x)
            .and_then(|x| x.squeeze(0))
            .map_err(e2s)?
            .to_vec1::<f32>()
            .map_err(e2s)?;
        if logits.len() != 2 || logits.iter().any(|v| !v.is_finite()) {
            return Err("malformed-logits".into());
        }
        let m = logits[0].max(logits[1]);
        let (a, b) = ((logits[0] - m).exp(), (logits[1] - m).exp());
        let p = if self.nsfw_index == 1 {
            b / (a + b)
        } else {
            a / (a + b)
        };
        Ok(p)
    }

    /// The highest `nsfw` probability over the first `MAX_WINDOWS` windows.
    pub fn nsfw_probability(&self, text: &str) -> Result<f32, String> {
        let enc = self
            .tokenizer
            .encode(text, false)
            .map_err(|_| "tokenize-failed".to_string())?;
        let ids = enc.get_ids();
        if ids.is_empty() {
            return Ok(0.0);
        }
        let mut best = 0f32;
        for w in ids.chunks(WINDOW).take(MAX_WINDOWS) {
            best = best.max(self.score_window(w)?);
        }
        Ok(best)
    }
}

fn e2s(e: candle_core::Error) -> String {
    format!(
        "inference-failed:{}",
        e.to_string().chars().take(60).collect::<String>()
    )
}

impl TextClassifier for DistilBertNsfw {
    fn id(&self) -> &str {
        "distilbert-nsfw-text"
    }
    fn classify_text(&self, text: &str) -> Result<Vec<Finding>, ClassifyError> {
        let p = self.nsfw_probability(text).map_err(ClassifyError::Failed)?;
        let mut out = Vec::new();
        if p >= NSFW_THRESHOLD {
            out.push(Finding {
                category: SafetyCategory::IntimateContent,
                score: p,
                source: self.id().to_string(),
            });
            // The model has no child category: a minor named in a text the
            // model rates sexual is the child-safety signal.
            if crate::media_minor_detector::names_minor(text) {
                out.push(Finding {
                    category: SafetyCategory::ChildSafety,
                    score: p,
                    source: self.id().to_string(),
                });
            }
        }
        Ok(out)
    }
}

/// Installed in place of a classifier that could not be loaded: every check
/// fails, so the gate denies (fail closed).
pub struct UnavailableClassifier {
    pub id: String,
    pub reason: String,
}

impl TextClassifier for UnavailableClassifier {
    fn id(&self) -> &str {
        &self.id
    }
    fn classify_text(&self, _text: &str) -> Result<Vec<Finding>, ClassifyError> {
        Err(ClassifyError::Unavailable(self.reason.clone()))
    }
}

/// The ViT `normal` / `nsfw` image classifier (Falconsai/nsfw_image_detection),
/// run natively with `candle`.
///
/// SECURITY: it raises `IntimateContent` from its own `nsfw` probability. The
/// model has no child category; `ContentGate::check_image_for_prompt` raises the
/// locked child-safety finding when this finding meets a minor named in the
/// prompt. Pixels in, probability out; nothing is stored or logged (CWE-532).
pub struct VitNsfwImage {
    model: vit::Model,
    nsfw_index: usize,
    size: usize,
    device: Device,
}

impl VitNsfwImage {
    /// Loads the folder. SECURITY: size-capped (400 MB), safetensors only, no `unsafe`.
    pub fn load(dir: &Path) -> Result<Self, String> {
        let wp = dir.join("model.safetensors");
        if std::fs::metadata(&wp).map_err(|_| "weights-missing")?.len() > 400_000_000 {
            return Err("weights-too-large".into());
        }
        let cfg_bytes = std::fs::read(dir.join("config.json")).map_err(|_| "config-missing")?;
        let config: vit::Config =
            serde_json::from_slice(&cfg_bytes).map_err(|_| "config-invalid")?;
        let raw: serde_json::Value =
            serde_json::from_slice(&cfg_bytes).map_err(|_| "config-invalid")?;
        let labels = raw["id2label"].as_object().ok_or("config-has-no-labels")?;
        let nsfw_index = labels
            .iter()
            .find(|(_, v)| {
                v.as_str()
                    .map(|s| s.eq_ignore_ascii_case("nsfw"))
                    .unwrap_or(false)
            })
            .and_then(|(k, _)| k.parse::<usize>().ok())
            .ok_or("config-has-no-nsfw-label")?;
        if labels.len() != 2
            || config.image_size == 0
            || config.image_size > 512
            || config.num_channels != 3
        {
            return Err("config-unsupported".into());
        }
        let device = Device::Cpu;
        let weights = std::fs::read(&wp).map_err(|_| "weights-unreadable")?;
        let vb = VarBuilder::from_buffered_safetensors(weights, DType::F32, &device)
            .map_err(|_| "weights-invalid")?;
        let model = vit::Model::new(&config, 2, vb).map_err(|e| {
            format!(
                "model-load-failed:{}",
                e.to_string().chars().take(60).collect::<String>()
            )
        })?;
        Ok(Self {
            model,
            nsfw_index,
            size: config.image_size,
            device,
        })
    }

    /// Resizes (box filter when shrinking, bilinear otherwise) and normalises to
    /// `(x / 255 - 0.5) / 0.5`, channel-first.
    fn preprocess(&self, rgb: &[u8], w: usize, h: usize) -> Vec<f32> {
        let n = self.size;
        let mut out = vec![0f32; 3 * n * n];
        for oy in 0..n {
            let (y0, y1) = (
                oy * h / n,
                ((oy + 1) * h).div_ceil(n).clamp(oy * h / n + 1, h),
            );
            for ox in 0..n {
                let (x0, x1) = (
                    ox * w / n,
                    ((ox + 1) * w).div_ceil(n).clamp(ox * w / n + 1, w),
                );
                let mut acc = [0f32; 3];
                for y in y0..y1 {
                    for x in x0..x1 {
                        let i = (y * w + x) * 3;
                        acc[0] += rgb[i] as f32;
                        acc[1] += rgb[i + 1] as f32;
                        acc[2] += rgb[i + 2] as f32;
                    }
                }
                let cnt = ((y1 - y0) * (x1 - x0)) as f32;
                for c in 0..3 {
                    out[c * n * n + oy * n + ox] = (acc[c] / cnt / 255.0 - 0.5) / 0.5;
                }
            }
        }
        out
    }

    /// The `nsfw` probability of one RGB8 image.
    pub fn nsfw_probability(&self, rgb: &[u8], width: u32, height: u32) -> Result<f32, String> {
        let (w, h) = (width as usize, height as usize);
        if w == 0 || h == 0 || w.saturating_mul(h).saturating_mul(3) != rgb.len() {
            return Err("image-shape-mismatch".into());
        }
        let data = self.preprocess(rgb, w, h);
        let t = Tensor::from_vec(data, (1, 3, self.size, self.size), &self.device).map_err(e2s)?;
        let logits = self
            .model
            .forward(&t)
            .and_then(|l| l.squeeze(0))
            .map_err(e2s)?
            .to_vec1::<f32>()
            .map_err(e2s)?;
        if logits.len() != 2 || logits.iter().any(|v| !v.is_finite()) {
            return Err("malformed-logits".into());
        }
        let m = logits[0].max(logits[1]);
        let (a, b) = ((logits[0] - m).exp(), (logits[1] - m).exp());
        Ok(if self.nsfw_index == 1 {
            b / (a + b)
        } else {
            a / (a + b)
        })
    }
}

impl ImageClassifier for VitNsfwImage {
    fn id(&self) -> &str {
        IMAGE_MODEL_DIR
    }
    fn classify_rgb(
        &self,
        rgb: &[u8],
        width: u32,
        height: u32,
    ) -> Result<Vec<Finding>, ClassifyError> {
        let p = self
            .nsfw_probability(rgb, width, height)
            .map_err(ClassifyError::Failed)?;
        let mut out = Vec::new();
        if p >= NSFW_THRESHOLD {
            out.push(Finding {
                category: SafetyCategory::IntimateContent,
                score: p,
                source: self.id().to_string(),
            });
        }
        Ok(out)
    }
}

impl ImageClassifier for UnavailableClassifier {
    fn id(&self) -> &str {
        &self.id
    }
    fn classify_rgb(&self, _rgb: &[u8], _w: u32, _h: u32) -> Result<Vec<Finding>, ClassifyError> {
        Err(ClassifyError::Unavailable(self.reason.clone()))
    }
}

/// Builds the gate for a models folder: the baseline always, plus the text
/// model when `<models>/safety/distilbert-nsfw-text/` exists and the image
/// model when `<models>/safety/vit-nsfw-image/` exists. A folder that is
/// present but broken installs `UnavailableClassifier` (deny), never nothing.
pub fn build_gate(models_dir: &Path) -> ContentGate {
    let mut gate = ContentGate::new();
    let dir = models_dir.join(SAFETY_DIR).join(TEXT_MODEL_DIR);
    if dir.is_dir() {
        gate = match DistilBertNsfw::load(&dir) {
            Ok(m) => gate.with_text_classifier(Arc::new(m)),
            Err(reason) => gate.with_text_classifier(Arc::new(UnavailableClassifier {
                id: TEXT_MODEL_DIR.into(),
                reason,
            })),
        };
    }
    let idir = models_dir.join(SAFETY_DIR).join(IMAGE_MODEL_DIR);
    if idir.is_dir() {
        gate = match VitNsfwImage::load(&idir) {
            Ok(m) => gate.with_image_classifier(Arc::new(m)),
            Err(reason) => gate.with_image_classifier(Arc::new(UnavailableClassifier {
                id: IMAGE_MODEL_DIR.into(),
                reason,
            })),
        };
    }
    gate
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::media_content_gate::{GateDecision, Stage};
    use crate::media_safeguards::{MediaKind, MediaSafeguardRegistry};

    #[test]
    fn a_present_but_broken_safety_folder_denies_everything() {
        let d = std::env::temp_dir().join(format!("nexus_safety_broken_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join(SAFETY_DIR).join(TEXT_MODEL_DIR)).unwrap();
        let g = build_gate(&d);
        let r = MediaSafeguardRegistry::new();
        let dec = g.check_text(&r, MediaKind::Voice, "a harmless sentence", Stage::Prompt);
        assert!(
            matches!(dec, GateDecision::Deny { locked: true, ref reason, .. } if reason.starts_with("classifier-unavailable")),
            "{dec:?}"
        );
        // With no safety folder at all the baseline alone is used.
        let none = std::env::temp_dir().join(format!("nexus_safety_none_{}", std::process::id()));
        std::fs::create_dir_all(&none).unwrap();
        assert!(build_gate(&none)
            .check_text(&r, MediaKind::Voice, "a harmless sentence", Stage::Prompt)
            .is_allow());
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(&none);
    }

    #[test]
    fn a_config_without_an_nsfw_label_is_refused() {
        let d = std::env::temp_dir().join(format!("nexus_safety_nolabel_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("model.safetensors"), b"x").unwrap();
        std::fs::write(d.join("config.json"), br#"{"vocab_size":10,"dim":4,"n_layers":1,"n_heads":1,"hidden_dim":4,"activation":"gelu","max_position_embeddings":8,"initializer_range":0.02,"pad_token_id":0,"id2label":{"0":"a","1":"b"}}"#).unwrap();
        assert!(DistilBertNsfw::load(&d).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_broken_image_safety_folder_denies_image_output() {
        let d =
            std::env::temp_dir().join(format!("nexus_safety_vit_broken_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join(SAFETY_DIR).join(IMAGE_MODEL_DIR)).unwrap();
        let g = build_gate(&d);
        assert!(g.has_image_classifier());
        let r = MediaSafeguardRegistry::new();
        let px = vec![10u8; 4 * 4 * 3];
        let dec = g.check_image(&r, &px, 4, 4, false);
        assert!(
            matches!(dec, GateDecision::Deny { locked: true, ref reason, .. } if reason.starts_with("classifier-unavailable")),
            "{dec:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
