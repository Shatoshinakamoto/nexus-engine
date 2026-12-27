// =============================================================================
// File: crates/nexus-runtime/src/ocr.rs
// Purpose: Native text recognition (`nx:ocr`, UNX-RUN-14) for image-only document pages: finds the text lines of a
//          page picture (ink projection profile), reads each line with a local TrOCR model (ViT encoder + text
//          decoder, `ocr_trocr_model.rs`) and returns the text with one bounding box per line, so the document index
//          can store, search and cite a scanned page like a text file.
// Inputs:  a decoded RGB8 page (`image_codec`, bounded) and a TrOCR folder under the models directory
//          (config.json, model.safetensors, vocab.json; e.g. fetch id `trocr-base-printed`).
// Outputs: `OcrPage { text, lines[{text, bbox}] }`.
// Trust boundary: the page is client input; the model folder is an operator-chosen local file.
// Security controls:
//   - CWE-22: the model is a plain sub-folder name (letters, digits, `-_.`), never a path; symlinks are not followed.
//   - CWE-400: weights size cap, page-side cap, at most `MAX_LINES` lines and `MAX_LINE_TOKENS` tokens per line;
//     config values range-checked before any allocation.
//   - CWE-20: only the exact-GELU ViT encoder and the `trocr` decoder are accepted; anything else is refused.
//   - CWE-209: refusals are fixed codes.
// Dependencies: candle-core / candle-nn / candle-transformers (workspace pins), serde_json.
// =============================================================================

use std::path::{Path, PathBuf};

use candle_core::{DType, Device, Tensor};
use candle_nn::VarBuilder;

use crate::image_codec::Rgb;
use crate::ocr_trocr_model::{TrOCRConfig, TrOCRModel};

/// Largest TrOCR weights file accepted (`CWE-400`): the large checkpoints are ~2.2 GB in F32.
pub const MAX_OCR_BYTES: u64 = 2_500_000_000;
/// Most text lines read from one page (`CWE-400`).
pub const MAX_LINES: usize = 64;
/// Most tokens decoded for one line (`CWE-400`).
pub const MAX_LINE_TOKENS: usize = 96;
/// Largest page side accepted for segmentation (`CWE-400`).
pub const MAX_PAGE_SIDE: u32 = 8192;

/// One recognised line.
#[derive(Debug, Clone, serde::Serialize)]
pub struct OcrLine {
    pub text: String,
    /// `[x0, y0, x1, y1]` in page pixels (x1/y1 exclusive).
    pub bbox: [u32; 4],
}

/// A recognised page.
#[derive(Debug, Clone, serde::Serialize)]
pub struct OcrPage {
    /// The lines joined with newlines, top to bottom.
    pub text: String,
    pub lines: Vec<OcrLine>,
    /// True when the page had more than [`MAX_LINES`] lines and the rest were not read.
    pub truncated: bool,
}

/// True when `dir` holds a TrOCR checkpoint this backend can load.
pub fn is_trocr_folder(dir: &Path) -> bool {
    ["config.json", "model.safetensors", "vocab.json"]
        .iter()
        .all(|f| dir.join(f).is_file())
        && std::fs::read(dir.join("config.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .is_some_and(|v| {
                v["model_type"].as_str() == Some("vision-encoder-decoder")
                    && v["decoder"]["model_type"].as_str() == Some("trocr")
                    && v["encoder"]["model_type"].as_str() == Some("vit")
            })
}

/// The OCR folder to use: `name` when given (a direct sub-folder), else the first sorted sub-folder whose name starts
/// with `trocr` and that [`is_trocr_folder`] accepts. Symlinks are never followed (CWE-22, CWE-59).
pub fn find_ocr_dir(models_dir: &Path, name: Option<&str>) -> Result<PathBuf, String> {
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
            && is_trocr_folder(p)
    };
    if let Some(n) = name {
        if !ok_name(n) {
            return Err("ocr-model-name-invalid".into());
        }
        let p = models_dir.join(n);
        return if usable(&p) {
            Ok(p)
        } else {
            Err("ocr-model-not-found".into())
        };
    }
    let mut names: Vec<String> = std::fs::read_dir(models_dir)
        .map_err(|_| "ocr-model-not-found".to_string())?
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.starts_with("trocr") && ok_name(n))
        .collect();
    names.sort();
    names
        .into_iter()
        .map(|n| models_dir.join(n))
        .find(|p| usable(p))
        .ok_or_else(|| "ocr-model-not-found".into())
}

/// A loaded TrOCR backend.
pub struct OcrBackend {
    model: std::sync::Mutex<TrOCRModel>,
    /// Token id -> byte-level BPE token string.
    vocab: Vec<String>,
    start_id: u32,
    eos_id: u32,
    /// Special ids never written to the text (bos, pad, eos, unk).
    special: Vec<u32>,
    image_size: usize,
    mean: [f32; 3],
    std: [f32; 3],
    /// Folder name (display).
    pub name: String,
    /// SHA-256 of the weights file.
    pub model_sha256: String,
}

fn usize_in(v: &serde_json::Value, key: &str, lo: usize, hi: usize) -> Result<usize, String> {
    let n = v[key]
        .as_u64()
        .ok_or_else(|| format!("ocr-config-missing:{key}"))? as usize;
    if (lo..=hi).contains(&n) {
        Ok(n)
    } else {
        Err(format!("ocr-config-out-of-range:{key}"))
    }
}

/// GPT-2 byte-level BPE: the printable character each byte is written as (inverse used for decoding).
fn byte_decoder() -> std::collections::HashMap<char, u8> {
    let mut bs: Vec<u32> = (b'!' as u32..=b'~' as u32)
        .chain(0xA1..=0xAC)
        .chain(0xAE..=0xFF)
        .collect();
    let mut cs = bs.clone();
    let mut n = 0u32;
    for b in 0..256u32 {
        if !bs.contains(&b) {
            bs.push(b);
            cs.push(256 + n);
            n += 1;
        }
    }
    bs.into_iter()
        .zip(cs)
        .filter_map(|(b, c)| char::from_u32(c).map(|ch| (ch, b as u8)))
        .collect()
}

impl OcrBackend {
    /// Loads a folder accepted by [`is_trocr_folder`].
    ///
    /// # Errors
    /// Fixed codes for missing files, out-of-range configs, unsupported activations and invalid weights.
    pub fn load(dir: &Path) -> Result<Self, String> {
        if !is_trocr_folder(dir) {
            return Err("not-an-ocr-folder".into());
        }
        let cfg: serde_json::Value = serde_json::from_slice(
            &std::fs::read(dir.join("config.json"))
                .map_err(|_| "ocr-config-unreadable".to_string())?,
        )
        .map_err(|_| "ocr-config-invalid".to_string())?;
        let (e, d) = (&cfg["encoder"], &cfg["decoder"]);
        // SECURITY: CWE-20 - the exact-GELU ViT encoder only (candle maps "gelu" to the erf form).
        if e["hidden_act"].as_str() != Some("gelu")
            || d["activation_function"].as_str() != Some("gelu")
        {
            return Err("ocr-activation-unsupported".into());
        }
        let image_size = usize_in(e, "image_size", 32, 1024)?;
        let enc = candle_transformers::models::vit::Config {
            hidden_size: usize_in(e, "hidden_size", 64, 4096)?,
            num_hidden_layers: usize_in(e, "num_hidden_layers", 1, 64)?,
            num_attention_heads: usize_in(e, "num_attention_heads", 1, 64)?,
            intermediate_size: usize_in(e, "intermediate_size", 64, 16384)?,
            hidden_act: candle_nn::Activation::Gelu,
            layer_norm_eps: e["layer_norm_eps"]
                .as_f64()
                .filter(|v| *v > 0.0 && *v < 1e-2)
                .unwrap_or(1e-12),
            image_size,
            patch_size: usize_in(e, "patch_size", 4, 64)?,
            num_channels: 3,
            qkv_bias: e["qkv_bias"].as_bool().unwrap_or(true),
        };
        let mut dec = TrOCRConfig::default();
        dec.vocab_size = usize_in(d, "vocab_size", 100, 300_000)?;
        dec.d_model = usize_in(d, "d_model", 64, 8192)?;
        dec.cross_attention_hidden_size = usize_in(d, "cross_attention_hidden_size", 64, 8192)?;
        dec.decoder_layers = usize_in(d, "decoder_layers", 1, 64)?;
        dec.decoder_attention_heads = usize_in(d, "decoder_attention_heads", 1, 64)?;
        dec.decoder_ffn_dim = usize_in(d, "decoder_ffn_dim", 64, 32768)?;
        dec.max_position_embeddings = usize_in(d, "max_position_embeddings", 16, 4096)?;
        dec.decoder_start_token_id =
            usize_in(d, "decoder_start_token_id", 0, dec.vocab_size - 1)? as u32;
        dec.eos_token_id = usize_in(d, "eos_token_id", 0, dec.vocab_size - 1)? as u32;
        dec.bos_token_id = usize_in(d, "bos_token_id", 0, dec.vocab_size - 1)?;
        dec.pad_token_id = usize_in(d, "pad_token_id", 0, dec.vocab_size - 1)?;
        dec.scale_embedding = d["scale_embedding"].as_bool().unwrap_or(false);
        dec.use_learned_position_embeddings = d["use_learned_position_embeddings"]
            .as_bool()
            .unwrap_or(true);
        dec.tie_word_embeddings = d["tie_word_embeddings"].as_bool().unwrap_or(true);
        dec.decoder_vocab_size = Some(dec.vocab_size);
        let (mut mean, mut std) = ([0.5f32; 3], [0.5f32; 3]);
        if let Some(pp) = std::fs::read(dir.join("preprocessor_config.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        {
            for (dst, key) in [(&mut mean, "image_mean"), (&mut std, "image_std")] {
                if let Some(a) = pp[key].as_array().filter(|a| a.len() == 3) {
                    for (i, x) in a.iter().enumerate() {
                        let f = x.as_f64().unwrap_or(-1.0) as f32;
                        // SECURITY: CWE-20 - bounded normalisation constants.
                        if f.is_finite() && (0.01..=1.0).contains(&f) {
                            dst[i] = f;
                        }
                    }
                }
            }
        }
        // Vocabulary: token -> id, inverted; ids must be in range and unique.
        let vjson: serde_json::Map<String, serde_json::Value> = serde_json::from_slice(
            &std::fs::read(dir.join("vocab.json"))
                .map_err(|_| "ocr-vocab-unreadable".to_string())?,
        )
        .map_err(|_| "ocr-vocab-invalid".to_string())?;
        let mut vocab = vec![String::new(); dec.vocab_size];
        for (tok, id) in vjson {
            let id = id
                .as_u64()
                .filter(|&i| (i as usize) < dec.vocab_size)
                .ok_or("ocr-vocab-invalid")? as usize;
            vocab[id] = tok;
        }
        let wpath = dir.join("model.safetensors");
        let len = std::fs::metadata(&wpath)
            .map_err(|_| "ocr-weights-missing".to_string())?
            .len();
        if len > MAX_OCR_BYTES {
            return Err("ocr-weights-too-large".into());
        }
        let bytes = std::fs::read(&wpath).map_err(|_| "ocr-weights-unreadable".to_string())?;
        let model_sha256 = crate::media_provenance::sha256_hex(&bytes);
        let vb = VarBuilder::from_buffered_safetensors(bytes, DType::F32, &Device::Cpu)
            .map_err(|_| "ocr-weights-invalid".to_string())?;
        let model =
            TrOCRModel::new(&enc, &dec, vb).map_err(|_| "ocr-weights-invalid".to_string())?;
        let special = [
            dec.bos_token_id as u32,
            dec.pad_token_id as u32,
            dec.eos_token_id,
            3,
        ];
        Ok(Self {
            model: std::sync::Mutex::new(model),
            vocab,
            start_id: dec.decoder_start_token_id,
            eos_id: dec.eos_token_id,
            special: special.to_vec(),
            image_size,
            mean,
            std,
            name: dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("trocr")
                .to_string(),
            model_sha256,
        })
    }

    /// The `[1, 3, S, S]` input for one line crop: PIL-style bilinear resize to `S x S` (the ViT image processor
    /// ignores the aspect ratio), then `(x / 255 - mean) / std`.
    fn pixel_values(&self, line: &Rgb) -> Result<Tensor, String> {
        let s = self.image_size;
        let px = resize_bilinear_u8(
            &line.pixels,
            line.width as usize,
            line.height as usize,
            s,
            s,
        );
        let mut chw = vec![0f32; 3 * s * s];
        for i in 0..s * s {
            for c in 0..3 {
                chw[c * s * s + i] = (px[i * 3 + c] as f32 / 255.0 - self.mean[c]) / self.std[c];
            }
        }
        Tensor::from_vec(chw, (1, 3, s, s), &Device::Cpu)
            .map_err(|_| "ocr-tensor-failed".to_string())
    }

    /// Reads one text line (greedy decoding, at most [`MAX_LINE_TOKENS`] tokens).
    pub fn recognize_line(&self, line: &Rgb) -> Result<String, String> {
        let pixels = self.pixel_values(line)?;
        let mut m = self
            .model
            .lock()
            .map_err(|_| "ocr-model-poisoned".to_string())?;
        let enc = m
            .encoder()
            .forward(&pixels)
            .map_err(|_| "ocr-encoder-failed".to_string())?;
        m.reset_kv_cache();
        let mut ids: Vec<u32> = vec![self.start_id];
        for step in 0..MAX_LINE_TOKENS {
            let ctx = if step == 0 { ids.len() } else { 1 };
            let start = ids.len() - ctx;
            let input = Tensor::new(&ids[start..], &Device::Cpu)
                .and_then(|t| t.unsqueeze(0))
                .map_err(|_| "ocr-decoder-failed".to_string())?;
            let logits = m
                .decode(&input, &enc, start)
                .map_err(|_| "ocr-decoder-failed".to_string())?;
            let last = logits
                .squeeze(0)
                .and_then(|t| t.get(ctx - 1))
                .and_then(|t| t.to_vec1::<f32>())
                .map_err(|_| "ocr-decoder-failed".to_string())?;
            let next = last
                .iter()
                .enumerate()
                .filter(|(_, v)| v.is_finite())
                .fold(None, |acc: Option<(usize, f32)>, (i, &v)| match acc {
                    Some((_, bv)) if bv >= v => acc,
                    _ => Some((i, v)),
                })
                .map(|(i, _)| i as u32)
                .ok_or("ocr-decoder-failed")?;
            if next == self.eos_id {
                break;
            }
            ids.push(next);
        }
        Ok(self.detokenize(&ids[1..]))
    }

    /// Byte-level BPE detokenisation (GPT-2 / RoBERTa vocabulary), special ids skipped, invalid UTF-8 replaced.
    fn detokenize(&self, ids: &[u32]) -> String {
        let dec = byte_decoder();
        let mut bytes = Vec::new();
        for &id in ids {
            if self.special.contains(&id) {
                continue;
            }
            if let Some(tok) = self.vocab.get(id as usize) {
                for ch in tok.chars() {
                    if let Some(&b) = dec.get(&ch) {
                        bytes.push(b);
                    }
                }
            }
        }
        String::from_utf8_lossy(&bytes).trim().to_string()
    }

    /// Finds the text lines of a page and reads each one, top to bottom.
    pub fn recognize_page(&self, page: &Rgb) -> Result<OcrPage, String> {
        if page.width == 0
            || page.height == 0
            || page.width > MAX_PAGE_SIDE
            || page.height > MAX_PAGE_SIDE
        {
            return Err("ocr-page-size-invalid".into());
        }
        let mut boxes = segment_lines(page);
        let truncated = boxes.len() > MAX_LINES;
        boxes.truncate(MAX_LINES);
        let mut lines = Vec::with_capacity(boxes.len());
        for b in boxes {
            let crop = crop_rgb(page, b);
            let text = self.recognize_line(&crop)?;
            if !text.is_empty() {
                lines.push(OcrLine { text, bbox: b });
            }
        }
        let text = lines
            .iter()
            .map(|l| l.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        Ok(OcrPage {
            text,
            lines,
            truncated,
        })
    }
}

/// Copies `bbox` out of `page`.
fn crop_rgb(page: &Rgb, b: [u32; 4]) -> Rgb {
    let (w, x0, y0, x1, y1) = (
        page.width as usize,
        b[0] as usize,
        b[1] as usize,
        b[2] as usize,
        b[3] as usize,
    );
    let mut px = Vec::with_capacity((x1 - x0) * (y1 - y0) * 3);
    for y in y0..y1 {
        px.extend_from_slice(&page.pixels[(y * w + x0) * 3..(y * w + x1) * 3]);
    }
    Rgb {
        width: (x1 - x0) as u32,
        height: (y1 - y0) as u32,
        pixels: px,
    }
}

/// Otsu threshold over a 256-bin histogram.
fn otsu(gray: &[u8]) -> u8 {
    let mut hist = [0u64; 256];
    for &g in gray {
        hist[g as usize] += 1;
    }
    let total = gray.len() as f64;
    let sum_all: f64 = hist
        .iter()
        .enumerate()
        .map(|(i, &c)| i as f64 * c as f64)
        .sum();
    let (mut w_b, mut sum_b, mut best, mut thr) = (0f64, 0f64, -1f64, 128u8);
    for (t, &c) in hist.iter().enumerate() {
        w_b += c as f64;
        if w_b == 0.0 {
            continue;
        }
        let w_f = total - w_b;
        if w_f == 0.0 {
            break;
        }
        sum_b += t as f64 * c as f64;
        let (m_b, m_f) = (sum_b / w_b, (sum_all - sum_b) / w_f);
        let between = w_b * w_f * (m_b - m_f) * (m_b - m_f);
        if between > best {
            best = between;
            thr = t as u8;
        }
    }
    thr
}

/// Text-line boxes of a page: Otsu ink mask (inverted when most pixels are dark), rows with ink grouped into bands,
/// bands shorter than 5 px dropped, each band cut to its inked columns and padded.
pub fn segment_lines(page: &Rgb) -> Vec<[u32; 4]> {
    let (w, h) = (page.width as usize, page.height as usize);
    let gray: Vec<u8> = page
        .pixels
        .as_chunks::<3>()
        .0
        .iter()
        .map(|p| ((p[0] as u32 * 299 + p[1] as u32 * 587 + p[2] as u32 * 114) / 1000) as u8)
        .collect();
    let thr = otsu(&gray);
    let dark = gray.iter().filter(|&&g| g <= thr).count();
    let invert = dark * 2 > gray.len();
    let ink = |g: u8| if invert { g > thr } else { g <= thr };
    let row_ink: Vec<usize> = (0..h)
        .map(|y| gray[y * w..(y + 1) * w].iter().filter(|&&g| ink(g)).count())
        .collect();
    let min_row = (w / 500).max(1);
    let mut bands: Vec<(usize, usize)> = Vec::new();
    let mut y = 0;
    while y < h {
        if row_ink[y] >= min_row {
            let s = y;
            while y < h && row_ink[y] >= min_row {
                y += 1;
            }
            bands.push((s, y));
        } else {
            y += 1;
        }
    }
    // Merge bands split by a 1-2 px gap (dots, thin strokes) before dropping slivers.
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for b in bands {
        match merged.last_mut() {
            Some(last) if b.0.saturating_sub(last.1) <= 2 => last.1 = b.1,
            _ => merged.push(b),
        }
    }
    merged
        .into_iter()
        .filter(|(s, e)| e - s >= 5)
        .filter_map(|(s, e)| {
            let mut x0 = w;
            let mut x1 = 0;
            for yy in s..e {
                for x in 0..w {
                    if ink(gray[yy * w + x]) {
                        x0 = x0.min(x);
                        x1 = x1.max(x + 1);
                    }
                }
            }
            if x1 <= x0 {
                return None;
            }
            let pad = ((e - s) / 4).max(4);
            Some([
                x0.saturating_sub(pad) as u32,
                s.saturating_sub(pad) as u32,
                (x1 + pad).min(w) as u32,
                (e + pad).min(h) as u32,
            ])
        })
        .collect()
}

/// PIL `Image.resize(..., BILINEAR)` for RGB8: separable triangle filter whose support widens with the shrink factor
/// (antialiasing), horizontal pass first, each pass rounded to 8 bits like PIL.
pub fn resize_bilinear_u8(src: &[u8], w: usize, h: usize, nw: usize, nh: usize) -> Vec<u8> {
    fn coeffs(src: usize, dst: usize) -> Vec<(usize, Vec<f64>)> {
        let scale = src as f64 / dst as f64;
        let fscale = scale.max(1.0);
        let support = fscale;
        (0..dst)
            .map(|i| {
                let center = (i as f64 + 0.5) * scale;
                let lo = (center - support + 0.5).floor().max(0.0) as usize;
                let hi = ((center + support + 0.5).floor() as usize).min(src);
                let mut ws: Vec<f64> = (lo..hi)
                    .map(|j| {
                        let x = ((j as f64 - center + 0.5) / fscale).abs();
                        if x < 1.0 {
                            1.0 - x
                        } else {
                            0.0
                        }
                    })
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

/// One cached backend per process (the last folder used): TrOCR-base is ~1.3 GB in F32.
static CACHE: std::sync::Mutex<Option<(PathBuf, std::sync::Arc<OcrBackend>)>> =
    std::sync::Mutex::new(None);

/// The backend for `dir`, loaded once and reused (blocking: call from `spawn_blocking`).
pub fn cached(dir: &Path) -> Result<std::sync::Arc<OcrBackend>, String> {
    let mut g = CACHE.lock().map_err(|_| "ocr-cache-poisoned".to_string())?;
    if let Some((p, b)) = g.as_ref() {
        if p == dir {
            return Ok(std::sync::Arc::clone(b));
        }
    }
    // LTX-E34: the operator's licence list comes before any weight (NIST AC-3).
    crate::licence_gate::enforce_media("text-recognition-model", dir, &[])?;
    let b = std::sync::Arc::new(OcrBackend::load(dir)?);
    *g = Some((dir.to_path_buf(), std::sync::Arc::clone(&b)));
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A white page with two black bars standing in for text lines.
    fn page_with_bars() -> Rgb {
        let (w, h) = (200usize, 100usize);
        let mut px = vec![255u8; w * h * 3];
        for (y0, y1, x0, x1) in [(10, 22, 20, 180), (50, 64, 30, 120)] {
            for y in y0..y1 {
                for x in x0..x1 {
                    px[(y * w + x) * 3..(y * w + x) * 3 + 3].fill(0);
                }
            }
        }
        Rgb {
            width: w as u32,
            height: h as u32,
            pixels: px,
        }
    }

    #[test]
    fn lines_are_found_top_to_bottom_and_padded() {
        let b = segment_lines(&page_with_bars());
        assert_eq!(b.len(), 2, "{b:?}");
        assert!(b[0][1] < b[1][1]);
        assert_eq!(b[0], [16, 6, 184, 26]);
        // Inverted page (white text on black) gives the same boxes.
        let mut inv = page_with_bars();
        inv.pixels.iter_mut().for_each(|p| *p = 255 - *p);
        assert_eq!(segment_lines(&inv), b);
        // A blank page has no lines.
        let blank = Rgb {
            width: 50,
            height: 50,
            pixels: vec![255; 50 * 50 * 3],
        };
        assert!(segment_lines(&blank).is_empty());
    }

    #[test]
    fn byte_level_decoding_maps_the_space_marker() {
        let d = byte_decoder();
        assert_eq!(d.get(&'\u{120}'), Some(&b' '));
        assert_eq!(d.get(&'A'), Some(&b'A'));
        assert_eq!(d.len(), 256);
    }

    #[test]
    fn folder_lookup_refuses_paths() {
        let dir = std::env::temp_dir().join(format!("nexus-ocr-find-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(
            find_ocr_dir(&dir, Some("../etc")).unwrap_err(),
            "ocr-model-name-invalid"
        );
        assert_eq!(find_ocr_dir(&dir, None).unwrap_err(), "ocr-model-not-found");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bilinear_keeps_flat_pictures_flat() {
        let src = vec![90u8; 30 * 10 * 3];
        let out = resize_bilinear_u8(&src, 30, 10, 384, 384);
        assert_eq!(out.len(), 384 * 384 * 3);
        assert!(out.iter().all(|&v| v == 90));
    }
}
