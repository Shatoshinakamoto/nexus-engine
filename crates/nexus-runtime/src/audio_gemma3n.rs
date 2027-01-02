// =============================================================================
// File: crates/nexus-runtime/src/audio_gemma3n.rs
// Purpose: PRC-21b. The native Gemma 3n audio tower: the Universal Speech
//          Model (USM) log-mel front end, the sub-sampling convolution
//          projection, 12 Conformer blocks with chunked local attention and
//          relative positions, and the `embed_audio` multimodal embedder. It
//          turns up to 30 s of 16 kHz mono sound into 188 soft tokens of the
//          text width (plus the end-of-audio marker embedding, which the GGUF
//          vocabulary lacks), which the text engine feeds after
//          `<start_of_audio>` (`engine.rs`, `tokenizer.rs`).
// Inputs:  The audio tensors attached at load by `nexus_ollama::gemma3n_audio`
//          (bf16 straight from the model's Hugging Face safetensors) and PCM
//          samples decoded from a client request (untrusted).
// Outputs: 189 text-width vectors per clip (188 audio slots + end marker).
// Trust boundary: the sound comes from a client; the weights come from the
//          person's model files. Geometry comes from the manifest, which
//          `AudioSpec::validate` bounded at load and is re-checked here.
// Security controls:
//   - CWE-400 / NIST SC-5: one clip is at most 30 s (480,000 samples, the
//     Hugging Face feature extractor's own limit); attention is local (13
//     keys per query), so work and memory are linear in the clip length.
//   - CWE-20 / CWE-754: every tensor shape is checked against the spec before
//     any math; empty, too short, too long or non-finite clips are refused;
//     non-finite output is refused.
//   - CWE-119: no `unsafe`; candle tensors and Vecs own their buffers.
// Dependencies: candle-core (already pinned in the workspace), nexus-ollama
//          (`NexusFile`, `AudioSpec`).
// Reference semantics: Hugging Face transformers `Gemma3nAudioFeatureExtractor`,
//          `Gemma3nAudioEncoder` and `Gemma3nMultimodalEmbedder`
//          (modeling_gemma3n.py, read as a specification only). llama.cpp has
//          no Gemma 3n audio graph.
// =============================================================================

use crate::error::{Result, RuntimeError};
use candle_core::{Device, Tensor, D};
use nexus_ollama::{AudioSpec, NexusFile};

/// Sample rate the encoder expects.
pub const SAMPLE_RATE: usize = 16_000;
/// Longest clip: 30 s (Hugging Face `Gemma3nAudioFeatureExtractor` `max_length`).
pub const MAX_SAMPLES: usize = 30 * SAMPLE_RATE;
/// Soft tokens one clip becomes (`audio_soft_tokens_per_image`); short clips are filled with the padding embedding.
pub const AUDIO_TOKENS: usize = 188;
/// Frame length (32 ms) and hop (10 ms) in samples; one extra sample per frame feeds the pre-emphasis.
const FRAME: usize = 512;
const HOP: usize = 160;
/// FFT size: next power of two of the frame, doubled ("FFT overdrive").
const N_FFT: usize = 1024;
const BINS: usize = N_FFT / 2 + 1;
/// Samples are padded with silence to a multiple of this (the extractor's `pad_to_multiple_of`).
const PAD_MULTIPLE: usize = 128;
/// Conformer local attention: queries see the 12 frames before them and themselves (context left 13, right 0).
const PAST: usize = 12;
/// Attention logit soft cap and residual weight of the macaron feed-forward halves.
const LOGIT_CAP: f32 = 50.0;
const RESIDUAL_WEIGHT: f64 = 0.5;
/// Gradient-clipping bound applied in the forward pass (1e10, effectively only a NaN/inf guard).
const CLIP: f64 = 1e10;
/// Cumulative group norm epsilon of the sub-sampling convolutions.
const GROUP_NORM_EPS: f64 = 1e-3;
/// Embedding rows of the audio vocabulary used for padding slots (id 262399 - offset 262272) and the end marker.
const PAD_ROW: usize = 127;
const END_ROW: usize = 0;

fn ce(e: candle_core::Error) -> RuntimeError {
    RuntimeError::Format(format!("audio encoder: {e}"))
}

/// One macaron feed-forward half of a Conformer block.
struct Ffw {
    pre: Tensor,
    w1: Tensor,
    w2: Tensor,
    post: Tensor,
}

struct Block {
    ffw_start: Ffw,
    attn_pre: Tensor,
    /// `head_dim^-0.5 / softplus(0) * softplus(per_dim_scale)`, one factor per head dimension.
    q_scale: Vec<f32>,
    q: Tensor,
    k: Tensor,
    v: Tensor,
    /// Projected relative-position embeddings, `(PAST + 1) x hidden`, row `d` for a key `d` frames back.
    rel: Vec<f32>,
    post: Tensor,
    post_norm: Tensor,
    lc_pre: Tensor,
    lc_start: Tensor,
    /// Depthwise causal kernel, `hidden x 5`.
    lc_conv: Vec<f32>,
    lc_norm: Tensor,
    lc_end: Tensor,
    ffw_end: Ffw,
    norm: Tensor,
}

/// The loaded Gemma 3n audio encoder and embedder (f32 on the CPU).
pub struct Gemma3nAudio {
    spec: AudioSpec,
    device: Device,
    /// Mel filter bank, `BINS x n_mels` (Hugging Face `create_fb_matrix`, no normalisation).
    filters: Vec<f64>,
    /// Periodic Hann window of `FRAME` samples.
    window: Vec<f64>,
    conv0: Tensor,
    norm0: Vec<f32>,
    conv1: Tensor,
    norm1: Vec<f32>,
    in_proj: Tensor,
    blocks: Vec<Block>,
    soft_norm: Tensor,
    proj: Tensor,
    /// Embedder outputs of the padding row and the end-of-audio row (text width).
    pad_embed: Vec<f32>,
    end_embed: Vec<f32>,
}

/// Root-mean-square norm over the last dimension: `x * (mean(x^2) + eps)^-0.5`, times `w` when given (Gemma 3n
/// scales by the weight itself, not `1 + w`).
fn rms(x: &Tensor, w: Option<&Tensor>, eps: f64) -> Result<Tensor> {
    let ms = x
        .sqr()
        .and_then(|t| t.mean_keepdim(D::Minus1))
        .map_err(ce)?;
    let inv = (ms + eps).and_then(|t| t.powf(-0.5)).map_err(ce)?;
    let y = x.broadcast_mul(&inv).map_err(ce)?;
    match w {
        Some(w) => y.broadcast_mul(w).map_err(ce),
        None => Ok(y),
    }
}

fn clip(x: &Tensor) -> Result<Tensor> {
    x.clamp(-CLIP, CLIP).map_err(ce)
}

/// `x @ w^T` for a row-major `[out, in]` weight.
fn lin(x: &Tensor, w: &Tensor) -> Result<Tensor> {
    x.matmul(&w.t().map_err(ce)?).map_err(ce)
}

/// In-place iterative radix-2 complex FFT of length `re.len()` (a power of two).
pub(crate) fn fft(re: &mut [f64], im: &mut [f64]) {
    let n = re.len();
    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j |= bit;
        if i < j {
            re.swap(i, j);
            im.swap(i, j);
        }
    }
    let mut len = 2;
    while len <= n {
        let ang = -2.0 * std::f64::consts::PI / len as f64;
        for start in (0..n).step_by(len) {
            for k in 0..len / 2 {
                let (s, c) = (ang * k as f64).sin_cos();
                let (a, b) = (start + k, start + k + len / 2);
                let (tr, ti) = (re[b] * c - im[b] * s, re[b] * s + im[b] * c);
                re[b] = re[a] - tr;
                im[b] = im[a] - ti;
                re[a] += tr;
                im[a] += ti;
            }
        }
        len <<= 1;
    }
}

/// Hugging Face `create_fb_matrix(513, 125, 7600, 128, 16000, 1024, norm=None)`: triangular HTK-mel filters,
/// `BINS x n_mels` row-major.
fn mel_filters(n_mels: usize) -> Vec<f64> {
    let mel = |f: f64| 2595.0 * (1.0 + f / 700.0).log10();
    let (m_min, m_max) = (mel(125.0), mel(7600.0));
    let f_pts: Vec<f64> = (0..n_mels + 2)
        .map(|i| {
            let m = m_min + (m_max - m_min) * i as f64 / (n_mels + 1) as f64;
            700.0 * (10f64.powf(m / 2595.0) - 1.0)
        })
        .collect();
    let mut fb = vec![0f64; BINS * n_mels];
    for k in 0..BINS {
        // The reference builds the bin frequencies in float32.
        let f = (k as f32 * (SAMPLE_RATE as f32 / N_FFT as f32)) as f64;
        for m in 0..n_mels {
            let down = -(f_pts[m] - f) / (f_pts[m + 1] - f_pts[m]);
            let up = (f_pts[m + 2] - f) / (f_pts[m + 2] - f_pts[m + 1]);
            fb[k * n_mels + m] = down.min(up).max(0.0);
        }
    }
    fb
}

/// Checks a clip and returns its length padded to [`PAD_MULTIPLE`].
fn check_clip(n: usize) -> Result<usize> {
    if n == 0 {
        return Err(RuntimeError::InvalidInput("the audio clip is empty".into()));
    }
    // SECURITY: bounded work per clip (CWE-400).
    if n > MAX_SAMPLES {
        return Err(RuntimeError::InvalidInput(
            "Gemma 3n listens to at most 30 seconds of audio per clip".into(),
        ));
    }
    let padded = n.div_ceil(PAD_MULTIPLE) * PAD_MULTIPLE;
    if padded < FRAME + 1 {
        return Err(RuntimeError::InvalidInput(
            "the audio clip is too short (under 33 ms)".into(),
        ));
    }
    Ok(padded)
}

impl Gemma3nAudio {
    /// Builds the encoder from the `a3n.*` tensors of `file`.
    ///
    /// # Errors
    /// A missing tensor or a shape that differs from `spec` (fail closed, CWE-754). Loading needs about
    /// `4 * params` bytes of RAM (E2B: ~2.7 GB), so it happens on the first clip only.
    pub fn load(file: &NexusFile, spec: &AudioSpec, text_hidden: usize) -> Result<Self> {
        // SECURITY: re-check the manifest geometry (CWE-400).
        spec.validate(text_hidden)
            .map_err(|e| RuntimeError::Format(format!("audio encoder: {e}")))?;
        if spec.projector != "gemma3na" {
            return Err(RuntimeError::Format(
                "audio encoder: not a Gemma 3n audio tower".into(),
            ));
        }
        let device = Device::Cpu;
        let h = spec.hidden;
        let heads = spec.heads;
        let hd = h / heads;
        let read = |name: &str, shape: &[usize]| -> Result<Vec<f32>> {
            let name = format!("a3n.{name}");
            let entry = file.tensor_entry(&name).ok_or_else(|| {
                RuntimeError::Format(format!("audio encoder: missing tensor '{name}'"))
            })?;
            if entry.shape != shape {
                return Err(RuntimeError::Format(format!(
                    "audio encoder: tensor '{name}' has shape {:?}, expected {shape:?}",
                    entry.shape
                )));
            }
            Ok(file.read_tensor_f32_entry(entry)?)
        };
        let t = |name: &str, shape: &[usize]| -> Result<Tensor> {
            Tensor::from_vec(read(name, shape)?, shape, &device).map_err(ce)
        };
        let ffw = |b: &str| -> Result<Ffw> {
            Ok(Ffw {
                pre: t(&format!("{b}.pre_layer_norm.weight"), &[h])?,
                w1: t(&format!("{b}.ffw_layer_1.weight"), &[spec.ff, h])?,
                w2: t(&format!("{b}.ffw_layer_2.weight"), &[h, spec.ff])?,
                post: t(&format!("{b}.post_layer_norm.weight"), &[h])?,
            })
        };
        // Sinusoidal timing signal of a relative distance d (Hugging Face `_get_timing_signal_1d_pos`, float32).
        let half = h / 2;
        let inc = (1.0e4f64).ln() / (half as f64 - 1.0).max(1.0);
        let inv: Vec<f32> = (0..half)
            .map(|i| (-(i as f64) * inc).exp() as f32)
            .collect();
        let mut timing = vec![0f32; (PAST + 1) * h];
        for d in 0..=PAST {
            for (i, f) in inv.iter().enumerate() {
                let a = d as f32 * f;
                timing[d * h + i] = a.sin();
                timing[d * h + half + i] = a.cos();
            }
        }
        let timing = Tensor::from_vec(timing, (PAST + 1, h), &device).map_err(ce)?;
        let q0 = (hd as f64).powf(-0.5) / std::f64::consts::LN_2;
        let mut blocks = Vec::with_capacity(spec.layers);
        for i in 0..spec.layers {
            let b = format!("audio_tower.conformer.{i}");
            let pds = read(&format!("{b}.attention.attn.per_dim_scale"), &[hd])?;
            // softplus(x) = ln(1 + e^x), computed stably.
            let q_scale = pds
                .iter()
                .map(|&x| {
                    let x = x as f64;
                    (q0 * (x.max(0.0) + (-x.abs()).exp().ln_1p())) as f32
                })
                .collect();
            let pos_proj = t(
                &format!("{b}.attention.attn.relative_position_embedding.pos_proj.weight"),
                &[h, h],
            )?;
            let rel = lin(&timing, &pos_proj)?
                .flatten_all()
                .and_then(|x| x.to_vec1::<f32>())
                .map_err(ce)?;
            blocks.push(Block {
                ffw_start: ffw(&format!("{b}.ffw_layer_start"))?,
                attn_pre: t(&format!("{b}.attention.pre_attn_norm.weight"), &[h])?,
                q_scale,
                q: t(&format!("{b}.attention.attn.q_proj.weight"), &[h, h])?,
                k: t(&format!("{b}.attention.attn.k_proj.weight"), &[h, h])?,
                v: t(&format!("{b}.attention.attn.v_proj.weight"), &[h, h])?,
                rel,
                post: t(&format!("{b}.attention.post.weight"), &[h, h])?,
                post_norm: t(&format!("{b}.attention.post_norm.weight"), &[h])?,
                lc_pre: t(&format!("{b}.lconv1d.pre_layer_norm.weight"), &[h])?,
                lc_start: t(&format!("{b}.lconv1d.linear_start.weight"), &[2 * h, h])?,
                lc_conv: read(&format!("{b}.lconv1d.depthwise_conv1d.weight"), &[h, 1, 5])?,
                lc_norm: t(&format!("{b}.lconv1d.conv_norm.weight"), &[h])?,
                lc_end: t(&format!("{b}.lconv1d.linear_end.weight"), &[h, h])?,
                ffw_end: ffw(&format!("{b}.ffw_layer_end"))?,
                norm: t(&format!("{b}.norm.weight"), &[h])?,
            });
        }
        let sscp = "audio_tower.subsample_conv_projection";
        let soft_norm = t("embed_audio.soft_embedding_norm.weight", &[h])?;
        let proj = t("embed_audio.embedding_projection.weight", &[text_hidden, h])?;
        let hard_norm = t("embed_audio.hard_embedding_norm.weight", &[h])?;
        let table = t("embed_audio.embedding.weight", &[128, h])?;
        // Hard path of the embedder: row -> RMSNorm (hard weight) -> projection -> RMSNorm without weight.
        let hard = |row: usize| -> Result<Vec<f32>> {
            let x = table.narrow(0, row, 1).map_err(ce)?;
            let y = rms(
                &lin(&rms(&x, Some(&hard_norm), spec.eps as f64)?, &proj)?,
                None,
                spec.eps as f64,
            )?;
            y.flatten_all().and_then(|t| t.to_vec1::<f32>()).map_err(ce)
        };
        let n_mels = spec.n_mels;
        Ok(Self {
            filters: mel_filters(n_mels),
            // The reference builds the window in float32 arithmetic; its rounding (up to 1.7e-7) moves the log of
            // low-energy bins by up to ~6e-4, so the same float32 steps are taken here.
            window: (0..FRAME)
                .map(|n| {
                    let a = (2.0 * std::f64::consts::PI) as f32 * n as f32 / FRAME as f32;
                    (0.5f32 * (1.0f32 - a.cos())) as f64
                })
                .collect(),
            conv0: t(&format!("{sscp}.conv_0.conv.weight"), &[128, 1, 3, 3])?,
            norm0: read(&format!("{sscp}.conv_0.norm.weight"), &[128])?,
            conv1: t(&format!("{sscp}.conv_1.conv.weight"), &[32, 128, 3, 3])?,
            norm1: read(&format!("{sscp}.conv_1.norm.weight"), &[32])?,
            in_proj: t(&format!("{sscp}.input_proj_linear.weight"), &[h, 1024])?,
            blocks,
            pad_embed: hard(PAD_ROW)?,
            end_embed: hard(END_ROW)?,
            soft_norm,
            proj,
            spec: spec.clone(),
            device,
        })
    }

    /// Vectors one clip becomes: the 188 audio slots plus the end-of-audio marker (the GGUF vocabulary has no
    /// `<end_of_audio>` id, so its embedding travels with the clip).
    ///
    /// # Errors
    /// Empty, too short or too long clips (CWE-400).
    pub fn token_count(&self, n_samples: usize) -> Result<usize> {
        check_clip(n_samples)?;
        Ok(AUDIO_TOKENS + 1)
    }

    /// Log-mel features of `samples`, `frames x n_mels` row-major, and how many frames are real (not padding):
    /// the clip padded with silence to a multiple of 128 samples; frames of 513 samples every 160; HTK
    /// pre-emphasis 0.97 (first sample scaled by 0.03); periodic Hann window of 512; magnitude of a 1024-point FFT;
    /// mel filters; natural log floored at 1e-5.
    ///
    /// # Errors
    /// Empty, too short, too long or non-finite input (CWE-20, CWE-400).
    pub fn features(&self, samples: &[f32]) -> Result<(Vec<f32>, usize, usize)> {
        let padded = check_clip(samples.len())?;
        if samples.iter().any(|s| !s.is_finite()) {
            return Err(RuntimeError::InvalidInput(
                "the audio clip has non-finite samples".into(),
            ));
        }
        let at = |i: usize| samples.get(i).copied().unwrap_or(0.0) as f64;
        let frames = (padded - (FRAME + 1)) / HOP + 1;
        let m = self.spec.n_mels;
        let mut out = vec![0f32; frames * m];
        let (mut re, mut im) = (vec![0f64; N_FFT], vec![0f64; N_FFT]);
        let mut mag = vec![0f64; BINS];
        for f in 0..frames {
            let s = f * HOP;
            re.iter_mut().for_each(|v| *v = 0.0);
            im.iter_mut().for_each(|v| *v = 0.0);
            re[0] = at(s) * (1.0 - 0.97) * self.window[0];
            for n in 1..FRAME {
                re[n] = (at(s + n) - 0.97 * at(s + n - 1)) * self.window[n];
            }
            fft(&mut re, &mut im);
            for k in 0..BINS {
                mag[k] = (re[k] * re[k] + im[k] * im[k]).sqrt();
            }
            for j in 0..m {
                let e: f64 = (0..BINS).map(|k| mag[k] * self.filters[k * m + j]).sum();
                out[f * m + j] = e.max(1e-5).ln() as f32;
            }
        }
        // A frame is real when its first sample is (the extractor's `attention_mask[::hop]`).
        let valid = samples.len().div_ceil(HOP).min(frames);
        Ok((out, frames, valid))
    }

    /// Encodes 16 kHz mono `samples` into 189 text-width vectors (see [`Self::token_count`]).
    ///
    /// # Security
    /// Length and sample values checked by [`Self::features`]; shapes checked at load; non-finite output refused
    /// (CWE-20, CWE-400, CWE-754).
    pub fn encode(&self, samples: &[f32]) -> Result<Vec<Vec<f32>>> {
        let (mel, frames, valid) = self.features(samples)?;
        let (x, mask_frames) = self.subsample(&mel, frames)?;
        let t_sub = x.dim(0).map_err(ce)?;
        // SSCP frame s is real when mel frame min(4 s, frames - 1) is (Hugging Face gathers the mel mask).
        let ok: Vec<bool> = (0..t_sub)
            .map(|s| (s * 4).min(mask_frames - 1) < valid)
            .collect();
        let mut x = x;
        for b in &self.blocks {
            x = self.block(b, &x, &ok)?;
        }
        // Every 4th frame; padding frames and the fixed tail become the padding embedding.
        let keep: Vec<usize> = (0..t_sub).step_by(self.spec.stack_factor).collect();
        let idx = Tensor::from_vec(
            keep.iter().map(|&i| i as u32).collect::<Vec<_>>(),
            keep.len(),
            &self.device,
        )
        .map_err(ce)?;
        let eps = self.spec.eps as f64;
        let soft = x.index_select(&idx, 0).map_err(ce)?;
        let soft = rms(
            &lin(&rms(&soft, Some(&self.soft_norm), eps)?, &self.proj)?,
            None,
            eps,
        )?;
        let soft = soft.to_vec2::<f32>().map_err(ce)?;
        let mut out = Vec::with_capacity(AUDIO_TOKENS + 1);
        for (row, &i) in soft.into_iter().zip(&keep).take(AUDIO_TOKENS) {
            out.push(if ok[i] { row } else { self.pad_embed.clone() });
        }
        while out.len() < AUDIO_TOKENS {
            out.push(self.pad_embed.clone());
        }
        out.push(self.end_embed.clone());
        // SECURITY: refuse non-finite output instead of feeding NaN/inf into the text model (CWE-754).
        if out.iter().flatten().any(|v| !v.is_finite()) {
            return Err(RuntimeError::Format(
                "audio encoder produced non-finite values".into(),
            ));
        }
        Ok(out)
    }

    /// The sub-sampling convolution projection: two 3x3 stride-2 convolutions (frequency padded by one on each
    /// side, time padded by two at the end), each followed by a cumulative group norm over time and ReLU, then a
    /// linear map of the flattened `frequency x channel` features. Returns `[t_sub, hidden]` and the mel frame
    /// count (for the mask gather).
    fn subsample(&self, mel: &[f32], frames: usize) -> Result<(Tensor, usize)> {
        let m = self.spec.n_mels;
        let x = Tensor::from_vec(mel.to_vec(), (1, 1, frames, m), &self.device).map_err(ce)?;
        let mut x = x;
        for (w, g) in [(&self.conv0, &self.norm0), (&self.conv1, &self.norm1)] {
            let padded = x
                .pad_with_zeros(3, 1, 1)
                .and_then(|t| t.pad_with_zeros(2, 0, 2))
                .and_then(|t| t.conv2d(w, 0, 2, 1, 1))
                .map_err(ce)?;
            // [1, C, T, F] -> [T, F, C] for the norm over (F, C) per time step.
            let y = padded
                .squeeze(0)
                .and_then(|t| t.permute((1, 2, 0)))
                .and_then(|t| t.contiguous())
                .map_err(ce)?;
            let (t_len, f_len, c_len) = y.dims3().map_err(ce)?;
            let mut v = y
                .flatten_all()
                .and_then(|t| t.to_vec1::<f32>())
                .map_err(ce)?;
            cumulative_group_norm(&mut v, t_len, f_len * c_len, c_len, g);
            v.iter_mut().for_each(|e| *e = e.max(0.0));
            x = Tensor::from_vec(v, (t_len, f_len, c_len), &self.device)
                .and_then(|t| t.permute((2, 0, 1)))
                .and_then(|t| t.unsqueeze(0))
                .and_then(|t| t.contiguous())
                .map_err(ce)?;
        }
        // [1, C, T, F] -> [T, F * C] (frequency major, channel minor).
        let (_, c, t_len, f) = x.dims4().map_err(ce)?;
        let flat = x
            .squeeze(0)
            .and_then(|t| t.permute((1, 2, 0)))
            .and_then(|t| t.contiguous())
            .and_then(|t| t.reshape((t_len, f * c)))
            .map_err(ce)?;
        Ok((lin(&flat, &self.in_proj)?, frames))
    }

    /// One Conformer block: half feed-forward, local self-attention, light convolution, half feed-forward, norm.
    fn block(&self, b: &Block, x: &Tensor, ok: &[bool]) -> Result<Tensor> {
        let eps = self.spec.eps as f64;
        let x = self.ffw(&b.ffw_start, x)?;
        // Attention.
        let y = rms(&clip(&x)?, Some(&b.attn_pre), eps)?;
        let ctx = self.local_attention(b, &y, ok)?;
        let o = clip(&lin(&ctx, &b.post)?)?;
        let x = (x + rms(&o, Some(&b.post_norm), eps)?).map_err(ce)?;
        // Light convolution on the real frames (padding frames zeroed first, as the reference does).
        let t_len = x.dim(0).map_err(ce)?;
        let mask = Tensor::from_vec(
            ok.iter()
                .map(|&v| if v { 1f32 } else { 0.0 })
                .collect::<Vec<_>>(),
            (t_len, 1),
            &self.device,
        )
        .map_err(ce)?;
        let xin = x.broadcast_mul(&mask).map_err(ce)?;
        let h = self.spec.hidden;
        let z = lin(&rms(&xin, Some(&b.lc_pre), eps)?, &b.lc_start)?;
        // GLU: first half times the sigmoid of the second half.
        let (a, g) = (
            z.narrow(1, 0, h).map_err(ce)?,
            z.narrow(1, h, h).map_err(ce)?,
        );
        let glu = a
            .mul(&candle_nn::ops::sigmoid(&g).map_err(ce)?)
            .map_err(ce)?;
        let gv = glu.to_vec2::<f32>().map_err(ce)?;
        let mut conv = vec![0f32; t_len * h];
        for t in 0..t_len {
            for c in 0..h {
                let mut acc = 0f32;
                for k in 0..5 {
                    // Causal: output t reads inputs t-4..=t (left padding 4).
                    if let Some(src) = (t + k).checked_sub(4) {
                        acc += b.lc_conv[c * 5 + k] * gv[src][c];
                    }
                }
                conv[t * h + c] = acc;
            }
        }
        let conv = Tensor::from_vec(conv, (t_len, h), &self.device).map_err(ce)?;
        let conv = candle_nn::ops::silu(&rms(&clip(&conv)?, Some(&b.lc_norm), eps)?).map_err(ce)?;
        let x = (lin(&conv, &b.lc_end)? + xin).map_err(ce)?;
        let x = self.ffw(&b.ffw_end, &x)?;
        rms(&clip(&x)?, Some(&b.norm), eps)
    }

    fn ffw(&self, f: &Ffw, x: &Tensor) -> Result<Tensor> {
        let eps = self.spec.eps as f64;
        let y = rms(&clip(x)?, Some(&f.pre), eps)?;
        let y = candle_nn::ops::silu(&lin(&y, &f.w1)?).map_err(ce)?;
        let y = rms(&clip(&lin(&y, &f.w2)?)?, Some(&f.post), eps)?;
        (x + (y * RESIDUAL_WEIGHT).map_err(ce)?).map_err(ce)
    }

    /// Chunked local attention with relative positions, as one sliding window: query `t` attends to the real keys
    /// `t-12..=t`; `logit = q.k + q.rel[t-j]`, soft-capped at 50. Queries are pre-scaled per dimension.
    fn local_attention(&self, b: &Block, y: &Tensor, ok: &[bool]) -> Result<Tensor> {
        let h = self.spec.hidden;
        let heads = self.spec.heads;
        let hd = h / heads;
        let q = lin(y, &b.q)?.to_vec2::<f32>().map_err(ce)?;
        let k = lin(y, &b.k)?.to_vec2::<f32>().map_err(ce)?;
        let v = lin(y, &b.v)?.to_vec2::<f32>().map_err(ce)?;
        let t_len = q.len();
        let mut out = vec![0f32; t_len * h];
        let mut logits = [0f32; PAST + 1];
        for t in 0..t_len {
            for hh in 0..heads {
                let base = hh * hd;
                let qs: Vec<f32> = (0..hd).map(|d| q[t][base + d] * b.q_scale[d]).collect();
                let first = t.saturating_sub(PAST);
                let mut max = f32::NEG_INFINITY;
                for (slot, j) in (first..=t).enumerate() {
                    if !ok[j] {
                        logits[slot] = f32::NEG_INFINITY;
                        continue;
                    }
                    let rel = &b.rel[(t - j) * h + base..][..hd];
                    let s: f32 = (0..hd).map(|d| qs[d] * (k[j][base + d] + rel[d])).sum();
                    let s = (s / LOGIT_CAP).tanh() * LOGIT_CAP;
                    logits[slot] = s;
                    max = max.max(s);
                }
                // A query whose keys are all padding only exists past the real frames; its output is masked later.
                if max == f32::NEG_INFINITY {
                    continue;
                }
                let n = t - first + 1;
                let mut sum = 0f32;
                for l in logits.iter_mut().take(n) {
                    *l = (*l - max).exp();
                    sum += *l;
                }
                let o = &mut out[t * h + base..][..hd];
                for (slot, j) in (first..=t).enumerate() {
                    let p = logits[slot] / sum;
                    if p > 0.0 {
                        o.iter_mut()
                            .zip(&v[j][base..base + hd])
                            .for_each(|(o, v)| *o += p * v);
                    }
                }
            }
        }
        Tensor::from_vec(out, (t_len, h), &self.device).map_err(ce)
    }
}

/// Cumulative group norm over time (Hugging Face `Gemma3nAudioCumulativeGroupNorm`): for time `t`, the mean of all
/// values of steps `0..=t`, and the variance from each step's squared distance to ITS OWN running mean, summed
/// over steps `0..=t`; then a per-channel scale. `v` is `[t_len, group]` with the channel innermost (`channels`).
fn cumulative_group_norm(
    v: &mut [f32],
    t_len: usize,
    group: usize,
    channels: usize,
    scale: &[f32],
) {
    let (mut sum, mut sq, mut count) = (0f64, 0f64, 0f64);
    for t in 0..t_len {
        let row = &mut v[t * group..(t + 1) * group];
        sum += row.iter().map(|&x| x as f64).sum::<f64>();
        count += group as f64;
        let mean = sum / count;
        sq += row.iter().map(|&x| (x as f64 - mean).powi(2)).sum::<f64>();
        let inv = 1.0 / (sq / count + GROUP_NORM_EPS).sqrt();
        for (i, x) in row.iter_mut().enumerate() {
            *x = ((*x as f64 - mean) * inv) as f32 * scale[i % channels];
        }
    }
}

/// The audio tower of a model: Whisper-style (Voxtral, Qwen2-Audio) or Gemma 3n USM (PRC-21b).
pub enum AudioTower {
    Whisper(crate::audio_voxtral::VoxtralAudio),
    Gemma3n(Box<Gemma3nAudio>),
}

impl AudioTower {
    /// Builds the tower that `spec.projector` names.
    ///
    /// # Errors
    /// As the tower's own `load` (missing tensors, wrong shapes; fail closed).
    pub fn load(file: &NexusFile, spec: &AudioSpec, text_hidden: usize) -> Result<Self> {
        if spec.projector == "gemma3na" {
            return Ok(Self::Gemma3n(Box::new(Gemma3nAudio::load(
                file,
                spec,
                text_hidden,
            )?)));
        }
        Ok(Self::Whisper(crate::audio_voxtral::VoxtralAudio::load(
            file,
            spec,
            text_hidden,
        )?))
    }

    /// Soft tokens (placeholder positions) a clip of `n_samples` becomes.
    pub fn token_count(&self, n_samples: usize) -> Result<usize> {
        match self {
            Self::Whisper(a) => a.token_count(n_samples),
            Self::Gemma3n(a) => a.token_count(n_samples),
        }
    }

    /// Encodes a clip; the Whisper towers use the optional exact window cache (NNS-11), Gemma 3n encodes the whole
    /// clip at once (no window structure to reuse).
    pub fn encode_cached(
        &self,
        samples: &[f32],
        cache: Option<&crate::reuse_cache::ExactCache<std::sync::Arc<Vec<Vec<f32>>>>>,
    ) -> Result<Vec<Vec<f32>>> {
        match self {
            Self::Whisper(a) => a.encode_cached(samples, cache),
            Self::Gemma3n(a) => a.encode(samples),
        }
    }

    /// The log-mel features as the tower computes them, row-major, with the frame count (tests).
    pub fn features(&self, samples: &[f32]) -> Result<(Vec<f32>, usize)> {
        match self {
            Self::Whisper(a) => a.features(samples),
            Self::Gemma3n(a) => a.features(samples).map(|(v, f, _)| (v, f)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fft_matches_direct_dft() {
        let n = 16;
        let x: Vec<f64> = (0..n).map(|i| ((i * 7 % 5) as f64 - 2.0) * 0.3).collect();
        let (mut re, mut im) = (x.clone(), vec![0f64; n]);
        fft(&mut re, &mut im);
        for k in 0..n {
            let (mut r, mut i) = (0f64, 0f64);
            for (t, v) in x.iter().enumerate() {
                let a = -2.0 * std::f64::consts::PI * (k * t) as f64 / n as f64;
                r += v * a.cos();
                i += v * a.sin();
            }
            assert!((re[k] - r).abs() < 1e-12 && (im[k] - i).abs() < 1e-12);
        }
    }

    #[test]
    fn clip_bounds() {
        assert!(check_clip(0).is_err());
        assert!(check_clip(100).is_err());
        assert_eq!(check_clip(513).unwrap(), 640);
        assert_eq!(check_clip(MAX_SAMPLES).unwrap(), MAX_SAMPLES);
        assert!(check_clip(MAX_SAMPLES + 1).is_err());
    }

    #[test]
    fn mel_filters_are_triangles() {
        let fb = mel_filters(128);
        for j in 0..128 {
            let peak = (0..BINS).map(|k| fb[k * 128 + j]).fold(0f64, f64::max);
            assert!(peak > 0.0 && peak <= 1.0 + 1e-12, "filter {j} peak {peak}");
        }
    }

    #[test]
    fn group_norm_first_step_is_standardised() {
        let mut v = vec![1.0f32, 3.0, 5.0, 7.0];
        cumulative_group_norm(&mut v, 1, 4, 2, &[1.0, 1.0]);
        let mean: f32 = v.iter().sum::<f32>() / 4.0;
        assert!(mean.abs() < 1e-6);
    }
}
