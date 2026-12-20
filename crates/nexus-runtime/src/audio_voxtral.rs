// =============================================================================
// File: crates/nexus-runtime/src/audio_voxtral.rs
// Purpose: The native Voxtral audio tower (plan stage NRT-8, audio-in LLMs): a
//          Whisper-style log-mel front end and encoder plus Voxtral's frame-
//          stacking projector, run in-process on the CPU with candle. It turns
//          16 kHz mono sound into soft tokens of the text width, which the text
//          engine feeds between `[BEGIN_AUDIO]` and the message text
//          (`engine.rs`, `tokenizer.rs`).
// Inputs:  The model's own file (validated at load) and PCM samples decoded
//          from a client request (untrusted).
// Outputs: 375 text-width vectors per started 30 s window.
// Trust boundary: the sound comes from a client; the weights come from the
//          person's model file. Geometry comes from the manifest, which
//          `AudioSpec::validate` bounded at conversion and is re-checked here.
// Security controls:
//   - CWE-400 / NIST SC-5: at most `MAX_AUDIO_SECONDS` of sound per clip (four
//     30 s windows); attention runs one head at a time inside one window.
//   - CWE-20 / CWE-754: every tensor shape is checked against the spec before
//     any math; non-finite samples are refused, non-finite output is refused.
//   - CWE-119: no `unsafe`; candle tensors own their buffers.
// Dependencies: candle-core and candle-nn (already pinned in the workspace),
//          nexus-ollama (`NexusFile`, `AudioSpec`), the Slaney mel filter bank of
//          `speech_asr_candle`.
// Reference semantics: Hugging Face `WhisperFeatureExtractor`,
//          `VoxtralEncoder` / `VoxtralMultiModalProjector` and llama.cpp clip
//          `PROJECTOR_TYPE_VOXTRAL`, read as specifications only.
// Qwen2-Audio (PRC-21, projector `qwen2a`): the same encoder with Hugging
//          Face `Qwen2AudioEncoder` semantics: keys past the clip's real frames
//          are masked in every block (as `Qwen2AudioModel` does), a stride-2
//          average pool runs before the final LayerNorm, one linear layer with
//          bias projects to the text width, and only the soft tokens of real
//          frames are kept (`_get_feat_extract_output_lengths`). Hugging Face
//          truncates a clip to 30 s; this runtime encodes up to four windows.
// =============================================================================

use crate::error::{Result, RuntimeError};
use candle_core::{Device, Tensor};
use nexus_ollama::{AudioSpec, NexusFile};

/// Sample rate the encoder expects.
pub const SAMPLE_RATE: usize = 16_000;
/// One Whisper window: 30 s of samples.
pub const WINDOW_SAMPLES: usize = 30 * SAMPLE_RATE;
/// Longest clip accepted per request part (four windows, 1500 soft tokens for Voxtral).
pub const MAX_AUDIO_SECONDS: usize = 120;
/// Whisper STFT: 400-point window, 160-sample hop (10 ms), 201 frequency bins.
const N_FFT: usize = 400;
const HOP: usize = 160;
const BINS: usize = N_FFT / 2 + 1;
/// Mel frames per window (`WINDOW_SAMPLES / HOP`).
const WINDOW_FRAMES: usize = WINDOW_SAMPLES / HOP;

struct Block {
    ln1_w: Tensor,
    ln1_b: Tensor,
    q_w: Tensor,
    q_b: Tensor,
    k_w: Tensor,
    v_w: Tensor,
    v_b: Tensor,
    o_w: Tensor,
    o_b: Tensor,
    ln2_w: Tensor,
    ln2_b: Tensor,
    fc1_w: Tensor,
    fc1_b: Tensor,
    fc2_w: Tensor,
    fc2_b: Tensor,
}

/// The loaded Voxtral audio encoder and projector (f32 on the CPU).
pub struct VoxtralAudio {
    spec: AudioSpec,
    device: Device,
    /// Slaney mel filter bank, `n_mels x 201`.
    filters: Vec<f32>,
    conv1_w: Tensor,
    conv1_b: Tensor,
    conv2_w: Tensor,
    conv2_b: Tensor,
    pos: Tensor,
    blocks: Vec<Block>,
    post_w: Tensor,
    post_b: Tensor,
    proj: Projector,
}

/// The projector after the encoder: Voxtral's frame stacking + two bias-free linears, or Qwen2-Audio's average pool +
/// one linear with bias (PRC-21).
enum Projector {
    Voxtral { mlp1_w: Tensor, mlp2_w: Tensor },
    Qwen2a { fc_w: Tensor, fc_b: Tensor },
}

fn ce(e: candle_core::Error) -> RuntimeError {
    RuntimeError::Format(format!("audio encoder: {e}"))
}

/// Whisper log-mel features of `samples` (16 kHz mono), padded with silence to whole 30 s windows: row-major
/// `n_mels x frames` with `frames = 3000 * windows`. Follows `WhisperFeatureExtractor`: periodic Hann window,
/// centred frames (reflect padding by 200 samples), power spectrum, Slaney mel filters, the last frame dropped,
/// `log10(max(x, 1e-10))`, floored at the overall maximum minus 8, then `(x + 4) / 4`.
///
/// # Errors
/// Empty, too long (over [`MAX_AUDIO_SECONDS`]) or non-finite input (CWE-20, CWE-400).
pub fn log_mel(samples: &[f32], filters: &[f32], n_mels: usize) -> Result<(Vec<f32>, usize)> {
    if samples.is_empty() {
        return Err(RuntimeError::InvalidInput("the audio clip is empty".into()));
    }
    // SECURITY: bounded work per clip (CWE-400).
    if samples.len() > MAX_AUDIO_SECONDS * SAMPLE_RATE {
        return Err(RuntimeError::InvalidInput(format!(
            "audio clips are limited to {MAX_AUDIO_SECONDS} seconds"
        )));
    }
    if samples.iter().any(|s| !s.is_finite()) {
        return Err(RuntimeError::InvalidInput(
            "the audio clip has non-finite samples".into(),
        ));
    }
    if filters.len() != n_mels * BINS {
        return Err(RuntimeError::Format(
            "audio encoder: mel filter bank has the wrong size".into(),
        ));
    }
    let windows = samples.len().div_ceil(WINDOW_SAMPLES);
    let total = windows * WINDOW_SAMPLES;
    // Centred STFT: reflect-pad by N_FFT / 2 on both sides of the zero-padded signal.
    let half = N_FFT / 2;
    let at = |i: usize| -> f64 { samples.get(i).copied().unwrap_or(0.0) as f64 };
    let padded_len = total + 2 * half;
    let sample = |j: usize| -> f64 {
        // j indexes the padded signal; reflect without repeating the edge sample.
        if j < half {
            at(half - j)
        } else if j - half < total {
            at(j - half)
        } else {
            let k = j - half - total; // 0.. past the end
            at(total - 2 - k)
        }
    };
    debug_assert!(padded_len >= N_FFT);
    let frames = WINDOW_FRAMES * windows; // 1 + total / HOP frames, the last one dropped
    let window: Vec<f64> = (0..N_FFT)
        .map(|n| 0.5 - 0.5 * (2.0 * std::f64::consts::PI * n as f64 / N_FFT as f64).cos())
        .collect();
    let mut cos_t = vec![0f64; BINS * N_FFT];
    let mut sin_t = vec![0f64; BINS * N_FFT];
    for k in 0..BINS {
        for n in 0..N_FFT {
            let a = 2.0 * std::f64::consts::PI * ((k * n) % N_FFT) as f64 / N_FFT as f64;
            cos_t[k * N_FFT + n] = a.cos();
            sin_t[k * N_FFT + n] = a.sin();
        }
    }
    let mut mel = vec![0f32; n_mels * frames];
    let mut frame = vec![0f64; N_FFT];
    let mut power = vec![0f64; BINS];
    for t in 0..frames {
        for (n, f) in frame.iter_mut().enumerate() {
            *f = sample(t * HOP + n) * window[n];
        }
        for k in 0..BINS {
            let (c, s) = (&cos_t[k * N_FFT..][..N_FFT], &sin_t[k * N_FFT..][..N_FFT]);
            let (mut re, mut im) = (0f64, 0f64);
            for n in 0..N_FFT {
                re += frame[n] * c[n];
                im -= frame[n] * s[n];
            }
            power[k] = re * re + im * im;
        }
        for m in 0..n_mels {
            let row = &filters[m * BINS..][..BINS];
            let e: f64 = row.iter().zip(&power).map(|(w, p)| *w as f64 * p).sum();
            mel[m * frames + t] = e.max(1e-10).log10() as f32;
        }
    }
    let floor = mel.iter().copied().fold(f32::NEG_INFINITY, f32::max) - 8.0;
    for v in &mut mel {
        *v = (v.max(floor) + 4.0) / 4.0;
    }
    Ok((mel, frames))
}

impl VoxtralAudio {
    /// Builds the encoder from the `a.*` / `mm.a.*` tensors of `file`.
    ///
    /// # Errors
    /// A missing tensor or a shape that differs from `spec` (fail closed, CWE-754). Loading needs about
    /// `4 * params` bytes of RAM (Voxtral Mini: ~2.7 GB), so it happens on the first clip only.
    pub fn load(file: &NexusFile, spec: &AudioSpec, text_hidden: usize) -> Result<Self> {
        // SECURITY: re-check the manifest geometry (CWE-400).
        spec.validate(text_hidden)
            .map_err(|e| RuntimeError::Format(format!("audio encoder: {e}")))?;
        let device = Device::Cpu;
        let (h, f, m) = (spec.hidden, spec.ff, spec.n_mels);
        let get = |name: &str, shapes: &[&[usize]], as_shape: &[usize]| -> Result<Tensor> {
            let entry = file.tensor_entry(name).ok_or_else(|| {
                RuntimeError::Format(format!("audio encoder: missing tensor '{name}'"))
            })?;
            if !shapes.iter().any(|s| entry.shape == *s) {
                return Err(RuntimeError::Format(format!(
                    "audio encoder: tensor '{name}' has shape {:?}, expected {shapes:?}",
                    entry.shape
                )));
            }
            Tensor::from_vec(file.read_tensor_f32_entry(entry)?, as_shape, &device).map_err(ce)
        };
        let one = |name: &str, shape: &[usize]| get(name, &[shape], shape);
        let mut blocks = Vec::with_capacity(spec.layers);
        for i in 0..spec.layers {
            let t = |s: &str, shape: &[usize]| one(&format!("a.blk.{i}.{s}"), shape);
            blocks.push(Block {
                ln1_w: t("ln1.weight", &[h])?,
                ln1_b: t("ln1.bias", &[h])?,
                q_w: t("attn_q.weight", &[h, h])?,
                q_b: t("attn_q.bias", &[h])?,
                k_w: t("attn_k.weight", &[h, h])?,
                v_w: t("attn_v.weight", &[h, h])?,
                v_b: t("attn_v.bias", &[h])?,
                o_w: t("attn_out.weight", &[h, h])?,
                o_b: t("attn_out.bias", &[h])?,
                ln2_w: t("ln2.weight", &[h])?,
                ln2_b: t("ln2.bias", &[h])?,
                fc1_w: t("ffn_up.weight", &[f, h])?,
                fc1_b: t("ffn_up.bias", &[f])?,
                fc2_w: t("ffn_down.weight", &[h, f])?,
                fc2_b: t("ffn_down.bias", &[h])?,
            });
        }
        Ok(Self {
            filters: crate::speech_asr_candle::mel_filter_bank(m),
            conv1_w: one("a.conv1d.1.weight", &[h, m, 3])?,
            conv1_b: get("a.conv1d.1.bias", &[&[h, 1], &[h]], &[1, h, 1])?,
            conv2_w: one("a.conv1d.2.weight", &[h, h, 3])?,
            conv2_b: get("a.conv1d.2.bias", &[&[h, 1], &[h]], &[1, h, 1])?,
            pos: one("a.position_embd.weight", &[spec.max_positions, h])?,
            blocks,
            post_w: one("a.post_ln.weight", &[h])?,
            post_b: one("a.post_ln.bias", &[h])?,
            proj: if spec.projector == "qwen2a" {
                Projector::Qwen2a {
                    fc_w: one("mm.a.fc.weight", &[spec.projection_dim, h])?,
                    fc_b: one("mm.a.fc.bias", &[spec.projection_dim])?,
                }
            } else {
                Projector::Voxtral {
                    mlp1_w: one(
                        "mm.a.mlp.1.weight",
                        &[spec.projection_dim, h * spec.stack_factor],
                    )?,
                    mlp2_w: one(
                        "mm.a.mlp.2.weight",
                        &[spec.projection_dim, spec.projection_dim],
                    )?,
                }
            },
            spec: spec.clone(),
            device,
        })
    }

    /// Soft tokens a clip of `n_samples` (16 kHz) becomes: 375 per started 30 s window for Voxtral; for Qwen2-Audio
    /// 750 per full window and, for the last window, only the tokens of its real frames (PRC-21).
    ///
    /// # Errors
    /// Empty or too long clips (CWE-400).
    pub fn token_count(&self, n_samples: usize) -> Result<usize> {
        if n_samples == 0 || n_samples > MAX_AUDIO_SECONDS * SAMPLE_RATE {
            return Err(RuntimeError::InvalidInput(format!(
                "audio clips must be between 0 and {MAX_AUDIO_SECONDS} seconds"
            )));
        }
        let windows = n_samples.div_ceil(WINDOW_SAMPLES);
        if !self.masks_padding() {
            return Ok(windows * self.spec.tokens_per_window());
        }
        Ok((0..windows)
            .map(|w| qwen2a_tokens(window_valid_frames(n_samples, w)))
            .sum())
    }

    /// Whether padding frames are masked and their tokens dropped (Qwen2-Audio, PRC-21).
    fn masks_padding(&self) -> bool {
        matches!(self.proj, Projector::Qwen2a { .. })
    }

    /// The log-mel features of `samples` as this encoder computes them (`n_mels x frames`), for tests.
    pub fn features(&self, samples: &[f32]) -> Result<(Vec<f32>, usize)> {
        log_mel(samples, &self.filters, self.spec.n_mels)
    }

    /// Encodes 16 kHz mono `samples` into soft tokens of the text width, window by window.
    ///
    /// # Security
    /// Length and sample values checked by [`log_mel`]; shapes checked at load (CWE-20, CWE-400).
    pub fn encode(&self, samples: &[f32]) -> Result<Vec<Vec<f32>>> {
        self.encode_cached(samples, None)
    }

    /// [`Self::encode`] with an optional per-window exact cache (NNS-11, chunk-level reuse for streaming audio).
    /// Windows are encoded independently, so a window whose log-mel values are bit-identical to a cached one gets the
    /// cached tokens, exactly what encoding it again gives. The key covers every mel value of the window (after the
    /// clip-wide normalisation), so a window whose features moved, for example because louder audio arrived later
    /// in the clip, is encoded again.
    ///
    /// # Security
    /// SHA-256 key over all window values with a domain tag (CWE-328); the stored value is the encoder's own output
    /// (CWE-345); the cache is size-capped and off unless enabled (NNS-SR-1, CWE-400).
    pub fn encode_cached(
        &self,
        samples: &[f32],
        cache: Option<&crate::reuse_cache::ExactCache<std::sync::Arc<Vec<Vec<f32>>>>>,
    ) -> Result<Vec<Vec<f32>>> {
        let sp = &self.spec;
        let (mel, frames) = log_mel(samples, &self.filters, sp.n_mels)?;
        let dev = &self.device;
        let mel = Tensor::from_vec(mel, (sp.n_mels, frames), dev).map_err(ce)?;
        let mut out = Vec::with_capacity(self.token_count(samples.len())?);
        for w in 0..frames / WINDOW_FRAMES {
            // Qwen2-Audio: real mel frames of this window (the rest is padding, masked out, PRC-21).
            let valid = self
                .masks_padding()
                .then(|| window_valid_frames(samples.len(), w));
            let x = mel
                .narrow(1, w * WINDOW_FRAMES, WINDOW_FRAMES)
                .and_then(|t| t.unsqueeze(0))
                .map_err(ce)?;
            let x = x.contiguous().map_err(ce)?;
            match cache {
                Some(c) => {
                    let vals = x
                        .flatten_all()
                        .and_then(|t| t.to_vec1::<f32>())
                        .map_err(ce)?;
                    // The real-frame count changes the output (masking), so it is part of the key (CWE-345).
                    let valid_bytes = (valid.unwrap_or(0) as u64).to_le_bytes();
                    let key = crate::reuse_cache::key(
                        if valid.is_some() {
                            "qwen2a-window/v1"
                        } else {
                            "voxtral-window/v1"
                        },
                        &[bytemuck::cast_slice(&vals), &valid_bytes],
                    );
                    let toks = c.get_or_compute(
                        key,
                        |v| v.iter().map(|r| r.len() * 4 + 24).sum::<usize>() + 24,
                        || self.encode_window(&x, valid).map(std::sync::Arc::new),
                    )?;
                    out.extend(toks.iter().cloned());
                }
                None => out.extend(self.encode_window(&x, valid)?),
            }
        }
        // SECURITY: refuse non-finite output instead of feeding NaN/inf into the text model (CWE-754).
        if out.iter().flatten().any(|v| !v.is_finite()) {
            return Err(RuntimeError::Format(
                "audio encoder produced non-finite values".into(),
            ));
        }
        Ok(out)
    }

    /// One 30 s window `[1, n_mels, 3000]` to `tokens_per_window` soft tokens (Voxtral), or for Qwen2-Audio with
    /// `valid` real mel frames: keys past the real encoder frames masked in every block and only the soft tokens of
    /// real frames returned.
    fn encode_window(&self, mel: &Tensor, valid: Option<usize>) -> Result<Vec<Vec<f32>>> {
        let sp = &self.spec;
        let h = sp.hidden;
        // Two width-3 convolutions (padding 1; the second with stride 2), each followed by exact GELU.
        let x = mel
            .conv1d(&self.conv1_w, 1, 1, 1, 1)
            .and_then(|t| t.broadcast_add(&self.conv1_b))
            .and_then(|t| t.gelu_erf())
            .and_then(|t| t.conv1d(&self.conv2_w, 1, 2, 1, 1))
            .and_then(|t| t.broadcast_add(&self.conv2_b))
            .and_then(|t| t.gelu_erf())
            .map_err(ce)?;
        // [1, h, 1500] -> [1500, h] plus learned positions.
        let n = x.dim(2).map_err(ce)?;
        if n != sp.max_positions {
            return Err(RuntimeError::Format(
                "audio encoder: unexpected frame count".into(),
            ));
        }
        let mut x = x
            .squeeze(0)
            .and_then(|t| t.t())
            .and_then(|t| t.contiguous())
            .and_then(|t| t.add(&self.pos))
            .map_err(ce)?;
        let heads = sp.heads;
        let hd = h / heads;
        let scale = 1.0 / (hd as f64).sqrt();
        let eps = sp.eps;
        // Qwen2-Audio key mask (Hugging Face `Qwen2AudioModel`): encoder frames at or past
        // `(valid - 1) / 2 + 1` are padding; their keys get -inf in every block.
        let feat_len = valid.map(|v| (v.max(1) - 1) / 2 + 1);
        let key_mask = match feat_len {
            Some(fl) if fl < n => {
                let row: Vec<f32> = (0..n)
                    .map(|j| if j < fl { 0.0 } else { f32::NEG_INFINITY })
                    .collect();
                Some(Tensor::from_vec(row, (1, n), &self.device).map_err(ce)?)
            }
            _ => None,
        };
        for b in &self.blocks {
            let y = candle_nn::ops::layer_norm(&x, &b.ln1_w, &b.ln1_b, eps).map_err(ce)?;
            let q = y
                .matmul(&b.q_w.t().map_err(ce)?)
                .and_then(|t| t.broadcast_add(&b.q_b))
                .map_err(ce)?;
            let k = y.matmul(&b.k_w.t().map_err(ce)?).map_err(ce)?;
            let v = y
                .matmul(&b.v_w.t().map_err(ce)?)
                .and_then(|t| t.broadcast_add(&b.v_b))
                .map_err(ce)?;
            // One head at a time keeps the score matrix at 1500 x 1500 floats (CWE-400). No mask: the encoder
            // attends over the whole window in both directions.
            let mut outs = Vec::with_capacity(heads);
            for hi in 0..heads {
                let qh = q
                    .narrow(1, hi * hd, hd)
                    .and_then(|t| t.contiguous())
                    .map_err(ce)?;
                let kh = k
                    .narrow(1, hi * hd, hd)
                    .and_then(|t| t.contiguous())
                    .map_err(ce)?;
                let vh = v
                    .narrow(1, hi * hd, hd)
                    .and_then(|t| t.contiguous())
                    .map_err(ce)?;
                let scores = qh
                    .matmul(&kh.t().map_err(ce)?.contiguous().map_err(ce)?)
                    .and_then(|t| t.affine(scale, 0.0))
                    .map_err(ce)?;
                let scores = match &key_mask {
                    Some(m) => scores.broadcast_add(m).map_err(ce)?,
                    None => scores,
                };
                let probs = candle_nn::ops::softmax_last_dim(&scores).map_err(ce)?;
                outs.push(probs.matmul(&vh).map_err(ce)?);
            }
            let attn = Tensor::cat(&outs, 1).map_err(ce)?;
            let o = attn
                .matmul(&b.o_w.t().map_err(ce)?)
                .and_then(|t| t.broadcast_add(&b.o_b))
                .map_err(ce)?;
            x = x.add(&o).map_err(ce)?;
            let y = candle_nn::ops::layer_norm(&x, &b.ln2_w, &b.ln2_b, eps).map_err(ce)?;
            let d = y
                .matmul(&b.fc1_w.t().map_err(ce)?)
                .and_then(|t| t.broadcast_add(&b.fc1_b))
                .and_then(|t| t.gelu_erf())
                .and_then(|t| t.matmul(&b.fc2_w.t()?))
                .and_then(|t| t.broadcast_add(&b.fc2_b))
                .map_err(ce)?;
            x = x.add(&d).map_err(ce)?;
        }
        let tokens = sp.tokens_per_window();
        match &self.proj {
            // Final LayerNorm, then `stack_factor` consecutive frames concatenated (frame-major, channels innermost),
            // Linear, exact GELU, Linear (both bias-free).
            Projector::Voxtral { mlp1_w, mlp2_w } => {
                let x = candle_nn::ops::layer_norm(&x, &self.post_w, &self.post_b, eps)
                    .and_then(|t| t.reshape((tokens, h * sp.stack_factor)))
                    .and_then(|t| t.matmul(&mlp1_w.t()?))
                    .and_then(|t| t.gelu_erf())
                    .and_then(|t| t.matmul(&mlp2_w.t()?))
                    .map_err(ce)?;
                x.to_vec2().map_err(ce)
            }
            // Qwen2-Audio: average of each frame pair (`AvgPool1d(2, 2)`), final LayerNorm, Linear with bias; keep
            // the tokens of real frames only (`(feat_len - 2) / 2 + 1`).
            Projector::Qwen2a { fc_w, fc_b } => {
                let keep = feat_len
                    .map_or(tokens, |fl| fl.saturating_sub(2) / 2 + 1)
                    .min(tokens);
                let x = x
                    .reshape((tokens, sp.stack_factor, h))
                    .and_then(|t| t.mean(1))
                    .and_then(|t| candle_nn::ops::layer_norm(&t, &self.post_w, &self.post_b, eps))
                    .and_then(|t| t.narrow(0, 0, keep))
                    .and_then(|t| t.matmul(&fc_w.t()?))
                    .and_then(|t| t.broadcast_add(fc_b))
                    .map_err(ce)?;
                x.to_vec2().map_err(ce)
            }
        }
    }
}

/// Real mel frames in window `w` of a clip of `n_samples`: Hugging Face's feature mask keeps one frame per started
/// 160-sample hop (`ceil(n / 160)` frames overall), at most one window's 3000 (PRC-21).
fn window_valid_frames(n_samples: usize, w: usize) -> usize {
    n_samples
        .div_ceil(HOP)
        .saturating_sub(w * WINDOW_FRAMES)
        .clamp(1, WINDOW_FRAMES)
}

/// Qwen2-Audio soft tokens for `valid` real mel frames (Hugging Face `_get_feat_extract_output_lengths`).
fn qwen2a_tokens(valid: usize) -> usize {
    let feat = (valid.max(1) - 1) / 2 + 1;
    feat.saturating_sub(2) / 2 + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pure tone puts its energy in the mel bin around its frequency, and silence padding fills whole windows.
    #[test]
    fn log_mel_shapes_and_tone_peak() {
        let filters = crate::speech_asr_candle::mel_filter_bank(128);
        let tone: Vec<f32> = (0..SAMPLE_RATE)
            .map(|i| (2.0 * std::f32::consts::PI * 1000.0 * i as f32 / 16000.0).sin())
            .collect();
        let (mel, frames) = log_mel(&tone, &filters, 128).unwrap();
        assert_eq!(frames, 3000);
        assert_eq!(mel.len(), 128 * 3000);
        // Frame 50 (inside the tone): the loudest bin is the one whose filter peaks nearest 1 kHz.
        let col: Vec<f32> = (0..128).map(|m| mel[m * frames + 50]).collect();
        let best = (0..128).max_by(|&a, &b| col[a].total_cmp(&col[b])).unwrap();
        let peak = |m: usize| {
            (0..BINS)
                .max_by(|&a, &b| filters[m * BINS + a].total_cmp(&filters[m * BINS + b]))
                .unwrap()
        };
        let hz = peak(best) as f32 * 16000.0 / 400.0;
        assert!((hz - 1000.0).abs() <= 80.0, "peak bin at {hz} Hz");
        // Values lie in the normalised range: max is (max + 4) / 4, floor is 2 lower.
        let hi = mel.iter().copied().fold(f32::NEG_INFINITY, f32::max);
        let lo = mel.iter().copied().fold(f32::INFINITY, f32::min);
        assert!(hi - lo <= 2.0 + 1e-5);
    }

    /// Qwen2-Audio token counts follow Hugging Face's length rule (PRC-21): 11 s -> 1100 frames -> 550 -> 275 tokens;
    /// a full window gives 750; the last window of a 40 s clip counts only its 10 s.
    #[test]
    fn qwen2a_token_counts_match_hugging_face_rule() {
        assert_eq!(qwen2a_tokens(window_valid_frames(176_000, 0)), 275);
        assert_eq!(qwen2a_tokens(window_valid_frames(WINDOW_SAMPLES, 0)), 750);
        assert_eq!(window_valid_frames(40 * SAMPLE_RATE, 0), 3000);
        assert_eq!(window_valid_frames(40 * SAMPLE_RATE, 1), 1000);
        assert_eq!(qwen2a_tokens(1000), 250);
        // An odd frame count rounds like the reference: 1101 frames -> 551 -> 275.
        assert_eq!(qwen2a_tokens(1101), 275);
    }

    /// Hostile input is refused before any work (CWE-20, CWE-400).
    #[test]
    fn log_mel_refuses_bad_input() {
        let f = crate::speech_asr_candle::mel_filter_bank(128);
        assert!(log_mel(&[], &f, 128).is_err());
        assert!(log_mel(&[f32::NAN; 10], &f, 128).is_err());
        assert!(log_mel(&vec![0.0; MAX_AUDIO_SECONDS * SAMPLE_RATE + 1], &f, 128).is_err());
        assert!(log_mel(&[0.0; 10], &f[..10], 128).is_err());
    }
}
