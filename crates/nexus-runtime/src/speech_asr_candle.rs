// =============================================================================
// File: crates/nexus-runtime/src/speech_asr_candle.rs
// Purpose: A real speech-to-text backend: OpenAI Whisper (tiny, base, small) run
//          natively with the `candle` crates on the CPU. It turns the
//          `/v1/audio/transcriptions` route from an honest refusal into a real
//          transcription (real-run finding W5-F12).
// Inputs:  A WAV file (untrusted bytes) and a model folder that holds the
//          Hugging Face files `config.json`, `tokenizer.json` and
//          `model.safetensors`.
// Outputs: The transcript text, the model digest, the audio duration.
// Trust boundary: the WAV bytes come from a client; the model folder is a local
//          folder the person installed (read only).
// Security controls:
//   - CWE-20 / CWE-125 / CWE-190: the WAV parser walks chunks with checked
//     arithmetic and refuses a chunk that runs past the buffer, a format other
//     than PCM 8/16/24/32-bit or 32-bit float, more than two channels, a sample
//     rate outside 8000..=192000, and audio longer than `MAX_AUDIO_SECS`.
//   - CWE-400: decoding is capped (30-second windows, at most `MAX_TOKENS_PER_WINDOW`
//     new tokens per window, at most `MAX_WINDOWS` windows).
//   - CWE-119: no `unsafe`. The weights are read into memory with `std::fs::read`
//     and handed to `VarBuilder::from_buffered_safetensors` (safetensors never
//     executes code; pickle is not accepted, `UNX-D18`).
//   - NIST SI-7: the SHA-256 of the weights is computed at load and returned,
//     so the provenance mark names the exact model bytes.
//   - Offline: nothing here opens a network connection (`UNX-SR-24`).
// Dependencies: `candle-core`, `candle-nn`, `candle-transformers` (Hugging Face,
//          Apache-2.0/MIT, the maintained Rust ML stack; chosen because the
//          project policy prefers memory-safe native engines to an isolated
//          Python worker when a permissive one exists, `UNX-D6`) and `tokenizers`
//          (Hugging Face, Apache-2.0) for the byte-level BPE vocabulary.
// =============================================================================

use std::path::Path;

use candle_core::{Device, IndexOp, Tensor};
use candle_nn::VarBuilder;
use candle_transformers::models::whisper::{self as m, audio, model::Whisper, Config};
use sha2::{Digest, Sha256};
use tokenizers::Tokenizer;

/// Whisper's sample rate (Hz).
pub const TARGET_RATE: u32 = 16_000;
/// Longest accepted audio (seconds). The route's byte cap is lower in practice.
pub const MAX_AUDIO_SECS: f64 = 600.0;
/// Most 30-second windows one request may decode.
pub const MAX_WINDOWS: usize = 20;
/// Most new tokens one window may produce.
pub const MAX_TOKENS_PER_WINDOW: usize = 224;
/// Largest weights file loaded (bytes): whisper-small is 967 MB, large is refused.
pub const MAX_WEIGHTS_BYTES: u64 = 1_100_000_000;

/// The decoded audio: mono, 16 kHz, `f32` in `-1.0..=1.0`.
#[derive(Debug, Clone, PartialEq)]
pub struct Pcm16k {
    pub samples: Vec<f32>,
    /// Duration of the input before resampling (seconds).
    pub input_secs: f64,
}

fn le16(b: &[u8], p: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(p)?, *b.get(p + 1)?]))
}
fn le32(b: &[u8], p: usize) -> Option<u32> {
    Some(u32::from_le_bytes([*b.get(p)?, *b.get(p + 1)?, *b.get(p + 2)?, *b.get(p + 3)?]))
}

/// Decodes a WAV file to mono 16 kHz `f32`.
///
/// SECURITY: all offsets are checked; unsupported shapes are refused by name.
pub fn decode_wav_to_mono_16k(bytes: &[u8]) -> Result<Pcm16k, &'static str> {
    if bytes.len() < 44 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return Err("wav-header-invalid");
    }
    let (mut fmt, mut data): (Option<(u16, u16, u32, u16)>, Option<(usize, usize)>) = (None, None);
    let mut pos = 12usize;
    while pos + 8 <= bytes.len() {
        let id = &bytes[pos..pos + 4];
        let len = le32(bytes, pos + 4).ok_or("wav-truncated")? as usize;
        let body = pos + 8;
        // A data chunk of 0 or 0xFFFFFFFF (streamed WAV) runs to the end of the file.
        let end = if id == b"data" && (len == 0 || len == u32::MAX as usize) { bytes.len() } else { body.checked_add(len).ok_or("wav-chunk-length-invalid")? };
        if end > bytes.len() {
            return Err("wav-chunk-runs-past-end");
        }
        if id == b"fmt " {
            if len < 16 {
                return Err("wav-fmt-invalid");
            }
            let tag = le16(bytes, body).ok_or("wav-truncated")?;
            let ch = le16(bytes, body + 2).ok_or("wav-truncated")?;
            let rate = le32(bytes, body + 4).ok_or("wav-truncated")?;
            let bits = le16(bytes, body + 14).ok_or("wav-truncated")?;
            // Extensible format: the real tag is in the sub-format field.
            let tag = if tag == 0xFFFE && len >= 26 { le16(bytes, body + 24).ok_or("wav-truncated")? } else { tag };
            fmt = Some((tag, ch, rate, bits));
        } else if id == b"data" {
            data = Some((body, end));
            break;
        }
        pos = end + (len % 2);
    }
    let (tag, ch, rate, bits) = fmt.ok_or("wav-fmt-missing")?;
    let (start, end) = data.ok_or("wav-data-missing")?;
    if !(1..=2).contains(&ch) {
        return Err("wav-channels-unsupported");
    }
    if !(8_000..=192_000).contains(&rate) {
        return Err("wav-sample-rate-unsupported");
    }
    let bytes_per = (bits / 8) as usize;
    let ok = matches!((tag, bits), (1, 8) | (1, 16) | (1, 24) | (1, 32) | (3, 32));
    if !ok {
        return Err("wav-encoding-unsupported");
    }
    let frame = bytes_per * ch as usize;
    let frames = (end - start) / frame;
    let input_secs = frames as f64 / rate as f64;
    if input_secs > MAX_AUDIO_SECS {
        return Err("audio-too-long");
    }
    if frames == 0 {
        return Err("wav-no-samples");
    }
    let mut mono = Vec::with_capacity(frames);
    for f in 0..frames {
        let mut acc = 0.0f32;
        for c in 0..ch as usize {
            let p = start + f * frame + c * bytes_per;
            let v = match (tag, bits) {
                (1, 8) => (bytes[p] as f32 - 128.0) / 128.0,
                (1, 16) => i16::from_le_bytes([bytes[p], bytes[p + 1]]) as f32 / 32768.0,
                (1, 24) => {
                    let raw = (bytes[p] as i32) | ((bytes[p + 1] as i32) << 8) | ((bytes[p + 2] as i8 as i32) << 16);
                    raw as f32 / 8_388_608.0
                }
                (1, 32) => i32::from_le_bytes([bytes[p], bytes[p + 1], bytes[p + 2], bytes[p + 3]]) as f32 / 2_147_483_648.0,
                _ => f32::from_le_bytes([bytes[p], bytes[p + 1], bytes[p + 2], bytes[p + 3]]),
            };
            acc += if v.is_finite() { v } else { 0.0 };
        }
        mono.push((acc / ch as f32).clamp(-1.0, 1.0));
    }
    // Linear-interpolation resample to 16 kHz (adequate for speech; whisper is trained on 16 kHz).
    let samples = if rate == TARGET_RATE {
        mono
    } else {
        let out_len = ((mono.len() as f64) * TARGET_RATE as f64 / rate as f64).floor() as usize;
        let step = rate as f64 / TARGET_RATE as f64;
        (0..out_len)
            .map(|i| {
                let x = i as f64 * step;
                let i0 = x.floor() as usize;
                let frac = (x - i0 as f64) as f32;
                let a = mono[i0.min(mono.len() - 1)];
                let b = mono[(i0 + 1).min(mono.len() - 1)];
                a + (b - a) * frac
            })
            .collect()
    };
    Ok(Pcm16k { samples, input_secs })
}

/// The Slaney-scale mel filter bank Whisper uses (`librosa.filters.mel`,
/// 80 or 128 filters, 400-point FFT, 16 kHz), row major `n_mels x 201`.
pub fn mel_filter_bank(n_mels: usize) -> Vec<f32> {
    let n_fft = m::N_FFT;
    let bins = n_fft / 2 + 1;
    let sr = TARGET_RATE as f64;
    let f_sp = 200.0 / 3.0;
    let min_log_hz = 1000.0;
    let min_log_mel = min_log_hz / f_sp;
    let logstep = (6.4f64).ln() / 27.0;
    let hz_to_mel = |f: f64| if f >= min_log_hz { min_log_mel + (f / min_log_hz).ln() / logstep } else { f / f_sp };
    let mel_to_hz = |mel: f64| if mel >= min_log_mel { min_log_hz * (logstep * (mel - min_log_mel)).exp() } else { f_sp * mel };
    let (lo, hi) = (hz_to_mel(0.0), hz_to_mel(sr / 2.0));
    let mel_f: Vec<f64> = (0..n_mels + 2).map(|i| mel_to_hz(lo + (hi - lo) * i as f64 / (n_mels + 1) as f64)).collect();
    let fft_freqs: Vec<f64> = (0..bins).map(|k| k as f64 * sr / n_fft as f64).collect();
    let mut w = vec![0f32; n_mels * bins];
    for i in 0..n_mels {
        let enorm = 2.0 / (mel_f[i + 2] - mel_f[i]);
        for (k, f) in fft_freqs.iter().enumerate() {
            let lower = (f - mel_f[i]) / (mel_f[i + 1] - mel_f[i]);
            let upper = (mel_f[i + 2] - f) / (mel_f[i + 2] - mel_f[i + 1]);
            w[i * bins + k] = (lower.min(upper).max(0.0) * enorm) as f32;
        }
    }
    w
}

/// A loaded Whisper model.
pub struct WhisperAsr {
    model: Whisper,
    tokenizer: Tokenizer,
    config: Config,
    filters: Vec<f32>,
    device: Device,
    /// SHA-256 of `model.safetensors`.
    pub model_sha256: String,
    /// The folder name, for the record.
    pub model_name: String,
    sot: u32,
    eot: u32,
    transcribe: u32,
    no_timestamps: u32,
}

impl std::fmt::Debug for WhisperAsr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WhisperAsr").field("model", &self.model_name).field("sha256", &self.model_sha256).finish()
    }
}

/// True when the folder holds the three files a whisper load needs.
pub fn is_whisper_folder(dir: &Path) -> bool {
    ["config.json", "tokenizer.json", "model.safetensors"].iter().all(|f| dir.join(f).is_file())
}

impl WhisperAsr {
    /// Loads a model folder. SECURITY: size-capped, safetensors only, no unsafe.
    pub fn load(dir: &Path) -> Result<Self, String> {
        let weights_path = dir.join("model.safetensors");
        let size = std::fs::metadata(&weights_path).map_err(|_| "weights-missing".to_string())?.len();
        if size > MAX_WEIGHTS_BYTES {
            return Err("weights-too-large".into());
        }
        let weights = std::fs::read(&weights_path).map_err(|_| "weights-unreadable".to_string())?;
        let model_sha256 = hex::encode(Sha256::digest(&weights));
        let config: Config = serde_json::from_slice(&std::fs::read(dir.join("config.json")).map_err(|_| "config-missing".to_string())?)
            .map_err(|_| "config-invalid".to_string())?;
        let tokenizer = Tokenizer::from_file(dir.join("tokenizer.json")).map_err(|_| "tokenizer-invalid".to_string())?;
        let device = Device::Cpu;
        let vb = VarBuilder::from_buffered_safetensors(weights, m::DTYPE, &device).map_err(|e| format!("weights-invalid:{}", e.to_string().chars().take(80).collect::<String>()))?;
        let model = Whisper::load(&vb, config.clone()).map_err(|e| format!("model-load-failed:{}", e.to_string().chars().take(80).collect::<String>()))?;
        let tok = |name: &str| tokenizer.token_to_id(name).ok_or_else(|| format!("tokenizer-missing-token:{name}"));
        Ok(Self {
            sot: tok(m::SOT_TOKEN)?,
            eot: tok(m::EOT_TOKEN)?,
            transcribe: tok(m::TRANSCRIBE_TOKEN)?,
            no_timestamps: tok(m::NO_TIMESTAMPS_TOKEN)?,
            filters: mel_filter_bank(config.num_mel_bins),
            model,
            tokenizer,
            config,
            device,
            model_sha256,
            model_name: dir.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(),
        })
    }

    /// Transcribes mono 16 kHz audio in 30-second windows with greedy decoding.
    ///
    /// `language` is a two-letter code (`en`) or `None` for English. A model
    /// that is not multilingual ignores it.
    pub fn transcribe(&mut self, pcm: &[f32], language: Option<&str>) -> Result<String, String> {
        let windows = pcm.len().div_ceil(m::N_SAMPLES).max(1);
        if windows > MAX_WINDOWS {
            return Err("audio-too-long".into());
        }
        let lang_token = language
            .filter(|l| l.len() == 2 && l.chars().all(|c| c.is_ascii_lowercase()))
            .and_then(|l| self.tokenizer.token_to_id(&format!("<|{l}|>")))
            .or_else(|| self.tokenizer.token_to_id("<|en|>"));
        let mut parts: Vec<String> = Vec::new();
        for w in 0..windows {
            let chunk = &pcm[w * m::N_SAMPLES..((w + 1) * m::N_SAMPLES).min(pcm.len())];
            let mel = audio::pcm_to_mel(&self.config, chunk, &self.filters);
            let n_mels = self.config.num_mel_bins;
            let frames = mel.len() / n_mels;
            let mel = Tensor::from_vec(mel, (1, n_mels, frames), &self.device).map_err(e2s)?;
            let take = frames.min(m::N_FRAMES);
            let mel = mel.narrow(2, 0, take).map_err(e2s)?;
            let text = self.decode_window(&mel, lang_token)?;
            let t = text.trim();
            if !t.is_empty() {
                parts.push(t.to_string());
            }
        }
        Ok(parts.join(" "))
    }

    fn decode_window(&mut self, mel: &Tensor, lang_token: Option<u32>) -> Result<String, String> {
        self.model.reset_kv_cache();
        let features = self.model.encoder.forward(mel, true).map_err(e2s)?;
        let mut tokens = vec![self.sot];
        if let (Some(l), true) = (lang_token, self.config.vocab_size > 51_000) {
            tokens.push(l);
            tokens.push(self.transcribe);
        }
        tokens.push(self.no_timestamps);
        let prompt_len = tokens.len();
        let vocab = self.config.vocab_size;
        // Allowed: ordinary text tokens (ids below the first special token) and the end token.
        let mask: Vec<f32> = (0..vocab as u32)
            .map(|i| if (i < self.eot || i == self.eot) && !self.config.suppress_tokens.contains(&i) { 0.0 } else { f32::NEG_INFINITY })
            .collect();
        let mask = Tensor::new(mask.as_slice(), &self.device).map_err(e2s)?;
        for i in 0..MAX_TOKENS_PER_WINDOW {
            let t = Tensor::new(tokens.as_slice(), &self.device).map_err(e2s)?.unsqueeze(0).map_err(e2s)?;
            let ys = self.model.decoder.forward(&t, &features, i == 0).map_err(e2s)?;
            let (_, seq, _) = ys.dims3().map_err(e2s)?;
            let logits = self
                .model
                .decoder
                .final_linear(&ys.i((..1, seq - 1..)).map_err(e2s)?)
                .map_err(e2s)?
                .i(0)
                .map_err(e2s)?
                .i(0)
                .map_err(e2s)?;
            let logits = logits.broadcast_add(&mask).map_err(e2s)?;
            let next = logits.to_vec1::<f32>().map_err(e2s)?.iter().enumerate().fold((0usize, f32::NEG_INFINITY), |b, (j, v)| if *v > b.1 { (j, *v) } else { b }).0 as u32;
            if next == self.eot {
                break;
            }
            tokens.push(next);
            // Degenerate loops: the same token eight times in a row ends the window.
            if tokens.len() > prompt_len + 8 && tokens[tokens.len() - 8..].iter().all(|x| *x == next) {
                break;
            }
        }
        self.tokenizer.decode(&tokens[prompt_len..], true).map_err(|_| "tokenizer-decode-failed".to_string())
    }
}

fn e2s(e: candle_core::Error) -> String {
    format!("inference-failed:{}", e.to_string().chars().take(80).collect::<String>())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wav(rate: u32, ch: u16, bits: u16, tag: u16, data: &[u8]) -> Vec<u8> {
        let mut w = Vec::new();
        w.extend_from_slice(b"RIFF");
        w.extend_from_slice(&(36 + data.len() as u32).to_le_bytes());
        w.extend_from_slice(b"WAVEfmt ");
        w.extend_from_slice(&16u32.to_le_bytes());
        w.extend_from_slice(&tag.to_le_bytes());
        w.extend_from_slice(&ch.to_le_bytes());
        w.extend_from_slice(&rate.to_le_bytes());
        w.extend_from_slice(&(rate * ch as u32 * bits as u32 / 8).to_le_bytes());
        w.extend_from_slice(&(ch * bits / 8).to_le_bytes());
        w.extend_from_slice(&bits.to_le_bytes());
        w.extend_from_slice(b"data");
        w.extend_from_slice(&(data.len() as u32).to_le_bytes());
        w.extend_from_slice(data);
        w
    }

    #[test]
    fn a_16k_mono_wav_decodes_unchanged_and_stereo_is_averaged() {
        let pcm: Vec<u8> = [0i16, 16384, -16384, 32767].iter().flat_map(|s| s.to_le_bytes()).collect();
        let d = decode_wav_to_mono_16k(&wav(16000, 1, 16, 1, &pcm)).unwrap();
        assert_eq!(d.samples.len(), 4);
        assert!((d.samples[1] - 0.5).abs() < 1e-4 && (d.samples[2] + 0.5).abs() < 1e-4);
        // Stereo: left 0.5, right -0.5 averages to 0.
        let st: Vec<u8> = [16384i16, -16384].iter().flat_map(|s| s.to_le_bytes()).collect();
        let d = decode_wav_to_mono_16k(&wav(16000, 2, 16, 1, &st)).unwrap();
        assert_eq!(d.samples.len(), 1);
        assert!(d.samples[0].abs() < 1e-4);
    }

    #[test]
    fn resampling_changes_the_length_by_the_rate_ratio() {
        let pcm: Vec<u8> = (0..8000).flat_map(|i| ((i % 100) as i16 * 100).to_le_bytes()).collect();
        let d = decode_wav_to_mono_16k(&wav(8000, 1, 16, 1, &pcm)).unwrap();
        assert_eq!(d.samples.len(), 16000);
        assert!((d.input_secs - 1.0).abs() < 1e-9);
    }

    #[test]
    fn hostile_wav_files_are_refused_by_name() {
        assert_eq!(decode_wav_to_mono_16k(b"RIFFxxxx").unwrap_err(), "wav-header-invalid");
        assert_eq!(decode_wav_to_mono_16k(&wav(16000, 3, 16, 1, &[0; 12])).unwrap_err(), "wav-channels-unsupported");
        assert_eq!(decode_wav_to_mono_16k(&wav(10, 1, 16, 1, &[0; 8])).unwrap_err(), "wav-sample-rate-unsupported");
        assert_eq!(decode_wav_to_mono_16k(&wav(16000, 1, 12, 1, &[0; 8])).unwrap_err(), "wav-encoding-unsupported");
        assert_eq!(decode_wav_to_mono_16k(&wav(16000, 1, 16, 1, &[])).unwrap_err(), "wav-no-samples");
        // A chunk that claims to run past the end.
        let mut w = wav(16000, 1, 16, 1, &[0; 8]);
        w[40..44].copy_from_slice(&1_000_000u32.to_le_bytes());
        assert_eq!(decode_wav_to_mono_16k(&w).unwrap_err(), "wav-chunk-runs-past-end");
        // Over the duration cap.
        let long = vec![0u8; 16000 * 2 * 601];
        assert_eq!(decode_wav_to_mono_16k(&wav(16000, 1, 16, 1, &long)).unwrap_err(), "audio-too-long");
        // NaN float samples become silence, not NaN.
        let nan: Vec<u8> = f32::NAN.to_le_bytes().to_vec();
        assert_eq!(decode_wav_to_mono_16k(&wav(16000, 1, 32, 3, &nan)).unwrap().samples, vec![0.0]);
    }

    #[test]
    fn the_mel_filter_bank_has_the_librosa_shape_and_known_values() {
        let f = mel_filter_bank(80);
        assert_eq!(f.len(), 80 * 201);
        // Every filter is non-negative, and every filter has some weight.
        assert!(f.iter().all(|v| *v >= 0.0));
        assert!((0..80).all(|i| f[i * 201..(i + 1) * 201].iter().sum::<f32>() > 0.0));
        // Slaney normalisation: the first filter's peak is 2 / (mel_f[2] - mel_f[0]) at most.
        let peak0 = f[..201].iter().cloned().fold(0f32, f32::max);
        assert!(peak0 > 0.01 && peak0 < 0.1, "{peak0}");
    }
}
