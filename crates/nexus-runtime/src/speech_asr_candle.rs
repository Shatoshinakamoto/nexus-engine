// =============================================================================
// File: crates/nexus-runtime/src/speech_asr_candle.rs
// Purpose: A real speech-to-text backend: OpenAI Whisper (tiny, base, small) run
//          natively with the `candle` crates on the CPU. It turns the
//          `/v1/audio/transcriptions` route from an honest refusal into a real
//          transcription (real-run finding W5-F12).
// Inputs:  A WAV file (untrusted bytes) and a model folder that holds the
//          Hugging Face files `config.json`, `tokenizer.json` and
//          `model.safetensors`, or one whisper.cpp file (`ggml-*.bin`, NFL-7,
//          read by `speech_whisper_ggml.rs`).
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

use crate::speech_word_times::{Aligner, Word};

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
    Some(u32::from_le_bytes([
        *b.get(p)?,
        *b.get(p + 1)?,
        *b.get(p + 2)?,
        *b.get(p + 3)?,
    ]))
}

#[allow(clippy::type_complexity)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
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
        let end = if id == b"data" && (len == 0 || len == u32::MAX as usize) {
            bytes.len()
        } else {
            body.checked_add(len).ok_or("wav-chunk-length-invalid")?
        };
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
            let tag = if tag == 0xFFFE && len >= 26 {
                le16(bytes, body + 24).ok_or("wav-truncated")?
            } else {
                tag
            };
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
                    let raw = (bytes[p] as i32)
                        | ((bytes[p + 1] as i32) << 8)
                        | ((bytes[p + 2] as i8 as i32) << 16);
                    raw as f32 / 8_388_608.0
                }
                (1, 32) => {
                    i32::from_le_bytes([bytes[p], bytes[p + 1], bytes[p + 2], bytes[p + 3]]) as f32
                        / 2_147_483_648.0
                }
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
    Ok(Pcm16k {
        samples,
        input_secs,
    })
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
    let hz_to_mel = |f: f64| {
        if f >= min_log_hz {
            min_log_mel + (f / min_log_hz).ln() / logstep
        } else {
            f / f_sp
        }
    };
    let mel_to_hz = |mel: f64| {
        if mel >= min_log_mel {
            min_log_hz * (logstep * (mel - min_log_mel)).exp()
        } else {
            f_sp * mel
        }
    };
    let (lo, hi) = (hz_to_mel(0.0), hz_to_mel(sr / 2.0));
    let mel_f: Vec<f64> = (0..n_mels + 2)
        .map(|i| mel_to_hz(lo + (hi - lo) * i as f64 / (n_mels + 1) as f64))
        .collect();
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
    translate: u32,
    no_timestamps: u32,
    /// `(token id, code)` of every language token.
    languages: Vec<(u32, String)>,
    /// NNS-4: skip 30-second windows in which the voice-activity detector finds no speech at all. Off unless
    /// `NEXUS_ASR_SKIP_SILENT=1` or set by the caller; it can change the text (Whisper sometimes writes words
    /// for pure silence, which this removes), so it is opt-in.
    pub skip_silent_windows: bool,
    /// DSV-50: the folder, and the decoder with open attention once word times were asked for.
    dir: std::path::PathBuf,
    aligner: Option<Aligner>,
}

impl std::fmt::Debug for WhisperAsr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WhisperAsr")
            .field("model", &self.model_name)
            .field("sha256", &self.model_sha256)
            .finish()
    }
}

/// True for a whisper.cpp model: a `.bin` file that starts with its magic number. The magic is checked because a
/// PyTorch `.bin` is a pickle, which is never opened (CWE-502).
pub fn is_whisper_ggml(path: &Path) -> bool {
    let mut head = [0u8; 4];
    path.extension().is_some_and(|e| e == "bin")
        && std::fs::File::open(path)
            .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut head))
            .is_ok_and(|()| crate::speech_whisper_ggml::has_ggml_magic(&head))
}

/// The one whisper.cpp file of a folder. With several, none is chosen: the caller names the file.
fn ggml_in_folder(dir: &Path) -> Option<std::path::PathBuf> {
    let mut found = std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .take(1000)
        .map(|e| e.path())
        .filter(|p| is_whisper_ggml(p));
    let first = found.next()?;
    found.next().is_none().then_some(first)
}

/// True when `dir` can be loaded: a folder with the three Hugging Face files or one whisper.cpp file, or such a file
/// itself.
pub fn is_whisper_folder(dir: &Path) -> bool {
    is_whisper_ggml(dir) || has_hf_files(dir) || ggml_in_folder(dir).is_some()
}

fn has_hf_files(dir: &Path) -> bool {
    ["config.json", "tokenizer.json", "model.safetensors"]
        .iter()
        .all(|f| dir.join(f).is_file())
}

impl WhisperAsr {
    /// Loads a model folder or a whisper.cpp file. SECURITY: size-capped, safetensors or GGML only (never pickle), no
    /// unsafe.
    pub fn load(dir: &Path) -> Result<Self, String> {
        let ggml = if is_whisper_ggml(dir) {
            Some(dir.to_path_buf())
        } else if has_hf_files(dir) {
            None
        } else {
            ggml_in_folder(dir)
        };
        let weights_path = ggml
            .clone()
            .unwrap_or_else(|| dir.join("model.safetensors"));
        let size = std::fs::metadata(&weights_path)
            .map_err(|_| "weights-missing".to_string())?
            .len();
        if size > MAX_WEIGHTS_BYTES {
            return Err("weights-too-large".into());
        }
        let weights = std::fs::read(&weights_path).map_err(|_| "weights-unreadable".to_string())?;
        let model_sha256 = hex::encode(Sha256::digest(&weights));
        let device = Device::Cpu;
        let (config, tokenizer, vb) = if ggml.is_some() {
            let g = crate::speech_whisper_ggml::read_ggml(&weights)?;
            let vb = VarBuilder::from_tensors(g.weights, m::DTYPE, &device);
            (g.config, g.tokenizer, vb)
        } else {
            let config: Config = serde_json::from_slice(
                &std::fs::read(dir.join("config.json"))
                    .map_err(|_| "config-missing".to_string())?,
            )
            .map_err(|_| "config-invalid".to_string())?;
            let tokenizer = Tokenizer::from_file(dir.join("tokenizer.json"))
                .map_err(|_| "tokenizer-invalid".to_string())?;
            let vb =
                VarBuilder::from_buffered_safetensors(weights, m::DTYPE, &device).map_err(|e| {
                    format!(
                        "weights-invalid:{}",
                        e.to_string().chars().take(80).collect::<String>()
                    )
                })?;
            (config, tokenizer, vb)
        };
        let model = Whisper::load(&vb, config.clone()).map_err(|e| {
            format!(
                "model-load-failed:{}",
                e.to_string().chars().take(80).collect::<String>()
            )
        })?;
        let tok = |name: &str| {
            tokenizer
                .token_to_id(name)
                .ok_or_else(|| format!("tokenizer-missing-token:{name}"))
        };
        Ok(Self {
            sot: tok(m::SOT_TOKEN)?,
            eot: tok(m::EOT_TOKEN)?,
            transcribe: tok(m::TRANSCRIBE_TOKEN)?,
            translate: tok(m::TRANSLATE_TOKEN).unwrap_or(0),
            languages: {
                let (sot, tr) = (tok(m::SOT_TOKEN)?, tok(m::TRANSLATE_TOKEN).unwrap_or(0));
                if config.vocab_size > 51_000 && tr > sot {
                    ((sot + 1)..tr)
                        .filter_map(|id| {
                            tokenizer
                                .id_to_token(id)
                                .and_then(|t| {
                                    t.strip_prefix("<|")
                                        .and_then(|t| t.strip_suffix("|>"))
                                        .map(str::to_string)
                                })
                                .map(|c| (id, c))
                        })
                        .filter(|(_, c)| {
                            (2..=3).contains(&c.len())
                                && c.chars().all(|ch| ch.is_ascii_lowercase())
                        })
                        .collect()
                } else {
                    Vec::new()
                }
            },
            no_timestamps: tok(m::NO_TIMESTAMPS_TOKEN)?,
            // SECURITY: only the exact value `1` turns skipping on; anything else keeps every window (fail safe).
            skip_silent_windows: std::env::var("NEXUS_ASR_SKIP_SILENT")
                .is_ok_and(|v| v.trim() == "1"),
            filters: mel_filter_bank(config.num_mel_bins),
            dir: dir.to_path_buf(),
            aligner: None,
            model,
            tokenizer,
            config,
            device,
            model_sha256,
            model_name: dir
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default(),
        })
    }

    /// Transcribes mono 16 kHz audio in 30-second windows with greedy decoding.
    ///
    /// `language` is a two-letter code (`en`) or `None` for English. A model
    /// that is not multilingual ignores it.
    pub fn transcribe(&mut self, pcm: &[f32], language: Option<&str>) -> Result<String, String> {
        Ok(self.run(pcm, language, Task::Transcribe, false)?.text)
    }

    /// The general entry: task (transcribe or translate to English), optional
    /// segment timestamps, and language detection when `language` is `None` on a
    /// multilingual model and `detect` is true.
    pub fn run(
        &mut self,
        pcm: &[f32],
        language: Option<&str>,
        task: Task,
        timestamps: bool,
    ) -> Result<Transcription, String> {
        self.run_with(pcm, language, task, timestamps, &mut |_| true)
    }

    /// [`Self::run`] that hands each 30-second window's text to `on_window` as soon as it is decoded (streaming
    /// transcription, UNX-API-07, 2026-12-08). Returning `false` stops the run with `Err("cancelled")`.
    pub fn run_with(
        &mut self,
        pcm: &[f32],
        language: Option<&str>,
        task: Task,
        timestamps: bool,
        on_window: &mut dyn FnMut(&str) -> bool,
    ) -> Result<Transcription, String> {
        self.run_inner(pcm, language, task, timestamps, false, on_window)
    }

    /// [`Self::run_with`] that also finds the time of every word (DSV-50). `on_window` is told of each finished
    /// 30-second window and can stop the run. Only for [`Task::Transcribe`]: a translated word was never spoken.
    pub fn run_words(
        &mut self,
        pcm: &[f32],
        language: Option<&str>,
        on_window: &mut dyn FnMut(&str) -> bool,
    ) -> Result<Transcription, String> {
        if self.aligner.is_none() {
            self.aligner = Some(Aligner::load(&self.dir, &self.config, &self.model_sha256)?);
        }
        self.run_inner(pcm, language, Task::Transcribe, true, true, on_window)
    }

    fn run_inner(
        &mut self,
        pcm: &[f32],
        language: Option<&str>,
        task: Task,
        timestamps: bool,
        want_words: bool,
        on_window: &mut dyn FnMut(&str) -> bool,
    ) -> Result<Transcription, String> {
        let windows = pcm.len().div_ceil(m::N_SAMPLES).max(1);
        if windows > MAX_WINDOWS {
            return Err("audio-too-long".into());
        }
        let multilingual = self.config.vocab_size > 51_000;
        if task == Task::Translate && !multilingual {
            return Err("translate-needs-a-multilingual-model".into());
        }
        let given = language
            .filter(|l| l.len() == 2 && l.chars().all(|c| c.is_ascii_lowercase()))
            .and_then(|l| {
                self.tokenizer
                    .token_to_id(&format!("<|{l}|>"))
                    .map(|id| (id, l.to_string()))
            });
        let mut parts: Vec<String> = Vec::new();
        let mut segments: Vec<Segment> = Vec::new();
        let mut words: Vec<Word> = Vec::new();
        let mut lang_used = given.as_ref().map(|g| g.1.clone());
        let n_mels = self.config.num_mel_bins;
        let mut detected = false;
        let mut windows_skipped = 0usize;
        for w in 0..windows {
            let chunk = &pcm[w * m::N_SAMPLES..((w + 1) * m::N_SAMPLES).min(pcm.len())];
            // NNS-4: a window with no speech at all is not run through the encoder and decoder.
            if self.skip_silent_windows && window_is_silent(chunk) {
                windows_skipped += 1;
                continue;
            }
            let mel = audio::pcm_to_mel(&self.config, chunk, &self.filters);
            let frames = mel.len() / n_mels;
            let mel = Tensor::from_vec(mel, (1, n_mels, frames), &self.device).map_err(e2s)?;
            let take = frames.min(m::N_FRAMES);
            let mel = mel.narrow(2, 0, take).map_err(e2s)?;
            self.model.reset_kv_cache();
            let features = self.model.encoder.forward(&mel, true).map_err(e2s)?;
            // The language: given, else detected on the first window (multilingual models), else English.
            let lang_token = if !multilingual {
                None
            } else if let Some((id, _)) = &given {
                Some(*id)
            } else if !detected {
                // Detected on the first window that is run (the first window, unless it was skipped as silent).
                let (id, code) = self.detect_language(&features)?;
                lang_used = Some(code);
                detected = true;
                Some(id)
            } else {
                self.tokenizer.token_to_id(&format!(
                    "<|{}|>",
                    lang_used.clone().unwrap_or_else(|| "en".into())
                ))
            };
            let window_secs = (chunk.len() as f32 / 16_000.0).min(30.0);
            let (text, segs, text_ids) =
                self.decode_window(&features, lang_token, task, timestamps, window_secs)?;
            let offset = (w * 30) as f32;
            if let (true, Some(al)) = (want_words, &self.aligner) {
                let mut prompt = vec![self.sot];
                if let Some(l) = lang_token {
                    prompt.extend([l, self.transcribe]);
                }
                prompt.push(self.no_timestamps);
                let lang = lang_used.as_deref().unwrap_or("en");
                let found = al.words(
                    &self.tokenizer,
                    &features,
                    &prompt,
                    &text_ids,
                    self.eot,
                    lang,
                    window_secs,
                )?;
                words.extend(found.into_iter().map(|mut x| {
                    x.start += offset;
                    x.end += offset;
                    x
                }));
            }
            let t = text.trim();
            if !t.is_empty() {
                if !on_window(t) {
                    return Err("cancelled".into());
                }
                parts.push(t.to_string());
            }
            segments.extend(segs.into_iter().map(|s| Segment {
                start: s.start + offset,
                end: s.end + offset,
                text: s.text,
            }));
        }
        Ok(Transcription {
            text: parts.join(" "),
            segments,
            words,
            language: lang_used.unwrap_or_else(|| "en".into()),
            windows_skipped,
        })
    }

    /// The most likely language token after the start token.
    fn detect_language(&mut self, features: &Tensor) -> Result<(u32, String), String> {
        let t = Tensor::new(&[self.sot][..], &self.device)
            .map_err(e2s)?
            .unsqueeze(0)
            .map_err(e2s)?;
        let ys = self
            .model
            .decoder
            .forward(&t, features, true)
            .map_err(e2s)?;
        let logits = self
            .model
            .decoder
            .final_linear(&ys.i((..1, 0..1)).map_err(e2s)?)
            .map_err(e2s)?
            .i(0)
            .map_err(e2s)?
            .i(0)
            .map_err(e2s)?
            .to_vec1::<f32>()
            .map_err(e2s)?;
        self.model.reset_kv_cache();
        let best = self
            .languages
            .iter()
            .max_by(|a, b| {
                logits[a.0 as usize]
                    .partial_cmp(&logits[b.0 as usize])
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .cloned();
        best.ok_or_else(|| "no-language-tokens".to_string())
    }

    fn decode_window(
        &mut self,
        features: &Tensor,
        lang_token: Option<u32>,
        task: Task,
        timestamps: bool,
        window_secs: f32,
    ) -> Result<(String, Vec<Segment>, Vec<u32>), String> {
        self.model.reset_kv_cache();
        let mut tokens = vec![self.sot];
        if let (Some(l), true) = (lang_token, self.config.vocab_size > 51_000) {
            tokens.push(l);
            tokens.push(if task == Task::Translate {
                self.translate
            } else {
                self.transcribe
            });
        }
        if !timestamps {
            tokens.push(self.no_timestamps);
        }
        let prompt_len = tokens.len();
        let vocab = self.config.vocab_size;
        let ts_begin = self.no_timestamps + 1;
        // Allowed: ordinary text tokens (ids up to the end token), the end token, and, in timestamp mode, timestamp tokens.
        let mask: Vec<f32> = (0..vocab as u32)
            .map(|i| {
                let ok = (i <= self.eot && !self.config.suppress_tokens.contains(&i))
                    || (timestamps && i >= ts_begin);
                if ok {
                    0.0
                } else {
                    f32::NEG_INFINITY
                }
            })
            .collect();
        for i in 0..MAX_TOKENS_PER_WINDOW {
            let t = Tensor::new(tokens.as_slice(), &self.device)
                .map_err(e2s)?
                .unsqueeze(0)
                .map_err(e2s)?;
            let ys = self
                .model
                .decoder
                .forward(&t, features, i == 0)
                .map_err(e2s)?;
            let (_, seq, _) = ys.dims3().map_err(e2s)?;
            let mut lg = self
                .model
                .decoder
                .final_linear(&ys.i((..1, seq - 1..)).map_err(e2s)?)
                .map_err(e2s)?
                .i(0)
                .map_err(e2s)?
                .i(0)
                .map_err(e2s)?
                .to_vec1::<f32>()
                .map_err(e2s)?;
            for (l, m) in lg.iter_mut().zip(mask.iter()) {
                *l += *m;
            }
            if timestamps {
                apply_timestamp_rules(
                    &mut lg,
                    &tokens[prompt_len..],
                    ts_begin as usize,
                    self.eot as usize,
                );
            }
            let next = lg
                .iter()
                .enumerate()
                .fold((0usize, f32::NEG_INFINITY), |b, (j, v)| {
                    if *v > b.1 {
                        (j, *v)
                    } else {
                        b
                    }
                })
                .0 as u32;
            if next == self.eot {
                break;
            }
            tokens.push(next);
            // Degenerate loops: the same token eight times in a row ends the window.
            if tokens.len() > prompt_len + 8
                && tokens[tokens.len() - 8..].iter().all(|x| *x == next)
            {
                break;
            }
        }
        let seq = &tokens[prompt_len..];
        let text_ids: Vec<u32> = seq.iter().copied().filter(|t| *t < ts_begin).collect();
        let text = self
            .tokenizer
            .decode(&text_ids, true)
            .map_err(|_| "tokenizer-decode-failed".to_string())?;
        let mut segs = Vec::new();
        if timestamps {
            let (mut start, mut buf): (Option<f32>, Vec<u32>) = (None, Vec::new());
            let mut push = |this: &Self, st: f32, en: f32, ids: &[u32]| -> Result<(), String> {
                let tx = this
                    .tokenizer
                    .decode(ids, true)
                    .map_err(|_| "tokenizer-decode-failed".to_string())?;
                if !tx.trim().is_empty() {
                    segs.push(Segment {
                        start: st,
                        end: en.max(st),
                        text: tx.trim().to_string(),
                    });
                }
                Ok(())
            };
            for &tok in seq {
                if tok >= ts_begin {
                    let time = (tok - ts_begin) as f32 * 0.02;
                    match start {
                        None => start = Some(time),
                        Some(st) if buf.is_empty() => {
                            let _ = st;
                            start = Some(time);
                        }
                        Some(st) => {
                            push(self, st, time, &buf)?;
                            buf.clear();
                            start = None;
                        }
                    }
                } else {
                    buf.push(tok);
                }
            }
            if !buf.is_empty() {
                push(self, start.unwrap_or(0.0), window_secs, &buf)?;
            }
        }
        Ok((text, segs, text_ids))
    }
}

/// What to do with the audio.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Task {
    Transcribe,
    /// Translate the speech to English.
    Translate,
}

/// One timed piece of the transcript.
#[derive(Debug, Clone, PartialEq)]
pub struct Segment {
    pub start: f32,
    pub end: f32,
    pub text: String,
}

/// The result of one run.
#[derive(Debug, Clone)]
pub struct Transcription {
    pub text: String,
    pub segments: Vec<Segment>,
    /// Every word with its time; empty unless the run asked for it (DSV-50).
    pub words: Vec<Word>,
    pub language: String,
    /// Windows skipped as silent (NNS-4); 0 unless `skip_silent_windows` is on.
    pub windows_skipped: usize,
}

/// Loudest 30 ms frame (RMS, dBFS) a window may have and still be skipped as silent.
const SILENT_PEAK_DBFS: f32 = -40.0;

/// True when a window holds no speech (NNS-4). Deliberately cautious, two conditions must both hold:
/// every 30 ms frame is quieter than [`SILENT_PEAK_DBFS`] (so loud continuous speech, whose relative noise floor
/// could fool the detector, is always kept), and the voice-activity detector with a low start threshold (0.2)
/// and no minimum length finds no segment. A detector error keeps the window (fail safe: never drop audio).
fn window_is_silent(chunk: &[f32]) -> bool {
    // SECURITY: non-finite samples never count as silence (fail safe, CWE-754).
    if chunk.iter().any(|x| !x.is_finite()) {
        return false;
    }
    let peak = chunk
        .chunks(480)
        .map(|f| (f.iter().map(|x| x * x).sum::<f32>() / f.len().max(1) as f32).sqrt())
        .fold(0.0f32, f32::max);
    let peak_db = 20.0 * peak.max(1e-9).log10();
    if !(peak_db < SILENT_PEAK_DBFS) {
        return false;
    }
    let params = crate::speech_vad::VadParams {
        threshold: 0.2,
        prefix_padding_ms: 0,
        silence_duration_ms: 500,
        min_speech_ms: 0,
    };
    matches!(crate::speech_vad::detect(chunk, &params), Ok(r) if r.segments.is_empty())
}

/// Whisper's timestamp rules, applied to the logits of the next token: timestamps come in
/// pairs, never go backwards, the first one is within one second, and a timestamp wins when
/// the probability of all timestamps together beats the best text token.
fn apply_timestamp_rules(lg: &mut [f32], seq: &[u32], ts_begin: usize, eot: usize) {
    let n = seq.len();
    let last_ts = n >= 1 && seq[n - 1] as usize >= ts_begin;
    let pen_ts = n < 2 || seq[n - 2] as usize >= ts_begin;
    if last_ts {
        if pen_ts {
            lg[ts_begin..]
                .iter_mut()
                .for_each(|v| *v = f32::NEG_INFINITY);
        } else {
            lg[..eot].iter_mut().for_each(|v| *v = f32::NEG_INFINITY);
        }
    }
    if let Some(&last) = seq.iter().rev().find(|t| **t as usize >= ts_begin) {
        let from = if last_ts && !pen_ts {
            last as usize
        } else {
            last as usize + 1
        };
        let upto = from.min(lg.len());
        if upto > ts_begin {
            lg[ts_begin..upto]
                .iter_mut()
                .for_each(|v| *v = f32::NEG_INFINITY);
        }
    }
    if n == 0 {
        lg[..ts_begin]
            .iter_mut()
            .for_each(|v| *v = f32::NEG_INFINITY);
        let max_initial = (ts_begin + 50).min(lg.len());
        lg[max_initial..]
            .iter_mut()
            .for_each(|v| *v = f32::NEG_INFINITY);
    }
    // A timestamp wins when its total probability beats the best single text token.
    let mx = lg.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    if mx.is_finite() {
        let ts_sum: f32 = lg[ts_begin..].iter().map(|v| (v - mx).exp()).sum();
        let ts_lp = ts_sum.ln();
        let text_best = lg[..ts_begin]
            .iter()
            .copied()
            .fold(f32::NEG_INFINITY, f32::max)
            - mx;
        if ts_lp > text_best {
            lg[..ts_begin]
                .iter_mut()
                .for_each(|v| *v = f32::NEG_INFINITY);
        }
    }
}

fn e2s(e: candle_core::Error) -> String {
    format!(
        "inference-failed:{}",
        e.to_string().chars().take(80).collect::<String>()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RCR-12 measurement (run by hand: `NEXUS_RCR12_WHISPER_DIR=<whisper folder> NEXUS_RCR12_WAV=<clip.wav>
    /// cargo test --release -p nexus-runtime --lib rcr12_batched_whisper -- --ignored --nocapture`). A ring of
    /// concurrent transcriptions over one model would run N windows through the encoder and N decoder steps as one
    /// batch. This times N separate passes against one batch of N on the real model, checks the batch gives the same
    /// first-step logits, and prints the speed-up. RCR-12 is only built if the batch is clearly faster (owner rule
    /// 2026-12-06).
    #[test]
    #[ignore = "needs a Whisper folder and a WAV clip; a CPU timing, run by hand"]
    fn rcr12_batched_whisper() {
        let dir = std::env::var("NEXUS_RCR12_WHISPER_DIR").expect("set NEXUS_RCR12_WHISPER_DIR");
        let wav =
            std::fs::read(std::env::var("NEXUS_RCR12_WAV").expect("set NEXUS_RCR12_WAV")).unwrap();
        let n: usize = std::env::var("NEXUS_RCR12_N")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(4);
        let steps = 24usize;
        let mut asr = WhisperAsr::load(Path::new(&dir)).unwrap();
        let pcm = decode_wav_to_mono_16k(&wav).unwrap();
        let chunk = &pcm.samples[..pcm.samples.len().min(m::N_SAMPLES)];
        let n_mels = asr.config.num_mel_bins;
        let mel = audio::pcm_to_mel(&asr.config, chunk, &asr.filters);
        let frames = mel.len() / n_mels;
        let mel = Tensor::from_vec(mel, (1, n_mels, frames), &asr.device).unwrap();
        let mel = mel.narrow(2, 0, frames.min(m::N_FRAMES)).unwrap();
        let mel_n = Tensor::cat(&vec![&mel; n], 0).unwrap();
        let tokens: Vec<u32> = vec![asr.sot, asr.no_timestamps];
        let dev = asr.device.clone();
        // Encoder: N separate windows vs one batch of N.
        asr.model.encoder.forward(&mel, true).unwrap(); // warm-up
        let t0 = std::time::Instant::now();
        let mut feats = Vec::new();
        for _ in 0..n {
            feats.push(asr.model.encoder.forward(&mel, true).unwrap());
        }
        let enc_sep = t0.elapsed().as_secs_f64();
        let t1 = std::time::Instant::now();
        let feats_n = asr.model.encoder.forward(&mel_n, true).unwrap();
        let enc_batch = t1.elapsed().as_secs_f64();
        // Decoder: `steps` greedy-shaped steps (the sequence grows by one token each step), N sessions.
        let step = |asr: &mut WhisperAsr, f: &Tensor, b: usize, len: usize| -> Tensor {
            let ids: Vec<u32> = (0..len).map(|k| *tokens.get(k).unwrap_or(&440)).collect();
            let t = Tensor::new(ids.as_slice(), &dev)
                .unwrap()
                .unsqueeze(0)
                .unwrap();
            let t = Tensor::cat(&vec![&t; b], 0).unwrap();
            let ys = asr.model.decoder.forward(&t, f, len == 2).unwrap();
            let (_, seq, _) = ys.dims3().unwrap();
            asr.model
                .decoder
                .final_linear(&ys.i((.., seq - 1..)).unwrap())
                .unwrap()
        };
        let t2 = std::time::Instant::now();
        let mut first_sep = None;
        for f in &feats {
            asr.model.reset_kv_cache();
            for len in 2..2 + steps {
                let lg = step(&mut asr, f, 1, len);
                if first_sep.is_none() {
                    first_sep = Some(lg);
                }
            }
        }
        let dec_sep = t2.elapsed().as_secs_f64();
        let t3 = std::time::Instant::now();
        asr.model.reset_kv_cache();
        let mut first_batch = None;
        for len in 2..2 + steps {
            let lg = step(&mut asr, &feats_n, n, len);
            if first_batch.is_none() {
                first_batch = Some(lg);
            }
        }
        let dec_batch = t3.elapsed().as_secs_f64();
        let d = (first_batch.unwrap().i(0..1).unwrap() - first_sep.unwrap())
            .unwrap()
            .abs()
            .unwrap()
            .flatten_all()
            .unwrap()
            .max(0)
            .unwrap()
            .to_scalar::<f32>()
            .unwrap();
        println!(
            "{{\"n\":{n},\"steps\":{steps},\"enc_sep_s\":{enc_sep:.3},\"enc_batch_s\":{enc_batch:.3},\"enc_speedup\":{:.3},\"dec_sep_s\":{dec_sep:.3},\"dec_batch_s\":{dec_batch:.3},\"dec_speedup\":{:.3},\"first_logits_max_abs_diff\":{d:e}}}",
            enc_sep / enc_batch,
            dec_sep / dec_batch
        );
    }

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
        let pcm: Vec<u8> = [0i16, 16384, -16384, 32767]
            .iter()
            .flat_map(|s| s.to_le_bytes())
            .collect();
        let d = decode_wav_to_mono_16k(&wav(16000, 1, 16, 1, &pcm)).unwrap();
        assert_eq!(d.samples.len(), 4);
        assert!((d.samples[1] - 0.5).abs() < 1e-4 && (d.samples[2] + 0.5).abs() < 1e-4);
        // Stereo: left 0.5, right -0.5 averages to 0.
        let st: Vec<u8> = [16384i16, -16384]
            .iter()
            .flat_map(|s| s.to_le_bytes())
            .collect();
        let d = decode_wav_to_mono_16k(&wav(16000, 2, 16, 1, &st)).unwrap();
        assert_eq!(d.samples.len(), 1);
        assert!(d.samples[0].abs() < 1e-4);
    }

    #[test]
    fn resampling_changes_the_length_by_the_rate_ratio() {
        let pcm: Vec<u8> = (0..8000)
            .flat_map(|i| ((i % 100) as i16 * 100).to_le_bytes())
            .collect();
        let d = decode_wav_to_mono_16k(&wav(8000, 1, 16, 1, &pcm)).unwrap();
        assert_eq!(d.samples.len(), 16000);
        assert!((d.input_secs - 1.0).abs() < 1e-9);
    }

    #[test]
    fn hostile_wav_files_are_refused_by_name() {
        assert_eq!(
            decode_wav_to_mono_16k(b"RIFFxxxx").unwrap_err(),
            "wav-header-invalid"
        );
        assert_eq!(
            decode_wav_to_mono_16k(&wav(16000, 3, 16, 1, &[0; 12])).unwrap_err(),
            "wav-channels-unsupported"
        );
        assert_eq!(
            decode_wav_to_mono_16k(&wav(10, 1, 16, 1, &[0; 8])).unwrap_err(),
            "wav-sample-rate-unsupported"
        );
        assert_eq!(
            decode_wav_to_mono_16k(&wav(16000, 1, 12, 1, &[0; 8])).unwrap_err(),
            "wav-encoding-unsupported"
        );
        assert_eq!(
            decode_wav_to_mono_16k(&wav(16000, 1, 16, 1, &[])).unwrap_err(),
            "wav-no-samples"
        );
        // A chunk that claims to run past the end.
        let mut w = wav(16000, 1, 16, 1, &[0; 8]);
        w[40..44].copy_from_slice(&1_000_000u32.to_le_bytes());
        assert_eq!(
            decode_wav_to_mono_16k(&w).unwrap_err(),
            "wav-chunk-runs-past-end"
        );
        // Over the duration cap.
        let long = vec![0u8; 16000 * 2 * 601];
        assert_eq!(
            decode_wav_to_mono_16k(&wav(16000, 1, 16, 1, &long)).unwrap_err(),
            "audio-too-long"
        );
        // NaN float samples become silence, not NaN.
        let nan: Vec<u8> = f32::NAN.to_le_bytes().to_vec();
        assert_eq!(
            decode_wav_to_mono_16k(&wav(16000, 1, 32, 3, &nan))
                .unwrap()
                .samples,
            vec![0.0]
        );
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
    #[test]
    fn only_quiet_windows_without_speech_count_as_silent() {
        assert!(window_is_silent(&vec![0.0f32; 16_000 * 30]));
        // Faint hiss far below the peak limit: silent.
        let hiss: Vec<f32> = (0..16_000 * 30)
            .map(|i| ((i as u64 * 7919 % 101) as f32 / 101.0 - 0.5) * 1e-3)
            .collect();
        assert!(window_is_silent(&hiss));
        // A loud tone (any loud content) is always kept.
        let tone: Vec<f32> = (0..16_000 * 30)
            .map(|i| (i as f32 * 0.1).sin() * 0.3)
            .collect();
        assert!(!window_is_silent(&tone));
        // NaN input never counts as silent (the comparison fails closed).
        assert!(!window_is_silent(&[f32::NAN; 4800]));
    }
}
