// =============================================================================
// File: crates/nexus-runtime/src/speech_vad.rs
// Purpose: A real voice-activity detector (VAD), the `voice-activity-detection`
//          task of the speech contract (`UNX-RUN-06`). It finds where people
//          speak in a recording, so transcription and the realtime turn logic
//          (`realtime.rs`, the `server_vad` settings) have a measured backend
//          instead of a declared one.
// Inputs:  A WAV file (untrusted bytes from `POST /v1/nexus/audio/vad`),
//          decoded by the bounded decoder `speech_asr_candle::decode_wav_to_mono_16k`,
//          and the `server_vad` settings (threshold, prefix padding, silence
//          duration) plus a minimum speech length.
// Outputs: Speech segments (start/end in ms, mean probability), the speech
//          share, the measured noise floor and the run time. No audio is kept.
// How it works: 30 ms frames every 10 ms. Each frame gives two features over
//          the speech band (250 to 3800 Hz, from a 512-point FFT of the Hann
//          windowed frame): band energy in dB above the recording's noise floor
//          (the 10th percentile of frame energies) and spectral flatness
//          (voiced speech is harmonic, so its spectrum is far from flat; white
//          noise is flat). A logistic score of the two is the speech
//          probability; a two-threshold state machine with the silence
//          duration as hangover and the prefix padding turns probabilities
//          into segments, and segments shorter than the minimum are dropped.
//          This is a signal-processing detector, not a trained model: it is
//          documented and measured as such (feature page section 9).
// Trust boundary: the WAV bytes and the query numbers come from a client.
// Security controls:
//   - CWE-20: every setting is range-checked and refused by name.
//   - CWE-400: the input is capped by the route (`MAX_AUDIO_UPLOAD_BYTES`) and
//     by the decoder; at most `MAX_SECONDS` of audio is analysed; at most
//     `MAX_SEGMENTS` segments are returned; the work is linear in the length.
//   - CWE-190: sample and frame indices are `usize` derived from the bounded
//     length; no arithmetic on client numbers reaches an index.
//   - CWE-200 / UNX-SR-22: no audio, transcript or sample is stored or logged.
// Dependencies: none beyond `std` and the crate's own bounded WAV decoder.
// =============================================================================

use serde::Serialize;

/// The sample rate the detector works at (the decoder resamples to it).
pub const SAMPLE_RATE: usize = 16_000;
/// Analysis frame (30 ms) and hop (10 ms), in samples.
const FRAME: usize = 480;
const HOP: usize = 160;
const FFT: usize = 512;
/// Longest recording analysed in one call (one hour).
pub const MAX_SECONDS: usize = 3600;
/// Most segments one answer lists.
pub const MAX_SEGMENTS: usize = 10_000;
/// Frames quieter than this (dBFS in the speech band) are never speech.
const ABS_FLOOR_DB: f32 = -62.0;

/// Validated detector settings (the realtime `server_vad` vocabulary).
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct VadParams {
    /// Speech-start probability (0.05..=0.95, default 0.5).
    pub threshold: f32,
    /// Padding added before each detected start (0..=2000 ms, default 300).
    pub prefix_padding_ms: u32,
    /// Silence that ends a segment (50..=5000 ms, default 500).
    pub silence_duration_ms: u32,
    /// Shorter segments are dropped (0..=5000 ms, default 120).
    pub min_speech_ms: u32,
}

impl Default for VadParams {
    fn default() -> Self {
        Self {
            threshold: 0.5,
            prefix_padding_ms: 300,
            silence_duration_ms: 500,
            min_speech_ms: 120,
        }
    }
}

impl VadParams {
    /// Range checks (`CWE-20`); the error names the setting.
    pub fn validate(&self) -> Result<(), &'static str> {
        if !(0.05..=0.95).contains(&self.threshold) || !self.threshold.is_finite() {
            return Err("threshold-out-of-range");
        }
        if self.prefix_padding_ms > 2000 {
            return Err("prefix-padding-out-of-range");
        }
        if !(50..=5000).contains(&self.silence_duration_ms) {
            return Err("silence-duration-out-of-range");
        }
        if self.min_speech_ms > 5000 {
            return Err("min-speech-out-of-range");
        }
        Ok(())
    }
}

/// One stretch of speech.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VadSegment {
    pub start_ms: u64,
    pub end_ms: u64,
    /// Mean speech probability of the frames inside.
    pub mean_probability: f32,
}

/// The detector's answer.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VadReport {
    pub segments: Vec<VadSegment>,
    pub duration_ms: u64,
    /// Share of the recording inside segments (0..=1).
    pub speech_ratio: f32,
    /// The measured noise floor of the speech band (dBFS).
    pub noise_floor_db: f32,
    pub frames: usize,
    /// True when the recording was longer than `MAX_SECONDS` and cut.
    pub truncated: bool,
}

/// In-place iterative radix-2 FFT (`re`, `im` of length `FFT`).
fn fft(re: &mut [f32], im: &mut [f32]) {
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
        let ang = -2.0 * std::f32::consts::PI / len as f32;
        let (wr, wi) = (ang.cos(), ang.sin());
        for start in (0..n).step_by(len) {
            let (mut cr, mut ci) = (1.0f32, 0.0f32);
            for k in 0..len / 2 {
                let a = start + k;
                let b = a + len / 2;
                let tr = re[b] * cr - im[b] * ci;
                let ti = re[b] * ci + im[b] * cr;
                re[b] = re[a] - tr;
                im[b] = im[a] - ti;
                re[a] += tr;
                im[a] += ti;
                let ncr = cr * wr - ci * wi;
                ci = cr * wi + ci * wr;
                cr = ncr;
            }
        }
        len <<= 1;
    }
}

/// Per-frame features: (band energy dBFS, spectral flatness 0..1).
fn frame_features(samples: &[f32]) -> Vec<(f32, f32)> {
    if samples.len() < FRAME {
        return Vec::new();
    }
    let window: Vec<f32> = (0..FRAME)
        .map(|i| 0.5 - 0.5 * (2.0 * std::f32::consts::PI * i as f32 / (FRAME as f32 - 1.0)).cos())
        .collect();
    let lo = 250 * FFT / SAMPLE_RATE; // bin 8
    let hi = 3800 * FFT / SAMPLE_RATE; // bin 121
    let n_frames = (samples.len() - FRAME) / HOP + 1;
    let mut out = Vec::with_capacity(n_frames);
    let mut re = vec![0f32; FFT];
    let mut im = vec![0f32; FFT];
    for f in 0..n_frames {
        let s = &samples[f * HOP..f * HOP + FRAME];
        for i in 0..FFT {
            re[i] = if i < FRAME { s[i] * window[i] } else { 0.0 };
            im[i] = 0.0;
        }
        fft(&mut re, &mut im);
        let mut sum = 0f64;
        let mut log_sum = 0f64;
        for k in lo..=hi {
            let p = (re[k] * re[k] + im[k] * im[k]) as f64 + 1e-12;
            sum += p;
            log_sum += p.ln();
        }
        let bins = (hi - lo + 1) as f64;
        let mean = sum / bins;
        let flat = ((log_sum / bins).exp() / mean).clamp(0.0, 1.0) as f32;
        // Normalise so a full-scale sine in the band is about 0 dBFS.
        let energy_db = (10.0 * (sum / (FRAME as f64 * FRAME as f64 / 8.0)).log10()) as f32;
        out.push((energy_db, flat));
    }
    out
}

fn sigmoid(x: f32) -> f32 {
    1.0 / (1.0 + (-x).exp())
}

/// Runs the detector on mono 16 kHz samples.
pub fn detect(samples: &[f32], params: &VadParams) -> Result<VadReport, &'static str> {
    params.validate()?;
    let truncated = samples.len() > MAX_SECONDS * SAMPLE_RATE;
    let samples = &samples[..samples.len().min(MAX_SECONDS * SAMPLE_RATE)];
    let duration_ms = (samples.len() as u64 * 1000) / SAMPLE_RATE as u64;
    let feats = frame_features(samples);
    if feats.is_empty() {
        return Ok(VadReport {
            segments: Vec::new(),
            duration_ms,
            speech_ratio: 0.0,
            noise_floor_db: ABS_FLOOR_DB,
            frames: 0,
            truncated,
        });
    }
    // Noise floor: the 10th percentile of frame energies (most recordings have
    // at least 10 % pauses); never below the absolute floor.
    let mut energies: Vec<f32> = feats.iter().map(|f| f.0).collect();
    energies.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let noise = energies[energies.len() / 10].max(ABS_FLOOR_DB - 10.0);
    // Speech probability per frame: energy above the floor and a non-flat spectrum.
    let probs: Vec<f32> = feats
        .iter()
        .map(|&(e, flat)| {
            if e < ABS_FLOOR_DB {
                return 0.0;
            }
            let snr = e - noise;
            sigmoid((snr - 9.0) / 2.5 + (0.35 - flat) * 6.0)
        })
        .collect();
    // Smooth over 5 frames (50 ms) so a single click does not start a segment.
    let smooth: Vec<f32> = (0..probs.len())
        .map(|i| {
            let a = i.saturating_sub(2);
            let b = (i + 3).min(probs.len());
            probs[a..b].iter().sum::<f32>() / (b - a) as f32
        })
        .collect();
    let hop_ms = (HOP * 1000 / SAMPLE_RATE) as u64; // 10
    let frame_ms = (FRAME * 1000 / SAMPLE_RATE) as u64; // 30
    let off = (params.threshold - 0.15).max(0.02);
    let hang_frames = (params.silence_duration_ms as u64 / hop_ms).max(1) as usize;
    let mut segs: Vec<(usize, usize)> = Vec::new();
    let mut start: Option<usize> = None;
    let mut last_speech = 0usize;
    for (i, &p) in smooth.iter().enumerate() {
        match start {
            None if p >= params.threshold => {
                start = Some(i);
                last_speech = i;
            }
            Some(_) if p >= off => last_speech = i,
            Some(s) if i - last_speech > hang_frames => {
                segs.push((s, last_speech));
                start = None;
            }
            _ => {}
        }
    }
    if let Some(s) = start {
        segs.push((s, last_speech));
    }
    let mut segments = Vec::new();
    let mut speech_ms = 0u64;
    let mut prev_end = 0u64;
    for (s, e) in segs {
        let raw_start = s as u64 * hop_ms;
        let end_ms = (e as u64 * hop_ms + frame_ms).min(duration_ms);
        if end_ms.saturating_sub(raw_start) < params.min_speech_ms as u64 {
            continue;
        }
        // The prefix padding never reaches back into the previous segment.
        let start_ms = raw_start
            .saturating_sub(params.prefix_padding_ms as u64)
            .max(prev_end);
        let mean = probs[s..=e].iter().sum::<f32>() / (e - s + 1) as f32;
        speech_ms += end_ms - start_ms;
        prev_end = end_ms;
        segments.push(VadSegment {
            start_ms,
            end_ms,
            mean_probability: (mean * 1000.0).round() / 1000.0,
        });
        if segments.len() >= MAX_SEGMENTS {
            break;
        }
    }
    Ok(VadReport {
        speech_ratio: if duration_ms > 0 {
            ((speech_ms as f32 / duration_ms as f32) * 1000.0).round() / 1000.0
        } else {
            0.0
        },
        segments,
        duration_ms,
        noise_floor_db: (noise * 10.0).round() / 10.0,
        frames: feats.len(),
        truncated,
    })
}

/// Decodes a WAV (bounded decoder) and runs the detector.
pub fn detect_wav(bytes: &[u8], params: &VadParams) -> Result<VadReport, &'static str> {
    params.validate()?;
    let pcm = crate::speech_asr_candle::decode_wav_to_mono_16k(bytes)?;
    detect(&pcm.samples, params)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A deterministic noise source (xorshift), roughly uniform in -1..1.
    fn noise(n: usize, amp: f32, seed: u64) -> Vec<f32> {
        let mut x = seed | 1;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                ((x >> 11) as f32 / (1u64 << 53) as f32 * 2.0 - 1.0) * amp
            })
            .collect()
    }

    /// A voiced, speech-like tone: harmonics of 140 Hz, amplitude-modulated at 4 Hz.
    fn voiced(n: usize, amp: f32) -> Vec<f32> {
        (0..n)
            .map(|i| {
                let t = i as f32 / SAMPLE_RATE as f32;
                let env = 0.6 + 0.4 * (2.0 * std::f32::consts::PI * 4.0 * t).sin();
                let mut v = 0.0;
                for h in 1..=12 {
                    v += (2.0 * std::f32::consts::PI * 140.0 * h as f32 * t).sin() / h as f32;
                }
                v * amp * env
            })
            .collect()
    }

    #[test]
    fn the_fft_matches_a_known_sine() {
        let mut re: Vec<f32> = (0..FFT)
            .map(|i| (2.0 * std::f32::consts::PI * 16.0 * i as f32 / FFT as f32).cos())
            .collect();
        let mut im = vec![0f32; FFT];
        fft(&mut re, &mut im);
        let peak = (0..FFT / 2)
            .max_by(|&a, &b| {
                (re[a].hypot(im[a]))
                    .partial_cmp(&re[b].hypot(im[b]))
                    .unwrap()
            })
            .unwrap();
        assert_eq!(peak, 16);
        assert!((re[16].hypot(im[16]) - FFT as f32 / 2.0).abs() < 0.5);
    }

    #[test]
    fn voiced_sound_between_noise_is_found_and_noise_alone_is_not() {
        let sr = SAMPLE_RATE;
        let mut s = noise(sr, 0.003, 1);
        let mut v = voiced(sr * 2, 0.2);
        for (a, b) in v.iter_mut().zip(noise(sr * 2, 0.003, 2)) {
            *a += b;
        }
        s.extend(v);
        s.extend(noise(sr * 2, 0.003, 3));
        let r = detect(&s, &VadParams::default()).unwrap();
        assert_eq!(r.segments.len(), 1, "{r:?}");
        let seg = &r.segments[0];
        // Starts near 1000 ms (minus the 300 ms padding), ends near 3000 ms.
        assert!((650..=1050).contains(&seg.start_ms), "{seg:?}");
        assert!((2950..=3150).contains(&seg.end_ms), "{seg:?}");
        // Noise only: nothing.
        let n = noise(sr * 5, 0.05, 9);
        assert!(detect(&n, &VadParams::default())
            .unwrap()
            .segments
            .is_empty());
        // Digital silence: nothing.
        assert!(detect(&vec![0.0; sr * 3], &VadParams::default())
            .unwrap()
            .segments
            .is_empty());
    }

    #[test]
    fn settings_are_range_checked() {
        let bad = [
            VadParams {
                threshold: 0.0,
                ..Default::default()
            },
            VadParams {
                threshold: f32::NAN,
                ..Default::default()
            },
            VadParams {
                silence_duration_ms: 10,
                ..Default::default()
            },
            VadParams {
                prefix_padding_ms: 9000,
                ..Default::default()
            },
            VadParams {
                min_speech_ms: 9000,
                ..Default::default()
            },
        ];
        for p in bad {
            assert!(detect(&[0.0; 16000], &p).is_err(), "{p:?}");
        }
        assert!(detect(&[], &VadParams::default())
            .unwrap()
            .segments
            .is_empty());
    }
}
