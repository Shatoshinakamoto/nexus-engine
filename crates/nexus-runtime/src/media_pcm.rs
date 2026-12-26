// =============================================================================
// File: crates/nexus-runtime/src/media_pcm.rs
// @security NIST SP 800-53 SI-10 / SC-5, CWE-20 / CWE-125 / CWE-190 / CWE-400 (detail below)
// Purpose: The sound type of the media tools (DSV-51, DSV-54, DSV-55, DSV-56): decodes a WAV (or FLAC, MP3, Ogg
//          Vorbis, MP4 AAC through `audio_decode`) while keeping its own sample rate and both channels, and writes a
//          16-bit WAV back. The Whisper path (`speech_asr_candle::decode_wav_to_mono_16k`) turns everything into 16 kHz
//          mono, which is right for a speech model and wrong for a file a person wants to keep.
// Inputs:  Untrusted file bytes, already size-capped by the caller.
// Outputs: `Pcm` (interleaved `f32`, rate, channels) and WAV bytes.
// Trust boundary: the bytes come from a client; every length and offset in them is checked before use.
// Security controls:
//   - CWE-125 / CWE-190: chunk offsets use checked arithmetic and may not run past the buffer.
//   - CWE-400: at most `MAX_AUDIO_SECS` of sound, one or two channels, 8 to 192 kHz.
//   - CWE-209: refusals are fixed strings, never a path or a piece of the file.
// Dependencies: std and `audio_decode` (symphonia, already pinned).
// =============================================================================

use crate::speech_asr_candle::MAX_AUDIO_SECS;

/// Decoded sound that keeps what the file had.
#[derive(Debug, Clone, PartialEq)]
pub struct Pcm {
    /// Interleaved samples in `-1.0..=1.0`; the length is a multiple of `channels`.
    pub samples: Vec<f32>,
    pub rate: u32,
    /// 1 or 2.
    pub channels: usize,
}

impl Pcm {
    /// Number of sample frames (one sample of every channel).
    pub fn frames(&self) -> usize {
        self.samples.len() / self.channels.max(1)
    }

    /// Length in seconds.
    pub fn secs(&self) -> f64 {
        self.frames() as f64 / self.rate.max(1) as f64
    }

    /// The frame nearest to a time in milliseconds, never past the end.
    pub fn frame_at_ms(&self, ms: u64) -> usize {
        ((ms as u128 * self.rate as u128 / 1000) as usize).min(self.frames())
    }

    /// One channel made of all channels, for analysis.
    pub fn mono(&self) -> Vec<f32> {
        if self.channels == 1 {
            return self.samples.clone();
        }
        self.samples
            .chunks_exact(self.channels)
            .map(|f| f.iter().sum::<f32>() / self.channels as f32)
            .collect()
    }

    /// Mono at 16 kHz, the shape the speech tools take. A windowed-sinc filter removes what 16 kHz cannot hold.
    pub fn mono_16k(&self) -> Vec<f32> {
        resample(&self.mono(), self.rate, 16_000)
    }

    /// The same sound at another rate (each channel on its own).
    pub fn at_rate(&self, rate: u32) -> Pcm {
        if rate == self.rate {
            return self.clone();
        }
        let parts: Vec<Vec<f32>> = (0..self.channels)
            .map(|c| {
                let one: Vec<f32> = self
                    .samples
                    .iter()
                    .skip(c)
                    .step_by(self.channels)
                    .copied()
                    .collect();
                resample(&one, self.rate, rate)
            })
            .collect();
        let n = parts.iter().map(Vec::len).min().unwrap_or(0);
        let mut samples = Vec::with_capacity(n * self.channels);
        for i in 0..n {
            for p in &parts {
                samples.push(p[i]);
            }
        }
        Pcm {
            samples,
            rate,
            channels: self.channels,
        }
    }

    /// The same sound with `channels` channels (1 mixes down, 2 doubles a single one).
    pub fn with_channels(&self, channels: usize) -> Pcm {
        if channels == self.channels {
            return self.clone();
        }
        let mono = self.mono();
        let samples = if channels == 1 {
            mono
        } else {
            mono.iter().flat_map(|v| [*v, *v]).collect()
        };
        Pcm {
            samples,
            rate: self.rate,
            channels: channels.clamp(1, 2),
        }
    }
}

fn le16(b: &[u8], p: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(p..p + 2)?.try_into().ok()?))
}

fn le32(b: &[u8], p: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(p..p + 4)?.try_into().ok()?))
}

/// Decodes any sound file the runtime reads, keeping rate and channels of a WAV. The compressed formats come back as
/// one channel, because `audio_decode` mixes them down.
///
/// # Errors
/// A fixed reason such as `unknown-audio-format`, `wav-truncated` or `audio-too-long`.
pub fn decode(bytes: &[u8]) -> Result<Pcm, &'static str> {
    let container = crate::speech::sniff_audio(bytes).map_err(|_| "unknown-audio-format")?;
    if container == "wav" {
        return decode_wav(bytes);
    }
    decode_wav(&crate::audio_decode::decode_to_wav(
        bytes.to_vec(),
        container,
    )?)
}

/// Decodes a WAV (PCM 8, 16, 24, 32 bit or 32-bit float; one or two channels).
///
/// # Security
/// Every offset is checked against the buffer and the length is capped before the sample buffer is made.
pub fn decode_wav(b: &[u8]) -> Result<Pcm, &'static str> {
    if b.len() < 44 || &b[0..4] != b"RIFF" || &b[8..12] != b"WAVE" {
        return Err("wav-header-invalid");
    }
    let mut fmt: Option<(u16, usize, u32, usize)> = None;
    let mut data: Option<(usize, usize)> = None;
    let mut pos = 12usize;
    while pos + 8 <= b.len() && data.is_none() {
        let id = &b[pos..pos + 4];
        let len = le32(b, pos + 4).ok_or("wav-truncated")? as usize;
        let body = pos + 8;
        // A streamed WAV writes 0 or 0xFFFFFFFF as the data length: then the data runs to the end of the file.
        let end = if id == b"data" && (len == 0 || len == u32::MAX as usize) {
            b.len()
        } else {
            body.checked_add(len).ok_or("wav-chunk-length-invalid")?
        };
        // SECURITY: a chunk may not run past the file (CWE-125).
        if end > b.len() {
            return Err("wav-chunk-runs-past-end");
        }
        if id == b"fmt " {
            if len < 16 {
                return Err("wav-fmt-invalid");
            }
            let mut tag = le16(b, body).ok_or("wav-truncated")?;
            if tag == 0xFFFE && len >= 26 {
                tag = le16(b, body + 24).ok_or("wav-truncated")?;
            }
            fmt = Some((
                tag,
                le16(b, body + 2).ok_or("wav-truncated")? as usize,
                le32(b, body + 4).ok_or("wav-truncated")?,
                le16(b, body + 14).ok_or("wav-truncated")? as usize,
            ));
        } else if id == b"data" {
            data = Some((body, end));
        }
        pos = end + (len % 2);
    }
    let (tag, channels, rate, bits) = fmt.ok_or("wav-fmt-missing")?;
    let (start, end) = data.ok_or("wav-data-missing")?;
    if !(1..=2).contains(&channels) {
        return Err("wav-channels-unsupported");
    }
    if !(8_000..=192_000).contains(&rate) {
        return Err("wav-sample-rate-unsupported");
    }
    if !matches!((tag, bits), (1, 8 | 16 | 24 | 32) | (3, 32)) {
        return Err("wav-encoding-unsupported");
    }
    let width = bits / 8;
    let frames = (end - start) / (width * channels);
    if frames == 0 {
        return Err("wav-no-samples");
    }
    // SECURITY: the length cap comes before the allocation (CWE-400).
    if frames as f64 / rate as f64 > MAX_AUDIO_SECS {
        return Err("audio-too-long");
    }
    let samples = b[start..start + frames * width * channels]
        .chunks_exact(width)
        .map(|s| {
            let v = match (tag, width) {
                (1, 1) => (s[0] as f32 - 128.0) / 128.0,
                (1, 2) => i16::from_le_bytes([s[0], s[1]]) as f32 / 32_768.0,
                (1, 3) => (i32::from_le_bytes([0, s[0], s[1], s[2]]) >> 8) as f32 / 8_388_608.0,
                (1, 4) => i32::from_le_bytes([s[0], s[1], s[2], s[3]]) as f32 / 2_147_483_648.0,
                _ => f32::from_le_bytes([s[0], s[1], s[2], s[3]]),
            };
            // A float file can hold NaN or infinity; neither may reach a filter (CWE-20).
            if v.is_finite() {
                v.clamp(-1.0, 1.0)
            } else {
                0.0
            }
        })
        .collect();
    Ok(Pcm {
        samples,
        rate,
        channels,
    })
}

/// Writes a canonical 16-bit WAV.
pub fn encode_wav(p: &Pcm) -> Vec<u8> {
    let data = p.samples.len() * 2;
    let align = (p.channels * 2) as u16;
    let mut out = Vec::with_capacity(44 + data);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(36 + data as u32).to_le_bytes());
    out.extend_from_slice(b"WAVEfmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&(p.channels as u16).to_le_bytes());
    out.extend_from_slice(&p.rate.to_le_bytes());
    out.extend_from_slice(&(p.rate * align as u32).to_le_bytes());
    out.extend_from_slice(&align.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&(data as u32).to_le_bytes());
    for s in &p.samples {
        // 32,768 both ways, so 16-bit sound that nothing changed comes back bit for bit.
        let v = (s * 32_768.0).round().clamp(-32_768.0, 32_767.0) as i16;
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

/// Changes the sample rate with a Hann-windowed sinc filter (32 zero crossings). Going down, the filter closes at the
/// new half rate, so nothing folds back into the sound.
pub fn resample(x: &[f32], from: u32, to: u32) -> Vec<f32> {
    if from == to || x.is_empty() {
        return x.to_vec();
    }
    let ratio = to as f64 / from as f64;
    let cut = ratio.min(1.0);
    let half = 32.0 / cut;
    let n = (x.len() as f64 * ratio).floor() as usize;
    // The filter only depends on the place between two input samples, and those places repeat: `to / gcd` of them.
    let gcd = {
        let (mut a, mut b) = (from, to);
        while b != 0 {
            (a, b) = (b, a % b);
        }
        a
    };
    let (up, down) = ((to / gcd) as usize, (from / gcd) as usize);
    let reach = half.ceil() as isize;
    let taps: Vec<Vec<f32>> = (0..up)
        .map(|ph| {
            let frac = ph as f64 / up as f64;
            let mut t: Vec<f64> = (-reach..=reach)
                .map(|k| {
                    let d = k as f64 - frac;
                    if d.abs() >= half {
                        return 0.0;
                    }
                    let s = d * cut * std::f64::consts::PI;
                    let sinc = if s.abs() < 1e-9 { 1.0 } else { s.sin() / s };
                    sinc * (0.5 + 0.5 * (std::f64::consts::PI * d / half).cos())
                })
                .collect();
            // Each phase sums to one, so a steady level stays the same level.
            let sum: f64 = t.iter().sum();
            t.iter_mut().for_each(|v| *v /= sum);
            t.into_iter().map(|v| v as f32).collect()
        })
        .collect();
    (0..n)
        .map(|i| {
            let at = i * down;
            let (base, ph) = ((at / up) as isize, at % up);
            taps[ph]
                .iter()
                .enumerate()
                .map(|(j, w)| {
                    let k = base - reach + j as isize;
                    x.get(k as usize).filter(|_| k >= 0).unwrap_or(&0.0) * w
                })
                .sum()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tone(rate: u32, hz: f64, secs: f64) -> Vec<f32> {
        (0..(rate as f64 * secs) as usize)
            .map(|i| (0.5 * (std::f64::consts::TAU * hz * i as f64 / rate as f64).sin()) as f32)
            .collect()
    }

    fn rms(x: &[f32]) -> f32 {
        (x.iter().map(|v| v * v).sum::<f32>() / x.len().max(1) as f32).sqrt()
    }

    #[test]
    fn stereo_and_rate_survive_and_16_bit_samples_come_back_exactly() {
        let samples: Vec<f32> = (0..2_000)
            .map(|i| ((i * 37 % 65_536) as f32 - 32_768.0) / 32_768.0)
            .collect();
        let p = Pcm {
            samples,
            rate: 44_100,
            channels: 2,
        };
        let back = decode(&encode_wav(&p)).unwrap();
        assert_eq!((back.rate, back.channels), (44_100, 2));
        assert_eq!(back, p);
        assert_eq!(back.frames(), 1_000);
    }

    #[test]
    fn hostile_files_are_refused_by_name_and_never_panic() {
        let good = encode_wav(&Pcm {
            samples: vec![0.1; 100],
            rate: 16_000,
            channels: 1,
        });
        assert_eq!(decode_wav(&good[..20]), Err("wav-header-invalid"));
        for cut in 0..good.len() {
            let _ = decode_wav(&good[..cut]);
        }
        for at in 0..44 {
            for v in [0u8, 1, 0x7F, 0xFF] {
                let mut bad = good.clone();
                bad[at] = v;
                let _ = decode(&bad);
            }
        }
        let mut six = good.clone();
        six[22] = 6;
        assert_eq!(decode_wav(&six), Err("wav-channels-unsupported"));
        let mut long = good;
        long[24..28].copy_from_slice(&8_000u32.to_le_bytes());
        long.resize(44 + 2 * 8_000 * 601, 0);
        long[40..44].copy_from_slice(&(2 * 8_000 * 601u32).to_le_bytes());
        assert_eq!(decode_wav(&long), Err("audio-too-long"));
    }

    #[test]
    fn a_new_rate_keeps_the_level_and_does_not_fold_high_tones_back() {
        let low = tone(48_000, 1_000.0, 0.5);
        let out = resample(&low, 48_000, 16_000);
        assert_eq!(out.len(), 8_000);
        assert!((rms(&out[500..7_500]) - rms(&low)).abs() < 0.005);
        // 11 kHz does not exist at 16 kHz: it has to vanish, not to come back as 5 kHz.
        let high = resample(&tone(48_000, 11_000.0, 0.5), 48_000, 16_000);
        assert!(rms(&high[500..7_500]) < 0.002, "{}", rms(&high[500..7_500]));
        let up = resample(&out, 16_000, 44_100);
        assert!((rms(&up[2_000..20_000]) - rms(&low)).abs() < 0.005);
    }
}
