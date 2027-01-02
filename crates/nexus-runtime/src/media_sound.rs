// =============================================================================
// File: crates/nexus-runtime/src/media_sound.rs
// @security NIST SP 800-53 SC-5 / SI-10, CWE-20 / CWE-369 / CWE-400 (detail below)
// Purpose: Sound tools that need no model (DSV-55 "clean sound", DSV-54 fitting speech into a time, DSV-56 mixing):
//          `clean` lowers steady background noise, `level` brings a recording to a chosen loudness without clipping,
//          `stretch` changes the length of speech without changing its pitch, `mix` lays one sound over another.
// Method:  `clean` is the log-spectral amplitude estimator with the decision-directed signal-to-noise estimate
//          (Ephraim and Malah, 1984 and 1985); the noise is measured in the quietest tenth of the frames around each
//          moment, so nobody has to mark a noise sample. `level` measures loudness as ITU-R BS.1770-4 does (K weighting,
//          400 ms blocks, both gates). `stretch` is WSOLA (Verhelst and Hemmes, 1993). Written from the papers and the
//          standard; no code was taken.
// Inputs:  decoded sound (`media_pcm::Pcm`, already bounded) and settings from a client (UNTRUSTED).
// Outputs: new sound and measured numbers. The numbers are measurements of the two files, not a quality score.
// Security controls:
//   - CWE-20: every setting is range-checked, and a value that is not a finite number is refused.
//   - CWE-369: divisions by measured powers have a floor.
//   - CWE-400 / NIST SC-5: work grows linearly with the length, which `media_pcm` caps at ten minutes.
// Dependencies: std and the in-tree FFT (`audio_gemma3n::fft`).
// =============================================================================

use crate::audio_gemma3n::fft;
use crate::media_pcm::Pcm;
use serde::Serialize;

/// Range of `clean`'s strength: how far noise is lowered, in dB.
pub const REDUCTION_DB: std::ops::RangeInclusive<f64> = 3.0..=40.0;
/// Range of `level`'s target, in LUFS.
pub const TARGET_LUFS: std::ops::RangeInclusive<f64> = -36.0..=-9.0;
/// Range of `stretch`'s factor (new length divided by old length).
pub const STRETCH: std::ops::RangeInclusive<f64> = 0.5..=2.0;
/// Highest sample after `level`, in dBFS.
const CEILING_DB: f64 = -1.0;

/// What `clean` measured.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CleanReport {
    /// Level of the quietest tenth of the recording before and after, in dBFS.
    pub quiet_before_db: f64,
    pub quiet_after_db: f64,
}

/// What `level` measured.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LevelReport {
    /// Loudness before and after in LUFS; `None` for a recording that is silent for the standard's gate.
    pub before_lufs: Option<f64>,
    pub after_lufs: Option<f64>,
    pub gain_db: f64,
    /// True when single peaks were held down to stay under -1 dBFS.
    pub limited: bool,
}

fn db(power: f64) -> f64 {
    10.0 * power.max(1e-12).log10()
}

/// The exponential integral E1, needed by the log-spectral estimator (series below 1, continued fraction above).
fn e1(x: f64) -> f64 {
    let x = x.max(1e-10);
    if x < 1.0 {
        let (mut sum, mut term) = (0.0, 1.0);
        for k in 1..=18 {
            term *= -x / k as f64;
            sum -= term / k as f64;
        }
        -std::f64::consts::EULER_GAMMA - x.ln() + sum
    } else {
        let mut f = 0.0;
        for k in (1..=30).rev() {
            f = k as f64 / (1.0 + k as f64 / (x + f));
        }
        (-x).exp() / (x + f)
    }
}

/// Mean power of the quietest tenth of the 20 ms pieces that are not digital silence.
fn quiet_power(x: &[f32], rate: u32) -> f64 {
    let n = (rate as usize / 50).max(1);
    let mut p: Vec<f64> = x
        .chunks(n)
        .map(|c| c.iter().map(|v| (*v as f64).powi(2)).sum::<f64>() / c.len() as f64)
        .filter(|p| *p > 1e-11)
        .collect();
    p.sort_by(f64::total_cmp);
    let take = (p.len() / 10).max(1).min(p.len());
    if take == 0 {
        return 0.0;
    }
    p[..take].iter().sum::<f64>() / take as f64
}

/// Lowers steady background noise by up to `reduction_db`.
///
/// # Errors
/// `reduction-out-of-range:3..=40`.
pub fn clean(p: &Pcm, reduction_db: f64) -> Result<(Pcm, CleanReport), String> {
    if !reduction_db.is_finite() || !REDUCTION_DB.contains(&reduction_db) {
        return Err("reduction-out-of-range:3..=40".into());
    }
    let floor = 10f64.powf(-reduction_db / 20.0);
    let parts: Vec<Vec<f32>> = (0..p.channels)
        .map(|c| {
            let one: Vec<f32> = p
                .samples
                .iter()
                .skip(c)
                .step_by(p.channels)
                .copied()
                .collect();
            clean_one(&one, p.rate, floor)
        })
        .collect();
    let mut samples = Vec::with_capacity(p.samples.len());
    for i in 0..p.frames() {
        for part in &parts {
            samples.push(part[i]);
        }
    }
    let out = Pcm {
        samples,
        rate: p.rate,
        channels: p.channels,
    };
    let report = CleanReport {
        quiet_before_db: db(quiet_power(&p.mono(), p.rate)),
        quiet_after_db: db(quiet_power(&out.mono(), p.rate)),
    };
    Ok((out, report))
}

fn clean_one(x: &[f32], rate: u32, floor: f64) -> Vec<f32> {
    // About 32 ms: long enough to separate the harmonics of a voice, short enough not to smear a consonant.
    let n = ((rate as f64 * 0.032) as usize)
        .next_power_of_two()
        .max(256);
    let n = if n as f64 / rate as f64 > 0.045 {
        n / 2
    } else {
        n
    };
    let hop = n / 4;
    let bins = n / 2 + 1;
    // The square root of a Hann window on both sides; four overlapping pieces then add up to two.
    let win: Vec<f64> = (0..n)
        .map(|i| (0.5 - 0.5 * (std::f64::consts::TAU * i as f64 / n as f64).cos()).sqrt())
        .collect();
    // One frame of padding on both ends, so the first and last samples are covered four times too.
    let frames = (x.len() + n).div_ceil(hop);
    let at = |i: isize| -> f64 {
        if i < 0 {
            0.0
        } else {
            x.get(i as usize).copied().unwrap_or(0.0) as f64
        }
    };
    let (mut re, mut im) = (vec![0.0f64; n], vec![0.0f64; n]);
    let load = |f: usize, re: &mut [f64], im: &mut [f64]| {
        let start = (f * hop) as isize - (n - hop) as isize;
        for i in 0..n {
            re[i] = at(start + i as isize) * win[i];
            im[i] = 0.0;
        }
        fft(re, im);
    };
    // First pass: the power of every frame, to find the quiet ones.
    let mut level = Vec::with_capacity(frames);
    let mut power = vec![0f32; frames * bins];
    for f in 0..frames {
        load(f, &mut re, &mut im);
        let mut sum = 0.0;
        for k in 0..bins {
            let p = re[k] * re[k] + im[k] * im[k];
            power[f * bins + k] = p as f32;
            sum += p;
        }
        level.push(sum);
    }
    // The noise of each five-second block, from the quietest tenth of the fifteen seconds around it.
    let block = ((5.0 * rate as f64) as usize / hop).max(1);
    let noise: Vec<Vec<f64>> = (0..frames.div_ceil(block))
        .map(|b| {
            let from = (b * block).saturating_sub(block);
            let to = ((b + 2) * block).min(frames);
            let near = &level[from..to];
            let mut sorted = near.to_vec();
            sorted.sort_by(f64::total_cmp);
            let loud = sorted[(sorted.len() * 95 / 100).min(sorted.len() - 1)];
            // Noise is what is left when nobody speaks: clearly under the loud frames and steady, so the end of a
            // word is not taken for noise. Digital silence says nothing about the noise of a recording. With no such
            // frame there is nothing to remove, and the sound stays as it is.
            let steady = |f: usize| {
                let s = &near[f.saturating_sub(2)..(f + 3).min(near.len())];
                let (lo, hi) = s
                    .iter()
                    .fold((f64::MAX, 0f64), |(l, h), v| (l.min(*v), h.max(*v)));
                hi < 8.0 * lo
            };
            let mut idx: Vec<usize> = (0..near.len())
                .filter(|f| near[*f] > 1e-9 * n as f64 && near[*f] < loud / 4.0 && steady(*f))
                .map(|f| f + from)
                .collect();
            idx.sort_by(|a, b| level[*a].total_cmp(&level[*b]));
            idx.truncate((near.len() / 10).max(1));
            (0..bins)
                .map(|k| {
                    let s: f64 = idx.iter().map(|f| power[f * bins + k] as f64).sum();
                    // Choosing the quietest frames measures a little too low; 1.3 makes up for it.
                    (1.3 * s / idx.len().max(1) as f64).max(1e-12)
                })
                .collect()
        })
        .collect();
    // Second pass: the gain of every bin, then back to sound.
    let mut out = vec![0.0f64; x.len()];
    let mut before = vec![1.0f64; bins];
    let mut gain = vec![1.0f64; bins];
    for f in 0..frames {
        load(f, &mut re, &mut im);
        let nz = &noise[f / block];
        for k in 0..bins {
            let post = (power[f * bins + k] as f64 / nz[k]).min(1e6);
            // Decision-directed estimate: mostly the last frame's cleaned level, which avoids musical noise.
            let prior = (0.98 * before[k] + 0.02 * (post - 1.0).max(0.0)).max(1e-3);
            let v = prior / (1.0 + prior) * post;
            let g = (prior / (1.0 + prior) * (0.5 * e1(v)).exp()).clamp(floor, 1.0);
            before[k] = g * g * post;
            gain[k] = g;
        }
        for k in 0..n {
            let g = gain[if k < bins { k } else { n - k }];
            re[k] *= g;
            // The inverse transform is the forward one with the imaginary part turned over.
            im[k] *= -g;
        }
        fft(&mut re, &mut im);
        let start = (f * hop) as isize - (n - hop) as isize;
        for i in 0..n {
            let t = start + i as isize;
            if t >= 0 && (t as usize) < out.len() {
                out[t as usize] += re[i] * win[i] / (2.0 * n as f64);
            }
        }
    }
    out.into_iter().map(|v| v.clamp(-1.0, 1.0) as f32).collect()
}

/// A second-order filter over one channel.
fn biquad(x: &mut [f64], b: [f64; 3], a: [f64; 2]) {
    let (mut z1, mut z2) = (0.0, 0.0);
    for v in x.iter_mut() {
        let y = b[0] * *v + z1;
        z1 = b[1] * *v - a[0] * y + z2;
        z2 = b[2] * *v - a[1] * y;
        *v = y;
    }
}

/// Integrated loudness in LUFS (ITU-R BS.1770-4). `None` when no block passes the -70 LUFS gate.
pub fn loudness(p: &Pcm) -> Option<f64> {
    let fs = p.rate as f64;
    // Stage 1, the shelf for the head; stage 2, the high-pass. Coefficients for any rate from the analogue design.
    let k = (std::f64::consts::PI * 1_681.974_450_955_533 / fs).tan();
    let (q, vh) = (
        0.707_175_236_955_419_6,
        10f64.powf(3.999_843_853_973_347 / 20.0),
    );
    let vb = vh.powf(0.499_666_774_154_541_6);
    let a0 = 1.0 + k / q + k * k;
    let shelf_b = [
        (vh + vb * k / q + k * k) / a0,
        2.0 * (k * k - vh) / a0,
        (vh - vb * k / q + k * k) / a0,
    ];
    let shelf_a = [2.0 * (k * k - 1.0) / a0, (1.0 - k / q + k * k) / a0];
    let k = (std::f64::consts::PI * 38.135_470_876_024_44 / fs).tan();
    let q = 0.500_327_037_323_877_3;
    let a0 = 1.0 + k / q + k * k;
    let high_a = [2.0 * (k * k - 1.0) / a0, (1.0 - k / q + k * k) / a0];
    let len = (0.4 * fs) as usize;
    let step = (0.1 * fs) as usize;
    let frames = p.frames();
    if frames < len {
        return None;
    }
    let mut blocks = vec![0.0f64; (frames - len) / step + 1];
    for c in 0..p.channels {
        let mut x: Vec<f64> = p
            .samples
            .iter()
            .skip(c)
            .step_by(p.channels)
            .map(|v| *v as f64)
            .collect();
        biquad(&mut x, shelf_b, shelf_a);
        biquad(&mut x, [1.0, -2.0, 1.0], high_a);
        for (i, b) in blocks.iter_mut().enumerate() {
            let s = &x[i * step..i * step + len];
            *b += s.iter().map(|v| v * v).sum::<f64>() / len as f64;
        }
    }
    let lufs = |p: f64| -0.691 + 10.0 * p.max(1e-12).log10();
    let mean = |v: &[f64]| v.iter().sum::<f64>() / v.len() as f64;
    let loud: Vec<f64> = blocks.into_iter().filter(|b| lufs(*b) > -70.0).collect();
    if loud.is_empty() {
        return None;
    }
    let gate = lufs(mean(&loud)) - 10.0;
    let kept: Vec<f64> = loud.into_iter().filter(|b| lufs(*b) > gate).collect();
    (!kept.is_empty()).then(|| lufs(mean(&kept)))
}

/// Brings a recording to `target` LUFS and holds single peaks under -1 dBFS.
///
/// # Errors
/// `target-out-of-range:-36..=-9`.
pub fn level(p: &Pcm, target: f64) -> Result<(Pcm, LevelReport), String> {
    if !target.is_finite() || !TARGET_LUFS.contains(&target) {
        return Err("target-out-of-range:-36..=-9".into());
    }
    let before = loudness(p);
    // At most 30 dB up: more only lifts the noise of a nearly silent file.
    let gain_db = before.map(|b| (target - b).min(30.0)).unwrap_or(0.0);
    let gain = 10f64.powf(gain_db / 20.0) as f32;
    let mut out = p.clone();
    out.samples.iter_mut().for_each(|v| *v *= gain);
    let limited = limit(&mut out, 10f64.powf(CEILING_DB / 20.0) as f32);
    let after = loudness(&out);
    Ok((
        out,
        LevelReport {
            before_lufs: before,
            after_lufs: after,
            gain_db,
            limited,
        },
    ))
}

/// Holds peaks under `ceiling` by turning the sound down for a moment around them (5 ms before, 60 ms after).
fn limit(p: &mut Pcm, ceiling: f32) -> bool {
    let mut need: Vec<f32> = p
        .samples
        .chunks_exact(p.channels)
        .map(|f| {
            let peak = f.iter().fold(0f32, |m, v| m.max(v.abs()));
            if peak > ceiling {
                ceiling / peak
            } else {
                1.0
            }
        })
        .collect();
    if need.iter().all(|g| *g >= 1.0) {
        return false;
    }
    // Backwards: get to the needed gain smoothly before the peak. Forwards: let go slowly.
    let up = 1.0 - (-1.0 / (0.005 * p.rate as f32 / 3.0)).exp();
    let down = 1.0 - (-1.0 / (0.060 * p.rate as f32 / 3.0)).exp();
    let mut g = 1.0f32;
    for v in need.iter_mut().rev() {
        g = (g + (1.0 - g) * up).min(*v);
        *v = g;
    }
    g = 1.0;
    for (v, f) in need.iter_mut().zip(p.samples.chunks_exact_mut(p.channels)) {
        g = (g + (1.0 - g) * down).min(*v);
        f.iter_mut().for_each(|s| *s *= g);
    }
    true
}

/// Changes the length by `factor` and keeps the pitch (WSOLA, 30 ms pieces, 10 ms search).
///
/// # Errors
/// `stretch-out-of-range:0.5..=2`.
pub fn stretch(p: &Pcm, factor: f64) -> Result<Pcm, String> {
    if !factor.is_finite() || !STRETCH.contains(&factor) {
        return Err("stretch-out-of-range:0.5..=2".into());
    }
    let n = ((p.rate as f64 * 0.030) as usize / 2) * 2;
    let hop = n / 2;
    let search = (p.rate as f64 * 0.010) as isize;
    let frames = p.frames();
    if (factor - 1.0).abs() < 0.005 || frames < 3 * n {
        return Ok(p.clone());
    }
    let mono = p.mono();
    let want = (frames as f64 * factor) as usize;
    let mut out = vec![0f32; (want + n) * p.channels];
    let win: Vec<f32> = (0..n)
        .map(|i| 0.5 - 0.5 * (std::f32::consts::TAU * i as f32 / n as f32).cos())
        .collect();
    let mut last = 0usize;
    let mut k = 0usize;
    while k * hop < want {
        let ideal = (k as f64 * hop as f64 / factor) as isize;
        let from = if k == 0 {
            0
        } else {
            // The piece that would have followed naturally; look for the place that is most like it.
            let next = (last + hop).min(frames - n);
            let follow = &mono[next..next + n];
            let (mut best, mut best_at) = (f32::NEG_INFINITY, 0usize);
            for d in -search..=search {
                let a = (ideal + d).clamp(0, (frames - n) as isize) as usize;
                let (mut dot, mut en) = (0f32, 1e-6f32);
                for i in (0..n).step_by(2) {
                    dot += mono[a + i] * follow[i];
                    en += mono[a + i] * mono[a + i];
                }
                let s = dot / en.sqrt();
                if s > best {
                    (best, best_at) = (s, a);
                }
            }
            best_at
        };
        for i in 0..n {
            // The very first half window has no partner, so it is taken whole.
            let w = if k == 0 && i < hop { 1.0 } else { win[i] };
            for c in 0..p.channels {
                out[(k * hop + i) * p.channels + c] += p.samples[(from + i) * p.channels + c] * w;
            }
        }
        last = from;
        k += 1;
    }
    out.truncate(want * p.channels);
    Ok(Pcm {
        samples: out,
        rate: p.rate,
        channels: p.channels,
    })
}

/// Lays `over` on `base` from `start_ms` on, `gain_db` louder or quieter. The result has the rate and channels of
/// `base` and grows when `over` ends later, up to the ten-minute cap.
///
/// # Errors
/// `gain-out-of-range:-40..=12` or `audio-too-long`.
pub fn mix(base: &Pcm, over: &Pcm, start_ms: u64, gain_db: f64) -> Result<Pcm, String> {
    if !gain_db.is_finite() || !(-40.0..=12.0).contains(&gain_db) {
        return Err("gain-out-of-range:-40..=12".into());
    }
    let over = over.at_rate(base.rate).with_channels(base.channels);
    let start = (start_ms as u128 * base.rate as u128 / 1000) as u64;
    let end = start.saturating_add(over.frames() as u64);
    // SECURITY: the start time comes from the client, so the size is checked before memory is taken (CWE-400).
    if end as f64 / base.rate as f64 > crate::speech_asr_candle::MAX_AUDIO_SECS {
        return Err("audio-too-long".into());
    }
    let mut out = base.clone();
    let need = end as usize * base.channels;
    if out.samples.len() < need {
        out.samples.resize(need, 0.0);
    }
    let g = 10f64.powf(gain_db / 20.0) as f32;
    let at = start as usize * base.channels;
    for (o, v) in out.samples[at..].iter_mut().zip(&over.samples) {
        *o += v * g;
    }
    // Two loud sounds can add up to more than full scale.
    limit(&mut out, 10f64.powf(CEILING_DB / 20.0) as f32);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Repeatable noise in -1..1.
    fn noise(n: usize, mut s: u32) -> Vec<f32> {
        (0..n)
            .map(|_| {
                s ^= s << 13;
                s ^= s >> 17;
                s ^= s << 5;
                s as f32 / u32::MAX as f32 * 2.0 - 1.0
            })
            .collect()
    }

    /// Bursts of a 200 Hz voice-like tone with pauses between them.
    fn talk(rate: u32, secs: f64) -> Vec<f32> {
        (0..(rate as f64 * secs) as usize)
            .map(|i| {
                let t = i as f64 / rate as f64;
                if t % 1.0 > 0.6 {
                    return 0.0;
                }
                (1..=8)
                    .map(|h| (std::f64::consts::TAU * 200.0 * h as f64 * t).sin() / h as f64)
                    .sum::<f64>() as f32
                    * 0.15
            })
            .collect()
    }

    fn mono(samples: Vec<f32>, rate: u32) -> Pcm {
        Pcm {
            samples,
            rate,
            channels: 1,
        }
    }

    /// Signal-to-noise ratio of `x` against the clean `s`, in dB.
    fn snr(s: &[f32], x: &[f32]) -> f64 {
        let e: f64 = s.iter().zip(x).map(|(a, b)| ((a - b) as f64).powi(2)).sum();
        let p: f64 = s.iter().map(|a| (*a as f64).powi(2)).sum();
        10.0 * (p / e.max(1e-12)).log10()
    }

    #[test]
    fn e1_matches_known_values() {
        for (x, want) in [(0.1, 1.822_924), (1.0, 0.219_384), (5.0, 0.001_148_296)] {
            assert!((e1(x) - want).abs() < 1e-5, "{x}: {}", e1(x));
        }
    }

    #[test]
    fn clean_lowers_noise_and_keeps_the_voice() {
        for rate in [16_000u32, 48_000] {
            let s = talk(rate, 6.0);
            let noisy: Vec<f32> = s
                .iter()
                .zip(noise(s.len(), 7))
                .map(|(a, b)| a + b * 0.03)
                .collect();
            let before = snr(&s, &noisy);
            let (out, r) = clean(&mono(noisy, rate), 24.0).unwrap();
            let after = snr(&s, &out.samples);
            assert!(after > before + 6.0, "{rate}: {before:.1} -> {after:.1} dB");
            assert!(r.quiet_after_db < r.quiet_before_db - 15.0, "{r:?}");
        }
    }

    #[test]
    fn clean_hardly_touches_a_clean_recording_and_silence_stays_silent() {
        let s = talk(16_000, 4.0);
        let (out, _) = clean(&mono(s.clone(), 16_000), 18.0).unwrap();
        assert!(snr(&s, &out.samples) > 25.0, "{}", snr(&s, &out.samples));
        let (z, _) = clean(&mono(vec![0.0; 16_000], 16_000), 18.0).unwrap();
        assert!(z.samples.iter().all(|v| *v == 0.0));
        assert!(clean(&mono(s, 16_000), f64::NAN).is_err());
    }

    #[test]
    fn loudness_agrees_with_the_standard() {
        // BS.1770-4: a 997 Hz sine at 0 dBFS in one channel reads -3.01 LUFS.
        for rate in [44_100u32, 48_000] {
            let x: Vec<f32> = (0..rate as usize * 3)
                .map(|i| (std::f64::consts::TAU * 997.0 * i as f64 / rate as f64).sin() as f32)
                .collect();
            let l = loudness(&mono(x, rate)).unwrap();
            assert!((l + 3.01).abs() < 0.05, "{rate}: {l}");
        }
        assert_eq!(loudness(&mono(vec![0.0; 48_000], 48_000)), None);
    }

    #[test]
    fn level_reaches_the_target_and_never_clips() {
        let mut x = talk(48_000, 5.0);
        x[100_000] = 0.9; // one click that would pass full scale
        let (out, r) = level(&mono(x, 48_000), -16.0).unwrap();
        assert!((r.after_lufs.unwrap() + 16.0).abs() < 0.6, "{r:?}");
        let peak = out.samples.iter().fold(0f32, |m, v| m.max(v.abs()));
        assert!(peak <= 0.8914, "{peak}");
        assert!(level(&mono(vec![0.0; 10], 48_000), 3.0).is_err());
    }

    #[test]
    fn stretch_changes_the_length_and_not_the_pitch() {
        let rate = 22_050;
        let x: Vec<f32> = (0..rate as usize * 2)
            .map(|i| (std::f64::consts::TAU * 220.0 * i as f64 / rate as f64).sin() as f32 * 0.4)
            .collect();
        for f in [0.7, 1.4] {
            let out = stretch(&mono(x.clone(), rate), f).unwrap();
            assert!((out.secs() - 2.0 * f).abs() < 0.01);
            let mid = &out.samples[4_000..4_000 + rate as usize];
            let ups = mid.windows(2).filter(|w| w[0] < 0.0 && w[1] >= 0.0).count();
            assert!((218..=222).contains(&ups), "{f}: {ups} Hz");
        }
        assert!(stretch(&mono(x, rate), 9.0).is_err());
    }

    #[test]
    fn mix_grows_only_as_far_as_allowed() {
        let a = mono(vec![0.2; 16_000], 16_000);
        let b = mono(vec![0.2; 8_000], 8_000);
        let m = mix(&a, &b, 500, 0.0).unwrap();
        assert_eq!(m.samples.len(), 24_000);
        assert!((m.samples[12_000] - 0.4).abs() < 0.01);
        assert_eq!(mix(&a, &b, u64::MAX, 0.0), Err("audio-too-long".into()));
        assert!(mix(&a, &b, 0, 99.0).is_err());
    }
}
