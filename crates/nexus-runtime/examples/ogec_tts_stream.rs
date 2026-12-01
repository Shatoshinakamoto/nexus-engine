// =============================================================================
// File: crates/nexus-runtime/examples/ogec_tts_stream.rs
// Purpose: OGEC-6 measurement harness (docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md):
//          the native Parler-TTS tiny engine on fixed benign sentences, once as
//          a whole clip and once per streaming plan. Reports time to first
//          audio, total time, real-time factor, chunk count, SNR of the joined
//          stream against the whole clip, and intelligibility: Whisper tiny
//          (native, `speech_asr_candle.rs`) transcribes each clip and the word
//          error rate against the input text is computed. Also a cancel run.
// Synopsis: ogec_tts_stream <parler-dir> <whisper-dir> <out-dir> <seed> <plan,...> -- <sentence>...
//          plan = chunk:context:lookahead in DAC frames (about 11.6 ms each).
// Inputs:  model folders installed by the person; sentences on the command line.
// Outputs: WAV files in out-dir (44.1 kHz), one JSON line per run on stdout.
//          The sentence itself is printed (benign fixed test text, the
//          transcript is needed to judge the WER).
// Security: development tool, never shipped; plans validated by
//          `StreamPlan::validate`; at most 8 plans and 8 sentences (CWE-400).
// Dependencies: the crate itself, serde_json.
// =============================================================================

use std::path::Path;

use nexus_runtime::audio_musicgen_candle::{encode_wav_mono16, StreamPlan};
use nexus_runtime::ogec_tts::{ParlerTts, DEFAULT_DESCRIPTION, SAMPLE_RATE};
use nexus_runtime::speech_asr_candle::WhisperAsr;

fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(2)
}

/// SNR of `b` against reference `a` in dB (equal lengths).
fn snr_db(a: &[i16], b: &[i16]) -> f64 {
    let sig: f64 = a.iter().map(|&x| (x as f64).powi(2)).sum();
    let err: f64 = a
        .iter()
        .zip(b)
        .map(|(&x, &y)| (x as f64 - y as f64).powi(2))
        .sum();
    if err == 0.0 {
        999.0
    } else {
        10.0 * (sig / err).log10()
    }
}

/// 44.1 kHz i16 -> 16 kHz f32 with a windowed-sinc low-pass (enough for ASR).
fn to_16k(x: &[i16]) -> Vec<f32> {
    let ratio = SAMPLE_RATE as f64 / 16_000.0;
    let n_out = (x.len() as f64 / ratio) as usize;
    let half = 16i64;
    let fc = 0.9 * 8_000.0 / SAMPLE_RATE as f64; // cutoff as a fraction of the input rate
    (0..n_out)
        .map(|i| {
            let t = i as f64 * ratio;
            let c = t.floor() as i64;
            let mut acc = 0.0;
            for j in (c - half)..=(c + half) {
                if j < 0 || j as usize >= x.len() {
                    continue;
                }
                let d = t - j as f64;
                let sinc = if d.abs() < 1e-9 {
                    1.0
                } else {
                    (std::f64::consts::PI * 2.0 * fc * d).sin() / (std::f64::consts::PI * d)
                };
                let w = 0.5 + 0.5 * (std::f64::consts::PI * d / (half as f64 + 1.0)).cos();
                acc += x[j as usize] as f64 / 32768.0 * sinc * w;
            }
            acc as f32
        })
        .collect()
}

fn words(s: &str) -> Vec<String> {
    s.to_lowercase()
        .split(|c: char| !c.is_alphanumeric() && c != '\'')
        .filter(|w| !w.is_empty())
        .map(|w| w.to_string())
        .collect()
}

/// Word error rate (Levenshtein over words / reference length).
fn wer(reference: &str, hyp: &str) -> f64 {
    let r = words(reference);
    let h = words(hyp);
    let mut d: Vec<usize> = (0..=h.len()).collect();
    for i in 1..=r.len() {
        let mut prev = d[0];
        d[0] = i;
        for j in 1..=h.len() {
            let tmp = d[j];
            d[j] = if r[i - 1] == h[j - 1] {
                prev
            } else {
                1 + prev.min(d[j]).min(d[j - 1])
            };
            prev = tmp;
        }
    }
    d[h.len()] as f64 / r.len().max(1) as f64
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let sep = a
        .iter()
        .position(|s| s == "--")
        .unwrap_or_else(|| die("missing --"));
    if sep != 6 || a.len() <= sep + 1 {
        die("usage: <parler-dir> <whisper-dir> <out-dir> <seed> <plan,...> -- <sentence>...");
    }
    let out = Path::new(&a[3]);
    std::fs::create_dir_all(out).unwrap_or_else(|_| die("out dir"));
    let seed: u64 = a[4].parse().unwrap_or_else(|_| die("seed"));
    let plans: Vec<StreamPlan> = a[5]
        .split(',')
        .map(|p| {
            let v: Vec<usize> = p
                .split(':')
                .map(|x| x.parse().unwrap_or_else(|_| die("plan")))
                .collect();
            if v.len() != 3 {
                die("plan must be chunk:context:lookahead");
            }
            let s = StreamPlan {
                chunk_frames: v[0],
                context_frames: v[1],
                lookahead_frames: v[2],
            };
            s.validate().unwrap_or_else(|e| die(&e));
            s
        })
        .collect();
    let sentences = &a[sep + 1..];
    if plans.len() > 8 || sentences.len() > 8 {
        die("too many plans or sentences");
    }
    let t_load = std::time::Instant::now();
    let mut tts = ParlerTts::load(Path::new(&a[1])).unwrap_or_else(|e| die(&e));
    let load_ms = t_load.elapsed().as_secs_f64() * 1000.0;
    let mut asr = WhisperAsr::load(Path::new(&a[2])).unwrap_or_else(|e| die(&e));
    eprintln!("loaded parler in {load_ms:.0} ms");
    for (si, text) in sentences.iter().enumerate() {
        let mut whole: Vec<i16> = Vec::new();
        let mut runs: Vec<(String, StreamPlan, bool)> =
            vec![("whole".into(), StreamPlan::whole_clip(), false)];
        for p in &plans {
            runs.push((
                format!(
                    "c{}x{}l{}",
                    p.chunk_frames, p.context_frames, p.lookahead_frames
                ),
                *p,
                false,
            ));
        }
        runs.push(("cancel".into(), plans[0], true));
        for (name, plan, cancel) in runs {
            let mut got: Vec<i16> = Vec::new();
            let mut offsets_ok = true;
            let mut lasts = 0usize;
            let mut chunk_ms: Vec<f64> = Vec::new();
            let rep = tts
                .generate_streaming(text, DEFAULT_DESCRIPTION, seed, 1.0, 30.0, plan, &mut |c| {
                    offsets_ok &= c.sample_offset == got.len();
                    lasts += c.last as usize;
                    got.extend_from_slice(&c.samples);
                    chunk_ms.push((c.elapsed_ms * 10.0).round() / 10.0);
                    !cancel
                })
                .unwrap_or_else(|e| die(&e));
            if name == "whole" {
                whole = got.clone();
            }
            std::fs::write(
                out.join(format!("s{si}_{name}.wav")),
                encode_wav_mono16(&got, SAMPLE_RATE),
            )
            .unwrap_or_else(|_| die("wav write"));
            let audio_s = got.len() as f64 / SAMPLE_RATE as f64;
            let snr = if !cancel && got.len() == whole.len() {
                Some(snr_db(&whole, &got))
            } else {
                None
            };
            let (hyp, w) = if cancel || got.is_empty() {
                (None, None)
            } else {
                let h = asr
                    .transcribe(&to_16k(&got), Some("en"))
                    .unwrap_or_else(|e| die(&e));
                let w = wer(text, &h);
                (Some(h), Some(w))
            };
            println!(
                "{}",
                serde_json::json!({
                    "sentence_index": si, "text": text, "run": name, "seed": seed,
                    "chunk_frames": plan.chunk_frames, "context_frames": plan.context_frames,
                    "lookahead_frames": plan.lookahead_frames,
                    "first_chunk_ms": rep.first_chunk_ms.map(|m| (m * 10.0).round() / 10.0),
                    "total_ms": (rep.total_ms * 10.0).round() / 10.0,
                    "audio_s": (audio_s * 100.0).round() / 100.0,
                    "rtf": if audio_s > 0.0 { Some(((rep.total_ms / 1000.0 / audio_s) * 100.0).round() / 100.0) } else { None },
                    "chunks": rep.chunks, "decoder_steps": rep.decoder_steps, "cancelled": rep.cancelled,
                    "samples": got.len(), "offsets_contiguous": offsets_ok, "last_flags": lasts,
                    "snr_vs_whole_db": snr.map(|s| (s * 100.0).round() / 100.0),
                    "transcript": hyp, "wer": w.map(|x| (x * 1000.0).round() / 1000.0),
                    "chunk_ready_ms": chunk_ms, "load_ms": load_ms.round(),
                })
            );
        }
    }
}
