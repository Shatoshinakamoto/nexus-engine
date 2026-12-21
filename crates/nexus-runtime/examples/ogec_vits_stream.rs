// =============================================================================
// Security references in this file: CWE-400 (cited in the comments below).
//
// File: crates/nexus-runtime/examples/ogec_vits_stream.rs
// Purpose: OGEC-6c measurement harness (docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md
//          section 9.14): the native VITS voice (`ogec_vits.rs`) on fixed benign
//          sentences, once as a whole clip and once per streaming plan.
//          Reports time to first audio, total time, real-time factor, SNR of
//          the joined stream against the whole clip, and intelligibility:
//          Whisper tiny (native, `speech_asr_candle.rs`) transcribes each clip
//          and the word error rate is computed with `speech::score_pair`.
//          With `--ipa <file>` the phonemes come from that file (one line per
//          sentence, for example made by eSpeak NG in a test container) instead
//          of the native dictionary, to compare the two front ends.
// Synopsis: ogec_vits_stream <vits-dir> <whisper-dir> <out-dir> <seed> <plan,...> [--ipa <file>] -- <sentence>...
//          plan = first:max:context in frames (256 samples, about 11.6 ms each);
//          chunks double from `first` up to `max`.
// Inputs:  model folders installed by the person; sentences on the command line.
// Outputs: WAV files in out-dir (22.05 kHz), one JSON line per run on stdout
//          (the sentence is printed: benign fixed test text, needed for WER).
// Security: development tool, never shipped; plans validated by
//          `VitsPlan::validate`; at most 8 plans and 16 sentences; the IPA file
//          is read with a size cap (CWE-400).
// Dependencies: the crate itself, serde_json.
// =============================================================================

use std::path::Path;

use nexus_runtime::audio_musicgen_candle::encode_wav_mono16;
use nexus_runtime::ogec_vits::{VitsPlan, VitsReport, VitsSettings, VitsTts, SAMPLE_RATE};
use nexus_runtime::speech_asr_candle::WhisperAsr;

fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(2)
}

fn to_i16(x: &[f32]) -> Vec<i16> {
    x.iter()
        .map(|&v| (v.clamp(-1.0, 1.0) * 32767.0).round() as i16)
        .collect()
}

fn snr_db(a: &[f32], b: &[f32]) -> f64 {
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

/// 22.05 kHz -> 16 kHz with a windowed-sinc low-pass (enough for ASR).
fn to_16k(x: &[f32]) -> Vec<f32> {
    let ratio = SAMPLE_RATE as f64 / 16_000.0;
    let n_out = (x.len() as f64 / ratio) as usize;
    let half = 16i64;
    let fc = 0.9 * 8_000.0 / SAMPLE_RATE as f64;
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
                    2.0 * fc
                } else {
                    (std::f64::consts::PI * 2.0 * fc * d).sin() / (std::f64::consts::PI * d)
                };
                let w = 0.5 + 0.5 * (std::f64::consts::PI * d / (half as f64 + 1.0)).cos();
                acc += x[j as usize] as f64 * sinc * w;
            }
            (acc / (2.0 * fc)) as f32
        })
        .collect()
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let sep = a
        .iter()
        .position(|s| s == "--")
        .unwrap_or_else(|| die("missing --"));
    if sep < 6 || a.len() <= sep + 1 {
        die("usage: <vits-dir> <whisper-dir> <out-dir> <seed> <plan,...> [--ipa <file>] -- <sentence>...");
    }
    let ipa_lines: Option<Vec<String>> = if sep == 8 && a[6] == "--ipa" {
        let meta = std::fs::metadata(&a[7]).unwrap_or_else(|_| die("ipa file"));
        if meta.len() > 1 << 20 {
            die("ipa file too large");
        }
        Some(
            std::fs::read_to_string(&a[7])
                .unwrap_or_else(|_| die("ipa file"))
                .lines()
                .map(str::to_string)
                .collect(),
        )
    } else if sep == 6 {
        None
    } else {
        die("bad arguments before --")
    };
    let out = Path::new(&a[3]);
    std::fs::create_dir_all(out).unwrap_or_else(|_| die("out dir"));
    let seed: u64 = a[4].parse().unwrap_or_else(|_| die("seed"));
    let plans: Vec<VitsPlan> = a[5]
        .split(',')
        .map(|p| {
            let v: Vec<usize> = p
                .split(':')
                .map(|x| x.parse().unwrap_or_else(|_| die("plan")))
                .collect();
            if v.len() != 3 {
                die("plan must be first:max:context");
            }
            let s = VitsPlan {
                chunk_frames: v[0],
                max_chunk_frames: v[1],
                context_frames: v[2],
            };
            s.validate().unwrap_or_else(|e| die(&e));
            s
        })
        .collect();
    let sentences = &a[sep + 1..];
    if plans.len() > 8 || sentences.len() > 16 {
        die("too many plans or sentences");
    }
    let t_load = std::time::Instant::now();
    let tts = VitsTts::load(Path::new(&a[1])).unwrap_or_else(|e| die(&e));
    let load_ms = t_load.elapsed().as_secs_f64() * 1000.0;
    let mut asr = WhisperAsr::load(Path::new(&a[2])).unwrap_or_else(|e| die(&e));
    let settings = VitsSettings {
        seed,
        ..Default::default()
    };
    let front = if ipa_lines.is_some() {
        "ipa-file"
    } else {
        "native-g2p"
    };
    // Warm-up (first call pays page faults and thread start-up).
    let _ =
        tts.synthesize_text_streaming("Warm up.", &settings, &VitsPlan::WHOLE, &mut |_, _| true);
    for (si, text) in sentences.iter().enumerate() {
        let phonemes = match &ipa_lines {
            Some(l) => l
                .get(si)
                .cloned()
                .unwrap_or_else(|| die("ipa file has fewer lines than sentences")),
            None => tts.phonemes(text).unwrap_or_else(|e| die(&e)),
        };
        let mut whole: Vec<f32> = vec![];
        let mut runs = vec![("whole".to_string(), VitsPlan::WHOLE)];
        for p in &plans {
            runs.push((
                format!(
                    "c{}-{}x{}",
                    p.chunk_frames, p.max_chunk_frames, p.context_frames
                ),
                *p,
            ));
        }
        for (name, plan) in runs {
            let mut got: Vec<f32> = vec![];
            let mut chunk_ms: Vec<f64> = vec![];
            let started = std::time::Instant::now();
            let rep: VitsReport = if ipa_lines.is_some() {
                let ids = tts.ids_for_phonemes(&phonemes);
                let f = tts.prepare(&ids, &settings).unwrap_or_else(|e| die(&e));
                let mut r = VitsReport {
                    tokens: f.tokens,
                    frames: f.frames,
                    ..Default::default()
                };
                tts.decode_streaming(&f, &plan, &mut r, started, true, &mut |c, _| {
                    got.extend_from_slice(c);
                    chunk_ms.push((started.elapsed().as_secs_f64() * 10000.0).round() / 10.0);
                    true
                })
                .unwrap_or_else(|e| die(&e));
                r.total_s = started.elapsed().as_secs_f64();
                r
            } else {
                tts.synthesize_text_streaming(text, &settings, &plan, &mut |c, _| {
                    got.extend_from_slice(c);
                    chunk_ms.push((started.elapsed().as_secs_f64() * 10000.0).round() / 10.0);
                    true
                })
                .unwrap_or_else(|e| die(&e))
            };
            if name == "whole" {
                whole = got.clone();
            }
            std::fs::write(
                out.join(format!("s{si}_{front}_{name}.wav")),
                encode_wav_mono16(&to_i16(&got), SAMPLE_RATE),
            )
            .unwrap_or_else(|_| die("wav write"));
            let audio_s = got.len() as f64 / SAMPLE_RATE as f64;
            let snr = (name != "whole" && got.len() == whole.len()).then(|| snr_db(&whole, &got));
            let hyp = asr
                .transcribe(&to_16k(&got), Some("en"))
                .unwrap_or_else(|e| die(&e));
            let wer = nexus_runtime::speech::score_pair(text, &hyp)
                .map(|p| p.wer)
                .unwrap_or(1.0);
            let r1 = |x: f64| (x * 1000.0).round() / 1000.0;
            println!(
                "{}",
                serde_json::json!({
                    "sentence_index": si, "text": text, "front_end": front, "phonemes": phonemes, "run": name, "seed": seed,
                    "chunk_frames": plan.chunk_frames, "max_chunk_frames": plan.max_chunk_frames, "context_frames": plan.context_frames,
                    "first_chunk_ms": (rep.first_chunk_s * 10000.0).round() / 10.0,
                    "total_ms": (rep.total_s * 10000.0).round() / 10.0,
                    "audio_s": r1(audio_s), "rtf": if audio_s > 0.0 { Some(r1(rep.total_s / audio_s)) } else { None },
                    "chunks": rep.chunks, "frames": rep.frames, "tokens": rep.tokens, "truncated": rep.truncated,
                    "snr_vs_whole_db": snr.map(|s| (s * 100.0).round() / 100.0),
                    "transcript": hyp, "wer": r1(wer), "chunk_ready_ms": chunk_ms, "load_ms": load_ms.round(),
                })
            );
        }
    }
}
