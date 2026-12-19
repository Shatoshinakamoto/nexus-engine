// =============================================================================
// File: crates/nexus-runtime/examples/ogec_music_stream.rs
// Purpose: OGEC-4 measurement harness (docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md):
//          real MusicGen small, the same prompt and seed generated once as a
//          whole clip (one-shot codec decode) and then with several streaming
//          plans. Reports time to first audio, total time, chunk count, the
//          signal-to-noise ratio of the joined stream against the one-shot
//          clip, and a cancel run (stop after the first chunk).
// Synopsis: ogec_music_stream <musicgen-dir> <out-dir> <seconds> <seed> <plan,...> -- <prompt>...
//          plan = chunk:context:lookahead in 20 ms frames, e.g. 25:0:0,25:50:5
// Inputs:  the MusicGen folder installed by the person (CC-BY-NC, licence
//          opt-in); fixed benign prompts on the command line.
// Outputs: WAV files in out-dir and one JSON line per run on stdout.
// Security: development tool, never shipped; plans validated by
//          `StreamPlan::validate`, seconds by the backend (1..=30), at most 8
//          plans and 8 prompts (CWE-400); prompts are not written to files.
// Dependencies: the crate itself, serde_json.
// =============================================================================

use std::path::Path;

use nexus_runtime::audio_musicgen_candle::{encode_wav_mono16, MusicGen, StreamPlan, SAMPLE_RATE};

fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(2)
}

/// SNR of `b` against reference `a` in dB (equal lengths required).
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

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let sep = a
        .iter()
        .position(|s| s == "--")
        .unwrap_or_else(|| die("missing --"));
    if sep != 6 || a.len() <= sep + 1 {
        die("usage: <musicgen-dir> <out-dir> <seconds> <seed> <plan,...> -- <prompt>...");
    }
    let out = Path::new(&a[2]);
    std::fs::create_dir_all(out).unwrap_or_else(|_| die("out dir"));
    let seconds: f64 = a[3].parse().unwrap_or_else(|_| die("seconds"));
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
    let prompts = &a[sep + 1..];
    if plans.len() > 8 || prompts.len() > 8 {
        die("too many plans or prompts");
    }
    let mut mg = MusicGen::load(Path::new(&a[1])).unwrap_or_else(|e| die(&e));
    for (pi, prompt) in prompts.iter().enumerate() {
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
        // Cancel run: the first plan, stopped after its first chunk.
        runs.push(("cancel".into(), plans[0], true));
        for (name, plan, cancel) in runs {
            let mut got: Vec<i16> = Vec::new();
            let mut offsets_ok = true;
            let mut chunk_ms: Vec<f64> = Vec::new();
            let rep = mg
                .generate_streaming(prompt, seconds, seed, 1.0, 250, plan, &mut |c| {
                    // Chunk timestamps must be contiguous on the clip clock.
                    offsets_ok &= c.sample_offset == got.len();
                    got.extend_from_slice(&c.samples);
                    chunk_ms.push((c.elapsed_ms * 10.0).round() / 10.0);
                    !cancel
                })
                .unwrap_or_else(|e| die(&e));
            if name == "whole" {
                whole = got.clone();
            }
            std::fs::write(
                out.join(format!("p{pi}_{name}.wav")),
                encode_wav_mono16(&got, SAMPLE_RATE),
            )
            .unwrap_or_else(|_| die("wav write"));
            let snr = if !cancel && got.len() == whole.len() {
                Some(snr_db(&whole, &got))
            } else {
                None
            };
            println!(
                "{}",
                serde_json::json!({
                    "prompt_index": pi, "run": name, "seconds": seconds, "seed": seed,
                    "chunk_frames": plan.chunk_frames, "context_frames": plan.context_frames,
                    "lookahead_frames": plan.lookahead_frames,
                    "first_chunk_ms": rep.first_chunk_ms.map(|m| (m * 10.0).round() / 10.0),
                    "total_ms": (rep.total_ms * 10.0).round() / 10.0,
                    "chunks": rep.chunks, "decoder_steps": rep.decoder_steps, "cancelled": rep.cancelled,
                    "samples": got.len(), "offsets_contiguous": offsets_ok,
                    "snr_vs_whole_db": snr.map(|s| (s * 100.0).round() / 100.0),
                    "chunk_ready_ms": chunk_ms,
                })
            );
        }
    }
}
