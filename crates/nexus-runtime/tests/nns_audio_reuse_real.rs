//! @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
//! tests/nns_audio_reuse_real.rs -- NNS-11 (audio part): exact per-window reuse for streaming audio on Voxtral.
//!
//! Purpose: a client that streams audio usually re-sends the whole clip as it grows. This test plays that: the
//! clip (`NEXUS_REAL_AUDIO`, repeated `NEXUS_NNS_AUDIO_REPEAT` times with half a second of silence between, default
//! 9) is sent in prefixes growing by `NEXUS_NNS_AUDIO_STEP_S` seconds (default 10). It encodes every prefix with
//! the reuse caches off and on, and checks that the soft tokens are bit-identical, then reports the encoder time and
//! the windows reused. Prints one `NNS_AUDIO_REUSE` JSON line. Skipped unless `NEXUS_REAL_VOXTRAL_GGUF` (the
//! `mmproj-*.gguf` next to it is picked up) and `NEXUS_REAL_AUDIO` are set.
//! Inputs: the model and WAV clip (read only, decoded by the bounded WAV decoder).
//! Security: no network, no secrets; prints numbers only.

use nexus_ollama::{open_direct, DirectLoadOptions};
use nexus_runtime::speech_asr_candle::decode_wav_to_mono_16k;
use nexus_runtime::NexusEngine;
use std::time::Instant;

#[test]
fn real_streaming_audio_window_reuse() {
    let (Ok(model), Ok(audio)) = (
        std::env::var("NEXUS_REAL_VOXTRAL_GGUF"),
        std::env::var("NEXUS_REAL_AUDIO"),
    ) else {
        eprintln!("skipped: NEXUS_REAL_VOXTRAL_GGUF or NEXUS_REAL_AUDIO not set");
        return;
    };
    let repeat: usize = std::env::var("NEXUS_NNS_AUDIO_REPEAT")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|n| (1..=20).contains(n))
        .unwrap_or(9);
    let step_s: usize = std::env::var("NEXUS_NNS_AUDIO_STEP_S")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|n| (5..=60).contains(n))
        .unwrap_or(10);
    let one = decode_wav_to_mono_16k(&std::fs::read(&audio).unwrap())
        .unwrap()
        .samples;
    let mut clip = Vec::new();
    for _ in 0..repeat {
        clip.extend_from_slice(&one);
        clip.extend(std::iter::repeat(0.0f32).take(8_000));
    }
    let file = open_direct(std::path::Path::new(&model), &DirectLoadOptions::default()).unwrap();
    let engine = NexusEngine::from_direct_file(file, None).unwrap();
    assert!(engine.has_audio_encoder());
    let step = step_s * 16_000;
    let prefixes: Vec<usize> = (1..)
        .map(|k| k * step)
        .take_while(|&n| n < clip.len())
        .chain(std::iter::once(clip.len()))
        .collect();
    engine.set_reuse_caches(false);
    let _ = engine.encode_audio(&clip[..16_000]).unwrap(); // build the encoder outside the timings
    let t0 = Instant::now();
    let plain: Vec<Vec<Vec<f32>>> = prefixes
        .iter()
        .map(|&n| engine.encode_audio(&clip[..n]).unwrap())
        .collect();
    let off_s = t0.elapsed().as_secs_f64();
    engine.set_reuse_caches(true);
    let before = engine.audio_reuse_stats();
    let t0 = Instant::now();
    let cached: Vec<Vec<Vec<f32>>> = prefixes
        .iter()
        .map(|&n| engine.encode_audio(&clip[..n]).unwrap())
        .collect();
    let on_s = t0.elapsed().as_secs_f64();
    let st = engine.audio_reuse_stats();
    engine.set_reuse_caches(false);
    let identical = plain == cached;
    let windows: usize = prefixes.iter().map(|n| n.div_ceil(480_000)).sum();
    let hits = st.hits - before.hits;
    eprintln!(
        "{} prefixes of a {:.0} s stream: {windows} windows; off {off_s:.1} s, on {on_s:.1} s ({:.2}x), {hits} windows reused, identical {identical}",
        prefixes.len(), clip.len() as f64 / 16_000.0, off_s / on_s
    );
    println!(
        "NNS_AUDIO_REUSE {}",
        serde_json::json!({"stream_s": clip.len() as f64 / 16_000.0, "step_s": step_s,
        "prefixes": prefixes.len(), "windows": windows, "off_s": off_s, "on_s": on_s, "speedup": off_s / on_s,
        "reused_windows": hits, "identical": identical})
    );
    assert!(
        identical,
        "reused windows must give exactly the tokens of a fresh encode"
    );
}
