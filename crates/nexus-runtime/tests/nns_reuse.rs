// =============================================================================
// File: crates/nexus-runtime/tests/nns_reuse.rs
// Scope: Neuro-Synaptic plan task NNS-4 (exact reuse caches, docs/roadmap/NEURO-SYNAPTIC-PLAN.md).
// Purpose: Measures the reuse caches on real models and checks that a hit is bit-identical to a fresh run:
//            - text embeddings (`NEXUS_NNS_EMBED_MODEL`, a `.nexus` embedding model such as Qwen3-Embedding);
//            - image soft tokens (`NEXUS_NNS_VISION_MODEL`, a Gemma 3 `.nexus` converted with its projector);
//            - silent-window skipping in Whisper (`NEXUS_NNS_WHISPER_DIR` and `NEXUS_NNS_SPEECH_WAV`).
//          Each test prints one `NNS_REUSE_RESULT` JSON line. Without its variables a test is skipped with a
//          SKIPPED line. The cache's own logic is unit-tested in `src/reuse_cache.rs` (always run).
// Trust boundaries: model files and the speech recording are local test inputs pinned by SHA-256 in the
//          HistoryTest run that used them; pictures are generated here.
// Security controls exercised: CWE-400 (byte and entry caps hold), stale-result prevention (changing the gate
//          clears the text cache), fail safe (loud audio is never skipped).
// Dependencies: nexus_runtime only.
// =============================================================================

use std::path::PathBuf;
use std::time::Instant;

use nexus_runtime::image_codec::Rgb;
use nexus_runtime::neuro_gate::ActivationGate;
use nexus_runtime::NexusEngine;

const PASSAGES: &[&str] = &[
    "Cats purr by vibrating the muscles of their larynx.",
    "The stock market fell sharply after the interest rate decision.",
    "Photosynthesis turns light, water and carbon dioxide into sugar.",
    "A binary search halves the remaining range at every step.",
    "The Rhine flows from the Swiss Alps to the North Sea.",
    "Rust prevents data races at compile time with ownership rules.",
    "Bread rises because yeast produces carbon dioxide gas.",
    "The violin has four strings tuned in perfect fifths.",
];

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1000.0
}

#[test]
fn real_text_embedding_reuse_is_exact() {
    let Some(path) = std::env::var_os("NEXUS_NNS_EMBED_MODEL").map(PathBuf::from) else {
        eprintln!("SKIPPED: NEXUS_NNS_EMBED_MODEL is not set");
        return;
    };
    let engine = NexusEngine::load(&path, None).unwrap();
    assert!(engine.embedding_spec().is_some(), "not an embedding model");
    // Off by default (NNS-SR-1): nothing is stored until the caches are turned on.
    engine.embed_text(PASSAGES[0]).unwrap();
    assert_eq!(engine.reuse_cache_stats().1.entries, 0);
    engine.set_reuse_caches(true);
    let t = Instant::now();
    let first: Vec<_> = PASSAGES
        .iter()
        .map(|p| engine.embed_text(p).unwrap())
        .collect();
    let miss_ms = ms(t);
    let t = Instant::now();
    let again: Vec<_> = PASSAGES
        .iter()
        .map(|p| engine.embed_text(p).unwrap())
        .collect();
    let hit_ms = ms(t);
    // A hit is bit-identical to the first computation.
    for (a, b) in first.iter().zip(&again) {
        assert_eq!(
            a.0.iter().map(|x| x.to_bits()).collect::<Vec<_>>(),
            b.0.iter().map(|x| x.to_bits()).collect::<Vec<_>>()
        );
        assert_eq!((a.1, a.2), (b.1, b.2));
    }
    let (_, s) = engine.reuse_cache_stats();
    assert_eq!((s.hits, s.entries), (PASSAGES.len() as u64, PASSAGES.len()));
    // Changing the gate must drop cached results computed under the old setting.
    engine.set_activation_gate(ActivationGate::default());
    assert_eq!(engine.reuse_cache_stats().1.entries, 0);
    // With the cache emptied, a fresh computation equals the cached one (determinism of the uncached path).
    let fresh = engine.embed_text(PASSAGES[0]).unwrap();
    assert_eq!(fresh.0, first[0].0);
    println!(
        "NNS_REUSE_RESULT {{\"kind\":\"text\",\"inputs\":{},\"miss_ms\":{miss_ms:.1},\"hit_ms\":{hit_ms:.3},\"speedup\":{:.0},\"bytes\":{},\"bit_identical\":true}}",
        PASSAGES.len(),
        miss_ms / hit_ms.max(1e-3),
        s.bytes
    );
}

/// A deterministic test picture: smooth colour gradients with a checkerboard, `w` x `h`.
fn picture(w: u32, h: u32, seed: u32) -> Rgb {
    let mut pixels = Vec::with_capacity((w * h * 3) as usize);
    for y in 0..h {
        for x in 0..w {
            let c = ((x / 32 + y / 32 + seed) % 2) as u8 * 60;
            pixels.push(((x * 255 / w) as u8).wrapping_add(c));
            pixels.push(((y * 255 / h) as u8).wrapping_add(c));
            pixels.push(((seed * 40) as u8).wrapping_add(c));
        }
    }
    Rgb {
        width: w,
        height: h,
        pixels,
    }
}

#[test]
fn real_image_embedding_reuse_is_exact() {
    let Some(path) = std::env::var_os("NEXUS_NNS_VISION_MODEL").map(PathBuf::from) else {
        eprintln!("SKIPPED: NEXUS_NNS_VISION_MODEL is not set");
        return;
    };
    let engine = NexusEngine::load(&path, None).unwrap();
    assert!(engine.supports_vision());
    engine.set_reuse_caches(true);
    let (a, b) = (picture(640, 480, 1), picture(640, 480, 2));
    // Build the encoder outside the timing (first use loads the vision tensors).
    let warm = picture(64, 64, 9);
    engine.encode_image(&warm).unwrap();
    let t = Instant::now();
    let a1 = engine.encode_image(&a).unwrap();
    let miss_ms = ms(t);
    let b1 = engine.encode_image(&b).unwrap();
    let t = Instant::now();
    let a2 = engine.encode_image(&a).unwrap();
    let hit_ms = ms(t);
    assert_eq!(a1, a2, "a hit must return the same soft tokens");
    assert_ne!(a1, b1, "different pictures must not share an entry");
    // One changed pixel is a different picture.
    let mut a_px = a.clone();
    a_px.pixels[0] ^= 1;
    let t = Instant::now();
    let a3 = engine.encode_image(&a_px).unwrap();
    let changed_ms = ms(t);
    assert_ne!(a1, a3);
    let (s, _) = engine.reuse_cache_stats();
    assert_eq!(s.hits, 1);
    println!(
        "NNS_REUSE_RESULT {{\"kind\":\"image\",\"tokens\":{},\"miss_ms\":{miss_ms:.1},\"hit_ms\":{hit_ms:.3},\"one_pixel_changed_ms\":{changed_ms:.1},\"speedup\":{:.0},\"bytes\":{},\"bit_identical\":true}}",
        a1.len(),
        miss_ms / hit_ms.max(1e-3),
        s.bytes
    );
}

#[test]
fn real_whisper_skips_silent_windows() {
    let (Some(dir), Some(wav)) = (
        std::env::var_os("NEXUS_NNS_WHISPER_DIR").map(PathBuf::from),
        std::env::var_os("NEXUS_NNS_SPEECH_WAV").map(PathBuf::from),
    ) else {
        eprintln!("SKIPPED: NEXUS_NNS_WHISPER_DIR / NEXUS_NNS_SPEECH_WAV are not set");
        return;
    };
    use nexus_runtime::speech_asr_candle::{decode_wav_to_mono_16k, Task, WhisperAsr};
    let speech = decode_wav_to_mono_16k(&std::fs::read(wav).unwrap())
        .unwrap()
        .samples;
    let win = 30 * 16_000;
    assert!(
        speech.len() < win,
        "use a recording shorter than 30 seconds"
    );
    // Four windows: speech, silence, speech, faint room noise (about -66 dBFS).
    let mut pcm = Vec::with_capacity(4 * win);
    pcm.extend_from_slice(&speech);
    pcm.resize(win, 0.0);
    pcm.resize(2 * win, 0.0);
    pcm.extend_from_slice(&speech);
    pcm.resize(3 * win, 0.0);
    let mut state = 0x1234_5678u32;
    pcm.extend((0..win).map(|_| {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        (state as f32 / u32::MAX as f32 - 0.5) * 0.001
    }));
    let mut asr = WhisperAsr::load(&dir).unwrap();
    asr.skip_silent_windows = false;
    let t = Instant::now();
    let full = asr.run(&pcm, Some("en"), Task::Transcribe, false).unwrap();
    let full_ms = ms(t);
    asr.skip_silent_windows = true;
    let t = Instant::now();
    let skip = asr.run(&pcm, Some("en"), Task::Transcribe, false).unwrap();
    let skip_ms = ms(t);
    assert_eq!(full.windows_skipped, 0);
    assert_eq!(
        skip.windows_skipped, 2,
        "the silent and the noise window are skipped, speech is kept"
    );
    // The speech windows give the same text either way.
    let speech_only = asr
        .run(&speech, Some("en"), Task::Transcribe, false)
        .unwrap();
    assert!(
        skip.text.contains(speech_only.text.trim()),
        "speech text must survive skipping"
    );
    let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    println!(
        "NNS_REUSE_RESULT {{\"kind\":\"asr\",\"windows\":4,\"skipped\":{},\"full_ms\":{full_ms:.0},\"skip_ms\":{skip_ms:.0},\"full_text\":\"{}\",\"skip_text\":\"{}\"}}",
        skip.windows_skipped,
        esc(&full.text),
        esc(&skip.text)
    );
}
