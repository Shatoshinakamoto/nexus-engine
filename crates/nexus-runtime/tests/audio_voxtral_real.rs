// =============================================================================
// @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
// File: crates/nexus-runtime/tests/audio_voxtral_real.rs
// Scope: plan stage NRT-8 (audio-in LLMs, docs/roadmap/NATIVE-RUNTIME-PLAN.md).
// Purpose: On a real Voxtral Mini GGUF with its llama.cpp `voxtral` audio projector, prove that the native
//          Whisper-style front end and encoder + frame-stacking projector + Voxtral chat format answer about
//          speech:
//            - the model loads directly with its projector and reports 375 soft tokens per 30 s window;
//            - log-mel features and soft tokens of a clip match an independent float64 NumPy reference of the
//              Hugging Face formulas (`NEXUS_VOXTRAL_REF`, a folder written by `voxtral_ref.py`);
//            - answers are grounded: a spoken sentence with known content, greedy decoding;
//            - a text-only chat still works through the same renderer.
//          Skipped when `NEXUS_REAL_VOXTRAL_GGUF` is not set.
// Inputs: `NEXUS_REAL_VOXTRAL_GGUF` (model GGUF; the `mmproj-*.gguf` next to it is picked up),
//         `NEXUS_REAL_AUDIO` (a 16 kHz WAV of the sentence "And so my fellow Americans, ask not what your country
//         can do for you, ask what you can do for your country."), optional `NEXUS_VOXTRAL_REF`.
// Trust boundaries: model and audio are local files opened read-only; audio goes through the bounded in-tree WAV
//          decoder (`speech_asr_candle::decode_wav_to_mono_16k`).
// Security controls exercised: CWE-20 / CWE-754 (projector shape checks, fail closed), CWE-400 (clip length and
//          count caps).
// Dependencies: nexus_runtime, nexus_ollama.
// =============================================================================

use nexus_ollama::{open_direct, DirectLoadOptions};
use nexus_runtime::speech_asr_candle::decode_wav_to_mono_16k;
use nexus_runtime::{ChatMessageInput, GenParams, NexusEngine};
use std::path::PathBuf;

fn engine() -> Option<NexusEngine> {
    let path = std::env::var("NEXUS_REAL_VOXTRAL_GGUF").ok()?;
    let file = open_direct(std::path::Path::new(&path), &DirectLoadOptions::default()).unwrap();
    Some(NexusEngine::from_direct_file(file, None).unwrap())
}

fn clip() -> Vec<f32> {
    let p = PathBuf::from(
        std::env::var("NEXUS_REAL_AUDIO").expect("NEXUS_REAL_AUDIO names the WAV clip"),
    );
    decode_wav_to_mono_16k(&std::fs::read(p).unwrap())
        .unwrap()
        .samples
}

fn user(text: &str) -> Vec<ChatMessageInput> {
    vec![ChatMessageInput {
        role: "user".into(),
        content: text.into(),
    }]
}

fn ask(engine: &NexusEngine, question: &str) -> String {
    let params = GenParams {
        max_tokens: 48,
        temperature: 0.0,
        ..GenParams::default()
    };
    let t0 = std::time::Instant::now();
    let r = engine
        .generate_chat_audio(&user(question), &[(0, clip())], &params, |_, _| true)
        .unwrap();
    eprintln!(
        "{question:?} -> {:?} ({:.1} s)",
        r.text,
        t0.elapsed().as_secs_f64()
    );
    r.text.to_lowercase()
}

/// Whole-word check (a substring check once accepted "beetle" for "bee" in the vision tests).
fn has_word(text: &str, word: &str) -> bool {
    text.split(|c: char| !c.is_alphanumeric())
        .any(|w| w == word)
}

#[test]
fn voxtral_listens_natively() {
    let Some(engine) = engine() else {
        eprintln!("skipped: NEXUS_REAL_VOXTRAL_GGUF not set");
        return;
    };
    let a = engine
        .manifest()
        .architecture
        .variant
        .audio
        .clone()
        .expect("the mmproj next to the model is used");
    assert_eq!(a.projector, "voxtral");
    assert!(engine.has_audio_encoder());
    assert_eq!(engine.audio_token_count(11 * 16_000).unwrap(), 375);
    assert_eq!(engine.audio_token_count(31 * 16_000).unwrap(), 750);
    // SECURITY: empty and over-long clips are refused before any encoder work (CWE-400).
    assert!(engine.audio_token_count(0).is_err());
    assert!(engine.audio_token_count(121 * 16_000).is_err());

    let t = ask(
        &engine,
        "What does the speaker ask people not to do? Answer briefly.",
    );
    assert!(has_word(&t, "country"), "{t}");
    let w = ask(&engine, "Transcribe this audio exactly.");
    for word in ["fellow", "americans", "ask", "country"] {
        assert!(has_word(&w, word), "missing {word:?} in {w}");
    }

    // Text-only chat goes through the same Voxtral renderer.
    let r = engine
        .generate_chat(
            &user("What is 2 + 3? Answer with the number."),
            &GenParams {
                max_tokens: 16,
                temperature: 0.0,
                ..GenParams::default()
            },
            |_, _| true,
        )
        .unwrap();
    eprintln!("text chat -> {:?}", r.text);
    assert!(r.text.contains('5'), "{:?}", r.text);
}

fn read_f32(path: PathBuf) -> Vec<f32> {
    std::fs::read(path)
        .unwrap()
        .as_chunks::<4>()
        .0
        .iter()
        .map(|b| f32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .collect()
}

/// Log-mel features and soft tokens against the independent NumPy reference (float64), when given.
#[test]
fn features_and_tokens_match_the_reference() {
    let (Some(engine), Ok(dir)) = (engine(), std::env::var("NEXUS_VOXTRAL_REF")) else {
        eprintln!("skipped: NEXUS_REAL_VOXTRAL_GGUF or NEXUS_VOXTRAL_REF not set");
        return;
    };
    let dir = PathBuf::from(dir);
    let pcm = clip();
    let (mel, frames) = engine.audio_features(&pcm).unwrap();
    let want_mel = read_f32(dir.join("mel.f32"));
    assert_eq!(mel.len(), want_mel.len());
    let mel_diff = mel
        .iter()
        .zip(&want_mel)
        .map(|(a, b)| (a - b).abs())
        .fold(0.0f32, f32::max);
    eprintln!(
        "log-mel: {} x {frames}, max |diff| {mel_diff:.6}",
        mel.len() / frames
    );
    assert!(mel_diff < 1e-3, "log-mel max |diff| {mel_diff}");

    let got = engine.encode_audio(&pcm).unwrap();
    let want = read_f32(dir.join("tokens.f32"));
    let width = got[0].len();
    assert_eq!(got.len() * width, want.len());
    let want: Vec<&[f32]> = want.chunks_exact(width).collect();
    let scale = want
        .iter()
        .flat_map(|r| r.iter())
        .map(|x| x.abs())
        .fold(0.0f32, f32::max);
    let max_abs = got
        .iter()
        .flatten()
        .zip(want.iter().flat_map(|r| r.iter()))
        .map(|(a, b)| (a - b).abs())
        .fold(0.0f32, f32::max);
    let worst_cos = got
        .iter()
        .zip(&want)
        .map(|(a, b)| {
            let dot: f32 = a.iter().zip(b.iter()).map(|(x, y)| x * y).sum();
            let na: f32 = a.iter().map(|x| x * x).sum::<f32>().sqrt();
            let nb: f32 = b.iter().map(|x| x * x).sum::<f32>().sqrt();
            dot / (na * nb)
        })
        .fold(1.0f32, f32::min);
    eprintln!("tokens: {} x {width}, max |diff| {max_abs:.5} (largest value {scale:.2}), worst cosine {worst_cos:.6}", got.len());
    assert!(worst_cos > 0.9999, "worst cosine {worst_cos}");
    assert!(
        max_abs < 0.01 * scale.max(1.0),
        "max |diff| {max_abs} too large"
    );
}
