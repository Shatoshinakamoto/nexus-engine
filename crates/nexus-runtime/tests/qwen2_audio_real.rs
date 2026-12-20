// =============================================================================
// File: crates/nexus-runtime/tests/qwen2_audio_real.rs
// Scope: PRC-21 (NRT-8 leftover): Qwen2-Audio, docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md.
// Purpose: On a real Qwen2-Audio-7B-Instruct `.nexus` (converted from the llama.cpp GGUF + `qwen2a` mmproj), prove
//          that the native audio path
//            - writes the same prompt ids as Hugging Face's `Qwen2AudioProcessor` (default chat template, one
//              `<|AUDIO|>` per kept soft token) for one clip and a question;
//            - computes the soft tokens of Hugging Face's `Qwen2AudioEncoder` + projector run in float64 on the same
//              weights, with the padding of the 30 s window masked as `Qwen2AudioModel` masks it
//              (`NEXUS_QWEN2A_REF`, written by qwen2a_ref.py);
//            - answers what the speaker says, greedy.
//          Skipped when `NEXUS_REAL_QWEN2A` is not set.
// Inputs: model and clip are local files opened read-only (`NEXUS_REAL_AUDIO`: a 16 kHz mono WAV); the clip goes
//         through the bounded WAV decoder.
// Security controls exercised: CWE-20 / CWE-754 (projector layout checked at load, token count must equal the
//          placeholder run), CWE-400 (clip length cap).
// Dependencies: nexus_runtime, serde_json (reference file).
// =============================================================================

use nexus_runtime::speech_asr_candle::decode_wav_to_mono_16k;
use nexus_runtime::{ChatMessageInput, GenParams, NexusEngine};

const QUESTION: &str = "What does the speaker say?";

fn clip() -> Vec<f32> {
    let p = std::env::var("NEXUS_REAL_AUDIO").expect("NEXUS_REAL_AUDIO names a 16 kHz mono WAV");
    decode_wav_to_mono_16k(&std::fs::read(p).unwrap())
        .unwrap()
        .samples
}

#[test]
fn qwen2_audio_matches_reference_and_listens() {
    let Ok(path) = std::env::var("NEXUS_REAL_QWEN2A") else {
        eprintln!("skipped: NEXUS_REAL_QWEN2A not set");
        return;
    };
    let engine = NexusEngine::load(&path, None).unwrap();
    let a = engine
        .manifest()
        .architecture
        .variant
        .audio
        .clone()
        .expect("audio projector converted");
    assert_eq!(a.projector, "qwen2a");
    let pcm = clip();
    let msgs = vec![ChatMessageInput {
        role: "user".into(),
        content: QUESTION.into(),
    }];

    if let Ok(refp) = std::env::var("NEXUS_QWEN2A_REF") {
        let r: serde_json::Value = serde_json::from_slice(&std::fs::read(refp).unwrap()).unwrap();
        // Prompt ids: identical to the reference processor (the soft-token run included).
        let want_ids: Vec<u32> = r["ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_u64().unwrap() as u32)
            .collect();
        let n = r["n_tokens"].as_u64().unwrap() as usize;
        assert_eq!(
            engine.audio_token_count(pcm.len()).unwrap(),
            n,
            "soft-token count"
        );
        let t0 = std::time::Instant::now();
        let (ids, spans) = engine
            .chat_prompt_with_audio(&msgs, &[(0, pcm.clone())])
            .unwrap();
        assert_eq!(ids, want_ids, "prompt ids differ from Qwen2AudioProcessor");
        let got = &spans[0].embeds;
        let want: Vec<Vec<f64>> = r["tokens"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| {
                row.as_array()
                    .unwrap()
                    .iter()
                    .map(|x| x.as_f64().unwrap())
                    .collect()
            })
            .collect();
        assert_eq!(got.len(), want.len());
        let range = want.iter().flatten().fold(0f64, |m, x| m.max(x.abs()));
        let d = got
            .iter()
            .zip(&want)
            .flat_map(|(a, b)| a.iter().zip(b).map(|(x, y)| (*x as f64 - y).abs()))
            .fold(0f64, f64::max);
        eprintln!(
            "prompt {} ids equal; {} soft tokens vs float64 reference: max |diff| {d:.3e}, range {range:.3} ({:.1} s)",
            ids.len(),
            got.len(),
            t0.elapsed().as_secs_f64()
        );
        let worst_cos = got
            .iter()
            .zip(&want)
            .map(|(a, b)| {
                let dot: f64 = a.iter().zip(b).map(|(x, y)| *x as f64 * y).sum();
                let na: f64 = a.iter().map(|x| (*x as f64).powi(2)).sum::<f64>().sqrt();
                let nb: f64 = b.iter().map(|x| x * x).sum::<f64>().sqrt();
                dot / (na * nb)
            })
            .fold(1f64, f64::min);
        eprintln!("worst token cosine {worst_cos:.7}");
        // Same bar as the Voxtral tower (32 float32 blocks against float64): 1% of the range, cosine > 0.9999.
        assert!(
            d < 1e-2 * range,
            "soft tokens differ from the reference by {d}"
        );
        assert!(worst_cos > 0.9999, "worst cosine {worst_cos}");
        // Log-mel features of the first frames against WhisperFeatureExtractor.
        let (mel, frames) = engine.audio_features(&pcm).unwrap();
        let fm: Vec<Vec<f64>> = r["features"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| {
                row.as_array()
                    .unwrap()
                    .iter()
                    .map(|x| x.as_f64().unwrap())
                    .collect()
            })
            .collect();
        let md = fm
            .iter()
            .enumerate()
            .flat_map(|(bin, row)| row.iter().enumerate().map(move |(f, y)| (bin, f, *y)))
            .map(|(bin, f, y)| (mel[bin * frames + f] as f64 - y).abs())
            .fold(0f64, f64::max);
        eprintln!("log-mel first {} frames: max |diff| {md:.3e}", fm[0].len());
        assert!(md < 1e-3, "log-mel differs by {md}");
    }

    let params = GenParams {
        max_tokens: 48,
        temperature: 0.0,
        ..GenParams::default()
    };
    let t0 = std::time::Instant::now();
    let r = engine
        .generate_chat_audio(&msgs, &[(0, pcm)], &params, |_, _| true)
        .unwrap();
    eprintln!(
        "{QUESTION:?} -> {:?} ({:.1} s)",
        r.text,
        t0.elapsed().as_secs_f64()
    );
    let t = r.text.to_lowercase();
    let hits = ["country", "ask", "what you can do"]
        .iter()
        .filter(|w| t.contains(*w))
        .count();
    assert!(hits >= 2, "{t}");
}
