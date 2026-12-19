// =============================================================================
// File: crates/nexus-runtime/tests/vision_smolvlm_real.rs
// Scope: plan stage NRT-5 (more vision families, docs/roadmap/NATIVE-RUNTIME-PLAN.md).
// Purpose: On a real SmolVLM GGUF with its llama.cpp `idefics3` projector, prove that the native
//          SigLIP encoder + pixel-shuffle projector + SmolVLM chat format answer about pictures:
//            - the model loads directly with its projector and reports a 64-token, causal image span;
//            - the soft tokens of a picture match an independent float64 NumPy reference of the
//              Hugging Face formulas (`NEXUS_SMOLVLM_REF`, written by `idefics3_ref.py`);
//            - answers are grounded: two pictures with known content, greedy decoding;
//            - a text-only chat still works through the same renderer.
//          Skipped when `NEXUS_REAL_SMOLVLM_GGUF` is not set.
// Inputs: `NEXUS_REAL_SMOLVLM_GGUF` (model GGUF; the `mmproj-*.gguf` next to it is picked up),
//         `NEXUS_REAL_PICS` (folder with `bee.png` and `coco.png`), optional `NEXUS_SMOLVLM_REF`.
// Trust boundaries: model and pictures are local files opened read-only; pictures go through the bounded
//          in-tree PNG decoder (`image_codec::decode_png_rgb`).
// Security controls exercised: CWE-20 / CWE-754 (projector shape checks, fail closed), CWE-400 (bounded
//          decoder and encoder geometry).
// Dependencies: nexus_runtime, nexus_ollama, serde_json (reference file).
// =============================================================================

use nexus_ollama::{open_direct, DirectLoadOptions};
use nexus_runtime::image_codec::decode_png_rgb;
use nexus_runtime::{ChatMessageInput, GenParams, NexusEngine};
use std::path::PathBuf;

fn engine() -> Option<NexusEngine> {
    let path = std::env::var("NEXUS_REAL_SMOLVLM_GGUF").ok()?;
    let file = open_direct(std::path::Path::new(&path), &DirectLoadOptions::default()).unwrap();
    Some(NexusEngine::from_direct_file(file, None).unwrap())
}

fn pic(name: &str) -> nexus_runtime::image_codec::Rgb {
    let dir = PathBuf::from(
        std::env::var("NEXUS_REAL_PICS").expect("NEXUS_REAL_PICS names the picture folder"),
    );
    decode_png_rgb(&std::fs::read(dir.join(name)).unwrap()).unwrap()
}

fn ask(engine: &NexusEngine, picture: &str, question: &str) -> String {
    let msgs = vec![ChatMessageInput {
        role: "user".into(),
        content: question.into(),
    }];
    let params = GenParams {
        max_tokens: 40,
        temperature: 0.0,
        ..GenParams::default()
    };
    let t0 = std::time::Instant::now();
    let r = engine
        .generate_chat_images(&msgs, &[(0, pic(picture))], &params, |_, _| true)
        .unwrap();
    eprintln!(
        "{picture} / {question:?} -> {:?} ({:.1} s)",
        r.text,
        t0.elapsed().as_secs_f64()
    );
    r.text
}

#[test]
fn smolvlm_reads_pictures_natively() {
    let Some(engine) = engine() else {
        eprintln!("skipped: NEXUS_REAL_SMOLVLM_GGUF not set");
        return;
    };
    let v = engine
        .manifest()
        .architecture
        .variant
        .vision
        .clone()
        .expect("the mmproj next to the model is used");
    assert_eq!(v.projector, "idefics3");
    assert_eq!(engine.image_tokens(), Some(64));
    assert!(
        !engine.image_tokens_bidirectional(),
        "SmolVLM image tokens are causal"
    );

    let a = ask(&engine, "coco.png", "Describe this image briefly.").to_lowercase();
    assert!(a.contains("cat"), "{a}");
    let b = ask(&engine, "bee.png", "What color is the big flower?").to_lowercase();
    assert!(b.contains("pink"), "{b}");
    let c = ask(&engine, "bee.png", "What animal is on the flower?").to_lowercase();
    assert!(c.contains("insect") || c.contains("bee"), "{c}");

    // Text-only chat goes through the same SmolVLM renderer.
    let msgs = vec![ChatMessageInput {
        role: "user".into(),
        content: "What is 2 + 3?".into(),
    }];
    let r = engine
        .generate_chat(
            &msgs,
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

/// Soft tokens against the independent NumPy reference (float64, Hugging Face formulas), when given.
#[test]
fn soft_tokens_match_the_reference() {
    let (Some(engine), Ok(refp)) = (engine(), std::env::var("NEXUS_SMOLVLM_REF")) else {
        eprintln!("skipped: NEXUS_REAL_SMOLVLM_GGUF or NEXUS_SMOLVLM_REF not set");
        return;
    };
    let r: serde_json::Value = serde_json::from_slice(&std::fs::read(refp).unwrap()).unwrap();
    let want: Vec<Vec<f32>> = r["tokens"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            row.as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_f64().unwrap() as f32)
                .collect()
        })
        .collect();
    let got = engine
        .encode_image(&pic(r["picture"].as_str().unwrap()))
        .unwrap();
    assert_eq!((got.len(), got[0].len()), (want.len(), want[0].len()));
    let scale = want
        .iter()
        .flatten()
        .map(|x| x.abs())
        .fold(0.0f32, f32::max);
    let max_abs = got
        .iter()
        .flatten()
        .zip(want.iter().flatten())
        .map(|(a, b)| (a - b).abs())
        .fold(0.0f32, f32::max);
    // Cosine per token: the direction the text model sees.
    let worst_cos = got
        .iter()
        .zip(&want)
        .map(|(a, b)| {
            let dot: f32 = a.iter().zip(b).map(|(x, y)| x * y).sum();
            let na: f32 = a.iter().map(|x| x * x).sum::<f32>().sqrt();
            let nb: f32 = b.iter().map(|x| x * x).sum::<f32>().sqrt();
            dot / (na * nb)
        })
        .fold(1.0f32, f32::min);
    eprintln!("reference: {} tokens, max |diff| {max_abs:.5} (largest value {scale:.2}), worst cosine {worst_cos:.6}", got.len());
    assert!(worst_cos > 0.9999, "worst cosine {worst_cos}");
    assert!(
        max_abs < 0.01 * scale.max(1.0),
        "max |diff| {max_abs} too large"
    );
}
