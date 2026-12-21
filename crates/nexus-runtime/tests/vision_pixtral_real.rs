// =============================================================================
// Security references in this file: CWE-20, CWE-754, CWE-400, CWE-74 (cited in the comments below).
//
// File: crates/nexus-runtime/tests/vision_pixtral_real.rs
// Scope: PRC-18 (NRT-5 leftover): Pixtral vision, docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md.
// Purpose: On the real Pixtral 12B GGUF (llama text model, Q4_K_M) with its `pixtral` mmproj beside it, loaded
//          directly (no conversion; `NEXUS_KQUANT_NATIVE=1` for the K-quant kernels), prove that the native path
//            - writes the same prompt ids as Hugging Face's `PixtralProcessor` for a picture and a question
//              (`[IMG]` rows, `[IMG_BREAK]` between rows, `[IMG_END]`), and the same ids for a text-only chat with
//              a system turn (system text on the last user turn);
//            - computes the span (projected patch tokens plus the `[IMG_BREAK]` rows) of Hugging Face's
//              `PixtralVisionModel` + Llava projector run in float64 on the same weights and pixels
//              (`NEXUS_PIXTRAL_REF`, written by pixtral_ref.py), on a 384 x 256 picture (whole patches, so no
//              resampling is compared);
//            - answers a grounded question about the picture, greedy, with the same text llama.cpp's
//              `llama-mtmd-cli` writes for the same GGUF pair at temperature 0 (`NEXUS_PIXTRAL_REF_ANSWER`, a text
//              file; llama.cpp is used here as an independent reference only, never as the runtime).
//          Skipped when `NEXUS_REAL_PIXTRAL` is not set.
// Inputs: model and pictures are local files opened read-only (`NEXUS_REAL_PICS`: shapes-384x256.png); pictures
//         go through the bounded PNG decoder.
// Security controls exercised: CWE-20 / CWE-754 (projector layout checked at load, span length checked against the
//          placeholders), CWE-400 (span budget), CWE-74 (markers are control ids, never parsed from text).
// Dependencies: nexus_runtime, serde_json (reference file).
// =============================================================================

use nexus_runtime::image_codec::decode_png_rgb;
use nexus_runtime::{ChatMessageInput, GenParams, NexusEngine};
use std::path::PathBuf;

fn pic(name: &str) -> nexus_runtime::image_codec::Rgb {
    let dir = PathBuf::from(
        std::env::var("NEXUS_REAL_PICS").expect("NEXUS_REAL_PICS names the picture folder"),
    );
    decode_png_rgb(&std::fs::read(dir.join(name)).unwrap()).unwrap()
}

fn msg(role: &str, content: &str) -> ChatMessageInput {
    ChatMessageInput {
        role: role.into(),
        content: content.into(),
    }
}

fn ids_of(v: &serde_json::Value) -> Vec<u32> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_u64().unwrap() as u32)
        .collect()
}

#[test]
fn pixtral_matches_reference_and_reads_a_picture() {
    let Ok(path) = std::env::var("NEXUS_REAL_PIXTRAL") else {
        eprintln!("skipped: NEXUS_REAL_PIXTRAL not set");
        return;
    };
    let t0 = std::time::Instant::now();
    let engine = NexusEngine::load(&path, None).unwrap();
    eprintln!("loaded in {:.1} s", t0.elapsed().as_secs_f64());
    let v = engine
        .manifest()
        .architecture
        .variant
        .vision
        .clone()
        .expect("pixtral projector beside the model");
    assert_eq!(v.projector, "pixtral");
    let question;
    if let Ok(refp) = std::env::var("NEXUS_PIXTRAL_REF") {
        let r: serde_json::Value = serde_json::from_slice(&std::fs::read(refp).unwrap()).unwrap();
        question = r["question"].as_str().unwrap().to_string();
        // Text-only chat: system text on the last user turn, replies closed by `</s>`.
        let chat = [
            msg("system", "Answer briefly."),
            msg("user", "Hi there!"),
            msg("assistant", "Hello."),
            msg("user", "What is 2 + 3?"),
        ];
        assert_eq!(
            engine.chat_prompt_token_ids(&chat).unwrap(),
            ids_of(&r["chat_ids"]),
            "text chat ids differ"
        );
        let (ids, spans) = engine
            .chat_prompt_with_images(&[msg("user", &question)], &[(0, pic("shapes-384x256.png"))])
            .unwrap();
        assert_eq!(
            ids,
            ids_of(&r["ids"]),
            "prompt ids differ from PixtralProcessor"
        );
        let (rows, cols) = (
            r["rows"].as_u64().unwrap() as usize,
            r["cols"].as_u64().unwrap() as usize,
        );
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
        let got = &spans[0].embeds;
        assert_eq!(got.len(), rows * cols + rows - 1);
        assert_eq!(got.len(), want.len());
        let range = want.iter().flatten().fold(0f64, |m, x| m.max(x.abs()));
        let (mut d, mut worst_cos) = (0f64, 1f64);
        for (a, b) in got.iter().zip(&want) {
            let (mut dot, mut na, mut nb) = (0f64, 0f64, 0f64);
            for (x, y) in a.iter().zip(b) {
                let x = *x as f64;
                d = d.max((x - y).abs());
                dot += x * y;
                na += x * x;
                nb += y * y;
            }
            worst_cos = worst_cos.min(dot / (na.sqrt() * nb.sqrt()).max(1e-30));
        }
        eprintln!(
            "prompt {} ids equal; span {}x{} (+{} breaks): max |diff| {d:.3e}, range {range:.3}, worst cosine {worst_cos:.7}",
            ids.len(), rows, cols, rows - 1
        );
        assert!(d < 1e-3 * range, "span differs from the reference by {d}");
    } else {
        question = "Name each shape in this picture with its colour.".into();
    }
    let params = GenParams {
        max_tokens: 48,
        temperature: 0.0,
        ..GenParams::default()
    };
    let t1 = std::time::Instant::now();
    let r = engine
        .generate_chat_images(
            &[msg("user", &question)],
            &[(0, pic("shapes-384x256.png"))],
            &params,
            |_, _| true,
        )
        .unwrap();
    eprintln!("answer {:?} ({:.1} s)", r.text, t1.elapsed().as_secs_f64());
    if let Ok(p) = std::env::var("NEXUS_PIXTRAL_REF_ANSWER") {
        let want = std::fs::read_to_string(p).unwrap();
        assert_eq!(
            r.text.trim(),
            want.trim(),
            "greedy answer differs from the llama.cpp reference"
        );
        eprintln!("greedy answer equals the llama.cpp reference answer");
    }
    // The picture holds a red circle, a blue square and a green triangle; the 12B model names the colours.
    let a = r.text.to_lowercase();
    let found = ["red", "blue", "green"]
        .iter()
        .filter(|c| a.contains(*c))
        .count();
    assert!(found >= 2, "{a}");
}
