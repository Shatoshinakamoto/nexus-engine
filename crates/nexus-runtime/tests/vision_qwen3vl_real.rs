// =============================================================================
// Security references in this file: CWE-20, CWE-754, CWE-400 (cited in the comments below).
//
// File: crates/nexus-runtime/tests/vision_qwen3vl_real.rs
// Scope: PRC-18 (NRT-5 leftover): Qwen3-VL vision, docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md.
// Purpose: On a real Qwen3-VL `.nexus` (converted from the llama.cpp GGUF + `qwen3vl_merger` mmproj), prove that
//          the native path
//            - writes the same prompt ids as Hugging Face's `Qwen3VLProcessor` for a picture and a question;
//            - computes the soft tokens AND the three DeepStack token lists of Hugging Face's `Qwen3VLVisionModel`
//              run in float64 on the same weights and pixels (`NEXUS_QWEN3VL_REF`, written by qwen3vl_ref.py), on
//              a 384 x 256 picture (a smart_resize fixed point, so no resampling is compared);
//            - gives the same 48-token greedy answer as Hugging Face `Qwen3VLForConditionalGeneration` in float32 on
//              the same GGUF weights (`NEXUS_QWEN3VL_TEXT_REF`, qwen3vl_text_ref.py), which covers the DeepStack
//              features added to the first text layers and the interleaved M-RoPE positions of picture tokens;
//            - answers grounded questions about two pictures, greedy.
//          Skipped when `NEXUS_REAL_QWEN3VL` is not set.
// Inputs: model and pictures are local files opened read-only (`NEXUS_REAL_PICS`: shapes-384x256.png,
//         squares-wide.png); pictures go through the bounded PNG decoder.
// Security controls exercised: CWE-20 / CWE-754 (projector layout and DeepStack layers checked at load, DeepStack
//          shapes checked before the text model reads them), CWE-400 (pixel budget).
// Dependencies: nexus_runtime, serde_json (reference file).
// =============================================================================

use nexus_runtime::image_codec::decode_png_rgb;
use nexus_runtime::{ChatMessageInput, GenParams, NexusEngine};
use std::path::PathBuf;

const QUESTION: &str = "Name each shape in this picture with its colour.";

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
        max_tokens: 48,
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
    r.text.to_lowercase()
}

fn rows(v: &serde_json::Value) -> Vec<Vec<f64>> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|r| {
            r.as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_f64().unwrap())
                .collect()
        })
        .collect()
}

/// Max |diff| and value range of `got` against `want`.
fn compare(got: &[Vec<f32>], want: &[Vec<f64>]) -> (f64, f64) {
    assert_eq!(got.len(), want.len());
    let range = want.iter().flatten().fold(0f64, |m, x| m.max(x.abs()));
    let d = got
        .iter()
        .zip(want)
        .flat_map(|(a, b)| a.iter().zip(b).map(|(x, y)| (*x as f64 - y).abs()))
        .fold(0f64, f64::max);
    (d, range)
}

#[test]
fn qwen3vl_matches_reference_and_reads_pictures() {
    let Ok(path) = std::env::var("NEXUS_REAL_QWEN3VL") else {
        eprintln!("skipped: NEXUS_REAL_QWEN3VL not set");
        return;
    };
    let engine = NexusEngine::load(&path, None).unwrap();
    let arch = &engine.manifest().architecture;
    let v = arch
        .variant
        .vision
        .clone()
        .expect("vision projector converted");
    assert_eq!(v.projector, "qwen3vl_merger");
    assert_eq!(v.deepstack, vec![5, 11, 17]);
    assert!(arch.variant.mrope_interleaved);

    if let Ok(refp) = std::env::var("NEXUS_QWEN3VL_REF") {
        let r: serde_json::Value = serde_json::from_slice(&std::fs::read(refp).unwrap()).unwrap();
        let img = pic("shapes-384x256.png");
        let msgs = vec![ChatMessageInput {
            role: "user".into(),
            content: QUESTION.into(),
        }];
        let (ids, spans) = engine.chat_prompt_with_images(&msgs, &[(0, img)]).unwrap();
        let want_ids: Vec<u32> = r["ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_u64().unwrap() as u32)
            .collect();
        assert_eq!(ids, want_ids, "prompt ids differ from Qwen3VLProcessor");
        let sp = &spans[0];
        let grid = sp.grid.expect("dynamic-resolution grid");
        assert_eq!(
            grid,
            (
                r["rows"].as_u64().unwrap() as usize,
                r["cols"].as_u64().unwrap() as usize
            )
        );
        let (d, range) = compare(&sp.embeds, &rows(&r["tokens"]));
        eprintln!(
            "prompt {} ids equal; soft tokens {}x{}: max |diff| {d:.3e}, range {range:.3}",
            ids.len(),
            grid.0,
            grid.1
        );
        assert!(
            d < 1e-3 * range,
            "soft tokens differ from the reference by {d}"
        );
        let want_deep = r["deepstack"].as_array().unwrap();
        assert_eq!(sp.deepstack.len(), want_deep.len());
        for (k, (got, want)) in sp.deepstack.iter().zip(want_deep).enumerate() {
            let (d, range) = compare(got, &rows(want));
            eprintln!("deepstack {k}: max |diff| {d:.3e}, range {range:.3}");
            assert!(
                d < 1e-3 * range,
                "deepstack {k} differs from the reference by {d}"
            );
        }
    }

    let a = ask(&engine, "shapes-384x256.png", QUESTION);
    // End to end against Hugging Face `Qwen3VLForConditionalGeneration` in float32 with the same GGUF weights
    // (`NEXUS_QWEN3VL_TEXT_REF`, qwen3vl_text_ref.py): the same 48-token greedy answer exercises DeepStack and the
    // interleaved M-RoPE of the picture tokens.
    if let Ok(refp) = std::env::var("NEXUS_QWEN3VL_TEXT_REF") {
        let r: serde_json::Value = serde_json::from_slice(&std::fs::read(refp).unwrap()).unwrap();
        let want = r["answer"].as_str().unwrap().to_lowercase();
        assert_eq!(
            a.trim(),
            want.trim(),
            "greedy answer differs from Hugging Face"
        );
        eprintln!(
            "greedy answer equals the Hugging Face float32 answer ({} chars)",
            want.len()
        );
    }
    let hits = [("circle", "red"), ("square", "blue"), ("triangle", "green")]
        .iter()
        .filter(|(s, c)| {
            (a.contains(s) || (*s == "square" && a.contains("rectangle"))) && a.contains(c)
        })
        .count();
    assert!(hits >= 2, "{a}");
    let b = ask(
        &engine,
        "squares-wide.png",
        "List the colours of the squares from left to right, separated by commas.",
    );
    let found = ["red", "green", "blue", "yellow", "black", "orange"]
        .iter()
        .filter(|c| b.contains(*c))
        .count();
    assert!(found >= 5, "{b}");
}
