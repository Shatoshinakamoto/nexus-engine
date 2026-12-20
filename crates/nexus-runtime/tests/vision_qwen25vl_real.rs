// =============================================================================
// File: crates/nexus-runtime/tests/vision_qwen25vl_real.rs
// Scope: PRC-18 (NRT-5 leftover): Qwen2.5-VL vision, docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md.
// Purpose: On a real Qwen2.5-VL `.nexus` (converted from the llama.cpp GGUF + `qwen2.5vl_merger` mmproj), prove
//          that the native tower (window attention every block but each 8th, RMSNorm, SwiGLU MLP, 2 x 2 merger)
//            - computes the soft tokens of Hugging Face's `Qwen2_5_VisionTransformerPretrainedModel` run in float64
//              on the same weights and pixels (`NEXUS_QWEN25VL_REF`, written by qwen25vl_ref.py), on a 364 x 252
//              picture whose 13 x 9 token grid leaves partial windows on both axes;
//            - answers grounded questions about two pictures, greedy.
//          Skipped when `NEXUS_REAL_QWEN25VL` is not set.
// Inputs: model and pictures are local files opened read-only (`NEXUS_REAL_PICS`: shapes-364x252.png,
//         squares-wide.png); pictures go through the bounded PNG decoder.
// Security controls exercised: CWE-20 / CWE-754 (projector layout and window pattern checked at load),
//          CWE-400 (pixel budget).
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

#[test]
fn qwen25vl_matches_reference_and_reads_pictures() {
    let Ok(path) = std::env::var("NEXUS_REAL_QWEN25VL") else {
        eprintln!("skipped: NEXUS_REAL_QWEN25VL not set");
        return;
    };
    let engine = NexusEngine::load(&path, None).unwrap();
    let v = engine
        .manifest()
        .architecture
        .variant
        .vision
        .clone()
        .expect("vision projector converted");
    assert_eq!(v.projector, "qwen2.5vl_merger");
    assert_eq!(v.window_pattern, Some(8));

    if let Ok(refp) = std::env::var("NEXUS_QWEN25VL_REF") {
        let r: serde_json::Value = serde_json::from_slice(&std::fs::read(refp).unwrap()).unwrap();
        let img = pic("shapes-364x252.png");
        let t0 = std::time::Instant::now();
        let (tokens, grid) = engine.encode_image_span(&img).unwrap();
        let grid = grid.expect("dynamic-resolution grid");
        assert_eq!(
            grid,
            (
                r["rows"].as_u64().unwrap() as usize,
                r["cols"].as_u64().unwrap() as usize
            )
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
        assert_eq!(tokens.len(), want.len());
        let range = want.iter().flatten().fold(0f64, |m, x| m.max(x.abs()));
        let d = tokens
            .iter()
            .zip(&want)
            .flat_map(|(a, b)| a.iter().zip(b).map(|(x, y)| (*x as f64 - y).abs()))
            .fold(0f64, f64::max);
        eprintln!(
            "soft tokens {}x{} vs float64 reference: max |diff| {d:.3e}, range {range:.3} ({:.1} s)",
            grid.0,
            grid.1,
            t0.elapsed().as_secs_f64()
        );
        assert!(
            d < 1e-3 * range,
            "soft tokens differ from the reference by {d}"
        );
    }

    let a = ask(
        &engine,
        "shapes-364x252.png",
        "Name each shape in this picture with its colour.",
    );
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
