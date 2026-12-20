// =============================================================================
// @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
// File: crates/nexus-runtime/tests/vision_qwen2vl_real.rs
// Scope: plan stage NRT-5 (more vision families, docs/roadmap/NATIVE-RUNTIME-PLAN.md).
// Purpose: On a real Qwen2-VL GGUF with its llama.cpp `qwen2vl_merger` projector, prove that the native vision
//          tower (dynamic resolution, 2-D RoPE, 2 x 2 merger), the ChatML picture markers and multimodal RoPE in
//          the text model answer about pictures:
//            - the model loads directly with its projector; the token count follows the picture size;
//            - answers are grounded on two pictures (greedy decoding);
//            - with `NEXUS_QWEN2VL_PROMPT_OUT` the prompt ids, picture start and grid are written for the
//              reference script; with `NEXUS_QWEN2VL_REF` the soft tokens and the logits after the prompt are
//              compared with an independent float64 NumPy implementation of the Hugging Face formulas
//              (`qwen2vl_ref.py`), which checks the tower, the placement and the M-RoPE positions.
//          Skipped when `NEXUS_REAL_QWEN2VL_GGUF` is not set.
// Inputs: `NEXUS_REAL_QWEN2VL_GGUF` (model GGUF; the `mmproj-*.gguf` next to it is picked up),
//         `NEXUS_REAL_PICS` (folder with `bee.png` and `coco.png`), optional `NEXUS_QWEN2VL_PROMPT_OUT`,
//         `NEXUS_QWEN2VL_REF`.
// Trust boundaries: local files opened read-only; pictures go through the bounded PNG decoder.
// Security controls exercised: CWE-20 / CWE-754 (projector shape checks), CWE-400 (pixel budget).
// Dependencies: nexus_runtime, nexus_ollama, serde_json.
// =============================================================================

use nexus_ollama::{open_direct, DirectLoadOptions};
use nexus_runtime::image_codec::decode_png_rgb;
use nexus_runtime::{ChatMessageInput, GenParams, NexusEngine, SpecOptions};
use std::path::PathBuf;

fn engine() -> Option<NexusEngine> {
    let path = std::env::var("NEXUS_REAL_QWEN2VL_GGUF").ok()?;
    let file = open_direct(std::path::Path::new(&path), &DirectLoadOptions::default()).unwrap();
    Some(NexusEngine::from_direct_file(file, None).unwrap())
}

fn pic(name: &str) -> nexus_runtime::image_codec::Rgb {
    let dir = PathBuf::from(
        std::env::var("NEXUS_REAL_PICS").expect("NEXUS_REAL_PICS names the picture folder"),
    );
    decode_png_rgb(&std::fs::read(dir.join(name)).unwrap()).unwrap()
}

fn user(q: &str) -> Vec<ChatMessageInput> {
    vec![ChatMessageInput {
        role: "user".into(),
        content: q.into(),
    }]
}

const QUESTION: &str = "Describe this image in one sentence.";

#[test]
fn qwen2vl_reads_pictures_natively() {
    let Some(engine) = engine() else {
        eprintln!("skipped: NEXUS_REAL_QWEN2VL_GGUF not set");
        return;
    };
    let v = engine.manifest().architecture.variant.clone();
    assert_eq!(
        v.vision.as_ref().map(|s| s.projector.as_str()),
        Some("qwen2vl_merger")
    );
    assert!(v.mrope_sections.is_some());
    assert!(!engine.image_tokens_bidirectional());
    // 640 x 480 under the 560^2 budget: a 4:3 grid of merged tokens, fewer than a square picture's 400.
    let n = engine.image_token_count(&pic("coco.png")).unwrap();
    assert!(n > 100 && n < 400, "{n}");
    let params = GenParams {
        max_tokens: 40,
        temperature: 0.0,
        ..GenParams::default()
    };
    for (name, q, any_of) in [
        ("coco.png", QUESTION, &["cat", "cats"][..]),
        (
            "bee.png",
            "What color is the big flower?",
            &["pink", "purple"][..],
        ),
        // Whole words only: an earlier run answered "beetle", which a substring check on "bee" wrongly accepted.
        (
            "bee.png",
            "What animal is on the flower?",
            &["bee", "bees", "bumblebee", "insect"][..],
        ),
    ] {
        let t0 = std::time::Instant::now();
        let r = engine
            .generate_chat_images(&user(q), &[(0, pic(name))], &params, |_, _| true)
            .unwrap();
        eprintln!(
            "{name} / {q:?} -> {:?} ({:.1} s)",
            r.text,
            t0.elapsed().as_secs_f64()
        );
        let low = r.text.to_lowercase();
        let words: Vec<&str> = low.split(|c: char| !c.is_alphanumeric()).collect();
        assert!(any_of.iter().any(|w| words.contains(w)), "{low}");
    }
}

/// Writes the prompt for the reference script, and/or compares with its output.
#[test]
fn soft_tokens_and_logits_match_the_reference() {
    let Some(engine) = engine() else {
        eprintln!("skipped: NEXUS_REAL_QWEN2VL_GGUF not set");
        return;
    };
    let out = std::env::var("NEXUS_QWEN2VL_PROMPT_OUT").ok();
    let refp = std::env::var("NEXUS_QWEN2VL_REF").ok();
    if out.is_none() && refp.is_none() {
        eprintln!("skipped: NEXUS_QWEN2VL_PROMPT_OUT / NEXUS_QWEN2VL_REF not set");
        return;
    }
    let img = pic("coco.png");
    let (ids, spans) = engine
        .chat_prompt_with_images(&user(QUESTION), &[(0, img.clone())])
        .unwrap();
    assert_eq!(spans.len(), 1);
    let grid = spans[0]
        .grid
        .expect("dynamic-resolution picture has a grid");
    if let Some(out) = out {
        let j = serde_json::json!({"ids": ids, "image_start": spans[0].start, "grid": [grid.0, grid.1]});
        std::fs::write(out, serde_json::to_vec(&j).unwrap()).unwrap();
    }
    let Some(refp) = refp else { return };
    let r: serde_json::Value = serde_json::from_slice(&std::fs::read(refp).unwrap()).unwrap();
    assert_eq!(r["grid"], serde_json::json!([grid.0, grid.1]));
    let want: Vec<Vec<f32>> = r["soft_tokens"]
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
    let got = &spans[0].embeds;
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
    eprintln!(
        "soft tokens: {} x {}, max |diff| {max_abs:.5} (largest value {scale:.2})",
        got.len(),
        got[0].len()
    );
    assert!(
        max_abs < 0.01 * scale.max(1.0),
        "soft tokens differ: {max_abs}"
    );
    // Logits after the whole prompt (picture placed, M-RoPE positions applied).
    let mut session = engine
        .begin_session_with_images(ids, spans, &GenParams::default(), SpecOptions::off())
        .unwrap();
    session.prefill(usize::MAX).unwrap();
    let got = session.current_logits().to_vec();
    let want: Vec<f32> = r["last_logits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_f64().unwrap() as f32)
        .collect();
    let argmax = |v: &[f32]| {
        v.iter()
            .enumerate()
            .max_by(|a, b| a.1.total_cmp(b.1))
            .unwrap()
            .0
    };
    let max_abs = got
        .iter()
        .zip(&want)
        .map(|(a, b)| (a - b).abs())
        .fold(0.0f32, f32::max);
    let scale = want.iter().map(|x| x.abs()).fold(0.0f32, f32::max);
    eprintln!(
        "logits: max |diff| {max_abs:.4} (largest {scale:.2}), argmax native {} reference {}",
        argmax(&got),
        argmax(&want)
    );
    assert_eq!(argmax(&got), argmax(&want));
    assert!(max_abs < 0.03 * scale.max(1.0), "logits differ: {max_abs}");
}
