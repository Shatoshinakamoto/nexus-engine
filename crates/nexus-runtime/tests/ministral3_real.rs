// =============================================================================
// File: crates/nexus-runtime/tests/ministral3_real.rs
// Scope: PRC-18b: Ministral 3 (`mistral3` text architecture + `pixtral` projector with a 2 x 2 patch merger),
//        docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md.
// Purpose: On the real Ministral 3 3B Instruct GGUF (Q8_0) with its mmproj beside it, loaded directly, prove that
//          the native path
//            - writes the same chat ids as Hugging Face's tokenizer + template for a chat with a system turn, and
//              computes the logits of Hugging Face's Ministral3 layers run in float64 on the same weights
//              (`NEXUS_MINISTRAL3_REF`, ministral3_ref.py) at rotary positions 0.. (YaRN) and 16384.. (YaRN plus
//              the Llama-4 attention temperature 1 + 0.1 ln 2);
//            - writes the same prompt ids as Hugging Face's `PixtralProcessor` for a picture and a question, and
//              computes the span (merged patch tokens plus `[IMG_BREAK]` rows) of Hugging Face's
//              `PixtralVisionModel` + `Mistral3MultiModalProjector` in float64 (`NEXUS_MINISTRAL3_VISION_REF`,
//              ministral3_vision_ref.py) on a 392 x 252 picture (whole 28-pixel cells, no resampling);
//            - answers the picture question, greedy, with the text llama.cpp `llama-mtmd-cli` writes at temperature
//              0 for the same files and prompt (`NEXUS_MINISTRAL3_REF_ANSWER`; llama.cpp is an independent
//              reference only, never the runtime), and names the shapes' colours.
//          Skipped when `NEXUS_REAL_MINISTRAL3` is not set.
// Inputs: model, references and pictures are local files opened read-only (`NEXUS_REAL_PICS`: shapes-392x252.png).
// Security controls exercised: CWE-20 / CWE-754 (projector layout checked at load, span length checked against
//          the placeholders), CWE-400 (span budget), CWE-74 (markers are control ids, never parsed from text).
// Dependencies: nexus_runtime, serde_json (reference files).
// =============================================================================

use nexus_runtime::image_codec::decode_png_rgb;
use nexus_runtime::{ChatMessageInput, GenParams, NexusEngine};
use std::path::PathBuf;

fn msg(role: &str, content: &str) -> ChatMessageInput {
    ChatMessageInput {
        role: role.into(),
        content: content.into(),
    }
}

fn json(var: &str) -> Option<serde_json::Value> {
    let p = std::env::var(var).ok()?;
    Some(serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap())
}

fn ids_of(v: &serde_json::Value) -> Vec<u32> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_u64().unwrap() as u32)
        .collect()
}

fn argmax(v: &[f32]) -> usize {
    v.iter()
        .enumerate()
        .max_by(|a, b| a.1.total_cmp(b.1))
        .unwrap()
        .0
}

#[test]
fn ministral3_matches_references() {
    let Ok(path) = std::env::var("NEXUS_REAL_MINISTRAL3") else {
        eprintln!("skipped: NEXUS_REAL_MINISTRAL3 not set");
        return;
    };
    let engine = NexusEngine::load(&path, None).unwrap();
    let arch = &engine.manifest().architecture;
    assert_eq!(arch.variant.attn_temperature, Some((0.1, 16384)));
    assert_eq!(arch.variant.rope_yarn_factor, Some(16.0));

    if let Some(r) = json("NEXUS_MINISTRAL3_REF") {
        let chat = [
            msg("system", r["system"].as_str().unwrap()),
            msg("user", r["question"].as_str().unwrap()),
        ];
        let ids = engine.chat_prompt_token_ids(&chat).unwrap();
        assert_eq!(
            ids,
            ids_of(&r["ids"]),
            "chat ids differ from the Hugging Face template"
        );
        for case in r["cases"].as_array().unwrap() {
            let shift = case["shift"].as_u64().unwrap() as usize;
            let mut state = engine.new_state().unwrap();
            state.start_rotary_positions_at(shift).unwrap();
            let logits = engine.forward_chain(&ids, 0, &mut state, true).unwrap();
            let want_arg: Vec<usize> = case["argmax"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_u64().unwrap() as usize)
                .collect();
            let got_arg: Vec<usize> = logits.iter().map(|l| argmax(l)).collect();
            assert_eq!(
                got_arg, want_arg,
                "per-position argmax differs at rotary offset {shift}"
            );
            let want: Vec<f32> = case["last_logits"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_f64().unwrap() as f32)
                .collect();
            let got = logits.last().unwrap();
            let range = want.iter().cloned().fold(f32::MIN, f32::max)
                - want.iter().cloned().fold(f32::MAX, f32::min);
            let d = got
                .iter()
                .zip(&want)
                .map(|(a, b)| (a - b).abs())
                .fold(0f32, f32::max);
            eprintln!("offset {shift}: {} positions, argmax equal; last logits max |diff| {d:.3e} on range {range:.2} ({:.2e})", ids.len(), d / range);
            assert!(
                d < 1e-3 * range,
                "last logits differ by {d} at rotary offset {shift}"
            );
        }
    }

    let Some(v) = json("NEXUS_MINISTRAL3_VISION_REF") else {
        return;
    };
    let dir = PathBuf::from(
        std::env::var("NEXUS_REAL_PICS").expect("NEXUS_REAL_PICS names the picture folder"),
    );
    let pic = decode_png_rgb(&std::fs::read(dir.join("shapes-392x252.png")).unwrap()).unwrap();
    let chat = [
        msg("system", v["system"].as_str().unwrap()),
        msg("user", v["question"].as_str().unwrap()),
    ];
    let (ids, spans) = engine
        .chat_prompt_with_images(&chat, &[(0, pic.clone())])
        .unwrap();
    assert_eq!(
        ids,
        ids_of(&v["ids"]),
        "prompt ids differ from PixtralProcessor"
    );
    let (rows, cols) = (
        v["rows"].as_u64().unwrap() as usize,
        v["cols"].as_u64().unwrap() as usize,
    );
    let want: Vec<Vec<f64>> = v["tokens"]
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
    eprintln!("prompt {} ids equal; span {rows}x{cols} (+{} breaks): max |diff| {d:.3e}, range {range:.3}, worst cosine {worst_cos:.7}", ids.len(), rows - 1);
    assert!(d < 1e-3 * range, "span differs from the reference by {d}");

    let params = GenParams {
        max_tokens: 48,
        temperature: 0.0,
        ..GenParams::default()
    };
    let t0 = std::time::Instant::now();
    let r = engine
        .generate_chat_images(&chat, &[(0, pic)], &params, |_, _| true)
        .unwrap();
    eprintln!("answer {:?} ({:.1} s)", r.text, t0.elapsed().as_secs_f64());
    if let Ok(p) = std::env::var("NEXUS_MINISTRAL3_REF_ANSWER") {
        let want = std::fs::read_to_string(p).unwrap();
        assert_eq!(
            r.text.trim(),
            want.trim(),
            "greedy answer differs from the llama.cpp reference"
        );
        eprintln!("greedy answer equals the llama.cpp reference answer");
    }
    // Shapes and colours, in order (the picture holds a red circle, a blue square and a green triangle).
    let a = r.text.to_lowercase();
    let found = ["red", "blue", "green"]
        .iter()
        .filter(|c| a.contains(*c))
        .count();
    assert!(found >= 2, "{a}");
}
