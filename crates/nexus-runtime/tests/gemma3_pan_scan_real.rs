// =============================================================================
// File: crates/nexus-runtime/tests/gemma3_pan_scan_real.rs
// Scope: PRC-13 (NRT-1 leftover): Gemma 3 pan-and-scan, docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md.
// Purpose: On a real Gemma 3 4B `.nexus` with its SigLIP projector, prove that opt-in pan-and-scan
//            - writes exactly the prompt ids of Hugging Face's Gemma3Processor (`do_pan_and_scan=True`) for a
//              1200 x 400 picture (`NEXUS_PAS_REF`, written by the reference script pas_ref.py), with one
//              256-token span for the original and one per crop;
//            - changes nothing when it is off (one span, the plain prompt);
//            - answers about wide pictures (`NEXUS_REAL_PICS`: squares-wide.png, words-wide.png); the answers
//              with and without crops are printed for the record.
//          Skipped when `NEXUS_REAL_GEMMA3_VISION` is not set.
// Inputs: model and pictures are local files opened read-only; pictures go through the bounded PNG decoder.
// Security controls exercised: CWE-20 (span and placeholder counts must agree), CWE-400 (crop cap).
// Dependencies: nexus_runtime, serde_json (reference file).
// =============================================================================

use nexus_runtime::image_codec::{decode_png_rgb, Rgb};
use nexus_runtime::{ChatMessageInput, GenParams, NexusEngine};
use std::path::PathBuf;

fn pic(name: &str) -> Rgb {
    let dir = PathBuf::from(
        std::env::var("NEXUS_REAL_PICS").expect("NEXUS_REAL_PICS names the picture folder"),
    );
    decode_png_rgb(&std::fs::read(dir.join(name)).unwrap()).unwrap()
}

fn set_pas(on: bool) {
    // Single test function in this binary, so no other thread reads the variable concurrently.
    if on {
        std::env::set_var("NEXUS_GEMMA3_PAN_AND_SCAN", "1");
    } else {
        std::env::remove_var("NEXUS_GEMMA3_PAN_AND_SCAN");
    }
}

fn ask(engine: &NexusEngine, picture: &str, question: &str, pas: bool) -> String {
    set_pas(pas);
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
        "pan-and-scan {pas}: {picture} / {question:?} -> {:?} ({:.1} s)",
        r.text,
        t0.elapsed().as_secs_f64()
    );
    r.text
}

#[test]
fn gemma3_pan_and_scan_matches_reference_and_reads_wide_pictures() {
    let Ok(path) = std::env::var("NEXUS_REAL_GEMMA3_VISION") else {
        eprintln!("skipped: NEXUS_REAL_GEMMA3_VISION not set");
        return;
    };
    let engine = NexusEngine::load(&path, None).unwrap();
    assert_eq!(engine.image_tokens(), Some(256));
    let msgs = vec![ChatMessageInput {
        role: "user".into(),
        content: "What is in this picture?".into(),
    }];
    let img = Rgb {
        width: 1200,
        height: 400,
        pixels: [120u8, 30, 200].repeat(1200 * 400),
    };

    // Off: one picture, one span.
    set_pas(false);
    let (plain, spans) = engine
        .chat_prompt_with_images(&msgs, &[(0, img.clone())])
        .unwrap();
    assert_eq!(spans.len(), 1);

    // On: the original and three 400 x 400 crops.
    set_pas(true);
    let (ids, spans) = engine
        .chat_prompt_with_images(&msgs, &[(0, img.clone())])
        .unwrap();
    assert_eq!(spans.len(), 4, "original + 3 crops");
    assert!(spans.iter().all(|s| s.embeds.len() == 256));
    assert!(ids.len() > plain.len() + 3 * 256);
    if let Ok(refp) = std::env::var("NEXUS_PAS_REF") {
        let r: serde_json::Value = serde_json::from_slice(&std::fs::read(refp).unwrap()).unwrap();
        let to_ids = |k: &str| -> Vec<u32> {
            let mut v: Vec<u32> = r[k]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_u64().unwrap() as u32)
                .collect();
            // The reference template writes `<bos>` and the processor adds another; the model sees one.
            if v.len() > 1 && v[0] == v[1] {
                v.remove(0);
            }
            v
        };
        // The placeholder id is never seen by the model (its rows are replaced by the picture's soft tokens). The
        // reference uses `<image_soft_token>` (262144), which the GGUF vocabulary does not have; compare positions.
        let ph = ids[spans[0].start];
        let norm = |v: Vec<u32>| {
            v.into_iter()
                .map(|t| if t == 262_144 { ph } else { t })
                .collect::<Vec<u32>>()
        };
        let want = norm(to_ids("pas_ids"));
        assert_eq!(
            ids, want,
            "pan-and-scan prompt ids differ from the reference processor"
        );
        eprintln!(
            "pan-and-scan prompt: {} ids, identical to the reference processor",
            ids.len()
        );
        assert_eq!(
            plain,
            norm(to_ids("plain_ids")),
            "plain prompt ids differ from the reference processor"
        );
    }

    // Wide pictures, greedy, with and without crops (both printed; the crop run must be right).
    let q1 = "List the colours of the squares from left to right, separated by commas.";
    let _ = ask(&engine, "squares-wide.png", q1, false);
    let a = ask(&engine, "squares-wide.png", q1, true).to_lowercase();
    for c in ["red", "green", "blue", "yellow", "black", "orange"] {
        assert!(a.contains(c), "missing {c}: {a}");
    }
    let q2 = "Read every word written in this picture, from left to right.";
    let _ = ask(&engine, "words-wide.png", q2, false);
    let b = ask(&engine, "words-wide.png", q2, true).to_uppercase();
    let found = ["APPLE", "RIVER", "CASTLE", "PENGUIN", "VIOLIN", "GARDEN"]
        .iter()
        .filter(|w| b.contains(*w))
        .count();
    eprintln!("words read with pan-and-scan: {found}/6");
    assert!(found >= 5, "{b}");
    set_pas(false);
}
