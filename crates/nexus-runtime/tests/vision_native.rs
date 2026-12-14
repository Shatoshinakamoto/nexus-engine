// =============================================================================
// File: crates/nexus-runtime/tests/vision_native.rs
// Scope: plan stage NRT-1 (native vision input, docs/roadmap/NATIVE-RUNTIME-PLAN.md).
// Purpose: Checks the engine half of image input on deterministic synthetic
//          models (always run) and, when `NEXUS_REAL_VISION_MODEL` names a
//          Gemma 3 `.nexus` converted with its projector, on the real model:
//            - an embedding block fed causally equals feeding the same tokens one
//              by one (the block path computes exactly what `forward_token` does);
//            - bidirectional attention changes the result only for blocks longer
//              than one position;
//            - a text-only model refuses pictures by name (fail closed);
//            - hostile spans and embeddings are refused before any work.
// Trust boundaries: model files are built here; picture bytes are synthetic.
// Security controls exercised: CWE-20 / CWE-125 (span and width checks),
//          CWE-754 (no silent text-only answer to a picture), CWE-400 (caps).
// Dependencies: nexus_runtime, nexus_ollama (synthetic fixtures).
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::image_codec::Rgb;
use nexus_runtime::{ChatMessageInput, GenParams, ImageSpan, NexusEngine, SpecOptions};
use std::path::PathBuf;

fn synthetic_engine(label: &str) -> (NexusEngine, PathBuf) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("vision_{label}_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("s.gguf");
    let out = dir.join("m.nexus");
    build_synthetic_transformer_gguf(&src).unwrap();
    compile_gguf(
        &src,
        &out,
        &CompileOptions {
            policy: QuantPolicy::F16,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    (NexusEngine::load(&out, None).unwrap(), dir)
}

fn max_abs_diff(a: &[f32], b: &[f32]) -> f32 {
    a.iter()
        .zip(b)
        .map(|(x, y)| (x - y).abs())
        .fold(0.0, f32::max)
}

/// The block path must compute exactly what `forward_token` computes, given the same (scaled) token embeddings.
fn assert_causal_block_matches_tokens(engine: &NexusEngine, ids: &[u32], tol: f32) {
    let mut s1 = engine.new_state().unwrap();
    let mut want = Vec::new();
    for (pos, &id) in ids.iter().enumerate() {
        want = engine.forward_token(id, pos, &mut s1).unwrap();
    }
    let embeds: Vec<Vec<f32>> = ids
        .iter()
        .map(|&id| engine.token_embedding(id).unwrap())
        .collect();
    let mut s2 = engine.new_state().unwrap();
    let got = engine
        .forward_embeddings_block(&embeds, 0, &mut s2, false)
        .unwrap();
    let d = max_abs_diff(&want, &got);
    assert!(d <= tol, "causal block differs from token-by-token by {d}");
    assert_eq!(s1.tokens_processed, s2.tokens_processed);
}

#[test]
fn causal_embedding_block_equals_token_by_token() {
    let (engine, dir) = synthetic_engine("causal");
    assert_causal_block_matches_tokens(&engine, &[1, 5, 9, 3, 7, 2], 1e-4);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn bidirectional_block_differs_only_when_longer_than_one() {
    let (engine, dir) = synthetic_engine("bidir");
    let one = vec![engine.token_embedding(4).unwrap()];
    let a = engine
        .forward_embeddings_block(&one, 0, &mut engine.new_state().unwrap(), false)
        .unwrap();
    let b = engine
        .forward_embeddings_block(&one, 0, &mut engine.new_state().unwrap(), true)
        .unwrap();
    assert!(
        max_abs_diff(&a, &b) == 0.0,
        "a one-position block has nothing to look ahead at"
    );
    let many: Vec<Vec<f32>> = [4u32, 8, 1, 6]
        .iter()
        .map(|&i| engine.token_embedding(i).unwrap())
        .collect();
    // The LAST position sees everything either way; an earlier one only differs under bidirectional attention,
    // so compare the logits after a following token that reads the whole cache.
    let follow = |bidir: bool| {
        let mut st = engine.new_state().unwrap();
        engine
            .forward_embeddings_block(&many, 0, &mut st, bidir)
            .unwrap();
        engine.forward_token(3, many.len(), &mut st).unwrap()
    };
    assert!(
        max_abs_diff(&follow(false), &follow(true)) > 0.0,
        "bidirectional attention had no effect"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn text_only_model_refuses_pictures_and_bad_input_is_refused() {
    let (engine, dir) = synthetic_engine("refuse");
    assert!(!engine.supports_vision());
    let img = Rgb {
        width: 2,
        height: 2,
        pixels: vec![255; 12],
    };
    let msgs = [ChatMessageInput {
        role: "user".into(),
        content: "what is this?".into(),
    }];
    let err = engine
        .generate_chat_images(&msgs, &[(0, img.clone())], &GenParams::default(), |_, _| {
            true
        })
        .unwrap_err()
        .to_string();
    assert!(err.contains("no vision encoder"), "{err}");
    assert!(engine.encode_image(&img).is_err());
    // Wrong width, non-finite values, empty block, spans outside the prompt.
    let hs = engine.manifest().architecture.hidden_size;
    let mut st = engine.new_state().unwrap();
    assert!(engine
        .forward_embeddings_block(&[vec![0.0; hs + 1]], 0, &mut st, true)
        .is_err());
    assert!(engine
        .forward_embeddings_block(&[vec![f32::NAN; hs]], 0, &mut st, true)
        .is_err());
    assert!(engine
        .forward_embeddings_block(&[], 0, &mut st, true)
        .is_err());
    let span = ImageSpan {
        start: 2,
        embeds: vec![vec![0.0; hs]; 4],
        grid: None,
        deepstack: Vec::new(),
    };
    assert!(engine
        .begin_session_with_images(
            vec![1, 2, 3],
            vec![span],
            &GenParams::default(),
            SpecOptions::off()
        )
        .is_err());
    let _ = std::fs::remove_dir_all(dir);
}

/// Real Gemma 3 checks; set `NEXUS_REAL_VISION_MODEL` to a `.nexus` converted with its projector. Without it the
/// test returns early and says so on stderr (a skip, not a pass: the archived run must show it ran).
#[test]
fn real_gemma3_block_exactness_and_image_tokens() {
    let Some(path) = std::env::var_os("NEXUS_REAL_VISION_MODEL") else {
        eprintln!("SKIPPED: NEXUS_REAL_VISION_MODEL is not set");
        return;
    };
    let engine = NexusEngine::load(PathBuf::from(path), None).unwrap();
    assert!(engine.supports_vision());
    assert_eq!(engine.image_tokens(), Some(256));
    // Gemma semantics (embed scale, sandwich norms, sliding layers, GELU) through the block path.
    let ids = engine.prompt_token_ids("The quick brown fox").unwrap();
    assert_causal_block_matches_tokens(&engine, &ids, 2e-3);
    // A picture becomes 256 finite vectors of the text width, deterministically.
    let mut px = Vec::with_capacity(64 * 48 * 3);
    for y in 0..48u32 {
        for x in 0..64u32 {
            px.extend_from_slice(&[(x * 4) as u8, (y * 5) as u8, 128]);
        }
    }
    let img = Rgb {
        width: 64,
        height: 48,
        pixels: px,
    };
    let a = engine.encode_image(&img).unwrap();
    let b = engine.encode_image(&img).unwrap();
    assert_eq!(a.len(), 256);
    assert!(a
        .iter()
        .all(|r| r.len() == engine.manifest().architecture.hidden_size));
    assert_eq!(a, b, "encoding must be deterministic");
}
