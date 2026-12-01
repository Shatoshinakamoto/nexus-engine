// =============================================================================
// File: crates/nexus-runtime/tests/mpi_inject_image.rs
// Purpose: MPI-3 of the mid-prompt injection plan (docs/roadmap/MID-PROMPT-INJECTION-PLAN.md): a picture injected
//          into a running session (`GenSession::inject_tokens_with_images`) continues exactly like a session whose
//          prompt already held the same tokens and picture span at that point (`begin_session_with_images`), and
//          malformed spans are refused before anything is queued. With NEXUS_REAL_VISION_MODEL (a vision-capable
//          `.nexus` / GGUF, for example Gemma 3 4B) the real `inject_image` path is exercised too.
// Inputs/Outputs: a deterministic synthetic model compiled under CARGO_TARGET_TMPDIR (removed on drop); hand-made
//          soft-token spans built from the model's own token embeddings. No network, no real weights by default.
// Security exercised: span bounds, widths and finiteness checked before queueing (CWE-20); nothing queued on error.
// Dependencies: nexus_runtime, nexus_ollama fixture builders.
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::{GenParams, ImageSpan, NexusEngine, SpecOptions};
use std::path::PathBuf;

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Builds the synthetic model in a folder of its own (`label` keeps parallel tests apart).
fn engine(label: &str) -> (NexusEngine, Scratch) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("mpi_img_{label}_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (src, out) = (dir.join("s.gguf"), dir.join("m.nexus"));
    build_synthetic_transformer_gguf(&src).unwrap();
    compile_gguf(&src, &out, &CompileOptions { policy: QuantPolicy::F16, group_size: 32, verify_digest: false })
        .unwrap();
    (NexusEngine::load(&out, Some(512)).unwrap(), Scratch(dir))
}

fn params(n: usize) -> GenParams {
    GenParams { max_tokens: n, temperature: 0.0, repetition_penalty: 1.0, ..GenParams::default() }
}

fn run(s: &mut nexus_runtime::GenSession<'_>, steps: usize) -> Vec<u32> {
    let mut got = Vec::new();
    for _ in 0..steps {
        if s.is_done() {
            break;
        }
        s.step(&mut |t: u32, _: &str| {
            got.push(t);
            true
        })
        .unwrap();
    }
    got
}

/// Soft tokens that are not any token's embedding: a blend of two embeddings, so the test cannot pass by accident
/// through the ordinary token path.
fn soft(engine: &NexusEngine, a: u32, b: u32) -> Vec<f32> {
    let (x, y) = (engine.token_embedding(a).unwrap(), engine.token_embedding(b).unwrap());
    x.iter().zip(&y).map(|(p, q)| 0.7 * p - 0.4 * q).collect()
}

#[test]
fn injected_picture_span_equals_a_longer_prompt_with_the_picture() {
    let (engine, _s) = engine("equal");
    let prompt: Vec<u32> = vec![4, 9, 3, 7, 5];
    // Template-like delta: a marker, three placeholder ids for the picture, then text.
    let delta: Vec<u32> = vec![6, 1, 1, 1, 2, 8];
    let span = || ImageSpan { start: 1, embeds: vec![soft(&engine, 11, 12), soft(&engine, 13, 2), soft(&engine, 5, 17)] };

    let mut a = engine.begin_session(prompt.clone(), &params(14), SpecOptions::off()).unwrap();
    while a.needs_prefill() {
        a.prefill(64).unwrap();
    }
    let before = run(&mut a, 3);
    assert_eq!(before.len(), 3, "the synthetic model must not stop this early");
    a.inject_tokens_with_images(&delta, vec![span()]).unwrap();
    assert_eq!(a.pending_injection(), delta.len());
    let after_a = run(&mut a, 9);
    assert_eq!(a.injected_tokens(), delta.len());

    let mut long = prompt.clone();
    long.extend_from_slice(&before);
    let span_start = long.len() + 1;
    long.extend_from_slice(&delta);
    let mut sp = span();
    sp.start = span_start;
    let mut b = engine.begin_session_with_images(long, vec![sp], &params(9), SpecOptions::off()).unwrap();
    while b.needs_prefill() {
        b.prefill(64).unwrap();
    }
    let after_b = run(&mut b, 9);
    assert!(!after_a.is_empty());
    assert_eq!(after_a, after_b, "an injected picture must continue like the longer prompt with that picture");

    // The picture matters: the same delta as plain tokens continues differently.
    let mut c = engine.begin_session(prompt, &params(14), SpecOptions::off()).unwrap();
    while c.needs_prefill() {
        c.prefill(64).unwrap();
    }
    run(&mut c, 3);
    c.inject_tokens(&delta).unwrap();
    let after_c = run(&mut c, 9);
    eprintln!("MPI-IMAGE with_picture={after_a:?} plain_tokens={after_c:?}");
    assert_ne!(after_a, after_c, "the picture span must change the continuation");
}

#[test]
fn malformed_picture_spans_are_refused_and_nothing_is_queued() {
    let (engine, _s) = engine("refuse");
    let hs = engine.manifest().architecture.hidden_size;
    let mut s = engine.begin_session(vec![4, 9, 3], &params(8), SpecOptions::off()).unwrap();
    while s.needs_prefill() {
        s.prefill(64).unwrap();
    }
    run(&mut s, 1);
    let ids = vec![6u32, 1, 1, 2];
    let bad = [
        vec![ImageSpan { start: 0, embeds: vec![] }],                                // empty span
        vec![ImageSpan { start: 3, embeds: vec![vec![0.1; hs]; 2] }],                // runs past the ids
        vec![ImageSpan { start: 1, embeds: vec![vec![0.1; hs + 1]] }],               // wrong width
        vec![ImageSpan { start: 1, embeds: vec![vec![f32::NAN; hs]] }],              // not finite
        vec![
            ImageSpan { start: 1, embeds: vec![vec![0.1; hs]; 2] },
            ImageSpan { start: 2, embeds: vec![vec![0.1; hs]] },                     // overlaps the first
        ],
    ];
    for spans in bad {
        assert!(s.inject_tokens_with_images(&ids, spans).is_err());
        assert_eq!(s.pending_injection(), 0, "nothing is queued on error");
    }
    // A text-only model has no vision encoder: the picture path refuses with a named reason.
    let img = nexus_runtime::image_codec::Rgb { width: 2, height: 2, pixels: vec![200; 12] };
    let err = s.inject_image("and this?", &img).unwrap_err().to_string();
    assert!(err.contains("no vision encoder"), "{err}");
}

/// Real vision model: inject a second picture mid-answer and print what the model says after it.
#[test]
fn real_vision_model_reads_an_injected_picture() {
    let Ok(path) = std::env::var("NEXUS_REAL_VISION_MODEL") else {
        eprintln!("SKIP: NEXUS_REAL_VISION_MODEL not set");
        return;
    };
    let engine = NexusEngine::load_universal(&path, None).expect("load vision model");
    assert!(engine.supports_vision(), "the model must have a vision encoder");
    let msgs = [nexus_runtime::ChatMessageInput { role: "user".into(), content: "Count from 1 to 30.".into() }];
    let ids = engine.chat_prompt_token_ids(&msgs).unwrap();
    let mut s = engine.begin_session(ids, &params(60), SpecOptions::off()).unwrap();
    while s.needs_prefill() {
        s.prefill(64).unwrap();
    }
    run(&mut s, 10);
    // A plain red picture: the model should say red.
    let side = 64u32;
    let img = nexus_runtime::image_codec::Rgb {
        width: side,
        height: side,
        pixels: (0..side * side).flat_map(|_| [220u8, 20, 20]).collect(),
    };
    s.inject_image("Stop counting. What colour is this picture? Answer in one word.", &img).unwrap();
    let mut text = String::new();
    for _ in 0..12 {
        if s.is_done() {
            break;
        }
        s.step(&mut |_, p: &str| {
            text.push_str(p);
            true
        })
        .unwrap();
    }
    eprintln!("MPI-IMAGE-REAL after={text:?}");
    assert!(text.to_ascii_lowercase().contains("red"), "the model did not read the injected picture: {text:?}");
}
