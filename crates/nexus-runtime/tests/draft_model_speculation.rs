// =============================================================================
// File: crates/nexus-runtime/tests/draft_model_speculation.rs
// Scope: UNX-RUN-15 draft-model role / NXLLM N3 draft-verify speculative decoding with an attached draft model
//        (docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md row UNX-RUN-15; docs/roadmap/NXLLM-ROADMAP.md N3).
// Purpose: Proves that a `draft-model` component attached to a loaded engine (no reload of either model) drafts
//          tokens that the target verifies, that the output equals plain greedy decoding token for token (lossless)
//          for both a matching and a differing draft, that detaching restores plain decoding, and that a model
//          cannot be its own draft and draft chains are refused.
// Trust boundaries: synthetic model files in per-test folders under Cargo's target temp dir; no network.
// Security controls exercised: CWE-20 (draft validation fails closed), CWE-125 (vocabulary equality, so draft ids
//          are valid target ids), CWE-664 (draft KV cut back after every round).
// Dependencies: nexus_runtime, nexus_ollama (synthetic fixtures) - already dev dependencies.
// =============================================================================

use std::path::PathBuf;
use std::sync::Arc;

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::{GenParams, NexusEngine, SpecOptions};

/// Compiles the synthetic transformer with `policy` into a per-test folder and loads it.
fn engine(label: &str, policy: QuantPolicy) -> NexusEngine {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("draft_{label}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("source.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let out = dir.join("m.nexus");
    compile_gguf(
        &src,
        &out,
        &CompileOptions {
            policy,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    NexusEngine::load(&out, Some(256)).unwrap()
}

/// Greedy run through the serial session path with `spec` (the path the server's non-batched requests use).
fn run(
    eng: &NexusEngine,
    prompt: &[u32],
    n: usize,
    spec: SpecOptions,
) -> nexus_runtime::GenerationResult {
    let params = GenParams {
        max_tokens: n,
        temperature: 0.0,
        ..GenParams::default()
    };
    let mut s = eng.begin_session(prompt.to_vec(), &params, spec).unwrap();
    s.prefill(usize::MAX).unwrap();
    let mut cb = |_: u32, _: &str| true;
    while !s.is_done() {
        s.step(&mut cb).unwrap();
    }
    s.finish(&mut cb)
}

/// What `SpecOptions::from_env` gives with no environment set: speculation off, draft model allowed.
fn default_spec() -> SpecOptions {
    let mut o = SpecOptions::off();
    o.allow_draft_model = true;
    o
}

fn prompts() -> Vec<Vec<u32>> {
    vec![
        (0..12).map(|i| 4 + (i * 5 % 13)).collect(),
        (0..40).map(|i| 3 + (i * 7 % 17)).collect(),
        vec![5, 6, 7, 5, 6, 7, 5, 6],
    ]
}

#[test]
fn an_identical_draft_is_accepted_and_the_output_is_unchanged() {
    let target = engine("t1", QuantPolicy::Q8_0);
    let draft = Arc::new(engine("d1", QuantPolicy::Q8_0));
    let plain: Vec<_> = prompts()
        .iter()
        .map(|p| run(&target, p, 24, default_spec()))
        .collect();
    assert!(
        plain.iter().all(|r| r.speculative.proposed == 0),
        "no draft attached: plain decoding"
    );
    target.set_draft_model(Some(draft)).unwrap();
    for (p, want) in prompts().iter().zip(&plain) {
        let got = run(&target, p, 24, default_spec());
        assert_eq!(
            got.token_ids, want.token_ids,
            "lossless: same tokens as plain greedy"
        );
        assert!(
            got.speculative.proposed > 0,
            "the draft model proposed tokens"
        );
        assert_eq!(
            got.speculative.accepted, got.speculative.proposed,
            "identical weights: every draft accepted"
        );
        assert!(
            got.speculative.rounds < want.token_ids.len() as u64,
            "fewer target passes than tokens"
        );
    }
    // A sampled (temperature > 0) request never uses the draft.
    let params = GenParams {
        max_tokens: 8,
        temperature: 0.8,
        seed: 7,
        ..GenParams::default()
    };
    let mut s = target
        .begin_session(prompts()[0].clone(), &params, default_spec())
        .unwrap();
    s.prefill(usize::MAX).unwrap();
    let mut cb = |_: u32, _: &str| true;
    while !s.is_done() {
        s.step(&mut cb).unwrap();
    }
    assert_eq!(s.finish(&mut cb).speculative.proposed, 0);
    // The batching scheduler's options (`SpecOptions::off`) never use it either.
    assert_eq!(
        run(&target, &prompts()[0], 8, SpecOptions::off())
            .speculative
            .proposed,
        0
    );
    // Detaching restores plain decoding without a reload.
    target.set_draft_model(None).unwrap();
    assert!(target.draft_model().is_none());
    assert_eq!(
        run(&target, &prompts()[0], 24, default_spec())
            .speculative
            .proposed,
        0
    );
}

#[test]
fn a_differing_draft_is_verified_and_rejections_roll_back() {
    let target = engine("t2", QuantPolicy::Q8_0);
    // Ternary weights: same vocabulary, different numbers, so some drafts disagree with the target.
    let draft = Arc::new(engine("d2", QuantPolicy::TernaryAll));
    let plain: Vec<_> = prompts()
        .iter()
        .map(|p| run(&target, p, 32, default_spec()))
        .collect();
    target.set_draft_model(Some(draft)).unwrap();
    let (mut proposed, mut accepted) = (0, 0);
    for (p, want) in prompts().iter().zip(&plain) {
        let got = run(&target, p, 32, default_spec());
        assert_eq!(
            got.token_ids, want.token_ids,
            "lossless whatever the draft proposes"
        );
        proposed += got.speculative.proposed;
        accepted += got.speculative.accepted;
        assert_eq!(
            got.speculative.rolled_back,
            got.speculative.proposed - got.speculative.accepted
        );
    }
    assert!(proposed > 0);
    eprintln!("differing draft: {accepted}/{proposed} drafts accepted");
}

#[test]
fn self_drafts_and_chains_are_refused() {
    let target = Arc::new(engine("t3", QuantPolicy::Q8_0));
    let err = target
        .set_draft_model(Some(Arc::clone(&target)))
        .unwrap_err()
        .to_string();
    assert!(err.contains("own draft"), "{err}");
    let a = Arc::new(engine("a3", QuantPolicy::Q8_0));
    let b = Arc::new(engine("b3", QuantPolicy::Q8_0));
    a.set_draft_model(Some(Arc::clone(&b))).unwrap();
    let err = target
        .set_draft_model(Some(Arc::clone(&a)))
        .unwrap_err()
        .to_string();
    assert!(err.contains("chains are refused"), "{err}");
    assert!(
        target.draft_model().is_none(),
        "a refused attach leaves nothing attached"
    );
}
