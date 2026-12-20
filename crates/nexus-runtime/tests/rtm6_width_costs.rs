// =============================================================================
// File: crates/nexus-runtime/tests/rtm6_width_costs.rs
// Purpose: RTM-6 (2026-12-12): with adaptive drafting on (`NEXUS_SPEC_ADAPTIVE=1`, prompt
//          lookup), a model's sessions share the verification pass time they measured per
//          width, so a new session starts from measured costs instead of the prior. Output
//          must stay exactly plain greedy decoding.
// Inputs:  a synthetic dense GGUF compiled to `.nexus` in a scratch folder (no network).
// Security controls exercised: output integrity (drafts are verified greedily, so the
//          shared table can only change speed, never text); bounded scratch folder removed
//          on drop.
// =============================================================================
// Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::speculative::PromptLookupConfig;
use nexus_runtime::{GenParams, GenSession, NexusEngine, SpecOptions};
use std::fs;
use std::path::PathBuf;

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Prefills, decodes to the end (each `step` is one planned round, drafts included) and returns the tokens.
fn run(mut s: GenSession<'_>) -> Vec<u32> {
    while s.needs_prefill() {
        s.prefill(64).unwrap();
    }
    let mut ids = Vec::new();
    let mut cb = |t: u32, _: &str| {
        ids.push(t);
        true
    };
    for _ in 0..64 {
        if s.is_done() {
            break;
        }
        s.step(&mut cb).unwrap();
    }
    let mut rest = |_: u32, _: &str| true;
    let _ = s.finish(&mut rest);
    ids
}

#[test]
fn sessions_share_measured_width_costs_and_output_is_unchanged() {
    // This test binary is its own process, so setting the switch here affects no other test.
    std::env::set_var("NEXUS_SPEC_ADAPTIVE", "1");
    let dir =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("rtm6_{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let _scratch = Scratch(dir.clone());
    let src = dir.join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let model = dir.join("dense.nexus");
    compile_gguf(
        &src,
        &model,
        &CompileOptions {
            policy: QuantPolicy::Q8_0,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    let engine = NexusEngine::load(&model, Some(512)).unwrap();
    // A repetitive prompt so the n-gram lookup finds matches and proposes drafts.
    let prompt: Vec<u32> = [3u32, 17, 42, 9, 5, 3, 17, 42, 9, 5, 3, 17, 42, 9, 5].to_vec();
    let p = GenParams {
        max_tokens: 32,
        temperature: 0.0,
        seed: 7,
        repetition_penalty: 1.0,
        ..GenParams::default()
    };
    let spec = SpecOptions {
        enabled: true,
        lookup: PromptLookupConfig {
            ngram_n: 2,
            draft_m: 8,
        },
        ..SpecOptions::off()
    };
    let want = run(engine
        .begin_session(prompt.clone(), &p, SpecOptions::off())
        .unwrap());
    assert!(!want.is_empty());
    assert!(
        engine.width_costs().iter().all(|&c| c == 0.0),
        "nothing measured before any drafting session"
    );

    let first = engine
        .begin_session(prompt.clone(), &p, spec.clone())
        .unwrap();
    let got1 = run(first);
    assert_eq!(
        got1, want,
        "adaptive drafting must not change greedy output"
    );
    let shared = engine.width_costs();
    let measured: Vec<usize> = (1..shared.len()).filter(|&w| shared[w] > 0.0).collect();
    assert!(
        !measured.is_empty(),
        "the first session published its measured widths"
    );

    // The second session starts from those costs and still gives the same tokens.
    let got2 = run(engine.begin_session(prompt, &p, spec).unwrap());
    assert_eq!(got2, want);
    let after = engine.width_costs();
    assert!(measured.iter().all(|&w| after[w] > 0.0));
}
