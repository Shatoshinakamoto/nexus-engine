// =============================================================================
// Security references in this file: CWE-20, NIST CM-6.
//
// File: crates/nexus-runtime/tests/saved_speculation.rs
// Purpose: the saved runtime setting `speculative_decoding` really decides whether answers are drafted while
//          `NEXUS_SPECULATIVE` is not set, a changed setting counts from the next request on, and the environment
//          variable wins when it is set. Kept in its own test binary because the environment is process-wide.
// Inputs / outputs: a small synthetic model built in the test's own temporary folder; no network.
// Trust boundary: none crossed; no outside data is read.
// Security: the setting must never change the answer, only how it is computed; a value given at the start wins over
//           a stored one (NIST CM-6).
// Dependencies: nexus-runtime, nexus-ollama (synthetic model builder) and tokio (all existing).
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::{GenParams, GenerationResult, NexusEngine, RuntimeAppState};

/// One greedy answer, long enough that the drafter finds a repeated token to guess from.
fn answer(engine: &NexusEngine) -> GenerationResult {
    let params = GenParams {
        max_tokens: 100,
        ..GenParams::default()
    };
    engine
        .generate("background sweep slice", &params, |_, _| true)
        .unwrap()
}

#[tokio::test]
async fn the_saved_setting_drafts_unless_the_environment_decides() {
    std::env::remove_var("NEXUS_SPECULATIVE");
    // One token is enough to find an earlier place, so the short test text gives the drafter work.
    std::env::set_var("NEXUS_SPEC_NGRAM", "1");
    let models = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("saved_speculation_{}", std::process::id()));
    std::fs::create_dir_all(&models).unwrap();
    let src = models.join("s.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    compile_gguf(
        &src,
        &models.join("m.nexus"),
        &CompileOptions {
            policy: QuantPolicy::Q8_0,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    let state = RuntimeAppState::new(&models, Some(512));

    // Off by default: plain decoding.
    let engine = state.get_or_load_engine("m").await.unwrap();
    let plain = answer(&engine);
    assert_eq!(plain.speculative.rounds, 0);

    // Saved on: the next request drafts, and the answer is the same.
    state.runtime_config.write().await.speculative_decoding = true;
    let engine = state.get_or_load_engine("m").await.unwrap();
    let drafted = answer(&engine);
    assert!(
        drafted.speculative.rounds > 0,
        "the saved setting has no effect"
    );
    assert_eq!(drafted.token_ids, plain.token_ids);

    // The environment wins over the saved setting, in both directions; a blank value counts as not set.
    std::env::set_var("NEXUS_SPECULATIVE", "off");
    assert_eq!(answer(&engine).speculative.rounds, 0);
    std::env::set_var("NEXUS_SPECULATIVE", " ");
    assert!(answer(&engine).speculative.rounds > 0);
    state.runtime_config.write().await.speculative_decoding = false;
    let engine = state.get_or_load_engine("m").await.unwrap();
    assert_eq!(answer(&engine).speculative.rounds, 0);
    std::env::set_var("NEXUS_SPECULATIVE", "prompt-lookup");
    let drafted = answer(&engine);
    assert!(drafted.speculative.rounds > 0);
    assert_eq!(drafted.token_ids, plain.token_ids);
    std::fs::remove_dir_all(&models).ok();
}
