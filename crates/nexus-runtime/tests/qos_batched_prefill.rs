// =============================================================================
// Security references in this file: CWE-400, NIST SC-5, CWE-833.
//
// File: crates/nexus-runtime/tests/qos_batched_prefill.rs
// Purpose: CAP-424: background work also steps aside while it reads a prompt in chunks (`forward_batch`), not only
//          while it runs token by token. A sweep reads long prompts that way, so without the yield point a chat
//          would wait behind a whole chunk. Kept in its own test binary because the lanes are process-wide.
// Inputs / outputs: a small synthetic model built in the test's own temporary folder; no network.
// Trust boundary: none crossed; no outside data is read.
// Security: background work must not starve interactive users (CWE-400, NIST SC-5), and it must go on once they are
//           done (CWE-833). The numbers it computes must not change.
// Dependencies: nexus-runtime and the synthetic model builder of nexus-ollama (both existing).
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::qos::{enter_lane, interactive_begin, stats, Lane};
use nexus_runtime::{BatchToken, NexusEngine};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Runs `ids` as one batch and returns the logits of the last token.
fn read_prompt(engine: &NexusEngine, ids: &[u32]) -> Vec<f32> {
    let items: Vec<BatchToken> = ids
        .iter()
        .enumerate()
        .map(|(pos, &token)| BatchToken {
            state: 0,
            token,
            pos,
            want_logits: pos + 1 == ids.len(),
        })
        .collect();
    let mut state = engine.new_state().unwrap();
    let mut out = engine.forward_batch(&mut [&mut state], &items).unwrap();
    out.pop().flatten().expect("the last item asked for logits")
}

#[test]
fn a_sweep_that_reads_its_prompt_in_chunks_waits_for_interactive_chat() {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("qos_batched_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (src, model) = (dir.join("s.gguf"), dir.join("m.nexus"));
    build_synthetic_transformer_gguf(&src).unwrap();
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
    let engine = Arc::new(NexusEngine::load(&model, None).unwrap());
    assert!(
        engine.batched_forward_supported(),
        "this test is about the batched path"
    );
    let ids: Vec<u32> = (0..8u32).map(|i| (i * 37 + 5) % 128).collect();
    let undisturbed = read_prompt(&engine, &ids);

    // Interactive chat is running before the sweep starts to read.
    let before = stats().yields;
    let chat = interactive_begin();
    let (engine2, ids2) = (Arc::clone(&engine), ids.clone());
    let sweep = std::thread::spawn(move || {
        let _lane = enter_lane(Lane::Sweep);
        read_prompt(&engine2, &ids2)
    });
    let t = Instant::now();
    while stats().yields == before {
        assert!(
            t.elapsed() < Duration::from_secs(5) && !sweep.is_finished(),
            "the sweep read its prompt without stepping aside"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    std::thread::sleep(Duration::from_millis(20));
    assert!(!sweep.is_finished(), "the sweep went on while chat runs");

    // The chat is over: the sweep goes on and computes exactly what it would have computed alone.
    drop(chat);
    assert_eq!(sweep.join().unwrap(), undisturbed);
    std::fs::remove_dir_all(&dir).ok();
}
