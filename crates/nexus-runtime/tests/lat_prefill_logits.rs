//! tests/lat_prefill_logits.rs -- LAT-A1 / LAT-A2: prompt tokens whose logits are thrown away skip the LM head.
//!
//! Purpose: prove that filling the KV cache without computing logits (`forward_token_no_logits`, and
//! `forward_chain_opt(.., want_last = false)` on both the token-by-token and the batched path) leaves exactly the
//! state that `forward_token` leaves: every logit computed afterwards is bit-identical to the all-logits reference.
//! Inputs: a synthetic DeepSeek-V3-shaped GGUF written under CARGO_TARGET_TMPDIR (MLA + MoE, batched path).
//! Security: no network, no secrets; temp files only under CARGO_TARGET_TMPDIR. Also checks that the new entry point
//! keeps the input validation of `forward_token` (out-of-range token id refused, CWE-20 / CWE-125).

use nexus_ollama::{build_synthetic_deepseek2_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::NexusEngine;
use std::path::PathBuf;

const IDS: [u32; 20] = [
    1, 17, 42, 5, 99, 3, 64, 8, 120, 33, 71, 12, 7, 88, 101, 2, 45, 63, 19, 110,
];

/// The synthetic DeepSeek-V3-shaped model (batched path supported), compiled to F16.
fn engine() -> NexusEngine {
    // One folder per call: the tests in this file run in parallel, and a shared folder let one test delete the
    // other's half-written model ("GGUF file too short: 0 bytes", seen 2026-12-07).
    static CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("lat_prefill_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let src = d.join("s.gguf");
    let out = d.join("m.nexus");
    build_synthetic_deepseek2_gguf(&src, true).unwrap();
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
    NexusEngine::load(&out, None).unwrap()
}

/// Reference: `forward_token` (with logits) at every position; returns every logit vector.
fn reference(engine: &NexusEngine) -> Vec<Vec<f32>> {
    let mut st = engine.new_state().unwrap();
    IDS.iter()
        .enumerate()
        .map(|(p, &t)| engine.forward_token(t, p, &mut st).unwrap())
        .collect()
}

#[test]
fn no_logit_tokens_leave_the_same_cache() {
    let engine = engine();
    let want = reference(&engine);
    // Token by token: all but the last token without logits, then the last one with logits.
    let mut st = engine.new_state().unwrap();
    for (p, &t) in IDS[..IDS.len() - 1].iter().enumerate() {
        engine.forward_token_no_logits(t, p, &mut st).unwrap();
    }
    let last = engine
        .forward_token(IDS[IDS.len() - 1], IDS.len() - 1, &mut st)
        .unwrap();
    assert_eq!(
        &last,
        want.last().unwrap(),
        "token path: last logits differ after no-logit prefill"
    );
    // SECURITY: the no-logit entry point validates like forward_token (CWE-20, CWE-125).
    assert!(engine
        .forward_token_no_logits(u32::MAX, IDS.len(), &mut st)
        .is_err());
}

#[test]
fn chunked_prefill_without_intermediate_logits_is_bit_identical() {
    let engine = engine();
    assert!(engine.batched_forward_supported());
    let want = reference(&engine);
    for chunk in [1usize, 3, 7, IDS.len()] {
        let mut st = engine.new_state().unwrap();
        let mut last = Vec::new();
        for (c, part) in IDS.chunks(chunk).enumerate() {
            let ends = (c + 1) * chunk >= IDS.len();
            let mut out = engine
                .forward_chain_opt(part, c * chunk, &mut st, false, ends)
                .unwrap();
            if ends {
                assert_eq!(
                    out.len(),
                    1,
                    "chunk {chunk}: the final chunk returns its last logits only"
                );
                last = out.pop().unwrap();
            } else {
                assert!(
                    out.is_empty(),
                    "chunk {chunk}: an intermediate chunk must return no logits"
                );
            }
        }
        assert_eq!(
            &last,
            want.last().unwrap(),
            "chunk {chunk}: final logits differ"
        );
        // The cache is complete: one more token after the prompt matches a reference continuation too.
        let next = engine.forward_token(5, IDS.len(), &mut st).unwrap();
        let mut rs = engine.new_state().unwrap();
        for (p, &t) in IDS.iter().enumerate() {
            engine.forward_token(t, p, &mut rs).unwrap();
        }
        assert_eq!(
            next,
            engine.forward_token(5, IDS.len(), &mut rs).unwrap(),
            "chunk {chunk}: continuation differs"
        );
    }
}
