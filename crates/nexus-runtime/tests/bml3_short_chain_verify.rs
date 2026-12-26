//! tests/bml3_short_chain_verify.rs -- BML-3 and BML-13: which chains of tokens take the batched pass.
//!
//! Purpose: one pass over the weights for k tokens reads each distinct routed expert once, while token by token reads
//! every routed expert k times. For models larger than RAM/2 a chain must be long enough for that to pay off (BML-13,
//! `prompt_blocks.rs`); with `NEXUS_BATCHED_VERIFY=1`, the short chains of speculative verification (2..=8 tokens) take
//! the batched pass as well (BML-3). This file checks:
//! 1. the decision rule (`chain_takes_batched_pass`) for every input combination that matters;
//! 2. on a synthetic packed MoE GGUF loaded directly, a short chain through the batched pass gives BIT-IDENTICAL
//!    logits to token by token, so switching the read order cannot change outputs;
//! 3. (ignored lab test, run in two processes) how many expert matvec passes each order costs, printed through
//!    `NEXUS_LAYER_PROFILE=1`.
//!
//! Inputs: synthetic GGUFs written under CARGO_TARGET_TMPDIR only. Security: no network, no secrets, no files
//! outside the temp dir; the batch validation (state index, token range) guarding the batched path is exercised
//! (CWE-20, CWE-125).

use nexus_ollama::{build_synthetic_packed_moe_gguf, open_gguf_direct, DirectLoadOptions};
use nexus_runtime::{chain_takes_batched_pass, NexusEngine};
use std::path::PathBuf;

/// Fresh temp folder for one test (removed first so reruns start clean).
fn tmp(label: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("bml3_{label}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The synthetic packed MoE model, loaded straight from its GGUF (zero-copy).
fn packed_moe(label: &str) -> NexusEngine {
    let src = tmp(label).join("moe.gguf");
    build_synthetic_packed_moe_gguf(&src).unwrap();
    let file = open_gguf_direct(&src, None, &DirectLoadOptions::default()).unwrap();
    NexusEngine::from_direct_file(file, None).unwrap()
}

const PROMPT: [u32; 6] = [1, 17, 42, 5, 99, 3];
const DRAFT: [u32; 4] = [64, 8, 120, 33];

#[test]
fn rule_batches_long_chains_and_short_ones_when_asked() {
    // Model fits: a pass pays off from the first token, so every chain batches, switch or not.
    for len in [1, 2, 8, 9, 512] {
        assert!(chain_takes_batched_pass(len, true, true, 1, false));
        assert!(chain_takes_batched_pass(len, true, true, 1, true));
    }
    // Model larger than RAM/2 for which a pass pays off from 18 tokens (6 of 64 experts per token), switch off.
    for len in [1, 2, 8, 9, 17] {
        assert!(!chain_takes_batched_pass(len, true, true, 18, false));
    }
    for len in [18, 64, 4096] {
        assert!(chain_takes_batched_pass(len, true, true, 18, false));
    }
    // Switch on: 2..=8 batch as well; a single token and the lengths between stay token by token.
    assert!(!chain_takes_batched_pass(1, true, true, 18, true));
    assert!(chain_takes_batched_pass(2, true, true, 18, true));
    assert!(chain_takes_batched_pass(8, true, true, 18, true));
    assert!(!chain_takes_batched_pass(9, true, true, 18, true));
    assert!(chain_takes_batched_pass(4096, true, true, 18, true));
    // Neither length nor switch overrides an architecture without a batched pass or NEXUS_BATCHED_FORWARD=0.
    for len in [4, 4096] {
        assert!(!chain_takes_batched_pass(len, true, false, 18, true));
        assert!(!chain_takes_batched_pass(len, false, true, 18, true));
        assert!(!chain_takes_batched_pass(len, false, true, 1, true));
    }
}

/// Prompt token by token, then the draft window through `forward_chain` (batched on this small model).
fn verify_window(engine: &NexusEngine, batched_window: bool) -> Vec<Vec<f32>> {
    let mut st = engine.new_state().unwrap();
    for (p, &t) in PROMPT.iter().enumerate() {
        engine.forward_token(t, p, &mut st).unwrap();
    }
    if batched_window {
        engine
            .forward_chain(&DRAFT, PROMPT.len(), &mut st, true)
            .unwrap()
    } else {
        DRAFT
            .iter()
            .enumerate()
            .map(|(i, &t)| engine.forward_token(t, PROMPT.len() + i, &mut st).unwrap())
            .collect()
    }
}

#[test]
fn short_verify_window_batched_is_bit_identical() {
    let engine = packed_moe("ident");
    assert!(engine.batched_forward_supported());
    let a = verify_window(&engine, true);
    let b = verify_window(&engine, false);
    assert_eq!(a.len(), DRAFT.len());
    for (x, y) in a.iter().zip(&b) {
        let xb: Vec<u32> = x.iter().map(|v| v.to_bits()).collect();
        let yb: Vec<u32> = y.iter().map(|v| v.to_bits()).collect();
        assert_eq!(
            xb, yb,
            "batched verify must equal token by token bit for bit"
        );
    }
}

/// Lab: run once with `NEXUS_BATCHED_FORWARD=1` and once with `NEXUS_BATCHED_FORWARD=0`, both with
/// `NEXUS_LAYER_PROFILE=1`, and compare `expert_passes` (switches are read once per process).
#[test]
#[ignore]
fn lab_expert_passes_for_one_verify_window() {
    let engine = packed_moe("lab");
    let mut st = engine.new_state().unwrap();
    for (p, &t) in PROMPT.iter().enumerate() {
        engine.forward_token(t, p, &mut st).unwrap();
    }
    let before = nexus_runtime::engine::layer_profile::report();
    engine
        .forward_chain(&DRAFT, PROMPT.len(), &mut st, true)
        .unwrap();
    println!(
        "BML3 before={:?} after={:?}",
        before,
        nexus_runtime::engine::layer_profile::report()
    );
}
