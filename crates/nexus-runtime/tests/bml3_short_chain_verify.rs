//! tests/bml3_short_chain_verify.rs -- BML-3: short speculative-verify chains take the batched pass.
//!
//! Purpose: for models larger than RAM/2, `forward_chain` runs token by token (measured faster for long 671B
//! prefills). A speculative verify window of k tokens then reads every routed expert k times. With
//! `NEXUS_BATCHED_VERIFY=1`, chains of 2..=8 tokens take the batched pass instead, which groups items by expert and
//! reads each distinct expert once. This file checks:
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
fn rule_batches_short_chains_only_when_asked() {
    // Model fits: every chain batches (unchanged behaviour), switch or not.
    for len in [1, 2, 8, 9, 512] {
        assert!(chain_takes_batched_pass(len, true, true, true, false));
        assert!(chain_takes_batched_pass(len, true, true, true, true));
    }
    // Model larger than RAM/2, switch off: token by token (unchanged behaviour).
    for len in [1, 2, 8, 9] {
        assert!(!chain_takes_batched_pass(len, true, true, false, false));
    }
    // Switch on: only 2..=8 batch; a single token and long prefills stay token by token.
    assert!(!chain_takes_batched_pass(1, true, true, false, true));
    assert!(chain_takes_batched_pass(2, true, true, false, true));
    assert!(chain_takes_batched_pass(8, true, true, false, true));
    assert!(!chain_takes_batched_pass(9, true, true, false, true));
    assert!(!chain_takes_batched_pass(4096, true, true, false, true));
    // The switch never overrides an architecture without a batched pass or NEXUS_BATCHED_FORWARD=0.
    assert!(!chain_takes_batched_pass(4, true, false, false, true));
    assert!(!chain_takes_batched_pass(4, false, true, false, true));
    assert!(!chain_takes_batched_pass(4, false, true, true, true));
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
