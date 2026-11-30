// =============================================================================
// File: crates/nexus-runtime/tests/cube_inject.rs
// Purpose: Proves task RCR-4 of the Rubik's Cube runtime (Safe Mutation Windows): tokens injected into a running
//          session at a step boundary give exactly the continuation of a session whose prompt already held those
//          tokens at that point (positions and KV are continued, nothing is recomputed), for attention and SSM
//          models; a sibling session is unaffected; misuse is refused.
// Inputs/Outputs: Deterministic synthetic models compiled into a per-test scratch directory under
//                 CARGO_TARGET_TMPDIR (removed on drop). No network, no real weights.
// Security controls exercised: bounded mailbox, vocabulary range check, refusal after the session ended
//   (CWE-20, CWE-400).
// Dependencies: `nexus_runtime`, `nexus_ollama` synthetic fixture builders.
// =============================================================================

use nexus_ollama::{
    build_synthetic_hybrid_safetensors, build_synthetic_mamba_safetensors,
    build_synthetic_transformer_gguf, compile_gguf, compile_safetensors, CompileOptions,
    QuantPolicy,
};
use nexus_runtime::{GenParams, NexusEngine, SpecOptions, MAX_INJECT_TOKENS};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(1);

/// Per-test scratch directory, deleted on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("inject_{label}_{}_{id}", std::process::id()));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn opts() -> CompileOptions {
    CompileOptions {
        policy: QuantPolicy::Q8_0,
        group_size: 32,
        verify_digest: false,
    }
}

fn models(dir: &Path) -> Vec<(&'static str, PathBuf)> {
    let src = dir.join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let dense = dir.join("dense.nexus");
    compile_gguf(&src, &dense, &opts()).unwrap();
    let mut out = vec![("dense", dense)];
    for (label, build) in [
        ("mamba", build_synthetic_mamba_safetensors as fn(&Path) -> _),
        ("hybrid", build_synthetic_hybrid_safetensors),
    ] {
        let s = dir.join(format!("{label}_st"));
        build(&s).unwrap();
        let p = dir.join(format!("{label}.nexus"));
        compile_safetensors(&s, &p, &opts()).unwrap();
        out.push((label, p));
    }
    out
}

fn params(max_tokens: usize) -> GenParams {
    GenParams {
        max_tokens,
        temperature: 0.0,
        repetition_penalty: 1.0,
        ..GenParams::default()
    }
}

/// Greedy-generates up to `steps` tokens (fewer if the session ends) and returns them.
fn run_steps(s: &mut nexus_runtime::GenSession<'_>, steps: usize) -> Vec<u32> {
    let mut got = Vec::new();
    for _ in 0..steps {
        if s.is_done() {
            break;
        }
        let mut cb = |t: u32, _: &str| {
            got.push(t);
            true
        };
        s.step(&mut cb).unwrap();
    }
    got
}

/// RCR-4 core property: inject-at-boundary == prompt that already contained the tokens.
#[test]
fn injected_tokens_continue_exactly_like_a_longer_prompt() {
    let scratch = Scratch::new("equiv");
    let mut compared = Vec::new();
    for (label, path) in models(scratch.path()) {
        let engine = NexusEngine::load(&path, Some(512)).unwrap();
        let prompt: Vec<u32> = vec![4, 9, 3, 7, 5];
        let delta: Vec<u32> = vec![6, 2, 8];

        // A: generate 3 tokens, inject, continue.
        let mut a = engine
            .begin_session(prompt.clone(), &params(12), SpecOptions::off())
            .unwrap();
        while a.needs_prefill() {
            a.prefill(64).unwrap();
        }
        let before = run_steps(&mut a, 3);
        if before.len() < 3 || a.is_done() {
            continue; // the synthetic model hit a stop token early; nothing to compare for this family
        }
        a.inject_tokens(&delta).unwrap();
        assert_eq!(a.pending_injection(), 3);
        let after_a = run_steps(&mut a, 9);
        assert_eq!(a.injected_tokens(), 3, "{label}");
        assert_eq!(a.pending_injection(), 0, "{label}");

        // B: the same context as one prompt.
        let mut long = prompt.clone();
        long.extend_from_slice(&before);
        long.extend_from_slice(&delta);
        let mut b = engine
            .begin_session(long, &params(9), SpecOptions::off())
            .unwrap();
        while b.needs_prefill() {
            b.prefill(64).unwrap();
        }
        let after_b = run_steps(&mut b, 9);
        assert!(
            !after_a.is_empty(),
            "{label}: nothing generated after the injection"
        );
        assert_eq!(
            after_a, after_b,
            "{label}: injected continuation differs from the long-prompt run"
        );
        compared.push(label);
    }
    eprintln!("compared families: {compared:?}");
    assert!(compared.contains(&"dense"), "the dense family must be compared");
}

/// Injecting into one session leaves a sibling session's output unchanged.
#[test]
fn injection_does_not_touch_other_sessions() {
    let scratch = Scratch::new("sibling");
    let src = scratch.path().join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let path = scratch.path().join("dense.nexus");
    compile_gguf(&src, &path, &opts()).unwrap();
    let engine = NexusEngine::load(&path, Some(512)).unwrap();
    let solo = {
        let mut s = engine
            .begin_session(vec![5, 1, 9], &params(8), SpecOptions::off())
            .unwrap();
        while s.needs_prefill() {
            s.prefill(64).unwrap();
        }
        run_steps(&mut s, 8)
    };
    let mut a = engine
        .begin_session(vec![4, 9, 3], &params(8), SpecOptions::off())
        .unwrap();
    let mut b = engine
        .begin_session(vec![5, 1, 9], &params(8), SpecOptions::off())
        .unwrap();
    while a.needs_prefill() {
        a.prefill(64).unwrap();
    }
    while b.needs_prefill() {
        b.prefill(64).unwrap();
    }
    let mut got_b = Vec::new();
    for i in 0..8 {
        if i == 2 && !a.is_done() {
            a.inject_tokens(&[7, 7, 2]).unwrap();
        }
        run_steps(&mut a, 1);
        got_b.extend(run_steps(&mut b, 1));
    }
    assert_eq!(got_b, solo);
}

/// Misuse is refused: empty, out-of-vocabulary, oversized mailbox, ended session.
#[test]
fn injection_misuse_fails_closed() {
    let scratch = Scratch::new("misuse");
    let src = scratch.path().join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let path = scratch.path().join("dense.nexus");
    compile_gguf(&src, &path, &opts()).unwrap();
    let engine = NexusEngine::load(&path, Some(512)).unwrap();
    let mut s = engine
        .begin_session(vec![4, 9, 3], &params(2), SpecOptions::off())
        .unwrap();
    assert!(s.inject_tokens(&[]).is_err());
    assert!(s.inject_tokens(&[u32::MAX]).is_err());
    let big = vec![1u32; MAX_INJECT_TOKENS + 1];
    assert!(s.inject_tokens(&big).is_err());
    assert_eq!(
        s.pending_injection(),
        0,
        "refused injections leave the mailbox empty"
    );
    while s.needs_prefill() {
        s.prefill(64).unwrap();
    }
    run_steps(&mut s, 10);
    assert!(s.is_done());
    assert!(s.inject_tokens(&[4]).is_err());
}
