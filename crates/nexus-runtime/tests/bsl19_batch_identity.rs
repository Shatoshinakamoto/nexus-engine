// =============================================================================
// File: crates/nexus-runtime/tests/bsl19_batch_identity.rs
// Purpose: BSL-19 (Basalt optimizations plan): row invariance and batch identity. A session's logits must not depend
//          on which other sessions share its batched forward call, how many there are, or in which order they sit.
//          Each test prefills several sessions to different lengths, then runs decode steps where every step is
//          computed four ways: each session alone, all sessions batched in order, batched in reverse order, and in
//          pairs. All four must give the same bits. This is what lets an exact speed item (BSL-5 pool, BSL-7
//          multi-token kernels, BSL-12 batch caps) claim "same tokens" with proof, and what keeps a served answer
//          the same whether or not other users are being served at the same time.
// Inputs/Outputs: deterministic synthetic dense, MoE and variant models built by `nexus_ollama` in a scratch folder
//                 (removed on drop); optional real GGUF models listed in `NEXUS_BSL19_MODELS` (comma-separated
//                 paths). No network.
// Security controls exercised: answer independence from other tenants' requests (a batched answer that differed
//   from an unbatched one would leak that others are being served and could be steered by them; ASVS V1.1.2
//   isolation intent, NIST SC-4 information in shared resources). Batch validation itself is covered by
//   runtime_integration.rs (CWE-20 / CWE-125).
// How to run: `cargo test --release -p nexus-runtime --test bsl19_batch_identity`; repeat with
//   `NEXUS_MATVEC_POOL=epoch` (the pool kind is read once per process) and with `NEXUS_BSL19_MODELS=/path/a.gguf`.
// Attribution: idea follows Basalt's batch identity checks (docs/architecture/batching.md, tools/batch_identity.py
//   at commit 2b9ba7f, https://github.com/jesdga95/basalt, MIT, Copyright (c) 2026 Jesús Gulfo); written for NEXUS,
//   no code copied.
// Dependencies: `nexus_runtime`, `nexus_ollama` (synthetic fixture builders already used by other tests).
// =============================================================================

use nexus_ollama::{
    build_synthetic_moe_safetensors, build_synthetic_transformer_gguf,
    build_synthetic_variant_gguf, compile_gguf, compile_safetensors, CompileOptions, QuantPolicy,
};
use nexus_runtime::{BatchToken, InferenceState, NexusEngine};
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
            .join(format!("bsl19_{label}_{}_{id}", std::process::id()));
        fs::create_dir_all(&p).unwrap();
        Self(p)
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

fn bits(v: &[f32]) -> Vec<u32> {
    v.iter().map(|x| x.to_bits()).collect()
}

/// Greedy pick (lowest index on ties), so the decode continues the same way in every arrangement.
fn argmax(v: &[f32]) -> u32 {
    let mut best = 0usize;
    for (i, &x) in v.iter().enumerate() {
        if x > v[best] {
            best = i;
        }
    }
    best as u32
}

/// How the sessions of one decode step are grouped into `forward_batch` calls.
#[derive(Clone, Copy, Debug)]
enum Arrangement {
    Alone,
    InOrder,
    Reversed,
    Pairs,
}

/// Prefills `prompts.len()` sessions (each alone, token by token), then runs `steps` greedy decode steps where each
/// step's one-token-per-session work is grouped as `arr`. Returns every step's logits bits per session.
fn decode(
    engine: &NexusEngine,
    prompts: &[Vec<u32>],
    steps: usize,
    arr: Arrangement,
) -> Vec<Vec<Vec<u32>>> {
    let n = prompts.len();
    let mut states: Vec<InferenceState> = (0..n).map(|_| engine.new_state().unwrap()).collect();
    let mut next = vec![0u32; n];
    let mut pos = vec![0usize; n];
    for (s, p) in prompts.iter().enumerate() {
        let mut last = Vec::new();
        for (i, &t) in p.iter().enumerate() {
            last = engine.forward_token(t, i, &mut states[s]).unwrap();
        }
        next[s] = argmax(&last);
        pos[s] = p.len();
    }
    let mut out: Vec<Vec<Vec<u32>>> = vec![Vec::new(); n];
    for _ in 0..steps {
        let groups: Vec<Vec<usize>> = match arr {
            Arrangement::Alone => (0..n).map(|s| vec![s]).collect(),
            Arrangement::InOrder => vec![(0..n).collect()],
            Arrangement::Reversed => vec![(0..n).rev().collect()],
            Arrangement::Pairs => (0..n)
                .collect::<Vec<_>>()
                .chunks(2)
                .map(|c| c.to_vec())
                .collect(),
        };
        for g in groups {
            // Each group is one batched call over just its sessions' states.
            let items: Vec<BatchToken> = g
                .iter()
                .enumerate()
                .map(|(k, &s)| BatchToken {
                    state: k,
                    token: next[s],
                    pos: pos[s],
                    want_logits: true,
                })
                .collect();
            let logits = {
                // Collect `&mut` to exactly the group's states, in the group's order.
                let mut refs: Vec<&mut InferenceState> = Vec::with_capacity(g.len());
                let mut rest: Vec<Option<&mut InferenceState>> =
                    states.iter_mut().map(Some).collect();
                for &s in &g {
                    refs.push(rest[s].take().expect("session listed twice in a group"));
                }
                engine.forward_batch(&mut refs, &items).unwrap()
            };
            for (k, &s) in g.iter().enumerate() {
                let l = logits[k].as_ref().expect("logits requested");
                out[s].push(bits(l));
                next[s] = argmax(l);
                pos[s] += 1;
            }
        }
    }
    out
}

/// Checks all four arrangements against "alone"; returns the number of compared logit rows.
fn check(label: &str, engine: &NexusEngine, prompts: &[Vec<u32>], steps: usize) -> usize {
    let want = decode(engine, prompts, steps, Arrangement::Alone);
    for arr in [
        Arrangement::InOrder,
        Arrangement::Reversed,
        Arrangement::Pairs,
    ] {
        let got = decode(engine, prompts, steps, arr);
        for (s, (g, w)) in got.iter().zip(&want).enumerate() {
            for (step, (gr, wr)) in g.iter().zip(w).enumerate() {
                assert!(
                    gr == wr,
                    "{label}: session {s} step {step} differs in arrangement {arr:?}"
                );
            }
        }
    }
    want.iter().map(|w| w.len()).sum()
}

/// Four synthetic prompts of different lengths (token ids inside every synthetic vocabulary).
fn synthetic_prompts() -> Vec<Vec<u32>> {
    vec![
        vec![5, 11, 2, 7, 9],
        vec![9, 1],
        vec![3, 4, 12, 6, 8, 10, 13],
        vec![12],
    ]
}

/// BSL-19: dense, MoE and variant synthetic models give the same bits alone, in order, reversed and in pairs.
#[test]
fn synthetic_models_are_batch_invariant() {
    let scratch = Scratch::new("synth");
    let dir = &scratch.0;
    let mut engines: Vec<(String, NexusEngine)> = Vec::new();
    let dense = dir.join("dense.gguf");
    build_synthetic_transformer_gguf(&dense).unwrap();
    let dense_nx = dir.join("dense.nexus");
    compile_gguf(&dense, &dense_nx, &opts()).unwrap();
    engines.push((
        "dense".into(),
        NexusEngine::load(&dense_nx, Some(256)).unwrap(),
    ));
    let moe = dir.join("moe_st");
    build_synthetic_moe_safetensors(&moe).unwrap();
    let moe_nx = dir.join("moe.nexus");
    compile_safetensors(&moe, &moe_nx, &opts()).unwrap();
    engines.push(("moe".into(), NexusEngine::load(&moe_nx, Some(256)).unwrap()));
    for fam in ["gemma2", "qwen3moe"] {
        let g = dir.join(format!("{fam}.gguf"));
        build_synthetic_variant_gguf(&g, fam).unwrap();
        let nx = dir.join(format!("{fam}.nexus"));
        compile_gguf(&g, &nx, &opts()).unwrap();
        engines.push((fam.into(), NexusEngine::load(&nx, Some(256)).unwrap()));
    }
    let prompts = synthetic_prompts();
    for (label, engine) in &engines {
        assert!(
            engine.batched_forward_supported(),
            "{label}: should take the batched path"
        );
        let rows = check(label, engine, &prompts, 6);
        assert_eq!(rows, prompts.len() * 6, "{label}: every step compared");
    }
}

/// BSL-19: a session's bits do not depend on how many other sessions share its call (widths 1..=6).
#[test]
fn row_bits_do_not_depend_on_batch_width() {
    let scratch = Scratch::new("width");
    let g = scratch.0.join("dense.gguf");
    build_synthetic_transformer_gguf(&g).unwrap();
    let nx = scratch.0.join("dense.nexus");
    compile_gguf(&g, &nx, &opts()).unwrap();
    let engine = NexusEngine::load(&nx, Some(256)).unwrap();
    // Session 0 is the probe; sessions 1.. are neighbours added one at a time.
    let probe = vec![5u32, 11, 2];
    let mut reference: Option<Vec<u32>> = None;
    for width in 1..=6usize {
        let prompts: Vec<Vec<u32>> = (0..width)
            .map(|s| {
                if s == 0 {
                    probe.clone()
                } else {
                    vec![(s as u32 * 3) % 14 + 1; s]
                }
            })
            .collect();
        let got = decode(&engine, &prompts, 1, Arrangement::InOrder);
        match &reference {
            None => reference = Some(got[0][0].clone()),
            Some(r) => assert!(&got[0][0] == r, "probe bits changed at batch width {width}"),
        }
    }
}

/// BSL-19 on real models (skipped unless `NEXUS_BSL19_MODELS` lists GGUF/.nexus paths): four chat prompts, 8 decode
/// steps, all arrangements bit-identical.
#[test]
fn real_models_are_batch_invariant() {
    let Ok(list) = std::env::var("NEXUS_BSL19_MODELS") else {
        eprintln!("NEXUS_BSL19_MODELS not set; skipped");
        return;
    };
    let texts = [
        "Write a Python function that reverses a string.",
        "2 + 2 =",
        "List three colours:",
        "def fib(n):",
    ];
    for path in list.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let engine = NexusEngine::load(Path::new(path), Some(512)).unwrap();
        let prompts: Vec<Vec<u32>> = texts
            .iter()
            .map(|t| engine.prompt_token_ids(t).unwrap())
            .collect();
        let rows = check(path, &engine, &prompts, 8);
        eprintln!(
            "{}: {rows} logit rows bit-identical in 4 arrangements (batched path: {})",
            Path::new(path)
                .file_name()
                .unwrap_or_default()
                .to_string_lossy(),
            engine.batched_forward_supported()
        );
    }
}

/// BSL-4 step 1 (2026-12-13): one sequence's prompt run as one batched chain gives the same logit bits for every
/// position as the token path (`forward_token` one at a time). Covers the batched Gated DeltaNet mixer and the Qwen3.5
/// gated attention on real models (skipped unless `NEXUS_BSL19_MODELS` lists GGUF/.nexus paths).
#[test]
fn real_models_prefill_chain_matches_token_path() {
    let Ok(list) = std::env::var("NEXUS_BSL19_MODELS") else {
        eprintln!("NEXUS_BSL19_MODELS not set; skipped");
        return;
    };
    let text =
        "Write a Python function that returns the n-th Fibonacci number, with a short docstring.";
    for path in list.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let engine = NexusEngine::load(Path::new(path), Some(512)).unwrap();
        let ids = engine.prompt_token_ids(text).unwrap();
        let mut tok_state = engine.new_state().unwrap();
        let want: Vec<Vec<u32>> = ids
            .iter()
            .enumerate()
            .map(|(i, &t)| bits(&engine.forward_token(t, i, &mut tok_state).unwrap()))
            .collect();
        let mut chain_state = engine.new_state().unwrap();
        let got = engine
            .forward_chain(&ids, 0, &mut chain_state, true)
            .unwrap();
        assert_eq!(
            got.len(),
            want.len(),
            "{path}: one logit row per prompt token"
        );
        for (i, (g, w)) in got.iter().zip(&want).enumerate() {
            assert!(
                &bits(g) == w,
                "{path}: position {i} differs between chain and token path"
            );
        }
        // The state each path left must continue identically: one more token on both.
        let next = argmax(
            &engine
                .forward_token(ids[0], ids.len(), &mut tok_state)
                .unwrap(),
        );
        let next_chain = argmax(
            &engine
                .forward_token(ids[0], ids.len(), &mut chain_state)
                .unwrap(),
        );
        assert_eq!(next, next_chain, "{path}: states diverge after the prompt");
        eprintln!(
            "{}: {} prompt positions bit-identical chain vs token path (batched path: {})",
            Path::new(path)
                .file_name()
                .unwrap_or_default()
                .to_string_lossy(),
            got.len(),
            engine.batched_forward_supported()
        );
    }
}
