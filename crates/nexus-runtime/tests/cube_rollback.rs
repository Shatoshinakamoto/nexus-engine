// =============================================================================
// File: crates/nexus-runtime/tests/cube_rollback.rs
// Purpose: Proves task RCR-6 of the Rubik's Cube runtime: a generation session can be checkpointed, changed (an
//          injection, more tokens) and rolled back, after which it continues exactly as if the change never
//          happened; and it can be forked into an independent branch. Checked on attention, MoE, Mamba (SSM) and
//          hybrid attention + SSM models, greedy and sampled.
// Inputs/Outputs: Deterministic synthetic models compiled by `nexus_ollama` into a per-test scratch directory
//                 under CARGO_TARGET_TMPDIR (removed on drop). No network, no real weights.
// Security controls exercised: a checkpoint of one model's session cannot be restored into another model's session
//   (CWE-664).
// Dependencies: `nexus_runtime`, `nexus_ollama` (synthetic fixture builders already used by other tests).
// =============================================================================

use nexus_ollama::{
    build_synthetic_hybrid_safetensors, build_synthetic_mamba_safetensors,
    build_synthetic_moe_safetensors, build_synthetic_transformer_gguf, compile_gguf,
    compile_safetensors, CompileOptions, QuantPolicy,
};
use nexus_runtime::{GenParams, GenSession, NexusEngine, SpecOptions};
use std::fs;
use std::path::{Path, PathBuf};

/// Per-test scratch directory, deleted on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("rollback_{label}_{}", std::process::id()));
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

/// Dense (GGUF), MoE, Mamba and hybrid synthetic models, compiled to `.nexus`.
fn models(dir: &Path) -> Vec<(&'static str, PathBuf)> {
    let dense_src = dir.join("dense.gguf");
    build_synthetic_transformer_gguf(&dense_src).unwrap();
    let dense = dir.join("dense.nexus");
    compile_gguf(&dense_src, &dense, &opts()).unwrap();
    let mut out = vec![("dense", dense)];
    for (label, build) in [
        ("moe", build_synthetic_moe_safetensors as fn(&Path) -> _),
        ("mamba", build_synthetic_mamba_safetensors),
        ("hybrid", build_synthetic_hybrid_safetensors),
    ] {
        let src = dir.join(format!("{label}_st"));
        build(&src).unwrap();
        let p = dir.join(format!("{label}.nexus"));
        compile_safetensors(&src, &p, &opts()).unwrap();
        out.push((label, p));
    }
    out
}

fn params(temperature: f32) -> GenParams {
    GenParams {
        max_tokens: 24,
        temperature,
        seed: 7,
        repetition_penalty: 1.0,
        ..GenParams::default()
    }
}

/// Prefills the prompt and decodes `n` steps; returns the ids produced by these steps.
fn steps(s: &mut GenSession<'_>, n: usize) -> Vec<u32> {
    while s.needs_prefill() {
        s.prefill(64).unwrap();
    }
    let mut ids = Vec::new();
    let mut cb = |t: u32, _: &str| {
        ids.push(t);
        true
    };
    for _ in 0..n {
        if s.is_done() {
            break;
        }
        s.step(&mut cb).unwrap();
    }
    ids
}

fn finish(s: GenSession<'_>) -> Vec<u32> {
    let mut cb = |_: u32, _: &str| true;
    s.finish(&mut cb).token_ids
}

/// Checkpoint, inject and decode, roll back: the session then finishes exactly like one that never injected.
#[test]
fn rollback_undoes_an_injection_on_every_layer_family() {
    let scratch = Scratch::new("undo");
    let prompt = vec![3u32, 17, 42, 9, 5];
    for (label, path) in models(&scratch.0) {
        let engine = NexusEngine::load(&path, Some(512)).unwrap();
        for temperature in [0.0f32, 0.8] {
            let p = params(temperature);
            let mut reference = engine
                .begin_session(prompt.clone(), &p, SpecOptions::off())
                .unwrap();
            steps(&mut reference, 24);
            let want = finish(reference);

            let mut s = engine
                .begin_session(prompt.clone(), &p, SpecOptions::off())
                .unwrap();
            steps(&mut s, 4);
            let cp = s.checkpoint();
            assert_eq!(cp.generated(), s.generated());
            s.inject_tokens(&[11, 12, 13]).unwrap();
            let changed = steps(&mut s, 6);
            s.rollback(cp).unwrap();
            steps(&mut s, 24);
            let got = finish(s);
            assert_eq!(
                got, want,
                "{label} t={temperature}: rollback did not restore the session"
            );
            // The injection does change the answer when kept (otherwise the test would prove nothing).
            assert!(
                !changed.is_empty(),
                "{label}: no tokens after the injection"
            );
            let mut kept = engine
                .begin_session(prompt.clone(), &p, SpecOptions::off())
                .unwrap();
            steps(&mut kept, 4);
            kept.inject_tokens(&[11, 12, 13]).unwrap();
            steps(&mut kept, 24);
            assert_ne!(
                finish(kept),
                want,
                "{label} t={temperature}: injection had no effect (vacuous)"
            );
        }
    }
}

/// A fork continues independently: the original is unaffected by what the branch does.
#[test]
fn fork_branches_without_touching_the_original() {
    let scratch = Scratch::new("fork");
    let prompt = vec![8u32, 1, 30, 2];
    for (label, path) in models(&scratch.0) {
        let engine = NexusEngine::load(&path, Some(512)).unwrap();
        let p = params(0.0);
        let mut reference = engine
            .begin_session(prompt.clone(), &p, SpecOptions::off())
            .unwrap();
        steps(&mut reference, 24);
        let want = finish(reference);

        let mut s = engine
            .begin_session(prompt.clone(), &p, SpecOptions::off())
            .unwrap();
        steps(&mut s, 3);
        let mut branch = s.fork();
        branch.inject_tokens(&[20, 21]).unwrap();
        steps(&mut branch, 8);
        steps(&mut s, 24);
        assert_eq!(finish(s), want, "{label}: the branch changed the original");
        let _ = finish(branch);
    }
}

/// A checkpoint from another model's session is refused.
#[test]
fn rollback_refuses_another_models_checkpoint() {
    let scratch = Scratch::new("other");
    let all = models(&scratch.0);
    let a = NexusEngine::load(&all[0].1, Some(512)).unwrap();
    let b = NexusEngine::load(&all[0].1, Some(512)).unwrap();
    let p = params(0.0);
    let mut sa = a.begin_session(vec![3, 4], &p, SpecOptions::off()).unwrap();
    let sb = b.begin_session(vec![3, 4], &p, SpecOptions::off()).unwrap();
    assert!(sa.rollback(sb.checkpoint()).is_err());
    assert!(sa.rollback(sa.checkpoint()).is_ok());
}

/// Real-model check (skipped unless `NEXUS_REAL_ROLLBACK_MODELS` lists model paths, comma-separated): a chat
/// answer with an injected user turn, rolled back, finishes exactly like the answer without it.
#[test]
fn real_models_roll_back_an_injected_turn() {
    let Ok(list) = std::env::var("NEXUS_REAL_ROLLBACK_MODELS") else {
        eprintln!("NEXUS_REAL_ROLLBACK_MODELS not set; skipped");
        return;
    };
    for path in list.split(',').filter(|p| !p.is_empty()) {
        let engine = NexusEngine::load(Path::new(path), Some(512)).unwrap();
        let prompt = engine
            .prompt_token_ids("Count from one to twenty in words:")
            .unwrap();
        let p = GenParams {
            max_tokens: 40,
            ..params(0.0)
        };
        let mut reference = engine
            .begin_session(prompt.clone(), &p, SpecOptions::off())
            .unwrap();
        steps(&mut reference, 40);
        let want = finish(reference);
        let mut s = engine
            .begin_session(prompt.clone(), &p, SpecOptions::off())
            .unwrap();
        steps(&mut s, 10);
        let cp = s.checkpoint();
        let ids = engine
            .prompt_token_ids(" Stop counting and say DONE.")
            .unwrap();
        s.inject_tokens(&ids).unwrap();
        let after = steps(&mut s, 12);
        s.rollback(cp).unwrap();
        steps(&mut s, 40);
        let got = finish(s);
        eprintln!(
            "{}: {} tokens, rolled back over {} injected + {} generated, identical={}",
            Path::new(path).file_name().unwrap().to_string_lossy(),
            got.len(),
            ids.len(),
            after.len(),
            got == want
        );
        assert_eq!(got, want, "{path}");
    }
}
