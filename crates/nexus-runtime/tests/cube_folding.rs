// =============================================================================
// File: crates/nexus-runtime/tests/cube_folding.rs
// Purpose: Proves task RCR-8 of the Rubik's Cube runtime (cube folding): greedy decoding that drafts with the
//          model's own first layers (an early exit) and verifies with the full depth gives exactly the tokens of
//          plain greedy decoding, on dense and MoE models (session API); SSM models
//          fall back to plain decoding; bad exit depths are refused.
// Inputs/Outputs: Deterministic synthetic models compiled by `nexus_ollama` into a per-test scratch directory
//                 under CARGO_TARGET_TMPDIR (removed on drop); optional real models via NEXUS_REAL_FOLD_MODELS.
// Security controls exercised: exit depth range check (CWE-20), draft length bound (CWE-400).
// Dependencies: `nexus_runtime`, `nexus_ollama` (synthetic fixture builders already used by other tests).
// =============================================================================

use nexus_ollama::{
    build_synthetic_mamba_safetensors, build_synthetic_moe_safetensors,
    build_synthetic_transformer_gguf, compile_gguf, compile_safetensors, CompileOptions,
    QuantPolicy,
};
use nexus_runtime::{GenParams, NexusEngine, SpecOptions};
use std::fs;
use std::path::{Path, PathBuf};

/// Per-test scratch directory, deleted on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("fold_{label}_{}", std::process::id()));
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

fn greedy(n: usize) -> GenParams {
    GenParams {
        max_tokens: n,
        temperature: 0.0,
        repetition_penalty: 1.0,
        ..GenParams::default()
    }
}

/// Runs a whole session and returns its ids and the speculation report.
fn run(
    engine: &NexusEngine,
    prompt: &[u32],
    spec: SpecOptions,
    n: usize,
) -> (Vec<u32>, nexus_runtime::SpecReport) {
    let mut s = engine
        .begin_session(prompt.to_vec(), &greedy(n), spec)
        .unwrap();
    while s.needs_prefill() {
        s.prefill(64).unwrap();
    }
    let mut cb = |_: u32, _: &str| true;
    while !s.is_done() {
        s.step(&mut cb).unwrap();
    }
    let r = s.finish(&mut cb);
    (r.token_ids, r.speculative)
}

/// Early-exit drafting never changes greedy output, for every exit depth and draft length.
#[test]
fn early_exit_drafts_keep_greedy_output() {
    let scratch = Scratch::new("ident");
    let dense_src = scratch.0.join("dense.gguf");
    build_synthetic_transformer_gguf(&dense_src).unwrap();
    let dense = scratch.0.join("dense.nexus");
    compile_gguf(&dense_src, &dense, &opts()).unwrap();
    let moe_src = scratch.0.join("moe_st");
    build_synthetic_moe_safetensors(&moe_src).unwrap();
    let moe = scratch.0.join("moe.nexus");
    compile_safetensors(&moe_src, &moe, &opts()).unwrap();
    for (label, path) in [("dense", dense), ("moe", moe)] {
        let engine = NexusEngine::load(&path, Some(512)).unwrap();
        let layers = engine.manifest().layers.len();
        for prompt in [vec![3u32, 17, 42, 9, 5], vec![8u32, 8, 8, 8]] {
            let (want, _) = run(&engine, &prompt, SpecOptions::off(), 30);
            for exit in 1..layers {
                for draft in [1usize, 3, 8] {
                    let (got, rep) =
                        run(&engine, &prompt, SpecOptions::early_exit(exit, draft), 30);
                    assert_eq!(got, want, "{label}: exit {exit}, draft {draft}");
                    assert!(
                        rep.rounds > 0 && rep.proposed > 0,
                        "{label}: no drafts proposed"
                    );
                }
            }
        }
    }
}

/// SSM models cannot roll back their state, so speculation is off for them; bad exit depths are refused.
#[test]
fn early_exit_falls_back_on_ssm_and_refuses_bad_depths() {
    let scratch = Scratch::new("ssm");
    let src = scratch.0.join("mamba_st");
    build_synthetic_mamba_safetensors(&src).unwrap();
    let p = scratch.0.join("mamba.nexus");
    compile_safetensors(&src, &p, &opts()).unwrap();
    let engine = NexusEngine::load(&p, Some(512)).unwrap();
    let (want, _) = run(&engine, &[3, 4, 5], SpecOptions::off(), 12);
    let (got, rep) = run(&engine, &[3, 4, 5], SpecOptions::early_exit(1, 4), 12);
    assert_eq!(got, want);
    assert_eq!(rep.rounds, 0, "speculation must stay off on SSM models");

    let dense_src = scratch.0.join("dense.gguf");
    build_synthetic_transformer_gguf(&dense_src).unwrap();
    let dense = NexusEngine::load(&dense_src, Some(512)).unwrap();
    let layers = dense.manifest().layers.len();
    for bad in [layers, layers + 5] {
        assert!(dense
            .begin_session(vec![3, 4], &greedy(4), SpecOptions::early_exit(bad, 4))
            .is_err());
    }
    // Default depth (`0` = three quarters) is accepted.
    assert!(dense
        .begin_session(vec![3, 4], &greedy(4), SpecOptions::early_exit(0, 4))
        .is_ok());
}

/// Real-model measurement (skipped unless `NEXUS_REAL_FOLD_MODELS` lists model paths): identical greedy output,
/// acceptance rate and tokens/s against plain decoding, for a few exit depths.
#[test]
fn real_models_fold_losslessly() {
    let Ok(list) = std::env::var("NEXUS_REAL_FOLD_MODELS") else {
        eprintln!("NEXUS_REAL_FOLD_MODELS not set; skipped");
        return;
    };
    for path in list.split(',').filter(|p| !p.is_empty()) {
        let engine = NexusEngine::load(Path::new(path), Some(1024)).unwrap();
        let layers = engine.manifest().layers.len();
        let prompt = engine
            .prompt_token_ids("Write the numbers from one to thirty in words, separated by commas:")
            .unwrap();
        let t0 = std::time::Instant::now();
        let (want, _) = run(&engine, &prompt, SpecOptions::off(), 64);
        let base = t0.elapsed().as_secs_f64();
        let name = Path::new(path)
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_string();
        eprintln!(
            "{{\"model\":\"{name}\",\"mode\":\"plain\",\"layers\":{layers},\"tokens\":{},\"seconds\":{base:.3},\"tok_s\":{:.2}}}",
            want.len(),
            want.len() as f64 / base
        );
        for exit in [layers / 2, layers * 3 / 4, layers - 2] {
            for draft in [2usize, 4] {
                let t0 = std::time::Instant::now();
                let (got, rep) = run(&engine, &prompt, SpecOptions::early_exit(exit, draft), 64);
                let secs = t0.elapsed().as_secs_f64();
                let rate = rep.accepted as f64 / rep.proposed.max(1) as f64;
                eprintln!(
                    "{{\"model\":\"{name}\",\"mode\":\"early-exit\",\"exit\":{exit},\"draft\":{draft},\"tokens\":{},\"seconds\":{secs:.3},\"tok_s\":{:.2},\"accept\":{rate:.3},\"identical\":{}}}",
                    got.len(),
                    got.len() as f64 / secs,
                    got == want
                );
                assert_eq!(got, want, "{name}: exit {exit} draft {draft}");
            }
        }
    }
}
