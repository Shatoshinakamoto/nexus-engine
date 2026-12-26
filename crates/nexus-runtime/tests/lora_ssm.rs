//! @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-754, CWE-125.
//! tests/lora_ssm.rs -- PRC-22c (NRT-9): native LoRA training of Mamba-1 layers, checked against the engine.
//!
//! Purpose: (1) `check_trainable` accepts a model of Mamba-1 layers and one that mixes them with attention; (2) the
//! trainer's logits equal `NexusEngine::forward_token`, which pins the mixer formula, the convolution window and the
//! state; (3) the adapter gradient matches f64 finite differences through the recurrent path; (4) training lowers
//! the loss with the base in memory and with the base read layer by layer; (5) the longest allowed sequence can be
//! trained on without using up the stack. Mamba-2, Gated DeltaNet and short-conv layers are refused by the trainer.
//!
//! Inputs: synthetic safetensors written under CARGO_TARGET_TMPDIR only. Security: no network, no secrets; the
//! length test guards against a crash by a long input (CWE-674, CWE-400).

use nexus_ollama::{build_synthetic_hybrid_safetensors, build_synthetic_mamba_safetensors};
use nexus_runtime::lora_train::{LoraConfig, LoraTrainer, TrainExample, TrainMode};
use nexus_runtime::NexusEngine;
use std::path::PathBuf;

/// The two synthetic models under test: a hybrid AttentionMlp+MambaSsm and a pure Mamba-1 stack.
fn model(
    builder: fn(&std::path::Path) -> nexus_ollama::Result<PathBuf>,
    label: &str,
) -> NexusEngine {
    // Unique per test invocation: parallel tests share the process id, so a counter keeps their temp dirs
    // from colliding on the same files (a stale/corrupt write would make the load unwrap fail spuriously).
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("lora_ssm_{label}_{}_{n}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let src = builder(&d).unwrap();
    NexusEngine::load(&src, None).unwrap()
}

fn engine_logits(engine: &NexusEngine, ids: &[u32]) -> Vec<Vec<f32>> {
    let mut st = engine.new_state().unwrap();
    ids.iter()
        .enumerate()
        .map(|(p, &t)| engine.forward_token(t, p, &mut st).unwrap())
        .collect()
}

fn trainer_logits(tr: &LoraTrainer<'_>, ids: &[u32]) -> Vec<Vec<f32>> {
    tr.logits(ids)
        .unwrap()
        .to_dtype(candle_core::DType::F32)
        .unwrap()
        .to_vec2::<f32>()
        .unwrap()
}

fn max_diff(a: &[Vec<f32>], b: &[Vec<f32>]) -> f32 {
    a.iter()
        .zip(b)
        .flat_map(|(x, y)| x.iter().zip(y).map(|(p, q)| (p - q).abs()))
        .fold(0.0, f32::max)
}

const SEQ: [u32; 10] = [1, 17, 42, 5, 99, 3, 64, 8, 120, 33];

#[test]
fn ssm_layers_are_trainable() {
    for (label, path) in [
        (
            "hybrid",
            build_synthetic_hybrid_safetensors
                as fn(&std::path::Path) -> nexus_ollama::Result<PathBuf>,
        ),
        (
            "mamba",
            build_synthetic_mamba_safetensors
                as fn(&std::path::Path) -> nexus_ollama::Result<PathBuf>,
        ),
    ] {
        let engine = model(path, label);
        nexus_runtime::lora_train::check_trainable(&engine)
            .unwrap_or_else(|e| panic!("{label}: SSM layers refused: {e}"));
    }
}

#[test]
fn ssm_trainer_logits_equal_engine() {
    for (label, path) in [
        (
            "hybrid",
            build_synthetic_hybrid_safetensors
                as fn(&std::path::Path) -> nexus_ollama::Result<PathBuf>,
        ),
        (
            "mamba",
            build_synthetic_mamba_safetensors
                as fn(&std::path::Path) -> nexus_ollama::Result<PathBuf>,
        ),
    ] {
        let engine = model(path, label);
        let cfg = LoraConfig::default();
        let tr = LoraTrainer::new(&engine, cfg).unwrap();
        let diff = max_diff(&trainer_logits(&tr, &SEQ), &engine_logits(&engine, &SEQ));
        assert!(
            diff < 1e-4,
            "{label}: trainer/SSM mixer logits differ from engine by {diff}"
        );
    }
}

#[test]
fn ssm_adapter_gradient_matches_finite_differences() {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("lora_ssm_grad_{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let src = build_synthetic_hybrid_safetensors(&d).unwrap();
    let engine = NexusEngine::load(&src, None).unwrap();
    let cfg = LoraConfig {
        rank: 4,
        alpha: 8.0,
        dtype: candle_core::DType::F64,
        ..LoraConfig::default()
    };
    let mut tr = LoraTrainer::with_mode(&engine, cfg, TrainMode::Resident).unwrap();
    let ex = TrainExample::prompt_answer(&SEQ[..6], &SEQ[6..]);
    let targets = tr.targets();
    let mamba = targets.iter().filter(|t| t.contains("layers.1.")).count();
    assert_eq!(
        mamba, 2,
        "in_proj and out_proj of the Mamba layer: {targets:?}"
    );
    // Exercise every adapter on a MambaSsm layer so the recurrent mixer gradient path is checked.
    for t in &targets {
        for i in 0..4 {
            tr.nudge_adapter(t, true, i * 3, 0.05 * (i as f64 + 1.0))
                .unwrap();
        }
    }
    let eps = 1e-5;
    let mut checked = 0;
    for t in &targets {
        for (is_b, idx) in [(true, 0usize), (true, 3), (false, 0), (false, 5)] {
            let g = tr.adapter_gradient(t, is_b, &ex).unwrap()[idx];
            tr.nudge_adapter(t, is_b, idx, eps).unwrap();
            let up = tr.eval_loss(&ex).unwrap();
            tr.nudge_adapter(t, is_b, idx, -2.0 * eps).unwrap();
            let down = tr.eval_loss(&ex).unwrap();
            tr.nudge_adapter(t, is_b, idx, eps).unwrap();
            let fd = (up - down) / (2.0 * eps);
            let tol = 1e-6 + 1e-4 * fd.abs().max(g.abs());
            assert!(
                (g - fd).abs() <= tol,
                "{t} adapter[{is_b},{idx}]: analytic {g} != finite-diff {fd}"
            );
            checked += 1;
        }
    }
    assert!(
        checked > 0,
        "no adapter targets found; model may be all frozen"
    );
}

#[test]
fn ssm_training_lowers_loss() {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("lora_ssm_train_{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let src = build_synthetic_hybrid_safetensors(&d).unwrap();
    let engine = NexusEngine::load(&src, None).unwrap();
    let cfg = LoraConfig {
        rank: 4,
        alpha: 8.0,
        lr: 3e-3,
        dtype: candle_core::DType::F32,
        ..LoraConfig::default()
    };
    for mode in [TrainMode::Resident, TrainMode::Swept] {
        let mut tr = LoraTrainer::with_mode(&engine, cfg.clone(), mode).unwrap();
        let ex = TrainExample::prompt_answer(&SEQ[..6], &SEQ[6..]);
        let before = tr.eval_loss(&ex).unwrap();
        for _ in 0..5 {
            tr.step(std::slice::from_ref(&ex)).unwrap();
        }
        let after = tr.eval_loss(&ex).unwrap();
        assert!(
            after < before,
            "{mode:?}: training did not lower the loss ({before} -> {after})"
        );
    }
}

/// The state update makes one long chain of operations; walking it backwards must not use up the stack.
#[test]
fn longest_sequence_does_not_overflow_the_stack() {
    let engine = model(build_synthetic_mamba_safetensors, "long");
    let cfg = LoraConfig {
        rank: 1,
        alpha: 1.0,
        ..LoraConfig::default()
    };
    let ids: Vec<u32> = (0..nexus_runtime::lora_train::MAX_TRAIN_SEQ as u32)
        .map(|i| i % 100 + 1)
        .collect();
    let ex = TrainExample::prompt_answer(&ids[..8], &ids[8..]);
    let mamba = engine.manifest().layers.len();
    assert_eq!(
        mamba * ids.len(),
        nexus_runtime::lora_train::MAX_RESIDENT_MAMBA_STEPS,
        "this test must reach the limit it proves"
    );
    let mut tr = LoraTrainer::with_mode(&engine, cfg, TrainMode::Resident).unwrap();
    tr.step(std::slice::from_ref(&ex)).unwrap();
}
