//! @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
//! tests/lora_deepseek.rs -- NRT-3b: native LoRA training of DeepSeek models (MLA attention + DeepSeek MoE).
//!
//! Purpose: prove that the trainer computes the same DeepSeek model the inference engine runs, and trains it right:
//! (1) trainer logits equal `NexusEngine::forward_token` (absorbed MLA, sparse MoE) on small synthetic DeepSeek-V2
//! and DeepSeek-V3 files, in resident and slice-swept mode; (2) adapter gradients on every MLA projection and on the
//! shared experts equal f64 finite differences; (3) swept training gives the same adapter as resident training;
//! (4) training lowers the loss and the engine with the trained adapter installed (including the merged `kv_b_proj`
//! correction) computes the trainer's logits; (5) a real DeepSeek cut matches the engine when
//! `NEXUS_REAL_DEEPSEEK_MODEL` points at one (the archived runs use the first two blocks of DeepSeek-Coder-V2-Lite).
//! Inputs: synthetic GGUFs written under CARGO_TARGET_TMPDIR; optionally the model file named above (read only).
//! Security: no network, no secrets; temp files only under CARGO_TARGET_TMPDIR.

use nexus_ollama::{build_synthetic_deepseek2_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::lora_overlay::LoraOverlay;
use nexus_runtime::lora_train::{
    check_trainable, LoraConfig, LoraTrainer, TrainExample, TrainMode,
};
use nexus_runtime::NexusEngine;
use std::path::PathBuf;

/// Compiles the synthetic DeepSeek GGUF (V2 shape, or V3 with `v3`) and loads it.
fn synthetic(label: &str, v3: bool) -> NexusEngine {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("lora_ds_{label}_{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let src = d.join("s.gguf");
    let out = d.join("m.nexus");
    build_synthetic_deepseek2_gguf(&src, v3).unwrap();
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

const SEQ: [u32; 12] = [1, 17, 42, 5, 99, 3, 64, 8, 120, 33, 71, 12];

#[test]
fn deepseek_models_are_trainable_and_layouts_are_recognised() {
    for v3 in [false, true] {
        let engine = synthetic(if v3 { "chk3" } else { "chk2" }, v3);
        check_trainable(&engine).unwrap();
        let m = engine.manifest();
        assert_eq!(m.architecture.family, "deepseek2");
        assert_eq!(
            m.architecture
                .variant
                .mla
                .as_ref()
                .unwrap()
                .q_lora_rank
                .is_some(),
            v3
        );
        let tr = LoraTrainer::new(&engine, LoraConfig::default()).unwrap();
        let t = tr.targets();
        // DeepSeek has no k_proj/v_proj; every MLA projection and the shared experts are adapted, routed experts not.
        assert!(
            t.iter().all(|n| !n.contains(".k_proj")
                && !n.contains(".v_proj")
                && !n.contains("experts.")),
            "{t:?}"
        );
        assert!(t.iter().any(|n| n.ends_with("kv_b_proj.weight")));
        assert!(t.iter().any(|n| n.ends_with("kv_a_proj_with_mqa.weight")));
        assert!(t.iter().any(|n| n.contains("moe.shared.down_proj")));
        assert!(t.iter().any(|n| n.ends_with(if v3 {
            "q_b_proj.weight"
        } else {
            "q_proj.weight"
        })));
        // A role no layer has is refused when it is the only one asked for.
        let cfg = LoraConfig {
            roles: vec!["k_proj".into()],
            ..LoraConfig::default()
        };
        assert!(LoraTrainer::new(&engine, cfg).is_err());
    }
}

#[test]
fn trainer_forward_equals_engine_forward() {
    for v3 in [false, true] {
        let engine = synthetic(if v3 { "fw3" } else { "fw2" }, v3);
        let want = engine_logits(&engine, &SEQ);
        for mode in [TrainMode::Resident, TrainMode::Swept] {
            let tr = LoraTrainer::with_mode(&engine, LoraConfig::default(), mode).unwrap();
            let d = max_diff(&want, &trainer_logits(&tr, &SEQ));
            let range = want.iter().flatten().fold(0f32, |m, v| m.max(v.abs()));
            eprintln!("v3={v3} {mode:?}: max |diff| {d}, logit range {range}");
            assert!(
                d < 1e-4 * range.max(1.0),
                "v3={v3} {mode:?}: trainer and engine logits differ by {d}"
            );
        }
    }
}

#[test]
fn gradients_match_finite_differences() {
    for v3 in [false, true] {
        let engine = synthetic(if v3 { "gr3" } else { "gr2" }, v3);
        for mode in [TrainMode::Resident, TrainMode::Swept] {
            let cfg = LoraConfig {
                rank: 4,
                dtype: candle_core::DType::F64,
                ..LoraConfig::default()
            };
            let mut tr = LoraTrainer::with_mode(&engine, cfg, mode).unwrap();
            let ex = TrainExample::prompt_answer(&SEQ[..6], &SEQ[6..]);
            let targets = tr.targets();
            for t in &targets {
                for i in 0..6 {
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
                        "v3={v3} {mode:?} {t} {} [{idx}]: autodiff {g} vs finite difference {fd}",
                        if is_b { "B" } else { "A" }
                    );
                    checked += 1;
                }
            }
            assert!(checked >= 4 * 10, "only {checked} checks");
        }
    }
}

#[test]
fn swept_training_equals_resident_training() {
    let engine = synthetic("sw", true);
    let cfg = LoraConfig {
        rank: 4,
        lr: 1e-2,
        ..LoraConfig::default()
    };
    let mut res = LoraTrainer::with_mode(&engine, cfg.clone(), TrainMode::Resident).unwrap();
    let mut swp = LoraTrainer::with_mode(&engine, cfg, TrainMode::Swept).unwrap();
    let batch = [
        TrainExample::prompt_answer(&SEQ[..5], &SEQ[5..]),
        TrainExample::prompt_answer(&SEQ[2..6], &SEQ[6..10]),
    ];
    for _ in 0..4 {
        let l1 = res.step(&batch).unwrap();
        let l2 = swp.step(&batch).unwrap();
        assert!(
            (l1 - l2).abs() < 1e-5 * l1.abs().max(1.0),
            "loss {l1} vs {l2}"
        );
    }
    for (x, y) in res
        .adapter_tensors()
        .unwrap()
        .iter()
        .zip(&swp.adapter_tensors().unwrap())
    {
        assert_eq!(x.name, y.name);
        let f = |d: &[u8]| {
            d.chunks(4)
                .map(|c| f32::from_le_bytes(c.try_into().unwrap()))
                .collect::<Vec<_>>()
        };
        let d = f(&x.data)
            .iter()
            .zip(f(&y.data))
            .map(|(p, q)| (p - q).abs())
            .fold(0f32, f32::max);
        assert!(d < 1e-5, "{}: adapters differ by {d}", x.name);
    }
}

#[test]
fn training_lowers_loss_and_engine_runs_the_adapter() {
    for v3 in [false, true] {
        let engine = synthetic(if v3 { "tr3" } else { "tr2" }, v3);
        let cfg = LoraConfig {
            rank: 4,
            lr: 2e-2,
            ..LoraConfig::default()
        };
        let mut tr = LoraTrainer::new(&engine, cfg).unwrap();
        let ex = TrainExample::prompt_answer(&SEQ[..5], &SEQ[5..]);
        let first = tr.eval_loss(&ex).unwrap();
        for _ in 0..60 {
            tr.step(std::slice::from_ref(&ex)).unwrap();
        }
        let last = tr.eval_loss(&ex).unwrap();
        eprintln!("v3={v3}: loss {first} -> {last}");
        assert!(last < first * 0.5, "v3={v3}: loss {first} -> {last}");

        // The engine with the adapter installed (kv_b_proj's correction merged into its absorbed matrix, the others
        // applied as low-rank overlays) computes the trainer's logits.
        let tensors = tr.adapter_tensors().unwrap();
        let ov = LoraOverlay::from_tensors(engine.file(), &tensors, tr.config().alpha).unwrap();
        assert_eq!(ov.len(), tr.targets().len());
        let base = engine_logits(&engine, &SEQ);
        engine.set_adapter(Some(ov));
        let adapted = engine_logits(&engine, &SEQ);
        let want = trainer_logits(&tr, &SEQ);
        let d = max_diff(&adapted, &want);
        let range = want.iter().flatten().fold(0f32, |m, v| m.max(v.abs()));
        assert!(
            d < 1e-4 * range.max(1.0),
            "v3={v3}: engine with adapter differs from trainer by {d}"
        );
        assert!(max_diff(&adapted, &base) > 1e-2, "adapter had no effect");
        engine.set_adapter(None);
        assert_eq!(
            engine_logits(&engine, &SEQ),
            base,
            "removing the adapter restores the base"
        );
    }
}

/// The real DeepSeek-Coder-V2-Lite cut (one dense and one MoE block): the trainer computes the engine's logits.
#[test]
fn real_deepseek_trainer_matches_engine() {
    let Ok(path) = std::env::var("NEXUS_REAL_DEEPSEEK_MODEL") else {
        eprintln!("skipped: NEXUS_REAL_DEEPSEEK_MODEL not set");
        return;
    };
    let engine = NexusEngine::load(&path, None).unwrap();
    let ids = engine
        .prompt_token_ids("def fibonacci(n):\n    \"\"\"Return the n-th Fibonacci number.\"\"\"")
        .unwrap();
    let a = engine_logits(&engine, &ids);
    let range = a.iter().flatten().fold(0f32, |m, v| m.max(v.abs()));
    for mode in [TrainMode::Swept, TrainMode::Resident] {
        let tr = LoraTrainer::with_mode(&engine, LoraConfig::default(), mode).unwrap();
        let b = trainer_logits(&tr, &ids);
        let d = max_diff(&a, &b);
        let argmax = |v: &Vec<f32>| {
            v.iter()
                .enumerate()
                .max_by(|x, y| x.1.total_cmp(y.1))
                .unwrap()
                .0
        };
        let agree = a
            .iter()
            .zip(&b)
            .filter(|(x, y)| argmax(x) == argmax(y))
            .count();
        eprintln!(
            "real DeepSeek {mode:?}: {} tokens, max |diff| {d}, logit range {range}, argmax agreement {agree}/{}, {} adapter params",
            ids.len(),
            ids.len(),
            tr.trainable_params()
        );
        assert!(d < 1e-3 * range, "{mode:?}: max diff {d} vs range {range}");
        assert_eq!(agree, ids.len());
    }
}
