//! @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400, CWE-754.
//! tests/lora_moe_gemma.rs -- PRC-22 (NRT-9): native LoRA training of the other MoE families and of Gemma-style
//! layers.
//!
//! Purpose: prove that the trainer computes the same model the inference engine runs for each newly allowed layout,
//! and that its gradients are right: (1) trainer logits equal `NexusEngine::forward_token` in resident and swept mode
//! on small synthetic files: Gemma 2 (sliding window, attention + final soft-caps, sandwich norms, embedding scale),
//! Gemma 3 (local RoPE base, linear RoPE scaling, window pattern, Q/K norms), Granite and Granite-MoE (residual,
//! logit and attention scales), Qwen3-MoE (renormalised top-k), Qwen2-MoE (no renormalisation, sigmoid-gated shared
//! expert) and a Mixtral-style packed MoE; (2) adapter gradients equal f64 finite differences; (3) training lowers the
//! loss and the engine with the trained adapter computes the trainer's logits.
//! Inputs: synthetic GGUFs written under CARGO_TARGET_TMPDIR only. Security: no network, no secrets.

use nexus_ollama::{
    build_synthetic_packed_moe_gguf, build_synthetic_variant_gguf, compile_gguf, CompileOptions,
    QuantPolicy,
};
use nexus_runtime::lora_overlay::LoraOverlay;
use nexus_runtime::lora_train::{
    check_trainable, LoraConfig, LoraTrainer, TrainExample, TrainMode,
};
use nexus_runtime::NexusEngine;
use std::path::PathBuf;

/// Families under test; "mixtral" is the packed MoE builder (llama layout with routed experts).
const FAMILIES: [&str; 7] = [
    "gemma2",
    "gemma3",
    "granite",
    "granitemoe",
    "qwen3moe",
    "qwen2moe",
    "mixtral",
];

/// Compiles the synthetic GGUF of `family` (F16 weights) and loads it.
fn synthetic(family: &str, label: &str) -> NexusEngine {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("lora_mg_{family}_{label}_{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let src = d.join("s.gguf");
    let out = d.join("m.nexus");
    if family == "mixtral" {
        build_synthetic_packed_moe_gguf(&src).unwrap();
    } else {
        build_synthetic_variant_gguf(&src, family).unwrap();
    }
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

/// Long enough that a 2-token window cuts most of the context.
const SEQ: [u32; 12] = [1, 17, 42, 5, 99, 3, 64, 8, 120, 33, 71, 12];

#[test]
fn layouts_are_recognised_as_trainable() {
    for fam in FAMILIES {
        let engine = synthetic(fam, "chk");
        check_trainable(&engine).unwrap_or_else(|e| panic!("{fam}: {e}"));
        let v = &engine.manifest().architecture.variant;
        match fam {
            "gemma2" => assert!(
                v.sliding_window.is_some() && v.attn_softcap.is_some() && v.final_softcap.is_some()
            ),
            "gemma3" => assert!(v.rope_theta_local.is_some() && v.sliding_window_pattern.is_some()),
            "granite" | "granitemoe" => {
                assert!(v.residual_scale.is_some() && v.logit_scale.is_some())
            }
            "qwen2moe" => {
                let r = v.moe_routing.as_ref().expect("qwen2moe routing recorded");
                assert!(
                    !r.norm_topk,
                    "qwen2moe must not renormalise the chosen weights"
                );
                assert!(engine
                    .manifest()
                    .layers
                    .iter()
                    .any(|l| l.tensors.contains_key("shared.gate_inp")));
            }
            _ => {}
        }
        let tr = LoraTrainer::new(&engine, LoraConfig::default()).unwrap();
        assert!(!tr.targets().is_empty(), "{fam}: no adapter targets");
        assert!(
            tr.targets().iter().all(|n| !n.contains("experts.")),
            "{fam}: routed experts must not be adapted"
        );
    }
}

#[test]
fn trainer_forward_equals_engine_forward() {
    for fam in FAMILIES {
        let engine = synthetic(fam, "fw");
        let want = engine_logits(&engine, &SEQ);
        let range = want.iter().flatten().fold(0f32, |m, v| m.max(v.abs()));
        for mode in [TrainMode::Resident, TrainMode::Swept] {
            let tr = LoraTrainer::with_mode(&engine, LoraConfig::default(), mode).unwrap();
            let d = max_diff(&want, &trainer_logits(&tr, &SEQ));
            eprintln!("{fam} {mode:?}: max |diff| {d}, logit range {range}");
            assert!(
                d < 1e-4 * range.max(1.0),
                "{fam} {mode:?}: trainer and engine logits differ by {d}"
            );
        }
    }
}

#[test]
fn gradients_match_finite_differences() {
    for fam in FAMILIES {
        let engine = synthetic(fam, "gr");
        let cfg = LoraConfig {
            rank: 4,
            dtype: candle_core::DType::F64,
            ..LoraConfig::default()
        };
        let mut tr = LoraTrainer::with_mode(&engine, cfg, TrainMode::Resident).unwrap();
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
                    "{fam} {t} {} [{idx}]: autodiff {g} vs finite difference {fd}",
                    if is_b { "B" } else { "A" }
                );
                checked += 1;
            }
        }
        eprintln!("{fam}: {checked} gradient entries match finite differences");
        assert!(checked >= 4 * 4, "{fam}: only {checked} checks");
    }
}

#[test]
fn training_lowers_loss_and_engine_runs_the_adapter() {
    for fam in FAMILIES {
        let engine = synthetic(fam, "tr");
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
        eprintln!("{fam}: loss {first} -> {last}");
        assert!(last < first * 0.5, "{fam}: loss {first} -> {last}");

        let tensors = tr.adapter_tensors().unwrap();
        let ov = LoraOverlay::from_tensors(engine.file(), &tensors, tr.config().alpha).unwrap();
        let base = engine_logits(&engine, &SEQ);
        engine.set_adapter(Some(ov));
        let adapted = engine_logits(&engine, &SEQ);
        let want = trainer_logits(&tr, &SEQ);
        let d = max_diff(&adapted, &want);
        let range = want.iter().flatten().fold(0f32, |m, v| m.max(v.abs()));
        eprintln!("{fam}: engine with adapter vs trainer max |diff| {d}");
        assert!(
            d < 1e-4 * range.max(1.0),
            "{fam}: engine with adapter differs from trainer by {d}"
        );
        assert!(
            max_diff(&adapted, &base) > 1e-3,
            "{fam}: adapter had no effect"
        );
        engine.set_adapter(None);
    }
}

/// Layouts the trainer still cannot compute stay refused by name (CWE-754).
#[test]
fn unsupported_layouts_stay_refused() {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("lora_mg_ref_{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let src = d.join("s.gguf");
    let out = d.join("m.nexus");
    // Qwen3.5 Gated DeltaNet layers (state-space style): not computed by the trainer.
    nexus_ollama::build_synthetic_qwen35_gguf(&src, false, false).unwrap();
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
    let engine = NexusEngine::load(&out, None).unwrap();
    assert!(check_trainable(&engine).is_err());
}

/// Real Gemma 3 (the archived runs use Gemma 3 270M instruct, Q8_0): the trainer computes the engine's logits on a
/// short prompt and on one longer than the model's sliding window (so the window mask really cuts context), and a few
/// training steps lower the loss. Skipped unless `NEXUS_REAL_GEMMA3_MODEL` names a compiled `.nexus` file (read only).
#[test]
fn real_gemma3_trainer_matches_engine() {
    let Ok(path) = std::env::var("NEXUS_REAL_GEMMA3_MODEL") else {
        eprintln!("skipped: NEXUS_REAL_GEMMA3_MODEL not set");
        return;
    };
    let engine = NexusEngine::load(&path, None).unwrap();
    check_trainable(&engine).unwrap();
    let v = &engine.manifest().architecture.variant;
    eprintln!(
        "family {} window {:?} pattern {:?} local theta {:?} freq scale {:?} softcap {:?}",
        engine.manifest().architecture.family,
        v.sliding_window,
        v.sliding_window_pattern,
        v.rope_theta_local,
        v.rope_freq_scale,
        v.attn_softcap
    );
    let ids = engine
        .prompt_token_ids(
            "The capital of France is Paris. The capital of Italy is Rome. The capital of Spain is",
        )
        .unwrap();
    let argmax = |v: &Vec<f32>| {
        v.iter()
            .enumerate()
            .max_by(|x, y| x.1.total_cmp(y.1))
            .unwrap()
            .0
    };
    // Longer than the window: a numbered list the model can continue (tokens past the window see only its tail).
    let window = v.sliding_window.unwrap_or(0);
    let long_text: String = (1..400).map(|i| format!("{i}, ")).collect();
    let mut long = engine.prompt_token_ids(&long_text).unwrap();
    long.truncate(window + 64);
    eprintln!("long prompt {} tokens (window {window})", long.len());
    let tr = LoraTrainer::with_mode(&engine, LoraConfig::default(), TrainMode::Swept).unwrap();
    let la = engine_logits(&engine, &long);
    let lb = trainer_logits(&tr, &long);
    let lrange = la.iter().flatten().fold(0f32, |m, v| m.max(v.abs()));
    let ld = max_diff(&la, &lb);
    let lagree = la
        .iter()
        .zip(&lb)
        .filter(|(x, y)| argmax(x) == argmax(y))
        .count();
    eprintln!(
        "real Gemma 3 long: max |diff| {ld}, logit range {lrange}, argmax agreement {lagree}/{}",
        long.len()
    );
    assert!(
        long.len() > window && ld < 1e-3 * lrange,
        "long prompt: max diff {ld} vs range {lrange}"
    );
    assert!(
        lagree + 1 >= long.len(),
        "long prompt argmax agreement {lagree}/{}",
        long.len()
    );
    drop((tr, la, lb));
    let a = engine_logits(&engine, &ids);
    let range = a.iter().flatten().fold(0f32, |m, v| m.max(v.abs()));
    for mode in [TrainMode::Swept, TrainMode::Resident] {
        let tr = LoraTrainer::with_mode(&engine, LoraConfig::default(), mode).unwrap();
        let b = trainer_logits(&tr, &ids);
        let d = max_diff(&a, &b);
        let agree = a
            .iter()
            .zip(&b)
            .filter(|(x, y)| argmax(x) == argmax(y))
            .count();
        eprintln!(
            "real Gemma 3 {mode:?}: {} tokens, max |diff| {d}, logit range {range}, argmax agreement {agree}/{}, {} adapter params",
            ids.len(),
            ids.len(),
            tr.trainable_params()
        );
        assert!(d < 1e-3 * range, "{mode:?}: max diff {d} vs range {range}");
        assert_eq!(agree, ids.len());
    }
    let cfg = LoraConfig {
        rank: 8,
        lr: 1e-3,
        ..LoraConfig::default()
    };
    let mut tr = LoraTrainer::with_mode(&engine, cfg, TrainMode::Swept).unwrap();
    let split = ids.len() - 4;
    let ex = TrainExample::prompt_answer(&ids[..split], &ids[split..]);
    let first = tr.eval_loss(&ex).unwrap();
    for _ in 0..8 {
        tr.step(std::slice::from_ref(&ex)).unwrap();
    }
    let last = tr.eval_loss(&ex).unwrap();
    eprintln!("real Gemma 3 training: loss {first} -> {last}");
    assert!(last < first, "loss {first} -> {last}");
}
