//! @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
//! tests/lora_native.rs -- NRT-9: native LoRA training inside NEXUS.
//!
//! Purpose: prove that (1) the trainer's forward pass is the same model the inference engine runs, (2) its gradients
//! are right (finite differences in f64), (3) training lowers the loss, (4) a trained adapter installed in the
//! inference engine gives the trainer's logits, (5) the adapter survives a signed `.nxu` round trip through the
//! fail-closed verifier, and (6) unsupported models and settings are refused by name. A real-model check runs when
//! `NEXUS_REAL_TRAIN_MODEL` points at a supported `.nexus` (Qwen 2.5 0.5B in the archived runs).
//! Security: temp files only under CARGO_TARGET_TMPDIR; the test signing key is created there and never reused.

use nexus_ollama::{
    build_synthetic_packed_moe_gguf, build_synthetic_transformer_gguf, compile_gguf,
    CompileOptions, QuantPolicy,
};
use nexus_runtime::lora_overlay::{file_sha256, LoraOverlay, NexusBase};
use nexus_runtime::lora_train::{
    check_trainable, LoraConfig, LoraTrainer, TrainExample, TrainMode,
};
use nexus_runtime::media_signing::SigningKey;
use nexus_runtime::nxu::{build_update, BaseRef, SignRequest, Stats, VerifyPolicy};
use nexus_runtime::NexusEngine;
use std::path::PathBuf;

fn tmp(label: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("lora_{label}_{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn synthetic(label: &str, moe: bool) -> (NexusEngine, PathBuf) {
    let dir = tmp(label);
    let src = dir.join("s.gguf");
    let out = dir.join("m.nexus");
    if moe {
        build_synthetic_packed_moe_gguf(&src).unwrap();
    } else {
        build_synthetic_transformer_gguf(&src).unwrap();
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
    (NexusEngine::load(&out, None).unwrap(), out)
}

/// Engine logits for every position of `ids`, one token at a time from a fresh state.
fn engine_logits(engine: &NexusEngine, ids: &[u32]) -> Vec<Vec<f32>> {
    let mut st = engine.new_state().unwrap();
    ids.iter()
        .enumerate()
        .map(|(p, &t)| engine.forward_token(t, p, &mut st).unwrap())
        .collect()
}

fn trainer_logits(tr: &LoraTrainer<'_>, ids: &[u32]) -> Vec<Vec<f32>> {
    let l = tr.logits(ids).unwrap();
    l.to_dtype(candle_core::DType::F32)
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
fn trainer_forward_equals_engine_forward() {
    let (engine, _) = synthetic("exact", false);
    let tr = LoraTrainer::new(&engine, LoraConfig::default()).unwrap();
    let d = max_diff(&engine_logits(&engine, &SEQ), &trainer_logits(&tr, &SEQ));
    assert!(d < 2e-3, "trainer and engine logits differ by {d}");
}

#[test]
fn gradients_match_finite_differences() {
    let (engine, _) = synthetic("grad", false);
    let cfg = LoraConfig {
        rank: 4,
        dtype: candle_core::DType::F64,
        ..LoraConfig::default()
    };
    let mut tr = LoraTrainer::new(&engine, cfg).unwrap();
    let ex = TrainExample::prompt_answer(&SEQ[..6], &SEQ[6..]);
    let targets = tr.targets();
    // Give B non-zero values so A's gradient is non-zero too.
    for t in &targets {
        for i in 0..8 {
            tr.nudge_adapter(t, true, i * 3, 0.05 * (i as f64 + 1.0))
                .unwrap();
        }
    }
    let eps = 1e-5;
    let mut checked = 0;
    for t in targets
        .iter()
        .filter(|t| t.contains("q_proj") || t.contains("down_proj"))
    {
        for (is_b, idx) in [(true, 0usize), (true, 5), (false, 0), (false, 7)] {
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
                "{t} {} [{idx}]: autodiff {g} vs finite difference {fd}",
                if is_b { "B" } else { "A" }
            );
            checked += 1;
        }
    }
    assert!(checked >= 8);
}

#[test]
fn training_lowers_loss_and_engine_runs_the_adapter() {
    let (engine, path) = synthetic("train", false);
    let cfg = LoraConfig {
        rank: 4,
        lr: 2e-2,
        ..LoraConfig::default()
    };
    let mut tr = LoraTrainer::new(&engine, cfg).unwrap();
    let ex = TrainExample::prompt_answer(&SEQ[..5], &SEQ[5..]);
    let first = tr.eval_loss(&ex).unwrap();
    for _ in 0..80 {
        tr.step(std::slice::from_ref(&ex)).unwrap();
    }
    let last = tr.eval_loss(&ex).unwrap();
    assert!(last < first * 0.5, "loss {first} -> {last}");
    assert_eq!(tr.steps(), 80);

    // The inference engine with the trained adapter installed computes the trainer's logits.
    let tensors = tr.adapter_tensors().unwrap();
    let ov = LoraOverlay::from_tensors(engine.file(), &tensors, tr.config().alpha).unwrap();
    assert_eq!(ov.len(), tr.targets().len());
    let base_logits = engine_logits(&engine, &SEQ);
    engine.set_adapter(Some(ov));
    assert!(engine.has_adapter());
    let adapted = engine_logits(&engine, &SEQ);
    let d = max_diff(&adapted, &trainer_logits(&tr, &SEQ));
    assert!(d < 2e-3, "engine with adapter differs from trainer by {d}");
    assert!(
        max_diff(&adapted, &base_logits) > 1e-2,
        "adapter had no effect"
    );
    // Removing the adapter restores the base exactly.
    engine.set_adapter(None);
    assert_eq!(engine_logits(&engine, &SEQ), base_logits);

    // Signed .nxu round trip through the full verifier.
    let dir = path.parent().unwrap().to_path_buf();
    let key = SigningKey::load_or_create_at(&dir.join("test-update-key.pk8")).unwrap();
    let sha = file_sha256(&path).unwrap();
    let base = NexusBase::new(engine.file(), sha.clone());
    let now = nexus_runtime::nxu::unix_now();
    let req = SignRequest {
        base: BaseRef {
            sha256: sha,
            arch: base.arch_id().to_string(),
            params: base.param_count(),
        },
        alpha_milli: (tr.config().alpha * 1000.0) as u64,
        parent: None,
        stats: Stats {
            rows: tr.rows(),
            steps: tr.steps(),
            dp_epsilon_milli: None,
            clip_norm_milli: 0,
        },
        issued_at: now,
        lifetime_s: 3600,
    };
    let bytes = build_update(&key, &tensors, &req).unwrap();
    let mut policy = VerifyPolicy::at(now);
    policy.max_rel_norm = 10.0; // a synthetic base is tiny, so the relative norm is large; real runs keep the default
    let ov = LoraOverlay::from_nxu(&bytes, &base, &policy).unwrap();
    assert!(ov.update_id.is_some());
    engine.set_adapter(Some(ov));
    assert!(max_diff(&engine_logits(&engine, &SEQ), &adapted) < 1e-5);
    assert!(engine.adapter_id().is_some());
    // BF16 export (the train-lora default): half the bytes, same model to BF16 precision.
    let t16 = tr
        .adapter_tensors_as(nexus_runtime::native_io::Dt::Bf16)
        .unwrap();
    let b16 = build_update(&key, &t16, &req).unwrap();
    assert!(
        b16.len() < bytes.len() * 6 / 10,
        "bf16 update {} vs f32 {}",
        b16.len(),
        bytes.len()
    );
    engine.set_adapter(Some(LoraOverlay::from_nxu(&b16, &base, &policy).unwrap()));
    let d16 = max_diff(&engine_logits(&engine, &SEQ), &adapted);
    // BF16 keeps 8 significant bits (relative step 2^-8), and A and B are rounded separately, so the error scales
    // with how far the adapter moves the logits. The bound is 2% of that move. The old fixed 0.05 broke when the
    // AVX-512 gemm kernels (1b1b77f2, 2026-12-12) changed training rounding: measured 2026-12-19, the adapter moves
    // logits by 8.26 and bf16 export differs by 0.086 (1.0%).
    let shift = max_diff(&adapted, &base_logits);
    assert!(
        d16 < 0.02 * shift.max(1.0),
        "bf16 adapter changes logits by {d16} (adapter moves them by {shift})"
    );
    engine.set_adapter(Some(LoraOverlay::from_nxu(&bytes, &base, &policy).unwrap()));
    // A flipped byte in the body is refused by the verifier.
    let mut bad = bytes.clone();
    let n = bad.len();
    bad[n - 3] ^= 0x40;
    assert!(LoraOverlay::from_nxu(&bad, &base, &policy).is_err());
    // An update for another base is refused.
    let other = NexusBase::new(engine.file(), "0".repeat(64));
    assert!(LoraOverlay::from_nxu(&bytes, &other, &policy).is_err());
}

/// NRT-10: slice-swept training (one layer in memory at a time, checkpoints and recomputation) gives the same
/// logits, the same gradients and, after several steps, the same adapter as resident training.
#[test]
fn swept_training_equals_resident_training() {
    let (engine, _) = synthetic("swept", false);
    let cfg = LoraConfig {
        rank: 4,
        lr: 1e-2,
        dtype: candle_core::DType::F64,
        ..LoraConfig::default()
    };
    let mut res = LoraTrainer::with_mode(&engine, cfg.clone(), TrainMode::Resident).unwrap();
    let mut swp = LoraTrainer::with_mode(&engine, cfg, TrainMode::Swept).unwrap();
    assert_eq!(swp.mode(), TrainMode::Swept);
    let ex = TrainExample::prompt_answer(&SEQ[..5], &SEQ[5..]);
    let ex2 = TrainExample::prompt_answer(&SEQ[..3], &SEQ[3..8]);
    // Non-zero B everywhere so every gradient path is exercised.
    for t in res.targets() {
        for i in 0..6 {
            res.nudge_adapter(&t, true, i * 5, 0.03 * (i as f64 + 1.0))
                .unwrap();
            swp.nudge_adapter(&t, true, i * 5, 0.03 * (i as f64 + 1.0))
                .unwrap();
        }
    }
    assert!(max_diff(&trainer_logits(&res, &SEQ), &trainer_logits(&swp, &SEQ)) < 1e-9);
    for t in res.targets() {
        for is_b in [false, true] {
            let a = res.adapter_gradient(&t, is_b, &ex).unwrap();
            let b = swp.adapter_gradient(&t, is_b, &ex).unwrap();
            let d = a
                .iter()
                .zip(&b)
                .map(|(x, y)| (x - y).abs())
                .fold(0.0, f64::max);
            let scale = a.iter().fold(0f64, |m, v| m.max(v.abs())).max(1e-12);
            assert!(
                d <= 1e-9 * scale.max(1.0),
                "{t} {is_b}: swept gradient differs by {d} (scale {scale})"
            );
        }
    }
    let batch = [ex.clone(), ex2];
    for _ in 0..4 {
        let l1 = res.step(&batch).unwrap();
        let l2 = swp.step(&batch).unwrap();
        assert!((l1 - l2).abs() < 1e-9, "loss {l1} vs {l2}");
    }
    let ta = res.adapter_tensors().unwrap();
    let tb = swp.adapter_tensors().unwrap();
    assert_eq!(ta.len(), tb.len());
    for (x, y) in ta.iter().zip(&tb) {
        assert_eq!(x.name, y.name);
        let fx: Vec<f32> = x
            .data
            .chunks(4)
            .map(|c| f32::from_le_bytes(c.try_into().unwrap()))
            .collect();
        let fy: Vec<f32> = y
            .data
            .chunks(4)
            .map(|c| f32::from_le_bytes(c.try_into().unwrap()))
            .collect();
        let d = fx
            .iter()
            .zip(&fy)
            .map(|(p, q)| (p - q).abs())
            .fold(0f32, f32::max);
        assert!(d < 1e-6, "{}: adapters differ by {d}", x.name);
    }
}

#[test]
fn unsupported_models_and_settings_are_refused() {
    // Packed MoE layers are trainable since PRC-22 (tests/lora_moe_gemma.rs); Gated DeltaNet layers are not.
    let (moe, _) = synthetic("moe", true);
    check_trainable(&moe).unwrap();
    let d = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("lora_q35_{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    nexus_ollama::build_synthetic_qwen35_gguf(&d.join("s.gguf"), false, false).unwrap();
    nexus_ollama::compile_gguf(
        &d.join("s.gguf"),
        &d.join("m.nexus"),
        &nexus_ollama::CompileOptions {
            policy: nexus_ollama::QuantPolicy::F16,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    let q35 = NexusEngine::load(d.join("m.nexus"), None).unwrap();
    let e = check_trainable(&q35).unwrap_err().to_string();
    assert!(e.contains("does not support"), "{e}");
    let (engine, _) = synthetic("cfg", false);
    for cfg in [
        LoraConfig {
            rank: 0,
            ..LoraConfig::default()
        },
        LoraConfig {
            rank: 65,
            ..LoraConfig::default()
        },
        LoraConfig {
            lr: f64::NAN,
            ..LoraConfig::default()
        },
        LoraConfig {
            roles: vec!["token_embd".into()],
            ..LoraConfig::default()
        },
        LoraConfig {
            alpha: -1.0,
            ..LoraConfig::default()
        },
    ] {
        assert!(LoraTrainer::new(&engine, cfg).is_err());
    }
    let tr = LoraTrainer::new(&engine, LoraConfig::default()).unwrap();
    assert!(tr.logits(&[]).is_err());
    assert!(tr.logits(&[100_000]).is_err());
    assert!(tr
        .eval_loss(&TrainExample {
            ids: vec![1, 2],
            target: vec![false, false],
            spans: vec![]
        })
        .is_err());
    assert!(tr
        .logits(&vec![1u32; nexus_runtime::lora_train::MAX_TRAIN_SEQ + 1])
        .is_err());
}

/// Real model: the trainer's forward equals the engine's on Qwen 2.5 (NeoX RoPE, Q/K/V biases, GQA, tied head).
#[test]
fn real_model_trainer_matches_engine() {
    let Ok(path) = std::env::var("NEXUS_REAL_TRAIN_MODEL") else {
        eprintln!("skipped: NEXUS_REAL_TRAIN_MODEL not set");
        return;
    };
    let engine = NexusEngine::load(&path, None).unwrap();
    let ids = engine
        .prompt_token_ids("The capital of France is Paris, and the capital of Italy is")
        .unwrap();
    let a = engine_logits(&engine, &ids);
    // Both modes: the swept trainer reads one layer at a time and must compute the same model.
    let swept = LoraTrainer::with_mode(&engine, LoraConfig::default(), TrainMode::Swept).unwrap();
    let ds = max_diff(&a, &trainer_logits(&swept, &ids));
    drop(swept);
    let tr = LoraTrainer::new(&engine, LoraConfig::default()).unwrap();
    let b = trainer_logits(&tr, &ids);
    eprintln!("real exactness, swept mode: max |diff| {ds}");
    assert!(ds < 1e-3, "swept logits differ by {ds}");
    let d = max_diff(&a, &b);
    let range = a.iter().flatten().fold(0f32, |m, v| m.max(v.abs()));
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
    eprintln!("real exactness: {} tokens, max |diff| {d}, logit range {range}, argmax agreement {agree}/{}", ids.len(), ids.len());
    assert!(d < 0.02 * range, "max diff {d} vs range {range}");
    assert_eq!(agree, ids.len());
}

/// NNS-12: a Hebbian fast-weight write lowers the written answer's loss, bad settings are refused before anything is
/// written, and clearing the fast weights gives back the exact base logits (the write never touches the base model).
#[test]
fn hebbian_write_is_bounded_and_clears_exactly() {
    let (engine, _) = synthetic("hebb", false);
    let mut tr = LoraTrainer::new(&engine, LoraConfig::default()).unwrap();
    let n = engine.manifest().layers.len();
    let layers: Vec<usize> = (0..n).collect();
    let ex = TrainExample::prompt_answer(&SEQ[..5], &SEQ[5..]);
    let base = trainer_logits(&tr, &SEQ);
    let first = tr.eval_loss(&ex).unwrap();
    // SECURITY: out-of-range settings and layers are refused and leave no fast weights behind (CWE-20, CWE-400).
    for (eta, keep, ls) in [
        (0.0, 0.5, layers.clone()),
        (65.0, 0.5, layers.clone()),
        (f32::NAN, 0.5, layers.clone()),
        (1.0, 0.0, layers.clone()),
        (1.0, 1.5, layers.clone()),
        (1.0, 0.5, vec![n]),
        (1.0, 0.5, vec![]),
    ] {
        assert!(
            tr.hebbian_write(&ex, &ls, eta, keep).is_err(),
            "eta {eta} keep {keep} layers {ls:?}"
        );
    }
    assert_eq!(tr.fast_weight_bytes(), 0);
    tr.hebbian_calibrate(std::slice::from_ref(&ex), &layers)
        .unwrap();
    let w = tr.hebbian_write(&ex, &layers, 8.0, 1.0).unwrap();
    assert!(
        w.mean_modulator > 0.0 && w.mean_modulator <= 1.0,
        "{}",
        w.mean_modulator
    );
    assert!(tr.fast_weight_bytes() > 0);
    let after = tr.eval_loss(&ex).unwrap();
    assert!(after < first, "loss {first} -> {after}");
    tr.clear_fast_weights();
    assert_eq!(tr.fast_weight_bytes(), 0);
    assert_eq!(
        max_diff(&base, &trainer_logits(&tr, &SEQ)),
        0.0,
        "clearing must restore the base logits exactly"
    );
}

/// NT-14 follow-up (2026-12-06): `nexus-runtime update verify --base X.nexus` checks an update against a `.nexus`
/// base (it read only `.safetensors` before, so the PC's 671B adapter could not be verified standalone), refuses a
/// flipped body byte and a `--arch` that differs from the family the file records.
#[test]
fn update_verify_cli_accepts_a_nexus_base() {
    let (engine, path) = synthetic("cliverify", false);
    let dir = path.parent().unwrap().to_path_buf();
    // An untrained adapter (B = 0) keeps the relative norm at 0, inside the CLI's default cap.
    let tr = LoraTrainer::new(
        &engine,
        LoraConfig {
            rank: 4,
            ..LoraConfig::default()
        },
    )
    .unwrap();
    let tensors = tr.adapter_tensors().unwrap();
    let key = SigningKey::load_or_create_at(&dir.join("cli-key.pk8")).unwrap();
    let sha = file_sha256(&path).unwrap();
    let base = NexusBase::new(engine.file(), sha.clone());
    let req = SignRequest {
        base: BaseRef {
            sha256: sha,
            arch: base.arch_id().to_string(),
            params: base.param_count(),
        },
        alpha_milli: (tr.config().alpha * 1000.0) as u64,
        parent: None,
        stats: Stats {
            rows: 1,
            steps: 1,
            dp_epsilon_milli: None,
            clip_norm_milli: 0,
        },
        issued_at: nexus_runtime::nxu::unix_now(),
        lifetime_s: 3600,
    };
    let bytes = build_update(&key, &tensors, &req).unwrap();
    let good = dir.join("good.nxu");
    std::fs::write(&good, &bytes).unwrap();
    let mut bad_bytes = bytes.clone();
    let n = bad_bytes.len();
    bad_bytes[n - 3] ^= 0x40;
    let bad = dir.join("bad.nxu");
    std::fs::write(&bad, &bad_bytes).unwrap();
    let run = |file: &PathBuf, arch: Option<&str>| {
        let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_nexus-runtime"));
        c.args(["update", "verify"])
            .arg(file)
            .arg("--base")
            .arg(&path);
        if let Some(a) = arch {
            c.args(["--arch", a]);
        }
        c.output().unwrap()
    };
    let ok = run(&good, None);
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stdout)
    );
    assert!(String::from_utf8_lossy(&ok.stdout).contains("\"ok\": true"));
    let ok_arch = run(&good, Some(base.arch_id()));
    assert!(ok_arch.status.success());
    let tampered = run(&bad, None);
    assert!(!tampered.status.success());
    assert!(String::from_utf8_lossy(&tampered.stdout).contains("\"ok\":false"));
    let wrong = run(&good, Some("not-this-family"));
    assert!(!wrong.status.success());
    assert!(String::from_utf8_lossy(&wrong.stdout).contains("wrong_base"));
}

/// NT-12 (2026-12-07): `set_adapter_tensors` copies one trainer's adapters into another exactly (same logits), and
/// refuses missing, mis-shaped or non-finite tensors without writing anything.
#[test]
fn set_adapter_tensors_round_trips_and_refuses_bad_input() {
    let (engine, _path) = synthetic("setadapter", false);
    let cfg = LoraConfig {
        rank: 4,
        lr: 2e-2,
        ..LoraConfig::default()
    };
    let mut a = LoraTrainer::new(&engine, cfg.clone()).unwrap();
    let ex = TrainExample::prompt_answer(&SEQ[..5], &SEQ[5..]);
    for _ in 0..5 {
        a.step(std::slice::from_ref(&ex)).unwrap();
    }
    let tensors = a.adapter_tensors().unwrap();
    let mut b = LoraTrainer::new(&engine, LoraConfig { seed: 99, ..cfg }).unwrap();
    let before = trainer_logits(&b, &SEQ);
    // Missing one tensor: refused, nothing written.
    assert!(b.set_adapter_tensors(&tensors[1..]).is_err());
    assert_eq!(trainer_logits(&b, &SEQ), before);
    // Wrong shape: refused.
    let mut bad = tensors.clone();
    bad[0].shape.reverse();
    assert!(b.set_adapter_tensors(&bad).is_err());
    // Non-finite: refused.
    let mut nan = tensors.clone();
    nan[0].data[..4].copy_from_slice(&f32::NAN.to_le_bytes());
    assert!(b.set_adapter_tensors(&nan).is_err());
    assert_eq!(trainer_logits(&b, &SEQ), before);
    // Good: same logits as the source trainer.
    b.set_adapter_tensors(&tensors).unwrap();
    assert!(max_diff(&trainer_logits(&b, &SEQ), &trainer_logits(&a, &SEQ)) < 1e-6);
}

/// NT-16 (2026-12-07): `update replay` re-trains what an update claims and accepts it only when the adapter bytes
/// match; other settings, other data or another base are refused, and resident vs swept replays agree.
#[test]
fn update_replay_accepts_only_the_same_training() {
    let (_engine, model) = synthetic("replay", false);
    let dir = model.parent().unwrap().to_path_buf();
    let data = dir.join("data.jsonl");
    let lines: String = (0..6)
        .map(|i| format!("{{\"prompt\":\"say {i}\",\"answer\":\"ok {i}\"}}\n"))
        .collect();
    std::fs::write(&data, lines).unwrap();
    let other = dir.join("other.jsonl");
    std::fs::write(
        &other,
        "{\"prompt\":\"say 9\",\"answer\":\"no 9\"}\n{\"prompt\":\"say 8\",\"answer\":\"no 8\"}\n",
    )
    .unwrap();
    let bin = env!("CARGO_BIN_EXE_nexus-runtime");
    let upd = dir.join("claimed.nxu");
    let st = std::process::Command::new(bin)
        .args(["train-lora"])
        .arg(&model)
        .arg("--data")
        .arg(&data)
        .arg("--out")
        .arg(&upd)
        .arg("--key")
        .arg(dir.join("replay-key.pk8"))
        .args([
            "--steps",
            "3",
            "--batch",
            "2",
            "--rank",
            "4",
            "--lr",
            "5e-4",
            "--export-dtype",
            "f32",
        ])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    let replay = |data: &PathBuf, extra: &[&str]| {
        std::process::Command::new(bin)
            .args(["update", "replay"])
            .arg(&upd)
            .arg("--model")
            .arg(&model)
            .arg("--data")
            .arg(data)
            .args(["--lr", "5e-4", "--batch", "2"])
            .args(extra)
            .output()
            .unwrap()
    };
    let ok = replay(&data, &[]);
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(String::from_utf8_lossy(&ok.stdout).contains("\"ok\":true"));
    assert!(
        replay(&data, &["--sweep"]).status.success(),
        "swept replay must give the same bytes"
    );
    assert!(
        !replay(&data, &["--seed", "2"]).status.success(),
        "another seed must not match"
    );
    assert!(
        !replay(&other, &[]).status.success(),
        "other data must not match"
    );
    // Another base: refused before any training.
    let (_e2, model2) = synthetic("replay-other", true);
    let wrong = std::process::Command::new(bin)
        .args(["update", "replay"])
        .arg(&upd)
        .arg("--model")
        .arg(&model2)
        .arg("--data")
        .arg(&data)
        .output()
        .unwrap();
    assert!(!wrong.status.success());
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("not the base"));
    // NT-17 d: a signed receipt carries the settings, so replay needs only the data. The replay defaults (lr 1e-3,
    // batch 4, seed 1) differ from this run's, so a match proves the receipt's settings were used.
    let rupd = dir.join("receipted.nxu");
    let rec = dir.join("receipted.nxr");
    let st = std::process::Command::new(bin)
        .args(["train-lora"])
        .arg(&model)
        .arg("--data")
        .arg(&data)
        .arg("--out")
        .arg(&rupd)
        .arg("--receipt")
        .arg(&rec)
        .arg("--key")
        .arg(dir.join("replay-key.pk8"))
        .args([
            "--steps",
            "3",
            "--batch",
            "2",
            "--rank",
            "4",
            "--lr",
            "5e-4",
            "--seed",
            "5",
            "--export-dtype",
            "f32",
        ])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    let with_receipt = |upd: &PathBuf, data: &PathBuf, receipt: &PathBuf| {
        std::process::Command::new(bin)
            .args(["update", "replay"])
            .arg(upd)
            .arg("--model")
            .arg(&model)
            .arg("--data")
            .arg(data)
            .arg("--receipt")
            .arg(receipt)
            .output()
            .unwrap()
    };
    let ok = with_receipt(&rupd, &data, &rec);
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(String::from_utf8_lossy(&ok.stdout).contains("\"ok\":true"));
    let wrong_data = with_receipt(&rupd, &other, &rec);
    assert!(String::from_utf8_lossy(&wrong_data.stderr).contains("receipt names"));
    // A receipt for one update is refused for another.
    let mismatched = with_receipt(&upd, &data, &rec);
    assert!(String::from_utf8_lossy(&mismatched.stderr).contains("another update"));
    // Tampering breaks the signature.
    let tampered = dir.join("tampered.nxr");
    std::fs::write(
        &tampered,
        std::fs::read_to_string(&rec)
            .unwrap()
            .replace("\"seed\":5", "\"seed\":6"),
    )
    .unwrap();
    assert!(
        String::from_utf8_lossy(&with_receipt(&rupd, &data, &tampered).stderr)
            .contains("signature")
    );
    // SECURITY: a DP update is refused for replay by design: its noise came from the OS CSPRNG and cannot be
    // re-created, so a "match" would be impossible and a claimed match would be a lie (NT-16, NT-17 b).
    let dp_upd = dir.join("dp.nxu");
    let st = std::process::Command::new(bin)
        .args(["train-lora"])
        .arg(&model)
        .arg("--data")
        .arg(&data)
        .arg("--out")
        .arg(&dp_upd)
        .arg("--key")
        .arg(dir.join("replay-key.pk8"))
        .arg("--dp-ledger")
        .arg(dir.join("dp-ledger"))
        .args([
            "--steps",
            "2",
            "--batch",
            "2",
            "--rank",
            "4",
            "--lr",
            "5e-4",
            "--export-dtype",
            "f32",
        ])
        .args([
            "--dp-noise",
            "1.0",
            "--dp-clip",
            "1.0",
            "--dp-delta",
            "1e-5",
            "--dp-max-epsilon",
            "100",
        ])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    let dp_receipt = std::process::Command::new(bin)
        .args(["train-lora"])
        .arg(&model)
        .arg("--data")
        .arg(&data)
        .arg("--out")
        .arg(dir.join("dp2.nxu"))
        .arg("--receipt")
        .arg(dir.join("dp2.nxr"))
        .args(["--steps", "2", "--dp-noise", "1.0"])
        .output()
        .unwrap();
    assert!(
        !dp_receipt.status.success(),
        "a DP run must not write a receipt"
    );
    let dp = std::process::Command::new(bin)
        .args(["update", "replay"])
        .arg(&dp_upd)
        .arg("--model")
        .arg(&model)
        .arg("--data")
        .arg(&data)
        .args(["--lr", "5e-4", "--batch", "2"])
        .output()
        .unwrap();
    assert!(!dp.status.success(), "a DP update must never replay");
    assert!(String::from_utf8_lossy(&dp.stderr).contains("differential privacy"));
}

/// A learning rate that is far too high ends `train-lora` after a few steps with a rate to try, not after the last step
/// with an update that is thrown away; and `decide` names the bad item of a list before it answers the first one.
#[test]
fn a_run_that_cannot_succeed_stops_early_and_says_why() {
    let (_engine, model) = synthetic("early-stop", false);
    let dir = model.parent().unwrap().to_path_buf();
    let data = dir.join("data.jsonl");
    std::fs::write(
        &data,
        "{\"prompt\":\"say 1\",\"answer\":\"ok 1\"}\n{\"prompt\":\"say 2\",\"answer\":\"ok 2\"}\n",
    )
    .unwrap();
    let bin = env!("CARGO_BIN_EXE_nexus-runtime");
    let out = dir.join("too-high.nxu");
    let r = std::process::Command::new(bin)
        .args(["train-lora"])
        .arg(&model)
        .arg("--data")
        .arg(&data)
        .arg("--out")
        .arg(&out)
        .arg("--key")
        .arg(dir.join("key.pk8"))
        .args([
            "--steps", "64", "--batch", "2", "--rank", "4", "--lr", "0.5",
        ])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&r.stderr).into_owned();
    assert!(!r.status.success(), "{text}");
    assert!(text.contains("norm_too_large after"), "{text}");
    assert!(
        text.contains("of 64 steps") && text.contains("--lr"),
        "{text}"
    );
    assert!(!out.exists(), "nothing is written");

    let list = dir.join("decide.jsonl");
    std::fs::write(
        &list,
        "{\"id\":\"good\",\"kind\":\"choice\",\"question\":\"a or b?\",\"options\":[\"a\",\"b\"]}\n{\"id\":\"bad-one\",\"kind\":\"choice\",\"question\":\"a?\",\"options\":[]}\n",
    )
    .unwrap();
    let r = std::process::Command::new(bin)
        .arg("decide")
        .arg(&model)
        .arg("--items")
        .arg(&list)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&r.stderr).into_owned();
    assert!(!r.status.success() && text.contains("bad-one"), "{text}");
    assert!(
        r.stdout.is_empty(),
        "no answer before the list is known to be good"
    );
}
