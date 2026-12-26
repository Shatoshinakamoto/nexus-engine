// =============================================================================
// @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
// File: crates/nexus-runtime/tests/nns_gate.rs
// Purpose: Tests for the Neuro-Synaptic activation gate (NNS-0 / NNS-1, docs/roadmap/NEURO-SYNAPTIC-PLAN.md).
//   1. Synthetic model (always runs): the gate changes the down projection only as configured, turning it off
//      restores the dense logits bit for bit, and counters record skipped blocks.
//      NNS-5: the `pred=<keep>` predicted-neuron mode stays close at keep 1 and off restores dense.
//   2. Real model (runs only when NEXUS_NNS_MODEL names a `.nexus` file): teacher-forced perplexity, next-token
//      agreement and time per token for gate off and several keep / tau levels, printed as one JSON line for
//      the HistoryTest archive. Weights are never stored in the repository.
// Trust boundaries: the real-run model path comes from the environment of the person running the test.
// Security: no network, no secrets; the model file is read-only.
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::neuro_gate::{self, ActivationGate, GateMode};
use nexus_runtime::NexusEngine;
use std::path::PathBuf;

fn synthetic_q8(label: &str) -> NexusEngine {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("nns_{label}_{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let (src, out) = (d.join("s.gguf"), d.join("m.nexus"));
    build_synthetic_transformer_gguf(&src).unwrap();
    compile_gguf(
        &src,
        &out,
        &CompileOptions {
            policy: QuantPolicy::Q8_0,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    NexusEngine::load(&out, None).unwrap()
}

fn logits(engine: &NexusEngine, ids: &[u32]) -> Vec<Vec<f32>> {
    let mut st = engine.new_state().unwrap();
    ids.iter()
        .enumerate()
        .map(|(p, &t)| engine.forward_token(t, p, &mut st).unwrap())
        .collect()
}

const SEQ: [u32; 8] = [1, 17, 42, 5, 99, 3, 64, 8];

#[test]
fn gate_is_off_by_default_and_turning_it_off_restores_dense_logits_exactly() {
    let engine = synthetic_q8("off");
    assert_eq!(
        engine.activation_gate().mode,
        GateMode::Off,
        "NNS-D3: off by default"
    );
    let dense = logits(&engine, &SEQ);

    neuro_gate::reset_stats();
    engine.set_activation_gate(ActivationGate {
        mode: GateMode::Keep(0.5),
        profile: true,
    });
    let gated = logits(&engine, &SEQ);
    let s = neuro_gate::stats();
    assert!(gated.iter().flatten().all(|v| v.is_finite()));
    assert!(
        s.profile_bins.iter().sum::<u64>() > 0,
        "profiler recorded blocks"
    );
    if s.gated_calls > 0 {
        assert!(s.blocks_skipped > 0 && s.blocks_skipped < s.blocks_total);
        assert_ne!(
            dense, gated,
            "skipping half the blocks must change something"
        );
    }

    engine.set_activation_gate(ActivationGate::default());
    assert_eq!(
        logits(&engine, &SEQ),
        dense,
        "gate off must be bit-identical to never having gated"
    );
}

#[test]
fn input_major_modes_stay_close_to_dense_when_nothing_is_dropped() {
    let engine = synthetic_q8("im");
    let dense = logits(&engine, &SEQ);
    for setting in ["sdown=1", "sffn=1"] {
        engine.set_activation_gate(ActivationGate {
            mode: ActivationGate::parse_mode(setting).unwrap(),
            profile: false,
        });
        let got = logits(&engine, &SEQ);
        // Only the Q8_0 re-quantisation along the other axis differs (or nothing, when the synthetic sizes are not
        // multiples of 32 and the dense fallback runs).
        let max = dense
            .iter()
            .flatten()
            .zip(got.iter().flatten())
            .map(|(a, b)| (a - b).abs())
            .fold(0.0f32, f32::max);
        let scale = dense
            .iter()
            .flatten()
            .map(|v| v.abs())
            .fold(0.0f32, f32::max);
        assert!(
            max <= 0.05 * (1.0 + scale),
            "{setting}: logits moved by {max} (scale {scale})"
        );
    }
    engine.set_activation_gate(ActivationGate::default());
    assert_eq!(logits(&engine, &SEQ), dense);
}

/// The second copy of the FFN weights is RAM that only some settings read. It used to stay until the model was
/// unloaded; now it goes when the gate is switched off or to a setting that does not use it.
#[test]
fn weight_copies_are_given_back_when_no_setting_uses_them() {
    let engine = synthetic_q8("free");
    let gate = |text: &str| {
        engine.set_activation_gate(ActivationGate {
            mode: ActivationGate::parse_mode(text).unwrap(),
            profile: false,
        })
    };
    let dense = logits(&engine, &SEQ);
    assert_eq!(
        engine.input_major_bytes(),
        0,
        "nothing is copied by default"
    );
    for setting in ["sdown=0.5", "sffn=0.5", "pred=0.5"] {
        gate(setting);
        let gated = logits(&engine, &SEQ);
        assert!(engine.input_major_bytes() > 0, "{setting} builds copies");
        // A calibration run borrows the gate for a moment; the copies of the setting it returns to stay.
        engine.calibrate_gate(&SEQ, 0.05, 0.9).unwrap();
        assert!(engine.input_major_bytes() > 0, "{setting}: kept");
        for other in ["off", "keep=0.5", "tau=0.1", "ekeep=0.5"] {
            gate(other);
            assert_eq!(engine.input_major_bytes(), 0, "{setting} -> {other}");
            gate(setting);
            assert_eq!(logits(&engine, &SEQ), gated, "{setting}: built again");
        }
        gate("off");
        assert_eq!(engine.input_major_bytes(), 0);
        assert_eq!(logits(&engine, &SEQ), dense);
    }
}

#[test]
fn predicted_neurons_stay_close_at_full_keep_and_off_restores_dense() {
    // NNS-5: `pred=1` computes every neuron (only the input-major down copy's re-quantisation differs); `pred=0.5`
    // drops half the neurons and must still give finite logits; turning the gate off restores dense bit for bit.
    let engine = synthetic_q8("pred");
    let dense = logits(&engine, &SEQ);
    let scale = dense
        .iter()
        .flatten()
        .map(|v| v.abs())
        .fold(0.0f32, f32::max);
    engine.set_activation_gate(ActivationGate {
        mode: ActivationGate::parse_mode("pred=1").unwrap(),
        profile: false,
    });
    let full = logits(&engine, &SEQ);
    let max = dense
        .iter()
        .flatten()
        .zip(full.iter().flatten())
        .map(|(a, b)| (a - b).abs())
        .fold(0.0f32, f32::max);
    assert!(
        max <= 0.05 * (1.0 + scale),
        "pred=1: logits moved by {max} (scale {scale})"
    );
    engine.set_activation_gate(ActivationGate {
        mode: ActivationGate::parse_mode("pred=0.5").unwrap(),
        profile: false,
    });
    let half = logits(&engine, &SEQ);
    assert!(
        half.iter().flatten().all(|v| v.is_finite()),
        "pred=0.5 gave a non-finite logit"
    );
    engine.set_activation_gate(ActivationGate::default());
    assert_eq!(logits(&engine, &SEQ), dense);
    // Range checks (NNS-SR-2).
    for bad in ["pred=0", "pred=1.5", "pred=x", "pred=nan"] {
        assert!(ActivationGate::parse_mode(bad).is_err(), "{bad}");
    }
    assert_eq!(
        ActivationGate::parse_mode("pred=0.5").unwrap(),
        GateMode::Predict(0.5)
    );
    assert_eq!(GateMode::Predict(0.5).setting(), "pred=0.5");
}

/// Fixed English passage for teacher-forced perplexity (written for this test; no third-party text).
const PASSAGE: &str = "The library opened at nine every morning, and the first visitors were usually students who \
needed a quiet place to work before their classes began. On the ground floor there were long wooden tables, a row \
of computers, and shelves of newspapers from the last two weeks. The second floor held the history and science \
collections, while the third floor was reserved for maps, old photographs and letters donated by families in the \
town. Most people did not know that the building had once been a railway office. When the railway closed, the town \
bought the building, repaired the roof, and asked volunteers to carry thousands of books up the narrow stairs. \
Today the library lends more than forty thousand books a year. It also runs reading groups for children, evening \
classes in languages and computing, and a small exhibition that changes every season. The head librarian says that \
the most popular service is still the simplest one: a warm room, good light, and a place where anyone can sit and \
read without being asked to buy anything.";

/// Real-model measurement (NNS-0 / NNS-1 evidence). Skips unless NEXUS_NNS_MODEL is set.
#[test]
fn real_model_gate_quality_and_speed() {
    let Ok(path) = std::env::var("NEXUS_NNS_MODEL") else {
        eprintln!("NEXUS_NNS_MODEL not set: real-model gate measurement skipped");
        return;
    };
    let engine = NexusEngine::load(&path, None).expect("load model");
    let ids = engine.prompt_token_ids(PASSAGE).expect("tokenize");
    assert!(ids.len() > 64, "passage too short: {}", ids.len());
    // NEXUS_NNS_SETTINGS (comma-separated gate settings, `off` first) narrows a run; the default covers every mode.
    let default =
        "off,keep=0.9,keep=0.75,keep=0.5,tau=0.1,tau=0.3,ekeep=0.75,ekeep=0.5,ekeep=0.35,\
                   sdown=1,sdown=0.6,sdown=0.5,sdown=0.4,sffn=0.75,sffn=0.6,sffn=0.5";
    let list = std::env::var("NEXUS_NNS_SETTINGS").unwrap_or_else(|_| default.to_string());
    let settings: Vec<(String, GateMode)> = list
        .split(',')
        .map(|t| {
            (
                t.trim().to_string(),
                ActivationGate::parse_mode(t).expect("valid setting"),
            )
        })
        .collect();
    assert_eq!(
        settings[0].1,
        GateMode::Off,
        "the first setting must be off (the reference)"
    );
    let mut base_argmax: Vec<usize> = Vec::new();
    let mut base_ms = 0.0f64;
    let mut rows = Vec::new();
    for (label, mode) in settings {
        neuro_gate::reset_stats();
        engine.set_activation_gate(ActivationGate {
            mode,
            profile: label.as_str() == "off",
        });
        // Warm-up pass per setting: page cache, thread start-up and the NNS-1b input-major copies (built on first
        // use) must not be timed.
        let _ = logits(&engine, &ids[..16]);
        let t0 = std::time::Instant::now();
        let all = logits(&engine, &ids);
        let ms_per_tok = t0.elapsed().as_secs_f64() * 1000.0 / ids.len() as f64;
        let mut nll = 0.0f64;
        let mut argmax = Vec::with_capacity(ids.len());
        for (p, l) in all.iter().enumerate() {
            let m = l.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
            let lse = m as f64 + l.iter().map(|v| ((v - m) as f64).exp()).sum::<f64>().ln();
            argmax.push(
                l.iter()
                    .enumerate()
                    .max_by(|a, b| a.1.total_cmp(b.1))
                    .map(|x| x.0)
                    .unwrap(),
            );
            if p + 1 < ids.len() {
                nll += lse - l[ids[p + 1] as usize] as f64;
            }
        }
        let ppl = (nll / (ids.len() - 1) as f64).exp();
        if label.as_str() == "off" {
            base_argmax = argmax.clone();
            base_ms = ms_per_tok;
        }
        let agree = argmax
            .iter()
            .zip(&base_argmax)
            .filter(|(a, b)| a == b)
            .count() as f64
            / argmax.len() as f64;
        let s = neuro_gate::stats();
        let skipped = if s.blocks_total > 0 {
            s.blocks_skipped as f64 / s.blocks_total as f64
        } else if s.elements_total > 0 {
            s.elements_zeroed as f64 / s.elements_total as f64
        } else {
            0.0
        };
        rows.push(serde_json::json!({
            "setting": label, "tokens": ids.len(), "perplexity": ppl, "next_token_agreement": agree,
            "ms_per_token": ms_per_tok, "speedup_vs_off": base_ms / ms_per_tok, "input_major_bytes": engine.input_major_bytes(), "skipped_fraction": skipped,
            "profile_bins": if label.as_str() == "off" { serde_json::json!(s.profile_bins) } else { serde_json::Value::Null },
        }));
        eprintln!("{label:>10}: ppl {ppl:8.3}  agree {agree:.3}  {ms_per_tok:7.2} ms/tok  skipped {skipped:.3}");
    }
    engine.set_activation_gate(ActivationGate::default());
    println!(
        "NNS_RESULT {}",
        serde_json::json!({ "model": std::path::Path::new(&path).file_name().map(|f| f.to_string_lossy().to_string()), "rows": rows })
    );
}

/// Projection-level timing on a real model (NNS-1b evidence): dense row-major matvec versus the input-major sparse
/// kernel at several keep fractions, on layer 0's `down_proj` and `gate_proj`. Skips unless NEXUS_NNS_MODEL is set.
#[test]
fn real_model_projection_microbench() {
    let Ok(path) = std::env::var("NEXUS_NNS_MODEL") else {
        return;
    };
    let engine = NexusEngine::load(&path, None).expect("load model");
    let nf = engine.file();
    let threads = nexus_runtime::matvec_threads();
    let mut rows = Vec::new();
    for role in ["down_proj", "gate_proj"] {
        let name = nf
            .manifest()
            .layers
            .iter()
            .find_map(|l| l.tensors.get(role).cloned())
            .expect("projection present");
        let e = nf.tensor_entry(&name).unwrap();
        let (out_dim, in_dim) = (e.shape[0], e.shape[1]);
        let im = neuro_gate::InputMajorQ8::build(nf, &name).unwrap();
        let x: Vec<f32> = (0..in_dim).map(|i| ((i as f32) * 0.37).sin()).collect();
        let mut out = vec![0.0f32; out_dim];
        let reps = 300;
        let time = |f: &mut dyn FnMut()| {
            f();
            let t = std::time::Instant::now();
            for _ in 0..reps {
                f();
            }
            t.elapsed().as_secs_f64() * 1e6 / reps as f64
        };
        let dense_us =
            time(&mut || nexus_runtime::engine::matvec_tensor(nf, &name, &x, &mut out).unwrap());
        for keep in [1.0f32, 0.5, 0.35, 0.25] {
            let mut xs = x.clone();
            let mut idx = Vec::new();
            neuro_gate::sparsify_top(&mut xs, keep, Some(&mut idx));
            let us = time(&mut || im.matvec_sparse(&xs, &idx, &mut out, threads).unwrap());
            eprintln!("{role:>9} [{out_dim}x{in_dim}] keep {keep:.2}: dense {dense_us:8.1} us  sparse {us:8.1} us  ratio {:.2}", dense_us / us);
            rows.push(serde_json::json!({"role": role, "out": out_dim, "in": in_dim, "keep": keep, "dense_us": dense_us, "sparse_us": us, "threads": threads}));
        }
    }
    println!("NNS_MICRO {}", serde_json::json!(rows));
}

/// Calibration text (written for this test; different from `PASSAGE` so the profile is not fitted to the text it
/// is measured on).
const CALIBRATION: &str = "A small bakery on the corner of the market square starts work long before sunrise. The \
owner mixes flour, water, salt and yeast in a large bowl, folds the dough every half hour, and shapes the loaves by \
hand. While the bread rises, an assistant prepares fruit for the morning pastries and writes the day's prices on a \
chalk board. Customers begin to arrive at seven: nurses finishing a night shift, builders on their way to a site, \
and parents with children who press their noses against the glass. By noon most of the shelves are empty. In the \
afternoon the ovens are cleaned, orders for weddings and birthdays are checked, and flour is delivered for the next \
day. The owner keeps a notebook of every recipe, with small changes written in the margins whenever the weather, the \
flour or the season makes the dough behave differently.";

#[test]
fn calibrated_profile_runs_and_off_restores_dense() {
    let engine = synthetic_q8("cal");
    let dense = logits(&engine, &SEQ);
    let profile = engine.calibrate_gate(&SEQ, 0.1, 0.9).unwrap();
    assert!(
        !profile.layers.is_empty(),
        "every dense FFN layer is calibrated"
    );
    assert_eq!(
        engine.activation_gate().mode,
        GateMode::Off,
        "calibration restores the previous gate"
    );
    assert_eq!(
        logits(&engine, &SEQ),
        dense,
        "calibration itself runs dense"
    );
    engine.set_gate_profile(Some(profile));
    engine.set_activation_gate(ActivationGate {
        mode: GateMode::Profile,
        profile: false,
    });
    assert!(logits(&engine, &SEQ)
        .iter()
        .flatten()
        .all(|v| v.is_finite()));
    engine.set_activation_gate(ActivationGate::default());
    assert_eq!(logits(&engine, &SEQ), dense);
    assert!(engine.calibrate_gate(&[], 0.1, 0.9).is_err());
    assert!(engine.calibrate_gate(&SEQ, 0.9, 0.9).is_err());
}

/// NNS-1c real-model measurement: calibrate per-layer keeps on `CALIBRATION`, measure on `PASSAGE`.
/// Skips unless NEXUS_NNS_MODEL is set. NEXUS_NNS_EPS lists the energy budgets (default 0.02,0.05,0.1).
#[test]
fn real_model_calibrated_profile() {
    let Ok(path) = std::env::var("NEXUS_NNS_MODEL") else {
        return;
    };
    let engine = NexusEngine::load(&path, None).expect("load model");
    let cal = engine.prompt_token_ids(CALIBRATION).unwrap();
    let ids = engine.prompt_token_ids(PASSAGE).unwrap();
    let eps_list = std::env::var("NEXUS_NNS_EPS").unwrap_or_else(|_| "0.02,0.05,0.1".into());
    let measure = |engine: &NexusEngine| {
        let _ = logits(engine, &ids[..16]);
        let t0 = std::time::Instant::now();
        let all = logits(engine, &ids);
        let ms = t0.elapsed().as_secs_f64() * 1000.0 / ids.len() as f64;
        let mut nll = 0.0f64;
        let mut am = Vec::new();
        for (p, l) in all.iter().enumerate() {
            let m = l.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
            let lse = m as f64 + l.iter().map(|v| ((v - m) as f64).exp()).sum::<f64>().ln();
            am.push(
                l.iter()
                    .enumerate()
                    .max_by(|a, b| a.1.total_cmp(b.1))
                    .map(|x| x.0)
                    .unwrap(),
            );
            if p + 1 < ids.len() {
                nll += lse - l[ids[p + 1] as usize] as f64;
            }
        }
        ((nll / (ids.len() - 1) as f64).exp(), am, ms)
    };
    let (ppl0, am0, ms0) = measure(&engine);
    eprintln!("       off: ppl {ppl0:8.3}  {ms0:7.2} ms/tok");
    let mut rows =
        vec![serde_json::json!({"setting": "off", "perplexity": ppl0, "ms_per_token": ms0})];
    for eps in eps_list.split(',') {
        let eps: f32 = eps.trim().parse().unwrap();
        let t = std::time::Instant::now();
        let profile = engine.calibrate_gate(&cal, eps, 0.9).unwrap();
        let cal_s = t.elapsed().as_secs_f64();
        let (mi, md) = profile.mean_keeps();
        if let Ok(dir) = std::env::var("NEXUS_NNS_PROFILE_OUT") {
            let f = std::path::Path::new(&dir).join(format!("gate-profile-eps{eps}.json"));
            std::fs::write(f, serde_json::to_string_pretty(&profile).unwrap()).unwrap();
        }
        engine.set_gate_profile(Some(profile));
        engine.set_activation_gate(ActivationGate {
            mode: GateMode::Profile,
            profile: false,
        });
        let (ppl, am, ms) = measure(&engine);
        // Read before the gate goes off: the copies are given back then.
        let copies = engine.input_major_bytes();
        engine.set_activation_gate(ActivationGate::default());
        let agree = am.iter().zip(&am0).filter(|(a, b)| a == b).count() as f64 / am.len() as f64;
        eprintln!(
            "  eps={eps:<5}: ppl {ppl:8.3}  agree {agree:.3}  {ms:7.2} ms/tok  speedup {:.3}  mean keep in {mi:.3} down {md:.3}  calib {cal_s:.1}s",
            ms0 / ms
        );
        rows.push(serde_json::json!({"setting": format!("profile eps={eps}"), "perplexity": ppl, "next_token_agreement": agree,
            "ms_per_token": ms, "speedup_vs_off": ms0 / ms, "mean_in_keep": mi, "mean_down_keep": md,
            "calibration_tokens": cal.len(), "calibration_seconds": cal_s, "input_major_bytes": copies}));
    }
    println!("NNS_CAL {}", serde_json::json!(rows));
}
