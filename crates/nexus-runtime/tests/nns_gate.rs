// =============================================================================
// File: crates/nexus-runtime/tests/nns_gate.rs
// Purpose: Tests for the Neuro-Synaptic activation gate (NNS-0 / NNS-1, docs/roadmap/NEURO-SYNAPTIC-PLAN.md).
//   1. Synthetic model (always runs): the gate changes the down projection only as configured, turning it off
//      restores the dense logits bit for bit, and counters record skipped blocks.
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

fn synthetic_q8() -> NexusEngine {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("nns_{}", std::process::id()));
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
    let engine = synthetic_q8();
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
    let settings: Vec<(&str, GateMode)> = vec![
        ("off", GateMode::Off),
        ("keep=0.9", GateMode::Keep(0.9)),
        ("keep=0.75", GateMode::Keep(0.75)),
        ("keep=0.6", GateMode::Keep(0.6)),
        ("keep=0.5", GateMode::Keep(0.5)),
        ("keep=0.35", GateMode::Keep(0.35)),
        ("keep=0.25", GateMode::Keep(0.25)),
        ("tau=0.1", GateMode::Threshold(0.1)),
        ("tau=0.3", GateMode::Threshold(0.3)),
        ("ekeep=0.75", GateMode::KeepElements(0.75)),
        ("ekeep=0.6", GateMode::KeepElements(0.6)),
        ("ekeep=0.5", GateMode::KeepElements(0.5)),
        ("ekeep=0.35", GateMode::KeepElements(0.35)),
    ];
    let mut base_argmax: Vec<usize> = Vec::new();
    let mut base_ms = 0.0f64;
    let mut rows = Vec::new();
    for (label, mode) in settings {
        neuro_gate::reset_stats();
        engine.set_activation_gate(ActivationGate {
            mode,
            profile: label == "off",
        });
        // Warm-up pass so page cache and thread start-up do not bias the first setting.
        if label == "off" {
            let _ = logits(&engine, &ids[..16]);
        }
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
        if label == "off" {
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
            "ms_per_token": ms_per_tok, "speedup_vs_off": base_ms / ms_per_tok, "skipped_fraction": skipped,
            "profile_bins": if label == "off" { serde_json::json!(s.profile_bins) } else { serde_json::Value::Null },
        }));
        eprintln!("{label:>10}: ppl {ppl:8.3}  agree {agree:.3}  {ms_per_tok:7.2} ms/tok  skipped {skipped:.3}");
    }
    engine.set_activation_gate(ActivationGate::default());
    println!(
        "NNS_RESULT {}",
        serde_json::json!({ "model": std::path::Path::new(&path).file_name().map(|f| f.to_string_lossy().to_string()), "rows": rows })
    );
}
