// =============================================================================
// File: crates/nexus-runtime/tests/nns_moe.rs
// Scope: Neuro-Synaptic plan task NNS-2 (gate inside MoE experts, docs/roadmap/NEURO-SYNAPTIC-PLAN.md).
// Purpose: Checks on deterministic synthetic MoE models (always run) that the `sffn` / `sdown` gate now reaches the
//          routed experts:
//            - gate off: logits are bit-identical before and after a gated run (NNS-D3, nothing left behind);
//            - `sffn` and `sdown` change the logits of an MoE model by a bounded amount (the experts are gated);
//            - with separate expert tensors the gate builds input-major copies for the experts it ran;
//            - the copies stay under the engine-wide byte cap.
//          With `NEXUS_NNS_MOE_MODEL` set to a real MoE `.nexus`, `real_moe_model_gate_table` prints perplexity and
//          milliseconds per token for off and several `sffn` / `sdown` levels (`NNS_MOE` JSON line, plan section 7.7).
// Trust boundaries: synthetic model files written to a per-test temporary folder; an optional local model file.
// Security controls exercised: NNS-SR-1 (off by default), CWE-400 (cap on the sparse weight copies).
// Dependencies: nexus_runtime, nexus_ollama (synthetic fixtures).
// =============================================================================

use std::path::PathBuf;
use std::time::Instant;

use nexus_ollama::{
    build_synthetic_moe_safetensors, build_synthetic_packed_moe_gguf, compile_gguf, compile_safetensors,
    CompileOptions, QuantPolicy,
};
use nexus_runtime::neuro_gate::{ActivationGate, GateMode, MAX_INPUT_MAJOR_CACHE_BYTES};
use nexus_runtime::{nxn, NexusEngine};

fn opts() -> CompileOptions {
    CompileOptions { policy: QuantPolicy::Q8_0, group_size: 32, verify_digest: false }
}

fn tmp(label: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("nns_moe_{label}_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(engine: &NexusEngine, ids: &[u32]) -> Vec<Vec<f32>> {
    let mut st = engine.new_state().unwrap();
    ids.iter().enumerate().map(|(p, &t)| engine.forward_token(t, p, &mut st).unwrap()).collect()
}

/// Largest absolute difference between two runs, relative to the largest dense logit.
fn rel_diff(a: &[Vec<f32>], b: &[Vec<f32>]) -> f32 {
    let scale = a.iter().flatten().map(|v| v.abs()).fold(0.0f32, f32::max).max(1e-6);
    a.iter().zip(b).flat_map(|(x, y)| x.iter().zip(y).map(|(p, q)| (p - q).abs())).fold(0.0f32, f32::max) / scale
}

const IDS: [u32; 8] = [1, 17, 42, 5, 30, 3, 50, 8];

fn check(label: &str, engine: &NexusEngine, expect_copies: bool) {
    assert_eq!(engine.activation_gate(), ActivationGate::default(), "{label}: gate is off by default");
    let dense = run(engine, &IDS);
    for mode in [GateMode::SparseFfn(0.5), GateMode::SparseDown(0.5)] {
        engine.set_activation_gate(ActivationGate { mode, profile: false });
        let gated = run(engine, &IDS);
        engine.set_activation_gate(ActivationGate::default());
        let d = rel_diff(&dense, &gated);
        eprintln!("{label} {mode:?}: rel diff {d:.4}, copies {} bytes", engine.input_major_bytes());
        assert!(gated.iter().flatten().all(|v| v.is_finite()), "{label}: finite logits");
        assert!(d > 0.0, "{label} {mode:?}: the gate must reach the MoE experts");
        assert!(d < 1.0, "{label} {mode:?}: gated output stays close to dense ({d})");
        assert_eq!(run(engine, &IDS), dense, "{label}: off again is bit-identical");
    }
    if expect_copies {
        assert!(engine.input_major_bytes() > 0, "{label}: expert copies were built");
    }
    assert!(engine.input_major_bytes() <= MAX_INPUT_MAJOR_CACHE_BYTES);
}

#[test]
fn sffn_and_sdown_gate_moe_experts_with_separate_expert_tensors() {
    let dir = tmp("st");
    let (src, out) = (dir.join("src"), dir.join("m.nexus"));
    std::fs::create_dir_all(&src).unwrap();
    build_synthetic_moe_safetensors(&src).unwrap();
    compile_safetensors(&src, &out, &opts()).unwrap();
    let engine = NexusEngine::load(&out, Some(512)).unwrap();
    check("moe-safetensors", &engine, true);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn sffn_and_sdown_gate_packed_moe_experts() {
    let dir = tmp("packed");
    let (src, out) = (dir.join("m.gguf"), dir.join("m.nexus"));
    build_synthetic_packed_moe_gguf(&src).unwrap();
    compile_gguf(&src, &out, &opts()).unwrap();
    let engine = NexusEngine::load(&out, Some(512)).unwrap();
    // Packed experts may run the dense kernel on the sparsified input (no copy); the output must still change.
    check("packed-moe", &engine, false);
    let _ = std::fs::remove_dir_all(dir);
}

/// Held-out English passage for the real-model table (same text as `tests/nns_recover.rs`, first passage).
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

/// Real MoE model: perplexity and speed for off and several gate levels. Each gated setting runs once untimed first
/// so the input-major copies of the experts this text routes to are built outside the timing.
#[test]
fn real_moe_model_gate_table() {
    let Ok(path) = std::env::var("NEXUS_NNS_MOE_MODEL") else {
        eprintln!("SKIPPED: NEXUS_NNS_MOE_MODEL is not set");
        return;
    };
    let engine = NexusEngine::load(&path, None).unwrap();
    let ids = engine.prompt_token_ids(PASSAGE).unwrap();
    let mut rows = Vec::new();
    let modes = [
        ("off", None),
        ("sffn=0.75", Some(GateMode::SparseFfn(0.75))),
        ("sffn=0.6", Some(GateMode::SparseFfn(0.6))),
        ("sffn=0.5", Some(GateMode::SparseFfn(0.5))),
        ("sdown=0.5", Some(GateMode::SparseDown(0.5))),
    ];
    for (label, mode) in modes {
        let gate = mode.map(|m| ActivationGate { mode: m, profile: false }).unwrap_or_default();
        engine.set_activation_gate(gate);
        if mode.is_some() {
            let _ = nxn::perplexity(&engine, &ids).unwrap();
        }
        let t = Instant::now();
        let p = nxn::perplexity(&engine, &ids).unwrap();
        let ms = t.elapsed().as_secs_f64() * 1000.0 / ids.len() as f64;
        eprintln!("{label:>10}: ppl {p:.3}  {ms:.1} ms/token  copies {} MiB", engine.input_major_bytes() >> 20);
        rows.push(serde_json::json!({"setting": label, "ppl": p, "ms_per_token": ms,
            "copies_mib": engine.input_major_bytes() >> 20}));
    }
    engine.set_activation_gate(ActivationGate::default());
    println!("NNS_MOE {}", serde_json::json!({"tokens": ids.len(), "rows": rows}));
}
