//! tests/gemma4_moe_synthetic.rs -- NRT-3: the Gemma 4 26B-A4B feed-forward (dense GeGLU MLP plus a routed expert
//! block, summed) on a tiny synthetic model.
//!
//! Purpose: check the converter and the engine on the 26B-A4B layout without the 25 GB real model. The fixture
//! (`build_synthetic_gemma4_moe_gguf`) has the same tensor names and metadata as the real file: a fused Q8_0
//! `ffn_gate_up_exps` slab the converter splits into per-expert `gate_proj` / `up_proj`, the router scale, per-expert
//! output scales and the three extra norms. Always checks the layout, that every logit is finite and that two runs
//! agree; with `NEXUS_GEMMA4_MOE_REF` (written by the float64 NumPy reference `gemma4_ref.py` from the fixture that
//! `NEXUS_GEMMA4_MOE_OUT` saves) it also compares every position's logits.
//! Inputs: optional `NEXUS_GEMMA4_MOE_OUT` (a directory to save the fixture in), optional `NEXUS_GEMMA4_MOE_REF`.
//! Security: no network, no secrets; the fixture is written to a fresh temp directory or the caller's directory and
//! opened read-only through the direct loader, which checks every MoE tensor at load (CWE-20, CWE-125, CWE-754).

use nexus_ollama::{
    build_synthetic_gemma4_moe_gguf, open_gguf_direct, DirectLoadOptions, LayerKind,
};
use nexus_runtime::NexusEngine;

/// Fixed prompt longer than the fixture's sliding window (4), so the window mask is exercised.
const IDS: [u32; 10] = [1, 5, 17, 33, 60, 77, 90, 101, 120, 3];

fn engine(dir: &std::path::Path) -> NexusEngine {
    let path = build_synthetic_gemma4_moe_gguf(&dir.join("gemma4-moe-synth.gguf")).unwrap();
    // F16 (not the default Q8_0) transcoding keeps the engine on the fixture's own values (the Q8_0 slabs are borrowed in place).
    let opts = DirectLoadOptions {
        transcode: nexus_ollama::QuantPolicy::F16,
        ..DirectLoadOptions::default()
    };
    let file = open_gguf_direct(&path, None, &opts).unwrap();
    NexusEngine::from_direct_file(file, None).unwrap()
}

#[test]
fn gemma4_moe_matches_layout_and_reference() {
    // A per-process directory under the system temp folder unless the caller names one.
    let dir = std::env::var_os("NEXUS_GEMMA4_MOE_OUT")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::env::temp_dir().join(format!("nexus-gemma4-moe-{}", std::process::id()))
        });
    let engine = engine(&dir);
    let m = engine.manifest();
    assert_eq!(m.layers.len(), 6);
    for l in &m.layers {
        assert_eq!(l.kind, LayerKind::AttentionMoe, "layer {}", l.index);
        assert_eq!(l.num_experts, Some(8));
        assert_eq!(l.top_k, Some(2));
        for role in [
            "router",
            "router_scale",
            "expert_scale",
            "pre_ffn_norm_2",
            "post_ffn_norm_1",
            "post_ffn_norm_2",
            "gate_proj",
        ] {
            assert!(
                l.tensors.contains_key(role),
                "layer {} lacks {role}",
                l.index
            );
        }
        // The fused slab became two half-height projections per expert.
        for e in 0..8 {
            for part in ["gate_proj", "up_proj", "down_proj"] {
                assert!(
                    l.tensors.contains_key(&format!("expert.{e}.{part}")),
                    "layer {} expert {e} {part}",
                    l.index
                );
            }
        }
    }
    // NRT-4 (2026-12-07): the dense + expert layer batches now (`batch_gemma4_moe_ffn`).
    assert!(
        engine.batched_forward_supported(),
        "the Gemma 4 MoE layer should run on the batched path"
    );

    let run = || {
        let mut state = engine.new_state().unwrap();
        engine.forward_chain(&IDS, 0, &mut state, true).unwrap()
    };
    let logits = run();
    assert!(logits.iter().flatten().all(|v| v.is_finite()));
    assert_eq!(logits, run(), "two runs must agree bit for bit");
    // The batched chain (forward_chain) and the token path (forward_token, one position at a time) must agree bit
    // for bit, and the per-state counters must advance the same way.
    let mut tstate = engine.new_state().unwrap();
    let token: Vec<Vec<f32>> = IDS
        .iter()
        .enumerate()
        .map(|(p, &t)| engine.forward_token(t, p, &mut tstate).unwrap())
        .collect();
    assert_eq!(
        logits, token,
        "batched and token-by-token logits must be bit-identical"
    );
    let mut bstate = engine.new_state().unwrap();
    engine.forward_chain(&IDS, 0, &mut bstate, true).unwrap();
    assert_eq!(
        bstate.experts_evaluated, tstate.experts_evaluated,
        "experts evaluated"
    );
    assert_eq!(
        bstate.experts_skipped, tstate.experts_skipped,
        "experts skipped"
    );
    assert_eq!(bstate.cpu_matvecs, tstate.cpu_matvecs, "CPU matvecs");

    if let Ok(path) = std::env::var("NEXUS_GEMMA4_MOE_REF") {
        let r: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let ids: Vec<u32> = r["ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().unwrap() as u32)
            .collect();
        assert_eq!(ids, IDS, "reference was made for another prompt");
        let mut worst = 0.0f32;
        for (pos, want) in r["logits"].as_array().unwrap().iter().enumerate() {
            let want: Vec<f32> = want
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_f64().unwrap() as f32)
                .collect();
            let got = &logits[pos];
            let range = want.iter().cloned().fold(f32::MIN, f32::max)
                - want.iter().cloned().fold(f32::MAX, f32::min);
            let d = got
                .iter()
                .zip(&want)
                .map(|(a, b)| (a - b).abs())
                .fold(0.0f32, f32::max)
                / range;
            let argmax = |v: &[f32]| {
                v.iter()
                    .enumerate()
                    .max_by(|a, b| a.1.total_cmp(b.1))
                    .unwrap()
                    .0
            };
            assert_eq!(argmax(got), argmax(&want), "argmax at position {pos}");
            worst = worst.max(d);
        }
        eprintln!(
            "reference: {} positions, worst max |diff| / logit range {worst:.2e}",
            logits.len()
        );
        // The fixture is F32 apart from the Q8_0 expert slabs, which both sides read exactly: only f32 rounding is
        // left, so the bound is tight.
        assert!(worst < 1e-4, "worst relative difference {worst:.2e}");
    } else {
        eprintln!("no NEXUS_GEMMA4_MOE_REF: layout, finiteness and repeatability checked only");
    }
}
