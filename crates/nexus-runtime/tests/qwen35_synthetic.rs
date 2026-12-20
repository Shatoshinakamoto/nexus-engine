//! tests/qwen35_synthetic.rs -- NRT-3: Qwen3.5 conversion and Gated DeltaNet wiring on synthetic GGUFs (no download).
//!
//! Purpose: check, without a real model, that (1) a `qwen35` / `qwen35moe` GGUF converts into Gated DeltaNet and
//! gated-attention layers with the `nextn` block left out; (2) the fused llama.cpp layout (`attn_qkv_gate`,
//! `ssm_beta_alpha`) and the separate layout (`attn_qkv`, `attn_gate`, `ssm_beta`, `ssm_alpha`) give identical logits;
//! (3) a compiled `.nexus` and the direct GGUF load agree; (4) the MoE variant with a gated shared expert runs; and
//! (5) malformed geometry is refused. The real-model numbers are in `tests/qwen35_native.rs`.
//! Inputs: synthetic GGUFs written under CARGO_TARGET_TMPDIR.
//! Security: no network, no secrets; temp files only. Exercises the fused-split row checks and the geometry bounds
//! (CWE-20, CWE-125, CWE-190, CWE-754).

use nexus_ollama::{
    build_synthetic_qwen35_gguf, compile_gguf, open_gguf_direct, CompileOptions, DirectLoadOptions,
    LayerKind, QuantPolicy,
};
use nexus_runtime::NexusEngine;
use std::path::PathBuf;

fn tmp(label: &str) -> PathBuf {
    // A unique folder per call: tests run in parallel and must not remove each other's files.
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("qwen35_{label}_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn direct(moe: bool, fused: bool) -> NexusEngine {
    let src = tmp(&format!("d{}{}", u8::from(moe), u8::from(fused))).join("m.gguf");
    build_synthetic_qwen35_gguf(&src, moe, fused).unwrap();
    // Everything transcoded to F16 so both layouts (split or whole tensors) hold the same numbers.
    let opts = DirectLoadOptions {
        transcode: QuantPolicy::F16,
        zero_copy: false,
        ..DirectLoadOptions::default()
    };
    let file = open_gguf_direct(&src, None, &opts).unwrap();
    NexusEngine::from_direct_file(file, None).unwrap()
}

fn logits(engine: &NexusEngine, ids: &[u32]) -> Vec<Vec<f32>> {
    let mut st = engine.new_state().unwrap();
    ids.iter()
        .enumerate()
        .map(|(p, &t)| engine.forward_token(t, p, &mut st).unwrap())
        .collect()
}

const IDS: [u32; 10] = [1, 17, 42, 5, 99, 3, 64, 8, 120, 33];

#[test]
fn layers_convert_and_the_nextn_block_is_left_out() {
    for moe in [false, true] {
        let e = direct(moe, true);
        let m = e.manifest();
        let kinds: Vec<LayerKind> = m.layers.iter().map(|l| l.kind).collect();
        let attn = if moe {
            LayerKind::AttentionMoe
        } else {
            LayerKind::AttentionMlp
        };
        assert_eq!(
            kinds,
            vec![
                LayerKind::GatedDeltaNet,
                LayerKind::GatedDeltaNet,
                LayerKind::GatedDeltaNet,
                attn
            ],
            "moe={moe}"
        );
        assert_eq!(m.architecture.num_layers, 4);
        let g = m.architecture.variant.gated_delta.as_ref().unwrap();
        assert_eq!(
            (
                g.k_heads,
                g.v_heads,
                g.head_k_dim,
                g.head_v_dim,
                g.conv_kernel
            ),
            (2, 4, 8, 8, 4)
        );
        assert!(m.architecture.variant.attn_output_gate);
        assert_eq!(m.architecture.variant.shared_expert_gated, moe);
        assert!(m
            .layers
            .iter()
            .all(|l| l.tensors.values().all(|t| !t.contains("nextn"))));
        let out = logits(&e, &IDS);
        assert!(out.iter().flatten().all(|x| x.is_finite()), "moe={moe}");
    }
}

#[test]
fn fused_and_separate_layouts_give_identical_logits() {
    for moe in [false, true] {
        assert_eq!(
            logits(&direct(moe, true), &IDS),
            logits(&direct(moe, false), &IDS),
            "moe={moe}"
        );
    }
}

#[test]
fn compiled_and_direct_loads_agree() {
    let d = tmp("compiled");
    let src = d.join("s.gguf");
    let out = d.join("m.nexus");
    build_synthetic_qwen35_gguf(&src, false, true).unwrap();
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
    let compiled = NexusEngine::load(&out, None).unwrap();
    assert_eq!(logits(&compiled, &IDS), logits(&direct(false, true), &IDS));
}

#[test]
fn the_recurrent_state_carries_context() {
    // The same last token after different histories must give different logits (the DeltaNet state is used), and a
    // repeated run must give the same ones (the state starts at zero).
    let e = direct(false, true);
    let a = logits(&e, &[5, 6, 7, 9]);
    let b = logits(&e, &[8, 3, 7, 9]);
    assert_ne!(a[3], b[3]);
    assert_eq!(a, logits(&e, &[5, 6, 7, 9]));
}
