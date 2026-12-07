// =============================================================================
// @security NIST SP 800-53 SC-5 / SI-10, CWE-400, CWE-119.
// File: crates/nexus-runtime/tests/hot_expert_cache.rs
// Scope: storage plan task DRV-5 (docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md): RAM copies of hot MoE experts.
// Purpose: On a deterministic synthetic MoE model checks that
//            - the cache is off by default;
//            - with it on, logits are bit-identical over repeated runs;
//            - repeated runs serve expert reads from RAM (hit bytes grow, mapping reads per run fall);
//            - the budget holds, a second install is refused, and elastic precision cannot be on at the same time.
// Trust boundaries: synthetic model files in a per-test temporary folder.
// Dependencies: nexus_runtime, nexus_ollama (synthetic fixtures).
// =============================================================================

use std::path::PathBuf;

use nexus_ollama::{
    build_synthetic_moe_safetensors, compile_safetensors, CompileOptions, QuantPolicy,
};
use nexus_runtime::NexusEngine;

fn tmp(label: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("hot_cache_{label}_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(engine: &NexusEngine, ids: &[u32]) -> Vec<Vec<f32>> {
    let mut st = engine.new_state().unwrap();
    ids.iter()
        .enumerate()
        .map(|(p, &t)| engine.forward_token(t, p, &mut st).unwrap())
        .collect()
}

const IDS: [u32; 8] = [1, 17, 42, 5, 30, 3, 50, 8];

fn model(label: &str) -> (PathBuf, PathBuf) {
    let dir = tmp(label);
    let (src, out) = (dir.join("src"), dir.join("m.nexus"));
    std::fs::create_dir_all(&src).unwrap();
    build_synthetic_moe_safetensors(&src).unwrap();
    let opts = CompileOptions {
        policy: QuantPolicy::Q8_0,
        group_size: 32,
        verify_digest: false,
    };
    compile_safetensors(&src, &out, &opts).unwrap();
    (dir, out)
}

#[test]
fn hot_expert_cache_serves_repeats_from_ram_and_changes_nothing() {
    let (dir, out) = model("on");
    let engine = NexusEngine::load(&out, Some(512)).unwrap();
    assert_eq!(engine.hot_expert_cache_stats(), None, "off by default");
    let base = run(&engine, &IDS);

    let engine = NexusEngine::load(&out, Some(512)).unwrap();
    assert!(engine.enable_hot_expert_cache(64 << 20, 2).unwrap());
    assert!(
        !engine.enable_hot_expert_cache(1 << 20, 2).unwrap(),
        "first install stays"
    );
    let first = run(&engine, &IDS);
    let s1 = engine.hot_expert_cache_stats().unwrap();
    let second = run(&engine, &IDS);
    let s2 = engine.hot_expert_cache_stats().unwrap();
    eprintln!("after run 1: {s1:?}\nafter run 2: {s2:?}");
    assert_eq!(first, base, "bit-identical with the cache on");
    assert_eq!(second, base, "bit-identical when served from RAM copies");
    assert!(
        s2.tensors_cached > 0 && s2.hit_bytes > s1.hit_bytes,
        "repeats come from RAM"
    );
    let mapped_run2 = s2.miss_bytes - s1.miss_bytes;
    assert!(
        mapped_run2 < s1.miss_bytes,
        "the second run reads less from the mapping ({mapped_run2} vs {})",
        s1.miss_bytes
    );
    assert!(s2.cached_bytes <= s2.budget_bytes);
    // DRV-5 and NNS-9 elastic precision are exclusive.
    assert!(engine.set_elastic(Some(1 << 30), 4).is_err());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn tiny_budget_caches_nothing_and_stays_identical() {
    let (dir, out) = model("tiny");
    let base = run(&NexusEngine::load(&out, Some(512)).unwrap(), &IDS);
    let engine = NexusEngine::load(&out, Some(512)).unwrap();
    assert!(engine.enable_hot_expert_cache(16, 2).unwrap());
    assert_eq!(run(&engine, &IDS), base);
    assert_eq!(run(&engine, &IDS), base);
    let s = engine.hot_expert_cache_stats().unwrap();
    assert_eq!(
        (s.tensors_cached, s.cached_bytes, s.hits),
        (0, 0, 0),
        "{s:?}"
    );
    assert!(s.refused_budget > 0);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn elastic_on_refuses_the_hot_cache() {
    let (dir, out) = model("elastic");
    let engine = NexusEngine::load(&out, Some(512)).unwrap();
    engine.set_elastic(Some(1 << 30), 4).unwrap();
    assert!(engine.enable_hot_expert_cache(64 << 20, 2).is_err());
    assert_eq!(engine.hot_expert_cache_stats(), None);
    let _ = std::fs::remove_dir_all(dir);
}
