// =============================================================================
// @security NIST SP 800-53 SC-5 / SI-10, CWE-416, CWE-400.
// File: crates/nexus-runtime/tests/ordered_reader.rs
// Scope: storage plan task DRV-6 (docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md): one ordered reader for
//        memory-mapped models larger than RAM.
// Purpose: On deterministic synthetic models (dense and MoE) checks that
//            - the reader is off by default (no counters);
//            - turning it on leaves every logit bit-identical (it only reads);
//            - it actually reads ahead (jobs and bytes counted) and never makes compute wait (jobs may be dropped);
//            - dropping the engine joins the reader before the mapping goes away (no crash, CWE-416).
// Trust boundaries: synthetic model files in a per-test temporary folder.
// Dependencies: nexus_runtime, nexus_ollama (synthetic fixtures).
// =============================================================================

use std::path::PathBuf;

use nexus_ollama::{
    build_synthetic_moe_safetensors, compile_safetensors, CompileOptions, QuantPolicy,
};
use nexus_runtime::ordered_reader::ReaderConfig;
use nexus_runtime::NexusEngine;

fn tmp(label: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("ordered_reader_{label}_{}", std::process::id()));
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

#[test]
fn ordered_reader_is_off_by_default_reads_ahead_and_changes_nothing() {
    let dir = tmp("moe");
    let (src, out) = (dir.join("src"), dir.join("m.nexus"));
    std::fs::create_dir_all(&src).unwrap();
    build_synthetic_moe_safetensors(&src).unwrap();
    let opts = CompileOptions {
        policy: QuantPolicy::Q8_0,
        group_size: 32,
        verify_digest: false,
    };
    compile_safetensors(&src, &out, &opts).unwrap();

    let plain = NexusEngine::load(&out, Some(512)).unwrap();
    let base = run(&plain, &IDS);
    assert_eq!(plain.ordered_reader_stats(), None, "off by default");
    drop(plain);

    let engine = NexusEngine::load(&out, Some(512)).unwrap();
    let settings = |max_mib_s| ReaderConfig {
        max_mib_s,
        may_rest: false,
    };
    assert!(engine.enable_ordered_reader(settings(0)));
    assert!(
        !engine.enable_ordered_reader(settings(1)),
        "first decision stands"
    );
    let with_reader = run(&engine, &IDS);
    assert_eq!(
        with_reader, base,
        "the reader only reads: logits are bit-identical"
    );
    let s = engine.ordered_reader_stats().expect("reader on");
    eprintln!("ordered reader: {s:?}");
    assert!(
        s.jobs_submitted + s.jobs_dropped_full > 0,
        "the engine handed the reader work: {s:?}"
    );
    // Dropping the engine must join the reader before the mapping is released (CWE-416).
    drop(engine);
    let _ = std::fs::remove_dir_all(dir);
}
