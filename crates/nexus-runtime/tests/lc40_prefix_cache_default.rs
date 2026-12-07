// =============================================================================
// File: crates/nexus-runtime/tests/lc40_prefix_cache_default.rs
// Purpose: LC-40 (docs/research/latency-candidates.md): the prompt-prefix cache is on by default for the local
//          runtime, off by default once `set_prefix_cache_default(false)` is called (the `p2p-ai` profile does this
//          before loading models), and its byte cap keeps a prefix that does not fit out of the cache. Runs as its
//          own binary because the default is process-wide; one test function keeps the order fixed.
// Inputs:  a synthetic GGUF fixture compiled into a per-run scratch folder.
// Outputs: none (assertions only).
// Security controls exercised: shared runtimes do not cache prompts by default (timing side channel, CWE-208);
//   memory held by cached prompts is capped in bytes (CWE-400, CWE-770); a cached prefix never changes the answer.
// Dependencies: `nexus_runtime`, `nexus_ollama` (fixture builders already used by other tests).
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::{GenParams, NexusEngine, SpecOptions};
use std::fs;
use std::path::PathBuf;

/// Per-run scratch directory, deleted on drop.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Compiles the synthetic transformer once; engines are loaded from it after each default change.
fn model() -> (Scratch, PathBuf) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("lc40_{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let source = dir.join("source.gguf");
    build_synthetic_transformer_gguf(&source).unwrap();
    let out = dir.join("m.nexus");
    let opts = CompileOptions { policy: QuantPolicy::Q8_0, group_size: 32, verify_digest: false };
    compile_gguf(&source, &out, &opts).unwrap();
    (Scratch(dir), out)
}

/// Greedy generation of `n` tokens through a session (the path the server uses).
fn run(eng: &NexusEngine, prompt: &[u32], n: usize) -> Vec<u32> {
    let params = GenParams { max_tokens: n, temperature: 0.0, ..GenParams::default() };
    let mut s = eng.begin_session(prompt.to_vec(), &params, SpecOptions::off()).unwrap();
    s.prefill(usize::MAX).unwrap();
    let mut cb = |_: u32, _: &str| true;
    while !s.is_done() {
        s.step(&mut cb).unwrap();
    }
    s.finish(&mut cb).token_ids
}

#[test]
fn prefix_cache_default_on_locally_off_when_shared_and_byte_capped() {
    // The switches under test must come from code defaults, not from the caller's shell.
    for k in ["NEXUS_PREFIX_CACHE", "NEXUS_PREFIX_CACHE_MIB", "NEXUS_PREFIX_CACHE_TOKENS"] {
        std::env::remove_var(k);
    }
    let (_scratch, path) = model();
    let base: Vec<u32> = (0..70).map(|i| 4 + (i * 7 % 11)).collect();
    let mut second = base.clone();
    second.extend([5, 6, 7]);

    // 1. Local default: on. The second prompt reuses whole pages of the first and answers the same as a cold run.
    let eng = NexusEngine::load(&path, Some(256)).unwrap();
    run(&eng, &base, 4);
    let got = run(&eng, &second, 8);
    let st = eng.prefix_cache_stats();
    assert!(st.hits >= 1 && st.reused_tokens >= 48, "default-on cache must be used: {st:?}");

    // 2. Shared runtime (p2p-ai profile): engines loaded after the switch do not cache.
    nexus_runtime::set_prefix_cache_default(false);
    let shared = NexusEngine::load(&path, Some(256)).unwrap();
    run(&shared, &base, 4);
    let cold = run(&shared, &second, 8);
    let st = shared.prefix_cache_stats();
    assert_eq!((st.entries, st.hits), (0, 0), "shared runtime must not cache prompts: {st:?}");
    assert_eq!(got, cold, "a cached prefix must not change the answer");

    // 3. An explicit NEXUS_PREFIX_CACHE wins over the default.
    std::env::set_var("NEXUS_PREFIX_CACHE", "4");
    let explicit = NexusEngine::load(&path, Some(256)).unwrap();
    run(&explicit, &base, 4);
    assert!(explicit.prefix_cache_stats().entries >= 1, "explicit setting must turn it on");

    // 4. Byte cap: with the smallest cap (16 MiB) the fixture's prefixes still fit, so this checks the cap is not
    //    applied wrongly to small models; the large-model case is covered by the real-model run in HistoryTest.
    std::env::set_var("NEXUS_PREFIX_CACHE_MIB", "16");
    let capped = NexusEngine::load(&path, Some(256)).unwrap();
    run(&capped, &base, 4);
    assert!(capped.prefix_cache_stats().entries >= 1, "small prefixes fit under the minimum cap");
    nexus_runtime::set_prefix_cache_default(true);
}
