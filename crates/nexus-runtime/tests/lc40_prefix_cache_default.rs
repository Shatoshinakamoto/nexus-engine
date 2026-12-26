// =============================================================================
// File: crates/nexus-runtime/tests/lc40_prefix_cache_default.rs
// Purpose: LC-40 (docs/research/latency-candidates.md): the HTTP server turns the prompt-prefix cache on for the
//          models it serves (not in the `p2p-ai` profile, not with batching, never over an explicit setting), the
//          cache gives the same answers, a KV format switch drops old pages, the byte cap does not misfire, and a
//          served model gets caps sized for long histories (BML-7).
//          Runs as its own binary because the default is process-wide; one test function keeps the order fixed.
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
    let dir =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("lc40_{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let source = dir.join("source.gguf");
    build_synthetic_transformer_gguf(&source).unwrap();
    let out = dir.join("m.nexus");
    let opts = CompileOptions {
        policy: QuantPolicy::Q8_0,
        group_size: 32,
        verify_digest: false,
    };
    compile_gguf(&source, &out, &opts).unwrap();
    (Scratch(dir), out)
}

/// Greedy generation of `n` tokens through a session (the path the server uses).
fn run(eng: &NexusEngine, prompt: &[u32], n: usize) -> Vec<u32> {
    let params = GenParams {
        max_tokens: n,
        temperature: 0.0,
        ..GenParams::default()
    };
    let mut s = eng
        .begin_session(prompt.to_vec(), &params, SpecOptions::off())
        .unwrap();
    s.prefill(usize::MAX).unwrap();
    let mut cb = |_: u32, _: &str| true;
    while !s.is_done() {
        s.step(&mut cb).unwrap();
    }
    s.finish(&mut cb).token_ids
}

#[test]
fn server_turns_prefix_cache_on_locally_off_when_shared_and_it_is_byte_capped() {
    // The switches under test must come from code defaults, not from the caller's shell.
    for k in [
        "NEXUS_PREFIX_CACHE",
        "NEXUS_PREFIX_CACHE_MIB",
        "NEXUS_PREFIX_CACHE_TOKENS",
    ] {
        std::env::remove_var(k);
    }
    let (_scratch, path) = model();
    let base: Vec<u32> = (0..70).map(|i| 4 + (i * 7 % 11)).collect();
    let mut second = base.clone();
    second.extend([5, 6, 7]);

    // 1. Library use: an engine loaded directly keeps the cache off.
    let plain = NexusEngine::load(&path, Some(256)).unwrap();
    run(&plain, &base, 4);
    let cold = run(&plain, &second, 8);
    assert_eq!(
        plain.prefix_cache_stats().entries,
        0,
        "library default must stay off"
    );

    // 2. The server's decision: on locally without batching, off with batching, off in the shared profile,
    //    and an explicit NEXUS_PREFIX_CACHE always wins (the server then leaves the engine's own setting).
    assert!(
        nexus_runtime::server_prefix_cache_default(false),
        "local server default must be on"
    );
    assert!(
        !nexus_runtime::server_prefix_cache_default(true),
        "batching keeps it an explicit choice"
    );
    nexus_runtime::set_prefix_cache_default(false);
    assert!(
        !nexus_runtime::server_prefix_cache_default(false),
        "p2p-ai profile must keep it off (CWE-208)"
    );
    nexus_runtime::set_prefix_cache_default(true);
    std::env::set_var("NEXUS_PREFIX_CACHE", "0");
    assert!(
        !nexus_runtime::server_prefix_cache_default(false),
        "explicit value wins"
    );
    std::env::remove_var("NEXUS_PREFIX_CACHE");

    // 3. What the server does: the second prompt reuses whole pages of the first and answers like a cold run.
    let served = NexusEngine::load(&path, Some(256)).unwrap();
    served.enable_prefix_cache(nexus_runtime::PREFIX_CACHE_DEFAULT_ENTRIES, 16_384);
    run(&served, &base, 4);
    let warm = run(&served, &second, 8);
    let st = served.prefix_cache_stats();
    assert!(
        st.hits >= 1 && st.reused_tokens >= 48,
        "cache must be used: {st:?}"
    );
    assert_eq!(warm, cold, "a cached prefix must not change the answer");

    // 4. Switching the KV page format drops prefixes stored in the old format.
    served.set_kv_store(nexus_runtime::kv_store::KvStore::F16);
    assert_eq!(
        served.prefix_cache_stats().entries,
        0,
        "old-format pages must not be reused"
    );

    // 5. Byte cap: the smallest cap (16 MiB) still holds the fixture's small prefixes (the cap must not misfire);
    //    the real-model run in HistoryTest shows a prefix larger than the cap being refused.
    std::env::set_var("NEXUS_PREFIX_CACHE_MIB", "16");
    let capped = NexusEngine::load(&path, Some(256)).unwrap();
    capped.enable_prefix_cache(nexus_runtime::PREFIX_CACHE_DEFAULT_ENTRIES, 16_384);
    run(&capped, &base, 4);
    assert!(
        capped.prefix_cache_stats().entries >= 1,
        "small prefixes fit under the minimum cap"
    );

    // 6. BML-7: a served model gets caps for long histories; a cache that is off stays off, and settings win.
    capped.size_prefix_cache_for_server();
    let limits = capped.prefix_cache_stats();
    assert_eq!(limits.limit_tokens, 131_072);
    assert_eq!(limits.limit_bytes, 16 << 20, "NEXUS_PREFIX_CACHE_MIB wins");
    assert!(limits.cached_bytes > 0 && limits.cached_bytes <= limits.limit_bytes);
    std::env::remove_var("NEXUS_PREFIX_CACHE_MIB");
    std::env::set_var("NEXUS_PREFIX_CACHE_TOKENS", "4096");
    capped.size_prefix_cache_for_server();
    let limits = capped.prefix_cache_stats();
    std::env::remove_var("NEXUS_PREFIX_CACHE_TOKENS");
    assert!(
        (512 << 20..=8 << 30).contains(&(limits.limit_bytes as u64)),
        "{limits:?}"
    );
    let off = NexusEngine::load(&path, Some(256)).unwrap();
    let before = off.prefix_cache_stats();
    off.size_prefix_cache_for_server();
    assert_eq!(off.prefix_cache_stats().limit_bytes, before.limit_bytes);
    assert_eq!(off.prefix_cache_stats().limit_tokens, before.limit_tokens);
}
