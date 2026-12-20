//! @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
//! tests/nns_matvec_pool_real.rs -- NNS-10: the persistent matvec pool on real models.
//!
//! Purpose: greedy decoding speed with the persistent matvec pool (`matvec_pool.rs`, default) against fresh scoped
//! threads per matvec (`NEXUS_MATVEC_POOL=0`). The pool setting is read once per process, so the comparison runs
//! this test twice, once per setting, and compares the printed token ids (they must be identical) and the
//! timings. Prints one `NNS_MATVEC_POOL` JSON line per model. Skipped unless `NEXUS_NNS_POOL_MODELS` lists
//! `.nexus` / `.nxm` files (comma-separated).
//! Inputs: the model files (read only); `NEXUS_NNS_POOL_TOKENS` (16..=512, default 128).
//! Security: no network, no secrets; a fixed harmless prompt; prints numbers and token ids only.

use nexus_runtime::{GenParams, NexusEngine, SpecOptions};
use std::path::Path;
use std::time::Instant;

#[test]
fn real_models_matvec_pool_speed() {
    let Ok(list) = std::env::var("NEXUS_NNS_POOL_MODELS") else {
        eprintln!("skipped: NEXUS_NNS_POOL_MODELS not set");
        return;
    };
    let n: usize = std::env::var("NEXUS_NNS_POOL_TOKENS")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|n| (16..=512).contains(n))
        .unwrap_or(128);
    let pool = nexus_runtime::matvec_pool::pool_enabled();
    for path in list.split(',').filter(|p| !p.is_empty()) {
        let engine = NexusEngine::load(Path::new(path), Some(1024)).unwrap();
        let prompt = engine
            .prompt_token_ids(
                "Write a short story about a lighthouse keeper who finds a message in a bottle.",
            )
            .unwrap();
        let params = GenParams {
            max_tokens: n,
            temperature: 0.0,
            repetition_penalty: 1.0,
            ..GenParams::default()
        };
        let mut s = engine
            .begin_session(prompt.clone(), &params, SpecOptions::off())
            .unwrap();
        let t0 = Instant::now();
        while s.needs_prefill() {
            s.prefill(64).unwrap();
        }
        let prefill = t0.elapsed().as_secs_f64();
        let mut cb = |_: u32, _: &str| true;
        let t1 = Instant::now();
        while !s.is_done() {
            s.step(&mut cb).unwrap();
        }
        let decode = t1.elapsed().as_secs_f64();
        let ids = s.finish(&mut cb).token_ids;
        let name = Path::new(path)
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_string();
        eprintln!(
            "{name}: pool {pool}, prefill {} tokens {prefill:.2} s, decode {} tokens {decode:.2} s ({:.1} ms/token)",
            prompt.len(),
            ids.len(),
            decode * 1000.0 / ids.len().max(1) as f64
        );
        println!(
            "NNS_MATVEC_POOL {}",
            serde_json::json!({"model": name, "pool": pool, "prompt_tokens": prompt.len(), "prefill_s": prefill,
                "tokens": ids.len(), "decode_s": decode, "ms_per_token": decode * 1000.0 / ids.len().max(1) as f64,
                "ids": ids})
        );
    }
}
