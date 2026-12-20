//! ar06_ledger_probe.rs -- measures how far the batching scheduler's KV page count is from the unique pages the
//! engine really holds when requests share a prompt prefix (AR-06 "one byte ledger", measure-before-build).
//!
//! Purpose: the batching scheduler (`batch.rs`) charges every request for all its pages, while the engine shares
//! whole prompt pages between sessions through the prefix cache (`Arc` pages). This probe starts N sessions that
//! share one long system prompt, keeps them all alive, and prints per-session pages, pages shared with the prefix
//! cache, and the totals: what the scheduler would charge vs the unique pages held. No engine code is changed.
//!
//! Inputs: a `.nexus` model path, a text file used as the shared system prompt, N (1..=32), new tokens per
//! session (1..=256). Output: one JSON object on stdout. Trust boundary: local files chosen by the operator.
//! Security: arguments are range-checked (CWE-20, CWE-400); the file is read as text only; no network, no shell.
//! Dependencies: nexus-runtime, serde_json (already in the workspace).
//! Attribution: idea from Arena `arena-nexus-engine` (NX-06 unique byte ledger).

use std::path::Path;

use nexus_runtime::{GenParams, NexusEngine, SpecOptions};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 4 {
        return Err("usage: ar06_ledger_probe MODEL.nexus SYSTEM.txt N NEW_TOKENS".into());
    }
    // SECURITY: bounded counts so a typo cannot start thousands of sessions (CWE-400).
    let n: usize = args[2].parse::<usize>()?.clamp(1, 32);
    let new_tokens: usize = args[3].parse::<usize>()?.clamp(1, 256);
    let system = std::fs::read_to_string(&args[1])?;
    let engine = NexusEngine::load(Path::new(&args[0]), None)?;
    engine.enable_prefix_cache(8, 16_384);
    let params = GenParams {
        max_tokens: new_tokens,
        temperature: 0.0,
        top_k: 40,
        top_p: 0.9,
        repetition_penalty: 1.0,
        seed: 42,
        stop_sequences: vec![],
    };
    let mut sessions = Vec::new();
    let mut rows = Vec::new();
    let t0 = std::time::Instant::now();
    for i in 0..n {
        let prompt = format!(
            "{system}\n\nQuestion {i}: summarise point {i} of the text above in one sentence."
        );
        let ids = engine.tokenizer().encode(&prompt, true);
        let mut s = engine.begin_session(ids, &params, SpecOptions::off())?;
        while !s.prefill(256)? {}
        let mut sink = |_: u32, _: &str| true;
        for _ in 0..new_tokens {
            if s.is_done() {
                break;
            }
            s.step(&mut sink)?;
        }
        rows.push(serde_json::json!({
            "session": i, "prompt_tokens": s.prompt_len(), "pages": s.kv_pages(), "shared_pages": s.shared_kv_pages(),
            "stored_bytes": s.kv_stored_bytes(),
        }));
        sessions.push(s);
    }
    // Scheduler view: every session pays for every page. Unique view: shared prefix pages counted once (all
    // sessions share the same system prompt, so the largest shared count is the common prefix).
    let charged: usize = sessions.iter().map(|s| s.kv_pages()).sum();
    let max_shared = sessions
        .iter()
        .map(|s| s.shared_kv_pages())
        .max()
        .unwrap_or(0);
    let unique: usize = sessions
        .iter()
        .map(|s| s.kv_pages() - s.shared_kv_pages())
        .sum::<usize>()
        + max_shared;
    let bytes_charged: usize = sessions.iter().map(|s| s.kv_stored_bytes()).sum();
    let per_page = bytes_charged as f64 / charged.max(1) as f64;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "sessions": rows, "n": n, "pages_charged": charged, "pages_unique": unique,
            "overcount": charged as f64 / unique.max(1) as f64,
            "bytes_charged": bytes_charged, "bytes_unique_est": (unique as f64 * per_page) as u64,
            "prefix_cache": format!("{:?}", engine.prefix_cache_stats()),
            "elapsed_s": t0.elapsed().as_secs_f64(),
        }))?
    );
    Ok(())
}
