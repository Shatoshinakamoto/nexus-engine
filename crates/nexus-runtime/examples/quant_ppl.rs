//! quant_ppl: perplexity of a compiled `.nexus` model on text files (test tool for quantization changes).
//!
//! Purpose: compare quantization policies (e.g. `q4_0` vs the opt-in `q4_0-hadamard`, arena lab L6) on the real
//! engine, not a reference forward. Used by `tests/real/runtime/test_q4h_real.py`.
//!
//! Usage: `cargo run --release -p nexus-runtime --example quant_ppl -- MODEL.nexus MAX_TOKENS FILE...`
//! Output: one JSON line per file: `{"file": <name>, "tokens": n, "ppl": x, "ms_per_token": y}`.
//!
//! Security: reads only the paths given on the command line; token count capped at 4096 per file (CWE-400);
//! only the file name (not the full path) is printed (CWE-200). Test tool only, not shipped.

use std::path::Path;
use std::time::Instant;

use nexus_runtime::NexusEngine;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 3 {
        return Err("usage: quant_ppl MODEL.nexus MAX_TOKENS FILE...".into());
    }
    // SECURITY: bounded work per file (CWE-400).
    let max_tokens: usize = args[1].parse::<usize>()?.clamp(2, 4096);
    let engine = NexusEngine::load(Path::new(&args[0]), None)?;
    for file in &args[2..] {
        let text = std::fs::read_to_string(file)?;
        let mut ids = engine.tokenizer().encode(&text, true);
        ids.truncate(max_tokens);
        let t0 = Instant::now();
        let ppl = nexus_runtime::nxn::perplexity(&engine, &ids)?;
        let ms = t0.elapsed().as_secs_f64() * 1000.0 / ids.len().max(1) as f64;
        let name = Path::new(file)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("?");
        println!(
            "{}",
            serde_json::json!({"file": name, "tokens": ids.len(), "ppl": ppl, "ms_per_token": ms})
        );
    }
    Ok(())
}
