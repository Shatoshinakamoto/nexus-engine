//! File: claude-rust/core/examples/output_filter_score.rs
// @security CWE-20; NIST SI-10: reads example output as data; runs nothing.
//!
//! Purpose: TWF-03 adapter for the monorepo's `benchmarks/command-output/score.py`. Reads one JSON case per line
//! (`{id, command, stdout}`) and writes `{id, text}`. `NEXUS_SCORE_VIEW` picks what is measured: `filter` (default,
//! the whole filtered text), `view` (what the agent's model is shown in 4 KiB) or `tail` (the last 4 KiB, as before).

use std::io::BufRead;

use claude_rust_core::output_filter::{filter, window};
use serde_json::{json, Value};

fn main() {
    let view = std::env::var("NEXUS_SCORE_VIEW").unwrap_or_default();
    for line in std::io::stdin().lock().lines().map_while(Result::ok) {
        let Ok(case) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let raw = case["stdout"].as_str().unwrap_or_default();
        let argv: Vec<String> = case["command"]
            .as_str()
            .unwrap_or_default()
            .split_whitespace()
            .map(str::to_string)
            .collect();
        let short = || filter(&argv, raw).unwrap_or_else(|| raw.to_string());
        let text = match view.as_str() {
            "tail" => {
                let mut start = raw.len().saturating_sub(4096);
                while !raw.is_char_boundary(start) {
                    start += 1;
                }
                raw[start..].to_string()
            }
            "view" => window(&short(), 4096),
            _ => short(),
        };
        println!("{}", json!({ "id": case["id"], "text": text }));
    }
}
