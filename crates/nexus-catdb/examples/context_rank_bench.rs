//! File: crates/nexus-catdb/examples/context_rank_bench.rs
//!
//! Security references in this file: CWE-73, CWE-400, CWE-502, CWE-89 (cited in the comments below).
//!
//! Purpose: compares the routing modes of `CatDb::context_with_routing` on questions whose answer passage is known.
//! A benchmark tool, not product code. Results and how the inputs are made: docs/research/infinity-and-icm-video-study.md.
//!
//! Command: `cargo run --release -p nexus-catdb --example context_rank_bench -- <passages.jsonl> <questions.jsonl> [K]`
//!   passages:  one `{"category": "a/b", "source": "label", "text": "..."}` per line
//!   questions: one `{"text": "...", "source": "label of the answer", "category": "a/b"}` per line
//! Output: one line per mode. `hit@1` / `hit@K` = the answer passage is first / among the K; `topic@K` = share of the
//! returned passages that come from the answer's category; `chars` = mean size of the context block; `us` = mean time.
//!
//! Security: local bench files only, 1 GiB cap each (CWE-400), JSON parsing only (CWE-502); SQL values are bound inside
//! nexus-catdb (CWE-89); the database is a new file in the temp folder, removed at the end (CWE-73).
//! Dependencies: nexus-catdb + serde_json only.

use std::time::Instant;

use nexus_catdb::routing::RoutingMode;
use nexus_catdb::CatDb;
use serde_json::Value;

const MAX_FILE: u64 = 1 << 30;

fn read_jsonl(path: &str) -> Vec<Value> {
    // SECURITY: size cap before the file is read into memory (CWE-400).
    let size = std::fs::metadata(path).expect("input file").len();
    assert!(size <= MAX_FILE, "input over 1 GiB");
    std::fs::read_to_string(path)
        .expect("readable input")
        .lines()
        .map(|l| serde_json::from_str(l).expect("one JSON object per line"))
        .collect()
}

fn field<'a>(v: &'a Value, name: &str) -> &'a str {
    v[name].as_str().expect("missing text field")
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    assert!(
        args.len() >= 3,
        "usage: context_rank_bench <passages.jsonl> <questions.jsonl> [K]"
    );
    let k: usize = args
        .get(3)
        .map_or(4, |v| v.parse().expect("K is a whole number"));
    let (passages, questions) = (read_jsonl(&args[1]), read_jsonl(&args[2]));
    let path =
        std::env::temp_dir().join(format!("context-rank-bench-{}.catdb", std::process::id()));
    // SECURITY: never reuse or overwrite a file that is already there (CWE-73).
    assert!(!path.exists(), "temp database already exists");
    let mut db = CatDb::open(&path).expect("new database");
    for p in &passages {
        db.teach(field(p, "category"), field(p, "text"), field(p, "source"))
            .expect("teach");
    }
    let n = questions.len() as f64;
    println!("passages {} questions {}", passages.len(), questions.len());
    let blended = |weight| RoutingMode::Blended { weight };
    for (name, mode) in [
        ("route_first", RoutingMode::RouteFirst),
        ("top1", RoutingMode::Top1),
        ("gated", RoutingMode::default()),
        ("full", RoutingMode::Full),
        ("blended 0.25", blended(0.25)),
        ("blended 0.5", blended(0.5)),
        ("blended 1", blended(1.0)),
    ] {
        let (mut first, mut any, mut topic, mut chars) = (0.0, 0.0, 0.0, 0usize);
        let start = Instant::now();
        for q in &questions {
            let r = db
                .context_with_routing(field(q, "text"), k, 32_000, mode)
                .expect("context");
            match r
                .passages
                .iter()
                .position(|p| p.source == field(q, "source"))
            {
                Some(0) => {
                    first += 1.0;
                    any += 1.0;
                }
                Some(_) => any += 1.0,
                None => {}
            }
            let same = r
                .passages
                .iter()
                .filter(|p| p.category == field(q, "category"))
                .count();
            topic += same as f64 / r.passages.len().max(1) as f64;
            chars += r.block.chars().count();
        }
        let us = start.elapsed().as_micros() as f64 / n;
        println!(
            "{name:13} hit@1 {:.3} hit@{k} {:.3} topic@{k} {:.3} chars {:.0} us {us:.0}",
            first / n,
            any / n,
            topic / n,
            chars as f64 / n
        );
    }
    let _ = std::fs::remove_file(&path);
}
