//! File: crates/nexus-sitelearn/examples/nxdb53_sink_bench.rs
//!
//! Purpose: NXDB-53 benchmark. Feeds the same pages through both site-learning sinks (`catdb` and `nxdb`, see
//! `src/sink.rs`) exactly as the learner does (part 1 through the research cache), then asks one question per page
//! (a run of 8 words from the middle of the page) and checks whether the returned context holds that run.
//! Reports write time, store bytes, question latency (p50/p95) and found counts as JSON on stdout.
//!
//! Usage: `cargo run --release -p nexus-sitelearn --example nxdb53_sink_bench -- <markdown folder> <scratch dir>`
//! The scratch dir must not exist. Pages are the `.md` files under the folder (sorted, first 6,000 characters).
//!
//! Inputs: local Markdown files only (no network). Security: the scratch dir is created new (refuses an existing
//! path, CWE-59); nothing outside it is written.

use std::path::{Path, PathBuf};
use std::time::Instant;

use nexus_sitelearn::sink;

const PAGE_CHARS: usize = 6_000;
const RUN_WORDS: usize = 8;
const BUDGET_CHARS: usize = 4_096;

fn md_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            md_files(&p, out);
        } else if p.extension().is_some_and(|e| e == "md") {
            out.push(p);
        }
    }
}

/// catdb category part: lowercase, `[a-z0-9-]`, at most 40 characters.
fn seg(s: &str) -> String {
    let t: String = s
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let t = t.trim_matches('-').chars().take(40).collect::<String>();
    if t.is_empty() {
        "root".into()
    } else {
        t
    }
}

fn dir_size(p: &Path) -> u64 {
    if p.is_file() {
        return p.metadata().map(|m| m.len()).unwrap_or(0);
    }
    std::fs::read_dir(p)
        .map(|rd| rd.map(|e| dir_size(&e.unwrap().path())).sum())
        .unwrap_or(0)
}

fn pct(v: &mut [f64], q: f64) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[((v.len() as f64 - 1.0) * q).round() as usize]
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (src, scratch) = (Path::new(&args[1]), PathBuf::from(&args[2]));
    std::fs::create_dir(&scratch).expect("scratch dir must not exist");
    let mut files = Vec::new();
    md_files(src, &mut files);

    // Pages: (url, title, text, category, question run).
    let mut pages = Vec::new();
    for f in &files {
        let Ok(raw) = std::fs::read_to_string(f) else {
            continue;
        };
        let text: String = raw.chars().take(PAGE_CHARS).collect();
        let words: Vec<&str> = text
            .split_whitespace()
            .filter(|w| w.chars().all(|c| c.is_alphanumeric()) && w.len() > 1)
            .collect();
        if words.len() < 40 {
            continue;
        }
        let mid = words.len() / 2;
        // A run of consecutive plain words as written in the text.
        let mut run = None;
        for start in mid..words.len().saturating_sub(RUN_WORDS) {
            let cand = words[start..start + RUN_WORDS].join(" ");
            if text.contains(&cand) {
                run = Some(cand);
                break;
            }
        }
        let Some(run) = run else { continue };
        let rel = f.strip_prefix(src).unwrap();
        let sub = rel
            .parent()
            .and_then(|p| p.iter().next())
            .map(|s| seg(&s.to_string_lossy()));
        let category = format!("web/docs/{}", sub.unwrap_or_else(|| "root".into()));
        let url = format!("https://docs.test/{}", rel.display());
        let title = rel.file_stem().unwrap().to_string_lossy().to_string();
        pages.push((url, title, text, category, run));
    }

    let mut report = serde_json::json!({"pages": pages.len(), "run_words": RUN_WORDS, "budget_chars": BUDGET_CHARS});
    for kind in ["catdb", "nxdb"] {
        let dir = scratch.join(kind);
        std::fs::create_dir(&dir).unwrap();
        let t0 = Instant::now();
        let mut s = sink::open(kind, &dir, "web").unwrap();
        let mut failed = 0usize;
        for (url, title, text, cat, _) in &pages {
            if s.remember(url, title, text, cat).is_err() {
                failed += 1;
            }
        }
        drop(s);
        let write_s = t0.elapsed().as_secs_f64();
        let bytes = dir_size(&dir);

        let mut lat = Vec::new();
        let mut found = 0usize;
        match kind {
            "catdb" => {
                let db = nexus_catdb::CatDb::open(dir.join("web.catdb")).unwrap();
                for (.., run) in &pages {
                    let t = Instant::now();
                    let ctx = db.context(run, 3, BUDGET_CHARS, 2).unwrap();
                    lat.push(t.elapsed().as_secs_f64() * 1e3);
                    found += usize::from(ctx.block.contains(run.as_str()));
                }
            }
            _ => {
                use nexus_nxdb::compose::{compose, ComposeCfg};
                let st = nexus_nxdb::store::Store::open(&sink::nxdb_store_path(&dir, "web"), 1024)
                    .unwrap();
                let cfg = ComposeCfg {
                    budget_tokens: BUDGET_CHARS / 4,
                    ..ComposeCfg::default()
                };
                for (.., run) in &pages {
                    let t = Instant::now();
                    let ctx = compose(&st, run, &cfg).unwrap();
                    lat.push(t.elapsed().as_secs_f64() * 1e3);
                    found += usize::from(ctx.chunks.iter().any(|c| c.text.contains(run.as_str())));
                }
            }
        }
        report[kind] = serde_json::json!({
            "write_s": (write_s * 1000.0).round() / 1000.0,
            "write_failed": failed,
            "bytes": bytes,
            "found": found,
            "query_ms_p50": (pct(&mut lat, 0.5) * 100.0).round() / 100.0,
            "query_ms_p95": (pct(&mut lat, 0.95) * 100.0).round() / 100.0,
        });
    }
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
}
