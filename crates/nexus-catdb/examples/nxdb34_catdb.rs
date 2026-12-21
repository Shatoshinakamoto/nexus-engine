//! File: crates/nexus-catdb/examples/nxdb34_catdb.rs
//!
//! Security references in this file: CWE-73, CWE-400, CWE-502, CWE-89 (cited in the comments below).
//!
//! Purpose: catdb side of the NXDB-34 head-to-head (nexus-database docs/roadmap/NXDB-ARCHITECTURE-PLAN.md): the same
//! DBpedia corpus and question files that the NXDB benchmarks use are taught into one catdb file and asked through
//! `CatDb::context`, so recall, latency, build time, size and teach / forget cost can be compared with `nxdb` on
//! identical inputs. A benchmark tool, not product code.
//!
//! Commands (run with `cargo run --release -p nexus-catdb --example nxdb34_catdb -- ...`):
//!   build  <corpus.jsonl> <new.catdb> [--limit N]
//!       Teaches each `{id, l1, l2, l3, text}` row into category `l1/l2/l3` (lowercased), source `dbpedia:<id>`;
//!       prints one JSON summary (docs, seconds, docs/s, file bytes) and progress lines on stderr.
//!   query  <db.catdb> <queries.jsonl> [--k K] [--max-chars C] [--beam B] [--limit N]
//!       Prints one JSON line per query: `{id, ms, docs, categories, route1, route_prob1}` (doc ids parsed back from
//!       the source label; no passage text is printed).
//!   edit   <db.catdb> <corpus.jsonl> [--n N]
//!       Forgets N passages (spread over the store) and teaches them back; prints p50 / p95 / max ms for each and
//!       whether a probe query's context is identical before and after (exactness of teach + forget).
//!
//! Inputs: local files written by nexus-database `scripts/bench/prepare_dbpedia.py` (trusted bench data, still
//! capped: 64 KiB per line, 4 GiB / 1,000,000 lines). Outputs: stdout JSON; the new database file.
//! Security: output database must not exist (no overwrite, CWE-73); line and file caps (CWE-400); JSON parsing only
//! (CWE-502); every SQL value is bound inside nexus-catdb (CWE-89). Dependencies: nexus-catdb + serde_json only.

use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::time::Instant;

use nexus_catdb::CatDb;
use serde_json::{json, Value};

const MAX_LINE: usize = 64 * 1024;
const MAX_LINES: usize = 1_000_000;
const MAX_FILE: u64 = 4 << 30;

/// Reads capped JSON lines; a line over the cap or not JSON stops the run (bench input must be clean).
fn read_jsonl(path: &str, limit: usize) -> Vec<Value> {
    let f = File::open(path).unwrap_or_else(|_| fail("cannot open input"));
    let mut r = BufReader::new(f.take(MAX_FILE + 1));
    let mut out = Vec::new();
    let mut line = String::new();
    loop {
        line.clear();
        let n = r
            .read_line(&mut line)
            .unwrap_or_else(|_| fail("read error"));
        if n == 0 || out.len() >= limit.min(MAX_LINES) {
            break;
        }
        if n > MAX_LINE {
            fail("line over 64 KiB");
        }
        if line.trim().is_empty() {
            continue;
        }
        out.push(serde_json::from_str(&line).unwrap_or_else(|_| fail("bad JSON line")));
    }
    out
}

fn fail(m: &str) -> ! {
    eprintln!("nxdb34_catdb: {m}");
    std::process::exit(1)
}

fn flag<T: std::str::FromStr>(args: &[String], name: &str, default: T) -> T {
    match args.iter().position(|a| a == name) {
        Some(i) => args
            .get(i + 1)
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| fail("bad flag value")),
        None => default,
    }
}

fn category(row: &Value) -> String {
    let part = |k: &str| {
        row[k]
            .as_str()
            .unwrap_or_else(|| fail("row without l1/l2/l3"))
            .to_lowercase()
    };
    format!("{}/{}/{}", part("l1"), part("l2"), part("l3"))
}

fn pct(v: &mut [f64], p: f64) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    v.sort_by(|a, b| a.total_cmp(b));
    v[(((v.len() - 1) as f64) * p).round() as usize]
}

fn file_bytes(db: &str) -> u64 {
    // SQLite may keep a -wal / -journal beside the file; count all of it.
    ["", "-wal", "-shm", "-journal"]
        .iter()
        .filter_map(|s| std::fs::metadata(format!("{db}{s}")).ok())
        .map(|m| m.len())
        .sum()
}

fn build(args: &[String]) {
    let (corpus, db) = (&args[2], &args[3]);
    // SECURITY: never overwrite (CWE-73); CatDb::open would otherwise open an existing database.
    if std::path::Path::new(db).exists() {
        fail("output database exists");
    }
    let rows = read_jsonl(corpus, flag(args, "--limit", MAX_LINES));
    let mut cat = CatDb::open(db).unwrap_or_else(|e| fail(e.0));
    let t0 = Instant::now();
    let mut lat = Vec::with_capacity(rows.len());
    for (i, row) in rows.iter().enumerate() {
        let id = row["id"].as_i64().unwrap_or_else(|| fail("row without id"));
        let text = row["text"]
            .as_str()
            .unwrap_or_else(|| fail("row without text"));
        let t = Instant::now();
        cat.teach(&category(row), text, &format!("dbpedia:{id}"))
            .unwrap_or_else(|e| fail(e.0));
        lat.push(t.elapsed().as_secs_f64() * 1e3);
        if (i + 1) % 20_000 == 0 {
            eprintln!("{} docs, {:.0} s", i + 1, t0.elapsed().as_secs_f64());
        }
    }
    let secs = t0.elapsed().as_secs_f64();
    let n = lat.len();
    println!(
        "{}",
        json!({"docs": n, "seconds": secs, "docs_per_s": n as f64 / secs, "file_bytes": file_bytes(db),
               "teach_ms_p50": pct(&mut lat.clone(), 0.5), "teach_ms_p95": pct(&mut lat.clone(), 0.95),
               "teach_ms_max": pct(&mut lat, 1.0)})
    );
}

fn query(args: &[String]) {
    let cat = CatDb::open(&args[2]).unwrap_or_else(|e| fail(e.0));
    let qs = read_jsonl(&args[3], flag(args, "--limit", MAX_LINES));
    let (k, max_chars, beam) = (
        flag(args, "--k", 4usize),
        flag(args, "--max-chars", 4000usize),
        flag(args, "--beam", 2usize),
    );
    for q in &qs {
        let text = q["query"]
            .as_str()
            .unwrap_or_else(|| fail("query without text"));
        let t = Instant::now();
        let r = cat
            .context(text, k, max_chars, beam)
            .unwrap_or_else(|e| fail(e.0));
        let ms = t.elapsed().as_secs_f64() * 1e3;
        let docs: Vec<i64> = r
            .passages
            .iter()
            .filter_map(|p| {
                p.source
                    .strip_prefix("dbpedia:")
                    .and_then(|d| d.parse().ok())
            })
            .collect();
        let cats: Vec<&str> = r.passages.iter().map(|p| p.category.as_str()).collect();
        let top = r.routing.paths.first();
        println!(
            "{}",
            json!({"id": q["id"], "ms": ms, "docs": docs, "categories": cats,
                   "route1": top.map(|p| p.category.clone()), "route_prob1": top.map(|p| p.prob),
                   "context_chars": r.block.chars().count()})
        );
    }
}

fn edit(args: &[String]) {
    let mut cat = CatDb::open(&args[2]).unwrap_or_else(|e| fail(e.0));
    let rows = read_jsonl(&args[3], MAX_LINES);
    let n: usize = flag(args, "--n", 200usize).clamp(1, 10_000);
    let step = (rows.len() / n).max(1);
    // Probe: the first chosen document's own opening words, so the edited passage is in its context.
    let pick: Vec<&Value> = rows.iter().step_by(step).take(n).collect();
    let probe: String = pick[0]["text"]
        .as_str()
        .unwrap_or("")
        .chars()
        .take(120)
        .collect();
    let before = cat
        .context(&probe, 8, 8000, 2)
        .unwrap_or_else(|e| fail(e.0));
    let (mut fl, mut tl) = (Vec::new(), Vec::new());
    for row in &pick {
        let src = format!("dbpedia:{}", row["id"].as_i64().unwrap_or(-1));
        // The passage id: teaching the same text again returns the existing id without changing anything.
        let text = row["text"]
            .as_str()
            .unwrap_or_else(|| fail("row without text"));
        let id = cat
            .teach(&category(row), text, &src)
            .unwrap_or_else(|e| fail(e.0))
            .passage_id;
        let t = Instant::now();
        cat.forget(id).unwrap_or_else(|e| fail(e.0));
        fl.push(t.elapsed().as_secs_f64() * 1e3);
        let t = Instant::now();
        cat.teach(&category(row), text, &src)
            .unwrap_or_else(|e| fail(e.0));
        tl.push(t.elapsed().as_secs_f64() * 1e3);
    }
    let after = cat
        .context(&probe, 8, 8000, 2)
        .unwrap_or_else(|e| fail(e.0));
    // Passage ids change on re-teach, so compare what a reader sees: routing, categories, sources, text.
    let view = |r: &nexus_catdb::db::ContextResult| -> Value {
        json!({"routing": r.routing.paths.iter().map(|p| (&p.category, p.log_prob)).collect::<Vec<_>>(),
               "passages": r.passages.iter().map(|p| (&p.category, &p.source, &p.text)).collect::<Vec<_>>()})
    };
    println!(
        "{}",
        json!({"edited": pick.len(), "forget_ms_p50": pct(&mut fl.clone(), 0.5), "forget_ms_p95": pct(&mut fl.clone(), 0.95),
               "forget_ms_max": pct(&mut fl, 1.0), "teach_ms_p50": pct(&mut tl.clone(), 0.5),
               "teach_ms_p95": pct(&mut tl.clone(), 0.95), "teach_ms_max": pct(&mut tl, 1.0),
               "probe_context_identical": view(&before) == view(&after)})
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("build") if args.len() >= 4 => build(&args),
        Some("query") if args.len() >= 4 => query(&args),
        Some("edit") if args.len() >= 4 => edit(&args),
        _ => fail("usage: build <corpus> <new.catdb> | query <db> <queries> | edit <db> <corpus>"),
    }
}
