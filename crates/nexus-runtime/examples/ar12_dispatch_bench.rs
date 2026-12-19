//! ar12_dispatch_bench.rs -- AR-12 measure-before-build: what one `matvec_pool::run_shards` dispatch costs, and how
//! much of that is the per-dispatch allocations (item slots and result slots) the arena suggestion wants removed.
//!
//! Purpose: decide whether an allocation-light dispatch is worth building. Times run_shards with N trivial items
//! (the pool's fixed cost), then times only the two slot vectors it allocates per call, and prints both per call.
//! Multiply by dispatches per token (about 7 per layer plus attention) to compare with decode time.
//! Inputs: optional N (2..=16, default 4) and calls (1000..=1_000_000, default 200_000). Output: JSON on stdout.
//! Security: bounded arguments (CWE-20, CWE-400); no files, no network; no unsafe.
//! Attribution: Arena `arena-nexus-engine` ch.37 P1 (allocation-light persistent matvec dispatch).

use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let n: usize = args.first().map_or(Ok(4), |s| s.parse())?.clamp(2, 16);
    let calls: usize = args
        .get(1)
        .map_or(Ok(200_000), |s| s.parse())?
        .clamp(1000, 1_000_000);
    let sink = AtomicU64::new(0);
    // Warm the pool.
    for _ in 0..1000 {
        nexus_runtime::matvec_pool::run_shards((0..n as u64).collect(), |x| {
            sink.fetch_add(x, Ordering::Relaxed);
            Ok(())
        })?;
    }
    let t = Instant::now();
    for _ in 0..calls {
        nexus_runtime::matvec_pool::run_shards((0..n as u64).collect(), |x| {
            sink.fetch_add(x, Ordering::Relaxed);
            Ok(())
        })?;
    }
    let dispatch_ns = t.elapsed().as_nanos() as f64 / calls as f64;
    // The allocations run_shards makes per call on the spin path: the items Vec, the item slots, the result slots.
    let t = Instant::now();
    for _ in 0..calls {
        let items: Vec<u64> = (0..n as u64).collect();
        let slots: Vec<Mutex<Option<u64>>> =
            items.into_iter().map(|t| Mutex::new(Some(t))).collect();
        let results: Vec<Mutex<Option<Result<(), String>>>> =
            (0..n).map(|_| Mutex::new(None)).collect();
        black_box((&slots, &results));
    }
    let alloc_ns = t.elapsed().as_nanos() as f64 / calls as f64;
    println!(
        "{}",
        serde_json::json!({
            "items": n, "calls": calls, "threads": nexus_runtime::matvec_threads(),
            "dispatch_ns": dispatch_ns.round(), "alloc_ns": alloc_ns.round(),
            "alloc_share": (alloc_ns / dispatch_ns * 1000.0).round() / 1000.0,
            "sink": sink.load(Ordering::Relaxed) > 0,
        })
    );
    Ok(())
}
