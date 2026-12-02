// =============================================================================
// File: crates/nexus-runtime/src/matvec_pool.rs
// Purpose: Neuro-Synaptic plan task NNS-10 (fast paths, docs/roadmap/NEURO-SYNAPTIC-PLAN.md): a persistent worker
//          pool for row-sharded matrix-vector products. Before this, every sharded matvec started fresh OS threads
//          with `std::thread::scope` (about 90 microseconds for 4 threads on the cloud CPU), and a small model runs
//          more than a hundred of them per token. The pool keeps the workers alive and parks them between jobs.
//          Each shard still runs the same per-row kernel on the same row range, so the numbers are bit-identical to
//          the scoped-thread path (tested).
// Inputs/Outputs: shard closures from the matvec kernels (in-process); no I/O.
// Trust Boundaries: none crossed; the setting `NEXUS_MATVEC_POOL` is parsed against an allow-list.
// Security Controls:
//   - CWE-400: the pool has at most `MATVEC_MAX_THREADS` workers, built once per process; a job never queues more
//     shards than the caller planned (bounded by `plan_row_shards`).
//   - CWE-362: shards write disjoint output slices (split_at_mut), as before; the pool adds no shared mutable state.
//   - CWE-248: a panicking shard is caught and reported as an error, never unwinds across the pool.
//   - Fail safe: if the pool cannot be built, or `NEXUS_MATVEC_POOL=0`, the scoped-thread path runs (same results).
// Dependencies: `rayon` 1.12.0, already compiled into this crate through candle (no new crate in Cargo.lock);
//               a dedicated pool so candle's global pool and ours do not change each other's size.
// =============================================================================

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::OnceLock;

use crate::{Result, RuntimeError};

/// Environment variable: `0` / `off` turns the pool off (scoped threads per matvec, the old path).
pub const ENV_MATVEC_POOL: &str = "NEXUS_MATVEC_POOL";

/// Whether the pool is on: on unless `NEXUS_MATVEC_POOL` is `0` or `off` (read once). Any other value keeps the
/// default with one warning (fail safe, CWE-20); the setting never changes results, only how threads are started.
pub fn pool_enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| match std::env::var(ENV_MATVEC_POOL) {
        Err(_) => true,
        Ok(v) => match v.trim().to_ascii_lowercase().as_str() {
            "" | "1" | "on" => true,
            "0" | "off" => false,
            _ => {
                eprintln!("[nexus-runtime] {ENV_MATVEC_POOL}: expected on or off; the pool stays on");
                true
            }
        },
    })
}

/// The process-wide matvec pool, sized to [`crate::matvec_threads`] (at most `MATVEC_MAX_THREADS`). `None` when it
/// could not be built; callers then use scoped threads.
fn pool() -> Option<&'static rayon::ThreadPool> {
    static POOL: OnceLock<Option<rayon::ThreadPool>> = OnceLock::new();
    POOL.get_or_init(|| {
        // SECURITY: bounded worker count (CWE-400); named threads for diagnostics.
        let n = crate::matvec_threads().clamp(1, crate::MATVEC_MAX_THREADS);
        rayon::ThreadPoolBuilder::new()
            .num_threads(n)
            .thread_name(|i| format!("nexus-matvec-{i}"))
            .build()
            .ok()
    })
    .as_ref()
}

/// Runs `job` once for every item, in parallel, and waits for all of them. Uses the persistent pool when it is on,
/// else one scoped thread per item (the previous behaviour). Returns the first error; a panicking item becomes
/// `RuntimeError::Format("matvec shard thread panicked")`, as before.
///
/// # Parameters
/// - `items`: one work item per shard (for example a disjoint output slice and its weight rows). The caller bounds
///   the count.
/// - `job`: the per-shard kernel. It must not call `run_shards` itself (no nested pools are needed by the kernels).
///
/// # Errors
/// The first error any item returned, or the panic error.
pub fn run_shards<T, F>(items: Vec<T>, job: F) -> Result<()>
where
    T: Send,
    F: Fn(T) -> Result<()> + Sync,
{
    let panic_err = || RuntimeError::Format("matvec shard thread panicked".into());
    let mut results: Vec<Result<()>> = Vec::with_capacity(items.len());
    match pool().filter(|_| pool_enabled()) {
        Some(p) => {
            let slots: Vec<std::sync::Mutex<Option<Result<()>>>> =
                (0..items.len()).map(|_| std::sync::Mutex::new(None)).collect();
            let job = &job;
            p.scope(|s| {
                for (item, slot) in items.into_iter().zip(slots.iter()) {
                    s.spawn(move |_| {
                        // SECURITY: a panic stays inside this shard and becomes an error (CWE-248).
                        let r = catch_unwind(AssertUnwindSafe(|| job(item))).unwrap_or_else(|_| Err(panic_err()));
                        if let Ok(mut g) = slot.lock() {
                            *g = Some(r);
                        }
                    });
                }
            });
            for slot in slots {
                results.push(slot.into_inner().ok().flatten().unwrap_or_else(|| Err(panic_err())));
            }
        }
        None => {
            let job = &job;
            std::thread::scope(|scope| {
                let handles: Vec<_> = items.into_iter().map(|item| scope.spawn(move || job(item))).collect();
                for h in handles {
                    results.push(h.join().unwrap_or_else(|_| Err(panic_err())));
                }
            });
        }
    }
    results.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_item_runs_once_and_writes_its_own_slice() {
        let mut out = vec![0u32; 64];
        let items: Vec<(usize, &mut [u32])> = out.chunks_mut(8).enumerate().collect();
        run_shards(items, |(i, chunk)| {
            for v in chunk.iter_mut() {
                *v += i as u32 + 1;
            }
            Ok(())
        })
        .unwrap();
        for (i, c) in out.chunks(8).enumerate() {
            assert!(c.iter().all(|&v| v == i as u32 + 1), "{c:?}");
        }
    }

    #[test]
    fn errors_and_panics_are_reported_not_propagated() {
        let r = run_shards(vec![0, 1, 2, 3], |i| if i == 2 { Err(RuntimeError::Format("bad".into())) } else { Ok(()) });
        assert!(r.is_err());
        let r = run_shards(vec![0, 1], |i| {
            if i == 1 {
                panic!("shard panic in test");
            }
            Ok(())
        });
        assert!(matches!(r, Err(RuntimeError::Format(m)) if m.contains("panicked")));
    }
}
