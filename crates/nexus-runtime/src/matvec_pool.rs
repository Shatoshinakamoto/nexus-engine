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

/// Which pool runs the shards (`NEXUS_MATVEC_POOL`, read once).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolKind {
    /// LAT-5 spinning pool with the caller taking part (`spin_pool.rs`); falls back to `Rayon` when busy or nested.
    Spin,
    /// The NNS-10 rayon pool (parks between jobs).
    Rayon,
    /// BSL-5: spin pool with epoch-tagged claims and spin-then-yield waits (`spin_pool_epoch.rs`, opt-in).
    Epoch,
    /// Fresh scoped threads per job (the original path).
    Off,
}

/// The pool kind from `NEXUS_MATVEC_POOL`: `spin`, `rayon` (also `1`/`on`), or `off` (also `0`). Unknown values keep
/// the default with one warning (fail safe, CWE-20). The setting never changes results, only how threads start.
pub fn pool_kind() -> PoolKind {
    static KIND: OnceLock<PoolKind> = OnceLock::new();
    *KIND.get_or_init(|| match std::env::var(ENV_MATVEC_POOL) {
        Err(_) => DEFAULT_POOL,
        Ok(v) => match v.trim().to_ascii_lowercase().as_str() {
            "" => DEFAULT_POOL,
            "spin" => PoolKind::Spin,
            "epoch" => PoolKind::Epoch,
            "1" | "on" | "rayon" => PoolKind::Rayon,
            "0" | "off" => PoolKind::Off,
            _ => {
                eprintln!("[nexus-runtime] {ENV_MATVEC_POOL}: expected spin, epoch, rayon or off; using the default");
                DEFAULT_POOL
            }
        },
    })
}

/// The pool used when `NEXUS_MATVEC_POOL` is not set: the spinning pool (LAT-5, measured 2.2x decode on SmolLM2
/// 135M and 1.5x long prefill on Qwen2.5 0.5B with identical tokens). `NEXUS_MATVEC_POOL=rayon` restores NNS-10.
pub const DEFAULT_POOL: PoolKind = PoolKind::Spin;

/// Whether the selected pool is one of the spinning pools (LAT-5 `spin` or BSL-5 `epoch`): both dispatch in a few
/// microseconds, so they share the low sharding threshold and the inline fallback.
pub fn spinning() -> bool {
    matches!(pool_kind(), PoolKind::Spin | PoolKind::Epoch)
}

/// Whether a persistent pool is on (`spin` or `rayon`); kept for existing callers.
pub fn pool_enabled() -> bool {
    pool_kind() != PoolKind::Off
}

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
/// LAT experiment: runs `f` on a pool worker so that pool dispatches made inside it are issued from a worker.
pub fn install_for_lab<R: Send>(f: impl FnOnce() -> R + Send) -> R {
    match pool() {
        Some(p) => p.install(f),
        None => f(),
    }
}

pub fn run_shards<T, F>(items: Vec<T>, job: F) -> Result<()>
where
    T: Send,
    F: Fn(T) -> Result<()> + Sync,
{
    run_shards_with(items, job, false)
}

/// LAT-21: like [`run_shards`], but when the spinning pool cannot take the job (another request holds it, nested,
/// or the pool is not `spin`) the items run one after another on the calling thread instead of on the rayon pool.
/// Used for small matvecs that are only worth splitting when dispatch costs a few microseconds: a rayon wake-up
/// (47-97 us measured) would cost more than the serial kernel. Same kernel on the same rows, so results are
/// bit-identical either way.
///
/// # Errors
/// The first error any item returned, or the panic error.
pub fn run_shards_prefer_inline<T, F>(items: Vec<T>, job: F) -> Result<()>
where
    T: Send,
    F: Fn(T) -> Result<()> + Sync,
{
    run_shards_with(items, job, true)
}

fn run_shards_with<T, F>(items: Vec<T>, job: F, inline_fallback: bool) -> Result<()>
where
    T: Send,
    F: Fn(T) -> Result<()> + Sync,
{
    if inline_fallback && (!spinning() || items.len() <= 1) {
        return run_inline(items, &job);
    }
    let panic_err = || RuntimeError::Format("matvec shard thread panicked".into());
    // LAT-5: the spinning pool first when selected; `None` (busy with another caller, nested, or not startable)
    // falls through to the rayon pool below with the items untouched.
    if spinning() && items.len() > 1 {
        let n = items.len();
        let slots: Vec<std::sync::Mutex<Option<T>>> = items
            .into_iter()
            .map(|t| std::sync::Mutex::new(Some(t)))
            .collect();
        let results: Vec<std::sync::Mutex<Option<Result<()>>>> =
            (0..n).map(|_| std::sync::Mutex::new(None)).collect();
        let run = |i: usize| {
            let item = slots[i].lock().ok().and_then(|mut g| g.take());
            if let Some(item) = item {
                let r = catch_unwind(AssertUnwindSafe(|| job(item)))
                    .unwrap_or_else(|_| Err(panic_err()));
                if let Ok(mut g) = results[i].lock() {
                    *g = Some(r);
                }
            }
        };
        let ran = if pool_kind() == PoolKind::Epoch {
            crate::spin_pool_epoch::dispatch(crate::matvec_threads(), n, &run)
        } else {
            crate::spin_pool::dispatch(crate::matvec_threads(), n, &run)
        };
        if ran.is_some() {
            return results
                .into_iter()
                .map(|m| {
                    m.into_inner()
                        .ok()
                        .flatten()
                        .unwrap_or_else(|| Err(panic_err()))
                })
                .collect();
        }
        // Not run on the spin pool: every item is still in its slot.
        let items: Vec<T> = slots
            .into_iter()
            .filter_map(|m| m.into_inner().ok().flatten())
            .collect();
        if items.len() != n {
            return Err(panic_err());
        }
        if inline_fallback {
            return run_inline(items, &job);
        }
        return run_shards_rayon(items, job);
    }
    run_shards_rayon(items, job)
}

/// Runs every item in order on the calling thread; a panic becomes the usual shard error (CWE-248).
fn run_inline<T, F>(items: Vec<T>, job: &F) -> Result<()>
where
    F: Fn(T) -> Result<()>,
{
    for item in items {
        // SECURITY: a panicking item becomes an error instead of unwinding through the caller (CWE-248).
        catch_unwind(AssertUnwindSafe(|| job(item)))
            .unwrap_or_else(|_| Err(RuntimeError::Format("matvec shard thread panicked".into())))?;
    }
    Ok(())
}

/// The NNS-10 path: the rayon pool, or scoped threads when the pool is off.
fn run_shards_rayon<T, F>(items: Vec<T>, job: F) -> Result<()>
where
    T: Send,
    F: Fn(T) -> Result<()> + Sync,
{
    let panic_err = || RuntimeError::Format("matvec shard thread panicked".into());
    let mut results: Vec<Result<()>> = Vec::with_capacity(items.len());
    match pool().filter(|_| pool_enabled()) {
        Some(p) => {
            let slots: Vec<std::sync::Mutex<Option<Result<()>>>> = (0..items.len())
                .map(|_| std::sync::Mutex::new(None))
                .collect();
            let job = &job;
            p.scope(|s| {
                for (item, slot) in items.into_iter().zip(slots.iter()) {
                    s.spawn(move |_| {
                        // SECURITY: a panic stays inside this shard and becomes an error (CWE-248).
                        let r = catch_unwind(AssertUnwindSafe(|| job(item)))
                            .unwrap_or_else(|_| Err(panic_err()));
                        if let Ok(mut g) = slot.lock() {
                            *g = Some(r);
                        }
                    });
                }
            });
            for slot in slots {
                results.push(
                    slot.into_inner()
                        .ok()
                        .flatten()
                        .unwrap_or_else(|| Err(panic_err())),
                );
            }
        }
        None => {
            let job = &job;
            std::thread::scope(|scope| {
                let handles: Vec<_> = items
                    .into_iter()
                    .map(|item| scope.spawn(move || job(item)))
                    .collect();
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
        let r = run_shards(vec![0, 1, 2, 3], |i| {
            if i == 2 {
                Err(RuntimeError::Format("bad".into()))
            } else {
                Ok(())
            }
        });
        assert!(r.is_err());
        let r = run_shards(vec![0, 1], |i| {
            if i == 1 {
                panic!("shard panic in test");
            }
            Ok(())
        });
        assert!(matches!(r, Err(RuntimeError::Format(m)) if m.contains("panicked")));
    }

    #[test]
    fn prefer_inline_runs_every_item_once_even_while_the_pool_is_busy() {
        // A busy spin pool (held by another thread's long job) must make the small job run inline, not lose items.
        let hold = std::thread::spawn(|| {
            run_shards(vec![0u32; 4], |_| {
                std::thread::sleep(std::time::Duration::from_millis(50));
                Ok(())
            })
        });
        for _ in 0..20 {
            let mut out = vec![0u32; 32];
            let items: Vec<(usize, &mut [u32])> = out.chunks_mut(4).enumerate().collect();
            run_shards_prefer_inline(items, |(i, chunk)| {
                for v in chunk.iter_mut() {
                    *v += i as u32 + 1;
                }
                Ok(())
            })
            .unwrap();
            for (i, c) in out.chunks(4).enumerate() {
                assert!(c.iter().all(|&v| v == i as u32 + 1), "{c:?}");
            }
        }
        hold.join().unwrap().unwrap();
        let r = run_shards_prefer_inline(vec![0, 1], |i| {
            if i == 1 {
                panic!("inline shard panic in test");
            }
            Ok(())
        });
        assert!(matches!(r, Err(RuntimeError::Format(m)) if m.contains("panicked")));
    }
}
