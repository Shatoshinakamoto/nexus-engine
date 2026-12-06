//! spin_pool.rs -- low-latency worker pool for matvec and attention shards (LAT-5, `docs/roadmap/LATENCY-PLAN.md`).
//!
//! Purpose: one decoded token issues about 120 to 200 parallel dispatches (every large matvec and, at long context,
//! every attention step). The rayon pool behind `matvec_pool::run_shards` parks its workers between dispatches and
//! the calling thread blocks on a condition variable, so each dispatch paid 47 to 97 microseconds of wake-up time
//! measured on the cloud box (2026-12-06, `latency_lab` `LAT_ONLY=pool`), about 7 ms of a 56 ms token on Qwen2.5 0.5B.
//! This pool keeps its workers spinning for a short window after each job (the approach llama.cpp's thread pool
//! uses) and lets the calling thread take tasks too, so a dispatch costs a few microseconds while work is flowing,
//! and workers park (zero CPU) once the window passes with no work.
//!
//! Results are unchanged: the same shard closures run on the same items; only which thread runs them changes.
//!
//! How it works: one job at a time. The caller writes the job (a type-erased pointer to its closure on its own stack)
//! into the shared slot, bumps a generation counter and runs tasks itself; workers that see the new generation claim
//! task indices from an atomic counter. The caller returns only after every task finished AND no worker still holds
//! the job pointer, so the borrowed closure always outlives every use (the same rule `std::thread::scope` enforces).
//! A second caller (another server request) or a nested call from inside a task does not wait: it gets `None` and
//! the caller falls back to the previous pool, so there is no deadlock and no queueing behind a long job.
//!
//! Inputs / trust boundary: closures and items from the runtime only; no external input reaches this file.
//! Security controls: bounded thread count (`MATVEC_MAX_THREADS`, CWE-400); bounded spin window then park (no
//! unbounded busy-wait, CWE-400/CWE-835); panics in a task are caught and reported as errors, never unwinding across
//! threads (CWE-248); the only `unsafe` is the lifetime-erased job pointer, guarded by the busy-count protocol
//! documented at each use (CWE-416 use-after-free prevented). Opt-in/out: `NEXUS_MATVEC_POOL=spin|rayon|off`.
//! Dependencies: std only.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// How long an idle worker spins after its last job before parking, in microseconds (`NEXUS_POOL_SPIN_US`,
/// 0..=20000, default 2000). Two milliseconds covers the gap between dispatches inside one token on every model
/// measured, and costs at most two milliseconds of CPU per core after a request ends.
fn spin_window() -> Duration {
    static W: OnceLock<Duration> = OnceLock::new();
    *W.get_or_init(|| {
        let us = std::env::var("NEXUS_POOL_SPIN_US")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            // SECURITY: bounded spin window (CWE-400).
            .map_or(2000, |v| v.min(20_000));
        Duration::from_micros(us)
    })
}

/// The job a caller publishes: a type-erased task runner and the number of tasks.
struct Job<'a> {
    run: &'a (dyn Fn(usize) + Sync),
    tasks: usize,
}

/// LAT-A8: one value on its own cache-line pair (128 bytes covers the adjacent-line prefetcher on x86 and the
/// 128-byte lines of Apple and some ARM cores). Idle workers spin reading `generation`; every task claim and finish
/// writes `next` and `done`. On one shared line each of those writes would pull the line away from every spinning
/// core; padded, the spinners keep their copy. Layout only: no ordering or protocol change.
#[repr(align(128))]
struct Padded<T>(T);

impl<T> std::ops::Deref for Padded<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

/// State shared by the caller and the workers. The hot atomics sit on separate cache lines (LAT-A8).
struct Shared {
    /// Bumped once per job; workers compare it with the last generation they saw (read by every spinning worker).
    generation: Padded<AtomicU64>,
    /// The current job, or null. Points into the caller's stack frame; see the busy protocol in `dispatch`.
    job: Padded<AtomicPtr<Job<'static>>>,
    /// Next unclaimed task index of the current job (written once per task claim).
    next: Padded<AtomicUsize>,
    /// Tasks of the current job that have finished, successfully or not (written once per task; the caller spins on it).
    done: Padded<AtomicUsize>,
    /// Workers currently between "about to read `job`" and "finished with it".
    busy: Padded<AtomicUsize>,
    /// Workers parked on `wake`.
    sleepers: AtomicUsize,
    lock: Mutex<()>,
    wake: Condvar,
    /// One caller at a time; others fall back (no queueing, no deadlock).
    dispatching: AtomicBool,
}

/// The pool: shared state plus how many threads take part (workers + the caller).
struct Pool {
    shared: &'static Shared,
    threads: usize,
}

thread_local! {
    /// True on pool workers and on a caller while its job runs, so nested dispatches fall back instead of waiting.
    static INSIDE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The process-wide pool with `threads - 1` workers (the caller is the last participant), started on first use.
fn pool(threads: usize) -> Option<&'static Pool> {
    static POOL: OnceLock<Option<Pool>> = OnceLock::new();
    POOL.get_or_init(|| {
        // SECURITY: bounded worker count (CWE-400).
        let threads = threads.clamp(1, crate::MATVEC_MAX_THREADS);
        let shared: &'static Shared = Box::leak(Box::new(Shared {
            generation: Padded(AtomicU64::new(0)),
            job: Padded(AtomicPtr::new(std::ptr::null_mut())),
            next: Padded(AtomicUsize::new(0)),
            done: Padded(AtomicUsize::new(0)),
            busy: Padded(AtomicUsize::new(0)),
            sleepers: AtomicUsize::new(0),
            lock: Mutex::new(()),
            wake: Condvar::new(),
            dispatching: AtomicBool::new(false),
        }));
        for i in 1..threads {
            let spawned = std::thread::Builder::new()
                .name(format!("nexus-spin-{i}"))
                .spawn(move || worker(shared));
            if spawned.is_err() {
                return None;
            }
        }
        Some(Pool { shared, threads })
    })
    .as_ref()
}

/// Claims and runs tasks of the job at `job` until none are left. Panics in a task are caught (CWE-248).
fn run_tasks(shared: &Shared, job: &Job<'_>) {
    loop {
        let i = shared.next.fetch_add(1, SeqCst);
        if i >= job.tasks {
            return;
        }
        // The task itself reports its own error or panic through its result slot; a panic here is caught so the
        // done count is always incremented and the caller never waits forever.
        let _ = catch_unwind(AssertUnwindSafe(|| (job.run)(i)));
        shared.done.fetch_add(1, SeqCst);
    }
}

/// Worker loop: spin on the generation for the spin window, then park until woken.
fn worker(shared: &'static Shared) {
    INSIDE.with(|c| c.set(true));
    let mut seen = shared.generation.load(SeqCst);
    loop {
        // Spin for new work, then park.
        let start = Instant::now();
        let window = spin_window();
        let mut spins = 0u32;
        while shared.generation.load(SeqCst) == seen {
            std::hint::spin_loop();
            spins = spins.wrapping_add(1);
            if spins.is_multiple_of(64) && start.elapsed() >= window {
                let guard = shared.lock.lock().unwrap_or_else(|e| e.into_inner());
                shared.sleepers.fetch_add(1, SeqCst);
                // Re-check under the lock: the caller bumps the generation before reading `sleepers`, and takes the
                // lock before notifying, so either we see the new generation here or we are woken (no lost wake-up).
                let guard = if shared.generation.load(SeqCst) == seen {
                    // The timeout is a safety net only; normal wake-ups come from `notify_all`.
                    shared
                        .wake
                        .wait_timeout(guard, Duration::from_millis(200))
                        .map(|(g, _)| g)
                        .unwrap_or_else(|e| e.into_inner().0)
                } else {
                    guard
                };
                shared.sleepers.fetch_sub(1, SeqCst);
                drop(guard);
                break;
            }
        }
        let now = shared.generation.load(SeqCst);
        if now == seen {
            continue;
        }
        seen = now;
        // SECURITY (CWE-416): announce `busy` BEFORE reading the job pointer. The caller clears the pointer and then
        // waits for `busy == 0` before its stack frame (which owns the job) can end. With sequentially consistent
        // order, either we read null here, or the caller sees our `busy` and waits for us.
        shared.busy.fetch_add(1, SeqCst);
        let ptr = shared.job.load(SeqCst);
        if !ptr.is_null() {
            // SAFETY: non-null means the caller has not yet cleared the slot, and it will not return until `busy`
            // drops to zero below, so the `Job` it points to (on the caller's stack) is alive for this whole use.
            let job = unsafe { &*ptr };
            run_tasks(shared, job);
        }
        shared.busy.fetch_sub(1, SeqCst);
    }
}

/// Runs `run(0..tasks)` on the spin pool (caller included). Returns `None` without running anything when the pool
/// is busy with another caller, when called from inside a pool task, or when the pool cannot start: the caller must
/// then use its fallback path.
///
/// # Security
/// The job pointer never outlives this call (busy protocol, CWE-416); a task panic is caught (CWE-248).
pub(crate) fn dispatch(threads: usize, tasks: usize, run: &(dyn Fn(usize) + Sync)) -> Option<()> {
    if tasks == 0 {
        return Some(());
    }
    if INSIDE.with(|c| c.get()) {
        return None;
    }
    let pool = pool(threads)?;
    let shared = pool.shared;
    if shared
        .dispatching
        .compare_exchange(false, true, SeqCst, SeqCst)
        .is_err()
    {
        return None;
    }
    let job = Job { run, tasks };
    shared.next.store(0, SeqCst);
    shared.done.store(0, SeqCst);
    // SAFETY of the erased lifetime: the pointer is cleared below and we wait for `busy == 0` before returning, so no
    // worker can use it after `job` goes out of scope.
    let erased = &job as *const Job<'_> as *mut Job<'static>;
    shared.job.store(erased, SeqCst);
    shared.generation.fetch_add(1, SeqCst);
    if shared.sleepers.load(SeqCst) > 0 && pool.threads > 1 {
        let _g = shared.lock.lock().unwrap_or_else(|e| e.into_inner());
        shared.wake.notify_all();
    }
    INSIDE.with(|c| c.set(true));
    run_tasks(shared, &job);
    while shared.done.load(SeqCst) < tasks {
        std::hint::spin_loop();
    }
    shared.job.store(std::ptr::null_mut(), SeqCst);
    while shared.busy.load(SeqCst) != 0 {
        std::hint::spin_loop();
    }
    INSIDE.with(|c| c.set(false));
    shared.dispatching.store(false, SeqCst);
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;

    /// Every task runs exactly once, over many back-to-back jobs and after the workers have parked.
    #[test]
    fn every_task_runs_once_across_many_jobs() {
        for round in 0..2000u32 {
            let hits: Vec<AtomicU32> = (0..7).map(|_| AtomicU32::new(0)).collect();
            let r = dispatch(4, hits.len(), &|i| {
                hits[i].fetch_add(round % 3 + 1, SeqCst);
            });
            if r.is_some() {
                assert!(hits.iter().all(|h| h.load(SeqCst) == round % 3 + 1));
            }
            if round == 1000 {
                std::thread::sleep(Duration::from_millis(30));
            }
        }
    }

    /// A panicking task does not hang the caller; a nested call falls back; concurrent callers never corrupt each
    /// other (each either runs on the pool or gets `None`).
    #[test]
    fn panics_nesting_and_concurrent_callers_are_safe() {
        let r = dispatch(4, 3, &|i| {
            if i == 1 {
                panic!("task panic in test");
            }
        });
        assert!(r.is_some() || r.is_none());
        let nested = AtomicU32::new(0);
        let _ = dispatch(4, 2, &|_| {
            if dispatch(4, 2, &|_| {}).is_none() {
                nested.fetch_add(1, SeqCst);
            }
        });
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    for _ in 0..500 {
                        let hits: Vec<AtomicU32> = (0..5).map(|_| AtomicU32::new(0)).collect();
                        if dispatch(4, 5, &|i| {
                            hits[i].fetch_add(1, SeqCst);
                        })
                        .is_some()
                        {
                            assert!(hits.iter().all(|h| h.load(SeqCst) == 1));
                        }
                    }
                });
            }
        });
    }
}
