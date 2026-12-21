//! spin_pool_epoch.rs -- BSL-5 (Basalt plan): spin pool with epoch-tagged task claims and spin-then-yield waits.
//!
//! Security references in this file: CWE-400, CWE-835, CWE-190, CWE-248, CWE-416 (cited in the comments below).
//!
//! Purpose: the LAT-5 spin pool (`spin_pool.rs`) ends a job only when every task is done AND no worker still holds
//! the job pointer (`busy == 0`). A worker the OS descheduled between announcing itself and reading the job therefore
//! holds up the whole token. This pool follows the claim protocol of Basalt's CPU expert pool instead: the job's head
//! is one 64-bit word `epoch | tasks | next index`, a claim is a compare-and-swap that only succeeds for the epoch the
//! worker read, and a worker dereferences the job only after a successful claim. A claim that succeeds belongs to the
//! current job, whose caller cannot return until that task's `done` has landed, so the job ends with its last task,
//! never with its slowest worker. Waits pause for [`YIELD_AFTER`] and then yield the core on every check
//! (Basalt `spin_wait.hpp`), so a thread being woken onto a spinner's core does not wait for the scheduler's tick.
//!
//! Results are unchanged: the same closures run on the same task indices; only which thread runs them changes.
//!
//! Setting: opt-in, `NEXUS_MATVEC_POOL=epoch` (default stays `spin`). `NEXUS_POOL_SPIN_US` (shared with LAT-5) sets
//! how long idle workers wait before parking. Plan row BSL-5 in `docs/roadmap/BASALT-OPTIMIZATIONS-PLAN.md`.
//!
//! Attribution: claim protocol and spin-then-yield wait follow Basalt's `include/basalt/kernels/cpu/pool.hpp` and
//! `include/basalt/core/spin_wait.hpp` (commit 2b9ba7f, https://github.com/jesdga95/basalt, MIT, Copyright (c) 2026
//! Jesús Gulfo); reimplemented in Rust, no code copied. See `CREDITS.md`, `NOTICE`.
//!
//! Inputs / trust boundary: closures and task counts from the runtime only.
//! Security controls: bounded thread count (`MATVEC_MAX_THREADS`, CWE-400); bounded spin and yield window then park
//! (CWE-400/CWE-835); task count bounded to 16 bits (larger jobs return `None` and use the fallback, CWE-190); task
//! panics are caught and always counted as done (CWE-248); the only `unsafe` is dereferencing the type-erased job
//! pointer, and only after a successful claim of the epoch that published it (CWE-416, argument at the use).
//! Dependencies: std only.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Pure spinning before a wait starts yielding its core.
pub const YIELD_AFTER: Duration = Duration::from_micros(50);
/// Largest task count one job may have (16-bit fields of the head word).
pub const MAX_TASKS: usize = 0xFFFF;

/// How long an idle worker waits (spin, then yield) before parking; the LAT-5 setting `NEXUS_POOL_SPIN_US`.
fn idle_window() -> Duration {
    static W: OnceLock<Duration> = OnceLock::new();
    *W.get_or_init(|| {
        let us = std::env::var("NEXUS_POOL_SPIN_US")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            // SECURITY: bounded wait window (CWE-400).
            .map_or(2000, |v| v.min(20_000));
        Duration::from_micros(us)
    })
}

/// One wait step: a pause during the first [`YIELD_AFTER`], then a yield of the core on every check.
#[inline]
fn wait_step(start: Instant, checks: &mut u32, yielding: &mut bool) {
    *checks = checks.wrapping_add(1);
    if *yielding {
        std::thread::yield_now();
        return;
    }
    std::hint::spin_loop();
    if checks.is_multiple_of(64) && start.elapsed() >= YIELD_AFTER {
        *yielding = true;
    }
}

/// head word: epoch (upper 32 bits) | tasks (16 bits) | next index (16 bits).
#[inline]
fn pack(epoch: u32, tasks: usize, next: usize) -> u64 {
    (epoch as u64) << 32 | (tasks as u64) << 16 | next as u64
}
#[inline]
fn unpack(h: u64) -> (u32, usize, usize) {
    (
        (h >> 32) as u32,
        ((h >> 16) & 0xFFFF) as usize,
        (h & 0xFFFF) as usize,
    )
}

struct Job<'a> {
    run: &'a (dyn Fn(usize) + Sync),
}

#[repr(align(128))]
struct Padded<T>(T);
impl<T> std::ops::Deref for Padded<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

struct Shared {
    /// Claim word of the current job (see [`pack`]).
    head: Padded<AtomicU64>,
    /// The current job; written before its head word is published.
    job: Padded<AtomicPtr<Job<'static>>>,
    /// Tasks of the current job that finished (reset before the next job is published).
    done: Padded<AtomicUsize>,
    /// Bumped once per job to wake waiting workers.
    generation: Padded<AtomicU64>,
    sleepers: AtomicUsize,
    lock: Mutex<()>,
    wake: Condvar,
    dispatching: AtomicBool,
}

struct Pool {
    shared: &'static Shared,
    threads: usize,
}

thread_local! {
    static INSIDE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn pool(threads: usize) -> Option<&'static Pool> {
    static POOL: OnceLock<Option<Pool>> = OnceLock::new();
    POOL.get_or_init(|| {
        // SECURITY: bounded worker count (CWE-400).
        let threads = threads.clamp(1, crate::MATVEC_MAX_THREADS);
        let shared: &'static Shared = Box::leak(Box::new(Shared {
            head: Padded(AtomicU64::new(0)),
            job: Padded(AtomicPtr::new(std::ptr::null_mut())),
            done: Padded(AtomicUsize::new(0)),
            generation: Padded(AtomicU64::new(0)),
            sleepers: AtomicUsize::new(0),
            lock: Mutex::new(()),
            wake: Condvar::new(),
            dispatching: AtomicBool::new(false),
        }));
        for i in 1..threads {
            let spawned = std::thread::Builder::new()
                .name(format!("nexus-epoch-{i}"))
                .spawn(move || {
                    // BSL-6: one worker per physical core when NEXUS_POOL_AFFINITY=physical (no-op otherwise).
                    crate::pool_affinity::pin_worker(i);
                    worker(shared)
                });
            if spawned.is_err() {
                return None;
            }
        }
        Some(Pool { shared, threads })
    })
    .as_ref()
}

/// Claims and runs tasks until the head word says the job (of whatever epoch is current) has none left.
fn claim_and_run(shared: &Shared) {
    loop {
        let h = shared.head.load(SeqCst);
        let (_, tasks, next) = unpack(h);
        if next >= tasks {
            return;
        }
        // Read the pointer BEFORE the claim; it is used only if the claim below succeeds.
        let ptr = shared.job.load(SeqCst);
        if shared
            .head
            .compare_exchange(h, h + 1, SeqCst, SeqCst)
            .is_err()
        {
            continue;
        }
        // SAFETY (CWE-416): the CAS succeeded on `h`, so the head word did not change between our load of `h` and the
        // claim: no later job was published in between (publishing replaces the epoch), and the job of `h` still had
        // task `next` unclaimed, so its caller is still waiting for `done` to reach `tasks` and its stack frame (which
        // owns the `Job`) is alive. The pointer was written before that job's head word was published and is not
        // rewritten until the caller returns, so `ptr` is that job's pointer. It is non-null while tasks remain.
        if !ptr.is_null() {
            let job = unsafe { &*ptr };
            let _ = catch_unwind(AssertUnwindSafe(|| (job.run)(next)));
        }
        shared.done.fetch_add(1, SeqCst);
    }
}

fn worker(shared: &'static Shared) {
    INSIDE.with(|c| c.set(true));
    let mut seen = shared.generation.load(SeqCst);
    loop {
        let start = Instant::now();
        let window = idle_window();
        let (mut checks, mut yielding) = (0u32, false);
        while shared.generation.load(SeqCst) == seen {
            wait_step(start, &mut checks, &mut yielding);
            if checks.is_multiple_of(64) && start.elapsed() >= window {
                let guard = shared.lock.lock().unwrap_or_else(|e| e.into_inner());
                shared.sleepers.fetch_add(1, SeqCst);
                // Re-check under the lock (the caller bumps `generation` before reading `sleepers`): no lost wake-up.
                let guard = if shared.generation.load(SeqCst) == seen {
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
        claim_and_run(shared);
    }
}

/// Runs `run(0..tasks)` on the epoch pool (caller included). `None` without running anything when the pool is busy
/// with another caller, when called from inside a task, when `tasks > MAX_TASKS`, or when the pool cannot start.
///
/// # Security
/// The job pointer is dereferenced only under a successful claim of its own epoch (CWE-416); panics are caught.
pub(crate) fn dispatch(threads: usize, tasks: usize, run: &(dyn Fn(usize) + Sync)) -> Option<()> {
    if tasks == 0 {
        return Some(());
    }
    // SECURITY: the head word holds 16-bit counts (CWE-190); larger jobs use the caller's fallback.
    if tasks > MAX_TASKS || INSIDE.with(|c| c.get()) {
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
    let job = Job { run };
    // Order matters: `done` reset and the pointer written BEFORE the head word publishes the new epoch.
    shared.done.store(0, SeqCst);
    let erased = &job as *const Job<'_> as *mut Job<'static>;
    shared.job.store(erased, SeqCst);
    let (epoch, _, _) = unpack(shared.head.load(SeqCst));
    shared
        .head
        .store(pack(epoch.wrapping_add(1), tasks, 0), SeqCst);
    shared.generation.fetch_add(1, SeqCst);
    if shared.sleepers.load(SeqCst) > 0 && pool.threads > 1 {
        let _g = shared.lock.lock().unwrap_or_else(|e| e.into_inner());
        shared.wake.notify_all();
    }
    INSIDE.with(|c| c.set(true));
    claim_and_run(shared);
    let start = Instant::now();
    let (mut checks, mut yielding) = (0u32, false);
    while shared.done.load(SeqCst) < tasks {
        wait_step(start, &mut checks, &mut yielding);
    }
    // Every task is done: no claim of this epoch can succeed any more (next == tasks), so no worker will use the
    // pointer again. Clearing it is hygiene only; a late worker that loaded it fails its claim and never reads it.
    shared.job.store(std::ptr::null_mut(), SeqCst);
    INSIDE.with(|c| c.set(false));
    shared.dispatching.store(false, SeqCst);
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;

    #[test]
    fn pack_round_trips() {
        let h = pack(7, 300, 299);
        assert_eq!(unpack(h), (7, 300, 299));
        assert_eq!(unpack(h + 1), (7, 300, 300));
        assert_eq!(
            unpack(pack(u32::MAX, MAX_TASKS, 0)),
            (u32::MAX, MAX_TASKS, 0)
        );
    }

    #[test]
    fn every_task_runs_once_across_many_jobs() {
        for round in 0..3000u32 {
            let hits: Vec<AtomicU32> = (0..(round as usize % 9 + 2))
                .map(|_| AtomicU32::new(0))
                .collect();
            let r = dispatch(4, hits.len(), &|i| {
                hits[i].fetch_add(round % 3 + 1, SeqCst);
            });
            if r.is_some() {
                assert!(
                    hits.iter().all(|h| h.load(SeqCst) == round % 3 + 1),
                    "round {round}"
                );
            }
            if round == 1500 {
                std::thread::sleep(Duration::from_millis(30));
            }
        }
    }

    /// The pool is process-wide and other tests in this module use it at the same time; a busy pool answers `None`
    /// (the caller then runs inline), which is correct behaviour, so these checks retry until they get the pool.
    fn until_pool<R>(mut f: impl FnMut() -> Option<R>) -> R {
        for _ in 0..2000 {
            if let Some(r) = f() {
                return r;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("pool stayed busy for 2 s");
    }

    #[test]
    fn panics_nesting_oversize_and_concurrent_callers_are_safe() {
        until_pool(|| {
            dispatch(4, 3, &|i| {
                if i == 1 {
                    panic!("task panic in test");
                }
            })
        });
        let nested = AtomicU32::new(0);
        until_pool(|| {
            nested.store(0, SeqCst);
            dispatch(4, 2, &|_| {
                if dispatch(4, 2, &|_| {}).is_none() {
                    nested.fetch_add(1, SeqCst);
                }
            })
        });
        assert_eq!(nested.load(SeqCst), 2);
        assert!(dispatch(4, MAX_TASKS + 1, &|_| {}).is_none());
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
