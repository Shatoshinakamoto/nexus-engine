// =============================================================================
// File: crates/nexus-runtime/tests/bml13_pool_under_serial_guard.rs
// Purpose: BML-13 regression tests: threads that each work on one expert of a mixture-of-experts model must not end
//          up behind each other in the matvec pool. From 2026-12-06 (LAT-5) to 2026-12-26 they did: a matvec with a
//          single shard went to the rayon pool, that pool was built by the first expert thread, which asks for one
//          thread only (`SerialMatvecGuard`), and so ONE worker did the expert work of every core. Reading a prompt
//          of 289 tokens on DeepSeek-V2-Lite took 53 s in blocks instead of 30 s.
// Inputs/Outputs: in-process closures only; no model, no file, no network.
// Trust boundaries: none crossed.
// Security controls:
//   - CWE-400: the pool must have exactly the configured, bounded number of workers, whoever starts it.
//   - CWE-835: every wait in this file has a time limit, so a fault fails the test instead of hanging it.
// Dependencies: `rayon` (already a dependency of the crate) to ask the pool for its size.
// Why its own file: a pool is built once per process and keeps its size, so the test must be the first user of the
//          pools in its process. Cargo runs every integration test file as its own process.
// =============================================================================

use nexus_runtime::matvec_pool::{install_for_lab, run_shards};
use nexus_runtime::{matvec_threads, RuntimeError, SerialMatvecGuard};
use std::sync::{Condvar, Mutex, Once};
use std::time::Duration;

/// Threads the pools of this process are configured for: fixed, so the tests mean the same on every machine.
const THREADS: usize = 4;

/// Sets the thread count before anything reads it (it is read once per process) and starts the parked pool from an
/// expert thread. Cargo runs the tests of a file in any order, so every test calls this first: without it the pool
/// could be started by an ordinary thread, which hides the fault.
fn setup() {
    static ENV: Once = Once::new();
    ENV.call_once(|| {
        std::env::set_var("NEXUS_MATVEC_THREADS", THREADS.to_string());
        std::thread::spawn(|| {
            let _serial = SerialMatvecGuard::enter();
            // The guard itself works: this thread splits nothing.
            assert_eq!(matvec_threads(), 1);
            install_for_lab(|| ());
        })
        .join()
        .unwrap();
    });
}

/// Two expert threads run one single-shard job each, and each job only ends once the other one has started. That is
/// possible only when a job does not wait for the job of another thread.
#[test]
fn single_shard_jobs_of_two_expert_threads_run_at_the_same_time() {
    setup();
    let started = Mutex::new(0usize);
    let changed = Condvar::new();
    let job = |(): ()| {
        let mut n = started
            .lock()
            .map_err(|_| RuntimeError::Format("lock".into()))?;
        *n += 1;
        changed.notify_all();
        // SECURITY: bounded wait (CWE-835): with the fault the second job never starts while this one waits.
        let (n, _) = changed
            .wait_timeout_while(n, Duration::from_secs(10), |n| *n < 2)
            .map_err(|_| RuntimeError::Format("lock".into()))?;
        if *n < 2 {
            return Err(RuntimeError::Format(
                "the job of the other thread is waiting behind this one".into(),
            ));
        }
        Ok(())
    };
    let results: Vec<_> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..2)
            .map(|_| {
                s.spawn(|| {
                    // As in the expert loop: matvecs on this thread are not split.
                    let _serial = SerialMatvecGuard::enter();
                    run_shards(vec![()], job)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    for r in results {
        r.unwrap();
    }
}

/// A single shard runs on the thread that asked for it: no hand-over, no wake-up, no queue.
#[test]
fn a_single_shard_stays_on_the_calling_thread() {
    setup();
    let me = std::thread::current().id();
    run_shards(vec![()], |()| {
        if std::thread::current().id() == me {
            Ok(())
        } else {
            Err(RuntimeError::Format("ran on another thread".into()))
        }
    })
    .unwrap();
}

/// The parked pool is built once, by whoever needs it first. An expert thread must not make it a pool of one.
#[test]
fn a_pool_started_by_an_expert_thread_has_every_worker() {
    setup();
    assert_eq!(install_for_lab(rayon::current_num_threads), THREADS);
    // Outside the guard the count is the configured one again.
    assert_eq!(matvec_threads(), THREADS);
}
