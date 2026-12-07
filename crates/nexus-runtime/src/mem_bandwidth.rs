// =============================================================================
// mem_bandwidth.rs — measured memory read bandwidth for HardwareProfile (RTM-1)
// =============================================================================
//
// Purpose: CPU decode of a dense transformer is memory-bandwidth bound, so the
//          fit/tune planners need the host's real read bandwidth instead of the
//          formula guess in `HardwareProfile::evaluate_device_tune`. This module
//          runs one short read sweep (1, 2, 4, ... threads), records the peak and
//          the thread "knee" (fewest threads reaching 90 % of the peak), and caches
//          the result once per process. Prototype: `nexus-fit` (RTM-1, 2026-12-05).
//
// Inputs:  only the environment variable NEXUS_BANDWIDTH_PROBE (1/0) and, through
//          `measure`, a buffer size and thread cap chosen by the caller.
// Outputs: `MemBandwidth` (serializable, added to `HardwareProfile.mem_bandwidth`).
//
// Opt-in: the probe costs ~0.5-2 s and allocates up to 256 MiB, so it never runs
//         inside `HardwareProfile::probe()` unless NEXUS_BANDWIDTH_PROBE=1, or the
//         caller asks with `HardwareProfile::with_measured_bandwidth()`.
//         Removal: delete this file, its `pub mod` line in lib.rs and the
//         `mem_bandwidth` field in hardware.rs.
//
// Security controls:
//   - CWE-400 / CWE-770: buffer clamped to 16..=256 MiB, threads to 1..=64, passes
//     to 1..=9; the buffer is freed before return.
//   - CWE-362: scoped threads read disjoint chunks and return their own sums; no
//     shared mutable state, all threads joined before return.
//   - CWE-755: a failed thread counts as 0 and never panics the caller.
//   - NIST SI-10: the env switch is an allow-list ("1"/"true"/"on" only).
//
// Dependencies: std, serde (already used by HardwareProfile). No new crates.
// =============================================================================

use serde::{Deserialize, Serialize};
use std::sync::OnceLock;
use std::time::Instant;

/// Smallest and largest probe buffer in MiB (larger than any L3 so reads hit DRAM).
const MIN_MIB: usize = 16;
const MAX_MIB: usize = 256;
/// Upper bound on probe threads.
const MAX_THREADS: usize = 64;

/// Result of one bandwidth sweep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemBandwidth {
    /// Best sustained read bandwidth across the sweep, MB/s (10^6 bytes per second).
    pub peak_mb_s: u64,
    /// Fewest threads reaching 90 % of `peak_mb_s` (more threads add heat, not speed).
    pub knee_threads: usize,
    /// `(threads, MB/s)` for every sweep point, in thread order.
    pub by_threads: Vec<(usize, u64)>,
    /// Buffer size used, MiB.
    pub buffer_mib: usize,
}

/// Whether NEXUS_BANDWIDTH_PROBE asks `HardwareProfile::probe()` to measure bandwidth.
pub fn env_enabled() -> bool {
    // SECURITY: allow-list parse; any other value keeps the probe off (NIST SI-10).
    matches!(
        std::env::var("NEXUS_BANDWIDTH_PROBE")
            .ok()
            .as_deref()
            .map(str::trim),
        Some("1") | Some("true") | Some("on")
    )
}

/// Process-wide cached sweep (64 MiB, threads up to the logical CPU count).
/// The first caller pays the probe; later callers get the same value.
pub fn cached() -> &'static MemBandwidth {
    static CELL: OnceLock<MemBandwidth> = OnceLock::new();
    CELL.get_or_init(|| {
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        measure(64, cpus)
    })
}

/// Thread counts for the sweep: 1, 2, 4, ... and finally `max` itself.
fn sweep_counts(max: usize) -> Vec<usize> {
    let max = max.clamp(1, MAX_THREADS);
    let mut v = Vec::new();
    let mut n = 1;
    while n < max {
        v.push(n);
        n *= 2;
    }
    v.push(max);
    v
}

/// Fewest threads whose bandwidth reaches 90 % of the peak (the "knee").
///
/// `points` must be in ascending thread order. Returns 1 for an empty sweep.
pub fn knee(points: &[(usize, u64)]) -> usize {
    let peak = points.iter().map(|p| p.1).max().unwrap_or(0);
    points
        .iter()
        // Integer form of b >= 0.9 * peak, no float rounding.
        .find(|(_, b)| b.saturating_mul(10) >= peak.saturating_mul(9))
        .map(|p| p.0)
        .unwrap_or(1)
}

/// Best-of-`reps` read bandwidth in bytes/s over `buf` with `threads` threads.
fn read_bandwidth(buf: &[u64], threads: usize, reps: usize) -> f64 {
    let chunk = buf.len().div_ceil(threads.max(1)).max(1);
    let mut best = 0.0f64;
    for _ in 0..reps {
        let t0 = Instant::now();
        let total: u64 = std::thread::scope(|s| {
            let hs: Vec<_> = buf
                .chunks(chunk)
                .map(|c| s.spawn(move || c.iter().fold(0u64, |a, x| a.wrapping_add(*x))))
                .collect();
            // SECURITY: a panicked reader counts as 0 instead of propagating (CWE-755).
            hs.into_iter()
                .map(|h| h.join().unwrap_or(0))
                .fold(0u64, u64::wrapping_add)
        });
        let dt = t0.elapsed().as_secs_f64();
        // Keep the sum observable so the optimizer cannot delete the reads.
        std::hint::black_box(total);
        if dt > 0.0 {
            best = best.max((buf.len() * 8) as f64 / dt);
        }
    }
    best
}

/// Runs one sweep over a `mib` MiB buffer with up to `max_threads` threads.
///
/// # Parameters
/// - `mib`: buffer size, clamped to 16..=256.
/// - `max_threads`: largest thread count tried, clamped to 1..=64.
///
/// # Security
/// Bounded allocation and thread count (CWE-400 / CWE-770); see module header.
pub fn measure(mib: usize, max_threads: usize) -> MemBandwidth {
    let mib = mib.clamp(MIN_MIB, MAX_MIB);
    let words = mib * 1024 * 1024 / 8;
    // Non-constant fill so pages are really committed (not shared zero pages).
    let buf: Vec<u64> = (0..words as u64)
        .map(|i| i.wrapping_mul(0x9E37_79B9_7F4A_7C15))
        .collect();
    let mut by_threads = Vec::new();
    for n in sweep_counts(max_threads) {
        let bps = read_bandwidth(&buf, n, 5);
        by_threads.push((n, (bps / 1e6).round() as u64));
    }
    drop(buf);
    let peak_mb_s = by_threads.iter().map(|p| p.1).max().unwrap_or(0);
    MemBandwidth {
        peak_mb_s,
        knee_threads: knee(&by_threads),
        by_threads,
        buffer_mib: mib,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knee_rule_picks_fewest_threads_at_90_percent() {
        assert_eq!(
            knee(&[(1, 10_000), (2, 18_000), (4, 30_000), (8, 31_000)]),
            4
        );
        assert_eq!(knee(&[(1, 9_000), (2, 9_500)]), 1);
        // Exactly 90 % counts as reaching the knee.
        assert_eq!(knee(&[(1, 8_000), (2, 9_000), (4, 10_000)]), 2);
        assert_eq!(knee(&[]), 1);
        assert_eq!(knee(&[(3, 0)]), 3);
    }

    #[test]
    fn sweep_counts_are_bounded_and_end_at_max() {
        assert_eq!(sweep_counts(1), vec![1]);
        assert_eq!(sweep_counts(4), vec![1, 2, 4]);
        assert_eq!(sweep_counts(12), vec![1, 2, 4, 8, 12]);
        assert_eq!(*sweep_counts(10_000).last().unwrap(), MAX_THREADS);
        assert_eq!(sweep_counts(0), vec![1]);
    }

    #[test]
    fn measure_is_bounded_and_positive() {
        // Smallest allowed buffer (request of 1 MiB is clamped up to 16).
        let m = measure(1, 2);
        assert_eq!(m.buffer_mib, MIN_MIB);
        assert_eq!(m.by_threads.len(), 2);
        assert!(m.peak_mb_s > 0);
        assert!(m.knee_threads >= 1 && m.knee_threads <= 2);
        let json = serde_json::to_string(&m).unwrap();
        assert_eq!(serde_json::from_str::<MemBandwidth>(&json).unwrap(), m);
    }
}
