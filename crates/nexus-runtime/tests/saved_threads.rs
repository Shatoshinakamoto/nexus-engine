// =============================================================================
// Security references in this file: CWE-20, CWE-400, NIST CM-6.
//
// File: crates/nexus-runtime/tests/saved_threads.rs
// Purpose: the thread count saved in the runtime settings is the one a calculation uses when the start gave none.
//          `cpu_threads_flag.rs` checks that `serve --cpu-threads` wins over everything. Kept in its own test binary
//          because the count is fixed once per process.
// Inputs / outputs / trust boundary: none (no model, no network).
// Security: the saved value comes from a file that can be edited by hand, so 0 is refused and a huge value is capped
//           (CWE-20, CWE-400), and it cannot be changed while calculations run.
// Dependencies: nexus-runtime only.
// =============================================================================

use nexus_runtime::{matvec_threads, set_saved_matvec_threads, MATVEC_MAX_THREADS};

#[test]
fn a_saved_thread_count_is_used_when_the_start_gives_none() {
    std::env::remove_var("NEXUS_MATVEC_THREADS");
    std::env::remove_var("NEXUS_ECO");
    assert!(!set_saved_matvec_threads(0), "0 threads is no setting");
    assert!(set_saved_matvec_threads(100_000));
    assert_eq!(matvec_threads(), MATVEC_MAX_THREADS);
    // Fixed for the life of the process.
    assert!(!set_saved_matvec_threads(2));
    assert_eq!(matvec_threads(), MATVEC_MAX_THREADS);
}
