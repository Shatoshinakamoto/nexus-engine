// =============================================================================
// File: crates/nexus-runtime/tests/cpu_threads_flag.rs
// Purpose: NED-10: `serve --cpu-threads N` (the "CPU threads" field in NEXUS Desktop) really decides how many threads
//          one calculation uses, ahead of the saved setting and the environment. Kept in its own test binary because
//          the setting is process-wide and set once.
// Inputs / trust: none (no model, no network).
// Security: checks the range guard (CWE-20, CWE-400) and that the value cannot be changed once set (CWE-362).
// Dependencies: nexus-runtime only.
// =============================================================================

use nexus_runtime::{matvec_threads, set_cli_matvec_threads, set_saved_matvec_threads};

#[test]
fn cpu_threads_flag_decides_the_thread_count_once_and_refuses_bad_values() {
    // The saved setting and the environment ask for something else on purpose: the flag must win.
    assert!(set_saved_matvec_threads(7));
    std::env::set_var("NEXUS_MATVEC_THREADS", "5");
    assert!(set_cli_matvec_threads(0).is_err());
    assert!(set_cli_matvec_threads(257).is_err());

    set_cli_matvec_threads(3).expect("first value is accepted");
    assert_eq!(matvec_threads(), 3);

    // Set-once: a second value is refused and the first one stays.
    assert!(set_cli_matvec_threads(6).is_err());
    assert_eq!(matvec_threads(), 3);
}
