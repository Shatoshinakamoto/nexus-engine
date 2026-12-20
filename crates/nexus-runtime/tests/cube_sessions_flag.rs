// =============================================================================
// File: crates/nexus-runtime/tests/cube_sessions_flag.rs
// Purpose: RCR-13: `serve --max-sessions N` turns continuous batching on through
//          `serving::set_cli_max_sessions`, which `BatchingConfig::from_env` reads for every model loaded afterwards.
//          Kept in its own test binary because the setting is process-wide and set once.
// Inputs / trust: none (no model, no network).
// Security: checks the range guard (CWE-20, CWE-400) and that the value cannot be changed once set (CWE-362).
// Dependencies: nexus-runtime only.
// =============================================================================

use nexus_runtime::serving::{set_cli_max_sessions, BatchingConfig, MAX_CLI_SESSIONS};

#[test]
fn max_sessions_flag_enables_batching_once_and_refuses_bad_values() {
    // Out of range values are refused and leave nothing set.
    assert!(set_cli_max_sessions(0).is_err());
    assert!(set_cli_max_sessions(MAX_CLI_SESSIONS + 1).is_err());
    std::env::remove_var("NEXUS_BATCHING");
    assert!(
        !BatchingConfig::from_env().enabled,
        "batching stays off by default"
    );

    set_cli_max_sessions(6).expect("first value is accepted");
    let c = BatchingConfig::from_env();
    assert!(
        c.enabled,
        "the flag turns batching on without NEXUS_BATCHING"
    );
    assert_eq!(c.max_running, 6);

    // Set-once: a second value is refused and the first one stays.
    assert!(set_cli_max_sessions(12).is_err());
    assert_eq!(BatchingConfig::from_env().max_running, 6);
}
