//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/goal_runner.rs
// Purpose: The overnight goal runner (fourth mode CAP-438) under its old path. The code moved to
//          the small `nexus-envelope` crate so that the `nexus` terminal agent, which does not link
//          the runtime, can run under the same signed envelope (`nexus --envelope`).
// Security controls: see that crate (CWE-347 signature, CWE-400 budgets, NIST AC-6 tool list).
// Dependencies: nexus-envelope.
// =============================================================================

pub use nexus_envelope::*;
