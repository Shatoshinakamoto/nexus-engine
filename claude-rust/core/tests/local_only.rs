// File: claude-rust/core/tests/local_only.rs
// Purpose: runs the shared local-only client's tests against `claude_rust_core::local_http` (reqwest 0.13), so both
//          compiled copies of the one source are tested.
// Security: CWE-200, CWE-601, CWE-918, NIST SC-7; see crates/nexus-tls/tests/local_only/body.rs. Test-only code.

use claude_rust_core::local_http as lib;

#[path = "../../../crates/nexus-tls/tests/local_only/body.rs"]
mod body;
