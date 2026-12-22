// File: crates/nexus-tls/tests/local_only.rs
// Purpose: runs the shared local-only client's tests against `nexus_tls::local` (reqwest 0.12).
// Security: CWE-200, CWE-601, CWE-918, NIST SC-7; see local_only/body.rs. Test-only code.

use nexus_tls::local as lib;

#[path = "local_only/body.rs"]
mod body;
