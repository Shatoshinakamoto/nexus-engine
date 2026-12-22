// =============================================================================
// File: claude-rust/core/src/local_http.rs
// Purpose: The desktop and terminal programs' client for servers on this computer (runtime, proxy, hub, A2A agent).
//          The code is the engine's own `crates/nexus-tls/src/local.rs`, compiled here against this workspace's
//          reqwest 0.13, so there is one source and one set of rules (docs/features/local-only-http.md).
// Inputs / trust boundaries, outputs and security controls: see that file (CWE-200, CWE-350, CWE-601, CWE-918, NIST SC-7).
// Dependencies: reqwest (already used by this crate).
// =============================================================================

//! HTTP for this computer only.

/// The base builder that the shared file asks for. This workspace's reqwest installs its own TLS provider.
fn http_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
}

#[path = "../../../crates/nexus-tls/src/local.rs"]
mod shared;

pub use shared::{client_for, is_local, LocalClient, LocalHttpError, RoutedClient};
