// =============================================================================
// File: crates/nexus-tls/src/lib.rs
// Purpose: One TLS crypto provider for the whole root workspace (NTI-92). Before NTI-92 the workspace used
//          rustls with the `ring` provider, which has no ML-KEM, so no NEXUS connection could negotiate a
//          post-quantum key exchange. This crate installs the `aws-lc-rs` provider as the process default and
//          hands out the same provider to code that builds its own rustls configs (p2pg stage TLS, swarm QUIC).
// Inputs / trust boundaries: none of its own; it configures how TLS sessions with untrusted peers are made.
// Outputs: `provider()`, `install_default_provider()`, and reqwest client helpers (`http_client`,
//          `http_client_builder`, `http_get`) that make sure the provider is installed first; `local` holds the
//          clients for traffic that must stay on this computer (docs/features/local-only-http.md).
// Security controls:
//   - NIST SC-8 / SC-13, SP 800-52r2, FIPS 203: X25519MLKEM768 (hybrid ML-KEM-768 + X25519) is offered FIRST
//     (rustls `prefer-post-quantum`); X25519, secp256r1 and secp384r1 remain for classical-only peers, so the
//     change never breaks a connection that worked before (harvest-now-decrypt-later protection where offered).
//   - CWE-327 / CWE-1240: vetted libraries only; no home-made crypto, no cipher-suite edits.
//   - Fail closed (CWE-636): reqwest 0.12 is built without its ring fallback, so a client built without a
//     provider panics with "No provider set" instead of silently using a classical-only provider. The helpers
//     below install the provider first, so library code and tests never hit that panic.
// Dependencies: rustls 0.23.46 (aws_lc_rs + prefer-post-quantum features), aws-lc-rs 1.20.0 through rustls,
//               reqwest 0.12 (`rustls-tls-webpki-roots-no-provider`). See docs/SECURITY-LOG.md 2026-12-12 NTI-92.
// =============================================================================

//! Root-workspace TLS provider (aws-lc-rs, post-quantum hybrid key exchange first).
//!
//! Call [`install_default_provider`] at the top of every binary's `main`, and build reqwest clients with
//! [`http_client`] / [`http_client_builder`] / [`http_get`] instead of `reqwest::Client::new()` and friends.

pub mod local;

pub use local::{LocalClient, LocalHttpError, RoutedClient};

use std::sync::{Arc, OnceLock};

use rustls::crypto::CryptoProvider;

/// Name of the hybrid post-quantum key-exchange group this crate offers first (IANA 0x11EC).
pub const HYBRID_GROUP: &str = "X25519MLKEM768";

/// The workspace TLS provider: aws-lc-rs with rustls' default key-exchange order.
///
/// With the `prefer-post-quantum` feature on (set in the workspace `Cargo.toml`), rustls puts
/// `X25519MLKEM768` first in `kx_groups`, then X25519, secp256r1, secp384r1.
///
/// # Security
/// Returns a fresh `Arc` of the vetted aws-lc-rs provider; callers must not remove cipher suites or groups
/// from it without a security review (NIST SC-13).
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Install the aws-lc-rs provider as this process's rustls default, once. Safe to call many times and from
/// many threads.
///
/// Returns the provider that is actually the process default afterwards. If another piece of code installed a
/// different default first (for example a test harness), that one is kept and returned, because rustls does not
/// allow replacing it; [`default_is_post_quantum`] tells whether it offers the hybrid group.
///
/// # Security
/// reqwest 0.12 reads the process default when it builds a client; without this call it panics (fail closed)
/// because the ring fallback is compiled out (NTI-92).
pub fn install_default_provider() -> Arc<CryptoProvider> {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        // An Err here only means some other code installed a default first; keep it (rustls forbids a swap).
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
    CryptoProvider::get_default()
        .cloned()
        // SECURITY: unreachable after a successful install; fall back to the same vetted provider, never to ring.
        .unwrap_or_else(provider)
}

/// True when the process-default provider offers [`HYBRID_GROUP`] first.
pub fn default_is_post_quantum() -> bool {
    CryptoProvider::get_default()
        .and_then(|p| {
            p.kx_groups
                .first()
                .map(|g| g.name() == rustls::NamedGroup::X25519MLKEM768)
        })
        .unwrap_or(false)
}

/// `reqwest::Client::builder()` with the workspace provider installed first.
///
/// For the internet only: it obeys the person's proxy and follows redirects. Use [`local`] for this computer;
/// `scripts/check_local_http.py` fails on a use that has not been reviewed.
pub fn http_client_builder() -> reqwest::ClientBuilder {
    install_default_provider();
    reqwest::Client::builder()
}

/// `reqwest::Client::new()` with the workspace provider installed first.
///
/// For the internet only: it obeys the person's proxy and follows redirects. Use [`local`] for this computer;
/// `scripts/check_local_http.py` fails on a use that has not been reviewed.
///
/// # Panics
/// Only if reqwest cannot build its default client at all (same as `reqwest::Client::new()`).
pub fn http_client() -> reqwest::Client {
    install_default_provider();
    reqwest::Client::new()
}

/// `reqwest::get(url)` with the workspace provider installed first.
///
/// For the internet only: it obeys the person's proxy and follows redirects. Use [`local`] for this computer;
/// `scripts/check_local_http.py` fails on a use that has not been reviewed.
///
/// # Errors
/// Same as `reqwest::get`.
pub async fn http_get<U: reqwest::IntoUrl>(url: U) -> reqwest::Result<reqwest::Response> {
    install_default_provider();
    reqwest::get(url).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;

    /// The provider offers the hybrid ML-KEM group first and keeps classical X25519 as a fallback.
    #[test]
    fn hybrid_group_first_classical_kept() {
        let p = provider();
        let names: Vec<NamedGroup> = p.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            names.first(),
            Some(&NamedGroup::X25519MLKEM768),
            "groups: {names:?}"
        );
        assert!(
            names.contains(&NamedGroup::X25519),
            "classical fallback missing: {names:?}"
        );
    }

    /// Installing twice is harmless and the default afterwards is post-quantum.
    #[test]
    fn install_is_idempotent() {
        install_default_provider();
        install_default_provider();
        assert!(default_is_post_quantum());
        let _ = http_client();
        let _ = http_client_builder()
            .build()
            .expect("client builds with the installed provider");
    }

    /// TLS 1.3 suites are present (the gateway and swarm configs are TLS 1.3 only).
    #[test]
    fn tls13_suites_present() {
        assert!(provider()
            .cipher_suites
            .iter()
            .any(|s| s.version() == &rustls::version::TLS13));
    }
}
