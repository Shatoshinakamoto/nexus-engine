// =============================================================================
// File: crates/nexus-p2p-core/src/tls.rs
// Purpose: The TLS settings every ureq agent in this crate starts from (NTI-92). ureq is built without its ring
//          provider; this module hands it the aws-lc-rs provider explicitly, so the gateway admin API, account
//          sign-in and master STUN list connections offer the hybrid X25519MLKEM768 group first.
// Inputs / trust boundaries: none of its own (configuration only).
// Security controls: NIST SC-8 / SC-13, SP 800-52r2, FIPS 203 (ML-KEM-768 hybrid, classical fallback kept);
//          CWE-327 (vetted rustls + aws-lc-rs only). Explicit provider, not the process default, so this crate
//          works the same inside any binary (the desktop core does not have to install anything first).
// Dependencies: ureq 3.5.2 (`rustls-no-provider` + `rustls-webpki-roots`), rustls 0.23.46 (workspace pin).
// =============================================================================

//! TLS defaults for this crate's ureq agents.

use std::sync::Arc;

/// A ureq TLS config builder with the aws-lc-rs provider (hybrid post-quantum key exchange first).
///
/// Callers add their own root certificates (`root_certs`) where needed; the default roots are the Mozilla set
/// from webpki-roots, same as before NTI-92.
///
/// # Security
/// Without this, ureq (built with `rustls-no-provider`) would panic at the first HTTPS request: fail closed,
/// never a silent classical-only fallback.
pub fn tls_builder() -> ureq::tls::TlsConfigBuilder {
    ureq::tls::TlsConfig::builder()
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_is_set_and_hybrid_first() {
        let cfg = tls_builder().build();
        let p = cfg
            .unversioned_rustls_crypto_provider()
            .clone()
            .expect("provider set");
        assert_eq!(
            p.kx_groups.first().map(|g| g.name()),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
    }
}
