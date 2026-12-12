// =============================================================================
// File: claude-rust/core/tests/nti90_post_quantum_tls.rs
// Scope: NTI-90 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md), follow-up of the NTI-24 post-quantum inventory.
// Purpose: prove that the TLS provider reqwest uses in claude-rust (rustls on aws-lc-rs; reqwest 0.13 falls back to
//          `rustls::crypto::aws_lc_rs::default_provider()`) offers the hybrid X25519MLKEM768 group FIRST, and that a
//          real handshake against a server that supports both hybrid and classical X25519 negotiates the hybrid one
//          without a HelloRetryRequest, while a classical-only server still connects over X25519 (fallback kept).
// Inputs: a throw-away self-signed P-256 certificate made by the `openssl` command in a private temp folder (the
//         handshake test is skipped when `openssl` is missing). No network: the handshake runs in memory.
// Security controls exercised: NIST FIPS 203 (ML-KEM-768 in a hybrid with X25519), SP 800-131A transition planning,
//          SC-8 / SC-13 (transport confidentiality with approved algorithms); no key material is written to the repo
//          (the test key lives in a temp folder and is deleted; CWE-798).
// Dependencies: rustls (already reqwest's TLS stack), rustls-pki-types (already in the tree).
// =============================================================================

use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConfig, ServerConnection};
use std::sync::Arc;

#[test]
fn default_provider_offers_the_hybrid_group_first() {
    let p = aws_lc_rs::default_provider();
    let names: Vec<NamedGroup> = p.kx_groups.iter().map(|g| g.name()).collect();
    assert_eq!(
        names.first(),
        Some(&NamedGroup::X25519MLKEM768),
        "groups in order: {names:?}"
    );
    assert!(
        names.contains(&NamedGroup::X25519),
        "classical X25519 must stay as the fallback: {names:?}"
    );
}

/// Makes a self-signed localhost certificate with the openssl command; None when openssl is not installed.
fn test_cert() -> Option<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
    let dir = std::env::temp_dir().join(format!("nti90-{}", std::process::id()));
    std::fs::create_dir_all(&dir).ok()?;
    let (k, c) = (dir.join("k.pem"), dir.join("c.pem"));
    let ok = std::process::Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-days",
            "1",
        ])
        .args(["-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"])
        .args([
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-addext",
            "extendedKeyUsage=serverAuth",
            "-keyout",
        ])
        .arg(&k)
        .arg("-out")
        .arg(&c)
        .output()
        .ok()?
        .status
        .success();
    let r = if ok {
        Some((
            CertificateDer::from_pem_file(&c).ok()?,
            PrivateKeyDer::from_pem_file(&k).ok()?,
        ))
    } else {
        None
    };
    // SECURITY: the throw-away key never outlives the test (CWE-798).
    let _ = std::fs::remove_dir_all(&dir);
    r
}

/// Runs a full in-memory handshake and returns (negotiated group, whether the server had to ask for a retry).
fn handshake(server_groups: &[NamedGroup]) -> Option<(NamedGroup, bool)> {
    let (cert, key) = test_cert()?;
    let mut sp = aws_lc_rs::default_provider();
    sp.kx_groups.retain(|g| server_groups.contains(&g.name()));
    let server = ServerConfig::builder_with_provider(Arc::new(sp))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    // The client side is exactly reqwest's fallback provider.
    let client = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut c = ClientConnection::new(Arc::new(client), ServerName::try_from("localhost").unwrap()).unwrap();
    let mut s = ServerConnection::new(Arc::new(server)).unwrap();
    let mut flights = 0;
    while c.is_handshaking() || s.is_handshaking() {
        flights += 1;
        assert!(flights < 20, "handshake did not finish");
        let mut buf = Vec::new();
        while c.wants_write() {
            c.write_tls(&mut buf).unwrap();
        }
        s.read_tls(&mut buf.as_slice()).unwrap();
        s.process_new_packets().unwrap();
        let mut back = Vec::new();
        while s.wants_write() {
            s.write_tls(&mut back).unwrap();
        }
        c.read_tls(&mut back.as_slice()).unwrap();
        c.process_new_packets().unwrap();
    }
    let group = c.negotiated_key_exchange_group()?.name();
    // A first-try handshake takes 2 client flights (hello, finished); a HelloRetryRequest adds one.
    Some((group, flights > 2))
}

#[test]
fn handshake_negotiates_the_hybrid_group_and_falls_back_to_x25519() {
    let Some((g, retry)) = handshake(&[NamedGroup::X25519MLKEM768, NamedGroup::X25519]) else {
        eprintln!("skipped: openssl not available to make a test certificate");
        return;
    };
    eprintln!("hybrid-capable server: {g:?}, retry {retry}");
    assert_eq!(g, NamedGroup::X25519MLKEM768);
    assert!(
        !retry,
        "the client sends a hybrid key share up front, so no HelloRetryRequest is needed"
    );
    let (g, retry) = handshake(&[NamedGroup::X25519]).unwrap();
    eprintln!("classical-only server: {g:?}, retry {retry}");
    assert_eq!(g, NamedGroup::X25519, "classical servers still connect");
}
