// =============================================================================
// File: crates/nexus-tls/tests/handshake.rs
// Purpose: NTI-92 gate in the cloud: a real TLS 1.3 handshake, in memory, between a rustls client and server that
//          both use the workspace provider, must negotiate X25519MLKEM768 (FIPS 203 hybrid). A server that only
//          offers classical X25519 (an old peer) must still connect, on X25519. Real servers on the internet are
//          checked on the owner's PC (the cloud's agent proxy re-terminates outbound TLS): NTI-PC-24 / NTI-PC-92.
// Inputs: a throw-away self-signed certificate made at run time (rcgen); nothing touches the network.
// Security controls exercised: NIST SC-8 / SC-13, SP 800-52r2 (TLS 1.3 only), downgrade fallback stays classical-safe.
// =============================================================================

use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConfig, ServerConnection,
};

/// Self-signed certificate for `localhost` and its key.
fn cert() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    (ck.cert.der().clone(), key)
}

/// Moves TLS records between the two ends until both finish the handshake.
fn handshake(c: &mut ClientConnection, s: &mut ServerConnection) {
    for _ in 0..20 {
        let mut buf = Vec::new();
        while c.wants_write() {
            c.write_tls(&mut buf).unwrap();
        }
        if !buf.is_empty() {
            s.read_tls(&mut buf.as_slice()).unwrap();
            s.process_new_packets().unwrap();
        }
        let mut buf = Vec::new();
        while s.wants_write() {
            s.write_tls(&mut buf).unwrap();
        }
        if !buf.is_empty() {
            c.read_tls(&mut buf.as_slice()).unwrap();
            c.process_new_packets().unwrap();
        }
        if !c.is_handshaking() && !s.is_handshaking() {
            return;
        }
    }
    panic!("handshake did not finish");
}

fn run(server_provider: rustls::crypto::CryptoProvider) -> (NamedGroup, NamedGroup) {
    let (cert, key) = cert();
    let server = ServerConfig::builder_with_provider(Arc::new(server_provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let client = ClientConfig::builder_with_provider(nexus_tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut c = ClientConnection::new(Arc::new(client), ServerName::try_from("localhost").unwrap())
        .unwrap();
    let mut s = ServerConnection::new(Arc::new(server)).unwrap();
    handshake(&mut c, &mut s);
    (
        c.negotiated_key_exchange_group().unwrap().name(),
        s.negotiated_key_exchange_group().unwrap().name(),
    )
}

#[test]
fn nexus_to_nexus_negotiates_the_hybrid_group() {
    let (c, s) = run((*nexus_tls::provider()).clone());
    assert_eq!(c, NamedGroup::X25519MLKEM768);
    assert_eq!(s, NamedGroup::X25519MLKEM768);
}

#[test]
fn classical_only_peer_still_connects_on_x25519() {
    let mut old = (*nexus_tls::provider()).clone();
    old.kx_groups.retain(|g| g.name() == NamedGroup::X25519);
    let (c, s) = run(old);
    assert_eq!(c, NamedGroup::X25519);
    assert_eq!(s, NamedGroup::X25519);
}

#[test]
fn reqwest_clients_build_without_a_ring_fallback() {
    // Before any install the helper installs the provider itself (fail-closed reqwest would otherwise panic).
    let _c = nexus_tls::http_client_builder()
        .https_only(true)
        .build()
        .unwrap();
    assert!(nexus_tls::default_is_post_quantum());
}
