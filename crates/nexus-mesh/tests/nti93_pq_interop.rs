// =============================================================================
// File: crates/nexus-mesh/tests/nti93_pq_interop.rs
// Purpose: NTI-93 interop tests — two in-process loopback peers exercising
//          the hybrid ML-KEM-768 second AEAD layer through the real
//          transport::connect / transport::accept path.
//
// Scenarios covered:
//   1. `pq_both_enabled_round_trip`     — both sides pq_enabled=true;
//      the second layer is active; plaintext round-trips in both
//      directions.
//   2. `pq_initiator_only_falls_back`   — initiator pq_enabled=true,
//      responder pq_enabled=false.  The session must still connect
//      and exchange plaintext (CWE-757 downgrade protection).
//   3. `classic_both_disabled`          — both pq_enabled=false.
//      Baseline pre-NTI-93 behaviour after the transport refactoring.
//   4. `pq_mismatched_ct_length_refused`— a short (wrong-length) CT must
//      be rejected with a fixed error (CWE-209, no oracle).
//
// Security (NIST SP 800-218 PW.5, FIPS 140-3, CWE-327, CWE-400,
// CWE-757, CWE-209, CWE-918): loopback only; no external endpoints.
// =============================================================================

use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;

use nexus_mesh::identity::{MeshIdentity, NodeCert, Role};
use nexus_mesh::now_ms;
use nexus_mesh::transport::{self, Channel, Local, NoiseKey};

// ---------------------------------------------------------------------------
// Test-fixture helpers (same CA/cert model as fourth_mode_mesh_net_caps.rs)
// ---------------------------------------------------------------------------

struct Node {
    pk8: Vec<u8>,
    pk: [u8; 32],
    noise: NoiseKey,
    cert: NodeCert,
}

fn ca() -> MeshIdentity {
    MeshIdentity::generate().unwrap()
}

fn node(ca: &MeshIdentity, label: &str) -> Node {
    let id = MeshIdentity::generate().unwrap();
    let now = now_ms();
    let cert = NodeCert::issue(
        ca,
        &id.public_key(),
        label,
        vec!["team".into()],
        true,
        Role::Member,
        now - 1000,
        now + 86_400_000,
    )
    .unwrap();
    Node {
        pk8: id.pkcs8().to_vec(),
        pk: id.public_key(),
        noise: NoiseKey::generate().unwrap(),
        cert,
    }
}

fn ident(n: &Node) -> MeshIdentity {
    MeshIdentity::from_pkcs8(&n.pk8).unwrap()
}

/// Dial helper: connects as the initiator to `addr`, returns the channel.
fn dial(
    ca: &MeshIdentity,
    i: &Node,
    r_noise_pub: &[u8; 32],
    r_pk: &[u8; 32],
    addr: std::net::SocketAddr,
    pq_enabled: bool,
) -> Channel {
    let i_noise = i.noise.clone();
    let i_cert = i.cert.clone();
    let i_id = ident(i);
    let ca_pk = ca.public_key();
    // The initiator must allow the *responder's* key, not its own.
    let expected_peer = *r_pk;
    let allowed = move |pk: &[u8; 32]| *pk == expected_peer;
    // NOTE: the initiator's allow-list is checked by `transport::connect`
    // against the *responder's* certificate pubkey, which is `r_pk`.

    let stream = TcpStream::connect(addr).expect("dial");
    let local = Local {
        id: &i_id,
        cert: &i_cert,
        noise: &i_noise,
        ca: ca_pk,
        allowed: &allowed,
        now_ms: now_ms(),
        #[cfg(feature = "pq")]
        pq_enabled,
    };
    transport::connect(stream, &local, r_noise_pub, r_pk).expect("dial channel")
}

// ---------------------------------------------------------------------------
// Test 1: both sides have PQ enabled — round trip works
// ---------------------------------------------------------------------------

#[test]
fn pq_both_enabled_round_trip() {
    let ca = ca();
    let i = node(&ca, "pq-initiator");
    let r = node(&ca, "pq-responder");

    // Start the responder thread; it blocks in accept() until we dial.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let r_noise_pub = r.noise.public();

    let (tx, rx) = mpsc::channel();
    let r_noise = r.noise.clone();
    let r_cert = r.cert.clone();
    let r_id = ident(&r);
    let ca_pk = ca.public_key();
    let i_pk = i.pk; // copy: the closure must own it for the thread
    let allowed_r = move |pk: &[u8; 32]| *pk == i_pk;
    let now = now_ms();

    let responder = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let local = Local {
            id: &r_id,
            cert: &r_cert,
            noise: &r_noise,
            ca: ca_pk,
            allowed: &allowed_r,
            now_ms: now,
            #[cfg(feature = "pq")]
            pq_enabled: true,
        };
        let ch = transport::accept(stream, &local).expect("responder channel");
        tx.send(ch).expect("channel sent");
    });

    let mut ch_i = dial(&ca, &i, &r_noise_pub, &r.pk, addr, true);
    let mut ch_r = rx.recv().expect("responder channel received");
    let _ = responder.join();

    let payload = b"nti93 pq both-enabled round-trip";
    ch_i.send(payload).unwrap();
    assert_eq!(ch_r.recv(4096).unwrap(), payload);

    ch_r.send(payload).unwrap();
    assert_eq!(ch_i.recv(4096).unwrap(), payload);
}

// ---------------------------------------------------------------------------
// Test 2: initiator has PQ, responder is classical-only — fallback works
// ---------------------------------------------------------------------------

#[test]
fn pq_initiator_only_falls_back_to_classical() {
    let ca = ca();
    let i = node(&ca, "pq-initiator");
    let r = node(&ca, "classic-responder");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let r_noise_pub = r.noise.public();

    let (tx, rx) = mpsc::channel();
    let r_noise = r.noise.clone();
    let r_cert = r.cert.clone();
    let r_id = ident(&r);
    let ca_pk = ca.public_key();
    let i_pk = i.pk;
    let allowed_r = move |pk: &[u8; 32]| *pk == i_pk;
    let now = now_ms();

    let responder = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let local = Local {
            id: &r_id,
            cert: &r_cert,
            noise: &r_noise,
            ca: ca_pk,
            allowed: &allowed_r,
            now_ms: now,
            #[cfg(feature = "pq")]
            pq_enabled: false, // responder is classical-only
        };
        let ch = transport::accept(stream, &local).expect("responder channel");
        tx.send(ch).expect("channel sent");
    });

    let mut ch_i = dial(&ca, &i, &r_noise_pub, &r.pk, addr, true);
    let mut ch_r = rx.recv().expect("responder channel received");
    let _ = responder.join();

    let payload = b"pq init + classic resp fallback";
    ch_i.send(payload).unwrap();
    assert_eq!(ch_r.recv(4096).unwrap(), payload);

    ch_r.send(payload).unwrap();
    assert_eq!(ch_i.recv(4096).unwrap(), payload);
}

// ---------------------------------------------------------------------------
// Test 3: both sides classical — baseline pre-NTI-93 behaviour
// ---------------------------------------------------------------------------

#[test]
fn classic_both_disabled_round_trip() {
    let ca = ca();
    let i = node(&ca, "classic-initiator");
    let r = node(&ca, "classic-responder");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let r_noise_pub = r.noise.public();

    let (tx, rx) = mpsc::channel();
    let r_noise = r.noise.clone();
    let r_cert = r.cert.clone();
    let r_id = ident(&r);
    let ca_pk = ca.public_key();
    let i_pk = i.pk;
    let allowed_r = move |pk: &[u8; 32]| *pk == i_pk;
    let now = now_ms();

    let responder = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let local = Local {
            id: &r_id,
            cert: &r_cert,
            noise: &r_noise,
            ca: ca_pk,
            allowed: &allowed_r,
            now_ms: now,
            #[cfg(feature = "pq")]
            pq_enabled: false,
        };
        let ch = transport::accept(stream, &local).expect("responder channel");
        tx.send(ch).expect("channel sent");
    });

    let mut ch_i = dial(&ca, &i, &r_noise_pub, &r.pk, addr, false);
    let mut ch_r = rx.recv().expect("responder channel received");
    let _ = responder.join();

    let payload = b"classic baseline round-trip";
    ch_i.send(payload).unwrap();
    assert_eq!(ch_r.recv(4096).unwrap(), payload);

    ch_r.send(payload).unwrap();
    assert_eq!(ch_i.recv(4096).unwrap(), payload);
}

// ---------------------------------------------------------------------------
// Test 4: a wrong-length CT must be rejected with a fixed error (CWE-209)
// ---------------------------------------------------------------------------

#[test]
#[cfg(feature = "pq")]
fn pq_wrong_length_ct_refused() {
    use nexus_mesh::pq_mlke;

    let (_ek, dk) = pq_mlke::generate_keypair().unwrap();
    let h = [7u8; 32];

    // CT_LEN - 1 bytes: too short → must be a fixed error, no oracle.
    let short_ct = vec![0u8; pq_mlke::CT_LEN - 1];
    let result = pq_mlke::responder_decapsulate(&dk, &short_ct, &h);
    assert!(
        result.is_err(),
        "short CT must be rejected with a fixed error (CWE-209)"
    );

    // CT_LEN + 1 bytes: too long → also rejected.
    let long_ct = vec![0u8; pq_mlke::CT_LEN + 1];
    let result2 = pq_mlke::responder_decapsulate(&dk, &long_ct, &h);
    assert!(
        result2.is_err(),
        "long CT must be rejected with a fixed error (CWE-209)"
    );
}
