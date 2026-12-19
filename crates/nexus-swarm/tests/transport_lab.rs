// =============================================================================
// File: crates/nexus-swarm/tests/transport_lab.rs
// Purpose: Two-node lab for swarm sessions (peer swarm plan SWM-6) on loopback: mutual authentication by node key,
//          compressed-then-encrypted request / response, refusal cases, and hole punching through a simulated
//          address-restricted NAT on each side (a userspace NAT, so no network namespaces or root are needed).
// Inputs:  loopback UDP sockets only; nothing leaves the machine.
// Security controls exercised: NIST IA-3 / CWE-295 (pinned keys, trusted-only mode), CWE-918 (public-only outside
//          lab mode), CWE-400 / CWE-409 (message caps), SWM-SR-7 (no endpoint without consent).
// =============================================================================

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use nexus_swarm::capability::CapabilitySwitches;
use nexus_swarm::identity::NodeIdentity;
use nexus_swarm::transport::{EndpointOptions, PeerPolicy, SwarmEndpoint, TransportError};

fn on() -> CapabilitySwitches {
    CapabilitySwitches {
        enabled: true,
        ..Default::default()
    }
}

fn lab() -> EndpointOptions {
    EndpointOptions {
        lab: true,
        ..Default::default()
    }
}

fn node(opts: EndpointOptions) -> (Arc<SwarmEndpoint>, [u8; 32]) {
    let id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let key = id.public_key();
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    (
        Arc::new(SwarmEndpoint::bind(sock, id, &on(), opts).unwrap()),
        key,
    )
}

/// Serve every session: echo each request back, prefixed with the caller's node id.
fn serve_echo(ep: Arc<SwarmEndpoint>) {
    tokio::spawn(async move {
        while let Some(s) = ep.accept().await {
            tokio::spawn(async move {
                while let Some((msg, reply)) = s.next_request().await {
                    let mut out = s.peer_node_id().into_bytes();
                    out.push(b':');
                    out.extend_from_slice(&msg);
                    let _ = reply.send(&out).await;
                }
            });
        }
    });
}

#[tokio::test]
async fn mutual_auth_and_compressed_round_trip() {
    let (a, ak) = node(lab());
    let (b, bk) = node(lab());
    serve_echo(Arc::clone(&b));
    let s = a.connect(b.local_addr().unwrap(), bk).await.unwrap();
    assert_eq!(s.peer_key(), bk);
    // Compressible and incompressible payloads both survive; the server saw A's proven node id.
    let big = b"layer.17.ffn_up slice ".repeat(40_000);
    let r = s.request(&big).await.unwrap();
    assert_eq!(&r[..64], hex::encode(ak).as_bytes());
    assert_eq!(&r[65..], &big[..]);
    let mut noise = vec![0u8; 100_000];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut noise).unwrap();
    let r = s.request(&noise).await.unwrap();
    assert_eq!(&r[65..], &noise[..]);
    // Many requests at once on one session.
    let mut set = tokio::task::JoinSet::new();
    for i in 0..20u8 {
        let s = s.clone();
        set.spawn(
            async move { s.request(&[i; 300]).await.unwrap()[65..].to_vec() == vec![i; 300] },
        );
    }
    while let Some(ok) = set.join_next().await {
        assert!(ok.unwrap());
    }
}

#[tokio::test]
async fn wrong_key_untrusted_caller_and_private_addresses_are_refused() {
    let (a, _ak) = node(lab());
    let (b, bk) = node(lab());
    serve_echo(Arc::clone(&b));
    // Dialing B but expecting another key: the pin fails.
    let other = NodeIdentity::ephemeral().unwrap().public_key();
    assert_eq!(
        a.connect(b.local_addr().unwrap(), other).await.unwrap_err(),
        TransportError::Handshake
    );
    // B still serves the right pin afterwards.
    assert!(a.connect(b.local_addr().unwrap(), bk).await.is_ok());

    // C trusts only some other key: A is refused at the handshake.
    let (c, ck) = node(EndpointOptions {
        policy: PeerPolicy::Only([other].into_iter().collect()),
        ..lab()
    });
    serve_echo(Arc::clone(&c));
    let refused = match a.connect(c.local_addr().unwrap(), ck).await {
        Err(e) => e == TransportError::Handshake,
        // The client may finish its side before the server's refusal arrives; the first request then fails.
        Ok(s) => s.request(b"x").await.is_err(),
    };
    assert!(refused);

    // Outside lab mode, loopback is neither dialed nor punched.
    let (p, _) = node(EndpointOptions::default());
    assert_eq!(
        p.connect(b.local_addr().unwrap(), bk).await.unwrap_err(),
        TransportError::AddressNotPublic
    );
    assert_eq!(
        p.punch_connect(&[b.local_addr().unwrap()], bk, Duration::from_secs(1))
            .await
            .unwrap_err(),
        TransportError::AddressNotPublic
    );
    assert_eq!(
        p.punch_connect(&[], bk, Duration::from_secs(1))
            .await
            .unwrap_err(),
        TransportError::NoCandidates
    );
}

#[tokio::test]
async fn no_endpoint_without_consent_and_message_caps_hold() {
    let id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let off = CapabilitySwitches::default();
    assert_eq!(
        SwarmEndpoint::bind(sock, id, &off, lab()).unwrap_err(),
        TransportError::Disabled
    );

    // A server that accepts at most 1 KiB per message resets bigger requests; small ones still work.
    let (a, _) = node(lab());
    let (b, bk) = node(EndpointOptions {
        max_message: 1024,
        ..lab()
    });
    serve_echo(Arc::clone(&b));
    let s = a.connect(b.local_addr().unwrap(), bk).await.unwrap();
    assert!(s.request(&vec![1u8; 4096]).await.is_err());
    assert!(s.request(&[2u8; 100]).await.is_ok());
    // A message over the absolute cap is refused before sending.
    assert_eq!(
        s.request(&vec![0u8; nexus_swarm::frame::MAX_MESSAGE_BYTES + 1])
            .await
            .unwrap_err(),
        TransportError::BadMessage
    );
}

/// A one-peer address-restricted NAT: packets from `host` go out of `ext` to `dest`; packets arriving at `ext` reach
/// `host` only from `dest` and only after `host` has sent something out (the hole).
struct Nat {
    inside: tokio::net::UdpSocket,
    ext: tokio::net::UdpSocket,
}

impl Nat {
    async fn new() -> Self {
        Self {
            inside: tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            ext: tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        }
    }
    fn inside_addr(&self) -> SocketAddr {
        self.inside.local_addr().unwrap()
    }
    fn ext_addr(&self) -> SocketAddr {
        self.ext.local_addr().unwrap()
    }
    fn run(self, host: SocketAddr, dest: SocketAddr) {
        let open = Arc::new(AtomicBool::new(false));
        let inside = Arc::new(self.inside);
        let ext = Arc::new(self.ext);
        let (i2, e2, o2) = (Arc::clone(&inside), Arc::clone(&ext), Arc::clone(&open));
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            while let Ok((n, src)) = i2.recv_from(&mut buf).await {
                if src == host {
                    o2.store(true, Ordering::SeqCst);
                    let _ = e2.send_to(&buf[..n], dest).await;
                }
            }
        });
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            while let Ok((n, src)) = ext.recv_from(&mut buf).await {
                if src == dest && open.load(Ordering::SeqCst) {
                    let _ = inside.send_to(&buf[..n], host).await;
                }
            }
        });
    }
}

/// Two nodes, each behind its own NAT that drops unsolicited packets.
async fn behind_nats() -> (
    (Arc<SwarmEndpoint>, [u8; 32], SocketAddr),
    (Arc<SwarmEndpoint>, [u8; 32], SocketAddr),
) {
    let (a, ak) = node(lab());
    let (b, bk) = node(lab());
    let (na, nb) = (Nat::new().await, Nat::new().await);
    // A reaches B through `na.inside`; B reaches A through `nb.inside`.
    let (a_sees_b, b_sees_a) = (na.inside_addr(), nb.inside_addr());
    let (na_ext, nb_ext) = (na.ext_addr(), nb.ext_addr());
    na.run(a.local_addr().unwrap(), nb_ext);
    nb.run(b.local_addr().unwrap(), na_ext);
    ((a, ak, a_sees_b), (b, bk, b_sees_a))
}

#[tokio::test]
async fn one_sided_dial_through_nats_times_out() {
    let ((a, _ak, a_sees_b), (b, bk, _)) = behind_nats().await;
    serve_echo(Arc::clone(&b));
    let r = a
        .punch_connect(&[a_sees_b], bk, Duration::from_secs(2))
        .await;
    assert_eq!(r.unwrap_err(), TransportError::Timeout);
}

#[tokio::test]
async fn simultaneous_punch_through_nats_connects_both_ways() {
    let ((a, ak, a_sees_b), (b, bk, b_sees_a)) = behind_nats().await;
    serve_echo(Arc::clone(&a));
    serve_echo(Arc::clone(&b));
    // An unreachable extra candidate must not stop the race (candidate pairing).
    let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let (ca, cb) = ([dead, a_sees_b], [b_sees_a]);
    let (sa, sb) = tokio::join!(
        a.punch_connect(&ca, bk, Duration::from_secs(10)),
        b.punch_connect(&cb, ak, Duration::from_secs(10)),
    );
    let (sa, sb) = (sa.unwrap(), sb.unwrap());
    let r = sa.request(b"hello from a").await.unwrap();
    assert_eq!(&r[..64], hex::encode(ak).as_bytes());
    let r = sb.request(b"hello from b").await.unwrap();
    assert_eq!(&r[..64], hex::encode(bk).as_bytes());
}
