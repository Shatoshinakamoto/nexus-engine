//! File: crates/nexus-swarm/tests/stun_loopback.rs
//!
//! Purpose: integration tests for task `SWM-1`: the NEXUS STUN client against the NEXUS STUN responder over real
//! UDP sockets on loopback (lab mode), plus the client's guards against forged answers and private servers.
//!
//! Security controls exercised: source-address and transaction-id checks (CWE-290, CWE-330), the SSRF guard
//! (CWE-918), bounded retries (CWE-400), the responder's public-only mode (CWE-406).

use std::net::SocketAddr;
use std::time::Duration;

use nexus_swarm::client::{self, MappingBehaviour, QueryOptions, StunError};
use nexus_swarm::responder::{self, Responder, ResponderConfig};
use nexus_swarm::stun;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;

/// Lab options: loopback allowed, short timers so failing cases finish fast.
fn lab() -> QueryOptions {
    QueryOptions {
        initial_rto: Duration::from_millis(100),
        max_attempts: 3,
        total_timeout: Duration::from_secs(2),
        allow_private: true,
    }
}

/// Start a responder on `bind`; returns its address, a stop handle and the task (which yields the counters).
async fn start_responder(
    bind: &str,
    cfg: ResponderConfig,
) -> Option<(
    SocketAddr,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<responder::Stats>,
)> {
    let sock = UdpSocket::bind(bind).await.ok()?;
    let addr = sock.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let h = tokio::spawn(async move {
        responder::serve(&sock, Responder::new(cfg), async {
            let _ = rx.await;
        })
        .await
    });
    Some((addr, tx, h))
}

/// LAN-mode responder configuration (answers loopback clients).
fn lan() -> ResponderConfig {
    ResponderConfig {
        public_only: false,
        ..Default::default()
    }
}

#[tokio::test]
async fn client_learns_its_address_from_the_nexus_responder() {
    let (server, stop, h) = start_responder("127.0.0.1:0", lan()).await.unwrap();
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mine = sock.local_addr().unwrap();
    let seen = client::binding(&sock, server, &lab())
        .await
        .expect("answer");
    assert_eq!(seen, mine);
    stop.send(()).unwrap();
    assert_eq!(h.await.unwrap().answered, 1);
}

#[tokio::test]
async fn two_responders_classify_the_mapping() {
    // Classification needs servers on two different IPs; 127.0.0.2 is loopback on Linux and Windows.
    let (a, stop_a, _) = start_responder("127.0.0.1:0", lan()).await.unwrap();
    let Some((b, stop_b, _)) = start_responder("127.0.0.2:0", lan()).await else {
        return; // no 127.0.0.2 (macOS): covered by the real-server probe instead
    };
    let sock = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let report = client::probe_mapping(&sock, &[a, b], &lab()).await;
    assert!(
        report.observations.iter().all(|o| o.result.is_ok()),
        "{report:?}"
    );
    assert_ne!(report.behaviour, MappingBehaviour::Unknown);
    stop_a.send(()).unwrap();
    stop_b.send(()).unwrap();
}

#[tokio::test]
async fn forged_answers_are_ignored_and_the_query_times_out() {
    // A fake server that answers from another socket (wrong source) and with a wrong transaction id.
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server.local_addr().unwrap();
    let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = server.recv_from(&mut buf).await {
            let p = stun::parse(&buf[..n]).unwrap();
            let a = stun::build_binding_success(&p.txid, "203.0.113.1:1".parse().unwrap(), true);
            let _ = other.send_to(&a, from).await;
            let mut bad = p.txid;
            bad[0] ^= 1;
            let b = stun::build_binding_success(&bad, "203.0.113.2:2".parse().unwrap(), true);
            let _ = server.send_to(&b, from).await;
        }
    });
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let r = client::binding(&sock, server_addr, &lab()).await;
    assert!(matches!(r, Err(StunError::Timeout)), "{r:?}");
}

#[tokio::test]
async fn retransmits_after_a_lost_request() {
    // A server that ignores the first request and answers the second.
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        let mut seen = 0;
        while let Ok((n, from)) = server.recv_from(&mut buf).await {
            seen += 1;
            if seen == 1 {
                continue;
            }
            let p = stun::parse(&buf[..n]).unwrap();
            let a = stun::build_binding_success(&p.txid, from, true);
            let _ = server.send_to(&a, from).await;
        }
    });
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let r = client::binding(&sock, server_addr, &lab()).await.unwrap();
    assert_eq!(r, sock.local_addr().unwrap());
}

#[tokio::test]
async fn private_servers_are_refused_outside_lab_mode() {
    let (server, stop, _) = start_responder("127.0.0.1:0", lan()).await.unwrap();
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let strict = QueryOptions {
        allow_private: false,
        ..lab()
    };
    assert!(matches!(
        client::binding(&sock, server, &strict).await,
        Err(StunError::RefusedServer)
    ));
    assert!(matches!(
        client::resolve_server("localhost:3478", false).await,
        Err(StunError::NoAddress)
    ));
    stop.send(()).unwrap();
}

#[tokio::test]
async fn public_mode_responder_ignores_loopback_clients() {
    let (addr, stop, h) = start_responder("127.0.0.1:0", ResponderConfig::default())
        .await
        .unwrap();
    let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let opts = QueryOptions {
        max_attempts: 2,
        total_timeout: Duration::from_millis(400),
        ..lab()
    };
    assert!(matches!(
        client::binding(&c, addr, &opts).await,
        Err(StunError::Timeout)
    ));
    stop.send(()).unwrap();
    let stats = h.await.unwrap();
    assert_eq!(stats.answered, 0);
    assert!(stats.dropped_reserved_source >= 1);
}
