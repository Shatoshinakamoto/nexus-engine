// =============================================================================
// File: crates/nexus-swarm/tests/private_servers.rs
// Purpose: SWM-13 — the operator-only `private_servers` switch (INSECURE — DEV ONLY) widens dialing of key-pinned
//          rendezvous/relay servers to private LAN addresses only: loopback and reserved ranges stay refused, and
//          the plain `connect` (used for anything learned from adverts) is unchanged.
// Inputs:  none; binds one loopback UDP socket; dials 10.255.255.1 with a short timeout (no packet needs an answer).
// Security controls exercised: CWE-918 (SSRF guard on dialed addresses), NIST SC-7.
// Dependencies: nexus-swarm, tokio (workspace).
// =============================================================================

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use nexus_swarm::capability::CapabilitySwitches;
use nexus_swarm::identity::NodeIdentity;
use nexus_swarm::transport::{EndpointOptions, SwarmEndpoint, TransportError};

/// A real-use (not lab) endpoint on loopback.
fn endpoint() -> SwarmEndpoint {
    let sw = CapabilitySwitches {
        enabled: true,
        ..Default::default()
    };
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    SwarmEndpoint::bind(
        sock,
        Arc::new(NodeIdentity::ephemeral().unwrap()),
        &sw,
        EndpointOptions::default(),
    )
    .unwrap()
}

#[tokio::test]
async fn private_server_switch_admits_lan_but_never_loopback() {
    let ep = endpoint();
    let key = [7u8; 32];
    let lan: SocketAddr = "10.255.255.1:3479".parse().unwrap();
    let loopback: SocketAddr = "127.0.0.1:3479".parse().unwrap();
    let doc: SocketAddr = "192.0.2.10:3479".parse().unwrap();

    // Switch off: a LAN server is refused before any packet (as before SWM-13).
    assert!(matches!(
        ep.connect_server(lan, key, false).await,
        Err(TransportError::AddressNotPublic)
    ));
    // Switch on: loopback and reserved (documentation) ranges are still refused at once.
    assert!(matches!(
        ep.connect_server(loopback, key, true).await,
        Err(TransportError::AddressNotPublic)
    ));
    assert!(matches!(
        ep.connect_server(doc, key, true).await,
        Err(TransportError::AddressNotPublic)
    ));
    // The advert path is untouched: plain connect still refuses the LAN address.
    assert!(matches!(
        ep.connect(lan, key).await,
        Err(TransportError::AddressNotPublic)
    ));
    // Switch on: the LAN server is dialed (no immediate refusal; nothing answers, so it times out or fails the
    // handshake, but never with AddressNotPublic).
    match tokio::time::timeout(
        Duration::from_millis(800),
        ep.connect_server(lan, key, true),
    )
    .await
    {
        Err(_) => {}
        Ok(r) => assert!(
            !matches!(r, Err(TransportError::AddressNotPublic)),
            "the switch did not admit a LAN server"
        ),
    }
}
