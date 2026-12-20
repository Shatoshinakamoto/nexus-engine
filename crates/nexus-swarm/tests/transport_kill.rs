// =============================================================================
// File: crates/nexus-swarm/tests/transport_kill.rs
// Purpose: The kill switch closes live swarm sessions and blocks new endpoints (peer swarm plan SWM-6, SWM-SR-7).
//          Its own test binary because the kill switch is process-wide.
// Inputs:  loopback UDP only.
// Security controls exercised: NIST SC-24 (fail secure), SWM-SR-7 (kill switch closes everything).
// =============================================================================

use std::sync::Arc;
use std::time::Duration;

use nexus_swarm::capability::CapabilitySwitches;
use nexus_swarm::identity::NodeIdentity;
use nexus_swarm::settings::kill;
use nexus_swarm::transport::{EndpointOptions, SwarmEndpoint, TransportError};

#[tokio::test]
async fn kill_switch_closes_sessions_and_blocks_new_endpoints() {
    let on = CapabilitySwitches {
        enabled: true,
        ..Default::default()
    };
    let lab = || EndpointOptions {
        lab: true,
        ..Default::default()
    };
    let mk = || {
        let id = Arc::new(NodeIdentity::ephemeral().unwrap());
        let k = id.public_key();
        let ep = SwarmEndpoint::bind(
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
            id,
            &on,
            lab(),
        )
        .unwrap();
        (Arc::new(ep), k)
    };
    let (a, _) = mk();
    let (b, bk) = mk();
    let b2 = Arc::clone(&b);
    let accepted = tokio::spawn(async move {
        let mut n = 0;
        while let Some(s) = b2.accept().await {
            n += 1;
            tokio::spawn(async move {
                while let Some((m, r)) = s.next_request().await {
                    let _ = r.send(&m).await;
                }
            });
        }
        n
    });
    let s = a.connect(b.local_addr().unwrap(), bk).await.unwrap();
    assert_eq!(s.request(b"ping").await.unwrap(), b"ping");

    kill::engage();
    // The session closes and the accept loop ends.
    tokio::time::timeout(Duration::from_secs(5), s.closed())
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), accepted)
            .await
            .unwrap()
            .unwrap(),
        1
    );
    assert!(s.request(b"ping").await.is_err());
    // No new endpoint and no new dial while the switch is engaged.
    let id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    assert_eq!(
        SwarmEndpoint::bind(sock, id, &on, lab()).unwrap_err(),
        TransportError::Killed
    );
    assert_eq!(
        a.connect(b.local_addr().unwrap(), bk).await.unwrap_err(),
        TransportError::Killed
    );

    // Releasing (the user turns the swarm on again) allows a fresh endpoint.
    kill::release();
    let (c, ck) = mk();
    let (d, _) = mk();
    let c2 = Arc::clone(&c);
    tokio::spawn(async move {
        while let Some(s) = c2.accept().await {
            tokio::spawn(async move {
                while let Some((m, r)) = s.next_request().await {
                    let _ = r.send(&m).await;
                }
            });
        }
    });
    let s = d.connect(c.local_addr().unwrap(), ck).await.unwrap();
    assert_eq!(s.request(b"again").await.unwrap(), b"again");
}
