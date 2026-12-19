// =============================================================================
// File: crates/nexus-swarm/tests/discovery_lab.rs
// Purpose: Discovery lab (peer swarm plan SWM-7): two nodes find each other with no peer address typed, over real
//          LAN multicast and over a rendezvous directory, then open an authenticated session; announcing needs
//          consent; directories refuse forged registrations and cannot invent peers.
// Inputs:  multicast on this machine's interface, loopback UDP; nothing leaves the host (TTL 1).
// Security controls exercised: SWM-D3 / SWM-SR-7 (no announcing without consent), CWE-290 (own advert only),
//          SWM-SR-8 (directory answers verified one by one).
// =============================================================================

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use nexus_swarm::advert::{self, ModelEntry};
use nexus_swarm::capability::{Capability, CapabilitySwitches};
use nexus_swarm::discovery::{self, Directory, PeerTable, LAN_GROUP_V4};
use nexus_swarm::exchange::Status;
use nexus_swarm::identity::NodeIdentity;
use nexus_swarm::transport::{EndpointOptions, SwarmEndpoint};

const SWARM: [u8; 32] = [0x5a; 32];

fn on() -> CapabilitySwitches {
    CapabilitySwitches {
        enabled: true,
        seed: true,
        ..Default::default()
    }
}

struct Node {
    id: Arc<NodeIdentity>,
    ep: Arc<SwarmEndpoint>,
    table: Arc<PeerTable>,
}

fn node() -> Node {
    let id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let ep = Arc::new(
        SwarmEndpoint::bind(
            sock,
            Arc::clone(&id),
            &on(),
            EndpointOptions {
                lab: true,
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let table = Arc::new(PeerTable::new(id.public_key(), 1000));
    Node { id, ep, table }
}

fn advert_of(n: &Node, seq: u64) -> Vec<u8> {
    let models = [ModelEntry {
        swarm: SWARM,
        caps: vec![Capability::ShareSlices],
    }];
    advert::build(
        &n.id,
        seq,
        discovery::unix_now(),
        120,
        &[n.ep.local_addr().unwrap()],
        &models,
        &on(),
    )
    .unwrap()
}

/// Serve the directory (and nothing else) on every session this node accepts.
fn serve(n: &Node, rendezvous: bool, allowed: Arc<AtomicBool>) -> Arc<Directory> {
    let dir = Arc::new(Directory::new(
        Arc::clone(&n.table),
        rendezvous,
        move || allowed.load(Ordering::SeqCst),
    ));
    let (ep, d) = (Arc::clone(&n.ep), Arc::clone(&dir));
    tokio::spawn(async move {
        while let Some(s) = ep.accept().await {
            tokio::spawn(discovery::serve_node_session(s, None, Some(Arc::clone(&d))));
        }
    });
    dir
}

fn lan_port(offset: u16) -> u16 {
    40_000 + (std::process::id() % 5000) as u16 * 2 + offset
}

#[tokio::test]
async fn nodes_find_each_other_on_the_lan_and_connect() {
    let port = lan_port(0);
    let (a, b) = (node(), node());
    serve(&a, false, Arc::new(AtomicBool::new(true)));
    let sa = Arc::new(discovery::lan_socket(LAN_GROUP_V4, port).unwrap());
    let sb = Arc::new(discovery::lan_socket(LAN_GROUP_V4, port).unwrap());
    tokio::spawn(discovery::lan_listen(Arc::clone(&sb), Arc::clone(&b.table)));
    let seq = Arc::new(std::sync::atomic::AtomicU64::new(1));
    let a_ad = {
        let (id, addr, seq) = (
            Arc::clone(&a.id),
            a.ep.local_addr().unwrap(),
            Arc::clone(&seq),
        );
        move || {
            let models = [ModelEntry {
                swarm: SWARM,
                caps: vec![Capability::ShareSlices],
            }];
            advert::build(
                &id,
                seq.fetch_add(1, Ordering::SeqCst),
                discovery::unix_now(),
                120,
                &[addr],
                &models,
                &on(),
            )
            .ok()
        }
    };
    let target = std::net::SocketAddr::from((LAN_GROUP_V4, port));
    tokio::spawn(discovery::lan_announce(
        sa,
        target,
        Duration::from_millis(200),
        || true,
        a_ad,
    ));
    // B hears A without any address typed.
    let mut found = None;
    for _ in 0..50 {
        if let Some(p) = b
            .table
            .offering(&SWARM, &Capability::ShareSlices, discovery::unix_now())
            .into_iter()
            .next()
        {
            found = Some(p);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let peer = found.expect("B heard A on the LAN");
    assert_eq!(peer.advert.node, a.id.public_key());
    // ... and opens an authenticated session using only what the advert said.
    let s =
        b.ep.punch_connect(&peer.candidates(), peer.advert.node, Duration::from_secs(5))
            .await
            .unwrap();
    assert_eq!(s.peer_key(), a.id.public_key());
}

#[tokio::test]
async fn no_announcing_without_consent() {
    let port = lan_port(1);
    let (a, b) = (node(), node());
    let sa = Arc::new(discovery::lan_socket(LAN_GROUP_V4, port).unwrap());
    let sb = Arc::new(discovery::lan_socket(LAN_GROUP_V4, port).unwrap());
    tokio::spawn(discovery::lan_listen(sb, Arc::clone(&b.table)));
    let sent = Arc::new(AtomicBool::new(false));
    let s2 = Arc::clone(&sent);
    let ad = advert_of(&a, 1);
    let target = std::net::SocketAddr::from((LAN_GROUP_V4, port));
    tokio::spawn(discovery::lan_announce(
        sa,
        target,
        Duration::from_millis(100),
        || false,
        move || {
            s2.store(true, Ordering::SeqCst);
            Some(ad.clone())
        },
    ));
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(
        !sent.load(Ordering::SeqCst),
        "no advert is even built without consent"
    );
    assert!(b.table.is_empty());
}

#[tokio::test]
async fn rendezvous_introduces_two_nodes_and_refuses_forgeries() {
    let (r, a, b, c) = (node(), node(), node(), node());
    let allowed = Arc::new(AtomicBool::new(true));
    serve(&r, true, Arc::clone(&allowed));
    serve(&a, false, Arc::new(AtomicBool::new(true)));
    let r_addr = r.ep.local_addr().unwrap();
    let r_key = r.id.public_key();
    // A and B know only the rendezvous (from settings), never each other.
    let ar = a.ep.connect(r_addr, r_key).await.unwrap();
    let br = b.ep.connect(r_addr, r_key).await.unwrap();
    let seen = discovery::register(&ar, &advert_of(&a, 1)).await.unwrap();
    assert_eq!(
        seen,
        Some(a.ep.local_addr().unwrap()),
        "the rendezvous reports where it saw A"
    );
    // B may not register A's advert.
    assert_eq!(
        discovery::register(&br, &advert_of(&a, 2))
            .await
            .unwrap_err(),
        Status::Denied
    );
    // A replayed advert is accepted quietly but changes nothing.
    assert!(discovery::register(&ar, &advert_of(&a, 1)).await.is_ok());
    // B looks up the swarm and finds A, then connects with what the directory returned.
    assert_eq!(discovery::lookup(&br, &SWARM, &b.table).await.unwrap(), 1);
    let pa = b.table.get(&a.id.public_key()).unwrap();
    let s =
        b.ep.punch_connect(&pa.candidates(), pa.advert.node, Duration::from_secs(5))
            .await
            .unwrap();
    assert_eq!(s.peer_key(), a.id.public_key());
    // Peer exchange: A's own directory (not a rendezvous) answers from what it heard: nothing about itself.
    let ca =
        c.ep.connect(a.ep.local_addr().unwrap(), a.id.public_key())
            .await
            .unwrap();
    assert_eq!(discovery::lookup(&ca, &SWARM, &c.table).await.unwrap(), 0);
    assert_eq!(
        discovery::register(&ca, &advert_of(&c, 1))
            .await
            .unwrap_err(),
        Status::BadRequest
    );
    // Without consent the rendezvous answers nothing.
    allowed.store(false, Ordering::SeqCst);
    assert_eq!(
        discovery::lookup(&br, &SWARM, &b.table).await.unwrap_err(),
        Status::Denied
    );
}

#[tokio::test]
async fn a_directory_cannot_invent_or_alter_peers() {
    // A fake directory answers a lookup with one tampered advert and one genuine one.
    let (fake, a, b) = (node(), node(), node());
    let good = advert_of(&a, 7);
    let mut bad = advert_of(&b, 7);
    let k = bad.len() - 30;
    bad[k] ^= 1;
    let mut payload = vec![0u8, 2];
    for w in [&bad, &good] {
        payload.extend_from_slice(&(w.len() as u16).to_be_bytes());
        payload.extend_from_slice(w);
        payload.push(0);
    }
    let answer = nexus_swarm::exchange::answer_ok(&payload);
    let ep = Arc::clone(&fake.ep);
    tokio::spawn(async move {
        while let Some(s) = ep.accept().await {
            let answer = answer.clone();
            tokio::spawn(async move {
                while let Some((_, reply)) = s.next_request().await {
                    let _ = reply.send(&answer).await;
                }
            });
        }
    });
    let me = node();
    let s = me
        .ep
        .connect(fake.ep.local_addr().unwrap(), fake.id.public_key())
        .await
        .unwrap();
    assert_eq!(discovery::lookup(&s, &SWARM, &me.table).await.unwrap(), 1);
    assert!(me.table.get(&a.id.public_key()).is_some());
    assert!(me.table.get(&b.id.public_key()).is_none());
}
