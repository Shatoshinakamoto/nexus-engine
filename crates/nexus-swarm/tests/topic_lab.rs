// =============================================================================
// File: crates/nexus-swarm/tests/topic_lab.rs
// Purpose: Blob topic lab (peer swarm plan SWM-14, transport half): three managers on real LAN multicast; one
//          publishes a multi-chunk training update on a base model's topic, the others receive it once, verified,
//          with the sender's node key; a peer that serves bytes not matching their hash gets strikes until it is
//          refused; nothing flows without the `share_nxu` switch.
// Inputs:  loopback UDP and LAN multicast with TTL 1 only.
// Security controls exercised: CWE-345 (SHA-256 before delivery), SWM-SR-6 (strikes), SWM-D3 / SWM-SR-7
//          (`share_nxu` off by default).
// =============================================================================

use std::sync::Arc;
use std::time::Duration;

use nexus_swarm::advert::{self, ModelEntry};
use nexus_swarm::capability::{Capability, CapabilitySwitches};
use nexus_swarm::discovery::{self, LAN_GROUP_V4};
use nexus_swarm::exchange::answer_ok;
use nexus_swarm::identity::NodeIdentity;
use nexus_swarm::manager::{ManagerConfig, ManagerError, SwarmManager};
use nexus_swarm::settings::{SwarmSettings, CONSENT_VERSION};
use nexus_swarm::topic::{self, TYPE_GET, TYPE_HAVE};
use nexus_swarm::transport::{EndpointOptions, SwarmEndpoint};
use sha2::{Digest, Sha256};

const BASE: [u8; 32] = [0x42; 32];

async fn manager(tag: &str, share_nxu: bool, lan_port: Option<u16>) -> SwarmManager {
    let s = SwarmSettings {
        enabled: true,
        consent_version: CONSENT_VERSION,
        lan_listen: lan_port.is_some(),
        share_nxu,
        ..Default::default()
    };
    let id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let dir = std::env::temp_dir().join(format!("nexus_topic_lab_{tag}_{}", std::process::id()));
    let mut cfg = ManagerConfig::new(s, id, dir);
    cfg.bind = "127.0.0.1:0".parse().unwrap();
    cfg.lan = lan_port.map(|p| (LAN_GROUP_V4, p));
    cfg.announce_every = Duration::from_millis(200);
    cfg.lab = true;
    SwarmManager::start(cfg).await.unwrap()
}

fn lan_port() -> u16 {
    43_000 + (std::process::id() % 5000) as u16 * 2
}

async fn recv(rx: &mut tokio::sync::mpsc::Receiver<topic::ReceivedBlob>) -> topic::ReceivedBlob {
    tokio::time::timeout(Duration::from_secs(15), rx.recv())
        .await
        .expect("a blob within 15 s")
        .expect("channel open")
}

#[tokio::test]
async fn a_published_update_reaches_every_subscriber_once_verified() {
    let port = lan_port();
    let a = manager("a", true, Some(port)).await;
    let b = manager("b", true, Some(port)).await;
    let c = manager("c", true, Some(port)).await;
    // 9 MiB: three chunks.
    let blob: Vec<u8> = (0..9u32 << 20)
        .map(|i| (i.wrapping_mul(2654435761) >> 9) as u8)
        .collect();
    let sha = a.publish_blob(BASE, blob.clone()).unwrap();
    assert_eq!(sha, <[u8; 32]>::from(Sha256::digest(&blob)));
    let mut rb = b.subscribe_blobs(BASE).unwrap();
    let mut rc = c.subscribe_blobs(BASE).unwrap();
    let mut ra = a.subscribe_blobs(BASE).unwrap();
    let a_key = hex::decode(a.status().node_id).unwrap();
    for rx in [&mut rb, &mut rc] {
        let got = recv(rx).await;
        assert_eq!(got.sha256, sha);
        assert_eq!(got.from_node.as_slice(), a_key.as_slice());
        assert!(got.bytes == blob);
    }
    // A second update arrives too; the first is not delivered again; A never gets its own.
    let blob2 = vec![7u8; 1000];
    let sha2 = a.publish_blob(BASE, blob2).unwrap();
    assert_eq!(recv(&mut rb).await.sha256, sha2);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(rb.try_recv().is_err(), "each blob once");
    assert!(ra.try_recv().is_err(), "own blobs are not delivered back");
}

#[tokio::test]
async fn nothing_flows_without_share_nxu() {
    let m = manager("off", false, None).await;
    assert_eq!(
        m.publish_blob(BASE, vec![1]).unwrap_err(),
        ManagerError::Disabled
    );
    assert_eq!(m.subscribe_blobs(BASE).unwrap_err(), ManagerError::Disabled);
}

#[tokio::test]
async fn a_peer_serving_bad_bytes_is_struck_out() {
    // The liar's have-list names a real blob, but every chunk it sends is altered.
    let liar_id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let sw = CapabilitySwitches {
        enabled: true,
        share_nxu: true,
        ..Default::default()
    };
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let ep = Arc::new(
        SwarmEndpoint::bind(
            sock,
            Arc::clone(&liar_id),
            &sw,
            EndpointOptions {
                lab: true,
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let good = vec![3u8; 5000];
    let sha: [u8; 32] = Sha256::digest(&good).into();
    let ep2 = Arc::clone(&ep);
    tokio::spawn(async move {
        while let Some(s) = ep2.accept().await {
            tokio::spawn(async move {
                while let Some((req, reply)) = s.next_request().await {
                    let ans = match req.get(1).copied() {
                        Some(TYPE_HAVE) => {
                            let mut p = 1u16.to_be_bytes().to_vec();
                            p.extend_from_slice(&sha);
                            p.extend_from_slice(&5000u64.to_be_bytes());
                            answer_ok(&p)
                        }
                        Some(TYPE_GET) => {
                            let len = u32::from_be_bytes(req[74..78].try_into().unwrap()) as usize;
                            answer_ok(&vec![4u8; len])
                        }
                        _ => vec![3],
                    };
                    let _ = reply.send(&ans).await;
                }
            });
        }
    });
    let me = manager("victim", true, None).await;
    let models = [ModelEntry {
        swarm: topic::topic_id(&BASE),
        caps: vec![Capability::ShareNxu],
    }];
    let ad = advert::build(
        &liar_id,
        1,
        discovery::unix_now(),
        120,
        &[ep.local_addr().unwrap()],
        &models,
        &sw,
    )
    .unwrap();
    me.peers().accept(&ad, None, discovery::unix_now()).unwrap();
    let mut rx = me.subscribe_blobs(BASE).unwrap();
    for _ in 0..50 {
        if me.status().banned_peers == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        me.status().banned_peers,
        1,
        "three bad blobs and the liar is refused"
    );
    assert!(rx.try_recv().is_err(), "nothing unverified is delivered");
}
