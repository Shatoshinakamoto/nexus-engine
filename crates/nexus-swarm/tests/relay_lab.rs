// =============================================================================
// File: crates/nexus-swarm/tests/relay_lab.rs
// Purpose: Relay lab (peer swarm plan SWM-12): two nodes that talk only through a NEXUS relay get an authenticated
//          session; the relay sees ciphertext only (a marker in the payload never appears in the bytes it forwards);
//          quotas (byte cap per splice, per-node rate, splices per node) hold; unknown targets and untrusted callers
//          are refused.
// Inputs:  loopback UDP only (lab mode); random payloads from the OS CSPRNG.
// Security controls exercised: SWM-SR-4 / NIST SC-8 (relay sees ciphertext only), NIST IA-3 / CWE-300 (callee key
//          pinned end to end), CWE-290 (callee checks the caller key from the inner handshake), CWE-770 (quotas).
// =============================================================================

use std::collections::HashSet;
use std::net::UdpSocket;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nexus_swarm::capability::CapabilitySwitches;
use nexus_swarm::discovery::{self, Directory, PeerTable};
use nexus_swarm::identity::NodeIdentity;
use nexus_swarm::manager::{ManagerConfig, SwarmManager};
use nexus_swarm::manifest::{self, Range, Shard, SourceFormat};
use nexus_swarm::relay::{self, RelayError, RelayLimits, RelayListener, RelayServer};
use nexus_swarm::settings::{SwarmSettings, CONSENT_VERSION};
use nexus_swarm::transport::{EndpointOptions, PeerPolicy, Session, SwarmEndpoint};
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};

fn endpoint(policy: PeerPolicy) -> Arc<SwarmEndpoint> {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sw = CapabilitySwitches {
        enabled: true,
        ..Default::default()
    };
    let opts = EndpointOptions {
        lab: true,
        policy,
        ..Default::default()
    };
    Arc::new(
        SwarmEndpoint::bind(
            sock,
            Arc::new(NodeIdentity::ephemeral().unwrap()),
            &sw,
            opts,
        )
        .unwrap(),
    )
}

fn key(ep: &SwarmEndpoint) -> [u8; 32] {
    hex::decode(ep.node_id()).unwrap().try_into().unwrap()
}

fn random(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    SystemRandom::new().fill(&mut v).unwrap();
    v
}

struct Lab {
    server: Arc<RelayServer>,
    relay: Arc<SwarmEndpoint>,
}

fn relay(limits: RelayLimits) -> Lab {
    let ep = endpoint(PeerPolicy::AnyAuthenticated);
    let server = RelayServer::new(limits);
    tokio::spawn(Arc::clone(&server).serve(Arc::clone(&ep)));
    Lab { server, relay: ep }
}

impl Lab {
    async fn session(&self, from: &SwarmEndpoint) -> Session {
        from.connect(self.relay.local_addr().unwrap(), key(&self.relay))
            .await
            .unwrap()
    }
}

/// Register `ep` at the relay and answer every relayed request with the request reversed.
async fn echo_node(lab: &Lab, ep: &Arc<SwarmEndpoint>) -> (Session, Arc<RelayListener>) {
    let s = lab.session(ep).await;
    relay::listen(&s).await.unwrap();
    let l = Arc::new(RelayListener::start(s.clone(), Arc::clone(ep)).unwrap());
    let l2 = Arc::clone(&l);
    tokio::spawn(async move {
        while let Some(sess) = l2.accept().await {
            tokio::spawn(async move {
                while let Some((mut msg, reply)) = sess.next_request().await {
                    msg.reverse();
                    let _ = reply.send(&msg).await;
                }
            });
        }
    });
    (s, l)
}

#[tokio::test]
async fn relay_forwards_ciphertext_only() {
    let lab = relay(RelayLimits::default());
    let (tx, rx) = std::sync::mpsc::channel();
    lab.server.set_lab_tap(tx);
    let (a, b) = (
        endpoint(PeerPolicy::AnyAuthenticated),
        endpoint(PeerPolicy::AnyAuthenticated),
    );
    let _b = echo_node(&lab, &b).await;
    let ra = lab.session(&a).await;
    let sess = relay::connect(&ra, &a, key(&b), Duration::from_secs(5))
        .await
        .unwrap();
    assert!(sess.is_relayed());
    assert_eq!(
        sess.peer_key(),
        key(&b),
        "the callee's key is proven end to end"
    );
    assert_eq!(
        sess.remote_address(),
        lab.relay.local_addr().unwrap(),
        "only the relay's address is learned"
    );
    // A prompt-like payload with an incompressible marker: plaintext would show the marker byte for byte.
    let marker = random(48);
    let mut payload = random(20_000);
    payload[5_000..5_048].copy_from_slice(&marker);
    let answer = sess.request(&payload).await.unwrap();
    let mut want = payload.clone();
    want.reverse();
    assert_eq!(answer, want);
    // Several requests in flight on one relayed session.
    let mut jobs = Vec::new();
    for i in 0..10u8 {
        let s = sess.clone();
        jobs.push(tokio::spawn(async move {
            s.request(&[i; 100]).await.unwrap() == vec![i; 100]
        }));
    }
    for j in jobs {
        assert!(j.await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let seen: Vec<u8> = rx.try_iter().flatten().collect();
    assert!(
        seen.len() > 2 * payload.len(),
        "the relay forwarded the traffic ({} bytes)",
        seen.len()
    );
    assert!(
        !seen.windows(marker.len()).any(|w| w == marker.as_slice()),
        "the relay saw plaintext"
    );
    let mut rev = marker.clone();
    rev.reverse();
    assert!(
        !seen.windows(rev.len()).any(|w| w == rev.as_slice()),
        "the relay saw the plaintext answer"
    );
    let c = lab.server.counters();
    assert_eq!((c.listeners, c.splices), (1, 1));
    assert!(c.bytes_forwarded as usize >= seen.len());
}

#[tokio::test]
async fn unknown_targets_and_untrusted_callers_are_refused() {
    let lab = relay(RelayLimits::default());
    let a = endpoint(PeerPolicy::AnyAuthenticated);
    let ra = lab.session(&a).await;
    // Nobody listens for this key.
    assert_eq!(
        relay::connect(&ra, &a, [9; 32], Duration::from_secs(3))
            .await
            .unwrap_err(),
        RelayError::NotFound
    );
    // A callee in trusted-only mode refuses an untrusted caller.
    let trusted: HashSet<[u8; 32]> = [[7; 32]].into_iter().collect();
    let b = endpoint(PeerPolicy::Only(trusted));
    let _b = echo_node(&lab, &b).await;
    let e = relay::connect(&ra, &a, key(&b), Duration::from_secs(3))
        .await
        .unwrap_err();
    assert!(
        matches!(e, RelayError::Refused | RelayError::Handshake),
        "{e:?}"
    );
    // Calling oneself through the relay is a bad request.
    let _a = echo_node(&lab, &a).await;
    assert_eq!(
        relay::connect(&ra, &a, key(&a), Duration::from_secs(3))
            .await
            .unwrap_err(),
        RelayError::BadAnswer
    );
    let c = lab.server.counters();
    assert!(c.not_found >= 1 && c.bad_requests >= 1, "{c:?}");
}

#[tokio::test]
async fn relay_quotas_hold() {
    let lab = relay(RelayLimits {
        max_bytes_per_splice: 256 << 10,
        node_bytes_per_sec: 256 << 10,
        max_splices_per_node: 2,
        ..Default::default()
    });
    let (a, b) = (
        endpoint(PeerPolicy::AnyAuthenticated),
        endpoint(PeerPolicy::AnyAuthenticated),
    );
    let _b = echo_node(&lab, &b).await;
    let ra = lab.session(&a).await;
    // Rate: 200 KiB out and 200 KiB back at 256 KiB/s per node with a 256 KiB burst: allowed, but not instant
    // for a second round.
    let s1 = relay::connect(&ra, &a, key(&b), Duration::from_secs(5))
        .await
        .unwrap();
    let t = Instant::now();
    s1.request(&random(100 << 10)).await.unwrap();
    // Byte cap: the next large request pushes the splice past 256 KiB and the relay cuts it.
    assert!(s1.request(&random(200 << 10)).await.is_err(), "byte cap");
    assert!(t.elapsed() < Duration::from_secs(10));
    // Splices per node: two at once, the third refused.
    let s2 = relay::connect(&ra, &a, key(&b), Duration::from_secs(5))
        .await
        .unwrap();
    let s3 = relay::connect(&ra, &a, key(&b), Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(
        relay::connect(&ra, &a, key(&b), Duration::from_secs(5))
            .await
            .unwrap_err(),
        RelayError::Refused
    );
    drop((s1, s2, s3));
    let c = lab.server.counters();
    assert!(c.cut_byte_cap >= 1 && c.refused_quota >= 1, "{c:?}");
    // Rate limit: 600 KiB through one node at 256 KiB/s takes well over a second.
    let lab2 = relay(RelayLimits {
        node_bytes_per_sec: 256 << 10,
        ..Default::default()
    });
    let _b2 = echo_node(&lab2, &b).await;
    let ra2 = lab2.session(&a).await;
    let s = relay::connect(&ra2, &a, key(&b), Duration::from_secs(5))
        .await
        .unwrap();
    let t = Instant::now();
    s.request(&random(600 << 10)).await.unwrap();
    assert!(
        t.elapsed() >= Duration::from_millis(1200),
        "rate limit: {:?}",
        t.elapsed()
    );
}

fn pin(ep: &SwarmEndpoint) -> String {
    format!("{}@{}", ep.node_id(), ep.local_addr().unwrap())
}

fn tmp(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("nexus_relay_lab_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

async fn relay_only_manager(tag: &str, rendezvous: &str, relay: &str) -> SwarmManager {
    relay_only_manager_with(tag, rendezvous, relay, false).await
}

async fn relay_only_manager_with(
    tag: &str,
    rendezvous: &str,
    relay: &str,
    share_nxu: bool,
) -> SwarmManager {
    let s = SwarmSettings {
        enabled: true,
        // The lab uploads slices, which is off by default.
        seed: true,
        share_nxu,
        consent_version: CONSENT_VERSION,
        lan_listen: false,
        rendezvous: vec![rendezvous.to_string()],
        relays: vec![relay.to_string()],
        ..Default::default()
    };
    s.validate().unwrap();
    let mut cfg = ManagerConfig::new(
        s,
        Arc::new(NodeIdentity::ephemeral().unwrap()),
        tmp(&format!("{tag}_state")),
    );
    cfg.bind = "127.0.0.1:0".parse().unwrap();
    cfg.lan = None;
    cfg.announce_every = Duration::from_millis(200);
    cfg.lab = true;
    // Lab: no direct dials, so the fetch below can only work through the relay.
    cfg.relay_only = true;
    SwarmManager::start(cfg).await.unwrap()
}

#[tokio::test]
async fn managers_fetch_a_model_through_the_relay() {
    // Rendezvous for discovery, relay for the data path.
    let rv = endpoint(PeerPolicy::AnyAuthenticated);
    let table = Arc::new(PeerTable::new(key(&rv), 1000));
    let dir = Arc::new(Directory::new(table, true, || true));
    let rv2 = Arc::clone(&rv);
    tokio::spawn(async move {
        while let Some(s) = rv2.accept().await {
            tokio::spawn(discovery::serve_node_session(
                s,
                None,
                Some(Arc::clone(&dir)),
            ));
        }
    });
    let lab = relay(RelayLimits::default());
    let (rv_pin, relay_pin) = (pin(&rv), pin(&lab.relay));
    let a = relay_only_manager("a", &rv_pin, &relay_pin).await;
    let b = relay_only_manager("b", &rv_pin, &relay_pin).await;
    // A 1 MiB model shared by A (random bytes, so compression cannot hide whether the data went through the relay).
    let f = random(1 << 20);
    let da = tmp("a_model");
    std::fs::write(da.join("m.gguf"), &f).unwrap();
    let shards = vec![Shard {
        bytes: f.len() as u64,
        sha256: Sha256::digest(&f).into(),
    }];
    let tensors = vec![(
        "blk.0".to_string(),
        vec![Range {
            shard: 0,
            offset: 0,
            len: 600_000,
        }],
    )];
    let m = manifest::build(SourceFormat::Gguf, [3; 32], shards, tensors, |_, o, buf| {
        buf.copy_from_slice(&f[o as usize..o as usize + buf.len()]);
        Ok(())
    })
    .unwrap();
    let swarm = a.share(m, vec![da.join("m.gguf")]).unwrap();
    // Both register at the relay; A registers its advert at the rendezvous.
    for _ in 0..50 {
        if a.status().relay_connected && b.status().relay_connected {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(a.status().relay_connected && b.status().relay_connected);
    a.refresh().await;
    let dest = tmp("b_dest");
    let r = b
        .fetch(swarm, &dest, vec!["m.gguf".into()], Duration::from_secs(10))
        .await
        .unwrap();
    assert!(r.complete);
    assert_eq!(std::fs::read(dest.join("m.gguf")).unwrap(), f);
    let c = lab.server.counters();
    assert!(c.splices >= 1 && c.bytes_forwarded > 1 << 20, "{c:?}");
    // The desktop peer list (SWM-10) shows A to B, capped.
    let a_id: [u8; 32] = hex::decode(a.endpoint().node_id())
        .unwrap()
        .try_into()
        .unwrap();
    let live = b.peers().live(discovery::unix_now(), 1);
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].advert.node, a_id);
}

/// SWM-14 / NT-08 relay half: training updates (`.nxz` blobs on a base model's topic) travel between two nodes that
/// cannot reach each other directly, found through the rendezvous and carried through the relay as ciphertext. The
/// blob is random bytes, so the relay's byte counter shows it went through; it arrives byte-identical, once.
#[tokio::test]
async fn training_updates_travel_through_the_relay() {
    let rv = endpoint(PeerPolicy::AnyAuthenticated);
    let table = Arc::new(PeerTable::new(key(&rv), 1000));
    let dir = Arc::new(Directory::new(table, true, || true));
    let rv2 = Arc::clone(&rv);
    tokio::spawn(async move {
        while let Some(s) = rv2.accept().await {
            tokio::spawn(discovery::serve_node_session(
                s,
                None,
                Some(Arc::clone(&dir)),
            ));
        }
    });
    let lab = relay(RelayLimits::default());
    let (rv_pin, relay_pin) = (pin(&rv), pin(&lab.relay));
    let a = relay_only_manager_with("ta", &rv_pin, &relay_pin, true).await;
    let b = relay_only_manager_with("tb", &rv_pin, &relay_pin, true).await;
    for _ in 0..50 {
        if a.status().relay_connected && b.status().relay_connected {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(a.status().relay_connected && b.status().relay_connected);
    let base = [0x42u8; 32];
    let blob = random(3 << 20);
    let sha = a.publish_blob(base, blob.clone()).unwrap();
    let mut rx = b.subscribe_blobs(base).unwrap();
    // A registers its advert (with the topic) at the rendezvous; B looks the topic up there on its next round.
    a.refresh().await;
    b.refresh().await;
    let got = tokio::time::timeout(Duration::from_secs(30), rx.recv())
        .await
        .expect("the update within 30 s")
        .expect("channel open");
    assert_eq!(got.sha256, sha);
    assert!(got.bytes == blob, "byte-identical through the relay");
    let a_id: [u8; 32] = hex::decode(a.endpoint().node_id())
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(got.from_node, a_id);
    let c = lab.server.counters();
    assert!(c.splices >= 1 && c.bytes_forwarded > 3 << 20, "{c:?}");
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(rx.try_recv().is_err(), "each update once");
}
