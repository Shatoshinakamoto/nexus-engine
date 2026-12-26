// =============================================================================
// File: crates/nexus-swarm/tests/manager_lab.rs
// Purpose: Swarm manager lab (peer swarm plan SWM-9): three managers join a model's swarm over real LAN multicast
//          and through a pinned rendezvous, fetch it from each other with no peer address typed, keep serving when
//          the first seeder leaves, leave a swarm whose model was deleted, and never exceed the disk cap.
// Inputs:  generated model files in a temporary folder; loopback UDP and multicast with TTL 1 (nothing leaves the
//          host).
// Security controls exercised: SWM-D3 (consent before start), SWM-D10 / CWE-400 (cumulative disk cap), CWE-295
//          (rendezvous key pinned in settings), SWM-SR-8 (directory answers verified).
// =============================================================================

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use nexus_swarm::capability::Capability;
use nexus_swarm::discovery::{self, Directory, PeerTable, LAN_GROUP_V4};
use nexus_swarm::exchange::ExchangeError;
use nexus_swarm::identity::NodeIdentity;
use nexus_swarm::manager::{ManagerConfig, ManagerError, SwarmManager};
use nexus_swarm::manifest::{self, Manifest, Range, Shard, SourceFormat};
use nexus_swarm::settings::{SwarmSettings, CONSENT_VERSION};
use nexus_swarm::transport::{EndpointOptions, SwarmEndpoint};
use sha2::{Digest, Sha256};

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nexus_mgr_lab_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// One 2 MiB model file with a few slices.
fn model(dir: &Path, seed: u8) -> (Manifest, Vec<PathBuf>) {
    let f: Vec<u8> = (0..2u32 << 20)
        .map(|i| (i.wrapping_mul(2654435761) >> 11) as u8 ^ seed)
        .collect();
    let path = dir.join("m.gguf");
    std::fs::write(&path, &f).unwrap();
    let shards = vec![Shard {
        bytes: f.len() as u64,
        sha256: Sha256::digest(&f).into(),
    }];
    let tensors = (0..4u64)
        .map(|b| {
            (
                format!("blk.{b}"),
                vec![Range {
                    shard: 0,
                    offset: b * 400_000,
                    len: 300_000,
                }],
            )
        })
        .collect();
    let m = manifest::build(
        SourceFormat::Gguf,
        [seed; 32],
        shards,
        tensors,
        |_, o, buf| {
            buf.copy_from_slice(&f[o as usize..o as usize + buf.len()]);
            Ok(())
        },
    )
    .unwrap();
    (m, vec![path])
}

/// Settings with consent given, lab-friendly limits and the given rendezvous list.
fn settings(rendezvous: Vec<String>, max_disk_mb: u64, lan: bool) -> SwarmSettings {
    let s = SwarmSettings {
        enabled: true,
        consent_version: CONSENT_VERSION,
        lan_listen: lan,
        // These labs upload slices, which is off by default.
        seed: true,
        rendezvous,
        max_disk_mb,
        ..Default::default()
    };
    s.validate().unwrap();
    s
}

async fn manager(tag: &str, s: SwarmSettings, lan_port: Option<u16>) -> SwarmManager {
    let id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let mut cfg = ManagerConfig::new(s, id, tmp(&format!("{tag}_state")));
    cfg.bind = "127.0.0.1:0".parse().unwrap();
    cfg.lan = lan_port.map(|p| (LAN_GROUP_V4, p));
    cfg.announce_every = Duration::from_millis(200);
    cfg.lab = true;
    SwarmManager::start(cfg).await.unwrap()
}

/// Wait until `m` has heard of a peer offering `swarm`.
async fn hears(m: &SwarmManager, swarm: &[u8; 32]) {
    for _ in 0..60 {
        if !m
            .peers()
            .offering(swarm, &Capability::ShareSlices, discovery::unix_now())
            .is_empty()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("no peer offering the swarm was heard");
}

fn lan_port() -> u16 {
    41_000 + (std::process::id() % 5000) as u16 * 2
}

#[tokio::test]
async fn three_managers_share_over_the_lan_and_leave() {
    let port = lan_port();
    let (dir_a, dir_b, dir_c) = (tmp("a"), tmp("b"), tmp("c"));
    let a = manager("a", settings(vec![], 64, true), Some(port)).await;
    let b = manager("b", settings(vec![], 64, true), Some(port)).await;
    let c = manager("c", settings(vec![], 64, true), Some(port)).await;
    let (m, files) = model(&dir_a, 1);
    let swarm = a.share(m.clone(), files).unwrap();
    assert_eq!(swarm, m.swarm_id());
    // B finds A on the LAN with no address typed, fetches the model and starts seeding it.
    hears(&b, &swarm).await;
    let r = b
        .fetch(swarm, &dir_b, vec!["m.gguf".into()], Duration::from_secs(5))
        .await
        .unwrap();
    assert!(r.complete);
    assert_eq!(
        std::fs::read(dir_b.join("m.gguf")).unwrap(),
        std::fs::read(dir_a.join("m.gguf")).unwrap()
    );
    assert_eq!(b.swarms(), vec![swarm]);
    assert_eq!(b.status().downloaded_bytes, m.total_bytes());
    // A leaves the network entirely; C still gets the model, from B.
    drop(a);
    for _ in 0..60 {
        let offering = c
            .peers()
            .offering(&swarm, &Capability::ShareSlices, discovery::unix_now());
        if offering
            .iter()
            .any(|p| p.advert.node == hex::decode(b.status().node_id).unwrap().as_slice())
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let r = c
        .fetch(swarm, &dir_c, vec!["m.gguf".into()], Duration::from_secs(2))
        .await
        .unwrap();
    assert!(r.complete);
    assert_eq!(
        std::fs::read(dir_c.join("m.gguf")).unwrap(),
        std::fs::read(dir_b.join("m.gguf")).unwrap()
    );
    // B's copy is deleted: B leaves that swarm and stops advertising it.
    std::fs::remove_file(dir_b.join("m.gguf")).unwrap();
    assert_eq!(b.leave_missing(), 1);
    assert!(b.swarms().is_empty());
    assert!(b.status().swarms.is_empty());
}

/// A rendezvous node: a plain endpoint serving a rendezvous directory.
fn rendezvous() -> (Arc<SwarmEndpoint>, String) {
    let id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let sw = nexus_swarm::capability::CapabilitySwitches {
        enabled: true,
        ..Default::default()
    };
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let ep = Arc::new(
        SwarmEndpoint::bind(
            sock,
            Arc::clone(&id),
            &sw,
            EndpointOptions {
                lab: true,
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let table = Arc::new(PeerTable::new(id.public_key(), 1000));
    let dir = Arc::new(Directory::new(table, true, || true));
    let e2 = Arc::clone(&ep);
    tokio::spawn(async move {
        while let Some(s) = e2.accept().await {
            tokio::spawn(discovery::serve_node_session(
                s,
                None,
                Some(Arc::clone(&dir)),
            ));
        }
    });
    let entry = format!("{}@{}", ep.node_id(), ep.local_addr().unwrap());
    (ep, entry)
}

#[tokio::test]
async fn rendezvous_introduces_managers_and_the_disk_cap_holds() {
    let (_r, entry) = rendezvous();
    let (dir_a, dir_b, dir_c) = (tmp("ra"), tmp("rb"), tmp("rc"));
    let a = manager("ra", settings(vec![entry.clone()], 64, false), None).await;
    let (m, files) = model(&dir_a, 2);
    let swarm = a.share(m.clone(), files).unwrap();
    a.refresh().await;
    // B knows only the rendezvous (pinned by key in its settings) and finds A through it.
    let b = manager("rb", settings(vec![entry.clone()], 64, false), None).await;
    let r = b
        .fetch(swarm, &dir_b, vec!["m.gguf".into()], Duration::from_secs(5))
        .await
        .unwrap();
    assert!(r.complete);
    // C's disk cap (1 MiB) is below the model's size: nothing is written.
    let c = manager("rc", settings(vec![entry.clone()], 1, false), None).await;
    let e = c
        .fetch(swarm, &dir_c, vec!["m.gguf".into()], Duration::from_secs(5))
        .await
        .unwrap_err();
    assert_eq!(e, ManagerError::Exchange(ExchangeError::TooLarge));
    assert!(!dir_c.join("m.gguf").exists());
    assert_eq!(c.status().downloaded_bytes, 0);
    // The cap is cumulative: with room for one model only, B cannot fetch a second one.
    let b2 = manager("rb2", settings(vec![entry.clone()], 3, false), None).await;
    let dir_b2 = tmp("rb2");
    assert!(
        b2.fetch(
            swarm,
            &dir_b2,
            vec!["m.gguf".into()],
            Duration::from_secs(5)
        )
        .await
        .unwrap()
        .complete
    );
    let (m2, files2) = model(&tmp("ra2"), 3);
    let swarm2 = a.share(m2, files2).unwrap();
    a.refresh().await;
    let e = b2
        .fetch(
            swarm2,
            &tmp("rb2b"),
            vec!["m.gguf".into()],
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
    assert_eq!(e, ManagerError::Exchange(ExchangeError::TooLarge));
}

#[tokio::test]
async fn a_manager_without_peers_says_so() {
    let m = manager("lonely", settings(vec![], 64, false), None).await;
    let e = m
        .fetch(
            [9; 32],
            &tmp("lonely_dl"),
            vec!["x.gguf".into()],
            Duration::from_millis(500),
        )
        .await
        .unwrap_err();
    assert_eq!(e, ManagerError::NoPeers);
}

/// RTM-19 (2026-12-12): with `advert_fit` on, the manager reads `<state>/fit-summary.json` and its adverts carry
/// the fit facts, narrowed to the swarms the advert lists (a row for a swarm it does not serve is dropped, so readers
/// never refuse the advert). With the switch off the key is absent (older readers refuse unknown keys).
#[tokio::test]
async fn advert_carries_fit_facts_only_when_switched_on() {
    use nexus_swarm::advert;
    let dir = tmp("fit_model");
    let (m, files) = model(&dir, 7);
    let swarm = m.swarm_id();
    let summary = serde_json::json!({
        "card": "ab".repeat(32),
        "bw_mb_s": 38_900,
        "ram_gib": 16,
        "decode": [
            {"swarm": hex::encode(swarm), "milli_tok_s": 23_000},
            {"swarm": "cd".repeat(32), "milli_tok_s": 5_000},
        ],
    });
    for on in [true, false] {
        let mut s = settings(vec![], 64, false);
        s.advert_fit = on;
        let id = Arc::new(NodeIdentity::ephemeral().unwrap());
        let state = tmp(&format!("fit_state_{on}"));
        std::fs::write(
            state.join("fit-summary.json"),
            serde_json::to_vec(&summary).unwrap(),
        )
        .unwrap();
        let mut cfg = ManagerConfig::new(s, id, state);
        cfg.bind = "127.0.0.1:0".parse().unwrap();
        cfg.lab = true;
        let mgr = SwarmManager::start(cfg).await.unwrap();
        mgr.share(m.clone(), files.clone()).unwrap();
        let ad = advert::verify(&mgr.advert().expect("advert"), discovery::unix_now()).unwrap();
        if on {
            let fit = ad.fit.expect("fit facts in the advert");
            assert_eq!(fit.bw_mb_s, 38_900);
            assert_eq!(
                fit.decode,
                vec![(swarm, 23_000)],
                "row for an unlisted swarm must be dropped"
            );
        } else {
            assert!(ad.fit.is_none());
        }
        mgr.stop();
    }
}
