// =============================================================================
// File: crates/nexus-runtime/tests/swarm_real_model.rs
// Purpose: Real-model swarm check (peer swarm plan SWM-13): a real GGUF model is shared by one swarm manager and
//          downloaded by another, once over a direct session and once through a NEXUS relay only; the downloaded
//          file must be byte-identical, hash to the same swarm id, and generate exactly the same tokens natively as
//          the original. Opt-in: runs only when NEXUS_SWARM_REAL_GGUF names a GGUF file (it is not in the
//          repository; tens of MB to GB), otherwise every test returns at once.
// Inputs:  NEXUS_SWARM_REAL_GGUF (absolute path to a .gguf, read only); loopback UDP only (lab mode, nothing leaves
//          the host); temporary folders under CARGO_TARGET_TMPDIR.
// Security controls exercised: SWM-D4 / SWM-SR-6 (content addressing: swarm id from the manifest, slices and whole
//          file verified), SWM-SR-4 (relay sees ciphertext only: the run counts forwarded bytes, the lab test in
//          nexus-swarm checks the marker), CWE-22 (plain output names only).
// Dependencies: nexus-swarm (workspace), tokio, sha2 (already in the workspace).
// =============================================================================

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nexus_runtime::swarm_manifest::{gguf_manifest, SWARM_SLICE_BYTES};
use nexus_runtime::{GenParams, NexusEngine};
use nexus_swarm::capability::CapabilitySwitches;
use nexus_swarm::discovery::{self, Directory, PeerTable};
use nexus_swarm::identity::NodeIdentity;
use nexus_swarm::manager::{ManagerConfig, SwarmManager};
use nexus_swarm::relay::{RelayLimits, RelayServer};
use nexus_swarm::settings::{SwarmSettings, CONSENT_VERSION};
use nexus_swarm::transport::{EndpointOptions, SwarmEndpoint};
use sha2::{Digest, Sha256};

/// The model to share, or `None` (test skipped) when the variable is unset.
fn real_gguf() -> Option<PathBuf> {
    let p = PathBuf::from(std::env::var_os("NEXUS_SWARM_REAL_GGUF")?);
    // SECURITY: only an existing regular .gguf file is used (CWE-20).
    (p.is_file() && p.extension().is_some_and(|e| e == "gguf")).then_some(p)
}

fn tmp(tag: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("swarm_real_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn sha_file(p: &Path) -> [u8; 32] {
    let mut f = std::fs::File::open(p).unwrap();
    let mut h = Sha256::new();
    std::io::copy(&mut f, &mut h).unwrap();
    h.finalize().into()
}

fn lab_endpoint() -> Arc<SwarmEndpoint> {
    let sw = CapabilitySwitches {
        enabled: true,
        ..Default::default()
    };
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    Arc::new(
        SwarmEndpoint::bind(
            sock,
            Arc::new(NodeIdentity::ephemeral().unwrap()),
            &sw,
            EndpointOptions {
                lab: true,
                ..Default::default()
            },
        )
        .unwrap(),
    )
}

fn pin(ep: &SwarmEndpoint) -> String {
    format!("{}@{}", ep.node_id(), ep.local_addr().unwrap())
}

async fn manager(
    tag: &str,
    rendezvous: &str,
    relays: Vec<String>,
    relay_only: bool,
) -> SwarmManager {
    let s = SwarmSettings {
        enabled: true,
        consent_version: CONSENT_VERSION,
        lan_listen: false,
        // The test uploads slices, which is off by default.
        seed: true,
        rendezvous: vec![rendezvous.to_string()],
        relays,
        max_disk_mb: 8 * 1024,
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
    cfg.announce_every = Duration::from_millis(300);
    cfg.lab = true;
    cfg.relay_only = relay_only;
    SwarmManager::start(cfg).await.unwrap()
}

/// Greedy tokens for a fixed prompt (same parameters for both files).
fn tokens(path: &Path) -> Vec<u32> {
    let engine = NexusEngine::load(path, None).unwrap();
    let params = GenParams {
        max_tokens: 12,
        temperature: 0.0,
        ..Default::default()
    };
    engine
        .generate("The capital of France is", &params, |_, _| true)
        .unwrap()
        .token_ids
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_gguf_is_shared_directly_and_through_a_relay() {
    let Some(src) = real_gguf() else {
        eprintln!("skipped: set NEXUS_SWARM_REAL_GGUF to a .gguf file");
        return;
    };
    let size = std::fs::metadata(&src).unwrap().len();
    let name = src.file_name().unwrap().to_string_lossy().to_string();
    // The same swarm id the runtime's swarm node computes for this file.
    let t = Instant::now();
    let m = gguf_manifest(&src, SWARM_SLICE_BYTES, None).unwrap();
    let swarm = m.swarm_id();
    eprintln!(
        "manifest: {} slices, {:.1} s",
        m.slices.len(),
        t.elapsed().as_secs_f64()
    );

    // Rendezvous for discovery and a relay for the data path when direct dials are off.
    let rv = lab_endpoint();
    let table = Arc::new(PeerTable::new(
        hex::decode(rv.node_id()).unwrap().try_into().unwrap(),
        1000,
    ));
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
    let relay_ep = lab_endpoint();
    let relay = RelayServer::new(RelayLimits {
        node_bytes_per_sec: 512 << 20,
        max_bytes_per_splice: 64 << 30,
        ..Default::default()
    });
    tokio::spawn(Arc::clone(&relay).serve(Arc::clone(&relay_ep)));
    let (rv_pin, relay_pin) = (pin(&rv), pin(&relay_ep));

    // A seeds the real file.
    let a = manager("a", &rv_pin, vec![relay_pin.clone()], false).await;
    assert_eq!(a.share(m, vec![src.clone()]).unwrap(), swarm);
    a.refresh().await;
    let want = sha_file(&src);
    let want_tokens = tokens(&src);
    assert!(!want_tokens.is_empty());

    // B: direct sessions.
    let b = manager("b", &rv_pin, vec![], false).await;
    let dest_b = tmp("b_models");
    let t = Instant::now();
    let r = b
        .fetch(swarm, &dest_b, vec![name.clone()], Duration::from_secs(20))
        .await
        .unwrap();
    let direct_s = t.elapsed().as_secs_f64();
    assert!(r.complete, "direct fetch incomplete");
    assert_eq!(sha_file(&dest_b.join(&name)), want, "direct copy differs");

    // C: relay only (direct dials off in lab mode). Wait until A and C are registered at the relay.
    let c = manager("c", &rv_pin, vec![relay_pin], true).await;
    for _ in 0..100 {
        if a.status().relay_connected && c.status().relay_connected {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        a.status().relay_connected && c.status().relay_connected,
        "not registered at the relay"
    );
    let dest_c = tmp("c_models");
    let t = Instant::now();
    let r = c
        .fetch(swarm, &dest_c, vec![name.clone()], Duration::from_secs(20))
        .await
        .unwrap();
    let relay_s = t.elapsed().as_secs_f64();
    assert!(r.complete, "relayed fetch incomplete");
    let copy = dest_c.join(&name);
    assert_eq!(sha_file(&copy), want, "relayed copy differs");
    let counters = relay.counters();
    assert!(
        counters.bytes_forwarded >= size,
        "the relay did not carry the file: {counters:?}"
    );

    // The downloaded copy is the same model: same swarm id and the same tokens natively.
    assert_eq!(
        gguf_manifest(&copy, SWARM_SLICE_BYTES, None)
            .unwrap()
            .swarm_id(),
        swarm
    );
    assert_eq!(
        tokens(&copy),
        want_tokens,
        "the downloaded model generates different tokens"
    );
    eprintln!(
        "RESULT file_bytes={size} direct_s={direct_s:.2} relay_s={relay_s:.2} direct_MiBps={:.1} relay_MiBps={:.1} relay_bytes_forwarded={} tokens={}",
        size as f64 / 1048576.0 / direct_s,
        size as f64 / 1048576.0 / relay_s,
        counters.bytes_forwarded,
        want_tokens.len()
    );
    for d in [dest_b, dest_c] {
        let _ = std::fs::remove_dir_all(d);
    }
}
