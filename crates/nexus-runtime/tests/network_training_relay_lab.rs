// =============================================================================
// File: crates/nexus-runtime/tests/network_training_relay_lab.rs
// Purpose: Roadmap NT-08 (relay half) and NT-10 (proof-of-work on adverts), over the real NEXUS swarm transport in
//          lab mode. Two nodes that may NOT dial each other directly (`relay_only`) find each other through a NEXUS
//          rendezvous and exchange signed training updates through a NEXUS relay, which forwards only end-to-end
//          encrypted bytes. Both nodes carry a proof-of-work stamp and require one from peers; a third node without
//          a stamp is ignored by them. Node B quarantines and verifies A's update against its own base.
// Inputs/Outputs: loopback UDP only, a tiny safetensors base and keys in a per-test temp folder; no internet.
// Security controls exercised: SWM-SR-4 / NIST SC-8 (relay sees ciphertext only), CWE-345 / CWE-347 (full verify
//   before use), NT-06 require_dp, NT-10 Sybil cost per identity (min_peer_work_bits), CWE-770.
// Dependencies: nexus_runtime, nexus_swarm (workspace crates), tokio, hex.
// =============================================================================

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use nexus_runtime::media_signing::SigningKey;
use nexus_runtime::native_io::{encode, write_streaming, Dt, PlannedTensor};
use nexus_runtime::network_training::{pack_for_wire, Inbox, NetworkPolicy, Verdict};
use nexus_runtime::nxu::{
    self, AdapterTensor, BaseRef, BaseView, SafetensorsBase, SignRequest, Stats,
};
use nexus_swarm::capability::CapabilitySwitches;
use nexus_swarm::discovery::{self, Directory, PeerTable};
use nexus_swarm::identity::NodeIdentity;
use nexus_swarm::manager::{ManagerConfig, SwarmManager};
use nexus_swarm::relay::{RelayLimits, RelayServer};
use nexus_swarm::settings::{SwarmSettings, CONSENT_VERSION};
use nexus_swarm::topic::ReceivedBlob;
use nexus_swarm::transport::{EndpointOptions, PeerPolicy, SwarmEndpoint};

const OUT: usize = 8;
const INP: usize = 6;
const T: [&str; 2] = [
    "model.layers.0.self_attn.q_proj.weight",
    "model.layers.0.mlp.down_proj.weight",
];
const WORK: u8 = 12;

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn endpoint() -> Arc<SwarmEndpoint> {
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let sw = CapabilitySwitches {
        enabled: true,
        ..Default::default()
    };
    let opts = EndpointOptions {
        lab: true,
        policy: PeerPolicy::AnyAuthenticated,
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

fn pin(ep: &SwarmEndpoint) -> String {
    format!("{}@{}", ep.node_id(), ep.local_addr().unwrap())
}

async fn node(
    dir: &Path,
    tag: &str,
    rv: &str,
    relay: &str,
    stamp: bool,
    require: bool,
) -> SwarmManager {
    let s = SwarmSettings {
        enabled: true,
        consent_version: CONSENT_VERSION,
        lan_listen: false,
        share_nxu: true,
        rendezvous: vec![rv.to_string()],
        relays: vec![relay.to_string()],
        advert_work_bits: if stamp { WORK } else { 0 },
        min_peer_work_bits: if require { WORK } else { 0 },
        ..Default::default()
    };
    s.validate().unwrap();
    let mut cfg = ManagerConfig::new(
        s,
        Arc::new(NodeIdentity::ephemeral().unwrap()),
        dir.join(format!("{tag}-state")),
    );
    cfg.bind = "127.0.0.1:0".parse().unwrap();
    cfg.lan = None;
    cfg.announce_every = Duration::from_millis(200);
    cfg.lab = true;
    // Lab: no direct dials, so every byte between nodes must go through the relay.
    cfg.relay_only = true;
    SwarmManager::start(cfg).await.unwrap()
}

fn base(d: &Path) -> SafetensorsBase {
    let p = d.join("base.safetensors");
    let plan: Vec<PlannedTensor> = T
        .iter()
        .map(|n| PlannedTensor {
            name: n.to_string(),
            dtype: Dt::F32,
            shape: vec![OUT, INP],
        })
        .collect();
    write_streaming(&p, &[], &plan, 1 << 20, |_, _| {
        Ok(encode(Dt::F32, &[1.0; OUT * INP]))
    })
    .unwrap();
    SafetensorsBase::open(&p, None, Some("llama".into())).unwrap()
}

fn update(k: &SigningKey, b: &SafetensorsBase, seed: u32, dp: Option<u64>) -> Vec<u8> {
    let mut t = Vec::new();
    for (j, name) in T.iter().enumerate() {
        let stem = name.strip_suffix(".weight").unwrap();
        let a: Vec<f32> = (0..2 * INP)
            .map(|i| (((i as u32 + seed + j as u32) % 5) as f32 - 2.0) * 0.01)
            .collect();
        let bb: Vec<f32> = (0..OUT * 2)
            .map(|i| (((i as u32 + seed) % 3) as f32 - 1.0) * 0.01)
            .collect();
        t.push(AdapterTensor {
            name: format!("{stem}.lora_A.weight"),
            dtype: Dt::F32,
            shape: vec![2, INP],
            data: encode(Dt::F32, &a),
        });
        t.push(AdapterTensor {
            name: format!("{stem}.lora_B.weight"),
            dtype: Dt::F32,
            shape: vec![OUT, 2],
            data: encode(Dt::F32, &bb),
        });
    }
    let req = SignRequest {
        base: BaseRef {
            sha256: b.sha256().to_string(),
            arch: "llama".into(),
            params: (2 * OUT * INP) as u64,
        },
        alpha_milli: 4000,
        parent: None,
        stats: Stats {
            rows: 100,
            steps: 20,
            dp_epsilon_milli: dp,
            clip_norm_milli: if dp.is_some() { 1000 } else { 0 },
        },
        issued_at: nxu::unix_now(),
        lifetime_s: 86_400,
    };
    nxu::build_update(k, &t, &req).unwrap()
}

async fn recv(rx: &mut tokio::sync::mpsc::Receiver<ReceivedBlob>) -> ReceivedBlob {
    tokio::time::timeout(Duration::from_secs(20), rx.recv())
        .await
        .expect("a blob within 20 s")
        .expect("channel open")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn training_updates_cross_the_relay_and_unstamped_keys_are_ignored() {
    let dir =
        Scratch(std::env::temp_dir().join(format!("nexus_nt_relay_lab_{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    std::fs::create_dir_all(&dir.0).unwrap();
    let b = base(&dir.0);
    let topic: [u8; 32] = hex::decode(b.sha256()).unwrap().try_into().unwrap();

    // A NEXUS rendezvous (discovery only) and a NEXUS relay (data path).
    let rv = endpoint();
    let rv_key: [u8; 32] = hex::decode(rv.node_id()).unwrap().try_into().unwrap();
    let directory = Arc::new(Directory::new(
        Arc::new(PeerTable::new(rv_key, 1000)),
        true,
        || true,
    ));
    let rv2 = Arc::clone(&rv);
    tokio::spawn(async move {
        while let Some(s) = rv2.accept().await {
            tokio::spawn(discovery::serve_node_session(
                s,
                None,
                Some(Arc::clone(&directory)),
            ));
        }
    });
    let relay_ep = endpoint();
    let relay = RelayServer::new(RelayLimits::default());
    tokio::spawn(Arc::clone(&relay).serve(Arc::clone(&relay_ep)));
    let (rv_pin, relay_pin) = (pin(&rv), pin(&relay_ep));

    let a = node(&dir.0, "a", &rv_pin, &relay_pin, true, true).await;
    let node_b = node(&dir.0, "b", &rv_pin, &relay_pin, true, true).await;
    let cheap = node(&dir.0, "c", &rv_pin, &relay_pin, false, true).await;
    // D requires no stamp: the control that shows C's advert really is at the rendezvous.
    let open = node(&dir.0, "d", &rv_pin, &relay_pin, false, false).await;
    let _rd = open.subscribe_blobs(topic).unwrap();
    for _ in 0..80 {
        if a.status().relay_connected && node_b.status().relay_connected {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(a.status().relay_connected && node_b.status().relay_connected);

    let mut rb = node_b.subscribe_blobs(topic).unwrap();
    let _rc = cheap.subscribe_blobs(topic).unwrap();
    let signer = SigningKey::load_or_create_at(&dir.0.join("k.pk8")).unwrap();
    let wire = pack_for_wire(&update(&signer, &b, 1, Some(3000))).unwrap();
    a.publish_blob(topic, wire).unwrap();
    // C holds an update on the same topic too, so its advert names the topic at the rendezvous.
    let c_signer = SigningKey::load_or_create_at(&dir.0.join("kc.pk8")).unwrap();
    cheap
        .publish_blob(
            topic,
            pack_for_wire(&update(&c_signer, &b, 2, Some(3000))).unwrap(),
        )
        .unwrap();
    for _ in 0..3 {
        a.refresh().await;
        node_b.refresh().await;
        cheap.refresh().await;
        open.refresh().await;
    }

    let got = recv(&mut rb).await;
    // SECURITY: only A's update can arrive at B; C is not in B's table, so B never fetches from it.
    let a_key: [u8; 32] = hex::decode(a.status().node_id).unwrap().try_into().unwrap();
    assert_eq!(
        got.from_node, a_key,
        "the sender is the authenticated session key, not the relay"
    );
    let inbox = Inbox::open(&dir.0.join("b-models"), "tiny").unwrap();
    let v = inbox
        .offer(
            &NetworkPolicy::default(),
            &b,
            "llama",
            &got.bytes,
            got.from_node,
            |_| None,
            nxu::unix_now(),
        )
        .unwrap();
    assert!(matches!(v, Verdict::Accepted { .. }), "{v:?}");
    let c = relay.counters();
    assert!(
        c.splices >= 1 && c.bytes_forwarded > 0,
        "the update crossed the relay: {c:?}"
    );

    // NT-10: B (the subscriber, which looks the topic up at the rendezvous) keeps A's stamped advert and drops the
    // unstamped node C, although C holds the same topic.
    let c_key: [u8; 32] = hex::decode(cheap.status().node_id)
        .unwrap()
        .try_into()
        .unwrap();
    let now = discovery::unix_now();
    let seen_by_b: Vec<[u8; 32]> = node_b
        .peers()
        .live(now, 16)
        .iter()
        .map(|p| p.advert.node)
        .collect();
    assert!(seen_by_b.contains(&a_key), "{seen_by_b:?}");
    assert!(
        !seen_by_b.contains(&c_key),
        "an unstamped key must be ignored"
    );
    // Negative control: C itself (which requires stamps too) still sees the stamped A, so C's absence above is the
    // work rule, not a discovery failure.
    let seen_by_c: Vec<[u8; 32]> = cheap
        .peers()
        .live(now, 16)
        .iter()
        .map(|p| p.advert.node)
        .collect();
    assert!(seen_by_c.contains(&a_key), "{seen_by_c:?}");
    let seen_by_d: Vec<[u8; 32]> = open
        .peers()
        .live(now, 16)
        .iter()
        .map(|p| p.advert.node)
        .collect();
    assert!(
        seen_by_d.contains(&c_key),
        "a node that requires no stamp sees C: {seen_by_d:?}"
    );
    a.stop();
    node_b.stop();
    cheap.stop();
    open.stop();
}
