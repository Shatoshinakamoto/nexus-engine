// =============================================================================
// File: crates/nexus-runtime/tests/network_training_lab.rs
// Purpose: Two-node lab for roadmap NT-08 over the real NEXUS swarm transport (`nexus-swarm`, loopback UDP and LAN
//          multicast with TTL 1). Node A publishes signed training updates on a base model's topic: three honest DP
//          updates from three signers, one altered in transit by its sender, one without a DP claim. Node B receives
//          them, quarantines and verifies each against its own copy of the base, strikes the sender only for the
//          provable fault, merges the honest three in a robust round, stores the result as a disabled generation, and
//          publishes it. Node A receives B's merged round and it passes A's own checks.
// Inputs/Outputs: a small safetensors base and keys in a per-test temporary folder; no internet.
// Security controls exercised: CWE-345 / CWE-347 (full verify before use), SWM-SR-6 (strikes for provable faults
//   only), NT-06 `require_dp`, robust aggregation, reversible generations (stored disabled).
// Dependencies: nexus_runtime, nexus_swarm (workspace crates), tokio.
// =============================================================================

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use nexus_runtime::adapter_generations::Store;
use nexus_runtime::growth_limits::GrowthLimits;
use nexus_runtime::media_signing::SigningKey;
use nexus_runtime::native_io::{encode, write_streaming, Dt, PlannedTensor};
use nexus_runtime::network_training::{pack_for_wire, Inbox, NetworkPolicy, Verdict};
use nexus_runtime::nxu::{
    self, AdapterTensor, BaseRef, BaseView, SafetensorsBase, SignRequest, Stats,
};
use nexus_swarm::discovery::LAN_GROUP_V4;
use nexus_swarm::identity::NodeIdentity;
use nexus_swarm::manager::{ManagerConfig, SwarmManager};
use nexus_swarm::settings::{SwarmSettings, CONSENT_VERSION};
use nexus_swarm::topic::ReceivedBlob;

const OUT: usize = 8;
const INP: usize = 6;
const T: [&str; 2] = [
    "model.layers.0.self_attn.q_proj.weight",
    "model.layers.0.mlp.down_proj.weight",
];

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn manager(tag: &str, port: u16) -> SwarmManager {
    let s = SwarmSettings {
        enabled: true,
        consent_version: CONSENT_VERSION,
        lan_listen: true,
        share_nxu: true,
        ..Default::default()
    };
    let id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let dir = std::env::temp_dir().join(format!("nexus_nt_lab_{tag}_{}", std::process::id()));
    let mut cfg = ManagerConfig::new(s, id, dir);
    cfg.bind = "127.0.0.1:0".parse().unwrap();
    cfg.lan = Some((LAN_GROUP_V4, port));
    cfg.announce_every = Duration::from_millis(200);
    cfg.lab = true;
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
#[allow(clippy::needless_range_loop)]
async fn two_nodes_exchange_verify_merge_and_share_over_the_swarm() {
    let dir =
        Scratch(std::env::temp_dir().join(format!("nexus_nt_lab_files_{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    std::fs::create_dir_all(&dir.0).unwrap();
    let b = base(&dir.0);
    let topic: [u8; 32] = hex::decode(b.sha256()).unwrap().try_into().unwrap();
    let port = 47_000 + (std::process::id() % 4000) as u16 * 2;
    let a = manager("a", port).await;
    let node_b = manager("b", port).await;
    let a_key: [u8; 32] = hex::decode(a.status().node_id).unwrap().try_into().unwrap();

    // Node A publishes: three honest DP updates (three signers), one altered after signing, one without DP.
    let signers: Vec<SigningKey> = (0..4)
        .map(|i| SigningKey::load_or_create_at(&dir.0.join(format!("k{i}.pk8"))).unwrap())
        .collect();
    let mut sent = Vec::new();
    for i in 0..3 {
        sent.push(
            pack_for_wire(&update(
                &signers[i],
                &b,
                i as u32,
                Some(3000 + i as u64 * 500),
            ))
            .unwrap(),
        );
    }
    let mut altered = update(&signers[3], &b, 9, Some(3000));
    let n = altered.len();
    altered[n - 1] ^= 1;
    sent.push(altered);
    sent.push(update(&signers[3], &b, 10, None));
    let mut rb = node_b.subscribe_blobs(topic).unwrap();
    let mut ra = a.subscribe_blobs(topic).unwrap();
    for s in &sent {
        a.publish_blob(topic, s.clone()).unwrap();
    }

    // Node B: quarantine and verdicts.
    let models_b = dir.0.join("node-b-models");
    let inbox = Inbox::open(&models_b, "tiny").unwrap();
    let policy = NetworkPolicy::default();
    let mut verdicts = Vec::new();
    for _ in 0..sent.len() {
        let got = recv(&mut rb).await;
        assert_eq!(
            got.from_node, a_key,
            "the sender is the authenticated session key"
        );
        let v = inbox
            .offer(
                &policy,
                &b,
                "llama",
                &got.bytes,
                got.from_node,
                |_| None,
                nxu::unix_now(),
            )
            .unwrap();
        if let Verdict::Refused { strike: true, .. } = &v {
            node_b.report_bad_blob(got.from_node);
        }
        verdicts.push(v);
    }
    let accepted = verdicts
        .iter()
        .filter(|v| matches!(v, Verdict::Accepted { .. }))
        .count();
    assert_eq!(accepted, 3, "{verdicts:?}");
    assert!(
        verdicts.contains(&Verdict::Refused {
            code: "body_hash_mismatch".into(),
            strike: true
        }),
        "{verdicts:?}"
    );
    assert!(
        verdicts.contains(&Verdict::Refused {
            code: "dp_required".into(),
            strike: false
        }),
        "{verdicts:?}"
    );
    assert_eq!(node_b.status().banned_peers, 0, "one strike does not ban");

    // Node B: a round, stored disabled, then shared.
    let store = Store::for_models_dir(&models_b);
    let me = SigningKey::load_or_create_at(&dir.0.join("node-b.pk8")).unwrap();
    let limits = GrowthLimits {
        max_parameters: None,
        max_storage_bytes: None,
        min_free_disk_bytes: 0,
    };
    let r = inbox
        .round(&policy, &b, "llama", &store, &me, &limits, nxu::unix_now())
        .unwrap()
        .expect("a round");
    assert_eq!(r.report["counted"], 3);
    assert_eq!(
        r.generation.dp_epsilon_milli,
        Some(4000),
        "the weakest input's DP claim"
    );
    assert!(
        store.load("tiny").unwrap().unwrap().active.is_none(),
        "stored disabled"
    );
    node_b
        .publish_blob(topic, pack_for_wire(&r.bytes).unwrap())
        .unwrap();

    // Node A receives B's merged round, and it passes A's own quarantine.
    let got = recv(&mut ra).await;
    let inbox_a = Inbox::open(&dir.0.join("node-a-models"), "tiny").unwrap();
    let v = inbox_a
        .offer(
            &policy,
            &b,
            "llama",
            &got.bytes,
            got.from_node,
            |_| None,
            nxu::unix_now(),
        )
        .unwrap();
    assert_eq!(
        v,
        Verdict::Accepted {
            update_id: r.generation.update_id.clone(),
            signer: me.public_key_hex()
        }
    );
    a.stop();
    node_b.stop();
}
