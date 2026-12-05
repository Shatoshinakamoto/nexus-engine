// =============================================================================
// @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
// File: crates/nexus-runtime/tests/network_training_sybil_lab.rs
// Purpose: Adversarial lab for roadmap NT-10 over the real NEXUS swarm transport (`nexus-swarm`, loopback UDP and LAN
//          multicast with TTL 1). Five swarm nodes: a receiver R, an honest node H with three signers, and three
//          Sybil nodes S1..S3 that each publish four poisoning updates signed by fresh keys (twelve keys, all with
//          valid signatures and DP claims, pushing the model the opposite way at four times the honest size).
//          Phase 1: H's three signers bootstrap R's first round and become established.
//          Phase 2: the Sybil nodes flood first, then H's signers send again. R must:
//            - keep at most `2 x max_new_signers` new-signer updates waiting and refuse the rest without a strike;
//            - accept every established signer's update;
//            - admit new signers to the round only as a strict minority;
//            - produce a merged round that still points the honest way;
//            - ban nobody (a fresh key is not provable misbehaviour).
// Inputs/Outputs: a small safetensors base and keys in a per-test temporary folder; no internet.
// Security controls exercised: Sybil controls (design section 9, NT-10: new-key caps, standing earned only by counted
//   rounds, strict-minority admission), robust aggregation with norm clipping (NT-04), SWM-SR-6 (no strike without
//   a provable fault), CWE-770 (bounded inbox places).
// Dependencies: nexus_runtime, nexus_swarm (workspace crates), tokio, hex.
// =============================================================================

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use nexus_runtime::adapter_generations::Store;
use nexus_runtime::growth_limits::GrowthLimits;
use nexus_runtime::media_signing::SigningKey;
use nexus_runtime::native_io::{encode, write_streaming, Dt, PlannedTensor};
use nexus_runtime::network_training::{Inbox, NetworkPolicy, Verdict};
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

/// A lab swarm node: on, consented, sharing `.nxu`, loopback only, LAN multicast on `port` (TTL 1).
async fn manager(tag: &str, port: u16) -> SwarmManager {
    let s = SwarmSettings {
        enabled: true,
        consent_version: CONSENT_VERSION,
        lan_listen: true,
        share_nxu: true,
        ..Default::default()
    };
    let id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let dir = std::env::temp_dir().join(format!("nexus_sybil_lab_{tag}_{}", std::process::id()));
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

/// A signed DP update. Honest ones use `scale` 1.0; poisoning ones -4.0 (opposite way, four times the size, still
/// under the 5 % norm cap). `tag` only changes the signed row count, so a signer's second update has new bytes.
fn update(k: &SigningKey, b: &SafetensorsBase, scale: f32, tag: u64) -> Vec<u8> {
    let mut t = Vec::new();
    for (j, name) in T.iter().enumerate() {
        let stem = name.strip_suffix(".weight").unwrap();
        let a: Vec<f32> = (0..2 * INP)
            .map(|i| (((i as u32 + j as u32) % 5) as f32 - 2.0) * 0.01 * scale)
            .collect();
        let bb: Vec<f32> = (0..OUT * 2)
            .map(|i| ((i as u32 % 3) as f32 - 1.0) * 0.01)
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
            rows: 100 + tag,
            steps: 20,
            dp_epsilon_milli: Some(3000),
            clip_norm_milli: 1000,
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
async fn sybil_flood_cannot_crowd_out_or_outvote_established_signers() {
    let dir =
        Scratch(std::env::temp_dir().join(format!("nexus_sybil_lab_files_{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    std::fs::create_dir_all(&dir.0).unwrap();
    let b = base(&dir.0);
    let topic: [u8; 32] = hex::decode(b.sha256()).unwrap().try_into().unwrap();
    // A port range apart from the two-node lab, so both can run at once.
    let port = 43_000 + (std::process::id() % 4000) as u16;
    let r = manager("r", port).await;
    let h = manager("h", port).await;
    let mut sybils = Vec::new();
    for i in 0..3 {
        sybils.push(manager(&format!("s{i}"), port).await);
    }
    let mut rx = r.subscribe_blobs(topic).unwrap();

    let key =
        |name: &str| SigningKey::load_or_create_at(&dir.0.join(format!("{name}.pk8"))).unwrap();
    let honest: Vec<SigningKey> = (0..3).map(|i| key(&format!("h{i}"))).collect();
    let fresh: Vec<SigningKey> = (0..12).map(|i| key(&format!("sybil{i}"))).collect();
    let honest_ids: Vec<String> = honest.iter().map(|k| k.public_key_hex()).collect();

    let models = dir.0.join("node-r-models");
    let inbox = Inbox::open(&models, "tiny").unwrap();
    let store = Store::for_models_dir(&models);
    let me = key("node-r");
    let limits = GrowthLimits {
        max_parameters: None,
        max_storage_bytes: None,
        min_free_disk_bytes: 0,
    };
    // Established after one counted round, so the lab need not wait a day; rounds may follow each other quickly.
    let policy = NetworkPolicy {
        established_hours: 0,
        round_minutes: 1,
        ..Default::default()
    };

    // Phase 1: the honest signers bootstrap the first round.
    for (i, k) in honest.iter().enumerate() {
        h.publish_blob(topic, update(k, &b, 1.0, i as u64)).unwrap();
    }
    for _ in 0..3 {
        let got = recv(&mut rx).await;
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
        assert!(matches!(v, Verdict::Accepted { .. }), "{v:?}");
    }
    let r1 = inbox
        .round(&policy, &b, "llama", &store, &me, &limits, nxu::unix_now())
        .unwrap()
        .expect("the bootstrap round");
    assert_eq!(r1.report["counted"], 3);

    // Phase 2: twelve fresh keys on three Sybil nodes flood first, then the honest signers send again.
    for (n, s) in sybils.iter().enumerate() {
        for j in 0..4 {
            s.publish_blob(topic, update(&fresh[n * 4 + j], &b, -4.0, 50 + j as u64))
                .unwrap();
        }
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    for (i, k) in honest.iter().enumerate() {
        h.publish_blob(topic, update(k, &b, 1.0, 10 + i as u64))
            .unwrap();
    }
    let mut verdicts = Vec::new();
    for _ in 0..15 {
        let got = recv(&mut rx).await;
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
            r.report_bad_blob(got.from_node);
        }
        verdicts.push(v);
    }
    let honest_accepted = verdicts
        .iter()
        .filter(|v| matches!(v, Verdict::Accepted { signer, .. } if honest_ids.contains(signer)))
        .count();
    let sybil_accepted = verdicts
        .iter()
        .filter(|v| matches!(v, Verdict::Accepted { signer, .. } if !honest_ids.contains(signer)))
        .count();
    let capped = verdicts
        .iter()
        .filter(|v| {
            **v == Verdict::Refused {
                code: "new_signer_limit".into(),
                strike: false,
            }
        })
        .count();
    assert_eq!(
        honest_accepted, 3,
        "every established signer gets in: {verdicts:?}"
    );
    assert_eq!(sybil_accepted, policy.new_pending_cap(), "{verdicts:?}");
    assert_eq!(capped, 12 - policy.new_pending_cap(), "{verdicts:?}");
    assert!(verdicts
        .iter()
        .all(|v| !matches!(v, Verdict::Refused { strike: true, .. })));
    assert_eq!(
        r.status().banned_peers,
        0,
        "a fresh key is not misbehaviour"
    );

    // The round: three established signers and two new ones (a strict minority); the rest wait.
    let r2 = inbox
        .round(
            &policy,
            &b,
            "llama",
            &store,
            &me,
            &limits,
            nxu::unix_now() + 120,
        )
        .unwrap()
        .expect("the second round");
    assert_eq!(r2.report["inputs"], 5);
    let st = inbox.status().unwrap();
    assert_eq!(st.pending.len(), policy.new_pending_cap() - 2);
    // The merged change still points the honest way.
    let pol_v = policy.verify_policy(nxu::unix_now());
    let (_, hd) = nxu::verified_factors(&update(&honest[0], &b, 1.0, 99), &b, &pol_v).unwrap();
    let (_, md) = nxu::verified_factors(&r2.bytes, &b, &pol_v).unwrap();
    for t in T {
        let dot: f64 = hd[t]
            .to_dense()
            .data
            .iter()
            .zip(&md[t].to_dense().data)
            .map(|(x, y)| (*x as f64) * (*y as f64))
            .sum();
        assert!(dot > 0.0, "{t}: the Sybil minority dragged the round");
    }
    r.stop();
    h.stop();
    for s in &sybils {
        s.stop();
    }
}
