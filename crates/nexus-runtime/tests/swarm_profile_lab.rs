// =============================================================================
// File: crates/nexus-runtime/tests/swarm_profile_lab.rs
// Purpose: Lab for peer swarm plan SWM-17 (`.nxn` profile sharing) over the real NEXUS swarm transport (loopback
//          UDP and LAN multicast with TTL 1). Node A publishes a profile signed by a key B trusts for the base model
//          B has loaded; node C publishes, on the same base's profile topic, one profile signed by a key B does not
//          trust and one measured on another base. B receives all three (the swarm only checks hashes), accepts A's,
//          refuses both of C's with fixed codes and strikes C. A node with `share_nxn` off can neither publish nor
//          subscribe, and a node that only shares updates (`share_nxu`) cannot read a profile topic.
// Inputs/Outputs: a synthetic GGUF compiled to .nexus and keys in a per-test temporary folder; no internet.
// Security controls exercised: CWE-345 / CWE-347 (signature, trusted key, base binding before use), SWM-SR-6
//   (strikes), SWM-D3 / SWM-SR-7 (`share.nxn` off by default, separate from `share.nxu`), CWE-400 (4 MiB cap).
// Dependencies: nexus_runtime, nexus_swarm, nexus_ollama (workspace crates), tokio.
// =============================================================================

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::media_signing::SigningKey;
use nexus_runtime::nxn::{self, Refusal, Suggestion};
use nexus_runtime::swarm_profile;
use nexus_runtime::NexusEngine;
use nexus_swarm::discovery::LAN_GROUP_V4;
use nexus_swarm::identity::NodeIdentity;
use nexus_swarm::manager::{ManagerConfig, ManagerError, SwarmManager};
use nexus_swarm::settings::{SwarmSettings, CONSENT_VERSION};
use nexus_swarm::topic::{ReceivedBlob, MAX_PROFILE_BYTES};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn manager(tag: &str, port: Option<u16>, share_nxn: bool, share_nxu: bool) -> SwarmManager {
    let s = SwarmSettings {
        enabled: true,
        consent_version: CONSENT_VERSION,
        lan_listen: port.is_some(),
        share_nxn,
        share_nxu,
        ..Default::default()
    };
    let id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let dir = std::env::temp_dir().join(format!("nexus_profile_lab_{tag}_{}", std::process::id()));
    let mut cfg = ManagerConfig::new(s, id, dir);
    cfg.bind = "127.0.0.1:0".parse().unwrap();
    cfg.lan = port.map(|p| (LAN_GROUP_V4, p));
    cfg.announce_every = Duration::from_millis(200);
    cfg.lab = true;
    SwarmManager::start(cfg).await.unwrap()
}

fn lan_port(offset: u16) -> u16 {
    53_001 + (std::process::id() % 4000) as u16 * 2 + offset
}

async fn recv(rx: &mut tokio::sync::mpsc::Receiver<ReceivedBlob>) -> ReceivedBlob {
    tokio::time::timeout(Duration::from_secs(20), rx.recv())
        .await
        .expect("a profile within 20 s")
        .expect("channel open")
}

const SEQ: [u32; 12] = [1, 17, 42, 5, 99, 3, 64, 8, 23, 77, 12, 50];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shared_profiles_are_used_only_when_signed_by_a_trusted_key_for_the_loaded_base() {
    let dir = Scratch(
        PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("swarm_profile_{}", std::process::id())),
    );
    std::fs::create_dir_all(&dir.0).unwrap();
    let (src, out) = (dir.0.join("s.gguf"), dir.0.join("m.nexus"));
    build_synthetic_transformer_gguf(&src).unwrap();
    compile_gguf(
        &src,
        &out,
        &CompileOptions {
            policy: QuantPolicy::Q8_0,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    let engine = NexusEngine::load(&out, None).unwrap();
    let base = engine
        .base_payload_sha256()
        .expect("compiler records a payload digest");
    let gate = engine.calibrate_gate(&SEQ, 0.05, 0.9).unwrap();

    let trusted_key = SigningKey::load_or_create_at(&dir.0.join("k1/ed25519.pk8")).unwrap();
    let stranger_key = SigningKey::load_or_create_at(&dir.0.join("k2/ed25519.pk8")).unwrap();
    let trusted = BTreeSet::from([trusted_key.key_id()]);
    let good = nxn::build(
        base,
        &gate,
        Suggestion::Sffn { keep: 0.75 },
        Some(10.0),
        Some(10.2),
        &trusted_key,
    )
    .unwrap();
    let unknown_signer = nxn::build(
        base,
        &gate,
        Suggestion::Sffn { keep: 0.6 },
        None,
        None,
        &stranger_key,
    )
    .unwrap();
    let mut other_base = base;
    other_base[0] ^= 0xff;
    let wrong_base = nxn::build(
        other_base,
        &gate,
        Suggestion::Sffn { keep: 0.7 },
        None,
        None,
        &trusted_key,
    )
    .unwrap();

    let port = lan_port(0);
    let a = manager("a", Some(port), true, false).await;
    let b = manager("b", Some(port), true, false).await;
    let c = manager("c", Some(port), true, false).await;
    a.publish_profile(base, good.clone()).unwrap();
    // C offers bad profiles on the right topic: the swarm cannot tell, the receiver must.
    c.publish_profile(base, unknown_signer).unwrap();
    c.publish_profile(base, wrong_base).unwrap();
    let mut rx = b.subscribe_profiles(base).unwrap();

    let a_key: [u8; 32] = hex::decode(a.status().node_id).unwrap().try_into().unwrap();
    let c_key: [u8; 32] = hex::decode(c.status().node_id).unwrap().try_into().unwrap();
    let mut accepted = Vec::new();
    let mut refused = Vec::new();
    let mut strikes = Vec::new();
    for _ in 0..3 {
        let blob = recv(&mut rx).await;
        match swarm_profile::verify_received(&blob, &base, &trusted, |n| strikes.push(n)) {
            Ok(p) => accepted.push((blob.from_node, p)),
            Err(e) => refused.push((blob.from_node, e)),
        }
        // The real manager's strike list too (three strikes and the peer is refused).
        if blob.from_node == c_key {
            b.report_bad_blob(c_key);
        }
    }
    assert_eq!(accepted.len(), 1);
    assert_eq!(accepted[0].0, a_key);
    assert_eq!(accepted[0].1.suggestion.gate_setting(), "sffn=0.75");
    assert_eq!(accepted[0].1.gate, gate);
    assert!(
        refused.iter().all(|(n, _)| *n == c_key),
        "only C's profiles are refused"
    );
    let mut codes: Vec<&str> = refused.iter().map(|(_, e)| e.code()).collect();
    codes.sort_unstable();
    let mut want = vec![Refusal::BaseMismatch.code(), Refusal::KeyNotTrusted.code()];
    want.sort_unstable();
    assert_eq!(codes, want);
    assert_eq!(strikes, vec![c_key, c_key]);
    // An empty trusted set trusts nothing, even A's good profile.
    let blob = ReceivedBlob {
        sha256: [0; 32],
        from_node: a_key,
        bytes: good,
    };
    assert_eq!(
        swarm_profile::verify_received(&blob, &base, &BTreeSet::new(), |_| {}).unwrap_err(),
        Refusal::KeyNotTrusted
    );
}

#[tokio::test]
async fn profiles_need_their_own_switch() {
    let base = [0x42; 32];
    // Off by default: nothing can be published or pulled.
    let off = manager("off", None, false, true).await;
    assert_eq!(
        off.publish_profile(base, vec![1; 10]).unwrap_err(),
        ManagerError::Disabled
    );
    assert_eq!(
        off.subscribe_profiles(base).unwrap_err(),
        ManagerError::Disabled
    );
    // `share_nxu` alone still shares updates, not profiles.
    assert!(off.publish_blob(base, vec![1; 10]).is_ok());
    // The 4 MiB `.nxn` cap applies on the profile topic.
    let on = manager("on", None, true, false).await;
    assert!(matches!(
        on.publish_profile(base, vec![0; MAX_PROFILE_BYTES as usize + 1]),
        Err(ManagerError::Topic(_))
    ));
    assert!(on.publish_profile(base, vec![0; 1000]).is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_update_only_peer_cannot_read_profiles() {
    let base = [0x24; 32];
    let port = lan_port(1);
    // A shares profiles and updates, B only updates: B may not subscribe, and A answers B's profile topic with a
    // denial, so nothing reaches a node that did not opt in.
    let a = manager("ua", Some(port), true, true).await;
    let b = manager("ub", Some(port), false, true).await;
    a.publish_profile(base, vec![9; 100]).unwrap();
    a.publish_blob(base, vec![8; 100]).unwrap();
    assert_eq!(
        b.subscribe_profiles(base).unwrap_err(),
        ManagerError::Disabled
    );
    let mut rx = b.subscribe_blobs(base).unwrap();
    let got = recv(&mut rx).await;
    assert_eq!(got.bytes, vec![8; 100]);
}
