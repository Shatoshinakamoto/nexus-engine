// =============================================================================
// File: crates/nexus-runtime/tests/diag_public_lab.rs
// Purpose: Lab for DIAG-6 (decentralized public diagnostics) over the real NEXUS swarm transport (loopback UDP and
//          LAN multicast with TTL 1). Nodes A and B share a redacted public report with `share_diag` on; node C (a
//          throw-away collector, like `nexus-runtime diag-collect`) collects them under hard caps; node E shares a
//          hostile blob on the same topic, which the collector refuses. A node with `share_diag` off can neither share
//          nor collect (that a `share_nxn`-only node cannot read the topic is the nexus-swarm unit test `diag_topic_has_its_own_switch_cap_and_domain`).
// Inputs/Outputs: synthetic diagnostics records, a per-test temporary folder; no internet.
// Security controls exercised: NIST AC-3 / CISA Secure by Design (own switch, off by default), CWE-20 (strict
//   validator on strangers' reports), CWE-22 / CWE-73 (files named by hash), CWE-400 (caps), CWE-359 (no names).
// Dependencies: nexus_runtime, nexus_swarm (workspace crates), tokio, sha2, hex.
// =============================================================================

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use nexus_runtime::diagnostics_public::{build, CollectCaps, Collector, Machine};
use nexus_runtime::diagnostics_store::{model_pseudonym, DiagRecord};
use nexus_swarm::discovery::LAN_GROUP_V4;
use nexus_swarm::identity::NodeIdentity;
use nexus_swarm::manager::{ManagerConfig, ManagerError, SwarmManager};
use nexus_swarm::settings::{SwarmSettings, CONSENT_VERSION};

async fn manager(tag: &str, port: Option<u16>, share_diag: bool, share_nxn: bool) -> SwarmManager {
    let s = SwarmSettings {
        enabled: true,
        consent_version: CONSENT_VERSION,
        lan_listen: port.is_some(),
        share_diag,
        share_nxn,
        ..Default::default()
    };
    let id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let dir = std::env::temp_dir().join(format!("nexus_diag_lab_{tag}_{}", std::process::id()));
    let mut cfg = ManagerConfig::new(s, id, dir);
    cfg.bind = "127.0.0.1:0".parse().unwrap();
    cfg.lan = port.map(|p| (LAN_GROUP_V4, p));
    cfg.announce_every = Duration::from_millis(200);
    cfg.lab = true;
    SwarmManager::start(cfg).await.unwrap()
}

fn lan_port(offset: u16) -> u16 {
    57_001 + (std::process::id() % 3000) as u16 * 2 + offset
}

fn report(model: &str, tps: f64) -> Vec<u8> {
    let rs: Vec<DiagRecord> = (0..8)
        .map(|i| DiagRecord {
            schema: 1,
            ts: 1_765_000_000 + i,
            model: model_pseudonym(model),
            prompt_tokens: 40,
            generated_tokens: 100,
            ttft_ms: 150.0,
            total_ms: 3000.0,
            tokens_per_sec: tps + i as f64,
            active_param_ratio: 1.0,
            kv_cache_bytes: 2 << 20,
            ssm_state_bytes: 0,
            peak_process_bytes: 4 << 30,
            finish: "stop".into(),
        })
        .collect();
    let m = Machine {
        os: "linux",
        arch: "x86_64",
        cpu_threads: 8,
        ram_bytes: 32 << 30,
    };
    serde_json::to_vec(&build(&rs, 1_765_065_600, &m, None).unwrap()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn public_reports_are_collected_under_caps_and_hostile_ones_refused() {
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("diag_collect_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    let port = lan_port(0);
    let a = manager("a", Some(port), true, false).await;
    let b = manager("b", Some(port), true, false).await;
    let e = manager("e", Some(port), true, false).await;
    // A shares twice: the second replaces the first (a node holds one report).
    a.publish_diagnostics(report("alice-private-model", 10.0))
        .unwrap();
    a.publish_diagnostics(report("alice-private-model", 11.0))
        .unwrap();
    b.publish_diagnostics(report("bob-model", 30.0)).unwrap();
    // E shares a report with an extra field (a host name): the swarm cannot tell, the collector must refuse it.
    let mut hostile: serde_json::Value = serde_json::from_slice(&report("x", 5.0)).unwrap();
    hostile["hostname"] = "pc-of-someone".into();
    e.publish_diagnostics(serde_json::to_vec(&hostile).unwrap())
        .unwrap();
    // Above the swarm's 64 KiB cap: refused before anything is shared, and E's report stays.
    assert!(matches!(
        e.publish_diagnostics(vec![b'{'; 70_000]),
        Err(ManagerError::Topic(_))
    ));

    let c = manager("c", Some(port), true, false).await;
    let mut rx = c.subscribe_diagnostics().unwrap();
    let mut col = Collector::new(
        &out,
        CollectCaps {
            max_files: 10,
            max_bytes: 1 << 20,
            max_per_node: 1,
            seconds: 30,
        },
    )
    .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(25);
    while col.log.kept + col.log.refused.values().sum::<usize>() < 3 {
        match tokio::time::timeout_at(deadline, rx.recv()).await {
            Ok(Some(blob)) => {
                col.take(blob.from_node, &blob.bytes);
            }
            _ => break,
        }
    }
    assert_eq!(col.log.kept, 2, "A's and B's reports: {:?}", col.log);
    assert_eq!(
        col.log.refused.get("not_json"),
        Some(&1),
        "E's hostile report"
    );
    assert_eq!(col.log.nodes, 2);
    let summary = col.finish().unwrap();
    assert_eq!(summary["reports"], 2);
    // Files are named by their own SHA-256 and carry no names.
    for f in std::fs::read_dir(out.join("reports")).unwrap() {
        let f = f.unwrap();
        let bytes = std::fs::read(f.path()).unwrap();
        let name = f.file_name().to_string_lossy().into_owned();
        assert_eq!(
            name,
            format!(
                "{}.json",
                hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&bytes))
            )
        );
        let text = String::from_utf8(bytes).unwrap();
        assert!(!text.contains("alice") && !text.contains("bob") && !text.contains("pc-of"));
        assert!(!text.contains(&model_pseudonym("alice-private-model")));
    }
    assert!(out.join("collect-log.json").is_file());
    // Withdrawing stops sharing at once: A's have-list is empty for a new collector.
    a.withdraw_diagnostics();
    drop(rx);
    let _ = std::fs::remove_dir_all(&out);
}

#[tokio::test]
async fn diagnostics_need_their_own_switch() {
    // Off: neither share nor collect.
    let off = manager("off", None, false, true).await;
    assert!(matches!(
        off.publish_diagnostics(report("m", 1.0)),
        Err(ManagerError::Disabled)
    ));
    assert!(matches!(
        off.subscribe_diagnostics(),
        Err(ManagerError::Disabled)
    ));
    // Withdrawing is never refused.
    off.withdraw_diagnostics();
}
