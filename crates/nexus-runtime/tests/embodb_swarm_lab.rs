// =============================================================================
// File: crates/nexus-runtime/tests/embodb_swarm_lab.rs
// Purpose: Two-node lab for EMB-15 (docs/features/embodied-databases.md) over the real NEXUS swarm transport
//          (`nexus-swarm`, loopback UDP + LAN multicast with TTL 1). Node A's agent learned an app (screen atlas +
//          a compiled skill) and shares a signed pack on the `share.skills` topic (`embodb_share::ShareState`).
//          Node B, which lists A's key and turned `swarm_import` on, receives and imports it and can plan the app
//          route straight away; B never re-shares it. A node that does not trust A ignores the pack (no strike);
//          altered bytes are a strike; import off is ignored. A node with `share_skills` off can neither publish
//          nor subscribe. Removing the app from `share_apps` withdraws the pack.
// Inputs/Outputs: per-test temporary folders. No internet.
// Security controls exercised: deny by default (switch off, empty share_apps, import off), CWE-347/CWE-345
//   (signature + trusted publisher before import), SWM-SR-6 (strike only for provable faults), no re-sharing.
// Dependencies: nexus_runtime, nexus_embodb, nexus_swarm (workspace crates), tokio.
// =============================================================================

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use nexus_embodb::atlas::{Action, Atlas, UiNode};
use nexus_embodb::pack;
use nexus_embodb::skills::SkillLibrary;
use nexus_runtime::embodb_routes::EmbodbConfig;
use nexus_runtime::embodb_share::{receive, Received, ShareState};
use nexus_swarm::discovery::LAN_GROUP_V4;
use nexus_swarm::identity::NodeIdentity;
use nexus_swarm::manager::{ManagerConfig, SwarmManager};
use nexus_swarm::settings::{SwarmSettings, CONSENT_VERSION};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn screen(title: &str, buttons: &[&str]) -> UiNode {
    UiNode {
        role: "window".into(),
        name: Some(title.into()),
        children: buttons
            .iter()
            .map(|b| UiNode {
                role: "button".into(),
                name: Some((*b).into()),
                children: vec![],
            })
            .collect(),
    }
}

/// Node A's agent: three screens of app `ed`, a proven route, a compiled skill; plus a private app `bank`.
fn learn(dir: &Path) -> Vec<String> {
    let a = Atlas::open(dir.join("atlas.db")).unwrap();
    let ids: Vec<String> = [
        ("Home", vec!["File"]),
        ("Menu", vec!["Export"]),
        ("Done", vec![]),
    ]
    .iter()
    .map(|(t, b)| a.observe_tree("ed", &screen(t, b)).unwrap().id)
    .collect();
    let acts = [
        Action {
            kind: "click".into(),
            target: "button:File".into(),
        },
        Action {
            kind: "click".into(),
            target: "button:Export".into(),
        },
    ];
    for _ in 0..4 {
        for (k, ac) in acts.iter().enumerate() {
            a.record(&ids[k], ac, &ids[k + 1], true).unwrap();
        }
    }
    a.observe_tree("bank", &screen("Account", &["Pay"]))
        .unwrap();
    SkillLibrary::open(dir.join("skills.db"))
        .unwrap()
        .compile(&a, "export", &ids[0], &ids[2], 2)
        .unwrap();
    ids
}

/// Picks a free UDP port for the lab's LAN group, starting from a pid-derived port so parallel test processes
/// rarely collide. Windows (Hyper-V / WinNAT) reserves UDP ranges that move between boots (the owner's PC on
/// 2026-12-09: 51465-52164, 58123-58322, 58424-58925) and a bind inside one fails with access denied, so a
/// fixed formula failed about one run in six there. Probing skips reserved and busy ports.
fn free_lan_port(base: u16) -> u16 {
    let start = (std::process::id() % 4000) as u16 * 2 + 1;
    for i in 0..4000u16 {
        let p = base + (start + i * 2) % 8000;
        if std::net::UdpSocket::bind(("0.0.0.0", p)).is_ok() {
            return p;
        }
    }
    panic!("no free UDP port in {base}..{}", base + 8000);
}

async fn manager(tag: &str, port: u16, share_skills: bool) -> SwarmManager {
    let s = SwarmSettings {
        enabled: true,
        consent_version: CONSENT_VERSION,
        lan_listen: true,
        share_skills,
        ..Default::default()
    };
    let id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let dir = std::env::temp_dir().join(format!("nexus_emb_swarm_{tag}_{}", std::process::id()));
    let mut cfg = ManagerConfig::new(s, id, dir);
    cfg.bind = "127.0.0.1:0".parse().unwrap();
    cfg.lan = Some((LAN_GROUP_V4, port));
    cfg.announce_every = Duration::from_millis(200);
    cfg.lab = true;
    SwarmManager::start(cfg).await.unwrap()
}

async fn next_blob(st: &mut ShareState) -> nexus_swarm::topic::ReceivedBlob {
    for _ in 0..100 {
        if let Some(b) = st.take_received().into_iter().next() {
            return b;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("no pack within 20 s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_learned_app_shared_over_the_swarm_is_imported_by_a_trusting_node() {
    let root =
        Scratch(std::env::temp_dir().join(format!("nexus_emb_swarm_files_{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&root.0);
    let (dir_a, dir_b, dir_c) = (root.0.join("a"), root.0.join("b"), root.0.join("c"));
    for d in [&dir_a, &dir_b, &dir_c] {
        std::fs::create_dir_all(d).unwrap();
    }
    let ids = learn(&dir_a);
    let key_a = pack::public_key_hex(&pack::load_or_create_key(&dir_a).unwrap());

    let lan = free_lan_port(51_000);
    let ma = manager("a", lan, true).await;
    let mb = manager("b", lan, true).await;
    let md = manager("d", lan, false).await;
    assert!(
        md.publish_skill_pack(vec![1; 10]).is_err(),
        "switch off: nothing published"
    );
    assert!(
        md.subscribe_skill_packs().is_err(),
        "switch off: nothing collected"
    );

    // A shares nothing until apps are listed (which apps a person uses is private).
    let mut cfg_a = EmbodbConfig {
        enabled: true,
        ..Default::default()
    };
    let mut st_a = ShareState::default();
    assert_eq!(st_a.sync(&dir_a, &cfg_a, &ma), 0);
    cfg_a.share_apps = vec!["ed".into()];

    let cfg_b = EmbodbConfig {
        enabled: true,
        swarm_import: true,
        trusted_pack_keys: vec![key_a.clone()],
        ..Default::default()
    };
    let mut st_b = ShareState::default();
    assert!(st_b.ensure_subscribed(&mb));
    assert_eq!(st_a.sync(&dir_a, &cfg_a, &ma), 1, "A publishes its pack");
    assert_eq!(
        st_a.sync(&dir_a, &cfg_a, &ma),
        0,
        "unchanged: no re-publish"
    );

    let blob = next_blob(&mut st_b).await;
    let r = receive(&dir_b, &cfg_b, &blob);
    assert_eq!(
        r,
        Received::Imported {
            states: 3,
            edges: 2,
            skills: 1
        },
        "only app `ed`, never `bank`"
    );
    // B plans A's route at once, with capped confidence.
    let b_atlas = Atlas::open(dir_b.join("atlas.db")).unwrap();
    let route = b_atlas
        .plan(&ids[0], &ids[2], 0.2)
        .unwrap()
        .expect("route from the pack");
    assert_eq!(route.steps.len(), 2);
    assert_eq!(b_atlas.stats().unwrap().apps, 1);
    // B never re-shares what it imported.
    let cfg_b_share = EmbodbConfig {
        share_apps: vec!["ed".into()],
        ..cfg_b.clone()
    };
    assert_eq!(st_b.sync(&dir_b, &cfg_b_share, &mb), 0);

    // C trusts nobody: ignored, no strike. Import off: ignored. Altered bytes and junk: strike.
    let cfg_c = EmbodbConfig {
        enabled: true,
        swarm_import: true,
        ..Default::default()
    };
    assert_eq!(
        receive(&dir_c, &cfg_c, &blob),
        Received::Ignored("untrusted_publisher")
    );
    assert_eq!(
        receive(
            &dir_c,
            &EmbodbConfig {
                enabled: true,
                ..Default::default()
            },
            &blob
        ),
        Received::Ignored("import_off")
    );
    let mut bad = blob.clone();
    bad.bytes = String::from_utf8(bad.bytes)
        .unwrap()
        .replacen("\\\"ok\\\":4", "\\\"ok\\\":9", 1)
        .into_bytes();
    assert_ne!(bad.bytes, blob.bytes, "the test altered the pack");
    assert_eq!(receive(&dir_b, &cfg_b, &bad), Received::Bad("bad_pack"));
    bad.bytes = b"{not json".to_vec();
    assert_eq!(receive(&dir_b, &cfg_b, &bad), Received::Bad("malformed"));
    // A receiving its own pack ignores it.
    assert_eq!(
        receive(
            &dir_a,
            &EmbodbConfig {
                swarm_import: true,
                ..cfg_a.clone()
            },
            &blob
        ),
        Received::Ignored("own_pack")
    );

    // Emptying share_apps withdraws the pack.
    cfg_a.share_apps.clear();
    st_a.sync(&dir_a, &cfg_a, &ma);
    assert_eq!(st_a.published(), 0);
    ma.stop();
    mb.stop();
    md.stop();
}
