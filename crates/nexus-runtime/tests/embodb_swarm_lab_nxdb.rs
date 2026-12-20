//! File: crates/nexus-runtime/tests/embodb_swarm_lab_nxdb.rs
//!
//! Purpose: NXDB-58.15 (nexus-database plan section 2.16): the EMB-15 two-node lab of `embodb_swarm_lab.rs` with
//! `backend: "nxdb"`, over the real NEXUS swarm transport (`nexus-swarm`, loopback UDP + LAN multicast with TTL 1).
//! Node A's agent learned an app in its NXDB body (screen atlas + a compiled skill) and shares a signed pack on the
//! `share.skills` topic; node B (NXDB, trusts A, `swarm_import` on) imports it through its writer's inbox and plans
//! the route at once; B never re-shares it. The same pack imports into an embodb node (C), and an embodb node's
//! pack imports into an NXDB node, so mixed swarms work. An untrusting node ignores the pack (no strike), altered
//! bytes are a strike, import off is ignored, A ignores its own pack, emptying `share_apps` withdraws it.
//!
//! Needs the real helper: set `NXDB_BIN` to an absolute `nxdb` binary (nexus-database, `cargo build -p nxdb`);
//! skipped otherwise, and on Linux without Landlock (Windows uses its AppContainer jail; NXDB writes are never run
//! unjailed).
//!
//! Inputs/Outputs: per-test folders under the cargo test temp folder. No internet.
//! Security controls exercised: deny by default (empty share_apps, import off, untrusted publisher), CWE-347 /
//! CWE-345 (signatures and trusted publisher before import, twice for NXDB: runtime then writer), SWM-SR-6 (strike
//! only for provable faults), no re-sharing of peer data, received packs not left in the inbox, app `bank` never
//! leaves A (only listed apps are shared, CWE-359).
//! Dependencies: nexus_runtime, nexus_embodb, nexus_swarm (workspace crates), tokio, serde_json.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use nexus_embodb::atlas::{Action, Atlas, UiNode};
use nexus_embodb::pack;
use nexus_embodb::skills::SkillLibrary;
use nexus_runtime::embodb_nxdb;
use nexus_runtime::embodb_routes::{Backend, EmbodbConfig};
use nexus_runtime::embodb_share::{receive, Received, ShareState};
use nexus_swarm::discovery::LAN_GROUP_V4;
use nexus_swarm::identity::NodeIdentity;
use nexus_swarm::manager::{ManagerConfig, SwarmManager};
use nexus_swarm::settings::{SwarmSettings, CONSENT_VERSION};
use nexus_swarm::topic::ReceivedBlob;
use serde_json::{json, Value};

fn helper() -> Option<PathBuf> {
    let bin = std::env::var_os("NXDB_BIN")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute() && p.is_file())?;
    // The writer jail: Landlock on Linux, the body-writer AppContainer on Windows (always built there, so the test
    // runs; PC run NXDB-PC-23 found it skipped on Windows before this gate).
    if !cfg!(windows) && nexus_runtime::isolation::landlock_abi() == 0 {
        eprintln!("skipped: no Landlock");
        return None;
    }
    Some(bin)
}

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        embodb_nxdb::stop();
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One NXDB body tool call (write tools need `allow_write`).
fn tool(dir: &Path, write: bool, name: &str, args: Value) -> Value {
    let a = args.as_object().cloned().unwrap_or_default();
    embodb_nxdb::call(dir, write, name, &a).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// Node A's agent in its NXDB body: three screens of app `ed`, a proven route (4 runs), a compiled skill; plus a
/// private app `bank`. Returns the state ids.
fn learn_nxdb(dir: &Path) -> Vec<String> {
    let obs = |app: &str, title: &str, buttons: &[&str]| {
        let kids: Vec<Value> = buttons
            .iter()
            .map(|b| json!({"role": "button", "name": b}))
            .collect();
        json!({"app": app, "tree": {"role": "window", "name": title, "children": kids}})
    };
    let ids: Vec<String> = [
        ("Home", vec!["File"]),
        ("Menu", vec!["Export"]),
        ("Done", vec![]),
    ]
    .iter()
    .map(|(t, b)| {
        tool(dir, true, "atlas_observe", obs("ed", t, b))["id"]
            .as_str()
            .unwrap()
            .to_string()
    })
    .collect();
    for _ in 0..4 {
        for (k, target) in ["button:File", "button:Export"].iter().enumerate() {
            tool(
                dir,
                true,
                "atlas_record",
                json!({"from": ids[k], "action": {"kind": "click", "target": target}, "to": ids[k + 1], "ok": true}),
            );
        }
    }
    tool(dir, true, "atlas_observe", obs("bank", "Account", &["Pay"]));
    tool(
        dir,
        true,
        "skill_compile",
        json!({"name": "export", "from": ids[0], "goal": ids[2]}),
    );
    ids
}

/// An embodb node's agent (SQLite files): the same app, different screens.
fn learn_embodb(dir: &Path) -> Vec<String> {
    let screen = |title: &str, buttons: &[&str]| UiNode {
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
    };
    let a = Atlas::open(dir.join("atlas.db")).unwrap();
    let ids: Vec<String> = [("Start", vec!["Open"]), ("Picker", vec!["Pick", "Cancel"])]
        .iter()
        .map(|(t, b)| a.observe_tree("ed", &screen(t, b)).unwrap().id)
        .collect();
    let act = Action {
        kind: "click".into(),
        target: "button:Open".into(),
    };
    for _ in 0..3 {
        a.record(&ids[0], &act, &ids[1], true).unwrap();
    }
    SkillLibrary::open(dir.join("skills.db"))
        .unwrap()
        .compile(&a, "open", &ids[0], &ids[1], 2)
        .unwrap();
    ids
}

/// Free UDP port for the lab's LAN group (as in embodb_swarm_lab.rs: Windows reserves moving UDP ranges).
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

async fn manager(tag: &str, port: u16) -> SwarmManager {
    let s = SwarmSettings {
        enabled: true,
        consent_version: CONSENT_VERSION,
        lan_listen: true,
        share_skills: true,
        ..Default::default()
    };
    let id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let dir = std::env::temp_dir().join(format!("nexus_nxdb_swarm_{tag}_{}", std::process::id()));
    let mut cfg = ManagerConfig::new(s, id, dir);
    cfg.bind = "127.0.0.1:0".parse().unwrap();
    cfg.lan = Some((LAN_GROUP_V4, port));
    cfg.announce_every = Duration::from_millis(200);
    cfg.lab = true;
    SwarmManager::start(cfg).await.unwrap()
}

async fn next_blob(st: &mut ShareState) -> ReceivedBlob {
    for _ in 0..100 {
        if let Some(b) = st.take_received().into_iter().next() {
            return b;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("no pack within 20 s");
}

fn nxdb_cfg() -> EmbodbConfig {
    EmbodbConfig {
        enabled: true,
        backend: Backend::Nxdb,
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nxdb_bodies_share_packs_over_the_swarm_with_embodb_rules() {
    let Some(bin) = helper() else {
        eprintln!("skipped: NXDB_BIN not set");
        return;
    };
    std::env::set_var("NEXUS_NXDB_BIN", &bin);
    let root = Scratch(
        PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("nxdb_swarm_lab_{}", std::process::id())),
    );
    let _ = std::fs::remove_dir_all(&root.0);
    let d = |n: &str| {
        let p = root.0.join(n);
        std::fs::create_dir_all(&p).unwrap();
        p
    };
    let (dir_a, dir_b, dir_c, dir_d, dir_e) = (d("a"), d("b"), d("c"), d("d"), d("e"));
    let ids = learn_nxdb(&dir_a);
    // The same key files as the embodb backend: one publisher identity per node.
    let key_a = pack::public_key_hex(&pack::load_or_create_key(&dir_a).unwrap());

    let lan = free_lan_port(51_000);
    let ma = manager("a", lan).await;
    let mb = manager("b", lan).await;

    // A shares nothing until apps are listed.
    let mut cfg_a = nxdb_cfg();
    let mut st_a = ShareState::default();
    assert_eq!(st_a.sync(&dir_a, &cfg_a, &ma), 0);
    cfg_a.share_apps = vec!["ed".into()];
    // SECURITY: an app name that reads as a flag is never passed to the helper (CWE-88).
    let flagged = EmbodbConfig {
        share_apps: vec!["--labels".into()],
        ..cfg_a.clone()
    };
    assert_eq!(st_a.sync(&dir_a, &flagged, &ma), 0);
    assert_eq!(st_a.published(), 0);

    let cfg_b = EmbodbConfig {
        swarm_import: true,
        trusted_pack_keys: vec![key_a.clone()],
        ..nxdb_cfg()
    };
    let mut st_b = ShareState::default();
    assert!(st_b.ensure_subscribed(&mb));
    let t0 = std::time::Instant::now();
    assert_eq!(st_a.sync(&dir_a, &cfg_a, &ma), 1, "A publishes its pack");
    let export_ms = t0.elapsed().as_millis();
    assert_eq!(
        st_a.sync(&dir_a, &cfg_a, &ma),
        0,
        "unchanged: no re-publish"
    );

    let blob = next_blob(&mut st_b).await;
    let p: pack::Pack = serde_json::from_slice(&blob.bytes).unwrap();
    assert!(p.pq_signature.is_some(), "hybrid envelope (NTI-106)");
    assert_eq!(p.public_key, key_a);
    assert!(
        !String::from_utf8_lossy(&blob.bytes).contains("bank"),
        "only listed apps leave A"
    );

    let t1 = std::time::Instant::now();
    let r = receive(&dir_b, &cfg_b, &blob);
    let import_ms = t1.elapsed().as_millis();
    assert_eq!(
        r,
        Received::Imported {
            states: 3,
            edges: 2,
            skills: 1
        }
    );
    let inbox = embodb_nxdb::inbox_dir(&dir_b);
    assert_eq!(
        std::fs::read_dir(&inbox).unwrap().count(),
        0,
        "received pack removed after import"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&inbox).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
    // B plans A's route at once (peer counts capped at 3).
    let plan = tool(
        &dir_b,
        false,
        "atlas_plan",
        json!({"from": ids[0], "goal": ids[2]}),
    );
    assert_eq!(
        plan["route"]["steps"].as_array().map(Vec::len),
        Some(2),
        "{plan}"
    );
    let stats = tool(&dir_b, false, "atlas_stats", json!({}));
    assert_eq!(stats["apps"], 1, "{stats}");
    // Importing the same pack again adds nothing.
    assert_eq!(
        receive(&dir_b, &cfg_b, &blob),
        Received::Imported {
            states: 0,
            edges: 0,
            skills: 0
        }
    );
    // B never re-shares what it imported.
    let cfg_b_share = EmbodbConfig {
        share_apps: vec!["ed".into()],
        ..cfg_b.clone()
    };
    assert_eq!(st_b.sync(&dir_b, &cfg_b_share, &mb), 0);
    assert_eq!(st_b.published(), 0);

    // Mixed swarm, NXDB -> embodb: an embodb node trusting A imports the same pack.
    let cfg_c = EmbodbConfig {
        enabled: true,
        swarm_import: true,
        trusted_pack_keys: vec![key_a.clone()],
        ..Default::default()
    };
    assert_eq!(
        receive(&dir_c, &cfg_c, &blob),
        Received::Imported {
            states: 3,
            edges: 2,
            skills: 1
        }
    );
    let c_route = Atlas::open(dir_c.join("atlas.db"))
        .unwrap()
        .plan(&ids[0], &ids[2], 0.2)
        .unwrap()
        .expect("route from the NXDB pack");
    assert_eq!(c_route.steps.len(), 2);

    // Mixed swarm, embodb -> NXDB: an embodb node's pack imports into B once B trusts its key.
    let e_ids = learn_embodb(&dir_e);
    let ka = pack::load_or_create_key(&dir_e).unwrap();
    let pq = pack::load_or_create_pq_key(&dir_e).unwrap();
    let key_e = pack::public_key_hex(&ka);
    let pe = pack::export(
        Some(&Atlas::open(dir_e.join("atlas.db")).unwrap()),
        Some(&SkillLibrary::open(dir_e.join("skills.db")).unwrap()),
        &["ed".to_string()],
        false,
        &ka,
        Some(&pq),
    )
    .unwrap();
    let blob_e = ReceivedBlob {
        sha256: [0; 32],
        from_node: [7; 32],
        bytes: serde_json::to_vec(&pe).unwrap(),
    };
    assert_eq!(
        receive(&dir_b, &cfg_b, &blob_e),
        Received::Ignored("untrusted_publisher")
    );
    let cfg_b2 = EmbodbConfig {
        trusted_pack_keys: vec![key_a.clone(), key_e],
        ..cfg_b.clone()
    };
    assert_eq!(
        receive(&dir_b, &cfg_b2, &blob_e),
        Received::Imported {
            states: 2,
            edges: 1,
            skills: 1
        }
    );
    let plan_e = tool(
        &dir_b,
        false,
        "atlas_plan",
        json!({"from": e_ids[0], "goal": e_ids[1]}),
    );
    assert_eq!(
        plan_e["route"]["steps"].as_array().map(Vec::len),
        Some(1),
        "{plan_e}"
    );

    // D (NXDB) trusts nobody: ignored, no strike, nothing created. Import off: ignored.
    let cfg_d = EmbodbConfig {
        swarm_import: true,
        ..nxdb_cfg()
    };
    assert_eq!(
        receive(&dir_d, &cfg_d, &blob),
        Received::Ignored("untrusted_publisher")
    );
    assert!(
        !embodb_nxdb::body_dir(&dir_d).exists(),
        "an untrusted pack creates no body"
    );
    assert_eq!(
        receive(&dir_d, &nxdb_cfg(), &blob),
        Received::Ignored("import_off")
    );
    // Altered bytes and junk: strike.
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
    let cfg_a_in = EmbodbConfig {
        swarm_import: true,
        ..cfg_a.clone()
    };
    assert_eq!(
        receive(&dir_a, &cfg_a_in, &blob),
        Received::Ignored("own_pack")
    );

    // Emptying share_apps withdraws the pack.
    cfg_a.share_apps.clear();
    st_a.sync(&dir_a, &cfg_a, &ma);
    assert_eq!(st_a.published(), 0);
    eprintln!(
        "lab timing: pack bytes={} export+publish_ms={export_ms} verify+import_ms={import_ms}",
        blob.bytes.len()
    );
    ma.stop();
    mb.stop();
}
