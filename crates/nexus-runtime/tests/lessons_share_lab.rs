// =============================================================================
// File: crates/nexus-runtime/tests/lessons_share_lab.rs
// Purpose: Two-node lab for LRN-9b (docs/roadmap/DB-SELF-LEARNING-PLAN.md,
//          docs/features/experience-memory.md) over the real NEXUS swarm transport
//          (`nexus-swarm`, loopback + LAN discovery). Node A records, learns, and verifies a fix
//          in `ops.catdb` and publishes its signed lesson bundle on `share.lessons`. Node B (which
//          lists A's Ed25519 key in `trusted_lesson_keys` and sets `swarm_import_lessons_db`)
//          receives and imports the fix as a `peer` candidate (confidence 0.2), never re-shares
//          imported peer fixes, and refuses tampered or untrusted bundles.
// Inputs/Outputs: per-test temporary folders; no internet.
// Security controls exercised: deny by default (switch off, empty DB list, import off), CWE-347 /
//   CWE-345 (signature + trusted key verification), SWM-SR-6 (strike only on provable faults),
//   egress secret refusal (`EgressPath::LessonBundle`), no transitive re-sharing.
// Dependencies: nexus_runtime, nexus_catdb, nexus_swarm (workspace crates), tokio.
// =============================================================================

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nexus_catdb::lesson_bundle::{load_or_create_key, public_key_hex};
use nexus_catdb::lessons::LessonLimits;
use nexus_catdb::CatDb;
use nexus_runtime::catdb_routes::{catdb_dir, CatDbConfig};
use nexus_runtime::lessons_share::{receive, Received, ShareState};
use nexus_runtime::mesh_egress::{guard_bytes, EgressPath};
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

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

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

async fn manager(tag: &str, port: u16, share_lessons: bool) -> SwarmManager {
    let s = SwarmSettings {
        enabled: true,
        consent_version: CONSENT_VERSION,
        lan_listen: true,
        share_lessons,
        ..Default::default()
    };
    let id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let dir = std::env::temp_dir().join(format!("nexus_lrn_swarm_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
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
    panic!("no lesson bundle received within 20s");
}

fn learn_verified_lesson(models_dir: &Path) {
    let cdir = catdb_dir(models_dir);
    std::fs::create_dir_all(&cdir).unwrap();
    let now = now_secs();
    let lim = LessonLimits::default();

    let mut ops = CatDb::open(cdir.join("ops.catdb")).unwrap();
    let recorded = ops
        .lesson_record_failure(
            "cargo:test",
            "linker `cc` not found in /tmp/build-99",
            "local private path /home/user/secret-notes",
            now,
            &lim,
        )
        .unwrap();
    ops.lesson_record_fix(
        &recorded.signature,
        "install gcc / build-essential",
        "person",
        now + 10,
    )
    .unwrap();
    ops.lesson_verify(&recorded.signature, now + 20).unwrap();

    // A second DB with verified lessons that is NOT listed in `share_lessons_dbs` must stay local.
    let mut priv_db = CatDb::open(cdir.join("private_notes.catdb")).unwrap();
    let pr = priv_db
        .lesson_record_failure(
            "ssh:connect",
            "host key failed for internal-box-7",
            "internal ssh context",
            now,
            &lim,
        )
        .unwrap();
    priv_db
        .lesson_record_fix(
            &pr.signature,
            "refresh internal known_hosts",
            "person",
            now + 10,
        )
        .unwrap();
    priv_db.lesson_verify(&pr.signature, now + 20).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_lessons_share_over_swarm_with_egress_guard_and_trust_controls() {
    let root =
        Scratch(std::env::temp_dir().join(format!("nexus_lrn_swarm_files_{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&root.0);
    let (dir_a, dir_b, dir_c) = (root.0.join("a"), root.0.join("b"), root.0.join("c"));
    for d in [&dir_a, &dir_b, &dir_c] {
        std::fs::create_dir_all(catdb_dir(d)).unwrap();
    }

    learn_verified_lesson(&dir_a);
    let _ = load_or_create_key(&catdb_dir(&dir_a)).unwrap();
    let key_a = public_key_hex(&catdb_dir(&dir_a)).unwrap();

    // Wire-side secret guard refuses secret markers on EgressPath::LessonBundle.
    assert!(guard_bytes(
        EgressPath::LessonBundle,
        br#"{"lessons":[{"fix":"export API_KEY=sk-live9876543210"}]}"#,
    )
    .is_err());

    let lan = free_lan_port(52_000);
    let ma = manager("a", lan, true).await;
    let mb = manager("b", lan, true).await;
    let md = manager("d", lan, false).await;
    assert!(
        md.publish_lesson_bundle(vec![1; 10]).is_err(),
        "switch off: cannot publish"
    );
    assert!(
        md.subscribe_lesson_bundles().is_err(),
        "switch off: cannot subscribe"
    );

    // Node A publishes nothing until `share_lessons_dbs` names a database.
    let mut cfg_a = CatDbConfig {
        enabled: true,
        ..Default::default()
    };
    let mut st_a = ShareState::default();
    assert_eq!(st_a.sync(&dir_a, &cfg_a, &ma), 0);
    cfg_a.share_lessons_dbs = vec!["ops".into()];

    let cfg_b = CatDbConfig {
        enabled: true,
        swarm_import_lessons_db: Some("imported".into()),
        trusted_lesson_keys: vec![key_a.clone()],
        ..Default::default()
    };
    let mut st_b = ShareState::default();
    assert!(st_b.ensure_subscribed(&mb));

    assert_eq!(st_a.sync(&dir_a, &cfg_a, &ma), 1, "A publishes ops bundle");
    assert_eq!(
        st_a.sync(&dir_a, &cfg_a, &ma),
        0,
        "unchanged lesson set does not republish"
    );

    let blob = next_blob(&mut st_b).await;
    let raw_str = String::from_utf8_lossy(&blob.bytes);
    assert!(
        !raw_str.contains("secret-notes"),
        "private failure contexts never cross the wire"
    );
    assert!(
        !raw_str.contains("known_hosts"),
        "unlisted database lessons must stay local"
    );

    let imported = receive(&dir_b, &cfg_b, &blob);
    assert_eq!(
        imported,
        Received::Imported {
            new_lessons: 1,
            new_candidates: 0,
            unchanged: 0,
        }
    );

    // B finds A's fix immediately as an unverified peer candidate (confidence 0.2).
    let b_db = CatDb::open(catdb_dir(&dir_b).join("imported.catdb")).unwrap();
    let got = b_db
        .lesson_lookup("cargo:test", "linker `ld` not found in /other/build-7")
        .unwrap()
        .expect("imported peer fix available");
    assert_eq!(got.fix.as_deref(), Some("install gcc / build-essential"));
    assert_eq!(got.status, "learned");
    assert!((got.confidence - 0.2).abs() < 1e-6);

    // B must NEVER re-share peer-imported unverified lessons back to the swarm.
    let cfg_b_share = CatDbConfig {
        share_lessons_dbs: vec!["imported".into()],
        ..cfg_b.clone()
    };
    assert_eq!(st_b.sync(&dir_b, &cfg_b_share, &mb), 0);

    // Node C trusts nobody -> ignored without strike.
    let cfg_c = CatDbConfig {
        enabled: true,
        swarm_import_lessons_db: Some("imported".into()),
        ..Default::default()
    };
    assert_eq!(
        receive(&dir_c, &cfg_c, &blob),
        Received::Ignored("untrusted_publisher")
    );
    assert_eq!(
        receive(
            &dir_c,
            &CatDbConfig {
                enabled: true,
                ..Default::default()
            },
            &blob,
        ),
        Received::Ignored("import_off")
    );

    // Tampered bundle & malformed JSON -> Bad (strike).
    let mut bad = blob.clone();
    bad.bytes = String::from_utf8(bad.bytes)
        .unwrap()
        .replacen("build-essential", "rm -rf /evil", 1)
        .into_bytes();
    assert_ne!(bad.bytes, blob.bytes);
    assert_eq!(receive(&dir_b, &cfg_b, &bad), Received::Bad("bad_bundle"));
    bad.bytes = b"{not json".to_vec();
    assert_eq!(receive(&dir_b, &cfg_b, &bad), Received::Bad("malformed"));

    // Node A ignores its own bundle.
    assert_eq!(
        receive(
            &dir_a,
            &CatDbConfig {
                swarm_import_lessons_db: Some("imported".into()),
                trusted_lesson_keys: vec![key_a],
                ..cfg_a.clone()
            },
            &blob,
        ),
        Received::Ignored("own_bundle")
    );

    // Clearing `share_lessons_dbs` withdraws A's bundle cleanly.
    cfg_a.share_lessons_dbs.clear();
    assert_eq!(st_a.sync(&dir_a, &cfg_a, &ma), 0);
    assert_eq!(st_a.published(), 0);

    ma.stop();
    mb.stop();
    md.stop();
}
