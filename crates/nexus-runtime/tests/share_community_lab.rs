// =============================================================================
// File: crates/nexus-runtime/tests/share_community_lab.rs
// Purpose: CSH-12b acceptance in the lab: community packages travel between real swarm managers (QUIC + TLS 1.3,
//          pinned keys, rendezvous discovery) with no peer address typed. A seeder with `share_community` on lists
//          itself under the community swarm id; a fetcher downloads a signed package's blocks over swarm sessions,
//          installs it after the full checks, then seeds it itself, so a third node still gets the package after
//          the publisher has left. A seeder with the switch off is never offered; a seeder that sends bad blocks is
//          banned for the fetch and collects swarm strikes until the manager refuses it.
// Inputs:  generated prompt files in a temporary folder; loopback UDP only (lab mode).
// Security controls exercised: NIST AC-3 / SWM-SR-7 (switch off = not advertised, nothing served), CWE-345 (bad
//          blocks refused, install re-verifies against the signed manifest), SWM-SR-6 (strikes, then refusal).
// Dependencies: nexus-swarm, nexus-share, ring (test signing key), tokio (workspace).
// =============================================================================

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use nexus_runtime::share_node;
use nexus_share::blocks::DiskBlocks;
use nexus_share::exchange;
use nexus_share::kinds::Kind;
use nexus_share::publish::{export_car, stage, InstallLimits, PackOptions};
use nexus_swarm::community::{self, BlockAccess, BlockAnswer, CommunityHook};
use nexus_swarm::discovery::{self, Directory, PeerTable};
use nexus_swarm::identity::NodeIdentity;
use nexus_swarm::manager::{ManagerConfig, SwarmManager};
use nexus_swarm::settings::{SwarmSettings, CONSENT_VERSION};
use nexus_swarm::transport::{EndpointOptions, SwarmEndpoint};
use ring::rand::SystemRandom;
use ring::signature::Ed25519KeyPair;

static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A fresh folder per call (parallel tests never share one).
fn tmp(tag: &str) -> PathBuf {
    let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("share_lab_{tag}_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Packs a four-file prompt item (about 600 KB, several 256 KiB leaves) into `out`; returns the manifest bytes.
fn package(src: &Path, out: &Path) -> Vec<u8> {
    std::fs::create_dir_all(src).unwrap();
    std::fs::write(src.join("README.md"), "# Lab prompt\n").unwrap();
    for i in 0..4u32 {
        let text: String = (0..150_000u32)
            .map(|j| char::from(b'a' + ((j.wrapping_mul(2_654_435_761) ^ i) % 26) as u8))
            .collect();
        std::fs::write(src.join(format!("prompt{i}.md")), text).unwrap();
    }
    let o = PackOptions {
        kind: Kind::parse("prompt").unwrap(),
        name: "lab-prompt".into(),
        version: "1.0.0".into(),
        title: "Lab prompt".into(),
        summary: "Community fetch lab package.".into(),
        licence: "MIT".into(),
        categories: vec![],
        tags: vec![],
        readme: Some("README.md".into()),
        publisher: None,
        parent: None,
        pointer_only: false,
        source_urls: vec![],
        mature: false,
        apply_redaction: false,
        created_at: String::new(),
    };
    std::fs::create_dir_all(out).unwrap();
    let staging = out.join("content");
    let mut s = stage(src, &staging, &o).unwrap();
    let pk = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let key = Ed25519KeyPair::from_pkcs8(pk.as_ref()).unwrap();
    let bytes = s.manifest.sign(&key, None).unwrap();
    export_car(&staging, &s.root, &out.join("content.car")).unwrap();
    std::fs::remove_dir_all(&staging).unwrap();
    std::fs::write(out.join("manifest.json"), &bytes).unwrap();
    bytes
}

/// Answers like an honest store but flips the last byte of every block it sends (a bad seeder).
struct Corrupting(share_node::DiskAnswer);

impl BlockAnswer for Corrupting {
    fn answer(&self, req: &[u8], access: BlockAccess) -> Vec<u8> {
        let mut a = self.0.answer(req, access);
        if req.get(1) == Some(&exchange::TYPE_GET) && a.first() == Some(&0) && a.len() > 2 {
            let l = a.len();
            a[l - 1] ^= 1;
        }
        a
    }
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

/// A lab manager meeting others at `rendezvous`, with `share_community` as given and an optional block hook.
async fn manager(
    tag: &str,
    rendezvous: &str,
    share_community: bool,
    hook: Option<CommunityHook>,
) -> SwarmManager {
    let s = SwarmSettings {
        enabled: true,
        consent_version: CONSENT_VERSION,
        lan_listen: false,
        rendezvous: vec![rendezvous.to_string()],
        max_disk_mb: 64,
        share_community,
        ..Default::default()
    };
    s.validate().unwrap();
    let id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let mut cfg = ManagerConfig::new(s, id, tmp(&format!("{tag}_state")));
    cfg.bind = "127.0.0.1:0".parse().unwrap();
    cfg.lan = None;
    cfg.announce_every = Duration::from_millis(200);
    cfg.lab = true;
    cfg.community = hook;
    let m = SwarmManager::start(cfg).await.unwrap();
    m.refresh().await;
    m
}

/// A seeder store holding the package in `pkg`.
fn seeded(pkg: &Path, tag: &str) -> Arc<DiskBlocks> {
    let st = share_node::open_store(&tmp(tag), share_node::DEFAULT_STORE_BYTES).unwrap();
    share_node::seed_package(st.as_ref(), pkg).unwrap();
    st
}

/// Fetches with `m`'s handle into a fresh folder, with a fresh store.
async fn fetch(
    m: &SwarmManager,
    manifest: &[u8],
    tag: &str,
) -> (
    Result<share_node::FetchOutcome, String>,
    Arc<DiskBlocks>,
    PathBuf,
) {
    let st = share_node::open_store(&tmp(&format!("{tag}_store")), 1 << 30).unwrap();
    let to = tmp(&format!("{tag}_out")).join("item");
    let r = share_node::fetch_package(
        &m.fetch_handle(),
        Arc::clone(&st),
        manifest.to_vec(),
        to.clone(),
        nexus_pq_sign::hybrid::Policy::default(),
        InstallLimits::default(),
        Duration::from_secs(5),
    )
    .await;
    (r, st, to)
}

fn same_files(a: &Path, b: &Path) {
    for i in 0..4 {
        let n = format!("prompt{i}.md");
        assert_eq!(
            std::fs::read(a.join(&n)).unwrap(),
            std::fs::read(b.join(&n)).unwrap()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn packages_travel_over_swarm_sessions_and_stay_available() {
    let (_r, entry) = rendezvous();
    let w = tmp("travel");
    let manifest = package(&w.join("src"), &w.join("pkg"));
    // The seed route's check accepts the signed package and refuses a CAR whose root is not the signed root.
    let check = nexus_share::blocks::MemBlocks::new(1 << 30);
    let (root, _) = nexus_runtime::share_routes::seed_checked(&check, &w.join("pkg")).unwrap();
    assert!(root.starts_with('b'));
    // A second package with one extra file has another root: its manifest beside the first CAR is refused.
    std::fs::create_dir_all(w.join("src2")).unwrap();
    std::fs::write(w.join("src2/extra.md"), "extra\n").unwrap();
    let other_manifest = package(&w.join("src2"), &w.join("other"));
    std::fs::create_dir_all(w.join("mixed")).unwrap();
    std::fs::copy(w.join("pkg/content.car"), w.join("mixed/content.car")).unwrap();
    std::fs::write(w.join("mixed/manifest.json"), &other_manifest).unwrap();
    assert_eq!(
        nexus_runtime::share_routes::seed_checked(&check, &w.join("mixed")).unwrap_err(),
        "root_mismatch"
    );
    // CSH-10: a seeded manifest is listed in the local index and found by the search route's query.
    let sw = w.join("swarm");
    std::fs::create_dir_all(nexus_runtime::share_routes::share_root(&sw)).unwrap();
    let added = nexus_runtime::share_routes::index_add(&sw, &manifest).unwrap();
    assert!(added.to_string().contains("new"), "{added}");
    let again = nexus_runtime::share_routes::index_add(&sw, &manifest).unwrap();
    assert!(again.to_string().contains("duplicate"), "{again}");
    assert!(nexus_runtime::share_routes::index_add(&sw, b"{}").is_err());
    let q = nexus_runtime::share_routes::search_query(&Default::default()).unwrap();
    let ix =
        nexus_share::index::Index::open(&nexus_runtime::share_routes::index_path(&sw)).unwrap();
    assert_eq!(ix.search(&q).unwrap().len(), 1);
    let cid = ix.search(&q).unwrap()[0].cid.clone();
    let (text, preview) = nexus_runtime::share_routes::listing_detail(&sw, &cid)
        .unwrap()
        .unwrap();
    assert_eq!(text.as_bytes(), &manifest[..]);
    assert!(preview.generated && preview.markdown.starts_with("# "));
    // CSH-PC-3: before the blocks are here the page says the README comes with the package, and once this
    // computer seeds the package the real README shows without an install.
    assert!(preview.pending && !preview.markdown.contains("did not include"));
    let own = share_node::open_store(&sw, share_node::DEFAULT_STORE_BYTES).unwrap();
    share_node::seed_package(own.as_ref(), &w.join("pkg")).unwrap();
    let (_, preview) = nexus_runtime::share_routes::listing_detail(&sw, &cid)
        .unwrap()
        .unwrap();
    assert!(!preview.generated && !preview.pending);
    assert_eq!(preview.markdown, "# Lab prompt\n");
    assert!(nexus_runtime::share_routes::listing_detail(&sw, "not-a-cid").is_err());
    // A: the publisher, seeding with the switch on.
    let a_store = seeded(&w.join("pkg"), "a_store");
    let a = manager("a", &entry, true, Some(share_node::hook(a_store))).await;
    // B fetches with no peer address typed: the rendezvous lists A under the community swarm id.
    let b_hold = tmp("b_hold");
    let b_store = share_node::open_store(&b_hold, share_node::DEFAULT_STORE_BYTES).unwrap();
    let b = manager(
        "b",
        &entry,
        true,
        Some(share_node::hook(Arc::clone(&b_store))),
    )
    .await;
    let to = tmp("b_out").join("item");
    let out = share_node::fetch_package(
        &b.fetch_handle(),
        Arc::clone(&b_store),
        manifest.clone(),
        to.clone(),
        nexus_pq_sign::hybrid::Policy::default(),
        InstallLimits::default(),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert!(out.report.blocks >= 4, "{out:?}");
    assert!(out.report.banned.is_empty());
    same_files(&to, &w.join("src"));
    // The publisher leaves; C still gets the package, from B's store (B seeds what it fetched).
    drop(a);
    b.refresh().await;
    let c = manager("c", &entry, true, None).await;
    let mut got = None;
    for _ in 0..30 {
        let (r, _st, to_c) = fetch(&c, &manifest, "c").await;
        if let Ok(o) = r {
            got = Some((o, to_c));
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let (o, to_c) = got.expect("C never fetched the package from B");
    assert_eq!(o.root_cid, out.root_cid);
    same_files(&to_c, &w.join("src"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_seeder_with_the_switch_off_is_never_offered() {
    let (_r, entry) = rendezvous();
    let w = tmp("off");
    let manifest = package(&w.join("src"), &w.join("pkg"));
    // The hook is given, but the user's switch is off: no community advert, nothing served (NIST AC-3).
    let store = seeded(&w.join("pkg"), "off_store");
    let _a = manager("off_a", &entry, false, Some(share_node::hook(store))).await;
    let b = manager("off_b", &entry, true, None).await;
    let (r, _, to) = fetch(&b, &manifest, "off_b").await;
    assert_eq!(r.unwrap_err(), "no_peers");
    assert!(!to.exists());
    assert!(b
        .peers()
        .offering(
            &community::community_swarm(),
            &nexus_swarm::capability::Capability::ShareCommunity,
            discovery::unix_now()
        )
        .is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bad_seeder_is_banned_and_struck_out() {
    let (_r, entry) = rendezvous();
    let w = tmp("bad");
    let manifest = package(&w.join("src"), &w.join("pkg"));
    let store = seeded(&w.join("pkg"), "bad_store");
    let evil = CommunityHook(Arc::new(Corrupting(share_node::DiskAnswer::new(store))));
    let _e = manager("bad_e", &entry, true, Some(evil)).await;
    let b = manager("bad_b", &entry, true, None).await;
    // Each fetch bans the bad seeder for that fetch and gives it one swarm strike; nothing is installed.
    for round in 0..3 {
        let (r, _, to) = fetch(&b, &manifest, &format!("bad_b{round}")).await;
        let e = r.unwrap_err();
        assert!(e.starts_with("no_peers"), "round {round}: {e}");
        assert!(!to.exists());
    }
    // Three strikes: the manager refuses the peer and does not dial it again.
    assert_eq!(b.status().banned_peers, 1);
    let (r, _, _) = fetch(&b, &manifest, "bad_b_after").await;
    assert_eq!(r.unwrap_err(), "no_peers");
}
