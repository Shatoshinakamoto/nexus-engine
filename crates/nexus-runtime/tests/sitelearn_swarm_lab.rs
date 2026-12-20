// =============================================================================
// File: crates/nexus-runtime/tests/sitelearn_swarm_lab.rs
// Purpose: Two-node lab for SL-7b (docs/features/site-learning.md) over the real NEXUS swarm transport
//          (`nexus-swarm`, loopback UDP + LAN multicast with TTL 1). Node A crawls a small local test site and
//          shares its signed bundle on the `share.sites` topic (`sitelearn_share::ShareState::sync`). Node B, which
//          lists A's key and names an import database, receives it and imports it without one request to the site;
//          a second request on B answers `already_learned`. A node that does not trust A ignores the bundle (no
//          strike); altered bytes are a strike. A node with `share_sites` off can neither publish nor subscribe.
// Inputs/Outputs: per-test temporary folders; a std TCP "site" on 127.0.0.1 reached only through the test-only
//                 `insecure_allow_private_hosts` exception (INSECURE — DEV ONLY). No internet.
// Security controls exercised: deny by default (switch off), CWE-347/CWE-345 (signature + trusted publisher before
//   import), SWM-SR-6 (strike only for provable faults), no re-fetch after import.
// Dependencies: nexus_runtime, nexus_sitelearn, nexus_swarm (workspace crates), tokio.
// =============================================================================

use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use nexus_runtime::sitelearn_share::{receive, Received, ShareState};
use nexus_sitelearn::net::StaticResolver;
use nexus_sitelearn::{LearnRequest, RequestOutcome, SiteLearnConfig, SiteLearner};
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

/// Robots, a seed page linking one more page. Counts every request it serves.
fn start_site(hits: Arc<AtomicUsize>) -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            hits.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
            let (ctype, body) = match path.as_str() {
                "/robots.txt" => ("text/plain", "User-agent: *\nAllow: /\n".to_string()),
                "/kb/" => ("text/html", format!("<title>Ice</title><p>Index of ice notes.</p><a href=\"http://site.test:{port}/kb/a.html\">a</a>")),
                "/kb/a.html" => ("text/html", "<title>Sea ice</title><p>Sea ice forms when ocean water freezes; brine channels drain salt.</p>".to_string()),
                _ => ("text/plain", String::new()),
            };
            let status = if body.is_empty() {
                "404 Not Found"
            } else {
                "200 OK"
            };
            let _ = s.write_all(
                format!("HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                    .as_bytes(),
            );
        }
    });
    port
}

fn config(port: u16) -> SiteLearnConfig {
    SiteLearnConfig {
        enabled: true,
        https_only: false,
        allowed_ports: vec![port],
        // SECURITY-WARNING: INSECURE — DEV ONLY (reaches the test's own loopback server).
        insecure_allow_private_hosts: vec!["site.test".into()],
        min_host_delay_ms: 1_000,
        pages_per_tick: 50,
        ..Default::default()
    }
}

fn resolver() -> Arc<StaticResolver> {
    let lo: IpAddr = "127.0.0.1".parse().unwrap();
    Arc::new(StaticResolver(vec![("site.test".into(), lo)]))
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

async fn manager(tag: &str, port: u16, share_sites: bool) -> SwarmManager {
    let s = SwarmSettings {
        enabled: true,
        consent_version: CONSENT_VERSION,
        lan_listen: true,
        share_sites,
        ..Default::default()
    };
    let id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let dir = std::env::temp_dir().join(format!("nexus_sl_swarm_{tag}_{}", std::process::id()));
    let mut cfg = ManagerConfig::new(s, id, dir);
    cfg.bind = "127.0.0.1:0".parse().unwrap();
    cfg.lan = Some((LAN_GROUP_V4, port));
    cfg.announce_every = Duration::from_millis(200);
    cfg.lab = true;
    SwarmManager::start(cfg).await.unwrap()
}

/// Waits up to 20 s for a received bundle on `st`.
async fn next_blob(st: &mut ShareState) -> nexus_swarm::topic::ReceivedBlob {
    for _ in 0..100 {
        if let Some(b) = st.take_received().into_iter().next() {
            return b;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("no bundle within 20 s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crawl_shared_over_the_swarm_is_imported_once_by_a_trusting_node() {
    let root =
        Scratch(std::env::temp_dir().join(format!("nexus_sl_swarm_files_{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&root.0);
    let hits = Arc::new(AtomicUsize::new(0));
    let site_port = start_site(Arc::clone(&hits));
    let base = format!("http://site.test:{site_port}");

    // Node A crawls the site.
    let dir_a = root.0.join("a");
    std::fs::create_dir_all(&dir_a).unwrap();
    let mut sl_a = SiteLearner::with_resolver(config(site_port), &dir_a, resolver()).unwrap();
    let req = LearnRequest {
        url: format!("{base}/kb/"),
        requested_by: "u".into(),
        catdb: "ice".into(),
        ..Default::default()
    };
    let RequestOutcome::Accepted { site_id, .. } = sl_a.request(&req).await.unwrap() else {
        panic!()
    };
    for _ in 0..12 {
        sl_a.tick(Duration::from_secs(3)).await.unwrap();
        if sl_a.ledger().site(site_id).unwrap().status == "idle" {
            break;
        }
    }
    assert_eq!(sl_a.ledger().site(site_id).unwrap().status, "idle");
    let key_a = sl_a.public_key().unwrap();
    let served = hits.load(Ordering::SeqCst);

    // Swarm: A and B with `share_sites`, D without.
    let lan = free_lan_port(47_000);
    let ma = manager("a", lan, true).await;
    let mb = manager("b", lan, true).await;
    let md = manager("d", lan, false).await;
    assert!(
        md.publish_site_bundle(vec![1; 10]).is_err(),
        "switch off: nothing published"
    );
    assert!(
        md.subscribe_site_bundles().is_err(),
        "switch off: nothing collected"
    );

    // Node B trusts A and imports into `ice`; node C (same swarm view as B) trusts nobody.
    let dir_b = root.0.join("b");
    std::fs::create_dir_all(&dir_b).unwrap();
    let mut cfg_b = config(site_port);
    cfg_b.trusted_bundle_keys = vec![key_a.clone()];
    cfg_b.swarm_import_catdb = Some("ice".into());
    let mut sl_b = SiteLearner::with_resolver(cfg_b, &dir_b, resolver()).unwrap();
    let mut st_b = ShareState::default();
    assert!(st_b.ensure_subscribed(&mb));

    let mut st_a = ShareState::default();
    assert_eq!(st_a.sync(&sl_a, &ma), 1, "A publishes its one learned site");
    assert_eq!(st_a.sync(&sl_a, &ma), 0, "nothing new: no re-publish");

    let blob = next_blob(&mut st_b).await;
    let r = receive(&mut sl_b, Some("ice"), &blob);
    let Received::Imported { site_id: sb, pages } = r else {
        panic!("{r:?}")
    };
    assert_eq!(pages, 2);
    assert_eq!(
        sl_b.ledger().site(sb).unwrap().origin.as_deref(),
        Some(key_a.as_str())
    );
    let again = sl_b.request(&req).await.unwrap();
    assert!(
        matches!(again, RequestOutcome::AlreadyLearned { .. }),
        "{again:?}"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        served,
        "the import made no request to the site"
    );
    // B never re-shares an imported site.
    assert_eq!(st_b.sync(&sl_b, &mb), 0);

    // C does not trust A: ignored, no strike. Altered bytes: a strike-worthy fault. Import off: ignored.
    let dir_c = root.0.join("c");
    std::fs::create_dir_all(&dir_c).unwrap();
    let mut sl_c = SiteLearner::with_resolver(config(site_port), &dir_c, resolver()).unwrap();
    assert_eq!(
        receive(&mut sl_c, Some("ice"), &blob),
        Received::Ignored("untrusted_publisher")
    );
    assert_eq!(
        receive(&mut sl_c, None, &blob),
        Received::Ignored("import_off")
    );
    let mut bad = blob.clone();
    bad.bytes = String::from_utf8(bad.bytes)
        .unwrap()
        .replace("brine", "BRINE")
        .into_bytes();
    assert_eq!(
        receive(&mut sl_b, Some("ice"), &bad),
        Received::Bad("bad_bundle")
    );
    bad.bytes = b"{not json".to_vec();
    assert_eq!(
        receive(&mut sl_b, Some("ice"), &bad),
        Received::Bad("malformed")
    );

    // Forgetting the site on A withdraws its bundle.
    sl_a.forget_site(site_id, false).unwrap();
    st_a.sync(&sl_a, &ma);
    assert_eq!(st_a.published(), 0);
    ma.stop();
    mb.stop();
    md.stop();
}
