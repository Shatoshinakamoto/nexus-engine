//! File: crates/nexus-sitelearn/tests/secret_links.rs
//!
//! Purpose: a link that carries a secret (a token, a signature, a session) is not opened, not learned and not written
//! down in clear; the crawl marks it as skipped and goes on with the other pages. And a page's passages are found
//! again by where they came from, never by their number alone.
//!
//! What is held here, for both stores a site can be learned into (`catdb` and `nxdb`):
//! - such links on a page, in a sitemap and behind a redirect, and one left in the queue by an older version;
//! - a start link with a secret is refused before any request, and the audit row does not hold the secret;
//! - forgetting or sharing a learned site never touches a document that is not from that site;
//! - a shared bundle leaves such pages out, and an incoming one skips them and keeps the rest.
//!
//! Security tests: CWE-522 / CWE-598 (secrets in links), CWE-532 (in the audit rows), CWE-639 (a noted number that
//! points at somebody else's document), CWE-835 (a page that is asked for again in every round).
//!
//! Security: test-only code, never shipped (NIST SP 800-218 PW.8). The loopback server is reachable only through the
//! test-only `insecure_allow_private_hosts` exception (INSECURE — DEV ONLY).
//!
//! Dependencies: std TCP server, nexus-catdb, nexus-nxdb, rusqlite, serde_json, hex (workspace pins).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nexus_catdb::CatDb;
use nexus_sitelearn::bundle::{self, BundleBody, ImportOutcome, SignedBundle};
use nexus_sitelearn::net::StaticResolver;
use nexus_sitelearn::{LearnRequest, RequestOutcome, SiteLearnConfig, SiteLearner};

const NOTE: &str = "the blue plum is a person's own note";

/// A made-up secret: long, with letters and digits, and easy to look for in files.
fn secret() -> String {
    format!("{}7", "t".repeat(31))
}

type Log = Arc<Mutex<Vec<String>>>;

/// Starts a test site that serves `routes` (path -> content type, body). A body `-> path` is a redirect, and `PORT` in a
/// body becomes the site's own port.
fn start(routes: HashMap<String, (&'static str, String)>) -> (u16, Log) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let (lg, routes) = (Arc::clone(&log), Arc::new(routes));
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            s.set_read_timeout(Some(Duration::from_secs(5))).ok();
            let mut buf = vec![0u8; 8192];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
            lg.lock().unwrap().push(path.clone());
            let answer = match routes.get(&path) {
                None => {
                    "HTTP/1.1 404 X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                }
                Some((ctype, body)) => {
                    let body = body.replace("PORT", &port.to_string());
                    match body.strip_prefix("-> ") {
                        Some(to) => format!(
                            "HTTP/1.1 302 X\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        ),
                        None => format!(
                            "HTTP/1.1 200 X\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        ),
                    }
                }
            };
            let _ = s.write_all(answer.as_bytes());
        }
    });
    (port, log)
}

/// The small site: a front page that links to an ordinary page and to pages behind a secret.
fn site() -> HashMap<String, (&'static str, String)> {
    let s = secret();
    HashMap::from([
        (
            "/docs/".to_string(),
            (
                "text/html",
                format!(
                    "<title>Home</title><p>The garden has fruit trees.</p>\
                     <a href=\"plain.html?page=2\">p</a> <a href=\"view.html?access_token={s}\">v</a> \
                     <a href=\"view.html?access_token={s}x&amp;page=3\">w</a> <a href=\"moved.html\">m</a>"
                ),
            ),
        ),
        (
            "/docs/plain.html?page=2".to_string(),
            ("text/html", "<title>Plain</title><p>Cherries are red.</p>".into()),
        ),
        (
            format!("/docs/view.html?access_token={s}"),
            ("text/html", "<title>View</title><p>Zebras are striped.</p>".into()),
        ),
        (
            "/docs/moved.html".to_string(),
            ("text/html", format!("-> /docs/seen.html?sessionid={s}")),
        ),
        (
            format!("/docs/seen.html?sessionid={s}"),
            ("text/html", "<title>Seen</title><p>Apples keep well in winter.</p>".into()),
        ),
        (
            "/sitemap.xml".to_string(),
            (
                "application/xml",
                format!(
                    "<urlset><url><loc>http://site.test:PORT/docs/map.html?token={s}</loc></url></urlset>"
                ),
            ),
        ),
    ])
}

fn config(port: u16, sink: &str) -> SiteLearnConfig {
    SiteLearnConfig {
        enabled: true,
        https_only: false,
        allowed_ports: vec![port],
        // SECURITY-WARNING: INSECURE — DEV ONLY (reaches the test's own loopback server).
        insecure_allow_private_hosts: vec!["site.test".into()],
        min_host_delay_ms: 1_000,
        pages_per_tick: 50,
        sink: sink.into(),
        ..Default::default()
    }
}

fn learner(port: u16, dir: &Path, sink: &str) -> SiteLearner {
    let lo: IpAddr = "127.0.0.1".parse().unwrap();
    let names = Arc::new(StaticResolver(vec![("site.test".into(), lo)]));
    SiteLearner::with_resolver(config(port, sink), dir, names).unwrap()
}

fn tempdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "sitelearn-links-{tag}-{}-{}",
        std::process::id(),
        nexus_sitelearn::now_ms()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn request(port: u16, link: &str) -> LearnRequest {
    LearnRequest {
        url: format!("http://site.test:{port}{link}"),
        requested_by: "pheonix".into(),
        catdb: "web".into(),
        ..Default::default()
    }
}

/// Learns `/docs/` to the end (every round must succeed) and returns the site's number.
async fn learn(sl: &mut SiteLearner, port: u16) -> i64 {
    let RequestOutcome::Accepted { site_id, .. } =
        sl.request(&request(port, "/docs/")).await.unwrap()
    else {
        panic!("not accepted")
    };
    to_end(sl, site_id).await;
    site_id
}

async fn to_end(sl: &mut SiteLearner, site: i64) {
    for _ in 0..10 {
        sl.tick(Duration::from_secs(20)).await.unwrap();
        if sl.ledger().site(site).unwrap().status == "idle" {
            return;
        }
    }
    panic!("the site never finished");
}

fn ledger(dir: &Path) -> rusqlite::Connection {
    rusqlite::Connection::open(dir.join("sitelearn.ledger")).unwrap()
}

/// Every queue row of one path: (link, state, code).
fn rows(dir: &Path, path: &str) -> Vec<(String, String, Option<String>)> {
    let con = ledger(dir);
    let mut st = con
        .prepare("SELECT url, state, last_error FROM frontier WHERE url LIKE ?1 ORDER BY url")
        .unwrap();
    let r = st
        .query_map([format!("%{path}%")], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .unwrap();
    r.map(Result::unwrap).collect()
}

/// Whether any file below `dir` holds `text`.
fn on_disk(dir: &Path, text: &str) -> bool {
    std::fs::read_dir(dir).unwrap().any(|e| {
        let p = e.unwrap().path();
        if p.is_dir() {
            return on_disk(&p, text);
        }
        let b = std::fs::read(&p).unwrap();
        b.windows(text.len()).any(|w| w == text.as_bytes())
    })
}

/// A person teaches their own note into the store that sites are learned into; returns its number.
fn teach_note(dir: &Path, sink: &str) -> i64 {
    if sink == "catdb" {
        let mut db = CatDb::open(dir.join("web.catdb")).unwrap();
        return db.teach("things/fruit", NOTE, "chat").unwrap().passage_id;
    }
    let mut st = nexus_nxdb::store::EditStore::open(&dir.join("web.nxdb")).unwrap();
    let r = st
        .teach_with_source("things/fruit", NOTE, None, Some("chat"))
        .unwrap();
    i64::try_from(r.id).unwrap()
}

/// Whether the person's note is still in the store.
fn has_note(dir: &Path, sink: &str, id: i64) -> bool {
    if sink == "catdb" {
        let db = CatDb::open(dir.join("web.catdb")).unwrap();
        return db.passage_text(id).is_ok_and(|(_, _, t)| t == NOTE);
    }
    let st = nexus_nxdb::store::Store::open(&dir.join("web.nxdb"), 64).unwrap();
    let all = st.passages(None, 200, 0).unwrap();
    all.passages.iter().any(|p| p.preview == NOTE)
}

async fn a_link_with_a_secret_is_skipped(sink: &str) {
    let (port, log) = start(site());
    let dir = tempdir(&format!("skip-{sink}"));
    let mut sl = learner(port, &dir, sink);
    let site_id = learn(&mut sl, port).await;

    let asked = log.lock().unwrap().clone();
    assert!(
        !asked.iter().any(|p| p.contains("token=")),
        "{sink}: a link with a secret was opened: {asked:?}"
    );
    // One row says that something was left out and why, without the secret, however often the link changes.
    for path in ["/docs/view.html", "/docs/map.html"] {
        let r = rows(&dir, path);
        assert_eq!(r.len(), 1, "{sink} {path}: {r:?}");
        assert_eq!(
            (r[0].1.as_str(), r[0].2.as_deref()),
            ("skipped", Some("link_secret")),
            "{sink} {path}: {r:?}"
        );
    }
    // The other pages were learned, the one behind the redirect too.
    let pages = sl.ledger().pages(site_id, 50).unwrap();
    let mut titles: Vec<&str> = pages.iter().map(|p| p.title.as_str()).collect();
    titles.sort_unstable();
    assert_eq!(titles, ["Home", "Plain", "Seen"], "{sink}");
    assert!(!on_disk(&dir, &secret()), "{sink}: the secret is in a file");

    // A refresh queues every link again and still opens none of them.
    ledger(&dir)
        .execute("UPDATE site SET next_refresh_at = 0", [])
        .unwrap();
    log.lock().unwrap().clear();
    let r = sl.tick(Duration::from_secs(20)).await.unwrap();
    assert_eq!(r.refreshes_started, 1);
    to_end(&mut sl, site_id).await;
    let asked = log.lock().unwrap().clone();
    assert!(
        !asked
            .iter()
            .any(|p| p.contains("view") || p.contains("map.html")),
        "{asked:?}"
    );
    assert_eq!(
        rows(&dir, "/docs/view.html")[0].2.as_deref(),
        Some("link_secret")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_with_a_secret_is_skipped_in_a_catdb() {
    a_link_with_a_secret_is_skipped("catdb").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_with_a_secret_is_skipped_in_an_nxdb_store() {
    a_link_with_a_secret_is_skipped("nxdb").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_start_link_with_a_secret_is_refused_before_any_request() {
    let (port, log) = start(site());
    let dir = tempdir("start");
    let mut sl = learner(port, &dir, "catdb");
    let link = format!("/docs/view.html?access_token={}", secret());
    let e = sl.request(&request(port, &link)).await.unwrap_err();
    assert_eq!(e.0, "link_secret");
    assert!(sl.ledger().sites().unwrap().is_empty());
    sl.tick(Duration::from_secs(5)).await.unwrap();
    assert!(log.lock().unwrap().is_empty(), "a request was sent");
    // The refusal is audited like every other one, without the secret.
    let (url, outcome): (String, String) = ledger(&dir)
        .query_row("SELECT url, outcome FROM request", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert!(url.contains("/docs/view.html"), "{url}");
    assert_eq!(outcome, "link_secret");
    drop(sl);
    assert!(!on_disk(&dir, &secret()), "the secret is in a file");
}

async fn a_link_left_in_the_queue_does_not_stop_the_site(sink: &str) {
    let (port, log) = start(site());
    let dir = tempdir(&format!("queue-{sink}"));
    let mut sl = learner(port, &dir, sink);
    let RequestOutcome::Accepted { site_id, .. } =
        sl.request(&request(port, "/docs/")).await.unwrap()
    else {
        panic!("not accepted")
    };
    // An older version wrote the whole link into the queue, before the front page.
    let link = format!(
        "http://site.test:{port}/docs/view.html?access_token={}",
        secret()
    );
    ledger(&dir)
        .execute(
            "INSERT INTO frontier(site, url_key, url, depth, state, discovered_at, generation) \
             VALUES (?1, ?2, ?3, 0, 'queued', 0, 1)",
            rusqlite::params![site_id, "0".repeat(64), link],
        )
        .unwrap();
    to_end(&mut sl, site_id).await;
    let asked = log.lock().unwrap().clone();
    assert!(
        !asked.iter().any(|p| p.contains("access_token")),
        "{asked:?}"
    );
    let r = rows(&dir, "access_token");
    assert_eq!(r[0].2.as_deref(), Some("link_secret"), "{r:?}");
    assert_eq!(sl.ledger().site(site_id).unwrap().pages_learned, 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_left_in_the_queue_does_not_stop_a_catdb_site() {
    a_link_left_in_the_queue_does_not_stop_the_site("catdb").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_left_in_the_queue_does_not_stop_an_nxdb_site() {
    a_link_left_in_the_queue_does_not_stop_the_site("nxdb").await;
}

async fn a_site_never_takes_another_document_along(sink: &str) {
    let (port, _log) = start(site());
    let dir = tempdir(&format!("number-{sink}"));
    let mut sl = learner(port, &dir, sink);
    let site_id = learn(&mut sl, port).await;
    // The noted number of one page points at a person's note (its passage was forgotten by hand, and an older
    // version gave the number again).
    let note = teach_note(&dir, sink);
    let changed = ledger(&dir)
        .execute(
            "UPDATE page SET passage_id = ?1, passage_ids = '[' || ?1 || ']' WHERE title = 'Plain'",
            [note],
        )
        .unwrap();
    assert_eq!(changed, 1);
    if sink == "catdb" {
        // SECURITY: the note is a person's own; a bundle signed for other people must not hold it (CWE-200).
        let b = sl.export_bundle(site_id).unwrap();
        assert!(!b.body.contains(NOTE), "the note is in the shared bundle");
        assert!(
            b.body.contains("fruit trees"),
            "the site's own pages are shared"
        );
    }
    let n = sl.forget_site(site_id, true).unwrap();
    assert_eq!(
        n, 2,
        "only the site's own passages are forgotten and counted"
    );
    assert!(
        has_note(&dir, sink, note),
        "{sink}: the person's note is gone"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_site_never_takes_another_document_along_in_a_catdb() {
    a_site_never_takes_another_document_along("catdb").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_site_never_takes_another_document_along_in_an_nxdb_store() {
    a_site_never_takes_another_document_along("nxdb").await;
}

/// A redirect may put a session into the path. It belongs neither into the category nor into any file.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_in_a_redirect_is_not_written_down() {
    let mut pages = site();
    let to = format!("/docs/shop;jsessionid={}/cart.html", secret());
    pages.insert("/docs/moved.html".into(), ("text/html", format!("-> {to}")));
    let cart = "<title>Cart</title><p>Pears are sold by weight.</p>";
    pages.insert(to, ("text/html", cart.into()));
    let robots = "User-agent: *\nAllow: /\nSitemap: http://site.test:PORT/docs/map.xml?token=";
    pages.insert(
        "/robots.txt".into(),
        ("text/plain", format!("{robots}{}\n", secret())),
    );
    let (port, _log) = start(pages);
    let dir = tempdir("session");
    let mut sl = learner(port, &dir, "catdb");
    let site_id = learn(&mut sl, port).await;
    let learned = sl.ledger().pages(site_id, 50).unwrap();
    assert!(learned.iter().any(|p| p.title == "Cart"), "{learned:?}");
    drop(sl);
    assert!(!on_disk(&dir, &secret()), "the session is in a file");
}

/// A page that the store cannot take is skipped, a stray control character does not make it one, and the round goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_page_the_store_cannot_take_does_not_stop_the_site() {
    let mut pages = site();
    // The link fits, but not with the "#part-2" of a long page behind it.
    let base = "http://site.test:PORT0/docs/".len();
    let long = format!("/docs/{}", "a".repeat(2_046 - base));
    let text = "<p>Quinces are hard and sour until they are cooked.</p>".repeat(400);
    pages.insert(
        "/docs/plain.html?page=2".into(),
        (
            "text/html",
            format!("<title>Plain\u{c}er\u{1}</title><p>Cherries\0 are red.</p><a href=\"{long}\">l</a>"),
        ),
    );
    let body = format!("<title>Long</title>{text}");
    pages.insert(long.clone(), ("text/html", body));
    let (port, log) = start(pages);
    let dir = tempdir("not-storable");
    let mut sl = learner(port, &dir, "catdb");
    let site_id = learn(&mut sl, port).await;
    let asked = log.lock().unwrap().iter().filter(|p| **p == long).count();
    assert_eq!(asked, 1);
    let r = rows(&dir, &"a".repeat(200));
    assert_eq!(
        (r[0].1.as_str(), r[0].2.as_deref()),
        ("skipped", Some("not_storable"))
    );
    assert_eq!(sl.ledger().site(site_id).unwrap().pages_learned, 3);
    drop(sl);
    let db = CatDb::open(dir.join("web.catdb")).unwrap();
    let all = db.passages(None, 100, 0).unwrap();
    assert_eq!(all.len(), 3, "no half of the long page is left: {all:?}");
}

/// Signs `body` with the key of `dir` (the v1 envelope: Ed25519 over the body bytes).
fn signed(dir: &Path, body: &BundleBody) -> SignedBundle {
    let key = bundle::load_or_create_key(dir).unwrap();
    let body = serde_json::to_string(body).unwrap();
    SignedBundle {
        signature: hex::encode(key.sign(body.as_bytes()).as_ref()),
        body,
        public_key: bundle::public_key_hex(dir).unwrap(),
        pq_alg: None,
        pq_public_key: None,
        pq_signature: None,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bundle_leaves_links_with_a_secret_out() {
    let (port, _log) = start(site());
    let dir = tempdir("bundle");
    let mut sl = learner(port, &dir, "catdb");
    let site_id = learn(&mut sl, port).await;
    let clean: BundleBody = serde_json::from_str(&sl.export_bundle(site_id).unwrap().body).unwrap();
    assert_eq!(clean.pages.len(), 3);
    // An older version learned the page behind the secret under its whole link.
    let link = format!(
        "http://site.test:{port}/docs/plain.html?access_token={}",
        secret()
    );
    ledger(&dir)
        .execute("UPDATE page SET url = ?1 WHERE title = 'Plain'", [&link])
        .unwrap();
    let b = sl.export_bundle(site_id).unwrap();
    assert!(
        !b.body.contains(&secret()),
        "the secret is in the shared bundle"
    );
    assert_eq!(
        serde_json::from_str::<BundleBody>(&b.body)
            .unwrap()
            .pages
            .len(),
        2
    );

    // An incoming bundle with such a page: that page is skipped, the others are stored.
    let mut body = clean;
    for p in body.pages.iter_mut().filter(|p| p.title == "Plain") {
        p.url = link.clone();
    }
    for p in body.pages.iter_mut().filter(|p| p.title == "Seen") {
        p.final_url = link.clone();
    }
    let other = tempdir("bundle-in");
    let mut sl2 = learner(port, &other, "catdb");
    let out = sl2
        .import_bundle(&signed(&other, &body), "web", None)
        .unwrap();
    let ImportOutcome::Imported { pages, .. } = out else {
        panic!("{out:?}")
    };
    assert_eq!(pages, 2);
    drop(sl2);
    assert!(!on_disk(&other, &secret()), "the secret is in a file");
}
