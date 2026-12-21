//! File: crates/nexus-sitelearn/tests/site_learning_batch2.rs
//!
//! Purpose: end-to-end tests of the second batch of site learning against a local test site whose
//! pages can change between refreshes:
//! - SL-3 sitemaps: robots.txt `Sitemap:` -> sitemap index -> urlset seeds the crawl; off-host
//!   sitemaps and out-of-scope links are ignored; on refresh, a page whose `<lastmod>` is older
//!   than our copy is not requested at all.
//! - SL-5 chunks: a long page with headings becomes several passages, each with its context line.
//! - SL-8 changes: refresh summary counts changed and removed pages; a page the site deleted is
//!   forgotten from the catdb.
//! - SL-6 per-requester daily page quota.
//!
//! Security: the loopback server is reachable only through the test-only
//! `insecure_allow_private_hosts` exception (INSECURE — DEV ONLY).
//!
//! Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nexus_catdb::CatDb;
use nexus_sitelearn::net::StaticResolver;
use nexus_sitelearn::{LearnRequest, RequestOutcome, SiteLearnConfig, SiteLearner};

type Routes = Arc<Mutex<HashMap<String, (u16, String, String)>>>;
type Log = Arc<Mutex<Vec<String>>>;

fn start(routes: Routes) -> (u16, Log) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let lg = Arc::clone(&log);
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let routes = Arc::clone(&routes);
            let lg = Arc::clone(&lg);
            std::thread::spawn(move || {
                s.set_read_timeout(Some(Duration::from_secs(5))).ok();
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                lg.lock().unwrap().push(path.clone());
                let (status, ctype, body) = routes.lock().unwrap().get(&path).cloned().unwrap_or((
                    404,
                    "text/plain".into(),
                    String::new(),
                ));
                let _ = s.write_all(
                    format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            });
        }
    });
    (port, log)
}

fn set(routes: &Routes, path: &str, ctype: &str, body: String) {
    routes
        .lock()
        .unwrap()
        .insert(path.to_string(), (200, ctype.to_string(), body));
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
        chunk_chars: 800,
        ..Default::default()
    }
}

fn resolver() -> Arc<StaticResolver> {
    let lo: IpAddr = "127.0.0.1".parse().unwrap();
    Arc::new(StaticResolver(vec![
        ("site.test".into(), lo),
        ("evil.test".into(), "93.184.215.14".parse().unwrap()),
    ]))
}

fn tempdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "sitelearn-b2-{tag}-{}-{}",
        std::process::id(),
        nexus_sitelearn::now_ms()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

async fn to_end(sl: &mut SiteLearner, site: i64) -> nexus_sitelearn::TickReport {
    let mut last = Default::default();
    for _ in 0..40 {
        let r = sl.tick(Duration::from_secs(20)).await.unwrap();
        let done = !r.finished.is_empty();
        last = r;
        if done {
            return last;
        }
        let st = sl.ledger().site(site).unwrap().status;
        if st != "crawling" {
            return last;
        }
    }
    panic!("site never finished: {last:?}");
}

fn long_page() -> String {
    let para = "Glaciers move by internal deformation and basal sliding over wet beds. ".repeat(8);
    format!(
        "<title>Glaciers</title><main><h1>Glaciers</h1><p>{para}</p><h2>Erosion</h2><p>{para} Abrasion and plucking.</p>\
         <h2>Deposition</h2><p>{para} Moraines and drumlins.</p></main>"
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn sitemaps_chunks_changes_and_lastmod_refresh() {
    let routes: Routes = Arc::new(Mutex::new(HashMap::new()));
    let (port, log) = start(Arc::clone(&routes));
    let base = format!("http://site.test:{port}");
    set(
        &routes,
        "/robots.txt",
        "text/plain",
        format!("User-agent: *\nAllow: /\nSitemap: {base}/sm-index.xml\n"),
    );
    set(
        &routes,
        "/sm-index.xml",
        "application/xml",
        format!(
            "<sitemapindex><sitemap><loc>{base}/sm1.xml</loc></sitemap><sitemap><loc>http://evil.test:{port}/sm.xml</loc></sitemap></sitemapindex>"
        ),
    );
    let urlset = |b_lastmod: &str| {
        format!(
            "<urlset><url><loc>{base}/kb/a.html</loc><lastmod>2020-01-01</lastmod></url>\
             <url><loc>{base}/kb/b.html</loc><lastmod>{b_lastmod}</lastmod></url>\
             <url><loc>{base}/kb/long.html</loc></url><url><loc>{base}/other/x.html</loc></url></urlset>"
        )
    };
    set(&routes, "/sm1.xml", "application/xml", urlset("2020-01-01"));
    set(
        &routes,
        "/kb/",
        "text/html",
        "<title>KB</title><p>Knowledge base about ice and snow.</p>".into(),
    );
    set(
        &routes,
        "/kb/a.html",
        "text/html",
        "<title>Sea ice</title><p>Sea ice forms when ocean water freezes.</p>".into(),
    );
    set(
        &routes,
        "/kb/b.html",
        "text/html",
        "<title>Snow</title><p>Snowflakes are ice crystals with six arms.</p>".into(),
    );
    set(&routes, "/kb/long.html", "text/html", long_page());

    let dir = tempdir("main");
    let mut sl = SiteLearner::with_resolver(config(port), &dir, resolver()).unwrap();
    let RequestOutcome::Accepted { site_id, .. } = sl
        .request(&LearnRequest {
            url: format!("{base}/kb/"),
            requested_by: "u".into(),
            catdb: "ice".into(),
            ..Default::default()
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    let r = to_end(&mut sl, site_id).await;
    let paths = log.lock().unwrap().clone();
    assert_eq!(
        &paths[..3],
        &["/robots.txt", "/sm-index.xml", "/sm1.xml"],
        "{paths:?}"
    );
    assert!(
        !paths.contains(&"/other/x.html".to_string()),
        "out-of-scope sitemap link fetched"
    );
    assert_eq!(
        sl.ledger().site(site_id).unwrap().pages_learned,
        4,
        "{paths:?}"
    );
    let fin = &r.finished[0];
    assert_eq!(
        (fin.changes.new, fin.changes.changed, fin.changes.removed),
        (4, 0, 0),
        "{fin:?}"
    );

    // SL-5: the long page is several passages, each naming its page, section and source.
    let pages = sl.ledger().pages(site_id, 10).unwrap();
    let long = pages.iter().find(|p| p.url.ends_with("long.html")).unwrap();
    assert!(long.passage_ids.len() >= 3, "{long:?}");
    let db = CatDb::open(dir.join("ice.catdb")).unwrap();
    let ctx = db
        .context("how do glaciers deposit moraines and drumlins", 2, 4000, 2)
        .unwrap();
    assert!(ctx.block.contains("Glaciers › Deposition"), "{}", ctx.block);
    assert!(
        ctx.block.contains("Source: http://site.test"),
        "{}",
        ctx.block
    );
    drop(db);

    // Generation 2: b changes (new lastmod), long is deleted by the site, a is unchanged by lastmod.
    set(&routes, "/sm1.xml", "application/xml", urlset("2099-01-01"));
    set(
        &routes,
        "/kb/b.html",
        "text/html",
        "<title>Snow</title><p>Snowflakes are ice crystals; graupel is rimed snow.</p>".into(),
    );
    routes.lock().unwrap().remove("/kb/long.html");
    let con = rusqlite::Connection::open(dir.join("sitelearn.ledger")).unwrap();
    con.execute_batch("UPDATE site SET next_refresh_at = 0")
        .unwrap();
    drop(con);
    let before = log.lock().unwrap().len();
    let r = to_end(&mut sl, site_id).await;
    let gen2: Vec<String> = log.lock().unwrap()[before..].to_vec();
    assert!(
        !gen2.contains(&"/kb/a.html".to_string()),
        "page with old lastmod was requested: {gen2:?}"
    );
    assert!(r.skipped_by_lastmod >= 1, "{r:?}");
    let fin = r.finished.last().unwrap();
    assert_eq!(
        (fin.changes.changed, fin.changes.removed),
        (1, 1),
        "{fin:?}"
    );
    assert_eq!(sl.ledger().site(site_id).unwrap().pages_learned, 3);
    let db = CatDb::open(dir.join("ice.catdb")).unwrap();
    let texts: Vec<String> = db
        .passages(None, 100, 0)
        .unwrap()
        .into_iter()
        .map(|p| p.preview)
        .collect();
    assert!(
        !texts.iter().any(|t| t.contains("Glaciers")),
        "deleted page still learned"
    );
    assert!(
        texts.iter().any(|t| t.contains("graupel")),
        "changed page not updated"
    );
    let changes = sl.ledger().changes(site_id, Some(2), 10).unwrap();
    assert!(changes
        .iter()
        .any(|c| c.kind == "removed" && c.url.ends_with("long.html")));
}

#[tokio::test]
async fn per_requester_daily_page_quota() {
    let routes: Routes = Arc::new(Mutex::new(HashMap::new()));
    let (port, _log) = start(Arc::clone(&routes));
    let base = format!("http://site.test:{port}");
    set(
        &routes,
        "/robots.txt",
        "text/plain",
        "User-agent: *\nAllow: /\n".into(),
    );
    let links: String = (0..6)
        .map(|i| format!("<a href=\"p{i}.html\">{i}</a>"))
        .collect();
    set(
        &routes,
        "/q/",
        "text/html",
        format!("<p>Index page about quotas.</p>{links}"),
    );
    for i in 0..6 {
        set(
            &routes,
            &format!("/q/p{i}.html"),
            "text/html",
            format!("<p>Quota page number {i} text.</p>"),
        );
    }
    let dir = tempdir("quota");
    let cfg = SiteLearnConfig {
        pages_per_user_per_day: 3,
        use_sitemaps: false,
        ..config(port)
    };
    let mut sl = SiteLearner::with_resolver(cfg, &dir, resolver()).unwrap();
    sl.request(&LearnRequest {
        url: format!("{base}/q/"),
        requested_by: "heavy".into(),
        catdb: "q".into(),
        ..Default::default()
    })
    .await
    .unwrap();
    let mut reached = false;
    for _ in 0..10 {
        let r = sl.tick(Duration::from_secs(10)).await.unwrap();
        if r.user_quota_reached {
            reached = true;
            break;
        }
    }
    assert!(reached, "quota never reported");
    assert_eq!(
        sl.ledger()
            .user_pages_today("heavy", nexus_sitelearn::now_ms())
            .unwrap(),
        3
    );
    assert_eq!(
        sl.ledger().sites().unwrap()[0].status,
        "crawling",
        "the site waits for tomorrow, it is not dropped"
    );
}

/// SL-7: a crawl done on node A, exported as a signed bundle, is imported by node B (which lists
/// A's key) without B sending a single request; B then answers `already_learned`. An untrusted
/// node C and a tampered bundle are refused.
#[tokio::test(flavor = "multi_thread")]
async fn signed_bundle_shares_a_crawl_between_nodes() {
    let routes: Routes = Arc::new(Mutex::new(HashMap::new()));
    let (port, log) = start(Arc::clone(&routes));
    let base = format!("http://site.test:{port}");
    set(
        &routes,
        "/robots.txt",
        "text/plain",
        "User-agent: *\nAllow: /\n".into(),
    );
    set(
        &routes,
        "/kb/",
        "text/html",
        format!("<title>KB</title><p>Ice index.</p><a href=\"{base}/kb/a.html\">a</a>"),
    );
    set(
        &routes,
        "/kb/a.html",
        "text/html",
        "<title>Sea ice</title><p>Sea ice forms when ocean water freezes; brine channels.</p>"
            .into(),
    );

    let dir_a = tempdir("bundle-a");
    let mut a = SiteLearner::with_resolver(config(port), &dir_a, resolver()).unwrap();
    let req = LearnRequest {
        url: format!("{base}/kb/"),
        requested_by: "u".into(),
        catdb: "ice".into(),
        ..Default::default()
    };
    let RequestOutcome::Accepted { site_id, .. } = a.request(&req).await.unwrap() else {
        panic!()
    };
    to_end(&mut a, site_id).await;
    assert_eq!(a.ledger().site(site_id).unwrap().pages_learned, 2);
    let bundle = a.export_bundle(site_id).unwrap();
    let key_a = a.public_key().unwrap();
    let served_by_a = log.lock().unwrap().len();

    // Node B trusts A.
    let dir_b = tempdir("bundle-b");
    let mut cfg_b = config(port);
    cfg_b.trusted_bundle_keys = vec![key_a.clone()];
    let mut b = SiteLearner::with_resolver(cfg_b, &dir_b, resolver()).unwrap();
    let out = b.import_bundle(&bundle, "ice", None).unwrap();
    let nexus_sitelearn::bundle::ImportOutcome::Imported {
        site_id: sb, pages, ..
    } = out
    else {
        panic!("{out:?}")
    };
    assert_eq!(pages, 2);
    let row = b.ledger().site(sb).unwrap();
    assert_eq!(row.status, "idle");
    assert_eq!(row.origin.as_deref(), Some(key_a.as_str()));
    let db = CatDb::open(dir_b.join("ice.catdb")).unwrap();
    let ctx = db.context("brine channels in sea ice", 2, 4000, 2).unwrap();
    assert!(ctx.block.contains("brine"), "{}", ctx.block);
    drop(db);
    // Asking B for the same site: already learned, no new request reaches the site.
    let again = b.request(&req).await.unwrap();
    assert!(
        matches!(again, RequestOutcome::AlreadyLearned { .. }),
        "{again:?}"
    );
    assert_eq!(
        log.lock().unwrap().len(),
        served_by_a,
        "import must not fetch"
    );
    // Importing the same bundle again changes nothing.
    let again = b.import_bundle(&bundle, "ice", None).unwrap();
    assert!(
        matches!(
            again,
            nexus_sitelearn::bundle::ImportOutcome::LocalIsNewer { .. }
        ),
        "{again:?}"
    );

    // Node C does not list A: refused. A tampered body: refused even by B.
    let mut c = SiteLearner::with_resolver(config(port), &tempdir("bundle-c"), resolver()).unwrap();
    assert_eq!(
        c.import_bundle(&bundle, "ice", None).unwrap_err().0,
        "untrusted_publisher"
    );
    let mut bad = bundle.clone();
    bad.body = bad.body.replace("brine", "BRINE");
    assert_eq!(
        b.import_bundle(&bad, "ice", None).unwrap_err().0,
        "bad_bundle"
    );
}
