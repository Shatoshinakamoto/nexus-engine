//! File: crates/nexus-sitelearn/tests/site_learning_e2e.rs
//!
//! Purpose: end-to-end tests of site learning against a small local test site (a std TCP server
//! on 127.0.0.1 named `site.test` through a static resolver). Covers: accept / dedupe /
//! already-learned window, robots.txt (Disallow never requested, Crawl-delay pacing), scope
//! (off-site, binary and out-of-folder links never fetched), noindex, secret redaction, size cap,
//! redirect out of scope, conditional refresh (304), provenance rows, catdb context, forget, SSRF
//! refusals, per-user quota, and the master switch.
//!
//! Security: the loopback server is reachable only because the test config lists `site.test` in
//! `insecure_allow_private_hosts` (INSECURE — DEV ONLY); the SSRF tests prove that nothing else is.
//!
//! Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nexus_catdb::CatDb;
use nexus_sitelearn::net::StaticResolver;
use nexus_sitelearn::{LearnRequest, RequestOutcome, SiteLearnConfig, SiteLearner};

/// Request log: (path, time, if-none-match header present).
type Log = Arc<Mutex<Vec<(String, Instant, bool)>>>;

fn page(body: &str) -> (u16, &'static str, String, Option<&'static str>) {
    (200, "text/html; charset=utf-8", body.to_string(), None)
}

/// Starts the test site; returns its port and request log.
fn start_site() -> (u16, Log) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let l2 = Arc::clone(&log);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let log = Arc::clone(&l2);
            std::thread::spawn(move || {
                s.set_read_timeout(Some(Duration::from_secs(5))).ok();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let req = String::from_utf8_lossy(&buf).to_string();
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                let inm = req.to_ascii_lowercase().contains("if-none-match: \"v1\"");
                log.lock()
                    .unwrap()
                    .push((path.clone(), Instant::now(), inm));
                let routes: HashMap<&str, (u16, &str, String, Option<&str>)> = HashMap::from([
                    ("/robots.txt", (200, "text/plain", "User-agent: *\nDisallow: /docs/private\nCrawl-delay: 1\n".to_string(), None)),
                    ("/docs/", page(r#"<html><head><title>Docs home</title></head><body><h1>Rocket engines</h1>
                        <p>Liquid propellant rocket engines mix fuel and oxidiser in a combustion chamber.</p>
                        <a href="a.html">A</a> <a href="/docs/b.html">B</a> <a href="/docs/private/x.html">P</a>
                        <a href="/blog/out.html">outside folder</a> <a href="https://evil.example/">offsite</a>
                        <a href="/docs/file.zip">zip</a> <a href="secret.html">S</a> <a href="noindex.html">N</a>
                        <a href="big.html">Big</a> <a href="away.html">Away</a> <a href="a.html#frag">A again</a>
                        </body></html>"#)),
                    ("/docs/a.html", (200, "text/html", "<title>Turbopumps</title><p>A turbopump feeds propellant into the combustion chamber at high pressure.</p>".to_string(), Some("\"v1\""))),
                    ("/docs/b.html", page("<title>Nozzles</title><p>The de Laval nozzle accelerates exhaust gases to supersonic speed.</p><a href=\"deep/c.html\">C</a>")),
                    ("/docs/deep/c.html", page("<title>Cooling</title><p>Regenerative cooling routes fuel around the nozzle walls.</p>")),
                    ("/docs/secret.html", page(concat!("<title>Config</title><p>Our staging key was AKIA", "ABCDEFGHIJKLMNOP and password=correcthorsebattery do not copy.</p>"))),
                    ("/docs/noindex.html", page(r#"<meta name="robots" content="noindex"><p>Do not learn this text about zebras.</p>"#)),
                    ("/docs/big.html", page(&format!("<p>{}</p>", "x".repeat(10_000)))),
                ]);
                let resp = if path == "/docs/away.html" {
                    "HTTP/1.1 302 Found\r\nLocation: http://other.test/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string().into_bytes()
                } else if let Some((status, ctype, body, etag)) = routes.get(path.as_str()) {
                    if etag.is_some() && inm {
                        b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n"
                            .to_vec()
                    } else {
                        let mut h = format!("HTTP/1.1 {status} OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n", body.len());
                        if let Some(e) = etag {
                            h.push_str(&format!("ETag: {e}\r\n"));
                        }
                        h.push_str("\r\n");
                        let mut v = h.into_bytes();
                        v.extend_from_slice(body.as_bytes());
                        v
                    }
                } else {
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_vec()
                };
                let _ = s.write_all(&resp);
            });
        }
    });
    (port, log)
}

fn config(port: u16) -> SiteLearnConfig {
    SiteLearnConfig {
        enabled: true,
        https_only: false,
        allowed_ports: vec![port],
        // SECURITY-WARNING: INSECURE — DEV ONLY. Lets the test reach its own loopback server.
        insecure_allow_private_hosts: vec!["site.test".into()],
        min_host_delay_ms: 1_000,
        pages_per_tick: 50,
        max_page_bytes: 4_096,
        ..SiteLearnConfig::default()
    }
}

fn resolver() -> Arc<StaticResolver> {
    let lo: IpAddr = "127.0.0.1".parse().unwrap();
    Arc::new(StaticResolver(vec![
        ("site.test".into(), lo),
        ("other.test".into(), "10.0.0.7".parse().unwrap()),
        ("public.test".into(), "93.184.215.14".parse().unwrap()),
    ]))
}

fn req(port: u16, who: &str) -> LearnRequest {
    LearnRequest {
        url: format!("http://site.test:{port}/docs/"),
        requested_by: who.into(),
        catdb: "web".into(),
        ..Default::default()
    }
}

async fn crawl_to_idle(sl: &mut SiteLearner, site: i64) {
    for _ in 0..40 {
        sl.tick(Duration::from_secs(20)).await.unwrap();
        if sl.ledger().site(site).unwrap().status == "idle" {
            return;
        }
    }
    panic!("site never finished");
}

fn set_sql(dir: &Path, sql: &str) {
    let con = rusqlite::Connection::open(dir.join("sitelearn.ledger")).unwrap();
    con.execute_batch(sql).unwrap();
}

// Run a single parameterized UPDATE against the ledger, binding every value
// positionally. Preconditions: `sql` is a trusted, test-authored constant
// statement; `params` carry the dynamic values.
// SECURITY: values are bound, never string-interpolated, so no SQL injection is
// possible even if a value were attacker-influenced (CWE-89; OWASP ASVS V5.3;
// NIST SSDF PW.5). Use this instead of format!-building SQL in tests.
fn set_sql_params(dir: &Path, sql: &str, params: &[&dyn rusqlite::ToSql]) {
    let con = rusqlite::Connection::open(dir.join("sitelearn.ledger")).unwrap();
    con.execute(sql, params).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn learns_a_site_politely_once_per_window() {
    let (port, log) = start_site();
    let dir = tempdir();
    let mut sl = SiteLearner::with_resolver(config(port), &dir, resolver()).unwrap();

    // 1. Accepted, then deduped while crawling.
    let out = sl.request(&req(port, "pheonix")).await.unwrap();
    let RequestOutcome::Accepted {
        site_id, category, ..
    } = out
    else {
        panic!("{out:?}")
    };
    assert_eq!(category, "web/site-test/docs");
    let again = sl.request(&req(port, "someone-else")).await.unwrap();
    assert!(
        matches!(again, RequestOutcome::InProgress { .. }),
        "{again:?}"
    );
    // A deeper link of the same site is the same site.
    let mut deeper = req(port, "pheonix");
    deeper.url = format!("http://site.test:{port}/docs/a.html");
    assert!(matches!(
        sl.request(&deeper).await.unwrap(),
        RequestOutcome::InProgress { .. }
    ));

    crawl_to_idle(&mut sl, site_id).await;

    // 2. What was fetched: robots first, never the disallowed, off-folder, binary or off-site links.
    let entries = log.lock().unwrap().clone();
    let paths: Vec<&str> = entries.iter().map(|(p, _, _)| p.as_str()).collect();
    assert_eq!(paths[0], "/robots.txt");
    for never in ["/docs/private/x.html", "/blog/out.html", "/docs/file.zip"] {
        assert!(!paths.contains(&never), "{never} was fetched: {paths:?}");
    }
    assert_eq!(
        paths.iter().filter(|p| **p == "/docs/a.html").count(),
        1,
        "fragment link deduped"
    );
    for p in [
        "/docs/",
        "/docs/a.html",
        "/docs/b.html",
        "/docs/deep/c.html",
        "/docs/secret.html",
    ] {
        assert!(paths.contains(&p), "{p} not fetched: {paths:?}");
    }
    // Politeness: Crawl-delay 1 s between requests to the host (small scheduling slack).
    for w in entries.windows(2) {
        let gap = w[1].1.duration_since(w[0].1);
        assert!(
            gap >= Duration::from_millis(950),
            "gap {gap:?} between {} and {}",
            w[0].0,
            w[1].0
        );
    }

    // 3. Ledger provenance + catdb content.
    let site = sl.ledger().site(site_id).unwrap();
    assert_eq!(site.status, "idle");
    assert_eq!(site.pages_learned, 5, "{site:?}");
    assert_eq!(site.requested_by, "pheonix");
    let pages = sl.ledger().pages(site_id, 50).unwrap();
    let secret = pages
        .iter()
        .find(|p| p.url.ends_with("secret.html"))
        .unwrap();
    assert!(secret.redactions >= 2);
    assert!(pages
        .iter()
        .all(|p| p.content_sha256.len() == 64 && p.passage_id.is_some()));
    let db = CatDb::open(dir.join("web.catdb")).unwrap();
    let ctx = db
        .context(
            "how does a turbopump feed the combustion chamber",
            3,
            4000,
            2,
        )
        .unwrap();
    assert!(ctx.block.contains("turbopump"), "{}", ctx.block);
    let all: Vec<String> = db
        .passages(None, 100, 0)
        .unwrap()
        .into_iter()
        .map(|p| p.preview)
        .collect();
    assert!(
        !all.iter()
            .any(|t| t.contains("AKIA") || t.contains("correcthorse")),
        "secret stored"
    );
    assert!(
        !all.iter().any(|t| t.contains("zebras")),
        "noindex page stored"
    );
    let cats: Vec<String> = db
        .categories()
        .unwrap()
        .into_iter()
        .map(|c| c.path)
        .collect();
    assert!(
        cats.contains(&"web/site-test/docs/deep".to_string()),
        "{cats:?}"
    );

    // Why each link was not learned is recorded (fixed codes).
    {
        let con = rusqlite::Connection::open(dir.join("sitelearn.ledger")).unwrap();
        let state = |suffix: &str| -> (String, Option<String>) {
            con.query_row(
                "SELECT state, last_error FROM frontier WHERE url LIKE ?1",
                [format!("%{suffix}")],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
        };
        assert_eq!(
            state("/docs/big.html"),
            ("skipped".into(), Some("too_large".into()))
        );
        assert_eq!(
            state("/docs/away.html"),
            ("skipped".into(), Some("redirect_out_of_scope".into()))
        );
        assert_eq!(
            state("/docs/private/x.html"),
            ("skipped".into(), Some("robots_disallowed".into()))
        );
        assert_eq!(
            state("/docs/noindex.html"),
            ("skipped".into(), Some("noindex".into()))
        );
        let audit: i64 = con
            .query_row("SELECT COUNT(*) FROM request", [], |r| r.get(0))
            .unwrap();
        assert_eq!(audit, 3, "every learn request is audited");
    }

    // 4. Inside the window: nothing is fetched again.
    let before = log.lock().unwrap().len();
    let out = sl.request(&req(port, "pheonix")).await.unwrap();
    let RequestOutcome::AlreadyLearned {
        next_allowed_at,
        last_completed_at,
        ..
    } = out
    else {
        panic!("{out:?}")
    };
    assert_eq!(next_allowed_at - last_completed_at, 30 * 86_400_000);
    sl.tick(Duration::from_secs(2)).await.unwrap();
    assert_eq!(
        log.lock().unwrap().len(),
        before,
        "a learned site was fetched inside its window"
    );

    // 5. Window over: the background updater refreshes; the ETag page costs a 304.
    set_sql(&dir, "UPDATE site SET next_refresh_at = 0");
    let r = sl.tick(Duration::from_secs(20)).await.unwrap();
    assert_eq!(r.refreshes_started, 1);
    crawl_to_idle(&mut sl, site_id).await;
    let conditional = log
        .lock()
        .unwrap()
        .iter()
        .filter(|(p, _, inm)| p == "/docs/a.html" && *inm)
        .count();
    assert_eq!(conditional, 1, "refresh did not send If-None-Match");
    assert_eq!(sl.ledger().site(site_id).unwrap().generation, 2);

    // 6. Forget the site and everything it taught.
    let n = sl.forget_site(site_id, true).unwrap();
    assert_eq!(n, 5);
    assert_eq!(
        CatDb::open(dir.join("web.catdb"))
            .unwrap()
            .stats()
            .unwrap()
            .passages,
        0
    );
    // SL-PC-7: no empty categories left behind by the forgotten site.
    assert!(
        CatDb::open(dir.join("web.catdb"))
            .unwrap()
            .categories()
            .unwrap()
            .is_empty(),
        "forgotten site left empty categories"
    );

    // 6. The time shown for another part of a known host counts with the pause that host asks for.
    set_sql(&dir, "UPDATE host SET crawl_delay_ms = 60000");
    let mut blog = req(port, "pheonix");
    blog.url = format!("http://site.test:{port}/blog/");
    let out = sl.request(&blog).await.unwrap();
    let RequestOutcome::Accepted {
        max_pages,
        estimated_minutes,
        ..
    } = out
    else {
        panic!("{out:?}")
    };
    // One page a minute, so as many minutes as pages. Without the pause it would be a quarter of that.
    assert_eq!(estimated_minutes, max_pages as u64);
    assert!(sl.estimate_minutes(max_pages, 0) < estimated_minutes);
}

/// SL-PC-6: a site that reached its page cap on its first crawl must still be
/// able to refresh. The per-refresh page cap counts pages of the CURRENT
/// generation, not the cumulative lifetime `pages_learned`; the old code
/// compared `pages_learned >= max_pages` and so dropped the whole re-queued
/// frontier as `page_cap` on the first tick of every refresh — the site never
/// revalidated anything once it was full.
#[tokio::test(flavor = "multi_thread")]
async fn a_site_at_its_page_cap_still_refreshes() {
    let (port, _log) = start_site();
    let dir = tempdir();
    let mut sl = SiteLearner::with_resolver(config(port), &dir, resolver()).unwrap();

    let out = sl.request(&req(port, "pheonix")).await.unwrap();
    let RequestOutcome::Accepted { site_id, .. } = out else {
        panic!("{out:?}")
    };
    crawl_to_idle(&mut sl, site_id).await;

    let learned = sl.ledger().site(site_id).unwrap().pages_learned;
    assert!(learned > 0, "nothing learned on the first crawl");
    // Pin the site exactly at its lifetime cap — the SL-PC-6 trigger — and make
    // it due for a refresh.
    // SECURITY: bind `learned` as a parameter rather than interpolating it into
    // the SQL text (CWE-89). `learned` is a trusted u64 from our own ledger, but
    // parameter binding keeps the query injection-proof regardless.
    set_sql_params(
        &dir,
        "UPDATE site SET max_pages = ?1, next_refresh_at = 0",
        &[&learned],
    );

    let r = sl.tick(Duration::from_secs(20)).await.unwrap();
    assert_eq!(r.refreshes_started, 1);
    crawl_to_idle(&mut sl, site_id).await;

    let s = sl.ledger().site(site_id).unwrap();
    assert_eq!(s.generation, 2);
    // The fix: pages are revalidated into the new generation rather than all
    // dropped as `page_cap` right after robots.txt.
    assert!(
        sl.ledger().pages_in_generation(site_id, 2).unwrap() > 0,
        "site at its page cap revalidated no page on refresh (SL-PC-6 regression)"
    );
}

/// NXDB-53: the same crawl with `sink: "nxdb"` writes into an NXDB store folder `<dir>/web.nxdb` (no catdb file),
/// the learned pages answer a question through NXDB's composer, secrets and noindex text are not stored, a refresh
/// keeps one copy per page, and forgetting the site empties the store.
#[tokio::test(flavor = "multi_thread")]
async fn learns_a_site_into_an_nxdb_store() {
    use nexus_nxdb::compose::{compose, ComposeCfg};
    use nexus_nxdb::store::{Store, DEFAULT_SKETCH_RAM_MB};

    let (port, _log) = start_site();
    let dir = tempdir();
    let mut cfg = config(port);
    cfg.sink = "nxdb".into();
    let mut sl = SiteLearner::with_resolver(cfg, &dir, resolver()).unwrap();
    let RequestOutcome::Accepted { site_id, .. } = sl.request(&req(port, "pheonix")).await.unwrap()
    else {
        panic!("not accepted")
    };
    crawl_to_idle(&mut sl, site_id).await;

    let site = sl.ledger().site(site_id).unwrap();
    assert_eq!(site.pages_learned, 5, "{site:?}");
    assert!(
        !dir.join("web.catdb").exists(),
        "nxdb sink wrote a catdb file"
    );
    let store_dir = dir.join("web.nxdb");
    let pages = sl.ledger().pages(site_id, 50).unwrap();
    assert!(pages.iter().all(|p| p.passage_id.is_some()));

    let check = |want_docs: Option<u64>| {
        let st = Store::open(&store_dir, DEFAULT_SKETCH_RAM_MB).unwrap();
        let stats = st.stats();
        if let Some(n) = want_docs {
            assert_eq!(stats.documents, n, "{stats:?}");
        }
        st
    };
    let st = check(None);
    let docs = st.stats().documents;
    assert!(docs >= 5, "{docs}");
    let all = st.passages(None, 100, 0).unwrap();
    assert!(
        all.passages
            .iter()
            .all(|p| p.topic.starts_with("web/site_test/docs")),
        "{all:?}"
    );
    assert!(
        all.passages
            .iter()
            .any(|p| p.topic == "web/site_test/docs/deep"),
        "{all:?}"
    );
    assert!(
        !all.passages
            .iter()
            .any(|p| p.preview.contains("AKIA") || p.preview.contains("correcthorse")),
        "secret stored"
    );
    assert!(
        !all.passages.iter().any(|p| p.preview.contains("zebras")),
        "noindex page stored"
    );
    let ctx = compose(
        &st,
        "how does a turbopump feed the combustion chamber",
        &ComposeCfg::default(),
    )
    .unwrap();
    assert!(
        ctx.chunks.iter().any(|c| c.text.contains("turbopump")),
        "{ctx:?}"
    );
    drop(st);

    // Refresh after the window: one copy per page stays (old parts forgotten, research cache keeps one per link).
    set_sql(&dir, "UPDATE site SET next_refresh_at = 0");
    sl.tick(Duration::from_secs(20)).await.unwrap();
    crawl_to_idle(&mut sl, site_id).await;
    check(Some(docs));

    // catdb-only features are refused with a fixed code, and no catdb file appears.
    assert_eq!(
        sl.export_dbrt(site_id, None, false).unwrap_err().0,
        "catdb_only"
    );
    assert_eq!(sl.export_bundle(site_id).unwrap_err().0, "catdb_only");
    assert!(!dir.join("web.catdb").exists());

    // Forget the site: the store is empty again.
    assert_eq!(sl.forget_site(site_id, true).unwrap(), 5);
    check(Some(0));
}

#[tokio::test]
async fn ssrf_targets_are_refused_before_any_request() {
    let (port, log) = start_site();
    let dir = tempdir();
    let mut sl = SiteLearner::with_resolver(config(port), &dir, resolver()).unwrap();
    for (url, code) in [
        (format!("http://127.0.0.1:{port}/docs/"), "private_address"),
        (format!("http://other.test:{port}/"), "private_address"),
        (format!("http://localhost:{port}/"), "host_denied"),
        (format!("http://[::1]:{port}/"), "private_address"),
        (format!("http://2130706433:{port}/"), "private_address"),
        (
            "http://169.254.169.254/latest/meta-data/".to_string(),
            "port_not_allowed",
        ),
        (
            format!("http://user:pw@site.test:{port}/"),
            "url_credentials",
        ),
        ("file:///etc/passwd".to_string(), "scheme_not_allowed"),
    ] {
        let mut r = req(port, "tester");
        r.url = url.clone();
        assert_eq!(sl.request(&r).await.unwrap_err().0, code, "{url}");
    }
    assert!(
        log.lock().unwrap().is_empty(),
        "a refused target was contacted"
    );
}

#[tokio::test]
async fn quota_switch_and_validation() {
    let (port, _log) = start_site();
    let dir = tempdir();
    let mut c = config(port);
    c.requests_per_user_per_day = 2;
    let mut sl = SiteLearner::with_resolver(c.clone(), &dir, resolver()).unwrap();
    sl.request(&req(port, "u1")).await.unwrap();
    sl.request(&req(port, "u1")).await.unwrap();
    assert_eq!(
        sl.request(&req(port, "u1")).await.unwrap_err().0,
        "quota_exceeded"
    );
    assert!(
        sl.request(&req(port, "u2")).await.is_ok(),
        "quota is per user"
    );
    let mut bad = req(port, "u3");
    bad.catdb = "../etc".into();
    assert_eq!(sl.request(&bad).await.unwrap_err().0, "bad_name");
    let mut bad = req(port, "u3 x");
    bad.catdb = "web".into();
    assert_eq!(sl.request(&bad).await.unwrap_err().0, "bad_requester");

    c.enabled = false;
    let mut off = SiteLearner::with_resolver(c, &dir, resolver()).unwrap();
    assert_eq!(
        off.request(&req(port, "u4")).await.unwrap_err().0,
        "disabled"
    );
    assert!(off.tick(Duration::from_secs(1)).await.unwrap().disabled);
}

#[tokio::test]
async fn hourly_budget_stops_a_tick() {
    let (port, log) = start_site();
    let dir = tempdir();
    let mut c = config(port);
    c.max_pages_per_hour = 2;
    let mut sl = SiteLearner::with_resolver(c, &dir, resolver()).unwrap();
    sl.request(&req(port, "u")).await.unwrap();
    let r = sl.tick(Duration::from_secs(10)).await.unwrap();
    assert!(r.budget_exhausted, "{r:?}");
    assert_eq!(
        log.lock().unwrap().len(),
        2,
        "robots.txt + one page, then the budget stops"
    );
}

#[tokio::test]
async fn a_crawl_that_learns_nothing_can_be_retried_at_once() {
    let (port, _log) = start_site();
    let dir = tempdir();
    let mut sl = SiteLearner::with_resolver(config(port), &dir, resolver()).unwrap();
    let mut r = req(port, "u");
    r.url = format!("http://site.test:{port}/missing/");
    let RequestOutcome::Accepted { site_id, .. } = sl.request(&r).await.unwrap() else {
        panic!()
    };
    crawl_to_idle_or_failed(&mut sl, site_id).await;
    let s = sl.ledger().site(site_id).unwrap();
    assert_eq!((s.status.as_str(), s.pages_learned), ("failed", 0), "{s:?}");
    // No 30-day lock-out for a failed attempt.
    assert!(matches!(
        sl.request(&r).await.unwrap(),
        RequestOutcome::RefreshStarted { generation: 2, .. }
    ));
}

async fn crawl_to_idle_or_failed(sl: &mut SiteLearner, site: i64) {
    for _ in 0..10 {
        sl.tick(Duration::from_secs(5)).await.unwrap();
        let st = sl.ledger().site(site).unwrap().status;
        if st == "idle" || st == "failed" {
            return;
        }
    }
    panic!("site never finished");
}

fn tempdir() -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "sitelearn-test-{}-{}",
        std::process::id(),
        nexus_sitelearn::now_ms() ^ (rand_bits() as i64)
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn rand_bits() -> u32 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    N.fetch_add(1, Ordering::Relaxed)
        .wrapping_mul(2_654_435_761)
}
