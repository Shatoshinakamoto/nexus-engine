//! File: crates/nexus-sitelearn/tests/site_learning_documents.rs
//!
//! Purpose: NTI-71 end-to-end tests of site learning following document links (PDF, DOCX, ...) through the
//! converter hook, against a small local test site (a std TCP server on 127.0.0.1 named `site.test` through a
//! static resolver). The hook here is a FAKE converter (no parser), so the tests prove the learner's own rules:
//! - with a hook, document links are fetched raw (allow-listed media types, octet-stream only by extension),
//!   handed to the hook, and the Markdown is learned with the document's URL as its citation;
//! - a refusal from the hook (`docconv-needs-ocr`, anything else) skips the link with a fixed code;
//! - a document over `max_document_bytes` is never handed to the hook;
//! - archives and executables are never fetched, with or without a hook;
//! - without a hook (or with `learn_documents` off) no document link is fetched at all (pre-NTI-71 behaviour).
//!
//! The real isolated helper is exercised by `crates/nexus-runtime/tests/nti71_documents_in_catdb.rs`.
//!
//! Security: the loopback server is reachable only because the test config lists `site.test` in
//!
//! Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).
//!
//! `insecure_allow_private_hosts` (INSECURE — DEV ONLY).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nexus_catdb::docs::DocConverter;
use nexus_catdb::CatDb;
use nexus_sitelearn::net::StaticResolver;
use nexus_sitelearn::{LearnRequest, RequestOutcome, SiteLearnConfig, SiteLearner};

/// Request log: requested paths in order.
type Log = Arc<Mutex<Vec<String>>>;

/// Hook call log: (label, input length).
type Calls = Arc<Mutex<Vec<(String, usize)>>>;

/// One canned response: (content type, body).
fn routes() -> HashMap<&'static str, (&'static str, Vec<u8>)> {
    HashMap::from([
        ("/robots.txt", ("text/plain", b"User-agent: *\n".to_vec())),
        (
            "/docs/",
            (
                "text/html; charset=utf-8",
                br#"<html><head><title>Library</title></head><body><h1>Reports</h1>
                <p>The library lists the yearly reports and meeting notes.</p>
                <a href="report.pdf">Report</a> <a href="notes.docx">Notes</a> <a href="scan.pdf">Scan</a>
                <a href="huge.pdf">Huge</a> <a href="bad.pdf">Bad</a> <a href="pack.zip">Zip</a>
                <a href="setup.exe">Exe</a> <a href="plain.html">Plain</a>
                </body></html>"#
                    .to_vec(),
            ),
        ),
        ("/docs/plain.html", ("text/html", b"<title>Plain</title><p>An ordinary page about lighthouses.</p>".to_vec())),
        // Served with its real media type.
        ("/docs/report.pdf", ("application/pdf", b"%PDF-1.7 report body".to_vec())),
        // Served as a generic download: accepted only because the extension names a document format.
        ("/docs/notes.docx", ("application/octet-stream", b"PK\x03\x04 notes body".to_vec())),
        // The fake converter refuses this one as an image-only scan.
        ("/docs/scan.pdf", ("application/pdf", b"%PDF-SCAN image only".to_vec())),
        // Over the 2 KiB document cap set in `config()`.
        ("/docs/huge.pdf", ("application/pdf", [b"%PDF-1.7 ".to_vec(), vec![b'x'; 4096]].concat())),
        // The fake converter calls this malformed.
        ("/docs/bad.pdf", ("application/pdf", b"not really a pdf".to_vec())),
        ("/docs/pack.zip", ("application/zip", b"PK\x03\x04 zip".to_vec())),
        ("/docs/setup.exe", ("application/octet-stream", b"MZ exe".to_vec())),
    ])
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
                log.lock().unwrap().push(path.clone());
                let resp = match routes().get(path.as_str()) {
                    Some((ctype, body)) => {
                        let mut v = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .into_bytes();
                        v.extend_from_slice(body);
                        v
                    }
                    None => {
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_vec()
                    }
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
        max_document_bytes: 2_048,
        ..Default::default()
    }
}

fn resolver() -> Arc<StaticResolver> {
    let lo: IpAddr = "127.0.0.1".parse().unwrap();
    Arc::new(StaticResolver(vec![("site.test".into(), lo)]))
}

/// A fake converter: no parser, just fixed answers keyed on the first bytes, recording every call.
fn fake_converter(calls: Calls) -> DocConverter {
    Arc::new(move |bytes: &[u8], label: &str| {
        calls.lock().unwrap().push((label.to_string(), bytes.len()));
        if bytes.starts_with(b"%PDF-SCAN") {
            Err("docconv-needs-ocr:pages=1".into())
        } else if bytes.starts_with(b"%PDF") {
            Ok(
                "# Annual report\n\nThe flux regulator holds the plasma at forty two kelvin.\n"
                    .into(),
            )
        } else if bytes.starts_with(b"PK") {
            Ok("# Meeting notes\n\nThe gearbox ratio was set to seven to one.\n".into())
        } else {
            Err("docconv-malformed".into())
        }
    })
}

fn tempdir() -> PathBuf {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    let d = std::env::temp_dir().join(format!(
        "sitelearn-docs-{}-{}-{}",
        std::process::id(),
        nexus_sitelearn::now_ms(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Frontier rows of the only site: (url path, state, reason).
fn frontier(dir: &Path) -> Vec<(String, String, Option<String>)> {
    let con = rusqlite::Connection::open(dir.join("sitelearn.ledger")).unwrap();
    let mut st = con
        .prepare("SELECT url, state, last_error FROM frontier ORDER BY url")
        .unwrap();
    st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(|r| r.unwrap())
        .map(|(u, s, e): (String, String, Option<String>)| {
            let path = url::Url::parse(&u)
                .map(|x| x.path().to_string())
                .unwrap_or(u);
            (path, s, e)
        })
        .collect()
}

async fn learn(sl: &mut SiteLearner, port: u16) -> i64 {
    let req = LearnRequest {
        url: format!("http://site.test:{port}/docs/"),
        requested_by: "tester".into(),
        catdb: "web".into(),
        ..Default::default()
    };
    let RequestOutcome::Accepted { site_id, .. } = sl.request(&req).await.unwrap() else {
        panic!("not accepted")
    };
    for _ in 0..40 {
        sl.tick(Duration::from_secs(30)).await.unwrap();
        if sl.ledger().site(site_id).unwrap().status == "idle" {
            return site_id;
        }
    }
    panic!("site never finished");
}

/// NTI-71 gate (learner side): a crawled PDF (and an octet-stream DOCX) is learned and cited by its URL; scans,
/// malformed and oversized documents are skipped with fixed codes; archives and executables are never fetched.
#[tokio::test(flavor = "multi_thread")]
async fn crawled_documents_are_converted_learned_and_cited() {
    let (port, log) = start_site();
    let dir = tempdir();
    let calls: Calls = Arc::new(Mutex::new(Vec::new()));
    let mut sl = SiteLearner::with_resolver(config(port), &dir, resolver()).unwrap();
    sl.set_converter(Some(fake_converter(Arc::clone(&calls))));
    assert!(sl.documents_on());
    let site_id = learn(&mut sl, port).await;

    // What was fetched: every document link; never the archive or the executable.
    let paths = log.lock().unwrap().clone();
    for p in [
        "/docs/report.pdf",
        "/docs/notes.docx",
        "/docs/scan.pdf",
        "/docs/huge.pdf",
        "/docs/bad.pdf",
    ] {
        assert!(paths.iter().any(|x| x == p), "{p} not fetched: {paths:?}");
    }
    for never in ["/docs/pack.zip", "/docs/setup.exe"] {
        assert!(
            !paths.iter().any(|x| x == never),
            "{never} was fetched: {paths:?}"
        );
    }

    // What the hook saw: the raw bytes with the right labels; never the oversized document.
    let calls = calls.lock().unwrap().clone();
    let labels: Vec<&str> = calls.iter().map(|(l, _)| l.as_str()).collect();
    assert_eq!(calls.len(), 4, "{calls:?}");
    assert_eq!(
        labels.iter().filter(|l| **l == "pdf").count(),
        3,
        "{calls:?}"
    );
    assert!(
        labels.contains(&"docx"),
        "octet-stream .docx labelled by extension: {calls:?}"
    );
    assert!(calls.iter().all(|(_, n)| *n <= 2_048), "{calls:?}");

    // Ledger: the two converted documents + two pages learned; refusals skipped with fixed codes.
    let site = sl.ledger().site(site_id).unwrap();
    assert_eq!(site.pages_learned, 4, "{site:?}");
    let rows = frontier(&dir);
    let row = |p: &str| {
        rows.iter()
            .find(|r| r.0 == p)
            .cloned()
            .unwrap_or_else(|| panic!("{p}: {rows:?}"))
    };
    assert_eq!(
        row("/docs/scan.pdf").2.as_deref(),
        Some("document_needs_ocr"),
        "{rows:?}"
    );
    assert_eq!(
        row("/docs/bad.pdf").2.as_deref(),
        Some("document_not_converted"),
        "{rows:?}"
    );
    assert_eq!(
        row("/docs/huge.pdf").2.as_deref(),
        Some("too_large"),
        "{rows:?}"
    );

    // catdb: the PDF's text answers, cited by the PDF's URL.
    let db = CatDb::open(dir.join("web.catdb")).unwrap();
    let ctx = db
        .context(
            "what temperature does the flux regulator hold the plasma at",
            3,
            4000,
            2,
        )
        .unwrap();
    let text = serde_json::to_string(&ctx).unwrap();
    assert!(text.contains("forty two kelvin"), "{text}");
    assert!(
        text.contains(&format!("http://site.test:{port}/docs/report.pdf")),
        "citation missing: {text}"
    );
    let ctx = db.context("what is the gearbox ratio", 3, 4000, 2).unwrap();
    let text = serde_json::to_string(&ctx).unwrap();
    assert!(
        text.contains("seven to one") && text.contains("/docs/notes.docx"),
        "{text}"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// Without a hook, or with `learn_documents` off, no document link is fetched (fail closed, pre-NTI-71 behaviour).
#[tokio::test(flavor = "multi_thread")]
async fn without_a_converter_documents_are_never_fetched() {
    for with_hook_but_switch_off in [false, true] {
        let (port, log) = start_site();
        let dir = tempdir();
        let mut cfg = config(port);
        let calls: Calls = Arc::new(Mutex::new(Vec::new()));
        let mut sl = if with_hook_but_switch_off {
            cfg.learn_documents = false;
            let mut sl = SiteLearner::with_resolver(cfg, &dir, resolver()).unwrap();
            sl.set_converter(Some(fake_converter(Arc::clone(&calls))));
            sl
        } else {
            SiteLearner::with_resolver(cfg, &dir, resolver()).unwrap()
        };
        assert!(!sl.documents_on());
        let site_id = learn(&mut sl, port).await;
        let paths = log.lock().unwrap().clone();
        assert!(
            paths.iter().all(|p| !p.ends_with(".pdf")
                && !p.ends_with(".docx")
                && !p.ends_with(".zip")
                && !p.ends_with(".exe")),
            "{paths:?}"
        );
        assert!(calls.lock().unwrap().is_empty());
        assert_eq!(sl.ledger().site(site_id).unwrap().pages_learned, 2);
        std::fs::remove_dir_all(&dir).ok();
    }
}
