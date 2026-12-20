//! NTI-11: site learning's "render JavaScript" option, end to end, with the real `nexus-render` helper and a real
//! headless Chromium, against a JavaScript-only test site.
//!
//! Purpose
//!     The plan's gate: "JS-only fixture site learned". The test site sends the same empty HTML shell for every page;
//!     a script fetches `pages.json` and writes the page's heading, text and links. Plain fetching learns only the
//!     shell; with "render JavaScript" every page and its unique sentence is learned, and the links the script wrote
//!     are followed. The same script also tries a POST and a request to another host: both must be refused.
//! Trust boundaries
//!     The site is served on loopback under the name `docs.test`, reachable only because the test config lists it in
//!     `insecure_allow_private_hosts` (INSECURE — DEV ONLY); the helper's broker admits it only through the exact
//!     host + ip:port exception site learning passes. `evil.test` is never allowed.
//! Security notes
//!     SECURITY-WARNING: Chromium refuses to start as root without `--no-sandbox`; the cloud test container runs as
//!
//! Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).
//!
//!     root, so `no_sandbox` follows `geteuid() == 0`. INSECURE — DEV ONLY, never the default.
//! Run: `cargo test -p nexus-proxy --test nti11_render_javascript` (needs Chromium: `NEXUS_TEST_CHROMIUM` or the
//!     Playwright headless shell path below).
#![cfg(unix)]

use nexus_catdb::CatDb;
use nexus_sitelearn::net::StaticResolver;
use nexus_sitelearn::render::{ExternalRenderer, PageRenderer, RenderRequest};
use nexus_sitelearn::{LearnRequest, RequestOutcome, SiteLearnConfig, SiteLearner};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Request log: "METHOD path" in order.
type Log = Arc<Mutex<Vec<String>>>;

/// The shell every page gets: no text, no links; everything comes from the script.
const SHELL: &str =
    "<!doctype html><html><head><title>Docs</title></head><body><div id=\"app\">Loading</div>\
<script src=\"/docs/app.js\"></script></body></html>";

/// The script: builds the page from pages.json, then tries a write and another host (both must be refused).
const APP_JS: &str = r#"(async () => {
  const pages = await (await fetch('/docs/pages.json')).json();
  const page = pages[location.pathname] || pages['/docs/'];
  const app = document.getElementById('app');
  app.textContent = '';
  const h = document.createElement('h1'); h.textContent = page.title; app.appendChild(h);
  const p = document.createElement('p'); p.textContent = page.text; app.appendChild(p);
  const nav = document.createElement('nav');
  for (const l of page.links) { const a = document.createElement('a'); a.href = l; a.textContent = l; nav.appendChild(a); }
  app.appendChild(nav);
  fetch('/docs/track', { method: 'POST', body: 'visit' }).catch(() => {});
  const img = new Image(); img.src = 'http://evil.test/pixel.png';
})();"#;

/// What each page says (one unique sentence each) and where it links.
const PAGES_JSON: &str = r#"{
  "/docs/": {"title": "Docs home", "text": "The quasar lens bends starlight by nine degrees.", "links": ["/docs/guide", "/docs/api"]},
  "/docs/guide": {"title": "Guide", "text": "The tidal engine turns once every seven hours.", "links": ["/docs/"]},
  "/docs/api": {"title": "API", "text": "The beacon endpoint returns eleven fields.", "links": []}
}"#;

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
                let head = String::from_utf8_lossy(&buf).to_string();
                let mut parts = head.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                // A proxied plain-HTTP request carries the absolute address: keep only the path.
                let target = parts.next().unwrap_or("/").to_string();
                let path = match target.find("://") {
                    Some(i) => target[i + 3..]
                        .find('/')
                        .map_or("/".to_string(), |j| target[i + 3 + j..].to_string()),
                    None => target,
                };
                log.lock().unwrap().push(format!("{method} {path}"));
                let (ctype, body): (&str, &str) = match path.as_str() {
                    "/robots.txt" => ("text/plain", "User-agent: *\nAllow: /\n"),
                    "/docs/" | "/docs/guide" | "/docs/api" => ("text/html; charset=utf-8", SHELL),
                    "/docs/app.js" => ("text/javascript", APP_JS),
                    "/docs/pages.json" => ("application/json", PAGES_JSON),
                    _ => {
                        let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        return;
                    }
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
            });
        }
    });
    (port, log)
}

fn chromium() -> PathBuf {
    std::env::var("NEXUS_TEST_CHROMIUM")
        .unwrap_or_else(|_| {
            "/opt/pw-browsers/chromium_headless_shell-1243/chrome-headless-shell-linux64/chrome-headless-shell".into()
        })
        .into()
}

/// The real helper with the real browser.
fn renderer() -> PageRenderer {
    // SECURITY-WARNING: root-run cloud container only. INSECURE — DEV ONLY.
    let as_root = unsafe { libc::geteuid() } == 0;
    ExternalRenderer::new(
        env!("CARGO_BIN_EXE_nexus-render").into(),
        chromium(),
        as_root,
    )
    .hook()
}

fn config(port: u16, render: bool) -> SiteLearnConfig {
    SiteLearnConfig {
        enabled: true,
        https_only: false,
        allowed_ports: vec![port],
        // SECURITY-WARNING: INSECURE — DEV ONLY. Lets the test reach its own loopback server.
        insecure_allow_private_hosts: vec!["docs.test".into()],
        min_host_delay_ms: 1_000,
        pages_per_tick: 50,
        render_javascript: render,
        ..Default::default()
    }
}

fn resolver() -> Arc<StaticResolver> {
    let lo: IpAddr = "127.0.0.1".parse().unwrap();
    Arc::new(StaticResolver(vec![("docs.test".into(), lo)]))
}

fn tempdir() -> PathBuf {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    let d = std::env::temp_dir().join(format!(
        "nti11-{}-{}-{}",
        std::process::id(),
        nexus_sitelearn::now_ms(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Learns the test site to the end; returns (site id, pages rendered, renders failed).
async fn learn(sl: &mut SiteLearner, port: u16, render: bool) -> (i64, u32, u32) {
    let req = LearnRequest {
        url: format!("http://docs.test:{port}/docs/"),
        requested_by: "tester".into(),
        catdb: "web".into(),
        render_javascript: render,
        ..Default::default()
    };
    let RequestOutcome::Accepted { site_id, .. } = sl.request(&req).await.unwrap() else {
        panic!("not accepted")
    };
    let (mut rendered, mut failed) = (0, 0);
    for _ in 0..40 {
        let rep = sl.tick(Duration::from_secs(60)).await.unwrap();
        rendered += rep.rendered;
        failed += rep.render_failed;
        if sl.ledger().site(site_id).unwrap().status == "idle" {
            return (site_id, rendered, failed);
        }
    }
    panic!("site never finished");
}

/// The learned text for a question (routed context of the catdb database), as one string.
fn context(dir: &Path, q: &str) -> String {
    let db = CatDb::open(dir.join("web.catdb")).unwrap();
    serde_json::to_string(&db.context(q, 3, 4000, 2).unwrap()).unwrap()
}

/// NTI-11 gate: a JavaScript-only site is learned with "render JavaScript": all three pages, each with its own
/// sentence, the links the script wrote are followed, and the page's write never reaches the site.
#[tokio::test(flavor = "multi_thread")]
async fn a_javascript_only_site_is_learned_when_rendered() {
    let (port, log) = start_site();
    let dir = tempdir();
    let mut sl = SiteLearner::with_resolver(config(port, true), &dir, resolver()).unwrap();
    sl.set_renderer(Some(renderer()));
    assert!(sl.render_on());
    let (site_id, rendered, failed) = learn(&mut sl, port, true).await;
    let site = sl.ledger().site(site_id).unwrap();
    assert!(site.render_js);
    assert_eq!(site.pages_learned, 3, "{site:?}");
    assert_eq!((rendered, failed), (3, 0));
    for (q, want, path) in [
        (
            "how far does the quasar lens bend starlight",
            "nine degrees",
            "/docs/",
        ),
        (
            "how often does the tidal engine turn",
            "seven hours",
            "/docs/guide",
        ),
        (
            "how many fields does the beacon endpoint return",
            "eleven fields",
            "/docs/api",
        ),
    ] {
        let text = context(&dir, q);
        assert!(text.contains(want), "{q}: {text}");
        assert!(
            text.contains(&format!("http://docs.test:{port}{path}")),
            "citation for {path}: {text}"
        );
    }
    let seen = log.lock().unwrap().clone();
    assert!(
        !seen.iter().any(|l| l.starts_with("POST")),
        "the page's write reached the site: {seen:?}"
    );
    assert!(
        seen.iter().any(|l| l == "GET /docs/pages.json"),
        "the script ran: {seen:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The control: without rendering the same site yields only the empty shell, and the script's links are unknown.
#[tokio::test(flavor = "multi_thread")]
async fn without_rendering_only_the_empty_shell_is_seen() {
    let (port, log) = start_site();
    let dir = tempdir();
    let mut sl = SiteLearner::with_resolver(config(port, true), &dir, resolver()).unwrap();
    sl.set_renderer(Some(renderer()));
    let (site_id, rendered, _) = learn(&mut sl, port, false).await;
    assert_eq!(rendered, 0);
    assert!(!sl.ledger().site(site_id).unwrap().render_js);
    let text = context(&dir, "how far does the quasar lens bend starlight");
    assert!(!text.contains("nine degrees"), "{text}");
    let seen = log.lock().unwrap().clone();
    assert!(
        !seen
            .iter()
            .any(|l| l.contains("/docs/guide") || l.contains("/docs/api")),
        "{seen:?}"
    );
    assert!(
        !seen.iter().any(|l| l.contains("pages.json")),
        "no script ran: {seen:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The helper on its own: the page renders, its POST and its request to `evil.test` are refused and counted.
#[test]
fn the_helper_renders_and_refuses_writes_and_other_hosts() {
    let (port, log) = start_site();
    let lo: IpAddr = "127.0.0.1".parse().unwrap();
    let r = renderer();
    let page = r(&RenderRequest {
        url: format!("http://docs.test:{port}/docs/"),
        allow_hosts: vec!["docs.test".into()],
        plain_http: true,
        private: vec![("docs.test".into(), SocketAddr::new(lo, port))],
        timeout: Duration::from_secs(30),
        max_chars: 100_000,
    })
    .unwrap();
    assert!(page.html.contains("nine degrees"), "{}", page.html);
    assert!(page.html.contains("href=\"/docs/guide\""), "{}", page.html);
    assert_eq!(page.final_url, format!("http://docs.test:{port}/docs/"));
    assert!(page.writes_refused >= 1, "{page:?}");
    assert!(page.hosts_refused >= 1, "{page:?}");
    assert!(!log.lock().unwrap().iter().any(|l| l.starts_with("POST")));

    // Another private address for the same name is refused: the exception is one exact ip:port.
    let wrong = r(&RenderRequest {
        url: format!("http://docs.test:{port}/docs/"),
        allow_hosts: vec!["docs.test".into()],
        plain_http: true,
        private: vec![(
            "docs.test".into(),
            SocketAddr::new(lo, port.wrapping_add(1).max(1)),
        )],
        timeout: Duration::from_secs(15),
        max_chars: 1_000,
    });
    assert!(
        wrong.is_err() || !wrong.as_ref().unwrap().html.contains("nine degrees"),
        "{wrong:?}"
    );
    // A host off the allow-list is refused before the browser starts it.
    let off = r(&RenderRequest {
        url: format!("http://docs.test:{port}/docs/"),
        allow_hosts: vec!["other.test".into()],
        plain_http: true,
        private: vec![],
        timeout: Duration::from_secs(15),
        max_chars: 1_000,
    });
    assert_eq!(off, Err("render-refused".into()));
}

/// The switch and the helper are both required: refused with fixed codes otherwise.
#[tokio::test(flavor = "multi_thread")]
async fn render_requests_need_the_switch_and_the_helper() {
    let (port, _log) = start_site();
    let req = LearnRequest {
        url: format!("http://docs.test:{port}/docs/"),
        requested_by: "tester".into(),
        catdb: "web".into(),
        render_javascript: true,
        ..Default::default()
    };
    let dir = tempdir();
    let mut off = SiteLearner::with_resolver(config(port, false), &dir, resolver()).unwrap();
    off.set_renderer(Some(renderer()));
    assert_eq!(off.request(&req).await.unwrap_err().0, "render_disabled");
    let dir2 = tempdir();
    let mut none = SiteLearner::with_resolver(config(port, true), &dir2, resolver()).unwrap();
    assert!(!none.render_on());
    assert_eq!(
        none.request(&req).await.unwrap_err().0,
        "render_unavailable"
    );
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&dir2);
}
