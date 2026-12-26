//! File: crates/nexus-runtime/tests/request_gate.rs
//!
//! Purpose: what a web page may do with the runtime: nothing. Every route in `src/server.rs` is called as a page of
//! `evil.example` calls it (its own name pointed at 127.0.0.1, or a plain cross-site request), and, with a management
//! token set, every write as a program that does not know the token. The routes are read from the source file, so a
//! route that is added later is part of this test without a change here. The proxy has the same test
//! (crates/nexus-proxy/tests/request_gate.rs).
//!
//! Security: CWE-350, CWE-352, CWE-306; NIST AC-3. Trust boundaries: none crossed; the test listens on 127.0.0.1 only,
//! has no model and uses a throwaway token. Requests are written by hand over TCP, because an HTTP client library
//! would set `Host` itself.

use nexus_runtime::server::{build_router, is_management_request, RuntimeAppState};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Throwaway management token for this test process only (not a credential).
const TOKEN: &str = "request-gate-test-token";
const REBOUND: &str = "Host: evil.example:11436\r\nOrigin: http://evil.example:11436\r\n";
const REBOUND_READ: &str = "Host: evil.example:11436\r\n";
const CROSS_SITE: &str = "Host: 127.0.0.1:11436\r\nOrigin: https://evil.example\r\n";
const SOCKET: &str =
    "Host: 127.0.0.1:11436\r\nOrigin: https://evil.example\r\nUpgrade: websocket\r\n";
const LOCAL: &str = "Host: 127.0.0.1:11436\r\n";

/// Every path given to `.route(` in the runtime's source, with `:name` parts filled in, and one that does not exist.
fn routes() -> Vec<String> {
    let source = include_str!("../src/server.rs");
    let source = source.split("\nmod tests").next().unwrap();
    let mut list = vec!["/no/such/route".to_string()];
    for rest in source.split(".route(").skip(1) {
        let arg = rest.trim_start();
        let Some(path) = arg.strip_prefix('"').and_then(|p| p.split('"').next()) else {
            continue;
        };
        let filled: Vec<&str> = path
            .split('/')
            .map(|part| if part.starts_with(':') { "x1" } else { part })
            .collect();
        list.push(filled.join("/"));
    }
    list.sort();
    list.dedup();
    list
}

/// Starts a runtime without models and returns its port.
async fn serve(dir: &std::path::Path, token: Option<&str>) -> u16 {
    let mut state = RuntimeAppState::new(dir, Some(64));
    state.management_token = token.map(str::to_string);
    let app = build_router(Arc::new(state));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    port
}

/// Sends one request and returns the status and the start of the answer.
async fn send(port: u16, method: &str, path: &str, headers: &str) -> (u16, String) {
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let body = if method == "GET" { "" } else { "{}" };
    let text = format!(
        "{method} {path} HTTP/1.1\r\n{headers}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(text.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), s.read_to_end(&mut out)).await;
    let out = String::from_utf8_lossy(&out).into_owned();
    let status = out
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (status, out)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_route_answers_a_web_page_or_a_write_without_the_token() {
    std::env::remove_var("NEXUS_ALLOWED_HOSTS");
    let dir = std::env::temp_dir().join(format!("nexus-request-gate-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let routes = routes();
    assert!(routes.len() > 200, "only {} routes found", routes.len());

    // 1. No token: a page is refused on every route, for every method, with or without an Origin.
    let port = serve(&dir, None).await;
    for path in &routes {
        for (method, headers, code) in [
            ("GET", REBOUND_READ, "foreign_host_refused"),
            ("POST", REBOUND, "foreign_host_refused"),
            ("POST", CROSS_SITE, "cross_origin_refused"),
            ("DELETE", CROSS_SITE, "cross_origin_refused"),
            ("GET", SOCKET, "cross_origin_refused"),
        ] {
            let (status, out) = send(port, method, path, headers).await;
            assert_eq!(status, 403, "{method} {path} {headers:?}: {out}");
            assert!(out.contains(code), "{method} {path} {headers:?}: {out}");
        }
    }
    // Programs of this computer and the desktop's own pages go on working.
    assert_eq!(send(port, "GET", "/v1/models", LOCAL).await.0, 200);
    let own = "Host: localhost:11436\r\nOrigin: http://localhost:5173\r\n";
    assert_eq!(send(port, "GET", "/v1/models", own).await.0, 200);

    // 2. A token is set: every write needs it, but for the named ones.
    let port = serve(&dir, Some(TOKEN)).await;
    let post = axum::http::Method::POST;
    let mut gated = 0;
    for path in routes.iter().filter(|p| is_management_request(&post, p)) {
        gated += 1;
        let (status, out) = send(port, "POST", path, LOCAL).await;
        assert_eq!(status, 401, "POST {path}: {out}");
    }
    assert!(gated > 120, "only {gated} writes need the token");
    // The token opens them, also under the outer name of a reverse proxy, but never for a foreign page.
    let bearer = format!("Host: nexus.example\r\nAuthorization: Bearer {TOKEN}\r\n");
    let (status, out) = send(port, "GET", "/v1/nexus/jobs", &bearer).await;
    assert_eq!(status, 200, "{out}");
    let page = format!("{CROSS_SITE}Authorization: Bearer {TOKEN}\r\n");
    let (status, _) = send(port, "POST", "/v1/nexus/runtime/config", &page).await;
    assert_eq!(status, 403);
    let _ = std::fs::remove_dir_all(&dir);
}
