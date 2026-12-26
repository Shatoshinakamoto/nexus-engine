//! File: crates/nexus-proxy/tests/request_gate.rs
//!
//! Purpose: what a web page may do with the proxy: nothing. Every route in `src/server.rs` is called as a page of
//! `evil.example` calls it (its own name pointed at 127.0.0.1, or a plain cross-site request), and, with a management
//! token set, as a program that does not know the token. The routes are read from the source file, so a route that is
//! added later is part of this test without a change here.
//!
//! Security: CWE-350, CWE-352, CWE-306; NIST AC-3. Trust boundaries: none crossed; the test listens on 127.0.0.1 only,
//! uses the mock model and a throwaway token. Requests are written by hand over TCP, because an HTTP client library
//! would set `Host` itself.

use nexus_airlock::Airlock;
use nexus_proxy::request_gate::{needs_management_token, OPEN_ROUTES};
use nexus_proxy::{build_router, AppState, FailureMemory, ProxyConfig, ToolCache, Verifier};
use nexus_store::NexusStore;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Throwaway management token for this test process only (not a credential).
const TOKEN: &str = "request-gate-test-token";
const REBOUND: &str = "Host: evil.example:11435\r\nOrigin: http://evil.example:11435\r\n";
const REBOUND_READ: &str = "Host: evil.example:11435\r\n";
const CROSS_SITE: &str = "Host: 127.0.0.1:11435\r\nOrigin: https://evil.example\r\n";
const LOCAL: &str = "Host: 127.0.0.1:11435\r\n";

fn state() -> AppState {
    AppState {
        config: ProxyConfig {
            mock_ollama: true,
            ..ProxyConfig::default()
        },
        store: Arc::new(NexusStore::open_in_memory().unwrap()),
        airlock: Arc::new(Airlock::with_threshold(10)),
        cache: Arc::new(ToolCache::new()),
        failure_memory: Arc::new(FailureMemory::new()),
        verifier: Arc::new(Verifier::new()),
        http_client: nexus_tls::RoutedClient::new(|b| b).unwrap(),
        mcp_gateway: None,
        vision_cache: Default::default(),
        runtime_tuning: Default::default(),
        offline_policy: Default::default(),
    }
}

/// Every path given to `.route(` in the proxy's source, with `:name` parts filled in, plus one path below each
/// `.nest_service(` and one that does not exist.
fn routes() -> Vec<String> {
    let source = include_str!("../src/server.rs");
    let source = source.split("\nmod tests").next().unwrap();
    let mut list = vec!["/no/such/route".to_string()];
    for (marker, below) in [(".route(", ""), (".nest_service(", "/x")] {
        for rest in source.split(marker).skip(1) {
            let arg = rest.trim_start();
            let Some(path) = arg.strip_prefix('"').and_then(|p| p.split('"').next()) else {
                continue;
            };
            let filled: Vec<&str> = path
                .split('/')
                .map(|part| if part.starts_with(':') { "x1" } else { part })
                .collect();
            list.push(format!("{}{below}", filled.join("/")));
        }
    }
    list.push(nexus_proxy::routes::swarm::SWARM_CHAT_PATH.to_string());
    list.sort();
    list.dedup();
    list
}

/// Sends one request and returns status and body (as far as it came in two seconds: some routes stream).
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
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), s.read_to_end(&mut out)).await;
    let out = String::from_utf8_lossy(&out).into_owned();
    let status = out
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (status, out)
}

/// One test, because the management token is a process-wide environment variable.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_route_answers_a_web_page_or_a_caller_without_the_token() {
    std::env::remove_var("NEXUS_MANAGEMENT_TOKEN");
    std::env::remove_var("NEXUS_ALLOWED_HOSTS");
    let app = build_router(state());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let routes = routes();
    assert!(routes.len() > 60, "only {} routes found", routes.len());
    for must in ["/nexus/config", "/nexus/tools/execute", "/nexus/memories"] {
        assert!(routes.iter().any(|r| r == must), "{must} not found");
    }

    // 1. No token set: a page is refused on every route, for every method, with or without an Origin.
    for path in &routes {
        for (method, headers, code) in [
            ("GET", REBOUND_READ, "foreign_host_refused"),
            ("POST", REBOUND, "foreign_host_refused"),
            ("DELETE", REBOUND, "foreign_host_refused"),
            ("POST", CROSS_SITE, "cross_origin_refused"),
            ("DELETE", CROSS_SITE, "cross_origin_refused"),
        ] {
            let (status, out) = send(port, method, path, headers).await;
            assert_eq!(status, 403, "{method} {path} {headers:?}: {out}");
            assert!(out.contains(code), "{method} {path} {headers:?}: {out}");
        }
    }
    // Programs of this computer and the desktop's own pages go on working.
    let (status, _) = send(port, "GET", "/nexus/config", LOCAL).await;
    assert_eq!(status, 200);
    let own = "Host: localhost:11435\r\nOrigin: http://localhost:5173\r\n";
    assert_eq!(send(port, "POST", "/nexus/config/reset", own).await.0, 200);
    // A preflight of a foreign page gets no permission.
    let (status, out) = send(port, "OPTIONS", "/nexus/config", CROSS_SITE).await;
    assert_eq!(status, 204);
    let out = out.to_ascii_lowercase();
    assert!(!out.contains("access-control-allow-origin"), "{out}");

    // 2. A token is set: every route needs it, but for the named ones.
    std::env::set_var("NEXUS_MANAGEMENT_TOKEN", TOKEN);
    let bearer = format!("{LOCAL}Authorization: Bearer {TOKEN}\r\n");
    let wrong = format!("{LOCAL}Authorization: Bearer {TOKEN}x\r\n");
    let mut gated = 0;
    for path in routes.iter().filter(|p| needs_management_token(p)) {
        gated += 1;
        for (method, headers) in [("GET", LOCAL), ("POST", LOCAL), ("POST", wrong.as_str())] {
            let (status, out) = send(port, method, path, headers).await;
            assert_eq!(status, 401, "{method} {path}: {out}");
        }
    }
    assert!(gated > 40, "only {gated} routes need the token");
    assert_eq!(send(port, "GET", "/nexus/config", &bearer).await.0, 200);
    let own_header = format!("{LOCAL}X-Nexus-Management-Token: {TOKEN}\r\n");
    let (status, _) = send(port, "POST", "/nexus/config/reset", &own_header).await;
    assert_eq!(status, 200);
    // Model calls need none, and the token does not stand in for a foreign Origin.
    assert_eq!(send(port, "GET", "/health", LOCAL).await.0, 200);
    assert_eq!(send(port, "GET", "/api/tags", LOCAL).await.0, 200);
    let page = format!("{CROSS_SITE}Authorization: Bearer {TOKEN}\r\n");
    assert_eq!(
        send(port, "POST", "/nexus/config/reset", &page).await.0,
        403
    );
    // A reverse proxy that sends the token may keep its own name.
    let outer = format!("Host: nexus.example\r\nAuthorization: Bearer {TOKEN}\r\n");
    assert_eq!(send(port, "GET", "/nexus/config", &outer).await.0, 200);
    std::env::remove_var("NEXUS_MANAGEMENT_TOKEN");
}

/// The open list holds whole paths; nothing next to or below one of them is open.
#[test]
fn the_open_list_opens_nothing_else() {
    for path in OPEN_ROUTES {
        assert!(!needs_management_token(path));
        assert!(needs_management_token(&format!("{path}/x")));
        assert!(needs_management_token(&format!("{path}x")));
        assert!(needs_management_token(&format!("/{path}")));
    }
    for path in [
        "",
        "/",
        "/nexus/config",
        "/api/chat/../../nexus/config",
        "/r9",
        "/anything",
    ] {
        assert!(needs_management_token(path), "{path}");
    }
}
