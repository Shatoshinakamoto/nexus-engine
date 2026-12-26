//! File: crates/nexus-router9/tests/request_gate.rs
//!
//! Purpose: the standalone program `nexus-router9` answers no web page, on no route, and does not listen on a network
//! address before both of its secrets are set. The routes are read from `src/server.rs`, so a new route is tested
//! without a change here. nexus-proxy and nexus-runtime have the same test for their routes.
//!
//! Security: CWE-350, CWE-352, CWE-306; NIST AC-3, SC-7. Trust boundaries: none crossed; the program under test
//! listens on 127.0.0.1 with an empty configuration in a temporary folder and throwaway secrets.
//! Dependencies: tokio (already a dependency of the crate).

use std::process::{Command, Stdio};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Throwaway secrets for this test only (not credentials).
const KEY: &str = "router9-gate-test-key";
const TOKEN: &str = "router9-gate-test-token";

/// Every path given to `.route(` in the source, with `*rest` filled in, and one that does not exist.
fn routes() -> Vec<String> {
    let mut list = vec!["/no/such/route".to_string()];
    for rest in include_str!("../src/server.rs").split(".route(").skip(1) {
        if let Some(path) = rest
            .trim_start()
            .strip_prefix('"')
            .and_then(|p| p.split('"').next())
        {
            list.push(path.replace("*rest", "x:generateContent"));
        }
    }
    list
}

/// Sends one request written by hand (a client library would set `Host` itself); returns status and answer.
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
    let status = out.split(' ').nth(1).and_then(|c| c.parse().ok());
    (status.unwrap_or(0), out)
}

/// The program with a clean environment and no configuration file.
fn program(dir: &std::path::Path, args: &[&str], env: &[(&str, &str)]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_nexus-router9"));
    c.args(args)
        .arg("--config")
        .arg(dir.join("router9.json"))
        .env_remove("NEXUS_ROUTER9_KEY")
        .env_remove("NEXUS_MANAGEMENT_TOKEN")
        .env_remove("NEXUS_ALLOWED_HOSTS")
        .envs(env.iter().copied())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    c
}

#[tokio::test]
async fn no_route_answers_a_web_page() {
    let dir = std::env::temp_dir().join(format!("nexus-router9-gate-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // A free port: bound and released at once, because the program takes a number, not an open socket.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let port_arg = port.to_string();
    let mut child = program(
        &dir,
        &["--port", &port_arg],
        &[("NEXUS_MANAGEMENT_TOKEN", TOKEN)],
    )
    .spawn()
    .unwrap();
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }

    let rebound = format!("Host: evil.example:{port}\r\n");
    let page = format!("Host: 127.0.0.1:{port}\r\nOrigin: https://evil.example\r\n");
    let local = format!("Host: 127.0.0.1:{port}\r\n");
    let mut wrong = Vec::new();
    let routes = routes();
    for path in &routes {
        for (method, headers, code) in [
            ("GET", &rebound, "foreign_host_refused"),
            ("POST", &rebound, "foreign_host_refused"),
            ("POST", &page, "cross_origin_refused"),
            ("PUT", &page, "cross_origin_refused"),
        ] {
            let (status, out) = send(port, method, path, headers).await;
            if status != 403 || !out.contains(code) {
                wrong.push(format!("{method} {path}: {status}"));
            }
        }
    }
    let health = send(port, "GET", "/health", &local).await;
    let settings = send(port, "GET", "/api/config", &local).await;
    // The token makes any host name good (a reverse proxy may keep the outer one).
    let known = format!("{rebound}Authorization: Bearer {TOKEN}\r\n");
    let settings_known = send(port, "GET", "/api/config", &known).await;
    // Stop the program before the checks, so a failure leaves nothing running.
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(routes.len() > 15, "only {} routes found", routes.len());
    assert!(wrong.is_empty(), "{wrong:?}");
    assert_eq!(health.0, 200, "{}", health.1);
    assert_eq!(settings.0, 401, "{}", settings.1);
    assert_eq!(settings_known.0, 200, "{}", settings_known.1);
}

#[test]
fn a_network_address_needs_both_secrets() {
    let dir = std::env::temp_dir();
    for (env, missing) in [
        (&[][..], "NEXUS_ROUTER9_KEY"),
        (&[("NEXUS_ROUTER9_KEY", KEY)][..], "NEXUS_MANAGEMENT_TOKEN"),
        (
            &[("NEXUS_MANAGEMENT_TOKEN", TOKEN)][..],
            "NEXUS_ROUTER9_KEY",
        ),
        (
            &[
                ("NEXUS_ROUTER9_KEY", KEY),
                ("NEXUS_MANAGEMENT_TOKEN", "short"),
            ][..],
            "NEXUS_MANAGEMENT_TOKEN",
        ),
    ] {
        // 192.0.2.1 is an address for documentation (RFC 5737), so a wrong "yes" would fail to bind, not listen.
        let out = program(&dir, &["--host", "192.0.2.1", "--port", "1"], env)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{text}");
        assert!(text.contains(missing), "{text}");
    }
}
