// =============================================================================
// File: crates/nexus-runtime/tests/sitelearn_http.rs
// Purpose: Proves the runtime side of site learning (sitelearn_routes.rs) over real HTTP on loopback:
//          1. Deny by default: learning is refused while catdb is off (409 catdb_disabled) and while
//             sitelearn.json is off (409 disabled); config values past the hard ceilings are refused (400).
//          2. Once on, `learn` is accepted, a repeat is merged (`in_progress`), ticks fetch robots.txt then the
//             page at the host's pace, the page lands in the catdb (routed context finds it), and the site list
//             shows provenance; private targets are refused (SSRF) and unknown body fields are rejected.
// Inputs/Outputs: a scratch models folder under CARGO_TARGET_TMPDIR (removed on drop); a tiny std TCP "site"
//                 on 127.0.0.1 reached only through the test-only `insecure_allow_private_hosts` exception
//                 (INSECURE — DEV ONLY); the runtime on 127.0.0.1 with an OS-assigned port. No internet.
// Security controls exercised: CWE-306/NIST AC-3 deny by default (catdb off, offline mode, sitelearn off), CWE-918 SSRF refusal, CWE-400 ceilings,
//   CWE-20 strict bodies (deny_unknown_fields).
// Dependencies: nexus_runtime, reqwest + tokio (existing dev-dependencies).
// =============================================================================

use nexus_runtime::{build_router, RuntimeAppState};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch() -> Scratch {
    let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("sitelearn_http_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(p.join("models")).unwrap();
    Scratch(p)
}

/// A two-route site: robots.txt and one HTML page.
fn start_site() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let path = req.split_whitespace().nth(1).unwrap_or("/");
            let (ctype, body) = match path {
                "/robots.txt" => ("text/plain", "User-agent: *\nAllow: /\n".to_string()),
                "/kb/" => ("text/html", "<title>Glaciers</title><p>Glaciers carve valleys by abrasion and plucking of bedrock.</p>".to_string()),
                _ => ("text/plain", String::new()),
            };
            let status = if body.is_empty() { "404 Not Found" } else { "200 OK" };
            let _ = s.write_all(
                format!("HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                    .as_bytes(),
            );
        }
    });
    port
}

async fn serve(models: &Path) -> String {
    let state = Arc::new(RuntimeAppState::new(models, Some(512)));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

async fn call(base: &str, path: &str, body: Option<Value>) -> (u16, Value) {
    let c = reqwest::Client::new();
    let r = match body {
        Some(b) => c.post(format!("{base}{path}")).json(&b).send().await.unwrap(),
        None => c.get(format!("{base}{path}")).send().await.unwrap(),
    };
    let st = r.status().as_u16();
    (st, r.json().await.unwrap_or(Value::Null))
}

#[tokio::test]
async fn site_learning_routes_end_to_end() {
    let s = scratch();
    let models = s.0.join("models");
    let site_port = start_site();
    let base = serve(&models).await;
    let learn = json!({"op": "learn", "learn": {
        "url": format!("http://127.0.0.1:{site_port}/kb/"), "requested_by": "tester", "catdb": "kb"}});

    // 1. Deny by default.
    let (st, v) = call(&base, "/v1/nexus/catdb/sites", None).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["config"]["enabled"], false);
    let (st, v) = call(&base, "/v1/nexus/catdb/sites/op", Some(learn.clone())).await;
    assert_eq!((st, v["error"].as_str()), (409, Some("catdb_disabled")), "{v}");
    let (st, _) = call(&base, "/v1/nexus/catdb/config", Some(json!({"enabled": true, "auto_bound": false}))).await;
    assert_eq!(st, 200);
    // The runtime starts offline (fail safe): no fetches until the owner goes online.
    let (st, v) = call(&base, "/v1/nexus/catdb/sites/op", Some(learn.clone())).await;
    assert_eq!((st, v["error"].as_str()), (409, Some("offline_mode")), "{v}");
    let (st, _) = call(&base, "/v1/nexus/offline", Some(json!({"offline_mode": false, "allow_lan_p2p": false}))).await;
    assert_eq!(st, 200);
    let (st, v) = call(&base, "/v1/nexus/catdb/sites/op", Some(learn.clone())).await;
    assert_eq!((st, v["error"].as_str()), (409, Some("disabled")), "{v}");
    let (st, v) = call(&base, "/v1/nexus/catdb/sites/config", Some(json!({"enabled": true, "min_host_delay_ms": 10}))).await;
    assert_eq!((st, v["error"].as_str()), (400, Some("bad_config")), "{v}");

    // 2. On (test-only loopback exception).
    let cfg = json!({"enabled": true, "https_only": false, "allowed_ports": [site_port],
        "insecure_allow_private_hosts": ["127.0.0.1"], "min_host_delay_ms": 1000});
    let (st, v) = call(&base, "/v1/nexus/catdb/sites/config", Some(cfg)).await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = call(&base, "/v1/nexus/catdb/sites/op", Some(learn.clone())).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["outcome"], "accepted", "{v}");
    assert_eq!(v["category"], "web/127-0-0-1/kb");
    let site_id = v["site_id"].as_i64().unwrap();
    let (_, v) = call(&base, "/v1/nexus/catdb/sites/op", Some(learn.clone())).await;
    assert_eq!(v["outcome"], "in_progress", "{v}");

    // SSRF: another private address is still refused (the exception is exact).
    let (st, v) = call(&base, "/v1/nexus/catdb/sites/op", Some(json!({"op": "learn", "learn": {
        "url": format!("http://10.0.0.1:{site_port}/"), "requested_by": "tester", "catdb": "kb"}}))).await;
    assert_eq!((st, v["error"].as_str()), (400, Some("private_address")), "{v}");
    let (st, _) = call(&base, "/v1/nexus/catdb/sites/op", Some(json!({"op": "tick", "evil": 1}))).await;
    assert_eq!(st, 422, "unknown fields are refused");

    // Ticks: robots.txt first, the page after the host delay.
    let (_, r1) = call(&base, "/v1/nexus/catdb/sites/op", Some(json!({"op": "tick"}))).await;
    assert_eq!(r1["requests"], 1, "{r1}");
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let (_, r2) = call(&base, "/v1/nexus/catdb/sites/op", Some(json!({"op": "tick"}))).await;
    assert_eq!(r2["learned"], 1, "{r2}");

    let (_, ctx) = call(&base, "/v1/nexus/catdb/op", Some(json!({"op": "context", "db": "kb", "prompt": "how do glaciers carve valleys"}))).await;
    assert!(ctx["block"].as_str().unwrap_or("").contains("abrasion"), "{ctx}");
    let (_, pages) = call(&base, "/v1/nexus/catdb/sites/op", Some(json!({"op": "pages", "site_id": site_id}))).await;
    assert_eq!(pages[0]["requested_by"], "tester", "{pages}");
    assert_eq!(pages[0]["http_status"], 200);
    let (_, list) = call(&base, "/v1/nexus/catdb/sites", None).await;
    assert_eq!(list["sites"][0]["pages_learned"], 1, "{list}");
}
