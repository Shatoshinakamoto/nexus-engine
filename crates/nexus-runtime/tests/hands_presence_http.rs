//! File: crates/nexus-runtime/tests/hands_presence_http.rs
//!
//! Purpose: the "I'm here" switch routes for remote hands (`hands_presence_routes.rs`, ENW-33): off until used,
//! management token required, the marker file appears and goes with the switch, both directions idempotent,
//! owner-only modes, only a boolean accepted, and something that is not a regular file at the path is refused.
//!
//! Security tests: CWE-306 (no token -> 401), CWE-20 / CWE-915 (unknown or non-boolean fields), CWE-732 (folder
//! 0700, file 0600), CWE-59 (a symlink at the marker path is not followed and not treated as the switch).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use nexus_runtime::{build_router, RuntimeAppState};
use serde_json::{json, Value};

const TOKEN: &str = "hands-presence-test-token";
const ROUTE: &str = "/v1/nexus/hands/presence";

fn tmp(label: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("hands_presence_{label}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn serve(models: &Path) -> String {
    let mut state = RuntimeAppState::new(models, Some(512));
    state.management_token = Some(TOKEN.to_string());
    let app = build_router(Arc::new(state));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    base
}

async fn call(base: &str, body: Option<Value>, token: bool) -> (u16, Value) {
    let c = nexus_tls::http_client();
    let url = format!("{base}{ROUTE}");
    let mut req = match &body {
        None => c.get(url),
        Some(b) => c
            .post(url)
            .header("content-type", "application/json")
            .body(b.to_string()),
    };
    if token {
        req = req.header("authorization", format!("Bearer {TOKEN}"));
    }
    let r = req.send().await.unwrap();
    let s = r.status().as_u16();
    (s, r.json().await.unwrap_or(Value::Null))
}

#[tokio::test]
async fn switch_creates_and_removes_the_marker() {
    let dir = tmp("switch");
    let base = serve(&dir).await;
    let flag = dir.join(".nexus-hands").join("here.flag");

    // No token: refused, GET included.
    assert_eq!(call(&base, None, false).await.0, 401);
    assert_eq!(call(&base, Some(json!({"here": true})), false).await.0, 401);

    // Off until used: nothing on disk.
    let (s, v) = call(&base, None, true).await;
    assert_eq!((s, v["here"].as_bool()), (200, Some(false)));
    assert!(Path::new(v["file"].as_str().unwrap()).is_absolute());
    assert!(!dir.join(".nexus-hands").exists());

    // Here: the file exists; asking twice changes nothing.
    for _ in 0..2 {
        let (s, v) = call(&base, Some(json!({"here": true})), true).await;
        assert_eq!((s, v["here"].as_bool()), (200, Some(true)));
    }
    assert!(flag.is_file());
    assert_eq!(std::fs::metadata(&flag).unwrap().len(), 0);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir.join(".nexus-hands")), 0o700);
        assert_eq!(mode(&flag), 0o600);
    }
    assert_eq!(call(&base, None, true).await.1["here"], json!(true));

    // Away: the file is gone; asking twice changes nothing.
    for _ in 0..2 {
        let (s, v) = call(&base, Some(json!({"here": false})), true).await;
        assert_eq!((s, v["here"].as_bool()), (200, Some(false)));
    }
    assert!(!flag.exists());
}

#[tokio::test]
async fn only_one_boolean_is_accepted() {
    let dir = tmp("body");
    let base = serve(&dir).await;
    for bad in [
        json!({}),
        json!({"here": "yes"}),
        json!({"here": 1}),
        json!({"here": true, "file": "/tmp/x"}),
        json!({"here": true, "path": "../../x"}),
        json!([true]),
    ] {
        let (s, _) = call(&base, Some(bad.clone()), true).await;
        assert_eq!(s, 400, "{bad} must be refused");
    }
    assert!(!dir.join(".nexus-hands").join("here.flag").exists());
}

#[cfg(unix)]
#[tokio::test]
async fn a_symlink_at_the_marker_path_is_not_the_switch() {
    let dir = tmp("symlink");
    let base = serve(&dir).await;
    let hands = dir.join(".nexus-hands");
    std::fs::create_dir_all(&hands).unwrap();
    let target = dir.join("elsewhere.txt");
    std::fs::write(&target, b"keep").unwrap();
    std::os::unix::fs::symlink(&target, hands.join("here.flag")).unwrap();

    let (s, v) = call(&base, None, true).await;
    assert_eq!((s, v["error"].as_str()), (500, Some("not_a_file")));
    let (s, _) = call(&base, Some(json!({"here": true})), true).await;
    assert_eq!(s, 500);
    let (s, _) = call(&base, Some(json!({"here": false})), true).await;
    assert_eq!(s, 500);
    // Nothing was written through or removed.
    assert_eq!(std::fs::read(&target).unwrap(), b"keep");
    assert!(std::fs::symlink_metadata(hands.join("here.flag"))
        .unwrap()
        .file_type()
        .is_symlink());
}
