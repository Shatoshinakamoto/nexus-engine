// =============================================================================
// File: crates/nexus-runtime/tests/catdb_snapshot_http.rs
// Purpose: Integration tests for DBA-11 read-only public catdb snapshot endpoint & remote verifier:
//          1. Off by default (409 `public_disabled`).
//          2. Non-allowlisted DB refused (`404 not_published`).
//          3. Management-authenticated `publish_snapshot` writes signed manifest + verified `.dbar`.
//          4. Mutating operations (`teach`, `forget`) refused on public `/query` (`403 read_only_endpoint`).
//          5. Private/lesson data (`lessons/*`) excluded from public snapshots (`CWE-359`).
//          6. Bounded HTTP `Range` extent fetch + `fetch_and_verify_remote_extent` signature + SHA-256 checks.
//          7. Per-IP minute rate limiter returns `429 Too Many Requests`.
// =============================================================================

use nexus_runtime::catdb_snapshot_routes::fetch_and_verify_remote_extent;
use nexus_runtime::{build_router, RuntimeAppState};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scratch(tag: &str) -> Scratch {
    let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("catdb_snap_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    Scratch(p)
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

async fn post(base: &str, path: &str, body: Value) -> (u16, Value) {
    let r = nexus_tls::http_client()
        .post(format!("{base}{path}"))
        .json(&body)
        .send()
        .await
        .unwrap();
    let st = r.status().as_u16();
    (st, r.json().await.unwrap_or(Value::Null))
}

async fn get(base: &str, path: &str) -> (u16, Value) {
    let r = nexus_tls::http_client()
        .get(format!("{base}{path}"))
        .send()
        .await
        .unwrap();
    let st = r.status().as_u16();
    (st, r.json().await.unwrap_or(Value::Null))
}

#[tokio::test]
async fn public_snapshot_lifecycle_signing_range_rate_limit_and_privacy() {
    let dir = scratch("e2e");
    let base = serve(&dir.0).await;

    // 1. Disabled by default
    let (st, v) = get(&base, "/v1/nexus/public/catdb/docs/manifest").await;
    assert_eq!(st, 409, "{v}");

    // Enable catdb, create db, teach public & private lessons categories
    let (st, _) = post(&base, "/v1/nexus/catdb/config", json!({"enabled": true})).await;
    assert_eq!(st, 200);
    let (st, _) = post(
        &base,
        "/v1/nexus/catdb/op",
        json!({"op": "create", "db": "docs"}),
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = post(
        &base,
        "/v1/nexus/catdb/op",
        json!({"op": "teach", "db": "docs", "category": "science/space", "text": "Orbital propellant boiloff thermal shield checklist."}),
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = post(
        &base,
        "/v1/nexus/catdb/op",
        json!({"op": "teach", "db": "docs", "category": "lessons/bash", "text": "Internal host lesson secret note never share."}),
    )
    .await;
    assert_eq!(st, 200);

    // Publish snapshot via management endpoint
    let (st, pub_res) = post(
        &base,
        "/v1/nexus/catdb/op",
        json!({"op": "publish_snapshot", "db": "docs"}),
    )
    .await;
    assert_eq!(st, 200, "{pub_res}");
    let pk = pub_res["public_key"].as_str().unwrap().to_string();

    // Still off until public_snapshots + public_dbs allowlist configured
    let (st, _) = get(&base, "/v1/nexus/public/catdb/docs/manifest").await;
    assert_eq!(st, 409);

    let (st, _) = post(
        &base,
        "/v1/nexus/catdb/config",
        json!({
            "enabled": true,
            "public_snapshots": true,
            "public_dbs": ["docs"],
            "public_rate_limit_rpm": 8
        }),
    )
    .await;
    assert_eq!(st, 200);

    // Non-allowlisted db refused
    let (st, _) = get(&base, "/v1/nexus/public/catdb/secret_db/manifest").await;
    assert_eq!(st, 404);

    // Read-only query works & excludes lessons/*
    let (st, qres) = post(
        &base,
        "/v1/nexus/public/catdb/docs/query",
        json!({"op": "query", "prompt": "orbital thermal shield"}),
    )
    .await;
    assert_eq!(st, 200, "{qres}");
    assert!(qres["block"]
        .as_str()
        .unwrap()
        .contains("Orbital propellant boiloff"));
    assert_eq!(qres["decision"]["mode_used"], "blended", "{qres}");

    let (st, leak_q) = post(
        &base,
        "/v1/nexus/public/catdb/docs/query",
        json!({"op": "query", "prompt": "Internal host lesson secret"}),
    )
    .await;
    assert_eq!(st, 200);
    assert!(leak_q["passages"].as_array().unwrap().is_empty());

    // Mutating op rejected on public endpoint
    let (st, mut_res) = post(
        &base,
        "/v1/nexus/public/catdb/docs/query",
        json!({"op": "teach", "prompt": "poison attempt"}),
    )
    .await;
    assert_eq!(st, 403, "{mut_res}");

    // Signed remote extent verification succeeds for trusted key and rejects untrusted key
    let client = nexus_tls::http_client();
    let local_snap = dir.0.join("client_downloaded.sqlite");
    let untrusted_err = fetch_and_verify_remote_extent(
        &client,
        &base,
        "docs",
        "main",
        &["00".repeat(32)],
        &local_snap,
    )
    .await;
    assert!(untrusted_err.is_err());

    let (mbody, ext_bytes) =
        fetch_and_verify_remote_extent(&client, &base, "docs", "main", &[pk], &local_snap)
            .await
            .unwrap();
    assert_eq!(mbody.db, "docs");
    assert!(!ext_bytes.is_empty());

    // HTTP Range request works
    let r = client
        .get(format!("{base}/v1/nexus/public/catdb/docs/extent/main"))
        .header("Range", "bytes=0-15")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 206);
    assert_eq!(r.bytes().await.unwrap().len(), 16);

    // Trigger rate limit (> 8 rpm)
    let mut got_429 = false;
    for _ in 0..10 {
        let (st, _) = get(&base, "/v1/nexus/public/catdb/docs/manifest").await;
        if st == 429 {
            got_429 = true;
            break;
        }
    }
    assert!(got_429, "expected 429 Too Many Requests under rate limit");
}
