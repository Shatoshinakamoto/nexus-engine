//! File: crates/nexus-runtime/tests/embodb_http.rs
//!
//! Purpose: EMB-13 runtime routes over the embodied databases (`embodb_routes.rs`): off by default, management
//! token required (GET too), write tools only with `allow_write`, a full agent flow over HTTP (observe screens,
//! record, plan, tasks, skills, competence, trails, score check), files 0600 in a 0700 folder, unknown body
//! fields refused.
//!
//! Security tests: CWE-306 (no token -> 401 on every route), OWASP LLM06 (write tools absent while
//! `allow_write` is off), CWE-20 (unknown fields / arguments), CWE-732 (folder and file modes).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use nexus_runtime::{build_router, RuntimeAppState};
use serde_json::{json, Value};

const TOKEN: &str = "embodb-test-token";

fn tmp(label: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("embodb_http_{label}_{}", std::process::id()));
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

async fn call(
    base: &str,
    method: &str,
    path: &str,
    body: Option<Value>,
    token: bool,
) -> (u16, Value) {
    let c = nexus_tls::http_client();
    let url = format!("{base}{path}");
    let mut req = if method == "GET" {
        c.get(url)
    } else {
        c.post(url)
    };
    if let Some(b) = body {
        req = req
            .header("content-type", "application/json")
            .body(b.to_string());
    }
    if token {
        req = req.header("authorization", format!("Bearer {TOKEN}"));
    }
    let r = req.send().await.unwrap();
    let s = r.status().as_u16();
    (s, r.json().await.unwrap_or(Value::Null))
}

async fn tool(base: &str, name: &str, args: Value) -> (u16, Value) {
    call(
        base,
        "POST",
        "/v1/nexus/embodb/tool",
        Some(json!({"name": name, "arguments": args})),
        true,
    )
    .await
}

#[tokio::test]
async fn off_by_default_and_token_required() {
    let dir = tmp("off");
    let base = serve(&dir).await;
    for (m, p) in [
        ("GET", "/v1/nexus/embodb/config"),
        ("GET", "/v1/nexus/embodb/status"),
        ("GET", "/v1/nexus/embodb/tools"),
        ("POST", "/v1/nexus/embodb/tool"),
        ("POST", "/v1/nexus/embodb/config"),
    ] {
        let (s, _) = call(&base, m, p, Some(json!({})), false).await;
        assert_eq!(s, 401, "{m} {p} without token");
    }
    let (s, v) = call(&base, "GET", "/v1/nexus/embodb/config", None, true).await;
    assert_eq!(
        (s, v),
        (
            200,
            json!({"enabled": false, "allow_write": false, "share_apps": [], "swarm_import": false, "trusted_pack_keys": [], "backend": "embodb"})
        )
    );
    let (s, v) = call(&base, "GET", "/v1/nexus/embodb/status", None, true).await;
    assert_eq!(s, 200);
    assert_eq!(
        v["files"]["atlas"],
        json!(false),
        "status creates nothing while off"
    );
    assert!(!dir.join(".nexus-embodb").exists());
    assert_eq!(
        call(&base, "GET", "/v1/nexus/embodb/tools", None, true)
            .await
            .1,
        json!({"tools": []})
    );
    let (s, v) = tool(&base, "task_status", json!({})).await;
    assert_eq!((s, v["error"].clone()), (409, json!("embodb_disabled")));
    let (s, _) = call(
        &base,
        "POST",
        "/v1/nexus/embodb/config",
        Some(json!({"enabled": true, "evil": 1})),
        true,
    )
    .await;
    assert!(s == 400 || s == 422, "unknown config keys refused: {s}");
    // EMB-15 keys: validated; a POST changes only the keys it sends (the desktop's two switches keep sharing).
    let k = "ab".repeat(32);
    for bad in [
        json!({"share_apps": ["../x"]}),
        json!({"trusted_pack_keys": ["zz"]}),
        json!({"share_apps": (0..33).map(|i| format!("a{i}")).collect::<Vec<_>>()}),
    ] {
        let (s, v) = call(
            &base,
            "POST",
            "/v1/nexus/embodb/config",
            Some(bad.clone()),
            true,
        )
        .await;
        assert_eq!((s, v["error"].clone()), (400, json!("bad_config")), "{bad}");
    }
    let (s, _) = call(&base, "POST", "/v1/nexus/embodb/config",
        Some(json!({"share_apps": ["ed"], "swarm_import": true, "trusted_pack_keys": [k.to_uppercase()]})), true).await;
    assert_eq!(s, 200);
    let (_, v) = call(
        &base,
        "POST",
        "/v1/nexus/embodb/config",
        Some(json!({"enabled": false, "allow_write": false})),
        true,
    )
    .await;
    assert_eq!(
        v["share_apps"],
        json!(["ed"]),
        "switches alone keep the sharing keys"
    );
    assert_eq!(v["trusted_pack_keys"], json!([k]), "keys stored lower-case");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn agent_flow_over_http() {
    let dir = tmp("flow");
    let base = serve(&dir).await;
    // On, read-only first: write tools are absent.
    call(
        &base,
        "POST",
        "/v1/nexus/embodb/config",
        Some(json!({"enabled": true, "allow_write": false})),
        true,
    )
    .await;
    let (_, t) = call(&base, "GET", "/v1/nexus/embodb/tools", None, true).await;
    let names: Vec<&str> = t["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["name"].as_str().unwrap())
        .collect();
    assert!(
        names.contains(&"atlas_plan")
            && names.contains(&"skill_list")
            && names.contains(&"trail_recall")
    );
    assert!(
        !names.contains(&"atlas_observe") && !names.iter().any(|n| n.starts_with("code_")),
        "{names:?}"
    );
    assert_eq!(tool(&base, "task_add", json!({"title": "x"})).await.0, 404);
    // Writes on.
    call(
        &base,
        "POST",
        "/v1/nexus/embodb/config",
        Some(json!({"enabled": true, "allow_write": true})),
        true,
    )
    .await;
    let obs = |title: &str, btn: &str| json!({"app": "notes", "tree": {"role": "window", "name": title, "children": [{"role": "button", "name": btn}]}});
    let (_, a) = tool(&base, "atlas_observe", obs("Main", "Settings")).await;
    let (_, b) = tool(&base, "atlas_observe", obs("Settings", "Back")).await;
    let (a, b) = (
        a["result"]["id"].as_str().unwrap().to_string(),
        b["result"]["id"].as_str().unwrap().to_string(),
    );
    for _ in 0..3 {
        let (s, _) = tool(&base, "atlas_record", json!({"from": a, "action": {"kind": "click", "target": "button:Settings"}, "to": b, "ok": true})).await;
        assert_eq!(s, 200);
    }
    let (_, p) = tool(&base, "atlas_plan", json!({"from": a, "goal": b})).await;
    assert_eq!(
        p["result"]["route"]["steps"][0]["action"]["target"],
        json!("button:Settings")
    );
    // Skill run survives between requests (server cached).
    tool(
        &base,
        "skill_compile",
        json!({"name": "open-settings", "from": a, "goal": b}),
    )
    .await;
    let (_, r) = tool(
        &base,
        "skill_begin",
        json!({"name": "open-settings", "current": a}),
    )
    .await;
    let run = r["result"]["run"].as_str().unwrap().to_string();
    let (_, d) = tool(&base, "skill_observe", json!({"run": run, "observed": b})).await;
    assert_eq!(d["result"]["status"], json!("done"));
    // Plan, competence, trails, score.
    let (_, t1) = tool(&base, "task_add", json!({"title": "Turn on dark mode"})).await;
    assert!(t1["result"]["id"].as_i64().is_some());
    tool(
        &base,
        "competence_record",
        json!({"domain": "app:notes", "ok": true}),
    )
    .await;
    tool(
        &base,
        "trail_touch",
        json!({"session": "s", "item": "skill:open-settings"}),
    )
    .await;
    tool(
        &base,
        "trail_touch",
        json!({"session": "s", "item": "task:1"}),
    )
    .await;
    let (_, tr) = tool(&base, "trail_recall", json!({"item": "task:1"})).await;
    assert_eq!(
        tr["result"]["associates"][0]["item"],
        json!("skill:open-settings")
    );
    let (s, v) = tool(&base, "vox_check", json!({"score": {"kind": "nexus-vox-score-v1", "tempo_bpm": 100, "notes": [{"pitch": "A4", "beats": 1, "lyric": "la"}]}})).await;
    assert_eq!(s, 200, "{v}");
    let (s, v) = tool(&base, "task_next", json!({"limit": 2, "evil": true})).await;
    assert_eq!((s, v["error"].clone()), (400, json!("bad_arguments")));
    // Status shows the faculties.
    let (_, st) = call(&base, "GET", "/v1/nexus/embodb/status", None, true).await;
    assert_eq!(st["detail"]["atlas"]["states"], json!(2));
    assert_eq!(st["detail"]["skills"], json!(1));
    assert_eq!(
        st["detail"]["tasks"]["checklist"],
        json!("○ Turn on dark mode\n")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let d = dir.join(".nexus-embodb");
        assert_eq!(
            std::fs::metadata(&d).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(d.join("atlas.db"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
