//! File: crates/nexus-runtime/tests/embodb_http_nxdb.rs
//!
//! Purpose: NXDB-58.13: the EMB-13 agent flow of `embodb_http.rs` (observe screens, record, plan, a skill run that
//! spans requests, tasks, competence, trails, score check, status) over the same routes with `backend: "nxdb"`, so
//! the NXDB body answers what the embodb files answered. Needs the real helper: set `NXDB_BIN` to an `nxdb` binary
//! (nexus-database, `cargo build --release -p nxdb`); skipped otherwise, and on Linux without Landlock (Windows
//! uses its AppContainer jail; writes are never run unjailed).
//!
//! Security tests: write tools absent while `allow_write` is off (OWASP LLM06), unknown arguments refused (CWE-20),
//! the body folder 0700 and nothing outside it written (CWE-732), nothing created while off.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use nexus_runtime::{build_router, RuntimeAppState};
use serde_json::{json, Value};

const TOKEN: &str = "embodb-nxdb-test-token";

fn helper() -> Option<PathBuf> {
    let bin = std::env::var_os("NXDB_BIN")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute() && p.is_file())?;
    // The writer jail: Landlock on Linux, the body-writer AppContainer on Windows (always built there, so the test
    // runs; PC run NXDB-PC-23 found it skipped on Windows before this gate).
    if !cfg!(windows) && nexus_runtime::isolation::landlock_abi() == 0 {
        eprintln!("skipped: no Landlock");
        return None;
    }
    Some(bin)
}

fn tmp(label: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("embodb_nxdb_{label}_{}", std::process::id()));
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

async fn call(base: &str, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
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
    req = req.header("authorization", format!("Bearer {TOKEN}"));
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
    )
    .await
}

#[tokio::test]
async fn agent_flow_over_http_on_the_nxdb_backend() {
    let Some(bin) = helper() else {
        eprintln!("skipped: NXDB_BIN not set");
        return;
    };
    std::env::set_var("NEXUS_NXDB_BIN", &bin);
    let dir = tmp("flow");
    let base = serve(&dir).await;
    // Backend chosen while off: nothing is created.
    let (s, c) = call(
        &base,
        "POST",
        "/v1/nexus/embodb/config",
        Some(json!({"backend": "nxdb"})),
    )
    .await;
    assert_eq!((s, c["backend"].clone()), (200, json!("nxdb")));
    let (_, st) = call(&base, "GET", "/v1/nexus/embodb/status", None).await;
    assert_eq!(st["files"], json!({"body": false}));
    assert!(
        !dir.join(".nexus-embodb/body").exists(),
        "status creates nothing while off"
    );
    let (s, v) = tool(&base, "task_status", json!({})).await;
    assert_eq!((s, v["error"].clone()), (409, json!("embodb_disabled")));
    let (s, _) = call(
        &base,
        "POST",
        "/v1/nexus/embodb/config",
        Some(json!({"backend": "sqlite"})),
    )
    .await;
    assert!(s == 400 || s == 422, "unknown backend refused: {s}");
    // On, read-only first: write tools are absent.
    call(
        &base,
        "POST",
        "/v1/nexus/embodb/config",
        Some(json!({"enabled": true, "allow_write": false})),
    )
    .await;
    let (s, t) = call(&base, "GET", "/v1/nexus/embodb/tools", None).await;
    assert_eq!(s, 200, "{t}");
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
    )
    .await;
    let obs = |title: &str, btn: &str| json!({"app": "notes", "tree": {"role": "window", "name": title, "children": [{"role": "button", "name": btn}]}});
    let (s, a) = tool(&base, "atlas_observe", obs("Main", "Settings")).await;
    assert_eq!(s, 200, "{a}");
    let (_, b) = tool(&base, "atlas_observe", obs("Settings", "Back")).await;
    let (a, b) = (
        a["result"]["id"].as_str().unwrap().to_string(),
        b["result"]["id"].as_str().unwrap().to_string(),
    );
    for _ in 0..3 {
        let (s, v) = tool(&base, "atlas_record", json!({"from": a, "action": {"kind": "click", "target": "button:Settings"}, "to": b, "ok": true})).await;
        assert_eq!(s, 200, "{v}");
    }
    let (_, p) = tool(&base, "atlas_plan", json!({"from": a, "goal": b})).await;
    assert_eq!(
        p["result"]["route"]["steps"][0]["action"]["target"],
        json!("button:Settings"),
        "{p}"
    );
    // Skill run survives between requests (one long-lived helper).
    let (s, v) = tool(
        &base,
        "skill_compile",
        json!({"name": "open-settings", "from": a, "goal": b}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let (_, r) = tool(
        &base,
        "skill_begin",
        json!({"name": "open-settings", "current": a}),
    )
    .await;
    let run = r["result"]["run"]
        .as_str()
        .unwrap_or_else(|| panic!("{r}"))
        .to_string();
    let (_, d) = tool(&base, "skill_observe", json!({"run": run, "observed": b})).await;
    assert_eq!(d["result"]["status"], json!("done"), "{d}");
    // Plan, competence, trails, score.
    let (_, t1) = tool(&base, "task_add", json!({"title": "Turn on dark mode"})).await;
    assert!(t1["result"]["id"].as_i64().is_some(), "{t1}");
    let (s, v) = tool(
        &base,
        "competence_record",
        json!({"domain": "app:notes", "ok": true}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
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
        json!("skill:open-settings"),
        "{tr}"
    );
    let (s, v) = tool(&base, "vox_check", json!({"score": {"kind": "nexus-vox-score-v1", "tempo_bpm": 100, "notes": [{"pitch": "A4", "beats": 1, "lyric": "la"}]}})).await;
    assert_eq!(s, 200, "{v}");
    let (s, v) = tool(&base, "task_next", json!({"limit": 2, "evil": true})).await;
    assert_eq!((s, v["error"].clone()), (400, json!("bad_arguments")));
    // Status shows the faculties.
    let (_, st) = call(&base, "GET", "/v1/nexus/embodb/status", None).await;
    assert_eq!(st["detail"]["atlas"]["states"], json!(2), "{st}");
    assert_eq!(st["detail"]["skills"], json!(1));
    assert_eq!(
        st["detail"]["tasks"]["checklist"],
        json!("○ Turn on dark mode\n")
    );
    // Switched back to embodb: the helper ends and releases the body; the embodb files are separate.
    call(
        &base,
        "POST",
        "/v1/nexus/embodb/config",
        Some(json!({"backend": "embodb"})),
    )
    .await;
    let (_, st) = call(&base, "GET", "/v1/nexus/embodb/status", None).await;
    assert_eq!(st["detail"]["atlas"]["states"], json!(0), "{st}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let body = dir.join(".nexus-embodb/body");
        assert_eq!(
            std::fs::metadata(&body).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert!(body.join("body.nxdbp").is_file());
    }
    let _ = std::fs::remove_dir_all(&dir);
}
