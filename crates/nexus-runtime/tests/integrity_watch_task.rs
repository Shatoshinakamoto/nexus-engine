// =============================================================================
// @security NIST SP 800-53 SI-7, CWE-354, CWE-306.
// File: crates/nexus-runtime/tests/integrity_watch_task.rs
// Scope: storage plan task DRV-10 (integrity watch), docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md.
// Purpose: checks that, with the `storage_integrity_watch` switch on,
//            - the first desktop slice run records a baseline in the local ledger and reports it (file name only);
//            - a model file whose bytes change on the drive without a write (same size and time) stops the next run
//              before the model is used, with a plain message;
//            - with the switch off nothing is hashed and no ledger is written.
// Trust boundaries: a loopback test server on a random port; temporary folders.
// Dependencies: nexus_runtime, nexus_ollama (synthetic GGUF), reqwest, tokio (dev).
// =============================================================================

use std::path::PathBuf;
use std::sync::Arc;

use nexus_runtime::server::{build_router, RuntimeAppState};
use serde_json::{json, Value};

const TOKEN: &str = "test-token";

async fn call(c: &reqwest::Client, url: String, body: Option<Value>) -> (u16, Value) {
    let req = match body {
        Some(b) => c.post(url).json(&b),
        None => c.get(url),
    };
    let r = req.bearer_auth(TOKEN).send().await.unwrap();
    let s = r.status().as_u16();
    (s, r.json().await.unwrap_or(Value::Null))
}

async fn run_slices(c: &reqwest::Client, base: &str, model: &str) -> Value {
    let (s, v) = call(
        c,
        format!("{base}/v1/nexus/tasks/slice-run"),
        Some(
            json!({"model": model, "budget_mib": 64, "workers": 1, "sweeps": 1, "min_free_mib": 0}),
        ),
    )
    .await;
    assert_eq!(s, 202, "{v}");
    let id = v["task"].as_str().unwrap().to_string();
    for _ in 0..1200 {
        let (_, t) = call(c, format!("{base}/v1/nexus/tasks/{id}"), None).await;
        if t["state"] != "running" {
            return t;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("task did not finish");
}

#[tokio::test]
async fn integrity_watch_baselines_then_stops_a_run_on_silent_change() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("integrity_task_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let models = dir.join("models");
    std::fs::create_dir_all(&models).unwrap();
    let gguf = nexus_ollama::build_synthetic_packed_moe_gguf(&dir.join("moe.gguf")).unwrap();
    let g = gguf.to_string_lossy().to_string();
    let ledger = dir.join(nexus_ollama::integrity_watch::LEDGER_FILE);

    let mut state = RuntimeAppState::new(&models, Some(512));
    state.management_token = Some(TOKEN.into());
    state.state_file = Some(dir.join("state.json"));
    let state = Arc::new(state);
    let app = build_router(Arc::clone(&state));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let c = nexus_tls::http_client();

    // Off by default: the run works and nothing is hashed or written.
    let t = run_slices(&c, &base, &g).await;
    assert_eq!(t["state"], "done", "{t}");
    assert!(!ledger.exists());

    // On: the first run records a baseline, shown by file name only.
    state
        .safeguards
        .write()
        .await
        .toggle_safeguard("storage_integrity_watch", true, None, None, None)
        .unwrap();
    let t = run_slices(&c, &base, &g).await;
    assert_eq!(t["state"], "done", "{t}");
    assert!(ledger.is_file());
    let (_, rep) = call(&c, format!("{base}/v1/nexus/storage/reports"), None).await;
    let items = rep["integrity"]["report"].as_array().unwrap().clone();
    assert_eq!(items.len(), 1, "{rep}");
    assert_eq!(items[0]["file"], "moe.gguf");
    assert_eq!(items[0]["outcome"]["verdict"], "baseline");
    assert!(
        !rep.to_string().contains(&dir.to_string_lossy().to_string()),
        "no folders in the report"
    );

    // Silent change on the drive: last byte flipped, size and time kept; ledger aged so the file is re-hashed.
    let mtime = std::fs::metadata(&gguf).unwrap().modified().unwrap();
    let mut bytes = std::fs::read(&gguf).unwrap();
    *bytes.last_mut().unwrap() ^= 0x01;
    std::fs::write(&gguf, &bytes).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&gguf)
        .unwrap()
        .set_modified(mtime)
        .unwrap();
    let mut l: Value = serde_json::from_str(&std::fs::read_to_string(&ledger).unwrap()).unwrap();
    l["entries"][0]["checked_at"] = json!(0);
    std::fs::write(&ledger, l.to_string()).unwrap();

    let t = run_slices(&c, &base, &g).await;
    assert_eq!(t["state"], "failed", "{t}");
    assert!(
        t["error"]
            .as_str()
            .unwrap_or_default()
            .contains("changed on the drive"),
        "{t}"
    );
    let (_, rep) = call(&c, format!("{base}/v1/nexus/storage/reports"), None).await;
    assert_eq!(
        rep["integrity"]["report"][0]["outcome"]["verdict"], "changed",
        "{rep}"
    );

    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
