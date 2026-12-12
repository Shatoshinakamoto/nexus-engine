// =============================================================================
// File: crates/nexus-proxy/tests/events_tokens_tuning.rs
// Purpose: End-to-end checks of backend ideas 9, 10 and 57 on the real binary:
//          - the live event stream `GET /nexus/events` sends a `tokens.recorded` event for a chat turn;
//          - `GET /nexus/metrics/tokens` adds up that turn;
//          - tuning set with `POST /nexus/config` survives a restart, a half-invalid update changes nothing,
//            reset removes the stored copy, and a damaged stored copy falls back to the startup values.
// Inputs: the built `nexus-proxy` binary, a free loopback port, a temporary state file.
// Security: loopback only, mock upstream (NIST SC-7); negative cases for CWE-20 (invalid update) and fail-safe
//           start on a tampered database (CWE-1188 / NIST SI-10). Unix only (stops the proxy with SIGTERM).
// =============================================================================
#![cfg(unix)]

use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use serde_json::{json, Value};

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Starts the proxy on `port` with the state file `db` and waits for `/health`. The caller waits for it in [`stop`].
#[allow(clippy::zombie_processes)]
async fn start(port: u16, db: &Path) -> Child {
    let mut child = Command::new(env!("CARGO_BIN_EXE_nexus-proxy"))
        .args(["--port", &port.to_string(), "--mock-ollama"])
        .env("NEXUS_DB_PATH", db)
        .env_remove("NEXUS_MCP_GATEWAY_URL")
        .env_remove("NEXUS_MCP_GATEWAY_TOKEN")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if nexus_tls::http_get(format!("http://127.0.0.1:{port}/health"))
            .await
            .is_ok()
        {
            return child;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the proxy did not answer /health");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Stops the proxy with SIGTERM and waits for it to exit, so the state file is closed.
async fn stop(mut child: Child) {
    let _ = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status();
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        assert!(Instant::now() < deadline, "the proxy did not stop");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(status.code(), Some(0), "graceful exit: {status:?}");
}

async fn tuning(c: &reqwest::Client, port: u16) -> Value {
    let v: Value = c
        .get(format!("http://127.0.0.1:{port}/nexus/config"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    v["tuning"].clone()
}

#[tokio::test]
async fn events_tokens_and_persisted_tuning() {
    let dir = std::env::temp_dir().join(format!("nexus-proxy-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("state.db");
    let c = nexus_tls::http_client();
    let port = free_port();
    let proxy = start(port, &db).await;
    let base = format!("http://127.0.0.1:{port}");

    // --- Idea 9: live events --------------------------------------------------------------------------------
    let sid = "e2e-events-session";
    let sse = c
        .get(format!("{base}/nexus/events?session_id={sid}"))
        .send()
        .await
        .unwrap();
    assert_eq!(sse.status(), 200);
    assert!(sse.headers()["content-type"]
        .to_str()
        .unwrap()
        .starts_with("text/event-stream"));
    let mut stream = sse.bytes_stream();
    let chat = c
        .post(format!("{base}/api/chat"))
        .json(
            &json!({ "model": "e2e-model", "session_id": sid, "stream": false,
                       "messages": [{ "role": "user", "content": "a private question" }] }),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(chat.status(), 200);
    let mut seen = String::new();
    let got = tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(chunk) = stream.next().await {
            seen.push_str(&String::from_utf8_lossy(&chunk.unwrap()));
            if seen.contains("event: tokens.recorded") && seen.contains("\n\n") {
                return true;
            }
        }
        false
    })
    .await;
    assert_eq!(got, Ok(true), "no tokens.recorded event: {seen}");
    assert!(seen.contains("\"model\":\"e2e-model\""), "{seen}");
    assert!(
        !seen.contains("private question"),
        "the stream never carries prompt text"
    );
    drop(stream);

    // --- Idea 10: token totals ------------------------------------------------------------------------------
    let m: Value = c
        .get(format!("{base}/nexus/metrics/tokens?session_id={sid}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(m["session"]["totals"]["turns"], 1, "{m}");
    assert!(m["totals"]["original_tokens"].as_u64().unwrap() >= 1);
    assert!(m["by_model"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["model"] == "e2e-model"));
    assert!(m.get("sessions").is_none(), "session ids are never listed");
    let unknown: Value = c
        .get(format!("{base}/nexus/metrics/tokens?session_id=nobody"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(unknown["session"]["totals"].is_null());

    // --- Idea 57: tuning persists ---------------------------------------------------------------------------
    let before = tuning(&c, port).await;
    let r = c
        .post(format!("{base}/nexus/config"))
        .json(&json!({ "token_budget": 1000, "top_k_tools": 7 }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["persisted"], true);
    // Half-invalid: a good top_k_tools with a bad airlock_threshold changes nothing (all or nothing, CWE-20).
    let bad = c
        .post(format!("{base}/nexus/config"))
        .json(&json!({ "top_k_tools": 9, "airlock_threshold": 1 }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 400);
    let now = tuning(&c, port).await;
    assert_eq!(
        now["top_k_tools"], 7,
        "the valid half of a refused update was not applied"
    );
    assert_ne!(before["token_budget"], 1000);
    // An event viewer still connected must not hold the graceful shutdown open.
    let held = c.get(format!("{base}/nexus/events")).send().await.unwrap();
    assert_eq!(held.status(), 200);
    stop(proxy).await;
    drop(held);

    let proxy = start(port, &db).await;
    let after_restart = tuning(&c, port).await;
    assert_eq!(
        after_restart["token_budget"], 1000,
        "the tuning survived the restart"
    );
    assert_eq!(after_restart["top_k_tools"], 7);
    let r = c
        .post(format!("{base}/nexus/config/reset"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    stop(proxy).await;

    let proxy = start(port, &db).await;
    assert_eq!(
        tuning(&c, port).await["token_budget"],
        before["token_budget"],
        "reset removed the stored copy"
    );
    stop(proxy).await;

    // A damaged stored copy (out of range, as a hand-edited database could hold) is ignored at start.
    {
        let store = nexus_store::NexusStore::open(&db).unwrap();
        let mut t: Value = before.clone();
        t["token_budget"] = json!(999_999);
        store
            .put_setting("proxy.tuning", &t.to_string(), 1)
            .unwrap();
    }
    let proxy = start(port, &db).await;
    assert_eq!(
        tuning(&c, port).await["token_budget"],
        before["token_budget"],
        "fell back to the startup values"
    );
    stop(proxy).await;
    let _ = std::fs::remove_dir_all(&dir);
}
