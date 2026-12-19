// =============================================================================
// File: crates/nexus-runtime/tests/p2p_node_routes.rs
// Purpose: Live HTTP test of the node supervision routes (src/p2p_node_setup.rs, p2p porting plan Phase B item 2):
//          off by default, prepare from a join file, status without the token, start refused while the supervisor
//          folder is not configured (fail closed). The live Go-node test is in p2p_node_live.rs (its own process: the
//          control switch is process-wide).
// Security controls exercised: deny by default (NIST AC-3), token never echoed (CWE-532), unknown fields refused
//          (CWE-20), supervisor required for any process start (CWE-78 / CWE-426 via supervised_service).
// Dependencies: tokio, reqwest, serde_json (dev-dependencies already used by the runtime tests).
// =============================================================================

use std::sync::Arc;

use nexus_runtime::server::{build_router, RuntimeAppState};
use serde_json::{json, Value};

/// A fixed dummy token, not a real secret.
const TOKEN: &str = "dummy-enroll-token-not-a-secret-0123456789";

fn utc(secs: i64) -> String {
    // Civil-from-days (Howard Hinnant), enough for test timestamps.
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn join_text() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    json!({
        "format": "p2p-join/1",
        "gateway_id": "p2p-gateway",
        "gateway_url": "https://gw.example.org:8090",
        "gateway_pubkey_hex": "a".repeat(64),
        "tls_pins": ["b".repeat(64)],
        "enroll_token": TOKEN,
        "created": utc(now - 3600),
        "expires": utc(now + 86_400)
    })
    .to_string()
}

async fn serve(dir: &std::path::Path) -> String {
    let state = Arc::new(RuntimeAppState::new(dir, Some(512)));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    base
}

#[tokio::test]
async fn node_routes_are_off_by_default_then_prepare_without_echoing_the_token() {
    let dir = std::env::temp_dir().join(format!("nexus-p2pnode-routes-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let base = serve(&dir).await;
    let c = nexus_tls::http_client();

    let r = c
        .get(format!("{base}/v1/nexus/p2p/control/node"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 404);
    nexus_runtime::p2p_control::enable();

    let v: Value = c
        .get(format!("{base}/v1/nexus/p2p/control/node"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["prepared"], false);

    // Unknown fields (an attacker-chosen backend address) are refused.
    let r = c
        .post(format!("{base}/v1/nexus/p2p/control/node/prepare"))
        .json(&json!({"join_text": join_text(), "node_name": "n1", "models": ["m:1"], "ollama_url": "http://10.0.0.5:11434"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 400);

    let r = c
        .post(format!("{base}/v1/nexus/p2p/control/node/prepare"))
        .json(&json!({"join_text": join_text(), "node_name": "nexus-desktop-1", "models": ["qwen2.5:0.5b"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let text = r.text().await.unwrap();
    assert!(!text.contains(TOKEN));

    let text = c
        .get(format!("{base}/v1/nexus/p2p/control/node"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!text.contains(TOKEN));
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["prepared"], true);
    assert_eq!(v["gateway_id"], "p2p-gateway");
    assert_eq!(v["serve_public_network"], false);

    if std::env::var_os("NEXUS_SUPERVISOR_DIR").is_none() {
        // SECURITY: fail closed: no supervisor folder, no process (403 from the supervisor).
        let r = c
            .post(format!("{base}/v1/nexus/p2p/control/node/start"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 403);
    }
    let _ = std::fs::remove_dir_all(&dir);
}
