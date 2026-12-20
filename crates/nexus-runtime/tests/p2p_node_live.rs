// =============================================================================
// File: crates/nexus-runtime/tests/p2p_node_live.rs
// Purpose: Live test of the node supervision routes (src/p2p_node_setup.rs, p2p porting plan Phase B item 2) with
//          the REAL P2P-AI Go node: prepare, start under the supervisor, status, stop. Ignored unless
//          NEXUS_P2P_NODE_GO_BIN is set. A separate file (own process) so its process-wide control switch and
//          NEXUS_SUPERVISOR_DIR do not race p2p_node_routes.rs.
// Security controls exercised: program only from the supervisor folder, argument array (CWE-78 / CWE-426).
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

/// Starts the real Go node under the supervisor and stops it. Run with
/// `NEXUS_P2P_NODE_GO_BIN=/path/to/p2pnode cargo test -p nexus-runtime --test p2p_node_live -- --ignored`.
#[tokio::test]
#[ignore = "needs a built P2P-AI Go node (NEXUS_P2P_NODE_GO_BIN)"]
async fn the_real_go_node_starts_and_stops_under_the_supervisor() {
    let bin = std::env::var("NEXUS_P2P_NODE_GO_BIN").expect("set NEXUS_P2P_NODE_GO_BIN");
    let root = std::env::temp_dir().join(format!("nexus-p2pnode-live-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let bindir = root.join("bin");
    let models = root.join("models");
    std::fs::create_dir_all(&bindir).unwrap();
    std::fs::create_dir_all(&models).unwrap();
    std::fs::copy(&bin, bindir.join("p2p-node")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            bindir.join("p2p-node"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }
    // SAFETY of the test: set before the state reads it; this test binary runs this env change only here.
    std::env::set_var("NEXUS_SUPERVISOR_DIR", &bindir);
    let base = serve(&models).await;
    nexus_runtime::p2p_control::enable();
    let c = nexus_tls::http_client();
    let r = c
        .post(format!("{base}/v1/nexus/p2p/control/node/prepare"))
        .json(&json!({"join_text": join_text(), "node_name": "nexus-desktop-1", "models": ["qwen2.5:0.5b"], "status_port": 18081}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let r = c
        .post(format!("{base}/v1/nexus/p2p/control/node/start"))
        .send()
        .await
        .unwrap();
    let code = r.status().as_u16();
    let body = r.text().await.unwrap();
    assert_eq!(code, 201, "{body}");
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let v: Value = c
        .get(format!("{base}/v1/nexus/p2p/control/node"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    println!("node entry after 2 s: {}", v["running"]);
    assert_eq!(v["running"]["name"], "p2p-node");
    let r = c
        .post(format!("{base}/v1/nexus/p2p/control/node/stop"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert!(
        models.join(".nexus-p2p-node/node-go.key").exists(),
        "the node created its identity key"
    );
    let _ = std::fs::remove_dir_all(&root);
}
