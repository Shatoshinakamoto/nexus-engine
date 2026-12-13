// =============================================================================
// File: crates/nexus-runtime/tests/p2p_control_routes.rs
// Purpose: Live HTTP test of the owner-local P2P-AI control routes (src/p2p_control.rs, p2p porting plan Phase A
//          step 3): off by default (404), then on: status, options list, setup arguments, join-file check.
// Security controls exercised: deny by default (NIST AC-3), allow-listed choices with id-only errors (CWE-20,
//          CWE-209), unknown body fields refused, join token never echoed (CWE-532), foreign Origin refused by the
//          management guard (CWE-346), body cap (CWE-400).
// Dependencies: tokio, reqwest, serde_json (dev-dependencies already used by the runtime tests).
// =============================================================================

use std::sync::Arc;

use nexus_runtime::server::{build_router, RuntimeAppState};
use serde_json::{json, Value};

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

#[tokio::test]
async fn p2p_control_is_off_by_default_then_checks_choices_and_join_files() {
    let dir = std::env::temp_dir().join(format!("nexus-p2pctl-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let state = Arc::new(RuntimeAppState::new(&dir, Some(512)));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let c = nexus_tls::http_client();

    // SECURITY: deny by default.
    let r = c
        .get(format!("{base}/v1/nexus/p2p/control"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 404);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["code"], "p2p_control_off");

    nexus_runtime::p2p_control::enable();

    let v: Value = c
        .get(format!("{base}/v1/nexus/p2p/control"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["enabled"], true);
    assert_eq!(v["options_sha256"].as_str().unwrap().len(), 64);
    assert!(v["options"].as_u64().unwrap() > 5);

    let v: Value = c
        .get(format!("{base}/v1/nexus/p2p/control/options"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let opts = v["options"].as_array().unwrap();
    assert!(opts.iter().any(|o| o["roles"]
        .as_array()
        .map(|r| !r.is_empty())
        .unwrap_or(false)));

    // Defaults only: the argument array starts with --role.
    let r = c
        .post(format!("{base}/v1/nexus/p2p/control/args"))
        .json(&json!({"role": "node"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["args"][0], "--role");
    assert_eq!(v["args"][1], "node");

    // An unknown option is refused by id; a bad role and an unknown body field are refused.
    for (body, code) in [
        (
            json!({"role": "node", "values": {"no-such-option": true}}),
            "choice_refused",
        ),
        (json!({"role": "root"}), "bad_role"),
        (json!({"role": "node", "shell": "rm -rf /"}), "bad_json"),
    ] {
        let r = c
            .post(format!("{base}/v1/nexus/p2p/control/args"))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 400, "{body}");
        let v: Value = r.json().await.unwrap();
        assert_eq!(v["code"], code, "{body}");
    }

    // A valid join file: public fields come back, the token never does.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let join = json!({
        "format": "p2p-join/1",
        "gateway_id": "p2p-gateway",
        "gateway_url": "https://gw.example.org:8090",
        "gateway_pubkey_hex": "a".repeat(64),
        "tls_pins": ["b".repeat(64)],
        "enroll_token": TOKEN,
        "created": utc(now - 3600),
        "expires": utc(now + 3600),
    });
    let r = c
        .post(format!("{base}/v1/nexus/p2p/control/join"))
        .json(&json!({"text": join.to_string()}))
        .send()
        .await
        .unwrap();
    let st = r.status().as_u16();
    let text = r.text().await.unwrap();
    assert_eq!(st, 200, "{text}");
    assert!(
        !text.contains(TOKEN),
        "the join token must never be returned"
    );
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["gateway_url"], "https://gw.example.org:8090");

    // An expired join file is refused.
    let mut old = join.clone();
    old["created"] = json!(utc(now - 7200));
    old["expires"] = json!(utc(now - 3600));
    let r = c
        .post(format!("{base}/v1/nexus/p2p/control/join"))
        .json(&json!({"text": old.to_string()}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 400);

    // SECURITY: a foreign Origin is refused by the management guard (CWE-346).
    let r = c
        .post(format!("{base}/v1/nexus/p2p/control/args"))
        .header("Origin", "https://attacker.example")
        .json(&json!({"role": "node"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);

    // SECURITY: an oversized body is refused (CWE-400).
    let big = json!({"text": "x".repeat(70 * 1024)});
    let r = c
        .post(format!("{base}/v1/nexus/p2p/control/join"))
        .json(&big)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 413);
    let _ = std::fs::remove_dir_all(&dir);
}
