// =============================================================================
// File: crates/nexus-runtime/tests/p2p_profile.rs
// Purpose: Conformance cases of the P2P-AI profile (backend idea 13, C1-C8) on the real nexus-runtime binary:
//          handshake, token on every route but /health, deny-by-default routes (state, tuner and conversion
//          routes answer 404), the node's routes, pull answered 501 with a clear code, body limit, bind rule.
// Inputs: the built binary, a free loopback port, a temporary models folder and a random token file.
// Security: negative cases for CWE-306, CWE-400 and NIST SC-7. Unix only (stops the runtime with SIGTERM).
// =============================================================================
#![cfg(unix)]

use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Starts `serve` and waits for /health; the test stops it with SIGTERM.
#[allow(clippy::zombie_processes)]
async fn start(extra: &[&str], dir: &std::path::Path, port: u16) -> Child {
    let mut child = Command::new(env!("CARGO_BIN_EXE_nexus-runtime"))
        .args([
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--models-dir",
        ])
        .arg(dir.join("models"))
        .args(extra)
        .env_remove("NEXUS_PROFILE")
        // A swarm settings file that does not exist: the swarm is off and the user's own settings are never read.
        .env("NEXUS_SWARM_SETTINGS", dir.join("swarm.json"))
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
            panic!("the runtime did not answer /health");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn p2p_profile_conformance() {
    use std::io::Read;
    let dir = std::env::temp_dir().join(format!("nexus-runtime-p2p-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("models")).unwrap();
    let mut b = [0u8; 24];
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut b)
        .unwrap();
    let token: String = b.iter().map(|x| format!("{x:02x}")).collect();
    let token_file = dir.join("token");
    std::fs::write(&token_file, &token).unwrap();
    let port = free_port();
    let mut rt = start(
        &[
            "--profile",
            "p2p-ai",
            "--p2p-token-file",
            token_file.to_str().unwrap(),
            "--p2p-max-body-bytes",
            "2048",
        ],
        &dir,
        port,
    )
    .await;
    let base = format!("http://127.0.0.1:{port}");
    let c = nexus_tls::http_client();
    let auth = format!("Bearer {token}");

    assert_eq!(
        c.get(format!("{base}/health"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        c.get(format!("{base}/api/tags"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    let p: Value = c
        .get(format!("{base}/nexus/p2p/profile"))
        .header("authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(p["profile_version"], 1);
    assert_eq!(p["service"], "nexus-runtime");
    assert_eq!(
        c.get(format!("{base}/api/tags"))
            .header("authorization", &auth)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        c.get(format!("{base}/v1/models"))
            .header("authorization", &auth)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    for path in [
        "/v1/nexus/state/commits",
        "/nexus/models/list",
        "/v1/nexus/safeguards",
    ] {
        let r = c
            .get(format!("{base}{path}"))
            .header("authorization", &auth)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 404, "{path}");
    }
    let pull = c
        .post(format!("{base}/api/pull"))
        .header("authorization", &auth)
        .header("content-type", "application/json")
        .body(r#"{"model":"x"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(pull.status(), 501);
    assert_eq!(
        pull.json::<Value>().await.unwrap()["code"],
        "pull_unavailable"
    );
    let big = c
        .post(format!("{base}/api/chat"))
        .header("authorization", &auth)
        .header("content-type", "application/json")
        .body(format!("{{\"pad\":\"{}\"}}", "x".repeat(4000)))
        .send()
        .await
        .unwrap();
    assert_eq!(big.status(), 413);
    let _ = Command::new("kill")
        .args(["-TERM", &rt.id().to_string()])
        .status();
    assert_eq!(rt.wait().unwrap().code(), Some(0));

    // Profile off: the profile routes are absent and the runtime's own routes answer as before.
    let port2 = free_port();
    let mut plain = start(&[], &dir, port2).await;
    assert_eq!(
        c.get(format!("http://127.0.0.1:{port2}/nexus/p2p/profile"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    assert_eq!(
        c.get(format!("http://127.0.0.1:{port2}/nexus/models/list"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let _ = Command::new("kill")
        .args(["-TERM", &plain.id().to_string()])
        .status();
    let _ = plain.wait();

    // NIST SC-7: a non-loopback bind is refused without the profile.
    let out = Command::new(env!("CARGO_BIN_EXE_nexus-runtime"))
        .args([
            "serve",
            "--host",
            "0.0.0.0",
            "--port",
            &free_port().to_string(),
            "--models-dir",
        ])
        .arg(dir.join("models"))
        .env_remove("NEXUS_PROFILE")
        .output()
        .unwrap();
    assert!(!out.status.success());
    let _ = std::fs::remove_dir_all(&dir);
}

/// ADR-038 E10 / E9d grant routes: profile only, token required, fail closed while the swarm is off.
#[tokio::test]
async fn p2p_swarm_grant_routes_fail_closed() {
    let dir = std::env::temp_dir().join(format!("nexus-runtime-p2p-grants-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("models")).unwrap();
    let token = "g".repeat(48);
    let token_file = dir.join("token");
    std::fs::write(&token_file, &token).unwrap();
    let port = free_port();
    let mut rt = start(
        &[
            "--profile",
            "p2p-ai",
            "--p2p-token-file",
            token_file.to_str().unwrap(),
        ],
        &dir,
        port,
    )
    .await;
    let c = nexus_tls::http_client();
    let url = |p: &str| format!("http://127.0.0.1:{port}{p}");
    // No token: refused by the profile gate (CWE-306).
    let r = c.get(url("/nexus/p2p/swarm")).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 401);
    // Status: the swarm is off.
    let r = c
        .get(url("/nexus/p2p/swarm"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["running"], false);
    // A grant while the swarm is off: refused, nothing stored.
    let r = c
        .post(url("/nexus/p2p/swarm/grant"))
        .bearer_auth(&token)
        .header("content-type", "application/json")
        .body(r#"{"grant":"{}","sig":"00"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 409);
    // Revoke with a malformed id.
    let r = c
        .post(url("/nexus/p2p/swarm/revoke"))
        .bearer_auth(&token)
        .json(&serde_json::json!({"grant_id": "../x"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 422);
    let r = c
        .post(url("/nexus/p2p/swarm/revoke"))
        .bearer_auth(&token)
        .json(&serde_json::json!({"grant_id": "ab".repeat(16)}))
        .send()
        .await
        .unwrap();
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["revoked"], false);
    // Staged generation without a grant (and without a running swarm) is refused.
    let r = c
        .post(url("/nexus/p2p/swarm/generate"))
        .bearer_auth(&token)
        .json(&serde_json::json!({"model": "m.gguf", "prompt": "hi"}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_client_error() || r.status().is_server_error());
    stop(&mut rt);
    // Without the profile the routes do not exist.
    let port2 = free_port();
    let mut plain = start(&[], &dir, port2).await;
    let r = c
        .get(format!("http://127.0.0.1:{port2}/nexus/p2p/swarm"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 404);
    stop(&mut plain);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Stops a runtime started by [`start`] and reaps it.
fn stop(child: &mut Child) {
    let _ = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status();
    let _ = child.wait();
}
