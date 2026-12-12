// =============================================================================
// File: crates/nexus-proxy/tests/p2p_profile.rs
// Purpose: Conformance cases of the P2P-AI profile (backend idea 13; P2P-AI integration design section 4, C1-C8)
//          on the real nexus-proxy binary. The P2P-AI-Gateways conformance suite is not in this workspace, so these
//          cases are written from the design's table: handshake, token on every route but /health, deny-by-default
//          routes, a fresh server-made session per request, the node's Ollama routes, limits, and the bind rule.
// Inputs: the built binary, a free loopback port, a temporary token file (random per run) and state file.
// Security: negative cases for CWE-306 (no or wrong token), CWE-639 (caller-chosen session ignored), CWE-400
//           (body and max_tokens caps), NIST SC-7 (non-loopback bind refused without the profile). Unix only.
// =============================================================================
#![cfg(unix)]

use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn random_token() -> String {
    use std::io::Read;
    let mut b = [0u8; 24];
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut b)
        .unwrap();
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Starts the proxy and waits for /health. The caller stops it with [`stop`].
#[allow(clippy::zombie_processes)]
async fn start(args: &[&str], dir: &std::path::Path, port: u16) -> Child {
    let mut child = Command::new(env!("CARGO_BIN_EXE_nexus-proxy"))
        .args(["--port", &port.to_string(), "--mock-ollama"])
        .args(args)
        .env("NEXUS_DB_PATH", dir.join("state.db"))
        .env_remove("NEXUS_PROFILE")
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

fn stop(mut child: Child) {
    let _ = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status();
    let _ = child.wait();
}

#[tokio::test]
async fn p2p_profile_conformance() {
    let dir = std::env::temp_dir().join(format!("nexus-p2p-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let token = random_token();
    let token_file = dir.join("token");
    std::fs::write(&token_file, format!("{token}\n")).unwrap();
    let port = free_port();
    let proxy = start(
        &[
            "--profile",
            "p2p-ai",
            "--p2p-token-file",
            token_file.to_str().unwrap(),
            "--p2p-max-tokens",
            "256",
            "--p2p-max-body-bytes",
            "4096",
        ],
        &dir,
        port,
    )
    .await;
    let base = format!("http://127.0.0.1:{port}");
    let c = nexus_tls::http_client();
    let auth = format!("Bearer {token}");

    // /health needs no token (C5) and keeps its shape.
    let h: Value = c
        .get(format!("{base}/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(h["service"], "nexus-proxy");

    // C6: handshake.
    assert_eq!(
        c.get(format!("{base}/nexus/p2p/profile"))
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
    assert_eq!(p["engine_version"], env!("CARGO_PKG_VERSION"));
    assert!(p["features"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f == "stateless"));

    // C5: wrong token.
    let wrong = c
        .get(format!("{base}/api/tags"))
        .header("authorization", "Bearer nope")
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), 401);

    // C1 / C3: data and tool routes do not exist, even with the token.
    for (method, path) in [
        ("GET", "/nexus/memories"),
        ("GET", "/nexus/artifacts"),
        ("GET", "/nexus/graph"),
        ("GET", "/nexus/state/summary"),
        ("GET", "/nexus/config"),
        ("GET", "/nexus/events"),
        ("POST", "/nexus/tools/execute"),
        ("POST", "/nexus/workflows/execute"),
        ("POST", "/nexus/airlock/ingest"),
        ("GET", "/nexus/failures"),
    ] {
        let r = c
            .request(method.parse().unwrap(), format!("{base}{path}"))
            .header("authorization", &auth)
            .header("content-type", "application/json")
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 404, "{method} {path}");
    }

    // C4: the node's Ollama routes.
    let v: Value = c
        .get(format!("{base}/api/version"))
        .header("authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
    for path in ["/api/tags", "/api/ps", "/v1/models"] {
        let r = c
            .get(format!("{base}{path}"))
            .header("authorization", &auth)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "{path}");
    }
    let chat = c
        .post(format!("{base}/api/chat"))
        .header("authorization", &auth)
        .json(
            &json!({ "model": "m", "stream": false, "session_id": "someone-else",
                       "messages": [{ "role": "user", "content": "hello" }] }),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(chat.status(), 200);
    let pull = c
        .post(format!("{base}/api/pull"))
        .header("authorization", &auth)
        .json(&json!({ "model": "llama3.2" }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        pull.status(),
        501,
        "mock mode answers 501 with a clear code"
    );
    assert_eq!(
        pull.json::<Value>().await.unwrap()["code"],
        "pull_unavailable"
    );
    let insecure = c
        .post(format!("{base}/api/pull"))
        .header("authorization", &auth)
        .json(&json!({ "model": "x", "insecure": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(insecure.status(), 400);

    // C8: limits.
    let big = c
        .post(format!("{base}/api/chat"))
        .header("authorization", &auth)
        .header("content-type", "application/json")
        .body(format!(
            "{{\"model\":\"m\",\"pad\":\"{}\"}}",
            "x".repeat(5000)
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(big.status(), 413);
    let many = c.post(format!("{base}/api/chat")).header("authorization", &auth)
        .json(&json!({ "model": "m", "max_tokens": 257, "messages": [{ "role": "user", "content": "hi" }] })).send().await.unwrap();
    assert_eq!(many.status(), 400);
    stop(proxy);

    // C1: the caller's session id was replaced; the one it chose has nothing stored (checked with the profile off).
    let port2 = free_port();
    let plain = start(&[], &dir, port2).await;
    let mem: Value = c
        .get(format!(
            "http://127.0.0.1:{port2}/nexus/graph?session_id=someone-else"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        mem["nodes"]
            .as_array()
            .expect("graph has a nodes list")
            .is_empty(),
        "{mem}"
    );
    // With the profile off, the profile routes are absent and the old behaviour is unchanged.
    assert_eq!(
        c.get(format!("http://127.0.0.1:{port2}/nexus/p2p/profile"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    assert_eq!(
        c.get(format!("http://127.0.0.1:{port2}/nexus/config"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    stop(plain);

    // NIST SC-7: a non-loopback bind is refused without the profile; the profile without a token file does not start.
    let out = Command::new(env!("CARGO_BIN_EXE_nexus-proxy"))
        .args([
            "--host",
            "0.0.0.0",
            "--port",
            &free_port().to_string(),
            "--mock-ollama",
        ])
        .env("NEXUS_DB_PATH", dir.join("state.db"))
        .env_remove("NEXUS_PROFILE")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("loopback"));
    let out = Command::new(env!("CARGO_BIN_EXE_nexus-proxy"))
        .args([
            "--profile",
            "p2p-ai",
            "--port",
            &free_port().to_string(),
            "--mock-ollama",
        ])
        .env("NEXUS_DB_PATH", dir.join("state.db"))
        .env_remove("NEXUS_P2P_TOKEN_FILE")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains(&token),
        "the token never reaches the output"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
