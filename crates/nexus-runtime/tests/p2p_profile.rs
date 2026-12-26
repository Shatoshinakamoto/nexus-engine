// =============================================================================
// File: crates/nexus-runtime/tests/p2p_profile.rs
// Purpose: Conformance cases of the P2P-AI profile (backend idea 13, C1-C8) on the real nexus-runtime binary:
//          handshake, token on every route but /health, deny-by-default routes (state, tuner and conversion
//          routes answer 404), the node's routes, pull answered 501 with a clear code, body limit, bind rule.
// Inputs: the built binary, a free loopback port, a temporary models folder and a random token file.
// Security: negative cases for CWE-306, CWE-400 and NIST SC-7.
// Systems: all tests run on Linux, macOS and Windows. Only the way the runtime is stopped differs (`stop`): SIGTERM on
//          Unix, ending the process on Windows, which has no SIGTERM. So the exit code of an orderly stop is checked on
//          Unix only; no test checks it on Windows (`POST /v1/nexus/shutdown` is the orderly stop there, and the
//          profile does not offer that route).
// Dependencies: nexus-tls (HTTP client), getrandom (the test's token), nexus-ollama (a tiny model).
// =============================================================================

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

/// Starts `serve`, with its messages in `dir`/runtime.log, and waits for /health; the test ends it with [`stop`].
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
        .stderr(std::fs::File::create(dir.join("runtime.log")).unwrap())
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
    let dir = std::env::temp_dir().join(format!("nexus-runtime-p2p-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("models")).unwrap();
    // The random source of the operating system, on every platform (CWE-338).
    let mut b = [0u8; 24];
    getrandom::getrandom(&mut b).unwrap();
    let token = hex::encode(b);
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
    let code = stop(&mut rt);
    if cfg!(unix) {
        assert_eq!(code, Some(0), "an orderly stop, not death by signal");
    }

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
    stop(&mut plain);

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
        .arg(dir.join("never-made"))
        .env_remove("NEXUS_PROFILE")
        .output()
        .unwrap();
    assert!(!out.status.success());
    // The refusal comes first: no message says that the runtime listens, and no folder is made.
    let messages = String::from_utf8_lossy(&out.stderr);
    assert!(!messages.contains("listening on"), "{messages}");
    assert!(messages.contains("binds only to loopback"), "{messages}");
    assert!(!dir.join("never-made").exists());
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

/// Stops a runtime started by [`start`], reaps it and returns its exit code.
/// Unix: SIGTERM, the orderly stop. Windows: the process is ended, because there is no SIGTERM.
fn stop(child: &mut Child) -> Option<i32> {
    #[cfg(unix)]
    let _ = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status();
    #[cfg(not(unix))]
    let _ = child.kill();
    child.wait().unwrap().code()
}

/// Remote callers get nothing from the category databases and NXDB stores of this computer, and the reply limit holds
/// on every generating route (CWE-200, CWE-770, NIST AC-3).
#[tokio::test]
async fn p2p_callers_get_no_database_text_and_no_long_replies() {
    let dir = std::env::temp_dir().join(format!("nexus-runtime-p2p-own-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let models = dir.join("models");
    std::fs::create_dir_all(&models).unwrap();
    nexus_ollama::build_synthetic_transformer_gguf(&dir.join("src.gguf")).unwrap();
    nexus_ollama::compile_gguf(
        &dir.join("src.gguf"),
        &models.join("tiny.nexus"),
        &nexus_ollama::CompileOptions {
            policy: nexus_ollama::QuantPolicy::Q8_0,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    let token = "d".repeat(48);
    let token_file = dir.join("token");
    std::fs::write(&token_file, &token).unwrap();
    let c = nexus_tls::http_client();
    let post = |port: u16, path: &'static str, body: Value| {
        let r = c
            .post(format!("http://127.0.0.1:{port}{path}"))
            .bearer_auth(&token)
            .json(&body);
        async move {
            let r = r.send().await.unwrap();
            let status = r.status().as_u16();
            (status, r.json::<Value>().await.unwrap_or(Value::Null))
        }
    };
    let chat = |extra: Value| {
        let mut b = serde_json::json!({"model": "tiny", "stream": false, "options": {"num_predict": 1},
            "messages": [{"role": "user", "content": "when is the rocket orbit timing"}]});
        b.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        b
    };
    let v1 = |extra: Value| {
        let mut b = chat(extra);
        b["max_tokens"] = 1.into();
        b.as_object_mut().unwrap().remove("options");
        b
    };
    let none = || serde_json::json!({});

    // The owner's own runtime: a private database bound to the model, used automatically.
    let port = free_port();
    let mut own = start(&[], &dir, port).await;
    let op = "/v1/nexus/catdb/op";
    let plain = post(port, "/api/chat", chat(none())).await.1["prompt_eval_count"].clone();
    for (path, body) in [
        (
            "/v1/nexus/catdb/config",
            serde_json::json!({"enabled": true, "auto_bound": true}),
        ),
        (
            op,
            serde_json::json!({"op": "create", "db": "private", "model": "tiny"}),
        ),
        (
            op,
            serde_json::json!({"op": "teach", "db": "private", "category": "science/space", "source": "diary",
                "text": "The rocket orbit timing is a secret of the owner of this computer."}),
        ),
    ] {
        let (status, v) = post(port, path, body).await;
        assert_eq!(status, 200, "{v}");
    }
    let with = post(port, "/api/chat", chat(none())).await.1["prompt_eval_count"].clone();
    assert!(with.as_u64() > plain.as_u64(), "{plain} -> {with}");
    // A program can ask for a chat without the automatic text.
    for (path, body, count) in [
        ("/api/chat", chat(none()), "/prompt_eval_count"),
        ("/v1/chat/completions", v1(none()), "/usage/prompt_tokens"),
    ] {
        let mut body = body;
        assert_eq!(
            post(port, path, body.clone()).await.1.pointer(count),
            Some(&with)
        );
        body["nexus_auto_context"] = false.into();
        assert_eq!(post(port, path, body).await.1.pointer(count), Some(&plain));
    }
    // A damaged database is not the end of the chat, and the person can see it in the runtime's messages.
    let folder = models.join(".nexus-catdb");
    std::fs::write(folder.join("broken.catdb"), [7u8; 4096]).unwrap();
    let v = post(port, "/api/chat", chat(none())).await.1;
    assert_eq!(v["prompt_eval_count"], with);
    let settings = std::fs::read(folder.join("catdb.json")).unwrap();
    std::fs::write(folder.join("catdb.json"), b"{broken").unwrap();
    let v = post(port, "/api/chat", chat(none())).await.1;
    assert_eq!(v["prompt_eval_count"], plain);
    std::fs::write(folder.join("catdb.json"), settings).unwrap();
    let log = std::fs::read_to_string(dir.join("runtime.log")).unwrap();
    for line in [
        "catdb context: database broken cannot be read (",
        "catdb context: automatic database skipped (",
    ] {
        assert!(log.contains(line), "{log}");
    }
    stop(&mut own);

    // The same folder behind the profile.
    let port = free_port();
    let mut shared = start(
        &[
            "--profile",
            "p2p-ai",
            "--p2p-token-file",
            token_file.to_str().unwrap(),
            "--p2p-max-tokens",
            "64",
        ],
        &dir,
        port,
    )
    .await;
    for (path, body, count) in [
        ("/api/chat", chat(none()), "/prompt_eval_count"),
        ("/v1/chat/completions", v1(none()), "/usage/prompt_tokens"),
    ] {
        for wish in [Value::Null, true.into()] {
            let mut body = body.clone();
            body["nexus_auto_context"] = wish;
            let (status, v) = post(port, path, body).await;
            assert_eq!(status, 200, "{path}: {v}");
            assert_eq!(v.pointer(count), Some(&plain), "{path}");
        }
        for field in ["nexus_catdb", "nexus_nxdb"] {
            let mut body = body.clone();
            body[field] = "private".into();
            let (status, v) = post(port, path, body).await;
            assert_eq!(status, 400, "{path} {field}: {v}");
            // The same answer whether the database exists or not.
            assert!(v.to_string().contains("p2p-ai profile"), "{v}");
        }
    }
    for (path, body) in [
        (
            "/api/chat",
            chat(serde_json::json!({"options": {"num_predict": 65}})),
        ),
        (
            "/api/generate",
            serde_json::json!({"model": "tiny", "prompt": "a", "stream": false, "options": {"num_predict": 65}}),
        ),
        (
            "/v1/chat/completions",
            v1(serde_json::json!({"max_completion_tokens": 65})),
        ),
        (
            "/v1/completions",
            serde_json::json!({"model": "tiny", "prompt": "a", "max_tokens": 65}),
        ),
    ] {
        let (status, v) = post(port, path, body).await;
        assert_eq!(status, 400, "{path}: {v}");
        assert!(v.to_string().contains("this node's limit"), "{path}: {v}");
    }
    stop(&mut shared);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `--p2p-media` opens the video route and nothing else does: without the flag it is absent, with it the runtime's own
/// checks answer (no video model here, so the answer is a refusal of the request, not "no such route"), and the token
/// is required either way (CWE-306, CWE-862, NIST AC-3 deny by default).
#[tokio::test]
async fn the_video_route_is_served_only_with_p2p_media() {
    let dir = std::env::temp_dir().join(format!("nexus-runtime-p2p-video-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("models")).unwrap();
    // The random source of the operating system, on every platform (CWE-338).
    let mut b = [0u8; 24];
    getrandom::getrandom(&mut b).unwrap();
    let token = hex::encode(b);
    let token_file = dir.join("token");
    std::fs::write(&token_file, &token).unwrap();
    let c = nexus_tls::http_client();
    for media in [false, true] {
        let port = free_port();
        let mut args = vec![
            "--profile",
            "p2p-ai",
            "--p2p-token-file",
            token_file.to_str().unwrap(),
        ];
        if media {
            args.push("--p2p-media");
        }
        let mut rt = start(&args, &dir, port).await;
        let url = format!("http://127.0.0.1:{port}/v1/nexus/video/generate");
        let body = r#"{"task":"text-to-video","prompt":"a kite over a beach"}"#;
        let ask = |auth: bool| {
            let r = c
                .post(&url)
                .header("content-type", "application/json")
                .body(body);
            if auth {
                r.header("authorization", format!("Bearer {token}"))
            } else {
                r
            }
            .send()
        };
        // An unlisted route is "not found" before the token is looked at; a listed one asks for the token.
        let without = if media { 401 } else { 404 };
        assert_eq!(ask(false).await.unwrap().status(), without, "media={media}");
        let status = ask(true).await.unwrap().status().as_u16();
        if media {
            assert_eq!(
                status, 400,
                "served: the runtime refuses for want of a model"
            );
        } else {
            assert_eq!(status, 404, "not served without --p2p-media");
        }
        stop(&mut rt);
    }
}
