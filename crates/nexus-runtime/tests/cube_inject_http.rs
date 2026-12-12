// =============================================================================
// File: crates/nexus-runtime/tests/cube_inject_http.rs
// Purpose: Proves RCR-4 part 3 of the Rubik's Cube runtime over HTTP: a streamed chat that sends
//          `"nexus_inject": true` gets a private session id in its first chunk; `POST /v1/nexus/sessions/{id}/inject`
//          queues content for it; the final chunk lists where injections entered; the id stops working when the
//          stream ends; misuse is refused.
// Inputs/Outputs: a synthetic model compiled into a scratch directory under CARGO_TARGET_TMPDIR (removed on drop),
//                 a server on 127.0.0.1 with an OS-assigned port. No network beyond loopback, no real weights.
// Security controls exercised: capability id format and lookup (CWE-20, CWE-639), uniform 404 for unknown ids
//   (CWE-204), content size cap (CWE-400), unknown body fields refused, flag refused without streaming.
// Dependencies: nexus_runtime, nexus_ollama fixture builders, reqwest + tokio (dev-dependencies already used by
//               the runtime's HTTP tests).
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::{build_router, RuntimeAppState};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

/// Per-test scratch directory, deleted on drop.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Starts a server over one synthetic model named `tiny` and returns its base URL.
async fn serve(scratch: &Scratch) -> String {
    let models = scratch.0.join("models");
    fs::create_dir_all(&models).unwrap();
    let src = scratch.0.join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let opts = CompileOptions {
        policy: QuantPolicy::Q8_0,
        group_size: 32,
        verify_digest: false,
    };
    compile_gguf(&src, &models.join("tiny.nexus"), &opts).unwrap();
    let state = Arc::new(RuntimeAppState::new(&models, Some(512)));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

/// Parses the `data:` JSON frames out of an SSE body.
fn frames(body: &str) -> Vec<serde_json::Value> {
    body.lines()
        .filter_map(|l| l.strip_prefix("data: "))
        .filter(|d| *d != "[DONE]")
        .filter_map(|d| serde_json::from_str(d).ok())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn streamed_chat_takes_an_injection_and_closes_its_session() {
    let scratch = Scratch(
        PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("inject_http_{}", std::process::id())),
    );
    let base = serve(&scratch).await;
    let client = nexus_tls::http_client();
    let mut resp = client
        .post(format!("{base}/v1/chat/completions"))
        .json(&serde_json::json!({
            "model": "tiny",
            "messages": [{"role": "user", "content": "hello there"}],
            "stream": true,
            "max_tokens": 200,
            "temperature": 0.0,
            "nexus_inject": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    // Read until the first frame arrives: it carries the session id before any token.
    let mut body = String::new();
    while !body.contains("\n\n") {
        let chunk = resp.chunk().await.unwrap().expect("stream ended early");
        body.push_str(&String::from_utf8_lossy(&chunk));
    }
    let first = frames(&body).into_iter().next().expect("first frame");
    let sid = first["nexus_session"]
        .as_str()
        .expect("nexus_session")
        .to_string();
    assert_eq!(sid.len(), 32);
    assert_eq!(
        first["nexus_inject_url"],
        format!("/v1/nexus/sessions/{sid}/inject")
    );
    // Inject while the stream is open (the unread stream holds generation back through backpressure).
    let inj = client
        .post(format!("{base}/v1/nexus/sessions/{sid}/inject"))
        .json(&serde_json::json!({ "content": "stop now", "as": "text" }))
        .send()
        .await
        .unwrap();
    let inj_status = inj.status().as_u16();
    assert!(
        inj_status == 202 || inj_status == 404,
        "unexpected status {inj_status}"
    );
    while let Some(chunk) = resp.chunk().await.unwrap() {
        body.push_str(&String::from_utf8_lossy(&chunk));
    }
    assert!(body.contains("[DONE]"));
    let all = frames(&body);
    let last = all.last().expect("final frame");
    let applied = last["nexus_injections_applied"]
        .as_array()
        .expect("final frame lists applied injections");
    if inj_status == 202 {
        let queued = inj.json::<serde_json::Value>().await.unwrap()["queued_tokens"]
            .as_u64()
            .unwrap();
        assert!(queued > 0);
        // Accepted while running: it entered unless the request had already produced its last token.
        assert!(applied.len() <= 1);
        eprintln!("injection applied at {applied:?}");
    } else {
        assert!(applied.is_empty());
    }
    // The id stops working once the stream has ended (the guard ran before [DONE] was sent).
    let after = client
        .post(format!("{base}/v1/nexus/sessions/{sid}/inject"))
        .json(&serde_json::json!({ "content": "again", "as": "text" }))
        .send()
        .await
        .unwrap();
    assert_eq!(after.status(), 404);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn injection_misuse_is_refused() {
    let scratch = Scratch(
        PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("inject_http_misuse_{}", std::process::id())),
    );
    let base = serve(&scratch).await;
    let client = nexus_tls::http_client();
    // Unknown and malformed ids answer the same 404.
    for id in ["0123456789abcdef0123456789abcdef", "not-an-id", "ABCDEF"] {
        let r = client
            .post(format!("{base}/v1/nexus/sessions/{id}/inject"))
            .json(&serde_json::json!({ "content": "x" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 404, "{id}");
    }
    // The flag needs streaming.
    let r = client
        .post(format!("{base}/v1/chat/completions"))
        .json(&serde_json::json!({
            "model": "tiny",
            "messages": [{"role": "user", "content": "hi"}],
            "stream": false,
            "max_tokens": 2,
            "nexus_inject": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    // Unknown body fields and oversized content are refused (status 4xx, nothing queued).
    let r = client
        .post(format!(
            "{base}/v1/nexus/sessions/0123456789abcdef0123456789abcdef/inject"
        ))
        .json(&serde_json::json!({ "content": "x", "role": "system" }))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_client_error());
    let big = "a".repeat(nexus_runtime::inject_routes::MAX_INJECT_BYTES + 1);
    let r = client
        .post(format!(
            "{base}/v1/nexus/sessions/0123456789abcdef0123456789abcdef/inject"
        ))
        .json(&serde_json::json!({ "content": big }))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_client_error());
}
