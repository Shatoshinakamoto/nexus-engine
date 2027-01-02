// =============================================================================
// File: crates/nexus-runtime/tests/ollama_tools_stream_http.rs
// Purpose: NBS-57 (2026-12-22): `POST /api/chat` with tools and `"stream": true` is answered instead of refused.
//          P2P-AI nodes always stream, so every agent step on a node with a NEXUS runtime ended as an error. Over real
//          loopback HTTP this proves: the streamed turn comes as one complete frame and a last frame; a tool call is
//          never sent as text or in parts; the streamed and the plain answer say the same; an unknown tool is no call;
//          streaming without tools still sends the text while it is written.
// Inputs/Outputs: a synthetic model compiled into a scratch folder under CARGO_TARGET_TMPDIR (removed on drop); a
//          server on 127.0.0.1 with a port the system picks. No real weights, no network beyond loopback.
// Security controls exercised: calls only for declared tools with arguments that parse (OWASP LLM07, CWE-20); nothing
//          of a turn is sent before it is complete and checked (NIST SI-10).
// Dependencies: nexus_runtime, nexus_ollama fixture builders, reqwest + tokio (existing dev-deps).
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::{build_router, RuntimeAppState};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Scratch folder of the test, deleted on drop.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Starts a server with the synthetic model `tiny` and returns its address.
async fn serve(dir: &Path) -> String {
    let models = dir.join("models");
    std::fs::create_dir_all(&models).unwrap();
    let src = dir.join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let opts = CompileOptions {
        policy: QuantPolicy::Q8_0,
        group_size: 32,
        verify_digest: false,
    };
    compile_gguf(&src, &models.join("tiny.nexus"), &opts).unwrap();
    let app = build_router(Arc::new(RuntimeAppState::new(&models, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

/// Sends `body` to `/api/chat` and returns every JSON line of the answer.
async fn chat(base: &str, body: &Value) -> Vec<Value> {
    let r = nexus_tls::http_client()
        .post(format!("{base}/api/chat"))
        .json(body)
        .send()
        .await
        .unwrap();
    let status = r.status();
    let text = r.text().await.unwrap();
    assert_eq!(status, 200, "{text}");
    text.lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// A request with one declared tool. `format` forces the synthetic model to write exactly one call of `called`.
fn request(called: &str) -> Value {
    json!({
        "model": "tiny",
        "stream": false,
        "messages": [{"role": "user", "content": "hello there"}],
        "options": {"num_predict": 120, "temperature": 0.0},
        "tools": [{"type": "function", "function": {"name": "read_file", "description": "Read a file",
            "parameters": {"type": "object", "properties": {"path": {"type": "string"}}}}}],
        "format": {"type": "object", "additionalProperties": false, "required": ["name", "arguments"], "properties": {
            "name": {"type": "string", "enum": [called]},
            "arguments": {"type": "object", "additionalProperties": false, "required": ["path"],
                "properties": {"path": {"type": "string", "enum": ["a.txt"]}}}}},
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_streamed_chat_with_tools_is_answered_when_the_turn_is_complete() {
    let s = Scratch(
        PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("ollama_tools_stream_{}", std::process::id())),
    );
    let base = serve(&s.0).await;

    // A tool call: one frame with the whole call, then the last frame with the counts.
    let mut body = request("read_file");
    let plain = chat(&base, &body).await.remove(0);
    body["stream"] = json!(true);
    let streamed = chat(&base, &body).await;
    assert_eq!(streamed.len(), 2, "{streamed:?}");
    let calls = json!([{"function": {"name": "read_file", "arguments": {"path": "a.txt"}}}]);
    assert_eq!(streamed[0]["message"]["tool_calls"], calls);
    assert_eq!(streamed[0]["message"], plain["message"]);
    assert_eq!(
        (&streamed[0]["done"], &streamed[1]["done"]),
        (&json!(false), &json!(true))
    );
    assert_eq!(streamed[1]["message"]["content"], "");
    for key in ["done_reason", "prompt_eval_count", "eval_count"] {
        assert_eq!(streamed[1][key], plain[key], "{key}");
    }
    assert_eq!(streamed[1]["done_reason"], "tool_calls");

    // A tool nobody declared is no call: the text comes whole, and the reason is the model's own.
    let mut body = request("delete_all");
    body["stream"] = json!(true);
    let streamed = chat(&base, &body).await;
    assert_eq!(streamed.len(), 2);
    assert!(streamed[0]["message"].get("tool_calls").is_none());
    let text = streamed[0]["message"]["content"].as_str().unwrap();
    assert!(text.contains("delete_all"), "{text}");
    assert_ne!(streamed[1]["done_reason"], "tool_calls");

    // `tool_choice: "none"` and a request without tools send their text while it is written, as before. The text must
    // be longer than what the content gate holds back (160 + 96 bytes) to come in more than one piece.
    for change in [json!({"tool_choice": "none"}), json!({"tools": []})] {
        let mut body = request("read_file");
        body["stream"] = json!(true);
        body["options"]["num_predict"] = json!(400);
        let fields = body.as_object_mut().unwrap();
        fields.remove("format");
        fields.extend(change.as_object().unwrap().clone());
        let frames = chat(&base, &body).await;
        assert!(frames.len() > 2, "{change}: {frames:?}");
    }
}
