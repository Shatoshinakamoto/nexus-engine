//! File: crates/nexus-router9/tests/nti99_gemini.rs
//!
//! Purpose: `NTI-99` end-to-end checks of the Gemini API surface over real HTTP: the router (bound to loopback) in
//! front of a scripted OpenAI upstream that answers with one `write_file` tool call and, after the tool result, the
//! text "done" (the same idea as scripts/research/nti28_toolbot.py). Covers the streaming tool round trip in the
//! shape Gemini CLI 0.73.0 sends, a non-streaming answer, `:countTokens`, the router key in `x-goog-api-key`, the
//! refusal of `?key=`, bad paths and bodies, and an upstream failure.
//! The SSE frames are read the way the `@google/genai` SDK reads them (each frame must start with `data: ` and end
//! with a blank line), so a frame the SDK would stall on fails here.
//! Inputs: none from outside; everything listens on 127.0.0.1 with OS-chosen ports.
//! Security: loopback only; the test key is a fixed dummy value built at run time (no secret in the source); tests
//! that set NEXUS_ROUTER9_KEY are serialised with every other test in this file by one lock (the variable is
//! process-wide).
//!
//! Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).
//!
//! Dependencies: tokio, axum, reqwest (through nexus-tls), serde_json (workspace dependencies of the crate).

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use nexus_router9::{build_router, AppState, Config};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

/// One lock for every test here: NEXUS_ROUTER9_KEY is process-wide.
static ENV: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The last request body the scripted upstream received.
#[derive(Default)]
struct Seen {
    last: Mutex<Value>,
}

/// Scripted OpenAI upstream: a `write_file` call when that tool is offered and no tool result is present yet, else
/// "done". Streams when asked to, like an OpenAI-compatible server.
async fn upstream(State(seen): State<Arc<Seen>>, Json(req): Json<Value>) -> Response {
    *seen.last.lock().unwrap() = req.clone();
    let msgs = req["messages"].as_array().cloned().unwrap_or_default();
    let has_result = msgs.iter().any(|m| m["role"] == "tool");
    let offers = req["tools"]
        .as_array()
        .is_some_and(|t| t.iter().any(|t| t["function"]["name"] == "write_file"));
    let stream = req["stream"].as_bool().unwrap_or(false);
    if offers && !has_result {
        let args =
            json!({"file_path":"hello.py","content":"print('hello from nexus')\n"}).to_string();
        if !stream {
            return Json(
                json!({"choices":[{"index":0,"finish_reason":"tool_calls","message":{"role":"assistant","content":null,
                "tool_calls":[{"id":"call_up","type":"function","function":{"name":"write_file","arguments":args}}]}}],
                "usage":{"prompt_tokens":9,"completion_tokens":4}}),
            )
            .into_response();
        }
        let (a, b) = args.split_at(10);
        let frames = [
            json!({"choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"call_up","type":"function","function":{"name":"write_file","arguments":a}}]}}]}),
            json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":b}}]}}]}),
            json!({"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":9,"completion_tokens":4}}),
        ];
        let body: String = frames
            .iter()
            .map(|f| format!("data: {f}\n\n"))
            .collect::<String>()
            + "data: [DONE]\n\n";
        return (
            [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
            body,
        )
            .into_response();
    }
    if !stream {
        return Json(
            json!({"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"done"}}],
            "usage":{"prompt_tokens":5,"completion_tokens":1}}),
        )
        .into_response();
    }
    let body = format!(
        "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
        json!({"choices":[{"index":0,"delta":{"role":"assistant","content":"done"}}]}),
        json!({"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]})
    );
    (
        [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
        body,
    )
        .into_response()
}

/// Starts the scripted upstream and the router; returns (router base URL, what the upstream saw).
/// `up_enabled = false` points the provider at a closed port (an upstream failure).
async fn start(up_ok: bool) -> (String, Arc<Seen>) {
    let seen = Arc::new(Seen::default());
    let up = Router::new()
        .route("/v1/chat/completions", post(upstream))
        .with_state(seen.clone());
    let ul = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ua = ul.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(ul, up).await.unwrap() });
    let base = if up_ok {
        format!("http://{ua}/v1")
    } else {
        // A port nothing listens on: bind, read the port, close.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let p = l.local_addr().unwrap().port();
        drop(l);
        format!("http://127.0.0.1:{p}/v1")
    };
    let cfg = json!({"providers":[{"id":"up","format":"openai","base_url":base}]});
    let cfg = Config::from_json(&cfg.to_string()).expect("config");
    let app = build_router(AppState::new(cfg, None));
    let rl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ra = rl.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(rl, app).await.unwrap() });
    (format!("http://{ra}"), seen)
}

/// A request in the shape Gemini CLI 0.73.0 sends (fields as captured on loopback 2026-12-13, texts shortened).
fn cli_request(history: Vec<Value>) -> Value {
    let mut contents = vec![
        json!({"role":"user","parts":[{"text":"<session_context>\nWorkspace Directories: /w\n</session_context>"},{"text":"create hello.py"}]}),
    ];
    contents.extend(history);
    json!({
        "contents": contents,
        "systemInstruction": {"role":"user","parts":[{"text":"You are an interactive CLI agent."}]},
        "tools": [{"functionDeclarations":[
            {"name":"read_file","description":"Reads a file","parametersJsonSchema":{"type":"object","properties":{"file_path":{"type":"string"}},"required":["file_path"]}},
            {"name":"write_file","description":"Writes a file","parametersJsonSchema":{"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"}},"required":["file_path","content"]}},
            {"name":"google_web_search","description":"Search","parametersJsonSchema":{"type":"object","properties":{"query":{"type":"string"}}}}]}],
        "generationConfig": {"temperature":1,"topP":0.95,"topK":64,"thinkingConfig":{"includeThoughts":true,"thinkingBudget":8192}}
    })
}

/// Reads an SSE body the way the `@google/genai` SDK does: repeatedly match `^\s*data: (.*)(\n\n|\r\r|\r\n\r\n)` at
/// the start of the buffer. Anything left over (a frame the SDK would never match) is returned as the remainder.
fn sdk_frames(body: &str) -> (Vec<Value>, String) {
    let mut out = Vec::new();
    let mut buf = body;
    loop {
        let t = buf.trim_start();
        let Some(rest) = t.strip_prefix("data: ") else {
            break;
        };
        let Some(end) = rest.find("\n\n") else { break };
        out.push(serde_json::from_str(&rest[..end]).expect("frame is one JSON object"));
        buf = &rest[end + 2..];
    }
    (out, buf.to_string())
}

async fn send(url: &str, body: &Value, key: Option<&str>) -> (u16, String) {
    let mut r = nexus_tls::http_client().post(url).json(body);
    if let Some(k) = key {
        r = r.header("x-goog-api-key", k);
    }
    let r = r.send().await.unwrap();
    (r.status().as_u16(), r.text().await.unwrap())
}

#[tokio::test]
async fn streaming_tool_round_trip_like_gemini_cli() {
    let _g = ENV.lock().await;
    let (base, seen) = start(true).await;
    let url = format!("{base}/v1beta/models/up/m:streamGenerateContent?alt=sse");
    // Turn 1: the model asks for write_file.
    let (code, body) = send(&url, &cli_request(vec![]), Some("dummy-local")).await;
    assert_eq!(code, 200, "{body}");
    let (frames, rest) = sdk_frames(&body);
    assert!(rest.trim().is_empty(), "the SDK would stall on: {rest:?}");
    let last = frames.last().expect("a frame");
    assert_eq!(last["candidates"][0]["finishReason"], "STOP");
    let call = &last["candidates"][0]["content"]["parts"][0]["functionCall"];
    assert_eq!(call["name"], "write_file");
    assert_eq!(call["args"]["file_path"], "hello.py");
    assert_eq!(call["args"]["content"], "print('hello from nexus')\n");
    assert_eq!(last["usageMetadata"]["promptTokenCount"], 9);
    // What the upstream got: the system text first, the CLI's tools as OpenAI tools, no hosted tools.
    let up = seen.last.lock().unwrap().clone();
    assert_eq!(
        up["messages"][0],
        json!({"role":"system","content":"You are an interactive CLI agent."})
    );
    assert_eq!(up["model"], "m");
    assert_eq!(up["tools"].as_array().unwrap().len(), 3);
    // Turn 2: the CLI sends the call back with its own id (it prefixes ids) and the tool output.
    let id = call["id"]
        .as_str()
        .map(|i| format!("write_file__{i}"))
        .unwrap_or_default();
    let history = vec![
        json!({"role":"model","parts":[{"functionCall":{"id":id,"name":"write_file","args":call["args"].clone()},"thoughtSignature":"skip_thought_signature_validator"}]}),
        json!({"role":"user","parts":[{"functionResponse":{"id":id,"name":"write_file","response":{"output":"Successfully created and wrote to new file: /w/hello.py."}}}]}),
    ];
    let (code, body) = send(&url, &cli_request(history), Some("dummy-local")).await;
    assert_eq!(code, 200, "{body}");
    let (frames, rest) = sdk_frames(&body);
    assert!(rest.trim().is_empty());
    let text: String = frames
        .iter()
        .flat_map(|f| {
            f["candidates"][0]["content"]["parts"]
                .as_array()
                .cloned()
                .unwrap_or_default()
        })
        .filter_map(|p| p["text"].as_str().map(str::to_string))
        .collect();
    assert_eq!(text, "done");
    let up = seen.last.lock().unwrap().clone();
    let msgs = up["messages"].as_array().unwrap();
    assert_eq!(msgs[2]["tool_calls"][0]["id"], id);
    assert_eq!(msgs[3]["role"], "tool");
    assert_eq!(msgs[3]["tool_call_id"], id);
}

#[tokio::test]
async fn non_streaming_answer_and_token_count() {
    let _g = ENV.lock().await;
    let (base, _) = start(true).await;
    let req = json!({"contents":[{"role":"user","parts":[{"text":"Reply with the single word: ready"}]}]});
    let (code, body) = send(
        &format!("{base}/v1beta/models/up/m:generateContent"),
        &req,
        None,
    )
    .await;
    assert_eq!(code, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["candidates"][0]["content"]["parts"][0]["text"], "done");
    assert_eq!(v["candidates"][0]["finishReason"], "STOP");
    let (code, body) = send(
        &format!("{base}/v1beta/models/up/m:countTokens"),
        &req,
        None,
    )
    .await;
    assert_eq!(code, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert!(v["totalTokens"].as_u64().unwrap() > 0);
}

#[tokio::test]
async fn router_key_goes_in_the_goog_header_never_the_url() {
    let _g = ENV.lock().await;
    let (base, _) = start(true).await;
    let key: String = ["nti99", "test", "key"].join("-"); // dummy, built at run time
    std::env::set_var("NEXUS_ROUTER9_KEY", &key);
    let req = json!({"contents":[{"role":"user","parts":[{"text":"hi"}]}]});
    let url = format!("{base}/v1beta/models/up/m:generateContent");
    let missing = send(&url, &req, None).await;
    let wrong = send(&url, &req, Some("nope")).await;
    let in_url = send(&format!("{url}?key={key}"), &req, None).await;
    let right = send(&url, &req, Some(&key)).await;
    std::env::remove_var("NEXUS_ROUTER9_KEY");
    for (code, body) in [&missing, &wrong, &in_url] {
        assert_eq!(*code, 401, "{body}");
        let v: Value = serde_json::from_str(body).unwrap();
        assert_eq!(v["error"]["status"], "UNAUTHENTICATED");
        assert!(!body.contains(&key), "the key is never echoed");
    }
    assert_eq!(right.0, 200, "{}", right.1);
}

#[tokio::test]
async fn bad_paths_and_bodies_get_gemini_errors() {
    let _g = ENV.lock().await;
    let (base, _) = start(true).await;
    let req = json!({"contents":[{"role":"user","parts":[{"text":"hi"}]}]});
    for (path, want) in [
        ("up/m:deleteModel", 404),
        ("up/m", 404),
        ("up m:generateContent", 404),
    ] {
        let (code, body) = send(&format!("{base}/v1beta/models/{path}"), &req, None).await;
        assert_eq!(code, want, "{path}: {body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["error"]["code"], want);
    }
    let url = format!("{base}/v1beta/models/up/m:generateContent");
    for bad in [json!([1, 2]), json!({"contents":"x"}), json!({})] {
        let (code, body) = send(&url, &bad, None).await;
        assert_eq!(code, 400, "{body}");
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap()["error"]["status"],
            "INVALID_ARGUMENT"
        );
    }
}

#[tokio::test]
async fn upstream_failure_fails_closed() {
    let _g = ENV.lock().await;
    let (base, _) = start(false).await;
    let req = json!({"contents":[{"role":"user","parts":[{"text":"hi"}]}]});
    let (code, body) = send(
        &format!("{base}/v1beta/models/up/m:generateContent"),
        &req,
        None,
    )
    .await;
    assert_eq!(code, 503, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["error"]["status"],
        "UNAVAILABLE"
    );
    // Streaming: headers already went out, so the error arrives as a bare error object the SDK turns into an
    // ApiError; no frame claims success.
    let (code, body) = send(
        &format!("{base}/v1beta/models/up/m:streamGenerateContent?alt=sse"),
        &req,
        None,
    )
    .await;
    assert_eq!(code, 200);
    let (frames, rest) = sdk_frames(&body);
    assert!(frames
        .iter()
        .all(|f| f["candidates"][0]["finishReason"].is_null()));
    let v: Value = serde_json::from_str(rest.trim()).expect("error object");
    assert_eq!(v["error"]["code"], 503);
}
