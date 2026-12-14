// =============================================================================
// File: crates/nexus-runtime/tests/nti14_lmstudio_api.rs
// Purpose: Proves NTI-14 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md): the opt-in LM Studio-compatible REST
//          layer on the native runtime answers LM Studio's documented requests (lmstudio.ai/docs/developer/rest,
//          read 2026-12-12) with LM Studio's shapes: model list, load/unload, download answers, stateful chat
//          (`response_id` / `previous_response_id`) and the streamed event order `chat.start` ... `chat.end`.
//          Also proves the refusals: off by default, management token on load/unload/download, cross-origin
//          refusal, unknown keys, client-named MCP servers, remote image URLs and unknown response ids.
// Inputs/Outputs: a synthetic model compiled into a scratch directory under CARGO_TARGET_TMPDIR (removed on drop),
//                 a server on 127.0.0.1 with an OS-assigned port. No network beyond loopback, no real weights.
// Security controls exercised: NIST CM-7 (off by default), CWE-306 (management token), CWE-346 (Origin check),
//   CWE-20 (allow-listed keys), CWE-918 (no client-named servers or remote images), CWE-330 (random ids).
// Dependencies: nexus_runtime, nexus_ollama fixture builders, reqwest + tokio (existing dev-dependencies).
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::{build_router, RuntimeAppState};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Test-only management token (not a secret: it guards a loopback server that lives for one test).
const TOKEN: &str = "nti14-test-token";

/// The layer's switch is a process-wide environment variable, so tests that flip it run one at a time.
static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Per-test scratch directory, deleted on drop.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scratch(tag: &str) -> Scratch {
    Scratch(
        PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("nti14_{tag}_{}", std::process::id())),
    )
}

/// Compiles the synthetic dense model to `<dir>/models/tiny.nexus` and returns the models directory.
fn build_model(dir: &Path) -> PathBuf {
    let models = dir.join("models");
    fs::create_dir_all(&models).unwrap();
    let src = dir.join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let opts = CompileOptions {
        policy: QuantPolicy::Q8_0,
        group_size: 32,
        verify_digest: false,
    };
    compile_gguf(&src, &models.join("tiny.nexus"), &opts).unwrap();
    models
}

/// Starts the runtime with a management token and returns its base URL.
async fn serve(dir: &Path) -> String {
    let models = build_model(dir);
    let mut state = RuntimeAppState::new(&models, Some(512));
    state.management_token = Some(TOKEN.to_string());
    let app = build_router(Arc::new(state));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

fn set_switch(on: bool) {
    if on {
        std::env::set_var("NEXUS_LMSTUDIO_API", "1");
    } else {
        std::env::remove_var("NEXUS_LMSTUDIO_API");
    }
}

/// Parses an SSE body into `(event name, data JSON)` pairs.
fn sse_events(body: &str) -> Vec<(String, Value)> {
    let mut out = Vec::new();
    for block in body.split("\n\n") {
        let mut name = None;
        let mut data = String::new();
        for line in block.lines() {
            if let Some(n) = line.strip_prefix("event:") {
                name = Some(n.trim().to_string());
            } else if let Some(d) = line.strip_prefix("data:") {
                data.push_str(d.trim());
            }
        }
        if let (Some(n), Ok(v)) = (name, serde_json::from_str::<Value>(&data)) {
            out.push((n, v));
        }
    }
    out
}

fn is_response_id(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        s.len() == 37 && s.starts_with("resp_") && s[5..].bytes().all(|b| b.is_ascii_hexdigit())
    })
}

/// NIST CM-7: with the switch unset every route of the layer answers 404 `not_enabled`.
#[tokio::test]
async fn the_layer_is_off_unless_switched_on() {
    let _g = ENV_LOCK.lock().await;
    set_switch(false);
    let s = scratch("off");
    let base = serve(&s.0).await;
    let c = nexus_tls::http_client();
    let r = c.get(format!("{base}/api/v1/models")).send().await.unwrap();
    assert_eq!(r.status(), 404);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["error"]["type"], "not_enabled");
    let r = c
        .post(format!("{base}/api/v1/chat"))
        .json(&json!({"model": "tiny", "input": "hi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
    let r = c
        .post(format!("{base}/api/v1/models/load"))
        .bearer_auth(TOKEN)
        .json(&json!({"model": "tiny"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
}

/// Model list, load, unload and the download answers, with the management checks.
#[tokio::test]
async fn models_list_load_unload_and_download_answers() {
    let _g = ENV_LOCK.lock().await;
    set_switch(true);
    let s = scratch("models");
    let base = serve(&s.0).await;
    let c = nexus_tls::http_client();

    let v: Value = c
        .get(format!("{base}/api/v1/models"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tiny = v["models"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["key"] == "tiny")
        .expect("tiny listed")
        .clone();
    assert_eq!(tiny["type"], "llm");
    assert_eq!(tiny["publisher"], "local");
    assert!(tiny["size_bytes"].as_u64().unwrap() > 0);
    assert_eq!(tiny["loaded_instances"].as_array().unwrap().len(), 0);

    // SECURITY (CWE-306): load without the management token is refused.
    let r = c
        .post(format!("{base}/api/v1/models/load"))
        .json(&json!({"model": "tiny"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    // SECURITY (CWE-346): a cross-origin page cannot load models even with a token.
    let r = c
        .post(format!("{base}/api/v1/models/load"))
        .bearer_auth(TOKEN)
        .header("Origin", "https://evil.example")
        .json(&json!({"model": "tiny"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    // SECURITY (CWE-20): unknown keys are refused, not ignored.
    let r = c
        .post(format!("{base}/api/v1/models/load"))
        .bearer_auth(TOKEN)
        .json(&json!({"model": "tiny", "gpu": "all"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    let r = c
        .post(format!("{base}/api/v1/models/load"))
        .bearer_auth(TOKEN)
        .json(&json!({"model": "../../etc/passwd"}))
        .send()
        .await
        .unwrap();
    assert!(
        r.status().is_client_error(),
        "path-like model names are refused: {}",
        r.status()
    );

    let r = c
        .post(format!("{base}/api/v1/models/load"))
        .bearer_auth(TOKEN)
        .json(&json!({"model": "tiny", "context_length": 2048, "flash_attention": true, "echo_load_config": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["type"], "llm");
    assert_eq!(v["instance_id"], "tiny");
    assert_eq!(v["status"], "loaded");
    assert!(v["load_time_seconds"].as_f64().unwrap() >= 0.0);
    assert!(v["load_config"]["context_length"].as_u64().unwrap() > 0);

    let v: Value = c
        .get(format!("{base}/api/v1/models"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tiny = v["models"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["key"] == "tiny")
        .unwrap()
        .clone();
    let inst = tiny["loaded_instances"].as_array().unwrap();
    assert_eq!(inst.len(), 1);
    assert_eq!(inst[0]["id"], "tiny");
    assert!(tiny["max_context_length"].as_u64().unwrap() > 0);

    let r = c
        .post(format!("{base}/api/v1/models/unload"))
        .bearer_auth(TOKEN)
        .json(&json!({"instance_id": "tiny"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.json::<Value>().await.unwrap()["instance_id"], "tiny");
    let r = c
        .post(format!("{base}/api/v1/models/unload"))
        .bearer_auth(TOKEN)
        .json(&json!({"instance_id": "tiny"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404, "a second unload finds nothing");

    // Downloads: a local model is already there; anything else is not supported (offline-first, CWE-918).
    let r = c
        .post(format!("{base}/api/v1/models/download"))
        .bearer_auth(TOKEN)
        .json(&json!({"model": "tiny"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(
        r.json::<Value>().await.unwrap()["status"],
        "already_downloaded"
    );
    let r = c
        .post(format!("{base}/api/v1/models/download"))
        .bearer_auth(TOKEN)
        .json(&json!({"model": "https://huggingface.co/someone/model"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 501);
    assert_eq!(
        r.json::<Value>().await.unwrap()["error"]["type"],
        "not_supported"
    );
    let r = c
        .get(format!("{base}/api/v1/models/download/status/job_123"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
    let r = c
        .get(format!("{base}/api/v1/models/download/status/a%0Ab"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
}

/// Stateful chat (JSON) and the streamed LM Studio events, built on the runtime's own chat path.
#[tokio::test]
async fn chat_is_stateful_and_streams_lm_studio_events() {
    let _g = ENV_LOCK.lock().await;
    set_switch(true);
    let s = scratch("chat");
    let base = serve(&s.0).await;
    let c = nexus_tls::http_client();

    // Chat is inference (no management token), like /v1/chat/completions.
    let r = c
        .post(format!("{base}/api/v1/chat"))
        .json(&json!({"model": "tiny", "input": "hello there", "max_output_tokens": 6, "temperature": 0}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let first: Value = r.json().await.unwrap();
    assert_eq!(first["model_instance_id"], "tiny");
    let out = first["output"].as_array().unwrap();
    assert_eq!(out.last().unwrap()["type"], "message");
    assert!(out.last().unwrap()["content"].is_string());
    let st = &first["stats"];
    let in1 = st["input_tokens"].as_u64().unwrap();
    assert!(in1 > 0);
    let out_tokens = st["total_output_tokens"].as_u64().unwrap();
    assert!(
        (1..=6).contains(&out_tokens),
        "max_output_tokens is applied: {out_tokens}"
    );
    assert!(st["time_to_first_token_seconds"].as_f64().unwrap() >= 0.0);
    assert!(
        st["model_load_time_seconds"].as_f64().is_some(),
        "the first chat loaded the model"
    );
    assert!(
        is_response_id(&first["response_id"]),
        "{}",
        first["response_id"]
    );

    // Continuing the chat sends the earlier turns too, so the prompt grows.
    let r = c
        .post(format!("{base}/api/v1/chat"))
        .json(&json!({"model": "tiny", "input": "And again", "previous_response_id": first["response_id"], "max_output_tokens": 4}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let second: Value = r.json().await.unwrap();
    assert!(
        second["stats"]["input_tokens"].as_u64().unwrap() > in1,
        "history is included"
    );
    assert!(is_response_id(&second["response_id"]));
    assert_ne!(second["response_id"], first["response_id"]);
    assert!(
        second["stats"].get("model_load_time_seconds").is_none(),
        "already loaded"
    );

    // store:false keeps nothing and returns no id.
    let v: Value = c
        .post(format!("{base}/api/v1/chat"))
        .json(&json!({"model": "tiny", "input": "x", "system_prompt": "Be brief.", "store": false, "max_output_tokens": 2}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(v.get("response_id").is_none());

    // Streamed: LM Studio's event order, and chat.end carries the same result shape.
    let r = c
        .post(format!("{base}/api/v1/chat"))
        .json(&json!({"model": "tiny", "input": "hello there", "stream": true, "max_output_tokens": 6, "temperature": 0}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert!(r.headers()["content-type"]
        .to_str()
        .unwrap()
        .starts_with("text/event-stream"));
    let body = r.text().await.unwrap();
    let evs = sse_events(&body);
    let names: Vec<&str> = evs.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names.first(), Some(&"chat.start"), "{names:?}");
    assert_eq!(names.last(), Some(&"chat.end"), "{names:?}");
    for (n, v) in &evs {
        assert_eq!(v["type"], n.as_str(), "data.type matches the event name");
    }
    let pos = |n: &str| {
        names
            .iter()
            .position(|x| *x == n)
            .unwrap_or_else(|| panic!("{n} missing in {names:?}"))
    };
    assert!(pos("prompt_processing.start") < pos("prompt_processing.end"));
    assert!(names.iter().all(|n| *n != "error"), "{names:?}");
    let deltas: String = evs
        .iter()
        .filter(|(n, _)| n == "message.delta")
        .map(|(_, v)| v["content"].as_str().unwrap().to_string())
        .collect();
    let result = &evs.last().unwrap().1["result"];
    let msg = result["output"].as_array().unwrap().last().unwrap()["content"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(deltas, msg, "deltas add up to the final message");
    if !msg.is_empty() {
        assert!(pos("message.start") < pos("message.end"));
    }
    let n = result["stats"]["total_output_tokens"].as_u64().unwrap();
    assert!(
        (1..=6).contains(&n),
        "usage reaches the stream's stats: {n}"
    );
    assert!(result["stats"]["input_tokens"].as_u64().unwrap() > 0);
    assert!(is_response_id(&result["response_id"]));

    // A streamed reply can be continued like a JSON one.
    let r = c
        .post(format!("{base}/api/v1/chat"))
        .json(&json!({"model": "tiny", "input": "more", "previous_response_id": result["response_id"], "max_output_tokens": 2}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
}

/// Refusals at the chat boundary.
#[tokio::test]
async fn chat_refuses_what_it_must_not_do() {
    let _g = ENV_LOCK.lock().await;
    set_switch(true);
    let s = scratch("refuse");
    let base = serve(&s.0).await;
    let c = nexus_tls::http_client();
    let post = |body: Value| {
        let c = c.clone();
        let url = format!("{base}/api/v1/chat");
        async move { c.post(url).json(&body).send().await.unwrap() }
    };
    // SECURITY (CWE-918): no client-named MCP servers or plugins.
    let r = post(json!({"model": "tiny", "input": "hi", "integrations": [{"type": "ephemeral_mcp", "server_label": "x", "server_url": "http://169.254.169.254/"}]})).await;
    assert_eq!(r.status(), 400);
    // SECURITY (CWE-918): images must be inline data URLs.
    let r = post(json!({"model": "tiny", "input": [{"type": "image", "data_url": "http://127.0.0.1:1/a.png"}]})).await;
    assert_eq!(r.status(), 400);
    // SECURITY (CWE-20): unknown keys and out-of-range values.
    assert_eq!(
        post(json!({"model": "tiny", "input": "hi", "tools": []}))
            .await
            .status(),
        400
    );
    assert_eq!(
        post(json!({"model": "tiny", "input": "hi", "temperature": 2}))
            .await
            .status(),
        400
    );
    assert_eq!(
        post(json!({"model": "tiny", "input": "hi", "max_output_tokens": 0}))
            .await
            .status(),
        400
    );
    // Malformed and unknown response ids.
    assert_eq!(
        post(json!({"model": "tiny", "input": "hi", "previous_response_id": "resp_../x"}))
            .await
            .status(),
        400
    );
    let r = post(json!({"model": "tiny", "input": "hi", "previous_response_id": format!("resp_{}", "a".repeat(32))})).await;
    assert_eq!(r.status(), 404);
    // A model that is not there is an error, never a download.
    let r = post(json!({"model": "not-here", "input": "hi"})).await;
    assert!(r.status().is_client_error(), "{}", r.status());
}
