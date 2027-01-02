//! tests/ollama_direct_compat.rs -- Ollama compatibility for direct-load models and load/unload requests.
//!
//! Purpose: an Ollama client sees a GGUF in the models folder as installed (`/api/show` answers for it, with
//! architecture, context length and capabilities), and `/api/generate` without a prompt loads the model without
//! generating, while `keep_alive: 0` without a prompt unloads it (Ollama semantics). Reported by the 9router port,
//! which had to work around both.
//! Inputs: a synthetic GGUF written to a per-process temp folder; a loopback-only test server.
//! Security: no network beyond 127.0.0.1, no secrets; responses must not carry absolute paths (CWE-200).

use nexus_runtime::{build_router, RuntimeAppState};
use std::sync::Arc;

#[tokio::test]
async fn direct_models_show_and_load_unload_like_ollama() {
    let dir = std::env::temp_dir().join(format!("nexus-ollama-compat-{}", std::process::id()));
    let models = dir.join("models");
    std::fs::create_dir_all(&models).unwrap();
    nexus_ollama::build_synthetic_transformer_gguf(&models.join("tiny.gguf")).unwrap();

    let app = build_router(Arc::new(RuntimeAppState::new(&models, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let c = nexus_tls::http_client();

    // Listed, and now shown.
    let tags: serde_json::Value = c
        .get(format!("{base}/api/tags"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        tags["models"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["name"] == "tiny"),
        "{tags}"
    );
    let r = c
        .post(format!("{base}/api/show"))
        .json(&serde_json::json!({"model": "tiny"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let show: serde_json::Value = r.json().await.unwrap();
    assert_eq!(show["details"]["family"], "llama", "{show}");
    assert_eq!(show["details"]["format"], "gguf-direct");
    assert!(
        show["model_info"]["llama.context_length"]
            .as_u64()
            .is_some(),
        "{show}"
    );
    assert!(show["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c == "completion"));
    assert!(
        !show.to_string().contains(models.to_str().unwrap()),
        "no absolute path in the answer"
    );
    // A name that is neither a file nor a direct model is still 404.
    let r = c
        .post(format!("{base}/api/show"))
        .json(&serde_json::json!({"model": "nope"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);

    // No prompt: load only, nothing generated.
    let r = c
        .post(format!("{base}/api/generate"))
        .json(&serde_json::json!({"model": "tiny"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let g: serde_json::Value = r.json().await.unwrap();
    assert_eq!(
        (
            g["response"].as_str(),
            g["done"].as_bool(),
            g["done_reason"].as_str()
        ),
        (Some(""), Some(true), Some("load"))
    );
    let ps: serde_json::Value = c
        .get(format!("{base}/api/ps"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        ps.to_string().contains("tiny"),
        "loaded after the load request: {ps}"
    );

    // keep_alive 0 and no prompt: unload.
    let r = c
        .post(format!("{base}/api/generate"))
        .json(&serde_json::json!({"model": "tiny", "prompt": "", "keep_alive": 0}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let g: serde_json::Value = r.json().await.unwrap();
    assert_eq!(g["done_reason"], "unload");
    let ps: serde_json::Value = c
        .get(format!("{base}/api/ps"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!ps.to_string().contains("\"tiny\""), "unloaded: {ps}");

    // A real prompt still generates.
    let r = c
        .post(format!("{base}/api/generate"))
        .json(
            &serde_json::json!({"model": "tiny", "prompt": "hello", "stream": false, "options": {"num_predict": 3}}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);

    // What Ollama programs really send: -1 for "no limit" and "any seed", `stop` as one text, no `stream` field
    // (Ollama streams then), and `content: null` beside tool calls.
    let send = |path: &str, body: serde_json::Value| {
        let r = c.post(format!("{base}{path}")).json(&body);
        async move {
            let r = r.send().await.unwrap();
            let kind = r.headers()["content-type"].to_str().unwrap().to_string();
            (r.status().as_u16(), kind, r.text().await.unwrap())
        }
    };
    for (path, extra) in [
        ("/api/generate", serde_json::json!({"prompt": "hello"})),
        (
            "/api/chat",
            serde_json::json!({"messages": [
                {"role": "user", "content": "hello"},
                {"role": "assistant", "content": null, "tool_calls": [
                    {"function": {"name": "f", "arguments": {}}}]},
                {"role": "tool", "content": "ok"}]}),
        ),
    ] {
        let mut body = serde_json::json!({"model": "tiny",
            "options": {"num_predict": 3, "seed": -1, "stop": "never-in-the-answer"}});
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let (st, kind, text) = send(path, body.clone()).await;
        assert_eq!(st, 200, "{path}: {text}");
        assert!(kind.starts_with("application/x-ndjson"), "{path}: {kind}");
        let last: serde_json::Value = serde_json::from_str(text.lines().last().unwrap()).unwrap();
        assert_eq!(last["done"], true, "{path}: {text}");
        // One object when the client says so, also with "no limit" (the test model stops by itself or at the cap).
        body["stream"] = false.into();
        let (st, _, text) = send(path, body).await;
        assert_eq!(st, 200, "{path}: {text}");
        assert_eq!(text.trim().lines().count(), 1, "{path}");
    }

    // The last chunk of an OpenAI stream carries the token counts (programs that bill or count read them there).
    for (path, extra) in [
        (
            "/v1/chat/completions",
            serde_json::json!({"messages": [{"role": "user", "content": "hello"}]}),
        ),
        ("/v1/completions", serde_json::json!({"prompt": "hello"})),
    ] {
        let mut body = serde_json::json!({"model": "tiny", "stream": true, "max_tokens": 3});
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let (st, _, text) = send(path, body).await;
        assert_eq!(st, 200, "{path}: {text}");
        let usage = text
            .lines()
            .filter_map(|l| l.strip_prefix("data: "))
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .find_map(|v| v.get("usage").filter(|u| !u.is_null()).cloned())
            .unwrap_or_else(|| panic!("{path} has no usage: {text}"));
        let n = |k: &str| usage[k].as_u64().unwrap();
        assert!(n("prompt_tokens") > 0 && n("completion_tokens") > 0);
        assert_eq!(
            n("prompt_tokens") + n("completion_tokens"),
            n("total_tokens")
        );
    }
    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
