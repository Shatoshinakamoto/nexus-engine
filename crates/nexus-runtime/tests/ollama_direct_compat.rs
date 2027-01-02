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
            &serde_json::json!({"model": "tiny", "prompt": "hello", "options": {"num_predict": 3}}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
