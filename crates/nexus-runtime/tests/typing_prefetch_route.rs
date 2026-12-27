// =============================================================================
// File: crates/nexus-runtime/tests/typing_prefetch_route.rs
// Purpose: CAP-422 through the running server: with NEXUS_TYPING_ROOT set, a draft sent to
//          /v1/nexus/typing gets the mentioned file and the prompt ready, and the send reuses
//          that work; hidden files and paths outside the folder are never read.
// Inputs/Outputs: a synthetic model in a scratch dir under CARGO_TARGET_TMPDIR; loopback only.
// Security controls exercised: off by default; CWE-22, CWE-552 refusals by their effect on the
//          prompt size. The switch is process-wide, so this file holds exactly one test.
// Dependencies: nexus_runtime, nexus_ollama fixtures, reqwest and tokio (existing dev-deps).
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::{build_router, RuntimeAppState};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Arc;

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
    let app = build_router(Arc::new(RuntimeAppState::new(&models, Some(2048))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

async fn post(base: &str, path: &str, text: &str) -> (u16, Value) {
    let body = json!({"model": "tiny", "stream": false, "options": {"num_predict": 1},
        "messages": [{"role": "user", "content": text}]});
    let r = nexus_tls::http_client()
        .post(format!("{base}{path}"))
        .json(&body)
        .send()
        .await
        .unwrap();
    (r.status().as_u16(), r.json().await.unwrap())
}

async fn prompt_tokens(base: &str, text: &str) -> u64 {
    let (status, v) = post(base, "/api/chat", text).await;
    assert_eq!(status, 200, "{v}");
    v["prompt_eval_count"].as_u64().unwrap()
}

async fn reused_tokens(base: &str) -> u64 {
    let v: Value = nexus_tls::http_client()
        .get(format!("{base}/api/ps"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let stats = &v["models"][0]["nexus_serving"]["prefix_cache"];
    stats["reused_tokens"]
        .as_u64()
        .unwrap_or_else(|| panic!("no reuse counter: {v}"))
}

/// CAP-422: what is typed is read and prefilled before Enter.
#[test]
fn cap422_typing_gets_the_file_and_the_prompt_ready() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("typing-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let root = dir.join("project");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(
        root.join("notes.txt"),
        "the blue door opens at nine. ".repeat(6),
    )
    .unwrap();
    std::fs::write(
        root.join(".env"),
        "TOKEN=abcdefghijklmnopqrstuvwxyz0123456789",
    )
    .unwrap();
    std::fs::write(dir.join("outside.txt"), "outside ".repeat(20)).unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let base = serve(&dir).await;
        std::env::remove_var("NEXUS_TYPING_ROOT");
        let draft = "when? @notes.txt";
        let (status, v) = post(&base, "/v1/nexus/typing", draft).await;
        assert_eq!(status, 400, "{v}");
        let off = prompt_tokens(&base, draft).await;

        std::env::set_var("NEXUS_TYPING_ROOT", &root);
        let (status, v) = post(&base, "/v1/nexus/typing", draft).await;
        assert_eq!(status, 200, "{v}");
        assert_eq!(v["ready"], true);
        let before = reused_tokens(&base).await;
        let hits = v["file_cache"]["hits"].as_u64().unwrap();
        assert!(hits > 0, "the file came from the cell cache: {v}");
        // Enter: the same text is sent. The file is in the prompt and the prefill is reused.
        let on = prompt_tokens(&base, draft).await;
        assert!(on > off + 100, "on {on}, off {off}");
        let reused = reused_tokens(&base).await - before;
        assert!(reused * 2 > on, "reused {reused} of {on} prompt tokens");
        // Hidden files and paths outside the folder add nothing.
        for text in ["see @.env", "see @../outside.txt"] {
            std::env::remove_var("NEXUS_TYPING_ROOT");
            let plain = prompt_tokens(&base, text).await;
            std::env::set_var("NEXUS_TYPING_ROOT", &root);
            assert_eq!(prompt_tokens(&base, text).await, plain, "{text}");
        }
    });
    let _ = std::fs::remove_dir_all(&dir);
}
