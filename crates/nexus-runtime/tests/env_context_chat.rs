// =============================================================================
// File: crates/nexus-runtime/tests/env_context_chat.rs
// Purpose: CAP-434 through the running server: with NEXUS_ENV_CONTEXT=1 both chat routes add the
//          environment line to the prompt; without it, or with `nexus_auto_context: false`, the
//          prompt is unchanged.
// Inputs/Outputs: a synthetic model in a scratch dir under CARGO_TARGET_TMPDIR; loopback only.
// Security controls exercised: the switch is off by default; the added text holds no path
//          (CWE-200). The switch is process-wide, so this file holds exactly one test.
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

/// Prompt tokens the server counted for one chat request on `path`.
async fn prompt_tokens(base: &str, path: &str, auto: Option<bool>) -> u64 {
    let mut body = json!({"model": "tiny", "stream": false, "max_tokens": 1,
        "options": {"num_predict": 1},
        "messages": [{"role": "user", "content": "hi"}]});
    if let Some(a) = auto {
        body["nexus_auto_context"] = json!(a);
    }
    let r = nexus_tls::http_client()
        .post(format!("{base}{path}"))
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = r.status();
    let v: Value = r.json().await.unwrap();
    assert_eq!(status, 200, "{path}: {v}");
    v["prompt_eval_count"]
        .as_u64()
        .or_else(|| v["usage"]["prompt_tokens"].as_u64())
        .unwrap_or_else(|| panic!("{path}: no prompt count in {v}"))
}

/// CAP-434: the chat routes bind time zone, locale and environment when the switch is on.
#[test]
fn cap434_environment_line_reaches_the_chat_prompt() {
    let dir =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("env-ctx-{}", std::process::id()));
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let base = serve(&dir).await;
        for path in ["/v1/chat/completions", "/api/chat"] {
            std::env::remove_var("NEXUS_ENV_CONTEXT");
            let off = prompt_tokens(&base, path, None).await;
            std::env::set_var("NEXUS_ENV_CONTEXT", "1");
            let on = prompt_tokens(&base, path, None).await;
            let refused = prompt_tokens(&base, path, Some(false)).await;
            // The line is over 100 characters; the request itself is two.
            assert!(on > off + 20, "{path}: on {on}, off {off}");
            assert_eq!(refused, off, "{path}");
        }
    });
    let line = nexus_runtime::env_register::context_block().expect("switch is on");
    assert!(
        line.contains("<env> os=") && line.contains(" at="),
        "{line}"
    );
    let cwd = std::env::current_dir().unwrap();
    assert!(!line.contains(&*cwd.to_string_lossy()), "{line}");
    let _ = std::fs::remove_dir_all(&dir);
}
