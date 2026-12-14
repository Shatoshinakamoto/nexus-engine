// =============================================================================
// File: crates/nexus-runtime/tests/ogec_text_clock_http.rs
// Purpose: Proves the text part of OGEC-3 (docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md): with
//          `"nexus_timestamps": true` every streamed text chunk of `/v1/chat/completions`, `/v1/completions`,
//          `/api/chat` and `/api/generate` carries `nexus_clock` {seq, tokens, t_ms}: `seq` 0..n with no gaps,
//          `tokens` and `t_ms` never going back, and the final chunk's token count equals the generated tokens.
//          Without the flag no chunk carries the field (the OpenAI / Ollama shapes stay unchanged).
// Inputs/Outputs: a synthetic model compiled into a scratch directory under CARGO_TARGET_TMPDIR (removed on drop),
//                 a server on 127.0.0.1 with an OS-assigned port. No network beyond loopback, no real weights.
// Security controls exercised: opt-in only (no new field for clients that did not ask, CWE-20 / compatibility);
//   the stamp holds counts and times only, never text (CWE-532).
// Dependencies: nexus_runtime, nexus_ollama fixture builders, reqwest + tokio (existing dev-dependencies).
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::ogec_output::check_text_stamps;
use nexus_runtime::{build_router, RuntimeAppState};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Per-test scratch directory, deleted on drop.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn serve(dir: &Path) -> String {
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
    let state = Arc::new(RuntimeAppState::new(&models, Some(512)));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

/// Posts `body` to `path` and returns every JSON object of the stream (SSE `data:` lines or NDJSON lines).
async fn stream_objects(base: &str, path: &str, body: serde_json::Value) -> Vec<serde_json::Value> {
    let r = nexus_tls::http_client()
        .post(format!("{base}{path}"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "{path}");
    let text = r.text().await.unwrap();
    text.lines()
        .map(|l| l.strip_prefix("data: ").unwrap_or(l))
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn streamed_text_carries_a_monotonic_clock_only_when_asked() {
    let s = Scratch(
        PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("ogec_clock_{}", std::process::id())),
    );
    let base = serve(&s.0).await;
    let cases = [
        (
            "/v1/chat/completions",
            serde_json::json!({"model": "tiny", "messages": [{"role": "user", "content": "hello there"}], "stream": true, "max_tokens": 40, "temperature": 0.0}),
        ),
        (
            "/v1/completions",
            serde_json::json!({"model": "tiny", "prompt": "hello there", "stream": true, "max_tokens": 40, "temperature": 0.0}),
        ),
        (
            "/api/chat",
            serde_json::json!({"model": "tiny", "messages": [{"role": "user", "content": "hello there"}], "stream": true, "options": {"num_predict": 40, "temperature": 0.0}}),
        ),
        (
            "/api/generate",
            serde_json::json!({"model": "tiny", "prompt": "hello there", "stream": true, "options": {"num_predict": 40, "temperature": 0.0}}),
        ),
    ];
    for (path, body) in cases {
        // Without the flag: the shapes are unchanged.
        let plain = stream_objects(&base, path, body.clone()).await;
        assert!(!plain.is_empty(), "{path}");
        assert!(
            plain.iter().all(|v| v.get("nexus_clock").is_none()),
            "{path}: clock without the flag"
        );
        // With the flag: every object (text chunks and the final one) is stamped.
        let mut b = body;
        b["nexus_timestamps"] = serde_json::json!(true);
        let objs = stream_objects(&base, path, b).await;
        let stamps: Vec<serde_json::Value> =
            objs.iter().map(|v| v["nexus_clock"].clone()).collect();
        assert!(
            stamps.iter().all(|s| s.is_object()),
            "{path}: unstamped chunk in {objs:?}"
        );
        assert!(
            stamps.len() >= 2,
            "{path}: expected text chunks and a final chunk"
        );
        check_text_stamps(&stamps).unwrap_or_else(|e| panic!("{path}: {e}"));
        let last_tokens = stamps.last().unwrap()["tokens"].as_u64().unwrap();
        assert!(last_tokens >= 1, "{path}");
        if let Some(n) = objs.last().unwrap()["eval_count"].as_u64() {
            // Ollama shapes report the generated count; the clock counted the same tokens.
            assert_eq!(last_tokens, n, "{path}");
        }
    }
}
