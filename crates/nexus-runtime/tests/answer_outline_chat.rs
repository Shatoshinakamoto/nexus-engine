// =============================================================================
// File: crates/nexus-runtime/tests/answer_outline_chat.rs
// Purpose: CAP-433 through the running server: the outline header on both chat routes, and the
//          handles opened over GET.
// Inputs/Outputs: a synthetic model in a scratch dir under CARGO_TARGET_TMPDIR; loopback only.
// Security controls exercised: nothing changes without the header; a streamed request is refused;
//          an unknown handle is a plain 404 (CWE-209).
// Dependencies: nexus_runtime, nexus_ollama fixtures, reqwest and tokio (existing dev-deps).
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::{answer_outline, build_router, RuntimeAppState};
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
    let app = build_router(Arc::new(RuntimeAppState::new(&models, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

async fn chat(base: &str, path: &str, header: bool, stream: bool) -> (u16, String) {
    let mut r = nexus_tls::http_client()
        .post(format!("{base}{path}"))
        .json(&json!({"model": "tiny", "stream": stream, "max_tokens": 4,
            "options": {"num_predict": 4}, "messages": [{"role": "user", "content": "hi"}]}));
    if header {
        r = r.header(answer_outline::OUTLINE_HEADER, "1");
    }
    let r = r.send().await.unwrap();
    (r.status().as_u16(), r.text().await.unwrap())
}

/// CAP-433: an outlined answer is the first part plus handles, and a handle opens its section.
#[test]
fn cap433_outlined_answer_and_its_sections() {
    let dir =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("outline-{}", std::process::id()));
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let base = serve(&dir).await;
        for path in ["/v1/chat/completions", "/api/chat"] {
            let (status, plain) = chat(&base, path, false, false).await;
            assert_eq!(status, 200, "{path}: {plain}");
            assert!(!plain.contains("nexus_proofs"), "{plain}");
            let (status, outlined) = chat(&base, path, true, false).await;
            assert_eq!(status, 200, "{path}: {outlined}");
            let v: Value = serde_json::from_str(&outlined).unwrap();
            assert!(v["nexus_proofs"].is_array(), "{outlined}");
            assert_eq!(chat(&base, path, true, true).await.0, 400, "{path}");
        }
        // A real model writes paragraphs; the synthetic one does not, so give the outline one.
        let mut body = json!({"message": {"content":
            "It works.\n\nProof one.\nMore of it.\n\n```\na\n\nb\n```"}});
        answer_outline::outline_body(&mut body);
        assert_eq!(body["message"]["content"], "It works.");
        let proofs = body["nexus_proofs"].as_array().unwrap();
        assert_eq!(proofs.len(), 2, "{body}");
        let get = |id: String| {
            let url = format!("{base}/v1/nexus/answer/proof/{id}");
            async move {
                let r = nexus_tls::http_client().get(url).send().await.unwrap();
                (r.status().as_u16(), r.json::<Value>().await.unwrap())
            }
        };
        let (status, section) = get(proofs[1]["id"].as_str().unwrap().to_string()).await;
        assert_eq!(status, 200, "{section}");
        assert_eq!(section["text"], "```\na\n\nb\n```");
        assert_eq!(get(format!("art_proof_{}", "0".repeat(24))).await.0, 404);
        assert_eq!(get("nope".into()).await.0, 404);
    });
    let _ = std::fs::remove_dir_all(&dir);
}
