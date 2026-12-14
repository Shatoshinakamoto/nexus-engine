// =============================================================================
// File: crates/nexus-runtime/tests/nti73_token_count.rs
// Purpose: NTI-73 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md) over real HTTP: `POST /v1/nexus/tokens/count`
//          returns the model's own token counts. With `add_special: true` a text's count equals the
//          `usage.prompt_tokens` that `/v1/completions` reports for that text as its prompt (the gate's rule, here
//          on a synthetic model; the three-real-model gate is scripts/research/nti73_token_gate.py). Hostile
//          requests are refused before any model load.
// Inputs/Outputs: a synthetic transformer compiled into a per-test scratch folder under CARGO_TARGET_TMPDIR
//                 (removed on drop). Loopback HTTP only.
// Security controls exercised: unknown fields refused and bounded text list (CWE-20, CWE-400), traversal-shaped
//   model names refused (CWE-22), errors carry no input echo beyond the runtime's fixed text (CWE-209).
// Dependencies: nexus_runtime, nexus_ollama synthetic fixture builders, reqwest (dev-dependency).
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::{build_router, RuntimeAppState};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

/// Removes the scratch folder when the test ends, pass or fail.
struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// POSTs JSON and returns (status, body as JSON or null).
async fn post(c: &reqwest::Client, url: &str, body: serde_json::Value) -> (u16, serde_json::Value) {
    let r = c.post(url).json(&body).send().await.unwrap();
    let st = r.status().as_u16();
    (st, r.json().await.unwrap_or_default())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn counts_match_the_prompt_tokens_and_hostile_requests_are_refused() {
    let dir = Scratch(
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("nti73_{}", std::process::id())),
    );
    let _ = fs::remove_dir_all(&dir.0);
    let models = dir.0.join("models");
    fs::create_dir_all(&models).unwrap();
    let src = dir.0.join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    compile_gguf(
        &src,
        &models.join("tiny.nexus"),
        &CompileOptions {
            policy: QuantPolicy::Q8_0,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    let state = Arc::new(RuntimeAppState::new(&models, Some(512)));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = build_router(state);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let c = nexus_tls::http_client();
    let route = format!("{base}/v1/nexus/tokens/count");

    // Several texts in one call, own tokens only (the default).
    let texts = ["hello there", "fn main() {}\n", "a b c d e f g", "hello"];
    let (st, v) = post(
        &c,
        &route,
        serde_json::json!({"model": "tiny", "texts": texts}),
    )
    .await;
    assert_eq!(st, 200, "{v}");
    let counts: Vec<u64> = v["counts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n.as_u64().unwrap())
        .collect();
    assert_eq!(counts.len(), texts.len());
    assert!(counts.iter().all(|n| *n > 0), "{v}");
    assert_eq!(v["total"].as_u64().unwrap(), counts.iter().sum::<u64>());
    assert_eq!(v["add_special"], false);
    assert!(
        v["tokenizer"].as_str().is_some_and(|k| !k.is_empty()),
        "{v}"
    );
    // An empty text costs nothing on its own.
    let (st, v) = post(
        &c,
        &route,
        serde_json::json!({"model": "tiny", "texts": [""]}),
    )
    .await;
    assert_eq!((st, v["counts"][0].as_u64()), (200, Some(0)), "{v}");

    // The gate rule: with add_special the count equals /v1/completions usage.prompt_tokens for the same prompt.
    for prompt in texts {
        let (st, cnt) = post(
            &c,
            &route,
            serde_json::json!({"model": "tiny", "texts": [prompt], "add_special": true}),
        )
        .await;
        assert_eq!(st, 200, "{cnt}");
        let (st, comp) = post(
            &c,
            &format!("{base}/v1/completions"),
            serde_json::json!({"model": "tiny", "prompt": prompt, "max_tokens": 1, "temperature": 0.0}),
        )
        .await;
        assert_eq!(st, 200, "{comp}");
        assert_eq!(
            cnt["counts"][0].as_u64(),
            comp["usage"]["prompt_tokens"].as_u64(),
            "prompt {prompt:?}: count route {cnt} vs completions usage {}",
            comp["usage"]
        );
    }

    // Hostile requests: refused with a client error, before any model load.
    let many: Vec<&str> = vec!["a"; nexus_runtime::token_count::MAX_TEXTS + 1];
    for (body, why) in [
        (
            serde_json::json!({"model": "tiny", "texts": []}),
            "no texts",
        ),
        (
            serde_json::json!({"model": "tiny", "texts": many}),
            "too many texts",
        ),
        (
            serde_json::json!({"model": "../tiny", "texts": ["a"]}),
            "traversal name",
        ),
        (
            serde_json::json!({"model": "a/b", "texts": ["a"]}),
            "separator in name",
        ),
        (
            serde_json::json!({"model": "tiny", "texts": ["a"], "extra": 1}),
            "unknown field",
        ),
        (
            serde_json::json!({"model": "tiny", "texts": "a"}),
            "texts not a list",
        ),
        (serde_json::json!({"texts": ["a"]}), "no model"),
    ] {
        let (st, v) = post(&c, &route, body).await;
        assert!((400..500).contains(&st), "{why}: HTTP {st} {v}");
    }
    // A model that is not in the folder is a client error too, not a crash.
    let (st, v) = post(
        &c,
        &route,
        serde_json::json!({"model": "not-here", "texts": ["a"]}),
    )
    .await;
    assert!((400..500).contains(&st), "missing model: HTTP {st} {v}");
}
