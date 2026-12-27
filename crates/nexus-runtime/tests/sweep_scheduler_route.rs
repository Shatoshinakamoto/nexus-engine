// =============================================================================
// File: crates/nexus-runtime/tests/sweep_scheduler_route.rs
// Purpose: CAP-428 through the running server: `/v1/nexus/sweep/run` visits the slices in the order of the named
//          scheduler, including an operator's WebAssembly plugin; unknown and unsafe names are refused.
// Inputs/Outputs: a synthetic model and a plugin in a scratch folder under CARGO_TARGET_TMPDIR; loopback only.
// Security controls exercised: a request can only name a plugin (CWE-22, CWE-94). The plugin folder is a
//          process-wide variable, so this file holds exactly one test.
// Dependencies: nexus_runtime, nexus_ollama fixtures, wat, reqwest and tokio (existing dev-dependencies).
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::{build_router, RuntimeAppState};
use serde_json::{json, Value};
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
    widen_context(&src, 4096);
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

/// Test-only: raises the synthetic GGUF's `*.context_length` (u32, 512) so the sweep's system prompt fits the
/// fixture's byte-level tokenizer. The weights do not change; RoPE positions are computed, not stored.
fn widen_context(gguf: &Path, ctx: u32) {
    let mut b = fs::read(gguf).unwrap();
    let key = b"context_length";
    let mut patched = 0;
    let mut i = 0;
    while i + key.len() + 8 <= b.len() {
        if &b[i..i + key.len()] == key {
            let t = i + key.len();
            // GGUF kv: key bytes, then value type (u32 = 4), then the u32 value.
            if b[t..t + 4] == 4u32.to_le_bytes() && b[t + 4..t + 8] == 512u32.to_le_bytes() {
                b[t + 4..t + 8].copy_from_slice(&ctx.to_le_bytes());
                patched += 1;
            }
        }
        i += 1;
    }
    assert!(patched >= 1, "context_length key not found in the fixture");
    fs::write(gguf, b).unwrap();
}

async fn post(base: &str, path: &str, body: Value) -> (u16, String) {
    let r = nexus_tls::http_client()
        .post(format!("{base}{path}"))
        .json(&body)
        .send()
        .await
        .unwrap();
    let st = r.status().as_u16();
    (st, r.text().await.unwrap())
}

#[test]
fn cap428_a_named_scheduler_orders_the_sweep() {
    let s = Scratch(
        PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("sweep_sched_{}", std::process::id())),
    );
    let plugins = s.0.join("plugins");
    fs::create_dir_all(&plugins).unwrap();
    // score = position, so the last remaining slice is always taken first.
    let wat =
        r#"(module (func (export "score") (param i32 i32 i32 i32) (result i32) local.get 0))"#;
    fs::write(plugins.join("backwards.wasm"), wat::parse_str(wat).unwrap()).unwrap();
    std::env::set_var("NEXUS_SCHEDULER_DIR", &plugins);
    let slices: Vec<Value> = (0..6)
        .map(|i| json!({"id": format!("s{i}"), "text": format!("Note {i} about rope.")}))
        .collect();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let base = serve(&s.0).await;
        let run = |scheduler: &str| {
            let body = json!({"model": "tiny", "question": "What is kept?", "slices": slices,
                "scheduler": scheduler,
                "options": {"mode": "full", "slices_per_cycle": 1, "max_new_tokens": 16}});
            let base = base.clone();
            async move { post(&base, "/v1/nexus/sweep/run", body).await }
        };
        for (name, want) in [
            ("backwards", [5, 4, 3, 2, 1, 0]),
            ("round_robin", [0, 2, 4, 1, 3, 5]),
        ] {
            let (status, text) = run(name).await;
            assert_eq!(status, 200, "{text}");
            let v: Value = serde_json::from_str(&text).unwrap();
            let report = if v["state"].is_object() {
                &v
            } else {
                &v["report"]
            };
            assert_eq!(report["state"]["order"], json!(want), "{name}: {text}");
        }
        for bad in ["nosuch", "../backwards", "Backwards"] {
            let (status, text) = run(bad).await;
            assert_eq!(status, 400, "{bad}: {text}");
        }
    });
}
