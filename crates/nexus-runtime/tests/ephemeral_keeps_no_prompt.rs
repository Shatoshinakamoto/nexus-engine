// =============================================================================
// File: crates/nexus-runtime/tests/ephemeral_keeps_no_prompt.rs
// Purpose: Zero-retention ephemeral mode (`serve --ephemeral-zero-retention`) keeps nothing of a request after its
//          answer: a second, identical prompt finds no cached prefix even when the environment turns the prompt cache
//          on, nothing is written to the prefix folder or the local log, and a request that asks to keep or resume a
//          session gets its answer but no session. The first part sends the same requests without the mode, so the
//          test also shows that they would be cached otherwise.
//          Its own test binary, because the mode and the environment variables count for the whole process; one test
//          function keeps the order fixed.
// Inputs/Outputs: a synthetic model compiled into a scratch folder under CARGO_TARGET_TMPDIR (removed on drop);
//          servers on 127.0.0.1 with OS-assigned ports.
// Trust boundary: loopback only; no real weights and no real prompts.
// Security controls exercised: no prompt left in a cache (CWE-524, NIST SC-4), no prompt or run fact on disk
//          (CWE-312, NIST SC-28, MP-6).
// Dependencies: nexus_runtime, nexus_ollama fixture builders, nexus_tls, tokio, axum (existing dev-dependencies).
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::fourth_mode_assurance::{enable_ephemeral_mode, ephemeral_mode_enabled};
use nexus_runtime::prefix_disk::DiskCfg;
use nexus_runtime::{build_router, NexusEngine, RuntimeAppState};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Per-run scratch folder, deleted on drop.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Compiles the synthetic model to `<dir>/models/tiny.nexus` and returns the models folder.
fn build_model(dir: &Path) -> PathBuf {
    let models = dir.join("models");
    std::fs::create_dir_all(&models).unwrap();
    let source = dir.join("source.gguf");
    build_synthetic_transformer_gguf(&source).unwrap();
    let opts = CompileOptions {
        policy: QuantPolicy::Q8_0,
        group_size: 32,
        verify_digest: false,
    };
    compile_gguf(&source, &models.join("tiny.nexus"), &opts).unwrap();
    models
}

/// A server on `models` with the local log of run facts switched on, and the engine its requests use.
struct Server {
    state: Arc<RuntimeAppState>,
    engine: Arc<NexusEngine>,
    base: String,
}

impl Server {
    async fn start(models: &Path) -> Self {
        let state = Arc::new(RuntimeAppState::new(models, Some(512)));
        state
            .safeguards
            .write()
            .await
            .toggle_safeguard("diagnostics_local_log", true, None, None, None)
            .unwrap();
        let engine = state.get_or_load_engine("tiny").await.unwrap();
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            state,
            engine,
            base,
        }
    }

    /// Sends the test prompt to `/api/chat`, with `extra` fields added to the request.
    async fn chat(&self, extra: Value) -> (u16, Value) {
        let content = "hello world nexus engine model the fast sparse graph ".repeat(4);
        let mut body = json!({
            "model": "tiny",
            "stream": false,
            "options": {"num_predict": 8, "temperature": 0.0},
            "messages": [{"role": "user", "content": content}]
        });
        for (k, v) in extra.as_object().unwrap() {
            body[k.as_str()] = v.clone();
        }
        let r = nexus_tls::http_client()
            .post(format!("{}/api/chat", self.base))
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        (status, r.json().await.unwrap_or(Value::Null))
    }
}

#[test]
fn a_second_identical_prompt_finds_nothing_in_ephemeral_mode() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("ephemeral_keeps_nothing_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let scratch = Scratch(dir);
    let models = build_model(&scratch.0);
    let prefix_dir = scratch.0.join("prefix");

    // Everything the environment can switch on, set before any thread of the test runs.
    std::env::remove_var("NEXUS_EPHEMERAL_ZERO_RETENTION");
    std::env::set_var("NEXUS_PREFIX_CACHE", "8");
    std::env::set_var("NEXUS_PREFIX_DISK_MIN_TOKENS", "16");
    std::env::set_var("NEXUS_PREFIX_DISK_FLOOR_MIB", "0");
    std::env::set_var("NEXUS_NNS_REUSE", "on");
    std::env::set_var("NEXUS_NNS_FRAME_REUSE", "2");
    std::env::set_var("NEXUS_NNS_TOKEN_REUSE", "0.01");

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        // 1. Without the mode: the second prompt reuses the first one, a session can be kept, the log gets records.
        assert!(!ephemeral_mode_enabled());
        let plain = Server::start(&models).await;
        let (status, first) = plain.chat(json!({})).await;
        assert_eq!(status, 200, "{first}");
        let (status, kept) = plain.chat(json!({"nexus_linger_secs": 60})).await;
        assert_eq!(status, 200);
        assert!(kept["nexus_linger"]["id"].is_string(), "{kept}");
        let st = plain.engine.prefix_cache_stats();
        assert!(st.hits >= 1 && st.entries >= 1, "{st:?}");
        assert_eq!(plain.engine.linger_stats().waiting, 1);
        assert_eq!(plain.state.diagnostics.records().len(), 2);
        assert!(nexus_runtime::reuse_cache::enabled_from_env());
        assert!(nexus_runtime::neuro_frame_reuse::tolerance_from_env().is_some());
        assert!(nexus_runtime::neuro_token_reuse::tolerance_from_env().is_some());

        // 2. The same requests with the mode on, and a prefix folder set too.
        std::env::set_var("NEXUS_PREFIX_DISK_DIR", &prefix_dir);
        assert!(DiskCfg::from_env().is_some());
        enable_ephemeral_mode();
        let quiet = Server::start(&models).await;
        assert!(!quiet.engine.prefix_cache_enabled());
        for _ in 0..3 {
            let (status, body) = quiet.chat(json!({})).await;
            assert_eq!(status, 200, "{body}");
            // The answer is the same with and without the cache.
            assert_eq!(body["message"]["content"], first["message"]["content"]);
        }
        let st = quiet.engine.prefix_cache_stats();
        assert_eq!(
            (st.entries, st.cached_tokens, st.hits, st.reused_tokens),
            (0, 0, 0, 0),
            "{st:?}"
        );

        // 3. Code that switches the cache on later gets nothing either.
        quiet.engine.enable_prefix_cache(8, 16_384);
        assert!(!quiet.engine.prefix_cache_enabled());
        assert!(!nexus_runtime::server_prefix_cache_default(false));
        std::env::remove_var("NEXUS_PREFIX_CACHE");
        assert!(!nexus_runtime::server_prefix_cache_default(false));

        // 4. A request that asks to keep or resume a session gets the same answer, no session id, and nothing waits.
        for extra in [
            json!({"nexus_linger_secs": 60}),
            json!({"nexus_resume": "0123456789abcdef0123456789abcdef"}),
        ] {
            let (status, body) = quiet.chat(extra.clone()).await;
            assert_eq!(status, 200, "{extra}: {body}");
            assert_eq!(body["message"]["content"], first["message"]["content"]);
            assert!(body["nexus_linger"].is_null(), "{extra}: {body}");
        }
        assert_eq!(quiet.engine.linger_stats().waiting, 0);

        // 5. Nothing on disk, and no run facts, although both are switched on.
        assert!(DiskCfg::from_env().is_none());
        assert!(!prefix_dir.exists(), "no prefix folder may be created");
        assert!(quiet.state.diagnostics.records().is_empty());

        // 6. The opt-in reuse caches stay off too.
        assert!(!nexus_runtime::reuse_cache::enabled_from_env());
        assert!(nexus_runtime::neuro_frame_reuse::tolerance_from_env().is_none());
        assert!(nexus_runtime::neuro_token_reuse::tolerance_from_env().is_none());
    });
}
