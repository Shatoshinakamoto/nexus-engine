// =============================================================================
// File: crates/nexus-runtime/tests/prefix_callers_apart.rs
// Purpose: once a request names a tenant or a workspace, no prompt is kept or reused by the cache the server
//          turns on by itself; an explicit `NEXUS_PREFIX_CACHE` keeps it. Its own binary, because the state is
//          process-wide and never goes back.
// Inputs:  a synthetic GGUF fixture compiled into a per-run scratch folder; HTTP requests on a loopback port.
// Outputs: none (assertions only).
// Security controls exercised: a second caller gets no reuse of the first caller's prompt (CWE-524, CWE-208).
// Dependencies: `nexus_runtime`, `nexus_ollama`, `reqwest`, `tokio` (already used by other tests).
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::{build_router, GenParams, NexusEngine, RuntimeAppState, SpecOptions};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

/// Greedy generation of a few tokens through a session, the path the server uses.
fn run(eng: &NexusEngine, prompt: &[u32]) -> Vec<u32> {
    let params = GenParams {
        max_tokens: 4,
        temperature: 0.0,
        ..GenParams::default()
    };
    let mut s = eng
        .begin_session(prompt.to_vec(), &params, SpecOptions::off())
        .unwrap();
    s.prefill(usize::MAX).unwrap();
    let mut cb = |_: u32, _: &str| true;
    while !s.is_done() {
        s.step(&mut cb).unwrap();
    }
    s.finish(&mut cb).token_ids
}

/// A served engine: the cache on as the server turns it on.
fn served(path: &std::path::Path) -> NexusEngine {
    let eng = NexusEngine::load(path, Some(256)).unwrap();
    eng.enable_prefix_cache(nexus_runtime::PREFIX_CACHE_DEFAULT_ENTRIES, 16_384);
    eng
}

#[tokio::test]
async fn a_request_with_a_tenant_ends_all_default_prompt_reuse() {
    for k in [
        "NEXUS_PREFIX_CACHE",
        "NEXUS_PREFIX_CACHE_MIB",
        "NEXUS_PREFIX_CACHE_TOKENS",
    ] {
        std::env::remove_var(k);
    }
    let dir =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("callers_{}", std::process::id()));
    fs::create_dir_all(dir.join("models")).unwrap();
    let source = dir.join("source.gguf");
    build_synthetic_transformer_gguf(&source).unwrap();
    let path = dir.join("m.nexus");
    let opts = CompileOptions {
        policy: QuantPolicy::Q8_0,
        group_size: 32,
        verify_digest: false,
    };
    compile_gguf(&source, &path, &opts).unwrap();
    let prompt: Vec<u32> = (0..70).map(|i| 4 + (i * 7 % 11)).collect();

    let engine = served(&path);
    let first = run(&engine, &prompt);
    run(&engine, &prompt);
    assert!(engine.prefix_cache_stats().hits >= 1, "one caller reuses");

    std::env::set_var("NEXUS_PREFIX_CACHE", "8");
    let chosen = NexusEngine::load(&path, Some(256)).unwrap();
    std::env::remove_var("NEXUS_PREFIX_CACHE");
    run(&chosen, &prompt);

    let state = Arc::new(RuntimeAppState::new(dir.join("models"), Some(256)));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/api/tags", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    nexus_tls::install_default_provider();
    let client = reqwest::Client::new();

    // A request without the headers changes nothing.
    client.get(&url).send().await.unwrap();
    run(&engine, &prompt);
    let before = engine.prefix_cache_stats();
    assert!(before.hits >= 2 && before.entries >= 1, "{before:?}");

    client
        .get(&url)
        .header("x-nexus-tenant", "second-account")
        .send()
        .await
        .unwrap();
    assert_eq!(run(&engine, &prompt), first, "same answer without reuse");
    run(&engine, &prompt);
    let after = engine.prefix_cache_stats();
    assert_eq!(after.hits, before.hits, "no reuse for a second caller");
    assert_eq!((after.entries, after.cached_tokens), (0, 0), "nothing kept");
    let later = served(&path);
    run(&later, &prompt);
    assert_eq!(
        later.prefix_cache_stats().entries,
        0,
        "also models loaded later"
    );

    run(&chosen, &prompt);
    assert!(
        chosen.prefix_cache_stats().hits >= 1,
        "an explicit setting stands"
    );
    let _ = fs::remove_dir_all(&dir);
}
