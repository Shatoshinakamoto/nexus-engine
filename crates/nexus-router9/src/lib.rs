//! File: crates/nexus-router9/src/lib.rs
//!
//! Security references in this file: CWE-400, CWE-20 (cited in the comments below).
//!
//! Purpose: NEXUS port of 9router (decolua/9router, MIT): one local endpoint that serves the OpenAI Chat Completions
//! and Anthropic Messages APIs and routes each request to a combo of models (fallback, round robin, smart switch,
//! fusion, plus NEXUS's warm first) across local Ollama / LM Studio / llama.cpp / NEXUS runtime and API-key clouds.
//! It fixes the failures seen with 9router + local Ollama (reproduced 2026-12-06, see docs/features/router9.md):
//! prompts silently cut to Ollama's default context, 60 s aborts during model loads that looped load/stop, round
//! robin reloading a model per request, smart routing that needed a cloud router model, and no status.
//! Opt-in: run the `nexus-router9` binary, or set NEXUS_ROUTER9=1 for nexus-proxy to mount it under /r9.
//! NEXUS additions for local models: a warm pool planned from this machine's memory and kept loaded (pool.rs), a
//! local router model for smart switch and a swarm strategy where a lead model delegates to warm helpers
//! (orchestra.rs), and a benchmark that tests models and setups and says what could or couldn't be done (bench.rs).
//! Inputs/outputs and security: see each module header (config, translate, ollama, strategy, status, upstream, server,
//! responses, gemini, pool, orchestra, bench).
//! Dependencies: serde, serde_json, tokio, axum, reqwest, futures-util, getrandom (all workspace-pinned).

// Module headers use a "Purpose / Inputs / Security" layout with wrapped list items; not markdown lists.
#![allow(clippy::doc_lazy_continuation, clippy::doc_overindented_list_items)]

pub mod bench;
pub mod config;
pub mod gemini;
pub mod litellm_catalog;
pub mod ollama;
pub mod orchestra;
pub mod p2p;
pub mod pool;
pub mod responses;
pub mod server;
pub mod spend;
pub mod status;
pub mod strategy;
pub mod translate;
pub mod upstream;

pub use config::Config;
pub use server::{build_router, build_standalone_router, AppState};

/// Loads the config file if it exists, else the defaults (one local Ollama provider).
/// SECURITY: size-capped read and full validation before use (CWE-400, CWE-20).
pub fn load_config(path: &std::path::Path) -> Result<Config, String> {
    match std::fs::metadata(path) {
        Ok(m) if m.len() as usize > config::MAX_CONFIG_BYTES => {
            Err("config file is too large".into())
        }
        Ok(_) => {
            let text = std::fs::read_to_string(path)
                .map_err(|e| format!("cannot read config: {}", e.kind()))?;
            Config::from_json(&text).map_err(|e| e.0)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
        Err(e) => Err(format!("cannot read config: {}", e.kind())),
    }
}

/// Default config path: $NEXUS_ROUTER9_CONFIG, else <home>/.nexus/router9.json.
pub fn default_config_path() -> std::path::PathBuf {
    if let Ok(p) = std::env::var("NEXUS_ROUTER9_CONFIG") {
        if !p.is_empty() {
            return p.into();
        }
    }
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_else(|_| ".".into());
    std::path::Path::new(&home)
        .join(".nexus")
        .join("router9.json")
}
