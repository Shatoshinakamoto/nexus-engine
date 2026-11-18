// =============================================================================
// File: crates/nexus-proxy/src/server.rs
// Purpose: Axum HTTP/SSE reverse proxy server builder and execution lifecycle
//          (Track 1 - Milestone 2, Feature F-04).
// Inputs/Outputs: Spawns the Axum router listening on loopback (default 127.0.0.1:11435).
// Trust Boundaries: External HTTP/SSE client boundary.
// Security Controls:
//   - NIST SP 800-53 SC-7 (Boundary Protection): Loopback binding.
//   - OWASP ASVS L2 V14.1 (Resource Limits).
// =============================================================================

use std::net::SocketAddr;
use std::sync::Arc;

use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use nexus_airlock::Airlock;
use nexus_store::NexusStore;
use serde_json::json;

use crate::cache::ToolCache;
use crate::failure_memory::FailureMemory;
use crate::routes::*;
use crate::verifier::Verifier;
use crate::ProxyConfig;

/// Shared application state across all proxy routes.
#[derive(Clone)]
pub struct AppState {
    pub config: ProxyConfig,
    pub store: Arc<NexusStore>,
    pub airlock: Arc<Airlock>,
    pub cache: Arc<ToolCache>,
    pub failure_memory: Arc<FailureMemory>,
    pub verifier: Arc<Verifier>,
    pub http_client: reqwest::Client,
}

impl AppState {
    /// Creates a new [`AppState`] from configuration.
    pub fn new(config: ProxyConfig) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let store = Arc::new(NexusStore::open(&config.db_path)?);
        let airlock = Arc::new(Airlock::with_threshold(config.airlock_threshold));
        let cache = Arc::new(ToolCache::new());
        let failure_memory = Arc::new(FailureMemory::new());
        let verifier = Arc::new(Verifier::new());
        let http_client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()?;

        Ok(Self {
            config,
            store,
            airlock,
            cache,
            failure_memory,
            verifier,
            http_client,
        })
    }
}

/// Fallback 404 handler for unknown routes.
async fn not_found_handler() -> impl IntoResponse {
    (
        StatusCode::NOT_FOUND,
        Json(json!({
            "error": "Route not found",
            "status": 404
        })),
    )
}

/// Builds the configured Axum router with all middleware and routes.
pub fn build_router(state: AppState) -> Router {
    Router::new()
        // Core diagnostic & state endpoints
        .route("/health", get(health_handler))
        .route("/nexus/state/summary", get(state_summary_handler))
        // Airlock, tool execution & declarative workflows
        .route("/nexus/airlock/ingest", post(airlock_ingest_handler))
        .route("/nexus/tools/execute", post(tools_execute_handler))
        .route("/nexus/workflows/execute", post(workflows_execute_handler))
        // Ollama & OpenAI compatibility endpoints
        .route("/api/chat", post(api_chat_handler))
        .route("/v1/chat/completions", post(openai_chat_completions_handler))
        .route("/api/embed", post(embed_handler))
        .route("/api/tags", get(tags_handler))
        .fallback(not_found_handler)
        .with_state(state)
}

/// Starts the reverse proxy HTTP server on the configured host and port.
pub async fn run_server(config: ProxyConfig) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let state = AppState::new(config.clone())?;
    let app = build_router(state);

    let addr: SocketAddr = format!("{}:{}", config.host, config.port).parse()?;
    let listener = tokio::net::TcpListener::bind(addr).await?;

    axum::serve(listener, app).await?;
    Ok(())
}
