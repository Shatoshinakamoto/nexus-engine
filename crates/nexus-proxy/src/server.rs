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

use futures_util::StreamExt;
use nexus_store::ToolCard;

use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use nexus_airlock::Airlock;
use nexus_store::NexusStore;
use serde::Deserialize;
use serde_json::json;

use crate::cache::ToolCache;
use crate::failure_memory::FailureMemory;
use crate::routes::*;
use crate::verifier::Verifier;
use crate::ProxyConfig;

/// Authenticated connection to the separately hosted MCP Gateway.
#[derive(Clone)]
pub struct McpGatewayConfig {
    pub base_url: reqwest::Url,
    pub token: String,
}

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
    pub mcp_gateway: Option<McpGatewayConfig>,
}

fn load_mcp_gateway_config(
) -> Result<Option<McpGatewayConfig>, Box<dyn std::error::Error + Send + Sync>> {
    let url = std::env::var("NEXUS_MCP_GATEWAY_URL").ok();
    let token = std::env::var("NEXUS_MCP_GATEWAY_TOKEN").ok();
    match (url, token) {
        (None, None) => Ok(None),
        (Some(raw_url), Some(token)) => {
            if token.len() < 32 {
                return Err("NEXUS_MCP_GATEWAY_TOKEN must be at least 32 bytes".into());
            }
            let base_url = reqwest::Url::parse(&raw_url)?;
            if !["http", "https"].contains(&base_url.scheme())
                || base_url.path() != "/"
                || base_url.username() != ""
                || base_url.password().is_some()
                || base_url.query().is_some()
                || base_url.fragment().is_some()
            {
                return Err("NEXUS_MCP_GATEWAY_URL must be an HTTP(S) origin without credentials, query, or fragment".into());
            }
            if base_url.scheme() == "http"
                && !matches!(base_url.host_str(), Some("localhost" | "127.0.0.1" | "::1"))
            {
                return Err(
                    "Plain HTTP MCP Gateway URLs must use loopback; use HTTPS for remote gateways"
                        .into(),
                );
            }
            let policy = std::env::var("NEXUS_MCP_TOOL_POLICIES").map_err(|_| {
                "NEXUS_MCP_TOOL_POLICIES is required when the MCP Gateway is enabled"
            })?;
            let parsed: serde_json::Value = serde_json::from_str(&policy)?;
            let policies = parsed
                .as_object()
                .ok_or("NEXUS_MCP_TOOL_POLICIES must be a JSON object")?;
            if policies.is_empty()
                || policies.iter().any(|(tool, value)| {
                    !tool.contains(':')
                        || !matches!(
                            value.as_str(),
                            Some("readonly") | Some("write") | Some("destructive")
                        )
                })
            {
                return Err("NEXUS_MCP_TOOL_POLICIES must map exact server:tool names to readonly, write, or destructive".into());
            }
            Ok(Some(McpGatewayConfig { base_url, token }))
        }
        _ => Err("NEXUS_MCP_GATEWAY_URL and NEXUS_MCP_GATEWAY_TOKEN must be set together".into()),
    }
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
        let mcp_gateway = load_mcp_gateway_config()?;

        Ok(Self {
            config,
            store,
            airlock,
            cache,
            failure_memory,
            verifier,
            http_client,
            mcp_gateway,
        })
    }

    /// Fetches the gateway's allow-listed ToolCards and persists them locally
    /// before the proxy accepts requests. Side-effect classes must agree with
    /// the separate server-operator policy map.
    pub async fn sync_mcp_gateway_tools(
        &self,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        #[derive(Deserialize)]
        struct ToolList {
            tools: Vec<ToolCard>,
        }

        let Some(gateway) = &self.mcp_gateway else {
            return Ok(());
        };
        let policy_json = std::env::var("NEXUS_MCP_TOOL_POLICIES")?;
        let policies: std::collections::HashMap<String, String> =
            serde_json::from_str(&policy_json)?;
        let url = gateway.base_url.join("/v1/tools")?;
        let response = self
            .http_client
            .get(url)
            .bearer_auth(&gateway.token)
            .send()
            .await?;
        if !response.status().is_success() {
            return Err(format!(
                "MCP Gateway tool discovery failed with HTTP {}",
                response.status()
            )
            .into());
        }
        let mut stream = response.bytes_stream();
        let mut payload = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            if payload.len() + chunk.len() > 2 * 1024 * 1024 {
                return Err("MCP Gateway tool discovery exceeded 2 MiB".into());
            }
            payload.extend_from_slice(&chunk);
        }
        let mut list: ToolList = serde_json::from_slice(&payload)?;
        if list.tools.is_empty() || list.tools.len() > 512 || list.tools.len() != policies.len() {
            return Err(
                "MCP Gateway returned an empty, oversized, or incomplete tool registry".into(),
            );
        }
        for card in &list.tools {
            let key = &card.id;
            let expected = policies.get(key).ok_or_else(|| {
                format!(
                    "Missing trusted policy for '{}'; expected exact server:tool key",
                    key
                )
            })?;
            if expected != &card.side_effect_level
                || card.id != format!("{}:{}", card.server_name, card.tool_name)
                || card
                    .embedding
                    .as_ref()
                    .is_some_and(|embedding| embedding.len() != 64)
                || card.full_schema_json.len() > 64 * 1024
            {
                return Err(format!(
                    "MCP Gateway returned invalid or policy-mismatched ToolCard '{}'",
                    key
                )
                .into());
            }
            self.store.upsert_tool_card(card)?;
        }
        Ok(())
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
        .route(
            "/v1/chat/completions",
            post(openai_chat_completions_handler),
        )
        .route("/api/embed", post(embed_handler))
        .route("/api/tags", get(tags_handler))
        .fallback(not_found_handler)
        .with_state(state)
}

/// Starts the reverse proxy HTTP server on the configured host and port.
pub async fn run_server(
    config: ProxyConfig,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let state = AppState::new(config.clone())?;
    state.sync_mcp_gateway_tools().await?;
    let app = build_router(state);

    let addr: SocketAddr = format!("{}:{}", config.host, config.port).parse()?;
    let listener = tokio::net::TcpListener::bind(addr).await?;

    axum::serve(listener, app).await?;
    Ok(())
}
