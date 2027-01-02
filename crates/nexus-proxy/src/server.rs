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

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use futures_util::StreamExt;
use nexus_store::ToolCard;

use axum::extract::{DefaultBodyLimit, Request};
use axum::http::header::{self, HeaderValue};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use nexus_airlock::Airlock;
use nexus_store::NexusStore;
use serde::Deserialize;
use serde_json::json;
use tokio::sync::RwLock;

use crate::cache::ToolCache;
use crate::failure_memory::FailureMemory;
use crate::routes::*;
use crate::verifier::Verifier;
use crate::{ProxyConfig, ProxyError};

/// Bounded per-session SHA-256 registry of the images that the airlock has stored already (`CWE-400`).
pub type VisionSessionCache = Arc<RwLock<HashMap<String, VecDeque<String>>>>;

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
    /// Upstream requests. SECURITY: addresses on this computer get the protected local client, per request; only other
    /// addresses use the person's proxy (CWE-200, CWE-601; docs/features/local-only-http.md).
    pub http_client: nexus_tls::RoutedClient,
    pub mcp_gateway: Option<McpGatewayConfig>,
    pub vision_cache: VisionSessionCache,
    pub runtime_tuning: Arc<RwLock<crate::ProxyRuntimeTuning>>,
    /// The proxy's offline switch (`UNX-SEC-13`): enforced by
    /// [`AppState::gate_upstream`] before every outbound request.
    pub offline_policy: Arc<RwLock<crate::offline::ProxyOfflinePolicy>>,
}

impl AppState {
    /// Returns the active snapshot of live-mutable Track 1 middleware parameters.
    pub async fn current_tuning(&self) -> crate::ProxyRuntimeTuning {
        self.runtime_tuning.read().await.clone()
    }

    /// `UNX-SEC-13`/`UNX-SR-18`: refuses outbound connections while the
    /// offline switch is on (loopback only). Every refusal increments the
    /// policy's counter and emits a sanitised `offline.blocked` event.
    pub async fn gate_upstream(&self, url: &str) -> Result<(), ProxyError> {
        let mut policy = self.offline_policy.write().await;
        if let Err(reason) = policy.check_outbound(url) {
            policy.blocked_outbound_attempts = policy.blocked_outbound_attempts.saturating_add(1);
            let attempts = policy.blocked_outbound_attempts;
            drop(policy);
            crate::events::outbound_blocked(&reason, attempts);
            return Err(ProxyError::OfflineBlocked(reason));
        }
        Ok(())
    }
}

/// The qualified ID profile matches the standalone Gateway's static allow-list,
/// plus P2P-AI `<copy>.<toolkit>:<tool>` server names (`NX-P3`, `CWE-706`).
fn valid_gateway_tool_id(id: &str) -> bool {
    let Some((server, tool)) = id.split_once(':') else {
        return false;
    };
    let valid_server = (1..=64).contains(&server.len())
        && !server.starts_with('.')
        && !server.ends_with('.')
        && !server.contains("..")
        && server
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    valid_server
        && (1..=128).contains(&tool.len())
        && tool
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
}

fn validate_gateway_policies(policies: &HashMap<String, String>) -> Result<(), &'static str> {
    if policies.is_empty() || policies.len() > 512 {
        return Err("MCP Gateway policies must contain 1 to 512 tools");
    }
    let mut normalized = HashSet::new();
    for (id, policy) in policies {
        if !valid_gateway_tool_id(id)
            || !matches!(policy.as_str(), "readonly" | "write" | "destructive")
            || !normalized.insert(id.to_ascii_lowercase())
        {
            return Err(
                "MCP Gateway policies contain invalid or ambiguous tool IDs or risk levels",
            );
        }
    }
    Ok(())
}

/// Validate the whole untrusted list before making any changes to SQLite.
fn validate_gateway_registry(
    cards: &[ToolCard],
    policies: &HashMap<String, String>,
) -> Result<(), &'static str> {
    validate_gateway_policies(policies)?;
    if cards.is_empty() || cards.len() > 512 || cards.len() != policies.len() {
        return Err("MCP Gateway returned an empty, oversized, or incomplete tool registry");
    }
    let mut normalized = HashSet::new();
    for card in cards {
        if !valid_gateway_tool_id(&card.id)
            || card.id.split_once(':') != Some((card.server_name.as_str(), card.tool_name.as_str()))
            || !normalized.insert(card.id.to_ascii_lowercase())
            || policies.get(&card.id) != Some(&card.side_effect_level)
            || card.embedding.as_ref().is_some_and(|embedding| {
                embedding.len() != 64 || embedding.iter().any(|value| !value.is_finite())
            })
            || card.full_schema_json.len() > 64 * 1024
        {
            return Err("MCP Gateway returned a duplicate, invalid, or policy-mismatched ToolCard");
        }
    }
    // Length equality plus unique exact IDs with policy membership gives an exact set.
    Ok(())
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
            let policies: HashMap<String, String> = serde_json::from_str(&policy)?;
            validate_gateway_policies(&policies)?;
            Ok(Some(McpGatewayConfig { base_url, token }))
        }
        _ => Err("NEXUS_MCP_GATEWAY_URL and NEXUS_MCP_GATEWAY_TOKEN must be set together".into()),
    }
}

/// Checks the address of Ollama or of the runtime: HTTP(S) without credentials, query or fragment, on this computer
/// unless the operator allows more (`remote`, from `NEXUS_ALLOW_REMOTE_OLLAMA`).
///
/// SECURITY: the same rule as for registered engines, so that one switch has one meaning (CWE-918, CWE-319).
fn validate_upstream_ollama_url(
    raw_url: &str,
    remote: crate::engine_registry::RemoteUpstreams,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let parsed = reqwest::Url::parse(raw_url)?;
    if !["http", "https"].contains(&parsed.scheme())
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(
            "Upstream ollama_url must be HTTP(S) without credentials, query, or fragment".into(),
        );
    }
    remote
        .check(&parsed)
        .map_err(|why| format!("Upstream ollama_url {why}").into())
}

/// Seconds from `NEXUS_UPSTREAM_TIMEOUT_SECS`: a bare number is seconds, `5min` is read with its unit (OMS-E4).
///
/// # Errors
/// Not a time, or outside 1..=3600 s. SECURITY: a size or a rate is refused, never taken as seconds (CWE-1284).
fn upstream_timeout(v: &str) -> Result<u64, String> {
    nexus_sheet::quantity::whole(v, "s", "s", 1, 3600)
        .map_err(|e| format!("NEXUS_UPSTREAM_TIMEOUT_SECS: {e}"))
}

impl AppState {
    /// Creates a new [`AppState`] from configuration.
    pub fn new(config: ProxyConfig) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let remote = crate::engine_registry::RemoteUpstreams::from_env();
        if !config.mock_ollama {
            validate_upstream_ollama_url(&config.ollama_url, remote)?;
        }
        // SECURITY: the optional runtime upstream gets the same checks as the Ollama one (HTTP(S), no
        // credentials/query/fragment, loopback by default) so it cannot become an SSRF target (CWE-918, NIST SC-7).
        if let Some(rt) = &config.runtime_url {
            validate_upstream_ollama_url(rt, remote).map_err(|e| format!("runtime_url: {e}"))?;
        }
        let store = Arc::new(NexusStore::open(&config.db_path)?);
        let airlock = Arc::new(Airlock::with_threshold(config.airlock_threshold));
        let cache = Arc::new(ToolCache::new());
        // LRN-3: NEXUS_PROXY_LESSONS_DB (optional) turns on the experience memory; a bad path stops the start.
        let failure_memory = Arc::new(FailureMemory::from_env()?);
        let verifier = Arc::new(Verifier::new());
        // SECURITY: the whole-request upstream timeout stays bounded (CWE-400). Default 30 s as before;
        // an operator running a slow CPU runtime may raise it with NEXUS_UPSTREAM_TIMEOUT_SECS (1..=3600).
        // A bad value stops the start instead of silently using the default (fail closed, CWE-20).
        let upstream_timeout_secs = match std::env::var("NEXUS_UPSTREAM_TIMEOUT_SECS") {
            Ok(v) => upstream_timeout(&v)?,
            Err(_) => 30,
        };
        let http_client = nexus_tls::RoutedClient::new(|b| {
            // SECURITY: a redirect is never followed; the caller gets an error that names the status (502 for a chat).
            // The address was checked above; a server at an allowed https address must not be able to send a chat on
            // to plain http or to a third computer (CWE-601, CWE-319). None of the servers that NEXUS supports
            // answers its API with a redirect.
            b.redirect(reqwest::redirect::Policy::none())
                .timeout(std::time::Duration::from_secs(upstream_timeout_secs))
        })?;
        let mcp_gateway = load_mcp_gateway_config()?;

        // Live tuning survives restarts (backend idea 57): a valid stored copy wins over the startup values.
        let startup_tuning = crate::ProxyRuntimeTuning::from_proxy_config(&config);
        let runtime_tuning = Arc::new(RwLock::new(crate::routes::state::load_stored_tuning(
            &store,
            &startup_tuning,
        )));

        Ok(Self {
            config,
            store,
            airlock,
            cache,
            failure_memory,
            verifier,
            http_client,
            mcp_gateway,
            vision_cache: Arc::new(RwLock::new(HashMap::new())),
            runtime_tuning,
            offline_policy: Arc::new(RwLock::new(crate::offline::ProxyOfflinePolicy::default())),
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
        // `UNX-SEC-13`: with the offline switch on, the gateway (possibly
        // remote) is not contacted at startup; discovery is skipped fail-closed.
        if self.offline_policy.read().await.offline_mode
            && !crate::offline::ProxyOfflinePolicy::is_loopback_url(gateway.base_url.as_str())
        {
            return Err("offline mode: MCP gateway discovery skipped (loopback only)".into());
        }
        let policy_json = std::env::var("NEXUS_MCP_TOOL_POLICIES")?;
        let policies: HashMap<String, String> = serde_json::from_str(&policy_json)?;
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
        let list: ToolList = serde_json::from_slice(&payload)?;
        validate_gateway_registry(&list.tools, &policies)?;
        // One transaction, including the FTS triggers; reconciles stale rows so
        // unlisted tools removed from Gateway policy cannot linger in routing/engrams.
        let _ = self.store.reconcile_gateway_tool_cards(&list.tools)?;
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

/// Checks whether an HTTP `Origin` header belongs to a safe local UI origin (`NIST SC-7`). One rule for all local
/// services: [`nexus_p2p_profile::local_gate::is_local_origin`].
pub fn is_allowed_localhost_origin(origin: &str) -> bool {
    nexus_p2p_profile::local_gate::is_local_origin(origin, &[])
}

fn apply_cors_headers(headers: &mut HeaderMap, origin: Option<&HeaderValue>) {
    if let Some(orig) = origin {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, orig.clone());
        headers.insert(header::VARY, HeaderValue::from_static("Origin"));
    }
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, PUT, DELETE, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Content-Type, Authorization"),
    );
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static(
            "x-nexus-prefix-hash, x-nexus-original-tokens, x-nexus-packed-tokens, x-nexus-tokens-saved, x-nexus-vision-images-deduped, x-nexus-execution-mode, x-nexus-upstream, x-nexus-served-model",
        ),
    );
}

/// Axum middleware enforcing localhost-restricted CORS headers and exposing `x-nexus-*` headers (`NIST SC-7`).
async fn localhost_cors_middleware(req: Request, next: Next) -> Response {
    let allowed_origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .filter(|o| is_allowed_localhost_origin(o))
        .and_then(|o| HeaderValue::from_str(o).ok());

    if req.method() == Method::OPTIONS {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        apply_cors_headers(resp.headers_mut(), allowed_origin.as_ref());
        return resp;
    }

    let mut resp = next.run(req).await;
    apply_cors_headers(resp.headers_mut(), allowed_origin.as_ref());
    resp
}

/// Largest chat request body (text plus up to 8 base64 pictures for a vision model): 24 MiB.
pub const CHAT_MAX_BODY_BYTES: usize = 24 * 1024 * 1024;

/// Builds the configured Axum router with all middleware and routes.
pub fn build_router(state: AppState) -> Router {
    // Captured before `.with_state(state)` consumes state, for the opt-in ARTEX nest below.
    let artex_http = state.http_client.clone();
    // Domain XIV quality layer (opt-in per request through headers; untouched pass-through otherwise).
    let xiv_layer = crate::xiv_layer::LayerState::from_env();
    // Profile rows 1825..1832: layered calls publish to the nexus-store telemetry bus (served at /v1/nexus/db/telemetry/stream).
    xiv_layer.set_telemetry(Some(xiv_layer_telemetry));
    // Domain XIV engine column 8 (`x-nexus-savepoint`): the proxy's savepoint participant is the SQLite-NX database (when on)
    // plus the proxy store; captured before the handler and restored when the call fails (see xiv_proxy_host.rs).
    let (db_router, db_engine) = db_service();
    xiv_layer
        .engine
        .set_savepoint_host(Arc::new(crate::xiv_proxy_host::ProxySavepointHost::new(
            db_engine,
            Arc::clone(&state.store),
        )));
    // Domain XIV engine column 19 (`x-nexus-canary`): the sealed suite runs on the upstream (see xiv_proxy_canary.rs).
    crate::xiv_proxy_canary::install(&xiv_layer, &state);
    // Domain XIV API-shape columns 1 / 13 / 23 (opt-in headers; see xiv_api_shape.rs).
    let api_shape = crate::xiv_api_shape::ApiShapeState::from_env();
    api_shape.register(crate::xiv_proxy_schemas::proxy_routes());
    let app = Router::new()
        // Core diagnostic & state endpoints
        .route("/health", get(health_handler))
        // Loopback graceful stop for platforms without SIGTERM (Windows); origin + token guarded.
        .route("/nexus/shutdown", post(shutdown_handler))
        .route("/nexus/state/summary", get(state_summary_handler))
        .route("/nexus/state/details", get(state_details_handler))
        .route("/nexus/state/prune", post(state_prune_handler))
        .route(
            "/nexus/memories",
            get(memories_list_handler).post(memories_upsert_handler),
        )
        .route("/nexus/memories/delete", post(memories_delete_handler))
        .route("/nexus/failures", get(failures_list_handler))
        .route("/nexus/failures/clear", post(failures_clear_handler))
        .route("/nexus/graph", get(state_graph_handler))
        .route("/nexus/packer/preview", post(packer_preview_handler))
        .route(
            "/nexus/config",
            get(config_get_handler).post(config_post_handler),
        )
        .route("/nexus/config/reset", post(config_reset_handler))
        .route(
            "/nexus/offline",
            get(crate::routes::offline_get_handler).post(crate::routes::offline_post_handler),
        )
        // Live event stream and token totals (plan section 8, ideas 9 and 10); ids and counts only.
        .route("/nexus/events", get(crate::events::events_handler))
        .route("/nexus/metrics/tokens", get(crate::ledger::tokens_handler))
        // Per-session folder of the built-in file tools (backend idea 58); off unless NEXUS_FS_ALLOWED_PARENTS is set.
        .route(
            "/nexus/sessions/fs-root",
            get(crate::session_roots::get_root_handler)
                .post(crate::session_roots::set_root_handler),
        )
        // Airlock, tool catalog/routing/execution & declarative workflows
        .route("/nexus/airlock/ingest", post(airlock_ingest_handler))
        .route("/nexus/airlock/query", post(airlock_query_handler))
        .route("/nexus/artifacts", get(artifacts_list_handler))
        // Fourth mode CAP-541: GET slice / byte-pointer resolution on an archived artifact.
        .route(
            "/nexus/artifacts/:id/slice",
            get(crate::routes::airlock::artifact_slice_handler),
        )
        .route(
            "/v1/nexus/artifacts/:id/slice",
            get(crate::routes::airlock::artifact_slice_handler),
        )
        .route(
            "/v1/nexus/artifacts/:id/exists",
            get(crate::routes::airlock::artifact_exists_handler),
        )
        // Fourth mode CAP-555: direct access to the deterministic 6-section context packer.
        .route(
            "/v1/nexus/context/pack",
            post(crate::routes::context_pack::context_pack_handler).layer(DefaultBodyLimit::max(
                crate::routes::context_pack::CONTEXT_PACK_MAX_BODY_BYTES,
            )),
        )
        // Fourth mode CAP-556: direct lossless archival of any raw payload (16 MiB body cap).
        .route(
            "/v1/nexus/airlock/ingest",
            post(crate::routes::airlock::airlock_raw_ingest_handler).layer(DefaultBodyLimit::max(
                crate::routes::airlock::RAW_INGEST_MAX_BYTES,
            )),
        )
        // Fourth mode Domain VIII: opt-in read-only MCP-NX tool listing for IDE/ADE clients (NEXUS_MCP_NX=1).
        .route(
            "/v1/nexus/mcp/tools",
            get(crate::routes::mcp_nx::tools_handler),
        )
        .route(
            "/v1/nexus/mcp/tools/route",
            post(crate::routes::mcp_nx_grid::route_handler),
        )
        .route(
            "/v1/nexus/mcp/tools/pin",
            post(crate::routes::mcp_nx_grid::pin_handler),
        )
        .route(
            "/v1/nexus/mcp/tools/pipe",
            post(crate::routes::mcp_nx_grid::pipe_handler),
        )
        .route(
            "/v1/nexus/mcp/wasi/synthesize",
            post(crate::routes::mcp_nx_grid::synthesize_handler),
        )
        .route(
            "/v1/nexus/mcp/approvals",
            get(crate::routes::mcp_nx::approvals_list_handler),
        )
        .route(
            "/v1/nexus/mcp/approvals/decide",
            post(crate::routes::mcp_nx::approvals_decide_handler),
        )
        // NTI-110 (opt-in, NEXUS_BROWSER_AGENT=1): an agent asks for a browser run and waits for its answer; the two
        // `requests` routes are for the desktop's shell only (approver token). Small body cap (CWE-400).
        .route(
            "/v1/nexus/browser-agent/run",
            post(crate::routes::browser_agent::run_handler).layer(DefaultBodyLimit::max(
                crate::routes::browser_agent::MAX_BODY_BYTES,
            )),
        )
        .route(
            "/v1/nexus/browser-agent/runs/:id",
            get(crate::routes::browser_agent::result_handler),
        )
        .route(
            "/v1/nexus/browser-agent/requests",
            get(crate::routes::browser_agent::requests_handler),
        )
        .route(
            "/v1/nexus/browser-agent/requests/update",
            post(crate::routes::browser_agent::update_handler).layer(DefaultBodyLimit::max(
                crate::routes::browser_agent::MAX_BODY_BYTES,
            )),
        )
        .route("/nexus/tools", get(tools_list_handler))
        .route("/nexus/tools/route", get(tools_route_handler))
        .route("/nexus/tools/execute", post(tools_execute_handler))
        .route("/nexus/workflows/execute", post(workflows_execute_handler))
        .route(
            "/v1/nexus/engines",
            get(crate::routes::tags::registered_engines_handler),
        )
        .route(
            "/v1/nexus/workflows",
            post(crate::routes::workflows::workflow_contract_submit_handler)
                .layer(DefaultBodyLimit::max(16 * 1024 * 1024)),
        )
        .route(
            "/v1/nexus/workflows/:job_id",
            get(crate::routes::workflows::workflow_status_handler),
        )
        .route(
            "/v1/nexus/workflows/:job_id/events",
            get(crate::routes::workflows::workflow_events_handler),
        )
        .route(
            "/v1/nexus/workflows/:job_id/tasks/:task_id/claim",
            post(crate::routes::workflows::workflow_task_claim_handler),
        )
        .route(
            "/v1/nexus/workflows/:job_id/tasks/:task_id/renew",
            post(crate::routes::workflows::workflow_lease_renew_handler),
        )
        .route(
            "/v1/nexus/workflows/:job_id/tasks/:task_id/complete",
            post(crate::routes::workflows::workflow_attempt_complete_handler),
        )
        .route(
            "/v1/nexus/workflows/leases/expire",
            post(crate::routes::workflows::workflow_leases_expire_handler),
        )
        .route(
            "/v1/nexus/workflows/:job_id/cancel",
            post(crate::routes::workflows::workflow_cancel_handler),
        )
        .route(
            "/v1/nexus/workflows/:job_id/tasks/:task_id/revoke",
            post(crate::routes::workflows::workflow_lease_revoke_handler),
        )
        .route(
            "/v1/nexus/workflows/:job_id/artifacts",
            post(crate::routes::workflows::workflow_artifact_upload_handler)
                .layer(DefaultBodyLimit::max(32 * 1024 * 1024)),
        )
        .route(
            "/v1/nexus/workflows/:job_id/artifacts/:artifact_id",
            get(crate::routes::workflows::workflow_artifact_download_handler),
        )
        .route(
            "/v1/nexus/workflows/artifacts/purge",
            post(crate::routes::workflows::workflow_artifacts_purge_handler),
        )
        .route(
            "/v1/nexus/workflows/:job_id/approvals",
            post(crate::routes::workflows::workflow_approval_grant_handler),
        )
        .route(
            "/v1/nexus/workflows/:job_id/verify",
            post(crate::routes::workflows::workflow_verify_handler),
        )
        // Ollama & OpenAI compatibility endpoints
        // SECURITY: chat routes carry pictures for vision models (base64 PNG), so they get a larger but still bounded
        // body cap than axum's 2 MB default; everything else keeps the default (CWE-400, 2026-11-30 desktop vision).
        .route(
            "/api/chat",
            post(api_chat_handler).layer(DefaultBodyLimit::max(CHAT_MAX_BODY_BYTES)),
        )
        // MPI-11: mid-prompt injection into a running `/api/chat` stream opened with `"nexus_inject": true`.
        // Same path shape as the runtime's route; the id is a 128-bit capability (see routes/inject.rs).
        .route(
            "/api/nexus/sessions/:id/inject",
            post(crate::routes::inject::inject_handler).layer(DefaultBodyLimit::max(
                crate::routes::inject::INJECT_MAX_BODY_BYTES + 64 * 1024,
            )),
        )
        .route(
            "/v1/nexus/sessions/:id/inject",
            post(crate::routes::inject::inject_handler).layer(DefaultBodyLimit::max(
                crate::routes::inject::INJECT_MAX_BODY_BYTES + 64 * 1024,
            )),
        )
        // RCR-6 follow-up: take back the last added message of a native stream (same capability id as inject;
        // no body, so the default body limit applies).
        .route(
            "/api/nexus/sessions/:id/undo",
            post(crate::routes::inject::undo_handler),
        )
        .route(
            "/v1/nexus/sessions/:id/undo",
            post(crate::routes::inject::undo_handler),
        )
        // MPX-12: authors and context feeds (owner adds / lists / revokes; authors inject with their own ids).
        .route(
            "/api/nexus/sessions/:id/authors",
            post(crate::routes::authors::add_author_handler)
                .get(crate::routes::authors::list_authors_handler),
        )
        .route(
            "/v1/nexus/sessions/:id/authors",
            post(crate::routes::authors::add_author_handler)
                .get(crate::routes::authors::list_authors_handler),
        )
        .route(
            "/api/nexus/sessions/:id/authors/:author",
            axum::routing::delete(crate::routes::authors::revoke_author_handler),
        )
        .route(
            "/v1/nexus/sessions/:id/authors/:author",
            axum::routing::delete(crate::routes::authors::revoke_author_handler),
        )
        .route(
            "/api/nexus/authors/:author/inject",
            post(crate::routes::authors::author_inject_handler).layer(DefaultBodyLimit::max(
                crate::routes::inject::MAX_INJECT_BYTES + 4 * 1024,
            )),
        )
        .route(
            "/v1/nexus/authors/:author/inject",
            post(crate::routes::authors::author_inject_handler).layer(DefaultBodyLimit::max(
                crate::routes::inject::MAX_INJECT_BYTES + 4 * 1024,
            )),
        )
        // MPX-11: rewind (edited prompt) and branch of a running native stream (capped bodies).
        .route(
            "/api/nexus/sessions/:id/rewind",
            post(crate::routes::inject::rewind_handler).layer(DefaultBodyLimit::max(
                crate::routes::inject::REWIND_MAX_BODY_BYTES,
            )),
        )
        .route(
            "/v1/nexus/sessions/:id/rewind",
            post(crate::routes::inject::rewind_handler).layer(DefaultBodyLimit::max(
                crate::routes::inject::REWIND_MAX_BODY_BYTES,
            )),
        )
        .route(
            "/api/nexus/sessions/:id/branch",
            post(crate::routes::inject::branch_handler).layer(DefaultBodyLimit::max(
                crate::routes::inject::INJECT_MAX_BODY_BYTES,
            )),
        )
        .route(
            "/v1/nexus/sessions/:id/branch",
            post(crate::routes::inject::branch_handler).layer(DefaultBodyLimit::max(
                crate::routes::inject::INJECT_MAX_BODY_BYTES,
            )),
        )
        // MPX-9: live sampling-parameter updates for a running native stream (small, capped body).
        .route(
            "/api/nexus/sessions/:id/params",
            post(crate::routes::inject::params_handler).layer(DefaultBodyLimit::max(
                crate::routes::inject::PARAMS_MAX_BODY_BYTES,
            )),
        )
        .route(
            "/v1/nexus/sessions/:id/params",
            post(crate::routes::inject::params_handler).layer(DefaultBodyLimit::max(
                crate::routes::inject::PARAMS_MAX_BODY_BYTES,
            )),
        )
        .route("/api/generate", post(api_generate_handler))
        .route(
            "/v1/chat/completions",
            post(openai_chat_completions_handler).layer(DefaultBodyLimit::max(CHAT_MAX_BODY_BYTES)),
        )
        // NXLLM N4: a swarm (pipeline-split) model served over the proxy; forwards to the runtime upstream behind
        // the management gate (routes/swarm.rs). 404 swarm_off without a runtime upstream.
        .route(
            crate::routes::swarm::SWARM_CHAT_PATH,
            post(crate::routes::swarm::swarm_chat_handler)
                .layer(DefaultBodyLimit::max(
                    crate::routes::swarm::SWARM_MAX_BODY_BYTES,
                ))
                .layer(middleware::from_fn(crate::routes::swarm::swarm_guard)),
        )
        .route("/v1/models", get(openai_models_handler))
        .route("/api/embed", post(embed_handler))
        .route("/api/tags", get(tags_handler))
        .route("/api/show", post(api_show_handler))
        .route("/api/ps", get(api_ps_handler))
        // P2P-AI profile (backend idea 13): handshake, Ollama version and pull; 404 while the profile is off.
        .route(
            "/nexus/p2p/profile",
            get(crate::p2p_profile::profile_handler),
        )
        .route("/api/version", get(crate::p2p_profile::api_version_handler))
        .route("/api/pull", post(crate::p2p_profile::api_pull_handler))
        .merge(xiv_layer_routes(Arc::clone(&xiv_layer)))
        .merge(xiv_api_shape_routes(Arc::clone(&api_shape)))
        .fallback(not_found_handler)
        .with_state(state)
        // Opt-in 9router port (crates/nexus-router9) under /r9, only with --router9 or NEXUS_ROUTER9=1 (owner rule:
        // unstable code stays opt-in). It keeps its own state and config file; the gates and CORS layers below apply
        // to it too.
        .nest_service("/r9", router9_service())
        // Opt-in SQLite-NX fourth-mode database (Domain VII, CAP-539/540) under /v1/nexus/db, only when
        // NEXUS_SQLITE_NX=1; it has its own management gate (Origin + token) and body cap.
        .nest_service("/v1/nexus/db", db_router)
        // Opt-in arm's-length ARTEX adapter under /v1/nexus/artex, only when NEXUS_ARTEX=1 (owner rule: opt-in,
        // off by default). It forwards to a developer-run ARTEX; it has its own management gate (Origin + token).
        .nest_service("/v1/nexus/artex", artex_service(artex_http))
        // Opt-in native Rust Decepticon-parity security console under /v1/nexus/decepticon (NEXUS_DECEPTICON=1).
        .nest_service("/v1/nexus/decepticon", decepticon_service())
        // Opt-in RustyFiles MCP policy & cross-platform exec under /v1/nexus/rustyfiles (NEXUS_RUSTYFILES=1).
        .nest_service("/v1/nexus/rustyfiles", rustyfiles_service())
        // Opt-in Loop Engineering / Ralph-Loop orchestrator under /v1/nexus/loop (NEXUS_LOOP_ENGINE=1).
        .nest_service("/v1/nexus/loop", loop_engine_service())
        // Fourth mode Domain XIV quality layer: idempotency keys, dry run, signed receipts, tenant namespaces, budgets and
        // traces on every route above, only when the caller sends the matching request header (see xiv_layer.rs).
        .layer(middleware::from_fn_with_state(
            xiv_layer,
            crate::xiv_layer::layer_middleware,
        ))
        // Columns 1 + 13: strict schema validation and SSE progress, outside the quality layer (opt-in headers).
        .layer(middleware::from_fn_with_state(
            Arc::clone(&api_shape),
            crate::xiv_api_shape::api_shape_middleware,
        ))
        // SECURITY: the db routes keep their management gate OUTSIDE the quality layer too, so a dry run or a replayed
        // idempotent answer is never served to a caller without the token (CWE-306); the inner gate still runs.
        .layer(middleware::from_fn(db_outer_guard))
        // SECURITY: with NEXUS_MANAGEMENT_TOKEN set every route needs it, but for a short list of model calls and of
        // routes with a secret of their own (request_gate.rs). Outside the quality layer for the same reason as above.
        .layer(middleware::from_fn(
            crate::request_gate::management_token_gate,
        ))
        // SECURITY: the profile's gate (token, allow-listed routes, fresh sessions, limits); a no-op when it is off.
        .layer(middleware::from_fn(crate::p2p_profile::profile_middleware))
        .layer(middleware::from_fn(localhost_cors_middleware))
        // Column 23: OpenAI / Ollama / MCP client headers and error shapes (outermost: maps `x-api-key` to the bearer form).
        .layer(middleware::from_fn(crate::xiv_api_shape::compat_middleware))
        // SECURITY: outermost: no request of a web page gets further than this (DNS rebinding CWE-350, cross-site
        // requests CWE-352), whatever route it names (request_gate.rs).
        .layer(middleware::from_fn_with_state(
            crate::request_gate::local_gate(),
            nexus_p2p_profile::local_gate::local_request_gate,
        ));
    // Column 13: the WebSocket multiplexer dispatches each frame through this same router.
    api_shape.set_router(app.clone());
    app
}

/// Applies the SQLite-NX and MCP-NX management gates to `/v1/nexus/db/*` and `/v1/nexus/mcp/*` before the quality layer sees the request.
async fn db_outer_guard(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    if req.uri().path().starts_with("/v1/nexus/db/") && crate::routes::db::sqlite_nx_enabled() {
        return crate::routes::db::db_guard(req, next).await;
    }
    let path = req.uri().path();
    // /v1/nexus/mcp/approvals* enforces its own separate approver token (NTI-103, NIST AC-5).
    if path.starts_with("/v1/nexus/mcp/")
        && !path.starts_with("/v1/nexus/mcp/approvals")
        && crate::routes::mcp_nx::mcp_nx_enabled()
    {
        if let Some(refusal) = crate::routes::mcp_nx::guard(req.headers()) {
            return refusal;
        }
    }
    next.run(req).await
}

/// `GET /v1/nexus/layer/{spans,metrics,stats}` of the Domain XIV quality layer on the proxy.
/// SECURITY: these describe traffic, so they need `NEXUS_MANAGEMENT_TOKEN` to be set and presented as a bearer token
/// (constant-time compare, CWE-208); with no token configured they answer 401 (fail closed, CWE-306).
fn xiv_layer_routes(layer: Arc<crate::xiv_layer::LayerState>) -> Router<AppState> {
    async fn gate(
        req: axum::extract::Request,
        next: axum::middleware::Next,
    ) -> axum::response::Response {
        let want = std::env::var("NEXUS_MANAGEMENT_TOKEN").unwrap_or_default();
        let got = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or("");
        if want.is_empty() || !token_eq(want.as_bytes(), got.as_bytes()) {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({"error": "management token required"})),
            )
                .into_response();
        }
        next.run(req).await
    }
    Router::new()
        .route("/v1/nexus/layer/spans", get(crate::xiv_layer::handle_spans))
        .route(
            "/v1/nexus/layer/metrics",
            get(crate::xiv_layer::handle_metrics),
        )
        .route("/v1/nexus/layer/stats", get(crate::xiv_layer::handle_stats))
        .route(
            "/v1/nexus/layer/events",
            get(crate::xiv_layer::handle_events),
        )
        .route(
            "/v1/nexus/layer/audit/verify",
            get(crate::xiv_layer::handle_audit_verify),
        )
        // Engine column 8: savepoint journal (opened / committed / rolled back), management token like the rest.
        .route(
            "/v1/nexus/layer/savepoints",
            get(crate::xiv_layer::handle_savepoints),
        )
        // Quality 25: cooperative cancel of a tagged in-flight request (management token, like the rest).
        .route(
            "/v1/nexus/layer/cancel",
            axum::routing::post(crate::xiv_layer::handle_cancel),
        )
        .layer(middleware::from_fn(gate))
        .with_state(layer)
}

/// `GET /v1/nexus/layer/{openapi.json,ws,api-shape/stats}` of the Domain XIV API-shape columns on the proxy.
/// SECURITY: same management-token gate as the other layer routes (constant-time compare, fail closed without a token).
fn xiv_api_shape_routes(shape: Arc<crate::xiv_api_shape::ApiShapeState>) -> Router<AppState> {
    async fn gate(
        req: axum::extract::Request,
        next: axum::middleware::Next,
    ) -> axum::response::Response {
        let want = std::env::var("NEXUS_MANAGEMENT_TOKEN").unwrap_or_default();
        let got = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or("");
        if want.is_empty() || !token_eq(want.as_bytes(), got.as_bytes()) {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({"error": "management token required"})),
            )
                .into_response();
        }
        next.run(req).await
    }
    Router::new()
        .route(
            "/v1/nexus/layer/openapi.json",
            get(crate::xiv_api_shape::handle_openapi),
        )
        .route("/v1/nexus/layer/ws", get(crate::xiv_api_shape::handle_ws))
        .route(
            "/v1/nexus/layer/api-shape/stats",
            get(crate::xiv_api_shape::handle_stats),
        )
        .layer(middleware::from_fn(gate))
        .with_state(shape)
}

/// `--router9` was given at the start.
static ROUTER9_FLAG: AtomicBool = AtomicBool::new(false);

/// Turns the 9router endpoint on for this process, as `NEXUS_ROUTER9=1` does. Call it before [`build_router`].
/// NEXUS Desktop starts the proxy without any `NEXUS_` variable of its own environment, so it uses the option.
pub fn turn_on_router9() {
    ROUTER9_FLAG.store(true, Ordering::Relaxed);
}

/// The nested 9router service: the real router with `--router9` or `NEXUS_ROUTER9=1`, else a 404 that says how to turn
/// it on.
/// SECURITY: off by default (deny by default, NIST CM-7 least functionality); a bad config file keeps it off
/// with the reason in the 404 body instead of starting with half a config (fail closed).
fn router9_service() -> Router {
    let off = |why: String| {
        Router::new().fallback(move || {
            let why = why.clone();
            async move {
                (
                    StatusCode::NOT_FOUND,
                    Json(json!({"error": why, "code": "router9_off"})),
                )
            }
        })
    };
    if ROUTER9_FLAG.load(Ordering::Relaxed)
        || std::env::var("NEXUS_ROUTER9").is_ok_and(|v| v == "1")
    {
        let path = nexus_router9::default_config_path();
        match nexus_router9::load_config(&path) {
            Ok(cfg) => nexus_router9::build_router(nexus_router9::AppState::new(cfg, Some(path))),
            Err(e) => off(format!("9router config not loaded: {e}")),
        }
    } else {
        off("9router endpoint is off; start the proxy with --router9 or NEXUS_ROUTER9=1".into())
    }
}

/// The nested ARTEX adapter service: the real router when `NEXUS_ARTEX=1`, else a 404 saying how to turn it on.
/// SECURITY: off by default (NIST CM-7); forwards only to the operator's own developer-run ARTEX endpoint.
fn artex_service(http: nexus_tls::RoutedClient) -> Router {
    if crate::routes::artex::artex_enabled() {
        crate::routes::artex::router(http)
    } else {
        crate::routes::artex::off_router(
            "ARTEX adapter is off; start the proxy with NEXUS_ARTEX=1".into(),
        )
    }
}

fn decepticon_service() -> Router {
    if crate::routes::decepticon::decepticon_enabled() {
        crate::routes::decepticon::router()
    } else {
        crate::routes::decepticon::off_router(
            "Decepticon security console is off; start the proxy with NEXUS_DECEPTICON=1".into(),
        )
    }
}

fn rustyfiles_service() -> Router {
    if crate::routes::rustyfiles::rustyfiles_enabled() {
        crate::routes::rustyfiles::router()
    } else {
        crate::routes::rustyfiles::off_router(
            "RustyFiles MCP is off; start the proxy with NEXUS_RUSTYFILES=1".into(),
        )
    }
}

fn loop_engine_service() -> Router {
    if crate::routes::loop_engine::loop_engine_enabled() {
        crate::routes::loop_engine::router()
    } else {
        crate::routes::loop_engine::off_router(
            "Loop Engineering is off; start the proxy with NEXUS_LOOP_ENGINE=1".into(),
        )
    }
}

/// The nested SQLite-NX service: the real router when `NEXUS_SQLITE_NX=1`, else a 404 saying how to turn it on.
/// Also returns the open engine (when on) so the Domain XIV savepoint participant can capture and restore it.
/// SECURITY: off by default (NIST CM-7); a database that fails to open keeps it off (fail closed).
fn db_service() -> (Router, Option<crate::routes::db::Db>) {
    if crate::routes::db::sqlite_nx_enabled() {
        match crate::routes::db::open_engine() {
            Ok(db) => (crate::routes::db::router(Arc::clone(&db)), Some(db)),
            Err(e) => (crate::routes::db::off_router(e), None),
        }
    } else {
        (
            crate::routes::db::off_router(
                "SQLite-NX is off; start the proxy with NEXUS_SQLITE_NX=1".into(),
            ),
            None,
        )
    }
}

/// Starts the reverse proxy HTTP server on the configured host and port.
pub async fn run_server(
    config: ProxyConfig,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let state = AppState::new(config.clone())?;
    state.sync_mcp_gateway_tools().await?;
    let app = build_router(state);

    // SECURITY: loopback only, unless the P2P-AI profile with its token is on (backend idea 13, NIST SC-7).
    crate::p2p_profile::check_bind(&config.host, crate::p2p_profile::active().is_some())?;
    let listener = tokio::net::TcpListener::bind((config.host.as_str(), config.port)).await?;

    // Graceful shutdown on SIGTERM / Ctrl-C (backend idea 59): in-flight requests finish first.
    // LAT-P2: TCP_NODELAY on accepted sockets so streamed chunks are not held back by Nagle / delayed ACK.
    // Same bytes; the bind policy above is unchanged.
    axum::serve(listener, app)
        .tcp_nodelay(true)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

/// Process-wide "stop now" latch fired by `POST /nexus/shutdown`; `shutdown_signal` waits on it next to the OS signals.
/// Windows has no SIGTERM, so a desktop supervisor holding only a child handle could otherwise only force-kill.
static SHUTDOWN_REQUESTED: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// Asks the proxy to stop gracefully, exactly as SIGTERM would. Safe to call more than once.
pub fn request_shutdown() {
    // `notify_one` stores a permit, so a request made before `shutdown_signal` starts waiting is not lost.
    SHUTDOWN_REQUESTED.notify_one();
}

/// Constant-time byte comparison for the management token (CWE-208).
pub(crate) fn token_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// `POST /nexus/shutdown`: cross-platform graceful stop for the supervisor.
/// SECURITY: refuses a foreign `Origin` (403, CWE-352) and, when `NEXUS_MANAGEMENT_TOKEN` is set, requires it as
/// `Authorization: Bearer <token>` or `X-Nexus-Management-Token` (401, CWE-306; NIST AC-3). The server is loopback-bound.
async fn shutdown_handler(headers: HeaderMap) -> Response {
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        if !is_allowed_localhost_origin(origin) {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "cross-origin management call refused", "code": "cross_origin_refused"})),
            )
                .into_response();
        }
    }
    let expected = std::env::var("NEXUS_MANAGEMENT_TOKEN")
        .ok()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty());
    if let Some(expected) = expected {
        let provided = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .or_else(|| {
                headers
                    .get("x-nexus-management-token")
                    .and_then(|v| v.to_str().ok())
            });
        if !provided
            .map(|t| token_eq(t.as_bytes(), expected.as_bytes()))
            .unwrap_or(false)
        {
            return (
                StatusCode::UNAUTHORIZED,
                Json(
                    json!({"error": "management token missing or invalid", "code": "unauthorized"}),
                ),
            )
                .into_response();
        }
    }
    request_shutdown();
    (
        StatusCode::ACCEPTED,
        Json(json!({"status": "shutting_down"})),
    )
        .into_response()
}

/// Resolves when the process is asked to stop: Ctrl-C (SIGINT) everywhere, SIGTERM on Unix, console close / break /
/// shutdown events on Windows, or `POST /nexus/shutdown` on every platform (backend idea 59).
/// `axum::serve(..).with_graceful_shutdown(..)` then stops accepting connections and lets in-flight requests finish
/// before the process exits, so a supervisor's stop never cuts a streamed answer or a database write in half.
/// SECURITY: an orderly stop avoids half-written state (CWE-404 improper shutdown; NIST SC-24 fail in known state).
/// If no signal handler can be installed the future never resolves, so the server keeps running as before.
pub async fn shutdown_signal() {
    let ctrl_c = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(windows)]
    let terminate = async {
        use tokio::signal::windows;
        let (b, c, d) = (
            windows::ctrl_break(),
            windows::ctrl_close(),
            windows::ctrl_shutdown(),
        );
        match (b, c, d) {
            (Ok(mut b), Ok(mut c), Ok(mut d)) => {
                tokio::select! { _ = b.recv() => {} _ = c.recv() => {} _ = d.recv() => {} }
            }
            _ => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(any(unix, windows)))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
        _ = SHUTDOWN_REQUESTED.notified() => {}
    }
    // Event-stream viewers never close by themselves; end them so the graceful shutdown can finish (idea 9).
    crate::events::end_streams();
}

#[cfg(test)]
mod gateway_registry_tests {
    use super::*;

    fn card(tool: &str) -> ToolCard {
        ToolCard {
            id: format!("server:{tool}"),
            server_name: "server".into(),
            tool_name: tool.into(),
            capability_tags: String::new(),
            one_line_purpose: "test".into(),
            compact_signature: "()".into(),
            full_schema_json: "{}".into(),
            side_effect_level: "readonly".into(),
            embedding: None,
        }
    }

    fn policies() -> HashMap<String, String> {
        [
            ("server:first".into(), "readonly".into()),
            ("server:second".into(), "readonly".into()),
        ]
        .into_iter()
        .collect()
    }

    #[test]
    fn requires_exact_complete_unique_registry_and_policy() {
        let policies = policies();
        let first = card("first");
        let second = card("second");
        assert!(validate_gateway_registry(&[second.clone(), first.clone()], &policies).is_ok());
        assert!(validate_gateway_registry(&[first.clone(), first.clone()], &policies).is_err());
        assert!(validate_gateway_registry(std::slice::from_ref(&first), &policies).is_err());
        assert!(validate_gateway_registry(&[first.clone(), card("other")], &policies).is_err());
        let mut bad = second.clone();
        bad.side_effect_level = "write".into();
        assert!(validate_gateway_registry(&[first.clone(), bad], &policies).is_err());
        let mut bad = second.clone();
        bad.server_name = "other".into();
        assert!(validate_gateway_registry(&[first.clone(), bad], &policies).is_err());
        let mut bad = second;
        bad.embedding = Some(vec![f32::NAN; 64]);
        assert!(validate_gateway_registry(&[first, bad], &policies).is_err());
    }

    #[test]
    fn rejects_ambiguous_and_invalid_policy_ids() {
        let mut p = policies();
        p.insert("Server:first".into(), "readonly".into());
        assert!(validate_gateway_policies(&p).is_err());
        assert!(!valid_gateway_tool_id("server:bad/name"));
        assert!(valid_gateway_tool_id("server:tool:part.name-1"));
    }
}

#[cfg(test)]
mod router_inspector_tests {
    use super::*;
    use crate::{FailureMemory, ProxyConfig, ToolCache, Verifier};

    #[tokio::test]
    async fn inspector_maintenance_cors_and_compat_routes_work_end_to_end() {
        assert!(is_allowed_localhost_origin("http://127.0.0.1:11438"));
        assert!(is_allowed_localhost_origin("tauri://localhost"));
        assert!(!is_allowed_localhost_origin("https://evil.example.com"));

        let store = Arc::new(NexusStore::open_in_memory().unwrap());
        store
            .upsert_tool_cards(&[ToolCard {
                id: "repo:search".to_string(),
                server_name: "repo".to_string(),
                tool_name: "search".to_string(),
                capability_tags: "code,grep,search".to_string(),
                one_line_purpose: "Search source files by symbol".to_string(),
                compact_signature: "search(query)".to_string(),
                full_schema_json: "{}".to_string(),
                side_effect_level: "readonly".to_string(),
                embedding: None,
            }])
            .unwrap();
        store
            .upsert_task_node(&nexus_store::TaskNode {
                id: "goal_1".to_string(),
                session_id: "sess_insp".to_string(),
                node_type: "Goal".to_string(),
                status: "active".to_string(),
                summary: "Verify inspector routes".to_string(),
                provenance_id: None,
            })
            .unwrap();

        let state = AppState {
            config: ProxyConfig {
                mock_ollama: true,
                ..ProxyConfig::default()
            },
            store: Arc::clone(&store),
            airlock: Arc::new(Airlock::with_threshold(10)),
            cache: Arc::new(ToolCache::new()),
            failure_memory: Arc::new(FailureMemory::new()),
            verifier: Arc::new(Verifier::new()),
            http_client: nexus_tls::RoutedClient::new(|b| b).unwrap(),
            mcp_gateway: None,
            vision_cache: Arc::new(RwLock::new(HashMap::new())),
            runtime_tuning: Default::default(),
            offline_policy: Arc::new(RwLock::new(crate::offline::ProxyOfflinePolicy::default())),
        };

        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = nexus_tls::http_client();

        // 1. CORS allow-list header check
        let cors_resp = client
            .get(format!("{base}/nexus/tools"))
            .header("Origin", "http://127.0.0.1:11438")
            .send()
            .await
            .unwrap();
        assert_eq!(cors_resp.status(), StatusCode::OK);
        assert_eq!(
            cors_resp
                .headers()
                .get("access-control-allow-origin")
                .unwrap(),
            "http://127.0.0.1:11438"
        );
        let tools_json: serde_json::Value = cors_resp.json().await.unwrap();
        assert_eq!(tools_json["count"], 1);

        // 2. GET /nexus/tools/route
        let route_json: serde_json::Value = client
            .get(format!("{base}/nexus/tools/route?q=search&top_k=3"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(route_json["results"][0]["card"]["id"], "repo:search");

        // 3. POST /nexus/airlock/ingest -> GET /nexus/artifacts -> POST /nexus/airlock/query
        let long_payload = (1..=40)
            .map(|i| format!("line_{i}: diagnostic payload entry {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let ingest_json: serde_json::Value = client
            .post(format!("{base}/nexus/airlock/ingest"))
            .json(&json!({
                "tool_name": "test:log",
                "payload": long_payload,
                "ttl": 100
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let art_id = ingest_json["artifact_id"].as_str().unwrap().to_string();

        let arts_json: serde_json::Value = client
            .get(format!("{base}/nexus/artifacts?limit=10"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(arts_json["count"].as_u64().unwrap() >= 1);

        let query_json: serde_json::Value = client
            .post(format!("{base}/nexus/airlock/query"))
            .json(&json!({
                "artifact_id": art_id,
                "query": "lines:1-2"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(query_json["matched_content"]
            .as_str()
            .unwrap()
            .contains("line_1"));

        // 4. GET /nexus/graph + GET /nexus/state/details + POST /nexus/state/prune
        let graph_json: serde_json::Value = client
            .get(format!("{base}/nexus/graph?session_id=sess_insp"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(graph_json["nodes"][0]["id"], "goal_1");

        let details_json: serde_json::Value = client
            .get(format!("{base}/nexus/state/details"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(details_json["database"]["page_count"].as_u64().unwrap() > 0);
        assert!(details_json["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s == "sess_insp"));

        let prune_json: serde_json::Value = client
            .post(format!("{base}/nexus/state/prune"))
            .json(&json!({ "now_ms": 999999 }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(prune_json["pruned_artifacts"], 1);

        // 5. OpenAI / Ollama compatibility routes
        let models_json: serde_json::Value = client
            .get(format!("{base}/v1/models"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(models_json["object"], "list");

        let gen_resp = client
            .post(format!("{base}/api/generate"))
            .json(&json!({ "model": "llama3.2", "prompt": "Hello generate", "stream": false }))
            .send()
            .await
            .unwrap();
        assert_eq!(gen_resp.status(), StatusCode::OK);
        assert!(gen_resp.headers().contains_key("x-nexus-prefix-hash"));

        let show_json: serde_json::Value = client
            .post(format!("{base}/api/show"))
            .json(&json!({ "model": "llama3.2" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(show_json["nexus_execution_mode"], "mock");

        let ps_json: serde_json::Value = client
            .get(format!("{base}/api/ps"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ps_json["models"], json!([]));

        // 6. GET & POST /nexus/config live middleware tuning
        let cfg_get: serde_json::Value = client
            .get(format!("{base}/nexus/config"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(cfg_get["ok"], true);
        assert!(cfg_get["tuning"]["token_budget"].as_u64().unwrap() >= 64);

        let bad_cfg = client
            .post(format!("{base}/nexus/config"))
            .json(&json!({ "token_budget": 10 }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_cfg.status(), StatusCode::BAD_REQUEST);

        let cfg_post: serde_json::Value = client
            .post(format!("{base}/nexus/config"))
            .json(&json!({
                "token_budget": 1024,
                "airlock_threshold": 320,
                "top_k_tools": 8,
                "episodic_recall_budget_tokens": 512,
                "active_model_mode": "mamba_hybrid",
                "quality_tier": "high",
                "semantic_cache_enabled": true,
                "vision_dedup_enabled": false,
                "failure_loop_guard": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(cfg_post["tuning"]["token_budget"], 1024);
        assert_eq!(cfg_post["tuning"]["airlock_threshold"], 320);
        assert_eq!(cfg_post["tuning"]["top_k_tools"], 8);
        assert_eq!(cfg_post["tuning"]["episodic_recall_budget_tokens"], 512);
        assert_eq!(cfg_post["tuning"]["active_model_mode"], "mamba_hybrid");
        assert_eq!(cfg_post["tuning"]["quality_tier"], "high");
        assert_eq!(cfg_post["tuning"]["vision_dedup_enabled"], false);
        assert_eq!(cfg_post["tuning"]["failure_loop_guard"], false);

        let cfg_reset: serde_json::Value = client
            .post(format!("{base}/nexus/config/reset"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(cfg_reset["reset"], true);
        assert_eq!(cfg_reset["tuning"]["episodic_recall_budget_tokens"], 256);
        assert_eq!(cfg_reset["tuning"]["failure_loop_guard"], true);
        assert_eq!(cfg_reset["tuning"]["vision_dedup_enabled"], true);

        server_task.abort();
    }
}

/// Telemetry sink for the quality layer in the proxy: forwards to the nexus-store bus (switched on here; off by default).
fn xiv_layer_telemetry(topic: &str, id: &str, value_ms: f64, done: bool) {
    nexus_store::telemetry::enable(true);
    nexus_store::telemetry::publish(
        topic,
        id,
        nexus_store::telemetry::TelemetryKind::Progress,
        value_ms,
        None,
        done,
    );
}

#[cfg(test)]
mod tests {
    use super::upstream_timeout;

    #[test]
    fn upstream_timeout_reads_units_and_refuses_other_kinds() {
        assert_eq!(upstream_timeout("30"), Ok(30));
        assert_eq!(upstream_timeout("5min"), Ok(300));
        for bad in ["0", "2h", "5GiB", "5tok/s", "-1", ""] {
            let e = upstream_timeout(bad).unwrap_err();
            assert!(e.starts_with("NEXUS_UPSTREAM_TIMEOUT_SECS: "), "{bad}: {e}");
        }
    }
}
