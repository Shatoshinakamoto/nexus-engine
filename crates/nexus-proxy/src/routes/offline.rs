// =============================================================================
// File: crates/nexus-proxy/src/routes/offline.rs
// Purpose: The proxy's offline switch endpoints (`UNX-SEC-13`, `UNX-SR-18`):
//          `GET /nexus/offline` reports the policy (readable through the API,
//          including the blocked-attempt counter) and `POST /nexus/offline`
//          flips the booleans. Field names mirror the runtime's
//          `OfflinePolicyState` so one owner configuration drives both.
// Security controls:
//   - CWE-20: the POST body carries exactly two booleans; nothing else is
//     parsed, nothing is clamped.
//   - The policy change is announced on the event stream with booleans only
//     (no tokens, no URLs) per the event-stream rules (CWE-200/532).
// =============================================================================

use axum::extract::State;
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;

use crate::error::ProxyError;
use crate::server::AppState;

/// Body of `POST /nexus/offline` - two booleans, nothing else.
#[derive(Debug, Clone, Copy, Deserialize)]
pub struct UpdateProxyOfflineRequest {
    pub offline_mode: bool,
    #[serde(default)]
    pub allow_lan_p2p: bool,
}

/// `GET /nexus/offline` handler.
pub async fn offline_get_handler(
    State(state): State<AppState>,
) -> Result<impl IntoResponse, ProxyError> {
    Ok(Json(state.offline_policy.read().await.clone()))
}

/// `POST /nexus/offline` handler.
pub async fn offline_post_handler(
    State(state): State<AppState>,
    Json(req): Json<UpdateProxyOfflineRequest>,
) -> Result<impl IntoResponse, ProxyError> {
    let mut policy = state.offline_policy.write().await;
    policy.offline_mode = req.offline_mode;
    policy.allow_lan_p2p = req.allow_lan_p2p;
    crate::events::offline_policy_changed(policy.offline_mode, policy.allow_lan_p2p);
    Ok(Json(policy.clone()))
}
