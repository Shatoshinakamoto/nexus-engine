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
///
/// SECURITY: unknown fields are refused (CWE-20). A misspelt `allow_lan_p2p` was dropped before, so a caller could
/// believe that a network rule was set when it was not (RRB-037).
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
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

#[cfg(test)]
mod tests {
    use super::*;

    /// RRB-037: exactly the two documented fields; anything else is an error, not a silent default.
    #[test]
    fn the_body_takes_two_booleans_and_nothing_else() {
        let parse = |s: &str| serde_json::from_str::<UpdateProxyOfflineRequest>(s);
        let ok = parse(r#"{"offline_mode": true}"#).unwrap();
        assert!(ok.offline_mode && !ok.allow_lan_p2p);
        assert!(
            parse(r#"{"offline_mode": false, "allow_lan_p2p": true}"#)
                .unwrap()
                .allow_lan_p2p
        );
        for bad in [
            r#"{}"#,
            r#"{"allow_lan_p2p": true}"#,
            r#"{"offline_mode": "yes"}"#,
            r#"{"offline_mode": true, "allow_lan": true}"#,
            r#"{"offline_mode": true, "offline_mode": false}"#,
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
