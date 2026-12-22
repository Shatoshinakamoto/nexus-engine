//! File: crates/nexus-runtime/src/swarm_api.rs
//!
//! Purpose: the runtime side of the peer swarm settings (plan task `SWM-5`): where the settings file and the node
//! key live, the HTTP routes the desktop uses, and helpers shared with the `nexus-runtime swarm` CLI.
//!
//! Routes:
//! - `GET  /v1/nexus/swarm/status`: effective state (on / off / killed), node id if a key exists, counts.
//! - `GET  /v1/nexus/swarm/settings`: the settings, the consent text and version (no trusted-peer ids, only count).
//! - `POST /v1/nexus/swarm/settings` (management token): change listed switches; turning on needs the consent
//!   version in the same request.
//! - `POST /v1/nexus/swarm/kill` (management token): off now and saved off.
//!
//! Inputs/outputs and trust boundaries: HTTP bodies are untrusted (`deny_unknown_fields`, typed values); the
//! settings file is local. Lists that widen exposure (STUN servers, rendezvous, trusted peers, port, caps) can only
//! be changed from the local CLI, never over HTTP (least privilege, NIST AC-6).
//!
//! Security controls:
//! - CWE-306 / NIST AC-3: POST routes are management routes (`/v1/nexus/swarm/` in `MANAGEMENT_PREFIXES`).
//! - Consent (`SWM-D3`): `enabled: true` is accepted only with `accept_consent` equal to the current version, or
//!   when the stored consent is already current.
//! - NIST AU-2 / CWE-117: every exposure change and kill is recorded as a sanitized security event.
//! - Fail closed: an unreadable or invalid settings file reads as "off" and refuses changes until fixed locally.
//! - GET views never create a key and never return file paths (CWE-200).
//!
//! Dependencies: nexus-swarm (settings, identity), axum, serde.

use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use nexus_swarm::settings::{
    self as ss, kill, Scope, SwarmSettings, CONSENT_TEXT, CONSENT_VERSION,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::server::RuntimeAppState;

/// Environment variable overriding the settings file location.
pub const ENV_SETTINGS: &str = "NEXUS_SWARM_SETTINGS";

/// Settings file: `NEXUS_SWARM_SETTINGS`, else `swarm.json` in the per-user NEXUS folder (next to the growth limits:
/// `%APPDATA%\nexus`, `~/.config/nexus`).
pub fn default_settings_path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os(ENV_SETTINGS) {
        if !p.is_empty() {
            return Some(PathBuf::from(p));
        }
    }
    Some(
        crate::growth_limits::default_policy_path()?
            .parent()?
            .join("swarm.json"),
    )
}

/// Node key: `swarm/identity.pk8` next to the settings file.
pub fn identity_path(settings_path: &std::path::Path) -> PathBuf {
    settings_path
        .parent()
        .map(|p| p.join("swarm").join("identity.pk8"))
        .unwrap_or_else(|| PathBuf::from("identity.pk8"))
}

/// The node id if a key exists (never creates one).
pub fn existing_node_id(settings_path: &std::path::Path) -> Option<String> {
    let p = identity_path(settings_path);
    p.exists()
        .then(|| {
            nexus_swarm::identity::NodeIdentity::load(&p)
                .ok()
                .map(|i| i.node_id())
        })
        .flatten()
}

/// A view of the settings safe to show on a local page.
pub fn settings_view(s: &SwarmSettings) -> Value {
    json!({
        "enabled": s.enabled,
        "consent_accepted_version": s.consent_version,
        "lan_listen": s.lan_listen,
        "seed": s.seed,
        "share_nxn": s.share_nxn,
        "share_nxu": s.share_nxu,
        "share_diag": s.share_diag,
        "share_community": s.share_community,
        "share_ipfs": s.share_ipfs,
        "share_bench": s.share_bench,
        "inference": {"enabled": s.inference.enabled, "peers": s.inference.peers},
        "training": {"enabled": s.training.enabled, "peers": s.training.peers},
        "stun_servers": s.stun_servers,
        "rendezvous": s.rendezvous,
        "trusted_peers_count": s.trusted_peers.len(),
        "port": s.port,
        "max_disk_mb": s.max_disk_mb,
        "max_upload_kbps": s.max_upload_kbps,
    })
}

/// The effective state, shared by the route and the CLI.
pub fn status_view(path: Option<&std::path::Path>) -> Value {
    let Some(path) = path else {
        return json!({"ok": false, "state": "off", "error": "no settings location"});
    };
    let loaded = ss::load(path);
    let (state, error) = match &loaded {
        Err(e) => ("off", Some(e.clone())),
        Ok(_) if kill::is_engaged() => ("killed", None),
        Ok(s) if s.switches(false).enabled => ("on", None),
        Ok(_) => ("off", None),
    };
    let s = loaded.unwrap_or_default();
    json!({
        "ok": error.is_none(),
        "state": state,
        "error": error,
        "kill_engaged": kill::is_engaged(),
        "lan_listen": s.lan_listen,
        "node_id": existing_node_id(path),
        // The live manager view (SWM-9) is added by the HTTP route; the CLI only reads the file.
        "networking": "not started",
        "peers": 0,
        "swarms": [],
        "public_address": Value::Null,
    })
}

/// `GET /v1/nexus/swarm/status`.
pub async fn handle_status(State(_state): State<Arc<RuntimeAppState>>) -> Json<Value> {
    let path = default_settings_path();
    let mut v = tokio::task::spawn_blocking(move || status_view(path.as_deref()))
        .await
        .unwrap_or_else(|_| json!({"ok": false}));
    // SWM-9: peers, swarms and the redacted public address come from the running manager.
    crate::swarm_node::add_live_status(&mut v);
    Json(v)
}

/// `GET /v1/nexus/swarm/settings`.
pub async fn handle_settings_get(State(_state): State<Arc<RuntimeAppState>>) -> Json<Value> {
    let path = default_settings_path();
    let v = tokio::task::spawn_blocking(move || {
        let consent = json!({"version": CONSENT_VERSION, "text": CONSENT_TEXT});
        match path.as_deref().map(ss::load) {
            None => json!({"ok": false, "error": "no settings location", "consent": consent}),
            Some(Err(e)) => json!({"ok": false, "error": e, "consent": consent}),
            Some(Ok(s)) => json!({"ok": true, "settings": settings_view(&s), "consent": consent, "kill_engaged": kill::is_engaged()}),
        }
    })
    .await
    .unwrap_or_else(|_| json!({"ok": false, "error": "internal"}));
    Json(v)
}

/// Body of `POST /v1/nexus/swarm/settings`: only these switches can change over HTTP.
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct SettingsChange {
    pub enabled: Option<bool>,
    /// Must equal the current consent version when turning the swarm on.
    pub accept_consent: Option<u32>,
    pub lan_listen: Option<bool>,
    pub seed: Option<bool>,
    pub share_nxn: Option<bool>,
    pub share_nxu: Option<bool>,
    /// DIAG-6: share the redacted public diagnostics report (public to every authenticated peer).
    pub share_diag: Option<bool>,
    /// CSH-10: seed and fetch community share packages.
    pub share_community: Option<bool>,
    /// CSH-20: allow public IPFS for community packages.
    pub share_ipfs: Option<bool>,
    /// NBS-34: pass benchmark records on to peers and collect theirs (needs `share_community`).
    pub share_bench: Option<bool>,
    pub inference_enabled: Option<bool>,
    pub inference_peers: Option<Scope>,
    pub training_enabled: Option<bool>,
    pub training_peers: Option<Scope>,
}

/// Apply a change to settings; returns the security-event causes it implies.
///
/// # Errors
/// A fixed text when turning on without the current consent.
pub fn apply_change(
    s: &mut SwarmSettings,
    c: &SettingsChange,
) -> Result<Vec<&'static str>, String> {
    let mut events = Vec::new();
    if let Some(v) = c.accept_consent {
        if v != CONSENT_VERSION {
            return Err(format!(
                "consent version {v} is not the current version {CONSENT_VERSION}"
            ));
        }
        s.consent_version = v;
        events.push("consent-accepted");
    }
    if let Some(on) = c.enabled {
        if on && s.consent_version != CONSENT_VERSION {
            return Err(format!("turning the swarm on needs \"accept_consent\": {CONSENT_VERSION} (read the consent text first)"));
        }
        if on != s.enabled {
            events.push(if on {
                "swarm-enabled"
            } else {
                "swarm-disabled"
            });
        }
        s.enabled = on;
    }
    let mut set = |field: &mut bool, v: Option<bool>, on: &'static str, off: &'static str| {
        if let Some(v) = v {
            if *field != v {
                events.push(if v { on } else { off });
            }
            *field = v;
        }
    };
    set(
        &mut s.lan_listen,
        c.lan_listen,
        "lan-listen-on",
        "lan-listen-off",
    );
    set(&mut s.seed, c.seed, "seed-on", "seed-off");
    set(
        &mut s.share_nxn,
        c.share_nxn,
        "share-nxn-on",
        "share-nxn-off",
    );
    set(
        &mut s.share_nxu,
        c.share_nxu,
        "share-nxu-on",
        "share-nxu-off",
    );
    // SECURITY: an exposure change, recorded like the other share switches (NIST AU-2).
    set(
        &mut s.share_diag,
        c.share_diag,
        "share-diag-on",
        "share-diag-off",
    );
    // SECURITY: both let community packages leave or reach this computer, so both are recorded (NIST AU-2).
    set(
        &mut s.share_community,
        c.share_community,
        "share-community-on",
        "share-community-off",
    );
    set(
        &mut s.share_ipfs,
        c.share_ipfs,
        "share-ipfs-on",
        "share-ipfs-off",
    );
    set(
        &mut s.share_bench,
        c.share_bench,
        "share-bench-on",
        "share-bench-off",
    );
    set(
        &mut s.inference.enabled,
        c.inference_enabled,
        "inference-on",
        "inference-off",
    );
    set(
        &mut s.training.enabled,
        c.training_enabled,
        "training-on",
        "training-off",
    );
    if let Some(p) = c.inference_peers {
        if p != s.inference.peers {
            events.push(if p == Scope::All {
                "inference-peers-all"
            } else {
                "inference-peers-trusted"
            });
        }
        s.inference.peers = p;
    }
    if let Some(p) = c.training_peers {
        if p != s.training.peers {
            events.push(if p == Scope::All {
                "training-peers-all"
            } else {
                "training-peers-trusted"
            });
        }
        s.training.peers = p;
    }
    Ok(events)
}

/// Record swarm exposure changes as security events (NIST AU-2).
pub fn record_events(events: &[&str]) {
    for cause in events {
        crate::security_events::record(
            crate::security_events::EventKind::ExposureChange,
            "swarm",
            cause,
            "",
        );
    }
}

/// `POST /v1/nexus/swarm/settings` (management token).
pub async fn handle_settings_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(change): Json<SettingsChange>,
) -> Response {
    let path = default_settings_path();
    let res = tokio::task::spawn_blocking(
        move || -> Result<(Value, Vec<&'static str>), (StatusCode, String)> {
            let path = path.ok_or((StatusCode::CONFLICT, "no settings location".to_string()))?;
            let mut s = ss::load(&path).map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e))?;
            let events =
                apply_change(&mut s, &change).map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e))?;
            ss::save(&path, &s).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
            if change.enabled == Some(true) {
                kill::release();
            }
            if change.enabled == Some(false) {
                kill::engage();
            }
            Ok((json!({"ok": true, "settings": settings_view(&s)}), events))
        },
    )
    .await
    .unwrap_or_else(|_| Err((StatusCode::INTERNAL_SERVER_ERROR, "internal".into())));
    match res {
        Ok((v, events)) => {
            record_events(&events);
            // SWM-9: start or stop the swarm to match (in the background: STUN can take seconds).
            tokio::spawn(crate::swarm_node::reconcile(state.models_dir.clone()));
            Json(v).into_response()
        }
        Err((code, e)) => (code, Json(json!({"ok": false, "error": e}))).into_response(),
    }
}

/// Turn the swarm off now and save it off. Used by the route and the CLI.
pub fn kill_now(path: Option<&std::path::Path>) -> Result<(), String> {
    // SECURITY: stop in-process activity first, even if the file cannot be written (fail safe).
    kill::engage();
    let path = path.ok_or("no settings location")?;
    let mut s = ss::load(path).unwrap_or_default();
    s.enabled = false;
    ss::save(path, &s)?;
    record_events(&["kill-switch"]);
    Ok(())
}

/// `POST /v1/nexus/swarm/kill` (management token).
pub async fn handle_kill(State(_state): State<Arc<RuntimeAppState>>) -> Response {
    let path = default_settings_path();
    let res = tokio::task::spawn_blocking(move || kill_now(path.as_deref())).await;
    // SECURITY: the kill switch already stopped every manager task; this drops the manager itself at once, without
    // waiting for a start that may be running STUN (SWM-D3, NIST SC-24).
    crate::swarm_node::stop_now();
    match res {
        Ok(Ok(())) => Json(json!({"ok": true, "state": "killed"})).into_response(),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"ok": false, "state": "killed", "error": e})),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"ok": false, "error": "internal"})),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn change_rules() {
        let mut s = SwarmSettings::default();
        assert!(apply_change(
            &mut s,
            &SettingsChange {
                enabled: Some(true),
                ..Default::default()
            }
        )
        .is_err());
        assert!(!s.enabled);
        assert!(apply_change(
            &mut s,
            &SettingsChange {
                enabled: Some(true),
                accept_consent: Some(CONSENT_VERSION + 1),
                ..Default::default()
            }
        )
        .is_err());
        let ev = apply_change(
            &mut s,
            &SettingsChange {
                enabled: Some(true),
                accept_consent: Some(CONSENT_VERSION),
                inference_enabled: Some(true),
                inference_peers: Some(Scope::All),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(s.enabled && s.inference.enabled && s.inference.peers == Scope::All);
        assert_eq!(
            ev,
            vec![
                "consent-accepted",
                "swarm-enabled",
                "inference-on",
                "inference-peers-all"
            ]
        );
        assert!(s.validate().is_ok());
        // Unknown keys are refused by the body type.
        assert!(serde_json::from_str::<SettingsChange>(r#"{"trusted_peers":["x"]}"#).is_err());
        assert!(serde_json::from_str::<SettingsChange>(r#"{"stun_servers":["evil:1"]}"#).is_err());
        assert!(
            serde_json::from_str::<SettingsChange>(r#"{"inference_peers":"everyone"}"#).is_err()
        );
    }
}
