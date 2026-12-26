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
//! - CWE-732 (SWM-20): a settings folder outside the usual place is made readable by its owner only when it is new.
//! - GET views never create a key and never return file paths (CWE-200).
//!
//! Dependencies: nexus-swarm (settings, identity), nexus-pq-sign (private folders), axum, serde.

use std::path::{Path, PathBuf};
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

/// Settings file: `NEXUS_SWARM_SETTINGS`, else [`usual_settings_path`]. NEXUS Desktop sets the variable for a copy
/// started with `--nexus-data-dir` (SWM-20), so such a copy has a swarm folder and a node identity of its own.
pub fn default_settings_path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os(ENV_SETTINGS) {
        if !p.is_empty() {
            return Some(PathBuf::from(p));
        }
    }
    usual_settings_path()
}

/// `swarm.json` in the per-user NEXUS folder (next to the growth limits: `%APPDATA%\nexus`, `~/.config/nexus`).
fn usual_settings_path() -> Option<PathBuf> {
    Some(
        crate::growth_limits::default_policy_path()?
            .parent()?
            .join("swarm.json"),
    )
}

/// Makes the folder of a settings file that is not in the usual place, readable by its owner only, when it does not
/// exist yet. Does nothing for the usual folder and for a folder that exists: those keep their permissions.
///
/// Called before anything is written there: at the start of the server and before the settings are saved.
///
/// # Errors
/// A fixed text without the path when the folder cannot be made, or cannot be made private (then it is removed
/// again, so nothing is left that looks usable).
///
/// # Security
/// `NEXUS_SWARM_SETTINGS` and `--settings` may name any place, for example a second drive on Windows, where new
/// folders usually let every signed-in account read and change what is in them. This folder decides whether this
/// computer is in the swarm and which peers it trusts, and holds the node key and the saved hub key, so nobody else
/// may read or write in it (CWE-732, CWE-276, NIST AC-3). Everything made inside inherits this on Windows.
pub fn prepare_settings_folder(settings_path: &Path) -> Result<(), String> {
    if usual_settings_path().as_deref() == Some(settings_path) {
        return Ok(());
    }
    let Some(dir) = settings_path
        .parent()
        .filter(|d| !d.as_os_str().is_empty() && !d.exists())
    else {
        return Ok(());
    };
    std::fs::create_dir_all(dir)
        .map_err(|_| "swarm settings: the folder could not be created".to_string())?;
    nexus_pq_sign::key_file::lock_new_dir(dir, false).map_err(|_| {
        let _ = std::fs::remove_dir(dir);
        "swarm settings: the folder could not be made private".to_string()
    })
}

/// Saves the settings; a new folder outside the usual place is made private first.
///
/// # Errors
/// Those of [`prepare_settings_folder`] and of the settings writer.
pub fn save_settings(path: &Path, s: &SwarmSettings) -> Result<(), String> {
    prepare_settings_folder(path)?;
    ss::save(path, s)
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

/// What `swarm grants ...` adds to its answer when the saved settings refuse every grant although nobody switched
/// grants off: the post-quantum requirement is on (setting or `NEXUS_REQUIRE_PQ`) and no ML-DSA-65 key is pinned.
///
/// # Security
/// A fixed text, no key material (CWE-200). It only explains the refusal; `grant::verify_with_policy` decides it.
pub fn grants_note(s: &SwarmSettings) -> Option<&'static str> {
    (s.grant_require_pq() && s.grants.pq_issuers.is_empty()).then_some(
        "post-quantum signatures are required but no ML-DSA-65 issuer key is pinned, so every \
         grant is refused; pin the key id of your gateway with: swarm grants add-pq <key_id>",
    )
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
        "share_distil": s.share_distil,
        "inference": {"enabled": s.inference.enabled, "peers": s.inference.peers},
        "training": {"enabled": s.training.enabled, "peers": s.training.peers},
        "stun_servers": s.stun_servers,
        "rendezvous": s.rendezvous,
        "trusted_peers_count": s.trusted_peers.len(),
        "port": s.port,
        "max_disk_mb": s.max_disk_mb,
        "max_upload_kbps": s.max_upload_kbps,
        // NTI-106 / CCR-2: grant switches and pinned issuer counts only (never issuer keys, CWE-200).
        "grants": {
            "accept": s.grants.accept,
            "own_peering": s.grants.own_peering,
            "require_pq": s.grants.require_pq,
            "issuers_count": s.grants.issuers.len(),
            "pq_issuers_count": s.grants.pq_issuers.len(),
        },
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
    /// DST-9: pass training records on to peers and collect theirs (needs `share_community`).
    pub share_distil: Option<bool>,
    pub inference_enabled: Option<bool>,
    pub inference_peers: Option<Scope>,
    pub training_enabled: Option<bool>,
    pub training_peers: Option<Scope>,
    /// NTI-106 / CCR-2: swarm grant switches exposed in Desktop settings (issuer keys stay CLI-pinned).
    pub grants_accept: Option<bool>,
    pub grants_own_peering: Option<bool>,
    pub grants_require_pq: Option<bool>,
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
        &mut s.share_distil,
        c.share_distil,
        "share-distil-on",
        "share-distil-off",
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
    set(
        &mut s.grants.accept,
        c.grants_accept,
        "grants-accept-on",
        "grants-accept-off",
    );
    set(
        &mut s.grants.own_peering,
        c.grants_own_peering,
        "grants-own-peering-on",
        "grants-own-peering-off",
    );
    set(
        &mut s.grants.require_pq,
        c.grants_require_pq,
        "grants-require-pq-on",
        "grants-require-pq-off",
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
            save_settings(&path, &s).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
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
    save_settings(path, &s)?;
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
        // NTI-106 / CCR-2: grant switches apply and record audit events; issuer keys stay hidden.
        let gev = apply_change(
            &mut s,
            &SettingsChange {
                grants_accept: Some(true),
                grants_own_peering: Some(true),
                grants_require_pq: Some(true),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(s.grants.accept && s.grants.own_peering && s.grants.require_pq);
        assert_eq!(
            gev,
            vec![
                "grants-accept-on",
                "grants-own-peering-on",
                "grants-require-pq-on"
            ]
        );
        let view = settings_view(&s);
        assert_eq!(view["grants"]["require_pq"], true);
        assert_eq!(view["grants"]["issuers_count"], 0);
        assert_eq!(view["grants"]["pq_issuers_count"], 0);
        assert!(view["grants"].get("issuers").is_none());
        assert!(view["grants"].get("pq_issuers").is_none());
        // The requirement without a pinned ML-DSA key refuses every grant, and the command says so until one is pinned.
        assert!(grants_note(&s).is_some_and(|n| n.contains("every grant is refused")));
        s.grants.pq_issuers.push("0123456789abcdef".into());
        assert_eq!(grants_note(&s), None);
        assert!(serde_json::from_str::<SettingsChange>(r#"{"grants_pq_issuers":["aa"]}"#).is_err());
    }

    /// SWM-20: a settings folder that does not exist yet is made for its owner only, and the swarm there starts like
    /// a fresh install; a folder that exists keeps its permissions.
    #[test]
    fn a_new_settings_folder_is_private_and_starts_switched_off() {
        let d = std::env::temp_dir().join(format!("nexus-swarm-own-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let own = d.join("copy").join("peer-swarm").join("swarm.json");
        // Looking makes nothing.
        assert_eq!(status_view(Some(&own))["state"], "off");
        assert!(!d.join("copy").exists());
        prepare_settings_folder(&own).unwrap();
        assert!(own.parent().unwrap().is_dir() && !own.exists());
        let s = ss::load(&own).unwrap();
        assert!(!s.enabled && s.consent_version == 0, "nobody accepted here");
        assert_eq!(existing_node_id(&own), None);
        save_settings(&own, &s).unwrap();
        assert!(own.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(own.parent().unwrap()), 0o700, "for its owner only");
            // A folder the person made keeps its permissions.
            let theirs = d.join("theirs");
            std::fs::create_dir(&theirs).unwrap();
            std::fs::set_permissions(&theirs, std::fs::Permissions::from_mode(0o750)).unwrap();
            save_settings(&theirs.join("swarm.json"), &s).unwrap();
            assert_eq!(mode(&theirs), 0o750);
        }
        // A file in the way is an error, not a panic, and a name without a folder is left to the writer.
        std::fs::write(d.join("file"), b"x").unwrap();
        assert!(prepare_settings_folder(&d.join("file").join("sub").join("swarm.json")).is_err());
        assert!(prepare_settings_folder(Path::new("swarm.json")).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }
}
