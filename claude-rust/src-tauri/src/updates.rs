//! File: claude-rust/src-tauri/src/updates.rs
//!
//! Purpose: the shell side of in-app updates (plan section 10.4; feature page docs/features/claude-desktop.md,
//! "Updates"). [`TauriUpdates`] implements the core's `UpdatePort` with tauri-plugin-updater: it asks the update
//! feed named in the embedded `plugins.updater` config, keeps the one `Update` the feed offered, and on the core's
//! say-so (after the person's native confirmation) downloads it, checks its minisign signature and installs it.
//! Inputs: the embedded updater config (public key and https feed, set at package time by
//!         scripts/package.mjs --update-pubkey/--update-endpoint); the feed's answer and package (untrusted).
//! Outputs: `UpdateInfo` for the core; an installed package.
//! Security:
//!  - [`configured`] decides whether the plugin is registered at all: it needs a minisign public key and only
//!    https endpoints, and refuses the plugin's "dangerous" switches (fail closed, CWE-319, CWE-295, CWE-494).
//!  - `requireSignedVersion` must be on: the signature then also covers the version, so a feed cannot pair a new
//!    version number with an old, validly signed package (downgrade; CWE-757).
//!  - The window has no updater permission (capabilities/main.json grants none), so only this code, behind the
//!    core's privacy switch and confirmation, can reach the updater (CWE-749).
//!  - Install takes only the version the last check offered and refuses a package URL that is not https.
//!  - Linux .deb and .rpm installs are refused: the plugin would run pkexec or ask for the person's password
//!    through zenity or kdialog and sudo, which this app does not do (CWE-522, CWE-250). The person updates those
//!    through the system's package manager; an AppImage updates in place.
//!  - The Windows installer ends this process; the app's quit sequence (stop chats, downloads and services, flush
//!    logs) runs first through `before_install`, and the installer does not restart the app.
//!
//! Dependencies: tauri-plugin-updater 2.14.1 (rustls), tauri 2.12.7, claude-rust-core.

use std::sync::Arc;
use std::time::Duration;

use claude_rust_core::approvals::BoxFuture;
use claude_rust_core::updates::{UpdateInfo, UpdatePort};
use serde_json::Value;
use tauri::{AppHandle, Runtime};
use tauri_plugin_updater::{Update, UpdaterExt};

/// Longest wait for the feed's answer.
const CHECK_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest wait for the whole package download.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// Runs before the package is installed (the app's quit sequence on Windows).
pub type BeforeInstall = Arc<dyn Fn() -> BoxFuture<()> + Send + Sync>;

/// True when the embedded config sets the updater up safely: a public key, at least one endpoint, every endpoint
/// https, `requireSignedVersion` on, and none of the plugin's "dangerous" or downgrade switches.
/// SECURITY: anything less and the plugin is not registered, so nothing is ever contacted (fail closed).
/// @param plugins the `plugins` object of the embedded tauri.conf.json (or null).
pub fn configured(plugins: &Value) -> bool {
    let Some(u) = plugins.get("updater").and_then(Value::as_object) else {
        return false;
    };
    let pubkey_ok = u
        .get("pubkey")
        .and_then(Value::as_str)
        .is_some_and(|k| !k.trim().is_empty() && k.len() <= 4096);
    let endpoints_ok = u
        .get("endpoints")
        .and_then(Value::as_array)
        .is_some_and(|e| {
            !e.is_empty()
                && e.iter().all(|x| {
                    x.as_str()
                        .and_then(|s| url::Url::parse(s).ok())
                        .is_some_and(|url| {
                            url.scheme() == "https"
                                && url.username().is_empty()
                                && url.password().is_none()
                        })
                })
        });
    let flag = |name: &str| u.get(name).and_then(Value::as_bool).unwrap_or(false);
    let dangerous = flag("dangerousInsecureTransportProtocol")
        || flag("dangerousAcceptInvalidCerts")
        || flag("dangerousAcceptInvalidHostnames")
        || flag("allowDowngrades");
    pubkey_ok && endpoints_ok && flag("requireSignedVersion") && !dangerous
}

/// The updater port of the app.
pub struct TauriUpdates<R: Runtime> {
    handle: AppHandle<R>,
    /// The update the last check found (the plugin's object, with its URL and signature).
    pending: Arc<tokio::sync::Mutex<Option<Update>>>,
    before_install: BeforeInstall,
}

impl<R: Runtime> TauriUpdates<R> {
    /// @param handle the app. @param before_install the quit sequence, run before a Windows install.
    pub fn new(handle: AppHandle<R>, before_install: BeforeInstall) -> Self {
        Self {
            handle,
            pending: Arc::default(),
            before_install,
        }
    }
}

/// Updater errors as short person-facing text (the core cleans and caps it again).
fn say(e: &tauri_plugin_updater::Error) -> String {
    use tauri_plugin_updater::Error as E;
    match e {
        E::Minisign(_)
        | E::SignatureUtf8(_)
        | E::Base64(_)
        | E::SignedVersionMismatch { .. }
        | E::MissingSignedVersion => "the package's signature did not match this app's key".into(),
        E::ReleaseNotFound => "the update feed did not answer with a release".into(),
        E::TargetNotFound(_) | E::TargetsNotFound(_) => {
            "the update feed has no package for this system".into()
        }
        E::Reqwest(_) | E::Network(_) => "the update feed could not be reached".into(),
        _ => "the updater stopped with an error".into(),
    }
}

/// True when this copy can install in place. Linux packages installed by the system's package manager cannot.
fn installs_in_place() -> bool {
    #[cfg(target_os = "linux")]
    {
        use tauri::utils::{config::BundleType, platform::bundle_type};
        matches!(bundle_type(), Some(BundleType::AppImage))
    }
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
}

impl<R: Runtime> UpdatePort for TauriUpdates<R> {
    fn configured(&self) -> bool {
        // Only constructed when crate::updates::configured passed and the plugin is registered.
        true
    }

    fn check(&self) -> BoxFuture<Result<Option<UpdateInfo>, String>> {
        let handle = self.handle.clone();
        let pending = Arc::clone(&self.pending);
        Box::pin(async move {
            let updater = handle
                .updater_builder()
                .timeout(CHECK_TIMEOUT)
                .build()
                .map_err(|e| say(&e))?;
            let found = updater.check().await.map_err(|e| say(&e))?;
            let info = found.as_ref().map(|u| UpdateInfo {
                version: u.version.clone(),
                current: u.current_version.clone(),
                notes: u.body.clone().unwrap_or_default(),
                date: u.date.map(|d| d.to_string()),
            });
            *pending.lock().await = found;
            Ok(info)
        })
    }

    fn install(&self, version: String) -> BoxFuture<Result<(), String>> {
        let pending = Arc::clone(&self.pending);
        let before_install = Arc::clone(&self.before_install);
        Box::pin(async move {
            // SECURITY: refuse before downloading anything when this copy cannot install without a password
            // prompt (CWE-522).
            if !installs_in_place() {
                return Err(
                    "this copy was installed by the system's package manager; update it there"
                        .into(),
                );
            }
            let Some(update) = pending.lock().await.take() else {
                return Err("check for updates first".into());
            };
            // SECURITY: exactly the version the person confirmed (the core checked it too; CWE-807).
            if update.version != version {
                return Err("the offered version changed; check again".into());
            }
            // SECURITY: the plugin only warns about a plain-http package URL; this app refuses it (CWE-319).
            if update.download_url.scheme() != "https" {
                return Err("the update feed named a package address that is not https".into());
            }
            let mut update = update.restart_after_install(false);
            update.timeout = Some(DOWNLOAD_TIMEOUT);
            // `download` verifies the minisign signature (and the signed version) before returning the bytes.
            let bytes = update
                .download(|_, _| {}, || {})
                .await
                .map_err(|e| say(&e))?;
            if cfg!(windows) {
                // The Windows installer ends this process: stop everything cleanly first.
                before_install().await;
            }
            // `install` verifies the signature again, then installs (Windows: starts the installer and exits).
            update.install(&bytes).map_err(|e| say(&e))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::configured;
    use serde_json::json;

    fn good() -> serde_json::Value {
        json!({ "updater": {
            "pubkey": "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk=",
            "endpoints": ["https://updates.example.invalid/{{target}}/{{arch}}/{{current_version}}"],
            "requireSignedVersion": true
        }})
    }

    #[test]
    fn a_safe_config_turns_the_updater_on() {
        assert!(configured(&good()));
    }

    #[test]
    fn anything_less_leaves_it_off() {
        assert!(!configured(&json!(null)));
        assert!(!configured(&json!({})));
        let mut c = good();
        c["updater"]["pubkey"] = json!("  ");
        assert!(!configured(&c), "no key");
        let mut c = good();
        c["updater"]["endpoints"] = json!([]);
        assert!(!configured(&c), "no feed");
        let mut c = good();
        c["updater"]["endpoints"] = json!(["http://updates.example.invalid/latest.json"]);
        assert!(!configured(&c), "plain http");
        let mut c = good();
        c["updater"]["endpoints"] = json!(["https://user:pw@updates.example.invalid/latest.json"]);
        assert!(!configured(&c), "credentials in the URL");
        let mut c = good();
        c["updater"]["requireSignedVersion"] = json!(false);
        assert!(!configured(&c), "downgrade protection off");
        for flag in [
            "dangerousInsecureTransportProtocol",
            "dangerousAcceptInvalidCerts",
            "dangerousAcceptInvalidHostnames",
            "allowDowngrades",
        ] {
            let mut c = good();
            c["updater"][flag] = json!(true);
            assert!(!configured(&c), "{flag}");
        }
    }

    #[test]
    fn the_window_has_no_updater_permission() {
        let cap: serde_json::Value =
            serde_json::from_str(include_str!("../capabilities/main.json")).unwrap();
        let perms = cap["permissions"].as_array().unwrap();
        assert!(
            perms.iter().all(|p| !p.to_string().contains("updater")),
            "the window must not reach the updater plugin directly"
        );
    }

    #[test]
    fn the_checked_in_config_has_no_updater() {
        // Release builds get the updater only through scripts/package.mjs --update-pubkey/--update-endpoint.
        let conf: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        assert!(!configured(&conf["plugins"]));
    }
}
