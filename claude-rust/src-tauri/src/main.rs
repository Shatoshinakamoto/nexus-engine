//! File: claude-rust/src-tauri/src/main.rs
//!
//! Purpose: entry point of claude-rust, the Rust (Tauri 2) variant of the redesigned NEXUS Desktop app (plan:
//! docs/architecture/claude-desktop-redesign-plan.md; feature page: docs/features/claude-desktop.md). It opens
//! the data folder and every store through claude_rust_core::app::App, shows the one app window with the shared
//! claude-ui interface, answers the window's `bridge_call` command, sends `nexus://event` events, and stops every
//! service it started when the app quits.
//! Inputs: command-line switches (`--nexus-data-dir=<absolute path>` for a portable or test data folder; every
//!         other argument is ignored), the window's calls (untrusted), SIGTERM/SIGINT, window events.
//! Outputs: the window; events to it; files in the owner-only data folder (plan section 4.2); service processes.
//! Security (plan sections 4.8 and 9.4):
//!  - umask 077 before anything else on Linux and macOS, so every file the app, WebKit or a service creates is
//!    owner-only (CWE-276, CWE-732, NIST AC-3).
//!  - One command, `bridge_call`, which needs the `allow-bridge-call` permission (build.rs, capabilities/main.json)
//!    and is answered only for the window labelled "main" showing the app's own origin (CWE-346); the method
//!    name and payload are checked by the core's bridge (deny by default, CWE-749, CWE-20).
//!  - Errors reach the window as person-facing messages only; nothing internal is sent (CWE-209).
//!  - One running copy per user session (single-instance plugin), so two copies never append to one activity
//!    log; a second launch only brings the window forward and its arguments are ignored.
//!  - Quit, window close (Linux, Windows), SIGTERM and SIGINT all go through the same sequence: cancel chats
//!    and downloads, stop the services this app started (at most 9 s), flush the logs, then exit.
//!  - A start-up failure is shown in a native dialog and logged; the app then exits with status 1 rather than
//!    running half-open (CWE-636).
//!  - Linux and the BSDs: WebKitGTK's page sandbox (bubblewrap and seccomp) is turned on before WebKit starts
//!    (./webkit_sandbox.rs; NIST SC-39, CWE-653); its state is logged and listed in the version list.
//!  - In-app updates exist only in a build whose embedded config names a public key and https feed
//!    (./updates.rs `configured`); otherwise the updater plugin is not even registered (plan section 10.4).
//!  - The setup wizard runs a program in the bundled `bin/` folder without asking only in release builds; a
//!    debug build asks before every version check (CWE-829, plan section 5.5).
//!
//! Dependencies: tauri 2.12.7, tauri-plugin-single-instance 2.5.5 (feature deep-link), tauri-plugin-deep-link 2.6.3
//! (via ./deep_link.rs, NTI-96), gtk 0.18.2 or rfd 0.18.0 (via ./dialog.rs),
//! tauri-plugin-global-shortcut 2.4.1 (via ./shortcut.rs), tauri-plugin-updater 2.14.1 (via ./updates.rs, only
//! when the embedded config sets an update feed up safely), claude-rust-core, tokio, serde_json, libc (Unix).

// Release builds on Windows are GUI programs without a console window.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod deep_link;
mod dialog;
mod shortcut;
mod updates;
#[cfg(any(
    target_os = "linux",
    target_os = "dragonfly",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd"
))]
mod webkit_sandbox;
mod window;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use claude_rust_core::app::{log_line, App, AppOptions, EventFn};
use claude_rust_core::bridge::sender_allowed;
use claude_rust_core::keystore::OsKeyStore;
use claude_rust_core::paths::{data_dir_from_args, BUNDLE_ID};
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, EventTarget, Manager, RunEvent, Runtime, State, Webview};

/// The one event name the window listens to (claude-ui `src/bridge/transport.ts`).
pub const EVENT_NAME: &str = "nexus://event";

/// The Vite dev-server origin, accepted as the app's origin only in development builds (built without the
/// `custom-protocol` feature, see Cargo.toml). Release builds accept only Tauri's own origins.
pub const DEV_ORIGIN: Option<&str> = if cfg!(feature = "custom-protocol") {
    None
} else {
    Some("http://127.0.0.1:5173")
};

/// How long the last-resort quit path waits for the services (the core gives them 9 s).
const EXIT_WAIT: Duration = Duration::from_secs(10);

/// State the command handler and the quit sequence share.
struct Shared {
    app: Arc<App>,
    /// Set once the quit sequence has started.
    quitting: AtomicBool,
    /// Becomes true when the services are stopped and the logs flushed.
    stopped: tokio::sync::watch::Sender<bool>,
}

/// The window's one command (claude-ui `src/bridge/transport.ts` calls `invoke("bridge_call", {method, payload})`).
/// @param method one of the bridge methods (checked by the core; unknown names are refused).
/// @param payload the method's argument object, or null.
/// @returns the method's value, or the person-facing error message.
#[tauri::command]
async fn bridge_call<R: Runtime>(
    webview: Webview<R>,
    state: State<'_, Shared>,
    method: String,
    payload: Option<Value>,
) -> Result<Value, String> {
    // SECURITY: only the "main" window showing the app's own origin may call (CWE-346). Tauri's capability check
    // (local app pages of window "main" only) has already run; this is the second, independent check.
    let url = webview.url().map(|u| u.to_string()).unwrap_or_default();
    let sender_ok = sender_allowed(webview.label(), &url, DEV_ORIGIN);
    state
        .app
        .call(sender_ok, &method, payload.unwrap_or(Value::Null))
        .await
}

/// Component versions for the support bundle, with the state of the page sandbox.
fn versions<R: Runtime>(handle: &AppHandle<R>) -> Value {
    json!({
        "tauri": tauri::VERSION,
        "webview": tauri::webview_version().unwrap_or_else(|_| "unknown".to_string()),
        "rust": env!("NEXUS_RUSTC_VERSION"),
        "app": handle.package_info().version.to_string(),
        "webviewSandbox": webview_sandbox(),
    })
}

/// The page sandbox as the version list shows it.
#[cfg(any(
    target_os = "linux",
    target_os = "dragonfly",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd"
))]
fn webview_sandbox() -> &'static str {
    webkit_sandbox::state().map_or("unknown", webkit_sandbox::State::describe)
}

/// The page sandbox as the version list shows it: WKWebView and WebView2 always sandbox their page processes.
#[cfg(not(any(
    target_os = "linux",
    target_os = "dragonfly",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd"
)))]
fn webview_sandbox() -> &'static str {
    "on (platform web view)"
}

/// Folders searched for the service programs before PATH: the bundled `bin/` folder, and in debug builds the
/// repository's release folder, where `cargo build --release` puts nexus-proxy and nexus-runtime.
fn program_dirs<R: Runtime>(handle: &AppHandle<R>) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(resources) = handle.path().resource_dir() {
        dirs.push(resources.join("bin"));
    }
    if cfg!(debug_assertions) {
        dirs.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/release"));
    }
    dirs
}

/// Opens the stores and the window. On failure the reason is shown and the app exits (status 1).
/// @param updates_on true when the updater plugin is registered (./updates.rs `configured`).
fn setup<R: Runtime>(handle: &AppHandle<R>, data_dir: Option<PathBuf>, updates_on: bool) {
    // A copy started with `--nexus-data-dir` keeps the community hub's publisher keys and its peer swarm in that
    // folder (PC finding 2026-12-22): a test copy must not sign with the person's usual key folder, nor join the
    // peer swarm as the person.
    let separate_data_dir = data_dir.is_some();
    let data_root = match data_dir {
        Some(dir) => dir,
        None => match handle.path().app_data_dir() {
            Ok(dir) => dir,
            Err(e) => {
                log_line("start", &format!("No app data folder: {e}"));
                dialog::fatal(handle, "The folder for app data could not be found.");
                return;
            }
        },
    };

    // Events go to the app window only.
    let events = handle.clone();
    let emit: EventFn = Arc::new(move |event: Value| {
        let _ = events.emit_to(EventTarget::webview_window(window::MAIN), EVENT_NAME, event);
    });
    let shortcuts = handle.clone();
    let mut opts = AppOptions::new(
        data_root,
        Arc::new(OsKeyStore::new(BUNDLE_ID)),
        dialog::NativeDialog::new(handle.clone()),
        emit,
    );
    opts.separate_data_dir = separate_data_dir;
    // The version for people, with the commit behind it. The updater compares its own package version, not this text.
    opts.version = format!(
        "{} ({})",
        handle.package_info().version,
        claude_rust_core::BUILD_ID
    );
    opts.shell_version = tauri::VERSION.to_string();
    opts.versions = versions(handle);
    opts.extra_program_dirs = program_dirs(handle);
    // SECURITY: only a release build trusts its bundled `bin/` folder enough for the setup wizard to run a program
    // there without asking (CWE-829). A debug build has no signed bundle behind it, so every check asks first,
    // like Electron's `app.isPackaged` rule.
    if !cfg!(debug_assertions) {
        opts.bundled_bin = handle.path().resource_dir().ok().map(|dir| dir.join("bin"));
    }
    opts.gateway_script = handle
        .path()
        .resource_dir()
        .ok()
        .map(|dir| dir.join("gateway").join("gateway.js"));
    // The single-executable gateway (plan section 11.2 step N1): trusted like `bin/` only in a release build, whose
    // resource folder ships inside the installer. A debug build keeps using a Node.js from the person's system.
    if !cfg!(debug_assertions) {
        let exe = if cfg!(windows) {
            "nexus-gateway.exe"
        } else {
            "nexus-gateway"
        };
        opts.gateway_program = handle
            .path()
            .resource_dir()
            .ok()
            .map(|dir| dir.join("gateway").join(exe));
    }
    if updates_on {
        // Before the Windows installer ends this process: the same quit sequence as a normal quit.
        let quit = handle.clone();
        let before_install: updates::BeforeInstall = Arc::new(move || {
            let quit = quit.clone();
            Box::pin(async move {
                let Some(shared) = quit.try_state::<Shared>() else {
                    return;
                };
                if shared.quitting.swap(true, Ordering::SeqCst) {
                    return;
                }
                shared.app.shutdown().await;
                shared.stopped.send_replace(true);
            })
        });
        opts.updates = Some(Arc::new(updates::TauriUpdates::new(
            handle.clone(),
            before_install,
        )));
    }
    opts.on_shortcut_change = Some(Arc::new(move |accel| shortcut::apply(&shortcuts, accel)));

    let app = match App::open(opts) {
        Ok(app) => app,
        Err(e) => {
            log_line("start", &e.to_string());
            dialog::fatal(
                handle,
                &format!("The app's data folder could not be opened: {e}. Check that it exists and that you own it."),
            );
            return;
        }
    };

    let downloads = handle.path().download_dir().ok();
    if let Err(e) = window::create(handle, &app, downloads) {
        log_line("start", &format!("The window could not be created: {e}"));
        dialog::fatal(handle, "The app window could not be created.");
        return;
    }
    if let Some(accel) = app.config().quick_ask {
        shortcut::apply(handle, Some(accel));
    }
    // NTI-96: clicked "Add to NEXUS" links (checked, then shown for review; never saved from here).
    deep_link::start(handle);

    let (stopped, _) = tokio::sync::watch::channel(false);
    handle.manage(Shared {
        app: Arc::clone(&app),
        quitting: AtomicBool::new(false),
        stopped,
    });

    // First look at the services, then auto-start the enabled ones (in the background; the window is usable).
    tauri::async_runtime::spawn(async move { app.start_services().await });
    watch_signals(handle);
}

/// SIGTERM (log-out, `kill`) and SIGINT (Ctrl+C in a terminal) quit through the normal sequence.
fn watch_signals<R: Runtime>(handle: &AppHandle<R>) {
    let handle = handle.clone();
    tauri::async_runtime::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let (Ok(mut term), Ok(mut int)) = (
                signal(SignalKind::terminate()),
                signal(SignalKind::interrupt()),
            ) else {
                log_line("signals", "Could not watch for quit signals.");
                return;
            };
            tokio::select! {
                _ = term.recv() => {}
                _ = int.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            if tokio::signal::ctrl_c().await.is_err() {
                return;
            }
        }
        handle.exit(0);
    });
}

/// Starts the quit sequence once; `exit` is called again when it has finished.
fn begin_quit<R: Runtime>(handle: &AppHandle<R>, shared: &Shared, code: i32) {
    if shared.quitting.swap(true, Ordering::SeqCst) {
        return;
    }
    let app = Arc::clone(&shared.app);
    let stopped = shared.stopped.clone();
    let handle = handle.clone();
    tauri::async_runtime::spawn(async move {
        app.shutdown().await;
        // send_replace stores the value even when no receiver exists yet (send would not).
        stopped.send_replace(true);
        handle.exit(code);
    });
}

/// The event loop's events: quit and (macOS) the Dock icon.
fn on_run_event<R: Runtime>(handle: &AppHandle<R>, event: RunEvent) {
    match event {
        RunEvent::ExitRequested { api, code, .. } => {
            // Without app state the start failed; nothing to stop.
            let Some(shared) = handle.try_state::<Shared>() else {
                return;
            };
            if *shared.stopped.borrow() {
                return;
            }
            api.prevent_exit();
            begin_quit(handle, &shared, code.unwrap_or(0));
        }
        RunEvent::Exit => {
            // Last resort when the platform ends the loop without asking first: stop the services here.
            let Some(shared) = handle.try_state::<Shared>() else {
                return;
            };
            if *shared.stopped.borrow() {
                return;
            }
            let app = Arc::clone(&shared.app);
            let started = shared.quitting.swap(true, Ordering::SeqCst);
            let mut stopped = shared.stopped.subscribe();
            tauri::async_runtime::block_on(async move {
                let _ = tokio::time::timeout(EXIT_WAIT, async {
                    if started {
                        let _ = stopped.wait_for(|done| *done).await;
                    } else {
                        app.shutdown().await;
                    }
                })
                .await;
            });
        }
        #[cfg(target_os = "macos")]
        RunEvent::Reopen { .. } => window::reveal(handle),
        _ => {}
    }
}

fn main() {
    // SECURITY: owner-only permissions for everything created from here on, including WebKit's and the services'
    // files, which inherit the mask (CWE-276, CWE-732).
    #[cfg(unix)]
    // SAFETY: umask only changes this process's file-creation mask; it cannot fail and touches no memory.
    unsafe {
        libc::umask(0o077);
    }

    // SECURITY: must run before any other thread starts and before GTK or WebKit start (it sets an environment
    // variable WebKit reads); see ./webkit_sandbox.rs (NIST SC-39, CWE-653).
    #[cfg(any(
        target_os = "linux",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        let sandbox = webkit_sandbox::enable();
        if sandbox != webkit_sandbox::State::On {
            // SECURITY-WARNING: the page runs without WebKit's sandbox on this system (accepted risk, logged).
            log_line("start", &format!("Page sandbox {}", sandbox.describe()));
        }
    }

    // Arguments that are not valid Unicode are ignored rather than allowed to stop the app.
    let data_dir = data_dir_from_args(std::env::args_os().filter_map(|a| a.into_string().ok()));

    let context = tauri::generate_context!();
    // SECURITY: the updater plugin is registered only when the embedded config sets it up safely (key, https
    // feed, signed versions, no "dangerous" switch); otherwise the app has no updater at all (fail closed).
    let plugins = serde_json::to_value(&context.config().plugins).unwrap_or(Value::Null);
    let updates_on = updates::configured(&plugins);

    let mut builder = tauri::Builder::default()
        // Registered first, so a second copy hands over before anything else starts.
        .plugin(tauri_plugin_single_instance::init(|handle, _argv, _cwd| {
            // SECURITY: the second launch's arguments are not used (CWE-88); with the "deep-link" feature the
            // plugin hands a nexus:// link among them to the deep-link plugin, which checks it (./deep_link.rs).
            window::reveal(handle);
        }))
        // NTI-96: after single-instance, as the plugin's documentation requires.
        .plugin(tauri_plugin_deep_link::init());
    if updates_on {
        // The plugin's own commands stay unreachable: the window's capability grants no updater permission.
        builder = builder.plugin(tauri_plugin_updater::Builder::new().build());
    }
    let app = builder
        .invoke_handler(tauri::generate_handler![bridge_call])
        .setup(move |app| {
            setup(app.handle(), data_dir.clone(), updates_on);
            Ok(())
        })
        .build(context);
    match app {
        Ok(app) => app.run(on_run_event),
        Err(e) => {
            log_line("start", &format!("The app could not start: {e}"));
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use claude_rust_core::csp::tauri_csp_header;

    fn conf() -> Value {
        serde_json::from_str(include_str!("../tauri.conf.json")).expect("tauri.conf.json is JSON")
    }

    #[test]
    fn the_window_gets_the_shared_strict_csp() {
        let c = conf();
        let security = &c["app"]["security"];
        // Linux and macOS: no http://ipc.localhost (core/src/csp.rs).
        assert_eq!(security["csp"], tauri_csp_header(false));
        assert_eq!(
            security["devCsp"],
            tauri_csp_header(false),
            "the same policy in development"
        );
        // Windows: Tauri merges tauri.windows.conf.json over this file, and WebView2 needs the http IPC origin.
        let windows: Value = serde_json::from_str(include_str!("../tauri.windows.conf.json"))
            .expect("tauri.windows.conf.json is JSON");
        assert_eq!(
            windows,
            json!({
                "$schema": "https://schema.tauri.app/config/2",
                "app": { "security": { "csp": tauri_csp_header(true), "devCsp": tauri_csp_header(true) } }
            }),
            "the Windows file changes the policy and nothing else"
        );
        assert_eq!(security["freezePrototype"], true);
        assert_eq!(security["dangerousDisableAssetCspModification"], false);
        assert_eq!(security["assetProtocol"]["enable"], false);
        assert_eq!(security["pattern"]["use"], "brownfield");
        assert_eq!(security["capabilities"], json!(["main"]));
        assert_eq!(c["app"]["withGlobalTauri"], false);
        assert_eq!(
            c["app"]["windows"],
            json!([]),
            "the window is created in code, with its guards"
        );
        assert_eq!(c["identifier"], BUNDLE_ID);
    }

    #[test]
    fn the_window_may_call_one_command_and_listen_for_events() {
        let cap: Value = serde_json::from_str(include_str!("../capabilities/main.json"))
            .expect("capability is JSON");
        assert_eq!(cap["identifier"], "main");
        assert_eq!(cap["windows"], json!(["main"]));
        assert_eq!(cap["local"], true);
        assert!(
            cap.get("remote").is_none(),
            "no remote origin may call the app"
        );
        assert!(cap.get("webviews").is_none());
        assert_eq!(
            cap["permissions"],
            json!([
                "allow-bridge-call",
                "core:event:allow-listen",
                "core:event:allow-unlisten"
            ])
        );
    }

    #[test]
    fn release_builds_accept_no_dev_server() {
        if cfg!(feature = "custom-protocol") {
            assert_eq!(DEV_ORIGIN, None);
            assert!(!sender_allowed(
                "main",
                "http://127.0.0.1:5173/",
                DEV_ORIGIN
            ));
        }
        assert!(sender_allowed(
            "main",
            "tauri://localhost/index.html",
            DEV_ORIGIN
        ));
        assert!(!sender_allowed(
            "quick",
            "tauri://localhost/index.html",
            DEV_ORIGIN
        ));
    }
}
