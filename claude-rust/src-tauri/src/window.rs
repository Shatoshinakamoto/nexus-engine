//! File: claude-rust/src-tauri/src/window.rs
//!
//! Purpose: the one app window of claude-rust and its guards: what it may show, which links leave it, what it may
//! download, which web permissions it gets (none), and when the services may slow their health checks.
//! Counterpart of `createWindow`, `hardenContents` and `hardenSession` in claude-electron `src/main/main.ts`.
//! Inputs: navigation, new-window, download and permission requests from the web view (untrusted: they can be
//!         caused by the page); window events.
//! Outputs: the window; links handed to the bridge's `app.openExternal`; saved settings exports.
//! Security (plan section 9.4; OWASP ASVS V14.5; CWE-601, CWE-22, CWE-250):
//!  - Navigation: only the app's own pages, plus blob URLs the app page made (the settings export). Everything
//!    else, including file:// from a dropped file and any remote page, is refused
//!    (claude_rust_core::window_rules).
//!  - New windows: never. An allow-listed https link goes to the system browser through the same rate-limited,
//!    audited `app.openExternal` handler the page uses; any other link is dropped (CWE-601).
//!  - Downloads: only the app's own blob URLs, saved in the Downloads folder under a cleaned name that never
//!    replaces an existing file (CWE-22, CWE-73); the person is told the file name.
//!  - Web permissions (camera, microphone, location, notifications, clipboard reads, screen capture, MIDI,
//!    sensors and the rest): all denied (CWE-250, NIST AC-6). One exception since 2026-12-06 (dictation, plan
//!    DEV-29): the microphone, for the app's own page, only while a recording window opened by the bridge's
//!    `voice.arm` is open (the person allows dictation in a native dialog once per run).
//!  - Drag and drop (changed 2026-11-30 for the Model Workshop, owner request): Tauri's native drop handler is on,
//!    so a dropped file can never navigate the window. The Rust side takes the dropped paths from the window event
//!    and validates them with claude_rust_core::model_intake (allow-listed model types, links refused, bounded
//!    folder walk) before the page gets only the accepted models. Tauri also emits its own `tauri://drag-*`
//!    events with the raw paths to the page; the page does not use them, and they name only what the person
//!    chose to drop (accepted risk, docs/SECURITY-LOG.md 2026-11-30).
//!  - Web storage and the web cache live in the owner-only data folder (`webview/`) on Linux and Windows, not in
//!    a shared default location (CWE-276). WKWebView on macOS cannot be given a folder, so there WebKit keeps
//!    the app's store in the account's own Library folder; the page keeps only the sidebar state in web storage.
//!  - The web inspector is on only in development builds that use the dev server.
//!
//! Dependencies: tauri 2.12.7, claude_rust_core (window_rules, links, app).

use std::path::PathBuf;
use std::sync::Arc;

use claude_rust_core::app::App;
use claude_rust_core::links::is_allowed_external;
use claude_rust_core::paths::PRODUCT_NAME;
use claude_rust_core::window_rules::is_app_page;
use claude_rust_core::window_rules::{download_allowed, download_target, navigation_allowed};
use serde_json::json;
use tauri::webview::{
    DownloadEvent, NewWindowResponse, PageLoadEvent, PermissionKind, PermissionResponse,
};
use tauri::{
    AppHandle, DragDropEvent, Manager, Runtime, WebviewUrl, WebviewWindow, WebviewWindowBuilder,
    WindowEvent,
};

use crate::{dialog, DEV_ORIGIN};

/// The window's label. The bridge accepts calls only from a window with this label (CWE-346).
pub const MAIN: &str = "main";

/// Brings the window forward: second launch, Quick Ask, or the macOS Dock icon.
pub fn reveal<R: Runtime>(handle: &AppHandle<R>) {
    if let Some(window) = handle.get_webview_window(MAIN) {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

/// Opens an allow-listed link in the system browser through the bridge, as the page's own links do.
fn open_link(app: &Arc<App>, url: String) {
    // SECURITY: the same rate limit, allow-list and activity record as `app.openExternal` (CWE-601, NIST AU-2).
    if !is_allowed_external(&url) {
        return;
    }
    let app = Arc::clone(app);
    tauri::async_runtime::spawn(async move {
        if let Err(message) = app
            .call(true, "app.openExternal", json!({ "url": url }))
            .await
        {
            app.log_error("link", &message);
        }
    });
}

/// Creates the hidden app window; it is shown when its page has loaded.
/// @param downloads the person's Downloads folder; None refuses every download.
pub fn create<R: Runtime>(
    handle: &AppHandle<R>,
    app: &Arc<App>,
    downloads: Option<PathBuf>,
) -> tauri::Result<WebviewWindow<R>> {
    let links_app = Arc::clone(app);
    let downloads_app = Arc::clone(app);
    let downloads_handle = handle.clone();

    let window = WebviewWindowBuilder::new(handle, MAIN, WebviewUrl::App("index.html".into()))
        .title(PRODUCT_NAME)
        .inner_size(1280.0, 820.0)
        .min_inner_size(720.0, 520.0)
        .center()
        // Shown by on_page_load once the page has loaded, so there is no blank frame.
        .visible(false)
        // SECURITY: web storage inside the owner-only data folder (CWE-276); WKWebView (macOS) ignores it.
        .data_directory(app.layout().webview_dir.clone())
        // SECURITY: the inspector only in development builds against the dev server.
        .devtools(DEV_ORIGIN.is_some())
        // SECURITY: the window shows only the app's own pages (CWE-601).
        .on_navigation(|url| navigation_allowed(url.as_str(), DEV_ORIGIN))
        // SECURITY: no new windows; allow-listed links go to the browser through the bridge (CWE-601).
        .on_new_window(move |url, _features| {
            open_link(&links_app, url.to_string());
            NewWindowResponse::Deny
        })
        // SECURITY: deny every web permission (CWE-250, NIST AC-6), except the microphone for dictation (DEV-29):
        // only for the app's own page and only while the shell has a recording window open, which needs the
        // person's yes in a native dialog once per run (claude_rust_core::voice, bridge `voice.arm`).
        .on_permission_request(|webview, kind| match kind {
            PermissionKind::Microphone
                if claude_rust_core::voice::mic_allowed()
                    && webview.url().is_ok_and(|u| is_app_page(u.as_str(), DEV_ORIGIN)) =>
            {
                PermissionResponse::Allow
            }
            _ => PermissionResponse::Deny,
        })
        .on_download(move |_webview, event| match event {
            DownloadEvent::Requested { url, destination } => {
                // SECURITY: only the app's own blob URLs (the settings export) (CWE-494).
                if !download_allowed(url.as_str(), DEV_ORIGIN) {
                    downloads_app.log_error("download", "Refused a download that did not come from the app page.");
                    return false;
                }
                let Some(dir) = downloads.as_deref() else {
                    downloads_app.log_error("download", "No Downloads folder is known, so the export was not saved.");
                    return false;
                };
                let suggested = destination
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default()
                    .to_string();
                // SECURITY: a cleaned name inside the Downloads folder that replaces nothing (CWE-22, CWE-73).
                match download_target(dir, &suggested) {
                    Some(target) => {
                        *destination = target;
                        true
                    }
                    None => {
                        downloads_app.log_error("download", "No free file name was found in the Downloads folder.");
                        false
                    }
                }
            }
            DownloadEvent::Finished { path, success, .. } => {
                let name = path
                    .as_deref()
                    .and_then(|p| p.file_name())
                    .and_then(|n| n.to_str())
                    .unwrap_or("The file")
                    .to_string();
                if success {
                    // NTI-PC-7 (2026-12-13): other pages download too, so the title names no kind of file.
                    dialog::notice(&downloads_handle, false, "File saved", &format!("Saved “{name}” in your Downloads folder."));
                } else {
                    dialog::notice(&downloads_handle, true, "The file was not saved", "Writing to the Downloads folder failed. You can copy the text from the page instead.");
                }
                true
            }
            _ => false,
        })
        .on_page_load(|window, payload| {
            if payload.event() == PageLoadEvent::Finished && !window.is_visible().unwrap_or(true) {
                let _ = window.show();
                let _ = window.set_focus();
            }
        })
        .build()?;

    // Health checks slow down while the window is minimised or hidden (claude-electron does the same).
    let watched = window.clone();
    let background_app = Arc::clone(app);
    let drop_app = Arc::clone(app);
    window.on_window_event(move |event| match event {
        // Model Workshop intake: the paths come from the OS drop event, are validated on a blocking thread
        // (bounded walk), and only the accepted models reach the page (claude_rust_core::model_intake).
        WindowEvent::DragDrop(DragDropEvent::Enter { .. }) => drop_app.drag_hover(true),
        WindowEvent::DragDrop(DragDropEvent::Leave) => drop_app.drag_hover(false),
        WindowEvent::DragDrop(DragDropEvent::Drop { paths, .. }) => {
            drop_app.drag_hover(false);
            let app = Arc::clone(&drop_app);
            let paths = paths.clone();
            tauri::async_runtime::spawn_blocking(move || app.models_dropped(paths));
        }
        WindowEvent::Focused(true) => {
            background_app.set_window_focused(true);
            background_app.set_background(false);
        }
        WindowEvent::Focused(false) => {
            background_app.set_window_focused(false);
            let hidden =
                watched.is_minimized().unwrap_or(false) || !watched.is_visible().unwrap_or(true);
            background_app.set_background(hidden);
        }
        WindowEvent::Resized(_) => {
            let hidden =
                watched.is_minimized().unwrap_or(false) || !watched.is_visible().unwrap_or(true);
            background_app.set_background(hidden);
        }
        // macOS keeps apps running when their window closes: hide it; the Dock icon or a second launch shows it
        // again and Quit (Cmd+Q) stops the services. Elsewhere closing the window quits the app.
        WindowEvent::CloseRequested { api, .. } if cfg!(target_os = "macos") => {
            api.prevent_close();
            let _ = watched.hide();
            background_app.set_background(true);
        }
        _ => {}
    });
    Ok(window)
}
