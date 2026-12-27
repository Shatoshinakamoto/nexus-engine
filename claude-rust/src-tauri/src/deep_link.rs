//! File: claude-rust/src-tauri/src/deep_link.rs
//! Purpose: NTI-96: clicked "Add to NEXUS" links, and links to a Studio recipe (LTX-D1). The `nexus://` scheme is registered with the operating system
//!          (installer from `plugins.deep-link` in tauri.conf.json; on Windows and Linux also at start when it is
//!          missing, so portable and development builds work), and each link the OS opens the app with is checked
//!          and sent to the window as `{type:"link", kind:"addMcp", link}`. The window shows it in the Local
//!          connectors review card, which only reads it (`localMcp.fromLink`); Save still asks in a native dialog.
//!          `nexus://studio/<recipe>` is sent as `kind:"studio"`; the window picks that recipe and starts nothing.
//! Inputs: URLs from the OS (untrusted: any web page or command line can produce one).
//! Outputs: window events; log lines without the link text.
//! Security: only `nexus://add_mcp` and `nexus://studio/<recipe>` pass (`claude_rust_core::mcp_link::os_link_event`: scheme, host, no
//!           credentials/port/fragment, 16 KiB cap; CWE-20, CWE-400); nothing is saved or run from a link (the
//!           NTI-37 gate); the link text is never logged (CWE-532); the window's capability grants no deep-link
//!           permission, so the page cannot register or read schemes itself (NIST CM-7).
//! Dependencies: tauri-plugin-deep-link 2.6.3 (OSV: no advisories, 2026-12-12), claude-rust-core.

use std::time::Duration;

use claude_rust_core::app::log_line;
use claude_rust_core::mcp_link::os_link_event;
use tauri::{AppHandle, Emitter, EventTarget, Runtime};
use tauri_plugin_deep_link::DeepLinkExt;

use crate::{window, EVENT_NAME};

/// A cold start's link waits this long so the window's event listener is in place.
const COLD_START_DELAY: Duration = Duration::from_millis(2500);

/// Sends one link to the window when it is an add-MCP or a studio link; shows the window.
fn forward<R: Runtime>(handle: &AppHandle<R>, link: &str) {
    match os_link_event(link) {
        Some(event) => {
            window::reveal(handle);
            let _ = handle.emit_to(EventTarget::webview_window(window::MAIN), EVENT_NAME, event);
            // SECURITY: the link text is not logged (it may carry a configuration, CWE-532).
            log_line("link", "Opened a nexus:// link in the window");
        }
        None => log_line("link", "Ignored a link that is neither nexus://add_mcp nor nexus://studio/<recipe>"),
    }
}

/// Registers the scheme where needed and starts listening. Call once, from setup, after the window exists.
pub fn start<R: Runtime>(handle: &AppHandle<R>) {
    let dl = handle.deep_link();
    // Windows and Linux: register at runtime only when the installer did not (portable or development builds).
    #[cfg(any(windows, target_os = "linux"))]
    if !dl.is_registered("nexus").unwrap_or(false) {
        if let Err(e) = dl.register_all() {
            log_line("link", &format!("The nexus:// scheme could not be registered: {e}"));
        }
    }
    let h = handle.clone();
    dl.on_open_url(move |event| {
        for url in event.urls() {
            forward(&h, url.as_str());
        }
    });
    // A link that started the app (cold start) is delivered once the window listens. The plugin reads it only as the
    // sole argument; next to `--nexus-data-dir=PATH` it is found by claude_rust_core::mcp_link::cold_start_link
    // (PC finding MM-6, strict argument shape, CWE-88).
    let links: Vec<String> = match dl.get_current() {
        Ok(Some(urls)) => urls.iter().map(|u| u.as_str().to_string()).collect(),
        _ => {
            let args: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
            claude_rust_core::mcp_link::cold_start_link(&args).into_iter().collect()
        }
    };
    if !links.is_empty() {
        let h = handle.clone();
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(COLD_START_DELAY).await;
            for l in links {
                forward(&h, &l);
            }
        });
    }
}
