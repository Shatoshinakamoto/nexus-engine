//! File: claude-rust/core/examples/headless_bridge.rs
//!
//! Purpose: TEST HARNESS, never shipped. Runs the real desktop app core (`App::open`, the same stores, chat
//! streams and bridge the Tauri shell uses) without a window, and exposes its one window command on a loopback port
//! so a browser test can drive the real claude-ui against it. Used by `claude-ui/tests/mpi-desktop-click.mjs` for
//! the mid-prompt injection desktop click-through (MPI-12) in the cloud, where no Tauri webview can run.
//! Synopsis: `cargo run --example headless_bridge -- <data-dir> <port>`
//! Inputs: `POST /call` with `{"method": ..., "payload": ...}` (one bridge call); `GET /events?after=<n>` returns
//!   the window events after number `n` as a JSON array of `{"n": ..., "event": ...}`.
//! Outputs: the bridge's value as `{"ok": true, "value": ...}` or `{"ok": false, "error": ...}`.
//! Security:
//!  - SECURITY-WARNING: every call is passed with `sender_ok = true`, because the browser test plays the app's own
//!    window. This is why the harness binds to 127.0.0.1 only, is an example (not a binary in any package) and is
//!    meant for throwaway data folders. INSECURE — DEV ONLY: never point it at a real data folder.
//!  - Requests are bounded (1 MiB body, 64 KiB headers) and the event buffer keeps the last 4096 events (CWE-400).
//!  - Key store: in-memory (`MemoryKeyStore`); dialogs: always "Cancel" (deny by default), so no approval can pass.
//! Dependencies: tokio (workspace), serde_json (workspace); no new crates.

use claude_rust_core::app::{App, AppOptions};
use claude_rust_core::approvals::{BoxFuture, DialogPort, DialogQuestion};
use claude_rust_core::keystore::MemoryKeyStore;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Every dialog answers Cancel (deny by default).
struct NoDialog;

impl DialogPort for NoDialog {
    fn confirm(&self, _q: DialogQuestion) -> BoxFuture<bool> {
        Box::pin(async { false })
    }
}

const MAX_BODY: usize = 1024 * 1024;
const MAX_HEAD: usize = 64 * 1024;
const MAX_EVENTS: usize = 4096;

type Events = Arc<Mutex<(u64, VecDeque<(u64, Value)>)>>;

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let mut args = std::env::args().skip(1);
    let data = args.next().expect("data folder");
    let port: u16 = args.next().and_then(|p| p.parse().ok()).expect("port");
    let events: Events = Arc::new(Mutex::new((0, VecDeque::new())));
    let sink = Arc::clone(&events);
    let emit = Arc::new(move |v: Value| {
        let mut g = sink.lock().unwrap_or_else(|p| p.into_inner());
        g.0 += 1;
        let n = g.0;
        g.1.push_back((n, v));
        while g.1.len() > MAX_EVENTS {
            g.1.pop_front();
        }
    });
    let opts = AppOptions::new(data.into(), Arc::new(MemoryKeyStore::default()), Arc::new(NoDialog), emit);
    let app = App::open(opts)?;
    // SECURITY: loopback only (see the file header).
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    eprintln!("headless bridge on 127.0.0.1:{port}");
    loop {
        let (mut sock, _) = listener.accept().await?;
        let (app, events) = (Arc::clone(&app), Arc::clone(&events));
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 8192];
            let head_end = loop {
                let n = match sock.read(&mut tmp).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                buf.extend_from_slice(&tmp[..n]);
                if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break i + 4;
                }
                if buf.len() > MAX_HEAD {
                    return;
                }
            };
            let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
            let first = head.lines().next().unwrap_or("").to_string();
            let len: usize = head
                .lines()
                .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().to_string()))
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            if len > MAX_BODY {
                return;
            }
            while buf.len() < head_end + len {
                let n = match sock.read(&mut tmp).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                buf.extend_from_slice(&tmp[..n]);
            }
            let body = &buf[head_end..head_end + len];
            let reply = if first.starts_with("POST /call ") {
                let req: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
                let method = req["method"].as_str().unwrap_or("").to_string();
                let payload = req.get("payload").cloned().unwrap_or(Value::Null);
                // SECURITY-WARNING: sender_ok = true, the test plays the app window (file header).
                match app.call(true, &method, payload).await {
                    Ok(v) => json!({"ok": true, "value": v}),
                    Err(e) => json!({"ok": false, "error": e}),
                }
            } else if let Some(rest) = first.strip_prefix("GET /events?after=") {
                let after: u64 = rest.split_whitespace().next().and_then(|v| v.parse().ok()).unwrap_or(0);
                let g = events.lock().unwrap_or_else(|p| p.into_inner());
                Value::Array(
                    g.1.iter().filter(|(n, _)| *n > after).map(|(n, e)| json!({"n": n, "event": e})).collect(),
                )
            } else {
                json!({"ok": false, "error": "not found"})
            };
            let text = reply.to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                text.len(),
                text
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });
    }
}
