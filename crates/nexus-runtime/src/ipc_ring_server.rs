//! CAP-435 runtime side: answers requests that arrive over memory-mapped rings.
//!
//! Purpose: `nexus-proxy` and the Node `mcp-gateway` can call the runtime's own HTTP routes without a TCP hop:
//! a request frame `{"method","path","headers","body"}` arrives on a client's ring, is run through the SAME axum
//! `Router` the HTTP listener uses (so every middleware, the management token and the route policy apply
//! unchanged), and the answer `{"status","headers","body"}` goes back on the reply ring. Opt-in:
//! `NEXUS_IPC_RING_DIR=<dir>` (off by default; the directory is created 0700).
//!
//! Inputs: bytes from a local, same-uid peer (untrusted content). Output: JSON text.
//! Security controls:
//! * Only GET and POST; the path must start with a single `/`, be at most 2048 bytes, and contain no
//!   control characters (no absolute URLs, no `//host`, CWE-918, CWE-20, CWE-113).
//! * Only an allow-list of request headers is forwarded (`authorization`, `content-type`, `accept`,
//!   `x-nexus-token`, `x-request-id`); the ring is NOT a way around authentication (NIST AC-3).
//! * The reply body is capped at the ring slot size, the whole call at 10 s, so a streaming (SSE) route
//!   answers 504 instead of hanging a ring thread (CWE-400); oversize replies become a 502 error line.
//! * The ring directory and files are owner-only (see `nexus_fm_sys::ipc_ring`), so another user cannot
//!   inject requests (CWE-276).
//!   Dependencies: nexus-fm-sys (ring), tower (oneshot), axum.

use crate::error::{Result, RuntimeError};
use axum::body::Body;
use axum::http::{header, HeaderName, HeaderValue, Method, Request};
use axum::Router;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;

/// Request headers copied from a ring frame into the HTTP request.
const FORWARDED: [&str; 5] = [
    "authorization",
    "content-type",
    "accept",
    "x-nexus-token",
    "x-request-id",
];
/// Whole-call cap.
const CALL_TIMEOUT: Duration = Duration::from_secs(10);

fn error_frame(status: u16, msg: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({"status": status, "headers": {}, "body": "", "error": msg}))
        .unwrap_or_default()
}

/// Turns one request frame into an HTTP request; `Err` is a client error message.
pub fn parse_frame(frame: &[u8]) -> std::result::Result<Request<Body>, &'static str> {
    let v: Value = serde_json::from_slice(frame).map_err(|_| "frame is not JSON")?;
    let method = match v.get("method").and_then(Value::as_str) {
        Some("GET") => Method::GET,
        Some("POST") => Method::POST,
        _ => return Err("only GET and POST are served over the ring"),
    };
    let path = v
        .get("path")
        .and_then(Value::as_str)
        .ok_or("missing path")?;
    // SECURITY: origin-form paths only (CWE-918, CWE-113).
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.len() > 2048
        || path.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err("path must be an origin-form path of at most 2048 bytes");
    }
    let body = v.get("body").and_then(Value::as_str).unwrap_or("");
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .body(Body::from(body.to_string()))
        .map_err(|_| "bad request line")?;
    if let Some(h) = v.get("headers").and_then(Value::as_object) {
        for (k, val) in h {
            let lk = k.to_ascii_lowercase();
            // SECURITY: allow-listed headers only; values must be valid header text (CWE-113).
            if !FORWARDED.contains(&lk.as_str()) {
                continue;
            }
            let (Ok(name), Some(Ok(value))) = (
                HeaderName::from_bytes(lk.as_bytes()),
                val.as_str().map(HeaderValue::from_str),
            ) else {
                return Err("bad header");
            };
            req.headers_mut().insert(name, value);
        }
    }
    if !req.headers().contains_key(header::CONTENT_TYPE) && req.method() == Method::POST {
        req.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
    }
    Ok(req)
}

/// Starts the ring listener for `router` in `dir`. The returned guard stops it on drop.
pub fn serve_router(
    dir: &Path,
    router: Router,
    handle: tokio::runtime::Handle,
) -> Result<nexus_fm_sys::ipc_ring::RingServer> {
    let handler = Arc::new(move |frame: &[u8]| -> Vec<u8> {
        let req = match parse_frame(frame) {
            Ok(r) => r,
            Err(m) => return error_frame(400, m),
        };
        let r = router.clone();
        let out = handle.block_on(async move {
            let resp = tokio::time::timeout(CALL_TIMEOUT, r.oneshot(req))
                .await
                .ok()?
                .ok()?;
            let (parts, body) = resp.into_parts();
            // Cap by the ring slot (minus JSON framing); a bigger or endless body fails the read.
            let bytes = tokio::time::timeout(CALL_TIMEOUT, axum::body::to_bytes(body, 48 * 1024))
                .await
                .ok()?
                .ok()?;
            Some((parts, bytes))
        });
        match out {
            Some((parts, bytes)) => {
                let ct = parts
                    .headers
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                serde_json::to_vec(&json!({"status": parts.status.as_u16(), "headers": {"content-type": ct}, "body": String::from_utf8_lossy(&bytes)})).unwrap_or_default()
            }
            None => error_frame(504, "route did not finish as a bounded reply in time"),
        }
    });
    nexus_fm_sys::ipc_ring::RingServer::start(dir, handler)
        .map_err(|e| RuntimeError::InvalidInput(format!("ring server: {e}")))
}

/// Opt-in: starts the listener when `NEXUS_IPC_RING_DIR` is set. Errors are returned (the caller logs them
/// and keeps serving HTTP).
pub fn maybe_start(
    router: Router,
    handle: tokio::runtime::Handle,
) -> Option<Result<nexus_fm_sys::ipc_ring::RingServer>> {
    let dir = std::env::var("NEXUS_IPC_RING_DIR")
        .ok()
        .filter(|d| !d.trim().is_empty())?;
    Some(serve_router(Path::new(dir.trim()), router, handle))
}
