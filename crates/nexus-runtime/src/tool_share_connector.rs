// =============================================================================
// Security references in this file: NIST AC-3, CWE-639, OWASP LLM06, CWE-312, CWE-522, CWE-798, NIST SC-8, CWE-918 (cited in the comments below).
//
// File: crates/nexus-runtime/src/tool_share_connector.rs
// Purpose: NEXUS Desktop's tool share connector (desktop redesign plan Phase 10, P2P-AI integration design N6
//          Mode 2): the owner shares some tools of their own local MCP servers (behind the NEXUS MCP gateway,
//          packages/mcp-gateway) into one project on a P2P-AI gateway; agent runs of that project's members can
//          call them. The tools never leave this computer: this connector long-polls the P2P-AI gateway for calls,
//          asks the owner where needed, runs the call on the local MCP gateway and posts the result back.
//          Opt-in: the routes exist only with --enable-p2p-control (management-guarded) and do nothing until the
//          owner starts a share.
// Routes (all under the P2P control switch):
//   GET  /v1/nexus/p2p/control/tool-share              shares, waiting approvals, recent calls (no arguments)
//   GET  /v1/nexus/p2p/control/tool-share/local-tools  the local MCP gateway's tools and whether each can be shared
//   POST /v1/nexus/p2p/control/tool-share/start        {gateway_url, api_key, ca_pem?, project_id, name, tools[], ttl_s?}
//   POST /v1/nexus/p2p/control/tool-share/stop         {id}
//   POST /v1/nexus/p2p/control/tool-share/decide       {call_id, approve}
// Inputs / trust boundaries: the P2P-AI gateway's call records (untrusted: arguments come from another member's
//          model); the local MCP gateway's tool list and results (the owner's own servers, still bounded); the
//          desktop's requests (management-guarded, owner).
// Outputs: answers to the P2P-AI gateway; status JSON for the desktop.
// Security controls:
//   - Deny by default (NIST AC-3, CWE-639): a call runs only for a tool this share named; the server/tool pair comes
//     from the share's own list, never from the call; the level is the local MCP gateway's, never the caller's.
//   - Two consents (OWASP LLM06): write and destructive tools, and every call the gateway marks `ask_owner`, wait
//     for the owner's decision in the desktop (4 minutes, then declined); read-only calls run without asking.
//   - Secrets: the P2P-AI API key is held in memory only (never written, never returned, CWE-312/CWE-522); the MCP
//     gateway token comes from NEXUS_MCP_GATEWAY_TOKEN. Results pass `mesh_egress` path `tool_share_result`
//     (refused on a credential marker, CWE-798) and the 48 KiB gateway cap.
//   - Transport (NIST SC-8): the P2P-AI gateway must be https (an optional pasted CA becomes the only trusted root),
//     or plain http on a loopback address only; the MCP gateway must be http(s) on loopback (CWE-918).
//   - Bounded (CWE-400/CWE-770): 2 shares, 16 waiting approvals, 50 history rows, 64 KiB call records read,
//     1 MiB MCP answers, fixed timeouts on every request.
//   - Audit (NIST AU-2): each call's outcome is a security event with the call id, tool and argument-hash prefix,
//     never arguments or results (CWE-532). Errors are fixed texts (CWE-209).
// Dependencies: reqwest (workspace pin, rustls), tokio, axum, serde_json; `mesh_egress` (C2).
// =============================================================================

//! Phase 10: share local MCP tools into a P2P-AI project (tool share connector).

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::body::Bytes;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::oneshot;

/// Most shares at once (the P2P-AI gateway allows 2 per key).
pub const MAX_SHARES: usize = 2;
/// Most calls waiting for the owner at once.
pub const MAX_PENDING: usize = 16;
/// How long a call waits for the owner (the gateway gives up after 5 minutes).
pub const DECIDE_TIMEOUT: Duration = Duration::from_secs(240);
/// Largest result the P2P-AI gateway accepts.
pub const MAX_RESULT_BYTES: usize = 48 * 1024;
const MAX_POLL_BYTES: usize = 5 * 64 * 1024 + 16 * 1024;
const MAX_MCP_BYTES: usize = 1 << 20;
const HISTORY: usize = 50;
const POLL_WAIT_S: u64 = 25;

fn refuse(status: StatusCode, code: &str, msg: &str) -> Response {
    (status, Json(json!({ "error": msg, "code": code }))).into_response()
}

fn off() -> Option<Response> {
    if crate::p2p_control::enabled() {
        None
    } else {
        Some(refuse(
            StatusCode::NOT_FOUND,
            "p2p_control_off",
            "P2P control is off; start the runtime with --enable-p2p-control",
        ))
    }
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------------------------------------------
// Validation (the same patterns the P2P-AI gateway enforces, checked here first for clear answers)
// ---------------------------------------------------------------------------------------------------------------

/// Share name: `^[a-z][a-z0-9_]{0,15}$`.
pub fn valid_share_name(s: &str) -> bool {
    pattern(s, 16)
}

/// Server or tool name as P2P-AI accepts it: `^[a-z][a-z0-9_]{0,23}$`.
pub fn valid_part(s: &str) -> bool {
    pattern(s, 24)
}

fn pattern(s: &str, max: usize) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= max
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// `shr_` / `shc_` + 16 lowercase hex.
pub fn valid_id(s: &str, prefix: &str) -> bool {
    s.len() == prefix.len() + 16
        && s.starts_with(prefix)
        && s[prefix.len()..]
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn valid_project_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

fn valid_key(s: &str) -> bool {
    (16..=512).contains(&s.len()) && s.bytes().all(|c| (0x21..=0x7e).contains(&c))
}

fn loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "[::1]" | "::1")
}

/// The gateway base URL if allowed: https anywhere, or http on a loopback address; no credentials, query,
/// fragment or path (CWE-918, NIST SC-8).
pub fn gateway_base(url: &str) -> Option<String> {
    let u = reqwest::Url::parse(url).ok()?;
    let host = u.host_str()?;
    let scheme_ok = match u.scheme() {
        "https" => true,
        // SECURITY-WARNING: plain http only to this computer (a local test gateway); never across a network.
        "http" => loopback_host(host),
        _ => false,
    };
    let clean = u.username().is_empty()
        && u.password().is_none()
        && u.query().is_none()
        && u.fragment().is_none()
        && (u.path() == "/" || u.path().is_empty());
    (scheme_ok && clean).then(|| u.as_str().trim_end_matches('/').to_string())
}

/// The local MCP gateway: `NEXUS_MCP_GATEWAY_URL` (http(s) on loopback) and `NEXUS_MCP_GATEWAY_TOKEN` (32+ bytes).
pub fn mcp_gateway() -> Option<(String, String)> {
    let url = std::env::var("NEXUS_MCP_GATEWAY_URL").ok()?;
    let token = std::env::var("NEXUS_MCP_GATEWAY_TOKEN").ok()?;
    let u = reqwest::Url::parse(&url).ok()?;
    // SECURITY: the MCP gateway runs the owner's tools; only ever reach it on this computer (CWE-918).
    let ok = matches!(u.scheme(), "http" | "https")
        && u.host_str().is_some_and(loopback_host)
        && u.username().is_empty()
        && u.password().is_none();
    (ok && token.len() >= 32).then(|| (u.as_str().trim_end_matches('/').to_string(), token))
}

// ---------------------------------------------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct SharedTool {
    server: String,
    tool: String,
    level: String,
}

struct Share {
    id: String,
    name: String,
    project_id: String,
    gateway: String,
    /// The weakest walls of its tools: `host`, `container` or `vm`.
    runs_in: &'static str,
    tools: Vec<SharedTool>,
    expires_at: i64,
    stop: Arc<AtomicBool>,
    state: &'static str,
    answered: u64,
    declined: u64,
    failed: u64,
    last_poll_unix: i64,
}

struct Pending {
    share_id: String,
    tool: String,
    level: String,
    run_id: String,
    caller_key_id: String,
    args_sha16: String,
    ask_owner: bool,
    args_preview: String,
    created: i64,
    tx: oneshot::Sender<bool>,
}

#[derive(Default)]
struct Connector {
    shares: Vec<Share>,
    pending: HashMap<String, Pending>,
    history: VecDeque<Value>,
}

fn connector() -> &'static Mutex<Connector> {
    static C: OnceLock<Mutex<Connector>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(Connector::default()))
}

fn lock() -> std::sync::MutexGuard<'static, Connector> {
    connector().lock().unwrap_or_else(|p| p.into_inner())
}

fn record(share_id: &str, call_id: &str, tool: &str, args_sha16: &str, outcome: &str) {
    let row = json!({ "at": now_unix(), "share": share_id, "call": call_id, "tool": tool, "outcome": outcome });
    {
        let mut c = lock();
        if c.history.len() >= HISTORY {
            c.history.pop_front();
        }
        c.history.push_back(row);
        if let Some(s) = c.shares.iter_mut().find(|s| s.id == share_id) {
            match outcome {
                "answered" => s.answered += 1,
                "declined" | "timed_out" => s.declined += 1,
                _ => s.failed += 1,
            }
        }
    }
    // SECURITY: audit the call's outcome, never its arguments or result (NIST AU-2, CWE-532).
    tracing::info!(target: "security", event = "tool_share_call", share = share_id, call = call_id, tool = tool, args_sha256_16 = args_sha16, outcome = outcome);
}

// ---------------------------------------------------------------------------------------------------------------
// HTTP clients
// ---------------------------------------------------------------------------------------------------------------

/// The client for one P2P-AI gateway: optional pasted CA as the only root, no redirects, bounded timeouts.
fn gateway_client(base: &str, ca_pem: Option<&str>) -> Result<reqwest::Client, &'static str> {
    let url = reqwest::Url::parse(base).map_err(|_| "the gateway address is not a URL")?;
    let cert = match ca_pem.filter(|p| !p.trim().is_empty()) {
        Some(pem) if pem.len() > 16 * 1024 => return Err("the CA certificate is too large"),
        Some(pem) => Some(
            reqwest::Certificate::from_pem(pem.as_bytes())
                .map_err(|_| "the CA certificate is not a PEM certificate")?,
        ),
        None => None,
    };
    // A gateway on this computer (http, or https with its own CA) gets the protected local client: no proxy.
    nexus_tls::local::client_for(&url, |b| {
        let b = b
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(POLL_WAIT_S + 15));
        match cert {
            // SECURITY: a pasted CA (the gateway's own) replaces the public roots for this gateway (CWE-295).
            Some(c) => b.tls_built_in_root_certs(false).add_root_certificate(c),
            None => b,
        }
    })
    .map_err(|_| "the HTTP client could not be built")
}

/// One request to this computer's own MCP gateway.
///
/// # Security
/// [`nexus_tls::LocalClient`]: this computer only, no proxy, no redirect, 30 s, because it carries the gateway token
/// and the call's arguments (CWE-200, CWE-601, CWE-918).
fn mcp_request(
    method: reqwest::Method,
    url: String,
) -> Result<reqwest::RequestBuilder, nexus_tls::LocalHttpError> {
    nexus_tls::LocalClient::new(|b| b.timeout(Duration::from_secs(30)))?.request(method, url)
}

async fn read_bounded(r: reqwest::Response, cap: usize) -> Option<Vec<u8>> {
    if r.content_length().is_some_and(|n| n as usize > cap) {
        return None;
    }
    let mut out = Vec::new();
    let mut r = r;
    while let Ok(Some(chunk)) = r.chunk().await {
        // SECURITY: stop reading past the cap (CWE-400).
        if out.len() + chunk.len() > cap {
            return None;
        }
        out.extend_from_slice(&chunk);
    }
    Some(out)
}

/// The local MCP gateway's tools: `[{server, tool, level, purpose, schema?, shareable}]`.
async fn local_tools() -> Result<Vec<Value>, (StatusCode, &'static str, &'static str)> {
    let (url, token) = mcp_gateway().ok_or((
        StatusCode::CONFLICT,
        "mcp_not_configured",
        "start nexus-runtime by hand with NEXUS_MCP_GATEWAY_URL (loopback) and NEXUS_MCP_GATEWAY_TOKEN; NEXUS Desktop does not pass them on",
    ))?;
    let r = mcp_request(reqwest::Method::GET, format!("{url}/v1/tools"))
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "mcp_client",
                "the local network client could not start",
            )
        })?
        .bearer_auth(token)
        .send()
        .await
        .map_err(|_| {
            (
                StatusCode::BAD_GATEWAY,
                "mcp_unreachable",
                "the local MCP gateway did not answer",
            )
        })?;
    if !r.status().is_success() {
        return Err((
            StatusCode::BAD_GATEWAY,
            "mcp_refused",
            "the local MCP gateway refused the tool list",
        ));
    }
    let body = read_bounded(r, 4 * MAX_MCP_BYTES).await.ok_or((
        StatusCode::BAD_GATEWAY,
        "mcp_too_large",
        "the tool list is too large",
    ))?;
    let v: Value = serde_json::from_slice(&body).map_err(|_| {
        (
            StatusCode::BAD_GATEWAY,
            "mcp_bad_answer",
            "the tool list was not JSON",
        )
    })?;
    let tools = v
        .get("tools")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    Ok(tools
        .iter()
        .take(512)
        .filter_map(|t| {
            let server = t.get("server_name")?.as_str()?;
            let tool = t.get("tool_name")?.as_str()?;
            let level = match t.get("side_effect_level").and_then(Value::as_str) {
                Some(l @ ("readonly" | "write" | "destructive")) => l,
                _ => return None,
            };
            let purpose: String = t
                .get("one_line_purpose")
                .and_then(Value::as_str)
                .unwrap_or("")
                .chars()
                .filter(|c| !c.is_control())
                .take(300)
                .collect();
            let schema = t
                .get("full_schema_json")
                .and_then(Value::as_str)
                .filter(|s| s.len() <= 16 * 1024)
                .and_then(|s| serde_json::from_str::<Value>(s).ok())
                .filter(Value::is_object);
            Some(json!({
                "server": server.chars().take(64).collect::<String>(),
                "tool": tool.chars().take(64).collect::<String>(),
                "level": level,
                "purpose": purpose,
                "schema": schema,
                "shareable": valid_part(server) && valid_part(tool),
                "runs_in": walls(t.get("runs_in").and_then(Value::as_str)),
            }))
        })
        .collect())
}

/// How a tool's server is kept apart from this computer, as the local MCP gateway enforces it (TRC-4). A gateway from
/// before that answers nothing, and everything not known to be contained is `host`: a badge may never claim more
/// than is true (CWE-451).
fn walls(told: Option<&str>) -> &'static str {
    match told {
        Some("container") => "container",
        Some("vm") => "vm",
        _ => "host",
    }
}

/// The weakest walls of all the tools of a share: one tool without them makes the whole share `host`.
fn weakest_walls<'a>(tools: impl Iterator<Item = &'a str>) -> &'static str {
    let mut out = "vm";
    for t in tools {
        match (t, out) {
            ("vm", _) | ("container", "container") => {}
            ("container", _) => out = "container",
            _ => return "host",
        }
    }
    out
}

/// Runs one call on the local MCP gateway; returns (result text, is_error).
async fn run_local(server: &str, tool: &str, args: &Value) -> (String, bool) {
    let Some((url, token)) = mcp_gateway() else {
        return ("the sharer's MCP gateway is not configured".into(), true);
    };
    let body = json!({ "server": server, "tool": tool, "arguments": args });
    let Ok(req) = mcp_request(reqwest::Method::POST, format!("{url}/v1/tools/call")) else {
        return ("the sharer's MCP gateway could not be reached".into(), true);
    };
    let r = match req.bearer_auth(token).json(&body).send().await {
        Ok(r) => r,
        Err(_) => {
            return (
                "the tool did not answer on the sharer's computer".into(),
                true,
            )
        }
    };
    let status = r.status();
    match status.as_u16() {
        200 => {}
        202 => {
            return (
                "this tool needs an approval in the sharer's own MCP gateway; ask the sharer"
                    .into(),
                true,
            )
        }
        422 => {
            return (
                "the arguments do not satisfy the tool's input schema".into(),
                true,
            )
        }
        503 => {
            return (
                "the tool's server is not available on the sharer's computer".into(),
                true,
            )
        }
        _ => return ("the tool failed on the sharer's computer".into(), true),
    }
    let Some(b) = read_bounded(r, MAX_MCP_BYTES).await else {
        return ("the tool's answer is too large to share".into(), true);
    };
    let v: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
    let result = v.get("result").cloned().unwrap_or(Value::Null);
    let is_error = result
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    (serde_json::to_string(&result).unwrap_or_default(), is_error)
}

/// The text that may leave this computer for a result: the egress check (refuse on a credential marker) and the
/// gateway's size cap.
pub fn outbound_result(text: String, is_error: bool) -> (String, bool) {
    if crate::mesh_egress::guard_text(crate::mesh_egress::EgressPath::ToolShareResult, &text)
        .is_err()
    {
        // SECURITY: never send what looks like a credential to another member's run (CWE-798, CWE-200).
        return (
            "the result was withheld: it looked like it contained a credential".into(),
            true,
        );
    }
    if text.len() > MAX_RESULT_BYTES {
        return (
            "the result is larger than a tool share may return (48 KiB)".into(),
            true,
        );
    }
    (text, is_error)
}

// ---------------------------------------------------------------------------------------------------------------
// The share loop
// ---------------------------------------------------------------------------------------------------------------

struct Link {
    client: reqwest::Client,
    base: String,
    key: String,
}

impl Link {
    async fn answer(&self, share: &str, call: &str, body: Value) {
        let _ = self
            .client
            .post(format!("{}/v1/tool-shares/{share}/calls/{call}", self.base))
            .bearer_auth(&self.key)
            .timeout(Duration::from_secs(20))
            .json(&body)
            .send()
            .await;
    }
}

/// Which shared tool a call names ("server.tool"), from this share's own list only (CWE-639).
fn find_tool(tools: &[SharedTool], name: &str) -> Option<SharedTool> {
    let (server, tool) = name.split_once('.')?;
    tools
        .iter()
        .find(|t| t.server == server && t.tool == tool)
        .cloned()
}

async fn handle_call(link: Arc<Link>, share_id: String, tools: Vec<SharedTool>, call: Value) {
    let Some(call_id) = call
        .get("id")
        .and_then(Value::as_str)
        .filter(|i| valid_id(i, "shc_"))
        .map(str::to_string)
    else {
        return; // malformed record: the gateway times it out
    };
    let name = call
        .get("tool")
        .and_then(Value::as_str)
        .unwrap_or("")
        .chars()
        .take(64)
        .collect::<String>();
    let sha16: String = call
        .get("arguments_sha256")
        .and_then(Value::as_str)
        .unwrap_or("")
        .chars()
        .filter(char::is_ascii_hexdigit)
        .take(16)
        .collect();
    let Some(t) = find_tool(&tools, &name) else {
        record(&share_id, &call_id, &name, &sha16, "refused");
        link.answer(
            &share_id,
            &call_id,
            json!({ "result": "this tool is not part of the share", "is_error": true }),
        )
        .await;
        return;
    };
    let args = match call.get("arguments") {
        Some(a @ Value::Object(_)) => a.clone(),
        None | Some(Value::Null) => json!({}),
        _ => {
            record(&share_id, &call_id, &name, &sha16, "refused");
            link.answer(
                &share_id,
                &call_id,
                json!({ "result": "the arguments must be a JSON object", "is_error": true }),
            )
            .await;
            return;
        }
    };
    let ask_owner = call
        .get("ask_owner")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    // SECURITY: the level is our own (from the local MCP gateway at share time), never the record's (LLM06).
    if t.level != "readonly" || ask_owner {
        let (tx, rx) = oneshot::channel();
        let queued = {
            let mut c = lock();
            if c.pending.len() >= MAX_PENDING {
                false
            } else {
                let preview: String = serde_json::to_string(&args)
                    .unwrap_or_default()
                    .chars()
                    .take(2000)
                    .collect();
                c.pending.insert(
                    call_id.clone(),
                    Pending {
                        share_id: share_id.clone(),
                        tool: name.clone(),
                        level: t.level.clone(),
                        run_id: call
                            .get("run_id")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .chars()
                            .take(64)
                            .collect(),
                        caller_key_id: call
                            .get("caller_key_id")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .chars()
                            .take(64)
                            .collect(),
                        args_sha16: sha16.clone(),
                        ask_owner,
                        args_preview: preview,
                        created: now_unix(),
                        tx,
                    },
                );
                true
            }
        };
        let approved =
            queued && matches!(tokio::time::timeout(DECIDE_TIMEOUT, rx).await, Ok(Ok(true)));
        lock().pending.remove(&call_id);
        if !approved {
            record(
                &share_id,
                &call_id,
                &name,
                &sha16,
                if queued { "declined" } else { "busy" },
            );
            link.answer(
                &share_id,
                &call_id,
                json!({ "result": "the sharer did not approve this call", "denied": true }),
            )
            .await;
            return;
        }
    }
    let (text, is_error) = run_local(&t.server, &t.tool, &args).await;
    let (text, is_error) = outbound_result(text, is_error);
    record(
        &share_id,
        &call_id,
        &name,
        &sha16,
        if is_error { "tool_error" } else { "answered" },
    );
    link.answer(
        &share_id,
        &call_id,
        json!({ "result": text, "is_error": is_error }),
    )
    .await;
}

async fn share_loop(
    link: Arc<Link>,
    share_id: String,
    tools: Vec<SharedTool>,
    stop: Arc<AtomicBool>,
) {
    let mut failures = 0u32;
    let ended = loop {
        if stop.load(Ordering::SeqCst) {
            break "stopped";
        }
        let r = link
            .client
            .get(format!(
                "{}/v1/tool-shares/{share_id}/calls?wait_s={POLL_WAIT_S}",
                link.base
            ))
            .bearer_auth(&link.key)
            .send()
            .await;
        let r = match r {
            Ok(r) => r,
            Err(_) => {
                failures += 1;
                // The gateway ends a share 60 s after its last poll; retry quickly, then give up.
                if failures > 6 {
                    break "unreachable";
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        match r.status().as_u16() {
            200 => failures = 0,
            404 => break "ended",
            401 | 403 => break "refused",
            _ => {
                failures += 1;
                if failures > 6 {
                    break "unreachable";
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        }
        if let Some(s) = lock().shares.iter_mut().find(|s| s.id == share_id) {
            s.last_poll_unix = now_unix();
        }
        let Some(body) = read_bounded(r, MAX_POLL_BYTES).await else {
            continue;
        };
        let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        for call in v
            .get("data")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .take(4)
        {
            tokio::spawn(handle_call(
                link.clone(),
                share_id.clone(),
                tools.clone(),
                call,
            ));
        }
    };
    if ended == "stopped" {
        let _ = link
            .client
            .delete(format!("{}/v1/tool-shares/{share_id}", link.base))
            .bearer_auth(&link.key)
            .timeout(Duration::from_secs(15))
            .send()
            .await;
    }
    let mut c = lock();
    if let Some(s) = c.shares.iter_mut().find(|s| s.id == share_id) {
        s.state = ended;
    }
    // Calls still waiting for the owner can no longer be answered usefully.
    let gone: Vec<String> = c
        .pending
        .iter()
        .filter(|(_, p)| p.share_id == share_id)
        .map(|(k, _)| k.clone())
        .collect();
    for k in gone {
        if let Some(p) = c.pending.remove(&k) {
            let _ = p.tx.send(false);
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------------------------------------------

fn parse<T: for<'de> Deserialize<'de>>(body: &Bytes) -> Result<T, Box<Response>> {
    if body.len() > 64 * 1024 {
        return Err(Box::new(refuse(
            StatusCode::PAYLOAD_TOO_LARGE,
            "too_large",
            "the body is too large",
        )));
    }
    serde_json::from_slice(body).map_err(|_| {
        Box::new(refuse(
            StatusCode::BAD_REQUEST,
            "bad_json",
            "the body is not the expected JSON",
        ))
    })
}

/// `GET /v1/nexus/p2p/control/tool-share`.
pub async fn handle_status() -> Response {
    if let Some(r) = off() {
        return r;
    }
    let c = lock();
    let shares: Vec<Value> = c
        .shares
        .iter()
        .map(|s| {
            json!({
                "id": s.id, "name": s.name, "project_id": s.project_id, "gateway": s.gateway, "runs_in": s.runs_in, "state": s.state,
                "expires_at": s.expires_at, "last_poll_unix": s.last_poll_unix,
                "answered": s.answered, "declined": s.declined, "failed": s.failed,
                "tools": s.tools.iter().map(|t| json!({ "server": t.server, "tool": t.tool, "level": t.level })).collect::<Vec<_>>(),
            })
        })
        .collect();
    let pending: Vec<Value> = c
        .pending
        .iter()
        .map(|(id, p)| {
            json!({
                "call_id": id, "share": p.share_id, "tool": p.tool, "level": p.level, "run_id": p.run_id,
                "caller_key_id": p.caller_key_id, "arguments_sha256_16": p.args_sha16, "ask_owner": p.ask_owner,
                // The owner must see what will run before approving; shown as text only in the desktop.
                "arguments_preview": p.args_preview, "waiting_since": p.created,
            })
        })
        .collect();
    Json(json!({
        "mcp_configured": mcp_gateway().is_some(),
        "shares": shares,
        "pending": pending,
        "history": c.history.iter().rev().cloned().collect::<Vec<_>>(),
    }))
    .into_response()
}

/// `GET /v1/nexus/p2p/control/tool-share/local-tools`.
pub async fn handle_local_tools() -> Response {
    if let Some(r) = off() {
        return r;
    }
    match local_tools().await {
        Ok(t) => Json(json!({ "tools": t })).into_response(),
        Err((s, code, msg)) => refuse(s, code, msg),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolPick {
    server: String,
    tool: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StartBody {
    gateway_url: String,
    api_key: String,
    #[serde(default)]
    ca_pem: Option<String>,
    project_id: String,
    name: String,
    tools: Vec<ToolPick>,
    #[serde(default)]
    ttl_s: Option<u32>,
}

/// `POST /v1/nexus/p2p/control/tool-share/start`.
pub async fn handle_start(body: Bytes) -> Response {
    if let Some(r) = off() {
        return r;
    }
    let b: StartBody = match parse(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let Some(base) = gateway_base(&b.gateway_url) else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "bad_gateway_url",
            "the gateway address must be https (or http on 127.0.0.1), without a path",
        );
    };
    if !valid_key(&b.api_key) {
        return refuse(
            StatusCode::BAD_REQUEST,
            "bad_key",
            "the API key must be 16-512 visible characters",
        );
    }
    if !valid_project_id(&b.project_id) || !valid_share_name(&b.name) {
        return refuse(StatusCode::BAD_REQUEST, "bad_name", "the share name must be a-z, 0-9 or _ (up to 16, starting with a letter) and the project id plain");
    }
    if b.tools.is_empty() || b.tools.len() > 32 {
        return refuse(StatusCode::BAD_REQUEST, "bad_tools", "pick 1 to 32 tools");
    }
    if b.ttl_s.is_some_and(|t| !(60..=28_800).contains(&t)) {
        return refuse(
            StatusCode::BAD_REQUEST,
            "bad_ttl",
            "the share time must be 60 seconds to 8 hours",
        );
    }
    if lock()
        .shares
        .iter()
        .filter(|s| s.state == "running")
        .count()
        >= MAX_SHARES
    {
        return refuse(
            StatusCode::TOO_MANY_REQUESTS,
            "share_limit",
            "two shares are running; stop one first",
        );
    }
    // SECURITY: levels and schemas come from the local MCP gateway, never the request (CWE-915).
    let local = match local_tools().await {
        Ok(t) => t,
        Err((s, code, msg)) => return refuse(s, code, msg),
    };
    let mut picked = Vec::new();
    let mut wire = Vec::new();
    let mut in_what = Vec::new();
    for p in &b.tools {
        let Some(t) = local.iter().find(|t| {
            t["server"] == p.server.as_str()
                && t["tool"] == p.tool.as_str()
                && t["shareable"] == true
        }) else {
            return refuse(
                StatusCode::BAD_REQUEST,
                "unknown_tool",
                "a picked tool is not offered by the local MCP gateway or cannot be shared",
            );
        };
        let level = t["level"].as_str().unwrap_or("destructive").to_string();
        let mut w = json!({ "server": p.server, "tool": p.tool, "level": level });
        if let Some(d) = t["purpose"].as_str().filter(|d| !d.is_empty()) {
            w["description"] = json!(d);
        }
        if t["schema"].is_object() {
            w["parameters"] = t["schema"].clone();
        }
        wire.push(w);
        in_what.push(t["runs_in"].as_str().unwrap_or("host"));
        picked.push(SharedTool {
            server: p.server.clone(),
            tool: p.tool.clone(),
            level,
        });
    }
    let client = match gateway_client(&base, b.ca_pem.as_deref()) {
        Ok(c) => c,
        Err(m) => return refuse(StatusCode::BAD_REQUEST, "bad_ca", m),
    };
    let mut create = json!({ "project_id": b.project_id, "name": b.name, "tools": wire });
    if let Some(t) = b.ttl_s {
        create["ttl_s"] = json!(t);
    }
    // Where the tools run is told to the people whose runs may call them (tool-places.md on the P2P-AI side).
    let runs_in = weakest_walls(in_what.into_iter());
    create["runs_in"] = json!(runs_in);
    let post = |body: &Value| {
        client
            .post(format!("{base}/v1/tool-shares"))
            .bearer_auth(&b.api_key)
            .timeout(Duration::from_secs(20))
            .json(body)
            .send()
    };
    let mut sent = post(&create).await;
    if matches!(&sent, Ok(r) if r.status() == StatusCode::BAD_REQUEST) {
        // A gateway from before `runs_in` refuses the unknown field; nothing else about the share changes without it.
        if let Some(o) = create.as_object_mut() {
            o.remove("runs_in");
        }
        sent = post(&create).await;
    }
    let r = match sent {
        Ok(r) => r,
        Err(_) => {
            return refuse(
                StatusCode::BAD_GATEWAY,
                "gateway_unreachable",
                "the gateway did not answer (address, certificate or network)",
            )
        }
    };
    let status = r.status().as_u16();
    let answer: Value = read_bounded(r, 256 * 1024)
        .await
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(Value::Null);
    if status != 201 {
        // The gateway's own code is a fixed word; pass only that (CWE-209).
        let code: String = answer
            .pointer("/error/code")
            .or_else(|| answer.get("code"))
            .and_then(Value::as_str)
            .unwrap_or("refused")
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
            .take(40)
            .collect();
        return refuse(
            StatusCode::BAD_GATEWAY,
            "gateway_refused",
            &format!("the gateway refused the share ({status} {code})"),
        );
    }
    let Some(id) = answer
        .get("id")
        .and_then(Value::as_str)
        .filter(|i| valid_id(i, "shr_"))
        .map(str::to_string)
    else {
        return refuse(
            StatusCode::BAD_GATEWAY,
            "gateway_bad_answer",
            "the gateway's answer had no share id",
        );
    };
    let stop = Arc::new(AtomicBool::new(false));
    lock().shares.push(Share {
        id: id.clone(),
        name: b.name.clone(),
        project_id: b.project_id.clone(),
        gateway: base.clone(),
        runs_in,
        tools: picked.clone(),
        expires_at: answer
            .get("expires_at")
            .and_then(Value::as_i64)
            .unwrap_or(0),
        stop: stop.clone(),
        state: "running",
        answered: 0,
        declined: 0,
        failed: 0,
        last_poll_unix: 0,
    });
    tracing::info!(target: "security", event = "tool_share_started", share = %id, tools = picked.len());
    let link = Arc::new(Link {
        client,
        base,
        key: b.api_key,
    });
    tokio::spawn(share_loop(link, id.clone(), picked, stop));
    (
        StatusCode::CREATED,
        Json(json!({ "id": id, "state": "running" })),
    )
        .into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StopBody {
    id: String,
}

/// `POST /v1/nexus/p2p/control/tool-share/stop`: the loop ends after its current poll and deletes the share.
pub async fn handle_stop(body: Bytes) -> Response {
    if let Some(r) = off() {
        return r;
    }
    let b: StopBody = match parse(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let mut c = lock();
    match c
        .shares
        .iter_mut()
        .find(|s| s.id == b.id && s.state == "running")
    {
        Some(s) => {
            s.stop.store(true, Ordering::SeqCst);
            s.state = "stopping";
            tracing::info!(target: "security", event = "tool_share_stop", share = %s.id);
            Json(json!({ "id": b.id, "state": "stopping" })).into_response()
        }
        None => refuse(
            StatusCode::NOT_FOUND,
            "not_found",
            "no running share with this id",
        ),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DecideBody {
    call_id: String,
    approve: bool,
}

/// `POST /v1/nexus/p2p/control/tool-share/decide`: the owner's answer for one waiting call.
pub async fn handle_decide(body: Bytes) -> Response {
    if let Some(r) = off() {
        return r;
    }
    let b: DecideBody = match parse(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let p = lock().pending.remove(&b.call_id);
    match p {
        Some(p) => {
            let _ = p.tx.send(b.approve);
            tracing::info!(target: "security", event = "tool_share_decision", call = %b.call_id, approve = b.approve);
            Json(json!({ "call_id": b.call_id, "approved": b.approve })).into_response()
        }
        None => refuse(
            StatusCode::NOT_FOUND,
            "not_found",
            "no call with this id is waiting",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One tool that runs directly on this computer makes the share `host`; an unknown word is never "contained".
    #[test]
    fn the_weakest_walls_name_the_share() {
        let of = |l: &[&str]| weakest_walls(l.iter().map(|t| walls(Some(t))));
        assert_eq!(of(&["vm", "vm"]), "vm");
        assert_eq!(of(&["vm", "container", "vm"]), "container");
        assert_eq!(of(&["container", "host"]), "host");
        assert_eq!(of(&["container", "Container"]), "host");
        assert_eq!(walls(None), "host");
    }

    #[test]
    fn names_follow_the_gateways_patterns() {
        assert!(valid_share_name("ann_1"));
        assert!(!valid_share_name("Ann"));
        assert!(!valid_share_name("1ann"));
        assert!(!valid_share_name(&"a".repeat(17)));
        assert!(valid_part("read_file"));
        assert!(!valid_part("read-file"));
        assert!(valid_id("shc_0123456789abcdef", "shc_"));
        assert!(!valid_id("shc_0123456789ABCDEF", "shc_"));
        assert!(!valid_id("shr_0123456789abcdef", "shc_"));
    }

    #[test]
    fn gateway_urls_are_https_or_loopback_http_only() {
        assert_eq!(
            gateway_base("https://gw.example.org").as_deref(),
            Some("https://gw.example.org")
        );
        assert_eq!(
            gateway_base("http://127.0.0.1:8080/").as_deref(),
            Some("http://127.0.0.1:8080")
        );
        assert!(gateway_base("http://gw.example.org").is_none());
        assert!(gateway_base("http://10.0.0.5:8080").is_none());
        assert!(gateway_base("https://u:p@gw.example.org").is_none());
        assert!(gateway_base("https://gw.example.org/x").is_none());
        assert!(gateway_base("https://gw.example.org?a=1").is_none());
        assert!(gateway_base("file:///etc/passwd").is_none());
    }

    #[test]
    fn calls_resolve_only_to_tools_of_the_share() {
        let tools = vec![SharedTool {
            server: "notes".into(),
            tool: "find".into(),
            level: "readonly".into(),
        }];
        assert_eq!(find_tool(&tools, "notes.find").unwrap().tool, "find");
        assert!(find_tool(&tools, "notes.delete").is_none());
        assert!(find_tool(&tools, "shell.run").is_none());
        assert!(find_tool(&tools, "notesfind").is_none());
    }

    #[test]
    fn results_with_credentials_or_too_large_never_leave() {
        assert_eq!(
            outbound_result("3 notes".into(), false),
            ("3 notes".into(), false)
        );
        let (t, e) = outbound_result("token: sk-AAAABBBBCCCCDDDDEEEE".into(), false);
        assert!(e && !t.contains("AAAA"));
        assert!(outbound_result("x".repeat(MAX_RESULT_BYTES + 1), false).1);
    }

    #[test]
    fn bodies_refuse_unknown_fields() {
        assert!(serde_json::from_str::<StartBody>(r#"{"gateway_url":"https://a","api_key":"k","project_id":"p","name":"n","tools":[],"level":"readonly"}"#).is_err());
        assert!(serde_json::from_str::<ToolPick>(
            r#"{"server":"a","tool":"b","level":"readonly"}"#
        )
        .is_err());
        assert!(serde_json::from_str::<DecideBody>(
            r#"{"call_id":"shc_0123456789abcdef","approve":true,"all":true}"#
        )
        .is_err());
    }
}
