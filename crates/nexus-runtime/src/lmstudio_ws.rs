// =============================================================================
// Security references in this file: NIST CM-7, CWE-1385, CWE-346, CWE-350, CWE-306, NIST AU-2, CWE-20, CWE-400 (cited in the comments below).
//
// File: crates/nexus-runtime/src/lmstudio_ws.rs
// Purpose: NTI-79 — an opt-in minimal subset of the WebSocket protocol that LM Studio's SDKs (`@lmstudio/sdk`,
//          `lmstudio` for Python) and the `lms` command speak, so their example scripts can use the native runtime:
//            GET /llm        (WebSocket) getOrLoad, loadModel, unloadModel, listLoaded, getModelInfo,
//                            getLoadConfig, getBasePredictionConfig, predict, tokenize, countTokens,
//                            applyPromptTemplate
//            GET /embedding  (WebSocket) the same model endpoints, embedString, tokenize, countTokens
//            GET /system     (WebSocket) listDownloadedModels, version
//          Everything else (plugins, repository downloads, file uploads, runtime engine swaps, signals) answers
//          "not supported by NEXUS". The protocol was written down from the MIT-licensed SDK source only
//          (docs/research/nti-items/08-lmstudio-sdk-protocol.md); LM Studio itself was never inspected.
// Inputs:  WebSocket text frames from local clients (untrusted): an authentication packet, then JSON messages
//          (`rpcCall`, `channelCreate`, `channelSend`, `keepAlive`, ...).
// Outputs: JSON text frames (`rpcResult`, `rpcError`, `channelSend`, `channelClose`, `channelError`, `keepAliveAck`).
// Trust boundaries: every prediction goes through the runtime's own OpenAI chat handler
//          (`lmstudio_api::openai_stream`), so content gates, licence checks and engine limits apply unchanged.
// Security controls:
//   - NIST CM-7: off unless NEXUS_LMSTUDIO_API=1 (same switch as the REST layer); unsupported namespaces are not routed.
//   - CWE-1385 / CWE-346: cross-site WebSocket hijacking: a browser `Origin` that is not a local app origin is refused
//     before the upgrade; without a management token the `Host` must name this computer (CWE-350, DNS rebinding).
//   - CWE-306: with a management token set, the authentication packet's `clientPasskey` must equal it (constant time);
//     failures are recorded as security events (NIST AU-2) without the presented value.
//   - CWE-20: strict message shapes; unknown message types close the socket; model names through
//     `validate_model_name`; only text chat parts; tool and structured-output settings refused.
//   - CWE-400 / CWE-770: frame cap 4 MiB, at most 8 open channels and 16 RPCs in flight per socket, 10 s to
//     authenticate, 60 s idle timeout, bounded history, stop strings and token counts.
//   - CWE-918 / CWE-94: no downloads, no plugins, no client-named servers; nothing here connects anywhere.
//   - CWE-200: model paths are reported relative to the models folder, never as absolute host paths.
// Dependencies: axum (ws feature, already enabled for the Domain XIV debugger), tokio, futures-util, serde_json.
// =============================================================================

use crate::lmstudio_api::{
    bits_for, enabled, ensure_loaded, local_models, openai_stream, params_from_label,
    quant_from_label, GenItem, LocalModel, Piece, ThinkSplitter,
};
use crate::server::{
    constant_time_eq, is_allowed_localhost_origin, is_local_host_header, validate_model_name,
    RuntimeAppState,
};
use crate::tokenizer::ChatMessageInput;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Semaphore};

/// Largest accepted WebSocket message or frame (same cap as the REST chat body).
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// Open channels (loads, predictions) per socket.
pub const MAX_OPEN_CHANNELS: usize = 8;
/// RPCs being answered at once per socket.
pub const MAX_INFLIGHT_RPCS: usize = 16;
/// Time allowed for the authentication packet.
pub const AUTH_TIMEOUT: Duration = Duration::from_secs(10);
/// A socket with no message for this long is closed (the SDK sends `keepAlive` every 5 s).
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Chat messages in one prediction.
pub const MAX_HISTORY: usize = 512;
/// Characters in one tokenize/countTokens/embedString input.
pub const MAX_INPUT_CHARS: usize = 1024 * 1024;
/// Tokens one prediction may ask for.
pub const MAX_PREDICTED_TOKENS: u64 = 32_768;

/// The namespace a socket was opened on (`<baseUrl>/<namespace>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Namespace {
    Llm,
    Embedding,
    System,
}

impl Namespace {
    fn name(self) -> &'static str {
        match self {
            Namespace::Llm => "llm",
            Namespace::Embedding => "embedding",
            Namespace::System => "system",
        }
    }
}

// ----------------------------------------------------------------------------- upgrade

/// `GET /llm` (WebSocket upgrade).
pub async fn handle_llm(
    State(state): State<Arc<RuntimeAppState>>,
    headers: HeaderMap,
    ws: Option<WebSocketUpgrade>,
) -> Response {
    upgrade(state, &headers, ws, Namespace::Llm)
}

/// `GET /embedding` (WebSocket upgrade).
pub async fn handle_embedding(
    State(state): State<Arc<RuntimeAppState>>,
    headers: HeaderMap,
    ws: Option<WebSocketUpgrade>,
) -> Response {
    upgrade(state, &headers, ws, Namespace::Embedding)
}

/// `GET /system` (WebSocket upgrade).
pub async fn handle_system(
    State(state): State<Arc<RuntimeAppState>>,
    headers: HeaderMap,
    ws: Option<WebSocketUpgrade>,
) -> Response {
    upgrade(state, &headers, ws, Namespace::System)
}

fn refuse_upgrade(status: StatusCode, kind: &str, message: &str) -> Response {
    (
        status,
        Json(json!({"error": {"type": kind, "message": message}})),
    )
        .into_response()
}

/// Checks the switch, the `Origin` and the `Host` before accepting the WebSocket.
///
/// Security: browsers send no CORS preflight for WebSockets, so a web page on any site could otherwise drive this
/// socket (cross-site WebSocket hijacking, CWE-1385). A missing `Origin` (native clients such as Node's `ws`) is
/// allowed; a present one must be a local app origin.
fn upgrade(
    state: Arc<RuntimeAppState>,
    headers: &HeaderMap,
    ws: Option<WebSocketUpgrade>,
    ns: Namespace,
) -> Response {
    if !enabled() {
        return refuse_upgrade(
            StatusCode::NOT_FOUND,
            "not_enabled",
            "the LM Studio-compatible API is off (set NEXUS_LMSTUDIO_API=1 to turn it on)",
        );
    }
    if let Some(origin) = headers.get(header::ORIGIN) {
        // SECURITY: CWE-1385 / CWE-346 — only local app origins may open the socket.
        if !origin
            .to_str()
            .map(is_allowed_localhost_origin)
            .unwrap_or(false)
        {
            crate::security_events::record(
                crate::security_events::EventKind::Refusal,
                "lmstudio-ws",
                "cross-origin-refused",
                ns.name(),
            );
            return refuse_upgrade(
                StatusCode::FORBIDDEN,
                "cross_origin_refused",
                "cross-origin WebSocket refused",
            );
        }
    }
    if state.management_token.is_none() {
        if let Some(host) = headers.get(header::HOST) {
            // SECURITY: CWE-350 — without a token the loopback bind is the only protection; a rebound name is refused.
            if !host.to_str().map(is_local_host_header).unwrap_or(false) {
                return refuse_upgrade(
                    StatusCode::FORBIDDEN,
                    "foreign_host_refused",
                    "non-local Host refused",
                );
            }
        }
    }
    // A plain GET (no upgrade headers) is answered here, after the switch check, so an off server says 404 for both.
    let Some(ws) = ws else {
        return refuse_upgrade(
            StatusCode::UPGRADE_REQUIRED,
            "upgrade_required",
            "this endpoint speaks WebSocket only",
        );
    };
    // SECURITY: CWE-400 — frames and messages are capped before they are buffered.
    ws.max_message_size(MAX_FRAME_BYTES)
        .max_frame_size(MAX_FRAME_BYTES)
        .on_upgrade(move |socket| session(socket, state, ns))
}

// ----------------------------------------------------------------------------- authentication

/// Checks the first frame: `{"authVersion": 1, "clientIdentifier": "...", "clientPasskey": "..."}`.
///
/// With a management token set, the packet must prove it in one of the two ways the SDK can send:
///   - legacy `clientPasskey` option: `clientPasskey` equals the whole token;
///   - `apiToken` / `LM_API_TOKEN`: the SDK splits a token shaped `sk-lm-<8 letters/digits>:<20 letters/digits>` into
///     identifier and passkey, so `sk-lm-<clientIdentifier>:<clientPasskey>` must equal the token. This works only when
///     the operator picked a NEXUS management token of that shape.
///
/// Both compares are constant time (CWE-208). Without a token, any well-formed packet passes (the loopback bind and
/// the Origin/Host checks are the protection, as for the REST API). The error texts are fixed and never echo what
/// was sent (CWE-209).
pub fn check_auth(text: &str, token: Option<&str>) -> Result<(), &'static str> {
    let v: Value = serde_json::from_str(text)
        .map_err(|_| "the first message must be the authentication packet")?;
    let o = v
        .as_object()
        .ok_or("the first message must be the authentication packet")?;
    if o.len() != 3 || o.get("authVersion") != Some(&json!(1)) {
        return Err("unsupported authentication packet");
    }
    let field = |k: &str| {
        o.get(k)
            .and_then(Value::as_str)
            .filter(|s| s.chars().count() <= 256)
    };
    let (Some(id), Some(pass)) = (field("clientIdentifier"), field("clientPasskey")) else {
        return Err("unsupported authentication packet");
    };
    if let Some(t) = token {
        // SECURITY: CWE-306 / CWE-208 — both forms are compared in constant time and both are always evaluated.
        let legacy = constant_time_eq(pass.as_bytes(), t.as_bytes());
        let split = constant_time_eq(format!("sk-lm-{id}:{pass}").as_bytes(), t.as_bytes());
        if !(legacy | split) {
            return Err("authentication failed");
        }
    }
    Ok(())
}

// ----------------------------------------------------------------------------- session

/// Serialized LM Studio error (`{title, cause?}`), with control characters removed and length capped (CWE-117).
fn error_obj(title: &str, cause: Option<&str>) -> Value {
    let clean = |s: &str| -> String { s.chars().filter(|c| !c.is_control()).take(400).collect() };
    let mut e = json!({ "title": clean(title) });
    if let Some(c) = cause {
        e["cause"] = json!(clean(c));
    }
    e
}

fn not_supported(endpoint: &str) -> Value {
    error_obj(
        &format!("{} is not supported by NEXUS", endpoint.chars().filter(|c| c.is_ascii_alphanumeric()).take(48).collect::<String>()),
        Some("NEXUS serves a small part of the LM Studio SDK protocol: model load/unload/list, predict, tokenize, embed"),
    )
}

/// Runs one authenticated socket until the client leaves, misbehaves or goes idle.
async fn session(socket: WebSocket, state: Arc<RuntimeAppState>, ns: Namespace) {
    let (mut sink, mut stream) = socket.split();
    let first = tokio::time::timeout(AUTH_TIMEOUT, stream.next()).await;
    let Ok(Some(Ok(Message::Text(first)))) = first else {
        return;
    };
    if let Err(why) = check_auth(&first, state.management_token.as_deref()) {
        // SECURITY: NIST AU-2 — record the refusal, never the presented passkey (CWE-532).
        crate::security_events::record(
            crate::security_events::EventKind::Refusal,
            "lmstudio-ws",
            "auth-failed",
            ns.name(),
        );
        let _ = sink
            .send(Message::Text(
                json!({"success": false, "error": why}).to_string(),
            ))
            .await;
        let _ = sink.close().await;
        return;
    }
    if sink
        .send(Message::Text(json!({"success": true}).to_string()))
        .await
        .is_err()
    {
        return;
    }
    let (out_tx, mut out_rx) = mpsc::channel::<Value>(256);
    let writer = tokio::spawn(async move {
        while let Some(v) = out_rx.recv().await {
            if sink.send(Message::Text(v.to_string())).await.is_err() {
                break;
            }
        }
        let _ = sink.close().await;
    });
    let (done_tx, mut done_rx) = mpsc::unbounded_channel::<i64>();
    let mut channels: HashMap<i64, mpsc::Sender<Value>> = HashMap::new();
    let rpcs = Arc::new(Semaphore::new(MAX_INFLIGHT_RPCS));
    loop {
        tokio::select! {
            msg = tokio::time::timeout(IDLE_TIMEOUT, stream.next()) => {
                let text = match msg {
                    Ok(Some(Ok(Message::Text(t)))) => t,
                    Ok(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => continue,
                    // Idle, closed, errored or binary (not part of the protocol): end the session.
                    _ => break,
                };
                let Ok(v) = serde_json::from_str::<Value>(&text) else { break };
                let ctx = Ctx { state: &state, ns, out: &out_tx, done: &done_tx, rpcs: &rpcs };
                if !dispatch(ctx, &mut channels, v).await {
                    break;
                }
            }
            Some(id) = done_rx.recv() => {
                channels.remove(&id);
            }
        }
    }
    // Dropping the channel senders cancels running loads/predictions (their input side closes).
    drop(channels);
    drop(out_tx);
    let _ = writer.await;
}

struct Ctx<'a> {
    state: &'a Arc<RuntimeAppState>,
    ns: Namespace,
    out: &'a mpsc::Sender<Value>,
    done: &'a mpsc::UnboundedSender<i64>,
    rpcs: &'a Arc<Semaphore>,
}

/// Handles one client message. Returns false to close the socket (protocol violation).
async fn dispatch(
    ctx: Ctx<'_>,
    channels: &mut HashMap<i64, mpsc::Sender<Value>>,
    v: Value,
) -> bool {
    let out = ctx.out;
    match v["type"].as_str() {
        Some("keepAlive") => out.send(json!({"type": "keepAliveAck"})).await.is_ok(),
        Some("communicationWarning")
        | Some("channelAck")
        | Some("signalUnsubscribe")
        | Some("writableSignalUnsubscribe")
        | Some("writableSignalUpdate") => true,
        Some("rpcCall") => {
            let (Some(endpoint), Some(call_id)) = (v["endpoint"].as_str(), v["callId"].as_i64())
            else {
                return false;
            };
            let Ok(permit) = Arc::clone(ctx.rpcs).try_acquire_owned() else {
                let e = error_obj("too many calls at once on this connection", None);
                return out
                    .send(json!({"type": "rpcError", "callId": call_id, "error": e}))
                    .await
                    .is_ok();
            };
            let (state, ns, out, endpoint) = (
                Arc::clone(ctx.state),
                ctx.ns,
                out.clone(),
                endpoint.to_string(),
            );
            let parameter = v.get("parameter").cloned().unwrap_or(Value::Null);
            tokio::spawn(async move {
                let _permit = permit;
                let msg = match rpc(&state, ns, &endpoint, &parameter).await {
                    // `None` is `undefined` on the client: the `result` key is left out (zod `.optional()`/`void`).
                    Ok(None) => json!({"type": "rpcResult", "callId": call_id}),
                    Ok(Some(r)) => json!({"type": "rpcResult", "callId": call_id, "result": r}),
                    Err(e) => json!({"type": "rpcError", "callId": call_id, "error": e}),
                };
                let _ = out.send(msg).await;
            });
            true
        }
        Some("channelCreate") => {
            let (Some(endpoint), Some(id)) = (v["endpoint"].as_str(), v["channelId"].as_i64())
            else {
                return false;
            };
            if channels.contains_key(&id) || channels.len() >= MAX_OPEN_CHANNELS {
                let e = error_obj("too many open channels, or a channel id in use", None);
                return out
                    .send(json!({"type": "channelError", "channelId": id, "error": e}))
                    .await
                    .is_ok();
            }
            let (in_tx, in_rx) = mpsc::channel::<Value>(16);
            channels.insert(id, in_tx);
            let (state, ns, out, done, endpoint) = (
                Arc::clone(ctx.state),
                ctx.ns,
                out.clone(),
                ctx.done.clone(),
                endpoint.to_string(),
            );
            let param = v.get("creationParameter").cloned().unwrap_or(Value::Null);
            tokio::spawn(async move {
                let res = channel(&state, ns, &endpoint, id, param, in_rx, &out).await;
                let msg = match res {
                    Ok(()) => json!({"type": "channelClose", "channelId": id}),
                    Err(e) => json!({"type": "channelError", "channelId": id, "error": e}),
                };
                let _ = out.send(msg).await;
                let _ = done.send(id);
            });
            true
        }
        Some("channelSend") => {
            let Some(id) = v["channelId"].as_i64() else {
                return false;
            };
            if let Some(tx) = channels.get(&id) {
                let _ = tx.try_send(v.get("message").cloned().unwrap_or(Value::Null));
            }
            match v["ackId"].as_i64() {
                Some(ack) => out
                    .send(json!({"type": "channelAck", "channelId": id, "ackId": ack}))
                    .await
                    .is_ok(),
                None => true,
            }
        }
        Some("channelError") => {
            // The client gave up on a channel: dropping its sender cancels the work.
            if let Some(id) = v["channelId"].as_i64() {
                channels.remove(&id);
            }
            true
        }
        Some("signalSubscribe") | Some("writableSignalSubscribe") => {
            let Some(id) = v["subscribeId"].as_i64() else {
                return false;
            };
            let kind = if v["type"] == "signalSubscribe" {
                "signalError"
            } else {
                "writableSignalError"
            };
            let e = not_supported(v["endpoint"].as_str().unwrap_or("signal"));
            out.send(json!({"type": kind, "subscribeId": id, "error": e}))
                .await
                .is_ok()
        }
        // Unknown types (including parallel-data-stream frames, which the WebSocket path never needs).
        _ => false,
    }
}

// ----------------------------------------------------------------------------- model info

/// Resolves the model a request names: `{type: "query", query: {identifier|path}}` or
/// `{type: "instanceReference", instanceReference}`. NEXUS loads one instance per model, so the instance
/// reference is the model key.
fn specifier_key(spec: &Value) -> Result<String, Value> {
    let raw = match spec["type"].as_str() {
        Some("instanceReference") => spec["instanceReference"].as_str(),
        Some("query") => spec["query"]["identifier"]
            .as_str()
            .or_else(|| spec["query"]["path"].as_str()),
        _ => None,
    };
    let raw = raw.ok_or_else(|| error_obj("the model specifier must name a model", None))?;
    validate_model_name(raw).map_err(|e| error_obj("invalid model name", Some(&e.to_string())))
}

/// True for a query that names no model: `client.llm.model()` with no key means "any loaded model".
fn is_any_query(spec: &Value) -> bool {
    spec["type"] == "query"
        && spec["query"]["identifier"].is_null()
        && spec["query"]["path"].is_null()
}

/// Resolves a specifier to a model key. A query that names no model picks the first loaded model of the socket's
/// kind (sorted by name, so the answer is stable); `Ok(None)` when none is loaded. A query that asks for a vision
/// model never matches, because NEXUS does not claim vision over this protocol.
async fn resolve(
    state: &RuntimeAppState,
    ns: Namespace,
    spec: &Value,
) -> Result<Option<String>, Value> {
    if !is_any_query(spec) {
        return specifier_key(spec).map(Some);
    }
    if spec["query"]["vision"] == true {
        return Ok(None);
    }
    let mut keys: Vec<String> = state
        .engines
        .read()
        .await
        .keys()
        .filter(|k| check_kind(ns, k).is_ok())
        .cloned()
        .collect();
    keys.sort();
    Ok(keys.into_iter().next())
}

/// Like [`resolve`], but a query that matches nothing is an error.
async fn resolve_required(
    state: &RuntimeAppState,
    ns: Namespace,
    spec: &Value,
) -> Result<String, Value> {
    resolve(state, ns, spec).await?.ok_or_else(|| {
        error_obj(
            "no loaded model matches",
            Some("load one first with client.llm.model(key)"),
        )
    })
}

/// The load config NEXUS reports for a loaded model: only its context length, under LM Studio's key
/// (`llm.load.contextLength` / `embedding.load.contextLength`), which the SDK's `getContextLength()` reads.
async fn load_config(state: &RuntimeAppState, ns: Namespace, key: &str) -> Result<Value, Value> {
    let (_, ctx) = loaded_facts(state, key)
        .await
        .ok_or_else(|| error_obj("the model is not loaded", None))?;
    let k = match ns {
        Namespace::Embedding => "embedding.load.contextLength",
        _ => "llm.load.contextLength",
    };
    Ok(json!({"fields": [{"key": k, "value": ctx}]}))
}

fn is_embedding_key(key: &str) -> bool {
    key.to_ascii_lowercase().contains("embed")
}

/// Facts the runtime knows once a model is loaded: architecture family and context length.
async fn loaded_facts(state: &RuntimeAppState, key: &str) -> Option<(String, usize)> {
    let engines = state.engines.read().await;
    engines.get(key).map(|e| {
        let a = &e.manifest().architecture;
        (a.family.clone(), a.max_seq_len)
    })
}

/// LM Studio's model info for a local model. `instance` adds the instance fields (loaded models).
///
/// `format` must be one of LM Studio's names; native `.nexus`/`.nxm` models have none, so they report `gguf`
/// (documented). `maxContextLength` is 0 until the model is loaded (the runtime reads it from the model then).
fn model_info(m: &LocalModel, facts: Option<&(String, usize)>, instance: bool) -> Value {
    let embedding = is_embedding_key(&m.key);
    let mut v = json!({
        "type": if embedding { "embedding" } else { "llm" },
        "modelKey": m.key,
        "format": m.format.unwrap_or("gguf"),
        "displayName": m.key,
        "publisher": m.label.split_once('/').map(|(p, _)| p).filter(|p| !p.is_empty() && p.len() <= 64).unwrap_or("local"),
        // SECURITY: CWE-200 — the label is relative to the models folder, never an absolute host path.
        "path": m.label,
        "sizeBytes": m.size,
        "indexedModelIdentifier": m.label,
        "deviceIdentifier": Value::Null,
        "maxContextLength": facts.map(|f| f.1).unwrap_or(0),
    });
    if let Some(p) = params_from_label(&m.key).or_else(|| params_from_label(&m.label)) {
        v["paramsString"] = json!(p);
    }
    if let Some(q) = quant_from_label(&m.label).or_else(|| quant_from_label(&m.key)) {
        if let Some(bits) = bits_for(&q) {
            v["quantization"] = json!({"name": q, "bits": bits});
        }
    }
    if let Some((family, _)) = facts {
        v["architecture"] = json!(family);
    }
    if !embedding {
        // Never claimed unless checked: NEXUS does not mark vision or tool training from a file name.
        v["vision"] = json!(false);
        v["trainedForToolUse"] = json!(false);
    }
    if instance {
        v["identifier"] = json!(m.key);
        v["instanceReference"] = json!(m.key);
        v["ttlMs"] = Value::Null;
        v["lastUsedTime"] = Value::Null;
        v["contextLength"] = json!(facts.map(|f| f.1).unwrap_or(0));
    }
    v
}

fn find_local(state: &RuntimeAppState, key: &str) -> Option<LocalModel> {
    local_models(state).into_iter().find(|m| m.key == key)
}

/// Checks that a model fits the socket's namespace (an embedding model is not an LLM and the other way round).
fn check_kind(ns: Namespace, key: &str) -> Result<(), Value> {
    match (ns, is_embedding_key(key)) {
        (Namespace::Llm, true) => Err(error_obj(
            "this is an embedding model; use client.embedding",
            None,
        )),
        (Namespace::Embedding, false) => Err(error_obj(
            "this is not an embedding model; use client.llm",
            None,
        )),
        _ => Ok(()),
    }
}

async fn instance_info(state: &RuntimeAppState, key: &str) -> Option<Value> {
    let facts = loaded_facts(state, key).await?;
    let m = find_local(state, key).unwrap_or(LocalModel {
        key: key.into(),
        label: key.into(),
        size: 0,
        format: None,
    });
    Some(model_info(&m, Some(&facts), true))
}

// ----------------------------------------------------------------------------- RPCs

fn obj<'a>(p: &'a Value, what: &str) -> Result<&'a Map<String, Value>, Value> {
    p.as_object()
        .ok_or_else(|| error_obj(&format!("{what}: the parameter must be an object"), None))
}

fn input_string(p: &Map<String, Value>) -> Result<String, Value> {
    let s = p
        .get("inputString")
        .and_then(Value::as_str)
        .ok_or_else(|| error_obj("inputString must be a string", None))?;
    if s.chars().count() > MAX_INPUT_CHARS {
        return Err(error_obj(
            "inputString is too long (at most 1,048,576 characters)",
            None,
        ));
    }
    Ok(s.to_string())
}

/// Answers one RPC. `Ok(None)` is an `undefined` result.
async fn rpc(
    state: &Arc<RuntimeAppState>,
    ns: Namespace,
    endpoint: &str,
    p: &Value,
) -> Result<Option<Value>, Value> {
    match (ns, endpoint) {
        (Namespace::System, "version") => Ok(Some(
            json!({"version": env!("CARGO_PKG_VERSION"), "build": 0}),
        )),
        (Namespace::System, "listDownloadedModels") => {
            let mut out = Vec::new();
            for m in local_models(state) {
                let facts = loaded_facts(state, &m.key).await;
                out.push(model_info(&m, facts.as_ref(), false));
            }
            Ok(Some(json!(out)))
        }
        (Namespace::Llm | Namespace::Embedding, "listLoaded") => {
            let keys: Vec<String> = state.engines.read().await.keys().cloned().collect();
            let mut out = Vec::new();
            for k in keys.into_iter().filter(|k| check_kind(ns, k).is_ok()) {
                if let Some(i) = instance_info(state, &k).await {
                    out.push(i);
                }
            }
            Ok(Some(json!(out)))
        }
        (Namespace::Llm | Namespace::Embedding, "getModelInfo") => {
            let p = obj(p, "getModelInfo")?;
            let found = match resolve(state, ns, p.get("specifier").unwrap_or(&Value::Null)).await?
            {
                Some(key) => instance_info(state, &key).await,
                None => None,
            };
            match found {
                Some(i) => Ok(Some(i)),
                None if p.get("throwIfNotFound").and_then(Value::as_bool) == Some(true) => {
                    Err(error_obj(
                        "no loaded model matches",
                        Some("load it first with client.llm.model(key)"),
                    ))
                }
                None => Ok(None),
            }
        }
        (Namespace::Llm | Namespace::Embedding, "getLoadConfig") => {
            let p = obj(p, endpoint)?;
            let key =
                resolve_required(state, ns, p.get("specifier").unwrap_or(&Value::Null)).await?;
            Ok(Some(load_config(state, ns, &key).await?))
        }
        (Namespace::Llm | Namespace::Embedding, "getBasePredictionConfig") => {
            let p = obj(p, endpoint)?;
            resolve_required(state, ns, p.get("specifier").unwrap_or(&Value::Null)).await?;
            // NEXUS decides sampling defaults itself; nothing is reported as configured.
            Ok(Some(json!({"fields": []})))
        }
        (Namespace::Llm, "applyPromptTemplate") => {
            let p = obj(p, endpoint)?;
            let key =
                resolve_required(state, ns, p.get("specifier").unwrap_or(&Value::Null)).await?;
            check_kind(ns, &key)?;
            let tools = p.get("opts").and_then(|o| o.get("toolDefinitions"));
            if tools
                .and_then(Value::as_array)
                .is_some_and(|t| !t.is_empty())
            {
                return Err(error_obj(
                    "tool definitions are not supported by NEXUS here",
                    None,
                ));
            }
            let messages: Vec<ChatMessageInput> =
                history_messages(p.get("history").unwrap_or(&Value::Null))?
                    .into_iter()
                    .map(|(role, content)| ChatMessageInput {
                        role: role.into(),
                        content,
                    })
                    .collect();
            let engine = state
                .engines
                .read()
                .await
                .get(&key)
                .cloned()
                .ok_or_else(|| error_obj("the model is not loaded", None))?;
            // The runtime's own chat template (the one generation uses), rendered off the async workers.
            let formatted =
                tokio::task::spawn_blocking(move || engine.tokenizer().format_chat(&messages))
                    .await
                    .map_err(|_| error_obj("template task failed", None))?;
            Ok(Some(json!({ "formatted": formatted })))
        }
        (Namespace::Llm | Namespace::Embedding, "unloadModel") => {
            let p = obj(p, "unloadModel")?;
            let raw = p
                .get("identifier")
                .and_then(Value::as_str)
                .ok_or_else(|| error_obj("identifier must be a string", None))?;
            let key = validate_model_name(raw)
                .map_err(|e| error_obj("invalid model name", Some(&e.to_string())))?;
            if !state.engines.read().await.contains_key(&key) {
                return Err(error_obj("no loaded model with that identifier", None));
            }
            state.unload_engine(&key).await;
            Ok(None)
        }
        (Namespace::Llm | Namespace::Embedding, "tokenize" | "countTokens") => {
            let p = obj(p, endpoint)?;
            let key =
                resolve_required(state, ns, p.get("specifier").unwrap_or(&Value::Null)).await?;
            check_kind(ns, &key)?;
            let text = input_string(p)?;
            let engine = state
                .engines
                .read()
                .await
                .get(&key)
                .cloned()
                .ok_or_else(|| error_obj("the model is not loaded", None))?;
            let ids = tokio::task::spawn_blocking(move || engine.tokenizer().encode(&text, false))
                .await
                .map_err(|_| error_obj("tokenizer task failed", None))?;
            if endpoint == "tokenize" {
                Ok(Some(json!({ "tokens": ids })))
            } else {
                Ok(Some(json!({ "tokenCount": ids.len() })))
            }
        }
        (Namespace::Embedding, "embedString") => {
            let p = obj(p, "embedString")?;
            let key = resolve_required(state, ns, p.get("modelSpecifier").unwrap_or(&Value::Null))
                .await?;
            check_kind(ns, &key)?;
            let text = input_string(p)?;
            let engine = state
                .get_or_load_engine(&key)
                .await
                .map_err(|e| error_obj("model load failed", Some(&e.to_string())))?;
            let mut v = tokio::task::spawn_blocking(move || {
                crate::embed_rerank::mean_pool_embed(&engine, &[text.as_str()], "passage")
            })
            .await
            .map_err(|_| error_obj("embedding task failed", None))?
            .map_err(|e| error_obj("embedding failed", Some(&e.to_string())))?;
            let e = v.pop().ok_or_else(|| error_obj("embedding failed", None))?;
            Ok(Some(json!({ "embedding": e.vector })))
        }
        _ => Err(not_supported(endpoint)),
    }
}

// ----------------------------------------------------------------------------- channels

/// Runs one channel to its end. `Ok(())` closes it normally; `Err` sends `channelError`.
async fn channel(
    state: &Arc<RuntimeAppState>,
    ns: Namespace,
    endpoint: &str,
    id: i64,
    param: Value,
    in_rx: mpsc::Receiver<Value>,
    out: &mpsc::Sender<Value>,
) -> Result<(), Value> {
    let send = |m: Value| {
        let out = out.clone();
        async move {
            out.send(json!({"type": "channelSend", "channelId": id, "message": m}))
                .await
                .is_ok()
        }
    };
    match (ns, endpoint) {
        (Namespace::Llm | Namespace::Embedding, "getOrLoad" | "loadModel") => {
            let p = obj(&param, endpoint)?;
            let raw = if endpoint == "getOrLoad" {
                p.get("identifier").and_then(Value::as_str)
            } else {
                // NEXUS keeps one instance per model, so a custom instance name cannot be honoured.
                if let Some(i) = p.get("identifier").and_then(Value::as_str) {
                    if Some(i) != p.get("modelKey").and_then(Value::as_str) {
                        return Err(error_obj(
                            "custom instance identifiers are not supported by NEXUS",
                            None,
                        ));
                    }
                }
                p.get("modelKey").and_then(Value::as_str)
            };
            let raw = raw.ok_or_else(|| error_obj("the model key must be a string", None))?;
            let key = validate_model_name(raw)
                .map_err(|e| error_obj("invalid model name", Some(&e.to_string())))?;
            check_kind(ns, &key)?;
            let local = find_local(state, &key).ok_or_else(|| {
                error_obj(
                    "no model with that key in the models folder",
                    Some("NEXUS never downloads from here"),
                )
            })?;
            if endpoint == "getOrLoad" {
                if let Some(info) = instance_info(state, &key).await {
                    send(json!({"type": "alreadyLoaded", "info": info})).await;
                    return Ok(());
                }
                send(json!({"type": "startLoading", "identifier": key, "info": model_info(&local, None, false)})).await;
            } else {
                send(json!({"type": "resolved", "info": model_info(&local, None, false)})).await;
            }
            // Loading cannot be cancelled half-way; a cancel or a closed socket simply stops waiting for it.
            drop(in_rx);
            ensure_loaded(state, &key)
                .await
                .map_err(|e| error_obj("model load failed", Some(&e.to_string())))?;
            let info = instance_info(state, &key)
                .await
                .ok_or_else(|| error_obj("model load failed", None))?;
            let done = if endpoint == "getOrLoad" {
                "loadSuccess"
            } else {
                "success"
            };
            let progress = if endpoint == "getOrLoad" {
                "loadProgress"
            } else {
                "progress"
            };
            send(json!({"type": progress, "progress": 1.0})).await;
            send(json!({"type": done, "info": info})).await;
            Ok(())
        }
        (Namespace::Llm, "predict") => predict(state, id, &param, in_rx, out).await,
        _ => Err(not_supported(endpoint)),
    }
}

// ----------------------------------------------------------------------------- predict

/// A checked prediction request, ready for the runtime's chat handler.
#[derive(Debug)]
pub struct PredictPlan {
    pub key: String,
    pub openai: Value,
}

/// Reads one checkbox value (`{checked, value}`) or a plain number.
fn checkbox_number(v: &Value) -> Option<Option<f64>> {
    if let Some(x) = v.as_f64() {
        return Some(Some(x));
    }
    let o = v.as_object()?;
    match o.get("checked")?.as_bool()? {
        true => Some(Some(o.get("value")?.as_f64()?)),
        false => Some(None),
    }
}

/// Reads the SDK's chat history (`{messages: [{role, content: [parts]}]}`) as `(role, text)` pairs.
///
/// Security (CWE-20): 1 to 512 messages; only system, user and assistant roles; only text parts (files, images and
/// tool calls are refused, not dropped). Total size is bounded by the 4 MiB frame cap.
fn history_messages(history: &Value) -> Result<Vec<(&'static str, String)>, Value> {
    let msgs = history["messages"]
        .as_array()
        .ok_or_else(|| error_obj("history.messages must be a list", None))?;
    if msgs.is_empty() || msgs.len() > MAX_HISTORY {
        return Err(error_obj("history must have 1 to 512 messages", None));
    }
    let mut out = Vec::with_capacity(msgs.len());
    for m in msgs {
        let role = match m["role"].as_str() {
            Some("system") => "system",
            Some("user") => "user",
            Some("assistant") => "assistant",
            _ => {
                return Err(error_obj(
                    "only system, user and assistant messages are supported by NEXUS",
                    None,
                ))
            }
        };
        let parts = m["content"]
            .as_array()
            .ok_or_else(|| error_obj("message content must be a list of parts", None))?;
        let mut text = String::new();
        for part in parts {
            match part["type"].as_str() {
                Some("text") => text.push_str(
                    part["text"]
                        .as_str()
                        .ok_or_else(|| error_obj("a text part needs text", None))?,
                ),
                _ => {
                    return Err(error_obj(
                        "only text parts are supported by NEXUS (no files or tool calls)",
                        None,
                    ))
                }
            }
        }
        out.push((role, text));
    }
    Ok(out)
}

/// Maps the SDK's history and KV config stack to an OpenAI chat request (pure; unit-tested).
///
/// Security (CWE-20): only text parts; at most 512 messages; tool and structured-output settings are refused rather
/// than ignored; numbers are range-checked; at most 16 stop strings of 256 characters. Unknown settings (sampling
/// knobs the runtime does not take, such as min-p or the CPU thread count) are left out and documented.
pub fn plan_predict(param: &Value) -> Result<PredictPlan, Value> {
    let p = obj(param, "predict")?;
    let key = specifier_key(p.get("modelSpecifier").unwrap_or(&Value::Null))?;
    if is_embedding_key(&key) {
        return Err(error_obj(
            "this is an embedding model; it cannot predict text",
            None,
        ));
    }
    let messages: Vec<Value> = history_messages(&param["history"])?
        .into_iter()
        .map(|(role, content)| json!({"role": role, "content": content}))
        .collect();
    let mut openai = json!({"model": key, "messages": messages, "stream": true});
    // SECURITY: CWE-248 — `Value` indexing (never `Map` indexing, which panics on a missing key).
    let layers = param["predictionConfigStack"]["layers"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let mut fields_seen = 0usize;
    for layer in &layers {
        for f in layer["config"]["fields"].as_array().into_iter().flatten() {
            fields_seen += 1;
            if fields_seen > 512 {
                return Err(error_obj("too many settings", None));
            }
            let (Some(k), v) = (f["key"].as_str(), &f["value"]) else {
                return Err(error_obj("a setting needs a key", None));
            };
            let range = |x: f64, lo: f64, hi: f64, name: &str| -> Result<f64, Value> {
                if x.is_finite() && (lo..=hi).contains(&x) {
                    Ok(x)
                } else {
                    Err(error_obj(
                        &format!("{name} must be from {lo} to {hi}"),
                        None,
                    ))
                }
            };
            match k {
                "llm.prediction.temperature" => {
                    let t = v
                        .as_f64()
                        .ok_or_else(|| error_obj("temperature must be a number", None))?;
                    openai["temperature"] = json!(range(t, 0.0, 2.0, "temperature")?);
                }
                "llm.prediction.maxPredictedTokens" => match checkbox_number(v) {
                    Some(Some(n)) if n.fract() == 0.0 => {
                        openai["max_tokens"] =
                            json!(range(n, 1.0, MAX_PREDICTED_TOKENS as f64, "maxTokens")? as u64);
                    }
                    Some(None) => {
                        openai.as_object_mut().map(|o| o.remove("max_tokens"));
                    }
                    _ => return Err(error_obj("maxTokens must be a whole number or false", None)),
                },
                "llm.prediction.topKSampling" => {
                    let n = v
                        .as_f64()
                        .filter(|n| n.fract() == 0.0)
                        .ok_or_else(|| error_obj("topKSampling must be a whole number", None))?;
                    openai["top_k"] = json!(range(n, 0.0, 1000.0, "topKSampling")? as u64);
                }
                "llm.prediction.topPSampling" => match checkbox_number(v) {
                    Some(Some(x)) => openai["top_p"] = json!(range(x, 0.0, 1.0, "topPSampling")?),
                    Some(None) => {}
                    None => return Err(error_obj("topPSampling must be a number or false", None)),
                },
                "llm.prediction.repeatPenalty" => match checkbox_number(v) {
                    Some(Some(x)) => {
                        openai["repetition_penalty"] = json!(range(x, 0.01, 10.0, "repeatPenalty")?)
                    }
                    Some(None) => {}
                    None => return Err(error_obj("repeatPenalty must be a number or false", None)),
                },
                "llm.prediction.stopStrings" => {
                    let list = v
                        .as_array()
                        .ok_or_else(|| error_obj("stopStrings must be a list", None))?;
                    if list.len() > 16
                        || list.iter().any(|s| {
                            s.as_str()
                                .is_none_or(|s| s.is_empty() || s.chars().count() > 256)
                        })
                    {
                        return Err(error_obj(
                            "stopStrings: at most 16 non-empty strings of up to 256 characters",
                            None,
                        ));
                    }
                    if !list.is_empty() {
                        openai["stop"] = json!(list);
                    }
                }
                // `{type: "none"}` is the SDK's "off"; anything else needs tool calling or schemas, which this
                // protocol subset refuses rather than silently ignores (CWE-20).
                "llm.prediction.tools" | "llm.prediction.structured"
                    if v["type"].as_str().is_some_and(|t| t != "none") =>
                {
                    return Err(error_obj(
                        "tools and structured output are not supported over this protocol by NEXUS",
                        None,
                    ));
                }
                _ => {}
            }
        }
    }
    Ok(PredictPlan { key, openai })
}

/// One `fragment` packet.
fn fragment(content: &str, tokens: u64, reasoning_type: &str, structural: bool) -> Value {
    json!({"type": "fragment", "fragment": {
        "content": content,
        "tokensCount": tokens,
        "containsDrafted": false,
        "reasoningType": reasoning_type,
        "isStructural": structural,
    }})
}

/// Turns split pieces into LM Studio fragments: `<think>` / `</think>` become structural tag fragments.
fn fragments_for(pieces: Vec<Piece>, in_reasoning: &mut bool, tokens: &mut u64) -> Vec<Value> {
    let mut out = Vec::new();
    for p in pieces {
        // The runtime streams about one token per chunk; the chunk's count goes on its first fragment.
        let t = std::mem::take(tokens);
        match p {
            Piece::Reasoning(r) => {
                if !*in_reasoning {
                    *in_reasoning = true;
                    out.push(fragment("<think>", 0, "reasoningStartTag", true));
                }
                out.push(fragment(&r, t, "reasoning", false));
            }
            Piece::ReasoningEnd => {
                if *in_reasoning {
                    out.push(fragment("</think>", t, "reasoningEndTag", true));
                }
            }
            Piece::Message(m) => out.push(fragment(&m, t, "none", false)),
        }
    }
    out
}

async fn predict(
    state: &Arc<RuntimeAppState>,
    id: i64,
    param: &Value,
    mut in_rx: mpsc::Receiver<Value>,
    out: &mpsc::Sender<Value>,
) -> Result<(), Value> {
    // `client.llm.model()` with no key: the handle may carry an "any loaded model" query.
    let plan = if is_any_query(&param["modelSpecifier"]) {
        let key = resolve_required(state, Namespace::Llm, &param["modelSpecifier"]).await?;
        let mut named = param.clone();
        named["modelSpecifier"] = json!({"type": "instanceReference", "instanceReference": key});
        plan_predict(&named)?
    } else {
        plan_predict(param)?
    };
    let send = |m: Value| {
        let out = out.clone();
        async move {
            out.send(json!({"type": "channelSend", "channelId": id, "message": m}))
                .await
                .is_ok()
        }
    };
    if find_local(state, &plan.key).is_none() {
        return Err(error_obj(
            "no model with that key in the models folder",
            None,
        ));
    }
    ensure_loaded(state, &plan.key)
        .await
        .map_err(|e| error_obj("model load failed", Some(&e.to_string())))?;
    // The REST and OpenAI chats hold the interactive QoS lane through their middleware; a WebSocket prediction holds it
    // here for its whole run (background lanes stay parked).
    let _lane = crate::qos::interactive_begin();
    let started = Instant::now();
    let mut items = openai_stream(Arc::clone(state), plan.openai.clone())
        .await
        .map_err(|e| error_obj("prediction refused", e["message"].as_str()))?;
    let mut split = ThinkSplitter::default();
    let (mut in_reasoning, mut usage, mut finish, mut user_stopped) =
        (false, Value::Null, String::new(), false);
    let mut first_token: Option<f64> = None;
    loop {
        tokio::select! {
            // A queued cancel wins over text that is already waiting, so "stop" is honoured at once.
            biased;
            msg = in_rx.recv() => {
                match msg {
                    // SDK `cancel`: stop generating (dropping the receiver drops the runtime's stream) and report it.
                    Some(m) if m["type"] == "cancel" => { user_stopped = true; break; }
                    Some(_) => {}
                    // The socket closed: nobody is listening any more.
                    None => return Ok(()),
                }
            }
            item = items.recv() => {
                let Some(item) = item else { break };
                let text = match item {
                    GenItem::Usage(u) => { usage = u; continue; }
                    GenItem::Finish(f) => { finish = f; continue; }
                    GenItem::Text(t) => t,
                };
                first_token.get_or_insert_with(|| started.elapsed().as_secs_f64());
                let mut tokens = 1u64;
                for f in fragments_for(split.push(&text), &mut in_reasoning, &mut tokens) {
                    if !send(f).await {
                        return Ok(());
                    }
                }
            }
        }
    }
    drop(items);
    let mut zero = 0u64;
    for f in fragments_for(split.finish(), &mut in_reasoning, &mut zero) {
        send(f).await;
    }
    let total = started.elapsed().as_secs_f64();
    let prompt = usage["prompt_tokens"].as_u64();
    let predicted = usage["completion_tokens"].as_u64();
    let stop_reason = if user_stopped {
        "userStopped"
    } else if finish == "length" {
        "maxPredictedTokensReached"
    } else {
        "eosFound"
    };
    let mut stats = json!({"stopReason": stop_reason, "totalTimeSec": total});
    if let Some(t) = first_token {
        stats["timeToFirstTokenSec"] = json!(t);
        if let Some(n) = predicted {
            let gen = (total - t).max(1e-6);
            stats["tokensPerSecond"] = json!(n as f64 / gen);
        }
    }
    if let Some(n) = prompt {
        stats["promptTokensCount"] = json!(n);
    }
    if let Some(n) = predicted {
        stats["predictedTokensCount"] = json!(n);
    }
    if let (Some(a), Some(b)) = (prompt, predicted) {
        stats["totalTokensCount"] = json!(a + b);
    }
    let info = instance_info(state, &plan.key)
        .await
        .ok_or_else(|| error_obj("the model was unloaded", None))?;
    send(json!({
        "type": "success",
        "stats": stats,
        "modelInfo": info,
        "loadModelConfig": load_config(state, Namespace::Llm, &plan.key).await.unwrap_or(json!({"fields": []})),
        "predictionConfig": {"fields": []},
    }))
    .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_packet_is_checked_and_the_token_is_enforced() {
        let good = r#"{"authVersion":1,"clientIdentifier":"abc","clientPasskey":"secret-value"}"#;
        assert!(check_auth(good, None).is_ok());
        assert!(check_auth(good, Some("secret-value")).is_ok());
        assert_eq!(
            check_auth(good, Some("other")),
            Err("authentication failed")
        );
        // The SDK's `apiToken` form: `sk-lm-<id>:<passkey>` is split into the two fields.
        // Test-only values, split so secret scanners do not mistake them for real keys.
        let pass = concat!("0123456789", "abcdefGHIJ");
        let token = format!("sk-lm-Ab3dEf7h:{pass}");
        let packet = |id: &str| {
            json!({"authVersion": 1, "clientIdentifier": id, "clientPasskey": pass}).to_string()
        };
        assert!(check_auth(&packet("Ab3dEf7h"), Some(&token)).is_ok());
        assert!(check_auth(&packet("Zb3dEf7h"), Some(&token)).is_err());
        for bad in [
            "not json",
            r#"{"authVersion":2,"clientIdentifier":"a","clientPasskey":"b"}"#,
            r#"{"authVersion":1,"clientIdentifier":"a"}"#,
            r#"{"authVersion":1,"clientIdentifier":"a","clientPasskey":"b","extra":1}"#,
        ] {
            assert!(check_auth(bad, None).is_err(), "{bad}");
        }
        let long = format!(
            r#"{{"authVersion":1,"clientIdentifier":"{}","clientPasskey":"b"}}"#,
            "x".repeat(257)
        );
        assert!(check_auth(&long, None).is_err());
    }

    fn predict_param(fields: Value) -> Value {
        json!({
            "modelSpecifier": {"type": "instanceReference", "instanceReference": "qwen2.5-1.5b-instruct-q4_k_m"},
            "history": {"messages": [
                {"role": "system", "content": [{"type": "text", "text": "Be brief."}]},
                {"role": "user", "content": [{"type": "text", "text": "Hi"}, {"type": "text", "text": " there"}]}
            ]},
            "predictionConfigStack": {"layers": [{"layerName": "apiOverride", "config": {"fields": fields}}]}
        })
    }

    #[test]
    fn predict_requests_map_to_the_runtime_chat() {
        let p = plan_predict(&predict_param(json!([
            {"key": "llm.prediction.temperature", "value": 0.2},
            {"key": "llm.prediction.maxPredictedTokens", "value": {"checked": true, "value": 40}},
            {"key": "llm.prediction.topPSampling", "value": {"checked": true, "value": 0.9}},
            {"key": "llm.prediction.stopStrings", "value": ["\n\n"]},
            {"key": "llm.prediction.llama.cpuThreads", "value": 4},
            {"key": "llm.prediction.tools", "value": {"type": "none"}}
        ])))
        .unwrap();
        let model_name = p.key.as_str();
        assert_eq!(model_name, "qwen2.5-1.5b-instruct-q4_k_m");
        assert_eq!(p.openai["messages"][1]["content"], "Hi there");
        assert_eq!(p.openai["max_tokens"], 40);
        assert_eq!(p.openai["temperature"], 0.2);
        assert_eq!(p.openai["top_p"], 0.9);
        assert_eq!(p.openai["stop"][0], "\n\n");
        assert!(p.openai.get("cpuThreads").is_none());
        // A later layer overrides an earlier one; maxTokens false removes the cap.
        let mut two = predict_param(
            json!([{"key": "llm.prediction.maxPredictedTokens", "value": {"checked": true, "value": 9}}]),
        );
        two["predictionConfigStack"]["layers"].as_array_mut().unwrap().push(
            json!({"layerName": "apiOverride", "config": {"fields": [{"key": "llm.prediction.maxPredictedTokens", "value": {"checked": false, "value": 1}}]}}),
        );
        assert!(plan_predict(&two)
            .unwrap()
            .openai
            .get("max_tokens")
            .is_none());
    }

    #[test]
    fn predict_refuses_what_nexus_does_not_serve() {
        let tools = predict_param(
            json!([{"key": "llm.prediction.tools", "value": {"type": "toolArray", "tools": []}}]),
        );
        assert!(plan_predict(&tools).is_err());
        let hot = predict_param(json!([{"key": "llm.prediction.temperature", "value": 9}]));
        assert!(plan_predict(&hot).is_err());
        let many =
            predict_param(json!([{"key": "llm.prediction.stopStrings", "value": vec!["x"; 17]}]));
        assert!(plan_predict(&many).is_err());
        let mut file = predict_param(json!([]));
        file["history"]["messages"][1]["content"] =
            json!([{"type": "file", "fileType": "image", "identifier": "f1"}]);
        assert!(plan_predict(&file).is_err());
        let mut path = predict_param(json!([]));
        path["modelSpecifier"] =
            json!({"type": "instanceReference", "instanceReference": "../../etc/passwd"});
        assert!(plan_predict(&path).is_err());
        let mut emb = predict_param(json!([]));
        emb["modelSpecifier"] =
            json!({"type": "query", "query": {"identifier": "nomic-embed-text"}});
        assert!(plan_predict(&emb).is_err());
    }

    #[test]
    fn reasoning_becomes_structural_tag_fragments() {
        let mut split = ThinkSplitter::default();
        let (mut in_r, mut t) = (false, 1u64);
        let mut frags = fragments_for(split.push("<think>plan</think>Answer"), &mut in_r, &mut t);
        let mut z = 0;
        frags.extend(fragments_for(split.finish(), &mut in_r, &mut z));
        let kinds: Vec<&str> = frags
            .iter()
            .map(|f| f["fragment"]["reasoningType"].as_str().unwrap())
            .collect();
        assert_eq!(
            kinds,
            ["reasoningStartTag", "reasoning", "reasoningEndTag", "none"]
        );
        assert_eq!(frags[0]["fragment"]["isStructural"], true);
        assert_eq!(frags[3]["fragment"]["content"], "Answer");
        let total: u64 = frags
            .iter()
            .map(|f| f["fragment"]["tokensCount"].as_u64().unwrap())
            .sum();
        assert_eq!(total, 1, "one chunk counts once");
    }
}
