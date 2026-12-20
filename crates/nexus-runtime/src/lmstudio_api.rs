// =============================================================================
// Security references in this file: NIST CM-7, NIST AC-3, CWE-306, CWE-20, CWE-918, CWE-400, CWE-312, CWE-532 (cited in the comments below).
//
// File: crates/nexus-runtime/src/lmstudio_api.rs
// Purpose: NTI-14 — an opt-in LM Studio-compatible REST layer (`/api/v1/*`) on the native
//          runtime, so tools written for LM Studio's native REST API can use NEXUS:
//            GET  /api/v1/models                         list models (LM Studio shape)
//            POST /api/v1/models/load                    load a model (management)
//            POST /api/v1/models/unload                  unload a model (management)
//            POST /api/v1/models/download                answers already_downloaded or not_supported
//            GET  /api/v1/models/download/status/:job_id always not_found (no downloads here)
//            POST /api/v1/chat                           chat, stateful (response_id /
//                                                        previous_response_id), JSON or SSE events
//          Shapes follow LM Studio's public REST docs (lmstudio.ai/docs/developer/rest, read
//          2026-12-12). No LM Studio code was read, decompiled or copied (clean-room, NTI REA rule).
// Inputs:  JSON bodies from local clients (untrusted); env NEXUS_LMSTUDIO_API (off unless "1").
// Outputs: LM Studio-shaped JSON, or `text/event-stream` events for `stream: true`.
// Trust boundaries: every chat goes through the runtime's own OpenAI chat handler, so the content
//          gates, licence checks, schema checks and engine limits apply unchanged; this file only
//          translates shapes.
// Security controls:
//   - NIST CM-7: off by default; every route answers 404 `not_enabled` until NEXUS_LMSTUDIO_API=1.
//   - NIST AC-3 / CWE-306: load, unload and download are management routes (management token and
//     same-origin checks in server.rs `management_guard_middleware`).
//   - CWE-20: strict allow-list of request keys, types and ranges; model names through
//     `validate_model_name`; response ids must be `resp_` + 32 hex characters.
//   - CWE-918: `integrations` (plugins and ephemeral MCP servers with a client-supplied URL) are
//     refused; this layer never connects anywhere.
//   - CWE-400: bounded stateful-chat store (entries, characters, age), bounded input arrays.
//   - CWE-312 / CWE-532: stored chats live in memory only, are never written to disk or logged,
//     and expire; response ids come from the OS CSPRNG (CWE-330).
// Dependencies: axum, futures-util, tokio, serde_json, getrandom (all already runtime deps).
// =============================================================================

use crate::error::RuntimeError;
use crate::server::{
    handle_v1_chat_completions, validate_model_name, ApiError, OpenAiChatRequest, RuntimeAppState,
};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures_util::StreamExt;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Environment switch: the layer answers only when this is exactly `1`.
pub const ENV_SWITCH: &str = "NEXUS_LMSTUDIO_API";
/// Most stored responses (stateful chats) kept at once (CWE-400).
pub const MAX_STORED: usize = 256;
/// Most characters kept across all stored chats (CWE-400).
pub const MAX_STORED_CHARS: usize = 4 * 1024 * 1024;
/// Stored chats older than this are dropped (CWE-312: chat text does not linger).
pub const STORE_TTL: Duration = Duration::from_secs(60 * 60);
/// Most input items in one request.
pub const MAX_INPUT_ITEMS: usize = 64;
/// Most tokens one reply may ask for.
pub const MAX_OUTPUT_TOKENS: u64 = 32_768;

/// True when the operator turned the layer on.
pub fn enabled() -> bool {
    std::env::var(ENV_SWITCH).map(|v| v == "1").unwrap_or(false)
}

/// LM Studio-shaped error: `{"error": {"type", "message"}}` with a status.
fn err(status: StatusCode, kind: &str, message: &str) -> Response {
    (
        status,
        Json(json!({"error": {"type": kind, "message": message}})),
    )
        .into_response()
}

fn not_enabled() -> Response {
    err(
        StatusCode::NOT_FOUND,
        "not_enabled",
        "the LM Studio-compatible API is off (set NEXUS_LMSTUDIO_API=1 to turn it on)",
    )
}

fn bad(message: &str) -> Response {
    err(StatusCode::BAD_REQUEST, "invalid_request", message)
}

fn api(e: RuntimeError) -> Response {
    ApiError(e).into_response()
}

/// A refused request inside the checking helpers. Boxed so the `Ok` path stays small (a `Response` is large).
type Refusal = Box<Response>;

fn refuse(message: &str) -> Refusal {
    Box::new(bad(message))
}

// ----------------------------------------------------------------------------- model list

/// Nominal bits per weight for a quantization name (LM Studio reports the nominal width, e.g. 4 for Q4_K_M).
pub(crate) fn bits_for(q: &str) -> Option<u32> {
    let u = q.to_ascii_uppercase();
    if u.starts_with("BF16") || u.starts_with("F16") {
        return Some(16);
    }
    if u.starts_with("F32") {
        return Some(32);
    }
    let digits = u.trim_start_matches("IQ").trim_start_matches('Q');
    digits
        .chars()
        .next()
        .and_then(|c| c.to_digit(10))
        .filter(|d| (1..=8).contains(d))
}

/// Finds a quantization tag (`Q4_K_M`, `IQ4_XS`, `Q8_0`, `F16`, `BF16`) in a file or model name.
pub fn quant_from_label(label: &str) -> Option<String> {
    let upper = label.to_ascii_uppercase();
    for part in upper.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
        for piece in part.split('-') {
            let p = piece.trim_end_matches(".GGUF");
            let ok = (p.starts_with('Q') || p.starts_with("IQ"))
                && p.len() <= 8
                && p.chars()
                    .nth(if p.starts_with("IQ") { 2 } else { 1 })
                    .is_some_and(|c| c.is_ascii_digit())
                && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
            if ok || p == "F16" || p == "BF16" || p == "F32" {
                return Some(p.to_string());
            }
        }
    }
    None
}

/// Finds a parameter count like `7B`, `1.5B`, `0.5B` or `26B-A4B` in a model name.
pub fn params_from_label(label: &str) -> Option<String> {
    let lower = label.to_ascii_lowercase();
    for part in lower.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.')) {
        let Some(num) = part.strip_suffix('b') else {
            continue;
        };
        if !num.is_empty()
            && num.len() <= 6
            && num.chars().all(|c| c.is_ascii_digit() || c == '.')
            && num.chars().next().is_some_and(|c| c.is_ascii_digit())
        {
            return Some(format!("{}B", num));
        }
    }
    None
}

/// One model in LM Studio's list shape. `loaded` carries the loaded engine's facts when it is in memory.
fn model_entry(
    key: &str,
    label: &str,
    size: u64,
    format: Option<&str>,
    loaded: Option<(&str, usize, Option<usize>)>,
) -> Value {
    let quant = quant_from_label(label).or_else(|| quant_from_label(key));
    let is_embedding = key.to_ascii_lowercase().contains("embed");
    let mut m = json!({
        "type": if is_embedding { "embedding" } else { "llm" },
        "publisher": label.split_once('/').map(|(p, _)| p).filter(|p| !p.is_empty() && p.len() <= 64).unwrap_or("local"),
        "key": key,
        "display_name": key,
        "quantization": quant.as_ref().map(|q| json!({"name": q, "bits_per_weight": bits_for(q)})),
        "size_bytes": size,
        "params_string": params_from_label(key).or_else(|| params_from_label(label)),
        "loaded_instances": [],
        "max_context_length": Value::Null,
        "format": format,
    });
    if let Some((family, ctx, experts)) = loaded {
        let mut cfg = json!({"context_length": ctx});
        if let Some(n) = experts {
            cfg["num_experts"] = json!(n);
        }
        m["loaded_instances"] = json!([{"id": key, "config": cfg}]);
        m["max_context_length"] = json!(ctx);
        if !is_embedding {
            m["architecture"] = json!(family);
        }
    }
    if !is_embedding {
        // NEXUS does not know these for a model that is not loaded; it never claims a capability it has not checked.
        m["capabilities"] = json!({"vision": false, "trained_for_tool_use": false});
    }
    m
}

/// A model in the models folder, as both LM Studio layers list it.
#[derive(Debug, Clone)]
pub(crate) struct LocalModel {
    /// The name the runtime loads it by (validated model name).
    pub key: String,
    /// The file or folder label (relative, never an absolute host path).
    pub label: String,
    pub size: u64,
    /// `gguf` for GGUF files, `None` when the format has no LM Studio name (native `.nexus`/`.nxm`).
    pub format: Option<&'static str>,
}

/// Every model in the models folder: native `.nexus`/`.nxm` files first, then direct GGUF/safetensors/LM Studio/
/// Ollama models not already listed.
pub(crate) fn local_models(state: &RuntimeAppState) -> Vec<LocalModel> {
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (name, path) in state.discover_models() {
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        seen.insert(name.clone());
        out.push(LocalModel {
            label: name.clone(),
            key: name,
            size,
            format: None,
        });
    }
    for d in crate::direct_load::list_direct_models(&state.models_dir) {
        if !seen.insert(d.name.clone()) {
            continue;
        }
        let format = match d.source {
            crate::direct_load::DirectSource::Gguf | crate::direct_load::DirectSource::Ollama => {
                Some("gguf")
            }
            crate::direct_load::DirectSource::Lmstudio
                if d.label.to_ascii_lowercase().ends_with(".gguf") =>
            {
                Some("gguf")
            }
            _ => None,
        };
        out.push(LocalModel {
            key: d.name,
            label: d.label,
            size: d.size_bytes,
            format,
        });
    }
    out
}

/// `GET /api/v1/models`.
pub async fn handle_models(State(state): State<Arc<RuntimeAppState>>) -> Response {
    if !enabled() {
        return not_enabled();
    }
    let engines = state.engines.read().await;
    let loaded = |name: &str| {
        engines.get(name).map(|e| {
            let a = &e.manifest().architecture;
            (a.family.clone(), a.max_seq_len, a.num_experts)
        })
    };
    let out: Vec<Value> = local_models(&state)
        .iter()
        .map(|m| {
            let l = loaded(&m.key);
            model_entry(
                &m.key,
                &m.label,
                m.size,
                m.format,
                l.as_ref().map(|(f, c, e)| (f.as_str(), *c, *e)),
            )
        })
        .collect();
    Json(json!({"models": out})).into_response()
}

// ----------------------------------------------------------------------------- load / unload / download

fn body_object(body: &Value, allowed: &[&str]) -> Result<Map<String, Value>, Refusal> {
    let obj = body
        .as_object()
        .ok_or_else(|| refuse("the body must be a JSON object"))?;
    // SECURITY: allow-listed keys only (CWE-20); an unknown key is refused, never silently ignored.
    if let Some(k) = obj.keys().find(|k| !allowed.contains(&k.as_str())) {
        return Err(refuse(&format!("unknown field {}", short(k))));
    }
    Ok(obj.clone())
}

/// A key name echoed in an error, cut short and stripped of control characters (CWE-117).
fn short(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(48).collect()
}

fn model_field(obj: &Map<String, Value>, key: &str) -> Result<String, Refusal> {
    let raw = obj
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| refuse(&format!("{key} must be a string")))?;
    validate_model_name(raw).map_err(|e| Box::new(api(e)))
}

/// `POST /api/v1/models/load`. The llama.cpp knobs (`eval_batch_size`, `flash_attention`, `num_experts`,
/// `offload_kv_cache_to_gpu`) and `context_length` are accepted and not applied: the native runtime decides them.
pub async fn handle_load(
    State(state): State<Arc<RuntimeAppState>>,
    Json(body): Json<Value>,
) -> Response {
    if !enabled() {
        return not_enabled();
    }
    let obj = match body_object(
        &body,
        &[
            "model",
            "context_length",
            "eval_batch_size",
            "flash_attention",
            "num_experts",
            "offload_kv_cache_to_gpu",
            "echo_load_config",
        ],
    ) {
        Ok(o) => o,
        Err(r) => return *r,
    };
    for k in ["context_length", "eval_batch_size", "num_experts"] {
        if obj
            .get(k)
            .is_some_and(|v| v.as_u64().is_none_or(|n| n == 0 || n > 1 << 22))
        {
            return bad(&format!("{k} must be a positive integer"));
        }
    }
    for k in [
        "flash_attention",
        "offload_kv_cache_to_gpu",
        "echo_load_config",
    ] {
        if obj.get(k).is_some_and(|v| !v.is_boolean()) {
            return bad(&format!("{k} must be true or false"));
        }
    }
    let model = match model_field(&obj, "model") {
        Ok(m) => m,
        Err(r) => return *r,
    };
    let t = Instant::now();
    let engine = match state.get_or_load_engine(&model).await {
        Ok(e) => e,
        Err(e) => return api(e),
    };
    let a = &engine.manifest().architecture;
    let mut out = json!({
        "type": if model.to_ascii_lowercase().contains("embed") { "embedding" } else { "llm" },
        "instance_id": model,
        "load_time_seconds": t.elapsed().as_secs_f64(),
        "status": "loaded",
    });
    if obj.get("echo_load_config").and_then(Value::as_bool) == Some(true) {
        let mut cfg = json!({"context_length": a.max_seq_len});
        if let Some(n) = a.num_experts {
            cfg["num_experts"] = json!(n);
        }
        out["load_config"] = cfg;
    }
    Json(out).into_response()
}

/// `POST /api/v1/models/unload`.
pub async fn handle_unload(
    State(state): State<Arc<RuntimeAppState>>,
    Json(body): Json<Value>,
) -> Response {
    if !enabled() {
        return not_enabled();
    }
    let obj = match body_object(&body, &["instance_id"]) {
        Ok(o) => o,
        Err(r) => return *r,
    };
    let id = match model_field(&obj, "instance_id") {
        Ok(m) => m,
        Err(r) => return *r,
    };
    if !state.engines.read().await.contains_key(&id) {
        return err(
            StatusCode::NOT_FOUND,
            "not_found",
            "no loaded instance with that id",
        );
    }
    state.unload_engine(&id).await;
    Json(json!({"instance_id": id})).into_response()
}

/// `POST /api/v1/models/download`: the runtime is offline-first and never downloads. A model that is already
/// in the models folder answers `already_downloaded`; anything else is `not_supported` (501).
pub async fn handle_download(
    State(state): State<Arc<RuntimeAppState>>,
    Json(body): Json<Value>,
) -> Response {
    if !enabled() {
        return not_enabled();
    }
    let obj = match body_object(&body, &["model", "quantization"]) {
        Ok(o) => o,
        Err(r) => return *r,
    };
    let Some(raw) = obj
        .get("model")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 512)
    else {
        return bad("model must be a string of at most 512 characters");
    };
    if let Ok(name) = validate_model_name(raw) {
        let local = state.discover_models().iter().any(|(n, _)| *n == name)
            || crate::direct_load::list_direct_models(&state.models_dir)
                .iter()
                .any(|d| d.name == name);
        if local {
            return Json(json!({"status": "already_downloaded"})).into_response();
        }
    }
    // SECURITY: nothing is fetched from a client-supplied name or URL (CWE-918); downloads go through NEXUS
    // Desktop's checked download flow instead.
    err(
        StatusCode::NOT_IMPLEMENTED,
        "not_supported",
        "nexus-runtime does not download models (offline-first); put the file in the models folder or use NEXUS Desktop",
    )
}

/// `GET /api/v1/models/download/status/:job_id`: there are never download jobs here.
pub async fn handle_download_status(Path(job_id): Path<String>) -> Response {
    if !enabled() {
        return not_enabled();
    }
    if job_id.is_empty()
        || job_id.len() > 128
        || !job_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return bad("job_id must be letters, digits, - or _");
    }
    err(
        StatusCode::NOT_FOUND,
        "not_found",
        "no download job with that id (nexus-runtime does not download)",
    )
}

// ----------------------------------------------------------------------------- stateful chat store

struct Stored {
    messages: Vec<Value>,
    chars: usize,
    at: Instant,
}

#[derive(Default)]
struct Store {
    map: HashMap<String, Stored>,
    order: VecDeque<String>,
    chars: usize,
}

impl Store {
    fn prune(&mut self, now: Instant) {
        while let Some(front) = self.order.front().cloned() {
            let expired = self
                .map
                .get(&front)
                .is_none_or(|s| now.duration_since(s.at) > STORE_TTL);
            if expired || self.map.len() > MAX_STORED || self.chars > MAX_STORED_CHARS {
                self.order.pop_front();
                if let Some(s) = self.map.remove(&front) {
                    self.chars -= s.chars;
                }
            } else {
                break;
            }
        }
    }

    /// Stores one chat; returns false (nothing kept) when the chat alone is over a quarter of the budget, so
    /// one large request cannot flush everyone else's stored chats (CWE-400).
    fn put(&mut self, id: String, messages: Vec<Value>) -> bool {
        let chars = messages_chars(&messages);
        if chars > MAX_STORED_CHARS / 4 {
            return false;
        }
        let now = Instant::now();
        self.chars += chars;
        self.map.insert(
            id.clone(),
            Stored {
                messages,
                chars,
                at: now,
            },
        );
        self.order.push_back(id);
        self.prune(now);
        true
    }

    fn get(&mut self, id: &str) -> Option<Vec<Value>> {
        self.prune(Instant::now());
        self.map.get(id).map(|s| s.messages.clone())
    }
}

fn messages_chars(m: &[Value]) -> usize {
    m.iter().map(|v| v.to_string().len()).sum()
}

fn store() -> &'static Mutex<Store> {
    static S: OnceLock<Mutex<Store>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(Store::default()))
}

/// A new response id: `resp_` + 32 hex characters from the OS CSPRNG (CWE-330).
fn new_response_id() -> Option<String> {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).ok()?;
    Some(format!(
        "resp_{}",
        b.iter().map(|x| format!("{x:02x}")).collect::<String>()
    ))
}

fn valid_response_id(s: &str) -> bool {
    s.len() == 37
        && s.starts_with("resp_")
        && s[5..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Number of stored chats (tests and diagnostics).
pub fn stored_count() -> usize {
    store().lock().map(|s| s.map.len()).unwrap_or(0)
}

// ----------------------------------------------------------------------------- reasoning split

/// Splits a reply that opens with `<think>...</think>` into reasoning and message text, also when the text
/// arrives in pieces (a tag may be cut between two pieces).
#[derive(Debug, Default)]
pub struct ThinkSplitter {
    state: u8, // 0 deciding, 1 in reasoning, 2 in message
    buf: String,
}

/// One piece of split output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Piece {
    /// Reasoning text.
    Reasoning(String),
    /// Answer text.
    Message(String),
    /// The reasoning block ended.
    ReasoningEnd,
}

impl ThinkSplitter {
    /// Feeds one piece of model text; returns the pieces that are now certain.
    pub fn push(&mut self, text: &str) -> Vec<Piece> {
        self.buf.push_str(text);
        let mut out = Vec::new();
        loop {
            match self.state {
                0 => {
                    let t = self.buf.trim_start();
                    if t.len() >= 7 || !"<think>".starts_with(t) {
                        if let Some(rest) = t.strip_prefix("<think>") {
                            self.buf = rest.to_string();
                            self.state = 1;
                            continue;
                        }
                        self.state = 2;
                        continue;
                    }
                    return out;
                }
                1 => {
                    if let Some(i) = self.buf.find("</think>") {
                        let r = self.buf[..i].to_string();
                        if !r.is_empty() {
                            out.push(Piece::Reasoning(r));
                        }
                        out.push(Piece::ReasoningEnd);
                        self.buf = self.buf[i + 8..].trim_start().to_string();
                        self.state = 2;
                        continue;
                    }
                    // Keep a tail that could be the start of `</think>`.
                    // SECURITY: check the char boundary BEFORE slicing, so multi-byte text cannot panic the task (CWE-248).
                    let keep = (1..8)
                        .rev()
                        .find(|n| {
                            self.buf.len() >= *n
                                && self.buf.is_char_boundary(self.buf.len() - n)
                                && "</think>".starts_with(&self.buf[self.buf.len() - n..])
                        })
                        .unwrap_or(0);
                    let cut = self.buf.len() - keep;
                    if cut > 0 {
                        out.push(Piece::Reasoning(self.buf[..cut].to_string()));
                        self.buf = self.buf[cut..].to_string();
                    }
                    return out;
                }
                _ => {
                    if !self.buf.is_empty() {
                        out.push(Piece::Message(std::mem::take(&mut self.buf)));
                    }
                    return out;
                }
            }
        }
    }

    /// Ends the text: whatever is held back is released.
    pub fn finish(&mut self) -> Vec<Piece> {
        let rest = std::mem::take(&mut self.buf);
        match self.state {
            1 => {
                let mut v = Vec::new();
                if !rest.is_empty() {
                    v.push(Piece::Reasoning(rest));
                }
                v.push(Piece::ReasoningEnd);
                v
            }
            _ if !rest.is_empty() => vec![Piece::Message(rest)],
            _ => Vec::new(),
        }
    }
}

// ----------------------------------------------------------------------------- chat

const CHAT_KEYS: &[&str] = &[
    "model",
    "input",
    "system_prompt",
    "integrations",
    "stream",
    "temperature",
    "top_p",
    "top_k",
    "min_p",
    "repeat_penalty",
    "max_output_tokens",
    "reasoning",
    "context_length",
    "store",
    "previous_response_id",
];

/// A checked chat request.
struct ChatPlan {
    model: String,
    messages: Vec<Value>,
    stream: bool,
    store: bool,
    openai: Value,
}

fn num(obj: &Map<String, Value>, k: &str, lo: f64, hi: f64) -> Result<Option<f64>, Refusal> {
    match obj.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => match v.as_f64() {
            Some(x) if x.is_finite() && (lo..=hi).contains(&x) => Ok(Some(x)),
            _ => Err(refuse(&format!("{k} must be a number from {lo} to {hi}"))),
        },
    }
}

/// Turns LM Studio `input` into the user message content (text, or OpenAI parts when images are present).
fn user_content(input: &Value) -> Result<Value, Refusal> {
    match input {
        Value::String(s) if !s.is_empty() => Ok(json!(s)),
        Value::Array(items) if !items.is_empty() && items.len() <= MAX_INPUT_ITEMS => {
            let mut parts = Vec::new();
            for it in items {
                match it.get("type").and_then(Value::as_str) {
                    Some("text") => {
                        let c = it
                            .get("content")
                            .and_then(Value::as_str)
                            .ok_or_else(|| refuse("a text input needs content"))?;
                        parts.push(json!({"type": "text", "text": c}));
                    }
                    Some("image") => {
                        let d = it
                            .get("data_url")
                            .and_then(Value::as_str)
                            .ok_or_else(|| refuse("an image input needs data_url"))?;
                        // SECURITY: inline data URLs only; a remote URL would make the runtime fetch (CWE-918).
                        let ok = [
                            "data:image/png;base64,",
                            "data:image/jpeg;base64,",
                            "data:image/webp;base64,",
                            "data:image/gif;base64,",
                        ]
                        .iter()
                        .any(|p| d.starts_with(p));
                        if !ok {
                            return Err(refuse(
                                "data_url must be a base64 data URL (png, jpeg, webp or gif)",
                            ));
                        }
                        parts.push(json!({"type": "image_url", "image_url": {"url": d}}));
                    }
                    _ => return Err(refuse("input items must have type text or image")),
                }
            }
            Ok(json!(parts))
        }
        _ => Err(refuse(&format!(
            "input must be a non-empty string or 1 to {MAX_INPUT_ITEMS} input items"
        ))),
    }
}

fn plan_chat(body: &Value) -> Result<ChatPlan, Refusal> {
    let obj = body_object(body, CHAT_KEYS)?;
    let model = model_field(&obj, "model")?;
    // SECURITY: no plugins and no client-named MCP servers: this layer never connects anywhere (CWE-918).
    if obj
        .get("integrations")
        .is_some_and(|v| !(v.is_null() || v.as_array().is_some_and(Vec::is_empty)))
    {
        return Err(refuse(
            "integrations are not supported here; use NEXUS's own MCP tools",
        ));
    }
    if obj.get("min_p").is_some_and(|v| !v.is_null()) {
        return Err(refuse("min_p is not supported by the native runtime"));
    }
    if obj.get("reasoning").is_some_and(|v| !v.is_null()) {
        return Err(refuse(
            "reasoning levels are not supported; the model's own default is used",
        ));
    }
    let temperature = num(&obj, "temperature", 0.0, 1.0)?;
    let top_p = num(&obj, "top_p", 0.0, 1.0)?;
    let top_k = num(&obj, "top_k", 0.0, 1000.0)?;
    let repeat = num(&obj, "repeat_penalty", 0.01, 10.0)?;
    let max_out = num(&obj, "max_output_tokens", 1.0, MAX_OUTPUT_TOKENS as f64)?;
    num(&obj, "context_length", 1.0, (1u64 << 22) as f64)?; // accepted, not applied (documented)
    if top_k.is_some_and(|k| k.fract() != 0.0) || max_out.is_some_and(|k| k.fract() != 0.0) {
        return Err(refuse("top_k and max_output_tokens must be whole numbers"));
    }
    let flag = |k: &str, default: bool| -> Result<bool, Refusal> {
        match obj.get(k) {
            None | Some(Value::Null) => Ok(default),
            Some(Value::Bool(b)) => Ok(*b),
            _ => Err(refuse(&format!("{k} must be true or false"))),
        }
    };
    let stream = flag("stream", false)?;
    let keep = flag("store", true)?;
    let system = match obj.get("system_prompt") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        _ => return Err(refuse("system_prompt must be a string")),
    };
    let mut messages = match obj.get("previous_response_id") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(id)) if valid_response_id(id) => {
            let got = store().lock().ok().and_then(|mut s| s.get(id));
            match got {
                Some(m) => m,
                None => {
                    return Err(Box::new(err(
                        StatusCode::NOT_FOUND,
                        "not_found",
                        "previous_response_id is unknown or expired",
                    )))
                }
            }
        }
        _ => {
            return Err(refuse(
                "previous_response_id must be resp_ followed by 32 hex characters",
            ))
        }
    };
    if let Some(sys) = system {
        if messages.first().is_some_and(|m| m["role"] == "system") {
            messages[0] = json!({"role": "system", "content": sys});
        } else {
            messages.insert(0, json!({"role": "system", "content": sys}));
        }
    }
    let input = obj
        .get("input")
        .ok_or_else(|| refuse("input is required"))?;
    messages.push(json!({"role": "user", "content": user_content(input)?}));
    let mut openai = json!({"model": model, "messages": messages, "stream": stream});
    if let Some(t) = temperature {
        openai["temperature"] = json!(t);
    }
    if let Some(p) = top_p {
        openai["top_p"] = json!(p);
    }
    if let Some(k) = top_k {
        openai["top_k"] = json!(k as u64);
    }
    if let Some(r) = repeat {
        openai["repetition_penalty"] = json!(r);
    }
    if let Some(m) = max_out {
        openai["max_tokens"] = json!(m as u64);
    }
    Ok(ChatPlan {
        model,
        messages,
        stream,
        store: keep,
        openai,
    })
}

/// Output items and the plain answer text from a full reply.
fn output_items(text: &str) -> (Vec<Value>, String) {
    let mut sp = ThinkSplitter::default();
    let mut pieces = sp.push(text);
    pieces.extend(sp.finish());
    let (mut reasoning, mut message) = (String::new(), String::new());
    for p in pieces {
        match p {
            Piece::Reasoning(r) => reasoning.push_str(&r),
            Piece::Message(m) => message.push_str(&m),
            Piece::ReasoningEnd => {}
        }
    }
    let mut items = Vec::new();
    if !reasoning.is_empty() {
        items.push(json!({"type": "reasoning", "content": reasoning}));
    }
    items.push(json!({"type": "message", "content": message}));
    (items, message)
}

fn stats(prompt: u64, completion: u64, ttft_ms: f64, total_ms: f64, load: Option<f64>) -> Value {
    let gen_secs = ((total_ms - ttft_ms).max(0.0)) / 1000.0;
    let tps = if gen_secs > 0.0 {
        completion as f64 / gen_secs
    } else {
        0.0
    };
    let mut s = json!({
        "input_tokens": prompt,
        "total_output_tokens": completion,
        // The native runtime does not count reasoning tokens apart from the answer.
        "reasoning_output_tokens": 0,
        "tokens_per_second": tps,
        "time_to_first_token_seconds": ttft_ms / 1000.0,
    });
    if let Some(l) = load {
        s["model_load_time_seconds"] = json!(l);
    }
    s
}

/// Saves the chat when asked and returns its id.
fn remember(plan: &ChatPlan, answer_full: &str) -> Option<String> {
    if !plan.store {
        return None;
    }
    let id = new_response_id()?;
    let mut m = plan.messages.clone();
    m.push(json!({"role": "assistant", "content": answer_full}));
    // SECURITY: memory only, bounded and expiring (CWE-312, CWE-400).
    let kept = store()
        .lock()
        .map(|mut s| s.put(id.clone(), m))
        .unwrap_or(false);
    // No `response_id` when nothing was kept: a client never gets an id that cannot be continued.
    kept.then_some(id)
}

/// Loads the model when it is not in memory yet; returns the load time when it loaded now.
pub(crate) async fn ensure_loaded(
    state: &Arc<RuntimeAppState>,
    model: &str,
) -> Result<Option<f64>, RuntimeError> {
    if state.engines.read().await.contains_key(model) {
        return Ok(None);
    }
    let t = Instant::now();
    state.get_or_load_engine(model).await?;
    Ok(Some(t.elapsed().as_secs_f64()))
}

/// `POST /api/v1/chat`.
pub async fn handle_chat(
    State(state): State<Arc<RuntimeAppState>>,
    Json(body): Json<Value>,
) -> Response {
    if !enabled() {
        return not_enabled();
    }
    let plan = match plan_chat(&body) {
        Ok(p) => p,
        Err(r) => return *r,
    };
    if plan.stream {
        return stream_chat(state, plan).into_response();
    }
    let load = match ensure_loaded(&state, &plan.model).await {
        Ok(l) => l,
        Err(e) => return api(e),
    };
    let req: OpenAiChatRequest = match serde_json::from_value(plan.openai.clone()) {
        Ok(r) => r,
        Err(_) => return bad("request could not be mapped"),
    };
    let resp = match handle_v1_chat_completions(State(Arc::clone(&state)), Json(req)).await {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    let status = resp.status();
    let bytes = match axum::body::to_bytes(resp.into_body(), 16 * 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => {
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "reply too large",
            )
        }
    };
    let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    if !status.is_success() {
        // The runtime's errors already have LM Studio's `{"error": {"type", "message"}}` shape.
        return (status, Json(v)).into_response();
    }
    let text = v["choices"][0]["message"]["content"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let (items, _) = output_items(&text);
    let t = &v["nexus_telemetry"];
    let st = stats(
        v["usage"]["prompt_tokens"].as_u64().unwrap_or(0),
        v["usage"]["completion_tokens"].as_u64().unwrap_or(0),
        t["ttft_ms"].as_f64().unwrap_or(0.0),
        t["total_ms"].as_f64().unwrap_or(0.0),
        load,
    );
    let mut out = json!({"model_instance_id": plan.model, "output": items, "stats": st});
    if let Some(id) = remember(&plan, &text) {
        out["response_id"] = json!(id);
    }
    Json(out).into_response()
}

/// One item of the runtime's own streamed chat answer (see [`openai_stream`]).
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum GenItem {
    /// A piece of answer text (may hold `<think>` tags; callers split them).
    Text(String),
    /// The `nexus_usage` object from the last chunk: prompt/completion tokens, ttft and total ms.
    Usage(Value),
    /// The OpenAI `finish_reason` (`stop`, `length`, ...).
    Finish(String),
}

/// Runs a streamed OpenAI-shaped chat request through the runtime's own chat handler (so every gate and limit
/// applies) and forwards the answer as [`GenItem`]s. Shared by the REST stream and the SDK WebSocket layer.
///
/// Returns `Err(error object {type, message})` when the handler refuses the request before any text. Dropping the
/// receiver drops the runtime's response body, which stops generation (same as a client disconnect).
///
/// Security: the SSE line buffer is capped at 4 MiB (CWE-400); malformed lines are skipped, never trusted.
pub(crate) async fn openai_stream(
    state: Arc<RuntimeAppState>,
    mut openai: Value,
) -> Result<tokio::sync::mpsc::Receiver<GenItem>, Value> {
    openai["stream"] = json!(true);
    let req: OpenAiChatRequest = serde_json::from_value(openai).map_err(
        |_| json!({"type": "invalid_request", "message": "request could not be mapped"}),
    )?;
    let resp = match handle_v1_chat_completions(State(state), Json(req)).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    };
    if !resp.status().is_success() {
        let status = resp.status();
        let b = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap_or_default();
        let v: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
        let e = v.get("error").filter(|e| e.is_object()).cloned();
        return Err(e.unwrap_or_else(|| json!({"type": "error", "message": status.to_string()})));
    }
    let (tx, rx) = tokio::sync::mpsc::channel::<GenItem>(64);
    tokio::spawn(async move {
        let mut body = resp.into_body().into_data_stream();
        let mut buf = String::new();
        while let Some(chunk) = body.next().await {
            let Ok(chunk) = chunk else { return };
            buf.push_str(&String::from_utf8_lossy(&chunk));
            // SECURITY: bounded line buffer (CWE-400).
            if buf.len() > 4 * 1024 * 1024 {
                return;
            }
            while let Some(i) = buf.find("\n\n") {
                let block = buf[..i].to_string();
                buf.drain(..i + 2);
                for line in block.lines() {
                    let Some(data) = line.strip_prefix("data:") else {
                        continue;
                    };
                    let data = data.trim();
                    if data == "[DONE]" {
                        return;
                    }
                    let Ok(v) = serde_json::from_str::<Value>(data) else {
                        continue;
                    };
                    let mut items = Vec::new();
                    if let Some(t) = v["choices"][0]["delta"]["content"]
                        .as_str()
                        .filter(|t| !t.is_empty())
                    {
                        items.push(GenItem::Text(t.to_string()));
                    }
                    if let Some(f) = v["choices"][0]["finish_reason"].as_str() {
                        items.push(GenItem::Finish(f.to_string()));
                    }
                    if let Some(u) = v.get("nexus_usage").filter(|u| u.is_object()) {
                        items.push(GenItem::Usage(u.clone()));
                    }
                    for it in items {
                        if tx.send(it).await.is_err() {
                            return;
                        }
                    }
                }
            }
        }
    });
    Ok(rx)
}

fn ev(kind: &str, mut data: Value) -> Event {
    data["type"] = json!(kind);
    Event::default().event(kind).data(data.to_string())
}

/// The streamed form: LM Studio's events (`chat.start` ... `chat.end`), built from the runtime's own stream.
fn stream_chat(
    state: Arc<RuntimeAppState>,
    plan: ChatPlan,
) -> Sse<impl futures_util::Stream<Item = Result<Event, std::convert::Infallible>>> {
    let (tx, rx) = tokio::sync::mpsc::channel::<Event>(64);
    tokio::spawn(async move {
        let model = plan.model.clone();
        let send = |e: Event| {
            let tx = tx.clone();
            async move { tx.send(e).await.is_ok() }
        };
        if !send(ev("chat.start", json!({"model_instance_id": model}))).await {
            return;
        }
        let mut load = None;
        if !state.engines.read().await.contains_key(&model) {
            let _ = send(ev("model_load.start", json!({"model_instance_id": model}))).await;
            match ensure_loaded(&state, &model).await {
                Ok(l) => {
                    load = l;
                    let _ = send(ev(
                        "model_load.end",
                        json!({"model_instance_id": model, "load_time_seconds": l.unwrap_or(0.0)}),
                    ))
                    .await;
                }
                Err(e) => {
                    let _ = send(ev(
                        "error",
                        json!({"error": {"type": "model_load_failed", "message": e.to_string()}}),
                    ))
                    .await;
                    let _ = send(ev("chat.end", json!({"result": {"model_instance_id": model, "output": [], "stats": stats(0, 0, 0.0, 0.0, None)}}))).await;
                    return;
                }
            }
        }
        let _ = send(ev("prompt_processing.start", json!({}))).await;
        let mut items_rx = match openai_stream(Arc::clone(&state), plan.openai.clone()).await {
            Ok(rx) => rx,
            Err(error) => {
                let _ = send(ev("error", json!({ "error": error }))).await;
                let _ = send(ev("chat.end", json!({"result": {"model_instance_id": model, "output": [], "stats": stats(0, 0, 0.0, 0.0, load)}}))).await;
                return;
            }
        };
        let mut split = ThinkSplitter::default();
        let (mut started_prompt_end, mut in_reasoning, mut in_message) = (false, false, false);
        let mut full = String::new();
        let mut usage = Value::Null;
        let mut emit = |pieces: Vec<Piece>, out: &mut Vec<Event>| {
            for p in pieces {
                match p {
                    Piece::Reasoning(r) => {
                        if !in_reasoning {
                            in_reasoning = true;
                            out.push(ev("reasoning.start", json!({})));
                        }
                        out.push(ev("reasoning.delta", json!({"content": r})));
                    }
                    Piece::ReasoningEnd => {
                        if in_reasoning {
                            out.push(ev("reasoning.end", json!({})));
                        }
                    }
                    Piece::Message(m) => {
                        if !in_message {
                            in_message = true;
                            out.push(ev("message.start", json!({})));
                        }
                        out.push(ev("message.delta", json!({"content": m})));
                    }
                }
            }
        };
        while let Some(item) = items_rx.recv().await {
            let piece = match item {
                GenItem::Usage(u) => {
                    usage = u;
                    continue;
                }
                GenItem::Finish(_) => continue,
                GenItem::Text(t) => t,
            };
            let mut out = Vec::new();
            if !started_prompt_end {
                started_prompt_end = true;
                out.push(ev("prompt_processing.end", json!({})));
            }
            full.push_str(&piece);
            emit(split.push(&piece), &mut out);
            for e in out {
                if !send(e).await {
                    // Dropping the receiver stops the runtime's generation (client went away).
                    return;
                }
            }
        }
        let mut out = Vec::new();
        if !started_prompt_end {
            out.push(ev("prompt_processing.end", json!({})));
        }
        emit(split.finish(), &mut out);
        if in_message {
            out.push(ev("message.end", json!({})));
        }
        for e in out {
            let _ = send(e).await;
        }
        let (items, _) = output_items(&full);
        let st = stats(
            usage["prompt_tokens"].as_u64().unwrap_or(0),
            usage["completion_tokens"].as_u64().unwrap_or(0),
            usage["ttft_ms"].as_f64().unwrap_or(0.0),
            usage["total_ms"].as_f64().unwrap_or(0.0),
            load,
        );
        let mut result = json!({"model_instance_id": model, "output": items, "stats": st});
        if let Some(id) = remember(&plan, &full) {
            result["response_id"] = json!(id);
        }
        let _ = send(ev("chat.end", json!({"result": result}))).await;
    });
    let stream =
        futures_util::stream::unfold(
            rx,
            |mut rx| async move { rx.recv().await.map(|e| (Ok(e), rx)) },
        );
    Sse::new(stream).keep_alive(KeepAlive::default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quant_and_params_are_read_from_names() {
        assert_eq!(
            quant_from_label("qwen2.5-7b-instruct-q4_k_m-00001-of-00002.gguf").as_deref(),
            Some("Q4_K_M")
        );
        assert_eq!(
            quant_from_label("Meta-Llama-3-8B-Instruct.IQ4_XS.gguf").as_deref(),
            Some("IQ4_XS")
        );
        assert_eq!(quant_from_label("model-bf16.gguf").as_deref(), Some("BF16"));
        assert_eq!(quant_from_label("plain-model"), None);
        assert_eq!(bits_for("Q4_K_M"), Some(4));
        assert_eq!(bits_for("IQ4_XS"), Some(4));
        assert_eq!(bits_for("Q8_0"), Some(8));
        assert_eq!(bits_for("F16"), Some(16));
        assert_eq!(
            params_from_label("qwen2.5-1.5b-instruct").as_deref(),
            Some("1.5B")
        );
        assert_eq!(params_from_label("llama-3-8b").as_deref(), Some("8B"));
        assert_eq!(params_from_label("bert-base"), None);
    }

    #[test]
    fn think_tags_split_even_across_pieces() {
        let mut s = ThinkSplitter::default();
        let mut all = Vec::new();
        for p in ["<thi", "nk>plan ", "a</th", "ink>\n\nAns", "wer"] {
            all.extend(s.push(p));
        }
        all.extend(s.finish());
        let reasoning: String = all
            .iter()
            .filter_map(|p| {
                if let Piece::Reasoning(r) = p {
                    Some(r.as_str())
                } else {
                    None
                }
            })
            .collect();
        let message: String = all
            .iter()
            .filter_map(|p| {
                if let Piece::Message(m) = p {
                    Some(m.as_str())
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(reasoning, "plan a");
        assert_eq!(message, "Answer");
        assert_eq!(all.iter().filter(|p| **p == Piece::ReasoningEnd).count(), 1);
        // Multi-byte text inside reasoning never panics, and a cut tag is still found.
        let mut s = ThinkSplitter::default();
        let mut got = Vec::new();
        for p in ["<think>é", "ü日本", "</", "think>ok"] {
            got.extend(s.push(p));
        }
        got.extend(s.finish());
        assert!(got.contains(&Piece::Message("ok".into())));
        // No tag: everything is message text, nothing held back at the end.
        let (items, msg) = output_items("Hello <think> not a tag here");
        assert_eq!(msg, "Hello <think> not a tag here");
        assert_eq!(items.len(), 1);
    }

    #[test]
    fn chat_requests_are_checked_against_the_allow_list() {
        let ok = plan_chat(
            &json!({"model": "m", "input": "hi", "temperature": 0.5, "max_output_tokens": 20}),
        )
        .ok()
        .unwrap();
        assert_eq!(ok.openai["max_tokens"], 20);
        assert_eq!(ok.messages.len(), 1);
        for (body, why) in [
            (
                json!({"model": "m", "input": "hi", "unknown": 1}),
                "unknown key",
            ),
            (json!({"model": "m", "input": ""}), "empty input"),
            (
                json!({"model": "m", "input": "hi", "temperature": 3}),
                "temperature range",
            ),
            (
                json!({"model": "m", "input": "hi", "integrations": [{"type": "ephemeral_mcp", "server_label": "x", "server_url": "http://10.0.0.1"}]}),
                "MCP url",
            ),
            (
                json!({"model": "m", "input": "hi", "previous_response_id": "resp_../../x"}),
                "bad id",
            ),
            (
                json!({"model": "m", "input": [{"type": "image", "data_url": "https://example.com/a.png"}]}),
                "remote image",
            ),
            (
                json!({"model": "../etc/passwd", "input": "hi"}),
                "bad model",
            ),
            (
                json!({"model": "m", "input": "hi", "reasoning": "high"}),
                "reasoning",
            ),
            (json!({"model": "m", "input": "hi", "min_p": 0.1}), "min_p"),
        ] {
            assert!(plan_chat(&body).is_err(), "{why}");
        }
        // An unknown (well-formed) response id is a 404.
        let r = plan_chat(&json!({"model": "m", "input": "hi", "previous_response_id": format!("resp_{}", "0".repeat(32))})).err().unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn the_store_is_bounded_and_ids_are_random() {
        let a = new_response_id().unwrap();
        let b = new_response_id().unwrap();
        assert!(valid_response_id(&a) && valid_response_id(&b) && a != b);
        let mut s = Store::default();
        for i in 0..(MAX_STORED + 10) {
            s.put(
                format!("resp_{i:032x}"),
                vec![json!({"role": "user", "content": "x"})],
            );
        }
        assert!(s.map.len() <= MAX_STORED);
        assert!(
            s.get(&format!("resp_{:032x}", 0)).is_none(),
            "oldest entries are evicted first"
        );
        // One chat over a quarter of the budget is not kept at all (it would flush the others).
        assert!(!s.put(
            "resp_huge".into(),
            vec![json!({"content": "y".repeat(MAX_STORED_CHARS / 4 + 1)})]
        ));
        assert!(s.get("resp_huge").is_none());
        // Many large chats: the oldest go first and the character budget holds.
        let big = "y".repeat(MAX_STORED_CHARS / 4 - 64);
        for i in 0..6 {
            assert!(s.put(
                format!("resp_big{i}"),
                vec![json!({"content": big.clone()})]
            ));
        }
        assert!(s.chars <= MAX_STORED_CHARS);
        assert!(s.get("resp_big5").is_some() && s.get("resp_big0").is_none());
    }
}
