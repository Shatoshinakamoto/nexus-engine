// =============================================================================
// File: crates/nexus-proxy/src/upstream.rs
// Purpose: Chooses the upstream for a model when the proxy has two: Ollama (`ollama_url`) and the native NEXUS
//          runtime (`runtime_url`, optional). Owner request 2026-11-30 ("Bring all new features into the desktop
//          app"): the desktop chat must reach models the native runtime serves, not only Ollama's.
// Inputs: the model name of a chat/generate request (untrusted, from the client) and the runtime's own
//         `/api/tags` answer (untrusted data from a loopback service).
// Outputs: the base URL to forward to; the merged model list for `/api/tags`.
// Security Controls:
//   - The client never chooses a URL: it names a model, and only the two operator-configured, startup-validated
//     upstreams can be picked (CWE-918 SSRF, NIST SC-7, OWASP API7).
//   - The runtime's catalog is read with a short timeout, a 4 MiB size cap, at most 2,048 entries and names of
//     1..=256 printable characters; anything else is dropped (CWE-20, CWE-400, CWE-770).
//   - A failing runtime never breaks Ollama chat: routing falls back to Ollama and the catalog shows Ollama's
//     models only (fail safe for availability, NIST SC-5). The offline switch is honoured (`gate_upstream`).
//   - The catalog is cached for 5 s so a chat burst does not hammer the runtime (CWE-400).
// Dependencies: reqwest (existing proxy HTTP client), serde_json, tokio (existing).
// =============================================================================

use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use crate::server::AppState;

/// How long a fetched runtime catalog is reused.
const CATALOG_TTL: Duration = Duration::from_secs(5);
/// Time allowed for the runtime's `/api/tags` answer.
const CATALOG_TIMEOUT: Duration = Duration::from_secs(3);
/// Largest runtime `/api/tags` body read.
const MAX_CATALOG_BYTES: usize = 4 * 1024 * 1024;
/// Most runtime models kept.
const MAX_CATALOG_MODELS: usize = 2048;
/// Longest model name accepted from the runtime.
const MAX_MODEL_NAME: usize = 256;

/// The cached runtime catalog: (runtime base URL it belongs to, when fetched, model entries).
/// SECURITY: keyed by URL, so two proxies in one process (tests) never see each other's catalog.
static CATALOG: Mutex<Option<(String, Instant, Vec<Value>)>> = Mutex::new(None);

/// Which upstream a request goes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Upstream {
    /// The Ollama-compatible upstream (`ollama_url`).
    Ollama(String),
    /// The native NEXUS runtime (`runtime_url`).
    Runtime(String),
    /// An operator-registered engine from `NEXUS_REGISTERED_ENGINES` (`ALR-2`).
    Registered {
        label: String,
        url: String,
        token: Option<String>,
    },
}

impl Upstream {
    /// The base URL without a trailing slash.
    pub fn base(&self) -> &str {
        match self {
            Upstream::Ollama(u) | Upstream::Runtime(u) | Upstream::Registered { url: u, .. } => {
                u.trim_end_matches('/')
            }
        }
    }

    /// `"ollama"`, `"runtime"`, or `"registered"`, for the `x-nexus-upstream` header and the catalog.
    pub fn label(&self) -> &'static str {
        match self {
            Upstream::Ollama(_) => "ollama",
            Upstream::Runtime(_) => "runtime",
            Upstream::Registered { .. } => "registered",
        }
    }

    /// Optional bearer token attached when forwarding to a registered engine.
    pub fn bearer_token(&self) -> Option<&str> {
        match self {
            Upstream::Registered { token, .. } => token.as_deref(),
            Upstream::Ollama(_) | Upstream::Runtime(_) => None,
        }
    }
}

/// Applies the upstream's configured bearer token (if any) onto an outgoing reqwest builder.
pub fn apply_auth(req: reqwest::RequestBuilder, upstream: &Upstream) -> reqwest::RequestBuilder {
    match upstream.bearer_token() {
        Some(tok) if !tok.is_empty() => req.bearer_auth(tok),
        _ => req,
    }
}

/// True for a model name the proxy accepts from the runtime's catalog.
fn valid_name(name: &str) -> bool {
    // SECURITY: bounded length, no control characters (log/header injection, CWE-117, CWE-20).
    (1..=MAX_MODEL_NAME).contains(&name.len()) && !name.chars().any(char::is_control)
}

/// Strips a trailing `:latest`, so `qwen` and `qwen:latest` name the same model.
fn base_name(name: &str) -> &str {
    name.strip_suffix(":latest").unwrap_or(name)
}

/// Keeps the runtime catalog entries that have a valid `name` (or `model`), at most [`MAX_CATALOG_MODELS`].
///
/// Each kept entry gets `"name"` set and `"nexus_upstream": "runtime"`.
pub fn sanitize_catalog(val: &Value) -> Vec<Value> {
    let Some(models) = val.get("models").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for m in models.iter().take(MAX_CATALOG_MODELS) {
        let Some(obj) = m.as_object() else { continue };
        let name = obj
            .get("name")
            .or_else(|| obj.get("model"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if !valid_name(name) {
            continue;
        }
        let mut entry: Map<String, Value> = obj.clone();
        entry.insert("name".into(), Value::String(name.to_string()));
        entry
            .entry("model")
            .or_insert_with(|| Value::String(name.to_string()));
        entry.insert("nexus_upstream".into(), Value::String("runtime".into()));
        out.push(Value::Object(entry));
    }
    out
}

/// Reads at most `cap` bytes of a response body; `None` when it is larger or the read fails.
pub(crate) async fn read_capped(mut resp: reqwest::Response, cap: usize) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        // SECURITY: stop as soon as the cap is passed instead of buffering an unbounded body (CWE-400).
        if buf.len() + chunk.len() > cap {
            return None;
        }
        buf.extend_from_slice(&chunk);
    }
    Some(buf)
}

/// CAP-435 ring client shared by the proxy (one per process, created on first use, replaced if the
/// directory setting changes). `None` while the ring is not configured or not reachable.
#[cfg(unix)]
static RING: Mutex<Option<(String, nexus_fm_sys::ipc_ring::RingClient)>> = Mutex::new(None);

/// GET `path` from the runtime over the ring (`NEXUS_RUNTIME_RING_DIR`); the body when the runtime answered 200.
///
/// # Security
/// The path is a constant chosen by the caller (never user input); the request carries no credentials, so
/// only routes the runtime serves without the management token can answer (it applies the same middleware as
/// HTTP). The reply is capped by the ring slot size; blocking spins run on the blocking pool, not on a worker.
#[cfg(unix)]
async fn ring_get(path: &'static str) -> Option<Vec<u8>> {
    let dir = std::env::var("NEXUS_RUNTIME_RING_DIR")
        .ok()
        .filter(|d| !d.trim().is_empty())?;
    tokio::task::spawn_blocking(move || {
        let mut g = RING.lock().ok()?;
        if g.as_ref().map(|(d, _)| d != &dir).unwrap_or(true) {
            let id = format!("proxy-{}", std::process::id());
            *g = nexus_fm_sys::ipc_ring::RingClient::connect(std::path::Path::new(&dir), &id)
                .ok()
                .map(|c| (dir.clone(), c));
        }
        let (_, c) = g.as_mut()?;
        let msg =
            serde_json::to_vec(&json!({"method": "GET", "path": path, "headers": {}, "body": ""}))
                .ok()?;
        let out = c.call(&msg, Duration::from_millis(1500)).ok()??;
        let v: Value = serde_json::from_slice(&out).ok()?;
        (v.get("status").and_then(Value::as_u64) == Some(200)).then(|| {
            v.get("body")
                .and_then(Value::as_str)
                .map(|s| s.as_bytes().to_vec())
        })?
    })
    .await
    .ok()
    .flatten()
}

#[cfg(not(unix))]
async fn ring_get(_path: &'static str) -> Option<Vec<u8>> {
    None
}

/// The native runtime's models (sanitized), or an empty list when there is no runtime upstream or it does not
/// answer. Cached for [`CATALOG_TTL`].
pub async fn runtime_models(state: &AppState) -> Vec<Value> {
    let Some(rt) = state.config.runtime_url.as_deref() else {
        return Vec::new();
    };
    let rt = rt.trim_end_matches('/').to_string();
    if let Ok(guard) = CATALOG.lock() {
        if let Some((url, at, models)) = guard.as_ref() {
            if *url == rt && at.elapsed() < CATALOG_TTL {
                return models.clone();
            }
        }
    }
    let url = format!("{rt}/api/tags");
    // CAP-435: when NEXUS_RUNTIME_RING_DIR is set the catalog comes over the memory-mapped ring (no TCP hop);
    // any ring failure falls back to the HTTP path below, so the ring is purely an accelerator.
    let via_ring = ring_get("/api/tags")
        .await
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .map(|v| sanitize_catalog(&v));
    let models = if let Some(m) = via_ring {
        m
    } else if state.gate_upstream(&url).await.is_err() {
        Vec::new()
    } else {
        match state
            .http_client
            .get(&url)
            .timeout(CATALOG_TIMEOUT)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                match read_capped(resp, MAX_CATALOG_BYTES).await {
                    // SECURITY: parsed as JSON data only, then allow-listed by `sanitize_catalog` (CWE-20).
                    Some(bytes) => serde_json::from_slice::<Value>(&bytes)
                        .map(|v| sanitize_catalog(&v))
                        .unwrap_or_default(),
                    None => Vec::new(),
                }
            }
            _ => Vec::new(),
        }
    };
    if let Ok(mut guard) = CATALOG.lock() {
        *guard = Some((rt, Instant::now(), models.clone()));
    }
    models
}

/// Catalog entries declared by operator-configured `NEXUS_REGISTERED_ENGINES` (`ALR-2`).
pub fn registered_models() -> Result<Vec<Value>, crate::error::ProxyError> {
    let reg = crate::engine_registry::EngineRegistry::from_env()
        .map_err(crate::error::ProxyError::Upstream)?;
    let Some(reg) = reg else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for eng in reg.engines() {
        for model in &eng.models {
            let trimmed = model.trim();
            if !valid_name(trimmed) {
                continue;
            }
            out.push(json!({
                "name": trimmed,
                "model": trimmed,
                "nexus_upstream": eng.label,
            }));
        }
    }
    Ok(out)
}

/// Picks the upstream for `model`: checked version that fails closed if `NEXUS_REGISTERED_ENGINES` is invalid.
///
/// # Security
/// Only operator-configured, validated upstreams can be returned; the model name is compared, never used to build a host.
pub async fn for_model_checked(
    state: &AppState,
    model: &str,
) -> Result<Upstream, crate::error::ProxyError> {
    if let Some(rt) = state.config.runtime_url.as_deref() {
        let wanted = base_name(model);
        let listed = runtime_models(state).await.iter().any(|m| {
            m.get("name")
                .and_then(Value::as_str)
                .is_some_and(|n| base_name(n) == wanted)
        });
        if listed {
            return Ok(Upstream::Runtime(rt.to_string()));
        }
    }
    if let Some(reg) = crate::engine_registry::EngineRegistry::from_env()
        .map_err(crate::error::ProxyError::Upstream)?
    {
        if let Some(eng) = reg.route_model(model) {
            return Ok(Upstream::Registered {
                label: eng.label.clone(),
                url: eng.url.clone(),
                token: eng.token.clone(),
            });
        }
    }
    Ok(Upstream::Ollama(state.config.ollama_url.clone()))
}

/// Picks the upstream for `model`: the runtime when it lists the model, else a registered engine, else Ollama.
///
/// # Security
/// Only the configured upstreams can be returned; the model name is compared, never used to build a host.
pub async fn for_model(state: &AppState, model: &str) -> Upstream {
    for_model_checked(state, model)
        .await
        .unwrap_or_else(|_| Upstream::Ollama(state.config.ollama_url.clone()))
}

/// Merges runtime and registered engines' models into an Ollama `/api/tags` answer.
pub fn merge_catalog_with_registered(
    ollama: Option<Value>,
    runtime: &[Value],
    registered: &[Value],
) -> Value {
    let mut combined = runtime.to_vec();
    let mut taken: std::collections::HashSet<String> = runtime
        .iter()
        .filter_map(|m| m.get("name").and_then(Value::as_str))
        .map(|n| base_name(n).to_string())
        .collect();
    for m in registered {
        let name = m.get("name").and_then(Value::as_str).unwrap_or("");
        if !name.is_empty() && taken.insert(base_name(name).to_string()) {
            combined.push(m.clone());
        }
    }
    let mut models: Vec<Value> = combined;
    let mut out = match ollama {
        Some(Value::Object(o)) => o,
        _ => Map::new(),
    };
    if let Some(list) = out.get("models").and_then(Value::as_array) {
        for m in list {
            let name = m.get("name").and_then(Value::as_str).unwrap_or("");
            if taken.contains(base_name(name)) {
                continue;
            }
            let mut m = m.clone();
            if let Some(o) = m.as_object_mut() {
                o.entry("nexus_upstream").or_insert_with(|| json!("ollama"));
            }
            models.push(m);
        }
    }
    out.insert("models".into(), Value::Array(models));
    Value::Object(out)
}

/// Merges the runtime's models into an Ollama `/api/tags` answer. Runtime entries come first and win on a name
/// clash (requests for that name are routed to the runtime). `ollama` is `None` when Ollama did not answer.
pub fn merge_catalog(ollama: Option<Value>, runtime: &[Value]) -> Value {
    merge_catalog_with_registered(ollama, runtime, &[])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_keeps_only_valid_names_and_marks_the_runtime() {
        let raw = json!({"models": [
            {"name": "gemma3-4b.nexus", "size": 1},
            {"model": "qwen2.5-0.5b"},
            {"name": ""},
            {"name": "bad\nname"},
            {"name": "x".repeat(300)},
            "not an object"
        ]});
        let got = sanitize_catalog(&raw);
        let names: Vec<_> = got.iter().map(|m| m["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["gemma3-4b.nexus", "qwen2.5-0.5b"]);
        assert!(got.iter().all(|m| m["nexus_upstream"] == "runtime"));
        assert!(sanitize_catalog(&json!({"nope": 1})).is_empty());
    }

    #[test]
    fn merge_puts_runtime_first_and_drops_ollama_duplicates() {
        let rt = sanitize_catalog(&json!({"models": [{"name": "qwen"}]}));
        let ol = json!({"models": [{"name": "qwen:latest"}, {"name": "llama3.2:latest"}]});
        let merged = merge_catalog(Some(ol), &rt);
        let list = merged["models"].as_array().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0]["name"], "qwen");
        assert_eq!(list[0]["nexus_upstream"], "runtime");
        assert_eq!(list[1]["name"], "llama3.2:latest");
        assert_eq!(list[1]["nexus_upstream"], "ollama");
        // Ollama down: the runtime's models are still listed.
        assert_eq!(
            merge_catalog(None, &rt)["models"].as_array().unwrap().len(),
            1
        );
    }
}
