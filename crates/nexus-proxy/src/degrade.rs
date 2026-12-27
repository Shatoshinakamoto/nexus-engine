// =============================================================================
// File: crates/nexus-proxy/src/degrade.rs
// Purpose: Graceful degradation on the chat path (fourth mode CAP-440). With
//          `NEXUS_DEGRADE_MODELS=mid,small` (up to three names, largest first) a chat whose model
//          fails upstream is retried with those models in turn; if none answers, a non-streamed
//          request gets the matching entries of the proxy's memory store instead of an error.
//          Unset (the default), nothing changes.
// Inputs/outputs: chat request bodies (untrusted), the upstream model list, /proc/meminfo.
// Security controls: a fallback model that does not fit the free RAM is not started (CWE-400,
//          NIST SP 800-53 SC-5); a fallback goes through the same route, so it passes the same
//          checks as any request; the answer says which model gave it (`x-nexus-degraded`), and
//          the log line holds model names only (CWE-117, CWE-532).
// Dependencies: nexus_store::degradation, axum.
// =============================================================================

use axum::body::{to_bytes, Body};
use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use nexus_store::degradation::{Ladder, Mode, ModeExecutor};
use serde_json::{json, Value};

use crate::AppState;

/// The switch: fallback model names, largest first. Off when unset.
pub const DEGRADE_VAR: &str = "NEXUS_DEGRADE_MODELS";
/// Response header naming what answered instead of the requested model.
pub const DEGRADED_HEADER: &str = "x-nexus-degraded";
/// Largest chat body kept for a retry; a larger one is passed through once.
const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;
const RUNGS: [Mode; 3] = [Mode::Mode3, Mode::Mode2, Mode::Mode1];

fn fallbacks() -> Vec<String> {
    std::env::var(DEGRADE_VAR)
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|m| !m.is_empty() && m.len() <= 200 && !m.chars().any(char::is_control))
        .take(RUNGS.len())
        .map(String::from)
        .collect()
}

/// Free RAM in MB; where the system does not say, nothing is skipped.
fn free_mb() -> u64 {
    std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|t| {
            t.lines()
                .find_map(|l| l.strip_prefix("MemAvailable:"))
                .and_then(|v| v.split_whitespace().next()?.parse::<u64>().ok())
        })
        .map_or(u64::MAX, |kb| kb / 1024)
}

/// Size in MB of each model the default upstream lists (0 when unknown).
async fn model_sizes(state: &AppState, models: &[String]) -> Vec<u64> {
    let url = format!("{}/api/tags", state.config.ollama_url.trim_end_matches('/'));
    let listed = match state.http_client.get(&url).send().await {
        Ok(r) => r.json::<Value>().await.unwrap_or(Value::Null),
        Err(_) => Value::Null,
    };
    models
        .iter()
        .map(|name| {
            listed["models"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|m| m["name"].as_str().map(|n| n.trim_end_matches(":latest")) == Some(name))
                .and_then(|m| m["size"].as_u64())
                .unwrap_or(0)
                / (1024 * 1024)
        })
        .collect()
}

/// The last user message of a chat body, at most 4 KiB.
fn last_question(body: &Value) -> String {
    body["messages"]
        .as_array()
        .into_iter()
        .flatten()
        .rev()
        .find(|m| m["role"] == "user")
        .and_then(|m| m["content"].as_str())
        .unwrap_or("")
        .chars()
        .take(4000)
        .collect()
}

struct NoModel;

impl ModeExecutor for NoModel {
    fn serve(&mut self, _: Mode, _: &str) -> Result<String, String> {
        Err("no model".into())
    }
}

/// The read-only evidence answer in the route's own dialect.
fn evidence(state: &AppState, path: &str, question: &str) -> Option<Response> {
    let ladder = Ladder {
        offered: Vec::new(),
        ..Ladder::default()
    };
    let served = ladder.serve(question, 0, &mut NoModel, &state.store).ok()?;
    let message = json!({"role": "assistant", "content": served.answer});
    let body = if path.starts_with("/v1/") {
        json!({"object": "chat.completion", "model": "nexus-evidence",
               "choices": [{"index": 0, "message": message, "finish_reason": "stop"}]})
    } else {
        json!({"model": "nexus-evidence", "message": message, "done": true})
    };
    Some(Json(body).into_response())
}

fn mark(mut response: Response, served_by: &str) -> Response {
    if let Ok(v) = HeaderValue::from_str(served_by) {
        response.headers_mut().insert(DEGRADED_HEADER, v);
    }
    response
}

/// The layer in front of the chat routes.
pub async fn layer(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let models = fallbacks();
    let path = request.uri().path().to_string();
    if models.is_empty()
        || !matches!(path.as_str(), "/api/chat" | "/v1/chat/completions")
        || request.method() != axum::http::Method::POST
    {
        return next.run(request).await;
    }
    let (mut parts, body) = request.into_parts();
    let Ok(bytes) = to_bytes(body, MAX_BODY_BYTES).await else {
        return (StatusCode::PAYLOAD_TOO_LARGE, "request too large").into_response();
    };
    parts.headers.remove(header::CONTENT_LENGTH);
    let mut head = Request::new(Body::empty());
    *head.method_mut() = parts.method.clone();
    *head.uri_mut() = parts.uri.clone();
    *head.headers_mut() = parts.headers.clone();
    *head.extensions_mut() = parts.extensions.clone();
    let first = next
        .clone()
        .run(Request::from_parts(parts, Body::from(bytes.clone())))
        .await;
    // Only an upstream failure degrades; a refusal of the request stays a refusal.
    if first.status() != StatusCode::BAD_GATEWAY {
        return first;
    }
    let Ok(parsed) = serde_json::from_slice::<Value>(&bytes) else {
        return first;
    };
    let sizes = model_sizes(&state, &models).await;
    let ladder = Ladder {
        offered: RUNGS[..models.len()].to_vec(),
        need_mb: RUNGS.iter().copied().zip(sizes).collect(),
        ..Ladder::default()
    };
    for rung in ladder.feasible(free_mb()) {
        let Some(model) = RUNGS
            .iter()
            .position(|r| *r == rung)
            .and_then(|i| models.get(i))
        else {
            continue;
        };
        if parsed["model"].as_str() == Some(model) {
            continue;
        }
        let mut retry = parsed.clone();
        retry["model"] = json!(model);
        let mut again = Request::new(Body::from(retry.to_string()));
        *again.method_mut() = head.method().clone();
        *again.uri_mut() = head.uri().clone();
        *again.headers_mut() = head.headers().clone();
        *again.extensions_mut() = head.extensions().clone();
        let response = next.clone().run(again).await;
        if response.status().is_success() {
            eprintln!("[nexus-proxy] degraded: answered with {model:?}");
            return mark(response, model);
        }
    }
    // Readonly evidence search, for a request that can take a plain JSON answer.
    let streamed = parsed["stream"]
        .as_bool()
        .unwrap_or(!path.starts_with("/v1/"));
    if !streamed {
        if let Some(response) = evidence(&state, &path, &last_question(&parsed)) {
            eprintln!("[nexus-proxy] degraded: answered from the evidence store");
            return mark(response, "evidence");
        }
    }
    first
}
