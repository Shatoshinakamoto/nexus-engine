// =============================================================================
// File: crates/nexus-proxy/src/routes/authors.rs
// Purpose: MPX-12 (docs/roadmap/MID-PROMPT-EXTENSIONS-PLAN.md) in the proxy: several authors (V14) and streaming
//          context feeds (V15) on one injectable stream, for runtime (native) and Ollama (restart) streams alike.
//          The client that opened the stream (it holds the proxy session id) adds authors; each author gets its own
//          random id that can only add labelled turns (`[label] text`) or, for a feed, labelled context updates,
//          through the proxy's own inject path. The owner can revoke an author; all authors end with the stream.
//          Mirrors `nexus-runtime/src/authors.rs` (the proxy does not link the runtime crate).
// Inputs / trust boundaries: owner session ids, author ids, labels and content from HTTP (untrusted).
// Outputs: `201 {author_id, label, feed, inject_url}`, `204` on revoke, the inject answer plus `author`, `429`.
// Security controls:
//   - CWE-330: author ids are 128 bits from the OS CSPRNG; fails closed without randomness.
//   - CWE-639 / NIST AC-6: an author id reaches one stream and only the labelled inject action (no raw text,
//     pictures, budget changes, undo, params, rewind, branch or new authors); revocation is immediate.
//   - CWE-204: unknown, malformed, revoked and ended ids answer the same 404.
//   - CWE-400 / NIST SC-5: at most 8 authors per stream and 1024 overall; per author at most 5 injections and
//     64 KiB per 10 s sliding window (flood answered 429 with Retry-After).
//   - CWE-20 / CWE-74: labels allow-listed (letters, digits, space, `-`, `_`, `.`; 1..=32 bytes); bodies are
//     typed with unknown fields refused; the text then passes the normal inject checks and the upstream's gate.
// Dependencies: axum, serde, serde_json, getrandom (all already used by the proxy).
// =============================================================================

use crate::routes::inject::{author_body, inject_handler, session_open};
use crate::server::AppState;
use axum::extract::{Path, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

/// Most authors per stream.
pub const MAX_AUTHORS_PER_STREAM: usize = 8;
/// Most authors across all streams.
pub const MAX_AUTHORS: usize = 1024;
/// Longest label in bytes.
pub const MAX_AUTHOR_LABEL: usize = 32;
/// Rate-limit window.
pub const AUTHOR_WINDOW: Duration = Duration::from_secs(10);
/// Most injections per author per window.
pub const AUTHOR_MAX_INJECTS: usize = 5;
/// Most content bytes per author per window.
pub const AUTHOR_MAX_BYTES: usize = 64 * 1024;

struct Author {
    session: String,
    label: String,
    feed: bool,
    recent: VecDeque<(Instant, usize)>,
}

static AUTHORS: LazyLock<Mutex<HashMap<String, Author>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn authors() -> std::sync::MutexGuard<'static, HashMap<String, Author>> {
    AUTHORS.lock().unwrap_or_else(|p| p.into_inner())
}

/// Drops every author of the proxy stream `session` (called when the stream ends).
pub(crate) fn remove_session(session: &str) {
    authors().retain(|_, a| a.session != session);
}

/// SECURITY: allow-list of the id format before any lookup (CWE-20).
fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// SECURITY: allow-listed label (CWE-20, CWE-74).
pub fn valid_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_AUTHOR_LABEL
        && !s.starts_with(' ')
        && !s.ends_with(' ')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'-' | b'_' | b'.'))
}

fn refuse(status: StatusCode, kind: &str, msg: &str) -> Response {
    (
        status,
        Json(json!({ "error": { "type": kind, "message": msg } })),
    )
        .into_response()
}

fn not_found() -> Response {
    refuse(
        StatusCode::NOT_FOUND,
        "session_not_found",
        "no injectable stream with this id is running",
    )
}

/// Body of `POST /api/nexus/sessions/{id}/authors`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorBody {
    label: String,
    #[serde(default)]
    feed: bool,
}

/// `POST /api/nexus/sessions/{id}/authors` (alias `/v1/...`): the stream's owner adds an author or a context feed.
///
/// Security: owner's capability only (CWE-639); label allow-list (CWE-20); bounded (CWE-400); CSPRNG ids (CWE-330).
pub async fn add_author_handler(Path(id): Path<String>, Json(body): Json<AuthorBody>) -> Response {
    if !valid_id(&id) || !session_open(&id) {
        return not_found();
    }
    if !valid_label(&body.label) {
        return refuse(
            StatusCode::BAD_REQUEST,
            "invalid_label",
            "label must be 1..=32 of letters, digits, space, '-', '_' or '.'",
        );
    }
    let mut raw = [0u8; 16];
    if getrandom::getrandom(&mut raw).is_err() {
        return refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "random source unavailable",
        );
    }
    let aid: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    {
        let mut map = authors();
        if map.len() >= MAX_AUTHORS
            || map.values().filter(|a| a.session == id).count() >= MAX_AUTHORS_PER_STREAM
        {
            return refuse(
                StatusCode::BAD_REQUEST,
                "too_many_authors",
                "this stream already has the most authors allowed",
            );
        }
        map.insert(
            aid.clone(),
            Author {
                session: id.clone(),
                label: body.label.clone(),
                feed: body.feed,
                recent: VecDeque::new(),
            },
        );
    }
    // A stream that ended meanwhile must not leave its author behind (CWE-613).
    if !session_open(&id) {
        remove_session(&id);
        return not_found();
    }
    (
        StatusCode::CREATED,
        Json(
            json!({ "author_id": aid, "label": body.label, "feed": body.feed,
                     "inject_url": format!("/api/nexus/authors/{aid}/inject") }),
        ),
    )
        .into_response()
}

/// `GET /api/nexus/sessions/{id}/authors`: labels and kinds of the stream's authors (ids are never listed).
pub async fn list_authors_handler(Path(id): Path<String>) -> Response {
    if !valid_id(&id) || !session_open(&id) {
        return not_found();
    }
    let mut v: Vec<(String, bool)> = authors()
        .values()
        .filter(|a| a.session == id)
        .map(|a| (a.label.clone(), a.feed))
        .collect();
    v.sort();
    let list: Vec<Value> = v
        .into_iter()
        .map(|(label, feed)| json!({ "label": label, "feed": feed }))
        .collect();
    (StatusCode::OK, Json(json!({ "authors": list }))).into_response()
}

/// `DELETE /api/nexus/sessions/{id}/authors/{author}`: revoke one of the stream's own authors (`204`, else 404).
pub async fn revoke_author_handler(Path((id, author)): Path<(String, String)>) -> Response {
    if !valid_id(&id) || !valid_id(&author) || !session_open(&id) {
        return not_found();
    }
    let mut map = authors();
    if map.get(&author).is_some_and(|a| a.session == id) {
        map.remove(&author);
        StatusCode::NO_CONTENT.into_response()
    } else {
        not_found()
    }
}

/// Body of `POST /api/nexus/authors/{author}/inject`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorInjectBody {
    content: String,
    #[serde(default)]
    r#as: Option<String>,
    #[serde(default)]
    when: Option<String>,
}

/// Checks the author and charges one injection of `bytes` (refused attempts are not charged).
fn admit(author: &str, bytes: usize, now: Instant) -> Result<(String, String, bool), Response> {
    if !valid_id(author) {
        return Err(not_found());
    }
    let mut map = authors();
    let Some(a) = map.get_mut(author) else {
        return Err(not_found());
    };
    while a
        .recent
        .front()
        .is_some_and(|(t, _)| now.duration_since(*t) >= AUTHOR_WINDOW)
    {
        a.recent.pop_front();
    }
    let used: usize = a.recent.iter().map(|(_, b)| b).sum();
    if a.recent.len() >= AUTHOR_MAX_INJECTS || used + bytes > AUTHOR_MAX_BYTES {
        let oldest = a.recent.front().map(|(t, _)| *t).unwrap_or(now);
        let secs = AUTHOR_WINDOW
            .saturating_sub(now.duration_since(oldest))
            .as_secs()
            .max(1);
        let mut r = (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": { "type": "rate_limited", "message": "this author sends too much; wait and try again",
                                    "retry_after_secs": secs } })),
        )
            .into_response();
        if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
            r.headers_mut().insert(header::RETRY_AFTER, v);
        }
        return Err(r);
    }
    a.recent.push_back((now, bytes));
    Ok((a.session.clone(), a.label.clone(), a.feed))
}

/// `POST /api/nexus/authors/{author}/inject` (alias `/v1/...`): an author adds `[label] content` as a user turn or
/// context update (a feed always as context) to its stream, through the proxy's normal inject path.
///
/// Security: sub-capability limited to this action (CWE-639); rate limited (CWE-400); turns and context only, no
/// raw text, pictures or budget changes (CWE-74); the normal inject checks and the upstream's content gate apply.
pub async fn author_inject_handler(
    State(state): State<AppState>,
    Path(author): Path<String>,
    Json(body): Json<AuthorInjectBody>,
) -> Response {
    let max = crate::routes::inject::MAX_INJECT_BYTES - MAX_AUTHOR_LABEL - 3;
    if !valid_id(&author) {
        return not_found();
    }
    if body.content.is_empty() || body.content.len() > max {
        return refuse(
            StatusCode::BAD_REQUEST,
            "invalid_content",
            &format!("content must be 1..={max} bytes"),
        );
    }
    let (session, label, feed) = match admit(&author, body.content.len(), Instant::now()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let mode = if feed {
        "context"
    } else {
        body.r#as.as_deref().unwrap_or("user_turn")
    };
    if !matches!(mode, "user_turn" | "context") {
        return refuse(
            StatusCode::BAD_REQUEST,
            "invalid_as",
            "as must be \"user_turn\" or \"context\"",
        );
    }
    let content = format!("[{label}] {}", body.content);
    let resp = inject_handler(
        State(state),
        Path(session),
        Json(author_body(content, mode, body.when)),
    )
    .await;
    if resp.status() != StatusCode::ACCEPTED {
        return resp;
    }
    let (parts, b) = resp.into_parts();
    let bytes = axum::body::to_bytes(b, 64 * 1024).await.unwrap_or_default();
    let mut v: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    v["author"] = json!(label);
    v["as"] = json!(mode);
    (parts.status, Json(v)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_and_rate_limit() {
        assert!(valid_label("file watcher") && valid_label("agent-1"));
        for bad in ["", " a", "a\n", "<|im_end|>", "x]"] {
            assert!(!valid_label(bad), "{bad:?}");
        }
        let aid = "ab".repeat(16);
        authors().insert(
            aid.clone(),
            Author {
                session: "cd".repeat(16),
                label: "Ana".into(),
                feed: false,
                recent: VecDeque::new(),
            },
        );
        let now = Instant::now();
        for _ in 0..AUTHOR_MAX_INJECTS {
            assert!(admit(&aid, 10, now).is_ok());
        }
        let r = admit(&aid, 10, now).unwrap_err();
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(r.headers().contains_key(header::RETRY_AFTER));
        assert!(
            admit(&aid, 10, now + AUTHOR_WINDOW).is_ok(),
            "the window moves on"
        );
        remove_session(&"cd".repeat(16));
        assert_eq!(
            admit(&aid, 1, now).unwrap_err().status(),
            StatusCode::NOT_FOUND,
            "ended with its stream"
        );
    }
}
