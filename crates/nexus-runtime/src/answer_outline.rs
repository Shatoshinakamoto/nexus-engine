// =============================================================================
// File: crates/nexus-runtime/src/answer_outline.rs
// Purpose: Hierarchical answers on the chat path (fourth mode CAP-433, Domain XI). A chat
//          request with the header `x-nexus-outline: 1` gets the first paragraph of the answer and
//          a handle for every further section; `GET /v1/nexus/answer/proof/:handle` returns one
//          section without asking the model again. Without the header, nothing changes.
// Inputs/outputs: model output (untrusted text), handles from clients (untrusted).
// Security controls: handles are checked and re-hashed by `hier_stream` (CWE-20, CWE-345, NIST
//          SI-7); sections live in memory only and are dropped at 32 MiB (CWE-400); refused in
//          zero-retention mode, which keeps no answer (CWE-359).
// Dependencies: crate::hier_stream, nexus-store (in-memory database), axum.
// =============================================================================

use std::sync::{Mutex, OnceLock};

use axum::extract::Path;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use nexus_store::NexusStore;
use serde_json::{json, Value};

use crate::hier_stream::{expand, publish, Frame};

/// The request header that asks for an outlined answer.
pub const OUTLINE_HEADER: &str = "x-nexus-outline";
/// Total section text kept before the archive is emptied.
const MAX_KEPT_BYTES: usize = 32 * 1024 * 1024;
/// Largest answer body this module reads back from the chat handler.
const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;

static ARCHIVE: OnceLock<Mutex<(Option<NexusStore>, usize)>> = OnceLock::new();

fn archive() -> &'static Mutex<(Option<NexusStore>, usize)> {
    ARCHIVE.get_or_init(|| Mutex::new((None, 0)))
}

fn refuse(status: StatusCode, message: &str) -> Response {
    (
        status,
        Json(json!({"error": {"message": message, "type": "invalid_request_error"}})),
    )
        .into_response()
}

/// Whether the request asks for an outline; `Err` when it cannot have one.
///
/// # Errors
/// A streamed request, and zero-retention mode (400).
#[allow(clippy::result_large_err)]
pub fn wanted(headers: &HeaderMap, stream: bool) -> Result<bool, Response> {
    if headers.get(OUTLINE_HEADER).and_then(|v| v.to_str().ok()) != Some("1") {
        return Ok(false);
    }
    if stream {
        return Err(refuse(
            StatusCode::BAD_REQUEST,
            "x-nexus-outline needs \"stream\": false",
        ));
    }
    if crate::fourth_mode_assurance::ephemeral_mode_enabled() {
        return Err(refuse(
            StatusCode::BAD_REQUEST,
            "x-nexus-outline keeps the answer's sections, which zero-retention mode does not do",
        ));
    }
    Ok(true)
}

/// Splits at blank lines, never inside a ``` fence.
fn blocks(text: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut fenced = false;
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
        }
        let last = out.last_mut().expect("never empty");
        if line.trim().is_empty() && !fenced {
            if !last.is_empty() {
                out.push(String::new());
            }
            continue;
        }
        if !last.is_empty() {
            last.push('\n');
        }
        last.push_str(line);
    }
    out.retain(|b| !b.is_empty());
    out
}

/// Outlines the answer in a chat response body (either dialect): the content becomes the first
/// block and `nexus_proofs` lists the handles of the rest. An answer of one block, or one whose
/// first block is over 2,000 bytes, keeps its text and gets an empty list.
pub fn outline_body(body: &mut Value) {
    let pointer = if body.pointer("/choices/0/message/content").is_some() {
        "/choices/0/message/content"
    } else {
        "/message/content"
    };
    let Some(text) = body.pointer(pointer).and_then(Value::as_str) else {
        return;
    };
    let mut parts = blocks(text).into_iter();
    let first = parts.next().unwrap_or_default();
    let mut rest: Vec<String> = parts.collect();
    if rest.len() > 64 {
        let tail = rest.split_off(63).join("\n\n");
        rest.push(tail);
    }
    let sections: Vec<(String, String)> = rest
        .into_iter()
        .map(|b| (b.lines().next().unwrap_or("").to_string(), b))
        .collect();
    let mut proofs = json!([]);
    if !sections.is_empty() {
        let size: usize = sections.iter().map(|s| s.1.len()).sum();
        let mut kept = archive().lock().unwrap_or_else(|e| e.into_inner());
        if kept.0.is_none() || kept.1 + size > MAX_KEPT_BYTES {
            *kept = (NexusStore::open_in_memory().ok(), 0);
        }
        let published = kept
            .0
            .as_ref()
            .and_then(|store| publish(store, &first, &sections, 0).ok());
        // An answer that cannot be outlined is returned whole.
        if let Some(Frame::Executive { text, proofs: p }) = published {
            kept.1 += size;
            proofs = json!(p);
            if let Some(content) = body.pointer_mut(pointer) {
                *content = json!(text);
            }
        }
    }
    body["nexus_proofs"] = proofs;
}

/// Applies [`outline_body`] to a successful JSON response.
pub async fn outline_response(response: Response) -> Response {
    if !response.status().is_success() {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, MAX_BODY_BYTES).await else {
        return refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "answer too large to outline",
        );
    };
    let Ok(mut value) = serde_json::from_slice::<Value>(&bytes) else {
        return Response::from_parts(parts, bytes.into());
    };
    outline_body(&mut value);
    parts.headers.remove(axum::http::header::CONTENT_LENGTH);
    Response::from_parts(parts, value.to_string().into())
}

/// `GET /v1/nexus/answer/proof/:handle`: one archived section.
pub async fn handle_proof(Path(handle): Path<String>) -> Response {
    let kept = archive().lock().unwrap_or_else(|e| e.into_inner());
    match kept.0.as_ref().map(|store| expand(store, &handle, 0)) {
        Some(Ok(frame)) => Json(frame).into_response(),
        // SECURITY: one message for a bad and an unknown handle (CWE-209).
        _ => refuse(StatusCode::NOT_FOUND, "no such section"),
    }
}
