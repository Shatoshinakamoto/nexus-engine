//! File: crates/nexus-runtime/src/share_report.rs
//!
//! Security summary: CWE-20, CWE-117, CWE-200, CWE-209, CWE-359, CWE-522, CWE-862, CWE-918, NIST AC-3, AU-2, SC-7
//! (details below).
//!
//! Purpose: "Report a listing" (community sharing hub plan row CSH-55): sends a person's report about a community item
//! to the authority of their hub, whose moderators can withdraw the item for everyone (CSH-19).
//!
//! Route (management token; refuses cross-origin calls):
//! - `POST /v1/nexus/swarm/share/report` `{"cid", "reason", "note"}` answers `{"ok", "cid", "counted", "status"}`.
//!   `counted` is false when this computer reported the item before; `status` is `open`, `revoked` or `dismissed`.
//!
//! Inputs/outputs and trust boundaries: the request (from the owner's app with the management token); the authority's
//! answer (UNTRUSTED). One HTTPS request leaves this computer. Nothing is stored here.
//!
//! Security controls:
//! - Consent (CWE-862, NIST AC-3): nothing is reported by itself. The desktop shell shows the whole report and asks.
//! - Privacy (CWE-359, CWE-200): the request holds the item, the reason and the note: no key, no name, no hub access key
//!   (CWE-522). The authority sees the network address, like every server does; the app says so before the click.
//! - Input (CWE-20, CWE-117): the reason is one of a fixed list, the note is short text without control characters, and
//!   the item must be one this computer has a valid signed listing of.
//! - Destination (CWE-918, NIST SC-7): only the authority address the person saved, through the gate of every hub request
//!   (Offline Mode refuses); redirects are not followed.
//! - Answers (CWE-209): only fixed code words are passed on. Audit (NIST AU-2): a fixed text without the item.
//!
//! Dependencies: crate modules, nexus-share (hub), axum, serde_json, tokio. No new package.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use nexus_share::hub::{self, HubSettings};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::server::RuntimeAppState;
use crate::share_hub::{call, gate, record};
use crate::share_installed::{item_cid, signed_manifest};

/// Limit for the whole exchange.
const CALL: Duration = Duration::from_secs(20);
/// Largest answer read; the real one has about 40 bytes.
const MAX_ANSWER: usize = 4096;

/// Body of `POST /v1/nexus/swarm/share/report`.
#[derive(Debug, Clone, Deserialize)]
// SECURITY: an unknown field is refused, so nothing is sent that the person did not see (CWE-915).
#[serde(deny_unknown_fields)]
pub struct ReportRequest {
    /// The item's address.
    pub cid: String,
    /// One of [`hub::REPORT_REASONS`].
    pub reason: String,
    /// Optional explanation, at most [`hub::MAX_REPORT_NOTE`] characters.
    #[serde(default)]
    pub note: String,
}

/// Sends the report to the authority of `s`. Public for the lab test.
///
/// # Errors
/// `bad_cid`, `not_listed`, [`hub::report_body`] codes, `no_authority`, `hub_unreachable`, `hub_timeout`,
/// `hub_refused:<status>`, `bad_report_answer`.
pub async fn send(swarm_dir: &Path, s: &HubSettings, r: &ReportRequest) -> Result<Value, String> {
    let cid = item_cid(&r.cid).ok_or("bad_cid")?;
    let body = hub::report_body(&cid, &r.reason, &r.note)?;
    if !s.has_authority() {
        return Err("no_authority".into());
    }
    let (dir, c) = (swarm_dir.to_path_buf(), cid.clone());
    // SECURITY: moderators get reports about real signed listings only, not about any text that looks like one (CWE-20).
    let known = tokio::task::spawn_blocking(move || signed_manifest(&dir, &c).map(|m| m.is_some()))
        .await
        .map_err(|_| "join_failed")??;
    if !known {
        return Err("not_listed".into());
    }
    // SECURITY: the hub's access key is not sent to the authority (CWE-522).
    let req = crate::share_ipfs::client()?
        .post(s.report_url())
        .header("content-type", "application/json")
        .body(body);
    let answer = call(req, MAX_ANSWER, CALL).await?;
    let (counted, status) = hub::parse_report_answer(&answer)?;
    record("share-report-sent");
    Ok(json!({"ok": true, "cid": cid, "counted": counted, "status": status}))
}

/// The refusal for a code of [`send`].
fn refuse(e: &str) -> Response {
    // SECURITY: a code that is not known here can be an internal text, so it stays here (CWE-209).
    let (status, code) = match e {
        "bad_cid" | "bad_reason" | "bad_note" => (StatusCode::UNPROCESSABLE_ENTITY, e),
        "not_listed" => (StatusCode::NOT_FOUND, e),
        "no_authority" => (StatusCode::CONFLICT, e),
        "bad_report_answer" | "answer_too_large" => (StatusCode::BAD_GATEWAY, "bad_report_answer"),
        _ if e.starts_with("hub_") => (StatusCode::BAD_GATEWAY, e),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "report_unavailable"),
    };
    (status, Json(json!({"ok": false, "error": code}))).into_response()
}

/// `POST /v1/nexus/swarm/share/report` (management token): one report to the authority of the person's hub.
pub async fn handle_report(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<ReportRequest>,
) -> Response {
    let (sd, s, _key) = match gate(&state).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    match send(&sd, &s, &req).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => refuse(&e),
    }
}
