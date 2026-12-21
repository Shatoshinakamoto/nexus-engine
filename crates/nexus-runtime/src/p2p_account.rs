// =============================================================================
// Security references in this file: NIST AC-3, CWE-522, CWE-532, CWE-200, CWE-20, CWE-918, CWE-601, CWE-330 (cited in the comments below).
//
// File: crates/nexus-runtime/src/p2p_account.rs
// Purpose: Owner-local "Sign in with a P2P-AI account" for the NEXUS Desktop "P2P-AI Network" Account page (roadmap E6).
//          It serves the same flow as P2P-AI's desktop app (P2P-AI-Desktop `account_cmds.rs`, ADR-030 phase A3) with the
//          same code (`nexus_p2p_core::account`, the recorded copy): authorization code + PKCE S256 in the person's
//          browser, a loopback listener for the redirect, profile, signed-in sessions (with End) and sign-out.
// Routes (behind --enable-p2p-control, management-guarded by the `/v1/nexus/p2p/control` prefix):
//   GET  /v1/nexus/p2p/control/account                 {signed_in, home, host, profile?, must_change, waiting,
//                                                       sign_in_url?, notice, suggested_home}
//   POST /v1/nexus/p2p/control/account/begin           {home}  -> {url, host, wait_seconds}; the person opens `url`
//   POST /v1/nexus/p2p/control/account/cancel          {}
//   POST /v1/nexus/p2p/control/account/sign-out        {}
//   GET  /v1/nexus/p2p/control/account/sessions        the account's signed-in app installs
//   POST /v1/nexus/p2p/control/account/sessions/end    {id}
// Not served (left in P2P-AI's own app, listed on the Account page): change password, "use for my gateway" and the
//   gateway check, the operator and contributor sign-ins.
// Inputs:  JSON bodies from local callers (untrusted shape); the home URL the person typed; the browser's request to the
//          loopback listener (checked inside the core: exact path, matching state, bounded code); the home's answers
//          (parsed into fixed types by the core, 64 KiB cap).
// Outputs: JSON. NEVER a token: the refresh token and access tokens stay inside the core's `Signed` value in this
//          process; answers carry the profile (id, e-mail, name, flags), session rows and fixed texts only.
// Security controls:
//   - Deny by default (NIST AC-3, CM-7): off unless --enable-p2p-control, never on the volunteer profile.
//   - Tokens (CWE-522, CWE-532, CWE-200): the refresh token lives only in process memory (`MemStore`), is never written
//     to a file, logged, returned or put in an error; `Signed` redacts it in `Debug`. A restart signs the person out.
//     TODO(security): keep it in the OS keychain as the P2P-AI app does once the runtime has a keychain adapter.
//   - Home URL allow-list (CWE-20, CWE-918, CWE-601): `account::home_url` (https, or http only for 127.0.0.1/[::1] with a
//     port, no user info, query or fragment); the core's HTTPS client uses no proxy, no redirects, 15 s, 64 KiB answers.
//   - PKCE S256 and a 256-bit state from the OS CSPRNG, state compared in constant time, one loopback listener on
//     127.0.0.1 that gives up after 5 minutes or on cancel (RFC 7636, RFC 8252; CWE-330, CWE-352, CWE-400).
//   - One sign-in at a time; a new `begin` cancels the old one, and a stale thread cannot store a sign-in after a
//     cancel or a newer begin (generation counter, CWE-362). Signed-in accounts are held under one lock, so two refreshes
//     never race (the core's rule).
//   - Session ids go into a path only after the core's allow-list (`[A-Za-z0-9_-]{1,80}`, CWE-22); bodies are capped at
//     64 KiB with unknown fields refused (CWE-915).
//   - Errors are the core's fixed texts (CWE-209); an ended sign-in is forgotten at once (CWE-613).
//   - Network and the 5-minute wait run on blocking threads, never on the async workers.
// Dependencies: nexus-p2p-core (`account`), axum, serde_json, tokio (all already in use).
// =============================================================================

//! Owner-local sign-in with a P2P-AI account.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use axum::body::Bytes;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use nexus_p2p_core::account::{self, AccountError, Signed, TokenStore};
use nexus_p2p_core::observe::clean;
use serde::Deserialize;
use serde_json::{json, Value};

/// The refresh token's only home: process memory. Never serialised into an answer, a log or a file.
#[derive(Default)]
struct MemStore(Mutex<Option<String>>);

impl TokenStore for MemStore {
    fn load(&self) -> Result<Option<String>, AccountError> {
        Ok(self.0.lock().unwrap_or_else(|e| e.into_inner()).clone())
    }
    fn save(&self, value: &str) -> Result<(), AccountError> {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(value.to_string());
        Ok(())
    }
    fn delete(&self) -> Result<(), AccountError> {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = None;
        Ok(())
    }
}

/// A browser sign-in in progress.
struct Wait {
    cancel: Arc<AtomicBool>,
    url: String,
}

#[derive(Default)]
struct Slot {
    signed: Option<Signed>,
    wait: Option<Wait>,
    /// Bumped by every begin and cancel; a finishing thread stores its result only if it still holds the current number.
    generation: u64,
    /// One fixed sentence about how the last sign-in attempt or session ended; shown once.
    notice: String,
}

fn slot() -> MutexGuard<'static, Slot> {
    static SLOT: OnceLock<Mutex<Slot>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(Slot::default()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

fn store() -> &'static MemStore {
    static STORE: OnceLock<MemStore> = OnceLock::new();
    STORE.get_or_init(MemStore::default)
}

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

/// Maps a core error to a status and a fixed code; the text is the core's own fixed sentence (CWE-209).
fn account_error(e: &AccountError) -> Response {
    let (status, code) = match e {
        AccountError::Input(_) => (StatusCode::BAD_REQUEST, "invalid"),
        AccountError::Unreachable => (StatusCode::BAD_GATEWAY, "home_unreachable"),
        AccountError::Busy => (StatusCode::TOO_MANY_REQUESTS, "home_busy"),
        AccountError::Ended => (StatusCode::UNAUTHORIZED, "account_ended"),
        AccountError::MustChange => (StatusCode::FORBIDDEN, "password_change_required"),
        AccountError::Refused(_) => (StatusCode::CONFLICT, "home_refused"),
        AccountError::Answer => (StatusCode::BAD_GATEWAY, "home_answer"),
        AccountError::Keychain => (StatusCode::INTERNAL_SERVER_ERROR, "token_store"),
        AccountError::Cancelled => (StatusCode::CONFLICT, "cancelled"),
        AccountError::TimedOut => (StatusCode::REQUEST_TIMEOUT, "timed_out"),
        AccountError::NotSignedIn => (StatusCode::UNAUTHORIZED, "not_signed_in"),
    };
    refuse(status, code, &e.to_string())
}

fn parse_body<T: for<'de> Deserialize<'de>>(body: &Bytes) -> Result<T, Box<Response>> {
    if body.len() > crate::p2p_control::MAX_BODY_BYTES {
        return Err(Box::new(refuse(
            StatusCode::PAYLOAD_TOO_LARGE,
            "body_too_large",
            "the request body is over 64 KiB",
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

/// An empty JSON object: the only accepted body of cancel and sign-out.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

/// Body of `POST .../account/begin`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BeginBody {
    /// The account service address the person typed (`https://host[:port][/path]`).
    home: String,
}

/// Body of `POST .../account/sessions/end`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EndBody {
    /// A session id from the sessions list (checked again by the core).
    id: String,
}

async fn blocking<F>(f: F) -> Response
where
    F: FnOnce() -> Response + Send + 'static,
{
    tokio::task::spawn_blocking(f).await.unwrap_or_else(|_| {
        refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "the account call stopped unexpectedly",
        )
    })
}

/// The home in the gateway setup's `.env` (`P2P_ACCOUNTS_HOMES`), to prefill the sign-in box. Regular, small file only.
fn suggested_home() -> String {
    let Some(dir) = crate::p2p_gateway_admin::setup_dir() else {
        return String::new();
    };
    let p = dir.join(".env");
    // SECURITY: a regular file under 256 KiB, never a link (CWE-59, CWE-400); only the home URL is taken from it.
    match std::fs::symlink_metadata(&p) {
        Ok(m) if m.file_type().is_file() && m.len() < 256 * 1024 => std::fs::read_to_string(&p)
            .ok()
            .and_then(|e| account::home_from_env(&e))
            .unwrap_or_default(),
        _ => String::new(),
    }
}

fn profile_json(p: &account::Profile) -> Value {
    json!({
        "id": clean(&p.id, 80),
        "email": clean(&p.email, 200),
        "name": clean(&p.name, 120),
        "totp": p.totp,
        "must_change": p.must_change,
        "passkeys": p.passkeys,
    })
}

/// Forgets the sign-in after the home ended it (CWE-613).
fn forget(s: &mut Slot, notice: &str) {
    s.signed = None;
    let _ = store().delete();
    s.notice = notice.to_string();
}

/// `GET /v1/nexus/p2p/control/account`.
pub async fn handle_status() -> Response {
    if let Some(r) = off() {
        return r;
    }
    blocking(|| {
        let suggested = suggested_home();
        let mut s = slot();
        let waiting_url = s.wait.as_ref().map(|w| w.url.clone());
        let mut warning = String::new();
        let mut profile = None;
        let mut ended = None;
        if let Some(signed) = s.signed.as_mut() {
            match signed.profile(store()) {
                Ok(p) => profile = Some(profile_json(&p)),
                // The home is busy or away: stay signed in and say so.
                Err(
                    e @ (AccountError::Busy | AccountError::Unreachable | AccountError::Answer),
                ) => warning = e.to_string(),
                Err(AccountError::MustChange) => {}
                Err(e) => ended = Some(e),
            }
        }
        if let Some(e) = ended {
            let text = e.to_string();
            forget(&mut s, &text);
        }
        let notice = std::mem::take(&mut s.notice);
        let (home, must_change) = match s.signed.as_ref() {
            Some(sg) => (sg.home().to_string(), sg.must_change()),
            None => (String::new(), false),
        };
        Json(json!({
            "signed_in": s.signed.is_some(),
            "home": home,
            "host": account::home_host(&home),
            "profile": profile,
            "must_change": must_change,
            "waiting": waiting_url.is_some(),
            "sign_in_url": waiting_url,
            "notice": if warning.is_empty() { notice } else { warning },
            "suggested_home": suggested,
        }))
        .into_response()
    })
    .await
}

/// `POST /v1/nexus/p2p/control/account/begin`: opens the one-shot loopback listener and returns the sign-in page's URL.
///
/// # Security
/// The URL is built by the core from the checked home; the person opens it in their own browser. The listener ends on
/// the first matching answer, on cancel, or after five minutes.
pub async fn handle_begin(body: Bytes) -> Response {
    if let Some(r) = off() {
        return r;
    }
    let b: BeginBody = match parse_body(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    blocking(move || {
        let mut s = slot();
        if s.signed.is_some() {
            return refuse(
                StatusCode::CONFLICT,
                "already_signed_in",
                "sign out first, then sign in with another account",
            );
        }
        // SECURITY: the home is checked by the core (allow-list) before any listener or request exists (CWE-20, CWE-918).
        let pending = match account::start(&b.home) {
            Ok(p) => p,
            Err(e) => return account_error(&e),
        };
        // A newer begin ends the older attempt.
        if let Some(old) = s.wait.take() {
            old.cancel.store(true, Ordering::SeqCst);
        }
        s.generation += 1;
        let generation = s.generation;
        let cancel = Arc::new(AtomicBool::new(false));
        let url = pending.url.clone();
        let host = account::home_host(&account::home_url(&b.home).unwrap_or_default());
        s.wait = Some(Wait {
            cancel: cancel.clone(),
            url: url.clone(),
        });
        s.notice.clear();
        let flag = cancel.clone();
        let spawned = std::thread::Builder::new()
            .name("p2p-account-signin".into())
            .spawn(move || {
                // The wait runs outside the lock: status and cancel stay answerable for the whole five minutes.
                let result = pending.finish(&flag, account::SIGN_IN_WAIT);
                let mut s = slot();
                if s.generation != generation {
                    // Cancelled or replaced meanwhile: store nothing (CWE-362).
                    return;
                }
                s.wait = None;
                match result {
                    Ok(signed) => {
                        if signed.persist(store()).is_ok() {
                            s.signed = Some(signed);
                        } else {
                            s.notice = AccountError::Keychain.to_string();
                        }
                    }
                    Err(e) => s.notice = e.to_string(),
                }
            });
        if spawned.is_err() {
            s.wait = None;
            return refuse(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "the sign-in could not be started",
            );
        }
        Json(json!({ "url": url, "host": host, "wait_seconds": account::SIGN_IN_WAIT.as_secs() }))
            .into_response()
    })
    .await
}

/// `POST /v1/nexus/p2p/control/account/cancel`.
pub async fn handle_cancel(body: Bytes) -> Response {
    if let Some(r) = off() {
        return r;
    }
    if let Err(r) = parse_body::<Empty>(&body) {
        return *r;
    }
    blocking(|| {
        let mut s = slot();
        if let Some(w) = s.wait.take() {
            w.cancel.store(true, Ordering::SeqCst);
        }
        s.generation += 1;
        Json(json!({ "ok": true })).into_response()
    })
    .await
}

/// `POST /v1/nexus/p2p/control/account/sign-out`: revokes at the home (best effort) and forgets the sign-in here.
pub async fn handle_sign_out(body: Bytes) -> Response {
    if let Some(r) = off() {
        return r;
    }
    if let Err(r) = parse_body::<Empty>(&body) {
        return *r;
    }
    blocking(|| {
        let mut s = slot();
        s.notice.clear();
        match s.signed.take() {
            Some(signed) => match signed.sign_out(store()) {
                Ok(()) => Json(json!({ "ok": true })).into_response(),
                Err(e) => account_error(&e),
            },
            None => account_error(&AccountError::NotSignedIn),
        }
    })
    .await
}

/// `GET /v1/nexus/p2p/control/account/sessions`.
pub async fn handle_sessions() -> Response {
    if let Some(r) = off() {
        return r;
    }
    blocking(|| {
        let mut s = slot();
        let Some(signed) = s.signed.as_mut() else { return account_error(&AccountError::NotSignedIn) };
        match signed.sessions(store()) {
            Ok(rows) => {
                // SECURITY: bounded, cleaned rows (CWE-400, CWE-79 at the page): other devices wrote these names.
                let rows: Vec<Value> = rows
                    .iter()
                    .take(100)
                    .map(|r| json!({ "id": clean(&r.id, 80), "client": clean(&r.client, 64), "device": clean(&r.device, 80), "created": r.created, "last_used": r.last_used, "current": r.current }))
                    .collect();
                Json(json!({ "sessions": rows })).into_response()
            }
            Err(e) => {
                let resp = account_error(&e);
                if e == AccountError::Ended {
                    forget(&mut s, &e.to_string());
                }
                resp
            }
        }
    })
    .await
}

/// `POST /v1/nexus/p2p/control/account/sessions/end`.
pub async fn handle_end_session(body: Bytes) -> Response {
    if let Some(r) = off() {
        return r;
    }
    let b: EndBody = match parse_body(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    blocking(move || {
        let mut s = slot();
        let Some(signed) = s.signed.as_mut() else {
            return account_error(&AccountError::NotSignedIn);
        };
        // SECURITY: the id is checked by the core (`[A-Za-z0-9_-]{1,80}`) before it joins a request path (CWE-22).
        match signed.end_session(store(), &b.id) {
            Ok(()) => Json(json!({ "ok": true })).into_response(),
            Err(e) => {
                let resp = account_error(&e);
                if e == AccountError::Ended {
                    forget(&mut s, &e.to_string());
                }
                resp
            }
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bodies_refuse_unknown_fields() {
        assert!(
            serde_json::from_str::<BeginBody>(r#"{"home":"https://a.example","token":"x"}"#)
                .is_err()
        );
        assert!(serde_json::from_str::<EndBody>(r#"{"id":"a","x":1}"#).is_err());
        assert!(serde_json::from_str::<Empty>(r#"{"force":true}"#).is_err());
        assert!(serde_json::from_str::<Empty>("{}").is_ok());
    }

    #[test]
    fn memory_store_round_trips_and_forgets() {
        let m = MemStore::default();
        assert_eq!(m.load().unwrap(), None);
        m.save("v").unwrap();
        assert_eq!(m.load().unwrap().as_deref(), Some("v"));
        m.delete().unwrap();
        assert_eq!(m.load().unwrap(), None);
    }
}
