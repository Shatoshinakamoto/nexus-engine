//! File: crates/nexus-p2p-profile/src/lib.rs
//!
//! Purpose: the P2P-AI profile shared by nexus-proxy and nexus-runtime (desktop plan section 8, backend idea 13;
//! P2P-AI ADR-033 and its integration design, section 4, items C1 to C8). With `--profile p2p-ai` (or
//! `NEXUS_PROFILE=p2p-ai`) a service can be a P2P-AI node's model backend: remote callers reach it through the
//! node, so it must not share one caller's data with another, must not run tools itself, and must authenticate
//! every call. Off by default; with the profile off [`profile_middleware`] passes every request through unchanged.
//!
//! Inputs/outputs: every HTTP request of a service passes through [`profile_middleware`]; [`profile_handler`]
//! answers `GET /nexus/p2p/profile`. Trust boundary: the caller is a P2P-AI node (or anything that can reach the
//! port, which in this profile may be a compose network rather than loopback).
//!
//! Security controls:
//! - C5, CWE-306 / NIST IA-2: a bearer token read from a file (never from the command line, so it is not in the
//!   process list; CWE-214) is required on every route except `/health`, compared in constant time over SHA-256
//!   digests (CWE-208). A non-loopback bind is refused unless the profile and its token are on ([`check_bind`],
//!   NIST SC-7).
//! - C1 and C3, deny by default (NIST AC-3, CWE-639): only the routes each service lists are served; everything
//!   else answers 404. Every request to a session route gets a fresh random session id made here (128 bits from
//!   the OS, CWE-330), so callers can never pick or guess another caller's session.
//! - C8, CWE-400 / CWE-770: request body cap, `max_tokens`/`max_completion_tokens`/`num_predict` cap and a
//!   concurrent-request cap (503).
//! - CWE-209: refusals are fixed texts; the token never appears in an error.
//!
//! [`local_gate`] (2026-12-26) is not part of the profile: it is the check on `Host` and `Origin` that the local
//! services share when the profile is off.
//!
//! Dependencies: axum, serde_json, sha2 and hex, all already pinned in the workspace; no new crate.

use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

use axum::body::{to_bytes, Body};
use axum::extract::Request;
use axum::http::{header, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub mod flow_core;
pub mod licence_pool;
pub mod local_gate;
pub mod node_core;
pub mod tools;
pub use flow_core::*;
pub use licence_pool::*;
pub use node_core::*;
pub use tools::*;

/// Version of this profile's contract; a node refuses a major it does not know (C6).
pub const PROFILE_VERSION: u32 = 1;
/// Name of the profile on the command line and in `NEXUS_PROFILE`.
pub const PROFILE_NAME: &str = "p2p-ai";
/// Shortest accepted token, in bytes.
pub const MIN_TOKEN_BYTES: usize = 32;
/// Largest token file read, in bytes.
pub const MAX_TOKEN_FILE_BYTES: u64 = 4096;

/// Settings of the profile, fixed at start. `Debug` leaves the token out (CWE-532).
#[derive(Clone)]
pub struct P2pProfile {
    /// Service name shown in the handshake (`nexus-proxy`, `nexus-runtime`).
    pub service: &'static str,
    /// The service's version, shown in the handshake and on `/api/version`.
    pub engine_version: &'static str,
    /// Routes served in the profile (C4, C6); every other route answers 404.
    pub allowed_routes: &'static [&'static str],
    /// Routes whose JSON body gets a fresh server-made session id (C1).
    pub session_routes: &'static [&'static str],
    /// Feature names listed in the handshake.
    pub features: &'static [&'static str],
    /// The bearer token callers must send.
    pub token: String,
    /// Largest request body, in bytes (default 4 MiB).
    pub max_body_bytes: usize,
    /// Largest `max_tokens` / `options.num_predict` a request may ask for (default 4096).
    pub max_tokens: u64,
    /// Requests served at once; one more gets 503 (default 8).
    pub max_concurrent: usize,
}

impl std::fmt::Debug for P2pProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("P2pProfile")
            .field("service", &self.service)
            .field("token", &"<redacted>")
            .field("max_body_bytes", &self.max_body_bytes)
            .field("max_tokens", &self.max_tokens)
            .field("max_concurrent", &self.max_concurrent)
            .finish()
    }
}

static PROFILE: OnceLock<Option<P2pProfile>> = OnceLock::new();
static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

/// Adds one to `counter` when it is below `max`; returns whether a slot was taken.
///
/// A compare-and-swap loop, so two callers racing for the last slot cannot both get it (CWE-362, CWE-770). Written
/// out instead of `AtomicUsize::fetch_update`, which Rust 1.99 deprecates in favour of `try_update`, a name the
/// workspace's minimum Rust version (1.89) does not have yet.
fn take_below(counter: &AtomicUsize, max: usize) -> bool {
    let mut n = counter.load(Ordering::Acquire);
    while n < max {
        match counter.compare_exchange_weak(n, n + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(now) => n = now,
        }
    }
    false
}

/// Turns the profile on (or leaves it off with `None`). Can be called once; later calls are ignored.
pub fn install(profile: Option<P2pProfile>) {
    let _ = PROFILE.set(profile);
}

/// The active profile, if it is on.
pub fn active() -> Option<&'static P2pProfile> {
    PROFILE.get().and_then(Option::as_ref)
}

/// Reads the bearer token from `path`: a regular file (not a link), at most 4 KiB, trimmed, at least 32 bytes.
///
/// # Security
/// CWE-59 (no link), CWE-400 (size cap), weak-token refusal (NIST IA-5). The error never contains the file text.
pub fn read_token_file(path: &Path) -> Result<String, String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|_| "the P2P-AI token file cannot be read".to_string())?;
    if !meta.file_type().is_file() {
        return Err("the P2P-AI token file must be a regular file, not a link or folder".into());
    }
    if meta.len() > MAX_TOKEN_FILE_BYTES {
        return Err("the P2P-AI token file is too large".into());
    }
    let text = std::fs::read_to_string(path)
        .map_err(|_| "the P2P-AI token file cannot be read".to_string())?;
    let token = text.trim().to_string();
    if token.len() < MIN_TOKEN_BYTES || token.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "the P2P-AI token must be at least {MIN_TOKEN_BYTES} bytes without spaces"
        ));
    }
    Ok(token)
}

/// Refuses a non-loopback bind unless the profile is on with a token (C5, NIST SC-7).
pub fn check_bind(host: &str, profile_on: bool) -> Result<(), String> {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    let loopback = h.eq_ignore_ascii_case("localhost")
        || h.parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false);
    if loopback || profile_on {
        Ok(())
    } else {
        Err(
            "this server binds only to loopback unless --profile p2p-ai is on with a token file"
                .into(),
        )
    }
}

/// Constant-time token check over SHA-256 digests, so neither content nor length leaks through timing (CWE-208).
pub fn token_matches(supplied: &str, expected: &str) -> bool {
    let a = Sha256::digest(supplied.as_bytes());
    let b = Sha256::digest(expected.as_bytes());
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

/// A 128-bit random session id from the operating system's random source (C1, CWE-330).
pub fn fresh_session_id() -> String {
    let mut bytes = [0u8; 16];
    // SECURITY: /dev/urandom on Unix; on other systems the random keys of the standard library's hasher, which
    // the OS seeds, mixed through SHA-256. Never a clock or counter alone.
    #[cfg(unix)]
    {
        use std::io::Read;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            if f.read_exact(&mut bytes).is_ok() {
                return format!("p2p-{}", hex::encode(bytes));
            }
        }
    }
    use std::hash::{BuildHasher, Hasher};
    let mut h = Sha256::new();
    for _ in 0..4 {
        let mut s = std::collections::hash_map::RandomState::new().build_hasher();
        s.write_u128(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
        );
        h.update(s.finish().to_le_bytes());
    }
    bytes.copy_from_slice(&h.finalize()[..16]);
    format!("p2p-{}", hex::encode(bytes))
}

pub fn refuse(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

/// Releases a concurrency slot when the request ends.
struct Slot;
impl Drop for Slot {
    fn drop(&mut self) {
        IN_FLIGHT.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Chat routes on which NEXUS can add text from this computer's own databases.
const CHAT_ROUTES: &[&str] = &["/api/chat", "/v1/chat/completions"];

/// Request fields that name such a database.
const DATABASE_FIELDS: &[&str] = &["nexus_catdb", "nexus_nxdb"];

/// Chat field: `false` keeps text from databases that are used automatically (`auto_bound`) out of the prompt.
pub const AUTO_CONTEXT_FIELD: &str = "nexus_auto_context";

/// Checks a request body against the C8 limits, gives it a fresh session id (C1) and keeps this computer's own
/// databases out of chats. An empty body is passed on as it is.
///
/// # Errors
/// 400 with a fixed text: not a JSON object, a reply limit above [`P2pProfile::max_tokens`], or a named database.
///
/// # Security
/// The owner's category databases and NXDB stores are not for remote callers (CWE-200, NIST AC-3): naming one is
/// refused, the same way whether it exists or not, and a proxy with this profile tells the runtime behind it, which
/// may run without the profile, to add nothing by itself.
pub fn rewrite_body(
    path: &str,
    body: &[u8],
    p: &P2pProfile,
) -> Result<Vec<u8>, (StatusCode, &'static str)> {
    if body.is_empty() {
        return Ok(Vec::new());
    }
    let mut v: Value = serde_json::from_slice(body)
        .map_err(|_| (StatusCode::BAD_REQUEST, "request body must be JSON"))?;
    let Some(obj) = v.as_object_mut() else {
        return Err((
            StatusCode::BAD_REQUEST,
            "request body must be a JSON object",
        ));
    };
    let asked = [
        obj.get("max_tokens"),
        obj.get("max_completion_tokens"),
        obj.get("options").and_then(|o| o.get("num_predict")),
    ];
    // SECURITY: a value that is not a whole number up to the limit is refused too: -1 means "no limit" to Ollama
    // (CWE-770).
    let fits = |v: &Value| v.is_null() || v.as_u64().is_some_and(|n| n <= p.max_tokens);
    if !asked.into_iter().flatten().all(fits) {
        return Err((
            StatusCode::BAD_REQUEST,
            "max_tokens is above this node's limit",
        ));
    }
    if CHAT_ROUTES.contains(&path) {
        let named = |f: &&str| obj.get(*f).is_some_and(|v| !v.is_null());
        if DATABASE_FIELDS.iter().any(named) {
            return Err((
                StatusCode::BAD_REQUEST,
                "databases of this computer are not available in the p2p-ai profile",
            ));
        }
        // SECURITY: set last, so the caller's own value never counts.
        obj.insert(AUTO_CONTEXT_FIELD.into(), Value::Bool(false));
    }
    if p.session_routes.contains(&path) {
        // SECURITY: the caller's session id is replaced, never trusted (C1, CWE-639).
        obj.insert("session_id".into(), Value::String(fresh_session_id()));
    }
    serde_json::to_vec(&v).map_err(|_| (StatusCode::BAD_REQUEST, "request body must be JSON"))
}

/// Whether `path` is one of `allowed`. An entry that ends in `/` stands for exactly one more path segment (a job id),
/// never a deeper path.
pub fn route_allowed(allowed: &[&str], path: &str) -> bool {
    allowed.iter().any(|a| {
        if a.ends_with('/') {
            path.strip_prefix(a)
                .is_some_and(|rest| !rest.is_empty() && !rest.contains('/'))
        } else {
            *a == path
        }
    })
}

/// The profile's gate in front of every route. A no-op when the profile is off.
pub async fn profile_middleware(req: Request, next: Next) -> Response {
    let Some(p) = active() else {
        return next.run(req).await;
    };
    let path = req.uri().path().to_string();
    if !route_allowed(p.allowed_routes, &path) {
        // SECURITY: deny by default; data and tool-running routes do not exist in this profile (C1, C3).
        return refuse(StatusCode::NOT_FOUND, "not available in the p2p-ai profile");
    }
    if path != "/health" {
        let ok = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|h| h.to_str().ok())
            .and_then(|h| h.strip_prefix("Bearer "))
            .is_some_and(|t| token_matches(t, &p.token));
        if !ok {
            return refuse(StatusCode::UNAUTHORIZED, "unauthorized");
        }
    }
    // SECURITY: concurrency cap taken with compare-and-swap (C8, CWE-770).
    if !take_below(&IN_FLIGHT, p.max_concurrent) {
        return refuse(StatusCode::SERVICE_UNAVAILABLE, "too many requests at once");
    }
    let _slot = Slot;
    let (parts, body) = req.into_parts();
    let Ok(bytes) = to_bytes(body, p.max_body_bytes).await else {
        return refuse(StatusCode::PAYLOAD_TOO_LARGE, "request body is too large");
    };
    let bytes = match rewrite_body(&path, &bytes, p) {
        Ok(b) => b,
        Err((status, message)) => return refuse(status, message),
    };
    let mut parts = parts;
    parts.headers.remove(header::CONTENT_LENGTH);
    next.run(Request::from_parts(parts, Body::from(bytes)))
        .await
}

/// `GET /nexus/p2p/profile` (C6): `{profile, profile_version, engine_version, service, features}`; 404 when the
/// profile is off.
pub async fn profile_handler() -> Response {
    let Some(p) = active() else {
        return refuse(StatusCode::NOT_FOUND, "the p2p-ai profile is off");
    };
    Json(json!({
        "profile": PROFILE_NAME,
        "profile_version": PROFILE_VERSION,
        "engine_version": p.engine_version,
        "service": p.service,
        "features": p.features,
    }))
    .into_response()
}

/// `GET /api/version`, the Ollama route a node uses to check its backend (C4). Answers outside the profile too.
pub async fn api_version_handler() -> Json<Value> {
    match active() {
        Some(p) => Json(json!({ "version": p.engine_version, "service": p.service })),
        None => Json(json!({ "version": env!("CARGO_PKG_VERSION") })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_entry_allows_one_segment_and_nothing_deeper() {
        let a = &["/a", "/jobs/"];
        assert!(route_allowed(a, "/a") && route_allowed(a, "/jobs/x1"));
        for p in ["/a/b", "/jobs/", "/jobs", "/jobs/x/y", "/other"] {
            assert!(!route_allowed(a, p), "{p}");
        }
    }

    #[test]
    fn take_below_stops_at_the_cap_even_when_raced() {
        let c = AtomicUsize::new(0);
        assert!(take_below(&c, 2) && take_below(&c, 2));
        assert!(!take_below(&c, 2), "a third slot is refused");
        assert_eq!(c.load(Ordering::Acquire), 2);
        let c = std::sync::Arc::new(AtomicUsize::new(0));
        let taken: usize = (0..8)
            .map(|_| {
                let c = c.clone();
                std::thread::spawn(move || (0..1000).filter(|_| take_below(&c, 5)).count())
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().unwrap())
            .sum();
        assert_eq!(taken, 5, "eight racing threads get five slots in all");
    }

    fn profile() -> P2pProfile {
        P2pProfile {
            service: "test",
            engine_version: "0",
            allowed_routes: &["/api/chat"],
            session_routes: &["/api/chat", "/api/generate"],
            features: &[],
            token: "t".repeat(40),
            max_body_bytes: 1024,
            max_tokens: 100,
            max_concurrent: 2,
        }
    }

    #[test]
    fn bind_rule() {
        assert!(check_bind("127.0.0.1", false).is_ok());
        assert!(check_bind("::1", false).is_ok());
        assert!(check_bind("[::1]", false).is_ok());
        assert!(check_bind("localhost", false).is_ok());
        assert!(check_bind("0.0.0.0", false).is_err());
        assert!(check_bind("192.168.1.5", false).is_err());
        assert!(check_bind("0.0.0.0", true).is_ok());
    }

    #[test]
    fn tokens_compare_exactly() {
        assert!(token_matches("abc", "abc"));
        assert!(!token_matches("abd", "abc"));
        assert!(!token_matches("ab", "abc"));
    }

    #[test]
    fn token_files_are_checked() {
        let dir = std::env::temp_dir().join(format!("nexus-p2p-token-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let good = dir.join("good");
        std::fs::write(&good, format!("{}\n", "a".repeat(40))).unwrap();
        assert_eq!(read_token_file(&good).unwrap().len(), 40);
        let short = dir.join("short");
        std::fs::write(&short, "abc").unwrap();
        assert!(read_token_file(&short).is_err());
        let big = dir.join("big");
        std::fs::write(&big, "a".repeat(5000)).unwrap();
        assert!(read_token_file(&big).is_err());
        assert!(read_token_file(&dir).is_err(), "a folder");
        #[cfg(unix)]
        {
            let link = dir.join("link");
            let _ = std::os::unix::fs::symlink(&good, &link);
            assert!(read_token_file(&link).is_err(), "CWE-59");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bodies_get_a_fresh_session_and_limits() {
        let p = profile();
        let out = rewrite_body("/api/chat", br#"{"model":"m","session_id":"victim"}"#, &p).unwrap();
        let v: Value = serde_json::from_slice(&out).unwrap();
        let sid = v["session_id"].as_str().unwrap();
        assert!(sid.starts_with("p2p-") && sid.len() == 36 && sid != "victim");
        let again: Value =
            serde_json::from_slice(&rewrite_body("/api/chat", br#"{"model":"m"}"#, &p).unwrap())
                .unwrap();
        assert_ne!(again["session_id"], v["session_id"], "fresh per request");
        assert!(rewrite_body("/api/chat", br#"{"max_tokens":101}"#, &p).is_err());
        assert!(rewrite_body("/api/generate", br#"{"options":{"num_predict":500}}"#, &p).is_err());
        // SECURITY: no value gets around the limit, on routes with and without a session id (CWE-770).
        for path in ["/api/generate", "/v1/completions"] {
            for bad in ["-1", "-2", "1e9", "101", "\"9\"", "100.5"] {
                for body in [
                    format!("{{\"max_tokens\":{bad}}}"),
                    format!("{{\"max_completion_tokens\":{bad}}}"),
                    format!("{{\"options\":{{\"num_predict\":{bad}}}}}"),
                ] {
                    assert!(rewrite_body(path, body.as_bytes(), &p).is_err(), "{body}");
                }
            }
            for good in ["null", "0", "100"] {
                let body = format!("{{\"max_tokens\":{good}}}");
                assert!(rewrite_body(path, body.as_bytes(), &p).is_ok(), "{body}");
            }
        }
        assert!(rewrite_body("/api/chat", b"[1]", &p).is_err());
        assert_eq!(rewrite_body("/api/tags", b"", &p).unwrap(), b"");
    }

    /// CWE-200: chats of remote callers never use the databases of this computer.
    #[test]
    fn chats_do_not_reach_the_databases_of_this_computer() {
        let mut p = profile();
        for sessions in [&["/api/chat", "/v1/chat/completions"][..], &[]] {
            p.session_routes = sessions;
            for path in CHAT_ROUTES {
                for body in [
                    r#"{"model":"m"}"#,
                    r#"{"model":"m","nexus_auto_context":true,"nexus_catdb":null}"#,
                ] {
                    let out = rewrite_body(path, body.as_bytes(), &p).unwrap();
                    let v: Value = serde_json::from_slice(&out).unwrap();
                    assert_eq!(v[AUTO_CONTEXT_FIELD], false);
                    assert_eq!(v.get("session_id").is_some(), !sessions.is_empty());
                }
                for field in DATABASE_FIELDS {
                    let body = format!("{{\"model\":\"m\",\"{field}\":\"diary\"}}");
                    assert!(rewrite_body(path, body.as_bytes(), &p).is_err());
                }
            }
        }
        // Other routes know nothing of the field.
        let out = rewrite_body("/v1/embeddings", br#"{"input":"a"}"#, &p).unwrap();
        assert_eq!(out, br#"{"input":"a"}"#);
    }
}
