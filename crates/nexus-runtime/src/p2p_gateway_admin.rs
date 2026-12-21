// =============================================================================
// Security references in this file: CWE-522, CWE-532, NIST AC-3, NIST SC-8, CWE-295, CWE-20, CWE-915, NIST AC-6 (cited in the comments below).
//
// File: crates/nexus-runtime/src/p2p_gateway_admin.rs
// Purpose: P2P porting plan, Phase A step 3 (the rest): the owner's own P2P-AI gateway, administered from NEXUS
//          Desktop with P2P-AI's own desktop core (`nexus_p2p_core::{admin, keys, issue}`): list attached nodes,
//          approve or revoke a node, list / create / update / delete user API keys, and issue a join file.
// Routes (owner-local, behind --enable-p2p-control, management-guarded by the `/v1/nexus/p2p/control` prefix):
//   GET    /v1/nexus/p2p/control/gateway                 configured?, TLS / CA certificate expiry (days left)
//   GET    /v1/nexus/p2p/control/gateway/nodes           attached nodes (claims shown as data)
//   POST   /v1/nexus/p2p/control/gateway/nodes/approve   {peer_id, trust?}
//   POST   /v1/nexus/p2p/control/gateway/nodes/revoke    {peer_id}
//   GET    /v1/nexus/p2p/control/gateway/keys            user keys with limits and use (never secrets)
//   POST   /v1/nexus/p2p/control/gateway/keys/create     {name, monthly_cap?, min_trust?}
//   POST   /v1/nexus/p2p/control/gateway/keys/update     {id, monthly_cap?, min_trust}
//   POST   /v1/nexus/p2p/control/gateway/keys/delete     {id}
//   POST   /v1/nexus/p2p/control/gateway/join-file       {hours}
// Inputs:  the gateway's setup folder (`NEXUS_P2P_GATEWAY_SETUP_DIR`: the absolute `deploy/volunteer` folder the
//          owner ran setup.sh in; never a path from the request); JSON bodies (untrusted shape, allow-listed by the
//          core); the gateway's answers (parsed by the core into fixed types).
// Outputs: JSON. A new key's secret and a new join file (it holds the enrollment token) are written to new
//          owner-only files in the runtime's own handout folder and only their PATHS are returned, so a secret never
//          travels through HTTP answers, logs or the webview (CWE-522, CWE-532).
// Security controls:
//   - Deny by default (NIST AC-3, CM-7): needs --enable-p2p-control AND the setup folder; refused on the volunteer
//     profile (`p2p_control::enabled`); every route is a management route (token + local Origin).
//   - The core talks to the gateway's admin API on 127.0.0.1 with the stack's own CA only, no proxy, a timeout
//     (NIST SC-8, CWE-295); the admin key stays in the core (only in the Authorization header).
//   - CWE-20 / CWE-915: peer ids, key ids, names, caps and trust levels are checked by the core's allow-lists;
//     unknown body fields refused here; only user keys can be made (NIST AC-6).
//   - CWE-22 / CWE-73: output file names are built by the runtime from a timestamp and a sanitized label, inside a
//     folder it creates 0700; the core's `write_owner_only` creates them new (no overwrite, no link following).
//   - CWE-209: errors are the core's fixed texts; no key, token or body is echoed.
//   - Blocking HTTP runs on `spawn_blocking`, never on the async workers.
// Dependencies: nexus-p2p-core (already a dependency), axum, serde_json, tokio.
// =============================================================================

//! Owner-local administration of the owner's own P2P-AI gateway.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use nexus_p2p_core::admin::{Admin, AdminError};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::server::RuntimeAppState;

/// Environment variable naming the gateway's setup folder (absolute, holds setup.sh).
pub const SETUP_DIR_ENV: &str = "NEXUS_P2P_GATEWAY_SETUP_DIR";
/// Folder (under the models folder) where new key files and join files are handed out.
pub const HANDOUT_DIR: &str = ".nexus-p2p-handout";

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

/// The configured setup folder: absolute, a real folder (not a link) holding setup.sh.
pub fn setup_dir() -> Option<PathBuf> {
    let p = PathBuf::from(std::env::var_os(SETUP_DIR_ENV)?);
    let meta = std::fs::symlink_metadata(&p).ok()?;
    // SECURITY: only an absolute, real folder the operator named; never a request path (CWE-22, CWE-59).
    (p.is_absolute() && meta.is_dir() && p.join("setup.sh").is_file()).then_some(p)
}

fn need_setup() -> Result<PathBuf, Box<Response>> {
    setup_dir().ok_or_else(|| {
        Box::new(refuse(
            StatusCode::CONFLICT,
            "gateway_not_configured",
            "set NEXUS_P2P_GATEWAY_SETUP_DIR to the absolute deploy/volunteer folder of your gateway",
        ))
    })
}

/// Maps a core error to a status and a fixed code; the message is the core's own fixed text (CWE-209).
fn admin_error(e: AdminError) -> Response {
    let (status, code) = match e {
        AdminError::Setup(_) => (StatusCode::CONFLICT, "gateway_setup"),
        AdminError::Invalid(_) => (StatusCode::BAD_REQUEST, "invalid"),
        AdminError::Unreachable => (StatusCode::BAD_GATEWAY, "gateway_unreachable"),
        AdminError::Status(_) => (StatusCode::BAD_GATEWAY, "gateway_status"),
        AdminError::Answer => (StatusCode::BAD_GATEWAY, "gateway_answer"),
    };
    refuse(status, code, &e.to_string())
}

fn parse<T: for<'de> Deserialize<'de>>(body: &Bytes) -> Result<T, Box<Response>> {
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

/// Runs `f` with an [`Admin`] for the configured setup folder on a blocking thread.
async fn with_admin<F>(f: F) -> Response
where
    F: FnOnce(&Admin, &Path) -> Response + Send + 'static,
{
    if let Some(r) = off() {
        return r;
    }
    let dir = match need_setup() {
        Ok(d) => d,
        Err(r) => return *r,
    };
    tokio::task::spawn_blocking(move || match Admin::from_setup(&dir) {
        Ok(a) => f(&a, &dir),
        Err(e) => admin_error(e),
    })
    .await
    .unwrap_or_else(|_| {
        refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "the gateway call stopped unexpectedly",
        )
    })
}

/// A file-name label: ASCII letters, digits, `-` and `_` only (others become `_`), at most 40 characters.
pub fn label(s: &str) -> String {
    let l: String = s
        .chars()
        .take(40)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if l.is_empty() {
        "x".into()
    } else {
        l
    }
}

/// The handout folder, created owner-only; refuses a link in its place (CWE-59, CWE-522).
fn handout_dir(models_dir: &Path) -> Result<PathBuf, Box<Response>> {
    let fail = || {
        Box::new(refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "handout_folder",
            "the handout folder could not be made owner-only",
        ))
    };
    let dir = if models_dir.is_absolute() {
        models_dir.join(HANDOUT_DIR)
    } else {
        std::env::current_dir()
            .map_err(|_| fail())?
            .join(models_dir)
            .join(HANDOUT_DIR)
    };
    match std::fs::symlink_metadata(&dir) {
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => return Err(fail()),
        Ok(_) => {}
        Err(_) => std::fs::create_dir_all(&dir).map_err(|_| fail())?,
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|_| fail())?;
    }
    Ok(dir)
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerBody {
    peer_id: String,
    #[serde(default)]
    trust: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateKeyBody {
    name: String,
    #[serde(default)]
    monthly_cap: Option<i64>,
    #[serde(default)]
    min_trust: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateKeyBody {
    id: String,
    #[serde(default)]
    monthly_cap: Option<i64>,
    #[serde(default)]
    min_trust: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdBody {
    id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JoinFileBody {
    #[serde(default)]
    hours: Option<u32>,
}

/// Largest certificate file read (a PEM certificate is a few KiB). SECURITY: bounds memory (CWE-400).
const MAX_CERT_BYTES: u64 = 64 * 1024;

/// Expiry of the first certificate in a PEM file: `{not_after_unix, days_left}`, or null when unreadable.
///
/// # Security
/// Parse only: a size cap, no link following, the x509-parser crate's bounded DER parser (CWE-20, CWE-400); the
/// certificate is public material and nothing else is read.
pub fn cert_expiry(path: &Path, now_unix: i64) -> Value {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Value::Null;
    };
    if !meta.is_file() || meta.len() > MAX_CERT_BYTES {
        return Value::Null;
    }
    let Ok(pem) = std::fs::read(path) else {
        return Value::Null;
    };
    let Ok((_, pem)) = x509_parser::pem::parse_x509_pem(&pem) else {
        return Value::Null;
    };
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(&pem.contents) else {
        return Value::Null;
    };
    let not_after = cert.validity().not_after.timestamp();
    json!({ "not_after_unix": not_after, "days_left": (not_after - now_unix).div_euclid(86_400) })
}

/// `GET /v1/nexus/p2p/control/gateway`: configured?, and the TLS and CA certificates' expiry (Phase D banner).
pub async fn handle_status() -> Response {
    if let Some(r) = off() {
        return r;
    }
    let dir = setup_dir();
    let now = now_unix();
    let (tls, ca) = match &dir {
        Some(d) => (
            cert_expiry(&d.join("tls").join("server").join("tls.crt"), now),
            cert_expiry(&d.join("tls").join("ca").join("ca.pem"), now),
        ),
        None => (Value::Null, Value::Null),
    };
    Json(json!({ "configured": dir.is_some(), "setup_env": SETUP_DIR_ENV, "tls_certificate": tls, "ca_certificate": ca }))
        .into_response()
}

/// `GET /v1/nexus/p2p/control/gateway/nodes`.
pub async fn handle_nodes() -> Response {
    with_admin(|a, _| match a.attached() {
        Ok(v) => Json(v).into_response(),
        Err(e) => admin_error(e),
    })
    .await
}

/// `POST /v1/nexus/p2p/control/gateway/nodes/approve`.
pub async fn handle_approve(body: Bytes) -> Response {
    let b: PeerBody = match parse(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    with_admin(
        move |a, _| match a.approve(&b.peer_id, b.trust.as_deref()) {
            Ok(()) => Json(json!({ "approved": true })).into_response(),
            Err(e) => admin_error(e),
        },
    )
    .await
}

/// `POST /v1/nexus/p2p/control/gateway/nodes/revoke`.
pub async fn handle_revoke(body: Bytes) -> Response {
    let b: PeerBody = match parse(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    if b.trust.is_some() {
        return refuse(
            StatusCode::BAD_REQUEST,
            "bad_json",
            "the body is not the expected JSON",
        );
    }
    with_admin(move |a, _| match a.revoke(&b.peer_id) {
        Ok(()) => Json(json!({ "revoked": true })).into_response(),
        Err(e) => admin_error(e),
    })
    .await
}

/// `GET /v1/nexus/p2p/control/gateway/keys`.
pub async fn handle_keys() -> Response {
    with_admin(|a, _| match nexus_p2p_core::keys::list(a) {
        Ok(rows) => Json(json!({ "keys": rows })).into_response(),
        Err(e) => admin_error(e),
    })
    .await
}

/// `POST /v1/nexus/p2p/control/gateway/keys/create`: the secret goes to a new owner-only file; its path is returned.
pub async fn handle_key_create(State(state): State<Arc<RuntimeAppState>>, body: Bytes) -> Response {
    let b: CreateKeyBody = match parse(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let dir = match handout_dir(&state.models_dir) {
        Ok(d) => d,
        Err(r) => return *r,
    };
    with_admin(move |a, _| {
        // SECURITY: the runtime names the file (CWE-22); the core creates it new, 0600 (CWE-59, CWE-522).
        let path = dir.join(format!("key-{}-{}.txt", label(&b.name), now_unix()));
        match nexus_p2p_core::keys::create(a, &b.name, b.monthly_cap, b.min_trust.as_deref(), &path)
        {
            Ok(row) => Json(json!({ "key": row, "file": path.to_string_lossy() })).into_response(),
            Err(e) => admin_error(e),
        }
    })
    .await
}

/// `POST /v1/nexus/p2p/control/gateway/keys/update`.
pub async fn handle_key_update(body: Bytes) -> Response {
    let b: UpdateKeyBody = match parse(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    with_admin(move |a, _| {
        match nexus_p2p_core::keys::update(a, &b.id, b.monthly_cap, &b.min_trust) {
            Ok(()) => Json(json!({ "updated": true })).into_response(),
            Err(e) => admin_error(e),
        }
    })
    .await
}

/// `POST /v1/nexus/p2p/control/gateway/keys/delete`.
pub async fn handle_key_delete(body: Bytes) -> Response {
    let b: IdBody = match parse(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    with_admin(move |a, _| match nexus_p2p_core::keys::delete(a, &b.id) {
        Ok(()) => Json(json!({ "deleted": true })).into_response(),
        Err(e) => admin_error(e),
    })
    .await
}

/// `POST /v1/nexus/p2p/control/gateway/join-file`: issues a join file (default 24 hours) into a new owner-only
/// file and returns its path and public fields, never its text (it holds the enrollment token).
pub async fn handle_join_file(State(state): State<Arc<RuntimeAppState>>, body: Bytes) -> Response {
    if let Some(r) = off() {
        return r;
    }
    let b: JoinFileBody = match parse(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let setup = match need_setup() {
        Ok(d) => d,
        Err(r) => return *r,
    };
    let out = match handout_dir(&state.models_dir) {
        Ok(d) => d,
        Err(r) => return *r,
    };
    let hours = b.hours.unwrap_or(24);
    tokio::task::spawn_blocking(move || {
        let issued = match nexus_p2p_core::issue::issue(&setup, now_unix(), hours) {
            Ok(i) => i,
            Err(e) => return refuse(StatusCode::BAD_REQUEST, "join_issue", &e.to_string()),
        };
        let path = out.join(format!(
            "join-{}-{}.p2pjoin",
            label(&issued.gateway_id),
            now_unix()
        ));
        match nexus_p2p_core::issue::write_new(&path, &issued) {
            Ok(()) => Json(json!({
                "file": path.to_string_lossy(),
                "gateway_id": issued.gateway_id,
                "gateway_url": issued.gateway_url,
                "expires": issued.expires,
            }))
            .into_response(),
            Err(e) => refuse(
                StatusCode::INTERNAL_SERVER_ERROR,
                "join_write",
                &e.to_string(),
            ),
        }
    })
    .await
    .unwrap_or_else(|_| {
        refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "the join file call stopped unexpectedly",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_are_safe_file_name_parts() {
        assert_eq!(label("Team A/../../etc"), "Team_A_______etc");
        assert_eq!(label(""), "x");
        assert_eq!(label(&"a".repeat(100)).len(), 40);
        assert!(label("x\0y\\z:")
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'));
    }

    #[test]
    fn bodies_refuse_unknown_fields() {
        assert!(serde_json::from_str::<CreateKeyBody>(r#"{"name":"a","role":"admin"}"#).is_err());
        assert!(serde_json::from_str::<CreateKeyBody>(r#"{"name":"a","path":"/etc/x"}"#).is_err());
        assert!(serde_json::from_str::<PeerBody>(r#"{"peer_id":"a","limits":{}}"#).is_err());
        assert!(serde_json::from_str::<JoinFileBody>(r#"{"hours":24,"file":"/tmp/x"}"#).is_err());
    }

    /// The expiry banner reads a real certificate made at test time (no key committed, T2-F20-03), and returns
    /// null for garbage, oversized files and symlinks (CWE-59) instead of failing the status route.
    #[test]
    fn cert_expiry_reads_real_certificates_and_refuses_the_rest() {
        let dir = std::env::temp_dir().join(format!(
            "nexus-gw-cert-{}-{}",
            std::process::id(),
            now_unix()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
        let now = now_unix();
        params.not_after = rcgen::date_time_ymd(2030, 1, 1);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let good = dir.join("tls.crt");
        std::fs::write(&good, cert.pem()).unwrap();
        let v = cert_expiry(&good, now);
        assert_eq!(v["not_after_unix"], json!(1_893_456_000_i64));
        assert_eq!(
            v["days_left"],
            json!((1_893_456_000_i64 - now).div_euclid(86_400))
        );
        // A clock past expiry gives a negative day count (the desktop shows "expired").
        assert!(
            cert_expiry(&good, 1_893_456_000 + 86_400)["days_left"]
                .as_i64()
                .unwrap()
                < 0
        );

        let junk = dir.join("junk.crt");
        std::fs::write(&junk, b"not a certificate").unwrap();
        assert!(cert_expiry(&junk, now).is_null());
        let big = dir.join("big.crt");
        std::fs::write(&big, vec![b'a'; (MAX_CERT_BYTES + 1) as usize]).unwrap();
        assert!(cert_expiry(&big, now).is_null());
        assert!(cert_expiry(&dir.join("missing.crt"), now).is_null());
        #[cfg(unix)]
        {
            let link = dir.join("link.crt");
            std::os::unix::fs::symlink(&good, &link).unwrap();
            assert!(cert_expiry(&link, now).is_null());
        }
        std::fs::remove_dir_all(&dir).ok();
    }
}
