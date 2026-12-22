//! File: crates/nexus-runtime/src/hands_presence_routes.rs
//!
//! Purpose: the desktop's "I'm here" switch for remote hands (nexus-p2p-network plan row ENW-33, people first
//! ENW-20). A remote-hands provider started with `p2phands serve --presence-file <path>` refuses and stops remote
//! tasks while that file exists. These two routes let the owner's desktop create and remove one such file at a
//! fixed place, so the person at the machine can say "I'm here" with one click:
//!
//! - `GET  /v1/nexus/hands/presence`: `{"here": bool, "file": "<absolute path>"}`
//! - `POST /v1/nexus/hands/presence` body `{"here": bool}`: creates or removes the file, answers like GET.
//!
//! Inputs: one boolean from the owner's desktop window (management token required like every `/v1/nexus/*`
//! route). Outputs: an empty marker file `<models_dir>/.nexus-hands/here.flag`, or its removal.
//! Trust boundary: the request body. The runtime never starts, stops or talks to a provider; the provider only
//! tests whether the file exists.
//!
//! Security controls:
//! - The path is fixed by the runtime; nothing in a request names a path (CWE-22, CWE-73).
//! - The body is exactly the object `{"here": bool}`; other keys, types and shapes get 400 `bad_body`
//!   (CWE-20, CWE-915).
//! - The folder is owner-only (0700, or an owner-only ACL on Windows) and the file is created with `create_new`
//!   and mode 0600, so another local account cannot set or clear the switch, and a symlink planted at the path is
//!   neither followed nor written through (CWE-732, CWE-59). A path that is not a regular file is refused.
//! - Fails toward the person: if the state cannot be read the answer is an error, never "not here"; setting
//!   "here" is idempotent. Clearing it is the direction that lets remote hands act again, so the desktop asks
//!   for a native confirmation before it sends `here: false` (NIST AC-3; see claude-ui `handsPresenceAway`).
//! - Off by default: nothing exists until the owner uses the switch, and it has no effect unless the owner
//!   also started a provider with this presence file.
//!
//! Dependencies: axum and serde (already used by every route), std; `crate::winacl` for the Windows ACL.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};

use crate::RuntimeAppState;

const DIR: &str = ".nexus-hands";
const FILE: &str = "here.flag";

/// Reads the `POST` body: exactly the JSON object `{"here": true|false}`.
///
/// SECURITY: checked by hand on the parsed value. A derived struct would also accept the JSON array `[true]`
/// (serde reads structs from sequences), and an allow-list of one key with one type is simpler to audit
/// (CWE-20, CWE-915). Returns `None` for anything else.
fn parse_here(body: &Value) -> Option<bool> {
    let o = body.as_object()?;
    if o.len() != 1 {
        return None;
    }
    o.get("here")?.as_bool()
}

/// The marker file of this runtime (absolute when the working folder can be read).
pub fn presence_file(models_dir: &Path) -> PathBuf {
    let p = models_dir.join(DIR).join(FILE);
    std::path::absolute(&p).unwrap_or(p)
}

/// Reads the switch. `Ok(true)` only for a regular file; a missing file is `Ok(false)`.
///
/// Errors: `"io"` when the state cannot be read, `"not_a_file"` when something else sits at the path
/// (SECURITY: a symlink or folder there is never treated as the switch, CWE-59).
fn read_here(file: &Path) -> Result<bool, &'static str> {
    match std::fs::symlink_metadata(file) {
        Ok(m) if m.file_type().is_file() => Ok(true),
        Ok(_) => Err("not_a_file"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err("io"),
    }
}

/// Creates the owner-only folder (same rules as the embodied databases' folder).
fn ensure_dir(dir: &Path) -> Result<(), &'static str> {
    std::fs::create_dir_all(dir).map_err(|_| "io")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // SECURITY: only the owner may set or clear the switch (CWE-732, NIST AC-3).
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(|_| "io")?;
    }
    // SECURITY: Windows: owner-only ACE inherited by the marker file; fail closed if it cannot be set (CWE-732).
    #[cfg(windows)]
    crate::winacl::restrict_dir_to_owner(dir).map_err(|_| "io")?;
    Ok(())
}

/// Sets the switch and returns the new state. Idempotent in both directions.
fn set_here(file: &Path, here: bool) -> Result<bool, &'static str> {
    let now = read_here(file)?;
    if now == here {
        return Ok(here);
    }
    if here {
        ensure_dir(file.parent().ok_or("io")?)?;
        let mut o = std::fs::OpenOptions::new();
        // SECURITY: create_new never follows or reuses an existing path (CWE-59, CWE-367).
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        match o.open(file) {
            Ok(_) => {}
            // Another request created it in between: the wanted state holds if it is a regular file.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err("io"),
        }
    } else {
        match std::fs::remove_file(file) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("io"),
        }
    }
    read_here(file)
}

fn answer(file: &Path, r: Result<bool, &'static str>) -> Response {
    match r {
        Ok(here) => Json(json!({"here": here, "file": file.display().to_string()})).into_response(),
        // SECURITY: fixed words only, no OS error text or other paths (CWE-209).
        Err(code) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": code})),
        )
            .into_response(),
    }
}

/// `GET /v1/nexus/hands/presence`.
pub async fn handle_get(State(state): State<Arc<RuntimeAppState>>) -> Response {
    let file = presence_file(&state.models_dir);
    let f = file.clone();
    let r = tokio::task::spawn_blocking(move || read_here(&f))
        .await
        .unwrap_or(Err("io"));
    answer(&file, r)
}

/// `POST /v1/nexus/hands/presence` with `{"here": bool}`.
pub async fn handle_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(body): Json<Value>,
) -> Response {
    let Some(here) = parse_here(&body) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "bad_body"}))).into_response();
    };
    let file = presence_file(&state.models_dir);
    let f = file.clone();
    let r = tokio::task::spawn_blocking(move || set_here(&f, here))
        .await
        .unwrap_or(Err("io"));
    answer(&file, r)
}
