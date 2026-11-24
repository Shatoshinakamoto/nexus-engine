//! File: crates/nexus-proxy/src/session_roots.rs
//!
//! Purpose: per-session folder for the proxy's built-in file tools (desktop plan section 8, backend idea 58).
//! Before this, the only folder was `NEXUS_FS_ROOT`, one for the whole process, so attaching a chat Workspace meant
//! restarting the proxy. Now a client can give one session its own folder with `POST /nexus/sessions/fs-root`;
//! the built-in `filesystem:read_file` and `filesystem:list_dir` of that session then read only inside it.
//!
//! Inputs/outputs: session id and folder path from a local HTTP client; the folder used by the executor.
//! Trust boundary: any local process that can reach the proxy can call the route, so the route alone must not
//! be able to open the whole disk.
//!
//! Security controls:
//! - Off unless the operator allows it (deny by default, NIST AC-3, AC-6): `NEXUS_FS_ALLOWED_PARENTS` lists the
//!   folders (OS path-list syntax) under which a session folder may be; with it unset every request is refused.
//! - CWE-22 / CWE-59: the folder is canonicalised (links resolved) and must be an existing directory inside a
//!   canonicalised allowed parent; the file tools then resolve each path canonically under it, as before.
//! - CWE-400 / CWE-770: at most [`MAX_SESSIONS`] sessions hold a folder; a new one beyond that is refused.
//! - CWE-209: refusals use fixed texts that do not echo the path.
//!
//! Dependencies: the standard library only. Folders live in memory and are gone when the proxy restarts.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};

use axum::extract::Query;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::error::ProxyError;

/// Sessions that may hold their own folder at once.
pub const MAX_SESSIONS: usize = 256;
/// Longest session id accepted, in bytes.
pub const MAX_SESSION_ID: usize = 128;
/// Environment variable with the allowed parent folders.
pub const ALLOWED_PARENTS_ENV: &str = "NEXUS_FS_ALLOWED_PARENTS";

fn roots() -> &'static RwLock<HashMap<String, PathBuf>> {
    static ROOTS: OnceLock<RwLock<HashMap<String, PathBuf>>> = OnceLock::new();
    ROOTS.get_or_init(|| RwLock::new(HashMap::new()))
}

/// The allowed parents from the environment, canonicalised; missing or unreadable entries are skipped.
fn allowed_parents() -> Vec<PathBuf> {
    std::env::var_os(ALLOWED_PARENTS_ENV)
        .map(|v| {
            std::env::split_paths(&v)
                .filter_map(|p| p.canonicalize().ok())
                .collect()
        })
        .unwrap_or_default()
}

fn valid_session_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_SESSION_ID
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

/// Checks that `requested` may be a session folder under one of `parents` and returns its canonical path.
///
/// # Security
/// Absolute path only; links resolved before the containment check (CWE-22, CWE-59); must be a directory.
pub fn check_root(requested: &str, parents: &[PathBuf]) -> Result<PathBuf, ProxyError> {
    if parents.is_empty() {
        return Err(ProxyError::PermissionDenied(format!(
            "per-session folders are off; the operator allows them with {ALLOWED_PARENTS_ENV}"
        )));
    }
    let p = Path::new(requested);
    if requested.len() > 4096 || !p.is_absolute() {
        return Err(ProxyError::BadRequest(
            "root must be an absolute folder path".into(),
        ));
    }
    let canon = p
        .canonicalize()
        .ok()
        .filter(|c| c.is_dir())
        .ok_or_else(|| ProxyError::BadRequest("root is not an existing folder".into()))?;
    if !parents.iter().any(|parent| canon.starts_with(parent)) {
        return Err(ProxyError::PermissionDenied(
            "root is outside the folders the operator allows".into(),
        ));
    }
    Ok(canon)
}

/// The folder of `session_id`, if one was set.
pub fn root_for(session_id: &str) -> Option<PathBuf> {
    roots().read().ok()?.get(session_id).cloned()
}

/// Query of `GET /nexus/sessions/fs-root`.
#[derive(Debug, Deserialize)]
pub struct RootQuery {
    pub session_id: String,
}

/// Body of `POST /nexus/sessions/fs-root`: `root` null or missing removes the session's folder.
#[derive(Debug, Deserialize)]
pub struct SetRootRequest {
    pub session_id: String,
    pub root: Option<String>,
}

/// `GET /nexus/sessions/fs-root?session_id=`: the session's folder, or `null`, and whether the feature is on.
pub async fn get_root_handler(Query(q): Query<RootQuery>) -> Result<Json<Value>, ProxyError> {
    if !valid_session_id(&q.session_id) {
        return Err(ProxyError::BadRequest("invalid session_id".into()));
    }
    Ok(Json(json!({
        "session_id": q.session_id,
        "root": root_for(&q.session_id).map(|p| p.to_string_lossy().into_owned()),
        "enabled": !allowed_parents().is_empty(),
    })))
}

/// `POST /nexus/sessions/fs-root`: sets or removes one session's folder (no restart needed).
pub async fn set_root_handler(Json(req): Json<SetRootRequest>) -> Result<Json<Value>, ProxyError> {
    if !valid_session_id(&req.session_id) {
        return Err(ProxyError::BadRequest("invalid session_id".into()));
    }
    let mut map = roots()
        .write()
        .map_err(|_| ProxyError::Internal("session folders are unavailable".into()))?;
    let Some(requested) = req.root.as_deref().filter(|r| !r.trim().is_empty()) else {
        map.remove(&req.session_id);
        return Ok(Json(
            json!({ "session_id": req.session_id, "root": Value::Null }),
        ));
    };
    let canon = check_root(requested, &allowed_parents())?;
    if !map.contains_key(&req.session_id) && map.len() >= MAX_SESSIONS {
        return Err(ProxyError::BadRequest(format!(
            "at most {MAX_SESSIONS} sessions can have their own folder; remove one first"
        )));
    }
    map.insert(req.session_id.clone(), canon.clone());
    Ok(Json(
        json!({ "session_id": req.session_id, "root": canon.to_string_lossy() }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roots_must_be_existing_folders_inside_an_allowed_parent() {
        let base = std::env::temp_dir().join(format!("nexus-roots-{}", std::process::id()));
        let inside = base.join("allowed").join("project");
        let outside = base.join("other");
        std::fs::create_dir_all(&inside).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let parents = vec![base.join("allowed").canonicalize().unwrap()];

        assert!(
            matches!(
                check_root(inside.to_str().unwrap(), &[]),
                Err(ProxyError::PermissionDenied(_))
            ),
            "off by default"
        );
        assert_eq!(
            check_root(inside.to_str().unwrap(), &parents).unwrap(),
            inside.canonicalize().unwrap()
        );
        assert!(matches!(
            check_root(outside.to_str().unwrap(), &parents),
            Err(ProxyError::PermissionDenied(_))
        ));
        assert!(matches!(
            check_root("relative/dir", &parents),
            Err(ProxyError::BadRequest(_))
        ));
        let dotdot = format!("{}/../../other", inside.display());
        assert!(
            check_root(&dotdot, &parents).is_err(),
            "traversal out of the parent"
        );
        assert!(matches!(
            check_root(base.join("allowed/missing").to_str().unwrap(), &parents),
            Err(ProxyError::BadRequest(_))
        ));
        #[cfg(unix)]
        {
            let link = inside.join("escape");
            let _ = std::os::unix::fs::symlink(&outside, &link);
            assert!(
                matches!(
                    check_root(link.to_str().unwrap(), &parents),
                    Err(ProxyError::PermissionDenied(_))
                ),
                "CWE-59"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn the_file_tools_read_inside_the_session_folder_only() {
        use crate::{FailureMemory, ToolCache, ToolExecuteRequest, Verifier};
        use nexus_airlock::Airlock;
        use nexus_store::NexusStore;
        use std::sync::Arc;
        let base = std::env::temp_dir().join(format!("nexus-roots-exec-{}", std::process::id()));
        let dir = base.join("ws");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("hello.txt"), "inside the workspace").unwrap();
        std::fs::write(base.join("secret.txt"), "outside").unwrap();
        roots()
            .write()
            .unwrap()
            .insert("ws-session".into(), dir.canonicalize().unwrap());
        let run = |session: &str, path: &str| {
            let req: ToolExecuteRequest = serde_json::from_value(json!({
                "tool_name": "filesystem:read_file", "session_id": session, "args": { "path": path },
            }))
            .unwrap();
            crate::execute_tool_pipeline(
                req,
                &Arc::new(NexusStore::open_in_memory().unwrap()),
                &Arc::new(Airlock::with_threshold(250)),
                &Arc::new(ToolCache::new()),
                &Arc::new(FailureMemory::new()),
                &Arc::new(Verifier::new()),
            )
        };
        let ok = run("ws-session", "hello.txt");
        assert!(ok.success, "{ok:?}");
        assert!(ok.summary.contains("inside the workspace"));
        assert!(!run("ws-session", "../secret.txt").success, "CWE-22");
        assert!(
            !run("ws-session", base.join("secret.txt").to_str().unwrap()).success,
            "absolute path outside"
        );
        roots().write().unwrap().remove("ws-session");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn session_ids_are_checked() {
        assert!(valid_session_id("chat-1:workspace"));
        assert!(!valid_session_id(""));
        assert!(!valid_session_id("a/b"));
        assert!(!valid_session_id(&"x".repeat(129)));
    }
}
