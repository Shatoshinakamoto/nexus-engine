//! File: crates/nexus-runtime/src/share_routes.rs
//!
//! Purpose: HTTP routes for community package seeding and fetching (community sharing hub plan row CSH-11; the
//! desktop Community tab CSH-10 and the `nexus share` CLI call them). They sit on top of `share_node` (CSH-12b) and
//! the running swarm node.
//!
//! Routes (all need the management token; POSTs refuse cross-origin calls):
//! - `GET  /v1/nexus/swarm/share/status`: whether community sharing runs, store use and cap, the package folders
//!   ready to seed, the installed packages and the last fetch result.
//! - `POST /v1/nexus/swarm/share/seed` `{"package": "<folder name>"}`: verify a packed package in
//!   `swarm/share/packages/<name>/` (signed `manifest.json` + `content.car` whose root is the signed root) and add
//!   its blocks to the seeding store.
//! - `POST /v1/nexus/swarm/share/fetch` `{"manifest": "<signed manifest JSON text>"}`: fetch the package from
//!   community seeders and install it into `swarm/share/installed/<manifest CID>/`; answers 202, the result shows
//!   in the status route.
//!
//! Inputs/outputs and trust boundaries: the request bodies (untrusted, from the owner's app with the management
//! token), package folders (local), manifests and blocks from peers (untrusted until verified).
//!
//! Security controls:
//! - Access (NIST AC-3, CWE-306): the routes are in the management families (token + no cross-origin); they work
//!   only while the swarm runs with `share_community` on.
//! - Input validation (CWE-20, CWE-22): a package is named by a plain folder name (letters, digits, `.`, `_`, `-`,
//!   at most 100, no leading dot) inside the fixed packages folder; symbolic links are refused (CWE-59); manifests
//!   are capped at 256 KiB and verified (signature, canonical form) before anything else; the install folder is
//!   named by the manifest's own CID, never by a peer.
//! - Integrity (CWE-345): seeding checks that the CAR's root equals the signed root; fetching verifies every block
//!   and re-checks the install against the manifest (see share_node).
//! - Resource limits (CWE-770): one fetch at a time; store cap from share_node.
//! - Audit (NIST AU-2, CWE-117): seed and fetch start/result are recorded as fixed-text security events.
//!
//! Dependencies: nexus-share, nexus-swarm (through share_node / swarm_node), axum, serde_json, tokio.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::share_node;

/// Largest manifest accepted in a fetch body (nexus-share `MAX_MANIFEST`).
const MAX_MANIFEST: usize = nexus_share::manifest::MAX_MANIFEST;

/// The community folder in a swarm state folder: `packages/` (ready to seed) and `installed/` (fetched).
pub fn share_root(swarm_dir: &Path) -> PathBuf {
    swarm_dir.join("share")
}

fn record(cause: &str) {
    crate::security_events::record(
        crate::security_events::EventKind::ExposureChange,
        "share",
        cause,
        "",
    );
}

fn last() -> &'static Mutex<Option<Value>> {
    static LAST: OnceLock<Mutex<Option<Value>>> = OnceLock::new();
    LAST.get_or_init(|| Mutex::new(None))
}

fn set_last(v: Value) {
    *last().lock().unwrap_or_else(|p| p.into_inner()) = Some(v);
}

fn err(code: StatusCode, e: &str) -> Response {
    (code, Json(json!({"ok": false, "error": e}))).into_response()
}

/// True for a plain folder name: `[A-Za-z0-9._-]`, 1 to 100 characters, not starting with a dot.
///
/// # Security
/// Allow-list (CWE-20); no separators or `..`, so the name cannot leave the packages folder (CWE-22).
pub fn plain_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 100
        && !n.starts_with('.')
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Sorted plain, non-link sub-folder names of `dir` (at most 1,000).
fn list_dirs(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .filter_map(|e| e.file_name().to_str().map(String::from))
        .filter(|n| plain_name(n))
        .take(1000)
        .collect();
    v.sort();
    v
}

/// `GET /v1/nexus/swarm/share/status` (management token).
pub async fn handle_status() -> Response {
    let last = last().lock().unwrap_or_else(|p| p.into_inner()).clone();
    let Some((_, store, swarm_dir)) = crate::swarm_node::community() else {
        return Json(json!({"ok": true, "running": false, "last": last})).into_response();
    };
    let root = share_root(&swarm_dir);
    let (packages, installed) = tokio::task::spawn_blocking(move || {
        (
            list_dirs(&root.join("packages")),
            list_dirs(&root.join("installed")),
        )
    })
    .await
    .unwrap_or_default();
    Json(json!({
        "ok": true,
        "running": true,
        "store_bytes": store.used_bytes(),
        "store_cap": share_node::DEFAULT_STORE_BYTES,
        "packages": packages,
        "installed": installed,
        "last": last,
    }))
    .into_response()
}

/// Body of `POST /v1/nexus/swarm/share/seed`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedRequest {
    /// A folder name in `swarm/share/packages/`.
    pub package: String,
}

/// Verifies the package folder `dir` and adds its blocks to `store`; returns `(root CID, blocks)`.
///
/// # Errors
/// `not_found`, `is_link`, manifest codes, `root_mismatch`, CAR and store codes.
pub fn seed_checked(
    store: &dyn nexus_share::blocks::Blocks,
    dir: &Path,
) -> Result<(String, usize), String> {
    // SECURITY: a real folder, not a link to somewhere else (CWE-59).
    let m = std::fs::symlink_metadata(dir).map_err(|_| "not_found")?;
    if !m.is_dir() {
        return Err(if m.file_type().is_symlink() {
            "is_link".into()
        } else {
            "not_found".into()
        });
    }
    let mb = std::fs::read(dir.join("manifest.json")).map_err(|_| "no_manifest")?;
    // SECURITY: only signed content is seeded; the CAR must hold exactly the signed root (CWE-345).
    let v = nexus_share::manifest::verify_bytes(&mb, nexus_pq_sign::hybrid::Policy::from_env())?;
    let (root, n) = share_node::seed_package(store, dir)?;
    if root != v.manifest.root_cid {
        return Err("root_mismatch".into());
    }
    Ok((root, n))
}

/// `POST /v1/nexus/swarm/share/seed` (management token).
pub async fn handle_seed(Json(req): Json<SeedRequest>) -> Response {
    if !plain_name(&req.package) {
        return err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "package must be a plain folder name",
        );
    }
    let Some((_, store, swarm_dir)) = crate::swarm_node::community() else {
        return err(StatusCode::CONFLICT, "community sharing is not running");
    };
    let dir = share_root(&swarm_dir).join("packages").join(&req.package);
    let r = tokio::task::spawn_blocking(move || seed_checked(store.as_ref(), &dir))
        .await
        .unwrap_or_else(|_| Err("join_failed".into()));
    match r {
        Ok((root, blocks)) => {
            record("share-seed");
            Json(json!({"ok": true, "root_cid": root, "blocks": blocks})).into_response()
        }
        Err(e) => {
            record("share-seed-refused");
            err(StatusCode::UNPROCESSABLE_ENTITY, &e)
        }
    }
}

/// Body of `POST /v1/nexus/swarm/share/fetch`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchRequest {
    /// The signed manifest, exactly as published (its bytes are what was signed).
    pub manifest: String,
}

static BUSY: AtomicBool = AtomicBool::new(false);

/// `POST /v1/nexus/swarm/share/fetch` (management token): answers 202 and fetches in the background.
pub async fn handle_fetch(Json(req): Json<FetchRequest>) -> Response {
    if req.manifest.len() > MAX_MANIFEST {
        return err(StatusCode::PAYLOAD_TOO_LARGE, "manifest too large");
    }
    let bytes = req.manifest.into_bytes();
    // SECURITY: verified before any network or disk use (CWE-345).
    let policy = nexus_pq_sign::hybrid::Policy::from_env();
    let v = match nexus_share::manifest::verify_bytes(&bytes, policy) {
        Ok(v) => v,
        Err(e) => return err(StatusCode::UNPROCESSABLE_ENTITY, &e),
    };
    let Some((net, store, swarm_dir)) = crate::swarm_node::community() else {
        return err(StatusCode::CONFLICT, "community sharing is not running");
    };
    // SECURITY: one fetch at a time (CWE-770).
    if BUSY.swap(true, Ordering::SeqCst) {
        return err(StatusCode::TOO_MANY_REQUESTS, "a fetch is already running");
    }
    let cid = v.manifest_cid.to_string();
    // SECURITY: the folder is named by the manifest's own CID (base32 text), never by peer data (CWE-22).
    let to = share_root(&swarm_dir).join("installed").join(&cid);
    record("share-fetch-started");
    set_last(json!({"state": "running", "manifest_cid": cid}));
    tokio::spawn(async move {
        if let Some(p) = to.parent() {
            let _ = std::fs::create_dir_all(p);
        }
        let r = share_node::fetch_package(
            &net,
            store,
            bytes,
            to,
            policy,
            nexus_share::publish::InstallLimits::default(),
            Duration::from_secs(10),
        )
        .await;
        match r {
            Ok(o) => {
                record("share-fetch-complete");
                set_last(json!({"state": "done", "result": o}));
            }
            Err(e) => {
                record("share-fetch-failed");
                set_last(json!({"state": "failed", "manifest_cid": cid, "error": e}));
            }
        }
        BUSY.store(false, Ordering::SeqCst);
    });
    (
        StatusCode::ACCEPTED,
        Json(json!({"ok": true, "started": true, "manifest_cid": v.manifest_cid.to_string()})),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_names_only() {
        for ok in ["pkg", "my-lora_1.0", "A.b-C"] {
            assert!(plain_name(ok), "{ok}");
        }
        for bad in [
            "",
            ".hidden",
            "..",
            "a/b",
            "a\\b",
            "c:x",
            "x y",
            &"a".repeat(101),
        ] {
            assert!(!plain_name(bad), "{bad}");
        }
    }

    #[test]
    fn seed_refuses_missing_and_unsigned() {
        let d = std::env::temp_dir().join(format!("share_routes_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("pkg")).unwrap();
        let store = nexus_share::blocks::MemBlocks::new(1 << 20);
        assert_eq!(
            seed_checked(&store, &d.join("absent")).unwrap_err(),
            "not_found"
        );
        assert_eq!(
            seed_checked(&store, &d.join("pkg")).unwrap_err(),
            "no_manifest"
        );
        std::fs::write(d.join("pkg/manifest.json"), b"{}").unwrap();
        assert!(seed_checked(&store, &d.join("pkg")).is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(d.join("pkg"), d.join("link")).unwrap();
            assert_eq!(
                seed_checked(&store, &d.join("link")).unwrap_err(),
                "is_link"
            );
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}
