//! File: crates/nexus-runtime/src/library_routes.rs
//!
//! Purpose: HTTP API of the **open library** (crate `nexus-library`, KNOW-15..21): live search of public books,
//! papers and datasets (Internet Archive, arXiv, Hugging Face, Zenodo, GitHub, Europe PMC, Project Gutenberg)
//! with each item's licence and what it allows, hand-picked or rule-based downloads, and teaching downloaded items
//! into a catdb database. The desktop's Library card calls these routes. Design: docs/features/open-library.md.
//!
//! Routes (management prefix `/v1/nexus/library/`, so every one needs the management token and a local origin):
//! - `GET  /v1/nexus/library/config`: the library switches (works while off).
//! - `POST /v1/nexus/library/config`: replace them (validated).
//! - `GET  /v1/nexus/library/sources`: each source's access kind, pacing, terms page and date checked.
//! - `GET  /v1/nexus/library/items`: items in the library (licence, files, catdb categories taught).
//! - `POST /v1/nexus/library/op` `{op, ...}`, `op` one of `search`, `preview`, `get`, `learn`, `forget`, `auto`.
//!
//! Inputs: JSON from the owner's desktop app, CLI or agents (management token). Outputs: JSON; fixed error codes.
//!
//! Security controls:
//! - Deny by default (NIST AC-3, CM-7): network operations need `library.json` `enabled: true` AND offline mode off
//!   (409 `disabled` / `offline_mode`); `learn` needs catdb on and an existing database.
//! - CWE-306: routes live under a management prefix in server.rs. CWE-20: `deny_unknown_fields`, bounded strings.
//! - CWE-345: `get` and `auto` always start from the source's own record (`Library::lookup`), never from an item a
//!   caller sends, so nobody can claim a better licence or slip in a file link of their own.
//! - CWE-918 / CWE-400: all fetching goes through `nexus-library` → `nexus-sitelearn` (HTTPS only, public addresses
//!   only, per-source host lists, robots.txt for files, per-source pacing, byte caps, timeouts).
//! - CWE-209: errors are fixed codes. NIST AU-2: the library's own ledger records every search, download, refusal
//!   and lesson.
//! - Public SQL (`nexus-library sql`) is CLI-only for now: the runtime is built without the `public-sql` feature so
//!   it carries no MySQL client (KNOW-20b).
//!
//! Dependencies: axum, serde, serde_json, tokio, nexus-library, nexus-catdb.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use nexus_library::auto::AutoRule;
use nexus_library::client::{Library, LibraryConfig};
use nexus_library::licence::UsePolicy;
use nexus_library::terms::TermsRegistry;

use crate::server::RuntimeAppState;

/// Config file name inside the library folder.
pub const CONFIG_FILE: &str = "library.json";
/// Largest accepted `library.json`, bytes.
const MAX_CONFIG_BYTES: usize = 8 * 1024;
/// Longest accepted query / id / name strings.
const MAX_TEXT: usize = 300;

/// The library folder of this runtime.
pub fn library_dir(models_dir: &Path) -> PathBuf {
    models_dir.join(".nexus-library")
}

/// The switches of the open library (`<models>/.nexus-library/library.json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LibraryRuntimeConfig {
    /// Master switch for everything that goes to the network (default off).
    #[serde(default)]
    pub enabled: bool,
    /// The owner's use is non-commercial: items under `-NC` licences may be taught.
    #[serde(default)]
    pub non_commercial: bool,
    /// The owner accepts share-alike duties (`-SA`, GPL, ODbL) for what they build and share.
    #[serde(default)]
    pub accept_share_alike: bool,
    /// Project Gutenberg mirror template with `{id}` and `{file}`; none = Gutenberg items list no files.
    #[serde(default)]
    pub gutenberg_mirror: Option<String>,
    /// Use the system HTTPS proxy.
    #[serde(default)]
    pub use_system_proxy: bool,
}

fn config_path(models_dir: &Path) -> PathBuf {
    library_dir(models_dir).join(CONFIG_FILE)
}

/// Reads `library.json`; missing = defaults (off).
pub fn load_config(models_dir: &Path) -> Result<LibraryRuntimeConfig, &'static str> {
    match std::fs::read(config_path(models_dir)) {
        Ok(b) if b.len() <= MAX_CONFIG_BYTES => {
            serde_json::from_slice(&b).map_err(|_| "bad_config")
        }
        Ok(_) => Err("bad_config"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(LibraryRuntimeConfig::default()),
        Err(_) => Err("io"),
    }
}

fn ensure_dir(dir: &Path) -> Result<(), &'static str> {
    std::fs::create_dir_all(dir).map_err(|_| "io")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // SECURITY: downloads and the ledger are the owner's private data (NIST AC-3).
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(|_| "io")?;
    }
    Ok(())
}

fn save_config(models_dir: &Path, cfg: &LibraryRuntimeConfig) -> Result<(), &'static str> {
    let dir = library_dir(models_dir);
    ensure_dir(&dir)?;
    let tmp = dir.join(format!(".{CONFIG_FILE}.{}.tmp", std::process::id()));
    std::fs::write(&tmp, serde_json::to_vec_pretty(cfg).map_err(|_| "encode")?)
        .map_err(|_| "io")?;
    std::fs::rename(&tmp, dir.join(CONFIG_FILE)).map_err(|_| {
        let _ = std::fs::remove_file(&tmp);
        "io"
    })
}

fn library_config(models_dir: &Path, cfg: &LibraryRuntimeConfig) -> LibraryConfig {
    let mut c = LibraryConfig::new(library_dir(models_dir).join("store"));
    c.use_system_proxy = cfg.use_system_proxy;
    c.gutenberg_mirror = cfg.gutenberg_mirror.clone();
    c.policy = UsePolicy {
        non_commercial: cfg.non_commercial,
        accept_share_alike: cfg.accept_share_alike,
        personal_or_research: true,
    };
    c
}

/// One library per settings, kept so per-source pacing and robots.txt answers last across requests.
static LIBRARY: tokio::sync::Mutex<Option<(LibraryRuntimeConfig, Arc<Library>)>> =
    tokio::sync::Mutex::const_new(None);

async fn library(
    models_dir: &Path,
    cfg: &LibraryRuntimeConfig,
) -> Result<Arc<Library>, &'static str> {
    let mut slot = LIBRARY.lock().await;
    if let Some((c, lib)) = slot.as_ref() {
        if c == cfg {
            return Ok(Arc::clone(lib));
        }
    }
    ensure_dir(&library_dir(models_dir))?;
    let lib = Arc::new(Library::open(library_config(models_dir, cfg)).map_err(|e| e.0)?);
    *slot = Some((cfg.clone(), Arc::clone(&lib)));
    Ok(lib)
}

fn status_of(code: &str) -> StatusCode {
    match code {
        "disabled" | "offline_mode" | "catdb_disabled" => StatusCode::CONFLICT,
        "not_found" => StatusCode::NOT_FOUND,
        "licence_forbids_download"
        | "licence_forbids_training"
        | "robots_disallow"
        | "access_denied" => StatusCode::FORBIDDEN,
        "rate_limited" => StatusCode::TOO_MANY_REQUESTS,
        "timeout"
        | "fetch_failed"
        | "bad_answer"
        | "redirect_not_allowed"
        | "bad_content_type"
        | "too_large" => StatusCode::BAD_GATEWAY,
        "io" | "store_io" | "encode" | "catdb_error" | "internal" => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
        _ => StatusCode::BAD_REQUEST,
    }
}

fn err(code: &str) -> Response {
    (status_of(code), Json(json!({"ok": false, "error": code}))).into_response()
}

/// `GET /v1/nexus/library/config`.
pub async fn handle_config_get(State(state): State<Arc<RuntimeAppState>>) -> Response {
    match load_config(&state.models_dir) {
        Ok(c) => Json(json!({"ok": true, "config": c})).into_response(),
        Err(e) => err(e),
    }
}

/// `POST /v1/nexus/library/config` (the whole config).
pub async fn handle_config_post(
    State(state): State<Arc<RuntimeAppState>>,
    body: Result<Json<LibraryRuntimeConfig>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(cfg)) = body else {
        return err("bad_request");
    };
    // SECURITY: validate the mirror the same way the library will before saving it (CWE-918).
    if let Some(m) = &cfg.gutenberg_mirror {
        if m.len() > MAX_TEXT || !nexus_library::connectors::gutenberg::mirror_ok(m) {
            return err("bad_mirror");
        }
    }
    match save_config(&state.models_dir, &cfg) {
        Ok(()) => {
            tracing::info!(
                enabled = cfg.enabled,
                non_commercial = cfg.non_commercial,
                accept_share_alike = cfg.accept_share_alike,
                "library config changed"
            );
            Json(json!({"ok": true, "config": cfg})).into_response()
        }
        Err(e) => err(e),
    }
}

/// `GET /v1/nexus/library/sources`: the bundled terms record (fetches nothing).
pub async fn handle_sources() -> Response {
    match TermsRegistry::bundled() {
        Ok(t) => Json(json!({"ok": true, "terms": t})).into_response(),
        Err(e) => err(e.0),
    }
}

/// `GET /v1/nexus/library/items`: what the library holds (fetches nothing; works while off).
pub async fn handle_items(State(state): State<Arc<RuntimeAppState>>) -> Response {
    let dir = library_dir(&state.models_dir).join("store");
    if !dir.is_dir() {
        return Json(json!({"ok": true, "items": []})).into_response();
    }
    match nexus_library::store::Store::open(&dir) {
        Ok(s) => Json(json!({"ok": true, "items": s.list()})).into_response(),
        Err(e) => err(e.0),
    }
}

/// Body of `POST /v1/nexus/library/op`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpRequest {
    pub op: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub page: Option<u32>,
    #[serde(default)]
    pub per_page: Option<u32>,
    #[serde(default)]
    pub language: Option<String>,
    /// `get`: file names (default all listed files).
    #[serde(default)]
    pub files: Vec<String>,
    /// `learn` / `auto`: catdb database name and category path.
    #[serde(default)]
    pub catdb: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    /// `auto`: the rule and whether to only plan.
    #[serde(default)]
    pub rule: Option<AutoRule>,
    #[serde(default)]
    pub dry_run: bool,
}

fn too_long(r: &OpRequest) -> bool {
    [&r.op, &r.source, &r.id, &r.query]
        .iter()
        .any(|s| s.len() > MAX_TEXT)
        || r.language.as_ref().is_some_and(|s| s.len() > 16)
        || r.files.len() > nexus_library::MAX_FILES_PER_ITEM
        || r.files.iter().any(|f| f.len() > MAX_TEXT)
        || r.category.as_ref().is_some_and(|s| s.len() > MAX_TEXT)
}

/// Opens catdb database `name` for teaching; catdb must be on and the database must exist.
fn open_catdb(
    state: &RuntimeAppState,
    name: Option<&str>,
) -> Result<nexus_catdb::db::CatDb, &'static str> {
    if !crate::catdb_routes::load_config(&state.models_dir)
        .map_err(|e| e.0)?
        .enabled
    {
        return Err("catdb_disabled");
    }
    let name = name.ok_or("bad_request")?;
    crate::catdb_routes::open_existing(&state.models_dir, name).map_err(|e| e.0)
}

/// `POST /v1/nexus/library/op`.
pub async fn handle_op(
    State(state): State<Arc<RuntimeAppState>>,
    body: Result<Json<OpRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(req)) = body else {
        return err("bad_request");
    };
    if too_long(&req) {
        return err("bad_request");
    }
    let cfg = match load_config(&state.models_dir) {
        Ok(c) => c,
        Err(e) => return err(e),
    };
    // `forget`, `learn` and `stats` touch only local files; everything else may reach the network.
    if !matches!(req.op.as_str(), "forget" | "learn" | "stats") {
        if !cfg.enabled {
            return err("disabled");
        }
        // SECURITY: offline mode means no outbound fetches at all (NIST SC-7).
        if crate::remote_records::offline_mode(&state).await {
            return err("offline_mode");
        }
    }
    let lib = match library(&state.models_dir, &cfg).await {
        Ok(l) => l,
        Err(e) => return err(e),
    };
    match run_op(&state, &lib, req).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => err(e),
    }
}

async fn run_op(
    state: &RuntimeAppState,
    lib: &Library,
    req: OpRequest,
) -> Result<Value, &'static str> {
    match req.op.as_str() {
        "search" => {
            let out = lib
                .search(
                    &req.source,
                    &req.query,
                    req.page.unwrap_or(1),
                    req.per_page.unwrap_or(10),
                    req.language.as_deref(),
                )
                .await
                .map_err(|e| e.0)?;
            Ok(json!({"ok": true, "search": out}))
        }
        "preview" => {
            let row = lib.lookup(&req.source, &req.id).await.map_err(|e| e.0)?;
            Ok(json!({"ok": true, "row": row}))
        }
        "get" => {
            // SECURITY: start from the source's own record, never a caller-made item (CWE-345).
            let item = lib
                .lookup(&req.source, &req.id)
                .await
                .map_err(|e| e.0)?
                .item;
            let rec = lib
                .download(&item, &req.files, "hand-picked")
                .await
                .map_err(|e| e.0)?;
            Ok(json!({"ok": true, "record": rec}))
        }
        "learn" => {
            let mut rec = lib.store.load(&req.source, &req.id).map_err(|e| e.0)?;
            lib.refresh_uses(&mut rec).map_err(|e| e.0)?;
            let category = req.category.as_deref().ok_or("bad_request")?;
            let mut db = open_catdb(state, req.catdb.as_deref())?;
            let conv = crate::doc_convert::catdb_hook();
            let r =
                nexus_library::learn::learn(&lib.store, &mut rec, &mut db, category, conv.as_ref())
                    .map_err(|e| e.0)?;
            Ok(json!({"ok": true, "learn": r}))
        }
        "forget" => {
            lib.store.forget(&req.source, &req.id).map_err(|e| e.0)?;
            Ok(json!({"ok": true}))
        }
        "stats" => {
            let items = lib.store.list();
            let files: usize = items.iter().map(|r| r.files.len()).sum();
            let bytes: u64 = items
                .iter()
                .flat_map(|r| r.files.iter())
                .map(|f| f.bytes)
                .sum();
            let taught = items.iter().filter(|r| !r.taught.is_empty()).count();
            Ok(
                json!({"ok": true, "stats": {"items": items.len(), "files": files, "bytes": bytes, "taught_items": taught}}),
            )
        }
        "auto" => {
            let rule = req.rule.ok_or("bad_request")?;
            // Check the catdb target before any download, so a bad name costs no traffic.
            let mut db = match (&req.catdb, req.dry_run) {
                (Some(name), false) => Some(open_catdb(state, Some(name))?),
                _ => None,
            };
            let report = nexus_library::auto::run(lib, &rule, req.dry_run)
                .await
                .map_err(|e| e.0)?;
            let mut learned = Vec::new();
            if let (Some(db), Some(category)) = (db.as_mut(), req.category.as_deref()) {
                let conv = crate::doc_convert::catdb_hook();
                for key in &report.downloaded {
                    let Some((source, id)) = key.split_once(':') else {
                        continue;
                    };
                    let outcome = match lib.store.load(source, id) {
                        Ok(mut rec) => match lib.refresh_uses(&mut rec) {
                            Ok(()) => nexus_library::learn::learn(&lib.store, &mut rec, db, category, conv.as_ref())
                                .map(|l| json!({"key": key, "new_passages": l.new_passages, "skipped": l.skipped}))
                                .unwrap_or_else(|e| json!({"key": key, "error": e.0})),
                            Err(e) => json!({"key": key, "error": e.0}),
                        },
                        Err(e) => json!({"key": key, "error": e.0}),
                    };
                    learned.push(outcome);
                }
            }
            Ok(json!({"ok": true, "auto": report, "learned": learned}))
        }
        _ => Err("bad_op"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_defaults_off_and_refuses_unknown_keys() {
        let c: LibraryRuntimeConfig = serde_json::from_str("{}").unwrap();
        assert!(!c.enabled && !c.non_commercial && !c.accept_share_alike);
        assert!(serde_json::from_str::<LibraryRuntimeConfig>(
            r#"{"enabled":true,"allow_private":true}"#
        )
        .is_err());
    }

    #[test]
    fn missing_config_file_is_off() {
        let dir = std::env::temp_dir().join(format!("nexus-library-routes-{}", std::process::id()));
        assert_eq!(load_config(&dir).unwrap(), LibraryRuntimeConfig::default());
        std::fs::create_dir_all(library_dir(&dir)).unwrap();
        std::fs::write(config_path(&dir), vec![b' '; MAX_CONFIG_BYTES + 1]).unwrap();
        assert_eq!(load_config(&dir).unwrap_err(), "bad_config");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn op_bodies_are_bounded() {
        let ok: OpRequest =
            serde_json::from_str(r#"{"op":"search","source":"zenodo","query":"water"}"#).unwrap();
        assert!(!too_long(&ok));
        let long: OpRequest =
            serde_json::from_value(json!({"op": "search", "query": "x".repeat(MAX_TEXT + 1)}))
                .unwrap();
        assert!(too_long(&long));
        // A caller cannot hand in an item with its own licence or links.
        assert!(serde_json::from_str::<OpRequest>(
            r#"{"op":"get","item":{"licence_raw":"CC0-1.0"}}"#
        )
        .is_err());
    }

    #[test]
    fn errors_map_to_fixed_statuses() {
        assert_eq!(status_of("disabled"), StatusCode::CONFLICT);
        assert_eq!(status_of("licence_forbids_download"), StatusCode::FORBIDDEN);
        assert_eq!(status_of("rate_limited"), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(status_of("bad_op"), StatusCode::BAD_REQUEST);
    }
}
