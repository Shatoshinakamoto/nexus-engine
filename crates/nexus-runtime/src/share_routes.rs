//! File: crates/nexus-runtime/src/share_routes.rs
//!
//! Security summary: CWE-306, CWE-20, CWE-22, CWE-89, CWE-345, CWE-770, NIST AC-3, NIST AU-2 (details below).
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
//! - `GET  /v1/nexus/swarm/share/search?q=&kind=&category=&tag=&mature=&limit=&offset=`: listings in the local
//!   index `swarm/share/index.sqlite` (CSH-10); seeded and installed packages are listed there automatically.
//! - `GET  /v1/nexus/swarm/share/manifest?cid=`: the signed manifest text of one listing or installed item (preview,
//!   fetch and use).
//! - `POST /v1/nexus/swarm/share/list` `{"manifest": "..."}`: add a listing the person was handed.
//! - `POST /v1/nexus/swarm/share/pack` [`PackRequest`]: the publish wizard (CSH-10). With `"dry_run": true` it answers
//!   what would be published and what would be removed; otherwise it redacts, signs and writes the package to
//!   `swarm/share/packages/<name>-<version>/`. Nothing is seeded or sent: that is the separate seed step.
//!
//! Inputs/outputs and trust boundaries: the request bodies (untrusted, from the owner's app with the management
//! token), package folders (local), manifests and blocks from peers (untrusted until verified).
//!
//! Security controls:
//! - Access (NIST AC-3, CWE-306): the routes are in the management families (token + no cross-origin); seeding and
//!   fetching from peers work only while the swarm runs with `share_community` on. Searching the local index, listing
//!   and packing use local files only and work without it.
//! - Revocations (CSH-18): revoked items are not fetched, seeded or listed (share_hub).
//! - Input validation (CWE-20, CWE-22): a package is named by a plain folder name (letters, digits, `.`, `_`, `-`,
//!   at most 100, no leading dot) inside the fixed packages folder; symbolic links are refused (CWE-59); manifests
//!   are capped at 256 KiB and verified (signature, canonical form) before anything else; the install folder is
//!   named by the manifest's own CID, never by a peer.
//! - Integrity (CWE-345): seeding checks that the CAR's root equals the signed root; fetching verifies every block
//!   and re-checks the install against the manifest (see share_node).
//! - Packing (CWE-22, CWE-59, CWE-200): the source must be an absolute, real folder that is not the file system root,
//!   the home folder or above it, and does not overlap the publisher keys or the share folder; answers carry file names,
//!   rule names and line numbers, never file text.
//! - Resource limits (CWE-770): one fetch and one pack at a time; store cap from share_node.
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

/// The swarm folder that holds the share folders, whether or not the swarm runs.
pub(crate) fn share_dir() -> Option<PathBuf> {
    crate::swarm_node::community()
        .map(|(_, _, d)| d)
        .or_else(crate::share_ipfs::swarm_dir)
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
pub(crate) fn list_dirs(dir: &Path) -> Vec<String> {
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
    let node = crate::swarm_node::community();
    // The folders are shown with the swarm off too: packing, hub and IPFS downloads work without it.
    let Some(swarm_dir) = share_dir() else {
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
        "running": node.is_some(),
        "store_bytes": node.as_ref().map_or(0, |(_, store, _)| store.used_bytes()),
        "store_cap": node.as_ref().map_or_else(|| crate::share_keep::cap_bytes(&swarm_dir), |(_, store, _)| store.max_bytes()),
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

/// Refuses a package folder whose signed manifest or publisher was revoked.
fn revoked_folder(swarm_dir: &Path, dir: &Path) -> Result<nexus_share::manifest::Manifest, String> {
    let mb = std::fs::read(dir.join("manifest.json")).map_err(|_| "no_manifest")?;
    let v = nexus_share::manifest::verify_bytes(&mb, nexus_pq_sign::hybrid::Policy::from_env())?;
    crate::share_hub::check_revoked(swarm_dir, &v.manifest_cid.to_string(), &v.publisher_key)?;
    Ok(v.manifest)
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
    let r = tokio::task::spawn_blocking(move || {
        // SECURITY: a revoked package is not offered to others (CSH-18).
        let r = revoked_folder(&swarm_dir, &dir)
            // CSH-52: items that nobody asked for lately make room.
            .and_then(|m| crate::share_keep::room_for(&swarm_dir, &store, &m))
            .and_then(|()| seed_checked(store.as_ref(), &dir));
        if r.is_ok() {
            // CSH-10: list what this node seeds so it shows in the desktop's search (best effort).
            if let Ok(mb) = std::fs::read(dir.join("manifest.json")) {
                let _ = index_add(&swarm_dir, &mb);
            }
        }
        r
    })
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
pub async fn handle_fetch(
    axum::extract::State(state): axum::extract::State<
        std::sync::Arc<crate::server::RuntimeAppState>,
    >,
    Json(req): Json<FetchRequest>,
) -> Response {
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
    // SECURITY: items the hub authority revoked are refused (CSH-18).
    let offline = crate::remote_records::offline_mode(&state).await;
    if let Err(e) = crate::share_hub::check_revoked_fresh(
        &swarm_dir,
        &v.manifest_cid.to_string(),
        &v.publisher_key,
        offline,
    )
    .await
    {
        return err(StatusCode::UNPROCESSABLE_ENTITY, &e);
    }
    // SECURITY: one fetch at a time (CWE-770).
    if BUSY.swap(true, Ordering::SeqCst) {
        return err(StatusCode::TOO_MANY_REQUESTS, "a fetch is already running");
    }
    let cid = v.manifest_cid.to_string();
    // SECURITY: the folder is named by the manifest's own CID (base32 text), never by peer data (CWE-22).
    let to = share_root(&swarm_dir).join("installed").join(&cid);
    record("share-fetch-started");
    set_last(json!({"state": "running", "manifest_cid": cid}));
    let listed = bytes.clone();
    tokio::spawn(async move {
        if let Some(p) = to.parent() {
            let _ = std::fs::create_dir_all(p);
        }
        // CSH-52: room first; the blocks of this download stay until it is complete.
        let loading = crate::share_keep::Loading::start(&v.manifest.root_cid);
        let limits = nexus_share::licence::limits_for(&v.manifest);
        let (dir, st) = (swarm_dir.clone(), std::sync::Arc::clone(&store));
        let room = tokio::task::spawn_blocking(move || {
            crate::share_keep::room_for(&dir, &st, &v.manifest)
        })
        .await
        .unwrap_or_else(|_| Err("join_failed".into()));
        let r = match room {
            Ok(()) => {
                // CSH-22: `limits` are sized from the signed file sizes (large models).
                let wait = Duration::from_secs(10);
                share_node::fetch_package(&net, store, bytes, to, policy, limits, wait).await
            }
            Err(e) => Err(e),
        };
        drop(loading);
        match r {
            Ok(o) => {
                // CSH-10: an installed package is listed locally (best effort).
                let dir = swarm_dir.clone();
                let _ = tokio::task::spawn_blocking(move || index_add(&dir, &listed)).await;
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

/// The local listing index of a swarm state folder (`swarm/share/index.sqlite`): every package this node seeded,
/// installed or was handed (CSH-10 browse and search).
pub fn index_path(swarm_dir: &Path) -> PathBuf {
    share_root(swarm_dir).join("index.sqlite")
}

/// Adds signed manifest bytes to the local index; best effort (a failure only means the package is not listed).
///
/// # Security
/// `Index::add` verifies the signature and canonical form again before storing (CWE-345).
pub fn index_add(swarm_dir: &Path, bytes: &[u8]) -> Result<Value, String> {
    let v = nexus_share::manifest::verify_bytes(bytes, nexus_pq_sign::hybrid::Policy::from_env())?;
    // CSH-46: every way to install an item ends here, so this is where its signed manifest is kept with it. It does
    // nothing for an item that is only listed. Best effort, like the listing itself.
    let _ = crate::share_installed::keep_manifest(swarm_dir, bytes);
    // SECURITY: a revoked item is not listed again (CSH-18).
    crate::share_hub::check_revoked(swarm_dir, &v.manifest_cid.to_string(), &v.publisher_key)?;
    std::fs::create_dir_all(share_root(swarm_dir)).map_err(|_| "write_failed")?;
    let mut ix = nexus_share::index::Index::open(&index_path(swarm_dir))?;
    let r = ix.add(
        bytes,
        nexus_pq_sign::hybrid::Policy::from_env(),
        &nexus_share::publish::now_utc(),
    )?;
    serde_json::to_value(r).map_err(|_| "encode_failed".to_string())
}

/// Query of `GET /v1/nexus/swarm/share/search`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchParams {
    /// Search words (at most 200 characters).
    pub q: Option<String>,
    /// A package kind (`lora`, `quorum`, ...).
    pub kind: Option<String>,
    /// A top or full category (`adapters` or `adapters/sql`).
    pub category: Option<String>,
    pub tag: Option<String>,
    /// Show mature listings (the desktop passes the person's mature switch).
    pub mature: Option<bool>,
    /// 1 to 100 (default 50).
    pub limit: Option<u32>,
    pub offset: Option<u32>,
    /// An SPDX licence expression, matched exactly (CSH-45).
    pub licence: Option<String>,
    /// Largest package size in bytes.
    pub max_bytes: Option<u64>,
    /// Only the newest version per publisher and name (default true).
    pub latest: Option<bool>,
    /// Only listings that also carry a post-quantum signature.
    pub pq: Option<bool>,
    /// Only listings of this publisher key (64 lowercase hex).
    pub publisher: Option<String>,
    /// Smallest NEXUS Universal Score, 0 to 1000 (NBS-26).
    pub min_score: Option<u32>,
    /// A model type signature (`t2t`, `t2i`, ...): only models with a score for it.
    pub score_type: Option<String>,
    /// With `score_type`: smallest type score, 0 to 1000.
    pub min_type_score: Option<u32>,
    /// Only models whose score comes from network-verified results.
    pub bench_verified: Option<bool>,
    /// `newest` (default), `score`, `type`, `value` or `smallest` (CSH-32).
    pub sort: Option<String>,
    /// `mine`: only adapters whose base family or base file is among the models installed here (CSH-44).
    pub fits: Option<String>,
    /// Only listings that carry signed proof records (CSH-28).
    pub with_proof: Option<bool>,
    /// Only listings of the publishers this person trusts (CSH-54).
    pub trusted: Option<bool>,
}

/// Checks the search parameters and builds an index query.
///
/// # Security
/// Length caps and an allow-list for category and tag text (CWE-20); the index binds every value as a parameter
/// (CWE-89); the page size is capped (CWE-770).
pub fn search_query(p: &SearchParams) -> Result<nexus_share::index::Query, &'static str> {
    let short = |s: &Option<String>, max: usize| -> Result<Option<String>, &'static str> {
        match s.as_deref().map(str::trim) {
            None | Some("") => Ok(None),
            Some(t) if t.chars().count() > max || t.chars().any(char::is_control) => {
                Err("bad_text")
            }
            Some(t) => Ok(Some(t.to_string())),
        }
    };
    let word = |s: &Option<String>| -> Result<Option<String>, &'static str> {
        let v = short(s, 80)?;
        if let Some(t) = &v {
            if !t
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
            {
                return Err("bad_word");
            }
        }
        Ok(v)
    };
    let mut kind = match short(&p.kind, 32)? {
        None => None,
        Some(k) => Some(nexus_share::kinds::Kind::parse(&k).ok_or("bad_kind")?),
    };
    // CSH-44: "fits my models" is about adapters. The handler adds the families and file hashes of the installed
    // models; here only the word and the kind are checked.
    match short(&p.fits, 16)?.as_deref() {
        None => {}
        Some("mine") => match kind {
            None => kind = Some(nexus_share::kinds::Kind::Lora),
            Some(nexus_share::kinds::Kind::Lora) => {}
            Some(_) => return Err("bad_fits"),
        },
        Some(_) => return Err("bad_fits"),
    }
    // SECURITY: SPDX expression characters only (CWE-20); the index binds the value (CWE-89).
    let licence = short(&p.licence, 64)?;
    if licence.as_deref().is_some_and(|l| {
        !l.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+' | b'(' | b')' | b' ')
        })
    }) {
        return Err("bad_licence");
    }
    let publishers = match short(&p.publisher, 64)? {
        None => Vec::new(),
        Some(k)
            if k.len() == 64
                && k.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) =>
        {
            vec![k]
        }
        Some(_) => return Err("bad_publisher"),
    };
    let score = |v: Option<u32>| match v {
        Some(n) if n > 1000 => Err("bad_score"),
        other => Ok(other),
    };
    let score_type = word(&p.score_type)?;
    let min_type_score = score(p.min_type_score)?;
    use nexus_share::index::SortBy;
    let sort = match short(&p.sort, 16)?.as_deref() {
        None | Some("newest") => SortBy::Newest,
        Some("score") => SortBy::Universal,
        Some("type") => SortBy::TypeScore,
        Some("value") => SortBy::Value,
        Some("smallest") => SortBy::Smallest,
        Some(_) => return Err("bad_sort"),
    };
    // The index refuses these too; checking here gives the desktop one fixed code before the index is opened.
    if score_type.is_none() && (min_type_score.is_some() || sort == SortBy::TypeScore) {
        return Err("score_type_required");
    }
    Ok(nexus_share::index::Query {
        text: short(&p.q, 200)?,
        kind,
        category: word(&p.category)?,
        tag: word(&p.tag)?,
        licence,
        max_bytes: p.max_bytes,
        publishers,
        pq_only: p.pq.unwrap_or(false),
        include_mature: p.mature.unwrap_or(false),
        latest_only: p.latest.unwrap_or(true),
        min_universal: score(p.min_score)?,
        score_type,
        min_type_score,
        bench_verified: p.bench_verified.unwrap_or(false),
        with_proof: p.with_proof.unwrap_or(false),
        sort,
        limit: p.limit.unwrap_or(50).clamp(1, 100),
        offset: p.offset.unwrap_or(0).min(100_000),
        ..Default::default()
    })
}

/// `GET /v1/nexus/swarm/share/search` (management token): listings in the local index.
pub async fn handle_search(
    axum::extract::State(state): axum::extract::State<
        std::sync::Arc<crate::server::RuntimeAppState>,
    >,
    axum::extract::Query(p): axum::extract::Query<SearchParams>,
) -> Response {
    let mut q = match search_query(&p) {
        Ok(q) => q,
        Err(e) => return err(StatusCode::UNPROCESSABLE_ENTITY, e),
    };
    let mine = p.fits.as_deref().map(str::trim) == Some("mine");
    let trusted = p.trusted == Some(true);
    if trusted && !q.publishers.is_empty() {
        // One key or all trusted keys; both at once would silently drop one of the two.
        return err(StatusCode::UNPROCESSABLE_ENTITY, "bad_publisher");
    }
    let running = crate::swarm_node::community().is_some();
    let Some(swarm_dir) = share_dir() else {
        return Json(json!({"ok": true, "running": false, "listings": []})).into_response();
    };
    let models_dir = state.models_dir.clone();
    let r = tokio::task::spawn_blocking(move || {
        if mine {
            // CSH-44: the families and remembered file hashes of the models installed here.
            let (models, _) = crate::share_fit::my_models(&models_dir, &share_root(&swarm_dir));
            let (families, hashes) = crate::share_fit::my_filter(&models);
            // SECURITY: an empty filter would mean "no filter" to the index, so no models means no results
            // (fail closed), never every listing.
            if families.is_empty() && hashes.is_empty() {
                return Ok(json!([]));
            }
            q.families = families;
            q.base_sha256 = hashes;
        }
        if trusted {
            q.publishers = crate::share_publishers::trusted_keys(&swarm_dir)?;
            // SECURITY: nobody trusted means no results (fail closed); an empty filter would match every listing.
            if q.publishers.is_empty() {
                return Ok(json!([]));
            }
        }
        let path = index_path(&swarm_dir);
        if !path.exists() {
            return Ok(json!([]));
        }
        let rows = nexus_share::index::Index::open(&path)?.search(&q)?;
        let mut rows = serde_json::to_value(rows).map_err(|_| "index_unavailable")?;
        // ENW-21: embodied and NXDB packs show the replay score of the hub's commons instead of a second vote.
        // SECURITY: the score is the hub's own statement, so it is only attached to a listing whose SIGNED kind is
        // a pack kind and whose CID the hub named (CWE-345); it is display only.
        attach_commons(&mut rows, &crate::share_hub::commons_scores(&swarm_dir));
        Ok::<Value, String>(rows)
    })
    .await
    .unwrap_or_else(|_| Err("join_failed".into()));
    match r {
        Ok(l) => Json(json!({"ok": true, "running": running, "listings": l})).into_response(),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "index_unavailable"),
    }
}

/// Adds `commons` (the hub's embodied commons replay score) to search rows of the two pack kinds.
///
/// Security: a row gets a score only when its own signed kind is `embodied-pack` or `nxdb-pack` and the hub named
/// its exact CID, so a hub cannot put a replay score on, say, a LoRA (CWE-345). Display only.
pub fn attach_commons(
    rows: &mut Value,
    commons: &std::collections::HashMap<String, nexus_share::hub::CommonsScore>,
) {
    if commons.is_empty() {
        return;
    }
    for row in rows.as_array_mut().into_iter().flatten() {
        let pack = matches!(row["kind"].as_str(), Some("embodied-pack" | "nxdb-pack"));
        let score = row["cid"].as_str().and_then(|c| commons.get(c));
        if let (true, Some(s)) = (pack, score) {
            row["commons"] = json!({"score": s.score, "ok_votes": s.ok_votes,
                "fail_votes": s.fail_votes, "warning": s.warning});
        }
    }
}

/// Query of `GET /v1/nexus/swarm/share/manifest`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestParams {
    /// The listing's manifest CID.
    pub cid: String,
}

/// The signed manifest text of one listed or installed CID and its README preview: the installed package's own README
/// when it is installed here, otherwise a page made from the signed fields. `Ok(None)` when the CID is neither.
///
/// # Security
/// The manifest is verified again before its fields are used (CWE-345); the install folder is named by the
/// canonical text of the parsed CID (CWE-22); `preview` caps the README and refuses links out of the package
/// (CWE-400, CWE-59); the text is rendered by the desktop's safe Markdown renderer (CWE-79).
pub fn listing_detail(
    swarm_dir: &Path,
    cid: &str,
) -> Result<Option<(String, nexus_share::preview::Preview)>, String> {
    let Some(crate::share_installed::Signed { v, bytes: b }) =
        crate::share_installed::signed_manifest(swarm_dir, cid)?
    else {
        return Ok(None);
    };
    let dir =
        crate::share_installed::installed_dir(&share_root(swarm_dir), &v.manifest_cid.to_string());
    let preview = if crate::share_installed::real_dir(&dir) {
        nexus_share::preview::preview(&v.manifest, &dir)?
    } else {
        // CSH-PC-3: a package this computer seeds (or has the blocks of) shows its real README before install.
        // The store is only opened when its folder exists: looking at a listing never creates it.
        let blocks = crate::share_node::store_dir(swarm_dir);
        let store = if blocks.is_dir() {
            crate::share_node::open_store(swarm_dir, crate::share_node::DEFAULT_STORE_BYTES).ok()
        } else {
            None
        };
        nexus_share::preview::from_blocks(
            &v.manifest,
            store
                .as_deref()
                .map(|s| s as &dyn nexus_share::blocks::Blocks),
        )
    };
    let text = String::from_utf8(b).map_err(|_| "not_utf8")?;
    Ok(Some((text, preview)))
}

/// `GET /v1/nexus/swarm/share/manifest?cid=` (management token): the signed manifest text of one listing and its
/// README preview, for the preview card and the fetch button.
pub async fn handle_manifest(
    axum::extract::Query(p): axum::extract::Query<ManifestParams>,
) -> Response {
    // SECURITY: a CID is checked by its own parser before use (CWE-20).
    if p.cid.len() > 120 || nexus_share::cid::Cid::parse(&p.cid).is_err() {
        return err(StatusCode::UNPROCESSABLE_ENTITY, "bad cid");
    }
    let Some(swarm_dir) = share_dir() else {
        return err(StatusCode::CONFLICT, "no settings folder");
    };
    let r = tokio::task::spawn_blocking(move || listing_detail(&swarm_dir, &p.cid))
        .await
        .unwrap_or_else(|_| Err("join_failed".into()));
    match r {
        Ok(Some((t, preview))) => {
            Json(json!({"ok": true, "manifest": t, "preview": preview})).into_response()
        }
        Ok(None) => err(StatusCode::NOT_FOUND, "not listed"),
        // SECURITY: a fixed message; index and file details stay in the runtime (CWE-209).
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "listing_unavailable"),
    }
}

/// `POST /v1/nexus/swarm/share/list` `{"manifest": "<signed manifest JSON>"}` (management token): adds a listing
/// someone handed the person (for example a manifest copied from a forum) to the local index.
pub async fn handle_list(Json(req): Json<FetchRequest>) -> Response {
    if req.manifest.len() > MAX_MANIFEST {
        return err(StatusCode::PAYLOAD_TOO_LARGE, "manifest too large");
    }
    let Some(swarm_dir) = share_dir() else {
        return err(StatusCode::CONFLICT, "no settings folder");
    };
    let r = tokio::task::spawn_blocking(move || index_add(&swarm_dir, req.manifest.as_bytes()))
        .await
        .unwrap_or_else(|_| Err("join_failed".into()));
    match r {
        Ok(v) => {
            record("share-listing-added");
            Json(json!({"ok": true, "added": v})).into_response()
        }
        Err(e) => err(StatusCode::UNPROCESSABLE_ENTITY, &e),
    }
}

/// Body of `POST /v1/nexus/swarm/share/pack`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackRequest {
    /// The folder to publish (absolute path on this computer). Empty only for a collection made from `items`.
    #[serde(default)]
    pub source: String,
    /// The members of a collection (CSH-53), each `<address> <optional note>`, instead of `source`.
    #[serde(default)]
    pub items: Vec<String>,
    /// Package kind (`skill`, `lora`, `quorum`, ...).
    pub kind: String,
    /// Package name (lowercase letters, digits, `-`; nexus-share checks it).
    pub name: String,
    /// `X.Y.Z`.
    pub version: String,
    pub title: String,
    pub summary: String,
    /// SPDX licence id.
    pub licence: String,
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub mature: bool,
    /// List the package without its bytes; needs `source_urls`.
    #[serde(default)]
    pub pointer_only: bool,
    #[serde(default)]
    pub source_urls: Vec<String>,
    /// Publish the cleaned copy when something was found (otherwise it is refused).
    #[serde(default)]
    pub apply_redaction: bool,
    /// Also sign with ML-DSA-65 (FIPS 204).
    #[serde(default)]
    pub hybrid: bool,
    /// Only report; write and sign nothing.
    #[serde(default)]
    pub dry_run: bool,
}

/// The publisher key folder: `NEXUS_SHARE_KEY_DIR`, otherwise `~/.nexus/share-keys` (the folder the `nexus-share`
/// examples and the IDE use, so one person has one publisher identity).
///
/// NEXUS Desktop sets the variable for the runtime it starts only when its data folder was chosen with
/// `--nexus-data-dir` (a portable copy or a test copy): such a copy keeps its own keys in
/// `<data folder>/share-keys` and never reads or writes the usual folder (PC finding 2026-12-22, CSH-PC-3b).
pub(crate) fn publisher_key_dir(home: Option<&Path>) -> Option<PathBuf> {
    key_dir_from(std::env::var_os("NEXUS_SHARE_KEY_DIR"), home)
}

/// [`publisher_key_dir`] for a given value of the variable (`None` or empty: not set).
fn key_dir_from(var: Option<std::ffi::OsString>, home: Option<&Path>) -> Option<PathBuf> {
    var.filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| home.map(|h| h.join(".nexus").join("share-keys")))
}

/// Checks the folder to publish and returns its real path.
///
/// # Errors
/// `source_not_absolute`, `source_not_found`, `source_is_link`, `source_too_wide`, `source_not_allowed`.
///
/// # Security
/// The real path (links in parents resolved) must be below, not at or above, the home folder and the file system
/// root, so a slip cannot publish everything (CWE-200); it must not overlap `private` folders (publisher keys, the
/// share folder), in either direction (CWE-22, CWE-59).
pub fn source_ok(
    source: &str,
    home: Option<&Path>,
    private: &[PathBuf],
) -> Result<PathBuf, String> {
    let p = Path::new(source);
    if source.len() > 4096 || source.contains('\0') || !p.is_absolute() {
        return Err("source_not_absolute".into());
    }
    let m = std::fs::symlink_metadata(p).map_err(|_| "source_not_found")?;
    if m.file_type().is_symlink() {
        return Err("source_is_link".into());
    }
    if !m.is_dir() {
        return Err("source_not_found".into());
    }
    let real = std::fs::canonicalize(p).map_err(|_| "source_not_found")?;
    if real.parent().is_none() {
        return Err("source_too_wide".into());
    }
    if let Some(h) = home.and_then(|h| std::fs::canonicalize(h).ok()) {
        if h.starts_with(&real) {
            return Err("source_too_wide".into());
        }
    }
    for x in private.iter().filter_map(|x| std::fs::canonicalize(x).ok()) {
        if real.starts_with(&x) || x.starts_with(&real) {
            return Err("source_not_allowed".into());
        }
    }
    Ok(real)
}

/// Writes the `collection.json` of a new collection into the private folder `to`.
///
/// # Errors
/// `bad_collection`, `not_listed`, `collection_in_collection`, `write_failed`.
///
/// # Security
/// Every member must be a verified listing on this computer, so that a slip of the keyboard is not signed (CWE-20). A
/// collection holds no other collection, so a reader never follows a chain (CWE-674).
fn write_collection(swarm_dir: &Path, items: &[String], to: &Path) -> Result<(), String> {
    use nexus_share::{collection, kinds::Kind};
    let members: Vec<_> = items.iter().map(|x| collection::parse_line(x)).collect();
    collection::check(&members)?;
    for m in &members {
        let s = crate::share_installed::signed_manifest(swarm_dir, &m.cid)?.ok_or("not_listed")?;
        if s.v.manifest.kind == Kind::Collection {
            return Err("collection_in_collection".into());
        }
    }
    std::fs::write(to.join(collection::FILE), collection::write(members)?)
        .map_err(|_| "write_failed".into())
}

/// Reviews or packs `req` into `<swarm_dir>/share/packages/<name>-<version>` with the publisher key in `key_dir`.
///
/// # Errors
/// `bad_kind`, `bad_package_name`, `package_exists`, [`source_ok`], [`write_collection`], `share_proof::check_source` and
/// nexus-share publish codes.
pub fn pack_checked(
    swarm_dir: &Path,
    key_dir: &Path,
    home: Option<&Path>,
    req: &PackRequest,
) -> Result<Value, String> {
    let root = share_root(swarm_dir);
    let kind = nexus_share::kinds::Kind::parse(&req.kind).ok_or("bad_kind")?;
    // Held to the end: the folder of a collection made from `items` is private and goes away with it.
    let made;
    let src = if req.items.is_empty() {
        source_ok(&req.source, home, &[key_dir.to_path_buf(), root.clone()])?
    } else {
        // SECURITY: one of the two, so that no part of a request is silently ignored.
        if kind != nexus_share::kinds::Kind::Collection || !req.source.is_empty() {
            return Err("bad_collection".into());
        }
        made = crate::share_installed::WorkDir::new(&root)?;
        write_collection(swarm_dir, &req.items, made.path())?;
        made.path().to_path_buf()
    };
    let o = nexus_share::publish::PackOptions {
        kind,
        name: req.name.clone(),
        version: req.version.clone(),
        title: req.title.clone(),
        summary: req.summary.clone(),
        licence: req.licence.clone(),
        categories: req.categories.clone(),
        tags: req.tags.clone(),
        readme: None,
        publisher: None,
        parent: None,
        pointer_only: req.pointer_only,
        source_urls: req.source_urls.clone(),
        mature: req.mature,
        apply_redaction: req.apply_redaction,
        created_at: String::new(),
    };
    // SECURITY: the folder name is built from checked text only (CWE-22).
    let folder = format!("{}-{}", req.name, req.version);
    if !plain_name(&folder) {
        return Err("bad_package_name".into());
    }
    let packages = root.join("packages");
    let out = packages.join(&folder);
    if out.exists() {
        return Err("package_exists".into());
    }
    // CSH-28: a proof record that a reader will refuse is not published; its publisher hears it now, also in the review.
    crate::share_proof::check_source(o.kind, &src)?;
    if req.dry_run {
        return Ok(json!({"review": nexus_share::publish::review(&src, &o)?, "package": folder}));
    }
    // Packed under a dot name, which the package list leaves out, then moved into place whole.
    let tmp = packages.join(format!(".packing-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let r = nexus_share::publish::pack(&src, &tmp, &o, key_dir, req.hybrid, false)?;
    if std::fs::rename(&tmp, &out).is_err() {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err("write_failed".into());
    }
    Ok(json!({"packed": r, "package": folder}))
}

static PACK_BUSY: AtomicBool = AtomicBool::new(false);

/// Holds the one-pack lock; dropping it frees the lock.
///
/// # Security
/// The job owns the guard, so the lock is freed when the job ends, also when it panics and also when the app
/// that asked has gone away in the meantime. A lock freed by the request handler would stay taken for good in
/// that last case, and nothing could be packed until the runtime is started again (CWE-667, CWE-400).
struct PackJob;

impl PackJob {
    /// Takes the lock; `None` when a pack is already running.
    fn begin() -> Option<Self> {
        if PACK_BUSY.swap(true, Ordering::SeqCst) {
            None
        } else {
            Some(Self)
        }
    }
}

impl Drop for PackJob {
    fn drop(&mut self) {
        PACK_BUSY.store(false, Ordering::SeqCst);
    }
}

/// `POST /v1/nexus/swarm/share/pack` (management token). Works with the swarm off: it only writes local files.
pub async fn handle_pack(Json(req): Json<PackRequest>) -> Response {
    let Some(swarm_dir) = crate::share_ipfs::swarm_dir() else {
        return err(StatusCode::CONFLICT, "no settings location");
    };
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let Some(keys) = publisher_key_dir(home.as_deref()) else {
        return err(StatusCode::CONFLICT, "no home folder for the publisher key");
    };
    // SECURITY: one pack at a time; hashing a large model uses a lot of disk (CWE-770).
    let Some(job) = PackJob::begin() else {
        return err(StatusCode::TOO_MANY_REQUESTS, "a pack is already running");
    };
    let dry = req.dry_run;
    let r = tokio::task::spawn_blocking(move || {
        // SECURITY: the lock is freed when this job ends, not when the request does (see `PackJob`).
        let _job = job;
        pack_checked(&swarm_dir, &keys, home.as_deref(), &req)
    })
    .await
    .unwrap_or_else(|_| Err("join_failed".into()));
    if !dry {
        record(if r.is_ok() {
            "share-packed"
        } else {
            "share-pack-refused"
        });
    }
    match r {
        Ok(mut v) => {
            v["ok"] = json!(true);
            Json(v).into_response()
        }
        Err(e) => err(StatusCode::UNPROCESSABLE_ENTITY, &e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn work(tag: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("nexus-share-routes-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::canonicalize(d).unwrap()
    }

    /// PC finding 2026-12-22 (CSH-PC-3b): a desktop copy with its own data folder names its own key folder; with
    /// nothing set, the usual folder (where people already have their keys) is used.
    #[test]
    fn the_key_folder_is_the_named_one_or_the_usual_one() {
        let home = Path::new("/home/u");
        let usual = Some(home.join(".nexus").join("share-keys"));
        assert_eq!(key_dir_from(None, Some(home)), usual);
        assert_eq!(key_dir_from(Some("".into()), Some(home)), usual);
        assert_eq!(
            key_dir_from(Some("/data/copy/share-keys".into()), Some(home)),
            Some(PathBuf::from("/data/copy/share-keys"))
        );
        // Named: no home folder is needed. Neither: no folder, so nothing is signed (fail closed).
        assert_eq!(
            key_dir_from(Some("/data/copy/share-keys".into()), None),
            Some(PathBuf::from("/data/copy/share-keys"))
        );
        assert_eq!(key_dir_from(None, None), None);
    }

    /// A separate key folder gets the new key; the usual folder is neither created nor changed.
    #[test]
    fn packing_with_a_separate_key_folder_leaves_the_usual_one_alone() {
        let w = work("keys");
        let home = w.join("home");
        let src = home.join("docs").join("persona");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("prompt.md"), "# Hi\n").unwrap();
        let swarm = home.join("swarm");
        std::fs::create_dir_all(share_root(&swarm)).unwrap();
        let req = |version: &str| -> PackRequest {
            serde_json::from_value(json!({
                "source": src.display().to_string(), "kind": "prompt", "name": "persona", "version": version,
                "title": "Persona", "summary": "Says hi.", "licence": "CC0-1.0"
            }))
            .unwrap()
        };
        let publisher = |v: &Value| v["packed"]["publisher_key"].as_str().unwrap().to_string();
        // The usual folder, as before: the key is made there on first use and used again afterwards.
        let usual = key_dir_from(None, Some(&home)).unwrap();
        let first = publisher(&pack_checked(&swarm, &usual, Some(&home), &req("1.0.0")).unwrap());
        let key_file = usual.join("share-ed25519.pk8");
        let before = std::fs::read(&key_file).unwrap();
        assert_eq!(
            publisher(&pack_checked(&swarm, &usual, Some(&home), &req("1.0.1")).unwrap()),
            first
        );
        // A copy with its own data folder: another key, in its folder; the usual key file is untouched.
        let own =
            key_dir_from(Some(w.join("copy").join("share-keys").into()), Some(&home)).unwrap();
        let second = publisher(&pack_checked(&swarm, &own, Some(&home), &req("2.0.0")).unwrap());
        assert_ne!(second, first);
        assert!(own.join("share-ed25519.pk8").is_file());
        assert_eq!(std::fs::read(&key_file).unwrap(), before);
        assert_eq!(std::fs::read_dir(&usual).unwrap().count(), 1);
        // The key folder of the copy cannot be published either.
        let mut bad = req("3.0.0");
        bad.source = own.display().to_string();
        assert_eq!(
            pack_checked(&swarm, &own, Some(&home), &bad).unwrap_err(),
            "source_not_allowed"
        );
        std::fs::remove_dir_all(&w).ok();
    }

    #[test]
    fn the_pack_lock_is_freed_when_the_job_ends_or_panics() {
        // The only test that takes this lock (the route itself is exercised by scripts/real gates).
        let job = PackJob::begin().expect("free at the start");
        assert!(PackJob::begin().is_none(), "one pack at a time");
        drop(job);
        let job = PackJob::begin().expect("free after the job ended");
        let r = std::thread::spawn(move || {
            let _job = job;
            panic!("the job failed");
        })
        .join();
        assert!(r.is_err());
        assert!(PackJob::begin().is_some(), "free after the job panicked");
    }

    #[test]
    fn publish_wizard_reviews_packs_and_refuses_unsafe_sources() {
        let w = work("pack");
        let home = w.join("home");
        let src = home.join("docs").join("persona");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("prompt.md"), "# Hi\nmail a.b@example.org\n").unwrap();
        let (swarm, keys) = (home.join("swarm"), home.join("keys"));
        std::fs::create_dir_all(share_root(&swarm)).unwrap();
        let req: PackRequest = serde_json::from_value(json!({
            "source": src.display().to_string(), "kind": "prompt", "name": "persona", "version": "1.0.0",
            "title": "Persona", "summary": "Says hi.", "licence": "CC0-1.0", "dry_run": true
        }))
        .unwrap();
        let run = |r: &PackRequest| pack_checked(&swarm, &keys, Some(&home), r);
        // Review: rule and line, no text; no key, no package.
        let v = run(&req).unwrap();
        assert_eq!(
            v["review"]["redaction"]["files"][0]["findings"][0]["line"],
            2
        );
        assert!(!v.to_string().contains("example.org") && !keys.exists());
        // Publishing needs the person's yes to the cleaned copy.
        let mut p = req.clone();
        p.dry_run = false;
        assert!(run(&p).unwrap_err().starts_with("secrets_found:1"));
        p.apply_redaction = true;
        let v = run(&p).unwrap();
        assert_eq!(v["package"], "persona-1.0.0");
        let dir = share_root(&swarm).join("packages");
        assert_eq!(list_dirs(&dir), vec!["persona-1.0.0".to_string()]);
        // The package seeds through the same check as any other.
        let store = nexus_share::blocks::DiskBlocks::open(&w.join("blocks"), 1 << 20).unwrap();
        seed_checked(&store, &dir.join("persona-1.0.0")).unwrap();
        assert_eq!(run(&p).unwrap_err(), "package_exists");
        // Unsafe sources and names.
        let with = |s: &Path| {
            let mut q = p.clone();
            q.source = s.display().to_string();
            q.version = "2.0.0".into();
            run(&q).unwrap_err()
        };
        assert_eq!(with(Path::new("docs/persona")), "source_not_absolute");
        assert_eq!(with(&home), "source_too_wide");
        assert_eq!(with(&w), "source_too_wide");
        assert_eq!(with(&keys), "source_not_allowed");
        assert_eq!(with(&share_root(&swarm)), "source_not_allowed");
        assert_eq!(with(&swarm), "source_not_allowed");
        assert_eq!(with(&home.join("nope")), "source_not_found");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&src, home.join("link")).unwrap();
            assert_eq!(with(&home.join("link")), "source_is_link");
        }
        for bad in ["../x", "a/b", ""] {
            let mut q = p.clone();
            q.name = bad.into();
            assert!(run(&q).is_err(), "{bad}");
        }
        let _ = std::fs::remove_dir_all(&w);
    }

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
    fn search_params_are_checked() {
        let ok = search_query(&SearchParams {
            q: Some(" sql adapter ".into()),
            kind: Some("lora".into()),
            category: Some("adapters/sql".into()),
            limit: Some(1000),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(ok.text.as_deref(), Some("sql adapter"));
        assert_eq!(ok.limit, 100);
        assert!(!ok.include_mature);
        let bad = |p: SearchParams| search_query(&p).unwrap_err();
        assert_eq!(
            bad(SearchParams {
                kind: Some("pickle".into()),
                ..Default::default()
            }),
            "bad_kind"
        );
        assert_eq!(
            bad(SearchParams {
                category: Some("a b".into()),
                ..Default::default()
            }),
            "bad_word"
        );
        assert_eq!(
            bad(SearchParams {
                q: Some("x\u{0}".into()),
                ..Default::default()
            }),
            "bad_text"
        );
        assert_eq!(
            bad(SearchParams {
                q: Some("x".repeat(201)),
                ..Default::default()
            }),
            "bad_text"
        );
        // CSH-45: every index filter the desktop can set is checked here first.
        let full = search_query(&SearchParams {
            licence: Some("MIT OR Apache-2.0".into()),
            max_bytes: Some(1 << 30),
            latest: Some(false),
            pq: Some(true),
            publisher: Some("ab".repeat(32)),
            min_score: Some(700),
            score_type: Some("t2t".into()),
            min_type_score: Some(650),
            bench_verified: Some(true),
            with_proof: Some(true),
            sort: Some("smallest".into()),
            fits: Some("mine".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(full.licence.as_deref(), Some("MIT OR Apache-2.0"));
        assert_eq!(full.max_bytes, Some(1 << 30));
        assert!(!full.latest_only && full.pq_only && full.bench_verified && full.with_proof);
        assert_eq!(full.publishers, vec!["ab".repeat(32)]);
        assert_eq!(
            (full.min_universal, full.min_type_score),
            (Some(700), Some(650))
        );
        assert_eq!(full.sort, nexus_share::index::SortBy::Smallest);
        // "Fits my models" is about adapters: the kind is set when it was left out.
        assert_eq!(full.kind, Some(nexus_share::kinds::Kind::Lora));
        // The defaults stay what they were: newest version only, no filters.
        let plain = search_query(&SearchParams::default()).unwrap();
        assert!(plain.latest_only && !plain.pq_only && plain.publishers.is_empty());
        assert_eq!(plain.sort, nexus_share::index::SortBy::Newest);
        for (p, code) in [
            (
                SearchParams {
                    licence: Some("MIT; DROP TABLE items".into()),
                    ..Default::default()
                },
                "bad_licence",
            ),
            (
                SearchParams {
                    licence: Some("x".repeat(65)),
                    ..Default::default()
                },
                "bad_text",
            ),
            (
                SearchParams {
                    publisher: Some("AB".repeat(32)),
                    ..Default::default()
                },
                "bad_publisher",
            ),
            (
                SearchParams {
                    publisher: Some("abc".into()),
                    ..Default::default()
                },
                "bad_publisher",
            ),
            (
                SearchParams {
                    min_score: Some(1001),
                    ..Default::default()
                },
                "bad_score",
            ),
            (
                SearchParams {
                    min_type_score: Some(5),
                    ..Default::default()
                },
                "score_type_required",
            ),
            (
                SearchParams {
                    sort: Some("type".into()),
                    ..Default::default()
                },
                "score_type_required",
            ),
            (
                SearchParams {
                    sort: Some("random()".into()),
                    ..Default::default()
                },
                "bad_sort",
            ),
            (
                SearchParams {
                    fits: Some("all".into()),
                    ..Default::default()
                },
                "bad_fits",
            ),
            (
                SearchParams {
                    fits: Some("mine".into()),
                    kind: Some("model".into()),
                    ..Default::default()
                },
                "bad_fits",
            ),
        ] {
            assert_eq!(bad(p), code);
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
