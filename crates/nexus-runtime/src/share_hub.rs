//! File: crates/nexus-runtime/src/share_hub.rs
//!
//! Security summary: CWE-306, CWE-918, CWE-522, CWE-345, CWE-294, CWE-400, CWE-636, NIST AC-3, NIST SC-7, NIST AU-2.
//!
//! Purpose: connects this computer to a community hub (plan rows CSH-10 and CSH-18): a P2P-AI gateway with
//! `GATEWAY_HUB=on`. Listings of the hub are pulled into the local index so the desktop can search them, a package
//! the hub mirrors can be downloaded from it, a package signed here can be listed on it, and the signed revocation
//! list of the federation's master is obeyed. A hub is optional: peers, IPFS and pasted manifests work without one.
//!
//! Routes (management token; POSTs refuse cross-origin calls):
//! - `GET  /v1/nexus/swarm/share/hub/status`: the settings (never the access key), last results, revocation state.
//! - `POST /v1/nexus/swarm/share/hub/settings` [`SettingsRequest`]: save, change or (with an empty `url`) remove them.
//! - `POST /v1/nexus/swarm/share/hub/sync` `{}`: 202; pulls new listings and the revocation list.
//! - `POST /v1/nexus/swarm/share/hub/fetch` `{"manifest": "..."}`: 202; downloads the mirrored package and installs it.
//! - `POST /v1/nexus/swarm/share/hub/publish` `{"package": "...", "files": bool}`: lists a signed package on the hub
//!   and, with `files`, uploads its bytes to the hub's mirror (the hub allows that for admin keys only).
//!
//! Files in `<swarm folder>/share/`: `hub.json` (settings, owner-only because it can hold the access key),
//! `hub-state.json` (where the next page starts), `revocations.json` (the last good signed list, as received),
//! `hub-commons.json` (what the hub's embodied commons says about its pack listings; shown only, ENW-21).
//!
//! Inputs/outputs and trust boundaries: request bodies (the owner's app), answers of the hub and the master
//! (UNTRUSTED), the files above (local; checked again on every read).
//!
//! Security controls:
//! - Access (NIST AC-3, CWE-306): management routes. Offline Mode refuses every transfer (NIST SC-7).
//! - SSRF (CWE-918, CWE-601): only the saved https DNS or loopback address is asked; redirects are never followed.
//! - Access key (CWE-522, CWE-532): sent only to the hub it was entered for, as a Bearer header; changing the address
//!   without a new key drops the old key; never logged or returned; `hub.json` is created owner-only (CWE-732).
//! - Integrity (CWE-345): every listing is verified by the index before it is stored; a download is installed only
//!   after the signature, every block, the root and every file check out. The hub can hide listings, not forge them.
//! - Revocations (CWE-347, CWE-294, CWE-636): signed by the owner-pinned master key, newer lists only. An unreachable
//!   master keeps the last good list; a stored list that no longer verifies blocks fetching and seeding.
//! - Resource limits (CWE-400, CWE-770): capped answers, 2 minutes per page, 100 pages per sync, one job at a time,
//!   downloads capped by the signed sizes.
//! - Audit (NIST AU-2, CWE-117): fixed-text events.
//!
//! Dependencies: nexus-share (hub settings and parsers, index, install), nexus-pq-sign (owner-only files), reqwest
//! through share_ipfs (no redirects, rustls), axum, serde_json, tokio, futures-util (streamed upload).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use nexus_pq_sign::hybrid::Policy;
use nexus_share::hub::{self, HubSettings, Revocations};
use nexus_share::index::{Added, Index};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::share_routes::{index_path, plain_name, share_root};

/// The access key from the environment; wins over the saved one (service installs with a secrets manager).
pub const KEY_ENV: &str = "NEXUS_SHARE_HUB_KEY";
/// Pages pulled by one sync; the next one goes on where this one stopped.
const MAX_PAGES: usize = 100;
/// Longest time for one page, list or publish answer.
const CALL: Duration = Duration::from_secs(120);
/// A fetch asks the master again when the last check is older than this.
const RECHECK_MS: i64 = 5 * 60 * 1000;

static BUSY: AtomicBool = AtomicBool::new(false);
static SEQ: AtomicU64 = AtomicU64::new(0);

/// Clears [`BUSY`] when a job ends, also when it panics.
struct Busy;
impl Busy {
    /// Takes the lock, or `None` while a job holds it.
    fn take() -> Option<Busy> {
        // SECURITY: a guard is made only when the lock was free. `then_some(Busy)` made one in any case, and dropping
        // it again freed the lock of the job that was running, so a third request could start beside it (CWE-362,
        // CWE-667; fixed 2026-12-22).
        if BUSY.swap(true, Ordering::SeqCst) {
            None
        } else {
            Some(Busy)
        }
    }
}
impl Drop for Busy {
    fn drop(&mut self) {
        BUSY.store(false, Ordering::SeqCst);
    }
}

fn last() -> &'static Mutex<Option<Value>> {
    static LAST: OnceLock<Mutex<Option<Value>>> = OnceLock::new();
    LAST.get_or_init(|| Mutex::new(None))
}

fn set_last(v: Value) {
    *last().lock().unwrap_or_else(|p| p.into_inner()) = Some(v);
}

pub(crate) fn record(cause: &str) {
    // SECURITY: fixed event text only; no address, CID or key in the audit line (CWE-117, CWE-532).
    crate::security_events::record(
        crate::security_events::EventKind::ExposureChange,
        "share-hub",
        cause,
        "",
    );
}

fn err(code: StatusCode, e: &str) -> Response {
    (code, Json(json!({"ok": false, "error": e}))).into_response()
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Writes `bytes` to `path` through an owner-only temporary file and a rename.
///
/// # Security
/// The file is private before the first byte is written (CWE-732, CWE-377), and readers see the old or the new file,
/// never half of one.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let dir = path.parent().ok_or("write_failed")?;
    std::fs::create_dir_all(dir).map_err(|_| "write_failed")?;
    let tmp = dir.join(format!(
        ".hub-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let r = (|| {
        let mut f = nexus_pq_sign::key_file::create_private(&tmp)?;
        f.write_all(bytes)
            .and_then(|()| f.sync_all())
            .map_err(|_| "write_failed".to_string())?;
        drop(f);
        std::fs::rename(&tmp, path).map_err(|_| "write_failed".to_string())
    })();
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

/// Reads a regular file of at most `cap` bytes; `None` when it does not exist.
pub(crate) fn read_small(path: &Path, cap: usize) -> Result<Option<Vec<u8>>, String> {
    use std::io::Read;
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        // SECURITY: a regular file, not a link to somewhere else (CWE-59).
        Ok(m) if m.is_file() => {}
        _ => return Err("read_failed".into()),
    }
    let mut b = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(cap as u64 + 1).read_to_end(&mut b))
        .map_err(|_| "read_failed")?;
    if b.len() > cap {
        return Err("read_failed".into());
    }
    Ok(Some(b))
}

fn settings_file(sd: &Path) -> PathBuf {
    share_root(sd).join("hub.json")
}
fn state_file(sd: &Path) -> PathBuf {
    share_root(sd).join("hub-state.json")
}
fn revocations_file(sd: &Path) -> PathBuf {
    share_root(sd).join("revocations.json")
}

/// The saved hub settings; `None` when no hub is set.
///
/// # Errors
/// `hub_settings_unreadable` (damaged or invalid; nothing is asked and nothing is fetched until they are saved again).
pub fn load(sd: &Path) -> Result<Option<HubSettings>, String> {
    let bad = |_| "hub_settings_unreadable".to_string();
    let Some(b) = read_small(&settings_file(sd), 16 * 1024).map_err(bad)? else {
        return Ok(None);
    };
    let s: HubSettings =
        serde_json::from_slice(&b).map_err(|_| "hub_settings_unreadable".to_string())?;
    s.check().map_err(bad)?;
    Ok(Some(s))
}

/// Saves checked settings, or removes the hub with everything kept for it.
///
/// # Errors
/// [`HubSettings::check`] codes, `write_failed`.
pub fn save(sd: &Path, s: Option<&HubSettings>) -> Result<(), String> {
    match s {
        Some(s) => {
            s.check()?;
            // A list pinned to another master key would not verify any more; it belongs to the old settings.
            if load(sd).ok().flatten().map(|o| o.revocations_key) != Some(s.revocations_key.clone())
            {
                let _ = std::fs::remove_file(revocations_file(sd));
            }
            let b = serde_json::to_vec_pretty(s).map_err(|_| "write_failed")?;
            write_private(&settings_file(sd), &b)
        }
        None => {
            for f in [settings_file(sd), state_file(sd), revocations_file(sd)] {
                match std::fs::remove_file(f) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                        return Err("write_failed".into())
                    }
                    _ => {}
                }
            }
            Ok(())
        }
    }
}

/// Where the next sync starts, for one address and mature choice.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct SyncState {
    url: String,
    mature: bool,
    after: i64,
    /// Last time the master answered with a usable list (Unix ms).
    revocations_checked: i64,
    /// Installed packages (manifest CIDs) that were revoked after they were installed.
    revoked_installed: Vec<String>,
}

fn load_state(sd: &Path, s: &HubSettings) -> SyncState {
    let mut st: SyncState = read_small(&state_file(sd), 4 << 20)
        .ok()
        .flatten()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    // Another hub, or mature listings now wanted: the old position would skip listings.
    if st.url != s.url || st.mature != s.mature || st.after < 0 {
        st.url = s.url.clone();
        st.mature = s.mature;
        st.after = 0;
    }
    st
}

fn save_state(sd: &Path, st: &SyncState) -> Result<(), String> {
    let b = serde_json::to_vec(st).map_err(|_| "write_failed")?;
    write_private(&state_file(sd), &b)
}

fn commons_file(sd: &Path) -> PathBuf {
    crate::share_routes::share_root(sd).join("hub-commons.json")
}

/// The hub's embodied commons scores as last received, by manifest CID. Empty when there is no hub, the scores
/// came from another hub, or the file is missing or out of shape.
///
/// Security: these are the hub's own statements (not signed records). They are only shown, and only on a listing
/// whose signed kind is a pack kind (the search route checks that); they never decide a fetch or an install.
pub fn commons_scores(sd: &Path) -> std::collections::HashMap<String, hub::CommonsScore> {
    let mut out = std::collections::HashMap::new();
    let Ok(Some(s)) = load(sd) else { return out };
    let Some(v) = read_small(&commons_file(sd), hub::MAX_COMMONS_BYTES)
        .ok()
        .flatten()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
    else {
        return out;
    };
    // SECURITY: scores of one hub are never shown under another hub's name (CWE-345).
    if v.get("url").and_then(|u| u.as_str()) != Some(s.url.as_str()) {
        return out;
    }
    let list: Vec<hub::CommonsScore> = v
        .get("scores")
        .cloned()
        .and_then(|l| serde_json::from_value(l).ok())
        .unwrap_or_default();
    for c in list.into_iter().take(hub::MAX_COMMONS) {
        if c.score <= 1000 {
            out.insert(c.cid.clone(), c);
        }
    }
    out
}

/// Asks the hub for its embodied commons scores and stores them; returns how many were kept. A hub without a
/// commons (404) or one closed to this key (401, 403) clears the stored scores and gives 0.
async fn refresh_commons(
    c: &nexus_tls::RoutedClient,
    sd: &Path,
    s: &HubSettings,
    key: Option<&str>,
) -> Result<usize, String> {
    let r = with_key(c.get(s.commons_url()), key);
    let list = match call(r, hub::MAX_COMMONS_BYTES, CALL).await {
        Ok(body) => hub::parse_commons(&body)?,
        // No commons on this hub (404), or it is not open to this key (401, 403): there is nothing to show.
        Err(e)
            if ["404", "401", "403"]
                .iter()
                .any(|c| e.starts_with(&format!("hub_refused:{c}"))) =>
        {
            Vec::new()
        }
        Err(e) => return Err(e),
    };
    let b =
        serde_json::to_vec(&json!({"url": s.url, "scores": list})).map_err(|_| "write_failed")?;
    write_private(&commons_file(sd), &b)?;
    Ok(list.len())
}

/// The last good revocation list, verified again; `None` when no authority is set or none was received yet.
///
/// # Errors
/// `revocations_unreadable`: the stored list does not verify any more. Callers refuse (CWE-636).
pub fn held_revocations(sd: &Path, s: &HubSettings) -> Result<Option<Revocations>, String> {
    if !s.has_authority() {
        return Ok(None);
    }
    let bad = |_| "revocations_unreadable".to_string();
    match read_small(&revocations_file(sd), hub::MAX_REVOCATION_BYTES).map_err(bad)? {
        None => Ok(None),
        Some(b) => Revocations::verify(&b, &s.revocations_key, now_ms())
            .map(Some)
            .map_err(bad),
    }
}

/// The list that [`check_revoked`] asks, for a caller that looks at many items at once; `None` without a hub, without
/// a master key, or when no list was received yet.
///
/// # Errors
/// `hub_settings_unreadable`, `revocations_unreadable`.
pub(crate) fn held_list(sd: &Path) -> Result<Option<Revocations>, String> {
    match load(sd)? {
        Some(s) => held_revocations(sd, &s),
        None => Ok(None),
    }
}

/// Refuses a revoked item or publisher, from the settings and the list stored on this computer.
///
/// # Errors
/// `revoked`, `hub_settings_unreadable`, `revocations_unreadable`.
pub fn check_revoked(sd: &Path, cid: &str, publisher: &str) -> Result<(), String> {
    match held_list(sd)? {
        Some(r) if r.revoked(cid, publisher) => Err("revoked".into()),
        _ => Ok(()),
    }
}

/// [`check_revoked`], after asking the master again when the last answer is older than 5 minutes.
///
/// # Errors
/// As [`check_revoked`]. An unreachable master is not an error: the last good list counts.
pub async fn check_revoked_fresh(
    sd: &Path,
    cid: &str,
    publisher: &str,
    offline: bool,
) -> Result<(), String> {
    if let Some(s) = load(sd)? {
        let age = now_ms().saturating_sub(load_state(sd, &s).revocations_checked);
        if s.has_authority() && !offline && !(0..RECHECK_MS).contains(&age) {
            let _ = refresh_revocations(sd, &s).await;
        }
    }
    check_revoked(sd, cid, publisher)
}

/// A request with the hub's access key, when there is one.
pub(crate) fn with_key(r: reqwest::RequestBuilder, key: Option<&str>) -> reqwest::RequestBuilder {
    match key {
        // SECURITY: sent as a Bearer header to the saved hub only (CWE-522).
        Some(k) => r.bearer_auth(k),
        None => r,
    }
}

/// Sends a request and returns a 2xx body of at most `cap` bytes.
///
/// # Errors
/// `hub_unreachable`, `hub_timeout`, `answer_too_large`, `hub_refused:<status>[:<code>]`.
pub(crate) async fn call(
    r: reqwest::RequestBuilder,
    cap: usize,
    limit: Duration,
) -> Result<Vec<u8>, String> {
    // SECURITY: one limit for the whole exchange, so a slow drip cannot hold the job (CWE-400).
    tokio::time::timeout(limit, async {
        let mut resp = r.send().await.map_err(|_| "hub_unreachable")?;
        let ok = resp.status().is_success();
        let code = resp.status().as_u16();
        let cap = if ok { cap } else { 16 * 1024 };
        let mut out = Vec::new();
        while let Some(b) = resp.chunk().await.map_err(|_| "hub_unreachable")? {
            if out.len() + b.len() > cap {
                if ok {
                    return Err("answer_too_large".to_string());
                }
                break;
            }
            out.extend_from_slice(&b);
        }
        if ok {
            return Ok(out);
        }
        // SECURITY: only a short code word of the hub's error is passed on, never its text (CWE-117, CWE-209).
        let word = serde_json::from_slice::<Value>(&out)
            .ok()
            .and_then(|v| v["error"]["code"].as_str().map(String::from))
            .filter(|w| {
                (1..=40).contains(&w.len())
                    && w.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            });
        Err(match word {
            Some(w) => format!("hub_refused:{code}:{w}"),
            None => format!("hub_refused:{code}"),
        })
    })
    .await
    .map_err(|_| "hub_timeout".to_string())?
}

/// Asks the master for its list, keeps it when it is newer, and applies it here. Returns the listings removed.
///
/// # Errors
/// [`call`] codes, [`Revocations::verify`] codes, `write_failed`, index codes.
pub async fn refresh_revocations(sd: &Path, s: &HubSettings) -> Result<usize, String> {
    let c = crate::share_ipfs::client()?;
    // The list is public on the master; the hub's access key is not sent there (CWE-522).
    let raw = call(
        c.get(s.revocations_list_url()),
        hub::MAX_REVOCATION_BYTES,
        Duration::from_secs(20),
    )
    .await?;
    let (sd, s) = (sd.to_path_buf(), s.clone());
    tokio::task::spawn_blocking(move || {
        let new = Revocations::verify(&raw, &s.revocations_key, now_ms())?;
        // A damaged stored list is replaced by a good one; that is how this state heals.
        let held = held_revocations(&sd, &s).ok().flatten();
        // SECURITY: an older list never replaces a newer one (CWE-294).
        if new.newer_than(held.as_ref()) {
            write_private(&revocations_file(&sd), &raw)?;
        }
        let removed = apply_revocations(&sd, &s)?;
        let mut st = load_state(&sd, &s);
        st.revocations_checked = now_ms();
        save_state(&sd, &st)?;
        Ok(removed)
    })
    .await
    .map_err(|_| "join_failed".to_string())?
}

/// Removes revoked listings from the local index, stops offering revoked packages to peers and remembers which
/// installed packages are revoked (they are reported, never deleted: they are the person's files).
fn apply_revocations(sd: &Path, s: &HubSettings) -> Result<usize, String> {
    let Some(r) = held_revocations(sd, s)? else {
        return Ok(0);
    };
    let path = index_path(sd);
    if !path.exists() {
        return Ok(0);
    }
    let mut ix = Index::open(&path)?;
    let mut removed = 0;
    let mut st = load_state(sd, s);
    let store = crate::swarm_node::community().map(|(_, store, _)| store);
    let all = nexus_share::index::Query {
        include_mature: true,
        ..Default::default()
    };
    for m in ix.export_manifests(&all)? {
        let Ok(v) = nexus_share::manifest::verify_bytes(&m, Policy::from_env()) else {
            continue;
        };
        let cid = v.manifest_cid.to_string();
        if !r.revoked(&cid, &v.publisher_key) {
            continue;
        }
        if share_root(sd).join("installed").join(&cid).is_dir()
            && !st.revoked_installed.contains(&cid)
        {
            st.revoked_installed.push(cid.clone());
        }
        // CSH-46: an installed item keeps its signed manifest when the listing goes, so that the person still sees
        // it (marked as withdrawn) and can stop and remove it. Best effort: without it only the display is poorer.
        let _ = crate::share_installed::keep_manifest(sd, &m);
        // Without its root block a package can no longer be fetched from this computer.
        if let (Some(store), Ok(root)) =
            (&store, nexus_share::cid::Cid::parse(&v.manifest.root_cid))
        {
            store.remove(&root);
        }
        if ix.remove(&cid)? {
            removed += 1;
        }
    }
    if removed > 0 {
        save_state(sd, &st)?;
        record("share-revocations-applied");
    }
    Ok(removed)
}

/// Pulls new listings (and the revocation list) into the local index.
///
/// # Errors
/// [`call`] and [`hub::parse_page`] codes, `hub_settings_unreadable`, `revocations_unreadable`, `index_full`,
/// `index_error`, `write_failed`.
pub async fn sync(sd: &Path, s: &HubSettings, key: Option<&str>) -> Result<Value, String> {
    let c = crate::share_ipfs::client()?;
    let mut n = json!({"added": 0, "known": 0, "refused": 0, "revoked": 0, "more": false});
    let bump = |n: &mut Value, k: &str, by: usize| {
        n[k] = json!(n[k].as_u64().unwrap_or(0) + by as u64);
    };
    if s.has_authority() {
        match refresh_revocations(sd, s).await {
            Ok(r) => bump(&mut n, "revoked", r),
            // The last good list stays in force (CWE-636); the person sees that it could not be renewed.
            Err(e) => n["revocations_error"] = json!(e),
        }
    }
    let revs = Arc::new(held_revocations(sd, s)?);
    let mut st = load_state(sd, s);
    for page_no in 0..=MAX_PAGES {
        if page_no == MAX_PAGES {
            n["more"] = json!(true);
            break;
        }
        let r = with_key(c.get(s.page_url(st.after)), key);
        let body = call(r, hub::MAX_PAGE_BYTES, CALL).await?;
        let p = hub::parse_page(&body, st.after)?;
        if p.manifests.is_empty() && p.skipped == 0 {
            break;
        }
        bump(&mut n, "refused", p.skipped);
        let (dir, revs, mature) = (sd.to_path_buf(), Arc::clone(&revs), s.mature);
        let counts = tokio::task::spawn_blocking(move || {
            add_page(&dir, &p.manifests, revs.as_ref().as_ref(), mature)
        })
        .await
        .map_err(|_| "join_failed")??;
        for (k, by) in ["added", "known", "refused", "revoked"].iter().zip(counts) {
            bump(&mut n, k, by);
        }
        // Read again first: a fetch on another route may have renewed the revocation list meanwhile (CWE-362).
        st = load_state(sd, s);
        st.after = p.next_after;
        save_state(sd, &st)?;
    }
    // ENW-21: what the hub's embodied commons says about its pack listings. Optional: a failure here never fails
    // the sync, the person just sees that the scores could not be renewed.
    match refresh_commons(&c, sd, s, key).await {
        Ok(k) => n["commons"] = json!(k),
        Err(e) => n["commons_error"] = json!(e),
    }
    Ok(n)
}

/// Verifies and stores one page; returns (added, already known, refused, revoked).
///
/// # Security
/// `Index::add` checks each signature and canonical form (CWE-345); a listing the hub should not have sent (revoked,
/// or mature without being asked for) is left out here too.
fn add_page(
    sd: &Path,
    manifests: &[String],
    revs: Option<&Revocations>,
    mature: bool,
) -> Result<[usize; 4], String> {
    std::fs::create_dir_all(share_root(sd)).map_err(|_| "write_failed")?;
    let mut ix = Index::open(&index_path(sd))?;
    let (policy, now) = (Policy::from_env(), nexus_share::publish::now_utc());
    let mut n = [0; 4];
    for m in manifests {
        let Ok(v) = nexus_share::manifest::verify_bytes(m.as_bytes(), policy) else {
            n[2] += 1;
            continue;
        };
        if revs.is_some_and(|r| r.revoked(&v.manifest_cid.to_string(), &v.publisher_key)) {
            n[3] += 1;
            continue;
        }
        if v.manifest.labels.mature && !mature {
            n[2] += 1;
            continue;
        }
        match ix.add(m.as_bytes(), policy, &now) {
            Ok(Added::New { .. }) => n[0] += 1,
            Ok(Added::Duplicate { .. }) => n[1] += 1,
            Ok(Added::Conflict { .. }) => n[2] += 1,
            Err(e) if e == "index_full" || e == "index_error" => return Err(e),
            Err(_) => n[2] += 1,
        }
    }
    Ok(n)
}

/// Downloads the hub's mirrored copy of a signed manifest's package and installs it into `to`.
///
/// # Errors
/// Manifest codes, `pointer_only`, `not_mirrored`, transfer codes of `share_ipfs`, install codes.
pub async fn fetch(
    s: &HubSettings,
    key: Option<&str>,
    manifest: Vec<u8>,
    to: PathBuf,
) -> Result<Value, String> {
    let policy = Policy::from_env();
    let v = nexus_share::manifest::verify_bytes(&manifest, policy)?;
    if v.manifest.pointer_only {
        return Err("pointer_only".into());
    }
    let url = s.car_url(&v.manifest_cid.to_string())?;
    let c = crate::share_ipfs::client()?;
    let parent = to.parent().ok_or("bad_target")?.to_path_buf();
    std::fs::create_dir_all(&parent).map_err(|_| "write_failed")?;
    let tmp = parent.join(format!(
        ".hub-{}-{}.car",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let lim = nexus_share::licence::limits_for(&v.manifest);
    let got = crate::share_ipfs::download_car_request(
        with_key(c.get(&url), key),
        crate::share_ipfs::car_cap(&lim),
        &tmp,
    )
    .await;
    let r = match got {
        Ok(bytes) => {
            let (t, dst) = (tmp.clone(), to.clone());
            tokio::task::spawn_blocking(move || {
                let f = std::fs::File::open(&t).map_err(|_| "read_failed".to_string())?;
                // SECURITY: signature, every block, the root and every file are checked (CWE-345).
                nexus_share::publish::install(&manifest, f, &dst, policy, lim)
            })
            .await
            .map_err(|_| "install_failed".to_string())
            .and_then(|r| r)
            .map(|v| json!({"manifest_cid": v.manifest_cid.to_string(), "car_bytes": bytes}))
        }
        Err(e) if e == "http_status:404" => Err("not_mirrored".into()),
        Err(e) => Err(e),
    };
    let _ = std::fs::remove_file(&tmp);
    r
}

/// Lists the signed package folder `dir` on the hub; with `files`, also uploads its bytes to the hub's mirror.
///
/// # Errors
/// `not_found`, manifest codes, `revoked`, [`call`] codes. A refused upload after a successful listing is not an error:
/// the answer then has `mirrored: false` and `mirror_error`.
pub async fn publish(
    sd: &Path,
    s: &HubSettings,
    key: Option<&str>,
    dir: &Path,
    files: bool,
) -> Result<Value, String> {
    // SECURITY: a real folder, not a link (CWE-59).
    if !std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir()) {
        return Err("not_found".into());
    }
    let mb = read_small(
        &dir.join("manifest.json"),
        nexus_share::manifest::MAX_MANIFEST,
    )?
    .ok_or("no_manifest")?;
    let v = nexus_share::manifest::verify_bytes(&mb, Policy::from_env())?;
    let cid = v.manifest_cid.to_string();
    check_revoked(sd, &cid, &v.publisher_key)?;
    let text = String::from_utf8(mb).map_err(|_| "not_utf8")?;
    let c = crate::share_ipfs::client()?;
    call(
        with_key(c.post(s.listings_url()), key).json(&json!({ "manifest": text })),
        1 << 20,
        CALL,
    )
    .await?;
    let mut out = json!({"manifest_cid": cid, "listed": true, "mirrored": false});
    if files {
        match upload(&c, s, key, &v, &dir.join("content.car")).await {
            Ok(()) => out["mirrored"] = json!(true),
            Err(e) => out["mirror_error"] = json!(e),
        }
    }
    Ok(out)
}

/// Streams a package's CAR to the hub's mirror.
async fn upload(
    c: &nexus_tls::RoutedClient,
    s: &HubSettings,
    key: Option<&str>,
    v: &nexus_share::manifest::Verified,
    car: &Path,
) -> Result<(), String> {
    // SECURITY: handing out copies follows the licence rules (CSH-22).
    nexus_share::licence::may_seed(&v.manifest)?;
    let m = std::fs::symlink_metadata(car).map_err(|_| "no_content")?;
    if !m.is_file() {
        return Err("no_content".into());
    }
    let f = tokio::fs::File::open(car)
        .await
        .map_err(|_| "read_failed")?;
    // Read in 256 KiB steps, so a package of many GB does not have to fit in memory (CWE-400).
    let body = futures_util::stream::unfold(f, |mut f| async move {
        use tokio::io::AsyncReadExt;
        let mut b = vec![0u8; 256 * 1024];
        match f.read(&mut b).await {
            Ok(0) => None,
            Ok(n) => {
                b.truncate(n);
                Some((Ok::<_, std::io::Error>(b), f))
            }
            Err(e) => Some((Err(e), f)),
        }
    });
    // A minute plus the time at 64 KiB/s; the hub has its own limit.
    let limit = Duration::from_secs(60 + m.len() / (64 * 1024));
    call(
        with_key(c.put(s.car_url(&v.manifest_cid.to_string())?), key)
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/vnd.ipld.car;version=1",
            )
            .body(reqwest::Body::wrap_stream(body)),
        1 << 20,
        limit,
    )
    .await
    .map(|_| ())
}

/// The access key to use: the environment's, else the saved one.
///
/// # Errors
/// `bad_access_key` when the environment holds something that is not a key.
fn access_key(s: &HubSettings) -> Result<Option<String>, String> {
    chosen_key(std::env::var_os(KEY_ENV), &s.access_key).map(|(k, _)| k)
}

/// The access key that counts, and the word the status shows for where it comes from (`none`, `saved` or
/// `environment`): the environment's, unless that is unset or empty, else the saved one.
///
/// # Errors
/// `bad_access_key` when the environment holds something that is not a key.
///
/// # Security
/// A set but unusable variable never falls back to the saved key: the person asked for another one (CWE-636). The
/// status word and the key come from this one decision, so the status cannot name the wrong source; the key itself is
/// never part of an error, a status or a log line (CWE-532).
fn chosen_key(
    env: Option<std::ffi::OsString>,
    saved: &str,
) -> Result<(Option<String>, &'static str), String> {
    // Text that is not UTF-8 becomes a replacement character here, which the key check below refuses.
    let env = env.map(|k| k.to_string_lossy().trim().to_string());
    match env.filter(|k| !k.is_empty()) {
        Some(k) if hub::access_key_ok(&k) => Ok((Some(k), "environment")),
        Some(_) => Err("bad_access_key".into()),
        None if saved.is_empty() => Ok((None, "none")),
        None => Ok((Some(saved.into()), "saved")),
    }
}

/// What every transfer needs: the swarm folder, valid settings, the key, and Offline Mode off.
pub(crate) async fn gate(
    state: &Arc<crate::server::RuntimeAppState>,
) -> Result<(PathBuf, HubSettings, Option<String>), Response> {
    let Some(sd) = crate::share_ipfs::swarm_dir() else {
        return Err(err(StatusCode::CONFLICT, "no settings folder"));
    };
    // SECURITY: Offline Mode means nothing leaves this machine (NIST SC-7).
    if crate::remote_records::offline_mode(state).await {
        return Err(err(StatusCode::CONFLICT, "offline mode is on"));
    }
    let bad = |e: String| err(StatusCode::UNPROCESSABLE_ENTITY, &e);
    let Some(s) = load(&sd).map_err(bad)? else {
        return Err(err(StatusCode::CONFLICT, "no hub is set"));
    };
    let key = access_key(&s).map_err(bad)?;
    Ok((sd, s, key))
}

/// `GET /v1/nexus/swarm/share/hub/status` (management token).
pub async fn handle_status(State(state): State<Arc<crate::server::RuntimeAppState>>) -> Response {
    let offline = crate::remote_records::offline_mode(&state).await;
    let last = last().lock().unwrap_or_else(|p| p.into_inner()).clone();
    let Some(sd) = crate::share_ipfs::swarm_dir() else {
        return err(StatusCode::CONFLICT, "no settings folder");
    };
    let r = tokio::task::spawn_blocking(move || status_of(&sd))
        .await
        .unwrap_or_else(|_| json!({"set": false, "error": "join_failed"}));
    let mut v = r;
    v["ok"] = json!(true);
    v["offline_mode"] = json!(offline);
    v["last"] = json!(last);
    v["busy"] = json!(BUSY.load(Ordering::SeqCst));
    Json(v).into_response()
}

/// The stored part of the status answer. The access key itself is never in it (CWE-522).
fn status_of(sd: &Path) -> Value {
    let s = match load(sd) {
        Ok(Some(s)) => s,
        Ok(None) => return json!({"set": false}),
        Err(e) => return json!({"set": false, "error": e}),
    };
    let st = load_state(sd, &s);
    let key =
        chosen_key(std::env::var_os(KEY_ENV), &s.access_key).map_or("invalid", |(_, from)| from);
    let authority = s.has_authority().then(|| match held_revocations(sd, &s) {
        Ok(r) => json!({
            "url": s.revocations_url,
            "key": s.revocations_key,
            "checked": st.revocations_checked,
            "issued_at": r.as_ref().map(|r| r.issued_at),
            "items": r.as_ref().map_or(0, |r| r.cids.len()),
            "publishers": r.as_ref().map_or(0, |r| r.publishers.len()),
        }),
        Err(e) => json!({"url": s.revocations_url, "key": s.revocations_key, "error": e}),
    });
    let installed = share_root(sd).join("installed");
    let revoked: Vec<&String> = st
        .revoked_installed
        .iter()
        .filter(|c| plain_name(c) && installed.join(c).is_dir())
        .collect();
    json!({
        "set": true,
        "url": s.url,
        "access_key": key,
        "mature": s.mature,
        "authority": authority,
        "revoked_installed": revoked,
    })
}

/// Body of `POST /v1/nexus/swarm/share/hub/settings`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsRequest {
    /// The gateway's address; empty removes the hub.
    pub url: String,
    /// A new access key; left out, the saved one stays when the address does.
    pub access_key: Option<String>,
    #[serde(default)]
    pub mature: bool,
    #[serde(default)]
    pub revocations_url: String,
    #[serde(default)]
    pub revocations_key: String,
}

/// Applies a settings request to the folder `sd`; returns whether a hub is set afterwards.
///
/// # Errors
/// [`save`] codes.
///
/// # Security
/// A saved key is never carried over to another address (CWE-522).
pub fn apply_settings(sd: &Path, r: SettingsRequest) -> Result<bool, String> {
    let trim = |s: &str| s.trim().trim_end_matches('/').to_string();
    let url = trim(&r.url);
    if url.is_empty() {
        save(sd, None)?;
        return Ok(false);
    }
    let old = load(sd).ok().flatten().filter(|o| o.url == url);
    let s = HubSettings {
        url,
        access_key: match r.access_key {
            Some(k) => k.trim().to_string(),
            None => old.map(|o| o.access_key).unwrap_or_default(),
        },
        mature: r.mature,
        revocations_url: trim(&r.revocations_url),
        revocations_key: r.revocations_key.trim().to_string(),
    };
    save(sd, Some(&s))?;
    Ok(true)
}

/// `POST /v1/nexus/swarm/share/hub/settings` (management token). Allowed in Offline Mode: it only writes a file.
pub async fn handle_settings(Json(req): Json<SettingsRequest>) -> Response {
    let Some(sd) = crate::share_ipfs::swarm_dir() else {
        return err(StatusCode::CONFLICT, "no settings folder");
    };
    // A running job would write its position for the old hub.
    let Some(_busy) = Busy::take() else {
        return err(StatusCode::TOO_MANY_REQUESTS, "a hub job is running");
    };
    match tokio::task::spawn_blocking(move || apply_settings(&sd, req))
        .await
        .unwrap_or_else(|_| Err("join_failed".into()))
    {
        Ok(set) => {
            record(if set {
                "share-hub-set"
            } else {
                "share-hub-removed"
            });
            Json(json!({"ok": true, "set": set})).into_response()
        }
        Err(e) => err(StatusCode::UNPROCESSABLE_ENTITY, &e),
    }
}

/// `POST /v1/nexus/swarm/share/hub/sync` (management token): 202, the result shows in the status.
pub async fn handle_sync(State(state): State<Arc<crate::server::RuntimeAppState>>) -> Response {
    let (sd, s, key) = match gate(&state).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    // SECURITY: one hub job at a time (CWE-770).
    let Some(busy) = Busy::take() else {
        return err(StatusCode::TOO_MANY_REQUESTS, "a hub job is running");
    };
    set_last(json!({"job": "sync", "state": "running"}));
    tokio::spawn(async move {
        let _busy = busy;
        match sync(&sd, &s, key.as_deref()).await {
            Ok(r) => {
                record("share-hub-sync-complete");
                set_last(json!({"job": "sync", "state": "done", "result": r}));
            }
            Err(e) => {
                record("share-hub-sync-failed");
                set_last(json!({"job": "sync", "state": "failed", "error": e}));
            }
        }
    });
    (
        StatusCode::ACCEPTED,
        Json(json!({"ok": true, "started": true})),
    )
        .into_response()
}

/// `POST /v1/nexus/swarm/share/hub/fetch` (management token): 202, the result shows in the status.
pub async fn handle_fetch(
    State(state): State<Arc<crate::server::RuntimeAppState>>,
    Json(req): Json<crate::share_routes::FetchRequest>,
) -> Response {
    let (sd, s, key) = match gate(&state).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    if req.manifest.len() > nexus_share::manifest::MAX_MANIFEST {
        return err(StatusCode::PAYLOAD_TOO_LARGE, "manifest too large");
    }
    let bytes = req.manifest.into_bytes();
    // SECURITY: verified before any network or disk use (CWE-345).
    let v = match nexus_share::manifest::verify_bytes(&bytes, Policy::from_env()) {
        Ok(v) => v,
        Err(e) => return err(StatusCode::UNPROCESSABLE_ENTITY, &e),
    };
    let Some(busy) = Busy::take() else {
        return err(StatusCode::TOO_MANY_REQUESTS, "a hub job is running");
    };
    let cid = v.manifest_cid.to_string();
    // SECURITY: revoked items are refused before anything is downloaded (CSH-18).
    if let Err(e) = check_revoked_fresh(&sd, &cid, &v.publisher_key, false).await {
        return err(StatusCode::UNPROCESSABLE_ENTITY, &e);
    }
    // SECURITY: the folder is named by the manifest's own CID, never by hub data (CWE-22).
    let to = share_root(&sd).join("installed").join(&cid);
    if to.exists() {
        return err(StatusCode::CONFLICT, "already_installed");
    }
    record("share-hub-fetch-started");
    set_last(json!({"job": "fetch", "state": "running", "manifest_cid": cid}));
    let started = json!({"ok": true, "started": true, "manifest_cid": cid});
    tokio::spawn(async move {
        let _busy = busy;
        let listed = bytes.clone();
        match fetch(&s, key.as_deref(), bytes, to).await {
            Ok(r) => {
                let _ = tokio::task::spawn_blocking(move || {
                    crate::share_routes::index_add(&sd, &listed)
                })
                .await;
                record("share-hub-fetch-complete");
                set_last(json!({"job": "fetch", "state": "done", "result": r}));
            }
            Err(e) => {
                record("share-hub-fetch-failed");
                set_last(
                    json!({"job": "fetch", "state": "failed", "manifest_cid": cid, "error": e}),
                );
            }
        }
    });
    (StatusCode::ACCEPTED, Json(started)).into_response()
}

/// Body of `POST /v1/nexus/swarm/share/hub/publish`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishRequest {
    /// A folder name in `swarm/share/packages/`.
    pub package: String,
    /// Also upload the package bytes to the hub's mirror (the hub wants an admin key for that).
    #[serde(default)]
    pub files: bool,
}

/// `POST /v1/nexus/swarm/share/hub/publish` (management token): 202, the result shows in the status.
pub async fn handle_publish(
    State(state): State<Arc<crate::server::RuntimeAppState>>,
    Json(req): Json<PublishRequest>,
) -> Response {
    let (sd, s, key) = match gate(&state).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    // SECURITY: a plain folder name inside the fixed packages folder (CWE-22).
    if !plain_name(&req.package) {
        return err(StatusCode::BAD_REQUEST, "bad package name");
    }
    let dir = share_root(&sd).join("packages").join(&req.package);
    let Some(busy) = Busy::take() else {
        return err(StatusCode::TOO_MANY_REQUESTS, "a hub job is running");
    };
    record("share-hub-publish-started");
    set_last(json!({"job": "publish", "state": "running", "package": req.package}));
    tokio::spawn(async move {
        let _busy = busy;
        match publish(&sd, &s, key.as_deref(), &dir, req.files).await {
            Ok(r) => {
                record("share-hub-publish-complete");
                set_last(
                    json!({"job": "publish", "state": "done", "package": req.package, "result": r}),
                );
            }
            Err(e) => {
                record("share-hub-publish-failed");
                set_last(
                    json!({"job": "publish", "state": "failed", "package": req.package, "error": e}),
                );
            }
        }
    });
    (
        StatusCode::ACCEPTED,
        Json(json!({"ok": true, "started": true})),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One hub job at a time, also after a request was turned away.
    #[test]
    fn a_refused_request_does_not_free_the_lock() {
        let busy = Busy::take().expect("no other test takes the lock");
        for _ in 0..3 {
            assert!(Busy::take().is_none(), "the running job keeps the lock");
        }
        drop(busy);
        assert!(Busy::take().is_some(), "free again when the job has ended");
    }

    /// PC finding CSH-PC-3b (3): the status names the key that is really used. An empty variable counted as "from the
    /// environment" although the saved key was used.
    #[test]
    fn the_status_names_the_key_that_counts() {
        let (saved, given) = ("saved-key-1234", "given-key-5678");
        let ask = |env: Option<&str>, saved: &str| chosen_key(env.map(Into::into), saved);
        let some = |k: &str| Some(k.to_string());
        for unset in [None, Some(""), Some("  \n")] {
            assert_eq!(ask(unset, saved), Ok((some(saved), "saved")), "{unset:?}");
            assert_eq!(ask(unset, ""), Ok((None, "none")), "{unset:?}");
        }
        for s in ["", saved] {
            assert_eq!(ask(Some(given), s), Ok((some(given), "environment")));
            assert_eq!(
                ask(Some(" given-key-5678\n"), s),
                Ok((some(given), "environment"))
            );
            // SECURITY: a variable that is not a key is refused, and the saved key is not used instead (CWE-636).
            for bad in ["short", "two words here", "schl\u{fc}ssel-1234"] {
                assert_eq!(
                    ask(Some(bad), s),
                    Err("bad_access_key".to_string()),
                    "{bad}"
                );
            }
        }
    }

    /// Text in the environment that is not UTF-8 is not a key either.
    #[cfg(unix)]
    #[test]
    fn a_key_that_is_not_text_is_refused() {
        use std::os::unix::ffi::OsStringExt;
        let raw = std::ffi::OsString::from_vec(b"given-key-\xff\xfe-5678".to_vec());
        assert_eq!(
            chosen_key(Some(raw), "saved-key-1234"),
            Err("bad_access_key".to_string())
        );
    }
}
