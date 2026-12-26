//! File: crates/nexus-runtime/src/share_keep.rs
//!
//! Security summary: CWE-20, CWE-200, CWE-345, CWE-347, CWE-359, CWE-362, CWE-400, CWE-613, CWE-636, CWE-732, CWE-770,
//! CWE-862, NIST AC-3, AU-2, SC-5, SC-7, SC-13 (details below).
//!
//! Purpose: "Keep this available" for community items (community sharing hub plan rows CSH-51 and CSH-52): a person
//! promises to serve an item to others for some days, sees how many others do, and sets how much space shared items may
//! take. When the space is used up, items that nobody asked for lately make room; promised items stay.
//!
//! Routes (management token; the POSTs refuse cross-origin calls):
//! - `GET  /v1/nexus/swarm/share/keep`: the promised items and the space. No network.
//! - `POST /v1/nexus/swarm/share/keep` `{"cid", "days", "announce"}`: puts the item into the store of shared blocks and
//!   promises it for `days`. With `announce` a signed lease goes to the person's hub, where it is public.
//! - `POST /v1/nexus/swarm/share/keep/stop` `{"cid"}`: takes the promise back on this computer.
//! - `POST /v1/nexus/swarm/share/keepers` `{"cid"}`: asks the hub for the leases and counts them here.
//! - `POST /v1/nexus/swarm/share/space` `{"cap_gb"}`: the space for shared items.
//! - `POST /v1/nexus/swarm/share/needed` `{}`: the installed items that too few people keep, as the hub counts.
//! - `POST /v1/nexus/swarm/share/keep/help` `{"on"}`: lets this computer promise such items by itself (off by default).
//!
//! Inputs/outputs and trust boundaries: requests (from the owner's app with the management token); the files of an
//! installed item (checked against the signed root); the hub's answer (UNTRUSTED); a lease leaves this computer.
//!
//! Security controls:
//! - Consent (CWE-862, CWE-359): nothing is promised or announced by itself until the person switches "help" on, which the
//!   desktop shell explains and asks about. Help only takes items the person installed, 5 per round, in half of the space
//!   for shared items, and never again an item whose promise the person ended.
//! - The hub's list of items in need is asked for as a whole, so the hub does not learn what is installed (CWE-359). It is
//!   a hint only: a hub that lies about it can use up the bounds above and nothing more (CWE-345).
//! - The desktop shell shows a single promise as a whole and asks. A lease holds the item, the period and the publisher key; no node address and no name (CWE-200).
//! - Integrity (CWE-345): blocks made from installed files are written only when they give exactly the signed root.
//! - Licence and withdrawal: an item that may not be copied, or that was withdrawn, cannot be promised.
//! - Limits (CWE-400, CWE-770, NIST SC-5): 1 to 2,000 GB, 30 days, 500 promised items, and the free-space floor of the
//!   growth limits stays free on the drive.
//! - Storage (CWE-732, CWE-362, CWE-636): `<share>/keep.json`, owner-only and written through a rename, one change at a
//!   time. When it cannot be read nothing is removed from the store, because a promise could be in it.
//! - Network (NIST SC-7): the same gate as every hub request. Leases are signed with Ed25519 (NIST SC-13) and end by
//!   themselves (CWE-613).
//! - Audit (NIST AU-2, CWE-117): promising and announcing are recorded with fixed texts.
//!
//! Dependencies: crate modules, nexus-share (blocks, lease, unixfs, hub), axum, serde_json, tokio. No new package.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use nexus_share::blocks::{missing, Blocks, DiskBlocks};
use nexus_share::cid::Cid;
use nexus_share::hub::Needed;
use nexus_share::lease::{Lease, MAX_DAYS};
use nexus_share::unixfs::BlockSink;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::server::RuntimeAppState;
use crate::share_hub::{call, gate, read_small, with_key, write_private};
use crate::share_installed::{installed_dir, item_cid, real_dir, signed_manifest, Signed};
use crate::share_routes::{share_dir, share_root};

/// Space for shared items when the person has not chosen (plan decision CSH-D3).
const DEFAULT_CAP_GB: u64 = 20;
/// Largest space that can be chosen.
const MAX_CAP_GB: u64 = 2000;
const GB: u64 = 1_000_000_000;
/// Most promised items.
const MAX_KEPT: usize = 500;
/// Largest `keep.json`.
const MAX_FILE: usize = 512 * 1024;
/// Most blocks of one item, the limit of the seeding path.
const MAX_BLOCKS: usize = 1 << 24;
/// Limit for one hub request.
const CALL: Duration = Duration::from_secs(30);

/// One promised item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kept {
    /// The item's address.
    cid: String,
    /// Its signed content root.
    root: String,
    /// Unix seconds.
    since: u64,
    until: u64,
    /// The hub took the lease for this period.
    #[serde(default)]
    announced: bool,
    /// Promised by "help", not by a click.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    auto: bool,
}

/// `keep.json`.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    /// Space for shared items in GB; absent is the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cap_gb: Option<u64>,
    #[serde(default)]
    items: Vec<Kept>,
    /// This computer may promise installed items that too few people keep.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    help: bool,
    /// Unix seconds of the last round of help.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    helped_at: Option<u64>,
    /// Items whose promise the person ended: help leaves them alone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    not_these: Vec<String>,
}

/// Days of a promise that help makes.
const HELP_DAYS: u64 = 14;
/// Most promises of one round.
const HELP_ITEMS: usize = 5;
/// Time between two rounds, also across restarts.
const HELP_EVERY: u64 = 12 * 3600;
/// A promise that ends this soon may be made again: the hub counts the item as in need from then on.
const RENEW: u64 = 2 * 86_400;
/// Most pages read from the hub's list.
const NEEDED_PAGES: usize = 5;

/// One change of the file at a time (CWE-362).
static CHANGE: Mutex<()> = Mutex::new(());
/// One request that adds to or removes from the store at a time, so that room made for one is not used by another.
static ROOM: Mutex<()> = Mutex::new(());
/// The content root of a download that is going on: its blocks must not be removed before it is complete.
static LOADING: Mutex<Option<Cid>> = Mutex::new(None);

fn file(swarm_dir: &Path) -> PathBuf {
    share_root(swarm_dir).join("keep.json")
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The stored promises; empty when there is no file.
///
/// # Errors
/// `keep_unreadable`: the file is there and is not what this module writes.
fn read(swarm_dir: &Path) -> Result<File, String> {
    let bad = "keep_unreadable";
    let Some(b) = read_small(&file(swarm_dir), MAX_FILE).map_err(|_| bad)? else {
        return Ok(File::default());
    };
    // SECURITY: serde also reads a list as this struct, and `[]` would then be "no promises" (CWE-20).
    if b.first() != Some(&b'{') {
        return Err(bad.into());
    }
    let f: File = serde_json::from_slice(&b).map_err(|_| bad)?;
    let ok = f.items.len() <= MAX_KEPT
        && f.cap_gb.is_none_or(|g| (1..=MAX_CAP_GB).contains(&g))
        && f.not_these.len() <= MAX_KEPT
        && f.not_these.iter().all(|c| item_cid(c).is_some())
        && f.items
            .iter()
            .all(|k| item_cid(&k.cid).is_some() && Cid::parse(&k.root).is_ok());
    if ok {
        Ok(f)
    } else {
        Err(bad.into())
    }
}

/// Changes the file; promises that have ended are left out.
fn change(
    swarm_dir: &Path,
    at: u64,
    f: impl FnOnce(&mut File) -> Result<(), String>,
) -> Result<(), String> {
    let _one = CHANGE.lock().unwrap_or_else(|p| p.into_inner());
    let mut all = read(swarm_dir)?;
    all.items.retain(|k| k.until > at);
    f(&mut all)?;
    let b = serde_json::to_vec(&all).map_err(|_| "write_failed")?;
    write_private(&file(swarm_dir), &b)
}

/// Ends the promise for an item that is removed. A list that cannot be read is left alone: the removal still counts, and
/// the promise ends by its date.
pub(crate) fn forget(swarm_dir: &Path, cid: &str) {
    if read(swarm_dir).is_ok_and(|f| f.items.iter().any(|k| k.cid == cid)) {
        let _ = change(swarm_dir, now(), |f| {
            f.items.retain(|k| k.cid != cid);
            Ok(())
        });
    }
}

/// The space for shared items in bytes. An unreadable file gives the default: this only opens the store.
pub(crate) fn cap_bytes(swarm_dir: &Path) -> u64 {
    read(swarm_dir)
        .ok()
        .and_then(|f| f.cap_gb)
        .unwrap_or(DEFAULT_CAP_GB)
        * GB
}

/// Marks the content root of a running download until dropped.
pub(crate) struct Loading;

impl Loading {
    pub(crate) fn start(root: &str) -> Self {
        *LOADING.lock().unwrap_or_else(|p| p.into_inner()) = Cid::parse(root).ok();
        Self
    }
}

impl Drop for Loading {
    fn drop(&mut self) {
        *LOADING.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }
}

/// Bytes that the blocks of files with `bytes` in `files` files take at most: the data and the nodes above it.
pub(crate) fn stored_size(bytes: u64, files: usize) -> u64 {
    bytes
        .saturating_add(bytes / 1000)
        .saturating_add((files as u64).saturating_mul(1024))
        .saturating_add(64 << 10)
}

/// Makes room for `need` more bytes in the store; promised items, the running download and `root` stay (CSH-52).
///
/// # Errors
/// `keep_unreadable`, `store_full`, `disk_floor`.
///
/// # Security
/// Fails closed: with an unreadable list of promises nothing is removed (CWE-636).
pub(crate) fn make_room(
    swarm_dir: &Path,
    store: &DiskBlocks,
    root: &str,
    need: u64,
) -> Result<(), String> {
    let at = now();
    let mut stay: Vec<Cid> = read(swarm_dir)?
        .items
        .iter()
        .filter(|k| k.until > at)
        .filter_map(|k| Cid::parse(&k.root).ok())
        .collect();
    stay.extend(Cid::parse(root).ok());
    stay.extend(*LOADING.lock().unwrap_or_else(|p| p.into_inner()));
    if store.make_room(need, &stay)? > 0 {
        record("share-space-cleared");
    }
    // SECURITY: the drive keeps the free space that the person's growth limits ask for (CWE-400).
    let limits = crate::growth_limits::default_policy_path()
        .and_then(|p| crate::growth_limits::load_policy(&p).ok())
        .unwrap_or_default();
    let free =
        crate::growth_limits::free_disk_bytes(&crate::growth_limits::volume_probe_dir(swarm_dir));
    limits
        .check_free(need, free)
        .map_err(|_| "disk_floor".to_string())
}

/// Makes room for a package that is about to be seeded or fetched. Nothing is needed when all of it is held.
///
/// # Errors
/// As [`make_room`], and `bad_cid`.
pub(crate) fn room_for(
    swarm_dir: &Path,
    store: &DiskBlocks,
    m: &nexus_share::manifest::Manifest,
) -> Result<(), String> {
    let root = Cid::parse(&m.root_cid).map_err(|_| "bad_cid")?;
    if store.has(&root) && missing(store, &root, MAX_BLOCKS)?.is_empty() {
        store.touch(&root);
        return Ok(());
    }
    let _one = ROOM.lock().unwrap_or_else(|p| p.into_inner());
    let need = stored_size(m.files.iter().map(|f| f.bytes).sum(), m.files.len());
    make_room(swarm_dir, store, &m.root_cid, need)
}

/// Throws the blocks away; the first pass only looks which root the files give.
struct Look;

impl BlockSink for Look {
    fn put(&mut self, _: &Cid, _: &[u8]) -> Result<(), String> {
        Ok(())
    }
}

/// Writes the blocks into the store.
struct Fill<'a>(&'a DiskBlocks);

impl BlockSink for Fill<'_> {
    fn put(&mut self, cid: &Cid, block: &[u8]) -> Result<(), String> {
        self.0.write(cid, block)
    }
}

/// Puts every block of the item into the store: from the installed files, or from its package folder.
///
/// # Errors
/// `not_here` (neither is there), `files_changed`, codes of [`room_for`] and of the seeding path.
///
/// # Security
/// Only content with exactly the signed root is served (CWE-345), and only what the licence allows to copy.
fn fill(swarm_dir: &Path, store: &DiskBlocks, s: &Signed) -> Result<(), String> {
    let m = &s.v.manifest;
    nexus_share::licence::may_seed(m)?;
    room_for(swarm_dir, store, m)?;
    let root = Cid::parse(&m.root_cid).map_err(|_| "bad_cid")?;
    let whole = |store: &DiskBlocks| missing(store, &root, MAX_BLOCKS).is_ok_and(|x| x.is_empty());
    if whole(store) {
        return Ok(());
    }
    let share = share_root(swarm_dir);
    let cid = s.v.manifest_cid.to_string();
    let dir = installed_dir(&share, &cid);
    let changed = if real_dir(&dir) {
        // SECURITY: looked at first, so files that were changed leave nothing in the store (CWE-345).
        if nexus_share::unixfs::add_dir(&dir, &mut Look)?.cid == root {
            nexus_share::unixfs::add_dir(&dir, &mut Fill(store))?;
        }
        if whole(store) {
            return Ok(());
        }
        true
    } else {
        false
    };
    let packages = share.join("packages");
    for name in crate::share_routes::list_dirs(&packages) {
        let dir = packages.join(name);
        let own = read_small(
            &dir.join("manifest.json"),
            nexus_share::manifest::MAX_MANIFEST,
        );
        if own.is_ok_and(|b| b.as_deref() == Some(s.bytes.as_slice())) {
            return crate::share_routes::seed_checked(store, &dir).map(|_| ());
        }
    }
    Err(if changed { "files_changed" } else { "not_here" }.into())
}

fn record(cause: &str) {
    crate::security_events::record(
        crate::security_events::EventKind::ExposureChange,
        "share",
        cause,
        "",
    );
}

/// The answer of the GET route.
fn view(swarm_dir: &Path, store: Option<&DiskBlocks>, at: u64) -> Result<Value, String> {
    let f = read(swarm_dir)?;
    let items: Vec<Value> = f
        .items
        .iter()
        .filter(|k| k.until > at)
        .map(|k| {
            let m = signed_manifest(swarm_dir, &k.cid).ok().flatten();
            let m = m.as_ref().map(|s| &s.v.manifest);
            let held = store.zip(Cid::parse(&k.root).ok()).map(|(s, r)| s.has(&r));
            json!({"cid": k.cid, "since": k.since, "until": k.until, "announced": k.announced, "auto": k.auto, "held": held,
                "title": m.map(|m| &m.title), "name": m.map(|m| &m.name), "version": m.map(|m| &m.version),
                "kind": m.map(|m| m.kind),
                "bytes": m.map(|m| m.files.iter().map(|f| f.bytes).sum::<u64>())})
        })
        .collect();
    Ok(
        json!({"ok": true, "running": store.is_some(), "items": items,
        "used_bytes": store.map(DiskBlocks::used_bytes),
        "cap_gb": f.cap_gb.unwrap_or(DEFAULT_CAP_GB), "help": f.help, "helped_at": f.helped_at}),
    )
}

/// Codes that a person can act on; everything else becomes `keep_unavailable` (CWE-209).
const CODES: &[&str] = &[
    "bad_cid",
    "bad_days",
    "bad_cap",
    "not_listed",
    "not_here",
    "not_kept",
    "files_changed",
    "withdrawn",
    "too_many_kept",
    "store_full",
    "disk_floor",
    "keep_unreadable",
    "write_failed",
    "sharing_off",
    "hub_unreachable",
    "hub_timeout",
    "answer_too_large",
    "bad_leases",
    "bad_needed",
    "offline mode is on",
    "no hub is set",
    "hub_settings_unreadable",
    "revocations_unreadable",
];

/// The code as it may be shown.
fn shown(e: &str) -> &str {
    let known = CODES.contains(&e)
        || e.starts_with("hub_refused:")
        || e.starts_with("licence_pointer_only")
        || e == "pointer_only";
    if known {
        e
    } else {
        "keep_unavailable"
    }
}

fn refuse(e: &str) -> Response {
    let code = shown(e);
    let status = match code {
        "bad_cid" | "bad_days" | "bad_cap" => StatusCode::UNPROCESSABLE_ENTITY,
        "not_listed" | "not_here" | "not_kept" => StatusCode::NOT_FOUND,
        "write_failed" | "keep_unavailable" => StatusCode::INTERNAL_SERVER_ERROR,
        "store_full" | "disk_floor" => StatusCode::INSUFFICIENT_STORAGE,
        c if c.starts_with("hub_")
            || matches!(c, "answer_too_large" | "bad_leases" | "bad_needed") =>
        {
            StatusCode::BAD_GATEWAY
        }
        _ => StatusCode::CONFLICT,
    };
    (status, Json(json!({"ok": false, "error": code}))).into_response()
}

fn respond(r: Result<Value, String>) -> Response {
    match r {
        Ok(v) => Json(v).into_response(),
        Err(e) => refuse(&e),
    }
}

async fn off_thread<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(f)
        .await
        .unwrap_or_else(|_| Err("join_failed".into()))
}

fn no_folder() -> Response {
    (
        StatusCode::CONFLICT,
        Json(json!({"ok": false, "error": "no settings folder"})),
    )
        .into_response()
}

fn store() -> Option<Arc<DiskBlocks>> {
    crate::swarm_node::community().map(|(_, store, _)| store)
}

/// `GET /v1/nexus/swarm/share/keep` (management token): this computer only.
pub async fn handle_list() -> Response {
    let Some(sd) = share_dir() else {
        return no_folder();
    };
    respond(off_thread(move || view(&sd, store().as_deref(), now())).await)
}

/// Body of `POST /v1/nexus/swarm/share/keep`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeepRequest {
    pub cid: String,
    /// 1 to 30.
    pub days: u64,
    /// Also tell the person's hub, where the promise is public.
    pub announce: bool,
}

/// Puts the item into the store and writes the promise down; returns the signed manifest facts for the lease.
///
/// # Errors
/// `bad_days`, `not_listed`, `withdrawn`, `too_many_kept`, codes of [`fill`].
fn keep(
    swarm_dir: &Path,
    store: &DiskBlocks,
    r: &KeepRequest,
    at: u64,
    auto: bool,
) -> Result<(Cid, Cid), String> {
    if !(1..=MAX_DAYS).contains(&r.days) {
        return Err("bad_days".into());
    }
    let s = signed_manifest(swarm_dir, &r.cid)?.ok_or("not_listed")?;
    crate::share_hub::check_revoked(swarm_dir, &r.cid, &s.v.publisher_key).map_err(|e| {
        if e == "revoked" {
            "withdrawn".into()
        } else {
            e
        }
    })?;
    let root = Cid::parse(&s.v.manifest.root_cid).map_err(|_| "bad_cid")?;
    // Written down first: from now on the item is not removed to make room for another one.
    let before = read(swarm_dir)?.items.into_iter().find(|k| k.cid == r.cid);
    change(swarm_dir, at, |f| {
        f.items.retain(|k| k.cid != r.cid);
        if f.items.len() >= MAX_KEPT {
            return Err("too_many_kept".into());
        }
        f.items.push(Kept {
            cid: r.cid.clone(),
            root: root.to_string(),
            since: at,
            until: at + r.days * 86_400,
            announced: false,
            auto,
        });
        f.not_these.retain(|c| *c != r.cid);
        Ok(())
    })?;
    if let Err(e) = fill(swarm_dir, store, &s) {
        // No promise that this computer cannot keep; an older one comes back as it was.
        change(swarm_dir, at, |f| {
            f.items.retain(|k| k.cid != r.cid);
            f.items.extend(before);
            Ok(())
        })?;
        return Err(e);
    }
    record("share-kept-available");
    Ok((s.v.manifest_cid, root))
}

/// `POST /v1/nexus/swarm/share/keep` (management token).
pub async fn handle_keep(
    State(state): State<Arc<RuntimeAppState>>,
    Json(mut req): Json<KeepRequest>,
) -> Response {
    let Some(cid) = item_cid(&req.cid) else {
        return refuse("bad_cid");
    };
    req.cid = cid;
    let Some((_, store, sd)) = crate::swarm_node::community() else {
        return refuse("sharing_off");
    };
    let r = async {
        let not_told = promise(&state, &sd, &store, &req, now(), false).await?;
        off_thread(move || {
            let mut v = view(&sd, Some(store.as_ref()), now())?;
            v["not_told"] = json!(not_told);
            Ok(v)
        })
        .await
    }
    .await;
    respond(r)
}

/// Keeps the item and, when asked for, tells the hub. Returns why the hub was not told, or `None`.
///
/// # Errors
/// Codes of [`keep`].
async fn promise(
    state: &Arc<RuntimeAppState>,
    sd: &Path,
    store: &Arc<DiskBlocks>,
    req: &KeepRequest,
    at: u64,
    auto: bool,
) -> Result<Option<String>, String> {
    let (dir, st, r) = (sd.to_path_buf(), Arc::clone(store), req.clone());
    let (item, root) = off_thread(move || keep(&dir, &st, &r, at, auto)).await?;
    // The promise holds without the hub too, so a hub that does not answer is told and is no failure.
    if !req.announce {
        return Ok(None);
    }
    if let Err(e) = announce(state, sd, &item, &root, at, req.days).await {
        return Ok(Some(e));
    }
    let (dir, cid) = (sd.to_path_buf(), req.cid.clone());
    off_thread(move || {
        change(&dir, at, |f| {
            if let Some(k) = f.items.iter_mut().find(|k| k.cid == cid) {
                k.announced = true;
            }
            Ok(())
        })
    })
    .await?;
    Ok(None)
}

/// The person's hub and its access key, with the refusals of [`gate`] as codes.
///
/// # Errors
/// `offline mode is on`, `no hub is set`, `hub_settings_unreadable`.
async fn hub_of(
    state: &Arc<RuntimeAppState>,
    sd: &Path,
) -> Result<(nexus_share::hub::HubSettings, Option<String>), String> {
    if crate::remote_records::offline_mode(state).await {
        return Err("offline mode is on".into());
    }
    let has_hub = crate::share_hub::load(sd)?.is_some();
    match gate(state).await {
        Ok((_, hub, key)) => Ok((hub, key)),
        Err(_) if !has_hub => Err("no hub is set".into()),
        Err(_) => Err("hub_settings_unreadable".into()),
    }
}

/// Signs the lease and sends it to the hub.
async fn announce(
    state: &Arc<RuntimeAppState>,
    sd: &Path,
    item: &Cid,
    root: &Cid,
    at: u64,
    days: u64,
) -> Result<(), String> {
    let (hub, key) = hub_of(state, sd).await?;
    let (item, root) = (*item, *root);
    let text = off_thread(move || {
        let keys = crate::share_vote::key_dir().ok_or("no_identity")?;
        let k = nexus_share::publish::load_publisher_key(&keys).map_err(|_| "no_identity")?;
        // SECURITY: without a node key, so the lease does not tie the person's computer to the item (CWE-200).
        let b = Lease::new(&item, &root, None, at, days).sign(&k, None, at)?;
        String::from_utf8(b).map_err(|_| "encode_failed".into())
    })
    .await?;
    let post = crate::share_ipfs::client()?
        .post(hub.leases_url())
        .json(&json!({"lease": text}));
    call(with_key(post, key.as_deref()), 64 * 1024, CALL).await?;
    record("share-lease-sent");
    Ok(())
}

/// Body of the requests that name one item.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemRequest {
    pub cid: String,
}

/// `POST /v1/nexus/swarm/share/keep/stop` (management token). The blocks stay until their space is needed.
pub async fn handle_stop(Json(req): Json<ItemRequest>) -> Response {
    let Some(cid) = item_cid(&req.cid) else {
        return refuse("bad_cid");
    };
    let Some(sd) = share_dir() else {
        return no_folder();
    };
    respond(
        off_thread(move || {
            let at = now();
            change(&sd, at, |f| {
                let n = f.items.len();
                f.items.retain(|k| k.cid != cid);
                if f.items.len() == n {
                    return Err("not_kept".into());
                }
                // Help must not undo what the person just did; the oldest entry goes when the list is full.
                if f.not_these.len() >= MAX_KEPT {
                    f.not_these.remove(0);
                }
                f.not_these.push(cid);
                Ok(())
            })?;
            view(&sd, store().as_deref(), at)
        })
        .await,
    )
}

/// `POST /v1/nexus/swarm/share/keepers` (management token): asks the hub who promised to keep the item.
pub async fn handle_keepers(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<ItemRequest>,
) -> Response {
    let Some(cid) = item_cid(&req.cid) else {
        return refuse("bad_cid");
    };
    let (sd, hub, key) = match gate(&state).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let r = async {
        let c = cid.clone();
        let (publisher, root) = off_thread(move || {
            let v = signed_manifest(&sd, &c)?.ok_or("not_listed")?.v;
            Ok((v.publisher_key, v.manifest.root_cid))
        })
        .await?;
        let get = crate::share_ipfs::client()?.get(hub.listing_leases_url(&cid)?);
        let body = call(
            with_key(get, key.as_deref()),
            nexus_share::hub::MAX_LEASES_BYTES,
            CALL,
        )
        .await?;
        let policy = nexus_pq_sign::hybrid::Policy::from_env();
        let a =
            nexus_share::hub::parse_leases(&body, &cid, &root, &publisher, policy, now())?;
        Ok(json!({"ok": true, "cid": cid, "providers": a.providers, "publisher_online": a.publisher_online,
            "covered_until": a.covered_until, "state": a.state}))
    }
    .await;
    respond(r)
}

/// One installed item that the hub says too few people keep.
#[derive(Debug, Clone)]
struct InNeed {
    need: Needed,
    bytes: u64,
    title: String,
    name: String,
    version: String,
}

/// Asks the hub for the items in need, the ones with the fewest keepers first.
///
/// # Errors
/// Codes of [`hub_of`] and of the hub request, `bad_needed`.
///
/// # Security
/// The whole list is asked for and compared here, so the hub does not learn what is installed (CWE-359).
async fn ask_needed(state: &Arc<RuntimeAppState>, sd: &Path) -> Result<Vec<Needed>, String> {
    let (hub, key) = hub_of(state, sd).await?;
    let client = crate::share_ipfs::client()?;
    let mut out: Vec<Needed> = Vec::new();
    for page in 0..NEEDED_PAGES {
        let url = hub.needed_url(page * nexus_share::hub::NEEDED_PAGE);
        let get = with_key(client.get(url), key.as_deref());
        let body = call(get, nexus_share::hub::MAX_NEEDED_BYTES, CALL).await?;
        let (rows, had) = nexus_share::hub::parse_needed(&body)?;
        out.extend(rows);
        if had < nexus_share::hub::NEEDED_PAGE {
            break;
        }
    }
    Ok(out)
}

/// The items of `list` that are installed here, may be shared, and are not promised beyond `until`.
///
/// # Errors
/// `keep_unreadable`.
fn here_and_needed(swarm_dir: &Path, list: &[Needed], until: u64) -> Result<Vec<InNeed>, String> {
    let kept = read(swarm_dir)?.items;
    let (items, _) = crate::share_installed::installed_items(swarm_dir);
    let mut seen = std::collections::HashSet::new();
    Ok(list
        .iter()
        .filter(|n| seen.insert(n.cid.as_str()))
        .filter(|n| !kept.iter().any(|k| k.cid == n.cid && k.until > until))
        .filter_map(|n| {
            let i = items.iter().find(|i| i.cid == n.cid)?;
            let m = &i.signed.v.manifest;
            // SECURITY: neither a withdrawn item nor one that may not be copied is suggested; doubt counts as withdrawn.
            nexus_share::licence::may_seed(m).ok()?;
            crate::share_hub::check_revoked(swarm_dir, &i.cid, &i.signed.v.publisher_key).ok()?;
            Some(InNeed {
                need: n.clone(),
                bytes: i.bytes,
                title: m.title.clone(),
                name: m.name.clone(),
                version: m.version.clone(),
            })
        })
        .collect())
}

/// Body of `POST /v1/nexus/swarm/share/needed`: nothing.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NeededRequest {}

/// `POST /v1/nexus/swarm/share/needed` (management token): the installed items that too few people keep.
pub async fn handle_needed(
    State(state): State<Arc<RuntimeAppState>>,
    Json(_): Json<NeededRequest>,
) -> Response {
    let Some(sd) = share_dir() else {
        return no_folder();
    };
    let r = async {
        let list = ask_needed(&state, &sd).await?;
        off_thread(move || {
            let rows: Vec<Value> = here_and_needed(&sd, &list, now())?
                .into_iter()
                .map(|i| {
                    json!({"cid": i.need.cid, "providers": i.need.providers, "title": i.title, "name": i.name,
                        "covered_until": (i.need.covered_until > 0).then_some(i.need.covered_until),
                        "version": i.version, "bytes": i.bytes})
                })
                .collect();
            Ok(json!({"ok": true, "items": rows, "listed": list.len()}))
        })
        .await
    }
    .await;
    respond(r)
}

/// Body of `POST /v1/nexus/swarm/share/keep/help`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelpRequest {
    pub on: bool,
}

/// `POST /v1/nexus/swarm/share/keep/help` (management token). Switching it off ends no promise.
pub async fn handle_help(Json(req): Json<HelpRequest>) -> Response {
    let Some(sd) = share_dir() else {
        return no_folder();
    };
    respond(
        off_thread(move || {
            let at = now();
            change(&sd, at, |f| {
                f.help = req.on;
                // A person who switches it on sees it work soon, not half a day later.
                f.helped_at = None;
                Ok(())
            })?;
            record(if req.on {
                "share-help-on"
            } else {
                "share-help-off"
            });
            view(&sd, store().as_deref(), at)
        })
        .await,
    )
}

/// What one round of help promises: at most [`HELP_ITEMS`], and with everything already promised at most `most` bytes.
fn choose(swarm_dir: &Path, list: &[Needed], at: u64, most: u64) -> Result<Vec<InNeed>, String> {
    let f = read(swarm_dir)?;
    let size = |cid: &str| {
        signed_manifest(swarm_dir, cid)
            .ok()
            .flatten()
            .map_or(0, |s| s.v.manifest.files.iter().map(|f| f.bytes).sum())
    };
    let mut used: u64 = f
        .items
        .iter()
        .filter(|k| k.until > at)
        .map(|k| size(&k.cid))
        .sum();
    let mut out = Vec::new();
    for i in here_and_needed(swarm_dir, list, at + RENEW)? {
        // A renewed item is counted already.
        let more = if f.items.iter().any(|k| k.cid == i.need.cid && k.until > at) {
            0
        } else {
            i.bytes
        };
        // SECURITY: bounds on what a hub's list can make this computer hold (CWE-400).
        if f.not_these.contains(&i.need.cid) || used.saturating_add(more) > most {
            continue;
        }
        used += more;
        out.push(i);
        if out.len() == HELP_ITEMS {
            break;
        }
    }
    Ok(out)
}

/// One round of help, when it is switched on and due. Returns how many items were promised.
///
/// # Errors
/// Codes of [`ask_needed`] and [`read`]. The next try is then only after the usual time.
async fn help_round(
    state: &Arc<RuntimeAppState>,
    sd: &Path,
    store: &Arc<DiskBlocks>,
    at: u64,
) -> Result<usize, String> {
    let dir = sd.to_path_buf();
    let due = off_thread(move || {
        let f = read(&dir)?;
        if !f.help || f.helped_at.is_some_and(|t| t <= at && at - t < HELP_EVERY) {
            return Ok(false);
        }
        // Written first: a hub that fails is asked again after the usual time, not every few minutes.
        change(&dir, at, |f| {
            f.helped_at = Some(at);
            Ok(())
        })?;
        Ok(true)
    })
    .await?;
    if !due {
        return Ok(0);
    }
    let list = ask_needed(state, sd).await?;
    let dir = sd.to_path_buf();
    let mut n = 0;
    for i in off_thread(move || choose(&dir, &list, at, cap_bytes(&dir) / 2)).await? {
        let dir = sd.to_path_buf();
        // SECURITY: switching help off or the swarm off counts at once, also in the middle of a round (CWE-862).
        if !off_thread(move || Ok(read(&dir)?.help)).await? || self::store().is_none() {
            break;
        }
        let req = KeepRequest {
            cid: i.need.cid,
            days: HELP_DAYS,
            announce: true,
        };
        // An item that cannot be kept (changed files, no space) does not stop the others.
        if promise(state, sd, store, &req, at, true).await.is_ok() {
            n += 1;
        }
    }
    Ok(n)
}

/// Runs the rounds of help for as long as the runtime runs. Without the switch it reads one small file and does nothing.
pub async fn help_loop(state: Arc<RuntimeAppState>) {
    loop {
        tokio::time::sleep(Duration::from_secs(20)).await;
        if let Some((_, store, sd)) = crate::swarm_node::community() {
            if help_round(&state, &sd, &store, now())
                .await
                .is_ok_and(|n| n > 0)
            {
                record("share-help-kept");
            }
        }
    }
}

/// Body of `POST /v1/nexus/swarm/share/space`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpaceRequest {
    /// 1 to 2,000.
    pub cap_gb: u64,
}

/// Saves the space for shared items and clears what no longer fits, except promised items.
///
/// # Errors
/// `bad_cap`, `keep_unreadable`, `write_failed`; `store_full` when the promised items alone are larger.
fn set_space(
    swarm_dir: &Path,
    store: Option<&DiskBlocks>,
    cap_gb: u64,
    at: u64,
) -> Result<(), String> {
    if !(1..=MAX_CAP_GB).contains(&cap_gb) {
        return Err("bad_cap".into());
    }
    if let Some(s) = store {
        let _one = ROOM.lock().unwrap_or_else(|p| p.into_inner());
        let before = s.max_bytes();
        s.set_max_bytes(cap_gb * GB);
        let done = match make_room(swarm_dir, s, "", 0) {
            // A full drive is no reason to refuse a smaller space.
            Err(e) if e == "disk_floor" => Ok(()),
            r => r,
        };
        if let Err(e) = done {
            s.set_max_bytes(before);
            return Err(e);
        }
    }
    change(swarm_dir, at, |f| {
        f.cap_gb = Some(cap_gb);
        Ok(())
    })
}

/// `POST /v1/nexus/swarm/share/space` (management token).
pub async fn handle_space(Json(req): Json<SpaceRequest>) -> Response {
    let Some(sd) = share_dir() else {
        return no_folder();
    };
    respond(
        off_thread(move || {
            let (st, at) = (store(), now());
            set_space(&sd, st.as_deref(), req.cap_gb, at)?;
            view(&sd, st.as_deref(), at)
        })
        .await,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::share_installed::testkit::{install, Scratch};
    use nexus_share::kinds::Kind;

    const NOW: u64 = 1_800_000_000;

    fn item(d: &Scratch, name: &str, fill: u8) -> String {
        let text = vec![fill; 100_000];
        let s = install(
            d,
            "key",
            Kind::Prompt,
            name,
            "1.0.0",
            &[("prompt.md", b"Say hello."), ("notes/more.txt", &text)],
        );
        crate::share_routes::index_add(&d.0, &s.bytes).unwrap();
        s.v.manifest_cid.to_string()
    }

    fn ask(cid: &str, days: u64) -> KeepRequest {
        KeepRequest {
            cid: cid.into(),
            days,
            announce: false,
        }
    }

    fn open(d: &Scratch) -> DiskBlocks {
        DiskBlocks::open(&d.0.join("blocks"), GB).unwrap()
    }

    /// A kept item is served from the installed files, stays when room is needed, and goes after its time.
    #[test]
    fn a_promise_holds_until_it_ends() {
        let d = Scratch::new("keep");
        let st = open(&d);
        let (a, b) = (item(&d, "one", b'a'), item(&d, "two", b'b'));
        let (_, ra) = keep(&d.0, &st, &ask(&a, 14), now(), false).unwrap();
        assert!(missing(&st, &ra, 100).unwrap().is_empty());
        let v = view(&d.0, Some(&st), now()).unwrap();
        assert_eq!(
            (&v["items"][0]["cid"], &v["items"][0]["held"]),
            (&json!(a), &json!(true))
        );
        assert_eq!(
            (&v["items"][0]["name"], &v["cap_gb"]),
            (&json!("one"), &json!(20))
        );
        // The second item is only shared, not promised.
        let sb = signed_manifest(&d.0, &b).unwrap().unwrap();
        fill(&d.0, &st, &sb).unwrap();
        let rb = Cid::parse(&sb.v.manifest.root_cid).unwrap();
        st.set_max_bytes(st.used_bytes());
        make_room(&d.0, &st, "", 1000).unwrap();
        assert!(st.has(&ra) && !st.has(&rb), "the promised item stays");
        // Nothing but the promise is left: no room, and the promise is not broken.
        assert_eq!(make_room(&d.0, &st, "", GB).unwrap_err(), "store_full");
        assert!(st.has(&ra));
        // An ended promise is not shown and does not hold any more.
        assert_eq!(
            view(&d.0, None, now() + 15 * 86_400).unwrap()["items"],
            json!([])
        );
        change(&d.0, 0, |f| {
            f.items[0].until = 1;
            Ok(())
        })
        .unwrap();
        make_room(&d.0, &st, "", 150_000).unwrap();
        assert!(!st.has(&ra));
    }

    fn need(cid: &str, providers: u64) -> Needed {
        Needed {
            cid: cid.into(),
            providers,
            covered_until: 0,
        }
    }

    /// Help takes installed items only, in the hub's order, within its bounds, and respects a stop by the person.
    #[test]
    fn help_chooses_within_its_bounds() {
        let d = Scratch::new("keep-help");
        let st = open(&d);
        let all: Vec<String> = (0..7u8)
            .map(|i| item(&d, &format!("item-{i}"), b'a' + i))
            .collect();
        let stranger = Cid::of(nexus_share::cid::CODEC_RAW, b"x").to_string();
        let mut list = vec![need(&stranger, 0), need(&all[0], 0)];
        list.extend(all.iter().map(|c| need(c, 1)));
        let cids = |v: Vec<InNeed>| v.into_iter().map(|i| i.need.cid).collect::<Vec<_>>();
        assert_eq!(cids(choose(&d.0, &list, NOW, GB).unwrap()), all[..5]);
        // Bytes count, not only items: room for two and a half gives two.
        assert_eq!(choose(&d.0, &list, NOW, 250_025).unwrap().len(), 2);
        // A long promise leaves the list, one that ends soon can be made again.
        keep(&d.0, &st, &ask(&all[0], 14), NOW, true).unwrap();
        assert_eq!(cids(choose(&d.0, &list, NOW, GB).unwrap()), all[1..6]);
        assert_eq!(cids(here_and_needed(&d.0, &list, NOW).unwrap()), all[1..]);
        assert_eq!(
            cids(choose(&d.0, &list, NOW + 13 * 86_400, GB).unwrap()),
            all[..5]
        );
        // What the person ended stays ended, until the person keeps it again.
        change(&d.0, NOW, |f| {
            f.not_these.push(all[1].clone());
            Ok(())
        })
        .unwrap();
        assert_eq!(cids(choose(&d.0, &list, NOW, GB).unwrap()), all[2..7]);
        keep(&d.0, &st, &ask(&all[1], 1), NOW, false).unwrap();
        assert_eq!(read(&d.0).unwrap().not_these, Vec::<String>::new());
        let v = view(&d.0, Some(&st), NOW).unwrap();
        assert_eq!(v["help"], json!(false));
        assert_eq!(v["items"][0]["auto"], json!(true));
        assert_eq!(v["items"][1]["auto"], json!(false));
    }

    #[test]
    fn what_cannot_be_kept_is_refused_and_leaves_nothing() {
        let d = Scratch::new("keep-refused");
        let st = open(&d);
        let a = item(&d, "one", b'a');
        for days in [0, 31, u64::MAX] {
            assert_eq!(
                keep(&d.0, &st, &ask(&a, days), NOW, false).unwrap_err(),
                "bad_days"
            );
        }
        let none = Cid::of(nexus_share::cid::CODEC_RAW, b"x").to_string();
        assert_eq!(
            keep(&d.0, &st, &ask(&none, 1), NOW, false).unwrap_err(),
            "not_listed"
        );
        // A changed file: nothing is served, and there is no promise.
        let f = installed_dir(&share_root(&d.0), &a).join("prompt.md");
        std::fs::write(&f, b"Say something else.").unwrap();
        assert_eq!(
            keep(&d.0, &st, &ask(&a, 5), now(), false).unwrap_err(),
            "files_changed"
        );
        assert_eq!(st.used_bytes(), 0);
        assert_eq!(read(&d.0).unwrap().items, vec![]);
        // Removing an item ends its promise.
        std::fs::write(&f, b"Say hello.").unwrap();
        keep(&d.0, &st, &ask(&a, 5), now(), false).unwrap();
        forget(&d.0, &a);
        assert_eq!(read(&d.0).unwrap().items, vec![]);
        // An older promise survives a failed new one.
        std::fs::write(&f, b"Say hello.").unwrap();
        keep(&d.0, &st, &ask(&a, 5), now(), false).unwrap();
        let old = read(&d.0).unwrap().items;
        std::fs::write(&f, b"Say something else.").unwrap();
        st.remove(&Cid::parse(&old[0].root).unwrap());
        assert!(keep(&d.0, &st, &ask(&a, 9), now(), false).is_err());
        assert_eq!(read(&d.0).unwrap().items, old);
        std::fs::remove_dir_all(installed_dir(&share_root(&d.0), &a)).unwrap();
        assert_eq!(
            keep(&d.0, &st, &ask(&a, 5), now(), false).unwrap_err(),
            "not_here"
        );
    }

    #[test]
    fn a_damaged_file_is_an_error_and_removes_nothing() {
        let d = Scratch::new("keep-bad");
        let st = open(&d);
        let a = item(&d, "one", b'a');
        let (_, root) = keep(&d.0, &st, &ask(&a, 5), now(), false).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(file(&d.0)).unwrap().permissions().mode();
            assert_eq!(m & 0o077, 0, "owner only");
        }
        st.set_max_bytes(1);
        for bad in [
            "",
            "[]",
            r#"{"items":[],"x":1}"#,
            r#"{"cap_gb":0}"#,
            r#"{"help":1}"#,
            r#"{"not_these":["../x"]}"#,
            r#"{"items":[{"cid":"../x","root":"y","since":0,"until":9}]}"#,
        ] {
            std::fs::write(file(&d.0), bad).unwrap();
            assert_eq!(read(&d.0).unwrap_err(), "keep_unreadable");
            assert_eq!(make_room(&d.0, &st, "", 1).unwrap_err(), "keep_unreadable");
            assert_eq!(cap_bytes(&d.0), 20 * GB);
            assert_eq!(std::fs::read_to_string(file(&d.0)).unwrap(), bad);
        }
        assert!(st.has(&root));
    }

    #[test]
    fn the_space_is_saved_and_a_running_download_stays() {
        let d = Scratch::new("keep-space");
        let st = open(&d);
        for bad in [0, 2001, u64::MAX] {
            assert_eq!(set_space(&d.0, Some(&st), bad, NOW).unwrap_err(), "bad_cap");
        }
        set_space(&d.0, Some(&st), 3, NOW).unwrap();
        assert_eq!((st.max_bytes(), cap_bytes(&d.0)), (3 * GB, 3 * GB));
        let s = signed_manifest(&d.0, &item(&d, "one", b'a'))
            .unwrap()
            .unwrap();
        fill(&d.0, &st, &s).unwrap();
        st.set_max_bytes(10);
        let loading = Loading::start(&s.v.manifest.root_cid);
        assert_eq!(make_room(&d.0, &st, "", 0).unwrap_err(), "store_full");
        drop(loading);
        make_room(&d.0, &st, "", 0).unwrap();
        assert_eq!(st.used_bytes(), 0);
    }

    #[test]
    fn unknown_faults_are_not_shown() {
        assert_eq!(shown("/home/x: denied"), "keep_unavailable");
        assert_eq!(
            shown("licence_pointer_only:licence_unknown"),
            "licence_pointer_only:licence_unknown"
        );
        assert_eq!(shown("store_full"), "store_full");
    }
}
