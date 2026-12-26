//! File: crates/nexus-runtime/src/swarm_node.rs
//!
//! Purpose: runs the peer swarm inside `nexus-runtime serve` (plan task `SWM-9`). After the user's consent it starts
//! the swarm manager from `nexus-swarm`, joins the swarm of every GGUF model in the models folder (when seeding or
//! shared compute is on), leaves a swarm when its model is deleted, fetches models from peers on request, and stops at
//! once when the swarm is turned off or the kill switch is engaged.
//!
//! Inputs/outputs and trust boundaries:
//! - Local: the settings file and node key (per-user folder), GGUF files in the models folder, a manifest cache in
//!   `swarm/manifests/` next to the settings file.
//! - Network: everything goes through the manager (authenticated, encrypted sessions; verified slices).
//! - HTTP: `POST /v1/nexus/swarm/fetch` (management token) with a swarm id and file names; untrusted body.
//!
//! Security controls:
//! - Consent and kill switch (`SWM-D3`, NIST SC-24): [`reconcile`] starts the manager only when the settings say
//!   on with the current consent and the kill switch is released; it stops it otherwise. `NEXUS_SWARM_NETWORK=0`
//!   keeps networking off whatever the settings say (operator override, NIST CM-7).
//! - Only GGUF files directly in the models folder are listed, only with `seed` or shared compute on; their slices are
//!   uploaded only with `seed` on (least functionality, CWE-200, NIST CM-7).
//! - A change of the switches or of the trusted peers restarts the manager, so a switch that is turned off stops
//!   working at once and not at the next start (NIST AC-3).
//! - Fetch: swarm id must be 64 hex characters, at most 16 names, each a plain file name checked again by the
//!   download (CWE-22); never overwrites (CWE-367); disk cap from settings (CWE-400); one fetch at a time (CWE-770).
//! - Audit (NIST AU-2, CWE-117): start, stop, fetch start and result are recorded as fixed-text security events.
//!
//! Dependencies: nexus-swarm (manager, manifest), `swarm_manifest` (GGUF manifests, SWM-4), nexus-ollama (split
//! names), sha2, hex, tokio.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use nexus_swarm::capability::CapabilitySwitches;
use nexus_swarm::identity::NodeIdentity;
use nexus_swarm::manager::{ManagerConfig, ManagerStatus, SwarmManager};
use nexus_swarm::manifest::{self, Manifest};
use nexus_swarm::settings::{self as ss, kill};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::server::RuntimeAppState;

/// Operator override: `0` keeps swarm networking off.
pub const ENV_NETWORK: &str = "NEXUS_SWARM_NETWORK";
/// SECURITY-WARNING: INSECURE — DEV ONLY (`SWM-13`). Operator override: `1` lets the key-pinned rendezvous and relay
/// servers in `swarm.json` sit at private LAN addresses (two NATs on one machine or site). Read from the process
/// environment only, never from `swarm.json` or a route, so a settings writer cannot widen what the node dials
/// (CWE-918). Each start with it on is logged as a security event.
pub const ENV_PRIVATE_SERVERS: &str = "NEXUS_SWARM_PRIVATE_SERVERS";
/// How often the models folder is rescanned and the manager reconciled with the settings.
const RESCAN_EVERY: Duration = Duration::from_secs(60);
/// Most file names in one fetch.
const MAX_FETCH_NAMES: usize = 16;

/// The running node: the manager plus the files it already shares (so they are hashed once per run).
struct Node {
    manager: SwarmManager,
    shared: HashSet<PathBuf>,
    /// Who may get what from this node, as it was when the manager started.
    access: StartAccess,
    /// `share_diag` when the manager started (its switches are fixed at start; DIAG-6).
    diag: bool,
    /// The community block store when `share_community` was on at start (CSH-12b); `None` otherwise.
    share_store: Option<Arc<nexus_share::blocks::DiskBlocks>>,
    /// Benchmark records shared with peers when `share_bench` was on at start (NBS-34).
    bench: Option<Arc<nexus_bench::swarm::RecordStore>>,
    /// `share_bench` (with `share_community`) when the manager started; kept apart from `bench` so a store that can't
    /// be opened does not restart the node every minute.
    bench_on: bool,
    /// Training records shared with peers when `share_distil` was on at start (DST-9).
    distil: Option<Arc<nexus_bench::swarm::RecordStore>>,
    /// Ledger and known signers when the manager started; `None` when training records were not to be shared.
    distil_on: Option<crate::distil_swarm::Sharing>,
    /// The swarm state folder (holds `share-blocks/` and the community `share/` folders, CSH-11).
    swarm_dir: PathBuf,
}

/// The part of the settings that a manager keeps from its start: the switches and the trusted peers. [`reconcile`]
/// restarts the manager when it changes.
#[derive(Debug, PartialEq, Eq)]
struct StartAccess {
    switches: CapabilitySwitches,
    trusted: HashSet<[u8; 32]>,
}

impl StartAccess {
    /// Reads it from the settings `s`. `share_diag` and `share_community` are left out, because [`reconcile`] has a
    /// check of its own for each of them.
    fn of(s: &ss::SwarmSettings) -> Self {
        let mut switches = s.switches(false);
        switches.share_diag = false;
        switches.share_community = false;
        Self {
            switches,
            trusted: s.trusted_set(),
        }
    }
}

/// The swarm fetch handle and community block store while the node runs with `share_community` on (CSH-12b), for
/// seeding and fetching community packages. `None` when the swarm is off or community sharing is off.
pub fn community() -> Option<(
    nexus_swarm::manager::FetchHandle,
    Arc<nexus_share::blocks::DiskBlocks>,
    PathBuf,
)> {
    let g = slot();
    let n = g.as_ref()?;
    Some((
        n.manager.fetch_handle(),
        Arc::clone(n.share_store.as_ref()?),
        n.swarm_dir.clone(),
    ))
}

/// The swarm fetch handle and the benchmark record store while the node shares them (NBS-34); `None` otherwise.
pub fn bench() -> Option<(
    nexus_swarm::manager::FetchHandle,
    Arc<nexus_bench::swarm::RecordStore>,
)> {
    let g = slot();
    let n = g.as_ref()?;
    Some((n.manager.fetch_handle(), Arc::clone(n.bench.as_ref()?)))
}

/// The swarm fetch handle, the training record store and what it was opened with while the node shares them (DST-9);
/// `None` otherwise.
pub fn distil() -> Option<(
    nexus_swarm::manager::FetchHandle,
    Arc<nexus_bench::swarm::RecordStore>,
    crate::distil_swarm::Sharing,
)> {
    let g = slot();
    let n = g.as_ref()?;
    Some((
        n.manager.fetch_handle(),
        Arc::clone(n.distil.as_ref()?),
        n.distil_on.clone()?,
    ))
}

/// The running node. Held only for short, non-blocking steps (never across STUN, hashing or downloads), so the
/// status route never waits on network or disk work.
fn slot() -> std::sync::MutexGuard<'static, Option<Node>> {
    static SLOT: OnceLock<Mutex<Option<Node>>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

/// Serializes [`reconcile`] calls so two callers never start two managers.
fn reconcile_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// Last error or fetch result, for the status route (fixed codes only).
fn last_event() -> &'static Mutex<Option<String>> {
    static LAST: OnceLock<Mutex<Option<String>>> = OnceLock::new();
    LAST.get_or_init(|| Mutex::new(None))
}

fn set_last(s: &str) {
    *last_event().lock().unwrap_or_else(|p| p.into_inner()) = Some(s.to_string());
}

fn record(cause: &str) {
    crate::security_events::record(
        crate::security_events::EventKind::ExposureChange,
        "swarm",
        cause,
        "",
    );
}

/// Runs `f` with the running swarm manager, or returns `None` when the swarm is off (network training, NT-08).
///
/// # Security
/// The node slot is held only while `f` runs; callers pass short, non-blocking calls (subscribe, publish, strike),
/// never network or disk work. The manager itself enforces `share_nxu`, consent and the kill switch.
pub fn with_manager<R>(f: impl FnOnce(&SwarmManager) -> R) -> Option<R> {
    slot().as_ref().map(|n| f(&n.manager))
}

/// Whether the operator turned networking off with `NEXUS_SWARM_NETWORK=0`.
pub fn network_disabled() -> bool {
    std::env::var(ENV_NETWORK)
        .map(|v| v.trim() == "0")
        .unwrap_or(false)
}

/// Whether the operator set `NEXUS_SWARM_PRIVATE_SERVERS=1` (INSECURE — DEV ONLY, see [`ENV_PRIVATE_SERVERS`]).
pub fn private_servers_allowed() -> bool {
    std::env::var(ENV_PRIVATE_SERVERS)
        .map(|v| v.trim() == "1")
        .unwrap_or(false)
}

/// Build the manifest of a GGUF model (single file or the first file of a split set) with the swarm-wide slice size,
/// so every node holding the same files derives the same swarm id.
///
/// # Returns
/// The manifest and the files in shard order.
///
/// # Errors
/// A short reason when the file is not a readable GGUF model or the plan does not fit the manifest limits.
///
/// # Security
/// Every byte is hashed from the files themselves (CWE-345); see `swarm_manifest::gguf_manifest`.
pub fn gguf_manifest(path: &Path) -> Result<(Manifest, Vec<PathBuf>), String> {
    let set = nexus_ollama::big_model::ShardSet::open(path)
        .map_err(|e| format!("swarm-manifest-gguf: {e}"))?;
    let m =
        crate::swarm_manifest::gguf_manifest(path, crate::swarm_manifest::SWARM_SLICE_BYTES, None)?;
    Ok((m, set.paths))
}

/// Cached manifest of `path`, keyed by path, size and modification time, or a freshly built one.
///
/// # Security
/// The cache lives in the per-user swarm folder; a cached manifest is used only for files this node shares, and a
/// wrong one only makes peers refuse our slices (they verify every slice), never accept bad data.
fn cached_manifest(cache: &Path, path: &Path) -> Result<(Manifest, Vec<PathBuf>), String> {
    let meta = std::fs::metadata(path).map_err(|_| "cannot read model file".to_string())?;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let key = hex::encode(Sha256::digest(
        format!("{}\n{}\n{mtime}", path.display(), meta.len()).as_bytes(),
    ));
    let file = cache.join(format!("{key}.bin"));
    if let Ok(b) = std::fs::read(&file) {
        if let Ok(m) = manifest::decode(&b) {
            let set = nexus_ollama::big_model::ShardSet::open(path)
                .map_err(|e| format!("not a GGUF model: {e}"))?;
            if set.paths.len() == m.shards.len() {
                return Ok((m, set.paths));
            }
        }
    }
    let (m, paths) = gguf_manifest(path)?;
    if std::fs::create_dir_all(cache).is_ok() {
        let tmp = cache.join(format!("{key}.tmp"));
        if std::fs::write(&tmp, m.encode()).is_ok() {
            let _ = std::fs::rename(&tmp, &file);
        }
    }
    Ok((m, paths))
}

/// GGUF files directly in `dir` (split sets by their first file only).
fn gguf_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("gguf"))
        })
        .filter(|p| {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            match nexus_ollama::big_model::parse_split_name(name) {
                Some((_, i, _)) => i == 1,
                None => true,
            }
        })
        .collect();
    out.sort();
    out
}

/// Start or stop the swarm to match the settings, then (when running) leave swarms of deleted models and join new
/// ones. Safe to call often; does nothing when nothing changed.
///
/// # Security
/// Starts only with consent, a released kill switch and networking not turned off by the operator (SWM-D3).
pub async fn reconcile(models_dir: PathBuf) {
    let _one = reconcile_lock().lock().await;
    let Some(path) = crate::swarm_api::default_settings_path() else {
        return;
    };
    let settings = {
        let p = path.clone();
        tokio::task::spawn_blocking(move || ss::load(&p))
            .await
            .ok()
            .and_then(|r| r.ok())
    };
    let want = settings.as_ref().is_some_and(|s| s.switches(false).enabled)
        && !kill::is_engaged()
        && !network_disabled();
    if !want {
        let old = slot().take();
        if let Some(node) = old {
            node.manager.stop();
            record("swarm-stopped");
        }
        return;
    }
    let settings = settings.unwrap_or_default();
    // This node computes stages for peers: inference, training, or both.
    let compute = settings.inference.enabled || settings.training.enabled;
    let swarm_dir = crate::swarm_api::identity_path(&path)
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default();
    // DST-9: read outside the slot lock; the signers and the ledger come from the person's distillation settings.
    let distil_on = if settings.share_community && settings.share_distil {
        tokio::task::spawn_blocking(crate::distil_swarm::sharing)
            .await
            .unwrap_or(None)
    } else {
        None
    };
    // DIAG-6: a manager started with `share_diag` off cannot serve the diagnostics topic; restart it when the person
    // turns sharing on. Turning it off needs no restart: the publisher withdraws the report at once.
    {
        let mut g = slot();
        if g.as_ref().is_some_and(|n| !n.diag && settings.share_diag) {
            if let Some(n) = g.take() {
                n.manager.stop();
                record("swarm-restarted-share-diag");
            }
        }
        // CSH-12b: the community hook and advert are fixed at start too; restart when the switch changes either way,
        // so turning it off stops serving blocks at once (NIST AC-3).
        if g.as_ref()
            .is_some_and(|n| n.share_store.is_some() != settings.share_community)
        {
            if let Some(n) = g.take() {
                n.manager.stop();
                record("swarm-restarted-share-community");
            }
        }
        // NBS-34: the same for benchmark records.
        if g.as_ref()
            .is_some_and(|n| n.bench_on != (settings.share_community && settings.share_bench))
        {
            if let Some(n) = g.take() {
                n.manager.stop();
                record("swarm-restarted-share-bench");
            }
        }
        // DST-9: the same for training records, also when another signer is believed or no longer believed.
        if g.as_ref().is_some_and(|n| n.distil_on != distil_on) {
            if let Some(n) = g.take() {
                n.manager.stop();
                record("swarm-restarted-share-distil");
            }
        }
        // SECURITY: the same for every other switch and for the trusted peers. Without it a node went on uploading
        // slices after the person turned `seed` off, until the next start (NIST AC-3).
        if g.as_ref()
            .is_some_and(|n| n.access != StartAccess::of(&settings))
        {
            if let Some(n) = g.take() {
                n.manager.stop();
                record("swarm-restarted-switches");
            }
        }
    }
    let running = slot().is_some();
    if !running {
        let id_path = crate::swarm_api::identity_path(&path);
        let id = match tokio::task::spawn_blocking(move || NodeIdentity::load_or_create(&id_path))
            .await
            .unwrap_or(Err("swarm-identity-error"))
        {
            Ok(id) => id,
            Err(code) => {
                // The status names the reason (fixed codes, no path and no key byte, CWE-532), so that a key file
                // which others can read is not mistaken for a damaged one.
                set_last(code);
                return;
            }
        };
        // Started without holding the slot: STUN can take seconds.
        let mut cfg = ManagerConfig::new(settings.clone(), Arc::new(id), swarm_dir.clone());
        if private_servers_allowed() {
            // SECURITY: audit every start with the dev-only widening on (NIST AU-2).
            cfg.private_servers = true;
            record("private-servers-on");
        }
        // SWM-11 / SWM-19: serve stages of shared models only when the user turned inference or training sharing on;
        // the swarm layer checks per request which switch and peer scope (trusted / all) cover the stage: inference
        // stages need the inference switch, LoRA training stages the training switch (NIST AC-3).
        if compute {
            let audit: nexus_swarm::stage::StageAudit =
                Arc::new(|_peer: &[u8; 32]| record("stage-served-untrusted-peer"));
            cfg.stages = Some(nexus_swarm::stage::StageHooks {
                backend: crate::swarm_stage::shared_backend(),
                audit: Some(audit),
            });
        }
        // ADR-038 E10 / E9d: one grant store for the process, shared with the p2p profile grant routes.
        cfg.grants = crate::swarm_grants::store();
        // CSH-12b: seed community packages only with the user's `share_community` switch on (off by default). A store
        // that cannot be opened (for example a symlinked folder) leaves community sharing off and is recorded.
        let mut share_store = None;
        let mut bench = None;
        let mut distil = None;
        if settings.share_community {
            let dir = swarm_dir.clone();
            match tokio::task::spawn_blocking(move || {
                crate::share_node::open_store(&dir, crate::share_node::DEFAULT_STORE_BYTES)
            })
            .await
            .unwrap_or(Err("join".into()))
            {
                Ok(st) => {
                    if settings.share_bench {
                        let (dir, keys) = (swarm_dir.clone(), settings.bench_known_keys.clone());
                        bench = tokio::task::spawn_blocking(move || {
                            crate::bench_swarm::open_store(&dir, &keys)
                        })
                        .await
                        .unwrap_or(Err("join".into()))
                        .ok();
                        if bench.is_none() {
                            record("bench-store-error");
                        }
                    }
                    if let Some(sharing) = distil_on.clone() {
                        let dir = swarm_dir.clone();
                        distil = tokio::task::spawn_blocking(move || {
                            crate::distil_swarm::open_store(&dir, &sharing.known)
                        })
                        .await
                        .unwrap_or(Err("join".into()))
                        .ok();
                        if distil.is_none() {
                            record("distil-store-error");
                        }
                    }
                    cfg.community = Some(crate::share_node::hook_with(
                        Arc::clone(&st),
                        bench.clone(),
                        distil.clone(),
                    ));
                    share_store = Some(st);
                }
                Err(_) => record("share-store-error"),
            }
        }
        match SwarmManager::start(cfg).await {
            Ok(manager) => {
                // SECURITY: the kill switch may have been engaged while STUN ran; never keep a manager then (SWM-D3).
                if kill::is_engaged() {
                    manager.stop();
                    return;
                }
                record("swarm-started");
                *slot() = Some(Node {
                    manager,
                    shared: HashSet::new(),
                    access: StartAccess::of(&settings),
                    diag: settings.share_diag,
                    share_store,
                    bench,
                    bench_on: settings.share_community && settings.share_bench,
                    distil,
                    distil_on,
                    swarm_dir: swarm_dir.clone(),
                });
            }
            Err(e) => {
                set_last(&e.to_string());
                return;
            }
        }
    }
    // Leave the swarms of deleted models; list the new models to join.
    let todo: Vec<PathBuf> = {
        let mut g = slot();
        let Some(node) = g.as_mut() else { return };
        if node.manager.leave_missing() > 0 {
            node.shared.retain(|p| p.is_file());
        }
        // A node is in a model's swarm to upload its slices or to compute stages of it; peers find it only there.
        if !settings.seed && !compute {
            return;
        }
        // SECURITY: only GGUF files directly in the models folder are listed. Without `seed` the node offers no
        // slices, and the slice server refuses every request for them (CWE-200, NIST CM-7).
        gguf_files(&models_dir)
            .into_iter()
            .filter(|f| !node.shared.contains(f))
            .collect()
    };
    let cache = swarm_dir.join("manifests");
    for f in todo {
        if kill::is_engaged() {
            return;
        }
        // Hashing runs outside the slot lock.
        let (c, f2) = (cache.clone(), f.clone());
        let built = tokio::task::spawn_blocking(move || cached_manifest(&c, &f2))
            .await
            .ok()
            .and_then(|r| r.ok());
        let mut g = slot();
        let Some(node) = g.as_mut() else { return };
        if let Some((m, files)) = built {
            let swarm = m.swarm_id();
            if node.manager.share(m, files).is_ok() && compute {
                crate::swarm_stage::shared_backend().register_path(swarm, f.clone());
            }
        }
        // Shared, or not shareable (not a GGUF model, too many slices): either way not retried this run.
        node.shared.insert(f);
    }
}

/// Stop the manager now, without waiting for a reconcile in progress (used by the kill route).
///
/// # Security
/// The kill switch must act at once (NIST SC-24): the process-wide switch has already stopped every task; this
/// closes the endpoint and drops the manager.
pub fn stop_now() {
    let old = slot().take();
    if let Some(node) = old {
        node.manager.stop();
        record("swarm-stopped");
    }
}

/// Reconcile at start and every minute for the life of the server.
pub async fn run_loop(models_dir: PathBuf) {
    let mut rx = kill::subscribe();
    loop {
        reconcile(models_dir.clone()).await;
        tokio::select! {
            _ = tokio::time::sleep(RESCAN_EVERY) => {}
            r = rx.changed() => { if r.is_err() { tokio::time::sleep(RESCAN_EVERY).await; } }
        }
    }
}

/// The running manager's status, or `None` when it is not running.
pub fn manager_status() -> Option<ManagerStatus> {
    slot().as_ref().map(|n| n.manager.status())
}

/// Add the live manager view to a status object built by `swarm_api::status_view`.
pub fn add_live_status(v: &mut Value) {
    let live = manager_status();
    if let Some(m) = live {
        v["networking"] = json!("running");
        v["peers"] = json!(m.peers);
        v["swarms"] = json!(m.swarms);
        v["public_address"] = json!(m.public_address);
        v["banned_peers"] = json!(m.banned_peers);
        v["downloaded_bytes"] = json!(m.downloaded_bytes);
        v["relay_connected"] = json!(m.relay_connected);
        v["node_id"] = json!(m.node_id);
        // SWM-13: show when the dev-only private-server widening is on, so it is never on unnoticed.
        if private_servers_allowed() {
            v["private_servers"] = json!(true);
        }
    } else {
        v["networking"] = json!(if network_disabled() {
            "off by NEXUS_SWARM_NETWORK"
        } else {
            "not running"
        });
    }
    v["last_event"] = json!(*last_event().lock().unwrap_or_else(|p| p.into_inner()));
}

/// Most peers listed by `GET /v1/nexus/swarm/peers` (CWE-400).
pub const MAX_LISTED_PEERS: usize = 200;

/// The peer list for the desktop (`SWM-10`): node id, heard on the LAN or not, swarms and capabilities, seconds until
/// the advert expires. Empty when the swarm is not running.
///
/// # Security
/// No addresses (advertised or observed) are included: the list shows who is in which swarm, not where they are
/// (CWE-200). The route needs the management token (`MANAGEMENT_READ_EXACT` in `server.rs`). Capped at
/// [`MAX_LISTED_PEERS`] entries (CWE-400).
pub fn peers_view() -> Value {
    let now = nexus_swarm::discovery::unix_now();
    let list = with_manager(|m| m.peers().live(now, MAX_LISTED_PEERS)).unwrap_or_default();
    let peers: Vec<Value> = list
        .iter()
        .map(|p| {
            let models: Vec<Value> = p
                .advert
                .models
                .iter()
                .map(|m| json!({"swarm": hex::encode(m.swarm), "caps": m.caps.iter().map(|c| c.name()).collect::<Vec<_>>()}))
                .collect();
            json!({
                "node_id": hex::encode(p.advert.node),
                "lan": p.lan,
                "models": models,
                "expires_in_s": p.advert.expires.saturating_sub(now),
            })
        })
        .collect();
    json!({"ok": true, "running": slot().is_some(), "peers": peers})
}

/// `GET /v1/nexus/swarm/peers` (management token): the peers this node knows about, without addresses.
pub async fn handle_peers() -> Response {
    Json(peers_view()).into_response()
}

/// Body of `POST /v1/nexus/swarm/fetch`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchRequest {
    /// The swarm id (64 lowercase hex characters).
    pub swarm: String,
    /// File names to write in the models folder, one per file of the model, in order.
    pub names: Vec<String>,
}

/// Check a fetch request's shape (the download checks the names again).
pub fn parse_fetch(r: &FetchRequest) -> Result<[u8; 32], String> {
    // SECURITY: allow-list the id format and bound the name list (CWE-20).
    if r.swarm.len() != 64
        || !r
            .swarm
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("swarm must be 64 lowercase hex characters".into());
    }
    if r.names.is_empty() || r.names.len() > MAX_FETCH_NAMES {
        return Err(format!("names must list 1 to {MAX_FETCH_NAMES} files"));
    }
    if r.names
        .iter()
        .any(|n| n.is_empty() || n.len() > 200 || n.contains(['/', '\\']) || n.starts_with('.'))
    {
        return Err("names must be plain file names".into());
    }
    let mut id = [0u8; 32];
    hex::decode_to_slice(&r.swarm, &mut id).map_err(|_| "bad swarm id".to_string())?;
    Ok(id)
}

/// `POST /v1/nexus/swarm/fetch` (management token): start downloading a model from peers into the models folder.
/// Answers 202 at once; the result shows in `last_event` of the status route and in the security log.
pub async fn handle_fetch(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<FetchRequest>,
) -> Response {
    let swarm = match parse_fetch(&req) {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({"ok": false, "error": e})),
            )
                .into_response()
        }
    };
    if slot().is_none() {
        return (
            StatusCode::CONFLICT,
            Json(json!({"ok": false, "error": "swarm is not running"})),
        )
            .into_response();
    }
    // SECURITY: one fetch at a time (CWE-770).
    static BUSY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if BUSY.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({"ok": false, "error": "a fetch is already running"})),
        )
            .into_response();
    }
    record("swarm-fetch-started");
    let dest = state.models_dir.clone();
    tokio::spawn(async move {
        // The slot is locked only while the handle is taken; the download runs without it.
        let result = slot().as_ref().map(|n| n.manager.fetch_handle());
        let outcome = match result {
            Some(h) => match h
                .fetch(swarm, &dest, req.names, Duration::from_secs(10))
                .await
            {
                Ok(r) if r.complete => "swarm-fetch-complete".to_string(),
                Ok(_) => "swarm-fetch-incomplete".to_string(),
                Err(e) => format!("swarm-fetch-failed: {e}"),
            },
            None => "swarm-fetch-failed: swarm-disabled".to_string(),
        };
        record(if outcome == "swarm-fetch-complete" {
            "swarm-fetch-complete"
        } else {
            "swarm-fetch-failed"
        });
        set_last(&outcome);
        BUSY.store(false, std::sync::atomic::Ordering::SeqCst);
    });
    (
        StatusCode::ACCEPTED,
        Json(json!({"ok": true, "started": true})),
    )
        .into_response()
}

/// Body of `POST /v1/nexus/swarm/generate` (`SWM-11`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageGenerateRequest {
    /// A GGUF file directly in the models folder that this node shares (plain file name).
    pub model: String,
    /// The prompt text (plain text, tokenized with a start token). Give this or `messages`, not both.
    #[serde(default)]
    pub prompt: String,
    /// Chat messages, rendered with the model's own chat template (as the chat route does). Give this or `prompt`.
    #[serde(default)]
    pub messages: Option<Vec<crate::tokenizer::ChatMessageInput>>,
    /// Sampling temperature (0 = greedy, the default; at most 2).
    #[serde(default)]
    pub temperature: Option<f32>,
    /// Nucleus cut-off in (0, 1] (default 0.9; used only when temperature > 0).
    #[serde(default)]
    pub top_p: Option<f32>,
    /// Top-k cut-off (default 40; 0 = off; at most 1000).
    #[serde(default)]
    pub top_k: Option<usize>,
    /// Sampler seed (default 42), so a sampled run can be repeated.
    #[serde(default)]
    pub seed: Option<u64>,
    /// Activation gate for every layer of the run, here and on the stage peers (`SWM-17`): `off`, `keep=`, `tau=`,
    /// `sdown=`, `sffn=` or `pred=` (default: this node's engine gate here, the peers' own engine gates there).
    #[serde(default)]
    pub gate: Option<String>,
    /// Tokens to generate (1..=256).
    #[serde(default = "default_stage_tokens")]
    pub max_tokens: usize,
    /// Peer stages to split the layers across (1..=4).
    #[serde(default = "default_stage_peers")]
    pub stages: usize,
    /// Layers kept on this node (default: an equal share; 0 = every layer on peers).
    #[serde(default)]
    pub local_layers: Option<usize>,
}

fn default_stage_tokens() -> usize {
    32
}

fn default_stage_peers() -> usize {
    1
}

/// Most generated tokens per staged request.
const MAX_STAGE_TOKENS: usize = 256;
/// Most peer stages per request.
const MAX_STAGE_PEERS: usize = 4;
/// Largest prompt (or total message text) in bytes.
const MAX_STAGE_PROMPT: usize = 16 * 1024;
/// Most chat messages per staged request.
const MAX_STAGE_MESSAGES: usize = 64;
/// Staged generations running at once on this node (`SWM-16`: sessions sharing stage peers).
pub const MAX_STAGED_RUNS: usize = 4;
/// A decode step slower than this on one peer counts toward moving its stage (`SWM-16`).
pub const STAGE_SLOW_STEP: Duration = Duration::from_secs(2);

/// Check a staged-generation request's shape.
///
/// # Security
/// Allow-listed plain file name ending in `.gguf` (CWE-22), bounded prompt, tokens and stages (CWE-20, CWE-400).
pub fn parse_stage_generate(r: &StageGenerateRequest) -> Result<(), String> {
    if r.model.is_empty()
        || r.model.len() > 200
        || r.model.contains(['/', '\\'])
        || r.model.starts_with('.')
        || !r.model.ends_with(".gguf")
    {
        return Err("model must be a plain .gguf file name in the models folder".into());
    }
    match &r.messages {
        None if r.prompt.is_empty() || r.prompt.len() > MAX_STAGE_PROMPT => {
            return Err(format!("prompt must be 1 to {MAX_STAGE_PROMPT} bytes"))
        }
        None => {}
        Some(_) if !r.prompt.is_empty() => return Err("give prompt or messages, not both".into()),
        Some(m) => {
            // SECURITY: bounded message count, roles from a fixed list, total text bounded (CWE-20, CWE-400).
            if m.is_empty() || m.len() > MAX_STAGE_MESSAGES {
                return Err(format!(
                    "messages must hold 1 to {MAX_STAGE_MESSAGES} entries"
                ));
            }
            if m.iter()
                .any(|x| !matches!(x.role.as_str(), "system" | "user" | "assistant"))
            {
                return Err("message role must be system, user or assistant".into());
            }
            if m.iter().map(|x| x.content.len()).sum::<usize>() > MAX_STAGE_PROMPT {
                return Err(format!(
                    "messages must total at most {MAX_STAGE_PROMPT} bytes"
                ));
            }
        }
    }
    if let Some(t) = r.temperature {
        if !t.is_finite() || !(0.0..=2.0).contains(&t) {
            return Err("temperature must be 0 to 2".into());
        }
    }
    if let Some(p) = r.top_p {
        if !p.is_finite() || p <= 0.0 || p > 1.0 {
            return Err("top_p must be in (0, 1]".into());
        }
    }
    if r.top_k.is_some_and(|k| k > 1000) {
        return Err("top_k must be 0 to 1000".into());
    }
    // SECURITY: wire allow-list, then the stage allow-list (CWE-20).
    if let Some(g) = &r.gate {
        if !nexus_swarm::stage::gate_setting_ok(g) || crate::swarm_stage::stage_gate(g).is_err() {
            return Err("gate must be off, keep=, tau=, sdown=, sffn=, pred= or profile=<16 hex> with a value in range".into());
        }
    }
    if r.max_tokens == 0 || r.max_tokens > MAX_STAGE_TOKENS {
        return Err(format!("max_tokens must be 1 to {MAX_STAGE_TOKENS}"));
    }
    if r.stages == 0 || r.stages > MAX_STAGE_PEERS {
        return Err(format!("stages must be 1 to {MAX_STAGE_PEERS}"));
    }
    Ok(())
}

/// Cut `0..total` into `local` layers here and `stages` near-equal peer ranges.
pub fn stage_plan(
    total: usize,
    stages: usize,
    local: Option<usize>,
) -> Result<(usize, Vec<std::ops::Range<usize>>), String> {
    let local = local.unwrap_or(total / (stages + 1));
    if stages == 0 || total < stages || local > total - stages {
        return Err("not enough layers for that many stages".into());
    }
    let rest = total - local;
    let mut ranges = Vec::with_capacity(stages);
    let mut at = local;
    for i in 0..stages {
        let len = rest / stages + usize::from(i < rest % stages);
        ranges.push(at..at + len);
        at += len;
    }
    Ok((local, ranges))
}

/// `POST /v1/nexus/swarm/generate` (management token): generation (greedy, or sampled with a seed; plain prompt or
/// chat messages through the model's template) with the model's layers split between this
/// node and peers that offer `run.cube.stage` for it (`SWM-11`). One request at a time.
///
/// # Security
/// Management route (CWE-306). The model must be a file this node shares; the prompt's residuals go to the stage
/// peers the swarm finds (who may compute is the peers' own scope; this node's user chose to send). Errors are fixed
/// texts (CWE-209). Each run is a security event.
pub async fn handle_stage_generate(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<StageGenerateRequest>,
) -> Response {
    run_stage_generate(&state, req, false).await
}

/// Shared body of the management route and the p2p profile route (`require_grant`: the run must be covered by a
/// live swarm grant that names this node as head, ADR-038 E10).
pub(crate) async fn run_stage_generate(
    state: &RuntimeAppState,
    req: StageGenerateRequest,
    require_grant: bool,
) -> Response {
    match stage_generate_checked(state, req, require_grant, None).await {
        Ok(v) => Json(v).into_response(),
        Err((code, e)) => (code, Json(json!({"ok": false, "error": e}))).into_response(),
    }
}

/// Called with the tokenizer and the tokens emitted so far after each token of a staged run; `false` ends the run
/// (the OpenAI-style route's stop sequences and streaming, `SWM-11`).
pub(crate) type TokenSink =
    Box<dyn FnMut(&crate::tokenizer::RuntimeTokenizer, &[u32]) -> bool + Send>;

/// Check, take the one-run slot, run, and record a staged generation. Errors carry the HTTP status and a fixed
/// text (CWE-209).
pub(crate) async fn stage_generate_checked(
    state: &RuntimeAppState,
    req: StageGenerateRequest,
    require_grant: bool,
    sink: Option<TokenSink>,
) -> Result<Value, (StatusCode, String)> {
    parse_stage_generate(&req).map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e))?;
    // SWM-18 / W5-F6: SECURITY: the requesting node runs the content gate (locked child-safety rule, fail closed) on
    // the prompt before any peer is dialed, so a refused prompt never leaves this node as residuals (UNX-D10,
    // NIST SI-10). Plain text uses kind `Voice`, as the local chat routes do.
    let prompts: Vec<&str> = match &req.messages {
        Some(m) => m.iter().map(|m| m.content.as_str()).collect(),
        None => vec![req.prompt.as_str()],
    };
    for p in prompts {
        crate::media_produce::gate_text(
            state,
            crate::media_safeguards::MediaKind::Voice,
            p,
            crate::media_content_gate::Stage::Prompt,
            "swarm-stage",
        )
        .await
        .map_err(|r| (StatusCode::FORBIDDEN, r))?;
    }
    let Some(handle) = slot().as_ref().map(|n| n.manager.fetch_handle()) else {
        return Err((StatusCode::CONFLICT, "swarm is not running".into()));
    };
    // SECURITY: at most MAX_STAGED_RUNS staged generations at once (CWE-770); SWM-16 lets several sessions share
    // the stage peers (each peer also caps its own open stages).
    static RUNNING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    if RUNNING.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= MAX_STAGED_RUNS {
        RUNNING.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "too many staged generations are running".into(),
        ));
    }
    struct Release;
    impl Drop for Release {
        fn drop(&mut self) {
            RUNNING.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
    // Released even when the request is dropped mid-run (client gone).
    let _release = Release;
    let out = stage_generate(&state.models_dir, req, handle, require_grant, sink).await;
    match out {
        Ok(v) => {
            // SECURITY: the whole answer passes the gate here, on the requesting node, before it is shown (the peers'
            // residuals are never shown; SWM-18, UNX-D10). The streaming chat route releases only text its stream
            // gate has checked and sends the held-back rest only after this check passes.
            crate::media_produce::gate_text(
                state,
                crate::media_safeguards::MediaKind::Voice,
                v["text"].as_str().unwrap_or_default(),
                crate::media_content_gate::Stage::Output,
                "swarm-stage",
            )
            .await
            .map_err(|r| {
                record("swarm-stage-output-blocked");
                (StatusCode::FORBIDDEN, r)
            })?;
            record("swarm-stage-generate");
            Ok(v)
        }
        Err(e) => {
            record("swarm-stage-generate-failed");
            Err((StatusCode::BAD_GATEWAY, e))
        }
    }
}

/// The node-wide ring scheduler (PRC-33), when the operator turned it on with `NEXUS_SWARM_RING=1`: one tile per
/// peer at a time, tiles of `NEXUS_SWARM_RING_TILE` rows (1..=512, default 64).
///
/// # Security
/// Env values are parsed strictly and out-of-range tile sizes fall back to the default (CWE-20); the ring bounds
/// sessions and peers (CWE-400).
fn node_ring() -> Option<std::sync::Arc<nexus_swarm::ring::RingScheduler>> {
    static RING: std::sync::OnceLock<Option<std::sync::Arc<nexus_swarm::ring::RingScheduler>>> =
        std::sync::OnceLock::new();
    RING.get_or_init(|| {
        if std::env::var("NEXUS_SWARM_RING").ok().as_deref() != Some("1") {
            return None;
        }
        let tile = std::env::var("NEXUS_SWARM_RING_TILE")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|t| (1..=nexus_swarm::stage::MAX_STAGE_ITEMS).contains(t))
            .unwrap_or(nexus_swarm::ring::DEFAULT_TILE_ROWS);
        nexus_swarm::ring::RingScheduler::new(1, tile).ok()
    })
    .clone()
}

async fn stage_generate(
    models_dir: &Path,
    req: StageGenerateRequest,
    handle: nexus_swarm::manager::FetchHandle,
    require_grant: bool,
    mut sink: Option<TokenSink>,
) -> Result<Value, String> {
    let path = models_dir.join(&req.model);
    if !path.is_file() {
        return Err("model not found in the models folder".into());
    }
    let Some(settings_path) = crate::swarm_api::default_settings_path() else {
        return Err("no swarm settings".into());
    };
    let cache = crate::swarm_api::identity_path(&settings_path)
        .parent()
        .map(|d| d.join("manifests"))
        .unwrap_or_default();
    let p2 = path.clone();
    let (manifest, _) = tokio::task::spawn_blocking(move || cached_manifest(&cache, &p2))
        .await
        .map_err(|_| "manifest".to_string())??;
    let swarm = manifest.swarm_id();
    // SECURITY: through the p2p profile a run must be covered by a live grant naming this node as head, so the
    // prompt's residuals go only to the grant's stage members (ADR-038 E10, NIST AC-4). The swarm layer then dials
    // only those members (`GrantStore::head_peers`).
    if require_grant {
        let own = with_manager(|m| m.node_key()).ok_or("swarm is not running")?;
        let now = nexus_swarm::discovery::unix_now() as i64;
        if crate::swarm_grants::store()
            .head_peers(&swarm, &own, (0, 0), now)
            .is_none()
        {
            // SECURITY: a grantless "head only" run (P2P-AI ADR-039 M6 option B) only when the owner turned on
            // grants.own_peering with grants accepted and an issuer pinned; the stage peers are then found by NEXUS's
            // own peering and their own scopes decide, as on the management route. Recorded as a security event
            // (NIST AU-2). Otherwise refused (deny by default, NIST AC-3).
            if !crate::swarm_grants::settings().own_peering_head() {
                return Err("no live swarm grant names this node as head for this model".into());
            }
            record("swarm-own-peering-run");
        }
    }
    let p3 = path.clone();
    let engine = tokio::task::spawn_blocking(move || crate::NexusEngine::load(&p3, None))
        .await
        .map_err(|_| "load".to_string())?
        .map_err(|_| "the model could not be loaded".to_string())?;
    // SWM-17: a `profile=<id>` gate needs the verified profile here too (the model's own `.nxn` when the operator
    // turned profile loading on, or one received earlier); checked before any peer is asked.
    let local_profile = match req.gate.as_deref().filter(|g| g.starts_with("profile=")) {
        Some(gs) => {
            let b = crate::swarm_stage::shared_backend();
            if b.profile_for(&swarm, gs).is_none() {
                crate::swarm_stage::install_autoloaded_profile(&b, swarm, &engine, &path);
            }
            Some(
                b.profile_for(&swarm, gs)
                    .ok_or("this node does not hold that gate profile")?,
            )
        }
        None => None,
    };
    let total = engine.manifest().layers.len();
    let (local, ranges) = stage_plan(total, req.stages, req.local_layers)?;
    let dim = engine.embedding_dim() as u32;
    let mut plan = Vec::new();
    let mut shown = Vec::new();
    if local > 0 {
        plan.push(crate::swarm_stage::Segment::Local(0..local));
        shown.push(json!({"layers": [0, local], "where": "here"}));
    }
    for r in ranges {
        let st = handle
            .open_stage_gated(
                swarm,
                r.start as u32..r.end as u32,
                dim,
                Duration::from_secs(10),
                req.gate.as_deref(),
            )
            .await
            .map_err(|e| format!("no stage peer for layers {}..{}: {e}", r.start, r.end))?;
        shown.push(json!({"layers": [r.start, r.end], "where": "peer"}));
        plan.push(crate::swarm_stage::Segment::Remote(st));
    }
    let t = std::time::Instant::now();
    let ids = match &req.messages {
        // The model's own chat template, exactly as the chat route renders it.
        Some(m) => engine
            .chat_prompt_token_ids(m)
            .map_err(|_| "the messages could not be rendered for this model".to_string())?,
        None => engine.tokenizer().encode(&req.prompt, true),
    };
    let d = crate::GenParams::default();
    let params = crate::GenParams {
        max_tokens: req.max_tokens,
        temperature: req.temperature.unwrap_or(0.0),
        top_p: req.top_p.unwrap_or(d.top_p),
        top_k: req.top_k.unwrap_or(d.top_k),
        seed: req.seed.unwrap_or(d.seed),
        ..d
    };
    let mut g = crate::swarm_stage::StagedGeneration::new(&engine, plan)
        .map_err(|_| "bad plan".to_string())?;
    // SWM-17: the same gate for the local layers as the peers run (checked in `parse_stage_generate`).
    if let Some(gs) = &req.gate {
        g.set_gate(Some(
            crate::swarm_stage::stage_gate(gs).map_err(|_| "bad gate".to_string())?,
        ));
        // A `profile=<id>` gate: this node runs the same verified profile it asks the peers for.
        if gs.starts_with("profile=") {
            g.set_gate_profile(local_profile.clone());
        }
    }
    // SWM-16: a peer that leaves mid-answer is replaced by another peer offering the same layers (same gate),
    // never one that already failed; the replacement replays the inputs so the tokens do not change.
    {
        let h = handle.clone();
        let gate = req.gate.clone();
        g.set_reopen(Box::new(move |layers, exclude| {
            let h = h.clone();
            let gate = gate.clone();
            Box::pin(async move {
                h.open_stage_excluding(
                    swarm,
                    layers,
                    dim,
                    Duration::from_secs(10),
                    gate.as_deref(),
                    &exclude,
                )
                .await
                .map_err(|_| nexus_swarm::exchange::Status::Busy)
            })
        }));
    }
    // PRC-33 (SWM-16 ring scheduler, opt-in `NEXUS_SWARM_RING=1`): every split run of this node joins one ring, so
    // concurrent runs take turns tile by tile on shared stage peers instead of each holding a peer for a whole pass.
    let ring = node_ring();
    if let Some(r) = &ring {
        g.set_ring(
            r.session()
                .map_err(|_| "too many split runs on this node".to_string())?,
        );
    }
    let mut stopped = false;
    g.set_slow_limit(STAGE_SLOW_STEP);
    let toks = {
        let tk = engine.tokenizer();
        let mut on_token = |out: &[u32]| match sink.as_mut() {
            Some(f) => {
                let go = f(tk, out);
                stopped |= !go;
                go
            }
            None => true,
        };
        g.generate_with(&ids, &params, None, &mut on_token).await
    };
    let failovers = g.failovers();
    let migrations = g.migrations();
    g.close().await;
    let toks = toks.map_err(|_| "a stage peer failed".to_string())?;
    let finish = if !stopped && toks.len() >= req.max_tokens {
        "length"
    } else {
        "stop"
    };
    Ok(json!({
        "ok": true,
        "text": engine.tokenizer().decode(&toks, true),
        "finish_reason": finish,
        "token_ids": toks,
        "plan": shown,
        "failovers": failovers,
        "migrations": migrations,
        "ring": ring.map(|r| r.stats()),
        "prompt_tokens": ids.len(),
        "seconds": t.elapsed().as_secs_f64(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SWM-18 acceptance (gate half): a gated test prompt is refused on the requesting node before any peer is
    /// dialed or any peer output exists; a clean prompt passes the gate (and then needs a running swarm). Uses a
    /// labelled stand-in marker, never real prohibited content.
    #[tokio::test]
    async fn a_gated_prompt_is_refused_before_any_peer_is_asked() {
        use crate::media_content_gate::{ContentGate, LabelledStubClassifier, SafetyCategory};
        let dir = std::env::temp_dir().join(format!("nexus_swarm_gate_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let state = RuntimeAppState::new(&dir, Some(2048));
        let c = Arc::new(LabelledStubClassifier {
            id: "labelled-stub".into(),
            markers: vec![("STANDIN-CHILD".into(), SafetyCategory::ChildSafety, 0.9)],
            fail_with: None,
        });
        *state.content_gate.write().await = ContentGate::new().with_text_classifier(c);
        let req = |prompt: &str, messages: Option<Vec<crate::tokenizer::ChatMessageInput>>| {
            StageGenerateRequest {
                model: "m.gguf".into(),
                prompt: prompt.into(),
                messages,
                temperature: None,
                top_p: None,
                top_k: None,
                seed: None,
                gate: None,
                max_tokens: 4,
                stages: 1,
                local_layers: None,
            }
        };
        let msg = |c: &str| {
            vec![crate::tokenizer::ChatMessageInput {
                role: "user".into(),
                content: c.into(),
            }]
        };
        for r in [
            req("draw STANDIN-CHILD", None),
            req("", Some(msg("say STANDIN-CHILD"))),
        ] {
            let e = stage_generate_checked(&state, r, false, None)
                .await
                .unwrap_err();
            assert_eq!(e.0, StatusCode::FORBIDDEN, "{}", e.1);
            assert!(e.1.contains("ms-child-safety-block"), "{}", e.1);
        }
        let e = stage_generate_checked(&state, req("a harmless sentence", None), false, None)
            .await
            .unwrap_err();
        assert_ne!(
            e.0,
            StatusCode::FORBIDDEN,
            "a clean prompt must pass the gate: {}",
            e.1
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stage_requests_and_plans_are_checked() {
        let ok = |m: &str, p: &str, t: usize, st: usize| StageGenerateRequest {
            model: m.into(),
            prompt: p.into(),
            messages: None,
            temperature: None,
            top_p: None,
            top_k: None,
            seed: None,
            gate: None,
            max_tokens: t,
            stages: st,
            local_layers: None,
        };
        let msg = |role: &str, content: &str| crate::tokenizer::ChatMessageInput {
            role: role.into(),
            content: content.into(),
        };
        let chat = |m: Vec<crate::tokenizer::ChatMessageInput>| StageGenerateRequest {
            messages: Some(m),
            ..ok("m.gguf", "", 8, 1)
        };
        assert!(
            parse_stage_generate(&chat(vec![msg("system", "be brief"), msg("user", "hi")])).is_ok()
        );
        assert!(parse_stage_generate(&StageGenerateRequest {
            gate: Some("sffn=0.75".into()),
            ..ok("m.gguf", "hi", 8, 1)
        })
        .is_ok());
        for bad in [
            chat(vec![]),
            chat(vec![msg("tool", "x")]),
            chat(vec![msg("user", &"x".repeat(MAX_STAGE_PROMPT + 1))]),
            chat(vec![msg("user", "x"); MAX_STAGE_MESSAGES + 1]),
            StageGenerateRequest {
                messages: Some(vec![msg("user", "x")]),
                ..ok("m.gguf", "also a prompt", 8, 1)
            },
            StageGenerateRequest {
                temperature: Some(f32::NAN),
                ..ok("m.gguf", "hi", 8, 1)
            },
            StageGenerateRequest {
                temperature: Some(2.5),
                ..ok("m.gguf", "hi", 8, 1)
            },
            StageGenerateRequest {
                top_p: Some(0.0),
                ..ok("m.gguf", "hi", 8, 1)
            },
            StageGenerateRequest {
                top_k: Some(1001),
                ..ok("m.gguf", "hi", 8, 1)
            },
            StageGenerateRequest {
                gate: Some("profile".into()),
                ..ok("m.gguf", "hi", 8, 1)
            },
            StageGenerateRequest {
                gate: Some("sffn=2".into()),
                ..ok("m.gguf", "hi", 8, 1)
            },
            StageGenerateRequest {
                gate: Some("SFFN=0.7".into()),
                ..ok("m.gguf", "hi", 8, 1)
            },
            StageGenerateRequest {
                gate: Some("lpred=0.5".into()),
                ..ok("m.gguf", "hi", 8, 1)
            },
        ] {
            assert!(parse_stage_generate(&bad).is_err());
        }
        assert!(parse_stage_generate(&ok("m.gguf", "hi", 8, 2)).is_ok());
        for r in [
            ok("../m.gguf", "hi", 8, 1),
            ok("m.nexus", "hi", 8, 1),
            ok(".m.gguf", "hi", 8, 1),
            ok("m.gguf", "", 8, 1),
            ok("m.gguf", "hi", 0, 1),
            ok("m.gguf", "hi", 257, 1),
            ok("m.gguf", "hi", 8, 0),
            ok("m.gguf", "hi", 8, 5),
        ] {
            assert!(parse_stage_generate(&r).is_err());
        }
        // A one-stage plan really is a single range.
        #[allow(clippy::single_range_in_vec_init)]
        let one_stage = (14, vec![14..28]);
        assert_eq!(stage_plan(28, 1, None).unwrap(), one_stage);
        assert_eq!(
            stage_plan(10, 3, None).unwrap(),
            (2, vec![2..5, 5..8, 8..10])
        );
        assert_eq!(stage_plan(4, 2, Some(0)).unwrap(), (0, vec![0..2, 2..4]));
        assert!(stage_plan(2, 3, None).is_err());
        assert!(stage_plan(4, 2, Some(3)).is_err());
    }

    #[test]
    fn fetch_requests_are_checked() {
        let ok = FetchRequest {
            swarm: "ab".repeat(32),
            names: vec!["m.gguf".into()],
        };
        assert!(parse_fetch(&ok).is_ok());
        for (swarm, names) in [
            ("AB".repeat(32), vec!["m.gguf".to_string()]),
            ("ab".repeat(31), vec!["m.gguf".to_string()]),
            ("ab".repeat(32), vec![]),
            ("ab".repeat(32), vec!["../m.gguf".to_string()]),
            ("ab".repeat(32), vec!["a\\b".to_string()]),
            ("ab".repeat(32), vec![".hidden".to_string()]),
            ("ab".repeat(32), vec!["x".to_string(); 17]),
        ] {
            assert!(parse_fetch(&FetchRequest { swarm, names }).is_err());
        }
    }

    /// A tiny valid GGUF v3 file: one metadata key and three F32 tensors (head, one layer, tail).
    pub(crate) fn tiny_gguf(path: &Path) {
        fn put_str(b: &mut Vec<u8>, s: &str) {
            b.extend_from_slice(&(s.len() as u64).to_le_bytes());
            b.extend_from_slice(s.as_bytes());
        }
        let tensors = [
            ("token_embd.weight", 64u64),
            ("blk.0.attn_q.weight", 128),
            ("output.weight", 64),
        ];
        let mut b = Vec::new();
        b.extend_from_slice(b"GGUF");
        b.extend_from_slice(&3u32.to_le_bytes());
        b.extend_from_slice(&(tensors.len() as u64).to_le_bytes());
        b.extend_from_slice(&1u64.to_le_bytes());
        put_str(&mut b, "general.architecture");
        b.extend_from_slice(&8u32.to_le_bytes());
        put_str(&mut b, "llama");
        let mut off = 0u64;
        for (name, rows) in tensors {
            put_str(&mut b, name);
            b.extend_from_slice(&2u32.to_le_bytes());
            b.extend_from_slice(&32u64.to_le_bytes());
            b.extend_from_slice(&rows.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&off.to_le_bytes());
            off += 32 * rows * 4;
        }
        b.resize(b.len().div_ceil(32) * 32, 0);
        let data: Vec<u8> = (0..off).map(|i| (i * 7 % 251) as u8).collect();
        b.extend_from_slice(&data);
        std::fs::write(path, b).unwrap();
    }

    #[test]
    fn gguf_models_get_a_manifest_covering_every_byte() {
        let d = std::env::temp_dir().join(format!("nexus_swarm_gguf_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("tiny.gguf");
        tiny_gguf(&f);
        let (m, files) = gguf_manifest(&f).unwrap();
        assert_eq!(files, vec![f.clone()]);
        assert_eq!(m.total_bytes(), std::fs::metadata(&f).unwrap().len());
        assert!(m.slices.len() >= 4, "head, layer, tail and meta slices");
        // Every slice verifies against the file itself.
        let bytes = std::fs::read(&f).unwrap();
        for (i, s) in m.slices.iter().enumerate() {
            let mut buf = Vec::new();
            for r in &s.ranges {
                buf.extend_from_slice(&bytes[r.offset as usize..(r.offset + r.len) as usize]);
            }
            assert!(m.verify_slice(i, &buf), "slice {i}");
        }
        // The cache returns the same manifest, and a changed file gets a new one.
        let cache = d.join("cache");
        let (a, _) = cached_manifest(&cache, &f).unwrap();
        let (b, _) = cached_manifest(&cache, &f).unwrap();
        assert_eq!(a.swarm_id(), m.swarm_id());
        assert_eq!(b.swarm_id(), m.swarm_id());
        assert!(gguf_manifest(&d.join("missing.gguf")).is_err());
        std::fs::write(d.join("junk.gguf"), b"not a gguf").unwrap();
        assert!(gguf_manifest(&d.join("junk.gguf")).is_err());
    }

    #[test]
    fn only_first_files_of_split_sets_are_listed() {
        let d = std::env::temp_dir().join(format!("nexus_swarm_node_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        for n in [
            "a.gguf",
            "big-00001-of-00002.gguf",
            "big-00002-of-00002.gguf",
            "notes.txt",
        ] {
            std::fs::write(d.join(n), b"x").unwrap();
        }
        let names: Vec<String> = gguf_files(&d)
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["a.gguf", "big-00001-of-00002.gguf"]);
    }
}
