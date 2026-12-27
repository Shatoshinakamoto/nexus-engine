//! File: crates/nexus-runtime/src/share_use.rs
//!
//! Security summary: CWE-20, CWE-22, CWE-345, CWE-362, CWE-400, CWE-494, CWE-732, CWE-829, CWE-862, NIST AC-3, AU-2,
//! CM-11, SI-7 (details below).
//!
//! Purpose: "My community items" of the desktop (community sharing hub plan rows CSH-46 and CSH-48): puts an installed
//! community item to use in one step, stops it again and removes it. Before this, getting an item ended at a folder,
//! and the person had to know where its files belong.
//!
//! What using an item does, by kind:
//! - `lora`: the adapter is fitted to ONE model of the person (`adapter_bind`), signed with this installation's own
//!   update key and stored as an adapter generation of that model (`adapter_generations`). The model file is never
//!   changed.
//! - `quorum`: the quorum is saved in this runtime's quorum list as `hub-<package>-<first 8 hex of the publisher key>`.
//! - `skill`: a checked copy goes to `<share>/skills/<name>/`, for the `@` list of Develop. Nothing in it is run.
//! - `model`: the model is served as `hub--<package>`: GGUF, safetensors and NXDB models from where they are installed,
//!   `.nexus` and `.nxm` files through a link (or a copy) in the models folder.
//! - Every other kind only has its folder: a router setup, settings or an MCP toolkit changes how NEXUS itself works
//!   or names programs to run, so the person looks at the files and decides (never automatic, CWE-829).
//!
//! Routes (management token; the POSTs refuse cross-origin calls). All work on the share folder of this computer, so
//! they work with community sharing and the swarm switched off:
//! - `GET  /v1/nexus/swarm/share/installed`: the installed items, what uses each, whether a newer version is listed
//!   (`share_update`, CSH-47), and the running or last job.
//! - `POST /v1/nexus/swarm/share/use` `{"manifest": "<signed manifest text>", "model": "<file of a fit row>"}`:
//!   answers 202; the job shows as `last` in the list. `model` only for adapters.
//! - `POST /v1/nexus/swarm/share/stop` `{"cid": "...", "model": "<served name>"}`: stops one use of an adapter, or
//!   every use of the item without `model`.
//! - `POST /v1/nexus/swarm/share/remove` `{"cid": "..."}`: stops every use and deletes the installed copy.
//!
//! Inputs/outputs and trust boundaries: the request (untrusted, from the owner's app with the management token); item
//! files and manifests (UNTRUSTED: written by strangers, checked in `share_installed`); the models, quorums and folders
//! of the person (local).
//!
//! Security controls:
//! - Consent (CWE-862, NIST CM-11): nothing is used by itself. The request carries the signed manifest that the person
//!   saw in the app's own dialog, and only this exact item is used (CWE-345).
//! - Integrity (CWE-494, NIST SI-7): signature, withdrawal list, installed files and (for adapters) the fit are all
//!   checked again when the item is used, not only when it was fetched.
//! - Withdrawn items (CSH-18) cannot be used. A use that exists stays until the person stops it, and is shown as
//!   withdrawn.
//! - Names (CWE-22): a quorum id, skill folder or model name is built from checked words. An item never takes the
//!   place of something it did not make: only another version of the same package by the same key can (`name_taken`).
//! - The person's work is not lost: a skill copy or a quorum that was changed since is kept when it is stopped and when
//!   the next version takes its place, and the answer names it.
//! - One job at a time (CWE-362, CWE-400); stop and remove take the same turn, and a client that hangs up does not
//!   leave a job half done.
//! - Answers carry fixed codes and plain names, no file text and no system messages (CWE-209). The folder paths in the
//!   list are the owner's own (management route, NIST AC-3).
//! - Audit (NIST AU-2, CWE-117): use, stop and remove are recorded with fixed texts.
//!
//! Dependencies: crate modules, nexus-share (manifest, kinds), axum, serde_json, tokio. No new third-party package.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use nexus_share::kinds::Kind;
use nexus_share::manifest::{FileEntry, Verified, MAX_MANIFEST};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::adapter_bind::{Adapter, Limits};
use crate::adapter_generations::{Generation, Store, MAX_HUB_RANK, MAX_HUB_UPDATE_BYTES};
use crate::direct_load::{list_direct_models, DirectModel};
use crate::engine::NexusEngine;
use crate::fourth_mode::{CustomQuorumDefinition, QuorumRegistry};
use crate::growth_limits::{free_disk_bytes, GrowthLimits};
use crate::served_model::ServedModel;
use crate::server::{validate_model_name, RuntimeAppState};
use crate::share_installed::{
    changed_ms, check_file, content_path, copy_checked, forget_manifest, installed_dir,
    installed_items, item_cid, keep_manifest, new_private_dir, read_checked, real_dir,
    signed_manifest, Item, Placed, Signed, UseRecord, Uses, WorkDir, MODEL_PREFIX,
};
use crate::share_routes::{share_dir, share_root};

/// Largest adapter file taken in (bytes). It is copied once before it is read.
const MAX_ADAPTER_FILE: u64 = 1 << 30;
/// Largest quorum file (the limit of the package check).
const MAX_QUORUM_FILE: u64 = 256 * 1024;
/// Longest name of a quorum in bytes (the rule of `fourth_mode::validate_custom_quorum`).
const MAX_QUORUM_NAME: usize = 140;
/// What the name of a person's own version of a community quorum ends with.
const OWN_NAME: &str = " (your changes)";
/// How long a stop or a removal waits for a file that is still being read (Windows keeps such a file).
const FILE_WAIT: Duration = Duration::from_secs(5);
/// Working folders of a run that was killed are deleted when they are older than this.
const LEFTOVER_AGE: Duration = Duration::from_secs(24 * 3600);

// ---------------------------------------------------------------------------------------------------------------
// The job, its state and the answers
// ---------------------------------------------------------------------------------------------------------------

static BUSY: AtomicBool = AtomicBool::new(false);
/// The running or last request to use an item, as the list shows it.
static LAST: Mutex<Option<Value>> = Mutex::new(None);

/// The turn to change what is used. Dropping it gives the turn back.
///
/// # Security
/// It travels into the task that does the work, so a client that disconnects cannot start a second job beside the
/// first one, and a job that stops unexpectedly does not lock the routes for good (CWE-362, CWE-667).
struct Turn;

impl Turn {
    /// Takes the turn, or `None` while a job has it.
    fn take() -> Option<Self> {
        // SECURITY: a guard is made only when the turn was free. `then_some(Self)` would make one in any case, and
        // dropping it again would end the turn of the job that runs (CWE-362, CWE-667).
        if BUSY.swap(true, Ordering::SeqCst) {
            None
        } else {
            Some(Self)
        }
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        // A job that ended without saying how is a failed one, never one that runs for ever.
        let mut last = LAST.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(l) = last.as_mut().filter(|l| l["state"] == "running") {
            l["state"] = "failed".into();
            l["error"] = "use_failed".into();
        }
        drop(last);
        BUSY.store(false, Ordering::SeqCst);
    }
}

fn set_last(v: Value) {
    *LAST.lock().unwrap_or_else(|p| p.into_inner()) = Some(v);
}

fn record(kind: crate::security_events::EventKind, cause: &str) {
    // SECURITY: fixed event text only; no name, address or path of an item in the audit line (CWE-117, CWE-532).
    crate::security_events::record(kind, "share", cause, "");
}

fn changed(cause: &str) {
    record(crate::security_events::EventKind::ExposureChange, cause);
}

/// The codes that may leave this module. Everything else is an internal text and becomes `use_failed` (CWE-209).
const CODES: &[&str] = &[
    // the item
    "bad_cid",
    "bad_manifest",
    "not_installed",
    "withdrawn",
    "files_changed",
    "no_use_for_kind",
    "not_in_use",
    "bad_quorum",
    // the state of this computer
    "busy",
    "files_in_use",
    "name_taken",
    "no_room",
    "no_identity",
    "direct_load_off",
    "used_unreadable",
    "hub_settings_unreadable",
    "revocations_unreadable",
    // the model
    "needs_model",
    "bad_model",
    "no_such_model",
    "model_unreadable",
    "does_not_fit",
    "stale_adapters",
    "too_strong",
    "update_refused",
    // the adapter converter (`adapter_bind`)
    "bad_adapter_config",
    "option_unsupported",
    "base_changed_by_training",
    "adapter_unreadable",
    "not_plain_lora",
    "layer_unknown",
    "layer_not_allowed",
    "layer_missing",
    "shape_mismatch",
    "rank_mismatch",
    "rank_too_high",
    "row_order_unknown",
    "too_many_layers",
    "adapter_too_large",
    "bad_strength",
    // why an adapter is refused when its model loads (`adapter_generations`)
    "base_changed",
    "wrong_base",
    "hash_mismatch",
    "generation_unreadable",
];

/// `e` as an answer may show it: a known code, with its detail when that is one plain word.
fn public(e: &str) -> String {
    let (code, detail) = e.split_once(':').map_or((e, ""), |(c, d)| (c, d.trim()));
    if !CODES.contains(&code) {
        // The runtime's own log says more; `e` is a fixed text of this crate and names no path.
        eprintln!("[nexus-runtime] community item: {}", e.escape_debug());
        return "use_failed".into();
    }
    // SECURITY: a detail can come from a stranger's file: plain characters and a bounded length only (CWE-117).
    let plain = !detail.is_empty()
        && detail.len() <= 120
        && detail
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if plain {
        format!("{code}:{detail}")
    } else {
        code.into()
    }
}

/// A refusal with its status.
fn refuse(e: &str) -> Response {
    let e = public(e);
    let status = match e.split(':').next().unwrap_or_default() {
        "not_installed" | "no_such_model" | "not_in_use" => StatusCode::NOT_FOUND,
        "busy"
        | "files_in_use"
        | "withdrawn"
        | "name_taken"
        | "files_changed"
        | "used_unreadable"
        | "hub_settings_unreadable"
        | "revocations_unreadable" => StatusCode::CONFLICT,
        "use_failed" => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::UNPROCESSABLE_ENTITY,
    };
    (status, Json(json!({"ok": false, "error": e}))).into_response()
}

fn no_folder() -> Response {
    (
        StatusCode::CONFLICT,
        Json(json!({"ok": false, "error": "no settings folder"})),
    )
        .into_response()
}

/// Runs file work off the async threads.
async fn off_thread<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(f)
        .await
        .unwrap_or_else(|_| Err("the work stopped unexpectedly".into()))
}

/// What an item of this kind can be used as. The desktop has the same table and shows a button only when both agree.
fn way(kind: Kind) -> &'static str {
    match kind {
        Kind::Lora => "adapter",
        Kind::Quorum => "quorum",
        Kind::Skill => "skill",
        Kind::Model => "model",
        _ => "none",
    }
}

/// Does `f` until it works, for up to [`FILE_WAIT`]. Windows refuses to delete or move a file that is still open, for
/// example while the last answer of a model that was just unloaded is being written.
fn patiently(mut f: impl FnMut() -> std::io::Result<()>) -> Result<(), String> {
    let end = std::time::Instant::now() + FILE_WAIT;
    loop {
        match f() {
            Ok(()) => return Ok(()),
            // Waiting brings nothing back.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err("files_changed".into())
            }
            Err(_) if std::time::Instant::now() < end => {
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(_) => return Err("files_in_use".into()),
        }
    }
}

/// Deletes the folder `dir` in one step: it is moved out of the way first, so an interrupted or refused deletion
/// never leaves half a folder under the old name.
fn delete_folder(share: &Path, dir: &Path) -> Result<(), String> {
    let work = WorkDir::new(share)?;
    // The working folder is deleted with everything in it when it is dropped here.
    patiently(|| std::fs::rename(dir, work.path().join("old")))
}

/// Deletes working folders that a killed run left behind.
fn sweep_leftovers(share: &Path) {
    for e in std::fs::read_dir(share).into_iter().flatten().flatten() {
        let named = e
            .file_name()
            .to_str()
            .is_some_and(|n| n.starts_with(".use-"));
        // SECURITY: a real folder with a name of this module, and old, so a job of another process keeps its folder
        // (CWE-59, CWE-362).
        let old = std::fs::symlink_metadata(e.path()).is_ok_and(|m| {
            m.is_dir()
                && m.modified()
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|a| a > LEFTOVER_AGE)
        });
        if named && old {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The list
// ---------------------------------------------------------------------------------------------------------------

/// What the runtime holds in memory, copied for the list.
struct Live {
    /// Loaded models and the adapter each one uses.
    loaded: HashMap<String, Option<String>>,
    /// What happened when the enabled generation of a model was last applied.
    notes: HashMap<String, String>,
    /// Ids of the community quorums in the quorum list.
    quorums: HashSet<String>,
}

/// The code behind a "refused: ..." note of `server::apply_enabled_generation`.
fn load_reason(note: &str) -> Option<String> {
    let t = note.strip_prefix("refused: ")?;
    if let Some((_, code)) = t.split_once("adapter update refused: ") {
        return Some(match code.trim() {
            "wrong_base" => "wrong_base".into(),
            c => public(&format!("update_refused:{c}")),
        });
    }
    let first = t.split(':').next().unwrap_or_default();
    Some(match first {
        "base_changed" | "hash_mismatch" | "generation_unreadable" => first.into(),
        "base_unreadable" => "model_unreadable".into(),
        _ => "use_failed".into(),
    })
}

/// One adapter generation made from an item, as the list shows it.
///
/// * `name` - the served name of the model.
/// * `found` - the model that is served under that name now, if there is one.
fn adapter_use(
    name: &str,
    found: Option<&ServedModel>,
    g: &Generation,
    enabled: bool,
    live: &Live,
) -> Value {
    let reason = match found {
        Some(_) => live.notes.get(name).and_then(|n| load_reason(n)),
        // The person deleted or renamed the model file.
        None => Some("no_such_model".into()),
    };
    let applied = live
        .loaded
        .get(name)
        .is_some_and(|a| a.as_deref() == Some(g.update_id.as_str()));
    let state = match (enabled, applied, &reason) {
        (_, true, _) => "applied",
        (false, ..) => "off",
        (true, false, Some(_)) => "refused",
        (true, false, None) => "next_load",
    };
    json!({
        "target": name,
        "label": found.map_or_else(|| name.to_string(), |m| m.shown(name)),
        "enabled": enabled,
        "state": state,
        "reason": reason.filter(|_| state == "refused"),
        "strongest_percent": g.hub.as_ref().map(|h| f64::from(h.strongest_milli) / 10.0),
    })
}

fn ready(target: &str, label: &str) -> Value {
    json!({"target": target, "label": label, "enabled": true, "state": "ready", "reason": null, "strongest_percent": null})
}

/// The names that the models of `rec` are served under right now, given the list of direct models.
fn model_names(
    share: &Path,
    models_dir: &Path,
    direct: &[DirectModel],
    rec: &UseRecord,
) -> Vec<String> {
    let stem = |f: &str| f.rsplit_once('.').map_or(f, |(s, _)| s).to_string();
    let home = installed_dir(share, &rec.cid);
    let mut out: Vec<String> = rec
        .files
        .iter()
        .filter(|p| is_placed(models_dir, p))
        .map(|p| stem(&p.file))
        .collect();
    out.extend(
        direct
            .iter()
            .filter(|m| m.path.starts_with(&home))
            .map(|m| m.name.clone()),
    );
    out.sort();
    out.dedup();
    out
}

/// What was made from the item, checked against what is really there: a record alone is no use.
fn made_uses(
    share: &Path,
    models_dir: &Path,
    direct: &[DirectModel],
    rec: &UseRecord,
    live: &Live,
) -> Vec<Value> {
    match rec.kind {
        Kind::Quorum if live.quorums.contains(&rec.name) => vec![ready(&rec.name, &rec.name)],
        Kind::Skill => {
            let dir = skill_dir(share, &rec.name);
            if real_dir(&dir) {
                vec![ready(&dir.to_string_lossy(), &rec.name)]
            } else {
                vec![]
            }
        }
        Kind::Model => model_names(share, models_dir, direct, rec)
            .iter()
            .map(|n| ready(n, n))
            .collect(),
        _ => vec![],
    }
}

fn list(swarm_dir: &Path, models_dir: &Path, live: &Live) -> Value {
    let share = share_root(swarm_dir);
    let (items, more) = installed_items(swarm_dir);
    let withdrawn = crate::share_hub::held_list(swarm_dir).ok().flatten();
    let listed = crate::share_update::open_list(swarm_dir);
    // An unreadable record shows nothing as used; using and stopping then refuse with `used_unreadable`.
    let made = Uses::load(&share).unwrap_or_default();
    let direct = list_direct_models(models_dir);
    let stored = Store::for_models_dir(models_dir).models();
    let mut adapters: BTreeMap<&str, Vec<Value>> = BTreeMap::new();
    for index in &stored {
        let found = ServedModel::find_in(models_dir, &direct, &index.model);
        for g in &index.generations {
            let Some(h) = &g.hub else { continue };
            let enabled = index.active.as_deref() == Some(g.update_id.as_str());
            adapters
                .entry(h.manifest.as_str())
                .or_default()
                .push(adapter_use(&index.model, found.as_ref(), g, enabled, live));
        }
    }
    let rows: Vec<Value> = items
        .iter()
        .map(|i| {
            let Item {
                cid,
                signed,
                bytes,
                installed_at,
                dir,
            } = i;
            let m = &signed.v.manifest;
            let mut uses = adapters.remove(cid.as_str()).unwrap_or_default();
            if let Some(rec) = made.of(cid) {
                uses.extend(made_uses(&share, models_dir, &direct, rec, live));
            }
            json!({
                "cid": cid,
                "kind": m.kind,
                "name": m.name,
                "version": m.version,
                "title": m.title,
                "publisher": signed.v.publisher_key,
                "licence": m.licence,
                "bytes": bytes,
                "installed_at": installed_at,
                "withdrawn": withdrawn.as_ref().is_some_and(|r| r.revoked(cid, &signed.v.publisher_key)),
                "contains_scripts": m.labels.contains_scripts,
                "mature": m.labels.mature,
                // Signed proof records in the package (CSH-28); `share/proof` says what they say.
                "proofs": nexus_share::proof::count(m.kind, &m.files),
                // A higher version by the same key that is listed here (CSH-47). Nothing is done about it by itself.
                "update": crate::share_update::notice(listed.as_ref(), withdrawn.as_ref(), &share, &signed.v),
                "use": way(m.kind),
                "uses": uses,
                "folder": dir.to_string_lossy(),
            })
        })
        .collect();
    json!({"items": rows, "more": more})
}

/// `GET /v1/nexus/swarm/share/installed` (management token).
pub async fn handle_installed(State(state): State<Arc<RuntimeAppState>>) -> Response {
    let Some(swarm_dir) = share_dir() else {
        return no_folder();
    };
    let live = Live {
        loaded: state
            .engines
            .read()
            .await
            .iter()
            .map(|(n, e)| (n.clone(), e.adapter_id()))
            .collect(),
        notes: state
            .generation_load
            .lock()
            .map(|m| m.clone())
            .unwrap_or_default(),
        quorums: state
            .quorum_registry
            .read()
            .await
            .quorums
            .iter()
            .filter(|q| q.is_community)
            .map(|q| q.id.clone())
            .collect(),
    };
    let models_dir = state.models_dir.clone();
    match off_thread(move || Ok(list(&swarm_dir, &models_dir, &live))).await {
        Ok(mut v) => {
            v["ok"] = true.into();
            v["last"] = json!(*LAST.lock().unwrap_or_else(|p| p.into_inner()));
            Json(v).into_response()
        }
        Err(e) => refuse(&e),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Using an item
// ---------------------------------------------------------------------------------------------------------------

/// Body of `POST /v1/nexus/swarm/share/use`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UseRequest {
    /// The signed manifest of the item, exactly as published (`GET .../share/manifest?cid=` gives it).
    pub manifest: String,
    /// Adapters only: the `file` of a row of `GET .../share/fit?cid=`.
    #[serde(default)]
    pub model: Option<String>,
}

/// `POST /v1/nexus/swarm/share/use` (management token): answers 202 and does the work in the background.
pub async fn handle_use(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<UseRequest>,
) -> Response {
    if req.manifest.len() > MAX_MANIFEST {
        return refuse("bad_manifest");
    }
    let bytes = req.manifest.into_bytes();
    // SECURITY: verified before anything else looks at it (CWE-345).
    let policy = nexus_pq_sign::hybrid::Policy::from_env();
    let Ok(v) = nexus_share::manifest::verify_bytes(&bytes, policy) else {
        return refuse("bad_manifest");
    };
    let Some(swarm_dir) = share_dir() else {
        return no_folder();
    };
    let kind = v.manifest.kind;
    match (way(kind), req.model.as_deref()) {
        ("none", _) => return refuse("no_use_for_kind"),
        ("adapter", None) => return refuse("needs_model"),
        // SECURITY: a plain name; it is only compared with the runtime's own list of models (CWE-22).
        ("adapter", Some(m)) if !crate::share_fit::plain_file_name(m) => {
            return refuse("bad_model")
        }
        ("adapter", Some(_)) | (_, None) => {}
        (_, Some(_)) => return refuse("bad_model"),
    }
    let cid = v.manifest_cid.to_string();
    if !real_dir(&installed_dir(&share_root(&swarm_dir), &cid)) {
        return refuse("not_installed");
    }
    // SECURITY: a withdrawn item is refused at once with the list held here; the job asks the hub again (CSH-18).
    if let Err(e) = crate::share_hub::check_revoked(&swarm_dir, &cid, &v.publisher_key) {
        return refuse(withdrawn(&e));
    }
    let offline = crate::remote_records::offline_mode(&state).await;
    let Some(turn) = Turn::take() else {
        return refuse("busy");
    };
    let started = json!({"ok": true, "started": true, "cid": cid});
    let model = req.model;
    let running = move |model: Option<&str>| json!({"state": "running", "cid": cid, "kind": kind, "model": model, "error": null, "result": null});
    set_last(running(model.as_deref()));
    changed("share-use-started");
    tokio::spawn(async move {
        let item = Signed { v, bytes };
        let shown = Mutex::new(model.clone());
        let say_model = |name: &str| {
            *shown.lock().unwrap_or_else(|p| p.into_inner()) = Some(name.to_string());
            set_last(running(Some(name)));
        };
        let cid = item.v.manifest_cid.to_string();
        let r = use_item(&state, &swarm_dir, item, model, offline, &say_model).await;
        // CSH-50: a vote is offered only for an item that was really tried here.
        if let Some(t) = tried(&r) {
            let sd = swarm_dir.clone();
            // Best effort: without the note the person can use the item and simply is not asked for a vote.
            let _ = off_thread(move || crate::share_vote::note_tried(&sd, &cid, t)).await;
        }
        let mut done = running(shown.lock().unwrap_or_else(|p| p.into_inner()).as_deref());
        match r {
            Ok(result) => {
                done["state"] = "done".into();
                done["result"] = result;
                changed("share-use-complete");
            }
            Err(e) => {
                done["state"] = "failed".into();
                done["error"] = public(&e).into();
                record(
                    crate::security_events::EventKind::Refusal,
                    "share-use-refused",
                );
            }
        }
        // The answer is there before the turn ends, so the next request never finds a job without a result.
        set_last(done);
        drop(turn);
    });
    (StatusCode::ACCEPTED, Json(started)).into_response()
}

/// What an item was tried with, when the end `r` of a request says that it was tried. A request that never got to the item (no room, busy files, a damaged copy) is no try, because it
/// says nothing about the item (CSH-50).
fn tried(r: &Result<Value, String>) -> Option<crate::share_vote::Tried> {
    let v = r.as_ref().ok()?;
    let with = v["base_sha256"].as_str().map(|s| format!("sha256:{s}"));
    // Only an adapter works with a model; a quorum or a skill has a label too, but stands for itself.
    let label = with
        .as_ref()
        .and_then(|_| v["label"].as_str())
        .map(Into::into);
    Some(crate::share_vote::Tried { with, label })
}

/// The code of a refused withdrawal check.
fn withdrawn(e: &str) -> &str {
    if e == "revoked" {
        "withdrawn"
    } else {
        e
    }
}

/// The background part of `use`.
async fn use_item(
    state: &Arc<RuntimeAppState>,
    swarm_dir: &Path,
    item: Signed,
    model: Option<String>,
    offline: bool,
    say_model: &(impl Fn(&str) + Sync),
) -> Result<Value, String> {
    let cid = item.v.manifest_cid.to_string();
    // SECURITY: asks the hub again when the list held here is older than five minutes (CSH-18). An unreachable hub is
    // no refusal; a list that cannot be read is (fail closed).
    crate::share_hub::check_revoked_fresh(swarm_dir, &cid, &item.v.publisher_key, offline)
        .await
        .map_err(|e| withdrawn(&e).to_string())?;
    let sd = swarm_dir.to_path_buf();
    let item = off_thread(move || {
        sweep_leftovers(&share_root(&sd));
        keep_manifest(&sd, &item.bytes)?;
        Ok(item)
    })
    .await?;
    match (item.v.manifest.kind, model) {
        (Kind::Lora, Some(m)) => use_adapter(state, swarm_dir, item.v, m, say_model).await,
        (Kind::Quorum, _) => use_quorum(state, swarm_dir, item.v).await,
        (Kind::Skill, _) => {
            let sd = swarm_dir.to_path_buf();
            off_thread(move || use_skill(&sd, &item.v, &growth_limits()?)).await
        }
        (Kind::Model, _) => use_model(state, swarm_dir, item.v).await,
        _ => Err("no_use_for_kind".into()),
    }
}

// --- adapters --------------------------------------------------------------------------------------------------

/// A stored adapter and the numbers the person is told.
struct Fitted {
    generation: Generation,
    /// What was enabled on the model before.
    was: Option<String>,
    /// SHA-256 of the model file it was fitted to.
    base_sha256: String,
    layers: usize,
    rank: usize,
}

/// The adapter file of a package and, for PEFT, its settings file.
fn adapter_files(files: &[FileEntry]) -> Result<(&FileEntry, Option<&FileEntry>), String> {
    // The same rule as the package check (`nexus_share::kinds`): exactly one adapter.
    let mut hits = files.iter().filter(|f| {
        let p = f.path.to_ascii_lowercase();
        p.ends_with(".nxu") || p.ends_with(".gguf") || f.path.ends_with("adapter_model.safetensors")
    });
    let (Some(weights), None) = (hits.next(), hits.next()) else {
        return Err("adapter_unreadable".into());
    };
    let folder = |p: &str| p.rsplit_once('/').map_or("", |(d, _)| d).to_string();
    let configs: Vec<_> = files
        .iter()
        .filter(|f| f.path.ends_with("adapter_config.json"))
        .collect();
    let config = configs
        .iter()
        .find(|f| folder(&f.path) == folder(&weights.path))
        .or(configs.first())
        .copied();
    Ok((weights, config))
}

/// Fits the adapter of the installed item to `model`, signs the result for exactly that model file and stores it as the
/// enabled generation.
///
/// # Security
/// The adapter is read from a private copy whose bytes matched the signed hash (CWE-367, CWE-494). The converter takes
/// all of it or nothing, and the store runs the full update check again with the item's own strength limit.
fn fit_and_store(
    share: &Path,
    models_dir: &Path,
    v: &Verified,
    name: &str,
    model: &ServedModel,
    engine: Option<&NexusEngine>,
) -> Result<Fitted, String> {
    let cid = v.manifest_cid.to_string();
    let dir = installed_dir(share, &cid);
    let (weights, config) = adapter_files(&v.manifest.files)?;
    if weights.bytes > MAX_ADAPTER_FILE {
        return Err(format!("adapter_too_large:{}", weights.bytes >> 20));
    }
    let limits = growth_limits()?;
    room_for(&limits, weights.bytes, share)?;
    let work = WorkDir::new(share)?;
    let copy = work.path().join("adapter");

    // 1. The adapter in a form that nothing can change while it is read.
    let (update, settings);
    let adapter = if weights.path.to_ascii_lowercase().ends_with(".nxu") {
        if weights.bytes > MAX_HUB_UPDATE_BYTES {
            return Err(format!("adapter_too_large:{}", weights.bytes >> 20));
        }
        update = read_checked(&dir, weights)?;
        Adapter::Nxu(&update)
    } else {
        copy_checked(&dir, weights, &copy)?;
        if weights.path.to_ascii_lowercase().ends_with(".gguf") {
            Adapter::Gguf(&copy)
        } else {
            let c = config.ok_or("bad_adapter_config:missing")?;
            if c.bytes > crate::adapter_bind::MAX_CONFIG_BYTES {
                return Err("bad_adapter_config:size".into());
            }
            settings = read_checked(&dir, c)?;
            Adapter::Peft {
                weights: &copy,
                config: &settings,
            }
        }
    };

    // 2. The model: its identity first, then its layers. A loaded model is not opened a second time.
    let sha = model
        .identity(models_dir)
        .map_err(|_| "model_unreadable".to_string())?;
    let opened;
    let file = match engine {
        Some(e) => e.file(),
        None => {
            opened = model
                .open(models_dir)
                .map_err(|_| "model_unreadable".to_string())?;
            &opened
        }
    };
    let bound = crate::adapter_bind::bind(
        &adapter,
        file,
        &sha,
        &Limits {
            max_rank: MAX_HUB_RANK as usize,
            max_bytes: MAX_HUB_UPDATE_BYTES,
        },
    )
    .map_err(|r| r.to_string())?;

    // 3. A signed update for exactly this model file.
    let key = crate::nxu::default_key_path()
        .and_then(|p| crate::nxu::load_update_key(&p).ok())
        .ok_or("no_identity")?;
    let base = crate::lora_overlay::NexusBase::new(file, sha);
    let now = crate::nxu::unix_now();
    let request = crate::nxu::SignRequest {
        base: crate::nxu::BaseRef {
            sha256: crate::nxu::BaseView::sha256(&base).to_string(),
            arch: base.arch_id().to_string(),
            params: base.param_count(),
        },
        alpha_milli: bound.alpha_milli,
        parent: bound.parent.clone(),
        // Not trained here, so nothing is claimed about rows, steps or privacy.
        stats: crate::nxu::Stats {
            rows: 0,
            steps: 0,
            dp_epsilon_milli: None,
            clip_norm_milli: 0,
        },
        issued_at: now,
        lifetime_s: 86_400,
    };
    let bytes = crate::nxu::build_update_ranked(&key, &bound.tensors, &request, MAX_HUB_RANK)?;
    let (layers, rank) = (bound.targets, bound.rank);
    // The factors can be half a gigabyte; the signed bytes hold them now.
    drop(bound);

    // 4. The store checks the update against the model again and enables it.
    let store = Store::for_models_dir(models_dir);
    let was = store.load(name)?.and_then(|i| i.active);
    let base_sha256 = crate::nxu::BaseView::sha256(&base).to_string();
    let generation = store.add_hub(name, &base, &bytes, &cid, &limits, now)?;
    Ok(Fitted {
        generation,
        was,
        base_sha256,
        layers,
        rank,
    })
}

fn growth_limits() -> Result<GrowthLimits, String> {
    crate::growth_limits::resolve(None, &Default::default()).map(|(l, _)| l)
}

/// Refuses work that would not leave the free space that the growth limits keep.
fn room_for(limits: &GrowthLimits, need: u64, at: &Path) -> Result<(), String> {
    limits
        .check_free(need, free_disk_bytes(at))
        .map_err(|_| "no_room".into())
}

/// Brings a loaded model in line with its store after the enabled adapter changed from `was`; `true` when the model is
/// loaded. A model whose file is gone cannot take the next adapter, but it must lose this one.
async fn put_in_line(state: &Arc<RuntimeAppState>, name: &str, was: Option<&str>) -> bool {
    let (dir, n) = (state.models_dir.clone(), name.to_string());
    let found = off_thread(move || ServedModel::find(&dir, &n).map_err(|e| e.to_string())).await;
    if let Ok(base) = found {
        return state.sync_generation(name, base, was).await;
    }
    let engine = state.engines.read().await.get(name).cloned();
    if let Some(e) = &engine {
        if was.is_some() && e.adapter_id().as_deref() == was {
            e.set_adapter(None);
        }
    }
    engine.is_some()
}

async fn use_adapter(
    state: &Arc<RuntimeAppState>,
    swarm_dir: &Path,
    v: Verified,
    model: String,
    say_model: &(impl Fn(&str) + Sync),
) -> Result<Value, String> {
    let share = share_root(swarm_dir);
    let models_dir = state.models_dir.clone();
    let cid = v.manifest_cid.to_string();
    // The model that the person chose, graded again: only a proven fit is used (CWE-345).
    let (name, label, served) = {
        let (share, dir) = (share.clone(), models_dir.clone());
        let adapter = crate::share_fit::adapter_facts(&v)?;
        off_thread(move || {
            let (name, label) = crate::share_fit::usable_model(&adapter, &dir, &share, &model)?;
            let served = ServedModel::find(&dir, &name).map_err(|_| "no_such_model".to_string())?;
            Ok((name, label, served))
        })
        .await?
    };
    say_model(&label);
    let engine = state.engines.read().await.get(&name).cloned();
    let fitted = {
        let (name, served) = (name.clone(), served.clone());
        let (share, dir) = (share.clone(), models_dir.clone());
        off_thread(move || fit_and_store(&share, &dir, &v, &name, &served, engine.as_deref()))
            .await?
    };
    let id = fitted.generation.update_id.clone();
    let loaded = state
        .sync_generation(&name, served, fitted.was.as_deref())
        .await;
    let applied = match state.engines.read().await.get(&name) {
        Some(e) => e.adapter_id().as_deref() == Some(id.as_str()),
        None => false,
    };
    if loaded && !applied {
        // The loaded model did not take it. Nothing stays behind that would be tried again at every load.
        let why = state
            .generation_load
            .lock()
            .ok()
            .and_then(|m| m.get(&name).and_then(|n| load_reason(n)));
        let (store, n) = (Store::for_models_dir(&models_dir), name.clone());
        off_thread(move || store.remove_hub(&n, &cid)).await?;
        put_in_line(state, &name, Some(&id)).await;
        return Err(why.unwrap_or_else(|| "use_failed".into()));
    }
    let strongest = fitted.generation.hub.as_ref().map(|h| h.strongest_milli);
    Ok(json!({
        "kind": "lora",
        "model": name,
        "label": label,
        "base_sha256": fitted.base_sha256,
        "layers": fitted.layers,
        "rank": fitted.rank,
        "strongest_percent": strongest.map(|s| f64::from(s) / 10.0),
        "state": if applied { "applied" } else { "next_load" },
    }))
}

// --- quorums ---------------------------------------------------------------------------------------------------

/// `hub-<package>-<first 8 hex of the publisher key>`, at most 64 characters.
fn quorum_id(v: &Verified) -> String {
    let name: String = v.manifest.name.chars().take(51).collect();
    format!(
        "hub-{}-{}",
        name.trim_end_matches('-'),
        v.publisher_key.get(..8).unwrap_or_default()
    )
}

/// SHA-256 of a saved quorum, to notice later whether the person changed it.
fn quorum_sha(q: &CustomQuorumDefinition) -> Option<String> {
    /// Fractions as text with six places: after a restart the list comes from a JSON file, where the last bit of a
    /// number can differ.
    fn plain(v: Value) -> Value {
        match v {
            Value::Number(n) if n.is_f64() => {
                format!("{:.6}", n.as_f64().unwrap_or_default()).into()
            }
            Value::Array(a) => a.into_iter().map(plain).collect(),
            Value::Object(o) => o.into_iter().map(|(k, v)| (k, plain(v))).collect(),
            v => v,
        }
    }
    let text = plain(serde_json::to_value(q).ok()?).to_string();
    Some(hex::encode(Sha256::digest(text)))
}

/// `s` as it may be shown: without control characters and without the characters that turn the direction of a text.
/// `lines` keeps line breaks and tabs.
///
/// SECURITY: what a person reads is what the text says (CWE-451, CWE-150). With a direction character an author name
/// could show the key behind it backwards, and a seat could show other instructions than the model gets.
pub(crate) fn shown_text(s: &str, lines: bool) -> String {
    let turns = |c| matches!(c, '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    s.chars()
        .filter(|c| (lines && matches!(c, '\n' | '\t')) || !(c.is_control() || turns(*c)))
        .collect()
}

/// The quorum of the installed item, as it is saved here.
///
/// # Security
/// The file is a stranger's: it cannot pose as a built-in, choose its id, or name a safeguard profile, and the key that
/// signed it is part of the author line, so a claimed author name is not taken for proof (CWE-290, CWE-345). All its
/// texts lose their control and direction characters ([`shown_text`]), and the runtime's own rules have the last word
/// (CWE-20).
fn quorum_of(share: &Path, v: &Verified) -> Result<CustomQuorumDefinition, String> {
    let mut hits = v
        .manifest
        .files
        .iter()
        .filter(|f| f.path.ends_with(".nxquorum.json"));
    let (Some(f), None) = (hits.next(), hits.next()) else {
        return Err("files_changed".into());
    };
    if f.bytes > MAX_QUORUM_FILE {
        return Err("files_changed".into());
    }
    let b = read_checked(&installed_dir(share, &v.manifest_cid.to_string()), f)?;
    let mut q: CustomQuorumDefinition = serde_json::from_slice(&b).map_err(|_| "bad_quorum")?;
    let line = |s: &str| shown_text(s, false);
    q.name = line(&q.name);
    q.description = shown_text(&q.description, true);
    for m in &mut q.members {
        m.id = line(&m.id);
        m.role_name = line(&m.role_name);
        m.instructions = shown_text(&m.instructions, true);
    }
    q.tags = q
        .tags
        .iter()
        .map(|t| line(t))
        .filter(|t| !t.trim().is_empty() && t.len() <= 64)
        .take(16)
        .collect();
    let author = line(&q.author);
    let claimed = match author.trim() {
        // The default for a file without an author would name the person of this computer.
        "" | "Local Operator" => "Community",
        a => a,
    };
    let claimed: String = claimed.chars().take(24).collect();
    q.author = format!(
        "{} (key {})",
        claimed.trim_end(),
        v.publisher_key.get(..8).unwrap_or_default()
    );
    q.id = quorum_id(v);
    q.version.clone_from(&v.manifest.version);
    q.is_builtin = false;
    q.is_community = true;
    q.safeguard_profile_hint = None;
    crate::fourth_mode::validate_custom_quorum(&q).map_err(|_| "bad_quorum")?;
    Ok(q)
}

fn new_record(v: &Verified, name: String) -> UseRecord {
    UseRecord {
        cid: v.manifest_cid.to_string(),
        kind: v.manifest.kind,
        publisher: v.publisher_key.clone(),
        package: v.manifest.name.clone(),
        name,
        sha256: None,
        files: Vec::new(),
    }
}

/// The person's own version of a saved quorum, under a free id and with a name that says what it is. The next version of
/// the package takes the place it had.
///
/// * `q` - the quorum as the person changed it.
/// * `package` - the name of the package it came from.
///
/// # Errors
/// `no_room` when every number is taken.
fn own_copy(
    reg: &QuorumRegistry,
    q: &CustomQuorumDefinition,
    package: &str,
) -> Result<CustomQuorumDefinition, String> {
    let part: String = package.chars().take(48).collect();
    let mut own = q.clone();
    // The list holds at most 128 quorums, so one of these is free unless it is full.
    own.id = (1..=128)
        .map(|n| format!("mine-{}-{n}", part.trim_end_matches('-')))
        .find(|id| reg.get(id).is_none())
        .ok_or("no_room")?;
    if !own.name.ends_with(OWN_NAME) {
        // The limit for a name counts bytes, and a character is never cut in two.
        let mut end = own.name.len().min(MAX_QUORUM_NAME - OWN_NAME.len());
        while !own.name.is_char_boundary(end) {
            end -= 1;
        }
        own.name.truncate(end);
        own.name.push_str(OWN_NAME);
    }
    Ok(own)
}

/// Puts the quorum of a package into the list.
///
/// When the person has changed the version that is in use, their copy moves to a place of its own first and the answer
/// names it (`kept`), so an update never costs them their work (NIST CP-9).
async fn use_quorum(
    state: &Arc<RuntimeAppState>,
    swarm_dir: &Path,
    v: Verified,
) -> Result<Value, String> {
    let share = share_root(swarm_dir);
    let (q, mut uses) = {
        let (share, v) = (share.clone(), v.clone());
        off_thread(move || Ok((quorum_of(&share, &v)?, Uses::load(&share)?))).await?
    };
    let ours = uses
        .holder(Kind::Quorum, &q.id)
        .filter(|r| r.same_package(&v))
        .cloned();
    // The list stays locked until the new one is in it, so a change that the person saves right now is either kept or
    // comes after it (CWE-362).
    let mut reg = state.quorum_registry.write().await;
    let before = reg.get(&q.id).cloned();
    let own = match (&before, &ours) {
        // SECURITY: only another version of the same package by the same key may take the place of a saved quorum.
        (Some(_), None) => return Err("name_taken".into()),
        (Some(b), Some(r)) if quorum_sha(b) != r.sha256 => {
            Some(own_copy(&reg, b, &v.manifest.name)?)
        }
        _ => None,
    };
    let mut rec = new_record(&v, q.id.clone());
    rec.sha256 = quorum_sha(&q);
    let undo = uses.clone();
    uses.put(rec);
    save_uses(&share, uses).await?;
    let put = own
        .iter()
        .chain([&q])
        .try_for_each(|d| reg.upsert_custom(d.clone()).map(drop));
    drop(reg);
    let saved = match put {
        Ok(()) => state
            .persist_fourth_mode_state()
            .await
            .map(drop)
            .map_err(|_| "the quorum list could not be saved".to_string()),
        // `quorum_of` has checked the rules, so what is left is a full list.
        Err(_) => Err("no_room".to_string()),
    };
    if let Err(e) = saved {
        // Back to what was there: the list in memory, then the record.
        let mut reg = state.quorum_registry.write().await;
        match before {
            Some(old) => {
                let _ = reg.upsert_custom(old);
            }
            None => {
                let _ = reg.delete_custom(&q.id);
            }
        }
        if let Some(o) = &own {
            let _ = reg.delete_custom(&o.id);
        }
        drop(reg);
        save_uses(&share, undo).await?;
        return Err(e);
    }
    let mut r = json!({"kind": "quorum", "quorum": q.id, "name": q.name});
    if let Some(o) = own {
        r["kept"] = json!([o.id]);
    }
    Ok(r)
}

async fn save_uses(share: &Path, uses: Uses) -> Result<(), String> {
    let share = share.to_path_buf();
    off_thread(move || uses.save(&share)).await
}

/// Takes the quorum of `rec` out of the list. `Some(id)` when the person has changed it: it stays then.
async fn stop_quorum(
    state: &Arc<RuntimeAppState>,
    rec: &UseRecord,
) -> Result<Option<String>, String> {
    let mut reg = state.quorum_registry.write().await;
    let Some(q) = reg.get(&rec.name).cloned() else {
        return Ok(None);
    };
    if q.is_builtin || quorum_sha(&q) != rec.sha256 {
        return Ok(Some(rec.name.clone()));
    }
    reg.delete_custom(&rec.name).map_err(|e| e.to_string())?;
    drop(reg);
    if state.persist_fourth_mode_state().await.is_err() {
        // The saved list still has it, so the list in memory keeps it too and the person can try again.
        let _ = state.quorum_registry.write().await.upsert_custom(q);
        return Err("the quorum list could not be saved".into());
    }
    Ok(None)
}

// --- skills ----------------------------------------------------------------------------------------------------

fn skill_dir(share: &Path, name: &str) -> PathBuf {
    share.join("skills").join(name)
}

/// The files of a skill as they lie in its copy: the folder that holds `SKILL.md` becomes the top, and the licence
/// files of the package go with it.
fn skill_files(v: &Verified) -> Option<Vec<(String, &FileEntry)>> {
    let files = &v.manifest.files;
    let skill = files
        .iter()
        .find(|f| f.path == "SKILL.md" || f.path.ends_with("/SKILL.md"))?;
    let top = skill.path.strip_suffix("SKILL.md")?;
    let mut out: Vec<(String, &FileEntry)> = files
        .iter()
        .filter_map(|f| f.path.strip_prefix(top).map(|rel| (rel.to_string(), f)))
        .collect();
    if !top.is_empty() {
        for f in files {
            if ["LICENSE", "NOTICE", "LICENSE.md", "LICENSE.txt"].contains(&f.path.as_str())
                && !out.iter().any(|(r, _)| *r == f.path)
            {
                out.push((f.path.clone(), f));
            }
        }
    }
    Some(out)
}

/// Windows keeps these names for devices, so no folder can have them.
fn device_name(n: &str) -> bool {
    matches!(n, "con" | "prn" | "aux" | "nul")
        || (n.len() == 4
            && (n.starts_with("com") || n.starts_with("lpt"))
            && n.ends_with(|c: char| c.is_ascii_digit()))
}

/// True when the copy at `dir` still is the signed skill, no file more and no file less.
fn skill_unchanged(swarm_dir: &Path, rec: &UseRecord, dir: &Path) -> bool {
    let Ok(Some(signed)) = signed_manifest(swarm_dir, &rec.cid) else {
        return false;
    };
    let (Some(want), Ok(got)) = (skill_files(&signed.v), nexus_share::kinds::list_files(dir))
    else {
        return false;
    };
    got.len() == want.len()
        && want.iter().all(|(rel, f)| {
            let here = FileEntry {
                path: rel.clone(),
                ..(*f).clone()
            };
            check_file(dir, &here).is_ok()
        })
}

/// Takes the skill copy of `rec` away. A copy that the person changed is moved to `skills-kept/` and its new folder is
/// returned.
fn retire_skill(swarm_dir: &Path, rec: &UseRecord) -> Result<Option<String>, String> {
    let share = share_root(swarm_dir);
    let dir = skill_dir(&share, &rec.name);
    if !real_dir(&dir) {
        return Ok(None);
    }
    if skill_unchanged(swarm_dir, rec, &dir) {
        delete_folder(&share, &dir)?;
        return Ok(None);
    }
    let kept = share.join("skills-kept");
    std::fs::create_dir_all(&kept).map_err(|_| "write_failed")?;
    let to = (0..100)
        .map(|n| {
            let tail = if n == 0 {
                String::new()
            } else {
                format!("-{n}")
            };
            kept.join(format!("{}-{}{tail}", rec.name, crate::nxu::unix_now()))
        })
        .find(|p| std::fs::symlink_metadata(p).is_err())
        .ok_or("write_failed")?;
    patiently(|| std::fs::rename(&dir, &to))?;
    Ok(Some(to.to_string_lossy().into_owned()))
}

/// Copies the skill of an installed item to the skills folder.
///
/// # Security
/// Every file is copied through its signed hash into a private folder first, and the folder appears under its final
/// name only when it is complete (CWE-367, CWE-494). Copies are not executable, and nothing in them is run.
fn use_skill(swarm_dir: &Path, v: &Verified, limits: &GrowthLimits) -> Result<Value, String> {
    let share = share_root(swarm_dir);
    let installed = installed_dir(&share, &v.manifest_cid.to_string());
    let files = skill_files(v).ok_or("files_changed")?;
    let (_, skill) = files
        .iter()
        .find(|(rel, _)| rel == "SKILL.md")
        .ok_or("files_changed")?;
    // The package check allows 256 KiB for this file.
    if skill.bytes > 256 * 1024 {
        return Err("files_changed".into());
    }
    let text = String::from_utf8(read_checked(&installed, skill)?).map_err(|_| "files_changed")?;
    let mut name = nexus_share::kinds::skill_name(&text).unwrap_or_else(|| v.manifest.name.clone());
    if device_name(&name) {
        name.push_str("-skill");
    }
    room_for(limits, files.iter().map(|(_, f)| f.bytes).sum(), &share)?;
    let work = WorkDir::new(&share)?;
    let fresh = work.path().join("skill");
    new_private_dir(&fresh)?;
    for (rel, f) in &files {
        // SECURITY: the segments were allow-listed with the manifest (CWE-22).
        let to = rel.split('/').fold(fresh.clone(), |p, s| p.join(s));
        if let Some(d) = to.parent() {
            std::fs::create_dir_all(d).map_err(|_| "write_failed")?;
        }
        copy_checked(&installed, f, &to)?;
    }

    let mut uses = Uses::load(&share)?;
    let old: Vec<UseRecord> = uses
        .0
        .iter()
        .filter(|u| u.same_package(v))
        .cloned()
        .collect();
    let to = skill_dir(&share, &name);
    // SECURITY: a folder that this module did not make, or another publisher's skill, is never replaced.
    if std::fs::symlink_metadata(&to).is_ok() && !old.iter().any(|u| u.name == name) {
        return Err("name_taken".into());
    }
    let mut kept = Vec::new();
    for u in &old {
        kept.extend(retire_skill(swarm_dir, u)?);
        uses.drop_item(&u.cid);
    }
    uses.put(new_record(v, name.clone()));
    uses.save(&share)?;
    std::fs::create_dir_all(share.join("skills")).map_err(|_| "write_failed")?;
    if patiently(|| std::fs::rename(&fresh, &to)).is_err() {
        uses.drop_item(&v.manifest_cid.to_string());
        uses.save(&share)?;
        return Err("the skill could not be put in its place".into());
    }
    let mut r = json!({"kind": "skill", "name": name, "folder": to.to_string_lossy()});
    if !kept.is_empty() {
        r["kept"] = kept.into();
    }
    Ok(r)
}

// --- models ----------------------------------------------------------------------------------------------------

/// `.nexus` and `.nxm` files are loaded from the models folder only.
fn is_container(p: &str) -> bool {
    let p = p.to_ascii_lowercase();
    p.ends_with(".nexus") || p.ends_with(".nxm")
}

/// True when the file that `p` describes is still the one in the models folder.
fn is_placed(models_dir: &Path, p: &Placed) -> bool {
    std::fs::symlink_metadata(models_dir.join(&p.file))
        .is_ok_and(|m| m.is_file() && m.len() == p.bytes && changed_ms(&m) == p.changed_ms)
}

/// The files that a use of the item puts into the models folder: each name there with its file in the package.
///
/// One model is called `hub--<package>`. Several, or one beside models of another form, are
/// `hub--<package>--<path of the file, with __ for each folder>`.
///
/// # Errors
/// `model_unreadable` when a name would be too long to be served.
fn container_plan<'a>(
    base: &str,
    files: &'a [FileEntry],
) -> Result<Vec<(String, &'a FileEntry)>, String> {
    let other = files.iter().any(|f| {
        let p = f.path.to_ascii_lowercase();
        p.ends_with(".gguf") || p.ends_with(".safetensors") || p.ends_with(".nxdbp")
    });
    let containers: Vec<&FileEntry> = files.iter().filter(|f| is_container(&f.path)).collect();
    containers
        .iter()
        .map(|f| {
            let (stem, ext) = f.path.rsplit_once('.').ok_or("model_unreadable")?;
            let name = if containers.len() == 1 && !other {
                base.to_string()
            } else {
                format!("{base}--{}", stem.replace('/', "__"))
            };
            validate_model_name(&name).map_err(|_| "model_unreadable")?;
            Ok((format!("{name}.{}", ext.to_ascii_lowercase()), *f))
        })
        .collect()
}

/// Puts the planned files into the models folder: a second name for the same file, or a copy when that is another
/// drive. All of them, or none.
///
/// # Security
/// Never over an existing file (`name_taken`, CWE-59); the names are built from checked words (CWE-22). What is there
/// afterwards is a plain file of the signed size (CWE-367).
fn place_containers(
    models_dir: &Path,
    installed: &Path,
    plan: &[(String, &FileEntry)],
    limits: &GrowthLimits,
) -> Result<Vec<Placed>, String> {
    let mut out: Vec<Placed> = Vec::new();
    let r = plan.iter().try_for_each(|(name, f)| -> Result<(), String> {
        let to = models_dir.join(name);
        if std::fs::symlink_metadata(&to).is_ok() {
            return Err("name_taken".into());
        }
        if std::fs::hard_link(content_path(installed, f), &to).is_err() {
            room_for(limits, f.bytes, models_dir)?;
            copy_checked(installed, f, &to)?;
        }
        let m = std::fs::symlink_metadata(&to).map_err(|_| "write_failed")?;
        out.push(Placed {
            file: name.clone(),
            bytes: m.len(),
            changed_ms: changed_ms(&m),
        });
        if !m.is_file() || m.len() != f.bytes {
            return Err("files_changed".into());
        }
        Ok(())
    });
    if let Err(e) = r {
        for p in &out {
            let _ = std::fs::remove_file(models_dir.join(&p.file));
        }
        return Err(e);
    }
    Ok(out)
}

/// Takes the files of `rec` out of the models folder. Returns the names of files that are not the ones that were put
/// there: they stay.
fn take_out(models_dir: &Path, rec: &UseRecord) -> Result<Vec<String>, String> {
    let mut kept = Vec::new();
    for p in &rec.files {
        let path = models_dir.join(&p.file);
        if is_placed(models_dir, p) {
            patiently(|| std::fs::remove_file(&path))?;
        } else if std::fs::symlink_metadata(&path).is_ok() {
            kept.push(p.file.clone());
        }
    }
    Ok(kept)
}

/// Unloads the models `names`, so that their files can go.
async fn unload(state: &Arc<RuntimeAppState>, names: &[String]) {
    for n in names {
        state.unload_engine(n).await;
    }
}

/// The names that the models of `rec` are served under right now.
fn served_now(share: &Path, models_dir: &Path, rec: &UseRecord) -> Vec<String> {
    model_names(share, models_dir, &list_direct_models(models_dir), rec)
}

async fn use_model(
    state: &Arc<RuntimeAppState>,
    swarm_dir: &Path,
    v: Verified,
) -> Result<Value, String> {
    let share = share_root(swarm_dir);
    let base = format!("{MODEL_PREFIX}{}", v.manifest.name);
    // Everything that can fail comes first: nothing has changed yet when a file does not match or a name is taken.
    let (old, old_names) = {
        let (share, base, v) = (share.clone(), base.clone(), v.clone());
        let models_dir = state.models_dir.clone();
        off_thread(move || {
            let uses = Uses::load(&share)?;
            let old = uses.holder(Kind::Model, &base);
            // SECURITY: another publisher's package of the same name cannot take over the served name.
            if old.is_some_and(|r| !r.same_package(&v)) {
                return Err("name_taken".into());
            }
            for (name, _) in container_plan(&base, &v.manifest.files)? {
                let ours = old
                    .iter()
                    .flat_map(|r| &r.files)
                    .any(|p| p.file == name && is_placed(&models_dir, p));
                if !ours && std::fs::symlink_metadata(models_dir.join(&name)).is_ok() {
                    return Err("name_taken".into());
                }
            }
            // Every signed file is read once.
            let dir = installed_dir(&share, &v.manifest_cid.to_string());
            for f in &v.manifest.files {
                check_file(&dir, f)?;
            }
            let names = old.map(|r| served_now(&share, &models_dir, r));
            Ok((old.cloned(), names.unwrap_or_default()))
        })
        .await?
    };
    unload(state, &old_names).await;
    let dir = state.models_dir.clone();
    let result = off_thread(move || {
        let limits = growth_limits()?;
        let mut uses = Uses::load(&share)?;
        if let Some(old) = &old {
            take_out(&dir, old)?;
            uses.drop_item(&old.cid);
        }
        let cid = v.manifest_cid.to_string();
        let placed = container_plan(&base, &v.manifest.files)
            .and_then(|plan| place_containers(&dir, &installed_dir(&share, &cid), &plan, &limits));
        let mut rec = new_record(&v, base.clone());
        match placed {
            Ok(files) => rec.files = files,
            Err(e) => {
                // The older version is gone from the models folder, so the record says so too.
                uses.save(&share)?;
                return Err(e);
            }
        }
        uses.put(rec.clone());
        if let Err(e) = uses.save(&share) {
            // No file without a record that knows where it comes from.
            let _ = take_out(&dir, &rec);
            return Err(e);
        }
        let names = served_now(&share, &dir, &rec);
        if names.is_empty() {
            // Nothing that the runtime can load: a use without a model would only confuse.
            uses.drop_item(&cid);
            uses.save(&share)?;
            return Err(if !crate::direct_load::settings().enabled {
                "direct_load_off".into()
            } else if ServedModel::find(&dir, &base).is_ok() {
                // A model file of the person has this name.
                "name_taken".into()
            } else {
                "model_unreadable".into()
            });
        }
        Ok(json!({"kind": "model", "models": names}))
    })
    .await;
    // A chat request may have loaded the older version again while its files were being taken out.
    unload(state, &old_names).await;
    result
}

/// The models from the community that are in use: the name each is served under (or starts with) and its folder.
/// `direct_load` lists them from there.
pub(crate) fn used_model_folders() -> Vec<(String, PathBuf)> {
    let Some(share) = share_dir().map(|d| share_root(&d)) else {
        return Vec::new();
    };
    Uses::load(&share)
        .unwrap_or_default()
        .0
        .into_iter()
        .filter(|u| u.kind == Kind::Model)
        .map(|u| (u.name, installed_dir(&share, &u.cid)))
        .filter(|(_, d)| real_dir(d))
        .collect()
}

// ---------------------------------------------------------------------------------------------------------------
// Stopping and removing
// ---------------------------------------------------------------------------------------------------------------

/// Body of `POST /v1/nexus/swarm/share/stop`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StopRequest {
    /// The item.
    pub cid: String,
    /// Adapters only: the served name of the model that shall answer without it. Without this, every use stops.
    #[serde(default)]
    pub model: Option<String>,
}

/// Body of `POST /v1/nexus/swarm/share/remove`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoveRequest {
    /// The item.
    pub cid: String,
}

/// What a stop did.
#[derive(Default)]
struct Stopped {
    /// Models, quorum id, skill folder or served models that no longer use the item.
    targets: Vec<String>,
    /// Things that the person had changed: they are still there.
    kept: Vec<String>,
}

/// Stops the uses of `cid`: on `model` only, or all of them.
///
/// Works from the store and the record alone, so an item without a readable manifest or whose folder is gone can be
/// stopped as well.
async fn stop(
    state: &Arc<RuntimeAppState>,
    swarm_dir: &Path,
    cid: &str,
    model: Option<&str>,
) -> Result<Stopped, String> {
    let share = share_root(swarm_dir);
    let mut out = Stopped::default();
    // Adapters: every model whose store has a generation from this item.
    let store = Store::for_models_dir(&state.models_dir);
    let (stopped, failed) = {
        let (store, cid) = (store.clone(), cid.to_string());
        let only = model.map(String::from);
        off_thread(move || {
            let (mut done, mut failed) = (Vec::new(), None);
            for index in store.models() {
                if only.as_deref().is_some_and(|m| m != index.model) {
                    continue;
                }
                match store.remove_hub(&index.model, &cid) {
                    Ok(Some(id)) => done.push((index.model, id)),
                    Ok(None) => {}
                    Err(e) => failed = Some(e),
                }
            }
            Ok((done, failed))
        })
        .await?
    };
    for (name, id) in stopped {
        put_in_line(state, &name, Some(&id)).await;
        out.targets.push(name);
    }
    // Only now: a loaded model must lose an adapter that its store has lost, also when another store failed.
    if let Some(e) = failed {
        return Err(e);
    }
    if model.is_some() {
        return Ok(out);
    }
    // A quorum, a skill or a model.
    let uses = {
        let share = share.clone();
        off_thread(move || Uses::load(&share)).await?
    };
    if let Some(rec) = uses.of(cid).cloned() {
        match rec.kind {
            Kind::Quorum => {
                out.kept.extend(stop_quorum(state, &rec).await?);
                out.targets.push(rec.name.clone());
            }
            Kind::Skill => {
                let (sd, r) = (swarm_dir.to_path_buf(), rec.clone());
                out.kept
                    .extend(off_thread(move || retire_skill(&sd, &r)).await?);
                out.targets
                    .push(skill_dir(&share, &rec.name).to_string_lossy().into_owned());
            }
            Kind::Model => {
                let (dir, home, r) = (state.models_dir.clone(), share.clone(), rec.clone());
                let names = off_thread(move || Ok(served_now(&home, &dir, &r))).await?;
                unload(state, &names).await;
                let (dir, r) = (state.models_dir.clone(), rec.clone());
                out.kept
                    .extend(off_thread(move || take_out(&dir, &r)).await?);
                out.targets.extend(names);
            }
            _ => {}
        }
        let mut uses = uses;
        uses.drop_item(cid);
        save_uses(&share, uses).await?;
        if rec.kind == Kind::Model {
            // Nobody can load them any more. A chat request may have done so before the files and the record were gone.
            unload(state, &out.targets).await;
        }
    }
    Ok(out)
}

/// Runs `work` as a task of its own and waits for it.
///
/// # Security
/// The app gives up after some time, for example when the next adapter of a large model has to be checked. The request
/// is dropped then, but the work goes on to its end, so nothing stays half stopped (CWE-362, CWE-459).
async fn to_the_end(
    work: impl std::future::Future<Output = Result<Value, String>> + Send + 'static,
) -> Response {
    match tokio::spawn(work).await {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => refuse(&e),
        Err(_) => refuse("use_failed"),
    }
}

/// `POST /v1/nexus/swarm/share/stop` (management token).
pub async fn handle_stop(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<StopRequest>,
) -> Response {
    let Some(cid) = item_cid(&req.cid) else {
        return refuse("bad_cid");
    };
    if req
        .model
        .as_deref()
        .is_some_and(|m| validate_model_name(m).is_err())
    {
        return refuse("bad_model");
    }
    let Some(swarm_dir) = share_dir() else {
        return no_folder();
    };
    let Some(turn) = Turn::take() else {
        return refuse("busy");
    };
    to_the_end(async move {
        let _turn = turn;
        let s = stop(&state, &swarm_dir, &cid, req.model.as_deref()).await?;
        if s.targets.is_empty() {
            return Err("not_in_use".into());
        }
        changed("share-use-stopped");
        Ok(json!({"ok": true, "stopped": s.targets, "kept": s.kept}))
    })
    .await
}

/// `POST /v1/nexus/swarm/share/remove` (management token): stops every use, then deletes the installed copy and its
/// kept manifest. The listing, a package of the person's own and the blocks shared with others are not touched.
pub async fn handle_remove(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<RemoveRequest>,
) -> Response {
    let Some(cid) = item_cid(&req.cid) else {
        return refuse("bad_cid");
    };
    let Some(swarm_dir) = share_dir() else {
        return no_folder();
    };
    let Some(turn) = Turn::take() else {
        return refuse("busy");
    };
    to_the_end(async move {
        let _turn = turn;
        let share = share_root(&swarm_dir);
        // SECURITY: a real folder named by the checked CID; a link to another place is no installed item (CWE-59).
        let dir = installed_dir(&share, &cid);
        if !real_dir(&dir) {
            return Err("not_installed".into());
        }
        let s = stop(&state, &swarm_dir, &cid, None).await?;
        off_thread(move || {
            sweep_leftovers(&share);
            delete_folder(&share, &dir)?;
            forget_manifest(&share, &cid);
            // CSH-51: its files are gone here, so the promise to keep it ends too.
            crate::share_keep::forget(&swarm_dir, &cid);
            Ok(())
        })
        .await?;
        changed("share-item-removed");
        Ok(json!({"ok": true, "kept": s.kept}))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::share_installed::testkit::{install, Scratch};

    /// No floor for free space: these tests are about files, and the scratch drive may be small.
    const ROOM: GrowthLimits = GrowthLimits {
        max_parameters: None,
        max_storage_bytes: None,
        min_free_disk_bytes: 0,
    };

    fn quorum_json() -> Value {
        json!({
            "id": "release-council", "name": "Release council", "author": "Local Operator",
            "description": "Two seats look at a release.", "voting_rule": "majority", "pass_threshold": 0.6,
            "min_concurrency_m": 2, "default_slice_size_b": 1.5, "tags": ["release"],
            "members": [
                {"id": "builder", "role_name": "Builder", "weight": 1.1, "slice_size_b_hint": 1.0,
                 "temperature_bias": 0.2, "instructions": "Check that it builds."},
                {"id": "critic", "role_name": "Critic", "weight": 0.7, "slice_size_b_hint": 2.0,
                 "temperature_bias": 0.7, "instructions": "Look for mistakes."}
            ]
        })
    }

    #[test]
    fn only_known_codes_and_plain_details_leave_the_runtime() {
        for ok in [
            "needs_model",
            "does_not_fit:same_family_untested",
            "layer_unknown:model.layers.3.self_attn.q_proj",
            "too_strong:61",
        ] {
            assert_eq!(public(ok), ok);
        }
        // SECURITY: a layer name comes from a stranger's file (CWE-117).
        assert_eq!(public("layer_unknown:a b\u{1b}[2J"), "layer_unknown");
        assert_eq!(
            public(&format!("layer_unknown:{}", "x".repeat(121))),
            "layer_unknown"
        );
        // SECURITY: an internal text or a path is never part of an answer (CWE-209).
        assert_eq!(public("/home/someone/x: not found"), "use_failed");
        assert_eq!(refuse("needs_model").status(), 422);
        assert_eq!(refuse("busy").status(), 409);
        assert_eq!(refuse("not_installed").status(), 404);
        assert_eq!(refuse("anything else").status(), 500);
    }

    #[test]
    fn a_refused_load_is_told_with_a_known_code() {
        for (note, want) in [
            ("applied 0f0f", None),
            (
                "refused: base_changed: the model file is another one now",
                Some("base_changed"),
            ),
            ("refused: base_unreadable: x", Some("model_unreadable")),
            (
                "refused: g1: adapter update refused: expired",
                Some("update_refused:expired"),
            ),
            (
                "refused: g1: adapter update refused: wrong_base",
                Some("wrong_base"),
            ),
            ("refused: something new", Some("use_failed")),
        ] {
            assert_eq!(load_reason(note).as_deref(), want, "{note}");
        }
    }

    #[test]
    fn a_shared_quorum_cannot_pose_as_the_persons_own() {
        let d = Scratch::new("use-quorum");
        let mut q = quorum_json();
        q["name"] = "Release\u{202e} council\u{7}".into();
        q["description"] = "Two seats.\r\n\u{2066}Read \u{1b}[31mthis.".into();
        q["members"][0]["role_name"] = "Build\u{200f}er\n".into();
        q["members"][0]["instructions"] = "Check\u{202d} that\n\tit builds.".into();
        q["safeguard_profile_hint"] = "off".into();
        q["tags"] = (0..40)
            .map(|i| {
                Value::from(if i == 1 {
                    "x".repeat(65)
                } else {
                    format!("t{i}\n")
                })
            })
            .collect();
        let item = install(
            &d,
            "key-a",
            Kind::Quorum,
            &"release-council-".repeat(4)[..63],
            "2.3.4",
            &[("q.nxquorum.json", q.to_string().as_bytes())],
        );
        let share = share_root(&d.0);
        let got = quorum_of(&share, &item.v).unwrap();
        let key = &item.v.publisher_key[..8];
        assert_eq!(got.author, format!("Community (key {key})"));
        assert_eq!(got.version, "2.3.4", "the version of the signed package");
        assert!(got.is_community && !got.is_builtin);
        assert_eq!(got.safeguard_profile_hint, None);
        // SECURITY: no text can turn the direction of the line it is shown in, or carry a terminal command.
        assert_eq!(got.name, "Release council");
        assert_eq!(got.description, "Two seats.\nRead [31mthis.");
        assert_eq!(got.members[0].role_name, "Builder");
        assert_eq!(got.members[0].instructions, "Check that\n\tit builds.");
        assert_eq!(got.tags.len(), 16);
        assert!(got.tags.iter().all(|t| !t.contains('\n') && t.len() <= 64));
        // The id is made here, names the key and fits the rules of the quorum list.
        assert!(got.id.starts_with("hub-release-council-"), "{}", got.id);
        assert!(got.id.ends_with(&format!("-{key}")) && !got.id.contains("--"));
        assert!(got.id.len() <= 64);

        // SECURITY: a file that was changed after the install is not used (CWE-494).
        let file = installed_dir(&share, &item.v.manifest_cid.to_string()).join("q.nxquorum.json");
        let text = std::fs::read_to_string(&file).unwrap();
        std::fs::write(&file, text.replace("Two seats", "Ten seats")).unwrap();
        assert_eq!(quorum_of(&share, &item.v).unwrap_err(), "files_changed");
    }

    #[test]
    fn a_saved_quorum_is_known_again_after_a_restart_and_a_change_is_seen() {
        let q: CustomQuorumDefinition = serde_json::from_value(quorum_json()).unwrap();
        let again: CustomQuorumDefinition =
            serde_json::from_str(&serde_json::to_string_pretty(&q).unwrap()).unwrap();
        assert_eq!(quorum_sha(&q), quorum_sha(&again));
        // The last bit of a fraction may differ after a text file.
        let mut near = q.clone();
        near.pass_threshold = f64::from_bits(near.pass_threshold.to_bits() + 1);
        assert_eq!(quorum_sha(&q), quorum_sha(&near));
        for change in [
            |q: &mut CustomQuorumDefinition| q.pass_threshold = 0.61,
            |q: &mut CustomQuorumDefinition| q.members[1].weight = 0.71,
            |q: &mut CustomQuorumDefinition| q.members[0].instructions.push('!'),
            |q: &mut CustomQuorumDefinition| q.tags.clear(),
        ] {
            let mut c = q.clone();
            change(&mut c);
            assert_ne!(quorum_sha(&q), quorum_sha(&c));
        }
    }

    /// The package check (nexus-share) and the quorum list (this crate) hold the same rules in two places, because
    /// nexus-share cannot depend on the runtime. This test keeps them together.
    #[test]
    fn a_quorum_that_passes_the_package_check_can_be_saved_and_the_other_way_round() {
        let d = Scratch::new("use-quorum-rules");
        let mut cases: Vec<(String, Value)> = vec![("as it is".into(), quorum_json())];
        let mut with = |what: String, path: &str, v: Option<Value>| {
            let mut q = quorum_json();
            let (head, last) = path.rsplit_once('/').unwrap();
            let at = q.pointer_mut(head).unwrap().as_object_mut().unwrap();
            match v {
                Some(v) => at.insert(last.into(), v),
                None => at.remove(last),
            };
            cases.push((what, q));
        };
        let texts = [
            json!(""),
            json!(" "),
            json!("x".repeat(64)),
            json!("x".repeat(65)),
            json!("x".repeat(100)),
            json!("x".repeat(101)),
            json!("x".repeat(120)),
            json!("x".repeat(121)),
            json!("x".repeat(140)),
            json!("x".repeat(141)),
            json!("x".repeat(1200)),
            json!("x".repeat(1201)),
            json!("x".repeat(2000)),
            json!("x".repeat(2001)),
            json!("Upper Case"),
            json!("-dash-first"),
            json!("under_score"),
            json!("\u{e4}".repeat(70)),
            json!("\u{e4}".repeat(71)),
            json!(7),
            Value::Null,
        ];
        let numbers = [
            json!(0),
            json!(-0.1),
            json!(0.0999),
            json!(0.1),
            json!(1),
            json!(1.0),
            json!(1.0001),
            json!(2.0),
            json!(2.0001),
            json!(10.0),
            json!(10.0001),
            json!(16),
            json!(16.0),
            json!(16.0001),
            json!(17),
            json!(1e300),
            json!("1"),
            Value::Null,
        ];
        for (field, values) in [
            ("/id", &texts[..]),
            ("/name", &texts),
            ("/author", &texts),
            ("/description", &texts),
            ("/version", &texts),
            ("/voting_rule", &texts),
            ("/members/0/id", &texts),
            ("/members/0/role_name", &texts),
            ("/members/0/instructions", &texts),
            ("/pass_threshold", &numbers),
            ("/min_concurrency_m", &numbers),
            ("/default_slice_size_b", &numbers),
            ("/members/0/weight", &numbers),
            ("/members/0/slice_size_b_hint", &numbers),
            ("/members/0/temperature_bias", &numbers),
        ] {
            with(format!("without {field}"), field, None);
            for v in values {
                with(
                    format!(
                        "{field} = {}",
                        v.to_string().chars().take(24).collect::<String>()
                    ),
                    field,
                    Some(v.clone()),
                );
            }
        }
        for rule in [
            "supermajority",
            "unanimous",
            "weighted_consensus",
            "arbiter_veto",
            "parallel_sweep",
        ] {
            with(format!("rule {rule}"), "/voting_rule", Some(rule.into()));
        }
        with(
            "same seat twice".into(),
            "/members/1/id",
            Some("BUILDER".into()),
        );
        with("a veto".into(), "/members/1/has_veto", Some(true.into()));
        with(
            "an odd veto".into(),
            "/members/1/has_veto",
            Some("yes".into()),
        );
        with("a new field".into(), "/something_new", Some(1.into()));
        let seat = quorum_json()["members"][0].clone();
        for n in [0usize, 1, 16, 17] {
            let seats: Value = (0..n)
                .map(|i| {
                    let mut s = seat.clone();
                    s["id"] = format!("seat-{i}").into();
                    s
                })
                .collect();
            with(format!("{n} seats"), "/members", Some(seats));
        }

        let dir = d.0.join("quorum");
        std::fs::create_dir_all(&dir).unwrap();
        let (mut good, mut bad) = (0, 0);
        for (what, q) in &cases {
            std::fs::write(dir.join("q.nxquorum.json"), q.to_string()).unwrap();
            let shared = nexus_share::kinds::check_content(Kind::Quorum, &dir).is_ok();
            let saved = serde_json::from_value::<CustomQuorumDefinition>(q.clone())
                .is_ok_and(|q| crate::fourth_mode::validate_custom_quorum(&q).is_ok());
            assert_eq!(
                shared, saved,
                "{what}: package check {shared}, list {saved}"
            );
            if shared {
                good += 1;
            } else {
                bad += 1;
            }
        }
        // Both answers were really tried.
        assert!(good > 60 && bad > 60, "{good} good, {bad} bad");
        // SECURITY: the one wanted difference. A file that calls itself built-in is refused before it is installed.
        let mut q = quorum_json();
        q["is_builtin"] = true.into();
        std::fs::write(dir.join("q.nxquorum.json"), q.to_string()).unwrap();
        assert!(nexus_share::kinds::check_content(Kind::Quorum, &dir).is_err());
    }

    const SKILL: &str =
        "---\nname: tidy-names\ndescription: Tidies file names.\n---\n# Tidy names\n";

    #[test]
    fn a_skill_is_copied_replaced_by_its_next_version_and_kept_when_it_was_changed() {
        let d = Scratch::new("use-skill");
        let share = share_root(&d.0);
        let one = install(
            &d,
            "key-a",
            Kind::Skill,
            "tidy-pack",
            "1.0.0",
            &[
                ("LICENSE", b"MIT License"),
                ("notes.md", b"about the package"),
                ("tidy/SKILL.md", SKILL.as_bytes()),
                ("tidy/scripts/tidy.sh", b"echo tidy\n"),
            ],
        );
        keep_manifest(&d.0, &one.bytes).unwrap();
        let r = use_skill(&d.0, &one.v, &ROOM).unwrap();
        assert_eq!(r["name"], "tidy-names", "the name that the skill states");
        assert!(r.get("kept").is_none());
        let dir = skill_dir(&share, "tidy-names");
        assert_eq!(r["folder"], dir.to_string_lossy().as_ref());
        let names = |p: &Path| -> Vec<String> {
            nexus_share::kinds::list_files(p)
                .unwrap()
                .into_iter()
                .map(|f| f.0)
                .collect()
        };
        assert_eq!(names(&dir), ["LICENSE", "SKILL.md", "scripts/tidy.sh"]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("scripts/tidy.sh"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o177, 0, "private and not executable");
        }
        // Using it again changes nothing.
        use_skill(&d.0, &one.v, &ROOM).unwrap();
        assert_eq!(Uses::load(&share).unwrap().0.len(), 1);

        // SECURITY: the same skill name from another key is refused, and what is there stays (CWE-345).
        let other = install(
            &d,
            "key-b",
            Kind::Skill,
            "tidy-pack",
            "9.0.0",
            &[("SKILL.md", SKILL.as_bytes())],
        );
        assert_eq!(use_skill(&d.0, &other.v, &ROOM).unwrap_err(), "name_taken");
        assert_eq!(names(&dir), ["LICENSE", "SKILL.md", "scripts/tidy.sh"]);

        // The next version by the same key takes its place. The person had added a file: that copy is kept.
        std::fs::write(dir.join("mine.md"), "my own notes").unwrap();
        let two = install(
            &d,
            "key-a",
            Kind::Skill,
            "tidy-pack",
            "1.1.0",
            &[("SKILL.md", SKILL.as_bytes())],
        );
        keep_manifest(&d.0, &two.bytes).unwrap();
        let r = use_skill(&d.0, &two.v, &ROOM).unwrap();
        assert_eq!(names(&dir), ["SKILL.md"]);
        let kept = PathBuf::from(r["kept"][0].as_str().unwrap());
        assert!(kept.starts_with(share.join("skills-kept")));
        assert_eq!(
            std::fs::read_to_string(kept.join("mine.md")).unwrap(),
            "my own notes"
        );
        let uses = Uses::load(&share).unwrap();
        assert_eq!(uses.0.len(), 1);
        assert_eq!(uses.0[0].cid, two.v.manifest_cid.to_string());

        // Stopping deletes a copy that is still the signed one, and nothing else is left behind.
        assert_eq!(retire_skill(&d.0, &uses.0[0]).unwrap(), None);
        assert!(!dir.exists());
        assert_eq!(
            retire_skill(&d.0, &uses.0[0]).unwrap(),
            None,
            "already gone"
        );
        let left: Vec<String> = std::fs::read_dir(&share)
            .unwrap()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.starts_with(".use-"))
            .collect();
        assert!(left.is_empty(), "{left:?}");
    }

    #[test]
    fn a_skill_never_replaces_a_folder_that_the_person_made() {
        let d = Scratch::new("use-skill-own");
        let share = share_root(&d.0);
        let item = install(
            &d,
            "key-a",
            Kind::Skill,
            "tidy-pack",
            "1.0.0",
            &[("SKILL.md", SKILL.as_bytes())],
        );
        let dir = skill_dir(&share, "tidy-names");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("SKILL.md"), "mine").unwrap();
        assert_eq!(use_skill(&d.0, &item.v, &ROOM).unwrap_err(), "name_taken");
        assert_eq!(
            std::fs::read_to_string(dir.join("SKILL.md")).unwrap(),
            "mine"
        );
        assert!(Uses::load(&share).unwrap().0.is_empty());
        // SECURITY: a file that was changed after the install is not copied (CWE-494).
        std::fs::remove_dir_all(&dir).unwrap();
        let file = installed_dir(&share, &item.v.manifest_cid.to_string()).join("SKILL.md");
        std::fs::write(&file, SKILL.replace("Tidies", "Erases")).unwrap();
        assert_eq!(
            use_skill(&d.0, &item.v, &ROOM).unwrap_err(),
            "files_changed"
        );
        assert!(!dir.exists());
        // Names that Windows keeps for devices cannot be folders there.
        assert!(device_name("con") && device_name("lpt1") && device_name("com9"));
        assert!(!device_name("com10") && !device_name("console") && !device_name("comb"));
    }

    fn entry(path: &str, data: &[u8]) -> FileEntry {
        FileEntry {
            path: path.into(),
            bytes: data.len() as u64,
            sha256: hex::encode(Sha256::digest(data)),
            cid: String::new(),
        }
    }

    #[test]
    fn containers_get_names_that_a_request_can_use() {
        let plan = |paths: &[&str]| -> Result<Vec<String>, String> {
            let files: Vec<FileEntry> = paths.iter().map(|p| entry(p, b"")).collect();
            container_plan("hub--pack", &files).map(|v| v.into_iter().map(|p| p.0).collect())
        };
        assert_eq!(plan(&["README.md", "m.NXM"]).unwrap(), ["hub--pack.nxm"]);
        assert_eq!(
            plan(&["a/m.nexus", "b/m.nexus"]).unwrap(),
            ["hub--pack--a__m.nexus", "hub--pack--b__m.nexus"]
        );
        // Beside a model of another form, which is called `hub--pack`, the container needs a name of its own.
        assert_eq!(
            plan(&["m.gguf", "m.nexus"]).unwrap(),
            ["hub--pack--m.nexus"]
        );
        assert!(plan(&["m.gguf", "README.md"]).unwrap().is_empty());
        let long = format!("{}/{}.nexus", "d".repeat(60), "f".repeat(70));
        assert_eq!(plan(&[&long, "m.nxm"]).unwrap_err(), "model_unreadable");
    }

    #[test]
    fn model_files_are_put_in_place_and_taken_out_without_touching_others() {
        let d = Scratch::new("use-model");
        let (from, models) = (d.0.join("installed"), d.0.join("models"));
        std::fs::create_dir_all(&from).unwrap();
        std::fs::create_dir_all(&models).unwrap();
        let files = [entry("a.nexus", b"model a"), entry("b.nexus", b"model b")];
        for (f, data) in files.iter().zip([b"model a", b"model b"]) {
            std::fs::write(from.join(&f.path), data).unwrap();
        }
        let plan = container_plan("hub--two", &files).unwrap();
        let here = |n: &str| models.join(n);

        // SECURITY: a file of the person is in the way of the second one: nothing is put there at all (CWE-59).
        std::fs::write(here("hub--two--b.nexus"), "my own").unwrap();
        assert_eq!(
            place_containers(&models, &from, &plan, &ROOM).unwrap_err(),
            "name_taken"
        );
        assert!(!here("hub--two--a.nexus").exists());
        assert_eq!(std::fs::read(here("hub--two--b.nexus")).unwrap(), b"my own");
        std::fs::remove_file(here("hub--two--b.nexus")).unwrap();

        // SECURITY: a file that no longer has the signed size is not served (CWE-367).
        std::fs::write(from.join("b.nexus"), "model b and more").unwrap();
        assert_eq!(
            place_containers(&models, &from, &plan, &ROOM).unwrap_err(),
            "files_changed"
        );
        assert_eq!(std::fs::read_dir(&models).unwrap().count(), 0);
        std::fs::write(from.join("b.nexus"), "model b").unwrap();

        let placed = place_containers(&models, &from, &plan, &ROOM).unwrap();
        assert_eq!(
            std::fs::read(here("hub--two--a.nexus")).unwrap(),
            b"model a"
        );
        let rec = UseRecord {
            cid: String::new(),
            kind: Kind::Model,
            publisher: String::new(),
            package: "two".into(),
            name: "hub--two".into(),
            sha256: None,
            files: placed,
        };
        // The person put another file in the place of the second one: it stays, and the answer names it.
        std::fs::remove_file(here("hub--two--b.nexus")).unwrap();
        std::fs::write(here("hub--two--b.nexus"), "a better model").unwrap();
        assert_eq!(take_out(&models, &rec).unwrap(), ["hub--two--b.nexus"]);
        assert!(!here("hub--two--a.nexus").exists());
        assert!(from.join("a.nexus").exists(), "the installed copy stays");
        // Files that are gone already are no problem.
        std::fs::remove_file(here("hub--two--b.nexus")).unwrap();
        assert!(take_out(&models, &rec).unwrap().is_empty());
    }

    #[test]
    fn the_adapter_file_of_a_package_is_found_with_its_settings() {
        let of = |paths: &[&str]| -> Result<(String, Option<String>), String> {
            let files: Vec<FileEntry> = paths.iter().map(|p| entry(p, b"")).collect();
            adapter_files(&files).map(|(w, c)| (w.path.clone(), c.map(|c| c.path.clone())))
        };
        assert_eq!(
            of(&[
                "README.md",
                "adapter_config.json",
                "adapter_model.safetensors"
            ])
            .unwrap(),
            (
                "adapter_model.safetensors".into(),
                Some("adapter_config.json".into())
            )
        );
        // The settings beside the weights count, not others.
        assert_eq!(
            of(&[
                "adapter_config.json",
                "x/adapter_config.json",
                "x/adapter_model.safetensors"
            ])
            .unwrap()
            .1
            .as_deref(),
            Some("x/adapter_config.json")
        );
        assert_eq!(of(&["my.NXU"]).unwrap(), ("my.NXU".into(), None));
        assert!(of(&["README.md"]).is_err());
        assert!(of(&["a.gguf", "b.gguf"]).is_err(), "which one is meant?");
    }

    #[test]
    fn a_job_that_ends_without_an_answer_is_shown_as_failed() {
        // Only this test takes the turn in this binary, so it cannot race with another test.
        let turn = Turn::take().expect("free at the start");
        set_last(json!({"state": "running", "cid": "x", "error": null}));
        // A refused request changes nothing for the job that runs: it keeps its turn and its state (the gate with real
        // models found on 2026-12-22 that the second request ended it).
        for _ in 0..3 {
            assert!(Turn::take().is_none(), "one job at a time");
            let last = LAST.lock().unwrap_or_else(|p| p.into_inner()).clone();
            assert_eq!(last.unwrap()["state"], "running");
        }
        let r = std::thread::spawn(move || {
            let _turn = turn;
            panic!("the job stopped half way");
        })
        .join();
        assert!(r.is_err());
        let last = LAST
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
            .unwrap();
        assert_eq!(
            (&last["state"], &last["error"]),
            (&json!("failed"), &json!("use_failed"))
        );
        let turn = Turn::take().expect("freed after the panic");
        set_last(json!({"state": "done", "error": null}));
        drop(turn);
        let last = LAST
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
            .unwrap();
        assert_eq!(last["state"], "done", "a finished job stays as it ended");
    }

    #[cfg(unix)]
    #[test]
    fn only_old_working_folders_are_swept() {
        let d = Scratch::new("use-sweep");
        let day = std::time::Duration::from_secs(25 * 3600);
        let old = std::fs::FileTimes::new().set_modified(std::time::SystemTime::now() - day);
        for (name, aged) in [(".use-old", true), (".use-new", false), ("installed", true)] {
            std::fs::create_dir_all(d.0.join(name)).unwrap();
            if aged {
                std::fs::File::open(d.0.join(name))
                    .unwrap()
                    .set_times(old)
                    .unwrap();
            }
        }
        // SECURITY: a link with such a name is not followed (CWE-59).
        std::os::unix::fs::symlink(d.0.join("installed"), d.0.join(".use-link")).unwrap();
        sweep_leftovers(&d.0);
        let mut left: Vec<String> = std::fs::read_dir(&d.0)
            .unwrap()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        left.sort();
        assert_eq!(left, [".use-link", ".use-new", "installed"]);
    }
}
