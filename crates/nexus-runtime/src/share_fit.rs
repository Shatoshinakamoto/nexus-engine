//! File: crates/nexus-runtime/src/share_fit.rs
//!
//! Security summary: CWE-20, CWE-22, CWE-59, CWE-345, CWE-367, CWE-400, CWE-770, CWE-732, CWE-200, NIST AC-3, SI-7,
//! SI-10 (details below).
//!
//! Purpose: answers the first question a person has about a shared adapter, in the desktop (community sharing hub
//! plan row CSH-44): "which of MY models is this for?". A listed LoRA adapter is graded against every model in the
//! runtime's models folder with the rules of `nexus_share::fit` (Exact, Same weights, Compatible variant, Reported
//! working, Same family untested, Unknown, Incompatible), each with its plain reason. The same list of models feeds
//! the search filter "only what fits my models" (`share_routes::handle_search`, `fits=mine`).
//!
//! A model that was split into several files is one model here (plan row CSH-59): it is listed once, under its first
//! file. Picture encoders and adapter files are listed as what they are.
//!
//! The list also holds every model that the runtime loads from elsewhere (plan row CSH-60): Ollama, LM Studio, the
//! NEXUS library, safetensors folders and community models in use. A row can only be used with one click when a chat
//! request reaches exactly this file.
//!
//! Routes (management token; the POST refuses cross-origin calls):
//! - `GET  /v1/nexus/swarm/share/fit?cid=<manifest CID>`: the grades of a listed adapter for the installed models.
//!   Reads model headers only; no weight file is hashed.
//! - `POST /v1/nexus/swarm/share/fit` `{"cid": "...", "model": "<file of a row>"}`: reads that one model file once to
//!   learn its SHA-256 (needed to tell "Exact" from "Compatible variant"), remembers it and answers its grade.
//!
//! - `GET  /v1/nexus/swarm/share/related` (plan row CSH-49): with `cid`, the listed items that go with a listed model or
//!   adapter (`nexus_share::related`); with `model`, the listed adapters graded for that one installed model; without
//!   either, the installed models to choose from. `mature=true` includes adult listings. No network, no hashing.
//!
//! File: `<swarm folder>/share/model-hashes.json` (owner-only): file name, size, change time and SHA-256 of the
//! models that were hashed, so a 40 GB model is read once and not after every restart.
//! Optional file: `<swarm folder>/share/lineage.json`, the lineage graph `nexus-share fit --lineage` reads.
//!
//! Inputs/outputs and trust boundaries: query and body values (untrusted, from the owner's app); the signed manifest
//! of the listed or installed adapter (verified again here); the model files of the person (local, read-only);
//! the two files above (local, checked on every read).
//!
//! Security controls:
//! - Access (NIST AC-3, CWE-200): management routes, because the answer names the models installed here.
//! - Input validation (CWE-20, NIST SI-10): the CID goes through its own parser; a model is named by a name that
//!   must be one of those the runtime itself listed (allow-list by enumeration), so no path can be built from the
//!   request (CWE-22). In the models folder links and special files are never read (CWE-59, lstat in
//!   `bench_pick::installed` and here); models from elsewhere come from `direct_load`, which keeps to its own folders.
//! - Integrity (CWE-345, NIST SI-7): the adapter facts come from the signed manifest, verified again before use; a
//!   remembered hash counts only while the file's size and change time are the same; a file that changed size while
//!   it was hashed is refused (CWE-367). A grade is advice: the adapter library's own verifier still decides when an
//!   adapter is applied.
//! - Resource limits (CWE-400, CWE-770): at most `MAX_FIT_MODELS` models per answer, one hashing job at a time,
//!   streamed hashing off the async threads, bounded remembered entries and file sizes.
//! - Files (CWE-732): `model-hashes.json` is written owner-only through a temporary file and a rename.
//!
//! Dependencies: nexus-share (fit rules, lineage, manifest), nexus-ollama (headers of compiled containers), sha2,
//! axum, serde_json, tokio. No new third-party package.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use nexus_share::fit::{grade, profile_model, Fit, Grade, ModelProfile, ModelRole, SplitName};
use nexus_share::lineage::{Lineage, Source};
use nexus_share::lora::{family_of, LoraCompat};
use nexus_share::manifest::Verified;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::direct_load::{DirectModel, DirectSource};
use crate::served_model::ServedModel;
use crate::server::RuntimeAppState;
use crate::share_installed::changed_ms;
use crate::share_routes::{share_dir, share_root};

/// Most models graded in one answer: those in the models folder first, smallest first.
pub const MAX_FIT_MODELS: usize = 200;
/// Most remembered model hashes.
const MAX_REMEMBERED: usize = 512;
/// Largest `model-hashes.json` read.
const MAX_HASH_FILE: usize = 256 * 1024;
/// Largest `lineage.json` read.
const MAX_LINEAGE_FILE: usize = 4 << 20;

/// One hashing job at a time (CWE-400): a second request is told `busy` instead of reading a second big file.
static HASHING: AtomicBool = AtomicBool::new(false);

/// Holds the one-job hashing lock; dropping it frees the lock.
///
/// # Security
/// The guard travels INTO the blocking job, so the lock is freed when the job really ends: also when the app
/// disconnects before the answer (the request future is dropped while the file is still being read) and when the job
/// panics. A lock freed by the request handler instead would stay taken for good after such a disconnect, and every
/// later request would be told `busy` until the runtime restarts (CWE-667, CWE-400).
struct HashingJob;

impl HashingJob {
    /// Takes the lock, or `None` when a hashing job is already running.
    fn begin() -> Option<Self> {
        if HASHING.swap(true, Ordering::SeqCst) {
            None
        } else {
            Some(Self)
        }
    }
}

impl Drop for HashingJob {
    fn drop(&mut self) {
        HASHING.store(false, Ordering::SeqCst);
    }
}

fn err(code: StatusCode, e: &str) -> Response {
    (code, Json(json!({"ok": false, "error": e}))).into_response()
}

/// What is remembered about one hashed model file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Remembered {
    pub bytes: u64,
    /// Change time in milliseconds since 1970.
    pub changed_ms: u64,
    /// SHA-256 of the file, lowercase hex.
    pub sha256: String,
}

/// Under which name, if any, a chat request reaches a model file. An adapter is used on a served model, so only such a
/// file can be used with one click.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Served {
    /// The name for the `model` field of a request.
    As(String),
    /// Another model has the same name and answers in its place.
    Hidden,
    /// NEXUS runs no adapter on it: the file cannot be loaded as it is, direct loading is switched off, or it is an
    /// NXDB model folder.
    No,
}

/// One installed model as the fit rules see it.
#[derive(Debug, Clone)]
pub struct Mine {
    /// The file stem, or the served name of a model outside the models folder.
    pub name: String,
    /// The id a request names a model by: the file name inside the models folder, or the served name of a model that
    /// lies elsewhere.
    pub file: String,
    /// The name a person knows the model by, for example `qwen2.5:0.5b (Ollama)`.
    pub shown: String,
    pub path: PathBuf,
    /// True when `path` is a folder of files.
    pub folder: bool,
    /// Size of the file, or of all files of a split model.
    pub bytes: u64,
    /// Change time of the file named by `path`.
    pub changed_ms: u64,
    /// Layer sizes, family and, when it was hashed before, the SHA-256.
    pub profile: ModelProfile,
    pub served: Served,
}

impl Mine {
    /// True when the SHA-256 of one file names this model.
    fn one_file(&self) -> bool {
        !self.folder && self.profile.is_one_file()
    }
}

fn hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn hash_file_path(share: &Path) -> PathBuf {
    share.join("model-hashes.json")
}

/// The remembered hashes, by file name. An unreadable or malformed file counts as empty: the worst case is that a
/// model is hashed again.
///
/// # Security
/// A regular file of bounded size (CWE-59, CWE-400); every entry is checked again (CWE-20), so an edited file
/// cannot inject a value that is not a SHA-256.
pub fn load_remembered(share: &Path) -> BTreeMap<String, Remembered> {
    let Ok(Some(b)) = crate::share_hub::read_small(&hash_file_path(share), MAX_HASH_FILE) else {
        return BTreeMap::new();
    };
    let Ok(m) = serde_json::from_slice::<BTreeMap<String, Remembered>>(&b) else {
        return BTreeMap::new();
    };
    m.into_iter()
        .filter(|(k, v)| plain_file_name(k) && hex64(&v.sha256))
        .take(MAX_REMEMBERED)
        .collect()
}

fn save_remembered(share: &Path, m: &BTreeMap<String, Remembered>) -> Result<(), String> {
    let b = serde_json::to_vec(m).map_err(|_| "write_failed")?;
    // SECURITY: owner-only from the first byte, old or new file but never half of one (CWE-732, CWE-377).
    crate::share_hub::write_private(&hash_file_path(share), &b)
}

/// True for a file name that could be a model directly in the models folder.
///
/// # Security
/// No separators, no `..`, no control characters, bounded (CWE-20, CWE-22). The name is then still matched against
/// the runtime's own list of files.
pub fn plain_file_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 255
        && n != "."
        && n != ".."
        && !n
            .chars()
            .any(|c| c == '/' || c == '\\' || c == ':' || c.is_control())
}

/// Size and change time of the listed file, then of every file of a split model in order up to the first one that is
/// missing, or of every file in a model folder: a file that arrives, goes or changes gives another stamp.
type Stamp = Vec<(u64, u64)>;

/// The stamp of the model at `path`, whose own facts are `own`.
///
/// # Security
/// Stops at the first missing file, so the work is bounded by the files that exist (CWE-400); lstat, so a link is a
/// missing file (CWE-59).
fn stamp(path: &Path, own: (u64, u64)) -> Stamp {
    let mut out = vec![own];
    if let Some(n) = SplitName::parse(path) {
        out.extend((1..=n.of).map_while(|i| {
            let m = std::fs::symlink_metadata(n.file(i)).ok()?;
            m.is_file().then(|| (m.len(), changed_ms(&m)))
        }));
    }
    out
}

/// The stamp of a model folder: its own change time, then size and change time of the files in it, by name.
///
/// # Security
/// At most 10,000 entries are looked at (CWE-400) and nothing is opened.
fn folder_stamp(path: &Path, own: (u64, u64)) -> Stamp {
    let mut files: Vec<(std::ffi::OsString, (u64, u64))> = std::fs::read_dir(path)
        .into_iter()
        .flatten()
        .flatten()
        .take(10_000)
        .filter_map(|e| {
            let m = e.metadata().ok()?;
            Some((e.file_name(), (m.len(), changed_ms(&m))))
        })
        .collect();
    files.sort();
    let mut out = vec![own];
    out.extend(files.into_iter().map(|f| f.1));
    out
}

/// Header facts of model files read before, valid while their stamp stays the same (in memory only).
type ProfileCache = HashMap<PathBuf, (Stamp, ModelProfile)>;

fn profiles() -> &'static Mutex<ProfileCache> {
    static P: OnceLock<Mutex<ProfileCache>> = OnceLock::new();
    P.get_or_init(|| Mutex::new(HashMap::new()))
}

/// True for a compiled container (`.nexus`, `.nxm` or `.dbrt`), by its file name.
fn is_container(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| ["nexus", "nxm", "dbrt"].contains(&e.to_ascii_lowercase().as_str()))
}

/// Layer sizes and family of a compiled container, from its manifest.
///
/// All experts of a block have one common name in the fit rules, as in a safetensors model; the first one gives the
/// size.
///
/// # Security
/// The container reader checks its own header and digests (CWE-345); no weight is read. A file that cannot be opened
/// gives `None`, so it is graded "Unknown" (fail safe).
fn container_profile(path: &Path) -> Option<ModelProfile> {
    let (file, _) = crate::engine::open_container(path, false).ok()?;
    let m = file.manifest();
    let mut layers = BTreeMap::new();
    for t in &m.tensors {
        if let (Some(stem), &[rows, cols]) = (t.name.strip_suffix(".weight"), t.shape.as_slice()) {
            layers
                .entry(nexus_share::tensors::normalize_target(stem))
                .or_insert((cols as u64, rows as u64));
        }
    }
    let family = &m.architecture.family;
    Some(ModelProfile {
        format: path.extension()?.to_str()?.to_ascii_lowercase(),
        architecture: Some(family.clone()),
        family: Some(family_of(family)),
        layers,
        ..Default::default()
    })
}

/// Reads the header facts of the model at `path`; format `unknown` when they cannot be read.
fn read_profile(path: &Path) -> ModelProfile {
    if is_container(path) {
        container_profile(path)
    } else {
        profile_model(path, false).ok()
    }
    .unwrap_or_else(|| ModelProfile {
        format: "unknown".into(),
        ..Default::default()
    })
}

/// How a chat request reaches the model file at `path`, which has the name `name` in the runtime's lists.
fn served_as(models_dir: &Path, direct: &[DirectModel], name: &str, path: &Path) -> Served {
    let real = |p: &Path| std::fs::canonicalize(p).ok();
    match ServedModel::find_in(models_dir, direct, name) {
        None => Served::No,
        Some(ServedModel::Direct(m)) if m.source == DirectSource::Nxdb => Served::No,
        // SECURITY: the adapter must end up on the file that was graded, not on another one with its name (CWE-345).
        Some(m) if real(m.path()).is_some_and(|p| real(path) == Some(p)) => {
            Served::As(name.to_string())
        }
        Some(_) => Served::Hidden,
    }
}

/// The models installed here, with their header facts and remembered hashes: the files in the models folder, smallest
/// first, then the models that the runtime loads from elsewhere, by name.
///
/// Returns the list (at most `MAX_FIT_MODELS`) and whether more models exist than were looked at.
///
/// A model whose layers cannot be read (a damaged header, a container without a text model) is still listed, with
/// format `unknown`: the rules then fall back to its hash and family. The later files of a split model are not listed
/// when its first file is there: they are read with it.
///
/// # Security
/// Only files that the runtime's own listers accepted are opened; in the models folder they are checked again with
/// lstat (CWE-59); only headers are read (bounded by the readers in nexus-share and nexus-ollama, CWE-400); the count
/// is capped (CWE-770).
pub fn my_models(models_dir: &Path, share: &Path) -> (Vec<Mine>, bool) {
    let mut all = crate::bench_pick::installed(models_dir);
    let listed: HashSet<PathBuf> = all.iter().map(|m| m.path.clone()).collect();
    all.retain(|m| {
        !SplitName::parse(&m.path).is_some_and(|n| n.number > 1 && listed.contains(&n.file(1)))
    });
    let direct = crate::direct_load::list_direct_models(models_dir);
    let known = load_remembered(share);
    let mut cache = profiles().lock().unwrap_or_else(|p| p.into_inner());
    if cache.len() > 4 * MAX_FIT_MODELS {
        cache.clear(); // bounded memory (CWE-770); the next call reads the headers again
    }
    let mut out: Vec<Mine> = Vec::new();
    let mut add = |name: String, file: String, shown: String, path: PathBuf, served: Served| {
        // SECURITY: the entry's own facts, so a link in the models folder is not read (CWE-59). A model from elsewhere
        // may be a link inside its own folder (the Hugging Face cache); `direct_load` has checked where it leads.
        let read = if listed.contains(&path) {
            path.clone()
        } else {
            std::fs::canonicalize(&path).ok()?
        };
        let meta = std::fs::symlink_metadata(&read).ok()?;
        let folder = meta.is_dir();
        if !(folder || meta.is_file()) || !plain_file_name(&file) {
            return None;
        }
        let own = (meta.len(), changed_ms(&meta));
        let now = if folder {
            folder_stamp(&read, own)
        } else {
            stamp(&read, own)
        };
        let mut profile = match cache.get(&read) {
            Some((then, p)) if *then == now => p.clone(),
            _ => {
                let p = read_profile(&read);
                cache.insert(read.clone(), (now.clone(), p.clone()));
                p
            }
        };
        let bytes = if folder || profile.split_files.is_some() {
            now[1..].iter().map(|f| f.0).sum()
        } else {
            own.0
        };
        // SECURITY: a remembered hash counts only for the same size and change time, and only where one file is the
        // whole model (CWE-345).
        profile.sha256 = known
            .get(&file)
            .filter(|k| {
                !folder && profile.is_one_file() && k.bytes == bytes && k.changed_ms == own.1
            })
            .map(|k| k.sha256.clone());
        out.push(Mine {
            name,
            file,
            shown,
            path: read,
            folder,
            bytes,
            changed_ms: own.1,
            profile,
            served,
        });
        Some(())
    };
    let elsewhere: Vec<&DirectModel> = direct
        .iter()
        .filter(|d| !listed.contains(&d.path))
        .collect();
    let more = all.len() + elsewhere.len() > MAX_FIT_MODELS;
    let here = all.len().min(MAX_FIT_MODELS);
    for m in all.into_iter().take(MAX_FIT_MODELS) {
        let Some(file) = m.path.file_name().and_then(|f| f.to_str()) else {
            continue;
        };
        // A split model is served under the name without its numbers.
        let name = direct
            .iter()
            .find(|d| d.path == m.path)
            .map_or(m.name.as_str(), |d| d.name.as_str());
        let served = served_as(models_dir, &direct, name, &m.path);
        let file = file.to_string();
        add(m.name.clone(), file.clone(), file, m.path.clone(), served);
    }
    for d in elsewhere.into_iter().take(MAX_FIT_MODELS - here) {
        let served = served_as(models_dir, &direct, &d.name, &d.path);
        let shown = ServedModel::Direct(d.clone()).shown(&d.name);
        add(
            d.name.clone(),
            d.name.clone(),
            shown,
            d.path.clone(),
            served,
        );
    }
    (out, more)
}

/// The families and file hashes of the person's models, for the search filter "fits my models".
///
/// Only whole models count: no adapter is made for a picture encoder, an adapter file or a part of a split model.
/// Bounded to what the index accepts (64 families, 256 hashes).
pub fn my_filter(mine: &[Mine]) -> (Vec<String>, Vec<String>) {
    let whole = || mine.iter().filter(|m| m.profile.role == ModelRole::Whole);
    let mut fams: Vec<String> = whole()
        .filter_map(|m| m.profile.family.clone())
        .filter(|f| !f.is_empty() && f.len() <= 64 && !f.chars().any(char::is_control))
        .collect();
    fams.sort();
    fams.dedup();
    fams.truncate(64);
    let mut shas: Vec<String> = whole().filter_map(|m| m.profile.sha256.clone()).collect();
    shas.sort();
    shas.dedup();
    shas.truncate(256);
    (fams, shas)
}

/// The lineage graph in `<share>/lineage.json`, or an empty graph (also when the file is unreadable).
///
/// # Security
/// A regular bounded file (CWE-59, CWE-400); `Lineage::from_json` checks every node and edge (CWE-20).
pub fn lineage(share: &Path) -> Lineage {
    match crate::share_hub::read_small(&share.join("lineage.json"), MAX_LINEAGE_FILE) {
        Ok(Some(b)) => String::from_utf8(b)
            .ok()
            .and_then(|t| Lineage::from_json(&t).ok())
            .unwrap_or_default(),
        _ => Lineage::default(),
    }
}

fn grade_rank(g: Grade) -> u8 {
    match g {
        Grade::Exact => 0,
        Grade::SameWeights => 1,
        Grade::CompatibleVariant => 2,
        Grade::ReportedWorking => 3,
        Grade::SameFamilyUntested => 4,
        Grade::Unknown => 5,
        Grade::Incompatible => 6,
    }
}

/// The counted votes for one adapter, by the SHA-256 of the model file they name (`share_vote::reports`).
pub type ReportMap = std::collections::HashMap<String, nexus_share::fit::Reports>;

/// Grades `adapter` against one model and says whether hashing the model could still improve the grade.
///
/// * `reports` - what other people voted. They count only for a model whose own file was hashed, and "Reported
///   working" never gives one-click use (nexus-share `fit`), so votes cannot make NEXUS load anything.
pub fn grade_one(
    adapter: &LoraCompat,
    m: &Mine,
    graph: &Lineage,
    reports: &ReportMap,
) -> (Fit, bool) {
    let said = m.profile.sha256.as_ref().and_then(|h| reports.get(h));
    // Publisher-claimed lineage edges never count for "same weights" (same rule as `nexus-share fit`).
    let f = grade(adapter, &m.profile, graph, said.copied(), |s| {
        !matches!(s, Source::Publisher(_))
    });
    // Hashing helps only when the adapter names its base file, this model is one file that was not hashed yet, and the
    // shapes or family did not already rule it out.
    let hash_helps = adapter.base.sha256.is_some()
        && m.one_file()
        && m.profile.sha256.is_none()
        && !matches!(f.grade, Grade::Incompatible | Grade::Exact);
    (f, hash_helps)
}

/// One row of the answer. A fit alone is not enough for one click: the runtime must also answer with this very file.
fn row(m: &Mine, f: &Fit, hash_helps: bool) -> Value {
    let but = match &m.served {
        // The grade says all there is to say about a model that cannot take the adapter anyway.
        _ if f.grade == Grade::Incompatible => None,
        Served::As(_) => None,
        Served::Hidden => Some("another model with the same name answers in its place"),
        Served::No => Some("NEXUS cannot use an adapter on it as it is"),
    };
    json!({
        "name": m.name,
        "file": m.file,
        "shown": m.shown,
        "bytes": m.bytes,
        "format": m.profile.format,
        "family": m.profile.family,
        "grade": f.grade,
        "label": f.label,
        "reason": but.map_or_else(|| f.reason.clone(), |b| format!("{}; {b}", f.reason)),
        "one_click": f.one_click && matches!(m.served, Served::As(_)),
        "hashed": m.profile.sha256.is_some(),
        "hash_helps": hash_helps,
    })
}

/// The grades of `adapter` for `mine`, best grade first (ties by name).
pub fn grade_all(
    adapter: &LoraCompat,
    mine: &[Mine],
    graph: &Lineage,
    reports: &ReportMap,
) -> Vec<Value> {
    let mut rows: Vec<(u8, String, Value)> = mine
        .iter()
        .map(|m| {
            let (f, h) = grade_one(adapter, m, graph, reports);
            (grade_rank(f.grade), m.name.clone(), row(m, &f, h))
        })
        .collect();
    rows.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    rows.into_iter().map(|r| r.2).collect()
}

/// The checked LoRA facts of a verified manifest.
///
/// # Errors
/// `not_an_adapter`, `bad_compat`.
///
/// # Security
/// The signed block passes its own range checks again before it is used (CWE-20).
pub fn adapter_facts(v: &Verified) -> Result<LoraCompat, String> {
    if v.manifest.kind != nexus_share::kinds::Kind::Lora {
        return Err("not_an_adapter".into());
    }
    let c: LoraCompat = serde_json::from_value(v.manifest.compat.clone().unwrap_or_default())
        .map_err(|_| "bad_compat")?;
    c.check()?;
    Ok(c)
}

/// The checked LoRA facts of a listed or installed manifest.
///
/// # Errors
/// `bad_cid`, `not_listed`, `not_an_adapter`, `bad_compat`, index and signature errors.
///
/// # Security
/// The manifest is verified again before its compat block is used (CWE-345), and the block passes its own range
/// checks (CWE-20).
pub fn listed_adapter(swarm_dir: &Path, cid: &str) -> Result<LoraCompat, String> {
    let s = crate::share_installed::signed_manifest(swarm_dir, cid)?.ok_or("not_listed")?;
    adapter_facts(&s.v)
}

/// The served name and the shown name of the model that a person chose for `adapter` from the rows of the fit answer.
///
/// * `id` - the `file` of a row.
///
/// # Errors
/// `no_such_model`; `does_not_fit:<grade>` when the layer sizes do not prove the fit; `model_unreadable` when no
/// request reaches this file.
///
/// # Security
/// Graded again here, from the files as they are now: a row that an app showed earlier, or made up, proves nothing
/// (CWE-345).
pub(crate) fn usable_model(
    adapter: &LoraCompat,
    models_dir: &Path,
    share: &Path,
    id: &str,
) -> Result<(String, String), String> {
    let m = my_models(models_dir, share)
        .0
        .into_iter()
        .find(|m| m.file == id)
        .ok_or("no_such_model")?;
    // Votes are left out: they never decide what one click may use.
    let (f, _) = grade_one(adapter, &m, &lineage(share), &ReportMap::new());
    if !f.one_click {
        let grade = serde_json::to_value(f.grade).unwrap_or_default();
        return Err(format!(
            "does_not_fit:{}",
            grade.as_str().unwrap_or("unknown")
        ));
    }
    match m.served {
        Served::As(name) => Ok((name, m.shown)),
        _ => Err("model_unreadable".into()),
    }
}

/// Reads `m` once, remembers its SHA-256 in `<share>/model-hashes.json` and returns it.
///
/// # Errors
/// `read_failed`, `changed_while_reading`, `write_failed`.
///
/// # Security
/// Streamed with a fixed buffer (CWE-400). The file is opened without following a link (CWE-59) and the open file must
/// be the listed one (regular file, same size and change time) both before and after reading, so a file that was
/// swapped or changed meanwhile is refused instead of remembered (CWE-367); the remembered list is bounded (CWE-770).
pub fn hash_model(share: &Path, m: &Mine) -> Result<String, String> {
    let mut open = std::fs::OpenOptions::new();
    open.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // SECURITY: never follow a link that replaced the listed file between listing and reading (CWE-59, CWE-367).
        open.custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = open.open(&m.path).map_err(|_| "read_failed")?;
    // SECURITY: the facts of the OPEN file (not of the name) must be those that were listed: a regular file of the
    // same size and change time. This closes the gap between the listing and the read on every platform (CWE-367).
    let opened = f.metadata().map_err(|_| "read_failed")?;
    if !opened.is_file() || opened.len() != m.bytes || changed_ms(&opened) != m.changed_ms {
        return Err("changed_while_reading".into());
    }
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf).map_err(|_| "read_failed")?;
        if n == 0 {
            break;
        }
        total += n as u64;
        h.update(&buf[..n]);
    }
    let after = std::fs::symlink_metadata(&m.path).map_err(|_| "read_failed")?;
    if total != m.bytes || after.len() != m.bytes || changed_ms(&after) != m.changed_ms {
        return Err("changed_while_reading".into());
    }
    let sha = hex::encode(h.finalize());
    let mut known = load_remembered(share);
    if known.len() >= MAX_REMEMBERED && !known.contains_key(&m.file) {
        known.clear(); // bounded (CWE-770); other models are hashed again when asked
    }
    known.insert(
        m.file.clone(),
        Remembered {
            bytes: m.bytes,
            changed_ms: m.changed_ms,
            sha256: sha.clone(),
        },
    );
    save_remembered(share, &known)?;
    Ok(sha)
}

/// Query of `GET /v1/nexus/swarm/share/fit`.
#[derive(Debug, Deserialize)]
pub struct FitParams {
    /// Manifest CID of a listed `lora` package.
    pub cid: String,
}

/// Body of `POST /v1/nexus/swarm/share/fit`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HashRequest {
    /// Manifest CID of a listed `lora` package.
    pub cid: String,
    /// One installed model, as the GET answer names it in `file`.
    pub model: String,
}

fn adapter_summary(c: &LoraCompat) -> Value {
    json!({
        "format": c.format,
        "rank": c.rank,
        "targets": c.targets.len(),
        "base": {
            "name": c.base.name,
            "family": c.base.family,
            "architecture": c.base.architecture,
            "sha256": c.base.sha256,
        },
    })
}

fn code_of(e: &str) -> StatusCode {
    match e {
        "bad_cid" | "not_an_adapter" | "bad_compat" => StatusCode::UNPROCESSABLE_ENTITY,
        "not_listed" | "no_such_model" => StatusCode::NOT_FOUND,
        "changed_while_reading" => StatusCode::CONFLICT,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

/// A fixed public code for an internal error text (CWE-209): only the listed codes leave the runtime.
fn public(e: &str) -> &'static str {
    match e {
        "bad_cid" => "bad_cid",
        "not_an_adapter" => "not_an_adapter",
        "bad_compat" => "bad_compat",
        "not_listed" => "not_listed",
        "no_such_model" => "no_such_model",
        "changed_while_reading" => "changed_while_reading",
        _ => "fit_unavailable",
    }
}

/// `GET /v1/nexus/swarm/share/fit?cid=` (management token): how a listed adapter fits the models installed here.
pub async fn handle_fit_get(
    State(state): State<Arc<RuntimeAppState>>,
    Query(p): Query<FitParams>,
) -> Response {
    // SECURITY: length cap before the parser runs (CWE-400); the parser is the allow-list (CWE-20).
    if p.cid.len() > 120 {
        return err(StatusCode::UNPROCESSABLE_ENTITY, "bad_cid");
    }
    let Some(swarm_dir) = share_dir() else {
        return err(StatusCode::CONFLICT, "no settings folder");
    };
    let models_dir = state.models_dir.clone();
    let r = tokio::task::spawn_blocking(move || {
        let adapter = listed_adapter(&swarm_dir, &p.cid)?;
        let share = share_root(&swarm_dir);
        let (mine, more) = my_models(&models_dir, &share);
        let rows = grade_all(
            &adapter,
            &mine,
            &lineage(&share),
            &crate::share_vote::reports(&swarm_dir, &p.cid),
        );
        Ok::<Value, String>(json!({
            "ok": true,
            "adapter": adapter_summary(&adapter),
            "models": rows,
            "more": more,
        }))
    })
    .await
    .unwrap_or_else(|_| Err("join_failed".into()));
    match r {
        Ok(v) => Json(v).into_response(),
        Err(e) => err(code_of(&e), public(&e)),
    }
}

/// `POST /v1/nexus/swarm/share/fit` (management token): hash one installed model once, then grade it.
///
/// Hashing reads the whole file, so it runs one job at a time on a blocking thread and only for a model the person
/// chose.
pub async fn handle_fit_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<HashRequest>,
) -> Response {
    if req.cid.len() > 120 {
        return err(StatusCode::UNPROCESSABLE_ENTITY, "bad_cid");
    }
    // SECURITY: a plain file name only; it is matched against the runtime's own list below (CWE-22).
    if !plain_file_name(&req.model) {
        return err(StatusCode::UNPROCESSABLE_ENTITY, "bad_model");
    }
    let Some(swarm_dir) = share_dir() else {
        return err(StatusCode::CONFLICT, "no settings folder");
    };
    let Some(job) = HashingJob::begin() else {
        return err(StatusCode::CONFLICT, "busy");
    };
    let models_dir = state.models_dir.clone();
    let r = tokio::task::spawn_blocking(move || {
        // SECURITY: the lock is freed when this job ends, not when the request does (see `HashingJob`).
        let _job = job;
        let adapter = listed_adapter(&swarm_dir, &req.cid)?;
        let share = share_root(&swarm_dir);
        let (mine, _) = my_models(&models_dir, &share);
        let mut m = mine
            .into_iter()
            .find(|m| m.file == req.model)
            .ok_or("no_such_model")?;
        // The hash of one file says nothing about a split model or a folder, so no file is read for nothing.
        if m.profile.sha256.is_none() && m.one_file() {
            m.profile.sha256 = Some(hash_model(&share, &m)?);
        }
        let said = crate::share_vote::reports(&swarm_dir, &req.cid);
        let (f, h) = grade_one(&adapter, &m, &lineage(&share), &said);
        Ok::<Value, String>(json!({"ok": true, "model": row(&m, &f, h)}))
    })
    .await
    .unwrap_or_else(|_| Err("join_failed".into()));
    match r {
        Ok(v) => Json(v).into_response(),
        Err(e) => err(code_of(&e), public(&e)),
    }
}

/// Most listed adapters that are graded for one model.
const MAX_CANDIDATES: u32 = 200;
/// Most adapters in one answer.
const MAX_FOUND: usize = 50;

/// Query of `GET /v1/nexus/swarm/share/related`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelatedParams {
    /// Manifest CID of a listed or installed item.
    pub cid: Option<String>,
    /// One installed model, by the `file` of a fit row.
    pub model: Option<String>,
    /// Also adult listings (18+).
    pub mature: Option<bool>,
}

/// The local listing index, or `None` when nothing was listed yet.
fn open_index(swarm_dir: &Path) -> Result<Option<nexus_share::index::Index>, String> {
    let p = crate::share_routes::index_path(swarm_dir);
    if !p.exists() {
        return Ok(None);
    }
    nexus_share::index::Index::open(&p).map(Some)
}

/// The listed adapters that fit the installed model `m`, best grade first, and how many of its family have other layer
/// sizes.
///
/// # Errors
/// Index errors.
///
/// # Security
/// Every manifest is verified again before its facts are used (CWE-345); one that fails is left out. The same rules as
/// under a listing (`grade_one`): votes and publisher lineage prove nothing.
pub fn adapters_for(
    swarm_dir: &Path,
    m: &Mine,
    include_mature: bool,
) -> Result<(Vec<Value>, usize), String> {
    let one = std::slice::from_ref(m);
    let (families, base_sha256) = my_filter(one);
    let Some(ix) = open_index(swarm_dir)? else {
        return Ok((Vec::new(), 0));
    };
    // SECURITY: an empty filter would mean "no filter" to the index (fail closed, CWE-636).
    if families.is_empty() && base_sha256.is_empty() {
        return Ok((Vec::new(), 0));
    }
    let listed = ix.search(&nexus_share::index::Query {
        kind: Some(nexus_share::kinds::Kind::Lora),
        families,
        base_sha256,
        include_mature,
        latest_only: true,
        limit: MAX_CANDIDATES,
        ..Default::default()
    })?;
    let graph = lineage(&share_root(swarm_dir));
    let (mut found, mut other_size) = (Vec::new(), 0);
    for l in listed {
        let Ok(adapter) = listed_adapter(swarm_dir, &l.cid) else {
            continue;
        };
        let (f, _) = grade_one(&adapter, m, &graph, &ReportMap::new());
        if f.grade == Grade::Incompatible {
            other_size += 1;
            continue;
        }
        let mut v = serde_json::to_value(&l).map_err(|_| "index_unavailable")?;
        v["grade"] = json!(f.grade);
        v["reason"] = json!(f.reason);
        found.push((grade_rank(f.grade), v));
    }
    // Stable: the index gave the newest first.
    found.sort_by_key(|x| x.0);
    found.truncate(MAX_FOUND);
    Ok((found.into_iter().map(|x| x.1).collect(), other_size))
}

/// The answer of `GET /v1/nexus/swarm/share/related`.
///
/// # Errors
/// `bad_cid`, `not_listed`, `no_such_model`, index and signature errors.
fn related_answer(swarm_dir: &Path, models_dir: &Path, p: &RelatedParams) -> Result<Value, String> {
    let share = share_root(swarm_dir);
    let mature = p.mature == Some(true);
    if let Some(cid) = &p.cid {
        let s = crate::share_installed::signed_manifest(swarm_dir, cid)?.ok_or("not_listed")?;
        let list = match open_index(swarm_dir)? {
            Some(ix) => nexus_share::related::related(&ix, &s.v, &lineage(&share), mature)?,
            None => Vec::new(),
        };
        return Ok(json!({"ok": true, "cid": cid, "listings": list}));
    }
    let mine = my_models(models_dir, &share).0;
    let whole = |m: &&Mine| m.profile.role == ModelRole::Whole;
    let Some(id) = &p.model else {
        let rows: Vec<Value> = mine
            .iter()
            .filter(whole)
            .map(|m| json!({"file": m.file, "shown": m.shown}))
            .collect();
        return Ok(json!({"ok": true, "models": rows}));
    };
    let m = mine
        .iter()
        .filter(whole)
        .find(|m| &m.file == id)
        .ok_or("no_such_model")?;
    let (listings, other_size) = adapters_for(swarm_dir, m, mature)?;
    Ok(json!({"ok": true, "model": m.file, "listings": listings, "other_size": other_size}))
}

/// `GET /v1/nexus/swarm/share/related` (management token): what goes with an item or with an installed model.
pub async fn handle_related(
    State(state): State<Arc<RuntimeAppState>>,
    Query(p): Query<RelatedParams>,
) -> Response {
    // SECURITY: length caps before anything is parsed (CWE-400); a model is matched against the runtime's own list
    // (CWE-22), and one question at a time, so that no part of a request is silently ignored.
    if p.cid.as_ref().is_some_and(|c| c.len() > 120) {
        return err(StatusCode::UNPROCESSABLE_ENTITY, "bad_cid");
    }
    if p.model.as_ref().is_some_and(|m| !plain_file_name(m))
        || (p.cid.is_some() && p.model.is_some())
    {
        return err(StatusCode::UNPROCESSABLE_ENTITY, "bad_model");
    }
    let Some(swarm_dir) = share_dir() else {
        return err(StatusCode::CONFLICT, "no settings folder");
    };
    let models_dir = state.models_dir.clone();
    match tokio::task::spawn_blocking(move || related_answer(&swarm_dir, &models_dir, &p))
        .await
        .unwrap_or_else(|_| Err("join_failed".into()))
    {
        Ok(v) => Json(v).into_response(),
        Err(e) => err(code_of(&e), public(&e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_share::lora::{shape_fingerprint, BaseRef, Target};

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nexus-share-fit-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("models")).unwrap();
        std::fs::create_dir_all(d.join("share")).unwrap();
        d
    }

    /// The models in the folder `models`. [`my_models`] also lists what the computer that runs the test has in Ollama,
    /// LM Studio or the NEXUS library.
    fn mine_in(models: &Path, share: &Path) -> Vec<Mine> {
        let mut m = my_models(models, share).0;
        m.retain(|m| m.path.starts_with(models));
        m
    }

    fn adapter(base: Option<&str>, family: &str) -> LoraCompat {
        let targets = vec![Target {
            name: "blk.0.attn_q".into(),
            input: 64,
            output: 64,
        }];
        LoraCompat {
            format: "nxu".into(),
            base: BaseRef {
                sha256: base.map(String::from),
                family: Some(family.into()),
                ..Default::default()
            },
            rank: 8,
            alpha_milli: 16_000,
            shape_fingerprint: shape_fingerprint(&targets),
            targets,
            tested_on: Vec::new(),
        }
    }

    #[test]
    fn file_names_are_plain() {
        for ok in ["qwen.gguf", "a b.nexus", "m-1_2.safetensors"] {
            assert!(plain_file_name(ok), "{ok}");
        }
        for bad in [
            "",
            ".",
            "..",
            "a/b.gguf",
            "..\\x.gguf",
            "c:x.gguf",
            "a\n.gguf",
        ] {
            assert!(!plain_file_name(bad), "{bad:?}");
        }
        assert!(!plain_file_name(&"a".repeat(256)));
    }

    #[test]
    fn unreadable_models_are_listed_as_unknown_and_hashing_makes_the_base_file_count() {
        let d = scratch("hash");
        // A `.nexus` file has no header the fit reader knows: it is listed with format `unknown`.
        std::fs::write(d.join("models/base.nexus"), vec![7u8; 5000]).unwrap();
        std::fs::write(d.join("models/other.nexus"), vec![9u8; 6000]).unwrap();
        let share = d.join("share");
        let mine = mine_in(&d.join("models"), &share);
        assert_eq!(
            mine.iter().map(|m| m.file.as_str()).collect::<Vec<_>>(),
            ["base.nexus", "other.nexus"]
        );
        assert!(mine
            .iter()
            .all(|m| m.profile.format == "unknown" && m.profile.sha256.is_none()));

        let sha = hex::encode(Sha256::digest(vec![7u8; 5000]));
        let a = adapter(Some(&sha), "qwen2");
        // Before hashing nothing ties the adapter to a file here.
        let (f0, helps0) = grade_one(&a, &mine[0], &Lineage::default(), &ReportMap::new());
        assert_eq!(f0.grade, Grade::Unknown);
        assert!(helps0, "hashing can still improve the grade");

        // Hashing is remembered in an owner-only file and then counts.
        assert_eq!(hash_model(&share, &mine[0]).unwrap(), sha);
        let again = mine_in(&d.join("models"), &share);
        assert_eq!(again[0].profile.sha256.as_deref(), Some(sha.as_str()));
        let (f1, helps1) = grade_one(&a, &again[0], &Lineage::default(), &ReportMap::new());
        assert_eq!(f1.grade, Grade::ReportedWorking, "{}", f1.reason);
        assert!(!f1.one_click && !helps1);
        // The other file was not hashed and stays unknown.
        assert_eq!(
            grade_one(&a, &again[1], &Lineage::default(), &ReportMap::new())
                .0
                .grade,
            Grade::Unknown
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(share.join("model-hashes.json"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0, "owner-only");
        }

        // SECURITY: a changed file (new size) loses its remembered hash.
        std::fs::write(d.join("models/base.nexus"), vec![7u8; 5001]).unwrap();
        let changed = mine_in(&d.join("models"), &share);
        assert!(changed[0].profile.sha256.is_none());
        // SECURITY: a stale listing (size no longer true) is refused instead of remembered.
        assert_eq!(
            hash_model(&share, &again[0]).unwrap_err(),
            "changed_while_reading"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A GGUF header (version 3) with text keys, u16 keys and 64x64 `.weight` tensors.
    fn gguf(text: &[(&str, &str)], places: &[(&str, u16)], tensors: &[&str]) -> Vec<u8> {
        fn put(o: &mut Vec<u8>, v: &str) {
            o.extend_from_slice(&(v.len() as u64).to_le_bytes());
            o.extend_from_slice(v.as_bytes());
        }
        let mut o = b"GGUF".to_vec();
        o.extend_from_slice(&3u32.to_le_bytes());
        o.extend_from_slice(&(tensors.len() as u64).to_le_bytes());
        o.extend_from_slice(&((text.len() + places.len()) as u64).to_le_bytes());
        for (k, v) in text {
            put(&mut o, k);
            o.extend_from_slice(&8u32.to_le_bytes());
            put(&mut o, v);
        }
        for (k, v) in places {
            put(&mut o, k);
            o.extend_from_slice(&2u32.to_le_bytes());
            o.extend_from_slice(&v.to_le_bytes());
        }
        for t in tensors {
            put(&mut o, t);
            o.extend_from_slice(&2u32.to_le_bytes());
            o.extend_from_slice(&64u64.to_le_bytes());
            o.extend_from_slice(&64u64.to_le_bytes());
            o.extend_from_slice(&1u32.to_le_bytes());
            o.extend_from_slice(&0u64.to_le_bytes());
        }
        o
    }

    /// CSH-49: listed adapters are graded for one installed model; those of another size are only counted.
    #[test]
    fn listed_adapters_are_graded_for_one_model() {
        use nexus_share::publish::{stage, PackOptions};
        use ring::signature::Ed25519KeyPair;
        let d = scratch("adapters");
        let (models, share) = (d.join("models"), share_root(&d));
        std::fs::create_dir_all(&share).unwrap();
        let head = [("general.architecture", "qwen2")];
        std::fs::write(
            models.join("mine.gguf"),
            gguf(&head, &[], &["blk.0.attn_q.weight"]),
        )
        .unwrap();
        std::fs::write(
            models.join("mmproj.gguf"),
            gguf(&[("general.architecture", "clip")], &[], &["v.weight"]),
        )
        .unwrap();
        std::fs::create_dir(d.join("src")).unwrap();
        std::fs::write(d.join("src/README.md"), "# x\n").unwrap();
        let o = PackOptions {
            kind: nexus_share::kinds::Kind::Prompt,
            name: "x".into(),
            version: "1.0.0".into(),
            title: "X".into(),
            summary: "For a test.".into(),
            licence: "MIT".into(),
            categories: vec![],
            tags: vec![],
            readme: None,
            publisher: None,
            parent: None,
            pointer_only: false,
            source_urls: vec![],
            mature: false,
            apply_redaction: false,
            created_at: String::new(),
        };
        let mut m = stage(&d.join("src"), &d.join("staged"), &o)
            .unwrap()
            .manifest;
        let pk = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(pk.as_ref()).unwrap();
        let mut list = |name: &str, size: u64, family: &str, mature: bool| {
            let mut a = adapter(None, family);
            a.targets[0].input = size;
            a.targets[0].output = size;
            a.shape_fingerprint = shape_fingerprint(&a.targets);
            m.kind = nexus_share::kinds::Kind::Lora;
            m.name = name.into();
            m.labels.mature = mature;
            m.compat = serde_json::to_value(a).ok();
            let b = m.sign(&key, None).unwrap();
            crate::share_routes::index_add(&d, &b).unwrap()
        };
        list("fits", 64, "qwen2", false);
        list("too-big", 128, "qwen2", false);
        list("adult", 64, "qwen2", true);
        list("other-family", 64, "llama", false);
        let ask = |p: RelatedParams| related_answer(&d, &models, &p);
        let of = |model: &str, mature: bool| {
            ask(RelatedParams {
                model: Some(model.into()),
                mature: Some(mature),
                ..Default::default()
            })
        };
        let r = of("mine.gguf", false).unwrap();
        assert_eq!(r["listings"].as_array().unwrap().len(), 1, "{r}");
        assert_eq!(r["listings"][0]["name"], "fits");
        assert_eq!(r["listings"][0]["grade"], "compatible_variant");
        assert_eq!(r["other_size"], 1);
        let r = of("mine.gguf", true).unwrap();
        assert_eq!(r["listings"].as_array().unwrap().len(), 2, "{r}");
        // SECURITY: only a model that the runtime lists itself, and no picture encoder.
        for bad in ["mmproj.gguf", "nothing.gguf"] {
            assert_eq!(of(bad, false).unwrap_err(), "no_such_model");
        }
        // The models to choose from.
        let r = ask(RelatedParams::default()).unwrap();
        let files: Vec<_> = r["models"].as_array().unwrap().iter().collect();
        assert!(files.iter().any(|m| m["file"] == "mine.gguf"));
        assert!(!files.iter().any(|m| m["file"] == "mmproj.gguf"));
        // An item that is not listed here.
        let cid = format!("bafkrei{}", "a".repeat(52));
        let p = RelatedParams {
            cid: Some(cid),
            ..Default::default()
        };
        assert_eq!(ask(p).unwrap_err(), "not_listed");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_split_model_is_one_row_and_its_encoder_is_named() {
        let d = scratch("split");
        let (models, share) = (d.join("models"), d.join("share"));
        let place = |no: u16| [("split.no", no), ("split.count", 2)];
        let first = models.join("big-00001-of-00002.gguf");
        let second = models.join("big-00002-of-00002.gguf");
        let first_bytes = gguf(
            &[("general.architecture", "qwen2")],
            &place(0),
            &["token_embd.weight"],
        );
        let second_bytes = gguf(&[], &place(1), &["blk.0.attn_q.weight"]);
        std::fs::write(&second, &second_bytes).unwrap();
        std::fs::write(
            models.join("mmproj-F16.gguf"),
            gguf(
                &[("general.architecture", "clip")],
                &[],
                &["v.blk.0.attn_q.weight"],
            ),
        )
        .unwrap();
        // The adapter names a base file: hashing would help if this were one file.
        let a = adapter(Some(&"a".repeat(64)), "qwen2");
        let judge = || {
            let rows: BTreeMap<String, (Mine, Fit, bool)> = mine_in(&models, &share)
                .into_iter()
                .map(|m| {
                    let (f, h) = grade_one(&a, &m, &Lineage::default(), &ReportMap::new());
                    (m.file.clone(), (m, f, h))
                })
                .collect();
            rows
        };

        // The second file alone: nothing can be said about the model, and it is no model to search adapters for.
        let rows = judge();
        assert_eq!(rows.len(), 2);
        let (m, f, helps) = &rows["big-00002-of-00002.gguf"];
        assert_eq!(f.grade, Grade::Unknown, "{}", f.reason);
        assert!(f.reason.contains("split into 2 files"), "{}", f.reason);
        assert!(!helps && !f.one_click);
        assert_eq!(m.bytes, second_bytes.len() as u64);
        let (_, f, helps) = &rows["mmproj-F16.gguf"];
        assert_eq!(f.grade, Grade::Incompatible);
        assert!(
            f.reason.contains("picture or sound encoder"),
            "{}",
            f.reason
        );
        assert!(!helps);
        let mine: Vec<Mine> = rows.into_values().map(|r| r.0).collect();
        assert_eq!(my_filter(&mine), (vec![], vec![]));

        // The first file arrives: one row for the model, with the size of both files and the layer of the second.
        std::fs::write(&first, &first_bytes).unwrap();
        let rows = judge();
        assert_eq!(
            rows.keys().map(String::as_str).collect::<Vec<_>>(),
            ["big-00001-of-00002.gguf", "mmproj-F16.gguf"]
        );
        let (m, f, helps) = &rows["big-00001-of-00002.gguf"];
        assert_eq!(f.grade, Grade::CompatibleVariant, "{}", f.reason);
        assert!(f.one_click);
        assert!(!helps, "the hash of one file says nothing here");
        assert_eq!(m.bytes, (first_bytes.len() + second_bytes.len()) as u64);
        let mine: Vec<Mine> = rows.into_values().map(|r| r.0).collect();
        assert_eq!(my_filter(&mine).0, ["qwen2"], "the encoder does not count");

        // The second file goes again: the remembered facts of the first file must not live on.
        std::fs::remove_file(&second).unwrap();
        let rows = judge();
        let (m, f, _) = &rows["big-00001-of-00002.gguf"];
        assert_eq!(f.grade, Grade::Unknown, "{}", f.reason);
        assert_eq!(m.bytes, first_bytes.len() as u64);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn only_a_model_that_a_request_reaches_can_be_used_with_one_click() {
        let d = scratch("served");
        let (models, share) = (d.join("models"), d.join("share"));
        let header = gguf(
            &[("general.architecture", "qwen2")],
            &[],
            &["blk.0.attn_q.weight"],
        );
        std::fs::write(models.join("alone.gguf"), &header).unwrap();
        std::fs::write(models.join("both.gguf"), &header).unwrap();
        // A compiled file answers for the name `both`, so the GGUF file beside it is never used.
        std::fs::write(models.join("both.nexus"), "no real container").unwrap();
        let mine = mine_in(&models, &share);
        let served = |file: &str| &mine.iter().find(|m| m.file == file).unwrap().served;
        assert_eq!(*served("alone.gguf"), Served::As("alone".into()));
        assert_eq!(*served("both.nexus"), Served::As("both".into()));
        assert_eq!(*served("both.gguf"), Served::Hidden);

        let a = adapter(None, "qwen2");
        let rows = grade_all(&a, &mine, &Lineage::default(), &ReportMap::new());
        let row = |file: &str| rows.iter().find(|r| r["file"] == file).unwrap();
        for file in ["alone.gguf", "both.gguf"] {
            assert_eq!(row(file)["grade"], "compatible_variant");
            assert_eq!(row(file)["shown"], file);
        }
        assert_eq!(row("alone.gguf")["one_click"], true);
        assert_eq!(row("both.gguf")["one_click"], false);
        let why = row("both.gguf")["reason"].as_str().unwrap();
        assert!(why.ends_with("answers in its place"), "{why}");

        // SECURITY: what a request asks for is judged again from the files (CWE-345).
        let ask = |a: &LoraCompat, id: &str| usable_model(a, &models, &share, id);
        assert_eq!(
            ask(&a, "alone.gguf").unwrap(),
            ("alone".into(), "alone.gguf".into())
        );
        assert_eq!(ask(&a, "both.gguf").unwrap_err(), "model_unreadable");
        assert_eq!(ask(&a, "both.nexus").unwrap_err(), "does_not_fit:unknown");
        for other in ["alone", "../models/alone.gguf", "nothing.gguf", ""] {
            assert_eq!(ask(&a, other).unwrap_err(), "no_such_model", "{other:?}");
        }
        let mut wide = a.clone();
        wide.targets[0].output = 128;
        assert_eq!(
            ask(&wide, "alone.gguf").unwrap_err(),
            "does_not_fit:incompatible"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_hashing_lock_is_freed_when_the_job_ends_or_panics() {
        // Only this test takes the lock, so it cannot race with another test.
        let job = HashingJob::begin().expect("free at the start");
        assert!(HashingJob::begin().is_none(), "a second job is told busy");
        // The job runs elsewhere while the request that started it is long gone: the lock is freed by the job.
        std::thread::spawn(move || {
            let _job = job;
        })
        .join()
        .unwrap();
        let job = HashingJob::begin().expect("freed when the job ended");
        // SECURITY: a job that panics must not leave the lock taken for good (CWE-667).
        let r = std::thread::spawn(move || {
            let _job = job;
            panic!("hashing failed half way");
        })
        .join();
        assert!(r.is_err());
        assert!(HashingJob::begin().is_some(), "freed after a panic");
    }

    #[cfg(unix)]
    #[test]
    fn a_link_that_replaced_the_listed_model_is_not_read() {
        let d = scratch("link");
        let share = d.join("share");
        std::fs::write(d.join("models/real.nexus"), vec![3u8; 4096]).unwrap();
        // A file outside the models folder with the same size: what a swapped-in link would point at.
        std::fs::write(d.join("outside.bin"), vec![4u8; 4096]).unwrap();
        let mine = mine_in(&d.join("models"), &share);
        assert_eq!(mine.len(), 1);
        // SECURITY: the listed file is replaced by a link after listing (CWE-59, CWE-367).
        std::fs::remove_file(d.join("models/real.nexus")).unwrap();
        std::os::unix::fs::symlink(d.join("outside.bin"), d.join("models/real.nexus")).unwrap();
        assert_eq!(hash_model(&share, &mine[0]).unwrap_err(), "read_failed");
        assert!(load_remembered(&share).is_empty(), "nothing was remembered");
        // A link in the models folder is never listed in the first place.
        assert!(mine_in(&d.join("models"), &share).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn remembered_file_is_checked_on_read() {
        let d = scratch("remembered");
        let share = d.join("share");
        let good = "a".repeat(64);
        std::fs::write(
            share.join("model-hashes.json"),
            format!(
                r#"{{"ok.gguf":{{"bytes":1,"changed_ms":2,"sha256":"{good}"}},"../x":{{"bytes":1,"changed_ms":2,"sha256":"{good}"}},"bad.gguf":{{"bytes":1,"changed_ms":2,"sha256":"XYZ"}}}}"#
            ),
        )
        .unwrap();
        let m = load_remembered(&share);
        assert_eq!(
            m.keys().map(String::as_str).collect::<Vec<_>>(),
            ["ok.gguf"]
        );
        // Unknown fields or a broken file count as nothing remembered.
        std::fs::write(
            share.join("model-hashes.json"),
            b"{\"a.gguf\":{\"bytes\":1}}",
        )
        .unwrap();
        assert!(load_remembered(&share).is_empty());
        std::fs::write(share.join("model-hashes.json"), b"not json").unwrap();
        assert!(load_remembered(&share).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn filter_lists_are_bounded_and_sorted() {
        let mk = |i: usize, fam: Option<&str>, sha: Option<String>| Mine {
            name: format!("m{i}"),
            file: format!("m{i}.gguf"),
            shown: format!("m{i}.gguf"),
            path: PathBuf::from(format!("/nowhere/m{i}.gguf")),
            folder: false,
            served: Served::As(format!("m{i}")),
            bytes: 1,
            changed_ms: 1,
            profile: ModelProfile {
                format: "gguf".into(),
                family: fam.map(String::from),
                sha256: sha,
                ..Default::default()
            },
        };
        let mut mine: Vec<Mine> = (0..100)
            .map(|i| mk(i, Some(&format!("fam{:03}", i % 80)), None))
            .collect();
        mine.push(mk(200, Some("qwen2"), Some("b".repeat(64))));
        mine.push(mk(201, Some("qwen2"), Some("b".repeat(64))));
        mine.push(mk(202, None, None));
        let (fams, shas) = my_filter(&mine);
        assert_eq!(fams.len(), 64);
        assert!(fams.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(shas, vec!["b".repeat(64)]);
    }

    #[test]
    fn grades_are_ordered_best_first() {
        let mk = |name: &str, layers: &[(&str, u64, u64)], fam: &str| Mine {
            name: name.into(),
            file: format!("{name}.gguf"),
            shown: format!("{name}.gguf"),
            path: PathBuf::from(format!("/nowhere/{name}.gguf")),
            folder: false,
            served: Served::As(name.into()),
            bytes: 1,
            changed_ms: 1,
            profile: ModelProfile {
                format: "gguf".into(),
                family: Some(fam.into()),
                layers: layers
                    .iter()
                    .map(|(n, i, o)| ((*n).to_string(), (*i, *o)))
                    .collect(),
                ..Default::default()
            },
        };
        let mine = vec![
            mk("wrong-size", &[("blk.0.attn_q", 128, 128)], "qwen2"),
            mk("fits-b", &[("blk.0.attn_q", 64, 64)], "qwen2"),
            mk("fits-a", &[("blk.0.attn_q", 64, 64)], "qwen2"),
        ];
        let rows = grade_all(
            &adapter(None, "qwen2"),
            &mine,
            &Lineage::default(),
            &ReportMap::new(),
        );
        let names: Vec<&str> = rows.iter().map(|r| r["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["fits-a", "fits-b", "wrong-size"]);
        assert_eq!(rows[0]["grade"], "compatible_variant");
        assert_eq!(rows[0]["one_click"], true);
        assert_eq!(
            rows[0]["hash_helps"], false,
            "the adapter names no base file"
        );
        assert_eq!(rows[2]["grade"], "incompatible");
        assert_eq!(rows[2]["one_click"], false);
    }
}
