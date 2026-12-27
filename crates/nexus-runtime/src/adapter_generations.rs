// =============================================================================
// File: crates/nexus-runtime/src/adapter_generations.rs
// @security CWE-20 / CWE-22 / CWE-59 / CWE-345 / CWE-347 / CWE-353 / CWE-494 (detail below)
// Purpose: Persistent adapter generations per model (roadmap NT-05). A model
//          keeps a list of verified `.nxu` LoRA updates ("generations") next
//          to it, linked by the signed `parent` field of each manifest into a
//          provenance chain. One generation can be enabled; `serve` applies it
//          automatically whenever the model loads. Generations are added,
//          enabled, disabled and deleted without ever touching the base file.
//          A shared LoRA adapter the person chose to use on a model (community
//          hub plan row CSH-48) is a generation as well, marked with the
//          community item it came from.
// Inputs:  `.nxu` bytes (untrusted until verified), a model name, the base
//          the update must match, the growth limits. On load: the store's own
//          `index.json` and update files (local state, re-checked anyway).
// Outputs: `<models_dir>/.nexus-generations/<id>/index.json` and
//          `gen-<16 hex>.nxu` copies; the verified bytes of the enabled
//          generation for the engine to build its overlay from.
// Trust boundaries: update files come from training jobs, other machines or
//          the network; the index and copies are local files another process
//          could have changed, so both are checked again on every load.
// Security controls:
//   - Full fail-closed `.nxu` verification against the exact base before a
//     generation is stored (signature, base digest, tensor set, allow-listed
//     targets, finite values, norm cap; CWE-345, CWE-347, CWE-20).
//   - Each stored file is pinned by its SHA-256 (its update id); on load the
//     bytes are hashed again and must match, and the base digest must equal
//     the one recorded when the first generation was added (CWE-353,
//     CWE-494). A mismatch is refused, never applied.
//   - Store folder names are derived from a hash of the validated model name,
//     and file names are fixed patterns, so no input chooses a path (CWE-22).
//     Symbolic links in the store are refused (CWE-59).
//   - Copies are written with create-new + hard link, the index with a
//     create-new temporary file and rename (no overwrite races, CWE-367).
//   - Count (64), index size (1 MiB) and growth storage caps bound disk use
//     (CWE-400); the free-space floor is checked before a copy is written.
//   - The index has no free-text fields and refuses unknown keys
//     (CWE-20, CWE-117 for anything shown in logs or the desktop).
//   - A generation from a community item is marked for good, so it is never
//     sent out as this installation's own training (CWE-345), and its larger
//     strength limit applies to it alone and is itself bounded.
//   - Read, change and write of an index are one step inside this process
//     (CWE-362), so two requests at the same time cannot lose a change.
// Dependencies: crate modules only (`nxu`, `growth_limits`); serde.
// =============================================================================

use crate::growth_limits::{free_disk_bytes, GrowthLimits};
use crate::nxu::{self, BaseView, VerifyPolicy};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

/// Store folder name inside the models folder.
pub const STORE_DIR: &str = ".nexus-generations";
/// Most generations one model may keep.
pub const MAX_GENERATIONS: usize = 64;
/// Largest accepted `index.json`.
const MAX_INDEX_BYTES: u64 = 1024 * 1024;
/// Index format version.
const INDEX_V: u32 = 1;
/// Most a community adapter that the person chose may change one layer, in thousandths of the layer's own size (its
/// Frobenius norm): 500 means half.
///
/// Updates that arrive without a person choosing them keep [`nxu::DEFAULT_MAX_REL_NORM`] (5 percent). A shared
/// adapter is different: people train them to change a model visibly. Of 12 public LoRA adapters for one 0.5B model
/// measured on 2026-12-22, 4 changed some layer by more than 5 percent, the strongest by 11.3 percent.
///
/// This limit catches adapters that would drown the model (a wrong scale, a damaged file). It does not judge what an
/// adapter teaches: a harmful one can be weak. That is why the publisher and the warnings are shown first.
pub const MAX_HUB_REL_NORM_MILLI: u32 = 500;
/// Largest file made from a community adapter: 512 MiB, twice the limit of other updates. A rank 64 adapter for every
/// projection of an 8B model is about 340 MiB in half precision.
pub const MAX_HUB_UPDATE_BYTES: u64 = 512 * 1024 * 1024;
/// Largest rank of a community adapter; other updates keep [`nxu::MAX_RANK`] (64).
pub const MAX_HUB_RANK: u64 = 128;

/// Held while an index is read, changed and written.
static WRITING: Mutex<()> = Mutex::new(());

/// Waits for the turn to change an index.
///
/// SECURITY: two requests at the same time (the Training page and the community items card, for example) cannot lose
/// one of the two changes (CWE-362). A panic while it was held changed no file by halves, so the lock stays usable.
fn my_turn() -> MutexGuard<'static, ()> {
    WRITING.lock().unwrap_or_else(|p| p.into_inner())
}

/// Where a generation came from. Shown to the user; never used for trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// A `.nxu` file the user chose.
    File,
    /// The output of a local training job.
    Job,
    /// A local passive-training run.
    Passive,
    /// A merged network round (NT-08).
    Network,
}

/// Which community item a generation was made from (hub plan row CSH-48).
///
/// The generation is signed by this installation, because a shared adapter has to be written again for the exact
/// model file it is used on. This mark keeps its true origin with it.
///
/// Older builds do not know this field and refuse the whole index of a model that has such a generation. They then
/// serve the plain model, which is the safe side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubOrigin {
    /// Manifest CID of the installed item (`bafkrei...`, 59 characters).
    pub manifest: String,
    /// The strength limit this generation was checked with, in thousandths (1 to [`MAX_HUB_REL_NORM_MILLI`]).
    pub max_rel_norm_milli: u32,
    /// The strongest change to one layer that the check measured, in thousandths of that layer's own size. Shown.
    pub strongest_milli: u32,
    /// The generation that was enabled before this one took its place: it is enabled again when the person stops using
    /// the item. Absent when the model answered without an adapter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<String>,
}

impl HubOrigin {
    /// A mark for the item `manifest`, with the current limit [`MAX_HUB_REL_NORM_MILLI`]. The store fills in the
    /// measured strength and the earlier generation.
    ///
    /// # Errors
    /// `bad_cid` when `manifest` is not the CID of a manifest.
    pub fn new(manifest: &str) -> Result<Self, String> {
        let h = Self {
            manifest: manifest.to_string(),
            max_rel_norm_milli: MAX_HUB_REL_NORM_MILLI,
            strongest_milli: 0,
            previous: None,
        };
        if h.is_valid() {
            Ok(h)
        } else {
            Err("bad_cid".into())
        }
    }

    /// Fixed format and range.
    ///
    /// # Security
    /// The CID is shown and compared, never used as a path; a fixed alphabet and length keep it plain (CWE-20,
    /// CWE-117). The limit cannot be raised by editing the index (CWE-15).
    fn is_valid(&self) -> bool {
        self.manifest.len() == 59
            && self.manifest.starts_with("bafkrei")
            && self
                .manifest
                .bytes()
                .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
            && (1..=MAX_HUB_REL_NORM_MILLI).contains(&self.max_rel_norm_milli)
            && self.strongest_milli <= self.max_rel_norm_milli
            && self.previous.as_deref().is_none_or(|p| is_hex(p, 64))
    }

    /// The limit as the verifier wants it (a share of the layer's own size).
    fn max_rel_norm(&self) -> f64 {
        f64::from(self.max_rel_norm_milli) / 1000.0
    }
}

/// One stored generation. Every field is fixed-format (no free text).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Generation {
    /// SHA-256 of the whole `.nxu` file (64 hex): its content address.
    pub update_id: String,
    /// File name inside the model's folder: `gen-<first 16 hex of the id>.nxu`.
    pub file: String,
    /// The signed parent update id from the manifest, if any.
    pub parent: Option<String>,
    /// Key id of the signer (from the verifier).
    pub signer: String,
    pub rank: u64,
    pub targets: usize,
    /// Signed differential-privacy claim (NT-06), in thousandths.
    pub dp_epsilon_milli: Option<u64>,
    pub issued_at: i64,
    pub expires_at: i64,
    /// When this machine verified and stored it (unix seconds).
    pub added_at: i64,
    pub bytes: u64,
    pub source: Source,
    /// Set when the generation was made from a community item; absent for every other one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub: Option<HubOrigin>,
}

/// A model's `index.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Index {
    pub v: u32,
    /// The model name as `serve` knows it.
    pub model: String,
    /// SHA-256 of the base file every generation here was verified against.
    pub base_sha256: String,
    /// The enabled generation (applied at load), if any.
    pub active: Option<String>,
    pub generations: Vec<Generation>,
}

impl Index {
    /// Finds a generation by its full update id.
    pub fn get(&self, id: &str) -> Option<&Generation> {
        self.generations.iter().find(|g| g.update_id == id)
    }

    /// The generation made from the community item `manifest`: the enabled one when there are several, else the newest.
    ///
    /// There is only one, unless an older one had to stay because an update was trained from it.
    pub fn hub(&self, manifest: &str) -> Option<&Generation> {
        let of_item = |g: &&Generation| g.hub.as_ref().is_some_and(|h| h.manifest == manifest);
        self.generations
            .iter()
            .filter(of_item)
            .find(|g| self.active.as_ref() == Some(&g.update_id))
            .or_else(|| self.generations.iter().rev().find(of_item))
    }

    /// Takes the community item `manifest` out of use here: what was enabled before it is enabled again, and its
    /// generations leave the list. Returns the file names that are not needed any more.
    ///
    /// A generation that another one was trained from stays in the list, switched off, so that the provenance chain
    /// keeps its link (the rule of [`Store::delete`]).
    fn drop_hub(&mut self, manifest: &str) -> Vec<String> {
        let mut files = Vec::new();
        let ids: Vec<String> = self
            .generations
            .iter()
            .filter(|g| g.hub.as_ref().is_some_and(|h| h.manifest == manifest))
            .map(|g| g.update_id.clone())
            .collect();
        for id in ids {
            // SECURITY: an edited index could name the generation itself or one that is gone; both count as none, so
            // the model then answers without an adapter (CWE-20).
            let before = self
                .get(&id)
                .and_then(|g| g.hub.as_ref()?.previous.clone())
                .filter(|p| *p != id && self.get(p).is_some());
            if self.active.as_ref() == Some(&id) {
                self.active.clone_from(&before);
            }
            // Items used on top of this one now go back to what was there before it.
            for h in self.generations.iter_mut().filter_map(|g| g.hub.as_mut()) {
                if h.previous.as_ref() == Some(&id) {
                    h.previous.clone_from(&before);
                }
            }
            if self
                .generations
                .iter()
                .any(|g| g.parent.as_ref() == Some(&id))
            {
                continue;
            }
            files.push(file_name(&id));
            self.generations.retain(|g| g.update_id != id);
        }
        files
    }

    /// Checks every invariant of a loaded index (fail closed on local edits).
    fn check(&self, model: &str) -> Result<(), String> {
        let bad = |w: &str| Err(format!("the generations index is invalid ({w})"));
        if self.v != INDEX_V {
            return bad("version");
        }
        if self.model != model {
            return bad("model name");
        }
        if !is_hex(&self.base_sha256, 64) {
            return bad("base digest");
        }
        if self.generations.len() > MAX_GENERATIONS {
            return bad("too many generations");
        }
        let mut seen = std::collections::BTreeSet::new();
        for g in &self.generations {
            if !is_hex(&g.update_id, 64) || !seen.insert(g.update_id.as_str()) {
                return bad("update id");
            }
            // SECURITY: the file name must be exactly the one derived from the id (CWE-22).
            if g.file != file_name(&g.update_id) {
                return bad("file name");
            }
            if let Some(p) = &g.parent {
                if !is_hex(p, 64) {
                    return bad("parent");
                }
            }
            if !is_hex(&g.signer, 16) && !is_hex(&g.signer, 64) {
                return bad("signer");
            }
            if g.hub.as_ref().is_some_and(|h| !h.is_valid()) {
                return bad("community item");
            }
        }
        if let Some(a) = &self.active {
            if self.get(a).is_none() {
                return bad("enabled generation is not in the list");
            }
        }
        Ok(())
    }
}

/// One step of a provenance chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChainLink {
    pub update_id: String,
    /// False when the parent named by the child is not stored here.
    pub present: bool,
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn file_name(update_id: &str) -> String {
    format!("gen-{}.nxu", &update_id[..16])
}

/// Why an update was not stored. The text is what the generations route and command have always answered;
/// [`AddError::code`] is the short form that a community item gets.
#[derive(Debug, Clone, PartialEq)]
enum AddError {
    /// The verifier's reason.
    Refused(nxu::Refusal),
    /// A community adapter above its limit: the strongest change to one layer, as a share of that layer's own size.
    TooStrong(f64),
    /// The model has generations that were made for an older file.
    OtherFile,
    Known,
    TooMany,
    StorageCap,
    /// Too little free disk space, or an unreadable free space (the text of the growth limits).
    NoSpace(String),
    /// The store's own files could not be read or written.
    Store(String),
}

impl std::fmt::Display for AddError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(r) => write!(f, "the update was refused: {}", r.code()),
            Self::TooStrong(_) => write!(f, "the update was refused: norm_too_large"),
            Self::OtherFile => f.write_str("the model file changed since its first generation was added; delete its generations or restore the original file"),
            Self::Known => f.write_str("that update is already one of this model's generations"),
            Self::TooMany => write!(f, "a model keeps at most {MAX_GENERATIONS} generations; delete old ones first"),
            Self::StorageCap => f.write_str("growth refused: the generations would pass the growth storage cap"),
            Self::NoSpace(t) | Self::Store(t) => f.write_str(t),
        }
    }
}

impl AddError {
    /// A code of the community items routes (`share_use.rs`), with a one-word detail where it helps.
    fn code(&self) -> String {
        match self {
            Self::Refused(r) => format!("update_refused:{}", r.code()),
            // Whole percent, rounded up and never a number inside the limit. Thousandths first: weights are 32-bit
            // numbers, so an adapter of 60 percent measures 60.000002.
            Self::TooStrong(share) => {
                let percent = ((share * 1000.0).round() / 10.0).ceil();
                let above = (f64::from(MAX_HUB_REL_NORM_MILLI) / 10.0).floor() + 1.0;
                format!("too_strong:{:.0}", percent.max(above).min(999_999.0))
            }
            Self::OtherFile => "stale_adapters".into(),
            Self::TooMany | Self::StorageCap | Self::NoSpace(_) => "no_room".into(),
            Self::Known | Self::Store(_) => "use_failed".into(),
        }
    }
}

/// The strongest change to one layer in a verified update, as a share of that layer's own size.
fn strongest(v: &nxu::VerifiedUpdate) -> f64 {
    v.rel_norms.values().copied().fold(0.0, f64::max)
}

/// The verify policy at `now`: the usual one, with the item's own strength limit and the wider size and rank limits
/// for a community item.
///
/// SECURITY: every limit stays bounded (CWE-400), and the wider ones never apply to an update that arrived without a
/// person choosing it.
fn policy_for(hub: Option<&HubOrigin>, now: i64) -> VerifyPolicy {
    let mut p = VerifyPolicy::at(now);
    if let Some(h) = hub {
        p.max_rel_norm = h.max_rel_norm();
        p.max_update_bytes = MAX_HUB_UPDATE_BYTES;
        p.max_rank = MAX_HUB_RANK;
    }
    p
}

/// Normalises a full or short (at least 8 hex) update id against the index.
fn resolve_id(idx: &Index, raw: &str) -> Result<String, String> {
    let r = raw.trim().to_ascii_lowercase();
    if r.len() < 8 || r.len() > 64 || !r.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("give an update id (at least 8 hex characters)".into());
    }
    let mut hits = idx
        .generations
        .iter()
        .filter(|g| g.update_id.starts_with(&r));
    match (hits.next(), hits.next()) {
        (Some(g), None) => Ok(g.update_id.clone()),
        (None, _) => Err("that update is not one of this model's generations".into()),
        (Some(_), Some(_)) => {
            Err("that id prefix matches more than one generation; give more of it".into())
        }
    }
}

/// The generations store under one models folder.
#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
}

impl Store {
    /// The store of `models_dir` (`<models_dir>/.nexus-generations`).
    pub fn for_models_dir(models_dir: &Path) -> Self {
        Self {
            root: models_dir.join(STORE_DIR),
        }
    }

    /// A store at an explicit root (tests, tools).
    pub fn at(root: PathBuf) -> Self {
        Self { root }
    }

    /// The folder of one model: a hash of the validated name, so no name can
    /// pick a path.
    ///
    /// Security: the name goes through the server's model-name check first,
    /// and the folder is `sha256(name)[..32]` (CWE-22).
    fn model_dir(&self, model: &str) -> Result<PathBuf, String> {
        let clean = crate::server::validate_model_name(model).map_err(|e| e.to_string())?;
        if clean != model {
            return Err(format!(
                "give the model name as `list` shows it: '{clean}' (no spaces around it, no .nexus/.nxm/.dbrt ending)"
            ));
        }
        Ok(self.root.join(&nxu::sha256_hex(model.as_bytes())[..32]))
    }

    /// Refuses a path that exists as a symbolic link (CWE-59).
    fn no_link(p: &Path) -> Result<(), String> {
        match fs::symlink_metadata(p) {
            Ok(m) if m.file_type().is_symlink() => {
                Err("the generations store contains a link; refusing".into())
            }
            _ => Ok(()),
        }
    }

    /// Reads a model's index (`None` when it has no generations yet).
    ///
    /// # Errors
    /// A link, an oversized or unreadable index, unknown keys, or any broken
    /// invariant (fail closed).
    pub fn load(&self, model: &str) -> Result<Option<Index>, String> {
        let dir = self.model_dir(model)?;
        Self::no_link(&self.root)?;
        Self::no_link(&dir)?;
        let p = dir.join("index.json");
        Self::no_link(&p)?;
        let meta = match fs::metadata(&p) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("the generations index could not be read".into()),
        };
        if !meta.is_file() || meta.len() > MAX_INDEX_BYTES {
            return Err("the generations index is not a regular file of a sane size".into());
        }
        let raw =
            fs::read(&p).map_err(|_| "the generations index could not be read".to_string())?;
        let idx: Index = serde_json::from_slice(&raw)
            .map_err(|_| "the generations index is invalid (format)".to_string())?;
        idx.check(model)?;
        Ok(Some(idx))
    }

    /// Writes the index atomically: a new temporary file, then rename.
    fn save(&self, idx: &Index) -> Result<(), String> {
        let dir = self.model_dir(&idx.model)?;
        Self::no_link(&self.root)?;
        fs::create_dir_all(&dir)
            .map_err(|_| "the generations folder could not be created".to_string())?;
        Self::no_link(&dir)?;
        let tmp = dir.join("index.json.tmp");
        let _ = fs::remove_file(&tmp);
        let body = serde_json::to_vec_pretty(idx)
            .map_err(|_| "the index could not be written".to_string())?;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|_| "the index could not be written".to_string())?;
        f.write_all(&body)
            .and_then(|_| f.sync_all())
            .map_err(|_| "the index could not be written".to_string())?;
        drop(f);
        // SECURITY: rename replaces the index in one step; readers never see half a file (CWE-367).
        fs::rename(&tmp, dir.join("index.json"))
            .map_err(|_| "the index could not be written".to_string())
    }

    /// Verifies `bytes` against `base` and adds it as a generation of `model`.
    ///
    /// The model's first generation records the base digest; later ones must
    /// match it. `enable` makes the new generation the one applied at load.
    ///
    /// Security: full `.nxu` verification at `now` (CWE-345); duplicates,
    /// the count cap, the growth storage cap and the free-space floor are
    /// checked before anything is written (CWE-400).
    ///
    /// # Errors
    /// The verifier's refusal code, a base mismatch, or a cap.
    #[allow(clippy::too_many_arguments)]
    pub fn add<B: BaseView>(
        &self,
        model: &str,
        base: &B,
        bytes: &[u8],
        source: Source,
        enable: bool,
        limits: &GrowthLimits,
        now: i64,
    ) -> Result<Generation, String> {
        self.add_checked(model, base, bytes, source, None, enable, limits, now)
            .map_err(|e| e.to_string())
    }

    /// Like [`Self::add`], for an update that this installation made from the community item with the manifest CID
    /// `manifest` (CSH-48). The new generation is the enabled one.
    ///
    /// An item is on a model once: a generation made from it earlier is replaced, and what was enabled before the item
    /// is remembered for [`Self::remove_hub`]. When the model file was replaced since, community generations for the old
    /// file are dropped (they can be made again from their items); the person's own ones are never dropped.
    ///
    /// Security: the same checks as [`Self::add`], except that one layer may change by up to the item's own limit
    /// instead of 5 percent; the limit is stored with the generation and is used again at every load. The caller
    /// must have the person's own choice of this item for this model.
    ///
    /// # Errors
    /// Codes: `bad_cid`, `update_refused:<reason>`, `too_strong:<percent>`, `stale_adapters` (the person's own
    /// generations belong to an older file), `no_room`, `use_failed`.
    pub fn add_hub<B: BaseView>(
        &self,
        model: &str,
        base: &B,
        bytes: &[u8],
        manifest: &str,
        limits: &GrowthLimits,
        now: i64,
    ) -> Result<Generation, String> {
        let hub = Some(HubOrigin::new(manifest)?);
        self.add_checked(model, base, bytes, Source::File, hub, true, limits, now)
            .map_err(|e| e.code())
    }

    /// Stops the community item `manifest` on `model`: the generation that was enabled before it is enabled again, or
    /// none, and the item's own generation is deleted.
    ///
    /// Returns the id the item had there, or `None` when the model does not use it.
    ///
    /// # Errors
    /// An unreadable index, or one that could not be written (nothing changed then).
    pub fn remove_hub(&self, model: &str, manifest: &str) -> Result<Option<String>, String> {
        let _turn = my_turn();
        let Some(mut idx) = self.load(model)? else {
            return Ok(None);
        };
        let Some(id) = idx.hub(manifest).map(|g| g.update_id.clone()) else {
            return Ok(None);
        };
        let files = idx.drop_hub(manifest);
        // The index is saved first, so it never lists a file that is gone.
        self.save(&idx)?;
        self.forget(model, &files);
        Ok(Some(id))
    }

    /// Deletes generation files that the index does not name any more. A file that cannot be deleted now is only
    /// left-over disk space: nothing reads it.
    fn forget(&self, model: &str, files: &[String]) {
        let Ok(dir) = self.model_dir(model) else {
            return;
        };
        for f in files {
            let p = dir.join(f);
            if Self::no_link(&p).is_ok() {
                let _ = fs::remove_file(p);
            }
        }
    }

    /// The shared part of [`Self::add`] and [`Self::add_hub`].
    #[allow(clippy::too_many_arguments)]
    fn add_checked<B: BaseView>(
        &self,
        model: &str,
        base: &B,
        bytes: &[u8],
        source: Source,
        hub: Option<HubOrigin>,
        enable: bool,
        limits: &GrowthLimits,
        now: i64,
    ) -> Result<Generation, AddError> {
        let policy = policy_for(hub.as_ref(), now);
        let v = match nxu::verify(bytes, base, &policy) {
            Ok(v) => v,
            // The person chose this adapter, so they are told how strong it is. The second check has no strength limit
            // and only measures; its result is never stored.
            Err(r @ nxu::Refusal::NormTooLarge) if hub.is_some() => {
                let measure = VerifyPolicy {
                    max_rel_norm: f64::MAX,
                    ..policy
                };
                return Err(match nxu::verify(bytes, base, &measure) {
                    Ok(v) => AddError::TooStrong(strongest(&v)),
                    Err(_) => AddError::Refused(r),
                });
            }
            Err(r) => return Err(AddError::Refused(r)),
        };
        // From here on the index is read and changed; the long check above needs no turn.
        let _turn = my_turn();
        let mut idx = match self.load(model).map_err(AddError::Store)? {
            Some(i) => i,
            None => Index {
                v: INDEX_V,
                model: model.to_string(),
                base_sha256: base.sha256().to_string(),
                active: None,
                generations: Vec::new(),
            },
        };
        let mut unneeded: Vec<String> = Vec::new();
        if idx.base_sha256 != base.sha256() {
            // An empty list belongs to no file any more. Community generations for a file that is gone can never be
            // applied again, and their items are still installed. Own training is the person's work: it stays.
            let only_items = idx.generations.iter().all(|g| g.hub.is_some());
            if !idx.generations.is_empty() && !(hub.is_some() && only_items) {
                return Err(AddError::OtherFile);
            }
            unneeded.extend(idx.generations.drain(..).map(|g| g.file));
            idx.active = None;
            idx.base_sha256 = base.sha256().to_string();
        }
        if idx.get(&v.update_id).is_some() {
            return Err(AddError::Known);
        }
        let hub = hub.map(|mut h| {
            unneeded.extend(idx.drop_hub(&h.manifest));
            h.previous.clone_from(&idx.active);
            // At most the limit: the check above refused anything stronger.
            h.strongest_milli = ((strongest(&v) * 1000.0).round() as u32).min(h.max_rel_norm_milli);
            h
        });
        if idx.generations.len() >= MAX_GENERATIONS {
            return Err(AddError::TooMany);
        }
        // Growth limits: the generations count toward the model's storage.
        let used: u64 = idx.generations.iter().map(|g| g.bytes).sum();
        let need = bytes.len() as u64;
        if let Some(max) = limits.max_storage_bytes {
            if used.saturating_add(need) > max {
                return Err(AddError::StorageCap);
            }
        }
        let dir = self.model_dir(model).map_err(AddError::Store)?;
        Self::no_link(&self.root).map_err(AddError::Store)?;
        fs::create_dir_all(&dir)
            .map_err(|_| AddError::Store("the generations folder could not be created".into()))?;
        Self::no_link(&dir).map_err(AddError::Store)?;
        limits
            .check_free(need, free_disk_bytes(&dir))
            .map_err(AddError::NoSpace)?;
        let file = file_name(&v.update_id);
        let path = dir.join(&file);
        Self::no_link(&path).map_err(AddError::Store)?;
        // A stale copy with the same name (from an earlier failed add) is replaced only if it is not indexed.
        let _ = fs::remove_file(&path);
        nxu::write_update_file(&path, bytes).map_err(AddError::Store)?;
        let g = Generation {
            update_id: v.update_id.clone(),
            file,
            parent: v.manifest.parent.clone(),
            signer: nxu::key_id(&v.manifest.peer),
            rank: v.manifest.rank,
            targets: v.manifest.targets.len(),
            dp_epsilon_milli: v.manifest.stats.dp_epsilon_milli,
            issued_at: v.manifest.issued_at,
            expires_at: v.manifest.expires_at,
            added_at: now,
            bytes: need,
            source,
            hub,
        };
        idx.generations.push(g.clone());
        if enable {
            idx.active = Some(g.update_id.clone());
        }
        if let Err(e) = self.save(&idx) {
            let _ = fs::remove_file(&path);
            return Err(AddError::Store(e));
        }
        unneeded.retain(|f| *f != g.file);
        self.forget(model, &unneeded);
        Ok(g)
    }

    /// Enables one generation (`Some(id)`, full id or a unique prefix of at
    /// least 8 hex) or none (`None`). Returns the enabled full id.
    pub fn set_active(&self, model: &str, id: Option<&str>) -> Result<Option<String>, String> {
        let _turn = my_turn();
        let mut idx = self.load(model)?.ok_or("this model has no generations")?;
        idx.active = match id {
            Some(raw) => Some(resolve_id(&idx, raw)?),
            None => None,
        };
        self.save(&idx)?;
        Ok(idx.active)
    }

    /// Deletes one generation and its file.
    ///
    /// Refuses the enabled generation (disable it first) and a generation
    /// another stored generation names as its parent (delete the child first),
    /// so the provenance chain never silently loses a link.
    pub fn delete(&self, model: &str, id: &str) -> Result<String, String> {
        let _turn = my_turn();
        let mut idx = self.load(model)?.ok_or("this model has no generations")?;
        let full = resolve_id(&idx, id)?;
        if idx.active.as_deref() == Some(full.as_str()) {
            return Err("that generation is enabled; disable it first".into());
        }
        if idx
            .generations
            .iter()
            .any(|g| g.parent.as_deref() == Some(full.as_str()))
        {
            return Err(
                "another generation was trained from this one; delete that one first".into(),
            );
        }
        idx.generations.retain(|g| g.update_id != full);
        // The index is saved first, so it never lists a file that is gone.
        self.save(&idx)?;
        self.forget(model, &[file_name(&full)]);
        Ok(full)
    }

    /// The provenance chain from `id` back through stored parents (newest
    /// first). Stops at a missing parent, a loop, or 64 links.
    pub fn chain(&self, model: &str, id: &str) -> Result<Vec<ChainLink>, String> {
        let idx = self.load(model)?.ok_or("this model has no generations")?;
        let mut cur = Some(resolve_id(&idx, id)?);
        let mut out: Vec<ChainLink> = Vec::new();
        while let Some(c) = cur {
            if out.len() >= MAX_GENERATIONS || out.iter().any(|l| l.update_id == c) {
                break;
            }
            match idx.get(&c) {
                Some(g) => {
                    out.push(ChainLink {
                        update_id: c.clone(),
                        present: true,
                    });
                    cur = g.parent.clone();
                }
                None => {
                    out.push(ChainLink {
                        update_id: c,
                        present: false,
                    });
                    cur = None;
                }
            }
        }
        Ok(out)
    }

    /// Reads the enabled generation of `model`, re-checking it: the base
    /// digest must match the index and the bytes must hash to the stored id.
    /// Returns the generation and its bytes; the caller then runs the full
    /// verifier with [`Self::load_policy`] before using any value.
    ///
    /// # Errors
    /// A changed base, a changed or missing file, or a broken index. Nothing
    /// is applied in those cases (fail closed).
    pub fn active_bytes(
        &self,
        model: &str,
        base_sha256: &str,
    ) -> Result<Option<(Generation, Vec<u8>)>, String> {
        let Some(idx) = self.load(model)? else {
            return Ok(None);
        };
        let Some(active) = idx.active.clone() else {
            return Ok(None);
        };
        if idx.base_sha256 != base_sha256 {
            return Err(
                "base_changed: the model file is not the one its generations were made for".into(),
            );
        }
        let g = idx
            .get(&active)
            .cloned()
            .ok_or("the generations index is invalid")?;
        let p = self.model_dir(model)?.join(&g.file);
        Self::no_link(&p)?;
        let bytes = nxu::read_update_file(&p, Self::load_policy(&g).max_update_bytes)
            .map_err(|r| format!("generation_unreadable: {}", r.code()))?;
        // SECURITY: the stored copy must be byte-for-byte the update that was verified (CWE-353, CWE-494).
        if nxu::sha256_hex(&bytes) != g.update_id {
            return Err("hash_mismatch: the stored generation file was changed".into());
        }
        Ok(Some((g, bytes)))
    }

    /// The bytes of any stored generation by its full id, hash-pinned like [`Self::active_bytes`] (used to decode
    /// `.nxz` round deltas against an update this node holds). The caller still verifies what it builds from them.
    ///
    /// # Errors
    /// Unknown id, a link, an unreadable file, or a hash mismatch.
    pub fn generation_bytes(&self, model: &str, update_id: &str) -> Result<Vec<u8>, String> {
        let idx = self.load(model)?.ok_or("this model has no generations")?;
        let g = idx.get(update_id).ok_or("unknown generation")?;
        let p = self.model_dir(model)?.join(&g.file);
        Self::no_link(&p)?;
        let bytes = nxu::read_update_file(&p, Self::load_policy(g).max_update_bytes)
            .map_err(|r| r.code().to_string())?;
        // SECURITY: same hash pin as on load (CWE-353).
        if nxu::sha256_hex(&bytes) != g.update_id {
            return Err("hash_mismatch".into());
        }
        Ok(bytes)
    }

    /// The verify policy for re-checking a stored generation: the time is the
    /// moment it was added, so a generation keeps loading after its network
    /// validity window ends (its bytes are pinned by hash), while the
    /// signature, base binding and value checks all run again. A generation
    /// from a community item keeps the strength limit it was added with, and
    /// the wider size and rank limits of such items.
    pub fn load_policy(g: &Generation) -> VerifyPolicy {
        policy_for(g.hub.as_ref(), g.added_at)
    }

    /// Model names that have a store folder with a readable index (at most 256).
    pub fn models(&self) -> Vec<Index> {
        let mut out = Vec::new();
        if Self::no_link(&self.root).is_err() {
            return out;
        }
        let Ok(rd) = fs::read_dir(&self.root) else {
            return out;
        };
        for e in rd.flatten().take(256) {
            let p = e.path().join("index.json");
            let Ok(m) = fs::symlink_metadata(&p) else {
                continue;
            };
            if !m.is_file() || m.len() > MAX_INDEX_BYTES {
                continue;
            }
            let Ok(raw) = fs::read(&p) else { continue };
            let Ok(idx) = serde_json::from_slice::<Index>(&raw) else {
                continue;
            };
            // Only indexes that sit in the folder their own name hashes to, and pass every check.
            if self.model_dir(&idx.model).ok().as_deref() == Some(e.path().as_path())
                && idx.check(&idx.model).is_ok()
            {
                out.push(idx);
            }
        }
        out.sort_by(|a, b| a.model.cmp(&b.model));
        out
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::media_signing::SigningKey;
    use crate::native_io::{encode, write_streaming, Dt, PlannedTensor};
    use crate::nxu::{AdapterTensor, BaseRef, SafetensorsBase, SignRequest, Stats};

    const NOW: i64 = 1_800_000_000;
    const OUT: usize = 8;
    const INP: usize = 6;
    const T: [&str; 2] = [
        "model.layers.0.self_attn.q_proj.weight",
        "model.layers.0.mlp.down_proj.weight",
    ];

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nexus_gens_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn base(d: &Path, fill: f32) -> (PathBuf, SafetensorsBase) {
        let p = d.join(format!("base-{fill}.safetensors"));
        let plan: Vec<PlannedTensor> = T
            .iter()
            .map(|n| PlannedTensor {
                name: n.to_string(),
                dtype: Dt::F32,
                shape: vec![OUT, INP],
            })
            .collect();
        write_streaming(&p, &[], &plan, 1 << 20, |_, _| {
            Ok(encode(Dt::F32, &[fill; OUT * INP]))
        })
        .unwrap();
        let b = SafetensorsBase::open(&p, None, Some("llama".into())).unwrap();
        (p, b)
    }

    fn update(k: &SigningKey, b: &SafetensorsBase, seed: u32, parent: Option<String>) -> Vec<u8> {
        let mut t = Vec::new();
        for (j, name) in T.iter().enumerate() {
            let stem = name.strip_suffix(".weight").unwrap();
            let a: Vec<f32> = (0..2 * INP)
                .map(|i| (((i as u32 + seed + j as u32) % 5) as f32 - 2.0) * 0.01)
                .collect();
            let bb: Vec<f32> = (0..OUT * 2)
                .map(|i| (((i as u32 * 3 + seed) % 3) as f32 - 1.0) * 0.01)
                .collect();
            t.push(AdapterTensor {
                name: format!("{stem}.lora_A.weight"),
                dtype: Dt::F32,
                shape: vec![2, INP],
                data: encode(Dt::F32, &a),
            });
            t.push(AdapterTensor {
                name: format!("{stem}.lora_B.weight"),
                dtype: Dt::F32,
                shape: vec![OUT, 2],
                data: encode(Dt::F32, &bb),
            });
        }
        let req = SignRequest {
            base: BaseRef {
                sha256: b.sha256().to_string(),
                arch: "llama".into(),
                params: (2 * OUT * INP) as u64,
            },
            alpha_milli: 4000,
            parent,
            stats: Stats {
                rows: 10 + seed as u64,
                steps: 5,
                dp_epsilon_milli: Some(3000),
                clip_norm_milli: 1000,
            },
            issued_at: NOW,
            lifetime_s: 86_400,
        };
        nxu::build_update(k, &t, &req).unwrap()
    }

    fn no_caps() -> GrowthLimits {
        GrowthLimits {
            max_parameters: None,
            max_storage_bytes: None,
            min_free_disk_bytes: 0,
        }
    }

    #[test]
    fn generations_add_enable_chain_and_delete_without_touching_the_base() {
        let d = tmp("life");
        let (bp, b) = base(&d, 1.0);
        let base_hash = nxu::sha256_hex(&fs::read(&bp).unwrap());
        let k = SigningKey::load_or_create_at(&d.join("k.pk8")).unwrap();
        let s = Store::at(d.join("store"));
        assert!(s.load("tiny").unwrap().is_none());
        assert!(s.active_bytes("tiny", b.sha256()).unwrap().is_none());

        let u1 = update(&k, &b, 1, None);
        let g1 = s
            .add("tiny", &b, &u1, Source::Job, false, &no_caps(), NOW)
            .unwrap();
        let u2 = update(&k, &b, 2, Some(g1.update_id.clone()));
        let g2 = s
            .add("tiny", &b, &u2, Source::Passive, true, &no_caps(), NOW + 1)
            .unwrap();
        assert_eq!(g2.parent.as_deref(), Some(g1.update_id.as_str()));
        assert_eq!(g2.dp_epsilon_milli, Some(3000));
        // Duplicates are refused.
        assert!(s
            .add("tiny", &b, &u1, Source::File, false, &no_caps(), NOW)
            .unwrap_err()
            .contains("already"));

        // The enabled generation loads, pinned to its hash, and verifies again at its add time.
        let (g, bytes) = s.active_bytes("tiny", b.sha256()).unwrap().unwrap();
        assert_eq!(g.update_id, g2.update_id);
        assert_eq!(bytes, u2);
        let mut late = Store::load_policy(&g);
        assert_eq!(late.now, NOW + 1);
        nxu::verify(&bytes, &b, &late).unwrap();
        late.now = NOW + 90 * 86_400;
        assert!(
            nxu::verify(&bytes, &b, &late).is_err(),
            "the network window alone would refuse it"
        );

        // Provenance chain newest first.
        let ch = s.chain("tiny", &g2.update_id[..12]).unwrap();
        assert_eq!(
            ch.iter()
                .map(|l| (l.update_id.as_str(), l.present))
                .collect::<Vec<_>>(),
            vec![(g2.update_id.as_str(), true), (g1.update_id.as_str(), true)]
        );

        // Delete rules: not the enabled one, not a parent with a stored child.
        assert!(s
            .delete("tiny", &g2.update_id)
            .unwrap_err()
            .contains("enabled"));
        assert!(s
            .delete("tiny", &g1.update_id)
            .unwrap_err()
            .contains("trained from this one"));
        assert_eq!(
            s.set_active("tiny", Some(&g1.update_id[..8])).unwrap(),
            Some(g1.update_id.clone())
        );
        s.delete("tiny", &g2.update_id).unwrap();
        s.set_active("tiny", None).unwrap();
        assert!(
            s.active_bytes("tiny", b.sha256()).unwrap().is_none(),
            "disabled loads nothing"
        );
        s.delete("tiny", &g1.update_id).unwrap();
        assert!(s.load("tiny").unwrap().unwrap().generations.is_empty());
        let left: Vec<_> = fs::read_dir(s.model_dir("tiny").unwrap())
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(
            left,
            vec![std::ffi::OsString::from("index.json")],
            "files go with their entries"
        );

        // The base file was never written.
        assert_eq!(nxu::sha256_hex(&fs::read(&bp).unwrap()), base_hash);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn tampering_a_changed_base_and_bad_input_are_refused() {
        let d = tmp("tamper");
        let (_, b) = base(&d, 1.0);
        let (_, other) = base(&d, 2.0);
        let k = SigningKey::load_or_create_at(&d.join("k.pk8")).unwrap();
        let s = Store::at(d.join("store"));
        // An update for another base is refused by the verifier.
        let foreign = update(&k, &other, 1, None);
        assert!(s
            .add("tiny", &b, &foreign, Source::File, true, &no_caps(), NOW)
            .unwrap_err()
            .contains("wrong_base"));
        let u = update(&k, &b, 1, None);
        let g = s
            .add("tiny", &b, &u, Source::File, true, &no_caps(), NOW)
            .unwrap();

        // The model file changed: nothing is applied and nothing new is added.
        assert!(s
            .active_bytes("tiny", other.sha256())
            .unwrap_err()
            .starts_with("base_changed"));
        let u_other = update(&k, &other, 3, None);
        assert!(s
            .add(
                "tiny",
                &other,
                &u_other,
                Source::File,
                false,
                &no_caps(),
                NOW
            )
            .unwrap_err()
            .contains("model file changed"));

        // A flipped byte in the stored copy is caught by the hash pin.
        let p = s.model_dir("tiny").unwrap().join(&g.file);
        let mut raw = fs::read(&p).unwrap();
        let n = raw.len();
        raw[n - 1] ^= 1;
        fs::remove_file(&p).unwrap();
        fs::write(&p, &raw).unwrap();
        assert!(s
            .active_bytes("tiny", b.sha256())
            .unwrap_err()
            .starts_with("hash_mismatch"));

        // A hand-edited index (unknown key, path in a file name) is refused.
        let ip = s.model_dir("tiny").unwrap().join("index.json");
        let good = fs::read_to_string(&ip).unwrap();
        fs::write(&ip, good.replacen("\"v\": 1", "\"v\": 1, \"x\": 1", 1)).unwrap();
        assert!(s.load("tiny").unwrap_err().contains("invalid"));
        fs::write(&ip, good.replace(&g.file, "../../evil.nxu")).unwrap();
        assert!(s.load("tiny").unwrap_err().contains("file name"));
        fs::write(&ip, &good).unwrap();
        assert!(s.load("tiny").unwrap().is_some());

        // Unsafe model names and ids never become paths.
        for bad in ["../x", "a/b", "", "c:\\x"] {
            assert!(s.load(bad).is_err(), "{bad}");
        }
        assert!(s.set_active("tiny", Some("../../")).is_err());
        assert!(s.set_active("tiny", Some("abc")).is_err(), "too short");
        let _ = fs::remove_dir_all(&d);
    }

    /// An update whose strongest layer change is far above the usual 5 percent but below half.
    fn strong_update(k: &SigningKey, b: &SafetensorsBase, value: f32) -> Vec<u8> {
        let mut t = Vec::new();
        for name in T {
            let stem = name.strip_suffix(".weight").unwrap();
            t.push(AdapterTensor {
                name: format!("{stem}.lora_A.weight"),
                dtype: Dt::F32,
                shape: vec![1, INP],
                data: encode(Dt::F32, &[1.0; INP]),
            });
            t.push(AdapterTensor {
                name: format!("{stem}.lora_B.weight"),
                dtype: Dt::F32,
                shape: vec![OUT, 1],
                data: encode(Dt::F32, &[value; OUT]),
            });
        }
        let req = SignRequest {
            base: BaseRef {
                sha256: b.sha256().to_string(),
                arch: "llama".into(),
                params: (2 * OUT * INP) as u64,
            },
            alpha_milli: 1000,
            parent: None,
            stats: Stats {
                rows: 0,
                steps: 0,
                dp_epsilon_milli: None,
                clip_norm_milli: 0,
            },
            issued_at: NOW,
            lifetime_s: 86_400,
        };
        nxu::build_update(k, &t, &req).unwrap()
    }

    const CID: &str = "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy";

    #[test]
    fn a_community_adapter_may_change_more_but_is_bounded_and_stays_marked() {
        let d = tmp("hub");
        // Every weight of the base is 1, so a change of `value` in every weight is `value` of the layer's size.
        let (_, b) = base(&d, 1.0);
        let k = SigningKey::load_or_create_at(&d.join("k.pk8")).unwrap();
        let s = Store::at(d.join("store"));
        let strong = strong_update(&k, &b, 0.3);
        // As an ordinary update it is refused; as an item the person chose it is stored, with its strength told.
        assert!(s
            .add("tiny", &b, &strong, Source::File, true, &no_caps(), NOW)
            .unwrap_err()
            .contains("norm_too_large"));
        let g = s
            .add_hub("tiny", &b, &strong, CID, &no_caps(), NOW)
            .unwrap();
        let mark = g.hub.clone().unwrap();
        assert_eq!(
            (mark.manifest.as_str(), mark.strongest_milli, mark.previous),
            (CID, 300, None)
        );
        assert_eq!(g.source, Source::File);

        // It is checked with its own limit again at every load, and only that one is wider.
        let (back, bytes) = s.active_bytes("tiny", b.sha256()).unwrap().unwrap();
        assert_eq!(back, g);
        assert_eq!(Store::load_policy(&back).max_rel_norm, 0.5);
        nxu::verify(&bytes, &b, &Store::load_policy(&back)).unwrap();
        let plain = s
            .add(
                "tiny",
                &b,
                &update(&k, &b, 1, None),
                Source::Job,
                false,
                &no_caps(),
                NOW,
            )
            .unwrap();
        assert_eq!(plain.hub, None);
        assert_eq!(
            Store::load_policy(&plain).max_rel_norm,
            nxu::DEFAULT_MAX_REL_NORM
        );

        // More than half of a layer is refused for an item as well, and the person is told how strong it is. The one
        // that is in use stays.
        let before = s.load("tiny").unwrap();
        for (value, code) in [(0.6, "too_strong:60"), (0.501, "too_strong:51")] {
            let u = strong_update(&k, &b, value);
            let e = s.add_hub("tiny", &b, &u, CID, &no_caps(), NOW);
            assert_eq!(e.unwrap_err(), code);
        }
        let mut damaged = strong.clone();
        let n = damaged.len();
        damaged[n - 1] ^= 1;
        assert_eq!(
            s.add_hub("tiny", &b, &damaged, CID, &no_caps(), NOW),
            Err("update_refused:body_hash_mismatch".into())
        );
        for bad in ["", "bafkrei", "../x"] {
            assert_eq!(
                s.add_hub("tiny", &b, &strong, bad, &no_caps(), NOW),
                Err("bad_cid".into())
            );
        }
        assert_eq!(s.load("tiny").unwrap(), before);

        // The index of a model without community items looks as it always did (older builds keep reading it).
        s.set_active("tiny", None).unwrap();
        let ip = s.model_dir("tiny").unwrap().join("index.json");
        let with = fs::read_to_string(&ip).unwrap();
        assert!(with.contains("\"hub\""));
        // SECURITY: an edited index cannot raise the limit or carry another text as the item.
        for (from, to) in [
            ("\"max_rel_norm_milli\": 500", "\"max_rel_norm_milli\": 501"),
            ("\"max_rel_norm_milli\": 500", "\"max_rel_norm_milli\": 0"),
            ("\"strongest_milli\": 300", "\"strongest_milli\": 501"),
            (
                "\"strongest_milli\": 300",
                "\"strongest_milli\": 300, \"previous\": \"../x\"",
            ),
            (CID, "bafkrei"),
            (
                CID,
                "../kreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy",
            ),
        ] {
            assert!(with.contains(from));
            fs::write(&ip, with.replace(from, to)).unwrap();
            assert!(
                s.load("tiny").unwrap_err().contains("community item"),
                "{to}"
            );
        }
        fs::write(&ip, &with).unwrap();
        s.delete("tiny", &g.update_id).unwrap();
        assert!(!fs::read_to_string(&ip).unwrap().contains("hub"));
        let _ = fs::remove_dir_all(&d);
    }

    /// The same address with another last letter: a second item.
    const CID2: &str = "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52za";

    /// Stopping an item brings back what the model used before it, also when several were used one after the other.
    #[test]
    fn stopping_an_item_brings_back_what_was_enabled_before() {
        let d = tmp("hubstop");
        let (_, b) = base(&d, 1.0);
        let k = SigningKey::load_or_create_at(&d.join("k.pk8")).unwrap();
        let s = Store::at(d.join("store"));
        let active = || s.load("tiny").unwrap().unwrap().active;
        let files = || {
            let mut v: Vec<_> = fs::read_dir(s.model_dir("tiny").unwrap())
                .unwrap()
                .flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| n.starts_with("gen-"))
                .collect();
            v.sort();
            v
        };
        let hub = |cid: &str, value: f32| {
            let u = strong_update(&k, &b, value);
            s.add_hub("tiny", &b, &u, cid, &no_caps(), NOW).unwrap()
        };
        assert_eq!(s.remove_hub("tiny", CID), Ok(None), "nothing is stored yet");
        let own = update(&k, &b, 1, None);
        let own = s
            .add("tiny", &b, &own, Source::Job, true, &no_caps(), NOW)
            .unwrap()
            .update_id;
        let one = hub(CID, 0.1);
        let two = hub(CID2, 0.2);
        assert_eq!(active(), Some(two.update_id.clone()));
        assert_eq!(two.hub.unwrap().previous, Some(one.update_id.clone()));
        // The item under the enabled one goes: the enabled one stays, and would now go back to the own training.
        assert_eq!(s.remove_hub("tiny", CID), Ok(Some(one.update_id)));
        assert_eq!(active(), Some(two.update_id.clone()));
        assert_eq!(s.remove_hub("tiny", CID2), Ok(Some(two.update_id)));
        assert_eq!(active(), Some(own.clone()));
        assert_eq!(files(), [file_name(&own)]);
        assert_eq!(s.remove_hub("tiny", CID2), Ok(None));

        // Using an item again replaces what was made from it, and still knows what was there before it.
        let first = hub(CID, 0.1).update_id;
        let again = hub(CID, 0.11);
        assert_ne!(first, again.update_id);
        assert_eq!(again.hub.unwrap().previous, Some(own.clone()));
        assert_eq!(files().len(), 2);
        // Switched off in between: the item does not come back on its own.
        s.set_active("tiny", None).unwrap();
        assert_eq!(s.remove_hub("tiny", CID), Ok(Some(again.update_id)));
        assert_eq!(active(), None);

        // An update was trained from the item's generation: it stays in the list, switched off, for the chain.
        let base_of = hub(CID, 0.1).update_id;
        let child = update(&k, &b, 7, Some(base_of.clone()));
        s.add("tiny", &b, &child, Source::Job, false, &no_caps(), NOW)
            .unwrap();
        assert_eq!(s.remove_hub("tiny", CID), Ok(Some(base_of.clone())));
        let idx = s.load("tiny").unwrap().unwrap();
        assert_eq!(idx.active, None);
        assert_eq!(idx.hub(CID).unwrap().update_id, base_of);
        // Used again: the enabled one is the item's generation, not the one that stayed for the chain.
        let new = hub(CID, 0.12).update_id;
        let idx = s.load("tiny").unwrap().unwrap();
        assert_eq!(idx.hub(CID).unwrap().update_id, new);
        let _ = fs::remove_dir_all(&d);
    }

    /// A model file that was replaced: items are fitted to the new file, own training is never thrown away, and an empty
    /// list belongs to no file.
    #[test]
    fn a_replaced_model_file_takes_items_again_but_keeps_own_training_safe() {
        let d = tmp("hubfile");
        let (_, old) = base(&d, 1.0);
        let (_, new) = base(&d, 2.0);
        let k = SigningKey::load_or_create_at(&d.join("k.pk8")).unwrap();
        let s = Store::at(d.join("store"));
        let hub = |b: &SafetensorsBase, cid: &str| {
            // Another strength for the other item, because two equal updates are one update.
            let value = if cid == CID { 0.1 } else { 0.2 };
            s.add_hub(
                "tiny",
                b,
                &strong_update(&k, b, value),
                cid,
                &no_caps(),
                NOW,
            )
        };
        hub(&old, CID).unwrap();
        hub(&old, CID2).unwrap();
        let g = hub(&new, CID).unwrap();
        let idx = s.load("tiny").unwrap().unwrap();
        assert_eq!(idx.base_sha256, new.sha256());
        assert_eq!(idx.generations, std::slice::from_ref(&g));
        assert_eq!(
            g.hub.unwrap().previous,
            None,
            "nothing for the old file is kept"
        );

        // Own training for the new file: a community adapter for another file must not remove it.
        let own = update(&k, &new, 1, None);
        let own = s
            .add("tiny", &new, &own, Source::Job, false, &no_caps(), NOW)
            .unwrap();
        assert_eq!(hub(&old, CID).unwrap_err(), "stale_adapters");
        // An ordinary update for another file is refused as before, also when only items are stored.
        s.delete("tiny", &own.update_id).unwrap();
        let other = update(&k, &old, 2, None);
        let add = || s.add("tiny", &old, &other, Source::File, false, &no_caps(), NOW);
        assert!(add().unwrap_err().contains("model file changed"));
        // Once nothing is left, the list belongs to no file (it used to stay bound to the old one for good).
        s.remove_hub("tiny", CID).unwrap();
        assert!(s.load("tiny").unwrap().unwrap().generations.is_empty());
        add().unwrap();
        assert_eq!(
            s.load("tiny").unwrap().unwrap().base_sha256,
            old.sha256().to_string()
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_full_store_or_disk_is_said_in_one_code() {
        let d = tmp("hubroom");
        let (_, b) = base(&d, 1.0);
        let k = SigningKey::load_or_create_at(&d.join("k.pk8")).unwrap();
        let s = Store::at(d.join("store"));
        let u = strong_update(&k, &b, 0.1);
        let mut small = no_caps();
        small.max_storage_bytes = Some(u.len() as u64 - 1);
        let mut full = no_caps();
        full.min_free_disk_bytes = u64::MAX;
        for limits in [&small, &full] {
            let r = s.add_hub("tiny", &b, &u, CID, limits, NOW);
            assert_eq!(r, Err("no_room".into()));
        }
        // The room of the generation that is replaced counts as free.
        small.max_storage_bytes = Some(u.len() as u64 + 8);
        s.add_hub("tiny", &b, &u, CID, &small, NOW).unwrap();
        let again = strong_update(&k, &b, 0.12);
        s.add_hub("tiny", &b, &again, CID, &small, NOW).unwrap();
        assert_eq!(
            s.add_hub("tiny", &b, &u, CID2, &small, NOW),
            Err("no_room".into())
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn only_a_community_adapter_may_have_a_rank_above_64() {
        let d = tmp("hubrank");
        let (_, b) = base(&d, 1.0);
        let k = SigningKey::load_or_create_at(&d.join("k.pk8")).unwrap();
        let s = Store::at(d.join("store"));
        let stem = T[0].strip_suffix(".weight").unwrap();
        let (r, small) = (65usize, 1.0e-3f32);
        let t = [
            AdapterTensor {
                name: format!("{stem}.lora_A.weight"),
                dtype: Dt::F32,
                shape: vec![r, INP],
                data: encode(Dt::F32, &vec![small; r * INP]),
            },
            AdapterTensor {
                name: format!("{stem}.lora_B.weight"),
                dtype: Dt::F32,
                shape: vec![OUT, r],
                data: encode(Dt::F32, &vec![small; OUT * r]),
            },
        ];
        let req = SignRequest {
            base: BaseRef {
                sha256: b.sha256().to_string(),
                arch: "llama".into(),
                params: (2 * OUT * INP) as u64,
            },
            alpha_milli: 1000,
            parent: None,
            stats: Stats {
                rows: 0,
                steps: 0,
                dp_epsilon_milli: None,
                clip_norm_milli: 0,
            },
            issued_at: NOW,
            lifetime_s: 86_400,
        };
        let f = nxu::build_update_ranked(&k, &t, &req, MAX_HUB_RANK).unwrap();
        assert!(s
            .add("tiny", &b, &f, Source::File, true, &no_caps(), NOW)
            .unwrap_err()
            .contains("manifest_invalid"));
        let g = s.add_hub("tiny", &b, &f, CID, &no_caps(), NOW).unwrap();
        assert_eq!(g.rank, 65);
        let (g, bytes) = s.active_bytes("tiny", b.sha256()).unwrap().unwrap();
        nxu::verify(&bytes, &b, &Store::load_policy(&g)).unwrap();
        assert_eq!(s.generation_bytes("tiny", &g.update_id).unwrap(), f);
        assert_eq!(
            Store::load_policy(&g).max_update_bytes,
            MAX_HUB_UPDATE_BYTES
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_community_mark_needs_a_real_manifest_address() {
        assert!(HubOrigin::new(CID).is_ok());
        for bad in [
            "",
            "bafkrei",
            // Another CID form (dag-pb), upper case, a character outside base32, one character too many.
            "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
            "BAFKREIGH2AKISCAILDCQABSYG3DFR6CHU3FGPREGIYMSCK7E7AQA4S52ZY",
            "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s5201",
            "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zya",
        ] {
            assert_eq!(HubOrigin::new(bad).unwrap_err(), "bad_cid", "{bad}");
        }
    }

    #[test]
    fn growth_storage_cap_and_count_limit_bound_the_store() {
        let d = tmp("caps");
        let (_, b) = base(&d, 1.0);
        let k = SigningKey::load_or_create_at(&d.join("k.pk8")).unwrap();
        let s = Store::at(d.join("store"));
        let u = update(&k, &b, 1, None);
        let tight = GrowthLimits {
            max_storage_bytes: Some(u.len() as u64 - 1),
            ..no_caps()
        };
        assert!(s
            .add("tiny", &b, &u, Source::File, false, &tight, NOW)
            .unwrap_err()
            .contains("storage cap"));
        assert!(
            s.load("tiny").unwrap().is_none(),
            "nothing written when refused"
        );
        let floor = GrowthLimits {
            min_free_disk_bytes: u64::MAX / 2,
            ..no_caps()
        };
        assert!(s
            .add("tiny", &b, &u, Source::File, false, &floor, NOW)
            .is_err());
        for i in 0..MAX_GENERATIONS as u32 {
            s.add(
                "tiny",
                &b,
                &update(&k, &b, 100 + i, None),
                Source::File,
                false,
                &no_caps(),
                NOW,
            )
            .unwrap();
        }
        let e = s
            .add(
                "tiny",
                &b,
                &update(&k, &b, 9999, None),
                Source::File,
                false,
                &no_caps(),
                NOW,
            )
            .unwrap_err();
        assert!(e.contains("at most"), "{e}");
        assert_eq!(s.models().len(), 1);
        let _ = fs::remove_dir_all(&d);
    }
}
