// =============================================================================
// File: crates/nexus-runtime/src/direct_load.rs
// Purpose: Runtime side of direct model loading (`NFL-1`, owner request 2026-11-30): NEXUS runs GGUF files,
//          installed Ollama and LM Studio models and Hugging Face safetensors checkpoints in-process, with no
//          `.nxm` conversion step and no Ollama / llama.cpp process. This file holds the machine-wide setting
//          (on/off, transcode policy, RAM cap), resolves model specs and server model names to sources, and lists
//          the models that can be loaded this way.
// Inputs: model paths and specs from the CLI (operator), server model names (HTTP clients, untrusted), the
//         settings file `<models_dir>/direct-load.json` and `NEXUS_DIRECT_*` environment variables.
// Outputs: `NexusFile`s built by `nexus_ollama::direct`; listings of loadable models (names, sizes, kinds; no
//          absolute paths).
// Trust boundaries: HTTP model names never become paths: a name (or a path a client sends as a name) is only
//                   compared, as text, with the entries that the runtime listed itself (CWE-22, CWE-73). Every
//                   model file is untrusted and parsed by the bounds-checked readers in `nexus-ollama`.
// Security controls:
//   - CWE-22 / CWE-73: name -> source only through listings; folder entries canonicalised inside the models dir.
//   - CWE-203 / CWE-918: text of a client never reaches the file system, and every refusal reads the same, so a
//     caller learns nothing about other files and cannot make the runtime contact another computer.
//   - CWE-400: optional RAM cap for transcoded tensors; listings capped at `MAX_LISTED`.
//   - CWE-20: settings parsed strictly (`deny_unknown_fields`), policy allow-listed, network folders refused.
//   - CWE-306: changing the setting is a management route (see `server.rs` `MANAGEMENT_PREFIXES`).
//   - CWE-200 / CWE-532: listings and messages carry names and sizes, never absolute paths. Only the setting
//     itself names the extra folders; reading it is a management route too (`MANAGEMENT_READ_EXACT`).
// Dependencies: `nexus-ollama` (readers, direct loader, store listings), `serde`.
// =============================================================================

use crate::error::{Result, RuntimeError};
use nexus_ollama::{DirectLoadOptions, NexusFile, QuantPolicy};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};

/// Upper bound on listed models (CWE-400).
pub const MAX_LISTED: usize = 2_000;
/// Settings file name inside the models folder.
pub const SETTINGS_FILE: &str = "direct-load.json";

/// The machine-wide direct-load setting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectLoadSettings {
    /// Load GGUF / safetensors / Ollama / LM Studio models directly (default on).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Policy for tensors that are not used as stored: `q8_0` (default), `q4_0` or `f16`. Which types stay as stored
    /// is decided per file (`nexus_ollama::native_weights`).
    #[serde(default = "default_transcode")]
    pub transcode: String,
    /// Most RAM in MiB that the transcoded tensors of a model may take. A GGUF that needs more runs on its stored
    /// blocks where kernels for them exist (BML-12) and is refused otherwise. `None`: the installed memory decides
    /// about running on stored blocks, and no load is refused.
    #[serde(default)]
    pub max_transcoded_mb: Option<u64>,
    /// List installed Ollama models (default on).
    #[serde(default = "default_true")]
    pub ollama: bool,
    /// List LM Studio models (default on).
    #[serde(default = "default_true")]
    pub lmstudio: bool,
    /// Check Ollama blobs against their sha256 digest before loading (default off: reads the whole file).
    #[serde(default)]
    pub verify_ollama_digest: bool,
    /// NFL-6: identity of GGUF / safetensors models: `off` (default), `digest` (sha256 once, cached by size +
    /// mtime, recorded as the source digest) or `verify` (re-read on every load and compared with `<file>.sha256`).
    #[serde(default)]
    pub identity: crate::direct_identity::IdentityMode,
    /// NED-03: user-configured allow-listed model directories (at most 8, each absolute without `..`, no network
    /// folder).
    #[serde(default)]
    pub extra_dirs: Vec<String>,
}

fn default_true() -> bool {
    true
}
fn default_transcode() -> String {
    "q8_0".into()
}

impl Default for DirectLoadSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            transcode: default_transcode(),
            max_transcoded_mb: None,
            ollama: true,
            lmstudio: true,
            verify_ollama_digest: false,
            identity: crate::direct_identity::IdentityMode::Off,
            extra_dirs: Vec::new(),
        }
    }
}

/// True when `path` starts with two slashes or backslashes: a network folder (`\\host\share`, `//host/share`) or a
/// Windows device path (`\\?\`, `\\.\`). Decided on the text alone, the same way on every system.
pub(crate) fn is_network_path(path: &str) -> bool {
    let mut first = path.trim_start().chars();
    let slash = |c: Option<char>| matches!(c, Some('/' | '\\'));
    slash(first.next()) && slash(first.next())
}

impl DirectLoadSettings {
    /// Checks the values (CWE-20, CWE-22): transcode must be `q8_0`, `q4_0` or `f16`; cap >= 1 MiB;
    /// `extra_dirs` has at most 8 absolute paths without `..` or NUL bytes, none of them a network folder.
    pub fn validate(&self) -> std::result::Result<(), String> {
        self.policy()?;
        if self.max_transcoded_mb == Some(0) {
            return Err("max_transcoded_mb must be at least 1 (or null for no cap)".into());
        }
        if self.extra_dirs.len() > 8 {
            return Err("extra_dirs may contain at most 8 folders".into());
        }
        for d in &self.extra_dirs {
            let trimmed = d.trim();
            // SECURITY: checked before anything opens the folder. Windows signs in to a file server by itself, so a
            // network folder would send the person's sign-in answer to a computer named in the setting (CWE-918).
            if is_network_path(trimmed) {
                return Err(format!(
                    "extra_dirs entry '{trimmed}' is a network folder; only folders on this computer can be used"
                ));
            }
            let p = Path::new(trimmed);
            if trimmed.is_empty()
                || trimmed.contains('\0')
                || trimmed.contains("..")
                || !p.is_absolute()
                || p.components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Err(format!(
                    "extra_dirs entry '{trimmed}' must be an absolute path without '..'"
                ));
            }
        }
        Ok(())
    }

    fn policy(&self) -> std::result::Result<QuantPolicy, String> {
        match self.transcode.trim().to_ascii_lowercase().as_str() {
            "q8_0" => Ok(QuantPolicy::Q8_0),
            "q4_0" => Ok(QuantPolicy::Q4_0),
            "f16" => Ok(QuantPolicy::F16),
            other => Err(format!(
                "transcode must be q8_0, q4_0 or f16, not '{other}'"
            )),
        }
    }

    /// Loader options for these settings.
    pub fn options(&self) -> DirectLoadOptions {
        DirectLoadOptions {
            transcode: self.policy().unwrap_or(QuantPolicy::Q8_0),
            zero_copy: true,
            max_transcoded_bytes: self
                .max_transcoded_mb
                .map(|mb| mb.saturating_mul(1024 * 1024)),
            verify_digest: self.verify_ollama_digest,
            // Every load through these settings runs the model, so the measured choice per file applies (BML-1).
            measured_defaults: true,
            // One model's copy may not be larger than what all loaded models share; a larger model runs from its file.
            // The figure depends on the computer and the setting only, so a model gets the same rounding at every
            // start (BML-12).
            copy_limit: crate::residency::ResidencyPolicy::from_env().budget_bytes,
        }
    }

    /// Settings from `NEXUS_DIRECT_LOAD` (on by default; `0`, `off`, `false` or `no` turns it off),
    /// `NEXUS_DIRECT_TRANSCODE` and `NEXUS_DIRECT_MAX_RAM_MB`, over the defaults. Invalid values are ignored with a warning.
    pub fn from_env() -> Self {
        let mut s = Self::default();
        if let Ok(v) = std::env::var("NEXUS_DIRECT_LOAD") {
            s.enabled = !matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "0" | "off" | "false" | "no"
            );
        }
        if let Ok(v) = std::env::var("NEXUS_DIRECT_TRANSCODE") {
            let cand = Self {
                transcode: v,
                ..s.clone()
            };
            match cand.validate() {
                Ok(()) => s = cand,
                Err(e) => eprintln!("[nexus-runtime] warning: NEXUS_DIRECT_TRANSCODE ignored: {e}"),
            }
        }
        if let Ok(v) = std::env::var("NEXUS_DIRECT_IDENTITY") {
            match crate::direct_identity::IdentityMode::parse(&v) {
                Ok(m) => s.identity = m,
                Err(e) => eprintln!("[nexus-runtime] warning: NEXUS_DIRECT_IDENTITY ignored: {e}"),
            }
        }
        if let Ok(v) = std::env::var("NEXUS_DIRECT_MAX_RAM_MB") {
            // A bare number is MiB; other sizes carry their unit, other dimensions are refused (OMS-E4, CWE-1284).
            match nexus_sheet::quantity::whole(&v, "MiB", "MiB", 1, u64::MAX >> 20) {
                Ok(mb) => s.max_transcoded_mb = Some(mb),
                Err(e) => {
                    eprintln!("[nexus-runtime] warning: NEXUS_DIRECT_MAX_RAM_MB ignored: {e}")
                }
            }
        }
        s
    }
}

fn cell() -> &'static RwLock<DirectLoadSettings> {
    static CELL: OnceLock<RwLock<DirectLoadSettings>> = OnceLock::new();
    CELL.get_or_init(|| RwLock::new(DirectLoadSettings::from_env()))
}

/// The current setting.
pub fn settings() -> DirectLoadSettings {
    cell().read().map(|g| g.clone()).unwrap_or_default()
}

/// Replaces the current setting after validating it.
pub fn set_settings(next: DirectLoadSettings) -> std::result::Result<(), String> {
    next.validate()?;
    let mut g = cell()
        .write()
        .map_err(|_| "settings lock poisoned".to_string())?;
    *g = next;
    drop(g);
    invalidate_direct_list_cache();
    Ok(())
}

/// The saved setting in `bytes`, and whether network folders were left out of it. `None` when it is not valid
/// settings JSON.
///
/// A network folder that an older version saved is left out here, so that the person's other choices stay in force
/// instead of the whole file being ignored.
fn parse_saved(bytes: &[u8]) -> Option<(DirectLoadSettings, bool)> {
    let mut s = serde_json::from_slice::<DirectLoadSettings>(bytes).ok()?;
    let saved = s.extra_dirs.len();
    s.extra_dirs.retain(|d| !is_network_path(d));
    let dropped = s.extra_dirs.len() != saved;
    Some((s, dropped))
}

/// Reads `<models_dir>/direct-load.json` when present and makes it the current setting. A malformed file is
/// reported and ignored (the environment/defaults stay in force: fail safe, not silently on a wrong value).
pub fn load_settings_file(models_dir: &Path) {
    let path = models_dir.join(SETTINGS_FILE);
    let Ok(meta) = std::fs::metadata(&path) else {
        return;
    };
    if !meta.is_file() || meta.len() > 64 * 1024 {
        eprintln!("[nexus-runtime] warning: {SETTINGS_FILE} ignored (not a small regular file)");
        return;
    }
    match std::fs::read(&path).ok().and_then(|b| parse_saved(&b)) {
        Some((s, dropped)) => {
            if dropped {
                eprintln!(
                    "[nexus-runtime] warning: network folders in {SETTINGS_FILE} are ignored"
                );
            }
            if let Err(e) = set_settings(s) {
                eprintln!("[nexus-runtime] warning: {SETTINGS_FILE} ignored: {e}");
            }
        }
        None => {
            eprintln!("[nexus-runtime] warning: {SETTINGS_FILE} ignored (not valid settings JSON)")
        }
    }
}

/// Saves `s` to `<models_dir>/direct-load.json` (write to a temp file, then rename).
pub fn save_settings_file(
    models_dir: &Path,
    s: &DirectLoadSettings,
) -> std::result::Result<(), String> {
    let path = models_dir.join(SETTINGS_FILE);
    let tmp = models_dir.join(format!(".{SETTINGS_FILE}.{}.tmp", std::process::id()));
    let bytes = serde_json::to_vec_pretty(s).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, bytes).map_err(|e| format!("could not save the setting: {e}"))?;
    std::fs::rename(&tmp, &path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("could not save the setting: {e}")
    })
}

/// Where a directly loadable model comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectSource {
    /// A `.gguf` file in the models folder.
    Gguf,
    /// A Hugging Face safetensors folder in the models folder.
    Safetensors,
    /// A NEXUS Database model folder (NXDB-60; model.nxdbp + per-block partitions).
    Nxdb,
    /// An installed Ollama model.
    Ollama,
    /// A model in the LM Studio folder.
    Lmstudio,
}

/// One model the runtime can load directly.
#[derive(Debug, Clone, Serialize)]
pub struct DirectModel {
    /// Server model name (letters, digits, `.`, `_`, `-`; usable in `/api/chat`).
    pub name: String,
    pub source: DirectSource,
    /// The name the source uses (`qwen2.5:0.5b`, `publisher/repo/file.gguf`, file or folder name).
    pub label: String,
    pub size_bytes: u64,
    /// Not serialised: absolute paths stay on the machine (CWE-200).
    #[serde(skip)]
    pub path: PathBuf,
    /// LIC-6: the Ollama licence layer text (bounded by the Ollama reader), used only by the opt-in
    /// licence gate. Not serialised.
    #[serde(skip)]
    pub licence_text: Option<String>,
}

/// A server-safe name from a store reference: `/` -> `__`, `:` -> `--`, anything else outside
/// `[A-Za-z0-9._-]` -> `_`.
pub fn slug(prefix: &str, reference: &str) -> String {
    let mut out = String::with_capacity(prefix.len() + reference.len() + 2);
    out.push_str(prefix);
    out.push_str("--");
    for c in reference.chars() {
        match c {
            '/' => out.push_str("__"),
            ':' => out.push_str("--"),
            c if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') => out.push(c),
            _ => out.push('_'),
        }
    }
    out.chars().take(128).collect()
}

/// Every model that can be loaded directly: `.gguf` files and safetensors folders in `models_dir` and up to two
/// folder levels below it, then the extra folders and the Hugging Face cache when they are set up, then installed
/// Ollama and LM Studio models (when the setting lists them). Projector files are left out.
pub fn list_direct_models(models_dir: &Path) -> Vec<DirectModel> {
    let s = settings();
    let mut out = Vec::new();
    if !s.enabled {
        return out;
    }
    scan_root(models_dir, models_dir, None, &mut out);
    // NFL-5, NED-03: extra folders (`NEXUS_DIRECT_DIRS`, path-list syntax, and the setting `extra_dirs`) and the
    // Hugging Face hub cache (`NEXUS_DIRECT_HF_CACHE=1`). Both are opt-in; each root has its own containment check.
    let lmstudio_dir = s
        .lmstudio
        .then(|| nexus_ollama::discover_lmstudio_dir(None))
        .flatten();
    let lmstudio_canon = lmstudio_dir
        .as_deref()
        .and_then(|d| std::fs::canonicalize(d).ok());
    for root in extra_roots() {
        if let Some(ref lm_canon) = lmstudio_canon {
            if std::fs::canonicalize(&root).ok().as_ref() == Some(lm_canon) {
                continue;
            }
        }
        scan_root(&root, &root, Some("dir"), &mut out);
    }
    if let Some(hub) = hf_cache_root() {
        scan_hf_cache(&hub, &mut out);
    }
    // NTI-128: files the desktop downloaded (Discover) or imported (`models.import`) live in the NEXUS library
    // `~/.cache/nexus/models/<area>/<owner>/<name>/`; list them so My Models can load them.
    // PC finding (b) 2026-12-13: after the person moves downloads to another folder, models already in the default
    // folder stay listed (chosen folder first; a name already listed is not repeated).
    for lib in library_roots() {
        let before = out.len();
        scan_library(&lib, &mut out);
        let mut fresh = out.split_off(before);
        fresh.retain(|m| !out.iter().any(|o| o.name == m.name));
        out.extend(fresh);
    }
    // CSH-46: models from the community that the person put to use, served from where they are installed.
    for (name, dir) in crate::share_use::used_model_folders() {
        out.extend(community_models(&name, &dir));
    }
    if s.ollama {
        if let Some(dir) = nexus_ollama::discover_models_dir(None) {
            for m in nexus_ollama::list_ollama_models(&dir).unwrap_or_default() {
                out.push(DirectModel {
                    name: slug("ollama", &m.full_ref),
                    source: DirectSource::Ollama,
                    label: m.full_ref.clone(),
                    size_bytes: m.model_size_bytes,
                    path: m.model_blob_path.clone(),
                    licence_text: m.license.clone(),
                });
            }
        }
    }
    if let Some(dir) = lmstudio_dir {
        for m in nexus_ollama::list_lmstudio_models(&dir).unwrap_or_default() {
            if m.kind == nexus_ollama::LmStudioKind::Projector {
                continue;
            }
            // Shards 2..N of a split set load with shard 1; listing them would offer models that cannot open.
            let fname = m.path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if nexus_ollama::big_model::parse_split_name(fname).is_some_and(|(_, idx, _)| idx != 1)
            {
                continue;
            }
            out.push(DirectModel {
                name: slug("lmstudio", &m.id),
                source: DirectSource::Lmstudio,
                label: m.id.clone(),
                size_bytes: m.size_bytes,
                path: m.path.clone(),
                licence_text: None,
            });
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out.dedup_by(|a, b| a.name == b.name);
    dedup_canonical_paths(&mut out);
    out.truncate(MAX_LISTED);
    out
}

const DIRECT_LIST_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(5);
const DIRECT_LIST_CACHE_MAX_ROOTS: usize = 16;

type DirectListCacheMap =
    std::collections::HashMap<PathBuf, (std::time::Instant, Vec<DirectModel>)>;

fn direct_list_cache() -> &'static std::sync::Mutex<DirectListCacheMap> {
    static CACHE: OnceLock<std::sync::Mutex<DirectListCacheMap>> = OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// Drop cached direct-model directory listings (called after settings updates).
pub fn invalidate_direct_list_cache() {
    if let Ok(mut g) = direct_list_cache().lock() {
        g.clear();
    }
}

/// TTL-cached wrapper around [`list_direct_models`] (`HWOPT-01`, `CCR-1`/`CCR-5`).
/// Avoids repeating full filesystem/Ollama/LM Studio directory scans on every `/health`
/// or `/v1/models` poll; bounded to `16` distinct roots (`CWE-400`).
pub fn list_direct_models_cached(models_dir: &Path) -> Vec<DirectModel> {
    let key = models_dir.to_path_buf();
    let now = std::time::Instant::now();
    if let Ok(g) = direct_list_cache().lock() {
        if let Some((stored_at, items)) = g.get(&key) {
            if now.duration_since(*stored_at) < DIRECT_LIST_CACHE_TTL {
                return items.clone();
            }
        }
    }
    let fresh = list_direct_models(models_dir);
    if let Ok(mut g) = direct_list_cache().lock() {
        if g.len() >= DIRECT_LIST_CACHE_MAX_ROOTS && !g.contains_key(&key) {
            g.clear();
        }
        g.insert(key, (now, fresh.clone()));
    }
    fresh
}

/// Collapses duplicate entries that resolve to the same canonical file path (e.g. when `--models-dir`
/// equals `~/.lmstudio/models`), preferring specialized sources (`Lmstudio`/`Ollama`/`Hf`) over generic
/// `Gguf` folder entries while keeping alias resolution (`lmstudio:<id>`, `ollama:<ref>`) intact.
fn dedup_canonical_paths(models: &mut Vec<DirectModel>) {
    fn source_rank(src: &DirectSource) -> u8 {
        match src {
            DirectSource::Lmstudio | DirectSource::Ollama => 0,
            DirectSource::Nxdb => 1,
            DirectSource::Safetensors => 2,
            DirectSource::Gguf => 3,
        }
    }
    models.sort_by(|a, b| {
        source_rank(&a.source)
            .cmp(&source_rank(&b.source))
            .then_with(|| a.name.cmp(&b.name))
    });
    let mut seen_paths = std::collections::BTreeSet::new();
    models.retain(|m| {
        let canon = std::fs::canonicalize(&m.path).unwrap_or_else(|_| m.path.clone());
        seen_paths.insert(canon)
    });
    models.sort_by(|a, b| a.name.cmp(&b.name));
}

/// Name with an optional source prefix (`dir--<name>`), so extra folders cannot shadow the models folder.
fn prefixed(prefix: Option<&str>, name: &str) -> String {
    match prefix {
        Some(p) => format!("{p}--{name}"),
        None => name.to_string(),
    }
}

/// Lists `.gguf` files and safetensors folders in `dir` and up to [`MAX_SUBFOLDER_DEPTH`] levels below it, keeping
/// only entries that resolve inside `containment`. Shared by the models folder, the extra folders and Hugging Face
/// snapshots.
fn scan_root(dir: &Path, containment: &Path, prefix: Option<&str>, out: &mut Vec<DirectModel>) {
    scan_dir(dir, containment, prefix, "", 0, out);
}

/// How deep [`scan_dir`] looks for `.gguf` files below a root (PC check SL-PC-9, 2026-12-20: files kept in
/// `<publisher>/<model>/` subfolders, the LM Studio layout, were not listed). 2 covers that layout.
const MAX_SUBFOLDER_DEPTH: u8 = 2;

/// [`scan_root`] for one folder. `sub` is the path of `dir` below the root with `__` between folder names
/// (empty at the root); it becomes part of every name found below the root (`<sub>__<stem>`), so files in two
/// subfolders never share a name and top-level names stay as they were.
///
/// Security: depth-capped (`MAX_SUBFOLDER_DEPTH`) and count-capped (`MAX_LISTED`), so a folder link loop or a huge
/// tree cannot make listing unbounded (CWE-400, CWE-835); every entry must still resolve inside `containment`
/// (CWE-59, CWE-22).
/// True when `dir` looks like an Ollama model store root (`manifests/` + `blobs/` subdirectories).
/// Scanning raw `blobs/` creates bogus `dir--blobs__sha256-...` aliases for unreferenced/projector blobs.
fn is_ollama_store(dir: &Path) -> bool {
    dir.join("manifests").is_dir() && dir.join("blobs").is_dir()
}

fn scan_dir(
    dir: &Path,
    containment: &Path,
    prefix: Option<&str>,
    sub: &str,
    depth: u8,
    out: &mut Vec<DirectModel>,
) {
    if depth == 0 && is_ollama_store(dir) {
        return;
    }
    let joined = |name: &str| -> String {
        if sub.is_empty() {
            name.to_string()
        } else {
            format!("{sub}__{name}")
        }
    };
    // SECURITY: entries are listed only when they resolve inside the models folder, so a link to a file elsewhere is
    // neither listed nor loadable (CWE-59, CWE-22).
    let canon_dir = std::fs::canonicalize(containment).ok();
    // NXDB-50/60: a model folder (model.nxdbp + per-block partitions) is a loadable source by itself.
    if is_nxdb_model_folder(dir) {
        let Some(fname) = dir.file_name().and_then(|n| n.to_str()).map(str::to_string) else {
            return;
        };
        let name = prefixed(prefix, &joined(&fname));
        if crate::server::validate_model_name(&name).is_ok() {
            let size = nxdb_dir_size(dir);
            out.push(DirectModel {
                name: name.clone(),
                source: DirectSource::Nxdb,
                label: fname,
                size_bytes: size,
                path: dir.to_path_buf(),
                licence_text: None,
            });
        }
        return;
    }
    if let (Ok(entries), Some(canon_dir)) = (std::fs::read_dir(dir), canon_dir) {
        for e in entries.flatten().take(MAX_LISTED * 4) {
            let path = e.path();
            if !std::fs::canonicalize(&path).is_ok_and(|p| p.starts_with(&canon_dir)) {
                continue;
            }
            let Some(fname) = path
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_string)
            else {
                continue;
            };
            if fname.starts_with('.') || fname.to_ascii_lowercase().starts_with("mmproj") {
                continue;
            }
            // NXDB-50/60: a child directory can itself be an NXDB model folder.
            if is_nxdb_model_folder(&path) {
                let name = prefixed(prefix, &joined(&fname));
                if crate::server::validate_model_name(&name).is_ok() {
                    let size = nxdb_dir_size(&path);
                    out.push(DirectModel {
                        name: name.clone(),
                        source: DirectSource::Nxdb,
                        label: fname,
                        size_bytes: size,
                        path,
                        licence_text: None,
                    });
                }
                continue;
            }
            match nexus_ollama::sniff_direct_source(&path) {
                Some(nexus_ollama::DirectSourceKind::Gguf) => {
                    let mut stem = path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_string();
                    let mut size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                    // A split set (`<stem>-00001-of-0000N.gguf`) is one model, listed once under its first shard.
                    if let Some((set_stem, idx, total)) =
                        nexus_ollama::big_model::parse_split_name(&fname)
                    {
                        if idx != 1 {
                            continue;
                        }
                        match split_set_size(&path, &set_stem, total, &canon_dir) {
                            Some(n) => size = n,
                            None => {
                                warn_incomplete_set(&path, &fname);
                                continue;
                            }
                        }
                        stem = set_stem;
                    }
                    let stem = prefixed(prefix, &joined(&stem));
                    if crate::server::validate_model_name(&stem).is_ok() {
                        out.push(DirectModel {
                            name: stem,
                            source: DirectSource::Gguf,
                            label: fname,
                            size_bytes: size,
                            path,
                            licence_text: None,
                        });
                    }
                }
                // PRC-12b: llamafiles are listed only when opted in (`NEXUS_DIRECT_LLAMAFILE=1`); their stored GGUF
                // member is mapped in place and the program part is never run.
                Some(nexus_ollama::DirectSourceKind::Llamafile) if llamafile_enabled() => {
                    let stem = prefixed(
                        prefix,
                        &joined(path.file_stem().and_then(|s| s.to_str()).unwrap_or("")),
                    );
                    let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                    if crate::server::validate_model_name(&stem).is_ok() {
                        out.push(DirectModel {
                            name: stem,
                            source: DirectSource::Gguf,
                            label: fname,
                            size_bytes: size,
                            path,
                            licence_text: None,
                        });
                    }
                }
                Some(nexus_ollama::DirectSourceKind::Safetensors)
                    if path.is_dir()
                        && crate::server::validate_model_name(&prefixed(
                            prefix,
                            &joined(&fname),
                        ))
                        .is_ok() =>
                {
                    let size = dir_size(&path);
                    out.push(DirectModel {
                        name: prefixed(prefix, &joined(&fname)),
                        source: DirectSource::Safetensors,
                        label: fname,
                        size_bytes: size,
                        path,
                        licence_text: None,
                    });
                }
                // A plain subfolder (not a model folder): look inside it for model files, a bounded number of levels.
                _ if depth < MAX_SUBFOLDER_DEPTH
                    && out.len() < MAX_LISTED
                    && std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) =>
                {
                    scan_dir(&path, containment, prefix, &joined(&fname), depth + 1, out);
                }
                _ => {}
            }
        }
    }
}

/// True when `NEXUS_DIRECT_LLAMAFILE` is `1`, `true` or `on` (PRC-12b; off by default).
pub fn llamafile_enabled() -> bool {
    matches!(
        std::env::var("NEXUS_DIRECT_LLAMAFILE")
            .ok()
            .as_deref()
            .map(str::trim),
        Some("1") | Some("true") | Some("on")
    )
}

/// Extra model folders from `NEXUS_DIRECT_DIRS` (platform path-list syntax) and `DirectLoadSettings::extra_dirs`.
/// At most 8, each an existing directory.
/// Security: opt-in only; listed entries must resolve inside their own root (CWE-22, CWE-59).
pub fn extra_roots() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    if let Some(v) = std::env::var_os("NEXUS_DIRECT_DIRS") {
        for p in std::env::split_paths(&v) {
            if !p.as_os_str().is_empty() && p.is_dir() && !out.contains(&p) {
                out.push(p);
                if out.len() >= 8 {
                    return out;
                }
            }
        }
    }
    for d in &settings().extra_dirs {
        let p = PathBuf::from(d.trim());
        if p.is_absolute() && p.is_dir() && !out.contains(&p) {
            out.push(p);
            if out.len() >= 8 {
                break;
            }
        }
    }
    out
}

/// About how many bytes of weights the model will hold in memory: the file, or the wider copy a quantised GGUF is
/// converted into when that is larger. Used to make room before the load; the header only is read.
pub fn memory_estimate(m: &DirectModel) -> u64 {
    let copy = match nexus_ollama::sniff_direct_source(&m.path) {
        Some(nexus_ollama::DirectSourceKind::Gguf) => {
            nexus_ollama::planned_copy_bytes(&m.path, &settings().options()).unwrap_or(0)
        }
        _ => 0,
    };
    m.size_bytes.max(copy)
}

/// Longest model text that is compared with the listing (CWE-400). A model with a longer path is asked for by name.
const MAX_MODEL_TEXT: usize = 4_096;

/// The one refusal of [`resolve_model_request`].
/// SECURITY: it never depends on why the text was refused and never repeats it (CWE-203, CWE-209).
const MODEL_NOT_LISTED: &str = "no listed model has this name; use a name from GET /v1/models";

/// Resolves the `model` text of an HTTP request to a server model name (NED-02, NED-03). A client can send
///
/// * a server name (`tiny-model`, `ollama--granite4--3b`, `tiny.nxm`), returned as it is; whether that model exists
///   is decided later, when it is loaded,
/// * the name a store uses (`granite4:3b`, `publisher/repo/file.gguf`), or
/// * the path of a model that lies in one of the runtime's own model folders, written as the listing has it.
///
/// # Errors
/// `Security` with one fixed text for everything else.
///
/// # Security
/// The text is only compared with names and paths that the runtime listed itself. It is never opened, resolved or
/// looked up on disk, so a caller cannot find out which files exist (CWE-22, CWE-203) and a network path is never
/// contacted (CWE-73, CWE-918).
pub fn resolve_model_request(models_dir: &Path, raw: &str) -> Result<String> {
    let text = raw.trim();
    if crate::server::validate_model_name(text).is_ok() {
        return Ok(text.to_string());
    }
    // Text that can match nothing is refused before the folders are read (CWE-400).
    let listed = if text.is_empty()
        || text.len() > MAX_MODEL_TEXT
        || text.contains('\0')
        || text.contains("..")
    {
        None
    } else {
        find_listed(&list_direct_models(models_dir), text)
    };
    listed.ok_or_else(|| RuntimeError::Security(MODEL_NOT_LISTED.into()))
}

/// The server name of the entry of `listed` that `text` means: by the name its store uses, else by its path.
///
/// Security: only paths of `listed` are resolved on disk here, never `text` (CWE-22, CWE-73). Files inside the
/// Ollama and LM Studio stores are named by their label only, so their folders cannot be guessed (CWE-200).
fn find_listed(listed: &[DirectModel], text: &str) -> Option<String> {
    if let Some(m) = listed.iter().find(|m| m.label == text) {
        return Some(m.name.clone());
    }
    // PACK-01 / SECURITY: allow exact `lmstudio:<id>` and `ollama:<ref>` aliases only against the runtime's own
    // scanned allow-list, never joining caller text into a filesystem path (CWE-22, CWE-73, CWE-203).
    if let Some(id) = text.strip_prefix("lmstudio:") {
        if let Some(m) = listed
            .iter()
            .find(|m| m.source == DirectSource::Lmstudio && m.label == id)
        {
            return Some(m.name.clone());
        }
    }
    if let Some(reference) = text.strip_prefix("ollama:") {
        if let Some(m) = listed
            .iter()
            .find(|m| m.source == DirectSource::Ollama && m.label == reference)
        {
            return Some(m.name.clone());
        }
    }
    if !text.contains(['/', '\\']) {
        return None;
    }
    let same = |p: &Path| {
        p.to_str()
            .is_some_and(|p| same_path_text(p, text, cfg!(windows)))
    };
    let in_folders = || {
        listed.iter().filter(|m| {
            matches!(
                m.source,
                DirectSource::Gguf | DirectSource::Safetensors | DirectSource::Nxdb
            )
        })
    };
    in_folders()
        .find(|m| same(&m.path))
        // The models folder can be given as a relative path or through a link; its real path names the model too.
        .or_else(|| in_folders().find(|m| std::fs::canonicalize(&m.path).is_ok_and(|p| same(&p))))
        .map(|m| m.name.clone())
}

/// True when two paths are written the same. On Windows a slash and a backslash, upper and lower case, and a path
/// with or without the `\\?\` prefix count as the same. Compares text only.
fn same_path_text(listed: &str, text: &str, windows: bool) -> bool {
    if !windows {
        return listed == text;
    }
    let plain = |p: &str| {
        let p = p.to_lowercase().replace('/', "\\");
        match p.strip_prefix(r"\\?\unc\") {
            Some(share) => format!(r"\\{share}"),
            None => p.strip_prefix(r"\\?\").unwrap_or(&p).to_string(),
        }
    };
    plain(listed) == plain(text)
}

/// Areas of the NEXUS library the desktop writes: `imported` (NTI-128 `models.import`) and one folder per Discover
/// source (NTI-32, NTI-118..122). The names are `SourceId::as_str` in `claude-rust/core/src/model_sources.rs`:
/// Docker Hub saves below `dockerhub` (only `docker` was listed here, so its models never appeared).
const LIBRARY_AREAS: [&str; 7] = [
    "imported",
    "hf",
    "modelscope",
    "docker",
    "dockerhub",
    "ollama",
    "civitai",
];

/// The NEXUS library folders (where NEXUS Desktop downloads and imports), unless `NEXUS_DIRECT_LIBRARY=0`: the
/// folder the person chose (`NEXUS_LIBRARY_DIR`, PC finding 2026-12-13) first, then the default
/// `~/.cache/nexus/models`, so models downloaded before the change stay listed. Only folders that exist.
/// Security: the chosen folder is used only when absolute and without `..` segments (CWE-22); the default is a fixed
/// folder under the person's home; nothing outside these roots is followed.
pub fn library_roots() -> Vec<PathBuf> {
    if matches!(
        std::env::var("NEXUS_DIRECT_LIBRARY")
            .ok()
            .as_deref()
            .map(str::trim),
        Some("0") | Some("false") | Some("off")
    ) {
        return vec![];
    }
    let mut out = vec![];
    if let Some(chosen) = std::env::var_os("NEXUS_LIBRARY_DIR").filter(|v| !v.is_empty()) {
        let dir = PathBuf::from(chosen);
        let clean = dir.is_absolute()
            && !dir
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir));
        if clean && dir.is_dir() {
            out.push(dir);
        }
    }
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        let dir = PathBuf::from(home)
            .join(".cache")
            .join("nexus")
            .join("models");
        if dir.is_dir() && !out.contains(&dir) {
            out.push(dir);
        }
    }
    out
}

/// The first NEXUS library folder (see [`library_roots`]).
pub fn library_root() -> Option<PathBuf> {
    library_roots().into_iter().next()
}

/// Lists `<lib>/<area>/<owner>/<name>/` folders of the NEXUS library under the name prefix `<area>--<owner>--<name>`
/// (so they never shadow models-folder names). Owner and name folders that are links are skipped, and every listed
/// entry must resolve inside the library (CWE-59, CWE-22); counts are bounded (CWE-400).
fn scan_library(lib: &Path, out: &mut Vec<DirectModel>) {
    let is_real_dir = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
    for area in LIBRARY_AREAS {
        let area_dir = lib.join(area);
        if !is_real_dir(&area_dir) {
            continue;
        }
        for owner in std::fs::read_dir(&area_dir)
            .into_iter()
            .flatten()
            .flatten()
            .take(MAX_LISTED)
        {
            let op = owner.path();
            let oname = owner.file_name().to_string_lossy().to_string();
            if oname.starts_with('.') || !is_real_dir(&op) {
                continue;
            }
            for model in std::fs::read_dir(&op)
                .into_iter()
                .flatten()
                .flatten()
                .take(MAX_LISTED)
            {
                let mp = model.path();
                let mname = model.file_name().to_string_lossy().to_string();
                if mname.starts_with('.') || !is_real_dir(&mp) || out.len() >= MAX_LISTED {
                    continue;
                }
                let prefix = format!("{area}--{oname}--{mname}");
                let before = out.len();
                scan_root(&mp, lib, Some(&prefix), out);
                // A folder with one model file lists as `<area>--<owner>--<name>` alone (no repeated stem).
                if out.len() == before + 1
                    && out[before].source == DirectSource::Gguf
                    && crate::server::validate_model_name(&prefix).is_ok()
                {
                    out[before].name = prefix;
                }
            }
        }
    }
}

/// The models of one community package that can be loaded directly (`share_use`, hub plan row CSH-46). `dir` is the
/// folder it was installed in. A package with one model is served as `name` (`hub--<package>`), otherwise each model
/// is `<name>--<file name>`.
///
/// Security: `name` is a checked name and `dir` is named by a parsed CID; every listed entry must resolve inside `dir`
/// (CWE-22, CWE-59). The names start with `hub--` and the models folder is listed first, so an item cannot take the
/// name of a model of the person.
pub(crate) fn community_models(name: &str, dir: &Path) -> Vec<DirectModel> {
    let mut out = Vec::new();
    // A package of safetensors files is itself the model folder.
    if nexus_ollama::sniff_direct_source(dir) == Some(nexus_ollama::DirectSourceKind::Safetensors) {
        out.push(DirectModel {
            name: name.to_string(),
            source: DirectSource::Safetensors,
            label: String::new(),
            size_bytes: dir_size(dir),
            path: dir.to_path_buf(),
            licence_text: None,
        });
    }
    scan_root(dir, dir, Some(name), &mut out);
    if let [only] = out.as_mut_slice() {
        only.name = name.to_string();
    }
    for m in &mut out {
        // The folder is called after the item's address, which tells a person nothing.
        m.label.clone_from(&m.name);
    }
    out
}

/// The Hugging Face hub cache (`HF_HUB_CACHE`, else `HF_HOME/hub`, else `~/.cache/huggingface/hub`) when
/// `NEXUS_DIRECT_HF_CACHE=1`. Security: opt-in; nothing outside this root is ever followed.
pub fn hf_cache_root() -> Option<PathBuf> {
    if std::env::var("NEXUS_DIRECT_HF_CACHE").ok().as_deref() != Some("1") {
        return None;
    }
    let dir = std::env::var_os("HF_HUB_CACHE")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HF_HOME").map(|h| PathBuf::from(h).join("hub")))
        .or_else(|| {
            std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .map(|h| {
                    PathBuf::from(h)
                        .join(".cache")
                        .join("huggingface")
                        .join("hub")
                })
        })?;
    dir.is_dir().then_some(dir)
}

/// Lists `models--<org>--<name>/snapshots/<rev>` folders of a hub cache. Snapshot files are symlinks into the
/// cache's `blobs/` folder; they are accepted only when they resolve inside the cache root.
fn scan_hf_cache(hub: &Path, out: &mut Vec<DirectModel>) {
    let Ok(canon_hub) = std::fs::canonicalize(hub) else {
        return;
    };
    for repo in std::fs::read_dir(hub)
        .into_iter()
        .flatten()
        .flatten()
        .take(MAX_LISTED)
    {
        let fname = repo.file_name().to_string_lossy().to_string();
        let Some(repo_name) = fname.strip_prefix("models--") else {
            continue;
        };
        let snaps = repo.path().join("snapshots");
        for snap in std::fs::read_dir(&snaps)
            .into_iter()
            .flatten()
            .flatten()
            .take(8)
        {
            let sp = snap.path();
            if !std::fs::canonicalize(&sp).is_ok_and(|p| p.starts_with(&canon_hub)) {
                continue;
            }
            let rev: String = snap.file_name().to_string_lossy().chars().take(8).collect();
            let prefix = slug("hf", &format!("{}/{rev}", repo_name.replace("--", "/")));
            if nexus_ollama::sniff_direct_source(&sp)
                == Some(nexus_ollama::DirectSourceKind::Safetensors)
                && crate::server::validate_model_name(&prefix).is_ok()
            {
                out.push(DirectModel {
                    name: prefix.clone(),
                    source: DirectSource::Safetensors,
                    label: prefix.clone(),
                    size_bytes: dir_size(&sp),
                    path: sp.clone(),
                    licence_text: None,
                });
            }
            scan_root(&sp, hub, Some(&prefix), out);
        }
    }
}

/// Total size of a split GGUF set whose first shard is `first`, or `None` when a shard is missing, is not a regular
/// file, or resolves outside the models folder.
///
/// Security: the loader opens every sibling shard by name, so each one is held to the same containment rule as the
/// listed file; a set with a shard linked from elsewhere is neither listed nor loaded (CWE-59, CWE-22). The shard
/// count is capped by the loader's limit (CWE-400).
fn split_set_size(first: &Path, stem: &str, total: usize, canon_dir: &Path) -> Option<u64> {
    if total > nexus_ollama::big_model::MAX_SHARDS {
        return None;
    }
    let dir = first.parent()?;
    let mut size = 0u64;
    for i in 1..=total {
        let p = dir.join(format!("{stem}-{i:05}-of-{total:05}.gguf"));
        let canon = std::fs::canonicalize(&p).ok()?;
        if !canon.starts_with(canon_dir) {
            return None;
        }
        let meta = std::fs::metadata(&canon).ok()?;
        if !meta.is_file() {
            return None;
        }
        size = size.saturating_add(meta.len());
    }
    Some(size)
}

/// Says once per file that a split model is left out of the list, and which command names the missing part.
///
/// Security: the file name is the only text from outside; control characters are replaced (CWE-117). At most 1,000
/// files are remembered (CWE-400).
fn warn_incomplete_set(path: &Path, fname: &str) {
    static SAID: std::sync::Mutex<std::collections::BTreeSet<PathBuf>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());
    let mut said = SAID.lock().unwrap_or_else(|p| p.into_inner());
    if said.len() < 1000 && said.insert(path.to_path_buf()) {
        let shown: String = fname
            .chars()
            .map(|c| if c.is_control() { '?' } else { c })
            .collect();
        eprintln!(
            "[nexus-runtime] warning: '{shown}' is not in the model list: a part of this split model is missing or is \
             kept outside the models folder"
        );
    }
}

fn dir_size(dir: &Path) -> u64 {
    std::fs::read_dir(dir)
        .map(|it| {
            it.flatten()
                .take(10_000)
                .filter_map(|e| e.metadata().ok())
                .filter(|m| m.is_file())
                .map(|m| m.len())
                .sum()
        })
        .unwrap_or(0)
}

/// Size on disk of an NXDB model folder: the regular files in the folder itself, in `layers/` (one partition per
/// block) and in the projector folder with its own `layers/` (NXDB-50). PC finding 2026-12-22 (NXDB-51): the
/// listing used [`dir_size`], which reads one level, so a 469 MB folder showed as 231 MB.
///
/// # Security
/// Only sizes are read and nothing is opened. A linked sub-folder or file is neither followed nor counted
/// (CWE-59), and at most 10,000 entries per folder are looked at (CWE-400). The sum saturates (CWE-190).
fn nxdb_dir_size(dir: &Path) -> u64 {
    // SECURITY: `symlink_metadata` does not follow a link, so a `layers` link to another folder is skipped (CWE-59).
    let real_dir = |p: PathBuf| {
        std::fs::symlink_metadata(&p)
            .is_ok_and(|m| m.is_dir())
            .then_some(p)
    };
    let projector = dir.join(NXDB_PROJECTOR_DIR);
    [
        Some(dir.to_path_buf()),
        real_dir(dir.join("layers")),
        real_dir(projector.join("layers")),
        real_dir(projector),
    ]
    .into_iter()
    .flatten()
    .map(|d| {
        std::fs::read_dir(&d)
            .map(|it| {
                it.flatten()
                    .take(10_000)
                    // SECURITY: the entry's own metadata, so a linked file is not counted (CWE-59).
                    .filter_map(|e| std::fs::symlink_metadata(e.path()).ok())
                    .filter(|m| m.is_file())
                    .fold(0u64, |a, m| a.saturating_add(m.len()))
            })
            .unwrap_or(0)
    })
    .fold(0u64, u64::saturating_add)
}

/// Finds the directly loadable model called `name` (a server model name), if any. The name is matched against
/// the listing only, so it can never name an arbitrary path (CWE-22).
pub fn resolve_direct_name(models_dir: &Path, name: &str) -> Option<DirectModel> {
    let found = list_direct_models(models_dir)
        .into_iter()
        .find(|m| m.name == name)?;
    // SECURITY: a folder entry must stay inside the models folder after resolving links (CWE-22, CWE-59).
    if matches!(
        found.source,
        DirectSource::Gguf | DirectSource::Safetensors | DirectSource::Nxdb
    ) {
        let p = std::fs::canonicalize(&found.path).ok()?;
        // NFL-5: the entry must sit inside the models folder, an opted-in extra folder, the opted-in HF cache,
        // (NTI-128) the NEXUS library or (CSH-46) the folder of a community model in use.
        let mut roots = vec![models_dir.to_path_buf()];
        roots.extend(extra_roots());
        roots.extend(hf_cache_root());
        // NTI-128: or the NEXUS library the desktop downloads and imports into.
        roots.extend(library_roots());
        // CSH-46: or the folder of a community model that is in use.
        roots.extend(
            crate::share_use::used_model_folders()
                .into_iter()
                .map(|(_, dir)| dir),
        );
        if !roots
            .iter()
            .filter_map(|r| std::fs::canonicalize(r).ok())
            .any(|r| p.starts_with(&r))
        {
            return None;
        }
    }
    Some(found)
}

/// Opens a listed model.
pub fn open_direct_model(models_dir: &Path, m: &DirectModel) -> Result<NexusFile> {
    let s = settings();
    let opts = s.options();
    let file = match m.source {
        DirectSource::Ollama => {
            let dir = nexus_ollama::discover_models_dir(None).ok_or_else(|| {
                RuntimeError::ModelNotFound("no Ollama models folder found".into())
            })?;
            nexus_ollama::open_ollama_direct(&dir, &m.label, &opts)?
        }
        DirectSource::Nxdb => {
            // NXDB-50/60: model folder is opened through the verified NXDB schema reader (chunk SHA-256,
            // allow-listed paths, bounds). Rebuild is byte-identical to the source GGUF by construction.
            // SECURITY (NFL-6, NIST SI-7): apply the same identity policy as other direct sources.
            let id = crate::direct_identity::model_identity(models_dir, &m.path, s.identity)?;
            let mut f = open_nxdb_model(&m.path, &opts)?;
            if let Some(id) = id {
                f.set_direct_source_digest(id);
            }
            f
        }
        _ => {
            // NFL-6: identity (and, in verify mode, the pin check) before the model is opened, so a tampered
            // file is refused before any of it is mapped (NIST SI-7). Cache in the models folder.
            let id = crate::direct_identity::model_identity(models_dir, &m.path, s.identity)?;
            let mut f = nexus_ollama::open_direct(&m.path, &opts)?;
            if let Some(id) = id {
                f.set_direct_source_digest(id);
            }
            f
        }
    };
    report(&file, &m.label);
    Ok(file)
}

/// For [`crate::NexusEngine::load_universal`]: opens `path` directly when it is a GGUF / safetensors source, or
/// an `ollama:<name:tag>` / `lmstudio:<id>` spec; returns `None` for anything else (`.nexus`, `.nxm`), which
/// the normal loader handles.
///
/// # Errors
/// A foreign source while the setting is off is refused with a message saying how to turn it on or convert.
pub fn open_if_direct(path: &Path) -> Result<Option<NexusFile>> {
    let spec = path.to_str().unwrap_or("");
    let store_spec =
        !path.exists() && (spec.starts_with("ollama:") || spec.starts_with("lmstudio:"));
    if !store_spec
        && nexus_ollama::sniff_direct_source(path).is_none()
        && !is_nxdb_model_folder(path)
    {
        return Ok(None);
    }
    let s = settings();
    if !s.enabled {
        return Err(RuntimeError::InvalidInput(
            "this is a GGUF / safetensors / .nxdb model and direct loading is turned off; turn it on \
             (the desktop setting, or remove NEXUS_DIRECT_LOAD=0) or convert it to .nxm first"
                .into(),
        ));
    }
    let opts = s.options();
    let (file, label) = if let Some(r) = spec.strip_prefix("ollama:").filter(|_| store_spec) {
        let dir = nexus_ollama::discover_models_dir(None)
            .ok_or_else(|| RuntimeError::ModelNotFound("no Ollama models folder found".into()))?;
        (
            nexus_ollama::open_ollama_direct(&dir, r, &opts)?,
            r.to_string(),
        )
    } else if let Some(id) = spec.strip_prefix("lmstudio:").filter(|_| store_spec) {
        let m = find_lmstudio_model(id)?;
        (nexus_ollama::open_direct(&m.path, &opts)?, id.to_string())
    } else if is_nxdb_model_folder(path) {
        // NXDB-50/60: a model folder given by path is opened through the NXDB reader.
        let label = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let dir = path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let id = crate::direct_identity::model_identity(dir, path, s.identity)?;
        let mut f = open_nxdb_model(path, &opts)?;
        if let Some(id) = id {
            f.set_direct_source_digest(id);
        }
        (f, label)
    } else {
        let label = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        // NFL-6: a file given by path keeps its digest cache in its own folder (written only if it can be).
        let dir = path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let id = crate::direct_identity::model_identity(dir, path, s.identity)?;
        let mut f = nexus_ollama::open_direct(path, &opts)?;
        if let Some(id) = id {
            f.set_direct_source_digest(id);
        }
        (f, label)
    };
    report(&file, &label);
    Ok(Some(file))
}

/// The LM Studio model with this id, from the listing of the LM Studio folder on this computer.
///
/// # Errors
/// `ModelNotFound` when there is no LM Studio folder or the folder does not list the id.
pub(crate) fn find_lmstudio_model(id: &str) -> Result<nexus_ollama::LmStudioModel> {
    let dir = nexus_ollama::discover_lmstudio_dir(None)
        .ok_or_else(|| RuntimeError::ModelNotFound("no LM Studio models folder found".into()))?;
    // SECURITY: the id is compared with the listed ids only, never joined into a path (CWE-22).
    nexus_ollama::list_lmstudio_models(&dir)?
        .into_iter()
        .find(|m| m.id == id)
        .ok_or_else(|| RuntimeError::ModelNotFound(format!("LM Studio model '{id}' not found")))
}

/// NXDB-60: true when `path` is a directory holding `model.nxdbp`, i.e. a model folder written by
/// `nxdb model import`. Checked by content, not by name alone (a folder of GGUF files is not a model).
pub fn is_nxdb_model_folder(path: &Path) -> bool {
    path.is_dir() && path.join(nexus_nxdb::model::MODEL_FILE).is_file()
}

/// NXDB-50: the folder name of a vision / audio projector stored beside a model, itself an NXDB model folder
/// imported from the `mmproj*.gguf` (`<model>/projector/model.nxdbp`).
pub const NXDB_PROJECTOR_DIR: &str = "projector";

/// The projector folder of the NXDB model folder `model_dir`, when it holds one.
///
/// Security: a link is never followed (`symlink_metadata`), so a projector cannot point outside the model folder
/// (CWE-59).
pub fn projector_folder(model_dir: &Path) -> Option<PathBuf> {
    let p = model_dir.join(NXDB_PROJECTOR_DIR);
    let meta = std::fs::symlink_metadata(&p).ok()?;
    let model = std::fs::symlink_metadata(p.join(nexus_nxdb::model::MODEL_FILE)).ok()?;
    (meta.is_dir() && model.is_file()).then_some(p)
}

/// Zero-copy parts of the projector folder of `model_dir` (`None` when there is none). A projector whose
/// tensors are not single extents (never the case for real projectors, which have no experts) is left out with
/// a note. A projector that fails its schema or chunk checks is refused, not skipped (NIST SI-7, CWE-345).
fn nxdb_projector_parts(
    model_dir: &Path,
    opts: &DirectLoadOptions,
) -> Result<Option<nexus_ollama::NxdbParts>> {
    let Some(pdir) = projector_folder(model_dir) else {
        return Ok(None);
    };
    let pm = nexus_nxdb::model::Model::open(&pdir)
        .map_err(|e| RuntimeError::Format(format!("NXDB projector: {e}")))?;
    let Some((part_paths, placements, _)) = zero_copy_parts(&pm, &pdir, opts)? else {
        eprintln!(
            "note: the NXDB projector is not stored as single extents; the model runs text-only"
        );
        return Ok(None);
    };
    let header_bytes = pm
        .gguf_header_bytes()
        .map_err(|e| RuntimeError::Format(format!("NXDB projector gguf header: {e}")))?;
    Ok(Some(nexus_ollama::NxdbParts {
        dir: pdir,
        header_bytes,
        part_paths,
        placements,
    }))
}

/// Partition files, `(tensor, partition, offset, length)` placements and `(partition, offset, length)` stacked-expert
/// extents (read without readahead) of a zero-copy NXDB model load.
type ZeroCopyParts = (
    Vec<PathBuf>,
    Vec<(String, usize, u64, u64)>,
    Vec<(usize, u64, u64)>,
);

/// Partition files and `(tensor, partition index, offset, length)` placements for a zero-copy load of `model`, or
/// `None` when a stacked expert tensor's per-expert segments are not one contiguous extent (the caller then uses
/// the verified rebuild).
///
/// # Security
/// - Offsets and lengths come from the partition manifest that `PartitionReader::open` checked against the file
///   (CWE-125); each expert's segment length must equal the schema's per-expert share and the extent must equal the
///   tensor's recorded size, so a manifest cannot make one tensor read another's bytes (CWE-345, CWE-436).
/// - With `verify_digest` every chunk of every partition is hashed before use (NIST SI-7); without it the pages are
///   only checked by the manifest roots at open, as for any mapped model file.
fn zero_copy_parts(
    model: &nexus_nxdb::model::Model,
    path: &Path,
    opts: &DirectLoadOptions,
) -> Result<Option<ZeroCopyParts>> {
    let mut part_paths: Vec<PathBuf> = Vec::new();
    let mut part_index: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut readers: Vec<nexus_nxdb::partition::PartitionReader> = Vec::new();
    let mut placements: Vec<(String, usize, u64, u64)> =
        Vec::with_capacity(model.schema.tensors.len());
    let mut expert_ranges: Vec<(usize, u64, u64)> = Vec::new();

    for t in &model.schema.tensors {
        let shard = if let Some(&idx) = part_index.get(&t.part) {
            idx
        } else {
            let p = path.join(&t.part);
            let mut r = nexus_nxdb::partition::PartitionReader::open(&p)
                .map_err(|e| RuntimeError::Format(format!("NXDB partition {}: {e}", t.part)))?;
            if opts.verify_digest {
                r.verify_all().map_err(|e| {
                    RuntimeError::Format(format!("NXDB partition {} verify: {e}", t.part))
                })?;
            }
            let idx = part_paths.len();
            part_paths.push(p);
            readers.push(r);
            part_index.insert(t.part.clone(), idx);
            idx
        };
        match t.experts {
            None => {
                let seg = readers[shard].segment(&t.role).ok_or_else(|| {
                    RuntimeError::Format(format!("NXDB missing segment {}", t.role))
                })?;
                if seg.length != t.bytes {
                    return Err(RuntimeError::Format(format!(
                        "NXDB segment {} has the wrong length",
                        t.role
                    )));
                }
                placements.push((t.name.clone(), shard, seg.offset, seg.length));
            }
            Some(n) => {
                // SECURITY (CWE-190): checked share; a zero or uneven split is refused, not wrapped.
                if n == 0 || t.bytes % n != 0 {
                    return Err(RuntimeError::Format(format!(
                        "NXDB expert split of {} is invalid",
                        t.name
                    )));
                }
                let each = t.bytes / n;
                let mut start = None;
                let mut next = 0u64;
                for e in 0..n {
                    let name = format!("{}/e{e:04}", t.role);
                    let seg = readers[shard].segment(&name).ok_or_else(|| {
                        RuntimeError::Format(format!("NXDB missing segment {name}"))
                    })?;
                    if seg.length != each {
                        return Err(RuntimeError::Format(format!(
                            "NXDB segment {name} has the wrong length"
                        )));
                    }
                    match start {
                        None => start = Some(seg.offset),
                        Some(_) if seg.offset != next => return Ok(None),
                        Some(_) => {}
                    }
                    next = seg.offset.checked_add(seg.length).ok_or_else(|| {
                        RuntimeError::Format(format!("NXDB segment {name} overflows"))
                    })?;
                }
                let start = start.unwrap_or(0);
                if next - start != t.bytes {
                    return Ok(None);
                }
                placements.push((t.name.clone(), shard, start, t.bytes));
                expert_ranges.push((shard, start, t.bytes));
            }
        }
    }
    Ok(Some((part_paths, placements, expert_ranges)))
}

/// NXDB-50/60: open a model folder (`model.nxdbp` + per-block partitions) as the engine's `NexusFile`.
///
/// # How the logits stay bit-identical
/// The model folder is rebuilt into the exact source GGUF bytes and the rebuild is proven byte-identical
/// against the SHA-256 recorded at import (`Model::export_gguf` / `rebuild_bytes` both stream through the
/// verifier; each partition chunk is SHA-256 verified while it is read — NIST SI-7, CWE-345). Those exact
/// bytes are then loaded through the engine's proven GGUF path (`nexus_ollama::open_gguf_direct` ->
/// `load_gguf` -> `emit_gguf` -> `NexusFile::from_direct_parts`), so the tensor names, dtypes, shapes,
/// tokenizer and manifest classification are the same ones the source GGUF produced. Nothing is re-quantised.
///
/// # Security
/// - All bytes come from `nexus_nxdb::model::Model::open` / `export_gguf`, which enforce caps, the partition
///   allow-list and per-chunk SHA-256 (CWE-20, CWE-22, CWE-125, CWE-190, CWE-400, CWE-345, CWE-1284).
/// - A folder that is not a model (no `model.nxdbp`, wrong format) is refused before any weight is read.
/// - The rebuilt source is written to a process-private temp file and removed after loading (CWE-377, CWE-459).
/// - Identity: `model_identity` (NFL-6) is applied by the caller and recorded in the manifest when asked.
pub fn open_nxdb_model(path: &Path, opts: &DirectLoadOptions) -> Result<NexusFile> {
    // SECURITY (CWE-20/CWE-22/CWE-345): `Model::open` enforces the schema, allow-listed partition paths,
    // bounds and per-chunk SHA-256 on `model.nxdbp`.
    let model = nexus_nxdb::model::Model::open(path)
        .map_err(|e| RuntimeError::Format(format!("NXDB model: {e}")))?;
    let source_sha = model.schema.source.sha256.clone();

    // Zero-copy fast path: every tensor is one extent of a partition file. A plain tensor is one segment; a stacked
    // MoE expert tensor is one segment per expert (`<role>/eNNNN`), and when those segments lie back to back in
    // the same partition (each expert's size a multiple of the 4 KiB segment alignment, true for real models) the
    // stacked tensor is the extent from expert 0 to the last expert. The partitions are then mapped, not copied:
    // a token touches only the pages of the experts its router picks (NXDB-50 "MoE experts read per token").
    // Otherwise (tiny synthetic experts with padding between them) the verified temp-GGUF fallback below is used.
    if !model.schema.tensors.is_empty() {
        if let Some(fast) = zero_copy_parts(&model, path, opts)? {
            let header_bytes = model
                .gguf_header_bytes()
                .map_err(|e| RuntimeError::Format(format!("NXDB gguf header: {e}")))?;
            let (part_paths, placements, expert_ranges) = fast;
            let projector = nxdb_projector_parts(path, opts)?;
            return nexus_ollama::open_nxdb_parts_direct_with_projector(
                path,
                &header_bytes,
                &part_paths,
                &placements,
                &expert_ranges,
                projector.as_ref(),
                source_sha,
                opts,
            )
            .map_err(|e| RuntimeError::Format(format!("NXDB zero-copy load: {e}")));
        }
    }

    // Fallback for stacked-expert MoE models (split across per-expert segments): rebuild into a verified temp GGUF.
    let mmproj_for_loader = nxdb_rebuild_gguf_and_projector(path, &model)?;
    let (tmp, mm_tmp, source_sha) = mmproj_for_loader;
    let load = nexus_ollama::open_gguf_direct(&tmp, mm_tmp.as_deref(), opts);
    let _ = std::fs::remove_file(&tmp);
    if let Some(ref mp) = mm_tmp {
        let _ = std::fs::remove_file(mp);
    }
    let mut file = load?;
    let _ = file.set_direct_source_digest(source_sha);
    Ok(file)
}

/// Shared NXDB rebuild fallback helper: exports the verified model (and optional projector) into
/// temporary GGUF files checked against the stored SHA-256 and byte length (NIST SI-7, CWE-345).
fn nxdb_rebuild_gguf_and_projector(
    path: &Path,
    model: &nexus_nxdb::model::Model,
) -> Result<(PathBuf, Option<PathBuf>, String)> {
    let source_sha = model.schema.source.sha256.clone();
    let source_bytes = model.schema.source.bytes;
    let tmp_dir = std::env::temp_dir().join(format!("nexus-nxdb-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir)
        .map_err(|e| RuntimeError::Format(format!("cannot create the temp folder: {e}")))?;
    let tmp = tmp_dir.join(format!("source-{}.gguf", hex_prefix(&source_sha)));
    if tmp.exists() {
        std::fs::remove_file(&tmp)
            .map_err(|e| RuntimeError::Format(format!("cannot replace the temp source: {e}")))?;
    }
    let report = match model.export_gguf(&tmp) {
        Ok(r) => r,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            return Err(RuntimeError::Format(format!(
                "NXDB model rebuild failed: {e}"
            )));
        }
    };
    if report.bytes != source_bytes || report.sha256 != source_sha {
        let _ = std::fs::remove_file(&tmp);
        return Err(RuntimeError::Format(
            "NXDB rebuilt source does not match the recorded SHA-256/size; refusing to load it"
                .into(),
        ));
    }
    // NXDB-50: a projector folder beside the model is rebuilt the same way (verified against its own recorded
    // SHA-256) and passed as the `mmproj` file; both temp files are removed after loading (CWE-459).
    let mm_tmp = tmp_dir.join(format!("projector-{}.gguf", hex_prefix(&source_sha)));
    let mmproj = match projector_folder(path) {
        Some(pdir) => {
            let pm = nexus_nxdb::model::Model::open(&pdir)
                .map_err(|e| RuntimeError::Format(format!("NXDB projector: {e}")))?;
            let _ = std::fs::remove_file(&mm_tmp);
            match pm.export_gguf(&mm_tmp) {
                Ok(r)
                    if r.bytes == pm.schema.source.bytes && r.sha256 == pm.schema.source.sha256 =>
                {
                    Some(mm_tmp)
                }
                _ => {
                    let _ = std::fs::remove_file(&mm_tmp);
                    let _ = std::fs::remove_file(&tmp);
                    return Err(RuntimeError::Format(
                        "NXDB projector rebuild does not match its recorded SHA-256/size; refusing to load it".into(),
                    ));
                }
            }
        }
        None => None,
    };
    Ok((tmp, mmproj, source_sha))
}

/// `NXDB-80`: opens an NXDB model folder for container repacking, applying [`for_nxdb_repack`]
/// so K-quant tensors stay in place when `NEXUS_LOWBIT_NATIVE=1` is set while preserving the
/// default behavior unchanged.
pub(crate) fn open_nxdb_model_for_repack(
    path: &Path,
    opts: &DirectLoadOptions,
) -> Result<NexusFile> {
    let model = nexus_nxdb::model::Model::open(path)
        .map_err(|e| RuntimeError::Format(format!("NXDB model: {e}")))?;
    let source_sha = model.schema.source.sha256.clone();
    let native = nexus_ollama::native_weights::for_nxdb_repack();
    if opts.zero_copy {
        if let Some((part_paths, placements, random_ranges)) = zero_copy_parts(&model, path, opts)?
        {
            let header_bytes = model
                .gguf_header_bytes()
                .map_err(|e| RuntimeError::Format(format!("NXDB gguf header: {e}")))?;
            let projector = nxdb_projector_parts(path, opts)?;
            let mut file = nexus_ollama::open_nxdb_parts_direct_with_native(
                path,
                &header_bytes,
                &part_paths,
                &placements,
                &random_ranges,
                projector.as_ref(),
                source_sha.clone(),
                opts,
                native,
            )
            .map_err(|e| RuntimeError::Format(format!("NXDB zero-copy load: {e}")))?;
            let _ = file.set_direct_source_digest(source_sha);
            return Ok(file);
        }
    }
    let (tmp, mm_tmp, source_sha) = nxdb_rebuild_gguf_and_projector(path, &model)?;
    let load = nexus_ollama::open_gguf_direct_with_native(&tmp, mm_tmp.as_deref(), opts, native);
    let _ = std::fs::remove_file(&tmp);
    if let Some(ref mp) = mm_tmp {
        let _ = std::fs::remove_file(mp);
    }
    let mut file = load?;
    let _ = file.set_direct_source_digest(source_sha);
    Ok(file)
}

/// NXDB-47: opens a model BUILT BY THE STORE from other models (`nxdb` lineage: a depth Grow or a linear Merge) whose
/// unchanged partitions are kept by reference in the source folders. `sources` are the source model folders in the
/// order the lineage record names them.
///
/// The composed model is opened with `nexus_nxdb::lineage::open_composed` (every source's model root and every shared
/// partition's Merkle root must equal the recorded ones), rebuilt into one GGUF in a process-private temp file, the
/// rebuild is proven against the SHA-256 and size the lineage step recorded, and that file is loaded through the
/// engine's GGUF path; the temp file is removed after loading.
///
/// # Errors
/// `RuntimeError::Format` when a source or shared partition is not the recorded one, a chunk fails its hash, or the
/// rebuild differs from the recorded SHA-256 / size.
///
/// # Security
/// Substituted sources or partitions are refused by root (NIST SI-7, CWE-345); the lineage record holds no paths, the
/// caller names the folders (CWE-22); every chunk read is verified; temp file process-private and removed (CWE-377,
/// CWE-459).
pub fn open_nxdb_composed(
    dest: &Path,
    sources: &[&Path],
    opts: &DirectLoadOptions,
) -> Result<NexusFile> {
    let (model, _lineage) = nexus_nxdb::lineage::open_composed(dest, sources)
        .map_err(|e| RuntimeError::Format(format!("NXDB composed model: {e}")))?;
    let want_sha = model.schema.source.sha256.clone();
    let want_bytes = model.schema.source.bytes;
    let tmp_dir = std::env::temp_dir().join(format!("nexus-nxdb-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir)
        .map_err(|e| RuntimeError::Format(format!("cannot create the temp folder: {e}")))?;
    let tmp = tmp_dir.join(format!("composed-{}.gguf", hex_prefix(&want_sha)));
    let _ = std::fs::remove_file(&tmp);
    let report = match model.export_gguf(&tmp) {
        Ok(r) => r,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            return Err(RuntimeError::Format(format!(
                "NXDB composed rebuild failed: {e}"
            )));
        }
    };
    // SECURITY: NIST SI-7 - the rebuilt bytes must be exactly what the lineage step recorded.
    if report.bytes != want_bytes || report.sha256 != want_sha {
        let _ = std::fs::remove_file(&tmp);
        return Err(RuntimeError::Format(
            "NXDB composed rebuild does not match its recorded SHA-256/size; refusing to load it"
                .into(),
        ));
    }
    let load = nexus_ollama::open_gguf_direct(&tmp, None, opts);
    let _ = std::fs::remove_file(&tmp);
    let mut file = load?;
    let _ = file.set_direct_source_digest(want_sha);
    Ok(file)
}

/// NXDB-44: opens the model stored as the declared `nxdb-folder-v1` component `component` of the `.nxm` v2.1
/// composite `nxm` (written by `nxdb nxm pack`), with the same logits as the folder itself.
///
/// The component is unpacked once into `cache_root/<folder root>.nxdbm` (content-addressed by the folder's Merkle
/// root) and then opened with [`open_nxdb_model`]; a later call reuses that folder after re-hashing it. The copy
/// costs the model's size on disk once (measured in nexus-database docs/research/nxdb44-real-model.md); a zero-copy
/// read of members in place would need each partition 4 KiB-aligned inside the blob, which the packer does not do.
///
/// # Errors
/// `RuntimeError::Format` when the file fails the strict reader, the component is missing, any hash fails, or a
/// cached folder no longer matches its root.
///
/// # Security
/// - The `.nxm` is untrusted: `nexus_nxdb::nxm_interop::NxmFile::open` refuses hidden tails, non-zero gaps,
///   overlapping extents, unknown components and non-canonical directories (CWE-434, CWE-436, CWE-20, CWE-345).
/// - Unpacking checks the blob SHA-256, the chunk tree and every member's SHA-256 before the folder is renamed in
///   (NIST SI-7); member names come from an allow-list (CWE-22).
/// - The cache folder name is the 64-hex root only, never a name from the file (CWE-22); a link there is refused
///   (CWE-59); a cached folder whose bytes changed is refused, never trusted (CWE-345, CWE-367).
pub fn open_nxm_nxdb_model(
    nxm: &Path,
    component: &str,
    cache_root: &Path,
    opts: &DirectLoadOptions,
) -> Result<NexusFile> {
    use nexus_nxdb::nxm_interop::{folder_root, Limits, NxmFile};
    let fmt = |e: String| RuntimeError::Format(format!("NXDB .nxm component: {e}"));
    let file = NxmFile::open(nxm, &Limits::default()).map_err(fmt)?;
    let root = file
        .components
        .iter()
        .find(|c| c.id == component)
        .map(|c| c.folder_root.clone())
        .ok_or_else(|| fmt("no such component".into()))?;
    // SECURITY: the cache name is the root only (64 lowercase hex), never text from the file (CWE-22).
    if root.len() != 64
        || !root
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(fmt("bad folder root".into()));
    }
    let dir = cache_root.join(format!("{root}.nxdbm"));
    match std::fs::symlink_metadata(&dir) {
        Ok(m) if !m.is_dir() || m.file_type().is_symlink() => {
            // SECURITY: a planted link or file in the cache is refused (CWE-59).
            return Err(fmt("cache entry is not a folder".into()));
        }
        Ok(_) => {
            // SECURITY: re-hash a reused folder; a changed byte is refused, never trusted (CWE-345).
            if folder_root(&dir).map_err(fmt)? != root {
                return Err(fmt("cached folder changed since it was unpacked".into()));
            }
        }
        Err(_) => {
            std::fs::create_dir_all(cache_root)
                .map_err(|e| RuntimeError::Format(format!("NXDB .nxm cache: {e}")))?;
            file.unpack_component(component, &dir).map_err(fmt)?;
        }
    }
    open_nxdb_model(&dir, opts)
}

/// A short hex prefix of a source SHA-256 for a temp name; the full digest is already verified.
fn hex_prefix(sha: &str) -> String {
    let s: String = sha.chars().take(16).collect();
    if s.is_empty() {
        "model".into()
    } else {
        s
    }
}

/// One line on stderr saying how the model was loaded (names and sizes only, CWE-532).
fn report(file: &NexusFile, label: &str) {
    let r = &file.manifest().conversion_report;
    let in_place = r
        .layers
        .iter()
        .filter(|l| l.source_dtype == l.target_dtype && l.mse == 0.0)
        .count();
    eprintln!(
        "[nexus-runtime] loaded '{label}' directly ({}): {in_place} of {} tensors used in place, {} MiB transcoded into RAM",
        file.manifest().source.format,
        file.manifest().tensors.len(),
        file.owned_bytes() / (1024 * 1024)
    );
    // Name the way back where the model runs on the low-bit kernels, whether by default or by the switch.
    let lowbit = file
        .manifest()
        .tensors
        .iter()
        .filter(|t| matches!(t.dtype, nexus_ollama::NexusTensorDtype::LowBit(_)))
        .count();
    if lowbit > 0 {
        eprintln!(
            "[nexus-runtime] {lowbit} low-bit tensors run as stored; {}=0 copies them to {} at load instead",
            nexus_ollama::native_weights::LOWBIT_SWITCH,
            file.manifest().source.quant_policy
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// CSH-46: the names of the models of a community package, whatever way its files are laid out.
    #[test]
    fn models_of_a_community_package_have_names_that_start_with_the_package() {
        let d = std::env::temp_dir().join(format!("nexus-hub-models-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let gguf = b"GGUF\x03\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
        let package = |files: &[&str]| {
            let p = d.join("bafkreitest");
            let _ = std::fs::remove_dir_all(&p);
            for f in files {
                let to = p.join(f);
                std::fs::create_dir_all(to.parent().unwrap()).unwrap();
                let text = f.ends_with(".md");
                std::fs::write(to, if text { b"# About".as_slice() } else { gguf }).unwrap();
            }
            p
        };
        let names = |p: &Path| -> Vec<String> {
            let mut n: Vec<String> = community_models("hub--pack", p)
                .into_iter()
                .inspect(|m| assert_eq!(m.label, m.name, "no address is shown as a name"))
                .map(|m| m.name)
                .collect();
            n.sort();
            n
        };
        assert_eq!(names(&package(&["q4.gguf", "README.md"])), ["hub--pack"]);
        assert_eq!(names(&package(&["deep/er/q4.gguf"])), ["hub--pack"]);
        assert_eq!(
            names(&package(&["q4.gguf", "more/q8.gguf", "mmproj-f16.gguf"])),
            ["hub--pack--more__q8", "hub--pack--q4"]
        );
        // A safetensors package is itself the model folder.
        let p = package(&[]);
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(p.join("config.json"), "{\"model_type\":\"llama\"}").unwrap();
        std::fs::write(p.join("model.safetensors"), b"\x02\0\0\0\0\0\0\0{}").unwrap();
        let m = community_models("hub--pack", &p);
        assert_eq!(m.len(), 1);
        assert_eq!((m[0].name.as_str(), &m[0].path), ("hub--pack", &p));
        assert!(matches!(m[0].source, DirectSource::Safetensors));
        #[cfg(unix)]
        {
            // SECURITY: a link that leads out of the package is not a model of it (CWE-59).
            std::fs::write(d.join("private.gguf"), gguf).unwrap();
            let p = package(&["q4.gguf"]);
            std::os::unix::fs::symlink(d.join("private.gguf"), p.join("other.gguf")).unwrap();
            assert_eq!(names(&p), ["hub--pack"]);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// NXDB-51 (PC 2026-12-22): the listed size of an NXDB model folder counts `layers/` and the projector, and a
    /// linked `layers` folder is not followed (CWE-59).
    #[test]
    fn nxdb_folder_size_counts_layers_and_projector() {
        let d = std::env::temp_dir().join(format!("nxdb-size-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let m = d.join("m.nxdbm");
        std::fs::create_dir_all(m.join("layers")).unwrap();
        std::fs::create_dir_all(m.join(NXDB_PROJECTOR_DIR).join("layers")).unwrap();
        std::fs::write(m.join("model.nxdbp"), vec![0u8; 100]).unwrap();
        std::fs::write(m.join("globals.nxdbp"), vec![0u8; 200]).unwrap();
        std::fs::write(m.join("layers").join("l00000.nxdbp"), vec![0u8; 4000]).unwrap();
        std::fs::write(m.join("layers").join("l00001.nxdbp"), vec![0u8; 5000]).unwrap();
        std::fs::write(
            m.join(NXDB_PROJECTOR_DIR).join("model.nxdbp"),
            vec![0u8; 30],
        )
        .unwrap();
        std::fs::write(
            m.join(NXDB_PROJECTOR_DIR)
                .join("layers")
                .join("l00000.nxdbp"),
            vec![0u8; 7],
        )
        .unwrap();
        assert_eq!(dir_size(&m), 300, "the old one-level count");
        assert_eq!(nxdb_dir_size(&m), 9337);
        #[cfg(unix)]
        {
            let big = d.join("big");
            std::fs::create_dir_all(&big).unwrap();
            std::fs::write(big.join("x.bin"), vec![0u8; 50_000]).unwrap();
            let linked = d.join("linked.nxdbm");
            std::fs::create_dir_all(&linked).unwrap();
            std::fs::write(linked.join("model.nxdbp"), vec![0u8; 10]).unwrap();
            std::os::unix::fs::symlink(&big, linked.join("layers")).unwrap();
            std::os::unix::fs::symlink(big.join("x.bin"), linked.join("link.nxdbp")).unwrap();
            assert_eq!(nxdb_dir_size(&linked), 10, "links are not counted");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// NXDB-50: a projector folder is found only as a real folder holding a regular `model.nxdbp`; a link is
    /// never followed (CWE-59).
    #[cfg(unix)]
    #[test]
    fn projector_folder_is_a_real_folder_never_a_link() {
        let d = std::env::temp_dir().join(format!("nxdb-proj-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let m = d.join("m.nxdbm");
        let elsewhere = d.join("elsewhere");
        std::fs::create_dir_all(&m).unwrap();
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::write(elsewhere.join(nexus_nxdb::model::MODEL_FILE), b"x").unwrap();
        assert!(projector_folder(&m).is_none(), "no projector");
        std::os::unix::fs::symlink(&elsewhere, m.join(NXDB_PROJECTOR_DIR)).unwrap();
        assert!(
            projector_folder(&m).is_none(),
            "a linked projector folder is refused"
        );
        std::fs::remove_file(m.join(NXDB_PROJECTOR_DIR)).unwrap();
        std::fs::create_dir_all(m.join(NXDB_PROJECTOR_DIR)).unwrap();
        assert!(
            projector_folder(&m).is_none(),
            "a folder without model.nxdbp is not a projector"
        );
        std::fs::write(
            m.join(NXDB_PROJECTOR_DIR)
                .join(nexus_nxdb::model::MODEL_FILE),
            b"x",
        )
        .unwrap();
        assert_eq!(projector_folder(&m), Some(m.join(NXDB_PROJECTOR_DIR)));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// NFL-5: a fake hub cache lists its snapshot, resolves blob links inside the cache, and refuses a link that
    /// leaves it (CWE-59).
    #[cfg(unix)]
    #[test]
    fn hf_cache_lists_snapshots_and_refuses_links_out_of_the_cache() {
        let base = std::env::temp_dir().join(format!("nfl5-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let hub = base.join("hub");
        std::fs::create_dir_all(&base).unwrap();
        let outside = base.join("outside.gguf");
        std::fs::write(&outside, b"GGUF-outside").unwrap();
        let repo = hub.join("models--acme--tiny");
        std::fs::create_dir_all(repo.join("blobs")).unwrap();
        std::fs::create_dir_all(repo.join("snapshots/abcdef1234567890")).unwrap();
        std::fs::write(repo.join("blobs/b1"), b"GGUF-inside").unwrap();
        let snap = repo.join("snapshots/abcdef1234567890");
        std::os::unix::fs::symlink("../../blobs/b1", snap.join("tiny-q8.gguf")).unwrap();
        std::os::unix::fs::symlink(&outside, snap.join("evil.gguf")).unwrap();
        let mut out = Vec::new();
        scan_hf_cache(&hub, &mut out);
        let names: Vec<_> = out.iter().map(|m| m.name.clone()).collect();
        assert_eq!(
            names,
            vec!["hf--acme__tiny__abcdef12--tiny-q8".to_string()],
            "{names:?}"
        );
        assert!(out
            .iter()
            .all(|m| crate::server::validate_model_name(&m.name).is_ok()));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// NFL-5: an extra folder is listed under the `dir--` prefix and cannot shadow a models-folder name.
    #[test]
    fn extra_folder_models_carry_a_prefix() {
        let base = std::env::temp_dir().join(format!("nfl5b-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(base.join("m.gguf"), b"GGUF-x").unwrap();
        let mut out = Vec::new();
        scan_root(&base, &base, Some("dir"), &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].name, "dir--m");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// PC check SL-PC-9: `.gguf` files in subfolders (LM Studio's `<publisher>/<model>/` layout) are listed as
    /// `<publisher>__<model>__<stem>`, two levels deep at most; a folder link is not followed.
    #[test]
    fn subfolder_models_are_listed_two_levels_deep() {
        let base = std::env::temp_dir().join(format!("sl-pc-9-sub-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("acme/tiny/deeper")).unwrap();
        std::fs::write(base.join("top.gguf"), b"GGUF-x").unwrap();
        std::fs::write(base.join("acme/tiny/tiny-q8.gguf"), b"GGUF-x").unwrap();
        std::fs::write(base.join("acme/tiny/deeper/too-deep.gguf"), b"GGUF-x").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(base.join("acme"), base.join("loop")).unwrap();
        let mut out = Vec::new();
        scan_root(&base, &base, None, &mut out);
        let mut names: Vec<_> = out.iter().map(|m| m.name.clone()).collect();
        names.sort();
        assert_eq!(
            names,
            vec!["acme__tiny__tiny-q8".to_string(), "top".to_string()],
            "{names:?}"
        );
        assert!(out
            .iter()
            .all(|m| crate::server::validate_model_name(&m.name).is_ok()));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// NTI-128: imported and downloaded files in the NEXUS library are listed under `<area>--<owner>--<name>`;
    /// links and wrong areas are not.
    #[test]
    fn library_lists_imported_and_downloaded_models() {
        let base = std::env::temp_dir().join(format!("nti128-lib-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let one = base.join("imported/local/tiny-q4");
        std::fs::create_dir_all(&one).unwrap();
        std::fs::write(one.join("tiny-q4.gguf"), b"GGUF-x").unwrap();
        let two = base.join("hf/acme/pair");
        std::fs::create_dir_all(&two).unwrap();
        std::fs::write(two.join("a-q4.gguf"), b"GGUF-a").unwrap();
        std::fs::write(two.join("a-q8.gguf"), b"GGUF-b").unwrap();
        // Docker Hub downloads are saved below the source's own name.
        let hub = base.join("dockerhub/ai/smol");
        std::fs::create_dir_all(&hub).unwrap();
        std::fs::write(hub.join("smol-q4.gguf"), b"GGUF-d").unwrap();
        std::fs::create_dir_all(base.join("elsewhere/x/y")).unwrap();
        std::fs::write(base.join("elsewhere/x/y/z.gguf"), b"GGUF-z").unwrap();
        #[cfg(unix)]
        {
            let outside = std::env::temp_dir().join(format!("nti128-out-{}", std::process::id()));
            std::fs::create_dir_all(&outside).unwrap();
            std::fs::write(outside.join("evil.gguf"), b"GGUF-e").unwrap();
            std::fs::create_dir_all(base.join("imported/bad")).unwrap();
            std::os::unix::fs::symlink(&outside, base.join("imported/bad/link")).unwrap();
            std::os::unix::fs::symlink(outside.join("evil.gguf"), one.join("evil.gguf")).unwrap();
        }
        let mut out = Vec::new();
        scan_library(&base, &mut out);
        let mut names: Vec<_> = out.iter().map(|m| m.name.clone()).collect();
        names.sort();
        assert_eq!(
            names,
            vec![
                "dockerhub--ai--smol",
                "hf--acme--pair--a-q4",
                "hf--acme--pair--a-q8",
                "imported--local--tiny-q4"
            ],
            "{names:?}"
        );
        assert!(out
            .iter()
            .all(|m| crate::server::validate_model_name(&m.name).is_ok()));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn slug_is_a_valid_server_name() {
        let s = slug("ollama", "library/qwen2.5:0.5b");
        assert_eq!(s, "ollama--library__qwen2.5--0.5b");
        assert!(crate::server::validate_model_name(&s).is_ok());
        let s = slug("lmstudio", "pub/repo/Model Q4 (k).gguf");
        assert!(crate::server::validate_model_name(&s).is_ok());
    }

    #[test]
    fn settings_validate_policy_and_cap() {
        let mut s = DirectLoadSettings::default();
        assert!(s.validate().is_ok());
        s.transcode = "ternary-all".into();
        assert!(s.validate().is_err());
        s.transcode = "Q4_0".into();
        assert!(s.validate().is_ok());
        s.max_transcoded_mb = Some(0);
        assert!(s.validate().is_err());
        assert!(
            serde_json::from_str::<DirectLoadSettings>(r#"{"enabled":true,"evil":1}"#).is_err()
        );
        s.extra_dirs = vec!["relative/dir".into()];
        assert!(s.validate().is_err());
        s.extra_dirs = vec!["C:\\models\\..\\escape".into()];
        assert!(s.validate().is_err());
    }

    /// SECURITY: a network folder is refused by its text, before anything could open it (CWE-918).
    #[test]
    fn network_folders_are_refused_as_extra_folders() {
        for bad in [
            r"\\host\share",
            "//host/share",
            r"\/host/share",
            r"  \\host\share",
            r"\\?\UNC\host\share",
            r"\\?\C:\models",
        ] {
            assert!(is_network_path(bad), "{bad}");
            let s = DirectLoadSettings {
                extra_dirs: vec![bad.into()],
                ..DirectLoadSettings::default()
            };
            assert!(s.validate().unwrap_err().contains("network folder"));
        }
        for local in ["/data/models", r"C:\models", "D:/models", "models"] {
            assert!(!is_network_path(local), "{local}");
        }
        // One saved by an older version is left out; the other saved choices stay.
        let saved =
            br#"{"enabled":false,"ollama":false,"extra_dirs":["//host/share","/data/models"]}"#;
        let (s, dropped) = parse_saved(saved).unwrap();
        assert!(dropped && !s.enabled && !s.ollama);
        assert_eq!(s.extra_dirs, ["/data/models"]);
        assert!(!parse_saved(b"{}").unwrap().1);
        assert!(parse_saved(b"[1]").is_none());
    }

    /// A listed model can be named by its server name or by its path. SECURITY: an existing file outside the model
    /// folders, a missing file, a folder, a network path and malformed text get one and the same answer, which
    /// repeats nothing of the text (CWE-22, CWE-203, CWE-209).
    #[test]
    fn model_requests_match_the_listing_only_and_all_refusals_read_the_same() {
        let base = std::env::temp_dir().join(format!("nexus_ned02_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let models_dir = base.join("models");
        let outside_dir = base.join("outside");
        std::fs::create_dir_all(models_dir.join("acme")).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();
        let good = models_dir.join("tiny-model.gguf");
        let deeper = models_dir.join("acme").join("small.gguf");
        let outside = outside_dir.join("secret.gguf");
        for f in [&good, &deeper, &outside] {
            std::fs::write(f, b"GGUF\x03\x00\x00\x00").unwrap();
        }
        // A file inside the models folder that is not a model is not listed, so it is refused like any other.
        std::fs::write(models_dir.join("notes.txt"), b"x").unwrap();

        let ask = |text: &str| resolve_model_request(&models_dir, text);
        assert_eq!(ask("tiny-model").unwrap(), "tiny-model");
        assert_eq!(ask(" tiny-model.nxm ").unwrap(), "tiny-model.nxm");
        assert_eq!(ask(&good.to_string_lossy()).unwrap(), "tiny-model");
        assert_eq!(ask(&deeper.to_string_lossy()).unwrap(), "acme__small");
        let real = std::fs::canonicalize(&good).unwrap();
        assert_eq!(ask(&real.to_string_lossy()).unwrap(), "tiny-model");

        let missing = outside_dir.join("missing.gguf");
        let notes = models_dir.join("notes.txt");
        let long = "a/".repeat(4_096);
        let mut answers: Vec<String> = [
            outside.to_str().unwrap(),
            missing.to_str().unwrap(),
            outside_dir.to_str().unwrap(),
            notes.to_str().unwrap(),
            "../outside/secret.gguf",
            r"\\host\share\secret.gguf",
            "//host/share/secret.gguf",
            "not-installed:7b",
            "tiny\0model",
            ".hidden",
            "",
            long.as_str(),
        ]
        .into_iter()
        .map(|text| ask(text).unwrap_err().to_string())
        .collect();
        answers.dedup();
        assert_eq!(answers.len(), 1, "{answers:?}");
        for part in ["outside", "secret", "host", "traversal"] {
            assert!(!answers[0].contains(part), "{}", answers[0]);
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The function that decides sees only the listing and the text: a network path matches when, and only when, the
    /// person's own listing has it, and a store file is named by its label, never by its place on disk.
    #[test]
    fn a_request_names_a_listed_model_by_label_or_listed_path_only() {
        let entry = |name: &str, source: DirectSource, label: &str, path: &str| DirectModel {
            name: name.into(),
            source,
            label: label.into(),
            size_bytes: 1,
            path: path.into(),
            licence_text: None,
        };
        let listed = [
            entry(
                "dir--m",
                DirectSource::Gguf,
                "m.gguf",
                "/data/models/m.gguf",
            ),
            entry(
                "ollama--granite4--3b",
                DirectSource::Ollama,
                "granite4:3b",
                "/store/blobs/sha256-ab",
            ),
            entry(
                "lmstudio--p__r__f.gguf",
                DirectSource::Lmstudio,
                "p/r/f.gguf",
                "/lm/p/r/f.gguf",
            ),
        ];
        let find = |text: &str| find_listed(&listed, text);
        assert_eq!(find("granite4:3b").as_deref(), Some("ollama--granite4--3b"));
        assert_eq!(
            find("ollama:granite4:3b").as_deref(),
            Some("ollama--granite4--3b")
        );
        assert_eq!(
            find("p/r/f.gguf").as_deref(),
            Some("lmstudio--p__r__f.gguf")
        );
        assert_eq!(
            find("lmstudio:p/r/f.gguf").as_deref(),
            Some("lmstudio--p__r__f.gguf")
        );
        // Source-prefix mismatch and un-listed traversal inputs must stay refused (CWE-22).
        assert_eq!(find("ollama:p/r/f.gguf"), None);
        assert_eq!(find("lmstudio:granite4:3b"), None);
        assert_eq!(find("lmstudio:../etc/passwd"), None);
        assert_eq!(find("ollama:not-installed:7b"), None);
        assert_eq!(find("lmstudio:"), None);
        assert_eq!(find("/data/models/m.gguf").as_deref(), Some("dir--m"));
        for text in [
            "/store/blobs/sha256-ab",
            "/lm/p/r/f.gguf",
            "/data/models/other.gguf",
            r"\\host\share\m.gguf",
            "//host/share/m.gguf",
            "granite4:7b",
        ] {
            assert_eq!(find(text), None, "{text}");
        }
    }

    /// Windows writes one path in several ways; on other systems only the exact text counts.
    #[test]
    fn paths_are_compared_as_text() {
        let listed = r"\\?\C:\Models\Tiny.gguf";
        for text in [
            r"C:\Models\Tiny.gguf",
            "c:/models/tiny.gguf",
            r"\\?\C:\Models\Tiny.gguf",
        ] {
            assert!(same_path_text(listed, text, true), "{text}");
        }
        assert!(same_path_text(
            r"\\?\UNC\nas\models\t.gguf",
            r"\\nas\models\t.gguf",
            true
        ));
        assert!(!same_path_text(listed, r"D:\Models\Tiny.gguf", true));
        assert!(same_path_text("/m/t.gguf", "/m/t.gguf", false));
        assert!(!same_path_text("/m/t.gguf", "/m/T.gguf", false));
    }

    #[test]
    fn dedup_canonical_paths_prefers_lmstudio_over_generic_gguf() {
        let tmp = std::env::temp_dir().join(format!("dedup-canon-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let file = tmp.join("m.gguf");
        std::fs::write(&file, b"GGUF").unwrap();
        let mut items = vec![
            DirectModel {
                name: "dir--m".into(),
                source: DirectSource::Gguf,
                label: "m.gguf".into(),
                size_bytes: 4,
                path: file.clone(),
                licence_text: None,
            },
            DirectModel {
                name: "lmstudio--p__r__m.gguf".into(),
                source: DirectSource::Lmstudio,
                label: "p/r/m.gguf".into(),
                size_bytes: 4,
                path: file,
                licence_text: None,
            },
        ];
        dedup_canonical_paths(&mut items);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].name, "lmstudio--p__r__m.gguf");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn scan_root_skips_ollama_store_and_lists_normal_gguf_folder() {
        let base = std::env::temp_dir().join(format!("scan-ollama-skip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let ollama_root = base.join("ollama-store");
        std::fs::create_dir_all(ollama_root.join("manifests")).unwrap();
        let blobs = ollama_root.join("blobs");
        std::fs::create_dir_all(&blobs).unwrap();
        std::fs::write(blobs.join("sha256-deadbeef"), b"GGUF\x03\x00\x00\x00").unwrap();
        let mut ollama_out = Vec::new();
        scan_root(&ollama_root, &ollama_root, Some("dir"), &mut ollama_out);
        assert!(
            ollama_out.is_empty(),
            "Ollama store root must not emit dir-- blobs entries, got {:?}",
            ollama_out.iter().map(|m| &m.name).collect::<Vec<_>>()
        );

        let normal_root = base.join("normal-gguf");
        std::fs::create_dir_all(&normal_root).unwrap();
        std::fs::write(normal_root.join("m.gguf"), b"GGUF\x03\x00\x00\x00").unwrap();
        let mut normal_out = Vec::new();
        scan_root(&normal_root, &normal_root, Some("dir"), &mut normal_out);
        assert_eq!(normal_out.len(), 1);
        assert_eq!(normal_out[0].name, "dir--m");
        let _ = std::fs::remove_dir_all(&base);
    }
}
