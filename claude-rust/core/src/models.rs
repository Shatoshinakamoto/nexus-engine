//! File: claude-rust/core/src/models.rs
//!
//! Purpose: `models.scan` (find model files in the person's model folders) and `models.pull` (download a model
//! through the local Ollama daemon with progress events). Port of claude-electron `src/main/models.ts`.
//! Inputs: folder paths from the window or the config (untrusted, validated here), a model reference to pull
//!         (untrusted, matched against OLLAMA_PULL_REF); directory listings; Ollama's NDJSON progress stream.
//! Outputs: ScanResult values; PullProgress events.
//! Security:
//!  - Scan roots must be absolute (or `~/…`), at most 16 of 4,096 characters without control characters; the
//!    walk stops at depth 6, 20,000 entries or 10 s (CWE-22, CWE-400).
//!  - Symbolic links to folders are never followed; a link to a file is listed only when its real path stays
//!    inside the same root (Hugging Face caches link snapshot files to blobs in the same cache), so a link
//!    cannot reveal files elsewhere (CWE-59, CWE-61).
//!  - Only file names, sizes and dates are read, with two bounded exceptions: the first 4 bytes of an Ollama blob
//!    (`sha256-<64 hex>`, no extension) are read to tell a GGUF weight file from Ollama's small text blobs, and
//!    Ollama's own manifest files (JSON, at most 256 KiB each, 4,000 files) are parsed with serde_json to give
//!    those blobs their `name:tag` (2026-11-30, desktop feature intake). Nothing else is opened (CWE-400, CWE-20).
//!  - A pull needs the person's native confirmation (the bridge asks first), a valid reference, 2 GB of free
//!    disk space, and at most 2 run at once; Ollama is reached on 127.0.0.1 only (CWE-918, CWE-400).
//!
//! Dependencies: std::fs, tokio, crate::http, crate::stream (NDJSON), crate::catalog (OLLAMA_PULL_REF).

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

use serde_json::{json, Value};
use tokio::sync::Notify;
use tokio::time::timeout;

use crate::catalog::OLLAMA_PULL_REF;
use crate::errors::{clean_text, clean_upstream, BridgeError, ErrorCode};
use crate::fsutil::lexical_normalize;
use crate::http::{open_request, HttpRequest};
use crate::js::{js_round, js_to_string, number_value, utf16_len, utf16_prefix};
use crate::limits::{
    MAX_PULLS, MAX_SCAN_DEPTH, MAX_SCAN_ENTRIES, MAX_SCAN_ROOTS, MAX_SCAN_ROOT_CHARS,
    MIN_FREE_BYTES_FOR_PULL, PULL_IDLE_TIMEOUT_MS, SCAN_TIMEOUT_MS,
};
use crate::rng::random_hex;
use crate::stream::NdjsonDecoder;

/// Folders searched when the person has not chosen any (common model caches).
pub fn default_model_roots(home: &Path) -> Vec<PathBuf> {
    vec![
        home.join("models"),
        home.join(".cache").join("nexus").join("models"),
        home.join(".cache").join("huggingface").join("hub"),
        home.join(".ollama").join("models"),
        home.join(".lmstudio").join("models"),
    ]
}

/// Maps a file name to a model format, or None when it is not a model file.
pub fn format_of(name: &str) -> Option<&'static str> {
    let n = name.to_lowercase();
    let pytorch_bin = n
        .strip_prefix("pytorch_model")
        .and_then(|r| r.strip_suffix(".bin"))
        .is_some_and(|mid| {
            mid.is_empty()
                || (mid.len() == 15
                    && mid.as_bytes()[0] == b'-'
                    && &mid[6..10] == "-of-"
                    && mid[1..6]
                        .bytes()
                        .chain(mid[10..].bytes())
                        .all(|b| b.is_ascii_digit()))
        });
    Some(match () {
        _ if n.ends_with(".gguf") => "gguf",
        _ if n.ends_with(".safetensors") => "safetensors",
        // A sharded SafeTensors model is named by its index (fuse_native binds every shard through it).
        _ if n.ends_with(".safetensors.index.json") => "safetensors",
        _ if n.ends_with(".nexus") => "nexus-ternary",
        _ if n.ends_with(".nxm") => "nxm",
        // `.dbrt` database-runtime model container (DBRT-NX-1); the runtime opens it by its magic bytes.
        _ if n.ends_with(".dbrt") => "dbrt",
        _ if n.ends_with(".onnx") => "onnx",
        _ if n.ends_with(".pt") || n.ends_with(".pth") || pytorch_bin => "pytorch",
        _ if n.ends_with(".npy") || n.ends_with(".npz") => "numpy",
        _ => return None,
    })
}

/// Expands `~` and checks a root.
/// @returns the absolute, lexically cleaned path, or the error text for the result row.
pub fn normalise_root(raw: &Value, home: &Path) -> Result<PathBuf, &'static str> {
    let Value::String(raw) = raw else {
        return Err("Invalid folder.");
    };
    if raw.is_empty()
        || utf16_len(raw) > MAX_SCAN_ROOT_CHARS
        || raw.chars().any(|c| (c as u32) < 0x20)
    {
        return Err("Invalid folder.");
    }
    let expanded = if raw == "~" {
        home.to_path_buf()
    } else if let Some(rest) = raw.strip_prefix("~/") {
        home.join(rest)
    } else {
        PathBuf::from(raw)
    };
    // SECURITY: absolute paths only, so a root never depends on the app's working folder (CWE-22).
    if !expanded.is_absolute() {
        return Err("Folders must be absolute paths.");
    }
    Ok(lexical_normalize(&expanded))
}

/// Limits of one scan (shortened in tests).
#[derive(Clone, Copy, Debug)]
pub struct ScanLimits {
    pub max_depth: usize,
    pub max_entries: usize,
    pub timeout: Duration,
}

impl Default for ScanLimits {
    fn default() -> Self {
        ScanLimits {
            max_depth: MAX_SCAN_DEPTH,
            max_entries: MAX_SCAN_ENTRIES,
            timeout: Duration::from_millis(SCAN_TIMEOUT_MS),
        }
    }
}

fn path_text(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

fn mtime_ms(meta: &fs::Metadata) -> Option<f64> {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| js_round(d.as_secs_f64() * 1000.0))
}

/// Walks the roots breadth-first and lists model files (blocking: run on the blocking pool).
/// @param raw_roots folders from the window, or None (null/undefined) for the config roots plus the defaults.
/// @param config_roots the config's modelRoots (already validated).
/// @throws BridgeError E_BAD_REQUEST when the folders are not a list, E_TOO_LARGE when there are too many.
pub fn scan_models(
    raw_roots: Option<&Value>,
    config_roots: &[String],
    limits: ScanLimits,
    home: &Path,
) -> Result<Value, BridgeError> {
    let list: Vec<Value> = match raw_roots {
        None | Some(Value::Null) => config_roots
            .iter()
            .map(|r| Value::String(r.clone()))
            .chain(
                default_model_roots(home)
                    .iter()
                    .map(|p| Value::String(path_text(p))),
            )
            .collect(),
        Some(Value::Array(a)) => a.clone(),
        Some(_) => return Err(BridgeError::bad_request("Folders must be a list.")),
    };
    if list.len() > MAX_SCAN_ROOTS + 5 {
        return Err(BridgeError::new(
            ErrorCode::TooLarge,
            format!("At most {MAX_SCAN_ROOTS} folders can be scanned."),
        ));
    }
    let mut roots: Vec<Value> = Vec::new();
    let mut models: Vec<(f64, Value)> = Vec::new();
    let mut seen_roots: HashSet<PathBuf> = HashSet::new();
    let deadline = Instant::now() + limits.timeout;
    let mut entries = 0usize;
    let mut truncated = false;

    for raw in list.iter().take(MAX_SCAN_ROOTS) {
        let root = match normalise_root(raw, home) {
            Ok(p) => p,
            Err(error) => {
                roots.push(json!({ "path": utf16_prefix(&js_to_string(Some(raw)), 200), "exists": false, "error": error }));
                continue;
            }
        };
        if !seen_roots.insert(root.clone()) {
            continue;
        }
        let real_root = match fs::metadata(&root) {
            Ok(m) if !m.is_dir() => {
                roots.push(
                    json!({ "path": path_text(&root), "exists": false, "error": "Not a folder." }),
                );
                continue;
            }
            Ok(_) => match fs::canonicalize(&root) {
                Ok(r) => r,
                Err(_) => {
                    roots.push(json!({ "path": path_text(&root), "exists": false, "error": null }));
                    continue;
                }
            },
            Err(_) => {
                roots.push(json!({ "path": path_text(&root), "exists": false, "error": null }));
                continue;
            }
        };
        roots.push(json!({ "path": path_text(&root), "exists": true, "error": null }));
        let mut queue: VecDeque<(PathBuf, usize)> = VecDeque::from([(root.clone(), 0)]);
        'walk: while let Some((dir, depth)) = queue.pop_front() {
            if Instant::now() > deadline || entries >= limits.max_entries {
                truncated = true;
                break;
            }
            let Ok(dirents) = fs::read_dir(&dir) else {
                continue;
            };
            for d in dirents.filter_map(Result::ok) {
                entries += 1;
                if entries > limits.max_entries {
                    truncated = true;
                    break 'walk;
                }
                let name = d.file_name().to_string_lossy().into_owned();
                let full = d.path();
                // `file_type` does not follow links: a link to a folder is a link here, never a folder.
                let Ok(ft) = d.file_type() else { continue };
                if ft.is_dir() {
                    // NXDB-51: an NXDB model folder (`model.nxdbp` + per-block partitions, nexus-database
                    // `nxdb model import`) is one model, listed by its folder and not entered.
                    if let Some((size, modified)) = nxdb_model_folder(&full) {
                        let rel = full
                            .strip_prefix(&root)
                            .map(|r| {
                                r.components()
                                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                                    .collect::<Vec<_>>()
                                    .join("/")
                            })
                            .unwrap_or_else(|_| name.clone());
                        models.push((
                            modified.unwrap_or(0.0),
                            json!({
                                "name": rel,
                                "path": path_text(&full),
                                "root": path_text(&root),
                                "format": "nxdb",
                                "sizeBytes": number_value(size as f64),
                                "modifiedAt": modified.map(number_value).unwrap_or(Value::Null),
                            }),
                        ));
                        continue;
                    }
                    // SECURITY: real folders only; linked folders are not entered (CWE-59).
                    if depth + 1 < limits.max_depth && !name.starts_with(".git") {
                        queue.push_back((full, depth + 1));
                    }
                    continue;
                }
                let format = match format_of(&name) {
                    Some(f) => f,
                    // Ollama keeps weights as extensionless `sha256-<hex>` blobs; only real GGUF ones count.
                    None if ft.is_file() && is_ollama_blob_name(&name) && has_gguf_magic(&full) => "gguf",
                    None => continue,
                };
                let meta = if ft.is_symlink() {
                    // SECURITY: a file link counts only when its target stays inside this root (CWE-59, CWE-61).
                    match fs::canonicalize(&full) {
                        Ok(target) if target.starts_with(&real_root) => fs::metadata(&target),
                        _ => continue,
                    }
                } else if ft.is_file() {
                    fs::symlink_metadata(&full)
                } else {
                    continue;
                };
                let Ok(meta) = meta else { continue };
                if !meta.is_file() || meta.len() < 1024 {
                    continue;
                }
                let rel = full
                    .strip_prefix(&root)
                    .map(|r| {
                        r.components()
                            .map(|c| c.as_os_str().to_string_lossy().into_owned())
                            .collect::<Vec<_>>()
                            .join("/")
                    })
                    .unwrap_or(name);
                let modified = mtime_ms(&meta);
                models.push((
                    modified.unwrap_or(0.0),
                    json!({
                        "name": rel,
                        "path": path_text(&full),
                        "root": path_text(&root),
                        "format": format,
                        "sizeBytes": number_value(meta.len() as f64),
                        "modifiedAt": modified.map(number_value).unwrap_or(Value::Null),
                    }),
                ));
            }
        }
    }
    name_ollama_blobs(&mut models);
    collapse_safetensors_shards(&mut models);
    // Newest first; the sort is stable, so equal dates keep the walk order (as Array.prototype.sort does).
    models.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    Ok(
        json!({ "roots": roots, "models": models.into_iter().map(|(_, m)| m).collect::<Vec<_>>(), "truncated": truncated }),
    )
}

/// Most files counted for the size of one NXDB model folder (a model has one partition per block plus a few).
const MAX_NXDB_FOLDER_FILES: usize = 70_000;

/// NXDB-51: `Some((bytes, modified ms))` when `dir` is an NXDB model folder: it holds a regular file `model.nxdbp`
/// (not a link). The size is the sum of the regular files directly in the folder and in its `layers` folder.
///
/// Security: only names and sizes are read, links are neither followed nor counted, and at most
/// `MAX_NXDB_FOLDER_FILES` entries are looked at (CWE-59, CWE-400). Nothing in the folder is opened.
fn nxdb_model_folder(dir: &Path) -> Option<(u64, Option<f64>)> {
    let schema = fs::symlink_metadata(dir.join("model.nxdbp")).ok()?;
    if !schema.is_file() {
        return None;
    }
    let mut total = 0u64;
    let mut seen = 0usize;
    // NXDB-50: a vision / audio projector is stored as its own NXDB folder `projector/` inside the model folder.
    // read_dir on a link to a folder would follow it, so a linked `projector` or `layers` is skipped (CWE-59).
    let real_dir = |p: PathBuf| fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir()).then_some(p);
    let subs = [
        Some(dir.to_path_buf()),
        real_dir(dir.join("layers")),
        real_dir(dir.join("projector")),
        real_dir(dir.join("projector").join("layers")),
    ];
    for sub in subs.into_iter().flatten() {
        let Ok(rd) = fs::read_dir(&sub) else { continue };
        for e in rd.filter_map(Result::ok) {
            seen += 1;
            if seen > MAX_NXDB_FOLDER_FILES {
                return Some((total, mtime_ms(&schema)));
            }
            if let Ok(m) = fs::symlink_metadata(e.path()) {
                if m.is_file() {
                    total = total.saturating_add(m.len());
                }
            }
        }
    }
    Some((total, mtime_ms(&schema)))
}

/// True for an Ollama blob file name: `sha256-` and 64 hex digits (the runtime's `fuse_native` uses the same rule).
pub fn is_ollama_blob_name(name: &str) -> bool {
    name.strip_prefix("sha256-")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|c| c.is_ascii_hexdigit()))
}

/// True when the file starts with the GGUF magic. Reads at most 4 bytes.
/// SECURITY: a bounded read of a file the walk already found as a regular, non-linked file (CWE-400, CWE-59).
pub fn has_gguf_magic(path: &Path) -> bool {
    use std::io::Read;
    let mut magic = [0u8; 4];
    fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut magic))
        .is_ok_and(|()| &magic == b"GGUF")
}

/// Largest Ollama manifest read, and how many are read per models folder.
const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
const MAX_MANIFESTS: usize = 4_000;

/// What Ollama's manifests say about each blob: digest (hex) -> (`name:tag` list, role).
/// @param models_dir an Ollama models folder (the parent of `blobs/` and `manifests/`).
/// Security: real folders only (links are not entered), depth 6, at most 4,000 files of 256 KiB, parsed as JSON
/// data only (CWE-59, CWE-400, CWE-502 is not reachable: serde_json builds plain values).
pub fn ollama_manifest_names(models_dir: &Path) -> HashMap<String, (Vec<String>, &'static str)> {
    let mut out: HashMap<String, (Vec<String>, &'static str)> = HashMap::new();
    let root = models_dir.join("manifests");
    let mut queue: VecDeque<(PathBuf, Vec<String>)> = VecDeque::from([(root, Vec::new())]);
    let mut seen = 0usize;
    while let Some((dir, parts)) = queue.pop_front() {
        let Ok(entries) = fs::read_dir(&dir) else { continue };
        for e in entries.filter_map(Result::ok) {
            seen += 1;
            if seen > MAX_MANIFESTS {
                return out;
            }
            let Ok(ft) = e.file_type() else { continue };
            let name = e.file_name().to_string_lossy().into_owned();
            let mut here = parts.clone();
            here.push(name);
            if ft.is_dir() {
                if here.len() < 6 {
                    queue.push_back((e.path(), here));
                }
                continue;
            }
            if !ft.is_file() || here.len() < 2 {
                continue;
            }
            let Ok(meta) = e.metadata() else { continue };
            if meta.len() > MAX_MANIFEST_BYTES {
                continue;
            }
            let Ok(text) = fs::read_to_string(e.path()) else { continue };
            let Ok(doc) = serde_json::from_str::<Value>(&text) else { continue };
            // registry/namespace/model/tag -> "model:tag" for the default library, "namespace/model:tag" otherwise.
            let n = here.len();
            let label = if here.get(n.saturating_sub(3)).is_some_and(|ns| ns == "library") {
                format!("{}:{}", here[n - 2], here[n - 1])
            } else if n >= 3 {
                format!("{}/{}:{}", here[n - 3], here[n - 2], here[n - 1])
            } else {
                format!("{}:{}", here[n - 2], here[n - 1])
            };
            let label = utf16_prefix(&clean_text(&label, 120), 120);
            for layer in doc.get("layers").and_then(Value::as_array).into_iter().flatten() {
                let role = match layer.get("mediaType").and_then(Value::as_str) {
                    Some("application/vnd.ollama.image.model") => "model",
                    Some("application/vnd.ollama.image.projector") => "projector",
                    Some("application/vnd.ollama.image.adapter") => "adapter",
                    _ => continue,
                };
                let Some(hex) = layer
                    .get("digest")
                    .and_then(Value::as_str)
                    .and_then(|d| d.strip_prefix("sha256:"))
                else {
                    continue;
                };
                let slot = out.entry(hex.to_ascii_lowercase()).or_insert_with(|| (Vec::new(), role));
                if !slot.0.contains(&label) && slot.0.len() < 8 {
                    slot.0.push(label.clone());
                }
            }
        }
    }
    out
}

/// Gives every Ollama blob found by a scan its `name:tag` and role from the manifests next to its `blobs/` folder,
/// so the person sees "ollama · qwen2.5:7b" instead of a digest. Blobs no manifest names keep the digest name.
fn name_ollama_blobs(models: &mut [(f64, Value)]) {
    let mut cache: HashMap<PathBuf, HashMap<String, (Vec<String>, &'static str)>> = HashMap::new();
    for (_, m) in models.iter_mut() {
        let Some(path) = m.get("path").and_then(Value::as_str).map(PathBuf::from) else { continue };
        let Some(file) = path.file_name().and_then(|f| f.to_str()).map(str::to_string) else { continue };
        if !is_ollama_blob_name(&file) {
            continue;
        }
        let Some(blobs) = path.parent().filter(|p| p.file_name().is_some_and(|n| n == "blobs")) else {
            continue;
        };
        let Some(models_dir) = blobs.parent() else { continue };
        let names = cache
            .entry(models_dir.to_path_buf())
            .or_insert_with(|| ollama_manifest_names(models_dir));
        let hex = file["sha256-".len()..].to_ascii_lowercase();
        let (label, role) = match names.get(&hex) {
            Some((labels, role)) if !labels.is_empty() => (format!("ollama · {}", labels.join(", ")), *role),
            _ => (format!("ollama blob {}…", &hex[..12]), "unknown"),
        };
        if let Some(o) = m.as_object_mut() {
            o.insert("name".into(), Value::String(label));
            o.insert("ollamaRole".into(), Value::String(role.into()));
        }
    }
}

/// True for a shard name such as `model-00001-of-00004.safetensors`.
fn is_safetensors_shard(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    let Some(stem) = n.strip_suffix(".safetensors") else { return false };
    // ...-NNNNN-of-NNNNN
    let Some((head, total)) = stem.rsplit_once("-of-") else { return false };
    let Some((_, part)) = head.rsplit_once('-') else { return false };
    !part.is_empty() && !total.is_empty() && part.bytes().all(|b| b.is_ascii_digit()) && total.bytes().all(|b| b.is_ascii_digit())
}

/// Drops the shard files of every folder that holds a `*.safetensors.index.json`: the index stands for the whole
/// model (the runtime binds every shard through it), so the person picks one entry instead of N parts.
pub fn collapse_safetensors_shards(models: &mut Vec<(f64, Value)>) {
    let indexed: HashSet<PathBuf> = models
        .iter()
        .filter_map(|(_, m)| m.get("path").and_then(Value::as_str))
        .filter(|p| p.to_ascii_lowercase().ends_with(".safetensors.index.json"))
        .filter_map(|p| Path::new(p).parent().map(Path::to_path_buf))
        .collect();
    if indexed.is_empty() {
        return;
    }
    models.retain(|(_, m)| {
        let Some(p) = m.get("path").and_then(Value::as_str).map(Path::new) else { return true };
        let shard = p.file_name().and_then(|f| f.to_str()).is_some_and(is_safetensors_shard);
        !(shard && p.parent().is_some_and(|d| indexed.contains(d)))
    });
}

/// Free bytes on the volume that holds `dir`, or None when the platform cannot tell.
pub fn free_bytes(dir: &Path) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
        // SAFETY: `c` is a valid NUL-terminated path and `st` is a properly sized, zero-initialised out-parameter
        // that statvfs fills; nothing is retained after the call.
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statvfs(c.as_ptr(), &mut st) };
        if rc != 0 {
            return None;
        }
        #[allow(clippy::unnecessary_cast)]
        Some((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        None
    }
}

/// Sends one progress value to the window (wrapped as `{type: "pull", progress}` by the app).
pub type ProgressFn = Arc<dyn Fn(Value) + Send + Sync>;
/// Ollama's current port.
pub type PortFn = Arc<dyn Fn() -> u16 + Send + Sync>;
/// The free-space check.
pub type FreeFn = Arc<dyn Fn() -> Option<u64> + Send + Sync>;

/// "2 minutes", "45 seconds": a timeout in words for progress messages.
pub fn spoken_duration(ms: u64) -> String {
    if ms >= 60_000 && ms.is_multiple_of(60_000) {
        let m = ms / 60_000;
        return format!("{m} minute{}", if m == 1 { "" } else { "s" });
    }
    let s = js_round(ms as f64 / 1000.0).max(1.0) as u64;
    format!("{s} second{}", if s == 1 { "" } else { "s" })
}

#[derive(Clone)]
struct Progress {
    pull_id: String,
    model: String,
    status: String,
    completed: Option<f64>,
    total: Option<f64>,
    done: bool,
    error: Option<String>,
}

impl Progress {
    fn to_value(&self) -> Value {
        let n = |v: Option<f64>| v.map(number_value).unwrap_or(Value::Null);
        json!({
            "pullId": self.pull_id, "model": self.model, "status": self.status, "completed": n(self.completed),
            "total": n(self.total), "done": self.done, "error": self.error,
        })
    }
}

/// Pull downloads through the local Ollama daemon.
pub struct Pulls {
    ollama_port: PortFn,
    emit: ProgressFn,
    free: FreeFn,
    idle: Duration,
    /// Running pulls and the signal that cancels each one.
    active: Mutex<HashMap<String, Arc<Notify>>>,
}

impl Pulls {
    pub fn new(ollama_port: PortFn, emit: ProgressFn, free: FreeFn) -> Arc<Self> {
        Pulls::with_idle(
            ollama_port,
            emit,
            free,
            Duration::from_millis(PULL_IDLE_TIMEOUT_MS),
        )
    }

    pub fn with_idle(
        ollama_port: PortFn,
        emit: ProgressFn,
        free: FreeFn,
        idle: Duration,
    ) -> Arc<Self> {
        Arc::new(Pulls {
            ollama_port,
            emit,
            free,
            idle,
            active: Mutex::new(HashMap::new()),
        })
    }

    fn active(&self) -> std::sync::MutexGuard<'_, HashMap<String, Arc<Notify>>> {
        self.active.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Number of downloads going on now.
    pub fn open(&self) -> usize {
        self.active().len()
    }

    /// Checks a reference before asking the person (the bridge confirms in between).
    pub fn check(model: Option<&Value>) -> Result<String, BridgeError> {
        match model {
            Some(Value::String(m)) if OLLAMA_PULL_REF.is_match(m) => Ok(m.clone()),
            _ => Err(BridgeError::bad_request(
                "Enter a model name like llama3.2 or qwen2.5-coder:7b.",
            )),
        }
    }

    /// Number of downloads running (diagnostics, tests).
    pub fn running(&self) -> usize {
        self.active().len()
    }

    /// Starts a pull that was already confirmed.
    /// @throws BridgeError E_BUSY (too many pulls) or E_TOO_LARGE (not enough free disk space).
    pub fn start(self: &Arc<Self>, model: String) -> Result<String, BridgeError> {
        let mut active = self.active();
        if active.len() >= MAX_PULLS {
            return Err(BridgeError::new(
                ErrorCode::Busy,
                format!("At most {MAX_PULLS} downloads can run at once."),
            ));
        }
        if (self.free)().is_some_and(|free| free < MIN_FREE_BYTES_FOR_PULL) {
            let gb = js_round(MIN_FREE_BYTES_FOR_PULL as f64 / 1024f64.powi(3));
            return Err(BridgeError::new(
                ErrorCode::TooLarge,
                format!("Less than {gb} GB of disk space is free; free some space first."),
            ));
        }
        let pull_id = format!(
            "pull_{}",
            random_hex(8).map_err(|_| BridgeError::internal())?
        );
        let cancel = Arc::new(Notify::new());
        active.insert(pull_id.clone(), cancel.clone());
        drop(active);
        let me = Arc::clone(self);
        let id = pull_id.clone();
        tokio::spawn(async move {
            tokio::task::yield_now().await;
            me.run(&id, model, cancel).await;
        });
        Ok(pull_id)
    }

    async fn run(&self, pull_id: &str, model: String, cancel: Arc<Notify>) {
        let mut last = Progress {
            pull_id: pull_id.into(),
            model: model.clone(),
            status: "starting".into(),
            completed: None,
            total: None,
            done: false,
            error: None,
        };
        let mut last_emit: Option<Instant> = None;
        let emit = &self.emit;
        let send = |p: &Progress, force: bool, last_emit: &mut Option<Instant>| {
            let now = Instant::now();
            // At most 4 progress events per second; the final one always goes out.
            if force
                || last_emit.is_none_or(|t| now.duration_since(t) >= Duration::from_millis(250))
            {
                *last_emit = Some(now);
                emit(p.to_value());
            }
        };
        send(&last, true, &mut last_emit);
        let mut req = HttpRequest::new(
            (self.ollama_port)(),
            "POST",
            "/api/pull",
            Some(json!({ "model": model, "stream": true })),
        );
        // The connection timeout sits a little after the idle limit, so a stalled download ends with that message.
        req.timeout = self.idle + Duration::from_secs(5);
        let stalled = format!(
            "The download stopped: no progress for {}.",
            spoken_duration(self.idle.as_millis() as u64)
        );
        let lost = "The connection to Ollama was lost. Start Ollama, then try again.";
        let outcome: Result<Option<String>, String> = tokio::select! {
            r = async {
                let mut res = match timeout(self.idle, open_request(&req)).await {
                    Err(_) => return Err(stalled.clone()),
                    Ok(Err(e)) => return Err(e.message),
                    Ok(Ok(r)) => r,
                };
                if res.status >= 300 {
                    // The error body is not needed; dropping the response closes the socket at once.
                    return Err(format!("Ollama answered with status {}.", res.status));
                }
                let mut decoder = NdjsonDecoder::new();
                let mut failed: Option<String> = None;
                loop {
                    let chunk = match timeout(self.idle, res.next_chunk()).await {
                        Err(_) => return Err(stalled.clone()),
                        Ok(Err(_)) => return Err(lost.to_string()),
                        Ok(Ok(None)) => break,
                        Ok(Ok(Some(c))) => c,
                    };
                    let objs = decoder.push(&String::from_utf8_lossy(&chunk)).map_err(|_| lost.to_string())?;
                    for o in objs {
                        if let Some(Value::String(e)) = o.get("error") {
                            failed = Some(clean_upstream(e));
                        }
                        let status = match o.get("status") {
                            Some(Value::String(s)) => clean_text(s, 80),
                            _ => String::new(),
                        };
                        if !status.is_empty() {
                            last.status = status;
                        }
                        let n = |v: Option<&Value>| v.and_then(Value::as_f64).filter(|x| x.is_finite() && *x >= 0.0);
                        last.completed = n(o.get("completed")).or(last.completed);
                        last.total = n(o.get("total")).or(last.total);
                        send(&last, false, &mut last_emit);
                    }
                }
                Ok(failed)
            } => r,
            _ = cancel.notified() => Err("The download was cancelled.".to_string()),
        };
        last.done = true;
        last.error = match outcome {
            Ok(Some(failed)) => Some(failed),
            Ok(None) if last.status == "success" => None,
            Ok(None) => Some("The download ended before Ollama reported success.".into()),
            Err(message) => Some(message),
        };
        send(&last, true, &mut last_emit);
        self.active().remove(pull_id);
    }

    /// Stops every download (app quit); each one ends with a final "cancelled" progress event.
    pub fn cancel_all(&self) {
        for cancel in self.active().values() {
            // `notify_one` keeps the signal until the pull waits for it, so none is lost.
            cancel.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsutil::test_dir;

    #[test]
    fn formats_and_roots() {
        assert_eq!(format_of("Model.Q4.GGUF"), Some("gguf"));
        assert_eq!(
            format_of("pytorch_model-00001-of-00002.bin"),
            Some("pytorch")
        );
        assert_eq!(format_of("pytorch_model.bin"), Some("pytorch"));
        assert_eq!(format_of("other.bin"), None);
        // A home folder that is absolute on this platform: "/home/me" has no drive letter, so Windows treats it as
        // relative and the root would be refused (found by the Windows run, 2026-11-23).
        let home = if cfg!(windows) {
            Path::new(r"C:\Users\me")
        } else {
            Path::new("/home/me")
        };
        assert_eq!(
            normalise_root(&json!("~/models/../m"), home).unwrap(),
            home.join("m")
        );
        assert_eq!(
            normalise_root(&json!("models"), home).unwrap_err(),
            "Folders must be absolute paths."
        );
        assert_eq!(
            normalise_root(&json!("/a\u{1}b"), home).unwrap_err(),
            "Invalid folder."
        );
        assert_eq!(
            normalise_root(&json!(5), home).unwrap_err(),
            "Invalid folder."
        );
        assert_eq!(spoken_duration(120_000), "2 minutes");
        assert_eq!(spoken_duration(1_000), "1 second");
    }

    #[test]
    fn an_nxdb_model_folder_is_one_model() {
        let base = std::env::temp_dir().join(format!("cr-nxdb-scan-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let m = base.join("qwen.nxdbm");
        fs::create_dir_all(m.join("layers")).unwrap();
        fs::write(m.join("model.nxdbp"), vec![0u8; 2048]).unwrap();
        fs::write(m.join("globals.nxdbp"), vec![0u8; 4096]).unwrap();
        fs::write(m.join("layers").join("l00000.nxdbp"), vec![0u8; 8192]).unwrap();
        // NXDB-50: a projector folder inside counts toward the size.
        fs::create_dir_all(m.join("projector")).unwrap();
        fs::write(m.join("projector").join("model.nxdbp"), vec![0u8; 1024]).unwrap();
        // A folder with a model.nxdbp FOLDER is not a model (and is entered as usual).
        fs::create_dir_all(base.join("fake").join("model.nxdbp")).unwrap();
        let r = scan_models(
            Some(&json!([path_text(&base)])),
            &[],
            ScanLimits::default(),
            &base,
        )
        .unwrap();
        let ms = r["models"].as_array().unwrap();
        assert_eq!(ms.len(), 1, "{ms:?}");
        assert_eq!(ms[0]["format"], "nxdb");
        assert_eq!(ms[0]["name"], "qwen.nxdbm");
        assert_eq!(ms[0]["sizeBytes"], json!(15360));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn scans_without_leaving_the_root() {
        let dir = test_dir("scan");
        let root = dir.join("models");
        fs::create_dir_all(root.join("a").join(".git")).unwrap();
        fs::write(root.join("a").join("m.gguf"), vec![0u8; 2048]).unwrap();
        fs::write(root.join("a").join(".git").join("x.gguf"), vec![0u8; 2048]).unwrap();
        fs::write(root.join("tiny.onnx"), vec![0u8; 10]).unwrap();
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.gguf"), vec![0u8; 4096]).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(outside.join("secret.gguf"), root.join("escape.gguf"))
                .unwrap();
            std::os::unix::fs::symlink(&outside, root.join("linked")).unwrap();
            std::os::unix::fs::symlink(root.join("a").join("m.gguf"), root.join("inside.gguf"))
                .unwrap();
        }
        let r = scan_models(
            Some(&json!([path_text(&root), "rel", path_text(&root)])),
            &[],
            ScanLimits::default(),
            Path::new("/nonexistent"),
        )
        .unwrap();
        let names: Vec<&str> = r["models"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["name"].as_str().unwrap())
            .collect();
        assert!(names.contains(&"a/m.gguf"));
        assert!(
            !names.iter().any(|n| n.contains("secret")
                || n.contains("escape")
                || n.contains(".git")
                || n.contains("tiny")
                || n.starts_with("linked")),
            "{names:?}"
        );
        #[cfg(unix)]
        assert!(names.contains(&"inside.gguf"));
        assert_eq!(
            r["roots"].as_array().unwrap().len(),
            2,
            "duplicate root skipped"
        );
        assert_eq!(r["roots"][1]["error"], "Folders must be absolute paths.");
        assert_eq!(
            scan_models(
                Some(&json!("x")),
                &[],
                ScanLimits::default(),
                Path::new("/")
            )
            .unwrap_err()
            .message,
            "Folders must be a list."
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn checks_pull_references() {
        assert!(Pulls::check(Some(&json!("qwen2.5-coder:7b"))).is_ok());
        assert_eq!(
            Pulls::check(Some(&json!("../x"))).unwrap_err().message,
            "Enter a model name like llama3.2 or qwen2.5-coder:7b."
        );
        assert!(free_bytes(Path::new("/")).is_some() || cfg!(not(unix)));
    }

    #[tokio::test]
    async fn pull_reports_progress_and_success() {
        let (port, _) = crate::http::testserver::serve(|_| {
            vec![
                b"HTTP/1.1 200 OK\r\ncontent-type: application/x-ndjson\r\nconnection: close\r\n\r\n".to_vec(),
                b"{\"status\":\"pulling manifest\"}\n{\"status\":\"downloading\",\"completed\":5,\"total\":10}\n".to_vec(),
                b"{\"status\":\"success\"}\n".to_vec(),
            ]
        })
        .await;
        let seen = Arc::new(Mutex::new(Vec::<Value>::new()));
        let s = seen.clone();
        let pulls = Pulls::new(
            Arc::new(move || port),
            Arc::new(move |v| s.lock().unwrap().push(v)),
            Arc::new(|| None),
        );
        pulls.start("llama3.2".into()).unwrap();
        for _ in 0..300 {
            if seen.lock().unwrap().iter().any(|v| v["done"] == true) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let last = seen.lock().unwrap().last().cloned().unwrap();
        assert_eq!(
            (
                last["status"].as_str(),
                last["error"].is_null(),
                last["total"].as_f64()
            ),
            (Some("success"), true, Some(10.0))
        );
        assert_eq!(pulls.running(), 0);
        // Not enough disk space.
        let low = Pulls::new(Arc::new(|| 1), Arc::new(|_| {}), Arc::new(|| Some(1024)));
        assert_eq!(
            low.start("m".into()).unwrap_err().message,
            "Less than 2 GB of disk space is free; free some space first."
        );
    }
}
