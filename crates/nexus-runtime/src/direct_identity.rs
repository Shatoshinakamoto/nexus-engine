// =============================================================================
// File: crates/nexus-runtime/src/direct_identity.rs
// Purpose: NFL-6 identity and integrity of directly loaded models (GGUF, split GGUF sets, safetensors folders).
//          A direct model has no `.nexus` manifest digest, so adapters (`.nxu` base id) and records had no stable
//          id for it. This module gives it one: the SHA-256 of its bytes, computed once and cached by file size and
//          modification time, and an opt-in "verify on load" against a pinned `<file>.sha256` beside the model.
// Inputs:  model files chosen by the direct loader (inside the models folder or a known store), the cache file
//          `<models_dir>/.direct-digests.json`, optional `<model>.sha256` pin files.
// Outputs: lowercase hex SHA-256 identity; refusal when a pinned digest does not match.
// Trust boundary: model files and the pin/cache files are local data that may be stale or tampered with.
// Security controls:
//   - NIST SI-7 / FIPS 180-4: SHA-256 content digests; "verify" mode re-reads the files (never trusts the cache)
//     and fails closed on a mismatch or a missing pin.
//   - CWE-400: streamed hashing with a fixed 1 MiB buffer; cache file and pin file size caps; bounded entries.
//   - CWE-367 (TOCTOU) reduced: the cache is keyed by canonical path + size + mtime, re-hashed when either changes.
//   - CWE-200 / CWE-209: errors name the file only by its file name, never a full path.
//   - Atomic cache writes (temp file + rename) so a crash never leaves half a cache (CWE-404).
// Dependencies: `sha2` (already used for every digest in the runtime), `serde_json`.
// =============================================================================

use crate::error::{Result, RuntimeError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Cache file in the models folder (hidden: the listing skips dot files).
pub const CACHE_FILE: &str = ".direct-digests.json";
/// Most entries kept in the cache (oldest-path order is not tracked; extra entries are dropped by path order).
pub const MAX_CACHE_ENTRIES: usize = 4096;
/// Largest cache file read (CWE-400).
pub const MAX_CACHE_BYTES: u64 = 2 * 1024 * 1024;
/// Largest pin file read (`<model>.sha256`).
pub const MAX_PIN_BYTES: u64 = 4096;
/// Domain label for a multi-file identity (split GGUF, sharded safetensors, model + projector).
const SET_DOMAIN: &str = "nexus-direct-set/1\n";

/// How a direct load treats identity (setting `identity` in `direct-load.json`, env `NEXUS_DIRECT_IDENTITY`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum IdentityMode {
    /// No digest (default: a first load of a large model would otherwise read the whole file once).
    #[default]
    Off,
    /// Digest computed once per file version and cached by size + mtime; recorded as the source digest.
    Digest,
    /// Every load re-reads the files and compares them with the `<file>.sha256` pin; a missing pin or a mismatch
    /// refuses the load.
    Verify,
}

impl IdentityMode {
    /// Parses `off` / `digest` / `verify` (case-insensitive).
    pub fn parse(s: &str) -> std::result::Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "0" | "" => Ok(Self::Off),
            "digest" | "on" | "1" => Ok(Self::Digest),
            "verify" => Ok(Self::Verify),
            other => Err(format!(
                "identity must be off, digest or verify, not '{}'",
                other.chars().take(16).collect::<String>()
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheEntry {
    size: u64,
    mtime_ns: u128,
    sha256: String,
}

/// Serialises cache reads and writes inside one process.
static CACHE_LOCK: Mutex<()> = Mutex::new(());

fn file_label(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "model".into())
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn stamp(p: &Path) -> Result<(u64, u128)> {
    let md = std::fs::metadata(p)?;
    let mtime = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Ok((md.len(), mtime))
}

/// Streams one file through SHA-256 (lowercase hex) with a fixed buffer (CWE-400).
pub fn hash_file(path: &Path) -> Result<String> {
    let mut f = std::fs::File::open(path).map_err(|_| {
        RuntimeError::InvalidInput(format!("'{}' could not be read", file_label(path)))
    })?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// The identity of a file list: a single file's own SHA-256 (so it equals `sha256sum` and a `.nexus` base id
/// computed the same way); for several files, SHA-256 over a domain label and each file's `sha256 size` line in
/// load order (file names are left out, so renaming a model keeps its id).
pub fn set_identity(digests: &[(String, u64)]) -> String {
    if let [(one, _)] = digests {
        return one.clone();
    }
    let mut h = Sha256::new();
    h.update(SET_DOMAIN.as_bytes());
    for (d, size) in digests {
        h.update(format!("{d} {size}\n").as_bytes());
    }
    hex::encode(h.finalize())
}

fn read_cache(path: &Path) -> BTreeMap<String, CacheEntry> {
    let ok = std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() <= MAX_CACHE_BYTES);
    if !ok {
        return BTreeMap::new();
    }
    // SECURITY: a malformed cache is ignored (re-hash), never trusted partially (fail safe).
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice::<BTreeMap<String, CacheEntry>>(&b).ok())
        .map(|m| {
            m.into_iter()
                .filter(|(_, e)| is_sha256_hex(&e.sha256))
                .collect()
        })
        .unwrap_or_default()
}

fn write_cache(path: &Path, cache: &BTreeMap<String, CacheEntry>) {
    let Some(dir) = path.parent() else { return };
    let tmp = dir.join(format!(".direct-digests.{}.tmp", std::process::id()));
    let trimmed: BTreeMap<_, _> = cache.iter().take(MAX_CACHE_ENTRIES).collect();
    let Ok(bytes) = serde_json::to_vec(&trimmed) else {
        return;
    };
    // A cache that cannot be written only costs a re-hash later; the load itself goes on.
    if std::fs::write(&tmp, bytes).is_ok() && std::fs::rename(&tmp, path).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// SHA-256 of one file, from the cache when its size and mtime are unchanged, else hashed and cached.
fn cached_digest(
    file: &Path,
    cache: &mut BTreeMap<String, CacheEntry>,
    dirty: &mut bool,
) -> Result<(String, u64)> {
    let canon = std::fs::canonicalize(file)?;
    let key = canon.to_string_lossy().into_owned();
    let (size, mtime_ns) = stamp(&canon)?;
    if let Some(e) = cache.get(&key) {
        if e.size == size && e.mtime_ns == mtime_ns {
            return Ok((e.sha256.clone(), size));
        }
    }
    let sha256 = hash_file(&canon)?;
    // SECURITY: the file must not have changed while it was read, or the digest describes neither version
    // (CWE-367); a changed file is refused for this load.
    if stamp(&canon)? != (size, mtime_ns) {
        return Err(RuntimeError::InvalidInput(format!(
            "'{}' changed while it was hashed",
            file_label(file)
        )));
    }
    cache.insert(
        key,
        CacheEntry {
            size,
            mtime_ns,
            sha256: sha256.clone(),
        },
    );
    *dirty = true;
    Ok((sha256, size))
}

/// The pinned digest for `model`: the first 64-hex token of `<model>.sha256` (the `sha256sum` output form or a
/// bare digest). `None` when there is no pin file.
pub fn read_pin(model: &Path) -> Result<Option<String>> {
    let mut name = model.as_os_str().to_owned();
    name.push(".sha256");
    let pin = PathBuf::from(name);
    let Ok(md) = std::fs::metadata(&pin) else {
        return Ok(None);
    };
    // SECURITY: a small regular file only (CWE-400, CWE-59 for odd file types).
    if !md.is_file() || md.len() > MAX_PIN_BYTES {
        return Err(RuntimeError::InvalidInput(format!(
            "'{}' is not a valid sha256 pin file",
            file_label(&pin)
        )));
    }
    let text = std::fs::read_to_string(&pin).map_err(|_| {
        RuntimeError::InvalidInput(format!("'{}' could not be read", file_label(&pin)))
    })?;
    let token = text
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if !is_sha256_hex(&token) {
        return Err(RuntimeError::InvalidInput(format!(
            "'{}' holds no sha256 digest",
            file_label(&pin)
        )));
    }
    Ok(Some(token))
}

/// NFL-6: the identity of the direct model at `model` (its files from [`nexus_ollama::direct_source_files`]) under
/// `mode`. `Ok(None)` when the mode is `Off`.
///
/// * `Digest`: cached per file by size + mtime in `<models_dir>/.direct-digests.json`.
/// * `Verify`: every file re-read (the cache is not trusted, but is refreshed), and the set identity must equal
///   the pin in `<model>.sha256`.
///
/// # Errors
/// Unreadable files, a file changing while hashed, and in `Verify` mode a missing or mismatching pin.
///
/// # Security
/// Fails closed in `Verify` mode (NIST SI-7); errors carry file names only (CWE-209).
pub fn model_identity(
    models_dir: &Path,
    model: &Path,
    mode: IdentityMode,
) -> Result<Option<String>> {
    if mode == IdentityMode::Off {
        return Ok(None);
    }
    let files = nexus_ollama::direct_source_files(model)?;
    let cache_path = models_dir.join(CACHE_FILE);
    let _guard = CACHE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let mut cache = read_cache(&cache_path);
    if mode == IdentityMode::Verify {
        // SECURITY: verify never answers from the cache; drop this model's entries so every file is re-read.
        for f in &files {
            if let Ok(c) = std::fs::canonicalize(f) {
                cache.remove(&*c.to_string_lossy());
            }
        }
    }
    let mut dirty = false;
    let mut digests = Vec::with_capacity(files.len());
    for f in &files {
        digests.push(cached_digest(f, &mut cache, &mut dirty)?);
    }
    if dirty {
        write_cache(&cache_path, &cache);
    }
    let id = set_identity(&digests);
    if mode == IdentityMode::Verify {
        match read_pin(model)? {
            Some(pin) if pin == id => {}
            Some(_) => {
                return Err(RuntimeError::InvalidInput(format!(
                "'{}' does not match its pinned sha256; the file was changed or the pin is wrong",
                file_label(model)
            )))
            }
            None => {
                return Err(RuntimeError::InvalidInput(format!(
                    "verify on load is on but '{}' has no '{}.sha256' pin",
                    file_label(model),
                    file_label(model)
                )))
            }
        }
    }
    Ok(Some(id))
}

/// The cached identity of `model` without reading any model bytes (for `/api/show`): `Some` only when every file
/// of the model has a cache entry for its current size and mtime.
pub fn cached_identity(models_dir: &Path, model: &Path) -> Option<String> {
    let files = nexus_ollama::direct_source_files(model).ok()?;
    let _guard = CACHE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let cache = read_cache(&models_dir.join(CACHE_FILE));
    let mut digests = Vec::with_capacity(files.len());
    for f in &files {
        let canon = std::fs::canonicalize(f).ok()?;
        let (size, mtime_ns) = stamp(&canon).ok()?;
        let e = cache.get(&*canon.to_string_lossy())?;
        if e.size != size || e.mtime_ns != mtime_ns {
            return None;
        }
        digests.push((e.sha256.clone(), size));
    }
    Some(set_identity(&digests))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh temporary folder per test (removed first, so reruns start clean).
    fn tmp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("direct_identity_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn gguf_stub(dir: &Path, name: &str, extra: &[u8]) -> PathBuf {
        // A minimal valid GGUF header (v3, no tensors, no metadata) is enough for the source sniffer.
        let mut b = b"GGUF".to_vec();
        b.extend(3u32.to_le_bytes());
        b.extend(0u64.to_le_bytes());
        b.extend(0u64.to_le_bytes());
        b.extend(extra);
        let p = dir.join(name);
        std::fs::write(&p, b).unwrap();
        p
    }

    #[test]
    fn digest_is_cached_and_follows_file_changes() {
        let dir = tmp_dir("cache");
        let m = gguf_stub(dir.as_path(), "m.gguf", b"weights-1");
        assert_eq!(
            model_identity(dir.as_path(), &m, IdentityMode::Off).unwrap(),
            None
        );
        let id = model_identity(dir.as_path(), &m, IdentityMode::Digest)
            .unwrap()
            .unwrap();
        assert_eq!(
            id,
            hash_file(&m).unwrap(),
            "a single file's id is its plain sha256"
        );
        assert!(dir.as_path().join(CACHE_FILE).is_file());
        assert_eq!(
            cached_identity(dir.as_path(), &m).as_deref(),
            Some(id.as_str())
        );
        // A changed file (new size) is re-hashed; the old cache entry is not used.
        gguf_stub(dir.as_path(), "m.gguf", b"weights-two");
        assert_eq!(cached_identity(dir.as_path(), &m), None);
        let id2 = model_identity(dir.as_path(), &m, IdentityMode::Digest)
            .unwrap()
            .unwrap();
        assert_ne!(id, id2);
        assert_eq!(id2, hash_file(&m).unwrap());
    }

    #[test]
    fn verify_needs_a_matching_pin_and_ignores_a_poisoned_cache() {
        let dir = tmp_dir("verify");
        let m = gguf_stub(dir.as_path(), "m.gguf", b"weights");
        let err = model_identity(dir.as_path(), &m, IdentityMode::Verify)
            .unwrap_err()
            .to_string();
        assert!(err.contains("no 'm.gguf.sha256' pin"), "{err}");
        let real = hash_file(&m).unwrap();
        std::fs::write(
            dir.as_path().join("m.gguf.sha256"),
            format!("{real}  m.gguf\n"),
        )
        .unwrap();
        assert_eq!(
            model_identity(dir.as_path(), &m, IdentityMode::Verify)
                .unwrap()
                .as_deref(),
            Some(real.as_str())
        );
        // A wrong pin is refused.
        std::fs::write(dir.as_path().join("m.gguf.sha256"), "0".repeat(64)).unwrap();
        assert!(model_identity(dir.as_path(), &m, IdentityMode::Verify).is_err());
        // A cache poisoned with the pin's value for the current size/mtime fools Digest mode, never Verify.
        let canon = std::fs::canonicalize(&m).unwrap();
        let (size, mtime_ns) = stamp(&canon).unwrap();
        let mut cache = BTreeMap::new();
        cache.insert(
            canon.to_string_lossy().into_owned(),
            CacheEntry {
                size,
                mtime_ns,
                sha256: "0".repeat(64),
            },
        );
        write_cache(&dir.as_path().join(CACHE_FILE), &cache);
        assert!(model_identity(dir.as_path(), &m, IdentityMode::Verify).is_err());
        // A pin file that is not a digest, or too large, is refused.
        std::fs::write(dir.as_path().join("m.gguf.sha256"), "not-a-digest").unwrap();
        assert!(read_pin(&m).is_err());
        std::fs::write(
            dir.as_path().join("m.gguf.sha256"),
            "a".repeat(MAX_PIN_BYTES as usize + 1),
        )
        .unwrap();
        assert!(read_pin(&m).is_err());
    }

    #[test]
    fn set_identity_is_order_sensitive_and_name_free() {
        let a = ("a".repeat(64), 10);
        let b = ("b".repeat(64), 20);
        assert_eq!(set_identity(std::slice::from_ref(&a)), a.0);
        let ab = set_identity(&[a.clone(), b.clone()]);
        assert_ne!(ab, set_identity(&[b, a]));
        assert!(is_sha256_hex(&ab));
        // A malformed cache file is ignored rather than trusted.
        let dir = tmp_dir("set");
        std::fs::write(dir.as_path().join(CACHE_FILE), "{not json").unwrap();
        assert!(read_cache(&dir.as_path().join(CACHE_FILE)).is_empty());
        assert!(IdentityMode::parse("verify").is_ok() && IdentityMode::parse("sometimes").is_err());
    }
}
