// =============================================================================
// File: crates/nexus-runtime/src/prefix_disk.rs
// Purpose: NXDB-32 (nexus-database plan) persistent prompt-prefix KV. The in-RAM prefix cache (LC-40) lets a
//          session reuse the KV pages of an earlier prompt that starts the same way, but it is empty after every
//          restart and holds at most a few entries. Agents and workflows send the same long system prompt / tool
//          list / template again and again, across restarts; this module keeps those prefixes on disk so the first
//          request after a restart reads the KV (milliseconds) instead of recomputing it (seconds on CPU).
//
//          Opt-in: `NEXUS_PREFIX_DISK_DIR=<dir>`; only used where the RAM prefix cache is on, never in the p2p-ai
//          profile. A prefix is written only after the RAM cache has served it once (proven reuse, like the NXDB-18
//          admission rule) unless `NEXUS_PREFIX_DISK_ADMIT=always`, and only when it has at least
//          `NEXUS_PREFIX_DISK_MIN_TOKENS` tokens. Writes happen on a background thread from the RAM entry's shared
//          (immutable) pages.
//
//          Layout: `<dir>/<model key, 32 hex>/<SHA-256(model key || tokens), 64 hex>.nxkv`, file format
//          `nxkv-prefix-v1`: magic `NXKVPFX1`, u32 header length, header JSON, the prompt token ids (u32 LE), then
//          per attention layer the key rows and value rows of every token (f32 LE), then a SHA-256 of everything
//          before it.
//
// Inputs:  token ids and KV rows from the runtime's own sessions (trusted, in-process); files in the operator's
//          prefix folder (untrusted at rest: size-capped, hash-checked, header validated, and the first page of KV
//          recomputed and compared before use, see engine.rs `NexusEngine::disk_prefix`).
// Outputs: prefix files, KV rows for the engine, counters.
// Security controls:
//   - Integrity (NIST SI-7, CWE-345, CWE-353): a SHA-256 trailer over the whole file is checked before anything is
//     parsed past the size check; the engine then recomputes the first page of KV and refuses the file unless it
//     matches exactly, which also catches a changed model, other weights precision or a different KV format.
//   - Data at rest (CWE-312, CWE-532): files hold prompt token ids and KV derived from prompts. The folder is
//     created owner-only (0700, files 0600 on Unix), symlinked folders and files are refused, nothing is logged
//     except counts, and the feature is opt-in and refused in the shared p2p-ai profile (timing side channel and
//     cross-user data, CWE-208). Encryption at rest is NOT provided: use an encrypted volume (accepted risk,
//     SECURITY-LOG 2026-12-12).
//   - Resource limits (CWE-400, CWE-770, CWE-190): total bytes cap with oldest-first eviction, a daily write budget
//     (drive wear, nexus-database NXDB-25 rule for background writers), entry count cap, header/token/layer caps
//     and checked arithmetic before any allocation.
//   - No path from data (CWE-22): file names are hex digests computed here; only `[0-9a-f]{64}.nxkv` regular
//     files directly in the model folder are read.
//   - Atomic writes (CWE-367, CWE-404): temp file created with create_new, fsync, rename; an existing name is never
//     overwritten (content-addressed, the same name means the same content).
// Dependencies: sha2 and serde_json (already in the workspace); std only otherwise.
// =============================================================================

use crate::engine::KV_PAGE_TOKENS;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// File format label.
pub const FORMAT: &str = "nxkv-prefix-v1";
const MAGIC: &[u8; 8] = b"NXKVPFX1";
/// Largest header JSON accepted.
const MAX_HEADER_BYTES: usize = 1 << 20;
/// Most layers in a file.
const MAX_LAYERS: usize = 4096;
/// Largest per-token stride (values) of one layer.
const MAX_STRIDE: usize = 1 << 20;
/// Most tokens in one prefix file.
const MAX_TOKENS: usize = 1 << 20;
/// Most prefix files indexed per model.
const MAX_ENTRIES: usize = 4096;

/// Off in the p2p-ai profile (set once at start by `main`).
static FORBIDDEN: AtomicBool = AtomicBool::new(false);
/// Serialises the daily write ledger between engines of one process.
static LEDGER_LOCK: Mutex<()> = Mutex::new(());

/// Turns the feature off for this process (p2p-ai profile: one runtime serves several people, CWE-208).
pub fn forbid() {
    FORBIDDEN.store(true, Ordering::Relaxed);
}

/// Settings from the environment.
#[derive(Debug, Clone)]
pub struct DiskCfg {
    pub dir: PathBuf,
    /// Total bytes of prefix files kept (oldest evicted first).
    pub max_bytes: u64,
    /// Shortest prefix written, tokens (shorter ones are cheap to recompute).
    pub min_tokens: usize,
    /// Bytes written per UTC day at most (drive wear budget).
    pub write_budget_day: u64,
    /// Write at the first RAM insert instead of after the first RAM reuse.
    pub admit_always: bool,
}

impl DiskCfg {
    /// Reads `NEXUS_PREFIX_DISK_DIR` (required), `NEXUS_PREFIX_DISK_MIB` (64..=1,048,576, default 4096),
    /// `NEXUS_PREFIX_DISK_MIN_TOKENS` (16..=1,048,576, default 256), `NEXUS_PREFIX_DISK_WRITE_MIB_DAY`
    /// (16..=1,048,576, default 4096) and `NEXUS_PREFIX_DISK_ADMIT` (`reuse` default, `always`).
    /// None when the folder is not set, empty, or the feature is forbidden in this process.
    pub fn from_env() -> Option<Self> {
        if FORBIDDEN.load(Ordering::Relaxed) {
            return None;
        }
        let dir = std::env::var_os("NEXUS_PREFIX_DISK_DIR").filter(|v| !v.is_empty())?;
        let num = |k: &str, d: u64, lo: u64, hi: u64| -> u64 {
            std::env::var(k)
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .map_or(d, |v| v.clamp(lo, hi))
        };
        Some(Self {
            dir: PathBuf::from(dir),
            max_bytes: num("NEXUS_PREFIX_DISK_MIB", 4096, 64, 1 << 20) << 20,
            min_tokens: num(
                "NEXUS_PREFIX_DISK_MIN_TOKENS",
                256,
                KV_PAGE_TOKENS as u64,
                MAX_TOKENS as u64,
            ) as usize,
            write_budget_day: num("NEXUS_PREFIX_DISK_WRITE_MIB_DAY", 4096, 16, 1 << 20) << 20,
            admit_always: matches!(
                std::env::var("NEXUS_PREFIX_DISK_ADMIT").as_deref(),
                Ok("always")
            ),
        })
    }
}

/// One attention layer's rows in a prefix file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LayerHead {
    /// Values per token (`num_kv_heads * head_dim`).
    pub stride: usize,
    /// KV page format the rows were taken from (`f32` or `f16`; must equal the session's).
    pub store: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    format: String,
    model_key: String,
    tokens: usize,
    page_tokens: usize,
    layers: Vec<Option<LayerHead>>,
    runtime: String,
}

/// A loaded prefix: token ids and, per layer, `(key rows, value rows)` (`tokens * stride` values each).
pub struct Loaded {
    pub tokens: Vec<u32>,
    pub layers: Vec<Option<(LayerHead, Vec<f32>, Vec<f32>)>>,
}

/// Rows of one layer to write.
pub struct LayerRows {
    pub head: LayerHead,
    pub k: Vec<f32>,
    pub v: Vec<f32>,
}

/// Counters (all since the engine attached the store).
#[derive(Debug, Clone, Default, Serialize)]
pub struct DiskStats {
    pub entries: usize,
    pub bytes: u64,
    /// Prefixes served from disk (after every check).
    pub hits: u64,
    pub hit_tokens: u64,
    /// Load time of those hits (read + hash + rows + first-page check), ms.
    pub load_ms_total: u64,
    /// Files refused: bad hash, bad header, or first page not matching a recompute (deleted).
    pub rejected: u64,
    pub writes: u64,
    pub write_bytes: u64,
    /// Writes skipped because the daily write budget was used up.
    pub skipped_budget: u64,
    pub write_errors: u64,
    pub evicted: u64,
}

#[derive(Clone)]
struct Entry {
    tokens: Arc<Vec<u32>>,
    name: String,
    bytes: u64,
}

/// A model's prefix folder.
pub struct PrefixDisk {
    root: PathBuf,
    model_key: String,
    cfg: DiskCfg,
    index: Mutex<Vec<Entry>>,
    hits: AtomicU64,
    hit_tokens: AtomicU64,
    load_ms: AtomicU64,
    rejected: AtomicU64,
    writes: AtomicU64,
    write_bytes: AtomicU64,
    skipped_budget: AtomicU64,
    write_errors: AtomicU64,
    evicted: AtomicU64,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn err(m: &str) -> String {
    m.to_string()
}

/// Model key: SHA-256 over the model's file name, size and modification time (and the format label). It only picks
/// the folder; it is not what makes a file safe to use (the first-page recompute is), so it does not need to hash
/// gigabytes of weights.
pub fn model_key(model_path: &Path) -> Result<String, String> {
    let meta =
        std::fs::metadata(model_path).map_err(|_| err("cannot read the model file's metadata"))?;
    let canon =
        std::fs::canonicalize(model_path).map_err(|_| err("cannot resolve the model path"))?;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    let mut h = Sha256::new();
    h.update(FORMAT.as_bytes());
    h.update(b"\n");
    h.update(canon.to_string_lossy().as_bytes());
    h.update(b"\n");
    h.update(meta.len().to_le_bytes());
    h.update(mtime.to_le_bytes());
    Ok(hex(&h.finalize()))
}

/// SECURITY: refuses a path that is a symlink (CWE-59); a missing path is fine (created later).
fn not_symlink(p: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.file_type().is_symlink() => Err(err("prefix folder must not be a symlink")),
        _ => Ok(()),
    }
}

/// Creates `p` (and parents) and makes it owner-only on Unix.
fn owner_only_dir(p: &Path) -> Result<(), String> {
    not_symlink(p)?;
    std::fs::create_dir_all(p).map_err(|_| err("cannot create the prefix folder"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // SECURITY: prompts at rest are owner-only (CWE-732).
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700))
            .map_err(|_| err("cannot restrict the prefix folder"))?;
    }
    Ok(())
}

fn valid_name(n: &str) -> bool {
    n.len() == 69
        && n.ends_with(".nxkv")
        && n[..64]
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

/// Reads the header and token ids of a prefix file (not the rows; those are checked at load).
fn read_head(path: &Path) -> Result<(Header, Vec<u32>, u64), String> {
    let m = std::fs::symlink_metadata(path).map_err(|_| err("unreadable"))?;
    if !m.file_type().is_file() {
        return Err(err("not a regular file"));
    }
    let mut f = std::fs::File::open(path).map_err(|_| err("unreadable"))?;
    let mut head = [0u8; 12];
    f.read_exact(&mut head).map_err(|_| err("too short"))?;
    if &head[..8] != MAGIC {
        return Err(err("not a prefix file"));
    }
    let hl = u32::from_le_bytes(head[8..12].try_into().expect("4 bytes")) as usize;
    if hl == 0 || hl > MAX_HEADER_BYTES {
        return Err(err("header size out of range"));
    }
    let mut hb = vec![0u8; hl];
    f.read_exact(&mut hb).map_err(|_| err("too short"))?;
    let h: Header = serde_json::from_slice(&hb).map_err(|_| err("bad header"))?;
    if h.tokens == 0 || h.tokens > MAX_TOKENS || h.layers.len() > MAX_LAYERS {
        return Err(err("header out of range"));
    }
    let mut tb = vec![0u8; h.tokens * 4];
    f.read_exact(&mut tb).map_err(|_| err("too short"))?;
    let toks = tb
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes(c.try_into().expect("4 bytes")))
        .collect();
    Ok((h, toks, m.len()))
}

/// Expected total file length for a header, with checked arithmetic (CWE-190).
fn expected_len(h: &Header, header_len: usize) -> Option<u64> {
    let mut n: u64 = 12u64
        .checked_add(header_len as u64)?
        .checked_add((h.tokens as u64).checked_mul(4)?)?;
    for l in h.layers.iter().flatten() {
        if l.stride == 0 || l.stride > MAX_STRIDE || !matches!(l.store.as_str(), "f32" | "f16") {
            return None;
        }
        n = n.checked_add(
            (h.tokens as u64)
                .checked_mul(l.stride as u64)?
                .checked_mul(8)?,
        )?;
    }
    n.checked_add(32)
}

fn utc_day() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() / 86_400)
}

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Ledger {
    day: u64,
    bytes: u64,
}

impl PrefixDisk {
    /// Opens (creating if needed) the model's prefix folder under `cfg.dir` and indexes its files (headers only).
    /// Files that cannot be read as prefix files are skipped (and not deleted: they may belong to a newer version).
    pub fn open(cfg: DiskCfg, model_key: &str) -> Result<Arc<Self>, String> {
        if model_key.len() != 64 || !model_key.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(err("model key must be 64 hex characters"));
        }
        owner_only_dir(&cfg.dir)?;
        let root = cfg.dir.join(&model_key[..32]);
        owner_only_dir(&root)?;
        let mut entries = Vec::new();
        if let Ok(rd) = std::fs::read_dir(&root) {
            for e in rd.flatten() {
                let Ok(name) = e.file_name().into_string() else {
                    continue;
                };
                if !valid_name(&name) || entries.len() >= MAX_ENTRIES {
                    continue;
                }
                if let Ok((h, toks, bytes)) = read_head(&root.join(&name)) {
                    if h.format == FORMAT
                        && h.model_key == model_key
                        && h.page_tokens == KV_PAGE_TOKENS
                    {
                        entries.push(Entry {
                            tokens: Arc::new(toks),
                            name,
                            bytes,
                        });
                    }
                }
            }
        }
        Ok(Arc::new(Self {
            root,
            model_key: model_key.to_string(),
            cfg,
            index: Mutex::new(entries),
            hits: AtomicU64::new(0),
            hit_tokens: AtomicU64::new(0),
            load_ms: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            writes: AtomicU64::new(0),
            write_bytes: AtomicU64::new(0),
            skipped_budget: AtomicU64::new(0),
            write_errors: AtomicU64::new(0),
            evicted: AtomicU64::new(0),
        }))
    }

    /// The settings in use.
    pub fn cfg(&self) -> &DiskCfg {
        &self.cfg
    }

    /// Longest whole-page prefix (at most `usable` tokens, at least `min_tokens`) that `prompt` shares with a file:
    /// `(tokens, file name)`.
    pub fn best(&self, prompt: &[u32], usable: usize) -> Option<(usize, String)> {
        let idx = self.index.lock().unwrap_or_else(|p| p.into_inner());
        idx.iter()
            .map(|e| {
                let c = e
                    .tokens
                    .iter()
                    .zip(prompt)
                    .take(usable)
                    .take_while(|(a, b)| a == b)
                    .count();
                (c / KV_PAGE_TOKENS * KV_PAGE_TOKENS, &e.name)
            })
            .filter(|(k, _)| *k >= self.cfg.min_tokens.max(KV_PAGE_TOKENS))
            .max_by_key(|(k, _)| *k)
            .map(|(k, n)| (k, n.clone()))
    }

    /// Reads and checks a prefix file: size cap, SHA-256 trailer, header, exact length. The caller still compares
    /// the first page with a recompute before using the rows.
    pub fn load(&self, name: &str) -> Result<Loaded, String> {
        if !valid_name(name) {
            return Err(err("bad file name"));
        }
        let path = self.root.join(name);
        let m = std::fs::symlink_metadata(&path).map_err(|_| err("unreadable"))?;
        if !m.file_type().is_file() || m.len() > self.cfg.max_bytes || m.len() < 44 {
            return Err(err("prefix file size out of range"));
        }
        let mut b = Vec::with_capacity(m.len() as usize);
        std::fs::File::open(&path)
            .and_then(|f| f.take(self.cfg.max_bytes).read_to_end(&mut b))
            .map_err(|_| err("unreadable"))?;
        let (body, trailer) = b.split_at(b.len() - 32);
        // SECURITY: integrity before parsing anything past the size (NIST SI-7, CWE-353).
        if Sha256::digest(body).as_slice() != trailer {
            return Err(err("prefix file hash does not match"));
        }
        if &body[..8] != MAGIC {
            return Err(err("not a prefix file"));
        }
        let hl = u32::from_le_bytes(body[8..12].try_into().expect("4 bytes")) as usize;
        if hl == 0 || hl > MAX_HEADER_BYTES || 12 + hl > body.len() {
            return Err(err("header size out of range"));
        }
        let h: Header =
            serde_json::from_slice(&body[12..12 + hl]).map_err(|_| err("bad header"))?;
        if h.format != FORMAT
            || h.model_key != self.model_key
            || h.page_tokens != KV_PAGE_TOKENS
            || h.tokens == 0
            || h.tokens > MAX_TOKENS
            || h.layers.len() > MAX_LAYERS
            || expected_len(&h, hl) != Some(b.len() as u64)
        {
            return Err(err("prefix file header does not fit"));
        }
        let mut pos = 12 + hl;
        let tokens: Vec<u32> = body[pos..pos + h.tokens * 4]
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes(c.try_into().expect("4 bytes")))
            .collect();
        pos += h.tokens * 4;
        let mut layers = Vec::with_capacity(h.layers.len());
        let floats = |s: &[u8]| -> Vec<f32> {
            s.chunks_exact(4)
                .map(|c| f32::from_le_bytes(c.try_into().expect("4 bytes")))
                .collect()
        };
        for l in h.layers {
            match l {
                None => layers.push(None),
                Some(l) => {
                    // Lengths were checked by expected_len (exact file size), so these slices are in bounds.
                    let n = h.tokens * l.stride * 4;
                    let k = floats(&body[pos..pos + n]);
                    let v = floats(&body[pos + n..pos + 2 * n]);
                    pos += 2 * n;
                    layers.push(Some((l, k, v)));
                }
            }
        }
        Ok(Loaded { tokens, layers })
    }

    /// Records a served hit and marks the file as recently used (eviction is oldest first).
    pub fn note_hit(&self, name: &str, tokens: usize, ms: u64) {
        self.hits.fetch_add(1, Ordering::Relaxed);
        self.hit_tokens.fetch_add(tokens as u64, Ordering::Relaxed);
        self.load_ms.fetch_add(ms, Ordering::Relaxed);
        if let Ok(f) = std::fs::File::options()
            .write(true)
            .open(self.root.join(name))
        {
            let _ = f.set_modified(std::time::SystemTime::now());
        }
    }

    /// Drops a file that failed a check (from the index and from disk).
    pub fn reject(&self, name: &str) {
        self.rejected.fetch_add(1, Ordering::Relaxed);
        self.index
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|e| e.name != name);
        if valid_name(name) {
            let _ = std::fs::remove_file(self.root.join(name));
        }
    }

    /// Counters and the current index size.
    pub fn stats(&self) -> DiskStats {
        let idx = self.index.lock().unwrap_or_else(|p| p.into_inner());
        DiskStats {
            entries: idx.len(),
            bytes: idx.iter().map(|e| e.bytes).sum(),
            hits: self.hits.load(Ordering::Relaxed),
            hit_tokens: self.hit_tokens.load(Ordering::Relaxed),
            load_ms_total: self.load_ms.load(Ordering::Relaxed),
            rejected: self.rejected.load(Ordering::Relaxed),
            writes: self.writes.load(Ordering::Relaxed),
            write_bytes: self.write_bytes.load(Ordering::Relaxed),
            skipped_budget: self.skipped_budget.load(Ordering::Relaxed),
            write_errors: self.write_errors.load(Ordering::Relaxed),
            evicted: self.evicted.load(Ordering::Relaxed),
        }
    }

    /// File name for a prefix.
    fn name_for(&self, tokens: &[u32]) -> String {
        let mut h = Sha256::new();
        h.update(self.model_key.as_bytes());
        for t in tokens {
            h.update(t.to_le_bytes());
        }
        format!("{}.nxkv", hex(&h.finalize()))
    }

    /// True when a file for exactly these tokens is already indexed.
    pub fn has(&self, tokens: &[u32]) -> bool {
        let n = self.name_for(tokens);
        self.index
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .any(|e| e.name == n)
    }

    /// Charges `bytes` to today's write budget; false (nothing charged) when it would pass the budget.
    fn charge(&self, bytes: u64) -> bool {
        let _g = LEDGER_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let path = self.cfg.dir.join("write-ledger.json");
        let today = utc_day();
        let mut l: Ledger = std::fs::read(&path)
            .ok()
            .filter(|b| b.len() <= 4096)
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        if l.day != today {
            l = Ledger {
                day: today,
                bytes: 0,
            };
        }
        if l.bytes.saturating_add(bytes) > self.cfg.write_budget_day {
            return false;
        }
        l.bytes = l.bytes.saturating_add(bytes);
        let tmp = self.cfg.dir.join("write-ledger.json.tmp");
        let ok = serde_json::to_vec(&l)
            .ok()
            .and_then(|b| std::fs::write(&tmp, b).ok())
            .and_then(|_| std::fs::rename(&tmp, &path).ok())
            .is_some();
        ok
    }

    /// Writes one prefix file (call from a background thread). Skips silently when it exists, is too short, would
    /// pass the daily write budget, or would not fit the byte cap; evicts oldest files to stay under the cap.
    pub fn write(&self, tokens: &[u32], layers: Vec<Option<LayerRows>>) {
        if tokens.len() < self.cfg.min_tokens
            || tokens.len() > MAX_TOKENS
            || layers.len() > MAX_LAYERS
        {
            return;
        }
        let name = self.name_for(tokens);
        if self.has(tokens) {
            return;
        }
        let header = Header {
            format: FORMAT.to_string(),
            model_key: self.model_key.clone(),
            tokens: tokens.len(),
            page_tokens: KV_PAGE_TOKENS,
            layers: layers
                .iter()
                .map(|l| l.as_ref().map(|l| l.head.clone()))
                .collect(),
            runtime: env!("CARGO_PKG_VERSION").to_string(),
        };
        let Ok(hb) = serde_json::to_vec(&header) else {
            return;
        };
        // Every layer's rows must be exactly tokens x stride values (the export guarantees it; checked anyway).
        if layers
            .iter()
            .flatten()
            .any(|l| l.k.len() != tokens.len() * l.head.stride || l.v.len() != l.k.len())
        {
            self.write_errors.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let Some(total) = expected_len(&header, hb.len()) else {
            self.write_errors.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if total > self.cfg.max_bytes {
            return;
        }
        if !self.charge(total) {
            self.skipped_budget.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let tmp = self.root.join(format!("{name}.tmp-{}", std::process::id()));
        let res = (|| -> std::io::Result<()> {
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            let f = o.open(&tmp)?;
            let mut w = std::io::BufWriter::with_capacity(1 << 20, f);
            let mut h = Sha256::new();
            let mut put =
                |w: &mut std::io::BufWriter<std::fs::File>, b: &[u8]| -> std::io::Result<()> {
                    h.update(b);
                    w.write_all(b)
                };
            put(&mut w, MAGIC)?;
            put(&mut w, &(hb.len() as u32).to_le_bytes())?;
            put(&mut w, &hb)?;
            let tb: Vec<u8> = tokens.iter().flat_map(|t| t.to_le_bytes()).collect();
            put(&mut w, &tb)?;
            let mut buf = Vec::with_capacity(1 << 20);
            for l in layers.iter().flatten() {
                for part in [&l.k, &l.v] {
                    for chunk in part.chunks(1 << 18) {
                        buf.clear();
                        buf.extend(chunk.iter().flat_map(|x| x.to_le_bytes()));
                        put(&mut w, &buf)?;
                    }
                }
            }
            let digest = h.finalize();
            w.write_all(&digest)?;
            let f = w.into_inner().map_err(|e| e.into_error())?;
            f.sync_all()?;
            Ok(())
        })();
        let dest = self.root.join(&name);
        // Content-addressed: if another writer published the same name first, keep theirs (never overwrite).
        let published = res.is_ok() && !dest.exists() && std::fs::rename(&tmp, &dest).is_ok();
        let _ = std::fs::remove_file(&tmp);
        if !published {
            if res.is_err() {
                self.write_errors.fetch_add(1, Ordering::Relaxed);
            }
            return;
        }
        self.writes.fetch_add(1, Ordering::Relaxed);
        self.write_bytes.fetch_add(total, Ordering::Relaxed);
        let mut idx = self.index.lock().unwrap_or_else(|p| p.into_inner());
        idx.push(Entry {
            tokens: Arc::new(tokens.to_vec()),
            name,
            bytes: total,
        });
        // Bounded by bytes and entries: evict the least recently used files (modification time; hits refresh it).
        while idx.len() > MAX_ENTRIES
            || idx.iter().map(|e| e.bytes).sum::<u64>() > self.cfg.max_bytes
        {
            let oldest = idx
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| {
                    std::fs::metadata(self.root.join(&e.name))
                        .and_then(|m| m.modified())
                        .unwrap_or(std::time::UNIX_EPOCH)
                })
                .map(|(i, _)| i);
            let Some(i) = oldest else { break };
            let e = idx.remove(i);
            let _ = std::fs::remove_file(self.root.join(&e.name));
            self.evicted.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(dir: &Path) -> DiskCfg {
        DiskCfg {
            dir: dir.to_path_buf(),
            max_bytes: 64 << 20,
            min_tokens: 32,
            write_budget_day: 64 << 20,
            admit_always: false,
        }
    }

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxkv-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn rows(n: usize, stride: usize, seed: f32) -> LayerRows {
        LayerRows {
            head: LayerHead {
                stride,
                store: "f32".into(),
            },
            k: (0..n * stride).map(|i| i as f32 * 0.5 + seed).collect(),
            v: (0..n * stride).map(|i| -(i as f32) + seed).collect(),
        }
    }

    #[test]
    fn write_index_load_round_trip_and_checks() {
        let d = tmp("rt");
        let key = "ab".repeat(32);
        let disk = PrefixDisk::open(cfg(&d), &key).unwrap();
        let toks: Vec<u32> = (0..48).collect();
        // Too short (min 32 tokens) is not written; 48 tokens is.
        disk.write(&toks[..16], vec![Some(rows(16, 8, 1.0))]);
        assert_eq!(disk.stats().writes, 0);
        disk.write(
            &toks,
            vec![None, Some(rows(48, 8, 1.0)), Some(rows(48, 4, 2.0))],
        );
        let s = disk.stats();
        assert_eq!((s.writes, s.entries), (1, 1));
        // Longest whole-page prefix: a prompt sharing 40 tokens matches 32 (two pages); 20 tokens is under the min.
        let mut p: Vec<u32> = (0..40).collect();
        p.extend([999, 998]);
        let (k, name) = disk.best(&p, p.len() - 1).unwrap();
        assert_eq!(k, 32);
        assert!(disk.best(&toks[..20], 19).is_none());
        let l = disk.load(&name).unwrap();
        assert_eq!(l.tokens, toks);
        assert!(l.layers[0].is_none());
        let (h, k1, v1) = l.layers[1].as_ref().unwrap();
        assert_eq!((h.stride, k1.len(), v1.len()), (8, 48 * 8, 48 * 8));
        assert_eq!(k1[..], rows(48, 8, 1.0).k[..]);
        // A reopened store indexes the same file (survives a restart).
        let again = PrefixDisk::open(cfg(&d), &key).unwrap();
        assert_eq!(again.stats().entries, 1);
        // Another model key sees nothing.
        assert_eq!(
            PrefixDisk::open(cfg(&d), &"cd".repeat(32))
                .unwrap()
                .stats()
                .entries,
            0
        );
        // A flipped byte fails the hash; reject removes the file.
        let path = d.join(&key[..32]).join(&name);
        let mut b = std::fs::read(&path).unwrap();
        let mid = b.len() / 2;
        b[mid] ^= 1;
        std::fs::write(&path, &b).unwrap();
        assert!(again.load(&name).is_err());
        again.reject(&name);
        assert!(!path.exists());
        assert!(again.load("../../etc/passwd").is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn byte_cap_evicts_and_budget_skips() {
        let d = tmp("cap");
        let key = "ef".repeat(32);
        let mut c = cfg(&d);
        // One file of 64 tokens x stride 1024 x 2 x 4 B = 512 KiB (plus header); cap ~1.2 files.
        c.max_bytes = 640 << 10;
        let disk = PrefixDisk::open(c.clone(), &key).unwrap();
        let a: Vec<u32> = (0..64).collect();
        let b: Vec<u32> = (100..164).collect();
        disk.write(&a, vec![Some(rows(64, 1024, 0.0))]);
        disk.write(&b, vec![Some(rows(64, 1024, 0.0))]);
        let s = disk.stats();
        assert_eq!((s.writes, s.entries, s.evicted), (2, 1, 1));
        // Daily budget: a fresh folder with a 1 MiB budget takes one such file (~513 KiB), then skips.
        let d2 = tmp("budget");
        let mut c2 = cfg(&d2);
        c2.write_budget_day = 1 << 20;
        let disk2 = PrefixDisk::open(c2, &key).unwrap();
        for i in 0..3u32 {
            let t: Vec<u32> = (i * 1000..i * 1000 + 64).collect();
            disk2.write(&t, vec![Some(rows(64, 1024, 0.0))]);
        }
        let s2 = disk2.stats();
        assert_eq!((s2.writes, s2.skipped_budget), (1, 2));
        std::fs::remove_dir_all(&d).unwrap();
        std::fs::remove_dir_all(&d2).unwrap();
    }

    #[test]
    fn folder_is_owner_only_and_symlinks_refused() {
        let d = tmp("perm");
        let _ = PrefixDisk::open(cfg(&d), &"01".repeat(32)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};
            assert_eq!(
                std::fs::metadata(&d).unwrap().permissions().mode() & 0o777,
                0o700
            );
            let link = tmp("link");
            symlink(&d, &link).unwrap();
            assert!(PrefixDisk::open(cfg(&link), &"01".repeat(32)).is_err());
            std::fs::remove_file(&link).unwrap();
        }
        assert!(PrefixDisk::open(cfg(&d), "not-hex").is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
