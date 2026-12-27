// =============================================================================
// Security references in this file: NIST SI-7, CWE-345, CWE-353, CWE-312, CWE-532, CWE-208, CWE-400, CWE-770 (cited in the comments below).
//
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
//          per attention layer the key side and the value side, then a SHA-256 of everything before it.
//
//          A side (NXDB-81, 2026-12-26) holds the KV pages' own values, never decoded and quantized again: first
//          page 0's rows as exact f32, for the formats that keep that page exact (`int8c`, `k8v5`), then the columns
//          of the layer's `kv_store::RowForm`, each with a fixed number of bytes per token. For an `f32` layer that
//          is simply every row as f32 LE, the layout this format always had. A latent (MLA) layer has one row per
//          token and therefore one side. Before that date `f16` halves went out as f32 (twice the bytes), a latent
//          row was written twice, and an `int8c` or `k8v5` cache was never written at all. Files written then still
//          load; older runtimes skip the new ones, because their headers refuse unknown keys.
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
//   - BSL-14 (2026-12-13): chained files (`nxkv-prefix-v2-chain`) hold only the rows past a parent prefix; every
//     file of a chain is hash-checked and token/layout continuity is checked before rows are joined (CWE-345); chain
//     depth is capped (CWE-400, CWE-835); eviction takes leaves only. A free-space floor skips writes that would
//     leave the volume under `NEXUS_PREFIX_DISK_FLOOR_MIB` (CWE-400).
// Attribution: chaining and the free-space floor follow Basalt's conversation store (`include/basalt/core/
//          conversation_store.hpp`, `docs/running.md`; https://github.com/jesdga95/basalt, MIT, (c) 2026 Jesús
//          Gulfo). No code copied: Basalt stores per-block K/V files; NEXUS chains per-turn files.
//   - Quantized rows (NXDB-81; CWE-20, CWE-345): the header alone fixes the exact file length, scales that are not
//     finite numbers are refused, and a SHA-256 of page 0's exact rows (`page0`) ties a chained file to the page its
//     codes were centred on, so rows quantized around another page 0 are never joined.
// Dependencies: sha2 and serde_json (already in the workspace); std only otherwise.
// =============================================================================

use crate::engine::KV_PAGE_TOKENS;
use crate::kv_store::RowForm;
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
/// BSL-14b: label of a chained file (holds only the rows past its parent's tokens).
pub const FORMAT_CHAIN: &str = "nxkv-prefix-v2-chain";
/// BSL-14b: most files in one chain (a deeper prefix is written whole again, as a new root).
const MAX_CHAIN: usize = 64;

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
    /// BSL-14a: free bytes the prefix folder's volume must keep after a write (`NEXUS_PREFIX_DISK_FLOOR_MIB`,
    /// default 4 GiB, as Basalt's conversation store); a write that would cross it is skipped.
    pub free_floor: u64,
}

impl DiskCfg {
    /// Reads `NEXUS_PREFIX_DISK_DIR` (required), `NEXUS_PREFIX_DISK_MIB` (64..=1,048,576, default 4096),
    /// `NEXUS_PREFIX_DISK_MIN_TOKENS` (16..=1,048,576, default 256), `NEXUS_PREFIX_DISK_WRITE_MIB_DAY`
    /// (16..=1,048,576, default 4096), `NEXUS_PREFIX_DISK_ADMIT` (`reuse` default, `always`) and
    /// `NEXUS_PREFIX_DISK_FLOOR_MIB` (0..=16,777,216, default 4096; BSL-14a free-space floor).
    /// None when the folder is not set, empty, or the feature is forbidden in this process, and always in ephemeral
    /// mode.
    pub fn from_env() -> Option<Self> {
        // SECURITY: ephemeral mode writes no prompt to disk, whatever NEXUS_PREFIX_DISK_DIR says (CWE-312, NIST SC-28).
        if FORBIDDEN.load(Ordering::Relaxed)
            || crate::fourth_mode_assurance::ephemeral_mode_enabled()
        {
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
            free_floor: num("NEXUS_PREFIX_DISK_FLOOR_MIB", 4096, 0, 1 << 24) << 20,
        })
    }
}

/// One attention layer's rows in a prefix file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LayerHead {
    /// Values per token (`num_kv_heads * head_dim`).
    pub stride: usize,
    /// KV page format the rows were taken from (`f32`, `f16`, `int8c` or `k8v5`; must equal the session's).
    pub store: String,
    /// NXDB-81: values per int8 scale (`int8c`) or the head size (`k8v5`); 0 and absent where rows hold no scales.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub group: usize,
    /// NXDB-81: a multi-head latent (MLA) layer, whose one row per token is both key and value: the file holds one
    /// side. Absent in files written before 2026-12-26, which hold that row twice.
    #[serde(default, skip_serializing_if = "is_false")]
    pub latent: bool,
    /// NXDB-81: the rows are the IEEE halves the cache holds (two bytes a value) instead of `f32`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub half: bool,
}

/// NXDB-81: how a layer's rows are laid out in its file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Forms {
    pub key: RowForm,
    pub value: RowForm,
    /// Page 0 is stored as exact `f32` rows in front of the columns: later pages were quantized around its mean key.
    pub page0_exact: bool,
}

impl LayerHead {
    /// The layout these header fields stand for.
    ///
    /// Returns `None` for any combination this build does not write, so a format name or flag it does not know is
    /// refused before a byte of the rows is looked at (allow-list, CWE-20).
    pub(crate) fn forms(&self) -> Option<Forms> {
        let (key, value, page0_exact) = match (self.store.as_str(), self.group, self.half) {
            // An `f16` layer without `half` is a file from before 2026-12-26, or has a page that was widened.
            ("f32" | "f16", 0, false) => (RowForm::F32, RowForm::F32, false),
            ("f16", 0, true) => (RowForm::Half, RowForm::Half, false),
            ("int8c", 1.., false) => (RowForm::Int8, RowForm::Int8, true),
            ("k8v5", 1.., false) if !self.latent => (RowForm::K8, RowForm::V5, true),
            // A head size `k8v5` cannot rotate: the cache keeps `f16` pages after its exact page 0.
            ("k8v5", 0, true) if !self.latent => (RowForm::Half, RowForm::Half, true),
            _ => return None,
        };
        Some(Forms {
            key,
            value,
            page0_exact,
        })
    }

    /// Bytes of each part of one side (page 0's exact rows, then each column) for `page0` tokens inside page 0 and
    /// `rest` tokens past it. `None`: refused layout or overflow (CWE-190).
    fn part_lens(&self, value: bool, page0: usize, rest: usize) -> Option<Vec<usize>> {
        if self.stride == 0 || self.stride > MAX_STRIDE {
            return None;
        }
        let f = self.forms()?;
        let form = if value { f.value } else { f.key };
        // Without an exact page 0 the columns hold every token.
        let (exact, cols) = if f.page0_exact {
            (page0, rest)
        } else {
            (0, page0.checked_add(rest)?)
        };
        let mut out = vec![exact.checked_mul(self.stride)?.checked_mul(4)?];
        for w in form.widths(self.stride, self.group)? {
            out.push(w.checked_mul(cols)?);
        }
        Some(out)
    }

    /// How many sides the file holds: a latent layer's single row per token is stored once.
    fn sides(&self) -> usize {
        if self.latent {
            1
        } else {
            2
        }
    }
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
    /// BSL-14b: file name of the prefix this file extends (`FORMAT_CHAIN` only). Older runtimes refuse a header
    /// with this key (`deny_unknown_fields`), so a chained file is never half-read by them (fail closed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parent: Option<String>,
    /// BSL-14b: tokens held by the parent chain; this file's rows cover tokens `parent_tokens..tokens`.
    #[serde(default, skip_serializing_if = "is_zero")]
    parent_tokens: usize,
    /// BSL-14b: files between this one and its root (root = 0).
    #[serde(default, skip_serializing_if = "is_zero")]
    depth: usize,
    /// NXDB-81: SHA-256 (hex) over page 0's exact rows of every layer that stores them ([`page0_digest`]); absent
    /// when no layer does. The later rows were quantized around that page's mean key, so a file may only extend one
    /// with the same value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    page0: Option<String>,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl Header {
    /// Rows this file holds: all tokens for a root file, the tokens past the parent for a chained one.
    fn own_tokens(&self) -> usize {
        self.tokens.saturating_sub(self.parent_tokens)
    }

    /// NXDB-81: this file's own tokens as (inside page 0, past page 0).
    fn split(&self) -> (usize, usize) {
        let own = self.own_tokens();
        let page0 = own.min(KV_PAGE_TOKENS.saturating_sub(self.parent_tokens));
        (page0, own - page0)
    }

    /// SECURITY: `page0` is present exactly when a layer stores an exact page 0, and is a SHA-256 in lowercase hex
    /// (CWE-20), so a file whose rows need that page can never pass as one that does not.
    fn page0_ok(&self) -> bool {
        let needed = self
            .layers
            .iter()
            .flatten()
            .any(|l| l.forms().is_some_and(|f| f.page0_exact));
        self.page0.as_deref().map_or(!needed, |d| {
            needed
                && d.len() == 64
                && d.bytes()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        })
    }

    /// SECURITY: the chain fields must agree with the format label (CWE-20): a root has none, a chained file has a
    /// valid parent name, `0 < parent_tokens < tokens` and `1 <= depth <= MAX_CHAIN`.
    fn chain_ok(&self) -> bool {
        match self.format.as_str() {
            FORMAT => self.parent.is_none() && self.parent_tokens == 0 && self.depth == 0,
            FORMAT_CHAIN => {
                self.parent.as_deref().is_some_and(valid_name)
                    && self.parent_tokens > 0
                    && self.parent_tokens < self.tokens
                    && (1..=MAX_CHAIN).contains(&self.depth)
            }
            _ => false,
        }
    }
}

/// One side (the keys, or the values) of a layer, as its file holds it (little endian).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Side {
    /// Page 0's rows as exact `f32`, for a format that keeps that page exact; empty otherwise.
    pub exact: Vec<u8>,
    /// The other rows: the columns of the layer's [`RowForm`], each a fixed number of bytes per token.
    pub cols: Vec<Vec<u8>>,
}

impl Side {
    /// The parts in file order.
    fn parts(&self) -> impl Iterator<Item = &Vec<u8>> {
        std::iter::once(&self.exact).chain(&self.cols)
    }

    /// Appends the rows of `next`, which hold the tokens right after this side's; `false` when the column counts
    /// differ (never for two sides of the same layer head).
    fn join(&mut self, next: &Side) -> bool {
        if self.cols.len() != next.cols.len() {
            return false;
        }
        self.exact.extend_from_slice(&next.exact);
        for (a, b) in self.cols.iter_mut().zip(&next.cols) {
            a.extend_from_slice(b);
        }
        true
    }
}

/// One layer's rows, to write or as loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerRows {
    pub head: LayerHead,
    /// Key rows; for a latent layer the one row per token.
    pub k: Side,
    /// Value rows; `None` exactly for a latent layer.
    pub v: Option<Side>,
}

impl LayerRows {
    fn sides(&self) -> impl Iterator<Item = &Side> {
        std::iter::once(&self.k).chain(self.v.as_ref())
    }

    /// The byte runs of this layer for tokens `skip..tokens`, in file order.
    ///
    /// Returns `None` when the layer does not hold exactly `tokens` tokens in the layout its head names. The file
    /// length is computed from the header alone, so a mismatch must stop the write (fail closed, NIST SI-7).
    fn runs(&self, tokens: usize, skip: usize) -> Option<Vec<&[u8]>> {
        if self.v.is_some() == self.head.latent {
            return None;
        }
        let split = |t: usize| (t.min(KV_PAGE_TOKENS), t.saturating_sub(KV_PAGE_TOKENS));
        let ((p0, rest), (sp0, srest)) = (split(tokens), split(skip));
        let mut out = Vec::new();
        for (i, side) in self.sides().enumerate() {
            let want = self.head.part_lens(i == 1, p0, rest)?;
            let from = self.head.part_lens(i == 1, sp0, srest)?;
            if side.cols.len() + 1 != want.len() {
                return None;
            }
            for ((part, w), f) in side.parts().zip(want).zip(from) {
                if part.len() != w {
                    return None;
                }
                out.push(part.get(f..)?);
            }
        }
        Some(out)
    }

    /// Takes one layer's rows off the front of `b` (`page0` tokens inside page 0, `rest` past it).
    ///
    /// Returns `None` for a layout this build does not know or when `b` is too short. SECURITY: every length is
    /// computed with checked arithmetic and every slice is checked, whatever the header claims (CWE-125, CWE-190).
    fn read(head: LayerHead, page0: usize, rest: usize, b: &mut &[u8]) -> Option<Self> {
        let mut side = |value: bool| -> Option<Side> {
            let mut parts = Vec::new();
            for n in head.part_lens(value, page0, rest)? {
                let (part, tail) = b.split_at_checked(n)?;
                parts.push(part.to_vec());
                *b = tail;
            }
            let cols = parts.split_off(1);
            Some(Side {
                exact: parts.pop()?,
                cols,
            })
        };
        let k = side(false)?;
        let v = if head.latent { None } else { Some(side(true)?) };
        Some(Self { head, k, v })
    }

    /// Appends the rows of `next` (the tokens right after this layer's); `false` when the layouts differ.
    fn join(&mut self, next: &Self) -> bool {
        self.head == next.head
            && self.k.join(&next.k)
            && match (&mut self.v, &next.v) {
                (Some(a), Some(b)) => a.join(b),
                (None, None) => true,
                _ => false,
            }
    }
}

/// NXDB-81: SHA-256 (hex) over page 0's exact rows of every layer that keeps them; `None` when none does.
///
/// Later rows of those formats were quantized after subtracting the mean key of this page, and the reader derives the
/// mean from it again, so rows centred on another page 0 would decode to other values without any error. Each side is
/// hashed with its layer number and length, so rows cannot change place unseen.
fn page0_digest(layers: &[Option<LayerRows>]) -> Option<String> {
    let mut h = Sha256::new();
    let mut any = false;
    for (i, l) in layers.iter().enumerate() {
        let Some(l) = l else { continue };
        if !l.head.forms().is_some_and(|f| f.page0_exact) {
            continue;
        }
        any = true;
        for side in l.sides() {
            h.update((i as u64).to_le_bytes());
            h.update((side.exact.len() as u64).to_le_bytes());
            h.update(&side.exact);
        }
    }
    any.then(|| hex(&h.finalize()))
}

/// A loaded prefix: token ids and, per layer, the rows of all of them.
pub struct Loaded {
    pub tokens: Vec<u32>,
    pub layers: Vec<Option<LayerRows>>,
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
    /// BSL-14a: writes skipped because the volume would fall under the free-space floor.
    pub skipped_floor: u64,
    pub write_errors: u64,
    pub evicted: u64,
}

#[derive(Clone)]
struct Entry {
    tokens: Arc<Vec<u32>>,
    name: String,
    bytes: u64,
    /// BSL-14b: the file this one extends, and its depth in the chain.
    parent: Option<String>,
    depth: usize,
    /// Layer heads, so a child is only chained onto a parent with the same KV layout.
    heads: Arc<Vec<Option<LayerHead>>>,
    /// NXDB-81: the page 0 its quantized rows are centred on (`Header::page0`), for the same check.
    page0: Option<String>,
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
    skipped_floor: AtomicU64,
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
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect();
    Ok((h, toks, m.len()))
}

/// Expected total file length for a header, with checked arithmetic (CWE-190); `None` also for a layer layout this
/// build does not know.
fn expected_len(h: &Header, header_len: usize) -> Option<u64> {
    let mut n: u64 = 12u64
        .checked_add(header_len as u64)?
        .checked_add((h.tokens as u64).checked_mul(4)?)?;
    let (page0, rest) = h.split();
    for l in h.layers.iter().flatten() {
        for side in 0..l.sides() {
            for part in l.part_lens(side == 1, page0, rest)? {
                n = n.checked_add(part as u64)?;
            }
        }
    }
    n.checked_add(32)
}

/// BSL-14b: `NEXUS_PREFIX_DISK_CHAIN=0|off` writes whole files only (A/B); chaining is on otherwise.
fn chain_on() -> bool {
    !matches!(
        std::env::var("NEXUS_PREFIX_DISK_CHAIN")
            .as_deref()
            .map(str::trim),
        Ok("0" | "off" | "false")
    )
}

/// BSL-14b: removes index entries whose parent is not indexed (repeated until none is left), deleting their files
/// when `root` is given. Bounded: each pass removes at least one entry or stops.
fn drop_orphans(idx: &mut Vec<Entry>, root: Option<&Path>) {
    loop {
        let names: std::collections::HashSet<String> = idx.iter().map(|e| e.name.clone()).collect();
        let before = idx.len();
        idx.retain(|e| {
            let keep = e.parent.as_ref().is_none_or(|p| names.contains(p));
            if !keep {
                if let Some(r) = root {
                    if valid_name(&e.name) {
                        let _ = std::fs::remove_file(r.join(&e.name));
                    }
                }
            }
            keep
        });
        if idx.len() == before {
            break;
        }
    }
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
                    if h.chain_ok()
                        && h.page0_ok()
                        && h.model_key == model_key
                        && h.page_tokens == KV_PAGE_TOKENS
                    {
                        entries.push(Entry {
                            tokens: Arc::new(toks),
                            name,
                            bytes,
                            parent: h.parent.clone(),
                            depth: h.depth,
                            heads: Arc::new(h.layers.clone()),
                            page0: h.page0.clone(),
                        });
                    }
                }
            }
        }
        // BSL-14b: a chained file whose parent is missing can never load; drop it from the index (left on disk,
        // like any file this version cannot use).
        drop_orphans(&mut entries, None);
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
            skipped_floor: AtomicU64::new(0),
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

    /// Reads and checks a prefix, following a BSL-14b chain from `name` back to its root (at most `MAX_CHAIN`
    /// files): each file passes [`Self::load_file`]'s checks, each child's tokens must start with its parent's
    /// tokens exactly and its layer layout must match, and the rows are joined root first. The caller still compares
    /// the first page with a recompute before using the rows.
    pub fn load(&self, name: &str) -> Result<Loaded, String> {
        let mut chain = Vec::new();
        let mut next = Some(name.to_string());
        while let Some(n) = next {
            // SECURITY: bounded walk; a cycle or an over-deep chain is refused (CWE-835, CWE-400).
            if chain.len() > MAX_CHAIN {
                return Err(err("prefix chain too deep"));
            }
            let (h, part) = self.load_file(&n)?;
            if let Some((ph, _)) = chain.last() {
                let ph: &Header = ph;
                if ph.parent_tokens != h.tokens || ph.depth != h.depth + 1 {
                    return Err(err("prefix chain does not fit"));
                }
            }
            next = h.parent.clone();
            chain.push((h, part));
        }
        let (root_h, mut acc) = chain.pop().expect("at least one file");
        while let Some((h, part)) = chain.pop() {
            // SECURITY: the child must extend exactly the tokens already joined, with the same layer layout and
            // (NXDB-81) rows quantized around the same page 0 (CWE-345).
            if part.tokens.len() != h.tokens
                || !part.tokens.starts_with(&acc.tokens)
                || h.page0 != root_h.page0
                || part.layers.len() != acc.layers.len()
            {
                return Err(err("prefix chain does not fit"));
            }
            for pair in acc.layers.iter_mut().zip(&part.layers) {
                let joined = match pair {
                    (Some(a), Some(b)) => a.join(b),
                    (None, None) => true,
                    _ => false,
                };
                if !joined {
                    return Err(err("prefix chain does not fit"));
                }
            }
            acc.tokens = part.tokens;
        }
        // SECURITY: the header names page 0 so that files can be compared without reading rows; the rows decide
        // (NIST SI-7).
        if page0_digest(&acc.layers) != root_h.page0 {
            return Err(err("prefix page 0 does not match its header"));
        }
        Ok(acc)
    }

    /// Reads and checks ONE prefix file: size cap, SHA-256 trailer, header (chain fields included), exact length.
    /// Rows cover only the file's own tokens (`Header::own_tokens`).
    fn load_file(&self, name: &str) -> Result<(Header, Loaded), String> {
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
        if !h.chain_ok()
            || !h.page0_ok()
            || h.model_key != self.model_key
            || h.page_tokens != KV_PAGE_TOKENS
            || h.tokens == 0
            || h.tokens > MAX_TOKENS
            || h.layers.len() > MAX_LAYERS
            || expected_len(&h, hl) != Some(b.len() as u64)
        {
            return Err(err("prefix file header does not fit"));
        }
        let hcopy = h.clone();
        let mut pos = 12 + hl;
        let tokens: Vec<u32> = body[pos..pos + h.tokens * 4]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_le_bytes(*c))
            .collect();
        pos += h.tokens * 4;
        let mut layers = Vec::with_capacity(h.layers.len());
        let (page0, rest) = h.split();
        let mut b = &body[pos..];
        for l in h.layers {
            layers.push(match l {
                None => None,
                // `expected_len` proved the exact length already; `read` checks every slice again.
                Some(l) => Some(
                    LayerRows::read(l, page0, rest, &mut b)
                        .ok_or_else(|| err("prefix file header does not fit"))?,
                ),
            });
        }
        Ok((hcopy, Loaded { tokens, layers }))
    }

    /// Records a served hit and marks the file as recently used (eviction is oldest first).
    pub fn note_hit(&self, name: &str, tokens: usize, ms: u64) {
        self.hits.fetch_add(1, Ordering::Relaxed);
        self.hit_tokens.fetch_add(tokens as u64, Ordering::Relaxed);
        self.load_ms.fetch_add(ms, Ordering::Relaxed);
        let idx = self.index.lock().unwrap_or_else(|p| p.into_inner());
        self.touch_chain(&idx, name);
    }

    /// Marks `name` and (BSL-14b) every file it extends as recently used, so eviction (oldest leaf first) never
    /// removes a file a newer prefix still needs.
    fn touch_chain(&self, idx: &[Entry], name: &str) {
        let now = std::time::SystemTime::now();
        let mut next = Some(name.to_string());
        let mut steps = 0;
        while let Some(n) = next.take() {
            steps += 1;
            if steps > MAX_CHAIN + 1 || !valid_name(&n) {
                break;
            }
            if let Ok(f) = std::fs::File::options()
                .write(true)
                .open(self.root.join(&n))
            {
                let _ = f.set_modified(now);
            }
            next = idx
                .iter()
                .find(|e| e.name == n)
                .and_then(|e| e.parent.clone());
        }
    }

    /// Drops a file that failed a check (from the index and from disk).
    pub fn reject(&self, name: &str) {
        self.rejected.fetch_add(1, Ordering::Relaxed);
        let mut idx = self.index.lock().unwrap_or_else(|p| p.into_inner());
        idx.retain(|e| e.name != name);
        if valid_name(name) {
            let _ = std::fs::remove_file(self.root.join(name));
        }
        // BSL-14b: files that extended the rejected one cannot load any more.
        drop_orphans(&mut idx, Some(&self.root));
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
            skipped_floor: self.skipped_floor.load(Ordering::Relaxed),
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

        serde_json::to_vec(&l)
            .ok()
            .and_then(|b| std::fs::write(&tmp, b).ok())
            .and_then(|_| std::fs::rename(&tmp, &path).ok())
            .is_some()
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
        let heads: Vec<Option<LayerHead>> = layers
            .iter()
            .map(|l| l.as_ref().map(|l| l.head.clone()))
            .collect();
        let page0 = page0_digest(&layers);
        // BSL-14b (after Basalt's conversation store, MIT): a prefix that extends one already on disk stores only
        // its new rows and names the shorter file as its parent, so a growing conversation writes each token's K/V
        // once instead of once per turn. The longest such file with the same layer layout is used; a chain at
        // MAX_CHAIN starts a new root. `NEXUS_PREFIX_DISK_CHAIN=0` writes whole files only.
        let parent = if chain_on() {
            let idx = self.index.lock().unwrap_or_else(|p| p.into_inner());
            idx.iter()
                .filter(|e| {
                    e.tokens.len() < tokens.len()
                        && e.depth < MAX_CHAIN
                        && *e.heads == heads
                        // NXDB-81: quantized rows may only extend rows centred on the same page 0.
                        && e.page0 == page0
                        && tokens.starts_with(&e.tokens)
                })
                .max_by_key(|e| e.tokens.len())
                .map(|e| (e.name.clone(), e.tokens.len(), e.depth + 1))
        } else {
            None
        };
        let skip = parent.as_ref().map_or(0, |p| p.1);
        let header = Header {
            format: if parent.is_some() {
                FORMAT_CHAIN
            } else {
                FORMAT
            }
            .to_string(),
            model_key: self.model_key.clone(),
            tokens: tokens.len(),
            page_tokens: KV_PAGE_TOKENS,
            layers: heads.clone(),
            runtime: env!("CARGO_PKG_VERSION").to_string(),
            parent: parent.as_ref().map(|p| p.0.clone()),
            parent_tokens: skip,
            depth: parent.as_ref().map_or(0, |p| p.2),
            page0: page0.clone(),
        };
        let Ok(hb) = serde_json::to_vec(&header) else {
            return;
        };
        // Every layer must hold exactly these tokens in the layout its head names (the export guarantees it; checked
        // anyway). Only the rows past the parent's tokens are written (all rows for a root file).
        let runs: Option<Vec<Vec<&[u8]>>> = layers
            .iter()
            .flatten()
            .map(|l| l.runs(tokens.len(), skip))
            .collect();
        let (Some(runs), Some(total)) = (runs, expected_len(&header, hb.len())) else {
            self.write_errors.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if total > self.cfg.max_bytes {
            return;
        }
        // BSL-14a (after Basalt's conversation store, MIT): never fill the drive. A volume whose free space would
        // fall under the floor gets no write; an unreadable free-space figure does not block (the OS still refuses
        // a write on a full disk), as in DRV-7 `write_guard` (CWE-400, NIST SC-5).
        if let Some(free) = nexus_ollama::write_guard::free_disk_bytes(&self.root) {
            if free < total.saturating_add(self.cfg.free_floor) {
                self.skipped_floor.fetch_add(1, Ordering::Relaxed);
                return;
            }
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
            for run in runs.iter().flatten() {
                put(&mut w, run)?;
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
            name: name.clone(),
            bytes: total,
            parent: header.parent.clone(),
            depth: header.depth,
            heads: Arc::new(heads),
            page0,
        });
        self.touch_chain(&idx, &name);
        // Bounded by bytes and entries: evict the least recently used files (modification time; hits refresh it).
        // BSL-14b: only leaves (files no other file extends) are evicted, so a chain shrinks from its newest end and
        // no kept file loses a parent.
        while idx.len() > MAX_ENTRIES
            || idx.iter().map(|e| e.bytes).sum::<u64>() > self.cfg.max_bytes
        {
            let oldest = idx
                .iter()
                .enumerate()
                .filter(|(_, e)| {
                    !idx.iter()
                        .any(|c| c.parent.as_deref() == Some(e.name.as_str()))
                })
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
            free_floor: 0,
        }
    }

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxkv-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn head(store: &str, stride: usize, group: usize, latent: bool, half: bool) -> LayerHead {
        LayerHead {
            stride,
            store: store.into(),
            group,
            latent,
            half,
        }
    }

    /// `n` tokens of a layer in the layout of `head`. A byte depends only on its place in its column, so the rows of
    /// a shorter prefix are the first rows of a longer one, as in a real cache.
    fn coded(head: LayerHead, n: usize, seed: u8) -> LayerRows {
        let page0 = n.min(KV_PAGE_TOKENS);
        let side = |value: bool| {
            let lens = head.part_lens(value, page0, n - page0).unwrap();
            let mut parts: Vec<Vec<u8>> = (lens.iter().zip(1u8..))
                .map(|(&len, p)| {
                    let add = seed.wrapping_mul(p).wrapping_add(u8::from(value));
                    (0..len)
                        .map(|i| (i % 251) as u8 ^ (i >> 8) as u8 ^ add)
                        .collect()
                })
                .collect();
            Side {
                cols: parts.split_off(1),
                exact: parts.remove(0),
            }
        };
        let v = (!head.latent).then(|| side(true));
        LayerRows {
            k: side(false),
            v,
            head,
        }
    }

    /// `n` tokens of an ordinary `f32` layer.
    fn rows(n: usize, stride: usize, seed: u8) -> LayerRows {
        coded(head("f32", stride, 0, false, false), n, seed)
    }

    /// Every layout a file can hold.
    fn heads() -> Vec<LayerHead> {
        vec![
            head("f32", 24, 0, false, false),
            head("f32", 24, 0, true, false),
            head("f16", 24, 0, false, false),
            head("f16", 24, 0, false, true),
            head("f16", 24, 0, true, true),
            head("int8c", 24, 8, false, false),
            head("int8c", 24, 24, true, false),
            head("k8v5", 128, 64, false, false),
            head("k8v5", 24, 0, false, true),
        ]
    }

    #[test]
    fn write_index_load_round_trip_and_checks() {
        let d = tmp("rt");
        let key = "ab".repeat(32);
        let disk = PrefixDisk::open(cfg(&d), &key).unwrap();
        let toks: Vec<u32> = (0..48).collect();
        // Too short (min 32 tokens) is not written; 48 tokens is.
        disk.write(&toks[..16], vec![Some(rows(16, 8, 1))]);
        assert_eq!(disk.stats().writes, 0);
        disk.write(
            &toks,
            vec![None, Some(rows(48, 8, 1)), Some(rows(48, 4, 2))],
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
        assert_eq!(l.layers[1], Some(rows(48, 8, 1)));
        assert_eq!(l.layers[2], Some(rows(48, 4, 2)));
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
    fn free_space_floor_skips_writes() {
        let d = tmp("floor");
        let mut c = cfg(&d);
        // A floor no real volume has free: every write is skipped, nothing is charged or written.
        c.free_floor = u64::MAX / 2;
        let disk = PrefixDisk::open(c, &"ab".repeat(32)).unwrap();
        let toks: Vec<u32> = (0..64).collect();
        disk.write(&toks, vec![Some(rows(64, 8, 1))]);
        let s = disk.stats();
        if nexus_ollama::write_guard::free_disk_bytes(&d).is_some() {
            assert_eq!((s.writes, s.skipped_floor, s.entries), (0, 1, 0));
        }
        let _ = std::fs::remove_dir_all(&d);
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
        disk.write(&a, vec![Some(rows(64, 1024, 0))]);
        disk.write(&b, vec![Some(rows(64, 1024, 0))]);
        let s = disk.stats();
        assert_eq!((s.writes, s.entries, s.evicted), (2, 1, 1));
        // Daily budget: a fresh folder with a 1 MiB budget takes one such file (~513 KiB), then skips.
        let d2 = tmp("budget");
        let mut c2 = cfg(&d2);
        c2.write_budget_day = 1 << 20;
        let disk2 = PrefixDisk::open(c2, &key).unwrap();
        for i in 0..3u32 {
            let t: Vec<u32> = (i * 1000..i * 1000 + 64).collect();
            disk2.write(&t, vec![Some(rows(64, 1024, 0))]);
        }
        let s2 = disk2.stats();
        assert_eq!((s2.writes, s2.skipped_budget), (1, 2));
        std::fs::remove_dir_all(&d).unwrap();
        std::fs::remove_dir_all(&d2).unwrap();
    }

    #[test]
    fn growing_prefix_is_chained_loads_whole_and_cascades() {
        let d = tmp("chain");
        let key = "aa".repeat(32);
        let disk = PrefixDisk::open(cfg(&d), &key).unwrap();
        let full: Vec<u32> = (0..160).collect();
        let lay = |n: usize| vec![None, Some(rows(n, 256, 1)), Some(rows(n, 128, 2))];
        // Three turns of one conversation: 64, 112, 160 tokens.
        disk.write(&full[..64], lay(64));
        disk.write(&full[..112], lay(112));
        disk.write(&full[..160], lay(160));
        let s = disk.stats();
        assert_eq!((s.writes, s.entries), (3, 3));
        // Rows on disk: 64 + 48 + 48 tokens, not 64 + 112 + 160 (header and token ids aside).
        let row_bytes = |n: u64| n * (256 + 128) * 2 * 4;
        assert!(
            s.write_bytes < row_bytes(64 + 48 + 48) + 3 * 2048,
            "{}",
            s.write_bytes
        );
        assert!(s.write_bytes < row_bytes(64 + 112 + 160) / 2);
        // The tip loads as one whole prefix, identical to the rows that were written.
        let (k, tip) = disk.best(&full, 160).unwrap();
        assert_eq!(k, 160);
        let l = disk.load(&tip).unwrap();
        assert_eq!(l.tokens, full);
        assert_eq!(l.layers, lay(160));
        // A restart indexes the chain again.
        let again = PrefixDisk::open(cfg(&d), &key).unwrap();
        assert_eq!(again.stats().entries, 3);
        assert_eq!(again.load(&tip).unwrap().tokens.len(), 160);
        // Another layout is never chained onto these files.
        let other: Vec<u32> = (0..200).collect();
        again.write(&other, vec![Some(rows(200, 8, 0))]);
        let root_only = again.stats().write_bytes;
        assert!(root_only >= row_bytes(0) + 200 * 8 * 2 * 4);
        // Rejecting the root drops the files that extend it (they can never load).
        let root = again
            .index
            .lock()
            .unwrap()
            .iter()
            .find(|e| e.parent.is_none() && e.tokens.len() == 64)
            .unwrap()
            .name
            .clone();
        again.reject(&root);
        assert!(again.load(&tip).is_err());
        assert_eq!(again.stats().entries, 1);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn chain_with_a_tampered_parent_or_a_foreign_child_is_refused() {
        let d = tmp("chain2");
        let key = "bb".repeat(32);
        let disk = PrefixDisk::open(cfg(&d), &key).unwrap();
        let full: Vec<u32> = (0..128).collect();
        disk.write(&full[..64], vec![Some(rows(64, 8, 1))]);
        disk.write(&full, vec![Some(rows(128, 8, 1))]);
        let (_, tip) = disk.best(&full, 128).unwrap();
        let root = disk
            .index
            .lock()
            .unwrap()
            .iter()
            .find(|e| e.parent.is_none())
            .unwrap()
            .name
            .clone();
        assert_ne!(tip, root);
        // Flip one byte of the parent: the tip fails its chain load.
        let p = d.join(&key[..32]).join(&root);
        let mut b = std::fs::read(&p).unwrap();
        let mid = b.len() / 2;
        b[mid] ^= 1;
        std::fs::write(&p, &b).unwrap();
        assert!(disk.load(&tip).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn eviction_takes_leaves_so_no_kept_file_loses_its_parent() {
        let d = tmp("chain3");
        let key = "cc".repeat(32);
        let mut c = cfg(&d);
        // Room for about 1.5 root files of 64 tokens x 1024 stride (512 KiB each).
        c.max_bytes = 800 << 10;
        let disk = PrefixDisk::open(c, &key).unwrap();
        let a: Vec<u32> = (0..128).collect();
        disk.write(&a[..64], vec![Some(rows(64, 1024, 0))]);
        disk.write(&a, vec![Some(rows(128, 1024, 0))]);
        // A second conversation pushes the store over its cap.
        let b: Vec<u32> = (1000..1064).collect();
        disk.write(&b, vec![Some(rows(64, 1024, 0))]);
        let s = disk.stats();
        assert!(s.evicted >= 1);
        // Every kept chained file still loads (its parent was not evicted).
        let idx = disk.index.lock().unwrap().clone();
        for e in &idx {
            assert!(disk.load(&e.name).is_ok(), "kept file must load");
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A file's bytes with its header replaced by what `f` makes of it, and a right SHA-256 trailer again: what
    /// someone who can write into the folder could plant.
    fn with_header(b: &[u8], f: impl Fn(&mut serde_json::Value)) -> Vec<u8> {
        let hl = u32::from_le_bytes(b[8..12].try_into().unwrap()) as usize;
        let mut h: serde_json::Value = serde_json::from_slice(&b[12..12 + hl]).unwrap();
        f(&mut h);
        let hb = serde_json::to_vec(&h).unwrap();
        let mut out = MAGIC.to_vec();
        out.extend((hb.len() as u32).to_le_bytes());
        out.extend(&hb);
        out.extend(&b[12 + hl..b.len() - 32]);
        let digest = Sha256::digest(&out);
        out.extend(digest.as_slice());
        out
    }

    /// NXDB-81: every layout is written, chained turn by turn, indexed again after a restart and joined to exactly
    /// the rows that went in; a chained file holds only its own tokens' columns.
    #[test]
    fn every_layout_is_chained_and_loads_whole() {
        for (i, h) in heads().into_iter().enumerate() {
            let d = tmp(&format!("layout{i}"));
            let key = "dd".repeat(32);
            let disk = PrefixDisk::open(cfg(&d), &key).unwrap();
            let full: Vec<u32> = (0..160).collect();
            let lay = |n: usize| vec![Some(coded(h.clone(), n, 3)), None];
            for n in [64, 112, 160] {
                disk.write(&full[..n], lay(n));
            }
            let again = PrefixDisk::open(cfg(&d), &key).unwrap();
            assert_eq!(
                (disk.stats().writes, again.stats().entries),
                (3, 3),
                "{h:?}"
            );
            let (k, tip) = again.best(&full, 160).unwrap();
            let l = again.load(&tip).unwrap();
            assert_eq!((k, &l.tokens, &l.layers), (160, &full, &lay(160)), "{h:?}");
            // Rows on disk: 160 tokens once (page 0 exact where the format keeps it so), not 64 + 112 + 160.
            let once = |s: usize| h.part_lens(s == 1, 16, 144).unwrap().iter().sum::<usize>();
            let rows: usize = (0..h.sides()).map(once).sum();
            let ids = (64 + 112 + 160) * 4;
            let written = disk.stats().write_bytes as usize;
            assert!(
                (rows + ids..rows + ids + 3 * 700).contains(&written),
                "{h:?}: {written}"
            );
            std::fs::remove_dir_all(&d).unwrap();
        }
    }

    /// NXDB-81: rows quantized around one page 0 are never joined to a file with another: the writer starts a new
    /// root, and a file whose header claims a page 0 its rows do not have is refused (CWE-345, NIST SI-7).
    #[test]
    fn a_chain_needs_the_same_page_0() {
        let d = tmp("page0");
        let key = "ee".repeat(32);
        let disk = PrefixDisk::open(cfg(&d), &key).unwrap();
        let full: Vec<u32> = (0..160).collect();
        let lay =
            |n: usize, seed: u8| vec![Some(coded(head("int8c", 24, 8, false, false), n, seed))];
        disk.write(&full[..64], lay(64, 1));
        disk.write(&full[..112], lay(112, 2));
        disk.write(&full[..160], lay(160, 1));
        let by_len = |n: usize| {
            let idx = disk.index.lock().unwrap();
            idx.iter().find(|e| e.tokens.len() == n).unwrap().clone()
        };
        let (root, other, tip) = (by_len(64), by_len(112), by_len(160));
        assert!(root.page0.is_some() && root.page0 == tip.page0 && root.page0 != other.page0);
        assert_eq!(other.parent, None, "another page 0 starts a new root");
        assert_eq!(tip.parent.as_ref(), Some(&root.name));
        assert_eq!(disk.load(&other.name).unwrap().layers, lay(112, 2));
        assert_eq!(disk.load(&tip.name).unwrap().layers, lay(160, 1));
        // The same files with a page 0 value that is not theirs: in the root, in the child, in both.
        let at = |e: &Entry| d.join(&key[..32]).join(&e.name);
        let (rb, tb) = (
            std::fs::read(at(&root)).unwrap(),
            std::fs::read(at(&tip)).unwrap(),
        );
        let lie = |b: &[u8]| with_header(b, |h| h["page0"] = other.page0.clone().into());
        for (r, t) in [
            (lie(&rb), tb.clone()),
            (rb.clone(), lie(&tb)),
            (lie(&rb), lie(&tb)),
        ] {
            std::fs::write(at(&root), r).unwrap();
            std::fs::write(at(&tip), t).unwrap();
            assert!(disk.load(&tip.name).is_err());
        }
        std::fs::write(at(&root), with_header(&rb, |_| ())).unwrap();
        std::fs::write(at(&tip), with_header(&tb, |_| ())).unwrap();
        assert!(
            disk.load(&tip.name).is_ok(),
            "the edit itself changes nothing"
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// NXDB-81: header fields this build never writes together are refused, whatever the hash says, and sizes that
    /// would overflow give no length instead of a small one (CWE-20, CWE-190).
    #[test]
    fn hostile_layer_heads_are_refused() {
        let d = tmp("hostile");
        let key = "0f".repeat(32);
        let disk = PrefixDisk::open(cfg(&d), &key).unwrap();
        let toks: Vec<u32> = (0..48).collect();
        for h in heads() {
            disk.write(&toks, vec![Some(coded(h.clone(), 48, 5))]);
            let e = disk.index.lock().unwrap()[0].clone();
            let path = d.join(&key[..32]).join(&e.name);
            let b = std::fs::read(&path).unwrap();
            let refused = |f: &dyn Fn(&mut serde_json::Value)| {
                let bad = with_header(&b, f);
                assert_ne!(bad, b);
                std::fs::write(&path, &bad).unwrap();
                assert!(
                    disk.load(&e.name).is_err(),
                    "{h:?}: {:?}",
                    String::from_utf8_lossy(&bad[12..400])
                );
            };
            for (field, value) in [
                ("store", serde_json::json!("int9")),
                ("store", "F16 ".into()),
                ("group", 7.into()),
                ("group", u64::MAX.into()),
                ("stride", 0.into()),
                ("stride", (MAX_STRIDE + 1).into()),
                ("stride", u64::MAX.into()),
                ("latent", (!h.latent).into()),
                ("half", (!h.half).into()),
                ("extra", 1.into()),
            ] {
                refused(&|j| j["layers"][0][field] = value.clone());
            }
            // The page 0 value is there exactly when a layer needs it, and nothing but a hash.
            let needs = h.forms().unwrap().page0_exact;
            assert_eq!(e.page0.is_some(), needs, "{h:?}");
            refused(&|j| {
                if needs {
                    j.as_object_mut().unwrap().remove("page0");
                } else {
                    j["page0"] = "ab".repeat(32).into();
                }
            });
            for v in ["", "zz", &"AB".repeat(32), &"0".repeat(63)] {
                refused(&|j| j["page0"] = v.into());
            }
            disk.reject(&e.name);
        }
        // No layout gives a length for sizes that do not fit.
        for h in heads() {
            assert_eq!(h.part_lens(false, 16, usize::MAX), None, "{h:?}");
            let mut wide = h.clone();
            wide.stride = MAX_STRIDE + 1;
            assert_eq!(wide.part_lens(false, 16, 16), None, "{h:?}");
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// NXDB-81: rows that do not match their head (a missing or extra side, a short column) are not written.
    #[test]
    fn rows_that_do_not_fit_their_head_are_not_written() {
        let d = tmp("misfit");
        let disk = PrefixDisk::open(cfg(&d), &"1a".repeat(32)).unwrap();
        let toks: Vec<u32> = (0..48).collect();
        let mut bad = 0;
        for h in heads() {
            let good = coded(h.clone(), 48, 1);
            let mut variants = vec![good.clone(), good.clone(), good.clone(), good.clone()];
            variants[0].v = if h.latent { Some(good.k.clone()) } else { None };
            variants[1].k.cols[0].pop();
            variants[2].k.cols.push(Vec::new());
            variants[3].k.exact.push(0);
            for l in variants {
                disk.write(&toks, vec![Some(l)]);
                bad += 1;
            }
        }
        let s = disk.stats();
        assert_eq!((s.writes, s.write_errors, s.entries), (0, bad, 0));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// NXDB-81: an ordinary `f32` file has not changed by a byte, so older runtimes still read it; the new keys
    /// appear only where they are needed, which is what makes older runtimes skip those files.
    #[test]
    fn f32_files_keep_their_old_header() {
        let json = |h: &LayerHead| serde_json::to_string(h).unwrap();
        assert_eq!(
            json(&head("f32", 24, 0, false, false)),
            r#"{"stride":24,"store":"f32"}"#
        );
        assert_eq!(
            json(&head("int8c", 24, 8, true, false)),
            r#"{"stride":24,"store":"int8c","group":8,"latent":true}"#
        );
        let old: LayerHead = serde_json::from_str(r#"{"stride":24,"store":"f16"}"#).unwrap();
        assert_eq!(old, head("f16", 24, 0, false, false));
        // 48 tokens of 24 values, keys then values, all `f32`: the length this format always had.
        assert_eq!(old.part_lens(false, 16, 32), Some(vec![0, 48 * 24 * 4]));
        assert_eq!(old.sides(), 2);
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
