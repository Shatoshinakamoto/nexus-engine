// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/prefetch.rs
// Purpose: CAP-295 speculative readonly tool prefetching. While the model is still
//          decoding a tool call, the runtime feeds this module one `IntentSignal` per
//          step: the tool-intent probabilities (from the typed `H_compute_trap` /
//          router head) and the argument JSON decoded so far. As soon as
//            (a) the top tool's probability is >= the threshold (0.9 by default),
//            (b) that tool is registered as `readonly`, and
//            (c) its path argument string is fully decoded (closing quote seen),
//          a background thread reads the file (warming the OS page cache) into a
//          bounded, confined prefetch cache. When the real call arrives, `take`
//          returns the bytes only if the file still has the same length and mtime;
//          otherwise the stale copy is dropped and the tool reads normally.
// Inputs:  untrusted model signals and partial JSON; workspace files.
// Outputs: `PrefetchAction` per step; cached bytes for the real call.
// Security controls:
//   - CWE-22 / CWE-59: every path goes through saga::confine (canonical root, symlinks
//     resolved); escapes are refused and nothing is read.
//   - NIST AC-6: only tools registered as readonly are ever prefetched; write and
//     destructive tools are never started speculatively.
//   - CWE-400 / CWE-770: per-file byte cap, at most MAX_INFLIGHT reader threads and
//     MAX_ENTRIES cached files.
//   - CWE-367 (TOCTOU): the cached copy is used only if length + mtime still match.
// Dependencies: std, serde_json, sibling catalog/saga modules.
// =============================================================================

use super::catalog::ToolRegistry;
use super::saga::confine;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::SystemTime;

/// Default intent threshold.
pub const DEFAULT_THRESHOLD: f32 = 0.9;
/// Most concurrent reader threads.
pub const MAX_INFLIGHT: usize = 4;
/// Most cached files.
pub const MAX_ENTRIES: usize = 64;
/// Argument keys that name a file.
pub const PATH_KEYS: &[&str] = &["path", "file_path", "file"];

/// One decode step's router signal.
#[derive(Debug, Clone)]
pub struct IntentSignal<'a> {
    /// (tool id or alias, probability) pairs from the intent head.
    pub tool_probs: &'a [(String, f32)],
    /// Tool-call argument JSON decoded so far (may be cut mid-string).
    pub partial_args: &'a str,
}

/// What a step did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrefetchAction {
    /// No tool above the threshold.
    BelowThreshold,
    /// The likely tool is not readonly (or unknown).
    NotReadonly,
    /// The path string is not fully decoded yet.
    PathIncomplete,
    /// The path is refused (outside root / invalid).
    Refused,
    /// A read started for this confined path.
    Started(PathBuf),
    /// Already cached or in flight.
    AlreadyStarted,
    /// Too many reads in flight or too many entries.
    Busy,
}

#[derive(Debug, Clone)]
struct Entry {
    bytes: Vec<u8>,
    len: u64,
    mtime: Option<SystemTime>,
}

/// Speculative prefetcher for one session.
pub struct Prefetcher {
    root: PathBuf,
    /// Probability threshold.
    pub threshold: f32,
    /// Per-file byte cap.
    pub max_bytes: usize,
    cache: Arc<Mutex<BTreeMap<PathBuf, Entry>>>,
    inflight: BTreeMap<PathBuf, JoinHandle<()>>,
}

/// Extracts a complete string value for any of `keys` from partial JSON text.
/// Returns `None` while the string is still open.
pub fn complete_string_arg(partial: &str, keys: &[&str]) -> Option<String> {
    for k in keys {
        let needle = format!("\"{k}\"");
        let Some(at) = partial.find(&needle) else {
            continue;
        };
        let rest = partial[at + needle.len()..].trim_start();
        let Some(rest) = rest.strip_prefix(':') else {
            continue;
        };
        let rest = rest.trim_start();
        if !rest.starts_with('"') {
            continue;
        }
        // Scan to the closing unescaped quote.
        let bytes = rest.as_bytes();
        let mut i = 1;
        let mut esc = false;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' if !esc => esc = true,
                b'"' if !esc => {
                    // SECURITY: decode with serde_json so escapes are interpreted exactly once.
                    return serde_json::from_str::<String>(&rest[..=i]).ok();
                }
                _ => esc = false,
            }
            i += 1;
        }
        return None;
    }
    None
}

fn meta(p: &Path) -> Option<(u64, Option<SystemTime>)> {
    let m = std::fs::metadata(p).ok()?;
    m.is_file().then(|| (m.len(), m.modified().ok()))
}

impl Prefetcher {
    /// New prefetcher confined to `root`.
    pub fn new(root: &Path, max_bytes: usize) -> Self {
        Self {
            root: root.to_path_buf(),
            threshold: DEFAULT_THRESHOLD,
            max_bytes,
            cache: Arc::new(Mutex::new(BTreeMap::new())),
            inflight: BTreeMap::new(),
        }
    }

    /// Feeds one decode step.
    pub fn observe(&mut self, registry: &ToolRegistry, sig: &IntentSignal<'_>) -> PrefetchAction {
        let Some((tool, p)) = sig
            .tool_probs
            .iter()
            .filter(|(_, p)| p.is_finite())
            .max_by(|a, b| a.1.total_cmp(&b.1))
        else {
            return PrefetchAction::BelowThreshold;
        };
        if *p < self.threshold {
            return PrefetchAction::BelowThreshold;
        }
        match registry.resolve(tool) {
            Ok(spec) if spec.side_effect == "readonly" => {}
            // SECURITY: never start a write/destructive/unknown tool speculatively (NIST AC-6).
            _ => return PrefetchAction::NotReadonly,
        }
        let Some(raw) = complete_string_arg(sig.partial_args, PATH_KEYS) else {
            return PrefetchAction::PathIncomplete;
        };
        let Ok(path) = confine(&self.root, &raw) else {
            return PrefetchAction::Refused;
        };
        self.reap();
        if self.inflight.contains_key(&path)
            || self
                .cache
                .lock()
                .map(|c| c.contains_key(&path))
                .unwrap_or(true)
        {
            return PrefetchAction::AlreadyStarted;
        }
        if self.inflight.len() >= MAX_INFLIGHT
            || self
                .cache
                .lock()
                .map(|c| c.len() >= MAX_ENTRIES)
                .unwrap_or(true)
        {
            return PrefetchAction::Busy;
        }
        let (cache, cap, p2) = (Arc::clone(&self.cache), self.max_bytes, path.clone());
        let h = std::thread::spawn(move || {
            let Some((len, mtime)) = meta(&p2) else {
                return;
            };
            let Ok(f) = std::fs::File::open(&p2) else {
                return;
            };
            let mut bytes = Vec::new();
            // SECURITY: bounded read (CWE-400); files over the cap are not cached.
            if f.take(cap as u64 + 1).read_to_end(&mut bytes).is_err() || bytes.len() > cap {
                return;
            }
            if let Ok(mut c) = cache.lock() {
                c.insert(p2, Entry { bytes, len, mtime });
            }
        });
        self.inflight.insert(path.clone(), h);
        PrefetchAction::Started(path)
    }

    fn reap(&mut self) {
        let done: Vec<PathBuf> = self
            .inflight
            .iter()
            .filter(|(_, h)| h.is_finished())
            .map(|(p, _)| p.clone())
            .collect();
        for p in done {
            if let Some(h) = self.inflight.remove(&p) {
                let _ = h.join();
            }
        }
    }

    /// Waits for every in-flight read.
    pub fn wait_idle(&mut self) {
        for (_, h) in std::mem::take(&mut self.inflight) {
            let _ = h.join();
        }
    }

    /// True when `path` is cached (fresh or not).
    pub fn is_cached(&self, path: &str) -> bool {
        confine(&self.root, path).ok().is_some_and(|p| {
            self.cache
                .lock()
                .map(|c| c.contains_key(&p))
                .unwrap_or(false)
        })
    }

    /// Returns (and removes) the prefetched bytes for the real call, if still fresh.
    pub fn take(&mut self, path: &str) -> Option<Vec<u8>> {
        let p = confine(&self.root, path).ok()?;
        if let Some(h) = self.inflight.remove(&p) {
            let _ = h.join();
        }
        let e = self.cache.lock().ok()?.remove(&p)?;
        // SECURITY: TOCTOU check (CWE-367): a changed file is re-read by the real tool.
        let (len, mtime) = meta(&p)?;
        (len == e.len && mtime == e.mtime).then_some(e.bytes)
    }
}
