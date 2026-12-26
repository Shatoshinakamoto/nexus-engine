// =============================================================================
// File: crates/nexus-runtime/src/reuse_cache.rs
// Purpose: Exact reuse caches (NNS-4, "predictive coding" in its lossless form): when the same input arrives
//          again (the same picture, the same document passage), the engine returns the result it already computed
//          instead of running the encoder again. A hit returns the stored value unchanged, so the output is bit
//          for bit what a fresh computation gives. Plan: docs/roadmap/NEURO-SYNAPTIC-PLAN.md;
//          feature page: docs/features/neuro-synaptic-reuse-cache.md.
// Inputs/Outputs: a 32-byte SHA-256 key the caller derives from the full input bytes, and the computed value;
//                 values live only in this process's RAM (never written to disk).
// Trust Boundaries: keys are derived from untrusted request content (images, texts) but are fixed-size digests;
//                   values are produced by the engine itself, never supplied by a client.
// Security Controls:
//   - CWE-400: hard caps on entry count and on total bytes; the oldest-used entry is evicted first, and a value
//     larger than the byte cap is never stored.
//   - CWE-328 / NIST SC-13: keys are SHA-256 over every input byte plus a domain tag and lengths, so two
//     different inputs cannot share an entry in practice (no truncated or weak hash).
//   - CWE-362: one mutex guards the map and the counters; the computation itself runs outside the lock.
//   - CWE-200 / CWE-532: counters hold only counts and nanoseconds, never inputs or values; nothing is logged.
//   - NNS-SR-1 / NNS-SR-2: off unless `NEXUS_NNS_REUSE=on`; an unknown value leaves them off with one warning.
//   - CWE-208 (accepted risk when turned on, SECURITY-LOG 2026-12-01): a hit is faster than a miss, so a caller on
//     a shared server could tell whether the same input was seen recently. Keep it off on shared servers.
// Dependencies: `sha2` (already a workspace dependency) for SHA-256.
// =============================================================================

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use sha2::{Digest, Sha256};

/// Default byte cap of the image-embedding cache (each Gemma 3 image is about 2.6 MB of f32 soft tokens).
pub const DEFAULT_IMAGE_CACHE_BYTES: usize = 128 << 20;
/// Default byte cap of the text-embedding cache (each entry is one pooled vector).
pub const DEFAULT_TEXT_CACHE_BYTES: usize = 32 << 20;
/// Byte cap of the audio window cache (NNS-11): about 50 Voxtral windows of 375 x 3072 floats.
pub const DEFAULT_AUDIO_CACHE_BYTES: usize = 256 << 20;
/// Most entries any one cache holds, whatever their size.
pub const MAX_ENTRIES: usize = 65_536;

/// A content key: SHA-256 over a domain tag and length-prefixed parts.
pub type Key = [u8; 32];

/// Builds a key from a domain tag (which cache, which input kind) and the input's parts. Every part is prefixed
/// with its length, so `["ab", "c"]` and `["a", "bc"]` give different keys.
///
/// # Security
/// SHA-256 over all bytes (CWE-328); the domain tag keeps keys of different caches apart.
pub fn key(domain: &str, parts: &[&[u8]]) -> Key {
    let mut h = Sha256::new();
    h.update((domain.len() as u64).to_le_bytes());
    h.update(domain.as_bytes());
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p);
    }
    h.finalize().into()
}

/// Whether reuse caches are enabled for this process: off unless `NEXUS_NNS_REUSE` is `on` or `1`, and always off in
/// ephemeral mode, where nothing of a request may outlive its answer (CWE-524).
///
/// # Security
/// NNS-SR-1: every NNSR cache is off by default. NNS-SR-2: an unknown value leaves the caches off and prints one
/// warning, so a typo never turns on a feature with a timing side channel (CWE-208).
pub fn enabled_from_env() -> bool {
    !crate::fourth_mode_assurance::ephemeral_mode_enabled()
        && parse_enabled(std::env::var("NEXUS_NNS_REUSE").ok().as_deref())
}

/// The rule behind [`enabled_from_env`]: `Some("on" | "1")` is on; unset, `off`, `0` or empty is off; anything
/// else is off with a warning.
pub fn parse_enabled(v: Option<&str>) -> bool {
    match v.map(str::trim) {
        None | Some("off" | "0" | "") => false,
        Some("on" | "1") => true,
        Some(_) => {
            eprintln!("NEXUS_NNS_REUSE: expected on or off; caches stay off");
            false
        }
    }
}

/// Counters of one cache. `saved_ns` is the compute time of every hit, measured when the entry was made.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct CacheStats {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub entries: usize,
    pub bytes: usize,
    pub saved_ns: u64,
}

struct Entry<V> {
    value: V,
    bytes: usize,
    compute_ns: u64,
    last_used: u64,
}

struct Inner<V> {
    map: HashMap<Key, Entry<V>>,
    tick: u64,
    stats: CacheStats,
}

/// A bounded, exact, least-recently-used cache from content keys to computed values.
pub struct ExactCache<V> {
    inner: Mutex<Inner<V>>,
    max_bytes: usize,
    max_entries: usize,
    enabled: AtomicBool,
}

impl<V: Clone> ExactCache<V> {
    /// A cache holding at most `max_bytes` of values (as reported by the caller's size function) and at most
    /// `max_entries` entries (clamped to [`MAX_ENTRIES`]). `enabled = false` makes every lookup a miss and
    /// stores nothing.
    pub fn new(max_bytes: usize, max_entries: usize, enabled: bool) -> Self {
        Self {
            inner: Mutex::new(Inner {
                map: HashMap::new(),
                tick: 0,
                stats: CacheStats::default(),
            }),
            max_bytes,
            max_entries: max_entries.clamp(1, MAX_ENTRIES),
            enabled: AtomicBool::new(enabled),
        }
    }

    /// Returns the cached value for `key`, or runs `compute`, stores its value and returns it. `size` gives the
    /// RAM a value takes, in bytes. Errors from `compute` are returned and never cached.
    ///
    /// The lock is not held while `compute` runs, so two threads that miss on the same key may both compute it;
    /// both get the same value and the second insert just refreshes the entry.
    pub fn get_or_compute<E>(
        &self,
        key: Key,
        size: impl Fn(&V) -> usize,
        compute: impl FnOnce() -> std::result::Result<V, E>,
    ) -> std::result::Result<V, E> {
        if !self.enabled.load(Ordering::Relaxed) {
            return compute();
        }
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.tick += 1;
            let tick = g.tick;
            if let Some(e) = g.map.get_mut(&key) {
                e.last_used = tick;
                let (v, ns) = (e.value.clone(), e.compute_ns);
                g.stats.hits += 1;
                g.stats.saved_ns = g.stats.saved_ns.saturating_add(ns);
                return Ok(v);
            }
            g.stats.misses += 1;
        }
        let start = Instant::now();
        let value = compute()?;
        let compute_ns = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let bytes = size(&value);
        // SECURITY: a value larger than the whole cap is returned but never stored (CWE-400).
        if bytes <= self.max_bytes {
            self.insert(key, value.clone(), bytes, compute_ns);
        }
        Ok(value)
    }

    fn insert(&self, key: Key, value: V, bytes: usize, compute_ns: u64) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.tick += 1;
        let tick = g.tick;
        if let Some(old) = g.map.remove(&key) {
            g.stats.bytes -= old.bytes;
        }
        // SECURITY: evict least-recently-used entries until the new one fits both caps (CWE-400).
        while !g.map.is_empty()
            && (g.stats.bytes + bytes > self.max_bytes || g.map.len() >= self.max_entries)
        {
            let oldest = g
                .map
                .iter()
                .min_by_key(|(_, e)| e.last_used)
                .map(|(k, _)| *k);
            match oldest.and_then(|k| g.map.remove(&k)) {
                Some(e) => {
                    g.stats.bytes -= e.bytes;
                    g.stats.evictions += 1;
                }
                None => break,
            }
        }
        g.stats.bytes += bytes;
        g.map.insert(
            key,
            Entry {
                value,
                bytes,
                compute_ns,
                last_used: tick,
            },
        );
        g.stats.entries = g.map.len();
    }

    /// Drops every entry (counters other than `entries` and `bytes` are kept). Called when the model's
    /// behaviour changes, such as a new adapter or gate, so no stale result can be served.
    pub fn clear(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.map.clear();
        g.stats.entries = 0;
        g.stats.bytes = 0;
    }

    /// Turns the cache on or off at run time. Turning it off also drops every entry, so nothing derived from
    /// earlier inputs stays in RAM.
    pub fn set_enabled(&self, on: bool) {
        self.enabled.store(on, Ordering::Relaxed);
        if !on {
            self.clear();
        }
    }

    /// Whether the cache is on.
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// A snapshot of the counters.
    pub fn stats(&self) -> CacheStats {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).stats
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caches_are_off_unless_explicitly_on() {
        assert!(!parse_enabled(None));
        assert!(!parse_enabled(Some("off")));
        assert!(!parse_enabled(Some("")));
        assert!(!parse_enabled(Some("yes please")));
        assert!(parse_enabled(Some("on")));
        assert!(parse_enabled(Some(" 1 ")));
    }

    #[test]
    fn keys_are_length_prefixed_and_domain_separated() {
        assert_ne!(key("t", &[b"ab", b"c"]), key("t", &[b"a", b"bc"]));
        assert_ne!(key("image", &[b"x"]), key("text", &[b"x"]));
        assert_eq!(key("t", &[b"same"]), key("t", &[b"same"]));
    }

    #[test]
    fn a_hit_returns_the_stored_value_and_counts_saved_time() {
        let c: ExactCache<Vec<f32>> = ExactCache::new(1 << 20, 16, true);
        let k = key("t", &[b"a"]);
        let mut runs = 0;
        let a = c
            .get_or_compute::<()>(
                k,
                |v| v.len() * 4,
                || {
                    runs += 1;
                    Ok(vec![1.0, 2.0])
                },
            )
            .unwrap();
        let b = c
            .get_or_compute::<()>(
                k,
                |v| v.len() * 4,
                || {
                    runs += 1;
                    Ok(vec![9.0])
                },
            )
            .unwrap();
        assert_eq!(a, b);
        assert_eq!(runs, 1);
        let s = c.stats();
        assert_eq!((s.hits, s.misses, s.entries, s.bytes), (1, 1, 1, 8));
    }

    #[test]
    fn errors_are_not_cached_and_disabled_never_stores() {
        let c: ExactCache<u32> = ExactCache::new(1024, 16, true);
        let k = key("t", &[b"e"]);
        assert!(c
            .get_or_compute(k, |_| 4, || Err::<u32, &str>("boom"))
            .is_err());
        assert_eq!(c.get_or_compute::<()>(k, |_| 4, || Ok(7)).unwrap(), 7);
        let off: ExactCache<u32> = ExactCache::new(1024, 16, false);
        off.get_or_compute::<()>(k, |_| 4, || Ok(1)).unwrap();
        assert_eq!(off.get_or_compute::<()>(k, |_| 4, || Ok(2)).unwrap(), 2);
        assert_eq!(off.stats().entries, 0);
    }

    #[test]
    fn byte_and_entry_caps_evict_least_recently_used() {
        let c: ExactCache<u32> = ExactCache::new(12, 16, true);
        for i in 0u32..3 {
            c.get_or_compute::<()>(key("t", &[&i.to_le_bytes()]), |_| 4, || Ok(i))
                .unwrap();
        }
        // Touch entry 0 so entry 1 is the oldest.
        c.get_or_compute::<()>(key("t", &[&0u32.to_le_bytes()]), |_| 4, || Ok(99))
            .unwrap();
        c.get_or_compute::<()>(key("t", &[&3u32.to_le_bytes()]), |_| 4, || Ok(3))
            .unwrap();
        let s = c.stats();
        assert_eq!((s.entries, s.bytes, s.evictions), (3, 12, 1));
        // Entry 1 was evicted: computing it again runs the closure.
        assert_eq!(
            c.get_or_compute::<()>(key("t", &[&1u32.to_le_bytes()]), |_| 4, || Ok(42))
                .unwrap(),
            42
        );
        // A value bigger than the cap is returned but not stored.
        let before = c.stats().entries;
        assert_eq!(
            c.get_or_compute::<()>(key("t", &[b"big"]), |_| 100, || Ok(5))
                .unwrap(),
            5
        );
        assert_eq!(c.stats().entries, before);
        let few: ExactCache<u32> = ExactCache::new(1 << 20, 2, true);
        for i in 0u32..5 {
            few.get_or_compute::<()>(key("t", &[&i.to_le_bytes()]), |_| 1, || Ok(i))
                .unwrap();
        }
        assert_eq!(few.stats().entries, 2);
        c.clear();
        assert_eq!((c.stats().entries, c.stats().bytes), (0, 0));
    }
}
