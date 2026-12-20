// hot_cache.rs — DRV-5: RAM copies of hot tensors (hot MoE experts) inside a fixed RAM budget (opt-in).
//
// Purpose
//   A model larger than RAM runs from a memory map. The OS page cache keeps whatever was read last, so on a 671B MoE
//   each token's cold experts push out experts that the next token needs again, and those are read from the drive
//   again and again. This cache keeps a RAM copy of each tensor that has been read at least `min_hits` times, until
//   a byte budget is used up. Copies are never evicted while the model is loaded, so the reference handed out by
//   `NexusFile::tensor_bytes` stays valid for as long as the file (safe Rust, no lifetimes stretched). Frequently used
//   experts reach `min_hits` first, so the budget fills with the hot set. Plan: docs/roadmap/
//   STORAGE-AND-DIAGNOSTICS-PLAN.md, DRV-5 ("A 671B decode reads at least 30 % fewer bytes per token").
//
// Inputs / outputs / trust boundaries
//   Input: tensor indexes chosen by the runtime (only file-backed tensors are eligible) and their bytes from the
//   already validated mapping. Output: byte slices identical to the mapped ones, from RAM. Nothing is written to disk.
//
// Security controls
//   - CWE-400 / NIST SC-5: a hard byte budget reserved with compare-and-swap before any copy; the caller clamps the
//     budget to the machine's RAM; off by default (`NEXUS_HOT_EXPERT_CACHE`).
//   - CWE-416: copies live in `OnceLock`s owned by the `NexusFile`; once set they are never replaced or freed until the
//     file drops, so every `&[u8]` handed out stays valid for the borrow of the file.
//   - CWE-119: callers that hand pages back to the OS (`madvise(MADV_DONTNEED)`) must use
//     `NexusFile::tensor_file_bytes`, never the cached copy (advising heap memory away would zero the weights).
//   - Integrity: the copy is a byte-for-byte `copy_from_slice` of the validated mapped range; results are unchanged.
//
// Dependencies: std only.

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::OnceLock;

/// Smallest accepted `min_hits`: a tensor must have been read at least twice before it is copied, so one-off reads
/// (a prompt's rare expert) never take budget.
pub const MIN_HITS_FLOOR: u32 = 2;
/// Default reads before a tensor is copied.
pub const DEFAULT_MIN_HITS: u32 = 3;

/// Counters of the cache. All monotonic.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct HotCacheStats {
    /// Bytes the budget allows.
    pub budget_bytes: u64,
    /// Bytes held by copies.
    pub cached_bytes: u64,
    /// Tensors copied into RAM.
    pub tensors_cached: u64,
    /// Reads served from a RAM copy (each would otherwise have read the mapping).
    pub hits: u64,
    /// Bytes served from RAM copies.
    pub hit_bytes: u64,
    /// Reads of eligible tensors served from the mapping.
    pub misses: u64,
    /// Bytes of eligible tensors served from the mapping.
    pub miss_bytes: u64,
    /// Tensors that reached `min_hits` but did not fit in the remaining budget.
    pub refused_budget: u64,
}

/// Per-file cache state. Built by [`HotCache::new`] and installed once with `NexusFile::enable_hot_cache`.
pub struct HotCache {
    eligible: Vec<bool>,
    reads: Vec<AtomicU32>,
    slots: Vec<OnceLock<Box<[u64]>>>,
    budget: u64,
    used: AtomicU64,
    min_hits: u32,
    tensors_cached: AtomicU64,
    hits: AtomicU64,
    hit_bytes: AtomicU64,
    misses: AtomicU64,
    miss_bytes: AtomicU64,
    refused_budget: AtomicU64,
}

impl HotCache {
    /// Creates a cache for `tensor_count` tensors of which those flagged in `eligible` may be copied, holding at most
    /// `budget` bytes, copying a tensor on its `min_hits`-th read (clamped to at least [`MIN_HITS_FLOOR`]).
    pub fn new(eligible: Vec<bool>, budget: u64, min_hits: u32) -> Self {
        let n = eligible.len();
        Self {
            eligible,
            reads: (0..n).map(|_| AtomicU32::new(0)).collect(),
            slots: (0..n).map(|_| OnceLock::new()).collect(),
            budget,
            used: AtomicU64::new(0),
            min_hits: min_hits.max(MIN_HITS_FLOOR),
            tensors_cached: AtomicU64::new(0),
            hits: AtomicU64::new(0),
            hit_bytes: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            miss_bytes: AtomicU64::new(0),
            refused_budget: AtomicU64::new(0),
        }
    }

    /// Returns the RAM copy of tensor `idx`, making it now if this read reaches `min_hits` and the copy fits the
    /// budget; `None` means "read the mapping" (`mapped` is that mapping's slice, used only as the copy source).
    ///
    /// # Security
    /// Out-of-range or ineligible indexes return `None` (CWE-125). The budget is reserved before the copy with a
    /// compare-and-swap, so concurrent readers can never exceed it (CWE-400); a lost race gives the reservation back.
    pub fn get<'a>(&'a self, idx: usize, mapped: &[u8]) -> Option<&'a [u8]> {
        if !self.eligible.get(idx).copied().unwrap_or(false) {
            return None;
        }
        let len = mapped.len();
        if let Some(words) = self.slots[idx].get() {
            self.hits.fetch_add(1, Ordering::Relaxed);
            self.hit_bytes.fetch_add(len as u64, Ordering::Relaxed);
            return Some(&words_as_bytes(words)[..len]);
        }
        let reads = self.reads[idx]
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        self.misses.fetch_add(1, Ordering::Relaxed);
        self.miss_bytes.fetch_add(len as u64, Ordering::Relaxed);
        if reads < self.min_hits || len == 0 {
            return None;
        }
        let words_len = len.div_ceil(8);
        let need = (words_len as u64).saturating_mul(8);
        // SECURITY: reserve before allocating, so the budget holds under concurrency (CWE-400).
        // `try_update` is the stable, non-deprecated spelling of `fetch_update` (same semantics).
        let reserved = self
            .used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |u| {
                u.checked_add(need).filter(|t| *t <= self.budget)
            })
            .is_ok();
        if !reserved {
            // Count each tensor once: only on the read that first reached the threshold.
            if reads == self.min_hits {
                self.refused_budget.fetch_add(1, Ordering::Relaxed);
            }
            return None;
        }
        // SECURITY: DRV-9 paging guard — a RAM copy that would page or exhaust the commit limit is skipped
        // (the mapped bytes are used instead, same output); the reservation is given back (CWE-400).
        if !crate::paging_guard::allow_optional_copy(need) {
            self.used.fetch_sub(need, Ordering::AcqRel);
            return None;
        }
        let mut words = vec![0u64; words_len].into_boxed_slice();
        words_as_bytes_mut(&mut words)[..len].copy_from_slice(mapped);
        if self.slots[idx].set(words).is_ok() {
            self.tensors_cached.fetch_add(1, Ordering::Relaxed);
        } else {
            // Another reader copied it first: give the reservation back.
            self.used.fetch_sub(need, Ordering::AcqRel);
        }
        // The copy now in the slot (ours or the other reader's); this read already counted as a miss.
        self.slots[idx].get().map(|w| &words_as_bytes(w)[..len])
    }

    /// True when tensor `idx` has a RAM copy.
    pub fn is_cached(&self, idx: usize) -> bool {
        self.slots.get(idx).is_some_and(|s| s.get().is_some())
    }

    /// Counters so far.
    pub fn stats(&self) -> HotCacheStats {
        HotCacheStats {
            budget_bytes: self.budget,
            cached_bytes: self.used.load(Ordering::Relaxed),
            tensors_cached: self.tensors_cached.load(Ordering::Relaxed),
            hits: self.hits.load(Ordering::Relaxed),
            hit_bytes: self.hit_bytes.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            miss_bytes: self.miss_bytes.load(Ordering::Relaxed),
            refused_budget: self.refused_budget.load(Ordering::Relaxed),
        }
    }
}

/// Parses `NEXUS_HOT_EXPERT_CACHE` (GiB of RAM for hot expert copies) and `NEXUS_HOT_EXPERT_CACHE_MIN_HITS`.
/// Returns `None` (off) for unset, `0`, or anything that is not a whole number of GiB; the budget is capped at
/// 4,096 GiB here and clamped to free RAM by the caller.
///
/// # Security
/// Allow-list parse of digits only (CWE-20); off by default (fail safe).
pub fn parse_env(gib: Option<&str>, min_hits: Option<&str>) -> Option<(u64, u32)> {
    let g = gib?
        .trim()
        .parse::<u64>()
        .ok()
        .filter(|g| *g > 0)?
        .min(4096);
    let h = min_hits
        .and_then(|v| v.trim().parse::<u32>().ok())
        .unwrap_or(DEFAULT_MIN_HITS)
        .clamp(MIN_HITS_FLOOR, 1_000);
    Some((g << 30, h))
}

fn words_as_bytes(words: &[u64]) -> &[u8] {
    // SAFETY: u64 has no padding and every byte pattern is a valid u8; the length is exact (same pattern as
    // `DirectRegionData::Owned`).
    unsafe { std::slice::from_raw_parts(words.as_ptr().cast::<u8>(), words.len() * 8) }
}

fn words_as_bytes_mut(words: &mut [u64]) -> &mut [u8] {
    // SAFETY: as above; the mutable borrow is unique for the copy.
    unsafe { std::slice::from_raw_parts_mut(words.as_mut_ptr().cast::<u8>(), words.len() * 8) }
}

/// PRC-64: A ref-counted handle to a cached tensor copy in RAM (`LruHotCache`).
/// Safe to hold across concurrent kernel reads; memory is freed when the last handle drops.
#[derive(Clone)]
pub struct HotSlice {
    words: std::sync::Arc<Box<[u64]>>,
    len: usize,
}

impl HotSlice {
    pub fn as_bytes(&self) -> &[u8] {
        &words_as_bytes(&self.words)[..self.len]
    }
}

impl std::ops::Deref for HotSlice {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.as_bytes()
    }
}

struct LruSlot {
    words: std::sync::Arc<Box<[u64]>>,
    len: usize,
    need: u64,
    last_used: u64,
}

struct LruInner {
    tick: u64,
    used: u64,
    slots: std::collections::HashMap<usize, LruSlot>,
    evictions: u64,
}

/// PRC-64: Opt-in ref-counted LRU hot-tensor cache.
/// Unlike [`HotCache`], [`LruHotCache`] hands out [`HotSlice`] (`Arc`) guards so idle cached tensors
/// can be evicted in LRU order when a hotter tensor reaches `min_hits` and the budget is full.
/// Entries with active external [`HotSlice`] handouts (`Arc::strong_count > 1`) are never evicted
/// while in flight.
pub struct LruHotCache {
    eligible: Vec<bool>,
    reads: Vec<AtomicU32>,
    budget: u64,
    min_hits: u32,
    inner: std::sync::Mutex<LruInner>,
    hits: AtomicU64,
    misses: AtomicU64,
    refused_budget: AtomicU64,
}

impl LruHotCache {
    pub fn new(eligible: Vec<bool>, budget: u64, min_hits: u32) -> Self {
        let n = eligible.len();
        Self {
            eligible,
            reads: (0..n).map(|_| AtomicU32::new(0)).collect(),
            budget,
            min_hits: min_hits.max(MIN_HITS_FLOOR),
            inner: std::sync::Mutex::new(LruInner {
                tick: 0,
                used: 0,
                slots: std::collections::HashMap::new(),
                evictions: 0,
            }),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            refused_budget: AtomicU64::new(0),
        }
    }

    pub fn get(&self, idx: usize, mapped: &[u8]) -> Option<HotSlice> {
        if !self.eligible.get(idx).copied().unwrap_or(false) || mapped.is_empty() {
            return None;
        }
        {
            let mut g = self.inner.lock().unwrap();
            g.tick += 1;
            let t = g.tick;
            if let Some(slot) = g.slots.get_mut(&idx) {
                slot.last_used = t;
                self.hits.fetch_add(1, Ordering::Relaxed);
                return Some(HotSlice {
                    words: std::sync::Arc::clone(&slot.words),
                    len: slot.len,
                });
            }
        }
        let reads = self.reads[idx]
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        self.misses.fetch_add(1, Ordering::Relaxed);
        if reads < self.min_hits {
            return None;
        }
        let len = mapped.len();
        let words_len = len.div_ceil(8);
        let need = (words_len as u64).saturating_mul(8);
        if need > self.budget || !crate::paging_guard::allow_optional_copy(need) {
            self.refused_budget.fetch_add(1, Ordering::Relaxed);
            return None;
        }

        let mut g = self.inner.lock().unwrap();
        let t = g.tick + 1;
        g.tick = t;
        if let Some(slot) = g.slots.get_mut(&idx) {
            slot.last_used = t;
            return Some(HotSlice {
                words: std::sync::Arc::clone(&slot.words),
                len: slot.len,
            });
        }
        // Evict LRU unpinned entries (`Arc::strong_count == 1`) until `need` fits.
        while g.used.saturating_add(need) > self.budget {
            let victim = g
                .slots
                .iter()
                .filter(|(_, s)| std::sync::Arc::strong_count(&s.words) == 1)
                .min_by_key(|(_, s)| s.last_used)
                .map(|(&k, _)| k);
            let Some(vk) = victim else {
                self.refused_budget.fetch_add(1, Ordering::Relaxed);
                return None;
            };
            if let Some(rem) = g.slots.remove(&vk) {
                g.used = g.used.saturating_sub(rem.need);
                g.evictions += 1;
            }
        }
        let mut words = vec![0u64; words_len].into_boxed_slice();
        words_as_bytes_mut(&mut words)[..len].copy_from_slice(mapped);
        let arc = std::sync::Arc::new(words);
        g.tick += 1;
        let t = g.tick;
        g.used += need;
        g.slots.insert(
            idx,
            LruSlot {
                words: std::sync::Arc::clone(&arc),
                len,
                need,
                last_used: t,
            },
        );
        Some(HotSlice { words: arc, len })
    }

    pub fn evictions(&self) -> u64 {
        self.inner.lock().unwrap().evictions
    }

    pub fn is_cached(&self, idx: usize) -> bool {
        self.inner.lock().unwrap().slots.contains_key(&idx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies_after_min_hits_and_serves_identical_bytes() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7) as u8).collect();
        let c = HotCache::new(vec![true, false], 1 << 20, 3);
        assert!(c.get(0, &data).is_none());
        assert!(c.get(0, &data).is_none());
        let third = c.get(0, &data).expect("copied on third read");
        assert_eq!(third, &data[..]);
        assert_ne!(third.as_ptr(), data.as_ptr(), "a RAM copy, not the mapping");
        let fourth = c.get(0, &data).expect("hit");
        assert_eq!(fourth, &data[..]);
        assert!(c.is_cached(0));
        let s = c.stats();
        assert_eq!((s.tensors_cached, s.hits, s.misses), (1, 1, 3));
        assert_eq!(s.cached_bytes, 1000);
        // Ineligible and out-of-range indexes never copy.
        for _ in 0..5 {
            assert!(c.get(1, &data).is_none());
            assert!(c.get(9, &data).is_none());
        }
        assert!(!c.is_cached(1));
    }

    #[test]
    fn budget_is_never_exceeded_even_from_many_threads() {
        let data = vec![5u8; 4096];
        let c = HotCache::new(vec![true; 64], 10 * 4096, 2);
        std::thread::scope(|s| {
            for t in 0..8 {
                let (c, data) = (&c, &data);
                s.spawn(move || {
                    for r in 0..20 {
                        let idx = (t * 7 + r) % 64;
                        if let Some(b) = c.get(idx, data) {
                            assert_eq!(b, &data[..]);
                        }
                    }
                });
            }
        });
        let s = c.stats();
        assert!(s.cached_bytes <= 10 * 4096, "{s:?}");
        assert_eq!(s.cached_bytes, s.tensors_cached * 4096);
        assert!(s.refused_budget > 0 || s.tensors_cached <= 10);
    }

    #[test]
    fn min_hits_has_a_floor_and_env_parse_is_allow_listed() {
        let data = vec![1u8; 16];
        let c = HotCache::new(vec![true], 1 << 20, 0);
        assert!(c.get(0, &data).is_none(), "one read never copies");
        assert!(c.get(0, &data).is_some());
        assert_eq!(parse_env(None, None), None);
        assert_eq!(parse_env(Some("0"), None), None);
        assert_eq!(parse_env(Some("-1"), None), None);
        assert_eq!(parse_env(Some("8GiB"), None), None);
        assert_eq!(
            parse_env(Some("8"), None),
            Some((8 << 30, DEFAULT_MIN_HITS))
        );
        assert_eq!(
            parse_env(Some("2"), Some("1")),
            Some((2 << 30, MIN_HITS_FLOOR))
        );
        assert_eq!(
            parse_env(Some("99999"), Some("x")),
            Some((4096 << 30, DEFAULT_MIN_HITS))
        );
    }

    #[test]
    fn lru_hot_cache_evicts_unpinned_and_respects_active_handouts() {
        // Budget fits 2 tensors of 16 bytes each (32 bytes).
        let c = LruHotCache::new(vec![true, true, true], 32, 2);
        let a = [1u8; 16];
        let b = [2u8; 16];
        let d = [3u8; 16];

        // Warm up tensor 0 and tensor 1 (2 reads each -> both cached).
        assert!(c.get(0, &a).is_none());
        let h0 = c.get(0, &a).unwrap();
        assert_eq!(&*h0, &a);
        assert!(c.get(1, &b).is_none());
        let h1 = c.get(1, &b).unwrap();
        assert_eq!(&*h1, &b);

        // While BOTH h0 and h1 are held in-flight, tensor 2 cannot evict either -> refused.
        assert!(c.get(2, &d).is_none());
        assert!(c.get(2, &d).is_none());
        assert_eq!(c.evictions(), 0);

        // Drop h0 (tensor 0 is now unpinned & LRU while h1 is pinned); tensor 2 evicts 0!
        drop(h0);
        let h2 = c.get(2, &d).unwrap();
        assert_eq!(&*h2, &d);
        assert_eq!(c.evictions(), 1);
        assert!(!c.is_cached(0));
        assert!(c.is_cached(1));
        assert!(c.is_cached(2));
        drop(h1);
        drop(h2);
    }
}
