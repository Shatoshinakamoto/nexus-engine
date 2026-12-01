// =============================================================================
// File: crates/nexus-runtime/src/paged_kv.rs
// Purpose: Paged KV-cache manager (`PKV-01`, 2026-11-26) for the `N3` runtime
//          line (NXLLM-ROADMAP "paged KV cache"), after Kwon et al.,
//          "Efficient Memory Management for Large Language Model Serving with
//          PagedAttention" (2023) and the vLLM block manager this paper
//          introduced. KV memory is carved into fixed-size pages ("blocks");
//          each sequence holds an ordered block table; token position ->
//          (block, offset) is the PagedAttention mapping. Reference-counted
//          blocks give copy-on-write prefix sharing, which is what makes
//          assisted generation cheap: a `fork_prefix` for prompt-lookup or
//          draft-model speculation shares the prompt's KV, and a rejected
//          draft is a `truncate` instead of a re-prefill.
// Inputs:  Configuration (page size, page budget, sequence cap) and sequence
//          lifecycle calls (allocate/append/fork/truncate/free).
// Outputs: Block tables, position mapping, share-aware allocation results and
//          utilization stats.
// Trust boundary: In-process bookkeeping over caller-chosen sequence ids.
// Security controls:
//   - CWE-400: every dimension is bounded at construction and every append is
//     capacity-checked first; the cache refuses (fixed message) instead of
//     growing without limit, and sequence ids are capped.
//   - CWE-20: configuration validation fails closed (no zero page size, no
//     zero budgets); arithmetic uses checked adds where a length could overflow.
//   - Deterministic first-fit allocation and monotonic block ids, so behaviour
//     is reproducible run to run (SI-10 style discipline, UNX honesty rules).
// Dependencies: serde, serde_json.
// =============================================================================

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Default tokens per KV page (vLLM's classic `block_size = 16`).
pub const KV_DEFAULT_PAGE_SIZE: u32 = 16;
/// Most tokens one page may hold.
pub const KV_MAX_PAGE_SIZE: u32 = 256;
/// Most pages one cache may manage (16 Ki pages x 16 tokens = 256 Ki tokens).
pub const KV_MAX_PAGES: u32 = 16_384;
/// Most sequences one cache may track.
pub const KV_MAX_SEQUENCES: usize = 4_096;
/// Longest sequence id.
pub const KV_MAX_ID_CHARS: usize = 64;

/// Validated cache configuration (`PKV-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PagedKvConfig {
    /// Tokens per page.
    pub page_size: u32,
    /// How many pages the cache may ever hold (the KV memory budget).
    pub max_pages: u32,
    /// How many sequences may be tracked at once.
    pub max_sequences: usize,
}

impl Default for PagedKvConfig {
    fn default() -> Self {
        Self {
            page_size: KV_DEFAULT_PAGE_SIZE,
            max_pages: 2_048,
            max_sequences: 256,
        }
    }
}

impl PagedKvConfig {
    /// Fails closed on out-of-range values (CWE-20).
    pub fn validate(&self) -> Result<(), String> {
        if self.page_size == 0 || self.page_size > KV_MAX_PAGE_SIZE {
            return Err(format!("page_size must be 1..={KV_MAX_PAGE_SIZE}"));
        }
        if self.max_pages == 0 || self.max_pages > KV_MAX_PAGES {
            return Err(format!("max_pages must be 1..={KV_MAX_PAGES}"));
        }
        if self.max_sequences == 0 || self.max_sequences > KV_MAX_SEQUENCES {
            return Err(format!("max_sequences must be 1..={KV_MAX_SEQUENCES}"));
        }
        Ok(())
    }

    /// Page size in tokens, for callers that plan page needs (CB-01).
    pub fn page_size(&self) -> u32 {
        self.page_size
    }

    /// Longest sequence (in tokens) the cache can ever hold.
    pub fn max_sequence_tokens(&self) -> u64 {
        u64::from(self.max_pages) * u64::from(self.page_size)
    }
}

/// Result of an append: how many fresh pages the sequence took, and whether it
/// now shares its tail with another sequence (a copy-on-write is pending on
/// the next append that crosses a shared page).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvAppendInfo {
    pub seq_len: u32,
    pub fresh_pages: u32,
    /// Pages the sequence last touches that are shared with someone else.
    pub shared_tail: bool,
}

/// Per-sequence utilization snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvSequenceStats {
    pub seq_id: String,
    pub seq_len: u32,
    pub pages: u32,
    /// Pages shared with at least one other sequence.
    pub shared_pages: u32,
}

/// Whole-cache utilization snapshot (`PKV-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvCacheStats {
    pub pages_total: u32,
    pub pages_used: u32,
    pub pages_free: u32,
    pub sequences: usize,
    /// `pages_used / pages_total` in thousandths (0..=1000), for cheap display.
    pub utilization_permille: u32,
    pub seqs: Vec<KvSequenceStats>,
}

#[derive(Debug, Clone, PartialEq)]
struct KvSequence {
    /// Ordered page ids (the PagedAttention block table).
    pages: Vec<u32>,
    /// Tokens already placed (≤ pages.len() * page_size).
    len: u32,
}

/// The paged KV cache (`PKV-01`).
#[derive(Debug, Clone, PartialEq)]
pub struct PagedKvCache {
    cfg: PagedKvConfig,
    seqs: BTreeMap<String, KvSequence>,
    /// Reference count per page id (index = page id).
    refcounts: Vec<u32>,
    /// Free page ids, ascending (deterministic first-fit).
    free: Vec<u32>,
    /// Monotonic high-water mark of issued page ids.
    issued: u32,
}

impl PagedKvCache {
    /// Creates the cache, carving out `max_pages` pages. Fails closed on an
    /// invalid configuration.
    pub fn new(cfg: PagedKvConfig) -> Result<Self, String> {
        cfg.validate()?;
        // Issue every page id up front; the free list is ascending, so first-fit
        // allocation is `pop(0)`-stable and `stats()` counts are exact.
        let max_pages = cfg.max_pages;
        let free: Vec<u32> = (0..max_pages).collect();
        Ok(Self {
            refcounts: vec![0; max_pages as usize],
            cfg,
            seqs: BTreeMap::new(),
            free,
            issued: max_pages,
        })
    }

    /// Page size in tokens, for callers that plan page needs (CB-01).
    pub fn page_size(&self) -> u32 {
        self.cfg.page_size()
    }

    /// Longest sequence (in tokens) the cache can ever hold.
    pub fn max_sequence_tokens(&self) -> u64 {
        self.cfg.max_sequence_tokens()
    }

    /// Longest sequence id this cache accepts.
    fn check_id(id: &str) -> Result<(), String> {
        if id.is_empty() || id.chars().count() > KV_MAX_ID_CHARS {
            return Err(format!(
                "sequence id must be 1..={KV_MAX_ID_CHARS} characters"
            ));
        }
        Ok(())
    }

    /// Registers a new sequence with an empty block table.
    pub fn allocate_sequence(&mut self, seq_id: &str) -> Result<(), String> {
        Self::check_id(seq_id)?;
        if self.seqs.contains_key(seq_id) {
            return Err(format!("sequence '{seq_id}' already exists"));
        }
        if self.seqs.len() >= self.cfg.max_sequences {
            return Err(format!("sequence cap reached ({})", self.cfg.max_sequences));
        }
        self.seqs.insert(
            seq_id.to_string(),
            KvSequence {
                pages: Vec::new(),
                len: 0,
            },
        );
        Ok(())
    }

    /// True when `page` is shared with a sequence other than `except`.
    fn shared_with_other(&self, page: u32, except: Option<&str>) -> bool {
        self.seqs
            .iter()
            .any(|(sid, s)| Some(sid.as_str()) != except && s.pages.contains(&page))
    }

    /// Makes the sequence's tail page private: if its last page is shared
    /// (copy-on-write), allocate a fresh page, copy nothing here (the KV bytes
    /// live engine-side; this manager tracks the mapping) and rewire the table.
    /// Returns `true` when a copy-on-write happened.
    fn ensure_private_tail(&mut self, seq_id: &str) -> Result<bool, String> {
        let Some(seq) = self.seqs.get(seq_id) else {
            return Err(format!("unknown sequence '{seq_id}'"));
        };
        let Some(&last) = seq.pages.last() else {
            return Ok(false);
        };
        if !self.shared_with_other(last, Some(seq_id)) {
            return Ok(false);
        }
        // Copy-on-write: take a fresh page for ourselves and drop our claim on
        // the shared one. Position mapping is preserved: the new page takes the
        // same slot, so (page, offset) arithmetic is unchanged.
        let fresh = self.take_free_page()?;
        let seq = self
            .seqs
            .get_mut(seq_id)
            .ok_or_else(|| format!("unknown sequence '{seq_id}'"))?;
        let slot = seq.pages.len() - 1;
        seq.pages[slot] = fresh;
        self.release_page(last);
        Ok(true)
    }

    /// Pops the lowest free page (deterministic first-fit) or fails closed.
    fn take_free_page(&mut self) -> Result<u32, String> {
        let Some(page) = self.free.first().copied() else {
            return Err(
                "kv cache full: no free pages (raise max_pages or free sequences)".to_string(),
            );
        };
        self.free.remove(0);
        self.refcounts[page as usize] = 1;
        Ok(page)
    }

    /// Drops one claim on a page; the page returns to the free list at zero.
    fn release_page(&mut self, page: u32) {
        let rc = &mut self.refcounts[page as usize];
        if *rc > 0 {
            *rc -= 1;
        }
        if *rc == 0 && !self.free.contains(&page) {
            // Keep the free list ascending for deterministic reuse.
            let pos = self.free.binary_search(&page).unwrap_or_else(|p| p);
            self.free.insert(pos, page);
        }
    }

    /// How many tokens fit in the pages currently tabled for `seq_id`.
    fn capacity_of(pages: usize, page_size: u32) -> u64 {
        pages as u64 * u64::from(page_size)
    }

    /// Appends `n_tokens` to a sequence (`PKV-01`). Extends the block table as
    /// needed; if the tail page is shared, copy-on-write happens first, so a
    /// forked sequence never writes into someone else's page.
    pub fn append(&mut self, seq_id: &str, n_tokens: u32) -> Result<KvAppendInfo, String> {
        if !self.seqs.contains_key(seq_id) {
            return Err(format!("unknown sequence '{seq_id}'"));
        }
        if n_tokens == 0 {
            return Err("append of zero tokens is a bug in the caller".to_string());
        }
        // Capacity check before any mutation (fail closed, CWE-400).
        let seq_len_after =
            u64::from(self.seqs.get(seq_id).map_or(0, |s| s.len)) + u64::from(n_tokens);
        if seq_len_after > self.cfg.max_sequence_tokens() {
            return Err(format!(
                "append exceeds the cache ceiling ({})",
                self.cfg.max_sequence_tokens()
            ));
        }
        let mut fresh = 0u32;
        // Copy-on-write the shared tail before counting its free space.
        let _cow = self.ensure_private_tail(seq_id)?;
        loop {
            let (len, cap) = {
                let seq = self
                    .seqs
                    .get(seq_id)
                    .ok_or_else(|| format!("unknown sequence '{seq_id}'"))?;
                (
                    seq.len,
                    Self::capacity_of(seq.pages.len(), self.cfg.page_size),
                )
            };
            if u64::from(len) + u64::from(n_tokens) <= cap {
                break;
            }
            let page = self.take_free_page()?;
            self.seqs.get_mut(seq_id).unwrap().pages.push(page);
            fresh += 1;
        }
        let seq = self.seqs.get_mut(seq_id).unwrap();
        seq.len += n_tokens;
        let last = seq.pages.last().copied();
        Ok(KvAppendInfo {
            seq_len: seq.len,
            fresh_pages: fresh,
            shared_tail: last.is_some_and(|p| self.shared_with_other(p, Some(seq_id))),
        })
    }

    /// Copy-on-write fork of a sequence's prefix (`PKV-01`): the child shares
    /// every page of the parent's prefix (refcounts incremented), so prompt KV
    /// is never recomputed for draft/branch sequences. `prefix_tokens` is
    /// rounded up to whole pages.
    pub fn fork_prefix(
        &mut self,
        parent: &str,
        child: &str,
        prefix_tokens: u32,
    ) -> Result<u32, String> {
        Self::check_id(child)?;
        let src_len = self.seqs.get(parent).map_or(0, |s| s.len);
        if src_len == 0 {
            return Err(format!("unknown or empty parent sequence '{parent}'"));
        }
        if self.seqs.contains_key(child) {
            return Err(format!("sequence '{child}' already exists"));
        }
        if self.seqs.len() >= self.cfg.max_sequences {
            return Err(format!("sequence cap reached ({})", self.cfg.max_sequences));
        }
        let page_size = u64::from(self.cfg.page_size);
        let mut pages_to_share = (u64::from(prefix_tokens).div_ceil(page_size)) as usize;
        let parent_pages = self.seqs.get(parent).unwrap().pages.len();
        pages_to_share = pages_to_share.min(parent_pages);
        let taken: Vec<u32> = self.seqs.get(parent).unwrap().pages[..pages_to_share].to_vec();
        for &p in &taken {
            self.refcounts[p as usize] += 1;
        }
        let len = u32::try_from((pages_to_share as u64 * page_size).min(u64::from(src_len)))
            .map_err(|_| "fork length overflows u32")?;
        self.seqs
            .insert(child.to_string(), KvSequence { pages: taken, len });
        Ok(len)
    }

    /// Rolls a sequence back to `new_len` tokens (`PKV-01`): what a rejected
    /// speculative draft does instead of a re-prefill. Trailing pages are
    /// released (shared pages just drop our claim).
    pub fn truncate(&mut self, seq_id: &str, new_len: u32) -> Result<u32, String> {
        let Some(seq) = self.seqs.get(seq_id) else {
            return Err(format!("unknown sequence '{seq_id}'"));
        };
        if new_len > seq.len {
            return Err(format!(
                "cannot truncate forward ({} > {})",
                new_len, seq.len
            ));
        }
        let page_size = u64::from(self.cfg.page_size);
        let pages_needed = (u64::from(new_len).div_ceil(page_size)) as usize;
        let mut released = Vec::new();
        {
            let seq = self.seqs.get_mut(seq_id).unwrap();
            while seq.pages.len() > pages_needed {
                released.push(seq.pages.pop().unwrap());
            }
            seq.len = new_len;
        }
        for page in released {
            self.release_page(page);
        }
        Ok(new_len)
    }

    /// Tokens currently held by `seq_id`, `None` for an unknown sequence (RCR-6: the batching scheduler records it
    /// before an injection so an undo can give the injected and later rows back to the pool).
    pub fn seq_len(&self, seq_id: &str) -> Option<u32> {
        self.seqs.get(seq_id).map(|s| s.len)
    }

    /// Frees a whole sequence; every page claim is released.
    pub fn free_sequence(&mut self, seq_id: &str) -> Result<u32, String> {
        let Some(seq) = self.seqs.remove(seq_id) else {
            return Err(format!("unknown sequence '{seq_id}'"));
        };
        let pages = seq.pages.len() as u32;
        for p in seq.pages {
            self.release_page(p);
        }
        Ok(pages)
    }

    /// The PagedAttention mapping: token position -> (page id, offset).
    pub fn page_of(&self, seq_id: &str, pos: u32) -> Result<(u32, u32), String> {
        let Some(seq) = self.seqs.get(seq_id) else {
            return Err(format!("unknown sequence '{seq_id}'"));
        };
        if pos >= seq.len {
            return Err(format!(
                "position {pos} out of range (sequence holds {} tokens)",
                seq.len
            ));
        }
        let idx = (pos / self.cfg.page_size) as usize;
        let page = seq.pages[idx];
        Ok((page, pos % self.cfg.page_size))
    }

    #[allow(clippy::manual_checked_ops)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    /// Whole-cache utilization snapshot.
    pub fn stats(&self) -> KvCacheStats {
        let mut seq_stats: Vec<KvSequenceStats> = Vec::new();
        for (id, s) in &self.seqs {
            let shared = s
                .pages
                .iter()
                .filter(|&&p| self.shared_with_other(p, Some(id.as_str())))
                .count() as u32;
            seq_stats.push(KvSequenceStats {
                seq_id: id.clone(),
                seq_len: s.len,
                pages: s.pages.len() as u32,
                shared_pages: shared,
            });
        }
        let total = self.cfg.max_pages;
        // Invariant: the free list holds exactly the pages whose refcount is 0,
        // so distinct used pages are total minus free (shared pages count once).
        let pages_used = total - self.free.len() as u32;
        KvCacheStats {
            pages_total: total,
            pages_used,
            pages_free: self.free.len() as u32,
            sequences: self.seqs.len(),
            utilization_permille: if total == 0 {
                0
            } else {
                (pages_used * 1000) / total
            },
            seqs: seq_stats,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cache() -> PagedKvCache {
        PagedKvCache::new(PagedKvConfig {
            page_size: 16,
            max_pages: 8,
            max_sequences: 16,
        })
        .unwrap()
    }

    #[test]
    fn config_fails_closed_on_bad_bounds() {
        for bad in [0u32, KV_MAX_PAGE_SIZE + 1] {
            assert!(PagedKvConfig {
                page_size: bad,
                max_pages: 8,
                max_sequences: 4
            }
            .validate()
            .is_err());
        }
        for bad in [0u32, KV_MAX_PAGES + 1] {
            assert!(PagedKvConfig {
                page_size: 16,
                max_pages: bad,
                max_sequences: 4
            }
            .validate()
            .is_err());
        }
        assert!(PagedKvCache::new(PagedKvConfig::default()).is_ok());
    }

    #[test]
    fn append_grows_the_block_table_and_maps_positions_exactly() {
        let mut c = cache();
        c.allocate_sequence("s1").unwrap();
        let info = c.append("s1", 20).unwrap();
        assert_eq!(info.fresh_pages, 2, "20 tokens need 2 pages of 16");
        assert_eq!(info.seq_len, 20);
        assert_eq!(c.page_of("s1", 0).unwrap().1, 0);
        assert_eq!(c.page_of("s1", 15).unwrap().1, 15);
        assert_eq!(
            c.page_of("s1", 15).unwrap().0,
            c.page_of("s1", 0).unwrap().0,
            "same page"
        );
        assert_ne!(
            c.page_of("s1", 15).unwrap().0,
            c.page_of("s1", 16).unwrap().0,
            "token 16 starts the second page"
        );
        assert!(c.page_of("s1", 20).is_err(), "past-the-end must be refused");
        assert!(c.append("ghost", 1).is_err(), "unknown sequence refused");
        assert!(c.append("s1", 0).is_err(), "zero append refused");
    }

    #[test]
    fn fork_shares_pages_and_cow_splits_on_the_next_append() {
        let mut c = cache();
        c.allocate_sequence("p").unwrap();
        c.append("p", 16).unwrap(); // exactly one full page
        let child_len = c.fork_prefix("p", "c", 16).unwrap();
        assert_eq!(child_len, 16);
        // Both map token 0 to the SAME page.
        assert_eq!(c.page_of("p", 0).unwrap().0, c.page_of("c", 0).unwrap().0);
        let stats = c.stats();
        assert_eq!(stats.pages_used, 1, "one page, refcount 2");
        assert_eq!(
            stats
                .seqs
                .iter()
                .find(|s| s.seq_id == "c")
                .unwrap()
                .shared_pages,
            1
        );
        // Appending to the child must copy-on-write, not touch the parent's page.
        c.append("c", 1).unwrap();
        assert_ne!(
            c.page_of("p", 0).unwrap().0,
            c.page_of("c", 0).unwrap().0,
            "cow split the tail page"
        );
        // The parent's page is intact and unshared now.
        let stats2 = c.stats();
        assert_eq!(
            stats2.pages_used, 3,
            "parent page + child's COW copy + child's new page"
        );
        // Freeing the child releases only its private page.
        let freed = c.free_sequence("c").unwrap();
        assert_eq!(freed, 2, "child owned the cow copy plus its second page");
        assert_eq!(c.stats().pages_used, 1);
    }

    #[test]
    fn truncate_rolls_back_rejected_drafts_and_returns_pages() {
        let mut c = cache();
        c.allocate_sequence("s").unwrap();
        c.append("s", 40).unwrap(); // 3 pages
        assert_eq!(c.stats().pages_used, 3);
        c.truncate("s", 16).unwrap(); // back to 1 page
        assert_eq!(c.stats().pages_used, 1);
        assert!(c.page_of("s", 15).is_ok());
        assert!(c.page_of("s", 16).is_err());
        assert!(
            c.truncate("s", 20).is_err(),
            "truncating forward is refused"
        );
        // Truncating onto a shared page keeps it (only the claim drops).
        c.fork_prefix("s", "b", 32).unwrap();
        c.truncate("b", 16).unwrap();
        assert!(
            c.page_of("s", 0).is_ok(),
            "parent untouched by the child's rollback"
        );
    }

    #[test]
    fn capacity_is_enforced_fail_closed_with_a_fixed_message() {
        let mut c = cache(); // 8 pages of 16 = 128 tokens ceiling
        c.allocate_sequence("s").unwrap();
        c.append("s", 128).unwrap();
        let err = c.append("s", 1).unwrap_err();
        assert!(err.contains("exceeds the cache ceiling"), "{err}");
        // A second sequence cannot squeeze out the first's pages.
        c.allocate_sequence("t").unwrap();
        let err2 = c.append("t", 16).unwrap_err();
        assert!(err2.contains("kv cache full"), "{err2}");
        // Freeing returns the pages to the free list, exactly.
        c.free_sequence("s").unwrap();
        assert_eq!(c.stats().pages_free, 8);
        assert_eq!(c.stats().utilization_permille, 0);
    }

    #[test]
    fn sequence_caps_and_duplicate_ids_fail_closed() {
        let mut c = PagedKvCache::new(PagedKvConfig {
            page_size: 16,
            max_pages: 4,
            max_sequences: 2,
        })
        .unwrap();
        c.allocate_sequence("a").unwrap();
        assert!(c.allocate_sequence("a").is_err(), "duplicate id refused");
        assert!(c.allocate_sequence("").is_err(), "empty id refused");
        c.allocate_sequence("b").unwrap();
        assert!(c.allocate_sequence("c").is_err(), "cap reached");
        assert!(
            c.fork_prefix("a", "d", 1).is_err(),
            "fork respects the cap too"
        );
    }

    #[test]
    fn stats_utilization_math_is_exact() {
        let mut c = cache();
        c.allocate_sequence("s").unwrap();
        c.append("s", 16).unwrap();
        let st = c.stats();
        assert_eq!(st.pages_used, 1);
        assert_eq!(st.pages_free, 7);
        assert_eq!(st.utilization_permille, 125, "1/8 = 0.125");
        assert_eq!(st.seqs[0].pages, 1);
        assert_eq!(st.seqs[0].shared_pages, 0);
    }
}
