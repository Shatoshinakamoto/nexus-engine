// =============================================================================
// File: crates/nexus-airlock/src/hot_cache.rs
// Purpose: L1 hot-artifact cache in Rust RAM ahead of the SQLite L2 store (fourth mode CAP-272).
//          Slicing the same active artifact ten times in a turn should hit SQLite once. The
//          cache is an ARC (Adaptive Replacement Cache, Megiddo & Modha, FAST 2003): two resident
//          lists (T1 seen once recently, T2 seen at least twice) plus two ghost lists (B1, B2:
//          keys only) whose hits move the adaptive target `p`, so the cache balances recency and
//          frequency by itself. It is bounded by an entry count AND a byte budget.
//          Keys are Airlock artifact ids (SHA-256 hex over tool, args hash and payload). A
//          payload enters L1 only if its id re-computes from its own bytes, so L1 can never
//          serve bytes that do not match their id.
// Inputs:  artifact ids + query strings (model output), artifacts loaded from NexusStore.
// Outputs: `ArtifactQueryResult`s (same as `Airlock::query_artifact`) and hit/miss stats.
// Security controls:
//   - CWE-400: entry cap and byte cap; ghost lists hold keys only.
//   - NIST SI-7: content-address check before caching (id == sha256(tool, args, payload)).
//   - TTL is re-checked on every hit (an expired artifact is dropped, not served).
//   - Same query engine and limits as `Airlock::query_artifact` (CWE-20/125/1333).
// Dependencies: std only (+ crate internals).
// =============================================================================

use crate::{
    compute_artifact_id, dispatch_artifact_query, is_artifact_expired, AirlockError,
    ArtifactQueryResult,
};
use nexus_store::{Artifact, NexusStore};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum List {
    T1,
    T2,
    B1,
    B2,
}

#[derive(Default)]
struct Lru {
    by_stamp: BTreeMap<u64, String>,
}

impl Lru {
    fn len(&self) -> usize {
        self.by_stamp.len()
    }
    fn pop_lru(&mut self) -> Option<String> {
        let (&k, _) = self.by_stamp.iter().next()?;
        self.by_stamp.remove(&k)
    }
}

struct Inner {
    cap: usize,
    max_bytes: usize,
    p: usize,
    clock: u64,
    lists: [Lru; 4],
    where_: HashMap<String, (List, u64)>,
    data: HashMap<String, Arc<Artifact>>,
    bytes: usize,
    hits: u64,
    misses: u64,
}

fn li(l: List) -> usize {
    match l {
        List::T1 => 0,
        List::T2 => 1,
        List::B1 => 2,
        List::B2 => 3,
    }
}

impl Inner {
    fn len(&self, l: List) -> usize {
        self.lists[li(l)].len()
    }
    fn detach(&mut self, key: &str) -> Option<List> {
        let (l, st) = self.where_.remove(key)?;
        self.lists[li(l)].by_stamp.remove(&st);
        Some(l)
    }
    fn attach_mru(&mut self, key: String, l: List) {
        self.clock += 1;
        self.lists[li(l)].by_stamp.insert(self.clock, key.clone());
        self.where_.insert(key, (l, self.clock));
    }
    fn drop_data(&mut self, key: &str) {
        if let Some(a) = self.data.remove(key) {
            self.bytes -= a.raw_payload.len();
        }
    }
    /// Moves the LRU of a resident list into its ghost list (data dropped).
    fn demote_lru(&mut self, from: List, to: List) {
        if let Some(k) = self.lists[li(from)].pop_lru() {
            self.where_.remove(&k);
            self.drop_data(&k);
            self.attach_mru(k, to);
        }
    }
    fn replace(&mut self, in_b2: bool) {
        let t1 = self.len(List::T1);
        if t1 > 0 && (t1 > self.p || (in_b2 && t1 == self.p)) {
            self.demote_lru(List::T1, List::B1);
        } else if self.len(List::T2) > 0 {
            self.demote_lru(List::T2, List::B2);
        } else {
            self.demote_lru(List::T1, List::B1);
        }
    }
    fn trim_ghosts(&mut self) {
        // |T1|+|B1| <= c and total <= 2c (ARC invariants).
        while self.len(List::T1) + self.len(List::B1) > self.cap && self.len(List::B1) > 0 {
            if let Some(k) = self.lists[li(List::B1)].pop_lru() {
                self.where_.remove(&k);
            }
        }
        while self.len(List::T1) + self.len(List::T2) + self.len(List::B1) + self.len(List::B2)
            > 2 * self.cap
            && self.len(List::B2) > 0
        {
            if let Some(k) = self.lists[li(List::B2)].pop_lru() {
                self.where_.remove(&k);
            }
        }
    }
}

/// Cache statistics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub resident: usize,
    pub bytes: usize,
    /// Adaptive target size of T1.
    pub p: usize,
}

/// L1 ARC cache of Airlock artifacts.
pub struct HotArtifactCache {
    inner: Mutex<Inner>,
}

impl HotArtifactCache {
    /// New cache holding at most `max_entries` artifacts and `max_bytes` payload bytes.
    pub fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            inner: Mutex::new(Inner {
                cap: max_entries.max(1),
                max_bytes: max_bytes.max(1),
                p: 0,
                clock: 0,
                lists: Default::default(),
                where_: HashMap::new(),
                data: HashMap::new(),
                bytes: 0,
                hits: 0,
                misses: 0,
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Resident lookup; a hit is promoted to T2 (frequency list).
    pub fn get(&self, id: &str) -> Option<Arc<Artifact>> {
        let mut g = self.lock();
        match g.where_.get(id).copied() {
            Some((List::T1, _)) | Some((List::T2, _)) => {
                g.detach(id);
                g.attach_mru(id.to_string(), List::T2);
                g.hits += 1;
                g.data.get(id).cloned()
            }
            _ => {
                g.misses += 1;
                None
            }
        }
    }

    /// Inserts an artifact loaded from L2. Returns false (and caches nothing) when the artifact
    /// is larger than the byte budget or its id does not re-compute from its own bytes.
    pub fn insert(&self, art: Artifact) -> bool {
        if compute_artifact_id(&art.tool_name, &art.args_hash, &art.raw_payload) != art.id {
            return false; // SECURITY: never cache bytes that do not match their id (NIST SI-7).
        }
        let mut g = self.lock();
        if art.raw_payload.len() > g.max_bytes {
            return false;
        }
        let id = art.id.clone();
        let size = art.raw_payload.len();
        let mut to_t2 = true;
        match g.where_.get(&id).map(|x| x.0) {
            Some(List::T1) | Some(List::T2) => {
                g.detach(&id);
                g.drop_data(&id);
            }
            Some(List::B1) => {
                let d = (g.len(List::B2) / g.len(List::B1).max(1)).max(1);
                g.p = (g.p + d).min(g.cap);
                g.detach(&id);
                g.replace(false);
            }
            Some(List::B2) => {
                let d = (g.len(List::B1) / g.len(List::B2).max(1)).max(1);
                g.p = g.p.saturating_sub(d);
                g.detach(&id);
                g.replace(true);
            }
            None => {
                to_t2 = false;
                if g.len(List::T1) + g.len(List::T2) >= g.cap {
                    g.replace(false);
                }
            }
        }
        // Ghost (and re-inserted) keys were seen before: T2. New keys: T1.
        g.attach_mru(id.clone(), if to_t2 { List::T2 } else { List::T1 });
        g.bytes += size;
        g.data.insert(id.clone(), Arc::new(art));
        // Byte budget: evict until it fits (never the entry just inserted if it is alone).
        while g.bytes > g.max_bytes && g.len(List::T1) + g.len(List::T2) > 1 {
            g.replace(false);
            if !g.data.contains_key(&id) {
                break;
            }
        }
        g.trim_ghosts();
        true
    }

    /// Statistics snapshot.
    pub fn stats(&self) -> HotCacheStats {
        let g = self.lock();
        HotCacheStats {
            hits: g.hits,
            misses: g.misses,
            resident: g.data.len(),
            bytes: g.bytes,
            p: g.p,
        }
    }

    /// `artifact.query` through L1: a resident, unexpired artifact is sliced from RAM; otherwise
    /// it is loaded from the store (L2), cached, then sliced. Same semantics and errors as
    /// [`crate::Airlock::query_artifact`].
    pub fn query(
        &self,
        store: &NexusStore,
        artifact_id: &str,
        query: &str,
        now_ms: i64,
    ) -> Result<ArtifactQueryResult, AirlockError> {
        let id = artifact_id.trim();
        let q = query.trim();
        if id.is_empty() || q.is_empty() {
            return Err(AirlockError::InvalidQuery(
                "artifact_id and query must not be empty".into(),
            ));
        }
        if let Some(a) = self.get(id) {
            if is_artifact_expired(&a, now_ms) {
                let mut g = self.lock();
                g.detach(id);
                g.drop_data(id);
                return Err(AirlockError::Expired(id.to_string()));
            }
            return dispatch_artifact_query(&a, q);
        }
        // L2 path: reuse the store query (it distinguishes NotFound / Expired).
        let res = crate::Airlock::query_artifact(store, id, q, now_ms)?;
        if let Ok(Some(a)) = store.get_artifact(id, now_ms) {
            self.insert(a);
        }
        Ok(res)
    }
}
