// =============================================================================
// File: crates/nexus-runtime/src/neuro_elastic.rs
// Purpose: Neuro-Synaptic plan task NNS-9 (elastic precision, docs/roadmap/NEURO-SYNAPTIC-PLAN.md): when the routed
//          experts of an MoE model do not fit a memory budget, the most used ("hot") experts keep running from the
//          model file at full precision, and the others ("cold") run from a 4-bit copy built in RAM on first use.
//          After a copy is built, the expert's full-precision pages are handed back to the OS (`madvise
//          MADV_DONTNEED` on Unix), so the resident size follows the budget instead of the model size.
//          Today: experts stored as `Q8_0` get `Q4_0` copies (llama.cpp layout and rounding), half the bytes.
//          Off by default (NNS-SR-1); it changes the numbers of cold experts, so its quality is measured, not assumed.
// Inputs/Outputs: the setting `NEXUS_NNS_ELASTIC` (`off` | `budget=<GiB>`); expert weight bytes from the
//          already-validated model mapping; outputs are `Q4_0` byte copies and counters.
// Trust Boundaries: the setting comes from the person running the server (allow-listed grammar). Weight bytes come
//          from a model file the loader already bounds-checked; the requantiser re-checks block sizes.
// Security Controls:
//   - CWE-20: strict setting grammar and range (0.001 to 4096 GiB); anything else refused with a fixed message.
//   - CWE-400 / NIST SC-5: the budget is split in half: hot experts at full precision, and the 4-bit copies (at
//     most 64 GiB) with LRU
//     eviction; hot-set bookkeeping is bounded by the model's expert count.
//   - CWE-125 / CWE-190: requantisation checks the input is whole `Q8_0` blocks with checked arithmetic.
//   - CWE-119: `madvise` is only called on page-aligned ranges strictly inside the mapped slice, read-only advice
//     on a file-backed private mapping (`DONTNEED` drops clean pages; the next read faults them back from the file).
// Dependencies: std; `nexus_ternary_kernels::ops` f16 helpers (same conversions the kernels use); `libc` on Unix (already a dependency).
// =============================================================================

//! Elastic precision for cold MoE experts (NNS-9).

use std::collections::HashMap;
use std::sync::Arc;

use nexus_ternary_kernels::ops::{f16_to_f32, f32_to_f16};

/// Environment variable: `off` (default) or `budget=<GiB>`.
pub const ENV_ELASTIC: &str = "NEXUS_NNS_ELASTIC";
/// Smallest accepted budget, in GiB (1 MiB; tiny budgets are for tests and "all experts at 4 bits").
pub const MIN_BUDGET_GIB: f64 = 1.0 / 1024.0;
/// Smallest budget the engine API accepts, in bytes (64 KiB, for synthetic test models).
pub const MIN_BUDGET_BYTES: u64 = 64 << 10;
/// Largest accepted budget, in GiB.
pub const MAX_BUDGET_GIB: f64 = 4096.0;
/// Largest byte cap for the low-precision copies (64 GiB).
pub const MAX_COPY_BYTES: u64 = 64 << 30;
/// Expert uses between two hot-set updates (rare, so the set does not churn).
pub const REBALANCE_EVERY: u64 = 4096;

const Q8_BLOCK: usize = 34;
const Q4_BLOCK: usize = 18;

/// Parses an elastic setting: `off` / empty -> `None`; `budget=<GiB>` -> the budget in bytes.
///
/// # Errors
/// Any other text, or a budget outside 0.25..=4096 GiB (`CWE-20`).
pub fn parse_elastic(s: &str) -> Result<Option<u64>, String> {
    let t = s.trim().to_ascii_lowercase();
    if t.is_empty() || t == "off" || t == "0" {
        return Ok(None);
    }
    let Some(v) = t.strip_prefix("budget=") else {
        return Err("elastic: expected off or budget=<GiB>".into());
    };
    let gib: f64 = v.parse().map_err(|_| "elastic: budget must be a number of GiB".to_string())?;
    if !gib.is_finite() || !(MIN_BUDGET_GIB..=MAX_BUDGET_GIB).contains(&gib) {
        return Err("elastic: budget must be 0.001 to 4096 GiB".into());
    }
    Ok(Some((gib * (1u64 << 30) as f64) as u64))
}

/// The setting from `NEXUS_NNS_ELASTIC`, read when an engine loads. A bad value keeps elastic precision off with one
/// warning (fail safe: off changes nothing).
pub fn budget_from_env() -> Option<u64> {
    match std::env::var(ENV_ELASTIC) {
        Err(_) => None,
        Ok(v) => parse_elastic(&v).unwrap_or_else(|e| {
            eprintln!("[nexus-runtime] {ENV_ELASTIC}: {e}; elastic precision stays off");
            None
        }),
    }
}

/// Rewrites `Q8_0` blocks as `Q4_0` blocks (llama.cpp `quantize_row_q4_0` rounding: the scale is the signed value of
/// largest magnitude divided by -8, codes are `round(x / d) + 8` clamped to 0..=15, low nibbles hold elements 0..16).
///
/// # Errors
/// Input that is not a whole number of 34-byte blocks (`CWE-125`).
pub fn requant_q8_0_to_q4_0(src: &[u8]) -> Result<Vec<u8>, String> {
    if !src.len().is_multiple_of(Q8_BLOCK) {
        return Err("elastic: Q8_0 data is not whole blocks".into());
    }
    let blocks = src.len() / Q8_BLOCK;
    let mut out = Vec::with_capacity(blocks.checked_mul(Q4_BLOCK).ok_or("elastic: size overflow")?);
    let mut x = [0f32; 32];
    for b in src.chunks_exact(Q8_BLOCK) {
        let d8 = f16_to_f32(u16::from_le_bytes([b[0], b[1]]));
        let mut amax = 0f32;
        let mut max = 0f32;
        for (i, q) in b[2..].iter().enumerate() {
            x[i] = f32::from(*q as i8) * d8;
            if x[i].abs() > amax {
                amax = x[i].abs();
                max = x[i];
            }
        }
        let d = max / -8.0;
        let id = if d != 0.0 { 1.0 / d } else { 0.0 };
        out.extend_from_slice(&f32_to_f16(d).to_le_bytes());
        for j in 0..16 {
            let lo = ((x[j] * id + 8.5) as i32).clamp(0, 15) as u8;
            let hi = ((x[j + 16] * id + 8.5) as i32).clamp(0, 15) as u8;
            out.push(lo | (hi << 4));
        }
    }
    Ok(out)
}

/// Per expert: decayed use count, full-precision bytes, and its three `(address, length)` ranges.
type Seen = (f64, u64, [(usize, usize); 3]);

/// The 4-bit copy of one expert.
pub struct ExpertCopy {
    /// Gate projection, `Q4_0`.
    pub gate: Vec<u8>,
    /// Up projection, `Q4_0`.
    pub up: Vec<u8>,
    /// Down projection, `Q4_0`.
    pub down: Vec<u8>,
}

impl ExpertCopy {
    fn bytes(&self) -> u64 {
        (self.gate.len() + self.up.len() + self.down.len()) as u64
    }
}

/// Counters, for the routes and the archived runs.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct ElasticStats {
    /// Total expert-memory budget, in bytes (half hot, half copies).
    pub budget_bytes: u64,
    /// Expert runs from the model file (hot).
    pub hot_runs: u64,
    /// Expert runs from a 4-bit copy (cold).
    pub cold_runs: u64,
    /// Copies built.
    pub copies_built: u64,
    /// Copies dropped by the LRU cap.
    pub copies_evicted: u64,
    /// Bytes held in copies now.
    pub copy_bytes: u64,
    /// Experts in the hot set now.
    pub hot_experts: usize,
    /// Full-precision bytes handed back to the OS after building copies.
    pub released_bytes: u64,
}

/// Which experts run at full precision, and the 4-bit copies of the others. One per engine, behind a mutex.
pub struct ElasticExperts {
    budget: u64,
    copy_cap: u64,
    /// Decayed use count, full-precision size and the address ranges of its three projections in the model
    /// mapping, per (layer, expert).
    seen: HashMap<(usize, usize), Seen>,
    /// Ranges of experts that left the hot set at the last rebalance, for the caller to release.
    demoted: Vec<(usize, usize)>,
    hot: std::collections::HashSet<(usize, usize)>,
    hot_bytes: u64,
    copies: HashMap<(usize, usize), (Arc<ExpertCopy>, u64)>,
    tick: u64,
    stats: ElasticStats,
    /// True once the caller released every routed expert's pages after turning elastic precision on.
    pub primed: bool,
}

impl ElasticExperts {
    /// A tracker for a total expert-memory budget of `budget` bytes: half for hot experts at full precision, half
    /// (at most [`MAX_COPY_BYTES`]) for the 4-bit copies of cold ones.
    pub fn new(budget: u64) -> Self {
        Self {
            budget: budget / 2,
            copy_cap: (budget / 2).min(MAX_COPY_BYTES),
            seen: HashMap::new(),
            demoted: Vec::new(),
            hot: std::collections::HashSet::new(),
            hot_bytes: 0,
            copies: HashMap::new(),
            tick: 0,
            stats: ElasticStats { budget_bytes: budget, ..ElasticStats::default() },
            primed: false,
        }
    }

    /// Records one use of `(layer, expert)` whose three projections take `bytes` at full precision (at the
    /// `ranges` of the model mapping), and says whether it runs hot. Until the budget is full, a newly seen expert
    /// joins the hot set; every [`REBALANCE_EVERY`] uses the hot set is rebuilt from the decayed counts (most used
    /// first, while they fit), and the ranges of experts that left it wait in [`Self::take_demoted`].
    pub fn note(&mut self, layer: usize, expert: usize, bytes: u64, ranges: [(usize, usize); 3]) -> bool {
        let key = (layer, expert);
        let e = self.seen.entry(key).or_insert((0.0, bytes, ranges));
        e.0 += 1.0;
        if !self.hot.contains(&key) && self.hot_bytes.saturating_add(bytes) <= self.budget {
            self.hot.insert(key);
            self.hot_bytes += bytes;
        }
        self.tick += 1;
        if self.tick.is_multiple_of(REBALANCE_EVERY) {
            self.rebalance();
        }
        let hot = self.hot.contains(&key);
        if hot {
            self.stats.hot_runs += 1;
        } else {
            self.stats.cold_runs += 1;
        }
        hot
    }

    fn rebalance(&mut self) {
        let old = std::mem::take(&mut self.hot);
        let mut all: Vec<((usize, usize), f64, u64)> = self.seen.iter().map(|(k, v)| (*k, v.0, v.1)).collect();
        // Most used first; ties by key so the set is deterministic.
        all.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal).then(a.0.cmp(&b.0)));
        self.hot.clear();
        self.hot_bytes = 0;
        for (k, _, b) in all {
            if self.hot_bytes.saturating_add(b) <= self.budget {
                self.hot.insert(k);
                self.hot_bytes += b;
            }
        }
        // Experts that left the hot set: their full-precision pages can go back to the OS.
        for k in old.difference(&self.hot) {
            if let Some(v) = self.seen.get(k) {
                self.demoted.extend(v.2.iter().copied());
            }
        }
        // Halve every count so the set follows the recent text, not the whole history.
        for v in self.seen.values_mut() {
            v.0 *= 0.5;
        }
    }

    /// Address ranges `(start, len)` of experts that left the hot set since the last call; the caller releases
    /// them with [`release_range`] while it still holds the model mapping.
    pub fn take_demoted(&mut self) -> Vec<(usize, usize)> {
        std::mem::take(&mut self.demoted)
    }

    /// Adds released bytes to the counters.
    pub fn count_released(&mut self, bytes: u64) {
        self.stats.released_bytes += bytes;
    }

    /// The copy of a cold expert, if built.
    pub fn copy(&mut self, layer: usize, expert: usize) -> Option<Arc<ExpertCopy>> {
        let tick = self.tick;
        self.copies.get_mut(&(layer, expert)).map(|c| {
            c.1 = tick;
            Arc::clone(&c.0)
        })
    }

    /// Stores a newly built copy, evicting the least recently used copies over the cap.
    pub fn insert(&mut self, layer: usize, expert: usize, copy: ExpertCopy, released: u64) -> Arc<ExpertCopy> {
        let c = Arc::new(copy);
        let bytes = c.bytes();
        self.stats.copies_built += 1;
        self.stats.released_bytes += released;
        // SECURITY: bounded copy memory with LRU eviction (CWE-400).
        while self.stats.copy_bytes.saturating_add(bytes) > self.copy_cap && !self.copies.is_empty() {
            let Some(oldest) = self.copies.iter().min_by_key(|(k, v)| (v.1, **k)).map(|(k, _)| *k) else { break };
            if let Some((old, _)) = self.copies.remove(&oldest) {
                self.stats.copy_bytes -= old.bytes();
                self.stats.copies_evicted += 1;
            }
        }
        self.stats.copy_bytes += bytes;
        self.copies.insert((layer, expert), (Arc::clone(&c), self.tick));
        c
    }

    /// A snapshot of the counters.
    pub fn stats(&self) -> ElasticStats {
        ElasticStats { hot_experts: self.hot.len(), ..self.stats.clone() }
    }
}

/// Hands the full-precision pages of `bytes` back to the OS (Unix `madvise(MADV_DONTNEED)` on the page-aligned part
/// strictly inside the slice); returns the bytes advised. A no-op elsewhere (the OS still evicts clean file pages
/// under pressure).
///
/// # Security
/// Only whole pages inside `bytes` are advised (`CWE-119`). The mapping is a read-only file mapping, so dropping
/// clean pages loses nothing: a later read faults them back from the file.
pub fn release_pages(bytes: &[u8]) -> u64 {
    release_range(bytes.as_ptr() as usize, bytes.len())
}

/// [`release_pages`] for a range recorded earlier as `(start address, length)`.
///
/// # Security
/// The caller must pass a range of a read-only file mapping that is still mapped (the engine passes ranges of its
/// own model mapping, which lives as long as the engine). Only whole pages inside the range are advised (`CWE-119`).
pub fn release_range(start: usize, len: usize) -> u64 {
    #[cfg(unix)]
    {
        // SAFETY of the call: page size from the OS; the range is rounded inward, so it lies inside the range.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let page = if page > 0 { page as usize } else { 4096 };
        let end = start.saturating_add(len);
        let a = start.div_ceil(page).saturating_mul(page);
        let b = end / page * page;
        if b > a {
            // SECURITY: advisory only on a file-backed read-only range inside the caller's slice (CWE-119).
            let r = unsafe { libc::madvise(a as *mut libc::c_void, b - a, libc::MADV_DONTNEED) };
            if r == 0 {
                return (b - a) as u64;
            }
        }
        0
    }
    #[cfg(not(unix))]
    {
        let _ = (start, len);
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q8_block(vals: &[i8; 32], d: f32) -> Vec<u8> {
        let mut b = f32_to_f16(d).to_le_bytes().to_vec();
        b.extend(vals.iter().map(|v| *v as u8));
        b
    }

    #[test]
    fn settings_parse_strictly() {
        assert_eq!(parse_elastic("off").unwrap(), None);
        assert_eq!(parse_elastic("").unwrap(), None);
        assert_eq!(parse_elastic("budget=1").unwrap(), Some(1 << 30));
        assert_eq!(parse_elastic(" Budget=0.5 ").unwrap(), Some(1 << 29));
        for bad in ["budget=0.0001", "budget=5000", "budget=nan", "budget=", "on", "budget=1gb", "budget=-1"] {
            assert!(parse_elastic(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn requant_matches_the_reference_rounding_and_stays_close() {
        let mut v = [0i8; 32];
        for (i, x) in v.iter_mut().enumerate() {
            *x = (i as i32 * 9 - 140).clamp(-127, 127) as i8;
        }
        let src = q8_block(&v, 0.01);
        let q4 = requant_q8_0_to_q4_0(&src).unwrap();
        assert_eq!(q4.len(), 18);
        let d4 = f16_to_f32(u16::from_le_bytes([q4[0], q4[1]]));
        let mut err = 0f32;
        let mut amax = 0f32;
        for j in 0..32 {
            let byte = q4[2 + (j % 16)];
            let code = if j < 16 { byte & 15 } else { byte >> 4 };
            let back = (f32::from(code) - 8.0) * d4;
            let orig = f32::from(v[j]) * f16_to_f32(f32_to_f16(0.01));
            err = err.max((back - orig).abs());
            amax = amax.max(orig.abs());
        }
        // Q4_0 codes span -8d..7d with |d| = amax / 8: values on the short side may clip by up to one step.
        assert!(err <= amax / 8.0 + 1e-3, "err {err} amax {amax}");
        // The copy runs through the engine's Q4_0 kernel and stays close to the Q8_0 product (layout check).
        let x: Vec<f32> = (0..32).map(|i| ((i * 7 % 11) as f32 - 5.0) / 5.0).collect();
        let (mut a, mut b) = ([0f32], [0f32]);
        nexus_ternary_kernels::matvec_q8_0(1, 32, &src, &x, &mut a).unwrap();
        nexus_ternary_kernels::matvec_q4_0(1, 32, &q4, &x, &mut b).unwrap();
        assert!((a[0] - b[0]).abs() <= 32.0 * amax / 8.0, "q8 {} q4 {}", a[0], b[0]);
        assert!((a[0] - b[0]).abs() < a[0].abs().max(1.0) * 0.5, "q8 {} q4 {}", a[0], b[0]);
        assert!(requant_q8_0_to_q4_0(&src[..33]).is_err());
        assert!(requant_q8_0_to_q4_0(&q8_block(&[0; 32], 0.0)).unwrap()[2..].iter().all(|&b| b == 0x88));
    }

    #[test]
    fn hot_set_follows_use_within_the_budget() {
        let mut el = ElasticExperts::new(600);
        // Each expert is 100 bytes: three fit. Expert 9 is used most.
        for i in 0..REBALANCE_EVERY {
            let e = if i % 2 == 0 { 9 } else { (i as usize / 2) % 6 };
            el.note(0, e, 100, [(0, 0); 3]);
        }
        let s = el.stats();
        assert!(s.hot_experts <= 3);
        assert!(el.note(0, 9, 100, [(0, 0); 3]), "the most used expert must be hot");
        assert!(s.cold_runs > 0 && s.hot_runs > 0);
    }

    #[test]
    fn copies_are_capped_with_lru_eviction() {
        let mut el = ElasticExperts::new(4 << 20); // copy cap 2 MiB
        let big = || ExpertCopy { gate: vec![0; 400 << 10], up: vec![0; 400 << 10], down: vec![0; 200 << 10] };
        el.insert(0, 1, big(), 0);
        el.insert(0, 2, big(), 0);
        el.note(0, 1, 1, [(0, 0); 3]); // advance the clock, then touch 1 so 2 is the oldest
        let _ = el.copy(0, 1);
        el.insert(0, 3, big(), 0);
        let s = el.stats();
        assert!(s.copy_bytes <= 2 << 20, "{s:?}");
        assert_eq!(s.copies_evicted, 1);
        assert!(el.copy(0, 2).is_none() && el.copy(0, 1).is_some() && el.copy(0, 3).is_some());
    }
}
