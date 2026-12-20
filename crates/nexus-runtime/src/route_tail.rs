// =============================================================================
// Security references in this file: CWE-129, CWE-200, NIST CM-6, CWE-20, NIST SI-10, CWE-117, CWE-125, CWE-400 (cited in the comments below).
//
// route_tail.rs — BSL-13: lossy route tail skip for MoE models run from a memory map (opt-in, never default)
// =============================================================================
//
// Purpose
//   A routed MoE model larger than RAM reads every routed expert it does not have in memory from disk, and on a
//   600B-class model that read is most of the step time. Most tokens put most of their router weight on the first
//   few of their k experts. With `NEXUS_ROUTE_TAIL_SKIP` on, a single-token decode step leaves out an expert when
//     (a) it is NOT resident (reading it would touch the disk), and
//     (b) it ranks R or lower (0-based, of the token's k entries) by router weight.
//   The dropped entry's weight is simply not added; the other weights keep their values (no renormalisation), as in
//   Basalt. Rank 0 is never dropped, so every token keeps at least one expert. Prompt processing and the batched
//   path (which also runs speculative verification) are never changed. This CHANGES the output, so it is a switch
//   only, never on by default (owner rule: lossy items stay switchable; LCB + KL gate in the BSL-13 archive).
//
// Residency ("would this read touch the disk?")
//   - `os` (default on Unix): every page of the expert's gate/up/down tensors is in the OS page cache (`mincore`).
//     Tensors held in RAM buffers (not file-backed) always count as resident.
//   - `tier`: the expert is a member of the BSL-9 hot tier (`NEXUS_EXPERT_TIER=1`). Default on Windows, where page
//     cache residency of a mapped file cannot be read cheaply (the working set misses standby pages). If the tier is
//     off there, nothing is ever treated as missing (fail safe: no drops).
//   - `none`: treat every expert as missing. A worst-case study mode: it shows the most quality the rule can cost,
//     on any machine, without a memory limit.
//
// Design source and credit
//   Attribution: the rule (drop an entry only when its expert is not held and every entry naming that expert is in
//   its token's tail by weight rank; weights of the others kept) follows Basalt's `--route-tail-skip`
//   (`include/basalt/kernels/route_lossy.hpp`, `src/kernels/cuda/route_tail_skip.cu`, `src/model/route_flags.cpp`;
//   https://github.com/jesdga95/basalt, MIT, (c) 2026 Jesús Gulfo, commit 2b9ba7f). No code was copied: Basalt asks
//   "does a GPU hold it"; this asks "is it in RAM". Licence text: third_party/licenses/basalt-MIT.txt.
//
// Inputs / outputs / trust boundaries
//   - Environment (operator): NEXUS_ROUTE_TAIL_SKIP (`on` or an integer R in 1..=15), NEXUS_ROUTE_TAIL_RESIDENCY
//     (`os` | `tier` | `none`). Allow-list parsed; a bad value turns the feature off with one fixed log line.
//   - Router choices from the engine (expert ids already checked against the router's rows, CWE-129).
//   - Output: the kept entries; counters (numbers only, CWE-200).
//
// Security controls
//   - Secure default (NIST CM-6, CISA Secure by Design): off unless set; never applied to prompt or batched steps.
//   - CWE-20 / NIST SI-10: env values allow-listed and range-checked; unknown values refused (feature off).
//   - CWE-117: log lines are fixed text; env values are not echoed.
//   - CWE-125: `mincore` runs only over a live read-only file mapping the engine owns (`tensor_file_bytes` of a
//     file-backed tensor), aligned down to its page, with one result byte per page.
//   - CWE-400: residency is checked only for entries already in the tail (at most k - R per token).
//
// Dependencies: std, libc (Unix `mincore`, already a dependency). No new crates.
// =============================================================================

use std::sync::atomic::{AtomicU64, Ordering};

/// Largest R accepted (Basalt: the most routed experts per token of any model's router is 16).
pub const MAX_RANK: usize = 15;

/// Where "resident" comes from (see the module header).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Residency {
    /// OS page cache (`mincore`), Unix only.
    Os,
    /// BSL-9 hot-tier membership.
    Tier,
    /// Every expert counts as missing (worst-case study mode).
    None,
}

/// The skip's settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteTailConfig {
    /// Entries ranked `rank` or lower (0-based) may be dropped; `None` = the token's k - 1 (only the last one).
    pub rank: Option<usize>,
    /// Residency source.
    pub residency: Residency,
}

impl RouteTailConfig {
    /// Parses the two switches. `Ok(None)` = off; `Err` = a bad value (the caller turns the feature off).
    pub fn parse(
        skip: Option<&str>,
        residency: Option<&str>,
    ) -> Result<Option<Self>, &'static str> {
        let rank = match skip.map(|s| s.trim().to_ascii_lowercase()) {
            None => return Ok(None),
            Some(s) if s.is_empty() || s == "0" || s == "off" => return Ok(None),
            Some(s) if s == "on" => None,
            Some(s) => match s.parse::<usize>() {
                Ok(r) if (1..=MAX_RANK).contains(&r) => Some(r),
                _ => return Err("NEXUS_ROUTE_TAIL_SKIP must be off, on or an integer 1..15"),
            },
        };
        let residency = match residency.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            None | Some("") => {
                if cfg!(unix) {
                    Residency::Os
                } else {
                    Residency::Tier
                }
            }
            Some("os") if cfg!(unix) => Residency::Os,
            Some("os") => {
                return Err("NEXUS_ROUTE_TAIL_RESIDENCY=os needs a Unix system; use tier")
            }
            Some("tier") => Residency::Tier,
            Some("none") => Residency::None,
            Some(_) => return Err("NEXUS_ROUTE_TAIL_RESIDENCY must be os, tier or none"),
        };
        Ok(Some(Self { rank, residency }))
    }

    /// From `NEXUS_ROUTE_TAIL_SKIP` / `NEXUS_ROUTE_TAIL_RESIDENCY`; a bad value logs one fixed line and gives off.
    pub fn from_env() -> Option<Self> {
        let skip = std::env::var("NEXUS_ROUTE_TAIL_SKIP").ok();
        let res = std::env::var("NEXUS_ROUTE_TAIL_RESIDENCY").ok();
        match Self::parse(skip.as_deref(), res.as_deref()) {
            Ok(c) => {
                if c.is_some() {
                    eprintln!(
                        "nexus: BSL-13 route tail skip ON (lossy; output differs from the default)"
                    );
                }
                c
            }
            Err(msg) => {
                // SECURITY: fixed text only, the value is not echoed (CWE-117).
                eprintln!("nexus: {msg}; route tail skip stays off");
                None
            }
        }
    }

    /// The first droppable rank for a token routed to `k` entries, or `None` when nothing can be dropped.
    pub fn first_rank(&self, k: usize) -> Option<usize> {
        let r = self.rank.unwrap_or(k.saturating_sub(1));
        (r >= 1 && r < k).then_some(r)
    }
}

/// Basalt's weight rank of entry `i` among `entries` (0 = heaviest; ties go to the earlier entry).
pub fn weight_rank(entries: &[(usize, f32)], i: usize) -> usize {
    let wi = entries[i].1;
    entries
        .iter()
        .enumerate()
        .filter(|&(j, &(_, wj))| wj > wi || (wj == wi && j < i))
        .count()
}

/// Drops, in place, every entry ranked `first_rank` or lower whose expert `missing` reports as not resident.
/// Returns `(tail entries checked, missing, dropped)`. With one token per call every expert appears once, so
/// Basalt's "every entry naming the expert is in the tail" is the entry's own rank.
pub fn apply(
    entries: &mut Vec<(usize, f32)>,
    first_rank: usize,
    mut missing: impl FnMut(usize) -> bool,
) -> (u64, u64, u64) {
    let ranks: Vec<usize> = (0..entries.len())
        .map(|i| weight_rank(entries, i))
        .collect();
    let (mut checked, mut miss) = (0u64, 0u64);
    let mut keep = Vec::with_capacity(entries.len());
    for (i, &(e, w)) in entries.iter().enumerate() {
        let drop = ranks[i] >= first_rank && {
            checked += 1;
            let m = missing(e);
            miss += u64::from(m);
            m
        };
        if !drop {
            keep.push((e, w));
        }
    }
    let dropped = (entries.len() - keep.len()) as u64;
    *entries = keep;
    (checked, miss, dropped)
}

/// Process-wide counters (numbers only).
#[derive(Debug, Default)]
pub struct RouteTailCounters {
    /// Routed entries seen on single-token steps while the skip was on.
    pub entries: AtomicU64,
    /// Tail entries whose residency was checked.
    pub checked: AtomicU64,
    /// Tail entries found missing.
    pub missing: AtomicU64,
    /// Entries dropped.
    pub dropped: AtomicU64,
}

/// A snapshot of [`RouteTailCounters`] for reports.
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct RouteTailStats {
    pub entries: u64,
    pub checked: u64,
    pub missing: u64,
    pub dropped: u64,
}

impl RouteTailCounters {
    /// Adds one step's numbers.
    pub fn add(&self, entries: u64, (checked, missing, dropped): (u64, u64, u64)) {
        self.entries.fetch_add(entries, Ordering::Relaxed);
        self.checked.fetch_add(checked, Ordering::Relaxed);
        self.missing.fetch_add(missing, Ordering::Relaxed);
        self.dropped.fetch_add(dropped, Ordering::Relaxed);
    }

    /// Current values.
    pub fn snapshot(&self) -> RouteTailStats {
        RouteTailStats {
            entries: self.entries.load(Ordering::Relaxed),
            checked: self.checked.load(Ordering::Relaxed),
            missing: self.missing.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
        }
    }
}

/// True when every page of `bytes` is in the OS page cache (Unix `mincore`); `true` elsewhere or on error, so an
/// unknown answer never causes a drop (fail safe toward the exact result).
///
/// # Security
/// `bytes` must be part of a live mapping (any slice is); the queried range is that slice aligned down to its page,
/// which lies inside the same mapping, and the result vector has one byte per page (CWE-125).
pub fn pages_resident(bytes: &[u8]) -> bool {
    #[cfg(unix)]
    {
        if bytes.is_empty() {
            return true;
        }
        // SAFETY: sysconf has no preconditions.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let page = if page > 0 { page as usize } else { 4096 };
        let base = bytes.as_ptr() as usize;
        let start = base - base % page;
        let len = base + bytes.len() - start;
        let mut vec = vec![0u8; len.div_ceil(page)];
        // SAFETY: [start, start + len) covers `bytes` aligned down to its page, inside the caller's live mapping;
        // `vec` holds one byte per page of that range.
        let rc =
            unsafe { libc::mincore(start as *mut libc::c_void, len, vec.as_mut_ptr() as *mut _) };
        if rc != 0 {
            return true;
        }
        vec.iter().all(|b| b & 1 == 1)
    }
    #[cfg(not(unix))]
    {
        let _ = bytes;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_switches() {
        assert_eq!(RouteTailConfig::parse(None, None), Ok(None));
        assert_eq!(RouteTailConfig::parse(Some("0"), None), Ok(None));
        assert_eq!(RouteTailConfig::parse(Some("off"), Some("none")), Ok(None));
        let on = RouteTailConfig::parse(Some("on"), Some("none"))
            .unwrap()
            .unwrap();
        assert_eq!(
            on,
            RouteTailConfig {
                rank: None,
                residency: Residency::None
            }
        );
        let r = RouteTailConfig::parse(Some("4"), Some("tier"))
            .unwrap()
            .unwrap();
        assert_eq!(r.rank, Some(4));
        assert!(RouteTailConfig::parse(Some("16"), None).is_err());
        assert!(RouteTailConfig::parse(Some("-1"), None).is_err());
        assert!(RouteTailConfig::parse(Some("2"), Some("gpu")).is_err());
        // Bare `on` drops only the last of k; an explicit R at or past k drops nothing.
        assert_eq!(on.first_rank(8), Some(7));
        assert_eq!(on.first_rank(1), None);
        assert_eq!(r.first_rank(4), None);
        assert_eq!(r.first_rank(6), Some(4));
    }

    #[test]
    fn rank_and_drop_follow_the_rule() {
        let base = vec![(10, 0.1f32), (3, 0.4), (7, 0.2), (5, 0.2), (1, 0.1)];
        // Ranks: 3 -> 0, 7 -> 1, 5 -> 2 (tie, later), 10 -> 3, 1 -> 4 (tie, later).
        assert_eq!(
            (0..5).map(|i| weight_rank(&base, i)).collect::<Vec<_>>(),
            vec![3, 0, 1, 2, 4]
        );
        // Everything missing, R = 2: ranks 2.. dropped; others keep their weights (no renormalisation).
        let mut e = base.clone();
        let c = apply(&mut e, 2, |_| true);
        assert_eq!(e, vec![(3, 0.4), (7, 0.2)]);
        assert_eq!(c, (3, 3, 3));
        // Only expert 1 missing: only it goes.
        let mut e = base.clone();
        let c = apply(&mut e, 2, |x| x == 1);
        assert_eq!(e, vec![(10, 0.1), (3, 0.4), (7, 0.2), (5, 0.2)]);
        assert_eq!(c, (3, 1, 1));
        // A missing expert at the head is never dropped.
        let mut e = base;
        apply(&mut e, 1, |x| x == 3);
        assert!(e.iter().any(|&(x, _)| x == 3));
    }

    #[test]
    fn residency_of_heap_bytes_is_resident() {
        let v = vec![1u8; 3 * 4096 + 17];
        assert!(pages_resident(&v));
        assert!(pages_resident(&[]));
    }
}
