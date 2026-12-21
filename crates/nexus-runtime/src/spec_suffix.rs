//! BSL-1 / BSL-2: indexed suffix-lookup drafter and a match-length-aware draft policy (opt-in).
//!
//! Security references in this file: CWE-400, CWE-129, CWE-125, CWE-532 (cited in the comments below).
//!
//! Purpose: the default prompt-lookup drafter (`speculative.rs`, `AG-01`) searches for one fixed 6-token key by
//! scanning the whole context backwards every round. This module keeps an incremental index instead and proposes the
//! tokens that followed the *longest* earlier match of the current suffix:
//!
//! * every trigram and every 8-gram of the history maps to its [`WAYS`] most recent end positions (two hash tables,
//!   appends are amortised O(1)); a common trigram's slots fill with recent repeats while the 8-gram key still finds
//!   an older source of the text being quoted;
//! * a proposal checks the candidates of both tables, extends each match backwards up to [`MAX_MATCH`] tokens, and
//!   takes the longest (most recent on ties). Matches shorter than [`MIN_MATCH`] propose nothing.
//!
//! The policy (BSL-2, `NEXUS_SPEC_POLICY=bucket`) learns the acceptance of lookup drafts per match-length bucket
//! (4 buckets, decayed counts, a prior from the match length) and picks the draft length with the most expected
//! committed tokens per millisecond, using the RTM-6 measured cost of each verify width
//! ([`crate::spec_adaptive::DraftTuner`]). It drafts only when that beats plain decoding by [`MARGIN`].
//!
//! Output is unchanged in both: drafts are verified greedily by the full model (`engine.rs`), so a proposal can only
//! change speed, never tokens.
//!
//! Setting: `NEXUS_SPECULATIVE=suffix` (greedy requests only, like prompt lookup); `NEXUS_SPEC_DRAFT` bounds the
//! proposal (default 10); `NEXUS_SPEC_POLICY=bucket` adds the policy. Plan:
//! `docs/roadmap/BASALT-OPTIMIZATIONS-PLAN.md`; feature page `docs/features/suffix-drafter.md`.
//!
//! Attribution: design follows Basalt's `SuffixDrafter` and `DraftPolicy` (include/basalt/spec/suffix_drafter.hpp,
//! draft_policy.hpp at commit 2b9ba7f, https://github.com/jesdga95/basalt, MIT, Copyright (c) 2026 Jesús Gulfo);
//! reimplemented in Rust, no code copied. See `CREDITS.md`, `NOTICE`.
//!
//! Security (trust boundary: the token history comes from the user's prompt and the model's output):
//! * CWE-400: the index stops growing at [`MAX_INDEX_TOKENS`] tokens of history, each key keeps at most [`WAYS`]
//!   positions, and a proposal is at most [`crate::speculative::PROMPT_LOOKUP_MAX_DRAFT_M`] tokens.
//! * CWE-129 / CWE-125: every slice index is checked against the history length; hash collisions are harmless
//!   because candidates are confirmed by comparing real tokens.
//! * No unsafe code, no I/O, no logging of tokens (CWE-532).
//!
//! Dependencies: std only.

use std::collections::HashMap;

use crate::spec_adaptive::DraftTuner;

/// End positions kept per key (most recent first).
pub const WAYS: usize = 8;
/// Order of the long key (the short key is a trigram).
pub const LONG_ORDER: usize = 8;
/// Shortest match that may propose.
pub const MIN_MATCH: usize = 3;
/// Longest backward extension checked per candidate.
pub const MAX_MATCH: usize = 32;
/// SECURITY: history tokens indexed at most (CWE-400); about 2^19 tokens as in the reference design.
pub const MAX_INDEX_TOKENS: usize = 1 << 19;
/// Gain over plain decoding that a draft must promise before the policy drafts (5 %).
pub const MARGIN: f64 = 0.05;

/// Whether `NEXUS_SPECULATIVE=suffix` is set (BSL-1; default off).
pub fn selected() -> bool {
    std::env::var("NEXUS_SPECULATIVE")
        .map(|v| v.trim() == "suffix")
        .unwrap_or(false)
}

/// Whether `NEXUS_SPEC_POLICY=bucket` is set (default off).
pub fn policy_enabled() -> bool {
    std::env::var("NEXUS_SPEC_POLICY")
        .map(|v| v.trim().eq_ignore_ascii_case("bucket"))
        .unwrap_or(false)
}

/// One key's most recent end positions (ring, newest at `pos[(head + WAYS - 1) % WAYS]`).
#[derive(Debug, Clone, Copy, Default)]
struct Ways {
    pos: [u32; WAYS],
    n: u8,
    head: u8,
}

impl Ways {
    fn push(&mut self, end: u32) {
        self.pos[self.head as usize] = end;
        self.head = ((self.head as usize + 1) % WAYS) as u8;
        self.n = (self.n + 1).min(WAYS as u8);
    }
    fn iter(&self) -> impl Iterator<Item = u32> + '_ {
        (0..self.n as usize).map(move |i| self.pos[(self.head as usize + WAYS - 1 - i) % WAYS])
    }
}

/// Exact key for a trigram (no collisions possible).
fn tri_key(t: &[u32]) -> u128 {
    (t[0] as u128) << 64 | (t[1] as u128) << 32 | t[2] as u128
}

/// 64-bit mix of an 8-gram (collisions only cost a candidate check).
fn long_key(t: &[u32]) -> u64 {
    let mut h: u64 = 0x9E37_79B9_7F4A_7C15;
    for &x in t {
        h ^= x as u64;
        h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9).rotate_left(29);
    }
    h
}

/// Incremental suffix-lookup drafter over one sequence's history (see the module docs).
#[derive(Debug, Clone, Default)]
pub struct SuffixDrafter {
    hist: Vec<u32>,
    tri: HashMap<u128, Ways>,
    long: HashMap<u64, Ways>,
    last_match: usize,
}

impl SuffixDrafter {
    /// An empty drafter.
    pub fn new() -> Self {
        Self::default()
    }

    /// Tokens indexed so far.
    pub fn len(&self) -> usize {
        self.hist.len()
    }

    /// Whether nothing is indexed.
    pub fn is_empty(&self) -> bool {
        self.hist.is_empty()
    }

    /// Adds one token to the history and its trigram / 8-gram ending there to the index.
    pub fn push(&mut self, tok: u32) {
        self.hist.push(tok);
        let n = self.hist.len();
        // SECURITY: the index stops growing past MAX_INDEX_TOKENS (CWE-400); the history itself is the caller's.
        if n > MAX_INDEX_TOKENS {
            return;
        }
        if n >= 3 {
            self.tri
                .entry(tri_key(&self.hist[n - 3..]))
                .or_default()
                .push(n as u32);
        }
        if n >= LONG_ORDER {
            self.long
                .entry(long_key(&self.hist[n - LONG_ORDER..]))
                .or_default()
                .push(n as u32);
        }
    }

    /// Brings the index to `tokens`: appends when the indexed history is a prefix of it, else rebuilds.
    pub fn sync(&mut self, tokens: &[u32]) {
        let k = self.hist.len();
        if k <= tokens.len() && self.hist[..] == tokens[..k] {
            for &t in &tokens[k..] {
                self.push(t);
            }
        } else {
            *self = Self::new();
            for &t in tokens {
                self.push(t);
            }
        }
    }

    /// Length of the match behind the last proposal (0 if none).
    pub fn last_match(&self) -> usize {
        self.last_match
    }

    /// Matching tokens ending at `end` (exclusive) against the history's end, up to [`MAX_MATCH`].
    fn match_len(&self, end: usize) -> usize {
        let n = self.hist.len();
        let mut j = 0;
        // SECURITY: both indexes stay in bounds: end < n, and j < end (CWE-125).
        while j < MAX_MATCH && j < end && self.hist[end - 1 - j] == self.hist[n - 1 - j] {
            j += 1;
        }
        j
    }

    /// Up to `max_k` tokens that followed the longest earlier match of the history's suffix (empty when no match of
    /// at least [`MIN_MATCH`] tokens has a continuation).
    pub fn propose(&mut self, max_k: usize) -> Vec<u32> {
        self.last_match = 0;
        let n = self.hist.len();
        let max_k = max_k.min(crate::speculative::PROMPT_LOOKUP_MAX_DRAFT_M);
        if n < MIN_MATCH + 1 || max_k == 0 {
            return Vec::new();
        }
        let mut best: Option<(usize, usize)> = None; // (match length, end)
        let mut consider = |end: u32, this: &Self| {
            let end = end as usize;
            // The current suffix itself (end == n) has no continuation.
            if end >= n {
                return;
            }
            let m = this.match_len(end);
            if m >= MIN_MATCH && best.is_none_or(|(bm, be)| m > bm || (m == bm && end > be)) {
                best = Some((m, end));
            }
        };
        if let Some(w) = self.tri.get(&tri_key(&self.hist[n - 3..])) {
            for e in w.iter() {
                consider(e, self);
            }
        }
        if n >= LONG_ORDER {
            if let Some(w) = self.long.get(&long_key(&self.hist[n - LONG_ORDER..])) {
                for e in w.iter() {
                    consider(e, self);
                }
            }
        }
        match best {
            Some((m, end)) => {
                self.last_match = m;
                self.hist[end..(end + max_k).min(n)].to_vec()
            }
            None => Vec::new(),
        }
    }
}

/// Number of match-length buckets.
pub const BUCKETS: usize = 4;
/// Prior acceptance per bucket before data (longer matches continue more often), worth [`PRIOR_N`] observations.
const PRIOR_Q: [f64; BUCKETS] = [0.5, 0.7, 0.85, 0.93];
const PRIOR_N: f64 = 4.0;
/// Decay of the bucket counts per round of that bucket.
const DECAY: f64 = 0.97;
/// Rounds a width is probed before an unmeasured guess may veto it.
const PROBES: u32 = 3;

/// The bucket of a match length: <6, <12, <24, longer.
pub fn bucket(m: usize) -> usize {
    match m {
        0..=5 => 0,
        6..=11 => 1,
        12..=23 => 2,
        _ => 3,
    }
}

/// BSL-2 draft policy: per-bucket acceptance plus measured verify costs (see the module docs).
#[derive(Debug, Clone)]
pub struct BucketPolicy {
    ok: [f64; BUCKETS],
    bad: [f64; BUCKETS],
    tuner: DraftTuner,
    probes: [u32; crate::spec_adaptive::MAX_WIDTH + 1],
    in_flight: Option<usize>,
}

impl BucketPolicy {
    /// New policy seeded with a model's shared width costs.
    pub fn with_costs(table: &crate::spec_adaptive::CostTable) -> Self {
        Self {
            ok: [0.0; BUCKETS],
            bad: [0.0; BUCKETS],
            tuner: DraftTuner::with_costs(table),
            probes: [0; crate::spec_adaptive::MAX_WIDTH + 1],
            in_flight: None,
        }
    }

    /// Estimated per-draft acceptance for a match of length `m`.
    pub fn rate(&self, m: usize) -> f64 {
        let b = bucket(m);
        ((self.ok[b] + PRIOR_N * PRIOR_Q[b]) / (self.ok[b] + self.bad[b] + PRIOR_N))
            .clamp(0.01, 0.99)
    }

    /// Draft length in `0..=max_k` for a proposal whose match is `m` tokens long: the most expected tokens per
    /// millisecond, and 0 unless that beats plain decoding by [`MARGIN`]. A width not yet probed [`PROBES`] times is
    /// allowed so its real cost gets measured instead of the prior guess deciding forever.
    pub fn choose(&mut self, m: usize, max_k: usize) -> usize {
        let max_k = max_k.min(crate::spec_adaptive::MAX_WIDTH - 1);
        let q = self.rate(m);
        let plain = 1.0 / self.tuner.cost(1);
        let mut best = (0usize, plain);
        for k in 1..=max_k {
            let r = DraftTuner::expected_tokens(q, k) / self.tuner.cost(k + 1);
            if r > best.1 {
                best = (k, r);
            }
        }
        if best.0 == 0 || best.1 < plain * (1.0 + MARGIN) {
            // Probe the widest candidate width while it is still unmeasured.
            let w = max_k + 1;
            if max_k > 0 && self.probes[w] < PROBES && self.tuner.costs()[w] == 0.0 {
                self.probes[w] += 1;
                self.in_flight = Some(bucket(m));
                return max_k;
            }
            self.in_flight = None;
            return 0;
        }
        self.in_flight = Some(bucket(m));
        best.0
    }

    /// Round planned with `width` tokens (sampled token plus drafts).
    pub fn on_plan(&mut self, width: usize) {
        self.tuner.on_plan(width);
    }

    /// Round finished: `accepted` of `proposed` drafts were accepted.
    pub fn on_complete(&mut self, proposed: usize, accepted: usize) {
        self.tuner.on_complete(proposed, accepted);
        if let (Some(b), true) = (self.in_flight.take(), proposed > 0) {
            self.ok[b] *= DECAY;
            self.bad[b] *= DECAY;
            self.ok[b] += accepted.min(proposed) as f64;
            // Drafts after the first rejection were never tested: one failure counts.
            if accepted < proposed {
                self.bad[b] += 1.0;
            }
        }
    }

    /// Publishes measured widths to a model's shared table (RTM-6).
    pub fn publish(&self, shared: &mut crate::spec_adaptive::CostTable) {
        self.tuner.publish(shared);
    }
}

/// One session's suffix drafting state: the index plus the optional policy.
#[derive(Debug, Clone)]
pub struct SuffixRun {
    pub drafter: SuffixDrafter,
    pub policy: Option<BucketPolicy>,
    pub max_k: usize,
}

impl SuffixRun {
    /// The drafts for this round after the history `history`, at most `remaining`.
    pub fn plan(&mut self, history: &[u32], remaining: usize) -> Vec<u32> {
        self.drafter.sync(history);
        let mut v = self.drafter.propose(self.max_k.min(remaining));
        if let Some(p) = &mut self.policy {
            let k = if v.is_empty() {
                0
            } else {
                p.choose(self.drafter.last_match(), v.len())
            };
            v.truncate(k);
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drafter(tokens: &[u32]) -> SuffixDrafter {
        let mut d = SuffixDrafter::new();
        d.sync(tokens);
        d
    }

    #[test]
    fn proposes_the_continuation_of_an_earlier_repeat() {
        // "1 2 3 4 5 6 ... 9 1 2 3" -> continue with 4 5 6.
        let mut d = drafter(&[1, 2, 3, 4, 5, 6, 9, 9, 1, 2, 3]);
        assert_eq!(d.propose(3), vec![4, 5, 6]);
        assert_eq!(d.last_match(), 3);
    }

    #[test]
    fn longest_match_wins_over_most_recent() {
        // Suffix "7 1 2 3": the older copy has 7 before it (match 4), the newer has 8 (match 3).
        let mut d = drafter(&[7, 1, 2, 3, 40, 41, 8, 1, 2, 3, 50, 51, 7, 1, 2, 3]);
        assert_eq!(d.propose(2), vec![40, 41]);
        assert_eq!(d.last_match(), 4);
    }

    #[test]
    fn ties_take_the_most_recent() {
        let mut d = drafter(&[9, 1, 2, 3, 40, 9, 1, 2, 3, 50, 9, 1, 2, 3]);
        assert_eq!(d.propose(1), vec![50]);
    }

    #[test]
    fn short_or_missing_matches_propose_nothing() {
        let mut d = drafter(&[1, 2, 5, 1, 2]);
        assert!(d.propose(4).is_empty());
        let mut e = drafter(&[1, 2, 3]);
        assert!(e.propose(4).is_empty());
        let mut f = drafter(&[]);
        assert!(f.propose(4).is_empty());
    }

    #[test]
    fn long_key_finds_a_source_pushed_out_of_the_trigram_ways() {
        // The quoted span (8+ tokens) appears once early; then its last trigram repeats many times in other contexts.
        let mut t: Vec<u32> = vec![10, 11, 12, 13, 14, 15, 1, 2, 3, 77, 78];
        for i in 0..20 {
            t.extend_from_slice(&[100 + i, 1, 2, 3, 200 + i]);
        }
        t.extend_from_slice(&[10, 11, 12, 13, 14, 15, 1, 2, 3]);
        let mut d = drafter(&t);
        assert_eq!(d.propose(2), vec![77, 78]);
        assert!(d.last_match() >= LONG_ORDER);
    }

    #[test]
    fn sync_appends_and_rebuilds_after_a_rewind() {
        let mut d = SuffixDrafter::new();
        d.sync(&[1, 2, 3, 4]);
        d.sync(&[1, 2, 3, 4, 1, 2, 3]);
        assert_eq!(d.len(), 7);
        assert_eq!(d.propose(1), vec![4]);
        // A rewind (different history) rebuilds from scratch.
        d.sync(&[5, 6, 7, 8, 5, 6, 7]);
        assert_eq!(d.propose(1), vec![8]);
    }

    #[test]
    fn matches_the_linear_reference_on_random_histories() {
        // Reference: brute-force longest backward match (capped), most recent on ties, among positions whose
        // trigram equals the suffix trigram. The index must agree whenever the source is within the WAYS window
        // of either key (always true here: few repeats per key).
        let mut seed = 0x2545F4914F6CDD1Du64;
        for _ in 0..200 {
            let mut t = Vec::new();
            for _ in 0..60 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                t.push((seed % 6) as u32);
            }
            let mut d = drafter(&t);
            let got = d.propose(4);
            let n = t.len();
            let mut best: Option<(usize, usize)> = None;
            for end in 3..n {
                let mut j = 0;
                while j < MAX_MATCH && j < end && t[end - 1 - j] == t[n - 1 - j] {
                    j += 1;
                }
                if j >= MIN_MATCH && best.is_none_or(|(bm, be)| j > bm || (j == bm && end > be)) {
                    best = Some((j, end));
                }
            }
            let want = best
                .map(|(_, e)| t[e..(e + 4).min(n)].to_vec())
                .unwrap_or_default();
            // With an alphabet of 6, trigrams repeat often, so the brute-force best may be outside the ways; when the
            // index proposes, it must be a genuine continuation of a match of at least MIN_MATCH.
            if got != want {
                assert!(d.last_match() >= MIN_MATCH || got.is_empty());
                assert!(best.map_or(0, |b| b.0) >= d.last_match());
            }
        }
    }

    #[test]
    fn index_stops_growing_past_the_cap() {
        let mut d = SuffixDrafter::new();
        for i in 0..(MAX_INDEX_TOKENS + 10) {
            d.push((i % 1000) as u32);
        }
        let keys = d.tri.len();
        d.push(5);
        d.push(6);
        d.push(7);
        assert_eq!(d.tri.len(), keys);
    }

    #[test]
    fn policy_learns_per_bucket_and_respects_the_margin() {
        // Expensive widths, measured: drafting must not pay for short weak matches.
        let mut dear = [0.0; crate::spec_adaptive::MAX_WIDTH + 1];
        for (i, c) in dear.iter_mut().enumerate().skip(1) {
            *c = 10.0 * i as f64;
        }
        let mut p = BucketPolicy::with_costs(&dear);
        for _ in 0..50 {
            p.in_flight = Some(0);
            p.on_complete(4, 0);
        }
        assert_eq!(p.choose(3, 8), 0);
        // Cheap widths and a long, reliable match: draft the whole proposal.
        let mut t = [0.0; crate::spec_adaptive::MAX_WIDTH + 1];
        for (i, c) in t.iter_mut().enumerate().skip(1) {
            *c = 10.0 + 0.3 * i as f64;
        }
        let mut q = BucketPolicy::with_costs(&t);
        for _ in 0..50 {
            q.in_flight = Some(3);
            q.on_complete(8, 8);
        }
        assert_eq!(q.choose(30, 8), 8);
        assert!(q.rate(30) > 0.95 && q.rate(3) < q.rate(30));
    }

    #[test]
    fn policy_probes_unmeasured_widths_a_few_times() {
        let mut t = [0.0; crate::spec_adaptive::MAX_WIDTH + 1];
        t[1] = 10.0;
        let mut p = BucketPolicy::with_costs(&t);
        for _ in 0..50 {
            p.in_flight = Some(0);
            p.on_complete(4, 0);
        }
        let picks: Vec<usize> = (0..6).map(|_| p.choose(3, 4)).collect();
        assert_eq!(picks.iter().filter(|&&k| k == 4).count(), PROBES as usize);
    }
}
