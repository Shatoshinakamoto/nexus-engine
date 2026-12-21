//! BSL-3: chance-binned draft windows for self-drafters that state a confidence (opt-in, exact).
//!
//! Security references in this file: CWE-20, CWE-129, CWE-400, CWE-532 (cited in the comments below).
//!
//! Purpose: the MTP self-drafter (BSL-4, `NEXUS_SPECULATIVE=mtp`) used to draft a fixed `k` tokens every round. Each
//! MTP draft also has a *stated chance*: the softmax probability of its own greedy pick. This module turns those
//! chances into a draft window per round:
//!
//! * the stated chance falls into one of [`BINS`] bins (finest near 1, edges [`EDGES`]); each bin learns how often a
//!   draft with that chance was really accepted (decayed counts, [`DECAY`]), starting from the stated chance itself,
//!   worth [`PRIOR_N`] tested drafts;
//! * a window of `t` tokens (the sampled token plus `t - 1` drafts) is expected to commit
//!   `E(t) = 1 + q0 + q0 q1 + ...` tokens, where `qi` is bin rate of draft `i`; the window with the most `E(t)` per
//!   millisecond of verify time wins (the RTM-6 measured width costs, [`crate::spec_adaptive::DraftTuner`]);
//! * while drafting sequentially, [`ChancePolicy::may_continue`] stops as soon as no window that includes the next
//!   draft can win, even if every later draft had the best chance any bin gives ([`ChancePolicy::best_rate`]), so
//!   unpromising drafts are not computed at all;
//! * a width whose cost is still unmeasured is probed a few times ([`PROBES`]) when the joint chance of its drafts is
//!   at least [`PROBE_CHANCE`], so a guessed cost cannot keep the window from ever growing.
//! * NEXUS addition: a round's cost is the verify pass **plus the drafts' own time** (each MTP draft runs one block and
//!   the LM head, measured per session, [`ChancePolicy::note_draft`]). Before the first draft,
//!   [`ChancePolicy::should_draft`] asks whether any window could beat a plain step at the session's learned mean
//!   acceptance ([`ChancePolicy::mean_rate`]); if not, the round decodes one token without drafting at all (rechecked
//!   every [`RECHECK`] skipped rounds, so changed costs are seen again). Pricing this check at the best rate any bin
//!   gives (Basalt's `may_verify` bound) let almost every round pay for a first guess that was then dropped: on
//!   Qwen3.5-0.8B in the cloud that cost 0.8x of plain decoding, while MTP mode with drafting off ran at plain
//!   speed. Until a plain step has been timed, the session decodes plainly, so width 1 is measured before any window
//!   is priced against it.
//!
//! Output is unchanged: drafts are verified greedily by the full model (`engine.rs`), so the window only changes how
//! many forward passes a reply takes, never its tokens.
//!
//! Setting: `NEXUS_SPECULATIVE=mtp` plus `NEXUS_SPEC_POLICY=chance` (default off). `NEXUS_SPEC_DRAFT` stays the upper
//! bound of drafts per round. Plan: `docs/roadmap/BASALT-OPTIMIZATIONS-PLAN.md` (BSL-3); feature page
//! `docs/features/mtp-drafter.md`.
//!
//! Attribution: design follows Basalt's `DraftPolicy::window`, `may_verify` and `observe_chances` (src/spec/
//! draft_policy.cpp at commit 2b9ba7f, https://github.com/jesdga95/basalt, MIT, Copyright (c) 2026 Jesús Gulfo);
//! the bin edges, decay, prior weight and probe chance are Basalt's constants. Reimplemented in Rust, no code copied.
//! See `CREDITS.md`, `NOTICE`.
//!
//! Security (trust boundary: chances come from the model's own logits, which follow the user's prompt):
//! * CWE-20: a chance that is NaN or outside `[0, 1]` is clamped (NaN counts as 0) before it picks a bin or a rate.
//! * CWE-129 / CWE-400: windows are clamped to `1..=MAX_WIDTH` and every index is checked against the slice length.
//! * No unsafe code, no I/O, no logging of tokens or chances (CWE-532).
//!
//! Dependencies: std only.

use crate::spec_adaptive::{CostTable, DraftTuner, MAX_WIDTH};

/// Number of chance bins.
pub const BINS: usize = 9;
/// Upper edges of the first `BINS - 1` bins (Basalt `kChanceEdge`): finest near 1, where long windows are decided.
pub const EDGES: [f64; BINS - 1] = [0.3, 0.5, 0.7, 0.8, 0.9, 0.95, 0.98, 0.995];
/// Weight kept by old observations per new one (Basalt `kChanceDecay`).
pub const DECAY: f64 = 0.98;
/// The stated chance counts as this many tested drafts before real outcomes arrive (Basalt `kChancePriorN`).
pub const PRIOR_N: f64 = 10.0;
/// Joint chance at which a window one token past the best is probed while its width is unmeasured (Basalt
/// `kProbeChance`).
pub const PROBE_CHANCE: f64 = 0.85;
/// Times an unmeasured width may be probed.
pub const PROBES: u32 = 3;
/// Skipped rounds after which one round drafts anyway, so the costs and bins are measured again.
pub const RECHECK: u32 = 64;
/// Mean acceptance assumed before any guess was tested, worth [`PRIOR_N`] tested guesses.
pub const PRIOR_MEAN: f64 = 0.7;
/// Weight of a new draft-time sample in its moving average.
const DRAFT_ALPHA: f64 = 0.2;

/// Whether `NEXUS_SPEC_POLICY=chance` is set (default off).
pub fn enabled() -> bool {
    std::env::var("NEXUS_SPEC_POLICY")
        .map(|v| v.trim().eq_ignore_ascii_case("chance"))
        .unwrap_or(false)
}

/// SECURITY: a stated chance as a finite value in `[0, 1]` (NaN counts as 0; CWE-20).
fn clean(c: f32) -> f64 {
    if c.is_nan() {
        0.0
    } else {
        (c as f64).clamp(0.0, 1.0)
    }
}

/// The bin of a stated chance.
pub fn bin(chance: f32) -> usize {
    let c = clean(chance);
    EDGES.iter().take_while(|&&e| c >= e).count()
}

/// The stated chance of a greedy pick: softmax probability of the largest logit (`1 / sum(exp(x - max))`). Returns 0
/// for an empty or non-finite row (fail safe: a zero chance only shortens windows).
pub fn top_chance(logits: &[f32]) -> f32 {
    let max = logits.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    if !max.is_finite() {
        return 0.0;
    }
    let sum: f64 = logits.iter().map(|&x| ((x - max) as f64).exp()).sum();
    if sum.is_finite() && sum >= 1.0 {
        (1.0 / sum) as f32
    } else {
        0.0
    }
}

/// BSL-3 window policy: per-bin acceptance plus measured verify costs (see the module docs).
#[derive(Debug, Clone)]
pub struct ChancePolicy {
    ok: [f64; BINS],
    n: [f64; BINS],
    tuner: DraftTuner,
    probes: [u32; MAX_WIDTH + 1],
    /// Stated chances of the drafts of the round in flight (`None` = no drafts were proposed).
    in_flight: Option<Vec<f32>>,
    /// Windows by size, for the report: index = width (1 = no drafts).
    pub windows: [u64; MAX_WIDTH + 1],
    /// Moving average of one draft's time in ms (0 = not measured yet).
    draft_ms: f64,
    /// Rounds skipped in a row by [`Self::should_draft`].
    skipped: u32,
}

impl ChancePolicy {
    /// New policy seeded with a model's shared width costs (RTM-6 table).
    pub fn with_costs(table: &CostTable) -> Self {
        Self {
            ok: [0.0; BINS],
            n: [0.0; BINS],
            tuner: DraftTuner::with_costs(table),
            probes: [0; MAX_WIDTH + 1],
            in_flight: None,
            windows: [0; MAX_WIDTH + 1],
            draft_ms: 0.0,
            skipped: 0,
        }
    }

    /// Records the time of one draft in ms (ignored unless finite, positive and below 10 minutes; CWE-20).
    pub fn note_draft(&mut self, ms: f64) {
        if !(ms.is_finite() && ms > 0.0 && ms < 600_000.0) {
            return;
        }
        self.draft_ms = if self.draft_ms == 0.0 {
            ms
        } else {
            (1.0 - DRAFT_ALPHA) * self.draft_ms + DRAFT_ALPHA * ms
        };
    }

    /// Estimated time of a round of width `t`: the verify pass plus `t - 1` drafts. Draft time is added only once
    /// some width is measured, because the tuner's prior costs are relative units, not ms.
    pub fn round_cost(&self, t: usize) -> f64 {
        let measured = self.tuner.costs().iter().skip(1).any(|&c| c > 0.0);
        let draft = if measured { self.draft_ms } else { 0.0 };
        self.tuner.cost(t) + t.saturating_sub(1) as f64 * draft
    }

    /// Before drafting: whether any window of up to `max_k` drafts beats a plain step when every draft has the
    /// session's [`Self::mean_rate`] (or an unmeasured width 2 is still to be probed). `false` = decode one token,
    /// draft nothing.
    pub fn should_draft(&mut self, max_k: usize) -> bool {
        let most = (max_k + 1).clamp(1, MAX_WIDTH);
        if most < 2 {
            return false;
        }
        // Measure a plain step first: with width 1 unknown, its cost is extrapolated from the verify widths and every
        // window looks cheap (seen on Qwen3.5-0.8B: 70 dear rounds before a plain step happened by chance).
        if self.tuner.costs()[1] == 0.0 {
            return false;
        }
        let plain = 1.0 / self.round_cost(1);
        let hi = self.mean_rate();
        let (mut e, mut all) = (1.0f64, 1.0f64);
        let mut wins = self.unmeasured(2);
        for t in 2..=most {
            all *= hi;
            e += all;
            if e / self.round_cost(t) > plain {
                wins = true;
                break;
            }
        }
        if wins || self.skipped >= RECHECK {
            self.skipped = 0;
            return true;
        }
        self.skipped += 1;
        false
    }

    /// Learned acceptance of a draft whose stated chance is `chance`.
    pub fn rate(&self, chance: f32) -> f64 {
        let b = bin(chance);
        (self.ok[b] + PRIOR_N * clean(chance)) / (self.n[b] + PRIOR_N)
    }

    /// The highest rate any stated chance can get (each bin at its top edge, 1 for the last bin).
    pub fn best_rate(&self) -> f64 {
        (0..BINS)
            .map(|b| {
                let top = EDGES.get(b).copied().unwrap_or(1.0);
                (self.ok[b] + PRIOR_N * top) / (self.n[b] + PRIOR_N)
            })
            .fold(0.0, f64::max)
    }

    /// The session's learned acceptance over all bins (decayed counts, prior [`PRIOR_MEAN`]).
    pub fn mean_rate(&self) -> f64 {
        let ok: f64 = self.ok.iter().sum();
        let n: f64 = self.n.iter().sum();
        ((ok + PRIOR_N * PRIOR_MEAN) / (n + PRIOR_N)).clamp(0.0, 1.0)
    }

    /// Whether width `w` still needs probing (never measured by this session or the model's earlier ones).
    fn unmeasured(&self, w: usize) -> bool {
        w <= MAX_WIDTH && self.tuner.costs()[w] == 0.0 && self.probes[w] < PROBES
    }

    /// Best window (sampled token + drafts) for drafts whose stated chances are `chances`, at most `max_k` drafts.
    /// Returns a width in `1..=min(chances.len(), max_k) + 1`.
    pub fn window(&self, chances: &[f32], max_k: usize) -> usize {
        let most = (chances.len().min(max_k) + 1).clamp(1, MAX_WIDTH);
        let (mut e, mut all) = (1.0f64, 1.0f64);
        let (mut best_t, mut best) = (1usize, 1.0 / self.round_cost(1));
        for t in 2..=most {
            all *= self.rate(chances[t - 2]);
            e += all;
            let r = e / self.round_cost(t);
            if r > best {
                best = r;
                best_t = t;
            }
        }
        // Probe one width past the best while that width's cost is only guessed and its drafts look likely.
        if best_t < most && self.unmeasured(best_t + 1) {
            let joint: f64 = chances[..best_t].iter().map(|&c| self.rate(c)).product();
            if joint >= PROBE_CHANCE {
                best_t += 1;
            }
        }
        best_t
    }

    /// While drafting: whether draft `j` (its chance known, `chances.len() == j + 1`) may be part of the window that
    /// wins once the later drafts are known, pricing those later drafts at [`Self::best_rate`]. `false` = stop and
    /// drop draft `j` (no window that holds it can beat the best window without it).
    pub fn may_continue(&self, chances: &[f32], max_k: usize) -> bool {
        let j = match chances.len().checked_sub(1) {
            Some(j) => j,
            None => return false,
        };
        let most = (max_k + 1).clamp(1, MAX_WIDTH);
        if j + 2 > most {
            return false;
        }
        let (mut e, mut all) = (1.0f64, 1.0f64);
        let (mut best_t, mut best) = (1usize, 1.0 / self.round_cost(1));
        for t in 2..=j + 1 {
            all *= self.rate(chances[t - 2]);
            e += all;
            let r = e / self.round_cost(t);
            if r > best {
                best = r;
                best_t = t;
            }
        }
        let joint = all * self.rate(chances[j]);
        let hi = self.best_rate();
        let mut tail = all;
        for t in j + 2..=most {
            tail *= if t == j + 2 {
                self.rate(chances[j])
            } else {
                hi
            };
            e += tail;
            if e / self.round_cost(t) > best {
                return true;
            }
        }
        best_t == j + 1 && self.unmeasured(j + 2) && joint >= PROBE_CHANCE
    }

    /// Round planned: `chances` are the stated chances of the drafts kept (empty = plain step), `width` the tokens
    /// verified (sampled token plus drafts). A probe of an unmeasured width is counted here.
    pub fn on_plan(&mut self, chances: &[f32], width: usize) {
        let w = width.clamp(1, MAX_WIDTH);
        if w > 1 && self.tuner.costs()[w] == 0.0 {
            self.probes[w] = self.probes[w].saturating_add(1);
        }
        self.windows[w] = self.windows[w].saturating_add(1);
        self.in_flight = (!chances.is_empty()).then(|| chances.to_vec());
        self.tuner.on_plan(w);
    }

    /// Round finished: `accepted` of `proposed` drafts were accepted. Drafts `0..accepted` count as accepted for their
    /// bins, draft `accepted` (if proposed) as rejected; later drafts were never tested and are not counted.
    pub fn on_complete(&mut self, proposed: usize, accepted: usize) {
        self.tuner.on_complete(proposed, accepted);
        if let Some(chances) = self.in_flight.take() {
            let tested = proposed.min(accepted + 1).min(chances.len());
            for (i, &c) in chances.iter().take(tested).enumerate() {
                let b = bin(c);
                self.ok[b] = DECAY * self.ok[b] + if i < accepted { 1.0 } else { 0.0 };
                self.n[b] = DECAY * self.n[b] + 1.0;
            }
        }
    }

    /// Publishes measured widths to a model's shared table (RTM-6).
    pub fn publish(&self, shared: &mut CostTable) {
        self.tuner.publish(shared);
    }

    /// Chooses the drafts to keep from a finished sequential draft: returns how many of `chances` to keep.
    pub fn keep(&self, chances: &[f32], max_k: usize) -> usize {
        self.window(chances, max_k)
            .saturating_sub(1)
            .min(chances.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A cost table where a verify of width w costs 1 + 0.1 (w - 1) ms (the prior slope, measured).
    fn table(slope: f64) -> CostTable {
        let mut t = [0.0; MAX_WIDTH + 1];
        for (w, c) in t.iter_mut().enumerate().skip(1) {
            *c = 1.0 + slope * (w - 1) as f64;
        }
        t
    }

    #[test]
    fn bins_follow_basalt_edges_and_clean_bad_chances() {
        assert_eq!(bin(0.0), 0);
        assert_eq!(bin(0.29), 0);
        assert_eq!(bin(0.3), 1);
        assert_eq!(bin(0.97), 6);
        assert_eq!(bin(0.995), 8);
        assert_eq!(bin(1.0), 8);
        assert_eq!(bin(f32::NAN), 0);
        assert_eq!(bin(7.0), 8);
        assert_eq!(bin(-3.0), 0);
        let p = ChancePolicy::with_costs(&table(0.1));
        // With no observations the rate is the stated chance.
        assert!((p.rate(0.6) - 0.6).abs() < 1e-6);
        assert!((p.best_rate() - 1.0).abs() < 1e-9);
    }

    #[test]
    fn top_chance_is_softmax_of_max() {
        assert!((top_chance(&[0.0, 0.0]) - 0.5).abs() < 1e-6);
        assert!(top_chance(&[10.0, 0.0, 0.0]) > 0.99);
        assert_eq!(top_chance(&[]), 0.0);
        assert_eq!(top_chance(&[f32::NAN]), 0.0);
    }

    #[test]
    fn windows_grow_with_confidence_and_shrink_with_cost() {
        let cheap = ChancePolicy::with_costs(&table(0.1));
        assert_eq!(cheap.window(&[0.99; 6], 6), 7);
        assert_eq!(cheap.window(&[0.05; 6], 6), 1);
        // Confident first draft, unlikely second: one draft.
        assert_eq!(cheap.window(&[0.99, 0.05, 0.99], 3), 2);
        // A verify of two tokens that costs 2x one token never pays off (the 4-vCPU cloud box, BSL-4).
        let dear = ChancePolicy::with_costs(&table(1.0));
        assert_eq!(dear.window(&[0.99; 6], 6), 1);
        // The bound wins over the chances.
        assert_eq!(cheap.window(&[0.99; 6], 2), 3);
        assert_eq!(cheap.keep(&[0.99; 6], 2), 2);
    }

    #[test]
    fn may_continue_stops_hopeless_drafts() {
        let cheap = ChancePolicy::with_costs(&table(0.1));
        assert!(cheap.may_continue(&[0.99], 4));
        assert!(!cheap.may_continue(&[0.99], 0));
        assert!(!cheap.may_continue(&[], 4));
        let dear = ChancePolicy::with_costs(&table(1.0));
        assert!(!dear.may_continue(&[0.5], 4));
        // Whenever drafting continues past j the final window may still be shorter, never longer than drafted.
        for c in [0.1f32, 0.5, 0.8, 0.95, 0.999] {
            let chances = [c; 5];
            let mut n = 0;
            while n < chances.len() && cheap.may_continue(&chances[..=n], 5) {
                n += 1;
            }
            assert!(cheap.window(&chances[..n], 5) <= n + 1);
        }
    }

    #[test]
    fn outcomes_move_bins_and_untested_drafts_do_not_count() {
        let mut p = ChancePolicy::with_costs(&table(0.1));
        for _ in 0..200 {
            p.on_plan(&[0.92, 0.92, 0.92], 4);
            p.on_complete(3, 0);
        }
        // Stated 0.92 but always rejected: the bin learns a low rate.
        assert!(p.rate(0.92) < 0.2, "{}", p.rate(0.92));
        // Only the first draft was tested each round: one observation per round in bin 5.
        assert!(p.n[bin(0.92)] > 40.0);
        let other = bin(0.6);
        assert_eq!(p.n[other], 0.0);
        // A plain round (no drafts) leaves the bins alone.
        let before = p.n;
        p.on_plan(&[], 1);
        p.on_complete(0, 0);
        assert_eq!(before, p.n);
    }

    #[test]
    fn dear_drafts_skip_drafting_and_recheck() {
        // Verify widths are cheap, but each draft costs as much as a whole token: drafting can never pay.
        let mut p = ChancePolicy::with_costs(&table(0.1));
        p.note_draft(1.0);
        assert!(p.round_cost(2) > 2.0);
        let mut drafted = 0;
        for _ in 0..(2 * RECHECK + 2) {
            if p.should_draft(4) {
                drafted += 1;
            }
        }
        assert_eq!(drafted, 2, "only the periodic rechecks draft");
        // Mean acceptance decides: guesses that are mostly rejected stop drafting even when widths are cheap.
        let mut low = ChancePolicy::with_costs(&table(0.1));
        low.note_draft(0.2);
        for _ in 0..100 {
            // Outcomes only (no on_plan: the tuner would time this loop and make every width look free).
            low.in_flight = Some(vec![0.99, 0.99]);
            low.on_complete(2, 0);
        }
        assert!(low.mean_rate() < 0.2);
        assert!(!low.should_draft(4));
        // Cheap drafts: drafting may win.
        let mut q = ChancePolicy::with_costs(&table(0.1));
        q.note_draft(0.01);
        // Width 1 unmeasured: one plain step first.
        let mut cold = ChancePolicy::with_costs(&[0.0; MAX_WIDTH + 1]);
        assert!(!cold.should_draft(4));
        assert!(q.should_draft(4));
        assert!(!q.should_draft(0));
        // Bad samples are ignored.
        q.note_draft(f64::NAN);
        q.note_draft(-1.0);
        assert!((q.draft_ms - 0.01).abs() < 1e-12);
    }

    #[test]
    fn unmeasured_width_is_probed_at_most_probes_times() {
        // Width 1 and 2 measured; 3 not. Width 2 is the best by cost, so width 3 is probed while drafts look likely.
        let mut t = [0.0; MAX_WIDTH + 1];
        t[1] = 1.0;
        t[2] = 1.1;
        let mut p = ChancePolicy::with_costs(&t);
        let chances = [0.999f32, 0.999];
        let mut probes = 0;
        for _ in 0..10 {
            let w = p.window(&chances, 2);
            if w == 3 {
                probes += 1;
            }
            p.on_plan(&chances[..w - 1], w);
            p.on_complete(w - 1, w - 1);
        }
        // The tuner measures real time, so width 3 may become measured; either way it is probed at most PROBES times
        // before it has a cost of its own.
        assert!(probes >= 1);
        assert!(p.probes[3] <= PROBES);
    }
}
