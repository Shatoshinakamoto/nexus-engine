// =============================================================================
// @security CWE-400, CWE-190, CWE-369.
// File: crates/nexus-runtime/src/prompt_blocks.rs
// Purpose: BML-13 (docs/research/tpu-big-model-lessons.md). How many tokens of one sequence go through a model in one
//          pass over its weights. While all weights are in memory this is about the caches of the processor. A model
//          that is larger than the memory gets its weights from the disk again for every pass, so there the number of
//          passes decides how long a prompt takes.
//
//          Until 2026-12-26 every model larger than half the memory read its prompts one token at a time. That came
//          from one measurement: DeepSeek 671B on the owner's PC (2026-12-01), a prompt of 18 tokens. 18 tokens of that
//          model choose 44 % of its experts, against 56 % when each token reads its own, so a block had little to win.
//          Longer prompts and other models have much more to win. Seconds to read a prompt, cloud machine, cold start:
//
//          | model and memory                              | tokens | one at a time | in blocks |
//          | dense, 0.64 GB file, 0.45 GB of memory        |     32 |          40.3 |       1.5 |
//          | 6 of 64 experts, 10.4 GB file, 6 GB of memory |     18 |          15.7 |      10.8 |
//          |                                               |     69 |          54.6 |      22.0 |
//
//          The rule here takes a block as soon as it reads at most half of the expert weights that the same tokens would
//          read one at a time. The prompt of 2026-12-01 stays below that and is still read one token at a time.
//
//          Models with experts also get longer passes when they fit in memory, because every expert then serves more
//          tokens at once: 454 tokens of DeepSeek-V2-Lite take 24 to 31 s in one pass and 37 to 42 s in passes of 64.
// Inputs:  the size of the weights and of the memory, the number of experts, and two switches (`NEXUS_BATCHED_FORWARD`,
//          `NEXUS_PREFILL_SUBCHUNK`) that `engine.rs` reads. Outputs: numbers of tokens. Results of the model never
//          depend on them, only the order of the work does.
// Trust boundaries: the sizes and expert counts come from the model file, so any value must be harmless.
// Security controls:
//   - CWE-400: a pass never has more than `MAX_PROMPT_BLOCK` tokens, whatever the switches or the file say.
//   - CWE-190 / CWE-369: no sum can overflow and nothing is divided by a number from the file before it is checked.
// Dependencies: std only.
// =============================================================================

use crate::{MAX_BATCH_ITEMS, MAX_PROMPT_BLOCK};

/// Prompt tokens per pass for a model without experts that fits in memory. LAT-A15 measured 128 against 64 on the owner's
/// PC (2026-12-06, SmolLM2 135M and Qwen2.5 0.5B, 1,536-token prompts): no gain (1.00x and 0.98x), so 64 stays.
pub(crate) const SHORT_PASS: usize = 64;

/// Fewest tokens per pass that `NEXUS_PREFILL_SUBCHUNK` can ask for.
const FEWEST: usize = 8;

/// How the tokens of one sequence go through a model, decided once per engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PassRule {
    /// The weights are larger than half the memory, so they may come from the disk again for every pass.
    pub from_disk: bool,
    /// Shortest chain that goes through the model as a block. Shorter ones go one token at a time.
    pub shortest: usize,
    /// Most tokens of a prompt in one pass.
    pub longest: usize,
}

impl PassRule {
    /// The rule for a model with `weights` bytes on a machine with `memory` bytes (0 = unknown, then the model counts
    /// as fitting). A token uses `per_token` of the `experts` experts of a layer (0 = a model without experts).
    /// `always` stands for `NEXUS_BATCHED_FORWARD=1` and makes every chain a block. `asked` is the number of tokens per
    /// pass from `NEXUS_PREFILL_SUBCHUNK`, if it is set.
    pub fn new(
        weights: u64,
        memory: u64,
        experts: usize,
        per_token: usize,
        always: bool,
        asked: Option<usize>,
    ) -> Self {
        let from_disk = memory != 0 && weights > memory / 2;
        let (usual, most) = if from_disk || experts > 0 {
            (MAX_PROMPT_BLOCK, MAX_PROMPT_BLOCK)
        } else {
            (SHORT_PASS, MAX_BATCH_ITEMS)
        };
        Self {
            from_disk,
            shortest: if always || !from_disk {
                1
            } else {
                shortest_block(experts, per_token)
            },
            // SECURITY: a bounded number of tokens per pass, whatever the switch says (CWE-400).
            longest: asked.map_or(usual, |n| n.clamp(FEWEST, most)),
        }
    }

    /// How many of the `rest` tokens that are still to be read go into the next pass. The tokens are spread evenly over
    /// as few passes as possible, so that no pass over the weights is spent on a handful of tokens.
    pub fn next_pass(&self, rest: usize) -> usize {
        rest.div_ceil(rest.div_ceil(self.longest).max(1))
    }
}

/// Share of the experts of a layer that a pass with `tokens` tokens needs, when each token uses `per_token` of
/// `experts`. 1 for a model without experts, or when a token uses all of them.
///
/// The estimate lets every token choose on its own. Tokens of one text choose alike, so a real pass needs less.
pub fn expert_share(tokens: usize, experts: usize, per_token: usize) -> f64 {
    if per_token == 0 || per_token >= experts {
        return 1.0;
    }
    let idle = 1.0 - per_token as f64 / experts as f64;
    1.0 - idle.powf(tokens as f64)
}

/// Shortest chain of tokens for which one pass reads at most half of the expert weights that the same tokens read one
/// at a time. `usize::MAX` when even the longest pass does not reach that.
///
/// A model without experts reads all its weights for every token, so two tokens in one pass already halve the reading.
pub fn shortest_block(experts: usize, per_token: usize) -> usize {
    let block = |tokens| expert_share(tokens, experts, per_token);
    (2..=MAX_PROMPT_BLOCK)
        .find(|&k| block(k) <= 0.5 * k as f64 * block(1))
        .unwrap_or(usize::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GB: u64 = 1 << 30;

    #[test]
    fn a_block_starts_where_it_halves_the_reading() {
        // Without experts (or with all of them used) every token reads everything.
        for (experts, per_token) in [(0, 0), (0, 6), (8, 0), (8, 8), (4, 9)] {
            assert_eq!(shortest_block(experts, per_token), 2);
        }
        // DeepSeek 671B, a model with 8 of 128 experts, DeepSeek-V2-Lite, Mixtral.
        assert_eq!(shortest_block(256, 8), 52);
        assert_eq!(shortest_block(128, 8), 27);
        assert_eq!(shortest_block(64, 6), 18);
        assert_eq!(shortest_block(8, 2), 7);
        // Any count a file may claim gives an answer, also one for which no block pays off.
        assert_eq!(shortest_block(100_000, 8), usize::MAX);
        assert!(shortest_block(usize::MAX, 1) >= 2);
    }

    #[test]
    fn models_in_memory_are_always_read_in_blocks() {
        let dense = PassRule::new(8 * GB, 16 * GB, 0, 0, false, None);
        let experts = PassRule::new(8 * GB, 16 * GB, 64, 6, false, None);
        let rule = |longest| PassRule {
            from_disk: false,
            shortest: 1,
            longest,
        };
        assert_eq!([dense, experts], [rule(64), rule(512)]);
        // Unknown memory counts as enough memory.
        assert!(!PassRule::new(u64::MAX, 0, 0, 0, false, None).from_disk);
        // The switch is bounded on both sides.
        let asked = |n| PassRule::new(1, 16 * GB, 0, 0, false, Some(n)).longest;
        assert_eq!([asked(0), asked(100), asked(usize::MAX)], [8, 100, 128]);
    }

    #[test]
    fn models_from_the_disk_get_few_and_even_passes() {
        let dense = PassRule::new(60 * GB, 96 * GB, 0, 0, false, None);
        assert_eq!(
            dense,
            PassRule {
                from_disk: true,
                shortest: 2,
                longest: 512
            }
        );
        // One token too many does not get a pass of its own.
        assert_eq!(
            [513, 512, 1, 0].map(|n| dense.next_pass(n)),
            [257, 512, 1, 0]
        );
        // The passes add up to the prompt, and only the first ones are longer, by one token.
        let (mut rest, mut passes) = (1_300usize, Vec::new());
        while rest > 0 {
            passes.push(dense.next_pass(rest));
            rest -= passes[passes.len() - 1];
        }
        assert_eq!(passes, [434, 433, 433]);
        // The prompt of 18 tokens that was measured on the owner's PC with DeepSeek 671B is still below the rule.
        let big = PassRule::new(378 * GB, 96 * GB, 256, 8, false, None);
        assert!(big.from_disk && big.shortest > 18);
        // `NEXUS_BATCHED_FORWARD=1` makes every chain a block, and the pass stays as long as the disk wants it.
        let always = PassRule::new(378 * GB, 96 * GB, 256, 8, true, None);
        assert_eq!([always.shortest, always.longest], [1, 512]);
        let asked = |n| PassRule::new(60 * GB, 96 * GB, 0, 0, false, Some(n)).longest;
        assert_eq!([asked(0), asked(64), asked(usize::MAX)], [8, 64, 512]);
    }
}
