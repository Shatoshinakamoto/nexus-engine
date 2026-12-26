// =============================================================================
// File: crates/nexus-packer/src/budget.rs
// Purpose: Self-tuning context-packing budget (fourth mode CAP-425, Domain XI, 2026-12-08).
//          `task_complexity` scores the active query (and the working memory) in [0, 1] from
//          cheap, deterministic signals: distinct file paths mentioned, multi-file / synthesis
//          verbs, code fences, numbered asks and length. `budget_for` maps the score linearly to
//          a Working Memory budget between 250 words (fast Q&A) and 2,000 words (multi-file
//          synthesis); `ContextPacker::retune_budget` applies it before `pack_prompt`. Only the
//          Working Memory budget (Section 6) moves: Sections 1-4 (system, goal, task graph slice,
//          episodic concepts) do not depend on it, so the KV prefix and `prefix_hash` stay
//          identical across budgets (CAP-413 stays intact).
//
// Status: the proxy uses it when `NEXUS_PACK_AUTO_BUDGET=1` (off by default); otherwise it packs with the
//         fixed size of the setting `working_memory_max_words`.
//
// Inputs:  query and working-memory text (untrusted).
// Outputs: complexity score, budget (words, tokens), a retuned packer.
// Security controls:
//   - CWE-400: the budget is clamped to [250, 2000] words whatever the input; scoring reads at
//     most the first 64 KiB of text and counts at most 64 paths.
//   - Deterministic (no model call, no I/O): the same input always gives the same budget.
// Dependencies: none beyond the crate.
// =============================================================================

use std::collections::BTreeSet;

use crate::ContextPacker;

/// Smallest Working Memory budget (fast Q&A).
pub const MIN_WORDS: usize = 250;
/// Largest Working Memory budget (multi-file synthesis).
pub const MAX_WORDS: usize = 2000;
const SCAN_BYTES: usize = 64 * 1024;

fn head(s: &str) -> &str {
    if s.len() <= SCAN_BYTES {
        return s;
    }
    let mut end = SCAN_BYTES;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Distinct file-like paths (`a/b.rs`, `src/lib.rs:12`, `@crates/x`).
pub fn mentioned_paths(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for tok in head(text).split_whitespace() {
        let t = tok
            .trim_matches(|c: char| "`'\"(),;".contains(c))
            .trim_start_matches('@');
        let t = t.split(':').next().unwrap_or("");
        let has_ext = t.rsplit_once('.').is_some_and(|(a, e)| {
            !a.is_empty()
                && (1..=5).contains(&e.len())
                && e.bytes().all(|b| b.is_ascii_alphanumeric())
        });
        if t.len() >= 3
            && (t.contains('/') || has_ext)
            && !t.starts_with("http")
            && !t.ends_with('.')
        {
            out.insert(t.to_string());
            if out.len() >= 64 {
                break;
            }
        }
    }
    out
}

/// Complexity in [0, 1].
pub fn task_complexity(query: &str, working_memory: &str) -> f32 {
    let q = head(query);
    let lower = q.to_ascii_lowercase();
    let paths = mentioned_paths(q).len() + mentioned_paths(head(working_memory)).len() / 2;
    let synth = [
        "refactor",
        "across",
        "migrate",
        "every file",
        "all files",
        "rename",
        "multi-file",
        "codebase",
        "architecture",
        "end to end",
        "end-to-end",
    ]
    .iter()
    .filter(|k| lower.contains(*k))
    .count();
    let fences = q.matches("```").count() / 2;
    let asks = q
        .lines()
        .filter(|l| {
            let t = l.trim_start();
            t.starts_with("- ")
                || t.chars().next().is_some_and(|c| c.is_ascii_digit()) && t.contains(". ")
        })
        .count();
    let words = q.split_whitespace().count();
    let score = 0.12 * (paths.min(6) as f32)
        + 0.15 * (synth.min(3) as f32)
        + 0.08 * (fences.min(3) as f32)
        + 0.05 * (asks.min(6) as f32)
        + 0.10 * ((words as f32 / 200.0).min(1.0));
    score.clamp(0.0, 1.0)
}

/// Budget for a complexity score: (words, tokens). Tokens use the packer's 1.3 tokens/word ratio.
pub fn budget_for(complexity: f32) -> (usize, usize) {
    let c = if complexity.is_finite() {
        complexity.clamp(0.0, 1.0)
    } else {
        0.0
    };
    // Dead zone: anything scoring under 0.05 is a fast Q&A and gets exactly the minimum.
    let c = if c < 0.05 { 0.0 } else { c };
    // SECURITY: clamped range whatever the score (CWE-400).
    let words = (MIN_WORDS as f32 + c * (MAX_WORDS - MIN_WORDS) as f32).round() as usize;
    let words = words.clamp(MIN_WORDS, MAX_WORDS);
    (words, (words as f32 * 1.3).ceil() as usize)
}

impl ContextPacker {
    /// Sets the Working Memory budget from the query's complexity and returns (score, words).
    /// Sections 1-4 are untouched, so the KV prefix stays stable.
    pub fn retune_budget(&mut self, query: &str) -> (f32, usize) {
        let wm: String = self
            .working_memory()
            .iter()
            .map(|t| t.content.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let c = task_complexity(query, &wm);
        let (words, tokens) = budget_for(c);
        // Child module of the crate root: may set the packer's private config directly.
        self.config.working_memory_word_budget = words;
        self.config.working_memory_token_budget = tokens;
        (c, words)
    }
}
