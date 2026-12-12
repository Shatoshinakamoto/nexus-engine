// =============================================================================
// File: crates/nexus-airlock/src/fold.rs
// @security NIST SP 800-53 SI-10, CWE-20, CWE-400, CWE-1333
// Purpose: `NTI-8` study candidate (idea from Caveman's "read less"): query-aware
//          folding of a large tool output. Instead of replacing the whole
//          output with the ~30-token Concept Map (the Airlock default), keep
//          the lines that the agent's ask needs (lines sharing the ask's
//          terms, diagnostic lines, one line of context around each hit),
//          byte-exact, and say how many lines were folded and how to get them
//          (`artifact.query`). Not wired into the proxy: the `NTI-8` study
//          (crates/nexus-airlock/tests/nti8_fold_study.rs) decides whether it is.
// Inputs:  tool output text (untrusted), the ask (untrusted), a token budget.
// Outputs: the folded view (kept lines verbatim + fold markers).
// Security controls:
//   - Byte-exact kept lines: nothing is rewritten or summarised, so a
//     diagnostic line is never altered (Airlock rule; Adobe CAVEWOMAN result).
//   - Bounded work (CWE-400): at most `MAX_TERMS` terms of at most 64 bytes;
//     substring search only, no regex built from the ask (CWE-1333).
//   - Invisible/bidi controls are stripped from the output like the
//     pass-through path (`strip_invisible_controls`).
// Dependencies: none beyond this crate.
// =============================================================================

//! Query-aware folding of tool output (`NTI-8` study candidate).

/// Most terms taken from an ask.
pub const MAX_TERMS: usize = 16;

/// Words that carry no signal for picking lines.
const STOP: &[&str] = &[
    "the", "and", "for", "with", "what", "which", "where", "when", "why", "how", "does", "did",
    "was", "were", "is", "are", "this", "that", "from", "into", "get", "gets", "use", "uses",
    "there", "page", "value", "fail", "failed", "test", "run", "have", "has", "add", "added",
    "map", "maps", "default",
];

/// Lines that are worth keeping in any tool output whatever the ask (diagnostics).
const DIAGNOSTIC: &[&str] = &[
    "error",
    "panicked",
    "failed",
    "assertion",
    "left:",
    "right:",
    "warning:",
    "exception",
];

/// Terms of an ask: lowercase words of 3+ characters that are not stop words; identifiers keep `_`, `-`, `.`, `:`.
pub fn terms_of(ask: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for w in ask.split(|c: char| !(c.is_alphanumeric() || "_-.:/".contains(c))) {
        let w = w.trim_matches(|c: char| ".:-/".contains(c)).to_lowercase();
        if w.len() >= 3 && w.len() <= 64 && !STOP.contains(&w.as_str()) && !out.contains(&w) {
            out.push(w);
        }
        if out.len() >= MAX_TERMS {
            break;
        }
    }
    out
}

/// Folds `text` for `ask` into at most about `budget_tokens` tokens (estimate: bytes / 4).
///
/// Lines are scored: 3 per ask term found (longer, identifier-like terms first), 1 for a diagnostic word. The best
/// lines and one line of context on each side are kept in their original order; runs of left-out lines become one
/// `[... N lines folded ...]` marker. The header names the artifact so the agent can query the rest.
pub fn fold_for_query(text: &str, ask: &str, budget_tokens: usize, artifact_id: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let terms = terms_of(ask);
    let score = |l: &str| -> usize {
        let low = l.to_lowercase();
        let t: usize = terms
            .iter()
            .filter(|t| low.contains(t.as_str()))
            .map(|t| 3 + t.len() / 8)
            .sum();
        let d = DIAGNOSTIC.iter().any(|d| low.contains(d)) as usize;
        t + d
    };
    let mut ranked: Vec<(usize, usize)> = lines
        .iter()
        .enumerate()
        .map(|(i, l)| (score(l), i))
        .filter(|(s, _)| *s > 0)
        .collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let budget_bytes = budget_tokens.saturating_mul(4);
    let mut keep = vec![false; lines.len()];
    let mut used = 0usize;
    for (_, i) in ranked {
        let lo = i.saturating_sub(1);
        let hi = (i + 1).min(lines.len().saturating_sub(1));
        let add: usize = (lo..=hi)
            .filter(|j| !keep[*j])
            .map(|j| lines[j].len().min(400) + 1)
            .sum();
        if used + add > budget_bytes {
            continue;
        }
        for k in keep.iter_mut().take(hi + 1).skip(lo) {
            *k = true;
        }
        used += add;
    }
    let kept = keep.iter().filter(|k| **k).count();
    let mut out = format!(
        "[AIRLOCK fold artifact_id={artifact_id} lines={} kept={kept} for the ask; use artifact.query(artifact_id, query) for the rest]\n",
        lines.len()
    );
    let mut gap = 0usize;
    for (i, l) in lines.iter().enumerate() {
        if keep[i] {
            if gap > 0 {
                out.push_str(&format!("[... {gap} lines folded ...]\n"));
                gap = 0;
            }
            // Long lines are cut at 400 bytes (char boundary) so one minified line cannot eat the budget.
            let mut end = l.len().min(400);
            while !l.is_char_boundary(end) {
                end -= 1;
            }
            out.push_str(&l[..end]);
            out.push('\n');
        } else {
            gap += 1;
        }
    }
    if gap > 0 {
        out.push_str(&format!("[... {gap} lines folded ...]\n"));
    }
    crate::strip_invisible_controls(&out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terms_drop_stop_words_and_keep_identifiers() {
        assert_eq!(
            terms_of("why did checks_ports_and_versions fail?"),
            vec!["checks_ports_and_versions"]
        );
        assert_eq!(
            terms_of("what is the base_url of the groq provider?"),
            vec!["base_url", "groq", "provider"]
        );
    }

    #[test]
    fn keeps_hits_and_folds_the_rest() {
        let text = (0..100)
            .map(|i| {
                if i == 50 {
                    "thread 'x' panicked at a.rs:1".to_string()
                } else {
                    format!("ok line {i}")
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        let f = fold_for_query(&text, "why did x panic", 100, "abc");
        assert!(f.contains("panicked at a.rs:1"));
        assert!(
            f.contains("ok line 49") && f.contains("ok line 51"),
            "one line of context"
        );
        assert!(f.contains("[... 49 lines folded ...]"));
        assert!(f.len() < text.len() / 4);
    }

    #[test]
    fn budget_is_respected() {
        let text = (0..2000)
            .map(|i| format!("error number {i} in groq"))
            .collect::<Vec<_>>()
            .join("\n");
        let f = fold_for_query(&text, "groq errors", 200, "abc");
        assert!(
            crate::estimate_tokens(&f) < 400,
            "{}",
            crate::estimate_tokens(&f)
        );
    }
}
