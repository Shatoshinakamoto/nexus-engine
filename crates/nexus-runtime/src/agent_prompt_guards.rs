//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/agent_prompt_guards.rs
// Status: library with unit tests. No NEXUS program uses it yet; there is no flag, setting or route for it.
// Purpose: NTI-111 & NTI-144 — small-model agent prompt guards:
//          1. `ANSWER_ONLY_NO_PLACEHOLDER_LINE` + `detect_placeholder_echo` to
//             catch `"# YOUR CODE HERE"` / `"TODO: implement"` echoes on small
//             local coding models (NTI-111; the LCB harness does not use it).
//          2. `build_turn_framing` emitting resume-aware framing after Compact
//             instead of `"Give your first step."` (NTI-144). The agent the desktop runs has its own
//             code for this: `turns` in claude-rust/core/src/agent_cli.rs.
// Security Controls (CWE-117, CWE-400):
//   - Strips ASCII control characters from caller summaries and bounds length.
// Dependencies: Rust standard library only.
// =============================================================================

//! Prompt-framing and placeholder-echo guards for NEXUS agent loops (`NTI-111`, `NTI-144`).

/// Maximum summary characters accepted inside `build_turn_framing` (`CWE-400`).
pub const MAX_SUMMARY_CHARS: usize = 4_096;

/// Directive appended to NEXUS's own coding-agent prompts (never the verbatim LCB harness)
/// to suppress placeholder echoes on small local models (`NTI-111`).
pub const ANSWER_ONLY_NO_PLACEHOLDER_LINE: &str =
    "Answer only with the complete working implementation; do not echo placeholders such as '# YOUR CODE HERE' or 'TODO: implement'.";

/// Returns the first-turn prompt for a fresh session or a resumed post-compaction session (`NTI-144`).
pub fn build_turn_framing(has_compacted_steps: bool, task_summary: &str) -> String {
    let clean: String = task_summary
        .chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .take(MAX_SUMMARY_CHARS)
        .collect();
    let trimmed = clean.trim();
    if has_compacted_steps {
        if trimmed.is_empty() {
            "Resuming an in-progress task after compaction: do not redo finished work, continue with the next unfinished part.".into()
        } else {
            format!(
                "Resuming an in-progress task after compaction: do not redo finished work, continue with the next unfinished part.\nSummary: {trimmed}"
            )
        }
    } else if trimmed.is_empty() {
        "Give your first step.".into()
    } else {
        format!("Give your first step.\nTask: {trimmed}")
    }
}

/// Detects common placeholder-echo markers emitted by small local coding models (`NTI-111`).
pub fn detect_placeholder_echo(output: &str) -> bool {
    let lower = output.to_ascii_lowercase();
    const MARKERS: [&str; 5] = [
        "your code here",
        "todo: implement",
        "todo: replace",
        "fixme: implement",
        "pass  # replace",
    ];
    MARKERS.iter().any(|m| lower.contains(m))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn turn_framing_switches_on_compaction_and_scrubs_controls() {
        let fresh = build_turn_framing(false, "Build parser\u{0007}");
        assert!(fresh.starts_with("Give your first step."));
        assert!(!fresh.contains('\u{0007}'));

        let resumed = build_turn_framing(true, "Steps 1-2 finished");
        assert!(resumed.contains("do not redo finished work"));
        assert!(!resumed.contains("Give your first step."));
        assert!(resumed.contains("Steps 1-2 finished"));

        let long = "a".repeat(MAX_SUMMARY_CHARS + 500);
        let framed = build_turn_framing(true, &long);
        assert!(framed.len() < MAX_SUMMARY_CHARS + 200);
    }

    #[test]
    fn detects_placeholder_echoes_case_insensitively() {
        assert!(detect_placeholder_echo("def f(x):\n    # YOUR CODE HERE\n"));
        assert!(detect_placeholder_echo("// TODO: implement handler"));
        assert!(!detect_placeholder_echo(
            "fn add(a: i32, b: i32) -> i32 { a + b }"
        ));
        assert!(ANSWER_ONLY_NO_PLACEHOLDER_LINE.contains("YOUR CODE HERE"));
    }
}
