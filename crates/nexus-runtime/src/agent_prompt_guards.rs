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
/// Maximum completed steps listed inside `build_resume_framing_with_steps` (`CWE-400`).
pub const MAX_COMPLETED_STEPS: usize = 64;
/// Maximum characters retained per completed step label (`CWE-400`).
pub const MAX_STEP_CHARS: usize = 256;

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

/// Formats a fresh or post-compaction resume prompt with a bounded, control-scrubbed
/// list of completed steps (`NTI-144`).
pub fn build_resume_framing_with_steps(
    has_compacted_steps: bool,
    task_summary: &str,
    completed_steps: &[&str],
) -> String {
    let clean_summary: String = task_summary
        .chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .take(MAX_SUMMARY_CHARS)
        .collect();
    let trimmed = clean_summary.trim();
    if !has_compacted_steps {
        return build_turn_framing(false, trimmed);
    }
    let mut out = String::from(
        "This task is being resumed; do not restart. Do not redo finished work; continue with the next unfinished part.",
    );
    if !trimmed.is_empty() {
        out.push_str("\nSummary: ");
        out.push_str(trimmed);
    }
    let mut steps_added = 0usize;
    for raw_step in completed_steps.iter().take(MAX_COMPLETED_STEPS) {
        let step: String = raw_step
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_STEP_CHARS)
            .collect();
        let step = step.trim();
        if step.is_empty() {
            continue;
        }
        if steps_added == 0 {
            out.push_str("\nCompleted steps:");
        }
        out.push_str("\n- ");
        out.push_str(step);
        steps_added += 1;
    }
    out
}

/// Detects common placeholder-echo markers emitted by small local coding models (`NTI-111`).
///
/// Matches explicit placeholder phrases anywhere (case-insensitive) plus standalone bare
/// comment lines (`// TODO`, `# TODO`, `/* TODO */`, `// FIXME`, `# FIXME`) without
/// flagging ordinary prose comments such as `// TODO: follow-up ticket`.
pub fn detect_placeholder_echo(output: &str) -> bool {
    let lower = output.to_ascii_lowercase();
    const MARKERS: [&str; 5] = [
        "your code here",
        "todo: implement",
        "todo: replace",
        "fixme: implement",
        "pass  # replace",
    ];
    if MARKERS.iter().any(|m| lower.contains(m)) {
        return true;
    }
    lower.lines().any(|line| {
        matches!(
            line.trim(),
            "// todo"
                | "// todo:"
                | "# todo"
                | "# todo:"
                | "/* todo */"
                | "// fixme"
                | "// fixme:"
                | "# fixme"
                | "# fixme:"
        )
    })
}

/// Rejects completion output that echoes a coding placeholder (`NTI-111`).
pub fn guard_placeholder_echo(output: &str) -> Result<(), &'static str> {
    if detect_placeholder_echo(output) {
        Err("placeholder_echo_detected")
    } else {
        Ok(())
    }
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
        assert!(detect_placeholder_echo("fn run() {\n    // TODO\n}"));
        assert!(detect_placeholder_echo("def g():\n    # TODO\n    pass"));
        assert_eq!(
            guard_placeholder_echo("# YOUR CODE HERE"),
            Err("placeholder_echo_detected")
        );
        assert!(guard_placeholder_echo("fn add(a: i32, b: i32) -> i32 { a + b }").is_ok());
        assert!(!detect_placeholder_echo(
            "// TODO: follow-up perf tuning after v2 release"
        ));
        assert!(!detect_placeholder_echo(
            "fn add(a: i32, b: i32) -> i32 { a + b }"
        ));
        assert!(ANSWER_ONLY_NO_PLACEHOLDER_LINE.contains("YOUR CODE HERE"));
    }

    #[test]
    fn resume_framing_with_steps_scrubs_and_caps_list() {
        let fresh = build_resume_framing_with_steps(false, "Init repo", &["step 1"]);
        assert!(fresh.starts_with("Give your first step."));
        assert!(!fresh.contains("Completed steps:"));

        let resumed = build_resume_framing_with_steps(
            true,
            "Migrating auth\u{0007}",
            &["  parse config\u{001b}  ", "", "add tests"],
        );
        assert!(resumed.contains("task is being resumed; do not restart"));
        assert!(resumed.contains("Completed steps:\n- parse config\n- add tests"));
        assert!(!resumed.contains('\u{0007}') && !resumed.contains('\u{001b}'));

        let many: Vec<String> = (0..100).map(|i| format!("s{i}")).collect();
        let refs: Vec<&str> = many.iter().map(String::as_str).collect();
        let capped = build_resume_framing_with_steps(true, "big", &refs);
        assert_eq!(capped.matches("\n- ").count(), MAX_COMPLETED_STEPS);
    }
}
