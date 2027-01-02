// =============================================================================
// File: crates/nexus-runtime/src/prompt_framing.rs
// Purpose: NTI-111 (answer-only anti-placeholder-echo directive for NEXUS's own
//          small local coding-model prompts; leaves LCB harness verbatim) and
//          NTI-144 (resume framing after context compaction).
// Security: CWE-20 (bounded text framing, zero prompt-override privilege).
// Dependencies: serde.
// =============================================================================

use serde::{Deserialize, Serialize};

pub const ANTI_PLACEHOLDER_DIRECTIVE: &str =
    "Return the complete implementation directly; do not echo placeholder comments such as `# YOUR CODE HERE` or `TODO`.";

pub const RESUME_AFTER_COMPACT_DIRECTIVE: &str =
    "This session is resuming from compacted prior steps. Do not redo finished work; continue directly with the next unfinished item.";

pub const FRESH_START_DIRECTIVE: &str = "Give your first step.";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromptFrameRequest {
    pub task: String,
    #[serde(default)]
    pub nexus_internal_agent: bool,
    #[serde(default)]
    pub has_compacted_steps: bool,
    #[serde(default)]
    pub lcb_verbatim: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FramedPrompt {
    pub directive_prefix: String,
    pub combined_prompt: String,
    pub applied_nti_111: bool,
    pub applied_nti_144: bool,
}

/// Frames a task prompt cleanly for small local coding models (`NTI-111`) and
/// resumed compacted sessions (`NTI-144`), keeping LCB benchmarks verbatim.
pub fn frame_agent_prompt(req: &PromptFrameRequest) -> Result<FramedPrompt, &'static str> {
    let task = req.task.trim();
    if task.is_empty() || task.len() > 65_536 {
        return Err("task must be 1..=65536 bytes");
    }
    if req.lcb_verbatim {
        return Ok(FramedPrompt {
            directive_prefix: String::new(),
            combined_prompt: task.to_string(),
            applied_nti_111: false,
            applied_nti_144: false,
        });
    }
    let mut parts = Vec::new();
    let applied_nti_144 = req.has_compacted_steps;
    if applied_nti_144 {
        parts.push(RESUME_AFTER_COMPACT_DIRECTIVE);
    } else {
        parts.push(FRESH_START_DIRECTIVE);
    }
    let applied_nti_111 = req.nexus_internal_agent;
    if applied_nti_111 {
        parts.push(ANTI_PLACEHOLDER_DIRECTIVE);
    }
    let prefix = parts.join("\n");
    Ok(FramedPrompt {
        combined_prompt: format!("{prefix}\n\n{task}"),
        directive_prefix: prefix,
        applied_nti_111,
        applied_nti_144,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_internal_and_resumed_prompts_while_preserving_lcb() {
        let f = frame_agent_prompt(&PromptFrameRequest {
            task: "implement parser".into(),
            nexus_internal_agent: true,
            has_compacted_steps: true,
            lcb_verbatim: false,
        })
        .unwrap();
        assert!(f.applied_nti_111 && f.applied_nti_144);
        assert!(
            f.combined_prompt.contains("do not redo finished work")
                || f.combined_prompt.contains("Do not redo finished work")
        );
        assert!(f.combined_prompt.contains("YOUR CODE HERE"));

        let lcb = frame_agent_prompt(&PromptFrameRequest {
            task: "exact prompt".into(),
            nexus_internal_agent: true,
            has_compacted_steps: true,
            lcb_verbatim: true,
        })
        .unwrap();
        assert!(!lcb.applied_nti_111 && !lcb.applied_nti_144);
        assert_eq!(lcb.combined_prompt, "exact prompt");
    }
}
