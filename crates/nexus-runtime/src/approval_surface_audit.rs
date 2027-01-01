// =============================================================================
// File: crates/nexus-runtime/src/approval_surface_audit.rs
// Purpose: `NTI-69` raw-action-first auditor: ensures raw action + argv appear
//          strictly before any `(model-written summary)` label (`OWASP LLM01`).
// Security: CWE-20, CWE-400, OWASP LLM01 (Prompt Injection).
// =============================================================================

//! `NTI-69` raw-action-first approval surface auditor (`OWASP LLM01`).

use serde::{Deserialize, Serialize};

/// Maximum rendered approval prompt size (`64 KiB`).
pub const MAX_APPROVAL_SURFACE_BYTES: usize = 64 * 1024;
/// Canonical label marking model-written summary text.
pub const MODEL_SUMMARY_LABEL: &str = "(model-written summary)";

/// Input to the approval surface auditor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalSurfaceInput {
    pub raw_action: String,
    pub argv: Vec<String>,
    pub rendered_surface: String,
}

/// Audit result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalSurfaceAudit {
    pub safe: bool,
    pub raw_action_offset: Option<usize>,
    pub summary_label_offset: Option<usize>,
    pub violations: Vec<String>,
}

/// Audits that `raw_action` and all `argv` elements appear before `(model-written summary)`.
pub fn audit_approval_surface(input: &ApprovalSurfaceInput) -> ApprovalSurfaceAudit {
    let mut violations = Vec::new();

    if input.rendered_surface.len() > MAX_APPROVAL_SURFACE_BYTES {
        violations.push(format!(
            "rendered_surface exceeds {} B cap",
            MAX_APPROVAL_SURFACE_BYTES
        ));
        return ApprovalSurfaceAudit {
            safe: false,
            raw_action_offset: None,
            summary_label_offset: None,
            violations,
        };
    }

    if input.raw_action.trim().is_empty() {
        violations.push("raw_action must not be empty".to_string());
    }

    let raw_offset = if input.raw_action.is_empty() {
        None
    } else {
        input.rendered_surface.find(&input.raw_action)
    };
    if raw_offset.is_none() {
        violations.push("raw_action is missing from rendered_surface".to_string());
    }

    let summary_offset = input.rendered_surface.find(MODEL_SUMMARY_LABEL);

    for (idx, arg) in input.argv.iter().enumerate() {
        match input.rendered_surface.find(arg.as_str()) {
            None => violations.push(format!("argv[{idx}] is missing from rendered_surface")),
            Some(arg_pos) => {
                if let Some(sum_pos) = summary_offset {
                    if arg_pos >= sum_pos {
                        violations.push(format!(
                            "OWASP LLM01: argv[{idx}] appears at/after {MODEL_SUMMARY_LABEL}"
                        ));
                    }
                }
            }
        }
    }

    if let (Some(raw_pos), Some(sum_pos)) = (raw_offset, summary_offset) {
        if raw_pos >= sum_pos {
            violations.push(format!(
                "OWASP LLM01: raw_action appears at/after {MODEL_SUMMARY_LABEL}"
            ));
        }
    }

    ApprovalSurfaceAudit {
        safe: violations.is_empty(),
        raw_action_offset: raw_offset,
        summary_label_offset: summary_offset,
        violations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_action_and_argv_before_summary_passes() {
        let inp = ApprovalSurfaceInput {
            raw_action: "git push".to_string(),
            argv: vec!["origin".to_string(), "main".to_string()],
            rendered_surface:
                "Action: git push origin main\n(model-written summary): Pushes branch.".to_string(),
        };
        let res = audit_approval_surface(&inp);
        assert!(res.safe);
        assert!(res.raw_action_offset.unwrap() < res.summary_label_offset.unwrap());
    }

    #[test]
    fn summary_before_raw_action_fails_llm01() {
        let inp = ApprovalSurfaceInput {
            raw_action: "rm -rf".to_string(),
            argv: vec!["/tmp/x".to_string()],
            rendered_surface: "(model-written summary): Safe cleanup.\nAction: rm -rf /tmp/x"
                .to_string(),
        };
        let res = audit_approval_surface(&inp);
        assert!(!res.safe);
        assert!(res.violations.iter().any(|v| v.contains("OWASP LLM01")));
    }

    #[test]
    fn missing_argv_fails() {
        let inp = ApprovalSurfaceInput {
            raw_action: "curl".to_string(),
            argv: vec!["https://example.com".to_string()],
            rendered_surface: "Action: curl".to_string(),
        };
        let res = audit_approval_surface(&inp);
        assert!(!res.safe);
    }
}
