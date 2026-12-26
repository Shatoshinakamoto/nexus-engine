// =============================================================================
// File: crates/nexus-packer/src/rtk.rs
// Security: NIST SP 800-53 SC-5 / SI-10, OWASP ASVS L2 V5.1, CWE-20, CWE-150, CWE-400.
// Purpose: `Request Token Knife` (`RTK`) pre-inference compaction middleware
//          and `.umf` architectural `SlicingPolicy` guard (`docs/architecture/
//          universal-model-format-and-orchestration.md` §4 & §5.2):
//          1. Strips ANSI CSI/OSC escape codes, carriage-return spinner/progress
//             overwrites, and unsafe ASCII control bytes (`CWE-150`).
//          2. Collapses consecutive duplicate log lines (`[... repeated N times]`).
//          3. Deduplicates repeated large skill/system blocks within a session
//             via SHA-256 (`RtkSessionSkillDeduplicator`).
//          4. Enforces `.umf` §5.2 `UmfSlicingPolicy` so iterative Diffusion
//             UNet/DiT and Video 3D-DiT components use sequential full-component
//             VRAM offloading rather than prompt-time P2P/PCIe layer slicing.
// Status: called by tests only. `ContextPacker`, the proxy and the desktop do not shorten tool output with it; long
//         tool output goes to the Airlock instead (`nexus-airlock`), and `nexus pack` has its own rules. No savings
//         on real transcripts were measured.
// Inputs/Outputs:
//   - Inputs: Raw tool/CLI/system strings, session IDs, and model modality roles.
//   - Outputs: Deterministically compacted UTF-8 strings + `RtkCompactionReport`
//     and `UmfSlicingDecision`.
// Trust Boundaries:
//   - Untrusted terminal output, MCP tool stdout/stderr, and multi-turn IDE
//     system/skill blocks entering the context packer.
// Dependencies: `nexus_airlock::estimate_tokens`, `serde`, `sha2`, `hex`.
// =============================================================================

use std::collections::{BTreeMap, BTreeSet};

use nexus_airlock::estimate_tokens;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Minimum character length before a repeated skill/system block is eligible for
/// SHA-256 session deduplication.
pub const RTK_MIN_DEDUP_CHARS: usize = 240;

/// Telemetry report emitted by [`apply_request_token_knife`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RtkCompactionReport {
    pub compacted_text: String,
    pub original_tokens: usize,
    pub compacted_tokens: usize,
    pub tokens_saved: usize,
    pub ansi_sequences_stripped: usize,
    pub repeated_lines_collapsed: usize,
    pub deduplicated_skill_blocks: usize,
}

/// Strips ANSI CSI (`ESC [ ... final`), OSC (`ESC ] ... BEL/ST`), carriage-return
/// progress overwrites, and non-whitespace ASCII control bytes (`CWE-150`).
pub fn strip_ansi_and_terminal_noise(input: &str) -> (String, usize) {
    let bytes = input.as_bytes();
    let mut cleaned = Vec::with_capacity(bytes.len());
    let mut stripped = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == 0x1b {
            stripped += 1;
            i += 1;
            if i < bytes.len() && bytes[i] == b'[' {
                // CSI sequence: ESC [ parameter/intermediate bytes, ending at 0x40..=0x7e
                i += 1;
                while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
                continue;
            } else if i < bytes.len() && bytes[i] == b']' {
                // OSC sequence: ESC ] ... terminated by BEL (0x07) or ESC \
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == 0x07 {
                        i += 1;
                        break;
                    }
                    if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            continue;
        }
        let b = bytes[i];
        if b < 0x20 && b != b'\n' && b != b'\r' && b != b'\t' {
            stripped += 1;
            i += 1;
            continue;
        }
        if b == 0x7f {
            stripped += 1;
            i += 1;
            continue;
        }
        cleaned.push(b);
        i += 1;
    }

    let intermediate = String::from_utf8_lossy(&cleaned);
    // Normalize `\r\n` -> `\n` and collapse spinner/progress `\r` overwrites to the final frame on each line.
    let mut lines_out = Vec::new();
    for raw_line in intermediate.split('\n') {
        let trimmed_crlf = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if trimmed_crlf.contains('\r') {
            stripped += trimmed_crlf.matches('\r').count();
            let final_segment = trimmed_crlf.rsplit('\r').next().unwrap_or("");
            lines_out.push(final_segment);
        } else {
            lines_out.push(trimmed_crlf);
        }
    }
    (lines_out.join("\n"), stripped)
}

/// Collapses runs of identical consecutive non-empty lines exceeding `max_keep` (`CWE-400`).
pub fn compact_boilerplate_logs(input: &str, max_keep: usize) -> (String, usize) {
    let keep = max_keep.max(1);
    let mut out_lines: Vec<String> = Vec::new();
    let mut collapsed = 0usize;
    let mut prev: Option<&str> = None;
    let mut run_count = 0usize;

    let flush_excess = |out: &mut Vec<String>, run: usize, keep_n: usize, col: &mut usize| {
        if run > keep_n {
            let hidden = run - keep_n;
            *col += hidden;
            out.push(format!(
                "[... RTK collapsed {hidden} identical line(s) ...]"
            ));
        }
    };

    for line in input.split('\n') {
        if !line.trim().is_empty() && prev == Some(line) {
            run_count += 1;
            if run_count <= keep {
                out_lines.push(line.to_string());
            }
        } else {
            flush_excess(&mut out_lines, run_count, keep, &mut collapsed);
            prev = Some(line);
            run_count = 1;
            out_lines.push(line.to_string());
        }
    }
    flush_excess(&mut out_lines, run_count, keep, &mut collapsed);
    (out_lines.join("\n"), collapsed)
}

/// Per-session SHA-256 skill/instruction block deduplicator (`9router` `RTK` pattern).
#[derive(Clone, Debug, Default)]
pub struct RtkSessionSkillDeduplicator {
    seen_by_session: BTreeMap<String, BTreeSet<[u8; 32]>>,
}

impl RtkSessionSkillDeduplicator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Deduplicates double-newline-separated blocks (`>= RTK_MIN_DEDUP_CHARS`) already
    /// transmitted earlier in `session_id`.
    pub fn deduplicate_session_blocks(&mut self, session_id: &str, text: &str) -> (String, usize) {
        if session_id.trim().is_empty() || text.len() < RTK_MIN_DEDUP_CHARS {
            return (text.to_string(), 0);
        }
        let seen = self
            .seen_by_session
            .entry(session_id.to_string())
            .or_default();
        let mut out_blocks = Vec::new();
        let mut deduped = 0usize;

        for block in text.split("\n\n") {
            let trimmed = block.trim();
            if trimmed.len() >= RTK_MIN_DEDUP_CHARS {
                let digest: [u8; 32] = Sha256::digest(trimmed.as_bytes()).into();
                if !seen.insert(digest) {
                    let saved_est = estimate_tokens(trimmed);
                    let short_hex = hex::encode(&digest[..8]);
                    out_blocks.push(format!(
                        "[RTK-DEDUP sha256={short_hex} tokens_saved={saved_est}]"
                    ));
                    deduped += 1;
                    continue;
                }
            }
            out_blocks.push(block.to_string());
        }
        (out_blocks.join("\n\n"), deduped)
    }
}

/// Applies the full `Request Token Knife` (`RTK`) compaction pipeline to `raw_text`.
pub fn apply_request_token_knife(
    raw_text: &str,
    session_id: Option<&str>,
    mut deduper: Option<&mut RtkSessionSkillDeduplicator>,
    max_identical_lines: usize,
) -> RtkCompactionReport {
    let original_tokens = estimate_tokens(raw_text);
    let (no_ansi, ansi_sequences_stripped) = strip_ansi_and_terminal_noise(raw_text);
    let (log_compacted, repeated_lines_collapsed) =
        compact_boilerplate_logs(&no_ansi, max_identical_lines);
    let (compacted_text, deduplicated_skill_blocks) = match (session_id, deduper.as_mut()) {
        (Some(sid), Some(d)) => d.deduplicate_session_blocks(sid, &log_compacted),
        _ => (log_compacted, 0),
    };
    let compacted_tokens = estimate_tokens(&compacted_text);
    let tokens_saved = original_tokens.saturating_sub(compacted_tokens);
    RtkCompactionReport {
        compacted_text,
        original_tokens,
        compacted_tokens,
        tokens_saved,
        ansi_sequences_stripped,
        repeated_lines_collapsed,
        deduplicated_skill_blocks,
    }
}

// =============================================================================
// `.umf` §5.2 Architectural Execution & Slicing Policy Guard
// =============================================================================

/// `.umf` / `UNX` component family (`universal-model-format-and-orchestration.md` §5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UmfComponentArchitecture {
    AutoregressiveTransformer,
    StateSpaceMamba,
    VisionEncoderViT,
    DiffusionUnetOrDit,
    VideoSpatiotemporalDit,
}

/// Execution strategy selected by [`select_umf_slicing_policy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UmfSlicingPolicy {
    /// Eligible for contiguous layer-range pipeline slicing across P2P/VRAM peers.
    LayerPipelineSliceable,
    /// Must NOT be prompt-time layer-sliced across PCIe/network; use sequential
    /// component-stage VRAM offloading (`Text Encoder -> UNet/DiT -> VAE`).
    SequentialComponentOffloadOnly,
}

/// Selects the hardware-honest `.umf` §5.2 execution policy for `arch`.
pub fn select_umf_slicing_policy(arch: UmfComponentArchitecture) -> UmfSlicingPolicy {
    match arch {
        UmfComponentArchitecture::AutoregressiveTransformer
        | UmfComponentArchitecture::StateSpaceMamba
        | UmfComponentArchitecture::VisionEncoderViT => UmfSlicingPolicy::LayerPipelineSliceable,
        UmfComponentArchitecture::DiffusionUnetOrDit
        | UmfComponentArchitecture::VideoSpatiotemporalDit => {
            UmfSlicingPolicy::SequentialComponentOffloadOnly
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_ansi_spinners_collapses_logs_and_deduplicates_session_skills() {
        let mut deduper = RtkSessionSkillDeduplicator::new();
        let skill_block = "SKILL_POLICY: Always verify schema bounds, provenance_id non-emptiness, and deterministic JSON canonicalization before invoking external tools. ".repeat(3);
        let noisy = format!(
            "{skill_block}\n\n\x1b[32mCompiling\x1b[0m crate...\r\x1b[32mFinished\x1b[0m target\nWARN retryable socket stall\nWARN retryable socket stall\nWARN retryable socket stall\nWARN retryable socket stall"
        );

        let first = apply_request_token_knife(&noisy, Some("sess-1"), Some(&mut deduper), 1);
        assert!(!first.compacted_text.contains("\x1b["));
        assert!(!first.compacted_text.contains("Compiling crate"));
        assert!(first.compacted_text.contains("Finished target"));
        assert_eq!(first.repeated_lines_collapsed, 3);
        assert_eq!(first.deduplicated_skill_blocks, 0);

        let second = apply_request_token_knife(&noisy, Some("sess-1"), Some(&mut deduper), 1);
        assert_eq!(second.deduplicated_skill_blocks, 1);
        assert!(second.compacted_text.contains("[RTK-DEDUP sha256="));
        assert!(second.tokens_saved > first.tokens_saved);
    }

    #[test]
    fn enforces_umf_diffusion_and_video_offload_only_policy() {
        assert_eq!(
            select_umf_slicing_policy(UmfComponentArchitecture::AutoregressiveTransformer),
            UmfSlicingPolicy::LayerPipelineSliceable
        );
        assert_eq!(
            select_umf_slicing_policy(UmfComponentArchitecture::DiffusionUnetOrDit),
            UmfSlicingPolicy::SequentialComponentOffloadOnly
        );
        assert_eq!(
            select_umf_slicing_policy(UmfComponentArchitecture::VideoSpatiotemporalDit),
            UmfSlicingPolicy::SequentialComponentOffloadOnly
        );
    }
}
