// =============================================================================
// File: crates/nexus-airlock/src/build_logs.rs
// Purpose: Compiler and test runner log detector and verbatim diagnostic
//          compressor for the NEXUS Data Airlock (`NX-P5`, `ADR-033`, `ADR-035`).
//          Detects `MSVC`, `gcc`/`clang`, `rustc`, `go test`, and `pytest`
//          build/test outputs, preserves compiler and test error lines
//          byte-for-byte verbatim (file, line, code, message), summarizes
//          omitted noise lines with exact counts, and wraps the output in
//          explicit untrusted-data delimiters.
// Inputs/Outputs:
//   - Inputs: Tool identifier (`&str`), UTF-8 tool log (`&str`), and optional
//     archived `artifact_id` (`Option<&str>`).
//   - Outputs: `Option<BuildLogCompression>` (when compiler/test diagnostics
//     are present) and `StatelessLogOutcome` for P2P-AI stateless mode where
//     the full log remains on the P2P-AI gateway without SQLite persistence.
// Trust Boundaries:
//   - Build/test stdout & stderr produced when compiling or testing untrusted
//     source code or third-party fixtures (may contain prompt-injection strings
//     inside identifiers, assertion messages, or string literals).
// Security Controls:
//   - OWASP LLM01 (Prompt Injection): Wraps retained diagnostics inside
//     `[UNTRUSTED_BUILD_LOG ...]` ... `[/UNTRUSTED_BUILD_LOG]` markers so
//     downstream models treat compiler/test output strictly as untrusted data.
//   - NIST SP 800-53 AU-9 & SI-11 (Protection of Audit/Error Information):
//     Never rewrites, paraphrases, or trims matched compiler/test diagnostic
//     lines; file paths, line/column numbers, and error codes survive verbatim.
//   - CWE-639 / NIST AC-4 (Stateless Gateway Authority): Stateless compression
//     (`compress_build_or_test_log` / `Airlock::compress_stateless_log`) writes
//     nothing to SQLite; the full log stays with the P2P-AI gateway.
//   - CWE-1333 & CWE-400 (ReDoS & Context Flooding): Uses precompiled linear-time
//     Rust `regex` finite automata (`OnceLock<Regex>`) and caps retained
//     diagnostic lines at `MAX_RETAINED_DIAGNOSTIC_LINES` (`128`).
// Dependencies: `regex`, `serde`, `std::sync::OnceLock`.
// =============================================================================

use std::collections::BTreeSet;
use std::sync::OnceLock;

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

use crate::estimate_tokens;

/// Maximum number of verbatim diagnostic lines retained in a single compressed
/// build/test summary to prevent context-window flooding (`CWE-400`).
pub const MAX_RETAINED_DIAGNOSTIC_LINES: usize = 128;

/// Maximum length in bytes of a single retained diagnostic line (`CWE-400`).
/// Standard compiler/test error lines are far shorter (`< 1 KiB`), so lines up
/// to `4096` bytes survive completely untouched while pathological multi-megabyte
/// single-line dumps cannot blow out Working Memory.
pub const MAX_DIAGNOSTIC_LINE_BYTES: usize = 4096;

/// Result of compressing a compiler or test-runner log (`NX-P5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildLogCompression {
    /// Sorted list of detected toolchain families (`"gcc"`, `"go_test"`, `"msvc"`, `"pytest"`, `"rustc"`).
    pub detected_toolchains: Vec<String>,
    /// Total number of lines in the raw input log.
    pub total_lines: usize,
    /// Diagnostic lines preserved byte-for-byte verbatim (in original line order).
    pub retained_error_lines: Vec<String>,
    /// Number of non-error / noise lines summarized away.
    pub omitted_line_count: usize,
    /// Number of additional diagnostic lines omitted after hitting [`MAX_RETAINED_DIAGNOSTIC_LINES`].
    pub truncated_error_count: usize,
    /// Rendered untrusted summary block ready for context injection.
    pub summary_text: String,
    /// Estimated token count of `summary_text`.
    pub compressed_tokens: usize,
}

/// Stateless Airlock outcome for P2P-AI mode where full logs remain with the
/// P2P-AI gateway and zero SQLite artifacts are written (`NX-P5`, `CWE-639`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StatelessLogOutcome {
    /// Input was at or below the token threshold and passed through unchanged
    /// (wrapped as untrusted if it contained compiler/test error markers).
    PassThrough {
        /// Output text.
        text: String,
        /// Estimated token count.
        token_count: usize,
    },
    /// Input exceeded the token threshold and matched compiler/test diagnostics;
    /// verbatim error lines were retained and noise lines summarized.
    CompressedBuildLog(BuildLogCompression),
    /// Input exceeded the token threshold without recognized compiler/test
    /// error lines; bounded head/tail excerpt with untrusted marker returned.
    TruncatedUntrustedText {
        /// Bounded untrusted excerpt.
        summary_text: String,
        /// Original estimated token count.
        original_tokens: usize,
        /// Compressed estimated token count.
        compressed_tokens: usize,
    },
}

struct ToolchainMatchers {
    msvc_file_err: Regex,
    msvc_link_err: Regex,
    gcc_clang_err: Regex,
    rustc_err_hdr: Regex,
    rustc_arrow: Regex,
    go_fail_hdr: Regex,
    go_pkg_fail: Regex,
    go_file_diag: Regex,
    pytest_failed: Regex,
    pytest_e_line: Regex,
    pytest_tb_line: Regex,
}

fn compile_bounded_regex(pattern: &str) -> Regex {
    // SECURITY: Linear-time DFA/NFA automaton with bounded compilation size (CWE-1333).
    RegexBuilder::new(pattern)
        .size_limit(256 * 1024)
        .dfa_size_limit(256 * 1024)
        .build()
        .expect("static NX-P5 toolchain regex must compile within bounds")
}

fn matchers() -> &'static ToolchainMatchers {
    static MATCHERS: OnceLock<ToolchainMatchers> = OnceLock::new();
    MATCHERS.get_or_init(|| ToolchainMatchers {
        // MSVC: `C:\work\src\foo.cpp(42,13): error C2065: ...` or `src\foo.c(12): fatal error C1083: ...`
        msvc_file_err: compile_bounded_regex(
            r"^[^\r\n()]+\(\d+(?:,\d+)?\)\s*:\s*(?:fatal\s+)?error\s+[A-Z]+\d+\s*:",
        ),
        // MSVC linker / MSBuild tool error: `LINK : fatal error LNK1104: ...`
        msvc_link_err: compile_bounded_regex(
            r"^(?:LINK|MSBUILD|NMAKE|cl)\s*:\s*(?:Command line\s+)?(?:fatal\s+)?error\s+[A-Z]+\d+\s*:",
        ),
        // GCC / Clang: `src/foo.c:42:9: error: ...` or `include/a.h:7:10: fatal error: ...`
        gcc_clang_err: compile_bounded_regex(
            r"^[^\s:][^\r\n:]*:\d+(?::\d+)?:\s*(?:fatal\s+)?error:",
        ),
        // rustc: `error[E0308]: mismatched types` or `error: could not compile ...`
        rustc_err_hdr: compile_bounded_regex(
            r"^\s*error(?:\[[A-Z]\d{4}\])?:\s+\S",
        ),
        // rustc span location line: `  --> crates/foo/src/lib.rs:88:17`
        rustc_arrow: compile_bounded_regex(
            r"^\s*-->\s+\S+:\d+:\d+",
        ),
        // go test failure header: `--- FAIL: TestName (0.01s)`
        go_fail_hdr: compile_bounded_regex(
            r"^\s*---\s+FAIL:\s+\S+",
        ),
        // go test package failure line: `FAIL\texample.com/pkg\t0.012s`
        go_pkg_fail: compile_bounded_regex(
            r"^FAIL\s+\S+(?:\s+[\d.]+s|\s+\[[^\]]+\])?\s*$",
        ),
        // go file diagnostic or indented test failure: `    foo_test.go:74: ...` or `pkg/foo.go:19:4: ...`
        go_file_diag: compile_bounded_regex(
            r"^\s*[^\s:]+\.go:\d+(?::\d+)?:\s+\S",
        ),
        // pytest summary / failure header: `FAILED tests/test_x.py::test_y - ...` or `ERROR tests/test_x.py::...`
        pytest_failed: compile_bounded_regex(
            r"^(?:FAILED|ERROR)\s+\S+\.py(?:::\S+)?(?:\s+-\s+.*)?$",
        ),
        // pytest assertion detail line: `E       AssertionError: ...`
        pytest_e_line: compile_bounded_regex(
            r"^E\s{3,}\S",
        ),
        // pytest file:line: ErrorType summary line: `tests/test_x.py:53: AssertionError`
        pytest_tb_line: compile_bounded_regex(
            r"^[^\s:]+\.py:\d+:\s+[A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Failure|Warning)?\b",
        ),
    })
}

fn sanitize_attr_value(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .take(64)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "unknown".to_string()
    } else {
        cleaned
    }
}

fn bound_line_verbatim(line: &str) -> String {
    if line.len() <= MAX_DIAGNOSTIC_LINE_BYTES {
        return line.to_string();
    }
    let mut end = MAX_DIAGNOSTIC_LINE_BYTES;
    while end > 0 && !line.is_char_boundary(end) {
        end -= 1;
    }
    format!(
        "{} ...[truncated_line_bytes={}]",
        &line[..end],
        line.len() - end
    )
}

#[allow(clippy::collapsible_if, clippy::implicit_saturating_sub)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
/// Detects `MSVC`, `gcc`/`clang`, `rustc`, `go test`, and `pytest` compiler/test
/// diagnostics in `raw_log`, preserving every matched diagnostic line **verbatim**
/// (`NX-P5`, `NIST AU-9`, `SI-11`, `OWASP LLM01`).
///
/// Returns `None` when no recognized compiler or test-runner error lines are present.
pub fn compress_build_or_test_log(
    tool_name: &str,
    raw_log: &str,
    artifact_id: Option<&str>,
) -> Option<BuildLogCompression> {
    let trimmed = raw_log.trim();
    if trimmed.is_empty() {
        return None;
    }
    if (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
    {
        if serde_json::from_str::<serde_json::Value>(trimmed).is_ok() {
            return None;
        }
    }

    let m = matchers();
    let lines: Vec<&str> = raw_log.lines().collect();
    if lines.is_empty() {
        return None;
    }

    let mut toolchains: BTreeSet<&'static str> = BTreeSet::new();
    let mut retained: Vec<String> = Vec::new();
    let mut retained_count_total: usize = 0;

    // Stateful small-window flags so multi-line diagnostics (`rustc` error + `--> file:line:col`,
    // `go test` `--- FAIL:` + `file_test.go:line:`) keep their exact file/line companions.
    let mut rustc_pending_span_window: usize = 0;
    let mut go_fail_window: usize = 0;

    for &line in &lines {
        let mut matched_this_line = false;

        if m.msvc_file_err.is_match(line) || m.msvc_link_err.is_match(line) {
            toolchains.insert("msvc");
            matched_this_line = true;
        }
        if m.gcc_clang_err.is_match(line) {
            toolchains.insert("gcc");
            matched_this_line = true;
        }
        if m.rustc_err_hdr.is_match(line) {
            // Disambiguate generic prose `error: ...` from real rustc/cargo output:
            // bracketed `error[E0308]:` is unambiguously rustc; unbracketed `error:` counts
            // if rustc spans were already seen or if it is `error: aborting due to` / `error: could not compile`.
            if line.trim_start().starts_with("error[")
                || toolchains.contains("rustc")
                || line.contains("aborting due to")
                || line.contains("could not compile")
            {
                toolchains.insert("rustc");
                rustc_pending_span_window = 4;
                matched_this_line = true;
            }
        } else if m.rustc_arrow.is_match(line) {
            toolchains.insert("rustc");
            matched_this_line = true;
            rustc_pending_span_window = rustc_pending_span_window.saturating_sub(1);
        } else if rustc_pending_span_window > 0 {
            rustc_pending_span_window -= 1;
        }

        if m.go_fail_hdr.is_match(line) {
            toolchains.insert("go_test");
            go_fail_window = 12;
            matched_this_line = true;
        } else if m.go_pkg_fail.is_match(line) {
            toolchains.insert("go_test");
            matched_this_line = true;
        } else if m.go_file_diag.is_match(line) {
            toolchains.insert("go_test");
            matched_this_line = true;
            if go_fail_window > 0 {
                go_fail_window -= 1;
            }
        } else if go_fail_window > 0
            && !line.starts_with("=== RUN")
            && !line.starts_with("--- PASS")
        {
            go_fail_window -= 1;
        }

        if m.pytest_failed.is_match(line)
            || m.pytest_e_line.is_match(line)
            || m.pytest_tb_line.is_match(line)
        {
            toolchains.insert("pytest");
            matched_this_line = true;
        }

        if matched_this_line {
            retained_count_total += 1;
            if retained.len() < MAX_RETAINED_DIAGNOSTIC_LINES {
                // SECURITY (NIST AU-9 / SI-11): Keep matched error line verbatim without
                // stripping whitespace, rewriting paths, or altering error codes.
                retained.push(bound_line_verbatim(line));
            }
        }
    }

    if toolchains.is_empty() || retained.is_empty() {
        return None;
    }

    let detected_toolchains: Vec<String> = toolchains.into_iter().map(str::to_string).collect();
    let total_lines = lines.len();
    let omitted_line_count = total_lines.saturating_sub(retained.len());
    let truncated_error_count = retained_count_total.saturating_sub(retained.len());
    let tool_attr = sanitize_attr_value(tool_name);
    let tc_csv = detected_toolchains.join(",");

    let mut summary = String::new();
    if let Some(art_id) = artifact_id {
        summary.push_str(&format!(
            "[AIRLOCK artifact_id={} bytes={} lines={} keys=none sections={}]\n",
            art_id,
            raw_log.len(),
            total_lines,
            tc_csv
        ));
    }

    let full_log_loc = if artifact_id.is_some() {
        "airlock_artifact"
    } else {
        "gateway_held"
    };

    // SECURITY (OWASP LLM01): Explicit untrusted boundary around build/test diagnostics.
    summary.push_str(&format!(
        "[UNTRUSTED_BUILD_LOG trust=untrusted full_log={} tool={} toolchains={} total_lines={} retained_lines={} omitted_lines={}]\n",
        full_log_loc,
        tool_attr,
        tc_csv,
        total_lines,
        retained.len(),
        omitted_line_count
    ));
    for err_line in &retained {
        summary.push_str(err_line);
        summary.push('\n');
    }
    if truncated_error_count > 0 {
        summary.push_str(&format!(
            "...[omitted_additional_error_lines={truncated_error_count}]\n"
        ));
    }
    summary.push_str("[/UNTRUSTED_BUILD_LOG]");

    if artifact_id.is_some() {
        summary.push_str("\nUse artifact.query(artifact_id, query) to inspect slices.");
    }

    let compressed_tokens = estimate_tokens(&summary);
    Some(BuildLogCompression {
        detected_toolchains,
        total_lines,
        retained_error_lines: retained,
        omitted_line_count,
        truncated_error_count,
        summary_text: summary,
        compressed_tokens,
    })
}

/// Statelessly compresses an arbitrary tool output (`raw_log`) without writing
/// any state or artifacts to SQLite (`NX-P5`, `ADR-033` `C1`, `CWE-639`).
///
/// - If `raw_log` contains recognized `MSVC`, `gcc`, `rustc`, `go test`, or
///   `pytest` diagnostics and exceeds `threshold_tokens`, returns
///   [`StatelessLogOutcome::CompressedBuildLog`] with every error line verbatim
///   and `full_log=gateway_held`.
/// - Even when `raw_log` is `<= threshold_tokens`, if it contains recognized
///   compiler/test diagnostics it is wrapped in `[UNTRUSTED_BUILD_LOG ...]` so
///   prompt-injection strings inside short error logs remain marked untrusted.
pub fn compress_stateless_tool_output(
    tool_name: &str,
    raw_log: &str,
    threshold_tokens: usize,
) -> StatelessLogOutcome {
    let original_tokens = estimate_tokens(raw_log);
    if original_tokens <= threshold_tokens {
        if let Some(comp) = compress_build_or_test_log(tool_name, raw_log, None) {
            if comp.omitted_line_count == 0 {
                return StatelessLogOutcome::PassThrough {
                    text: comp.summary_text,
                    token_count: comp.compressed_tokens,
                };
            }
            // Keep short logs intact while still marking untrusted when diagnostics appear.
            let tool_attr = sanitize_attr_value(tool_name);
            let tc_csv = comp.detected_toolchains.join(",");
            let wrapped = format!(
                "[UNTRUSTED_BUILD_LOG trust=untrusted full_log=gateway_held tool={} toolchains={} total_lines={} retained_lines={} omitted_lines=0]\n{}\n[/UNTRUSTED_BUILD_LOG]",
                tool_attr,
                tc_csv,
                comp.total_lines,
                comp.total_lines,
                raw_log.trim_end_matches('\n')
            );
            let token_count = estimate_tokens(&wrapped);
            return StatelessLogOutcome::PassThrough {
                text: wrapped,
                token_count,
            };
        }
        return StatelessLogOutcome::PassThrough {
            text: raw_log.to_string(),
            token_count: original_tokens,
        };
    }

    if let Some(comp) = compress_build_or_test_log(tool_name, raw_log, None) {
        return StatelessLogOutcome::CompressedBuildLog(comp);
    }

    // Generic oversized non-compiler output in stateless mode: keep bounded head/tail lines
    // marked untrusted without persisting caller data to SQLite (CWE-639, CWE-400).
    let lines: Vec<&str> = raw_log.lines().collect();
    let total_lines = lines.len();
    let head_n = 12usize.min(total_lines);
    let tail_n = 12usize.min(total_lines.saturating_sub(head_n));
    let omitted = total_lines.saturating_sub(head_n + tail_n);
    let tool_attr = sanitize_attr_value(tool_name);

    let mut out = format!(
        "[UNTRUSTED_TOOL_OUTPUT trust=untrusted full_log=gateway_held tool={} total_lines={} omitted_lines={}]\n",
        tool_attr, total_lines, omitted
    );
    for &l in &lines[..head_n] {
        out.push_str(&bound_line_verbatim(l));
        out.push('\n');
    }
    if omitted > 0 {
        out.push_str(&format!("...[omitted_lines={omitted}]\n"));
    }
    if tail_n > 0 {
        for &l in &lines[total_lines - tail_n..] {
            out.push_str(&bound_line_verbatim(l));
            out.push('\n');
        }
    }
    out.push_str("[/UNTRUSTED_TOOL_OUTPUT]");
    let compressed_tokens = estimate_tokens(&out);
    StatelessLogOutcome::TruncatedUntrustedText {
        summary_text: out,
        original_tokens,
        compressed_tokens,
    }
}
