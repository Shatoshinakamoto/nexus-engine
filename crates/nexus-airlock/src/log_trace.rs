// =============================================================================
// File: crates/nexus-airlock/src/log_trace.rs
// Purpose: Structured log & stack-trace parser for the Airlock Concept Map (fourth mode CAP-273).
//          Huge compiler / test / runtime logs hide the first real error behind thousands of
//          lines of cascade noise. This module finds, in one linear pass:
//            - the ROOT-CAUSE error: the first compiler error (rustc `error[E....]` + `-->` span,
//              gcc/clang/MSVC `file:line: error`), or for runtime crashes the innermost cause
//              (Python's final exception line, Java's last `Caused by:`, Rust `panicked at`,
//              Go `panic:`, Node `XxxError:`), with its error code, file:line span and the
//              1-indexed LOG line numbers it occupies;
//            - stack/backtrace frames (function, file, line) for Python, Java, Rust, Go, Node;
//            - the total error count.
//          `concept_header` renders it into one ~30-token line that names the exact
//          `lines:start-end` slice to ask the Airlock for, so a model jumps straight to the
//          failing line. `Airlock::intercept` prepends this header to the Concept Map of any
//          intercepted text payload that has a root cause.
// Inputs:  UTF-8 log text from tool output (untrusted; may contain injection strings).
// Outputs: `LogTrace` (data only) and a short header string.
// Security controls:
//   - CWE-1333: only the linear-time `regex` crate (no backtracking), patterns compiled once.
//   - CWE-400: at most 200,000 lines scanned, 32 frames kept, fields truncated to 160 chars.
//   - OWASP LLM01: the header is data-labelled (`[root-cause]`) and quotes no more than a
//     truncated message; the payload itself stays archived byte-exact.
// Dependencies: regex (already a crate dependency), serde.
// =============================================================================

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

const MAX_LINES: usize = 200_000;
const MAX_FRAMES: usize = 32;
const MAX_FIELD: usize = 160;

/// The root-cause error of a log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootCause {
    /// `rustc`, `cc` (gcc/clang/MSVC), `python`, `java`, `rust-panic`, `go`, `node`.
    pub kind: String,
    pub code: Option<String>,
    pub message: String,
    pub file: Option<String>,
    pub line: Option<u32>,
    /// 1-indexed inclusive log line range holding the error.
    pub log_start: usize,
    pub log_end: usize,
}

/// One stack frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Frame {
    pub function: String,
    pub file: Option<String>,
    pub line: Option<u32>,
}

/// Parse result.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogTrace {
    pub root_cause: Option<RootCause>,
    pub frames: Vec<Frame>,
    pub error_count: usize,
}

fn cut(s: &str) -> String {
    let t = s.trim();
    if t.len() <= MAX_FIELD {
        return t.to_string();
    }
    let mut end = MAX_FIELD;
    while !t.is_char_boundary(end) {
        end -= 1;
    }
    t[..end].to_string()
}

struct Pats {
    rustc_err: Regex,
    rustc_span: Regex,
    cc_err: Regex,
    msvc_err: Regex,
    py_tb: Regex,
    py_frame: Regex,
    py_exc: Regex,
    java_exc: Regex,
    java_caused: Regex,
    java_frame: Regex,
    rust_panic: Regex,
    rust_bt_at: Regex,
    rust_bt_fn: Regex,
    go_panic: Regex,
    go_file: Regex,
    node_err: Regex,
    node_frame: Regex,
}

fn pats() -> &'static Pats {
    static P: OnceLock<Pats> = OnceLock::new();
    P.get_or_init(|| {
        let r = |p: &str| Regex::new(p).expect("static regex");
        Pats {
            rustc_err: r(r"^error(?:\[(E\d{4})\])?: (.+)$"),
            rustc_span: r(r"^\s*--> ([^\s:]+):(\d+):(\d+)"),
            cc_err: r(r"^([^\s:][^:]*):(\d+):(?:\d+:)? (?:fatal )?error: (.+)$"),
            msvc_err: r(r"^(.+?)\((\d+)(?:,\d+)?\): (?:fatal )?error ([A-Z]+\d+): (.+)$"),
            py_tb: r(r"^Traceback \(most recent call last\):"),
            py_frame: r(r#"^\s+File "([^"]+)", line (\d+), in (.+)$"#),
            py_exc: r(r"^([A-Za-z_][\w.]*(?:Error|Exception|Exit|Interrupt|Warning)): ?(.*)$"),
            java_exc: r(r#"^Exception in thread "[^"]*" ([\w.$]+)(?:: (.*))?$"#),
            java_caused: r(r"^Caused by: ([\w.$]+)(?:: (.*))?$"),
            java_frame: r(r"^\s+at ([\w.$<>]+)\(([^:()]+)(?::(\d+))?\)"),
            rust_panic: r(r"^thread '([^']*)' panicked at ([^\s:]+):(\d+):(\d+):?\s*(.*)$"),
            rust_bt_fn: r(r"^\s+\d+: (.+)$"),
            rust_bt_at: r(r"^\s+at ([^\s:]+):(\d+):(\d+)"),
            go_panic: r(r"^panic: (.+)$"),
            go_file: r(r"^\s+(\S+\.go):(\d+)"),
            node_err: r(r"^([A-Z][A-Za-z]*Error): (.+)$"),
            node_frame: r(r"^\s+at (?:(\S+) \()?([^\s()]+):(\d+):\d+\)?$"),
        }
    })
}

/// Parses a log in one pass.
pub fn parse_log(text: &str) -> LogTrace {
    let p = pats();
    let lines: Vec<&str> = text.lines().take(MAX_LINES).collect();
    let mut out = LogTrace::default();
    let mut compile_root: Option<RootCause> = None;
    let mut runtime_root: Option<RootCause> = None;
    let mut i = 0;
    while i < lines.len() {
        let l = lines[i];
        let n = i + 1;
        if let Some(c) = p.rustc_err.captures(l) {
            out.error_count += 1;
            if compile_root.is_none() {
                let (mut file, mut line, mut end) = (None, None, n);
                for (j, nl) in lines.iter().enumerate().skip(i + 1).take(4) {
                    if let Some(s) = p.rustc_span.captures(nl) {
                        file = Some(cut(&s[1]));
                        line = s[2].parse().ok();
                        end = j + 1;
                        break;
                    }
                }
                compile_root = Some(RootCause {
                    kind: "rustc".into(),
                    code: c.get(1).map(|m| m.as_str().to_string()),
                    message: cut(&c[2]),
                    file,
                    line,
                    log_start: n,
                    log_end: end,
                });
            }
        } else if let Some(c) = p.msvc_err.captures(l) {
            out.error_count += 1;
            if compile_root.is_none() {
                compile_root = Some(RootCause {
                    kind: "cc".into(),
                    code: Some(c[3].to_string()),
                    message: cut(&c[4]),
                    file: Some(cut(&c[1])),
                    line: c[2].parse().ok(),
                    log_start: n,
                    log_end: n,
                });
            }
        } else if let Some(c) = p.cc_err.captures(l) {
            out.error_count += 1;
            if compile_root.is_none() {
                compile_root = Some(RootCause {
                    kind: "cc".into(),
                    code: None,
                    message: cut(&c[3]),
                    file: Some(cut(&c[1])),
                    line: c[2].parse().ok(),
                    log_start: n,
                    log_end: n,
                });
            }
        } else if p.py_tb.is_match(l) {
            // Python: frames until the exception line; the LAST traceback's exception wins
            // (chained "During handling..." tracebacks end with the outermost; the first one
            // printed is the root cause, so keep the first).
            let mut frames = Vec::new();
            let mut j = i + 1;
            let mut last_frame_line = None;
            while j < lines.len() {
                if let Some(f) = p.py_frame.captures(lines[j]) {
                    frames.push(Frame {
                        function: cut(&f[3]),
                        file: Some(cut(&f[1])),
                        line: f[2].parse().ok(),
                    });
                    last_frame_line = f[2].parse().ok();
                    j += 1;
                } else if let Some(e) = p.py_exc.captures(lines[j]) {
                    out.error_count += 1;
                    if runtime_root.is_none() {
                        let file = frames.last().and_then(|f: &Frame| f.file.clone());
                        runtime_root = Some(RootCause {
                            kind: "python".into(),
                            code: Some(e[1].to_string()),
                            message: cut(&e[2]),
                            file,
                            line: last_frame_line,
                            log_start: n,
                            log_end: j + 1,
                        });
                        out.frames = frames.clone();
                    }
                    break;
                } else {
                    j += 1; // source-code echo lines between frames
                    if j - i > 400 {
                        break;
                    }
                }
            }
            i = j;
        } else if let Some(c) = p.java_exc.captures(l).or_else(|| p.java_caused.captures(l)) {
            out.error_count += 1;
            let mut frames = Vec::new();
            let mut j = i + 1;
            while j < lines.len() {
                if let Some(f) = p.java_frame.captures(lines[j]) {
                    frames.push(Frame {
                        function: cut(&f[1]),
                        file: Some(cut(&f[2])),
                        line: f.get(3).and_then(|m| m.as_str().parse().ok()),
                    });
                    j += 1;
                } else if lines[j].trim_start().starts_with("...") {
                    j += 1;
                } else {
                    break;
                }
            }
            // Java prints the innermost cause LAST ("Caused by:"), so later causes replace.
            let top = frames.first().cloned();
            runtime_root = Some(RootCause {
                kind: "java".into(),
                code: Some(c[1].to_string()),
                message: cut(c.get(2).map(|m| m.as_str()).unwrap_or("")),
                file: top.as_ref().and_then(|f| f.file.clone()),
                line: top.as_ref().and_then(|f| f.line),
                log_start: n,
                log_end: j.max(n),
            });
            out.frames = frames;
            i = j;
            continue;
        } else if let Some(c) = p.rust_panic.captures(l) {
            out.error_count += 1;
            let mut msg = cut(&c[5]);
            let mut end = n;
            if msg.is_empty() {
                if let Some(next) = lines.get(i + 1) {
                    msg = cut(next);
                    end = n + 1;
                }
            }
            if runtime_root.is_none() {
                runtime_root = Some(RootCause {
                    kind: "rust-panic".into(),
                    code: None,
                    message: msg,
                    file: Some(cut(&c[2])),
                    line: c[3].parse().ok(),
                    log_start: n,
                    log_end: end,
                });
            }
        } else if let Some(c) = p.go_panic.captures(l) {
            out.error_count += 1;
            if runtime_root.is_none() {
                let mut frames = Vec::new();
                let mut j = i + 1;
                while j + 1 < lines.len() && frames.len() < MAX_FRAMES {
                    let f = lines[j].trim();
                    if f.ends_with(')') && !f.starts_with("goroutine") {
                        if let Some(g) = p.go_file.captures(lines[j + 1]) {
                            frames.push(Frame {
                                function: cut(f),
                                file: Some(cut(&g[1])),
                                line: g[2].parse().ok(),
                            });
                            j += 2;
                            continue;
                        }
                    }
                    if !(f.is_empty() || f.starts_with("goroutine") || f.starts_with('[')) {
                        break;
                    }
                    j += 1;
                }
                let top = frames.first().cloned();
                runtime_root = Some(RootCause {
                    kind: "go".into(),
                    code: None,
                    message: cut(&c[1]),
                    file: top.as_ref().and_then(|f| f.file.clone()),
                    line: top.as_ref().and_then(|f| f.line),
                    log_start: n,
                    log_end: n,
                });
                out.frames = frames;
            }
        } else if let Some(c) = p.node_err.captures(l) {
            let mut frames = Vec::new();
            let mut j = i + 1;
            while j < lines.len() {
                match p.node_frame.captures(lines[j]) {
                    Some(f) => {
                        frames.push(Frame {
                            function: cut(f.get(1).map(|m| m.as_str()).unwrap_or("<anonymous>")),
                            file: Some(cut(&f[2])),
                            line: f[3].parse().ok(),
                        });
                        j += 1;
                    }
                    None => break,
                }
            }
            if !frames.is_empty() {
                out.error_count += 1;
                if runtime_root.is_none() {
                    let top = frames.first().cloned();
                    runtime_root = Some(RootCause {
                        kind: "node".into(),
                        code: Some(c[1].to_string()),
                        message: cut(&c[2]),
                        file: top.as_ref().and_then(|f| f.file.clone()),
                        line: top.as_ref().and_then(|f| f.line),
                        log_start: n,
                        log_end: n,
                    });
                    out.frames = frames;
                }
                i = j;
                continue;
            }
        } else if p.rust_bt_fn.is_match(l) && out.frames.len() < MAX_FRAMES {
            if let (Some(f), Some(at)) = (
                p.rust_bt_fn.captures(l),
                lines.get(i + 1).and_then(|x| p.rust_bt_at.captures(x)),
            ) {
                out.frames.push(Frame {
                    function: cut(&f[1]),
                    file: Some(cut(&at[1])),
                    line: at[2].parse().ok(),
                });
                i += 2;
                continue;
            }
        }
        i += 1;
    }
    out.frames.truncate(MAX_FRAMES);
    // A compile error is the root cause of everything after it (tests cannot run); otherwise
    // the runtime crash is.
    out.root_cause = compile_root.or(runtime_root);
    out
}

/// One-line (~30 token) Concept Map header, or `None` when no root cause was found.
pub fn concept_header(text: &str) -> Option<String> {
    let t = parse_log(text);
    let r = t.root_cause?;
    let loc = match (&r.file, r.line) {
        (Some(f), Some(l)) => format!(" at {f}:{l}"),
        (Some(f), None) => format!(" at {f}"),
        _ => String::new(),
    };
    let code = r.code.map(|c| format!(" {c}")).unwrap_or_default();
    let mut msg = r.message.clone();
    if msg.len() > 60 {
        let mut e = 60;
        while !msg.is_char_boundary(e) {
            e -= 1;
        }
        msg.truncate(e);
    }
    Some(format!(
        "[root-cause] {}{code}{loc}: {msg} | slice lines:{}-{} | frames {} | errors {}",
        r.kind,
        r.log_start,
        r.log_end,
        t.frames.len(),
        t.error_count
    ))
}
